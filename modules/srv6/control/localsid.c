// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2025 Olivier Gournet

#include "iface.h"
#include "log.h"
#include "module.h"
#include "rcu.h"
#include "srv6.h"

#include <gr_srv6.h>

#include <rte_hash.h>

LOG_TYPE("srv6");

static struct rte_hash *srv6_local_hash;

// Hash key for SRv6 local nexthop lookup (26 bytes).
// Includes all fields checked during lookup.
struct srv6_local_key {
	BASE(gr_nexthop_info_srv6_local);
	uint16_t iface_id;
};

// Fill in the NEXT-CSID default lengths. Both the lookup and the import path
// call it, so that a second API call that omits the defaults finds the nexthop
// it already created instead of computing a different key.
static void srv6_local_info_normalize(struct gr_nexthop_info_srv6_local *pub) {
	if (!(pub->flags & GR_SR_FL_FLAVOR_NEXT_CSID))
		return;
	pub->block_bits = pub->block_bits == 0 ? 32 : pub->block_bits;
	pub->csid_bits = pub->csid_bits == 0 ? 16 : pub->csid_bits;
}

static inline void set_srv6_local_key(
	struct srv6_local_key *key,
	uint16_t iface_id,
	const struct gr_nexthop_info_srv6_local *info
) {
	key->base = *info;
	key->iface_id = iface_id;
}

static int srv6_local_reconfig(const struct gr_nexthop_config *c) {
	char name[64];
	snprintf(name, sizeof(name), "nexthop-srv6-local-%u", c->max_count);

	struct rte_hash_parameters params = {
		.name = name,
		.socket_id = SOCKET_ID_ANY,
		.key_len = sizeof(struct srv6_local_key),
		.entries = c->max_count,
	};

	struct rte_hash *h = rte_hash_create(&params);
	if (h == NULL)
		return errno_log(rte_errno, "rte_hash_create");

	struct rte_hash_rcu_config conf = {
		.v = gr_datapath_rcu(),
		.mode = RTE_HASH_QSBR_MODE_SYNC,
	};
	if (rte_hash_rcu_qsbr_add(h, &conf) < 0) {
		rte_hash_free(h);
		return errno_log(rte_errno, "rte_hash_rcu_qsbr_add");
	}

	struct rte_hash *tmp = srv6_local_hash;
	srv6_local_hash = h;
	rte_hash_free(tmp);

	return 0;
}

static bool srv6_local_nh_equal(const struct nexthop *a, const struct nexthop *b) {
	struct nexthop_info_srv6_local *ad = nexthop_info_srv6_local(a);
	struct nexthop_info_srv6_local *bd = nexthop_info_srv6_local(b);

	if (ad->behavior != bd->behavior || ad->out_vrf_id != bd->out_vrf_id
	    || ad->flags != bd->flags || ad->block_bits != bd->block_bits
	    || ad->csid_bits != bd->csid_bits)
		return false;

	if (!rte_ipv6_addr_eq(&ad->endx_addr, &bd->endx_addr))
		return false;

	return true;
}

static struct nexthop *srv6_local_nh_lookup(const struct gr_nexthop_base *base, const void *info) {
	struct srv6_local_key key;
	struct nexthop *nh;

	set_srv6_local_key(&key, base->iface_id, info);
	srv6_local_info_normalize(&key.base);

	if (rte_hash_lookup_data(srv6_local_hash, &key, (void **)&nh) < 0)
		return errno_set_null(ENOENT);

	return nh;
}

static int srv6_local_nh_import_info(struct nexthop *nh, const void *info) {
	struct gr_nexthop_info_srv6_local pub = *(const struct gr_nexthop_info_srv6_local *)info;
	struct nexthop_info_srv6_local *priv = nexthop_info_srv6_local(nh);
	struct nexthop *l3_nh = NULL;
	bool l3_nh_created = false;

	srv6_local_info_normalize(&pub);

	if (pub.flags & GR_SR_FL_FLAVOR_NEXT_CSID) {
		if (pub.block_bits % CHAR_BIT != 0 || pub.csid_bits % CHAR_BIT != 0)
			return errno_set(EDOM);
		if (pub.block_bits + pub.csid_bits > RTE_IPV6_MAX_DEPTH)
			return errno_set(ERANGE);
	}

	if (pub.behavior == SR_BEHAVIOR_END_X) {
		// Validate END.X requires interface and address
		// Get interface to determine correct VRF
		const struct iface *iface = iface_from_id(nh->iface_id);
		if (iface == NULL)
			return errno_set(ENODEV);

		// Resolve L3 nexthop by address and interface
		// Use interface's VRF to match l3_lookup() behavior
		l3_nh = nexthop_lookup_l3(GR_AF_IP6, iface->vrf_id, nh->iface_id, &pub.endx_addr);

		if (l3_nh == NULL) {
			// L3 nexthop doesn't exist - create it for FRR
			struct gr_nexthop_base base = {
				.type = GR_NH_T_L3,
				.origin = GR_NH_ORIGIN_INTERNAL,
				.iface_id = nh->iface_id,
				.vrf_id = iface->vrf_id, // Use interface's VRF
			};
			struct gr_nexthop_info_l3 l3_info = {
				.af = GR_AF_IP6,
				.ipv6 = pub.endx_addr,
			};
			l3_nh = nexthop_new(&base, &l3_info);
			if (l3_nh == NULL)
				return -errno;
			l3_nh_created = true;

		} else if (l3_nh != priv->l3_nh) {
			// Validate looked-up L3 nexthop before taking reference
			if (l3_nh->type != GR_NH_T_L3)
				return errno_set(EPROTOTYPE);

			const struct nexthop_info_l3 *l3 = nexthop_info_l3(l3_nh);
			if (l3->af != GR_AF_IP6)
				return errno_set(EAFNOSUPPORT);
		}
	}

	struct nexthop *old_l3_nh = priv->l3_nh;
	struct srv6_local_key key, old_key;
	int ret;

	set_srv6_local_key(&old_key, priv->prev_iface_id, &priv->base);
	set_srv6_local_key(&key, nh->iface_id, &pub);

	if ((ret = rte_hash_add_key_data(srv6_local_hash, &key, nh)) < 0) {
		if (l3_nh_created)
			nexthop_decref(l3_nh);
		return errno_set(-ret);
	}

	if (memcmp(&old_key, &key, sizeof(old_key)) != 0)
		rte_hash_del_key(srv6_local_hash, &old_key);

	// Update fields once everything is correct
	priv->base = pub;
	if (l3_nh != old_l3_nh) {
		if (l3_nh != NULL) {
			if (l3_nh_created)
				l3_nh->nh_count++; // reuse the creation reference
			else
				nexthop_nh_incref(l3_nh);
		}
		priv->l3_nh = l3_nh;
		if (old_l3_nh != NULL) {
			rte_rcu_qsbr_synchronize(gr_datapath_rcu(), RTE_QSBR_THRID_INVALID);
			nexthop_nh_decref(old_l3_nh);
		}
	}
	priv->prev_iface_id = nh->iface_id;

	return 0;
}

static struct gr_nexthop *srv6_local_nh_to_api(const struct nexthop *nh, size_t *len) {
	const struct nexthop_info_srv6_local *sr6_priv = nexthop_info_srv6_local(nh);
	struct gr_nexthop_info_srv6_local *sr6_pub;
	struct gr_nexthop *pub;

	pub = malloc(sizeof(*pub) + sizeof(*sr6_pub));
	if (pub == NULL)
		return errno_set_null(ENOMEM);

	pub->base = nh->base;
	sr6_pub = (struct gr_nexthop_info_srv6_local *)pub->info;
	*sr6_pub = sr6_priv->base;

	*len = sizeof(*pub) + sizeof(*sr6_pub);

	return pub;
}

static void remove_l3_ref_cb(struct nexthop *nh, void *deleted) {
	if (nh->type != GR_NH_T_SR6_LOCAL)
		return;
	struct nexthop_info_srv6_local *priv = nexthop_info_srv6_local(nh);
	if (priv->l3_nh == deleted)
		priv->l3_nh = NULL;
}

static void srv6_local_unindex(struct nexthop *nh) {
	if (nh->type == GR_NH_T_SR6_LOCAL) {
		struct nexthop_info_srv6_local *priv = nexthop_info_srv6_local(nh);
		struct srv6_local_key key;

		set_srv6_local_key(&key, nh->iface_id, &priv->base);
		rte_hash_del_key(srv6_local_hash, &key);
	}
}

static void srv6_local_remove_referrers(struct nexthop *nh) {
	nexthop_iter(remove_l3_ref_cb, nh);
}

static void srv6_local_nh_free(struct nexthop *nh) {
	struct nexthop_info_srv6_local *priv = nexthop_info_srv6_local(nh);
	if (priv->l3_nh != NULL)
		nexthop_nh_decref(priv->l3_nh);
}

static struct nexthop_type_ops nh_ops = {
	.reconfig = srv6_local_reconfig,
	.equal = srv6_local_nh_equal,
	.lookup = srv6_local_nh_lookup,
	.import_info = srv6_local_nh_import_info,
	.to_api = srv6_local_nh_to_api,
	.unindex = srv6_local_unindex,
	.remove_referrers = srv6_local_remove_referrers,
	.free = srv6_local_nh_free,
};

static void srv6_local_fini(struct event_base *) {
	rte_hash_free(srv6_local_hash);
}

static struct module module = {
	.name = "srv6_local",
	.depends_on = "nexthop",
	.fini = srv6_local_fini,
};

RTE_INIT(srv6_constructor) {
	module_register(&module);
	nexthop_type_ops_register(GR_NH_T_SR6_LOCAL, &nh_ops);
}
