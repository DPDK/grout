// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Robin Jarry

#include "clock.h"
#include "config.h"
#include "event.h"
#include "iface.h"
#include "log.h"
#include "mbuf.h"
#include "mempool.h"
#include "module.h"
#include "nexthop.h"
#include "rcu.h"

#include <gr_assert.h>

#include <rte_hash.h>
#include <rte_hash_crc.h>

#include <stdint.h>

LOG_TYPE("nexthop");

// Rate-limited counter for nexthops that never reply to probes.
LOG_COUNTER(neigh_unresponsive);
LOG_COUNTER(solicit_failed);
LOG_COUNTER(ageing_timer_failed);

static struct rte_hash *l3_hash;
static struct event_base *ev_base;
static const struct nexthop_af_ops *af_ops[256];

// Pool for packets held while waiting for address resolution. The hardware
// originated buffers are copied into this pool so that the original buffers can
// be returned to their RX pool instead of sitting here for a potentially long
// time.
static struct rte_mempool *held_pkts_pool;

void nexthop_af_ops_register(addr_family_t af, const struct nexthop_af_ops *ops) {
	gr_assert(ops != NULL);
	gr_assert(ops->resolve != NULL);
	gr_assert(ops->solicit != NULL);
	gr_assert(ops->cleanup_routes != NULL);
	gr_assert(ops->cleanup_learned != NULL);
	gr_assert(ops->add_host_route != NULL);
	gr_assert(ops->resubmit != NULL);
	if (!gr_af_valid(af))
		ABORT("invalid af value %hhu", af);
	if (af_ops[af] != NULL)
		ABORT("duplicate af ops %s", gr_af_name(af));
	af_ops[af] = ops;
}

const struct nexthop_af_ops *nexthop_af_ops_from_nh(const struct nexthop *nh) {
	const struct nexthop_info_l3 *l3;
	if (nh->type != GR_NH_T_L3)
		return NULL;
	l3 = nexthop_info_l3(nh);
	return af_ops[l3->af];
}

const struct nexthop_af_ops *nexthop_af_ops_from_mbuf(const struct rte_mbuf *m) {
	if (m->packet_type & RTE_PTYPE_L3_IPV4)
		return af_ops[GR_AF_IP4];
	if (m->packet_type & RTE_PTYPE_L3_IPV6)
		return af_ops[GR_AF_IP6];
	return NULL;
}

struct nexthop_key {
	addr_family_t af;
	uint16_t vrf_id;
	union {
		ip4_addr_t ipv4;
		struct rte_ipv6_addr ipv6;
	};
};

static inline void set_nexthop_key(
	struct nexthop_key *key,
	addr_family_t af,
	uint16_t vrf_id,
	uint16_t iface_id,
	const void *addr
) {
	memset(key, 0, sizeof(*key));
	key->af = af;
	key->vrf_id = vrf_id;
	switch (af) {
	case GR_AF_IP4:
		key->ipv4 = *(ip4_addr_t *)addr;
		break;
	case GR_AF_IP6:
		key->ipv6 = *(struct rte_ipv6_addr *)addr;
		if (rte_ipv6_addr_is_linklocal(&key->ipv6)) {
			key->ipv6.a[2] = (iface_id >> 8) & 0xff;
			key->ipv6.a[3] = iface_id & 0xff;
		}
		break;
	case GR_AF_UNSPEC:
		ABORT("AF_UNSPEC has no nexthop key with gw");
		break;
	}
}

struct nexthop *
nexthop_lookup_l3(addr_family_t af, uint16_t vrf_id, uint16_t iface_id, const void *addr) {
	struct nexthop_key key;
	struct nexthop *nh;

	if (af == AF_UNSPEC)
		return NULL;

	set_nexthop_key(&key, af, vrf_id, iface_id, addr);

	if (rte_hash_lookup_data(l3_hash, &key, (void **)&nh) < 0)
		return errno_set_null(ENOENT);

	return nh;
}

struct nexthop *nexthop_l3_next(uint32_t *iter) {
	struct nexthop *nh;
	const void *key;

	if (l3_hash == NULL || rte_hash_iterate(l3_hash, &key, (void **)&nh, iter) < 0)
		return NULL;

	return nh;
}

static struct nexthop *l3_lookup(const struct gr_nexthop_base *base, const void *info) {
	const struct iface *iface = iface_from_id(base->iface_id);
	const struct gr_nexthop_info_l3 *l3 = info;
	uint16_t vrf_id = base->vrf_id;

	if (iface != NULL)
		vrf_id = iface->vrf_id;

	return nexthop_lookup_l3(l3->af, vrf_id, base->iface_id, &l3->addr);
}

static int l3_reconfig(const struct gr_nexthop_config *c) {
	char name[64];
	snprintf(name, sizeof(name), "nexthop-l3-%u", c->max_count);

	struct rte_hash_parameters params = {
		.name = name,
		.socket_id = SOCKET_ID_ANY,
		.key_len = sizeof(struct nexthop_key),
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

	struct rte_hash *tmp = l3_hash;
	l3_hash = h;
	rte_hash_free(tmp);

	return 0;
}

void nexthop_routes_cleanup(struct nexthop *nh, bool notify) {
	const struct nexthop_af_ops *ops;

	if (nh->route_count == 0)
		return;

	for (unsigned i = 0; i < ARRAY_DIM(af_ops); i++) {
		ops = af_ops[i];
		if (ops != NULL)
			ops->cleanup_routes(nh, notify);
	}
}

void nexthop_routes_cleanup_iface(uint16_t iface_id, bool notify) {
	const struct nexthop_af_ops *ops;
	for (unsigned i = 0; i < ARRAY_DIM(af_ops); i++) {
		ops = af_ops[i];
		if (ops != NULL && ops->cleanup_routes_iface != NULL)
			ops->cleanup_routes_iface(iface_id, notify);
	}
}

static void l3_unindex(struct nexthop *nh) {
	if (nh->type == GR_NH_T_L3) {
		struct nexthop_info_l3 *l3 = nexthop_info_l3(nh);

		if (l3->ipv4 != 0 || !rte_ipv6_addr_is_unspec(&l3->ipv6)) {
			struct nexthop_key key;
			set_nexthop_key(&key, l3->af, nh->vrf_id, nh->iface_id, &l3->addr);
			rte_hash_del_key(l3_hash, &key);
		}
	}
}

int nexthop_l3_hold_queue_add(struct nexthop *nh, struct rte_mbuf *m) {
	if (nexthop_l3_hold_queue_full(nh))
		return errno_set(ENOBUFS);

	struct nexthop_info_l3 *l3 = nexthop_info_l3(nh);

	// Copy the hardware originated buffer into the dedicated held packets
	// pool and return the original to its pool. Held packets may sit here
	// for a long time; we don't want to keep RX buffers reserved for that.
	struct rte_mbuf *copy = gr_mbuf_copy_to_pool(m, held_pkts_pool, UINT32_MAX);
	rte_pktmbuf_free(m);
	if (copy == NULL)
		return errno_set(ENOBUFS);

	queue_mbuf_data(copy)->next = NULL;
	if (l3->held_pkts_head == NULL)
		l3->held_pkts_head = copy;
	else
		queue_mbuf_data(l3->held_pkts_tail)->next = copy;
	l3->held_pkts_tail = copy;
	atomic_fetch_add_explicit(&l3->held_pkts, 1, memory_order_relaxed);

	return 0;
}

void nexthop_l3_hold_queue_reset(struct nexthop *nh) {
	struct nexthop_info_l3 *l3 = nexthop_info_l3(nh);
	atomic_store_explicit(&l3->held_pkts, 0, memory_order_relaxed);
	l3->held_pkts_head = NULL;
	l3->held_pkts_tail = NULL;
}

void nexthop_l3_hold_queue_flush(struct nexthop *nh) {
	nexthop_l3_hold_queue_foreach (m, nh)
		rte_pktmbuf_free(m);
	nexthop_l3_hold_queue_reset(nh);
}

void nexthop_l3_hold_queue_resubmit(struct nexthop *nh) {
	nexthop_l3_hold_queue_foreach (m, nh) {
		const struct nexthop_af_ops *ops = nexthop_af_ops_from_mbuf(m);

		gr_assert(ops != NULL);
		if (ops->resubmit(m, nh) < 0)
			rte_pktmbuf_free(m);
	}
	nexthop_l3_hold_queue_reset(nh);
}

void nexthop_l3_neigh_withdraw(struct nexthop *nh) {
	struct nexthop_info_l3 *l3;

	if (nh->type != GR_NH_T_L3)
		return;

	l3 = nexthop_info_l3(nh);
	if (!l3->neigh_announced)
		return;

	l3->neigh_announced = false;
	event_push(GR_EVENT_NEIGH_DEL, nh);
}

void nexthop_l3_neigh_notify(struct nexthop *nh) {
	struct nexthop_info_l3 *l3;

	if (nh->type != GR_NH_T_L3)
		return;

	l3 = nexthop_info_l3(nh);
	if (l3->neigh_flags & GR_NEIGH_F_LOCAL)
		return;

	switch (l3->state) {
	case GR_NH_S_NEW:
	case GR_NH_S_FAILED:
		nexthop_l3_neigh_withdraw(nh);
		break;
	case GR_NH_S_PENDING:
	case GR_NH_S_STALE:
		// The last known MAC address remains valid until all probes have failed.
		if (l3->neigh_announced)
			event_push(GR_EVENT_NEIGH_UPDATE, nh);
		break;
	case GR_NH_S_REACHABLE:
		if (l3->neigh_announced) {
			event_push(GR_EVENT_NEIGH_UPDATE, nh);
		} else {
			l3->neigh_announced = true;
			event_push(GR_EVENT_NEIGH_ADD, nh);
		}
		break;
	}
}

void nexthop_l3_neigh_set(
	struct nexthop *nh,
	const struct rte_ether_addr *mac,
	gr_neigh_flags_t flags
) {
	struct nexthop_info_l3 *l3 = nexthop_info_l3(nh);

	l3->mac = *mac;
	l3->neigh_flags = flags;
	l3->last_reply = clock_ns();
	l3->ucast_probes = 0;
	l3->bcast_probes = 0;
	l3->state = GR_NH_S_REACHABLE;

	nexthop_l3_ageing_update(nh);
	nexthop_l3_neigh_notify(nh);
}

int nexthop_l3_neigh_add(const struct gr_neigh *neigh, bool exist_ok) {
	const struct iface *iface = iface_from_id(neigh->iface_id);
	const struct nexthop_info_l3 *l3;
	struct nexthop *nh;

	if (iface == NULL)
		return -errno;
	if (iface->mode != GR_IFACE_MODE_VRF)
		return errno_set(EMEDIUMTYPE);

	const struct gr_nexthop_base base = {
		.type = GR_NH_T_L3,
		.origin = GR_NH_ORIGIN_LEARN,
		.iface_id = iface->id,
		.vrf_id = iface->vrf_id,
	};
	const struct gr_nexthop_info_l3 info = {
		.af = neigh->af,
		.ipv6 = neigh->ipv6, // ipv6 encompasses ipv4
	};

	nh = nexthop_lookup_l3(neigh->af, iface->vrf_id, iface->id, &neigh->addr);
	if (nh == NULL) {
		nh = nexthop_new(&base, &info);
		if (nh == NULL)
			return -errno;
		// Not in the FIB until add_host_route() succeeds.
		nexthop_info_l3(nh)->snoop_only = true;
	} else {
		l3 = nexthop_info_l3(nh);
		if (l3->neigh_flags & GR_NEIGH_F_LOCAL || nexthop_is_mcast_addr(nh))
			return errno_set(EPERM);
		if (l3->neigh_flags != 0 && !exist_ok)
			return errno_set(EEXIST);
		if (nh->iface_id != iface->id) {
			// Only a learned nexthop can follow its neighbor.
			if (nh->origin != GR_NH_ORIGIN_LEARN)
				return errno_set(EADDRINUSE);
			af_ops[neigh->af]->cleanup_learned(nh);
			if (nexthop_update(nh, &base, &info) < 0)
				return -errno;
			nexthop_info_l3(nh)->snoop_only = true;
		}
	}

	nexthop_l3_neigh_set(nh, &neigh->mac, neigh->flags);
	if (nh->origin == GR_NH_ORIGIN_LEARN)
		af_ops[neigh->af]->add_host_route(nh);

	// Send the packets that were waiting for the address to be resolved.
	nexthop_l3_hold_queue_resubmit(nh);

	return 0;
}

void nexthop_l3_neigh_del(struct nexthop *nh) {
	struct nexthop_info_l3 *l3 = nexthop_info_l3(nh);

	nexthop_l3_neigh_withdraw(nh);
	af_ops[l3->af]->cleanup_learned(nh);

	if (nh->origin == GR_NH_ORIGIN_LEARN && nh->ref_count == 1) {
		nexthop_decref(nh);
		return;
	}

	nexthop_l3_hold_queue_flush(nh);
	memset(&l3->mac, 0, sizeof(l3->mac));
	l3->last_reply = 0;
	l3->last_request = 0;
	l3->ucast_probes = 0;
	l3->bcast_probes = 0;

	if (nh->origin == GR_NH_ORIGIN_LEARN) {
		// Still referenced (e.g. by an external route). Same state as an
		// expired neighbor: the ageing timer destroys the nexthop after its
		// last reference is gone, unless it is resolved again in between.
		l3->neigh_flags = GR_NEIGH_F_LEARN;
		l3->state = GR_NH_S_FAILED;
		l3->failed_since = clock_ns();
		l3->expired = true;
	} else {
		l3->neigh_flags = 0;
		l3->state = GR_NH_S_NEW;
	}
	nexthop_l3_ageing_update(nh);
}

bool nexthop_l3_neigh_keep(struct nexthop *nh) {
	struct nexthop_info_l3 *l3;

	if (nh->type != GR_NH_T_L3 || nh->origin == GR_NH_ORIGIN_LEARN)
		return false;

	l3 = nexthop_info_l3(nh);
	if (!(l3->neigh_flags & (GR_NEIGH_F_STATIC | GR_NEIGH_F_EXTERN)))
		return false;

	if (!nexthop_is_hidden(nh))
		event_push(GR_EVENT_NEXTHOP_DELETE, nh);
	nexthop_id_put(nh);

	nh->origin = GR_NH_ORIGIN_LEARN;
	nexthop_incref(nh);
	l3->flags = 0;
	l3->snoop_only = true;
	af_ops[l3->af]->add_host_route(nh);

	return true;
}

bool nexthop_l3_to_neigh(const struct nexthop *nh, struct gr_neigh *neigh) {
	const struct nexthop_info_l3 *l3;

	if (nh->type != GR_NH_T_L3)
		return false;

	l3 = nexthop_info_l3(nh);
	if (l3->neigh_flags == 0 || l3->neigh_flags & GR_NEIGH_F_LOCAL)
		return false;

	memset(neigh, 0, sizeof(*neigh));
	neigh->iface_id = nh->iface_id;
	neigh->state = l3->state;
	neigh->flags = l3->neigh_flags;
	neigh->af = l3->af;
	neigh->ipv6 = l3->ipv6; // ipv6 encompasses ipv4
	neigh->mac = l3->mac;

	return true;
}

static int neigh_serialize(const void *obj, void **buf) {
	struct gr_neigh *neigh = malloc(sizeof(*neigh));

	if (neigh == NULL)
		return errno_set(ENOMEM);

	if (!nexthop_l3_to_neigh(obj, neigh)) {
		free(neigh);
		return errno_set(EINVAL);
	}
	*buf = neigh;

	return sizeof(*neigh);
}

static bool l3_equal(const struct nexthop *a, const struct nexthop *b) {
	const struct nexthop_info_l3 *l3_a = nexthop_info_l3(a);
	const struct nexthop_info_l3 *l3_b = nexthop_info_l3(b);

	if (l3_a->af != l3_b->af || l3_a->prefixlen != l3_b->prefixlen)
		return false;

	switch (l3_a->af) {
	case GR_AF_IP4:
		return l3_a->ipv4 == l3_b->ipv4;
	case GR_AF_IP6:
		return rte_ipv6_addr_eq(&l3_a->ipv6, &l3_b->ipv6);
	case GR_AF_UNSPEC:
		return true;
	}
	return false;
}

static int
l3_import_info(struct nexthop *nh, const struct gr_nexthop_base *old_base, const void *info) {
	struct nexthop_info_l3 priv = *nexthop_info_l3(nh);
	const struct gr_nexthop_info_l3 *pub = info;
	struct nexthop_key old_key, key;
	bool has_old_addr, has_new_addr;
	bool moved = false;
	int ret;

	priv.flags = pub->flags;
	// Only a neighbor may stay out of the FIB, not a nexthop that took it over.
	if (nh->origin != GR_NH_ORIGIN_LEARN)
		priv.snoop_only = false;

	switch (pub->af) {
	case GR_AF_IP4:
		if (pub->ipv4 == 0)
			return errno_set(EDESTADDRREQ);
		break;
	case GR_AF_IP6:
		if (rte_ipv6_addr_is_unspec(&pub->ipv6))
			return errno_set(EDESTADDRREQ);

		break;
	case GR_AF_UNSPEC:
		if (pub->ipv4 || !rte_ipv6_addr_is_unspec(&pub->ipv6))
			return errno_set(EINVAL);

		priv.flags |= GR_NH_F_LINK;
		break;
	default:
		return errno_set(ENOPROTOOPT);
	}

	// Check that the new address isn't already in use by a different nexthop
	has_new_addr = pub->ipv4 != 0 || !rte_ipv6_addr_is_unspec(&pub->ipv6);
	if (has_new_addr) {
		void *existing;
		set_nexthop_key(&key, pub->af, nh->vrf_id, nh->iface_id, &pub->addr);
		if (rte_hash_lookup_data(l3_hash, &key, &existing) >= 0 && existing != nh)
			return errno_set(EADDRINUSE);
	}

	has_old_addr = priv.ipv4 != 0 || !rte_ipv6_addr_is_unspec(&priv.ipv6);
	if (has_old_addr) {
		set_nexthop_key(
			&old_key, priv.af, old_base->vrf_id, old_base->iface_id, &priv.addr
		);
		moved = old_base->iface_id != nh->iface_id || !has_new_addr
			|| memcmp(&old_key, &key, sizeof(old_key)) != 0;
	}

	if (moved) {
		// What is known about the previous neighbor does not apply to the new one.
		memset(&priv.mac, 0, sizeof(priv.mac));
		priv.state = GR_NH_S_NEW;
		priv.neigh_flags = 0;
		priv.neigh_announced = false;
		priv.last_reply = 0;
		priv.last_request = 0;
		priv.ucast_probes = 0;
		priv.bcast_probes = 0;
	}

	// Copy new fields in the private info section.
	priv.ipv6 = pub->ipv6; // ipv6 encompasses ipv4
	priv.af = pub->af;
	priv.prefixlen = pub->prefixlen;

	if (has_new_addr) {
		// Add new entry in hash table for fast lookup.
		if ((ret = rte_hash_add_key_data(l3_hash, &key, nh)) < 0)
			return errno_set(-ret);
	}

	// Delete old entry only if key has changed.
	if (has_old_addr && (!has_new_addr || memcmp(&old_key, &key, sizeof(old_key)) != 0))
		rte_hash_del_key(l3_hash, &old_key);

	if (moved) {
		struct nexthop old = *nh;
		old.base = *old_base;
		nexthop_l3_neigh_withdraw(&old);
	}

	*nexthop_info_l3(nh) = priv;

	// The held packets were waiting for the previous neighbor.
	if (moved)
		nexthop_l3_hold_queue_flush(nh);

	// Dynamically learned neighbors are the only ones that age out.
	nexthop_l3_ageing_update(nh);

	return 0;
}

static struct gr_nexthop *l3_to_api(const struct nexthop *nh, size_t *len) {
	const struct nexthop_info_l3 *l3_priv = nexthop_info_l3(nh);
	struct gr_nexthop_info_l3 *l3_pub;
	struct gr_nexthop *pub;

	pub = malloc(sizeof(*pub) + sizeof(*l3_pub));
	if (pub == NULL)
		return errno_set_null(ENOMEM);

	pub->base = nh->base;
	l3_pub = (struct gr_nexthop_info_l3 *)pub->info;
	*l3_pub = l3_priv->base;

	*len = sizeof(*pub) + sizeof(*l3_pub);

	return pub;
}

static void l3_free(struct nexthop *nh) {
	struct nexthop_info_l3 *l3 = nexthop_info_l3(nh);

	if (l3->ageing_ev != NULL)
		event_free(l3->ageing_ev);
	nexthop_l3_hold_queue_flush(nh);
}

static struct nexthop_type_ops l3_nh_ops = {
	.reconfig = l3_reconfig,
	.lookup = l3_lookup,
	.unindex = l3_unindex,
	.free = l3_free,
	.equal = l3_equal,
	.import_info = l3_import_info,
	.to_api = l3_to_api,
};

// Compute the time at which a reachable neighbor becomes stale.
//
// Multiply the lifetime by a random factor between 0.5 and 1.5 to avoid probing
// all neighbors at the same time (RFC 4861, section 6.3.2). The factor changes
// after every reply but it must be the same when called again in between.
static gr_clock_ns_t l3_stale_deadline(const struct nexthop *nh) {
	gr_clock_ns_t lifetime = nh_conf.lifetime_reachable_sec * GR_NS_PER_S;
	const struct nexthop_info_l3 *l3 = nexthop_info_l3(nh);
	uint32_t rand = rte_hash_crc_8byte(l3->last_reply, (uintptr_t)nh);

	return l3->last_reply + lifetime / 2 + (lifetime / 1024) * (rand % 1024);
}

static bool l3_age(struct nexthop *nh) {
	const struct iface *vrf = iface_from_id(nh->vrf_id);
	struct nexthop_info_l3 *l3 = nexthop_info_l3(nh);
	const struct nexthop_af_ops *ops;
	gr_clock_ns_t now = clock_ns();
	unsigned probes, max_probes;

	ops = af_ops[l3->af];
	max_probes = nh_conf.max_ucast_probes + nh_conf.max_bcast_probes;
	probes = l3->ucast_probes + l3->bcast_probes;

	switch (l3->state) {
	case GR_NH_S_NEW:
		break;
	case GR_NH_S_PENDING:
	case GR_NH_S_STALE:
		if (probes >= max_probes) {
			LOG_RATELIMIT(
				DEBUG,
				neigh_unresponsive,
				ADDR_F " vrf=%s failed_probes=%u held_pkts=%u: %s -> failed",
				ADDR_W(l3->af),
				&l3->addr,
				vrf ? vrf->name : "?",
				probes,
				atomic_load_explicit(&l3->held_pkts, memory_order_relaxed),
				gr_nh_state_name(l3->state)
			);
			l3->state = GR_NH_S_FAILED;
			l3->failed_since = now;
			l3->expired = false;
			nexthop_l3_hold_queue_flush(nh);
			nexthop_l3_neigh_notify(nh);
		} else {
			uint8_t ucast_probes = l3->ucast_probes;
			uint8_t bcast_probes = l3->bcast_probes;

			if (ops->solicit(nh) < 0) {
				if (errno == ENOBUFS || errno == ENOMEM) {
					// The neighbor is not to blame for a probe that
					// was never sent. Try again in one second.
					l3->ucast_probes = ucast_probes;
					l3->bcast_probes = bcast_probes;
				}
				LOG_RATELIMIT(
					ERR,
					solicit_failed,
					ADDR_F " vrf=%s solicit failed: %s",
					ADDR_W(l3->af),
					&l3->addr,
					vrf ? vrf->name : "?",
					strerror(errno)
				);
			}
		}
		break;
	case GR_NH_S_REACHABLE:
		if (now >= l3_stale_deadline(nh))
			l3->state = GR_NH_S_STALE;
		break;
	case GR_NH_S_FAILED:
		return (now - l3->failed_since) / GR_NS_PER_S > nh_conf.lifetime_unreachable_sec;
	}
	return false;
}

// Compute the absolute deadline of the next ageing check of a learned neighbor.
// Returns 0 if the nexthop does not need to be checked again.
static gr_clock_ns_t l3_ageing_deadline(const struct nexthop *nh) {
	const struct nexthop_info_l3 *l3 = nexthop_info_l3(nh);

	switch (l3->state) {
	case GR_NH_S_NEW:
		return 0;
	case GR_NH_S_PENDING:
	case GR_NH_S_STALE:
		// Send one probe per second.
		return clock_ns() + GR_NS_PER_S;
	case GR_NH_S_REACHABLE:
		return l3_stale_deadline(nh);
	case GR_NH_S_FAILED:
		// l3_age() compares whole seconds. Fire at the first second where the
		// age is greater than the lifetime.
		return l3->failed_since + GR_NS_PER_S
			+ nh_conf.lifetime_unreachable_sec * GR_NS_PER_S;
	}

	return 0;
}

static void l3_ageing_cb(evutil_socket_t, short /*what*/, void *priv) {
	struct nexthop *nh = priv;
	struct nexthop_info_l3 *l3 = nexthop_info_l3(nh);

	l3->ageing_state = GR_NH_S_NEW;

	if (l3_age(nh)) {
		if (nh->origin != GR_NH_ORIGIN_LEARN) {
			// Only the neighbor is gone. It will be resolved again when
			// there is traffic for this nexthop.
			nexthop_l3_neigh_del(nh);
			return;
		}
		if (!l3->expired) {
			const struct nexthop_af_ops *ops = nexthop_af_ops_from_nh(nh);
			ops->cleanup_learned(nh);
			l3->expired = true;
		}
		if (nh->ref_count == 1) {
			nexthop_decref(nh);
			return;
		}
		// Still referenced (e.g. by an external route): keep the timer
		// alive and retry until the last reference is gone.
	}

	nexthop_l3_ageing_update(nh);
}

static void l3_ageing_arm(struct nexthop *nh, bool force) {
	struct nexthop_info_l3 *l3 = nexthop_info_l3(nh);
	gr_clock_ns_t deadline, delay, now;
	struct timeval tv;

	if (!(l3->neigh_flags & GR_NEIGH_F_LEARN)) {
		// Not (or no longer) dynamically learned: stop ageing.
		if (l3->ageing_ev != NULL) {
			event_free(l3->ageing_ev);
			l3->ageing_ev = NULL;
		}
		l3->ageing_state = GR_NH_S_NEW;
		return;
	}

	deadline = l3_ageing_deadline(nh);
	if (deadline == 0) {
		if (l3->ageing_state != GR_NH_S_NEW) {
			event_del(l3->ageing_ev);
			l3->ageing_state = GR_NH_S_NEW;
		}
		return;
	}

	if (!force && l3->ageing_state == l3->state) {
		// The pending timer computes the next deadline when it fires. A
		// reply may have moved it earlier because of the random factor, but
		// the timer cannot fire later than the maximum lifetime.
		return;
	}

	if (l3->ageing_ev == NULL) {
		l3->ageing_ev = event_new(ev_base, -1, EV_FINALIZE, l3_ageing_cb, nh);
		if (l3->ageing_ev == NULL) {
			LOG_RATELIMIT(CRIT, ageing_timer_failed, "event_new() failed");
			return;
		}
	} else if (l3->ageing_state != GR_NH_S_NEW) {
		event_del(l3->ageing_ev);
		l3->ageing_state = GR_NH_S_NEW;
	}

	now = clock_ns();
	// Never fire immediately: a deadline in the past is a failed retry, check
	// again in one second.
	if (deadline <= now)
		deadline = now + GR_NS_PER_S;

	delay = deadline - now;
	// Round up: firing before the deadline would not age the nexthop.
	tv.tv_sec = delay / GR_NS_PER_S;
	tv.tv_usec = (delay % GR_NS_PER_S + GR_NS_PER_US - 1) / GR_NS_PER_US;
	if (tv.tv_usec >= 1000000) {
		tv.tv_usec -= 1000000;
		tv.tv_sec++;
	}
	if (event_add(l3->ageing_ev, &tv) < 0) {
		LOG_RATELIMIT(CRIT, ageing_timer_failed, "event_add() failed");
		return;
	}
	l3->ageing_state = l3->state;
}

void nexthop_l3_ageing_update(struct nexthop *nh) {
	l3_ageing_arm(nh, false);
}

static void l3_ageing_stop_all(void) {
	struct nexthop_info_l3 *l3;
	struct nexthop *nh;
	uint32_t next = 0;
	const void *key;

	if (l3_hash == NULL)
		return;

	while (rte_hash_iterate(l3_hash, &key, (void **)&nh, &next) >= 0) {
		l3 = nexthop_info_l3(nh);
		if (l3->ageing_ev != NULL) {
			event_free(l3->ageing_ev);
			l3->ageing_ev = NULL;
			l3->ageing_state = GR_NH_S_NEW;
		}
	}
}

void nexthop_l3_ageing_rearm_all(void) {
	struct nexthop *nh;
	uint32_t next = 0;
	const void *key;

	if (l3_hash == NULL)
		return;

	while (rte_hash_iterate(l3_hash, &key, (void **)&nh, &next) >= 0) {
		l3_ageing_arm(nh, true);
	}
}

static void l3_iface_reconfig(uint32_t /*ev_type*/, const void *data) {
	const struct iface *iface = data;
	struct nexthop_info_l3 *l3;
	struct nexthop *nh;
	uint32_t iter = 0;

	// Neighbors belong to the VRF of their interface. Forget them when it
	// changes or when the interface is attached to a bridge.
	while ((nh = nexthop_l3_next(&iter)) != NULL) {
		if (nh->iface_id != iface->id)
			continue;
		if (nh->vrf_id == iface->vrf_id && iface->mode == GR_IFACE_MODE_VRF)
			continue;
		l3 = nexthop_info_l3(nh);
		if (l3->neigh_flags != 0 && !(l3->neigh_flags & GR_NEIGH_F_LOCAL))
			nexthop_l3_neigh_del(nh);
	}
}

static void l3_init(struct event_base *base) {
	ev_base = base;
	held_pkts_pool = gr_pktmbuf_pool_get(SOCKET_ID_ANY, gr_config.max_held_packets);
	if (held_pkts_pool == NULL)
		ABORT("gr_pktmbuf_pool_get(held_pkts): %s", strerror(errno));
}

static void l3_fini(struct event_base *) {
	l3_ageing_stop_all();
	rte_hash_free(l3_hash);
	gr_pktmbuf_pool_release(held_pkts_pool, gr_config.max_held_packets);
}

static struct module module = {
	.name = "l3_nexthop",
	.depends_on = "nexthop,mempool",
	.init = l3_init,
	.fini = l3_fini,
};

RTE_INIT(init) {
	event_serializer(GR_EVENT_NEIGH_ADD, neigh_serialize);
	event_serializer(GR_EVENT_NEIGH_DEL, neigh_serialize);
	event_serializer(GR_EVENT_NEIGH_UPDATE, neigh_serialize);
	event_subscribe(GR_EVENT_IFACE_POST_RECONFIG, l3_iface_reconfig);
	module_register(&module);
	nexthop_type_ops_register(GR_NH_T_L3, &l3_nh_ops);
}
