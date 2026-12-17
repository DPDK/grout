// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Robin Jarry

#include "config.h"
#include "event.h"
#include "iface.h"
#include "ip4.h"
#include "log.h"
#include "metrics.h"
#include "module.h"
#include "rcu.h"
#include "vec.h"
#include "vrf.h"

#include <gr_assert.h>
#include <gr_infra.h>
#include <gr_ip4.h>
#include <gr_net_types.h>

#include <rte_errno.h>
#include <rte_fib.h>
#include <rte_rib.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

LOG_TYPE("route");

static uint32_t (*route_counts)[UINT_NUM_VALUES(gr_nh_origin_t)];
static uint64_t (*route_prefixlens)[RTE_FIB_MAXDEPTH + 1];
static uint32_t max_routes_default;

// Derive num_tbl8 from max_routes for IPv4 DIR24_8.
// Only prefixes longer than /24 consume tbl8 groups. In real-world BGP
// tables, less than 0.1% of prefixes are longer than /24. A ratio of
// 1/500 with a minimum of 256 provides ample headroom.
static inline uint32_t fib4_auto_tbl8(uint32_t max_routes) {
	uint32_t n = max_routes / 500;
	return n < 256 ? 256 : n;
}

static inline uint32_t fib4_get_max_routes(const struct iface *vrf) {
	return iface_info_vrf(vrf)->ipv4.max_routes;
}

static inline uint32_t fib4_get_num_tbl8(const struct iface *vrf) {
	return iface_info_vrf(vrf)->ipv4.num_tbl8;
}

// A PCTRIE FIB has no tbl8.
static inline bool fib4_has_tbl8(void) {
	return strcmp(gr_config.fib4_algorithm, "PCTRIE") != 0;
}

// Fill in the values that a FIB configuration leaves unset. A number of tbl8
// is refused for a FIB that has none.
static int fib4_conf_defaults(struct gr_iface_info_vrf_fib *conf) {
	if (!conf->max_routes)
		conf->max_routes = max_routes_default;
	if (!fib4_has_tbl8())
		return conf->num_tbl8 ? errno_set(ENOTSUP) : 0;
	if (!conf->num_tbl8)
		conf->num_tbl8 = fib4_auto_tbl8(conf->max_routes);
	return 0;
}

static struct rte_fib *get_fib(uint16_t vrf_id) {
	struct iface *iface = get_vrf_iface(vrf_id);
	if (iface == NULL)
		return NULL;

	struct rte_fib *fib = iface_info_vrf(iface)->fib4;
	if (fib == NULL)
		return errno_set_null(ENONET);

	return fib;
}

static struct rte_fib *create_fib(const struct iface *vrf) {
	struct rte_fib_conf conf = {
		.default_nh = 0,
		.max_routes = fib4_get_max_routes(vrf),
		.rib_ext_sz = sizeof(gr_nh_origin_t),
	};
	if (strcmp(gr_config.fib4_algorithm, "DUMMY") == 0) {
		conf.type = RTE_FIB_DUMMY;
	} else if (strcmp(gr_config.fib4_algorithm, "PCTRIE") == 0) {
#ifdef HAVE_RTE_FIB_PCTRIE
		// zeroes: no limit of memory and the default root
		conf.type = RTE_FIB_PCTRIE;
		conf.pctrie = (struct rte_fib_pctrie_conf) {0};
#else
		return errno_set_null(ENOTSUP);
#endif
	} else {
		conf.type = RTE_FIB_DIR24_8;
		conf.dir24_8.nh_sz = RTE_FIB_DIR24_8_8B;
		conf.dir24_8.num_tbl8 = fib4_get_num_tbl8(vrf);
	}
	struct rte_fib *fib;
	static unsigned seq;
	char name[16];
	int ret;

	snprintf(name, sizeof(name), "fib4_%x-%x", vrf->id, seq++);
	fib = rte_fib_create(name, SOCKET_ID_ANY, &conf);
	if (fib == NULL)
		return errno_set_null(rte_errno);

	if (conf.type != RTE_FIB_DUMMY) {
		struct rte_fib_rcu_config rcu_config = {
			.v = gr_datapath_rcu(), .mode = RTE_FIB_QSBR_MODE_DQ
		};
		ret = rte_fib_rcu_qsbr_add(fib, &rcu_config);
		if (ret < 0) {
			rte_fib_free(fib);
			return errno_set_null(-ret);
		}
	}

	return fib;
}

static int fib4_init(struct iface *vrf) {
	struct gr_iface_info_vrf_fib *conf = &iface_info_vrf(vrf)->ipv4;
	struct rte_fib *fib;

	if (fib4_conf_defaults(conf) < 0)
		return -errno;

	if (fib4_has_tbl8()) {
		LOG(INFO,
		    "creating IPv4 FIB for VRF %s(%u) algorithm=%s max_routes=%u num_tbl8=%u",
		    vrf->name,
		    vrf->id,
		    gr_config.fib4_algorithm,
		    conf->max_routes,
		    conf->num_tbl8);
	} else {
		LOG(INFO,
		    "creating IPv4 FIB for VRF %s(%u) algorithm=%s max_routes=%u",
		    vrf->name,
		    vrf->id,
		    gr_config.fib4_algorithm,
		    conf->max_routes);
	}

	fib = create_fib(vrf);
	if (fib == NULL)
		return errno_log(errno, "create_fib");

	iface_info_vrf(vrf)->fib4 = fib;
	return 0;
}

static inline uintptr_t nh_ptr_to_id(const struct nexthop *nh) {
	uintptr_t id = (uintptr_t)nh;

	// rte_fib stores the nexthop ID on 8 bytes minus one bit which is used
	// to store metadata about the routing table.
	//
	// Address mappings in userspace are guaranteed on x86_64 and aarch64
	// to use at most 47 bits, leaving at least 17 bits of headroom filled
	// with zeroes.
	//
	// rte_fib_add already checks that the nexthop value does not exceed the
	// maximum allowed value. For clarity, we explicitly fail if the MSB is
	// not zero.
	if (id & GR_BIT64(63))
		ABORT("MSB is not 0, martian architecture?");

	return id;
}

static inline struct nexthop *nh_id_to_ptr(uintptr_t id) {
	return (struct nexthop *)id;
}

const struct nexthop *fib4_lookup(uint16_t vrf_id, ip4_addr_t ip, uint32_t flow_id) {
	uint32_t host_order_ip = rte_be_to_cpu_32(ip);
	struct rte_fib *fib = get_fib(vrf_id);
	uintptr_t nh_id;

	if (fib == NULL)
		return NULL;

	rte_fib_lookup_bulk(fib, &host_order_ip, &nh_id, 1);
	if (nh_id == 0)
		return errno_set_null(EHOSTUNREACH);

	const struct nexthop *nh = nh_id_to_ptr(nh_id);
	if (nh->type == GR_NH_T_GROUP) {
		nh = nexthop_group_get_nh(nexthop_info_group(nh), flow_id);
		if (unlikely(nh == NULL))
			return errno_set_null(ENONET);
	}

	return nh;
}

struct nexthop *rib4_lookup(uint16_t vrf_id, ip4_addr_t ip) {
	struct rte_fib *fib = get_fib(vrf_id);
	struct rte_rib_node *rn;
	struct rte_rib *rib;
	uintptr_t nh_id;

	if (fib == NULL)
		return NULL;

	rib = rte_fib_get_rib(fib);
	rn = rte_rib_lookup(rib, rte_be_to_cpu_32(ip));
	if (rn == NULL)
		return errno_set_null(ENETUNREACH);

	rte_rib_get_nh(rn, &nh_id);
	return nh_id_to_ptr(nh_id);
}

struct nexthop *rib4_lookup_exact(uint16_t vrf_id, ip4_addr_t ip, uint8_t prefixlen) {
	struct rte_fib *fib = get_fib(vrf_id);
	struct rte_rib_node *rn;
	struct rte_rib *rib;
	uintptr_t nh_id;

	if (fib == NULL)
		return NULL;

	rib = rte_fib_get_rib(fib);
	rn = rte_rib_lookup_exact(rib, rte_be_to_cpu_32(ip), prefixlen);
	if (rn == NULL)
		return errno_set_null(ENETUNREACH);

	rte_rib_get_nh(rn, &nh_id);
	return nh_id_to_ptr(nh_id);
}

static bool is_addr_owned_route(uint16_t vrf_id, ip4_addr_t ip, uint8_t prefixlen) {
	struct rte_fib *fib = get_fib(vrf_id);
	struct rte_rib_node *rn;
	struct rte_rib *rib;
	gr_nh_origin_t *o;
	uintptr_t nh_id;

	if (fib == NULL)
		return false;

	rib = rte_fib_get_rib(fib);
	rn = rte_rib_lookup_exact(rib, rte_be_to_cpu_32(ip), prefixlen);
	if (rn == NULL)
		return false;

	o = rte_rib_get_ext(rn);
	if (*o != GR_NH_ORIGIN_LINK && *o != GR_NH_ORIGIN_INTERNAL)
		return false;

	rte_rib_get_nh(rn, &nh_id);
	return nexthop_is_iface_addr(nh_id_to_ptr(nh_id));
}

static int
rib4_check_origin(uint16_t vrf_id, ip4_addr_t ip, uint8_t prefixlen, gr_nh_origin_t expected) {
	struct rte_fib *fib = get_fib(vrf_id);
	struct rte_rib_node *rn;
	struct rte_rib *rib;
	gr_nh_origin_t *o;

	if (expected == GR_NH_ORIGIN_UNSPEC)
		return 0;

	if (fib == NULL)
		return -errno;

	rib = rte_fib_get_rib(fib);
	rn = rte_rib_lookup_exact(rib, rte_be_to_cpu_32(ip), prefixlen);
	if (rn == NULL)
		return 0;

	o = rte_rib_get_ext(rn);
	if (*o != expected)
		return errno_set(EPERM);

	return 0;
}

struct route4_event {
	struct ip4_net dest;
	uint16_t vrf_id;
	gr_nh_origin_t origin;
	const struct nexthop *nh;
};

static int rib4_insert_or_replace(
	uint16_t vrf_id,
	ip4_addr_t ip,
	uint8_t prefixlen,
	gr_nh_origin_t origin,
	struct nexthop *nh,
	bool replace
) {
	struct rte_fib *fib = get_fib(vrf_id);
	struct nexthop *existing = NULL;
	struct rte_rib_node *rn;
	struct rte_rib *rib;
	gr_nh_origin_t *o;
	int ret;

	if (fib == NULL)
		return -errno;

	if (!nexthop_origin_valid(origin))
		return errno_set(EPFNOSUPPORT);

	rib = rte_fib_get_rib(fib);

	if ((rn = rte_rib_lookup_exact(rib, rte_be_to_cpu_32(ip), prefixlen)) != NULL) {
		uintptr_t nh_id;
		rte_rib_get_nh(rn, &nh_id);
		existing = nh_id_to_ptr(nh_id);
		if (!replace)
			return errno_set(nexthop_equal(nh, existing) ? EEXIST : EBUSY);
		o = rte_rib_get_ext(rn);
		if (*o != origin && (*o == GR_NH_ORIGIN_STATIC || *o == GR_NH_ORIGIN_LINK))
			return errno_set(EPERM);
	}

	if ((ret = rte_fib_add(fib, rte_be_to_cpu_32(ip), prefixlen, nh_ptr_to_id(nh))) < 0)
		return errno_set(-ret);

	rn = rte_rib_lookup_exact(rib, rte_be_to_cpu_32(ip), prefixlen);
	o = rte_rib_get_ext(rn);
	if (existing) {
		gr_assert(route_counts[vrf_id][*o] > 0);
		route_counts[vrf_id][*o]--;
		gr_assert(route_prefixlens[vrf_id][prefixlen] > 0);
		route_prefixlens[vrf_id][prefixlen]--;
	}
	*o = origin;
	route_counts[vrf_id][origin]++;
	route_prefixlens[vrf_id][prefixlen]++;

	if (origin != GR_NH_ORIGIN_INTERNAL) {
		event_push(
			GR_EVENT_IP_ROUTE_ADD,
			&(const struct route4_event) {
				.dest = {ip, prefixlen},
				.vrf_id = vrf_id,
				.origin = origin,
				.nh = nh,
			}
		);
	}

	nexthop_route_incref(nh);
	if (existing)
		nexthop_route_decref(existing);

	return 0;
}

int rib4_insert(
	uint16_t vrf_id,
	ip4_addr_t ip,
	uint8_t prefixlen,
	gr_nh_origin_t origin,
	struct nexthop *nh
) {
	return rib4_insert_or_replace(vrf_id, ip, prefixlen, origin, nh, false);
}

int rib4_delete(
	uint16_t vrf_id,
	ip4_addr_t ip,
	uint8_t prefixlen,
	gr_nh_type_t nh_type,
	bool notify
) {
	struct rte_fib *fib = get_fib(vrf_id);
	gr_nh_origin_t *o, origin;
	struct rte_rib_node *rn;
	struct rte_rib *rib;
	struct nexthop *nh;
	uintptr_t nh_id;
	int ret;

	if (fib == NULL)
		return -errno;

	LOG(DEBUG, "VRF %u: " IP4_F "/%hhu", vrf_id, &ip, prefixlen);
	rib = rte_fib_get_rib(fib);
	rn = rte_rib_lookup_exact(rib, rte_be_to_cpu_32(ip), prefixlen);
	if (rn == NULL)
		return errno_set(ENOENT);

	o = rte_rib_get_ext(rn);
	origin = *o;
	rte_rib_get_nh(rn, &nh_id);
	nh = nh_id_to_ptr(nh_id);
	if (nh->type != nh_type)
		return errno_set(EINVAL);

	if ((ret = rte_fib_delete(fib, rte_be_to_cpu_32(ip), prefixlen)) < 0)
		return errno_set(-ret);

	if (origin != GR_NH_ORIGIN_INTERNAL && notify) {
		event_push(
			GR_EVENT_IP_ROUTE_DEL,
			&(const struct route4_event) {
				.dest = {ip, prefixlen},
				.vrf_id = vrf_id,
				.origin = origin,
				.nh = nh,
			}
		);
	}

	gr_assert(route_counts[vrf_id][origin] > 0);
	route_counts[vrf_id][origin]--;
	gr_assert(route_prefixlens[vrf_id][prefixlen] > 0);
	route_prefixlens[vrf_id][prefixlen]--;

	nexthop_route_decref(nh);

	return 0;
}

static struct api_out route4_add(const void *request, struct api_ctx *) {
	const struct gr_ip4_route_add_req *req = request;
	bool created = false;
	struct nexthop *nh;
	int ret;

	if (req->origin == GR_NH_ORIGIN_INTERNAL || req->origin == GR_NH_ORIGIN_UNSPEC)
		return api_out(EINVAL, 0, NULL);

	// Address-owned connected routes are authoritative. During control-plane
	// replay, a routing protocol can transiently offer the same prefix before
	// Zebra has reconciled the interface address. Refuse to replace the
	// connected route: accepting the add would let the later protocol
	// withdrawal remove the only route while leaving the address configured.
	if (is_addr_owned_route(req->vrf_id, req->dest.ip, req->dest.prefixlen))
		return api_out(EBUSY, 0, NULL);

	if (req->nh_id != GR_NH_ID_UNSET) {
		nh = nexthop_lookup_id(req->nh_id);
		if (nh == NULL)
			return api_out(ENOENT, 0, NULL);
	} else {
		nh = nexthop_lookup_l3(GR_AF_IP4, req->vrf_id, GR_IFACE_ID_UNDEF, &req->nh);
		if (nh == NULL) {
			// ensure route gateway is reachable
			if ((nh = rib4_lookup(req->vrf_id, req->nh)) == NULL)
				return api_out(EHOSTUNREACH, 0, NULL);
		}

		// if the route gateway is reachable via a prefix route,
		// create a new unresolved nexthop
		if (nh->type != GR_NH_T_L3 || nexthop_info_l3(nh)->ipv4 != req->nh) {
			nh = nexthop_new(
				&(struct gr_nexthop_base) {
					.type = GR_NH_T_L3,
					.iface_id = nh->iface_id,
					.vrf_id = req->vrf_id,
					.origin = req->origin,
				},
				&(struct gr_nexthop_info_l3) {
					.af = GR_AF_IP4,
					.ipv4 = req->nh,
				}
			);
			if (nh == NULL)
				return api_out(errno, 0, NULL);
			created = true;
		}
	}

	// if route insert fails, the created nexthop will be freed
	ret = rib4_insert_or_replace(
		req->vrf_id, req->dest.ip, req->dest.prefixlen, req->origin, nh, req->exist_ok
	);
	if (ret < 0 && created)
		nexthop_decref(nh);

	return api_out(-ret, 0, NULL);
}

static struct api_out route4_del(const void *request, struct api_ctx *) {
	const struct gr_ip4_route_del_req *req = request;
	struct nexthop *nh = NULL;
	int ret;

	if (is_addr_owned_route(req->vrf_id, req->dest.ip, req->dest.prefixlen))
		return api_out(EBUSY, 0, NULL);
	ret = rib4_check_origin(req->vrf_id, req->dest.ip, req->dest.prefixlen, req->origin);
	if (ret < 0)
		return api_out(-ret, 0, NULL);
	nh = rib4_lookup_exact(req->vrf_id, req->dest.ip, req->dest.prefixlen);
	if (nh == NULL)
		nh = rib4_lookup(req->vrf_id, req->dest.ip);
	ret = rib4_delete(
		req->vrf_id, req->dest.ip, req->dest.prefixlen, nh ? nh->type : GR_NH_T_L3, true
	);
	if ((ret == -ENOENT || ret == -ENONET) && req->missing_ok)
		ret = 0;

	return api_out(-ret, 0, NULL);
}

static struct api_out route4_get(const void *request, struct api_ctx *) {
	const struct gr_ip4_route_get_req *req = request;
	const struct nexthop *nh = NULL;
	struct gr_nexthop *pub = NULL;
	size_t len;

	nh = rib4_lookup(req->vrf_id, req->dest);
	if (nh == NULL)
		return api_out(ENETUNREACH, 0, NULL);

	pub = nexthop_to_api(nh, &len);
	if (pub == NULL)
		return api_out(errno, 0, NULL);

	return api_out(0, len, pub);
}

static int rib4_iter_route(struct rte_rib_node *rn, uint16_t vrf_id, struct rib4_iterator *iter) {
	gr_nh_origin_t *origin;
	uint8_t prefixlen;
	uintptr_t nh_id;
	uint32_t ip;
	int ret;

	origin = rte_rib_get_ext(rn);
	if (iter->skip_internal && *origin == GR_NH_ORIGIN_INTERNAL)
		return 0;

	if (iter->max_count != 0 && iter->count >= iter->max_count)
		return errno_set(EXFULL);

	rte_rib_get_ip(rn, &ip);
	rte_rib_get_depth(rn, &prefixlen);
	rte_rib_get_nh(rn, &nh_id);

	ret = iter->cb(
		vrf_id, rte_cpu_to_be_32(ip), prefixlen, *origin, nh_id_to_ptr(nh_id), iter->priv
	);
	if (ret < 0)
		return ret;

	iter->count++;

	return 0;
}

static int rib4_iter_vrf(struct rte_rib *rib, uint16_t vrf_id, struct rib4_iterator *iter) {
	struct rte_rib_node *rn;

	rn = NULL;
	while ((rn = rte_rib_get_nxt(rib, 0, 0, rn, RTE_RIB_GET_NXT_ALL)) != NULL) {
		if (rib4_iter_route(rn, vrf_id, iter) < 0)
			return -errno;
	}

	// check if there is a default route configured
	if ((rn = rte_rib_lookup_exact(rib, 0, 0)) != NULL) {
		if (rib4_iter_route(rn, vrf_id, iter) < 0)
			return -errno;
	}

	return 0;
}

int rib4_iter(uint16_t vrf_id, struct rib4_iterator *iter) {
	for (uint16_t v = 0; v < gr_config.max_ifaces; v++) {
		if (v != vrf_id && vrf_id != GR_VRF_ID_UNDEF)
			continue;
		struct iface *iface = get_vrf_iface(v);
		if (iface == NULL)
			continue;
		struct rte_fib *fib = iface_info_vrf(iface)->fib4;
		if (fib == NULL)
			continue;
		if (rib4_iter_vrf(rte_fib_get_rib(fib), v, iter) < 0)
			return -errno;
	}
	return 0;
}

static int route4_send(
	uint16_t vrf_id,
	ip4_addr_t ip,
	uint8_t depth,
	gr_nh_origin_t origin,
	const struct nexthop *nh,
	void *priv
) {
	struct api_ctx *ctx = priv;
	struct gr_nexthop *pub;
	struct gr_ip4_route *r;
	size_t nh_len, len;

	pub = nexthop_to_api(nh, &nh_len);
	if (pub == NULL)
		return -errno;

	len = sizeof(*r) - sizeof(r->nh) + nh_len;
	r = malloc(len);
	if (r == NULL) {
		free(pub);
		return -ENOMEM;
	}
	r->vrf_id = vrf_id;
	r->dest.ip = ip;
	r->dest.prefixlen = depth;
	r->origin = origin;
	memcpy(&r->nh, pub, nh_len);
	free(pub);
	api_send(ctx, len, r);
	free(r);

	return 0;
}

static struct api_out route4_list(const void *request, struct api_ctx *ctx) {
	const struct gr_ip4_route_list_req *req = request;
	struct rib4_iterator iter = {
		.max_count = req->max_count,
		.skip_internal = true,
		.cb = route4_send,
		.priv = ctx,
	};
	int ret = rib4_iter(req->vrf_id, &iter);
	return api_out(-ret, 0, NULL);
}

struct rib4_cleanup_entry {
	uint16_t vrf_id;
	ip4_addr_t ip;
	uint8_t depth;
	gr_nh_type_t type;
};

struct rib4_cleanup_ctx {
	const struct nexthop *nh;
	uint16_t iface_id;
	bool iface_removed;
	bool internal_only;
	vec struct rib4_cleanup_entry *entries;
};

static int rib4_cleanup_cb(
	uint16_t vrf_id,
	ip4_addr_t ip,
	uint8_t depth,
	gr_nh_origin_t origin,
	const struct nexthop *nh,
	void *priv
) {
	struct rib4_cleanup_ctx *ctx = priv;
	bool match;

	if (ctx->iface_removed) {
		match = nh->iface_id == ctx->iface_id && !nexthop_is_iface_addr(nh);
	} else if (ctx->iface_id != GR_IFACE_ID_UNDEF) {
		// Routes installed by a routing daemon are left to their owner.
		match = nh->iface_id == ctx->iface_id && origin <= GR_NH_ORIGIN_STATIC;
	} else {
		match = ctx->nh == NULL || nh == ctx->nh;
	}
	if (ctx->internal_only)
		match = match && origin == GR_NH_ORIGIN_INTERNAL && depth == 32;

	if (match) {
		struct rib4_cleanup_entry entry = {
			.vrf_id = vrf_id,
			.ip = ip,
			.depth = depth,
			.type = nh->type,
		};
		vec_add(ctx->entries, entry);
	}
	return 0;
}

static void rib4_cleanup_run(struct rib4_cleanup_ctx *ctx, bool notify) {
	struct rib4_iterator iter = {
		.max_count = 0,
		.skip_internal = false,
		.cb = rib4_cleanup_cb,
		.priv = ctx,
	};
	rib4_iter(GR_VRF_ID_UNDEF, &iter);
	vec_foreach_ref (struct rib4_cleanup_entry *r, ctx->entries)
		rib4_delete(r->vrf_id, r->ip, r->depth, r->type, notify);
	vec_free(ctx->entries);
}

// L3 nexthops own an implicit /32 route whose destination is the nexthop
// address itself. There is no need to look for it in the whole RIB.
//
// Beware: deleting that route drops a reference and may destroy the nexthop.
static bool rib4_delete_host_route(struct nexthop *nh, bool internal_only, bool notify) {
	struct rte_fib *fib = get_fib(nh->vrf_id);
	const struct nexthop_info_l3 *l3;
	struct rte_rib_node *rn;
	uintptr_t nh_id;
	ip4_addr_t ip;

	if (nh->type != GR_NH_T_L3 || fib == NULL)
		return false;

	l3 = nexthop_info_l3(nh);
	if (l3->af != GR_AF_IP4)
		return false;

	ip = l3->ipv4;
	rn = rte_rib_lookup_exact(rte_fib_get_rib(fib), rte_be_to_cpu_32(ip), 32);
	if (rn == NULL)
		return false;

	// The /32 may have been installed by someone else for another nexthop.
	// Only an exact match is known to be ours.
	rte_rib_get_nh(rn, &nh_id);
	if (nh_id_to_ptr(nh_id) != nh)
		return false;

	if (internal_only && *(gr_nh_origin_t *)rte_rib_get_ext(rn) != GR_NH_ORIGIN_INTERNAL)
		return false;

	return rib4_delete(nh->vrf_id, ip, 32, nh->type, notify) == 0;
}

static void rib4_cleanup_nh(struct nexthop *nh, bool internal_only, bool notify) {
	uint32_t remaining = nh->route_count;

	// Sample route_count before: nh may be freed by the deletion below.
	if (rib4_delete_host_route(nh, internal_only, notify))
		remaining--;
	if (remaining == 0)
		return;

	struct rib4_cleanup_ctx ctx = {
		.nh = nh,
		.iface_id = GR_IFACE_ID_UNDEF,
		.internal_only = internal_only,
	};
	rib4_cleanup_run(&ctx, notify);
}

void rib4_cleanup(struct nexthop *nh, bool notify) {
	rib4_cleanup_nh(nh, false, notify);
}

void rib4_cleanup_learned(struct nexthop *nh) {
	rib4_cleanup_nh(nh, true, false);
}

void rib4_cleanup_iface(uint16_t iface_id, bool notify) {
	struct rib4_cleanup_ctx ctx = {
		.nh = NULL,
		.iface_id = iface_id,
		.entries = NULL,
	};
	rib4_cleanup_run(&ctx, notify);
}

void rib4_cleanup_iface_nexthops(uint16_t iface_id, bool notify) {
	struct rib4_cleanup_ctx ctx = {
		.iface_id = iface_id,
		.iface_removed = true,
	};
	rib4_cleanup_run(&ctx, notify);
}

METRIC_GAUGE(m_routes, "rib4_routes", "Number of IPv4 routes by origin.");
METRIC_GAUGE(m_max_routes, "rib4_max_routes", "Maximum number of IPv4 routes.");
#ifdef HAVE_RTE_FIB_TBL8_GET_STATS
METRIC_GAUGE(m_max_tbl8, "fib4_max_tbl8", "Maximum number of IPv4 FIB tbl8 groups.");
METRIC_GAUGE(m_used_tbl8, "fib4_used_tbl8", "Used IPv4 FIB tbl8 groups.");
#endif

METRIC_GAUGE_HISTOGRAM(
	m_prefixlen,
	"rib4_prefixlen",
	"Number of IPv4 routes by prefix length and vrf."
);

static void rib4_metrics_collect(struct metrics_writer *w) {
	unsigned buckets[RTE_FIB_MAXDEPTH];
	struct metrics_ctx ctx;
	char vrf[16];

	for (unsigned i = 0; i < ARRAY_DIM(buckets); i++)
		buckets[i] = i;

	for (uint16_t vrf_id = 0; vrf_id < gr_config.max_ifaces; vrf_id++) {
		const struct iface *vrf_iface = get_vrf_iface(vrf_id);
		if (vrf_iface == NULL)
			continue;

		snprintf(vrf, sizeof(vrf), "%u", vrf_id);

		for (unsigned o = 0; o < UINT_NUM_VALUES(gr_nh_origin_t); o++) {
			if (!nexthop_origin_valid(o))
				continue;
			metrics_ctx_init(&ctx, w, "vrf", vrf, "origin", gr_nh_origin_name(o), NULL);
			metric_emit(&ctx, &m_routes, route_counts[vrf_id][o]);
		}

		metrics_ctx_init(&ctx, w, "vrf", vrf, NULL);
		metric_emit(&ctx, &m_max_routes, fib4_get_max_routes(vrf_iface));
#ifdef HAVE_RTE_FIB_TBL8_GET_STATS
		uint32_t used_tbl8, total_tbl8;
		struct rte_fib *fib = iface_info_vrf(vrf_iface)->fib4;
		// a FIB without tbl8 (PCTRIE) has none to report
		if (fib != NULL && rte_fib_tbl8_get_stats(fib, &used_tbl8, &total_tbl8) == 0) {
			metric_emit(&ctx, &m_max_tbl8, total_tbl8);
			metric_emit(&ctx, &m_used_tbl8, used_tbl8);
		}
#endif
		metric_emit_histogram(
			&ctx,
			&m_prefixlen,
			route_prefixlens[vrf_id],
			ARRAY_DIM(route_prefixlens[vrf_id]),
			buckets,
			ARRAY_DIM(buckets)
		);
	}
}

static struct metrics_collector rib4_collector = {
	.name = "rib4",
	.collect = rib4_metrics_collect,
};

static int serialize_route4_event(const void *obj, void **buf) {
	const struct route4_event *priv = obj;
	struct gr_ip4_route *r;
	struct gr_nexthop *nh;
	size_t nh_len;
	int len;

	nh = nexthop_to_api(priv->nh, &nh_len);
	if (nh == NULL)
		return -errno;

	len = sizeof(*r) - sizeof(r->nh) + nh_len;

	r = malloc(len);
	if (r == NULL) {
		len = -errno;
	} else {
		r->vrf_id = priv->vrf_id;
		r->dest = priv->dest;
		r->origin = priv->origin;
		memcpy(&r->nh, nh, nh_len);
		*buf = r;
	}
	free(nh);

	return len;
}

struct fib4_migrate_ctx {
	struct rte_fib *new_fib;
	uint32_t counts[UINT_NUM_VALUES(gr_nh_origin_t)];
	uint64_t prefixlens[RTE_FIB_MAXDEPTH + 1];
};

static int fib4_migrate_cb(
	uint16_t vrf_id,
	ip4_addr_t ip,
	uint8_t prefixlen,
	gr_nh_origin_t origin,
	const struct nexthop *nh,
	void *priv
) {
	uint32_t host_ip = rte_be_to_cpu_32(ip);
	struct fib4_migrate_ctx *ctx = priv;
	int ret;

	ret = rte_fib_add(ctx->new_fib, host_ip, prefixlen, nh_ptr_to_id(nh));
	if (ret < 0) {
		if (nh->type == GR_NH_T_L3 && (nexthop_info_l3(nh)->flags & NH_LOCAL_ADDR_FLAGS)) {
			const struct nexthop_info_l3 *l3 = nexthop_info_l3(nh);
			LOG(WARNING,
			    "iface %u: dropping local address " IP4_F "/%hhu: %s",
			    nh->iface_id,
			    &l3->ipv4,
			    l3->prefixlen,
			    rte_strerror(-ret));
			addr4_delete(nh->iface_id, l3->ipv4, l3->prefixlen);
		} else {
			LOG(WARNING,
			    "vrf %u: dropping route " IP4_F "/%hhu: %s",
			    vrf_id,
			    &ip,
			    prefixlen,
			    rte_strerror(-ret));
			if (origin != GR_NH_ORIGIN_INTERNAL) {
				event_push(
					GR_EVENT_IP_ROUTE_DEL,
					&(const struct route4_event) {
						.dest = {ip, prefixlen},
						.vrf_id = vrf_id,
						.origin = origin,
						.nh = nh,
					}
				);
			}
			nexthop_route_decref((struct nexthop *)nh);
		}
		return 0;
	}

	struct rte_rib *rib = rte_fib_get_rib(ctx->new_fib);
	struct rte_rib_node *rn = rte_rib_lookup_exact(rib, host_ip, prefixlen);
	gr_nh_origin_t *o = rte_rib_get_ext(rn);
	*o = origin;
	ctx->counts[origin]++;
	ctx->prefixlens[prefixlen]++;

	return 0;
}

static uint32_t fib4_total_routes(uint16_t vrf_id) {
	uint32_t total = 0;
	for (unsigned o = 0; o < UINT_NUM_VALUES(gr_nh_origin_t); o++)
		total += route_counts[vrf_id][o];
	return total;
}

static int fib4_reconfig(struct iface *vrf) {
	struct gr_iface_info_vrf_fib *conf = &iface_info_vrf(vrf)->ipv4;
	struct rte_fib *old_fib, *new_fib;

	if (fib4_conf_defaults(conf) < 0)
		return -errno;

	old_fib = iface_info_vrf(vrf)->fib4;
	new_fib = create_fib(vrf);
	if (new_fib == NULL)
		return errno_log(errno, "create_fib");

	struct fib4_migrate_ctx ctx = {.new_fib = new_fib};
	struct rib4_iterator iter = {
		.max_count = 0,
		.skip_internal = false,
		.cb = fib4_migrate_cb,
		.priv = &ctx,
	};
	rib4_iter_vrf(rte_fib_get_rib(old_fib), vrf->id, &iter);

	iface_info_vrf(vrf)->fib4 = new_fib;
	rte_rcu_qsbr_synchronize(gr_datapath_rcu(), RTE_QSBR_THRID_INVALID);
	rte_fib_free(old_fib);

	memcpy(route_counts[vrf->id], ctx.counts, sizeof(ctx.counts));
	memcpy(route_prefixlens[vrf->id], ctx.prefixlens, sizeof(ctx.prefixlens));

	return 0;
}

static struct api_out fib4_info_list(const void *request, struct api_ctx *ctx) {
	const struct gr_ip4_fib_info_list_req *req = request;
	struct gr_fib4_info info;

	if (req->vrf_id == GR_VRF_ID_UNDEF) {
		info.vrf_id = GR_VRF_ID_UNDEF;
		info.max_routes = max_routes_default;
		info.used_routes = 0;
		info.num_tbl8 = fib4_has_tbl8() ? fib4_auto_tbl8(max_routes_default) : 0;
		info.used_tbl8 = 0;
		api_send(ctx, sizeof(info), &info);
	}

	for (uint16_t v = 0; v < gr_config.max_ifaces; v++) {
		if (v != req->vrf_id && req->vrf_id != GR_VRF_ID_UNDEF)
			continue;
		const struct iface *vrf = get_vrf_iface(v);
		if (vrf == NULL)
			continue;
		info.vrf_id = v;
		info.max_routes = fib4_get_max_routes(vrf);
		info.used_routes = fib4_total_routes(v);
#ifdef HAVE_RTE_FIB_TBL8_GET_STATS
		struct rte_fib *fib = iface_info_vrf(vrf)->fib4;
		// a FIB without tbl8 (PCTRIE) leaves them unchanged
		info.num_tbl8 = 0;
		info.used_tbl8 = 0;
		if (fib != NULL)
			rte_fib_tbl8_get_stats(fib, &info.used_tbl8, &info.num_tbl8);
#else
		info.num_tbl8 = fib4_get_num_tbl8(vrf);
		info.used_tbl8 = 0;
#endif
		api_send(ctx, sizeof(info), &info);
	}

	return api_out(0, 0, NULL);
}

static void route4_fini(struct event_base *) {
	free(route_counts);
	route_counts = NULL;
	free(route_prefixlens);
	route_prefixlens = NULL;
}

static void route4_init(struct event_base *) {
	max_routes_default = gr_config.max_routes;
	route_counts = calloc(gr_config.max_ifaces, sizeof(*route_counts));
	if (route_counts == NULL)
		ABORT("calloc(route_counts)");
	route_prefixlens = calloc(gr_config.max_ifaces, sizeof(*route_prefixlens));
	if (route_prefixlens == NULL)
		ABORT("calloc(route_prefixlens)");
}

static struct module route4_module = {
	.name = "ip_route",
	.init = route4_init,
	.fini = route4_fini,
	.depends_on = "nexthop",
};

static void fib4_fini(struct iface *vrf) {
	struct rte_fib *fib = iface_info_vrf(vrf)->fib4;

	if (fib != NULL) {
		LOG(INFO, "destroying IPv4 FIB for VRF %s(%u)", vrf->name, vrf->id);
		struct rib4_cleanup_ctx ctx = {
			.nh = NULL,
			.entries = NULL,
		};
		struct rib4_iterator iter = {
			.max_count = 0,
			.skip_internal = false,
			.cb = rib4_cleanup_cb,
			.priv = &ctx,
		};
		rib4_iter_vrf(rte_fib_get_rib(fib), vrf->id, &iter);

		vec_foreach_ref (struct rib4_cleanup_entry *r, ctx.entries)
			rib4_delete(r->vrf_id, r->ip, r->depth, r->type, true);
		vec_free(ctx.entries);

		iface_info_vrf(vrf)->fib4 = NULL;
		rte_fib_free(fib);
	}
	memset(route_counts[vrf->id], 0, sizeof(route_counts[vrf->id]));
	memset(route_prefixlens[vrf->id], 0, sizeof(route_prefixlens[vrf->id]));
}

static struct api_out fib4_default_set(const void *request, struct api_ctx *) {
	const struct gr_ip4_fib_default_set_req *req = request;

	if (req->max_routes == 0)
		return api_out(0, 0, NULL);

	if (req->max_routes != max_routes_default) {
		LOG(INFO, "IPv4 default max_routes %u -> %u", max_routes_default, req->max_routes);
		max_routes_default = req->max_routes;
	}

	return api_out(0, 0, NULL);
}

static const struct vrf_fib_ops fib4_ops = {
	.init = fib4_init,
	.reconfig = fib4_reconfig,
	.fini = fib4_fini,
};

static void iface_down_cb(uint32_t /*ev_type*/, const void *obj) {
	const struct iface *iface = obj;

	// carrier loss alone is not a trigger
	if (iface->flags & GR_IFACE_F_UP)
		return;
	if (!gr_config.flush_routes_on_iface_down)
		return;

	rib4_cleanup_iface(iface->id, !gr_config.skip_route_events_on_iface_down);
}

RTE_INIT(control_ip_init) {
	api_handler(GR_IP4_ROUTE_ADD, route4_add);
	api_handler(GR_IP4_ROUTE_DEL, route4_del);
	api_handler(GR_IP4_ROUTE_GET, route4_get);
	api_handler(GR_IP4_ROUTE_LIST, route4_list);
	api_handler(GR_IP4_FIB_DEFAULT_SET, fib4_default_set);
	api_handler(GR_IP4_FIB_INFO_LIST, fib4_info_list);
	event_serializer(GR_EVENT_IP_ROUTE_ADD, serialize_route4_event);
	event_serializer(GR_EVENT_IP_ROUTE_DEL, serialize_route4_event);
	module_register(&route4_module);
	metrics_register(&rib4_collector);
	vrf_fib_ops_register(GR_AF_IP4, &fib4_ops);
	event_subscribe(GR_EVENT_IFACE_POST_RECONFIG, iface_down_cb);
	event_subscribe(GR_EVENT_IFACE_STATUS_DOWN, iface_down_cb);
}
