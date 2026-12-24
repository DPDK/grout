// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Robin Jarry

#include "iface.h"
#include "module.h"
#include "nexthop.h"

#include <gr_neigh.h>

static struct api_out neigh_add(const void *request, struct api_ctx *) {
	const struct gr_neigh_add_req *req = request;
	const struct gr_neigh *neigh = &req->neigh;

	if (neigh->flags == 0 || neigh->flags & ~(GR_NEIGH_F_STATIC | GR_NEIGH_F_EXTERN))
		return api_out(EINVAL, 0, NULL);
	if (!rte_is_unicast_ether_addr(&neigh->mac) || rte_is_zero_ether_addr(&neigh->mac))
		return api_out(EINVAL, 0, NULL);

	switch (neigh->af) {
	case GR_AF_IP4:
		if (neigh->ipv4 == 0 || ip4_addr_is_mcast(neigh->ipv4))
			return api_out(EINVAL, 0, NULL);
		break;
	case GR_AF_IP6:
		if (rte_ipv6_addr_is_unspec(&neigh->ipv6) || rte_ipv6_addr_is_mcast(&neigh->ipv6))
			return api_out(EINVAL, 0, NULL);
		break;
	default:
		return api_out(EINVAL, 0, NULL);
	}

	if (nexthop_l3_neigh_add(neigh, req->exist_ok) < 0)
		return api_out(errno, 0, NULL);

	return api_out(0, 0, NULL);
}

static struct api_out neigh_del(const void *request, struct api_ctx *) {
	const struct gr_neigh_del_req *req = request;
	const struct iface *iface;
	struct nexthop *nh = NULL;

	if (!gr_af_valid(req->af))
		return api_out(EINVAL, 0, NULL);

	iface = iface_from_id(req->iface_id);
	if (iface != NULL)
		nh = nexthop_lookup_l3(req->af, iface->vrf_id, iface->id, &req->addr);

	if (nh == NULL || nh->iface_id != req->iface_id || nexthop_info_l3(nh)->neigh_flags == 0)
		return api_out(req->missing_ok ? 0 : ENOENT, 0, NULL);
	if (nexthop_info_l3(nh)->neigh_flags & GR_NEIGH_F_LOCAL)
		return api_out(EPERM, 0, NULL);

	nexthop_l3_neigh_del(nh);

	return api_out(0, 0, NULL);
}

static struct api_out neigh_flush(const void *request, struct api_ctx *) {
	const struct gr_neigh_flush_req *req = request;
	struct nexthop *nh;
	uint32_t iter = 0;

	if (req->flags == 0
	    || req->flags & ~(GR_NEIGH_F_STATIC | GR_NEIGH_F_LEARN | GR_NEIGH_F_EXTERN))
		return api_out(EINVAL, 0, NULL);

	while ((nh = nexthop_l3_next(&iter)) != NULL) {
		if (req->iface_id != GR_IFACE_ID_UNDEF && nh->iface_id != req->iface_id)
			continue;
		if (!(nexthop_info_l3(nh)->neigh_flags & req->flags))
			continue;
		nexthop_l3_neigh_del(nh);
	}

	return api_out(0, 0, NULL);
}

static struct api_out neigh_list(const void *request, struct api_ctx *ctx) {
	const struct gr_neigh_list_req *req = request;
	struct gr_neigh neigh;
	struct nexthop *nh;
	uint32_t iter = 0;

	while ((nh = nexthop_l3_next(&iter)) != NULL) {
		if (req->vrf_id != GR_VRF_ID_UNDEF && nh->vrf_id != req->vrf_id)
			continue;
		if (req->iface_id != GR_IFACE_ID_UNDEF && nh->iface_id != req->iface_id)
			continue;
		if (!nexthop_l3_to_neigh(nh, &neigh))
			continue;
		if (req->flags != 0 && !(neigh.flags & req->flags))
			continue;
		api_send(ctx, sizeof(neigh), &neigh);
	}

	return api_out(0, 0, NULL);
}

RTE_INIT(_init) {
	api_handler(GR_NEIGH_ADD, neigh_add);
	api_handler(GR_NEIGH_DEL, neigh_del);
	api_handler(GR_NEIGH_FLUSH, neigh_flush);
	api_handler(GR_NEIGH_LIST, neigh_list);
}
