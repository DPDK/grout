// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Robin Jarry

#include "module.h"
#include "nexthop.h"

#include <gr_neigh.h>

static struct api_out neigh_list(const void *request, struct api_ctx *ctx) {
	const struct gr_neigh_list_req *req = request;
	struct nexthop *nh = NULL;
	struct gr_neigh neigh;

	while ((nh = nexthop_next(nh)) != NULL) {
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
	api_handler(GR_NEIGH_LIST, neigh_list);
}
