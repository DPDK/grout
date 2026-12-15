// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Robin Jarry

#include "control_output.h"
#include "graph.h"
#include "ip4.h"
#include "mbuf.h"
#include "trace.h"

#include <rte_arp.h>

enum {
	CONTROL = 0,
	DROP,
	ERROR,
	EDGE_COUNT,
};

static uint16_t arp_input_request_process(
	struct rte_graph *graph,
	struct rte_node *node,
	void **objs,
	uint16_t nb_objs
) {
	const struct nexthop_info_l3 *l3;
	struct rte_node_deferred def;
	const struct nexthop *local;
	const struct iface *iface;
	struct rte_arp_hdr *arp;
	struct rte_mbuf *mbuf;
	rte_edge_t edge;

	rte_node_deferred_init(&def);

	for (uint16_t i = 0; i < nb_objs; i++) {
		mbuf = objs[i];

		arp = rte_pktmbuf_mtod(mbuf, struct rte_arp_hdr *);
		if (gr_mbuf_is_traced(mbuf)) {
			struct rte_arp_hdr *t = gr_mbuf_trace_add(mbuf, node, sizeof(*t));
			*t = *arp;
		}

		iface = mbuf_data(mbuf)->iface;

		if (arp->arp_data.arp_sip == arp->arp_data.arp_tip) {
			// Gratuitous ARP announcement: refresh a neighbor already
			// learned on this interface, or learn a new one if neighbor
			// snooping is enabled. Never touch a local address, a remote
			// (EVPN) nexthop, or a neighbor reachable through another
			// interface.
			if (iface->flags & GR_IFACE_F_NEIGH_SNOOP)
				goto accept;

			const struct nexthop *remote = nh4_lookup(
				iface->vrf_id, arp->arp_data.arp_sip
			);
			if (remote != NULL && remote->iface_id == iface->id
			    && nexthop_info_l3(remote)->flags & GR_NH_F_NEIGH)
				goto accept;

			edge = DROP;
			goto next;
		}

		if ((local = nh4_lookup(iface->vrf_id, arp->arp_data.arp_tip)) == NULL) {
			// Unknown IP address
			edge = DROP;
			goto next;
		}
		l3 = nexthop_info_l3(local);
		if (!(l3->flags & GR_NH_F_LOCAL)) {
			// ARP request not for us
			edge = DROP;
			goto next;
		}
		if (local->iface_id != iface->id && !(l3->flags & GR_NH_F_EXPOSED)) {
			// Strong host model: only reply for an address owned by
			// the interface the request was received on. Exposed
			// addresses are punted to the control plane which checks
			// whether this interface is allowed to answer.
			edge = DROP;
			goto next;
		}
accept:
		control_output_set_cb(mbuf, arp_probe_input_cb, 0);
		edge = CONTROL;
next:
		rte_node_deferred_enqueue(graph, node, &def, edge, i);
	}
	rte_node_deferred_flush(graph, node, &def);

	return nb_objs;
}

static struct rte_node_register node = {
	.name = "arp_input_request",

	.process = arp_input_request_process,

	.nb_edges = EDGE_COUNT,
	.next_nodes = {
		[CONTROL] = "control_output",
		[DROP] = "arp_input_request_drop",
		[ERROR] = "arp_input_request_error",
	},
};

static struct gr_node_info info = {
	.node = &node,
	.type = GR_NODE_T_CONTROL | GR_NODE_T_L2,
	.trace_format = (gr_trace_format_cb_t)trace_arp_format,
};

GR_NODE_REGISTER(info);

GR_DROP_REGISTER(arp_input_request_drop);
GR_DROP_REGISTER(arp_input_request_error);
