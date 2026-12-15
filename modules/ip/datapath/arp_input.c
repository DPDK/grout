// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Robin Jarry

#include "datapath.h"
#include "eth.h"
#include "graph.h"
#include "mbuf.h"
#include "trace.h"

#include <rte_arp.h>
#include <rte_ether.h>

enum {
	OP_REQUEST = 0,
	OP_REPLY,
	OP_UNSUPP,
	PROTO_UNSUPP,
	RATE_LIMITED,
	EDGE_COUNT,
};

static uint16_t
arp_input_process(struct rte_graph *graph, struct rte_node *node, void **objs, uint16_t nb_objs) {
	struct rte_node_deferred def;
	struct rte_arp_hdr *arp, *t;
	struct rte_mbuf *mbuf;
	uint16_t granted;
	rte_edge_t edge;

	granted = rate_limit_grant(GR_RATE_LIMIT_ARP, nb_objs, rte_rdtsc(), rte_get_tsc_hz());
	if (granted == 0) {
		rte_node_next_stream_move(graph, node, RATE_LIMITED);
		return nb_objs;
	}

	rte_node_deferred_init(&def);

	for (uint16_t i = 0; i < nb_objs; i++) {
		mbuf = objs[i];
		arp = rte_pktmbuf_mtod(mbuf, struct rte_arp_hdr *);

		// Only the first granted packets of the vector fit in the budget.
		if (i >= granted) {
			edge = RATE_LIMITED;
			goto next;
		}

		// ARP protocol sanity checks.
		if (arp->arp_hardware != RTE_BE16(RTE_ARP_HRD_ETHER)) {
			edge = PROTO_UNSUPP;
			goto next;
		}
		if (arp->arp_protocol != RTE_BE16(RTE_ETHER_TYPE_IPV4)) {
			edge = PROTO_UNSUPP;
			goto next;
		}
		switch (arp->arp_opcode) {
		case RTE_BE16(RTE_ARP_OP_REQUEST):
			edge = OP_REQUEST;
			break;
		case RTE_BE16(RTE_ARP_OP_REPLY):
			edge = OP_REPLY;
			break;
		default:
			edge = OP_UNSUPP;
			break;
		}
next:
		if (gr_mbuf_is_traced(mbuf)) {
			t = gr_mbuf_trace_add(mbuf, node, sizeof(*t));
			*t = *arp;
		}
		rte_node_deferred_enqueue(graph, node, &def, edge, i);
	}
	rte_node_deferred_flush(graph, node, &def);

	return nb_objs;
}

static void arp_input_register(void) {
	gr_eth_input_add_type(RTE_BE16(RTE_ETHER_TYPE_ARP), "arp_input");
}

static struct rte_node_register node = {
	.name = "arp_input",

	.process = arp_input_process,

	.nb_edges = EDGE_COUNT,
	.next_nodes = {
		[OP_REQUEST] = "arp_input_request",
		[OP_REPLY] = "arp_input_reply",
		[OP_UNSUPP] = "arp_input_op_unsupp",
		[PROTO_UNSUPP] = "arp_input_proto_unsupp",
		[RATE_LIMITED] = "error_rate_limited",
	},
};

static struct gr_node_info info = {
	.node = &node,
	.type = GR_NODE_T_L2,
	.register_callback = arp_input_register,
	.trace_format = (gr_trace_format_cb_t)trace_arp_format,
};

GR_NODE_REGISTER(info);

GR_DROP_REGISTER(arp_input_op_unsupp);
GR_DROP_REGISTER(arp_input_proto_unsupp);
