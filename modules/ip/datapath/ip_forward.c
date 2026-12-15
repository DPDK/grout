// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Robin Jarry

#include "graph.h"
#include "mbuf.h"

enum edges {
	OUTPUT = 0,
	TTL_EXCEEDED,
	EDGE_COUNT,
};

static uint16_t
ip_forward_process(struct rte_graph *graph, struct rte_node *node, void **objs, uint16_t nb_objs) {
	struct rte_node_deferred def;
	struct rte_ipv4_hdr *ip;
	struct rte_mbuf *mbuf;
	rte_be32_t csum;
	rte_edge_t edge;
	uint16_t i;

	rte_node_deferred_init(&def);

	for (i = 0; i < nb_objs; i++) {
		mbuf = objs[i];
		ip = rte_pktmbuf_mtod(mbuf, struct rte_ipv4_hdr *);

		if (ip->time_to_live <= 1) {
			edge = TTL_EXCEEDED;
			goto next;
		}
		ip->time_to_live -= 1;
		csum = ip->hdr_checksum + RTE_BE16(0x0100);
		csum += csum >= 0xffff;
		ip->hdr_checksum = csum;
		edge = OUTPUT;
next:
		if (gr_mbuf_is_traced(mbuf))
			gr_mbuf_trace_add(mbuf, node, 0);
		rte_node_deferred_enqueue(graph, node, &def, edge, i);
	}
	rte_node_deferred_flush(graph, node, &def);

	return nb_objs;
}

static struct rte_node_register forward_node = {
	.name = "ip_forward",

	.process = ip_forward_process,

	.nb_edges = EDGE_COUNT,
	.next_nodes = {
		[OUTPUT] = "ip_output",
		[TTL_EXCEEDED] = "ip_error_ttl_exceeded",
	},
};

static struct gr_node_info info = {
	.node = &forward_node,
	.type = GR_NODE_T_L3,
};

GR_NODE_REGISTER(info);
