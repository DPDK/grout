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
ip6_forward_process(struct rte_graph *graph, struct rte_node *node, void **objs, uint16_t nb_objs) {
	struct rte_node_deferred def;
	struct rte_ipv6_hdr *ip;
	struct rte_mbuf *mbuf;
	uint16_t i;

	rte_node_deferred_init(&def);

	for (i = 0; i < nb_objs; i++) {
		mbuf = objs[i];
		ip = rte_pktmbuf_mtod(mbuf, struct rte_ipv6_hdr *);
		if (gr_mbuf_is_traced(mbuf))
			gr_mbuf_trace_add(mbuf, node, 0);

		if (ip->hop_limits <= 1) {
			rte_node_deferred_enqueue(graph, node, &def, TTL_EXCEEDED, i);
			continue;
		}
		ip->hop_limits -= 1;
		rte_node_deferred_enqueue(graph, node, &def, OUTPUT, i);
	}
	rte_node_deferred_flush(graph, node, &def);

	return nb_objs;
}

static struct rte_node_register node = {
	.name = "ip6_forward",

	.process = ip6_forward_process,

	.nb_edges = EDGE_COUNT,
	.next_nodes = {
		[OUTPUT] = "ip6_output",
		[TTL_EXCEEDED] = "ip6_error_ttl_exceeded",
	},
};

static struct gr_node_info info = {
	.node = &node,
	.type = GR_NODE_T_L3,
};

GR_NODE_REGISTER(info);
