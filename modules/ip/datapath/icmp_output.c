// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Robin Jarry

#include "graph.h"
#include "ip4.h"
#include "ip4_datapath.h"
#include "l3.h"
#include "mbuf.h"

#include <rte_icmp.h>

#include <netinet/in.h>

enum {
	OUTPUT = 0,
	BLACKHOLE,
	REJECT,
	NO_HEADROOM,
	NO_ROUTE,
	EDGE_COUNT,
};

static uint16_t
icmp_output_process(struct rte_graph *graph, struct rte_node *node, void **objs, uint16_t nb_objs) {
	struct ip_local_mbuf_data *local_data;
	struct rte_node_deferred def;
	struct rte_icmp_hdr *icmp;
	const struct nexthop *nh;
	struct rte_ipv4_hdr *ip;
	struct l3_mbuf_data *o;
	struct rte_mbuf *mbuf;
	rte_edge_t edge;

	rte_node_deferred_init(&def);

	for (uint16_t i = 0; i < nb_objs; i++) {
		mbuf = objs[i];
		local_data = ip_local_mbuf_data(mbuf);

		icmp = rte_pktmbuf_mtod(mbuf, struct rte_icmp_hdr *);
		icmp->icmp_cksum = 0;
		icmp->icmp_cksum = ~rte_raw_cksum(icmp, local_data->len);

		ip = gr_mbuf_prepend(mbuf, ip);
		if (unlikely(ip == NULL)) {
			edge = NO_HEADROOM;
			goto next;
		}
		ip_set_fields(ip, local_data);
		nh = fib4_lookup(local_data->vrf_id, local_data->dst, mbuf->hash.rss);
		if (nh == NULL) {
			// Do not let packets go to ip_output from icmp_output
			// with no available route to avoid loops of destination
			// unreachable errors.
			edge = NO_ROUTE;
			goto next;
		}
		if (nh->type == GR_NH_T_BLACKHOLE) {
			edge = BLACKHOLE;
			goto next;
		} else if (nh->type == GR_NH_T_REJECT) {
			edge = REJECT;
			goto next;
		}
		o = l3_mbuf_data(mbuf);
		o->nh = nh;
		o->iface = NULL;
		edge = OUTPUT;
next:
		if (gr_mbuf_is_traced(mbuf))
			gr_mbuf_trace_add(mbuf, node, 0);

		rte_node_deferred_enqueue(graph, node, &def, edge, i);
	}
	rte_node_deferred_flush(graph, node, &def);

	return nb_objs;
}

static struct rte_node_register icmp_output_node = {
	.name = "icmp_output",

	.process = icmp_output_process,

	.nb_edges = EDGE_COUNT,
	.next_nodes = {
		[OUTPUT] = "ip_output",
		[BLACKHOLE] = "ip_blackhole",
		[REJECT] = "ip_admin_prohibited",
		[NO_HEADROOM] = "error_no_headroom",
		[NO_ROUTE] = "icmp_output_no_route",
	},
};

static struct gr_node_info icmp_output_info = {
	.node = &icmp_output_node,
	.type = GR_NODE_T_L4,
};

GR_NODE_REGISTER(icmp_output_info);

GR_DROP_REGISTER(icmp_output_no_route);
GR_DROP_REGISTER(ip_admin_prohibited);
