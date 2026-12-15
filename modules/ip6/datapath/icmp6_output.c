// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Robin Jarry

#include "graph.h"
#include "icmp6.h"
#include "ip6.h"
#include "ip6_datapath.h"
#include "l3.h"
#include "mbuf.h"
#include "trace.h"

#include <netinet/in.h>

enum {
	OUTPUT = 0,
	BLACKHOLE,
	REJECT,
	NO_HEADROOM,
	NO_ROUTE,
	EDGE_COUNT,
};

static uint16_t icmp6_output_process(
	struct rte_graph *graph,
	struct rte_node *node,
	void **objs,
	uint16_t nb_objs
) {
	struct ip6_local_mbuf_data *d;
	struct rte_node_deferred def;
	const struct nexthop *nh;
	struct rte_ipv6_hdr *ip;
	struct l3_mbuf_data *o;
	struct rte_mbuf *mbuf;
	struct icmp6 *icmp6;
	rte_edge_t edge;

	rte_node_deferred_init(&def);

	for (uint16_t i = 0; i < nb_objs; i++) {
		mbuf = objs[i];
		d = ip6_local_mbuf_data(mbuf);

		icmp6 = rte_pktmbuf_mtod(mbuf, struct icmp6 *);
		ip = gr_mbuf_prepend(mbuf, ip);
		if (unlikely(ip == NULL)) {
			edge = NO_HEADROOM;
			goto next;
		}
		ip6_set_fields(ip, d->len, IPPROTO_ICMPV6, &d->src, &d->dst);
		// Compute ICMP6 checksum with pseudo header
		icmp6->cksum = 0;
		icmp6->cksum = rte_ipv6_udptcp_cksum(ip, icmp6);

		if (gr_mbuf_is_traced(mbuf)) {
			uint8_t trace_len = RTE_MIN(d->len, GR_TRACE_ITEM_MAX_LEN);
			struct icmp6 *t = gr_mbuf_trace_add(mbuf, node, trace_len);
			memcpy(t, icmp6, trace_len);
		}

		if (rte_ipv6_addr_is_mcast(&d->dst))
			nh = nh6_lookup(d->iface->vrf_id, d->iface->id, &d->src);
		else {
			// Snoop-only neighbors have no FIB route; use the ingress
			// interface cache when replying to them.
			nh = nh6_lookup(d->iface->vrf_id, d->iface->id, &d->dst);
			if (nh == NULL || nh->iface_id != d->iface->id
			    || !nexthop_info_l3(nh)->snoop_only)
				nh = fib6_lookup(
					d->iface->vrf_id, d->iface->id, &d->dst, mbuf->hash.rss
				);
		}

		if (nh == NULL) {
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
		o->iface = d->iface;
		edge = OUTPUT;
next:
		rte_node_deferred_enqueue(graph, node, &def, edge, i);
	}
	rte_node_deferred_flush(graph, node, &def);

	return nb_objs;
}

static struct rte_node_register icmp6_output_node = {
	.name = "icmp6_output",

	.process = icmp6_output_process,

	.nb_edges = EDGE_COUNT,
	.next_nodes = {
		[OUTPUT] = "ip6_output",
		[BLACKHOLE] = "ip6_blackhole",
		[REJECT] = "ip6_admin_prohibited",
		[NO_HEADROOM] = "error_no_headroom",
		[NO_ROUTE] = "icmp6_output_no_route",
	},
};

static struct gr_node_info icmp6_output_info = {
	.node = &icmp6_output_node,
	.type = GR_NODE_T_L4,
	.trace_format = (gr_trace_format_cb_t)trace_icmp6_format,
};

GR_NODE_REGISTER(icmp6_output_info);

GR_DROP_REGISTER(icmp6_output_no_route);
GR_DROP_REGISTER(ip6_admin_prohibited);
