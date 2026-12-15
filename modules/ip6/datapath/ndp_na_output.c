// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Robin Jarry

#include "control_input.h"
#include "graph.h"
#include "icmp6.h"
#include "iface.h"
#include "ip6_datapath.h"
#include "mbuf.h"
#include "trace.h"

#include <gr_assert.h>

#include <rte_ip6.h>

enum {
	OUTPUT = 0,
	ERROR,
	EDGE_COUNT,
};

GR_MBUF_PRIV_DATA_TYPE(ndp_na_mbuf_data, {
	const struct nexthop *local;
	const struct nexthop *remote;
});

static rte_edge_t na_output;

int nh6_advertise(
	const struct iface *iface,
	const struct nexthop *local,
	const struct nexthop *remote
) {
	struct ndp_na_mbuf_data *d;
	struct rte_mbuf *m;

	gr_assert(iface != NULL);
	gr_assert(local != NULL);
	gr_assert(local->type == GR_NH_T_L3);

	m = rte_pktmbuf_alloc(iface->pool);
	if (m == NULL)
		return errno_set(ENOMEM);

	d = ndp_na_mbuf_data(m);
	d->iface = iface;
	d->local = local;
	d->remote = remote;

	int ret = post_to_stack(na_output, m);
	if (ret < 0)
		rte_pktmbuf_free(m);
	return ret;
}

static uint16_t ndp_na_output_process(
	struct rte_graph *graph,
	struct rte_node *node,
	void **objs,
	uint16_t nb_objs
) {
	const struct nexthop *local, *remote;
	struct ip6_local_mbuf_data *d;
	struct icmp6_neigh_advert *na;
	struct ndp_na_mbuf_data *ctx;
	struct rte_node_deferred def;
	struct icmp6_opt_lladdr *ll;
	struct nexthop_info_l3 *l3;
	const struct iface *iface;
	struct icmp6_opt *opt;
	struct rte_mbuf *mbuf;
	uint16_t payload_len;
	struct icmp6 *icmp6;
	rte_edge_t edge;

	rte_node_deferred_init(&def);

	for (uint16_t i = 0; i < nb_objs; i++) {
		mbuf = objs[i];
		ctx = ndp_na_mbuf_data(mbuf);
		local = ctx->local;
		remote = ctx->remote;
		iface = ctx->iface;
		l3 = nexthop_info_l3(local);

		rte_pktmbuf_trim(mbuf, rte_pktmbuf_pkt_len(mbuf));

		// Fill ICMP6 layer.
		payload_len = sizeof(*icmp6) + sizeof(*na) + sizeof(*opt) + sizeof(*ll);
		icmp6 = (struct icmp6 *)rte_pktmbuf_append(mbuf, payload_len);
		icmp6->type = ICMP6_TYPE_NEIGH_ADVERT;
		icmp6->code = 0;
		na = PAYLOAD(icmp6);
		na->flags = ICMP6_NA_F_OVERRIDE | ICMP6_NA_F_ROUTER;
		if (remote != NULL)
			na->flags |= ICMP6_NA_F_SOLICITED;
		na->target = l3->ipv6;
		opt = PAYLOAD(na);
		opt->type = ICMP6_OPT_TARGET_LLADDR;
		opt->len = ICMP6_OPT_LEN(sizeof(*opt) + sizeof(*ll));
		ll = PAYLOAD(opt);
		if (iface_get_eth_addr(iface, &ll->mac) < 0) {
			edge = ERROR;
			goto next;
		}

		// Fill in IP local data
		d = ip6_local_mbuf_data(mbuf);
		d->iface = iface;
		d->src = l3->ipv6;
		if (remote == NULL) {
			// If the source of the solicitation is the unspecified address, the
			// node MUST set the Solicited flag to zero and multicast the
			// advertisement to the all-nodes address.
			d->dst = (struct rte_ipv6_addr)RTE_IPV6_ADDR_ALLNODES_LINK_LOCAL;
		} else {
			d->dst = nexthop_info_l3(remote)->ipv6;
		}
		d->len = payload_len;
		d->hop_limit = IP6_DEFAULT_HOP_LIMIT;
		d->proto = IPPROTO_ICMPV6;
		edge = OUTPUT;
next:
		if (gr_mbuf_is_traced(mbuf)) {
			uint8_t trace_len = RTE_MIN(payload_len, GR_TRACE_ITEM_MAX_LEN);
			struct icmp6 *t = gr_mbuf_trace_add(mbuf, node, trace_len);
			memcpy(t, icmp6, trace_len);
		}
		rte_node_deferred_enqueue(graph, node, &def, edge, i);
	}
	rte_node_deferred_flush(graph, node, &def);

	return nb_objs;
}

static void ndp_na_output_register(void) {
	na_output = gr_control_input_register_handler("ndp_na_output");
}

static struct rte_node_register node = {
	.name = "ndp_na_output",

	.process = ndp_na_output_process,

	.nb_edges = EDGE_COUNT,
	.next_nodes = {
		[OUTPUT] = "icmp6_output",
		[ERROR] = "ndp_na_output_error",
	},
};

static struct gr_node_info info = {
	.node = &node,
	.type = GR_NODE_T_CONTROL | GR_NODE_T_L4,
	.register_callback = ndp_na_output_register,
	.trace_format = (gr_trace_format_cb_t)trace_icmp6_format,
};

GR_NODE_REGISTER(info);

GR_DROP_REGISTER(ndp_na_output_error);
