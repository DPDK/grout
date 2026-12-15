// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Robin Jarry

#include "control_input.h"
#include "eth.h"
#include "graph.h"
#include "iface.h"
#include "ip4_datapath.h"
#include "trace.h"

#include <rte_arp.h>
#include <rte_ether.h>

enum {
	OUTPUT = 0,
	ERROR,
	EDGE_COUNT,
};

static rte_edge_t control_to_arp_output_reply;

int arp_output_reply_send(struct rte_mbuf *m) {
	return post_to_stack(control_to_arp_output_reply, m);
}

static uint16_t arp_output_reply_process(
	struct rte_graph *graph,
	struct rte_node *node,
	void **objs,
	uint16_t nb_objs
) {
	struct eth_output_mbuf_data *eth_data;
	const struct nexthop_info_l3 *l3;
	struct rte_node_deferred def;
	const struct nexthop *local;
	const struct iface *iface;
	struct rte_arp_hdr *arp;
	struct rte_mbuf *mbuf;
	rte_edge_t edge;
	uint16_t num;

	num = 0;

	rte_node_deferred_init(&def);

	for (uint16_t i = 0; i < nb_objs; i++) {
		mbuf = objs[i];

		iface = mbuf_data(mbuf)->iface;
		local = arp_reply_mbuf_data(mbuf)->local;
		if (iface == NULL || local == NULL) {
			edge = ERROR;
			goto next;
		}
		l3 = nexthop_info_l3(local);

		// Reuse mbuf to craft an ARP reply.
		rte_pktmbuf_trim(mbuf, rte_pktmbuf_pkt_len(mbuf));
		arp = (struct rte_arp_hdr *)rte_pktmbuf_append(mbuf, sizeof(*arp));
		arp->arp_hardware = RTE_BE16(RTE_ARP_HRD_ETHER);
		arp->arp_protocol = RTE_BE16(RTE_ETHER_TYPE_IPV4);
		arp->arp_opcode = RTE_BE16(RTE_ARP_OP_REPLY);
		arp->arp_data.arp_tha = arp->arp_data.arp_sha;
		if (iface_get_eth_addr(iface, &arp->arp_data.arp_sha) < 0) {
			edge = ERROR;
			goto next;
		}
		arp->arp_data.arp_tip = arp->arp_data.arp_sip;
		arp->arp_data.arp_sip = l3->ipv4;

		// Prepare ethernet layer info.
		eth_data = eth_output_mbuf_data(mbuf);
		eth_data->dst = arp->arp_data.arp_tha;
		eth_data->ether_type = RTE_BE16(RTE_ETHER_TYPE_ARP);
		eth_data->iface = iface;
		edge = OUTPUT;
		num++;
next:
		if (gr_mbuf_is_traced(mbuf)) {
			struct rte_arp_hdr *t = gr_mbuf_trace_add(mbuf, node, sizeof(*t));
			if (edge == OUTPUT)
				*t = *arp;
			else
				t->arp_opcode = 0;
		}
		rte_node_deferred_enqueue(graph, node, &def, edge, i);
	}
	rte_node_deferred_flush(graph, node, &def);

	return num;
}

static void arp_output_reply_register(void) {
	control_to_arp_output_reply = gr_control_input_register_handler("arp_output_reply");
}

static struct rte_node_register node = {
	.name = "arp_output_reply",
	.process = arp_output_reply_process,
	.nb_edges = EDGE_COUNT,
	.next_nodes = {
		[OUTPUT] = "eth_output",
		[ERROR] = "arp_output_reply_error",
	},
};

static struct gr_node_info info = {
	.node = &node,
	.type = GR_NODE_T_CONTROL | GR_NODE_T_L2,
	.register_callback = arp_output_reply_register,
	.trace_format = (gr_trace_format_cb_t)trace_arp_format,
};

GR_NODE_REGISTER(info);

GR_DROP_REGISTER(arp_output_reply_error);
