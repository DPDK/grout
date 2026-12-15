// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Christophe Fontaine

#include "graph.h"
#include "ip4_datapath.h"
#include "ip6_datapath.h"
#include "l4.h"
#include "log.h"

#include <gr_assert.h>

#include <rte_tcp.h>
#include <rte_udp.h>

LOG_TYPE("graph");

enum edges {
	MANAGEMENT = 0,
	BAD_PROTO,
	BAD_CHECKSUM,
	BAD_LENGTH,
	EDGE_COUNT,
};

static unsigned udp_refcounts[UINT_NUM_VALUES(rte_be16_t)] = {0};
static rte_edge_t udp_edges[UINT_NUM_VALUES(rte_be16_t)] = {MANAGEMENT};

void l4_input_register_port(uint8_t proto, rte_be16_t port, const char *next_node) {
	uint16_t p = rte_be_to_cpu_16(port);
	LOG(DEBUG, "l4_input_register_port: proto=%hhu port=%hu -> %s", proto, p, next_node);
	switch (proto) {
	case IPPROTO_UDP:
		if (udp_edges[port] != MANAGEMENT)
			ABORT("next node already registered for udp port=%hu", p);
		udp_edges[port] = gr_node_attach_parent("l4_input_local", next_node);
		udp_refcounts[port]++;
		break;
	default:
		ABORT("proto not supported %hhu", proto);
	}
}

int l4_input_alias_port(uint8_t proto, rte_be16_t port, rte_be16_t alias) {
	gr_assert(proto == IPPROTO_UDP);

	if (udp_edges[port] == MANAGEMENT)
		return errno_set(EADDRNOTAVAIL);
	if (udp_edges[alias] != MANAGEMENT && udp_edges[alias] != udp_edges[port])
		return errno_set(EADDRINUSE);

	udp_edges[alias] = udp_edges[port];
	udp_refcounts[alias]++;

	return 0;
}

int l4_input_unalias_port(uint8_t proto, rte_be16_t alias) {
	gr_assert(proto == IPPROTO_UDP);

	if (udp_edges[alias] == MANAGEMENT || udp_refcounts[alias] == 0)
		return errno_set(EADDRNOTAVAIL);

	udp_refcounts[alias]--;
	if (udp_refcounts[alias] == 0)
		udp_edges[alias] = MANAGEMENT;

	return 0;
}

struct l4_trace_data {
	uint8_t proto;
	union {
		struct rte_udp_hdr udp;
		struct rte_tcp_hdr tcp;
	};
};

static int trace_l4_format(char *buf, size_t len, const void *data, size_t /*data_len*/) {
	const struct l4_trace_data *d = data;
	size_t n = 0;

	SAFE_BUF(ip_proto_format, len, d->proto);
	switch (d->proto) {
	case IPPROTO_UDP:
		SAFE_BUF(snprintf, len, " ");
		SAFE_BUF(trace_udp_format, len, &d->udp);
		break;
	case IPPROTO_TCP:
		SAFE_BUF(snprintf, len, " ");
		SAFE_BUF(trace_tcp_format, len, &d->tcp);
		break;
	}

	return n;
err:
	return -1;
}

static uint16_t l4_input_local_process(
	struct rte_graph *graph,
	struct rte_node *node,
	void **objs,
	uint16_t nb_objs
) {
	struct rte_node_deferred def;
	struct rte_udp_hdr *hdr;
	struct rte_mbuf *mbuf;
	rte_edge_t edge;
	uint16_t avail;
	uint8_t proto;

	rte_node_deferred_init(&def);

	for (uint16_t i = 0; i < nb_objs; i++) {
		mbuf = objs[i];
		edge = BAD_PROTO;
		proto = 0;
		avail = rte_pktmbuf_data_len(mbuf);

		if (mbuf->packet_type & RTE_PTYPE_L3_IPV4)
			proto = ip_local_mbuf_data(mbuf)->proto;
		else if (mbuf->packet_type & RTE_PTYPE_L3_IPV6)
			proto = ip6_local_mbuf_data(mbuf)->proto;
		else
			goto next;

		switch (proto) {
		case IPPROTO_UDP:
			if (avail < sizeof(struct rte_udp_hdr)) {
				edge = BAD_LENGTH;
				goto next;
			}
			hdr = rte_pktmbuf_mtod(mbuf, struct rte_udp_hdr *);
			edge = udp_edges[hdr->dst_port];
			if (!hdr->dgram_cksum)
				goto next;
			break;
		case IPPROTO_TCP:
			if (avail < sizeof(struct rte_tcp_hdr)) {
				edge = BAD_LENGTH;
				goto next;
			}
			edge = MANAGEMENT;
			break;
		default:
			edge = MANAGEMENT;
			goto next;
		}

		if (mbuf->ol_flags & RTE_MBUF_F_RX_L4_CKSUM_GOOD)
			goto next;

		if (mbuf->ol_flags & RTE_MBUF_F_RX_L4_CKSUM_BAD) {
			edge = BAD_CHECKSUM;
			goto next;
		}

		if (mbuf->packet_type & RTE_PTYPE_L3_IPV4) {
			struct ip_local_mbuf_data *d = ip_local_mbuf_data(mbuf);
			struct rte_ipv4_hdr ip4 = {
				.version_ihl = IPV4_VERSION_IHL,
				.total_length = rte_cpu_to_be_16(sizeof(ip4) + d->len),
				.next_proto_id = d->proto,
				.src_addr = d->src,
				.dst_addr = d->dst,
			};
			if (rte_ipv4_udptcp_cksum_verify(&ip4, rte_pktmbuf_mtod(mbuf, void *))) {
				edge = BAD_CHECKSUM;
				goto next;
			}
		} else {
			struct ip6_local_mbuf_data *d6 = ip6_local_mbuf_data(mbuf);
			struct rte_ipv6_hdr ip6 = {
				.vtc_flow = RTE_BE32(0x60000000),
				.payload_len = rte_cpu_to_be_16(d6->len),
				.proto = d6->proto,
				.src_addr = d6->src,
				.dst_addr = d6->dst,
			};
			if (rte_ipv6_udptcp_cksum_verify(&ip6, rte_pktmbuf_mtod(mbuf, void *))) {
				edge = BAD_CHECKSUM;
				goto next;
			}
		}

next:
		if (gr_mbuf_is_traced(mbuf)) {
			struct l4_trace_data *t = gr_mbuf_trace_add(mbuf, node, sizeof(*t));
			t->proto = proto;
			if (edge == BAD_LENGTH)
				memset(&t->tcp, 0, sizeof(t->tcp)); // union, covers udp
			else if (proto == IPPROTO_UDP)
				t->udp = *rte_pktmbuf_mtod(mbuf, struct rte_udp_hdr *);
			else if (proto == IPPROTO_TCP)
				t->tcp = *rte_pktmbuf_mtod(mbuf, struct rte_tcp_hdr *);
		}
		rte_node_deferred_enqueue(graph, node, &def, edge, i);
	}
	rte_node_deferred_flush(graph, node, &def);
	return nb_objs;
}

static void l4_input_local_register(void) {
	ip_input_local_add_proto(IPPROTO_UDP, "l4_input_local");
	ip_input_local_add_proto(IPPROTO_TCP, "l4_input_local");
	ip6_input_local_add_proto(IPPROTO_UDP, "l4_input_local");
	ip6_input_local_add_proto(IPPROTO_TCP, "l4_input_local");
}
static struct rte_node_register input_node = {
	.name = "l4_input_local",
	.process = l4_input_local_process,
	.nb_edges = EDGE_COUNT,
	.next_nodes = {
		[MANAGEMENT] = "l4_loopback_output",
		[BAD_PROTO] = "l4_bad_proto",
		[BAD_CHECKSUM] = "l4_input_local_bad_checksum",
		[BAD_LENGTH] = "l4_input_local_bad_length",
	},
};

static struct gr_node_info info = {
	.node = &input_node,
	.type = GR_NODE_T_L4,
	.register_callback = l4_input_local_register,
	.trace_format = trace_l4_format,
};

GR_NODE_REGISTER(info);

GR_DROP_REGISTER(l4_input_local_bad_checksum);
GR_DROP_REGISTER(l4_input_local_bad_length);
