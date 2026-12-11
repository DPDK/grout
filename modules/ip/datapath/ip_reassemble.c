// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Vincent Jardin <vjardin@free.fr>, Free Mobile

#include "graph.h"
#include "mbuf.h"
#include "port.h"

#include <rte_cycles.h>
#include <rte_ip_frag.h>
#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_random.h>

#define IP_REASSEMBLE_FLOWS 256
#define IP_REASSEMBLE_BUCKET_ENTRIES 16
#define IP_REASSEMBLE_TIMEOUT_MS 2000

static uint32_t vrf_seed;

enum {
	LOCAL = 0,
	BAD_LENGTH,
	TOO_BIG,
	EDGE_COUNT,
};

GR_NODE_CTX_TYPE(ip_reassemble_ctx, {
	struct rte_ip_frag_tbl *table;
	struct rte_ip_frag_death_row *death_row;
});

struct ip_reassemble_trace_data {
	uint16_t packet_id;
	uint16_t offset;
	uint16_t len;
	bool more_frags;
};

static int ip_reassemble_trace_format(char *buf, size_t len, const void *data, size_t) {
	const struct ip_reassemble_trace_data *t = data;
	return snprintf(
		buf,
		len,
		"id=%u offset=%u len=%u%s",
		t->packet_id,
		t->offset,
		t->len,
		t->more_frags ? " more" : ""
	);
}

static void ip_reassemble_free(struct rte_ip_frag_death_row *death_row) {
	for (uint32_t i = 0; i < death_row->cnt; i++)
		gr_mbuf_trace_finish(death_row->row[i]);
	rte_ip_frag_free_death_row(death_row, 0);
}

static uint16_t ip_reassemble_process(
	struct rte_graph *graph,
	struct rte_node *node,
	void **objs,
	uint16_t nb_objs
) {
	struct ip_reassemble_ctx *ctx = ip_reassemble_ctx(node);
	uint16_t total_len, hdr_len, offset;
	uint64_t now = rte_rdtsc();
	const struct iface *iface;
	struct rte_ipv4_hdr *ip;
	struct rte_mbuf *mbuf;
	rte_edge_t edge;
	uint32_t salt;

	rte_ip_frag_table_del_expired_entries(ctx->table, ctx->death_row, now);
	// DPDK does not bound the death row: empty it before each call that fills it.
	ip_reassemble_free(ctx->death_row);

	for (uint16_t i = 0; i < nb_objs; i++) {
		mbuf = objs[i];
		ip = rte_pktmbuf_mtod(mbuf, struct rte_ipv4_hdr *);
		total_len = rte_be_to_cpu_16(ip->total_length);
		hdr_len = rte_ipv4_hdr_len(ip);
		offset = rte_be_to_cpu_16(ip->fragment_offset) & RTE_IPV4_HDR_OFFSET_MASK;

		if (total_len <= hdr_len || total_len > rte_pktmbuf_pkt_len(mbuf)) {
			edge = BAD_LENGTH;
			goto next;
		}

		if (gr_mbuf_is_traced(mbuf)) {
			struct ip_reassemble_trace_data *t;
			t = gr_mbuf_trace_add(mbuf, node, sizeof(*t));
			t->packet_id = rte_be_to_cpu_16(ip->packet_id);
			t->offset = offset * RTE_IPV4_HDR_OFFSET_UNITS;
			t->len = total_len - hdr_len;
			t->more_frags = ip->fragment_offset & RTE_BE16(RTE_IPV4_HDR_MF_FLAG);
		}
		// Only the mbuf of the first fragment goes on, as the head of the datagram.
		if (offset != 0)
			gr_mbuf_trace_finish(mbuf);

		// The key of DPDK has no VRF: hash it into the source address meanwhile.
		iface = mbuf_data(mbuf)->iface;
		salt = iface->vrf_id * vrf_seed;
		ip->src_addr ^= salt;
		mbuf->l2_len = 0;
		mbuf->l3_len = hdr_len;
		mbuf = rte_ipv4_frag_reassemble_packet(ctx->table, ctx->death_row, mbuf, now, ip);
		ip_reassemble_free(ctx->death_row);
		if (mbuf == NULL)
			continue;

		// The interface of the first fragment may be gone since: take this one.
		mbuf_data(mbuf)->iface = iface;
		ip = rte_pktmbuf_mtod(mbuf, struct rte_ipv4_hdr *);
		ip->src_addr ^= salt;
		if (rte_pktmbuf_linearize(mbuf) < 0) {
			edge = TOO_BIG;
			goto next;
		}
		ip->hdr_checksum = 0;
		ip->hdr_checksum = rte_ipv4_cksum(ip);
		mbuf->ol_flags &= ~(RTE_MBUF_F_RX_L4_CKSUM_MASK | RTE_MBUF_F_RX_IP_CKSUM_MASK);
		edge = LOCAL;
next:
		rte_node_enqueue_x1(graph, node, edge, mbuf);
	}

	return nb_objs;
}

static int ip_reassemble_init(const struct rte_graph *graph, struct rte_node *node) {
	uint64_t timeout = rte_get_tsc_hz() / MS_PER_S * IP_REASSEMBLE_TIMEOUT_MS;
	struct ip_reassemble_ctx *ctx = ip_reassemble_ctx(node);

	ctx->death_row = rte_zmalloc_socket(
		__func__, sizeof(*ctx->death_row), RTE_CACHE_LINE_SIZE, graph->socket
	);
	if (ctx->death_row == NULL)
		return -ENOMEM;

	ctx->table = rte_ip_frag_table_create(
		IP_REASSEMBLE_FLOWS,
		IP_REASSEMBLE_BUCKET_ENTRIES,
		IP_REASSEMBLE_FLOWS,
		timeout,
		graph->socket
	);
	if (ctx->table == NULL) {
		rte_free(ctx->death_row);
		ctx->death_row = NULL;
		return -ENOMEM;
	}
	// Odd: each VRF then has its own product.
	if (vrf_seed == 0)
		vrf_seed = rte_rand() | 1;

	return 0;
}

static void ip_reassemble_fini(const struct rte_graph *, struct rte_node *node) {
	struct ip_reassemble_ctx *ctx = ip_reassemble_ctx(node);
	uint32_t freed;

	if (ctx->table == NULL)
		return;

	do {
		rte_ip_frag_table_del_expired_entries(ctx->table, ctx->death_row, UINT64_MAX);
		freed = ctx->death_row->cnt;
		ip_reassemble_free(ctx->death_row);
	} while (freed > 0);

	rte_ip_frag_table_destroy(ctx->table);
	rte_free(ctx->death_row);
}

static struct rte_node_register node = {
	.name = "ip_input_local_reassemble",
	.process = ip_reassemble_process,
	.init = ip_reassemble_init,
	.fini = ip_reassemble_fini,
	.nb_edges = EDGE_COUNT,
	.next_nodes = {
		[LOCAL] = "ip_input_local",
		[BAD_LENGTH] = "ip_input_local_reassemble_bad_length",
		[TOO_BIG] = "ip_input_local_reassemble_too_big",
	},
};

static struct gr_node_info info = {
	.node = &node,
	.type = GR_NODE_T_L3,
	.trace_format = ip_reassemble_trace_format,
};

GR_NODE_REGISTER(info);

RTE_INIT(ip_reassemble_reserve) {
	port_rxq_mbufs_reserve(IP_REASSEMBLE_FLOWS * RTE_LIBRTE_IP_FRAG_MAX_FRAG);
}

GR_DROP_REGISTER(ip_input_local_reassemble_bad_length);
GR_DROP_REGISTER(ip_input_local_reassemble_too_big);
