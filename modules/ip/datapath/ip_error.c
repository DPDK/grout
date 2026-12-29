// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Christophe Fontaine

#include "datapath.h"
#include "graph.h"
#include "ip4.h"
#include "ip4_datapath.h"
#include "l3.h"
#include "mbuf.h"

#include <rte_common.h>
#include <rte_icmp.h>

GR_NODE_CTX_TYPE(ip_error_ctx, {
	uint8_t icmp_type;
	uint8_t icmp_code;
	bool report_mtu;
	gr_rate_limit_t limit;
});

enum edges {
	ICMP_OUTPUT = 0,
	NO_HEADROOM,
	NO_IP,
	RATE_LIMITED,
	ERR_IGNORED,
	EDGE_COUNT,
};

// RFC 1812, section 4.3.2.7: no error is sent about an ICMP error or about
// a fragment other than the first one.
static inline bool error_forbidden(const struct rte_mbuf *m, const struct rte_ipv4_hdr *ip) {
	const uint8_t *type;
	uint8_t _type;

	if (ip->fragment_offset & RTE_BE16(RTE_IPV4_HDR_OFFSET_MASK))
		return true;
	if (ip->next_proto_id != IPPROTO_ICMP)
		return false;

	type = rte_pktmbuf_read(m, rte_ipv4_hdr_len(ip), sizeof(_type), &_type);

	return type == NULL || icmp_quotes_datagram(*type);
}

static uint16_t
ip_error_process(struct rte_graph *graph, struct rte_node *node, void **objs, uint16_t nb_objs) {
	const uint64_t now = rte_rdtsc(), hz = rte_get_tsc_hz();
	const struct ip_error_ctx *ctx = ip_error_ctx(node);
	struct ip_local_mbuf_data *ip_data;
	const struct nexthop_info_l3 *l3;
	const struct nexthop *nh, *local;
	struct fib4_memo memo = {0};
	const struct iface *iface;
	struct rte_icmp_hdr *icmp;
	struct rte_ipv4_hdr *ip;
	struct rte_mbuf *mbuf;
	ip4_addr_t src, dst;
	rte_edge_t edge;
	unsigned len;

	for (uint16_t i = 0; i < nb_objs; i++) {
		mbuf = objs[i];

		iface = l3_mbuf_data(mbuf)->iface;
		if (iface == NULL) {
			edge = NO_IP;
			goto next;
		}
		if (iface->flags & GR_IFACE_F_ERR_IGNORE) {
			edge = ERR_IGNORED;
			goto next;
		}

		ip = rte_pktmbuf_mtod(mbuf, struct rte_ipv4_hdr *);
		if (error_forbidden(mbuf, ip)) {
			edge = ERR_IGNORED;
			goto next;
		}

		// Charge the budget only once it is certain that an error would be
		// emitted, so that interfaces which ignore errors cost nothing.
		if (rate_limited(ctx->limit, now, hz)) {
			edge = RATE_LIMITED;
			goto next;
		}

		src = ip->src_addr;
		// RFC792 payload size: ip header + 64 bits of original datagram
		len = rte_ipv4_hdr_len(ip) + 8;
		rte_pktmbuf_trim(mbuf, rte_pktmbuf_pkt_len(mbuf) - len);
		icmp = gr_mbuf_prepend(mbuf, icmp);

		if (unlikely(icmp == NULL)) {
			edge = NO_HEADROOM;
			goto next;
		}

		// Get the local router IP address from the input iface
		if ((nh = fib4_lookup(&memo, iface->vrf_id, src, mbuf->hash.rss)) == NULL) {
			edge = NO_IP;
			goto next;
		}
		if (nh->type == GR_NH_T_L3) {
			l3 = nexthop_info_l3(nh);
			dst = l3->ipv4;
		} else {
			dst = src;
		}
		// Select preferred source IP address to reply with
		if ((local = addr4_get_preferred(nh->iface_id, dst)) == NULL) {
			edge = NO_IP;
			goto next;
		}

		l3 = nexthop_info_l3(local);

		ip_data = ip_local_mbuf_data(mbuf);
		ip_data->vrf_id = iface->vrf_id;
		ip_data->src = l3->ipv4;
		ip_data->dst = src;

		ip_data->len = rte_pktmbuf_pkt_len(mbuf);
		ip_data->proto = IPPROTO_ICMP;

		icmp->icmp_type = ctx->icmp_type;
		icmp->icmp_code = ctx->icmp_code;
		icmp->icmp_cksum = 0;
		icmp->icmp_ident = 0;
		icmp->icmp_seq_nb = ctx->report_mtu ? rte_cpu_to_be_16(iface->mtu) : 0;

		edge = ICMP_OUTPUT;
next:
		if (gr_mbuf_is_traced(mbuf)) {
			gr_mbuf_trace_add(mbuf, node, 0);
		}
		rte_node_enqueue_x1(graph, node, edge, mbuf);
	}

	return nb_objs;
}

static int ttl_exceeded_init(const struct rte_graph *, struct rte_node *node) {
	struct ip_error_ctx *ctx = ip_error_ctx(node);
	ctx->icmp_type = RTE_ICMP_TYPE_TTL_EXCEEDED;
	ctx->icmp_code = RTE_ICMP_CODE_TTL_EXCEEDED;
	ctx->limit = GR_RATE_LIMIT_ICMP_ERROR;
	return 0;
}

static int no_route_init(const struct rte_graph *, struct rte_node *node) {
	struct ip_error_ctx *ctx = ip_error_ctx(node);
	ctx->icmp_type = RTE_ICMP_TYPE_DEST_UNREACHABLE;
	ctx->icmp_code = RTE_ICMP_CODE_UNREACH_NET;
	ctx->limit = GR_RATE_LIMIT_ICMP_ERROR;
	return 0;
}

static int frag_needed_init(const struct rte_graph *, struct rte_node *node) {
	struct ip_error_ctx *ctx = ip_error_ctx(node);
	ctx->icmp_type = RTE_ICMP_TYPE_DEST_UNREACHABLE;
	ctx->icmp_code = RTE_ICMP_CODE_UNREACH_FRAG;
	ctx->report_mtu = true;
	// Path MTU discovery breaks when these are starved by a flood of other
	// errors (e.g. the TTL exceeded burst of a traceroute). Budget them apart.
	ctx->limit = GR_RATE_LIMIT_ICMP_PMTU;
	return 0;
}

static struct rte_node_register ip_forward_ttl_exceeded_node = {
	.name = "ip_error_ttl_exceeded",
	.process = ip_error_process,
	.nb_edges = EDGE_COUNT,
	.next_nodes = {
		[ICMP_OUTPUT] = "icmp_output",
		[NO_HEADROOM] = "error_no_headroom",
		[NO_IP] = "error_no_local_ip",
		[RATE_LIMITED] = "error_rate_limited",
		[ERR_IGNORED] = "error_ignored",
	},
	.init = ttl_exceeded_init,
};

static struct rte_node_register no_route_node = {
	.name = "ip_error_dest_unreach",
	.process = ip_error_process,
	.nb_edges = EDGE_COUNT,
	.next_nodes = {
		[ICMP_OUTPUT] = "icmp_output",
		[NO_HEADROOM] = "error_no_headroom",
		[NO_IP] = "error_no_local_ip",
		[RATE_LIMITED] = "error_rate_limited",
		[ERR_IGNORED] = "error_ignored",
	},
	.init = no_route_init,
};

static struct rte_node_register frag_needed_node = {
	.name = "ip_error_frag_needed",
	.process = ip_error_process,
	.nb_edges = EDGE_COUNT,
	.next_nodes = {
		[ICMP_OUTPUT] = "icmp_output",
		[NO_HEADROOM] = "error_no_headroom",
		[NO_IP] = "error_no_local_ip",
		[RATE_LIMITED] = "error_rate_limited",
		[ERR_IGNORED] = "error_ignored",
	},
	.init = frag_needed_init,
};

static struct gr_node_info info_ttl_exceeded = {
	.node = &ip_forward_ttl_exceeded_node,
	.type = GR_NODE_T_L3,
};

static struct gr_node_info info_no_route = {
	.node = &no_route_node,
	.type = GR_NODE_T_L3,
};

static struct gr_node_info info_frag_needed = {
	.node = &frag_needed_node,
	.type = GR_NODE_T_L3,
};

GR_NODE_REGISTER(info_ttl_exceeded);
GR_NODE_REGISTER(info_no_route);
GR_NODE_REGISTER(info_frag_needed);

GR_DROP_REGISTER(error_no_local_ip);
GR_DROP_REGISTER(error_rate_limited);
GR_DROP_REGISTER(error_ignored);
