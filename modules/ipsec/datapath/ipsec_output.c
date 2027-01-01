// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Thilak Raj Surendra Babu

#include "capture.h"
#include "graph.h"
#include "ip4.h"
#include "ip4_datapath.h"
#include "ip6_datapath.h"
#include "ipsec.h"
#include "l3.h"
#include "mbuf.h"
#include "rxtx.h"

#include <rte_cycles.h>
#include <rte_ip.h>

enum {
	IP_OUTPUT = 0,
	NO_SA,
	INVALID,
	IFACE_DOWN,
	EDGE_COUNT,
};

static inline void
trace_ipsec(struct rte_node *node, struct rte_mbuf *m, uint32_t spi, const struct iface *iface) {
	if (gr_mbuf_is_traced(m)) {
		struct trace_ipsec_data *t = gr_mbuf_trace_add(m, node, sizeof(*t));
		t->spi = spi;
		t->iface_id = iface ? iface->id : 0;
	}
}

// Encrypt a burst of packets of the same SA and send them to ip_output.
static void sa_output_burst(
	struct rte_graph *graph,
	struct rte_node *node,
	struct ipsec_sa *sa,
	const struct iface *iface,
	struct rte_mbuf **mbufs,
	uint16_t n
) {
	struct ipsec_sa_lcore_stats *stats = &sa->stats[rte_lcore_id()];
	struct fib4_memo memo = {0};
	struct rte_ipv4_hdr *outer;
	uint16_t k, i;

	IFACE_STATS_VARS(tx, self);

	for (i = 0; i < n; i++) {
		struct rte_mbuf *m = mbufs[i];
		// The inner packet starts at the beginning of the buffer.
		m->l2_len = 0;
		stats->bytes += rte_pktmbuf_pkt_len(m);
		IFACE_STATS_INC(tx, self, m, iface);
		capture_enqueue(iface, GR_CAPTURE_DIR_OUT, m);
		trace_ipsec(node, m, sa->conf.spi, iface);
	}

	// Both calls move the packets that failed at the end of the array.
	k = rte_ipsec_pkt_cpu_prepare(&sa->ss, mbufs, n);
	k = rte_ipsec_pkt_process(&sa->ss, mbufs, k);

	for (i = 0; i < k; i++) {
		struct rte_mbuf *m = mbufs[i];

		// rte_ipsec copied the header template and set the length.
		outer = rte_pktmbuf_mtod(m, struct rte_ipv4_hdr *);
		outer->hdr_checksum = 0;
		outer->hdr_checksum = rte_ipv4_cksum(outer);
		m->packet_type = RTE_PTYPE_L3_IPV4;
		m->ol_flags &= ~(RTE_MBUF_F_TX_IP_CKSUM | RTE_MBUF_F_TX_L4_MASK);

		mbuf_data(m)->iface = iface;
		l3_mbuf_data(m)->nh = fib4_lookup(
			&memo, sa->vrf_id, sa->conf.dst.ipv4, m->hash.rss
		);
		stats->packets++;
		rte_node_enqueue_x1(graph, node, IP_OUTPUT, m);
	}
	if (k > 0)
		stats->last_tsc = rte_rdtsc();
	for (; i < n; i++) {
		stats->errors++;
		rte_node_enqueue_x1(graph, node, INVALID, mbufs[i]);
	}

	IFACE_STATS_FLUSH(tx, self);
}

static uint16_t ipsec_output_process(
	struct rte_graph *graph,
	struct rte_node *node,
	void **objs,
	uint16_t nb_objs
) {
	struct rte_mbuf *burst[RTE_GRAPH_BURST_SIZE];
	const struct iface *iface, *burst_iface;
	struct ipsec_sa *sa, *burst_sa;
	struct iface_info_ipsec *info;
	uint16_t n_burst = 0;
	struct rte_mbuf *m;
	rte_edge_t edge;
	unsigned af;

	burst_sa = NULL;
	burst_iface = NULL;

	for (uint16_t i = 0; i < nb_objs; i++) {
		m = objs[i];
		sa = NULL;

		// Set by ip_output and ip6_output.
		iface = mbuf_data(m)->iface;
		if (iface == NULL || iface->type != GR_IFACE_TYPE_IPSEC) {
			edge = NO_SA;
			goto drop;
		}
		if (!(iface->flags & GR_IFACE_F_UP)) {
			edge = IFACE_DOWN;
			goto drop;
		}
		af = (m->packet_type & RTE_PTYPE_L3_MASK) == RTE_PTYPE_L3_IPV6 ? 1 : 0;
		info = iface_info_ipsec(iface);
		sa = atomic_load_explicit(&info->out_sa[af], memory_order_acquire);
		if (sa == NULL) {
			edge = NO_SA;
			goto drop;
		}

		// nb_objs may exceed the size of burst, e.g. after ip_fragment.
		if (n_burst > 0 && (sa != burst_sa || n_burst == RTE_DIM(burst))) {
			sa_output_burst(graph, node, burst_sa, burst_iface, burst, n_burst);
			n_burst = 0;
		}
		burst_sa = sa;
		burst_iface = iface;
		burst[n_burst++] = m;
		continue;
drop:
		trace_ipsec(node, m, sa ? sa->conf.spi : 0, iface);
		rte_node_enqueue_x1(graph, node, edge, m);
	}

	if (n_burst > 0)
		sa_output_burst(graph, node, burst_sa, burst_iface, burst, n_burst);

	return nb_objs;
}

static void ipsec_output_register(void) {
	ip_output_register_interface_type(GR_IFACE_TYPE_IPSEC, "ipsec_output");
	ip6_output_register_interface_type(GR_IFACE_TYPE_IPSEC, "ipsec_output");
}

static struct rte_node_register ipsec_output_node = {
	.name = "ipsec_output",

	.process = ipsec_output_process,

	.nb_edges = EDGE_COUNT,
	.next_nodes = {
		[IP_OUTPUT] = "ip_output",
		[NO_SA] = "ipsec_output_no_sa",
		[INVALID] = "ipsec_output_invalid",
		[IFACE_DOWN] = "iface_input_admin_down",
	},
};

static struct gr_node_info ipsec_output_info = {
	.node = &ipsec_output_node,
	.type = GR_NODE_T_L3,
	.register_callback = ipsec_output_register,
	.trace_format = trace_ipsec_format,
};

GR_NODE_REGISTER(ipsec_output_info);

GR_DROP_REGISTER(ipsec_output_no_sa);
GR_DROP_REGISTER(ipsec_output_invalid);
