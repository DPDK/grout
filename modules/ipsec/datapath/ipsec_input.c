// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Thilak Raj Surendra Babu

#include "capture.h"
#include "eth.h"
#include "graph.h"
#include "ip4_datapath.h"
#include "ipsec.h"
#include "mbuf.h"
#include "rxtx.h"

#include <rte_cycles.h>
#include <rte_esp.h>

#include <netinet/in.h>

enum {
	IP_INPUT = 0,
	IP6_INPUT,
	NO_SA,
	INVALID,
	IFACE_DOWN,
	EDGE_COUNT,
};

int trace_ipsec_format(char *buf, size_t len, const void *data, size_t /*data_len*/) {
	const struct trace_ipsec_data *t = data;
	const struct iface *iface = iface_from_id(t->iface_id);
	return snprintf(buf, len, "spi=0x%08x iface=%s", t->spi, iface ? iface->name : "[none]");
}

static inline void
trace_ipsec(struct rte_node *node, struct rte_mbuf *m, uint32_t spi, const struct iface *iface) {
	if (gr_mbuf_is_traced(m) || (iface && iface->flags & GR_IFACE_F_PACKET_TRACE)) {
		struct trace_ipsec_data *t = gr_mbuf_trace_add(m, node, sizeof(*t));
		t->spi = spi;
		t->iface_id = iface ? iface->id : 0;
	}
}

// Decrypt a burst of packets of the same SA and send them to their next node.
static void sa_input_burst(
	struct rte_graph *graph,
	struct rte_node *node,
	struct ipsec_sa *sa,
	const struct iface *iface,
	struct rte_mbuf **mbufs,
	uint16_t n
) {
	rte_edge_t edge = sa->conf.inner_af == GR_AF_IP4 ? IP_INPUT : IP6_INPUT;
	struct ipsec_sa_lcore_stats *stats = &sa->stats[rte_lcore_id()];
	struct eth_input_mbuf_data *eth_data;
	uint16_t k, i;

	IFACE_STATS_VARS(rx, self);

	for (i = 0; i < n; i++) {
		// rte_ipsec finds the ESP header after l2_len + l3_len bytes.
		mbufs[i]->l2_len = 0;
		mbufs[i]->l3_len = 0;
	}

	// Both calls move the packets that failed at the end of the array.
	// The replay window allows a single writer: see struct ipsec_sa.
	rte_spinlock_lock(&sa->in_lock);
	k = rte_ipsec_pkt_cpu_prepare(&sa->ss, mbufs, n);
	k = rte_ipsec_pkt_process(&sa->ss, mbufs, k);
	rte_spinlock_unlock(&sa->in_lock);

	for (i = 0; i < k; i++) {
		struct rte_mbuf *m = mbufs[i];

		// The hw checksum offload only applies to the outer packet.
		m->ol_flags &= ~(RTE_MBUF_F_RX_IP_CKSUM_MASK | RTE_MBUF_F_RX_L4_CKSUM_MASK);
		eth_data = eth_input_mbuf_data(m);
		eth_data->iface = iface;
		eth_data->domain = ETH_DOMAIN_LOCAL;
		eth_data->nh = NULL;
		stats->packets++;
		stats->bytes += rte_pktmbuf_pkt_len(m);
		IFACE_STATS_INC(rx, self, m, iface);
		capture_enqueue(iface, GR_CAPTURE_DIR_IN, m);
		trace_ipsec(node, m, sa->conf.spi, iface);
		rte_node_enqueue_x1(graph, node, edge, m);
	}
	if (k > 0)
		stats->last_tsc = rte_rdtsc();
	for (; i < n; i++) {
		stats->errors++;
		trace_ipsec(node, mbufs[i], sa->conf.spi, iface);
		rte_node_enqueue_x1(graph, node, INVALID, mbufs[i]);
	}

	IFACE_STATS_FLUSH(rx, self);
}

static uint16_t
ipsec_input_process(struct rte_graph *graph, struct rte_node *node, void **objs, uint16_t nb_objs) {
	struct rte_mbuf *burst[RTE_GRAPH_BURST_SIZE];
	const struct iface *iface, *burst_iface;
	struct ip_local_mbuf_data *ip_data;
	struct ipsec_sa *sa, *burst_sa;
	const struct rte_esp_hdr *esp;
	uint16_t n_burst = 0;
	struct rte_mbuf *m;
	rte_edge_t edge;
	uint32_t spi;

	burst_sa = NULL;
	burst_iface = NULL;

	for (uint16_t i = 0; i < nb_objs; i++) {
		m = objs[i];
		ip_data = ip_local_mbuf_data(m);
		spi = 0;
		sa = NULL;
		iface = NULL;

		// ip_input_local has removed the outer IPv4 header.
		esp = rte_pktmbuf_mtod(m, const struct rte_esp_hdr *);
		if (rte_pktmbuf_data_len(m) < sizeof(*esp)) {
			edge = INVALID;
			goto drop;
		}
		spi = rte_be_to_cpu_32(esp->spi);
		if (burst_sa != NULL && burst_sa->conf.spi == spi)
			sa = burst_sa;
		else
			sa = ipsec_sa_lookup_in(spi);
		if (sa == NULL || sa->conf.dst.ipv4 != ip_data->dst
		    || sa->vrf_id != ip_data->vrf_id) {
			sa = NULL;
			edge = NO_SA;
			goto drop;
		}
		// NULL if the interface is being destroyed, before its SAs.
		iface = iface_from_id(sa->iface_id);
		if (iface == NULL) {
			edge = NO_SA;
			goto drop;
		}
		if (!(iface->flags & GR_IFACE_F_UP)) {
			edge = IFACE_DOWN;
			goto drop;
		}

		// nb_objs may exceed the size of burst.
		if (n_burst > 0 && (sa != burst_sa || n_burst == RTE_DIM(burst))) {
			sa_input_burst(graph, node, burst_sa, burst_iface, burst, n_burst);
			n_burst = 0;
		}
		burst_sa = sa;
		burst_iface = iface;
		burst[n_burst++] = m;
		continue;
drop:
		trace_ipsec(node, m, spi, iface);
		rte_node_enqueue_x1(graph, node, edge, m);
	}

	if (n_burst > 0)
		sa_input_burst(graph, node, burst_sa, burst_iface, burst, n_burst);

	return nb_objs;
}

static void ipsec_input_register(void) {
	ip_input_local_add_proto(IPPROTO_ESP, "ipsec_input");
}

static struct rte_node_register ipsec_input_node = {
	.name = "ipsec_input",

	.process = ipsec_input_process,

	.nb_edges = EDGE_COUNT,
	.next_nodes = {
		[IP_INPUT] = "ip_input",
		[IP6_INPUT] = "ip6_input",
		[NO_SA] = "ipsec_input_no_sa",
		[INVALID] = "ipsec_input_invalid",
		[IFACE_DOWN] = "iface_input_admin_down",
	},
};

static struct gr_node_info ipsec_input_info = {
	.node = &ipsec_input_node,
	.type = GR_NODE_T_L3,
	.register_callback = ipsec_input_register,
	.trace_format = trace_ipsec_format,
};

GR_NODE_REGISTER(ipsec_input_info);

GR_DROP_REGISTER(ipsec_input_no_sa);
GR_DROP_REGISTER(ipsec_input_invalid);
