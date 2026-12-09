// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Robin Jarry

#include "conntrack.h"
#include "eth.h"
#include "graph.h"
#include "ip4.h"
#include "ip4_datapath.h"
#include "l3.h"
#include "log.h"
#include "loopback.h"
#include "trace.h"

#include <rte_byteorder.h>
#include <rte_ether.h>
#include <rte_mbuf.h>

LOG_TYPE("graph");

enum edges {
	FORWARD = 0,
	DNAT44_DYNAMIC,
	OUTPUT,
	LOCAL,
	NO_ROUTE,
	BAD_CHECKSUM,
	BAD_ADDR,
	BAD_LENGTH,
	BAD_VERSION,
	OTHER_HOST,
	EDGE_COUNT,
};

static rte_edge_t nh_type_edges[UINT_NUM_VALUES(gr_nh_type_t)] = {FORWARD};

void ip_input_register_nexthop_type(gr_nh_type_t type, const char *next_node) {
	const char *type_name = gr_nh_type_name(type);
	if (strcmp(type_name, "?") == 0)
		ABORT("invalid nexthop type=%u", type);
	if (nh_type_edges[type] != FORWARD)
		ABORT("next node already registered for nexthop type=%s", type_name);
	LOG(DEBUG, "ip_input: nh_type=%s -> %s", type_name, next_node);
	nh_type_edges[type] = gr_node_attach_parent("ip_input", next_node);
}

// Not an edge: the next hop of the packet is to be looked up.
#define LOOKUP EDGE_COUNT

// Validate the header and the destination of a packet. Return its edge, or
// LOOKUP if it needs a next hop.
static inline rte_edge_t
ip_input_check(const struct rte_mbuf *mbuf, const struct rte_ipv4_hdr *ip, eth_domain_t domain) {
	// RFC 1812 section 5.2.2 IP Header Validation
	//
	// (1) The packet length reported by the Link Layer must be large
	//     enough to hold the minimum length legal IP datagram (20 bytes).
	if (rte_pktmbuf_data_len(mbuf) < sizeof(struct rte_ipv4_hdr)) {
		// XXX: call rte_pktmuf_data_len is used to ensure that the IPv4 header
		// is located on the first segment. IPv4 headers located on the second,
		// third or subsequent segments, as well spanning segment boundaries, are
		// not currently handled.
		return BAD_LENGTH;
	}

	// (2) The IP checksum must be correct.
	if (!(mbuf->ol_flags & RTE_MBUF_F_RX_IP_CKSUM_MASK)) {
		// if this is not checked in H/W, check it.
		if (rte_ipv4_cksum(ip))
			return BAD_CHECKSUM;
	} else if (mbuf->ol_flags & RTE_MBUF_F_RX_IP_CKSUM_BAD) {
		// the "NONE" case is absorbed here as invalid, as no DPDK driver
		// should ever set this, and we support no Tx IP checksum offload.
		return BAD_CHECKSUM;
	}

	if (unlikely(ip->dst_addr == RTE_IPV4_ANY))
		return BAD_ADDR;

	// (3) The IP version number must be 4.  If the version number is not 4
	//     then the packet may be another version of IP, such as IPng or
	//     ST-II.
	if (ip->version != IPVERSION)
		return BAD_VERSION;

	// (4) The IP header length field must be large enough to hold the
	//     minimum length legal IP datagram (20 bytes = 5 words).
	if (rte_ipv4_hdr_len(ip) < sizeof(struct rte_ipv4_hdr))
		return BAD_LENGTH;

	// (5) The IP total length field must be large enough to hold the IP
	//     datagram header, whose length is specified in the IP header
	//     length field.
	if (rte_cpu_to_be_16(ip->total_length) < sizeof(struct rte_ipv4_hdr))
		return BAD_LENGTH;

	switch (domain) {
	case ETH_DOMAIN_LOOPBACK:
	case ETH_DOMAIN_LOCAL:
		// Packet sent to our ethernet address.
		break;
	case ETH_DOMAIN_BROADCAST:
	case ETH_DOMAIN_MULTICAST:
		// Non unicast ethernet destination. No need for a route lookup.
		return LOCAL;
	case ETH_DOMAIN_OTHER:
	case ETH_DOMAIN_UNKNOWN:
		// Drop all packets not sent to our ethernet address
		return OTHER_HOST;
	}

	if (unlikely(ip->dst_addr == IPV4_ADDR_BCAST || ip4_addr_is_mcast(ip->dst_addr)))
		return LOCAL;

	return LOOKUP;
}

// Return the edge of a packet whose next hop is nh, NULL without a route.
static inline rte_edge_t ip_input_route(
	struct rte_mbuf *mbuf,
	const struct rte_ipv4_hdr *ip,
	const struct iface *iface,
	eth_domain_t domain,
	const struct nexthop *nh
) {
	const struct nexthop_info_l3 *l3;
	rte_edge_t edge;

	if (nh == NULL)
		return NO_ROUTE;

	// Store the resolved next hop for ip_output to avoid a second route lookup.
	l3_mbuf_data(mbuf)->nh = nh;

	edge = nh_type_edges[nh->type];
	if (edge != FORWARD)
		return edge;

	// If the resolved next hop is local and the destination IP is ourselves,
	// send to ip_local.
	if (domain == ETH_DOMAIN_LOOPBACK)
		edge = OUTPUT;
	else if (nh->type == GR_NH_T_L3) {
		l3 = nexthop_info_l3(nh);
		if (l3->flags & GR_NH_F_LOCAL && ip->dst_addr == l3->ipv4) {
			edge = LOCAL;
			if (iface->flags & GR_IFACE_F_SNAT_DYNAMIC) {
				conn_flow_t flow = CONN_FLOW_REV;
				struct conn_key key;
				struct conn *conn;

				// XXX: All returning IP fragments will go to LOCAL
				// whether they are part of a conntrack or not.
				// We need reassembly to fix this.
				if (gr_conn_parse_key(iface, GR_AF_IP4, mbuf, &key)
				    && (conn = gr_conn_lookup(&key, &flow)) != NULL) {
					struct conn_mbuf_data *cd = conn_mbuf_data(mbuf);
					cd->conn = conn;
					cd->flow = flow;
					edge = DNAT44_DYNAMIC;
				}
			}
		}
	}
	return edge;
}

static uint16_t
ip_input_process(struct rte_graph *graph, struct rte_node *node, void **objs, uint16_t nb_objs) {
	// the destinations of a chunk of packets, looked up together
	const struct nexthop *nhs[RTE_GRAPH_BURST_SIZE];
	uint32_t flow_ids[RTE_GRAPH_BURST_SIZE];
	rte_edge_t edges[RTE_GRAPH_BURST_SIZE];
	uint16_t vrf_ids[RTE_GRAPH_BURST_SIZE];
	ip4_addr_t dsts[RTE_GRAPH_BURST_SIZE];
	struct eth_input_mbuf_data *e;
	const struct nexthop *nh;
	struct rte_ipv4_hdr *ip;
	uint16_t base, n, i, k;
	struct rte_mbuf *mbuf;

	for (base = 0; base < nb_objs; base += n) {
		n = RTE_MIN(nb_objs - base, RTE_GRAPH_BURST_SIZE);

		k = 0;
		for (i = 0; i < n; i++) {
			mbuf = objs[base + i];
			ip = rte_pktmbuf_mtod(mbuf, struct rte_ipv4_hdr *);
			e = eth_input_mbuf_data(mbuf);
			edges[i] = ip_input_check(mbuf, ip, e->domain);
			// A pre-resolved nexthop means the packet was handed over by a node
			// that already picked an adjacency, skip the route lookup.
			if (edges[i] == LOOKUP && likely(e->nh == NULL)) {
				vrf_ids[k] = e->iface->vrf_id;
				dsts[k] = ip->dst_addr;
				flow_ids[k++] = mbuf->hash.rss;
			}
		}
		if (k > 0)
			fib4_lookup_bulk(k, vrf_ids, dsts, flow_ids, nhs);

		k = 0;
		for (i = 0; i < n; i++) {
			mbuf = objs[base + i];
			ip = rte_pktmbuf_mtod(mbuf, struct rte_ipv4_hdr *);
			if (edges[i] == LOOKUP) {
				e = eth_input_mbuf_data(mbuf);
				nh = likely(e->nh == NULL) ? nhs[k++] : e->nh;
				edges[i] = ip_input_route(mbuf, ip, e->iface, e->domain, nh);
			}
			if (gr_mbuf_is_traced(mbuf)) {
				struct rte_ipv4_hdr *t = gr_mbuf_trace_add(mbuf, node, sizeof(*t));
				*t = *ip;
			}
			rte_node_enqueue_x1(graph, node, edges[i], mbuf);
		}
	}

	return nb_objs;
}

static void ip_input_register(void) {
	gr_eth_input_add_type(RTE_BE16(RTE_ETHER_TYPE_IPV4), "ip_input");
	loopback_input_add_type(RTE_BE16(RTE_ETHER_TYPE_IPV4), "ip_input");
	ip_input_register_nexthop_type(GR_NH_T_BLACKHOLE, "ip_blackhole");
	ip_input_register_nexthop_type(GR_NH_T_REJECT, "ip_error_dest_unreach");
}

static struct rte_node_register input_node = {
	.name = "ip_input",

	.process = ip_input_process,

	.nb_edges = EDGE_COUNT,
	.next_nodes = {
		[FORWARD] = "ip_forward",
		[DNAT44_DYNAMIC] = "dnat44_dynamic",
		[OUTPUT] = "ip_output",
		[LOCAL] = "ip_input_local",
		[NO_ROUTE] = "ip_error_dest_unreach",
		[BAD_CHECKSUM] = "ip_input_bad_checksum",
		[BAD_ADDR] = "ip_input_bad_address",
		[BAD_LENGTH] = "ip_input_bad_length",
		[BAD_VERSION] = "ip_input_bad_version",
		[OTHER_HOST] = "ip_input_other_host",
	},
};

static struct gr_node_info info = {
	.node = &input_node,
	.type = GR_NODE_T_L3,
	.register_callback = ip_input_register,
	.trace_format = (gr_trace_format_cb_t)trace_ip_format,
};

GR_NODE_REGISTER(info);

GR_DROP_REGISTER(ip_input_bad_checksum);
GR_DROP_REGISTER(ip_input_bad_address);
GR_DROP_REGISTER(ip_input_bad_length);
GR_DROP_REGISTER(ip_input_bad_version);
GR_DROP_REGISTER(ip_input_other_host);
GR_DROP_REGISTER(ip_blackhole);

#ifdef __GROUT_UNIT_TEST__
#include "_cmocka.h"

int gr_rte_log_type;
struct log_types log_types = STAILQ_HEAD_INITIALIZER(log_types);
struct node_infos node_infos = STAILQ_HEAD_INITIALIZER(node_infos);
mock_func(rte_edge_t, gr_node_attach_parent(const char *, const char *));
void fib4_lookup_bulk(
	unsigned n,
	const uint16_t *,
	const ip4_addr_t *,
	const uint32_t *,
	const struct nexthop **nhs
) {
	for (unsigned i = 0; i < n; i++)
		nhs[i] = mock_ptr_type(const struct nexthop *);
}
mock_func(void *, gr_mbuf_trace_add(struct rte_mbuf *, struct rte_node *, size_t));
mock_func(uint16_t, drop_packets(struct rte_graph *, struct rte_node *, void **, uint16_t));
mock_func(int, drop_format(char *, size_t, const void *, size_t));
mock_func(int, trace_ip_format(char *, size_t, const struct rte_ipv4_hdr *, size_t));
mock_func(void, gr_eth_input_add_type(rte_be16_t, const char *));
mock_func(void, loopback_input_add_type(rte_be16_t, const char *));
mock_func(
	bool,
	gr_conn_parse_key(
		const struct iface *,
		const addr_family_t,
		const struct rte_mbuf *,
		struct conn_key *
	)
);
mock_func(struct conn *, gr_conn_lookup(const struct conn_key *, conn_flow_t *));

struct fake_mbuf {
	struct rte_ipv4_hdr ipv4_hdr;
	struct rte_mbuf mbuf;
	uint8_t priv_data[GR_MBUF_PRIV_MAX_SIZE];
};

static struct iface iface;

static void ipv4_init_default_mbuf(struct fake_mbuf *fake_mbuf) {
	memset(fake_mbuf, 0, sizeof(struct fake_mbuf));
	fake_mbuf->ipv4_hdr.ihl = 5;
	fake_mbuf->ipv4_hdr.version = 4;
	fake_mbuf->ipv4_hdr.total_length = rte_cpu_to_be_16(sizeof(struct rte_ipv4_hdr));
	fake_mbuf->ipv4_hdr.type_of_service = 0;
	fake_mbuf->ipv4_hdr.packet_id = 1;
	fake_mbuf->ipv4_hdr.fragment_offset = 0;
	fake_mbuf->ipv4_hdr.time_to_live = 64;
	fake_mbuf->ipv4_hdr.next_proto_id = IPPROTO_RAW;
	fake_mbuf->ipv4_hdr.hdr_checksum = 0;
	fake_mbuf->ipv4_hdr.src_addr = RTE_IPV4(0, 3, 0, 1);
	fake_mbuf->ipv4_hdr.dst_addr = RTE_IPV4(1, 9, 8, 6);

	fake_mbuf->mbuf.buf_addr = &fake_mbuf->ipv4_hdr;
	fake_mbuf->mbuf.data_len = sizeof(struct rte_ipv4_hdr);
	fake_mbuf->mbuf.pkt_len = sizeof(struct rte_ipv4_hdr);
	fake_mbuf->mbuf.next = NULL;
	fake_mbuf->mbuf.nb_segs = 1;
	fake_mbuf->mbuf.ol_flags = 0;
	fake_mbuf->mbuf.packet_type = RTE_PTYPE_L3_IPV4;

	eth_input_mbuf_data(&fake_mbuf->mbuf)->iface = &iface;
	eth_input_mbuf_data(&fake_mbuf->mbuf)->domain = ETH_DOMAIN_LOCAL;
	eth_input_mbuf_data(&fake_mbuf->mbuf)->nh = NULL;
}

static void ip_input_invalid_mbuf_len(void **) {
	struct fake_mbuf fake_mbuf;
	void *obj = &fake_mbuf.mbuf;

	ipv4_init_default_mbuf(&fake_mbuf);

	fake_mbuf.ipv4_hdr.hdr_checksum = rte_ipv4_cksum(&fake_mbuf.ipv4_hdr);
	fake_mbuf.mbuf.data_len = sizeof(struct rte_ipv4_hdr) / 2;
	expect_uint_value(rte_node_enqueue_x1, next, BAD_LENGTH);
	ip_input_process(NULL, NULL, &obj, 1);
}

static void ip_input_invalid_cksum(void **) {
	struct fake_mbuf fake_mbuf;
	void *obj = &fake_mbuf.mbuf;

	ipv4_init_default_mbuf(&fake_mbuf);

	fake_mbuf.ipv4_hdr.hdr_checksum = 0x666;
	expect_uint_value(rte_node_enqueue_x1, next, BAD_CHECKSUM);
	ip_input_process(NULL, NULL, &obj, 1);
}

static void ip_input_invalid_version(void **) {
	struct fake_mbuf fake_mbuf;
	void *obj = &fake_mbuf.mbuf;

	ipv4_init_default_mbuf(&fake_mbuf);

	fake_mbuf.ipv4_hdr.version = 5;
	fake_mbuf.ipv4_hdr.hdr_checksum = rte_ipv4_cksum(&fake_mbuf.ipv4_hdr);
	expect_uint_value(rte_node_enqueue_x1, next, BAD_VERSION);
	ip_input_process(NULL, NULL, &obj, 1);
}

static void ip_input_invalid_ihl(void **) {
	struct fake_mbuf fake_mbuf;
	void *obj = &fake_mbuf.mbuf;

	ipv4_init_default_mbuf(&fake_mbuf);

	fake_mbuf.ipv4_hdr.version = 3;
	fake_mbuf.ipv4_hdr.hdr_checksum = rte_raw_cksum(
		&fake_mbuf.ipv4_hdr, sizeof(struct rte_ipv4_hdr)
	);
	expect_uint_value(rte_node_enqueue_x1, next, BAD_CHECKSUM);
	ip_input_process(NULL, NULL, &obj, 1);
}

static void ip_input_invalid_total_length(void **) {
	struct fake_mbuf fake_mbuf;
	void *obj = &fake_mbuf.mbuf;

	ipv4_init_default_mbuf(&fake_mbuf);

	fake_mbuf.ipv4_hdr.total_length = rte_cpu_to_be_16(sizeof(struct rte_ipv4_hdr) / 2);
	fake_mbuf.ipv4_hdr.hdr_checksum = rte_ipv4_cksum(&fake_mbuf.ipv4_hdr);
	expect_uint_value(rte_node_enqueue_x1, next, BAD_LENGTH);
	ip_input_process(NULL, NULL, &obj, 1);
}

static void ip_input_conntrack_dnat(void **) {
	struct fake_mbuf fake_mbuf;
	void *obj = &fake_mbuf.mbuf;

	ipv4_init_default_mbuf(&fake_mbuf);
	fake_mbuf.ipv4_hdr.hdr_checksum = rte_ipv4_cksum(&fake_mbuf.ipv4_hdr);

	struct nexthop nh = {.type = GR_NH_T_L3};
	struct nexthop_info_l3 *l3 = (struct nexthop_info_l3 *)nh.info;
	l3->flags = GR_NH_F_LOCAL;
	l3->ipv4 = fake_mbuf.ipv4_hdr.dst_addr;
	will_return(fib4_lookup_bulk, &nh);

	iface.flags |= GR_IFACE_F_SNAT_DYNAMIC;
	struct conn conn;
	will_return(gr_conn_parse_key, true);
	will_return(gr_conn_lookup, &conn);

	expect_uint_value(rte_node_enqueue_x1, next, DNAT44_DYNAMIC);
	ip_input_process(NULL, NULL, &obj, 1);
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(ip_input_invalid_mbuf_len),
		cmocka_unit_test(ip_input_invalid_cksum),
		cmocka_unit_test(ip_input_invalid_version),
		cmocka_unit_test(ip_input_invalid_ihl),
		cmocka_unit_test(ip_input_invalid_total_length),
		cmocka_unit_test(ip_input_conntrack_dnat),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
#endif
