// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Robin Jarry

#include "eth.h"
#include "graph.h"
#include "icmp6.h"
#include "lacp.h"
#include "log.h"
#include "mbuf.h"
#include "module.h"
#include "rxtx.h"
#include "snap.h"
#include "trace.h"
#include "worker.h"

#include <gr_assert.h>
#include <gr_macro.h>
#include <gr_net_types.h>

#include <rte_arp.h>
#include <rte_byteorder.h>
#include <rte_ether.h>
#include <rte_icmp.h>
#include <rte_ip6.h>
#include <rte_mempool.h>
#include <rte_ring.h>
#include <rte_tcp.h>
#include <rte_udp.h>
#include <rte_vxlan.h>

LOG_TYPE("trace");

static inline const char *eth_type_str(rte_be16_t type) {
	switch (type) {
	case RTE_BE16(RTE_ETHER_TYPE_IPV4):
		return "IP";
	case RTE_BE16(RTE_ETHER_TYPE_IPV6):
		return "IPv6";
	case RTE_BE16(RTE_ETHER_TYPE_ARP):
		return "ARP";
	case RTE_BE16(RTE_ETHER_TYPE_VLAN):
		return "VLAN";
	case RTE_BE16(RTE_ETHER_TYPE_QINQ):
		return "QinQ";
	case RTE_BE16(RTE_ETHER_TYPE_SLOW):
		return "LACP";
	case RTE_BE16(RTE_ETHER_TYPE_LLDP):
		return "LLDP";
	case RTE_BE16(RTE_ETHER_TYPE_MPLS):
		return "MPLS";
	case RTE_BE16(RTE_ETHER_TYPE_1588):
		return "PTP";
	case RTE_BE16(ETHER_TYPE_JUMBO_LLC):
		return "Jumbo LLC";
	}
	return NULL;
}

int eth_type_format(char *buf, size_t len, rte_be16_t type) {
	const char *str = eth_type_str(type);
	if (str)
		return snprintf(buf, len, "%s(0x%04x)", str, rte_be_to_cpu_16(type));
	return snprintf(buf, len, "0x%04x", rte_be_to_cpu_16(type));
}

static inline const char *ip_proto_str(uint8_t proto) {
	switch (proto) {
	case IPPROTO_HOPOPTS:
		return "HOPOPT";
	case IPPROTO_ICMP:
		return "ICMP";
	case IPPROTO_IGMP:
		return "IGMP";
	case IPPROTO_IPIP:
		return "IPIP";
	case IPPROTO_TCP:
		return "TCP";
	case IPPROTO_UDP:
		return "UDP";
	case IPPROTO_IPV6:
		return "IPv6";
	case IPPROTO_ROUTING:
		return "RouteOpts";
	case IPPROTO_FRAGMENT:
		return "FragOpts";
	case IPPROTO_GRE:
		return "GRE";
	case IPPROTO_ESP:
		return "ESP";
	case IPPROTO_AH:
		return "AH";
	case IPPROTO_MTP:
		return "MTP";
	case IPPROTO_ICMPV6:
		return "ICMPv6";
	case IPPROTO_NONE:
		return "NoNext";
	case IPPROTO_DSTOPTS:
		return "DstOpts";
	case IPPROTO_SCTP:
		return "SCTP";
	case IPPROTO_RAW:
		return "Raw";
	case GR_IPPROTO_EIGRP:
		return "EIGRP";
	case GR_IPPROTO_OSPF:
		return "OSPF";
	}
	return NULL;
}

int ip_proto_format(char *buf, size_t len, uint8_t proto) {
	const char *str = ip_proto_str(proto);
	if (str)
		return snprintf(buf, len, "%s(%d)", str, proto);
	return snprintf(buf, len, "%d", proto);
}

int trace_arp_format(char *buf, size_t len, const struct rte_arp_hdr *arp, size_t /*data_len*/) {
	struct rte_ether_addr sha = arp->arp_data.arp_sha;
	ip4_addr_t sip = arp->arp_data.arp_sip;
	ip4_addr_t tip = arp->arp_data.arp_tip;

	switch (arp->arp_opcode) {
	case RTE_BE16(RTE_ARP_OP_REQUEST):
		if (tip == sip)
			return snprintf(buf, len, "announce " IP4_F " is at " ETH_F, &sip, &sha);
		return snprintf(buf, len, "request who has " IP4_F "? tell " IP4_F, &tip, &sip);
	case RTE_BE16(RTE_ARP_OP_REPLY):
		return snprintf(buf, len, "reply " IP4_F " is at " ETH_F, &sip, &sha);
	}
	return snprintf(buf, len, "opcode=%u", rte_be_to_cpu_16(arp->arp_opcode));
}

int trace_lacp_format(char *buf, size_t len, const struct lacp_pdu *lacp, size_t /*data_len*/) {
	size_t n = 0;

	if (lacp->actor.state & LACP_STATE_ACTIVE)
		SAFE_BUF(snprintf, len, "%s%s", n > 0 ? " " : "", "active");
	if (lacp->actor.state & LACP_STATE_FAST)
		SAFE_BUF(snprintf, len, "%s%s", n > 0 ? " " : "", "fast");
	if (lacp->actor.state & LACP_STATE_AGGREGATABLE)
		SAFE_BUF(snprintf, len, "%s%s", n > 0 ? " " : "", "aggreg");
	if (lacp->actor.state & LACP_STATE_SYNCHRONIZED)
		SAFE_BUF(snprintf, len, "%s%s", n > 0 ? " " : "", "sync");
	if (lacp->actor.state & LACP_STATE_COLLECTING)
		SAFE_BUF(snprintf, len, "%s%s", n > 0 ? " " : "", "collect");
	if (lacp->actor.state & LACP_STATE_DISTRIBUTING)
		SAFE_BUF(snprintf, len, "%s%s", n > 0 ? " " : "", "distrib");
	if (lacp->actor.state & LACP_STATE_DEFAULTED)
		SAFE_BUF(snprintf, len, "%s%s", n > 0 ? " " : "", "fault");
	if (lacp->actor.state & LACP_STATE_EXPIRED)
		SAFE_BUF(snprintf, len, "%s%s", n > 0 ? " " : "", "expired");

	return n;
err:
	return -1;
}

int trace_ip_format(char *buf, size_t len, const struct rte_ipv4_hdr *ip, size_t /*data_len*/) {
	ip4_addr_t src = ip->src_addr;
	ip4_addr_t dst = ip->dst_addr;
	size_t n = 0;
	SAFE_BUF(snprintf, len, IP4_F " > " IP4_F " ttl=%hhu proto=", &src, &dst, ip->time_to_live);
	SAFE_BUF(ip_proto_format, len, ip->next_proto_id);
	return n;
err:
	return -1;
}

int trace_ip6_format(char *buf, size_t len, const struct rte_ipv6_hdr *ip6, size_t /*data_len*/) {
	struct rte_ipv6_addr src = ip6->src_addr;
	struct rte_ipv6_addr dst = ip6->dst_addr;
	size_t n = 0;

	SAFE_BUF(snprintf, len, IP6_F " > " IP6_F " ttl=%hhu proto=", &src, &dst, ip6->hop_limits);
	SAFE_BUF(ip_proto_format, len, ip6->proto);

	return n;
err:
	return -1;
}

int trace_icmp_format(
	char *buf,
	size_t len,
	const struct rte_icmp_hdr *icmp,
	size_t /*data_len*/
) {
	switch (icmp->icmp_type) {
	case RTE_ICMP_TYPE_ECHO_REQUEST:
		if (icmp->icmp_code == 0)
			return snprintf(
				buf,
				len,
				"echo request id=%u seq=%u",
				rte_be_to_cpu_16(icmp->icmp_ident),
				rte_be_to_cpu_16(icmp->icmp_seq_nb)
			);
		break;
	case RTE_ICMP_TYPE_ECHO_REPLY:
		if (icmp->icmp_code == 0)
			return snprintf(
				buf,
				len,
				"echo reply id=%u seq=%u",
				rte_be_to_cpu_16(icmp->icmp_ident),
				rte_be_to_cpu_16(icmp->icmp_seq_nb)
			);
		break;
	case RTE_ICMP_TYPE_DEST_UNREACHABLE:
		switch (icmp->icmp_code) {
		case RTE_ICMP_CODE_UNREACH_NET:
			return snprintf(buf, len, "network unreachable");
		case RTE_ICMP_CODE_UNREACH_HOST:
			return snprintf(buf, len, "host unreachable");
		case RTE_ICMP_CODE_UNREACH_PROTO:
			return snprintf(buf, len, "protocol unreachable");
		case RTE_ICMP_CODE_UNREACH_PORT:
			return snprintf(buf, len, "port unreachable");
		case RTE_ICMP_CODE_UNREACH_FRAG:
			return snprintf(buf, len, "fragmentation needed and DF set");
		case RTE_ICMP_CODE_UNREACH_SRC:
			return snprintf(buf, len, "source route failed");
		}
		return snprintf(buf, len, "destination unreachable code=%hhu", icmp->icmp_code);
	case RTE_ICMP_TYPE_TTL_EXCEEDED:
		switch (icmp->icmp_code) {
		case RTE_ICMP_CODE_TTL_EXCEEDED:
			return snprintf(buf, len, "ttl exceeded in transit");
		case RTE_ICMP_CODE_TTL_FRAG:
			return snprintf(buf, len, "fragment reassembly time exceeded");
		}
		return snprintf(buf, len, "time exceeded code=%hhu", icmp->icmp_code);
	}
	return snprintf(buf, len, "type=%hhu code=%hhu", icmp->icmp_type, icmp->icmp_code);
}

int trace_icmp6_format(char *buf, size_t len, const struct icmp6 *icmp6, size_t payload_len) {
	const struct icmp6_opt *opt = NULL;
	char dst[INET6_ADDRSTRLEN];
	size_t n = 0;

	switch (icmp6->type) {
	case ICMP6_ERR_DEST_UNREACH:
		SAFE_BUF(snprintf, len, "destination unreachable");
		payload_len -= sizeof(struct icmp6_err_dest_unreach);
		break;
	case ICMP6_ERR_PKT_TOO_BIG:
		SAFE_BUF(snprintf, len, "packet too big");
		payload_len -= sizeof(struct icmp6_err_pkt_too_big);
		break;
	case ICMP6_ERR_TTL_EXCEEDED:
		SAFE_BUF(snprintf, len, "ttl exceeded");
		payload_len -= sizeof(struct icmp6_err_ttl_exceeded);
		break;
	case ICMP6_ERR_PARAM_PROBLEM:
		SAFE_BUF(snprintf, len, "parameter problem");
		payload_len -= sizeof(struct icmp6_err_param_problem);
		break;
	case ICMP6_TYPE_ECHO_REQUEST: {
		const struct icmp6_echo_request *req = PAYLOAD(icmp6);
		payload_len -= sizeof(*req);
		SAFE_BUF(
			snprintf,
			len,
			"echo request id=%u seq=%u",
			rte_be_to_cpu_16(req->ident),
			rte_be_to_cpu_16(req->seqnum)
		);
		break;
	}
	case ICMP6_TYPE_ECHO_REPLY: {
		const struct icmp6_echo_reply *reply = PAYLOAD(icmp6);
		payload_len -= sizeof(*reply);
		SAFE_BUF(
			snprintf,
			len,
			"echo reply id=%u seq=%u",
			rte_be_to_cpu_16(reply->ident),
			rte_be_to_cpu_16(reply->seqnum)
		);
		break;
	}
	case ICMP6_TYPE_ROUTER_SOLICIT:
		SAFE_BUF(snprintf, len, "router solicit");
		payload_len -= sizeof(struct icmp6_router_solicit);
		opt = RTE_PTR_ADD(icmp6, sizeof(*icmp6) + sizeof(struct icmp6_router_solicit));
		break;
	case ICMP6_TYPE_ROUTER_ADVERT:
		SAFE_BUF(snprintf, len, "router advert");
		payload_len -= sizeof(struct icmp6_router_advert);
		opt = RTE_PTR_ADD(icmp6, sizeof(*icmp6) + sizeof(struct icmp6_router_advert));
		break;
	case ICMP6_TYPE_NEIGH_SOLICIT: {
		const struct icmp6_neigh_solicit *ns = PAYLOAD(icmp6);
		payload_len -= sizeof(*ns);
		inet_ntop(AF_INET6, &ns->target, dst, sizeof(dst));
		SAFE_BUF(snprintf, len, "neigh solicit who has %s?", dst);
		opt = PAYLOAD(ns);
		break;
	}
	case ICMP6_TYPE_NEIGH_ADVERT: {
		const struct icmp6_neigh_advert *na = PAYLOAD(icmp6);
		payload_len -= sizeof(*na);
		inet_ntop(AF_INET6, &na->target, dst, sizeof(dst));
		SAFE_BUF(
			snprintf,
			len,
			"neigh advert %s is at (solicited=%u)",
			dst,
			(na->flags & ICMP6_NA_F_SOLICITED) != 0
		);
		opt = PAYLOAD(na);
		break;
	}
	default:
		SAFE_BUF(snprintf, len, "type=%hhu code=%hhu", icmp6->type, icmp6->code);
		payload_len = 0;
		break;
	}

	while (payload_len >= 8 && opt != NULL) {
		switch (opt->type) {
		case ICMP6_OPT_SRC_LLADDR: {
			const struct icmp6_opt_lladdr *ll = PAYLOAD(opt);
			const struct rte_ether_addr mac = ll->mac;
			SAFE_BUF(snprintf, len, " / Option src_lladdr=" ETH_F, &mac);
			break;
		}
		case ICMP6_OPT_TARGET_LLADDR: {
			const struct icmp6_opt_lladdr *ll = PAYLOAD(opt);
			const struct rte_ether_addr mac = ll->mac;
			SAFE_BUF(snprintf, len, " / Option target_lladdr=" ETH_F, &mac);
			break;
		}
		default:
			SAFE_BUF(
				snprintf,
				len,
				" / Option type=%hhu len=%u(%u)",
				opt->type,
				opt->len * 8,
				opt->len
			);
			break;
		}
		payload_len -= opt->len * 8;
		opt = RTE_PTR_ADD(opt, opt->len * 8);
	}

	return n;
err:
	return -1;
}

int trace_tcp_format(char *buf, size_t len, const struct rte_tcp_hdr *tcp) {
	size_t n = 0;

	SAFE_BUF(
		snprintf,
		len,
		"%u > %u cksum=%#04x flags=",
		rte_be_to_cpu_16(tcp->src_port),
		rte_be_to_cpu_16(tcp->dst_port),
		rte_be_to_cpu_16(tcp->cksum)
	);

	if (tcp->tcp_flags & RTE_TCP_FIN_FLAG)
		SAFE_BUF(snprintf, len, "F");
	if (tcp->tcp_flags & RTE_TCP_SYN_FLAG)
		SAFE_BUF(snprintf, len, "S");
	if (tcp->tcp_flags & RTE_TCP_RST_FLAG)
		SAFE_BUF(snprintf, len, "R");
	if (tcp->tcp_flags & RTE_TCP_PSH_FLAG)
		SAFE_BUF(snprintf, len, "P");
	if (tcp->tcp_flags & RTE_TCP_ACK_FLAG)
		SAFE_BUF(snprintf, len, "A");
	if (tcp->tcp_flags & RTE_TCP_URG_FLAG)
		SAFE_BUF(snprintf, len, "U");
	if (tcp->tcp_flags & RTE_TCP_ECE_FLAG)
		SAFE_BUF(snprintf, len, "E");
	if (tcp->tcp_flags & RTE_TCP_CWR_FLAG)
		SAFE_BUF(snprintf, len, "C");

	return n;
err:
	return -1;
}

int trace_udp_format(char *buf, size_t len, const struct rte_udp_hdr *udp) {
	return snprintf(
		buf,
		len,
		"%u > %u cksum=%#04x",
		rte_be_to_cpu_16(udp->src_port),
		rte_be_to_cpu_16(udp->dst_port),
		rte_be_to_cpu_16(udp->dgram_cksum)
	);
}

static int trace_snap_format(char *buf, size_t len, const struct rte_ether_addr *dst) {
	static const struct rte_ether_addr isis_level1 = {{0x01, 0x80, 0xc2, 0x00, 0x00, 0x14}};
	static const struct rte_ether_addr isis_level2 = {{0x01, 0x80, 0xc2, 0x00, 0x00, 0x15}};
	static const struct rte_ether_addr isis_all = {{0x09, 0x00, 0x2B, 0x00, 0x00, 0x05}};
	static const struct rte_ether_addr stp_dst = {{0x01, 0x80, 0xc2, 0x00, 0x00, 0x00}};
	size_t n = 0;

	SAFE_BUF(snprintf, len, " / SNAP");
	if (rte_is_same_ether_addr(dst, &stp_dst)) {
		SAFE_BUF(snprintf, len, " / STP");
	} else if (rte_is_same_ether_addr(dst, &isis_level1)) {
		SAFE_BUF(snprintf, len, " / IS-IS all Level 1 IS's");
	} else if (rte_is_same_ether_addr(dst, &isis_level2)) {
		SAFE_BUF(snprintf, len, " / IS-IS all Level 2 IS's");
	} else if (rte_is_same_ether_addr(dst, &isis_all)) {
		SAFE_BUF(snprintf, len, " / IS-IS all routers");
	}
	return n;
err:
	return -1;
}

// Mutually recursive to follow tunnel encapsulations: VXLAN carries an inner
// Ethernet frame, SRv6 carries an inner IPv4/IPv6/Ethernet packet.
static int trace_ether(char *buf, size_t len, const struct rte_ether_hdr *, size_t pkt_len);
static int trace_ipv4(char *buf, size_t len, const struct rte_ipv4_hdr *, size_t pkt_len);
static int trace_ipv6(char *buf, size_t len, const struct rte_ipv6_hdr *, size_t pkt_len);

// Dump the SRH segment list in path order (last_entry down to 0).
static int
trace_srh(char *buf, size_t len, const struct rte_ipv6_routing_ext *sr, size_t ext_size) {
	const struct rte_ipv6_addr *segs = PAYLOAD(sr);
	size_t n = 0;

	SAFE_BUF(snprintf, len, " / SRH segleft=%u", sr->segments_left);

	// only dump the segment list if it fully fits in the extension header
	if (ext_size >= sizeof(*sr) + (sr->last_entry + 1) * sizeof(*segs)) {
		SAFE_BUF(snprintf, len, " [");
		for (int i = sr->last_entry; i >= 0; i--)
			SAFE_BUF(snprintf, len, IP6_F "%s", &segs[i], i > 0 ? " " : "");
		SAFE_BUF(snprintf, len, "]");
	}

	return n;
err:
	return -1;
}

static int trace_udp(char *buf, size_t len, const struct rte_udp_hdr *udp, size_t pkt_len) {
	const struct rte_vxlan_hdr *vxlan;
	size_t data_len;
	size_t n = 0;

	if (pkt_len < sizeof(*udp))
		return n;

	SAFE_BUF(snprintf, len, " / UDP ");
	SAFE_BUF(trace_udp_format, len, udp);

	data_len = RTE_MIN(rte_be_to_cpu_16(udp->dgram_len), pkt_len);
	if (data_len < sizeof(*udp))
		return n;
	data_len -= sizeof(*udp);

	if (udp->dst_port == RTE_BE16(RTE_VXLAN_DEFAULT_PORT) && data_len >= sizeof(*vxlan)) {
		vxlan = PAYLOAD(udp);
		data_len -= sizeof(*vxlan);
		SAFE_BUF(snprintf, len, " / VXLAN vni=%u", rte_be_to_cpu_32(vxlan->vx_vni) >> 8);
		if (vxlan->flag_i && data_len >= sizeof(struct rte_ether_hdr))
			SAFE_BUF(trace_ether, len, PAYLOAD(vxlan), data_len);
	}

	return n;
err:
	return -1;
}

static int trace_ipv4(char *buf, size_t len, const struct rte_ipv4_hdr *ip, size_t pkt_len) {
	size_t hdr_len, data_len;
	const void *payload;
	size_t n = 0;

	if (pkt_len < sizeof(*ip))
		return n;

	SAFE_BUF(snprintf, len, " / IP ");
	SAFE_BUF(trace_ip_format, len, ip, sizeof(*ip));

	hdr_len = rte_ipv4_hdr_len(ip);
	data_len = RTE_MIN(rte_be_to_cpu_16(ip->total_length), pkt_len);
	if (hdr_len < sizeof(*ip) || hdr_len > data_len)
		return n;
	payload = RTE_PTR_ADD(ip, hdr_len);
	data_len -= hdr_len;

	switch (ip->next_proto_id) {
	case IPPROTO_ICMP:
		if (data_len < sizeof(struct rte_icmp_hdr))
			break;
		SAFE_BUF(snprintf, len, " / ICMP ");
		SAFE_BUF(trace_icmp_format, len, payload, data_len);
		break;
	case IPPROTO_TCP:
		if (data_len < sizeof(struct rte_tcp_hdr))
			break;
		SAFE_BUF(snprintf, len, " / TCP ");
		SAFE_BUF(trace_tcp_format, len, payload);
		break;
	case IPPROTO_UDP:
		SAFE_BUF(trace_udp, len, payload, data_len);
		break;
	case IPPROTO_IPIP:
		SAFE_BUF(trace_ipv4, len, payload, data_len);
		break;
	case IPPROTO_IPV6:
		SAFE_BUF(trace_ipv6, len, payload, data_len);
		break;
	}

	return n;
err:
	return -1;
}

static int trace_ipv6(char *buf, size_t len, const struct rte_ipv6_hdr *ip6, size_t pkt_len) {
	uint16_t payload_len;
	const void *payload;
	uint8_t proto;
	size_t n = 0;

	if (pkt_len < sizeof(*ip6))
		return n;

	SAFE_BUF(snprintf, len, " / IPv6 ");
	SAFE_BUF(trace_ip6_format, len, ip6, sizeof(*ip6));
	payload_len = RTE_MIN(rte_be_to_cpu_16(ip6->payload_len), pkt_len - sizeof(*ip6));
	proto = ip6->proto;

	payload = PAYLOAD(ip6);
	// rte_ipv6_get_next_ext() reads up to 2 bytes of the extension header.
	while (payload_len >= 2) {
		size_t ext_size = 0;
		int next_proto = rte_ipv6_get_next_ext(payload, proto, &ext_size);
		if (next_proto < 0)
			break;
		if (ext_size == 0 || ext_size > payload_len)
			break;
		if (proto == IPPROTO_ROUTING
		    && ((const struct rte_ipv6_routing_ext *)payload)->type
			    == RTE_IPV6_SRCRT_TYPE_4)
			SAFE_BUF(trace_srh, len, payload, ext_size);
		else if (proto != IPPROTO_HOPOPTS)
			SAFE_BUF(snprintf, len, " Ext(%hhu len=%zu)", proto, ext_size);
		payload_len -= ext_size;
		proto = next_proto;
		payload = RTE_PTR_ADD(payload, ext_size);
	}

	switch (proto) {
	case IPPROTO_ICMPV6:
		if (payload_len < sizeof(struct icmp6))
			break;
		SAFE_BUF(snprintf, len, " / ICMPv6 ");
		SAFE_BUF(trace_icmp6_format, len, payload, payload_len);
		break;
	case IPPROTO_TCP:
		if (payload_len < sizeof(struct rte_tcp_hdr))
			break;
		SAFE_BUF(snprintf, len, " / TCP ");
		SAFE_BUF(trace_tcp_format, len, payload);
		break;
	case IPPROTO_UDP:
		SAFE_BUF(trace_udp, len, payload, payload_len);
		break;
	case IPPROTO_IPIP:
		SAFE_BUF(trace_ipv4, len, payload, payload_len);
		break;
	case IPPROTO_IPV6:
		SAFE_BUF(trace_ipv6, len, payload, payload_len);
		break;
	case IPPROTO_ETHERNET:
		SAFE_BUF(trace_ether, len, payload, payload_len);
		break;
	}

	return n;
err:
	return -1;
}

// Dispatch on the ethertype and dissect the payload starting at offset.
static int
trace_eth_payload(char *buf, size_t len, const struct rte_ether_hdr *eth, size_t pkt_len) {
	size_t n = 0;

	// ETHERTYPE are greater than 1536 (0x600)
	// If this is not the case, this represent the len of the SNAP frame
	if (rte_be_to_cpu_16(eth->ether_type) < 0x600) {
		SAFE_BUF(trace_snap_format, len, &eth->dst_addr);
		return n;
	}

	switch (eth->ether_type) {
	case RTE_BE16(RTE_ETHER_TYPE_IPV4):
		SAFE_BUF(trace_ipv4, len, PAYLOAD(eth), pkt_len);
		break;
	case RTE_BE16(RTE_ETHER_TYPE_IPV6):
		SAFE_BUF(trace_ipv6, len, PAYLOAD(eth), pkt_len);
		break;
	case RTE_BE16(RTE_ETHER_TYPE_ARP):
		if (pkt_len < sizeof(struct rte_arp_hdr))
			break;
		SAFE_BUF(snprintf, len, " / ARP ");
		SAFE_BUF(trace_arp_format, len, PAYLOAD(eth), pkt_len);
		break;
	case RTE_BE16(RTE_ETHER_TYPE_1588):
		SAFE_BUF(snprintf, len, " / PTP");
		break;
	case RTE_BE16(RTE_ETHER_TYPE_LLDP):
		SAFE_BUF(snprintf, len, " / LLDP");
		break;
	case RTE_BE16(RTE_ETHER_TYPE_MPLS):
		SAFE_BUF(snprintf, len, " / MPLS");
		break;
	case RTE_BE16(RTE_ETHER_TYPE_SLOW):
		if (pkt_len < sizeof(struct lacp_pdu))
			break;
		SAFE_BUF(snprintf, len, " / LACP ");
		SAFE_BUF(trace_lacp_format, len, PAYLOAD(eth), pkt_len);
		break;
	case RTE_BE16(ETHER_TYPE_JUMBO_LLC):
		SAFE_BUF(snprintf, len, " / Jumbo LLC");
		SAFE_BUF(trace_snap_format, len, &eth->dst_addr);
		break;
	default:
		SAFE_BUF(snprintf, len, " type=");
		SAFE_BUF(eth_type_format, len, eth->ether_type);
		break;
	}

	return n;
err:
	return -1;
}

// Dissect an inner Ethernet frame exposed by VXLAN or SRv6 decapsulation.
static int trace_ether(char *buf, size_t len, const struct rte_ether_hdr *eth, size_t pkt_len) {
	size_t n = 0;

	if (pkt_len < sizeof(*eth))
		return n;

	SAFE_BUF(snprintf, len, " / Ethernet " ETH_F " > " ETH_F, &eth->src_addr, &eth->dst_addr);
	SAFE_BUF(trace_eth_payload, len, eth, pkt_len - sizeof(*eth));

	return n;
err:
	return -1;
}

void trace_log_packet(const struct rte_mbuf *m, const char *node, const char *iface) {
	const struct iface_mbuf_data *d = iface_mbuf_data((void *)m);
	const struct rte_ether_hdr *eth;
	struct rte_ether_addr src, dst;
	char buf[BUFSIZ];
	size_t n = 0;

	eth = rte_pktmbuf_mtod(m, const struct rte_ether_hdr *);
	src = eth->src_addr;
	dst = eth->dst_addr;

	SAFE_BUF(snprintf, sizeof(buf), ETH_F " > " ETH_F, &src, &dst);

	if (d->vlan_id != 0)
		SAFE_BUF(snprintf, sizeof(buf), " / VLAN id=%u", d->vlan_id);

	SAFE_BUF(trace_eth_payload, sizeof(buf), eth, m->pkt_len - sizeof(*eth));

	SAFE_BUF(snprintf, sizeof(buf), ", (pkt_len=%u)", m->pkt_len);

	rte_log(RTE_LOG_NOTICE, _gr_log.type_id, "TRACE: [%s %s] %s\n", node, iface, buf);
	return;
err:
	LOG(ERR, "[%s %s] snprintf failed: %s", node, iface, strerror(errno));
}

#define PACKET_COUNT_MAX RTE_GRAPH_BURST_SIZE

static struct rte_mempool *trace_pool;
static struct rte_ring *traced_packets;
static _Thread_local __rte_cache_aligned uint8_t trace_scratch[GR_TRACE_ITEM_MAX_LEN];

static void free_trace(struct gr_trace_item *t) {
	// free the whole chain of trace items
	while (t != NULL) {
		struct gr_trace_item *next = STAILQ_NEXT(t, next);
		rte_mempool_put(trace_pool, t);
		t = next;
	}
}

// Reclaim a completed trace when possible. If every trace item is attached to
// an in-flight packet there is nothing safe to reclaim: abandon tracing for
// the current packet instead of spinning a datapath worker indefinitely while
// it owns an mbuf. A worker stalled here can eventually exhaust the shared
// packet pool and starve the FRR control-plane TAPs.
static bool trace_item_get(struct rte_mbuf *m, struct gr_trace_item **t) {
	while (rte_mempool_get(trace_pool, (void **)t) < 0) {
		struct gr_trace_item *oldest = NULL;

		if (rte_ring_dequeue(traced_packets, (void **)&oldest) < 0) {
			struct gr_trace_head *traces = gr_mbuf_traces(m);

			free_trace(STAILQ_FIRST(traces));
			STAILQ_INIT(traces);
			return false;
		}
		free_trace(oldest);
	}

	return true;
}

void *gr_mbuf_trace_add(struct rte_mbuf *m, struct rte_node *node, size_t data_len) {
	struct gr_trace_head *traces = gr_mbuf_traces(m);
	struct gr_trace_item *trace;

	// Every caller passes a compile time constant size, so this folds away
	// completely. Keep it a plain gr_assert(): it costs nothing on the datapath
	// and an oversized item would write past trace->data.
	gr_assert(data_len <= GR_TRACE_ITEM_MAX_LEN);

	if (!trace_item_get(m, &trace))
		return trace_scratch;

	trace->node_id = node->id;
	trace->parent_id = node->parent_id;
	trace->len = data_len;

	if (STAILQ_EMPTY(traces)) {
		clock_gettime(CLOCK_REALTIME_COARSE, &trace->ts);
		trace->cpu_id = rte_lcore_id();
		STAILQ_INSERT_HEAD(traces, trace, next);
	} else {
		STAILQ_INSERT_TAIL(traces, trace, next);
	}

	return trace->data;
}

void gr_mbuf_trace_copy(struct rte_mbuf *dst, struct rte_mbuf *src) {
	struct gr_trace_head *src_traces = gr_mbuf_traces(src);
	struct gr_trace_head *dst_traces = gr_mbuf_traces(dst);
	struct gr_trace_item *src_trace, *dst_trace;

	// Reset trace head
	STAILQ_INIT(dst_traces);

	// Copy each trace item from source to destination
	STAILQ_FOREACH (src_trace, src_traces, next) {
		// Allocate new trace item for destination
		if (!trace_item_get(dst, &dst_trace))
			return;

		// Copy all trace item data
		dst_trace->ts = src_trace->ts;
		dst_trace->cpu_id = src_trace->cpu_id;
		dst_trace->node_id = src_trace->node_id;
		dst_trace->parent_id = src_trace->parent_id;
		dst_trace->len = src_trace->len;
		memcpy(dst_trace->data, src_trace->data, src_trace->len);

		// Add to destination trace chain
		STAILQ_INSERT_TAIL(dst_traces, dst_trace, next);
	}
}

void gr_mbuf_trace_finish(struct rte_mbuf *m) {
	struct gr_trace_head *traces = gr_mbuf_traces(m);
	struct gr_trace_item *trace = STAILQ_FIRST(traces);

	if (trace == NULL)
		return;

	while (rte_ring_enqueue(traced_packets, trace) == -ENOBUFS) {
		void *oldest = NULL;
		rte_ring_dequeue(traced_packets, &oldest);
		free_trace(oldest);
	}

	// Reset trace head to NULL to remove all references to the trace items.
	// This is also to ensure that reusing this mbuf will find traces disabled.
	STAILQ_INIT(traces);
}

// Format a whole trace chain (one packet) into buf, starting at offset n.
// Return the number of written bytes or a negative value on error.
static int trace_packet_format(char *buf, size_t len, const struct gr_trace_item *t) {
	const struct gr_node_info *info;
	size_t n = 0;
	struct tm tm;
	int s;

	if (localtime_r(&t->ts.tv_sec, &tm) == NULL)
		goto err;

	if ((s = strftime(buf + n, len - n, "--------- %H:%M:%S.", &tm)) == 0)
		goto err;
	n += s;
	SAFE_BUF(snprintf, len, "%09lu", t->ts.tv_nsec);
	SAFE_BUF(snprintf, len, " cpu %u ---------\n", t->cpu_id);

	while (t) {
		SAFE_BUF(snprintf, len, "%s:", rte_node_id_to_name(t->node_id));
		info = gr_node_info_get(t->node_id);
		if (info == NULL)
			info = gr_node_info_get(t->parent_id);
		if (info != NULL && info->trace_format) {
			SAFE_BUF(snprintf, len, " ");
			SAFE_BUF(info->trace_format, len, t->data, t->len);
		}
		SAFE_BUF(snprintf, len, "\n");

		t = STAILQ_NEXT(t, next);
	}

	return n;
err:
	return -1;
}

int gr_trace_dump(
	char *buf,
	size_t len,
	uint16_t max_packets,
	uint32_t *n_bytes,
	uint16_t *n_packets
) {
	struct gr_trace_item *head;
	uint32_t n = 0;
	uint16_t p = 0;
	int s;

	while (rte_ring_dequeue(traced_packets, (void **)&head) == 0 && p < max_packets) {
		s = trace_packet_format(buf + n, len - n, head);
		free_trace(head);
		if (s < 0)
			return errno ? -errno : errno_set(ENOBUFS);
		n += s;
		// add empty line to separate packets
		SAFE_BUF(snprintf, len, "\n");
		p += 1;
	}

	*n_bytes = n;
	*n_packets = p;

	return 0;
err:
	return errno ? -errno : errno_set(ENOBUFS);
}

// Best-effort dump of every buffered trace to the log, meant to be called from
// a crash handler right before dumping core. Walk all in-flight packets still
// held in the worker graph node streams and format their (unfinished) trace
// chains in place, without consuming them or touching the trace pool/ring.
// Then dump the last finished traces still buffered in the ring so that control
// plane packets are captured too.
//
// Workers are not paused: reads may race with the datapath and are inherently
// unsafe, but the process is about to die anyway and the core dump preserves
// the full state regardless.
void gr_trace_dump_crash(void) {
	static char buf[GR_TRACE_ITEM_MAX_LEN * 32];
	uint32_t traced;

	if (traced_packets != NULL) {
		uint16_t pkts;
		uint32_t len;

		traced = 0;
		while (gr_trace_dump(buf, sizeof(buf), 1, &len, &pkts) == 0 && pkts > 0
		       && traced < PACKET_COUNT_MAX)
			LOG(NOTICE, "trace #%u: %.*s", traced++, len, buf);
	}

	traced = 0;
	struct worker *w;
	STAILQ_FOREACH (w, &workers, next) {
		unsigned cur = atomic_load(&w->cur_config);
		struct rte_graph *graph;
		struct rte_node *node;
		rte_graph_off_t off;
		rte_node_t count;
		int s;

		if (cur > 1 || (graph = w->graph[cur]) == NULL)
			continue;

		rte_graph_foreach_node (count, off, graph, node) {
			uint16_t idx = RTE_MIN(node->idx, node->size);

			for (int i = idx - 1; i >= 0; i--) {
				struct rte_mbuf *m = node->objs[i];
				const struct gr_trace_item *head;

				if (m == NULL)
					continue;
				head = STAILQ_FIRST(gr_mbuf_traces(m));
				if (head == NULL)
					continue;
				if ((s = trace_packet_format(buf, sizeof(buf), head)) < 0)
					continue;
				LOG(NOTICE,
				    "in-flight #%u node=%s: %.*s",
				    traced++,
				    node->name,
				    s,
				    buf);
			}
		}
	}
}

void gr_trace_clear(void) {
	void *trace;
	while (rte_ring_dequeue(traced_packets, &trace) == 0)
		free_trace(trace);
}

static void trace_init(struct event_base *) {
	trace_pool = rte_mempool_create(
		"trace_items", // name
		PACKET_COUNT_MAX * 128,
		sizeof(struct gr_trace_item),
		0, // cache size
		0, // priv size
		NULL, // mp_init
		NULL, // mp_init_arg
		NULL, // obj_init
		NULL, // obj_init_arg
		SOCKET_ID_ANY,
		0 // flags
	);
	if (trace_pool == NULL)
		ABORT("rte_mempool_create(trace_items) failed");
	traced_packets = rte_ring_create(
		"traced_packets",
		PACKET_COUNT_MAX,
		SOCKET_ID_ANY,
		RING_F_MP_RTS_ENQ | RING_F_MC_RTS_DEQ
	);

	if (traced_packets == NULL)
		ABORT("rte_ring_create(traced_packets) failed");
}

static void trace_fini(struct event_base *) {
	rte_ring_free(traced_packets);
	rte_mempool_free(trace_pool);
}

static struct module trace_module = {
	.name = "trace",
	.init = trace_init,
	.fini = trace_fini,
};

RTE_INIT(trace_constructor) {
	module_register(&trace_module);
}
