// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Robin Jarry

#pragma once

#include "iface.h"
#include "mbuf.h"
#include "nexthop.h"

#include <gr_net_types.h>

#include <rte_byteorder.h>
#include <rte_icmp.h>
#include <rte_ip.h>

#include <stdint.h>

GR_MBUF_PRIV_DATA_TYPE(arp_reply_mbuf_data, { const struct nexthop *local; });

GR_MBUF_PRIV_DATA_TYPE(ip_local_mbuf_data, {
	ip4_addr_t src;
	ip4_addr_t dst;
	uint16_t len;
	uint16_t vrf_id;
	uint8_t proto;
	uint8_t ttl;
});

void ip_input_register_nexthop_type(gr_nh_type_t type, const char *next_node);
void ip_input_local_add_proto(uint8_t proto, const char *next_node);
void ip_output_register_interface_type(gr_iface_type_t type, const char *next_node);
void ip_output_register_nexthop_type(gr_nh_type_t type, const char *next_node);
int ip_output_send(struct rte_mbuf *m);
int arp_output_request_solicit(struct nexthop *nh);
int arp_output_reply_send(struct rte_mbuf *m);
void arp_update_nexthop(
	struct rte_graph *graph,
	struct rte_node *node,
	struct nexthop *nh,
	const struct iface *iface,
	const struct rte_ether_addr *mac
);

// ICMP errors and redirects, which carry the header of another datagram.
static inline bool icmp_quotes_datagram(uint8_t type) {
	switch (type) {
	case RTE_ICMP_TYPE_DEST_UNREACHABLE:
	case 4: // source quench, deprecated by RFC 6633
	case RTE_ICMP_TYPE_REDIRECT:
	case RTE_ICMP_TYPE_TTL_EXCEEDED:
	case RTE_ICMP_TYPE_PARAM_PROBLEM:
		return true;
	default:
		return false;
	}
}

#define IPV4_VERSION_IHL 0x45
#define IPV4_DEFAULT_TTL 64

static inline void ip_set_fields(struct rte_ipv4_hdr *ip, struct ip_local_mbuf_data *data) {
	ip->version_ihl = IPV4_VERSION_IHL;
	ip->type_of_service = 0;
	ip->total_length = rte_cpu_to_be_16(data->len + rte_ipv4_hdr_len(ip));
	ip->fragment_offset = 0;
	ip->packet_id = 0;
	ip->time_to_live = data->ttl ?: IPV4_DEFAULT_TTL;
	ip->next_proto_id = data->proto;
	ip->src_addr = data->src;
	ip->dst_addr = data->dst;
	ip->hdr_checksum = 0;
	ip->hdr_checksum = rte_ipv4_cksum(ip);
}
