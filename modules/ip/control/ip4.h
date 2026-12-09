// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Robin Jarry

#pragma once

#include "control_queue.h"
#include "nexthop.h"

#include <gr_ip4.h>
#include <gr_net_types.h>

#include <rte_ether.h>
#include <rte_fib.h>
#include <rte_hash.h>
#include <rte_rcu_qsbr.h>

#include <stdint.h>

// Resolve an IPv4 destination to the raw FIB nexthop, which may be an ECMP
// group: picking a member from the flow hash is the caller's job.
const struct nexthop *fib4_lookup_nh(uint16_t vrf_id, ip4_addr_t ip);

// One entry memo of an IPv4 route resolution, valid for a single burst.
struct fib4_memo {
	const struct nexthop *nh;
	uint64_t key; // vrf_id << 32 | dst
	uint32_t hits;
	uint32_t misses;
};

static inline const struct nexthop *
fib4_lookup(struct fib4_memo *m, uint16_t vrf_id, ip4_addr_t ip, uint32_t flow_id) {
	uint64_t key = (uint64_t)vrf_id << 32 | ip;
	const struct nexthop *nh = m->nh;
	gr_debug_assert(m != NULL);

	if (nh == NULL || m->key != key) {
		m->misses++;
		nh = fib4_lookup_nh(vrf_id, ip);
		if (nh == NULL)
			return NULL;
		m->key = key;
		m->nh = nh;
	} else {
		m->hits++;
	}

	if (nh->type == GR_NH_T_GROUP)
		nh = nexthop_group_get_nh(nexthop_info_group(nh), flow_id);

	return nh;
}

static inline struct nexthop *nh4_lookup(uint16_t vrf_id, ip4_addr_t ip) {
	// XXX: should we scope ip4 nh lookup based on rfc3927 ?
	return nexthop_lookup_l3(GR_AF_IP4, vrf_id, GR_IFACE_ID_UNDEF, &ip);
}

void arp_probe_input_cb(void *obj, uintptr_t priv, const struct control_queue_drain *);

struct nexthop *rib4_lookup(uint16_t vrf_id, ip4_addr_t ip);
struct nexthop *rib4_lookup_exact(uint16_t vrf_id, ip4_addr_t ip, uint8_t prefixlen);
int rib4_insert(
	uint16_t vrf_id,
	ip4_addr_t ip,
	uint8_t prefixlen,
	gr_nh_origin_t origin,
	struct nexthop *nh
);
int rib4_delete(
	uint16_t vrf_id,
	ip4_addr_t ip,
	uint8_t prefixlen,
	gr_nh_type_t nh_type,
	bool notify
);
void rib4_cleanup(struct nexthop *, bool notify);
void rib4_cleanup_learned(struct nexthop *);
// delete the routes of an interface, except those owned by a routing daemon
void rib4_cleanup_iface(uint16_t iface_id, bool notify);
void rib4_cleanup_iface_nexthops(uint16_t iface_id, bool notify);

typedef int (*rib4_iter_cb_t)(
	uint16_t vrf_id,
	ip4_addr_t,
	uint8_t prefixlen,
	gr_nh_origin_t origin,
	const struct nexthop *,
	void *priv
);
struct rib4_iterator {
	unsigned count;
	unsigned max_count;
	bool skip_internal;
	rib4_iter_cb_t cb;
	void *priv;
};
int rib4_iter(uint16_t vrf_id, struct rib4_iterator *);

// get the default address for a given interface
struct nexthop *addr4_get_preferred(uint16_t iface_id, ip4_addr_t dst);
// get all addresses for a given interface
struct hoplist *addr4_get_all(uint16_t iface_id);

bool addr4_is_local_on_iface(uint16_t iface_id, ip4_addr_t ip);

int addr4_add(uint16_t iface_id, ip4_addr_t ip, uint16_t prefixlen, gr_nh_origin_t);
int addr4_delete(uint16_t iface_id, ip4_addr_t ip, uint16_t prefixlen);

// Allow iface_id to answer ARP requests for a local address (strong host bypass).
int addr4_expose(struct nexthop *local, uint16_t iface_id);
// Stop iface_id from answering ARP requests for a local address.
int addr4_unexpose(struct nexthop *local, uint16_t iface_id);
// True if the local address may answer ARP requests received on iface_id.
bool addr4_exposed_on_iface(const struct nexthop *local, uint16_t iface_id);
