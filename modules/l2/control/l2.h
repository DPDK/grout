// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Robin Jarry

#pragma once

#include "iface.h"
#include "module.h"

#include <gr_l2.h>
#include <gr_net_types.h>

#include <rte_ip.h>
#include <rte_mbuf.h>
#include <rte_udp.h>
#include <rte_vxlan.h>

#include <stdint.h>

struct fdb_entry {
	BASE(gr_fdb_entry);
	uint16_t prev_iface_id;
};

// Internal bridge info structure.
GR_IFACE_INFO(GR_IFACE_TYPE_BRIDGE, iface_info_bridge, {
	BASE(__gr_iface_info_bridge_base);

	struct iface *members[GR_BRIDGE_MAX_MEMBERS];
});

// Lookup a FDB entry from a MAC address and VLAN
const struct fdb_entry *
fdb_lookup(uint16_t bridge_id, const struct rte_ether_addr *, uint16_t vlan_id);

// Learn a new FDB entry or refresh its last_seen timestamp.
void fdb_learn(
	uint16_t bridge_id,
	uint16_t iface_id,
	const struct rte_ether_addr *,
	uint16_t vlan_id,
	const struct l3_addr *vtep
);

// One entry memo of a bridge FDB lookup, valid for a single burst.
struct fdb_lookup_memo {
	uint64_t tag; // (mac48 << 16) | vlan_id
	const struct fdb_entry *entry;
	uint16_t bridge_id;
	uint32_t hits;
	uint32_t misses;
};

static inline uint64_t fdb_memo_tag(const struct rte_ether_addr *mac, uint16_t vlan_id) {
	uint32_t lo;
	uint16_t hi;
	memcpy(&lo, &mac->addr_bytes[0], sizeof(lo));
	memcpy(&hi, &mac->addr_bytes[4], sizeof(hi));
	return ((uint64_t)hi << 48) | ((uint64_t)lo << 16) | vlan_id;
}

// Lookup a FDB entry from a MAC address and VLAN, memoized for one burst.
static inline const struct fdb_entry *fdb_lookup_memo(
	struct fdb_lookup_memo *m,
	uint16_t bridge_id,
	const struct rte_ether_addr *mac,
	uint16_t vlan_id
) {
	uint64_t tag = fdb_memo_tag(mac, vlan_id);
	const struct fdb_entry *fdb;

	if (likely(m->bridge_id == bridge_id && m->tag == tag)) {
		m->hits++;
		return m->entry;
	}

	m->misses++;
	fdb = fdb_lookup(bridge_id, mac, vlan_id);
	if (fdb == NULL)
		return NULL;

	m->tag = tag;
	m->bridge_id = bridge_id;
	m->entry = fdb;

	return m->entry;
}

// One entry memo of a bridge FDB learn, valid for a single burst.
struct fdb_learn_memo {
	uint64_t tag; // (mac48 << 16) | vlan_id
	struct l3_addr vtep;
	uint16_t bridge_id;
	uint16_t iface_id;
	uint32_t hits;
	uint32_t misses;
};

static inline void fdb_learn_memo(
	struct fdb_learn_memo *m,
	uint16_t bridge_id,
	uint16_t iface_id,
	const struct rte_ether_addr *mac,
	uint16_t vlan_id,
	const struct l3_addr *vtep
) {
	uint64_t tag = fdb_memo_tag(mac, vlan_id);

	if (likely(m->bridge_id == bridge_id && m->tag == tag && m->iface_id == iface_id
		   && l3_addr_eq(&m->vtep, vtep))) {
		m->hits++;
		return;
	}

	m->misses++;
	fdb_learn(bridge_id, iface_id, mac, vlan_id, vtep);

	m->tag = tag;
	m->bridge_id = bridge_id;
	m->iface_id = iface_id;
	m->vtep = *vtep;
}

// Delete all FDB entries referencing the provided interface.
void fdb_purge_iface(uint16_t iface_id);

// Add or update the bridge's own SVI MAC as a local FDB entry.
int fdb_add_local(uint16_t bridge_id, const struct rte_ether_addr *mac);

// Remove the bridge's own SVI MAC local FDB entry.
int fdb_del_local(uint16_t bridge_id, const struct rte_ether_addr *mac);

// Push or remove mac addresses from HW Rx filters.
void fdb_sync_hardware(const struct iface *bridge, struct iface *member, bool add);

struct vxlan_template_ipv4 {
	struct rte_ipv4_hdr ip;
	struct rte_udp_hdr udp;
	struct rte_vxlan_hdr vxlan;
};

struct vxlan_template_ipv6 {
	struct rte_ipv6_hdr ip;
	struct rte_udp_hdr udp;
	struct rte_vxlan_hdr vxlan;
};

GR_IFACE_INFO(GR_IFACE_TYPE_VXLAN, iface_info_vxlan, {
	BASE(gr_iface_info_vxlan);

	union {
		struct vxlan_template_ipv4 ipv4;
		struct vxlan_template_ipv6 ipv6;
	} template;

	uint16_t n_flood_vteps;
	struct l3_addr *flood_vteps;
});

struct iface *vxlan_get_iface(rte_be32_t vni, uint16_t encap_vrf_id);

// Flood list type callbacks, registered per gr_flood_t.
struct flood_type_ops {
	gr_flood_type_t type;
	int (*add)(const struct gr_flood_entry *, bool exist_ok);
	int (*del)(const struct gr_flood_entry *, bool missing_ok);
	int (*list)(uint16_t vrf_id, struct api_ctx *);
};

void flood_type_register(const struct flood_type_ops *);

#define VXLAN_FLAGS_VNI RTE_BE32(GR_BIT32(27))

static inline rte_be32_t vxlan_decode_vni(rte_be32_t vx_vni) {
#if RTE_BYTE_ORDER == RTE_BIG_ENDIAN
	return (rte_be32_t)((uint32_t)vx_vni >> 8);
#else
	return (rte_be32_t)((uint32_t)(vx_vni & RTE_BE32(0xffffff00)) << 8);
#endif
}

static inline rte_be32_t vxlan_encode_vni(uint32_t vni) {
#if RTE_BYTE_ORDER == RTE_BIG_ENDIAN
	return (rte_be32_t)((uint32_t)vni << 8);
#else
	return (rte_be32_t)((uint32_t)rte_cpu_to_be_32(vni) >> 8);
#endif
}
