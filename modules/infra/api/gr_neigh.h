// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Robin Jarry

#pragma once

#include <gr_api.h>
#include <gr_bitops.h>
#include <gr_infra.h>
#include <gr_net_types.h>
#include <gr_nexthop.h>

#include <stdint.h>

// Who owns a neighbor. Every neighbor has at least one flag.
typedef enum : uint8_t {
	GR_NEIGH_F_STATIC = GR_BIT8(0), // Configured by the user.
	// Owned by the data plane: learned from traffic, updated when it moves,
	// deleted when it ages out. Never combined with another flag.
	GR_NEIGH_F_LEARN = GR_BIT8(1),
	GR_NEIGH_F_EXTERN = GR_BIT8(2), // Programmed by an external control plane.
	GR_NEIGH_F_LOCAL = GR_BIT8(3), // Address of this router.
} gr_neigh_flags_t;

// Convert neighbor flag enum to string representation.
// For flag masks, iterate individual flags using gr_flags_foreach.
static inline const char *gr_neigh_flag_name(gr_neigh_flags_t flag) {
	switch (flag) {
	case GR_NEIGH_F_STATIC:
		return "static";
	case GR_NEIGH_F_LEARN:
		return "learn";
	case GR_NEIGH_F_EXTERN:
		return "extern";
	case GR_NEIGH_F_LOCAL:
		return "local";
	}
	return "?";
}

// Association of an IP address with the MAC address of a host on the same link.
struct gr_neigh {
	uint16_t iface_id; // Implies the VRF.
	gr_nh_state_t state;
	gr_neigh_flags_t flags;
	struct l3_addr; // Anonymous: af, ipv4, ipv6.
	struct rte_ether_addr mac; // Zero until the address is resolved.
};

enum gr_neigh_requests : uint32_t {
	GR_NEIGH_LIST = GR_MSG_TYPE(GR_INFRA_MODULE, 0x6001),
};

// List neighbors with optional filtering. Local addresses are not included.
struct gr_neigh_list_req {
	uint16_t vrf_id; // GR_VRF_ID_UNDEF to match all VRFs.
	uint16_t iface_id; // GR_IFACE_ID_UNDEF to match all interfaces.
	gr_neigh_flags_t flags; // Match neighbors with any of these flags, 0 to list all.
};

GR_REQ_STREAM(GR_NEIGH_LIST, struct gr_neigh_list_req, struct gr_neigh);

// Neighbor events (not generated for local addresses).
//
// GR_EVENT_NEIGH_ADD: the neighbor is reachable and its MAC address is known.
// GR_EVENT_NEIGH_UPDATE: the MAC address, state or flags may have changed.
// GR_EVENT_NEIGH_DEL: the neighbor is unreachable, was deleted or has moved to
// another interface. It contains the last known values.
enum gr_neigh_events : uint32_t {
	GR_EVENT_NEIGH_ADD = GR_MSG_TYPE(GR_INFRA_MODULE, 0x7001),
	GR_EVENT_NEIGH_DEL,
	GR_EVENT_NEIGH_UPDATE,
};

GR_EVENT(GR_EVENT_NEIGH_ADD, struct gr_neigh);
GR_EVENT(GR_EVENT_NEIGH_DEL, struct gr_neigh);
GR_EVENT(GR_EVENT_NEIGH_UPDATE, struct gr_neigh);
