// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2025 Maxime Leroy, Free Mobile

#pragma once

#include "iface.h"

#include <gr_infra.h>

GR_IFACE_INFO(GR_IFACE_TYPE_VRF, iface_info_vrf, {
	BASE(gr_iface_info_vrf);
	uint16_t ref_count;
	uint32_t vrf_ifindex;
	void *fib4;
	void *fib6;
});

// Map a grout VRF ID to the kernel routing table ID.
uint32_t vrf_id_to_table_id(uint16_t vrf_id);

// Increment VRF reference count.
// vrf_id is the VRF interface ID.
// Returns 0 on success, -1 if VRF doesn't exist (sets errno to ENONET).
int vrf_incref(uint16_t vrf_id);

// Decrement VRF reference count.
// vrf_id is the VRF interface ID.
void vrf_decref(uint16_t vrf_id);

// Check if VRF has any interfaces (ref_count > 0).
// vrf_id is the VRF interface ID.
bool vrf_has_interfaces(uint16_t vrf_id);

// Callbacks for IP modules to manage per-VRF FIBs.
// Registered per address family, called during VRF init/reconfig/fini.
struct vrf_fib_ops {
	int (*init)(struct iface *iface);
	int (*reconfig)(struct iface *iface);
	void (*fini)(struct iface *iface);
};

void vrf_fib_ops_register(addr_family_t af, const struct vrf_fib_ops *);

#ifdef HAVE_RTE_FIB_PCTRIE
struct rte_fib_pool;

// Pool of the nodes of the PCTRIE FIBs of all the VRFs, IPv4 and IPv6, created
// on first use. Returns NULL and sets rte_errno if it cannot be created.
struct rte_fib_pool *vrf_fib_pool(void);
#endif
