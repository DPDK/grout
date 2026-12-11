// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023 Robin Jarry

#pragma once

#include "iface.h"

#include <gr_bitops.h>

#include <rte_ethdev.h>
#include <rte_ether.h>
#include <rte_mempool.h>
#include <rte_spinlock.h>

#include <stdatomic.h>
#include <stdint.h>

GR_IFACE_INFO(GR_IFACE_TYPE_PORT, iface_info_port, {
	BASE(__gr_iface_info_port_base);

	uint16_t port_id;
	atomic_bool started; // dataplane: ro, ctlplane: rw
	bool needs_reset;
	bool dynamic_queue_state;
	struct rte_mempool *pool;
	char *devargs;
	char *linux_ifname;
	uint32_t pool_size;
	bool virtio_offloads;
	bool soft_rss;
	uint64_t rx_offloads;
	bool rxq_enabled[RTE_MAX_QUEUES_PER_PORT];
	bool txq_enabled[RTE_MAX_QUEUES_PER_PORT];
	rte_spinlock_t txq_locks[RTE_MAX_QUEUES_PER_PORT];
});

const struct iface *port_get_iface(uint16_t port_id);
// Size the pool of each port for the mbufs that a node may keep, per RX queue.
void port_rxq_mbufs_reserve(uint32_t count);
int port_allmulticast_enable(struct iface *iface);

// Pairs with port_set_started() to publish/observe everything rte_eth_dev_start()
// set up (e.g. rte_eth_fp_ops) before the dataplane is allowed to use the port.
static inline bool port_is_started(const struct iface_info_port *p) {
	return atomic_load_explicit(&p->started, memory_order_acquire);
}
