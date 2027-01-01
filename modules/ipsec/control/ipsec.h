// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Thilak Raj Surendra Babu

#pragma once

#include "iface.h"

#include <gr_ipsec.h>
#include <gr_macro.h>

#include <rte_common.h>
#include <rte_lcore.h>
#include <rte_spinlock.h>

// main/vec.h defines "vec" as an empty macro, which breaks the definition of
// struct rte_crypto_sgl. Include the crypto headers without it, whatever the
// order of includes.
#pragma push_macro("vec")
#undef vec
#include <rte_cryptodev.h>
#include <rte_ipsec.h>
#pragma pop_macro("vec")

#include <stdatomic.h>
#include <stdint.h>
#include <sys/queue.h>

// Per worker counters, so that workers never write to the same cache line.
struct ipsec_sa_lcore_stats {
	uint64_t packets;
	uint64_t bytes;
	uint64_t errors;
	uint64_t last_tsc; // TSC when a packet was last processed, 0 if never.
} __rte_cache_aligned;

// A security association, owned by the control plane.
//
// Datapath workers find inbound SAs in a hash table keyed by SPI, and
// outbound SAs through iface_info_ipsec.out_sa. Both are protected by the
// datapath RCU: an SA is freed only after it has been unpublished and a grace
// period has elapsed.
//
// Several workers may encrypt with the same outbound SA concurrently: its
// rte_ipsec SA uses atomic sequence numbers. The replay window of an inbound
// SA, however, supports a single writer only, so workers decrypt with the same
// inbound SA under in_lock, one burst at a time.
struct ipsec_sa {
	struct rte_ipsec_session ss; // ss.sa is the rte_ipsec SA.
	rte_spinlock_t in_lock; // Inbound only, see above.
	struct gr_ipsec_sa conf;
	uint16_t iface_id;
	uint16_t vrf_id; // Of the interface, for the outer packets.
	gr_clock_ns_t added;
	TAILQ_ENTRY(ipsec_sa) next; // Control plane list of all SAs.
	struct ipsec_sa_lcore_stats stats[RTE_MAX_LCORE];
};

static inline unsigned ipsec_af_index(addr_family_t af) {
	return af == GR_AF_IP6 ? 1 : 0;
}

GR_IFACE_INFO(GR_IFACE_TYPE_IPSEC, iface_info_ipsec, {
	BASE(gr_iface_info_ipsec);
	// Active outbound SA for IPv4 [0] and IPv6 [1] inner packets.
	struct ipsec_sa *_Atomic out_sa[2];
});

// Find an inbound SA by SPI (host byte order). Datapath safe.
struct ipsec_sa *ipsec_sa_lookup_in(uint32_t spi);

struct trace_ipsec_data {
	uint32_t spi;
	uint16_t iface_id;
};

int trace_ipsec_format(char *buf, size_t len, const void *data, size_t data_len);
