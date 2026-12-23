// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Vincent Jardin, Free Mobile

#pragma once

#include "iface.h"

#include <gr_capture.h>

#include <pcap/bpf.h>
#include <rte_mbuf.h>

#include <stdatomic.h>
#include <stdint.h>
#include <sys/queue.h>

struct rte_bpf;
struct api_ctx;

struct capture_session {
	struct gr_capture_ring *ring; // mmap'd memfd pointer
	// Ring layout bounds cached in private state. The memfd is writable by
	// clients, so its header must not be trusted by the datapath.
	struct gr_capture_slot *slots;
	uint32_t slot_count;
	int memfd;
	size_t memfd_size;
	uint16_t capture_id;
	uint16_t iface_id; // GR_IFACE_ID_UNDEF = all
	const struct api_ctx *owner; // API connection that started the capture
	gr_capture_dir_t direction;
	bool promisc; // enable promiscuous mode on captured ports
	uint32_t snap_len;
	_Atomic uint64_t drops;
	_Atomic uint64_t bpf_passed; // packets that passed the BPF filter
	_Atomic uint64_t bpf_filtered; // packets rejected by BPF filter
	uint64_t (*bpf_jit_func)(void *); // JIT function pointer, NULL if not supported
	struct rte_bpf *bpf_jit;
	struct bpf_program bpf_prog;
	STAILQ_ENTRY(capture_session) next;
};

STAILQ_HEAD(capture_session_list, capture_session);
extern struct capture_session_list active_captures;

// Per-interface capture session pointer, read atomically by datapath.
extern _Atomic(struct capture_session *) *iface_capture;

struct capture_session *capture_session_start(
	uint16_t iface_id,
	gr_capture_dir_t direction,
	gr_capture_flags_t flags,
	uint32_t snap_len,
	const struct gr_capture_filter *filter
);
int capture_session_set_filter(uint16_t capture_id, const struct gr_capture_filter *);
void capture_session_stop(uint16_t capture_id);
struct capture_session *capture_session_find(uint16_t capture_id);
void capture_process(const struct iface *, const gr_capture_dir_t, struct rte_mbuf *);

// Slots left unused when the ring is full. Upper limit for concurrent producers.
#define CAPTURE_RING_HEADROOM RTE_MAX_LCORE

// Producer: try to reserve one slot. slot_count is passed explicitly since the
// ring header is writable by the consumer and cannot be trusted.
// Returns true on success (slot position in *pos), false if the ring is full.
static inline bool
capture_ring_reserve(struct gr_capture_ring *r, uint32_t slot_count, uint32_t *pos) {
	uint32_t tail = atomic_load_explicit(&r->cons_cache, memory_order_acquire);
	uint32_t head = atomic_load_explicit(&r->prod_head, memory_order_relaxed);
	int32_t limit = slot_count - CAPTURE_RING_HEADROOM;

	// Signed: tail may have moved past a stale head. That is not a full ring.
	if ((int32_t)(head - tail) >= limit) {
		tail = atomic_load_explicit(&r->cons_head, memory_order_acquire);
		if ((int32_t)(head - tail) >= limit)
			return false;
		atomic_store_explicit(&r->cons_cache, tail, memory_order_release);
	}

	*pos = atomic_fetch_add_explicit(&r->prod_head, 1, memory_order_relaxed);
	return true;
}

// Dynamic ol_flags bit set on mbufs that have already been captured.
// Prevents double-capture when a packet traverses multiple capture points.
// Cleared automatically by rte_pktmbuf_reset() on mbuf alloc/rx.
extern uint64_t capture_dynflag;

static inline void
capture_enqueue(const struct iface *iface, const gr_capture_dir_t direction, struct rte_mbuf *m) {
	if (!(iface->flags & GR_IFACE_F_CAPTURE))
		return;
	if (m->ol_flags & capture_dynflag)
		return; // already captured

	capture_process(iface, direction, m);
}
