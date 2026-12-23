// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Vincent Jardin, Free Mobile

// Shared memory MPSC capture ring - no DPDK dependencies.
// Used by grout datapath workers (producers) and grcli/libpcap (consumer).
//
// ARCHITECTURE
// ============
//
// Multiple datapath workers write captured packets into a fixed-size
// circular ring in POSIX shared memory. A single consumer (grcli or a
// libpcap plugin) maps the same segment and reads packets out.
//
//   Worker 0 --+  atomic
//   Worker 1 --+ fetch_add   +------------+
//   Worker 2 --+------------>|  shm ring  |
//   Worker 3 --+ (prod_head) | +-+-+-+-+  +---> Consumer
//                            | |0|1|2|3|..|  (grcli/tcpdump)
//                            | +-+-+-+-+  |  reads cons_head
//                            +------------+
//
// RING LAYOUT (8 slots shown, real default is 8192)
// =================================================
//
//   index:  0    1    2    3    4    5    6    7
//          +----+----+----+----+----+----+----+----+
//   seq:   |s=1 |s=2 |s=3 |s=4 |s=5 |s=6 |s=0 |s=0 |
//   data:  |... |... |pkt |pkt |pkt |pkt |... |... |
//          +----+----+----+----+----+----+----+----+
//                     ^                   ^
//                     |                   |
//                  cons_head=2        prod_head=6
//                (reads slot 2)     (claims slot 6)
//
// Each slot is 4096 bytes: 32-byte header + up to 4064 bytes of
// raw Ethernet frame data.
//
// PROTOCOL
// ========
//
// Producer:
//
//   1. If prod_head - cons_head >= slot_count - headroom, the ring is full:
//      drop the packet and count it. Nothing is written to the ring.
//   2. Otherwise, reserve one slot with a fetch_add on prod_head.
//   3. Write metadata (pkt_len, iface_id, direction, timestamp) and packet
//      data into the slot.
//   4. atomic_store(&slot->sequence, pos + 1, release)
//      Publish: the consumer sees all writes before the sequence update.
//
// Consumer (single reader):
//
//   1. Load slot->sequence with acquire. If it differs from cons_head + 1,
//      the slot is not published yet: the ring is empty or a producer is
//      still writing.
//   2. Copy the slot into the caller buffer.
//   3. atomic_store(&cons_head, pos + 1, release)
//      Give the slot back to the producers.
//
// A slot belongs to a single producer between its reservation and its
// publication, then to the consumer until cons_head moves past it. It is never
// modified while being read. When the consumer is too slow, the newest packets
// are lost. Producers never block.
//
// Steps 1 and 2 are not atomic: several producers can see the same free slot.
// Each of them exceeds the limit by one slot at most before checking again. The
// headroom absorbs this as long as there are no more producers than headroom
// slots. This avoids a CAS loop which is slow when producers are contending.
//
// Producers check against cons_cache, a copy of cons_head next to prod_head.
// They only access cons_head, which the consumer keeps writing to, when the
// ring looks full.
//
// SCENARIOS
// =========
//
// These examples use slot_count=8 and headroom=2: the ring is full when 6 slots
// are used.
//
// Normal operation:
//
//   cons_head=6  prod_head=10  used: 10 - 6 = 4
//
//          +----+----+----+----+----+----+----+----+
//          |RDY |RDY |free|free|free|free|RDY |RDY |
//   seq:   |s=9 |s=10|s=3 |s=4 |s=5 |s=6 |s=7 |s=8 |
//          +----+----+----+----+----+----+----+----+
//           [0]  [1]  [2]  [3]  [4]  [5]  [6]  [7]
//                      ^                   ^
//                 prod_head=10        cons_head=6
//                 (10 & 7 = 2)        (6 & 7 = 6)
//
// Ring full (consumer too slow or stalled):
//
//   cons_head=6  prod_head=12  used: 12 - 6 = 6
//   New packets are dropped and counted. The 6 unread packets stay intact.
//   Producers resume as soon as the consumer releases a slot.
//
// Concurrent producers near the limit:
//
//   cons_head=6  prod_head=11  used: 11 - 6 = 5
//   Workers A and B both see one free slot. A reserves 11, B reserves 12.
//   prod_head=13, used: 7. The limit is exceeded by one slot, taken from the
//   headroom. Slot 6 is not overwritten. The next check fails.
//
// Slot reserved but not published:
//
//   Worker A reserves 6 and is interrupted. Worker B reserves and publishes 7.
//   The consumer finds an old sequence in slot 6 and waits, even though 7 is
//   ready. Packets are always read in reservation order.
//
// MEMORY ORDERING SUMMARY
// =======================
//
//   prod_head:  relaxed - ordering comes from the two fields below.
//   slot->seq:  store with release (producer), load with acquire (consumer).
//               The slot contents are visible before the consumer reads them.
//   cons_head:  store with release (consumer), load with acquire (producer).
//               The consumer is done reading before the slot is reused.
//   cons_cache: store with release, load with acquire (producers). Extends the
//               cons_head ordering to the producers that did not load it.

#pragma once

#include <gr_api.h>
#include <gr_clock.h>
#include <gr_infra.h>

#include <net/if.h>
#include <stdalign.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define GR_CAPTURE_RING_MAGIC 0x47524350 // "GRCP"

#define GR_CAPTURE_SLOT_SIZE 4096
#define GR_CAPTURE_SLOT_HDR_SIZE 32
#define GR_CAPTURE_SLOT_DATA_MAX (GR_CAPTURE_SLOT_SIZE - GR_CAPTURE_SLOT_HDR_SIZE)

#define GR_CAPTURE_SLOT_COUNT_DEFAULT 8192

typedef enum : uint8_t {
	GR_CAPTURE_DIR_IN = GR_BIT8(0), // Rx
	GR_CAPTURE_DIR_OUT = GR_BIT8(1), // Tx
	GR_CAPTURE_DIR_BOTH = GR_CAPTURE_DIR_IN | GR_CAPTURE_DIR_OUT,
} gr_capture_dir_t;

// Per-interface descriptor stored in the ring header.
// The consumer uses this to generate pcapng Interface Description Blocks.
struct gr_capture_iface {
	uint16_t iface_id;
	gr_iface_type_t type;
	char name[IFNAMSIZ]; // NUL-terminated
};

// Fixed-size slot written by the datapath, read by the consumer.
struct gr_capture_slot {
	_Atomic uint32_t sequence; // set to (pos + 1) on completion
	uint32_t pkt_len; // original packet length
	uint32_t cap_len; // captured bytes (<= snap_len)
	uint16_t iface_id;
	gr_capture_dir_t direction;
	uint8_t __padding[7];
	gr_wallclock_ns_t timestamp_ns;
	uint8_t data[GR_CAPTURE_SLOT_DATA_MAX];
};

static_assert(sizeof(struct gr_capture_slot) == GR_CAPTURE_SLOT_SIZE, "slot size mismatch");

// Ring control block at the start of the shm segment.
// Layout: [ring header] [iface table] [slot array]
struct gr_capture_ring {
	_Atomic uint32_t magic;
	uint32_t version;
	uint32_t slot_count; // power of 2
	uint32_t slot_size;
	uint32_t snap_len;
	uint16_t n_ifaces;
	uint16_t _reserved;
	// Producer and consumer indexes are 128 bytes apart to stay on separate cache
	// lines on all platforms. The layout must not depend on build options.
	//
	// Producer index (multiple workers, atomic fetch-add).
	alignas(128) _Atomic uint32_t prod_head;
	// Last value of cons_head seen by producers. On the same cache line as
	// prod_head on purpose: producers always need both.
	_Atomic uint32_t cons_cache;
	// Consumer index (written by the single reader, read by producers).
	alignas(128) _Atomic uint32_t cons_head;
};

// Return pointer to the interface table (right after the ring header).
GR_API_INLINE struct gr_capture_iface *gr_capture_ring_ifaces(struct gr_capture_ring *r) {
	return (struct gr_capture_iface *)(r + 1);
}

GR_API_INLINE const struct gr_capture_iface *
gr_capture_ring_ifaces_const(const struct gr_capture_ring *r) {
	return (const struct gr_capture_iface *)(r + 1);
}

// Return pointer to slot array (after header + iface table).
GR_API_INLINE struct gr_capture_slot *gr_capture_ring_slots(struct gr_capture_ring *r) {
	size_t off = sizeof(*r) + r->n_ifaces * sizeof(struct gr_capture_iface);
	// Align to slot size for cache friendliness.
	off = (off + GR_CAPTURE_SLOT_SIZE - 1) & ~(size_t)(GR_CAPTURE_SLOT_SIZE - 1);
	return (struct gr_capture_slot *)((uintptr_t)r + off);
}

GR_API_INLINE const struct gr_capture_slot *
gr_capture_ring_slots_const(const struct gr_capture_ring *r) {
	size_t off = sizeof(*r) + r->n_ifaces * sizeof(struct gr_capture_iface);
	off = (off + GR_CAPTURE_SLOT_SIZE - 1) & ~(size_t)(GR_CAPTURE_SLOT_SIZE - 1);
	return (const struct gr_capture_slot *)((uintptr_t)r + off);
}

// Compute total shm segment size.
GR_API_INLINE size_t gr_capture_ring_memsize(uint32_t slot_count, uint16_t n_ifaces) {
	size_t off = sizeof(struct gr_capture_ring) + n_ifaces * sizeof(struct gr_capture_iface);
	off = (off + GR_CAPTURE_SLOT_SIZE - 1) & ~(size_t)(GR_CAPTURE_SLOT_SIZE - 1);
	return off + (size_t)slot_count * GR_CAPTURE_SLOT_SIZE;
}

// Consumer: try to dequeue one slot into a caller-provided buffer.
// Returns true on success (slot data copied to *out), false if there is no
// published slot to read.
GR_API_INLINE bool gr_capture_ring_dequeue(struct gr_capture_ring *r, struct gr_capture_slot *out) {
	uint32_t pos = atomic_load_explicit(&r->cons_head, memory_order_relaxed);
	const struct gr_capture_slot *slots = gr_capture_ring_slots_const(r);
	const struct gr_capture_slot *slot = &slots[pos & (r->slot_count - 1)];

	if (atomic_load_explicit(&slot->sequence, memory_order_acquire) != pos + 1)
		return false;

	memcpy(out, slot, sizeof(*out));
	atomic_store_explicit(&r->cons_head, pos + 1, memory_order_release);

	return true;
}

enum gr_capture_requests : uint32_t {
	GR_CAPTURE_START = GR_MSG_TYPE(GR_INFRA_MODULE, 0x4001),
	GR_CAPTURE_SET_FILTER,
	GR_CAPTURE_STOP,
	GR_CAPTURE_LIST,
};

struct gr_bpf_instruction {
	uint16_t code;
	uint8_t jt;
	uint8_t jf;
	uint32_t k;
};

struct gr_capture_filter {
	// number of BPF instructions, use 0 to capture all packets
	uint16_t n_instructions;
	struct gr_bpf_instruction instructions[/* n_instructions */];
};

typedef enum : uint8_t {
	GR_CAPTURE_F_PROMISC = GR_BIT8(0), // enable promiscuous mode on captured ports
} gr_capture_flags_t;

struct gr_capture_start_req {
	uint16_t iface_id; // GR_IFACE_ID_UNDEF = all interfaces.
	gr_capture_flags_t flags;
	gr_capture_dir_t direction;
	uint32_t snap_len; // 0 = default (4096).
	struct gr_capture_filter filter;
};

struct gr_capture_start_resp {
	uint16_t capture_id;
	uint32_t memfd_size;
	// Response carries the shared memory fd via sendmsg SCM_RIGHTS.
};

// Start a new packet capture session.
// This must be invoked using gr_api_client_send_recv_fd() to get the memfd.
GR_REQ(GR_CAPTURE_START, struct gr_capture_start_req, struct gr_capture_start_resp);

struct gr_capture_set_filter_req {
	uint16_t capture_id;
	struct gr_capture_filter filter;
};

// Install a BPF filter into an existing capture session.
GR_REQ(GR_CAPTURE_SET_FILTER, struct gr_capture_set_filter_req, struct gr_empty);

struct gr_capture_stop_req {
	uint16_t capture_id;
};

// Stop an active packet capture session.
GR_REQ(GR_CAPTURE_STOP, struct gr_capture_stop_req, struct gr_empty);

struct gr_capture_info {
	uint16_t capture_id;
	uint16_t iface_id;
	gr_capture_dir_t direction;
	uint32_t snap_len;
	uint64_t pkt_count; // packets accepted by the filter, including drops
	uint64_t drops; // packets lost because the ring was full
};

// List active captures.
GR_REQ_STREAM(GR_CAPTURE_LIST, struct gr_empty, struct gr_capture_info);

enum gr_capture_events : uint32_t {
	GR_EVENT_CAPTURE_START = GR_MSG_TYPE(GR_INFRA_MODULE, 0x5001),
	GR_EVENT_CAPTURE_STOP,
};

GR_EVENT(GR_EVENT_CAPTURE_START, struct gr_capture_info);
GR_EVENT(GR_EVENT_CAPTURE_STOP, struct gr_capture_info);
