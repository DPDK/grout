// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Vincent Jardin, Free Mobile

#include "capture.h"
#include "clock.h"
#include "config.h"
#include "event.h"
#include "iface.h"
#include "log.h"
#include "module.h"
#include "rcu.h"
#include "rxtx.h"
#include "sys_queue.h"

#include <gr_capture.h>
#include <gr_string.h>

#include <pcap/bpf.h>
#include <pcap/pcap.h>
#include <rte_build_config.h>
#ifdef RTE_LIB_BPF
#include <rte_bpf.h>
#endif
#include <rte_bitops.h>
#include <rte_cycles.h>
#include <rte_malloc.h>
#include <rte_memory.h>

#include <errno.h>
#include <fcntl.h>
#include <linux/memfd.h>
#include <linux/mman.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

LOG_TYPE("capture");

#define CAPTURE_SNAP_MAX 4096

_Atomic(struct capture_session *) *iface_capture;

struct capture_session_list active_captures = STAILQ_HEAD_INITIALIZER(active_captures);

// Best-effort promiscuous mode bump for a captured interface. The refcount in
// iface_set_promisc() restores the previous state when the capture stops.
// Interface types that do not support promiscuous mode return EOPNOTSUPP, which
// is expected for "any" captures spanning virtual interfaces.
static void capture_promisc(struct iface *iface, bool enabled) {
	if (iface_set_promisc(iface, enabled) < 0 && errno != EOPNOTSUPP)
		LOG(NOTICE, "%s: iface_set_promisc: %s", iface->name, strerror(errno));
}

// Whether an interface takes part in an "any" capture. VRF and IPIP interfaces
// carry raw IP (pcapng LINKTYPE_RAW) which cannot be mixed with the Ethernet
// interfaces in a single capture file, so they are captured only when selected
// explicitly by name.
static bool capture_any_includes(const struct iface *iface) {
	switch (iface->type) {
	case GR_IFACE_TYPE_VRF:
	case GR_IFACE_TYPE_IPIP:
		return false;
	default:
		return true;
	}
}

static void capture_set_flags(struct capture_session *s) {
	if (s->iface_id != GR_IFACE_ID_UNDEF) {
		struct iface *iface = iface_from_id(s->iface_id);
		if (iface != NULL) {
			iface->flags |= GR_IFACE_F_CAPTURE;
			atomic_store_explicit(&iface_capture[iface->id], s, memory_order_release);
			if (s->promisc)
				capture_promisc(iface, true);
		}
	} else {
		struct iface *iface = NULL;
		while ((iface = iface_next(GR_IFACE_TYPE_UNDEF, iface)) != NULL) {
			if (!capture_any_includes(iface))
				continue;
			iface->flags |= GR_IFACE_F_CAPTURE;
			atomic_store_explicit(&iface_capture[iface->id], s, memory_order_release);
			if (s->promisc)
				capture_promisc(iface, true);
		}
	}
}

static void capture_clear_flags(struct capture_session *s) {
	if (s->iface_id != GR_IFACE_ID_UNDEF) {
		struct iface *iface = iface_from_id(s->iface_id);
		if (iface == NULL)
			return;
		// Only clear if we still own the slot: the interface may have been
		// removed (and its id reused by another capture) since we started.
		if (atomic_load_explicit(&iface_capture[iface->id], memory_order_relaxed) == s) {
			iface->flags &= ~GR_IFACE_F_CAPTURE;
			atomic_store_explicit(
				&iface_capture[iface->id], NULL, memory_order_release
			);
			if (s->promisc)
				capture_promisc(iface, false);
		}
	} else {
		struct iface *iface = NULL;
		while ((iface = iface_next(GR_IFACE_TYPE_UNDEF, iface)) != NULL) {
			struct capture_session *cur = atomic_load_explicit(
				&iface_capture[iface->id], memory_order_relaxed
			);
			if (cur != s)
				continue;
			iface->flags &= ~GR_IFACE_F_CAPTURE;
			atomic_store_explicit(
				&iface_capture[iface->id], NULL, memory_order_release
			);
			if (s->promisc)
				capture_promisc(iface, false);
		}
	}
}

static void iface_add_callback(uint32_t /*event*/, const void *obj) {
	const struct iface *iface = obj;
	struct capture_session *s;

	if (!capture_any_includes(iface))
		return;

	STAILQ_FOREACH (s, &active_captures, next) {
		if (s->iface_id != GR_IFACE_ID_UNDEF)
			continue;
		struct iface *added = iface_from_id(iface->id);
		added->flags |= GR_IFACE_F_CAPTURE;
		atomic_store_explicit(&iface_capture[iface->id], s, memory_order_release);
		if (s->promisc)
			capture_promisc(added, true);
		return;
	}
}

// Detach any capture from an interface before it is removed. Clearing the
// per-interface pointer by id avoids leaving a stale session behind: the id
// may later be reused by a different interface, which would otherwise fail to
// start (EBUSY) or hit a dangling session pointer.
static void iface_del_callback(uint32_t /*event*/, const void *obj) {
	const struct iface *iface = obj;

	// May fire during shutdown after capture_fini() has freed the table, while
	// iface_fini() is still tearing interfaces down.
	if (iface_capture == NULL)
		return;
	if (atomic_load_explicit(&iface_capture[iface->id], memory_order_relaxed) == NULL)
		return;

	struct iface *removed = iface_from_id(iface->id);
	if (removed != NULL)
		removed->flags &= ~GR_IFACE_F_CAPTURE;
	atomic_store_explicit(&iface_capture[iface->id], NULL, memory_order_release);
}

struct capture_session *capture_session_find(uint16_t capture_id) {
	struct capture_session *s;
	STAILQ_FOREACH (s, &active_captures, next) {
		if (s->capture_id == capture_id)
			return s;
	}
	return NULL;
}

static int install_bpf_filter(struct capture_session *s, const struct gr_capture_filter *filter) {
	struct bpf_program prog = {.bf_len = filter->n_instructions, .bf_insns = NULL};
	uint64_t (*jit_func)(void *) = NULL;

	if (prog.bf_len > 0) {
		prog.bf_insns = calloc(filter->n_instructions, sizeof(*prog.bf_insns));
		if (prog.bf_insns == NULL)
			return errno_set(ENOMEM);
		memcpy(prog.bf_insns, filter->instructions, prog.bf_len * sizeof(*prog.bf_insns));
	}

#ifdef RTE_LIB_BPF
	struct rte_bpf *bpf = NULL;
	int err;
	if (prog.bf_len > 0) {
		struct rte_bpf_prm *prm = rte_bpf_convert(&prog);
		if (prm == NULL) {
			err = rte_errno;
			LOG(ERR, "rte_bpf_convert: %s", rte_strerror(err));
			free(prog.bf_insns);
			return errno_set(err);
		}

		bpf = rte_bpf_load(prm);
		err = rte_errno;
		rte_free(prm);
		if (bpf == NULL) {
			LOG(ERR, "rte_bpf_load: %s", rte_strerror(err));
			free(prog.bf_insns);
			return errno_set(err);
		}

		struct rte_bpf_jit jit = {.func = NULL};
		if (rte_bpf_get_jit(bpf, &jit) < 0 || jit.func == NULL) {
			LOG(NOTICE, "BPF JIT not available, using interpreter");
		} else {
			jit_func = jit.func;
		}
	}
	struct rte_bpf *prev_jit = s->bpf_jit;
	s->bpf_jit = bpf;
#endif

	struct bpf_insn *prev_instructions = s->bpf_prog.bf_insns;
	s->bpf_prog = prog;
	s->bpf_jit_func = jit_func;
	// Wait for workers to stop using the previous filter before freeing it.
	rte_rcu_qsbr_synchronize(gr_datapath_rcu(), RTE_QSBR_THRID_INVALID);
	free(prev_instructions);
#ifdef RTE_LIB_BPF
	rte_bpf_destroy(prev_jit);
#endif

	LOG(INFO,
	    "capture filter installed (%u instructions, JIT %s)",
	    filter->n_instructions,
	    jit_func ? "enabled" : "disabled");

	return 0;
}

struct capture_session *capture_session_start(
	uint16_t iface_id,
	gr_capture_dir_t direction,
	gr_capture_flags_t flags,
	uint32_t snap_len,
	const struct gr_capture_filter *filter
) {
	struct iface *iface = NULL;
	struct capture_session *s;
	int err;

	if (iface_id != GR_IFACE_ID_UNDEF) {
		iface = iface_from_id(iface_id);
		if (iface == NULL)
			return errno_set_null(ENODEV);

		s = atomic_load_explicit(&iface_capture[iface_id], memory_order_relaxed);
		if (s != NULL)
			return errno_set_null(EBUSY);
	} else {
		while ((iface = iface_next(GR_IFACE_TYPE_UNDEF, iface)) != NULL) {
			if (!capture_any_includes(iface))
				continue;
			s = atomic_load_explicit(&iface_capture[iface->id], memory_order_relaxed);
			if (s != NULL)
				return errno_set_null(EBUSY);
		}
	}

	s = calloc(1, sizeof(*s));
	if (s == NULL)
		return NULL;

	s->memfd = -1;
	s->iface_id = iface_id;
	s->direction = direction;
	s->promisc = flags & GR_CAPTURE_F_PROMISC;
	s->snap_len = snap_len ? snap_len : CAPTURE_SNAP_MAX;
	if (s->snap_len > GR_CAPTURE_SLOT_DATA_MAX)
		s->snap_len = GR_CAPTURE_SLOT_DATA_MAX;

	// Count interfaces for the IDB table. For a specific iface capture, only
	// that interface is listed. For "any", every interface that
	// capture_set_flags() enables must be listed, otherwise the consumer
	// cannot map its packets to an IDB.
	uint16_t n_ifaces = 0;
	if (iface_id != GR_IFACE_ID_UNDEF) {
		n_ifaces = 1;
	} else {
		while ((iface = iface_next(GR_IFACE_TYPE_UNDEF, iface)) != NULL) {
			if (capture_any_includes(iface))
				n_ifaces++;
		}
	}

	uint32_t slot_count = GR_CAPTURE_SLOT_COUNT_DEFAULT;
	s->memfd_size = gr_capture_ring_memsize(slot_count, n_ifaces);

	s->memfd = memfd_create("grout-capture", MFD_CLOEXEC | MFD_ALLOW_SEALING);
	if (s->memfd < 0) {
		err = errno;
		LOG(ERR, "memfd_create: %s", strerror(errno));
		goto err_free;
	}
	if (ftruncate(s->memfd, s->memfd_size) < 0) {
		err = errno;
		LOG(ERR, "ftruncate: %s", strerror(errno));
		goto err_close;
	}

	if (fcntl(s->memfd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL) < 0) {
		err = errno;
		LOG(ERR, "fcntl(F_ADD_SEALS): %s", strerror(errno));
		goto err_close;
	}

	s->ring = mmap(NULL, s->memfd_size, PROT_READ | PROT_WRITE, MAP_SHARED, s->memfd, 0);
	if (s->ring == MAP_FAILED) {
		err = errno;
		LOG(ERR, "mmap: %s", strerror(errno));
		s->ring = NULL;
		goto err_close;
	}

	memset(s->ring, 0, s->memfd_size);
	s->ring->magic = GR_CAPTURE_RING_MAGIC;
	s->ring->version = GR_API_VERSION;
	s->ring->slot_count = slot_count;
	s->ring->slot_size = GR_CAPTURE_SLOT_SIZE;
	s->ring->snap_len = s->snap_len;
	s->ring->n_ifaces = n_ifaces;

	struct gr_capture_iface *itbl = gr_capture_ring_ifaces(s->ring);
	if (iface_id != GR_IFACE_ID_UNDEF) {
		iface = iface_from_id(iface_id);
		itbl[0].iface_id = iface->id;
		itbl[0].type = iface->type;
		gr_strcpy(itbl[0].name, sizeof(itbl[0].name), iface->name);
	} else {
		uint16_t n = 0;
		iface = NULL;
		while ((iface = iface_next(GR_IFACE_TYPE_UNDEF, iface)) != NULL) {
			if (!capture_any_includes(iface))
				continue;
			itbl[n].iface_id = iface->id;
			itbl[n].type = iface->type;
			gr_strcpy(itbl[n].name, sizeof(itbl[n].name), iface->name);
			n++;
		}
		s->ring->n_ifaces = n;
	}

	// Cache the slot array and count now that n_ifaces is final. The
	// datapath uses these instead of the client-writable ring header.
	s->slot_count = slot_count;
	s->slots = gr_capture_ring_slots(s->ring);

	if (filter != NULL && filter->n_instructions > 0) {
		if (install_bpf_filter(s, filter) < 0) {
			err = errno;
			goto err_unmap;
		}
	}

	static uint16_t capture_seq;
	s->capture_id = ++capture_seq;
	STAILQ_INSERT_TAIL(&active_captures, s, next);
	capture_set_flags(s);

	event_push(
		GR_EVENT_CAPTURE_START,
		&(struct gr_capture_info) {
			.capture_id = s->capture_id,
			.direction = s->direction,
			.iface_id = s->iface_id,
			.pkt_count = s->bpf_passed,
			.drops = s->drops,
		}
	);

	LOG(INFO,
	    "capture %u started iface_id=%u direction=%u snap_len=%u",
	    s->capture_id,
	    iface_id,
	    direction,
	    s->snap_len);
	return s;

err_unmap:
	munmap(s->ring, s->memfd_size);
err_close:
	close(s->memfd);
err_free:
	free(s);
	return errno_set_null(err);
}

int capture_session_set_filter(uint16_t capture_id, const struct gr_capture_filter *filter) {
	struct capture_session *s = capture_session_find(capture_id);
	if (s == NULL)
		return errno_set(ENOENT);

	if (install_bpf_filter(s, filter) < 0)
		return errno_set(errno);

	return 0;
}

void capture_session_stop(uint16_t capture_id) {
	struct capture_session *s = capture_session_find(capture_id);
	if (s == NULL)
		return;

	capture_clear_flags(s);
	STAILQ_REMOVE(&active_captures, s, capture_session, next);

	rte_rcu_qsbr_synchronize(gr_datapath_rcu(), RTE_QSBR_THRID_INVALID);

	event_push(
		GR_EVENT_CAPTURE_STOP,
		&(struct gr_capture_info) {
			.capture_id = capture_id,
			.direction = s->direction,
			.iface_id = s->iface_id,
			.pkt_count = s->bpf_passed,
			.drops = s->drops,
		}
	);

#ifdef RTE_LIB_BPF
	rte_bpf_destroy(s->bpf_jit);
#endif
	free(s->bpf_prog.bf_insns);

	uint64_t bpf_filtered = atomic_load(&s->bpf_filtered);
	uint64_t bpf_passed = atomic_load(&s->bpf_passed);
	uint64_t drops = atomic_load(&s->drops);

	if (s->ring != NULL) {
		// Signal consumers that the session is gone. Consumers
		// check ring->magic in their poll loop and exit when
		// it changes. The mmap survives close so this write
		// is visible to any process still mapped.
		s->ring->magic = 0;
		munmap(s->ring, s->memfd_size);
	}
	if (s->memfd >= 0)
		close(s->memfd);
	free(s);

	LOG(INFO,
	    "capture %u stopped (bpf_passed=%lu bpf_filtered=%lu drops=%lu)",
	    capture_id,
	    bpf_passed,
	    bpf_filtered,
	    drops);
}

// Stop any capture started by a client that is going away. Without this, a
// client exiting without GR_CAPTURE_STOP would leave its session and interface
// reservation behind until daemon shutdown.
static void capture_client_disconnect(const struct api_ctx *ctx) {
	struct capture_session *s, *tmp;

	STAILQ_FOREACH_SAFE (s, &active_captures, next, tmp) {
		if (s->owner == ctx)
			capture_session_stop(s->capture_id);
	}
}

// Copy len bytes starting at offset off from a (possibly segmented) mbuf into
// dst. rte_pktmbuf_read returns a pointer into the mbuf when the range is
// contiguous, so the copy must go through the returned pointer.
static inline void
capture_copy_data(uint8_t *dst, const struct rte_mbuf *m, uint32_t off, uint32_t len) {
	if (len == 0)
		return;
	const void *src = rte_pktmbuf_read(m, off, len, dst);
	if (src != NULL && src != dst)
		memcpy(dst, src, len);
}

void capture_process(const struct iface *iface, gr_capture_dir_t direction, struct rte_mbuf *m) {
	struct capture_session *s = atomic_load_explicit(
		&iface_capture[iface->id], memory_order_relaxed
	);
	if (s == NULL)
		return;
	if (!(s->direction & direction))
		return; // direction filter mismatch

	// Slot array, count and snap length come from private session state, not
	// from the client-writable ring header.
	uint16_t vlan_id = iface_mbuf_data(m)->vlan_id;
	uint32_t pkt_len = rte_pktmbuf_pkt_len(m);
	struct gr_capture_slot *slots = s->slots;
	struct gr_capture_ring *ring = s->ring;
	uint32_t mask = s->slot_count - 1;
	uint32_t snap = s->snap_len;
	bool match = false;

	if (s->bpf_jit_func != NULL) {
		match = s->bpf_jit_func(m);
	} else if (s->bpf_prog.bf_len != 0) {
		// The interpreter reads from the first segment only: advertise no
		// more accessible bytes than are actually contiguous.
		struct pcap_pkthdr h = {.caplen = rte_pktmbuf_data_len(m), .len = pkt_len};
		const unsigned char *data = rte_pktmbuf_mtod(m, const unsigned char *);
		match = pcap_offline_filter(&s->bpf_prog, &h, data);
	} else {
		match = true;
	}
	if (!match) {
		atomic_fetch_add_explicit(&s->bpf_filtered, 1, memory_order_relaxed);
		return;
	}

	atomic_fetch_add_explicit(&s->bpf_passed, 1, memory_order_relaxed);

	uint32_t pos;
	if (!capture_ring_reserve(ring, s->slot_count, &pos)) {
		atomic_fetch_add_explicit(&s->drops, 1, memory_order_relaxed);
		// Count each lost packet once, not at every capture point.
		m->ol_flags |= capture_dynflag;
		return;
	}
	struct gr_capture_slot *slot = &slots[pos & mask];
	if (vlan_id != 0)
		pkt_len += sizeof(struct rte_vlan_hdr);
	uint32_t cap_len = RTE_MIN(pkt_len, snap);

	slot->pkt_len = pkt_len;
	slot->cap_len = cap_len;
	slot->iface_id = iface->id;
	slot->direction = direction;
	slot->timestamp_ns = wallclock_ns();

	if (vlan_id != 0) {
		// The VLAN tag was stripped on rx and stored in mbuf metadata.
		// Rebuild the 802.1Q frame in the slot:
		//   [dst+src MAC][0x8100][TCI][original ethertype + payload]
		uint32_t macs = 2 * RTE_ETHER_ADDR_LEN;
		struct {
			rte_be16_t eth_type;
			rte_be16_t vlan_tci;
		} vlan_hdr = {
			.eth_type = RTE_BE16(RTE_ETHER_TYPE_VLAN),
			.vlan_tci = rte_cpu_to_be_16(vlan_id),
		};

		capture_copy_data(slot->data, m, 0, RTE_MIN(cap_len, macs));
		if (cap_len > macs)
			memcpy(slot->data + macs,
			       &vlan_hdr,
			       RTE_MIN(cap_len - macs, (uint32_t)sizeof(vlan_hdr)));
		if (cap_len > macs + sizeof(vlan_hdr))
			capture_copy_data(
				slot->data + macs + sizeof(vlan_hdr),
				m,
				macs,
				cap_len - macs - (uint32_t)sizeof(vlan_hdr)
			);
	} else {
		capture_copy_data(slot->data, m, 0, cap_len);
	}

	atomic_store_explicit(&slot->sequence, pos + 1, memory_order_release);
	m->ol_flags |= capture_dynflag;
}

uint64_t capture_dynflag;

static void capture_init(struct event_base *) {
	iface_capture = rte_calloc(
		"iface_capture",
		gr_config.max_ifaces,
		sizeof(iface_capture[0]),
		RTE_CACHE_LINE_MIN_SIZE
	);
	if (iface_capture == NULL)
		ABORT("failed to allocate memory");

	const struct rte_mbuf_dynflag flag = {.name = "gr_captured"};
	int bit = rte_mbuf_dynflag_register(&flag);
	if (bit < 0)
		ABORT("rte_mbuf_dynflag_register(gr_captured): %s", rte_strerror(rte_errno));
	capture_dynflag = UINT64_C(1) << bit;
}

static void capture_fini(struct event_base *) {
	struct capture_session *s;
	while ((s = STAILQ_FIRST(&active_captures)) != NULL)
		capture_session_stop(s->capture_id);
	rte_free(iface_capture);
	iface_capture = NULL;
}

static struct module module = {
	.name = "capture",
	.depends_on = "iface*,trace",
	.init = capture_init,
	.fini = capture_fini,
};

RTE_INIT(capture_constructor) {
	module_register(&module);
	event_subscribe(GR_EVENT_IFACE_POST_ADD, iface_add_callback);
	event_subscribe(GR_EVENT_IFACE_PRE_REMOVE, iface_del_callback);
	event_serializer(GR_EVENT_CAPTURE_START, NULL);
	event_serializer(GR_EVENT_CAPTURE_STOP, NULL);
	api_disconnect_register(capture_client_disconnect);
}
