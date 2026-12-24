// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Robin Jarry

#pragma once

#include "control_queue.h"
#include "vec.h"

#include <gr_assert.h>
#include <gr_macro.h>
#include <gr_neigh.h>
#include <gr_net_types.h>
#include <gr_nexthop.h>

#include <rte_mbuf.h>

#include <stdatomic.h>

extern struct gr_nexthop_config nh_conf;

int nexthop_config_set(const struct gr_nexthop_config *);
unsigned nexthop_used_count(void);

struct __rte_cache_aligned nexthop {
	BASE(gr_nexthop_base);

	uint32_t ref_count;
	uint32_t route_count; // number of routes referencing this nexthop
	uint32_t nh_count; // number of references held by other nexthops

	uint8_t info
		[RTE_CACHE_LINE_MIN_SIZE * 2
		 - RTE_ALIGN_CEIL(
			 sizeof(struct gr_nexthop_base) + 3 * sizeof(uint32_t),
			 alignof(void *)
		 )] __rte_aligned(alignof(void *));
};
static_assert(sizeof(struct nexthop) <= (RTE_CACHE_LINE_MIN_SIZE * 2));

#define GR_NH_TYPE_INFO(type_id, type_name, fields)                                                \
	struct type_name fields __attribute__((__may_alias__, aligned(alignof(void *))));          \
	static inline struct type_name *type_name(const struct nexthop *nh) {                      \
		gr_debug_assert(nh->type == type_id);                                              \
		return (struct type_name *)&nh->info;                                              \
	}                                                                                          \
	static_assert(sizeof(struct type_name) <= MEMBER_SIZE(struct nexthop, info))

GR_NH_TYPE_INFO(GR_NH_T_L3, nexthop_info_l3, {
	BASE(gr_nexthop_info_l3);

	// Neighbor, exposed in the API as struct gr_neigh.
	struct rte_ether_addr mac;
	gr_nh_state_t state;
	gr_neigh_flags_t neigh_flags; // Zero when there is no neighbor.

	gr_clock_ns_t last_reply; //!< timestamp when last update was received
	gr_clock_ns_t last_request;
	gr_clock_ns_t failed_since;

	bool snoop_only;
	// Set once the learned routes referencing this nexthop have been removed
	// after it aged out. Cleared when the nexthop becomes failed again.
	bool expired;

	uint8_t ucast_probes;
	uint8_t bcast_probes;

	// packets waiting for address resolution
	_Atomic(uint16_t) held_pkts;
	// State for which the ageing timer is armed, GR_NH_S_NEW when not armed.
	gr_nh_state_t ageing_state;
	// Set when GR_EVENT_NEIGH_ADD has been sent without GR_EVENT_NEIGH_DEL since.
	bool neigh_announced;
	struct rte_mbuf *held_pkts_head;
	struct rte_mbuf *held_pkts_tail;

	// Local addresses only: interfaces the address is exposed on, allowed to
	// answer ARP/NDP for it in addition to the owning interface (strong host
	// model bypass). Control plane only.
	vec uint16_t *exposed_iface_ids;

	// Ageing timer. Only allocated for dynamically learned neighbors.
	struct event *ageing_ev;
});

// Check if packets can be sent to the MAC address of a neighbor. The last known
// address of a stale neighbor remains valid until all probes have failed.
static inline bool nexthop_l3_is_resolved(const struct nexthop_info_l3 *l3) {
	return l3->state == GR_NH_S_REACHABLE || l3->state == GR_NH_S_STALE;
}

// Arm, rearm or stop the ageing timer of an L3 nexthop according to the
// owner and current state of its neighbor. The timer is only rearmed when the nexthop state
// changes; otherwise the pending timer reschedules it when it fires.
void nexthop_l3_ageing_update(struct nexthop *);

// Recompute the ageing timers of all learned neighbors.
void nexthop_l3_ageing_rearm_all(void);

// Set the MAC address and the owner of a neighbor and mark it as reachable.
void nexthop_l3_neigh_set(struct nexthop *, const struct rte_ether_addr *, gr_neigh_flags_t);

// Add a static or extern neighbor, or replace an existing one.
int nexthop_l3_neigh_add(const struct gr_neigh *, bool exist_ok);

// Delete the neighbor held by a nexthop. The nexthop is also destroyed if nothing
// else uses it.
void nexthop_l3_neigh_del(struct nexthop *);

// Called when an L3 nexthop is about to be destroyed. If it holds a static or
// extern neighbor, turn it back into a learned nexthop that only exists for that
// neighbor and return true.
bool nexthop_l3_neigh_keep(struct nexthop *);

// Notify that the MAC address, state or flags of a neighbor have changed.
// The event type depends on the state and on what was sent previously.
// Does nothing for local addresses and for other nexthop types.
void nexthop_l3_neigh_notify(struct nexthop *);

// Send GR_EVENT_NEIGH_DEL if the neighbor was announced. Must be called before
// the interface or address of the nexthop is modified.
void nexthop_l3_neigh_withdraw(struct nexthop *);

// Fill the public representation of a neighbor.
// Returns false if the nexthop does not hold a neighbor.
bool nexthop_l3_to_neigh(const struct nexthop *, struct gr_neigh *);

static inline bool nexthop_l3_hold_queue_full(const struct nexthop *nh) {
	if (nh->type != GR_NH_T_L3)
		return false;

	const struct nexthop_info_l3 *l3 = nexthop_info_l3(nh);
	if (atomic_load_explicit(&l3->held_pkts, memory_order_relaxed) >= nh_conf.max_held_pkts)
		return true;

	return false;
}

// Append a packet to the hold queue. Returns -ENOBUFS if the queue is full.
int nexthop_l3_hold_queue_add(struct nexthop *, struct rte_mbuf *);

// Reset the hold queue without freeing the mbufs.
void nexthop_l3_hold_queue_reset(struct nexthop *);

// Empty the hold queue, freeing all mbufs.
void nexthop_l3_hold_queue_flush(struct nexthop *);

// Send all held packets to the resolved nexthop and empty the hold queue.
void nexthop_l3_hold_queue_resubmit(struct nexthop *);

// Iterate over all held mbufs. It is safe to mutate/free the mbufs while iterating.
#define nexthop_l3_hold_queue_foreach(m, nh)                                                       \
	for (struct rte_mbuf *__next = NULL, *m = nexthop_info_l3(nh)->held_pkts_head;             \
	     m != NULL && (__next = queue_mbuf_data(m)->next, true);                               \
	     m = __next)

struct hoplist {
	vec struct nexthop **nh;
};

struct nh_group_member {
	struct nexthop *nh;
	uint32_t weight;
};

#define MAX_NH_GROUP_RETA_SIZE 4096
GR_NH_TYPE_INFO(GR_NH_T_GROUP, nexthop_info_group, {
	uint16_t n_members;
	uint16_t reta_size; // MUST BE A POWER OF TWO
	struct nexthop *nh; // shortcut when there is a single nexthop in the group
	struct nh_group_member *members;
	struct nexthop **reta;
});

static inline struct nexthop *
nexthop_group_get_nh(struct nexthop_info_group *nhg, uint32_t flow_id) {
	if (likely(nhg->n_members == 1))
		return nhg->nh;
	if (unlikely(nhg->n_members == 0))
		return NULL;
	return nhg->reta[flow_id & (nhg->reta_size - 1)];
}

// Lookup an L3 nexthop that matches the specified criteria.
struct nexthop *
nexthop_lookup_l3(addr_family_t af, uint16_t vrf_id, uint16_t iface_id, const void *addr);

// Cursor-based iteration over the L3 nexthops that have an address, which
// includes all neighbors. Start with *iter = 0, returns NULL when done.
// The returned nexthop may be deleted before the next call.
struct nexthop *nexthop_l3_next(uint32_t *iter);

// Lookup a nexthop from its user provided ID.
struct nexthop *nexthop_lookup_id(uint32_t nh_id);

// Generic lookup based on base and type specific info.
struct nexthop *nexthop_lookup(const struct gr_nexthop_base *, const void *info);

// Compare two nexthops, return True if the same, else False
bool nexthop_equal(const struct nexthop *, const struct nexthop *);

// Check if a nexthop type value is valid.
bool nexthop_type_valid(gr_nh_type_t);

// Check if an origin value is valid.
bool nexthop_origin_valid(gr_nh_origin_t);

// Allocate a new nexthop from the global pool with the provided initial values.
struct nexthop *nexthop_new(const struct gr_nexthop_base *, const void *info);

// Update a nexthop with values from the API.
int nexthop_update(struct nexthop *, const struct gr_nexthop_base *, const void *info);

// Convert a nexthop to its public representation in the API.
// The returned value must be deallocated with free().
struct gr_nexthop *nexthop_to_api(const struct nexthop *, size_t *len);

// Uses nexthop_export to serve as callback for event_serializer.
int nexthop_serialize(const void *obj, void **buf);

// Clean all routes that reference a given nexthop.
void nexthop_routes_cleanup(struct nexthop *, bool notify);

// Clean all routes that reference the nexthops of an interface.
void nexthop_routes_cleanup_iface(uint16_t iface_id, bool notify);

// Increment the reference counter of a nexthop.
void nexthop_incref(struct nexthop *);

// Decrement the reference counter of a nexthop.
// When the counter drops to 0, the nexthop is destroyed and returned to the global pool.
void nexthop_decref(struct nexthop *);

// Take the reference that a route holds on its nexthop.
static inline void nexthop_route_incref(struct nexthop *nh) {
	nh->route_count++;
	nexthop_incref(nh);
}

// Drop the reference that a route holds on its nexthop.
static inline void nexthop_route_decref(struct nexthop *nh) {
	gr_assert(nh->route_count > 0);
	nh->route_count--;
	nexthop_decref(nh);
}

// Take the reference that a nexthop holds on another one.
static inline void nexthop_nh_incref(struct nexthop *nh) {
	nh->nh_count++;
	nexthop_incref(nh);
}

// Drop the reference that a nexthop holds on another one.
static inline void nexthop_nh_decref(struct nexthop *nh) {
	gr_assert(nh->nh_count > 0);
	nh->nh_count--;
	nexthop_decref(nh);
}

// Release the ID of a nexthop. Does nothing if it has none.
void nexthop_id_put(struct nexthop *);

// Return the nexthop to the global pool, unless it holds a static or extern
// neighbor, see nexthop_l3_neigh_keep().
void nexthop_destroy(struct nexthop *);

// Destroy a nexthop even though other nexthops may still reference it: clear
// those references, then release the one taken by nexthop_new().
// All routes referencing the nexthop must have been deleted beforehand.
void nexthop_force_destroy(struct nexthop *);

// Internal and learned nexthops are not reported by the nexthop API.
// They have no ID and do not generate nexthop events.
static inline bool nexthop_is_hidden(const struct nexthop *nh) {
	return nh->origin == GR_NH_ORIGIN_INTERNAL || nh->origin == GR_NH_ORIGIN_LEARN;
}

// Callback for nh_iter().
typedef void (*nh_iter_cb_t)(struct nexthop *nh, void *priv);

// Iterate over all nexthops and invoke a callback for each active nexthop.
void nexthop_iter(nh_iter_cb_t nh_cb, void *priv);

// Cursor-based iteration over active nexthops.
// Pass NULL as prev to start, returns NULL when done.
struct nexthop *nexthop_next(struct nexthop *prev);

struct nexthop_af_ops {
	// Control queue callback invoked when packets reach ip*_hold.
	control_queue_cb_t resolve;
	// Callback that will be invoked when a nexthop needs to be refreshed by sending a probe.
	int (*solicit)(struct nexthop *);
	// Callback that will be invoked to delete all routes which reference a given nexthop.
	void (*cleanup_routes)(struct nexthop *, bool notify);
	// Same for all the nexthops of an interface, except those of its addresses.
	void (*cleanup_routes_iface)(uint16_t iface_id, bool notify);
	// Delete only automatically learned host routes for this nexthop.
	void (*cleanup_learned)(struct nexthop *);
	// Insert an internal host route for a nexthop if it is in a connected subnet.
	void (*add_host_route)(struct nexthop *);
	// Callback invoked by resolve() to flush held packets when the nexthop becomes
	// reachable.
	int (*resubmit)(struct rte_mbuf *, struct nexthop *);
};

void nexthop_af_ops_register(addr_family_t af, const struct nexthop_af_ops *);
const struct nexthop_af_ops *nexthop_af_ops_from_nh(const struct nexthop *);
const struct nexthop_af_ops *nexthop_af_ops_from_mbuf(const struct rte_mbuf *);

struct nexthop_type_ops {
	int (*reconfig)(const struct gr_nexthop_config *);
	struct nexthop *(*lookup)(const struct gr_nexthop_base *, const void *info);
	// Callback that will be invoked the nexthop refcount reaches zero.
	// Must remove the nexthop from the type specific lookup structures.
	void (*unindex)(struct nexthop *);
	// Callback invoked by nexthop_force_destroy(). Must clear the pointers
	// that other nexthops of this type hold on this one, without dropping
	// the associated references: these are counted in nh_count and released
	// by nexthop_force_destroy() itself. A referenced nexthop can never
	// reach a zero refcount by itself, only a forced destroy can get rid
	// of it.
	void (*remove_referrers)(struct nexthop *);
	void (*free)(struct nexthop *);
	bool (*equal)(const struct nexthop *, const struct nexthop *);
	// Copy public info structure to internal info structure. The base fields of
	// the nexthop are already updated, old_base holds their previous values.
	int (*import_info)(
		struct nexthop *,
		const struct gr_nexthop_base *old_base,
		const void *public_info
	);
	// Convert a nexthop to its public representation in the API (including the base fields).
	struct gr_nexthop *(*to_api)(const struct nexthop *, size_t *len);
};

void nexthop_type_ops_register(gr_nh_type_t type, const struct nexthop_type_ops *);

// Local IP address nexthops will have these flags set.
#define NH_LOCAL_ADDR_FLAGS (GR_NH_F_LOCAL | GR_NH_F_LINK)

// Determine whether a nexthop is a local address of its interface.
static inline bool nexthop_is_iface_addr(const struct nexthop *nh) {
	if (nh->type != GR_NH_T_L3)
		return false;
	return (nexthop_info_l3(nh)->flags & NH_LOCAL_ADDR_FLAGS) == NH_LOCAL_ADDR_FLAGS;
}

// Determine whether a nexthop is a multicast group joined by interfaces.
static inline bool nexthop_is_mcast_addr(const struct nexthop *nh) {
	if (nh->type != GR_NH_T_L3)
		return false;
	return (nexthop_info_l3(nh)->flags & GR_NH_F_MCAST) != 0;
}
