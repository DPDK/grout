// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Robin Jarry

#include "clock.h"
#include "event.h"
#include "iface.h"
#include "ip4.h"
#include "ip4_datapath.h"
#include "l3.h"
#include "log.h"
#include "vec.h"

#include <gr_assert.h>
#include <gr_net_types.h>

#include <rte_arp.h>

#include <errno.h>
#include <string.h>

LOG_TYPE("nexthop");

LOG_COUNTER(resubmit_failed);
LOG_COUNTER(nh_alloc_failed);
LOG_COUNTER(route_insert_failed);
LOG_COUNTER(learn_nh_alloc_failed);
LOG_COUNTER(learn_route_insert_failed);
LOG_COUNTER(arp_reply_failed);

static int ip_resubmit_cb(struct rte_mbuf *m, struct nexthop *nh) {
	struct l3_mbuf_data *d = l3_mbuf_data(m);
	d->nh = nh;
	d->iface = NULL;

	if (ip_output_send(m) < 0) {
		LOG_RATELIMIT(ERR, resubmit_failed, "post_to_stack: %s", strerror(errno));
		return -errno;
	}
	return 0;
}

static int nh4_promote(struct nexthop *nh, uint16_t iface_id) {
	struct nexthop_info_l3 *l3 = nexthop_info_l3(nh);
	uint16_t old_iface_id = nh->iface_id;
	struct rte_ether_addr mac = l3->mac;
	gr_nh_state_t state = l3->state;

	if (old_iface_id != iface_id) {
		// The owner of the neighbor has chosen the interface.
		if (l3->neigh_flags & (GR_NEIGH_F_STATIC | GR_NEIGH_F_EXTERN))
			return 0;
		if (nh->ref_count != 1)
			return errno_set(EBUSY);
		nexthop_l3_neigh_withdraw(nh);
		nh->iface_id = iface_id;
		l3->state = GR_NH_S_NEW;
		memset(&l3->mac, 0, sizeof(l3->mac));
	}

	if (rib4_insert(nh->vrf_id, l3->ipv4, 32, GR_NH_ORIGIN_INTERNAL, nh) < 0) {
		int err = errno;
		nh->iface_id = old_iface_id;
		l3->state = state;
		l3->mac = mac;
		nexthop_l3_neigh_notify(nh);
		return errno_set(err);
	}

	l3->snoop_only = false;
	if (old_iface_id != iface_id) {
		nexthop_l3_hold_queue_flush(nh);
		l3->last_reply = 0;
		l3->last_request = 0;
		l3->ucast_probes = 0;
		l3->bcast_probes = 0;
	}
	return 0;
}

static void nh4_resolve_cb(void *obj, uintptr_t, const struct control_queue_drain *drain) {
	struct nexthop_info_l3 *l3;
	struct rte_mbuf *m = obj;
	struct rte_ipv4_hdr *ip;
	struct nexthop *nh;
	ip4_addr_t dst;

	nh = (struct nexthop *)l3_mbuf_data(m)->nh;

	if (drain != NULL) {
		// Check if packet references deleted object.
		switch (drain->event) {
		case GR_EVENT_IFACE_REMOVE:
			if (mbuf_data(m)->iface == drain->obj)
				goto free;
			break;
		case GR_EVENT_NEXTHOP_DELETE:
			if (nh == drain->obj)
				goto free;
			break;
		}
	}

	l3 = nexthop_info_l3(nh);

	if (!(m->packet_type & RTE_PTYPE_L3_IPV4))
		goto hold;

	ip = rte_pktmbuf_mtod(m, struct rte_ipv4_hdr *);
	dst = ip->dst_addr;

	if (l3->flags & GR_NH_F_LINK && dst != l3->ipv4) {
		// The resolved nexthop is associated with a "connected" route.
		// We currently do not have an explicit route entry for this
		// destination IP.
		struct nexthop *remote = nh4_lookup(nh->vrf_id, dst);

		if (remote == NULL) {
			// No existing nexthop for this IP, create one.
			remote = nexthop_new(
				&(struct gr_nexthop_base) {
					.type = GR_NH_T_L3,
					.origin = GR_NH_ORIGIN_LEARN,
					.vrf_id = nh->vrf_id,
					.iface_id = nh->iface_id,
				},
				&(struct gr_nexthop_info_l3) {
					.af = GR_AF_IP4,
					.ipv4 = dst,
					.flags = GR_NH_F_NEIGH,
				}
			);
			if (remote == NULL) {
				LOG_RATELIMIT(
					ERR,
					nh_alloc_failed,
					"cannot allocate nexthop: %s",
					strerror(errno)
				);
				goto free;
			}
			// Create an associated /32 route so that next packets take it
			// in priority with a single route lookup.
			if (rib4_insert(nh->vrf_id, dst, 32, GR_NH_ORIGIN_INTERNAL, remote) < 0) {
				nexthop_decref(remote);
				LOG_RATELIMIT(
					ERR,
					route_insert_failed,
					"failed to insert route: %s",
					strerror(errno)
				);
				goto free;
			}
		} else if (nexthop_info_l3(remote)->snoop_only) {
			if (nh4_promote(remote, nh->iface_id) < 0) {
				LOG_RATELIMIT(
					ERR,
					route_insert_failed,
					"promote nexthop: %s",
					strerror(errno)
				);
				goto free;
			}
		} else if (remote->iface_id != nh->iface_id) {
			// remote may live on a different interface than the connected
			// route. In EVPN L3VNI VRFs, a host inside a connected subnet
			// can be reachable through the VXLAN interface while the subnet
			// itself is connected on the bridge SVI.
			LOG(DEBUG,
			    "remote " IP4_F " (iface=%u), "
			    "connected route " IP4_F "/%hhu (iface=%u)",
			    &nexthop_info_l3(remote)->ipv4,
			    remote->iface_id,
			    &l3->ipv4,
			    l3->prefixlen,
			    nh->iface_id);
		}

		nh = remote;
		l3 = nexthop_info_l3(remote);
	}

hold:
	if (l3->state == GR_NH_S_REACHABLE) {
		// The nexthop may have become reachable while the packet was
		// passed from the datapath to here. Re-send it to datapath.
		const struct nexthop_af_ops *ops = nexthop_af_ops_from_mbuf(m);
		gr_assert(ops != NULL);
		if (ops->resubmit(m, nh) < 0) {
			goto free;
		}
		return;
	}

	if (nexthop_l3_hold_queue_add(nh, m) == 0) {
		if (l3->state != GR_NH_S_PENDING) {
			arp_output_request_solicit(nh);
			l3->state = GR_NH_S_PENDING;
			l3->neigh_flags = GR_NEIGH_F_LEARN;
			nexthop_l3_ageing_update(nh);
		}
		return;
	} else {
		LOG(DEBUG, IP4_F " hold queue: %s", &l3->ipv4, strerror(errno));
	}
free:
	rte_pktmbuf_free(m);
}

// Check whether sip is reachable through a connected (on-link) route via
// iface. ARP senders outside any locally connected subnet are not directly
// connected and must not be learned as a neighbor (e.g. a reply routed back
// asymmetrically on behalf of a remote, indirectly reachable address).
static bool arp_sender_is_connected(const struct iface *iface, ip4_addr_t sip) {
	struct hoplist *addrs = addr4_get_all(iface->id);
	if (addrs == NULL)
		return false;

	vec_foreach (const struct nexthop *nh, addrs->nh) {
		const struct nexthop_info_l3 *l3 = nexthop_info_l3(nh);
		if (ip4_addr_same_subnet(sip, l3->ipv4, l3->prefixlen))
			return true;
	}

	return false;
}

static void nh4_add_host_route(struct nexthop *nh) {
	const struct iface *iface = iface_from_id(nh->iface_id);
	const struct nexthop_info_l3 *l3 = nexthop_info_l3(nh);

	if (iface == NULL || !arp_sender_is_connected(iface, l3->ipv4))
		return;

	// There may already be an explicit route for this address.
	if (nh4_promote(nh, nh->iface_id) < 0)
		LOG(DEBUG, IP4_F ": %s", &l3->ipv4, strerror(errno));
}

void arp_probe_input_cb(void *obj, uintptr_t, const struct control_queue_drain *drain) {
	bool connected, snoop_only, arp_probe;
	const struct iface *iface;
	struct rte_mbuf *m = obj;
	struct rte_arp_hdr *arp;
	struct nexthop *nh;
	ip4_addr_t sip;

	arp = rte_pktmbuf_mtod(m, struct rte_arp_hdr *);
	iface = mbuf_data(m)->iface;

	// Check if packet references deleted interface.
	if (drain != NULL && drain->event == GR_EVENT_IFACE_REMOVE && iface == drain->obj)
		goto free;

	sip = arp->arp_data.arp_sip;
	connected = arp_sender_is_connected(iface, sip);
	arp_probe = arp->arp_opcode == RTE_BE16(RTE_ARP_OP_REQUEST) && sip == 0;
	snoop_only = !connected && (iface->flags & GR_IFACE_F_NEIGH_SNOOP);
	nh = nh4_lookup(iface->vrf_id, sip);
	if (!connected && !snoop_only && !arp_probe
	    && (nh == NULL || nh->iface_id != iface->id || nexthop_info_l3(nh)->snoop_only))
		nh = NULL;

	if (nh == NULL && sip != 0 && (connected || snoop_only)) {
		// We don't have an entry for the ARP request sender address yet.
		//
		// Create one now. If the sender has requested our mac address,
		// they will certainly contact us soon and it will save us an
		// ARP request.
		nh = nexthop_new(
			&(struct gr_nexthop_base) {
				.type = GR_NH_T_L3,
				.origin = GR_NH_ORIGIN_LEARN,
				.iface_id = iface->id,
				.vrf_id = iface->vrf_id,
			},
			&(struct gr_nexthop_info_l3) {
				.af = GR_AF_IP4,
				.ipv4 = sip,
				.mac = arp->arp_data.arp_sha,
				.flags = GR_NH_F_NEIGH,
			}
		);
		if (nh == NULL) {
			LOG_RATELIMIT(
				ERR, learn_nh_alloc_failed, "ip4_nexthop_new: %s", strerror(errno)
			);
			goto free;
		}
		nexthop_info_l3(nh)->snoop_only = snoop_only;
		// Snoop-only neighbors belong in the neighbor cache, not the FIB.
		if (!snoop_only
		    && rib4_insert(iface->vrf_id, sip, 32, GR_NH_ORIGIN_INTERNAL, nh) < 0) {
			nexthop_decref(nh);
			LOG_RATELIMIT(
				ERR,
				learn_route_insert_failed,
				"ip4_nexthop_insert: %s",
				strerror(errno)
			);
			goto free;
		}
	} else if (nh != NULL) {
		struct nexthop_info_l3 *l3 = nexthop_info_l3(nh);
		if (l3->snoop_only && connected) {
			if (nh4_promote(nh, iface->id) < 0) {
				LOG_RATELIMIT(
					ERR,
					learn_route_insert_failed,
					"ip4_nexthop_insert: %s",
					strerror(errno)
				);
			}
		}
		// Only refresh a nexthop reachable through the interface the
		// packet was received on. Never overwrite a local address or a
		// neighbor with an explicit owner.
		if (nh->iface_id == iface->id && (l3->neigh_flags & ~GR_NEIGH_F_LEARN) == 0) {
			nexthop_l3_neigh_set(nh, &arp->arp_data.arp_sha, GR_NEIGH_F_LEARN);
		}
	}

	if (arp->arp_opcode == RTE_BE16(RTE_ARP_OP_REQUEST)
	    && arp->arp_data.arp_sip != arp->arp_data.arp_tip) {
		// Reply only for a local address owned by the interface the
		// request was received on (strong host model), or explicitly
		// exposed on it. A gratuitous ARP (sip == tip) is only learned,
		// never answered: its target is the sender's own address.
		struct nexthop *local = nh4_lookup(iface->vrf_id, arp->arp_data.arp_tip);
		if (local != NULL && addr4_exposed_on_iface(local, iface->id)) {
			struct arp_reply_mbuf_data *d = arp_reply_mbuf_data(m);
			d->local = local;
			d->iface = iface;
			if (arp_output_reply_send(m) < 0) {
				LOG_RATELIMIT(
					ERR, arp_reply_failed, "post_to_stack: %s", strerror(errno)
				);
				goto free;
			}
			// prevent double free, mbuf has been re-consumed by datapath
			m = NULL;
		}
	}

	// Flush all held packets.
	if (nh != NULL)
		nexthop_l3_hold_queue_resubmit(nh);

free:
	rte_pktmbuf_free(m);
}

static struct nexthop_af_ops nh_ops = {
	.resolve = nh4_resolve_cb,
	.solicit = arp_output_request_solicit,
	.cleanup_routes = rib4_cleanup,
	.cleanup_routes_iface = rib4_cleanup_iface_nexthops,
	.cleanup_learned = rib4_cleanup_learned,
	.add_host_route = nh4_add_host_route,
	.resubmit = ip_resubmit_cb,
};

RTE_INIT(control_ip_init) {
	nexthop_af_ops_register(GR_AF_IP4, &nh_ops);
}
