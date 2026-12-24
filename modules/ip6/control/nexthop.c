// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Robin Jarry

#include "clock.h"
#include "event.h"
#include "icmp6.h"
#include "iface.h"
#include "ip6.h"
#include "ip6_datapath.h"
#include "l3.h"
#include "log.h"
#include "vec.h"

#include <gr_assert.h>
#include <gr_net_types.h>

#include <event2/event.h>
#include <rte_ether.h>
#include <rte_ip6.h>

#include <errno.h>
#include <string.h>
#include <sys/queue.h>

LOG_TYPE("nexthop");

LOG_COUNTER(resubmit_failed);
LOG_COUNTER(nh_alloc_failed);
LOG_COUNTER(route_insert_failed);
LOG_COUNTER(learn_nh_alloc_failed);
LOG_COUNTER(learn_route_insert_failed);
LOG_COUNTER(na_advert_failed);

static int ip6_resubmit_cb(struct rte_mbuf *m, struct nexthop *nh) {
	struct l3_mbuf_data *d = l3_mbuf_data(m);
	d->nh = nh;
	d->iface = NULL;
	if (ip6_output_send(m) < 0) {
		LOG_RATELIMIT(ERR, resubmit_failed, "post_to_stack: %s", strerror(errno));
		return -errno;
	}
	return 0;
}

static int nh6_promote(struct nexthop *nh, uint16_t iface_id) {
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

	if (rib6_insert(
		    nh->vrf_id, iface_id, &l3->ipv6, RTE_IPV6_MAX_DEPTH, GR_NH_ORIGIN_INTERNAL, nh
	    )
	    < 0) {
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

static void nh6_resolve_cb(void *obj, uintptr_t, const struct control_queue_drain *drain) {
	const struct rte_ipv6_addr *dst;
	struct nexthop_info_l3 *l3;
	struct rte_mbuf *m = obj;
	struct rte_ipv6_hdr *ip;
	struct nexthop *nh;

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

	if (!(m->packet_type & RTE_PTYPE_L3_IPV6))
		goto hold;

	ip = rte_pktmbuf_mtod(m, struct rte_ipv6_hdr *);
	dst = &ip->dst_addr;

	if (l3->flags & GR_NH_F_LINK && !rte_ipv6_addr_eq(dst, &l3->ipv6)) {
		// The resolved nexthop is associated with a "connected" route.
		// We currently do not have an explicit route entry for this
		// destination IP.
		struct nexthop *remote = nh6_lookup(nh->vrf_id, nh->iface_id, dst);

		if (remote == NULL) {
			// No existing nexthop for this IP, create one.
			remote = nexthop_new(
				&(struct gr_nexthop_base) {
					.type = GR_NH_T_L3,
					.iface_id = nh->iface_id,
					.vrf_id = nh->vrf_id,
					.origin = GR_NH_ORIGIN_LEARN,
				},
				&(struct gr_nexthop_info_l3) {
					.af = GR_AF_IP6,
					.ipv6 = *dst,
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
			// Create an associated /128 route so that next packets take it
			// in priority with a single route lookup.
			int ret = rib6_insert(
				nh->vrf_id,
				nh->iface_id,
				dst,
				RTE_IPV6_MAX_DEPTH,
				GR_NH_ORIGIN_INTERNAL,
				remote
			);
			if (ret < 0) {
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
			if (nh6_promote(remote, nh->iface_id) < 0) {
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
			    "remote " IP6_F " (iface=%u), "
			    "connected route " IP6_F "/%hhu (iface=%u)",
			    &nexthop_info_l3(remote)->ipv6,
			    remote->iface_id,
			    &l3->ipv6,
			    l3->prefixlen,
			    nh->iface_id);
		}

		nh = remote;
		l3 = nexthop_info_l3(remote);
	}

hold:
	if (nexthop_l3_is_resolved(l3)) {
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
			nh6_solicit(nh);
			l3->state = GR_NH_S_PENDING;
			l3->neigh_flags = GR_NEIGH_F_LEARN;
			nexthop_l3_ageing_update(nh);
		}
		return;
	} else {
		LOG(DEBUG, IP6_F " hold queue: %s", &l3->ipv6, strerror(errno));
	}
free:
	rte_pktmbuf_free(m);
}

// Check whether remote is covered by a prefix configured on iface. NS/NA
// senders outside any locally connected subnet are not directly connected and
// must not be learned as a neighbor unless snooping is enabled.
static bool ndp_sender_is_connected(const struct iface *iface, const struct rte_ipv6_addr *remote) {
	struct hoplist *addrs = addr6_get_all(iface->id);
	if (addrs == NULL)
		return false;

	vec_foreach (const struct nexthop *nh, addrs->nh) {
		const struct nexthop_info_l3 *l3 = nexthop_info_l3(nh);
		if (rte_ipv6_addr_eq_prefix(remote, &l3->ipv6, l3->prefixlen))
			return true;
	}

	return false;
}

static void nh6_add_host_route(struct nexthop *nh) {
	const struct iface *iface = iface_from_id(nh->iface_id);
	const struct nexthop_info_l3 *l3 = nexthop_info_l3(nh);

	if (iface == NULL || !ndp_sender_is_connected(iface, &l3->ipv6))
		return;

	// There may already be an explicit route for this address.
	if (nh6_promote(nh, nh->iface_id) < 0)
		LOG(DEBUG, IP6_F ": %s", &l3->ipv6, strerror(errno));
}

void ndp_probe_input_cb(void *obj, uintptr_t, const struct control_queue_drain *drain) {
	bool connected, snoop_only;
	struct rte_mbuf *m = obj;

	const struct icmp6 *icmp6 = rte_pktmbuf_mtod(m, const struct icmp6 *);
	const struct rte_ipv6_addr *remote, *local;
	const struct icmp6_neigh_solicit *ns;
	const struct icmp6_neigh_advert *na;
	const struct ip6_local_mbuf_data *d;
	icmp6_opt_found_t lladdr_found;
	const struct iface *iface;
	struct rte_ether_addr mac;
	struct nexthop *nh = NULL;

	d = ip6_local_mbuf_data(m);
	iface = mbuf_data(m)->iface;
	memset(&mac, 0, sizeof(mac));

	// Check if packet references deleted interface.
	if (drain != NULL && drain->event == GR_EVENT_IFACE_REMOVE && iface == drain->obj)
		goto free;

	switch (icmp6->type) {
	case ICMP6_TYPE_NEIGH_SOLICIT:
		ns = PAYLOAD(icmp6);
		local = &ns->target;
		remote = &d->src;
		lladdr_found = icmp6_get_opt(
			m, sizeof(*icmp6) + sizeof(*ns), ICMP6_OPT_SRC_LLADDR, &mac
		);
		break;
	case ICMP6_TYPE_NEIGH_ADVERT:
		na = PAYLOAD(icmp6);
		local = NULL;
		remote = &na->target;
		lladdr_found = icmp6_get_opt(
			m, sizeof(*icmp6) + sizeof(*na), ICMP6_OPT_TARGET_LLADDR, &mac
		);
		break;
	default:
		goto free;
	}

	if (lladdr_found == ICMP6_OPT_INVAL)
		goto free;

	if (rte_ipv6_addr_is_unspec(remote) || rte_ipv6_addr_is_mcast(remote))
		goto free;
	connected = ndp_sender_is_connected(iface, remote);
	snoop_only = !connected && (iface->flags & GR_IFACE_F_NEIGH_SNOOP);
	nh = nh6_lookup(iface->vrf_id, iface->id, remote);

	if (icmp6->type == ICMP6_TYPE_NEIGH_ADVERT && lladdr_found != ICMP6_OPT_FOUND) {
		// Reply to a unicast probe. The neighbor still has the same address.
		if (nh != NULL && nh->iface_id == iface->id) {
			struct nexthop_info_l3 *l3 = nexthop_info_l3(nh);
			if (l3->neigh_flags == GR_NEIGH_F_LEARN && nexthop_l3_is_resolved(l3))
				nexthop_l3_neigh_set(nh, &l3->mac, GR_NEIGH_F_LEARN);
		}
		goto free;
	}

	if (!connected
	    && (lladdr_found != ICMP6_OPT_FOUND
		|| (!snoop_only
		    && (nh == NULL || nh->iface_id != iface->id
			|| nexthop_info_l3(nh)->snoop_only))))
		goto free;

	if (nh == NULL && lladdr_found == ICMP6_OPT_FOUND) {
		// We don't have an entry for the probe sender address yet.
		//
		// Create one now. If the sender has requested our mac address, they
		// will certainly contact us soon and it will save us an NDP solicitation.
		// Without its link-layer address, the reply is sent to all nodes.
		nh = nexthop_new(
			&(struct gr_nexthop_base) {
				.type = GR_NH_T_L3,
				.iface_id = iface->id,
				.vrf_id = iface->vrf_id,
				.origin = GR_NH_ORIGIN_LEARN,
			},
			&(struct gr_nexthop_info_l3) {
				.af = GR_AF_IP6,
				.ipv6 = *remote,
			}
		);
		if (nh == NULL) {
			LOG_RATELIMIT(
				ERR, learn_nh_alloc_failed, "ip6_nexthop_new: %s", strerror(errno)
			);
			goto free;
		}
		nexthop_l3_neigh_set(nh, &mac, GR_NEIGH_F_LEARN);
		nexthop_info_l3(nh)->snoop_only = snoop_only;

		// Snoop-only neighbors belong in the neighbor cache, not the FIB.
		if (!snoop_only) {
			int ret = rib6_insert(
				iface->vrf_id,
				iface->id,
				remote,
				RTE_IPV6_MAX_DEPTH,
				GR_NH_ORIGIN_INTERNAL,
				nh
			);
			if (ret < 0) {
				nexthop_decref(nh);
				LOG_RATELIMIT(
					ERR,
					learn_route_insert_failed,
					"ip6_route_insert: %s",
					strerror(errno)
				);
				goto free;
			}
		}
	} else if (nh != NULL) {
		struct nexthop_info_l3 *l3 = nexthop_info_l3(nh);
		if (l3->snoop_only && connected) {
			if (nh6_promote(nh, iface->id) < 0)
				LOG_RATELIMIT(
					ERR,
					learn_route_insert_failed,
					"ip6_route_insert: %s",
					strerror(errno)
				);
		}
		// Only refresh a nexthop reachable through the interface the
		// packet was received on. Never overwrite a local address or a
		// neighbor with an explicit owner.
		if (lladdr_found == ICMP6_OPT_FOUND && nh->iface_id == iface->id
		    && (l3->neigh_flags & ~GR_NEIGH_F_LEARN) == 0) {
			nexthop_l3_neigh_set(nh, &mac, GR_NEIGH_F_LEARN);
		}
	}

	if (icmp6->type == ICMP6_TYPE_NEIGH_SOLICIT && local != NULL) {
		// Reply only for a local address owned by the interface the
		// solicitation was received on (strong host model), or
		// explicitly exposed on it.
		const struct nexthop *local_nh = nh6_lookup(iface->vrf_id, iface->id, local);
		if (local_nh == NULL) {
			LOG(INFO, "local address " IP6_F " has disappeared", local);
			goto free;
		}
		if (addr6_exposed_on_iface(local_nh, iface->id)
		    && nh6_advertise(iface, local_nh, nh) < 0) {
			LOG_RATELIMIT(ERR, na_advert_failed, "nh6_advertise: %s", strerror(errno));
			goto free;
		}
	}

	// Flush all held packets.
	if (nh != NULL)
		nexthop_l3_hold_queue_resubmit(nh);

free:
	rte_pktmbuf_free(m);
}

static struct nexthop_af_ops nh_ops = {
	.resolve = nh6_resolve_cb,
	.solicit = nh6_solicit,
	.cleanup_routes = rib6_cleanup,
	.cleanup_routes_iface = rib6_cleanup_iface_nexthops,
	.cleanup_learned = rib6_cleanup_learned,
	.add_host_route = nh6_add_host_route,
	.resubmit = ip6_resubmit_cb,
};

RTE_INIT(control_ip_init) {
	nexthop_af_ops_register(GR_AF_IP6, &nh_ops);
}
