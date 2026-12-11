// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Robin Jarry

#include "config.h"
#include "event.h"
#include "iface.h"
#include "metrics.h"
#include "module.h"
#include "vrf.h"

#include <gr_assert.h>
#include <gr_infra.h>
#include <gr_net_types.h>
#include <gr_string.h>

static struct gr_iface *iface_to_api(const struct iface *priv) {
	const struct iface_type *type = iface_type_get(priv->type);
	gr_assert(type != NULL);
	struct gr_iface *pub = malloc(sizeof(*pub) + type->pub_size);
	if (pub == NULL)
		return errno_set_null(ENOMEM);
	pub->base = priv->base;
	if (pub->type == GR_IFACE_TYPE_VRF && pub->id != GR_VRF_DEFAULT_ID)
		pub->cp_id = iface_info_vrf(priv)->vrf_ifindex;
	if (gr_strcpy(pub->name, sizeof(pub->name), priv->name) < 0
	    || gr_strcpy(pub->description, sizeof(pub->description), priv->description ?: "") < 0) {
		free(pub);
		return NULL;
	}
	type->to_api(pub->info, priv);
	return pub;
}

static struct api_out iface_add(const void *request, struct api_ctx *) {
	const struct gr_iface_add_req *req = request;
	struct gr_iface_add_resp *resp;
	struct iface *iface;

	if (req->iface.id != GR_IFACE_ID_UNDEF)
		return api_out(EINVAL, 0, NULL);

	iface = iface_create(&req->iface, req->iface.info);
	if (iface == NULL)
		return api_out(errno, 0, NULL);

	if ((resp = malloc(sizeof(*resp))) == NULL) {
		iface_destroy(iface);
		return api_out(ENOMEM, 0, NULL);
	}

	resp->iface_id = iface->id;

	return api_out(0, sizeof(*resp), resp);
}

static struct api_out iface_del(const void *request, struct api_ctx *) {
	const struct gr_iface_del_req *req = request;
	struct iface *iface;
	int ret;

	if ((iface = iface_from_id(req->iface_id)) == NULL)
		return api_out(ENODEV, 0, NULL);

	ret = iface_destroy(iface);

	return api_out(-ret, 0, NULL);
}

static struct api_out iface_get(const void *request, struct api_ctx *) {
	const struct gr_iface_get_req *req = request;
	const struct iface_type *type = NULL;
	const struct iface *priv = NULL;
	struct gr_iface *pub = NULL;

	if (req->iface_id != GR_IFACE_ID_UNDEF) {
		if ((priv = iface_from_id(req->iface_id)) == NULL)
			return api_out(ENODEV, 0, NULL);
	} else {
		while ((priv = iface_next(GR_IFACE_TYPE_UNDEF, priv)) != NULL) {
			if (strncmp(priv->name, req->name, sizeof(req->name)) == 0)
				break;
		}
		if (priv == NULL)
			return api_out(ENODEV, 0, NULL);
	}

	type = iface_type_get(priv->type);
	gr_assert(type != NULL);

	pub = iface_to_api(priv);
	if (pub == NULL)
		return api_out(errno, 0, NULL);

	return api_out(0, sizeof(*pub) + type->pub_size, pub);
}

static struct api_out iface_list(const void *request, struct api_ctx *ctx) {
	const struct gr_iface_list_req *req = request;
	const struct iface *iface = NULL;
	int ret = 0;

	while ((iface = iface_next(req->type, iface)) != NULL) {
		const struct iface_type *type = iface_type_get(iface->type);
		struct gr_iface *pub = iface_to_api(iface);
		gr_assert(type != NULL);
		if (pub == NULL) {
			ret = errno;
			goto out;
		}
		api_send(ctx, sizeof(*pub) + type->pub_size, pub);
		free(pub);
	}

out:
	return api_out(ret, 0, NULL);
}

static struct api_out iface_mac_add(const void *request, struct api_ctx *) {
	const struct gr_iface_mac_add_req *req = request;
	struct iface *iface;
	int ret;

	if ((iface = iface_from_id(req->iface_id)) == NULL)
		return api_out(ENODEV, 0, NULL);

	ret = iface_add_eth_addr(iface, &req->mac);
	if (ret < 0)
		return api_out(errno, 0, NULL);

	return api_out(0, 0, NULL);
}

static struct api_out iface_mac_del(const void *request, struct api_ctx *) {
	const struct gr_iface_mac_del_req *req = request;
	struct iface *iface;
	int ret;

	if ((iface = iface_from_id(req->iface_id)) == NULL)
		return api_out(ENODEV, 0, NULL);

	ret = iface_del_eth_addr(iface, &req->mac);
	if (ret < 0)
		return api_out(errno, 0, NULL);

	return api_out(0, 0, NULL);
}

static struct api_out iface_mac_list(const void *request, struct api_ctx *ctx) {
	const struct gr_iface_mac_list_req *req = request;
	const struct iface *iface = NULL;
	int ret = 0;

	while ((iface = iface_next(GR_IFACE_TYPE_UNDEF, iface)) != NULL) {
		if (req->iface_id != GR_IFACE_ID_UNDEF && iface->id != req->iface_id)
			continue;

		// Send primary MAC address first
		struct rte_ether_addr primary_mac;
		if (iface_get_eth_addr(iface, &primary_mac) == 0) {
			struct gr_iface_mac mac;

			mac.iface_id = iface->id;
			mac.refcnt = 0;
			mac.primary = true;
			mac.mac = primary_mac;
			api_send(ctx, sizeof(mac), &mac);
		}

		// Send secondary MAC addresses
		vec_foreach_ref (struct iface_mac *m, iface->macs) {
			struct gr_iface_mac mac;

			mac.iface_id = iface->id;
			mac.refcnt = m->refcnt;
			mac.primary = false;
			mac.mac = m->mac;
			api_send(ctx, sizeof(mac), &mac);
		}
	}

	return api_out(ret, 0, NULL);
}

static struct api_out iface_mac_set(const void *request, struct api_ctx *) {
	const struct gr_iface_mac_set_req *req = request;
	struct iface *iface;
	int ret;

	if ((iface = iface_from_id(req->iface_id)) == NULL)
		return api_out(ENODEV, 0, NULL);

	ret = iface_set_eth_addr(iface, &req->mac);
	if (ret < 0)
		return api_out(errno, 0, NULL);

	return api_out(0, 0, NULL);
}

static struct api_out iface_set(const void *request, struct api_ctx *) {
	const struct gr_iface_set_req *req = request;
	int ret;

	ret = iface_reconfig(req->iface.id, req->set_attrs, &req->iface, req->iface.info);
	if (ret < 0)
		return api_out(errno, 0, NULL);

	return api_out(0, 0, NULL);
}

static int iface_event_serialize(const void *obj, void **buf) {
	struct gr_iface *api_iface = iface_to_api(obj);
	if (api_iface == NULL)
		return errno_set(ENOMEM);

	*buf = api_iface;

	const struct iface_type *type = iface_type_get(api_iface->type);
	gr_assert(type != NULL);

	return sizeof(*api_iface) + type->pub_size;
}

METRIC_GAUGE(m_up, "iface_up", "Interface administrative state.");
METRIC_GAUGE(m_running, "iface_running", "Interface operational state.");
METRIC_GAUGE(m_mtu, "iface_mtu", "Interface maximum transmission unit.");
METRIC_GAUGE(m_promisc, "iface_promisc", "Interface promiscuous mode.");
METRIC_COUNTER(m_rx_packets, "iface_rx_packets", "Number of received packets.");
METRIC_COUNTER(m_rx_bytes, "iface_rx_bytes", "Number of received bytes.");
METRIC_COUNTER(m_tx_packets, "iface_tx_packets", "Number of transmitted packets.");
METRIC_COUNTER(m_tx_bytes, "iface_tx_bytes", "Number of transmitted bytes.");
METRIC_COUNTER(
	m_cp_rx_packets,
	"iface_cp_rx_packets",
	"Number of packets received by control plane."
);
METRIC_COUNTER(m_cp_rx_bytes, "iface_cp_rx_bytes", "Number of bytes received by control plane.");
METRIC_COUNTER(
	m_cp_tx_packets,
	"iface_cp_tx_packets",
	"Number of packets transmitted by control plane."
);
METRIC_COUNTER(m_cp_tx_bytes, "iface_cp_tx_bytes", "Number of bytes transmitted by control plane.");

METRIC_GAUGE(m_speed_bps, "iface_speed_bps", "Interface speed in bits per second.");

static void iface_metrics_collect(struct metrics_writer *w) {
	struct iface *iface = NULL;
	struct metrics_ctx ctx;

	while ((iface = iface_next(GR_IFACE_TYPE_UNDEF, iface)) != NULL) {
		const struct iface_type *type = iface_type_get(iface->type);
		char id_str[8];

		snprintf(id_str, sizeof(id_str), "%u", iface->id);
		metrics_ctx_init(
			&ctx,
			w,
			"id",
			id_str,
			"name",
			iface->name,
			"type",
			gr_iface_type_name(iface->type),
			"mode",
			gr_iface_mode_name(iface->mode),
			"description",
			iface->description ?: "",
			NULL
		);

		if (iface->mode == GR_IFACE_MODE_VRF) {
			const struct iface *vrf_iface = iface_from_id(iface->vrf_id);
			metrics_labels_add(
				&ctx, "vrf", vrf_iface ? vrf_iface->name : "[deleted]", NULL
			);
		} else {
			const struct iface *domain = iface_from_id(iface->domain_id);
			metrics_labels_add(
				&ctx, "domain", domain ? domain->name : "[deleted]", NULL
			);
		}

		// Attach the MAC as a label so the address is reported on
		// every per-iface metric without requiring a separate API call.
		char mac_str[18] = "00:00:00:00:00:00";
		struct rte_ether_addr mac_addr = {0};
		if (iface_get_eth_addr(iface, &mac_addr) == 0)
			snprintf(mac_str, sizeof(mac_str), ETH_F, &mac_addr);
		metrics_labels_add(&ctx, "mac", mac_str, NULL);

		metric_emit(&ctx, &m_up, !!(iface->flags & GR_IFACE_F_UP));
		metric_emit(&ctx, &m_running, !!(iface->state & GR_IFACE_S_RUNNING));
		metric_emit(&ctx, &m_mtu, iface->mtu);
		metric_emit(&ctx, &m_promisc, !!(iface->flags & GR_IFACE_F_PROMISC));

		// Aggregate per-core stats
		uint64_t cp_rx_pkts = 0, cp_rx_bytes = 0, cp_tx_pkts = 0, cp_tx_bytes = 0;
		uint64_t rx_pkts = 0, rx_bytes = 0, tx_pkts = 0, tx_bytes = 0;

		for (int i = 0; i < RTE_MAX_LCORE; i++) {
			struct iface_stats *s = iface_get_stats(i, iface->id);
			rx_pkts += s->rx_packets;
			rx_bytes += s->rx_bytes;
			tx_pkts += s->tx_packets;
			tx_bytes += s->tx_bytes;
			cp_rx_pkts += s->cp_rx_packets;
			cp_rx_bytes += s->cp_rx_bytes;
			cp_tx_pkts += s->cp_tx_packets;
			cp_tx_bytes += s->cp_tx_bytes;
		}

		metric_emit(&ctx, &m_rx_packets, rx_pkts);
		metric_emit(&ctx, &m_rx_bytes, rx_bytes);
		metric_emit(&ctx, &m_tx_packets, tx_pkts);
		metric_emit(&ctx, &m_tx_bytes, tx_bytes);
		metric_emit(&ctx, &m_cp_rx_packets, cp_rx_pkts);
		metric_emit(&ctx, &m_cp_rx_bytes, cp_rx_bytes);
		metric_emit(&ctx, &m_cp_tx_packets, cp_tx_pkts);
		metric_emit(&ctx, &m_cp_tx_bytes, cp_tx_bytes);

		// gr_iface.speed is in Megabit/sec; convert to bit/sec for
		// the metric. 0 means unknown / link down.
		metric_emit(&ctx, &m_speed_bps, (uint64_t)iface->speed * 1000000ULL);

		// Dispatch to type-specific collector
		if (type->metrics_collect != NULL)
			type->metrics_collect(&ctx, iface);
	}
}

static struct api_out iface_config_get(const void *, struct api_ctx *) {
	struct gr_iface_config_get_resp *resp = calloc(1, sizeof(*resp));
	if (resp == NULL)
		return api_out(ENOMEM, 0, NULL);

	resp->flush_routes_on_iface_down = gr_config.flush_routes_on_iface_down;
	resp->skip_route_events_on_iface_down = gr_config.skip_route_events_on_iface_down;

	return api_out(0, sizeof(*resp), resp);
}

static struct api_out iface_config_set(const void *request, struct api_ctx *) {
	const struct gr_iface_config_set_req *req = request;

	if (req->set_attrs & GR_IFACE_CONFIG_SET_FLUSH_ROUTES)
		gr_config.flush_routes_on_iface_down = req->flush_routes_on_iface_down;
	if (req->set_attrs & GR_IFACE_CONFIG_SET_SKIP_EVENTS)
		gr_config.skip_route_events_on_iface_down = req->skip_route_events_on_iface_down;

	return api_out(0, 0, NULL);
}

static struct metrics_collector iface_collector = {
	.name = "iface",
	.collect = iface_metrics_collect,
};

RTE_INIT(infra_api_init) {
	api_handler(GR_IFACE_ADD, iface_add);
	api_handler(GR_IFACE_DEL, iface_del);
	api_handler(GR_IFACE_GET, iface_get);
	api_handler(GR_IFACE_LIST, iface_list);
	api_handler(GR_IFACE_MAC_ADD, iface_mac_add);
	api_handler(GR_IFACE_MAC_DEL, iface_mac_del);
	api_handler(GR_IFACE_MAC_LIST, iface_mac_list);
	api_handler(GR_IFACE_MAC_SET, iface_mac_set);
	api_handler(GR_IFACE_SET, iface_set);
	api_handler(GR_IFACE_CONFIG_GET, iface_config_get);
	api_handler(GR_IFACE_CONFIG_SET, iface_config_set);
	event_serializer(GR_EVENT_IFACE_ADD, iface_event_serialize);
	event_serializer(GR_EVENT_IFACE_POST_ADD, iface_event_serialize);
	event_serializer(GR_EVENT_IFACE_PRE_REMOVE, iface_event_serialize);
	event_serializer(GR_EVENT_IFACE_REMOVE, iface_event_serialize);
	event_serializer(GR_EVENT_IFACE_POST_RECONFIG, iface_event_serialize);
	event_serializer(GR_EVENT_IFACE_STATUS_UP, iface_event_serialize);
	event_serializer(GR_EVENT_IFACE_STATUS_DOWN, iface_event_serialize);
	event_serializer(GR_EVENT_IFACE_MAC_CHANGE, iface_event_serialize);
	metrics_register(&iface_collector);
}
