// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Robin Jarry

#include "graph.h"
#include "iface.h"
#include "l2.h"
#include "mbuf.h"
#include "rxtx.h"

#include <rte_ether.h>

enum edges {
	OUTPUT = 0,
	INPUT,
	FLOOD,
	NEIGH_SUPPRESS,
	BRIDGE_INVAL,
	HAIRPIN,
	OUT_IFACE_INVAL,
	FLOOD_DISABLED,
	EDGE_COUNT
};

struct bridge_input_trace {
	uint16_t iface_id;
	uint16_t bridge_id;
};

enum xstats {
	SRC_MEMO_HIT,
	SRC_MEMO_MISS,
	DST_MEMO_HIT,
	DST_MEMO_MISS,
	XSTATS_COUNT
};

static struct rte_node_xstats bridge_input_xstats = {
	.nb_xstats = XSTATS_COUNT,
	.xstat_desc = {
		[SRC_MEMO_HIT] = "src_memo_hit",
		[SRC_MEMO_MISS] = "src_memo_miss",
		[DST_MEMO_HIT] = "dst_memo_hit",
		[DST_MEMO_MISS] = "dst_memo_miss",
	},
};

static uint16_t bridge_input_process(
	struct rte_graph *graph,
	struct rte_node *node,
	void **objs,
	uint16_t nb_objs
) {
	const struct iface *bridge, *iface;
	const struct iface_info_bridge *br;
	struct fdb_lookup_memo dst = {0};
	struct fdb_learn_memo src = {0};
	struct iface_mbuf_data *d;
	struct rte_ether_hdr *eth;
	struct rte_mbuf *m;
	rte_edge_t edge;

	for (uint16_t i = 0; i < nb_objs; i++) {
		m = objs[i];
		d = iface_mbuf_data(m);
		eth = rte_pktmbuf_mtod(m, struct rte_ether_hdr *);

		if (gr_mbuf_is_traced(m)) {
			struct bridge_input_trace *t = gr_mbuf_trace_add(m, node, sizeof(*t));
			t->iface_id = d->iface->id;
			t->bridge_id = d->iface->domain_id;
		}

		bridge = iface_from_id(d->iface->domain_id);
		if (bridge == NULL || bridge->type != GR_IFACE_TYPE_BRIDGE) {
			edge = BRIDGE_INVAL;
			goto next;
		}
		br = iface_info_bridge(bridge);

		if (rte_is_unicast_ether_addr(&eth->src_addr) && (br->flags & GR_BRIDGE_F_LEARN)) {
			struct l3_addr vtep = {0};
			bool learn = true;
			if (d->iface->type == GR_IFACE_TYPE_VXLAN) {
				// EVPN control planes own the overlay FDB. Only
				// learn from a VXLAN member if explicitly enabled.
				learn = iface_info_vxlan(d->iface)->flags & GR_VXLAN_F_LEARN;
				vtep = d->vtep;
			}
			if (learn)
				fdb_learn_memo(
					&src,
					bridge->id,
					d->iface->id,
					&eth->src_addr,
					d->vlan_id,
					&vtep
				);
		}

		if (rte_is_unicast_ether_addr(&eth->dst_addr)) {
			const struct fdb_entry *fdb;

			fdb = fdb_lookup_memo(&dst, bridge->id, &eth->dst_addr, d->vlan_id);
			if (fdb == NULL) {
				// Unknown unicast
				edge = FLOOD;
				goto next;
			}
			if (fdb->iface_id == d->iface->id) {
				// Don't forward back to source interface
				edge = HAIRPIN;
				goto next;
			}
			iface = iface_from_id(fdb->iface_id);
			if (iface == NULL) {
				edge = OUT_IFACE_INVAL;
				goto next;
			}
			// Direct output to learned interface
			d->iface = iface;
			d->vtep = fdb->vtep;

			if (iface->type == GR_IFACE_TYPE_BRIDGE) {
				edge = INPUT;
			} else {
				edge = OUTPUT;
			}
		} else if (br->flags & GR_BRIDGE_F_NEIGH_SUPPRESS) {
			edge = NEIGH_SUPPRESS;
		} else {
			edge = FLOOD;
		}
next:
		if (edge == FLOOD && !(br->flags & GR_BRIDGE_F_FLOOD))
			edge = FLOOD_DISABLED;

		rte_node_enqueue_x1(graph, node, edge, m);
	}

	rte_node_xstat_increment(node, SRC_MEMO_HIT, src.hits);
	rte_node_xstat_increment(node, SRC_MEMO_MISS, src.misses);
	rte_node_xstat_increment(node, DST_MEMO_HIT, dst.hits);
	rte_node_xstat_increment(node, DST_MEMO_MISS, dst.misses);

	return nb_objs;
}

static int bridge_input_trace_format(char *buf, size_t len, const void *data, size_t /*data_len*/) {
	const struct bridge_input_trace *t = data;
	const struct iface *iface = iface_from_id(t->iface_id);
	const struct iface *bridge = iface_from_id(t->bridge_id);
	return snprintf(
		buf,
		len,
		"iface=%s bridge=%s",
		iface ? iface->name : "[deleted]",
		bridge ? bridge->name : "[deleted]"
	);
}

static void bridge_input_register(void) {
	iface_input_mode_register(GR_IFACE_MODE_BRIDGE, "bridge_input");
	iface_output_type_register(GR_IFACE_TYPE_BRIDGE, "bridge_input");
}

static struct rte_node_register node = {
	.name = "bridge_input",
	.process = bridge_input_process,
	.xstats = &bridge_input_xstats,
	.nb_edges = EDGE_COUNT,
	.next_nodes = {
		[OUTPUT] = "iface_output",
		[INPUT] = "iface_input",
		[FLOOD] = "bridge_flood",
		[NEIGH_SUPPRESS] = "bridge_neigh_suppress",
		[BRIDGE_INVAL] = "bridge_input_invalid_domain",
		[HAIRPIN] = "bridge_input_hairpin",
		[OUT_IFACE_INVAL] = "bridge_input_invalid_output",
		[FLOOD_DISABLED] = "bridge_input_flood_disabled",
	},
};

static struct gr_node_info info = {
	.node = &node,
	.type = GR_NODE_T_L2,
	.register_callback = bridge_input_register,
	.trace_format = bridge_input_trace_format,
};

GR_NODE_REGISTER(info);

GR_DROP_REGISTER(bridge_input_invalid_domain);
GR_DROP_REGISTER(bridge_input_hairpin);
GR_DROP_REGISTER(bridge_input_invalid_output);
GR_DROP_REGISTER(bridge_input_flood_disabled);
