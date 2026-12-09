// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Robin Jarry

#pragma once

#include "trace.h"

#include <gr_assert.h>

#include <rte_common.h>
#include <rte_graph.h>

#include <sys/queue.h>

#ifdef __GROUT_UNIT_TEST__
#include "_cmocka.h"

// The function is defined as static inline in the original code, so it cannot be wrapped directly
// using CMocka's function wrapping mechanism.
#define rte_node_enqueue_x1 rte_node_enqueue_x1_real // Rename before including
#define rte_node_xstat_increment rte_node_xstat_increment_real
#include <rte_graph_worker.h>
#undef rte_node_enqueue_x1
#undef rte_node_xstat_increment

static inline void rte_node_xstat_increment(struct rte_node *, uint16_t, uint64_t) { }

static inline void
rte_node_enqueue_x1(struct rte_graph *, struct rte_node *, rte_edge_t next, void *) {
	check_expected_uint(next);
}
#else
#include <rte_graph_worker.h>
#endif

extern struct gr_graph_conf graph_conf;

#define GR_NODE_CTX_TYPE(type_name, fields)                                                        \
	struct type_name fields;                                                                   \
	static inline struct type_name *type_name(struct rte_node *node) {                         \
		static_assert(sizeof(struct type_name) <= RTE_NODE_CTX_SZ);                        \
		return (struct type_name *)node->ctx;                                              \
	}

rte_edge_t gr_node_attach_parent(const char *parent, const char *node);

uint16_t drop_packets(struct rte_graph *, struct rte_node *, void **, uint16_t);
int drop_format(char *buf, size_t buf_len, const void *data, size_t data_len);

typedef void (*gr_node_register_cb_t)(void);

typedef enum : uint16_t {
	GR_NODE_T_CONTROL = GR_BIT64(0),
	GR_NODE_T_L1 = GR_BIT64(1),
	GR_NODE_T_L2 = GR_BIT64(2),
	GR_NODE_T_L3 = GR_BIT64(3),
	GR_NODE_T_L4 = GR_BIT64(4),
} gr_node_type_t;

struct gr_node_info {
	struct rte_node_register *node;
	gr_node_type_t type;
	gr_node_register_cb_t register_callback;
	gr_node_register_cb_t unregister_callback;
	gr_trace_format_cb_t trace_format;
	STAILQ_ENTRY(gr_node_info) next;
};

const struct gr_node_info *gr_node_info_get(rte_node_t node_id);

STAILQ_HEAD(node_infos, gr_node_info);
extern struct node_infos node_infos;

#define GR_NODE_REGISTER(info)                                                                     \
	RTE_INIT(gr_node_register_##info) {                                                        \
		gr_assert(info.node != NULL);                                                      \
		gr_assert(info.type != 0);                                                         \
		STAILQ_INSERT_TAIL(&node_infos, &info, next);                                      \
	}

#define GR_DROP_REGISTER(node_name)                                                                \
	static struct rte_node_register drop_node_##node_name = {                                  \
		.name = #node_name,                                                                \
		.process = drop_packets,                                                           \
	};                                                                                         \
	static struct gr_node_info drop_info_##node_name = {                                       \
		.node = &drop_node_##node_name,                                                    \
		.trace_format = drop_format,                                                       \
	};                                                                                         \
	RTE_INIT(gr_drop_register_##node_name) {                                                   \
		STAILQ_INSERT_TAIL(&node_infos, &drop_info_##node_name, next);                     \
	}
