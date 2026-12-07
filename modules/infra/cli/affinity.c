// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2025 Robin Jarry

#include "cli.h"
#include "cli_iface.h"
#include "display.h"

#include <gr_api.h>
#include <gr_infra.h>
#include <gr_string.h>

#include <ecoli.h>

#include <string.h>

static cmd_status_t affinity_set(struct gr_api_client *c, const struct ec_pnode *p) {
	struct gr_affinity_cpu_set_req req = {0};
	const char *arg;

	if ((arg = arg_str(p, "CONTROL")) != NULL) {
		if (cpuset_parse(&req.control_cpus, arg) < 0)
			return CMD_ERROR;
	}
	if ((arg = arg_str(p, "DATAPATH")) != NULL) {
		if (cpuset_parse(&req.datapath_cpus, arg) < 0)
			return CMD_ERROR;
	}

	if (gr_api_client_send_recv(c, GR_AFFINITY_CPU_SET, sizeof(req), &req, NULL) < 0)
		return CMD_ERROR;

	return CMD_SUCCESS;
}

static cmd_status_t affinity_show(struct gr_api_client *c, const struct ec_pnode *) {
	struct gr_affinity_cpu_get_resp resp;
	void *resp_ptr = NULL;
	char buf[BUFSIZ];

	if (gr_api_client_send_recv(c, GR_AFFINITY_CPU_GET, 0, NULL, &resp_ptr) < 0)
		return CMD_ERROR;

	memcpy(&resp, resp_ptr, sizeof(resp));
	free(resp_ptr);

	struct gr_object *o = gr_object_new(NULL);

	if (cpuset_format(buf, sizeof(buf), &resp.control_cpus) == 0)
		gr_object_field(o, "control_cpus", 0, "%s", buf);

	if (cpuset_format(buf, sizeof(buf), &resp.datapath_cpus) == 0)
		gr_object_field(o, "datapath_cpus", 0, "%s", buf);

	gr_object_free(o);

	return CMD_SUCCESS;
}

static cmd_status_t rxq_set(struct gr_api_client *c, const struct ec_pnode *p) {
	struct gr_affinity_rxq_set_req req;

	if (arg_iface(c, p, "NAME", GR_IFACE_TYPE_PORT, &req.iface_id) < 0)
		return CMD_ERROR;
	if (arg_u16(p, "RXQ", &req.rxq_id) < 0)
		return CMD_ERROR;
	if (arg_u16(p, "CPU", &req.cpu_id) < 0)
		return CMD_ERROR;

	if (gr_api_client_send_recv(c, GR_AFFINITY_RXQ_SET, sizeof(req), &req, NULL) < 0)
		return CMD_ERROR;

	return CMD_SUCCESS;
}

static cmd_status_t qmap_list(struct gr_api_client *c, const struct ec_pnode *p) {
	bool rx = arg_str(p, "rx") != NULL;
	bool tx = arg_str(p, "tx") != NULL;
	char buf[BUFSIZ];
	int ret = 0;

	if (!rx && !tx)
		rx = tx = true;

	struct gr_table *table = gr_table_new();

	unsigned dir, cpu_ids, iface, queue_id, enabled;
	dir = gr_table_column(table, "DIR", GR_DISP_LEFT);
	cpu_ids = gr_table_column(table, "CPU_IDS", GR_DISP_LEFT);
	iface = gr_table_column(table, "IFACE", GR_DISP_LEFT);
	queue_id = gr_table_column(table, "QUEUE_ID", GR_DISP_RIGHT | GR_DISP_INT);
	enabled = gr_table_column(table, "ENABLED", GR_DISP_BOOL);

	if (rx) {
		const struct gr_port_rxq_map *q;

		gr_api_client_stream_foreach (q, ret, c, GR_AFFINITY_RXQ_LIST, 0, NULL) {
			gr_table_cell(table, dir, "%s", "rx");
			gr_table_cell(table, cpu_ids, "%u", q->cpu_id);
			gr_table_cell(table, iface, "%s", iface_name_from_id(c, q->iface_id));
			gr_table_cell(table, queue_id, "%u", q->rxq_id);
			gr_table_cell(table, enabled, "%s", q->enabled ? "true" : "false");

			if (gr_table_print_row(table) < 0)
				break;
		}
	}

	if (tx && ret >= 0) {
		const struct gr_port_txq_map *q;

		gr_api_client_stream_foreach (q, ret, c, GR_AFFINITY_TXQ_LIST, 0, NULL) {
			if (cpuset_format(buf, sizeof(buf), &q->cpus) < 0)
				buf[0] = '\0';
			gr_table_cell(table, dir, "%s", "tx");
			gr_table_cell(table, cpu_ids, "%s", buf);
			gr_table_cell(table, iface, "%s", iface_name_from_id(c, q->iface_id));
			gr_table_cell(table, queue_id, "%u", q->txq_id);
			gr_table_cell(table, enabled, "%s", q->enabled ? "true" : "false");

			if (gr_table_print_row(table) < 0)
				break;
		}
	}

	gr_table_free(table);

	return ret < 0 ? CMD_ERROR : CMD_SUCCESS;
}

#define CPU_LIST_RE "^[0-9,-]+$"
#define AFFINITY_ARG CTX_ARG("affinity", "CPU and physical queue affinity.")
#define CPU_CTX(root) CLI_CONTEXT(root, AFFINITY_ARG, CTX_ARG("cpus", "CPU masks."))
#define QMAP_CTX(root) CLI_CONTEXT(root, AFFINITY_ARG, CTX_ARG("qmap", "Physical queue mappings."))

static int ctx_init(struct ec_node *root) {
	int ret;

	ret = CLI_COMMAND(
		CPU_CTX(root),
		"set (control CONTROL),(datapath DATAPATH)",
		affinity_set,
		"Change the CPU affinity lists.",
		with_help(
			"CPUs reserved for control plane threads.",
			ec_node_re("CONTROL", CPU_LIST_RE)
		),
		with_help(
			"CPUs reserved for datapath worker threads.",
			ec_node_re("DATAPATH", CPU_LIST_RE)
		)
	);
	if (ret < 0)
		return ret;
	ret = CLI_COMMAND(CPU_CTX(root), "[show]", affinity_show, "Display CPU affinity lists.");
	if (ret < 0)
		return ret;
	ret = CLI_COMMAND(
		QMAP_CTX(root),
		"set NAME rxq RXQ cpu CPU",
		rxq_set,
		"Set DPDK port queue affinity.",
		with_help(
			"Interface name.",
			ec_node_dyn("NAME", complete_iface_names, INT2PTR(GR_IFACE_TYPE_PORT))
		),
		with_help("RX queue ID.", ec_node_uint("RXQ", 0, UINT16_MAX - 1, 10)),
		with_help("Worker CPU ID.", ec_node_uint("CPU", 0, UINT16_MAX - 1, 10))
	);
	if (ret < 0)
		return ret;
	ret = CLI_COMMAND(
		QMAP_CTX(root),
		"[show] [rx|tx]",
		qmap_list,
		"Display DPDK port queue affinity.",
		with_help("Only display RX queues.", ec_node_str("rx", "rx")),
		with_help("Only display TX queues.", ec_node_str("tx", "tx"))
	);
	if (ret < 0)
		return ret;

	return 0;
}

static struct cli_context ctx = {
	.name = "infra affinity",
	.init = ctx_init,
};

static void __attribute__((constructor, used)) init(void) {
	cli_context_register(&ctx);
}
