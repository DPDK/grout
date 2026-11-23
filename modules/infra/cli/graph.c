// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Robin Jarry

#include "cli.h"
#include "display.h"

#include <gr_api.h>
#include <gr_infra.h>
#include <gr_net_types.h>

#include <ecoli.h>

#include <stdio.h>

static const struct {
	const char *arg; // CLI argument holding the rate
	const char *field; // name of the rate in the show output
	gr_rate_limit_t id;
} rate_limits[] = {
	{"ARP_RATE", "arp_rate", GR_RATE_LIMIT_ARP},
	{"NDP_RATE", "ndp_rate", GR_RATE_LIMIT_NDP},
	{"ICMP_ECHO_RATE", "icmp_echo_rate", GR_RATE_LIMIT_ICMP_ECHO},
	{"ICMP_INPUT_ERROR_RATE", "icmp_input_error_rate", GR_RATE_LIMIT_ICMP_INPUT_ERROR},
	{"ICMP_ERROR_RATE", "icmp_error_rate", GR_RATE_LIMIT_ICMP_ERROR},
	{"ICMP_PMTU_RATE", "icmp_pmtu_rate", GR_RATE_LIMIT_ICMP_PMTU},
};

static cmd_status_t graph_conf_set(struct gr_api_client *c, const struct ec_pnode *p) {
	struct gr_graph_conf_set_req req = {0};

	if (arg_u16(p, "VECTOR", &req.vector_max) < 0 && errno != ENOENT)
		return CMD_ERROR;
	if (arg_u16(p, "BURST", &req.rx_burst_max) < 0 && errno != ENOENT)
		return CMD_ERROR;

	for (unsigned i = 0; i < ARRAY_DIM(rate_limits); i++) {
		gr_rate_limit_t id = rate_limits[i].id;

		if (arg_u16(p, rate_limits[i].arg, &req.rates[id]) == 0)
			req.set_rates |= GR_BIT16(id);
		else if (errno != ENOENT)
			return CMD_ERROR;
	}

	if (gr_api_client_send_recv(c, GR_GRAPH_CONF_SET, sizeof(req), &req, NULL) < 0)
		return CMD_ERROR;

	return CMD_SUCCESS;
}

static cmd_status_t graph_conf_show(struct gr_api_client *c, const struct ec_pnode *) {
	const struct gr_graph_conf *sizes;
	void *resp_ptr = NULL;

	if (gr_api_client_send_recv(c, GR_GRAPH_CONF_GET, 0, NULL, &resp_ptr) < 0)
		return CMD_ERROR;

	sizes = resp_ptr;

	struct gr_object *o = gr_object_new(NULL);
	gr_object_field(o, "vector_max", GR_DISP_INT, "%u", sizes->vector_max);
	gr_object_field(o, "rx_burst_max", GR_DISP_INT, "%u", sizes->rx_burst_max);
	for (unsigned i = 0; i < ARRAY_DIM(rate_limits); i++) {
		uint16_t rate = sizes->rates[rate_limits[i].id];
		gr_object_field(o, rate_limits[i].field, GR_DISP_INT, "%u", rate);
	}
	gr_object_free(o);

	free(resp_ptr);

	return CMD_SUCCESS;
}

static cmd_status_t graph_dump(struct gr_api_client *c, const struct ec_pnode *p) {
	struct gr_graph_dump_req req = {0};
	void *resp_ptr = NULL;
	const char *dot;

	if (arg_str(p, "full"))
		req.full = true;
	if (arg_str(p, "layers"))
		req.by_layer = true;
	if (arg_str(p, "compact"))
		req.compact = true;

	if (gr_api_client_send_recv(c, GR_GRAPH_DUMP, sizeof(req), &req, &resp_ptr) < 0)
		return CMD_ERROR;

	dot = resp_ptr;
	printf("%s", dot);
	free(resp_ptr);

	return CMD_SUCCESS;
}

#define GRAPH_CTX(root) CLI_CONTEXT(root, CTX_ARG("graph", "Packet processing graph"))
#define CONF_CTX(root)                                                                             \
	CLI_CONTEXT(GRAPH_CTX(root), CTX_ARG("config", "Processing graph configuration."))

static int ctx_init(struct ec_node *root) {
	int ret;

	ret = CLI_COMMAND(
		CONF_CTX(root),
		"set (vector-max VECTOR),(rx-burst-max BURST),(arp-rate ARP_RATE),"
		"(ndp-rate NDP_RATE),(icmp-echo-rate ICMP_ECHO_RATE),"
		"(icmp-input-error-rate ICMP_INPUT_ERROR_RATE),(icmp-error-rate ICMP_ERROR_RATE),"
		"(icmp-pmtu-rate ICMP_PMTU_RATE)",
		graph_conf_set,
		"Configure packet processing graph parameters.",
		with_help(
			"Maximum size of graph vectors.", ec_node_uint("VECTOR", 1, UINT16_MAX, 10)
		),
		with_help(
			"Maximum size of RX queue burst.", ec_node_uint("BURST", 1, UINT16_MAX, 10)
		),
		with_help(
			"Received ARP packets/sec per worker (0 = no limit).",
			ec_node_uint("ARP_RATE", 0, UINT16_MAX, 10)
		),
		with_help(
			"Received NDP packets/sec per worker (0 = no limit).",
			ec_node_uint("NDP_RATE", 0, UINT16_MAX, 10)
		),
		with_help(
			"Received ICMP/ICMPv6 echo packets/sec per worker (0 = no limit).",
			ec_node_uint("ICMP_ECHO_RATE", 0, UINT16_MAX, 10)
		),
		with_help(
			"Received ICMP/ICMPv6 errors/sec per worker (0 = no limit).",
			ec_node_uint("ICMP_INPUT_ERROR_RATE", 0, UINT16_MAX, 10)
		),
		with_help(
			"Generated ICMP/ICMPv6 errors/sec per worker (0 = no limit).",
			ec_node_uint("ICMP_ERROR_RATE", 0, UINT16_MAX, 10)
		),
		with_help(
			"Generated ICMP/ICMPv6 path MTU errors/sec per worker (0 = no limit).",
			ec_node_uint("ICMP_PMTU_RATE", 0, UINT16_MAX, 10)
		)
	);
	if (ret < 0)
		return ret;

	ret = CLI_COMMAND(
		CONF_CTX(root),
		"[show]",
		graph_conf_show,
		"Show the current maximum burst sizes of the packet processing graph."
	);
	if (ret < 0)
		return ret;

	ret = CLI_COMMAND(
		GRAPH_CTX(root),
		"[show] [(brief|full),layers,compact]",
		graph_dump,
		"Show packet processing graph info.",
		with_help("Hide error nodes (default).", ec_node_str("brief", "brief")),
		with_help("Show all nodes.", ec_node_str("full", "full")),
		with_help("Group nodes by network layer.", ec_node_str("layers", "layers")),
		with_help("Make the graph more compact.", ec_node_str("compact", "compact"))
	);
	if (ret < 0)
		return ret;

	return 0;
}

static struct cli_context ctx = {
	.name = "graph",
	.init = ctx_init,
};

static void __attribute__((constructor, used)) init(void) {
	cli_context_register(&ctx);
}
