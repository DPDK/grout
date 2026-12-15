// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Robin Jarry

#include "cli.h"
#include "cli_event.h"
#include "cli_iface.h"
#include "display.h"

#include <gr_api.h>
#include <gr_neigh.h>
#include <gr_net_types.h>

#include <ecoli.h>

#include <errno.h>
#include <stdio.h>
#include <string.h>

static size_t neigh_format_flags(char *buf, size_t len, gr_neigh_flags_t flags) {
	size_t n = 0;
	buf[0] = 0;

	gr_flags_foreach (f, flags) {
		if (n > 0)
			SAFE_BUF(snprintf, len, " ");
		SAFE_BUF(snprintf, len, "%s", gr_neigh_flag_name(f));
	}
err:
	return n;
}

static cmd_status_t neigh_add(struct gr_api_client *c, const struct ec_pnode *p) {
	struct gr_neigh_add_req req = {.exist_ok = true, .neigh.flags = GR_NEIGH_F_STATIC};

	if (arg_ip_guess(p, "ADDR", &req.neigh.af, &req.neigh.addr) < 0)
		return CMD_ERROR;
	if (arg_eth_addr(p, "MAC", &req.neigh.mac) < 0)
		return CMD_ERROR;
	if (arg_iface(c, p, "IFACE", GR_IFACE_TYPE_UNDEF, &req.neigh.iface_id) < 0)
		return CMD_ERROR;

	if (gr_api_client_send_recv(c, GR_NEIGH_ADD, sizeof(req), &req, NULL) < 0)
		return CMD_ERROR;

	return CMD_SUCCESS;
}

static cmd_status_t neigh_del(struct gr_api_client *c, const struct ec_pnode *p) {
	struct gr_neigh_del_req req = {.missing_ok = true};

	if (arg_ip_guess(p, "ADDR", &req.af, &req.addr) < 0)
		return CMD_ERROR;
	if (arg_iface(c, p, "IFACE", GR_IFACE_TYPE_UNDEF, &req.iface_id) < 0)
		return CMD_ERROR;

	if (gr_api_client_send_recv(c, GR_NEIGH_DEL, sizeof(req), &req, NULL) < 0)
		return CMD_ERROR;

	return CMD_SUCCESS;
}

static gr_neigh_flags_t parse_flags(const struct ec_pnode *p) {
	gr_neigh_flags_t flags = 0;

	if (arg_str(p, "static") != NULL)
		flags |= GR_NEIGH_F_STATIC;
	if (arg_str(p, "learn") != NULL)
		flags |= GR_NEIGH_F_LEARN;
	if (arg_str(p, "extern") != NULL)
		flags |= GR_NEIGH_F_EXTERN;
	if (arg_str(p, "all") != NULL)
		flags |= GR_NEIGH_F_STATIC | GR_NEIGH_F_LEARN | GR_NEIGH_F_EXTERN;

	return flags;
}

static cmd_status_t neigh_flush(struct gr_api_client *c, const struct ec_pnode *p) {
	struct gr_neigh_flush_req req = {
		.iface_id = GR_IFACE_ID_UNDEF,
		.flags = parse_flags(p) ?: GR_NEIGH_F_LEARN,
	};

	if (arg_str(p, "IFACE") != NULL
	    && arg_iface(c, p, "IFACE", GR_IFACE_TYPE_UNDEF, &req.iface_id) < 0)
		return CMD_ERROR;

	if (gr_api_client_send_recv(c, GR_NEIGH_FLUSH, sizeof(req), &req, NULL) < 0)
		return CMD_ERROR;

	return CMD_SUCCESS;
}

static cmd_status_t neigh_show(struct gr_api_client *c, const struct ec_pnode *p) {
	struct gr_neigh_list_req req = {.iface_id = GR_IFACE_ID_UNDEF, .vrf_id = GR_VRF_ID_UNDEF};
	static const struct rte_ether_addr zero_mac = {};
	const struct gr_neigh *neigh;
	char flags[128];
	int ret;

	if (arg_str(p, "VRF") != NULL && arg_vrf(c, p, "VRF", &req.vrf_id) < 0)
		return CMD_ERROR;
	if (arg_str(p, "IFACE") != NULL
	    && arg_iface(c, p, "IFACE", GR_IFACE_TYPE_UNDEF, &req.iface_id) < 0)
		return CMD_ERROR;
	req.flags = parse_flags(p);

	struct gr_table *table = gr_table_new();

	unsigned iface, family, addr, mac, state, flags_col;
	iface = gr_table_column(table, "IFACE", GR_DISP_LEFT);
	family = gr_table_column(table, "FAMILY", GR_DISP_LEFT);
	addr = gr_table_column(table, "ADDR", GR_DISP_LEFT);
	mac = gr_table_column(table, "MAC", GR_DISP_LEFT);
	state = gr_table_column(table, "STATE", GR_DISP_LEFT);
	flags_col = gr_table_column(table, "FLAGS", GR_DISP_STR_ARRAY);

	gr_api_client_stream_foreach (neigh, ret, c, GR_NEIGH_LIST, sizeof(req), &req) {
		gr_table_cell(table, iface, "%s", iface_name_from_id(c, neigh->iface_id));
		gr_table_cell(table, family, "%s", gr_af_name(neigh->af));
		gr_table_cell(table, addr, ADDR_F, ADDR_W(neigh->af), &neigh->addr);
		if (memcmp(&neigh->mac, &zero_mac, sizeof(zero_mac)) != 0)
			gr_table_cell(table, mac, ETH_F, &neigh->mac);
		gr_table_cell(table, state, "%s", gr_nh_state_name(neigh->state));
		if (neigh_format_flags(flags, sizeof(flags), neigh->flags))
			gr_table_cell(table, flags_col, "%s", flags);

		if (gr_table_print_row(table) < 0)
			break;
	}

	gr_table_free(table);

	return ret < 0 ? CMD_ERROR : CMD_SUCCESS;
}

#define NEIGH_CTX(root) CLI_CONTEXT(root, CTX_ARG("neigh", "Neighbors."))

static int ctx_init(struct ec_node *root) {
	int ret;

	ret = CLI_COMMAND(
		NEIGH_CTX(root),
		"add ADDR mac MAC iface IFACE",
		neigh_add,
		"Add a static neighbor.",
		with_help("IPv4/6 address.", ec_node_re("ADDR", IP_ANY_RE)),
		with_help("MAC address.", ec_node_re("MAC", ETH_ADDR_RE)),
		with_help(
			"Interface connected to the neighbor.",
			ec_node_dyn("IFACE", complete_iface_names, INT2PTR(GR_IFACE_TYPE_UNDEF))
		)
	);
	if (ret < 0)
		return ret;

	ret = CLI_COMMAND(
		NEIGH_CTX(root),
		"del ADDR iface IFACE",
		neigh_del,
		"Delete a neighbor.",
		with_help("IPv4/6 address.", ec_node_re("ADDR", IP_ANY_RE)),
		with_help(
			"Interface connected to the neighbor.",
			ec_node_dyn("IFACE", complete_iface_names, INT2PTR(GR_IFACE_TYPE_UNDEF))
		)
	);
	if (ret < 0)
		return ret;

	ret = CLI_COMMAND(
		NEIGH_CTX(root),
		"flush [(iface IFACE),(learn|static|extern|all)]",
		neigh_flush,
		"Flush neighbors (only learned ones by default).",
		with_help(
			"Flush only neighbors on this interface.",
			ec_node_dyn("IFACE", complete_iface_names, INT2PTR(GR_IFACE_TYPE_UNDEF))
		),
		with_help("Flush learned neighbors.", ec_node_str("learn", "learn")),
		with_help("Flush static neighbors.", ec_node_str("static", "static")),
		with_help("Flush extern neighbors.", ec_node_str("extern", "extern")),
		with_help("Flush learned, static and extern neighbors.", ec_node_str("all", "all"))
	);
	if (ret < 0)
		return ret;

	ret = CLI_COMMAND(
		NEIGH_CTX(root),
		"[show] [(vrf VRF),(iface IFACE),(static|learn|extern)]",
		neigh_show,
		"Show neighbors.",
		with_help(
			"Show only neighbors in this VRF.",
			ec_node_dyn("VRF", complete_vrf_names, NULL)
		),
		with_help(
			"Show only neighbors on this interface.",
			ec_node_dyn("IFACE", complete_iface_names, INT2PTR(GR_IFACE_TYPE_UNDEF))
		),
		with_help("Show only static neighbors.", ec_node_str("static", "static")),
		with_help("Show only learned neighbors.", ec_node_str("learn", "learn")),
		with_help("Show only extern neighbors.", ec_node_str("extern", "extern"))
	);
	if (ret < 0)
		return ret;

	return 0;
}

static struct cli_context ctx = {
	.name = "neigh",
	.init = ctx_init,
};

static void neigh_event_print(uint32_t event, const void *obj) {
	const struct gr_neigh *neigh = obj;
	const char *action;
	char flags[128];

	switch (event) {
	case GR_EVENT_NEIGH_ADD:
		action = "add";
		break;
	case GR_EVENT_NEIGH_DEL:
		action = "del";
		break;
	case GR_EVENT_NEIGH_UPDATE:
		action = "update";
		break;
	default:
		action = "?";
		break;
	}

	printf("neigh %s: iface=%s addr=" ADDR_F " mac=" ETH_F " state=%s",
	       action,
	       iface_name_from_id(NULL, neigh->iface_id),
	       ADDR_W(neigh->af),
	       &neigh->addr,
	       &neigh->mac,
	       gr_nh_state_name(neigh->state));
	if (neigh_format_flags(flags, sizeof(flags), neigh->flags))
		printf(" %s", flags);
	printf("\n");
}

static struct cli_event_printer printer = {
	.name = "neigh",
	.print = neigh_event_print,
	.ev_count = 3,
	.ev_types = {
		GR_EVENT_NEIGH_ADD,
		GR_EVENT_NEIGH_DEL,
		GR_EVENT_NEIGH_UPDATE,
	},
};

static void __attribute__((constructor, used)) init(void) {
	cli_context_register(&ctx);
	cli_event_printer_register(&printer);
}
