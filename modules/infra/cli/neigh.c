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
	if (arg_str(p, "static") != NULL)
		req.flags |= GR_NEIGH_F_STATIC;
	if (arg_str(p, "learn") != NULL)
		req.flags |= GR_NEIGH_F_LEARN;
	if (arg_str(p, "extern") != NULL)
		req.flags |= GR_NEIGH_F_EXTERN;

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
