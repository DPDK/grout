// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Robin Jarry

#include "cli.h"
#include "cli_event.h"
#include "cli_iface.h"
#include "cli_l3.h"
#include "display.h"

#include <gr_api.h>
#include <gr_ip6.h>
#include <gr_net_types.h>

#include <ecoli.h>

#include <stdint.h>

static cmd_status_t addr_add(struct gr_api_client *c, const struct ec_pnode *p) {
	struct gr_ip6_addr_add_req req = {.exist_ok = true};

	if (arg_iface(c, p, "IFACE", GR_IFACE_TYPE_UNDEF, &req.addr.iface_id) < 0)
		return CMD_ERROR;
	if (arg_ip6_net(p, "ADDR", &req.addr.addr, false) < 0)
		return CMD_ERROR;

	if (gr_api_client_send_recv(c, GR_IP6_ADDR_ADD, sizeof(req), &req, NULL) < 0)
		return CMD_ERROR;

	return CMD_SUCCESS;
}

static cmd_status_t addr_expose(struct gr_api_client *c, const struct ec_pnode *p) {
	struct gr_ip6_addr_expose_req req = {0};

	if (arg_iface(c, p, "IFACE", GR_IFACE_TYPE_UNDEF, &req.iface_id) < 0)
		return CMD_ERROR;
	if (arg_ip6_net(p, "ADDR", &req.addr, false) < 0)
		return CMD_ERROR;

	if (gr_api_client_send_recv(c, GR_IP6_ADDR_EXPOSE, sizeof(req), &req, NULL) < 0)
		return CMD_ERROR;

	return CMD_SUCCESS;
}

static cmd_status_t addr_unexpose(struct gr_api_client *c, const struct ec_pnode *p) {
	struct gr_ip6_addr_expose_req req = {0};

	if (arg_iface(c, p, "IFACE", GR_IFACE_TYPE_UNDEF, &req.iface_id) < 0)
		return CMD_ERROR;
	if (arg_ip6_net(p, "ADDR", &req.addr, false) < 0)
		return CMD_ERROR;

	if (gr_api_client_send_recv(c, GR_IP6_ADDR_UNEXPOSE, sizeof(req), &req, NULL) < 0)
		return CMD_ERROR;

	return CMD_SUCCESS;
}

static cmd_status_t addr_del(struct gr_api_client *c, const struct ec_pnode *p) {
	struct gr_ip6_addr_del_req req = {.missing_ok = true};

	if (arg_iface(c, p, "IFACE", GR_IFACE_TYPE_UNDEF, &req.addr.iface_id) < 0)
		return CMD_ERROR;
	if (arg_ip6_net(p, "ADDR", &req.addr.addr, false) < 0)
		return CMD_ERROR;

	if (gr_api_client_send_recv(c, GR_IP6_ADDR_DEL, sizeof(req), &req, NULL) < 0)
		return CMD_ERROR;

	return CMD_SUCCESS;
}

static int addr_flush(struct gr_api_client *c, uint16_t iface_id) {
	struct gr_ip6_addr_flush_req req = {.iface_id = iface_id};

	return gr_api_client_send_recv(c, GR_IP6_ADDR_FLUSH, sizeof(req), &req, NULL);
}

static int addr_list(
	struct gr_api_client *c,
	uint16_t iface_id,
	struct gr_table *table,
	const unsigned *cols
) {
	struct gr_ip6_addr_list_req req = {.vrf_id = GR_VRF_ID_UNDEF, .iface_id = iface_id};
	const struct gr_ip6_ifaddr *addr;
	int ret;

	gr_api_client_stream_foreach (addr, ret, c, GR_IP6_ADDR_LIST, sizeof(req), &req) {
		gr_table_cell(
			table, cols[ADDR_COL_IFACE], "%s", iface_name_from_id(c, addr->iface_id)
		);
		gr_table_cell(table, cols[ADDR_COL_FAMILY], "%s", gr_af_name(GR_AF_IP6));
		gr_table_cell(table, cols[ADDR_COL_ADDR], IP6_NET_F, &addr->addr);
		cli_expose_cell(
			c,
			table,
			cols[ADDR_COL_EXPOSED],
			GR_IP6_ADDR_EXPOSE_LIST,
			sizeof(*addr),
			addr
		);

		if (gr_table_print_row(table) < 0)
			break;
	}

	return ret;
}

static struct cli_addr_ops addr_ops = {
	.af = GR_AF_IP6,
	.add = addr_add,
	.del = addr_del,
	.expose = addr_expose,
	.unexpose = addr_unexpose,
	.list = addr_list,
	.flush = addr_flush,
};

static void addr_event_print(uint32_t event, const void *obj) {
	const struct gr_ip6_ifaddr *ifa = obj;
	const char *action;

	switch (event) {
	case GR_EVENT_IP6_ADDR_ADD:
		action = "add";
		break;
	case GR_EVENT_IP6_ADDR_DEL:
		action = "del";
		break;
	default:
		action = "?";
		break;
	}
	printf("addr6 %s: iface=%s " IP6_NET_F "\n",
	       action,
	       iface_name_from_id(NULL, ifa->iface_id),
	       &ifa->addr);
}

static struct cli_event_printer printer = {
	.name = "addr6",
	.print = addr_event_print,
	.ev_count = 2,
	.ev_types = {
		GR_EVENT_IP6_ADDR_ADD,
		GR_EVENT_IP6_ADDR_DEL,
	},
};

static void __attribute__((constructor, used)) init(void) {
	cli_addr_ops_register(&addr_ops);
	cli_event_printer_register(&printer);
}
