// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2025 Robin Jarry

#include "cli.h"
#include "cli_iface.h"
#include "cli_l3.h"
#include "display.h"

#include <gr_assert.h>
#include <gr_infra.h>
#include <gr_net_types.h>

#include <ecoli.h>

#include <errno.h>
#include <string.h>
#include <sys/queue.h>

static STAILQ_HEAD(, cli_route_ops) route_ops = STAILQ_HEAD_INITIALIZER(route_ops);

void cli_route_ops_register(struct cli_route_ops *ops) {
	gr_assert(ops != NULL);
	gr_assert(ops->add != NULL);
	gr_assert(ops->del != NULL);
	gr_assert(ops->get != NULL);
	gr_assert(ops->list != NULL);
	struct cli_route_ops *o;
	STAILQ_FOREACH (o, &route_ops, next)
		gr_assert(ops->af != o->af);
	STAILQ_INSERT_TAIL(&route_ops, ops, next);
}

static cmd_status_t route_add(struct gr_api_client *c, const struct ec_pnode *p) {
	struct cli_route_ops *ops;
	uint8_t net[64];

	STAILQ_FOREACH (ops, &route_ops, next) {
		if (arg_ip_net(p, "DEST", net, false, ops->af) == 0)
			return ops->add(c, p);
	}

	errno = ENOPROTOOPT;
	return CMD_ERROR;
}

static cmd_status_t route_del(struct gr_api_client *c, const struct ec_pnode *p) {
	struct cli_route_ops *ops;
	uint8_t net[64];

	STAILQ_FOREACH (ops, &route_ops, next) {
		if (arg_ip_net(p, "DEST", net, false, ops->af) == 0)
			return ops->del(c, p);
	}

	errno = ENOPROTOOPT;
	return CMD_ERROR;
}

static cmd_status_t route_list(struct gr_api_client *c, const struct ec_pnode *p) {
	addr_family_t af = cli_parse_family(p);
	uint16_t vrf_id = GR_VRF_ID_UNDEF;
	uint16_t max_routes = 1000;
	struct cli_route_ops *ops;
	int ret = 0;

	if (arg_str(p, "VRF") != NULL && arg_vrf(c, p, "VRF", &vrf_id) < 0)
		return CMD_ERROR;
	if (arg_u16(p, "MAX", &max_routes) < 0 && errno != ENOENT)
		return CMD_ERROR;

	struct gr_table *table = gr_table_new();
	unsigned cols[ROUTE_COL_COUNT];

	cols[ROUTE_COL_VRF] = gr_table_column(table, "VRF", GR_DISP_LEFT);
	cols[ROUTE_COL_FAMILY] = gr_table_column(table, "FAMILY", GR_DISP_LEFT);
	cols[ROUTE_COL_DEST] = gr_table_column(table, "DESTINATION", GR_DISP_LEFT);
	cols[ROUTE_COL_ORIGIN] = gr_table_column(table, "ORIGIN", GR_DISP_LEFT);
	cols[ROUTE_COL_NH] = gr_table_column(table, "NEXT_HOP", GR_DISP_LEFT);

	STAILQ_FOREACH (ops, &route_ops, next) {
		if (af != GR_AF_UNSPEC && ops->af != af)
			continue;
		if ((ret = ops->list(c, vrf_id, table, cols, max_routes)) < 0)
			break;
		if (max_routes != 0) {
			if (ret == max_routes)
				break;
			max_routes -= ret;
		}
	}

	gr_table_free(table);

	if (ret < 0 && errno == EXFULL) {
		warnf("more routes not displayed");
		ret = 0;
	}

	return ret < 0 ? CMD_ERROR : CMD_SUCCESS;
}

static cmd_status_t route_config_set(struct gr_api_client *c, const struct ec_pnode *p) {
	struct cli_route_ops *ops;
	cmd_status_t ret;

	STAILQ_FOREACH (ops, &route_ops, next) {
		if (ops->config_set == NULL)
			continue;
		ret = ops->config_set(c, p);
		if (ret != CMD_SUCCESS)
			return ret;
	}

	return CMD_SUCCESS;
}

static cmd_status_t route_config_show(struct gr_api_client *c, const struct ec_pnode *p) {
	addr_family_t af = cli_parse_family(p);
	uint16_t vrf_id = GR_VRF_ID_UNDEF;
	struct cli_route_ops *ops;
	int ret = 0;

	if (arg_str(p, "VRF") != NULL && arg_vrf(c, p, "VRF", &vrf_id) < 0)
		return CMD_ERROR;

	struct gr_table *table = gr_table_new();
	unsigned cols[RTCONF_COL_COUNT];

	cols[RTCONF_COL_VRF] = gr_table_column(table, "VRF", GR_DISP_LEFT);
	cols[RTCONF_COL_FAMILY] = gr_table_column(table, "FAMILY", GR_DISP_LEFT);
	cols[RTCONF_COL_ROUTES] = gr_table_column(table, "ROUTES", GR_DISP_RIGHT);
#ifdef HAVE_RTE_FIB_TBL8_GET_STATS
	cols[RTCONF_COL_TBL8] = gr_table_column(table, "TBL8", GR_DISP_RIGHT);
#endif

	STAILQ_FOREACH (ops, &route_ops, next) {
		if (ops->config_show == NULL)
			continue;
		if (af != GR_AF_UNSPEC && ops->af != af)
			continue;
		if ((ret = ops->config_show(c, vrf_id, table, cols)) < 0)
			break;
	}

	gr_table_free(table);

	return ret < 0 ? CMD_ERROR : CMD_SUCCESS;
}

static cmd_status_t route_get(struct gr_api_client *c, const struct ec_pnode *p) {
	struct cli_route_ops *ops;
	uint8_t ip[64];

	STAILQ_FOREACH (ops, &route_ops, next) {
		if (arg_ip(p, "DEST", ip, ops->af) == 0)
			return ops->get(c, p);
	}

	errno = ENOPROTOOPT;
	return CMD_ERROR;
}

#define ROUTE_CTX(root) CLI_CONTEXT(root, CTX_ARG("route", "Routing tables."))
#define CONFIG_CTX(root)                                                                           \
	CLI_CONTEXT(ROUTE_CTX(root), CTX_ARG("config", "Routing tables configuration."))

static int ctx_init(struct ec_node *root) {
	int ret;

	ret = CLI_COMMAND(
		ROUTE_CTX(root),
		"add DEST via (NH)|(id ID) [vrf VRF] [origin ORIGIN]",
		route_add,
		"Add a new route.",
		with_help("IP destination prefix.", ec_node_re("DEST", IP_ANY_NET_RE)),
		with_help("IP next hop address.", ec_node_re("NH", IP_ANY_RE)),
		with_help("Next hop user ID.", ec_node_uint("ID", 1, UINT32_MAX - 1, 10)),
		with_help("L3 routing domain name.", ec_node_dyn("VRF", complete_vrf_names, NULL)),
		with_help(
			"Route origin (default: static).",
			ec_node_dyn("ORIGIN", complete_route_origins, NULL)
		)
	);
	if (ret < 0)
		return ret;
	ret = CLI_COMMAND(
		ROUTE_CTX(root),
		"del DEST [vrf VRF] [origin ORIGIN]",
		route_del,
		"Delete a route.",
		with_help("IP destination prefix.", ec_node_re("DEST", IP_ANY_NET_RE)),
		with_help("L3 routing domain name.", ec_node_dyn("VRF", complete_vrf_names, NULL)),
		with_help(
			"Only delete the route if it has this origin.",
			ec_node_dyn("ORIGIN", complete_route_origins, NULL)
		)
	);
	if (ret < 0)
		return ret;
	ret = CLI_COMMAND(
		ROUTE_CTX(root),
		"get DEST [vrf VRF]",
		route_get,
		"Get the route associated with a destination IP address.",
		with_help("IP destination address.", ec_node_re("DEST", IP_ANY_RE)),
		with_help("L3 routing domain name.", ec_node_dyn("VRF", complete_vrf_names, NULL))
	);
	if (ret < 0)
		return ret;
	ret = CLI_COMMAND(
		CONFIG_CTX(root),
		"set default [rib4-routes RIB4_ROUTES] [rib6-routes RIB6_ROUTES]",
		route_config_set,
		"Set default maximum number of routes for new VRFs. Default: 65536.",
		with_help("Default for new VRFs.", ec_node_str("default", "default")),
		with_help(
			"Default max IPv4 routes.", ec_node_uint("RIB4_ROUTES", 1, UINT32_MAX, 10)
		),
		with_help(
			"Default max IPv6 routes.", ec_node_uint("RIB6_ROUTES", 1, UINT32_MAX, 10)
		)
	);
	if (ret < 0)
		return ret;
	ret = CLI_COMMAND(
		CONFIG_CTX(root),
		"[show] [(FAMILY),(vrf VRF)]",
		route_config_show,
		"Show FIB configuration and current sizes.",
		CLI_FAMILY_NODE(
			"Only show IPv4 FIB configuration.", "Only show IPv6 FIB configuration."
		),
		with_help("L3 routing domain name.", ec_node_dyn("VRF", complete_vrf_names, NULL))
	);
	if (ret < 0)
		return ret;
	ret = CLI_COMMAND(
		ROUTE_CTX(root),
		"[show] [(FAMILY),(vrf VRF),(max MAX)]",
		route_list,
		"Show IP routes.",
		CLI_FAMILY_NODE("Only show IPv4 routes.", "Only show IPv6 routes."),
		with_help(
			"Max. number of routes to display (default 1000, use 0 for unlimited).",
			ec_node_uint("MAX", 0, UINT16_MAX, 10)
		),
		with_help("L3 routing domain name.", ec_node_dyn("VRF", complete_vrf_names, NULL))
	);
	if (ret < 0)
		return ret;

	return 0;
}

static struct cli_context ctx = {
	.name = "route",
	.init = ctx_init,
};

static void __attribute__((constructor, used)) init(void) {
	cli_context_register(&ctx);
}
