// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Thilak Raj Surendra Babu

#include "cli.h"
#include "cli_iface.h"
#include "display.h"

#include <gr_api.h>
#include <gr_clock.h>
#include <gr_ipsec.h>
#include <gr_net_types.h>

#include <ecoli.h>

#include <ctype.h>
#include <errno.h>
#include <string.h>

// interface add/set ipsec ////////////////////////////////////////////////////

static void ipsec_show(struct gr_api_client *, const struct gr_iface *iface, struct gr_object *o) {
	const struct gr_iface_info_ipsec *ipsec = (const struct gr_iface_info_ipsec *)iface->info;

	gr_object_field(o, "if_id", GR_DISP_INT, "%u", ipsec->if_id);
}

static void
ipsec_list_info(struct gr_api_client *, const struct gr_iface *iface, char *buf, size_t len) {
	const struct gr_iface_info_ipsec *ipsec = (const struct gr_iface_info_ipsec *)iface->info;

	snprintf(buf, len, "if_id=%u", ipsec->if_id);
}

static struct cli_iface_type ipsec_type = {
	.type_id = GR_IFACE_TYPE_IPSEC,
	.show = ipsec_show,
	.list_info = ipsec_list_info,
};

static uint64_t parse_ipsec_args(
	struct gr_api_client *c,
	const struct ec_pnode *p,
	struct gr_iface *iface,
	bool update
) {
	struct gr_iface_info_ipsec *ipsec;
	uint64_t set_attrs;

	set_attrs = parse_iface_args(c, p, iface, sizeof(*ipsec), update);

	ipsec = (struct gr_iface_info_ipsec *)iface->info;

	if (arg_u32(p, "IF_ID", &ipsec->if_id) < 0) {
		if (errno != ENOENT)
			return 0;
	} else {
		set_attrs |= GR_IPSEC_SET_IF_ID;
	}

	if (set_attrs == 0)
		errno = EINVAL;
	return set_attrs;
}

static cmd_status_t ipsec_iface_add(struct gr_api_client *c, const struct ec_pnode *p) {
	const struct gr_iface_add_resp *resp;
	struct gr_iface_add_req *req = NULL;
	void *resp_ptr = NULL;
	size_t len;

	len = sizeof(*req) + sizeof(struct gr_iface_info_ipsec);
	if ((req = calloc(1, len)) == NULL)
		goto err;

	req->iface.type = GR_IFACE_TYPE_IPSEC;
	req->iface.flags = GR_IFACE_F_UP;

	if (parse_ipsec_args(c, p, &req->iface, false) == 0)
		goto err;

	if (gr_api_client_send_recv(c, GR_IFACE_ADD, len, req, &resp_ptr) < 0)
		goto err;

	free(req);
	resp = resp_ptr;
	printf("Created interface %u\n", resp->iface_id);
	free(resp_ptr);
	return CMD_SUCCESS;
err:
	free(req);
	return CMD_ERROR;
}

static cmd_status_t ipsec_iface_set(struct gr_api_client *c, const struct ec_pnode *p) {
	struct gr_iface_set_req *req = NULL;
	cmd_status_t ret = CMD_ERROR;
	size_t len;

	len = sizeof(*req) + sizeof(struct gr_iface_info_ipsec);
	if ((req = calloc(1, len)) == NULL)
		goto out;

	if ((req->set_attrs = parse_ipsec_args(c, p, &req->iface, true)) == 0)
		goto out;

	if (gr_api_client_send_recv(c, GR_IFACE_SET, len, req, NULL) < 0)
		goto out;

	ret = CMD_SUCCESS;
out:
	free(req);
	return ret;
}

// ipsec sa ///////////////////////////////////////////////////////////////////

static int parse_key(const char *str, uint8_t *key, uint8_t *key_len) {
	size_t n;

	if (strncmp(str, "0x", 2) == 0 || strncmp(str, "0X", 2) == 0)
		str += 2;
	n = strlen(str);
	if (n % 2 != 0 || n / 2 > GR_IPSEC_KEY_MAX_LEN)
		return errno_set(EINVAL);

	for (size_t i = 0; i < n / 2; i++) {
		unsigned byte;
		if (!isxdigit(str[2 * i]) || !isxdigit(str[2 * i + 1])
		    || sscanf(&str[2 * i], "%2x", &byte) != 1)
			return errno_set(EINVAL);
		key[i] = byte;
	}
	*key_len = n / 2;

	return 0;
}

static cmd_status_t sa_add(struct gr_api_client *c, const struct ec_pnode *p) {
	struct gr_ipsec_sa_add_req req;
	struct gr_ipsec_sa *sa = &req.sa;
	cmd_status_t ret = CMD_ERROR;

	memset(&req, 0, sizeof(req));
	sa->alg = GR_IPSEC_ALG_AES_GCM_16;
	sa->dir = arg_str(p, "in") != NULL ? GR_IPSEC_DIR_IN : GR_IPSEC_DIR_OUT;
	sa->inner_af = arg_str(p, "ipv6") != NULL ? GR_AF_IP6 : GR_AF_IP4;
	if (sa->dir == GR_IPSEC_DIR_IN)
		sa->replay_window = 1024;

	if (arg_u32(p, "SPI", &sa->spi) < 0)
		goto out;
	if (arg_u32(p, "IF_ID", &sa->if_id) < 0)
		goto out;
	sa->src.af = GR_AF_IP4;
	if (arg_ip4(p, "SRC", &sa->src.ipv4) < 0)
		goto out;
	sa->dst.af = GR_AF_IP4;
	if (arg_ip4(p, "DST", &sa->dst.ipv4) < 0)
		goto out;
	if (arg_u16(p, "WINDOW", &sa->replay_window) < 0 && errno != ENOENT)
		goto out;
	if (arg_str(p, "esn") != NULL)
		sa->flags |= GR_IPSEC_SA_F_ESN;
	if (parse_key(arg_str(p, "KEY"), req.key, &req.key_len) < 0)
		goto out;

	if (gr_api_client_send_recv(c, GR_IPSEC_SA_ADD, sizeof(req), &req, NULL) < 0)
		goto out;

	ret = CMD_SUCCESS;
out:
	explicit_bzero(&req, sizeof(req));
	return ret;
}

static cmd_status_t sa_del(struct gr_api_client *c, const struct ec_pnode *p) {
	struct gr_ipsec_sa_del_req req = {0};

	if (arg_u32(p, "SPI", &req.key.spi) < 0)
		return CMD_ERROR;
	req.key.dst.af = GR_AF_IP4;
	if (arg_ip4(p, "DST", &req.key.dst.ipv4) < 0)
		return CMD_ERROR;

	if (gr_api_client_send_recv(c, GR_IPSEC_SA_DEL, sizeof(req), &req, NULL) < 0)
		return CMD_ERROR;

	return CMD_SUCCESS;
}

static cmd_status_t sa_flush(struct gr_api_client *c, const struct ec_pnode *) {
	if (gr_api_client_send_recv(c, GR_IPSEC_SA_FLUSH, 0, NULL, NULL) < 0)
		return CMD_ERROR;

	return CMD_SUCCESS;
}

static cmd_status_t sa_show(struct gr_api_client *c, const struct ec_pnode *p) {
	struct gr_ipsec_sa_list_req req = {0};
	const struct gr_ipsec_sa_info *info;
	gr_clock_ns_t now = gr_clock_ns();
	int ret;

	if (arg_u32(p, "IF_ID", &req.if_id) < 0 && errno != ENOENT)
		return CMD_ERROR;

	struct gr_table *table = gr_table_new();
	gr_table_column(table, "IFACE", GR_DISP_LEFT); // 0
	gr_table_column(table, "DIR", GR_DISP_LEFT); // 1
	gr_table_column(table, "SPI", GR_DISP_LEFT); // 2
	gr_table_column(table, "SRC", GR_DISP_LEFT); // 3
	gr_table_column(table, "DST", GR_DISP_LEFT); // 4
	gr_table_column(table, "INNER", GR_DISP_LEFT); // 5
	gr_table_column(table, "ALG", GR_DISP_LEFT); // 6
	gr_table_column(table, "FLAGS", GR_DISP_LEFT); // 7
	gr_table_column(table, "PACKETS", GR_DISP_RIGHT | GR_DISP_INT); // 8
	gr_table_column(table, "BYTES", GR_DISP_RIGHT | GR_DISP_INT); // 9
	gr_table_column(table, "ERRORS", GR_DISP_RIGHT | GR_DISP_INT); // 10
	gr_table_column(table, "AGE", GR_DISP_RIGHT | GR_DISP_INT); // 11
	// A string, to show "-" for an SA that never carried a packet.
	gr_table_column(table, "IDLE", GR_DISP_RIGHT); // 12

	gr_api_client_stream_foreach (info, ret, c, GR_IPSEC_SA_LIST, sizeof(req), &req) {
		const struct gr_ipsec_sa *sa = &info->sa;
		char flags[32] = "";

		if (sa->flags & GR_IPSEC_SA_F_ESN)
			strcat(flags, "esn,");
		if (sa->dir == GR_IPSEC_DIR_OUT && info->active)
			strcat(flags, "active,");
		if (flags[0] != '\0')
			flags[strlen(flags) - 1] = '\0';

		gr_table_cell(table, 0, "%s", iface_name_from_id(c, info->iface_id));
		gr_table_cell(table, 1, "%s", gr_ipsec_dir_name(sa->dir));
		gr_table_cell(table, 2, "0x%08x", sa->spi);
		gr_table_cell(table, 3, ADDR_F, ADDR_W(sa->src.af), &sa->src.addr);
		gr_table_cell(table, 4, ADDR_F, ADDR_W(sa->dst.af), &sa->dst.addr);
		gr_table_cell(table, 5, "%s", gr_af_name(sa->inner_af));
		gr_table_cell(table, 6, "%s", gr_ipsec_alg_name(sa->alg));
		gr_table_cell(table, 7, "%s", flags);
		gr_table_cell(table, 8, "%lu", info->stats.packets);
		gr_table_cell(table, 9, "%lu", info->stats.bytes);
		gr_table_cell(table, 10, "%lu", info->stats.errors);
		gr_table_cell(table, 11, "%lu", (now - info->added) / GR_NS_PER_S);
		if (info->stats.idle < 0)
			gr_table_cell(table, 12, "-");
		else
			gr_table_cell(table, 12, "%ld", info->stats.idle / GR_NS_PER_S);

		if (gr_table_print_row(table) < 0)
			break;
	}

	gr_table_free(table);

	return ret < 0 ? CMD_ERROR : CMD_SUCCESS;
}

#define IPSEC_ATTRS_ARGS                                                                           \
	IFACE_ATTRS_ARGS,                                                                          \
		with_help(                                                                         \
			"Non-zero ID that binds security associations to the interface.",          \
			ec_node_uint("IF_ID", 1, UINT32_MAX, 0)                                    \
		)

#define IPSEC_CTX(root) CLI_CONTEXT(root, CTX_ARG("ipsec", "IPsec."))
#define IPSEC_SA_CTX(root)                                                                         \
	CLI_CONTEXT(root, CTX_ARG("ipsec", "IPsec."), CTX_ARG("sa", "Security associations."))

static int ctx_init(struct ec_node *root) {
	int ret;

	ret = CLI_COMMAND(
		INTERFACE_ADD_CTX(root),
		"ipsec NAME if_id IF_ID [" IFACE_ATTRS_CMD "]",
		ipsec_iface_add,
		"Create a new IPsec ESP tunnel interface.",
		with_help("Interface name.", ec_node("any", "NAME")),
		IPSEC_ATTRS_ARGS
	);
	if (ret < 0)
		return ret;
	ret = CLI_COMMAND(
		INTERFACE_SET_CTX(root),
		"ipsec NAME (name NEW_NAME),(if_id IF_ID)," IFACE_ATTRS_CMD,
		ipsec_iface_set,
		"Modify IPsec interface parameters.",
		with_help(
			"Interface name.",
			ec_node_dyn("NAME", complete_iface_names, INT2PTR(GR_IFACE_TYPE_IPSEC))
		),
		with_help("New interface name.", ec_node("any", "NEW_NAME")),
		IPSEC_ATTRS_ARGS
	);
	if (ret < 0)
		return ret;
	ret = CLI_COMMAND(
		IPSEC_SA_CTX(root),
		"add (in|out) spi SPI if_id IF_ID src SRC dst DST key KEY [ipv4|ipv6] "
		"[(window WINDOW),(esn)]",
		sa_add,
		"Install a security association with a manual key (AES-GCM, 16 byte ICV). "
		"For testing only: never install the same key twice, use IKE in production.",
		with_help("Inbound SA.", ec_node_str("in", "in")),
		with_help("Outbound SA.", ec_node_str("out", "out")),
		with_help("Security parameter index.", ec_node_uint("SPI", 256, UINT32_MAX, 0)),
		with_help("Interface ID.", ec_node_uint("IF_ID", 1, UINT32_MAX, 0)),
		with_help("Outer source address.", ec_node_re("SRC", IPV4_RE)),
		with_help("Outer destination address.", ec_node_re("DST", IPV4_RE)),
		with_help(
			"AES key followed by the 4 byte salt, in hex (20, 28 or 36 bytes). "
			"Must be random and never reused, even after a restart.",
			ec_node_re("KEY", "^(0[xX])?[[:xdigit:]]{40,72}$")
		),
		with_help("IPv4 inner packets (default).", ec_node_str("ipv4", "ipv4")),
		with_help("IPv6 inner packets.", ec_node_str("ipv6", "ipv6")),
		with_help(
			"Anti-replay window in packets, inbound only (default 1024, 0 = off).",
			ec_node_uint("WINDOW", 0, GR_IPSEC_REPLAY_WINDOW_MAX, 10)
		),
		with_help("Extended sequence numbers.", ec_node_str("esn", "esn"))
	);
	if (ret < 0)
		return ret;
	ret = CLI_COMMAND(
		IPSEC_SA_CTX(root),
		"del spi SPI dst DST",
		sa_del,
		"Delete a security association.",
		with_help("Security parameter index.", ec_node_uint("SPI", 0, UINT32_MAX, 0)),
		with_help("Outer destination address.", ec_node_re("DST", IPV4_RE))
	);
	if (ret < 0)
		return ret;
	ret = CLI_COMMAND(
		IPSEC_SA_CTX(root), "flush", sa_flush, "Delete all security associations."
	);
	if (ret < 0)
		return ret;
	ret = CLI_COMMAND(
		IPSEC_SA_CTX(root),
		"[show] [if_id IF_ID]",
		sa_show,
		"Display security associations and their statistics.",
		with_help("Interface ID.", ec_node_uint("IF_ID", 1, UINT32_MAX, 0))
	);
	if (ret < 0)
		return ret;

	return 0;
}

static struct cli_context ctx = {
	.name = "ipsec",
	.init = ctx_init,
};

static void __attribute__((constructor, used)) init(void) {
	cli_context_register(&ctx);
	register_iface_type(&ipsec_type);
}
