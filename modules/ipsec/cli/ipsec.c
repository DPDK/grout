// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Thilak Raj Surendra Babu

#include "cli.h"
#include "cli_iface.h"
#include "display.h"

#include <gr_api.h>
#include <gr_ipsec.h>

#include <ecoli.h>

#include <errno.h>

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

#define IPSEC_ATTRS_ARGS                                                                           \
	IFACE_ATTRS_ARGS,                                                                          \
		with_help(                                                                         \
			"Non-zero ID that binds security associations to the interface.",          \
			ec_node_uint("IF_ID", 1, UINT32_MAX, 0)                                    \
		)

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
