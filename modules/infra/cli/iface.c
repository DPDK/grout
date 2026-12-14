// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023 Robin Jarry

#include "cli.h"
#include "cli_event.h"
#include "cli_iface.h"
#include "display.h"

#include <gr_api.h>
#include <gr_assert.h>
#include <gr_infra.h>
#include <gr_macro.h>
#include <gr_net_types.h>
#include <gr_string.h>

#include <ecoli.h>

#include <errno.h>
#include <string.h>
#include <sys/queue.h>
#include <unistd.h>

static STAILQ_HEAD(, cli_iface_type) types = STAILQ_HEAD_INITIALIZER(types);

void register_iface_type(struct cli_iface_type *type) {
	gr_assert(type != NULL);
	gr_assert(type->list_info != NULL);
	gr_assert(type->show != NULL);
	STAILQ_INSERT_TAIL(&types, type, next);
}

const struct cli_iface_type *type_from_name(const char *name) {
	const struct cli_iface_type *type;

	if (name == NULL) {
		errno = EINVAL;
		return NULL;
	}

	STAILQ_FOREACH (type, &types, next) {
		if (strcmp(gr_iface_type_name(type->type_id), name) == 0)
			return type;
	}
	errno = ENODEV;
	return NULL;
}

int complete_iface_types(
	struct gr_api_client *,
	const struct ec_node *node,
	struct ec_comp *comp,
	const char *arg,
	void * /*cb_arg*/
) {
	const struct cli_iface_type *type;

	STAILQ_FOREACH (type, &types, next) {
		const char *name = gr_iface_type_name(type->type_id);
		if (!ec_str_startswith(name, arg))
			continue;
		if (!ec_comp_add_item(comp, node, EC_COMP_FULL, arg, name))
			return -errno;
	}
	return 0;
}
const struct cli_iface_type *type_from_id(gr_iface_type_t type_id) {
	const struct cli_iface_type *type;

	STAILQ_FOREACH (type, &types, next) {
		if (type->type_id == type_id)
			return type;
	}
	errno = ENODEV;
	return NULL;
}

int complete_iface_names(
	struct gr_api_client *c,
	const struct ec_node *node,
	struct ec_comp *comp,
	const char *arg,
	void *cb_arg
) {
	struct gr_iface_list_req req = {.type = (uintptr_t)cb_arg};
	const struct gr_iface *iface;
	int result = 0;
	int ret;

	gr_api_client_stream_foreach (iface, ret, c, GR_IFACE_LIST, sizeof(req), &req) {
		if (ec_str_startswith(iface->name, arg)) {
			if (!ec_comp_add_item(comp, node, EC_COMP_FULL, arg, iface->name))
				result = -1;
		}
	}

	return ret < 0 ? -1 : result;
}

int complete_vrf_names(
	struct gr_api_client *c,
	const struct ec_node *node,
	struct ec_comp *comp,
	const char *arg,
	void * /*cb_arg*/
) {
	return complete_iface_names(c, node, comp, arg, INT2PTR(GR_IFACE_TYPE_VRF));
}

int arg_iface(
	struct gr_api_client *c,
	const struct ec_pnode *p,
	const char *id,
	gr_iface_type_t type,
	uint16_t *iface_id
) {
	const char *name = arg_str(p, id);
	if (name == NULL)
		return -errno;

	struct gr_iface *iface = iface_from_name(c, name);
	if (iface == NULL)
		return -errno;

	if (type != GR_IFACE_TYPE_UNDEF && iface->type != type) {
		free(iface);
		return errno_set(EMEDIUMTYPE);
	}

	*iface_id = iface->id;
	free(iface);
	return 0;
}

int arg_vrf(struct gr_api_client *c, const struct ec_pnode *p, const char *id, uint16_t *vrf_id) {
	int ret = arg_iface(c, p, id, GR_IFACE_TYPE_VRF, vrf_id);
	if (ret == -ENOENT) {
		*vrf_id = GR_VRF_DEFAULT_ID;
		errno = 0;
		ret = 0;
	}
	return ret;
}

struct gr_iface *iface_from_name(struct gr_api_client *c, const char *name) {
	struct gr_iface_get_req req = {.iface_id = GR_IFACE_ID_UNDEF};
	void *resp_ptr = NULL;

	if (name == NULL)
		return errno_set_null(EINVAL);

	if (gr_strcpy(req.name, sizeof(req.name), name) < 0)
		return NULL;

	if (gr_api_client_send_recv(c, GR_IFACE_GET, sizeof(req), &req, &resp_ptr) < 0)
		return NULL;

	return resp_ptr;
}

struct gr_iface *iface_from_id(struct gr_api_client *c, uint16_t iface_id) {
	struct gr_iface_get_req req = {.iface_id = iface_id, .name = ""};
	void *resp_ptr = NULL;

	if (gr_api_client_send_recv(c, GR_IFACE_GET, sizeof(req), &req, &resp_ptr) < 0)
		return NULL;

	return resp_ptr;
}

static char (*name_cache)[IFNAMSIZ];
static uint16_t name_cache_len;

static void cache_reset(struct gr_api_client *c) {
	if (name_cache_len != gr_api_client_info(c)->max_ifaces || name_cache == NULL) {
		name_cache_len = gr_api_client_info(c)->max_ifaces;
		name_cache = calloc(name_cache_len, sizeof(*name_cache));
		gr_assert(name_cache != NULL);
	}
	// flush the cache before every command to ensure the names are consistent
	memset(name_cache, 0, name_cache_len * sizeof(*name_cache));
}

const char *iface_name_from_id(struct gr_api_client *c, uint16_t ifid) {
	if (ifid == GR_IFACE_ID_UNDEF)
		return "";
	if (ifid >= name_cache_len)
		return "[???]";

	if (name_cache[ifid][0] == '\0') {
		struct gr_iface *iface = NULL;
		if (c != NULL && (iface = iface_from_id(c, ifid)) != NULL) {
			snprintf(name_cache[ifid], sizeof(name_cache[ifid]), "%s", iface->name);
		} else {
			// interface was deleted or outdated interface id
			// store the raw id to avoid repeated queries
			snprintf(name_cache[ifid], sizeof(name_cache[ifid]), "%u", ifid);
		}
		free(iface);
	}

	return name_cache[ifid];
}

// Seed the name cache with a snapshot of all existing interfaces. This must be
// called before subscribing to events so that interfaces created before the
// subscription are still resolved by name (event printers only learn names from
// the iface add events they observe).
void iface_names_cache_seed(struct gr_api_client *c) {
	struct gr_iface_list_req req = {.type = GR_IFACE_TYPE_UNDEF};
	const struct gr_iface *iface;
	int ret;

	cache_reset(c);

	gr_api_client_stream_foreach (iface, ret, c, GR_IFACE_LIST, sizeof(req), &req) {
		if (iface->id >= name_cache_len)
			continue;
		gr_strcpy(name_cache[iface->id], sizeof(name_cache[iface->id]), iface->name);
	}
}

static ssize_t iface_flags_format(char *buf, size_t len, const struct gr_iface *iface) {
	ssize_t n = 0;

	if (iface->flags & GR_IFACE_F_UP)
		SAFE_BUF(snprintf, len, "up");
	else
		SAFE_BUF(snprintf, len, "down");
	if (iface->state & GR_IFACE_S_RUNNING)
		SAFE_BUF(snprintf, len, " running");
	if (iface->state & GR_IFACE_S_PROMISC_FIXED)
		SAFE_BUF(snprintf, len, " promisc(fixed)");
	else if (iface->flags & GR_IFACE_F_PROMISC)
		SAFE_BUF(snprintf, len, " promisc");
	if (iface->state & GR_IFACE_S_ALLMULTI)
		SAFE_BUF(snprintf, len, " allmulti");
	if (iface->flags & GR_IFACE_F_PACKET_TRACE)
		SAFE_BUF(snprintf, len, " tracing");
	if (iface->flags & (GR_IFACE_F_SNAT_STATIC | GR_IFACE_F_SNAT_DYNAMIC))
		SAFE_BUF(snprintf, len, " snat");
	if (iface->flags & GR_IFACE_F_PING_IGNORE)
		SAFE_BUF(snprintf, len, " ping-ignore");
	if (iface->flags & GR_IFACE_F_ERR_IGNORE)
		SAFE_BUF(snprintf, len, " err-ignore");

	return n;
err:
	return -1;
}

static uint64_t on_off_flag(
	struct gr_iface *iface,
	const struct ec_pnode *p,
	const char *placeholder,
	gr_iface_flags_t flag
) {
	const char *value = arg_str(p, placeholder);
	if (value != NULL && strcmp(value, "on") == 0) {
		iface->flags |= flag;
		return GR_IFACE_SET_FLAGS;
	} else if (value != NULL && strcmp(value, "off") == 0) {
		iface->flags &= ~flag;
		return GR_IFACE_SET_FLAGS;
	}
	return 0;
}

uint64_t parse_iface_args(
	struct gr_api_client *c,
	const struct ec_pnode *p,
	struct gr_iface *iface,
	size_t info_size,
	bool update
) {
	uint64_t set_attrs = 0;
	const char *name;

	name = arg_str(p, "NAME");
	if (update) {
		struct gr_iface *cur = iface_from_name(c, name);
		if (cur == NULL)
			goto err;
		memcpy(iface, cur, sizeof(*cur) + info_size);
		free(cur);
		name = arg_str(p, "NEW_NAME");
	}

	if (name != NULL) {
		if (gr_strcpy(iface->name, sizeof(iface->name), name) < 0)
			goto err;
		set_attrs |= GR_IFACE_SET_NAME;
	}

	if (arg_str(p, "up")) {
		iface->flags |= GR_IFACE_F_UP;
		set_attrs |= GR_IFACE_SET_FLAGS;
	} else if (arg_str(p, "down")) {
		iface->flags &= ~GR_IFACE_F_UP;
		set_attrs |= GR_IFACE_SET_FLAGS;
	}

	set_attrs |= on_off_flag(iface, p, "PROMISC", GR_IFACE_F_PROMISC);
	set_attrs |= on_off_flag(iface, p, "PING_IGNORE", GR_IFACE_F_PING_IGNORE);
	set_attrs |= on_off_flag(iface, p, "ERR_IGNORE", GR_IFACE_F_ERR_IGNORE);

	const char *neigh_snoop = arg_str(p, "NEIGH_SNOOP");
	if (neigh_snoop != NULL && strcmp(neigh_snoop, "on") == 0) {
		iface->flags |= GR_IFACE_F_NEIGH_SNOOP;
		set_attrs |= GR_IFACE_SET_FLAGS;
	} else if (neigh_snoop != NULL && strcmp(neigh_snoop, "off") == 0) {
		iface->flags &= ~GR_IFACE_F_NEIGH_SNOOP;
		set_attrs |= GR_IFACE_SET_FLAGS;
	}

	if (arg_u16(p, "MTU", &iface->mtu) == 0)
		set_attrs |= GR_IFACE_SET_MTU;

	if (arg_str(p, "VRF") != NULL) {
		if (arg_vrf(c, p, "VRF", &iface->vrf_id) < 0)
			goto err;
		set_attrs |= GR_IFACE_SET_VRF;
	} else if (arg_str(p, "DOMAIN") != NULL) {
		if (arg_iface(c, p, "DOMAIN", GR_IFACE_TYPE_UNDEF, &iface->domain_id) < 0)
			goto err;
		set_attrs |= GR_IFACE_SET_DOMAIN;
	}

	name = arg_str(p, "DESCR");
	if (name != NULL) {
		if (gr_strcpy(iface->description, sizeof(iface->description), name) < 0)
			goto err;
		set_attrs |= GR_IFACE_SET_DESCR;
	}

	return set_attrs;
err:
	return 0;
}

static cmd_status_t iface_del(struct gr_api_client *c, const struct ec_pnode *p) {
	struct gr_iface_del_req req;

	if (arg_iface(c, p, "NAME", GR_IFACE_TYPE_UNDEF, &req.iface_id) < 0)
		return CMD_ERROR;

	if (gr_api_client_send_recv(c, GR_IFACE_DEL, sizeof(req), &req, NULL) < 0)
		return CMD_ERROR;

	return CMD_SUCCESS;
}

static cmd_status_t iface_list(struct gr_api_client *c, const struct ec_pnode *p) {
	const struct cli_iface_type *type;
	const struct gr_iface *iface;
	struct gr_iface_list_req req;
	char buf[128];
	size_t n;
	int ret;

	type = type_from_name(arg_str(p, "TYPE"));
	if (type == NULL)
		req.type = GR_IFACE_TYPE_UNDEF;
	else
		req.type = type->type_id;

	struct gr_table *table = gr_table_new();

	unsigned name, id, flags, mode, domain, type_col, info;
	name = gr_table_column(table, "NAME", GR_DISP_LEFT);
	id = gr_table_column(table, "ID", GR_DISP_RIGHT | GR_DISP_INT);
	flags = gr_table_column(table, "FLAGS", GR_DISP_STR_ARRAY);
	mode = gr_table_column(table, "MODE", GR_DISP_LEFT);
	domain = gr_table_column(table, "DOMAIN", GR_DISP_LEFT);
	type_col = gr_table_column(table, "TYPE", GR_DISP_LEFT);
	info = gr_table_column(table, "INFO", GR_DISP_LEFT);

	gr_api_client_stream_foreach (iface, ret, c, GR_IFACE_LIST, sizeof(req), &req) {
		const struct cli_iface_type *type = type_from_id(iface->type);

		// name
		gr_table_cell(table, name, "%s", iface->name);

		// id
		gr_table_cell(table, id, "%u", iface->id);

		// flags
		if (iface_flags_format(buf, sizeof(buf), iface) > 0)
			gr_table_cell(table, flags, "%s", buf);

		// mode
		gr_table_cell(table, mode, "%s", gr_iface_mode_name(iface->mode));

		// domain
		if (iface->mode == GR_IFACE_MODE_VRF)
			gr_table_cell(table, domain, "%s", iface_name_from_id(c, iface->vrf_id));
		else
			gr_table_cell(table, domain, "%s", iface_name_from_id(c, iface->domain_id));

		// type
		gr_table_cell(table, type_col, "%s", gr_iface_type_name(iface->type));

		// info
		gr_assert(type != NULL);
		buf[0] = 0;
		type->list_info(c, iface, buf, sizeof(buf));
		n = strlen(buf);
		if (n < sizeof(buf) - 1 && iface->description[0] != 0) {
			if (n != 0)
				n += snprintf(buf + n, sizeof(buf) - n, " ");
			if (n < sizeof(buf) - 1)
				n += snprintf(
					buf + n, sizeof(buf) - n, "\"%s\"", iface->description
				);
		}
		if (n >= sizeof(buf) - 1) {
			n = sizeof(buf) - strlen("...") - 1;
			snprintf(buf + n, sizeof(buf) - n, "...");
		}
		gr_table_cell(table, info, "%s", buf);

		if (gr_table_print_row(table) < 0)
			break;
	}

	gr_table_free(table);

	return ret < 0 ? CMD_ERROR : CMD_SUCCESS;
}

static cmd_status_t iface_stats(struct gr_api_client *c, const struct ec_pnode *p) {
	const char *counter_type = arg_str(p, "COUNTER_TYPE") ?: "dp";
	struct gr_iface_stats_get_resp *resp = NULL;
	void *resp_ptr = NULL;

	if (gr_api_client_send_recv(c, GR_IFACE_STATS_GET, 0, NULL, &resp_ptr) < 0)
		return CMD_ERROR;

	resp = resp_ptr;
	struct gr_iface_stats_get_resp *snapshot = malloc(
		sizeof(*resp) + resp->n_stats * sizeof(*resp->stats)
	);
	if (snapshot == NULL) {
		free(resp_ptr);
		return CMD_ERROR;
	}
	memcpy(snapshot, resp, sizeof(*resp) + resp->n_stats * sizeof(*resp->stats));

	static struct gr_iface_stats_get_resp *last;

	for (uint16_t i = 0; i < resp->n_stats; i++) {
		struct gr_iface_stats s = resp->stats[i];
		const struct gr_iface_stats *prev = NULL;

		if (arg_str(p, "absolute") == NULL && last != NULL) {
			for (uint16_t j = 0; j < last->n_stats; j++) {
				if (last->stats[j].iface_id == s.iface_id) {
					prev = &last->stats[j];
					break;
				}
			}
		}
		if (prev == NULL)
			continue;

#define delta(field) s.field -= s.field >= prev->field ? prev->field : 0
		delta(rx_packets);
		delta(rx_bytes);
		delta(rx_drops);
		delta(tx_packets);
		delta(tx_bytes);
		delta(tx_errors);
		delta(cp_rx_packets);
		delta(cp_rx_bytes);
		delta(cp_tx_packets);
		delta(cp_tx_bytes);
#undef delta
		resp->stats[i] = s;
	}

	free(last);
	last = snapshot;

	struct gr_table *table = gr_table_new();
	if (arg_str(p, "exact") == NULL)
		gr_table_set_human_readable(table, true);

	unsigned name, rxp, rxb, rxd, txp, txb, txe, cprxp, cprxb, cptxp, cptxb;

	name = gr_table_column(table, "INTERFACE", GR_DISP_LEFT);
	if (strcmp(counter_type, "dp") == 0 || strcmp(counter_type, "all") == 0) {
		rxp = gr_table_column(table, "RX_PACKETS", GR_DISP_RIGHT | GR_DISP_INT);
		rxb = gr_table_column(table, "RX_BYTES", GR_DISP_RIGHT | GR_DISP_INT);
		rxd = gr_table_column(table, "RX_DROPS", GR_DISP_RIGHT | GR_DISP_INT);
		txp = gr_table_column(table, "TX_PACKETS", GR_DISP_RIGHT | GR_DISP_INT);
		txb = gr_table_column(table, "TX_BYTES", GR_DISP_RIGHT | GR_DISP_INT);
		txe = gr_table_column(table, "TX_ERRORS", GR_DISP_RIGHT | GR_DISP_INT);
	} else {
		rxp = rxb = rxd = txp = txb = txe = GR_TABLE_MAX_COLS;
	}
	if (strcmp(counter_type, "cp") == 0 || strcmp(counter_type, "all") == 0) {
		cprxp = gr_table_column(table, "CP_RX_PACKETS", GR_DISP_RIGHT | GR_DISP_INT);
		cprxb = gr_table_column(table, "CP_RX_BYTES", GR_DISP_RIGHT | GR_DISP_INT);
		cptxp = gr_table_column(table, "CP_TX_PACKETS", GR_DISP_RIGHT | GR_DISP_INT);
		cptxb = gr_table_column(table, "CP_TX_BYTES", GR_DISP_RIGHT | GR_DISP_INT);
	} else {
		cprxp = cprxb = cptxp = cptxb = GR_TABLE_MAX_COLS;
	}

	for (uint16_t i = 0; i < resp->n_stats; i++) {
		gr_table_cell(table, name, "%s", iface_name_from_id(c, resp->stats[i].iface_id));
		if (rxp != GR_TABLE_MAX_COLS) {
			gr_table_cell(table, rxp, "%lu", resp->stats[i].rx_packets);
			gr_table_cell(table, rxb, "%lu", resp->stats[i].rx_bytes);
			gr_table_cell(table, rxd, "%lu", resp->stats[i].rx_drops);
			gr_table_cell(table, txp, "%lu", resp->stats[i].tx_packets);
			gr_table_cell(table, txb, "%lu", resp->stats[i].tx_bytes);
			gr_table_cell(table, txe, "%lu", resp->stats[i].tx_errors);
		}
		if (cprxp != GR_TABLE_MAX_COLS) {
			gr_table_cell(table, cprxp, "%lu", resp->stats[i].cp_rx_packets);
			gr_table_cell(table, cprxb, "%lu", resp->stats[i].cp_rx_bytes);
			gr_table_cell(table, cptxp, "%lu", resp->stats[i].cp_tx_packets);
			gr_table_cell(table, cptxb, "%lu", resp->stats[i].cp_tx_bytes);
		}

		if (gr_table_print_row(table) < 0)
			break;
	}

	gr_table_free(table);
	free(resp_ptr);

	return CMD_SUCCESS;
}

static cmd_status_t iface_rates(struct gr_api_client *c, const struct ec_pnode *p) {
	const char *counter_type = arg_str(p, "COUNTER_TYPE") ?: "dp";
	const struct gr_iface_stats_get_resp *resp1, *resp2;
	void *resp1_ptr = NULL, *resp2_ptr = NULL;
	cmd_status_t status = CMD_ERROR;

	if (gr_api_client_send_recv(c, GR_IFACE_STATS_GET, 0, NULL, &resp1_ptr) < 0)
		goto end;
	resp1 = resp1_ptr;

	sleep(1);

	if (gr_api_client_send_recv(c, GR_IFACE_STATS_GET, 0, NULL, &resp2_ptr) < 0)
		goto end;
	resp2 = resp2_ptr;

	struct gr_table *table = gr_table_new();
	if (arg_str(p, "exact") == NULL)
		gr_table_set_human_readable(table, true);

	unsigned name, rxp, rxb, rxd, txp, txb, txe, cprxp, cprxb, cptxp, cptxb;
	name = gr_table_column(table, "INTERFACE", GR_DISP_LEFT);
	if (strcmp(counter_type, "dp") == 0 || strcmp(counter_type, "all") == 0) {
		rxp = gr_table_column(table, "RX_PACKETS/S", GR_DISP_RIGHT | GR_DISP_INT);
		rxb = gr_table_column(table, "RX_BYTES/S", GR_DISP_RIGHT | GR_DISP_INT);
		rxd = gr_table_column(table, "RX_DROPS/S", GR_DISP_RIGHT | GR_DISP_INT);
		txp = gr_table_column(table, "TX_PACKETS/S", GR_DISP_RIGHT | GR_DISP_INT);
		txb = gr_table_column(table, "TX_BYTES/S", GR_DISP_RIGHT | GR_DISP_INT);
		txe = gr_table_column(table, "TX_ERRORS/S", GR_DISP_RIGHT | GR_DISP_INT);
	} else {
		rxp = rxb = rxd = txp = txb = txe = GR_TABLE_MAX_COLS;
	}
	if (strcmp(counter_type, "cp") == 0 || strcmp(counter_type, "all") == 0) {
		cprxp = gr_table_column(table, "CP_RX_PACKETS/S", GR_DISP_RIGHT | GR_DISP_INT);
		cprxb = gr_table_column(table, "CP_RX_BYTES/S", GR_DISP_RIGHT | GR_DISP_INT);
		cptxp = gr_table_column(table, "CP_TX_PACKETS/S", GR_DISP_RIGHT | GR_DISP_INT);
		cptxb = gr_table_column(table, "CP_TX_BYTES/S", GR_DISP_RIGHT | GR_DISP_INT);
	} else {
		cprxp = cprxb = cptxp = cptxb = GR_TABLE_MAX_COLS;
	}

	for (uint16_t i = 0; i < resp2->n_stats; i++) {
		const struct gr_iface_stats *s2 = &resp2->stats[i];
		const struct gr_iface_stats *s1 = NULL;

		for (uint16_t j = 0; j < resp1->n_stats; j++) {
			s1 = &resp1->stats[j];
			if (s1->iface_id == s2->iface_id)
				break;
			else
				s1 = NULL;
		}
		if (s1 == NULL)
			continue;

		gr_table_cell(table, name, "%s", iface_name_from_id(c, s2->iface_id));
		if (rxp != GR_TABLE_MAX_COLS) {
			gr_table_cell(table, rxp, "%lu", s2->rx_packets - s1->rx_packets);
			gr_table_cell(table, rxb, "%lu", s2->rx_bytes - s1->rx_bytes);
			gr_table_cell(table, rxd, "%lu", s2->rx_drops - s1->rx_drops);
			gr_table_cell(table, txp, "%lu", s2->tx_packets - s1->tx_packets);
			gr_table_cell(table, txb, "%lu", s2->tx_bytes - s1->tx_bytes);
			gr_table_cell(table, txe, "%lu", s2->tx_errors - s1->tx_errors);
		}
		if (cprxp != GR_TABLE_MAX_COLS) {
			gr_table_cell(table, cprxp, "%lu", s2->cp_rx_packets - s1->cp_rx_packets);
			gr_table_cell(table, cprxb, "%lu", s2->cp_rx_bytes - s1->cp_rx_bytes);
			gr_table_cell(table, cptxp, "%lu", s2->cp_tx_packets - s1->cp_tx_packets);
			gr_table_cell(table, cptxb, "%lu", s2->cp_tx_bytes - s1->cp_tx_bytes);
		}

		if (gr_table_print_row(table) < 0)
			break;
	}

	gr_table_free(table);
	status = CMD_SUCCESS;

end:
	free(resp1_ptr);
	free(resp2_ptr);

	return status;
}

static cmd_status_t iface_show(struct gr_api_client *c, const struct ec_pnode *p) {
	const struct cli_iface_type *type;
	char buf[128];

	if (arg_str(p, "stats") != NULL) {
		return iface_stats(c, p);
	}

	if (arg_str(p, "rates") != NULL) {
		return iface_rates(c, p);
	}

	if (arg_str(p, "NAME") == NULL || arg_str(p, "TYPE") != NULL) {
		return iface_list(c, p);
	}

	struct gr_iface *iface = iface_from_name(c, arg_str(p, "NAME"));
	if (iface == NULL)
		return CMD_ERROR;

	struct gr_object *o = gr_object_new(NULL);

	gr_object_field(o, "name", 0, "%s", iface->name);
	if (iface->description[0] != '\0')
		gr_object_field(o, "description", 0, "%s", iface->description);
	gr_object_field(o, "type", 0, "%s", gr_iface_type_name(iface->type));
	gr_object_field(o, "id", GR_DISP_INT, "%u", iface->id);
	if (iface_flags_format(buf, sizeof(buf), iface) > 0)
		gr_object_field(o, "flags", GR_DISP_STR_ARRAY, "%s", buf);
	gr_object_field(o, "mode", 0, "%s", gr_iface_mode_name(iface->mode));

	if (iface->mode == GR_IFACE_MODE_VRF)
		gr_object_field(o, "vrf", 0, "%s", iface_name_from_id(c, iface->vrf_id));
	else
		gr_object_field(o, "domain", 0, "%s", iface_name_from_id(c, iface->domain_id));

	gr_object_field(o, "mtu", GR_DISP_INT, "%u", iface->mtu);

	if (iface->speed == UINT32_MAX)
		gr_object_field(o, "speed", 0, "unknown");
	else
		gr_object_field(o, "speed", GR_DISP_INT, "%u", iface->speed);

	type = type_from_id(iface->type);
	gr_assert(type != NULL);
	type->show(c, iface, o);

	gr_object_free(o);
	free(iface);

	return CMD_SUCCESS;
}

static cmd_status_t iface_config_show(struct gr_api_client *c, const struct ec_pnode *) {
	const struct gr_iface_config_get_resp *resp;
	void *resp_ptr = NULL;

	if (gr_api_client_send_recv(c, GR_IFACE_CONFIG_GET, 0, NULL, &resp_ptr) < 0)
		return CMD_ERROR;

	resp = resp_ptr;
	struct gr_object *o = gr_object_new(NULL);
	gr_object_field(
		o,
		"flush_routes_on_iface_down",
		GR_DISP_BOOL,
		"%s",
		resp->flush_routes_on_iface_down ? "true" : "false"
	);
	gr_object_field(
		o,
		"skip_route_events_on_iface_down",
		GR_DISP_BOOL,
		"%s",
		resp->skip_route_events_on_iface_down ? "true" : "false"
	);
	gr_object_free(o);
	free(resp_ptr);

	return CMD_SUCCESS;
}

static cmd_status_t iface_config_set(struct gr_api_client *c, const struct ec_pnode *p) {
	struct gr_iface_config_set_req req = {0};
	const char *flush, *skip;

	flush = arg_str(p, "FLUSH");
	if (flush != NULL) {
		req.flush_routes_on_iface_down = strcmp(flush, "on") == 0;
		req.set_attrs |= GR_IFACE_CONFIG_SET_FLUSH_ROUTES;
	}

	skip = arg_str(p, "SKIP");
	if (skip != NULL) {
		req.skip_route_events_on_iface_down = strcmp(skip, "on") == 0;
		req.set_attrs |= GR_IFACE_CONFIG_SET_SKIP_EVENTS;
	}

	if (gr_api_client_send_recv(c, GR_IFACE_CONFIG_SET, sizeof(req), &req, NULL) < 0)
		return CMD_ERROR;

	return CMD_SUCCESS;
}

#define COUNTER_TYPES                                                                              \
	EC_NODE_OR(                                                                                \
		"COUNTER_TYPE",                                                                    \
		with_help("Show data plane counters (default).", ec_node_str("dp", "dp")),         \
		with_help("Show control plane counters.", ec_node_str("cp", "cp")),                \
		with_help("Show control and data plane counters.", ec_node_str("all", "all"))      \
	)

static int ctx_init(struct ec_node *root) {
	int ret;

	if (INTERFACE_ADD_CTX(root) == NULL)
		return -1;

	if (INTERFACE_SET_CTX(root) == NULL)
		return -1;

	ret = CLI_COMMAND(
		INTERFACE_CONFIG_CTX(root),
		"set (flush-routes-on-iface-down FLUSH),(skip-route-events-on-iface-down SKIP)",
		iface_config_set,
		"Change the interface subsystem configuration.",
		ON_OFF_ARG(
			"Delete the routes going out of an interface when it goes "
			"administratively down.",
			"FLUSH"
		),
		ON_OFF_ARG(
			"Do not emit route events for the routes deleted along with an "
			"interface.",
			"SKIP"
		)
	);
	if (ret < 0)
		return ret;

	ret = CLI_COMMAND(
		INTERFACE_CONFIG_CTX(root),
		"[show]",
		iface_config_show,
		"Show the interface subsystem configuration."
	);
	if (ret < 0)
		return ret;

	ret = CLI_COMMAND(
		INTERFACE_CTX(root),
		"del NAME",
		iface_del,
		"Delete an existing interface.",
		with_help(
			"Interface name.",
			ec_node_dyn("NAME", complete_iface_names, INT2PTR(GR_IFACE_TYPE_UNDEF))
		)
	);
	if (ret < 0)
		return ret;

	ret = CLI_COMMAND(
		INTERFACE_CTX(root),
		"stats [exact,absolute,COUNTER_TYPE]",
		iface_stats,
		"Show interface counters.",
		with_help("Print exact values.", ec_node_str("exact", "exact")),
		with_help("Print absolute values.", ec_node_str("absolute", "absolute")),
		COUNTER_TYPES
	);
	if (ret < 0)
		return ret;

	ret = CLI_COMMAND(
		INTERFACE_CTX(root),
		"rates [exact,COUNTER_TYPE]",
		iface_rates,
		"Show interface counter rates.",
		with_help("Print exact values.", ec_node_str("exact", "exact")),
		COUNTER_TYPES
	);
	if (ret < 0)
		return ret;

	ret = CLI_COMMAND(
		INTERFACE_CTX(root),
		"[show] [(name NAME)|(type TYPE)]",
		iface_show,
		"Show interface details.",
		with_help(
			"Show only this interface.",
			ec_node_dyn("NAME", complete_iface_names, INT2PTR(GR_IFACE_TYPE_UNDEF))
		),
		with_help(
			"Show only this type of interface.",
			ec_node_dyn("TYPE", complete_iface_types, NULL)
		)
	);
	if (ret < 0)
		return ret;

	return ret;
}

static struct cli_context ctx = {
	.name = "infra iface",
	.init = ctx_init,
	.pre_cmd = cache_reset,
};

static void iface_event_print(uint32_t event, const void *obj) {
	const struct gr_iface *iface = obj;
	const char *action;

	if (iface->id < name_cache_len)
		gr_strcpy(name_cache[iface->id], sizeof(name_cache[iface->id]), iface->name);

	switch (event) {
	case GR_EVENT_IFACE_ADD:
		action = "add";
		break;
	case GR_EVENT_IFACE_POST_ADD:
		action = "post add";
		break;
	case GR_EVENT_IFACE_PRE_REMOVE:
		action = "pre del";
		break;
	case GR_EVENT_IFACE_REMOVE:
		action = "del";
		name_cache[iface->id][0] = '\0';
		break;
	case GR_EVENT_IFACE_STATUS_UP:
		action = "up";
		break;
	case GR_EVENT_IFACE_STATUS_DOWN:
		action = "down";
		break;
	case GR_EVENT_IFACE_POST_RECONFIG:
		action = "reconf";
		break;
	case GR_EVENT_IFACE_MAC_CHANGE:
		action = "mac change";
		break;
	default:
		action = "?";
		break;
	}

	printf("iface %s: %s type=%s id=%u cp_id=%u mode=%s mtu=%u speed=%u\n",
	       action,
	       iface->name,
	       gr_iface_type_name(iface->type),
	       iface->id,
	       iface->cp_id,
	       gr_iface_mode_name(iface->mode),
	       iface->mtu,
	       iface->speed);
}

static struct cli_event_printer printer = {
	.name = "iface",
	.print = iface_event_print,
	.ev_count = 8,
	.ev_types = {
		GR_EVENT_IFACE_ADD,
		GR_EVENT_IFACE_POST_ADD,
		GR_EVENT_IFACE_PRE_REMOVE,
		GR_EVENT_IFACE_REMOVE,
		GR_EVENT_IFACE_STATUS_UP,
		GR_EVENT_IFACE_STATUS_DOWN,
		GR_EVENT_IFACE_POST_RECONFIG,
		GR_EVENT_IFACE_MAC_CHANGE,
	},
};

static void __attribute__((constructor, used)) init(void) {
	cli_context_register(&ctx);
	cli_event_printer_register(&printer);
}
