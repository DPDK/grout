// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2024 Robin Jarry

#include "config.h"
#include "control_queue.h"
#include "event.h"
#include "iface.h"
#include "log.h"
#include "module.h"
#include "rcu.h"
#include "vec.h"
#include "vrf.h"

#include <gr_assert.h>
#include <gr_macro.h>

#include <rte_ethdev.h>
#include <rte_malloc.h>

#include <ctype.h>
#include <errno.h>
#include <string.h>

LOG_TYPE("iface");

static const struct iface_type *iface_types[UINT_NUM_VALUES(gr_iface_type_t)];

struct iface_stats (*iface_stats)[RTE_MAX_LCORE];

static bool iface_type_valid(gr_iface_type_t type) {
	switch (type) {
	case GR_IFACE_TYPE_VRF:
	case GR_IFACE_TYPE_PORT:
	case GR_IFACE_TYPE_VLAN:
	case GR_IFACE_TYPE_IPIP:
	case GR_IFACE_TYPE_BOND:
	case GR_IFACE_TYPE_BRIDGE:
	case GR_IFACE_TYPE_VXLAN:
	case GR_IFACE_TYPE_IPSEC:
		return true;
	case GR_IFACE_TYPE_UNDEF:
	case GR_IFACE_TYPE_COUNT:
		break;
	}
	return false;
}

const struct iface_type *iface_type_get(gr_iface_type_t type_id) {
	return iface_types[type_id];
}

void iface_type_register(const struct iface_type *type) {
	if (!iface_type_valid(type->id))
		ABORT("invalid iface type id: %u", type->id);
	if (iface_type_get(type->id) != NULL)
		ABORT("duplicate iface type id: %u", type->id);
	iface_types[type->id] = type;
}

struct reserved_name {
	const char *name;
	bool prefix;
};

static vec struct reserved_name *reserved_names;

void iface_name_reserve(const char *name, bool prefix) {
	struct reserved_name r = {.name = name, .prefix = prefix};
	vec_add(reserved_names, r);
}

static bool iface_name_is_reserved(const char *name) {
	vec_foreach (struct reserved_name r, reserved_names) {
		if (r.prefix) {
			if (strncmp(name, r.name, strlen(r.name)) == 0)
				return true;
		} else {
			if (strcmp(name, r.name) == 0)
				return true;
		}
	}
	return false;
}

// Validate interface name using the same rules as the Linux kernel
// dev_valid_name(): no empty name, no "." or "..", no '/', ':' or whitespace,
// and must fit in IFNAMSIZ.
static int iface_name_check(const char *name) {
	const char *p;

	if (*name == '\0')
		return errno_set(EINVAL);
	if (strnlen(name, IFNAMSIZ) == IFNAMSIZ)
		return errno_set(ENAMETOOLONG);
	if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
		return errno_set(EKEYREJECTED);
	for (p = name; *p; p++) {
		if (*p == '/' || *p == ':' || isspace(*p) || !isascii(*p))
			return errno_set(EKEYREJECTED);
	}
	return 0;
}

static int iface_name_is_valid(const struct gr_iface *conf, const struct iface *exclude) {
	const struct iface *iface = NULL;

	if (iface_name_check(conf->name) < 0)
		return -errno;
	while ((iface = iface_next(GR_IFACE_TYPE_UNDEF, iface)) != NULL) {
		if (iface != exclude && strcmp(conf->name, iface->name) == 0)
			return errno_set(EEXIST);
	}
	if (iface_name_is_reserved(conf->name)) {
		// only default vrf can be named "GR_DEFAULT_VRF_NAME"
		if (conf->id != GR_VRF_DEFAULT_ID || strcmp(conf->name, GR_DEFAULT_VRF_NAME) != 0)
			return errno_set(EKEYREJECTED);
	}

	return 0;
}

#define IFACE_ID_FIRST GR_IFACE_ID_UNDEF + 1

// the first slot is wasted by GR_IFACE_ID_UNDEF
static struct iface **ifaces;

// Reserve a specific interface id.
// Returns 0 on success, -errno on failure.
static int reserve_ifid(uint16_t ifid) {
	if (ifid >= gr_config.max_ifaces)
		return errno_set(EINVAL);

	if (ifaces[ifid] == NULL)
		return 0;

	return errno_set(EBUSY);
}

// Slot GR_VRF_DEFAULT_ID (1) is reserved for the default VRF.
static int next_ifid(uint16_t *ifid) {
	for (uint16_t i = GR_VRF_DEFAULT_ID + 1; i < gr_config.max_ifaces; i++) {
		if (reserve_ifid(i) < 0)
			continue;

		*ifid = i;
		return 0;
	}

	return errno_set(ENOSPC);
}

// Get or create the default VRF. Returns GR_VRF_DEFAULT_ID, or 0 on error.
uint16_t vrf_default_get_or_create(void) {
	if (iface_from_id(GR_VRF_DEFAULT_ID) != NULL)
		return GR_VRF_DEFAULT_ID;

	// Create the default VRF with the reserved ID.
	struct gr_iface vrf_conf = {
		.id = GR_VRF_DEFAULT_ID,
		.type = GR_IFACE_TYPE_VRF,
		.flags = GR_IFACE_F_UP,
		.name = GR_DEFAULT_VRF_NAME,
	};

	struct iface *vrf = iface_create(&vrf_conf, NULL);
	if (vrf == NULL)
		return 0;

	gr_assert(vrf->id == GR_VRF_DEFAULT_ID);
	return vrf->id;
}

struct iface *iface_create(const struct gr_iface *conf, const void *api_info) {
	const struct iface_type *type = iface_type_get(conf->type);
	struct iface *iface = NULL;
	bool type_init = false;
	bool vrf_ref = false;
	uint16_t ifid;
	int errsave;

	if (type == NULL) {
		errno = ENODEV;
		goto fail;
	}
	if (iface_name_is_valid(conf, NULL) < 0)
		goto fail;
	iface = rte_zmalloc(__func__, sizeof(*iface) + type->priv_size, RTE_CACHE_LINE_SIZE);
	if (iface == NULL) {
		errno = ENOMEM;
		goto fail;
	}
	iface->base = conf->base;

	if (conf->domain_id == GR_IFACE_ID_UNDEF) {
		if (conf->type != GR_IFACE_TYPE_VRF) {
			uint16_t vrf_id = conf->vrf_id;

			// Auto-create default VRF if no VRF specified
			if (vrf_id == GR_IFACE_ID_UNDEF) {
				vrf_id = vrf_default_get_or_create();
				if (vrf_id == GR_IFACE_ID_UNDEF)
					goto fail;
			}
			if (vrf_incref(vrf_id) < 0)
				goto fail;
			vrf_ref = true;
			iface->vrf_id = vrf_id;
		}

		iface->mode = GR_IFACE_MODE_VRF;
	}
	if (conf->id != GR_IFACE_ID_UNDEF) {
		if (reserve_ifid(conf->id) < 0)
			goto fail;
		ifid = conf->id;
	} else {
		if (next_ifid(&ifid) < 0)
			goto fail;
	}

	iface->id = ifid;
	iface->speed = RTE_ETH_SPEED_NUM_UNKNOWN;
	// this is only accessed by the API, no need to copy the name to DPDK memory (hugepages)
	iface->name = strdup(conf->name);
	if (iface->name == NULL)
		goto fail;
	if (conf->description[0] != '\0') {
		size_t len = strnlen(conf->description, sizeof(conf->description));
		if (len >= sizeof(conf->description)) {
			errno = ENAMETOOLONG;
			goto fail;
		}
		iface->description = strdup(conf->description);
		if (iface->description == NULL)
			goto fail;
	}

	if (type->init(iface, api_info) < 0)
		goto fail;
	type_init = true;

	if (conf->domain_id != GR_IFACE_ID_UNDEF) {
		const struct iface_type *t;
		struct iface *domain;

		domain = iface_from_id(conf->domain_id);
		if (domain == NULL)
			goto fail;

		t = iface_type_get(domain->type);
		gr_assert(t != NULL);

		if (t->attach_domain == NULL) {
			errno = EMEDIUMTYPE;
			goto fail;
		}
		if (t->attach_domain(domain, iface) < 0)
			goto fail;

		gr_assert(iface->domain_id != GR_IFACE_ID_UNDEF);
		gr_assert(iface->mode != GR_IFACE_MODE_VRF);
	}

	ifaces[ifid] = iface;

	memset(iface_stats[ifid], 0, sizeof(iface_stats[ifid]));

	event_push(GR_EVENT_IFACE_ADD, iface);
	event_push(GR_EVENT_IFACE_POST_ADD, iface);

	if (iface_set_mtu(iface, iface->mtu) < 0)
		goto destroy;

	if (conf->flags & GR_IFACE_F_PROMISC) {
		if (iface_set_promisc(iface, true) < 0)
			goto destroy;
		iface->user_promisc = true;
	}

	bool up = iface->flags & GR_IFACE_F_UP;
	iface->flags &= ~GR_IFACE_F_UP;
	if (iface_set_up_down(iface, up) < 0)
		goto destroy;

	return iface;
fail:
	errsave = errno;
	if (vrf_ref)
		vrf_decref(iface->vrf_id);
	if (type_init)
		type->fini(iface);
	if (iface != NULL) {
		free(iface->name);
		free(iface->description);
	}
	rte_free(iface);
	return errno_set_null(errsave);
destroy:
	errsave = errno;
	iface_destroy(iface);
	return errno_set_null(errsave);
}

static void detach_domain(struct iface *iface) {
	const struct iface_type *type;
	struct iface *domain;

	if (iface->mode == GR_IFACE_MODE_VRF) {
		if (iface->type != GR_IFACE_TYPE_VRF)
			vrf_decref(iface->vrf_id);
		return;
	}

	domain = iface_from_id(iface->domain_id);
	if (domain == NULL)
		return;

	type = iface_type_get(domain->type);
	gr_assert(type != NULL);

	if (type->detach_domain == NULL)
		iface->domain_id = GR_IFACE_ID_UNDEF;
	else if (type->detach_domain(domain, iface) < 0)
		LOG(WARNING, "%s: detach from %s: %s", iface->name, domain->name, strerror(errno));
}

int iface_reconfig(
	uint16_t ifid,
	uint64_t set_attrs,
	const struct gr_iface *conf,
	const void *api_info
) {
	const struct iface_type *type;
	struct iface *iface;
	int ret;

	if (set_attrs == 0)
		return errno_set(EINVAL);

	if ((iface = iface_from_id(ifid)) == NULL)
		return -errno;

	if (set_attrs & GR_IFACE_SET_NAME) {
		if (iface_name_is_valid(conf, iface) < 0)
			return -errno;

		char *new_name = strdup(conf->name);
		if (new_name == NULL)
			return errno_set(ENOMEM);
		free(iface->name);
		iface->name = new_name;
	}

	if (set_attrs & GR_IFACE_SET_DESCR) {
		size_t len = strnlen(conf->description, sizeof(conf->description));
		char *new_descr = NULL;
		if (len >= sizeof(conf->description))
			return errno_set(ENAMETOOLONG);
		if (len > 0) {
			new_descr = strdup(conf->description);
			if (new_descr == NULL)
				return errno_set(ENOMEM);
		}
		free(iface->description);
		iface->description = new_descr;
	}

	type = iface_type_get(iface->type);
	gr_assert(type != NULL);

	if (set_attrs & GR_IFACE_SET_VRF) {
		if (vrf_incref(conf->vrf_id) < 0)
			return -errno;
	}
	ret = type->reconfig(iface, set_attrs, conf, api_info);
	if (ret < 0)
		goto err;

	if (set_attrs & GR_IFACE_SET_MTU) {
		if ((ret = iface_set_mtu(iface, conf->mtu)) < 0)
			goto err;
	}

	if (set_attrs & GR_IFACE_SET_FLAGS) {
		bool want = conf->flags & GR_IFACE_F_PROMISC;
		if (want != iface->user_promisc) {
			if ((ret = iface_set_promisc(iface, want)) < 0)
				goto err;
			iface->user_promisc = want;
		}
		if (conf->flags & GR_IFACE_F_NEIGH_SNOOP)
			iface->flags |= GR_IFACE_F_NEIGH_SNOOP;
		else
			iface->flags &= ~GR_IFACE_F_NEIGH_SNOOP;
		if ((ret = iface_set_up_down(iface, conf->flags & GR_IFACE_F_UP)) < 0)
			goto err;

		if (conf->flags & GR_IFACE_F_PING_IGNORE)
			iface->flags |= GR_IFACE_F_PING_IGNORE;
		else
			iface->flags &= ~GR_IFACE_F_PING_IGNORE;

		if (conf->flags & GR_IFACE_F_ERR_IGNORE)
			iface->flags |= GR_IFACE_F_ERR_IGNORE;
		else
			iface->flags &= ~GR_IFACE_F_ERR_IGNORE;
	}

	if (set_attrs & GR_IFACE_SET_VRF) {
		detach_domain(iface);
		gr_assert(iface->domain_id == GR_IFACE_ID_UNDEF);
		iface->vrf_id = conf->vrf_id;
		iface->mode = GR_IFACE_MODE_VRF;
	} else if (set_attrs & GR_IFACE_SET_DOMAIN) {
		struct iface *domain = iface_from_id(conf->domain_id);
		if (domain == NULL)
			goto err;

		type = iface_type_get(domain->type);
		gr_assert(type != NULL);

		if (type->attach_domain == NULL) {
			errno = EMEDIUMTYPE;
			goto err;
		}

		detach_domain(iface);

		if ((ret = type->attach_domain(domain, iface)) < 0)
			goto err;

		gr_assert(iface->domain_id != GR_IFACE_ID_UNDEF);
		gr_assert(iface->mode != GR_IFACE_MODE_VRF);
	}

	event_push(GR_EVENT_IFACE_POST_RECONFIG, iface);

	return 0;
err:
	if (set_attrs & GR_IFACE_SET_VRF)
		vrf_decref(conf->vrf_id);

	return ret;
}

uint16_t ifaces_count(gr_iface_type_t type_id) {
	uint16_t count = 0;

	for (uint16_t ifid = IFACE_ID_FIRST; ifid < gr_config.max_ifaces; ifid++) {
		struct iface *iface = ifaces[ifid];
		if (iface != NULL && (type_id == GR_IFACE_TYPE_UNDEF || iface->type == type_id))
			count++;
	}

	return count;
}

struct iface *iface_next(gr_iface_type_t type_id, const struct iface *prev) {
	uint16_t start_id;

	if (prev == NULL)
		start_id = IFACE_ID_FIRST;
	else
		start_id = prev->id + 1;

	for (uint16_t ifid = start_id; ifid < gr_config.max_ifaces; ifid++) {
		struct iface *iface = ifaces[ifid];
		if (iface != NULL && (type_id == GR_IFACE_TYPE_UNDEF || iface->type == type_id))
			return iface;
	}

	return NULL;
}

struct iface *iface_from_id(uint16_t ifid) {
	struct iface *iface = NULL;
	if (ifid != GR_IFACE_ID_UNDEF && ifid < gr_config.max_ifaces)
		iface = ifaces[ifid];
	if (iface == NULL)
		errno = ENODEV;
	return iface;
}

static bool iface_is_default_mac(struct iface *iface, const struct rte_ether_addr *mac) {
	struct rte_ether_addr default_mac;

	return iface_get_eth_addr(iface, &default_mac) == 0
		&& rte_is_same_ether_addr(&default_mac, mac);
}

int iface_get_eth_addr(const struct iface *iface, struct rte_ether_addr *mac) {
	const struct iface_type *type;

	if (iface == NULL)
		return errno_set(EINVAL);

	type = iface_type_get(iface->type);
	gr_debug_assert(type != NULL);
	if (type->get_eth_addr == NULL)
		return errno_set(EOPNOTSUPP);

	return type->get_eth_addr(iface, mac);
}

void iface_add_subinterface(struct iface *parent, struct iface *sub) {
	vec_foreach (struct iface *s, parent->subinterfaces) {
		if (s == sub)
			return;
	}
	vec_add(parent->subinterfaces, sub);
}

void iface_del_subinterface(struct iface *parent, struct iface *sub) {
	for (size_t i = 0; i < vec_len(parent->subinterfaces); i++) {
		if (parent->subinterfaces[i] == sub) {
			vec_del_swap(parent->subinterfaces, i);
			break;
		}
	}
}

int iface_set_eth_addr(struct iface *iface, const struct rte_ether_addr *mac) {
	const struct iface_type *type;
	int ret;

	if (iface == NULL)
		return errno_set(EINVAL);

	type = iface_type_get(iface->type);
	gr_assert(type != NULL);
	if (type->set_eth_addr == NULL)
		return errno_set(EOPNOTSUPP);

	ret = type->set_eth_addr(iface, mac);
	// Skip the notification if the control plane representor does not
	// exist yet (e.g. during type->init, before the IFACE_ADD event). The
	// cp_id would be 0 and subscribers such as the FRR plugin cannot map
	// the interface. The MAC is carried by the upcoming IFACE_ADD event.
	if (ret == 0 && iface->cp_id != 0)
		event_push(GR_EVENT_IFACE_MAC_CHANGE, iface);

	return ret;
}

void iface_refresh_subinterface_macs(struct iface *iface, const struct rte_ether_addr *old_mac) {
	static const struct rte_ether_addr zero = {0};
	struct rte_ether_addr mac;

	vec_foreach (struct iface *s, iface->subinterfaces) {
		// a subinterface which no longer carries the previous parent
		// address was given one of its own, leave it alone
		if (iface_get_eth_addr(s, &mac) < 0 || !rte_is_same_ether_addr(&mac, old_mac))
			continue;
		if (iface_set_eth_addr(s, &zero) < 0)
			continue;
		event_push(GR_EVENT_IFACE_POST_RECONFIG, s);
	}
}

int iface_add_eth_addr(struct iface *iface, const struct rte_ether_addr *mac) {
	const struct iface_type *type;
	struct iface_mac new_m;
	int ret;

	if (iface == NULL || mac == NULL)
		return errno_set(EINVAL);

	if (rte_is_multicast_ether_addr(mac))
		return 0; // ALLMULTI is always on

	if (iface_is_default_mac(iface, mac))
		return 0;

	type = iface_type_get(iface->type);
	gr_assert(type != NULL);
	if (type->add_eth_addr == NULL)
		return errno_set(EOPNOTSUPP);

	vec_foreach_ref (struct iface_mac *m, iface->macs) {
		if (!rte_is_same_ether_addr(mac, &m->mac))
			continue;

		if (m->refcnt == UINT_NUM_VALUES(m->refcnt) - 1)
			return errno_set(EOVERFLOW);

		LOG(DEBUG,
		    "%s: mac " ETH_F " already filtered (refs=%u)",
		    iface->name,
		    mac,
		    m->refcnt);
		m->refcnt++;
		return 0;
	}

	new_m = (struct iface_mac) {.refcnt = 1, .mac = *mac, .hardware = false};
	ret = type->add_eth_addr(iface, &new_m);
	if (ret == 0)
		vec_add(iface->macs, new_m);
	return ret;
}

int iface_del_eth_addr(struct iface *iface, const struct rte_ether_addr *mac) {
	const struct iface_type *type;

	if (iface == NULL || mac == NULL)
		return errno_set(EINVAL);

	if (rte_is_multicast_ether_addr(mac))
		return 0; // ALLMULTI is always on

	if (iface_is_default_mac(iface, mac))
		return 0;

	type = iface_type_get(iface->type);
	gr_assert(type != NULL);
	if (type->del_eth_addr == NULL)
		return errno_set(EOPNOTSUPP);

	vec_foreach_ref (struct iface_mac *m, iface->macs) {
		int ret;

		if (!rte_is_same_ether_addr(mac, &m->mac))
			continue;

		if (m->refcnt == 0)
			return errno_set(EOVERFLOW);

		if (m->refcnt > 1) {
			m->refcnt--;
			LOG(DEBUG,
			    "%s: mac " ETH_F " still filtered (refs=%u)",
			    iface->name,
			    mac,
			    m->refcnt);
			ret = 0;
		} else {
			ret = type->del_eth_addr(iface, m);
			vec_del(iface->macs, m - iface->macs);
		}

		return ret;
	}

	return errno_set(ENOENT);
}

int iface_set_mtu(struct iface *iface, uint16_t mtu) {
	const struct iface_type *type;

	if (iface == NULL)
		return errno_set(EINVAL);

	if (mtu == 0)
		mtu = 1500;
	if (mtu < 1280 || mtu > gr_config.max_mtu)
		return errno_set(ERANGE);

	type = iface_type_get(iface->type);
	gr_assert(type != NULL);
	if (type->set_mtu != NULL)
		return type->set_mtu(iface, mtu);

	iface->mtu = mtu;
	return 0;
}

int iface_set_up_down(struct iface *iface, bool up) {
	const struct iface_type *type;

	if (iface == NULL)
		return errno_set(EINVAL);

	type = iface_type_get(iface->type);
	gr_assert(type != NULL);
	if (type->set_up_down != NULL)
		return type->set_up_down(iface, up);

	if (!(iface->flags & GR_IFACE_F_UP) && up) {
		iface->flags |= GR_IFACE_F_UP;
		iface->state |= GR_IFACE_S_RUNNING;
		event_push(GR_EVENT_IFACE_STATUS_UP, iface);
	} else if ((iface->flags & GR_IFACE_F_UP) && !up) {
		iface->flags &= ~GR_IFACE_F_UP;
		iface->state &= ~GR_IFACE_S_RUNNING;
		event_push(GR_EVENT_IFACE_STATUS_DOWN, iface);
	}

	return 0;
}

int iface_set_promisc(struct iface *iface, bool enabled) {
	const struct iface_type *type;
	int ret;

	if (iface == NULL)
		return errno_set(EINVAL);

	type = iface_type_get(iface->type);
	gr_assert(type != NULL);
	if (type->set_promisc == NULL) {
		if (enabled)
			return errno_set(EOPNOTSUPP);
		return 0;
	}

	if (enabled) {
		if (iface->promisc == 0) {
			if ((ret = type->set_promisc(iface, true)) < 0)
				return ret;
			iface->flags |= GR_IFACE_F_PROMISC;
		}
		iface->promisc++;
	} else if (iface->promisc != 0) {
		if (iface->promisc == 1) {
			if ((ret = type->set_promisc(iface, false)) < 0)
				return ret;
			iface->flags &= ~GR_IFACE_F_PROMISC;
		}
		iface->promisc--;
	}

	return 0;
}

int iface_destroy(struct iface *iface) {
	const struct iface_type *type;
	int ret;

	if (iface == NULL)
		return errno_set(EINVAL);

	if (vec_len(iface->subinterfaces) != 0)
		return errno_set(EBUSY);
	if (iface->type == GR_IFACE_TYPE_VRF && vrf_has_interfaces(iface->id))
		return errno_set(EBUSY);

	event_push(GR_EVENT_IFACE_PRE_REMOVE, iface);
	// interface is still up, send status down
	if (iface->flags & GR_IFACE_F_UP) {
		iface->flags &= ~GR_IFACE_F_UP;
		event_push(GR_EVENT_IFACE_STATUS_DOWN, iface);
	}
	detach_domain(iface);

	ifaces[iface->id] = NULL;

	rte_rcu_qsbr_synchronize(gr_datapath_rcu(), RTE_QSBR_THRID_INVALID);

	// Drain the control queue after RCU sync to ensure all datapath threads
	// have seen that this iface is gone. At this point, only packets already
	// in the control queue may still reference it.
	control_queue_drain(GR_EVENT_IFACE_REMOVE, iface);

	event_push(GR_EVENT_IFACE_REMOVE, iface);

	type = iface_type_get(iface->type);
	gr_assert(type != NULL);
	ret = type->fini(iface);
	free(iface->name);
	free(iface->description);
	vec_free(iface->subinterfaces);
	vec_free(iface->macs);
	rte_free(iface);

	return ret;
}

static void iface_init(struct event_base *) {
	ifaces = rte_calloc(
		__func__, gr_config.max_ifaces, sizeof(struct iface *), RTE_CACHE_LINE_SIZE
	);
	if (ifaces == NULL)
		ABORT("rte_calloc(ifaces)");
	iface_stats = calloc(gr_config.max_ifaces, sizeof(*iface_stats));
	if (iface_stats == NULL)
		ABORT("calloc(iface_stats)");
}

static void iface_fini(struct event_base *) {
	struct iface *iface;
	uint16_t ifid;

	// Destroy interfaces in reverse dependency order.
	static const gr_iface_type_t types[] = {
		GR_IFACE_TYPE_VLAN, // needs parent port/bond and VRF/bridge domain
		GR_IFACE_TYPE_PORT, // needs bond/VRF/bridge domain
		GR_IFACE_TYPE_BOND, // needs VRF/bridge domain
		GR_IFACE_TYPE_VXLAN, // needs bridge domain and encap VRF
		GR_IFACE_TYPE_IPIP, // needs VRF domain
		GR_IFACE_TYPE_IPSEC, // needs VRF domain
		GR_IFACE_TYPE_BRIDGE, // needs VRF domain
		GR_IFACE_TYPE_VRF, // no dependencies
	};
	for (unsigned t = 0; t < ARRAY_DIM(types); t++) {
		for (ifid = IFACE_ID_FIRST; ifid < gr_config.max_ifaces; ifid++) {
			iface = ifaces[ifid];
			if (iface == NULL || iface->type != types[t])
				continue;
			if (iface_destroy(iface) < 0)
				LOG(ERR, "iface_destroy: %s", strerror(errno));
		}
	}

	vec_free(reserved_names);
	rte_free(ifaces);
	ifaces = NULL;
	free(iface_stats);
	iface_stats = NULL;
}

static struct module iface_module = {
	.name = "iface",
	.depends_on = "*_route,control_queue,mempool",
	.init = iface_init,
	.fini = iface_fini,
};

static void iface_event(uint32_t event, const void *obj) {
	const struct iface *iface = obj;
	char *str = "";
	switch (event) {
	case GR_EVENT_IFACE_ADD:
		str = "ADD";
		break;
	case GR_EVENT_IFACE_POST_ADD:
		str = "POST_ADD";
		break;
	case GR_EVENT_IFACE_PRE_REMOVE:
		str = "PRE_REMOVE";
		break;
	case GR_EVENT_IFACE_REMOVE:
		str = "REMOVE";
		break;
	case GR_EVENT_IFACE_POST_RECONFIG:
		str = "POST_RECONFIG";
		break;
	case GR_EVENT_IFACE_STATUS_UP:
		str = "STATUS_UP";
		vec_foreach (struct iface *s, iface->subinterfaces) {
			s->state |= GR_IFACE_S_RUNNING;
			s->speed = iface->speed;
			event_push(event, s);
		}
		break;
	case GR_EVENT_IFACE_STATUS_DOWN:
		str = "STATUS_DOWN";
		vec_foreach (struct iface *s, iface->subinterfaces) {
			s->state &= ~GR_IFACE_S_RUNNING;
			s->speed = RTE_ETH_SPEED_NUM_UNKNOWN;
			event_push(event, s);
		}
		break;
	case GR_EVENT_IFACE_MAC_CHANGE:
		str = "MAC_CHANGE";
		vec_foreach (struct iface *s, iface->subinterfaces)
			event_push(event, s);
		break;
	default:
		str = "?";
		break;
	}
	LOG(DEBUG, "iface event [0x%08x] %s triggered for iface %s.", event, str, iface->name);
}

RTE_INIT(iface_constructor) {
	module_register(&iface_module);
	event_subscribe(GR_EVENT_IFACE_ADD, iface_event);
	event_subscribe(GR_EVENT_IFACE_POST_ADD, iface_event);
	event_subscribe(GR_EVENT_IFACE_PRE_REMOVE, iface_event);
	event_subscribe(GR_EVENT_IFACE_REMOVE, iface_event);
	event_subscribe(GR_EVENT_IFACE_POST_RECONFIG, iface_event);
	event_subscribe(GR_EVENT_IFACE_STATUS_UP, iface_event);
	event_subscribe(GR_EVENT_IFACE_STATUS_DOWN, iface_event);
	event_subscribe(GR_EVENT_IFACE_MAC_CHANGE, iface_event);
}
