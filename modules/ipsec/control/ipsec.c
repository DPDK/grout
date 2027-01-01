// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Thilak Raj Surendra Babu

#include "iface.h"
#include "ipsec.h"

#include <gr_infra.h>
#include <gr_ipsec.h>

#include <rte_ethdev.h>

// ESP overhead with an IPv4 underlay: outer header (20), ESP header (8),
// IV (8), padding (up to 3), pad length and next header (2) and ICV (16).
#define IPSEC_IP4_OVERHEAD 57
#define IPSEC_DEFAULT_MTU (1500 - IPSEC_IP4_OVERHEAD)

static struct iface *iface_from_if_id(uint32_t if_id) {
	struct iface *iface = NULL;

	while ((iface = iface_next(GR_IFACE_TYPE_IPSEC, iface)) != NULL) {
		if (iface_info_ipsec(iface)->if_id == if_id)
			return iface;
	}

	return NULL;
}

static int iface_ipsec_reconfig(
	struct iface *iface,
	uint64_t set_attrs,
	const struct gr_iface *,
	const void *api_info
) {
	struct iface_info_ipsec *cur = iface_info_ipsec(iface);
	const struct gr_iface_info_ipsec *next = api_info;
	struct iface *other;

	if (set_attrs & GR_IPSEC_SET_IF_ID && next->if_id != cur->if_id) {
		if (next->if_id == 0)
			return errno_set(EINVAL);
		other = iface_from_if_id(next->if_id);
		if (other != NULL && other != iface)
			return errno_set(EADDRINUSE);
		cur->if_id = next->if_id;
	}

	return 0;
}

static int iface_ipsec_fini(struct iface *) {
	return 0;
}

static int iface_ipsec_init(struct iface *iface, const void *api_info) {
	struct iface_info_ipsec *info = iface_info_ipsec(iface);
	struct gr_iface conf;
	int ret;

	iface->speed = RTE_ETH_SPEED_NUM_10G;
	if (iface->mtu == 0)
		iface->mtu = IPSEC_DEFAULT_MTU;

	if (((const struct gr_iface_info_ipsec *)api_info)->if_id == 0)
		return errno_set(EINVAL);

	info->if_id = 0;

	conf.base = iface->base;
	ret = iface_ipsec_reconfig(iface, IFACE_SET_ALL, &conf, api_info);
	if (ret < 0)
		errno = -ret;

	return ret;
}

static void ipsec_to_api(void *info, const struct iface *iface) {
	const struct iface_info_ipsec *ipsec = iface_info_ipsec(iface);
	struct gr_iface_info_ipsec *api = info;

	*api = ipsec->base;
}

static const struct iface_type iface_type_ipsec = {
	.id = GR_IFACE_TYPE_IPSEC,
	.pub_size = sizeof(struct gr_iface_info_ipsec),
	.priv_size = sizeof(struct iface_info_ipsec),
	.init = iface_ipsec_init,
	.reconfig = iface_ipsec_reconfig,
	.fini = iface_ipsec_fini,
	.to_api = ipsec_to_api,
};

RTE_INIT(ipsec_constructor) {
	iface_type_register(&iface_type_ipsec);
}
