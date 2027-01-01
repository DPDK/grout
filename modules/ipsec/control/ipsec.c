// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Thilak Raj Surendra Babu

#include "config.h"
#include "iface.h"
#include "ipsec.h"
#include "log.h"
#include "module.h"
#include "rcu.h"

#include <gr_infra.h>
#include <gr_ipsec.h>

#include <event2/event.h>
#include <rte_bus_vdev.h>
#include <rte_cycles.h>
#include <rte_ethdev.h>
#include <rte_hash.h>
#include <rte_ip.h>
#include <rte_malloc.h>
#include <rte_random.h>

#include <netinet/in.h>
#include <string.h>

LOG_TYPE("ipsec");

#define IPSEC_MAX_SA 4096
#define IPSEC_CRYPTO_VDEV "crypto_aesni_gcm_grout"
// ESP overhead with an IPv4 underlay: outer header (20), ESP header (8),
// IV (8), padding (up to 3), pad length and next header (2) and ICV (16).
#define IPSEC_IP4_OVERHEAD 57
#define IPSEC_DEFAULT_MTU (1500 - IPSEC_IP4_OVERHEAD)

static TAILQ_HEAD(, ipsec_sa) sa_list = TAILQ_HEAD_INITIALIZER(sa_list);
static unsigned sa_count;
static struct rte_hash *sa_in_hash; // SPI -> inbound SA
static struct rte_mempool *sess_pool;
static int crypto_dev_id = -1;

// Recently allocated SPIs, not yet used by an inbound SA.
static uint32_t spi_recent[64];
static unsigned spi_recent_idx;

struct ipsec_sa *ipsec_sa_lookup_in(uint32_t spi) {
	struct ipsec_sa *sa;

	if (rte_hash_lookup_data(sa_in_hash, &spi, (void **)&sa) < 0)
		return NULL;

	return sa;
}

static struct iface *iface_from_if_id(uint32_t if_id) {
	struct iface *iface = NULL;

	while ((iface = iface_next(GR_IFACE_TYPE_IPSEC, iface)) != NULL) {
		if (iface_info_ipsec(iface)->if_id == if_id)
			return iface;
	}

	return NULL;
}

static struct ipsec_sa *sa_lookup(uint32_t spi, const struct l3_addr *dst) {
	struct ipsec_sa *sa;

	TAILQ_FOREACH (sa, &sa_list, next) {
		if (sa->conf.spi == spi && l3_addr_eq(&sa->conf.dst, dst))
			return sa;
	}

	return NULL;
}

static void sa_get_stats(const struct ipsec_sa *sa, struct gr_ipsec_sa_stats *stats) {
	uint64_t last = 0, now, hz, elapsed;

	memset(stats, 0, sizeof(*stats));
	for (unsigned i = 0; i < RTE_MAX_LCORE; i++) {
		stats->packets += sa->stats[i].packets;
		stats->bytes += sa->stats[i].bytes;
		stats->errors += sa->stats[i].errors;
		last = RTE_MAX(last, sa->stats[i].last_tsc);
	}
	if (last == 0) {
		stats->idle = -1;
		return;
	}
	// The TSC is synchronized across cores, but a worker may have stored
	// it after now was read.
	now = rte_rdtsc();
	hz = rte_get_tsc_hz();
	elapsed = now > last ? now - last : 0;
	stats->idle = (elapsed / hz) * GR_NS_PER_S + (elapsed % hz) * GR_NS_PER_S / hz;
}

static void sa_free(struct ipsec_sa *sa) {
	if (sa == NULL)
		return;
	if (sa->ss.sa != NULL) {
		rte_ipsec_sa_fini(sa->ss.sa);
		rte_free(sa->ss.sa);
	}
	if (sa->ss.crypto.ses != NULL)
		rte_cryptodev_sym_session_free(crypto_dev_id, sa->ss.crypto.ses);
	rte_free(sa);
}

static int sa_validate(const struct gr_ipsec_sa_add_req *req) {
	const struct gr_ipsec_sa *conf = &req->sa;

	if (conf->dir != GR_IPSEC_DIR_IN && conf->dir != GR_IPSEC_DIR_OUT)
		return errno_set(EINVAL);
	if (conf->alg != GR_IPSEC_ALG_AES_GCM_16)
		return errno_set(EPROTONOSUPPORT);
	if (req->key_len != 16 + 4 && req->key_len != 24 + 4 && req->key_len != 32 + 4)
		return errno_set(EINVAL);
	if (conf->inner_af != GR_AF_IP4 && conf->inner_af != GR_AF_IP6)
		return errno_set(EAFNOSUPPORT);
	if (conf->src.af != GR_AF_IP4 || conf->dst.af != GR_AF_IP4)
		return errno_set(EAFNOSUPPORT);
	if (conf->src.ipv4 == 0 || conf->dst.ipv4 == 0 || conf->src.ipv4 == conf->dst.ipv4)
		return errno_set(EINVAL);
	if (conf->flags & ~GR_IPSEC_SA_F_ESN)
		return errno_set(EOPNOTSUPP);
	if (conf->encap_sport != 0 || conf->encap_dport != 0)
		return errno_set(EINVAL);
	if (conf->spi < 256)
		return errno_set(EINVAL); // SPIs 1-255 are reserved (RFC 4303)
	if (conf->replay_window > GR_IPSEC_REPLAY_WINDOW_MAX)
		return errno_set(ERANGE);
	if (conf->dir == GR_IPSEC_DIR_IN && (conf->flags & GR_IPSEC_SA_F_ESN)
	    && conf->replay_window == 0)
		return errno_set(EINVAL); // ESN needs the replay window (RFC 4303 3.4.3)
	return 0;
}

static struct ipsec_sa *
sa_create(const struct gr_ipsec_sa_add_req *req, const struct iface *iface) {
	const struct gr_ipsec_sa *conf = &req->sa;
	bool inbound = conf->dir == GR_IPSEC_DIR_IN;
	uint8_t aes_key_len = req->key_len - 4;
	struct rte_crypto_sym_xform xform;
	struct rte_ipsec_sa_prm prm;
	struct rte_ipv4_hdr tmpl;
	struct ipsec_sa *sa;
	uint8_t key[32];
	int size, ret;

	sa = rte_zmalloc("ipsec_sa", sizeof(*sa), RTE_CACHE_LINE_SIZE);
	if (sa == NULL)
		return errno_set_null(ENOMEM);

	sa->conf = *conf;
	sa->iface_id = iface->id;
	sa->vrf_id = iface->vrf_id;
	rte_spinlock_init(&sa->in_lock);

	// AES key, without the salt.
	memcpy(key, req->key, aes_key_len);
	memset(&xform, 0, sizeof(xform));
	xform.type = RTE_CRYPTO_SYM_XFORM_AEAD;
	xform.aead.op = inbound ? RTE_CRYPTO_AEAD_OP_DECRYPT : RTE_CRYPTO_AEAD_OP_ENCRYPT;
	xform.aead.algo = RTE_CRYPTO_AEAD_AES_GCM;
	xform.aead.key.data = key;
	xform.aead.key.length = aes_key_len;
	xform.aead.iv.offset = sizeof(struct rte_crypto_op) + sizeof(struct rte_crypto_sym_op);
	xform.aead.iv.length = 12;
	// SPI and sequence number (RFC 4106 section 5).
	xform.aead.aad_length = (conf->flags & GR_IPSEC_SA_F_ESN) ? 12 : 8;
	xform.aead.digest_length = 16;

	sa->ss.crypto.ses = rte_cryptodev_sym_session_create(crypto_dev_id, &xform, sess_pool);
	explicit_bzero(key, sizeof(key));
	if (sa->ss.crypto.ses == NULL) {
		ret = rte_errno ?: ENOMEM;
		LOG(ERR, "rte_cryptodev_sym_session_create: %s", rte_strerror(ret));
		goto err;
	}
	sa->ss.crypto.dev_id = crypto_dev_id;
	sa->ss.type = RTE_SECURITY_ACTION_TYPE_CPU_CRYPTO;

	// Outer header template for outbound SAs. rte_ipsec fills in the total
	// length and the packet ID, and the datapath the checksum.
	memset(&tmpl, 0, sizeof(tmpl));
	tmpl.version_ihl = RTE_IPV4_VHL_DEF;
	tmpl.time_to_live = 64;
	tmpl.next_proto_id = IPPROTO_ESP;
	tmpl.src_addr = conf->src.ipv4;
	tmpl.dst_addr = conf->dst.ipv4;

	memset(&prm, 0, sizeof(prm));
	prm.userdata = (uintptr_t)sa;
	// Outbound: workers share the sequence number. Inbound: in_lock
	// serializes the workers, so the replay window needs no atomics.
	prm.flags = inbound ? 0 : RTE_IPSEC_SAFLAG_SQN_ATOM;
	prm.ipsec_xform.spi = conf->spi;
	memcpy(&prm.ipsec_xform.salt, &req->key[aes_key_len], 4);
	prm.ipsec_xform.options.esn = !!(conf->flags & GR_IPSEC_SA_F_ESN);
	prm.ipsec_xform.direction = inbound ?
		RTE_SECURITY_IPSEC_SA_DIR_INGRESS :
		RTE_SECURITY_IPSEC_SA_DIR_EGRESS;
	prm.ipsec_xform.proto = RTE_SECURITY_IPSEC_SA_PROTO_ESP;
	prm.ipsec_xform.mode = RTE_SECURITY_IPSEC_SA_MODE_TUNNEL;
	prm.ipsec_xform.tunnel.type = RTE_SECURITY_IPSEC_TUNNEL_IPV4;
	prm.ipsec_xform.replay_win_sz = inbound ? conf->replay_window : 0;
	prm.crypto_xform = &xform;
	prm.tun.hdr_len = sizeof(tmpl);
	prm.tun.hdr_l3_off = 0;
	prm.tun.next_proto = conf->inner_af == GR_AF_IP4 ? IPPROTO_IPIP : IPPROTO_IPV6;
	prm.tun.hdr = &tmpl;

	size = rte_ipsec_sa_size(&prm);
	if (size < 0) {
		ret = -size;
		LOG(ERR, "rte_ipsec_sa_size: %s", rte_strerror(ret));
		goto err;
	}
	sa->ss.sa = rte_zmalloc("rte_ipsec_sa", size, RTE_CACHE_LINE_SIZE);
	if (sa->ss.sa == NULL) {
		ret = ENOMEM;
		goto err;
	}
	if ((ret = rte_ipsec_sa_init(sa->ss.sa, &prm, size)) < 0) {
		ret = -ret;
		LOG(ERR, "rte_ipsec_sa_init: %s", rte_strerror(ret));
		rte_free(sa->ss.sa);
		sa->ss.sa = NULL;
		goto err;
	}
	if ((ret = rte_ipsec_session_prepare(&sa->ss)) < 0) {
		ret = -ret;
		LOG(ERR, "rte_ipsec_session_prepare: %s", rte_strerror(ret));
		goto err;
	}

	sa->added = gr_clock_ns();

	return sa;
err:
	sa_free(sa);
	return errno_set_null(ret);
}

// Newest outbound SA of an interface for an inner family, other than skip.
static struct ipsec_sa *sa_newest_out(uint16_t iface_id, addr_family_t af, struct ipsec_sa *skip) {
	struct ipsec_sa *sa, *newest = NULL;

	TAILQ_FOREACH (sa, &sa_list, next) {
		if (sa != skip && sa->conf.dir == GR_IPSEC_DIR_OUT && sa->iface_id == iface_id
		    && sa->conf.inner_af == af)
			newest = sa;
	}

	return newest;
}

static void sa_destroy(struct ipsec_sa *sa) {
	TAILQ_REMOVE(&sa_list, sa, next);
	sa_count--;

	if (sa->conf.dir == GR_IPSEC_DIR_IN) {
		rte_hash_del_key(sa_in_hash, &sa->conf.spi);
	} else {
		struct iface *iface = iface_from_id(sa->iface_id);
		if (iface != NULL) {
			struct iface_info_ipsec *info = iface_info_ipsec(iface);
			unsigned i = ipsec_af_index(sa->conf.inner_af);
			if (atomic_load(&info->out_sa[i]) == sa)
				atomic_store(
					&info->out_sa[i],
					sa_newest_out(sa->iface_id, sa->conf.inner_af, sa)
				);
		}
	}

	// Wait until no worker can still see the SA.
	rte_rcu_qsbr_synchronize(gr_datapath_rcu(), RTE_QSBR_THRID_INVALID);

	LOG(INFO,
	    "deleted %s SA spi 0x%08x dst " IP4_F,
	    gr_ipsec_dir_name(sa->conf.dir),
	    sa->conf.spi,
	    &sa->conf.dst.ipv4);
	sa_free(sa);
}

static void sa_flush_iface(uint16_t iface_id) {
	struct ipsec_sa *sa, *tmp;

	for (sa = TAILQ_FIRST(&sa_list); sa != NULL; sa = tmp) {
		tmp = TAILQ_NEXT(sa, next);
		if (iface_id == GR_IFACE_ID_UNDEF || sa->iface_id == iface_id)
			sa_destroy(sa);
	}
}

static void sa_to_api(struct gr_ipsec_sa_info *info, const struct ipsec_sa *sa) {
	memset(info, 0, sizeof(*info));
	info->sa = sa->conf;
	info->iface_id = sa->iface_id;
	info->added = sa->added;
	if (sa->conf.dir == GR_IPSEC_DIR_OUT) {
		struct iface *iface = iface_from_id(sa->iface_id);
		if (iface != NULL) {
			unsigned i = ipsec_af_index(sa->conf.inner_af);
			info->active = atomic_load(&iface_info_ipsec(iface)->out_sa[i]) == sa;
		}
	}
	sa_get_stats(sa, &info->stats);
}

// API handlers ///////////////////////////////////////////////////////////////

static bool spi_is_free(uint32_t spi) {
	if (spi < 256 || ipsec_sa_lookup_in(spi) != NULL)
		return false;
	for (unsigned i = 0; i < RTE_DIM(spi_recent); i++) {
		if (spi_recent[i] == spi)
			return false;
	}
	return true;
}

static struct api_out api_spi_alloc(const void * /*request*/, struct api_ctx *) {
	struct gr_ipsec_spi_alloc_resp *resp;
	uint32_t spi;

	if (crypto_dev_id < 0)
		return api_out(ENOTSUP, 0, NULL);

	do {
		spi = (uint32_t)rte_rand();
	} while (!spi_is_free(spi));

	spi_recent[spi_recent_idx] = spi;
	spi_recent_idx = (spi_recent_idx + 1) % RTE_DIM(spi_recent);

	if ((resp = malloc(sizeof(*resp))) == NULL)
		return api_out(ENOMEM, 0, NULL);
	resp->spi = spi;

	return api_out(0, sizeof(*resp), resp);
}

static struct api_out api_sa_add(const void *request, struct api_ctx *) {
	const struct gr_ipsec_sa_add_req *req = request;
	const struct gr_ipsec_sa *conf = &req->sa;
	struct iface *iface;
	struct ipsec_sa *sa;
	int ret;

	if (crypto_dev_id < 0)
		return api_out(ENOTSUP, 0, NULL);
	if (sa_validate(req) < 0)
		return api_out(errno, 0, NULL);
	if (sa_count >= IPSEC_MAX_SA)
		return api_out(ENOSPC, 0, NULL);
	if ((iface = iface_from_if_id(conf->if_id)) == NULL)
		return api_out(ENODEV, 0, NULL);
	if (sa_lookup(conf->spi, &conf->dst) != NULL)
		return api_out(EEXIST, 0, NULL);
	if (conf->dir == GR_IPSEC_DIR_IN && ipsec_sa_lookup_in(conf->spi) != NULL)
		return api_out(EEXIST, 0, NULL);

	if ((sa = sa_create(req, iface)) == NULL)
		return api_out(errno, 0, NULL);

	if (conf->dir == GR_IPSEC_DIR_IN) {
		if ((ret = rte_hash_add_key_data(sa_in_hash, &conf->spi, sa)) < 0) {
			sa_free(sa);
			return api_out(-ret, 0, NULL);
		}
		for (unsigned i = 0; i < RTE_DIM(spi_recent); i++) {
			if (spi_recent[i] == conf->spi)
				spi_recent[i] = 0;
		}
	}

	TAILQ_INSERT_TAIL(&sa_list, sa, next);
	sa_count++;

	if (conf->dir == GR_IPSEC_DIR_OUT) {
		struct iface_info_ipsec *info = iface_info_ipsec(iface);
		// The previous SA stays installed until it is deleted.
		atomic_store(&info->out_sa[ipsec_af_index(conf->inner_af)], sa);
	}

	LOG(INFO,
	    "added %s SA spi 0x%08x " IP4_F " -> " IP4_F " iface %s inner %s",
	    gr_ipsec_dir_name(conf->dir),
	    conf->spi,
	    &conf->src.ipv4,
	    &conf->dst.ipv4,
	    iface->name,
	    gr_af_name(conf->inner_af));

	return api_out(0, 0, NULL);
}

static struct api_out api_sa_del(const void *request, struct api_ctx *) {
	const struct gr_ipsec_sa_del_req *req = request;
	struct ipsec_sa *sa;

	if ((sa = sa_lookup(req->key.spi, &req->key.dst)) == NULL)
		return api_out(ENOENT, 0, NULL);

	sa_destroy(sa);

	return api_out(0, 0, NULL);
}

static struct api_out api_sa_get(const void *request, struct api_ctx *) {
	const struct gr_ipsec_sa_get_req *req = request;
	struct gr_ipsec_sa_info *info;
	struct ipsec_sa *sa;

	if ((sa = sa_lookup(req->key.spi, &req->key.dst)) == NULL)
		return api_out(ENOENT, 0, NULL);
	if ((info = malloc(sizeof(*info))) == NULL)
		return api_out(ENOMEM, 0, NULL);

	sa_to_api(info, sa);

	return api_out(0, sizeof(*info), info);
}

static struct api_out api_sa_list(const void *request, struct api_ctx *ctx) {
	const struct gr_ipsec_sa_list_req *req = request;
	struct gr_ipsec_sa_info info;
	struct ipsec_sa *sa;

	TAILQ_FOREACH (sa, &sa_list, next) {
		if (req->if_id != 0 && sa->conf.if_id != req->if_id)
			continue;
		sa_to_api(&info, sa);
		api_send(ctx, sizeof(info), &info);
	}

	return api_out(0, 0, NULL);
}

static struct api_out api_sa_flush(const void * /*request*/, struct api_ctx *) {
	sa_flush_iface(GR_IFACE_ID_UNDEF);
	return api_out(0, 0, NULL);
}

// Interface type /////////////////////////////////////////////////////////////

static bool iface_has_sa(uint16_t iface_id) {
	struct ipsec_sa *sa;

	TAILQ_FOREACH (sa, &sa_list, next) {
		if (sa->iface_id == iface_id)
			return true;
	}

	return false;
}

static int iface_ipsec_reconfig(
	struct iface *iface,
	uint64_t set_attrs,
	const struct gr_iface *conf,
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
		// SAs keep the if_id they were installed with.
		if (iface_has_sa(iface->id))
			return errno_set(EBUSY);
		cur->if_id = next->if_id;
	}

	if (set_attrs & GR_IFACE_SET_VRF && conf->vrf_id != iface->vrf_id
	    && iface_has_sa(iface->id))
		return errno_set(EBUSY);

	return 0;
}

static int iface_ipsec_fini(struct iface *iface) {
	sa_flush_iface(iface->id);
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
	atomic_init(&info->out_sa[0], NULL);
	atomic_init(&info->out_sa[1], NULL);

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

// Module /////////////////////////////////////////////////////////////////////

static int crypto_init(void) {
	struct rte_cryptodev_config dev_conf = {
		.socket_id = SOCKET_ID_ANY,
		.nb_queue_pairs = 1,
		.ff_disable = RTE_CRYPTODEV_FF_ASYMMETRIC_CRYPTO | RTE_CRYPTODEV_FF_SECURITY,
	};
	struct rte_cryptodev_qp_conf qp_conf = {.nb_descriptors = 128};
	struct rte_cryptodev_info info;
	unsigned sess_size;
	int dev_id, ret;

	if ((ret = rte_vdev_init(IPSEC_CRYPTO_VDEV, NULL)) < 0) {
		LOG(WARNING, "rte_vdev_init(%s): %s", IPSEC_CRYPTO_VDEV, rte_strerror(-ret));
		return ret;
	}
	if ((dev_id = rte_cryptodev_get_dev_id(IPSEC_CRYPTO_VDEV)) < 0) {
		LOG(WARNING, "rte_cryptodev_get_dev_id(%s): not found", IPSEC_CRYPTO_VDEV);
		return -ENODEV;
	}
	rte_cryptodev_info_get(dev_id, &info);
	if (!(info.feature_flags & RTE_CRYPTODEV_FF_SYM_CPU_CRYPTO)) {
		LOG(WARNING, "%s: no synchronous CPU crypto support", IPSEC_CRYPTO_VDEV);
		return -ENOTSUP;
	}
	dev_conf.socket_id = rte_cryptodev_socket_id(dev_id);

	sess_size = rte_cryptodev_sym_get_private_session_size(dev_id);
	sess_pool = rte_cryptodev_sym_session_pool_create(
		"ipsec_sess", IPSEC_MAX_SA, sess_size, 0, 0, SOCKET_ID_ANY
	);
	if (sess_pool == NULL) {
		LOG(ERR, "rte_cryptodev_sym_session_pool_create: %s", rte_strerror(rte_errno));
		return -rte_errno;
	}
	qp_conf.mp_session = sess_pool;

	if ((ret = rte_cryptodev_configure(dev_id, &dev_conf)) < 0) {
		LOG(ERR, "rte_cryptodev_configure: %s", rte_strerror(-ret));
		return ret;
	}
	if ((ret = rte_cryptodev_queue_pair_setup(dev_id, 0, &qp_conf, dev_conf.socket_id)) < 0) {
		LOG(ERR, "rte_cryptodev_queue_pair_setup: %s", rte_strerror(-ret));
		return ret;
	}
	if ((ret = rte_cryptodev_start(dev_id)) < 0) {
		LOG(ERR, "rte_cryptodev_start: %s", rte_strerror(-ret));
		return ret;
	}

	crypto_dev_id = dev_id;
	LOG(INFO, "using %s (%s) for ESP", IPSEC_CRYPTO_VDEV, info.driver_name);

	return 0;
}

static void ipsec_init(struct event_base *) {
	struct rte_hash_parameters params = {
		.name = "ipsec_sa_in",
		.entries = IPSEC_MAX_SA,
		.key_len = sizeof(uint32_t),
		.socket_id = SOCKET_ID_ANY,
		.extra_flag = RTE_HASH_EXTRA_FLAGS_RW_CONCURRENCY_LF,
	};
	sa_in_hash = rte_hash_create(&params);
	if (sa_in_hash == NULL)
		ABORT("rte_hash_create(ipsec_sa_in)");

	struct rte_hash_rcu_config rcu_config = {
		.v = gr_datapath_rcu(), .mode = RTE_HASH_QSBR_MODE_SYNC
	};
	rte_hash_rcu_qsbr_add(sa_in_hash, &rcu_config);

	if (crypto_init() < 0)
		LOG(WARNING, "IPsec security associations are not available");
}

static void ipsec_fini(struct event_base *) {
	sa_flush_iface(GR_IFACE_ID_UNDEF);
	if (crypto_dev_id >= 0) {
		rte_cryptodev_stop(crypto_dev_id);
		rte_cryptodev_close(crypto_dev_id);
		rte_vdev_uninit(IPSEC_CRYPTO_VDEV);
		crypto_dev_id = -1;
	}
	rte_mempool_free(sess_pool);
	sess_pool = NULL;
	rte_hash_free(sa_in_hash);
	sa_in_hash = NULL;
}

static struct module ipsec_module = {
	.name = "ipsec",
	.depends_on = "rcu",
	.init = ipsec_init,
	.fini = ipsec_fini,
};

RTE_INIT(ipsec_constructor) {
	module_register(&ipsec_module);
	iface_type_register(&iface_type_ipsec);
	api_handler(GR_IPSEC_SPI_ALLOC, api_spi_alloc);
	api_handler(GR_IPSEC_SA_ADD, api_sa_add);
	api_handler(GR_IPSEC_SA_DEL, api_sa_del);
	api_handler(GR_IPSEC_SA_GET, api_sa_get);
	api_handler(GR_IPSEC_SA_LIST, api_sa_list);
	api_handler(GR_IPSEC_SA_FLUSH, api_sa_flush);
}
