// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Thilak Raj Surendra Babu

#pragma once

#include <gr_api.h>
#include <gr_bitops.h>
#include <gr_clock.h>
#include <gr_infra.h>
#include <gr_macro.h>
#include <gr_net_types.h>

// IPsec ESP tunnel interfaces and security associations (SAs).
//
// A GR_IFACE_TYPE_IPSEC interface is a route-based tunnel: packets routed to
// it are encrypted with its current outbound SA, and packets decrypted with
// one of its inbound SAs are received on it. SAs are bound to an interface by
// its if_id, like the "if_id_in" and "if_id_out" of strongSwan connections and
// Linux XFRM interfaces. They are installed through the API, by an IKE
// daemon, or manually with grcli.
//
// Only ESP in tunnel mode with AES-GCM (16 byte ICV) is supported. Each SA
// carries a single inner address family: IPv4 and IPv6 traffic over the same
// interface need separate SAs. Only IPv4 tunnel endpoints are supported.
//
// NB: IPsec interfaces are managed using GR_IFACE_* messages from gr_infra.h

#define GR_IPSEC_MODULE 0xe5e5

// IPsec interface reconfiguration attributes.
#define GR_IPSEC_SET_IF_ID GR_BIT64(32) // Update the interface ID.

// Configuration information for GR_IFACE_TYPE_IPSEC interfaces.
// Used with GR_IFACE_ADD and GR_IFACE_SET from gr_infra.h.
struct gr_iface_info_ipsec {
	uint32_t if_id; // Non-zero ID that binds SAs to this interface.
};

// Security associations //////////////////////////////////////////////////////

typedef enum : uint8_t {
	GR_IPSEC_DIR_IN = 1,
	GR_IPSEC_DIR_OUT,
} gr_ipsec_dir_t;

static inline const char *gr_ipsec_dir_name(gr_ipsec_dir_t dir) {
	switch (dir) {
	case GR_IPSEC_DIR_IN:
		return "in";
	case GR_IPSEC_DIR_OUT:
		return "out";
	}
	return "?";
}

typedef enum : uint8_t {
	GR_IPSEC_ALG_AES_GCM_16 = 1, // AES-GCM with a 16 byte ICV (RFC 4106).
} gr_ipsec_alg_t;

static inline const char *gr_ipsec_alg_name(gr_ipsec_alg_t alg) {
	switch (alg) {
	case GR_IPSEC_ALG_AES_GCM_16:
		return "aes-gcm-16";
	}
	return "?";
}

typedef enum : uint8_t {
	GR_IPSEC_SA_F_ESN = GR_BIT8(0), // Extended (64 bit) sequence numbers.
	GR_IPSEC_SA_F_ENCAP = GR_BIT8(1), // ESP in UDP (RFC 3948). Not supported yet.
} gr_ipsec_sa_flags_t;

// AES-256 key followed by the 4 byte salt (RFC 4106).
#define GR_IPSEC_KEY_MAX_LEN (32 + 4)
#define GR_IPSEC_REPLAY_WINDOW_MAX 4096

// Security association parameters, without the key.
//
// An SA is identified by its SPI and its destination address. Inbound SAs
// are also looked up by their SPI alone, which grout chooses with
// GR_IPSEC_SPI_ALLOC, so it must be unique among inbound SAs.
struct gr_ipsec_sa {
	uint32_t spi; // Host byte order.
	uint32_t if_id; // Interface ID (see gr_iface_info_ipsec).
	gr_ipsec_dir_t dir;
	gr_ipsec_alg_t alg;
	gr_ipsec_sa_flags_t flags;
	addr_family_t inner_af; // Address family of the protected traffic.
	struct l3_addr src; // Outer source address (local for outbound SAs).
	struct l3_addr dst; // Outer destination address (local for inbound SAs).
	uint16_t replay_window; // Inbound only, in packets. 0 = disabled.
	uint16_t encap_sport; // Reserved for GR_IPSEC_SA_F_ENCAP, must be 0.
	uint16_t encap_dport; // Reserved for GR_IPSEC_SA_F_ENCAP, must be 0.
};

// Security association statistics.
struct gr_ipsec_sa_stats {
	uint64_t packets; // Encrypted (outbound) or decrypted (inbound).
	uint64_t bytes; // Of the inner packets.
	uint64_t errors; // Encryption or decryption, replay and integrity failures.
	// Time since the SA last encrypted or decrypted a packet, -1 if it
	// never did. An IKE daemon needs it for dead peer detection and
	// inactivity timeouts.
	gr_clock_ns_t idle;
};

// Security association, as reported by GR_IPSEC_SA_GET and GR_IPSEC_SA_LIST.
struct gr_ipsec_sa_info {
	struct gr_ipsec_sa sa;
	uint16_t iface_id; // Interface that the SA is bound to.
	bool active; // Outbound only: SA in use for its interface and inner family.
	gr_clock_ns_t added; // Installation time (gr_clock_ns() monotonic clock).
	struct gr_ipsec_sa_stats stats;
};

enum gr_ipsec_requests : uint32_t {
	GR_IPSEC_SPI_ALLOC = GR_MSG_TYPE(GR_IPSEC_MODULE, 0x0001),
	GR_IPSEC_SA_ADD,
	GR_IPSEC_SA_DEL,
	GR_IPSEC_SA_GET,
	GR_IPSEC_SA_LIST,
	GR_IPSEC_SA_FLUSH,
};

// Allocate a random SPI for an inbound SA, unused by any inbound SA.
struct gr_ipsec_spi_alloc_resp {
	uint32_t spi; // Host byte order.
};

GR_REQ(GR_IPSEC_SPI_ALLOC, struct gr_empty, struct gr_ipsec_spi_alloc_resp);

// Install a security association.
//
// A new outbound SA becomes the active one for its interface and inner
// family, atomically replacing the previous one, which stays installed until
// it is deleted. This allows rekeying without dropping traffic.
//
// WARNING: never install an outbound SA with a key that was already used, even
// after deleting the SA or restarting grout. Sequence numbers restart from 1,
// and AES-GCM derives its nonces from them: repeating a nonce with the same key
// reveals plaintext and allows forging packets. RFC 4106 requires automated key
// management, such as IKE, for this reason. Use manual keys for testing only.
struct gr_ipsec_sa_add_req {
	struct gr_ipsec_sa sa;
	uint8_t key_len; // AES key length (16, 24 or 32) plus 4 for the salt.
	uint8_t key[GR_IPSEC_KEY_MAX_LEN];
};

GR_REQ(GR_IPSEC_SA_ADD, struct gr_ipsec_sa_add_req, struct gr_empty);

// Identifies a security association.
struct gr_ipsec_sa_key {
	uint32_t spi; // Host byte order.
	struct l3_addr dst;
};

// Delete a security association.
//
// If it was the active outbound SA, the most recently installed outbound SA
// of the same interface and inner family, if any, becomes active.
struct gr_ipsec_sa_del_req {
	struct gr_ipsec_sa_key key;
};

GR_REQ(GR_IPSEC_SA_DEL, struct gr_ipsec_sa_del_req, struct gr_empty);

// Get one security association and its statistics.
struct gr_ipsec_sa_get_req {
	struct gr_ipsec_sa_key key;
};

GR_REQ(GR_IPSEC_SA_GET, struct gr_ipsec_sa_get_req, struct gr_ipsec_sa_info);

// List security associations.
struct gr_ipsec_sa_list_req {
	uint32_t if_id; // 0 for all interfaces.
};

GR_REQ_STREAM(GR_IPSEC_SA_LIST, struct gr_ipsec_sa_list_req, struct gr_ipsec_sa_info);

// Delete all security associations.
GR_REQ(GR_IPSEC_SA_FLUSH, struct gr_empty, struct gr_empty);
