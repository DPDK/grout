// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Thilak Raj Surendra Babu

#pragma once

#include <gr_api.h>
#include <gr_bitops.h>
#include <gr_infra.h>

// IPsec ESP tunnel interfaces.
//
// A GR_IFACE_TYPE_IPSEC interface is a route-based tunnel. Security
// associations (SAs) are bound to an interface by its if_id, like the
// "if_id_in" and "if_id_out" of strongSwan connections and Linux XFRM
// interfaces.
//
// NB: IPsec interfaces are managed using GR_IFACE_* messages from gr_infra.h

// IPsec interface reconfiguration attributes.
#define GR_IPSEC_SET_IF_ID GR_BIT64(32) // Update the interface ID.

// Configuration information for GR_IFACE_TYPE_IPSEC interfaces.
// Used with GR_IFACE_ADD and GR_IFACE_SET from gr_infra.h.
struct gr_iface_info_ipsec {
	uint32_t if_id; // Non-zero ID that binds SAs to this interface.
};
