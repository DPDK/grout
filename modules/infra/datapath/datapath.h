// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023 Robin Jarry

#pragma once

#include "graph.h"

#include <gr_assert.h>
#include <gr_infra.h>

#include <rte_cycles.h>
#include <rte_lcore.h>

#include <stdint.h>

void *gr_datapath_loop(void *priv);

struct rate_limit_ctx {
	uint64_t last_refill;
	uint16_t tokens;
};

// Token buckets, one set per worker. Allocated by the graph module.
extern struct rate_limits {
	struct __rte_cache_aligned {
		struct rate_limit_ctx buckets[GR_RATE_LIMIT_COUNT];
	} lcores[RTE_MAX_LCORE];
} *rate_limits;

// Draw at most nb_pkts tokens from a bucket and return how many were granted. A caller that asks
// for a whole vector gets the head of it through and must reject the remainder itself.
static inline uint16_t rate_limit_grant_bucket(
	struct rate_limit_ctx *ctx,
	const uint16_t max_rate,
	const uint16_t nb_pkts,
	const uint64_t now,
	const uint64_t hz
) {
	uint64_t elapsed, add;
	uint16_t granted;

	gr_debug_assert(ctx != NULL);

	if (max_rate == 0)
		return nb_pkts;

	elapsed = now - ctx->last_refill;
	if (elapsed >= hz) {
		// The bucket is full after a second.
		ctx->tokens = max_rate;
		ctx->last_refill = now;
	} else if ((add = elapsed * max_rate / hz) > 0) {
		ctx->tokens = RTE_MIN(ctx->tokens + add, (uint64_t)max_rate);
		// Only credit the ticks that produced whole tokens.
		ctx->last_refill += add * hz / max_rate;
	}

	granted = RTE_MIN(ctx->tokens, nb_pkts);
	ctx->tokens -= granted;

	return granted;
}

// Draw at most nb_pkts tokens from a rate limit class of the current worker. The clock is read by
// the caller, once per vector, when several classes are charged in the same loop.
static inline uint16_t rate_limit_grant(
	const gr_rate_limit_t id,
	const uint16_t nb_pkts,
	const uint64_t now,
	const uint64_t hz
) {
	const uint16_t max_rate = graph_conf.rates[id];

	gr_debug_assert(id < GR_RATE_LIMIT_COUNT);

	// Keep the buckets untouched when the class is not limited.
	if (max_rate == 0)
		return nb_pkts;

	gr_debug_assert(rte_lcore_id() < RTE_MAX_LCORE);

	return rate_limit_grant_bucket(
		&rate_limits->lcores[rte_lcore_id()].buckets[id], max_rate, nb_pkts, now, hz
	);
}

// Draw a single token from a rate limit class of the current worker.
static inline bool rate_limited(const gr_rate_limit_t id, const uint64_t now, const uint64_t hz) {
	return rate_limit_grant(id, 1, now, hz) == 0;
}
