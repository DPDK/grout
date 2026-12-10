// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Robin Jarry

#pragma once

// Print the failed assertion and a full stack trace on stderr, then abort().
// The stack trace is printed regardless of the core dump size limit.
void gr_assert_fail(const char *expr, const char *file, unsigned line, const char *func)
	__attribute__((noreturn, cold));

#define __gr_assert(expr, str)                                                                     \
	(__builtin_expect(!!(expr), 1) ?                                                           \
		 (void)0 :                                                                         \
		 gr_assert_fail(str, __FILE__, __LINE__, __func__))

#define __gr_assert_nop(expr) ((void)sizeof((expr) ? 1 : 0))

// Same as assert(): compiled out when NDEBUG is defined.
#ifdef NDEBUG
#define gr_assert(expr) __gr_assert_nop(expr)
#else
#define gr_assert(expr) __gr_assert(expr, #expr)
#endif

// For hot paths (e.g. per-packet datapath code): only compiled in when built
// with -Dhot_asserts=true. Not affected by NDEBUG.
#ifdef GR_HOT_ASSERTS
#define gr_hot_assert(expr) __gr_assert(expr, #expr)
#else
#define gr_hot_assert(expr) __gr_assert_nop(expr)
#endif
