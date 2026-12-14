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

// Evaluate nothing at runtime but keep expr type checked, and keep the variables
// it references flagged as used so that disabled assertions do not cause
// -Wunused-variable nor -Wunused-but-set-variable.
#define __gr_assert_nop(expr) ((void)sizeof((expr) ? 1 : 0))

// Abort unless expr is true. Compiled in unless built with -Dasserts=disabled.
// NDEBUG has no effect: distro release builds keep these checks.
#if GROUT_ASSERTS
#define gr_assert(expr) __gr_assert(expr, #expr)
#else
#define gr_assert(expr) __gr_assert_nop(expr)
#endif

// Same as gr_assert() but for hot paths (e.g. per-packet datapath code) where
// the check itself is too expensive to always pay for. Only compiled in when
// built with -Dasserts=debug, which is the default for local builds only.
#if GROUT_DEBUG_ASSERTS
#define gr_debug_assert(expr) __gr_assert(expr, #expr)
#else
#define gr_debug_assert(expr) __gr_assert_nop(expr)
#endif
