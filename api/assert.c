// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Robin Jarry

#include <gr_assert.h>
#include <gr_macro.h>

#include <execinfo.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

#define BACKTRACE_SIZE 128

#define IOV_STR(s) {.iov_base = (void *)(s), .iov_len = strlen(s)}

// The first call to backtrace() loads libgcc_s, which allocates memory.
// Do it early so that gr_assert_fail() works with a corrupted heap.
static void __attribute__((constructor)) assert_init(void) {
	void *frame;
	backtrace(&frame, 1);
}

// Only use functions that do not allocate memory: this may be called with
// a corrupted heap.
void gr_assert_fail(const char *expr, const char *file, unsigned line, const char *func) {
	void *frames[BACKTRACE_SIZE];
	char buf[16];
	char *num;
	int n;

	num = &buf[sizeof(buf) - 1];
	*num = '\0';
	do {
		*--num = '0' + line % 10;
		line /= 10;
	} while (line != 0 && num > buf);

	struct iovec iov[] = {
		IOV_STR(file),
		IOV_STR(":"),
		IOV_STR(num),
		IOV_STR(": "),
		IOV_STR(func),
		IOV_STR(": assertion '"),
		IOV_STR(expr),
		IOV_STR("' failed\n"),
	};
	if (writev(STDERR_FILENO, iov, ARRAY_DIM(iov)) < 0)
		abort(); // cannot even write to stderr, bail out

	n = backtrace(frames, ARRAY_DIM(frames));
	backtrace_symbols_fd(frames, n, STDERR_FILENO);

	abort();
}
