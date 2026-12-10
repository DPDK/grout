// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Robin Jarry

#include "_cmocka.h"

#undef NDEBUG

#include <gr_assert.h>

#include <signal.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static void success(void **) {
	int x = 1;
	gr_assert(x == 1);
}

static void failure(void **) {
	int fds[2], status;
	char buf[16384];
	size_t len = 0;
	ssize_t n;
	pid_t pid;

	assert_int_equal(pipe(fds), 0);
	pid = fork();
	assert_int_not_equal(pid, -1);

	if (pid == 0) {
		struct rlimit nocore = {0, 0};
		void *p = NULL;
		// cmocka catches SIGABRT, restore default behavior
		signal(SIGABRT, SIG_DFL);
		setrlimit(RLIMIT_CORE, &nocore);
		dup2(fds[1], STDERR_FILENO);
		gr_assert(p != NULL);
		_exit(0);
	}

	close(fds[1]);
	while ((n = read(fds[0], buf + len, sizeof(buf) - 1 - len)) > 0)
		len += n;
	buf[len] = '\0';
	close(fds[0]);

	assert_int_equal(waitpid(pid, &status, 0), pid);
	assert_true(WIFSIGNALED(status));
	assert_int_equal(WTERMSIG(status), SIGABRT);
	assert_non_null(strstr(buf, ": failure: assertion 'p != NULL' failed\n"));
	// at least one stack frame (the space before "[0x" varies by glibc version)
	assert_non_null(strstr(buf, "[0x"));
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(success),
		cmocka_unit_test(failure),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
