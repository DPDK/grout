# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Robin Jarry

# gr_assert_fail() is only referenced when assertions are compiled in. Leaving
# assert.c out otherwise also avoids running its backtrace() constructor for
# nothing. Reused by the unit test targets in ../meson.build.
assert_src = asserts == 'disabled' ? [] : files('assert.c')

common_src = assert_src + files(
  'printf.c',
  'string.c',
)
src += common_src
cli_src += common_src

common_inc += include_directories('.')
inc += common_inc
cli_inc += common_inc

tests += [
  {
    'sources': files('printf_test.c', 'printf.c'),
    'link_args': [],
  },
  {
    'sources': files('string_test.c', 'string.c'),
    'link_args': [],
  },
]

if asserts != 'disabled'
  tests += {
    'sources': files('assert_test.c') + assert_src,
    'link_args': [],
  }
endif
