# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023 Robin Jarry

project(
  'grout',
  'c',
  version: run_command(
    'sh', '-c', 'echo ${GROUT_VERSION:-$(git describe --long --abbrev=8 --dirty 2>/dev/null || echo v0.20.1)}',
    check: false,
    capture: true,
  ).stdout().strip(),
  license: 'BSD-3-Clause AND GPL-2.0-or-later',
  meson_version: '>= 0.63.0',
  default_options: [
    'buildtype=release',
    'c_std=gnu2x',
    'werror=false',
    'warning_level=1',
  ],
)

# C flags that affect preprocessing and struct layout.
# Reused in devtools/check_api.sh for ABI compatibility check.
project_c_flags = [
  '-DALLOW_EXPERIMENTAL_API',
  '-D_GNU_SOURCE',
  '-fms-extensions',
  '-Wno-microsoft',
]
foreach arg : project_c_flags
  add_project_arguments(arg, language: 'c')
endforeach

# additional project C flags (keep alpha sorted)
add_project_arguments('-Wmissing-prototypes', language: 'c')
add_project_arguments('-Wstrict-aliasing', language: 'c')
add_project_arguments('-Wundef', language: 'c')
add_project_arguments('-fstrict-aliasing', language: 'c')

asserts = get_option('asserts')
add_project_arguments('-DGROUT_ASSERTS=@0@'.format((asserts != 'disabled').to_int()), language: 'c')
add_project_arguments('-DGROUT_DEBUG_ASSERTS=@0@'.format((asserts == 'debug').to_int()), language: 'c')

# optional project C flags (keep alpha sorted)
optional_c_args = [
  '-Wcalloc-transposed-args',
  '-Wmissing-variable-declarations',
  '-Wno-format-truncation',
]
compiler = meson.get_compiler('c')
foreach arg : optional_c_args
  if compiler.has_argument(arg)
    add_project_arguments(arg, language: 'c')
  endif
endforeach

if not compiler.compiles('''
  #include <stdint.h>
  enum foo : uint16_t { X = 0, A = 2, B = 8 };
  int main(void) { return X; }
  ''', name: 'C23 enum underlying types')
  error(compiler.get_id(), compiler.version(), 'does not support C23 enum underlying types')
endif

if not compiler.compiles('''
  #define FOO(x, ...) (x __VA_OPT__(,) __VA_ARGS__)
  int main(void) { return FOO(0); }
  ''', name: 'C23 __VA_OPT__ macro')
  error(compiler.get_id(), compiler.version(), 'does not support C23 __VA_OPT__ macro')
endif

dpdk_drivers = [
  'bus/auxiliary',
  'common/mlx5',
  'net/bnxt',
  'net/e1000',
  'net/i40e',
  'net/iavf',
  'net/ice',
  'net/ixgbe',
  'net/mlx5',
  'net/null',
  'net/r8169',
  'net/tap',
  'net/vhost',
  'net/virtio',
  'net/vmxnet3',
]
# The aesni_gcm driver, for IPsec, needs libIPSec_MB 1.4 or later. DPDK
# fails instead of skipping an explicitly requested driver that it cannot
# build: only request it when the library is usable.
ipsec_mb_dep = compiler.find_library('IPSec_MB', required: false)
if ipsec_mb_dep.found() and compiler.has_header('intel-ipsec-mb.h')
  ipsec_mb_ver = compiler.get_define('IMB_VERSION_STR', prefix: '#include <intel-ipsec-mb.h>')
  ipsec_mb_ver = ipsec_mb_ver.split('"')
  if ipsec_mb_ver.length() == 3 and ipsec_mb_ver[1].version_compare('>=1.4.0')
    dpdk_drivers += 'crypto/ipsec_mb'
  endif
endif
dpdk_libs = [
  'bpf',
  'cryptodev',
  'dmadev',
  'fib',
  'graph',
  'gso',
  'hash',
  'ip_frag',
  'ipsec',
  'pcapng',
  'rib',
  'security',
  'vhost',
]
dpdk_dep = dependency(
  'libdpdk',
  version : '>= 25.11',
  fallback: ['dpdk-' + get_option('dpdk_version'), 'dpdk_dep'],
  default_options: [
    'c_std=c11',
    'werror=false',
    'tests=false',
    'enable_drivers=' + ','.join(dpdk_drivers),
    'enable_libs=' + ','.join(dpdk_libs),
    'disable_apps=*',
    'enable_docs=false',
    'developer_mode=disabled',
    'cpu_instruction_set=' + get_option('dpdk_cpu'),
    'platform=' + (get_option('dpdk_cpu') == 'generic' ? 'generic' : 'native'),
  ],
  static: true,
)

ev_core_dep = dependency('libevent_core')
ev_extra_dep = dependency('libevent_extra')
ev_thread_dep = dependency('libevent_pthreads')
mnl_dep = dependency('libmnl')
numa_dep = dependency('numa')
pcap_dep = dependency('libpcap')
ecoli_dep = dependency(
  'libecoli',
  version: '>= 0.10.0',
  fallback: ['ecoli', 'libecoli_dep'],
  default_options: [
    'doc=disabled',
    'editline=enabled',
    'examples=disabled',
    'tests=disabled',
    'yaml=disabled',
  ]
)

grout_cflags = []
if dpdk_dep.type_name() == 'internal'
  # subproject: the patch is applied, function is always available
  grout_cflags += ['-DHAVE_RTE_FIB_TBL8_GET_STATS']
elif compiler.has_function(
  'rte_fib_tbl8_get_stats',
  prefix: '#include <rte_fib.h>',
  dependencies: [dpdk_dep],
)
  grout_cflags += ['-DHAVE_RTE_FIB_TBL8_GET_STATS']
endif

# rte_pci_dump() lives in the bus/pci driver library. When DPDK is linked
# statically, driver libraries are pulled in via libdpdk.pc Libs.private and the
# symbol is available. When DPDK is linked dynamically, driver libraries are not
# listed in the .pc files (they are meant to be loaded at runtime), so the symbol
# must be resolved by explicitly linking against librte_bus_pci.
dpdk_bus_pci_dep = dependency('', required: false)
if dpdk_dep.type_name() != 'internal' and not compiler.has_function(
  'rte_pci_dump',
  prefix: '#include <rte_bus_pci.h>',
  dependencies: [dpdk_dep],
)
  dpdk_bus_pci_dep = compiler.find_library(
    'rte_bus_pci',
    dirs: [dpdk_dep.get_variable(pkgconfig: 'libdir')],
    required: false,
  )
endif

# glibc >= 2.41 provides struct sched_attr and the sched_setattr() wrapper.
if compiler.has_header_symbol('sched.h', 'sched_setattr', args: '-D_GNU_SOURCE')
  grout_cflags += ['-DHAVE_SCHED_SETATTR']
endif

src = []
inc = []

api_inc = []
api_headers = []

common_inc = []

cli_src = []
cli_inc = []
cli_cflags = []

tests = []

subdir('common')
subdir('main')
subdir('modules')
subdir('cli')
subdir('api')
subdir('frr')

fs = import('fs')
abidiff = find_program('abidiff', native: true, required: false)
git = find_program('git', native: true, required: false)
if abidiff.found() and git.found() and fs.is_dir('.git')
  custom_target(
    'api_check',
    output: '.api_check.stamp',
    command: [
      files('devtools/check_api.sh'),
      '-d', abidiff,
      '-o', '@OUTPUT@',
      '-s', meson.project_source_root(),
      '-c', ' '.join(compiler.cmd_array() + ['-std=' + get_option('c_std')] + project_c_flags),
      api_headers,
    ],
    depend_files: api_headers,
    build_by_default: true,
  )
endif

grout_exe = executable(
  'grout', src,
  include_directories: inc + api_inc,
  dependencies: [dpdk_dep, dpdk_bus_pci_dep, ev_core_dep, ev_extra_dep, ev_thread_dep, mnl_dep, numa_dep, pcap_dep],
  c_args: ['-D__GROUT_MAIN__'] + grout_cflags,
  install: true,
)

grcli_exe = executable(
  'grcli', cli_src + grout_header,
  include_directories: cli_inc + api_inc,
  dependencies: [ecoli_dep, pcap_dep],
  c_args: cli_cflags + grout_cflags,
  install: true,
)

executable(
  'fib_inject', files('smoke/fib_inject.c') + grout_header,
  include_directories: api_inc + common_inc,
  install: false,
)

executable(
  'ping_perf', files('smoke/ping_perf.c') + grout_header,
  include_directories: api_inc,
  install: false,
)

# docs/ must come after grcli_exe since man pages are generated using grcli --man
subdir('docs')

install_headers(api_headers, subdir: 'grout')
pkg = import('pkgconfig')
pkg.generate(
  name: 'grout',
  description: 'grout API headers',
  subdirs: ['grout'],
  install_dir: get_option('datadir') / 'pkgconfig',
)

cmocka_dep = dependency('cmocka', required: get_option('tests'))
if cmocka_dep.found()
  foreach t : tests
    name = fs.replace_suffix(t['sources'].get(0), '').underscorify()
    t += {
      'sources': t['sources'] + assert_src + files('common/string.c'),
      'include_directories': inc + api_inc,
      'c_args': ['-D__GROUT_MAIN__', '-D__GROUT_UNIT_TEST__'],
      'link_args': t['link_args'],
      'dependencies': [dpdk_dep, ev_core_dep, ev_thread_dep, numa_dep, ecoli_dep, cmocka_dep],
    }
    test(name, executable(name, kwargs: t), suite: 'unit')
  endforeach
endif
