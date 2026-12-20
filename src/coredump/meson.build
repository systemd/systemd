# SPDX-License-Identifier: LGPL-2.1-or-later

if conf.get('ENABLE_COREDUMP') != 1
        subdir_done()
endif

systemd_coredump_sources = files(
        'coredump.c',
        'coredump-backtrace.c',
        'coredump-bpf.c',
        'coredump-config.c',
        'coredump-context.c',
        'coredump-kernel-helper.c',
        'coredump-manager.c',
        'coredump-receive.c',
        'coredump-send.c',
        'coredump-submit.c',
        'coredump-worker.c',
)
systemd_coredump_export_sources = files(
        'coredump-vacuum.c',
)
coredumpctl_sources = files(
        'coredumpctl.c',
        'coredumpctl-core.c',
        'coredumpctl-debugger.c',
        'coredumpctl-info.c',
        'coredumpctl-journal.c',
        'coredumpctl-list.c',
        'coredumpctl-util.c',
)

coredump_gperf_c = custom_target(
        input : 'coredump-gperf.gperf',
        output : 'coredump-gperf.c',
        command : [gperf_cmdline, '@INPUT@', '--output-file', '@OUTPUT@'])

generated_sources += coredump_gperf_c
systemd_coredump_sources += coredump_gperf_c

common_dependencies = [
        liblz4_cflags,
        libxz_cflags,
        libzstd_cflags,
]

executables += [
        libexec_template + {
                'name' : 'systemd-coredump',
                'sources' : systemd_coredump_sources,
                'export' : systemd_coredump_export_sources,
                'link_with' : [libshared],
                'dependencies' : [
                        common_dependencies,
                        libacl_cflags,
                        libbpf_cflags,
                ],
                'bpf_programs' : ['coredump'],
        },
        executable_template + {
                'name' : 'coredumpctl',
                'sources' : coredumpctl_sources,
                'link_with' : [libshared],
                'dependencies' : common_dependencies,
        },
        test_template + {
                'sources' : files('test-coredump-vacuum.c'),
                'import' : ['systemd-coredump'],
                'type' : 'manual',
        },
        test_template + {
                'sources' : files('test-coredump-worker.c', 'coredump-worker.c', 'coredump-context.c'),
        },
]

if install_sysconfdir_samples
        install_data('coredump.conf',
                     install_dir : pkgconfigfiledir)
endif
