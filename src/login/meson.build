# SPDX-License-Identifier: LGPL-2.1-or-later

if conf.get('ENABLE_LOGIND') != 1
        subdir_done()
endif

systemd_logind_sources = files(
        'logind.c',
)
systemd_logind_export_sources = files(
        'logind-action.c',
        'logind-brightness.c',
        'logind-button.c',
        'logind-core.c',
        'logind-counters.c',
        'logind-dbus.c',
        'logind-device.c',
        'logind-inhibit.c',
        'logind-metrics.c',
        'logind-polkit.c',
        'logind-seat-dbus.c',
        'logind-seat.c',
        'logind-session-dbus.c',
        'logind-session-device.c',
        'logind-session.c',
        'logind-shutdown.c',
        'logind-user-dbus.c',
        'logind-user.c',
        'logind-utmp.c',
        'logind-varlink.c',
        'logind-wall.c',
)

logind_gperf_c = custom_target(
        input : 'logind-gperf.gperf',
        output : 'logind-gperf.c',
        command : [gperf_cmdline, '@INPUT@', '--output-file', '@OUTPUT@'])

generated_sources += logind_gperf_c
systemd_logind_export_sources += [logind_gperf_c]

loginctl_sources = files(
        'loginctl.c',
        'sysfs-show.c',
)

executables += [
        libexec_template + {
                'name' : 'systemd-logind',
                'dbus' : true,
                'sources' : systemd_logind_sources,
                'export' : systemd_logind_export_sources,
                'dependencies' : [
                        libacl_cflags,
                ],
        },
        executable_template + {
                'name' : 'loginctl',
                'sources' : loginctl_sources,
                'dependencies' : [
                        liblz4_cflags,
                        libxz_cflags,
                        libzstd_cflags,
                ],
        },
        executable_template + {
                'name' : 'systemd-inhibit',
                'sources' : files('inhibit.c'),
        },
        libexec_template + {
                'name' : 'systemd-user-runtime-dir',
                'sources' : files('user-runtime-dir.c'),
        },
        test_template + {
                'sources' : files('test-inhibit.c'),
                'type' : 'manual',
        },
        test_template + {
                'sources' : files('test-logind-dock.c'),
                'import' : ['systemd-logind'],
        },
        test_template + {
                'sources' : files('test-logind-idle.c'),
                'import' : ['systemd-logind'],
        },
        test_template + {
                'sources' : files('test-login-tables.c'),
                'import' : ['systemd-logind'],
        },
        test_template + {
                'sources' : files('test-session-properties.c'),
                'type' : 'manual',
        },
]

simple_tests += files(
        'test-login-shared.c'
)

modules += [
        pam_template + {
                'name' : 'pam_systemd',
                'conditions' : ['HAVE_PAM'],
                'sources' : files('pam_systemd.c'),
                'version-script' : 'src/login/pam_systemd.sym',
        },
        pam_template + {
                'name' : 'pam_systemd_loadkey',
                'conditions' : ['HAVE_PAM'],
                'sources' : files('pam_systemd_loadkey.c'),
                'version-script' : 'src/login/pam_systemd_loadkey.sym',
        },
]

custom_target(
        input : 'logind.conf.in',
        output : 'logind.conf',
        command : [jinja2_cmdline, '@INPUT@', '@OUTPUT@'],
        install : install_sysconfdir_samples,
        install_dir : pkgconfigfiledir)

custom_target(
        input : 'systemd-user.in',
        output : 'systemd-user',
        command : [jinja2_cmdline, '@INPUT@', '@OUTPUT@'],
        install : pamconfdir != 'no',
        install_dir : pamconfdir)

install_data(
        'org.freedesktop.login1.conf',
        install_dir : dbuspolicydir)
install_data(
        'org.freedesktop.login1.service',
        install_dir : dbussystemservicedir)
install_data(
        'org.freedesktop.login1.policy',
        install_dir : polkitpolicydir)
install_data(
        '10-systemd-logind-root-ignore-inhibitors.rules.example',
        install_dir : polkitrulesdir)
