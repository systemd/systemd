# SPDX-License-Identifier: LGPL-2.1-or-later

if conf.get('ENABLE_VMSPAWN') != 1
        subdir_done()
endif

vmspawn_sources = files(
        'vmspawn.c',
        'vmspawn-bind-volume.c',
        'vmspawn-qmp.c',
        'vmspawn-varlink.c',
        'vmspawn-scope.c',
        'vmspawn-userns.c',
)
vmspawn_export_sources = files(
        'vmspawn-mount.c',
        'vmspawn-util.c',
        'vmspawn-qemu-config.c',
        'vmspawn-settings.c',
        'vmspawn-memory.c',
)

executables += [
        executable_template + {
                'name' : 'systemd-vmspawn',
                'sources' : vmspawn_sources,
                'export' : vmspawn_export_sources,
        },
        test_template + {
                'sources' : files('test-vmspawn-util.c'),
                'import' : ['systemd-vmspawn'],
        },
        test_template + {
                'sources' : files('test-vmspawn-mount.c'),
                'import' : ['systemd-vmspawn'],
        },
        test_template + {
                'sources' : files('test-vmspawn-qemu-config.c'),
                'import' : ['systemd-vmspawn'],
        },
        test_template + {
                'sources' : files('test-vmspawn-tables.c'),
                'import' : ['systemd-vmspawn'],
        },
        test_template + {
                'sources' : files('test-vmspawn-memory.c'),
                'import' : ['systemd-vmspawn'],
        },
]
