# SPDX-License-Identifier: LGPL-2.1-or-later

executables += [
        libexec_template + {
                'name' : 'systemd-storagetm',
                'conditions' : [
                        'ENABLE_STORAGETM',
                ],
                'sources' : files(
                        'storagetm.c',
                        'storagetm-http.c',
                        'storagetm-nvme.c',
                        'storagetm-nvme-tls.c',
                        'storagetm-pin.c',
                ),
                'export' : files(
                        'storagetm-nvme.c',
                        'storagetm-nvme-tls.c',
                        'storagetm-pin.c',
                ),
                'dependencies' : [
                        libmicrohttpd_cflags,
                        libopenssl_cflags,
                ],
        },
        test_template + {
                'sources' : files('test-storagetm-nvme-tls.c'),
                'import' : ['systemd-storagetm'],
                'conditions' : ['ENABLE_STORAGETM'],
                'dependencies' : libopenssl_cflags,
        },
        test_template + {
                'sources' : files('test-storagetm-nvme.c'),
                'import' : ['systemd-storagetm'],
                'conditions' : ['ENABLE_STORAGETM'],
        },
        test_template + {
                'sources' : files('test-storagetm-pin.c'),
                'import' : ['systemd-storagetm'],
                'conditions' : ['ENABLE_STORAGETM'],
        },
]
