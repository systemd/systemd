# SPDX-License-Identifier: LGPL-2.1-or-later

simple_fuzzers += files(
        'fuzz-bootspec.c',
        'fuzz-bus-label.c',
        'fuzz-calendarspec.c',
        'fuzz-catalog.c',
        'fuzz-env-file.c',
        'fuzz-hostname-setup.c',
        'fuzz-json.c',
        'fuzz-time-util.c',
        'fuzz-udev-database.c',
        'fuzz-user-record.c',
        'fuzz-varlink.c',
        'fuzz-varlink-idl.c',
)

executables += [
        fuzz_template + {
                'sources' : files(
                        '../libsystemd/sd-journal/fuzz-journal-file.c',
                        'fuzz-network.c',
                ),
        },
        fuzz_template + {
                'sources' : files('fuzz-pe-binary.c'),
                'dependencies' : libopenssl_cflags,
        },
]

# The following fuzzers do not work on oss-fuzz. See #11018.
if not want_ossfuzz
        simple_fuzzers += files('fuzz-compress.c')
        simple_fuzzers += files('fuzz-decompress.c')
endif
