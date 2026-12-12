# SPDX-License-Identifier: LGPL-2.1-or-later

# Build-time-only tool exposing the compiled-in Varlink IDL interfaces, so documentation
# and other machine-readable artifacts can be generated hermetically from them.
#
# The interface definitions record themselves in the SYSTEMD_VARLINK_INTERFACES linker
# section, so the tool compiles them in itself instead of consulting a generated list.

varlink_introspect_interface_sources = files(
        'varlink-introspect-interfaces.c',
        'varlink-introspect.c',
)
test_varlink_introspect_sources = files(
        'varlink-introspect-interfaces.c',
        'test-varlink-introspect.c',
)

# The definitions themselves, as compiled into libshared and libsystemd.
varlink_introspect_definitions = sd_varlink_idl_interface_sources + varlink_idl_interface_sources

executables += [
        executable_template + {
                'name' : 'systemd-varlink-introspect',
                'sources' : varlink_introspect_interface_sources + varlink_introspect_definitions,
                'install' : 'no',
        },
        test_template + {
                'name' : 'test-varlink-introspect',
                'sources' : test_varlink_introspect_sources + varlink_introspect_definitions,
        },
]
