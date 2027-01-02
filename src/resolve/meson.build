# SPDX-License-Identifier: LGPL-2.1-or-later

if conf.get('ENABLE_RESOLVE') != 1
        subdir_done()
endif

systemd_resolved_sources = files(
        'resolved.c',
)
systemd_resolved_export_sources = files(
        'resolved-bus.c',
        'resolved-conf.c',
        'resolved-dns-browse-services.c',
        'resolved-dns-cache.c',
        'resolved-dns-delegate.c',
        'resolved-dns-delegate-bus.c',
        'resolved-dns-dnssec.c',
        'resolved-dns-query.c',
        'resolved-dns-scope.c',
        'resolved-dns-search-domain.c',
        'resolved-dns-server.c',
        'resolved-dns-stream.c',
        'resolved-dns-stub.c',
        'resolved-dns-synthesize.c',
        'resolved-dns-transaction.c',
        'resolved-dns-transport-dns.c',
        'resolved-dns-transport.c',
        'resolved-dns-trust-anchor.c',
        'resolved-dns-zone.c',
        'resolved-dnssd-bus.c',
        'resolved-dnssd.c',
        'resolved-etc-hosts.c',
        'resolved-hook.c',
        'resolved-link-bus.c',
        'resolved-link.c',
        'resolved-llmnr.c',
        'resolved-manager.c',
        'resolved-mdns.c',
        'resolved-resolv-conf.c',
        'resolved-socket-graveyard.c',
        'resolved-static-records.c',
        'resolved-util.c',
        'resolved-varlink.c',
)

############################################################

resolved_gperf_c = custom_target(
        input : 'resolved-gperf.gperf',
        output : 'resolved-gperf.c',
        command : [gperf_cmdline, '@INPUT@', '--output-file', '@OUTPUT@'])

resolved_dnssd_gperf_c = custom_target(
        input : 'resolved-dnssd-gperf.gperf',
        output : 'resolved-dnssd-gperf.c',
        command : [gperf_cmdline, '@INPUT@', '--output-file', '@OUTPUT@'])

resolved_dns_delegate_gperf_c = custom_target(
        input : 'resolved-dns-delegate-gperf.gperf',
        output : 'resolved-dns-delegate-gperf.c',
        command : [gperf_cmdline, '@INPUT@', '--output-file', '@OUTPUT@'])

generated_sources += [resolved_gperf_c, resolved_dnssd_gperf_c, resolved_dns_delegate_gperf_c]
systemd_resolved_export_sources += [resolved_gperf_c, resolved_dnssd_gperf_c, resolved_dns_delegate_gperf_c]

if conf.get('ENABLE_DNS_OVER_TLS') == 1
        systemd_resolved_export_sources += files(
                'resolved-dns-transport-dot.c',
                'resolved-dnstls.c',
        )
endif

resolve_common_template = {
        'dependencies' : [
                libidn2_cflags,
                libopenssl_cflags,
        ],
}

resolve_test_template = test_template + resolve_common_template + {'import' : ['systemd-resolved']}
resolve_fuzz_template = fuzz_template + resolve_common_template + {'import' : ['systemd-resolved']}

# The resolved fuzzers (see resolved-fuzz-util.h) drop what resolved sends (sendmsg(), wrapped as in
# test-dns-scope), add the sender's address to what it receives (recvmsg_safe_full()), and replace the
# libshared functions that would ask the kernel via netlink (local_addresses(), local_gateways(),
# local_outbounds(), in_addr_port_ifindex_name_from_string_auto()) and manager_write_resolv_conf(), which
# writes to /run/systemd/resolve/.
resolve_network_fuzz_template = fuzz_template + resolve_common_template + {
        'import' : ['systemd-resolved'],
        'link_args' : [
                '-Wl,--wrap=sendmsg',
                '-Wl,--wrap=__sendmsg64',
                '-Wl,--wrap=recvmsg_safe_full',
                '-Wl,--wrap=local_addresses',
                '-Wl,--wrap=local_gateways',
                '-Wl,--wrap=local_outbounds',
                '-Wl,--wrap=manager_write_resolv_conf',
                '-Wl,--wrap=in_addr_port_ifindex_name_from_string_auto',
        ],
}

executables += [
        libexec_template + resolve_common_template + {
                'name' : 'systemd-resolved',
                'dbus' : true,
                'sources' : systemd_resolved_sources,
                'export' : systemd_resolved_export_sources,
        },
        executable_template + resolve_common_template + {
                'name' : 'resolvectl',
                'sources' : files(
                        'resolvconf-compat.c',
                        'resolvectl.c',
                ),
                'import' : ['systemd-resolved'],
                'symlinks' : [
                        { 'name' : 'resolvconf', 'install_dir' : sbindir },
                        # for backwards compatibility after rename
                        { 'name' : 'systemd-resolve' },
                ],
        },
        resolve_test_template + {
                'sources' : files('test-resolve-tables.c'),
        },
        resolve_test_template + {
                'sources' : files('test-dns-answer.c'),
        },
        resolve_test_template + {
                'sources' : files('test-dns-browse-services.c'),
        },
        resolve_test_template + {
                'sources' : files('test-dns-cache.c'),
        },
        resolve_test_template + {
                'sources' : files('test-dns-packet.c'),
        },
        resolve_test_template + {
                'sources' : files('test-dns-packet-append.c'),
        },
        resolve_test_template + {
                'sources' : files('test-dns-packet-extract.c'),
        },
        resolve_test_template + {
                'sources' : files('test-dns-rr.c'),
        },
        resolve_test_template + {
                'sources' : files('test-dns-question.c'),
        },
        resolve_test_template + {
                'sources' : files('test-mdns-announce.c'),
        },
        resolve_test_template + {
                'sources' : files('test-resolved-dnssd.c'),
        },
        resolve_test_template + {
                'sources' : files('test-resolved-etc-hosts.c'),
        },
        resolve_test_template + {
                'sources' : files('test-resolved-manager.c'),
        },
        resolve_test_template + {
                'sources' : files('test-resolved-packet.c'),
        },
        resolve_test_template + {
                'sources' : files('test-dnssec.c'),
                'conditions' : ['HAVE_OPENSSL'],
        },
        resolve_test_template + {
                'sources' : files('test-dnssec-complex.c'),
                'type' : 'manual',
        },
        resolve_test_template + {
                'sources' : files('test-dnssec-crypto.c'),
                'conditions' : ['HAVE_OPENSSL'],
        },
        resolve_test_template + {
                'sources' : files('test-dnssec-mldsa.c'),
                'conditions' : ['HAVE_OPENSSL'],
        },
        resolve_test_template + {
                'sources' : files('test-dns-scope.c'),
                'link_args' : ['-Wl,--wrap=sendmsg', '-Wl,--wrap=__sendmsg64'],
        },
        resolve_test_template + {
                'sources' : files('test-dns-search-domain.c'),
        },
        resolve_test_template + {
                'sources' : files('test-dns-synthesize.c'),
        },
        resolve_test_template + {
                'sources' : files('test-dns-zone.c'),
        },
        resolve_test_template + {
                'sources' : files('test-resolved-link.c'),
        },
        resolve_test_template + {
                'sources' : files('test-resolved-transport.c'),
        },
        resolve_test_template + {
                'sources' : files('test-dns-query.c'),
        },
        resolve_test_template + {
                'sources' : files('test-dns-server.c'),
        },
        resolve_test_template + {
                'sources' : files('test-dns-stub.c'),
        },
        resolve_test_template + {
                'sources' : files('test-dns-transaction.c'),
                'conditions' : ['HAVE_OPENSSL'],
        },
        resolve_test_template + {
                'sources' : files('test-resolved-stream.c'),
        },
        resolve_test_template + {
                'sources' : files('test-resolved-dummy-server.c'),
                'type' : 'manual',
        },
        resolve_fuzz_template + {
                'sources' : files('fuzz-dns-packet.c'),
        },
        resolve_fuzz_template + {
                'sources' : files('fuzz-etc-hosts.c'),
        },
        resolve_fuzz_template + {
                'sources' : files('fuzz-resource-record.c'),
        },
        resolve_network_fuzz_template + {
                'sources' : files(
                        'fuzz-resolved-config.c',
                        'resolved-fuzz-util.c',
                        '../fuzz/fuzz-network.c',
                ),
                # dns_trust_anchor_load() reads the trust anchor files the fuzzer gives it
                'link_args' : resolve_network_fuzz_template['link_args'] + [
                        '-Wl,--wrap=conf_files_list_nulstr',
                ],
        },
        resolve_network_fuzz_template + {
                'sources' : files(
                        'fuzz-resolved-mdns.c',
                        'resolved-fuzz-util.c',
                        '../fuzz/fuzz-network.c',
                ),
                # resolved's mDNS sockets are AF_UNIX socketpairs, see fuzz-resolved-mdns.c
                'link_args' : resolve_network_fuzz_template['link_args'] + [
                        '-Wl,--wrap=socket',
                        '-Wl,--wrap=bind',
                        '-Wl,--wrap=setsockopt',
                        '-Wl,--wrap=__setsockopt64',
                ],
        },
]

install_data('org.freedesktop.resolve1.conf',
             install_dir : dbuspolicydir)
install_data('org.freedesktop.resolve1.service',
             install_dir : dbussystemservicedir)
install_data('org.freedesktop.resolve1.policy',
             install_dir : polkitpolicydir)
install_data('resolv.conf',
                install_dir : libexecdir)

custom_target(
        input : 'resolved.conf.in',
        output : 'resolved.conf',
        command : [jinja2_cmdline, '@INPUT@', '@OUTPUT@'],
        install : install_sysconfdir_samples,
        install_dir : pkgconfigfiledir)
