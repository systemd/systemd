# SPDX-License-Identifier: LGPL-2.1-or-later

networkctl_export_sources = files(
        'netdev/bareudp.c',
        'netdev/batadv.c',
        'netdev/bond.c',
        'netdev/bridge.c',
        'netdev/dummy.c',
        'netdev/fou-tunnel.c',
        'netdev/geneve.c',
        'netdev/hsr.c',
        'netdev/ifb.c',
        'netdev/ipoib.c',
        'netdev/ipvlan.c',
        'netdev/l2tp-tunnel.c',
        'netdev/macsec.c',
        'netdev/macvlan.c',
        'netdev/netdev-util.c',
        'netdev/netdev.c',
        'netdev/nlmon.c',
        'netdev/tunnel.c',
        'netdev/tuntap.c',
        'netdev/vcan.c',
        'netdev/veth.c',
        'netdev/vlan.c',
        'netdev/vrf.c',
        'netdev/vxcan.c',
        'netdev/vxlan.c',
        'netdev/wireguard.c',
        'netdev/wlan.c',
        'netdev/xfrm.c',
        'networkd-address-generation.c',
        'networkd-address-label.c',
        'networkd-address-pool.c',
        'networkd-address.c',
        'networkd-bridge-fdb.c',
        'networkd-bridge-mdb.c',
        'networkd-bridge-vlan.c',
        'networkd-can.c',
        'networkd-conf.c',
        'networkd-dhcp-common.c',
        'networkd-dhcp-prefix-delegation.c',
        'networkd-dhcp-relay.c',
        'networkd-dhcp-server-bus.c',
        'networkd-dhcp-server-static-lease.c',
        'networkd-dhcp-server.c',
        'networkd-dhcp4-bus.c',
        'networkd-dhcp4.c',
        'networkd-dhcp6-bus.c',
        'networkd-dhcp6.c',
        'networkd-dns.c',
        'networkd-ipv4acd.c',
        'networkd-ipv4ll.c',
        'networkd-ipv6ll.c',
        'networkd-json.c',
        'networkd-link-bus.c',
        'networkd-link-varlink.c',
        'networkd-link.c',
        'networkd-lldp-rx.c',
        'networkd-lldp-tx.c',
        'networkd-manager.c',
        'networkd-manager-bus.c',
        'networkd-manager-varlink.c',
        'networkd-ndisc.c',
        'networkd-neighbor.c',
        'networkd-neighbor-proxy.c',
        'networkd-netlabel.c',
        'networkd-network-bus.c',
        'networkd-network.c',
        'networkd-nexthop.c',
        'networkd-ntp.c',
        'networkd-queue.c',
        'networkd-radv.c',
        'networkd-resolve-hook.c',
        'networkd-route.c',
        'networkd-route-metric.c',
        'networkd-route-nexthop.c',
        'networkd-route-util.c',
        'networkd-routing-policy-rule.c',
        'networkd-serialize.c',
        'networkd-setlink.c',
        'networkd-speed-meter.c',
        'networkd-sriov.c',
        'networkd-state-file.c',
        'networkd-sysctl.c',
        'networkd-util.c',
        'networkd-varlink-metrics.c',
        'networkd-wifi.c',
        'networkd-wiphy.c',
        'networkd-wwan.c',
        'networkd-wwan-bus.c',
        'tc/cake.c',
        'tc/codel.c',
        'tc/drr.c',
        'tc/ets.c',
        'tc/fifo.c',
        'tc/fq-codel.c',
        'tc/fq-pie.c',
        'tc/fq.c',
        'tc/gred.c',
        'tc/hhf.c',
        'tc/htb.c',
        'tc/mq.c',
        'tc/multiq.c',
        'tc/netem.c',
        'tc/pie.c',
        'tc/qdisc.c',
        'tc/qfq.c',
        'tc/sfb.c',
        'tc/sfq.c',
        'tc/tbf.c',
        'tc/tc-util.c',
        'tc/tc.c',
        'tc/tclass.c',
        'tc/teql.c',
)

systemd_networkd_wait_online_sources = files(
        'wait-online/wait-online-link.c',
        'wait-online/wait-online-manager.c',
        'wait-online/wait-online.c',
)

networkctl_sources = files(
        'networkctl.c',
        'networkctl-address-label.c',
        'networkctl-config-file.c',
        'networkctl-description.c',
        'networkctl-dhcp-lease.c',
        'networkctl-dump-util.c',
        'networkctl-journal.c',
        'networkctl-link-info.c',
        'networkctl-link-info-json.c',
        'networkctl-list.c',
        'networkctl-lldp.c',
        'networkctl-misc.c',
        'networkctl-status-link.c',
        'networkctl-status-system.c',
        'networkctl-util.c',
        'networkd.c',
)

networkd_network_gperf_gperf = files('networkd-network-gperf.gperf')
networkd_netdev_gperf_gperf = files('netdev/netdev-gperf.gperf')

networkd_gperf_c = custom_target(
        input : 'networkd-gperf.gperf',
        output : 'networkd-gperf.c',
        command : [gperf_cmdline, '@INPUT@', '--output-file', '@OUTPUT@'])

networkd_network_gperf_c = custom_target(
        input : networkd_network_gperf_gperf,
        output : 'networkd-network-gperf.c',
        command : [gperf_cmdline, '@INPUT@', '--output-file', '@OUTPUT@'])

netdev_gperf_c = custom_target(
        input : networkd_netdev_gperf_gperf,
        output : 'netdev-gperf.c',
        command : [gperf_cmdline, '@INPUT@', '--output-file', '@OUTPUT@'])

generated_sources += [networkd_gperf_c, networkd_network_gperf_c, netdev_gperf_c]
networkctl_export_sources += [networkd_gperf_c, networkd_network_gperf_c, netdev_gperf_c]

network_includes = [include_directories(['.', 'netdev', 'tc']), libsystemd_network_includes]

network_test_template = test_template + {
        'conditions' : ['ENABLE_NETWORKD'],
        'link_with' : [
                libshared,
                libsystemd_network,
        ],
        'import' : ['networkctl'],
        'include_directories' : network_includes,
}

network_fuzz_template = fuzz_template + {
        'conditions' : ['ENABLE_NETWORKD'],
        'link_with' : [
                libshared,
                libsystemd_network,
        ],
        'import' : ['networkctl'],
        'include_directories' : network_includes,
}

executables += [
        executable_template + {
                'name' : 'networkctl',
                'symlinks' : [{
                        'name' : 'systemd-networkd',
                        'install_dir' : libexecdir,
                        'dbus' : true,
                }],
                'conditions' : ['ENABLE_NETWORKD'],
                'sources' : networkctl_sources,
                'export' : networkctl_export_sources,
                'include_directories' : network_includes,
                'link_with' : [
                        libshared,
                        libsystemd_network,
                ],
                'dependencies' : [
                        libbpf_cflags,
                        libselinux_cflags,
                ],
                'bpf_programs': [
                        'sysctl-monitor',
                ],
                'install' : get_option('link-networkd-shared') ? 'yes' : 'static',
        },
        libexec_template + {
                'name' : 'systemd-networkd-wait-online',
                'conditions' : ['ENABLE_NETWORKD'],
                'sources' : systemd_networkd_wait_online_sources,
                'install' : get_option('link-networkd-shared') ? 'yes' : 'static',
        },
        libexec_template + {
                'name' : 'systemd-network-generator',
                'sources' : files('generator/network-generator-main.c'),
                'export' : files('generator/network-generator.c'),
                'install' : get_option('link-networkd-shared') ? 'yes' : 'static',
        },
        test_template + {
                'sources' : files('generator/test-network-generator.c'),
                'import' : ['systemd-network-generator'],
                'suite' : 'network',
        },
        network_test_template + {
                'sources' : files('test-network-tables.c'),
        },
        network_test_template + {
                'sources' : files('test-network.c'),
        },
        network_test_template + {
                'sources' : files('test-networkd-address.c'),
                'dependencies' : libatomic,
        },
        network_test_template + {
                'sources' : files('test-networkd-conf.c'),
                'dependencies' : libatomic,
        },
        network_test_template + {
                'sources' : files('test-networkd-util.c'),
        },
        test_template + {
                'sources' : files('test-modem-manager-mock.c'),
                'conditions' : ['ENABLE_NETWORKD'],
                'type' : 'manual',
        },
        network_fuzz_template + {
                'sources' : files('fuzz-netdev-parser.c'),
        },
        network_fuzz_template + {
                'sources' : files('fuzz-network-parser.c'),
        },
        network_fuzz_template + {
                'sources' : files(
                        'fuzz-networkd-rtnl.c',
                        '../fuzz/fuzz-netlink.c',
                        '../fuzz/fuzz-network.c',
                ),
                # sd-netlink is linked statically, so that its socket calls can be wrapped, see
                # src/fuzz/fuzz-netlink.h
                'link_with' : [
                        libsystemd_network,
                        libshared_static,
                        libsystemd_static,
                ],
                'link_args' : [
                        '-Wl,--wrap=setsockopt',
                        '-Wl,--wrap=__setsockopt64',
                        '-Wl,--wrap=getsockopt',
                        '-Wl,--wrap=__getsockopt64',
                        '-Wl,--wrap=sendto',
                ],
        },
]

if conf.get('ENABLE_NETWORKD') == 1
        install_data('org.freedesktop.network1.conf',
                     install_dir : dbuspolicydir)
        install_data('org.freedesktop.network1.service',
                     install_dir : dbussystemservicedir)
        install_data('org.freedesktop.network1.policy',
                     install_dir : polkitpolicydir)
        if install_polkit
                install_data('systemd-networkd.rules',
                             install_dir : polkitrulesdir)
        endif
        if install_polkit_pkla
                install_data('systemd-networkd.pkla',
                             install_dir : polkitpkladir)
        endif

        if install_sysconfdir_samples
                install_data('networkd.conf',
                             install_dir : pkgconfigfiledir)
        endif
endif
