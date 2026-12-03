/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "network-generator.h"
#include "tests.h"

static void test_network_one(const char *ifname, const char *key, const char *value, const char *expected) {
        _cleanup_(context_clear) Context context = {};
        _cleanup_free_ char *output = NULL;
        Network *network;

        log_debug("/* %s(%s=%s) */", __func__, key, value);

        ASSERT_OK(parse_cmdline_item(key, value, &context));
        context_finalize_bond_options(&context);
        ASSERT_NOT_NULL((network = network_get(&context, ifname)));
        ASSERT_OK(network_format(network, &output));
        ASSERT_STREQ(output, expected);
}

static void test_network_two(const char *ifname,
                             const char *key1, const char *value1,
                             const char *key2, const char *value2,
                             const char *expected) {
        _cleanup_(context_clear) Context context = {};
        _cleanup_free_ char *output = NULL;
        Network *network;

        log_debug("/* %s(%s=%s, %s=%s) */", __func__, key1, value1, key2, value2);

        ASSERT_OK(parse_cmdline_item(key1, value1, &context));
        ASSERT_OK(parse_cmdline_item(key2, value2, &context));
        context_finalize_bootif(&context);
        ASSERT_OK(context_merge_networks(&context));
        context_finalize_bond_options(&context);
        ASSERT_NOT_NULL((network = network_get(&context, ifname)));
        ASSERT_OK(network_format(network, &output));
        ASSERT_STREQ(output, expected);
}

static void test_network_three(const char *ifname,
                               const char *key1, const char *value1,
                               const char *key2, const char *value2,
                               const char *key3, const char *value3,
                               const char *expected) {
        _cleanup_(context_clear) Context context = {};
        _cleanup_free_ char *output = NULL;
        Network *network;

        log_debug("/* %s(%s=%s, %s=%s, %s=%s) */", __func__, key1, value1, key2, value2, key3, value3);

        ASSERT_OK(parse_cmdline_item(key1, value1, &context));
        ASSERT_OK(parse_cmdline_item(key2, value2, &context));
        ASSERT_OK(parse_cmdline_item(key3, value3, &context));
        context_finalize_bootif(&context);
        ASSERT_OK(context_merge_networks(&context));
        context_finalize_bond_options(&context);

        network = network_get(&context, ifname);
        if (expected) {
                ASSERT_NOT_NULL(network);
                ASSERT_OK(network_format(network, &output));
                ASSERT_STREQ(output, expected);
        } else
                ASSERT_NULL(network);
}

static void test_netdev_one(const char *ifname, const char *key, const char *value, const char *expected) {
        _cleanup_(context_clear) Context context = {};
        _cleanup_free_ char *output = NULL;
        NetDev *netdev;

        log_debug("/* %s(%s=%s) */", __func__, key, value);

        ASSERT_OK(parse_cmdline_item(key, value, &context));
        ASSERT_NOT_NULL((netdev = netdev_get(&context, ifname)));
        ASSERT_OK(netdev_format(netdev, &output));
        ASSERT_STREQ(output, expected);
}

static void test_link_one(const char *filename, const char *key, const char *value, const char *expected) {
        _cleanup_(context_clear) Context context = {};
        _cleanup_free_ char *output = NULL;
        Link *link;

        log_debug("/* %s(%s=%s) */", __func__, key, value);

        ASSERT_OK(parse_cmdline_item(key, value, &context));
        ASSERT_NOT_NULL((link = link_get(&context, filename)));
        ASSERT_OK(link_format(link, &output));
        ASSERT_STREQ(output, expected);
}

TEST(network_generator) {
        test_network_one("", "ip", "dhcp6",
                         "[Match]\n"
                         "Kind=!*\n"
                         "Type=!loopback\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DHCP=ipv6\n"
                         "\n[DHCP]\n"
                         );

        test_network_one("eth0", "ip", "eth0:dhcp",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DHCP=ipv4\n"
                         "\n[DHCP]\n"
                         );

        test_network_one("eth0", "ip", "eth0:dhcp:1530",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "MTUBytes=1530\n"
                         "\n[Network]\n"
                         "DHCP=ipv4\n"
                         "\n[DHCP]\n"
                         );

        test_network_one("eth0", "ip", "eth0:dhcp:1530:00:11:22:33:44:55",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "MACAddress=00:11:22:33:44:55\n"
                         "MTUBytes=1530\n"
                         "\n[Network]\n"
                         "DHCP=ipv4\n"
                         "\n[DHCP]\n"
                         );

        test_network_one("00:11:22:33:44:55", "ip", "00-11-22-33-44-55:dhcp",
                         "[Match]\n"
                         "MACAddress=00:11:22:33:44:55\n"
                         "Kind=!*\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DHCP=ipv4\n"
                         "\n[DHCP]\n"
                         );

        test_network_one("00:11:22:33:44:55", "ip", "00-11-22-33-44-55:dhcp6:1530:00:aa:bb:cc:dd:ee",
                         "[Match]\n"
                         "MACAddress=00:11:22:33:44:55\n"
                         "Kind=!*\n"
                         "\n[Link]\n"
                         "MTUBytes=1530\n"
                         "\n[Network]\n"
                         "DHCP=ipv6\n"
                         "\n[DHCP]\n"
                         );

        test_network_one("00:11:22:33:44:55", "ip", "192.168.0.10::192.168.0.1:255.255.255.0:hogehoge:00-11-22-33-44-55:off",
                         "[Match]\n"
                         "MACAddress=00:11:22:33:44:55\n"
                         "Kind=!*\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DHCP=no\n"
                         "LinkLocalAddressing=no\n"
                         "IPv6AcceptRA=no\n"
                         "\n[DHCP]\n"
                         "Hostname=hogehoge\n"
                         "\n[Address]\n"
                         "Address=192.168.0.10/24\n"
                         "\n[Route]\n"
                         "Gateway=192.168.0.1\n"
                         );

        /* Different spellings of the same address refer to the same network. */
        test_network_two("00:11:22:33:aa:bb",
                         "ip", "00-11-22-33-AA-BB:dhcp",
                         "rd.route", "10.1.2.3/16:10.0.2.3:00-11-22-33-aa-bb",
                         "[Match]\n"
                         "MACAddress=00:11:22:33:aa:bb\n"
                         "Kind=!*\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DHCP=ipv4\n"
                         "\n[DHCP]\n"
                         "\n[Route]\n"
                         "Destination=10.1.2.3/16\n"
                         "Gateway=10.0.2.3\n"
                         );

        test_network_one("eth0", "ip", "10.99.37.44::10.99.10.1:255.255.0.0::eth0:off",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DHCP=no\n"
                         "LinkLocalAddressing=no\n"
                         "IPv6AcceptRA=no\n"
                         "\n[DHCP]\n"
                         "\n[Address]\n"
                         "Address=10.99.37.44/16\n"
                         "\n[Route]\n"
                         "Gateway=10.99.10.1\n"
                         );

        test_network_one("eth0", "ip", "192.168.0.10::192.168.0.1:255.255.255.0:hogehoge:eth0:on",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DHCP=yes\n"
                         "\n[DHCP]\n"
                         "Hostname=hogehoge\n"
                         "\n[Address]\n"
                         "Address=192.168.0.10/24\n"
                         "\n[Route]\n"
                         "Gateway=192.168.0.1\n"
                         );

        test_network_one("eth0", "ip", "192.168.0.10:192.168.0.2:192.168.0.1:255.255.255.0:hogehoge:eth0:on",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DHCP=yes\n"
                         "\n[DHCP]\n"
                         "Hostname=hogehoge\n"
                         "\n[Address]\n"
                         "Address=192.168.0.10/24\n"
                         "Peer=192.168.0.2\n"
                         "\n[Route]\n"
                         "Gateway=192.168.0.1\n"
                         );

        test_network_one("eth0", "ip", "192.168.0.10:192.168.0.2:192.168.0.1:255.255.255.0:hogehoge:eth0:on:1530",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "MTUBytes=1530\n"
                         "\n[Network]\n"
                         "DHCP=yes\n"
                         "\n[DHCP]\n"
                         "Hostname=hogehoge\n"
                         "\n[Address]\n"
                         "Address=192.168.0.10/24\n"
                         "Peer=192.168.0.2\n"
                         "\n[Route]\n"
                         "Gateway=192.168.0.1\n"
                         );

        test_network_one("eth0", "ip", "192.168.0.10:192.168.0.2:192.168.0.1:255.255.255.0:hogehoge:eth0:on:1530:00:11:22:33:44:55",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "MACAddress=00:11:22:33:44:55\n"
                         "MTUBytes=1530\n"
                         "\n[Network]\n"
                         "DHCP=yes\n"
                         "\n[DHCP]\n"
                         "Hostname=hogehoge\n"
                         "\n[Address]\n"
                         "Address=192.168.0.10/24\n"
                         "Peer=192.168.0.2\n"
                         "\n[Route]\n"
                         "Gateway=192.168.0.1\n"
                         );

        test_network_one("eth0", "ip", "192.168.0.10:192.168.0.2:192.168.0.1:255.255.255.0:hogehoge:eth0:on:10.10.10.10",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DHCP=yes\n"
                         "DNS=10.10.10.10\n"
                         "\n[DHCP]\n"
                         "Hostname=hogehoge\n"
                         "\n[Address]\n"
                         "Address=192.168.0.10/24\n"
                         "Peer=192.168.0.2\n"
                         "\n[Route]\n"
                         "Gateway=192.168.0.1\n"
                         );

        test_network_one("eth0", "ip", "192.168.0.10:192.168.0.2:192.168.0.1:255.255.255.0:hogehoge:eth0:on:10.10.10.10:10.10.10.11",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DHCP=yes\n"
                         "DNS=10.10.10.10\n"
                         "DNS=10.10.10.11\n"
                         "\n[DHCP]\n"
                         "Hostname=hogehoge\n"
                         "\n[Address]\n"
                         "Address=192.168.0.10/24\n"
                         "Peer=192.168.0.2\n"
                         "\n[Route]\n"
                         "Gateway=192.168.0.1\n"
                         );

        test_network_one("eth0", "ip", "192.168.0.10::192.168.0.1:255.255.255.0::eth0:on:10.10.10.10:10.10.10.11:10.10.10.161",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DHCP=yes\n"
                         "DNS=10.10.10.10\n"
                         "DNS=10.10.10.11\n"
                         "NTP=10.10.10.161\n"
                         "\n[DHCP]\n"
                         "\n[Address]\n"
                         "Address=192.168.0.10/24\n"
                         "\n[Route]\n"
                         "Gateway=192.168.0.1\n"
                         );

        test_network_one("eth0", "ip", "192.168.0.10::192.168.0.1:255.255.255.0::eth0:on:10.10.10.10::10.10.10.161",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DHCP=yes\n"
                         "DNS=10.10.10.10\n"
                         "NTP=10.10.10.161\n"
                         "\n[DHCP]\n"
                         "\n[Address]\n"
                         "Address=192.168.0.10/24\n"
                         "\n[Route]\n"
                         "Gateway=192.168.0.1\n"
                         );

        test_network_one("eth0", "ip", "192.168.0.10::192.168.0.1:255.255.255.0::eth0:on:::10.10.10.161",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DHCP=yes\n"
                         "NTP=10.10.10.161\n"
                         "\n[DHCP]\n"
                         "\n[Address]\n"
                         "Address=192.168.0.10/24\n"
                         "\n[Route]\n"
                         "Gateway=192.168.0.1\n"
                         );

        test_network_one("eth0", "ip", "[2001:1234:56:8f63::10]::[2001:1234:56:8f63::1]:64:hogehoge:eth0:on",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DHCP=yes\n"
                         "\n[DHCP]\n"
                         "Hostname=hogehoge\n"
                         "\n[Address]\n"
                         "Address=2001:1234:56:8f63::10/64\n"
                         "\n[Route]\n"
                         "Gateway=2001:1234:56:8f63::1\n"
                         );

        test_network_one("eth0", "ip", "[2001:1234:56:8f63::10]:[2001:1234:56:8f63::2]:[2001:1234:56:8f63::1]:64:hogehoge:eth0:on",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DHCP=yes\n"
                         "\n[DHCP]\n"
                         "Hostname=hogehoge\n"
                         "\n[Address]\n"
                         "Address=2001:1234:56:8f63::10/64\n"
                         "Peer=2001:1234:56:8f63::2\n"
                         "\n[Route]\n"
                         "Gateway=2001:1234:56:8f63::1\n"
                         );

        test_network_one("", "rd.route", "10.1.2.3/16:10.0.2.3",
                         "[Match]\n"
                         "Kind=!*\n"
                         "Type=!loopback\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "\n[DHCP]\n"
                         "\n[Route]\n"
                         "Destination=10.1.2.3/16\n"
                         "Gateway=10.0.2.3\n"
                         );

        test_network_one("eth0", "rd.route", "10.1.2.3/16:10.0.2.3:eth0",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "\n[DHCP]\n"
                         "\n[Route]\n"
                         "Destination=10.1.2.3/16\n"
                         "Gateway=10.0.2.3\n"
                         );

        test_network_one("", "nameserver", "10.1.2.3",
                         "[Match]\n"
                         "Kind=!*\n"
                         "Type=!loopback\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DNS=10.1.2.3\n"
                         "\n[DHCP]\n"
                         );

        test_network_one("", "rd.peerdns", "0",
                         "[Match]\n"
                         "Kind=!*\n"
                         "Type=!loopback\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "\n[DHCP]\n"
                         "UseDNS=no\n"
                         );

        test_network_one("", "rd.peerdns", "1",
                         "[Match]\n"
                         "Kind=!*\n"
                         "Type=!loopback\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "\n[DHCP]\n"
                         "UseDNS=yes\n"
                         );

        test_network_two("eth0", "vlan", "vlan99:eth0", "vlan", "vlan98:eth0",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "VLAN=vlan99\n"
                         "VLAN=vlan98\n"
                         "\n[DHCP]\n"
                         );

        test_network_one("eth0", "bridge", "bridge99:eth0,eth1",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "Bridge=bridge99\n"
                         "\n[DHCP]\n"
                         );

        test_network_one("eth1", "bridge", "bridge99:eth0,eth1",
                         "[Match]\n"
                         "Name=eth1\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "Bridge=bridge99\n"
                         "\n[DHCP]\n"
                         );

        test_network_one("eth0", "bond", "bond99:eth0,eth1",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "Bond=bond99\n"
                         "\n[DHCP]\n"
                         );

        test_network_one("eth1", "bond", "bond99:eth0,eth1::1530",
                         "[Match]\n"
                         "Name=eth1\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "Bond=bond99\n"
                         "\n[DHCP]\n"
                         );

        test_network_one("eth0", "bond", "bond99:eth0,eth1:primary=eth0,primary=eth1,active_slave=eth0,active_slave=eth1",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "Bond=bond99\n"
                         "\n[DHCP]\n"
                         );

        test_network_one("eth1", "bond", "bond99:eth0,eth1:mode=active-backup,primary=eth1,active_slave=eth1",
                         "[Match]\n"
                         "Name=eth1\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "Bond=bond99\n"
                         "PrimarySlave=yes\n"
                         "ActiveSlave=yes\n"
                         "\n[DHCP]\n"
                         );

        test_netdev_one("bridge99", "bridge", "bridge99:",
                        "[NetDev]\n"
                        "Kind=bridge\n"
                        "Name=bridge99\n"
                        );

        test_netdev_one("bridge99", "bridge", "bridge99:,,,",
                        "[NetDev]\n"
                        "Kind=bridge\n"
                        "Name=bridge99\n"
                        );

        test_netdev_one("bond99", "bond", "bond99:",
                        "[NetDev]\n"
                        "Kind=bond\n"
                        "Name=bond99\n"
                        );

        test_netdev_one("bond99", "bond", "bond99::mode=1,max_bonds=2:1530",
                        "[NetDev]\n"
                        "Kind=bond\n"
                        "Name=bond99\n"
                        "MTUBytes=1530\n"
                        "\n[Bond]\n"
                        "Mode=active-backup\n"
                        );

        test_netdev_one("bond99", "bond", "bond99:eth0:mode=1,ns_ip6_target=[fe80::1]:1530",
                        "[NetDev]\n"
                        "Kind=bond\n"
                        "Name=bond99\n"
                        "MTUBytes=1530\n"
                        "\n[Bond]\n"
                        "Mode=active-backup\n"
                        );

        test_netdev_one("bond99", "bond",
                        "bond99:eth0,eth1:mode=802.3ad,xmit_hash_policy=layer3+4,lacp_rate=1,miimon=100,"
                        "arp_ip_target=192.168.0.1;192.168.0.2,arp_ip_target=192.168.0.3,all_slaves_active=1,lp_interval=3,"
                        "peer_notif_delay=200,ad_actor_system=02-11-22-33-44-AA,primary=eth1",
                        "[NetDev]\n"
                        "Kind=bond\n"
                        "Name=bond99\n"
                        "\n[Bond]\n"
                        "Mode=802.3ad\n"
                        "TransmitHashPolicy=layer3+4\n"
                        "LACPTransmitRate=fast\n"
                        "MIIMonitorSec=100ms\n"
                        "ARPIPTargets=192.168.0.1\n"
                        "ARPIPTargets=192.168.0.2\n"
                        "ARPIPTargets=192.168.0.3\n"
                        "AllSlavesActive=yes\n"
                        "LearnPacketIntervalSec=3\n"
                        "PeerNotifyDelaySec=200ms\n"
                        "AdActorSystem=02:11:22:33:44:aa\n"
                        );

        test_netdev_one("bond99", "bond", "bond99:eth0,eth1::1530",
                        "[NetDev]\n"
                        "Kind=bond\n"
                        "Name=bond99\n"
                        "MTUBytes=1530\n"
                        );

        test_netdev_one("vlan123", "vlan", "vlan123:eth0",
                        "[NetDev]\n"
                        "Kind=vlan\n"
                        "Name=vlan123\n"
                        "\n[VLAN]\n"
                        "Id=123\n"
                        );

        test_netdev_one("vlan0013", "vlan", "vlan0013:eth0",
                        "[NetDev]\n"
                        "Kind=vlan\n"
                        "Name=vlan0013\n"
                        "\n[VLAN]\n"
                        "Id=11\n" /* 0013 (octal) -> 11 */
                        );

        test_netdev_one("eth0.123", "vlan", "eth0.123:eth0",
                        "[NetDev]\n"
                        "Kind=vlan\n"
                        "Name=eth0.123\n"
                        "\n[VLAN]\n"
                        "Id=123\n"
                        );

        test_netdev_one("eth0.0013", "vlan", "eth0.0013:eth0",
                        "[NetDev]\n"
                        "Kind=vlan\n"
                        "Name=eth0.0013\n"
                        "\n[VLAN]\n"
                        "Id=11\n" /* 0013 (octal) -> 11 */
                        );

        test_link_one("hogehoge", "ifname", "hogehoge:00:11:22:33:44:55",
                      "[Match]\n"
                      "MACAddress=00:11:22:33:44:55\n"
                      "\n[Link]\n"
                      "Name=hogehoge\n"
                      );

        test_link_one("001122334455", "net.ifname-policy", "keep,kernel,database,onboard,slot,path,mac,00:11:22:33:44:55",
                      "[Match]\n"
                      "MACAddress=00:11:22:33:44:55\n"
                      "\n[Link]\n"
                      "NamePolicy=keep kernel database onboard slot path mac\n"
                      "AlternativeNamesPolicy=database onboard slot path mac\n"
                      );

        test_link_one("default", "net.ifname-policy", "keep,kernel,database,onboard,slot,path,mac",
                      "[Match]\n"
                      "OriginalName=*\n"
                      "\n[Link]\n"
                      "NamePolicy=keep kernel database onboard slot path mac\n"
                      "AlternativeNamesPolicy=database onboard slot path mac\n"
                      );

        test_network_two("eth0",
                         "ip", "192.168.0.10:192.168.0.2:192.168.0.1:255.255.255.0:hogehoge:eth0:on:10.10.10.10:10.10.10.11",
                         "rd.route", "10.1.2.3/16:10.0.2.3",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DHCP=yes\n"
                         "DNS=10.10.10.10\n"
                         "DNS=10.10.10.11\n"
                         "\n[DHCP]\n"
                         "Hostname=hogehoge\n"
                         "\n[Address]\n"
                         "Address=192.168.0.10/24\n"
                         "Peer=192.168.0.2\n"
                         "\n[Route]\n"
                         "Destination=10.1.2.3/16\n"
                         "Gateway=10.0.2.3\n"
                         "\n[Route]\n"
                         "Gateway=192.168.0.1\n"
                         );

        test_network_two("eth0",
                         "ip", "192.168.0.10:192.168.0.2:192.168.0.1:255.255.255.0:hogehoge:eth0:on",
                         "nameserver", "10.1.2.3",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DHCP=yes\n"
                         "DNS=10.1.2.3\n"
                         "\n[DHCP]\n"
                         "Hostname=hogehoge\n"
                         "\n[Address]\n"
                         "Address=192.168.0.10/24\n"
                         "Peer=192.168.0.2\n"
                         "\n[Route]\n"
                         "Gateway=192.168.0.1\n"
                         );

        test_network_two("eth0",
                         "ip", "192.168.0.10:192.168.0.2:192.168.0.1:255.255.255.0:hogehoge:eth0:on:10.10.10.10:10.10.10.11",
                         "nameserver", "10.1.2.3",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DHCP=yes\n"
                         "DNS=10.10.10.10\n"
                         "DNS=10.10.10.11\n"
                         "DNS=10.1.2.3\n"
                         "\n[DHCP]\n"
                         "Hostname=hogehoge\n"
                         "\n[Address]\n"
                         "Address=192.168.0.10/24\n"
                         "Peer=192.168.0.2\n"
                         "\n[Route]\n"
                         "Gateway=192.168.0.1\n"
                         );

        test_network_two("eth0",
                         "ip", "192.168.0.10:192.168.0.2:192.168.0.1:255.255.255.0:hogehoge:eth0:on:10.10.10.10:10.10.10.11",
                         "rd.peerdns", "1",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DHCP=yes\n"
                         "DNS=10.10.10.10\n"
                         "DNS=10.10.10.11\n"
                         "\n[DHCP]\n"
                         "Hostname=hogehoge\n"
                         "UseDNS=yes\n"
                         "\n[Address]\n"
                         "Address=192.168.0.10/24\n"
                         "Peer=192.168.0.2\n"
                         "\n[Route]\n"
                         "Gateway=192.168.0.1\n"
                         );

        test_network_two("eth0",
                         "ip", "192.168.0.10:192.168.0.2:192.168.0.1:255.255.255.0:hogehoge:eth0:on:10.10.10.10:10.10.10.11",
                         "bridge", "bridge99:eth0,eth1",
                         "[Match]\n"
                         "Name=eth0\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DHCP=yes\n"
                         "DNS=10.10.10.10\n"
                         "DNS=10.10.10.11\n"
                         "Bridge=bridge99\n"
                         "\n[DHCP]\n"
                         "Hostname=hogehoge\n"
                         "\n[Address]\n"
                         "Address=192.168.0.10/24\n"
                         "Peer=192.168.0.2\n"
                         "\n[Route]\n"
                         "Gateway=192.168.0.1\n"
                         );

        test_network_two("BOOTIF",
                         "ip", "::::hogehoge:BOOTIF:dhcp",
                         "BOOTIF", "01-00:11:22:33:44:55",
                         "[Match]\n"
                         "MACAddress=00:11:22:33:44:55\n"
                         "Kind=!*\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DHCP=ipv4\n"
                         "\n[DHCP]\n"
                         "Hostname=hogehoge\n"
                         );

        test_network_two("BOOTIF",
                         "ip", "::::hogehoge:BOOTIF:dhcp",
                         "BOOTIF", "00:11:22:33:44:55",
                         "[Match]\n"
                         "MACAddress=00:11:22:33:44:55\n"
                         "Kind=!*\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DHCP=ipv4\n"
                         "\n[DHCP]\n"
                         "Hostname=hogehoge\n"
                         );

        test_network_two("BOOTIF",
                         "ip", "::::hogehoge:BOOTIF:dhcp",
                         "BOOTIF", "01-00-11-22-33-44-55",
                         "[Match]\n"
                         "MACAddress=00:11:22:33:44:55\n"
                         "Kind=!*\n"
                         "\n[Link]\n"
                         "\n[Network]\n"
                         "DHCP=ipv4\n"
                         "\n[DHCP]\n"
                         "Hostname=hogehoge\n"
                         );

        test_network_three("BOOTIF",
                           "ip", "::::hogehoge:BOOTIF:dhcp",
                           "BOOTIF", "01-00:11:22:33:44:55",
                           "rd.bootif", "1",
                           "[Match]\n"
                           "MACAddress=00:11:22:33:44:55\n"
                           "Kind=!*\n"
                           "\n[Link]\n"
                           "\n[Network]\n"
                           "DHCP=ipv4\n"
                           "\n[DHCP]\n"
                           "Hostname=hogehoge\n"
                           );

        test_network_three("BOOTIF",
                           "ip", "::::hogehoge:BOOTIF:dhcp",
                           "BOOTIF", "01-00:11:22:33:44:55",
                           "rd.bootif", "0",
                           /* expected= */ NULL
                           );
}

TEST(bond_options_invalid_value) {
        test_netdev_one("bond99", "bond",
                        "bond99:eth0:hogehoge,mode=,mode=bogus,mode=7,miimon=abc,arp_ip_target=192.168.0.1;192.168.0.256,"
                        "ad_actor_system=02-11-22,"
                        "primary=,primary=a/b,miimon=100:1530",
                        "[NetDev]\n"
                        "Kind=bond\n"
                        "Name=bond99\n"
                        "MTUBytes=1530\n"
                        "\n[Bond]\n"
                        "ARPIPTargets=192.168.0.1\n"
                        "MIIMonitorSec=100ms\n"
                        );
}

TEST(bond_options_two_bonds) {
        _cleanup_(context_clear) Context context = {};
        Network *eth0, *eth2;

        /* Slaves of another bond are ignored. */
        ASSERT_OK(parse_cmdline_item("bond", "bond98:eth2:primary=eth2", &context));
        ASSERT_OK(parse_cmdline_item("bond", "bond99:eth0:active_slave=eth2,primary=eth0", &context));
        /* Including when moved to another bond. */
        ASSERT_OK(parse_cmdline_item("bond", "bond97:eth0", &context));
        context_finalize_bond_options(&context);

        eth2 = ASSERT_NOT_NULL(network_get(&context, "eth2"));
        ASSERT_TRUE(eth2->primary_slave);
        ASSERT_FALSE(eth2->active_slave);
        eth0 = ASSERT_NOT_NULL(network_get(&context, "eth0"));
        ASSERT_FALSE(eth0->primary_slave);
}

TEST(bond_options_slave_specified_later) {
        _cleanup_(context_clear) Context context = {};

        ASSERT_OK(parse_cmdline_item("bond", "bond99:eth0:primary=eth1,active_slave=eth1", &context));
        ASSERT_OK(parse_cmdline_item("bond", "bond99:eth1", &context));
        context_finalize_bond_options(&context);

        Network *network = ASSERT_NOT_NULL(network_get(&context, "eth1"));
        ASSERT_TRUE(network->primary_slave);
        ASSERT_TRUE(network->active_slave);
}

TEST(bond_options_slave_empty_or_invalid) {
        _cleanup_(context_clear) Context context = {};

        /* An empty value clears the previous one, an invalid one is ignored. */
        ASSERT_OK(parse_cmdline_item("bond", "bond99:eth0,eth1:primary=eth1,primary=,active_slave=eth1,active_slave=a/b", &context));
        context_finalize_bond_options(&context);

        Network *network = ASSERT_NOT_NULL(network_get(&context, "eth1"));
        ASSERT_FALSE(network->primary_slave);
        ASSERT_TRUE(network->active_slave);
}

TEST(bond_options_primary_not_slave) {
        _cleanup_(context_clear) Context context = {};

        ASSERT_OK(parse_cmdline_item("bond", "bond99:eth0:primary=eth1,active_slave=eth1", &context));
        context_finalize_bond_options(&context);
        ASSERT_NULL(network_get(&context, "eth1"));
        Network *network = ASSERT_NOT_NULL(network_get(&context, "eth0"));
        ASSERT_FALSE(network->primary_slave);
        ASSERT_FALSE(network->active_slave);
}

TEST(bond_options_invalid_syntax) {
        _cleanup_(context_clear) Context context = {};

        ASSERT_ERROR(parse_cmdline_item("bond", "bond99:eth0:ns_ip6_target=[fe80::1:1530", &context), EINVAL);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
