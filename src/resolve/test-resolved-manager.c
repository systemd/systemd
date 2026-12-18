/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/socket.h>

#include "dns-packet.h"
#include "fd-util.h"
#include "hashmap.h"
#include "ordered-set.h"
#include "resolved-conf.h"
#include "resolved-dns-scope.h"
#include "resolved-dns-server.h"
#include "resolved-link.h"
#include "resolved-manager.h"
#include "socket-util.h"
#include "tests.h"

/* ================ config_parse_dns_servers() ================ */

TEST(config_parse_fallback_dns) {
        Manager manager = {
                .need_builtin_fallbacks = true,
        };

        ASSERT_OK(config_parse_dns_servers(
                          /* unit= */ NULL, "resolved.conf", 1, "Resolve", 1, "FallbackDNS", DNS_SERVER_FALLBACK,
                          "invalid", /* data= */ NULL, &manager));
        ASSERT_TRUE(manager.need_builtin_fallbacks);
        ASSERT_NULL(manager.fallback_dns_servers);

        ASSERT_OK(config_parse_dns_servers(
                          /* unit= */ NULL, "resolved.conf", 2, "Resolve", 1, "FallbackDNS", DNS_SERVER_FALLBACK,
                          "192.0.2.1", /* data= */ NULL, &manager));
        ASSERT_FALSE(manager.need_builtin_fallbacks);
        ASSERT_NOT_NULL(manager.fallback_dns_servers);

        manager.need_builtin_fallbacks = true;
        ASSERT_OK(config_parse_dns_servers(
                          /* unit= */ NULL, "resolved.conf", 3, "Resolve", 1, "FallbackDNS", DNS_SERVER_FALLBACK,
                          "", /* data= */ NULL, &manager));
        ASSERT_FALSE(manager.need_builtin_fallbacks);
        ASSERT_NULL(manager.fallback_dns_servers);
}

/* ================================================================
 * manager_recv()
 * ================================================================ */

TEST(manager_recv_nothing_to_read) {
        Manager manager = {};
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        _cleanup_close_ int fd = -EBADF;

        /* The event source may hand us a socket whose datagram is gone by the time we look at it: the
         * MSG_PEEK recv() in next_datagram_size_fd() verifies the UDP checksum and drops the datagram if it
         * is bad. That must be reported as "no packet", not as an error, as our callers pass an error on to
         * the event loop, which then turns the listening socket's event source off. An empty non-blocking
         * socket puts us in exactly that situation. */

        fd = ASSERT_OK(xsocket(AF_INET, SOCK_DGRAM|SOCK_NONBLOCK, /* protocol= */ 0));

        ASSERT_OK_ZERO(manager_recv(&manager, fd, DNS_PROTOCOL_DNS, &p));
        ASSERT_NULL(p);
}

TEST(manager_compile_dns_servers_filters_before_deduplicating) {
        _cleanup_ordered_set_free_ OrderedSet *servers = NULL;
        Manager manager = {};
        Link *route_only_link, *default_route_link;
        DnsScope *route_only_scope, *default_route_scope;
        DnsServer *route_only_server, *default_route_server;
        union in_addr_union address = { .in.s_addr = htobe32(0xc0000235) };

        ASSERT_OK(link_new(&manager, &route_only_link, 1));
        route_only_link->default_route = false;
        ASSERT_OK(dns_scope_new(&manager, &route_only_scope, DNS_SCOPE_LINK, route_only_link, /* delegate= */ NULL,
                                DNS_PROTOCOL_DNS, AF_INET));
        route_only_link->unicast_scope = route_only_scope;
        ASSERT_OK(dns_server_new(&manager, &route_only_server, DNS_SERVER_LINK, route_only_link,
                                 /* delegate= */ NULL, AF_INET, &address, 53, /* ifindex= */ 0,
                                 /* server_name= */ NULL, RESOLVE_CONFIG_SOURCE_DBUS));

        ASSERT_OK(link_new(&manager, &default_route_link, 2));
        default_route_link->default_route = true;
        ASSERT_OK(dns_scope_new(&manager, &default_route_scope, DNS_SCOPE_LINK, default_route_link, /* delegate= */ NULL,
                                DNS_PROTOCOL_DNS, AF_INET));
        default_route_link->unicast_scope = default_route_scope;
        ASSERT_OK(dns_server_new(&manager, &default_route_server, DNS_SERVER_LINK, default_route_link,
                                 /* delegate= */ NULL, AF_INET, &address, 53, /* ifindex= */ 0,
                                 /* server_name= */ NULL, RESOLVE_CONFIG_SOURCE_DBUS));

        ASSERT_OK(manager_compile_dns_servers(&manager, &servers));
        ASSERT_EQ(ordered_set_size(servers), 1u);
        ASSERT_PTR_EQ(ordered_set_first(servers), default_route_server);

        /* Check both assignments so the test does not depend on link iteration order. */
        route_only_link->default_route = true;
        default_route_link->default_route = false;
        ordered_set_clear(servers);
        ASSERT_OK(manager_compile_dns_servers(&manager, &servers));
        ASSERT_EQ(ordered_set_size(servers), 1u);
        ASSERT_PTR_EQ(ordered_set_first(servers), route_only_server);

        manager.links = hashmap_free(manager.links);
}

TEST(manager_compile_dns_servers_does_not_use_fallback_for_route_only_servers) {
        _cleanup_ordered_set_free_ OrderedSet *servers = NULL;
        Manager manager = {};
        Link *link;
        DnsScope *scope;
        DnsServer *route_only_server, *fallback_server;
        union in_addr_union route_only_address = { .in.s_addr = htobe32(0xc0000235) },
                          fallback_address = { .in.s_addr = htobe32(0xc0000236) };

        ASSERT_OK(link_new(&manager, &link, 1));
        link->default_route = false;
        ASSERT_OK(dns_scope_new(&manager, &scope, DNS_SCOPE_LINK, link, /* delegate= */ NULL,
                                DNS_PROTOCOL_DNS, AF_INET));
        link->unicast_scope = scope;
        ASSERT_OK(dns_server_new(&manager, &route_only_server, DNS_SERVER_LINK, link,
                                 /* delegate= */ NULL, AF_INET, &route_only_address, 53, /* ifindex= */ 0,
                                 /* server_name= */ NULL, RESOLVE_CONFIG_SOURCE_DBUS));
        ASSERT_OK(dns_server_new(&manager, &fallback_server, DNS_SERVER_FALLBACK, /* link= */ NULL,
                                 /* delegate= */ NULL, AF_INET, &fallback_address, 53, /* ifindex= */ 0,
                                 /* server_name= */ NULL, RESOLVE_CONFIG_SOURCE_DBUS));

        ASSERT_OK(manager_compile_dns_servers(&manager, &servers));
        ASSERT_EQ(ordered_set_size(servers), 0u);

        dns_server_unlink_all(manager.fallback_dns_servers);
        manager.links = hashmap_free(manager.links);
}

/* ================================================================
 * manager_get_dnssec_mode()
 * ================================================================ */

TEST(manager_get_dnssec_mode_no_crypto) {
        Manager manager = {
                .dnssec_crypto = -EOPNOTSUPP,
        };

        /* Without libcrypto we can't validate, so allow-downgrade would always downgrade… */
        manager.dnssec_mode = DNSSEC_ALLOW_DOWNGRADE;
        ASSERT_EQ(manager_get_dnssec_mode(&manager), DNSSEC_NO);
        ASSERT_FALSE(manager_dnssec_supported(&manager));

        /* … but DNSSEC=yes stays, so that lookups fail instead */
        manager.dnssec_mode = DNSSEC_YES;
        ASSERT_EQ(manager_get_dnssec_mode(&manager), DNSSEC_YES);

        manager.dnssec_mode = DNSSEC_NO;
        ASSERT_EQ(manager_get_dnssec_mode(&manager), DNSSEC_NO);

        manager.dnssec_crypto = 1;
        manager.dnssec_mode = DNSSEC_ALLOW_DOWNGRADE;
        ASSERT_EQ(manager_get_dnssec_mode(&manager), DNSSEC_ALLOW_DOWNGRADE);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
