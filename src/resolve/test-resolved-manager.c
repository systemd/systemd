/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/socket.h>

#include "dns-packet.h"
#include "fd-util.h"
#include "hashmap.h"
#include "ordered-set.h"
#include "resolve-util.h"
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

/* ================ Priority=, PriorityStaggerSec=, PriorityHoldSec= ================ */

TEST(config_parse_dns_priority) {
        int priority = DNS_PRIORITY_UNSET;

        ASSERT_OK_POSITIVE(config_parse_dns_priority(
                          /* unit= */ NULL, "resolved.conf", 1, "Resolve", 1, "Priority", /* ltype= */ 0,
                          "10", &priority, /* userdata= */ NULL));
        ASSERT_EQ(priority, 10);

        ASSERT_OK_POSITIVE(config_parse_dns_priority(
                          /* unit= */ NULL, "resolved.conf", 2, "Resolve", 1, "Priority", /* ltype= */ 0,
                          "2147483647", &priority, /* userdata= */ NULL));
        ASSERT_EQ(priority, DNS_PRIORITY_MAX);

        /* Out of range and invalid values are ignored. */
        ASSERT_OK_ZERO(config_parse_dns_priority(
                          /* unit= */ NULL, "resolved.conf", 3, "Resolve", 1, "Priority", /* ltype= */ 0,
                          "2147483648", &priority, /* userdata= */ NULL));
        ASSERT_OK_ZERO(config_parse_dns_priority(
                          /* unit= */ NULL, "resolved.conf", 4, "Resolve", 1, "Priority", /* ltype= */ 0,
                          "-1", &priority, /* userdata= */ NULL));
        ASSERT_OK_ZERO(config_parse_dns_priority(
                          /* unit= */ NULL, "resolved.conf", 5, "Resolve", 1, "Priority", /* ltype= */ 0,
                          "high", &priority, /* userdata= */ NULL));
        ASSERT_EQ(priority, DNS_PRIORITY_MAX);

        ASSERT_OK_POSITIVE(config_parse_dns_priority(
                          /* unit= */ NULL, "resolved.conf", 6, "Resolve", 1, "Priority", /* ltype= */ 0,
                          "", &priority, /* userdata= */ NULL));
        ASSERT_EQ(priority, DNS_PRIORITY_UNSET);
}

TEST(config_parse_priority_stagger_sec) {
        usec_t usec = 0;

        ASSERT_OK_POSITIVE(config_parse_priority_stagger_sec(
                          /* unit= */ NULL, "resolved.conf", 1, "Resolve", 1, "PriorityStaggerSec", /* ltype= */ 0,
                          "100ms", &usec, /* userdata= */ NULL));
        ASSERT_EQ(usec, 100 * USEC_PER_MSEC);

        ASSERT_OK_POSITIVE(config_parse_priority_stagger_sec(
                          /* unit= */ NULL, "resolved.conf", 2, "Resolve", 1, "PriorityStaggerSec", /* ltype= */ 0,
                          "10ms", &usec, /* userdata= */ NULL));
        ASSERT_EQ(usec, PRIORITY_STAGGER_USEC_MIN);

        ASSERT_OK_POSITIVE(config_parse_priority_stagger_sec(
                          /* unit= */ NULL, "resolved.conf", 3, "Resolve", 1, "PriorityStaggerSec", /* ltype= */ 0,
                          "2s", &usec, /* userdata= */ NULL));
        ASSERT_EQ(usec, PRIORITY_STAGGER_USEC_MAX);

        /* RFC 8305 asks for at least 10 ms between attempts, and recommends at most 2 s. */
        ASSERT_OK_ZERO(config_parse_priority_stagger_sec(
                          /* unit= */ NULL, "resolved.conf", 4, "Resolve", 1, "PriorityStaggerSec", /* ltype= */ 0,
                          "9ms", &usec, /* userdata= */ NULL));
        ASSERT_OK_ZERO(config_parse_priority_stagger_sec(
                          /* unit= */ NULL, "resolved.conf", 5, "Resolve", 1, "PriorityStaggerSec", /* ltype= */ 0,
                          "3s", &usec, /* userdata= */ NULL));
        ASSERT_OK_ZERO(config_parse_priority_stagger_sec(
                          /* unit= */ NULL, "resolved.conf", 6, "Resolve", 1, "PriorityStaggerSec", /* ltype= */ 0,
                          "0", &usec, /* userdata= */ NULL));
        ASSERT_EQ(usec, PRIORITY_STAGGER_USEC_MAX);

        ASSERT_OK_POSITIVE(config_parse_priority_stagger_sec(
                          /* unit= */ NULL, "resolved.conf", 7, "Resolve", 1, "PriorityStaggerSec", /* ltype= */ 0,
                          "", &usec, /* userdata= */ NULL));
        ASSERT_EQ(usec, PRIORITY_STAGGER_USEC_DEFAULT);
}

TEST(config_parse_priority_hold_sec) {
        usec_t usec = 1;

        ASSERT_OK_POSITIVE(config_parse_priority_hold_sec(
                          /* unit= */ NULL, "resolved.conf", 1, "Resolve", 1, "PriorityHoldSec", /* ltype= */ 0,
                          "0", &usec, /* userdata= */ NULL));
        ASSERT_EQ(usec, 0u);

        ASSERT_OK_POSITIVE(config_parse_priority_hold_sec(
                          /* unit= */ NULL, "resolved.conf", 2, "Resolve", 1, "PriorityHoldSec", /* ltype= */ 0,
                          "2s", &usec, /* userdata= */ NULL));
        ASSERT_EQ(usec, PRIORITY_HOLD_USEC_MAX);

        ASSERT_OK_ZERO(config_parse_priority_hold_sec(
                          /* unit= */ NULL, "resolved.conf", 3, "Resolve", 1, "PriorityHoldSec", /* ltype= */ 0,
                          "2001ms", &usec, /* userdata= */ NULL));
        ASSERT_EQ(usec, PRIORITY_HOLD_USEC_MAX);

        ASSERT_OK_POSITIVE(config_parse_priority_hold_sec(
                          /* unit= */ NULL, "resolved.conf", 4, "Resolve", 1, "PriorityHoldSec", /* ltype= */ 0,
                          "", &usec, /* userdata= */ NULL));
        ASSERT_EQ(usec, PRIORITY_HOLD_USEC_DEFAULT);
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

DEFINE_TEST_MAIN(LOG_DEBUG);
