/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/socket.h>

#include "sd-event.h"

#include "dns-packet.h"
#include "fd-util.h"
#include "hashmap.h"
#include "ordered-set.h"
#include "resolved-conf.h"
#include "resolved-dns-scope.h"
#include "resolved-dns-server.h"
#include "resolved-link.h"
#include "resolved-manager.h"
#include "tests.h"
#include "time-util.h"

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

        fd = socket(AF_INET, SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC, 0);
        ASSERT_OK_ERRNO(fd);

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
 * manager_arm_mdns_withdrawal_retransmit()
 * ================================================================ */

/* The runtime withdrawals go out a second time a second after the first. A later batch pushes that out to a
 * second after itself, but no further than two seconds after the batch that armed it, or a steady stream of
 * withdrawals could defer it forever; an overdue one goes right away. Once it has gone out, the next batch
 * arms it afresh. */
TEST(manager_arm_mdns_withdrawal_retransmit) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        Manager manager = {};
        usec_t before, after, due;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        for (unsigned i = 0; i < 2; i++) {
                before = now(CLOCK_BOOTTIME);
                manager_arm_mdns_withdrawal_retransmit(&manager);
                after = now(CLOCK_BOOTTIME);
                ASSERT_NOT_NULL(manager.mdns_withdrawal_retransmit_event_source);
                ASSERT_OK(sd_event_source_get_time(manager.mdns_withdrawal_retransmit_event_source, &due));
                ASSERT_GE(due, usec_add(before, USEC_PER_SEC));
                ASSERT_LE(due, usec_add(after, USEC_PER_SEC));
                ASSERT_GE(manager.mdns_withdrawal_queued_since, before);
                ASSERT_LE(manager.mdns_withdrawal_queued_since, after);

                /* A batch half a second after the first: a second after itself. */
                manager.mdns_withdrawal_queued_since =
                        usec_sub_unsigned(now(CLOCK_BOOTTIME), USEC_PER_SEC / 2);
                before = now(CLOCK_BOOTTIME);
                manager_arm_mdns_withdrawal_retransmit(&manager);
                after = now(CLOCK_BOOTTIME);
                ASSERT_OK(sd_event_source_get_time(manager.mdns_withdrawal_retransmit_event_source, &due));
                ASSERT_GE(due, usec_add(before, USEC_PER_SEC));
                ASSERT_LE(due, usec_add(after, USEC_PER_SEC));

                /* A batch one and a half seconds after the first: two seconds after the first. */
                manager.mdns_withdrawal_queued_since =
                        usec_sub_unsigned(now(CLOCK_BOOTTIME), 3 * USEC_PER_SEC / 2);
                manager_arm_mdns_withdrawal_retransmit(&manager);
                ASSERT_OK(sd_event_source_get_time(manager.mdns_withdrawal_retransmit_event_source, &due));
                ASSERT_EQ(due, manager.mdns_withdrawal_queued_since + 2 * USEC_PER_SEC);

                /* Overdue, e.g. after a suspend: right away. */
                manager.mdns_withdrawal_queued_since =
                        usec_sub_unsigned(now(CLOCK_BOOTTIME), 3 * USEC_PER_SEC);
                before = now(CLOCK_BOOTTIME);
                manager_arm_mdns_withdrawal_retransmit(&manager);
                after = now(CLOCK_BOOTTIME);
                ASSERT_OK(sd_event_source_get_time(manager.mdns_withdrawal_retransmit_event_source, &due));
                ASSERT_GE(due, before);
                ASSERT_LE(due, after);

                /* It has gone out: the next round starts afresh. */
                manager.mdns_withdrawal_retransmit_event_source =
                        sd_event_source_disable_unref(manager.mdns_withdrawal_retransmit_event_source);
        }
}

/* ================================================================
 * manager_schedule_dnssd_rename()
 * ================================================================ */

/* Schedule the rename pass and check its delay exactly, bracketed by the clock around the call. */
static void assert_scheduled_in(Manager *m, bool conflict, usec_t delay) {
        usec_t before, after, due;

        before = now(CLOCK_BOOTTIME);
        manager_schedule_dnssd_rename(m, conflict);
        after = now(CLOCK_BOOTTIME);

        ASSERT_NOT_NULL(m->dnssd_rename_event_source);
        ASSERT_OK(sd_event_source_get_time(m->dnssd_rename_event_source, &due));
        ASSERT_GE(due, usec_add(before, delay));
        ASSERT_LE(due, usec_add(after, delay));

        m->dnssd_rename_event_source = sd_event_source_disable_unref(m->dnssd_rename_event_source);
}

/* The rename waits a second after a conflict, and five seconds if fifteen conflicts happened within the
 * last ten seconds (RFC 6762 section 8.1), and a second again once the oldest of them is older than that. A
 * service found to await a new name again does not count. */
TEST(manager_schedule_dnssd_rename_delays) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        Manager manager = {};

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        /* RFC 6762 section 8.1: fifteen conflicts within any ten-second period. */
        ASSERT_EQ(DNSSD_CONFLICT_BURST, 15u);
        ASSERT_EQ(DNSSD_CONFLICT_PERIOD_USEC, 10 * USEC_PER_SEC);

        for (unsigned i = 1; i <= DNSSD_CONFLICT_BURST; i++)
                assert_scheduled_in(&manager, /* conflict= */ true,
                                    i < DNSSD_CONFLICT_BURST ? USEC_PER_SEC : 5 * USEC_PER_SEC);

        /* Found again while the last fifteen conflicts are still recent: five seconds, and it does not
         * count, so the first of the fifteen is still the oldest. */
        assert_scheduled_in(&manager, /* conflict= */ false, 5 * USEC_PER_SEC);
        ASSERT_EQ(manager.dnssd_conflict_next, 0u);

        FOREACH_ELEMENT(u, manager.dnssd_conflict_usec)
                *u = MAX(usec_sub_unsigned(*u, DNSSD_CONFLICT_PERIOD_USEC + 1), 1u);
        assert_scheduled_in(&manager, /* conflict= */ false, USEC_PER_SEC);
}

/* A pass already pending keeps its time, unless fifteen conflicts within ten seconds call for five
 * seconds: then it moves out to that. */
TEST(manager_schedule_dnssd_rename_pending_pass) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        Manager manager = {};
        usec_t before, after, due;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        manager_schedule_dnssd_rename(&manager, /* conflict= */ true);
        ASSERT_NOT_NULL(manager.dnssd_rename_event_source);
        ASSERT_OK(sd_event_source_set_time(manager.dnssd_rename_event_source, 1));

        for (unsigned i = 2; i < DNSSD_CONFLICT_BURST; i++) {
                manager_schedule_dnssd_rename(&manager, /* conflict= */ true);
                ASSERT_OK(sd_event_source_get_time(manager.dnssd_rename_event_source, &due));
                ASSERT_EQ(due, 1u);
        }

        before = now(CLOCK_BOOTTIME);
        manager_schedule_dnssd_rename(&manager, /* conflict= */ true);
        after = now(CLOCK_BOOTTIME);
        ASSERT_OK(sd_event_source_get_time(manager.dnssd_rename_event_source, &due));
        ASSERT_GE(due, usec_add(before, 5 * USEC_PER_SEC));
        ASSERT_LE(due, usec_add(after, 5 * USEC_PER_SEC));

        manager.dnssd_rename_event_source = sd_event_source_disable_unref(manager.dnssd_rename_event_source);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
