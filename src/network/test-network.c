/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/rtnetlink.h>
#include <net/if.h>

#include "sd-netlink.h"

#include "alloc-util.h"
#include "conf-parser.h"
#include "hashmap.h"
#include "hostname-setup.h"
#include "netlink-util.h"
#include "network-internal.h"
#include "networkd-link.h"
#include "networkd-manager.h"
#include "networkd-queue.h"
#include "networkd-route.h"
#include "networkd-route-metric.h"
#include "networkd-route-util.h"
#include "ordered-set.h"
#include "set.h"
#include "strv.h"
#include "tests.h"
#include "vrf.h"

TEST(deserialize_in_addr) {
        _cleanup_free_ struct in_addr *addresses = NULL;
        _cleanup_free_ struct in6_addr *addresses6 = NULL;
        union in_addr_union a, b, c, d, e, f;
        static const char *addresses_string = "192.168.0.1 0:0:0:0:0:FFFF:204.152.189.116 192.168.0.2 ::1 192.168.0.3 1:0:0:0:0:0:0:8";

        ASSERT_ERROR(in_addr_from_string(AF_INET, "0:0:0:0:0:FFFF:204.152.189.116", &a), EINVAL);
        ASSERT_ERROR(in_addr_from_string(AF_INET6, "192.168.0.1", &d), EINVAL);

        ASSERT_OK(in_addr_from_string(AF_INET, "192.168.0.1", &a));
        ASSERT_OK(in_addr_from_string(AF_INET, "192.168.0.2", &b));
        ASSERT_OK(in_addr_from_string(AF_INET, "192.168.0.3", &c));
        ASSERT_OK(in_addr_from_string(AF_INET6, "0:0:0:0:0:FFFF:204.152.189.116", &d));
        ASSERT_OK(in_addr_from_string(AF_INET6, "::1", &e));
        ASSERT_OK(in_addr_from_string(AF_INET6, "1:0:0:0:0:0:0:8", &f));

        ASSERT_OK_EQ(deserialize_in_addrs(&addresses, addresses_string), 3);
        ASSERT_NOT_NULL(addresses);
        ASSERT_TRUE(in4_addr_equal(&a.in, &addresses[0]));
        ASSERT_TRUE(in4_addr_equal(&b.in, &addresses[1]));
        ASSERT_TRUE(in4_addr_equal(&c.in, &addresses[2]));

        ASSERT_OK_EQ(deserialize_in6_addrs(&addresses6, addresses_string), 3);
        ASSERT_NOT_NULL(addresses6);
        ASSERT_TRUE(in6_addr_equal(&d.in6, &addresses6[0]));
        ASSERT_TRUE(in6_addr_equal(&e.in6, &addresses6[1]));
        ASSERT_TRUE(in6_addr_equal(&f.in6, &addresses6[2]));
}

static void test_route_tables_one(Manager *manager, const char *name, uint32_t number) {
        _cleanup_free_ char *str = NULL, *expected = NULL, *num_str = NULL;
        uint32_t t;

        if (!STR_IN_SET(name, "default", "main", "local")) {
                ASSERT_STREQ(hashmap_get(manager->route_table_names_by_number, UINT32_TO_PTR(number)), name);
                ASSERT_EQ(PTR_TO_UINT32(hashmap_get(manager->route_table_numbers_by_name, name)), number);
        }

        ASSERT_OK(asprintf(&expected, "%s(%" PRIu32 ")", name, number));
        ASSERT_OK(manager_get_route_table_to_string(manager, number, /* append_num= */ true, &str));
        ASSERT_STREQ(str, expected);

        str = mfree(str);

        ASSERT_OK(manager_get_route_table_to_string(manager, number, /* append_num= */ false, &str));
        ASSERT_STREQ(str, name);

        ASSERT_OK(manager_get_route_table_from_string(manager, name, &t));
        ASSERT_EQ(t, number);

        ASSERT_OK(asprintf(&num_str, "%" PRIu32, number));
        ASSERT_OK(manager_get_route_table_from_string(manager, num_str, &t));
        ASSERT_EQ(t, number);
}

TEST(route_tables) {
        _cleanup_(manager_freep) Manager *manager = NULL;

        ASSERT_OK(manager_new(&manager, /* test_mode= */ true));
        ASSERT_OK(manager_setup(manager));

        ASSERT_OK(config_parse_route_table_names("manager", "filename", 1, "section", 1, "RouteTable", /* ltype= */ 0, "hoge:123 foo:456 aaa:111", manager, manager));
        ASSERT_OK(config_parse_route_table_names("manager", "filename", 1, "section", 1, "RouteTable", /* ltype= */ 0, "bbb:11111 ccc:22222", manager, manager));
        ASSERT_OK(config_parse_route_table_names("manager", "filename", 1, "section", 1, "RouteTable", /* ltype= */ 0, "ddd:22222", manager, manager));

        test_route_tables_one(manager, "hoge", 123);
        test_route_tables_one(manager, "foo", 456);
        test_route_tables_one(manager, "aaa", 111);
        test_route_tables_one(manager, "bbb", 11111);
        test_route_tables_one(manager, "ccc", 22222);

        ASSERT_FALSE(hashmap_contains(manager->route_table_numbers_by_name, "ddd"));

        test_route_tables_one(manager, "default", 253);
        test_route_tables_one(manager, "main", 254);
        test_route_tables_one(manager, "local", 255);

        ASSERT_OK(config_parse_route_table_names("manager", "filename", 1, "section", 1, "RouteTable", /* ltype= */ 0, "", manager, manager));
        ASSERT_NULL(manager->route_table_names_by_number);
        ASSERT_NULL(manager->route_table_numbers_by_name);

        /* Invalid pairs */
        ASSERT_OK(config_parse_route_table_names("manager", "filename", 1, "section", 1, "RouteTable", /* ltype= */ 0, "main:123 default:333 local:999", manager, manager));
        ASSERT_OK(config_parse_route_table_names("manager", "filename", 1, "section", 1, "RouteTable", /* ltype= */ 0, "xxx:253 yyy:254 local:255", manager, manager));
        ASSERT_OK(config_parse_route_table_names("manager", "filename", 1, "section", 1, "RouteTable", /* ltype= */ 0, "1234:321 :567 hoge:foo aaa:-888", manager, manager));
        ASSERT_NULL(manager->route_table_names_by_number);
        ASSERT_NULL(manager->route_table_numbers_by_name);

        test_route_tables_one(manager, "default", 253);
        test_route_tables_one(manager, "main", 254);
        test_route_tables_one(manager, "local", 255);
}

TEST(vrf_table) {
        _cleanup_(manager_freep) Manager *manager = NULL;
        Vrf vrf = {};

        ASSERT_OK(manager_new(&manager, /* test_mode= */ true));
        ASSERT_OK(manager_setup(manager));

        vrf.meta.manager = manager;

        ASSERT_OK(config_parse_vrf_table("netdev", "filename", 1, "VRF", 1, "Table", /* ltype= */ 0, "default", &vrf.table, &vrf));
        ASSERT_EQ(vrf.table, 253U);

        ASSERT_OK(config_parse_route_table_names("manager", "filename", 1, "section", 1, "RouteTable", /* ltype= */ 0, "vrf-test:1234", manager, manager));
        ASSERT_OK(config_parse_vrf_table("netdev", "filename", 1, "VRF", 1, "Table", /* ltype= */ 0, "vrf-test", &vrf.table, &vrf));
        ASSERT_EQ(vrf.table, 1234U);

        ASSERT_OK(config_parse_vrf_table("netdev", "filename", 1, "VRF", 1, "Table", /* ltype= */ 0, "5678", &vrf.table, &vrf));
        ASSERT_EQ(vrf.table, 5678U);

        ASSERT_OK(config_parse_vrf_table("netdev", "filename", 1, "VRF", 1, "Table", /* ltype= */ 0, "no-such-table", &vrf.table, &vrf));
        ASSERT_EQ(vrf.table, 5678U);
}

static int test_request_process(Request *req, Link *link, void *userdata) {
        assert_not_reached();
}

static int test_request_netlink_handler(
                sd_netlink *rtnl,
                sd_netlink_message *message,
                Request *req,
                Link *link,
                void *userdata) {

        assert(rtnl);
        assert(message);
        assert(req);
        assert(!link);
        assert(userdata);

        *(bool*) userdata = true;
        return 0;
}

static void test_request_netlink_handler_one(bool detach) {
        _cleanup_(manager_freep) Manager *manager = NULL;
        _cleanup_(sd_netlink_unrefp) sd_netlink *rtnl = NULL;
        _cleanup_(sd_netlink_message_unrefp) sd_netlink_message *message = NULL;
        bool handler_called = false;
        unsigned counter = 0;
        Request *req;

        ASSERT_OK(manager_new(&manager, /* test_mode= */ true));
        ASSERT_OK(sd_netlink_open(&rtnl));

        ASSERT_OK_POSITIVE(manager_queue_request_full(
                        manager,
                        REQUEST_TYPE_ADDRESS_LABEL,
                        &handler_called,
                        /* free_func= */ NULL,
                        /* hash_func= */ NULL,
                        /* compare_func= */ NULL,
                        test_request_process,
                        &counter,
                        test_request_netlink_handler,
                        &req));
        ASSERT_EQ(counter, 1U);

        int ifindex = (int) if_nametoindex("lo");
        ASSERT_GT(ifindex, 0);
        ASSERT_OK(sd_rtnl_message_new_link(rtnl, &message, RTM_GETLINK, ifindex));
        ASSERT_OK(request_call_netlink_async(rtnl, message, req));
        ASSERT_EQ(netlink_get_reply_callback_count(rtnl), 1U);

        if (detach) {
                request_detach(req);
                ASSERT_EQ(counter, 0U);
                ASSERT_EQ(netlink_get_reply_callback_count(rtnl), 0U);
        }

        ASSERT_OK(sd_netlink_wait(rtnl, /* timeout= */ 0));
        ASSERT_OK_POSITIVE(sd_netlink_process(rtnl, /* ret= */ NULL));

        ASSERT_EQ(handler_called, !detach);
        ASSERT_EQ(counter, 0U);
        ASSERT_EQ(netlink_get_reply_callback_count(rtnl), 0U);
        ASSERT_TRUE(ordered_set_isempty(manager->request_queue));
}

TEST(request_netlink_handler_called) {
        test_request_netlink_handler_one(/* detach= */ false);
}

TEST(request_netlink_handler_detached) {
        test_request_netlink_handler_one(/* detach= */ true);
}

TEST(manager_enumerate) {
        _cleanup_(manager_freep) Manager *manager = NULL;

        ASSERT_OK(manager_new(&manager, /* test_mode= */ true));
        ASSERT_OK(manager_setup(manager));

        /* TODO: should_reload, is false if the config dirs do not exist, so we can't do this test here, move
         * it to a test for paths_check_timestamps directly. */
        if (ASSERT_OK_OR(manager_load_config(manager), -EPERM) < 0)
                return (void) log_tests_skipped("Cannot load configuration files");

        ASSERT_OK(manager_enumerate(manager));
}

static int parse_route_rto_min(Route *route, const char *value) {
        return config_parse_route_metric("network", "test.network", 3, "Route", 1,
                                         "TCPRetransmissionTimeoutSec", RTAX_RTO_MIN, value,
                                         /* data= */ NULL, route);
}

TEST(route_metric_rto_min) {
        _cleanup_(sd_netlink_message_unrefp) sd_netlink_message *message = NULL;
        _cleanup_(sd_netlink_unrefp) sd_netlink *rtnl = NULL;
        _cleanup_(route_unrefp) Route *configured = NULL, *received = NULL;

        ASSERT_OK(route_new(&configured));
        ASSERT_OK(config_section_new("test.network", 1, &configured->section));
        configured->family = AF_INET;
        ASSERT_OK(route_new(&received));
        ASSERT_OK(sd_netlink_open(&rtnl));

        ASSERT_OK_POSITIVE(parse_route_rto_min(configured, "300s"));
        ASSERT_EQ(route_metric_get(&configured->metric, RTAX_LOCK), 0U);
        ASSERT_OK(route_section_verify(configured));
        ASSERT_OK(sd_rtnl_message_new_route(rtnl, &message, RTM_NEWROUTE, AF_INET, RTPROT_STATIC));
        ASSERT_OK(route_metric_set_netlink_message(&configured->metric, message));
        ASSERT_OK(sd_netlink_message_rewind(message, rtnl));
        ASSERT_OK(route_metric_read_netlink_message(&received->metric, message));
        ASSERT_EQ(route_metric_get(&received->metric, RTAX_RTO_MIN), 300000U);
        ASSERT_EQ(route_metric_get(&received->metric, RTAX_LOCK), 1U << RTAX_RTO_MIN);
        ASSERT_EQ(route_metric_compare_func(&configured->metric, &received->metric), 0);

        ASSERT_OK_ZERO(parse_route_rto_min(configured, "0s"));
        ASSERT_EQ(route_metric_compare_func(&configured->metric, &received->metric), 0);

        /* An existing route with the same RTO but without the lock must compare unequal. */
        message = sd_netlink_message_unref(message);
        received = route_unref(received);
        ASSERT_OK(route_new(&received));
        ASSERT_OK(sd_rtnl_message_new_route(rtnl, &message, RTM_NEWROUTE, AF_INET, RTPROT_STATIC));
        ASSERT_OK(sd_netlink_message_open_container(message, RTA_METRICS));
        ASSERT_OK(sd_netlink_message_append_u32(message, RTAX_RTO_MIN, 300000U));
        ASSERT_OK(sd_netlink_message_close_container(message));
        ASSERT_OK(sd_netlink_message_rewind(message, rtnl));
        ASSERT_OK(route_metric_read_netlink_message(&received->metric, message));
        ASSERT_EQ(route_metric_get(&received->metric, RTAX_RTO_MIN), 300000U);
        ASSERT_EQ(route_metric_get(&received->metric, RTAX_LOCK), 0U);
        ASSERT_NE(route_metric_compare_func(&configured->metric, &received->metric), 0);

        ASSERT_OK_POSITIVE(parse_route_rto_min(configured, ""));
        ASSERT_OK(route_section_verify(configured));
        ASSERT_EQ(configured->metric.n_metrics, 0U);

        /* Clearing the RTO must leave other metric locks intact. */
        ASSERT_OK(route_metric_set(&configured->metric, RTAX_MTU, 1400));
        ASSERT_OK(route_metric_set(&configured->metric, RTAX_LOCK, 1U << RTAX_MTU));
        ASSERT_OK_POSITIVE(parse_route_rto_min(configured, "300s"));
        ASSERT_OK(route_section_verify(configured));
        ASSERT_EQ(route_metric_get(&configured->metric, RTAX_LOCK), (1U << RTAX_MTU) | (1U << RTAX_RTO_MIN));
        ASSERT_OK_POSITIVE(parse_route_rto_min(configured, ""));
        ASSERT_OK(route_section_verify(configured));
        ASSERT_EQ(route_metric_get(&configured->metric, RTAX_LOCK), 1U << RTAX_MTU);
        ASSERT_EQ(route_metric_get(&configured->metric, RTAX_RTO_MIN), 0U);
}

TEST(dhcp_hostname_shorten_overlong) {
        _cleanup_free_ char *s = NULL;

        /* simple hostname, no actions, no errors */
        ASSERT_OK_ZERO(shorten_overlong("name1", &s));
        ASSERT_STREQ(s, "name1");
        s = mfree(s);

        /* simple fqdn, no actions, no errors */
        ASSERT_OK_ZERO(shorten_overlong("name1.example.com", &s));
        ASSERT_STREQ(s, "name1.example.com");
        s = mfree(s);

        /* overlong fqdn, cut to first dot, no errors */
        ASSERT_OK_POSITIVE(shorten_overlong("name1.test-dhcp-this-one-here-is-a-very-very-long-domain.example.com", &s));
        ASSERT_STREQ(s, "name1");
        s = mfree(s);

        /* overlong hostname, cut to HOST_MAX_LEN, no errors */
        ASSERT_OK_POSITIVE(shorten_overlong("test-dhcp-this-one-here-is-a-very-very-long-hostname-without-domainname", &s));
        ASSERT_STREQ(s, "test-dhcp-this-one-here-is-a-very-very-long-hostname-without-dom");
        s = mfree(s);

        /* overlong fqdn, cut to first dot, empty result error */
        ASSERT_ERROR(shorten_overlong(".test-dhcp-this-one-here-is-a-very-very-long-hostname.example.com", &s), EDOM);
        ASSERT_NULL(s);
}

typedef struct TestRouteSpec {
        unsigned link_flags;
        int family;
        int gw_family;
        const char *gw;
        uint8_t scope;
        uint32_t priority;
        unsigned char dst_prefixlen;
        unsigned char src_prefixlen;
        uint32_t table;
        unsigned char type;
        bool unconfigured;
        bool expected;
} TestRouteSpec;

static Route* test_add_route(Manager *manager, int ifindex, const TestRouteSpec *spec) {
        _cleanup_(route_unrefp) Route *route = NULL;

        ASSERT_OK(route_new(&route));
        route->family = spec->family;
        route->scope = spec->scope;
        route->priority = spec->priority;
        route->dst_prefixlen = spec->dst_prefixlen;
        route->src_prefixlen = spec->src_prefixlen;
        route->table = spec->table ?: RT_TABLE_MAIN;
        route->type = spec->type ?: RTN_UNICAST;
        route->nexthop.ifindex = ifindex;
        if (!spec->unconfigured)
                route_enter_configured(route);

        if (spec->gw) {
                int gw_family = spec->gw_family ?: spec->family;

                route->nexthop.family = gw_family;
                ASSERT_OK(in_addr_from_string(gw_family, spec->gw, &route->nexthop.gw));
        }

        ASSERT_OK_POSITIVE(set_ensure_put(&manager->routes, &route_hash_ops_unref, route));
        return TAKE_PTR(route);
}

TEST(link_find_default_gateway) {
        static const TestRouteSpec cases[] = {
                /* Loopback links must never be treated as having a default gateway. */
                { .link_flags = IFF_LOOPBACK, .family = AF_INET,  .scope = RT_SCOPE_LINK,                         .expected = false },
                { .link_flags = IFF_LOOPBACK, .family = AF_INET6, .scope = RT_SCOPE_UNIVERSE,                     .expected = false },
                { .link_flags = IFF_LOOPBACK, .family = AF_INET,  .gw = "192.0.2.1", .scope = RT_SCOPE_UNIVERSE,  .expected = false },

                /* Invalid scopes, non-default prefixes, non-main tables, non-unicast, and unconfigured routes. */
                { .family = AF_INET,  .scope = RT_SCOPE_HOST,                                                     .expected = false },
                { .family = AF_INET,  .scope = RT_SCOPE_NOWHERE,                                                  .expected = false },
                { .family = AF_INET,  .scope = RT_SCOPE_SITE,                                                     .expected = false },
                { .family = AF_INET,  .gw = "192.0.2.1", .scope = RT_SCOPE_SITE,                                  .expected = false },
                { .family = AF_INET,  .gw = "192.0.2.1", .scope = RT_SCOPE_LINK,                                  .expected = false },
                { .family = AF_INET,  .gw_family = AF_INET6, .gw = "fe80::1", .scope = RT_SCOPE_LINK,             .expected = false },
                { .family = AF_INET,  .scope = RT_SCOPE_LINK,     .dst_prefixlen = 24,                            .expected = false },
                { .family = AF_INET6, .scope = RT_SCOPE_UNIVERSE, .src_prefixlen = 64,                            .expected = false },
                { .family = AF_INET,  .scope = RT_SCOPE_LINK,     .table = 100,                                   .expected = false },
                { .family = AF_INET,  .scope = RT_SCOPE_UNIVERSE, .type = RTN_BLACKHOLE,                          .expected = false },
                { .family = AF_INET6, .scope = RT_SCOPE_UNIVERSE, .type = RTN_UNREACHABLE,                        .expected = false },
                { .family = AF_INET,  .scope = RT_SCOPE_LINK,     .type = RTN_MULTICAST,                          .expected = false },
                { .family = AF_INET,  .scope = RT_SCOPE_LINK,     .unconfigured = true,                           .expected = false },

                /* Accepted gatewayed (including RFC 5549 IPv4-via-IPv6) and on-link default routes. */
                { .family = AF_INET,  .gw = "192.0.2.1", .scope = RT_SCOPE_UNIVERSE,                              .expected = true  },
                { .family = AF_INET6, .gw = "fe80::1",   .scope = RT_SCOPE_UNIVERSE,                              .expected = true  },
                { .family = AF_INET,  .gw_family = AF_INET6, .gw = "fe80::1", .scope = RT_SCOPE_UNIVERSE,         .expected = true  },
                { .family = AF_INET,  .scope = RT_SCOPE_LINK,                                                     .expected = true  },
                { .family = AF_INET,  .scope = RT_SCOPE_UNIVERSE,                                                 .expected = true  },
                { .family = AF_INET6, .scope = RT_SCOPE_UNIVERSE,                                                 .expected = true  },
                { .link_flags = IFF_POINTOPOINT, .family = AF_INET,  .scope = RT_SCOPE_LINK,                      .expected = true  },
                { .link_flags = IFF_POINTOPOINT, .family = AF_INET6, .scope = RT_SCOPE_UNIVERSE,                  .expected = true  },
                { .link_flags = IFF_NOARP,       .family = AF_INET,  .scope = RT_SCOPE_LINK,                      .expected = true  },
                { .link_flags = IFF_NOARP,       .family = AF_INET6, .scope = RT_SCOPE_UNIVERSE,                  .expected = true  },
                { .link_flags = IFF_BROADCAST,   .family = AF_INET,  .scope = RT_SCOPE_LINK,                      .expected = true  },
        };

        _cleanup_(manager_freep) Manager *manager = NULL;

        ASSERT_OK(manager_new(&manager, /* test_mode= */ true));

        Link link = {
                .manager = manager,
                .ifindex = 2,
        };

        FOREACH_ELEMENT(c, cases) {
                Route *r, *found = NULL;

                set_clear(manager->routes);
                link.flags = IFF_UP | c->link_flags;
                r = test_add_route(manager, link.ifindex, c);

                ASSERT_EQ(link_find_default_gateway(&link, c->family, &found), c->expected);
                ASSERT_PTR_EQ(found, c->expected ? r : NULL);
                ASSERT_EQ(link_has_default_gateway(&link, c->family), c->expected);
        }
}

TEST(manager_find_uplink) {
        _cleanup_(manager_freep) Manager *manager = NULL;
        Link *uplink = NULL;

        ASSERT_OK(manager_new(&manager, /* test_mode= */ true));

        Link lo = {
                .manager = manager,
                .ifindex = 1,
                .flags = IFF_UP | IFF_LOOPBACK,
                .state = LINK_STATE_CONFIGURED,
        };
        Link eth = {
                .manager = manager,
                .ifindex = 2,
                .flags = IFF_UP,
                .state = LINK_STATE_CONFIGURED,
        };
        Link p2p = {
                .manager = manager,
                .ifindex = 3,
                .flags = IFF_UP | IFF_POINTOPOINT,
                .state = LINK_STATE_CONFIGURED,
        };

        ASSERT_OK_POSITIVE(hashmap_ensure_put(&manager->links_by_index, &trivial_hash_ops, INT_TO_PTR(lo.ifindex), &lo));
        ASSERT_OK_POSITIVE(hashmap_ensure_put(&manager->links_by_index, &trivial_hash_ops, INT_TO_PTR(eth.ifindex), &eth));
        ASSERT_OK_POSITIVE(hashmap_ensure_put(&manager->links_by_index, &trivial_hash_ops, INT_TO_PTR(p2p.ifindex), &p2p));

        /* Loopback routes must never be selected. */
        test_add_route(manager, lo.ifindex, &(TestRouteSpec) { .family = AF_INET, .scope = RT_SCOPE_LINK, .priority = 0 });
        test_add_route(manager, lo.ifindex, &(TestRouteSpec) { .family = AF_INET6, .scope = RT_SCOPE_UNIVERSE, .priority = 0 });
        ASSERT_ERROR(manager_find_uplink(manager, AF_INET, /* exclude= */ NULL, &uplink), ENOENT);
        ASSERT_ERROR(manager_find_uplink(manager, AF_INET6, /* exclude= */ NULL, &uplink), ENOENT);

        /* Priority comparison and exclusion across gatewayed and on-link default routes. */
        test_add_route(manager, eth.ifindex, &(TestRouteSpec) { .family = AF_INET, .gw = "192.0.2.1", .scope = RT_SCOPE_UNIVERSE, .priority = 1024 });
        test_add_route(manager, p2p.ifindex, &(TestRouteSpec) { .family = AF_INET, .scope = RT_SCOPE_LINK, .priority = 500 });
        ASSERT_OK(manager_find_uplink(manager, AF_INET, /* exclude= */ NULL, &uplink));
        ASSERT_PTR_EQ(uplink, &p2p);
        ASSERT_OK(manager_find_uplink(manager, AF_INET, /* exclude= */ &p2p, &uplink));
        ASSERT_PTR_EQ(uplink, &eth);

        /* Lower priority (higher precedence) route on eth wins over p2p. */
        test_add_route(manager, eth.ifindex, &(TestRouteSpec) { .family = AF_INET, .gw = "192.0.2.2", .scope = RT_SCOPE_UNIVERSE, .priority = 100 });
        ASSERT_OK(manager_find_uplink(manager, AF_INET, /* exclude= */ NULL, &uplink));
        ASSERT_PTR_EQ(uplink, &eth);

        /* IPv6 on-link default route selects p2p for AF_INET6. */
        test_add_route(manager, p2p.ifindex, &(TestRouteSpec) { .family = AF_INET6, .scope = RT_SCOPE_UNIVERSE, .priority = 1024 });
        ASSERT_OK(manager_find_uplink(manager, AF_INET6, /* exclude= */ NULL, &uplink));
        ASSERT_PTR_EQ(uplink, &p2p);
}

DEFINE_TEST_MAIN(LOG_INFO);
