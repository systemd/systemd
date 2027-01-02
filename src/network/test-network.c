/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/rtnetlink.h>
#include <net/if.h>

#include "sd-netlink.h"

#include "alloc-util.h"
#include "conf-parser.h"
#include "hashmap.h"
#include "hostname-setup.h"
#include "in-addr-prefix-util.h"
#include "netlink-util.h"
#include "network-internal.h"
#include "networkd-dhcp-prefix-delegation.h"
#include "networkd-link.h"
#include "networkd-manager.h"
#include "networkd-network.h"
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

TEST(dhcp6_pd_ownership) {
        _cleanup_(manager_freep) Manager *manager = NULL;
        _cleanup_(route_unrefp) Route *route = NULL;
        union in_addr_union prefix_addr, subnet1_addr, subnet2_addr;

        ASSERT_OK(manager_new(&manager, /* test_mode= */ true));
        ASSERT_OK(in_addr_from_string(AF_INET6, "2001:db8:100::", &prefix_addr));
        ASSERT_OK(in_addr_from_string(AF_INET6, "2001:db8:100:1::", &subnet1_addr));
        ASSERT_OK(in_addr_from_string(AF_INET6, "2001:db8:100:2::", &subnet2_addr));

        Network net1 = {
                .dhcp = ADDRESS_FAMILY_IPV6,
                .dhcp6_use_pd_prefix = true,
                .dhcp6_client_start_mode = DHCP6_CLIENT_START_MODE_SOLICIT,
                .dhcp6_pd_prefix_route_type = RTN_UNREACHABLE,
                .dhcp6_route_table = RT_TABLE_MAIN,
                .dhcp6_route_table_set = true,
        };
        Network net2 = {
                .dhcp = ADDRESS_FAMILY_IPV6,
                .dhcp6_use_pd_prefix = true,
                .dhcp6_client_start_mode = DHCP6_CLIENT_START_MODE_SOLICIT,
                .dhcp6_pd_prefix_route_type = RTN_UNREACHABLE,
                .dhcp6_route_table = RT_TABLE_MAIN,
                .dhcp6_route_table_set = true,
        };

        Link link1 = {
                .manager = manager,
                .ifindex = 10,
                .ifname = (char*) "uplink1",
                .state = LINK_STATE_CONFIGURED,
                .network = &net1,
        };
        Link link2 = {
                .manager = manager,
                .ifindex = 11,
                .ifname = (char*) "uplink2",
                .state = LINK_STATE_CONFIGURED,
                .network = &net2,
        };

        ASSERT_OK(hashmap_ensure_put(&manager->links_by_index, /* hash_ops= */ NULL, INT_TO_PTR(link1.ifindex), &link1));
        ASSERT_OK(hashmap_ensure_put(&manager->links_by_index, /* hash_ops= */ NULL, INT_TO_PTR(link2.ifindex), &link2));

        ASSERT_OK(in_addr_prefix_add(&link2.dhcp6_pd_prefixes, &(const struct in_addr_prefix) {
                .family = AF_INET6,
                .prefixlen = 56,
                .address = prefix_addr,
        }));

        ASSERT_OK(route_new(&route));
        route->source = NETWORK_CONFIG_SOURCE_DHCP6;
        route->family = AF_INET6;
        route->dst = prefix_addr;
        route->dst_prefixlen = 56;
        route->table = RT_TABLE_MAIN;
        route->type = RTN_UNREACHABLE;

        Link *retaining = NULL;
        ASSERT_OK(dhcp6_pd_find_retaining_reject_uplink(manager, &link1, route, &retaining));
        ASSERT_PTR_EQ(retaining, &link2);
        ASSERT_TRUE(manager_has_other_dhcp6_pd_uplink(manager, &link1));

        /* Different route table or reject route type must not match. */
        net2.dhcp6_route_table = 212;
        ASSERT_ERROR(dhcp6_pd_find_retaining_reject_uplink(manager, &link1, route, /* ret= */ NULL), ENOENT);
        net2.dhcp6_route_table = RT_TABLE_MAIN;

        net2.dhcp6_pd_prefix_route_type = RTN_BLACKHOLE;
        ASSERT_ERROR(dhcp6_pd_find_retaining_reject_uplink(manager, &link1, route, /* ret= */ NULL), ENOENT);
        net2.dhcp6_pd_prefix_route_type = RTN_UNSPEC;
        ASSERT_ERROR(dhcp6_pd_find_retaining_reject_uplink(manager, &link1, route, /* ret= */ NULL), ENOENT);
        net2.dhcp6_pd_prefix_route_type = RTN_UNREACHABLE;

        /* Failed, unmanaged, information-request, or PD-disabled uplinks must not retain prefixes. */
        link2.state = LINK_STATE_FAILED;
        ASSERT_ERROR(dhcp6_pd_find_retaining_reject_uplink(manager, &link1, route, /* ret= */ NULL), ENOENT);
        ASSERT_FALSE(manager_has_other_dhcp6_pd_uplink(manager, &link1));
        link2.state = LINK_STATE_UNMANAGED;
        ASSERT_ERROR(dhcp6_pd_find_retaining_reject_uplink(manager, &link1, route, /* ret= */ NULL), ENOENT);
        link2.state = LINK_STATE_CONFIGURED;

        net2.dhcp6_use_pd_prefix = false;
        ASSERT_ERROR(dhcp6_pd_find_retaining_reject_uplink(manager, &link1, route, /* ret= */ NULL), ENOENT);
        ASSERT_FALSE(manager_has_other_dhcp6_pd_uplink(manager, &link1));
        net2.dhcp6_use_pd_prefix = true;

        net2.dhcp6_client_start_mode = DHCP6_CLIENT_START_MODE_INFORMATION_REQUEST;
        ASSERT_ERROR(dhcp6_pd_find_retaining_reject_uplink(manager, &link1, route, /* ret= */ NULL), ENOENT);
        ASSERT_FALSE(manager_has_other_dhcp6_pd_uplink(manager, &link1));
        net2.dhcp6_client_start_mode = DHCP6_CLIENT_START_MODE_SOLICIT;

        /* dhcp_pd_drop_link() must purge subnet prefix mappings belonging to the dropped link only. */
        struct in6_addr *s1 = newdup(struct in6_addr, &subnet1_addr.in6, 1);
        struct in6_addr *s2 = newdup(struct in6_addr, &subnet2_addr.in6, 1);
        ASSERT_NOT_NULL(s1);
        ASSERT_NOT_NULL(s2);
        ASSERT_OK(hashmap_ensure_put(&manager->links_by_dhcp_pd_subnet_prefix, &in6_addr_hash_ops_free, s1, &link1));
        ASSERT_OK(hashmap_ensure_put(&manager->links_by_dhcp_pd_subnet_prefix, &in6_addr_hash_ops_free, s2, &link2));

        dhcp_pd_drop_link(&link1);
        ASSERT_NULL(hashmap_get(manager->links_by_dhcp_pd_subnet_prefix, &subnet1_addr.in6));
        ASSERT_PTR_EQ(hashmap_get(manager->links_by_dhcp_pd_subnet_prefix, &subnet2_addr.in6), &link2);

        link2.dhcp6_pd_prefixes = set_free(link2.dhcp6_pd_prefixes);
        ASSERT_PTR_EQ(hashmap_remove(manager->links_by_index, INT_TO_PTR(link1.ifindex)), &link1);
        ASSERT_PTR_EQ(hashmap_remove(manager->links_by_index, INT_TO_PTR(link2.ifindex)), &link2);
}

DEFINE_TEST_MAIN(LOG_INFO);
