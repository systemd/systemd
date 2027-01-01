/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <limits.h>
#include <net/if.h>
#include <string.h>

#include "sd-event.h"
#include "sd-netlink.h"

#include "alloc-util.h"
#include "conf-parser.h"
#include "hash-funcs.h"
#include "hashmap.h"
#include "hostname-setup.h"
#include "netlink-util.h"
#include "network-internal.h"
#include "networkd-address.h"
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
#include "time-util.h"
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
        ASSERT_TRUE(set_isempty(manager->request_queue));
}

TEST(request_netlink_handler_called) {
        test_request_netlink_handler_one(/* detach= */ false);
}

TEST(request_netlink_handler_detached) {
        test_request_netlink_handler_one(/* detach= */ true);
}

typedef struct RequestDispatchTest {
        Manager *manager;
        Request *cancel;
        struct RequestDispatchTest *unblock;
        struct RequestDispatchTest *requeue;
        unsigned calls;
        int async_ifindex;
        bool blocked;
        bool fail;
        bool drop_link;
        bool self_detach;
        bool send_async;
        bool queue_remove;
        bool remove_handled;
        bool expect_remove_empty;
} RequestDispatchTest;

static void queue_dispatch_test(Manager *manager, RequestDispatchTest *data, Request **ret);

static int test_remove_request_handler(sd_netlink *rtnl, sd_netlink_message *message, RemoveRequest *req) {
        RequestDispatchTest *data = ASSERT_PTR(ASSERT_PTR(req)->userdata);

        assert(rtnl);
        assert(message);

        data->remove_handled = true;
        return 0;
}

static sd_netlink_message* test_new_getlink(sd_netlink *rtnl, int ifindex) {
        sd_netlink_message *m = NULL;

        ASSERT_OK(sd_rtnl_message_new_link(rtnl, &m, RTM_GETLINK, ifindex));
        return m;
}

static sd_netlink_message* test_new_lo_getlink(sd_netlink *rtnl) {
        int ifindex = (int) if_nametoindex("lo");

        ASSERT_GT(ifindex, 0);
        return test_new_getlink(rtnl, ifindex);
}

static int test_request_dispatch(Request *req, Link *link, void *userdata) {
        RequestDispatchTest *data = ASSERT_PTR(userdata);

        data->calls++;
        if (data->expect_remove_empty)
                ASSERT_TRUE(ordered_set_isempty(req->manager->remove_request_queue));
        if (data->self_detach)
                request_detach(req);
        if (data->drop_link)
                ASSERT_OK(link_drop_requests(ASSERT_PTR(link), _NETWORK_CONFIG_SOURCE_INVALID));
        if (data->cancel)
                request_detach(TAKE_PTR(data->cancel));
        if (data->requeue)
                queue_dispatch_test(ASSERT_PTR(data->manager), TAKE_PTR(data->requeue), /* ret= */ NULL);
        if (!data->blocked && data->unblock)
                data->unblock->blocked = false;
        if (data->queue_remove) {
                _cleanup_(sd_netlink_message_unrefp) sd_netlink_message *m =
                        data->async_ifindex > 0 ? test_new_getlink(data->manager->rtnl, data->async_ifindex)
                                                : test_new_lo_getlink(data->manager->rtnl);

                ASSERT_OK_POSITIVE(remove_request_add(
                                data->manager,
                                /* link= */ NULL,
                                data,
                                /* unref_func= */ NULL,
                                data->manager->rtnl,
                                m,
                                test_remove_request_handler));
                data->queue_remove = false;
        }
        if (data->send_async) {
                /* Use an invalid ifindex when specified so the kernel replies with a compact
                 * NLMSG_ERROR that cannot overflow a small unprivileged socket receive buffer. */
                _cleanup_(sd_netlink_message_unrefp) sd_netlink_message *m =
                        data->async_ifindex > 0 ? test_new_getlink(data->manager->rtnl, data->async_ifindex)
                                                : test_new_lo_getlink(data->manager->rtnl);

                ASSERT_OK(request_call_netlink_async(data->manager->rtnl, m, req));
                data->send_async = false;
        }
        if (data->fail)
                return -EINVAL;
        return !data->blocked;
}

static void queue_dispatch_test(Manager *manager, RequestDispatchTest *data, Request **ret) {
        ASSERT_OK_POSITIVE(manager_queue_request_full(
                        manager,
                        REQUEST_TYPE_ADDRESS_LABEL,
                        data,
                        /* free_func= */ NULL,
                        trivial_hash_func,
                        trivial_compare_func,
                        test_request_dispatch,
                        /* counter= */ NULL,
                        /* netlink_handler= */ NULL,
                        ret));
}

static void queue_link_dispatch_test(Link *link, RequestDispatchTest *data, Request **ret) {
        ASSERT_OK_POSITIVE(link_queue_request_full(
                        link,
                        REQUEST_TYPE_ADDRESS_LABEL,
                        data,
                        /* free_func= */ NULL,
                        trivial_hash_func,
                        trivial_compare_func,
                        test_request_dispatch,
                        /* counter= */ NULL,
                        /* netlink_handler= */ NULL,
                        ret));
}

static int test_address_request_never_called(Request *req, Link *link, void *userdata) {
        assert_not_reached();
}

static void queue_link_address_stub(Link *link, Address *addr, Request **ret) {
        ASSERT_OK_POSITIVE(link_queue_request_full(
                        link,
                        REQUEST_TYPE_ADDRESS,
                        addr,
                        /* free_func= */ NULL,
                        trivial_hash_func,
                        trivial_compare_func,
                        test_address_request_never_called,
                        /* counter= */ NULL,
                        /* netlink_handler= */ NULL,
                        ret));
}

static Link* test_link_new(Manager *manager, int ifindex, const char *ifname) {
        Link *link;

        ASSERT_NOT_NULL(link = new(Link, 1));
        *link = (Link) {
                .n_ref = 1,
                .manager = manager,
                .ifindex = ifindex,
                .ifname = ASSERT_NOT_NULL(strdup(ifname)),
                .state = LINK_STATE_UNMANAGED,
                .automatic_reconfigure_ratelimit = {
                        .interval = USEC_INFINITY,
                        .burst = 1,
                },
        };
        return link;
}

static int test_post_handler(sd_event_source *s, void *userdata) {
        Manager *manager = ASSERT_PTR(userdata);

        ASSERT_OK(manager_process_requests(manager));
        return 0;
}

static int test_noop_defer_handler(sd_event_source *s, void *userdata) {
        return 0;
}

TEST(request_dispatch_requeue) {
        _cleanup_(manager_freep) Manager *manager = NULL;
        RequestDispatchTest followup1 = {}, followup2 = {}, followup4 = {};
        /* Exercise self-detach + requeue both mid-list (self_detach) and at the tail (followup3). */
        RequestDispatchTest followup3 = { .requeue = &followup4, .self_detach = true };
        RequestDispatchTest first = { .requeue = &followup1 };
        RequestDispatchTest second = { .requeue = &followup2 };
        RequestDispatchTest self_detach = { .requeue = &followup3, .self_detach = true };

        ASSERT_OK(manager_new(&manager, /* test_mode= */ true));
        first.manager = second.manager = self_detach.manager = followup3.manager = manager;

        queue_dispatch_test(manager, &first, /* ret= */ NULL);
        queue_dispatch_test(manager, &second, /* ret= */ NULL);
        queue_dispatch_test(manager, &self_detach, /* ret= */ NULL);

        ASSERT_OK_ZERO(manager_process_requests(manager));
        ASSERT_EQ(first.calls, 1U);
        ASSERT_EQ(second.calls, 1U);
        ASSERT_EQ(self_detach.calls, 1U);
        ASSERT_EQ(followup1.calls, 1U);
        ASSERT_EQ(followup2.calls, 1U);
        ASSERT_EQ(followup3.calls, 1U);
        ASSERT_EQ(followup4.calls, 1U);
        ASSERT_TRUE(set_isempty(manager->request_queue));
        ASSERT_NULL(manager->pending_requests);
        ASSERT_NULL(manager->pending_requests_tail);
}

TEST(request_dispatch_cancel_pending) {
        _cleanup_(manager_freep) Manager *manager = NULL;
        RequestDispatchTest blocked = { .blocked = true }, cancel[8] = {}, canceled[8] = {};
        RequestDispatchTest last = {}, tail_canceled = {}, cancel_head = {};
        Request *blocked_req = NULL;

        ASSERT_OK(manager_new(&manager, /* test_mode= */ true));
        queue_dispatch_test(manager, &blocked, &blocked_req);
        for (size_t i = 0; i < ELEMENTSOF(cancel); i++) {
                queue_dispatch_test(manager, &cancel[i], /* ret= */ NULL);
                queue_dispatch_test(manager, &canceled[i], &cancel[i].cancel);
        }
        queue_dispatch_test(manager, &last, /* ret= */ NULL);
        queue_dispatch_test(manager, &tail_canceled, &last.cancel);

        ASSERT_OK_POSITIVE(manager_process_requests(manager));
        ASSERT_EQ(blocked.calls, 1U);
        for (size_t i = 0; i < ELEMENTSOF(cancel); i++) {
                ASSERT_EQ(cancel[i].calls, 1U);
                ASSERT_EQ(canceled[i].calls, 0U);
        }
        ASSERT_EQ(last.calls, 1U);
        ASSERT_EQ(tail_canceled.calls, 0U);
        ASSERT_EQ(set_size(manager->request_queue), 1U);
        ASSERT_PTR_EQ(manager->pending_requests, manager->pending_requests_tail);

        ASSERT_OK_ZERO(manager_process_requests(manager));
        ASSERT_EQ(blocked.calls, 2U);

        /* Cancelling an already-visited head request leaves pending_requests empty and must not
         * ask for an empty retry pass. */
        cancel_head.cancel = blocked_req;
        queue_dispatch_test(manager, &cancel_head, /* ret= */ NULL);
        ASSERT_OK_ZERO(manager_process_requests(manager));
        ASSERT_EQ(blocked.calls, 3U);
        ASSERT_EQ(cancel_head.calls, 1U);
        ASSERT_TRUE(set_isempty(manager->request_queue));
        ASSERT_NULL(manager->pending_requests);
        ASSERT_NULL(manager->pending_requests_tail);
}

TEST(request_dispatch_synchronous_completion) {
        _cleanup_(manager_freep) Manager *manager = NULL;
        RequestDispatchTest step3 = { .blocked = true };
        RequestDispatchTest step2 = { .blocked = true, .unblock = &step3 };
        RequestDispatchTest step1 = { .unblock = &step2 };
        int enabled = 0;

        ASSERT_OK(manager_new(&manager, /* test_mode= */ true));
        ASSERT_OK(sd_event_new(&manager->event));
        ASSERT_OK(sd_event_add_post(manager->event, /* ret= */ NULL, test_post_handler, manager));
        ASSERT_OK(sd_event_add_defer(
                        manager->event, /* ret= */ NULL, test_noop_defer_handler, /* userdata= */ NULL));

        queue_dispatch_test(manager, &step3, /* ret= */ NULL);
        queue_dispatch_test(manager, &step2, /* ret= */ NULL);
        queue_dispatch_test(manager, &step1, /* ret= */ NULL);

        /* Verify that the oneshot defer retry event source drives multi-pass synchronous chains
         * across post-handler turns without any external I/O wakeup. */
        for (unsigned i = 0; i < 16; i++) {
                int r = sd_event_run(manager->event, /* timeout= */ 0);
                ASSERT_OK(r);
                if (r == 0)
                        break;
        }

        ASSERT_EQ(step1.calls, 1U);
        ASSERT_EQ(step2.calls, 2U);
        ASSERT_EQ(step3.calls, 3U);
        ASSERT_TRUE(set_isempty(manager->request_queue));
        ASSERT_NOT_NULL(manager->request_retry_event_source);
        ASSERT_OK(sd_event_source_get_enabled(manager->request_retry_event_source, &enabled));
        ASSERT_EQ(enabled, SD_EVENT_OFF);
}

TEST(request_dispatch_failure) {
        _cleanup_(manager_freep) Manager *manager = NULL;
        RequestDispatchTest parked = { .blocked = true };
        RequestDispatchTest failing = { .fail = true };
        RequestDispatchTest normal = {};

        ASSERT_OK(manager_new(&manager, /* test_mode= */ true));
        queue_dispatch_test(manager, &parked, /* ret= */ NULL);
        queue_dispatch_test(manager, &failing, /* ret= */ NULL);
        queue_dispatch_test(manager, &normal, /* ret= */ NULL);

        ASSERT_OK_POSITIVE(manager_process_requests(manager));
        ASSERT_EQ(failing.calls, 1U);
        ASSERT_EQ(normal.calls, 1U);
        ASSERT_EQ(parked.calls, 1U);
        ASSERT_OK_ZERO(manager_process_requests(manager));
        ASSERT_EQ(parked.calls, 2U);
        ASSERT_EQ(set_size(manager->request_queue), 1U);
}

TEST(request_dispatch_link_failure) {
        _cleanup_(manager_freep) Manager *manager = NULL;
        _cleanup_(link_unrefp) Link *link1 = NULL, *link2 = NULL;
        RequestDispatchTest parked = { .blocked = true };
        RequestDispatchTest failing = { .fail = true };
        RequestDispatchTest link2_normal = {};

        ASSERT_OK(manager_new(&manager, /* test_mode= */ true));
        ASSERT_OK(sd_event_new(&manager->event));
        ASSERT_OK(sd_netlink_open(&manager->rtnl));
        link1 = test_link_new(manager, INT_MAX - 1, "test1");
        link2 = test_link_new(manager, INT_MAX, "test2");

        /* Failure on link1 triggers link_enter_failed(link1) without aborting dispatch for link2. */
        queue_link_dispatch_test(link2, &parked, /* ret= */ NULL);
        queue_link_dispatch_test(link1, &failing, /* ret= */ NULL);
        queue_link_dispatch_test(link2, &link2_normal, /* ret= */ NULL);

        ASSERT_NOT_NULL(link1->requests);
        ASSERT_PTR_EQ(link1->requests, link1->requests_tail);
        ASSERT_NOT_NULL(link2->requests);
        ASSERT_NOT_NULL(link2->requests_tail);

        ASSERT_OK_POSITIVE(manager_process_requests(manager));
        ASSERT_EQ(failing.calls, 1U);
        ASSERT_EQ(link2_normal.calls, 1U);
        ASSERT_EQ(parked.calls, 1U);
        ASSERT_OK_ZERO(manager_process_requests(manager));
        ASSERT_EQ(parked.calls, 2U);
        ASSERT_EQ(link1->state, LINK_STATE_INITIALIZED);
        ASSERT_NULL(link1->requests);
        ASSERT_NULL(link1->requests_tail);
        ASSERT_NOT_NULL(link2->requests);
        ASSERT_PTR_EQ(link2->requests, link2->requests_tail);
        ASSERT_EQ(set_size(manager->request_queue), 1U);

        /* Drain the async RTM_GETLINK sent by link_reconfigure() while manager is still alive. */
        ASSERT_EQ(netlink_get_reply_callback_count(manager->rtnl), 1U);
        ASSERT_OK_POSITIVE(sd_netlink_wait(manager->rtnl, 5 * USEC_PER_SEC));
        ASSERT_OK_POSITIVE(sd_netlink_process(manager->rtnl, /* ret= */ NULL));
        ASSERT_EQ(netlink_get_reply_callback_count(manager->rtnl), 0U);
        ASSERT_EQ(link1->state, LINK_STATE_FAILED);

        /* Once ratelimited, link_enter_failed(link1) synchronously runs link_stop_engines() ->
         * ndisc_flush() -> link_drop_requests(link1, NETWORK_CONFIG_SOURCE_NDISC), advancing the
         * cursor past link1's NDisc request mid-pass without aborting link2. */
        link1->state = LINK_STATE_CONFIGURING;
        RequestDispatchTest failing_ratelimited = { .fail = true };
        RequestDispatchTest link2_after_ratelimit = {};
        Address ndisc_dropped = { .n_ref = 1, .family = AF_INET6, .source = NETWORK_CONFIG_SOURCE_NDISC };

        queue_link_dispatch_test(link1, &failing_ratelimited, /* ret= */ NULL);
        queue_link_address_stub(link1, &ndisc_dropped, /* ret= */ NULL);
        queue_link_dispatch_test(link2, &link2_after_ratelimit, /* ret= */ NULL);

        ASSERT_OK_POSITIVE(manager_process_requests(manager));
        ASSERT_EQ(failing_ratelimited.calls, 1U);
        ASSERT_EQ(link2_after_ratelimit.calls, 1U);
        ASSERT_EQ(link1->state, LINK_STATE_FAILED);
        ASSERT_NULL(link1->requests);
        ASSERT_NULL(link1->requests_tail);
        ASSERT_OK_ZERO(manager_process_requests(manager));
        ASSERT_EQ(parked.calls, 4U);

        /* Selective per-source link_drop_requests() must preserve remaining head/tail links. */
        Address static_head = { .n_ref = 1, .family = AF_INET6, .source = NETWORK_CONFIG_SOURCE_STATIC };
        Address ndisc_mid = { .n_ref = 1, .family = AF_INET6, .source = NETWORK_CONFIG_SOURCE_NDISC };
        Address dhcp4_keep = { .n_ref = 1, .family = AF_INET6, .source = NETWORK_CONFIG_SOURCE_DHCP4 };
        Address ndisc_tail = { .n_ref = 1, .family = AF_INET6, .source = NETWORK_CONFIG_SOURCE_NDISC };
        Request *req_head = NULL, *req_keep = NULL;

        queue_link_address_stub(link1, &static_head, &req_head);
        queue_link_address_stub(link1, &ndisc_mid, /* ret= */ NULL);
        queue_link_address_stub(link1, &dhcp4_keep, &req_keep);
        queue_link_address_stub(link1, &ndisc_tail, /* ret= */ NULL);

        ASSERT_OK(link_drop_requests(link1, NETWORK_CONFIG_SOURCE_NDISC));
        ASSERT_PTR_EQ(link1->requests, req_head);
        ASSERT_PTR_EQ(link1->requests_tail, req_keep);
        ASSERT_PTR_EQ(req_head->requests_by_link_next, req_keep);
        ASSERT_NULL(req_keep->requests_by_link_next);
        ASSERT_OK(link_drop_requests(link1, _NETWORK_CONFIG_SOURCE_INVALID));
        ASSERT_NULL(link1->requests);
        ASSERT_NULL(link1->requests_tail);

        /* Dropping all requests on link1 mid-pass detaches both in-flight waiting_reply requests
         * and pending requests, advancing the cursor past link1's entries without touching link2. */
        RequestDispatchTest link1_async = { .manager = manager, .send_async = true };
        RequestDispatchTest dropper = { .drop_link = true };
        RequestDispatchTest link1_dropped1 = {}, link1_dropped2 = {};
        RequestDispatchTest link2_after = {};

        queue_link_dispatch_test(link1, &link1_async, /* ret= */ NULL);
        queue_link_dispatch_test(link1, &dropper, /* ret= */ NULL);
        queue_link_dispatch_test(link1, &link1_dropped1, /* ret= */ NULL);
        queue_link_dispatch_test(link1, &link1_dropped2, /* ret= */ NULL);
        queue_link_dispatch_test(link2, &link2_after, /* ret= */ NULL);

        ASSERT_OK_POSITIVE(manager_process_requests(manager));
        ASSERT_EQ(link1_async.calls, 1U);
        ASSERT_EQ(dropper.calls, 1U);
        ASSERT_EQ(link1_dropped1.calls, 0U);
        ASSERT_EQ(link1_dropped2.calls, 0U);
        ASSERT_EQ(link2_after.calls, 1U);
        ASSERT_OK_ZERO(manager_process_requests(manager));
        ASSERT_EQ(parked.calls, 6U);
        ASSERT_EQ(netlink_get_reply_callback_count(manager->rtnl), 0U);
        ASSERT_NULL(link1->requests);
        ASSERT_NULL(link1->requests_tail);
        ASSERT_NOT_NULL(link2->requests);
        ASSERT_PTR_EQ(link2->requests, link2->requests_tail);
        ASSERT_EQ(set_size(manager->request_queue), 1U);

        ASSERT_OK(link_drop_requests(link2, _NETWORK_CONFIG_SOURCE_INVALID));
        ASSERT_NULL(link2->requests);
        ASSERT_NULL(link2->requests_tail);
        ASSERT_TRUE(set_isempty(manager->request_queue));
        ASSERT_NULL(manager->pending_requests);
        ASSERT_NULL(manager->pending_requests_tail);
}

TEST(request_dispatch_reply_threshold) {
        _cleanup_(manager_freep) Manager *manager = NULL;
        RequestDispatchTest parked = { .blocked = true };
        RequestDispatchTest trigger_retry = {};
        RequestDispatchTest async_reqs[REPLY_CALLBACK_COUNT_THRESHOLD] = {};
        RequestDispatchTest after_threshold = {};

        ASSERT_OK(manager_new(&manager, /* test_mode= */ true));
        ASSERT_OK(sd_event_new(&manager->event));
        ASSERT_OK(sd_netlink_open(&manager->rtnl));

        queue_dispatch_test(manager, &parked, /* ret= */ NULL);
        queue_dispatch_test(manager, &trigger_retry, /* ret= */ NULL);
        for (size_t i = 0; i < ELEMENTSOF(async_reqs); i++) {
                async_reqs[i].manager = manager;
                async_reqs[i].send_async = true;
                async_reqs[i].async_ifindex = INT_MAX;
                queue_dispatch_test(manager, &async_reqs[i], /* ret= */ NULL);
        }
        queue_dispatch_test(manager, &after_threshold, /* ret= */ NULL);

        /* Must stop cleanly once the reply callback threshold is reached, without arming the
         * defer retry source even though a previous synchronous completion detached. */
        ASSERT_OK_ZERO(manager_process_requests(manager));
        ASSERT_NULL(manager->request_retry_event_source);
        ASSERT_EQ(parked.calls, 1U);
        ASSERT_EQ(trigger_retry.calls, 1U);
        for (size_t i = 0; i < ELEMENTSOF(async_reqs); i++)
                ASSERT_EQ(async_reqs[i].calls, 1U);
        ASSERT_EQ(after_threshold.calls, 0U);
        ASSERT_EQ(netlink_get_reply_callback_count(manager->rtnl), REPLY_CALLBACK_COUNT_THRESHOLD);

        while (netlink_get_reply_callback_count(manager->rtnl) > 0) {
                ASSERT_OK_POSITIVE(sd_netlink_wait(manager->rtnl, 5 * USEC_PER_SEC));
                ASSERT_OK(sd_netlink_process(manager->rtnl, /* ret= */ NULL));
        }

        ASSERT_OK_POSITIVE(manager_process_requests(manager));
        ASSERT_EQ(after_threshold.calls, 1U);
        ASSERT_EQ(parked.calls, 2U);
        ASSERT_OK_ZERO(manager_process_requests(manager));
        ASSERT_EQ(parked.calls, 3U);
        ASSERT_EQ(set_size(manager->request_queue), 1U);
}

TEST(request_dispatch_remove_before_next) {
        _cleanup_(manager_freep) Manager *manager = NULL;
        RequestDispatchTest first = { .queue_remove = true };
        RequestDispatchTest second = { .expect_remove_empty = true };
        RequestDispatchTest tail_remove = { .queue_remove = true };
        RequestDispatchTest remove_batch[REPLY_CALLBACK_COUNT_THRESHOLD + 1] = {};
        RequestDispatchTest blocked_by_remove = {};

        ASSERT_OK(manager_new(&manager, /* test_mode= */ true));
        ASSERT_OK(sd_netlink_open(&manager->rtnl));
        first.manager = tail_remove.manager = manager;

        queue_dispatch_test(manager, &first, /* ret= */ NULL);
        queue_dispatch_test(manager, &second, /* ret= */ NULL);
        queue_dispatch_test(manager, &tail_remove, /* ret= */ NULL);

        /* Remove requests queued both mid-pass and by the final request must be sent immediately. */
        ASSERT_OK_ZERO(manager_process_requests(manager));
        ASSERT_EQ(first.calls, 1U);
        ASSERT_EQ(second.calls, 1U);
        ASSERT_EQ(tail_remove.calls, 1U);
        ASSERT_TRUE(set_isempty(manager->request_queue));
        ASSERT_TRUE(ordered_set_isempty(manager->remove_request_queue));
        ASSERT_EQ(netlink_get_reply_callback_count(manager->rtnl), 2U);

        while (netlink_get_reply_callback_count(manager->rtnl) > 0) {
                ASSERT_OK_POSITIVE(sd_netlink_wait(manager->rtnl, 5 * USEC_PER_SEC));
                ASSERT_OK(sd_netlink_process(manager->rtnl, /* ret= */ NULL));
        }
        ASSERT_TRUE(first.remove_handled);
        ASSERT_TRUE(tail_remove.remove_handled);

        /* When remove_request_queue hits REPLY_CALLBACK_COUNT_THRESHOLD and cannot be fully
         * drained, pending requests must wait until replies make room for the remaining removes. */
        for (size_t i = 0; i < ELEMENTSOF(remove_batch); i++) {
                _cleanup_(sd_netlink_message_unrefp) sd_netlink_message *m =
                        test_new_getlink(manager->rtnl, INT_MAX);

                ASSERT_OK_POSITIVE(remove_request_add(
                                manager,
                                /* link= */ NULL,
                                &remove_batch[i],
                                /* unref_func= */ NULL,
                                manager->rtnl,
                                m,
                                test_remove_request_handler));
        }
        queue_dispatch_test(manager, &blocked_by_remove, /* ret= */ NULL);

        ASSERT_OK_ZERO(manager_process_requests(manager));
        ASSERT_EQ(blocked_by_remove.calls, 0U);
        ASSERT_EQ(ordered_set_size(manager->remove_request_queue), 1U);
        ASSERT_EQ(netlink_get_reply_callback_count(manager->rtnl), REPLY_CALLBACK_COUNT_THRESHOLD);

        while (netlink_get_reply_callback_count(manager->rtnl) > 0) {
                ASSERT_OK_POSITIVE(sd_netlink_wait(manager->rtnl, 5 * USEC_PER_SEC));
                ASSERT_OK(sd_netlink_process(manager->rtnl, /* ret= */ NULL));
        }

        ASSERT_OK_ZERO(manager_process_requests(manager));
        ASSERT_EQ(blocked_by_remove.calls, 1U);
        ASSERT_TRUE(ordered_set_isempty(manager->remove_request_queue));
        ASSERT_TRUE(set_isempty(manager->request_queue));

        while (netlink_get_reply_callback_count(manager->rtnl) > 0) {
                ASSERT_OK_POSITIVE(sd_netlink_wait(manager->rtnl, 5 * USEC_PER_SEC));
                ASSERT_OK(sd_netlink_process(manager->rtnl, /* ret= */ NULL));
        }
        for (size_t i = 0; i < ELEMENTSOF(remove_batch); i++)
                ASSERT_TRUE(remove_batch[i].remove_handled);
}

TEST(request_dispatch_waiting_reply_skipped) {
        _cleanup_(manager_freep) Manager *manager = NULL;
        RequestDispatchTest async_req = { .send_async = true };
        RequestDispatchTest sync_req = {};
        Request *orig_req = NULL, *dup_req = NULL;
        unsigned counter = 0;

        ASSERT_OK(manager_new(&manager, /* test_mode= */ true));
        ASSERT_OK(sd_netlink_open(&manager->rtnl));
        async_req.manager = manager;

        ASSERT_OK_POSITIVE(manager_queue_request_full(
                        manager,
                        REQUEST_TYPE_ADDRESS_LABEL,
                        &async_req,
                        /* free_func= */ NULL,
                        trivial_hash_func,
                        trivial_compare_func,
                        test_request_dispatch,
                        &counter,
                        /* netlink_handler= */ NULL,
                        &orig_req));
        ASSERT_EQ(counter, 1U);
        queue_dispatch_test(manager, &sync_req, /* ret= */ NULL);

        ASSERT_OK_ZERO(manager_process_requests(manager));
        ASSERT_EQ(async_req.calls, 1U);
        ASSERT_EQ(sync_req.calls, 1U);
        ASSERT_EQ(set_size(manager->request_queue), 1U);
        ASSERT_NULL(manager->pending_requests);
        ASSERT_NULL(manager->pending_requests_tail);

        /* Duplicate request while waiting_reply must deduplicate without re-entering pending_requests. */
        ASSERT_OK_ZERO(manager_queue_request_full(
                        manager,
                        REQUEST_TYPE_ADDRESS_LABEL,
                        &async_req,
                        /* free_func= */ NULL,
                        trivial_hash_func,
                        trivial_compare_func,
                        test_request_dispatch,
                        &counter,
                        /* netlink_handler= */ NULL,
                        &dup_req));
        ASSERT_PTR_EQ(dup_req, orig_req);
        ASSERT_EQ(counter, 1U);
        ASSERT_NULL(manager->pending_requests);

        /* Re-running dispatch must not revisit requests waiting for a netlink reply. */
        ASSERT_OK_ZERO(manager_process_requests(manager));
        ASSERT_EQ(async_req.calls, 1U);

        ASSERT_OK(sd_netlink_wait(manager->rtnl, /* timeout= */ 0));
        ASSERT_OK_POSITIVE(sd_netlink_process(manager->rtnl, /* ret= */ NULL));
        ASSERT_EQ(counter, 0U);
        ASSERT_TRUE(set_isempty(manager->request_queue));

        /* Once the reply has been handled and detached, the same key can be queued again. */
        queue_dispatch_test(manager, &async_req, /* ret= */ NULL);
        ASSERT_OK_ZERO(manager_process_requests(manager));
        ASSERT_EQ(async_req.calls, 2U);
        ASSERT_TRUE(set_isempty(manager->request_queue));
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

DEFINE_TEST_MAIN(LOG_INFO);
