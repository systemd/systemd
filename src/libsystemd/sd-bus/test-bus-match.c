/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-bus.h"

#include "bus-internal.h"
#include "bus-match.h"
#include "bus-message.h"
#include "log.h"
#include "memory-util.h"
#include "string-util.h"
#include "tests.h"

static bool mask[32];

static int filter(sd_bus_message *m, void *userdata, sd_bus_error *ret_error) {
        log_info("Ran %u", PTR_TO_UINT(userdata));
        ASSERT_LT(PTR_TO_UINT(userdata), ELEMENTSOF(mask));
        mask[PTR_TO_UINT(userdata)] = true;
        return 0;
}

static bool mask_contains(unsigned a[], unsigned n) {
        unsigned i, j;

        for (i = 0; i < ELEMENTSOF(mask); i++) {
                bool found = false;

                for (j = 0; j < n; j++)
                        if (a[j] == i) {
                                found = true;
                                break;
                        }

                if (found != mask[i])
                        return false;
        }

        return true;
}

static int match_add(sd_bus_slot *slots, BusMatchNode *root, const char *match, int value) {
        BusMatchComponent *components;
        size_t n_components;
        sd_bus_slot *s;
        int r;

        s = slots + value;

        r = bus_match_parse(match, &components, &n_components);
        if (r < 0)
                return r;

        CLEANUP_ARRAY(components, n_components, bus_match_parse_free);

        s->userdata = INT_TO_PTR(value);
        s->match_callback.callback = filter;

        return bus_match_add(root, components, n_components, &s->match_callback);
}

static void test_match_scope_one(const char *match, BusMatchScope scope) {
        BusMatchComponent *components = NULL;
        size_t n_components = 0;

        CLEANUP_ARRAY(components, n_components, bus_match_parse_free);

        ASSERT_OK(bus_match_parse(match, &components, &n_components));
        ASSERT_EQ((int) bus_match_get_scope(components, n_components), (int) scope);
}

TEST(match_scope) {
        test_match_scope_one("interface='foobar'", BUS_MATCH_GENERIC);
        test_match_scope_one("", BUS_MATCH_GENERIC);
        test_match_scope_one("interface='org.freedesktop.DBus.Local'", BUS_MATCH_LOCAL);
        test_match_scope_one("sender='org.freedesktop.DBus.Local'", BUS_MATCH_LOCAL);
        test_match_scope_one("member='gurke',path='/org/freedesktop/DBus/Local'", BUS_MATCH_LOCAL);
        test_match_scope_one("arg2='piep',sender='org.freedesktop.DBus',member='waldo'", BUS_MATCH_DRIVER);
}

static int test_bus_open(sd_bus **ret) {
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *bus = NULL;
        int r;

        r = sd_bus_open_user(&bus);
        if (r < 0)
                r = sd_bus_open_system(&bus);
        if (r < 0)
                return r;

        if (ret)
                *ret = TAKE_PTR(bus);
        return 0;
}

static sd_bus *modify_bus;
static BusMatchNode *modify_root;
static sd_bus_slot *modify_slots;

static int strv_uaf_modify_filter(sd_bus_message *m, void *userdata, sd_bus_error *ret_error) {
        /* Remove both argNhas matches from within the callback (as bus_slot_disconnect() would), which
         * frees the argNhas node that bus_match_run() is still iterating over the array values of. */
        ASSERT_OK(bus_match_remove(modify_root, &modify_slots[0].match_callback));
        ASSERT_OK(bus_match_remove(modify_root, &modify_slots[1].match_callback));
        modify_bus->match_callbacks_modified = true;
        return 0;
}

static int strv_uaf_noop_filter(sd_bus_message *m, void *userdata, sd_bus_error *ret_error) {
        return 0;
}

static void add_cb_match(BusMatchNode *root, sd_bus_slot *slot, const char *match, sd_bus_message_handler_t cb) {
        BusMatchComponent *components = NULL;
        size_t n_components = 0;

        CLEANUP_ARRAY(components, n_components, bus_match_parse_free);

        ASSERT_OK(bus_match_parse(match, &components, &n_components));
        slot->n_ref = 1; /* bus_match_run() refs the slot around each callback */
        slot->match_callback.callback = cb;
        ASSERT_OK(bus_match_add(root, components, n_components, &slot->match_callback));
}

/* Two argNhas= matches under the same node; the first callback frees that node. bus_match_run() must
 * not dereference it for the next array value. */
TEST(match_run_strv_modified) {
        _cleanup_(bus_match_free) BusMatchNode root = { .type = BUS_MATCH_ROOT };
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL;
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *bus = NULL;
        sd_bus_slot slots[2] = {};
        int r;

        r = test_bus_open(&bus);
        if (r < 0)
                return (void) log_tests_skipped_errno(r, "Failed to open bus");

        modify_bus = bus;
        modify_root = &root;
        modify_slots = slots;

        add_cb_match(&root, &slots[0], "arg0has='pi'", strv_uaf_modify_filter);
        add_cb_match(&root, &slots[1], "arg0has='pa'", strv_uaf_noop_filter);

        ASSERT_OK(sd_bus_message_new_signal(bus, &m, "/", "a.b", "c"));
        ASSERT_OK(sd_bus_message_append(m, "as", 2, "pi", "pa"));
        ASSERT_OK(sd_bus_message_seal(m, 1, /* timeout_usec= */ 0));

        /* Let the leaf gating pass for our synthetic message/matches. */
        m->read_counter = 1;
        bus->iteration_counter = 1;
        bus->match_callbacks_modified = false;

        ASSERT_OK_ZERO(bus_match_run(bus, &root, m));
}

TEST(match) {
        _cleanup_(bus_match_free) BusMatchNode root = {
                .type = BUS_MATCH_ROOT,
        };

        _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL;
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *bus = NULL;
        sd_bus_slot slots[19] = {};
        int r;

        ASSERT_OK(match_add(slots, &root, "arg2='wal\\'do',sender='foo',type='signal',interface='bar.x',", 1));
        ASSERT_OK(match_add(slots, &root, "arg2='wal\\'do2',sender='foo',type='signal',interface='bar.x',", 2));
        ASSERT_OK(match_add(slots, &root, "arg3='test',sender='foo',type='signal',interface='bar.x',", 3));
        ASSERT_OK(match_add(slots, &root, "arg3='test',sender='foo',type='method_call',interface='bar.x',", 4));
        ASSERT_OK(match_add(slots, &root, "", 5));
        ASSERT_OK(match_add(slots, &root, "interface='quux.x'", 6));
        ASSERT_OK(match_add(slots, &root, "interface='bar.x'", 7));
        ASSERT_OK(match_add(slots, &root, "member='waldo',path='/foo/bar'", 8));
        ASSERT_OK(match_add(slots, &root, "path='/foo/bar'", 9));
        ASSERT_OK(match_add(slots, &root, "path_namespace='/foo'", 10));
        ASSERT_OK(match_add(slots, &root, "path_namespace='/foo/quux'", 11));
        ASSERT_OK(match_add(slots, &root, "arg1='two'", 12));
        ASSERT_OK(match_add(slots, &root, "member='waldo',arg2path='/prefix/'", 13));
        ASSERT_OK(match_add(slots, &root, "member=waldo,path='/foo/bar',arg3namespace='prefix'", 14));
        ASSERT_OK(match_add(slots, &root, "arg4has='pi'", 15));
        ASSERT_OK(match_add(slots, &root, "arg4has='pa'", 16));
        ASSERT_OK(match_add(slots, &root, "arg4has='po'", 17));
        ASSERT_OK(match_add(slots, &root, "arg4='pi'", 18));

        bus_match_dump(stdout, &root, /* level= */ 0);

        r = test_bus_open(&bus);
        if (r < 0)
                return (void) log_tests_skipped_errno(r, "Failed to open bus");

        ASSERT_OK(sd_bus_message_new_signal(bus, &m, "/foo/bar", "bar.x", "waldo"));
        ASSERT_OK(sd_bus_message_append(m, "ssssas", "one", "two", "/prefix/three", "prefix.four", 3, "pi", "pa", "po"));
        ASSERT_OK(sd_bus_message_seal(m, 1, /* timeout_usec= */ 0));

        zero(mask);
        ASSERT_OK_ZERO(bus_match_run(/* bus= */ NULL, &root, m));
        ASSERT_TRUE(mask_contains((unsigned[]) { 9, 8, 7, 5, 10, 12, 13, 14, 15, 16, 17 }, 11));

        ASSERT_OK(bus_match_remove(&root, &slots[8].match_callback));
        ASSERT_OK(bus_match_remove(&root, &slots[13].match_callback));

        bus_match_dump(stdout, &root, /* level= */ 0);

        zero(mask);
        ASSERT_OK_ZERO(bus_match_run(/* bus= */ NULL, &root, m));
        ASSERT_TRUE(mask_contains((unsigned[]) { 9, 5, 10, 12, 14, 7, 15, 16, 17 }, 9));

        for (BusMatchNodeType i = 0; i < _BUS_MATCH_NODE_TYPE_MAX; i++) {
                char buf[32];
                const char *x;

                ASSERT_NOT_NULL(x = bus_match_node_type_to_string(i, buf, sizeof(buf)));

                if (i >= BUS_MATCH_MESSAGE_TYPE)
                        ASSERT_EQ((int) bus_match_node_type_from_string(x, strlen(x)), (int) i);
        }
}

static void test_match_sender_one(sd_bus *bus, const char *sender, unsigned expected[], unsigned n_expected) {
        _cleanup_(bus_match_free) BusMatchNode root = {
                .type = BUS_MATCH_ROOT,
        };
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL;
        sd_bus_slot slots[6] = {};

        log_info("/* %s(%s) */", __func__, strna(sender));

        ASSERT_OK(match_add(slots, &root, "sender='org.freedesktop.DBus'", 1));
        ASSERT_OK(match_add(slots, &root, "sender='foo.bar'", 2));
        ASSERT_OK(match_add(slots, &root, "sender=':1.5'", 3));
        ASSERT_OK(match_add(slots, &root, "interface='bar.x'", 4));
        ASSERT_OK(match_add(slots, &root, "sender='org.freedesktop.DBus.Local'", 5));

        ASSERT_OK(sd_bus_message_new_signal(bus, &m, "/foo/bar", "bar.x", "waldo"));
        if (sender)
                ASSERT_OK(sd_bus_message_set_sender(m, sender));
        ASSERT_OK(sd_bus_message_seal(m, 1, /* timeout_usec= */ 0));

        zero(mask);
        ASSERT_OK_ZERO(bus_match_run(/* bus= */ NULL, &root, m));
        ASSERT_TRUE(mask_contains(expected, n_expected));
}

TEST(match_sender) {
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *bus = NULL;
        int r;

        r = test_bus_open(&bus);
        if (r < 0)
                return (void) log_tests_skipped_errno(r, "Failed to open bus");

        /* We cannot map unique names to well-known names, hence any unique name matches 'foo.bar'. The names
         * of the bus driver and of the local pseudo-service must be matched literally however. */
        test_match_sender_one(bus, "org.freedesktop.DBus", (unsigned[]) { 1, 4 }, 2);
        test_match_sender_one(bus, "org.freedesktop.DBus.Local", (unsigned[]) { 4, 5 }, 2);
        test_match_sender_one(bus, ":1.5", (unsigned[]) { 2, 3, 4 }, 3);
        test_match_sender_one(bus, ":1.6", (unsigned[]) { 2, 4 }, 2);
        test_match_sender_one(bus, "foo.bar", (unsigned[]) { 2, 4 }, 2);
        test_match_sender_one(bus, /* sender= */ NULL, (unsigned[]) { 4 }, 1);
}

DEFINE_TEST_MAIN(LOG_INFO);
