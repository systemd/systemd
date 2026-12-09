/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-bus.h"
#include "sd-future.h"

#include "alloc-util.h"
#include "bus-internal.h"
#include "bus-message.h"
#include "fd-util.h"
#include "log.h"
#include "memfd-util.h"
#include "set.h"
#include "socket-util.h"
#include "strv.h"
#include "tests.h"

struct context {
        int fds[2];
        bool quit;
        char *something;
        char *automatic_string_property;
        uint32_t automatic_integer_property;
};

static int something_handler(sd_bus_message *m, void *userdata, sd_bus_error *reterr_error) {
        struct context *c = userdata;
        const char *s;
        char *n = NULL;

        ASSERT_OK_POSITIVE(sd_bus_message_read(m, "s", &s));

        ASSERT_NOT_NULL(n = strjoin("<<<", s, ">>>"));

        free(c->something);
        c->something = n;

        log_info("AlterSomething() called, got %s, returning %s", s, n);

        /* This should fail, since the return type doesn't match */
        ASSERT_ERROR(sd_bus_reply_method_return(m, "u", 4711), ENOMSG);

        ASSERT_OK(sd_bus_reply_method_return(m, "s", n));

        return 1;
}

static int exit_handler(sd_bus_message *m, void *userdata, sd_bus_error *reterr_error) {
        struct context *c = userdata;

        c->quit = true;

        log_info("Exit called");

        ASSERT_OK(sd_bus_reply_method_return(m, ""));

        return 1;
}

static int get_handler(sd_bus *bus, const char *path, const char *interface, const char *property, sd_bus_message *reply, void *userdata, sd_bus_error *reterr_error) {
        struct context *c = userdata;

        log_info("property get for %s called, returning \"%s\".", property, c->something);

        ASSERT_OK(sd_bus_message_append(reply, "s", c->something));

        return 1;
}

static int set_handler(sd_bus *bus, const char *path, const char *interface, const char *property, sd_bus_message *value, void *userdata, sd_bus_error *reterr_error) {
        struct context *c = userdata;
        const char *s;
        char *n;

        log_info("property set for %s called", property);

        ASSERT_OK(sd_bus_message_read(value, "s", &s));

        ASSERT_NOT_NULL(n = strdup(s));

        free(c->something);
        c->something = n;

        return 1;
}

static int value_handler(sd_bus *bus, const char *path, const char *interface, const char *property, sd_bus_message *reply, void *userdata, sd_bus_error *reterr_error) {
        _cleanup_free_ char *s = NULL;
        const char *x;

        ASSERT_OK(asprintf(&s, "object %p, path %s", userdata, path));
        ASSERT_OK(sd_bus_message_append(reply, "s", s));

        ASSERT_NOT_NULL(x = startswith(path, "/value/"));

        ASSERT_EQ(PTR_TO_UINT(userdata), 30U);

        return 1;
}

static int notify_test(sd_bus_message *m, void *userdata, sd_bus_error *reterr_error) {
        ASSERT_OK(sd_bus_emit_properties_changed(sd_bus_message_get_bus(m), m->path, "org.freedesktop.systemd.ValueTest", "Value", NULL));

        ASSERT_OK(sd_bus_reply_method_return(m, /* types= */ NULL));

        return 1;
}

static int notify_test2(sd_bus_message *m, void *userdata, sd_bus_error *reterr_error) {
        ASSERT_OK(sd_bus_emit_properties_changed_strv(sd_bus_message_get_bus(m), m->path, "org.freedesktop.systemd.ValueTest", /* names= */ NULL));

        ASSERT_OK(sd_bus_reply_method_return(m, /* types= */ NULL));

        return 1;
}

static int emit_interfaces_added(sd_bus_message *m, void *userdata, sd_bus_error *reterr_error) {
        ASSERT_OK(sd_bus_emit_interfaces_added(sd_bus_message_get_bus(m), "/value/a/x", "org.freedesktop.systemd.ValueTest", NULL));

        ASSERT_OK(sd_bus_reply_method_return(m, /* types= */ NULL));

        return 1;
}

static int emit_interfaces_removed(sd_bus_message *m, void *userdata, sd_bus_error *reterr_error) {
        ASSERT_OK(sd_bus_emit_interfaces_removed(sd_bus_message_get_bus(m), "/value/a/x", "org.freedesktop.systemd.ValueTest", NULL));

        ASSERT_OK(sd_bus_reply_method_return(m, /* types= */ NULL));

        return 1;
}

static int emit_object_added(sd_bus_message *m, void *userdata, sd_bus_error *reterr_error) {
        ASSERT_OK(sd_bus_emit_object_added(sd_bus_message_get_bus(m), "/value/a/x"));

        ASSERT_OK(sd_bus_reply_method_return(m, /* types= */ NULL));

        return 1;
}

static int emit_object_with_manager_added(sd_bus_message *m, void *userdata, sd_bus_error *reterr_error) {
        ASSERT_OK(sd_bus_emit_object_added(sd_bus_message_get_bus(m), "/value/a"));

        return ASSERT_OK(sd_bus_reply_method_return(m, /* types= */ NULL));
}

static int emit_object_removed(sd_bus_message *m, void *userdata, sd_bus_error *reterr_error) {
        ASSERT_OK(sd_bus_emit_object_removed(sd_bus_message_get_bus(m), "/value/a/x"));

        ASSERT_OK(sd_bus_reply_method_return(m, /* types= */ NULL));

        return 1;
}

static const sd_bus_vtable vtable[] = {
        SD_BUS_VTABLE_START(0),
        SD_BUS_METHOD("AlterSomething", "s", "s", something_handler, 0),
        SD_BUS_METHOD("Exit", "", "", exit_handler, 0),
        SD_BUS_WRITABLE_PROPERTY("Something", "s", get_handler, set_handler, 0, 0),
        SD_BUS_WRITABLE_PROPERTY("AutomaticStringProperty", "s", NULL, NULL, offsetof(struct context, automatic_string_property), 0),
        SD_BUS_WRITABLE_PROPERTY("AutomaticIntegerProperty", "u", NULL, NULL, offsetof(struct context, automatic_integer_property), 0),
        SD_BUS_METHOD("NoOperation", NULL, NULL, NULL, 0),
        SD_BUS_METHOD("EmitInterfacesAdded", NULL, NULL, emit_interfaces_added, 0),
        SD_BUS_METHOD("EmitInterfacesRemoved", NULL, NULL, emit_interfaces_removed, 0),
        SD_BUS_METHOD("EmitObjectAdded", NULL, NULL, emit_object_added, 0),
        SD_BUS_METHOD("EmitObjectWithManagerAdded", NULL, NULL, emit_object_with_manager_added, 0),
        SD_BUS_METHOD("EmitObjectRemoved", NULL, NULL, emit_object_removed, 0),
        SD_BUS_VTABLE_END
};

static const sd_bus_vtable vtable2[] = {
        SD_BUS_VTABLE_START(0),
        SD_BUS_METHOD("NotifyTest", "", "", notify_test, 0),
        SD_BUS_METHOD("NotifyTest2", "", "", notify_test2, 0),
        SD_BUS_PROPERTY("Value", "s", value_handler, 10, SD_BUS_VTABLE_PROPERTY_EMITS_CHANGE),
        SD_BUS_PROPERTY("Value2", "s", value_handler, 10, SD_BUS_VTABLE_PROPERTY_EMITS_INVALIDATION),
        SD_BUS_PROPERTY("Value3", "s", value_handler, 10, SD_BUS_VTABLE_PROPERTY_CONST),
        SD_BUS_PROPERTY("Value4", "s", value_handler, 10, 0),
        SD_BUS_PROPERTY("AnExplicitProperty", "s", NULL, offsetof(struct context, something), SD_BUS_VTABLE_PROPERTY_EXPLICIT|SD_BUS_VTABLE_PROPERTY_EMITS_INVALIDATION),
        SD_BUS_VTABLE_END
};

static int get_large_value(sd_bus *bus, const char *path, const char *interface, const char *property, sd_bus_message *reply, void *userdata, sd_bus_error *reterr_error) {
        /* Each array is valid on its own. Reuse the same sparse memfd so that the oversized return
         * value never needs to be allocated in memory. */
        _cleanup_close_ int fd = ASSERT_FD(memfd_new_full("test-bus-property", MFD_ALLOW_SEALING));
        ASSERT_OK(memfd_set_size(fd, BUS_ARRAY_MAX_SIZE));
        ASSERT_OK(sd_bus_message_open_container(reply, 'r', "ayay"));
        for (unsigned i = 0; i < 2; i++)
                ASSERT_OK(sd_bus_message_append_array_memfd(reply, 'y', fd, /* offset= */ 0, UINT64_MAX));
        return sd_bus_message_close_container(reply);
}

static const sd_bus_vtable large_vtable[] = {
        SD_BUS_VTABLE_START(0),
        SD_BUS_PROPERTY("Value", "(ayay)", get_large_value, 0, 0),
        SD_BUS_VTABLE_END,
};

static int enumerator_callback(sd_bus *bus, const char *path, void *userdata, char ***nodes, sd_bus_error *reterr_error) {
        assert(nodes);

        if (object_path_startswith("/value", path))
                ASSERT_NOT_NULL(*nodes = strv_new("/value/c", "/value/b", "/value/a"));

        return 1;
}

static int enumerator2_callback(sd_bus *bus, const char *path, void *userdata, char ***nodes, sd_bus_error *reterr_error) {
        assert(nodes);

        if (object_path_startswith("/value/a", path))
                ASSERT_NOT_NULL(*nodes = strv_new("/value/a/z", "/value/a/x", "/value/a/y"));

        return 1;
}

static int enumerator3_callback(sd_bus *bus, const char *path, void *userdata, char ***nodes, sd_bus_error *reterr_error) {
        _cleanup_strv_free_ char **v = NULL;

        assert(nodes);

        if (!object_path_startswith("/value/b", path))
                return 1;

        for (unsigned i = 10; i < 20; i++)
                ASSERT_OK(strv_extendf(&v, "/value/b/%u", i));
        for (unsigned i = 29; i >= 20; i--)
                ASSERT_OK(strv_extendf(&v, "/value/b/%u", i));

        *nodes = TAKE_PTR(v);
        return 1;
}

static int server(void *userdata) {
        struct context *c = ASSERT_PTR(userdata);
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *bus = NULL;
        sd_id128_t id;
        int r;

        c->quit = false;

        ASSERT_OK(sd_id128_randomize(&id));

        ASSERT_OK(sd_bus_new(&bus));
        ASSERT_OK(sd_bus_set_fd(bus, c->fds[0], c->fds[0]));
        ASSERT_OK(sd_bus_set_server(bus, 1, id));

        ASSERT_OK(sd_bus_add_object_vtable(bus, /* ret_slot= */ NULL, "/foo", "org.freedesktop.systemd.test", vtable, c));
        ASSERT_OK(sd_bus_add_object_vtable(bus, /* ret_slot= */ NULL, "/foo", "org.freedesktop.systemd.test2", vtable, c));
        ASSERT_OK(sd_bus_add_fallback_vtable(bus, /* ret_slot= */ NULL, "/value", "org.freedesktop.systemd.ValueTest", vtable2, /* find= */ NULL, UINT_TO_PTR(20)));
        ASSERT_OK(sd_bus_add_node_enumerator(bus, /* ret_slot= */ NULL, "/value", enumerator_callback, /* userdata= */ NULL));
        ASSERT_OK(sd_bus_add_node_enumerator(bus, /* ret_slot= */ NULL, "/value/a", enumerator2_callback, /* userdata= */ NULL));
        ASSERT_OK(sd_bus_add_node_enumerator(bus, /* ret_slot= */ NULL, "/value/b", enumerator3_callback, /* userdata= */ NULL));
        ASSERT_OK(sd_bus_add_object_manager(bus, /* ret_slot= */ NULL, "/value"));
        ASSERT_OK(sd_bus_add_object_manager(bus, /* ret_slot= */ NULL, "/value/a"));
        ASSERT_OK(sd_bus_add_object_manager(bus, /* ret_slot= */ NULL, "/large"));
        ASSERT_OK(sd_bus_add_object_vtable(bus, /* ret_slot= */ NULL, "/large/item", "org.test.Large", large_vtable, /* userdata= */ NULL));

        ASSERT_OK(sd_bus_start(bus));

        log_error("Entering event loop on server");

        while (!c->quit) {
                log_error("Loop!");

                r = sd_bus_process(bus, /* ret= */ NULL);
                if (r < 0)
                        return log_error_errno(r, "Failed to process requests: %m");

                if (r == 0) {
                        r = sd_bus_wait(bus, UINT64_MAX);
                        if (r < 0)
                                return log_error_errno(r, "Failed to wait: %m");

                        continue;
                }
        }

        return 0;
}

static int client(void *p) {
        struct context *c = ASSERT_PTR(p);
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *reply = NULL;
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *bus = NULL;
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        _cleanup_strv_free_ char **lines = NULL;
        const char *s;
        int r;

        ASSERT_OK(sd_bus_new(&bus));
        ASSERT_OK(sd_bus_set_fd(bus, c->fds[1], c->fds[1]));
        ASSERT_OK(sd_bus_start(bus));

        /* Check that large messages are rejected on send.  A sparse memfd avoids allocating the payload. */
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL;
        _cleanup_close_ int fd = ASSERT_FD(memfd_new_full("test-bus-send", MFD_ALLOW_SEALING));
        uint64_t queued;

        ASSERT_OK(memfd_set_size(fd, BUS_MESSAGE_SIZE_MAX));
        ASSERT_OK(sd_bus_message_new_signal(bus, &m, "/foo", "org.freedesktop.systemd.test", "Data"));
        ASSERT_OK(sd_bus_message_append_array_memfd(m, 'y', fd, /* offset= */ 0, UINT64_MAX));
        ASSERT_ERROR(sd_bus_send(bus, m, /* ret_cookie= */ NULL), ENOBUFS);
        ASSERT_OK(sd_bus_get_n_queued_write(bus, &queued));
        ASSERT_EQ(queued, 0U);

        ASSERT_ERROR(sd_bus_get_property(bus, "org.freedesktop.systemd.test", "/large/item", "org.test.Large", "Value",
                                         &error, &reply, "(ayay)"), ENOBUFS);
        ASSERT_STREQ(error.name, SD_BUS_ERROR_LIMITS_EXCEEDED);
        sd_bus_error_free(&error);
        ASSERT_ERROR(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/large/item", "org.freedesktop.DBus.Properties",
                                        "GetAll", &error, /* ret_reply= */ NULL, "s", "org.test.Large"), ENOBUFS);
        ASSERT_STREQ(error.name, SD_BUS_ERROR_LIMITS_EXCEEDED);
        sd_bus_error_free(&error);
        ASSERT_ERROR(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/large", "org.freedesktop.DBus.ObjectManager",
                                        "GetManagedObjects", &error, /* ret_reply= */ NULL, /* types= */ NULL), ENOBUFS);
        ASSERT_STREQ(error.name, SD_BUS_ERROR_LIMITS_EXCEEDED);
        sd_bus_error_free(&error);

        ASSERT_OK(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/foo", "org.freedesktop.systemd.test", "NoOperation", &error, /* ret_reply= */ NULL, /* types= */ NULL));

        ASSERT_OK(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/foo", "org.freedesktop.systemd.test", "AlterSomething", &error, &reply, "s", "hallo"));

        ASSERT_OK(sd_bus_message_read(reply, "s", &s));
        ASSERT_STREQ(s, "<<<hallo>>>");

        reply = sd_bus_message_unref(reply);

        ASSERT_FAIL(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/foo", "org.freedesktop.systemd.test", "Doesntexist", &error, &reply, ""));
        ASSERT_TRUE(sd_bus_error_has_name(&error, SD_BUS_ERROR_UNKNOWN_METHOD));

        sd_bus_error_free(&error);

        ASSERT_FAIL(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/foo", "org.freedesktop.systemd.test", "Doesntexist", &error, &reply, /* types= */ NULL)); /* NULL and "" are equivalent */
        ASSERT_TRUE(sd_bus_error_has_name(&error, SD_BUS_ERROR_UNKNOWN_METHOD));

        sd_bus_error_free(&error);

        ASSERT_FAIL(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/foo", "org.freedesktop.systemd.test", "AlterSomething", &error, &reply, "as", 1, "hallo"));
        ASSERT_TRUE(sd_bus_error_has_name(&error, SD_BUS_ERROR_INVALID_ARGS));

        sd_bus_error_free(&error);

        ASSERT_OK(sd_bus_get_property(bus, "org.freedesktop.systemd.test", "/foo", "org.freedesktop.systemd.test", "Something", &error, &reply, "s"));

        ASSERT_OK(sd_bus_message_read(reply, "s", &s));
        ASSERT_STREQ(s, "<<<hallo>>>");

        reply = sd_bus_message_unref(reply);

        ASSERT_OK(sd_bus_set_property(bus, "org.freedesktop.systemd.test", "/foo", "org.freedesktop.systemd.test", "Something", &error, "s", "test"));

        ASSERT_OK(sd_bus_get_property(bus, "org.freedesktop.systemd.test", "/foo", "org.freedesktop.systemd.test", "Something", &error, &reply, "s"));

        ASSERT_OK(sd_bus_message_read(reply, "s", &s));
        ASSERT_STREQ(s, "test");

        reply = sd_bus_message_unref(reply);

        ASSERT_OK(sd_bus_set_property(bus, "org.freedesktop.systemd.test", "/foo", "org.freedesktop.systemd.test", "AutomaticIntegerProperty", &error, "u", 815));

        ASSERT_EQ(c->automatic_integer_property, 815U);

        ASSERT_OK(sd_bus_set_property(bus, "org.freedesktop.systemd.test", "/foo", "org.freedesktop.systemd.test", "AutomaticStringProperty", &error, "s", "Du Dödel, Du!"));

        ASSERT_STREQ(c->automatic_string_property, "Du Dödel, Du!");

        ASSERT_OK(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/foo", "org.freedesktop.DBus.Introspectable", "Introspect", &error, &reply, ""));

        ASSERT_OK(sd_bus_message_read(reply, "s", &s));
        fputs(s, stdout);

        reply = sd_bus_message_unref(reply);

        ASSERT_OK(sd_bus_call_method(
                        bus,
                        "org.freedesktop.systemd.test",
                        "/foo",
                        "org.freedesktop.DBus.Introspectable",
                        "Introspect",
                        &error,
                        &reply,
                        /* types= */ NULL)); /* NULL and "" are equivalent */

        ASSERT_OK(sd_bus_message_read(reply, "s", &s));
        fputs(s, stdout);

        reply = sd_bus_message_unref(reply);

        ASSERT_OK(sd_bus_get_property(bus, "org.freedesktop.systemd.test", "/value/xuzz", "org.freedesktop.systemd.ValueTest", "Value", &error, &reply, "s"));

        ASSERT_OK(sd_bus_message_read(reply, "s", &s));
        log_info("read %s", s);

        reply = sd_bus_message_unref(reply);

        ASSERT_OK(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/", "org.freedesktop.DBus.Introspectable", "Introspect", &error, &reply, /* types= */ NULL));

        ASSERT_OK(sd_bus_message_read(reply, "s", &s));
        fputs(s, stdout);

        reply = sd_bus_message_unref(reply);

        ASSERT_OK(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/value", "org.freedesktop.DBus.Introspectable", "Introspect", &error, &reply, /* types= */ NULL));

        ASSERT_OK(sd_bus_message_read(reply, "s", &s));
        fputs(s, stdout);

        reply = sd_bus_message_unref(reply);

        ASSERT_OK(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/value/a", "org.freedesktop.DBus.Introspectable", "Introspect", &error, &reply, /* types= */ NULL));

        ASSERT_OK(sd_bus_message_read(reply, "s", &s));
        fputs(s, stdout);

        ASSERT_NOT_NULL(lines = strv_split_newlines(s));
        ASSERT_TRUE(strv_contains(lines, " <node name=\"x\"/>"));
        ASSERT_TRUE(strv_contains(lines, " <node name=\"y\"/>"));
        ASSERT_TRUE(strv_contains(lines, " <node name=\"z\"/>"));
        lines = strv_free(lines);

        reply = sd_bus_message_unref(reply);

        ASSERT_OK(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/value/b", "org.freedesktop.DBus.Introspectable", "Introspect", &error, &reply, /* types= */ NULL));

        ASSERT_OK(sd_bus_message_read(reply, "s", &s));
        fputs(s, stdout);

        ASSERT_NOT_NULL(lines = strv_split_newlines(s));
        for (unsigned i = 10; i < 30; i++) {
                _cleanup_free_ char *n = NULL;

                ASSERT_OK(asprintf(&n, " <node name=\"%u\"/>", i));
                ASSERT_TRUE(strv_contains(lines, n));
        }
        lines = strv_free(lines);

        reply = sd_bus_message_unref(reply);

        ASSERT_OK(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/foo", "org.freedesktop.DBus.Properties", "GetAll", &error, &reply, "s", NULL));

        sd_bus_message_dump(reply, stdout, SD_BUS_MESSAGE_DUMP_WITH_HEADER);

        reply = sd_bus_message_unref(reply);

        ASSERT_FAIL(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/value/a", "org.freedesktop.DBus.Properties", "GetAll", &error, &reply, "s", "org.freedesktop.systemd.ValueTest2"));
        ASSERT_TRUE(sd_bus_error_has_name(&error, SD_BUS_ERROR_UNKNOWN_INTERFACE));
        sd_bus_error_free(&error);

        ASSERT_FAIL(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/foo", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects", &error, &reply, /* types= */ NULL));
        ASSERT_TRUE(sd_bus_error_has_name(&error, SD_BUS_ERROR_UNKNOWN_METHOD));
        sd_bus_error_free(&error);

        ASSERT_OK(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/value", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects", &error, &reply, /* types= */ NULL));

        sd_bus_message_dump(reply, stdout, SD_BUS_MESSAGE_DUMP_WITH_HEADER);

        /* Check that /value/b does not have ObjectManager interface but /value/a does */
        ASSERT_OK_POSITIVE(sd_bus_message_rewind(reply, 1));
        ASSERT_OK_POSITIVE(sd_bus_message_enter_container(reply, SD_BUS_TYPE_ARRAY, "{oa{sa{sv}}}"));
        unsigned path_count = 0;
        while (ASSERT_OK(sd_bus_message_enter_container(reply, SD_BUS_TYPE_DICT_ENTRY, "oa{sa{sv}}")) > 0) {
                const char *path = NULL;
                ASSERT_OK_POSITIVE(sd_bus_message_read_basic(reply, 'o', &path));

                /* Check if the enumerated path is sorted. */
                switch (path_count) {
                case 0:
                        ASSERT_STREQ(path, "/value/a");
                        break;
                case 1:
                        ASSERT_STREQ(path, "/value/b");
                        break;
                case 2:
                        ASSERT_STREQ(path, "/value/c");
                        break;
                default: {
                        unsigned u = path_count - 3 + 10;
                        _cleanup_free_ char *path_expected = NULL;
                        ASSERT_OK(asprintf(&path_expected, "/value/b/%u", u));
                        ASSERT_STREQ(path, path_expected);
                }}
                path_count++;

                /* Check that there is no object manager interface here */
                bool found_object_manager_interface = false;
                ASSERT_OK_POSITIVE(sd_bus_message_enter_container(reply, SD_BUS_TYPE_ARRAY, "{sa{sv}}"));
                while (ASSERT_OK(sd_bus_message_enter_container(reply, SD_BUS_TYPE_DICT_ENTRY, "sa{sv}")) > 0) {
                        const char *interface_name = NULL;
                        ASSERT_OK_POSITIVE(sd_bus_message_read_basic(reply, 's', &interface_name));

                        if (streq(interface_name, "org.freedesktop.DBus.ObjectManager"))
                                found_object_manager_interface = true;

                        ASSERT_OK(sd_bus_message_skip(reply, "a{sv}"));
                        ASSERT_OK(sd_bus_message_exit_container(reply));
                }
                ASSERT_OK(sd_bus_message_exit_container(reply));

                ASSERT_EQ(found_object_manager_interface, streq(path, "/value/a"));

                ASSERT_OK(sd_bus_message_exit_container(reply));
        }

        reply = sd_bus_message_unref(reply);

        ASSERT_OK(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/value/a", "org.freedesktop.systemd.ValueTest", "NotifyTest", &error, /* ret_reply= */ NULL, /* types= */ NULL));

        ASSERT_OK_POSITIVE(r = sd_bus_process(bus, &reply));

        ASSERT_OK_POSITIVE(sd_bus_message_is_signal(reply, "org.freedesktop.DBus.Properties", "PropertiesChanged"));
        sd_bus_message_dump(reply, stdout, SD_BUS_MESSAGE_DUMP_WITH_HEADER);

        reply = sd_bus_message_unref(reply);

        ASSERT_OK(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/value/a", "org.freedesktop.systemd.ValueTest", "NotifyTest2", &error, /* ret_reply= */ NULL, /* types= */ NULL));

        ASSERT_OK_POSITIVE(r = sd_bus_process(bus, &reply));

        ASSERT_OK_POSITIVE(sd_bus_message_is_signal(reply, "org.freedesktop.DBus.Properties", "PropertiesChanged"));
        sd_bus_message_dump(reply, stdout, SD_BUS_MESSAGE_DUMP_WITH_HEADER);

        reply = sd_bus_message_unref(reply);

        ASSERT_OK(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/foo", "org.freedesktop.systemd.test", "EmitInterfacesAdded", &error, /* ret_reply= */ NULL, /* types= */ NULL));

        ASSERT_OK_POSITIVE(r = sd_bus_process(bus, &reply));

        ASSERT_OK_POSITIVE(sd_bus_message_is_signal(reply, "org.freedesktop.DBus.ObjectManager", "InterfacesAdded"));
        sd_bus_message_dump(reply, stdout, SD_BUS_MESSAGE_DUMP_WITH_HEADER);

        reply = sd_bus_message_unref(reply);

        ASSERT_OK(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/foo", "org.freedesktop.systemd.test", "EmitInterfacesRemoved", &error, /* ret_reply= */ NULL, /* types= */ NULL));

        ASSERT_OK_POSITIVE(r = sd_bus_process(bus, &reply));

        ASSERT_OK_POSITIVE(sd_bus_message_is_signal(reply, "org.freedesktop.DBus.ObjectManager", "InterfacesRemoved"));
        sd_bus_message_dump(reply, stdout, SD_BUS_MESSAGE_DUMP_WITH_HEADER);

        reply = sd_bus_message_unref(reply);

        ASSERT_OK(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/foo", "org.freedesktop.systemd.test", "EmitObjectAdded", &error, /* ret_reply= */ NULL, /* types= */ NULL));

        ASSERT_OK_POSITIVE(r = sd_bus_process(bus, &reply));

        ASSERT_OK_POSITIVE(sd_bus_message_is_signal(reply, "org.freedesktop.DBus.ObjectManager", "InterfacesAdded"));
        sd_bus_message_dump(reply, stdout, SD_BUS_MESSAGE_DUMP_WITH_HEADER);

        /* Check if /value/a/x does not have org.freedesktop.DBus.ObjectManager */
        ASSERT_OK(sd_bus_message_rewind(reply, 1));
        const char* should_be_value_a_x = NULL;
        ASSERT_OK_POSITIVE(sd_bus_message_read_basic(reply, 'o', &should_be_value_a_x));
        ASSERT_STREQ(should_be_value_a_x, "/value/a/x");
        ASSERT_OK_POSITIVE(sd_bus_message_enter_container(reply, SD_BUS_TYPE_ARRAY, "{sa{sv}}"));
        while (ASSERT_OK(sd_bus_message_enter_container(reply, SD_BUS_TYPE_DICT_ENTRY, "sa{sv}")) > 0) {
                const char* interface_name = NULL;
                ASSERT_OK_POSITIVE(sd_bus_message_read_basic(reply, 's', &interface_name));

                ASSERT_FALSE(streq(interface_name, "org.freedesktop.DBus.ObjectManager"));

                ASSERT_OK(sd_bus_message_skip(reply, "a{sv}"));

                ASSERT_OK(sd_bus_message_exit_container(reply));
        }

        reply = sd_bus_message_unref(reply);

        ASSERT_OK(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/foo", "org.freedesktop.systemd.test", "EmitObjectWithManagerAdded", &error, /* ret_reply= */ NULL, /* types= */ NULL));

        ASSERT_OK_POSITIVE(sd_bus_process(bus, &reply));

        ASSERT_OK_POSITIVE(sd_bus_message_is_signal(reply, "org.freedesktop.DBus.ObjectManager", "InterfacesAdded"));
        sd_bus_message_dump(reply, stdout, SD_BUS_MESSAGE_DUMP_WITH_HEADER);

        /* Check if /value/a has org.freedesktop.DBus.ObjectManager */
        ASSERT_OK(sd_bus_message_rewind(reply, 1));
        const char* should_be_value_a = NULL;
        bool found_object_manager = false;
        ASSERT_OK_POSITIVE(sd_bus_message_read_basic(reply, 'o', &should_be_value_a));
        ASSERT_STREQ(should_be_value_a, "/value/a");
        ASSERT_OK_POSITIVE(sd_bus_message_enter_container(reply, SD_BUS_TYPE_ARRAY, "{sa{sv}}"));
        while (ASSERT_OK(sd_bus_message_enter_container(reply, SD_BUS_TYPE_DICT_ENTRY, "sa{sv}")) > 0) {
                const char* interface_name = NULL;
                ASSERT_OK_POSITIVE(sd_bus_message_read_basic(reply, 's', &interface_name));

                if (streq(interface_name, "org.freedesktop.DBus.ObjectManager")) {
                        found_object_manager = true;
                        break;
                }

                ASSERT_OK(sd_bus_message_skip(reply, "a{sv}"));

                ASSERT_OK(sd_bus_message_exit_container(reply));
        }
        ASSERT_TRUE(found_object_manager);

        reply = sd_bus_message_unref(reply);

        ASSERT_OK(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/foo", "org.freedesktop.systemd.test", "EmitObjectRemoved", &error, /* ret_reply= */ NULL, /* types= */ NULL));

        ASSERT_OK_POSITIVE(r = sd_bus_process(bus, &reply));

        ASSERT_OK_POSITIVE(sd_bus_message_is_signal(reply, "org.freedesktop.DBus.ObjectManager", "InterfacesRemoved"));
        sd_bus_message_dump(reply, stdout, SD_BUS_MESSAGE_DUMP_WITH_HEADER);

        /* Check if /value/a/x does not have org.freedesktop.DBus.ObjectManager */
        ASSERT_OK(sd_bus_message_rewind(reply, 1));
        should_be_value_a_x = NULL;
        ASSERT_OK_POSITIVE(sd_bus_message_read_basic(reply, 'o', &should_be_value_a_x));
        ASSERT_STREQ(should_be_value_a_x, "/value/a/x");
        ASSERT_OK_POSITIVE(sd_bus_message_enter_container(reply, SD_BUS_TYPE_ARRAY, "s"));
        const char* deleted_interface_name = NULL;
        while (ASSERT_OK(sd_bus_message_read_basic(reply, 's', &deleted_interface_name)))
                ASSERT_FALSE(streq(deleted_interface_name, "org.freedesktop.DBus.ObjectManager"));
        ASSERT_OK(sd_bus_message_exit_container(reply));

        reply = sd_bus_message_unref(reply);

        ASSERT_OK(sd_bus_call_method(bus, "org.freedesktop.systemd.test", "/foo", "org.freedesktop.systemd.test", "Exit", &error, /* ret_reply= */ NULL, /* types= */ NULL));

        return 0;
}

static const sd_bus_vtable partial_vtable[] = {
        SD_BUS_VTABLE_START(0),
        SD_BUS_METHOD("Foo", NULL, NULL, NULL, 0),
        SD_BUS_METHOD("has space", NULL, NULL, NULL, 0), /* invalid member name, registration fails here */
        SD_BUS_VTABLE_END
};

TEST(vtable_partial_failure) {
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *bus = NULL;

        ASSERT_OK(sd_bus_new(&bus));

        /* Registration fails at the invalid member, after "Foo" was already inserted into the global vtable
         * member tables. Check that the fail path removes it again. */
        ASSERT_ERROR(sd_bus_add_object_vtable(bus, /* ret_slot= */ NULL, "/x", "org.test.iface", partial_vtable, /* userdata= */ NULL), EINVAL);

        ASSERT_TRUE(set_isempty(bus->vtable_methods));
}

TEST(vtable_failure_preserves_existing_members) {
        static const sd_bus_vtable existing_vtable[] = {
                SD_BUS_VTABLE_START(0),
                SD_BUS_METHOD("Existing", NULL, NULL, NULL, 0),
                SD_BUS_PROPERTY("ExistingProperty", "t", NULL, 0, SD_BUS_VTABLE_PROPERTY_CONST),
                SD_BUS_VTABLE_END,
        };
        static const sd_bus_vtable duplicate_vtable[] = {
                SD_BUS_VTABLE_START(0),
                SD_BUS_METHOD("Transient", NULL, NULL, NULL, 0),
                SD_BUS_PROPERTY("TransientProperty", "t", NULL, 0, SD_BUS_VTABLE_PROPERTY_CONST),
                SD_BUS_METHOD("Existing", NULL, NULL, NULL, 0),
                SD_BUS_VTABLE_END,
        };
        static const sd_bus_vtable invalid_vtable[] = {
                SD_BUS_VTABLE_START(0),
                SD_BUS_METHOD("Transient", NULL, NULL, NULL, 0),
                { .type = 0xff },
                SD_BUS_VTABLE_END,
        };
        static const sd_bus_vtable invalid_after_duplicate_vtable[] = {
                SD_BUS_VTABLE_START(0),
                SD_BUS_METHOD("Existing", NULL, NULL, NULL, 0),
                { .type = 0xff },
                SD_BUS_VTABLE_END,
        };
        static const sd_bus_vtable recovery_vtable[] = {
                SD_BUS_VTABLE_START(0),
                SD_BUS_METHOD("Transient", NULL, NULL, NULL, 0),
                SD_BUS_PROPERTY("TransientProperty", "t", NULL, 0, SD_BUS_VTABLE_PROPERTY_CONST),
                SD_BUS_VTABLE_END,
        };
        _cleanup_(sd_bus_unrefp) sd_bus *bus = NULL;
        _cleanup_(sd_bus_slot_unrefp) sd_bus_slot *existing = NULL, *recovery = NULL;
        uint64_t value = 0;

        ASSERT_OK(sd_bus_new(&bus));
        ASSERT_OK(sd_bus_add_object_vtable(bus, &existing, "/x", "org.test.iface", existing_vtable, &value));

        /* A failed addition must undo both kinds of new members without removing members owned by
         * another vtable at the same path and interface. */
        ASSERT_ERROR(sd_bus_add_object_vtable(bus, /* ret_slot= */ NULL, "/x", "org.test.iface", duplicate_vtable, &value), EEXIST);
        ASSERT_EQ(set_size(bus->vtable_methods), 1U);
        ASSERT_EQ(set_size(bus->vtable_properties), 1U);

        ASSERT_ERROR(sd_bus_add_object_vtable(bus, /* ret_slot= */ NULL, "/x", "org.test.iface", invalid_vtable, &value), EINVAL);
        ASSERT_EQ(set_size(bus->vtable_methods), 1U);
        ASSERT_EQ(set_size(bus->vtable_properties), 1U);

        /* Report the first registration error, even when a later entry has an invalid type. */
        ASSERT_ERROR(sd_bus_add_object_vtable(bus, /* ret_slot= */ NULL, "/x", "org.test.iface", invalid_after_duplicate_vtable, &value), EEXIST);

        ASSERT_OK(sd_bus_add_object_vtable(bus, &recovery, "/x", "org.test.iface", recovery_vtable, &value));
        ASSERT_EQ(set_size(bus->vtable_methods), 2U);
        ASSERT_EQ(set_size(bus->vtable_properties), 2U);

        recovery = sd_bus_slot_unref(recovery);
        ASSERT_EQ(set_size(bus->vtable_methods), 1U);
        ASSERT_EQ(set_size(bus->vtable_properties), 1U);
        existing = sd_bus_slot_unref(existing);
        ASSERT_TRUE(set_isempty(bus->vtable_methods));
        ASSERT_TRUE(set_isempty(bus->vtable_properties));
}

TEST(objects) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_future_unrefp) sd_future *f_server = NULL, *f_client = NULL;
        struct context c = {};

        c.automatic_integer_property = 4711;
        ASSERT_NOT_NULL(c.automatic_string_property = strdup("dudeldu"));

        ASSERT_OK(xsocketpair_full(AF_UNIX, SOCK_STREAM, /* protocol= */ 0, XSOCKET_ACCEPT_FD, c.fds));

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_set_exit_on_idle(e, true));

        ASSERT_OK(sd_fiber_new(e, "server", server, &c, &f_server));
        ASSERT_OK(sd_fiber_new(e, "client", client, &c, &f_client));

        ASSERT_OK(sd_event_loop(e));

        ASSERT_OK(sd_future_result(f_server));
        ASSERT_OK(sd_future_result(f_client));

        free(c.something);
        free(c.automatic_string_property);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
