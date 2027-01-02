/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/socket.h>

#include "sd-bus.h"
#include "sd-event.h"
#include "sd-future.h"

#include "fd-util.h"
#include "io-util.h"
#include "socket-util.h"
#include "tests.h"

static bool track_cb_called_x = false;
static bool track_cb_called_y = false;
static bool track_destroy_called_z = false;

static int track_cb_x(sd_bus_track *t, void *userdata) {

        log_error("TRACK CB X");

        ASSERT_FALSE(track_cb_called_x);
        track_cb_called_x = true;

        /* This means b's name disappeared. Let's now disconnect, to make sure the track handling on disconnect works
         * as it should. */

        ASSERT_OK_ERRNO(shutdown(sd_bus_get_fd(sd_bus_track_get_bus(t)), SHUT_RDWR));
        return 1;
}

static int track_cb_y(sd_bus_track *t, void *userdata) {

        log_error("TRACK CB Y");

        ASSERT_FALSE(track_cb_called_y);
        track_cb_called_y = true;

        /* We got disconnected, let's close everything */

        ASSERT_OK(sd_event_exit(sd_bus_get_event(sd_bus_track_get_bus(t)), EXIT_SUCCESS));

        return 0;
}

static int track_cb_z(sd_bus_track *t, void *userdata) {
        assert_not_reached();
}

static void track_destroy_z(void *userdata) {
        track_destroy_called_z = true;
}

TEST(track) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(sd_bus_track_unrefp) sd_bus_track *x = NULL, *y = NULL, *z = NULL;
        _cleanup_(sd_bus_unrefp) sd_bus *a = NULL, *b = NULL;
        bool use_system_bus = false;
        const char *unique;
        int r;

        ASSERT_OK(sd_event_default(&event));

        r = sd_bus_open_user(&a);
        if (IN_SET(r, -ECONNREFUSED, -ENOENT, -ENOMEDIUM)) {
                r = sd_bus_open_system(&a);
                if (IN_SET(r, -ECONNREFUSED, -ENOENT))
                        return (void) log_tests_skipped_errno(r, "Failed to connect to bus");
                use_system_bus = true;
        }
        ASSERT_OK(r);

        ASSERT_OK(sd_bus_attach_event(a, event, SD_EVENT_PRIORITY_NORMAL));

        if (use_system_bus)
                ASSERT_OK(sd_bus_open_system(&b));
        else
                ASSERT_OK(sd_bus_open_user(&b));

        ASSERT_OK(sd_bus_attach_event(b, event, SD_EVENT_PRIORITY_NORMAL));

        /* Watch b's name from a */
        ASSERT_OK(sd_bus_track_new(a, &x, track_cb_x, /* userdata= */ NULL));

        ASSERT_OK(sd_bus_get_unique_name(b, &unique));

        ASSERT_OK(sd_bus_track_add_name(x, unique));

        /* Watch's a's own name from a */
        ASSERT_OK(sd_bus_track_new(a, &y, track_cb_y, /* userdata= */ NULL));

        ASSERT_OK(sd_bus_get_unique_name(a, &unique));

        ASSERT_OK(sd_bus_track_add_name(y, unique));

        /* Basic tests. */
        ASSERT_OK(sd_bus_track_new(a, &z, track_cb_z, /* userdata= */ NULL));

        /* non-recursive case */
        ASSERT_OK(sd_bus_track_set_recursive(z, false));
        ASSERT_OK_EQ(sd_bus_track_get_recursive(z), 0);
        ASSERT_NULL(sd_bus_track_contains(z, unique));
        ASSERT_OK_EQ(sd_bus_track_count_name(z, unique), 0);
        ASSERT_OK_EQ(sd_bus_track_remove_name(z, unique), 0);
        ASSERT_OK(sd_bus_track_add_name(z, unique));
        ASSERT_OK(sd_bus_track_add_name(z, unique));
        ASSERT_OK(sd_bus_track_add_name(z, unique));
        ASSERT_ERROR(sd_bus_track_set_recursive(z, true), EBUSY);
        ASSERT_NOT_NULL(sd_bus_track_contains(z, unique));
        ASSERT_OK_EQ(sd_bus_track_count_name(z, unique), 1);
        ASSERT_OK_EQ(sd_bus_track_remove_name(z, unique), 1);
        ASSERT_NULL(sd_bus_track_contains(z, unique));
        ASSERT_OK_EQ(sd_bus_track_count_name(z, unique), 0);
        ASSERT_OK_EQ(sd_bus_track_remove_name(z, unique), 0);

        /* recursive case */
        ASSERT_OK(sd_bus_track_set_recursive(z, true));
        ASSERT_OK_EQ(sd_bus_track_get_recursive(z), 1);
        ASSERT_NULL(sd_bus_track_contains(z, unique));
        ASSERT_OK_EQ(sd_bus_track_count_name(z, unique), 0);
        ASSERT_OK_EQ(sd_bus_track_remove_name(z, unique), 0);
        ASSERT_OK(sd_bus_track_add_name(z, unique));
        ASSERT_OK(sd_bus_track_add_name(z, unique));
        ASSERT_OK(sd_bus_track_add_name(z, unique));
        ASSERT_ERROR(sd_bus_track_set_recursive(z, false), EBUSY);
        ASSERT_NOT_NULL(sd_bus_track_contains(z, unique));
        ASSERT_OK_EQ(sd_bus_track_count_name(z, unique), 3);
        ASSERT_OK_EQ(sd_bus_track_remove_name(z, unique), 1);
        ASSERT_NOT_NULL(sd_bus_track_contains(z, unique));
        ASSERT_OK_EQ(sd_bus_track_count_name(z, unique), 2);
        ASSERT_OK_EQ(sd_bus_track_remove_name(z, unique), 1);
        ASSERT_NOT_NULL(sd_bus_track_contains(z, unique));
        ASSERT_OK_EQ(sd_bus_track_count_name(z, unique), 1);
        ASSERT_OK_EQ(sd_bus_track_remove_name(z, unique), 1);
        ASSERT_NULL(sd_bus_track_contains(z, unique));
        ASSERT_OK_EQ(sd_bus_track_count_name(z, unique), 0);
        ASSERT_OK_EQ(sd_bus_track_remove_name(z, unique), 0);

        ASSERT_OK(sd_bus_track_set_destroy_callback(z, track_destroy_z));
        z = sd_bus_track_unref(z);
        ASSERT_TRUE(track_destroy_called_z);

        /* Now make b's name disappear */
        sd_bus_close(b);

        ASSERT_OK(sd_event_loop(event));

        ASSERT_TRUE(track_cb_called_x);
        ASSERT_TRUE(track_cb_called_y);
}

/* A minimal bus driver. The name ":1.42" is the one being tracked. */
typedef struct Driver {
        bool match_fails;   /* AddMatch() returns an error */
        bool name_vanishes; /* NameOwnerChanged is sent before the reply to GetNameOwner() */
        bool name_exists;   /* GetNameOwner() succeeds */
        unsigned n_handler_called;
} Driver;

static int method_hello(sd_bus_message *m, void *userdata, sd_bus_error *reterr_error) {
        return sd_bus_reply_method_return(m, "s", ":1.1");
}

static int method_add_match(sd_bus_message *m, void *userdata, sd_bus_error *reterr_error) {
        Driver *d = ASSERT_PTR(userdata);

        if (d->match_fails)
                return sd_bus_error_set(reterr_error, SD_BUS_ERROR_LIMITS_EXCEEDED, "Too many matches");

        return sd_bus_reply_method_return(m, /* types= */ NULL);
}

static int method_get_name_owner(sd_bus_message *m, void *userdata, sd_bus_error *reterr_error) {
        Driver *d = ASSERT_PTR(userdata);

        if (d->name_vanishes) {
                _cleanup_(sd_bus_message_unrefp) sd_bus_message *signal = NULL;

                ASSERT_OK(sd_bus_message_new_signal(sd_bus_message_get_bus(m), &signal,
                                                    "/org/freedesktop/DBus", "org.freedesktop.DBus",
                                                    "NameOwnerChanged"));
                ASSERT_OK(sd_bus_message_set_sender(signal, "org.freedesktop.DBus"));
                ASSERT_OK(sd_bus_message_append(signal, "sss", ":1.42", ":1.42", ""));
                ASSERT_OK(sd_bus_message_send(signal));
        }

        if (!d->name_exists)
                return sd_bus_error_set(reterr_error, SD_BUS_ERROR_NAME_HAS_NO_OWNER, "No such name");

        return sd_bus_reply_method_return(m, "s", ":1.42");
}

static const sd_bus_vtable driver_vtable[] = {
        SD_BUS_VTABLE_START(0),
        SD_BUS_METHOD("Hello", NULL, "s", method_hello, SD_BUS_VTABLE_UNPRIVILEGED),
        SD_BUS_METHOD("AddMatch", "s", NULL, method_add_match, SD_BUS_VTABLE_UNPRIVILEGED),
        SD_BUS_METHOD("GetNameOwner", "s", "s", method_get_name_owner, SD_BUS_VTABLE_UNPRIVILEGED),
        SD_BUS_VTABLE_END,
};

static int track_cb_driver(sd_bus_track *t, void *userdata) {
        Driver *d = ASSERT_PTR(userdata);

        d->n_handler_called++;
        return 1;
}

static int add_name_fiber(void *userdata) {
        Driver *d = ASSERT_PTR(userdata);
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *server = NULL, *client = NULL;
        _cleanup_(sd_bus_track_unrefp) sd_bus_track *track = NULL;
        bool tracked = d->name_exists && !d->name_vanishes && !d->match_fails;
        sd_id128_t id;
        int fds[2];

        ASSERT_OK(xsocketpair_full(AF_UNIX, SOCK_STREAM, /* protocol= */ 0, XSOCKET_ACCEPT_FD, fds));
        ASSERT_OK(sd_id128_randomize(&id));

        ASSERT_OK(sd_bus_new(&server));
        ASSERT_OK(sd_bus_set_fd(server, fds[0], fds[0]));
        ASSERT_OK(sd_bus_set_server(server, true, id));
        ASSERT_OK(sd_bus_attach_event(server, sd_fiber_get_event(), SD_EVENT_PRIORITY_NORMAL));
        ASSERT_OK(sd_bus_add_object_vtable(server, /* ret_slot= */ NULL, "/org/freedesktop/DBus",
                                           "org.freedesktop.DBus", driver_vtable, d));
        ASSERT_OK(sd_bus_start(server));

        ASSERT_OK(sd_bus_new(&client));
        ASSERT_OK(sd_bus_set_fd(client, fds[1], fds[1]));
        ASSERT_OK(sd_bus_set_bus_client(client, true));
        ASSERT_OK(sd_bus_attach_event(client, sd_fiber_get_event(), SD_EVENT_PRIORITY_NORMAL));
        ASSERT_OK(sd_bus_start(client));

        /* On a fiber, sd_bus_track_add_name() dispatches other messages while it waits for the reply. */
        ASSERT_OK(sd_bus_track_new(client, &track, track_cb_driver, d));
        if (d->name_exists)
                ASSERT_OK_EQ(sd_bus_track_add_name(track, ":1.42"), 1);
        else
                ASSERT_ERROR(sd_bus_track_add_name(track, ":1.42"), ENXIO);

        ASSERT_EQ(!!sd_bus_track_contains(track, ":1.42"), tracked);

        /* The handler is called before the reply to this is processed. */
        ASSERT_OK(sd_bus_call_method(client, /* destination= */ NULL, "/", "org.freedesktop.DBus.Peer",
                                     "Ping", /* reterr_error= */ NULL, /* ret_reply= */ NULL,
                                     /* types= */ NULL));
        ASSERT_EQ(d->n_handler_called, tracked ? 0U : 1U);

        return 0;
}

TEST(add_name_removed_while_waiting) {
        for (unsigned i = 0; i < 8; i++) {
                _cleanup_(sd_event_unrefp) sd_event *e = NULL;
                _cleanup_(sd_future_unrefp) sd_future *f = NULL;
                Driver d = {
                        .match_fails = i & 1,
                        .name_vanishes = i & 2,
                        .name_exists = i & 4,
                };

                log_info("match_fails=%i name_vanishes=%i name_exists=%i",
                         d.match_fails, d.name_vanishes, d.name_exists);

                ASSERT_OK(sd_event_new(&e));
                ASSERT_OK(sd_event_set_exit_on_idle(e, true));
                ASSERT_OK(sd_fiber_new(e, "add-name", add_name_fiber, &d, &f));
                ASSERT_OK(sd_event_loop(e));
                ASSERT_OK_ZERO(sd_future_result(f));
        }
}

TEST(add_name_match_timeout) {
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *bus = NULL;
        _cleanup_(sd_bus_track_unrefp) sd_bus_track *track = NULL;
        _cleanup_close_ int peer = -EBADF;
        static const char auth[] = "DATA\r\nOK 0123456789abcdef0123456789abcdef\r\nAGREE_UNIX_FD\r\n";
        int fds[2];

        /* The peer accepts our authentication, but never replies to Hello(). */
        ASSERT_OK(xsocketpair_full(AF_UNIX, SOCK_STREAM, /* protocol= */ 0, XSOCKET_ACCEPT_FD, fds));
        peer = fds[1];
        ASSERT_OK(loop_write(peer, auth, strlen(auth)));
        ASSERT_OK_ERRNO(shutdown(peer, SHUT_WR));

        ASSERT_OK(sd_bus_new(&bus));
        ASSERT_OK(sd_bus_set_fd(bus, fds[0], fds[0]));
        ASSERT_OK(sd_bus_set_bus_client(bus, true));
        ASSERT_OK(sd_bus_start(bus));

        /* Hello() is already queued with the default timeout, hence AddMatch() times out first. */
        ASSERT_OK(sd_bus_set_method_call_timeout(bus, /* usec= */ 1));
        ASSERT_OK(sd_bus_track_new(bus, &track, /* handler= */ NULL, /* userdata= */ NULL));
        ASSERT_ERROR(sd_bus_track_add_name(track, ":1.42"), ENOTCONN);
        ASSERT_NULL(sd_bus_track_contains(track, ":1.42"));
}

DEFINE_TEST_MAIN(LOG_INFO);
