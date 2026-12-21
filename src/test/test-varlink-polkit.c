/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdio.h>
#include <sys/socket.h>

#include "sd-bus.h"
#include "sd-event.h"
#include "sd-id128.h"
#include "sd-json.h"
#include "sd-varlink.h"

#include "alloc-util.h"
#include "bus-polkit.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "hashmap.h"
#include "socket-util.h"
#include "string-util.h"
#include "tests.h"
#include "time-util.h"
#include "varlink-serialize.h"

#if ENABLE_POLKIT

#define TEST_ACTION "io.systemd.test.polkit"

static sd_bus *polkit_bus = NULL;          /* Our end of the connection to the fake polkit */
static Hashmap *polkit_registry = NULL;
static sd_bus_message *held_query = NULL;  /* The query the fake polkit never answers */
static char *held_cancellation_id = NULL;
static unsigned n_queries = 0;
static unsigned n_cancellations = 0;
static bool reply_received = false;

static int method_check_authorization(sd_bus_message *m, void *userdata, sd_bus_error *reterr_error) {
        const char *action, *cancellation_id;

        n_queries++;

        ASSERT_OK(sd_bus_message_skip(m, "(sa{sv})"));
        ASSERT_OK(sd_bus_message_read(m, "s", &action));
        ASSERT_STREQ(action, TEST_ACTION);
        ASSERT_OK(sd_bus_message_skip(m, "a{ss}u"));
        ASSERT_OK(sd_bus_message_read(m, "s", &cancellation_id));
        ASSERT_FALSE(isempty(cancellation_id));

        /* Leave the first query unanswered, so that it is still pending when the varlink server is
         * serialized */
        if (n_queries == 1) {
                held_query = sd_bus_message_ref(m);
                ASSERT_OK(free_and_strdup(&held_cancellation_id, cancellation_id));
                return 1;
        }

        return sd_bus_reply_method_return(
                        m,
                        "(bba{ss})",
                        /* authorized= */ true,
                        /* challenge= */ false,
                        /* n_details= */ 0);
}

static int method_cancel_check_authorization(sd_bus_message *m, void *userdata, sd_bus_error *reterr_error) {
        const char *cancellation_id;

        ASSERT_OK(sd_bus_message_read(m, "s", &cancellation_id));
        ASSERT_STREQ(cancellation_id, held_cancellation_id);

        n_cancellations++;
        return sd_bus_reply_method_return(m, /* types= */ NULL);
}

static const sd_bus_vtable polkit_vtable[] = {
        SD_BUS_VTABLE_START(0),
        SD_BUS_METHOD("CheckAuthorization", "(sa{sv})sa{ss}us", "(bba{ss})", method_check_authorization, SD_BUS_VTABLE_UNPRIVILEGED),
        SD_BUS_METHOD("CancelCheckAuthorization", "s", NULL, method_cancel_check_authorization, SD_BUS_VTABLE_UNPRIVILEGED),
        SD_BUS_VTABLE_END,
};

static int method_test(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        int r;

        /* Always ask polkit, since we are talking to ourselves */
        r = varlink_verify_polkit_async_full(
                        link,
                        polkit_bus,
                        TEST_ACTION,
                        /* details= */ NULL,
                        /* good_user= */ UID_INVALID,
                        POLKIT_ALWAYS_QUERY,
                        &polkit_registry,
                        /* ret_admin= */ NULL);
        if (r <= 0)
                return r;

        return sd_varlink_replybo(link, SD_JSON_BUILD_PAIR_BOOLEAN("authorized", true));
}

static int reply_test(sd_varlink *link, sd_json_variant *parameters, const char *error_id, sd_varlink_reply_flags_t flags, void *userdata) {
        ASSERT_NULL(error_id);
        ASSERT_TRUE(sd_json_variant_boolean(sd_json_variant_by_key(parameters, "authorized")));

        reply_received = true;
        return 0;
}

static sd_varlink_server* make_server(sd_event *e) {
        _cleanup_(sd_varlink_server_unrefp) sd_varlink_server *s = NULL;

        ASSERT_OK(sd_varlink_server_new(&s, /* flags= */ 0));
        ASSERT_OK(sd_varlink_server_attach_event(s, e, /* priority= */ 0));
        ASSERT_OK(sd_varlink_server_bind_method(s, "io.test.Polkit", method_test));

        return TAKE_PTR(s);
}

static void test_serialize_one(bool same_server) {
        /* With same_server the varlink server stays around and gets its own serialization back, as on
         * daemon-reload in PID 1. Otherwise it is replaced by a new one, as across reexecution. */

        n_queries = n_cancellations = 0;
        reply_received = false;

        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        ASSERT_OK(sd_event_new(&e));

        _cleanup_close_pair_ int varlink_fds[2] = EBADF_PAIR;
        ASSERT_OK(xsocketpair(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, /* protocol= */ 0, varlink_fds));

        /* The polkit query identifies the peer by its pidfd */
        _cleanup_close_ int pidfd = getpeerpidfd(varlink_fds[0]);
        if (ERRNO_IS_NEG_NOT_SUPPORTED(pidfd))
                return (void) log_tests_skipped_errno(pidfd, "SO_PEERPIDFD not supported");
        ASSERT_OK(pidfd);

        /* Set up a fake polkit on a direct bus connection, which receives the pidfd of the peer */
        int bus_fds[2];
        ASSERT_OK(xsocketpair_full(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, /* protocol= */ 0, XSOCKET_ACCEPT_FD, bus_fds));

        sd_id128_t id;
        ASSERT_OK(sd_id128_randomize(&id));

        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *polkit_server = NULL;
        ASSERT_OK(sd_bus_new(&polkit_server));
        ASSERT_OK(sd_bus_set_fd(polkit_server, bus_fds[0], bus_fds[0]));
        ASSERT_OK(sd_bus_set_server(polkit_server, /* b= */ true, id));
        ASSERT_OK(sd_bus_attach_event(polkit_server, e, /* priority= */ 0));
        ASSERT_OK(sd_bus_add_object_vtable(
                                  polkit_server,
                                  /* ret_slot= */ NULL,
                                  "/org/freedesktop/PolicyKit1/Authority",
                                  "org.freedesktop.PolicyKit1.Authority",
                                  polkit_vtable,
                                  /* userdata= */ NULL));
        ASSERT_OK(sd_bus_start(polkit_server));

        ASSERT_OK(sd_bus_new(&polkit_bus));
        ASSERT_OK(sd_bus_set_fd(polkit_bus, bus_fds[1], bus_fds[1]));
        ASSERT_OK(sd_bus_attach_event(polkit_bus, e, /* priority= */ 0));
        ASSERT_OK(sd_bus_start(polkit_bus));

        /* Both ends are served by the same event loop, hence complete the authentication before sending
         * anything, since checking whether we can pass fds would wait for it */
        while (ASSERT_OK(sd_bus_is_ready(polkit_bus)) == 0)
                ASSERT_OK_POSITIVE(sd_event_run(e, 5 * USEC_PER_SEC));

        _cleanup_(sd_varlink_server_unrefp) sd_varlink_server *s = make_server(e);

        sd_varlink *server_link = NULL;
        ASSERT_OK(sd_varlink_server_add_connection(s, varlink_fds[0], &server_link));

        /* Plus an idle connection without any method call */
        _cleanup_close_pair_ int idle_fds[2] = EBADF_PAIR;
        ASSERT_OK(xsocketpair(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, /* protocol= */ 0, idle_fds));
        ASSERT_OK(sd_varlink_server_add_connection(s, idle_fds[0], /* ret= */ NULL));
        TAKE_FD(idle_fds[0]);
        TAKE_FD(varlink_fds[0]);

        _cleanup_(sd_varlink_unrefp) sd_varlink *client = NULL;
        ASSERT_OK(sd_varlink_connect_fd(&client, varlink_fds[1]));
        TAKE_FD(varlink_fds[1]);
        ASSERT_OK(sd_varlink_attach_event(client, e, /* priority= */ 0));
        ASSERT_OK(sd_varlink_bind_reply(client, reply_test));
        ASSERT_OK(sd_varlink_invoke(client, "io.test.Polkit", /* parameters= */ NULL));

        /* Wait until the method call waits for polkit */
        while (n_queries == 0)
                ASSERT_OK_POSITIVE(sd_event_run(e, 5 * USEC_PER_SEC));
        ASSERT_NOT_NULL(held_query);
        ASSERT_TRUE(hashmap_contains(polkit_registry, server_link));

        /* The method call waiting for polkit is written out */
        _cleanup_free_ char *text = NULL;
        size_t text_size = 0;
        _cleanup_fclose_ FILE *f = ASSERT_NOT_NULL(open_memstream_unlocked(&text, &text_size));
        ASSERT_OK(varlink_polkit_registry_serialize(polkit_registry, "polkit-connection", f));
        ASSERT_OK(fflush_and_check(f));
        f = safe_fclose(f);

        const char *connection_id;
        ASSERT_OK(sd_varlink_get_connection_id(server_link, &connection_id));
        _cleanup_free_ char *saved_id = ASSERT_NOT_NULL(strdup(connection_id));
        _cleanup_free_ char *expected = ASSERT_NOT_NULL(strjoin("polkit-connection=", saved_id, "\n"));
        ASSERT_STREQ(text, expected);

        /* … and is kept across serialization of the server, instead of being disconnected */
        _cleanup_free_ void *data = NULL;
        size_t size = 0, n_fds = 0;
        int *fds = NULL;
        CLEANUP_ARRAY(fds, n_fds, close_many_and_free);
        ASSERT_OK(sd_varlink_server_serialize(s, &data, &size, &fds, &n_fds));
        ASSERT_TRUE(sd_varlink_is_connected(server_link));

        /* Get rid of the connection and its polkit query, as if we reloaded, and also of the old server, as
         * if we went through execve(). Dropping the query cancels it. */
        varlink_polkit_registry_forget(polkit_registry, server_link);
        ASSERT_TRUE(hashmap_isempty(polkit_registry));
        while (n_cancellations == 0)
                ASSERT_OK_POSITIVE(sd_event_run(e, 5 * USEC_PER_SEC));
        ASSERT_EQ(n_cancellations, 1U);
        polkit_registry = hashmap_free(polkit_registry);

        /* Closing only the connections with pending method calls leaves the idle one around, closing all
         * of them doesn't. The latter is what PID 1 does on reload once the connections are serialized. */
        ASSERT_EQ(sd_varlink_server_current_connections(s), 2U);
        ASSERT_OK(varlink_server_close_connections(s, /* only_pending= */ true));
        ASSERT_EQ(sd_varlink_server_current_connections(s), 1U);
        ASSERT_OK(varlink_server_close_connections(s, /* only_pending= */ false));
        ASSERT_EQ(sd_varlink_server_current_connections(s), 0U);
        if (!same_server) {
                s = sd_varlink_server_unref(s);
                s = make_server(e);
        }

        ASSERT_OK(sd_varlink_server_deserialize(s, data, size, fds, n_fds));
        ASSERT_EQ(sd_varlink_server_current_connections(s), 2U);

        sd_varlink *link;
        ASSERT_ERROR(sd_varlink_server_claim_connection(s, "cookie:4711", /* flags= */ 0, &link), ESRCH);
        ASSERT_OK(sd_varlink_server_claim_connection(s, saved_id, /* flags= */ 0, &link));
        ASSERT_OK(varlink_polkit_dispatch_again(link));
        ASSERT_OK_ZERO(sd_varlink_server_disconnect_unclaimed_connections(s));

        /* The method call is dispatched again, which asks polkit again, which allows it this time */
        while (!reply_received)
                ASSERT_OK_POSITIVE(sd_event_run(e, 5 * USEC_PER_SEC));
        ASSERT_EQ(n_queries, 2U);

        /* The server side of the connection and the server reference each other, hence wait until the
         * server noticed the disconnect */
        client = sd_varlink_close_unref(client);
        idle_fds[1] = safe_close(idle_fds[1]);
        while (sd_varlink_server_current_connections(s) > 0)
                ASSERT_OK_POSITIVE(sd_event_run(e, 5 * USEC_PER_SEC));

        /* Dropping the answered query doesn't cancel anything */
        polkit_registry = hashmap_free(polkit_registry);
        ASSERT_OK(sd_bus_flush(polkit_bus));
        while (ASSERT_OK(sd_event_run(e, /* timeout= */ 0)) > 0)
                ;
        ASSERT_EQ(n_cancellations, 1U);

        held_query = sd_bus_message_unref(held_query);
        held_cancellation_id = mfree(held_cancellation_id);
        polkit_bus = sd_bus_flush_close_unref(polkit_bus);
}

TEST(serialize_reexec) {
        test_serialize_one(/* same_server= */ false);
}

TEST(serialize_reload) {
        test_serialize_one(/* same_server= */ true);
}

#else

TEST(serialize_reexec) {
        return (void) log_tests_skipped("polkit support disabled");
}

TEST(serialize_reload) {
        return (void) log_tests_skipped("polkit support disabled");
}

#endif

DEFINE_TEST_MAIN(LOG_DEBUG);
