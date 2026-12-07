/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "sd-event.h"
#include "sd-json.h"

#include "fd-util.h"
#include "io-util.h"
#include "json-stream.h"
#include "tests.h"
#include "time-util.h"

/* Keep in sync with JSON_STREAM_IDLE_SERVER_RECEIVE_TIMEOUT in json-stream.c */
#define IDLE_SERVER_RECEIVE_TIMEOUT_USEC (45U * USEC_PER_SEC)

#define TEST_TIMEOUT_USEC (100U * USEC_PER_MSEC)

typedef struct Test {
        JsonStream stream;
        JsonStreamPhase phase;
        unsigned n_messages;
        usec_t timed_out;
} Test;

static JsonStreamPhase test_phase(void *userdata) {
        Test *t = ASSERT_PTR(userdata);

        return t->phase;
}

static int test_dispatch(void *userdata) {
        Test *t = ASSERT_PTR(userdata);
        int r;

        /* Consume all input that is available, like a consumer would do */
        for (;;) {
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;

                r = ASSERT_OK(json_stream_parse(&t->stream, &v));
                if (r > 0) {
                        t->n_messages++;
                        continue;
                }

                if (ASSERT_OK(json_stream_read(&t->stream)) == 0)
                        break;
        }

        /* Record when the deadline that is in force for the current phase passed */
        usec_t n;
        ASSERT_OK(sd_event_now(json_stream_get_event(&t->stream), CLOCK_MONOTONIC, &n));
        if (t->timed_out == USEC_INFINITY && n >= json_stream_get_timeout(&t->stream))
                t->timed_out = n;

        return 0;
}

static void test_init(Test *t, JsonStreamPhase phase, int *ret_peer_fd) {
        _cleanup_close_pair_ int fds[2] = EBADF_PAIR;

        assert(t);
        assert(ret_peer_fd);

        *t = (Test) {
                .phase = phase,
                .timed_out = USEC_INFINITY,
        };

        ASSERT_OK(json_stream_init(
                        &t->stream,
                        &(const JsonStreamParams) {
                                .phase = test_phase,
                                .dispatch = test_dispatch,
                                .userdata = t,
                        }));

        ASSERT_OK_ERRNO(socketpair(AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC, 0, fds));
        ASSERT_OK(json_stream_connect_fd_pair(&t->stream, fds[0], fds[0]));
        TAKE_FD(fds[0]);

        *ret_peer_fd = TAKE_FD(fds[1]);
}

static void test_done(Test *t) {
        json_stream_done(&t->stream);
}

static void assert_timeouts(Test *t, usec_t awaiting_reply, usec_t idle_server) {
        JsonStreamPhase saved = t->phase;

        /* Only AWAITING_REPLY and IDLE_SERVER have a deadline. Check them as well as all other phases. */
        for (JsonStreamPhase p = 0; p <= JSON_STREAM_PHASE_OTHER; p++) {
                t->phase = p;

                usec_t expected = p == JSON_STREAM_PHASE_AWAITING_REPLY ? awaiting_reply :
                                  p == JSON_STREAM_PHASE_IDLE_SERVER ? idle_server :
                                  USEC_INFINITY;

                ASSERT_EQ(json_stream_get_timeout(&t->stream), expected);
        }

        t->phase = saved;
}

static void assert_read(Test *t) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;

        /* Reads everything the peer sent, without completing a message */
        ASSERT_OK_POSITIVE(json_stream_read(&t->stream));
        ASSERT_OK_ZERO(json_stream_parse(&t->stream, &v));
        ASSERT_NULL(v);
}

TEST(idle_server_timeout_get_timeout) {
        _cleanup_(test_done) Test t = {};
        _cleanup_close_ int fd = -EBADF;

        test_init(&t, JSON_STREAM_PHASE_IDLE_SERVER, &fd);

        json_stream_set_timeout(&t.stream, 1 * USEC_PER_SEC);
        json_stream_set_idle_server_timeout(&t.stream, 2 * USEC_PER_SEC);

        /* No activity yet, hence no deadline */
        assert_timeouts(&t, USEC_INFINITY, USEC_INFINITY);

        json_stream_mark_activity(&t.stream);
        usec_t a = t.stream.last_activity;
        ASSERT_NE(a, USEC_INFINITY);

        /* The two timeouts are configured independently, but are relative to the same last activity */
        assert_timeouts(&t, a + 1 * USEC_PER_SEC, a + 2 * USEC_PER_SEC);

        json_stream_set_idle_server_timeout(&t.stream, USEC_INFINITY);
        assert_timeouts(&t, a + 1 * USEC_PER_SEC, USEC_INFINITY);

        json_stream_set_timeout(&t.stream, USEC_INFINITY);
        json_stream_set_idle_server_timeout(&t.stream, 2 * USEC_PER_SEC);
        assert_timeouts(&t, USEC_INFINITY, a + 2 * USEC_PER_SEC);

        /* Buffer the beginning of a message */
        static const char partial[] = "{\"method\":";
        ASSERT_OK(loop_write(fd, partial, strlen(partial)));
        assert_read(&t);
        ASSERT_TRUE(json_stream_has_buffered_input(&t.stream));

        /* With buffered input the configured idle server timeout applies, if there is one … */
        assert_timeouts(&t, USEC_INFINITY, a + 2 * USEC_PER_SEC);

        /* … even if it is longer than the default one … */
        json_stream_set_idle_server_timeout(&t.stream, USEC_PER_HOUR);
        assert_timeouts(&t, USEC_INFINITY, a + USEC_PER_HOUR);

        /* … and otherwise the default timeout is enforced. This only applies to IDLE_SERVER. */
        json_stream_set_idle_server_timeout(&t.stream, USEC_INFINITY);
        assert_timeouts(&t, USEC_INFINITY, a + IDLE_SERVER_RECEIVE_TIMEOUT_USEC);

        /* Buffered input doesn't change the AWAITING_REPLY deadline */
        json_stream_set_timeout(&t.stream, 1 * USEC_PER_SEC);
        assert_timeouts(&t, a + 1 * USEC_PER_SEC, a + IDLE_SERVER_RECEIVE_TIMEOUT_USEC);
        json_stream_set_timeout(&t.stream, USEC_INFINITY);

        /* Once the message is complete and parsed, there is no deadline anymore */
        static const char rest[] = "\"io.test.Ping\"}";
        ASSERT_OK(loop_write(fd, rest, sizeof(rest))); /* including the NUL terminator */
        ASSERT_OK_POSITIVE(json_stream_read(&t.stream));

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
        ASSERT_OK_POSITIVE(json_stream_parse(&t.stream, &v));
        ASSERT_STREQ(sd_json_variant_string(sd_json_variant_by_key(v, "method")), "io.test.Ping");
        ASSERT_FALSE(json_stream_has_buffered_input(&t.stream));

        assert_timeouts(&t, USEC_INFINITY, USEC_INFINITY);
}

TEST(idle_server_timeout_no_activity) {
        _cleanup_(test_done) Test t = {};
        _cleanup_close_ int fd = -EBADF;

        /* Without any activity there is no deadline, not even with buffered input */
        test_init(&t, JSON_STREAM_PHASE_IDLE_SERVER, &fd);

        static const char partial[] = "{\"method\":";
        ASSERT_OK(loop_write(fd, partial, strlen(partial)));
        assert_read(&t);
        ASSERT_TRUE(json_stream_has_buffered_input(&t.stream));

        assert_timeouts(&t, USEC_INFINITY, USEC_INFINITY);
}

TEST(idle_server_phase_is_reading) {
        _cleanup_(test_done) Test t = {};
        _cleanup_close_ int fd = -EBADF;

        test_init(&t, JSON_STREAM_PHASE_IDLE_SERVER, &fd);

        /* An idle server waits for the next message, like READING and AWAITING_REPLY */
        ASSERT_EQ(json_stream_get_events(&t.stream), POLLIN);
        ASSERT_FALSE(json_stream_should_disconnect(&t.stream));

        t.phase = JSON_STREAM_PHASE_IDLE_CLIENT;
        ASSERT_EQ(json_stream_get_events(&t.stream), 0);
        t.phase = JSON_STREAM_PHASE_IDLE_SERVER;

        /* … hence it disconnects once the peer stopped sending */
        ASSERT_OK_ERRNO(shutdown(fd, SHUT_WR));
        ASSERT_OK_POSITIVE(json_stream_read(&t.stream));
        ASSERT_TRUE(json_stream_should_disconnect(&t.stream));
        ASSERT_EQ(json_stream_get_events(&t.stream), 0);

        /* … unlike an idle client, which only cares about the write side */
        t.phase = JSON_STREAM_PHASE_IDLE_CLIENT;
        ASSERT_FALSE(json_stream_should_disconnect(&t.stream));
}

static int on_wait_expired(sd_event_source *s, uint64_t usec, void *userdata) {
        bool *expired = ASSERT_PTR(userdata);

        *expired = true;
        return 0;
}

static bool test_wait(Test *t, usec_t timeout) {
        _cleanup_(sd_event_source_disable_unrefp) sd_event_source *timer = NULL;
        sd_event *e = json_stream_get_event(&t->stream);
        bool expired = false;

        /* Run the event loop until the stream's deadline passed, or the timeout passed. Returns true if the
         * deadline passed. */

        ASSERT_OK(sd_event_add_time_relative(e, &timer, CLOCK_MONOTONIC, timeout, /* accuracy= */ 1,
                                             on_wait_expired, &expired));

        while (t->timed_out == USEC_INFINITY && !expired)
                ASSERT_OK(sd_event_run(e, UINT64_MAX));

        return t->timed_out != USEC_INFINITY;
}

static void test_restart(Test *t) {
        /* Start over, with a fresh activity timestamp */
        t->timed_out = USEC_INFINITY;
        json_stream_mark_activity(&t->stream);
}

TEST(idle_server_timeout_event) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(test_done) Test t = {};
        _cleanup_close_ int fd = -EBADF;

        ASSERT_OK(sd_event_new(&e));
        test_init(&t, JSON_STREAM_PHASE_IDLE_SERVER, &fd);
        ASSERT_OK(json_stream_attach_event(&t.stream, e, /* priority= */ 0));

        /* The idle server timeout fires in IDLE_SERVER phase */
        json_stream_set_idle_server_timeout(&t.stream, TEST_TIMEOUT_USEC);
        test_restart(&t);
        usec_t start = t.stream.last_activity;
        ASSERT_TRUE(test_wait(&t, 50 * TEST_TIMEOUT_USEC));
        ASSERT_GE(t.timed_out, start + TEST_TIMEOUT_USEC);

        /* The regular timeout doesn't apply in IDLE_SERVER phase … */
        json_stream_set_idle_server_timeout(&t.stream, USEC_INFINITY);
        json_stream_set_timeout(&t.stream, TEST_TIMEOUT_USEC);
        test_restart(&t);
        start = t.stream.last_activity;
        ASSERT_FALSE(test_wait(&t, 3 * TEST_TIMEOUT_USEC));

        /* … but once the phase changes to AWAITING_REPLY, it does */
        t.phase = JSON_STREAM_PHASE_AWAITING_REPLY;
        ASSERT_TRUE(test_wait(&t, 50 * TEST_TIMEOUT_USEC));
        ASSERT_GE(t.timed_out, start + 3 * TEST_TIMEOUT_USEC);

        /* The idle server timeout doesn't apply in other phases */
        t.phase = JSON_STREAM_PHASE_READING;
        json_stream_set_timeout(&t.stream, USEC_INFINITY);
        json_stream_set_idle_server_timeout(&t.stream, TEST_TIMEOUT_USEC);
        test_restart(&t);
        start = t.stream.last_activity;
        ASSERT_FALSE(test_wait(&t, 3 * TEST_TIMEOUT_USEC));

        /* Enabling the idle server timeout later is picked up, and counts from the last activity */
        t.phase = JSON_STREAM_PHASE_IDLE_SERVER;
        json_stream_set_idle_server_timeout(&t.stream, USEC_INFINITY);
        ASSERT_FALSE(test_wait(&t, 3 * TEST_TIMEOUT_USEC));

        json_stream_set_idle_server_timeout(&t.stream, 2 * TEST_TIMEOUT_USEC);
        ASSERT_TRUE(test_wait(&t, 50 * TEST_TIMEOUT_USEC));
        ASSERT_GE(t.timed_out, start + 6 * TEST_TIMEOUT_USEC);
}

TEST(idle_server_timeout_event_buffered_input) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(test_done) Test t = {};
        _cleanup_close_ int fd = -EBADF;
        usec_t deadline;

        ASSERT_OK(sd_event_new(&e));
        test_init(&t, JSON_STREAM_PHASE_IDLE_SERVER, &fd);
        ASSERT_OK(json_stream_attach_event(&t.stream, e, /* priority= */ 0));

        /* Without an idle server timeout no deadline is armed */
        test_restart(&t);
        usec_t start = t.stream.last_activity;
        ASSERT_OK(sd_event_run(e, /* timeout= */ 0));
        ASSERT_OK_ZERO(sd_event_source_get_enabled(t.stream.time_event_source, /* ret= */ NULL));

        /* Once the beginning of a message is buffered, the default deadline is armed. Waiting for it is too
         * slow for a test, hence only check the time source. */
        static const char partial[] = "{\"method\":";
        ASSERT_OK(loop_write(fd, partial, strlen(partial)));
        while (!json_stream_has_buffered_input(&t.stream))
                ASSERT_OK(sd_event_run(e, UINT64_MAX));
        ASSERT_OK(sd_event_run(e, /* timeout= */ 0));

        ASSERT_OK_POSITIVE(sd_event_source_get_enabled(t.stream.time_event_source, /* ret= */ NULL));
        ASSERT_OK(sd_event_source_get_time(t.stream.time_event_source, &deadline));
        ASSERT_EQ(deadline, start + IDLE_SERVER_RECEIVE_TIMEOUT_USEC);
        ASSERT_EQ(t.timed_out, USEC_INFINITY);

        /* Once the message is complete, the deadline is disarmed again */
        static const char rest[] = "\"io.test.Ping\"}";
        ASSERT_OK(loop_write(fd, rest, sizeof(rest))); /* including the NUL terminator */
        while (t.n_messages == 0)
                ASSERT_OK(sd_event_run(e, UINT64_MAX));
        ASSERT_OK(sd_event_run(e, /* timeout= */ 0));

        ASSERT_FALSE(json_stream_has_buffered_input(&t.stream));
        ASSERT_OK_ZERO(sd_event_source_get_enabled(t.stream.time_event_source, /* ret= */ NULL));
        ASSERT_EQ(t.timed_out, USEC_INFINITY);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
