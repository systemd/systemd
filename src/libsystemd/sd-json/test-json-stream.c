/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "sd-event.h"
#include "sd-json.h"

#include "alloc-util.h"
#include "fd-util.h"
#include "io-util.h"
#include "json-stream.h"
#include "socket-util.h"
#include "tests.h"
#include "time-util.h"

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

        ASSERT_OK(xsocketpair(AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK, /* protocol= */ 0, fds));
        ASSERT_OK(json_stream_connect_fd_pair(&t->stream, fds[0], fds[0]));
        TAKE_FD(fds[0]);

        *ret_peer_fd = TAKE_FD(fds[1]);
}

static void test_done(Test *t) {
        json_stream_done(&t->stream);
}

typedef struct Deadlines {
        usec_t awaiting_reply;
        usec_t server_idle;
        usec_t server_reading;
} Deadlines;

static void assert_timeouts(Test *t, const Deadlines *d) {
        JsonStreamPhase saved = t->phase;

        /* Only AWAITING_REPLY and the SERVER_* phases have a deadline. Check them as well as all other
         * phases. */
        for (JsonStreamPhase p = 0; p <= JSON_STREAM_PHASE_OTHER; p++) {
                t->phase = p;

                usec_t expected = p == JSON_STREAM_PHASE_AWAITING_REPLY ? d->awaiting_reply :
                                  p == JSON_STREAM_PHASE_SERVER_IDLE ? d->server_idle :
                                  p == JSON_STREAM_PHASE_SERVER_READING ? d->server_reading :
                                  USEC_INFINITY;

                ASSERT_EQ(json_stream_get_timeout(&t->stream), expected);
        }

        t->phase = saved;
}

#define ASSERT_TIMEOUTS(t, a, i, r)                                     \
        assert_timeouts(t, &(const Deadlines) {                         \
                        .awaiting_reply = (a),                          \
                        .server_idle = (i),                             \
                        .server_reading = (r),                          \
                })

static void assert_read(Test *t) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;

        /* Reads everything the peer sent, without completing a message */
        ASSERT_OK_POSITIVE(json_stream_read(&t->stream));
        ASSERT_OK_ZERO(json_stream_parse(&t->stream, &v));
        ASSERT_NULL(v);
}

TEST(server_timeouts_get_timeout) {
        _cleanup_(test_done) Test t = {};
        _cleanup_close_ int fd = -EBADF;

        test_init(&t, JSON_STREAM_PHASE_SERVER_IDLE, &fd);

        /* All timeouts are disabled by default */
        ASSERT_EQ(t.stream.timeout, USEC_INFINITY);
        ASSERT_EQ(t.stream.server_idle_timeout, USEC_INFINITY);
        ASSERT_EQ(t.stream.server_read_timeout, USEC_INFINITY);

        json_stream_set_timeout(&t.stream, 1 * USEC_PER_SEC);
        json_stream_set_server_idle_timeout(&t.stream, 2 * USEC_PER_SEC);
        json_stream_set_server_read_timeout(&t.stream, 3 * USEC_PER_SEC);

        /* Nothing marked yet, hence no deadline */
        ASSERT_TIMEOUTS(&t, USEC_INFINITY, USEC_INFINITY, USEC_INFINITY);

        json_stream_mark_activity(&t.stream);
        usec_t a = t.stream.last_activity;
        ASSERT_NE(a, USEC_INFINITY);

        /* The method call and idle timeouts are configured independently, but are relative to the same
         * last activity. The read timeout is not. */
        ASSERT_TIMEOUTS(&t, a + 1 * USEC_PER_SEC, a + 2 * USEC_PER_SEC, USEC_INFINITY);

        /* Buffered input doesn't mark the read start, only the consumer does */
        static const char partial[] = "{\"method\":";
        ASSERT_OK(loop_write(fd, partial, strlen(partial)));
        assert_read(&t);
        ASSERT_TRUE(json_stream_has_buffered_input(&t.stream));
        ASSERT_EQ(t.stream.read_started, USEC_INFINITY);
        ASSERT_EQ(t.stream.last_activity, a);
        ASSERT_TIMEOUTS(&t, a + 1 * USEC_PER_SEC, a + 2 * USEC_PER_SEC, USEC_INFINITY);

        json_stream_mark_read_started(&t.stream);
        usec_t r = t.stream.read_started;
        ASSERT_NE(r, USEC_INFINITY);
        ASSERT_EQ(t.stream.last_activity, a);
        ASSERT_TIMEOUTS(&t, a + 1 * USEC_PER_SEC, a + 2 * USEC_PER_SEC, r + 3 * USEC_PER_SEC);

        /* Activity doesn't move the read deadline */
        json_stream_mark_activity(&t.stream);
        a = t.stream.last_activity;
        ASSERT_EQ(t.stream.read_started, r);
        ASSERT_TIMEOUTS(&t, a + 1 * USEC_PER_SEC, a + 2 * USEC_PER_SEC, r + 3 * USEC_PER_SEC);

        /* Completing and parsing the message doesn't reset the read start either. The consumer is
         * expected to only be in SERVER_READING while there is buffered input. */
        static const char rest[] = "\"io.test.Ping\"}";
        ASSERT_OK(loop_write(fd, rest, sizeof(rest))); /* including the NUL terminator */
        ASSERT_OK_POSITIVE(json_stream_read(&t.stream));

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
        ASSERT_OK_POSITIVE(json_stream_parse(&t.stream, &v));
        ASSERT_STREQ(sd_json_variant_string(sd_json_variant_by_key(v, "method")), "io.test.Ping");
        ASSERT_FALSE(json_stream_has_buffered_input(&t.stream));
        ASSERT_EQ(t.stream.read_started, r);
        ASSERT_EQ(t.stream.last_activity, a);

        /* Each timeout can be disabled independently */
        json_stream_set_server_read_timeout(&t.stream, USEC_INFINITY);
        ASSERT_TIMEOUTS(&t, a + 1 * USEC_PER_SEC, a + 2 * USEC_PER_SEC, USEC_INFINITY);

        json_stream_set_server_idle_timeout(&t.stream, USEC_INFINITY);
        ASSERT_TIMEOUTS(&t, a + 1 * USEC_PER_SEC, USEC_INFINITY, USEC_INFINITY);

        json_stream_set_timeout(&t.stream, USEC_INFINITY);
        json_stream_set_server_idle_timeout(&t.stream, 2 * USEC_PER_SEC);
        ASSERT_TIMEOUTS(&t, USEC_INFINITY, a + 2 * USEC_PER_SEC, USEC_INFINITY);
}

TEST(write_marks_activity) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *m = NULL;
        _cleanup_(test_done) Test t = {};
        _cleanup_close_ int fd = -EBADF;

        test_init(&t, JSON_STREAM_PHASE_SERVER_IDLE, &fd);
        json_stream_set_server_idle_timeout(&t.stream, 1 * USEC_PER_SEC);
        json_stream_set_server_read_timeout(&t.stream, 1 * USEC_PER_SEC);

        ASSERT_OK(sd_json_buildo(&m, SD_JSON_BUILD_PAIR_STRING("method", "io.test.Ping")));

        /* Writing marks activity, but never the read start */
        ASSERT_OK(json_stream_enqueue(&t.stream, m));
        ASSERT_OK_POSITIVE(json_stream_has_buffered_output(&t.stream));
        ASSERT_EQ(json_stream_get_timeout(&t.stream), USEC_INFINITY);

        ASSERT_OK_POSITIVE(json_stream_write(&t.stream));
        ASSERT_OK_ZERO(json_stream_has_buffered_output(&t.stream));
        usec_t a = t.stream.last_activity;
        ASSERT_NE(a, USEC_INFINITY);
        ASSERT_EQ(t.stream.read_started, USEC_INFINITY);
        ASSERT_EQ(json_stream_get_timeout(&t.stream), a + 1 * USEC_PER_SEC);
}

TEST(reading_phases) {
        static const JsonStreamPhase reading[] = {
                JSON_STREAM_PHASE_READING,
                JSON_STREAM_PHASE_AWAITING_REPLY,
                JSON_STREAM_PHASE_SERVER_IDLE,
                JSON_STREAM_PHASE_SERVER_READING,
        };
        _cleanup_(test_done) Test t = {};
        _cleanup_close_ int fd = -EBADF;

        test_init(&t, JSON_STREAM_PHASE_SERVER_IDLE, &fd);

        /* All of these phases wait for the next message */
        FOREACH_ELEMENT(p, reading) {
                t.phase = *p;
                ASSERT_EQ(json_stream_get_events(&t.stream), POLLIN);
                ASSERT_FALSE(json_stream_should_disconnect(&t.stream));
        }

        t.phase = JSON_STREAM_PHASE_IDLE_CLIENT;
        ASSERT_EQ(json_stream_get_events(&t.stream), 0);

        /* … hence they disconnect once the peer stopped sending */
        t.phase = JSON_STREAM_PHASE_SERVER_IDLE;
        ASSERT_OK_ERRNO(shutdown(fd, SHUT_WR));
        ASSERT_OK_POSITIVE(json_stream_read(&t.stream));

        FOREACH_ELEMENT(p, reading) {
                t.phase = *p;
                ASSERT_TRUE(json_stream_should_disconnect(&t.stream));
                ASSERT_EQ(json_stream_get_events(&t.stream), 0);
        }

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

TEST(server_idle_timeout_event) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(test_done) Test t = {};
        _cleanup_close_ int fd = -EBADF;

        ASSERT_OK(sd_event_new(&e));
        test_init(&t, JSON_STREAM_PHASE_SERVER_IDLE, &fd);
        ASSERT_OK(json_stream_attach_event(&t.stream, e, /* priority= */ 0));

        /* The idle timeout fires in SERVER_IDLE phase */
        json_stream_set_server_idle_timeout(&t.stream, TEST_TIMEOUT_USEC);
        test_restart(&t);
        usec_t start = t.stream.last_activity;
        ASSERT_TRUE(test_wait(&t, 50 * TEST_TIMEOUT_USEC));
        ASSERT_GE(t.timed_out, start + TEST_TIMEOUT_USEC);

        /* The method call timeout doesn't apply in SERVER_IDLE phase … */
        json_stream_set_server_idle_timeout(&t.stream, USEC_INFINITY);
        json_stream_set_timeout(&t.stream, TEST_TIMEOUT_USEC);
        test_restart(&t);
        start = t.stream.last_activity;
        ASSERT_FALSE(test_wait(&t, 3 * TEST_TIMEOUT_USEC));

        /* … but once the phase changes to AWAITING_REPLY, it does */
        t.phase = JSON_STREAM_PHASE_AWAITING_REPLY;
        ASSERT_TRUE(test_wait(&t, 50 * TEST_TIMEOUT_USEC));
        ASSERT_GE(t.timed_out, start + 3 * TEST_TIMEOUT_USEC);

        /* The idle timeout doesn't apply in other phases */
        t.phase = JSON_STREAM_PHASE_READING;
        json_stream_set_timeout(&t.stream, USEC_INFINITY);
        json_stream_set_server_idle_timeout(&t.stream, TEST_TIMEOUT_USEC);
        test_restart(&t);
        start = t.stream.last_activity;
        ASSERT_FALSE(test_wait(&t, 3 * TEST_TIMEOUT_USEC));

        /* Enabling the idle timeout later is picked up, and counts from the last activity */
        t.phase = JSON_STREAM_PHASE_SERVER_IDLE;
        json_stream_set_server_idle_timeout(&t.stream, USEC_INFINITY);
        ASSERT_FALSE(test_wait(&t, 3 * TEST_TIMEOUT_USEC));

        json_stream_set_server_idle_timeout(&t.stream, 2 * TEST_TIMEOUT_USEC);
        ASSERT_TRUE(test_wait(&t, 50 * TEST_TIMEOUT_USEC));
        ASSERT_GE(t.timed_out, start + 6 * TEST_TIMEOUT_USEC);
}

TEST(server_read_timeout_event) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(test_done) Test t = {};
        _cleanup_close_ int fd = -EBADF;

        ASSERT_OK(sd_event_new(&e));
        test_init(&t, JSON_STREAM_PHASE_SERVER_READING, &fd);
        ASSERT_OK(json_stream_attach_event(&t.stream, e, /* priority= */ 0));

        json_stream_set_server_read_timeout(&t.stream, TEST_TIMEOUT_USEC);

        /* Without a marked start time, the read timeout doesn't fire, regardless of activity */
        test_restart(&t);
        ASSERT_FALSE(test_wait(&t, 3 * TEST_TIMEOUT_USEC));

        /* The read timeout fires in SERVER_READING phase, counting from the read start */
        json_stream_mark_read_started(&t.stream);
        usec_t start = t.stream.read_started;
        ASSERT_TRUE(test_wait(&t, 50 * TEST_TIMEOUT_USEC));
        ASSERT_GE(t.timed_out, start + TEST_TIMEOUT_USEC);

        /* … but not in other phases */
        t.phase = JSON_STREAM_PHASE_SERVER_IDLE;
        test_restart(&t);
        json_stream_mark_read_started(&t.stream);
        ASSERT_FALSE(test_wait(&t, 3 * TEST_TIMEOUT_USEC));
}

static JsonStreamPhase test_phase_server_idle(void *userdata) {
        return JSON_STREAM_PHASE_SERVER_IDLE;
}

static int test_dispatch_free(void *userdata) {
        JsonStream **s = ASSERT_PTR(userdata);

        json_stream_done(*s);
        *s = mfree(*s);

        return -EINVAL;
}

static void test_dispatch_free_one(bool timeout) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_close_pair_ int fds[2] = EBADF_PAIR;
        _cleanup_free_ JsonStream *s = NULL;

        ASSERT_OK(sd_event_new(&e));
        ASSERT_NOT_NULL(s = new(JsonStream, 1));
        ASSERT_OK(json_stream_init(
                        s,
                        &(const JsonStreamParams) {
                                .phase = test_phase_server_idle,
                                .dispatch = test_dispatch_free,
                                .userdata = &s,
                        }));

        ASSERT_OK(xsocketpair(AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK, /* protocol= */ 0, fds));
        ASSERT_OK(json_stream_connect_fd_pair(s, fds[0], fds[0]));
        TAKE_FD(fds[0]);
        ASSERT_OK(json_stream_attach_event(s, e, /* priority= */ 0));

        if (timeout) {
                json_stream_set_server_idle_timeout(s, 1);
                json_stream_mark_activity(s);
        } else
                fds[1] = safe_close(fds[1]);

        while (s)
                ASSERT_OK(sd_event_run(e, UINT64_MAX));
}

TEST(dispatch_callback_frees_stream) {
        /* The dispatch callback may free the stream and fail, regardless of which event source invokes it */
        test_dispatch_free_one(/* timeout= */ false);
        test_dispatch_free_one(/* timeout= */ true);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
