/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "sd-event.h"

#include "fd-util.h"
#include "hashmap.h"
#include "journald-context.h"
#include "journald-manager.h"
#include "journald-rate-limit.h"
#include "journald-stream.h"
#include "pidref.h"
#include "process-util.h"
#include "socket-util.h"
#include "tests.h"
#include "time-util.h"

TEST(journal_ratelimit_test) {
        _cleanup_ordered_hashmap_free_ OrderedHashmap *rl = NULL;

        for (unsigned i = 0; i < 20; i++) {
                ASSERT_OK_EQ(journal_ratelimit_test(&rl, "hoge", USEC_PER_SEC, 10, LOG_DEBUG, /* available= */ 0),
                             i < 10);
                ASSERT_OK_EQ(journal_ratelimit_test(&rl, "foo", 10 * USEC_PER_SEC, 10, LOG_DEBUG, /* available= */ 0),
                             i < 10);
        }

        /* Different priority group with the same ID is not ratelimited. */
        ASSERT_OK_EQ(journal_ratelimit_test(&rl, "hoge", USEC_PER_SEC, 10, LOG_INFO, /* available= */ 0),
                     1);
        ASSERT_OK_EQ(journal_ratelimit_test(&rl, "foo", 10 * USEC_PER_SEC, 10, LOG_INFO, /* available= */ 0),
                     1);
        /* Still LOG_DEBUG is ratelimited. */
        ASSERT_OK_EQ(journal_ratelimit_test(&rl, "hoge", USEC_PER_SEC, 10, LOG_DEBUG, /* available= */ 0),
                     0);
        ASSERT_OK_EQ(journal_ratelimit_test(&rl, "foo", 10 * USEC_PER_SEC, 10, LOG_DEBUG, /* available= */ 0),
                     0);
        /* Different ID is not ratelimited. */
        ASSERT_OK_EQ(journal_ratelimit_test(&rl, "quux", USEC_PER_SEC, 10, LOG_DEBUG, /* available= */ 0),
                     1);

        usleep_safe(USEC_PER_SEC);

        /* The ratelimit is now expired (11 trials are suppressed, so the return value should be 12). */
        ASSERT_OK_EQ(journal_ratelimit_test(&rl, "hoge", USEC_PER_SEC, 10, LOG_DEBUG, /* available= */ 0),
                     1 + 11);

        /* foo is still ratelimited. */
        ASSERT_OK_EQ(journal_ratelimit_test(&rl, "foo", 10 * USEC_PER_SEC, 10, LOG_DEBUG, /* available= */ 0),
                     0);

        /* Still other priority and/or other IDs are not ratelimited. */
        ASSERT_OK_EQ(journal_ratelimit_test(&rl, "hoge", USEC_PER_SEC, 10, LOG_INFO, /* available= */ 0),
                     1);
        ASSERT_OK_EQ(journal_ratelimit_test(&rl, "foo", 10 * USEC_PER_SEC, 10, LOG_INFO, /* available= */ 0),
                     1);
        ASSERT_OK_EQ(journal_ratelimit_test(&rl, "quux", USEC_PER_SEC, 10, LOG_DEBUG, /* available= */ 0),
                     1);
}

static void test_uncached_stream_one(uid_t uid, gid_t gid) {
        enum { TEST_LINE_MAX = 256 };
        _cleanup_(manager_freep) Manager *m = NULL;
        _cleanup_close_pair_ int pair[2] = EBADF_PAIR;
        _cleanup_(pidref_done) PidRef writer = PIDREF_NULL;
        StdoutStream *s;
        int r;

        ASSERT_OK(manager_new(&m));
        ASSERT_OK(sd_event_new(&m->event));
        m->config.storage = STORAGE_NONE;
        m->config.line_max = TEST_LINE_MAX;

        /* Emulate a kernel without SO_PASSPIDFD. */
        ASSERT_OK_ERRNO(socketpair(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, 0, pair));
        ASSERT_OK(setsockopt_int(pair[0], SOL_SOCKET, SO_PASSCRED, /* value= */ true));
        ASSERT_OK(stdout_stream_install(m, pair[0], &s));
        TAKE_FD(pair[0]);
        s->state = STDOUT_STREAM_RUNNING;
        ASSERT_NOT_NULL(s->unit_id = strdup("test-journald-rate-limit.service"));

        r = ASSERT_OK(pidref_safe_fork("(writer)", FORK_LOG, &writer));
        if (r == 0) {
                /* Leave one byte of the next line in the first read. The second read will bring
                 * that line to exactly LineMax=, but only if the buffered byte is kept. */
                char data[3 * TEST_LINE_MAX - 2];
                memset(data, 'x', sizeof(data));
                data[TEST_LINE_MAX - 2] = '\n';
                ASSERT_OK_EQ_ERRNO(write(pair[1], data, sizeof(data)), (ssize_t) sizeof(data));
                _exit(EXIT_SUCCESS);
        }

        /* Acquire a pidfd while the writer is still waitable. Once reaped, the PID alone must
         * not cause the old process metadata to be reused. */
        ASSERT_OK_POSITIVE(sd_event_run(m->event, 5 * USEC_PER_SEC));
        ASSERT_NOT_NULL(s->context);
        ASSERT_GE(s->context->pidref.fd, 0);
        ASSERT_EQ(s->length, 1U);
        ASSERT_OK_ZERO(pidref_wait_for_terminate_and_check("(writer)", &writer, WAIT_LOG));

        /* Simulate a previous owner of the same PID with different credentials. */
        s->ucred.uid = uid;
        s->ucred.gid = gid;
        ASSERT_OK_POSITIVE(sd_event_run(m->event, USEC_PER_SEC));
        if (uid != getuid() || gid != getgid()) {
                ASSERT_EQ(s->length, TEST_LINE_MAX - 1U);
                return;
        }

        ASSERT_EQ(s->length, 0U);
        ClientContext *c = ASSERT_NOT_NULL(s->context);
        ASSERT_FALSE(c->in_cache);
        ASSERT_NULL(c->comm);
        ASSERT_EQ(c->pidref.pid, writer.pid);
        ASSERT_EQ(c->uid, getuid());
        ASSERT_EQ(c->gid, getgid());
        ASSERT_STREQ(c->unit, s->unit_id);

        m->config.ratelimit_interval = USEC_PER_SEC;
        m->config.ratelimit_burst = 5;
        manager_refresh_client_contexts_on_reload(m, /* old_interval= */ 0, /* old_burst= */ 0);
        ASSERT_EQ(c->log_ratelimit_interval, m->config.ratelimit_interval);
        ASSERT_EQ(c->log_ratelimit_burst, m->config.ratelimit_burst);

        ASSERT_OK_POSITIVE(sd_event_run(m->event, USEC_PER_SEC));
        ASSERT_PTR_EQ(s->context, c);
        ASSERT_EQ(s->length, TEST_LINE_MAX - 1U);
}

TEST(uncached_stream_ratelimit_reload) {
        test_uncached_stream_one(getuid(), getgid());
        test_uncached_stream_one(getuid() ^ 1, getgid());
        test_uncached_stream_one(getuid(), getgid() ^ 1);
}

DEFINE_TEST_MAIN(LOG_INFO);
