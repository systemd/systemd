/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <linux/sockios.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/kcmp.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#include "sd-event.h"

#include "async.h"
#include "async-pool.h"
#include "fd-util.h"
#include "fdset.h"
#include "hashmap.h"
#include "io-util.h"
#include "path-util.h"
#include "pidref.h"
#include "process-util.h"
#include "socket-util.h"
#include "tests.h"
#include "time-util.h"

#define TEST_TUNABLES                                           \
        (const AsyncPoolTunables) {                             \
                .max_workers = 2,                               \
                .grow_usec = 20 * USEC_PER_MSEC,                \
                .watchdog_usec = 1 * USEC_PER_SEC,              \
                .idle_usec = 100 * USEC_PER_MSEC,               \
                .drain_usec = 10 * USEC_PER_SEC,                \
                .exit_usec = 10 * USEC_PER_SEC,                 \
                .orphan_usec = 100 * USEC_PER_MSEC,             \
                .spawn_interval_usec = 10 * USEC_PER_SEC,       \
                .spawn_burst = 32,                              \
        }

#define PUMP(e, condition)                                                                      \
        for (usec_t _end = usec_add(now(CLOCK_MONOTONIC), 30 * USEC_PER_SEC); !(condition);) {  \
                ASSERT_LT(now(CLOCK_MONOTONIC), _end);                                          \
                ASSERT_OK(sd_event_run(e, 10 * USEC_PER_MSEC));                                 \
        }

static int make_fd(void) {
        return ASSERT_OK_ERRNO(eventfd(0, EFD_CLOEXEC));
}

static void wait_fd_closed(int fd) {
        for (unsigned trial = 0; trial < 10000; trial++) {
                if (fd_validate(fd) == -EBADF)
                        return;

                usleep_safe(USEC_PER_MSEC);
        }

        assert_not_reached();
}

static void wait_picked_up(AsyncPool *p) {
        for (unsigned trial = 0; trial < 10000; trial++) {
                int queued = 0;

                ASSERT_OK_ERRNO(ioctl(p->request_fds[1], SIOCINQ, &queued));
                if (queued == 0)
                        return;

                usleep_safe(USEC_PER_MSEC);
        }

        assert_not_reached();
}

static void new_pool(const AsyncPoolTunables *tunables, sd_event **ret_event, AsyncPool **ret_pool) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(async_pool_new_full(e, tunables, ret_pool));

        ASSERT_EQ((*ret_pool)->n_workers, 1U);
        *ret_event = TAKE_PTR(e);
}

TEST(close_many_without_pool) {
        int fds[6];

        ASSERT_NULL(async_pool_get_default());

        FOREACH_ELEMENT(fd, fds)
                *fd = make_fd();
        fds[2] = safe_close(fds[2]);

        asynchronous_close_many(fds, ELEMENTSOF(fds));

        FOREACH_ELEMENT(fd, fds)
                if (*fd >= 0)
                        wait_fd_closed(*fd);
}

TEST(basic) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(async_pool_freep) AsyncPool *p = NULL;
        int fds[8], fd;

        new_pool(&TEST_TUNABLES, &e, &p);

        FOREACH_ELEMENT(i, fds)
                *i = make_fd();

        ASSERT_EQ(async_pool_submit_close(p, fds, 3), 3U);
        ASSERT_EQ(async_pool_submit_close(p, fds + 3, 1), 1U);
        ASSERT_EQ(ordered_hashmap_size(p->items), 2U);

        /* Without a default pool the generic calls must not use ours */
        fd = make_fd();
        ASSERT_EQ(asynchronous_close(fd), -EBADF);
        ASSERT_EQ(ordered_hashmap_size(p->items), 2U);
        wait_fd_closed(fd);

        async_pool_set_default(p);
        ASSERT_PTR_EQ(async_pool_get_default(), p);
        ASSERT_EQ(asynchronous_close(fds[4]), -EBADF);
        ASSERT_EQ(asynchronous_close(-EBADF), -EBADF);
        asynchronous_close_many(fds + 5, 3);
        ASSERT_EQ(ordered_hashmap_size(p->items), 4U);

        PUMP(e, ordered_hashmap_isempty(p->items));

        FOREACH_ELEMENT(i, fds)
                ASSERT_ERROR(fd_validate(*i), EBADF);

        /* The worker reports an fd that is not open, which is logged, but otherwise harmless */
        ASSERT_EQ(async_pool_submit_close(p, fds, 1), 1U);
        PUMP(e, ordered_hashmap_isempty(p->items));

        /* The pool's own sockets are skipped */
        ASSERT_EQ(async_pool_submit_close(p, p->request_fds, 2), 2U);
        ASSERT_EQ(async_pool_submit_close(p, p->reply_fds, 2), 2U);
        ASSERT_TRUE(ordered_hashmap_isempty(p->items));
        ASSERT_OK(fd_validate(p->request_fds[1]));

        ASSERT_EQ(p->n_spawned, 1U);
        ASSERT_EQ(p->n_rescued, 0U);

        p = async_pool_free(p);
        ASSERT_NULL(async_pool_get_default());
}

TEST(large_batch) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(async_pool_freep) AsyncPool *p = NULL;
        _cleanup_(fdset_free_asyncp) FDSet *set = NULL;
        _cleanup_close_ int fd = -EBADF;
        int fds[2 * ASYNC_POOL_FDS_MAX + 50], set_fds[ASYNC_POOL_FDS_MAX + 10];

        new_pool(&TEST_TUNABLES, &e, &p);
        fd = make_fd();

        FOREACH_ELEMENT(i, fds)
                *i = ASSERT_OK_ERRNO(fcntl(fd, F_DUPFD_CLOEXEC, 3));
        fds[7] = safe_close(fds[7]);

        ASSERT_EQ(async_pool_submit_close(p, fds, ELEMENTSOF(fds)), ELEMENTSOF(fds));
        ASSERT_EQ(ordered_hashmap_size(p->items), 3U);
        PUMP(e, ordered_hashmap_isempty(p->items));

        FOREACH_ELEMENT(i, fds)
                if (*i >= 0)
                        ASSERT_ERROR(fd_validate(*i), EBADF);

        async_pool_set_default(p);

        ASSERT_NOT_NULL(set = fdset_new());
        FOREACH_ELEMENT(i, set_fds)
                *i = ASSERT_OK(fdset_put_dup(set, fd));

        set = fdset_free_async(set);
        ASSERT_EQ(ordered_hashmap_size(p->items), 2U);
        PUMP(e, ordered_hashmap_isempty(p->items));

        FOREACH_ELEMENT(i, set_fds)
                ASSERT_ERROR(fd_validate(*i), EBADF);

        ASSERT_OK(fd_validate(fd));
        ASSERT_EQ(p->n_spawned, 1U);
        ASSERT_EQ(p->n_rescued, 0U);
}

/* Returns a TCP socket whose close() blocks for the specified number of seconds: its peer never reads, the
 * send buffer is full and SO_LINGER is on. */
static int make_blocking_fd(int listen_fd, int linger, int *ret_peer) {
        _cleanup_close_ int fd = -EBADF, peer = -EBADF;
        union sockaddr_union sa = {};
        socklen_t salen = sizeof(sa);
        char buf[4096] = {};
        int r;

        if (getsockname(listen_fd, &sa.sa, &salen) < 0)
                return -errno;

        fd = socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC, 0);
        if (fd < 0)
                return -errno;

        r = setsockopt_int(fd, SOL_SOCKET, SO_SNDBUF, 4096);
        if (r < 0)
                return r;

        if (connect(fd, &sa.sa, salen) < 0)
                return -errno;

        peer = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
        if (peer < 0)
                return -errno;

        for (unsigned full = 0; full < 5;) {
                if (send(fd, buf, sizeof(buf), MSG_DONTWAIT|MSG_NOSIGNAL) >= 0) {
                        full = 0;
                        continue;
                }
                if (errno != EAGAIN)
                        return -errno;

                full++;
                usleep_safe(10 * USEC_PER_MSEC);
        }

        if (setsockopt(fd, SOL_SOCKET, SO_LINGER, &(struct linger) { .l_onoff = 1, .l_linger = linger }, sizeof(struct linger)) < 0)
                return -errno;

        *ret_peer = TAKE_FD(peer);
        return TAKE_FD(fd);
}

static int make_listen_fd(void) {
        _cleanup_close_ int fd = -EBADF;
        union sockaddr_union sa = {
                .in.sin_family = AF_INET,
                .in.sin_addr.s_addr = htobe32(INADDR_LOOPBACK),
        };
        int r;

        fd = socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC, 0);
        if (fd < 0)
                return -errno;

        r = setsockopt_int(fd, SOL_SOCKET, SO_RCVBUF, 4096);
        if (r < 0)
                return r;

        if (bind(fd, &sa.sa, sizeof(sa.in)) < 0)
                return -errno;

        if (listen(fd, SOMAXCONN) < 0)
                return -errno;

        return TAKE_FD(fd);
}

static bool make_blocking_fds(int linger, int fds[static 3], int peers[static 3]) {
        _cleanup_close_ int listen_fd = -EBADF;

        listen_fd = make_listen_fd();
        if (listen_fd < 0) {
                log_tests_skipped_errno(listen_fd, "Cannot listen on loopback TCP");
                return false;
        }

        for (size_t i = 0; i < 3; i++) {
                fds[i] = make_blocking_fd(listen_fd, linger, &peers[i]);
                if (fds[i] < 0) {
                        log_tests_skipped_errno(fds[i], "Cannot set up loopback TCP connection");
                        close_many(fds, i);
                        close_many(peers, i);
                        return false;
                }
        }

        return true;
}

TEST(blocking_close) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(async_pool_freep) AsyncPool *p = NULL;
        int blocking[3], peers[3] = EBADF_TRIPLET, fd, extra;
        usec_t start;

        new_pool(&TEST_TUNABLES, &e, &p);

        if (!make_blocking_fds(/* linger= */ 2, blocking, peers))
                return;

        start = now(CLOCK_MONOTONIC);

        /* The only worker gets stuck. The fd leaves the fd table right away, even though close() blocks,
         * hence we can only check it before something else gets its number. A drain cannot finish in time. */
        ASSERT_EQ(async_pool_submit_close(p, &blocking[0], 1), 1U);
        wait_picked_up(p);
        wait_fd_closed(blocking[0]);
        ASSERT_ERROR(async_pool_drain(p, 50 * USEC_PER_MSEC), ETIMEDOUT);
        ASSERT_EQ(ordered_hashmap_size(p->items), 1U);

        /* Grow: the next request stays queued, hence a second worker is spawned and gets stuck as well. */
        ASSERT_EQ(async_pool_submit_close(p, &blocking[1], 1), 1U);
        PUMP(e, p->n_workers == 2);
        wait_picked_up(p);
        wait_fd_closed(blocking[1]);
        ASSERT_EQ(p->n_spawned, 2U);
        ASSERT_EQ(p->n_rescued, 0U);

        /* Rescue: the pool is at its maximum, hence queued requests are taken back and closed without it. */
        fd = make_fd();
        ASSERT_EQ(async_pool_submit_close(p, &fd, 1), 1U);
        ASSERT_EQ(async_pool_submit_close(p, &blocking[2], 1), 1U);
        ASSERT_EQ(ordered_hashmap_size(p->items), 4U);
        PUMP(e, p->n_rescued == 2);
        ASSERT_EQ(ordered_hashmap_size(p->items), 2U);
        ASSERT_EQ(p->n_workers, 2U);
        wait_fd_closed(fd);
        wait_fd_closed(blocking[2]);

        /* Watchdog: both workers are known to be stuck now, hence the pool is bypassed right away. */
        PUMP(e, p->n_stuck == 2);
        extra = make_fd();
        ASSERT_EQ(async_pool_submit_close(p, &extra, 1), 0U);
        ASSERT_OK(fd_validate(extra));
        extra = safe_close(extra);
        ASSERT_OK(async_pool_drain(p, /* timeout= */ 0));
        ASSERT_EQ(ordered_hashmap_size(p->items), 2U);

        /* Eventually the workers get unstuck, and the extra one goes away. */
        PUMP(e, ordered_hashmap_isempty(p->items));
        ASSERT_GE(now(CLOCK_MONOTONIC), usec_add(start, 1500 * USEC_PER_MSEC));
        ASSERT_EQ(p->n_stuck, 0U);

        PUMP(e, p->n_workers == 1);

        fd = make_fd();
        ASSERT_EQ(async_pool_submit_close(p, &fd, 1), 1U);
        PUMP(e, ordered_hashmap_isempty(p->items));
        ASSERT_ERROR(fd_validate(fd), EBADF);

        close_many(peers, ELEMENTSOF(peers));
}

TEST(slow_progress) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(async_pool_freep) AsyncPool *p = NULL;
        int blocking[3], peers[3] = EBADF_TRIPLET;
        AsyncPoolTunables tunables = TEST_TUNABLES;
        usec_t start;

        /* A single worker that needs a second per request. It keeps replying, but the third request must
         * not wait behind the others for longer than grow_usec. */
        tunables.max_workers = 1;
        tunables.grow_usec = 1500 * USEC_PER_MSEC;
        tunables.watchdog_usec = 30 * USEC_PER_SEC;

        new_pool(&tunables, &e, &p);

        if (!make_blocking_fds(/* linger= */ 1, blocking, peers))
                return;

        start = now(CLOCK_MONOTONIC);

        FOREACH_ELEMENT(i, blocking)
                ASSERT_EQ(async_pool_submit_close(p, i, 1), 1U);

        PUMP(e, p->n_rescued > 0);
        ASSERT_GE(now(CLOCK_MONOTONIC), usec_add(start, 1500 * USEC_PER_MSEC));
        wait_fd_closed(blocking[2]);

        /* The first request is done, the second one is still with the worker. */
        ASSERT_EQ(ordered_hashmap_size(p->items), 1U);

        PUMP(e, ordered_hashmap_isempty(p->items));
        ASSERT_EQ(p->n_rescued, 1U);
        ASSERT_EQ(p->n_spawned, 1U);
        ASSERT_EQ(p->n_stuck, 0U);

        close_many(peers, ELEMENTSOF(peers));
}

TEST(orphaned_worker) {
        _cleanup_(pidref_done_sigkill_wait) PidRef child = PIDREF_NULL;
        _cleanup_(pidref_done) PidRef worker = PIDREF_NULL;
        _cleanup_close_pair_ int pipe_fds[2] = EBADF_PAIR;
        pid_t pid = 0;
        int r;

        if (find_executable("sleep", /* ret_filename= */ NULL) < 0)
                return (void) log_tests_skipped("sleep not found");
        if (kcmp(getpid(), getpid(), KCMP_FILES, /* idx1= */ 0, /* idx2= */ 0) < 0)
                return (void) log_tests_skipped_errno(errno, "kcmp() is not available");

        ASSERT_OK_ERRNO(pipe2(pipe_fds, O_CLOEXEC));

        /* If the creator calls execve() without freeing its pool the workers notice and exit on their own. */
        r = ASSERT_OK(pidref_safe_fork("(orphan)", FORK_DEATHSIG_SIGKILL|FORK_LOG, &child));
        if (r == 0) {
                sd_event *e = NULL;
                AsyncPool *p = NULL;

                new_pool(&TEST_TUNABLES, &e, &p);

                pid = ASSERT_NOT_NULL(p->workers)->pidref.pid;
                ASSERT_OK_EQ_ERRNO(write(pipe_fds[1], &pid, sizeof(pid)), (ssize_t) sizeof(pid));

                execlp("sleep", "sleep", "infinity", NULL);
                _exit(EXIT_FAILURE);
        }

        pipe_fds[1] = safe_close(pipe_fds[1]);
        ASSERT_OK_EQ(loop_read(pipe_fds[0], &pid, sizeof(pid), /* do_poll= */ true), (ssize_t) sizeof(pid));

        ASSERT_OK(pidref_set_pid(&worker, pid));
        ASSERT_GE(worker.fd, 0);
        ASSERT_OK_POSITIVE(fd_wait_for_event(worker.fd, POLLIN, 30 * USEC_PER_SEC));
}

TEST(unshared_fd_table) {
        int r;

        if (kcmp(getpid(), getpid(), KCMP_FILES, /* idx1= */ 0, /* idx2= */ 0) < 0)
                return (void) log_tests_skipped_errno(errno, "kcmp() is not available");

        /* In a child, so that the test process keeps its fd table */
        r = ASSERT_OK(pidref_safe_fork("(unshare)", FORK_DEATHSIG_SIGKILL|FORK_LOG|FORK_WAIT, /* ret= */ NULL));
        if (r == 0) {
                AsyncPoolTunables tunables = TEST_TUNABLES;
                sd_event *e = NULL;
                AsyncPool *p = NULL;
                int fd;

                /* Don't let the idle worker notice on its own */
                tunables.orphan_usec = 5 * USEC_PER_MINUTE;

                new_pool(&tunables, &e, &p);

                fd = make_fd();
                ASSERT_OK_ERRNO(unshare(CLONE_FILES));

                /* The worker must not close anything in the old table. We close the fd in the new one. */
                ASSERT_EQ(async_pool_submit_close(p, &fd, 1), 1U);
                PUMP(e, p->disabled);
                ASSERT_TRUE(p->stale);
                wait_fd_closed(fd);

                PUMP(e, p->n_workers == 0);
                ASSERT_EQ(p->n_spawned, 1U);
                ASSERT_TRUE(ordered_hashmap_isempty(p->items));

                fd = make_fd();
                ASSERT_EQ(async_pool_submit_close(p, &fd, 1), 0U);
                ASSERT_OK(fd_validate(fd));

                ASSERT_NULL(async_pool_free(p));
                _exit(EXIT_SUCCESS);
        }
}

TEST(worker_death) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(async_pool_freep) AsyncPool *p = NULL;
        pid_t pid;
        int fd;

        new_pool(&TEST_TUNABLES, &e, &p);

        pid = ASSERT_NOT_NULL(p->workers)->pidref.pid;
        ASSERT_OK(pidref_kill(&p->workers->pidref, SIGKILL));
        PUMP(e, p->n_spawned == 2);
        ASSERT_EQ(p->n_workers, 1U);
        ASSERT_NE(ASSERT_NOT_NULL(p->workers)->pidref.pid, pid);
        ASSERT_FALSE(p->disabled);

        fd = make_fd();
        ASSERT_EQ(async_pool_submit_close(p, &fd, 1), 1U);
        PUMP(e, ordered_hashmap_isempty(p->items));
        ASSERT_ERROR(fd_validate(fd), EBADF);
}

TEST(fork_guard) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(async_pool_freep) AsyncPool *p = NULL;
        _cleanup_close_ int fd = -EBADF;
        int r;

        new_pool(&TEST_TUNABLES, &e, &p);
        async_pool_set_default(p);
        fd = make_fd();

        r = ASSERT_OK(pidref_safe_fork("(fork-guard)", FORK_DEATHSIG_SIGKILL|FORK_LOG|FORK_WAIT, /* ret= */ NULL));
        if (r == 0) {
                int copy = make_fd();

                ASSERT_EQ(async_pool_submit_close(p, &copy, 1), 0U);
                ASSERT_OK(async_pool_drain(p, USEC_PER_SEC));
                ASSERT_OK(fd_validate(copy));

                /* This closes our copies only, via the fallback */
                asynchronous_close(copy);
                asynchronous_close(fd);
                wait_fd_closed(copy);
                wait_fd_closed(fd);

                _exit(EXIT_SUCCESS);
        }

        /* Let the worker handle one request to be sure it did not see anything from the child */
        int other = make_fd();
        ASSERT_EQ(asynchronous_close(other), -EBADF);
        PUMP(e, ordered_hashmap_isempty(p->items));
        ASSERT_ERROR(fd_validate(other), EBADF);

        ASSERT_OK(fd_validate(fd));
        ASSERT_EQ(p->n_spawned, 1U);
        ASSERT_EQ(p->n_workers, 1U);
}

static void send_raw(AsyncPool *p, const AsyncPoolRequest *req, size_t size) {
        ASSERT_OK_EQ_ERRNO(send(p->request_fds[0], req, size, MSG_NOSIGNAL), (ssize_t) size);
}

TEST(credential_guard) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(async_pool_freep) AsyncPool *p = NULL;
        _cleanup_close_ int fd = -EBADF;
        size_t header = offsetof(AsyncPoolRequest, fds);
        int r;

        new_pool(&TEST_TUNABLES, &e, &p);
        fd = make_fd();

        AsyncPoolRequest req = {
                .id = 4711,
                .op = ASYNC_POOL_CLOSE,
                .n_fds = 1,
                .fds[0] = fd,
        };

        /* A child of ours inherits the request socket, but the workers must not listen to it. */
        r = ASSERT_OK(pidref_safe_fork("(credential-guard)", FORK_DEATHSIG_SIGKILL|FORK_LOG|FORK_WAIT, /* ret= */ NULL));
        if (r == 0) {
                send_raw(p, &req, header + sizeof(int));
                send_raw(p, &req, /* size= */ 0);

                req = (AsyncPoolRequest) {
                        .op = ASYNC_POOL_QUIT,
                };
                send_raw(p, &req, header);

                _exit(EXIT_SUCCESS);
        }

        /* Malformed records are dropped even if they are ours. */
        send_raw(p, &req, header);
        send_raw(p, &req, header + 2 * sizeof(int));
        send_raw(p, &req, header - 1);
        send_raw(p, &req, /* size= */ 0);
        req.n_fds = ASYNC_POOL_FDS_MAX + 1;
        send_raw(p, &req, sizeof(req));
        req.n_fds = 1;
        req.op = _ASYNC_POOL_OP_INVALID;
        send_raw(p, &req, header + sizeof(int));

        /* The workers don't close their own sockets, even if asked to. */
        req.op = ASYNC_POOL_CLOSE;
        req.fds[0] = p->request_fds[1];
        send_raw(p, &req, header + sizeof(int));
        req.fds[0] = p->reply_fds[1];
        send_raw(p, &req, header + sizeof(int));

        /* The single worker handles its requests in order: once it got to this one it saw all of the above. */
        int other = make_fd();
        ASSERT_EQ(async_pool_submit_close(p, &other, 1), 1U);
        PUMP(e, ordered_hashmap_isempty(p->items));
        ASSERT_ERROR(fd_validate(other), EBADF);

        ASSERT_OK(fd_validate(fd));
        ASSERT_OK(fd_validate(p->request_fds[1]));
        ASSERT_OK(fd_validate(p->reply_fds[1]));
        ASSERT_EQ(p->n_spawned, 1U);
        ASSERT_EQ(p->n_workers, 1U);
}

TEST(setup_out_of_fds) {
        /* Running out of fds at any point of the setup must fail cleanly. */
        for (unsigned n = 0; n < 8; n++) {
                int r;

                r = ASSERT_OK(pidref_safe_fork("(out-of-fds)", FORK_DEATHSIG_SIGKILL|FORK_LOG|FORK_WAIT, /* ret= */ NULL));
                if (r == 0) {
                        sd_event *e = NULL;
                        AsyncPool *p = NULL;
                        struct rlimit rl;
                        int fd;

                        ASSERT_OK(sd_event_new(&e));
                        ASSERT_OK_ERRNO(getrlimit(RLIMIT_NOFILE, &rl));

                        /* Allow only n more fds */
                        fd = make_fd();
                        safe_close(fd);
                        rl.rlim_cur = fd + n;
                        ASSERT_OK_ERRNO(setrlimit(RLIMIT_NOFILE, &rl));

                        r = async_pool_new(e, &p);
                        if (r >= 0)
                                ASSERT_NULL(async_pool_free(p));
                        else {
                                ASSERT_TRUE(IN_SET(r, -EMFILE, -EOPNOTSUPP));
                                ASSERT_NULL(p);
                        }

                        _exit(EXIT_SUCCESS);
                }
        }
}

TEST(free_leaves_no_fds) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        AsyncPool *p;
        int fds[5], fd;
        pid_t pid;

        new_pool(&TEST_TUNABLES, &e, &p);

        fds[0] = p->request_fds[0];
        fds[1] = p->request_fds[1];
        fds[2] = p->reply_fds[0];
        fds[3] = p->reply_fds[1];
        fds[4] = ASSERT_NOT_NULL(p->workers)->pidref.fd;
        pid = p->workers->pidref.pid;

        FOREACH_ELEMENT(i, fds)
                ASSERT_OK(fd_validate(*i));

        /* A request that is still pending when the pool goes away is not lost */
        fd = make_fd();
        ASSERT_EQ(async_pool_submit_close(p, &fd, 1), 1U);

        ASSERT_NULL(async_pool_free(p));

        wait_fd_closed(fd);
        FOREACH_ELEMENT(i, fds)
                ASSERT_ERROR(fd_validate(*i), EBADF);

        ASSERT_ERROR_ERRNO(kill(pid, 0), ESRCH);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
