/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <linux/sockios.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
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
                .spawn_interval_usec = 10 * USEC_PER_SEC,       \
                .spawn_burst = 32,                              \
        }

#define PUMP(p, condition)                                                                      \
        for (usec_t _end = usec_add(now(CLOCK_MONOTONIC), 30 * USEC_PER_SEC); !(condition);) {  \
                ASSERT_LT(now(CLOCK_MONOTONIC), _end);                                          \
                ASSERT_OK(sd_event_run((p)->event, 10 * USEC_PER_MSEC));                        \
        }

static int make_fd(void) {
        return ASSERT_OK_ERRNO(eventfd(0, EFD_CLOEXEC));
}

/* A new worker's pidfd can reuse a just-closed fd number. Submit copies of a pipe's write end so we
 * can check for EOF on the read end instead of checking the old fd numbers. */
static int make_pipe_writers(int ret_fds[], size_t n_fds) {
        int pair[2];

        assert(n_fds > 0);

        ASSERT_OK_ERRNO(pipe2(pair, O_CLOEXEC));
        ret_fds[0] = pair[1];
        for (size_t i = 1; i < n_fds; i++)
                ret_fds[i] = ASSERT_OK_ERRNO(fcntl(pair[1], F_DUPFD_CLOEXEC, 3));

        return pair[0];
}

static void check_closed(AsyncPool *p, int read_fd, uint64_t n_rescued_before) {
        PUMP(p, ordered_hashmap_isempty(p->items));
        ASSERT_GT(p->n_workers, 0U);
        ASSERT_LE(p->n_workers, p->tunables.max_workers);

        /* Workers reply after close(), but a rescued request leaves p->items before the unpooled
         * close has necessarily run. */
        if (p->n_rescued == n_rescued_before)
                ASSERT_OK_POSITIVE(pipe_eof(read_fd));
        else {
                ASSERT_GE(p->n_spawned, p->tunables.max_workers);
                PUMP(p, ASSERT_OK(pipe_eof(read_fd)) > 0);
        }
}

static void check_close_one(AsyncPool *p) {
        int fd;
        _cleanup_close_ int read_fd = make_pipe_writers(&fd, 1);
        uint64_t n_rescued = p->n_rescued;

        ASSERT_EQ(async_pool_submit_close(p, &fd, 1), 1U);
        check_closed(p, read_fd, n_rescued);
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

static AsyncPool* new_pool(const AsyncPoolTunables *tunables) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        AsyncPool *p;

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(async_pool_new_full(e, tunables, &p));
        ASSERT_EQ(p->n_workers, 1U);

        return p;
}

static AsyncPool* new_guard_pool(void) {
        AsyncPoolTunables tunables = TEST_TUNABLES;

        /* Only with one worker does the final reply tell us all earlier records were processed. */
        tunables.max_workers = 1;
        return new_pool(&tunables);
}

TEST(close_many_without_pool) {
        int fds[6];

        ASSERT_NULL(default_async_pool);

        FOREACH_ELEMENT(fd, fds)
                *fd = make_fd();
        fds[2] = safe_close(fds[2]);

        asynchronous_close_many(fds, ELEMENTSOF(fds));

        FOREACH_ELEMENT(fd, fds)
                if (*fd >= 0)
                        wait_fd_closed(*fd);
}

TEST(basic) {
        _cleanup_(async_pool_freep) AsyncPool *p = new_pool(&TEST_TUNABLES);
        int fds[8], fd;
        _cleanup_close_ int read_fd = make_pipe_writers(fds, ELEMENTSOF(fds));
        uint64_t n_rescued = p->n_rescued;

        ASSERT_EQ(async_pool_submit_close(p, fds, 3), 3U);
        ASSERT_EQ(async_pool_submit_close(p, fds + 3, 1), 1U);
        ASSERT_EQ(ordered_hashmap_size(p->items), 2U);

        /* Without a default pool the generic calls must not use ours */
        fd = make_fd();
        ASSERT_EQ(asynchronous_close(fd), -EBADF);
        ASSERT_EQ(ordered_hashmap_size(p->items), 2U);
        wait_fd_closed(fd);

        default_async_pool = p;
        ASSERT_EQ(asynchronous_close(fds[4]), -EBADF);
        ASSERT_EQ(asynchronous_close(-EBADF), -EBADF);
        asynchronous_close_many(fds + 5, 3);
        ASSERT_EQ(ordered_hashmap_size(p->items), 4U);
        check_closed(p, read_fd, n_rescued);

        /* The pool's own sockets are skipped */
        ASSERT_EQ(async_pool_submit_close(p, p->request_fds, 2), 2U);
        ASSERT_EQ(async_pool_submit_close(p, p->reply_fds, 2), 2U);
        ASSERT_TRUE(ordered_hashmap_isempty(p->items));
        ASSERT_OK(fd_validate(p->request_fds[1]));

        p = async_pool_free(p);
        ASSERT_NULL(default_async_pool);
}

TEST(close_error) {
        _cleanup_(async_pool_freep) AsyncPool *p = new_pool(&TEST_TUNABLES);
        AsyncPoolReply reply;
        int fd = make_fd();

        /* Peek at the error before dispatching events, so the pool cannot grow and reuse the closed
         * fd for a pidfd. Leave the reply queued for the normal handler. */
        safe_close(fd);
        ASSERT_EQ(async_pool_submit_close(p, &fd, 1), 1U);
        ASSERT_OK_POSITIVE(fd_wait_for_event(p->reply_fds[0], POLLIN, 10 * USEC_PER_SEC));
        ASSERT_OK_EQ_ERRNO(
                        recv(p->reply_fds[0], &reply, sizeof(reply), MSG_PEEK|MSG_TRUNC|MSG_DONTWAIT),
                        (ssize_t) sizeof(reply));
        ASSERT_EQ(reply.id, p->last_id);
        ASSERT_ERROR(reply.error, EBADF);

        PUMP(p, ordered_hashmap_isempty(p->items));
        check_close_one(p);
}

TEST(large_batch) {
        _cleanup_(async_pool_freep) AsyncPool *p = new_pool(&TEST_TUNABLES);
        _cleanup_(fdset_free_asyncp) FDSet *set = NULL;
        int fds[2 * ASYNC_POOL_FDS_MAX + 50];
        _cleanup_close_ int read_fd = make_pipe_writers(fds, ELEMENTSOF(fds));
        uint64_t n_rescued = p->n_rescued;

        fds[7] = safe_close(fds[7]);

        ASSERT_EQ(async_pool_submit_close(p, fds, ELEMENTSOF(fds)), ELEMENTSOF(fds));
        ASSERT_EQ(ordered_hashmap_size(p->items), 3U);
        check_closed(p, read_fd, n_rescued);

        default_async_pool = p;

        _cleanup_close_ int fd = -EBADF;
        _cleanup_close_ int set_read_fd = make_pipe_writers(&fd, 1);

        ASSERT_NOT_NULL(set = fdset_new());
        for (unsigned i = 0; i < ASYNC_POOL_FDS_MAX + 10; i++)
                ASSERT_OK(fdset_put_dup(set, fd));

        n_rescued = p->n_rescued;
        set = fdset_free_async(set);
        ASSERT_EQ(ordered_hashmap_size(p->items), 2U);
        PUMP(p, ordered_hashmap_isempty(p->items));

        /* Only our original write end should remain. */
        ASSERT_OK(fd_validate(fd));
        ASSERT_OK_ZERO(pipe_eof(set_read_fd));
        fd = safe_close(fd);
        check_closed(p, set_read_fd, n_rescued);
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

        fd = xsocket(AF_INET, SOCK_STREAM, /* protocol= */ 0);
        if (fd < 0)
                return fd;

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

        fd = xsocket(AF_INET, SOCK_STREAM, /* protocol= */ 0);
        if (fd < 0)
                return fd;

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
        _cleanup_(async_pool_freep) AsyncPool *p = new_pool(&TEST_TUNABLES);
        int blocking[3], peers[3] = EBADF_TRIPLET, fd, extra;
        usec_t start;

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
        PUMP(p, p->n_workers == 2);
        wait_picked_up(p);
        wait_fd_closed(blocking[1]);
        ASSERT_EQ(p->n_spawned, 2U);
        ASSERT_EQ(p->n_rescued, 0U);

        /* Rescue: the pool is at its maximum, hence queued requests are taken back and closed without it. */
        fd = make_fd();
        ASSERT_EQ(async_pool_submit_close(p, &fd, 1), 1U);
        ASSERT_EQ(async_pool_submit_close(p, &blocking[2], 1), 1U);
        ASSERT_EQ(ordered_hashmap_size(p->items), 4U);
        PUMP(p, p->n_rescued == 2);
        ASSERT_EQ(ordered_hashmap_size(p->items), 2U);
        ASSERT_EQ(p->n_workers, 2U);
        wait_fd_closed(fd);
        wait_fd_closed(blocking[2]);

        /* Watchdog: both workers are known to be stuck now, hence the pool is bypassed right away. */
        PUMP(p, p->n_stuck == 2);
        extra = make_fd();
        ASSERT_EQ(async_pool_submit_close(p, &extra, 1), 0U);
        ASSERT_OK(fd_validate(extra));
        extra = safe_close(extra);
        ASSERT_OK(async_pool_drain(p, /* timeout= */ 0));
        ASSERT_EQ(ordered_hashmap_size(p->items), 2U);

        /* Eventually the workers get unstuck, and the extra one goes away. */
        PUMP(p, ordered_hashmap_isempty(p->items));
        ASSERT_GE(now(CLOCK_MONOTONIC), usec_add(start, 1500 * USEC_PER_MSEC));
        ASSERT_EQ(p->n_stuck, 0U);

        PUMP(p, p->n_workers == 1);
        check_close_one(p);

        close_many(peers, ELEMENTSOF(peers));
}

TEST(slow_progress) {
        int blocking[3], peers[3] = EBADF_TRIPLET;
        AsyncPoolTunables tunables = TEST_TUNABLES;
        usec_t start;

        /* A single worker that needs a second per request. It keeps replying, but the third request must
         * not wait behind the others for longer than grow_usec. */
        tunables.max_workers = 1;
        tunables.grow_usec = 1500 * USEC_PER_MSEC;
        tunables.watchdog_usec = 30 * USEC_PER_SEC;

        _cleanup_(async_pool_freep) AsyncPool *p = new_pool(&tunables);

        if (!make_blocking_fds(/* linger= */ 1, blocking, peers))
                return;

        start = now(CLOCK_MONOTONIC);

        FOREACH_ELEMENT(i, blocking)
                ASSERT_EQ(async_pool_submit_close(p, i, 1), 1U);

        PUMP(p, p->n_rescued > 0);
        ASSERT_GE(now(CLOCK_MONOTONIC), usec_add(start, 1500 * USEC_PER_MSEC));
        wait_fd_closed(blocking[2]);

        /* The first request is done, the second one is still with the worker. */
        ASSERT_EQ(ordered_hashmap_size(p->items), 1U);

        PUMP(p, ordered_hashmap_isempty(p->items));
        ASSERT_EQ(p->n_rescued, 1U);
        ASSERT_EQ(p->n_spawned, 1U);
        ASSERT_EQ(p->n_stuck, 0U);

        close_many(peers, ELEMENTSOF(peers));
}

TEST(worker_death) {
        _cleanup_(async_pool_freep) AsyncPool *p = new_pool(&TEST_TUNABLES);
        pid_t pid;

        pid = ASSERT_NOT_NULL(p->workers)->pidref.pid;
        ASSERT_OK(pidref_kill(&p->workers->pidref, SIGKILL));
        PUMP(p, p->n_spawned == 2);
        ASSERT_EQ(p->n_workers, 1U);
        ASSERT_NE(ASSERT_NOT_NULL(p->workers)->pidref.pid, pid);
        ASSERT_FALSE(p->disabled);

        check_close_one(p);
}

TEST(fork_guard) {
        _cleanup_(async_pool_freep) AsyncPool *p = new_guard_pool();
        _cleanup_close_ int fd = -EBADF;
        int r;

        default_async_pool = p;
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
        int other;
        _cleanup_close_ int read_fd = make_pipe_writers(&other, 1);
        uint64_t n_rescued = p->n_rescued;

        ASSERT_EQ(asynchronous_close(other), -EBADF);
        ASSERT_EQ(ordered_hashmap_size(p->items), 1U);
        check_closed(p, read_fd, n_rescued);

        ASSERT_OK(fd_validate(fd));
        ASSERT_EQ(p->n_spawned, 1U);
        ASSERT_EQ(p->n_rescued, 0U);
}

static void send_raw(AsyncPool *p, const AsyncPoolRequest *req, size_t size) {
        ASSERT_OK_EQ_ERRNO(send(p->request_fds[0], req, size, MSG_NOSIGNAL), (ssize_t) size);
}

TEST(credential_guard) {
        _cleanup_(async_pool_freep) AsyncPool *p = new_guard_pool();
        _cleanup_close_ int fd = -EBADF;
        size_t header = offsetof(AsyncPoolRequest, fds);
        int r;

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

        /* Once this request is handled, the worker has processed all of the above. */
        check_close_one(p);

        ASSERT_OK(fd_validate(fd));
        ASSERT_OK(fd_validate(p->request_fds[1]));
        ASSERT_OK(fd_validate(p->reply_fds[1]));
        ASSERT_EQ(p->n_spawned, 1U);
        ASSERT_EQ(p->n_rescued, 0U);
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
        AsyncPool *p = new_pool(&TEST_TUNABLES);
        int fds[] = {
                p->request_fds[0],
                p->request_fds[1],
                p->reply_fds[0],
                p->reply_fds[1],
                ASSERT_NOT_NULL(p->workers)->pidref.fd,
        };
        pid_t pid = p->workers->pidref.pid;
        int fd;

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
