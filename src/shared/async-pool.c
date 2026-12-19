/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/prctl.h>
#include <linux/sockios.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kcmp.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "sd-event.h"

#include "alloc-util.h"
#include "async.h"
#include "async-pool.h"
#include "errno-util.h"
#include "event-util.h"
#include "fd-util.h"
#include "hashmap.h"
#include "io-util.h"
#include "iovec-util.h"
#include "log.h"
#include "pidref.h"
#include "process-util.h"
#include "raw-clone.h"
#include "signal-util.h"
#include "socket-util.h"

#define ASYNC_POOL_TIMER_ACCURACY_USEC (10 * USEC_PER_MSEC)
#define ASYNC_POOL_SNDBUF_SIZE (4U * 1024U * 1024U)
#define ASYNC_POOL_EXIT_QUIT 2

typedef struct AsyncPoolItem {
        uint64_t id;
        usec_t submit_usec;
        bool stuck;
        unsigned n_fds;
        int fds[];
} AsyncPoolItem;

static AsyncPool *default_pool = NULL;

/* Returns > 0 if a valid request from the specified sender was received, 0 if a record was dropped, -ENODATA
 * on EOF. Runs in the workers, see the rules at async_pool_worker(). */
static int async_pool_recv_request(int fd, pid_t sender, int flags, AsyncPoolRequest *ret) {
        /* No room for SCM_RIGHTS, so that the kernel never installs fds in the shared table. */
        CMSG_BUFFER_TYPE(CMSG_SPACE(sizeof(struct ucred))) control;
        struct iovec iov = IOVEC_MAKE(ret, sizeof(AsyncPoolRequest));
        struct msghdr mh = {
                .msg_iov = &iov,
                .msg_iovlen = 1,
                .msg_control = &control,
                .msg_controllen = sizeof(control),
        };
        ssize_t n;

        assert(ret);

        n = recvmsg_safe(fd, &mh, flags);
        if (IN_SET(n, -ECHRNG, -EXFULL))
                return 0;
        if (n < 0)
                return (int) n;
        if (n == 0 && mh.msg_controllen == 0)
                return -ENODATA;

        const struct ucred *ucred = CMSG_FIND_DATA(&mh, SOL_SOCKET, SCM_CREDENTIALS, struct ucred);
        if (!ucred || ucred->pid != sender)
                return 0;

        if ((size_t) n < offsetof(AsyncPoolRequest, fds) ||
            ret->n_fds > ASYNC_POOL_FDS_MAX ||
            (size_t) n != offsetof(AsyncPoolRequest, fds) + ret->n_fds * sizeof(int))
                return 0;

        if (ret->op == ASYNC_POOL_QUIT)
                return ret->n_fds == 0;

        return ret->op == ASYNC_POOL_CLOSE;
}

/* Returns true if the worker does not share the fd table of its creator anymore, i.e. if the creator called
 * execve() or unshare(CLONE_FILES) without stopping us first. */
static bool async_pool_worker_is_stale(pid_t pid, bool *kcmp_unavailable) {
        int r;

        assert(kcmp_unavailable);

        if (*kcmp_unavailable)
                return false;

        r = RET_NERRNO(kcmp(pid, getppid(), KCMP_FILES, /* idx1= */ 0, /* idx2= */ 0));
        if (ERRNO_IS_NEG_NOT_SUPPORTED(r) || ERRNO_IS_NEG_PRIVILEGE(r))
                *kcmp_unavailable = true;

        return r > 0;
}

/* 💣 The workers share the file descriptor table of their creator. They must not open, close or log anything
 *    (logging may open and close fds) other than closing the fds they are handed, and they must not
 *    allocate memory, see raw_clone(). 💣 */
_noreturn_ static void async_pool_worker(int request_fd, int reply_fd, pid_t owner) {
        sigset_t ss;
        int r;

        (void) proc_set_comm("(sd-closer)");

        (void) reset_all_signal_handlers();
        (void) sigfillset(&ss);
        (void) sigprocmask(SIG_SETMASK, &ss, NULL);

        if (prctl_safe(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) < 0 || getppid() != owner)
                _exit(EXIT_FAILURE);

        pid_t pid = getpid();
        bool kcmp_unavailable = false;

        for (;;) {
                AsyncPoolRequest req;

                r = async_pool_recv_request(request_fd, getppid(), /* flags= */ 0, &req);
                if (r == -EINTR || r == 0)
                        continue;
                if (r == -EAGAIN) {
                        /* SO_RCVTIMEO hit. If the creator got a new fd table we are the only ones keeping
                         * the old one alive. */
                        if (async_pool_worker_is_stale(pid, &kcmp_unavailable))
                                _exit(EXIT_SUCCESS);

                        continue;
                }
                if (r < 0)
                        _exit(r == -ENODATA ? EXIT_SUCCESS : EXIT_FAILURE);

                if (req.op == ASYNC_POOL_QUIT)
                        _exit(ASYNC_POOL_EXIT_QUIT);

                AsyncPoolReply reply = {
                        .id = req.id,
                        .pid = pid,
                };

                /* Racy: an unshare right after this check still makes us close this one request in the
                 * old table. The next request detects it. */
                if (async_pool_worker_is_stale(pid, &kcmp_unavailable))
                        reply.flags |= ASYNC_POOL_REPLY_STALE;
                else
                        FOREACH_ARRAY(fd, req.fds, req.n_fds) {
                                if (*fd == request_fd || *fd == reply_fd)
                                        RET_GATHER(reply.error, -EBADF);
                                else
                                        RET_GATHER(reply.error, RET_NERRNO(close(*fd)));
                        }

                (void) send(reply_fd, &reply, sizeof(reply), MSG_NOSIGNAL);
        }
}

static AsyncPoolWorker* async_pool_worker_free(AsyncPoolWorker *w) {
        if (!w)
                return NULL;

        if (w->pool) {
                LIST_REMOVE(workers, w->pool->workers, w);
                w->pool->n_workers--;
        }

        sd_event_source_disable_unref(w->event_source);
        pidref_done(&w->pidref);
        return mfree(w);
}

DEFINE_TRIVIAL_CLEANUP_FUNC(AsyncPoolWorker*, async_pool_worker_free);

static bool async_pool_is_idle(AsyncPool *p) {
        assert(p);

        return ordered_hashmap_size(p->items) <= p->n_stuck;
}

static void async_pool_update_idle(AsyncPool *p) {
        assert(p);

        if (!async_pool_is_idle(p))
                p->idle_since = USEC_INFINITY;
        else if (p->idle_since == USEC_INFINITY)
                p->idle_since = now(CLOCK_MONOTONIC);
}

static unsigned async_pool_n_wanted(AsyncPool *p) {
        assert(p);

        /* A stuck request pins one worker, keep one more than that around. */
        return MIN(p->n_stuck + 1, (size_t) p->tunables.max_workers);
}

static int on_timer(sd_event_source *s, uint64_t usec, void *userdata);

static void async_pool_arm_timer(AsyncPool *p) {
        usec_t next = USEC_INFINITY;
        AsyncPoolItem *item;
        int r;

        assert(p);

        if (p->stopping)
                return;

        if (p->queued_since != USEC_INFINITY)
                next = usec_add(p->queued_since, p->tunables.grow_usec);

        ORDERED_HASHMAP_FOREACH(item, p->items) {
                if (item->stuck)
                        continue;

                next = MIN(next, usec_add(item->submit_usec, p->tunables.watchdog_usec));
                break;
        }

        if (p->idle_since != USEC_INFINITY && p->n_workers > async_pool_n_wanted(p) + p->n_quit_pending)
                next = MIN(next, usec_add(p->idle_since, p->tunables.idle_usec));

        if (next == USEC_INFINITY) {
                (void) event_source_disable(p->timer_event_source);
                return;
        }

        r = event_reset_time(
                        p->event,
                        &p->timer_event_source,
                        CLOCK_MONOTONIC,
                        next,
                        ASYNC_POOL_TIMER_ACCURACY_USEC,
                        on_timer,
                        p,
                        /* priority= */ 0,
                        "async-pool-timer",
                        /* force_reset= */ true);
        if (r < 0)
                log_debug_errno(r, "Failed to arm timer of asynchronous close pool, ignoring: %m");
}

static int async_pool_send(AsyncPool *p, const AsyncPoolRequest *req, usec_t usec) {
        _cleanup_free_ AsyncPoolItem *item = NULL;
        int r;

        assert(p);
        assert(req);

        item = malloc(offsetof(AsyncPoolItem, fds) + req->n_fds * sizeof(int));
        if (!item)
                return -ENOMEM;

        *item = (AsyncPoolItem) {
                .id = req->id,
                .submit_usec = usec,
                .n_fds = req->n_fds,
        };
        memcpy(item->fds, req->fds, req->n_fds * sizeof(int));

        r = ordered_hashmap_ensure_put(&p->items, &uint64_hash_ops_value_free, &item->id, item);
        if (r < 0)
                return r;

        if (send(p->request_fds[0],
                 req,
                 offsetof(AsyncPoolRequest, fds) + req->n_fds * sizeof(int),
                 MSG_DONTWAIT|MSG_NOSIGNAL) < 0) {
                r = -errno;
                ordered_hashmap_remove(p->items, &item->id);
                return r;
        }

        TAKE_PTR(item);
        return 0;
}

/* Takes back all requests no worker picked up so far and closes their fds without the pool. */
static void async_pool_steal(AsyncPool *p) {
        int r;

        assert(p);

        for (;;) {
                AsyncPoolRequest req;

                r = async_pool_recv_request(p->request_fds[1], p->owner, MSG_DONTWAIT, &req);
                if (r == -EINTR || r == 0)
                        continue;
                if (r < 0)
                        break;

                if (req.op == ASYNC_POOL_QUIT) {
                        if (p->n_quit_pending > 0)
                                p->n_quit_pending--;
                        continue;
                }

                _cleanup_free_ AsyncPoolItem *item = ordered_hashmap_remove(p->items, &req.id);
                if (item && item->stuck) {
                        assert(p->n_stuck > 0);
                        p->n_stuck--;
                }
                p->n_rescued++;

                /* One clone per request: a hung fd must not hold up the fds of another caller. */
                asynchronous_close_many_unpooled(req.fds, req.n_fds);
        }

        p->queued_since = USEC_INFINITY;
        async_pool_update_idle(p);
}

static void async_pool_disable(AsyncPool *p);

static void async_pool_process_replies(AsyncPool *p) {
        assert(p);

        for (;;) {
                _cleanup_free_ AsyncPoolItem *item = NULL;
                AsyncPoolReply reply;
                ssize_t n;

                n = recv(p->reply_fds[0], &reply, sizeof(reply), MSG_DONTWAIT|MSG_TRUNC);
                if (n < 0) {
                        if (errno == EINTR)
                                continue;
                        if (!ERRNO_IS_TRANSIENT(errno))
                                log_debug_errno(errno, "Failed to read from reply socket of asynchronous close pool, ignoring: %m");
                        break;
                }
                if (n == 0)
                        break;
                if (n != sizeof(reply))
                        continue;

                item = ordered_hashmap_remove(p->items, &reply.id);
                if (!item) {
                        log_debug("Got reply for unknown asynchronous close request %" PRIu64 ", ignoring.", reply.id);
                        continue;
                }

                if (item->stuck) {
                        assert(p->n_stuck > 0);
                        p->n_stuck--;
                        log_debug("Asynchronous close of %u file descriptor(s) finished after %s.",
                                  item->n_fds,
                                  FORMAT_TIMESPAN(usec_sub_unsigned(now(CLOCK_MONOTONIC), item->submit_usec), USEC_PER_MSEC));
                }

                if (FLAGS_SET(reply.flags, ASYNC_POOL_REPLY_STALE)) {
                        if (!p->stale) {
                                log_debug("Asynchronous close workers do not share our file descriptor table anymore.");
                                p->stale = true;

                                /* The workers keep the old table alive, make them go away. */
                                async_pool_disable(p);
                                (void) shutdown(p->request_fds[0], SHUT_WR);
                        }

                        asynchronous_close_many_unpooled(item->fds, item->n_fds);
                        continue;
                }

                if (reply.error < 0)
                        log_debug_errno(reply.error, "Worker " PID_FMT " failed to close a file descriptor, ignoring: %m", reply.pid);
        }

        /* Nothing is queued anymore, the next submit starts a new grow period. */
        if (ordered_hashmap_isempty(p->items))
                p->queued_since = USEC_INFINITY;

        async_pool_update_idle(p);
}

static int on_reply(sd_event_source *s, int fd, uint32_t revents, void *userdata) {
        AsyncPool *p = ASSERT_PTR(userdata);

        async_pool_process_replies(p);
        async_pool_arm_timer(p);
        return 0;
}

static bool async_pool_worker_wait(AsyncPoolWorker *w, usec_t until) {
        int r;

        assert(w);

        r = pidref_wait_for_terminate_full(
                        &w->pidref,
                        MAX(usec_sub_unsigned(until, now(CLOCK_MONOTONIC)), (usec_t) 1),
                        /* ret_si= */ NULL);

        /* ECHILD is fine: a SIGCHLD handler of our process might have reaped the worker already. */
        return r >= 0 || r == -ECHILD;
}

static int on_worker_exit(sd_event_source *s, int fd, uint32_t revents, void *userdata);

static int async_pool_spawn_worker(AsyncPool *p) {
        _cleanup_(async_pool_worker_freep) AsyncPoolWorker *w = NULL;
        pid_t pid;
        int r;

        assert(p);

        w = new(AsyncPoolWorker, 1);
        if (!w)
                return -ENOMEM;

        *w = (AsyncPoolWorker) {
                .pidref = PIDREF_NULL,
        };

        /* Not clone_with_nested_stack(): glibc's clone() does not reset the cached PID in the child. */
        pid = raw_clone(SIGCHLD|CLONE_FILES);
        if (pid < 0)
                return -errno;
        if (pid == 0)
                async_pool_worker(p->request_fds[1], p->reply_fds[1], p->owner);

        r = pidref_set_pid(&w->pidref, pid);
        if (r >= 0 && w->pidref.fd < 0)
                r = -EOPNOTSUPP;
        if (r >= 0)
                r = sd_event_add_io(p->event, &w->event_source, w->pidref.fd, EPOLLIN, on_worker_exit, w);
        if (r < 0) {
                (void) kill(pid, SIGKILL);

                /* Without a pidfd we cannot tell when it is gone, hence never close the sockets then. */
                if (!async_pool_worker_wait(w, usec_add(now(CLOCK_MONOTONIC), p->tunables.exit_usec)))
                        p->leak_fds = true;

                return r;
        }

        (void) sd_event_source_set_description(w->event_source, "async-pool-worker");
        (void) sd_event_source_set_priority(w->event_source, p->tunables.worker_priority);

        log_debug("Spawned asynchronous close worker " PID_FMT ".", pid);

        w->pool = p;
        LIST_PREPEND(workers, p->workers, w);
        p->n_workers++;
        p->n_spawned++;

        TAKE_PTR(w);
        return 0;
}

static void async_pool_disable(AsyncPool *p) {
        assert(p);

        if (p->disabled)
                return;

        log_debug("Disabling asynchronous close worker pool.");

        p->disabled = true;
        async_pool_steal(p);
}

static void async_pool_ensure_workers(AsyncPool *p) {
        int r;

        assert(p);

        while (!p->disabled && !p->stopping && p->n_workers < async_pool_n_wanted(p)) {
                if (!ratelimit_below(&p->spawn_ratelimit))
                        r = log_debug_errno(SYNTHETIC_ERRNO(EBUSY), "Asynchronous close workers are spawned too quickly.");
                else {
                        r = async_pool_spawn_worker(p);
                        if (r < 0)
                                log_debug_errno(r, "Failed to spawn asynchronous close worker: %m");
                }
                if (r < 0) {
                        if (p->n_workers == 0)
                                async_pool_disable(p);
                        break;
                }
        }
}

static int on_worker_exit(sd_event_source *s, int fd, uint32_t revents, void *userdata) {
        AsyncPoolWorker *w = ASSERT_PTR(userdata);
        AsyncPool *p = ASSERT_PTR(w->pool);
        siginfo_t si = {};

        /* ECHILD is fine: a SIGCHLD handler of our process might have reaped the worker already. */
        if (waitid(P_PIDFD, fd, &si, WEXITED|WNOHANG) < 0 && errno != ECHILD)
                log_debug_errno(errno, "Failed to reap asynchronous close worker " PID_FMT ", ignoring: %m", w->pidref.pid);

        /* If we don't know how it went we assume the common case, i.e. that it was told to quit. */
        bool quit = si.si_pid == 0 || (si.si_code == CLD_EXITED && si.si_status == ASYNC_POOL_EXIT_QUIT);

        if (!quit && (si.si_code != CLD_EXITED || si.si_status != EXIT_SUCCESS))
                log_debug("Asynchronous close worker " PID_FMT " terminated unexpectedly.", w->pidref.pid);
        else
                log_debug("Asynchronous close worker " PID_FMT " exited.", w->pidref.pid);

        async_pool_worker_free(w);

        if (quit && p->n_quit_pending > 0)
                p->n_quit_pending--;

        async_pool_process_replies(p);

        if (p->n_workers == 0) {
                AsyncPoolItem *item;

                /* Whatever is neither queued nor replied to now was lost with the last worker. */
                async_pool_steal(p);

                while ((item = ordered_hashmap_steal_first(p->items))) {
                        log_debug("Asynchronous close of %u file descriptor(s) was lost with its worker.", item->n_fds);
                        free(item);
                }

                p->n_stuck = 0;
                async_pool_update_idle(p);
        }

        async_pool_ensure_workers(p);
        async_pool_arm_timer(p);
        return 0;
}

/* The workers take requests in order, hence all but the n_workers oldest unfinished ones are still queued.
 * Returns when the oldest of those was submitted. */
static usec_t async_pool_oldest_queued(AsyncPool *p) {
        AsyncPoolItem *item;
        unsigned n = 0;

        assert(p);

        ORDERED_HASHMAP_FOREACH(item, p->items)
                if (n++ >= p->n_workers)
                        return item->submit_usec;

        return USEC_INFINITY;
}

static int on_timer(sd_event_source *s, uint64_t usec, void *userdata) {
        AsyncPool *p = ASSERT_PTR(userdata);
        usec_t t = now(CLOCK_MONOTONIC);
        AsyncPoolItem *item;

        ORDERED_HASHMAP_FOREACH(item, p->items) {
                if (item->stuck)
                        continue;
                if (usec_add(item->submit_usec, p->tunables.watchdog_usec) > t)
                        break;

                item->stuck = true;
                p->n_stuck++;

                log_debug("Asynchronous close of %u file descriptor(s) did not finish within %s, still waiting.",
                          item->n_fds,
                          FORMAT_TIMESPAN(p->tunables.watchdog_usec, USEC_PER_MSEC));
        }

        async_pool_update_idle(p);
        async_pool_ensure_workers(p);

        if (p->queued_since != USEC_INFINITY && usec_add(p->queued_since, p->tunables.grow_usec) <= t) {
                int queued = 0;

                if (ioctl(p->request_fds[1], SIOCINQ, &queued) < 0)
                        log_debug_errno(errno, "Failed to issue SIOCINQ on request socket of asynchronous close pool, ignoring: %m");

                if (queued <= 0)
                        p->queued_since = USEC_INFINITY;
                else if (p->n_workers < p->tunables.max_workers &&
                         ratelimit_below(&p->spawn_ratelimit) &&
                         async_pool_spawn_worker(p) >= 0)
                        p->queued_since = t;
                else {
                        usec_t oldest = async_pool_oldest_queued(p);

                        /* Busy workers that make progress don't help a request that waits behind them. */
                        if (usec_add(oldest, p->tunables.grow_usec) <= t)
                                async_pool_steal(p);
                        else
                                p->queued_since = oldest == USEC_INFINITY ? t : oldest;
                }
        }

        if (p->idle_since != USEC_INFINITY && usec_add(p->idle_since, p->tunables.idle_usec) <= t)
                while (p->n_workers > async_pool_n_wanted(p) + p->n_quit_pending) {
                        AsyncPoolRequest req = {
                                .op = ASYNC_POOL_QUIT,
                        };

                        if (send(p->request_fds[0], &req, offsetof(AsyncPoolRequest, fds), MSG_DONTWAIT|MSG_NOSIGNAL) < 0)
                                break;

                        p->n_quit_pending++;
                }

        async_pool_arm_timer(p);
        return 0;
}

size_t async_pool_submit_close(AsyncPool *p, const int fds[], size_t n_fds) {
        size_t done = 0;
        bool sent = false;
        int r;

        assert(fds || n_fds == 0);

        /* getpid() and not getpid_cached(): children created with glibc's clone() keep a stale cache. */
        if (!p || p->disabled || p->stopping || getpid() != p->owner)
                return 0;

        /* Every worker we may have is stuck, don't make the caller wait for the rescue. */
        if (p->n_stuck >= p->tunables.max_workers)
                return 0;

        usec_t t = now(CLOCK_MONOTONIC);

        while (done < n_fds) {
                AsyncPoolRequest req;
                size_t k = done;

                req.id = p->last_id + 1;
                req.op = ASYNC_POOL_CLOSE;
                req.n_fds = 0;

                for (; k < n_fds && req.n_fds < ASYNC_POOL_FDS_MAX; k++) {
                        if (fds[k] < 0)
                                continue;

                        /* The workers use these by number, they must stay what they are. */
                        if (fds[k] == p->request_fds[0] || fds[k] == p->request_fds[1] ||
                            fds[k] == p->reply_fds[0] || fds[k] == p->reply_fds[1]) {
                                log_debug("Refusing to close fd %i of the asynchronous close worker pool.", fds[k]);
                                continue;
                        }

                        req.fds[req.n_fds++] = fds[k];
                }

                if (req.n_fds > 0) {
                        r = async_pool_send(p, &req, t);
                        if (r < 0) {
                                log_debug_errno(r, "Failed to queue asynchronous close request, falling back: %m");
                                break;
                        }

                        p->last_id++;
                        sent = true;
                }

                done = k;
        }

        if (sent) {
                p->idle_since = USEC_INFINITY;
                if (p->queued_since == USEC_INFINITY)
                        p->queued_since = t;

                async_pool_arm_timer(p);
        }

        return done;
}

int async_pool_drain(AsyncPool *p, usec_t timeout) {
        int r;

        if (!p || getpid() != p->owner)
                return 0;

        /* The clones that get the stolen requests are not waited for. If one of them did not get to close()
         * before we call execve(), the fds are closed (and flushed) by us as part of that. */
        async_pool_steal(p);

        usec_t until = usec_add(now(CLOCK_MONOTONIC), timeout);

        for (;;) {
                async_pool_process_replies(p);

                /* What the watchdog complained about is stuck inside close(), don't wait for it again. */
                if (async_pool_is_idle(p)) {
                        r = 0;
                        break;
                }

                usec_t left = usec_sub_unsigned(until, now(CLOCK_MONOTONIC));
                if (left == 0) {
                        r = -ETIMEDOUT;
                        break;
                }

                r = fd_wait_for_event(p->reply_fds[0], POLLIN, left);
                if (r < 0 && r != -EINTR)
                        break;
        }

        async_pool_arm_timer(p);
        return r;
}

int async_pool_new_full(sd_event *e, const AsyncPoolTunables *tunables, AsyncPool **ret) {
        _cleanup_(async_pool_freep) AsyncPool *p = NULL;
        int r;

        assert(e);
        assert(ret);

        p = new(AsyncPool, 1);
        if (!p)
                return -ENOMEM;

        *p = (AsyncPool) {
                .event = sd_event_ref(e),
                .owner = getpid(),
                .tunables = ASYNC_POOL_TUNABLES_DEFAULT,
                .request_fds = EBADF_PAIR,
                .reply_fds = EBADF_PAIR,
                .queued_since = USEC_INFINITY,
                .idle_since = now(CLOCK_MONOTONIC),
        };

        if (tunables)
                p->tunables = *tunables;

        assert(p->tunables.max_workers > 0);

        p->spawn_ratelimit = (RateLimit) {
                .interval = p->tunables.spawn_interval_usec,
                .burst = p->tunables.spawn_burst,
        };

        /* Never make the workers' request end non-blocking: the workers block on that very open file. */
        if (socketpair(AF_UNIX, SOCK_SEQPACKET|SOCK_CLOEXEC, 0, p->request_fds) < 0)
                return -errno;

        if (socketpair(AF_UNIX, SOCK_SEQPACKET|SOCK_CLOEXEC, 0, p->reply_fds) < 0)
                return -errno;

        /* The queues are bounded by the send buffers only. If they are full we fall back to clones. */
        (void) fd_inc_sndbuf(p->request_fds[0], ASYNC_POOL_SNDBUF_SIZE);
        (void) fd_inc_sndbuf(p->reply_fds[1], ASYNC_POOL_SNDBUF_SIZE);

        if (setsockopt(p->request_fds[1], SOL_SOCKET, SO_RCVTIMEO, TIMEVAL_STORE(p->tunables.orphan_usec), sizeof(struct timeval)) < 0)
                return -errno;

        /* A forked off child of ours inherits the sockets, have the kernel tell us who sent a request. */
        r = setsockopt_int(p->request_fds[1], SOL_SOCKET, SO_PASSCRED, /* value= */ true);
        if (r < 0)
                return r;

        r = sd_event_add_io(e, &p->reply_event_source, p->reply_fds[0], EPOLLIN, on_reply, p);
        if (r < 0)
                return r;

        (void) sd_event_source_set_description(p->reply_event_source, "async-pool-reply");

        /* Allocate the timer now, so that arming it later on neither allocates memory nor an fd. */
        r = event_reset_time(
                        e,
                        &p->timer_event_source,
                        CLOCK_MONOTONIC,
                        USEC_INFINITY,
                        ASYNC_POOL_TIMER_ACCURACY_USEC,
                        on_timer,
                        p,
                        /* priority= */ 0,
                        "async-pool-timer",
                        /* force_reset= */ false);
        if (r < 0)
                return r;

        r = event_source_disable(p->timer_event_source);
        if (r < 0)
                return r;

        r = async_pool_spawn_worker(p);
        if (r < 0)
                return r;

        *ret = TAKE_PTR(p);
        return 0;
}

AsyncPool* async_pool_free(AsyncPool *p) {
        if (!p)
                return NULL;

        if (default_pool == p)
                default_pool = NULL;

        /* In a forked off child the workers and the sockets' other users are none of our business, and
         * without sockets there are no workers. */
        if (getpid() == p->owner && p->request_fds[0] >= 0) {
                (void) async_pool_drain(p, p->tunables.drain_usec);
                p->stopping = true;

                /* Idle workers see EOF now, busy ones after their current request. */
                (void) shutdown(p->request_fds[0], SHUT_WR);

                usec_t until = usec_add(now(CLOCK_MONOTONIC), p->tunables.exit_usec);

                LIST_FOREACH(workers, w, p->workers)
                        if (!async_pool_worker_wait(w, until))
                                p->leak_fds = true;
        }

        while (p->workers)
                async_pool_worker_free(p->workers);

        sd_event_source_disable_unref(p->timer_event_source);
        sd_event_source_disable_unref(p->reply_event_source);

        /* A worker that is still around uses the sockets by number, and the numbers must not be reused
         * for something else under its feet. Hence leave them open on purpose in that case. */
        if (p->leak_fds)
                log_debug("Not all asynchronous close workers exited, leaving their sockets open.");
        else {
                safe_close_pair(p->request_fds);
                safe_close_pair(p->reply_fds);
        }

        ordered_hashmap_free(p->items);
        sd_event_unref(p->event);
        return mfree(p);
}

void async_pool_set_default(AsyncPool *p) {
        default_pool = p;
}

AsyncPool* async_pool_get_default(void) {
        return default_pool;
}
