/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <poll.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

#include "sd-daemon.h"
#include "sd-event.h"
#include "sd-varlink.h"

#include "alloc-util.h"
#include "argv-util.h"
#include "build-path.h"
#include "env-util.h"
#include "errno-util.h"
#include "event-util.h"
#include "exit-status.h"
#include "fd-util.h"
#include "format-util.h"
#include "io-util.h"
#include "log.h"
#include "pidfd-util.h"
#include "pidref.h"
#include "process-util.h"
#include "set.h"
#include "signal-util.h"
#include "string-util.h"
#include "time-util.h"
#include "worker-pool.h"

/* The timeout for accept() on the listening socket, i.e. how often idle workers wake up to check if it's time to
 * exit */
#define LISTEN_TIMEOUT_USEC (25 * USEC_PER_SEC)

/* Workers exit after processing this many connections, or running for this long, to flush out all memory use */
#define WORKER_ITERATIONS_MAX 64U
#define WORKER_RUNTIME_MAX_USEC (5 * USEC_PER_MINUTE)

/* Workers ask for more workers if they waited for a connection for less than this, and more are pending */
#define WORKER_PRESSURE_SLEEP_TIME_USEC (50 * USEC_PER_MSEC)

/* Dynamic workers exit after not seeing any connection for this long */
#define WORKER_LISTEN_IDLE_USEC (90 * USEC_PER_SEC)

/* Forward declaration, since start_workers() and on_worker_exit() (indirectly) reference each other */
static int start_workers(WorkerPool *pool, bool explicit_request);

static size_t worker_pool_current_workers(WorkerPool *pool) {
        assert(pool);

        return set_size(pool->workers_fixed) + set_size(pool->workers_dynamic);
}

static int on_worker_exit(sd_event_source *s, const siginfo_t *si, void *userdata) {
        WorkerPool *pool = ASSERT_PTR(userdata);

        assert(s);
        assert(si);

        assert_se(!set_remove(pool->workers_dynamic, s) != !set_remove(pool->workers_fixed, s));
        sd_event_source_disable_unref(s);

        if (si->si_code == CLD_EXITED) {
                if (si->si_status == EXIT_EXEC) {
                        /* The worker binary cannot be executed, respawning it would just fail the same way
                         * over and over again. Let's give up. */
                        log_error("Worker " PID_FMT " failed to execute worker binary, exiting.", si->si_pid);
                        sd_event_exit(pool->event, EXIT_FAILURE);
                        return 0;
                }

                if (si->si_status == EXIT_SUCCESS)
                        log_debug("Worker " PID_FMT " exited successfully.", si->si_pid);
                else
                        log_warning("Worker " PID_FMT " died with a failure exit status %i, ignoring.", si->si_pid, si->si_status);
        } else if (si->si_code == CLD_KILLED)
                log_warning("Worker " PID_FMT " was killed by signal %s, ignoring.", si->si_pid, signal_to_string(si->si_status));
        else if (si->si_code == CLD_DUMPED)
                log_warning("Worker " PID_FMT " dumped core by signal %s, ignoring.", si->si_pid, signal_to_string(si->si_status));
        else
                log_warning("Got unexpected exit code from child, ignoring.");

        (void) start_workers(pool, /* explicit_request= */ false); /* Fill up workers again if we fell below the low watermark */
        return 0;
}

static int on_sigusr2(sd_event_source *s, const struct signalfd_siginfo *si, void *userdata) {
        WorkerPool *pool = ASSERT_PTR(userdata);

        assert(s);

        (void) start_workers(pool, /* explicit_request= */ true); /* Workers told us there's more work, let's add one more worker as long as we are below the high watermark */
        return 0;
}

static int on_deferred_start_worker(sd_event_source *s, uint64_t usec, void *userdata) {
        WorkerPool *pool = ASSERT_PTR(userdata);

        assert(s);

        pool->deferred_start_event_source = sd_event_source_unref(pool->deferred_start_event_source);

        (void) start_workers(pool, /* explicit_request= */ false);
        return 0;
}

static int start_one_worker(WorkerPool *pool) {
        _cleanup_(sd_event_source_disable_unrefp) sd_event_source *source = NULL;
        bool fixed;
        int r;

        assert(pool);

        fixed = set_size(pool->workers_fixed) < pool->n_workers_min;

        _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;
        r = pidref_safe_fork_full(
                        "(sd-worker)",
                        /* stdio_fds= */ NULL,
                        &pool->listen_fd, 1,
                        FORK_RESET_SIGNALS|FORK_DEATHSIG_SIGTERM|FORK_REOPEN_LOG|FORK_LOG|FORK_CLOSE_ALL_FDS,
                        &pidref);
        if (r < 0)
                return log_error_errno(r, "Failed to fork new worker child: %m");
        if (r == 0) {
                /* Child */

                if (pool->listen_fd == 3) {
                        r = fd_cloexec(3, /* cloexec= */ false);
                        if (r < 0) {
                                log_error_errno(r, "Failed to turn off O_CLOEXEC for fd 3: %m");
                                _exit(EXIT_FAILURE);
                        }
                } else {
                        if (dup2(pool->listen_fd, 3) < 0) { /* dup2() creates with O_CLOEXEC off */
                                log_error_errno(errno, "Failed to move listen fd to 3: %m");
                                _exit(EXIT_FAILURE);
                        }

                        safe_close(pool->listen_fd);
                }

                r = setenvf("LISTEN_PID", /* overwrite= */ true, PID_FMT, pidref.pid);
                if (r < 0) {
                        log_error_errno(r, "Failed to set $LISTEN_PID: %m");
                        _exit(EXIT_FAILURE);
                }

                uint64_t pidfdid;
                if (pidfd_get_inode_id_self_cached(&pidfdid) >= 0) {
                        r = setenvf("LISTEN_PIDFDID", /* overwrite= */ true, "%" PRIu64, pidfdid);
                        if (r < 0) {
                                log_error_errno(r, "Failed to set $LISTEN_PIDFDID: %m");
                                _exit(EXIT_FAILURE);
                        }
                }

                if (setenv("LISTEN_FDS", "1", 1) < 0) {
                        log_error_errno(errno, "Failed to set $LISTEN_FDS: %m");
                        _exit(EXIT_FAILURE);
                }

                if (setenv(pool->fixed_worker_env, one_zero(fixed), 1) < 0) {
                        log_error_errno(errno, "Failed to set $%s: %m", pool->fixed_worker_env);
                        _exit(EXIT_FAILURE);
                }

                if (pool->prepare_child) {
                        r = pool->prepare_child(pool->userdata);
                        if (r < 0)
                                _exit(EXIT_FAILURE);
                }

                r = setenv_systemd_log_level();
                if (r < 0) {
                        log_error_errno(r, "Failed to set $SYSTEMD_LOG_LEVEL: %m");
                        _exit(EXIT_FAILURE);
                }

                r = invoke_callout_binary(pool->worker_path, STRV_MAKE(pool->worker_name, "xxxxxxxxxxxxxxxx")); /* With some extra space rename_process() can make use of */
                log_error_errno(r, "Failed to start worker process: %m");
                _exit(ERRNO_IS_NEG_RESOURCE(r) ? EXIT_FAILURE : EXIT_EXEC);
        }

        r = event_add_child_pidref(pool->event, &source, &pidref, WEXITED, on_worker_exit, pool);
        if (r < 0)
                return log_error_errno(r, "Failed to watch child " PID_FMT ": %m", pidref.pid);

        r = set_ensure_put(
                        fixed ? &pool->workers_fixed : &pool->workers_dynamic,
                        &event_source_hash_ops,
                        source);
        if (r < 0)
                return log_error_errno(r, "Failed to add child process to set: %m");

        TAKE_PTR(source);

        return 0;
}

static int start_workers(WorkerPool *pool, bool explicit_request) {
        int r;

        assert(pool);

        for (;;) {
                size_t n = worker_pool_current_workers(pool);

                log_debug("%zu workers running.", n);

                if (n >= pool->n_workers_min && (!explicit_request || n >= pool->n_workers_max))
                        break;

                if (!ratelimit_below(&pool->ratelimit)) {

                        /* If we keep starting workers too often but none sticks, let's fail the whole
                         * daemon, something is wrong */
                        if (n == 0) {
                                sd_event_exit(pool->event, EXIT_FAILURE);
                                return log_error_errno(SYNTHETIC_ERRNO(EUCLEAN), "Worker threads requested too frequently, but worker count is zero, something is wrong.");
                        }

                        /* Otherwise, let's stop spawning more for a while. */
                        log_warning("Worker threads requested too frequently, not starting new ones for a while.");

                        if (!pool->deferred_start_event_source) {
                                r = sd_event_add_time(
                                                pool->event,
                                                &pool->deferred_start_event_source,
                                                CLOCK_BOOTTIME,
                                                ratelimit_end(&pool->ratelimit),
                                                /* accuracy= */ 0,
                                                on_deferred_start_worker,
                                                pool);
                                if (r < 0)
                                        return log_error_errno(r, "Failed to allocate deferred start worker event source: %m");
                        }

                        break;
                }

                r = start_one_worker(pool);
                if (r < 0)
                        return r;

                explicit_request = false;
        }

        return 0;
}

int worker_pool_setup(WorkerPool *pool, sd_event *event) {
        int r;

        assert(pool);
        assert(pool->worker_name);
        assert(pool->worker_path);
        assert(pool->fixed_worker_env);
        assert(pool->n_workers_min > 0);
        assert(pool->n_workers_min <= pool->n_workers_max);
        assert(!pool->event);
        assert(event);

        /* Hooks the pool into the event loop, but doesn't start any workers yet. */

        pool->listen_fd = -EBADF;

        r = sd_event_add_signal(event, &pool->sigusr2_event_source, SIGUSR2|SD_EVENT_SIGNAL_PROCMASK, on_sigusr2, pool);
        if (r < 0)
                return r;

        pool->event = sd_event_ref(event);
        return 0;
}

int worker_pool_start(WorkerPool *pool, int listen_fd) {
        assert(pool);
        assert(pool->event);
        assert(pool->listen_fd < 0);
        assert(listen_fd >= 0);

        /* Starts the initial set of workers. The passed fd remains owned by the caller, but must stay open until
         * worker_pool_done() is called. */

        /* Let's make sure every accept() call on this socket times out after 25s. This allows workers to be
         * GC'ed on idle */
        if (setsockopt(listen_fd, SOL_SOCKET, SO_RCVTIMEO, TIMEVAL_STORE(LISTEN_TIMEOUT_USEC), sizeof(struct timeval)) < 0)
                return log_error_errno(errno, "Failed to set SO_RCVTIMEO: %m");

        pool->listen_fd = listen_fd;

        return start_workers(pool, /* explicit_request= */ false);
}

void worker_pool_done(WorkerPool *pool) {
        assert(pool);

        /* Note: we rely on PR_DEATHSIG to kill the workers for us */
        pool->workers_fixed = set_free(pool->workers_fixed);
        pool->workers_dynamic = set_free(pool->workers_dynamic);

        pool->deferred_start_event_source = sd_event_source_disable_unref(pool->deferred_start_event_source);
        pool->sigusr2_event_source = sd_event_source_disable_unref(pool->sigusr2_event_source);
        pool->event = sd_event_unref(pool->event);

        pool->listen_fd = -EBADF; /* Not owned by us */
}

DEFINE_TRIVIAL_CLEANUP_FUNC_FULL(sd_varlink_server*, sd_varlink_server_detach_event, NULL);

int worker_process_connection(sd_varlink_server *server, int _fd) {
        _cleanup_close_ int fd = TAKE_FD(_fd); /* always take possession */
        _cleanup_(sd_varlink_close_unrefp) sd_varlink *vl = NULL;
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        int r;

        /* Generic implementation of worker_process_connection_t: processes a single connection in a private event
         * loop, until it is terminated. This requires that sd_varlink_server_set_exit_on_idle() is enabled for the
         * server. */

        assert(server);
        assert(fd >= 0);

        r = sd_event_new(&event);
        if (r < 0)
                return log_error_errno(r, "Failed to allocate event loop: %m");

        r = sd_varlink_server_attach_event(server, event, /* priority= */ 0);
        if (r < 0)
                return log_error_errno(r, "Failed to attach Varlink server to event loop: %m");

        /* Detach the server again on all exit paths, so that it can be attached to a new event loop for the next
         * connection. */
        _unused_ _cleanup_(sd_varlink_server_detach_eventp) sd_varlink_server *attached = server;

        r = sd_varlink_server_add_connection(server, fd, &vl);
        if (r < 0)
                return log_error_errno(r, "Failed to add connection: %m");

        TAKE_FD(fd);
        vl = sd_varlink_ref(vl);

        r = sd_event_loop(event);
        if (r < 0)
                return log_error_errno(r, "Failed to run event loop: %m");

        return 0;
}

int worker_run(
                sd_varlink_server *server,
                const char *worker_name,
                const char *fixed_worker_env,
                worker_process_connection_t process_connection) {

        usec_t start_time, listen_idle_usec, last_busy_usec = USEC_INFINITY;
        _cleanup_free_ char *title_waiting = NULL, *title_processing = NULL;
        _cleanup_(pidref_done) PidRef parent = PIDREF_NULL;
        unsigned n_iterations = 0;
        int n_fds, r;

        assert(server);
        assert(worker_name);
        assert(fixed_worker_env);
        assert(process_connection);

        /* Implements the main loop of a worker process: accepts connections on the listening socket passed in by
         * the WorkerPool object of our parent and processes them, until it's time to exit. */

        n_fds = sd_listen_fds(/* unset_environment= */ false);
        if (n_fds < 0)
                return log_error_errno(n_fds, "Failed to determine number of listening fds: %m");
        if (n_fds == 0)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "No socket to listen on received.");
        if (n_fds > 1)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Worker can only listen on a single socket at a time.");

        r = fd_nonblock(SD_LISTEN_FDS_START, /* nonblock= */ false);
        if (r < 0)
                return log_error_errno(r, "Failed to turn off non-blocking mode for listening socket: %m");

        /* This is state passed to us by our manager rather than a debugging knob, hence use getenv() rather
         * than secure_getenv() here. */
        r = getenv_bool(fixed_worker_env);
        if (r < 0)
                return log_error_errno(r, "Failed to parse $%s: %m", fixed_worker_env);
        listen_idle_usec = r ? USEC_INFINITY : WORKER_LISTEN_IDLE_USEC;

        r = pidref_set_parent(&parent);
        if (r < 0)
                return log_error_errno(r, "Failed to acquire pidfd of parent process: %m");
        if (parent.pid == 1) /* We got reparented away from our daemon? */
                return log_error_errno(SYNTHETIC_ERRNO(ESRCH), "Parent already died, exiting.");

        title_waiting = strjoin(worker_name, ": waiting...");
        title_processing = strjoin(worker_name, ": processing...");
        if (!title_waiting || !title_processing)
                return log_oom();

        start_time = now(CLOCK_MONOTONIC);

        for (;;) {
                _cleanup_close_ int fd = -EBADF;
                usec_t n;

                /* Exit the worker in regular intervals, to flush out all memory use */
                if (n_iterations++ > WORKER_ITERATIONS_MAX) {
                        log_debug("Exiting worker, processed %u iterations, that's enough.", n_iterations);
                        break;
                }

                n = now(CLOCK_MONOTONIC);
                if (n >= usec_add(start_time, WORKER_RUNTIME_MAX_USEC)) {
                        log_debug("Exiting worker, ran for %s, that's enough.",
                                  FORMAT_TIMESPAN(usec_sub_unsigned(n, start_time), 0));
                        break;
                }

                if (last_busy_usec == USEC_INFINITY)
                        last_busy_usec = n;
                else if (listen_idle_usec != USEC_INFINITY && n >= usec_add(last_busy_usec, listen_idle_usec)) {
                        log_debug("Exiting worker, been idle for %s.",
                                  FORMAT_TIMESPAN(usec_sub_unsigned(n, last_busy_usec), 0));
                        break;
                }

                (void) rename_process(title_waiting);
                fd = RET_NERRNO(accept4(SD_LISTEN_FDS_START, NULL, NULL, SOCK_NONBLOCK|SOCK_CLOEXEC));
                (void) rename_process(title_processing);

                if (fd == -EAGAIN)
                        continue; /* The listening socket has SO_RECVTIMEO set, hence a timeout is expected
                                   * after a while, let's check if it's time to exit though. */
                if (fd == -EINTR)
                        continue; /* Might be that somebody attached via strace, let's just continue in that
                                   * case */
                if (fd < 0)
                        return log_error_errno(fd, "Failed to accept() from listening socket: %m");

                if (now(CLOCK_MONOTONIC) <= usec_add(n, WORKER_PRESSURE_SLEEP_TIME_USEC)) {
                        /* We only slept a very short time? If so, let's see if there are more sockets
                         * pending, and if so, let's ask our parent for more workers */

                        r = fd_wait_for_event(SD_LISTEN_FDS_START, POLLIN, /* timeout= */ 0);
                        if (r < 0)
                                return log_error_errno(r, "Failed to test for POLLIN on listening socket: %m");

                        if (FLAGS_SET(r, POLLIN)) {
                                r = pidref_kill(&parent, SIGUSR2);
                                if (r == -ESRCH)
                                        return log_error_errno(r, "Parent already died?");
                                if (r < 0)
                                        return log_error_errno(r, "Failed to send SIGUSR2 signal to parent: %m");
                        }
                }

                (void) process_connection(server, TAKE_FD(fd));
                last_busy_usec = USEC_INFINITY;
        }

        return 0;
}
