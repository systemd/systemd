/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/pidfd.h>
#include <poll.h>
#include <pthread.h>
#include <sys/eventfd.h>
#include <sys/prctl.h> /* IWYU pragma: keep */
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include "sd-bus.h"
#include "sd-daemon.h"
#include "sd-event.h"
#include "sd-messages.h"
#include "sd-varlink.h"

#include "alloc-util.h"
#include "dirent-util.h"
#include "event-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "format-util.h"
#include "hashmap.h"
#include "io-util.h"
#include "log.h"
#include "parse-util.h"
#include "process-util.h"
#include "pthread-util.h"
#include "rlimit-util.h"
#include "rtwatchd-manager.h"
#include "rtwatchd-varlink.h"
#include "set.h"
#include "user-util.h"

/* The minimum RLIMIT_RTTIME we apply to ourselves, see self_limit_resources() */
#define SELF_RTTIME_MIN_USEC (2 * USEC_PER_SEC)

static TrackedThread* tracked_thread_free(TrackedThread *t) {
        if (!t)
                return NULL;

        if (t->process) {
                TrackedUser *u = ASSERT_PTR(t->process->user);
                Manager *m = ASSERT_PTR(u->manager);

                LIST_REMOVE(threads, t->process->threads, t);

                assert(u->n_threads > 0);
                u->n_threads--;

                assert(m->n_threads > 0);
                m->n_threads--;
        }

        sd_event_source_disable_unref(t->exit_event_source);
        threadref_done(&t->thread);
        return mfree(t);
}

static TrackedProcess* tracked_process_free(TrackedProcess *p) {
        if (!p)
                return NULL;

        while (p->threads)
                tracked_thread_free(p->threads);

        if (p->user) {
                Manager *m = ASSERT_PTR(p->user->manager);

                LIST_REMOVE(processes, p->user->processes, p);

                assert(p->user->n_processes > 0);
                p->user->n_processes--;

                assert(m->n_processes > 0);
                m->n_processes--;
        }

        sd_event_source_disable_unref(p->exit_event_source);
        pidref_done(&p->pid);
        return mfree(p);
}

static TrackedUser* tracked_user_free(TrackedUser *u) {
        if (!u)
                return NULL;

        while (u->processes)
                tracked_process_free(u->processes);

        if (u->manager)
                hashmap_remove(u->manager->users, UID_TO_PTR(u->uid));

        return mfree(u);
}

static usec_t manager_now(Manager *m) {
        usec_t t;

        assert(m);

        /* Must only be called from the main thread */
        assert_se(sd_event_now(m->event, CLOCK_MONOTONIC, &t) >= 0);
        return t;
}

/* Why a request was refused. Requests are processed with the lock taken, but we log about refusals only after
 * releasing it again: logging might block, in particular if journald is starved by realtime threads, and the
 * watchdog thread needs the lock to demote them. Functions taking a 'Refusal *refusal' parameter set it if
 * they refuse the request, and leave it untouched otherwise (including on other failures), hence callers
 * must initialize it to _REFUSAL_INVALID. */
typedef enum Refusal {
        REFUSAL_LOCKUP,
        REFUSAL_USERS_MAX,
        REFUSAL_PROCESSES_MAX,
        REFUSAL_THREADS_MAX,
        REFUSAL_BURST,
        _REFUSAL_MAX,
        _REFUSAL_INVALID = -EINVAL,
} Refusal;

static void log_refusal(Refusal refusal, uid_t uid) {
        switch (refusal) {

        case REFUSAL_LOCKUP:
                log_warning("Recovering from system lockup, not allowing further realtime threads.");
                break;

        case REFUSAL_USERS_MAX:
                log_warning("Reached maximum concurrent user limit, denying request.");
                break;

        case REFUSAL_PROCESSES_MAX:
                log_warning("Reached maximum concurrent process limit for user " UID_FMT ", denying request.", uid);
                break;

        case REFUSAL_THREADS_MAX:
                log_warning("Reached maximum concurrent threads limit for user " UID_FMT ", denying request.", uid);
                break;

        case REFUSAL_BURST:
                log_warning("Reached burst limit for user " UID_FMT ", denying request.", uid);
                break;

        default:
                assert_not_reached();
        }
}

static bool user_in_burst(TrackedUser *u) {
        assert(u);

        return manager_now(u->manager) < usec_add(u->burst_start, u->manager->settings.actions_burst);
}

static bool user_verify_burst(TrackedUser *u) {
        assert(u);

        if (!user_in_burst(u)) {
                /* Restart burst phase */
                u->burst_start = manager_now(u->manager);
                u->n_actions = 1; /* This request counts too */
                return true;
        }

        if (u->n_actions >= u->manager->settings.actions_per_burst_max)
                return false;

        u->n_actions++;
        return true;
}

static int manager_acquire_user(Manager *m, uid_t uid, Refusal *refusal, TrackedUser **ret) {
        _cleanup_free_ TrackedUser *n = NULL;
        TrackedUser *u;
        int r;

        assert(m);
        assert(uid_is_valid(uid));
        assert(refusal);
        assert(ret);

        /* Called with the lock taken, hence doesn't log, see Refusal */

        u = hashmap_get(m->users, UID_TO_PTR(uid));
        if (u) {
                *ret = u;
                return 0;
        }

        if (hashmap_size(m->users) >= m->settings.users_max) {
                *refusal = REFUSAL_USERS_MAX;
                return -EUSERS;
        }

        n = new(TrackedUser, 1);
        if (!n)
                return -ENOMEM;

        *n = (TrackedUser) {
                .uid = uid,
                .burst_start = manager_now(m),
        };

        r = hashmap_ensure_put(&m->users, &trivial_hash_ops, UID_TO_PTR(uid), n);
        if (r < 0)
                return r;

        n->manager = m;

        *ret = TAKE_PTR(n);
        return 0;
}

static int on_process_exit(sd_event_source *s, int fd, uint32_t revents, void *userdata) {
        TrackedProcess *p = ASSERT_PTR(userdata);
        Manager *m = ASSERT_PTR(p->user->manager);
        pid_t pid = p->pid.pid;

        /* Log and notify only after releasing the lock again, since both might block, and the watchdog
         * thread might be waiting for the lock. */
        {
                _unused_ _cleanup_(pthread_mutex_unlock_assertp) pthread_mutex_t *locked = pthread_mutex_lock_assert(&m->mutex);
                tracked_process_free(p);
        }

        log_debug("Process " PID_FMT " exited, forgot it.", pid);
        manager_notify_status(m);
        return 0;
}

static int manager_watch_exit(
                Manager *m,
                int pidfd,
                sd_event_io_handler_t handler,
                void *userdata,
                const char *description,
                sd_event_source **ret) {

        int r;

        assert(m);
        assert(handler);
        assert(ret);

        /* If we have a pidfd, get notified when the process/thread exits, so that we can forget about it
         * right away. If we have none, manager_gc() will clean up eventually. */

        if (pidfd < 0) {
                *ret = NULL;
                return 0;
        }

        r = sd_event_add_io(m->event, ret, pidfd, EPOLLIN, handler, userdata);
        if (r < 0)
                return r;

        (void) sd_event_source_set_description(*ret, description);
        return 0;
}

static int thread_is_promoted(const ThreadRef *thread) {
        int r;

        assert(threadref_is_set(thread));

        /* Returns > 0 if the thread is realtime or high priority, 0 if not, -ESRCH if the process went away,
         * -ENXIO if the thread went away. */

        int policy = RET_NERRNO(sched_getscheduler(threadref_get_thread_id(thread)));
        if (policy < 0)
                return policy == -ESRCH ? -ENXIO : policy;

        /* Make sure the TID wasn't recycled before we use the policy we just read */
        r = threadref_verify(thread);
        if (r < 0)
                return r;

        /* Is this a realtime thread? */
        if (IN_SET(policy & ~SCHED_RESET_ON_FORK, SCHED_RR, SCHED_FIFO))
                return true;

        errno = 0;
        int nice_level = getpriority(PRIO_PROCESS, threadref_get_thread_id(thread));
        if (errno != 0)
                return errno == ESRCH ? -ENXIO : -errno;

        /* Same here */
        r = threadref_verify(thread);
        if (r < 0)
                return r;

        /* Is this a high priority thread? */
        return nice_level < 0;
}

static int thread_has_promotion_of(const ThreadRef *thread, const TrackedThread *t) {
        int r;

        assert(threadref_is_set(thread));
        assert(t);
        assert(tracked_thread_promoted(t));

        /* Returns > 0 if the thread currently has elevated scheduling parameters within what we granted the
         * tracked thread t, 0 if not, -ESRCH if the process went away, -ENXIO if the thread went away. Note
         * that we don't require the exact parameters we set: without privileges a thread may still lower
         * its realtime priority or raise its nice level on its own, and still remain elevated. */

        int policy = RET_NERRNO(sched_getscheduler(threadref_get_thread_id(thread)));
        if (policy < 0)
                return policy == -ESRCH ? -ENXIO : policy;
        policy &= ~SCHED_RESET_ON_FORK;

        bool match;
        if (t->realtime_priority >= 0) {
                struct sched_param param = {};

                if (sched_getparam(threadref_get_thread_id(thread), &param) < 0)
                        return errno == ESRCH ? -ENXIO : -errno;

                match = policy == t->process->user->manager->settings.sched_policy &&
                        param.sched_priority > 0 &&
                        param.sched_priority <= t->realtime_priority;
        } else {
                errno = 0;
                int nice_level = getpriority(PRIO_PROCESS, threadref_get_thread_id(thread));
                if (errno != 0)
                        return errno == ESRCH ? -ENXIO : -errno;

                match = policy == SCHED_OTHER && nice_level < 0 && nice_level >= t->nice_level;
        }

        /* Make sure the TID wasn't recycled before we use the parameters we just read */
        r = threadref_verify(thread);
        if (r < 0)
                return r;

        return match;
}

static int tracked_thread_find_exec_successor(
                TrackedThread *t,
                ThreadRef *ret_main_thread,
                TrackedThread **ret_main_entry) {

        _cleanup_(threadref_done) ThreadRef main_thread = THREADREF_NULL;
        int r;

        assert(t);
        assert(ret_main_thread);
        assert(ret_main_entry);

        TrackedProcess *p = ASSERT_PTR(t->process);

        /* If a non-main thread calls execve(), the kernel kills all other threads of the process and the
         * calling thread takes over the TID of the main thread, keeping its scheduling parameters. To us
         * this looks as if the thread exited, even though it continues to run as the main thread. This
         * checks if this is what happened to t: i.e. t is a non-main thread we promoted, it is gone, its
         * process lives on, and the main thread now has elevated scheduling parameters within what we
         * granted t (see thread_has_promotion_of()).
         * If so, returns > 0, the pinned main thread, and the tracking object of the main thread, if
         * there is one (e.g. because an earlier request for it was refused). Otherwise returns 0.
         *
         * Note that this doesn't touch the event loop, and hence may be called from the watchdog thread
         * too. */

        if (!tracked_thread_promoted(t) || threadref_get_thread_id(&t->thread) == p->pid.pid)
                return 0;

        /* Only if the thread is gone, but the process is still around */
        r = threadref_verify(&t->thread);
        if (r != -ENXIO) {
                if (r < 0 && r != -ESRCH)
                        log_debug_errno(r, "Failed to verify thread " PID_FMT ", ignoring: %m", threadref_get_thread_id(&t->thread));
                return 0;
        }

        r = threadref_set(&main_thread, &p->pid, p->pid.pid);
        if (r < 0) {
                if (!IN_SET(r, -ESRCH, -ENXIO))
                        log_debug_errno(r, "Failed to pin main thread of process " PID_FMT ", ignoring: %m", p->pid.pid);
                return 0;
        }

        r = thread_has_promotion_of(&main_thread, t);
        if (r <= 0) {
                if (r < 0 && !IN_SET(r, -ESRCH, -ENXIO))
                        log_debug_errno(r, "Failed to read scheduling parameters of main thread of process " PID_FMT ", ignoring: %m", p->pid.pid);
                return 0;
        }

        TrackedThread *main_entry = NULL;
        LIST_FOREACH(threads, i, p->threads)
                if (threadref_get_thread_id(&i->thread) == p->pid.pid) {
                        main_entry = i;
                        break;
                }

        *ret_main_thread = TAKE_THREADREF(main_thread);
        *ret_main_entry = main_entry;
        return 1;
}

static int on_thread_exit(sd_event_source *s, int fd, uint32_t revents, void *userdata);

static int tracked_thread_adopt_main_thread(TrackedThread *t) {
        _cleanup_(sd_event_source_disable_unrefp) sd_event_source *exit_event_source = NULL;
        _cleanup_(threadref_done) ThreadRef main_thread = THREADREF_NULL;
        TrackedThread *main_entry, *target;
        int r;

        assert(t);

        TrackedProcess *p = ASSERT_PTR(t->process);
        Manager *m = ASSERT_PTR(p->user->manager);

        /* If t went away because it called execve() and took over the main thread (see
         * tracked_thread_find_exec_successor()), track the main thread in its place, so that the watchdog
         * and suspending still demote it. If the main thread is tracked already, move t's state there
         * (unless it is promoted on its own already) and let the caller forget t. Returns > 0 if t was
         * re-pointed at the main thread, 0 if t should be forgotten. */

        r = tracked_thread_find_exec_successor(t, &main_thread, &main_entry);
        if (r <= 0)
                return 0;

        log_debug("Thread " PID_FMT " of process " PID_FMT " went away, but the main thread has its scheduling parameters now, presumably due to execve(), tracking it instead.",
                  threadref_get_thread_id(&t->thread), p->pid.pid);

        target = main_entry ?: t;

        /* The existing tracking object of the main thread might still refer to the original main thread,
         * hence re-point it, unless it refers to the very same thread anyway. */
        if (target == t || !threadref_equal(&target->thread, &main_thread)) {
                r = manager_watch_exit(m, main_thread.thread.fd, on_thread_exit, target, "thread-exit", &exit_event_source);
                if (r < 0) {
                        log_debug_errno(r, "Failed to watch main thread of process " PID_FMT ", ignoring: %m", p->pid.pid);
                        return 0;
                }

                sd_event_source_disable_unref(target->exit_event_source);
                target->exit_event_source = TAKE_PTR(exit_event_source);

                threadref_done(&target->thread);
                target->thread = TAKE_THREADREF(main_thread);
        }

        if (target == t)
                return 1;

        /* If the main thread was promoted on its own already, keep its own grant: we cannot tell whether t
         * merely exited and the main thread just happens to run with parameters within t's grant, and we
         * must never resume the main thread to more than we granted it. */
        if (!tracked_thread_promoted(main_entry)) {
                main_entry->realtime_priority = t->realtime_priority;
                main_entry->nice_level = t->nice_level;
        }

        return 0;
}

static int on_thread_exit(sd_event_source *s, int fd, uint32_t revents, void *userdata) {
        TrackedThread *t = ASSERT_PTR(userdata);
        TrackedProcess *p = ASSERT_PTR(t->process);
        Manager *m = ASSERT_PTR(p->user->manager);
        pid_t pid = p->pid.pid;
        pid_t tid = threadref_get_thread_id(&t->thread);
        bool forgotten = false;

        /* Log and notify only after releasing the lock again, see on_process_exit() */
        {
                _unused_ _cleanup_(pthread_mutex_unlock_assertp) pthread_mutex_t *locked = pthread_mutex_lock_assert(&m->mutex);

                if (tracked_thread_adopt_main_thread(t) <= 0) {
                        tracked_thread_free(t);

                        /* We only track processes for the sake of their threads, hence forget about the
                         * process too, if this was the last thread */
                        if (!p->threads)
                                tracked_process_free(p);

                        forgotten = true;
                }
        }

        if (forgotten)
                log_debug("Thread " PID_FMT " of process " PID_FMT " exited, forgot it.", tid, pid);

        manager_notify_status(m);
        return 0;
}

static int user_acquire_process(TrackedUser *u, PidRef *pid, Refusal *refusal, TrackedProcess **ret) {
        _cleanup_(pidref_done) PidRef copy = PIDREF_NULL;
        TrackedProcess *p;
        int r;

        assert(u);
        assert(pidref_is_set(pid));
        assert(refusal);
        assert(ret);

        LIST_FOREACH(processes, i, u->processes)
                if (pidref_equal(&i->pid, pid)) {
                        *ret = i;
                        return 0;
                }

        if (u->n_processes >= u->manager->settings.processes_per_user_max) {
                *refusal = REFUSAL_PROCESSES_MAX;
                return -EUSERS;
        }

        r = pidref_copy(pid, &copy);
        if (r < 0)
                return r;

        p = new(TrackedProcess, 1);
        if (!p)
                return -ENOMEM;

        *p = (TrackedProcess) {
                .pid = TAKE_PIDREF(copy),
        };

        r = manager_watch_exit(u->manager, p->pid.fd, on_process_exit, p, "process-exit", &p->exit_event_source);
        if (r < 0) {
                tracked_process_free(p);
                return r;
        }

        p->user = u;
        LIST_PREPEND(processes, u->processes, p);
        u->n_processes++;
        u->manager->n_processes++;

        *ret = p;
        return 0;
}

static int process_acquire_thread(TrackedProcess *p, ThreadRef *thread, Refusal *refusal, TrackedThread **ret) {
        TrackedUser *u;
        TrackedThread *t;
        int r;

        assert(p);
        assert(threadref_is_set(thread));
        assert(refusal);
        assert(ret);

        /* Takes possession of the ThreadRef if a new thread object is allocated */

        LIST_FOREACH(threads, i, p->threads)
                if (threadref_equal(&i->thread, thread)) {
                        *ret = i;
                        return 0;
                }

        u = ASSERT_PTR(p->user);
        if (u->n_threads >= u->manager->settings.threads_per_user_max) {
                *refusal = REFUSAL_THREADS_MAX;
                return -EUSERS;
        }

        t = new(TrackedThread, 1);
        if (!t)
                return -ENOMEM;

        *t = (TrackedThread) {
                .thread = TAKE_THREADREF(*thread),
                .realtime_priority = -1,
        };

        r = manager_watch_exit(u->manager, t->thread.thread.fd, on_thread_exit, t, "thread-exit", &t->exit_event_source);
        if (r < 0) {
                tracked_thread_free(t);
                return r;
        }

        t->process = p;
        LIST_PREPEND(threads, p->threads, t);
        u->n_threads++;
        u->manager->n_threads++;

        *ret = t;
        return 0;
}

static bool thread_relevant(TrackedThread *t, bool reset) {
        int r;

        assert(t);

        /* This checks if a thread still matters to us, i.e. if its TID still refers to the same thread and
         * if it is still high priority or realtime. Called with the lock taken, hence logs only at debug
         * level, since logging might block, and the watchdog thread might be waiting for the lock. */

        /* Did the thread die, or did its TID get recycled? */
        r = threadref_verify(&t->thread);
        if (r < 0) {
                if (!IN_SET(r, -ESRCH, -ENXIO))
                        log_debug_errno(r, "Failed to verify thread " PID_FMT ", forgetting it: %m", threadref_get_thread_id(&t->thread));
                return false;
        }

        /* If suspended, don't verify scheduling unless it's a reset. */
        if (t->process->user->manager->suspended && !reset)
                return true;

        r = thread_is_promoted(&t->thread);
        if (r < 0) {
                if (!IN_SET(r, -ESRCH, -ENXIO))
                        log_debug_errno(r, "Failed to read scheduling parameters of thread " PID_FMT ", forgetting it: %m", threadref_get_thread_id(&t->thread));
                return false;
        }

        return r > 0;
}

static void manager_gc(Manager *m, bool reset) {
        TrackedUser *u;

        assert(m);

        /* Forgets about threads that are gone or not realtime/high priority anymore. Must be called with the
         * lock taken, from the main thread. */

        /* Clean up all users, processes, threads we don't need to keep track of anymore */

        HASHMAP_FOREACH(u, m->users) {
                LIST_FOREACH(processes, p, u->processes) {
                        LIST_FOREACH(threads, t, p->threads)
                                if (!thread_relevant(t, reset) &&
                                    tracked_thread_adopt_main_thread(t) <= 0)
                                        tracked_thread_free(t);

                        if (!p->threads)
                                tracked_process_free(p);
                }

                if (!u->processes && !user_in_burst(u))
                        tracked_user_free(u);
        }
}

void thread_snapshot_done(ThreadSnapshot *s) {
        assert(s);

        threadref_done(&s->thread);
}

void thread_snapshot_array_free(ThreadSnapshot *array, size_t n) {
        FOREACH_ARRAY(i, array, n)
                thread_snapshot_done(i);

        free(array);
}

static int thread_snapshot_take(const TrackedThread *t, ThreadSnapshot *ret) {
        _cleanup_(threadref_done) ThreadRef copy = THREADREF_NULL;
        int r;

        assert(t);
        assert(ret);

        r = threadref_copy(&t->thread, &copy);
        if (r < 0)
                return r;

        *ret = (ThreadSnapshot) {
                .uid = t->process->user->uid,
                .thread = TAKE_THREADREF(copy),
                .realtime_priority = t->realtime_priority,
                .nice_level = t->nice_level,
        };

        return 0;
}

int manager_snapshot_threads(Manager *m, uid_t uid, ThreadSnapshot **ret, size_t *ret_n) {
        ThreadSnapshot *snapshots = NULL;
        size_t n_snapshots = 0;
        TrackedUser *u;
        int r;

        assert(m);
        assert(ret);
        assert(ret_n);

        CLEANUP_ARRAY(snapshots, n_snapshots, thread_snapshot_array_free);

        _unused_ _cleanup_(pthread_mutex_unlock_assertp) pthread_mutex_t *locked = pthread_mutex_lock_assert(&m->mutex);

        /* Don't report threads that are gone or have been demoted by others in the meantime */
        manager_gc(m, /* reset= */ false);

        HASHMAP_FOREACH(u, m->users) {
                if (uid_is_valid(uid) && u->uid != uid)
                        continue;

                LIST_FOREACH(processes, p, u->processes)
                        LIST_FOREACH(threads, t, p->threads) {
                                /* Skip threads we never successfully promoted */
                                if (!tracked_thread_promoted(t))
                                        continue;

                                if (!GREEDY_REALLOC(snapshots, n_snapshots + 1))
                                        return -ENOMEM;

                                r = thread_snapshot_take(t, snapshots + n_snapshots);
                                if (r < 0)
                                        return r;

                                n_snapshots++;
                        }
        }

        *ret_n = n_snapshots;
        *ret = TAKE_PTR(snapshots);
        n_snapshots = 0;
        return 0;
}

static int self_set_realtime(int policy, int priority) {
        return RET_NERRNO(sched_setscheduler(/* pid= */ 0, policy|SCHED_RESET_ON_FORK, &(const struct sched_param) { .sched_priority = priority }));
}

static void self_drop_realtime(int nice_level) {
        if (sched_setscheduler(/* pid= */ 0, SCHED_OTHER, &(const struct sched_param) {}) < 0)
                log_warning_errno(errno, "Failed to reset scheduling policy to SCHED_OTHER, ignoring: %m");

        if (setpriority(PRIO_PROCESS, /* who= */ 0, nice_level) < 0)
                log_warning_errno(errno, "Failed to reset nice level to %i, ignoring: %m", nice_level);
}

static int process_verify_user(TrackedProcess *p) {
        struct pidfd_info info;
        int r;

        assert(p);

        r = pidref_get_credentials(&p->pid, &info);
        if (r < 0)
                return r;

        return info.euid == p->user->uid ? 0 : -EPERM;
}

static int process_verify_rttime(TrackedProcess *p) {
        struct rlimit rl;
        int r;

        assert(p);

        /* Verifies that RLIMIT_RTTIME is set for the specified process */

        r = pidref_getrlimit(&p->pid, RLIMIT_RTTIME, &rl);
        if (r < 0)
                return r;

        if (rl.rlim_max == RLIM_INFINITY || rl.rlim_max > p->user->manager->settings.rttime_max)
                return -ERANGE;

        return 0;
}

static int thread_verify(TrackedThread *t, bool check_rttime) {
        int r;

        assert(t);

        r = process_verify_user(t->process);
        if (r < 0)
                return r;

        if (check_rttime) {
                r = process_verify_rttime(t->process);
                if (r < 0)
                        return r;
        }

        /* Finally, make sure neither the PID nor the TID were recycled while we were looking at them */
        return threadref_verify(&t->thread);
}

static int thread_reset(pid_t tid) {
        int r = 0;

        /* Called with the lock taken, possibly from the watchdog thread, hence only logs at debug level:
         * logging might block if journald is starved by realtime threads. */

        // FIXME: We'd much prefer to do this via a thread pidfd, but the kernel provides no pidfd based
        // equivalent of sched_setscheduler() and setpriority(), hence we have to address the thread by TID.
        // Callers validate the TID via threadref_verify() before (and possibly after) calling us, but the TID
        // might still be recycled in between, in which case we'd reset some other thread. (Since we only
        // ever demote here that's not too bad, but still.)
        if (sched_setscheduler(tid, SCHED_OTHER, &(const struct sched_param) {}) < 0) {
                if (errno != ESRCH)
                        log_debug_errno(errno, "Failed to reset scheduling policy of thread " PID_FMT " to SCHED_OTHER: %m", tid);
                RET_GATHER(r, -errno);
        }

        if (setpriority(PRIO_PROCESS, tid, /* prio= */ 0) < 0) {
                if (errno != ESRCH)
                        log_debug_errno(errno, "Failed to reset nice level of thread " PID_FMT " to 0: %m", tid);
                RET_GATHER(r, -errno);
        }

        return r;
}

static void log_thread_demoted(uid_t uid, pid_t pid, pid_t tid) {
        log_struct(LOG_NOTICE,
                   LOG_MESSAGE_ID(SD_MESSAGE_RTWATCH_DEMOTED_STR),
                   LOG_MESSAGE("Demoted thread " PID_FMT " of process " PID_FMT " owned by UID " UID_FMT ".", tid, pid, uid),
                   LOG_ITEM("OBJECT_PID=" PID_FMT, pid),
                   LOG_ITEM("RTWATCH_UID=" UID_FMT, uid),
                   LOG_ITEM("RTWATCH_PID=" PID_FMT, pid),
                   LOG_ITEM("RTWATCH_TID=" PID_FMT, tid));
}

static void log_thread_realtime(uid_t uid, pid_t pid, pid_t tid, int priority) {
        log_struct(LOG_INFO,
                   LOG_MESSAGE_ID(SD_MESSAGE_RTWATCH_REALTIME_STR),
                   LOG_MESSAGE("Made thread " PID_FMT " of process " PID_FMT " owned by UID " UID_FMT " realtime at priority %i.",
                               tid, pid, uid, priority),
                   LOG_ITEM("OBJECT_PID=" PID_FMT, pid),
                   LOG_ITEM("RTWATCH_UID=" UID_FMT, uid),
                   LOG_ITEM("RTWATCH_PID=" PID_FMT, pid),
                   LOG_ITEM("RTWATCH_TID=" PID_FMT, tid),
                   LOG_ITEM("RTWATCH_PRIORITY=%i", priority));
}

static void log_thread_high_priority(uid_t uid, pid_t pid, pid_t tid, int nice_level) {
        log_struct(LOG_INFO,
                   LOG_MESSAGE_ID(SD_MESSAGE_RTWATCH_HIGH_PRIORITY_STR),
                   LOG_MESSAGE("Made thread " PID_FMT " of process " PID_FMT " owned by UID " UID_FMT " high priority at nice level %i.",
                               tid, pid, uid, nice_level),
                   LOG_ITEM("OBJECT_PID=" PID_FMT, pid),
                   LOG_ITEM("RTWATCH_UID=" UID_FMT, uid),
                   LOG_ITEM("RTWATCH_PID=" PID_FMT, pid),
                   LOG_ITEM("RTWATCH_TID=" PID_FMT, tid),
                   LOG_ITEM("RTWATCH_NICE_LEVEL=%i", nice_level));
}

/* We collect the threads we demoted, and only log about them after we are done demoting, and after
 * releasing the lock: logging might block, in particular if journald is starved by realtime threads, and
 * we want to demote things as quickly as possible, and not block the watchdog thread. */
typedef struct DemotedThread {
        uid_t uid;
        pid_t pid;
        pid_t tid;
} DemotedThread;

typedef struct DemotedThreads {
        DemotedThread *threads;
        size_t n_threads;
        unsigned n_demoted; /* Might be larger than n_threads, if we ran out of memory */
} DemotedThreads;

static void demoted_threads_add(DemotedThreads *d, uid_t uid, pid_t pid, pid_t tid) {
        assert(d);

        d->n_demoted++;

        /* If we run out of memory we just don't log about the thread, there's nothing else we can do */
        if (!GREEDY_REALLOC(d->threads, d->n_threads + 1))
                return;

        d->threads[d->n_threads++] = (DemotedThread) {
                .uid = uid,
                .pid = pid,
                .tid = tid,
        };
}

static void demoted_threads_log(const DemotedThreads *d) {
        assert(d);

        FOREACH_ARRAY(i, d->threads, d->n_threads)
                log_thread_demoted(i->uid, i->pid, i->tid);

        log_notice("Demoted %u threads.", d->n_demoted);
}

static void demoted_threads_done(DemotedThreads *d) {
        assert(d);

        d->threads = mfree(d->threads);
        d->n_threads = 0;
        d->n_demoted = 0;
}

static int thread_vanished(TrackedThread *t) {
        int r;

        assert(t);

        /* Called if acting on the thread via its TID failed with ESRCH, i.e. the thread went away after we
         * verified it. Determines whether the whole process went away (-ESRCH), or just the thread
         * (-ENXIO). */

        r = threadref_verify(&t->thread);
        return r < 0 ? r : -ENXIO;
}

static int thread_set_realtime_internal(TrackedThread *t, int priority) {
        int r;

        assert(t);

        /* Let's make sure that everything is alright before we make the thread realtime */
        r = thread_verify(t, /* check_rttime= */ true);
        if (r < 0)
                return r;

        /* Ok, everything seems to be in order, now, let's do it */
        // FIXME: We'd much prefer to do this via the thread pidfd, but the kernel provides no pidfd based
        // equivalent of sched_setscheduler(), hence we have to address the thread by TID. We validate it via
        // threadref_verify() before and after, and undo things if the latter fails, but there's a window
        // during which the TID might be recycled and some other thread is made realtime.
        if (sched_setscheduler(threadref_get_thread_id(&t->thread),
                               t->process->user->manager->settings.sched_policy|SCHED_RESET_ON_FORK,
                               &(const struct sched_param) { .sched_priority = priority }) < 0) {
                if (errno == ESRCH)
                        return thread_vanished(t);

                return -errno;
        }

        /* We do some sanity checks afterwards, to verify that the caller didn't play games with us and
         * replaced the process behind the PID */
        r = thread_verify(t, /* check_rttime= */ true);
        if (r < 0) {
                (void) thread_reset(threadref_get_thread_id(&t->thread));
                return r;
        }

        return 0;
}

static int thread_set_realtime(TrackedThread *t, int priority) {
        int r;

        assert(t);

        const Settings *s = &t->process->user->manager->settings;

        /* The priority has been validated by manager_verify_realtime_priority() already */

        /* Temporarily become a realtime process. We do this to make sure that our verification code is not
         * preempted by an evil client's code which might have gotten RT through us. */
        r = self_set_realtime(s->sched_policy, s->our_realtime_priority);
        if (r < 0) {
                /* This is our own failure, not the client's, hence log about it, even though we are called
                 * with the lock taken. This only happens if we are misconfigured. We report it as EPERM to
                 * the client, which manager_log_request_failure() doesn't log about again. */
                log_error_errno(r, "Failed to make ourselves realtime: %m");
                return -EPERM;
        }

        r = thread_set_realtime_internal(t, priority);
        self_drop_realtime(s->our_nice_level);
        return r;
}

static int thread_set_high_priority_internal(TrackedThread *t, int nice_level) {
        int r;

        assert(t);

        /* Let's make sure that everything is alright before we make the thread high priority */
        r = thread_verify(t, /* check_rttime= */ false);
        if (r < 0)
                return r;

        /* Ok, everything seems to be in order, now, let's do it */
        // FIXME: We'd much prefer to do this via the thread pidfd, but the kernel provides no pidfd based
        // equivalent of sched_setscheduler() and setpriority(), hence we have to address the thread by TID.
        // We validate it via threadref_verify() before and after, and undo things if the latter fails, but
        // there's a window during which the TID might be recycled and some other thread is made high
        // priority.
        if (sched_setscheduler(threadref_get_thread_id(&t->thread), SCHED_OTHER|SCHED_RESET_ON_FORK, &(const struct sched_param) {}) < 0) {
                if (errno == ESRCH)
                        return thread_vanished(t);

                return -errno;
        }

        if (setpriority(PRIO_PROCESS, threadref_get_thread_id(&t->thread), nice_level) < 0) {
                if (errno == ESRCH)
                        return thread_vanished(t);

                return -errno;
        }

        r = thread_verify(t, /* check_rttime= */ false);
        if (r < 0) {
                (void) thread_reset(threadref_get_thread_id(&t->thread));
                return r;
        }

        return 0;
}

static int thread_set_high_priority(TrackedThread *t, int nice_level) {
        int r;

        assert(t);

        const Settings *s = &t->process->user->manager->settings;

        /* The nice level has been validated by manager_verify_nice_level() already */

        /* Temporarily become a realtime process, see above */
        r = self_set_realtime(s->sched_policy, s->our_realtime_priority);
        if (r < 0) {
                log_error_errno(r, "Failed to make ourselves realtime: %m");
                return -EPERM; /* see thread_set_realtime() */
        }

        r = thread_set_high_priority_internal(t, nice_level);
        self_drop_realtime(s->our_nice_level);
        return r;
}

static int thread_resume(TrackedThread *t) {
        assert(t);
        assert(tracked_thread_promoted(t));

        if (t->realtime_priority >= 0)
                return thread_set_realtime(t, t->realtime_priority);

        return thread_set_high_priority(t, t->nice_level);
}

static bool manager_in_canary_refusal(Manager *m) {
        assert(m);

        return manager_now(m) < m->refuse_until;
}

static int manager_lookup_client(Manager *m, uid_t uid, const ThreadRef *thread, Refusal *refusal, TrackedThread **ret) {
        _cleanup_(threadref_done) ThreadRef copy = THREADREF_NULL;
        TrackedUser *u = NULL;   /* avoid false maybe-uninitialized warning */
        TrackedProcess *p = NULL;
        int r;

        assert(m);
        assert(threadref_is_set(thread));
        assert(refusal);
        assert(ret);

        /* Find or create user structure */
        r = manager_acquire_user(m, uid, refusal, &u);
        if (r < 0)
                return r;

        r = threadref_copy(thread, &copy);
        if (r < 0)
                return r;

        /* Find or create process structure */
        r = user_acquire_process(u, &copy.process, refusal, &p);
        if (r < 0)
                return r;

        /* Find or create thread structure */
        return process_acquire_thread(p, &copy, refusal, ret);
}

static int manager_verify_realtime_priority(Manager *m, uint32_t priority) {
        assert(m);

        if (priority > INT_MAX || !sched_priority_is_valid(m->settings.sched_policy, (int) priority))
                return -EINVAL;

        /* We always want to be able to get a higher RT priority than the client */
        if ((int) priority >= m->settings.our_realtime_priority ||
            (int) priority > m->settings.max_realtime_priority)
                return -EPERM;

        return 0;
}

static int manager_verify_nice_level(Manager *m, int nice_level) {
        assert(m);

        if (!nice_is_valid(nice_level))
                return -EINVAL;

        if (nice_level < m->settings.min_nice_level)
                return -EPERM;

        return 0;
}

static int manager_snapshot_for_event(Manager *m, TrackedThread *t, ThreadSnapshot *ret) {
        int r;

        assert(m);
        assert(t);
        assert(ret);

        /* Returns > 0 if there are subscribers to tell about the thread, and the snapshot was taken */

        if (set_isempty(m->watch_links)) {
                *ret = THREAD_SNAPSHOT_NULL;
                return 0;
        }

        r = thread_snapshot_take(t, ret);
        if (r < 0) {
                /* Only debug level, since we are called with the lock taken */
                log_debug_errno(r, "Failed to take snapshot of thread for event, ignoring: %m");
                *ret = THREAD_SNAPSHOT_NULL;
                return 0;
        }

        return 1;
}

static int manager_log_request_failure(int error, Refusal refusal, uid_t uid, const ThreadRef *thread, const char *what) {
        assert(error < 0);
        assert(thread);
        assert(what);

        /* Called after the lock was released again, see Refusal */

        if (refusal >= 0) {
                log_refusal(refusal, uid);
                return error;
        }

        /* Don't log about errors caused by the client, they are reported back to it anyway */
        if (IN_SET(error, -ESRCH, -ENXIO, -EPERM, -EACCES, -ERANGE, -EAGAIN))
                return error;

        return log_error_errno(error, "Failed to make thread " PID_FMT " of process " PID_FMT " %s: %m",
                               threadref_get_thread_id(thread), thread->process.pid, what);
}

static int manager_make_thread_realtime_and_snapshot(
                Manager *m,
                uid_t uid,
                const ThreadRef *thread,
                int priority,
                Refusal *refusal,
                ThreadSnapshot *ret_snapshot) {

        TrackedThread *t;
        int r;

        assert(m);
        assert(refusal);
        assert(ret_snapshot);

        /* Note that nothing called from here logs above debug level (except if syscalls on ourselves or on
         * already verified threads fail unexpectedly), since the watchdog thread might be waiting for the
         * lock. The caller logs after releasing it again, see Refusal. */

        _unused_ _cleanup_(pthread_mutex_unlock_assertp) pthread_mutex_t *locked = pthread_mutex_lock_assert(&m->mutex);

        /* We garbage collect on every call */
        manager_gc(m, /* reset= */ false);

        if (manager_in_canary_refusal(m)) {
                *refusal = REFUSAL_LOCKUP;
                return -EOWNERDEAD;
        }

        r = manager_lookup_client(m, uid, thread, refusal, &t);
        if (r < 0)
                return r;

        /* Make sure users don't flood us with requests */
        if (!user_verify_burst(t->process->user)) {
                *refusal = REFUSAL_BURST;
                return -EBUSY;
        }

        if (m->suspended)
                return -EAGAIN;

        r = thread_set_realtime(t, priority);
        if (r < 0)
                return r;

        t->realtime_priority = priority;
        t->nice_level = 0;

        return manager_snapshot_for_event(m, t, ret_snapshot);
}

int manager_make_thread_realtime(Manager *m, uid_t uid, const ThreadRef *thread, uint32_t priority) {
        _cleanup_(thread_snapshot_done) ThreadSnapshot snapshot = THREAD_SNAPSHOT_NULL;
        int r;

        assert(m);

        /* Validate the request before we allocate anything for it, or account it to the user */
        r = manager_verify_realtime_priority(m, priority);
        if (r < 0)
                return r;

        Refusal refusal = _REFUSAL_INVALID;
        r = manager_make_thread_realtime_and_snapshot(m, uid, thread, (int) priority, &refusal, &snapshot);
        if (r < 0)
                return manager_log_request_failure(r, refusal, uid, thread, "realtime");

        log_thread_realtime(uid, thread->process.pid, threadref_get_thread_id(thread), (int) priority);

        /* Tell subscribers only after we released the lock, see thread_build_json() */
        if (r > 0)
                manager_send_thread_event(m, WATCH_EVENT_REALTIME, &snapshot);

        return 0;
}

static int manager_make_thread_high_priority_and_snapshot(
                Manager *m,
                uid_t uid,
                const ThreadRef *thread,
                int nice_level,
                Refusal *refusal,
                ThreadSnapshot *ret_snapshot) {

        TrackedThread *t;
        int r;

        assert(m);
        assert(refusal);
        assert(ret_snapshot);

        /* Must not log, see manager_make_thread_realtime_and_snapshot() */

        _unused_ _cleanup_(pthread_mutex_unlock_assertp) pthread_mutex_t *locked = pthread_mutex_lock_assert(&m->mutex);

        manager_gc(m, /* reset= */ false);

        if (manager_in_canary_refusal(m)) {
                *refusal = REFUSAL_LOCKUP;
                return -EOWNERDEAD;
        }

        r = manager_lookup_client(m, uid, thread, refusal, &t);
        if (r < 0)
                return r;

        if (!user_verify_burst(t->process->user)) {
                *refusal = REFUSAL_BURST;
                return -EBUSY;
        }

        if (m->suspended)
                return -EAGAIN;

        r = thread_set_high_priority(t, nice_level);
        if (r < 0)
                return r;

        t->realtime_priority = -1; /* thread_set_high_priority() switched it to SCHED_OTHER */
        t->nice_level = nice_level;

        return manager_snapshot_for_event(m, t, ret_snapshot);
}

int manager_make_thread_high_priority(Manager *m, uid_t uid, const ThreadRef *thread, int32_t nice_level) {
        _cleanup_(thread_snapshot_done) ThreadSnapshot snapshot = THREAD_SNAPSHOT_NULL;
        int r;

        assert(m);

        r = manager_verify_nice_level(m, nice_level);
        if (r < 0)
                return r;

        Refusal refusal = _REFUSAL_INVALID;
        r = manager_make_thread_high_priority_and_snapshot(m, uid, thread, nice_level, &refusal, &snapshot);
        if (r < 0)
                return manager_log_request_failure(r, refusal, uid, thread, "high priority");

        log_thread_high_priority(uid, thread->process.pid, threadref_get_thread_id(thread), nice_level);

        if (r > 0)
                manager_send_thread_event(m, WATCH_EVENT_HIGH_PRIORITY, &snapshot);

        return 0;
}

static void manager_reset_known_unlocked(Manager *m, DemotedThreads *d) {
        TrackedUser *u;
        int r;

        assert(m);
        assert(d);

        HASHMAP_FOREACH(u, m->users)
                LIST_FOREACH(processes, p, u->processes)
                        LIST_FOREACH(threads, t, p->threads) {
                                if (!tracked_thread_promoted(t))
                                        continue;

                                /* Only check that the thread is still the one we promoted, but not its
                                 * owner: if it changed its UID since, we still want to demote it. */
                                pid_t tid = threadref_get_thread_id(&t->thread);
                                r = threadref_verify(&t->thread);
                                if (r == -ENXIO) {
                                        _cleanup_(threadref_done) ThreadRef main_thread = THREADREF_NULL;
                                        TrackedThread *main_entry;

                                        /* The thread might have called execve() and taken over the main
                                         * thread, and we might not have noticed yet (in particular if we
                                         * are called from the watchdog thread, because the main loop is
                                         * starved). Demote the main thread then, unless it is tracked as
                                         * promoted already, in which case it is handled on its own. We leave
                                         * the tracking objects alone here, since we might not be called
                                         * from the main thread: manager_gc() will forget t later. */
                                        if (tracked_thread_find_exec_successor(t, &main_thread, &main_entry) <= 0)
                                                continue;
                                        if (main_entry &&
                                            tracked_thread_promoted(main_entry) &&
                                            threadref_equal(&main_entry->thread, &main_thread))
                                                continue;

                                        tid = threadref_get_thread_id(&main_thread);
                                } else if (r < 0)
                                        continue;

                                if (thread_reset(tid) < 0)
                                        continue;

                                demoted_threads_add(d, u->uid, p->pid.pid, tid);
                        }
}

static int process_reset_all_threads(uid_t uid, const PidRef *pid, DemotedThreads *demoted) {
        _cleanup_closedir_ DIR *d = NULL;
        int ret = 0, r;

        assert(pidref_is_set(pid));
        assert(demoted);

        /* Demotes all realtime threads of the specified process. Returns -ESRCH if the process went away.
         * Failures to handle individual threads are gathered and returned, but don't stop us from
         * processing the remaining threads. */

        const char *path = procfs_file_alloca(pid->pid, "task");
        d = opendir(path);
        if (!d) {
                r = -errno;
                if (r == -ENOENT)
                        return -ESRCH;

                return log_debug_errno(r, "Failed to open '%s': %m", path);
        }

        FOREACH_DIRENT(de, d, return -errno) {
                pid_t tid;
                int policy;

                if (!IN_SET(de->d_type, DT_DIR, DT_UNKNOWN))
                        continue;

                if (parse_pid(de->d_name, &tid) < 0)
                        continue;

                _cleanup_(threadref_done) ThreadRef thread = THREADREF_NULL;
                r = threadref_set(&thread, pid, tid);
                if (r == -ENXIO) /* Thread went away, that's fine */
                        continue;
                if (r == -ESRCH) /* Process went away, no point in looking further */
                        return r;
                if (r < 0) {
                        RET_GATHER(ret, log_debug_errno(r, "Failed to pin thread " PID_FMT ": %m", tid));
                        continue;
                }

                policy = RET_NERRNO(sched_getscheduler(tid));
                if (policy == -ESRCH) /* Thread went away */
                        continue;
                if (policy < 0) {
                        RET_GATHER(ret, log_debug_errno(policy, "Failed to read scheduling policy of thread " PID_FMT ": %m", tid));
                        continue;
                }

                /* Make sure the TID wasn't recycled before we act on the policy we just read */
                r = threadref_verify(&thread);
                if (r == -ENXIO)
                        continue;
                if (r == -ESRCH)
                        return r;
                if (r < 0) {
                        RET_GATHER(ret, r);
                        continue;
                }

                if (!IN_SET(policy & ~SCHED_RESET_ON_FORK, SCHED_FIFO, SCHED_RR))
                        continue;

                r = thread_reset(tid);
                if (r < 0) {
                        if (r != -ESRCH)
                                RET_GATHER(ret, r);
                        continue;
                }

                demoted_threads_add(demoted, uid, pid->pid, tid);
        }

        return ret;
}

static int manager_reset_all_unlocked(Manager *m, DemotedThreads *demoted) {
        _cleanup_closedir_ DIR *d = NULL;
        int ret = 0, r;

        assert(m);
        assert(demoted);

        /* Goes through /proc/ and demotes *all* realtime threads to SCHED_OTHER. Unexpected errors are
         * collected and the first one returned, but don't stop us from processing the remaining
         * processes. The demoted threads are added to 'demoted' in either case. We are called with the lock
         * taken, possibly from the watchdog thread, hence we only log at debug level here, and leave it to
         * the caller to log about the returned error after releasing the lock. */

        r = proc_dir_open(&d);
        if (r < 0)
                return log_debug_errno(r, "Failed to open /proc/: %m");

        for (;;) {
                pid_t pid;

                r = proc_dir_read(d, &pid);
                if (r < 0) {
                        RET_GATHER(ret, log_debug_errno(r, "Failed to enumerate processes: %m"));
                        break;
                }
                if (r == 0)
                        break;

                if (pid == getpid_cached() || pid == 1)
                        continue;

                _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;
                r = pidref_set_pid(&pidref, pid);
                if (r == -ESRCH)
                        continue;
                if (r < 0) {
                        RET_GATHER(ret, log_debug_errno(r, "Failed to pin process " PID_FMT ": %m", pid));
                        continue;
                }

                /* Never touch kernel threads, they are owned by root, but even if we are told to demote
                 * root's threads, these are off limits. */
                r = pidref_is_kernel_thread(&pidref);
                if (r == -ESRCH)
                        continue;
                if (r < 0) {
                        RET_GATHER(ret, log_debug_errno(r, "Failed to determine if process " PID_FMT " is a kernel thread: %m", pid));
                        continue;
                }
                if (r > 0)
                        continue;

                struct pidfd_info info;
                r = pidref_get_credentials(&pidref, &info);
                if (r == -ESRCH)
                        continue;
                if (r < 0) {
                        RET_GATHER(ret, log_debug_errno(r, "Failed to determine owner of process " PID_FMT ": %m", pid));
                        continue;
                }

                if (!m->settings.canary_demote_root && info.euid == 0) {
                        log_debug("Process " PID_FMT " is owned by root, not demoting.", pid);
                        continue;
                }

                r = process_reset_all_threads(info.euid, &pidref, demoted);
                if (r < 0 && r != -ESRCH)
                        RET_GATHER(ret, log_debug_errno(r, "Failed to demote all realtime threads of process " PID_FMT ": %m", pid));
        }

        return ret;
}

void manager_reset_known(Manager *m) {
        _cleanup_(demoted_threads_done) DemotedThreads d = {};

        assert(m);

        {
                _unused_ _cleanup_(pthread_mutex_unlock_assertp) pthread_mutex_t *locked = pthread_mutex_lock_assert(&m->mutex);

                manager_reset_known_unlocked(m, &d);
                manager_gc(m, /* reset= */ true);
        }

        demoted_threads_log(&d);
        manager_send_event(m, WATCH_EVENT_RESET_KNOWN, d.n_demoted, /* refuse_until= */ USEC_INFINITY);
}

int manager_reset_all(Manager *m) {
        _cleanup_(demoted_threads_done) DemotedThreads d = {};
        int r;

        assert(m);

        {
                _unused_ _cleanup_(pthread_mutex_unlock_assertp) pthread_mutex_t *locked = pthread_mutex_lock_assert(&m->mutex);

                r = manager_reset_all_unlocked(m, &d);
                manager_gc(m, /* reset= */ true);
        }

        demoted_threads_log(&d);
        if (r < 0)
                log_warning_errno(r, "Failed to demote some realtime threads: %m");

        /* Even if we failed for some processes, let watchers know about the threads we did demote */
        manager_send_event(m, WATCH_EVENT_RESET_ALL, d.n_demoted, /* refuse_until= */ USEC_INFINITY);
        return r;
}

static void watchdog_take_action(Manager *m, usec_t n) {
        _cleanup_(demoted_threads_done) DemotedThreads d = {};
        int r = 0;

        assert(m);

        /* Demote first, and log only afterwards, after releasing the lock: journald might be one of the
         * processes starved by the realtime threads, hence logging might block. */
        {
                _unused_ _cleanup_(pthread_mutex_unlock_assertp) pthread_mutex_t *locked = pthread_mutex_lock_assert(&m->mutex);

                m->refuse_until = usec_add(n, m->settings.canary_refuse);

                if (m->settings.canary_demote_unknown)
                        r = manager_reset_all_unlocked(m, &d);
                else
                        manager_reset_known_unlocked(m, &d);

                m->watchdog_n_demoted = d.n_demoted;
        }

        /* We may not talk to Varlink clients from this thread, hence let the main thread know */
        if (eventfd_write(m->watchdog_action_fd, /* value= */ 1) < 0)
                log_warning_errno(errno, "Failed to write to watchdog action eventfd, ignoring: %m");

        demoted_threads_log(&d);
        if (r < 0)
                log_warning_errno(r, "Failed to demote some realtime threads, ignoring: %m");

        log_struct(LOG_WARNING,
                   LOG_MESSAGE_ID(SD_MESSAGE_RTWATCH_CANARY_STARVING_STR),
                   LOG_MESSAGE("Realtime threads are starving the system, demoted %u threads, refusing further requests for %s.",
                               d.n_demoted, FORMAT_TIMESPAN(m->settings.canary_refuse, USEC_PER_SEC)),
                   LOG_ITEM("RTWATCH_DEMOTED_THREADS=%u", d.n_demoted),
                   LOG_ITEM("RTWATCH_REFUSE_USEC=" USEC_FMT, m->settings.canary_refuse));
}

static void watchdog_fail(Manager *m) {
        assert(m);

        /* Without the watchdog thread we cannot supervise realtime threads anymore. Let the main thread know,
         * so that it demotes everything and exits. */

        {
                _unused_ _cleanup_(pthread_mutex_unlock_assertp) pthread_mutex_t *locked = pthread_mutex_lock_assert(&m->mutex);

                m->watchdog_failed = true;
        }

        if (eventfd_write(m->watchdog_action_fd, /* value= */ 1) < 0)
                log_error_errno(errno, "Failed to notify main thread about watchdog failure: %m");
}

static void* watchdog_thread(void *userdata) {
        Manager *m = ASSERT_PTR(userdata);
        int r;

        /* The watchdog runs at a very high realtime priority, and checks if the main loop (which runs at
         * SCHED_OTHER) still gets CPU time. If it does not it demotes the realtime threads we know of (or
         * all of them). Note that this function runs in a separate thread, hence be careful with accessing
         * shared state: everything that is changed by the main thread must be accessed only with the
         * mutex taken. Settings are only written before the thread is started, hence are fine to access
         * without the lock. */

        r = self_set_realtime(m->settings.sched_policy, WATCHDOG_REALTIME_PRIORITY);
        if (r < 0)
                log_warning_errno(r, "Failed to make watchdog thread realtime, ignoring: %m");

        log_debug("Watchdog thread running.");

        usec_t last_cheep = now(CLOCK_MONOTONIC);
        for (;;) {
                enum {
                        POLLFD_CANARY,
                        POLLFD_QUIT,
                        _POLLFD_MAX,
                };

                struct pollfd pollfd[_POLLFD_MAX] = {
                        [POLLFD_CANARY] = { .fd = m->canary_fd,        .events = POLLIN },
                        [POLLFD_QUIT]   = { .fd = m->watchdog_quit_fd, .events = POLLIN },
                };

                usec_t deadline = usec_add(last_cheep, m->settings.canary_watchdog);

                r = ppoll_usec(pollfd, ELEMENTSOF(pollfd), usec_sub_unsigned(deadline, now(CLOCK_MONOTONIC)));
                if (r == -EINTR)
                        continue;
                if (r < 0) {
                        log_error_errno(r, "Failed to wait for canary: %m");
                        watchdog_fail(m);
                        break;
                }

                usec_t n = now(CLOCK_MONOTONIC);

                if (pollfd[POLLFD_QUIT].revents != 0) {
                        log_debug("Exiting watchdog thread.");
                        break;
                }

                if (pollfd[POLLFD_CANARY].revents != 0) {
                        eventfd_t value;

                        if (eventfd_read(m->canary_fd, &value) < 0) {
                                log_error_errno(errno, "Failed to read from canary eventfd: %m");
                                watchdog_fail(m);
                                break;
                        }

                        last_cheep = n;
                        continue;
                }

                if (n < deadline)
                        continue;

                last_cheep = n;
                watchdog_take_action(m, n);
        }

        return NULL;
}

static int on_canary_cheep(sd_event_source *s, uint64_t usec, void *userdata);

static int manager_arm_canary_timer(Manager *m) {
        assert(m);

        return event_reset_time_relative(
                        m->event,
                        &m->canary_event_source,
                        CLOCK_MONOTONIC,
                        m->settings.canary_cheep,
                        /* accuracy= */ (m->settings.canary_watchdog - m->settings.canary_cheep) / 2,
                        on_canary_cheep,
                        m,
                        /* priority= */ SD_EVENT_PRIORITY_NORMAL,
                        "canary-cheep",
                        /* force_reset= */ true);
}

static int on_canary_cheep(sd_event_source *s, uint64_t usec, void *userdata) {
        Manager *m = ASSERT_PTR(userdata);
        int r;

        if (eventfd_write(m->canary_fd, /* value= */ 1) < 0)
                log_warning_errno(errno, "Failed to write to canary eventfd, ignoring: %m");

        r = manager_arm_canary_timer(m);
        if (r < 0)
                return log_error_errno(r, "Failed to rearm canary timer: %m");

        return 0;
}

static int on_watchdog_action(sd_event_source *s, int fd, uint32_t revents, void *userdata) {
        Manager *m = ASSERT_PTR(userdata);
        unsigned n_demoted;
        usec_t refuse_until;
        eventfd_t value;
        bool failed;

        if (eventfd_read(fd, &value) < 0) {
                if (ERRNO_IS_TRANSIENT(errno))
                        return 0;

                return log_error_errno(errno, "Failed to read from watchdog action eventfd: %m");
        }

        {
                _unused_ _cleanup_(pthread_mutex_unlock_assertp) pthread_mutex_t *locked = pthread_mutex_lock_assert(&m->mutex);

                /* Only copy the data out here, and send the event after unlocking, see
                 * manager_send_event() */
                failed = m->watchdog_failed;
                n_demoted = m->watchdog_n_demoted;
                refuse_until = m->refuse_until;
        }

        if (failed) {
                /* We cannot supervise realtime threads without the watchdog, hence exit. run() demotes all
                 * threads we know about before exiting. */
                log_error("Watchdog thread failed, exiting.");
                return sd_event_exit(m->event, -EIO);
        }

        manager_send_event(m, WATCH_EVENT_STARVING, n_demoted, refuse_until);
        return 0;
}

static void manager_stop_canary(Manager *m) {
        int r;

        assert(m);

        (void) event_source_disable(m->canary_event_source);

        if (m->watchdog_thread_running) {
                if (eventfd_write(m->watchdog_quit_fd, /* value= */ 1) < 0)
                        log_warning_errno(errno, "Failed to write to watchdog quit eventfd, ignoring: %m");

                r = pthread_join(m->watchdog_thread, /* retval= */ NULL);
                if (r != 0)
                        log_warning_errno(r, "Failed to join watchdog thread, ignoring: %m");

                m->watchdog_thread_running = false;
        }

        m->canary_fd = safe_close(m->canary_fd);
        m->watchdog_quit_fd = safe_close(m->watchdog_quit_fd);
}

static int manager_start_canary(Manager *m) {
        int r;

        assert(m);

        if (!m->settings.canary || m->watchdog_thread_running)
                return 0;

        m->canary_fd = eventfd(/* initval= */ 0, EFD_NONBLOCK|EFD_CLOEXEC);
        if (m->canary_fd < 0)
                return log_error_errno(errno, "Failed to allocate canary eventfd: %m");

        m->watchdog_quit_fd = eventfd(/* initval= */ 0, EFD_NONBLOCK|EFD_CLOEXEC);
        if (m->watchdog_quit_fd < 0) {
                r = log_error_errno(errno, "Failed to allocate watchdog quit eventfd: %m");
                goto fail;
        }

        r = manager_arm_canary_timer(m);
        if (r < 0) {
                log_error_errno(r, "Failed to set up canary timer: %m");
                goto fail;
        }

        /* Make sure the watchdog thread is not disturbed by any signal: start it with all signals blocked */
        sigset_t ss, saved_ss;
        assert_se(sigfillset(&ss) >= 0);

        r = pthread_sigmask(SIG_BLOCK, &ss, &saved_ss);
        if (r != 0) {
                r = log_error_errno(r, "Failed to block signals: %m");
                goto fail;
        }

        r = pthread_create(&m->watchdog_thread, /* attr= */ NULL, watchdog_thread, m);
        assert_se(pthread_sigmask(SIG_SETMASK, &saved_ss, /* oldset= */ NULL) == 0);
        if (r != 0) {
                r = log_error_errno(r, "Failed to start watchdog thread: %m");
                goto fail;
        }

        m->watchdog_thread_running = true;
        return 0;

fail:
        manager_stop_canary(m);
        return r;
}

void manager_suspend(Manager *m, SuspendFlags flag) {
        assert(m);
        assert(IN_SET(flag, SUSPEND_ADMIN, SUSPEND_SLEEP));

        /* Admin requests and system sleep are tracked independently, so that we only resume once neither
         * applies anymore. Note that 'suspended' is only ever accessed from the main thread, hence we can
         * access it without the lock. */
        if (m->suspended != 0) {
                m->suspended |= flag;
                return;
        }

        /* Note: this must be called without the lock taken, since the watchdog thread might be waiting for
         * it, and we join it here. */
        manager_stop_canary(m);

        _cleanup_(demoted_threads_done) DemotedThreads d = {};
        {
                _unused_ _cleanup_(pthread_mutex_unlock_assertp) pthread_mutex_t *locked = pthread_mutex_lock_assert(&m->mutex);

                /* Forget about threads that were demoted in the meantime (by the watchdog, or on their own),
                 * so that we don't promote them again when resuming. */
                manager_gc(m, /* reset= */ false);

                m->suspended = flag;
                manager_reset_known_unlocked(m, &d);
        }

        demoted_threads_log(&d);
        manager_send_event(m, WATCH_EVENT_SUSPENDED, d.n_demoted, /* refuse_until= */ USEC_INFINITY);
}

static void manager_resume_threads(Manager *m) {
        TrackedUser *u;
        unsigned n_resumed = 0;
        int r;

        assert(m);

        log_info("Resuming known realtime threads.");

        /* It is not possible for there to be more resumable processes and threads than user limits, as
         * suspended processes and threads can only be created when non-suspended, subject to normal
         * enforcement. */

        {
                _unused_ _cleanup_(pthread_mutex_unlock_assertp) pthread_mutex_t *locked = pthread_mutex_lock_assert(&m->mutex);

                usec_t n = manager_now(m);
                HASHMAP_FOREACH(u, m->users) {
                        /* Force restart burst phase, extending time window. */
                        u->burst_start = n;

                        LIST_FOREACH(processes, p, u->processes)
                                LIST_FOREACH(threads, t, p->threads) {
                                        /* Skip threads we never promoted (because the request was refused) */
                                        if (!tracked_thread_promoted(t))
                                                continue;

                                        /* The watchdog thread is not running while we are suspended (it
                                         * is started again only after we are done here), hence we may log
                                         * with the lock taken here. */
                                        r = thread_resume(t);
                                        if (r < 0) {
                                                log_debug_errno(r, "Failed to resume thread " PID_FMT " of process " PID_FMT ", ignoring: %m",
                                                                threadref_get_thread_id(&t->thread), p->pid.pid);
                                                continue;
                                        }

                                        if (t->realtime_priority >= 0)
                                                log_thread_realtime(u->uid, p->pid.pid, threadref_get_thread_id(&t->thread), t->realtime_priority);
                                        else
                                                log_thread_high_priority(u->uid, p->pid.pid, threadref_get_thread_id(&t->thread), t->nice_level);

                                        n_resumed++;
                                }
                }

                m->suspended = 0;
        }

        log_notice("Resumed scheduling of %u threads.", n_resumed);
        manager_send_event(m, WATCH_EVENT_RESUMED, n_resumed, /* refuse_until= */ USEC_INFINITY);
}

void manager_resume(Manager *m, SuspendFlags flag) {
        assert(m);
        assert(IN_SET(flag, SUSPEND_ADMIN, SUSPEND_SLEEP));

        if (!FLAGS_SET(m->suspended, flag))
                return;

        /* Still suspended for the other reason? */
        if (m->suspended != flag) {
                m->suspended &= ~flag;
                return;
        }

        manager_resume_threads(m);

        /* Start the watchdog thread only after we released the lock again. If that fails we cannot
         * supervise the threads we just resumed, hence exit, just like when the watchdog thread fails, see
         * watchdog_fail(). The threads are demoted before we exit. */
        if (manager_start_canary(m) < 0)
                (void) sd_event_exit(m->event, -EIO);
}

void manager_notify_status(Manager *m) {
        assert(m);

        /* The counters are only ever modified from the main thread, hence no need to take the lock here */

        log_debug("Supervising %u threads of %u processes of %u users.",
                  m->n_threads, m->n_processes, hashmap_size(m->users));

        (void) sd_notifyf(/* unset_environment= */ false,
                          "STATUS=Supervising %u threads of %u processes of %u users.",
                          m->n_threads, m->n_processes, hashmap_size(m->users));
}

int manager_new(const Settings *settings, Manager **ret) {
        _cleanup_(manager_freep) Manager *m = NULL;
        pthread_mutexattr_t attr;
        int r;

        assert(settings);
        assert(ret);

        m = new(Manager, 1);
        if (!m)
                return log_oom();

        *m = (Manager) {
                .settings = *settings,
                .canary_fd = -EBADF,
                .watchdog_quit_fd = -EBADF,
                .watchdog_action_fd = -EBADF,
                .inhibit_fd = -EBADF,
        };

        /* Use a priority inheriting mutex, so that the watchdog thread (which runs at a very high RT
         * priority) temporarily lifts the main thread's priority while it holds the lock. */
        r = pthread_mutexattr_init(&attr);
        if (r != 0)
                return log_error_errno(r, "Failed to initialize mutex attributes: %m");

        r = pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT);
        if (r == 0)
                r = pthread_mutex_init(&m->mutex, &attr);
        assert_se(pthread_mutexattr_destroy(&attr) == 0);
        if (r != 0)
                return log_error_errno(r, "Failed to initialize mutex: %m");

        m->mutex_initialized = true;

        r = sd_event_default(&m->event);
        if (r < 0)
                return log_error_errno(r, "Failed to allocate event loop: %m");

        (void) sd_event_set_watchdog(m->event, /* b= */ true);

        r = sd_event_set_signal_exit(m->event, /* b= */ true);
        if (r < 0)
                return log_error_errno(r, "Failed to install SIGINT/SIGTERM handlers: %m");

        m->watchdog_action_fd = eventfd(/* initval= */ 0, EFD_NONBLOCK|EFD_CLOEXEC);
        if (m->watchdog_action_fd < 0)
                return log_error_errno(errno, "Failed to allocate watchdog action eventfd: %m");

        r = sd_event_add_io(m->event, &m->watchdog_action_event_source, m->watchdog_action_fd, EPOLLIN, on_watchdog_action, m);
        if (r < 0)
                return log_error_errno(r, "Failed to watch watchdog action eventfd: %m");

        (void) sd_event_source_set_description(m->watchdog_action_event_source, "watchdog-action");

        *ret = TAKE_PTR(m);
        return 0;
}

Manager* manager_free(Manager *m) {
        TrackedUser *u;

        if (!m)
                return NULL;

        manager_stop_canary(m);

        while ((u = hashmap_first(m->users)))
                tracked_user_free(u);
        hashmap_free(m->users);

        sd_event_source_unref(m->canary_event_source);
        sd_event_source_unref(m->watchdog_action_event_source);
        safe_close(m->watchdog_action_fd);

        sd_bus_slot_unref(m->inhibit_slot);
        sd_bus_slot_unref(m->prepare_for_sleep_slot);
        safe_close(m->inhibit_fd);

        set_free(m->watch_links);
        sd_varlink_server_unref(m->varlink_server);
        hashmap_free(m->polkit_registry);
        sd_bus_flush_close_unref(m->bus);
        sd_event_unref(m->event);

        if (m->mutex_initialized)
                assert_se(pthread_mutex_destroy(&m->mutex) == 0);

        return mfree(m);
}

static void self_limit_resources(Manager *m) {
        struct rlimit rl;

        assert(m);

        /* Do as I say AND do as I do: since we temporarily make ourselves realtime too, enforce
         * RLIMIT_RTTIME on ourselves too. However, the watchdog thread (which runs at a high realtime
         * priority) might have to go through all processes and threads of the system when it takes action,
         * which might take a while on a big system, and it must not be killed while doing so. Hence, allow
         * ourselves a bit more than our clients. */

        usec_t limit = MAX(m->settings.rttime_max, SELF_RTTIME_MIN_USEC);

        if (getrlimit(RLIMIT_RTTIME, &rl) < 0) {
                log_warning_errno(errno, "Failed to query RLIMIT_RTTIME, ignoring: %m");
                return;
        }

        if (rl.rlim_max < limit)
                return;

        rl.rlim_cur = rl.rlim_max = limit;
        if (setrlimit(RLIMIT_RTTIME, &rl) < 0)
                log_warning_errno(errno, "Failed to set RLIMIT_RTTIME, ignoring: %m");
}

int manager_startup(Manager *m) {
        int r;

        assert(m);

        /* Raise our timer slack, we don't really need to be woken up on time. Note that this is inherited
         * by the watchdog thread, as long as we do this before we start it. */
        r = prctl_safe(PR_SET_TIMERSLACK,
                       (unsigned long) MIN((m->settings.canary_watchdog - m->settings.canary_cheep) / 2 * NSEC_PER_USEC, (uint64_t) ULONG_MAX),
                       /* arg3= */ 0, /* arg4= */ 0, /* arg5= */ 0);
        if (r < 0)
                log_warning_errno(r, "Failed to set timer slack, ignoring: %m");

        self_drop_realtime(m->settings.our_nice_level);
        self_limit_resources(m);

        return manager_start_canary(m);
}
