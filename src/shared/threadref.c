/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <poll.h>
#include <unistd.h>

#include "alloc-util.h"
#include "errno-util.h"
#include "format-util.h"
#include "io-util.h"
#include "log.h"
#include "pidfd-util.h"
#include "process-util.h"
#include "stdio-util.h"
#include "threadref.h"

static int process_has_exited(const PidRef *process) {
        int r;

        assert(process);

        /* Checks whether all threads of the process exited, regardless if the process has been reaped
         * already or is still a zombie. Note that the main thread being a zombie does not mean the process
         * exited, as other threads might still be running. */

        r = pidref_verify(process);
        if (r == -ESRCH)
                return true;
        if (r < 0)
                return r;

        if (process->fd >= 0) {
                /* Process pidfds become readable once the whole thread group exited */
                r = fd_wait_for_event(process->fd, POLLIN, /* timeout= */ 0);
                if (r < 0)
                        return r;

                return FLAGS_SET(r, POLLIN);
        }

        r = pid_is_alive(process->pid);
        if (r != 0)
                return r < 0 ? r : false;

        /* The main thread is a zombie (or gone). The kernel counts a zombie main thread until the process
         * is reaped, hence if there's more than one thread left, some other thread is still running. */
        r = get_process_threads(process->pid);
        if (r == -ESRCH)
                return true;
        if (r < 0)
                return r;

        return r <= 1;
}

static int thread_gone(const PidRef *process) {
        int r;

        assert(process);

        /* Called when we noticed that a thread of the process is gone. Distinguishes "process is gone"
         * (-ESRCH) from "thread is gone or not part of the process" (-ENXIO). Other errors are propagated
         * as-is. A process that exited but is not reaped yet (i.e. a zombie) counts as gone too. */

        r = process_has_exited(process);
        if (r < 0)
                return r;
        if (r > 0)
                return -ESRCH;

        return -ENXIO;
}

static int threadref_verify_membership(const ThreadRef *t) {
        char path[STRLEN("/proc//task/") + DECIMAL_STR_MAX(pid_t) * 2];
        int r;

        assert(threadref_is_set(t));

        /* Checks that the TID is part of the process. If we have a thread pidfd, we can just ask the kernel
         * which thread group the pinned thread belongs to. */
        if (t->thread.fd >= 0) {
                struct pidfd_info info = { .mask = PIDFD_INFO_PID };

                r = pidfd_get_info(t->thread.fd, &info);
                if (r == -ESRCH)
                        return thread_gone(&t->process);
                if (r >= 0) {
                        assert(FLAGS_SET(info.mask, PIDFD_INFO_PID));
                        return (pid_t) info.tgid == t->process.pid ? 0 : -ENXIO;
                }
                if (!ERRNO_IS_NEG_NOT_SUPPORTED(r))
                        return r;
        }

        /* Otherwise, check via procfs. Note that the procfs lookup is not race-free on its own: we have to
         * check afterwards that both the process and the thread still exist (and hence the PID and TID
         * haven't been recycled), which threadref_verify() does. */

        xsprintf(path, "/proc/" PID_FMT "/task/" PID_FMT, t->process.pid, threadref_get_thread_id(t));
        if (access(path, F_OK) < 0) {
                if (errno != ENOENT)
                        return log_debug_errno(errno, "Failed to check if '%s' exists: %m", path);

                return thread_gone(&t->process);
        }

        return 0;
}

int threadref_verify(const ThreadRef *t) {
        int r;

        if (!threadref_is_set(t))
                return -ESRCH;

        r = threadref_verify_membership(t);
        if (r < 0)
                return r;

        /* Now that we know the TID was part of the PID, make sure neither got recycled in the meantime. As
         * long as the thread is alive, its TID cannot be reused, hence if the thread pidfd still refers to
         * the TID, the procfs check above was about the right thread. */
        r = pidref_verify(&t->thread);
        if (r == -ESRCH)
                return thread_gone(&t->process);
        if (r < 0)
                return r;

        /* A main thread that exited while other threads are still running stays around as a zombie, until
         * the whole process exits. Don't consider it alive. */
        r = pidref_is_alive(&t->thread);
        if (r < 0)
                return r;
        if (r == 0)
                return thread_gone(&t->process);

        r = pidref_verify(&t->process);
        if (r < 0)
                return r;

        return 0;
}

int threadref_set(ThreadRef *t, const PidRef *process, pid_t tid) {
        _cleanup_(threadref_done) ThreadRef n = THREADREF_NULL;
        int r;

        assert(t);
        assert(tid >= 0);

        if (!pidref_is_set(process))
                return -ESRCH;
        if (pidref_is_remote(process))
                return -EREMOTE;
        if (pidref_is_thread(process))
                return -EBADR;

        r = pidref_copy(process, &n.process);
        if (r < 0)
                return r;

        /* First pin the thread, then check that it is part of the process, see threadref_verify(). Note that
         * pidref_set_pid_full() gracefully falls back to operating without a thread pidfd on kernels that
         * do not support PIDFD_THREAD (i.e. older than v6.9), and if we ran out of fds. */
        r = pidref_set_pid_full(&n.thread, tid == 0 ? process->pid : tid, PIDREF_REFUSE_PROCESS);
        if (r == -ESRCH)
                return thread_gone(&n.process);
        if (r < 0)
                return r;

        r = threadref_verify(&n);
        if (r < 0)
                return r;

        *t = TAKE_THREADREF(n);
        return 0;
}

void threadref_done(ThreadRef *t) {
        assert(t);

        pidref_done(&t->process);
        pidref_done(&t->thread);
}

int threadref_get_comm(const ThreadRef *t, char **ret) {
        _cleanup_free_ char *comm = NULL;
        int r;

        assert(ret);

        if (!threadref_is_set(t))
                return -ESRCH;

        r = pidref_get_comm(&t->thread, &comm);
        if (r == -ESRCH)
                return thread_gone(&t->process);
        if (r < 0)
                return r;

        r = threadref_verify(t);
        if (r < 0)
                return r;

        *ret = TAKE_PTR(comm);
        return 0;
}

bool threadref_equal(ThreadRef *a, ThreadRef *b) {

        /* If this is the very same structure, it definitely refers to the same thread */
        if (a == b)
                return true;

        if (!threadref_is_set(a))
                return !threadref_is_set(b);

        if (!threadref_is_set(b))
                return false;

        /* Compare the thread first, as that's the more specific (and hence cheaper to fail) check. Like
         * pidref_equal() this compares the pidfd inode numbers if we have them, so that we don't spuriously
         * consider two ThreadRefs equal if the TID has been reused. */
        return pidref_equal(&a->thread, &b->thread) &&
                pidref_equal(&a->process, &b->process);
}

int threadref_copy(const ThreadRef *t, ThreadRef *ret) {
        _cleanup_(threadref_done) ThreadRef n = THREADREF_NULL;
        int r;

        assert(ret);

        if (!threadref_is_set(t))
                return -ESRCH;

        r = pidref_copy(&t->process, &n.process);
        if (r < 0)
                return r;

        r = pidref_copy(&t->thread, &n.thread);
        if (r < 0)
                return r;

        *ret = TAKE_THREADREF(n);
        return 0;
}
