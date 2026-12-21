/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <poll.h>
#include <unistd.h>

#include "sd-json.h"

#include "alloc-util.h"
#include "errno-util.h"
#include "format-util.h"
#include "io-util.h"
#include "json-util.h"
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

int threadref_set_from_thread(ThreadRef *t, const PidRef *thread) {
        _cleanup_(threadref_done) ThreadRef n = THREADREF_NULL;
        pid_t tgid;
        int r;

        assert(t);

        if (!pidref_is_set(thread))
                return -ESRCH;
        if (pidref_is_remote(thread))
                return -EREMOTE;
        if (!pidref_is_thread(thread))
                return -EBADR;

        r = pidref_get_tgid(thread, &tgid);
        if (r == -ESRCH)
                return -ENXIO;
        if (r < 0)
                return r;

        /* As long as the thread exists, the process exists too (if only as zombie, if the main thread
         * exited), hence if we cannot pin the process the thread is gone. */
        r = pidref_set_pid(&n.process, tgid);
        if (r == -ESRCH)
                return -ENXIO;
        if (r < 0)
                return r;

        r = pidref_copy(thread, &n.thread);
        if (r < 0)
                return r;

        /* Now make sure that neither the thread nor the process got recycled in the meantime, see
         * threadref_verify(). If the process is gone, the thread is gone too. */
        r = threadref_verify(&n);
        if (r == -ESRCH)
                return -ENXIO;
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

int json_variant_new_threadref(sd_json_variant **ret, ThreadRef *t) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *process = NULL, *thread = NULL;
        int r;

        assert(ret);

        if (!threadref_is_set(t))
                return sd_json_variant_new_null(ret);

        r = json_variant_new_pidref(&process, &t->process);
        if (r < 0)
                return r;

        r = json_variant_new_pidref_full(&thread, &t->thread, PIDREF_REFUSE_PROCESS);
        if (r < 0)
                return r;

        return sd_json_buildo(
                        ret,
                        SD_JSON_BUILD_PAIR_VARIANT("process", process),
                        SD_JSON_BUILD_PAIR_VARIANT("thread", thread));
}

int json_dispatch_threadref(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        ThreadRef *t = ASSERT_PTR(userdata);
        int r;

        assert(variant);

        /* Turns a ThreadId JSON object back into a ThreadRef, i.e. the reverse of
         * json_variant_new_threadref() above. The process part is optional, and if not specified derived
         * from the thread (which requires the thread to be local and alive). Both parts are dispatched like
         * json_dispatch_pidref() does, see there. If SD_JSON_STRICT is set this additionally verifies that
         * the thread is part of the process, and returns -ESRCH if the process is gone, and -ENXIO if the
         * thread is gone or not part of the process. */

        if (sd_json_variant_is_null(variant)) {
                threadref_done(t);
                return 0;
        }

        struct {
                sd_json_variant *process, *thread;
        } v = {};

        /* Note that sd_json_dispatch() returns -ENXIO if a mandatory field is missing, which we'd confuse
         * with a thread that doesn't exist. Hence both fields are optional here (and the PID triplets are
         * dispatched separately below, with -ENXIO turned into -EINVAL), and the thread is checked for
         * explicitly. */
        static const sd_json_dispatch_field dispatch_table[] = {
                { "process", _SD_JSON_VARIANT_TYPE_INVALID, sd_json_dispatch_variant_noref, voffsetof(v, process), SD_JSON_NULLABLE },
                { "thread",  _SD_JSON_VARIANT_TYPE_INVALID, sd_json_dispatch_variant_noref, voffsetof(v, thread),  SD_JSON_NULLABLE },
                {}
        };

        if (!sd_json_variant_is_object(variant))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not a thread object.", strna(name));

        r = sd_json_dispatch(variant, dispatch_table, flags, &v);
        if (r < 0)
                return r == -ENXIO ? -EINVAL : r;

        if (!v.thread || sd_json_variant_is_null(v.thread))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' does not reference a thread.", strna(name));

        _cleanup_(pidref_done) PidRef process = PIDREF_NULL, thread = PIDREF_NULL;
        if (v.process) {
                r = json_dispatch_pidref_full("process", v.process, flags, PIDREF_REFUSE_THREAD, &process);
                if (r < 0)
                        return r == -ENXIO ? -EINVAL : r;
        }

        r = json_dispatch_pidref_full("thread", v.thread, flags, PIDREF_REFUSE_PROCESS, &thread);
        if (r == -ESRCH) {
                /* The thread is gone. If the process was specified, report -ESRCH if that's gone too */
                if (!pidref_is_set(&process))
                        return -ENXIO;

                return thread_gone(&process);
        }
        if (r < 0)
                return r == -ENXIO ? -EINVAL : r;

        _cleanup_(threadref_done) ThreadRef n = THREADREF_NULL;
        if (!pidref_is_set(&process)) {
                r = threadref_set_from_thread(&n, &thread);
                if (r < 0)
                        return json_log(variant, flags, r, "Failed to determine process of thread referenced in JSON field '%s': %m", strna(name));
        } else {
                n = (ThreadRef) {
                        .process = TAKE_PIDREF(process),
                        .thread = TAKE_PIDREF(thread),
                };

                if (FLAGS_SET(flags, SD_JSON_STRICT)) {
                        r = threadref_verify(&n);
                        if (r < 0)
                                return json_log(variant, flags, r, "Thread referenced in JSON field '%s' is not valid: %m", strna(name));
                }
        }

        threadref_done(t);
        *t = TAKE_THREADREF(n);
        return 0;
}
