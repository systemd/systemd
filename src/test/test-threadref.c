/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <pthread.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "sd-json.h"

#include "alloc-util.h"
#include "fd-util.h"
#include "json-util.h"
#include "pidref.h"
#include "process-util.h"
#include "tests.h"
#include "threadref.h"
#include "time-util.h"

/* Thread pidfds (PIDFD_THREAD) are only available since kernel 6.9, hence we run every test twice: once
 * with whatever the kernel supports, and once with the thread pidfd closed, i.e. in the state
 * threadref_set() leaves the ThreadRef in on older kernels. */
static void maybe_drop_thread_pidfd(ThreadRef *t, bool drop) {
        ASSERT_NOT_NULL(t);

        if (drop)
                t->thread.fd = safe_close(t->thread.fd);
}

typedef struct TestThread {
        pthread_t thread;
        int tid_pipe[2];
        int quit_pipe[2];
        pid_t tid;
} TestThread;

static void* test_thread(void *userdata) {
        TestThread *tt = ASSERT_PTR(userdata);
        pid_t tid = gettid();
        char c;

        ASSERT_EQ(write(tt->tid_pipe[1], &tid, sizeof(tid)), (ssize_t) sizeof(tid));
        (void) read(tt->quit_pipe[0], &c, sizeof(c)); /* Returns once the write end is closed */
        return NULL;
}

static void test_thread_start(TestThread *tt) {
        ASSERT_NOT_NULL(tt);

        *tt = (TestThread) {
                .tid_pipe = EBADF_PAIR,
                .quit_pipe = EBADF_PAIR,
        };

        ASSERT_OK_ERRNO(pipe2(tt->tid_pipe, O_CLOEXEC));
        ASSERT_OK_ERRNO(pipe2(tt->quit_pipe, O_CLOEXEC));
        ASSERT_EQ(pthread_create(&tt->thread, /* attr= */ NULL, test_thread, tt), 0);
        ASSERT_EQ(read(tt->tid_pipe[0], &tt->tid, sizeof(tt->tid)), (ssize_t) sizeof(tt->tid));
        ASSERT_GT(tt->tid, 0);
        ASSERT_NE(tt->tid, getpid_cached());
}

static void test_thread_stop(TestThread *tt) {
        ASSERT_NOT_NULL(tt);

        tt->quit_pipe[1] = safe_close(tt->quit_pipe[1]);
        ASSERT_EQ(pthread_join(tt->thread, /* retval= */ NULL), 0);
        safe_close_pair(tt->tid_pipe);
        safe_close_pair(tt->quit_pipe);
}

static int threadref_verify_until_gone(const ThreadRef *t) {
        int r;

        /* pthread_join() returns as soon as the kernel cleared the TID, which happens slightly before the
         * thread is fully gone, hence wait a bit */
        for (usec_t end = usec_add(now(CLOCK_MONOTONIC), 10 * USEC_PER_SEC);;) {
                r = threadref_verify(t);
                if (r < 0 || now(CLOCK_MONOTONIC) > end)
                        return r;

                usleep_safe(10 * USEC_PER_MSEC);
        }
}

static void test_main_thread_one(bool drop) {
        _cleanup_(pidref_done) PidRef self = PIDREF_NULL;
        _cleanup_(threadref_done) ThreadRef t = THREADREF_NULL;

        log_info("/* %s(drop=%s) */", __func__, yes_no(drop));

        ASSERT_OK(pidref_set_self(&self));

        /* A TID of zero refers to the main thread */
        ASSERT_OK(threadref_set(&t, &self, /* tid= */ 0));
        maybe_drop_thread_pidfd(&t, drop);
        ASSERT_TRUE(threadref_is_set(&t));
        ASSERT_TRUE(pidref_is_thread(&t.thread));
        ASSERT_FALSE(pidref_is_thread(&t.process));
        ASSERT_EQ(threadref_get_thread_id(&t), getpid_cached());
        ASSERT_OK(threadref_verify(&t));
        ASSERT_TRUE(threadref_equal(&t, &t));

        /* Copies are independent, and equally valid */
        _cleanup_(threadref_done) ThreadRef copy = THREADREF_NULL;
        ASSERT_OK(threadref_copy(&t, &copy));
        ASSERT_EQ(threadref_get_thread_id(&copy), threadref_get_thread_id(&t));
        ASSERT_EQ(copy.thread.fd >= 0, t.thread.fd >= 0);
        if (t.thread.fd >= 0)
                ASSERT_NE(copy.thread.fd, t.thread.fd);
        ASSERT_OK(threadref_verify(&copy));
        ASSERT_TRUE(threadref_equal(&t, &copy));
        ASSERT_TRUE(threadref_equal(&copy, &t));

        /* Pinning the same thread again yields an equal reference, whether specified by TID or not */
        _cleanup_(threadref_done) ThreadRef same = THREADREF_NULL;
        ASSERT_OK(threadref_set(&same, &self, getpid_cached()));
        ASSERT_TRUE(threadref_equal(&t, &same));
        ASSERT_FALSE(threadref_equal(&t, &THREADREF_NULL));

        /* A thread is not a process */
        _cleanup_(threadref_done) ThreadRef bogus = THREADREF_NULL;
        ASSERT_ERROR(threadref_set(&bogus, &t.thread, /* tid= */ 0), EBADR);

        /* The inode number of the thread pidfd is acquired lazily, and copied along */
        if (t.thread.fd < 0)
                ASSERT_ERROR(pidref_acquire_pidfd_id(&t.thread), ENOMEDIUM);
        else {
                ASSERT_OK(pidref_acquire_pidfd_id(&t.thread));
                ASSERT_GT(t.thread.fd_id, UINT64_C(0));

                /* Thread pidfds live on pidfs, like process pidfds, hence the main thread's pidfd has the
                 * same inode number as the process' pidfd */
                if (pidref_acquire_pidfd_id(&self) >= 0)
                        ASSERT_EQ(t.thread.fd_id, self.fd_id);

                threadref_done(&copy);
                ASSERT_OK(threadref_copy(&t, &copy));
                ASSERT_EQ(copy.thread.fd_id, t.thread.fd_id);
        }

        threadref_done(&t);
        ASSERT_OK(threadref_verify(&copy));
        ASSERT_FALSE(threadref_is_set(&t));
        ASSERT_EQ(t.thread.fd, -EBADF);
        ASSERT_EQ(t.thread.fd_id, UINT64_C(0));
}

TEST(main_thread) {
        test_main_thread_one(/* drop= */ false);
        test_main_thread_one(/* drop= */ true);
}

static void test_other_thread_one(bool drop) {
        _cleanup_(pidref_done) PidRef self = PIDREF_NULL;
        _cleanup_(threadref_done) ThreadRef t = THREADREF_NULL;
        _cleanup_free_ char *comm = NULL, *thread_comm = NULL;
        TestThread tt;

        log_info("/* %s(drop=%s) */", __func__, yes_no(drop));

        ASSERT_OK(pidref_set_self(&self));

        test_thread_start(&tt);

        ASSERT_OK(threadref_set(&t, &self, tt.tid));
        maybe_drop_thread_pidfd(&t, drop);
        ASSERT_EQ(threadref_get_thread_id(&t), tt.tid);
        ASSERT_OK(threadref_verify(&t));

        /* The main thread is a different thread of the same process */
        _cleanup_(threadref_done) ThreadRef main_thread = THREADREF_NULL;
        ASSERT_OK(threadref_set(&main_thread, &self, /* tid= */ 0));
        ASSERT_FALSE(threadref_equal(&t, &main_thread));

        /* The thread inherited the name of the main thread */
        ASSERT_OK(pid_get_comm(/* pid= */ 0, &comm));
        ASSERT_OK(threadref_get_comm(&t, &thread_comm));
        ASSERT_STREQ(comm, thread_comm);
        thread_comm = mfree(thread_comm);

        /* Once the thread is gone, it's reported as -ENXIO, while the process is still around */
        test_thread_stop(&tt);
        ASSERT_ERROR(threadref_verify_until_gone(&t), ENXIO);
        ASSERT_ERROR(threadref_get_comm(&t, &thread_comm), ENXIO);

        /* A thread that doesn't exist anymore cannot be pinned anymore either */
        ASSERT_ERROR(threadref_set(&t, &self, tt.tid), ENXIO);
}

TEST(other_thread) {
        test_other_thread_one(/* drop= */ false);
        test_other_thread_one(/* drop= */ true);
}

static void test_foreign_thread_one(bool drop) {
        _cleanup_(pidref_done_sigkill_wait) PidRef child = PIDREF_NULL;
        _cleanup_(pidref_done) PidRef self = PIDREF_NULL;
        _cleanup_(threadref_done) ThreadRef t = THREADREF_NULL;

        log_info("/* %s(drop=%s) */", __func__, yes_no(drop));

        ASSERT_OK(pidref_set_self(&self));
        ASSERT_OK_POSITIVE(pidref_safe_fork("(test-threadref)", FORK_DEATHSIG_SIGKILL|FORK_FREEZE, &child));

        /* The main thread of another process is not a thread of ours */
        ASSERT_ERROR(threadref_set(&t, &self, child.pid), ENXIO);

        /* Same if the ThreadRef is assembled manually, i.e. bypassing threadref_set()'s checks */
        ASSERT_OK(pidref_copy(&self, &t.process));
        ASSERT_OK(pidref_set_pid_full(&t.thread, child.pid, PIDREF_REFUSE_PROCESS));
        maybe_drop_thread_pidfd(&t, drop);
        ASSERT_ERROR(threadref_verify(&t), ENXIO);
        threadref_done(&t);

        /* But it is the main thread of the child, of course */
        ASSERT_OK(threadref_set(&t, &child, /* tid= */ 0));
        maybe_drop_thread_pidfd(&t, drop);
        ASSERT_OK(threadref_verify(&t));

        /* Once the child is gone, it's reported as -ESRCH, since the process is gone */
        ASSERT_OK(pidref_kill(&child, SIGKILL));
        ASSERT_OK(pidref_wait_for_terminate(&child, /* ret_si= */ NULL));
        ASSERT_ERROR(threadref_verify(&t), ESRCH);
        ASSERT_ERROR(threadref_set(&t, &child, /* tid= */ 0), ESRCH);
        pidref_done(&child);
}

TEST(foreign_thread) {
        test_foreign_thread_one(/* drop= */ false);
        test_foreign_thread_one(/* drop= */ true);
}

static void* zombie_test_thread(void *userdata) {
        int *tid_fd = ASSERT_PTR(userdata);
        pid_t tid = gettid();

        ASSERT_EQ(write(*tid_fd, &tid, sizeof(tid)), (ssize_t) sizeof(tid));
        for (;;)
                pause();
}

static int threadref_verify_until(const ThreadRef *t, int error) {
        int r;

        /* Threads exit asynchronously, hence wait until we see the expected error */
        for (usec_t end = usec_add(now(CLOCK_MONOTONIC), 10 * USEC_PER_SEC);;) {
                r = threadref_verify(t);
                if (r == -error || now(CLOCK_MONOTONIC) > end)
                        return r;

                usleep_safe(10 * USEC_PER_MSEC);
        }
}

static void test_zombie_one(bool drop) {
        _cleanup_(pidref_done_sigkill_wait) PidRef child = PIDREF_NULL;
        _cleanup_(threadref_done) ThreadRef main_thread = THREADREF_NULL, other_thread = THREADREF_NULL;
        _cleanup_close_pair_ int tid_pipe[2] = EBADF_PAIR, go_pipe[2] = EBADF_PAIR;
        pid_t tid;
        int r;

        log_info("/* %s(drop=%s) */", __func__, yes_no(drop));

        ASSERT_OK_ERRNO(pipe2(tid_pipe, O_CLOEXEC));
        ASSERT_OK_ERRNO(pipe2(go_pipe, O_CLOEXEC));

        r = ASSERT_OK(pidref_safe_fork("(test-threadref)", FORK_DEATHSIG_SIGKILL, &child));
        if (r == 0) {
                pthread_t thread;
                char c;

                /* Start a second thread, then let the main thread exit once told so, so that it becomes a
                 * zombie while the process continues to run. */
                go_pipe[1] = safe_close(go_pipe[1]);
                ASSERT_EQ(pthread_create(&thread, /* attr= */ NULL, zombie_test_thread, &tid_pipe[1]), 0);
                (void) read(go_pipe[0], &c, sizeof(c)); /* Returns once the write end is closed */

                /* Don't use pthread_exit() here: if we are built with -fexceptions it unwinds the stack and
                 * thus invokes our _cleanup_ handlers, and the one of 'child' would kill ourselves. */
                (void) syscall(SYS_exit, EXIT_SUCCESS);
                assert_not_reached();
        }

        go_pipe[0] = safe_close(go_pipe[0]);
        ASSERT_EQ(read(tid_pipe[0], &tid, sizeof(tid)), (ssize_t) sizeof(tid));

        ASSERT_OK(threadref_set(&main_thread, &child, /* tid= */ 0));
        maybe_drop_thread_pidfd(&main_thread, drop);
        ASSERT_OK(threadref_set(&other_thread, &child, tid));
        maybe_drop_thread_pidfd(&other_thread, drop);

        /* Let the main thread exit: it's a zombie now, which is not a live thread anymore, but the process
         * is still around. */
        go_pipe[1] = safe_close(go_pipe[1]);
        ASSERT_ERROR(threadref_verify_until(&main_thread, ENXIO), ENXIO);
        ASSERT_OK(threadref_verify(&other_thread));

        /* Once the whole process exited, it is reported as gone, even if not reaped yet */
        ASSERT_OK(pidref_kill(&child, SIGKILL));
        ASSERT_ERROR(threadref_verify_until(&other_thread, ESRCH), ESRCH);
        ASSERT_ERROR(threadref_verify(&main_thread), ESRCH);
        ASSERT_OK_ZERO(pidref_is_alive(&child));
}

TEST(zombie) {
        test_zombie_one(/* drop= */ false);
        test_zombie_one(/* drop= */ true);
}

static void test_json_one(bool drop) {
        _cleanup_(pidref_done_sigkill_wait) PidRef child = PIDREF_NULL;
        _cleanup_(pidref_done) PidRef self = PIDREF_NULL;
        _cleanup_(threadref_done) ThreadRef t = THREADREF_NULL, u = THREADREF_NULL;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL, *thread_only = NULL, *foreign = NULL,
                *child_json = NULL, *null = NULL, *x = NULL;
        sd_json_dispatch_flags_t flags;
        TestThread tt;

        log_info("/* %s(drop=%s) */", __func__, yes_no(drop));

        ASSERT_OK(pidref_set_self(&self));
        test_thread_start(&tt);

        ASSERT_OK(threadref_set(&t, &self, tt.tid));
        maybe_drop_thread_pidfd(&t, drop);

        /* A ThreadRef is serialized as pair of PID triplets */
        ASSERT_OK(json_variant_new_threadref(&v, &t));
        ASSERT_OK(sd_json_variant_dump(v, SD_JSON_FORMAT_NEWLINE, /* f= */ NULL, /* prefix= */ NULL));
        sd_json_variant *process_json = ASSERT_NOT_NULL(sd_json_variant_by_key(v, "process"));
        sd_json_variant *thread_json = ASSERT_NOT_NULL(sd_json_variant_by_key(v, "thread"));
        ASSERT_EQ(sd_json_variant_integer(sd_json_variant_by_key(process_json, "pid")), (int64_t) getpid_cached());
        ASSERT_EQ(sd_json_variant_integer(sd_json_variant_by_key(thread_json, "pid")), (int64_t) tt.tid);

        /* Process and thread PidRefs are not mixed up */
        ASSERT_ERROR(json_variant_new_pidref(&x, &t.thread), EBADR);
        ASSERT_ERROR(json_variant_new_pidref_full(&x, &t.process, PIDREF_REFUSE_PROCESS), EBADR);

        /* And turned back into the same ThreadRef */
        FOREACH_ARGUMENT(flags, 0, SD_JSON_STRICT) {
                ASSERT_OK(json_dispatch_threadref("thread", v, flags, &u));
                ASSERT_TRUE(threadref_equal(&t, &u));
                threadref_done(&u);
        }

        /* If thread pidfds are supported, the inode number of the thread pidfd is included, and verified in
         * strict mode, i.e. a TID with a different inode number is refused */
        sd_json_variant *pidfd_id_json = sd_json_variant_by_key(thread_json, "pidfdId");
        if (pidfd_id_json) {
                ASSERT_FALSE(drop);

                ASSERT_OK(sd_json_buildo(&x,
                                         SD_JSON_BUILD_PAIR_VARIANT("process", process_json),
                                         SD_JSON_BUILD_PAIR_OBJECT(
                                                         "thread",
                                                         SD_JSON_BUILD_PAIR_INTEGER("pid", tt.tid),
                                                         SD_JSON_BUILD_PAIR_UNSIGNED("pidfdId", sd_json_variant_unsigned(pidfd_id_json) + 1))));
                ASSERT_ERROR(json_dispatch_threadref("thread", x, SD_JSON_STRICT, &u), ENXIO);
                ASSERT_FALSE(threadref_is_set(&u));
                x = sd_json_variant_unref(x);
        }

        /* If the process is not specified, it is derived from the thread */
        ASSERT_OK(sd_json_buildo(&thread_only, SD_JSON_BUILD_PAIR_VARIANT("thread", thread_json)));
        FOREACH_ARGUMENT(flags, 0, SD_JSON_STRICT) {
                ASSERT_OK(json_dispatch_threadref("thread", thread_only, flags, &u));
                ASSERT_TRUE(threadref_equal(&t, &u));
                threadref_done(&u);
        }

        /* A null object resets the ThreadRef */
        ASSERT_OK(json_dispatch_threadref("thread", thread_only, SD_JSON_STRICT, &u));
        ASSERT_OK(sd_json_variant_new_null(&null));
        ASSERT_OK(json_dispatch_threadref("thread", null, SD_JSON_STRICT, &u));
        ASSERT_FALSE(threadref_is_set(&u));

        /* The thread is mandatory */
        ASSERT_OK(sd_json_buildo(&x, SD_JSON_BUILD_PAIR_VARIANT("process", process_json)));
        ASSERT_ERROR(json_dispatch_threadref("thread", x, SD_JSON_STRICT, &u), EINVAL);
        x = sd_json_variant_unref(x);
        ASSERT_OK(sd_json_buildo(&x, SD_JSON_BUILD_PAIR_OBJECT("thread", SD_JSON_BUILD_PAIR_UNSIGNED("pidfdId", 4711))));
        ASSERT_ERROR(json_dispatch_threadref("thread", x, SD_JSON_STRICT, &u), EINVAL);
        x = sd_json_variant_unref(x);

        /* In strict mode, a thread is not accepted as process, but any thread (including the main thread)
         * is accepted as thread */
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *tid_json = NULL;
        _cleanup_(pidref_done) PidRef p = PIDREF_NULL;
        ASSERT_OK(sd_json_buildo(&tid_json, SD_JSON_BUILD_PAIR_INTEGER("pid", tt.tid)));
        ASSERT_ERROR(json_dispatch_pidref_full("pid", tid_json, SD_JSON_STRICT, PIDREF_REFUSE_THREAD, &p), EINVAL);
        ASSERT_FALSE(pidref_is_set(&p));
        ASSERT_OK(json_dispatch_pidref_full("pid", tid_json, SD_JSON_STRICT, PIDREF_REFUSE_PROCESS, &p));
        ASSERT_TRUE(pidref_is_thread(&p));
        ASSERT_EQ(pidref_get_thread_id(&p), tt.tid);
        pidref_done(&p);
        ASSERT_OK(json_dispatch_pidref_full("pid", process_json, SD_JSON_STRICT, PIDREF_REFUSE_PROCESS, &p));
        ASSERT_TRUE(pidref_is_thread(&p));
        ASSERT_EQ(pidref_get_thread_id(&p), getpid_cached());
        pidref_done(&p);

        ASSERT_OK(sd_json_buildo(&x,
                                 SD_JSON_BUILD_PAIR_VARIANT("process", tid_json),
                                 SD_JSON_BUILD_PAIR_VARIANT("thread", thread_json)));
        ASSERT_ERROR(json_dispatch_threadref("thread", x, SD_JSON_STRICT, &u), EINVAL);
        x = sd_json_variant_unref(x);

        /* If a process is specified the thread is not part of, this is refused in strict mode */
        ASSERT_OK_POSITIVE(pidref_safe_fork("(test-threadref)", FORK_DEATHSIG_SIGKILL|FORK_FREEZE, &child));
        ASSERT_OK(json_variant_new_pidref(&child_json, &child));
        ASSERT_OK(sd_json_buildo(&foreign,
                                 SD_JSON_BUILD_PAIR_VARIANT("process", child_json),
                                 SD_JSON_BUILD_PAIR_VARIANT("thread", thread_json)));
        ASSERT_ERROR(json_dispatch_threadref("thread", foreign, SD_JSON_STRICT, &u), ENXIO);
        ASSERT_FALSE(threadref_is_set(&u));
        ASSERT_OK(json_dispatch_threadref("thread", foreign, /* flags= */ 0, &u));
        threadref_done(&u);

        /* Once the thread is gone, it's reported as -ENXIO in strict mode, with and without process */
        test_thread_stop(&tt);
        ASSERT_ERROR(threadref_verify_until_gone(&t), ENXIO);
        ASSERT_ERROR(json_dispatch_threadref("thread", v, SD_JSON_STRICT, &u), ENXIO);
        ASSERT_ERROR(json_dispatch_threadref("thread", thread_only, SD_JSON_STRICT, &u), ENXIO);
        ASSERT_FALSE(threadref_is_set(&u));

        /* The process cannot be derived from a thread that is gone, even in non-strict mode */
        ASSERT_ERROR(json_dispatch_threadref("thread", thread_only, /* flags= */ 0, &u), ENXIO);

        /* A TID that is gone is refused in strict mode. An exited thread might keep its TID for a bit longer
         * (in particular if we are being traced), hence wait until it is released. */
        int r;
        for (usec_t end = usec_add(now(CLOCK_MONOTONIC), 10 * USEC_PER_SEC);;) {
                r = json_dispatch_pidref_full("pid", tid_json, SD_JSON_STRICT, PIDREF_REFUSE_PROCESS, &p);
                if (r < 0 || now(CLOCK_MONOTONIC) > end)
                        break;

                usleep_safe(10 * USEC_PER_MSEC);
        }
        ASSERT_ERROR(r, ESRCH);

        /* Once the specified process is gone, it's reported as -ESRCH */
        ASSERT_OK(pidref_kill(&child, SIGKILL));
        ASSERT_OK(pidref_wait_for_terminate(&child, /* ret_si= */ NULL));
        pidref_done(&child);
        ASSERT_ERROR(json_dispatch_threadref("thread", foreign, SD_JSON_STRICT, &u), ESRCH);
}

TEST(json) {
        test_json_one(/* drop= */ false);
        test_json_one(/* drop= */ true);
}

TEST(set_from_thread) {
        _cleanup_(pidref_done) PidRef self = PIDREF_NULL, thread = PIDREF_NULL;
        _cleanup_(threadref_done) ThreadRef t = THREADREF_NULL;

        ASSERT_OK(pidref_set_self(&self));
        ASSERT_OK(pidref_set_pid_full(&thread, /* pid= */ 0, PIDREF_REFUSE_PROCESS));

        ASSERT_OK(threadref_set_from_thread(&t, &thread));
        ASSERT_TRUE(pidref_equal(&t.process, &self));
        ASSERT_TRUE(pidref_equal(&t.thread, &thread));
        threadref_done(&t);

        /* Same without thread pidfd */
        thread.fd = safe_close(thread.fd);
        ASSERT_OK(threadref_set_from_thread(&t, &thread));
        ASSERT_TRUE(pidref_equal(&t.process, &self));
        threadref_done(&t);

        /* Process PidRefs are refused */
        ASSERT_ERROR(threadref_set_from_thread(&t, &self), EBADR);
        ASSERT_ERROR(threadref_set_from_thread(&t, &PIDREF_NULL), ESRCH);
        ASSERT_FALSE(threadref_is_set(&t));
}

TEST(invalid) {
        _cleanup_(threadref_done) ThreadRef t = THREADREF_NULL;
        _cleanup_free_ char *comm = NULL;

        ASSERT_FALSE(threadref_is_set(&t));
        ASSERT_FALSE(threadref_is_set(/* t= */ NULL));
        ASSERT_ERROR(threadref_set(&t, &PIDREF_NULL, /* tid= */ 0), ESRCH);
        ASSERT_ERROR(threadref_get_thread_id(&t), ESRCH);
        ASSERT_ERROR(threadref_verify(&t), ESRCH);
        ASSERT_ERROR(threadref_get_comm(&t, &comm), ESRCH);

        /* Two unset ThreadRefs are equal */
        ASSERT_TRUE(threadref_equal(&t, &THREADREF_NULL));
        ASSERT_TRUE(threadref_equal(/* a= */ NULL, /* b= */ NULL));
}

DEFINE_TEST_MAIN(LOG_DEBUG);
