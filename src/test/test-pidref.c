/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <pthread.h>
#include <unistd.h>

#include "alloc-util.h"
#include "fd-util.h"
#include "format-util.h"
#include "pidref.h"
#include "process-util.h"
#include "stdio-util.h"
#include "tests.h"
#include "time-util.h"

TEST(pidref_is_set) {
        ASSERT_FALSE(pidref_is_set(/* pidref= */ NULL));
        ASSERT_FALSE(pidref_is_set(&PIDREF_NULL));
        ASSERT_TRUE(pidref_is_set(&PIDREF_MAKE_FROM_PID(1)));
}

TEST(pidref_equal) {
        ASSERT_TRUE(pidref_equal(NULL, NULL));
        ASSERT_TRUE(pidref_equal(NULL, &PIDREF_NULL));
        ASSERT_TRUE(pidref_equal(&PIDREF_NULL, NULL));
        ASSERT_TRUE(pidref_equal(&PIDREF_NULL, &PIDREF_NULL));

        ASSERT_FALSE(pidref_equal(NULL, &PIDREF_MAKE_FROM_PID(1)));
        ASSERT_FALSE(pidref_equal(&PIDREF_MAKE_FROM_PID(1), NULL));
        ASSERT_FALSE(pidref_equal(&PIDREF_NULL, &PIDREF_MAKE_FROM_PID(1)));
        ASSERT_FALSE(pidref_equal(&PIDREF_MAKE_FROM_PID(1), &PIDREF_NULL));
        ASSERT_TRUE(pidref_equal(&PIDREF_MAKE_FROM_PID(1), &PIDREF_MAKE_FROM_PID(1)));
        ASSERT_FALSE(pidref_equal(&PIDREF_MAKE_FROM_PID(1), &PIDREF_MAKE_FROM_PID(2)));
}

TEST(pidref_set_pid) {
        _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;
        int r;

        r = pidref_set_pid(&pidref, 1);
        if (r == -ESRCH)
                return (void) log_tests_skipped_errno(r, "PID1 does not exist");
        ASSERT_OK(r);

        ASSERT_TRUE(pidref_equal(&pidref, &PIDREF_MAKE_FROM_PID(1)));
        ASSERT_FALSE(pidref_equal(&pidref, &PIDREF_MAKE_FROM_PID(2)));
}

TEST(pidref_set_self) {
        _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;

        ASSERT_OK(pidref_set_self(&pidref));
        ASSERT_TRUE(pidref_equal(&pidref, &PIDREF_MAKE_FROM_PID(getpid_cached())));
        ASSERT_FALSE(pidref_equal(&pidref, &PIDREF_MAKE_FROM_PID(getpid_cached()+1)));
}

TEST(pidref_set_pidstr) {
        _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;
        char buf[DECIMAL_STR_MAX(pid_t)];

        xsprintf(buf, PID_FMT, getpid_cached());
        ASSERT_OK(pidref_set_pidstr(&pidref, buf));
        ASSERT_TRUE(pidref_equal(&pidref, &PIDREF_MAKE_FROM_PID(getpid_cached())));
        ASSERT_FALSE(pidref_equal(&pidref, &PIDREF_MAKE_FROM_PID(getpid_cached()+1)));
}

TEST(pidref_set_pidfd) {
        _cleanup_(pidref_done) PidRef a = PIDREF_NULL, b = PIDREF_NULL, c = PIDREF_NULL, d = PIDREF_NULL;

        ASSERT_OK(pidref_set_self(&a));
        if (a.fd < 0)
                return (void) log_tests_skipped("PIDFD not supported");

        ASSERT_OK(pidref_set_pidfd(&b, a.fd));
        ASSERT_TRUE(pidref_equal(&a, &b));
        ASSERT_OK(pidref_set_pidfd_take(&c, b.fd));
        b.fd = -EBADF;
        ASSERT_TRUE(pidref_equal(&a, &c));
        ASSERT_OK(pidref_set_pidfd_consume(&d, TAKE_FD(c.fd)));
        ASSERT_TRUE(pidref_equal(&a, &d));
}

TEST(pidref_is_self) {
        _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;

        ASSERT_OK(pidref_set_self(&pidref));
        ASSERT_TRUE(pidref_is_self(&pidref));

        ASSERT_FALSE(pidref_is_self(/* pidref= */ NULL));
        ASSERT_FALSE(pidref_is_self(&PIDREF_NULL));
        ASSERT_TRUE(pidref_is_self(&PIDREF_MAKE_FROM_PID(getpid_cached())));
        ASSERT_FALSE(pidref_is_self(&PIDREF_MAKE_FROM_PID(getpid_cached()+1)));
}

TEST(pidref_copy) {
        _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;
        int r;

        ASSERT_OK(pidref_copy(/* pidref= */ NULL, &pidref));
        ASSERT_FALSE(pidref_is_set(&pidref));

        ASSERT_OK(pidref_copy(&PIDREF_NULL, &pidref));
        ASSERT_FALSE(pidref_is_set(&pidref));

        ASSERT_OK(pidref_copy(&PIDREF_MAKE_FROM_PID(getpid_cached()), &pidref));
        ASSERT_TRUE(pidref_is_self(&pidref));
        pidref_done(&pidref);

        r = pidref_copy(&PIDREF_MAKE_FROM_PID(1), &pidref);
        if (r == -ESRCH)
                return (void) log_tests_skipped_errno(r, "PID1 does not exist");
        ASSERT_OK(r);
        ASSERT_TRUE(pidref_equal(&pidref, &PIDREF_MAKE_FROM_PID(1)));
}

TEST(pidref_dup) {
        _cleanup_(pidref_freep) PidRef *pidref = NULL;
        int r;

        ASSERT_OK(pidref_dup(/* pidref= */ NULL, &pidref));
        ASSERT_NOT_NULL(pidref);
        ASSERT_FALSE(pidref_is_set(pidref));
        pidref = pidref_free(pidref);

        ASSERT_OK(pidref_dup(&PIDREF_NULL, &pidref));
        ASSERT_NOT_NULL(pidref);
        ASSERT_FALSE(pidref_is_set(pidref));
        pidref = pidref_free(pidref);

        ASSERT_OK(pidref_dup(&PIDREF_MAKE_FROM_PID(getpid_cached()), &pidref));
        ASSERT_TRUE(pidref_is_self(pidref));
        pidref = pidref_free(pidref);

        r = pidref_dup(&PIDREF_MAKE_FROM_PID(1), &pidref);
        if (r == -ESRCH)
                return (void) log_tests_skipped_errno(r, "PID1 does not exist");
        ASSERT_OK(r);
        ASSERT_TRUE(pidref_equal(pidref, &PIDREF_MAKE_FROM_PID(1)));
}

TEST(pidref_new_from_pid) {
        _cleanup_(pidref_freep) PidRef *pidref = NULL;
        int r;

        ASSERT_ERROR(pidref_new_from_pid(-1, &pidref), ESRCH);
        ASSERT_NULL(pidref);

        ASSERT_OK(pidref_new_from_pid(/* pid= */ 0, &pidref));
        ASSERT_TRUE(pidref_is_self(pidref));
        pidref = pidref_free(pidref);

        ASSERT_OK(pidref_new_from_pid(getpid_cached(), &pidref));
        ASSERT_TRUE(pidref_is_self(pidref));
        pidref = pidref_free(pidref);

        r = pidref_new_from_pid(1, &pidref);
        if (r == -ESRCH)
                return (void) log_tests_skipped_errno(r, "PID1 does not exist");
        ASSERT_OK(r);
        ASSERT_TRUE(pidref_equal(pidref, &PIDREF_MAKE_FROM_PID(1)));
}

TEST(pidref_kill) {
        _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;
        siginfo_t si;

        ASSERT_OK_POSITIVE(pidref_safe_fork("(test-pidref-kill)", FORK_DEATHSIG_SIGKILL|FORK_FREEZE, &pidref));

        ASSERT_OK(pidref_kill(&pidref, SIGKILL));
        ASSERT_OK(pidref_wait_for_terminate(&pidref, &si));
        ASSERT_EQ(si.si_signo, SIGCHLD);
}

TEST(pidref_kill_and_sigcont) {
        _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;
        siginfo_t si;

        ASSERT_OK_POSITIVE(pidref_safe_fork("(test-pidref-kill-and-sigcont)", FORK_DEATHSIG_SIGTERM|FORK_FREEZE, &pidref));

        ASSERT_OK(pidref_kill_and_sigcont(&pidref, SIGTERM));
        ASSERT_OK(pidref_wait_for_terminate(&pidref, &si));
        ASSERT_EQ(si.si_signo, SIGCHLD);
}

TEST(pidref_sigqueue) {
        _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;
        siginfo_t si;

        ASSERT_OK_POSITIVE(pidref_safe_fork("(test-pidref-sigqueue)", FORK_DEATHSIG_SIGTERM|FORK_FREEZE, &pidref));

        ASSERT_OK(pidref_sigqueue(&pidref, SIGTERM, 42));
        ASSERT_OK(pidref_wait_for_terminate(&pidref, &si));
        ASSERT_EQ(si.si_signo, SIGCHLD);
}

TEST(pidref_done_sigkill_wait) {
        _cleanup_(pidref_done_sigkill_wait) PidRef pidref = PIDREF_NULL;

        ASSERT_OK_POSITIVE(pidref_safe_fork("(test-pidref-done-sigkill-wait)", FORK_DEATHSIG_SIGKILL|FORK_FREEZE, &pidref));
}

TEST(pidref_verify) {
        _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;
        int r;

        ASSERT_ERROR(pidref_verify(/* pidref= */ NULL), ESRCH);
        ASSERT_ERROR(pidref_verify(&PIDREF_NULL), ESRCH);

        ASSERT_OK_POSITIVE(pidref_verify(&PIDREF_MAKE_FROM_PID(1)));
        ASSERT_OK_ZERO(pidref_verify(&PIDREF_MAKE_FROM_PID(getpid_cached())));

        ASSERT_OK(pidref_set_self(&pidref));
        ASSERT_OK(r = pidref_verify(&pidref));
        ASSERT_EQ(r, (pidref.fd >= 0));
}

TEST(pidref_is_automatic) {
        ASSERT_FALSE(pidref_is_automatic(/* pidref= */ NULL));
        ASSERT_FALSE(pidref_is_automatic(&PIDREF_NULL));
        ASSERT_FALSE(pidref_is_automatic(&PIDREF_MAKE_FROM_PID(1)));
        ASSERT_FALSE(pidref_is_automatic(&PIDREF_MAKE_FROM_PID(getpid_cached())));
        ASSERT_TRUE(pidref_is_automatic(&PIDREF_AUTOMATIC));

        ASSERT_FALSE(pid_is_automatic(0));
        ASSERT_FALSE(pid_is_automatic(1));
        ASSERT_FALSE(pid_is_automatic(getpid_cached()));
        ASSERT_TRUE(pid_is_automatic(PID_AUTOMATIC));

        ASSERT_FALSE(pidref_is_set(&PIDREF_AUTOMATIC));
        ASSERT_FALSE(pid_is_valid(PID_AUTOMATIC));
}

TEST(pidref_is_remote) {
        ASSERT_FALSE(pidref_is_remote(/* pidref= */ NULL));
        ASSERT_FALSE(pidref_is_remote(&PIDREF_NULL));
        ASSERT_FALSE(pidref_is_remote(&PIDREF_MAKE_FROM_PID(1)));
        ASSERT_FALSE(pidref_is_remote(&PIDREF_MAKE_FROM_PID(getpid_cached())));
        ASSERT_FALSE(pidref_is_remote(&PIDREF_AUTOMATIC));

        PidRef p = {
                .pid = 1,
                .fd = -EREMOTE,
                .fd_id = 4711,
        };

        ASSERT_TRUE(pidref_is_set(&p));
        ASSERT_TRUE(pidref_is_remote(&p));
        ASSERT_FALSE(pidref_is_automatic(&p));
        ASSERT_ERROR(pidref_kill(&p, SIGTERM), EREMOTE);
        ASSERT_ERROR(pidref_kill_and_sigcont(&p, SIGTERM), EREMOTE);
        ASSERT_ERROR(pidref_wait_for_terminate(&p, /* ret_si= */ NULL), EREMOTE);
        ASSERT_ERROR(pidref_verify(&p), EREMOTE);
}

TEST(pidref_thread) {
        _cleanup_(pidref_done) PidRef self = PIDREF_NULL, thread = PIDREF_NULL, copy = PIDREF_NULL, from_fd = PIDREF_NULL;
        _cleanup_free_ char *comm_self = NULL, *comm_thread = NULL;

        ASSERT_OK(pidref_set_self(&self));
        ASSERT_FALSE(pidref_is_thread(&self));
        ASSERT_ERROR(pidref_get_thread_id(&self), EBADR);
        ASSERT_EQ(pidref_get_pid_or_tid(&self), getpid_cached());

        ASSERT_FALSE(pidref_is_thread(&PIDREF_NULL));
        ASSERT_ERROR(pidref_get_thread_id(&PIDREF_NULL), ESRCH);
        ASSERT_ERROR(pidref_get_pid_or_tid(&PIDREF_NULL), ESRCH);
        ASSERT_ERROR(pidref_get_thread_id(/* pidref= */ NULL), ESRCH);

        /* PIDs with the thread marker set are refused */
        ASSERT_ERROR(pidref_set_pid(&thread, getpid_cached() | PIDREF_THREAD_MARKER), ESRCH);
        ASSERT_FALSE(pid_is_valid(getpid_cached() | PIDREF_THREAD_MARKER));
        ASSERT_TRUE(pid_is_valid((pid_t) TASKS_MAX));
        ASSERT_FALSE(pid_is_valid((pid_t) TASKS_MAX + 1));

        /* We run on the main thread, hence our TID equals our PID */
        ASSERT_OK(pidref_set_pid_full(&thread, /* pid= */ 0, PIDREF_REFUSE_PROCESS));
        ASSERT_TRUE(pidref_is_set(&thread));
        ASSERT_TRUE(pidref_is_thread(&thread));
        ASSERT_EQ(pidref_get_thread_id(&thread), gettid());
        ASSERT_EQ(pidref_get_thread_id(&thread), getpid_cached());
        ASSERT_EQ(pidref_get_pid_or_tid(&thread), getpid_cached());

        /* A thread is never equal to a process, even if the main thread is referenced */
        ASSERT_FALSE(pidref_equal(&thread, &self));
        ASSERT_FALSE(pidref_is_self(&thread));

        /* Operations that work on both threads and processes */
        ASSERT_OK(pidref_verify(&thread));
        ASSERT_OK_POSITIVE(pidref_is_alive(&thread));
        /* Without a thread pidfd (i.e. on kernels older than 6.9) thread-directed signals cannot be sent */
        if (thread.fd >= 0)
                ASSERT_OK(pidref_kill(&thread, /* sig= */ 0));
        else
                ASSERT_ERROR(pidref_kill(&thread, /* sig= */ 0), ENOMEDIUM);
        ASSERT_OK(pidref_get_comm(&self, &comm_self));
        ASSERT_OK(pidref_get_comm(&thread, &comm_thread));
        ASSERT_STREQ(comm_self, comm_thread);

        /* Operations that make no sense on threads */
        ASSERT_ERROR(pidref_wait_for_terminate(&thread, /* ret_si= */ NULL), EBADR);
        ASSERT_ERROR(pidref_get_ppid(&thread, /* ret= */ NULL), EBADR);
        ASSERT_ERROR(pidref_is_my_child(&thread), EBADR);
        ASSERT_ERROR(pidref_is_unwaited(&thread), EBADR);

        /* Copies and PidRefs created from the pidfd are threads too */
        ASSERT_OK(pidref_copy(&thread, &copy));
        ASSERT_TRUE(pidref_is_thread(&copy));
        ASSERT_TRUE(pidref_equal(&thread, &copy));

        if (thread.fd < 0)
                return (void) log_tests_skipped("Thread pidfds not supported");

        /* Thread pidfds are refused by default, and if PIDREF_REFUSE_THREAD is specified */
        ASSERT_ERROR(pidref_set_pidfd(&from_fd, thread.fd), EBADR);
        ASSERT_FALSE(pidref_is_set(&from_fd));
        ASSERT_ERROR(pidref_set_pidfd_full(&from_fd, thread.fd, PIDREF_REFUSE_THREAD), EBADR);
        ASSERT_FALSE(pidref_is_set(&from_fd));

        /* … but accepted otherwise, and result in thread PidRefs */
        PidRefFlags flags;
        FOREACH_ARGUMENT(flags, 0, PIDREF_REFUSE_PROCESS) {
                ASSERT_OK(pidref_set_pidfd_full(&from_fd, thread.fd, flags));
                ASSERT_TRUE(pidref_is_thread(&from_fd));
                ASSERT_EQ(pidref_get_thread_id(&from_fd), getpid_cached());
                ASSERT_TRUE(pidref_equal(&thread, &from_fd));
                pidref_done(&from_fd);
        }

        /* Process pidfds are refused if PIDREF_REFUSE_PROCESS is specified … */
        ASSERT_ERROR(pidref_set_pidfd_full(&from_fd, self.fd, PIDREF_REFUSE_PROCESS), EBADR);
        ASSERT_FALSE(pidref_is_set(&from_fd));

        /* … but accepted otherwise, and result in process PidRefs */
        FOREACH_ARGUMENT(flags, 0, PIDREF_REFUSE_THREAD) {
                ASSERT_OK(pidref_set_pidfd_full(&from_fd, self.fd, flags));
                ASSERT_FALSE(pidref_is_thread(&from_fd));
                ASSERT_TRUE(pidref_equal(&self, &from_fd));
                pidref_done(&from_fd);
        }
}

typedef struct CommThread {
        int tid_pipe[2];
        int quit_pipe[2];
        pid_t tid;
        char *process_comm;
        char *main_thread_comm;
        char *own_comm;
} CommThread;

static void* comm_thread(void *userdata) {
        CommThread *ct = ASSERT_PTR(userdata);
        _cleanup_(pidref_done) PidRef main_thread = PIDREF_NULL, own_thread = PIDREF_NULL;
        char c;

        ASSERT_EQ(pthread_setname_np(pthread_self(), "pidrefthread"), 0);

        /* Query the process and the main thread from a thread other than the main thread, i.e. where
         * PR_GET_NAME would return the wrong name */
        ASSERT_OK(pid_get_comm(/* pid= */ 0, &ct->process_comm));
        ASSERT_OK(pidref_set_pid_full(&main_thread, getpid_cached(), PIDREF_REFUSE_PROCESS));
        ASSERT_OK(pidref_get_comm(&main_thread, &ct->main_thread_comm));
        ASSERT_OK(pidref_set_pid_full(&own_thread, /* pid= */ 0, PIDREF_REFUSE_PROCESS));
        ASSERT_OK(pidref_get_comm(&own_thread, &ct->own_comm));

        ct->tid = gettid();
        ASSERT_EQ(write(ct->tid_pipe[1], &ct->tid, sizeof(ct->tid)), (ssize_t) sizeof(ct->tid));
        (void) read(ct->quit_pipe[0], &c, sizeof(c)); /* Returns once the write end is closed */
        return NULL;
}

TEST(pidref_thread_comm) {
        _cleanup_(pidref_done) PidRef self = PIDREF_NULL, main_thread = PIDREF_NULL, other_thread = PIDREF_NULL;
        _cleanup_free_ char *process_comm = NULL, *main_thread_comm = NULL, *other_thread_comm = NULL;
        CommThread ct = {
                .tid_pipe = EBADF_PAIR,
                .quit_pipe = EBADF_PAIR,
        };
        pthread_t thread;
        pid_t tid;

        ASSERT_OK(pidref_set_self(&self));
        ASSERT_OK(pidref_get_comm(&self, &process_comm));
        ASSERT_OK(pidref_set_pid_full(&main_thread, /* pid= */ 0, PIDREF_REFUSE_PROCESS));
        ASSERT_OK(pidref_get_comm(&main_thread, &main_thread_comm));
        ASSERT_STREQ(process_comm, main_thread_comm);

        ASSERT_OK_ERRNO(pipe2(ct.tid_pipe, O_CLOEXEC));
        ASSERT_OK_ERRNO(pipe2(ct.quit_pipe, O_CLOEXEC));
        ASSERT_EQ(pthread_create(&thread, /* attr= */ NULL, comm_thread, &ct), 0);
        ASSERT_EQ(read(ct.tid_pipe[0], &tid, sizeof(tid)), (ssize_t) sizeof(tid));

        /* The other thread sees the right names for the process and our main thread, and its own name */
        ASSERT_STREQ(ct.process_comm, process_comm);
        ASSERT_STREQ(ct.main_thread_comm, process_comm);
        ASSERT_STREQ(ct.own_comm, "pidrefthread");

        /* And we see the other thread's name */
        ASSERT_OK(pidref_set_pid_full(&other_thread, tid, PIDREF_REFUSE_PROCESS));
        ASSERT_OK(pidref_get_comm(&other_thread, &other_thread_comm));
        ASSERT_STREQ(other_thread_comm, "pidrefthread");

        /* All of them belong to our thread group, with and without pidfd */
        pid_t tgid;
        ASSERT_OK(pidref_get_tgid(&self, &tgid));
        ASSERT_EQ(tgid, getpid_cached());
        ASSERT_OK(pidref_get_tgid(&main_thread, &tgid));
        ASSERT_EQ(tgid, getpid_cached());
        ASSERT_OK(pidref_get_tgid(&other_thread, &tgid));
        ASSERT_EQ(tgid, getpid_cached());
        other_thread.fd = safe_close(other_thread.fd);
        ASSERT_OK(pidref_get_tgid(&other_thread, &tgid));
        ASSERT_EQ(tgid, getpid_cached());

        /* A process PidRef wrongly initialized from the TID of a thread other than the main thread (which
         * the kernel refuses to allocate a pidfd for) is recognizable as such */
        ASSERT_OK(pidref_get_tgid(&PIDREF_MAKE_FROM_PID(tid), &tgid));
        ASSERT_EQ(tgid, getpid_cached());
        ASSERT_NE(tgid, tid);

        ct.quit_pipe[1] = safe_close(ct.quit_pipe[1]);
        ASSERT_EQ(pthread_join(thread, /* retval= */ NULL), 0);
        safe_close_pair(ct.tid_pipe);
        safe_close_pair(ct.quit_pipe);
        free(ct.process_comm);
        free(ct.main_thread_comm);
        free(ct.own_comm);

        /* Once the thread is gone, this fails. Note that pthread_join() returns as soon as the kernel cleared
         * the TID, which happens slightly before the thread is fully gone, hence wait a bit. The thread
         * pidfd has been closed above, hence this exercises the procfs fallback. */
        int r;
        for (usec_t end = usec_add(now(CLOCK_MONOTONIC), 10 * USEC_PER_SEC);;) {
                r = pidref_get_tgid(&other_thread, &tgid);
                if (r < 0 || now(CLOCK_MONOTONIC) > end)
                        break;

                usleep_safe(10 * USEC_PER_MSEC);
        }
        ASSERT_ERROR(r, ESRCH);

        /* An unset PidRef fails the same way */
        ASSERT_ERROR(pidref_get_tgid(&PIDREF_NULL, &tgid), ESRCH);
}

TEST(pidref_wait_for_terminate_timeout) {
        _cleanup_(pidref_done_sigkill_wait) PidRef pidref = PIDREF_NULL;
        siginfo_t si;

        /* Test successful termination within timeout */
        ASSERT_OK(pidref_safe_fork("(test-pidref-wait-timeout)", FORK_DEATHSIG_SIGKILL|FORK_FREEZE, &pidref));

        ASSERT_OK(pidref_kill(&pidref, SIGKILL));
        ASSERT_OK(pidref_wait_for_terminate_full(&pidref, 5 * USEC_PER_SEC, &si));
        ASSERT_EQ(si.si_signo, SIGCHLD);

        pidref_done(&pidref);

        /* Test timeout when process doesn't terminate */
        ASSERT_OK(pidref_safe_fork("(test-pidref-wait-timeout-expired)", FORK_DEATHSIG_SIGKILL|FORK_FREEZE, &pidref));
        ASSERT_ERROR(pidref_wait_for_terminate_full(&pidref, 100 * USEC_PER_MSEC, /* ret_si= */ NULL), ETIMEDOUT);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
