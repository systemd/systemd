/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <linux/oom.h>
#include <linux/pidfd.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/eventfd.h>
#include <sys/fsuid.h>
#include <sys/mount.h>
#include <sys/personality.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include "strv.h"
#if HAVE_VALGRIND_VALGRIND_H
#include <valgrind/valgrind.h>
#endif

#include "sd-daemon.h"

#include "alloc-util.h"
#include "architecture.h"
#include "argv-util.h"
#include "errno-list.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fs-util.h"
#include "io-util.h"
#include "ioprio-util.h"
#include "log.h"
#include "namespace-util.h"
#include "parse-util.h"
#include "path-util.h"
#include "pidref.h"
#include "process-util.h"
#include "procfs-util.h"
#include "rlimit-util.h"
#include "rm-rf.h"
#include "signal-util.h"
#include "socket-util.h"
#include "stdio-util.h"
#include "string-util.h"
#include "terminal-util.h"
#include "tests.h"
#include "time-util.h"
#include "tmpfile-util.h"
#include "user-util.h"
#include "virt.h"

static void test_pid_get_comm_one(pid_t pid) {
        struct stat st;
        _cleanup_free_ char *a = NULL, *c = NULL, *d = NULL, *f = NULL, *i = NULL;
        _cleanup_free_ char *env = NULL;
        char path[STRLEN("/proc//comm") + DECIMAL_STR_MAX(pid_t)];
        pid_t e;
        uid_t u;
        gid_t g;
        dev_t h;
        int r;

        log_info("/* %s */", __func__);

        xsprintf(path, "/proc/"PID_FMT"/comm", pid);

        if (stat(path, &st) == 0) {
                ASSERT_OK(pid_get_comm(pid, &a));
                log_info("PID"PID_FMT" comm: '%s'", pid, a);
        } else
                log_warning("%s not exist.", path);

        ASSERT_OK(pid_get_cmdline(pid, /* max_columns= */ 0, PROCESS_CMDLINE_COMM_FALLBACK, &c));
        log_info("PID"PID_FMT" cmdline: '%s'", pid, c);

        ASSERT_OK(pid_get_cmdline(pid, 8, /* flags= */ 0, &d));
        log_info("PID"PID_FMT" cmdline truncated to 8: '%s'", pid, d);

        free(d);
        ASSERT_OK(pid_get_cmdline(pid, 1, /* flags= */ 0, &d));
        log_info("PID"PID_FMT" cmdline truncated to 1: '%s'", pid, d);

        r = pid_get_ppid(pid, &e);
        if (pid == 1)
                ASSERT_ERROR(r, EADDRNOTAVAIL);
        else
                ASSERT_OK(r);
        if (r >= 0) {
                log_info("PID"PID_FMT" PPID: "PID_FMT, pid, e);
                ASSERT_GT(e, 0);
        }

        ASSERT_TRUE(pid_is_kernel_thread(pid) == 0 || pid != 1);

        ASSERT_OK_OR(get_process_exe(pid, &f), -EACCES);
        log_info("PID"PID_FMT" exe: '%s'", pid, strna(f));

        ASSERT_OK_ZERO(pid_get_uid(pid, &u));
        log_info("PID"PID_FMT" UID: "UID_FMT, pid, u);

        ASSERT_OK_ZERO(get_process_gid(pid, &g));
        log_info("PID"PID_FMT" GID: "GID_FMT, pid, g);

        r = ASSERT_OK_OR(get_process_environ(pid, &env), -EACCES);
        log_info("PID"PID_FMT" strlen(environ): %zi", pid, env ? (ssize_t) strlen(env) : (ssize_t) r);

        if (!detect_container() && pid == 1)
                ASSERT_ERROR(get_ctty_devnr(pid, &h), ENXIO);

        (void) getenv_for_pid(pid, "PATH", &i);
        log_info("PID"PID_FMT" $PATH: '%s'", pid, strna(i));
}

TEST(pid_get_comm) {
        if (saved_argc > 1) {
                pid_t pid = 0;

                (void) parse_pid(saved_argv[1], &pid);
                test_pid_get_comm_one(pid);
        } else {
                if (sd_booted() > 0)
                        test_pid_get_comm_one(1);
                test_pid_get_comm_one(getpid());
        }
}

TEST(pidref_get_exe) {
        _cleanup_(pidref_done) PidRef self = PIDREF_NULL, other = PIDREF_NULL;
        _cleanup_free_ char *expected = NULL, *exe = NULL;

        ASSERT_OK(pidref_set_self(&self));
        ASSERT_OK(get_process_exe(/* pid= */ 0, &expected));
        ASSERT_OK(pidref_get_exe(&self, &exe));
        ASSERT_STREQ(exe, expected);
        ASSERT_OK(pidref_get_exe(&self, /* ret= */ NULL));
        ASSERT_ERROR(pidref_get_exe(&PIDREF_NULL, /* ret= */ NULL), ESRCH);
        ASSERT_ERROR(pidref_get_exe(&(PidRef) { .pid = self.pid, .fd = -EREMOTE }, /* ret= */ NULL), EREMOTE);

        /* Simulate PID reuse: /proc/PID/exe is readable, but the pidfd belongs to a different process. */
        ASSERT_OK(pidref_set_parent(&other));
        if (other.fd < 0 || other.pid == self.pid)
                return (void) log_tests_skipped("No parent pidfd available");

        other.pid = self.pid;
        char *saved = exe;
        ASSERT_ERROR(pidref_get_exe(&other, &exe), ESRCH);
        ASSERT_PTR_EQ(exe, saved);
}

static void test_pid_get_cmdline_one(pid_t pid) {
        _cleanup_free_ char *c = NULL, *d = NULL, *e = NULL, *f = NULL, *g = NULL, *h = NULL, *joined = NULL;
        _cleanup_strv_free_ char **strv_a = NULL, **strv_b = NULL;
        int r;

        r = pid_get_cmdline(pid, SIZE_MAX, /* flags= */ 0, &c);
        log_info("PID "PID_FMT": %s", pid, r >= 0 ? c : ERRNO_NAME(r));

        r = pid_get_cmdline(pid, SIZE_MAX, PROCESS_CMDLINE_COMM_FALLBACK, &d);
        log_info("      %s", r >= 0 ? d : ERRNO_NAME(r));

        r = pid_get_cmdline(pid, SIZE_MAX, PROCESS_CMDLINE_QUOTE, &e);
        log_info("      %s", r >= 0 ? e : ERRNO_NAME(r));

        r = pid_get_cmdline(pid, SIZE_MAX, PROCESS_CMDLINE_QUOTE | PROCESS_CMDLINE_COMM_FALLBACK, &f);
        log_info("      %s", r >= 0 ? f : ERRNO_NAME(r));

        r = pid_get_cmdline(pid, SIZE_MAX, PROCESS_CMDLINE_QUOTE_POSIX, &g);
        log_info("      %s", r >= 0 ? g : ERRNO_NAME(r));

        r = pid_get_cmdline(pid, SIZE_MAX, PROCESS_CMDLINE_QUOTE_POSIX | PROCESS_CMDLINE_COMM_FALLBACK, &h);
        log_info("      %s", r >= 0 ? h : ERRNO_NAME(r));

        r = pid_get_cmdline_strv(pid, /* flags= */ 0, &strv_a);
        if (r >= 0)
                ASSERT_NOT_NULL((joined = strv_join(strv_a, "\", \"")));
        log_info("      \"%s\"", r >= 0 ? joined : ERRNO_NAME(r));

        joined = mfree(joined);

        r = pid_get_cmdline_strv(pid, PROCESS_CMDLINE_COMM_FALLBACK, &strv_b);
        if (r >= 0)
                ASSERT_NOT_NULL((joined = strv_join(strv_b, "\", \"")));
        log_info("      \"%s\"", r >= 0 ? joined : ERRNO_NAME(r));
}

TEST(pid_get_cmdline) {
        _cleanup_closedir_ DIR *d = NULL;
        int r;

        ASSERT_OK(proc_dir_open(&d));

        for (;;) {
                pid_t pid;
                ASSERT_OK(r = proc_dir_read(d, &pid));

                if (r == 0) /* EOF */
                        break;

                test_pid_get_cmdline_one(pid);
        }
}

static void test_pid_get_comm_escape_one(const char *input, const char *output) {
        _cleanup_free_ char *n = NULL;

        log_debug("input: <%s> — output: <%s>", input, output);

        ASSERT_OK(proc_set_comm(input));
        ASSERT_OK(pid_get_comm(/* pid= */ 0, &n));

        log_debug("got: <%s>", n);

        ASSERT_STREQ(n, output);
}

TEST(pid_get_comm_escape) {
        _cleanup_free_ char *saved = NULL;

        ASSERT_OK(pid_get_comm(/* pid= */ 0, &saved));

        test_pid_get_comm_escape_one("", "");
        test_pid_get_comm_escape_one("foo", "foo");
        test_pid_get_comm_escape_one("012345678901234", "012345678901234");
        test_pid_get_comm_escape_one("0123456789012345", "012345678901234");
        test_pid_get_comm_escape_one("äöüß", "\\303\\244\\303\\266\\303\\274\\303\\237");
        test_pid_get_comm_escape_one("xäöüß", "x\\303\\244\\303\\266\\303\\274\\303\\237");
        test_pid_get_comm_escape_one("xxäöüß", "xx\\303\\244\\303\\266\\303\\274\\303\\237");
        test_pid_get_comm_escape_one("xxxäöüß", "xxx\\303\\244\\303\\266\\303\\274\\303\\237");
        test_pid_get_comm_escape_one("xxxxäöüß", "xxxx\\303\\244\\303\\266\\303\\274\\303\\237");
        test_pid_get_comm_escape_one("xxxxxäöüß", "xxxxx\\303\\244\\303\\266\\303\\274\\303\\237");

        ASSERT_OK(proc_set_comm(saved));
}

TEST(pid_is_unwaited) {
        pid_t pid;

        pid = fork();
        ASSERT_OK_ERRNO(pid);
        if (pid == 0) {
                _exit(EXIT_SUCCESS);
        } else {
                int status;

                ASSERT_OK_EQ_ERRNO(waitpid(pid, &status, 0), pid);
                ASSERT_OK_ZERO(pid_is_unwaited(pid));
        }
        ASSERT_OK_POSITIVE(pid_is_unwaited(getpid_cached()));
        ASSERT_FAIL(pid_is_unwaited(-1));
}

TEST(pid_is_alive) {
        pid_t pid;

        pid = fork();
        ASSERT_OK_ERRNO(pid);
        if (pid == 0) {
                _exit(EXIT_SUCCESS);
        } else {
                int status;

                ASSERT_OK_EQ_ERRNO(waitpid(pid, &status, 0), pid);
                ASSERT_OK_ZERO(pid_is_alive(pid));
        }
        ASSERT_OK_POSITIVE(pid_is_alive(getpid_cached()));
        ASSERT_FAIL(pid_is_alive(-1));
}

TEST(personality) {
        ASSERT_NOT_NULL(personality_to_string(PER_LINUX));
        ASSERT_NULL(personality_to_string(PERSONALITY_INVALID));

        ASSERT_STREQ(personality_to_string(PER_LINUX), architecture_to_string(native_architecture()));

        ASSERT_EQ(personality_from_string(personality_to_string(PER_LINUX)), (unsigned long) PER_LINUX);
        ASSERT_EQ(personality_from_string(architecture_to_string(native_architecture())), (unsigned long) PER_LINUX);

#ifdef __x86_64__
        ASSERT_STREQ(personality_to_string(PER_LINUX), "x86-64");
        ASSERT_STREQ(personality_to_string(PER_LINUX32), "x86");

        ASSERT_EQ(personality_from_string("x86-64"), (unsigned long) PER_LINUX);
        ASSERT_EQ(personality_from_string("x86"), (unsigned long) PER_LINUX32);
        ASSERT_EQ(personality_from_string("ia64"), PERSONALITY_INVALID);
        ASSERT_EQ(personality_from_string(NULL), PERSONALITY_INVALID);

        ASSERT_EQ(personality_from_string(personality_to_string(PER_LINUX32)), (unsigned long) PER_LINUX32);
#endif
}

TEST(pid_get_cmdline_harder) {
        char path[] = "/tmp/test-cmdlineXXXXXX";
        _cleanup_close_ int fd = -EBADF;
        _cleanup_free_ char *line = NULL;
        _cleanup_strv_free_ char **args = NULL;
        int r;

        if (geteuid() != 0)
                return (void) log_info("Skipping %s: not root", __func__);

        if (!have_namespaces())
                return (void) log_notice("Testing without namespaces, skipping %s", __func__);

#if HAVE_VALGRIND_VALGRIND_H
        /* valgrind patches open(/proc//cmdline)
         * so, test_pid_get_cmdline_harder fails always
         * See https://github.com/systemd/systemd/pull/3555#issuecomment-226564908 */
        if (RUNNING_ON_VALGRIND)
                return (void) log_info("Skipping %s: running on valgrind", __func__);
#endif

        r = ASSERT_OK(pidref_safe_fork("(cmdline)", FORK_WAIT|FORK_LOG|FORK_DEATHSIG_SIGKILL, /* ret= */ NULL));
        if (r == 0) {
                r = detach_mount_namespace();
                if (r < 0) {
                        log_warning_errno(r, "detach mount namespace failed: %m");
                        if (!ERRNO_IS_PRIVILEGE(r))
                                ASSERT_OK(r);
                        return;
                }

                fd = mkostemp(path, O_CLOEXEC);
                ASSERT_OK_ERRNO(fd);

                /* Note that we don't unmount the following bind-mount at the end of the test because the kernel
                * will clear up its /proc/PID/ hierarchy automatically as soon as the test stops. */
                if (mount(path, "/proc/self/cmdline", "bind", MS_BIND, /* data= */ NULL) < 0) {
                        /* This happens under selinux… Abort the test in this case. */
                        log_warning_errno(errno, "mount(..., \"/proc/self/cmdline\", \"bind\", ...) failed: %m");
                        ASSERT_TRUE(IN_SET(errno, EPERM, EACCES));
                        return;
                }

                /* Set RLIMIT_STACK to infinity to test we don't try to allocate unnecessarily large values to read
                * the cmdline. */
                if (setrlimit(RLIMIT_STACK, &RLIMIT_MAKE_CONST(RLIM_INFINITY)) < 0)
                        log_warning("Testing without RLIMIT_STACK=infinity");

                ASSERT_OK_ERRNO(unlink(path));

                ASSERT_OK(proc_set_comm("testa"));

                ASSERT_ERROR(pid_get_cmdline(/* pid= */ 0, SIZE_MAX, /* flags= */ 0, &line), ENOENT);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, SIZE_MAX, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "[testa]");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, SIZE_MAX, PROCESS_CMDLINE_COMM_FALLBACK | PROCESS_CMDLINE_QUOTE, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "\"[testa]\""); /* quoting is enabled here */
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, /* max_columns= */ 0, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 1, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                ASSERT_STREQ(line, "…");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 2, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                ASSERT_STREQ(line, "[…");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 3, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                ASSERT_STREQ(line, "[t…");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 4, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                ASSERT_STREQ(line, "[te…");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 5, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                ASSERT_STREQ(line, "[tes…");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 6, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                ASSERT_STREQ(line, "[test…");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 7, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                ASSERT_STREQ(line, "[testa]");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 8, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                ASSERT_STREQ(line, "[testa]");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline_strv(/* pid= */ 0, PROCESS_CMDLINE_COMM_FALLBACK, &args));
                ASSERT_STRV_EQ_SET(args, "[testa]");
                args = strv_free(args);

        /* Test with multiple arguments that don't require quoting */

                ASSERT_OK_EQ_ERRNO(write(fd, "foo\0bar", 8), 8);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, SIZE_MAX, /* flags= */ 0, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "foo bar");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, SIZE_MAX, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                ASSERT_STREQ(line, "foo bar");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline_strv(/* pid= */ 0, PROCESS_CMDLINE_COMM_FALLBACK, &args));
                ASSERT_STRV_EQ_SET(args, "foo", "bar");
                args = strv_free(args);

                ASSERT_OK_EQ_ERRNO(write(fd, "quux", 4), 4);
                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, SIZE_MAX, /* flags= */ 0, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "foo bar quux");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, SIZE_MAX, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "foo bar quux");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 1, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "…");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 2, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "f…");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 3, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "fo…");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 4, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "foo…");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 5, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "foo …");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 6, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "foo b…");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 7, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "foo ba…");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 8, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "foo bar…");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 9, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "foo bar …");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 10, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "foo bar q…");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 11, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "foo bar qu…");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 12, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "foo bar quux");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 13, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "foo bar quux");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 14, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "foo bar quux");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 1000, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "foo bar quux");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline_strv(/* pid= */ 0, PROCESS_CMDLINE_COMM_FALLBACK, &args));
                ASSERT_STRV_EQ_SET(args, "foo", "bar", "quux");
                args = strv_free(args);

                ASSERT_OK_ERRNO(ftruncate(fd, 0));
                ASSERT_OK(proc_set_comm("aaaa bbbb cccc"));

                ASSERT_ERROR(pid_get_cmdline(/* pid= */ 0, SIZE_MAX, /* flags= */ 0, &line), ENOENT);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, SIZE_MAX, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "[aaaa bbbb cccc]");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 10, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "[aaaa bbb…");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 11, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "[aaaa bbbb…");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, 12, PROCESS_CMDLINE_COMM_FALLBACK, &line));
                log_debug("'%s'", line);
                ASSERT_STREQ(line, "[aaaa bbbb …");
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline_strv(/* pid= */ 0, PROCESS_CMDLINE_COMM_FALLBACK, &args));
                ASSERT_STRV_EQ_SET(args, "[aaaa bbbb cccc]");
                args = strv_free(args);

                /* Test with multiple arguments that do require quoting */

#define CMDLINE1 "foo\0'bar'\0\"bar$\"\0x y z\0!``\0"
#define EXPECT1  "foo \"'bar'\" \"\\\"bar\\$\\\"\" \"x y z\" \"!\\`\\`\""
#define EXPECT1p "foo $'\\'bar\\'' $'\"bar$\"' $'x y z' $'!``'"
#define EXPECT1v STRV_MAKE("foo", "'bar'", "\"bar$\"", "x y z", "!``")

                ASSERT_OK_ZERO_ERRNO(lseek(fd, 0, SEEK_SET));
                ASSERT_OK_EQ_ERRNO(write(fd, CMDLINE1, sizeof(CMDLINE1)), (ssize_t) sizeof(CMDLINE1));
                ASSERT_OK_ZERO_ERRNO(ftruncate(fd, sizeof(CMDLINE1)));

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, SIZE_MAX, PROCESS_CMDLINE_QUOTE, &line));
                log_debug("got: ==%s==", line);
                log_debug("exp: ==%s==", EXPECT1);
                ASSERT_STREQ(line, EXPECT1);
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, SIZE_MAX, PROCESS_CMDLINE_QUOTE_POSIX, &line));
                log_debug("got: ==%s==", line);
                log_debug("exp: ==%s==", EXPECT1p);
                ASSERT_STREQ(line, EXPECT1p);
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline_strv(/* pid= */ 0, /* flags= */ 0, &args));
                ASSERT_STRV_EQ(args, EXPECT1v);
                args = strv_free(args);

#define CMDLINE2 "foo\0\1\2\3\0\0"
#define EXPECT2  "foo \"\\001\\002\\003\""
#define EXPECT2p "foo $'\\001\\002\\003'"
#define EXPECT2v STRV_MAKE("foo", "\1\2\3")

                ASSERT_OK_ZERO_ERRNO(lseek(fd, 0, SEEK_SET));
                ASSERT_OK_EQ_ERRNO(write(fd, CMDLINE2, sizeof(CMDLINE2)), (ssize_t) sizeof(CMDLINE2));
                ASSERT_OK_ZERO_ERRNO(ftruncate(fd, sizeof CMDLINE2));

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, SIZE_MAX, PROCESS_CMDLINE_QUOTE, &line));
                log_debug("got: ==%s==", line);
                log_debug("exp: ==%s==", EXPECT2);
                ASSERT_STREQ(line, EXPECT2);
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline(/* pid= */ 0, SIZE_MAX, PROCESS_CMDLINE_QUOTE_POSIX, &line));
                log_debug("got: ==%s==", line);
                log_debug("exp: ==%s==", EXPECT2p);
                ASSERT_STREQ(line, EXPECT2p);
                line = mfree(line);

                ASSERT_OK(pid_get_cmdline_strv(/* pid= */ 0, /* flags= */ 0, &args));
                ASSERT_STRV_EQ(args, EXPECT2v);
                args = strv_free(args);

                safe_close(fd);
                _exit(EXIT_SUCCESS);
        }
}

TEST(getpid_cached) {
        pid_t a, b, c, d, e, f;
        int r;

        a = getpid();
        b = getpid_cached();
        c = getpid();

        ASSERT_EQ(a, b);
        ASSERT_EQ(a, c);

        r = ASSERT_OK(pidref_safe_fork("(getpid)", FORK_WAIT|FORK_LOG|FORK_DEATHSIG_SIGKILL, /* ret= */ NULL));

        if (r == 0) {
                /* In child */
                a = getpid();
                b = getpid_cached();
                c = getpid();

                ASSERT_EQ(a, b);
                ASSERT_EQ(a, c);
                _exit(EXIT_SUCCESS);
        }

        d = getpid();
        e = getpid_cached();
        f = getpid();

        ASSERT_EQ(a, d);
        ASSERT_EQ(a, e);
        ASSERT_EQ(a, f);
}

TEST(getpid_measure) {
        usec_t t, q;

        unsigned long long iterations = slow_tests_enabled() ? 1000000 : 1000;

        log_info("/* %s (%llu iterations) */", __func__, iterations);

        t = now(CLOCK_MONOTONIC);
        for (unsigned long long i = 0; i < iterations; i++)
                (void) getpid();
        q = now(CLOCK_MONOTONIC) - t;

        log_info(" glibc getpid(): %lf μs each", (double) q / iterations);

        iterations *= 50; /* _cached() is about 50 times faster, so we need more iterations */

        t = now(CLOCK_MONOTONIC);
        for (unsigned long long i = 0; i < iterations; i++)
                (void) getpid_cached();
        q = now(CLOCK_MONOTONIC) - t;

        log_info("getpid_cached(): %lf μs each", (double) q / iterations);
}

TEST(pidref_safe_fork) {
        _cleanup_(pidref_done) PidRef child = PIDREF_NULL;
        siginfo_t status;
        pid_t pid;
        int r;

        r = pidref_safe_fork("(test-child)", FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|FORK_DEATHSIG_SIGTERM|FORK_REARRANGE_STDIO|FORK_REOPEN_LOG, &child);
        ASSERT_OK(r);

        if (r == 0) {
                /* child */
                usleep_safe(100 * USEC_PER_MSEC);

                _exit(88);
        }

        ASSERT_OK(pidref_wait_for_terminate(&child, &status));
        ASSERT_EQ(status.si_code, CLD_EXITED);
        ASSERT_EQ(status.si_status, 88);

        pidref_done(&child);
        r = pidref_safe_fork("(test-child)", FORK_DETACH, &child);
        if (r == 0) {
                /* Don't freeze so this doesn't linger around forever in case something goes wrong. */
                usleep_safe(100 * USEC_PER_SEC);
                _exit(EXIT_SUCCESS);
        }

        ASSERT_OK_POSITIVE(r);
        ASSERT_GT(child.pid, 0);
        ASSERT_OK(pidref_get_ppid(&child, &pid));
        ASSERT_OK(pidref_kill(&child, SIGKILL));

        if (is_reaper_process())
                ASSERT_EQ(pid, getpid_cached());
        else
                ASSERT_NE(pid, getpid_cached());
}

TEST(deathsig) {
        DeathSig d;
        int r;

        r = ASSERT_OK(pidref_safe_fork(
                        "(deathsig)",
                        FORK_RESET_SIGNALS|FORK_DEATHSIG_SIGTERM|FORK_LOG|FORK_WAIT,
                        /* ret= */ NULL));
        if (r == 0) {
                ASSERT_OK(deathsig_save(&d));
                ASSERT_EQ(d.signal, SIGTERM);
                ASSERT_EQ(d.ppid, getppid());

                /* Emulate what the kernel does on credential changes */
                ASSERT_OK(prctl_safe(PR_SET_PDEATHSIG, 0, 0, 0, 0));
                ASSERT_OK(deathsig_restore(&d));

                ASSERT_OK(deathsig_save(&d));
                ASSERT_EQ(d.signal, SIGTERM);

                /* No signal set? Then none must be set afterwards either */
                ASSERT_OK(prctl_safe(PR_SET_PDEATHSIG, 0, 0, 0, 0));
                ASSERT_OK(deathsig_save(&d));
                ASSERT_EQ(d.signal, 0);
                ASSERT_OK(deathsig_restore(&d));
                ASSERT_OK(deathsig_save(&d));
                ASSERT_EQ(d.signal, 0);

                _exit(EXIT_SUCCESS);
        }

        /* Now let the parent die while the signal isn't set */
        r = ASSERT_OK(pidref_safe_fork(
                        "(reaper)",
                        FORK_RESET_SIGNALS|FORK_DEATHSIG_SIGKILL|FORK_LOG|FORK_WAIT,
                        /* ret= */ NULL));
        if (r == 0) {
                _cleanup_close_pair_ int p[2] = EBADF_PAIR;
                siginfo_t si = {};
                char x;

                ASSERT_OK(make_reaper_process(true));
                ASSERT_OK_ERRNO(pipe2(p, O_CLOEXEC));

                r = ASSERT_OK(pidref_safe_fork(
                                "(parent)",
                                FORK_RESET_SIGNALS|FORK_DEATHSIG_SIGKILL|FORK_LOG|FORK_WAIT,
                                /* ret= */ NULL));
                if (r == 0) {
                        r = ASSERT_OK(pidref_safe_fork(
                                        "(child)",
                                        FORK_RESET_SIGNALS|FORK_DEATHSIG_SIGKILL|FORK_LOG,
                                        /* ret= */ NULL));
                        if (r == 0) {
                                ASSERT_OK(deathsig_save(&d));
                                ASSERT_OK(prctl_safe(PR_SET_PDEATHSIG, 0, 0, 0, 0));
                                ASSERT_OK_EQ_ERRNO(write(p[1], "x", 1), 1);

                                while (getppid() == d.ppid)
                                        usleep_safe(USEC_PER_MSEC);

                                ASSERT_OK(deathsig_restore(&d));
                                _exit(EXIT_FAILURE); /* not reached */
                        }

                        ASSERT_OK_EQ_ERRNO(read(p[0], &x, 1), 1);
                        _exit(EXIT_SUCCESS);
                }

                /* We inherited the child */
                ASSERT_OK_ERRNO(waitid(P_ALL, 0, &si, WEXITED));
                ASSERT_EQ(si.si_code, CLD_KILLED);
                ASSERT_EQ(si.si_status, SIGKILL);

                _exit(EXIT_SUCCESS);
        }
}

static int fork_nnp_check(ForkFlags flags) {
        int r;

        r = pidref_safe_fork("(nnp)", FORK_NNP|FORK_LOG|FORK_WAIT|flags, /* ret= */ NULL);
        if (r == 0) {
                ASSERT_OK_EQ(prctl_safe(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0), 1);
                _exit(EXIT_SUCCESS);
        }

        return r;
}

TEST(fork_nnp) {
        ASSERT_OK_POSITIVE(fork_nnp_check(/* flags= */ 0));
        ASSERT_OK_POSITIVE(fork_nnp_check(FORK_AUTOKILL));
}

_noreturn_ static void pause_forever(void) {
        /* Unlike freeze() this keeps our fds open */
        for (;;)
                (void) pause();
}

TEST(fork_autokill) {
        _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;
        _cleanup_close_pair_ int p[2] = EBADF_PAIR;
        _cleanup_close_ int copy = -EBADF;
        int r;

        /* Only the child has the write end of the pipe, hence we see POLLHUP once it is dead */
        ASSERT_OK_ERRNO(pipe2(p, O_CLOEXEC));

        r = ASSERT_OK(pidref_safe_fork("(autokill)", FORK_RESET_SIGNALS|FORK_AUTOKILL|FORK_NNP|FORK_LOG, &pidref));
        if (r == 0) {
                /* The kernel resets PR_SET_PDEATHSIG in this case */
                if (getuid() == 0 && !userns_has_single_user())
                        ASSERT_OK_ERRNO(setresuid(1, 1, 1));

                pause_forever();
        }
        p[1] = safe_close(p[1]);

        if (!pidref_is_autokill(&pidref)) {
                pidref_done_sigkill_wait(&pidref);
                return (void) log_tests_skipped("CLONE_PIDFD_AUTOKILL not supported");
        }

        ASSERT_OK_ERRNO(copy = fcntl(pidref.fd, F_DUPFD_CLOEXEC, 3));
        pidref_done(&pidref);
        ASSERT_OK_ZERO(fd_wait_for_event(p[0], POLLIN, 100 * USEC_PER_MSEC));
        copy = safe_close(copy);
        ASSERT_OK_POSITIVE(fd_wait_for_event(p[0], POLLIN, 30 * USEC_PER_SEC));

        /* It's not our child as far as waitid() is concerned */
        siginfo_t si = {};
        ASSERT_ERROR_ERRNO(waitid(P_ALL, 0, &si, WEXITED|WNOHANG), ECHILD);

        r = pidref_safe_fork("(autokill-wait)", FORK_AUTOKILL|FORK_NNP|FORK_WAIT, /* ret= */ NULL);
        if (r == 0)
                _exit(EXIT_FAILURE);
        ASSERT_ERROR(r, EPROTO);
}

TEST(fork_autokill_owner_dies) {
        _cleanup_(pidref_done) PidRef owner = PIDREF_NULL;
        _cleanup_close_pair_ int p[2] = EBADF_PAIR;
        char x;
        int r;

        ASSERT_OK_ERRNO(pipe2(p, O_CLOEXEC));

        r = ASSERT_OK(pidref_safe_fork("(owner)", FORK_RESET_SIGNALS|FORK_DEATHSIG_SIGKILL|FORK_LOG, &owner));
        if (r == 0) {
                _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;

                r = ASSERT_OK(pidref_safe_fork("(autokill)", FORK_AUTOKILL|FORK_NNP|FORK_LOG, &pidref));
                if (r == 0) {
                        ASSERT_OK_EQ_ERRNO(write(p[1], "x", 1), 1);
                        pause_forever();
                }

                pause_forever();
        }
        p[1] = safe_close(p[1]);

        ASSERT_OK_EQ_ERRNO(read(p[0], &x, 1), 1);
        ASSERT_OK(pidref_kill(&owner, SIGKILL));
        ASSERT_OK(pidref_wait_for_terminate(&owner, /* ret_si= */ NULL));
        ASSERT_OK_ZERO_ERRNO(read(p[0], &x, 1));
}

TEST(pid_to_ptr) {
        ASSERT_EQ(PTR_TO_PID(NULL), 0);
        ASSERT_NULL(PID_TO_PTR(/* pid= */ 0));

        ASSERT_EQ(PTR_TO_PID(PID_TO_PTR(1)), 1);
        ASSERT_EQ(PTR_TO_PID(PID_TO_PTR(2)), 2);
        ASSERT_EQ(PTR_TO_PID(PID_TO_PTR(-1)), -1);
        ASSERT_EQ(PTR_TO_PID(PID_TO_PTR(-2)), -2);

        ASSERT_EQ(PTR_TO_PID(PID_TO_PTR(INT16_MAX)), INT16_MAX);
        ASSERT_EQ(PTR_TO_PID(PID_TO_PTR(INT16_MIN)), INT16_MIN);

        ASSERT_EQ(PTR_TO_PID(PID_TO_PTR(INT32_MAX)), INT32_MAX);
        ASSERT_EQ(PTR_TO_PID(PID_TO_PTR(INT32_MIN)), INT32_MIN);
}

static void test_ioprio_class_from_to_string_one(const char *val, int expected, int normalized) {
        ASSERT_EQ(ioprio_class_from_string(val), expected);
        if (expected >= 0) {
                _cleanup_free_ char *s = NULL;
                unsigned ret;
                int combined;

                ASSERT_OK_ZERO(ioprio_class_to_string_alloc(expected, &s));
                /* We sometimes get a class number and sometimes a name back */
                ASSERT_TRUE(streq(s, val) || safe_atou(val, &ret) == 0);

                /* Make sure normalization works, i.e. NONE → BE gets normalized */
                combined = ioprio_normalize(ioprio_prio_value(expected, /* data= */ 0));
                ASSERT_EQ(ioprio_prio_class(combined), normalized);
                ASSERT_TRUE(expected != IOPRIO_CLASS_NONE || ioprio_prio_data(combined) == 4);
        }
}

TEST(ioprio_class_from_to_string) {
        test_ioprio_class_from_to_string_one("none", IOPRIO_CLASS_NONE, IOPRIO_CLASS_BE);
        test_ioprio_class_from_to_string_one("realtime", IOPRIO_CLASS_RT, IOPRIO_CLASS_RT);
        test_ioprio_class_from_to_string_one("best-effort", IOPRIO_CLASS_BE, IOPRIO_CLASS_BE);
        test_ioprio_class_from_to_string_one("idle", IOPRIO_CLASS_IDLE, IOPRIO_CLASS_IDLE);
        test_ioprio_class_from_to_string_one("0", IOPRIO_CLASS_NONE, IOPRIO_CLASS_BE);
        test_ioprio_class_from_to_string_one("1", 1, 1);
        test_ioprio_class_from_to_string_one("7", 7, 7);
        test_ioprio_class_from_to_string_one("8", -EINVAL, -EINVAL);
        test_ioprio_class_from_to_string_one("9", -EINVAL, -EINVAL);
        test_ioprio_class_from_to_string_one("-1", -EINVAL, -EINVAL);
}

TEST(setpriority_closest) {
        int r;

        r = pidref_safe_fork(
                        "(test-setprio)",
                        FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|FORK_DEATHSIG_SIGTERM|FORK_WAIT|FORK_LOG|FORK_REOPEN_LOG,
                        /* ret= */ NULL);
        ASSERT_OK(r);

        if (r == 0) {
                bool full_test;
                int p, q;
                /* child */

                /* rlimit of 30 equals nice level of -10 */
                if (setrlimit(RLIMIT_NICE, &RLIMIT_MAKE_CONST(30)) < 0) {
                        /* If this fails we are probably unprivileged or in a userns of some kind, let's skip
                         * the full test */
                        if (!ERRNO_IS_PRIVILEGE(errno))
                                ASSERT_OK_ERRNO(-1);
                        full_test = false;
                } else {
                        /* However, if the hard limit was above 30, setrlimit would succeed unprivileged, so
                         * check if the UID/GID can be changed before enabling the full test. */
                        if (setresgid(GID_NOBODY, GID_NOBODY, GID_NOBODY) < 0) {
                                /* If the nobody user does not exist (user namespace) we get EINVAL. */
                                if (!ERRNO_IS_PRIVILEGE(errno) && errno != EINVAL)
                                        ASSERT_OK_ERRNO(-1);
                                full_test = false;
                        } else if (setresuid(UID_NOBODY, UID_NOBODY, UID_NOBODY) < 0) {
                                /* If the nobody user does not exist (user namespace) we get EINVAL. */
                                if (!ERRNO_IS_PRIVILEGE(errno) && errno != EINVAL)
                                        ASSERT_OK_ERRNO(-1);
                                full_test = false;
                        } else
                                full_test = true;
                }

                errno = 0;
                p = getpriority(PRIO_PROCESS, 0);
                ASSERT_EQ(errno, 0);

                /* It should always be possible to set our nice level to the current one */
                ASSERT_OK_POSITIVE(setpriority_closest(p));

                errno = 0;
                q = getpriority(PRIO_PROCESS, 0);
                ASSERT_EQ(errno, 0);
                ASSERT_EQ(p, q);

                /* It should also be possible to set the nice level to one higher */
                if (p < PRIO_MAX-1) {
                        ASSERT_OK_POSITIVE(setpriority_closest(++p));

                        errno = 0;
                        q = getpriority(PRIO_PROCESS, 0);
                        ASSERT_EQ(errno, 0);
                        ASSERT_EQ(p, q);
                }

                /* It should also be possible to set the nice level to two higher */
                if (p < PRIO_MAX-1) {
                        ASSERT_OK_POSITIVE(setpriority_closest(++p));

                        errno = 0;
                        q = getpriority(PRIO_PROCESS, 0);
                        ASSERT_EQ(errno, 0);
                        ASSERT_EQ(p, q);
                }

                if (full_test) {
                        /* These two should work, given the RLIMIT_NICE we set above */
                        ASSERT_OK_POSITIVE(setpriority_closest(-10));
                        errno = 0;
                        q = getpriority(PRIO_PROCESS, 0);
                        ASSERT_EQ(errno, 0);
                        ASSERT_EQ(q, -10);

                        ASSERT_OK_POSITIVE(setpriority_closest(-9));
                        errno = 0;
                        q = getpriority(PRIO_PROCESS, 0);
                        ASSERT_EQ(errno, 0);
                        ASSERT_EQ(q, -9);

                        /* This should succeed but should be clamped to the limit */
                        ASSERT_OK_ZERO(setpriority_closest(-11));
                        errno = 0;
                        q = getpriority(PRIO_PROCESS, 0);
                        ASSERT_EQ(errno, 0);
                        ASSERT_EQ(q, -10);

                        ASSERT_OK_POSITIVE(setpriority_closest(-8));
                        errno = 0;
                        q = getpriority(PRIO_PROCESS, 0);
                        ASSERT_EQ(errno, 0);
                        ASSERT_EQ(q, -8);

                        /* This should succeed but should be clamped to the limit */
                        ASSERT_OK_ZERO(setpriority_closest(-12));
                        errno = 0;
                        q = getpriority(PRIO_PROCESS, 0);
                        ASSERT_EQ(errno, 0);
                        ASSERT_EQ(q, -10);
                }

                _exit(EXIT_SUCCESS);
        }
}

TEST(pid_get_ppid) {
        uint64_t limit;
        int r;

        ASSERT_ERROR(pid_get_ppid(1, /* ret= */ NULL), EADDRNOTAVAIL);

        /* the process with the PID above the global limit definitely doesn't exist. Verify that */
        ASSERT_OK(procfs_get_pid_max(&limit));
        log_debug("kernel.pid_max = %"PRIu64, limit);

        if (limit < INT_MAX) {
                r = pid_get_ppid(limit + 1, /* ret= */ NULL);
                log_debug_errno(r, "get_process_limit(%"PRIu64") → %d/%m", limit + 1, r);
                assert(r == -ESRCH);
        }

        for (pid_t pid = 0;;) {
                _cleanup_free_ char *c1 = NULL, *c2 = NULL;
                pid_t ppid;

                r = pid_get_ppid(pid, &ppid);
                if (r == -EADDRNOTAVAIL) {
                        log_info("No further parent PID");
                        break;
                }

                ASSERT_OK(r);

                ASSERT_OK(pid_get_cmdline(pid, SIZE_MAX, PROCESS_CMDLINE_COMM_FALLBACK, &c1));
                ASSERT_OK(pid_get_cmdline(ppid, SIZE_MAX, PROCESS_CMDLINE_COMM_FALLBACK, &c2));

                log_info("Parent of " PID_FMT " (%s) is " PID_FMT " (%s).", pid, c1, ppid, c2);

                pid = ppid;
        }

        /* the same via pidref */
        _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;
        ASSERT_OK(pidref_set_self(&pidref));
        for (;;) {
                _cleanup_free_ char *c1 = NULL, *c2 = NULL;
                _cleanup_(pidref_done) PidRef parent = PIDREF_NULL;
                r = pidref_get_ppid_as_pidref(&pidref, &parent);
                if (r == -EADDRNOTAVAIL) {
                        log_info("No further parent PID");
                        break;
                }

                ASSERT_OK(r);

                ASSERT_OK(pidref_get_cmdline(&pidref, SIZE_MAX, PROCESS_CMDLINE_COMM_FALLBACK, &c1));
                ASSERT_OK(pidref_get_cmdline(&parent, SIZE_MAX, PROCESS_CMDLINE_COMM_FALLBACK, &c2));

                log_info("Parent of " PID_FMT " (%s) is " PID_FMT " (%s).", pidref.pid, c1, parent.pid, c2);

                pidref_done(&pidref);
                pidref = TAKE_PIDREF(parent);
        }
}

TEST(set_oom_score_adjust) {
        int a, b, r;

        ASSERT_OK(get_oom_score_adjust(&a));

        r = set_oom_score_adjust(OOM_SCORE_ADJ_MIN);
        if (!ERRNO_IS_PRIVILEGE(r))
                ASSERT_OK(r);

        if (r >= 0) {
                ASSERT_OK(get_oom_score_adjust(&b));
                ASSERT_EQ(b, OOM_SCORE_ADJ_MIN);
        }

        ASSERT_OK(set_oom_score_adjust(a));
        ASSERT_OK(get_oom_score_adjust(&b));
        ASSERT_EQ(b, a);
}

static void* dummy_thread(void *p) {
        int fd = PTR_TO_FD(p);
        char x;

        /* let main thread know we are ready */
        ASSERT_OK_EQ_ERRNO(write(fd, &(const char) { 'x' }, 1), 1);

        /* wait for the main thread to tell us to shut down */
        ASSERT_OK_EQ_ERRNO(read(fd, &x, 1), 1);
        return NULL;
}

TEST(get_process_threads) {
        int r;

        /* Run this test in a child, so that we can guarantee there's exactly one thread around in the child */
        r = pidref_safe_fork(
                        "(nthreads)",
                        FORK_RESET_SIGNALS|FORK_DEATHSIG_SIGTERM|FORK_WAIT|FORK_LOG,
                        /* ret= */ NULL);
        ASSERT_OK(r);

        if (r == 0) {
                _cleanup_close_pair_ int pfd[2] = EBADF_PAIR, ppfd[2] = EBADF_PAIR;
                pthread_t t, tt;
                char x;

                ASSERT_OK(xsocketpair(AF_UNIX, SOCK_STREAM, /* protocol= */ 0, pfd));
                ASSERT_OK(xsocketpair(AF_UNIX, SOCK_STREAM, /* protocol= */ 0, ppfd));

                ASSERT_OK_EQ(get_process_threads(/* pid= */ 0), 1);
                ASSERT_OK_ZERO_ERRNO(pthread_create(&t, NULL, &dummy_thread, FD_TO_PTR(pfd[0])));
                ASSERT_OK_EQ_ERRNO(read(pfd[1], &x, 1), 1);
                ASSERT_OK_EQ(get_process_threads(/* pid= */ 0), 2);
                ASSERT_OK_ZERO_ERRNO(pthread_create(&tt, NULL, &dummy_thread, FD_TO_PTR(ppfd[0])));
                ASSERT_OK_EQ_ERRNO(read(ppfd[1], &x, 1), 1);
                ASSERT_OK_EQ(get_process_threads(/* pid= */ 0), 3);

                ASSERT_OK_EQ_ERRNO(write(pfd[1], &(const char) { 'x' }, 1), 1);
                ASSERT_OK_ZERO_ERRNO(pthread_join(t, NULL));

                /* the value reported via /proc/ is decreased asynchronously, and there appears to be no nice
                 * way to sync on it. Hence we do the weak >= 2 check, even though == 2 is what we'd actually
                 * like to check here */
                r = get_process_threads(/* pid= */ 0);
                ASSERT_OK(r);
                ASSERT_GE(r, 2);

                ASSERT_OK_EQ_ERRNO(write(ppfd[1], &(const char) { 'x' }, 1), 1);
                ASSERT_OK_ZERO_ERRNO(pthread_join(tt, NULL));

                /* similar here */
                r = get_process_threads(/* pid= */ 0);
                ASSERT_OK(r);
                ASSERT_GE(r, 1);

                _exit(EXIT_SUCCESS);
        }
}

TEST(fork_autokill_threads) {
        int r;

        /* clone3() isn't safe in programs with threads, hence we must not use it there */

        r = ASSERT_OK(pidref_safe_fork(
                        "(threads)",
                        FORK_RESET_SIGNALS|FORK_DEATHSIG_SIGKILL|FORK_WAIT|FORK_LOG,
                        /* ret= */ NULL));
        if (r == 0) {
                _cleanup_(pidref_done_sigkill_wait) PidRef pidref = PIDREF_NULL;
                _cleanup_close_pair_ int pfd[2] = EBADF_PAIR;
                pthread_t t;
                char x;

                ASSERT_OK(xsocketpair(AF_UNIX, SOCK_STREAM, /* protocol= */ 0, pfd));
                ASSERT_OK_ZERO_ERRNO(pthread_create(&t, NULL, &dummy_thread, FD_TO_PTR(pfd[0])));
                ASSERT_OK_EQ_ERRNO(read(pfd[1], &x, 1), 1);

                r = ASSERT_OK(pidref_safe_fork("(autokill)", FORK_AUTOKILL|FORK_LOG, &pidref));
                if (r == 0) {
                        DeathSig d;

                        ASSERT_OK(deathsig_save(&d));
                        _exit(d.signal);
                }

                ASSERT_FALSE(pidref_is_autokill(&pidref));
                ASSERT_OK_EQ(pidref_wait_for_terminate_and_check("(autokill)", &pidref, WAIT_LOG), SIGKILL);
                pidref_done(&pidref);

                ASSERT_OK_EQ_ERRNO(write(pfd[1], &(const char) { 'x' }, 1), 1);
                ASSERT_OK_ZERO_ERRNO(pthread_join(t, NULL));
                _exit(EXIT_SUCCESS);
        }
}

TEST(is_reaper_process) {
        int r;

        r = ASSERT_OK(pidref_safe_fork(
                        "(regular)",
                        FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|FORK_REOPEN_LOG|FORK_WAIT,
                        /* ret= */ NULL));
        if (r == 0) {
                /* child */

                ASSERT_OK_ZERO(is_reaper_process());
                _exit(EXIT_SUCCESS);
        }

        r = ASSERT_OK(pidref_safe_fork(
                        "(newpid)",
                        FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|FORK_REOPEN_LOG|FORK_WAIT,
                        /* ret= */ NULL));
        if (r == 0) {
                /* child */

                if (unshare(CLONE_NEWPID) < 0) {
                        if (ERRNO_IS_PRIVILEGE(errno) || ERRNO_IS_NOT_SUPPORTED(errno)) {
                                log_notice("Skipping CLONE_NEWPID reaper check, lacking privileges/support");
                                _exit(EXIT_SUCCESS);
                        }
                }

                r = ASSERT_OK(pidref_safe_fork(
                                "(newpid1)",
                                FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|FORK_REOPEN_LOG|FORK_WAIT,
                                /* ret= */ NULL));
                if (r == 0) {
                        /* grandchild, which is PID1 in a pidns */
                        ASSERT_OK_EQ(getpid_cached(), 1);
                        ASSERT_OK_POSITIVE(is_reaper_process());
                        _exit(EXIT_SUCCESS);
                }

                _exit(EXIT_SUCCESS);
        }

        r = ASSERT_OK(pidref_safe_fork(
                        "(subreaper)",
                        FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|FORK_REOPEN_LOG|FORK_WAIT,
                        /* ret= */ NULL));
        if (r == 0) {
                /* child */
                ASSERT_OK(make_reaper_process(true));

                ASSERT_OK_POSITIVE(is_reaper_process());
                _exit(EXIT_SUCCESS);
        }
}

TEST(pid_get_start_time) {
        _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;

        ASSERT_OK(pidref_set_self(&pidref));

        usec_t start_time;
        ASSERT_OK(pidref_get_start_time(&pidref, &start_time));
        log_info("our starttime: " USEC_FMT, start_time);

        _cleanup_(pidref_done_sigkill_wait) PidRef child = PIDREF_NULL;

        ASSERT_OK_POSITIVE(pidref_safe_fork("(stub)", FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|FORK_REOPEN_LOG|FORK_FREEZE, &child));

        usec_t start_time2;
        ASSERT_OK(pidref_get_start_time(&child, &start_time2));

        log_info("child starttime: " USEC_FMT, start_time2);

        ASSERT_GE(start_time2, start_time);
}

static void test_pidref_get_credentials_one(const PidRef *pidref, const struct pidfd_info *expected) {
        struct pidfd_info info;

        ASSERT_OK(pidref_get_credentials(pidref, &info));
        ASSERT_TRUE(FLAGS_SET(info.mask, PIDFD_INFO_CREDS));

        log_info("PID " PID_FMT " (%s): uid=" UID_FMT "/" UID_FMT "/" UID_FMT "/" UID_FMT " gid=" GID_FMT "/" GID_FMT "/" GID_FMT "/" GID_FMT,
                 pidref->pid, pidref->fd >= 0 ? "pidfd" : "procfs",
                 info.ruid, info.euid, info.suid, info.fsuid,
                 info.rgid, info.egid, info.sgid, info.fsgid);

        ASSERT_EQ(info.ruid, expected->ruid);
        ASSERT_EQ(info.euid, expected->euid);
        ASSERT_EQ(info.suid, expected->suid);
        ASSERT_EQ(info.fsuid, expected->fsuid);
        ASSERT_EQ(info.rgid, expected->rgid);
        ASSERT_EQ(info.egid, expected->egid);
        ASSERT_EQ(info.sgid, expected->sgid);
        ASSERT_EQ(info.fsgid, expected->fsgid);
}

TEST(pidref_get_credentials) {
        _cleanup_(pidref_done) PidRef self = PIDREF_NULL;
        uid_t ruid, euid, suid;
        gid_t rgid, egid, sgid;

        ASSERT_OK_ERRNO(getresuid(&ruid, &euid, &suid));
        ASSERT_OK_ERRNO(getresgid(&rgid, &egid, &sgid));

        struct pidfd_info expected = {
                .ruid = ruid,
                .euid = euid,
                .suid = suid,
                .fsuid = (uid_t) setfsuid(UID_INVALID), /* returns the current fsuid if called with an invalid UID */
                .rgid = rgid,
                .egid = egid,
                .sgid = sgid,
                .fsgid = (gid_t) setfsgid(GID_INVALID),
        };

        /* Via pidfd (if supported) */
        ASSERT_OK(pidref_set_self(&self));
        test_pidref_get_credentials_one(&self, &expected);

        /* Via /proc/ */
        test_pidref_get_credentials_one(&PIDREF_MAKE_FROM_PID(getpid_cached()), &expected);

        ASSERT_ERROR(pidref_get_credentials(&PIDREF_NULL, &(struct pidfd_info) {}), ESRCH);

        if (getuid() != 0)
                return (void) log_tests_skipped("not root, skipping test with non-uniform credentials");

        /* Now let's try a child with different real, effective and saved IDs */
        pid_t parent = getpid_cached();
        _cleanup_(pidref_done_sigkill_wait) PidRef child = PIDREF_NULL;
        int r = ASSERT_OK(pidref_safe_fork("(creds)", FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|FORK_DEATHSIG_SIGKILL, &child));
        if (r == 0) {
                if (setresgid(1, 2, 3) < 0 || setresuid(4, 5, 6) < 0)
                        _exit(EXIT_FAILURE);

                /* The kernel resets the parent death signal when the effective UID changes, hence set it
                 * again, so that we don't stay around if the parent dies. */
                if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0)
                        _exit(EXIT_FAILURE);
                if (getppid() != parent) /* Parent died already? */
                        _exit(EXIT_FAILURE);

                (void) raise(SIGSTOP);
                _exit(EXIT_SUCCESS);
        }

        siginfo_t si = {};
        ASSERT_OK_ERRNO(waitid(P_PID, child.pid, &si, WEXITED|WSTOPPED));
        if (si.si_code != CLD_STOPPED)
                return (void) log_tests_skipped("cannot change credentials of child, skipping test with non-uniform credentials");

        /* After setresuid()/setresgid() the filesystem IDs follow the effective IDs */
        expected = (struct pidfd_info) {
                .ruid = 4,
                .euid = 5,
                .suid = 6,
                .fsuid = 5,
                .rgid = 1,
                .egid = 2,
                .sgid = 3,
                .fsgid = 2,
        };

        test_pidref_get_credentials_one(&child, &expected);
        test_pidref_get_credentials_one(&PIDREF_MAKE_FROM_PID(child.pid), &expected);
}

TEST(pidref_from_same_root_fs) {
        int r;

        _cleanup_(pidref_done) PidRef pid1 = PIDREF_NULL, self = PIDREF_NULL;

        ASSERT_OK(pidref_set_self(&self));
        ASSERT_OK(pidref_set_pid(&pid1, 1));

        ASSERT_OK_POSITIVE(pidref_from_same_root_fs(&self, &self));
        ASSERT_OK_POSITIVE(pidref_from_same_root_fs(&pid1, &pid1));

        r = pidref_from_same_root_fs(&pid1, &self);
        if (ERRNO_IS_NEG_PRIVILEGE(r))
                return (void) log_tests_skipped("skipping pidref_from_same_root_fs() test, lacking privileged.");
        ASSERT_OK(r);
        log_info("PID1 and us have the same rootfs: %s", yes_no(r));

        int q = pidref_from_same_root_fs(&self, &pid1);
        ASSERT_OK(q);
        ASSERT_EQ(r, q);

        _cleanup_(pidref_done_sigkill_wait) PidRef child1 = PIDREF_NULL;
        ASSERT_OK(pidref_safe_fork("(child1)", FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|FORK_REOPEN_LOG|FORK_FREEZE, &child1));
        ASSERT_OK_POSITIVE(pidref_from_same_root_fs(&self, &child1));

        _cleanup_close_ int efd = eventfd(0, EFD_CLOEXEC);
        ASSERT_OK_ERRNO(efd);

        _cleanup_(pidref_done_sigkill_wait) PidRef child2 = PIDREF_NULL;
        r = pidref_safe_fork("(child2)", FORK_RESET_SIGNALS|FORK_REOPEN_LOG, &child2);
        ASSERT_OK(r);

        if (r == 0) {
                ASSERT_OK_ERRNO(chroot("/usr"));
                uint64_t u = 1;

                ASSERT_OK_EQ_ERRNO(write(efd, &u, sizeof(u)), (ssize_t) sizeof(u));
                freeze();
        }

        uint64_t u;
        ASSERT_OK_EQ_ERRNO(read(efd, &u, sizeof(u)), (ssize_t) sizeof(u));

        ASSERT_OK_ZERO(pidref_from_same_root_fs(&self, &child2));
        ASSERT_OK_ZERO(pidref_from_same_root_fs(&child2, &self));
}

TEST(getenv_for_pid) {
        _cleanup_strv_free_ char **copy_env = NULL;
        pid_t pid = getpid_cached();
        int r;

        ASSERT_NOT_NULL(copy_env = strv_copy(environ));

        ASSERT_OK(r = pidref_safe_fork("(getenv_for_pid)", FORK_WAIT, /* ret= */ NULL));
        if (r == 0) {
                STRV_FOREACH(e, copy_env) {
                        const char *v = strchr(*e, '=');
                        if (!v)
                                continue;

                        _cleanup_free_ char *k = NULL;
                        ASSERT_NOT_NULL(k = strndup(*e, v - *e));

                        v++;

                        _cleanup_free_ char *value = NULL;
                        ASSERT_OK_POSITIVE(getenv_for_pid(pid, k, &value));
                        ASSERT_STREQ(value, v);
                }

                if (!strv_find_startswith(copy_env, "HOGEHOGE")) {
                        char *value = POINTER_MAX;
                        ASSERT_OK_ZERO(getenv_for_pid(pid, "HOGEHOGE", &value));
                        ASSERT_NULL(value);
                }

                _exit(EXIT_SUCCESS);
        }
}

TEST(invoked_as) {
        ASSERT_FALSE(invoked_as(/* argv= */ NULL, "foobar"));
        ASSERT_FALSE(invoked_as(/* argv= */ NULL, "barbar"));

        ASSERT_EQ(setenv("SYSTEMD_INVOKED_AS", "/usr/bin/foobar", 1), 0);

        ASSERT_TRUE(invoked_as(/* argv= */ NULL, "foobar"));
        ASSERT_FALSE(invoked_as(/* argv= */ NULL, "barbar"));
        ASSERT_TRUE(invoked_as(/* argv= */ NULL, "foo"));
        ASSERT_TRUE(invoked_as(STRV_MAKE("barbar", "barbar", "y"), "foobar"));
        ASSERT_FALSE(invoked_as(STRV_MAKE("barbar", "barbar", "y"), "barbar"));

        ASSERT_EQ(unsetenv("SYSTEMD_INVOKED_AS"), 0);
}

#define EXIT_EXPECTED_ERROR 42

static void test_execvp_safe_one(const char *name, const char *search_path, int expected_error) {
        _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;
        int r;

        /* If expected_error is 0, the binary is expected to be executed and to exit successfully. Otherwise
         * execvp_safe() is expected to return expected_error. */

        r = ASSERT_OK(pidref_safe_fork("(execvp-safe)", FORK_DEATHSIG_SIGKILL|FORK_LOG, &pidref));
        if (r == 0) {
                if (search_path && setenv("PATH", search_path, /* overwrite= */ true) < 0) {
                        log_error_errno(errno, "Failed to set $PATH: %m");
                        _exit(EXIT_FAILURE);
                }

                r = execvp_safe(name, STRV_MAKE(name));
                if (r != expected_error) {
                        log_error_errno(r, "execvp_safe(\"%s\") returned unexpected error: %m", name);
                        _exit(EXIT_FAILURE);
                }

                _exit(EXIT_EXPECTED_ERROR);
        }

        int expected_exit_status = expected_error == 0 ? EXIT_SUCCESS : EXIT_EXPECTED_ERROR;
        ASSERT_OK_EQ(pidref_wait_for_terminate_and_check("(execvp-safe)", &pidref, WAIT_LOG_ABNORMAL),
                     expected_exit_status);
}

TEST(execvp_safe) {
        _cleanup_(rm_rf_physical_and_freep) char *d = NULL;
        _cleanup_free_ char *p = NULL;

        /* An empty executable file must make execvp_safe() fail with ENOEXEC, and must not be run as an
         * empty shell script, which would exit successfully. */

        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &d));
        ASSERT_NOT_NULL(p = path_join(d, "test-process-util-empty"));
        ASSERT_OK(touch_file(p, /* parents= */ false, USEC_INFINITY, UID_INVALID, GID_INVALID, 0755));
        if (access(p, X_OK) < 0) /* e.g. /tmp/ mounted noexec */
                return (void) log_tests_skipped_errno(errno, "Cannot execute files in %s", d);

        test_execvp_safe_one(p, /* search_path= */ NULL, -ENOEXEC);
        test_execvp_safe_one("test-process-util-empty", d, -ENOEXEC);
        test_execvp_safe_one("test-process-util-missing", d, -ENOENT);
        test_execvp_safe_one("true", /* search_path= */ NULL, /* expected_error= */ 0);
}

static int intro(void) {
        log_show_color(true);
        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_INFO, intro);
