/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "alloc-util.h"
#include "constants.h"
#include "env-util.h"
#include "errno-util.h"
#include "exec-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "fs-util.h"
#include "log.h"
#include "memfd-util.h"
#include "path-util.h"
#include "process-util.h"
#include "rm-rf.h"
#include "string-util.h"
#include "strv.h"
#include "tests.h"
#include "tmpfile-util.h"

static int here = 0, here2 = 0, here3 = 0;
static void *ignore_stdout_args[] = { &here, &here2, &here3 };

/* noop handlers, just check that arguments are passed correctly */
static int ignore_stdout_func(int fd, void *arg) {
        ASSERT_OK(fd);
        ASSERT_PTR_EQ(arg, &here);
        safe_close(fd);

        return 0;
}
static int ignore_stdout_func2(int fd, void *arg) {
        ASSERT_OK(fd);
        ASSERT_PTR_EQ(arg, &here2);
        safe_close(fd);

        return 0;
}
static int ignore_stdout_func3(int fd, void *arg) {
        ASSERT_OK(fd);
        ASSERT_PTR_EQ(arg, &here3);
        safe_close(fd);

        return 0;
}

static const gather_stdout_callback_t ignore_stdout[] = {
        ignore_stdout_func,
        ignore_stdout_func2,
        ignore_stdout_func3,
};

static void test_execute_directory_one(bool gather_stdout) {
        _cleanup_(rm_rf_physical_and_freep) char *tmp_lo = NULL, *tmp_hi = NULL;
        const char *name, *name2, *name3,
                *overridden, *override,
                *masked, *mask,
                *masked2, *mask2,   /* the mask is non-executable */
                *masked2e, *mask2e; /* the mask is executable */

        log_info("/* %s (%s) */", __func__, gather_stdout ? "gathering stdout" : "asynchronous");

        ASSERT_OK(mkdtemp_malloc("/tmp/test-exec-util.lo.XXXXXXX", &tmp_lo));
        ASSERT_OK(mkdtemp_malloc("/tmp/test-exec-util.hi.XXXXXXX", &tmp_hi));

        const char * dirs[] = { tmp_hi, tmp_lo, NULL };

        name = strjoina(tmp_lo, "/script");
        name2 = strjoina(tmp_hi, "/script2");
        name3 = strjoina(tmp_lo, "/useless");
        overridden = strjoina(tmp_lo, "/overridden");
        override = strjoina(tmp_hi, "/overridden");
        masked = strjoina(tmp_lo, "/masked");
        mask = strjoina(tmp_hi, "/masked");
        masked2 = strjoina(tmp_lo, "/masked2");
        mask2 = strjoina(tmp_hi, "/masked2");
        masked2e = strjoina(tmp_lo, "/masked2e");
        mask2e = strjoina(tmp_hi, "/masked2e");

        ASSERT_OK_ZERO(write_string_file(name,
                                         "#!/bin/sh\necho 'Executing '$0\ntouch $(dirname $0)/it_works",
                                         WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(write_string_file(name2,
                                         "#!/bin/sh\necho 'Executing '$0\ntouch $(dirname $0)/it_works2",
                                         WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(write_string_file(overridden,
                                         "#!/bin/sh\necho 'Executing '$0\ntouch $(dirname $0)/failed",
                                         WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(write_string_file(override,
                                         "#!/bin/sh\necho 'Executing '$0",
                                         WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(write_string_file(masked,
                                         "#!/bin/sh\necho 'Executing '$0\ntouch $(dirname $0)/failed",
                                         WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(write_string_file(masked2,
                                         "#!/bin/sh\necho 'Executing '$0\ntouch $(dirname $0)/failed",
                                         WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(write_string_file(masked2e,
                                         "#!/bin/sh\necho 'Executing '$0\ntouch $(dirname $0)/failed",
                                         WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO_ERRNO(symlink("/dev/null", mask));
        ASSERT_OK_ZERO(touch(mask2));
        ASSERT_OK_ZERO(touch(mask2e));
        ASSERT_OK(touch(name3));

        ASSERT_OK_ZERO_ERRNO(chmod(name, 0755));
        ASSERT_OK_ZERO_ERRNO(chmod(name2, 0755));
        ASSERT_OK_ZERO_ERRNO(chmod(overridden, 0755));
        ASSERT_OK_ZERO_ERRNO(chmod(override, 0755));
        ASSERT_OK_ZERO_ERRNO(chmod(masked, 0755));
        ASSERT_OK_ZERO_ERRNO(chmod(masked2, 0755));
        ASSERT_OK_ZERO_ERRNO(chmod(masked2e, 0755));
        ASSERT_OK_ZERO_ERRNO(chmod(mask2e, 0755));

        if (access(name, X_OK) < 0 && ERRNO_IS_PRIVILEGE(errno))
                return;

        if (gather_stdout)
                execute_directories("test", dirs, DEFAULT_TIMEOUT_USEC, ignore_stdout, ignore_stdout_args, /* argv= */ NULL, /* envp= */ NULL, EXEC_DIR_PARALLEL | EXEC_DIR_IGNORE_ERRORS);
        else
                execute_directories(
                                "test",
                                dirs,
                                DEFAULT_TIMEOUT_USEC,
                                /* callbacks= */ NULL,
                                /* callback_args= */ NULL,
                                /* argv= */ NULL,
                                /* envp= */ NULL,
                                EXEC_DIR_PARALLEL | EXEC_DIR_IGNORE_ERRORS);

        ASSERT_OK_ZERO_ERRNO(chdir(tmp_lo));
        ASSERT_OK_ERRNO(access("it_works", F_OK));
        ASSERT_ERROR_ERRNO(access("failed", F_OK), ENOENT);

        ASSERT_OK_ZERO_ERRNO(chdir(tmp_hi));
        ASSERT_OK_ERRNO(access("it_works2", F_OK));
        ASSERT_ERROR_ERRNO(access("failed", F_OK), ENOENT);
}

TEST(execute_directory) {
        test_execute_directory_one(/* gather_stdout= */ true);
        test_execute_directory_one(/* gather_stdout= */ false);
}

TEST(execution_order) {
        _cleanup_(rm_rf_physical_and_freep) char *tmp_lo = NULL, *tmp_hi = NULL;
        const char *name, *name2, *name3, *overridden, *override, *masked, *mask;
        const char *output, *t;
        _cleanup_free_ char *contents = NULL;

        ASSERT_OK(mkdtemp_malloc("/tmp/test-exec-util-lo.XXXXXXX", &tmp_lo));
        ASSERT_OK(mkdtemp_malloc("/tmp/test-exec-util-hi.XXXXXXX", &tmp_hi));

        const char *dirs[] = { tmp_hi, tmp_lo, NULL };

        output = strjoina(tmp_hi, "/output");

        log_info("/* %s >>%s */", __func__, output);

        /* write files in "random" order */
        name2 = strjoina(tmp_lo, "/90-bar");
        name = strjoina(tmp_hi, "/80-foo");
        name3 = strjoina(tmp_lo, "/last");
        overridden = strjoina(tmp_lo, "/30-override");
        override = strjoina(tmp_hi, "/30-override");
        masked = strjoina(tmp_lo, "/10-masked");
        mask = strjoina(tmp_hi, "/10-masked");

        t = strjoina("#!/bin/sh\necho $(basename $0) >>", output);
        ASSERT_OK_ZERO(write_string_file(name, t, WRITE_STRING_FILE_CREATE));

        t = strjoina("#!/bin/sh\necho $(basename $0) >>", output);
        ASSERT_OK_ZERO(write_string_file(name2, t, WRITE_STRING_FILE_CREATE));

        t = strjoina("#!/bin/sh\necho $(basename $0) >>", output);
        ASSERT_OK_ZERO(write_string_file(name3, t, WRITE_STRING_FILE_CREATE));

        t = strjoina("#!/bin/sh\necho OVERRIDDEN >>", output);
        ASSERT_OK_ZERO(write_string_file(overridden, t, WRITE_STRING_FILE_CREATE));

        t = strjoina("#!/bin/sh\necho $(basename $0) >>", output);
        ASSERT_OK_ZERO(write_string_file(override, t, WRITE_STRING_FILE_CREATE));

        t = strjoina("#!/bin/sh\necho MASKED >>", output);
        ASSERT_OK_ZERO(write_string_file(masked, t, WRITE_STRING_FILE_CREATE));

        ASSERT_OK_ZERO_ERRNO(symlink("/dev/null", mask));

        ASSERT_OK_ZERO_ERRNO(chmod(name, 0755));
        ASSERT_OK_ZERO_ERRNO(chmod(name2, 0755));
        ASSERT_OK_ZERO_ERRNO(chmod(name3, 0755));
        ASSERT_OK_ZERO_ERRNO(chmod(overridden, 0755));
        ASSERT_OK_ZERO_ERRNO(chmod(override, 0755));
        ASSERT_OK_ZERO_ERRNO(chmod(masked, 0755));

        if (access(name, X_OK) < 0 && ERRNO_IS_PRIVILEGE(errno))
                return;

        execute_directories(__func__,
                            dirs, DEFAULT_TIMEOUT_USEC, ignore_stdout, ignore_stdout_args, /* argv= */ NULL, /* envp= */ NULL,
                            EXEC_DIR_PARALLEL | EXEC_DIR_IGNORE_ERRORS);

        ASSERT_OK(read_full_file(output, &contents, /* ret_size= */ NULL));
        ASSERT_STREQ(contents, "30-override\n80-foo\n90-bar\nlast\n");
}

static int gather_stdout_one(int fd, void *arg) {
        char ***s = arg, *t;
        char buf[128] = {};

        ASSERT_NOT_NULL(s);
        ASSERT_OK_ERRNO(read(fd, buf, sizeof buf));
        safe_close(fd);

        ASSERT_NOT_NULL(t = strndup(buf, sizeof buf));
        ASSERT_OK(strv_push(s, t));

        return 0;
}
static int gather_stdout_two(int fd, void *arg) {
        char ***s = arg;

        STRV_FOREACH(t, *s)
                ASSERT_OK_EQ_ERRNO(write(fd, *t, strlen(*t)), (ssize_t) strlen(*t));
        safe_close(fd);

        return 0;
}
static int gather_stdout_three(int fd, void *arg) {
        char **s = arg;
        char buf[128] = {};

        ASSERT_GT(read(fd, buf, sizeof buf - 1), 0);
        safe_close(fd);
        ASSERT_NOT_NULL(*s = strndup(buf, sizeof buf));

        return 0;
}

static const gather_stdout_callback_t gather_stdouts[] = {
        gather_stdout_one,
        gather_stdout_two,
        gather_stdout_three,
};

TEST(stdout_gathering) {
        _cleanup_(rm_rf_physical_and_freep) char *tmpdir = NULL;
        const char *name, *name2, *name3;
        int r;

        char **tmp = NULL; /* this is only used in the forked process, no cleanup here */
        _cleanup_free_ char *output = NULL;

        void* args[] = {&tmp, &tmp, &output};

        ASSERT_OK(mkdtemp_malloc("/tmp/test-exec-util.XXXXXXX", &tmpdir));

        const char *dirs[] = { tmpdir, NULL };

        /* write files */
        name = strjoina(tmpdir, "/10-foo");
        name2 = strjoina(tmpdir, "/20-bar");
        name3 = strjoina(tmpdir, "/30-last");

        ASSERT_OK_ZERO(write_string_file(name,
                                         "#!/bin/sh\necho a\necho b\necho c\n",
                                         WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(write_string_file(name2,
                                         "#!/bin/sh\necho d\n",
                                         WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(write_string_file(name3,
                                         "#!/bin/sh\nsleep 1",
                                         WRITE_STRING_FILE_CREATE));

        ASSERT_OK_ZERO_ERRNO(chmod(name, 0755));
        ASSERT_OK_ZERO_ERRNO(chmod(name2, 0755));
        ASSERT_OK_ZERO_ERRNO(chmod(name3, 0755));

        if (access(name, X_OK) < 0 && ERRNO_IS_PRIVILEGE(errno))
                return;

        r = execute_directories(__func__,
                                dirs, DEFAULT_TIMEOUT_USEC, gather_stdouts, args, /* argv= */ NULL, /* envp= */ NULL,
                                EXEC_DIR_PARALLEL | EXEC_DIR_IGNORE_ERRORS);
        ASSERT_OK(r);

        log_info("got: %s", output);

        ASSERT_STREQ(output, "a\nb\nc\nd\n");
}

TEST(environment_gathering) {
        _cleanup_(rm_rf_physical_and_freep) char *tmpdir = NULL;
        const char *name, *name2, *name3, *old;
        int r;

        char **tmp = NULL; /* this is only used in the forked process, no cleanup here */
        _cleanup_strv_free_ char **env = NULL;

        void* const args[] = { &tmp, &tmp, &env };

        ASSERT_OK(mkdtemp_malloc("/tmp/test-exec-util.XXXXXXX", &tmpdir));

        const char *dirs[] = { tmpdir, NULL };

        /* write files */
        name = strjoina(tmpdir, "/10-foo");
        name2 = strjoina(tmpdir, "/20-bar");
        name3 = strjoina(tmpdir, "/30-last");

        ASSERT_OK_ZERO(write_string_file(name,
                                         "#!/bin/sh\n"
                                         "echo A=23\n",
                                         WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(write_string_file(name2,
                                         "#!/bin/sh\n"
                                         "echo A=22:$A\n\n\n",            /* substitution from previous generator */
                                         WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(write_string_file(name3,
                                         "#!/bin/sh\n"
                                         "echo A=$A:24\n"
                                         "echo B=12\n"
                                         "echo C=000\n"
                                         "echo C=001\n"                    /* variable overwriting */
                                          /* various invalid entries */
                                         "echo unset A\n"
                                         "echo unset A=\n"
                                         "echo unset A=B\n"
                                         "echo unset \n"
                                         "echo A B=C\n"
                                         "echo A\n"
                                         /* test variable assignment without newline */
                                         "echo PATH=$PATH:/no/such/file",   /* no newline */
                                         WRITE_STRING_FILE_CREATE));

        ASSERT_OK_ZERO_ERRNO(chmod(name, 0755));
        ASSERT_OK_ZERO_ERRNO(chmod(name2, 0755));
        ASSERT_OK_ZERO_ERRNO(chmod(name3, 0755));

        /* When booting in containers or without initrd there might not be any PATH in the environment and if
         * there is no PATH /bin/sh built-in PATH may leak and override systemd's default path which is not
         * good. Force our own PATH in environment, to prevent expansion of sh built-in $PATH */
        old = getenv("PATH");
        ASSERT_OK_ERRNO(setenv("PATH", "no-sh-built-in-path", 1));

        if (access(name, X_OK) < 0 && ERRNO_IS_PRIVILEGE(errno))
                return;

        r = execute_directories(__func__,
                                dirs, DEFAULT_TIMEOUT_USEC, gather_environment, args, /* argv= */ NULL, /* envp= */ NULL,
                                EXEC_DIR_PARALLEL | EXEC_DIR_IGNORE_ERRORS);
        ASSERT_OK(r);

        STRV_FOREACH(p, env)
                log_info("got env: \"%s\"", *p);

        ASSERT_STREQ(strv_env_get(env, "A"), "22:23:24");
        ASSERT_STREQ(strv_env_get(env, "B"), "12");
        ASSERT_STREQ(strv_env_get(env, "C"), "001");
        ASSERT_STREQ(strv_env_get(env, "PATH"), "no-sh-built-in-path:/no/such/file");

        /* Now retest with some "default" path passed. */
        env = strv_free(env);
        env = ASSERT_NOT_NULL(strv_new("PATH=" DEFAULT_PATH_WITHOUT_SBIN));

        r = execute_directories(__func__,
                                dirs, DEFAULT_TIMEOUT_USEC, gather_environment, args, /* argv= */ NULL, env,
                                EXEC_DIR_PARALLEL | EXEC_DIR_IGNORE_ERRORS);
        ASSERT_OK(r);

        STRV_FOREACH(p, env)
                log_info("got env: \"%s\"", *p);

        ASSERT_STREQ(strv_env_get(env, "A"), "22:23:24");
        ASSERT_STREQ(strv_env_get(env, "B"), "12");
        ASSERT_STREQ(strv_env_get(env, "C"), "001");
        ASSERT_STREQ(strv_env_get(env, "PATH"), DEFAULT_PATH_WITHOUT_SBIN ":/no/such/file");

        /* reset environ PATH */
        ASSERT_OK_ZERO(set_unset_env("PATH", old, /* overwrite= */ true));
}

TEST(error_catching) {
        _cleanup_(rm_rf_physical_and_freep) char *tmpdir = NULL;
        const char *name, *name2, *name3;
        int r;

        ASSERT_OK(mkdtemp_malloc("/tmp/test-exec-util.XXXXXXX", &tmpdir));

        const char *dirs[] = { tmpdir, NULL };

        /* write files */
        name = strjoina(tmpdir, "/10-foo");
        name2 = strjoina(tmpdir, "/20-bar");
        name3 = strjoina(tmpdir, "/30-last");

        ASSERT_OK_ZERO(write_string_file(name,
                                         "#!/bin/sh\necho a\necho b\necho c\n",
                                         WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(write_string_file(name2,
                                         "#!/bin/sh\nexit 42\n",
                                         WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(write_string_file(name3,
                                         "#!/bin/sh\nexit 12",
                                         WRITE_STRING_FILE_CREATE));

        ASSERT_OK_ZERO_ERRNO(chmod(name, 0755));
        ASSERT_OK_ZERO_ERRNO(chmod(name2, 0755));
        ASSERT_OK_ZERO_ERRNO(chmod(name3, 0755));

        if (access(name, X_OK) < 0 && ERRNO_IS_PRIVILEGE(errno))
                return;

        r = execute_directories(__func__,
                                dirs, DEFAULT_TIMEOUT_USEC,
                                /* callbacks= */ NULL, /* callback_args= */ NULL,
                                /* argv= */ NULL, /* envp= */ NULL, /* flags= */ 0);

        /* we should exit with the error code of the first script that failed */
        ASSERT_OK_EQ(r, 42);
}

TEST(parallel_ignore_signal) {
        _cleanup_(rm_rf_physical_and_freep) char *tmpdir = NULL;
        _cleanup_free_ char *log_contents = NULL;
        int r;

        ASSERT_OK(mkdtemp_malloc("/tmp/test-exec-util.XXXXXXX", &tmpdir));

        const char *first = strjoina(tmpdir, "/first");
        const char *second = strjoina(tmpdir, "/second");

        FOREACH_STRING(path, first, second) {
                ASSERT_OK_ZERO(write_string_file(path, "#!/bin/sh\nkill -TERM $$\n", WRITE_STRING_FILE_CREATE));
                ASSERT_OK_ZERO_ERRNO(chmod(path, 0755));
        }

        if (access(first, X_OK) < 0 && ERRNO_IS_PRIVILEGE(errno))
                return;

        ASSERT_OK_EQ(execute_strv(__func__, STRV_MAKE(first, second), /* root= */ NULL,
                                   DEFAULT_TIMEOUT_USEC, /* callbacks= */ NULL, /* callback_args= */ NULL,
                                   /* argv= */ NULL, /* envp= */ NULL, EXEC_DIR_PARALLEL), EXIT_FAILURE);

        /* Isolate stderr and both log-level overrides from the other tests. */
        _cleanup_close_ int log_fd = ASSERT_OK(memfd_new("capture-exec-log"));
        r = pidref_safe_fork_full(
                        "(capture-exec-log)",
                        (const int[3]) { -1, -1, log_fd },
                        /* except_fds= */ NULL, /* n_except_fds= */ 0,
                        FORK_WAIT|FORK_LOG|FORK_DEATHSIG_SIGTERM|FORK_REARRANGE_STDIO,
                        /* ret= */ NULL);
        ASSERT_OK(r);
        if (r == 0) {
                log_close();
                ASSERT_OK(log_set_max_level_from_string("err,console:err"));
                log_set_target_and_open(LOG_TARGET_CONSOLE);

                ASSERT_OK_ZERO(execute_strv(__func__, STRV_MAKE(first, second), /* root= */ NULL,
                                            DEFAULT_TIMEOUT_USEC, /* callbacks= */ NULL, /* callback_args= */ NULL,
                                            /* argv= */ NULL, /* envp= */ NULL, EXEC_DIR_PARALLEL | EXEC_DIR_IGNORE_ERRORS));
                _exit(EXIT_SUCCESS);
        }

        /* Each message is logged after a wait. With two signaled children, returning on the first one
         * necessarily loses the second message, regardless of the hashmap order. */
        ASSERT_OK(read_full_file_at(log_fd, /* filename= */ NULL, &log_contents, /* ret_size= */ NULL));
        ASSERT_NOT_NULL(strstr(log_contents, strjoina("'", first, "' terminated by signal ")));
        ASSERT_NOT_NULL(strstr(log_contents, strjoina("'", second, "' terminated by signal ")));
}

TEST(serial_ignore_signal) {
        _cleanup_(rm_rf_physical_and_freep) char *tmpdir = NULL;
        _cleanup_strv_free_ char **env = NULL;
        char **generated = NULL; /* Only used in the executor child. */
        void * const args[] = { &generated, &generated, &env };

        ASSERT_OK(mkdtemp_malloc("/tmp/test-exec-util.XXXXXXX", &tmpdir));
        const char *first = strjoina(tmpdir, "/first");
        const char *second = strjoina(tmpdir, "/second");

        ASSERT_OK_ZERO(write_string_file(first, "#!/bin/sh\necho INCOMPLETE=1\nkill -TERM $$\n", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO(write_string_file(second, "#!/bin/sh\necho COMPLETE=1\n", WRITE_STRING_FILE_CREATE));
        ASSERT_OK_ZERO_ERRNO(chmod(first, 0755));
        ASSERT_OK_ZERO_ERRNO(chmod(second, 0755));

        if (access(first, X_OK) < 0 && ERRNO_IS_PRIVILEGE(errno))
                return;

        /* Callbacks force serial execution even with EXEC_DIR_PARALLEL set. */
        ASSERT_OK_EQ(execute_strv(__func__, STRV_MAKE(first, second), /* root= */ NULL,
                                  DEFAULT_TIMEOUT_USEC, gather_environment, args, /* argv= */ NULL, /* envp= */ NULL,
                                  EXEC_DIR_PARALLEL), EXIT_FAILURE);
        ASSERT_NULL(strv_env_get(env, "COMPLETE"));

        ASSERT_OK_ZERO(execute_strv(__func__, STRV_MAKE(first, second), /* root= */ NULL,
                                    DEFAULT_TIMEOUT_USEC, gather_environment, args, /* argv= */ NULL, /* envp= */ NULL,
                                    EXEC_DIR_PARALLEL | EXEC_DIR_IGNORE_ERRORS));
        ASSERT_STREQ(strv_env_get(env, "COMPLETE"), "1");
        ASSERT_NULL(strv_env_get(env, "INCOMPLETE"));
}

TEST(exec_command_flags_from_strv) {
        ExecCommandFlags flags = 0;
        char **valid_strv = STRV_MAKE("no-env-expand", "no-setuid", "ignore-failure");
        char **invalid_strv = STRV_MAKE("no-env-expand", "no-setuid", "nonexistent-option", "ignore-failure");
        int r;

        r = exec_command_flags_from_strv(valid_strv, &flags);

        ASSERT_OK_ZERO(r);
        ASSERT_TRUE(FLAGS_SET(flags, EXEC_COMMAND_NO_ENV_EXPAND));
        ASSERT_TRUE(FLAGS_SET(flags, EXEC_COMMAND_NO_SETUID));
        ASSERT_TRUE(FLAGS_SET(flags, EXEC_COMMAND_IGNORE_FAILURE));
        ASSERT_FALSE(FLAGS_SET(flags, EXEC_COMMAND_FULLY_PRIVILEGED));

        r = exec_command_flags_from_strv(invalid_strv, &flags);

        ASSERT_ERROR(r, EINVAL);
}

TEST(exec_command_flags_to_strv) {
        _cleanup_strv_free_ char **opts = NULL;

        ASSERT_OK(exec_command_flags_to_strv(EXEC_COMMAND_NO_ENV_EXPAND|EXEC_COMMAND_IGNORE_FAILURE, &opts));
        ASSERT_STRV_EQ_SET(opts, "ignore-failure", "no-env-expand");

        opts = strv_free(opts);

        ASSERT_OK(exec_command_flags_to_strv(/* flags= */ 0, &opts));
        ASSERT_TRUE(strv_isempty(opts));

        opts = strv_free(opts);

        ASSERT_ERROR(exec_command_flags_to_strv(1U << 20, &opts), EINVAL);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
