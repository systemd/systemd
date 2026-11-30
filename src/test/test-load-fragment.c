/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdio.h>
#include <unistd.h>

#include "sd-daemon.h"
#include "sd-id128.h"

#include "all-units.h"
#include "alloc-util.h"
#include "capability-util.h"
#include "cgroup.h"
#include "conf-parser.h"
#include "execute.h"
#include "fileio.h"
#include "format-util.h"
#include "hashmap.h"
#include "hostname-setup.h"
#include "install.h"
#include "install-printf.h"
#include "load-fragment.h"
#include "manager.h"
#include "open-file.h"
#include "pcre2-util.h"
#include "rm-rf.h"
#include "seccomp-util.h"
#include "service.h"
#include "set.h"
#include "specifier.h"
#include "string-util.h"
#include "strv.h"
#include "tests.h"
#include "user-util.h"

/* Nontrivial value serves as a placeholder to check that parsing function (didn't) change it */
#define CGROUP_LIMIT_DUMMY      3

static char *runtime_dir = NULL;

STATIC_DESTRUCTOR_REGISTER(runtime_dir, rm_rf_physical_and_freep);

/* For testing type compatibility. */
_unused_ static ConfigPerfItemLookup unused_lookup = load_fragment_gperf_lookup;

static size_t cgroup_device_allow_count(const CGroupContext *c) {
        size_t n = 0;

        LIST_FOREACH(device_allow, a, c->device_allow)
                n++;

        return n;
}

TEST_RET(unit_file_get_list) {
        int r;
        _cleanup_hashmap_free_ Hashmap *h = NULL;
        UnitFileList *p;

        r = unit_file_get_list(RUNTIME_SCOPE_SYSTEM, /* root_dir= */ NULL, /* states= */ NULL, /* patterns= */ NULL, &h);
        if (IN_SET(r, -EPERM, -EACCES))
                return log_tests_skipped_errno(r, "unit_file_get_list");

        log_full_errno(r == 0 ? LOG_INFO : LOG_ERR, r,
                       "unit_file_get_list: %m");
        if (r < 0)
                return EXIT_FAILURE;

        HASHMAP_FOREACH(p, h)
                printf("%s = %s\n", p->path, unit_file_state_to_string(p->state));

        return 0;
}

static void check_execcommand(ExecCommand *c,
                              const char* path,
                              const char* argv0,
                              const char* argv1,
                              const char* argv2,
                              bool ignore) {
        size_t n;

        ASSERT_NOT_NULL(c);
        log_info("expect: \"%s\" [\"%s\" \"%s\" \"%s\"]",
                 path, argv0 ?: path, strnull(argv1), strnull(argv2));
        n = strv_length(c->argv);
        log_info("actual: \"%s\" [\"%s\" \"%s\" \"%s\"]",
                 c->path, c->argv[0], n > 0 ? c->argv[1] : "(null)", n > 1 ? c->argv[2] : "(null)");
        ASSERT_STREQ(c->path, path);
        ASSERT_STREQ(c->argv[0], argv0 ?: path);
        if (n > 0)
                ASSERT_STREQ(c->argv[1], argv1);
        if (n > 1)
                ASSERT_STREQ(c->argv[2], argv2);
        ASSERT_EQ(FLAGS_SET(c->flags, EXEC_COMMAND_IGNORE_FAILURE), ignore);
}

static void count_syntax_warnings(_unused_ const char *unit, int level, void *userdata) {
        unsigned *n_syntax_warnings = ASSERT_PTR(userdata);

        if (level <= LOG_WARNING)
                (*n_syntax_warnings)++;
}

TEST(exec_command_new) {
        _cleanup_(exec_command_freep) ExecCommand *c = NULL;
        _cleanup_strv_free_ char **argv = NULL;
        char **original_argv;

        ASSERT_OK(exec_command_new("/bin///true", /* argv_consume= */ NULL, EXEC_COMMAND_IGNORE_FAILURE, &c));
        ASSERT_STREQ(c->path, "/bin/true");
        ASSERT_STREQ(c->argv[0], "/bin/true");
        ASSERT_EQ(strv_length(c->argv), 1U);
        ASSERT_EQ(c->flags, EXEC_COMMAND_IGNORE_FAILURE);
        c = exec_command_free(c);

        ASSERT_NOT_NULL(argv = strv_new("-custom", "echo hello"));
        original_argv = argv;
        ASSERT_OK(exec_command_new("true", TAKE_PTR(argv), /* flags= */ 0, &c));
        ASSERT_PTR_EQ(c->argv, original_argv);
        ASSERT_STREQ(c->path, "true");
        ASSERT_STREQ(c->argv[0], "-custom");
        ASSERT_STREQ(c->argv[1], "echo hello");
        c = exec_command_free(c);

        ASSERT_NOT_NULL(argv = strv_new("-custom", "echo hello"));
        original_argv = argv;
        ASSERT_OK(exec_command_new("ignored/path", TAKE_PTR(argv), EXEC_COMMAND_VIA_SHELL, &c));
        ASSERT_PTR_EQ(c->argv, original_argv);
        ASSERT_STREQ(c->path, "/bin/sh");
        ASSERT_STREQ(c->argv[0], "-sh");
        ASSERT_STREQ(c->argv[1], "echo hello");
        c = exec_command_free(c);

        ASSERT_OK(exec_command_new("", /* argv_consume= */ NULL, EXEC_COMMAND_VIA_SHELL, &c));
        ASSERT_STREQ(c->argv[0], "sh");
        ASSERT_EQ(strv_length(c->argv), 1U);
}

TEST(config_parse_exec) {
        /* int config_parse_exec(
                 const char *unit,
                 const char *filename,
                 unsigned line,
                 const char *section,
                 unsigned section_line,
                 const char *lvalue,
                 int ltype,
                 const char *rvalue,
                 void *data,
                 void *userdata) */
        int r;

        ExecCommand *c = NULL, *c1;
        const char *ccc;
        _cleanup_(manager_freep) Manager *m = NULL;
        _cleanup_(unit_freep) Unit *u = NULL;

        r = manager_new(RUNTIME_SCOPE_USER, MANAGER_TEST_RUN_MINIMAL, &m);
        if (manager_errno_skip_test(r))
                return (void) log_notice_errno(r, "Skipping test: manager_new: %m");

        ASSERT_OK(r);
        ASSERT_OK(manager_startup(m, /* serialization= */ NULL, /* fds= */ NULL, /* named_listen_fds= */ NULL, /* root= */ NULL));

        ASSERT_NOT_NULL(u = unit_new(m, sizeof(Service)));

        log_info("/* basic test */");
        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 1, "section", 1,
                                    "LValue", /* ltype= */ 0, "/RValue r1",
                                    &c, u));
        check_execcommand(c, "/RValue", "/RValue", "r1", /* argv2= */ NULL, /* ignore= */ false);

        log_info("/* test slashes */");
        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 2, "section", 1,
                                    "LValue", /* ltype= */ 0, "/RValue///slashes r1///",
                                    &c, u));
        c1 = c->command_next;
        check_execcommand(c1, "/RValue/slashes", "/RValue///slashes", "r1///", /* argv2= */ NULL, /* ignore= */ false);

        log_info("/* trailing slash */");
        ASSERT_ERROR(config_parse_exec(/* unit= */ NULL, "fake", 4, "section", 1,
                                       "LValue", /* ltype= */ 0, "/RValue/ argv0 r1",
                                       &c, u), ENOEXEC);
        ASSERT_NULL(c1->command_next);

        log_info("/* honour_argv0 */");
        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 3, "section", 1,
                                    "LValue", /* ltype= */ 0, "@/RValue///slashes2 ///argv0 r1",
                                    &c, u));
        c1 = c1->command_next;
        check_execcommand(c1, "/RValue/slashes2", "///argv0", "r1", /* argv2= */ NULL, /* ignore= */ false);

        log_info("/* honour_argv0, no args */");
        ASSERT_ERROR(config_parse_exec(/* unit= */ NULL, "fake", 3, "section", 1,
                                       "LValue", /* ltype= */ 0, "@/RValue",
                                       &c, u), ENOEXEC);
        ASSERT_NULL(c1->command_next);

        log_info("/* no command, whitespace only, reset */");
        ASSERT_OK_ZERO(config_parse_exec(/* unit= */ NULL, "fake", 3, "section", 1,
                                         "LValue", /* ltype= */ 0, "",
                                         &c, u));
        ASSERT_NULL(c);

        log_info("/* ignore && honour_argv0 */");
        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 4, "section", 1,
                                    "LValue", /* ltype= */ 0, "-@/RValue///slashes3 argv0a r1",
                                    &c, u));
        c1 = c;
        check_execcommand(c1, "/RValue/slashes3", "argv0a", "r1", /* argv2= */ NULL, /* ignore= */ true);

        log_info("/* ignore && honour_argv0 */");
        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 4, "section", 1,
                                    "LValue", /* ltype= */ 0, "@-/RValue///slashes4 argv0b r1",
                                    &c, u));
        c1 = c1->command_next;
        check_execcommand(c1, "/RValue/slashes4", "argv0b", "r1", /* argv2= */ NULL, /* ignore= */ true);

        log_info("/* ignore && ignore */");
        ASSERT_OK_ZERO(config_parse_exec(/* unit= */ NULL, "fake", 4, "section", 1,
                                         "LValue", /* ltype= */ 0, "--/RValue argv0 r1",
                                         &c, u));
        ASSERT_NULL(c1->command_next);

        log_info("/* ignore && ignore (2) */");
        ASSERT_OK_ZERO(config_parse_exec(/* unit= */ NULL, "fake", 4, "section", 1,
                                         "LValue", /* ltype= */ 0, "-@-/RValue argv0 r1",
                                         &c, u));
        ASSERT_NULL(c1->command_next);

        log_info("/* semicolon */");
        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 5, "section", 1,
                                    "LValue", /* ltype= */ 0,
                                    "-@/RValue argv0 r1 ; "
                                    "/goo/goo boo",
                                    &c, u));
        c1 = c1->command_next;
        check_execcommand(c1, "/RValue", "argv0", "r1", /* argv2= */ NULL, /* ignore= */ true);

        c1 = c1->command_next;
        check_execcommand(c1, "/goo/goo", /* argv0= */ NULL, "boo", /* argv2= */ NULL, /* ignore= */ false);

        log_info("/* two semicolons in a row */");
        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 5, "section", 1,
                                    "LValue", /* ltype= */ 0,
                                    "-@/RValue argv0 r1 ; ; "
                                    "/goo/goo boo",
                                    &c, u));
        c1 = c1->command_next;
        check_execcommand(c1, "/RValue", "argv0", "r1", /* argv2= */ NULL, /* ignore= */ true);
        c1 = c1->command_next;
        check_execcommand(c1, "/goo/goo", "/goo/goo", "boo", /* argv2= */ NULL, /* ignore= */ false);

        log_info("/* trailing semicolon */");
        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 5, "section", 1,
                                    "LValue", /* ltype= */ 0,
                                    "-@/RValue argv0 r1 ; ",
                                    &c, u));
        c1 = c1->command_next;
        check_execcommand(c1, "/RValue", "argv0", "r1", /* argv2= */ NULL, /* ignore= */ true);

        ASSERT_NULL(c1->command_next);

        log_info("/* trailing semicolon, no whitespace */");
        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 5, "section", 1,
                                    "LValue", /* ltype= */ 0,
                                    "-@/RValue argv0 r1 ;",
                                    &c, u));
        c1 = c1->command_next;
        check_execcommand(c1, "/RValue", "argv0", "r1", /* argv2= */ NULL, /* ignore= */ true);

        ASSERT_NULL(c1->command_next);

        log_info("/* trailing semicolon in single quotes */");
        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 5, "section", 1,
                                    "LValue", /* ltype= */ 0,
                                    "-@/RValue argv0 r1 ';'",
                                    &c, u));
        c1 = c1->command_next;
        check_execcommand(c1, "/RValue", "argv0", "r1", ";", /* ignore= */ true);

        log_info("/* escaped semicolon */");
        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 5, "section", 1,
                                    "LValue", /* ltype= */ 0,
                                    "/bin/find \\;",
                                    &c, u));
        c1 = c1->command_next;
        check_execcommand(c1, "/bin/find", /* argv0= */ NULL, ";", /* argv2= */ NULL, /* ignore= */ false);

        log_info("/* escaped semicolon with following arg */");
        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 5, "section", 1,
                                    "LValue", /* ltype= */ 0,
                                    "/sbin/find \\; /x",
                                    &c, u));
        c1 = c1->command_next;
        check_execcommand(c1,
                          "/sbin/find", /* argv0= */ NULL, ";", "/x", /* ignore= */ false);

        log_info("/* escaped semicolon as part of an expression */");
        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 5, "section", 1,
                                    "LValue", /* ltype= */ 0,
                                    "/sbin/find \\;x",
                                    &c, u));
        c1 = c1->command_next;
        check_execcommand(c1,
                          "/sbin/find", /* argv0= */ NULL, "\\;x", /* argv2= */ NULL, /* ignore= */ false);

        log_info("/* encoded semicolon */");
        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 5, "section", 1,
                                    "LValue", /* ltype= */ 0,
                                    "/bin/find \\073",
                                    &c, u));
        c1 = c1->command_next;
        check_execcommand(c1, "/bin/find", /* argv0= */ NULL, ";", /* argv2= */ NULL, /* ignore= */ false);

        log_info("/* quoted semicolon */");
        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 5, "section", 1,
                                    "LValue", /* ltype= */ 0,
                                    "/bin/find \";\"",
                                    &c, u));
        c1 = c1->command_next;
        check_execcommand(c1, "/bin/find", /* argv0= */ NULL, ";", /* argv2= */ NULL, /* ignore= */ false);

        log_info("/* quoted semicolon with following arg */");
        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 5, "section", 1,
                                    "LValue", /* ltype= */ 0,
                                    "/sbin/find \";\" /x",
                                    &c, u));
        c1 = c1->command_next;
        check_execcommand(c1,
                          "/sbin/find", /* argv0= */ NULL, ";", "/x", /* ignore= */ false);

        log_info("/* spaces in the filename */");
        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 5, "section", 1,
                                    "LValue", /* ltype= */ 0,
                                    "\"/PATH WITH SPACES/daemon\" -1 -2",
                                    &c, u));
        c1 = c1->command_next;
        check_execcommand(c1,
                          "/PATH WITH SPACES/daemon", /* argv0= */ NULL, "-1", "-2", /* ignore= */ false);

        log_info("/* spaces in the filename, no args */");
        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 5, "section", 1,
                                    "LValue", /* ltype= */ 0,
                                    "\"/PATH WITH SPACES/daemon -1 -2\"",
                                    &c, u));
        c1 = c1->command_next;
        check_execcommand(c1,
                          "/PATH WITH SPACES/daemon -1 -2", /* argv0= */ NULL, /* argv1= */ NULL, /* argv2= */ NULL, /* ignore= */ false);

        log_info("/* spaces in the filename, everything quoted */");
        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 5, "section", 1,
                                    "LValue", /* ltype= */ 0,
                                    "\"/PATH WITH SPACES/daemon\" \"-1\" '-2'",
                                    &c, u));
        c1 = c1->command_next;
        check_execcommand(c1,
                          "/PATH WITH SPACES/daemon", /* argv0= */ NULL, "-1", "-2", /* ignore= */ false);

        log_info("/* escaped spaces in the filename */");
        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 5, "section", 1,
                                    "LValue", /* ltype= */ 0,
                                    "\"/PATH\\sWITH\\sSPACES/daemon\" '-1 -2'",
                                    &c, u));
        c1 = c1->command_next;
        check_execcommand(c1,
                          "/PATH WITH SPACES/daemon", /* argv0= */ NULL, "-1 -2", /* argv2= */ NULL, /* ignore= */ false);

        log_info("/* escaped spaces in the filename (2) */");
        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 5, "section", 1,
                                    "LValue", /* ltype= */ 0,
                                    "\"/PATH\\x20WITH\\x20SPACES/daemon\" \"-1 -2\"",
                                    &c, u));
        c1 = c1->command_next;
        check_execcommand(c1,
                          "/PATH WITH SPACES/daemon", /* argv0= */ NULL, "-1 -2", /* argv2= */ NULL, /* ignore= */ false);

        for (ccc = "abfnrtv\\\'\"x"; *ccc; ccc++) {
                /* \\x is an incomplete hexadecimal sequence, invalid because of the slash */
                char path[] = "/path\\X";
                path[sizeof(path) - 2] = *ccc;

                log_info("/* invalid character: \\%c */", *ccc);
                ASSERT_ERROR(config_parse_exec(/* unit= */ NULL, "fake", 4, "section", 1,
                                               "LValue", /* ltype= */ 0, path,
                                               &c, u), ENOEXEC);
                ASSERT_NULL(c1->command_next);
        }

        log_info("/* valid character: \\s */");
        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 4, "section", 1,
                                    "LValue", /* ltype= */ 0, "/path\\s",
                                    &c, u));
        c1 = c1->command_next;
        check_execcommand(c1, "/path ", /* argv0= */ NULL, /* argv1= */ NULL, /* argv2= */ NULL, /* ignore= */ false);

        log_info("/* quoted backslashes */");
        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 5, "section", 1,
                                    "LValue", /* ltype= */ 0,
                                    "/bin/grep '\\w+\\K'",
                                    &c, u));
        c1 = c1->command_next;
        check_execcommand(c1, "/bin/grep", /* argv0= */ NULL, "\\w+\\K", /* argv2= */ NULL, /* ignore= */ false);

        log_info("/* trailing backslash: \\ */");
        /* backslash is invalid */
        ASSERT_ERROR(config_parse_exec(/* unit= */ NULL, "fake", 4, "section", 1,
                                       "LValue", /* ltype= */ 0, "/path\\",
                                       &c, u), ENOEXEC);
        ASSERT_NULL(c1->command_next);

        log_info("/* missing ending ' */");
        ASSERT_ERROR(config_parse_exec(/* unit= */ NULL, "fake", 4, "section", 1,
                                       "LValue", /* ltype= */ 0, "/path 'foo",
                                       &c, u), ENOEXEC);
        ASSERT_NULL(c1->command_next);

        log_info("/* missing ending ' with trailing backslash */");
        ASSERT_ERROR(config_parse_exec(/* unit= */ NULL, "fake", 4, "section", 1,
                                       "LValue", /* ltype= */ 0, "/path 'foo\\",
                                       &c, u), ENOEXEC);
        ASSERT_NULL(c1->command_next);

        log_info("/* invalid space between modifiers */");
        ASSERT_OK_ZERO(config_parse_exec(/* unit= */ NULL, "fake", 4, "section", 1,
                                         "LValue", /* ltype= */ 0, "- /path",
                                         &c, u));
        ASSERT_NULL(c1->command_next);

        log_info("/* only modifiers, no path */");
        ASSERT_OK_ZERO(config_parse_exec(/* unit= */ NULL, "fake", 4, "section", 1,
                                         "LValue", /* ltype= */ 0, "-",
                                         &c, u));
        ASSERT_NULL(c1->command_next);

        log_info("/* long arg */"); /* See issue #22957. */

        char x[LONG_LINE_MAX-100], *y;
        y = mempcpy(x, "/bin/echo ", STRLEN("/bin/echo "));
        memset(y, 'x', sizeof(x) - STRLEN("/bin/echo ") - 1);
        x[sizeof(x) - 1] = '\0';

        ASSERT_OK(config_parse_exec(/* unit= */ NULL, "fake", 5, "section", 1,
                                    "LValue", /* ltype= */ 0, x,
                                    &c, u));
        c1 = c1->command_next;
        check_execcommand(c1,
                          "/bin/echo", /* argv0= */ NULL, y, /* argv2= */ NULL, /* ignore= */ false);

        log_info("/* empty argument, reset */");
        ASSERT_OK_ZERO(config_parse_exec(/* unit= */ NULL, "fake", 4, "section", 1,
                                         "LValue", /* ltype= */ 0, "",
                                         &c, u));
        ASSERT_NULL(c);

        exec_command_free_list(c);
}

TEST(config_parse_bind_paths) {
        _cleanup_(manager_freep) Manager *m = NULL;
        _cleanup_(unit_freep) Unit *u = NULL;
        ExecContext c = {};
        unsigned n_syntax_warnings = 0;
        int r;

        r = manager_new(RUNTIME_SCOPE_USER, MANAGER_TEST_RUN_MINIMAL, &m);
        if (manager_errno_skip_test(r))
                return (void) log_notice_errno(r, "Skipping test: manager_new: %m");

        ASSERT_OK(r);
        ASSERT_OK(manager_startup(m, /* serialization= */ NULL, /* fds= */ NULL, /* named_listen_fds= */ NULL, /* root= */ NULL));

        ASSERT_NOT_NULL(u = unit_new(m, sizeof(Service)));
        ASSERT_OK_ZERO(unit_add_name(u, "foobar.service"));

        {
                _unused_ _cleanup_(clear_log_syntax_callback) dummy_t dummy;

                set_log_syntax_callback(count_syntax_warnings, &n_syntax_warnings);
                ASSERT_OK(config_parse_bind_paths(/* unit= */ NULL, "fake", 1, "section", 1,
                                                  "BindReadOnlyPaths", /* ltype= */ 0,
                                                  "  /usr/bin  /usr/lib     /lib64   ",
                                                  &c, u));
        }

        ASSERT_EQ(n_syntax_warnings, 0U);
        ASSERT_EQ(c.n_bind_mounts, 3U);

        ASSERT_STREQ(c.bind_mounts[0].source, "/usr/bin");
        ASSERT_STREQ(c.bind_mounts[0].destination, "/usr/bin");
        ASSERT_TRUE(c.bind_mounts[0].read_only);
        ASSERT_TRUE(c.bind_mounts[0].recursive);
        ASSERT_FALSE(c.bind_mounts[0].ignore_enoent);

        ASSERT_STREQ(c.bind_mounts[1].source, "/usr/lib");
        ASSERT_STREQ(c.bind_mounts[1].destination, "/usr/lib");
        ASSERT_TRUE(c.bind_mounts[1].read_only);
        ASSERT_TRUE(c.bind_mounts[1].recursive);
        ASSERT_FALSE(c.bind_mounts[1].ignore_enoent);

        ASSERT_STREQ(c.bind_mounts[2].source, "/lib64");
        ASSERT_STREQ(c.bind_mounts[2].destination, "/lib64");
        ASSERT_TRUE(c.bind_mounts[2].read_only);
        ASSERT_TRUE(c.bind_mounts[2].recursive);
        ASSERT_FALSE(c.bind_mounts[2].ignore_enoent);

        exec_context_done(&c);
}

static void test_transient_bind_mount_one(Manager *m, const BindMount *item) {
        _cleanup_(exec_context_done) ExecContext c = {}, parsed = {};
        _cleanup_free_ char *text = NULL;
        _cleanup_(unit_freep) Unit *u = NULL;
        const char *name = item->read_only ? "BindReadOnlyPaths" : "BindPaths";
        size_t size = 0;
        FILE *f;

        ASSERT_OK(unit_new_for_name(m, sizeof(Service), "foobar.service", &u));
        u->last_section_private = 1;
        ASSERT_NOT_NULL(f = open_memstream_unlocked(&text, &size));
        u->transient_file = f;

        ASSERT_OK(exec_context_apply_bind_mount(u, &c, item, UNIT_RUNTIME|UNIT_PRIVATE, /* reterr_path= */ NULL));
        ASSERT_OK_ERRNO(fflush(f));

        /* What the fragment parser reads back has to be what was applied. */
        char *value = ASSERT_NOT_NULL(startswith(text, name));
        ASSERT_EQ(*value++, '=');
        delete_trailing_chars(value, "\n");
        ASSERT_OK(config_parse_bind_paths("foobar.service", "fake", 1, "Service", 1, name, /* ltype= */ 0, value, &parsed, u));

        FOREACH_ELEMENT(i, ((const ExecContext*[]) { &c, &parsed })) {
                ASSERT_EQ((*i)->n_bind_mounts, 1U);
                ASSERT_STREQ((*i)->bind_mounts[0].source, item->source);
                ASSERT_STREQ((*i)->bind_mounts[0].destination, item->destination);
                ASSERT_EQ((*i)->bind_mounts[0].read_only, item->read_only);
                ASSERT_EQ((*i)->bind_mounts[0].recursive, item->recursive);
                ASSERT_EQ((*i)->bind_mounts[0].ignore_enoent, item->ignore_enoent);
        }
}

TEST(transient_bind_mount_roundtrip) {
        _cleanup_(manager_freep) Manager *m = NULL;
        int r;

        r = manager_new(RUNTIME_SCOPE_USER, MANAGER_TEST_RUN_MINIMAL, &m);
        if (manager_errno_skip_test(r))
                return (void) log_notice_errno(r, "Skipping test: manager_new: %m");

        ASSERT_OK(r);
        ASSERT_OK(manager_startup(m, /* serialization= */ NULL, /* fds= */ NULL, /* named_listen_fds= */ NULL, /* root= */ NULL));

        FOREACH_STRING(path,
                       "/plain", "/with space", "/with'quote", "/with\"quote", "/with:colon",
                       "/with\\backslash", "/with\ttab", "/with\nnewline", "/with%specifier") {
                test_transient_bind_mount_one(m, &(BindMount) {
                                .source = (char*) path,
                                .destination = (char*) "/destination",
                                .recursive = true,
                });
                test_transient_bind_mount_one(m, &(BindMount) {
                                .source = (char*) "/source",
                                .destination = (char*) path,
                                .read_only = true,
                                .ignore_enoent = true,
                });
        }
}

TEST(transient_bind_mount_normalize) {
        _cleanup_(exec_context_done) ExecContext c = {};
        _cleanup_(manager_freep) Manager *m = NULL;
        _cleanup_free_ char *text = NULL;
        _cleanup_(unit_freep) Unit *u = NULL;
        size_t size = 0;
        FILE *f;
        int r;

        r = manager_new(RUNTIME_SCOPE_USER, MANAGER_TEST_RUN_MINIMAL, &m);
        if (manager_errno_skip_test(r))
                return (void) log_notice_errno(r, "Skipping test: manager_new: %m");

        ASSERT_OK(r);
        ASSERT_OK(manager_startup(m, /* serialization= */ NULL, /* fds= */ NULL, /* named_listen_fds= */ NULL, /* root= */ NULL));

        ASSERT_OK(unit_new_for_name(m, sizeof(Service), "foobar.service", &u));
        u->last_section_private = 1;
        ASSERT_NOT_NULL(f = open_memstream_unlocked(&text, &size));
        u->transient_file = f;

        /* Paths are simplified, as the unit file parser does. */
        ASSERT_OK(exec_context_apply_bind_mount(
                                  u, &c,
                                  &(BindMount) {
                                          .source = (char*) "/a//b/",
                                          .destination = (char*) "/c/./d",
                                          .recursive = true,
                                  },
                                  UNIT_RUNTIME|UNIT_PRIVATE,
                                  /* reterr_path= */ NULL));
        ASSERT_OK_ERRNO(fflush(f));
        ASSERT_EQ(c.n_bind_mounts, 1U);
        ASSERT_STREQ(c.bind_mounts[0].source, "/a/b");
        ASSERT_STREQ(c.bind_mounts[0].destination, "/c/d");
        ASSERT_STREQ(text, "BindPaths=/a/b:/c/d:rbind\n");

        /* The unit file parser would drop these entries. They are refused, in the check-only mode too. */
        FOREACH_STRING(path, "/a/../b", "a/b", "..") {
                FOREACH_ELEMENT(flags, ((const UnitWriteFlags[]) { 0, UNIT_RUNTIME|UNIT_PRIVATE })) {
                        const char *bad = NULL;

                        ASSERT_ERROR(exec_context_apply_bind_mount(
                                                     u, &c,
                                                     &(BindMount) {
                                                             .source = (char*) path,
                                                             .destination = (char*) "/destination",
                                                     },
                                                     *flags, &bad), EINVAL);
                        ASSERT_PTR_EQ(bad, path);
                        ASSERT_ERROR(exec_context_apply_bind_mount(
                                                     u, &c,
                                                     &(BindMount) {
                                                             .source = (char*) "/source",
                                                             .destination = (char*) path,
                                                     },
                                                     *flags, &bad), EINVAL);
                        ASSERT_PTR_EQ(bad, path);
                }
        }
        ASSERT_EQ(c.n_bind_mounts, 1U);
}

TEST(config_parse_log_extra_fields) {
        /* int config_parse_log_extra_fields(
                const char *unit,
                const char *filename,
                unsigned line,
                const char *section,
                unsigned section_line,
                const char *lvalue,
                int ltype,
                const char *rvalue,
                void *data,
                void *userdata) */

        int r;

        _cleanup_(manager_freep) Manager *m = NULL;
        _cleanup_(unit_freep) Unit *u = NULL;
        ExecContext c = {};

        r = manager_new(RUNTIME_SCOPE_USER, MANAGER_TEST_RUN_MINIMAL, &m);
        if (manager_errno_skip_test(r))
                return (void) log_notice_errno(r, "Skipping test: manager_new: %m");

        ASSERT_OK(r);
        ASSERT_OK(manager_startup(m, /* serialization= */ NULL, /* fds= */ NULL, /* named_listen_fds= */ NULL, /* root= */ NULL));

        ASSERT_NOT_NULL(u = unit_new(m, sizeof(Service)));

        log_info("/* %s – basic test */", __func__);
        ASSERT_OK(config_parse_log_extra_fields(/* unit= */ NULL, "fake", 1, "section", 1,
                                                "LValue", /* ltype= */ 0, "FOO=BAR \"QOOF=quux '  ' \"",
                                                &c, u));
        ASSERT_EQ(c.n_log_extra_fields, 2U);
        ASSERT_STRNEQ(c.log_extra_fields[0].iov_base, "FOO=BAR", c.log_extra_fields[0].iov_len);
        ASSERT_STRNEQ(c.log_extra_fields[1].iov_base, "QOOF=quux '  ' ", c.log_extra_fields[1].iov_len);

        log_info("/* %s – add some */", __func__);
        ASSERT_OK(config_parse_log_extra_fields(/* unit= */ NULL, "fake", 1, "section", 1,
                                                "LValue", /* ltype= */ 0, "FOO2=BAR2 QOOF2=quux '  '",
                                                &c, u));
        ASSERT_EQ(c.n_log_extra_fields, 4U);
        ASSERT_STRNEQ(c.log_extra_fields[0].iov_base, "FOO=BAR", c.log_extra_fields[0].iov_len);
        ASSERT_STRNEQ(c.log_extra_fields[1].iov_base, "QOOF=quux '  ' ", c.log_extra_fields[1].iov_len);
        ASSERT_STRNEQ(c.log_extra_fields[2].iov_base, "FOO2=BAR2", c.log_extra_fields[2].iov_len);
        ASSERT_STRNEQ(c.log_extra_fields[3].iov_base, "QOOF2=quux", c.log_extra_fields[3].iov_len);

        exec_context_dump(&c, stdout, "    --> ");

        log_info("/* %s – reset */", __func__);
        ASSERT_OK(config_parse_log_extra_fields(/* unit= */ NULL, "fake", 1, "section", 1,
                                                "LValue", /* ltype= */ 0, "",
                                                &c, u));
        ASSERT_EQ(c.n_log_extra_fields, 0U);

        exec_context_free_log_extra_fields(&c);

        log_info("/* %s – bye */", __func__);
}

TEST(install_printf, .sd_booted = true) {
        char    name[] = "name.service",
                path[] = "/run/systemd/system/name.service";
        InstallInfo i = { .name = name, .path = path, };
        InstallInfo i2 = { .name= name, .path = path, };
        char    name3[] = "name@inst.service",
                path3[] = "/run/systemd/system/name.service";
        InstallInfo i3 = { .name = name3, .path = path3, };
        InstallInfo i4 = { .name = name3, .path = path3, };

        _cleanup_free_ char *mid = NULL, *bid = NULL, *host = NULL, *gid = NULL, *group = NULL, *uid = NULL, *user = NULL;

        if (sd_id128_get_machine(/* ret= */ NULL) >= 0) {
                ASSERT_OK(specifier_machine_id('m', /* data= */ NULL, /* root= */ NULL, /* userdata= */ NULL, &mid));
                ASSERT_NOT_NULL(mid);
        }
        if (sd_booted() > 0) {
                ASSERT_OK(specifier_boot_id('b', /* data= */ NULL, /* root= */ NULL, /* userdata= */ NULL, &bid));
                ASSERT_NOT_NULL(bid);
        }
        ASSERT_NOT_NULL(host = gethostname_malloc());
        ASSERT_NOT_NULL(group = gid_to_name(getgid()));
        ASSERT_OK(asprintf(&gid, UID_FMT, getgid()));
        ASSERT_NOT_NULL(user = uid_to_name(getuid()));
        ASSERT_OK(asprintf(&uid, UID_FMT, getuid()));

#define expect(scope, src, pattern, result)                             \
        do {                                                            \
                _cleanup_free_ char *t = NULL,                          \
                        *d1 = ASSERT_PTR(strdup(i.name)),               \
                        *d2 = ASSERT_PTR(strdup(i.path));               \
                int r = install_name_printf(scope, &src, pattern, &t);  \
                if (result)                                             \
                        ASSERT_OK(r);                                   \
                else                                                    \
                        ASSERT_FAIL(r);                                 \
                memzero(i.name, strlen(i.name));                        \
                memzero(i.path, strlen(i.path));                        \
                if (result) {                                           \
                        printf("%s\n", t);                              \
                        ASSERT_STREQ(t, result);                        \
                } else                                                  \
                        ASSERT_NULL(t);                                 \
                strcpy(i.name, d1);                                     \
                strcpy(i.path, d2);                                     \
        } while (false)

        expect(RUNTIME_SCOPE_SYSTEM, i, "%n", "name.service");
        expect(RUNTIME_SCOPE_SYSTEM, i, "%N", "name");
        expect(RUNTIME_SCOPE_SYSTEM, i, "%p", "name");
        expect(RUNTIME_SCOPE_SYSTEM, i, "%i", "");
        expect(RUNTIME_SCOPE_SYSTEM, i, "%j", "name");
        expect(RUNTIME_SCOPE_SYSTEM, i, "%g", "root");
        expect(RUNTIME_SCOPE_SYSTEM, i, "%G", "0");
        expect(RUNTIME_SCOPE_SYSTEM, i, "%u", "root");
        expect(RUNTIME_SCOPE_SYSTEM, i, "%U", "0");

        expect(RUNTIME_SCOPE_SYSTEM, i, "%m", mid);
        expect(RUNTIME_SCOPE_SYSTEM, i, "%b", bid);
        expect(RUNTIME_SCOPE_SYSTEM, i, "%H", host);

        expect(RUNTIME_SCOPE_SYSTEM, i2, "%g", "root");
        expect(RUNTIME_SCOPE_SYSTEM, i2, "%G", "0");
        expect(RUNTIME_SCOPE_SYSTEM, i2, "%u", "root");
        expect(RUNTIME_SCOPE_SYSTEM, i2, "%U", "0");

        expect(RUNTIME_SCOPE_USER, i2, "%g", group);
        expect(RUNTIME_SCOPE_USER, i2, "%G", gid);
        expect(RUNTIME_SCOPE_USER, i2, "%u", user);
        expect(RUNTIME_SCOPE_USER, i2, "%U", uid);

        /* gcc-12.0.1-0.9.fc36.x86_64 insist that streq(…, NULL) is called,
         * even though the call is inside of a conditional where the pointer is checked. :( */
        DISABLE_WARNING_NONNULL;
        expect(RUNTIME_SCOPE_GLOBAL, i2, "%g", NULL);
        expect(RUNTIME_SCOPE_GLOBAL, i2, "%G", NULL);
        expect(RUNTIME_SCOPE_GLOBAL, i2, "%u", NULL);
        expect(RUNTIME_SCOPE_GLOBAL, i2, "%U", NULL);
        REENABLE_WARNING;

        expect(RUNTIME_SCOPE_SYSTEM, i3, "%n", "name@inst.service");
        expect(RUNTIME_SCOPE_SYSTEM, i3, "%N", "name@inst");
        expect(RUNTIME_SCOPE_SYSTEM, i3, "%p", "name");
        expect(RUNTIME_SCOPE_USER, i3, "%g", group);
        expect(RUNTIME_SCOPE_USER, i3, "%G", gid);
        expect(RUNTIME_SCOPE_USER, i3, "%u", user);
        expect(RUNTIME_SCOPE_USER, i3, "%U", uid);

        expect(RUNTIME_SCOPE_SYSTEM, i3, "%m", mid);
        expect(RUNTIME_SCOPE_SYSTEM, i3, "%b", bid);
        expect(RUNTIME_SCOPE_SYSTEM, i3, "%H", host);

        expect(RUNTIME_SCOPE_USER, i4, "%g", group);
        expect(RUNTIME_SCOPE_USER, i4, "%G", gid);
        expect(RUNTIME_SCOPE_USER, i4, "%u", user);
        expect(RUNTIME_SCOPE_USER, i4, "%U", uid);
}

static uint64_t make_cap(int cap) {
        return ((uint64_t) 1ULL << (uint64_t) cap);
}

TEST(config_parse_capability_set) {
        /* int config_parse_capability_set(
                 const char *unit,
                 const char *filename,
                 unsigned line,
                 const char *section,
                 unsigned section_line,
                 const char *lvalue,
                 int ltype,
                 const char *rvalue,
                 void *data,
                 void *userdata) */

        uint64_t capability_bounding_set = 0;

        ASSERT_OK(config_parse_capability_set(/* unit= */ NULL, "fake", 1, "section", 1,
                                              "CapabilityBoundingSet", /* ltype= */ 0, "CAP_NET_RAW",
                                              &capability_bounding_set, /* userdata= */ NULL));
        ASSERT_EQ(capability_bounding_set, make_cap(CAP_NET_RAW));

        ASSERT_OK(config_parse_capability_set(/* unit= */ NULL, "fake", 1, "section", 1,
                                              "CapabilityBoundingSet", /* ltype= */ 0, "CAP_NET_ADMIN",
                                              &capability_bounding_set, /* userdata= */ NULL));
        ASSERT_EQ(capability_bounding_set, make_cap(CAP_NET_RAW) | make_cap(CAP_NET_ADMIN));

        ASSERT_OK(config_parse_capability_set(/* unit= */ NULL, "fake", 1, "section", 1,
                                              "CapabilityBoundingSet", /* ltype= */ 0, "~CAP_NET_ADMIN",
                                              &capability_bounding_set, /* userdata= */ NULL));
        ASSERT_EQ(capability_bounding_set, make_cap(CAP_NET_RAW));

        ASSERT_OK(config_parse_capability_set(/* unit= */ NULL, "fake", 1, "section", 1,
                                              "CapabilityBoundingSet", /* ltype= */ 0, "",
                                              &capability_bounding_set, /* userdata= */ NULL));
        ASSERT_EQ(capability_bounding_set, UINT64_C(0));

        ASSERT_OK(config_parse_capability_set(/* unit= */ NULL, "fake", 1, "section", 1,
                                              "CapabilityBoundingSet", /* ltype= */ 0, "~",
                                              &capability_bounding_set, /* userdata= */ NULL));
        ASSERT_TRUE(cap_test_all(capability_bounding_set));

        capability_bounding_set = 0;
        ASSERT_OK(config_parse_capability_set(/* unit= */ NULL, "fake", 1, "section", 1,
                                              "CapabilityBoundingSet", /* ltype= */ 0, "  'CAP_NET_RAW' WAT_CAP??? CAP_NET_ADMIN CAP'_trailing_garbage",
                                              &capability_bounding_set, /* userdata= */ NULL));
        ASSERT_EQ(capability_bounding_set, make_cap(CAP_NET_RAW) | make_cap(CAP_NET_ADMIN));
}

static void check_io_uring_filter(ExecContext *c, const char *rvalue, bool allow_list, const char *expected) {
        _cleanup_strv_free_ char **l = NULL;
        _cleanup_free_ char *joined = NULL;

        ASSERT_OK(config_parse_io_uring_filter(/* unit= */ NULL, "fake", 1, "section", 1,
                                               "IOUringFilter", /* ltype= */ 0, rvalue,
                                               c, /* userdata= */ NULL));

        ASSERT_EQ((bool) c->io_uring_filter_allow_list, allow_list);
        l = ASSERT_NOT_NULL(exec_context_get_io_uring_filter(c));
        joined = ASSERT_NOT_NULL(strv_join(l, " "));
        ASSERT_STREQ(joined, expected);
}

TEST(config_parse_io_uring_filter) {
        ExecContext c = {};

        check_io_uring_filter(&c, "read write", /* allow_list= */ true, "read write");
        check_io_uring_filter(&c, "socket,nop", /* allow_list= */ true, "nop read socket write");
        check_io_uring_filter(&c, "~write", /* allow_list= */ true, "nop read socket");
        check_io_uring_filter(&c, "foobar openat", /* allow_list= */ true, "nop openat read socket");
        check_io_uring_filter(&c, "", /* allow_list= */ false, "");

        check_io_uring_filter(&c, "~uring_cmd socket", /* allow_list= */ false, "socket uring_cmd");
        check_io_uring_filter(&c, "socket", /* allow_list= */ false, "uring_cmd");
        check_io_uring_filter(&c, "~send_zc", /* allow_list= */ false, "send_zc uring_cmd");

        c.io_uring_filter = set_free(c.io_uring_filter);
}

#if HAVE_SECCOMP
static void test_transient_syscall_filter_one(Manager *m, bool allow_list, char **syscalls) {
        _cleanup_(exec_context_done) ExecContext c = {}, parsed = {};
        _cleanup_free_ char *text = NULL;
        _cleanup_(unit_freep) Unit *u = NULL;
        size_t size = 0;
        void *id, *num;
        FILE *f;

        ASSERT_OK(unit_new_for_name(m, sizeof(Service), "foobar.service", &u));
        u->last_section_private = 1;
        ASSERT_NOT_NULL(f = open_memstream_unlocked(&text, &size));
        u->transient_file = f;

        ASSERT_OK(exec_context_apply_syscall_filter(
                                  u, &c, allow_list, syscalls, UNIT_RUNTIME|UNIT_PRIVATE,
                                  /* reterr_entry= */ NULL));
        ASSERT_OK_ERRNO(fflush(f));

        /* What the fragment parser reads back has to be what was applied. */
        char *value = ASSERT_NOT_NULL(startswith(text, "SystemCallFilter="));
        delete_trailing_chars(value, "\n");
        ASSERT_OK(config_parse_syscall_filter("foobar.service", "fake", 1, "Service", 1, "SystemCallFilter",
                                              /* ltype= */ 0, value, &parsed, u));

        ASSERT_EQ((bool) c.syscall_allow_list, allow_list);
        ASSERT_EQ((bool) parsed.syscall_allow_list, allow_list);
        ASSERT_FALSE(hashmap_isempty(c.syscall_filter));
        ASSERT_EQ(hashmap_size(parsed.syscall_filter), hashmap_size(c.syscall_filter));
        HASHMAP_FOREACH_KEY(num, id, c.syscall_filter) {
                ASSERT_TRUE(hashmap_contains(parsed.syscall_filter, id));
                ASSERT_PTR_EQ(hashmap_get(parsed.syscall_filter, id), num);
        }
}

TEST(transient_syscall_filter) {
        _cleanup_(exec_context_done) ExecContext c = {};
        _cleanup_(manager_freep) Manager *m = NULL;
        _cleanup_free_ char *text = NULL;
        _cleanup_(unit_freep) Unit *u = NULL;
        const char *bad;
        size_t size = 0;
        FILE *f;
        int r;

        r = manager_new(RUNTIME_SCOPE_USER, MANAGER_TEST_RUN_MINIMAL, &m);
        if (manager_errno_skip_test(r))
                return (void) log_notice_errno(r, "Skipping test: manager_new: %m");

        ASSERT_OK(r);
        ASSERT_OK(manager_startup(m, /* serialization= */ NULL, /* fds= */ NULL, /* named_listen_fds= */ NULL, /* root= */ NULL));

        ASSERT_OK(unit_new_for_name(m, sizeof(Service), "foobar.service", &u));

        /* The unit file parser would read these back as something else. */
        FOREACH_STRING(s,
                       "~vhangup", "vhangup sethostname", "vhangup,sethostname", "vhangup\\",
                       "vhangup\nsethostname") {
                bad = NULL;
                ASSERT_ERROR(exec_context_apply_syscall_filter(
                                             u, &c, /* allow_list= */ false, STRV_MAKE("uname", s),
                                             /* flags= */ 0, &bad), EINVAL);
                ASSERT_STREQ(bad, s);
        }

        /* An errno makes no sense on an allow list entry. */
        bad = NULL;
        ASSERT_ERROR(exec_context_apply_syscall_filter(
                                     u, &c, /* allow_list= */ true, STRV_MAKE("vhangup:EPERM"),
                                     /* flags= */ 0, &bad), EINVAL);
        ASSERT_STREQ(bad, "vhangup:EPERM");

        /* An empty list resets the filter, whatever the kind of the list. */
        u->last_section_private = 1;
        ASSERT_NOT_NULL(f = open_memstream_unlocked(&text, &size));
        u->transient_file = f;

        ASSERT_OK(exec_context_apply_syscall_filter(
                                  u, &c, /* allow_list= */ true, STRV_MAKE("@system-service"),
                                  UNIT_RUNTIME|UNIT_PRIVATE, /* reterr_entry= */ NULL));
        ASSERT_NOT_NULL(c.syscall_filter);
        ASSERT_TRUE(c.syscall_allow_list);
        ASSERT_OK(exec_context_apply_syscall_filter(
                                  u, &c, /* allow_list= */ true, /* syscalls= */ NULL,
                                  UNIT_RUNTIME|UNIT_PRIVATE, /* reterr_entry= */ NULL));
        ASSERT_NULL(c.syscall_filter);
        ASSERT_FALSE(c.syscall_allow_list);
        ASSERT_OK_ERRNO(fflush(f));
        ASSERT_STREQ(text, "SystemCallFilter=@system-service\nSystemCallFilter=\n");

        u = unit_free(u);

        if (dlopen_libseccomp(LOG_DEBUG) < 0)
                return (void) log_tests_skipped("libseccomp is not available");

        test_transient_syscall_filter_one(
                        m, /* allow_list= */ false, STRV_MAKE("vhangup", "sethostname:EPERM", "@clock:42"));
        test_transient_syscall_filter_one(
                        m, /* allow_list= */ true, STRV_MAKE("@system-service", "vhangup"));
}
#endif

TEST(config_parse_rlimit) {
        struct rlimit * rl[_RLIMIT_MAX] = {};

        ASSERT_OK(config_parse_rlimit(/* unit= */ NULL, "fake", 1, "section", 1, "LimitNOFILE", RLIMIT_NOFILE, "55", rl, /* userdata= */ NULL));
        ASSERT_NOT_NULL(rl[RLIMIT_NOFILE]);
        ASSERT_EQ(rl[RLIMIT_NOFILE]->rlim_cur, 55U);
        ASSERT_EQ(rl[RLIMIT_NOFILE]->rlim_cur, rl[RLIMIT_NOFILE]->rlim_max);

        ASSERT_OK(config_parse_rlimit(/* unit= */ NULL, "fake", 1, "section", 1, "LimitNOFILE", RLIMIT_NOFILE, "55:66", rl, /* userdata= */ NULL));
        ASSERT_NOT_NULL(rl[RLIMIT_NOFILE]);
        ASSERT_EQ(rl[RLIMIT_NOFILE]->rlim_cur, 55U);
        ASSERT_EQ(rl[RLIMIT_NOFILE]->rlim_max, 66U);

        ASSERT_OK(config_parse_rlimit(/* unit= */ NULL, "fake", 1, "section", 1, "LimitNOFILE", RLIMIT_NOFILE, "infinity", rl, /* userdata= */ NULL));
        ASSERT_NOT_NULL(rl[RLIMIT_NOFILE]);
        ASSERT_EQ(rl[RLIMIT_NOFILE]->rlim_cur, RLIM_INFINITY);
        ASSERT_EQ(rl[RLIMIT_NOFILE]->rlim_cur, rl[RLIMIT_NOFILE]->rlim_max);

        ASSERT_OK(config_parse_rlimit(/* unit= */ NULL, "fake", 1, "section", 1, "LimitNOFILE", RLIMIT_NOFILE, "infinity:infinity", rl, /* userdata= */ NULL));
        ASSERT_NOT_NULL(rl[RLIMIT_NOFILE]);
        ASSERT_EQ(rl[RLIMIT_NOFILE]->rlim_cur, RLIM_INFINITY);
        ASSERT_EQ(rl[RLIMIT_NOFILE]->rlim_cur, rl[RLIMIT_NOFILE]->rlim_max);

        rl[RLIMIT_NOFILE]->rlim_cur = 10;
        rl[RLIMIT_NOFILE]->rlim_max = 20;

        /* Invalid values don't change rl */
        ASSERT_OK(config_parse_rlimit(/* unit= */ NULL, "fake", 1, "section", 1, "LimitNOFILE", RLIMIT_NOFILE, "10:20:30", rl, /* userdata= */ NULL));
        ASSERT_NOT_NULL(rl[RLIMIT_NOFILE]);
        ASSERT_EQ(rl[RLIMIT_NOFILE]->rlim_cur, 10U);
        ASSERT_EQ(rl[RLIMIT_NOFILE]->rlim_max, 20U);

        ASSERT_OK(config_parse_rlimit(/* unit= */ NULL, "fake", 1, "section", 1, "LimitNOFILE", RLIMIT_NOFILE, "wat:wat", rl, /* userdata= */ NULL));
        ASSERT_NOT_NULL(rl[RLIMIT_NOFILE]);
        ASSERT_EQ(rl[RLIMIT_NOFILE]->rlim_cur, 10U);
        ASSERT_EQ(rl[RLIMIT_NOFILE]->rlim_max, 20U);

        ASSERT_OK(config_parse_rlimit(/* unit= */ NULL, "fake", 1, "section", 1, "LimitNOFILE", RLIMIT_NOFILE, "66:wat", rl, /* userdata= */ NULL));
        ASSERT_NOT_NULL(rl[RLIMIT_NOFILE]);
        ASSERT_EQ(rl[RLIMIT_NOFILE]->rlim_cur, 10U);
        ASSERT_EQ(rl[RLIMIT_NOFILE]->rlim_max, 20U);

        ASSERT_OK(config_parse_rlimit(/* unit= */ NULL, "fake", 1, "section", 1, "LimitNOFILE", RLIMIT_NOFILE, "200:100", rl, /* userdata= */ NULL));
        ASSERT_NOT_NULL(rl[RLIMIT_NOFILE]);
        ASSERT_EQ(rl[RLIMIT_NOFILE]->rlim_cur, 10U);
        ASSERT_EQ(rl[RLIMIT_NOFILE]->rlim_max, 20U);

        rl[RLIMIT_NOFILE] = mfree(rl[RLIMIT_NOFILE]);

        ASSERT_OK(config_parse_rlimit(/* unit= */ NULL, "fake", 1, "section", 1, "LimitCPU", RLIMIT_CPU, "56", rl, /* userdata= */ NULL));
        ASSERT_NOT_NULL(rl[RLIMIT_CPU]);
        ASSERT_EQ(rl[RLIMIT_CPU]->rlim_cur, 56U);
        ASSERT_EQ(rl[RLIMIT_CPU]->rlim_cur, rl[RLIMIT_CPU]->rlim_max);

        ASSERT_OK(config_parse_rlimit(/* unit= */ NULL, "fake", 1, "section", 1, "LimitCPU", RLIMIT_CPU, "57s", rl, /* userdata= */ NULL));
        ASSERT_NOT_NULL(rl[RLIMIT_CPU]);
        ASSERT_EQ(rl[RLIMIT_CPU]->rlim_cur, 57U);
        ASSERT_EQ(rl[RLIMIT_CPU]->rlim_cur, rl[RLIMIT_CPU]->rlim_max);

        ASSERT_OK(config_parse_rlimit(/* unit= */ NULL, "fake", 1, "section", 1, "LimitCPU", RLIMIT_CPU, "40s:1m", rl, /* userdata= */ NULL));
        ASSERT_NOT_NULL(rl[RLIMIT_CPU]);
        ASSERT_EQ(rl[RLIMIT_CPU]->rlim_cur, 40U);
        ASSERT_EQ(rl[RLIMIT_CPU]->rlim_max, 60U);

        ASSERT_OK(config_parse_rlimit(/* unit= */ NULL, "fake", 1, "section", 1, "LimitCPU", RLIMIT_CPU, "infinity", rl, /* userdata= */ NULL));
        ASSERT_NOT_NULL(rl[RLIMIT_CPU]);
        ASSERT_EQ(rl[RLIMIT_CPU]->rlim_cur, RLIM_INFINITY);
        ASSERT_EQ(rl[RLIMIT_CPU]->rlim_cur, rl[RLIMIT_CPU]->rlim_max);

        ASSERT_OK(config_parse_rlimit(/* unit= */ NULL, "fake", 1, "section", 1, "LimitCPU", RLIMIT_CPU, "1234ms", rl, /* userdata= */ NULL));
        ASSERT_NOT_NULL(rl[RLIMIT_CPU]);
        ASSERT_EQ(rl[RLIMIT_CPU]->rlim_cur, 2U);
        ASSERT_EQ(rl[RLIMIT_CPU]->rlim_cur, rl[RLIMIT_CPU]->rlim_max);

        rl[RLIMIT_CPU] = mfree(rl[RLIMIT_CPU]);

        ASSERT_OK(config_parse_rlimit(/* unit= */ NULL, "fake", 1, "section", 1, "LimitRTTIME", RLIMIT_RTTIME, "58", rl, /* userdata= */ NULL));
        ASSERT_NOT_NULL(rl[RLIMIT_RTTIME]);
        ASSERT_EQ(rl[RLIMIT_RTTIME]->rlim_cur, 58U);
        ASSERT_EQ(rl[RLIMIT_RTTIME]->rlim_cur, rl[RLIMIT_RTTIME]->rlim_max);

        ASSERT_OK(config_parse_rlimit(/* unit= */ NULL, "fake", 1, "section", 1, "LimitRTTIME", RLIMIT_RTTIME, "58:60", rl, /* userdata= */ NULL));
        ASSERT_NOT_NULL(rl[RLIMIT_RTTIME]);
        ASSERT_EQ(rl[RLIMIT_RTTIME]->rlim_cur, 58U);
        ASSERT_EQ(rl[RLIMIT_RTTIME]->rlim_max, 60U);

        ASSERT_OK(config_parse_rlimit(/* unit= */ NULL, "fake", 1, "section", 1, "LimitRTTIME", RLIMIT_RTTIME, "59s", rl, /* userdata= */ NULL));
        ASSERT_NOT_NULL(rl[RLIMIT_RTTIME]);
        ASSERT_EQ(rl[RLIMIT_RTTIME]->rlim_cur, 59 * USEC_PER_SEC);
        ASSERT_EQ(rl[RLIMIT_RTTIME]->rlim_cur, rl[RLIMIT_RTTIME]->rlim_max);

        ASSERT_OK(config_parse_rlimit(/* unit= */ NULL, "fake", 1, "section", 1, "LimitRTTIME", RLIMIT_RTTIME, "59s:123s", rl, /* userdata= */ NULL));
        ASSERT_NOT_NULL(rl[RLIMIT_RTTIME]);
        ASSERT_EQ(rl[RLIMIT_RTTIME]->rlim_cur, 59 * USEC_PER_SEC);
        ASSERT_EQ(rl[RLIMIT_RTTIME]->rlim_max, 123 * USEC_PER_SEC);

        ASSERT_OK(config_parse_rlimit(/* unit= */ NULL, "fake", 1, "section", 1, "LimitRTTIME", RLIMIT_RTTIME, "infinity", rl, /* userdata= */ NULL));
        ASSERT_NOT_NULL(rl[RLIMIT_RTTIME]);
        ASSERT_EQ(rl[RLIMIT_RTTIME]->rlim_cur, RLIM_INFINITY);
        ASSERT_EQ(rl[RLIMIT_RTTIME]->rlim_cur, rl[RLIMIT_RTTIME]->rlim_max);

        ASSERT_OK(config_parse_rlimit(/* unit= */ NULL, "fake", 1, "section", 1, "LimitRTTIME", RLIMIT_RTTIME, "infinity:infinity", rl, /* userdata= */ NULL));
        ASSERT_NOT_NULL(rl[RLIMIT_RTTIME]);
        ASSERT_EQ(rl[RLIMIT_RTTIME]->rlim_cur, RLIM_INFINITY);
        ASSERT_EQ(rl[RLIMIT_RTTIME]->rlim_cur, rl[RLIMIT_RTTIME]->rlim_max);

        ASSERT_OK(config_parse_rlimit(/* unit= */ NULL, "fake", 1, "section", 1, "LimitRTTIME", RLIMIT_RTTIME, "2345ms", rl, /* userdata= */ NULL));
        ASSERT_NOT_NULL(rl[RLIMIT_RTTIME]);
        ASSERT_EQ(rl[RLIMIT_RTTIME]->rlim_cur, 2345 * USEC_PER_MSEC);
        ASSERT_EQ(rl[RLIMIT_RTTIME]->rlim_cur, rl[RLIMIT_RTTIME]->rlim_max);

        rl[RLIMIT_RTTIME] = mfree(rl[RLIMIT_RTTIME]);
}

TEST(config_parse_pass_environ) {
        /* int config_parse_pass_environ(
                 const char *unit,
                 const char *filename,
                 unsigned line,
                 const char *section,
                 unsigned section_line,
                 const char *lvalue,
                 int ltype,
                 const char *rvalue,
                 void *data,
                 void *userdata) */

        _cleanup_strv_free_ char **passenv = NULL;

        ASSERT_OK(config_parse_pass_environ(/* unit= */ NULL, "fake", 1, "section", 1,
                                            "PassEnvironment", /* ltype= */ 0, "A B",
                                            &passenv, /* userdata= */ NULL));
        ASSERT_EQ(strv_length(passenv), 2U);
        ASSERT_STREQ(passenv[0], "A");
        ASSERT_STREQ(passenv[1], "B");

        ASSERT_OK(config_parse_pass_environ(/* unit= */ NULL, "fake", 1, "section", 1,
                                            "PassEnvironment", /* ltype= */ 0, "",
                                            &passenv, /* userdata= */ NULL));
        ASSERT_TRUE(strv_isempty(passenv));

        ASSERT_OK(config_parse_pass_environ(/* unit= */ NULL, "fake", 1, "section", 1,
                                            "PassEnvironment", /* ltype= */ 0, "'invalid name' 'normal_name' A=1 'special_name$$' \\",
                                            &passenv, /* userdata= */ NULL));
        ASSERT_EQ(strv_length(passenv), 1U);
        ASSERT_STREQ(passenv[0], "normal_name");
}

TEST(config_parse_unit_env_file) {
        /* int config_parse_unit_env_file(
                 const char *unit,
                 const char *filename,
                 unsigned line,
                 const char *section,
                 unsigned section_line,
                 const char *lvalue,
                 int ltype,
                 const char *rvalue,
                 void *data,
                 void *userdata) */

        _cleanup_(manager_freep) Manager *m = NULL;
        Unit *u;
        _cleanup_strv_free_ char **files = NULL;
        int r;

        r = manager_new(RUNTIME_SCOPE_USER, MANAGER_TEST_RUN_MINIMAL, &m);
        if (manager_errno_skip_test(r))
                return (void) log_notice_errno(r, "Skipping test: manager_new: %m");

        ASSERT_OK(r);
        ASSERT_OK(manager_startup(m, /* serialization= */ NULL, /* fds= */ NULL, /* named_listen_fds= */ NULL, /* root= */ NULL));

        ASSERT_NOT_NULL(u = unit_new(m, sizeof(Service)));
        ASSERT_OK_ZERO(unit_add_name(u, "foobar.service"));

        ASSERT_OK_ZERO(config_parse_unit_env_file(u->id, "fake", 1, "section", 1,
                                                  "EnvironmentFile", /* ltype= */ 0, "not-absolute",
                                                  &files, u));
        ASSERT_TRUE(strv_isempty(files));

        ASSERT_OK_ZERO(config_parse_unit_env_file(u->id, "fake", 1, "section", 1,
                                                  "EnvironmentFile", /* ltype= */ 0, "/absolute1",
                                                  &files, u));
        ASSERT_EQ(strv_length(files), 1U);

        ASSERT_OK_ZERO(config_parse_unit_env_file(u->id, "fake", 1, "section", 1,
                                                  "EnvironmentFile", /* ltype= */ 0, "/absolute2",
                                                  &files, u));
        ASSERT_EQ(strv_length(files), 2U);
        ASSERT_STREQ(files[0], "/absolute1");
        ASSERT_STREQ(files[1], "/absolute2");

        ASSERT_OK_ZERO(config_parse_unit_env_file(u->id, "fake", 1, "section", 1,
                                                  "EnvironmentFile", /* ltype= */ 0, "",
                                                  &files, u));
        ASSERT_TRUE(strv_isempty(files));

        ASSERT_OK_ZERO(config_parse_unit_env_file(u->id, "fake", 1, "section", 1,
                                                  "EnvironmentFile", /* ltype= */ 0, "/path/%n.conf",
                                                  &files, u));
        ASSERT_EQ(strv_length(files), 1U);
        ASSERT_STREQ(files[0], "/path/foobar.service.conf");
}

TEST(unit_dump_config_items) {
        unit_dump_config_items(stdout);
}

TEST(config_parse_memory_limit) {
        /* int config_parse_memory_limit(
                const char *unit,
                const char *filename,
                unsigned line,
                const char *section,
                unsigned section_line,
                const char *lvalue,
                int ltype,
                const char *rvalue,
                void *data,
                void *userdata) */
        CGroupContext c;
        struct limit_test {
                const char *limit;
                const char *value;
                uint64_t *result;
                uint64_t expected;
        } limit_tests[]= {
                { "MemoryMin",  "",             &c.memory_min,  CGROUP_LIMIT_MIN },
                { "MemoryMin",  "0",            &c.memory_min,  CGROUP_LIMIT_MIN },
                { "MemoryMin",  "10",           &c.memory_min,  10 },
                { "MemoryMin",  "infinity",     &c.memory_min,  CGROUP_LIMIT_MAX },
                { "MemoryLow",  "",             &c.memory_low,  CGROUP_LIMIT_MIN },
                { "MemoryLow",  "0",            &c.memory_low,  CGROUP_LIMIT_MIN },
                { "MemoryLow",  "10",           &c.memory_low,  10 },
                { "MemoryLow",  "infinity",     &c.memory_low,  CGROUP_LIMIT_MAX },
                { "MemoryHigh", "",             &c.memory_high, CGROUP_LIMIT_MAX },
                { "MemoryHigh", "0",            &c.memory_high, CGROUP_LIMIT_DUMMY },
                { "MemoryHigh", "10",           &c.memory_high, 10 },
                { "MemoryHigh", "infinity",     &c.memory_high, CGROUP_LIMIT_MAX },
                { "MemoryMax",  "",             &c.memory_max,  CGROUP_LIMIT_MAX },
                { "MemoryMax",  "0",            &c.memory_max,  CGROUP_LIMIT_DUMMY },
                { "MemoryMax",  "10",           &c.memory_max,  10 },
                { "MemoryMax",  "infinity",     &c.memory_max,  CGROUP_LIMIT_MAX },
        };

        FOREACH_ELEMENT(test, limit_tests) {
                c.memory_min = CGROUP_LIMIT_DUMMY;
                c.memory_low = CGROUP_LIMIT_DUMMY;
                c.memory_high = CGROUP_LIMIT_DUMMY;
                c.memory_max = CGROUP_LIMIT_DUMMY;
                log_info("%s=%s\t%"PRIu64"==%"PRIu64,
                         test->limit, test->value,
                         *test->result, test->expected);
                ASSERT_OK(config_parse_memory_limit(/* unit= */ NULL, "fake", 1, "section", 1,
                                                    test->limit, 1,
                                                    test->value, &c, /* userdata= */ NULL));
                ASSERT_EQ(*test->result, test->expected);
        }
}

TEST(config_parse_device_allow) {
        _cleanup_(cgroup_context_done) CGroupContext c = {};
        _cleanup_(manager_freep) Manager *m = NULL;
        _cleanup_(unit_freep) Unit *u = NULL;
        CGroupDeviceAllow *a;
        int r;

        r = manager_new(RUNTIME_SCOPE_USER, MANAGER_TEST_RUN_MINIMAL, &m);
        if (manager_errno_skip_test(r))
                return (void) log_tests_skipped_errno(r, "manager_new() failed");

        ASSERT_OK(r);

        ASSERT_NOT_NULL(u = unit_new(m, sizeof(Service)));
        ASSERT_OK_ZERO(unit_add_name(u, "null.service"));

        ASSERT_OK_ZERO(config_parse_device_allow(u->id, "fake", 1, "Service", 1,
                                                 "DeviceAllow", /* ltype= */ 0, "/dev/%N rw",
                                                 &c, u));
        ASSERT_EQ(cgroup_device_allow_count(&c), 1U);
        ASSERT_NOT_NULL(a = c.device_allow);
        ASSERT_STREQ(a->path, "/dev/null");
        ASSERT_EQ(a->permissions, CGROUP_DEVICE_READ|CGROUP_DEVICE_WRITE);

        ASSERT_OK_ZERO(config_parse_device_allow(u->id, "fake", 2, "Service", 1,
                                                 "DeviceAllow", /* ltype= */ 0, "char-pts rwm",
                                                 &c, u));
        ASSERT_EQ(cgroup_device_allow_count(&c), 2U);
        ASSERT_NOT_NULL(a = c.device_allow);
        ASSERT_STREQ(a->path, "char-pts");
        ASSERT_EQ(a->permissions, CGROUP_DEVICE_READ|CGROUP_DEVICE_WRITE|CGROUP_DEVICE_MKNOD);

        ASSERT_OK_ZERO(config_parse_device_allow(u->id, "fake", 3, "Service", 1,
                                                 "DeviceAllow", /* ltype= */ 0, "%Q rw",
                                                 &c, u));
        ASSERT_EQ(cgroup_device_allow_count(&c), 2U);

        ASSERT_OK_ZERO(config_parse_device_allow(u->id, "fake", 4, "Service", 1,
                                                 "DeviceAllow", /* ltype= */ 0, "/dev/zero invalid",
                                                 &c, u));
        ASSERT_EQ(cgroup_device_allow_count(&c), 2U);

        ASSERT_OK_ZERO(config_parse_device_allow(u->id, "fake", 5, "Service", 1,
                                                 "DeviceAllow", /* ltype= */ 0, "/dev/zero",
                                                 &c, u));
        ASSERT_EQ(cgroup_device_allow_count(&c), 3U);
        ASSERT_NOT_NULL(a = c.device_allow);
        ASSERT_STREQ(a->path, "/dev/zero");
        ASSERT_EQ(a->permissions, _CGROUP_DEVICE_PERMISSIONS_ALL);

        ASSERT_OK_ZERO(config_parse_device_allow(u->id, "fake", 6, "Service", 1,
                                                 "DeviceAllow", /* ltype= */ 0, "",
                                                 &c, u));
        ASSERT_NULL(c.device_allow);
}

TEST(contains_instance_specifier_superset) {
        ASSERT_TRUE(contains_instance_specifier_superset("foobar@a%i"));
        ASSERT_TRUE(contains_instance_specifier_superset("foobar@%ia"));
        ASSERT_TRUE(contains_instance_specifier_superset("foobar@%n"));
        ASSERT_TRUE(contains_instance_specifier_superset("foobar@%n.service"));
        ASSERT_TRUE(contains_instance_specifier_superset("foobar@%N"));
        ASSERT_TRUE(contains_instance_specifier_superset("foobar@%N.service"));
        ASSERT_TRUE(contains_instance_specifier_superset("foobar@baz.%N.service"));
        ASSERT_TRUE(contains_instance_specifier_superset("@%N.service"));
        ASSERT_TRUE(contains_instance_specifier_superset("@%N"));
        ASSERT_TRUE(contains_instance_specifier_superset("@%a%N"));

        ASSERT_FALSE(contains_instance_specifier_superset("foobar@%i.service"));
        ASSERT_FALSE(contains_instance_specifier_superset("foobar%ia.service"));
        ASSERT_FALSE(contains_instance_specifier_superset("foobar@%%n.service"));
        ASSERT_FALSE(contains_instance_specifier_superset("foobar@baz.service"));
        ASSERT_FALSE(contains_instance_specifier_superset("%N.service"));
        ASSERT_FALSE(contains_instance_specifier_superset("%N"));
        ASSERT_FALSE(contains_instance_specifier_superset("@%aN"));
        ASSERT_FALSE(contains_instance_specifier_superset("@%a%b"));
}

TEST(unit_is_recursive_template_dependency) {
        _cleanup_(manager_freep) Manager *m = NULL;
        Unit *u;
        int r;

        r = manager_new(RUNTIME_SCOPE_USER, MANAGER_TEST_RUN_MINIMAL, &m);
        if (manager_errno_skip_test(r))
                return (void) log_notice_errno(r, "Skipping test: manager_new: %m");

        ASSERT_OK(r);
        ASSERT_OK(manager_startup(m, /* serialization= */ NULL, /* fds= */ NULL, /* named_listen_fds= */ NULL, /* root= */ NULL));

        ASSERT_NOT_NULL(u = unit_new(m, sizeof(Service)));
        ASSERT_OK_ZERO(unit_add_name(u, "foobar@1.service"));
        u->fragment_path = strdup("/foobar@.service");

        ASSERT_OK(hashmap_put_strdup(&m->unit_id_map, "foobar@foobar@123.service", "/foobar@.service"));
        ASSERT_OK(hashmap_put_strdup(&m->unit_id_map, "foobar@foobar@456.service", "/custom.service"));

        /* Test that %n, %N and any extension of %i specifiers in the instance are detected as recursive. */
        ASSERT_EQ(unit_is_likely_recursive_template_dependency(u, "foobar@foobar@123.service", "foobar@%N.service"), 1);
        ASSERT_EQ(unit_is_likely_recursive_template_dependency(u, "foobar@foobar@123.service", "foobar@%n.service"), 1);
        ASSERT_EQ(unit_is_likely_recursive_template_dependency(u, "foobar@foobar@123.service", "foobar@a%i.service"), 1);
        ASSERT_EQ(unit_is_likely_recursive_template_dependency(u, "foobar@foobar@123.service", "foobar@%ia.service"), 1);
        ASSERT_EQ(unit_is_likely_recursive_template_dependency(u, "foobar@foobar@123.service", "foobar@%x%n.service"), 1);
        /* Test that %i on its own is not detected as recursive. */
        ASSERT_EQ(unit_is_likely_recursive_template_dependency(u, "foobar@foobar@123.service", "foobar@%i.service"), 0);
        /* Test that a specifier other than %i, %n and %N is not detected as recursive. */
        ASSERT_EQ(unit_is_likely_recursive_template_dependency(u, "foobar@foobar@123.service", "foobar@%xn.service"), 0);
        /* Test that an expanded specifier is not detected as recursive. */
        ASSERT_EQ(unit_is_likely_recursive_template_dependency(u, "foobar@foobar@123.service", "foobar@foobar@123.service"), 0);
        /* Test that a dependency with a custom fragment path is not detected as recursive. */
        ASSERT_EQ(unit_is_likely_recursive_template_dependency(u, "foobar@foobar@456.service", "foobar@%n.service"), 0);
        /* Test that a dependency without a fragment path is not detected as recursive. */
        ASSERT_EQ(unit_is_likely_recursive_template_dependency(u, "foobar@foobar@789.service", "foobar@%n.service"), 0);
        /* Test that a dependency with a different prefix is not detected as recursive. */
        ASSERT_EQ(unit_is_likely_recursive_template_dependency(u, "quux@foobar@123.service", "quux@%n.service"), 0);
        /* Test that a dependency of a different type is not detected as recursive. */
        ASSERT_EQ(unit_is_likely_recursive_template_dependency(u, "foobar@foobar@123.mount", "foobar@%n.mount"), 0);
}

#define TEST_PATTERN(_regex, _allowed_patterns_count, _denied_patterns_count)   \
        {                                                                       \
                .regex = _regex,                                                \
                .allowed_patterns_count = _allowed_patterns_count,              \
                .denied_patterns_count = _denied_patterns_count                 \
        }

TEST(config_parse_log_filter_patterns) {
        ExecContext c = {};

        static const struct {
                const char *regex;
                size_t allowed_patterns_count;
                size_t denied_patterns_count;
        } regex_tests[] = {
                TEST_PATTERN("", 0, 0),
                TEST_PATTERN(".*", 1, 0),
                TEST_PATTERN("~.*", 1, 1),
                TEST_PATTERN("", 0, 0),
                TEST_PATTERN("~.*", 0, 1),
                TEST_PATTERN("[.*", 0, 1),              /* Invalid pattern. */
                TEST_PATTERN(".*gg.*", 1, 1),
                TEST_PATTERN("~.*", 1, 1),              /* Already in the patterns list. */
                TEST_PATTERN("[.*", 1, 1),              /* Invalid pattern. */
                TEST_PATTERN("\\x7ehello", 2, 1),
                TEST_PATTERN("", 0, 0),
                TEST_PATTERN("~foobar", 0, 1),
        };

        if (ERRNO_IS_NOT_SUPPORTED(dlopen_pcre2(LOG_DEBUG)))
                return (void) log_tests_skipped("PCRE2 support is not available");

        FOREACH_ELEMENT(test, regex_tests) {
                ASSERT_OK(config_parse_log_filter_patterns(/* unit= */ NULL, "fake", 1, "section", 1, "LogFilterPatterns", 1,
                                                           test->regex, &c, /* userdata= */ NULL));

                ASSERT_EQ(set_size(c.log_filter_allowed_patterns), test->allowed_patterns_count);
                ASSERT_EQ(set_size(c.log_filter_denied_patterns), test->denied_patterns_count);

                /* Ensure `~` is properly removed */
                const char *p;
                SET_FOREACH(p, c.log_filter_allowed_patterns)
                        ASSERT_TRUE(p && p[0] != '~');
                SET_FOREACH(p, c.log_filter_denied_patterns)
                        ASSERT_TRUE(p && p[0] != '~');
        }

        exec_context_done(&c);
}

TEST(config_parse_open_file) {
        _cleanup_(manager_freep) Manager *m = NULL;
        _cleanup_(unit_freep) Unit *u = NULL;
        _cleanup_(open_file_freep) OpenFile *of = NULL;
        int r;

        r = manager_new(RUNTIME_SCOPE_USER, MANAGER_TEST_RUN_MINIMAL, &m);
        if (manager_errno_skip_test(r))
                return (void) log_notice_errno(r, "Skipping test: manager_new: %m");

        ASSERT_OK(r);
        ASSERT_OK(manager_startup(m, /* serialization= */ NULL, /* fds= */ NULL, /* named_listen_fds= */ NULL, /* root= */ NULL));

        ASSERT_NOT_NULL(u = unit_new(m, sizeof(Service)));
        ASSERT_OK_ZERO(unit_add_name(u, "foobar.service"));

        ASSERT_OK(config_parse_open_file(/* unit= */ NULL, "fake", 1, "section", 1,
                                         "OpenFile", /* ltype= */ 0, "/proc/1/ns/mnt:host-mount-namespace:read-only",
                                         &of, u));
        ASSERT_NOT_NULL(of);
        ASSERT_STREQ(of->path, "/proc/1/ns/mnt");
        ASSERT_STREQ(of->fdname, "host-mount-namespace");
        ASSERT_EQ(of->flags, OPENFILE_READ_ONLY);

        of = open_file_free(of);
        ASSERT_OK(config_parse_open_file(/* unit= */ NULL, "fake", 1, "section", 1,
                                         "OpenFile", /* ltype= */ 0, "/proc/1/ns/mnt::read-only",
                                         &of, u));
        ASSERT_NOT_NULL(of);
        ASSERT_STREQ(of->path, "/proc/1/ns/mnt");
        ASSERT_STREQ(of->fdname, "mnt");
        ASSERT_EQ(of->flags, OPENFILE_READ_ONLY);

        ASSERT_OK(config_parse_open_file(/* unit= */ NULL, "fake", 1, "section", 1,
                                         "OpenFile", /* ltype= */ 0, "",
                                         &of, u));
        ASSERT_NULL(of);
}

TEST(config_parse_unsigned_or_infinity) {
        unsigned u;

        /* Both reset a finite value set earlier, e.g. by the unit file before its drop-ins. */
        FOREACH_STRING(rvalue, "infinity", "") {
                u = 3;
                ASSERT_OK(config_parse_unsigned_or_infinity(/* unit= */ NULL, "fake", 1, "section", 1,
                                                            "RestartMaxConsecutive", /* ltype= */ 0, rvalue,
                                                            &u, /* userdata= */ NULL));
                ASSERT_EQ(u, UINT_MAX);
        }
}

TEST(config_parse_service_refresh_on_reload) {
        ServiceRefreshOnReload flags;
        _cleanup_strv_free_ char **l = NULL;
        int r;

        r = service_refresh_on_reload_from_string_many("extensions", &flags);
        ASSERT_OK(r);
        ASSERT_EQ(flags, SERVICE_RELOAD_EXTENSIONS);
        ASSERT_OK(service_refresh_on_reload_to_strv(flags, &l));
        ASSERT_STRV_EQ_SET(l, "extensions");

        l = strv_free(l);

        r = service_refresh_on_reload_from_string_many("credentials extensions", &flags);
        ASSERT_OK(r);
        ASSERT_EQ(flags, SERVICE_RELOAD_EXTENSIONS|SERVICE_RELOAD_CREDENTIALS);
        ASSERT_OK(service_refresh_on_reload_to_strv(flags, &l));
        ASSERT_STRV_EQ_SET(l, "extensions", "credentials");

        ASSERT_ERROR(service_refresh_on_reload_from_string_many("hoge", &flags), EINVAL);

        _cleanup_(manager_freep) Manager *m = NULL;
        _cleanup_(unit_freep) Unit *u = NULL;

        r = manager_new(RUNTIME_SCOPE_USER, MANAGER_TEST_RUN_MINIMAL, &m);
        if (manager_errno_skip_test(r))
                return (void) log_notice_errno(r, "Skipping test: manager_new: %m");

        ASSERT_OK(r);
        ASSERT_OK(manager_startup(m, /* serialization= */ NULL, /* fds= */ NULL, /* named_listen_fds= */ NULL, /* root= */ NULL));

        ASSERT_NOT_NULL(u = unit_new(m, sizeof(Service)));
        ASSERT_OK_ZERO(unit_add_name(u, "foobar.service"));

        ASSERT_FALSE(SERVICE(u)->refresh_on_reload_set);

        ASSERT_OK(config_parse_service_refresh_on_reload(
                                /* unit= */ NULL, "fake", 1, "section", 1,
                                "RefreshOnReload", /* ltype= */ 0, "no",
                                /* data= */ NULL, u));
        ASSERT_TRUE(SERVICE(u)->refresh_on_reload_set);
        ASSERT_EQ(SERVICE(u)->refresh_on_reload_flags, 0);

        ASSERT_OK(config_parse_service_refresh_on_reload(
                                /* unit= */ NULL, "fake", 1, "section", 1,
                                "RefreshOnReload", /* ltype= */ 0, "yes",
                                /* data= */ NULL, u));
        ASSERT_TRUE(SERVICE(u)->refresh_on_reload_set);
        ASSERT_EQ(SERVICE(u)->refresh_on_reload_flags, _SERVICE_REFRESH_ON_RELOAD_ALL);

        ASSERT_OK(config_parse_service_refresh_on_reload(
                                /* unit= */ NULL, "fake", 1, "section", 1,
                                "RefreshOnReload", /* ltype= */ 0, "~extensions",
                                /* data= */ NULL, u));
        ASSERT_TRUE(SERVICE(u)->refresh_on_reload_set);
        ASSERT_EQ(SERVICE(u)->refresh_on_reload_flags, _SERVICE_REFRESH_ON_RELOAD_ALL & ~SERVICE_RELOAD_EXTENSIONS);

        ASSERT_OK(config_parse_service_refresh_on_reload(
                                /* unit= */ NULL, "fake", 1, "section", 1,
                                "RefreshOnReload", /* ltype= */ 0, "~extensions credentials",
                                /* data= */ NULL, u));
        ASSERT_TRUE(SERVICE(u)->refresh_on_reload_set);
        ASSERT_EQ(SERVICE(u)->refresh_on_reload_flags, 0);

        ASSERT_OK(config_parse_service_refresh_on_reload(
                                /* unit= */ NULL, "fake", 1, "section", 1,
                                "RefreshOnReload", /* ltype= */ 0, "",
                                /* data= */ NULL, u));
        ASSERT_FALSE(SERVICE(u)->refresh_on_reload_set);

        ASSERT_OK(config_parse_service_refresh_on_reload(
                                /* unit= */ NULL, "fake", 1, "section", 1,
                                "RefreshOnReload", /* ltype= */ 0, "~extensions",
                                /* data= */ NULL, u));
        ASSERT_TRUE(SERVICE(u)->refresh_on_reload_set);
        ASSERT_EQ(SERVICE(u)->refresh_on_reload_flags, SERVICE_REFRESH_ON_RELOAD_DEFAULT & ~SERVICE_RELOAD_EXTENSIONS);
}

TEST(config_parse_unit_description) {
        _cleanup_(manager_freep) Manager *m = NULL;
        _cleanup_(unit_freep) Unit *u = NULL;
        int r;

        r = manager_new(RUNTIME_SCOPE_USER, MANAGER_TEST_RUN_MINIMAL, &m);
        if (manager_errno_skip_test(r))
                return (void) log_notice_errno(r, "Skipping test: manager_new: %m");

        ASSERT_OK(r);
        ASSERT_OK(manager_startup(m, /* serialization= */ NULL, /* fds= */ NULL, /* named_listen_fds= */ NULL, /* root= */ NULL));

        ASSERT_NOT_NULL(u = unit_new(m, sizeof(Service)));
        ASSERT_OK_ZERO(unit_add_name(u, "foobar.service"));

        ASSERT_OK(config_parse_unit_description(
                                /* unit= */ NULL, "fake", 1, "section", 1,
                                "Description", /* ltype= */ 0, "\"Foo\" \\Bar\\ – ünïcödé",
                                /* data= */ NULL, u));
        ASSERT_STREQ(u->description, "\"Foo\" \\Bar\\ – ünïcödé");

        ASSERT_OK(config_parse_unit_description(
                                /* unit= */ NULL, "fake", 1, "section", 1,
                                "Description", /* ltype= */ 0, "Unit %n",
                                /* data= */ NULL, u));
        ASSERT_STREQ(u->description, "Unit foobar.service");

        /* Invalid values are ignored, and the old description is kept */
        FOREACH_STRING(s, "foo\tbar", "foo\x1b[0m", "\xff")
                ASSERT_OK(config_parse_unit_description(
                                        /* unit= */ NULL, "fake", 1, "section", 1,
                                        "Description", /* ltype= */ 0, s,
                                        /* data= */ NULL, u));
        ASSERT_STREQ(u->description, "Unit foobar.service");

        /* The empty string resets the description */
        ASSERT_OK(config_parse_unit_description(
                                /* unit= */ NULL, "fake", 1, "section", 1,
                                "Description", /* ltype= */ 0, "",
                                /* data= */ NULL, u));
        ASSERT_NULL(u->description);

        /* Descriptions derived from arbitrary strings (such as mount points) are escaped */
        ASSERT_OK(unit_set_description_escaped(u, "/mnt/a\tb\nc\x1b\xff/ü"));
        ASSERT_STREQ(u->description, "/mnt/a\\x09b\\x0ac\\x1b\xef\xbf\xbd/ü");
        ASSERT_TRUE(unit_description_is_valid(u->description));

        ASSERT_OK(unit_set_description_escaped(u, "/foo\\bar"));
        ASSERT_STREQ(u->description, "/foo\\bar");
}

static int intro(void) {
        if (enter_cgroup_subroot(/* ret_cgroup= */ NULL) == -ENOMEDIUM)
                return log_tests_skipped("cgroupfs not available");

        ASSERT_NOT_NULL(runtime_dir = setup_fake_runtime_dir());
        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_INFO, intro);
