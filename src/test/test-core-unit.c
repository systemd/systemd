/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "alloc-util.h"
#include "escape.h"
#include "fd-util.h"
#include "fdset.h"
#include "fileio.h"
#include "manager.h"
#include "rm-rf.h"
#include "serialize.h"
#include "service.h"
#include "strv.h"
#include "tests.h"
#include "time-util.h"
#include "timer.h"
#include "unit-serialize.h"
#include "unit.h"

static void test_unit_escape_setting_one(
                const char *s,
                const char *expected_exec_env,
                const char *expected_exec,
                const char *expected_c) {

        _cleanup_free_ char *a = NULL, *b = NULL, *c = NULL, *d = NULL,
                *s_esc = NULL, *a_esc = NULL, *b_esc = NULL, *c_esc = NULL, *d_esc = NULL;
        const char *t;

        if (!expected_exec_env)
                expected_exec_env = s;
        if (!expected_exec)
                expected_exec = expected_exec_env;
        if (!expected_c)
                expected_c = expected_exec;
        ASSERT_NOT_NULL(s_esc = cescape(s));

        ASSERT_NOT_NULL(t = unit_escape_setting(s, /* flags= */ 0, &a));
        ASSERT_NOT_NULL(a_esc = cescape(t));
        log_debug("%s: [%s] → [%s]", __func__, s_esc, a_esc);
        ASSERT_NULL(a);
        ASSERT_PTR_EQ(t, s);

        ASSERT_NOT_NULL(t = unit_escape_setting(s, UNIT_ESCAPE_EXEC_SYNTAX_ENV, &b));
        ASSERT_NOT_NULL(b_esc = cescape(t));
        log_debug("%s: [%s] → [%s]", __func__, s_esc, b_esc);
        ASSERT_TRUE(b == NULL || streq(b, t));
        ASSERT_STREQ(t, expected_exec_env);

        ASSERT_NOT_NULL(t = unit_escape_setting(s, UNIT_ESCAPE_EXEC_SYNTAX, &c));
        ASSERT_NOT_NULL(c_esc = cescape(t));
        log_debug("%s: [%s] → [%s]", __func__, s_esc, c_esc);
        ASSERT_TRUE(c == NULL || streq(c, t));
        ASSERT_STREQ(t, expected_exec);

        ASSERT_NOT_NULL(t = unit_escape_setting(s, UNIT_ESCAPE_C, &d));
        ASSERT_NOT_NULL(d_esc = cescape(t));
        log_debug("%s: [%s] → [%s]", __func__, s_esc, d_esc);
        ASSERT_TRUE(d == NULL || streq(d, t));
        ASSERT_STREQ(t, expected_c);
}

TEST(unit_escape_setting) {
        test_unit_escape_setting_one("/sbin/sbash", /* expected_exec_env= */ NULL, /* expected_exec= */ NULL, /* expected_c= */ NULL);
        test_unit_escape_setting_one("$", "$$", "$", "$");
        test_unit_escape_setting_one("$$", "$$$$", "$$", "$$");
        test_unit_escape_setting_one("'", "'", /* expected_exec= */ NULL, "\\'");
        test_unit_escape_setting_one("\"", "\\\"", /* expected_exec= */ NULL, /* expected_c= */ NULL);
        test_unit_escape_setting_one("\t", "\\t", /* expected_exec= */ NULL, /* expected_c= */ NULL);
        test_unit_escape_setting_one(" ", /* expected_exec_env= */ NULL, /* expected_exec= */ NULL, /* expected_c= */ NULL);
        test_unit_escape_setting_one("$;'\"\t\n", "$$;'\\\"\\t\\n", "$;'\\\"\\t\\n", "$;\\'\\\"\\t\\n");
}

static void test_unit_escape_line_continuations_one(const char *s, const char *expected) {
        _cleanup_free_ char *t = NULL, *s_esc = NULL, *t_esc = NULL;

        if (!expected)
                expected = s;

        ASSERT_NOT_NULL(s_esc = cescape(s));
        ASSERT_NOT_NULL(t = unit_escape_line_continuations(s));
        ASSERT_NOT_NULL(t_esc = cescape(t));
        log_debug("%s: [%s] → [%s]", __func__, s_esc, t_esc);
        ASSERT_STREQ(t, expected);
}

TEST(unit_escape_line_continuations) {
        test_unit_escape_line_continuations_one("", /* expected= */ NULL);
        test_unit_escape_line_continuations_one("foo", /* expected= */ NULL);
        test_unit_escape_line_continuations_one("foo bar\nbaz", /* expected= */ NULL);
        test_unit_escape_line_continuations_one("\n\r\n", /* expected= */ NULL);
        test_unit_escape_line_continuations_one("\\", "\\ ");
        test_unit_escape_line_continuations_one("foo\\", "foo\\ ");
        test_unit_escape_line_continuations_one("foo\\\\", /* expected= */ NULL);
        test_unit_escape_line_continuations_one("foo\\\\\\", "foo\\\\\\ ");
        test_unit_escape_line_continuations_one("\\x\\", "\\x\\ ");
        test_unit_escape_line_continuations_one("a\\\nb", "a\\ \nb");
        test_unit_escape_line_continuations_one("a\\\rb", "a\\ \rb");
        test_unit_escape_line_continuations_one("a\\\r\nb", "a\\ \r\nb");
        test_unit_escape_line_continuations_one("a\\\n\rb", "a\\ \n\rb");
        test_unit_escape_line_continuations_one("a\\\\\nb", /* expected= */ NULL);
        test_unit_escape_line_continuations_one("a\\\\\rb", /* expected= */ NULL);
        test_unit_escape_line_continuations_one("a\\\nb\\", "a\\ \nb\\ ");
        /* Worst case: every line gets a space appended, which uses up the buffer exactly */
        test_unit_escape_line_continuations_one("\\\n\\\r\\", "\\ \n\\ \r\\ ");
}

static void test_unit_concat_strv_one(
                char **s,
                const char *expected_none,
                const char *expected_exec_env,
                const char *expected_exec,
                const char *expected_c) {

        _cleanup_free_ char *a = NULL, *b = NULL, *c = NULL, *d = NULL,
                *s_ser = NULL, *s_esc = NULL, *a_esc = NULL, *b_esc = NULL, *c_esc = NULL, *d_esc = NULL;

        ASSERT_NOT_NULL(s_ser = strv_join(s, "_"));
        ASSERT_NOT_NULL(s_esc = cescape(s_ser));
        if (!expected_exec_env)
                expected_exec_env = expected_none;
        if (!expected_exec)
                expected_exec = expected_none;
        if (!expected_c)
                expected_c = expected_none;

        ASSERT_NOT_NULL(a = unit_concat_strv(s, /* flags= */ 0));
        ASSERT_NOT_NULL(a_esc = cescape(a));
        log_debug("%s: [%s] → [%s]", __func__, s_esc, a_esc);
        ASSERT_STREQ(a, expected_none);

        ASSERT_NOT_NULL(b = unit_concat_strv(s, UNIT_ESCAPE_EXEC_SYNTAX_ENV));
        ASSERT_NOT_NULL(b_esc = cescape(b));
        log_debug("%s: [%s] → [%s]", __func__, s_esc, b_esc);
        ASSERT_STREQ(b, expected_exec_env);

        ASSERT_NOT_NULL(c = unit_concat_strv(s, UNIT_ESCAPE_EXEC_SYNTAX));
        ASSERT_NOT_NULL(c_esc = cescape(c));
        log_debug("%s: [%s] → [%s]", __func__, s_esc, c_esc);
        ASSERT_STREQ(c, expected_exec);

        ASSERT_NOT_NULL(d = unit_concat_strv(s, UNIT_ESCAPE_C));
        ASSERT_NOT_NULL(d_esc = cescape(d));
        log_debug("%s: [%s] → [%s]", __func__, s_esc, d_esc);
        ASSERT_STREQ(d, expected_c);
}

TEST(unit_description_is_valid) {
        ASSERT_TRUE(unit_description_is_valid(/* description= */ NULL));
        ASSERT_TRUE(unit_description_is_valid(""));
        ASSERT_TRUE(unit_description_is_valid("Foo Bar"));
        ASSERT_TRUE(unit_description_is_valid("\"Foo\" \\Bar\\ – ünïcödé * ?"));
        ASSERT_TRUE(unit_description_is_valid("\\x5c"));
        ASSERT_TRUE(unit_description_is_valid("foo\\"));
        ASSERT_TRUE(unit_description_is_valid("\\"));

        ASSERT_FALSE(unit_description_is_valid("foo\nbar"));
        ASSERT_FALSE(unit_description_is_valid("foo\rbar"));
        ASSERT_FALSE(unit_description_is_valid("foo\tbar"));
        ASSERT_FALSE(unit_description_is_valid("foo\x1b[0m"));
        ASSERT_FALSE(unit_description_is_valid("foo\x7f"));
        ASSERT_FALSE(unit_description_is_valid("\xff"));
}

TEST(unit_concat_strv) {
        test_unit_concat_strv_one(STRV_MAKE("a", "b", "c"),
                                  "\"a\" \"b\" \"c\"",
                                  /* expected_exec_env= */ NULL,
                                  /* expected_exec= */ NULL,
                                  /* expected_c= */ NULL);
        test_unit_concat_strv_one(STRV_MAKE("a", " ", "$", "$$", ""),
                                  "\"a\" \" \" \"$\" \"$$\" \"\"",
                                  "\"a\" \" \" \"$$\" \"$$$$\" \"\"",
                                  /* expected_exec= */ NULL,
                                  /* expected_c= */ NULL);
        test_unit_concat_strv_one(STRV_MAKE("\n", " ", "\t"),
                                  "\"\n\" \" \" \"\t\"",
                                  "\"\\n\" \" \" \"\\t\"",
                                  "\"\\n\" \" \" \"\\t\"",
                                  "\"\\n\" \" \" \"\\t\"");
}

TEST(service_restart_backoff_enabled) {
        ASSERT_TRUE(service_restart_backoff_enabled(10 * USEC_PER_SEC, 160 * USEC_PER_SEC, 4));
        ASSERT_FALSE(service_restart_backoff_enabled(10 * USEC_PER_SEC, 160 * USEC_PER_SEC, /* restart_steps= */ 0));
        ASSERT_FALSE(service_restart_backoff_enabled(/* restart_usec= */ 0, 160 * USEC_PER_SEC, 4));
        ASSERT_FALSE(service_restart_backoff_enabled(10 * USEC_PER_SEC, USEC_INFINITY, 4));
        ASSERT_FALSE(service_restart_backoff_enabled(160 * USEC_PER_SEC, 160 * USEC_PER_SEC, 4));
}

TEST(service_restart_usec_nth) {
        static const usec_t expected[] = { 10, 20, 40, 80, 160, 160, 160 };

        for (unsigned n = 1; n <= ELEMENTSOF(expected); n++)
                ASSERT_EQ(service_restart_usec_nth(10 * USEC_PER_SEC, 160 * USEC_PER_SEC, 4, n),
                          expected[n - 1] * USEC_PER_SEC);

        ASSERT_EQ(service_restart_usec_nth(1 * USEC_PER_SEC, 64 * USEC_PER_SEC, 6, 6), 32 * USEC_PER_SEC);
        ASSERT_EQ(service_restart_usec_nth(5 * USEC_PER_SEC, 60 * USEC_PER_SEC, 3, 2), 11447142u);

        ASSERT_EQ(service_restart_usec_nth(10 * USEC_PER_SEC, 160 * USEC_PER_SEC, /* restart_steps= */ 0, 3), 10 * USEC_PER_SEC);
        ASSERT_EQ(service_restart_usec_nth(10 * USEC_PER_SEC, USEC_INFINITY, 4, 3), 10 * USEC_PER_SEC);
        ASSERT_EQ(service_restart_usec_nth(/* restart_usec= */ 0, 160 * USEC_PER_SEC, 4, 3), 0u);
        ASSERT_EQ(service_restart_usec_nth(160 * USEC_PER_SEC, 160 * USEC_PER_SEC, 4, 3), 160 * USEC_PER_SEC);
}

static int timer_test_manager_new(char **runtime_dir, Manager **m) {
        ASSERT_NOT_NULL(*runtime_dir = setup_fake_runtime_dir());

        int r = manager_new(RUNTIME_SCOPE_USER, MANAGER_TEST_RUN_MINIMAL|MANAGER_TEST_DONT_OPEN_EXECUTOR, m);
        if (r >= 0)
                (*m)->n_reloading = 1;
        return r;
}

static Unit* timer_test_new(Manager *m, TimerState state, usec_t delay) {
        Unit *service, *u;
        TimerValue *v;

        ASSERT_OK(unit_new_for_name(m, sizeof(Service), "coldplug.service", &service));
        service->load_state = UNIT_LOADED;

        ASSERT_OK(unit_new_for_name(m, sizeof(Timer), "coldplug.timer", &u));
        u->load_state = UNIT_LOADED;
        ASSERT_OK(unit_add_dependency(u, UNIT_TRIGGERS, service, /* add_reference= */ true, UNIT_DEPENDENCY_FILE));

        Timer *t = TIMER(u);
        t->deserialized_state = state;
        ASSERT_NOT_NULL(v = new(TimerValue, 1));
        *v = (TimerValue) {
                .base = TIMER_ACTIVE,
                .value = delay,
        };
        LIST_PREPEND(value, t->values, v);
        return u;
}

TEST(timer_coldplug_fired) {
        _cleanup_(rm_rf_physical_and_freep) char *runtime_dir = NULL;
        _cleanup_(manager_freep) Manager *m = NULL;

        int r = timer_test_manager_new(&runtime_dir, &m);
        if (manager_errno_skip_test(r))
                return (void) log_tests_skipped_errno(r, "manager_new");
        ASSERT_OK(r);

        _cleanup_(unit_freep) Unit *u = timer_test_new(m, TIMER_WAITING, 1);
        Timer *t = TIMER(u);

        /* A separate trigger keeps the timer waiting after OnActiveSec= has fired. */
        t->on_clock_change = true;
        dual_timestamp_now(&t->last_trigger);
        u->inactive_exit_timestamp = (dual_timestamp) { .monotonic = 1 };

        ASSERT_OK(unit_coldplug(u));
        ASSERT_EQ(t->state, TIMER_WAITING);
        ASSERT_TRUE(t->values->disabled);
        ASSERT_NULL(t->monotonic_event_source);
}

TEST(timer_coldplug_elapsed) {
        _cleanup_(rm_rf_physical_and_freep) char *runtime_dir = NULL;
        _cleanup_(manager_freep) Manager *m = NULL;

        int r = timer_test_manager_new(&runtime_dir, &m);
        if (manager_errno_skip_test(r))
                return (void) log_tests_skipped_errno(r, "manager_new");
        ASSERT_OK(r);

        _cleanup_(unit_freep) Unit *u = timer_test_new(m, TIMER_ELAPSED, USEC_PER_HOUR);
        Timer *t = TIMER(u);
        dual_timestamp_now(&t->last_trigger);
        u->inactive_exit_timestamp = t->last_trigger;

        ASSERT_OK(unit_coldplug(u));
        ASSERT_EQ(t->state, TIMER_ELAPSED);
        ASSERT_NULL(t->monotonic_event_source);
}

TEST(timer_coldplug_pending) {
        _cleanup_(rm_rf_physical_and_freep) char *runtime_dir = NULL;
        _cleanup_(manager_freep) Manager *m = NULL;

        int r = timer_test_manager_new(&runtime_dir, &m);
        if (manager_errno_skip_test(r))
                return (void) log_tests_skipped_errno(r, "manager_new");
        ASSERT_OK(r);

        _cleanup_(unit_freep) Unit *u = timer_test_new(m, TIMER_WAITING, USEC_PER_HOUR);
        Timer *t = TIMER(u);
        u->inactive_exit_timestamp = (dual_timestamp) { .monotonic = now(CLOCK_MONOTONIC) };

        ASSERT_OK(unit_coldplug(u));
        ASSERT_EQ(t->state, TIMER_WAITING);
        ASSERT_EQ(t->next_elapse_monotonic_or_boottime, u->inactive_exit_timestamp.monotonic + USEC_PER_HOUR);
}

TEST(timer_coldplug_overdue) {
        _cleanup_(rm_rf_physical_and_freep) char *runtime_dir = NULL;
        _cleanup_(manager_freep) Manager *m = NULL;

        int r = timer_test_manager_new(&runtime_dir, &m);
        if (manager_errno_skip_test(r))
                return (void) log_tests_skipped_errno(r, "manager_new");
        ASSERT_OK(r);

        _cleanup_(unit_freep) Unit *u = timer_test_new(m, TIMER_WAITING, 2);
        Timer *t = TIMER(u);

        /* Another trigger fired during this activation, before the OnActiveSec= deadline. */
        usec_t n = now(CLOCK_MONOTONIC);
        u->inactive_exit_timestamp.monotonic = n - 3;
        t->last_trigger.monotonic = n - 2;

        ASSERT_OK(unit_coldplug(u));
        ASSERT_EQ(t->state, TIMER_WAITING);
        ASSERT_FALSE(t->values->disabled);
        ASSERT_NOT_NULL(t->monotonic_event_source);
        ASSERT_EQ(t->next_elapse_monotonic_or_boottime, n - 1);
}

TEST(timer_trigger_notify_expired_on_active) {
        _cleanup_(rm_rf_physical_and_freep) char *runtime_dir = NULL;
        _cleanup_(manager_freep) Manager *m = NULL;
        _cleanup_fdset_free_ FDSet *fds = NULL;
        _cleanup_fclose_ FILE *f = NULL;
        _cleanup_free_ char *name = NULL;

        int r = timer_test_manager_new(&runtime_dir, &m);
        if (manager_errno_skip_test(r))
                return (void) log_tests_skipped_errno(r, "manager_new");
        ASSERT_OK(r);

        _cleanup_(unit_freep) Unit *u = timer_test_new(m, TIMER_RUNNING, 2);
        Timer *t = TIMER(u);
        Unit *service = ASSERT_PTR(UNIT_TRIGGER(u));

        /* Another trigger started the service before the OnActiveSec= deadline, which expired
         * before the service finished. */
        usec_t n = now(CLOCK_MONOTONIC);
        u->inactive_exit_timestamp.monotonic = n - 3;
        t->last_trigger.monotonic = n - 2;
        t->values->next_elapse = n - 1;
        t->on_clock_change = true;

        ASSERT_OK(unit_coldplug(u));
        ASSERT_EQ(t->state, TIMER_RUNNING);

        timer_vtable.trigger_notify(u, service);
        ASSERT_EQ(t->state, TIMER_WAITING);
        ASSERT_TRUE(t->values->disabled);
        ASSERT_NULL(t->monotonic_event_source);

        ASSERT_NOT_NULL(fds = fdset_new());
        ASSERT_OK(open_serialization_file("timer", &f));
        ASSERT_OK(unit_serialize_state(u, f, fds, /* switching_root= */ false));
        rewind(f);
        ASSERT_OK_POSITIVE(read_line(f, LONG_LINE_MAX, &name));
        ASSERT_STREQ(name, u->id);

        unit_free(u);
        unit_free(service);
        u = timer_test_new(m, TIMER_DEAD, 2);
        t = TIMER(u);
        t->on_clock_change = true;

        ASSERT_OK(unit_deserialize_state(u, f, fds));
        ASSERT_OK(unit_coldplug(u));
        ASSERT_EQ(t->state, TIMER_WAITING);
        ASSERT_TRUE(t->values->disabled);
        ASSERT_NULL(t->monotonic_event_source);
}

TEST(timer_coldplug_startup) {
        _cleanup_(rm_rf_physical_and_freep) char *runtime_dir = NULL;
        _cleanup_(manager_freep) Manager *m = NULL;

        int r = timer_test_manager_new(&runtime_dir, &m);
        if (manager_errno_skip_test(r))
                return (void) log_tests_skipped_errno(r, "manager_new");
        ASSERT_OK(r);

        _cleanup_(unit_freep) Unit *u = timer_test_new(m, TIMER_WAITING, 1);
        Timer *t = TIMER(u);

        /* Keep the existing handling of an expired OnStartupSec= after the timer has triggered. */
        m->timestamps[MANAGER_TIMESTAMP_USERSPACE].monotonic = 1;
        t->values->base = TIMER_STARTUP;
        t->last_trigger.monotonic = 2;
        t->on_clock_change = true;

        ASSERT_OK(unit_coldplug(u));
        ASSERT_EQ(t->state, TIMER_WAITING);
        ASSERT_TRUE(t->values->disabled);
        ASSERT_NULL(t->monotonic_event_source);
}

TEST(timer_coldplug_unloaded) {
        _cleanup_(rm_rf_physical_and_freep) char *runtime_dir = NULL;
        _cleanup_(manager_freep) Manager *m = NULL;
        _cleanup_(unit_freep) Unit *service = NULL;

        int r = timer_test_manager_new(&runtime_dir, &m);
        if (manager_errno_skip_test(r))
                return (void) log_tests_skipped_errno(r, "manager_new");
        ASSERT_OK(r);

        ASSERT_OK(unit_new_for_name(m, sizeof(Service), "coldplug.service", &service));
        service->load_state = UNIT_LOADED;

        static const struct {
                UnitLoadState load_state;
                TimerState state;
        } cases[] = {
                { UNIT_BAD_SETTING, TIMER_WAITING },
                { UNIT_MASKED,      TIMER_WAITING },
                { UNIT_BAD_SETTING, TIMER_RUNNING },
        };

        FOREACH_ELEMENT(c, cases) {
                _cleanup_(unit_freep) Unit *u = NULL;

                ASSERT_OK(unit_new_for_name(m, sizeof(Timer), "coldplug.timer", &u));
                u->load_state = c->load_state;
                Timer *t = TIMER(u);
                t->deserialized_state = c->state;
                t->on_clock_change = t->on_timezone_change = true;
                if (c->load_state == UNIT_BAD_SETTING)
                        ASSERT_OK(unit_add_dependency(
                                        u, UNIT_TRIGGERS, service, /* add_reference= */ true, UNIT_DEPENDENCY_FILE));

                ASSERT_OK(unit_coldplug(u));
                ASSERT_EQ(t->state, c->state);

                timer_vtable.trigger_notify(u, service);
                ASSERT_EQ(t->state, TIMER_WAITING);
                timer_vtable.time_change(u);
                ASSERT_EQ(t->state, TIMER_WAITING);
                timer_vtable.timezone_change(u);
                ASSERT_EQ(t->state, TIMER_WAITING);

                ASSERT_NULL(t->monotonic_event_source);
                ASSERT_NULL(t->realtime_event_source);
                ASSERT_EQ(t->next_elapse_monotonic_or_boottime, USEC_INFINITY);
                ASSERT_EQ(t->next_elapse_realtime, USEC_INFINITY);
        }
}

TEST(timer_coldplug_not_found) {
        _cleanup_(rm_rf_physical_and_freep) char *runtime_dir = NULL;
        _cleanup_(manager_freep) Manager *m = NULL;
        _cleanup_(unit_freep) Unit *u = NULL;

        int r = timer_test_manager_new(&runtime_dir, &m);
        if (manager_errno_skip_test(r))
                return (void) log_tests_skipped_errno(r, "manager_new");
        ASSERT_OK(r);

        ASSERT_OK(unit_new_for_name(m, sizeof(Timer), "coldplug.timer", &u));
        u->load_state = UNIT_NOT_FOUND;
        Timer *t = TIMER(u);
        t->deserialized_state = TIMER_WAITING;

        ASSERT_OK(unit_coldplug(u));
        ASSERT_EQ(t->state, TIMER_FAILED);
        ASSERT_EQ(t->result, TIMER_FAILURE_RESOURCES);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
