/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <unistd.h>

#include "fd-util.h"
#include "format-util.h"
#include "iovec-util.h"
#include "iovec-wrapper.h"
#include "log.h"
#include "log-context.h"
#include "log-ratelimit.h"
#include "memfd-util.h"
#include "process-util.h"
#include "string-util.h"
#include "strv.h"
#include "tests.h"

#define X10(x) x x x x x x x x x x
#define X100(x) X10(X10(x))
#define X1000(x) X100(X10(x))

TEST(synthetic_errno) {
        ASSERT_TRUE(IS_SYNTHETIC_ERRNO(SYNTHETIC_ERRNO(EINVAL)));
        ASSERT_TRUE(IS_SYNTHETIC_ERRNO(SYNTHETIC_ERRNO(-EINVAL)));
        assert_cc(!IS_SYNTHETIC_ERRNO(EINVAL));
        assert_cc(!IS_SYNTHETIC_ERRNO(-EINVAL));
        ASSERT_TRUE(IS_SYNTHETIC_ERRNO(SYNTHETIC_ERRNO(0)));
        assert_cc(!IS_SYNTHETIC_ERRNO(0));
        ASSERT_EQ(ERRNO_VALUE(EINVAL), EINVAL);
        ASSERT_EQ(ERRNO_VALUE(SYNTHETIC_ERRNO(-EINVAL)), EINVAL);

        ASSERT_ERROR(log_info_errno(SYNTHETIC_ERRNO(EUCLEAN), "foo"), EUCLEAN);
}

static int fail_with_EINVAL(void) {
        assert_return(false, -EINVAL);
        return 0;
}

TEST(assert_return_is_critical) {
        SAVE_ASSERT_RETURN_IS_CRITICAL;

        log_set_assert_return_is_critical(false);
        ASSERT_ERROR(fail_with_EINVAL(), EINVAL);

        log_set_assert_return_is_critical(true);
        ASSERT_RETURN_IS_CRITICAL(false, ASSERT_ERROR(fail_with_EINVAL(), EINVAL));
        ASSERT_TRUE(log_get_assert_return_is_critical());
        ASSERT_RETURN_EXPECTED(ASSERT_ERROR(fail_with_EINVAL(), EINVAL));
        ASSERT_TRUE(log_get_assert_return_is_critical());
}

TEST(file) {
        log_info("__FILE__: %s", __FILE__);
        log_info("RELATIVE_SOURCE_PATH: %s", RELATIVE_SOURCE_PATH);
        log_info("PROJECT_FILE: %s", PROJECT_FILE);

        ASSERT_NOT_NULL(startswith(__FILE__, RELATIVE_SOURCE_PATH "/"));
}

static void test_log_once_impl(void) {
        log_once(LOG_INFO, "This should be logged in LOG_INFO at first, then in LOG_DEBUG later.");
        log_once(LOG_DEBUG, "This should be logged only once in LOG_DEBUG.");
        ASSERT_ERROR(log_once_errno(LOG_INFO, SYNTHETIC_ERRNO(ENOANO),
                                 "This should be logged with errno in LOG_INFO at first, then in LOG_DEBUG later: %m"),
                     ENOANO);
        ASSERT_ERROR(log_once_errno(LOG_DEBUG, SYNTHETIC_ERRNO(EBADMSG),
                                    "This should be logged only once with errno in LOG_DEBUG: %m"),
                     EBADMSG);
}

TEST(log_once) {
        for (unsigned i = 0; i < 4; i++)
                test_log_once_impl();
}

_sentinel_
static void test_log_format_iovec_sentinel(
                char * const *expected,
                const char *format,
                ...) {

        size_t iovec_len = 20, n = 0;
        struct iovec *iovec = newa(struct iovec, iovec_len);
        va_list ap;

        log_debug("/* %s(%s) */", __func__, strnull(format));

        char **v = STRV_MAKE("SYSLOG_FACILITY=3",
                             "SYSLOG_IDENTIFIER=systemd-journald",
                             "_TRANSPORT=driver",
                             "PRIORITY=6");
        size_t m = strv_length(v);

        STRV_FOREACH(s, v)
                iovec[n++] = IOVEC_MAKE_STRING(*s);

        ASSERT_EQ(n, m);

        va_start(ap, format);
        DISABLE_WARNING_FORMAT_NONLITERAL;
        ASSERT_OK(log_format_iovec(iovec, iovec_len, &n, /* newline_separator= */ false, ENOANO, format, ap));
        REENABLE_WARNING;
        va_end(ap);

        ASSERT_EQ(n, m + strv_length(expected));

        for (size_t i = 0; i < n; i++)
                if (i < m)
                        ASSERT_IOVEC_EQ(&iovec[i], &IOVEC_MAKE_STRING(v[i]));
                else {
                        ASSERT_IOVEC_EQ(&iovec[i], &IOVEC_MAKE_STRING(expected[i - m]));
                        free(iovec[i].iov_base);
                }

        n = m;

        va_start(ap, format);
        DISABLE_WARNING_FORMAT_NONLITERAL;
        ASSERT_OK(log_format_iovec(iovec, iovec_len, &n, /* newline_separator= */ true, ENOANO, format, ap));
        REENABLE_WARNING;
        va_end(ap);

        ASSERT_EQ(n, m + strv_length(expected) * 2);

        for (size_t i = 0; i < n; i++)
                if (i < m)
                        ASSERT_IOVEC_EQ(&iovec[i], &IOVEC_MAKE_STRING(v[i]));
                else if ((i - m) % 2 == 0) {
                        ASSERT_IOVEC_EQ(&iovec[i], &IOVEC_MAKE_STRING(expected[(i - m) / 2]));
                        free(iovec[i].iov_base);
                } else
                        ASSERT_IOVEC_EQ(&iovec[i], &IOVEC_MAKE_STRING("\n"));
}

#define test_log_format_iovec_one(...)                 \
        test_log_format_iovec_sentinel(__VA_ARGS__, NULL)

TEST(log_format_iovec) {
        test_log_format_iovec_one(NULL, NULL);
        test_log_format_iovec_one(STRV_MAKE("MESSAGE=hoge"),
                                  LOG_MESSAGE("hoge"));
        test_log_format_iovec_one(STRV_MAKE("MESSAGE=hoge: 10"),
                                  LOG_MESSAGE("hoge: %i", 10));
        test_log_format_iovec_one(STRV_MAKE("MESSAGE=hoge: 10-a", "HOGEHOGE=100-string", "FOOFOO=4-3"),
                                  LOG_MESSAGE("hoge: %i-%c", 10, 'a'),
                                  LOG_ITEM("HOGEHOGE=%zu-%s", (size_t) 100, "string"),
                                  LOG_ITEM("FOOFOO=%hu-%llu", (unsigned short) 4, (long long unsigned) 3));
}

TEST(log_struct_iovec_many_fields) {
        LogTarget old_target = log_get_target();
        struct iovec iovec[1024];

        log_set_target(LOG_TARGET_JOURNAL);
        log_open();
        if (log_on_console()) {
                log_set_target(old_target);
                log_open();
                return (void) log_tests_skipped("journal socket is not available");
        }

        iovec[0] = IOVEC_MAKE_STRING("MESSAGE=many fields");
        for (size_t i = 1; i < ELEMENTSOF(iovec); i++)
                iovec[i] = IOVEC_MAKE_STRING("FIELD=value");

        ASSERT_OK(log_struct_iovec(LOG_INFO, iovec, ELEMENTSOF(iovec)));

        log_set_target(old_target);
        log_open();
}

static void test_log_struct(void) {
        log_struct(LOG_INFO,
                   "MESSAGE=Waldo PID="PID_FMT" (no errno)", getpid_cached(),
                   "SERVICE=piepapo");

        /* The same as above, just using LOG_MESSAGE() and LOG_ITEM(), which is generally recommended */
        log_struct(LOG_INFO,
                   LOG_MESSAGE("Waldo PID="PID_FMT" (no errno)", getpid_cached()),
                   LOG_ITEM("SERVICE=piepapo"));

        log_struct_errno(LOG_INFO, EILSEQ,
                         LOG_MESSAGE("Waldo PID="PID_FMT": %m (normal)", getpid_cached()),
                         LOG_ITEM("SERVICE=piepapo"));

        log_struct_errno(LOG_INFO, SYNTHETIC_ERRNO(EILSEQ),
                         LOG_MESSAGE("Waldo PID="PID_FMT": %m (synthetic)", getpid_cached()),
                         LOG_ITEM("SERVICE=piepapo"));

        log_struct(LOG_INFO,
                   LOG_MESSAGE("Foobar PID="PID_FMT, getpid_cached()),
                   LOG_ITEM("FORMAT_STR_TEST=1=%i A=%c 2=%hi 3=%li 4=%lli 1=%p foo=%s 2.5=%g 3.5=%g 4.5=%Lg",
                            (int) 1, 'A', (short) 2, (long) 3, (long long) 4, (void*) 1, "foo", (float) 2.5f, (double) 3.5, (long double) 4.5),
                   LOG_ITEM("SUFFIX=GOT IT"));
}

static void test_long_lines(void) {
        log_object_internal(LOG_NOTICE,
                            EUCLEAN,
                            X1000("abcd_") ".txt",
                            1000000,
                            X1000("fff") "unc",
                            BUILD_ID_REF_SELF,
                            "OBJECT=",
                            X1000("obj_") "ect",
                            "EXTRA=",
                            X1000("ext_") "tra",
                            "asdfasdf %s asdfasdfa", "foobar");
}

static void test_log_syntax(void) {
        ASSERT_ERROR(log_syntax("unit", LOG_ERR, "filename", 10, EINVAL, "EINVAL: %s: %m", "hogehoge"), EINVAL);
        ASSERT_ERROR(log_syntax("unit", LOG_ERR, "filename", 10, -ENOENT, "ENOENT: %s: %m", "hogehoge"), ENOENT);
        ASSERT_ERROR(log_syntax("unit", LOG_ERR, "filename", 10, SYNTHETIC_ERRNO(ENOTTY), "ENOTTY: %s: %m", "hogehoge"), ENOTTY);
}

static void count_syntax_warnings(const char *unit, int level, void *userdata) {
        unsigned *count = ASSERT_PTR(userdata);

        ASSERT_STREQ(unit, "unit");
        ASSERT_EQ(level, LOG_WARNING);
        (*count)++;
}

TEST(log_syntax_callback) {
        _unused_ _cleanup_(clear_log_syntax_callback) dummy_t dummy;
        unsigned count = 0;
        int saved_level = log_set_max_level(LOG_ERR);

        ASSERT_FALSE(log_syntax_enabled(LOG_WARNING));
        set_log_syntax_callback(count_syntax_warnings, &count);
        ASSERT_ERROR(log_syntax("unit", LOG_WARNING, "filename", 10, EINVAL, "Suppressed warning"), EINVAL);
        ASSERT_ERROR(log_syntax_invalid_utf8("unit", LOG_WARNING, "filename", 11, "\xff"), EINVAL);
        ASSERT_EQ(count, 2U);
        ASSERT_EQ(log_get_max_level(), LOG_ERR);
        log_set_max_level(saved_level);
}

static void test_log_context(void) {
        {
                char **strv = STRV_MAKE("FIRST=abc", "SECOND=qrs");

                LOG_CONTEXT_PUSH("THIRD=pfs");
                LOG_CONTEXT_PUSH("FOURTH=def");
                LOG_CONTEXT_PUSH_STRV(strv);
                LOG_CONTEXT_PUSH_STRV(strv);

                /* Test that the log context was set up correctly. The strv we pushed twice should only
                 * result in one log context which is reused. */
                ASSERT_EQ(log_context_num_contexts(), 3U);
                ASSERT_EQ(log_context_num_fields(), 4U);

                /* Test that everything still works with modifications to the log context. */
                test_log_struct();
                test_long_lines();
                test_log_syntax();

                {
                        LOG_CONTEXT_PUSH("FIFTH=123");
                        LOG_CONTEXT_PUSH_STRV(strv);

                        /* Check that our nested fields got added correctly. */
                        ASSERT_EQ(log_context_num_contexts(), 4U);
                        ASSERT_EQ(log_context_num_fields(), 5U);

                        /* Test that everything still works in a nested block. */
                        test_log_struct();
                        test_long_lines();
                        test_log_syntax();
                }

                /* Check that only the fields from the nested block got removed. */
                ASSERT_EQ(log_context_num_contexts(), 3U);
                ASSERT_EQ(log_context_num_fields(), 4U);
        }

        ASSERT_EQ(log_context_num_contexts(), 0U);
        ASSERT_EQ(log_context_num_fields(), 0U);

        {
                _cleanup_(log_context_unrefp) LogContext *ctx = NULL;

                char **strv = STRV_MAKE("SIXTH=ijn", "SEVENTH=PRP");
                ASSERT_NOT_NULL(ctx = log_context_new_strv(strv, /* owned= */ false));

                ASSERT_EQ(log_context_num_contexts(), 1U);
                ASSERT_EQ(log_context_num_fields(), 2U);

                /* Test that everything still works with a manually configured log context. */
                test_log_struct();
                test_long_lines();
                test_log_syntax();
        }

        {
                char **strv = NULL;

                ASSERT_NOT_NULL(strv = strv_new("ABC", "DEF"));
                LOG_CONTEXT_CONSUME_STRV(strv);

                ASSERT_EQ(log_context_num_contexts(), 1U);
                ASSERT_EQ(log_context_num_fields(), 2U);
        }

        {
                /* Test that everything still works with a mixed strv and iov. */
                struct iovec iov[] = {
                        IOVEC_MAKE_STRING("ABC=def"),
                        IOVEC_MAKE_STRING("GHI=jkl"),
                };
                struct iovec_wrapper iovw = {};
                ASSERT_OK(iovw_consume(&iovw, strdup("MNO=pqr"), STRLEN("MNO=pqr") + 1));

                LOG_CONTEXT_PUSH_IOV(iov, ELEMENTSOF(iov));
                LOG_CONTEXT_PUSH_IOV(iov, ELEMENTSOF(iov));
                LOG_CONTEXT_CONSUME_IOV(iovw.iovec, iovw.count);
                LOG_CONTEXT_PUSH("STU=vwx");

                ASSERT_EQ(log_context_num_contexts(), 3U);
                ASSERT_EQ(log_context_num_fields(), 4U);

                test_log_struct();
                test_long_lines();
                test_log_syntax();
        }

        {
                LOG_CONTEXT_PUSH_KEY_VALUE("ABC=", "QED");
                LOG_CONTEXT_PUSH_KEY_VALUE("ABC=", "QED");
                ASSERT_EQ(log_context_num_contexts(), 1U);
                ASSERT_EQ(log_context_num_fields(), 1U);

                test_log_struct();
                test_long_lines();
                test_log_syntax();
        }

        ASSERT_EQ(log_context_num_contexts(), 0U);
        ASSERT_EQ(log_context_num_fields(), 0U);
}

static void test_log_prefix(void) {
        {
                LOG_SET_PREFIX("ABC");

                test_log_struct();
                test_long_lines();
                test_log_syntax();

                {
                        LOG_SET_PREFIX("QED");

                        test_log_struct();
                        test_long_lines();
                        test_log_syntax();
                }

                test_log_struct();
                test_long_lines();
                test_log_syntax();
        }

        test_log_struct();
        test_long_lines();
        test_log_syntax();
}

TEST(log_target) {
        LogTarget old_target = log_get_target();

        for (int target = 0; target < _LOG_TARGET_MAX; target++) {
                log_set_target(target);
                log_open();

                test_log_struct();
                test_long_lines();
                test_log_syntax();
                test_log_context();
                test_log_prefix();
        }

        log_set_target_and_open(old_target);
}

static int log_error_and_return_from_clamp(void) {
        LOG_CLAMP(LOG_DEBUG)
                return log_error_errno(SYNTHETIC_ERRNO(EBADMSG), "This should be logged at LOG_DEBUG.");

        return 0;
}

TEST(log_clamp_level) {
        ASSERT_EQ(log_clamp_level(LOG_EMERG), LOG_EMERG);
        ASSERT_EQ(log_clamp_level(LOG_ERR), LOG_ERR);
        ASSERT_EQ(log_clamp_level(LOG_DEBUG), LOG_DEBUG);

        unsigned n = 0;
        LOG_CLAMP(LOG_NOTICE) {
                n++;

                /* Higher priorities are downgraded, lower ones are left alone, and so is the facility */
                ASSERT_EQ(log_clamp_level(LOG_ERR), LOG_NOTICE);
                ASSERT_EQ(log_clamp_level(LOG_NOTICE), LOG_NOTICE);
                ASSERT_EQ(log_clamp_level(LOG_INFO), LOG_INFO);
                ASSERT_EQ(log_clamp_level(LOG_DEBUG), LOG_DEBUG);
                ASSERT_EQ(log_clamp_level(LOG_AUTH|LOG_ERR), LOG_AUTH|LOG_NOTICE);

                /* LOG_CRIT and higher are never clamped */
                ASSERT_EQ(log_clamp_level(LOG_EMERG), LOG_EMERG);
                ASSERT_EQ(log_clamp_level(LOG_ALERT), LOG_ALERT);
                ASSERT_EQ(log_clamp_level(LOG_CRIT), LOG_CRIT);
                ASSERT_EQ(log_clamp_level(LOG_AUTH|LOG_CRIT), LOG_AUTH|LOG_CRIT);

                LOG_CLAMP(LOG_DEBUG)
                        ASSERT_EQ(log_clamp_level(LOG_ERR), LOG_DEBUG);

                ASSERT_EQ(log_clamp_level(LOG_ERR), LOG_NOTICE);

                /* A nested clamp cannot raise the priority again */
                LOG_CLAMP(LOG_ERR)
                        ASSERT_EQ(log_clamp_level(LOG_ERR), LOG_NOTICE);

                ASSERT_EQ(log_clamp_level(LOG_ERR), LOG_NOTICE);
        }
        ASSERT_EQ(n, 1U);
        ASSERT_EQ(log_clamp_level(LOG_ERR), LOG_ERR);

        /* LOG_NULL suppresses everything below LOG_CRIT, and always wins, regardless of the nesting order */
        LOG_CLAMP(LOG_NULL) {
                ASSERT_EQ(log_clamp_level(LOG_EMERG), LOG_EMERG);
                ASSERT_EQ(log_clamp_level(LOG_CRIT), LOG_CRIT);
                ASSERT_EQ(log_clamp_level(LOG_ERR), LOG_NULL);
                ASSERT_EQ(log_clamp_level(LOG_DEBUG), LOG_NULL);
                ASSERT_EQ(log_clamp_level(LOG_AUTH|LOG_ERR), LOG_NULL);

                LOG_CLAMP(LOG_ERR)
                        ASSERT_EQ(log_clamp_level(LOG_ERR), LOG_NULL);
                ASSERT_EQ(log_clamp_level(LOG_ERR), LOG_NULL);

                LOG_CLAMP(LOG_DEBUG)
                        break;
                ASSERT_EQ(log_clamp_level(LOG_ERR), LOG_NULL);
        }
        ASSERT_EQ(log_clamp_level(LOG_ERR), LOG_ERR);

        LOG_CLAMP(LOG_NOTICE) {
                LOG_CLAMP(LOG_NULL)
                        ASSERT_EQ(log_clamp_level(LOG_ERR), LOG_NULL);
                ASSERT_EQ(log_clamp_level(LOG_ERR), LOG_NOTICE);
        }
        ASSERT_EQ(log_clamp_level(LOG_ERR), LOG_ERR);

        /* The clamp must be reverted regardless how we leave the block */
        LOG_CLAMP(LOG_DEBUG)
                break;
        ASSERT_EQ(log_clamp_level(LOG_ERR), LOG_ERR);

        ASSERT_ERROR(log_error_and_return_from_clamp(), EBADMSG);
        ASSERT_EQ(log_clamp_level(LOG_ERR), LOG_ERR);

        /* The BLOCK_ version applies until the end of the scope */
        {
                BLOCK_LOG_CLAMP(LOG_NOTICE);
                ASSERT_EQ(log_clamp_level(LOG_ERR), LOG_NOTICE);

                BLOCK_LOG_CLAMP(LOG_DEBUG);
                ASSERT_EQ(log_clamp_level(LOG_ERR), LOG_DEBUG);
        }
        ASSERT_EQ(log_clamp_level(LOG_ERR), LOG_ERR);
}

static int log_once_errno_from_one_place(void) {
        return log_once_errno(LOG_ERR, SYNTHETIC_ERRNO(EBADMSG), "error");
}

static void log_ratelimit_from_one_place(void) {
        log_ratelimit_error(((const RateLimit) { .interval = USEC_INFINITY, .burst = 1 }), "error");
}

/* Only redirects stderr while the expression is evaluated, so that messages about failed checks aren't lost.
 * Hence, do not use any ASSERT_*() in the expression. */
#define CHECK_OUTPUT(fd, saved_stderr, expect_output, expr)             \
        ({                                                              \
                ASSERT_OK_ERRNO(dup2(fd, STDERR_FILENO));               \
                expr;                                                   \
                ASSERT_OK_ERRNO(dup2(saved_stderr, STDERR_FILENO));     \
                uint64_t _size = ASSERT_OK_ERRNO(lseek(fd, 0, SEEK_END)); \
                ASSERT_OK_ERRNO(ftruncate(fd, 0));                      \
                ASSERT_OK_ERRNO(lseek(fd, 0, SEEK_SET));                \
                ASSERT_EQ(_size > 0, expect_output);                    \
        })

static void test_log_clamp_output_one(int fd, int saved_stderr, bool expect_output) {
        int r;

        CHECK_OUTPUT(fd, saved_stderr, expect_output, log_error("error"));

        CHECK_OUTPUT(fd, saved_stderr, expect_output,
                     r = log_error_errno(SYNTHETIC_ERRNO(EBADMSG), "error"));
        ASSERT_ERROR(r, EBADMSG);

        CHECK_OUTPUT(fd, saved_stderr, expect_output, r = log_oom());
        ASSERT_ERROR(r, ENOMEM);

        CHECK_OUTPUT(fd, saved_stderr, expect_output, log_struct(LOG_ERR, LOG_MESSAGE("error")));
        CHECK_OUTPUT(fd, saved_stderr, expect_output,
                     log_struct_iovec(LOG_ERR, &IOVEC_MAKE_STRING("MESSAGE=error"), 1));
        CHECK_OUTPUT(fd, saved_stderr, expect_output, log_dump(LOG_ERR, (char[]) { "error" }));
        CHECK_OUTPUT(fd, saved_stderr, expect_output, log_dispatch(LOG_ERR, 0, (char[]) { "error" }));
        CHECK_OUTPUT(fd, saved_stderr, expect_output,
                     log_object_internal(LOG_ERR, /* error= */ 0, PROJECT_FILE, __LINE__, __func__, BUILD_ID_REF_SELF,
                                         "OBJECT=", "object", "EXTRA=", "extra", "error"));

        CHECK_OUTPUT(fd, saved_stderr, expect_output,
                     r = log_syntax("unit", LOG_ERR, "filename", 10, EINVAL, "error"));
        ASSERT_ERROR(r, EINVAL);
}

TEST(log_clamp_output) {
        _cleanup_close_ int fd = ASSERT_OK(memfd_new("log-clamp"));
        _cleanup_close_ int saved_stderr = ASSERT_OK_ERRNO(fcntl(STDERR_FILENO, F_DUPFD_CLOEXEC, 3));
        int r;

        LogTarget old_target = log_get_target();
        log_set_target_and_open(LOG_TARGET_CONSOLE);
        int old_level = log_set_max_level(LOG_INFO);

        /* The console might have a separate, lower maximum level configured, for example on the kernel command
         * line of our CI images. Lift it, since we want to see debug messages below. */
        ASSERT_OK(log_set_max_level_from_string("console:debug"));

        /* The maximum log level must be applied to the clamped level, not to the original one. */
        test_log_clamp_output_one(fd, saved_stderr, /* expect_output= */ true);
        LOG_CLAMP(LOG_INFO)
                test_log_clamp_output_one(fd, saved_stderr, /* expect_output= */ true);
        LOG_CLAMP(LOG_DEBUG)
                test_log_clamp_output_one(fd, saved_stderr, /* expect_output= */ false);
        test_log_clamp_output_one(fd, saved_stderr, /* expect_output= */ true);

        /* A message suppressed by the clamp must not count for log_once() and log_ratelimit_*() */
        LOG_CLAMP(LOG_DEBUG) {
                CHECK_OUTPUT(fd, saved_stderr, /* expect_output= */ false,
                             r = log_once_errno_from_one_place());
                ASSERT_ERROR(r, EBADMSG);
                CHECK_OUTPUT(fd, saved_stderr, /* expect_output= */ false, log_ratelimit_from_one_place());
        }

        /* And neither must one that is downgraded, but still logged, count for those that are not clamped */
        LOG_CLAMP(LOG_NOTICE) {
                CHECK_OUTPUT(fd, saved_stderr, /* expect_output= */ true,
                             r = log_once_errno_from_one_place());
                ASSERT_ERROR(r, EBADMSG);
                CHECK_OUTPUT(fd, saved_stderr, /* expect_output= */ false,
                             r = log_once_errno_from_one_place());
                ASSERT_ERROR(r, EBADMSG);
                CHECK_OUTPUT(fd, saved_stderr, /* expect_output= */ true, log_ratelimit_from_one_place());
                CHECK_OUTPUT(fd, saved_stderr, /* expect_output= */ false, log_ratelimit_from_one_place());
        }

        CHECK_OUTPUT(fd, saved_stderr, /* expect_output= */ true, r = log_once_errno_from_one_place());
        ASSERT_ERROR(r, EBADMSG);
        CHECK_OUTPUT(fd, saved_stderr, /* expect_output= */ false, r = log_once_errno_from_one_place());
        ASSERT_ERROR(r, EBADMSG);
        CHECK_OUTPUT(fd, saved_stderr, /* expect_output= */ true, log_ratelimit_from_one_place());
        CHECK_OUTPUT(fd, saved_stderr, /* expect_output= */ false, log_ratelimit_from_one_place());

        /* Alternating between the two must not reset anything */
        LOG_CLAMP(LOG_NOTICE) {
                CHECK_OUTPUT(fd, saved_stderr, /* expect_output= */ false,
                             r = log_once_errno_from_one_place());
                ASSERT_ERROR(r, EBADMSG);
                CHECK_OUTPUT(fd, saved_stderr, /* expect_output= */ false, log_ratelimit_from_one_place());
        }
        CHECK_OUTPUT(fd, saved_stderr, /* expect_output= */ false, log_ratelimit_from_one_place());

        /* LOG_NULL must suppress everything below LOG_CRIT, even if debug logging is on */
        log_set_max_level(LOG_DEBUG);
        LOG_CLAMP(LOG_DEBUG) {
                test_log_clamp_output_one(fd, saved_stderr, /* expect_output= */ true);

                /* This does not go through the usual checks */
                ASSERT_RETURN_EXPECTED(CHECK_OUTPUT(fd, saved_stderr, /* expect_output= */ true,
                                                    r = fail_with_EINVAL()));
                ASSERT_ERROR(r, EINVAL);
        }
        LOG_CLAMP(LOG_NULL) {
                ASSERT_FALSE(log_level_is_enabled(LOG_ERR));
                ASSERT_FALSE(log_level_is_enabled(LOG_DEBUG));
                ASSERT_TRUE(log_level_is_enabled(LOG_CRIT));

                test_log_clamp_output_one(fd, saved_stderr, /* expect_output= */ false);

                ASSERT_RETURN_EXPECTED(CHECK_OUTPUT(fd, saved_stderr, /* expect_output= */ false,
                                                    r = fail_with_EINVAL()));
                ASSERT_ERROR(r, EINVAL);

                CHECK_OUTPUT(fd, saved_stderr, /* expect_output= */ true, log_full(LOG_CRIT, "critical"));
        }

        log_set_max_level(old_level);
        log_set_target_and_open(old_target);
}

#undef CHECK_OUTPUT

DEFINE_TEST_MAIN(LOG_DEBUG);
