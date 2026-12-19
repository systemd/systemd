/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdlib.h>
#include <time.h>

#include "alloc-util.h"
#include "calendarspec.h"
#include "env-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "io-util.h"
#include "log.h"
#include "memfd-util.h"
#include "process-util.h"
#include "string-util.h"
#include "tests.h"
#include "time-util.h"

static void _test_one(int line, const char *input, const char *output) {
        _cleanup_(calendar_spec_freep) CalendarSpec *c = NULL;
        _cleanup_free_ char *p = NULL, *q = NULL;
        usec_t u;
        int r;

        r = calendar_spec_from_string(input, &c);
        if (r < 0)
                log_error_errno(r, "Failed to parse \"%s\": %m", input);
        ASSERT_OK(r);

        ASSERT_OK(calendar_spec_to_string(c, &p));
        log_info("line %d: \"%s\" → \"%s\"%s%s", line, input, p,
                 !streq(p, output) ? " expected:" : "",
                 !streq(p, output) ? output : "");

        ASSERT_STREQ(p, output);

        u = now(CLOCK_REALTIME);
        r = calendar_spec_next_usec(c, u, &u);
        log_info("Next: %s", r < 0 ? STRERROR(r) : FORMAT_TIMESTAMP(u));
        c = calendar_spec_free(c);

        ASSERT_OK(calendar_spec_from_string(p, &c));
        ASSERT_OK(calendar_spec_to_string(c, &q));

        ASSERT_STREQ(q, p);
}
#define test_one(input, output) _test_one(__LINE__, input, output)

static void _test_next(int line, const char *input, const char *new_tz, usec_t after, usec_t expect) {
        _cleanup_(calendar_spec_freep) CalendarSpec *c = NULL;
        usec_t u;
        int r;

        SAVE_TIMEZONE;

        if (!isempty(new_tz) && !strchr(new_tz, ','))
                new_tz = strjoina(":", new_tz);

        ASSERT_OK_ZERO(set_unset_env("TZ", new_tz, /* overwrite= */ true));
        tzset();

        ASSERT_OK(calendar_spec_from_string(input, &c));

        log_info("line %d: \"%s\" new_tz=%s", line, input, strnull(new_tz));

        u = after;
        r = calendar_spec_next_usec(c, after, &u);
        log_info("At: %s", r < 0 ? STRERROR(r) : FORMAT_TIMESTAMP_STYLE(u, TIMESTAMP_US));
        if (expect != USEC_INFINITY) {
                ASSERT_OK(r);
                ASSERT_EQ(u, expect);
        } else
                ASSERT_ERROR(r, ENOENT);
}
#define test_next(input, new_tz, after, expect) _test_next(__LINE__, input,new_tz,after,expect)

TEST(timestamp) {
        char buf[FORMAT_TIMESTAMP_MAX];
        _cleanup_free_ char *t = NULL;
        _cleanup_(calendar_spec_freep) CalendarSpec *c = NULL;
        usec_t x, y;

        /* Ensure that a timestamp is also a valid calendar specification. Convert forth and back */

        x = now(CLOCK_REALTIME);

        ASSERT_NOT_NULL(format_timestamp_style(buf, sizeof buf, x, TIMESTAMP_US));
        log_info("%s", buf);
        ASSERT_OK(calendar_spec_from_string(buf, &c));
        ASSERT_OK(calendar_spec_to_string(c, &t));
        log_info("%s", t);

        ASSERT_OK(parse_timestamp(t, &y));
        ASSERT_EQ(y, x);
}

TEST(hourly_bug_4031) {
        _cleanup_(calendar_spec_freep) CalendarSpec *c = NULL;
        usec_t n, u, w;
        int r;

        ASSERT_OK(calendar_spec_from_string("hourly", &c));
        n = now(CLOCK_REALTIME);
        ASSERT_OK(r = calendar_spec_next_usec(c, n, &u));

        log_info("Now: %s (%"PRIu64")", FORMAT_TIMESTAMP_STYLE(n, TIMESTAMP_US), n);
        log_info("Next hourly: %s (%"PRIu64")", r < 0 ? STRERROR(r) : FORMAT_TIMESTAMP_STYLE(u, TIMESTAMP_US), u);

        r = ASSERT_OK(calendar_spec_next_usec(c, u, &w));
        log_info("Next hourly: %s (%"PRIu64")", r < 0 ? STRERROR(r) : FORMAT_TIMESTAMP_STYLE(w, TIMESTAMP_US), w);

        ASSERT_LT(n, u);
        ASSERT_LE(u, n + USEC_PER_HOUR);
        ASSERT_LT(u, w);
        ASSERT_LE(w, u + USEC_PER_HOUR);
}

TEST(calendar_spec_one) {
        test_one("Sat,Thu,Mon-Wed,Sat-Sun", "Mon..Thu,Sat,Sun *-*-* 00:00:00");
        test_one("Sat,Thu,Mon..Wed,Sat..Sun", "Mon..Thu,Sat,Sun *-*-* 00:00:00");
        test_one("Mon,Sun 12-*-* 2,1:23", "Mon,Sun 2012-*-* 01,02:23:00");
        test_one("Wed *-1", "Wed *-*-01 00:00:00");
        test_one("Wed-Wed,Wed *-1", "Wed *-*-01 00:00:00");
        test_one("Wed..Wed,Wed *-1", "Wed *-*-01 00:00:00");
        test_one("Wed, 17:48", "Wed *-*-* 17:48:00");
        test_one("Wednesday,", "Wed *-*-* 00:00:00");
        test_one("Wed-Sat,Tue 12-10-15 1:2:3", "Tue..Sat 2012-10-15 01:02:03");
        test_one("Wed..Sat,Tue 12-10-15 1:2:3", "Tue..Sat 2012-10-15 01:02:03");
        test_one("* *-*-* 10:30:00", "*-*-* 10:30:00");
        test_one("Sun..Sat *-*-* 10:30:00", "*-*-* 10:30:00");
        test_one("Fri..Mon *-*-* 10:30:00", "Mon,Fri..Sun *-*-* 10:30:00");
        test_one("Fri-Mon *-*-* 10:30:00", "Mon,Fri..Sun *-*-* 10:30:00");
        test_one("*-*-7 0:0:0", "*-*-07 00:00:00");
        test_one("10-15", "*-10-15 00:00:00");
        test_one("monday *-12-* 17:00", "Mon *-12-* 17:00:00");
        test_one("Mon,Fri *-*-3,1,2 *:30:45", "Mon,Fri *-*-01,02,03 *:30:45");
        test_one("12,14,13,12:20,10,30", "*-*-* 12,13,14:10,20,30:00");
        test_one("mon,fri *-1/2-1,3 *:30:45", "Mon,Fri *-01/2-01,03 *:30:45");
        test_one("03-05 08:05:40", "*-03-05 08:05:40");
        test_one("08:05:40", "*-*-* 08:05:40");
        test_one("05:40", "*-*-* 05:40:00");
        test_one("Sat,Sun 12-05 08:05:40", "Sat,Sun *-12-05 08:05:40");
        test_one("Sat,Sun 08:05:40", "Sat,Sun *-*-* 08:05:40");
        test_one("2003-03-05 05:40", "2003-03-05 05:40:00");
        test_one("2003-03-05", "2003-03-05 00:00:00");
        test_one("03-05", "*-03-05 00:00:00");
        test_one("hourly", "*-*-* *:00:00");
        test_one("daily", "*-*-* 00:00:00");
        test_one("monthly", "*-*-01 00:00:00");
        test_one("weekly", "Mon *-*-* 00:00:00");
        test_one("minutely", "*-*-* *:*:00");
        test_one("quarterly", "*-01,04,07,10-01 00:00:00");
        test_one("semi-annually", "*-01,07-01 00:00:00");
        test_one("annually", "*-01-01 00:00:00");
        test_one("*:2/3", "*-*-* *:02/3:00");
        test_one("2015-10-25 01:00:00 uTc", "2015-10-25 01:00:00 UTC");
        test_one("2015-10-25 01:00:00 Asia/Vladivostok", "2015-10-25 01:00:00 Asia/Vladivostok");
        test_one("weekly Pacific/Auckland", "Mon *-*-* 00:00:00 Pacific/Auckland");
        test_one("2016-03-27 03:17:00.4200005", "2016-03-27 03:17:00.420001");
        test_one("2016-03-27 03:17:00/0.42", "2016-03-27 03:17:00/0.420000");
        test_one("9..11,13:00,30", "*-*-* 09..11,13:00,30:00");
        test_one("1..3-1..3 1..3:1..3", "*-01..03-01..03 01..03:01..03:00");
        test_one("00:00:1.125..2.125", "*-*-* 00:00:01.125000..02.125000");
        test_one("00:00:1.0..3.8", "*-*-* 00:00:01..03");
        test_one("00:00:01..03", "*-*-* 00:00:01..03");
        test_one("00:00:01/2,02..03", "*-*-* 00:00:01/2,02..03");
        test_one("*:4,30:0..3", "*-*-* *:04,30:00..03");
        test_one("*:4,30:0/1", "*-*-* *:04,30:*");
        test_one("*:4,30:0/1,3,5", "*-*-* *:04,30:*");
        test_one("*-*~1 Utc", "*-*~01 00:00:00 UTC");
        test_one("*-*~05,3 ", "*-*~03,05 00:00:00");
        test_one("*-*~* 00:00:00", "*-*-* 00:00:00");
        test_one("Monday", "Mon *-*-* 00:00:00");
        test_one("Monday *-*-*", "Mon *-*-* 00:00:00");
        test_one("*-*-*", "*-*-* 00:00:00");
        test_one("*:*:*", "*-*-* *:*:*");
        test_one("*:*", "*-*-* *:*:00");
        test_one("12:*", "*-*-* 12:*:00");
        test_one("*:30", "*-*-* *:30:00");
        test_one("93..00-*-*", "1993..2000-*-* 00:00:00");
        test_one("00..07-*-*", "2000..2007-*-* 00:00:00");
        test_one("*:20..39/5", "*-*-* *:20..35/5:00");
        test_one("00:00:20..40/1", "*-*-* 00:00:20..40");
        test_one("*~03/1,03..05", "*-*~03/1,03..05 00:00:00");
        /* UNIX timestamps are always UTC */
        test_one("@1493187147", "2017-04-26 06:12:27 UTC");
        test_one("@1493187147 UTC", "2017-04-26 06:12:27 UTC");
        test_one("@0", "1970-01-01 00:00:00 UTC");
        test_one("@0 UTC", "1970-01-01 00:00:00 UTC");
        test_one("*:05..05", "*-*-* *:05:00");
        test_one("*:05..10/6", "*-*-* *:05:00");
}

TEST(calendar_spec_next) {
        test_next("2016-03-27 03:17:00", "", 12345, 1459048620000000);
        test_next("2016-03-27 03:17:00", "Europe/Berlin", 12345, 1459041420000000);
        test_next("2016-03-27 03:17:00", "Europe/Helsinki", 12345, -1);
        test_next("2016-03-27 03:17:00 UTC", NULL, 12345, 1459048620000000);
        test_next("2016-03-27 03:17:00 UTC", "", 12345, 1459048620000000);
        test_next("2016-03-27 03:17:00 UTC", "Europe/Berlin", 12345, 1459048620000000);
        test_next("2016-03-27 03:17:00 UTC", "Europe/Helsinki", 12345, 1459048620000000);
        test_next("2016-03-27 03:17:00.420000001 UTC", "Europe/Helsinki", 12345, 1459048620420000);
        test_next("2016-03-27 03:17:00.4200005 UTC", "Europe/Helsinki", 12345, 1459048620420001);
        test_next("2015-11-13 09:11:23.42", "Europe/Helsinki", 12345, 1447398683420000);
        test_next("2015-11-13 09:11:23.42/1.77", "Europe/Helsinki", 1447398683420000, 1447398685190000);
        test_next("2015-11-13 09:11:23.42/1.77", "Europe/Helsinki", 1447398683419999, 1447398683420000);
        test_next("Sun 16:00:00", "Europe/Berlin", 1456041600123456, 1456066800000000);
        test_next("*-04-31", "", 12345, -1);
        test_next("2016-02~01 UTC", "", 12345, 1456704000000000);
        test_next("Mon 2017-05~01..07 UTC", "", 12345, 1496016000000000);
        test_next("Mon 2017-05~07/1 UTC", "", 12345, 1496016000000000);
        test_next("*-*-01/5 04:00:00 UTC", "", 1646010000000000, 1646107200000000);
        test_next("*-01/7-01 04:00:00 UTC", "", 1664607600000000, 1672545600000000);
        /* The repetition overflows into a larger time unit, so all smaller units must be reset,
         * e.g. 23:63 is normalized to 00:03 of the next day, which must become 00:00 */
        test_next("*-*-* *:00/7:00 UTC", "", 1646607420000000, 1646607600000000);
        test_next("*-*-* *:00/7:00 UTC", "", 1646611020000000, 1646611200000000);
        test_next("*-*-* *:00/7:00 UTC", "", 1651363020000000, 1651363200000000);
        test_next("*-*-* *:00/7:00 UTC", "", 1672531020000000, 1672531200000000);
        test_next("*-*-* 00/5:00:00 UTC", "", 1646604000000000, 1646611200000000);
        test_next("*-*-* 00/5:00:00 UTC", "", 1651356000000000, 1651363200000000);
        test_next("*-*-* 00/5:00:00 UTC", "", 1672524000000000, 1672531200000000);
        test_next("*-*-* *:*:00/7 UTC", "", 1646564397000000, 1646564400000000);
        test_next("*-*-* *:*:00/7 UTC", "", 1646611197000000, 1646611200000000);
        test_next("*-*-* *:*:00/7 UTC", "", 1651363197000000, 1651363200000000);
        test_next("*-*-* *:*:00/7 UTC", "", 1672531197000000, 1672531200000000);
        test_next("*-*-* *:*:00,10.5/40 UTC", "", 1646560851000000, 1646560860000000);
        /* June 2023 is reset to January 1, which must not keep the DST flag of June */
        test_next("*-02/8-10 00:00:50", "Europe/Berlin", 1667257200000000, 1675983650000000);
        test_next("2017-08-06 9,11,13,15,17:00 UTC", "", 1502029800000000, 1502031600000000);
        test_next("2017-08-06 9..17/2:00 UTC", "", 1502029800000000, 1502031600000000);
        test_next("2016-12-* 3..21/6:00 UTC", "", 1482613200000001, 1482634800000000);
        test_next("2017-09-24 03:30:00 Pacific/Auckland", "", 12345, 1506177000000000);
        /* Due to daylight saving time - 2017-09-24 02:30:00 does not exist */
        test_next("2017-09-24 02:30:00 Pacific/Auckland", "", 12345, -1);
        test_next("2017-04-02 02:30:00 Pacific/Auckland", "", 12345, 1491053400000000);
        /* Confirm that even though it's a time change here (backward) 02:30 happens only once */
        test_next("2017-04-02 02:30:00 Pacific/Auckland", "", 1491053400000000, -1);
        test_next("2017-04-02 03:30:00 Pacific/Auckland", "", 12345, 1491060600000000);
        /* Confirm that timezones in the Spec work regardless of current timezone */
        test_next("2017-09-09 20:42:00 Pacific/Auckland", "", 12345, 1504946520000000);
        test_next("2017-09-09 20:42:00 Pacific/Auckland", "Europe/Helsinki", 12345, 1504946520000000);
        /* Check that we don't start looping if mktime() moves us backwards */
        test_next("Sun *-*-* 01:00:00 Europe/Dublin", "", 1616412478000000, 1617494400000000);
        test_next("Sun *-*-* 01:00:00 Europe/Dublin", "IST", 1616412478000000, 1617494400000000);
        /* Europe/Dublin TZ that moves DST backwards */
        test_next("hourly", "IST-1GMT-0,M10.5.0/1,M3.5.0/1", 1743292800000000, 1743296400000000);
        /* Check when the year changes, see issue #40260 */
        test_next("*-*-1/11 23:00:00 UTC", "", 1763938800000000, 1764630000000000);
        test_next("*-*-1/11 23:00:00 UTC", "", 1766530800000000, 1767308400000000);
}

TEST(calendar_spec_from_string) {
        CalendarSpec *c;

        ASSERT_ERROR(calendar_spec_from_string("*", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("* ", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("* UTC", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("*  UTC", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("test", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string(" utc", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("    ", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("7", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("121212:1:2", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("2000-03-05.23 00:00:00", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("2000-03-05 00:00.1:00", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("00:00:00/0.00000001", &c), ERANGE);
        ASSERT_ERROR(calendar_spec_from_string("00:00:00.0..00.9", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("2016~11-22", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("*-*~5/5", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("Monday.. 12:00", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("Monday..", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("-00:+00/-5", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("00:+00/-5", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("2016- 11- 24 12: 30: 00", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("*~29", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("*~16..31", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("12..1/2-*", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("20/4:00", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("00:00/60", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("00:00:2300", &c), ERANGE);
        ASSERT_ERROR(calendar_spec_from_string("00:00:18446744073709551615", &c), ERANGE);
        ASSERT_ERROR(calendar_spec_from_string("@88588582097858858", &c), ERANGE);
        ASSERT_ERROR(calendar_spec_from_string("*:4,30:*,5", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("*:4,30:5,*", &c), EINVAL);
        ASSERT_ERROR(calendar_spec_from_string("*:4,30:*\n", &c), EINVAL);
}

/* Fork a child with stderr redirected to a memfd, invoke calendar_spec_from_string_full()
 * with warn=true, wait, then return the memfd rewound to 0. */
static int run_in_child_capture_stderr(const char *spec) {
        _cleanup_close_ int memfd = ASSERT_OK(memfd_new("calendarspec-warn-test"));

        int r = pidref_safe_fork_full(
                        "(calendarspec-warn)",
                        (const int[3]) { -1, -1, memfd },
                        /* except_fds= */ NULL, /* n_except_fds= */ 0,
                        FORK_WAIT|FORK_LOG|FORK_REARRANGE_STDIO,
                        /* ret= */ NULL);
        ASSERT_OK(r);

        if (r == 0) {
                /* log.c may have inherited a console fd that no longer points at stderr. */
                log_close();
                log_set_target_and_open(LOG_TARGET_CONSOLE);
                log_set_max_level(LOG_WARNING);

                _cleanup_(calendar_spec_freep) CalendarSpec *c = NULL;
                (void) calendar_spec_from_string_full(spec, &c, /* warn_on_weekday_mismatch= */ true);
                /* Write PARSE_OK to stderr as a positive anchor. */
                fputs("PARSE_OK\n", stderr);
                _exit(0);
        }

        ASSERT_OK_ZERO_ERRNO(lseek(memfd, 0, SEEK_SET));
        return TAKE_FD(memfd);
}

TEST(calendar_spec_weekday_conflict) {
        char buf[4096];
        ssize_t n;

        /* Case 1: conflicting weekday — warning must be emitted */
        {
                _cleanup_close_ int fd = run_in_child_capture_stderr("Thu 2027-01-01");
                n = ASSERT_OK_POSITIVE(loop_read(fd, buf, sizeof(buf) - 1, /* do_poll= */ false));
                buf[n] = '\0';
                /* Check date, weekday text and warning phrase are present. */
                ASSERT_NOT_NULL(strstr(buf, "2027-01-01"));
                ASSERT_NOT_NULL(strstr(buf, "which is a Fri"));
                ASSERT_NOT_NULL(strstr(buf, "will never elapse"));
        }

        /* Case 2: correct weekday — no warning */
        {
                _cleanup_close_ int fd = run_in_child_capture_stderr("Fri 2027-01-01");
                n = loop_read(fd, buf, sizeof(buf) - 1, /* do_poll= */ false);
                /* Ensure child wrote PARSE_OK. */
                ASSERT_OK(n);
                buf[MAX(n, (ssize_t)0)] = '\0';
                ASSERT_NOT_NULL(strstr(buf, "PARSE_OK"));
                ASSERT_NULL(strstr(buf, "will never elapse"));
        }

        /* Case 3: wildcard date — no static conflict, no warning */
        {
                _cleanup_close_ int fd = run_in_child_capture_stderr("Thu *-*-*");
                n = loop_read(fd, buf, sizeof(buf) - 1, /* do_poll= */ false);
                /* Ensure child wrote PARSE_OK. */
                ASSERT_OK(n);
                buf[MAX(n, (ssize_t)0)] = '\0';
                ASSERT_NOT_NULL(strstr(buf, "PARSE_OK"));
                ASSERT_NULL(strstr(buf, "will never elapse"));
        }
}

static int intro(void) {
        /* Tests have hard-coded results that do not expect a specific timezone to be set by the caller */
        ASSERT_OK_ERRNO(unsetenv("TZ"));

        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_INFO, intro);
