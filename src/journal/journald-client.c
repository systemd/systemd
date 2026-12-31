/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "alloc-util.h"
#include "cgroup-util.h"
#include "errno-util.h"
#include "journal-internal.h"
#include "journald-client.h"
#include "journald-context.h"
#include "log.h"
#include "log-ratelimit.h"
#include "nulstr-util.h"
#include "pcre2-util.h"
#include "set.h"
#include "string-util.h"
#include "strv.h"
#include "time-util.h"

/* Limits on the resources we spend on filtering: the size of all compiled patterns of a client taken together,
 * and the CPU time spent on matching all of them against a single message. */
#define LOG_FILTER_COMPILED_SIZE_MAX (512U * 1024U)
#define LOG_FILTER_CPU_USEC_MAX (10 * USEC_PER_MSEC)

/* For how long to suspend filtering for a client after hitting one of the limits while matching */
#define LOG_FILTER_SUSPEND_USEC (1 * USEC_PER_SEC)

/* This consumes both `allow_list` and `deny_list` arguments. Hence, those arguments are not owned by the
 * caller anymore and should not be freed. */
static void client_set_filtering_patterns(ClientContext *c, Set *allow_list, Set *deny_list) {
        assert(c);

        set_free_and_replace(c->log_filter_allowed_patterns, allow_list);
        set_free_and_replace(c->log_filter_denied_patterns, deny_list);
}

static int client_parse_log_filter_nulstr(const char *nulstr, size_t len, size_t *size_left, Set **ret) {
        _cleanup_set_free_ Set *s = NULL;
        _cleanup_strv_free_ char **patterns_strv = NULL;
        int r;

        assert(nulstr);
        assert(size_left);
        assert(ret);

        patterns_strv = strv_parse_nulstr(nulstr, len);
        if (!patterns_strv)
                return log_oom_debug();

        STRV_FOREACH(pattern, patterns_strv) {
                _cleanup_(pcre2_code_freep) pcre2_code *compiled_pattern = NULL;

                r = pattern_compile_untrusted(*pattern, size_left, &compiled_pattern);
                if (r < 0)
                        return r;

                r = set_ensure_consume(&s, &pcre2_code_hash_ops_free, TAKE_PTR(compiled_pattern));
                if (r < 0)
                        return log_debug_errno(r, "Failed to insert regex into set: %m");
        }

        *ret = TAKE_PTR(s);

        return 0;
}

int client_context_read_log_filter_patterns(ClientContext *c, const char *cgroup) {
        int r;

        assert(c);

        _cleanup_free_ char *unit_cgroup = NULL;
        r = cg_path_get_unit_path(cgroup, &unit_cgroup);
        if (r < 0)
                return log_debug_errno(r, "Failed to get the unit's cgroup path for %s: %m", cgroup);

        _cleanup_free_ char *xattr = NULL;
        size_t xattr_size = 0;
        r = cg_get_xattr(unit_cgroup, "user.journald_log_filter_patterns", &xattr, &xattr_size);
        if (ERRNO_IS_NEG_XATTR_ABSENT(r)) {
                client_set_filtering_patterns(c, /* allow_list= */ NULL, /* deny_list= */ NULL);
                return 0;
        }
        if (r < 0)
                return log_debug_errno(r, "Failed to get user.journald_log_filter_patterns xattr for %s: %m", unit_cgroup);

        const char *xattr_end = xattr + xattr_size;

        /* We expect '0xff' to be present in the attribute, even if the lists are empty. We expect the
         * following:
         * - Allow list, but no deny list: 0xXX, ...., 0xff
         * - No allow list, but deny list: 0xff, 0xXX, ....
         * - Allow list, and deny list:    0xXX, ...., 0xff, 0xXX, ....
         * This is due to the fact allowed and denied patterns list are two nulstr joined together with '0xff'.
         * None of the allowed or denied nulstr have a nul-termination character.
         *
         * We do not expect both the allow list and deny list to be empty, as this condition is tested
         * before writing to xattr. */
        const char *deny_list_xattr = memchr(xattr, (char)0xff, xattr_size);
        if (!deny_list_xattr)
                return log_debug_errno(SYNTHETIC_ERRNO(EBADMSG),
                                       "Missing delimiter in cgroup user.journald_log_filter_patterns attribute.");

        size_t size_left = LOG_FILTER_COMPILED_SIZE_MAX;
        _cleanup_set_free_ Set *allow_list = NULL;
        r = client_parse_log_filter_nulstr(xattr, deny_list_xattr - xattr, &size_left, &allow_list);
        if (r < 0)
                return r;

        /* Use 'deny_list_xattr + 1' to skip '0xff'. */
        ++deny_list_xattr;
        _cleanup_set_free_ Set *deny_list = NULL;
        r = client_parse_log_filter_nulstr(deny_list_xattr, xattr_end - deny_list_xattr, &size_left, &deny_list);
        if (r < 0)
                return r;

        client_set_filtering_patterns(c, TAKE_PTR(allow_list), TAKE_PTR(deny_list));

        return 0;
}

int client_context_check_keep_log(ClientContext *c, const char *message, size_t len) {
        pcre2_code *regex;
        int r;

        if (!c || !message)
                return true;

        if (set_isempty(c->log_filter_denied_patterns) && set_isempty(c->log_filter_allowed_patterns))
                return true;

        if (now(CLOCK_MONOTONIC) < c->log_filter_suspended_until)
                return true;

        /* All patterns share the same budget. If we run out of it, keep the message: better to log too much
         * than to lose messages. Also suspend filtering for a while in that case, so that we don't spend the
         * budget again on each subsequent message. Note that we keep the patterns around, since we might not
         * be able to read them again: the process a stream was opened by might be gone already. */
        usec_t deadline = usec_add(now(CLOCK_THREAD_CPUTIME_ID), LOG_FILTER_CPU_USEC_MAX);

        SET_FOREACH(regex, c->log_filter_denied_patterns) {
                r = pattern_matches_untrusted(regex, message, len, deadline);
                if (r > 0)
                        return false;
                if (r < 0)
                        goto fail;
        }

        SET_FOREACH(regex, c->log_filter_allowed_patterns) {
                r = pattern_matches_untrusted(regex, message, len, deadline);
                if (r > 0)
                        return true;
                if (r < 0)
                        goto fail;
        }

        return set_isempty(c->log_filter_allowed_patterns);

fail:
        log_ratelimit_warning_errno(r, JOURNAL_LOG_RATELIMIT,
                                    "Failed to apply log filter patterns of %s, keeping message and suspending filtering temporarily: %m",
                                    strna(c->unit));
        c->log_filter_suspended_until = usec_add(now(CLOCK_MONOTONIC), LOG_FILTER_SUSPEND_USEC);
        return true;
}
