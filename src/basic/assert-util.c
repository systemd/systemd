/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdio.h>
#include <stdlib.h>

#include "assert-util.h"
#include "errno-util.h"
#include "log.h"

/* Akin to glibc's __abort_msg; which is private and we hence cannot use here. If an abort happened, this
 * will contain a pointer to the formatted error message. Debuggers, core dump analyzers, and post-mortem
 * analysis tools can extract the cause of a crash from the program core dump. */
static char _used_ _unused_ *log_abort_msg = NULL;

static void log_assert(
        int level,
        const char *text,
        const char *file,
        int line,
        const char *func,
        const build_id_ref *build_id,
        const char *format) {

        static char buffer[LINE_MAX];

        if (_likely_(LOG_PRI(level) > log_get_max_level()))
                return;

        DISABLE_WARNING_FORMAT_NONLITERAL;
        (void) snprintf(buffer, sizeof buffer, format, text, file, line, func);
        REENABLE_WARNING;

        log_abort_msg = buffer;

        log_dispatch_internal(level, /* error= */ 0, file, line, func, build_id, /* object_field= */ NULL, /* object= */ NULL, /* extra_field= */ NULL, /* extra= */ NULL, buffer);
}

_noreturn_ void log_assert_failed(const char *text, const char *file, int line, const char *func, const build_id_ref *build_id) {
        log_assert(LOG_CRIT, text, file, line, func, build_id,
                   "Assertion '%s' failed at %s:%u, function %s(). Aborting.");
        abort();
}

_noreturn_ void log_assert_failed_unreachable(const char *file, int line, const char *func, const build_id_ref *build_id) {
        log_assert(LOG_CRIT, "Code should not be reached", file, line, func, build_id,
                   "%s at %s:%u, function %s(). Aborting. 💥");
        abort();
}

void log_assert_failed_return(const char *text, const char *file, int line, const char *func, const build_id_ref *build_id) {
        /* log_get_assert_return_is_critical is a weak symbol. It may be NULL. */
        if (log_get_assert_return_is_critical && log_get_assert_return_is_critical())
                log_assert_failed(text, file, line, func, build_id);

        PROTECT_ERRNO;
        log_assert(LOG_DEBUG, text, file, line, func, build_id,
                   "Assertion '%s' failed at %s:%u, function %s(), ignoring.");
}
