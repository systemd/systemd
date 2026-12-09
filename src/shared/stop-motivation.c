/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-daemon.h" /* IWYU pragma: keep */

#include "stop-motivation.h"
#include "string-table.h"

static const char* const stop_motivation_table[_STOP_MOTIVATION_MAX] = {
        [STOP_MOTIVATION_RESTART]     = "restart",
        [STOP_MOTIVATION_SWITCH_ROOT] = "switch-root",
        [STOP_MOTIVATION_EXIT]        = "exit",
        [STOP_MOTIVATION_SOFT_REBOOT] = "soft-reboot",
        [STOP_MOTIVATION_KEXEC]       = "kexec",
        [STOP_MOTIVATION_REBOOT]      = "reboot",
        [STOP_MOTIVATION_HALT]        = "halt",
        [STOP_MOTIVATION_POWEROFF]    = "poweroff",
};

DEFINE_STRING_TABLE_LOOKUP_TO_STRING(stop_motivation, StopMotivation);

/* The values are public API, see sd-daemon.h */
#define ASSERT_PUBLIC_VALUE(x) \
        assert_cc(STOP_MOTIVATION_SIGQUEUE_BASE + STOP_MOTIVATION_##x == SD_STOP_MOTIVATION_##x)
ASSERT_PUBLIC_VALUE(RESTART);
ASSERT_PUBLIC_VALUE(SWITCH_ROOT);
ASSERT_PUBLIC_VALUE(EXIT);
ASSERT_PUBLIC_VALUE(SOFT_REBOOT);
ASSERT_PUBLIC_VALUE(KEXEC);
ASSERT_PUBLIC_VALUE(REBOOT);
ASSERT_PUBLIC_VALUE(HALT);
ASSERT_PUBLIC_VALUE(POWEROFF);
#undef ASSERT_PUBLIC_VALUE

int stop_motivation_to_sigqueue_value(StopMotivation m) {
        assert(m < _STOP_MOTIVATION_MAX);

        return m < 0 ? 0 : STOP_MOTIVATION_SIGQUEUE_BASE + (int) m;
}
