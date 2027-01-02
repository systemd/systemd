/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <signal.h> /* IWYU pragma: keep */
#include <sys/signalfd.h>

#include "sd-daemon.h" /* IWYU pragma: keep */

#include "stop-motivation.h"
#include "string-table.h"

static const char* const stop_motivation_table[_STOP_MOTIVATION_MAX] = {
        [STOP_MOTIVATION_RESTART]           = "restart",
        [STOP_MOTIVATION_SWITCH_ROOT]       = "switch-root",
        [STOP_MOTIVATION_EXIT]              = "exit",
        [STOP_MOTIVATION_SOFT_REBOOT]       = "soft-reboot",
        [STOP_MOTIVATION_KEXEC]             = "kexec",
        [STOP_MOTIVATION_REBOOT]            = "reboot",
        [STOP_MOTIVATION_HALT]              = "halt",
        [STOP_MOTIVATION_POWEROFF]          = "poweroff",
        [STOP_MOTIVATION_AUTO_RESTART]      = "auto-restart",
        [STOP_MOTIVATION_FINAL_SWITCH_ROOT] = "final-switch-root",
        [STOP_MOTIVATION_FINAL_SOFT_REBOOT] = "final-soft-reboot",
        [STOP_MOTIVATION_FINAL_EXIT]        = "final-exit",
        [STOP_MOTIVATION_FINAL_KEXEC]       = "final-kexec",
        [STOP_MOTIVATION_FINAL_REBOOT]      = "final-reboot",
        [STOP_MOTIVATION_FINAL_HALT]        = "final-halt",
        [STOP_MOTIVATION_FINAL_POWEROFF]    = "final-poweroff",
};

DEFINE_STRING_TABLE_LOOKUP(stop_motivation, StopMotivation);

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
ASSERT_PUBLIC_VALUE(AUTO_RESTART);
ASSERT_PUBLIC_VALUE(FINAL_SWITCH_ROOT);
ASSERT_PUBLIC_VALUE(FINAL_SOFT_REBOOT);
ASSERT_PUBLIC_VALUE(FINAL_EXIT);
ASSERT_PUBLIC_VALUE(FINAL_KEXEC);
ASSERT_PUBLIC_VALUE(FINAL_REBOOT);
ASSERT_PUBLIC_VALUE(FINAL_HALT);
ASSERT_PUBLIC_VALUE(FINAL_POWEROFF);
#undef ASSERT_PUBLIC_VALUE

int stop_motivation_to_sigqueue_value(StopMotivation m) {
        assert(m < _STOP_MOTIVATION_MAX);

        return m < 0 ? 0 : STOP_MOTIVATION_SIGQUEUE_BASE + (int) m;
}

StopMotivation stop_motivation_from_siginfo(const struct signalfd_siginfo *si) {
        assert(si);

        if (si->ssi_signo != SIGTERM || si->ssi_code != SI_QUEUE)
                return _STOP_MOTIVATION_INVALID;

        if (si->ssi_int < STOP_MOTIVATION_SIGQUEUE_BASE ||
            si->ssi_int >= STOP_MOTIVATION_SIGQUEUE_BASE + _STOP_MOTIVATION_MAX)
                return _STOP_MOTIVATION_INVALID;

        return si->ssi_int - STOP_MOTIVATION_SIGQUEUE_BASE;
}
