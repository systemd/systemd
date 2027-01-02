/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <signal.h>
#include <sys/signalfd.h>

#include "sd-daemon.h"

#include "stop-motivation.h"
#include "tests.h"

static StopMotivation decode(int signo, int code, int value) {
        return stop_motivation_from_siginfo(
                        &(const struct signalfd_siginfo) {
                                .ssi_signo = signo,
                                .ssi_code = code,
                                .ssi_int = value,
                        });
}

TEST(round_trip) {
        for (StopMotivation m = 0; m < _STOP_MOTIVATION_MAX; m++) {
                int value = stop_motivation_to_sigqueue_value(m);

                ASSERT_EQ(stop_motivation_from_string(ASSERT_NOT_NULL(stop_motivation_to_string(m))), m);
                ASSERT_GE(value, STOP_MOTIVATION_SIGQUEUE_BASE);
                ASSERT_LT(value, STOP_MOTIVATION_SIGQUEUE_END);
                ASSERT_EQ(decode(SIGTERM, SI_QUEUE, value), m);
        }

        ASSERT_EQ(stop_motivation_to_sigqueue_value(STOP_MOTIVATION_RESTART), SD_STOP_MOTIVATION_RESTART);
        ASSERT_EQ(stop_motivation_to_sigqueue_value(STOP_MOTIVATION_POWEROFF), SD_STOP_MOTIVATION_POWEROFF);

        /* No motivation means: plain kill() */
        ASSERT_EQ(stop_motivation_to_sigqueue_value(_STOP_MOTIVATION_INVALID), 0);
}

TEST(from_siginfo_invalid) {
        /* Wrong signal */
        ASSERT_EQ(decode(SIGINT, SI_QUEUE, SD_STOP_MOTIVATION_RESTART), _STOP_MOTIVATION_INVALID);
        ASSERT_EQ(decode(SIGRTMIN+18, SI_QUEUE, SD_STOP_MOTIVATION_RESTART), _STOP_MOTIVATION_INVALID);

        /* Not sent via sigqueue() */
        ASSERT_EQ(decode(SIGTERM, SI_USER, SD_STOP_MOTIVATION_RESTART), _STOP_MOTIVATION_INVALID);
        ASSERT_EQ(decode(SIGTERM, SI_KERNEL, SD_STOP_MOTIVATION_RESTART), _STOP_MOTIVATION_INVALID);

        /* Values out of range */
        int value;
        FOREACH_ARGUMENT(value,
                         INT_MIN,
                         -1,
                         0,
                         STOP_MOTIVATION_SIGQUEUE_BASE - 1,
                         STOP_MOTIVATION_SIGQUEUE_BASE + _STOP_MOTIVATION_MAX,
                         STOP_MOTIVATION_SIGQUEUE_END - 1,
                         STOP_MOTIVATION_SIGQUEUE_END,
                         INT_MAX)
                ASSERT_EQ(decode(SIGTERM, SI_QUEUE, value), _STOP_MOTIVATION_INVALID);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
