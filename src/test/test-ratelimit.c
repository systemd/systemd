/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <unistd.h>

#include "ratelimit.h"
#include "tests.h"
#include "time-util.h"

TEST(ratelimit_below) {
        int i;
        RateLimit ratelimit = { 1 * USEC_PER_SEC, 10 };

        for (i = 0; i < 10; i++)
                ASSERT_TRUE(ratelimit_below(&ratelimit));
        ASSERT_FALSE(ratelimit_below(&ratelimit));
        sleep(1);
        for (i = 0; i < 10; i++)
                ASSERT_TRUE(ratelimit_below(&ratelimit));

        ratelimit = (const RateLimit) { 0, 10 };
        for (i = 0; i < 10000; i++)
                ASSERT_TRUE(ratelimit_below(&ratelimit));
}

TEST(ratelimit_num_dropped) {
        int i;
        RateLimit ratelimit = { 1 * USEC_PER_SEC, 10 };

        for (i = 0; i < 10; i++) {
                ASSERT_TRUE(ratelimit_below(&ratelimit));
                ASSERT_EQ(ratelimit_num_dropped(&ratelimit), 0U);
        }
        ASSERT_FALSE(ratelimit_below(&ratelimit));
        ASSERT_EQ(ratelimit_num_dropped(&ratelimit), 1U);
        ASSERT_FALSE(ratelimit_below(&ratelimit));
        ASSERT_EQ(ratelimit_num_dropped(&ratelimit), 2U);
        sleep(1);
        ASSERT_TRUE(ratelimit_below(&ratelimit));
        ASSERT_EQ(ratelimit_num_dropped(&ratelimit), 0U);
}

TEST(ratelimit_exceeded_at) {
        RateLimit ratelimit = { 10 * USEC_PER_SEC, 2 };
        usec_t ts = 100 * USEC_PER_SEC;

        ASSERT_FALSE(ratelimit_exceeded_at(&ratelimit, ts));
        ASSERT_TRUE(ratelimit_below_at(&ratelimit, ts));
        ASSERT_TRUE(ratelimit_below_at(&ratelimit, ts + 1));
        ASSERT_FALSE(ratelimit_exceeded_at(&ratelimit, ts + 2));
        ASSERT_FALSE(ratelimit_below_at(&ratelimit, ts + 9 * USEC_PER_SEC));
        ASSERT_TRUE(ratelimit_exceeded_at(&ratelimit, ts + 9 * USEC_PER_SEC));
        ASSERT_TRUE(ratelimit_exceeded_at(&ratelimit, ts + 10 * USEC_PER_SEC));

        /* The window opened by the first event ends, and with it the excess */
        ASSERT_FALSE(ratelimit_exceeded_at(&ratelimit, ts + 10 * USEC_PER_SEC + 1));

        /* … unless it is restarted when the limit is exceeded, which keeps the count */
        ratelimit_restart_window_at(&ratelimit, ts + 9 * USEC_PER_SEC);
        ASSERT_TRUE(ratelimit_exceeded_at(&ratelimit, ts + 19 * USEC_PER_SEC));
        ASSERT_FALSE(ratelimit_exceeded_at(&ratelimit, ts + 19 * USEC_PER_SEC + 1));
        ASSERT_TRUE(ratelimit_below_at(&ratelimit, ts + 19 * USEC_PER_SEC + 1));

        /* Unconfigured rate limits are never exceeded */
        ratelimit = RATELIMIT_OFF;
        for (unsigned i = 0; i < 20; i++)
                ASSERT_TRUE(ratelimit_below_at(&ratelimit, ts));
        ASSERT_FALSE(ratelimit_exceeded_at(&ratelimit, ts));
}

DEFINE_TEST_MAIN(LOG_INFO);
