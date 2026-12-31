/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "hashmap.h"
#include "list.h"
#include "logind.h"
#include "logind-seat.h"
#include "logind-session.h"
#include "logind-user.h"
#include "tests.h"

#define TS(x) ((dual_timestamp) { .realtime = 1000 + (x), .monotonic = (x) })

static void check_idle_hint(
                Session *sessions,
                size_t n_sessions,
                bool expected,
                usec_t expected_monotonic) {

        /* The combined idle hint must not depend on the order of the sessions, hence check both directions. */
        FOREACH_ELEMENT(reverse, ((const bool[]) { false, true })) {
                _cleanup_hashmap_free_ Hashmap *by_id = NULL;
                Seat seat = {};
                User user = {};
                dual_timestamp ts;

                for (size_t i = 0; i < n_sessions; i++) {
                        Session *s = sessions + (*reverse ? n_sessions - 1 - i : i);

                        LIST_PREPEND(sessions_by_seat, seat.sessions, s);
                        LIST_PREPEND(sessions_by_user, user.sessions, s);
                        ASSERT_OK(hashmap_ensure_put(&by_id, &string_hash_ops, s->id, s));
                }

                ASSERT_EQ(seat_get_idle_hint(&seat, &ts), expected);
                ASSERT_EQ(ts.monotonic, expected_monotonic);

                ASSERT_EQ(user_get_idle_hint(&user, &ts), expected);
                ASSERT_EQ(ts.monotonic, expected_monotonic);

                /* The manager falls back to its initialization time if there's no other timestamp */
                Manager m = { .sessions = by_id, .init_ts = TS(1) };
                ASSERT_EQ(manager_get_idle_hint(&m, &ts), expected);
                ASSERT_EQ(ts.monotonic, expected_monotonic > 0 ? expected_monotonic : m.init_ts.monotonic);
        }
}

#define SESSION(_id, _class, _idle, _ts)                \
        {                                               \
                .id = (char*) (_id),                    \
                .class = (_class),                      \
                .type = SESSION_WAYLAND,                \
                .idle_hint = (_idle),                   \
                .idle_hint_timestamp = (_ts),           \
        }

TEST(all_idle) {
        /* If everything is idle, we are idle since the last session became idle */
        Session sessions[] = {
                SESSION("1", SESSION_USER,    true, TS(10)),
                SESSION("2", SESSION_GREETER, true, TS(30)),
                SESSION("3", SESSION_USER,    true, TS(20)),
        };

        check_idle_hint(sessions, ELEMENTSOF(sessions), /* expected= */ true, /* expected_monotonic= */ 30);
}

TEST(not_idle) {
        /* If multiple sessions are not idle, the oldest timestamp of those counts */
        Session sessions[] = {
                SESSION("1", SESSION_USER, true,  TS(10)),
                SESSION("2", SESSION_USER, false, TS(20)),
                SESSION("3", SESSION_USER, false, TS(30)),
        };

        check_idle_hint(sessions, ELEMENTSOF(sessions), /* expected= */ false, /* expected_monotonic= */ 20);
}

TEST(class_cannot_idle) {
        /* Sessions whose class doesn't know the idle concept must not have any effect */
        Session sessions[] = {
                SESSION("1", SESSION_BACKGROUND, false, DUAL_TIMESTAMP_NULL),
                SESSION("2", SESSION_USER,       true,  TS(10)),
                SESSION("3", SESSION_MANAGER,    false, TS(5)),
        };

        check_idle_hint(sessions, ELEMENTSOF(sessions), /* expected= */ true, /* expected_monotonic= */ 10);
}

TEST(unset_timestamp) {
        /* Sessions that never changed their idle hint have no timestamp, which must not mask the others */
        Session sessions[] = {
                SESSION("1", SESSION_USER, false, DUAL_TIMESTAMP_NULL),
                SESSION("2", SESSION_USER, false, TS(30)),
                SESSION("3", SESSION_USER, false, TS(20)),
        };

        check_idle_hint(sessions, ELEMENTSOF(sessions), /* expected= */ false, /* expected_monotonic= */ 20);
        check_idle_hint(sessions, 1, /* expected= */ false, /* expected_monotonic= */ 0);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
