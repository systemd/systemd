/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "string-table.h"
#include "tests.h"

typedef enum Fruit {
        FRUIT_APPLE,
        FRUIT_BANANA,
        FRUIT_CHERRY,
        _FRUIT_MAX,
        _FRUIT_INVALID = -EINVAL,
} Fruit;

static const char* const fruit_table[_FRUIT_MAX] = {
        [FRUIT_APPLE]  = "apple",
        [FRUIT_BANANA] = "banana",
        [FRUIT_CHERRY] = "cherry",
};

#define APPLE  (UINT8_C(1) << FRUIT_APPLE)
#define BANANA (UINT8_C(1) << FRUIT_BANANA)
#define CHERRY (UINT8_C(1) << FRUIT_CHERRY)

#define FRUIT_ALL     (APPLE|BANANA|CHERRY)
#define FRUIT_DEFAULT (APPLE|BANANA)
#define FRUIT_INVALID UINT8_MAX

DEFINE_PRIVATE_STRING_TABLE_LOOKUP_FROM_STRING(fruit, Fruit);
DEFINE_PRIVATE_STRING_TABLE_MASK_FROM_STRING(
                fruit,
                uint8_t,
                /* all= */ FRUIT_ALL,
                /* niche= */ FRUIT_INVALID,
                /* def= */ FRUIT_DEFAULT);

TEST(fruit_mask_from_string) {
        uint8_t m;

        /* While the mask has the niche value, a plain list replaces the default … */
        m = FRUIT_INVALID;
        ASSERT_OK(fruit_mask_from_string("cherry", &m));
        ASSERT_EQ(m, CHERRY);

        /* … and a list of prefixed items modifies it */
        m = FRUIT_INVALID;
        ASSERT_OK(fruit_mask_from_string("+cherry", &m));
        ASSERT_EQ(m, FRUIT_ALL);

        m = FRUIT_INVALID;
        ASSERT_OK(fruit_mask_from_string("-banana", &m));
        ASSERT_EQ(m, APPLE);

        /* A plain item first resets, subsequent prefixed ones modify */
        m = FRUIT_INVALID;
        ASSERT_OK(fruit_mask_from_string("apple,+cherry,-apple", &m));
        ASSERT_EQ(m, CHERRY);

        /* Once resolved, i.e. for repeated uses of a command line option, plain items are added */
        m = CHERRY;
        ASSERT_OK(fruit_mask_from_string("apple", &m));
        ASSERT_EQ(m, APPLE|CHERRY);

        ASSERT_OK(fruit_mask_from_string("banana,-cherry", &m));
        ASSERT_EQ(m, APPLE|BANANA);

        /* … hence "none" adds nothing then, while "-all" clears the mask */
        ASSERT_OK(fruit_mask_from_string("none", &m));
        ASSERT_EQ(m, APPLE|BANANA);

        ASSERT_OK(fruit_mask_from_string("-all,+cherry", &m));
        ASSERT_EQ(m, CHERRY);

        /* Keywords */
        m = FRUIT_INVALID;
        ASSERT_OK(fruit_mask_from_string("all", &m));
        ASSERT_EQ(m, FRUIT_ALL);

        m = FRUIT_INVALID;
        ASSERT_OK(fruit_mask_from_string("all,-banana", &m));
        ASSERT_EQ(m, APPLE|CHERRY);

        m = FRUIT_INVALID;
        ASSERT_OK(fruit_mask_from_string("none", &m));
        ASSERT_EQ(m, 0);

        m = FRUIT_INVALID;
        ASSERT_OK(fruit_mask_from_string("none,+cherry", &m));
        ASSERT_EQ(m, CHERRY);

        /* Unknown and empty items are refused, and leave the mask untouched */
        m = FRUIT_INVALID;
        ASSERT_ERROR(fruit_mask_from_string("", &m), EINVAL);
        ASSERT_ERROR(fruit_mask_from_string("apple,kiwi", &m), EINVAL);
        ASSERT_ERROR(fruit_mask_from_string("apple,,cherry", &m), EINVAL);
        ASSERT_ERROR(fruit_mask_from_string("+", &m), EINVAL);
        ASSERT_EQ(m, FRUIT_INVALID);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
