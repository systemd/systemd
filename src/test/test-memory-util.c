/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/uio.h>

#include "memory-util.h"
#include "tests.h"

TEST(eqzero) {
        const uint32_t zeros[] = {0, 0, 0};
        const uint32_t ones[] = {1, 1};
        const uint32_t mixed[] = {0, 1, 0, 0, 0};
        const uint8_t longer[] = {[55] = 255};

        ASSERT_TRUE(eqzero(zeros));
        ASSERT_FALSE(eqzero(ones));
        ASSERT_FALSE(eqzero(mixed));
        ASSERT_FALSE(eqzero(longer));
}

static void my_destructor(struct iovec *iov, size_t n) {
        /* not really a destructor, just something we can use to check if the destruction worked */
        memset(iov, 'y', sizeof(struct iovec) * n);
}

TEST(cleanup_array) {
        struct iovec *iov, *saved_iov;
        size_t n, saved_n;

        n = 7;
        iov = new(struct iovec, n);
        ASSERT_NOT_NULL(iov);

        memset(iov, 'x', sizeof(struct iovec) * n);

        saved_iov = iov;
        saved_n = n;

        {
                ASSERT_MEMEQ_BYTE('x', saved_iov, sizeof(struct iovec) * saved_n);
                ASSERT_NOT_NULL(iov);
                ASSERT_GT(n, 0U);

                CLEANUP_ARRAY(iov, n, my_destructor);

                ASSERT_MEMEQ_BYTE('x', saved_iov, sizeof(struct iovec) * saved_n);
                ASSERT_NOT_NULL(iov);
                ASSERT_GT(n, 0U);
        }

        ASSERT_MEMEQ_BYTE('y', saved_iov, sizeof(struct iovec) * saved_n);
        ASSERT_NULL(iov);
        ASSERT_EQ(n, 0U);

        free(saved_iov);
}

TEST(page_align) {
        ASSERT_EQ(PAGE_ALIGN(page_size() - 1), page_size());
        ASSERT_EQ(PAGE_ALIGN(page_size()    ), page_size());
        ASSERT_EQ(PAGE_ALIGN(page_size() + 1), page_size() * 2);
        ASSERT_EQ(PAGE_ALIGN(page_size() * 123 - 1), page_size() * 123);
        ASSERT_EQ(PAGE_ALIGN(page_size() * 123    ), page_size() * 123);
        ASSERT_EQ(PAGE_ALIGN(page_size() * 123 + 1), page_size() * 124);
        ASSERT_EQ(PAGE_ALIGN(SIZE_MAX - page_size() - 1), SIZE_MAX - page_size() + 1);
        ASSERT_EQ(PAGE_ALIGN(SIZE_MAX - page_size()    ), SIZE_MAX - page_size() + 1);
        ASSERT_EQ(PAGE_ALIGN(SIZE_MAX - page_size() + 1), SIZE_MAX - page_size() + 1);
        ASSERT_EQ(PAGE_ALIGN(SIZE_MAX - page_size() + 2), SIZE_MAX); /* overflow */
        ASSERT_EQ(PAGE_ALIGN(SIZE_MAX), SIZE_MAX); /* overflow */

        ASSERT_EQ(PAGE_ALIGN_U64(page_size() - 1), page_size());
        ASSERT_EQ(PAGE_ALIGN_U64(page_size()    ), page_size());
        ASSERT_EQ(PAGE_ALIGN_U64(page_size() + 1), page_size() * 2);
        ASSERT_EQ(PAGE_ALIGN_U64(page_size() * 123 - 1), page_size() * 123);
        ASSERT_EQ(PAGE_ALIGN_U64(page_size() * 123    ), page_size() * 123);
        ASSERT_EQ(PAGE_ALIGN_U64(page_size() * 123 + 1), page_size() * 124);
        ASSERT_EQ(PAGE_ALIGN_U64(UINT64_MAX - page_size() - 1), UINT64_MAX - page_size() + 1);
        ASSERT_EQ(PAGE_ALIGN_U64(UINT64_MAX - page_size()    ), UINT64_MAX - page_size() + 1);
        ASSERT_EQ(PAGE_ALIGN_U64(UINT64_MAX - page_size() + 1), UINT64_MAX - page_size() + 1);
        ASSERT_EQ(PAGE_ALIGN_U64(UINT64_MAX - page_size() + 2), UINT64_MAX); /* overflow */
        ASSERT_EQ(PAGE_ALIGN_U64(UINT64_MAX), UINT64_MAX); /* overflow */

        ASSERT_EQ(PAGE_ALIGN_DOWN(page_size() - 1), 0U);
        ASSERT_EQ(PAGE_ALIGN_DOWN(page_size()    ), page_size());
        ASSERT_EQ(PAGE_ALIGN_DOWN(page_size() + 1), page_size());
        ASSERT_EQ(PAGE_ALIGN_DOWN(page_size() * 123 - 1), page_size() * 122);
        ASSERT_EQ(PAGE_ALIGN_DOWN(page_size() * 123    ), page_size() * 123);
        ASSERT_EQ(PAGE_ALIGN_DOWN(page_size() * 123 + 1), page_size() * 123);
        ASSERT_EQ(PAGE_ALIGN_DOWN(SIZE_MAX - page_size() - 1), SIZE_MAX - page_size() * 2 + 1);
        ASSERT_EQ(PAGE_ALIGN_DOWN(SIZE_MAX - page_size()    ), SIZE_MAX - page_size() * 2 + 1);
        ASSERT_EQ(PAGE_ALIGN_DOWN(SIZE_MAX - page_size() + 1), SIZE_MAX - page_size() + 1);
        ASSERT_EQ(PAGE_ALIGN_DOWN(SIZE_MAX - page_size() + 2), SIZE_MAX - page_size() + 1);

        ASSERT_EQ(PAGE_ALIGN_DOWN_U64(page_size() - 1), 0U);
        ASSERT_EQ(PAGE_ALIGN_DOWN_U64(page_size()    ), page_size());
        ASSERT_EQ(PAGE_ALIGN_DOWN_U64(page_size() + 1), page_size());
        ASSERT_EQ(PAGE_ALIGN_DOWN_U64(page_size() * 123 - 1), page_size() * 122);
        ASSERT_EQ(PAGE_ALIGN_DOWN_U64(page_size() * 123    ), page_size() * 123);
        ASSERT_EQ(PAGE_ALIGN_DOWN_U64(page_size() * 123 + 1), page_size() * 123);
        ASSERT_EQ(PAGE_ALIGN_DOWN_U64(SIZE_MAX - page_size() - 1), SIZE_MAX - page_size() * 2 + 1);
        ASSERT_EQ(PAGE_ALIGN_DOWN_U64(SIZE_MAX - page_size()    ), SIZE_MAX - page_size() * 2 + 1);
        ASSERT_EQ(PAGE_ALIGN_DOWN_U64(SIZE_MAX - page_size() + 1), SIZE_MAX - page_size() + 1);
        ASSERT_EQ(PAGE_ALIGN_DOWN_U64(SIZE_MAX - page_size() + 2), SIZE_MAX - page_size() + 1);

        ASSERT_EQ(PAGE_OFFSET(page_size() - 1), page_size() - 1);
        ASSERT_EQ(PAGE_OFFSET(page_size()    ), 0U);
        ASSERT_EQ(PAGE_OFFSET(page_size() + 1), 1U);
        ASSERT_EQ(PAGE_OFFSET(page_size() * 123 - 1), page_size() - 1);
        ASSERT_EQ(PAGE_OFFSET(page_size() * 123    ), 0U);
        ASSERT_EQ(PAGE_OFFSET(page_size() * 123 + 1), 1U);
        ASSERT_EQ(PAGE_OFFSET(SIZE_MAX - page_size() - 1), page_size() - 2);
        ASSERT_EQ(PAGE_OFFSET(SIZE_MAX - page_size()    ), page_size() - 1);
        ASSERT_EQ(PAGE_OFFSET(SIZE_MAX - page_size() + 1), 0U);
        ASSERT_EQ(PAGE_OFFSET(SIZE_MAX - page_size() + 2), 1U);

        ASSERT_EQ(PAGE_OFFSET_U64(page_size() - 1), page_size() - 1);
        ASSERT_EQ(PAGE_OFFSET_U64(page_size()    ), 0U);
        ASSERT_EQ(PAGE_OFFSET_U64(page_size() + 1), 1U);
        ASSERT_EQ(PAGE_OFFSET_U64(page_size() * 123 - 1), page_size() - 1);
        ASSERT_EQ(PAGE_OFFSET_U64(page_size() * 123    ), 0U);
        ASSERT_EQ(PAGE_OFFSET_U64(page_size() * 123 + 1), 1U);
        ASSERT_EQ(PAGE_OFFSET_U64(UINT64_MAX - page_size() - 1), page_size() - 2);
        ASSERT_EQ(PAGE_OFFSET_U64(UINT64_MAX - page_size()    ), page_size() - 1);
        ASSERT_EQ(PAGE_OFFSET_U64(UINT64_MAX - page_size() + 1), 0U);
        ASSERT_EQ(PAGE_OFFSET_U64(UINT64_MAX - page_size() + 2), 1U);
}

TEST(memcpy_suffix0) {
        char buf[6];
        uint8_t u[3];
        void *v = buf;

        /* The returned pointer must have the type of the destination (with arrays decayed) */
        assert_cc(__builtin_types_compatible_p(typeof(memcpy_suffix0(buf, "", 0)), char*));
        assert_cc(__builtin_types_compatible_p(typeof(memcpy_suffix0(buf + 1, "", 0)), char*));
        assert_cc(__builtin_types_compatible_p(typeof(memcpy_suffix0(u, "", 0)), uint8_t*));
        assert_cc(__builtin_types_compatible_p(typeof(memcpy_suffix0(v, "", 0)), void*));

        memset(buf, 'x', sizeof(buf));
        ASSERT_PTR_EQ(memcpy_suffix0(buf, "abcd", 4), buf);
        ASSERT_STREQ(buf, "abcd");
        ASSERT_EQ(buf[5], 'x');

        memset(buf, 'x', sizeof(buf));
        ASSERT_PTR_EQ(memcpy_suffix0(buf + 1, "zz", 2), buf + 1);
        ASSERT_EQ(buf[0], 'x');
        ASSERT_STREQ(buf + 1, "zz");
        ASSERT_EQ(buf[4], 'x');

        /* NULL source is OK if there's nothing to copy */
        memset(buf, 'x', sizeof(buf));
        ASSERT_PTR_EQ(memcpy_suffix0(buf, NULL, 0), buf);
        ASSERT_STREQ(buf, "");
        ASSERT_EQ(buf[1], 'x');

        memset(u, 0xff, sizeof(u));
        uint8_t *q = memcpy_suffix0(u, "\x01\x02", 2);
        ASSERT_PTR_EQ(q, u);
        ASSERT_EQ(u[0], 1);
        ASSERT_EQ(u[1], 2);
        ASSERT_EQ(u[2], 0);

        memset(buf, 'x', sizeof(buf));
        ASSERT_PTR_EQ(memcpy_suffix0(v, "q", 1), v);
        ASSERT_STREQ(buf, "q");
        ASSERT_EQ(buf[2], 'x');
}

TEST(memeq_constant_time) {
        ASSERT_TRUE(memeq_constant_time(NULL, NULL, 0));
        ASSERT_TRUE(memeq_constant_time("foo", "bar", 0));
        ASSERT_TRUE(memeq_constant_time("foo", "foo", 3));
        ASSERT_TRUE(memeq_constant_time("foox", "fooy", 3));
        ASSERT_FALSE(memeq_constant_time("foo", "fob", 3));
        ASSERT_FALSE(memeq_constant_time("foo", "goo", 3));
}

DEFINE_TEST_MAIN(LOG_INFO);
