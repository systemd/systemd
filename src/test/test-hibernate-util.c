/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <unistd.h>

#include "fd-util.h"
#include "hibernate-util.h"
#include "memfd-util.h"
#include "memory-util.h"
#include "tests.h"

TEST(hibernation_image_present) {
        _cleanup_close_ int fd = -EBADF;
        size_t ps = page_size();

        fd = ASSERT_OK(memfd_new("test-hibernate-util"));

        /* Empty, and too short for the signature */
        ASSERT_OK_ZERO(hibernation_image_present(fd, /* offset= */ 0));
        ASSERT_OK_ERRNO(ftruncate(fd, ps - 1));
        ASSERT_OK_ZERO(hibernation_image_present(fd, /* offset= */ 0));

        /* No signature, and regular swap */
        ASSERT_OK_ERRNO(ftruncate(fd, 4 * ps));
        ASSERT_OK_ZERO(hibernation_image_present(fd, /* offset= */ 0));
        ASSERT_OK_EQ_ERRNO(pwrite(fd, "SWAPSPACE2", 10, ps - 10), 10);
        ASSERT_OK_ZERO(hibernation_image_present(fd, /* offset= */ 0));

        /* Image at the beginning of the device */
        ASSERT_OK_EQ_ERRNO(pwrite(fd, "S1SUSPEND\0", 10, ps - 10), 10);
        ASSERT_OK_POSITIVE(hibernation_image_present(fd, /* offset= */ 0));
        ASSERT_OK_ZERO(hibernation_image_present(fd, /* offset= */ 2));

        /* Image at an offset, as for swap files */
        ASSERT_OK_EQ_ERRNO(pwrite(fd, "S1SUSPEND\0", 10, 3 * ps - 10), 10);
        ASSERT_OK_POSITIVE(hibernation_image_present(fd, /* offset= */ 2));
        ASSERT_OK_ZERO(hibernation_image_present(fd, /* offset= */ 1));

        /* Beyond the end, and out of range */
        ASSERT_OK_ZERO(hibernation_image_present(fd, /* offset= */ 4));
        ASSERT_ERROR(hibernation_image_present(fd, UINT64_MAX), EOVERFLOW);
        ASSERT_ERROR(hibernation_image_present(fd, INT64_MAX / ps), EOVERFLOW);
}

static void test_invalidate_one(int fd, uint64_t offset, const char *original, const char *expected) {
        size_t ps = page_size();
        off_t end = (offset + 1) * ps;
        char buf[10];

        log_info("/* %s(%s) */", __func__, original);

        ASSERT_OK_EQ_ERRNO(pwrite(fd, original, 10, end - 20), 10);
        ASSERT_OK_EQ_ERRNO(pwrite(fd, "S1SUSPEND\0", 10, end - 10), 10);
        ASSERT_OK_POSITIVE(hibernation_image_present(fd, offset));

        ASSERT_OK_POSITIVE(hibernation_image_invalidate(fd, offset));
        ASSERT_OK_ZERO(hibernation_image_present(fd, offset));
        ASSERT_OK_EQ_ERRNO(pread(fd, buf, 10, end - 10), 10);
        ASSERT_EQ(memcmp(buf, expected, 10), 0);

        /* Nothing left to do */
        ASSERT_OK_ZERO(hibernation_image_invalidate(fd, offset));
}

TEST(hibernation_image_invalidate) {
        _cleanup_close_ int fd = -EBADF;
        size_t ps = page_size();

        fd = ASSERT_OK(memfd_new("test-hibernate-util"));

        ASSERT_OK_ZERO(hibernation_image_invalidate(fd, /* offset= */ 0));
        ASSERT_OK_ERRNO(ftruncate(fd, 4 * ps));
        ASSERT_OK_ZERO(hibernation_image_invalidate(fd, /* offset= */ 0));

        test_invalidate_one(fd, /* offset= */ 0, "SWAPSPACE2", "SWAPSPACE2");
        test_invalidate_one(fd, /* offset= */ 2, "SWAP-SPACE", "SWAP-SPACE");

        /* Never put back anything that isn't a swap signature, in particular not the one for images */
        test_invalidate_one(fd, /* offset= */ 0, "S1SUSPEND\0", "\0\0\0\0\0\0\0\0\0\0");

        ASSERT_ERROR(hibernation_image_invalidate(fd, UINT64_MAX), EOVERFLOW);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
