/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#if HAVE_VALGRIND_VALGRIND_H
#  include <valgrind/valgrind.h>
#endif

#include "fd-util.h"
#include "fs-util.h"
#include "memory-util.h"
#include "sigbus.h"
#include "tests.h"

TEST(sigbus) {
        _cleanup_close_ int fd = -EBADF;
        char template[] = "/tmp/sigbus-test-XXXXXX";
        void *addr = NULL;
        uint8_t *p;

        sigbus_install();

        ASSERT_OK_EQ(sigbus_pop(&addr), 0);

        fd = ASSERT_OK_ERRNO(mkostemp(template, O_RDWR|O_CREAT|O_EXCL));
        ASSERT_OK_ERRNO(unlink(template));
        ASSERT_OK(posix_fallocate_loop(fd, /* offset= */ 0, page_size() * 8)); /* NOLINT (posix-return) */

        size_t map_size = page_size() * 16;
        p = mmap(NULL, map_size, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
        ASSERT_TRUE(p != MAP_FAILED);

        ASSERT_OK_EQ(sigbus_pop(&addr), 0);

        p[0] = 0xFF;
        ASSERT_OK_EQ(sigbus_pop(&addr), 0);

        p[page_size()] = 0xFF;
        ASSERT_OK_EQ(sigbus_pop(&addr), 0);

        p[page_size()*8] = 0xFF;
        p[page_size()*8+1] = 0xFF;
        p[page_size()*10] = 0xFF;
        ASSERT_OK_POSITIVE(sigbus_pop(&addr));
        ASSERT_PTR_EQ(addr, p + page_size() * 8);
        ASSERT_OK_POSITIVE(sigbus_pop(&addr));
        ASSERT_PTR_EQ(addr, p + page_size() * 10);
        ASSERT_OK_EQ(sigbus_pop(&addr), 0);

        ASSERT_OK_ERRNO(munmap(p, map_size));
        sigbus_reset();
}

static int intro(void) {
#if HAS_FEATURE_ADDRESS_SANITIZER
        return log_tests_skipped("address-sanitizer is enabled");
#endif
#if HAVE_VALGRIND_VALGRIND_H
        if (RUNNING_ON_VALGRIND)
                return log_tests_skipped("This test cannot run on valgrind");
#endif

        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_INFO, intro);
