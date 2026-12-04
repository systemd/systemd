/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <unistd.h>

#include "clean-ipc.h"
#include "fd-util.h"
#include "format-util.h"
#include "fs-util.h"
#include "process-util.h"
#include "stdio-util.h"
#include "tests.h"
#include "user-util.h"

/* A range at the top of the container UID range, which is unlikely to be in use. We check that it is not
 * before touching anything, so that we never remove IPC objects we did not create ourselves. */
#define TEST_RANGE_START ((uid_t) CONTAINER_UID_BASE_MAX + 0x1000U)
#define TEST_RANGE_SIZE 16U

#define TEST_FILE_NAME_MAX (STRLEN("test-clean-ipc--") + DECIMAL_STR_MAX(pid_t) + 16)

typedef struct TestFile {
        const char *suffix;
        uid_t uid;
        gid_t gid;
        bool removed;
} TestFile;

static const TestFile test_files[] = {
        { "below",     TEST_RANGE_START - 1,                   0,                                  false },
        { "first",     TEST_RANGE_START,                       0,                                  true  },
        { "last",      TEST_RANGE_START + TEST_RANGE_SIZE - 1, 0,                                  true  },
        { "above",     TEST_RANGE_START + TEST_RANGE_SIZE,     0,                                  false },
        { "gid",       0,                                      TEST_RANGE_START + 1,               true  },
        { "gid-above", 0,                                      TEST_RANGE_START + TEST_RANGE_SIZE, false },
};

static const char* test_file_name(const TestFile *f, char buf[static TEST_FILE_NAME_MAX]) {
        assert(f);

        return snprintf_ok(buf, TEST_FILE_NAME_MAX, "test-clean-ipc-" PID_FMT "-%s", getpid_cached(), f->suffix);
}

static void unlink_test_files(int dir_fd) {
        FOREACH_ELEMENT(f, test_files) {
                char buf[TEST_FILE_NAME_MAX];

                (void) unlinkat(dir_fd, test_file_name(f, buf), /* flags= */ 0);
        }
}

TEST(clean_ipc_range) {
        _cleanup_close_ int dir_fd = -EBADF;
        int r;

        if (getuid() != 0)
                return (void) log_tests_skipped("not root");

        dir_fd = xopenat(AT_FDCWD, "/dev/shm", O_DIRECTORY|O_CLOEXEC);
        if (dir_fd < 0)
                return (void) log_tests_skipped_errno(dir_fd, "Failed to open /dev/shm");

        /* Refuse to do anything if any IPC object is owned by our test range or the UIDs/GIDs next to it. */
        r = clean_ipc_internal(TEST_RANGE_START - 1, TEST_RANGE_START - 1, TEST_RANGE_SIZE + 2, /* rm= */ false);
        ASSERT_OK(r);
        if (r > 0)
                return (void) log_tests_skipped("test UID range already owns IPC objects");

        /* Ranges starting at root are never cleaned, and always claimed to have IPC objects */
        ASSERT_OK_POSITIVE(clean_ipc_internal(0, GID_INVALID, TEST_RANGE_SIZE, /* rm= */ false));

        FOREACH_ELEMENT(f, test_files) {
                char buf[TEST_FILE_NAME_MAX];
                _cleanup_close_ int fd = -EBADF;

                fd = xopenat_full(dir_fd, test_file_name(f, buf), O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC|O_NOFOLLOW, /* xopen_flags= */ 0, 0600);
                if (fd < 0) {
                        unlink_test_files(dir_fd);
                        return (void) log_tests_skipped_errno(fd, "Failed to create file in /dev/shm");
                }

                if (fchown(fd, f->uid, f->gid) < 0) {
                        r = -errno;
                        unlink_test_files(dir_fd);
                        return (void) log_tests_skipped_errno(r, "Failed to chown file in /dev/shm");
                }
        }

        /* An empty range matches nothing */
        ASSERT_OK_ZERO(clean_ipc_internal(TEST_RANGE_START, TEST_RANGE_START, /* n= */ 0, /* rm= */ false));

        /* UID-only and GID-only ranges find the objects, and so does a range covering only the last UID */
        ASSERT_OK_POSITIVE(clean_ipc_internal(TEST_RANGE_START, GID_INVALID, TEST_RANGE_SIZE, /* rm= */ false));
        ASSERT_OK_POSITIVE(clean_ipc_internal(UID_INVALID, TEST_RANGE_START, TEST_RANGE_SIZE, /* rm= */ false));
        ASSERT_OK_POSITIVE(clean_ipc_internal(TEST_RANGE_START + TEST_RANGE_SIZE - 1, GID_INVALID, /* n= */ 1, /* rm= */ false));

        ASSERT_OK_POSITIVE(clean_ipc_by_range(TEST_RANGE_START, TEST_RANGE_START, TEST_RANGE_SIZE));

        /* Exactly the objects owned by a UID or GID in the range are gone */
        FOREACH_ELEMENT(f, test_files) {
                char buf[TEST_FILE_NAME_MAX];

                if (f->removed)
                        ASSERT_ERROR_ERRNO(faccessat(dir_fd, test_file_name(f, buf), F_OK, AT_SYMLINK_NOFOLLOW), ENOENT);
                else
                        ASSERT_OK_ERRNO(faccessat(dir_fd, test_file_name(f, buf), F_OK, AT_SYMLINK_NOFOLLOW));
        }

        ASSERT_OK_ZERO(clean_ipc_internal(TEST_RANGE_START, TEST_RANGE_START, TEST_RANGE_SIZE, /* rm= */ false));

        unlink_test_files(dir_fd);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
