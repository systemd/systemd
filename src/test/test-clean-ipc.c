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
#include "uid-classification.h"
#include "uid-range.h"
#include "user-util.h"

/* A range in the unused UID range right above the container UID range (see docs/UIDS-GIDS.md), so that we
 * do not race with UID ranges handed out to containers. We check that no IPC objects are owned by it
 * before touching anything, so that we never remove IPC objects we did not create ourselves. */
#define TEST_RANGE_START (CONTAINER_UID_MAX + 1U + 0x1000U)
#define TEST_RANGE_SIZE 16U

#define TEST_FILE_NAME_MAX (STRLEN("test-clean-ipc--") + DECIMAL_STR_MAX(pid_t) + 16)

/* The PID of the test process, which the test files are named after. Not getpid_cached(), as the checks
 * run in a child process, so that the files are removed even if one of them fails. */
static pid_t test_pid = 0;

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
        assert(test_pid > 0);

        return snprintf_ok(buf, TEST_FILE_NAME_MAX, "test-clean-ipc-" PID_FMT "-%s", test_pid, f->suffix);
}

static void unlink_test_files(int dir_fd) {
        FOREACH_ELEMENT(f, test_files) {
                char buf[TEST_FILE_NAME_MAX];

                (void) unlinkat(dir_fd, test_file_name(f, buf), /* flags= */ 0);
        }
}

static int search(uid_t uid, gid_t gid, uint32_t n) {
        _cleanup_(uid_range_freep) UIDRange *uids = NULL, *gids = NULL;

        if (uid_is_valid(uid))
                ASSERT_OK(uid_range_add(&uids, uid, n));
        if (gid_is_valid(gid))
                ASSERT_OK(uid_range_add(&gids, (uid_t) gid, n));

        return clean_ipc_internal(uids, gids, /* rm= */ false);
}

static void check_clean_ipc(int dir_fd) {
        _cleanup_(uid_range_freep) UIDRange *uids = NULL, *gids = NULL;

        /* An empty range matches nothing */
        ASSERT_OK_ZERO(search(TEST_RANGE_START, TEST_RANGE_START, /* n= */ 0));
        ASSERT_OK_ZERO(clean_ipc_internal(/* uids= */ NULL, /* gids= */ NULL, /* rm= */ false));

        /* UID-only and GID-only ranges find the objects, and so does a range covering only the last UID */
        ASSERT_OK_POSITIVE(search(TEST_RANGE_START, GID_INVALID, TEST_RANGE_SIZE));
        ASSERT_OK_POSITIVE(search(UID_INVALID, TEST_RANGE_START, TEST_RANGE_SIZE));
        ASSERT_OK_POSITIVE(search(TEST_RANGE_START + TEST_RANGE_SIZE - 1, GID_INVALID, /* n= */ 1));

        /* Ranges with multiple entries match each of them, but nothing in between */
        ASSERT_OK(uid_range_add(&uids, TEST_RANGE_START + 2, 1));
        ASSERT_OK(uid_range_add(&uids, TEST_RANGE_START + 4, TEST_RANGE_SIZE - 5));
        ASSERT_OK_ZERO(clean_ipc_internal(uids, /* gids= */ NULL, /* rm= */ false));
        ASSERT_OK(uid_range_add(&uids, TEST_RANGE_START + TEST_RANGE_SIZE - 1, 1));
        ASSERT_OK_POSITIVE(clean_ipc_internal(uids, /* gids= */ NULL, /* rm= */ false));

        /* The single UID/GID entry points match exactly that UID/GID, and ignore invalid ones */
        ASSERT_OK_POSITIVE(search_ipc(TEST_RANGE_START, GID_INVALID));
        ASSERT_OK_POSITIVE(search_ipc(UID_INVALID, TEST_RANGE_START + 1));
        ASSERT_OK_ZERO(search_ipc(TEST_RANGE_START + 2, TEST_RANGE_START + 2));
        ASSERT_OK_ZERO(search_ipc(UID_INVALID, GID_INVALID));

        ASSERT_OK_ZERO(clean_ipc_by_uid(TEST_RANGE_START + 2));
        ASSERT_OK_ZERO(clean_ipc_by_gid(TEST_RANGE_START + 2));

        char name[TEST_FILE_NAME_MAX];
        ASSERT_OK_POSITIVE(clean_ipc_by_uid(TEST_RANGE_START));
        ASSERT_ERROR_ERRNO(faccessat(dir_fd, test_file_name(&test_files[1], name), F_OK, AT_SYMLINK_NOFOLLOW), ENOENT);
        ASSERT_OK_ERRNO(faccessat(dir_fd, test_file_name(&test_files[2], name), F_OK, AT_SYMLINK_NOFOLLOW));

        ASSERT_OK_POSITIVE(clean_ipc_by_gid(TEST_RANGE_START + 1));
        ASSERT_ERROR_ERRNO(faccessat(dir_fd, test_file_name(&test_files[4], name), F_OK, AT_SYMLINK_NOFOLLOW), ENOENT);
        ASSERT_OK_ERRNO(faccessat(dir_fd, test_file_name(&test_files[5], name), F_OK, AT_SYMLINK_NOFOLLOW));

        /* The remaining ones are removed by range below */
        uids = uid_range_free(uids);
        ASSERT_OK(uid_range_add(&uids, TEST_RANGE_START, TEST_RANGE_SIZE));
        ASSERT_OK(uid_range_add(&gids, TEST_RANGE_START, TEST_RANGE_SIZE));
        ASSERT_OK_POSITIVE(clean_ipc_by_ranges(uids, gids));

        /* Exactly the objects owned by a UID or GID in the range are gone */
        FOREACH_ELEMENT(f, test_files) {
                char buf[TEST_FILE_NAME_MAX];

                if (f->removed)
                        ASSERT_ERROR_ERRNO(faccessat(dir_fd, test_file_name(f, buf), F_OK, AT_SYMLINK_NOFOLLOW), ENOENT);
                else
                        ASSERT_OK_ERRNO(faccessat(dir_fd, test_file_name(f, buf), F_OK, AT_SYMLINK_NOFOLLOW));
        }

        ASSERT_OK_ZERO(clean_ipc_internal(uids, gids, /* rm= */ false));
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
        r = ASSERT_OK(search(TEST_RANGE_START - 1, TEST_RANGE_START - 1, TEST_RANGE_SIZE + 2));
        if (r > 0)
                return (void) log_tests_skipped("test UID range already owns IPC objects");

        /* Ranges containing root are never cleaned, and always claimed to have IPC objects */
        ASSERT_OK_POSITIVE(search(/* uid= */ 0, GID_INVALID, TEST_RANGE_SIZE));
        ASSERT_OK_POSITIVE(search(UID_INVALID, /* gid= */ 0, TEST_RANGE_SIZE));

        test_pid = getpid_cached();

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

        /* Run the checks in a child, so that we remove the files below even if one of them fails, as
         * otherwise every later run would be skipped by the check above. */
        r = pidref_safe_fork("(test-clean-ipc)", FORK_WAIT|FORK_DEATHSIG_SIGKILL|FORK_LOG, /* ret= */ NULL);
        if (r == 0) {
                check_clean_ipc(dir_fd);
                _exit(EXIT_SUCCESS);
        }

        unlink_test_files(dir_fd);
        ASSERT_OK(r);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
