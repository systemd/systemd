/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdlib.h>
#include <unistd.h>

#include "alloc-util.h"
#include "clean-keyring.h"
#include "errno-util.h"
#include "fd-util.h"
#include "keyring-util.h"
#include "namespace-util.h"
#include "process-util.h"
#include "tests.h"
#include "uid-range.h"
#include "user-util.h"

/* These are UIDs inside of a user namespace we allocate for the test. User keyrings are managed per user
 * namespace, hence we never touch those of the host. */
#define TEST_UID_FIRST ((uid_t) 1)
#define TEST_UID_LAST ((uid_t) 4)
#define TEST_UID_ABOVE ((uid_t) 5)
/* Root is mapped separately, so that this also works in a user namespace that itself maps root separately, as
 * set up by "unshare --map-root-user --map-auto". The kernel refuses entries that span multiple parent ones. */
#define TEST_USERNS_MAP "0 0 1\n1 1 15\n"

static key_serial_t get_persistent(void) {
        return RET_NERRNO(keyctl(KEYCTL_GET_PERSISTENT, UID_INVALID, KEY_SPEC_PROCESS_KEYRING, 0, 0));
}

static void populate_keyrings(uid_t uid) {
        int r;

        r = ASSERT_OK(pidref_safe_fork("(populate)", FORK_WAIT|FORK_DEATHSIG_SIGKILL|FORK_LOG, /* ret= */ NULL));
        if (r > 0)
                return;

        ASSERT_OK_ERRNO(setresuid(uid, uid, uid));
        ASSERT_OK_ERRNO(add_key("user", "test-user", "x", 1, KEY_SPEC_USER_KEYRING));
        ASSERT_OK_ERRNO(add_key("user", "test-user-session", "x", 1, KEY_SPEC_USER_SESSION_KEYRING));

        key_serial_t persistent = get_persistent();
        if (persistent < 0)
                ASSERT_TRUE(ERRNO_IS_NEG_NOT_SUPPORTED(persistent));
        else
                ASSERT_OK_ERRNO(add_key("user", "test-persistent", "x", 1, persistent));

        _exit(EXIT_SUCCESS);
}

static void check_keyrings(uid_t uid, bool user_populated, bool persistent_populated) {
        int r;

        r = ASSERT_OK(pidref_safe_fork("(check)", FORK_WAIT|FORK_DEATHSIG_SIGKILL|FORK_LOG, /* ret= */ NULL));
        if (r > 0)
                return;

        _cleanup_free_ key_serial_t *l = NULL;
        key_serial_t user;
        size_t n;

        ASSERT_OK_ERRNO(setresuid(uid, uid, uid));

        ASSERT_OK(keyring_list(KEY_SPEC_USER_KEYRING, /* ret= */ NULL, &n));
        ASSERT_EQ(n, user_populated ? 1U : 0U);

        /* The user keyring must remain linked into the user session keyring */
        ASSERT_OK(keyring_resolve(KEY_SPEC_USER_KEYRING, &user));
        ASSERT_OK(keyring_list(KEY_SPEC_USER_SESSION_KEYRING, &l, &n));
        ASSERT_EQ(n, user_populated ? 2U : 1U);
        if (!user_populated)
                ASSERT_EQ(l[0], user);

        key_serial_t persistent = get_persistent();
        if (persistent < 0)
                ASSERT_TRUE(ERRNO_IS_NEG_NOT_SUPPORTED(persistent));
        else {
                ASSERT_OK(keyring_list(persistent, /* ret= */ NULL, &n));
                ASSERT_EQ(n, persistent_populated ? 1U : 0U);
        }

        _exit(EXIT_SUCCESS);
}

static void check_clean_keyring(void) {
        _cleanup_(uid_range_freep) UIDRange *range = NULL, *root_range = NULL;

        populate_keyrings(TEST_UID_FIRST);
        populate_keyrings(TEST_UID_LAST);
        populate_keyrings(TEST_UID_ABOVE);

        /* Nothing to do for empty ranges, invalid UIDs, and root */
        ASSERT_OK_ZERO(clean_keyring_by_ranges(/* uids= */ NULL, CLEAN_KEYRING_PERSISTENT));
        ASSERT_OK_ZERO(clean_keyring_by_uid(UID_INVALID, CLEAN_KEYRING_PERSISTENT));
        ASSERT_OK_ZERO(clean_keyring_by_uid(/* uid= */ 0, CLEAN_KEYRING_PERSISTENT));
        ASSERT_OK(uid_range_add(&root_range, /* start= */ 0, TEST_UID_LAST + 1));
        ASSERT_OK_ZERO(clean_keyring_by_ranges(root_range, CLEAN_KEYRING_PERSISTENT));
        check_keyrings(TEST_UID_FIRST, /* user_populated= */ true, /* persistent_populated= */ true);

        /* A single UID, without the persistent keyring */
        ASSERT_OK_POSITIVE(clean_keyring_by_uid(TEST_UID_FIRST, /* flags= */ 0));
        check_keyrings(TEST_UID_FIRST, /* user_populated= */ false, /* persistent_populated= */ true);
        check_keyrings(TEST_UID_LAST, /* user_populated= */ true, /* persistent_populated= */ true);

        /* A range, with the persistent keyring. The UID right after the range must not be affected. */
        ASSERT_OK(uid_range_add(&range, TEST_UID_FIRST, TEST_UID_LAST - TEST_UID_FIRST + 1));
        ASSERT_OK_POSITIVE(clean_keyring_by_ranges(range, CLEAN_KEYRING_PERSISTENT));
        check_keyrings(TEST_UID_FIRST, /* user_populated= */ false, /* persistent_populated= */ false);
        check_keyrings(TEST_UID_LAST, /* user_populated= */ false, /* persistent_populated= */ false);
        check_keyrings(TEST_UID_ABOVE, /* user_populated= */ true, /* persistent_populated= */ true);

        /* The keyrings remain usable afterwards */
        populate_keyrings(TEST_UID_FIRST);
        check_keyrings(TEST_UID_FIRST, /* user_populated= */ true, /* persistent_populated= */ true);
}

TEST(clean_keyring) {
        _cleanup_close_ int userns_fd = -EBADF;
        int r;

        if (geteuid() != 0)
                return (void) log_tests_skipped("not root");

        r = keyring_resolve(KEY_SPEC_USER_KEYRING, /* ret= */ NULL);
        if (ERRNO_IS_NEG_PRIVILEGE(r) || ERRNO_IS_NEG_NOT_SUPPORTED(r))
                return (void) log_tests_skipped_errno(r, "Kernel keyrings not available");
        ASSERT_OK(r);

        userns_fd = userns_acquire(TEST_USERNS_MAP, TEST_USERNS_MAP, /* setgroups_deny= */ false);
        if (userns_fd < 0)
                return (void) log_tests_skipped_errno(userns_fd, "Failed to allocate user namespace");

        r = ASSERT_OK(pidref_safe_fork("(test-clean-keyring)", FORK_WAIT|FORK_DEATHSIG_SIGKILL|FORK_LOG, /* ret= */ NULL));
        if (r == 0) {
                ASSERT_OK(namespace_enter(/* pidns_fd= */ -EBADF, /* mntns_fd= */ -EBADF, /* netns_fd= */ -EBADF, userns_fd, /* root_fd= */ -EBADF));
                check_clean_keyring();
                _exit(EXIT_SUCCESS);
        }
}

DEFINE_TEST_MAIN(LOG_DEBUG);
