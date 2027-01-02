/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "alloc-util.h"
#include "clean-keyring.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "format-util.h"
#include "keyring-util.h"
#include "log.h"
#include "pidref.h"
#include "process-util.h"
#include "time-util.h"
#include "uid-range.h"
#include "user-util.h"

/* Clearing keyrings is quick. This is only a safety net, see clean_keyring_by_ranges(). */
#define CLEAN_KEYRING_TIMEOUT_USEC (5 * USEC_PER_SEC)

static int acquire_key_users(const UIDRange *uids, uid_t **ret, size_t *ret_n) {
        _cleanup_free_ uid_t *l = NULL;
        _cleanup_fclose_ FILE *f = NULL;
        size_t n = 0;
        int r;

        assert(ret);
        assert(ret_n);

        /* Determines which of the specified UIDs own any keys. Unlike /proc/keys this file is not subject to
         * the permissions of the individual keys. */

        f = fopen("/proc/key-users", "re");
        if (!f) {
                if (errno != ENOENT)
                        return log_warning_errno(errno, "Failed to open %s: %m", "/proc/key-users");

                /* Kernel without keyring support */
                *ret = NULL;
                *ret_n = 0;
                return 0;
        }

        for (;;) {
                _cleanup_free_ char *line = NULL;
                uid_t uid;

                r = read_line(f, LONG_LINE_MAX, &line);
                if (r < 0)
                        return log_warning_errno(r, "Failed to read %s: %m", "/proc/key-users");
                if (r == 0)
                        break;

                if (sscanf(line, UID_FMT ":", &uid) != 1) {
                        log_debug("Failed to parse /proc/key-users line, ignoring: %s", line);
                        continue;
                }

                if (!uid_range_contains(uids, uid))
                        continue;

                if (!GREEDY_REALLOC(l, n + 1))
                        return log_oom();

                l[n++] = uid;
        }

        *ret = TAKE_PTR(l);
        *ret_n = n;
        return 0;
}

static int keyring_clear(key_serial_t keyring) {
        return RET_NERRNO(keyctl(KEYCTL_CLEAR, keyring, 0, 0, 0));
}

static int clear_user_keyrings(void) {
        int r;

        /* Clears the user keyring and the user session keyring of our real UID */

        r = keyring_clear(KEY_SPEC_USER_KEYRING);
        if (r < 0)
                return r;

        r = keyring_clear(KEY_SPEC_USER_SESSION_KEYRING);
        if (r < 0)
                return r;

        /* When the kernel creates the user session keyring it links the user keyring into it. We just removed
         * that link, and the kernel won't establish it again, hence do so ourselves. */
        return RET_NERRNO(keyctl(KEYCTL_LINK, KEY_SPEC_USER_KEYRING, KEY_SPEC_USER_SESSION_KEYRING, 0, 0));
}

static int clear_persistent_keyring(uid_t uid) {
        key_serial_t serial;
        int r;

        /* The persistent keyring may only be modified by those who possess it, hence link it into our process
         * keyring. */
        serial = RET_NERRNO(keyctl(KEYCTL_GET_PERSISTENT, uid, KEY_SPEC_PROCESS_KEYRING, 0, 0));
        if (ERRNO_IS_NEG_NOT_SUPPORTED(serial)) /* Support for persistent keyrings is a kernel compile time option */
                return 0;
        if (serial < 0)
                return serial;

        r = keyring_clear(serial);
        (void) keyring_unlink_key(KEY_SPEC_PROCESS_KEYRING, serial);
        return r;
}

static int clean_keyring_child(const uid_t *uids, size_t n_uids, CleanKeyringFlags flags) {
        int r, ret = 0;

        assert(uids || n_uids == 0);

        FOREACH_ARRAY(uid, uids, n_uids) {
                /* The kernel looks up the user keyrings by the real UID. Keep the effective and saved UIDs,
                 * so that we retain our privileges and can switch to the next UID. */
                if (setresuid(*uid, /* euid= */ 0, /* suid= */ 0) < 0) {
                        RET_GATHER(ret, log_warning_errno(errno, "Failed to change real UID to " UID_FMT ": %m", *uid));
                        continue;
                }

                r = clear_user_keyrings();
                if (r == -EPERM || ERRNO_IS_NEG_NOT_SUPPORTED(r)) {
                        /* Missing permissions on a key are reported as EACCES, hence this is a seccomp filter,
                         * as typically used by container managers. */
                        log_debug_errno(r, "Kernel keyrings are not accessible, not clearing them: %m");
                        return ret;
                }
                if (IN_SET(r, -EKEYREVOKED, -EKEYEXPIRED))
                        log_debug_errno(r, "Keyrings of UID " UID_FMT " already revoked or expired, ignoring: %m", *uid);
                else if (r < 0)
                        RET_GATHER(ret, log_warning_errno(r, "Failed to clear user keyrings of UID " UID_FMT ": %m", *uid));
                else
                        log_debug("Cleared user keyrings of UID " UID_FMT ".", *uid);

                if (FLAGS_SET(flags, CLEAN_KEYRING_PERSISTENT)) {
                        r = clear_persistent_keyring(*uid);
                        if (r < 0)
                                RET_GATHER(ret, log_warning_errno(r, "Failed to clear persistent keyring of UID " UID_FMT ": %m", *uid));
                }
        }

        return ret;
}

int clean_keyring_by_ranges(const UIDRange *uids, CleanKeyringFlags flags) {
        _cleanup_(pidref_done_sigkill_wait) PidRef child = PIDREF_NULL;
        _cleanup_free_ uid_t *l = NULL;
        siginfo_t si;
        size_t n;
        int r;

        /* Clears the user keyrings and user session keyrings of all UIDs in the specified ranges, in our user
         * namespace. (Each user namespace has its own set of these, which goes away together with it.) Keys
         * that are not referenced from elsewhere are then released by the kernel.
         *
         * Returns < 0 on error, == 0 if none of the UIDs owns any keys, > 0 otherwise.
         *
         * As in clean_ipc_internal(): if the range contains root we do nothing. */

        if (uid_range_is_empty(uids) || uid_range_contains(uids, /* uid= */ 0))
                return 0;

        /* Accessing the keyrings of a UID creates them if they do not exist yet, and they then stay around.
         * Hence only look at UIDs that own keys. This also saves us from iterating through large ranges. */
        r = acquire_key_users(uids, &l, &n);
        if (r < 0)
                return r;
        if (n == 0)
                return 0;

        /* There's no privileged way to access the user keyring of another UID, one has to take on its
         * identity. Do so in a child process. */
        r = pidref_safe_fork(
                        "(sd-cleankeys)",
                        FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|FORK_DEATHSIG_SIGKILL|FORK_REOPEN_LOG|FORK_LOG,
                        &child);
        if (r < 0)
                return r;
        if (r == 0) {
                r = clean_keyring_child(l, n, flags);
                _exit(r < 0 ? EXIT_FAILURE : EXIT_SUCCESS);
        }

        /* Left-over processes of the user may send signals to the child, as it runs under their real UID, and
         * thus may also stop it. Hence don't wait forever. */
        r = pidref_wait_for_terminate_full(&child, CLEAN_KEYRING_TIMEOUT_USEC, &si);
        if (r < 0)
                return log_warning_errno(r, "Failed to wait for keyring clean-up process: %m");

        pidref_done(&child); /* Reaped already, don't kill it */

        if (si.si_code != CLD_EXITED || si.si_status != EXIT_SUCCESS)
                return log_warning_errno(SYNTHETIC_ERRNO(EPROTO), "Keyring clean-up process failed.");

        return 1;
}

int clean_keyring_by_uid(uid_t uid, CleanKeyringFlags flags) {
        if (!uid_is_valid(uid))
                return 0;

        return clean_keyring_by_ranges(
                        &(const UIDRange) {
                                .entries = &(UIDRangeEntry) { .start = uid, .nr = 1 },
                                .n_entries = 1,
                        },
                        flags);
}
