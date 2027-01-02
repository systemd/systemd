/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

typedef enum CleanKeyringFlags {
        CLEAN_KEYRING_PERSISTENT = 1 << 0, /* Also clear the persistent keyring, see persistent-keyring(7) */
} CleanKeyringFlags;

/* Clear the kernel keyrings of the specified UID, or of all UIDs in 'uids' (which may be NULL) */
int clean_keyring_by_uid(uid_t uid, CleanKeyringFlags flags);
int clean_keyring_by_ranges(const UIDRange *uids, CleanKeyringFlags flags);
