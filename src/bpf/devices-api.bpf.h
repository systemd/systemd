/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

/* The SPDX header above is actually correct in claiming this was
 * LGPL-2.1-or-later, because it is. Since the kernel doesn't consider that
 * compatible with GPL we will claim this to be GPL however, which should be
 * fine given that LGPL-2.1-or-later downgrades to GPL if needed.
 */

#include <linux/types.h>

/* Matches any major or minor number, when used in the respective field of struct device_rule_key */
#define DEVICE_RULE_ANY 0xFFFFFFFFU

/* Key of the device allow list map. The value is a mask of BPF_DEVCG_ACC_* flags that are permitted for
 * devices matching the key. A device access is checked against the entry for its exact major/minor, the entry
 * for its major with a wildcard minor, and the entry with wildcard major and minor, and is permitted if the
 * union of the permissions of the matching entries covers the requested access. */
struct device_rule_key {
        __u32 type;  /* BPF_DEVCG_DEV_BLOCK or BPF_DEVCG_DEV_CHAR */
        __u32 major; /* or DEVICE_RULE_ANY */
        __u32 minor; /* or DEVICE_RULE_ANY */
};
