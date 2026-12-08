/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

int clean_ipc_internal(const UIDRange *uids, const UIDRange *gids, bool rm);

/* Remove all IPC objects owned by the specified UID or GID */
int clean_ipc_by_uid(uid_t uid);
int clean_ipc_by_gid(gid_t gid);

/* Remove all IPC objects owned by a UID in 'uids' or a GID in 'gids', either of which may be NULL */
int clean_ipc_by_ranges(const UIDRange *uids, const UIDRange *gids);

/* Check if any IPC object owned by the specified UID or GID exists, returns > 0 if so, == 0 if not */
int search_ipc(uid_t uid, gid_t gid);
