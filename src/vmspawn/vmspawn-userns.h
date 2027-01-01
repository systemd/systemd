/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

int vmspawn_userns_mount_directory(int userns_fd, int directory_fd, uid_t source_uid, uid_t uid_range, int *ret_mount_fd);
int vmspawn_userns_attach_mount(int mount_fd);
