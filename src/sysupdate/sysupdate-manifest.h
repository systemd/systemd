/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "sysupdate-forward.h"

int transfer_update_manifest(Transfer *t, const Instance *added);
int context_prune_manifest(Context *c, int dir_fd, const char *dir);
