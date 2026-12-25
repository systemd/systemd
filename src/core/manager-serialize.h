/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "core-forward.h"

#define DESTROY_IPC_FLAG (UINT32_C(1) << 31)

int manager_open_serialization(Manager *m, FILE **ret_f);
int manager_serialize(Manager *m, FILE *f, FDSet *fds, bool switching_root);
int manager_deserialize(Manager *m, FILE *f, FDSet *fds);
int manager_deserialize_early(FILE *f, char **applied_syscall_archs, char **applied_syscall_filter, char **applied_syscall_log);
