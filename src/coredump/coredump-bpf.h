/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "coredump-forward.h"

typedef struct coredump_bpf CoredumpBPF;

CoredumpBPF* coredump_bpf_free(CoredumpBPF *bpf);
int coredump_bpf_load(CoredumpBPF **ret);
int coredump_bpf_map_fd(const CoredumpBPF *bpf);
CoredumpBPFSample* coredump_bpf_take_sample(int map_fd, const CoredumpContext *context);

#if ENABLE_COREDUMP_BPF
struct ElfStackMapping;

int coredump_bpf_collect_mappings(pid_t tid, FILE **ret_maps, struct ElfStackMapping **ret_mappings, size_t *ret_n_mappings);
/* Returns the number of frames. A saved PC alone counts as one incomplete frame. */
int coredump_bpf_stacktrace(
                const CoredumpContext *context,
                FILE *maps,
                const struct ElfStackMapping *mappings,
                size_t n_mappings,
                const char *root,
                char **ret_trace,
                bool *ret_incomplete);
#endif
