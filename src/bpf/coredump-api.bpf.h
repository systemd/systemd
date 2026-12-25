/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <linux/types.h>

/* Keep the stack, frame addresses, registers and task-storage metadata in an 8 KiB slab allocation. */
#define COREDUMP_BPF_STACK_MAX (7U * 1024U)
#define COREDUMP_BPF_FRAMES_MAX 64U

/* General-purpose registers in DWARF numbering order. */
#if defined(__aarch64__)
#  define COREDUMP_BPF_N_REGISTERS 32U
#  define COREDUMP_BPF_SP_REGISTER 31U
#elif defined(__x86_64__)
#  define COREDUMP_BPF_N_REGISTERS 17U
#  define COREDUMP_BPF_SP_REGISTER 7U
#endif

typedef struct CoredumpBPFSample {
        __u32 tgid;
        __u32 tid;
        __u64 pc;
        __u64 registers[COREDUMP_BPF_N_REGISTERS];
        __u32 stack_size;
        __u32 n_frames;
        __u64 frames[COREDUMP_BPF_FRAMES_MAX];
        __u8 stack[COREDUMP_BPF_STACK_MAX];
} CoredumpBPFSample;
