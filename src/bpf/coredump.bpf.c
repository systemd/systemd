/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/bpf.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

#include "coredump-api.bpf.h"

#define STACK_COPY_CHUNK 256U

struct pt_regs___coredump {
#if defined(__aarch64__)
        __u64 regs[31];
        __u64 sp;
        __u64 pc;
        __u64 pstate;
#elif defined(__x86_64__)
        __u64 ax, dx, cx, bx, si, di, bp, sp;
        __u64 r8, r9, r10, r11, r12, r13, r14, r15, ip;
        __u16 cs;
#endif
};

struct {
        __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
        __uint(map_flags, BPF_F_NO_PREALLOC);
        __type(key, int);
        __type(value, CoredumpBPFSample);
} samples SEC(".maps");

static __always_inline int capture_registers(CoredumpBPFSample *sample, const struct pt_regs___coredump *regs) {
#if defined(__aarch64__)
        /* AArch32 has a different register layout (PSR_MODE32_BIT). */
        __u64 pstate;
        if (BPF_CORE_READ_INTO(&pstate, regs, pstate) < 0 || (pstate & (1U << 4)))
                return -1;

        if (bpf_core_read(sample->registers, sizeof(regs->regs), &regs->regs) < 0 ||
            BPF_CORE_READ_INTO(&sample->registers[COREDUMP_BPF_SP_REGISTER], regs, sp) < 0 ||
            BPF_CORE_READ_INTO(&sample->pc, regs, pc) < 0)
                return -1;
#elif defined(__x86_64__)
        /* Only handle native 64-bit user code (__USER_CS). */
        __u16 cs;
        if (BPF_CORE_READ_INTO(&cs, regs, cs) < 0 || cs != 0x33)
                return -1;

#  define READ_REGISTER(index, member)                                               \
        do {                                                                         \
                if (BPF_CORE_READ_INTO(&sample->registers[index], regs, member) < 0) \
                        return -1;                                                   \
        } while (0)

        READ_REGISTER(0, ax);
        READ_REGISTER(1, dx);
        READ_REGISTER(2, cx);
        READ_REGISTER(3, bx);
        READ_REGISTER(4, si);
        READ_REGISTER(5, di);
        READ_REGISTER(6, bp);
        READ_REGISTER(COREDUMP_BPF_SP_REGISTER, sp);
        READ_REGISTER(8, r8);
        READ_REGISTER(9, r9);
        READ_REGISTER(10, r10);
        READ_REGISTER(11, r11);
        READ_REGISTER(12, r12);
        READ_REGISTER(13, r13);
        READ_REGISTER(14, r14);
        READ_REGISTER(15, r15);
        READ_REGISTER(16, ip);

        sample->pc = sample->registers[16];
#  undef READ_REGISTER
#endif
        return 0;
}

static __always_inline int capture_coredump_snapshot(void *ctx) {
        struct task_struct *task = bpf_get_current_task_btf();
        /* The tracepoint runs before the kernel connects to the dump handler. The worker can
         * retrieve the sample using the pidfd of this exact thread while the kernel awaits its ACK. */
        CoredumpBPFSample *sample = bpf_task_storage_get(&samples, task, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
        if (!sample)
                return 0;

        const struct pt_regs___coredump *regs = (const void*) bpf_task_pt_regs(task);
        if (capture_registers(sample, regs) < 0) {
                (void) bpf_task_storage_delete(&samples, task);
                return 0;
        }

        __u64 ids = bpf_get_current_pid_tgid();
        sample->tgid = ids >> 32;
        sample->tid = (__u32) ids;

        __u64 sp = sample->registers[COREDUMP_BPF_SP_REGISTER];
        __u32 copied = 0;

        if (sp <= ~(__u64) 0 - COREDUMP_BPF_STACK_MAX)
                for (; copied <= COREDUMP_BPF_STACK_MAX - STACK_COPY_CHUNK; copied += STACK_COPY_CHUNK) {
                        __u64 address = sp + copied;
                        if (bpf_probe_read_user(sample->stack + copied, STACK_COPY_CHUNK, (const void*) address) >= 0)
                                continue;

                        /* A chunk may straddle an unreadable page. All supported page sizes are
                         * multiples of the chunk size, so retry up to the next chunk boundary. */
                        __u32 prefix = -address & (STACK_COPY_CHUNK - 1U);
                        if (prefix > 0 && bpf_probe_read_user(sample->stack + copied, prefix, (const void*) address) >= 0)
                                copied += prefix;
                        break;
                }

        sample->stack_size = copied;

        /* Frame pointers may reach past the captured bytes. Keep the DWARF snapshot on helper failure. */
        long n = bpf_get_stack(ctx, sample->frames, sizeof(sample->frames), BPF_F_USER_STACK);
        sample->n_frames = n > 0 ? n / sizeof(sample->frames[0]) : 0;
        return 0;
}

SEC("raw_tp/coredump")
int capture_coredump(void *ctx) {
        return capture_coredump_snapshot(ctx);
}

SEC("kprobe/do_coredump")
int capture_coredump_kprobe(void *ctx) {
        return capture_coredump_snapshot(ctx);
}

/* The kernel treats these tracing helpers as GPL-only. */
static const char _license[] SEC("license") = "GPL";
