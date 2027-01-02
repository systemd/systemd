/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* The SPDX header above is actually correct in claiming this was
 * LGPL-2.1-or-later, because it is. Since the kernel doesn't consider that
 * compatible with GPL we will claim this to be GPL however, which should be
 * fine given that LGPL-2.1-or-later downgrades to GPL if needed.
 */

/* A minimal bpf-backed binfmt_misc handler for TEST-87-AUX-UTILS-VM.binfmt.sh. It claims the files that
 * start with "SDTEST" and a newline, and runs them with /usr/bin/echo as their interpreter. */

#include <linux/types.h>
#include <stdbool.h>
#include <stddef.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

/* The kernel types the handler uses, reduced to the members it touches, so that building the handler does
 * not need a vmlinux.h of a kernel that has bpf-backed binfmt_misc handlers. */
struct linux_binprm {
        char buf[256];
} __attribute__((preserve_access_index));

struct binfmt_misc_ops {
        bool (*match)(struct linux_binprm *bprm);
        int (*load)(struct linux_binprm *bprm);
        char name[16];
};

extern int bpf_binprm_set_interp(struct linux_binprm *bprm, const char *path, size_t path__sz) __ksym;

SEC("struct_ops.s/match")
bool BPF_PROG(sdtest_match, struct linux_binprm *bprm) {
        return bprm->buf[0] == 'S' && bprm->buf[1] == 'D' && bprm->buf[2] == 'T' && bprm->buf[3] == 'E' &&
                bprm->buf[4] == 'S' && bprm->buf[5] == 'T' && bprm->buf[6] == '\n';
}

SEC("struct_ops.s/load")
int BPF_PROG(sdtest_load, struct linux_binprm *bprm) {
        char interpreter[] = "/usr/bin/echo";

        /* The size includes the terminating NUL. Returning 0 commits the selection. */
        return bpf_binprm_set_interp(bprm, interpreter, sizeof(interpreter));
}

SEC(".struct_ops.link")
struct binfmt_misc_ops sdtest = {
        .match = (void*) sdtest_match,
        .load = (void*) sdtest_load,
        .name = "sdtest",
};

static const char _license[] SEC("license") = "GPL";
