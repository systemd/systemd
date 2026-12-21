/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* The SPDX header above is actually correct in claiming this was
 * LGPL-2.1-or-later, because it is. Since the kernel doesn't consider that
 * compatible with GPL we will claim this to be GPL however, which should be
 * fine given that LGPL-2.1-or-later downgrades to GPL if needed.
 */

/* Refuses execve() from any thread but the thread group leader: de_thread()
 * would hand the calling thread the leader's PID and retire its own TID. */

#include <errno.h>
#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct linux_binprm;

/* Runs before the point of no return, and never for execveat(AT_EXECVE_CHECK),
 * which executes nothing. */
SEC("lsm/bprm_check_security")
int BPF_PROG(restrict_thread_exec, struct linux_binprm *bprm)
{
        __u64 pid_tgid = bpf_get_current_pid_tgid();

        /* Return ENOSYS, as seccomp would. */
        if ((__u32) pid_tgid != (__u32) (pid_tgid >> 32))
                return -ENOSYS;

        return 0;
}

static const char _license[] SEC("license") = "GPL";
