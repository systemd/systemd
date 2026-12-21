/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>

#include "bpf-restrict-thread-exec.h"
#include "fd-util.h"
#include "log.h"
#include "manager.h"

#if BPF_FRAMEWORK
#include "bpf-link.h"
#include "bpf-util.h"
#include "lsm-util.h"
#include "restrict-thread-exec-skel.h"

DEFINE_TRIVIAL_CLEANUP_FUNC_FULL_RENAME(struct restrict_thread_exec_bpf *, restrict_thread_exec_bpf__destroy, restrict_thread_exec_bpf_freep, NULL);

/* Returns the link fd, which keeps the program attached. */
static int restrict_thread_exec_attach(void) {
        _cleanup_(restrict_thread_exec_bpf_freep) struct restrict_thread_exec_bpf *obj = NULL;
        _cleanup_(bpf_link_freep) struct bpf_link *link = NULL;
        int r, fd;

        r = dlopen_bpf(LOG_ERR);
        if (r < 0)
                return r;

        r = lsm_supported("bpf");
        if (r == -ENOPKG)
                return log_error_errno(r, "bpf-restrict-thread-exec: securityfs not mounted, BPF LSM not available.");
        if (r < 0)
                return log_error_errno(r, "bpf-restrict-thread-exec: Can't determine whether the BPF LSM is enabled: %m");
        if (r == 0)
                return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                       "bpf-restrict-thread-exec: BPF LSM is not enabled in the kernel.");

        obj = restrict_thread_exec_bpf__open_and_load();
        if (!obj)
                return log_error_errno(errno, "bpf-restrict-thread-exec: Failed to load BPF object: %m");

        link = sym_bpf_program__attach_lsm(obj->progs.restrict_thread_exec);
        r = bpf_get_error_translated(link);
        if (r != 0)
                return log_error_errno(r, "bpf-restrict-thread-exec: Failed to attach LSM BPF program: %m");

        fd = fcntl(sym_bpf_link__fd(link), F_DUPFD_CLOEXEC, 3);
        if (fd < 0)
                return log_error_errno(errno, "bpf-restrict-thread-exec: Failed to duplicate BPF link fd: %m");

        return fd;
}
#else
static int restrict_thread_exec_attach(void) {
        return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                               "bpf-restrict-thread-exec: BPF framework is not compiled in.");
}
#endif

int bpf_restrict_thread_exec_setup(Manager *m) {
        int fd;

        assert(m);

        if (!MANAGER_IS_SYSTEM(m) || MANAGER_IS_TEST_RUN(m))
                return 0;

        if (!m->restrict_thread_exec) {
                if (m->restrict_thread_exec_link_fd >= 0) {
                        m->restrict_thread_exec_link_fd = safe_close(m->restrict_thread_exec_link_fd);
                        log_info("bpf-restrict-thread-exec: LSM BPF program detached.");
                }
                return 0;
        }

        /* Carried over across daemon-reexec and switch-root. */
        if (m->restrict_thread_exec_link_fd >= 0)
                return 0;

        fd = restrict_thread_exec_attach();
        if (fd < 0)
                return fd;

        m->restrict_thread_exec_link_fd = fd;
        log_info("bpf-restrict-thread-exec: LSM BPF program attached.");
        return 0;
}
