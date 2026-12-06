/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sched.h>
#include <sys/wait.h>
#include <unistd.h>

#include "async.h"
#include "async-pool.h"
#include "errno-util.h"
#include "fd-util.h"
#include "log.h"
#include "process-util.h"
#include "rm-rf.h"
#include "signal-util.h"

int asynchronous_sync(PidRef *ret_pid) {
        int r;

        /* This forks off an invocation of fork() as a child process, in order to initiate synchronization to
         * disk. Note that we implement this as helper process rather than thread as we don't want the sync() to hang our
         * original process ever, and a thread would do that as the process can't exit with threads hanging in blocking
         * syscalls. */

        r = pidref_safe_fork("(sd-sync)", FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|(ret_pid ? 0 : FORK_DETACH), ret_pid);
        if (r < 0)
                return r;
        if (r == 0) {
                /* Child process */
                sync();
                _exit(EXIT_SUCCESS);
        }

        return 0;
}

int asynchronous_fsync(int fd, PidRef *ret_pid) {
        int r;

        assert(fd >= 0);
        /* Same as asynchronous_sync() above, but calls fsync() on a specific fd */

        r = pidref_safe_fork_full(
                        "(sd-fsync)",
                        /* stdio_fds= */ NULL,
                        /* except_fds= */ &fd,
                        /* n_except_fds= */ 1,
                        FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|(ret_pid ? 0 : FORK_DETACH),
                        ret_pid);
        if (r < 0)
                return r;
        if (r == 0) {
                /* Child process */
                (void) fsync(fd);
                _exit(EXIT_SUCCESS);
        }

        return 0;
}

typedef struct CloseArgs {
        const int *fds;
        size_t n_fds;
        bool double_fork;
} CloseArgs;

static int close_func(void *p) {
        CloseArgs *args = p;

        (void) proc_set_comm("(sd-close)");

        /* Note: 💣 This function is invoked in a child process created via glibc's clone() wrapper. In such
         *       children memory allocation is not allowed, since glibc does not release malloc mutexes in
         *       clone() 💣 */

        if (args->double_fork) {
                pid_t pid;

                /* We only modify our own copy-on-write copy here. */
                args->double_fork = false;

                /* This inner child will be reparented to the subreaper/PID 1. Here we turn on SIGCHLD, so
                 * that the reaper knows when it's time to reap. */
                pid = clone_with_nested_stack(close_func, SIGCHLD|CLONE_FILES, args);
                if (pid >= 0)
                        return 0;
        }

        FOREACH_ARRAY(fd, args->fds, args->n_fds)
                if (*fd >= 0)
                        close(*fd); /* no assert() here, we are in the child and the result would be eaten up anyway */

        return 0;
}

void asynchronous_close_many_unpooled(const int fds[], size_t n_fds) {
        CloseArgs args = {
                .fds = fds,
                .n_fds = n_fds,
        };
        pid_t pid;
        int r;

        /* Closes all specified fds asynchronously from a single child process. The child operates on a
         * copy-on-write copy of our memory, hence the array may live on the caller's stack. */

        assert(fds || n_fds == 0);

        if (n_fds == 0)
                return;

        PROTECT_ERRNO;

        /* We want to fork off a process that is automatically reaped. For that we'd usually double-fork. But
         * we can optimize this a bit: if we are PID 1 or a subreaper anyway (the systemd service manager
         * process qualifies as this), we can avoid the double forking, since the double forked process would
         * be reparented back to us anyway. */
        r = is_reaper_process();
        if (r < 0)
                log_debug_errno(r, "Cannot determine if we are a reaper process, assuming we are not: %m");
        args.double_fork = r <= 0;

        pid = clone_with_nested_stack(close_func, CLONE_FILES | (args.double_fork ? 0 : SIGCHLD), &args);
        if (pid < 0)
                close_many(fds, n_fds); /* local fallback */
        else if (args.double_fork) {

                /* Reap the intermediate child. Key here is that we specify __WCLONE, since we didn't ask for
                 * any signal to be sent to us on process exit, and otherwise waitid() would refuse waiting
                 * then.
                 *
                 * We usually prefer calling waitid(), but before kernel 4.7 it didn't support __WCLONE while
                 * waitpid() did. Hence let's use waitpid() here, it's good enough for our purposes here. */
                for (;;)
                        if (waitpid(pid, NULL, __WCLONE) >= 0 || errno != EINTR)
                                break;
        }
}

void asynchronous_close_many(const int fds[], size_t n_fds) {
        size_t done;

        assert(fds || n_fds == 0);

        PROTECT_ERRNO;

        done = async_pool_submit_close(async_pool_get_default(), fds, n_fds);
        asynchronous_close_many_unpooled(fds + done, n_fds - done);
}

int asynchronous_close(int fd) {
        /* This is supposed to behave similar to safe_close(), but actually invoke close() asynchronously, so
         * that it will never block. Ideally the kernel would have an API for this, but it doesn't, so we
         * work around it, and hide this as a far away as we can.
         *
         * It is important to us that we don't use threads (via glibc pthread) in PID 1, hence we'll hand
         * the fd to a worker of the default AsyncPool if there is one, or else to a minimal subprocess.
         * Both share our fd table via CLONE_FILES. */

        if (fd < 0)
                return -EBADF; /* already invalid */

        asynchronous_close_many(&fd, 1);

        return -EBADF; /* return an invalidated fd */
}

int asynchronous_rm_rf(const char *p, RemoveFlags flags) {
        int r;

        assert(p);

        /* Forks off a child that destroys the specified path. This will be best effort only, i.e. the child
         * will attempt to do its thing, but we won't wait for it or check its success. */

        r = pidref_safe_fork("(sd-rmrf)", FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|FORK_DETACH, /* ret= */ NULL);
        if (r != 0)
                return r;

        /* Child */

        /* Let's block SIGTERM here, to grant the operation more time on e.g. final killing spree
         * during shutdown. If this gets stalled pid1 would eventually send SIGKILL to us. */
        BLOCK_SIGNALS(SIGTERM);

        r = rm_rf(p, flags);
        if (r < 0) {
                log_debug_errno(r, "Failed to rm -rf '%s', ignoring: %m", p);
                _exit(EXIT_FAILURE); /* This is a detached process, hence no one really cares, but who knows
                                      * maybe it's good for debugging/tracing to return an exit code
                                      * indicative of our failure here. */
        }

        _exit(EXIT_SUCCESS);
}
