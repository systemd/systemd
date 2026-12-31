/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <unistd.h>

#include "sd-daemon.h"
#include "sd-event.h"

#include "alloc-util.h"
#include "common-signal.h"
#include "fd-util.h"
#include "log.h"
#include "mountfsd-manager.h"
#include "signal-util.h"
#include "socket-util.h"
#include "time-util.h"
#include "umask-util.h"

int manager_new(Manager **ret) {
        _cleanup_(manager_freep) Manager *m = NULL;
        int r;

        assert(ret);

        m = new(Manager, 1);
        if (!m)
                return -ENOMEM;

        *m = (Manager) {
                .listen_fd = -EBADF,
                .worker_pool = {
                        .worker_name = "systemd-mountwork",
                        .worker_path = SYSTEMD_MOUNTWORK_PATH,
                        .fixed_worker_env = "MOUNTFS_FIXED_WORKER",
                        .n_workers_min = MOUNTFS_WORKERS_MIN,
                        .n_workers_max = MOUNTFS_WORKERS_MAX,
                        .ratelimit = { 5 * USEC_PER_SEC, 50 },
                },
        };

        r = sd_event_new(&m->event);
        if (r < 0)
                return r;

        r = sd_event_set_signal_exit(m->event, true);
        if (r < 0)
                return r;

        r = sd_event_add_signal(m->event, /* ret= */ NULL, (SIGRTMIN+18)|SD_EVENT_SIGNAL_PROCMASK, sigrtmin18_handler, /* userdata= */ NULL);
        if (r < 0)
                return r;

        r = sd_event_add_memory_pressure(m->event, /* ret= */ NULL, /* callback= */ NULL, /* userdata= */ NULL);
        if (r < 0)
                log_debug_errno(r, "Failed to allocate memory pressure event source, ignoring: %m");

        r = sd_event_set_watchdog(m->event, true);
        if (r < 0)
                log_debug_errno(r, "Failed to enable watchdog handling, ignoring: %m");

        r = worker_pool_setup(&m->worker_pool, m->event);
        if (r < 0)
                return r;

        *ret = TAKE_PTR(m);
        return 0;
}

Manager* manager_free(Manager *m) {
        if (!m)
                return NULL;

        worker_pool_done(&m->worker_pool);

        safe_close(m->listen_fd);

        sd_event_unref(m->event);

        return mfree(m);
}

int manager_startup(Manager *m) {
        int n;

        assert(m);
        assert(m->listen_fd < 0);

        n = sd_listen_fds(/* unset_environment= */ false);
        if (n < 0)
                return log_error_errno(n, "Failed to determine number of passed file descriptors: %m");
        if (n > 1)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Expected one listening fd, got %i.", n);
        if (n == 1)
                m->listen_fd = SD_LISTEN_FDS_START;
        else {
                static const union sockaddr_union sockaddr = {
                        .un.sun_family = AF_UNIX,
                        .un.sun_path = "/run/systemd/io.systemd.MountFileSystem",
                };

                m->listen_fd = xsocket_full(AF_UNIX, SOCK_STREAM, /* protocol= */ 0, XSOCKET_ACCEPT_FD);
                if (m->listen_fd < 0)
                        return log_error_errno(m->listen_fd, "Failed to bind on socket: %m");

                (void) sockaddr_un_unlink(&sockaddr.un);

                WITH_UMASK(0000)
                        if (bind(m->listen_fd, &sockaddr.sa, sockaddr_un_len(&sockaddr.un)) < 0)
                                return log_error_errno(errno, "Failed to bind socket: %m");

                if (listen(m->listen_fd, SOMAXCONN_DELUXE) < 0)
                        return log_error_errno(errno, "Failed to listen on socket: %m");
        }

        return worker_pool_start(&m->worker_pool, m->listen_fd);
}
