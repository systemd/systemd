/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Fuzz target for what udevd does with received uevents and with the notifications of its workers:
 * event_queue_insert(), event_find_blocker(), event_enter_locked() via on_worker_notify(), and the
 * requeueing of locked events. The uevents are received as udevd receives them, with
 * sd_device_monitor_receive() on a monitor without filters.
 *
 * The monitor's socket is an AF_UNIX socket. The uevents are sent to it from AF_UNIX sockets bound to
 * addresses that sd_device_monitor_receive() takes for the netlink address of the kernel or of udevd (see
 * fuzz_bind_netlink_address()), with the credentials the kernel attaches (SO_PASSCRED), or explicit ones,
 * which need privileges (CAP_SETUID) for other UIDs than our own. Without them, such uevents are skipped.
 *
 * Worker notifications are sent over an AF_UNIX socketpair to on_worker_notify(), with a fake worker that
 * has our own PID. The manager runs in test mode, so it neither touches /run/udev/ nor sends uevents.
 *
 * Input: one byte of flags (bit 0: stop the exec queue as with "udevadm control --stop-exec-queue"),
 * then records of [type][length (le16)][payload]. The low three bits of the type select the record kind
 * (see below, modulo _RECORD_MAX); for datagrams bit 3 spoofs the sender's port ID, bits 4-5 select the
 * sender's credentials (the ones the kernel attaches, our own UID, UID 65534, or UID 0, which needs
 * CAP_SETUID unless we are root), and bit 6 sets USEC_INITIALIZED as udevd does for kernel uevents. For
 * requeue records bit 3 lets the requeue interval of all locked events elapse first (see
 * expire_locked_events()). */

#include "sd-event.h"

#include "constants.h"
#include "device-monitor-private.h"
#include "device-private.h"
#include "device-util.h"
#include "fd-util.h"
#include "fuzz.h"
#include "fuzz-network.h"
#include "hashmap.h"
#include "io-util.h"
#include "iovec-util.h"
#include "pidref.h"
#include "prioq.h"
#include "process-util.h"
#include "signal-util.h"
#include "socket-util.h"
#include "tests.h"
#include "unaligned.h"
#include "udev-manager.h"
#include "user-util.h"

#define MAX_RECORDS 64U

enum {
        RECORD_KERNEL,          /* multicast from the kernel */
        RECORD_UDEV,            /* multicast from udevd */
        RECORD_NOTIFY,          /* notification from a worker */
        RECORD_REQUEUE,         /* requeue locked events */
        _RECORD_MAX,
};

static bool device_needs_sysfs_for_whole_disk(sd_device *dev) {
        /* udev_get_whole_disk() looks up the parent of partitions in sysfs. */
        return device_in_subsystem(dev, "block") > 0 && device_is_devtype(dev, "disk") <= 0;
}

static void find_blockers(Manager *manager) {
        LIST_FOREACH(event, event, manager->events)
                if (event->state == EVENT_QUEUED)
                        event_find_blocker(event);
}

static Event* find_runnable_event(Manager *manager) {
        LIST_FOREACH(event, event, manager->events)
                if (event->state == EVENT_QUEUED && !event->blocker)
                        return event;

        return NULL;
}

static void expire_locked_events(Manager *manager) {
        Event *event;

        /* udevd requeues locked events once EVENT_REQUEUE_INTERVAL_USEC has passed since they were locked,
         * which never happens within the run of one input. Pretend it did. All keys become equal, hence
         * the priority queue stays valid. */
        PRIOQ_FOREACH_ITEM(manager->locked_events_by_time, event)
                event->requeue_next_usec = 0;
}

static void process_notify(
                Manager *manager,
                Worker *worker,
                const int notify_fds[static 2],
                const uint8_t *p,
                size_t len) {

        if (len == 0 || len > NOTIFY_BUFFER_MAX)
                return;

        if (!worker->event) {
                Event *event;

                /* Pretend the worker got an event to process, as worker_attach_event() does. */
                find_blockers(manager);
                event = find_runnable_event(manager);
                if (!event)
                        return;

                worker->state = WORKER_RUNNING;
                worker->event = event;
                event->state = EVENT_RUNNING;
                event->worker = worker;
        }

        if (send(notify_fds[0], p, len, MSG_DONTWAIT) < 0)
                return;

        (void) on_worker_notify(/* s= */ NULL, notify_fds[1], EPOLLIN, manager);

        /* Drain anything on_worker_notify() did not consume. */
        (void) flush_fd(notify_fds[1]);

        /* After a worker finished, on_post() calls event_queue_start(), which looks up the blockers of all
         * queued events again. It does not do that while the queue is stopped (udevadm control
         * --stop-exec-queue, bit 0 of the flags byte). */
        if (!manager->stop_exec_queue)
                find_blockers(manager);
}

static void process_datagram(
                Manager *manager,
                sd_device_monitor *monitor,
                const union sockaddr_union *monitor_address,
                socklen_t monitor_address_size,
                unsigned kind,
                uint8_t type,
                const uint8_t *p,
                size_t len) {

        _cleanup_(sd_device_unrefp) sd_device *dev = NULL;
        _cleanup_close_ int fd = -EBADF;
        bool from_kernel = kind == RECORD_KERNEL, spoofed = FLAGS_SET(type, 1 << 3);
        CMSG_BUFFER_TYPE(CMSG_SPACE(sizeof(struct ucred))) control = {};
        struct iovec iov = IOVEC_MAKE((void*) p, len);
        struct msghdr mh = {
                .msg_name = (void*) monitor_address,
                .msg_namelen = monitor_address_size,
                .msg_iov = &iov,
                .msg_iovlen = 1,
        };
        uid_t uid;
        int r;

        /* The kernel sends from port ID 0, udevd from its own, a spoofed sender the other way round */
        fd = ASSERT_OK_ERRNO(socket(AF_UNIX, SOCK_DGRAM|SOCK_CLOEXEC, 0));
        ASSERT_OK(fuzz_bind_netlink_address(fd,
                                            /* nl_pid= */ from_kernel != spoofed ? 0 : 4242,
                                            from_kernel ? MONITOR_GROUP_KERNEL : MONITOR_GROUP_UDEV));

        /* By default the kernel attaches our own credentials, which the monitor trusts whether we run as
         * root or not, so that the corpus is fully exercised by unprivileged test runs too. */
        switch ((type >> 4) & 0x03) {
        case 0:
                uid = UID_INVALID;
                break;
        case 1:
                uid = getuid();
                break;
        case 2:
                uid = UID_NOBODY;
                break;
        default:
                uid = 0;
        }

        if (uid_is_valid(uid)) {
                struct cmsghdr *cmsg;

                mh.msg_control = &control;
                mh.msg_controllen = sizeof(control);

                cmsg = CMSG_FIRSTHDR(&mh);
                *cmsg = (struct cmsghdr) {
                        .cmsg_level = SOL_SOCKET,
                        .cmsg_type = SCM_CREDENTIALS,
                        .cmsg_len = CMSG_LEN(sizeof(struct ucred)),
                };
                *CMSG_TYPED_DATA(cmsg, struct ucred) = (struct ucred) {
                        .pid = getpid_cached(),
                        .uid = uid,
                        .gid = getgid(),
                };
        }

        if (sendmsg(fd, &mh, MSG_DONTWAIT) < 0)
                return;

        r = sd_device_monitor_receive(monitor, &dev);

        /* Drop the datagram if it wasn't taken */
        (void) flush_fd(sd_device_monitor_get_fd(monitor));

        if (r <= 0)
                return;

        if (FLAGS_SET(type, 1 << 6))
                (void) device_ensure_usec_initialized(dev, /* device_old= */ NULL);

        /* This is what udevd does with received uevents, and with events read back from the fd store. */
        if (event_queue_insert(manager, dev) < 0)
                return;

        if (!device_needs_sysfs_for_whole_disk(dev))
                (void) manager_requeue_locked_events_by_device(manager, dev);

        /* udevd only looks up blockers when it starts queued events, see process_notify() */
        if (!manager->stop_exec_queue)
                find_blockers(manager);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
        _cleanup_(manager_freep) Manager *manager = NULL;
        _cleanup_(sd_device_monitor_unrefp) sd_device_monitor *monitor = NULL;
        _cleanup_close_pair_ int notify_fds[2] = EBADF_PAIR;
        _cleanup_close_ int monitor_fd = -EBADF;
        _cleanup_(worker_freep) Worker *worker = NULL;
        union sockaddr_union monitor_address;
        socklen_t monitor_address_size = sizeof(monitor_address);
        uint8_t flags;

        if (outside_size_range(size, 1, 65536))
                return 0;

        fuzz_forbid_network();
        fuzz_setup_logging();

        /* on_worker_notify() answers watch requests with SIGUSR1 to the worker, i.e. to us */
        ASSERT_OK_ERRNO(sigaction(SIGUSR1, &sigaction_ignore, /* oldact= */ NULL));

        flags = data[0];
        data++;
        size--;

        /* The monitor's socket, see above. Its address reads as a netlink address too, as the monitor takes
         * its port ID from it. */
        monitor_fd = ASSERT_OK_ERRNO(socket(AF_UNIX, SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK, 0));
        ASSERT_OK(setsockopt_int(monitor_fd, SOL_SOCKET, SO_PASSCRED, /* value= */ true));
        ASSERT_OK(fuzz_bind_netlink_address(monitor_fd, /* nl_pid= */ getpid_cached(), MONITOR_GROUP_NONE));
        ASSERT_OK_ERRNO(getsockname(monitor_fd, &monitor_address.sa, &monitor_address_size));
        ASSERT_OK(device_monitor_new_full(&monitor, MONITOR_GROUP_NONE, TAKE_FD(monitor_fd)));

        manager = ASSERT_NOT_NULL(manager_new());
        ASSERT_OK(sd_event_new(&manager->event));
        manager->test_mode = true;
        manager->stop_exec_queue = FLAGS_SET(flags, 1 << 0);

        ASSERT_OK_ERRNO(socketpair(AF_UNIX, SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK, 0, notify_fds));
        ASSERT_OK(setsockopt_int(notify_fds[1], SOL_SOCKET, SO_PASSCRED, /* value= */ true));
        (void) setsockopt_int(notify_fds[1], SOL_SOCKET, SO_PASSPIDFD, /* value= */ true);

        /* A worker with our own PID, so that the notifications we send are attributed to it. Not owned by
         * the hashmap, worker_free() removes it from there and detaches its event. */
        worker = ASSERT_NOT_NULL(new(Worker, 1));
        *worker = (Worker) {
                .manager = manager,
                .pidref = PIDREF_MAKE_FROM_PID(getpid_cached()),
                .state = WORKER_IDLE,
        };
        ASSERT_OK_POSITIVE(hashmap_ensure_put(&manager->workers, &pidref_hash_ops, &worker->pidref, worker));

        for (unsigned n_records = 0; size >= 3 && n_records < MAX_RECORDS; n_records++) {
                uint8_t type = data[0];
                unsigned kind = (type & 0x07) % _RECORD_MAX;
                size_t len = MIN((size_t) unaligned_read_le16(data + 1), size - 3);
                const uint8_t *p = data + 3;

                data += 3 + len;
                size -= 3 + len;

                switch (kind) {
                case RECORD_KERNEL:
                case RECORD_UDEV:
                        process_datagram(manager, monitor, &monitor_address, monitor_address_size,
                                         kind, type, p, len);
                        break;
                case RECORD_NOTIFY:
                        process_notify(manager, worker, notify_fds, p, len);
                        break;
                case RECORD_REQUEUE:
                        if (FLAGS_SET(type, 1 << 3))
                                expire_locked_events(manager);
                        (void) manager_requeue_locked_events(manager);
                        break;
                }
        }

        return 0;
}
