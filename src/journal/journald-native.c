/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/statvfs.h>
#include <unistd.h>

#include "sd-event.h"

#include "alloc-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "iovec-util.h"
#include "journal-internal.h"
#include "journald-client.h"
#include "journald-console.h"
#include "journald-context.h"
#include "journald-counters.h"
#include "journald-kmsg.h"
#include "journald-manager.h"
#include "journald-native.h"
#include "journald-syslog.h"
#include "journald-wall.h"
#include "log.h"
#include "log-ratelimit.h"
#include "memfd-util.h"
#include "memory-util.h"
#include "parse-util.h"
#include "path-util.h"
#include "pidref.h"
#include "process-util.h"
#include "selinux-util.h"
#include "socket-util.h"
#include "stat-util.h"
#include "string-util.h"
#include "unaligned.h"

static void manager_process_entry_meta(
                const char *p, size_t l,
                int *priority,
                char **identifier,
                char **message,
                size_t *message_size,
                bool *allow_object_pid,
                pid_t *object_pid,
                uint64_t *object_pidfd_id) {

        const char *v;

        assert(priority);
        assert(identifier);
        assert(message);
        assert(message_size);
        assert(allow_object_pid);
        assert(object_pid);
        assert(object_pidfd_id);

        /* We need to determine the priority of this entry for the rate limiting logic */

        if (l == 10 &&
            startswith(p, "PRIORITY=") &&
            p[9] >= '0' && p[9] <= '9')
                *priority = (*priority & LOG_FACMASK) | (p[9] - '0');

        else if (l == 17 &&
                 startswith(p, "SYSLOG_FACILITY=") &&
                 p[16] >= '0' && p[16] <= '9')
                *priority = LOG_PRI(*priority) | ((p[16] - '0') << 3);

        else if (l == 18 &&
                 startswith(p, "SYSLOG_FACILITY=") &&
                 p[16] >= '0' && p[16] <= '9' &&
                 p[17] >= '0' && p[17] <= '9')
                *priority = LOG_PRI(*priority) | (((p[16] - '0')*10 + (p[17] - '0')) << 3);

        else if (l >= 19 &&
                 startswith(p, "SYSLOG_IDENTIFIER=")) {
                char *t;

                t = memdup_suffix0(p + 18, l - 18);
                if (t)
                        free_and_replace(*identifier, t);

        } else if (l >= 8 &&
                   startswith(p, "MESSAGE=")) {
                char *t;

                t = memdup_suffix0(p + 8, l - 8);
                if (t) {
                        free_and_replace(*message, t);
                        *message_size = l - 8;
                }

        } else if (*allow_object_pid &&
                   l > STRLEN("OBJECT_PID=") &&
                   l < STRLEN("OBJECT_PID=") + DECIMAL_STR_MAX(pid_t) &&
                   (v = memory_startswith(p, l, "OBJECT_PID="))) {
                char buf[DECIMAL_STR_MAX(pid_t)];
                memcpy_suffix0(buf, v, l - STRLEN("OBJECT_PID="));

                (void) parse_pid(buf, object_pid);

        } else if (*allow_object_pid && (v = memory_startswith(p, l, "OBJECT_PIDFDID="))) {
                size_t n = l - STRLEN("OBJECT_PIDFDID=");
                const char *s = n < DECIMAL_STR_MAX(uint64_t) ? memdupa_suffix0(v, n) : NULL;
                uint64_t id;

                if (!s || strlen(s) != n || safe_atou64_full(s, 10, &id) < 0 || id == 0 ||
                    (*object_pidfd_id > 0 && *object_pidfd_id != id)) {
                        /* Never fall back to the PID alone, even if OBJECT_PID= comes later. */
                        log_debug("Invalid or conflicting OBJECT_PIDFDID=, ignoring object metadata.");
                        *allow_object_pid = false;
                        *object_pid = 0;
                } else
                        *object_pidfd_id = id;
        }
}

static int manager_process_entry(
                Manager *m,
                const void *buffer, size_t *remaining,
                ClientContext *context,
                const struct ucred *ucred,
                const struct timeval *tv) {

        /* Process a single entry from a native message. Returns 0 if nothing special happened and the message
         * processing should continue, and a negative or positive value otherwise.
         *
         * Note that *remaining is altered on both success and failure. */

        size_t n = 0, j, tn = SIZE_MAX, entry_size = 0;
        char *identifier = NULL, *message = NULL;
        size_t message_size = 0;
        struct iovec *iovec = NULL;
        int priority = LOG_INFO;
        _cleanup_(pidref_done) PidRef object_pidref = PIDREF_NULL;
        bool allow_object_pid = ucred && ucred->uid == 0;
        pid_t object_pid = 0;
        uint64_t object_pidfd_id = 0;
        const char *p;
        int r = 1, r_pid;

        assert(remaining);

        p = buffer;

        while (*remaining > 0) {
                const char *e, *q;

                e = memchr(p, '\n', *remaining);

                if (!e) {
                        /* Trailing noise, let's ignore it, and flush what we collected */
                        log_debug("Received message with trailing noise, ignoring.");
                        break; /* finish processing of the message */
                }

                if (e == p) {
                        /* Entry separator */
                        *remaining -= 1;
                        break;
                }

                if (IN_SET(*p, '.', '#')) {
                        /* Ignore control commands for now, and comments too. */
                        *remaining -= (e - p) + 1;
                        p = e + 1;
                        continue;
                }

                /* A property follows */
                if (n >= ENTRY_FIELD_COUNT_MAX) {
                        log_debug("Received an entry that has more than " STRINGIFY(ENTRY_FIELD_COUNT_MAX) " fields, ignoring entry.");
                        goto finish;
                }

                /* n existing properties, 1 new, +1 for _TRANSPORT */
                if (!GREEDY_REALLOC(iovec,
                                    n + 2 +
                                    N_IOVEC_META_FIELDS + N_IOVEC_OBJECT_FIELDS +
                                    client_context_extra_fields_n_iovec(context))) {
                        r = log_oom();
                        goto finish;
                }

                q = memchr(p, '=', e - p);
                if (q) {
                        if (journal_field_valid(p, q - p, /* allow_protected= */ false)) {
                                size_t l;

                                l = e - p;
                                if (l > DATA_SIZE_MAX) {
                                        log_debug("Received text block of %zu bytes is too large, ignoring entry.", l);
                                        goto finish;
                                }

                                if (entry_size + l + n + 1 > ENTRY_SIZE_MAX) { /* data + separators + trailer */
                                        log_debug("Entry is too big (%zu bytes after processing %zu entries), ignoring entry.",
                                                  entry_size + l, n + 1);
                                        goto finish;
                                }

                                /* If the field name starts with an underscore, skip the variable, since that indicates
                                 * a trusted field */
                                iovec[n++] = IOVEC_MAKE((char*) p, l);
                                entry_size += l;

                                manager_process_entry_meta(p, l,
                                                          &priority,
                                                          &identifier,
                                                          &message,
                                                          &message_size,
                                                          &allow_object_pid,
                                                          &object_pid,
                                                          &object_pidfd_id);
                        }

                        *remaining -= (e - p) + 1;
                        p = e + 1;
                        continue;
                } else {
                        uint64_t l, total;
                        char *k;

                        if (*remaining < e - p + 1 + sizeof(uint64_t) + 1) {
                                log_debug("Failed to parse message, ignoring.");
                                break;
                        }

                        l = unaligned_read_le64(e + 1);
                        if (l > DATA_SIZE_MAX) {
                                log_debug("Received binary data block of %"PRIu64" bytes is too large, ignoring entry.", l);
                                goto finish;
                        }

                        total = (e - p) + 1 + l;
                        if (entry_size + total + n + 1 > ENTRY_SIZE_MAX) { /* data + separators + trailer */
                                log_debug("Entry is too big (%"PRIu64"bytes after processing %zu fields), ignoring.",
                                          entry_size + total, n + 1);
                                goto finish;
                        }

                        if ((uint64_t) *remaining < e - p + 1 + sizeof(uint64_t) + l + 1 ||
                            e[1+sizeof(uint64_t)+l] != '\n') {
                                log_debug("Failed to parse message, ignoring.");
                                break;
                        }

                        k = malloc(total);
                        if (!k) {
                                log_oom();
                                break;
                        }

                        memcpy(k, p, e - p);
                        k[e - p] = '=';
                        memcpy(k + (e - p) + 1, e + 1 + sizeof(uint64_t), l);

                        if (journal_field_valid(p, e - p, /* allow_protected= */ false)) {
                                iovec[n] = IOVEC_MAKE(k, (e - p) + 1 + l);
                                entry_size += iovec[n].iov_len;
                                n++;

                                manager_process_entry_meta(k, (e - p) + 1 + l,
                                                          &priority,
                                                          &identifier,
                                                          &message,
                                                          &message_size,
                                                          &allow_object_pid,
                                                          &object_pid,
                                                          &object_pidfd_id);
                        } else
                                free(k);

                        *remaining -= (e - p) + 1 + sizeof(uint64_t) + l + 1;
                        p = e + 1 + sizeof(uint64_t) + l + 1;
                }
        }

        if (n <= 0)
                goto finish;

        tn = n++;
        iovec[tn] = IOVEC_MAKE_STRING("_TRANSPORT=journal");
        entry_size += STRLEN("_TRANSPORT=journal");

        if (entry_size + n + 1 > ENTRY_SIZE_MAX) { /* data + separators + trailer */
                log_debug("Entry is too big with %zu properties and %zu bytes, ignoring.", n, entry_size);
                goto finish;
        }

        r = 0; /* Success, we read the message. */

        /* Count before any filtering or rate limiting */
        manager_count_message(m, JOURNAL_TRANSPORT_NATIVE, priority);

        if (!client_context_test_priority(context, priority))
                goto finish;

        if (message) {
                r = client_context_check_keep_log(context, message, message_size);
                if (r <= 0)
                        goto finish;

                const PidRef *pidref = client_context_get_pidref(context);
                if (m->config.forward_to_syslog)
                        manager_forward_syslog(m, syslog_fixup_facility(priority), identifier, message, ucred, pidref, tv);

                if (m->config.forward_to_kmsg)
                        manager_forward_kmsg(m, priority, identifier, message, ucred, pidref);

                if (m->config.forward_to_console)
                        manager_forward_console(m, priority, identifier, message, ucred, pidref);

                if (m->config.forward_to_wall)
                        manager_forward_wall(m, priority, identifier, message, ucred, pidref);
        }

        if (pid_is_valid(object_pid)) {
                r_pid = pidref_set_pid_and_pidfd_id(&object_pidref, object_pid, object_pidfd_id);
                if (r_pid < 0)
                        log_ratelimit_full_errno(r_pid == -ESRCH ? LOG_DEBUG : LOG_WARNING, r_pid, JOURNAL_LOG_RATELIMIT,
                                                 "Failed to acquire reference for object PID " PID_FMT ", ignoring: %m", object_pid);
        }

        manager_dispatch_message(m, iovec, n, MALLOC_ELEMENTSOF(iovec), context, tv, priority, &object_pidref);

finish:
        for (j = 0; j < n; j++)  {
                if (j == tn)
                        continue;

                if (iovec[j].iov_base < buffer ||
                    (const char*) iovec[j].iov_base >= p + *remaining)
                        free(iovec[j].iov_base);
        }

        free(iovec);
        free(identifier);
        free(message);

        return r;
}

void manager_process_native_message(
                Manager *m,
                const char *buffer, size_t buffer_size,
                const struct ucred *ucred,
                const struct timeval *tv,
                ClientContext *context) {

        size_t remaining = buffer_size;
        int r;

        assert(m);
        assert(buffer || buffer_size == 0);

        do {
                r = manager_process_entry(m,
                                         (const uint8_t*) buffer + (buffer_size - remaining), &remaining,
                                         context, ucred, tv);
        } while (r == 0);
}

static size_t entry_size_max_by_ucred(const struct ucred *ucred, const ClientContext *context) {
        static uint64_t entry_size_max = UINT64_MAX;
        static bool entry_size_max_checked = false;
        int r;

        if (entry_size_max != UINT64_MAX)
                return entry_size_max;
        if (!entry_size_max_checked) {
                const char *p;

                entry_size_max_checked = true;

                p = secure_getenv("SYSTEMD_JOURNAL_FD_SIZE_MAX");
                if (p) {
                        r = parse_size(p, 1024, &entry_size_max);
                        if (r < 0)
                                log_warning_errno(r, "Failed to parse $SYSTEMD_JOURNAL_FD_SIZE_MAX, ignoring: %m");
                        else
                                return entry_size_max;
                }
        }

        /* Check for unprivileged senders, as the default limit of 768M is quite high and the socket is
         * unprivileged, to avoid abuses. */

        if (!ucred)
                return ENTRY_SIZE_UNPRIV_MAX;
        if (ucred->uid == 0) /* Shortcut for root senders */
                return ENTRY_SIZE_MAX;

        /* As an exception, allow coredumps to use the old max size for backward compatibility */
        if (context && context->unit &&
            (startswith(context->unit, "systemd-coredump@") ||
             streq(context->unit, "systemd-coredumpd.service")))
                return ENTRY_SIZE_MAX;

        return ENTRY_SIZE_UNPRIV_MAX;
}

int manager_process_native_file(
                Manager *m,
                int fd,
                const struct ucred *ucred,
                const struct timeval *tv,
                ClientContext *context) {

        struct stat st;
        bool sealed;
        int r;

        /* Data is in the passed fd, probably it didn't fit in a datagram. */

        assert(m);
        assert(fd >= 0);

        if (fstat(fd, &st) < 0)
                return log_ratelimit_error_errno(errno, JOURNAL_LOG_RATELIMIT,
                                                 "Failed to stat passed file: %m");

        r = stat_verify_regular(&st);
        if (r < 0)
                return log_ratelimit_error_errno(r, JOURNAL_LOG_RATELIMIT,
                                                 "File passed is not regular, ignoring message: %m");

        if (st.st_size <= 0)
                return 0;

        r = fd_verify_safe_flags(fd);
        if (r == -EREMOTEIO)
                return log_ratelimit_error_errno(r, JOURNAL_LOG_RATELIMIT,
                                                 "Unexpected flags of passed memory fd, ignoring message.");
        if (r < 0)
                return log_ratelimit_error_errno(r, JOURNAL_LOG_RATELIMIT,
                                                 "Failed to get flags of passed file: %m");

        /* If it's a memfd, check if it is sealed. If so, we can just mmap it and use it, and do not need to
         * copy the data out. */
        sealed = memfd_get_sealed(fd) > 0;

        if (!sealed && (!ucred || ucred->uid != 0)) {
                _cleanup_free_ char *k = NULL;
                const char *e;

                /* If this is not a sealed memfd, and the peer is unknown or unprivileged, then verify the
                 * path. */

                r = fd_get_path(fd, &k);
                if (r < 0)
                        return log_ratelimit_error_errno(r, JOURNAL_LOG_RATELIMIT,
                                                         "Failed to get path of passed fd: %m");

                e = PATH_STARTSWITH_SET(k, "/dev/shm/", "/tmp/", "/var/tmp/");
                if (!e)
                        return log_ratelimit_error_errno(SYNTHETIC_ERRNO(EPERM), JOURNAL_LOG_RATELIMIT,
                                                         "Received file outside of allowed directories, refusing.");

                if (!filename_is_valid(e))
                        return log_ratelimit_error_errno(SYNTHETIC_ERRNO(EPERM), JOURNAL_LOG_RATELIMIT,
                                                         "Received file in subdirectory of allowed directories, refusing.");
        }

        /* When !sealed, set a lower memory limit. We have to read the file, effectively doubling memory
         * use. */
        if ((size_t) st.st_size > entry_size_max_by_ucred(ucred, context) / (sealed ? 1 : 2))
                return log_ratelimit_error_errno(SYNTHETIC_ERRNO(EFBIG), JOURNAL_LOG_RATELIMIT,
                                                 "File passed too large (%"PRIu64" bytes), refusing.",
                                                 (uint64_t) st.st_size);

        if (sealed) {
                void *p;
                size_t ps;

                /* The file is sealed, we can just map it and use it. */

                ps = PAGE_ALIGN(st.st_size);
                assert(ps < SIZE_MAX);
                p = mmap(NULL, ps, PROT_READ, MAP_PRIVATE, fd, 0);
                if (p == MAP_FAILED)
                        return log_ratelimit_error_errno(errno, JOURNAL_LOG_RATELIMIT,
                                                         "Failed to map memfd: %m");

                manager_process_native_message(m, p, st.st_size, ucred, tv, context);
                munmap_safe(p, ps);

                return 0;
        }

        _cleanup_free_ void *p = NULL;
        struct statvfs vfs;
        ssize_t n;

        if (fstatvfs(fd, &vfs) < 0)
                return log_ratelimit_error_errno(errno, JOURNAL_LOG_RATELIMIT,
                                                 "Failed to stat file system of passed file: %m");

        /* Refuse operating on file systems that have mandatory locking enabled.
         * See also: https://github.com/systemd/systemd/issues/1822 */
        if (FLAGS_SET(vfs.f_flag, ST_MANDLOCK))
                return log_ratelimit_error_errno(SYNTHETIC_ERRNO(EPERM), JOURNAL_LOG_RATELIMIT,
                                                 "Received file descriptor from file system with mandatory locking enabled, not processing it.");

        /* Make the fd non-blocking. On regular files this has the effect of bypassing mandatory
         * locking. Of course, this should normally not be necessary given the check above, but let's
         * better be safe than sorry, after all NFS is pretty confusing regarding file system flags,
         * and we better don't trust it, and so is SMB. */
        r = fd_nonblock(fd, /* nonblock= */ true);
        if (r < 0)
                return log_ratelimit_error_errno(r, JOURNAL_LOG_RATELIMIT,
                                                 "Failed to make fd non-blocking: %m");

        /* The file is not sealed, we can't map the file here, since clients might then truncate it
         * and trigger a SIGBUS for us. So let's stupidly read it. */

        p = malloc(st.st_size);
        if (!p)
                return log_oom();

        n = pread(fd, p, st.st_size, 0);
        if (n < 0)
                return log_ratelimit_error_errno(errno, JOURNAL_LOG_RATELIMIT,
                                                 "Failed to read file: %m");
        if (n > 0)
                manager_process_native_message(m, p, n, ucred, tv, context);

        return 0;
}

int manager_open_native_socket(Manager *m, const char *native_socket) {
        int r;

        assert(m);
        assert(native_socket);

        if (m->native_fd < 0) {
                union sockaddr_union sa;
                size_t sa_len;

                r = sockaddr_un_set_path(&sa.un, native_socket);
                if (r < 0)
                        return log_error_errno(r, "Unable to use namespace path %s for AF_UNIX socket: %m", native_socket);
                sa_len = r;

                m->native_fd = xsocket_full(AF_UNIX, SOCK_DGRAM|SOCK_NONBLOCK, /* protocol= */ 0,
                                            XSOCKET_ACCEPT_FD);
                if (m->native_fd < 0)
                        return log_error_errno(m->native_fd, "socket() failed: %m");

                (void) sockaddr_un_unlink(&sa.un);

                r = bind(m->native_fd, &sa.sa, sa_len);
                if (r < 0)
                        return log_error_errno(errno, "bind(%s) failed: %m", sa.un.sun_path);

                (void) chmod(sa.un.sun_path, 0666);
        } else
                (void) fd_nonblock(m->native_fd, /* nonblock= */ true);

        r = socket_enable_passcred_passpidfd(m->native_fd);
        if (r < 0)
                return log_error_errno(r, "Failed to enable SO_PASSCRED/SO_PASSPIDFD on native socket: %m");

        if (mac_selinux_use()) {
                r = setsockopt_int(m->native_fd, SOL_SOCKET, SO_PASSSEC, /* value= */ true);
                if (r < 0)
                        log_full_errno(ERRNO_IS_NEG_NOT_SUPPORTED(r) ? LOG_DEBUG : LOG_WARNING, r, "SO_PASSSEC failed, ignoring: %m");
        }

        r = setsockopt_int(m->native_fd, SOL_SOCKET, SO_TIMESTAMP, /* value= */ true);
        if (r < 0)
                return log_error_errno(r, "SO_TIMESTAMP failed: %m");

        r = sd_event_add_io(m->event, &m->native_event_source, m->native_fd, EPOLLIN, manager_process_datagram, m);
        if (r < 0)
                return log_error_errno(r, "Failed to add native manager fd to event loop: %m");

        r = sd_event_source_set_priority(m->native_event_source, SD_EVENT_PRIORITY_NORMAL+5);
        if (r < 0)
                return log_error_errno(r, "Failed to adjust native event source priority: %m");

        return 0;
}
