/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <unistd.h>
#include <sys/stat.h>

#include "sd-event.h"

#include "alloc-util.h"
#include "dirent-util.h"
#include "env-file.h"
#include "errno-util.h"
#include "escape.h"
#include "fd-util.h"
#include "fdset.h"
#include "fileio.h"
#include "fs-util.h"
#include "iovec-util.h"
#include "journal-internal.h"
#include "journald-client.h"
#include "journald-console.h"
#include "journald-context.h"
#include "journald-counters.h"
#include "journald-kmsg.h"
#include "journald-manager.h"
#include "journald-stream.h"
#include "journald-sync.h"
#include "journald-syslog.h"
#include "journald-wall.h"
#include "log.h"
#include "log-ratelimit.h"
#include "mkdir.h"
#include "parse-util.h"
#include "pidref.h"
#include "selinux-util.h"
#include "socket-util.h"
#include "stdio-util.h"
#include "string-util.h"
#include "syslog-util.h"
#include "tmpfile-util.h"
#include "unit-name.h"

#define STDOUT_STREAMS_MAX (64*1024)

/* During the "setup" protocol phase of the stream logic let's define a different maximum line length than
 * during the actual operational phase. We want to allow users to specify very short line lengths after all,
 * but the unit name we embed in the setup protocol might be longer than that. Hence, during the setup phase
 * let's enforce a line length matching the maximum unit name length (255) */
#define STDOUT_STREAM_SETUP_PROTOCOL_LINE_MAX (UNIT_NAME_MAX-1U)

/* The different types of log record terminators: a real \n was read, a NUL character was read, the maximum line length
 * was reached, or the end of the stream was reached */

typedef enum LineBreak {
        LINE_BREAK_NEWLINE,
        LINE_BREAK_NUL,
        LINE_BREAK_LINE_MAX,
        LINE_BREAK_EOF,
        LINE_BREAK_PID_CHANGE,
        _LINE_BREAK_MAX,
        _LINE_BREAK_INVALID = -EINVAL,
} LineBreak;

StdoutStream* stdout_stream_free(StdoutStream *s) {
        if (!s)
                return NULL;

        while (s->stream_sync_reqs)
                stream_sync_req_free(s->stream_sync_reqs);

        if (s->manager) {
                if (s->context)
                        client_context_release(s->manager, s->context);

                assert(s->manager->n_stdout_streams > 0);
                s->manager->n_stdout_streams--;
                LIST_REMOVE(stdout_stream, s->manager->stdout_streams, s);

                if (s->in_notify_queue)
                        LIST_REMOVE(stdout_stream_notify_queue, s->manager->stdout_streams_notify_queue, s);
        }

        sd_event_source_disable_unref(s->event_source);
        safe_close(s->fd);
        pidref_done(&s->pidref);
        free(s->label);
        free(s->identifier);
        free(s->unit_id);
        free(s->state_file);
        free(s->buffer);

        return mfree(s);
}

DEFINE_TRIVIAL_CLEANUP_FUNC(StdoutStream*, stdout_stream_free);

void stdout_stream_terminate(StdoutStream *s) {
        if (!s)
                return;

        if (s->state_file)
                (void) unlink(s->state_file);

        /* PID 1 keeps a copy of the connection in our fd store, which would keep it open after we close
         * ours, with nothing reading from it anymore: once the socket buffer is full, the writer would
         * block forever. Shut it down, so that the writer gets EPIPE instead, as for a stream that isn't
         * in the fd store, and PID 1 sees EPOLLHUP and drops its copy. */
        if (s->fdstore)
                (void) shutdown(s->fd, SHUT_RDWR);

        StreamSyncReq *ssr;
        while ((ssr = s->stream_sync_reqs)) {
                SyncReq *req = ssr->req;
                stream_sync_req_free(TAKE_PTR(ssr));
                sync_req_revalidate(TAKE_PTR(req));
        }

        Manager *manager = s->manager;
        stdout_stream_free(TAKE_PTR(s));
        (void) manager_start_or_stop_idle_timer(manager); /* Maybe we are idle now? */
}

static int stdout_stream_save(StdoutStream *s) {
        _cleanup_(unlink_and_freep) char *temp_path = NULL;
        _cleanup_fclose_ FILE *f = NULL;
        int r;

        assert(s);

        if (s->state != STDOUT_STREAM_RUNNING)
                return 0;

        if (!s->state_file) {
                struct stat st;
                uint64_t cookie;

                r = fstat(s->fd, &st);
                if (r < 0)
                        return log_ratelimit_warning_errno(errno, JOURNAL_LOG_RATELIMIT,
                                                           "Failed to stat connected stream: %m");

                /* Identify the stream by device, inode and socket cookie: socket inode numbers are 32-bit
                 * and get reused, the cookie never is. Device and inode come first so that older versions
                 * can still parse the name. */
                r = socket_get_cookie(s->fd, &cookie);
                if (r < 0)
                        return log_ratelimit_warning_errno(r, JOURNAL_LOG_RATELIMIT,
                                                           "Failed to get cookie of connected stream: %m");

                s->state_file = asprintf_safe("%s/streams/%lu:%lu:%" PRIu64,
                                              s->manager->runtime_directory,
                                              (unsigned long) st.st_dev,
                                              (unsigned long) st.st_ino,
                                              cookie);
                if (!s->state_file)
                        return log_oom();
        }

        (void) mkdir_parents(s->state_file, 0755);

        r = fopen_temporary(s->state_file, &f, &temp_path);
        if (r < 0)
                goto fail;

        fprintf(f,
                "# This is private data. Do not parse\n"
                "PRIORITY=%i\n"
                "LEVEL_PREFIX=%i\n"
                "FORWARD_TO_SYSLOG=%i\n"
                "FORWARD_TO_KMSG=%i\n"
                "FORWARD_TO_CONSOLE=%i\n"
                "STREAM_ID=%s\n",
                s->priority,
                s->level_prefix,
                s->forward_to_syslog,
                s->forward_to_kmsg,
                s->forward_to_console,
                s->id_field + STRLEN("_STREAM_ID="));

        if (!isempty(s->identifier)) {
                _cleanup_free_ char *escaped = NULL;

                escaped = cescape(s->identifier);
                if (!escaped) {
                        r = -ENOMEM;
                        goto fail;
                }

                fprintf(f, "IDENTIFIER=%s\n", escaped);
        }

        if (!isempty(s->unit_id)) {
                _cleanup_free_ char *escaped = NULL;

                escaped = cescape(s->unit_id);
                if (!escaped) {
                        r = -ENOMEM;
                        goto fail;
                }

                fprintf(f, "UNIT=%s\n", escaped);
        }

        r = fflush_and_check(f);
        if (r < 0)
                goto fail;

        r = RET_NERRNO(rename(temp_path, s->state_file));
        if (r < 0)
                goto fail;

        temp_path = mfree(temp_path);

        if (!s->fdstore && !s->in_notify_queue) {
                LIST_PREPEND(stdout_stream_notify_queue, s->manager->stdout_streams_notify_queue, s);
                s->in_notify_queue = true;

                if (s->manager->notify_event_source) {
                        r = sd_event_source_set_enabled(s->manager->notify_event_source, SD_EVENT_ON);
                        if (r < 0)
                                log_ratelimit_warning_errno(r, JOURNAL_LOG_RATELIMIT, "Failed to enable notify event source: %m");
                }
        }

        return 0;

fail:
        (void) unlink(s->state_file);
        return log_ratelimit_error_errno(r, JOURNAL_LOG_RATELIMIT,
                                         "Failed to save stream data %s: %m", s->state_file);
}

static void stdout_stream_pin_context(StdoutStream *s) {
        int r;

        assert(s);

        if (s->context || !pidref_is_set(&s->pidref))
                return;

        r = client_context_acquire_lazy(s->manager, &s->pidref, &s->context);
        if (r < 0)
                log_ratelimit_warning_errno(r, JOURNAL_LOG_RATELIMIT,
                                            "Failed to acquire client context, ignoring: %m");
        else {
                pidref_done(&s->pidref);
                s->context_pending = true;
        }
}

static int stdout_stream_log(
                StdoutStream *s,
                const char *p,
                LineBreak line_break) {

        struct iovec *iovec;
        int priority;
        char syslog_priority[] = "PRIORITY=\0";
        char syslog_facility[STRLEN("SYSLOG_FACILITY=") + DECIMAL_STR_MAX(int) + 1];
        _cleanup_free_ char *message = NULL, *syslog_identifier = NULL;
        size_t n = 0, m;
        int r;

        assert(s);
        assert(p);

        assert(line_break >= 0);
        assert(line_break < _LINE_BREAK_MAX);

        stdout_stream_pin_context(s);
        if (s->context) {
                /* Apply the stream's own metadata once, even if a datagram populated the context first. */
                client_context_maybe_refresh(s->manager, s->context, &s->ucred,
                                             s->context_pending ? s->label : NULL,
                                             s->context_pending ? s->unit_id : NULL, USEC_INFINITY);
                s->context_pending = false;
        }

        priority = s->priority;

        if (s->level_prefix)
                syslog_parse_priority(&p, &priority, /* with_facility= */ false);

        if (isempty(p))
                return 0;

        /* Count before any filtering or rate limiting */
        manager_count_message(s->manager, JOURNAL_TRANSPORT_STREAM, priority);

        if (!client_context_test_priority(s->context, priority))
                return 0;

        r = client_context_check_keep_log(s->context, p, strlen(p));
        if (r <= 0)
                return r;

        const PidRef *pidref = s->pidref.fd >= 0 ? &s->pidref : client_context_get_pidref(s->context);
        if (s->forward_to_syslog || s->manager->config.forward_to_syslog)
                manager_forward_syslog(s->manager, syslog_fixup_facility(priority), s->identifier, p, &s->ucred, pidref, /* tv= */ NULL);

        if (s->forward_to_kmsg || s->manager->config.forward_to_kmsg)
                manager_forward_kmsg(s->manager, priority, s->identifier, p, &s->ucred, pidref);

        if (s->forward_to_console || s->manager->config.forward_to_console)
                manager_forward_console(s->manager, priority, s->identifier, p, &s->ucred, pidref);

        if (s->manager->config.forward_to_wall)
                manager_forward_wall(s->manager, priority, s->identifier, p, &s->ucred, pidref);

        m = N_IOVEC_META_FIELDS + 7 + client_context_extra_fields_n_iovec(s->context);
        iovec = newa(struct iovec, m);

        iovec[n++] = IOVEC_MAKE_STRING("_TRANSPORT=stdout");
        iovec[n++] = IOVEC_MAKE_STRING(s->id_field);

        syslog_priority[STRLEN("PRIORITY=")] = '0' + LOG_PRI(priority);
        iovec[n++] = IOVEC_MAKE_STRING(syslog_priority);

        if (LOG_FAC(priority) != 0) {
                xsprintf(syslog_facility, "SYSLOG_FACILITY=%i", LOG_FAC(priority));
                iovec[n++] = IOVEC_MAKE_STRING(syslog_facility);
        }

        if (s->identifier) {
                syslog_identifier = strjoin("SYSLOG_IDENTIFIER=", s->identifier);
                if (syslog_identifier)
                        iovec[n++] = IOVEC_MAKE_STRING(syslog_identifier);
        }

        static const char * const line_break_field_table[_LINE_BREAK_MAX] = {
                [LINE_BREAK_NEWLINE]    = NULL, /* Do not add field if traditional newline */
                [LINE_BREAK_NUL]        = "_LINE_BREAK=nul",
                [LINE_BREAK_LINE_MAX]   = "_LINE_BREAK=line-max",
                [LINE_BREAK_EOF]        = "_LINE_BREAK=eof",
                [LINE_BREAK_PID_CHANGE] = "_LINE_BREAK=pid-change",
        };

        const char *c = line_break_field_table[line_break];

        /* If this log message was generated due to an uncommon line break then mention this in the log
         * entry */
        if (c)
                iovec[n++] = IOVEC_MAKE_STRING(c);

        message = strjoin("MESSAGE=", p);
        if (message)
                iovec[n++] = IOVEC_MAKE_STRING(message);

        manager_dispatch_message(s->manager, iovec, n, m, s->context, /* tv= */ NULL, priority, /* object_pidref= */ NULL);
        return 0;
}

static int syslog_parse_priority_and_facility(const char *s) {
        int prio, r;

        /* Parses both facility and priority in one value, i.e. is different from log_level_from_string()
         * which only parses the priority and refuses any facility value */

        r = safe_atoi(s, &prio);
        if (r < 0)
                return r;

        if (prio < 0 || prio > 999)
                return -ERANGE;

        return prio;
}

static int stdout_stream_line(StdoutStream *s, char *p, LineBreak line_break) {
        char *orig;
        int r;

        assert(s);
        assert(p);

        orig = p;
        p = strstrip(p);

        /* line breaks by NUL, line max length or EOF are not permissible during the negotiation part of the protocol */
        if (line_break != LINE_BREAK_NEWLINE && s->state != STDOUT_STREAM_RUNNING)
                return log_ratelimit_warning_errno(SYNTHETIC_ERRNO(EINVAL), JOURNAL_LOG_RATELIMIT,
                                                   "Control protocol line not properly terminated.");

        switch (s->state) {

        case STDOUT_STREAM_IDENTIFIER:
                if (!isempty(p)) {
                        s->identifier = strdup(p);
                        if (!s->identifier)
                                return log_oom();
                }

                s->state = STDOUT_STREAM_UNIT_ID;
                return 0;

        case STDOUT_STREAM_UNIT_ID:
                if (s->ucred.uid == 0 &&
                    unit_name_is_valid(p, UNIT_NAME_PLAIN|UNIT_NAME_INSTANCE)) {

                        s->unit_id = strdup(p);
                        if (!s->unit_id)
                                return log_oom();
                }

                s->state = STDOUT_STREAM_PRIORITY;
                return 0;

        case STDOUT_STREAM_PRIORITY: {
                int priority;

                priority = syslog_parse_priority_and_facility(p);
                if (priority < 0)
                        return log_ratelimit_warning_errno(priority, JOURNAL_LOG_RATELIMIT,
                                                           "Failed to parse log priority line: %m");

                s->priority = priority;
                s->state = STDOUT_STREAM_LEVEL_PREFIX;
                return 0;
        }

        case STDOUT_STREAM_LEVEL_PREFIX:
                r = parse_boolean(p);
                if (r < 0)
                        return log_ratelimit_warning_errno(r, JOURNAL_LOG_RATELIMIT,
                                                           "Failed to parse level prefix line: %m");

                s->level_prefix = r;
                s->state = STDOUT_STREAM_FORWARD_TO_SYSLOG;
                return 0;

        case STDOUT_STREAM_FORWARD_TO_SYSLOG:
                r = parse_boolean(p);
                if (r < 0)
                        return log_ratelimit_warning_errno(r, JOURNAL_LOG_RATELIMIT,
                                                           "Failed to parse forward to syslog line: %m");

                s->forward_to_syslog = r;
                s->state = STDOUT_STREAM_FORWARD_TO_KMSG;
                return 0;

        case STDOUT_STREAM_FORWARD_TO_KMSG:
                r = parse_boolean(p);
                if (r < 0)
                        return log_ratelimit_warning_errno(r, JOURNAL_LOG_RATELIMIT,
                                                           "Failed to parse copy to kmsg line: %m");

                s->forward_to_kmsg = r;
                s->state = STDOUT_STREAM_FORWARD_TO_CONSOLE;
                return 0;

        case STDOUT_STREAM_FORWARD_TO_CONSOLE:
                r = parse_boolean(p);
                if (r < 0)
                        return log_ratelimit_warning_errno(r, JOURNAL_LOG_RATELIMIT,
                                                           "Failed to parse copy to console line.");

                s->forward_to_console = r;
                s->state = STDOUT_STREAM_RUNNING;

                /* Services may log exclusively via datagrams. Pin their context even if they never
                 * write a line to the stream, but don't read the executor's metadata before execve(). */
                if (s->unit_id)
                        stdout_stream_pin_context(s);

                /* Try to save the stream, so that journald can be restarted and we can recover */
                (void) stdout_stream_save(s);
                return 0;

        case STDOUT_STREAM_RUNNING:
                return stdout_stream_log(s, orig, line_break);
        }

        assert_not_reached();
}

static int stdout_stream_found(
                StdoutStream *s,
                char *p,
                size_t l,
                LineBreak line_break) {

        char saved;
        int r;

        assert(s);
        assert(p);

        /* Let's NUL terminate the specified buffer for this call, and revert back afterwards */
        saved = p[l];
        p[l] = 0;
        r = stdout_stream_line(s, p, line_break);
        p[l] = saved;

        return r;
}

static size_t stdout_stream_line_max(StdoutStream *s) {
        assert(s);

        /* During the "setup" phase of our protocol, let's ensure we use a line length where a full unit name
         * can fit in */
        if (s->state != STDOUT_STREAM_RUNNING)
                return STDOUT_STREAM_SETUP_PROTOCOL_LINE_MAX;

        /* After the protocol's "setup" phase is complete, let's use whatever the user configured */
        return s->manager->config.line_max;
}

static int stdout_stream_scan(
                StdoutStream *s,
                char *p,
                size_t remaining,
                LineBreak force_flush,
                size_t *ret_consumed) {

        size_t consumed = 0;
        int r;

        assert(s);
        assert(p);

        for (;;) {
                LineBreak line_break;
                size_t skip, found;
                char *end1, *end2;
                size_t tmp_remaining, line_max;

                line_max = stdout_stream_line_max(s);
                tmp_remaining = MIN(remaining, line_max);

                end1 = memchr(p, '\n', tmp_remaining);
                end2 = memchr(p, 0, end1 ? (size_t) (end1 - p) : tmp_remaining);

                if (end2) {
                        /* We found a NUL terminator */
                        found = end2 - p;
                        skip = found + 1;
                        line_break = LINE_BREAK_NUL;
                } else if (end1) {
                        /* We found a \n terminator */
                        found = end1 - p;
                        skip = found + 1;
                        line_break = LINE_BREAK_NEWLINE;
                } else if (remaining >= line_max) {
                        /* Force a line break after the maximum line length */
                        found = skip = line_max;
                        line_break = LINE_BREAK_LINE_MAX;
                } else
                        break;

                r = stdout_stream_found(s, p, found, line_break);
                if (r < 0)
                        return r;

                p += skip;
                consumed += skip;
                remaining -= skip;
        }

        if (force_flush >= 0 && remaining > 0) {
                r = stdout_stream_found(s, p, remaining, force_flush);
                if (r < 0)
                        return r;

                consumed += remaining;
        }

        if (ret_consumed)
                *ret_consumed = consumed;

        return 0;
}

typedef enum WriterChange {
        WRITER_UNCHANGED,
        WRITER_CONTEXT_STALE,
        WRITER_CHANGED,
} WriterChange;

static WriterChange stdout_stream_writer_change(StdoutStream *s, PidRef *sender, const struct ucred *ucred) {
        PidRef *previous = s->context ? &s->context->pidref : &s->pidref;

        if (!ucred)
                return WRITER_UNCHANGED;

        /* Never complete a buffered line under another writer's credentials. */
        if (ucred->pid != s->ucred.pid || ucred->uid != s->ucred.uid || ucred->gid != s->ucred.gid)
                return WRITER_CHANGED;

        /* The writer may have been reaped while its data was queued. Keep the partial line, but
         * drop process metadata if we can no longer verify the previous writer's identity. */
        if (sender->fd < 0)
                return previous->fd < 0 || pidref_verify(previous) > 0 ? WRITER_UNCHANGED : WRITER_CONTEXT_STALE;
        if (previous->fd < 0)
                return WRITER_CHANGED;

        if (pidref_acquire_pidfd_id(previous) >= 0 && pidref_acquire_pidfd_id(sender) >= 0)
                return previous->fd_id == sender->fd_id ? WRITER_UNCHANGED : WRITER_CHANGED;

        /* Without pidfs a live writer cannot be the same as a reaped one. Don't split queued writes
         * just because the writer exited before we read them. */
        return pidref_verify(previous) >= 0 || pidref_verify(sender) < 0 ? WRITER_UNCHANGED : WRITER_CHANGED;
}

static int stdout_stream_process(sd_event_source *es, int fd, uint32_t revents, void *userdata) {
        CMSG_BUFFER_TYPE(CMSG_SPACE(sizeof(struct ucred)) +
                         CMSG_SPACE(sizeof(int)) + /* SCM_PIDFD */
                         CMSG_SPACE(NAME_MAX) /* SCM_SECURITY */) control;
        _cleanup_(pidref_done) PidRef sender = PIDREF_NULL;
        size_t limit, consumed, allocated;
        StdoutStream *s = ASSERT_PTR(userdata);
        struct ucred ucred_buf;
        const struct ucred *ucred = &ucred_buf;
        struct iovec iovec;
        ssize_t l;
        char *p;
        int r;

        struct msghdr msghdr = {
                .msg_iov = &iovec,
                .msg_iovlen = 1,
                .msg_control = &control,
                .msg_controllen = sizeof(control),
        };

        if ((revents|EPOLLIN|EPOLLHUP) != (EPOLLIN|EPOLLHUP)) {
                log_error("Got invalid event from epoll for stdout stream: %"PRIx32, revents);
                goto terminate;
        }

        /* If the buffer is almost full, add room for another 1K */
        allocated = MALLOC_ELEMENTSOF(s->buffer);
        if (s->length + 512 >= allocated) {
                if (!GREEDY_REALLOC(s->buffer, s->length + 1 + 1024)) {
                        log_oom();
                        goto terminate;
                }

                allocated = MALLOC_ELEMENTSOF(s->buffer);
        }

        /* Try to make use of the allocated buffer in full, but never read more than the configured line size. Also,
         * always leave room for a terminating NUL we might need to add. */
        /* Silence static analyzers, GREEDY_REALLOC above ensures allocated > 0 */
        assert(allocated > 0);
        limit = MIN(allocated - 1, MAX(s->manager->config.line_max, STDOUT_STREAM_SETUP_PROTOCOL_LINE_MAX));
        assert(s->length <= limit);
        iovec = IOVEC_MAKE(s->buffer + s->length, limit - s->length);

        l = recvmsg(s->fd, &msghdr, MSG_DONTWAIT|MSG_CMSG_CLOEXEC);
        if (l < 0) {
                if (ERRNO_IS_TRANSIENT(errno))
                        return 0;

                log_ratelimit_warning_errno(errno, JOURNAL_LOG_RATELIMIT, "Failed to read from stream: %m");
                goto terminate;
        }

        if (l == 0) {
                cmsg_close_all(&msghdr);
                (void) stdout_stream_scan(s, s->buffer, s->length, /* force_flush= */ LINE_BREAK_EOF, /* ret_consumed= */ NULL);

                /* EOF may be dispatched before the service's last queued datagrams. Don't overwrite
                 * their credentials with s->ucred, which may still be the executor's. */
                if (s->unit_id && s->context && s->context->timestamp != USEC_INFINITY)
                        client_context_maybe_refresh(s->manager, s->context, /* ucred= */ NULL, /* label= */ NULL, s->unit_id, USEC_INFINITY);
                goto terminate;
        }

        r = cmsg_get_pidref(&msghdr, CMSG_PIDREF_ALLOW_PID_ONLY, &sender, &ucred_buf);
        cmsg_close_all(&msghdr);
        if (r == -ENODATA)
                /* The credentials may still be present with a PID outside our namespace. */
                ucred = CMSG_FIND_DATA(&msghdr, SOL_SOCKET, SCM_CREDENTIALS, struct ucred);
        else if (r < 0) {
                log_ratelimit_warning_errno(r, JOURNAL_LOG_RATELIMIT, "Failed to determine stream writer: %m");
                goto terminate;
        } else if (FLAGS_SET(msghdr.msg_flags, MSG_CTRUNC))
                /* SCM_PIDFD may have been truncated after SCM_RIGHTS. Don't reopen a recycled PID. */
                sender.fd = safe_close(sender.fd);
        else if (r == 0 && !CMSG_FIND_DATA(&msghdr, SOL_SOCKET, SCM_PIDFD, int))
                (void) pidref_set_pid(&sender, ucred->pid);

        WriterChange change = stdout_stream_writer_change(s, &sender, ucred);
        if (change == WRITER_CHANGED) {
                /* Force out any previously half-written lines from a different process, before we switch to
                 * the new ucred structure for everything we just added */
                r = stdout_stream_scan(s, s->buffer, s->length, /* force_flush= */ LINE_BREAK_PID_CHANGE, /* ret_consumed= */ NULL);
                if (r < 0)
                        goto terminate;

                p = s->buffer + s->length;
        } else {
                p = s->buffer;
                l += s->length;
        }

        if (change != WRITER_UNCHANGED) {
                s->context = client_context_release(s->manager, s->context);
                s->label = mfree(s->label); /* SO_PEERSEC only describes the original peer. */
                pidref_done(&s->pidref);
                s->pidref = TAKE_PIDREF(sender);
        }

        /* Always copy in the new credentials */
        if (ucred)
                s->ucred = *ucred;

        r = stdout_stream_scan(s, p, l, _LINE_BREAK_INVALID, &consumed);
        if (r < 0)
                goto terminate;

        /* Move what wasn't consumed to the front of the buffer */
        assert(consumed <= (size_t) l);
        s->length = l - consumed;
        memmove(s->buffer, p + consumed, s->length);

        LIST_FOREACH(by_stdout_stream, ssr, s->stream_sync_reqs)
                /* NB: this might invalidate the stdout stream! */
                stream_sync_req_advance_revalidate(ssr, consumed);

        return 1;

terminate:
        stdout_stream_terminate(s);
        return 0;
}

int stdout_stream_install(Manager *m, int fd, StdoutStream **ret) {
        _cleanup_(stdout_stream_freep) StdoutStream *stream = NULL;
        sd_id128_t id;
        int r;

        assert(m);
        assert(fd >= 0);

        r = sd_id128_randomize(&id);
        if (r < 0)
                return log_ratelimit_error_errno(r, JOURNAL_LOG_RATELIMIT, "Failed to generate stream ID: %m");

        stream = new(StdoutStream, 1);
        if (!stream)
                return log_oom();

        *stream = (StdoutStream) {
                .fd = -EBADF,
                .priority = LOG_INFO,
                .ucred = UCRED_INVALID,
                .pidref = PIDREF_NULL,
        };

        xsprintf(stream->id_field, "_STREAM_ID=" SD_ID128_FORMAT_STR, SD_ID128_FORMAT_VAL(id));

        r = getpeercred(fd, &stream->ucred);
        if (r < 0)
                return log_ratelimit_error_errno(r, JOURNAL_LOG_RATELIMIT, "Failed to determine peer credentials: %m");

        r = getpeerpidref(fd, &stream->pidref);
        if (r < 0) {
                stream->pidref = PIDREF_MAKE_FROM_PID(stream->ucred.pid);

                /* Since Linux 6.17 SO_PEERPIDFD can return a stale pidfd. getpeerpidref() can't
                 * recover the PID from it, but we have SO_PEERCRED. Get the pidfd back from the
                 * socket so we can match queued SCM_PIDFDs and keep the peer's security label. */
                if (r == -ESRCH)
                        r = getpeerpidfd(fd);
                if (r < 0)
                        log_debug_errno(r, "Failed to acquire peer pidfd, ignoring: %m");
                else
                        stream->pidref.fd = r;
        }

        if (mac_selinux_use()) {
                r = getpeersec(fd, &stream->label);
                if (r < 0 && r != -EOPNOTSUPP)
                        (void) log_ratelimit_warning_errno(r, JOURNAL_LOG_RATELIMIT, "Failed to determine peer security context: %m");
        }

        (void) shutdown(fd, SHUT_WR);

        r = sd_event_add_io(m->event, &stream->event_source, fd, EPOLLIN, stdout_stream_process, stream);
        if (r < 0)
                return log_ratelimit_error_errno(r, JOURNAL_LOG_RATELIMIT, "Failed to add stream to event loop: %m");

        r = sd_event_source_set_priority(stream->event_source, SD_EVENT_PRIORITY_NORMAL+5);
        if (r < 0)
                return log_ratelimit_error_errno(r, JOURNAL_LOG_RATELIMIT, "Failed to adjust stdout event source priority: %m");

        stream->fd = fd;

        stream->manager = m;
        LIST_PREPEND(stdout_stream, m->stdout_streams, stream);
        m->n_stdout_streams++;

        (void) manager_start_or_stop_idle_timer(m); /* Maybe no longer idle? */

        if (ret)
                *ret = stream;

        TAKE_PTR(stream);
        return 0;
}

static int stdout_stream_new(sd_event_source *es, int listen_fd, uint32_t revents, void *userdata) {
        _cleanup_close_ int fd = -EBADF;
        Manager *m = ASSERT_PTR(userdata);
        int r;

        if (revents != EPOLLIN)
                return log_error_errno(SYNTHETIC_ERRNO(EIO),
                                       "Got invalid event from epoll for stdout fd: %" PRIx32,
                                       revents);

        fd = accept4(m->stdout_fd, NULL, NULL, SOCK_NONBLOCK|SOCK_CLOEXEC);
        if (fd < 0) {
                if (ERRNO_IS_ACCEPT_AGAIN(errno))
                        return 0;

                return log_ratelimit_error_errno(errno, JOURNAL_LOG_RATELIMIT, "Failed to accept stdout connection: %m");
        }

        if (m->n_stdout_streams >= STDOUT_STREAMS_MAX) {
                _cleanup_(pidref_done) PidRef peer = PIDREF_NULL;

                r = getpeerpidref(fd, &peer);
                if (r < 0)
                        log_debug_errno(r, "Failed to determine peer PID, ignoring: %m");

                /* By closing fd here we make sure that the client won't wait too long for journald to
                 * gather all the data it adds to the error message to find out that the connection has
                 * just been refused.
                 */
                fd = safe_close(fd);

                manager_driver_message(m, &peer, LOG_MESSAGE("Too many stdout streams, refusing connection."));

                manager_notify_stream(m, /* stream= */ NULL);
                return 0;
        }

        StdoutStream *stream;
        r = stdout_stream_install(m, fd, &stream);
        if (r < 0) {
                manager_notify_stream(m, /* stream= */ NULL);
                return r;
        }

        TAKE_FD(fd);

        /* Tell the synchronization logic that we dropped one item from the incoming connection queue */
        manager_notify_stream(m, stream);

        return 0;
}

static int stdout_stream_load(StdoutStream *stream, const char *fname) {
        _cleanup_free_ char
                *priority = NULL,
                *level_prefix = NULL,
                *forward_to_syslog = NULL,
                *forward_to_kmsg = NULL,
                *forward_to_console = NULL,
                *stream_id = NULL;
        int r;

        assert(stream);
        assert(fname);

        if (!stream->state_file) {
                stream->state_file = path_join(stream->manager->runtime_directory, "streams", fname);
                if (!stream->state_file)
                        return log_oom();
        }

        r = parse_env_file(NULL, stream->state_file,
                           "PRIORITY", &priority,
                           "LEVEL_PREFIX", &level_prefix,
                           "FORWARD_TO_SYSLOG", &forward_to_syslog,
                           "FORWARD_TO_KMSG", &forward_to_kmsg,
                           "FORWARD_TO_CONSOLE", &forward_to_console,
                           "IDENTIFIER", &stream->identifier,
                           "UNIT", &stream->unit_id,
                           "STREAM_ID", &stream_id);
        if (r < 0)
                return log_error_errno(r, "Failed to read: %s", stream->state_file);

        if (priority) {
                int p;

                p = syslog_parse_priority_and_facility(priority);
                if (p >= 0)
                        stream->priority = p;
        }

        if (level_prefix) {
                r = parse_boolean(level_prefix);
                if (r >= 0)
                        stream->level_prefix = r;
        }

        if (forward_to_syslog) {
                r = parse_boolean(forward_to_syslog);
                if (r >= 0)
                        stream->forward_to_syslog = r;
        }

        if (forward_to_kmsg) {
                r = parse_boolean(forward_to_kmsg);
                if (r >= 0)
                        stream->forward_to_kmsg = r;
        }

        if (forward_to_console) {
                r = parse_boolean(forward_to_console);
                if (r >= 0)
                        stream->forward_to_console = r;
        }

        if (stream_id) {
                sd_id128_t id;

                r = sd_id128_from_string(stream_id, &id);
                if (r >= 0)
                        xsprintf(stream->id_field, "_STREAM_ID=" SD_ID128_FORMAT_STR, SD_ID128_FORMAT_VAL(id));
        }

        return 0;
}

static int stdout_stream_restore(Manager *m, const char *fname, int fd) {
        StdoutStream *stream;
        int r;

        assert(m);
        assert(fname);
        assert(fd >= 0);

        if (m->n_stdout_streams >= STDOUT_STREAMS_MAX)
                return log_warning_errno(SYNTHETIC_ERRNO(ENOBUFS),
                                         "Too many stdout streams, refusing restoring of stream.");

        /* Unlike new connections, streams restored from the fd store may predate SO_PASSPIDFD
         * on the listening socket. */
        r = socket_enable_passcred_passpidfd(fd);
        if (r < 0)
                return log_ratelimit_error_errno(r, JOURNAL_LOG_RATELIMIT, "Failed to enable SO_PASSCRED/SO_PASSPIDFD on restored stream: %m");

        r = stdout_stream_install(m, fd, &stream);
        if (r < 0)
                return r;

        stream->state = STDOUT_STREAM_RUNNING;
        stream->fdstore = true;

        /* Ignore all parsing errors */
        (void) stdout_stream_load(stream, fname);
        if (stream->unit_id)
                stdout_stream_pin_context(stream);

        return 0;
}

static int restore_stream_from_file(Manager *m, DIR *d, const char *path, const char *fname, FDSet *fds, bool with_cookie) {
        unsigned long st_dev, st_ino;
        uint64_t cookie = 0;
        int fd, n, r;

        assert(m);
        assert(d);
        assert(path);
        assert(fname);
        /* fds may be NULL if no stream fds were passed in, in which case all state files are removed */

        /* Older versions named state files without the socket cookie, see stdout_stream_save() */
        n = sscanf(fname, "%lu:%lu:%" SCNu64, &st_dev, &st_ino, &cookie);
        if (n != (with_cookie ? 3 : 2))
                return 0;

        FDSET_FOREACH(fd, fds) {
                struct stat st;

                if (fstat(fd, &st) < 0)
                        return log_error_errno(errno, "Failed to stat %s: %m", fname);

                if (!S_ISSOCK(st.st_mode) || st.st_dev != st_dev || st.st_ino != st_ino)
                        continue;

                /* Socket inode numbers are reused, so match the cookie too if we have one */
                if (with_cookie) {
                        uint64_t c;

                        if (socket_get_cookie(fd, &c) < 0 || c != cookie)
                                continue;
                }

                fdset_remove(fds, fd);

                r = stdout_stream_restore(m, fname, fd);
                if (r < 0) {
                        /* PID 1 still has the stream in our fd store, see stdout_stream_terminate() */
                        (void) shutdown(fd, SHUT_RDWR);
                        safe_close(fd);

                        if (unlinkat(dirfd(d), fname, /* flags= */ 0) < 0)
                                log_warning_errno(errno, "Failed to remove %s/%s, ignoring: %m", path, fname);
                }

                return 0;
        }

        /* No file descriptor? Then let's delete the state file */
        log_debug("Cannot restore stream file %s", fname);
        if (unlinkat(dirfd(d), fname, /* flags= */ 0) < 0)
                log_warning_errno(errno, "Failed to remove %s/%s, ignoring: %m", path, fname);

        return 0;
}

int manager_restore_streams(Manager *m, FDSet *fds) {
        _cleanup_closedir_ DIR *d = NULL;
        const char *path;
        int r;

        path = strjoina(m->runtime_directory, "/streams");
        d = opendir(path);
        if (!d) {
                if (errno == ENOENT)
                        return 0;

                return log_warning_errno(errno, "Failed to enumerate %s: %m", path);
        }

        /* Restore streams from state files with socket cookie first, so that state files named without
         * cookie can only take the fds that are left over: socket inode numbers are reused, and the fd of
         * a stream with a state file of its own has to stay with that stream. */
        FOREACH_DIRENT(de, d, goto fail) {
                r = restore_stream_from_file(m, d, path, de->d_name, fds, /* with_cookie= */ true);
                if (r < 0)
                        return r;
        }

        rewinddir(d);

        FOREACH_DIRENT(de, d, goto fail) {
                r = restore_stream_from_file(m, d, path, de->d_name, fds, /* with_cookie= */ false);
                if (r < 0)
                        return r;
        }

        return 0;

fail:
        return log_error_errno(errno, "Failed to read streams directory: %m");
}

int manager_open_stdout_socket(Manager *m, const char *stdout_socket) {
        int r;

        assert(m);
        assert(stdout_socket);

        bool need_listen = m->stdout_fd < 0;
        if (need_listen) {
                union sockaddr_union sa;
                socklen_t sa_len;

                r = sockaddr_un_set_path(&sa.un, stdout_socket);
                if (r < 0)
                        return log_error_errno(r, "Unable to use namespace path %s for AF_UNIX socket: %m", stdout_socket);
                sa_len = r;

                m->stdout_fd = xsocket(AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK, /* protocol= */ 0);
                if (m->stdout_fd < 0)
                        return log_error_errno(m->stdout_fd, "socket() failed: %m");

                (void) sockaddr_un_unlink(&sa.un);

                r = bind(m->stdout_fd, &sa.sa, sa_len);
                if (r < 0)
                        return log_error_errno(errno, "bind(%s) failed: %m", sa.un.sun_path);

                (void) chmod(sa.un.sun_path, 0666);
        } else
                (void) fd_nonblock(m->stdout_fd, /* nonblock= */ true);

        /* New connections inherit these options as soon as they are queued. */
        r = socket_enable_passcred_passpidfd(m->stdout_fd);
        if (r < 0)
                return log_error_errno(r, "Failed to enable SO_PASSCRED/SO_PASSPIDFD on stdout socket: %m");

        r = setsockopt_int(m->stdout_fd, SOL_SOCKET, SO_PASSRIGHTS, /* value= */ false);
        if (r < 0)
                log_debug_errno(r, "Failed to turn off SO_PASSRIGHTS, ignoring: %m");

        if (need_listen && listen(m->stdout_fd, SOMAXCONN_DELUXE) < 0)
                return log_error_errno(errno, "listen(%s) failed: %m", stdout_socket);

        r = sd_event_add_io(m->event, &m->stdout_event_source, m->stdout_fd, EPOLLIN, stdout_stream_new, m);
        if (r < 0)
                return log_error_errno(r, "Failed to add stdout fd to event source: %m");

        r = sd_event_source_set_priority(m->stdout_event_source, SD_EVENT_PRIORITY_NORMAL+5);
        if (r < 0)
                return log_error_errno(r, "Failed to adjust priority of stdout event source: %m");

        return 0;
}

int stdout_stream_send_notify(StdoutStream *s) {
        struct iovec iovec = CONST_IOVEC_MAKE_STRING("FDSTORE=1");
        ssize_t l;

        assert(s);
        assert(!s->fdstore);
        assert(s->in_notify_queue);
        assert(s->manager);
        assert(s->manager->notify_fd >= 0);

        /* Store the connection fd in PID 1, so that we get it passed in again on next start. Returns -EAGAIN
         * if the socket is not writable (the stream is kept in the queue), 1 on success, 0 on other
         * failures. */

        l = send_one_fd_iov(s->manager->notify_fd, s->fd, &iovec, 1, MSG_DONTWAIT);
        if (l < 0) {
                if (l == -EAGAIN)
                        return l;

                log_error_errno(l, "Failed to send stream file descriptor to service manager: %m");
        } else {
                log_debug("Successfully sent stream file descriptor to service manager.");
                s->fdstore = 1;
        }

        LIST_REMOVE(stdout_stream_notify_queue, s->manager->stdout_streams_notify_queue, s);
        s->in_notify_queue = false;

        return s->fdstore;
}

int manager_flush_stream_notify_queue(Manager *m) {
        int r;

        assert(m);

        /* Pass the fds of all queued streams to PID 1 now, without waiting for the notification socket
         * to become writable. This is best effort: give up when the socket is not writable. */

        if (m->notify_fd < 0)
                return -ENOTCONN;

        while (m->stdout_streams_notify_queue) {
                r = stdout_stream_send_notify(m->stdout_streams_notify_queue);
                if (r < 0)
                        return r;
        }

        return 0;
}
