/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "alloc-util.h"
#include "errno-util.h"
#include "event-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "format-util.h"
#include "hashmap.h"
#include "inotify-util.h"
#include "iovec-util.h"
#include "iovec-wrapper.h"
#include "json-util.h"
#include "list.h"
#include "log.h"
#include "pidref.h"
#include "process-util.h"
#include "ptybroker-monitor.h"
#include "ptybroker-pty.h"
#include "ptybroker.h"
#include "set.h"
#include "string-table.h"
#include "string-util.h"
#include "terminal-util.h"
#include "user-util.h"
#include "utf8.h"
#include "varlink-util.h"

#define TRACK_BUFFER_LINES_MAX (4U * 1024U)
#define TRACK_BUFFER_BYTES_MAX (4U * U64_MB)

/* The minimum number of bytes we read from the frontend after the backend hung up, before freeing the pty.
 *
 * Normally we bound each read cycle by what FIONREAD (aka TIOCINQ) reports as queued. However, that only
 * covers what is sitting in the line discipline's read buffer (N_TTY_BUF_SIZE, i.e. 4K), not what is still
 * queued in the tty's flip buffers (up to 64K) waiting to be pushed into it. A budget derived from FIONREAD
 * alone would hence lose the tail end of the output of a backend that wrote a burst of data right before
 * exiting. 128K comfortably covers both the flip buffers and the line discipline's read buffer.
 *
 * We do not drain without any limit though: EPOLLHUP only tells us that currently nobody has the backend
 * open. Anyone with access to the pts device node may open it again and keep writing to it, in which case
 * we'd never see EIO or EAGAIN, and our event loop (and with it all other ptys and clients we manage) would
 * be stalled indefinitely. If the backend is truly gone, the kernel flushes the flip buffers before
 * returning EIO, hence the drain typically ends long before this budget is exhausted anyway. */
#define PSEUDO_TTY_HANGUP_DRAIN_MIN (128U * U64_KB)

/* We force a line out after LONG_LINE_MAX, hence make sure we can read as much into our buffers */
assert_cc(LONG_LINE_MAX < BUFFER_MAX);

/* Enforce that the track buffer definitely fits at least one line (as read from the pty, i.e. before TAB
 * expansion, which might make it larger, see below) */
assert_cc(LONG_LINE_MAX < TRACK_BUFFER_BYTES_MAX);

static int pseudo_tty_track_buffer_add_line(PseudoTTY *pty, char *line) {
        assert(pty);
        assert(line);

        /* Appends the specified line to the track buffer ring, dropping the oldest line once the ring is at
         * capacity, and as many further old lines as necessary to stay below the byte budget. Consumes the
         * line on success. Returns -E2BIG (without consuming the line) if the line is too large to ever fit
         * into the track buffer. */

        /* Lines are cut at LONG_LINE_MAX when read from the pty, but strip_tab_ansi() expands each TAB to
         * eight spaces, hence a line might have grown considerably since. Don't even try to store it if it
         * cannot fit. */
        size_t l = strlen(line);
        if (l >= TRACK_BUFFER_BYTES_MAX)
                return -E2BIG;

        size_t allocate = MIN(pty->track_buffer_allocated_lines + 1, TRACK_BUFFER_LINES_MAX);
        if (allocate > pty->track_buffer_allocated_lines) {
                if (!GREEDY_REALLOC0(pty->track_buffer, allocate))
                        return -ENOMEM;

                pty->track_buffer_allocated_lines = allocate;
        }

        pty->track_buffer_next_line %= pty->track_buffer_allocated_lines;

        /* Delete old lines, starting with the oldest one (which is the slot we are about to overwrite,
         * hence always drop it), continuing with the next oldest ones for as long as the buffer would
         * otherwise exceed the byte limit. */
        for (size_t i = 0; i < pty->track_buffer_allocated_lines; i++) {
                if (i > 0 && pty->track_buffer_n_bytes + l < TRACK_BUFFER_BYTES_MAX)
                        break;

                char **slot = pty->track_buffer + (pty->track_buffer_next_line + i) % pty->track_buffer_allocated_lines;

                /* Free unless already NULLed out on an earlier iteration */
                if (*slot) {
                        size_t k = strlen(*slot);
                        assert(pty->track_buffer_n_bytes >= k);
                        pty->track_buffer_n_bytes -= k;
                        *slot = mfree(*slot);
                }
        }

        /* insert new line */
        assert(pty->track_buffer_n_bytes + l < TRACK_BUFFER_BYTES_MAX);
        pty->track_buffer_n_bytes += l;
        pty->track_buffer[pty->track_buffer_next_line] = line;
        pty->track_buffer_next_line++;

        return 0;
}

static void pseudo_tty_close_io(PseudoTTY *pty) {
        int r;

        assert(pty);

        pty->io_event_source = sd_event_source_disable_unref(pty->io_event_source);
        pty->backend_inotify_event_source = sd_event_source_disable_unref(pty->backend_inotify_event_source);
        pty->vhangup_event_source = sd_event_source_disable_unref(pty->vhangup_event_source);

        pty->frontend_fd = safe_close(pty->frontend_fd);
        pty->backend_fd = safe_close(pty->backend_fd);
        pty->pin_fd = safe_close(pty->pin_fd);
        pty->shell_context = sd_json_variant_unref(pty->shell_context);

        r = varlink_many_reply(pty->vhangup_links, /* parameters= */ NULL);
        if (r < 0)
                log_debug_errno(r, "Failed to issue hangup method call replies, ignoring: %m");
        pty->vhangup_links = set_free(pty->vhangup_links);

        while (pty->monitors)
                pseudo_tty_monitor_drain_and_free(pty->monitors);

        free_many_charp(pty->track_buffer, pty->track_buffer_allocated_lines);
        pty->track_buffer = mfree(pty->track_buffer);
        pty->track_buffer_next_line = pty->track_buffer_allocated_lines = pty->track_buffer_n_bytes = 0;

        iovec_done(&pty->frontend_write_buffer);
        iovec_done(&pty->frontend_read_buffer);
}

PseudoTTY* pseudo_tty_free(PseudoTTY *pty) {
        if (!pty)
                return NULL;

        pseudo_tty_close_watchers(pty);
        unit_reference_free(pty->unit_reference);
        pseudo_tty_close_io(pty);

        if (pty->in_free_queue) {
                assert(pty->manager);
                LIST_REMOVE(free_queue, pty->manager->ptys_free_queue, pty);
        }

        if (pty->manager) {
                assert(pty->name);
                hashmap_remove(pty->manager->ptys, pty->name);
        }

        pty->name = mfree(pty->name);
        pty->description = mfree(pty->description);
        pty->tag = mfree(pty->tag);

        terminal_settings_done(&pty->terminal_settings);

        free(pty->backend_path);
        free(pty->unit);

        pidref_done(&pty->owner_pidref);

        return mfree(pty);
}

static int pseudo_tty_write(PseudoTTY *pty) {
        assert(pty);
        assert(pty->frontend_fd >= 0);

        if (pty->frontend_write_buffer.iov_len <= 0)
                return 0;

        ssize_t n = write(pty->frontend_fd, pty->frontend_write_buffer.iov_base, pty->frontend_write_buffer.iov_len);
        if (n < 0) {
                if (ERRNO_IS_TRANSIENT(errno))
                        return 0;
                if (errno == EIO && pty->ignore_hangup) /* Backend currently hung up, keep the data queued */
                        return 0;

                return log_error_errno(errno, "Failed to write to pseudo TTY: %m");
        }

        assert_se(iovec_consume(&pty->frontend_write_buffer, n));
        return 1;
}

static size_t pseudo_tty_read_space(PseudoTTY *pty) {
        assert(pty);

        /* Determines how much we can read. That's the minimum of our own scan buffer, and each monitor's
         * buffer */
        assert(pty->frontend_read_buffer.iov_len <= BUFFER_MAX);
        size_t left = BUFFER_MAX - pty->frontend_read_buffer.iov_len;
        LIST_FOREACH(monitors, monitor, pty->monitors) {
                if (left <= 0)
                        break;

                left = MIN(left, pseudo_tty_monitor_space(monitor));
        }

        return left;
}

static int pseudo_tty_read(PseudoTTY *pty) {
        int r;

        assert(pty);
        assert(pty->frontend_fd >= 0);

        /* Returns the number of bytes read, or 0 if there's nothing to read right now, or no space to read
         * it into. */

        size_t left = pseudo_tty_read_space(pty);
        if (left <= 0)
                return 0;
        /* Cap a single read at LONG_LINE_MAX so we don't allocate/read huge chunks at once, but never read
         * more than the smallest consumer's headroom, so that BUFFER_MAX stays a hard cap for every buffer. */
        size_t add = MIN(left, (size_t) LONG_LINE_MAX);

        /* Now extend the buffer according to our determination */
        if (!greedy_realloc(&pty->frontend_read_buffer.iov_base, pty->frontend_read_buffer.iov_len + add, 1))
                return log_oom();

        /* And then read into our scan buffer first */
        void *p = (uint8_t*) pty->frontend_read_buffer.iov_base + pty->frontend_read_buffer.iov_len;
        ssize_t n = read(pty->frontend_fd, p, add);
        if (n < 0) {
                if (ERRNO_IS_TRANSIENT(errno))
                        return 0;
                if (errno == EIO && pty->ignore_hangup) {
                        log_debug("Backend of pseudo TTY '%s' hung up, waiting for it to be reopened.", strna(pty->name));
                        return 0;
                }
                if (errno == EIO) /* The kernel reports EIO on the frontend once the backend has been hung up
                                   * or closed. This is a normal lifecycle event, hence log about it only at
                                   * debug level. */
                        return log_debug_errno(SYNTHETIC_ERRNO(ECONNRESET), "Hangup on pseudo TTY.");

                return log_error_errno(errno, "Failed to read from pseudo TTY: %m");
        }
        if (n == 0 && pty->ignore_hangup)
                return 0;
        if (n == 0) /* Propagate EOF as proper error. This is a normal lifecycle event, hence log about it
                     * only at debug level. */
                return log_debug_errno(SYNTHETIC_ERRNO(ECONNRESET), "Hangup on pseudo TTY.");

        assert((size_t) n <= add);
        pty->frontend_read_buffer.iov_len += n;

        /* Copy the data we received to all monitors */
        LIST_FOREACH(monitors, m, pty->monitors) {
                r = pseudo_tty_monitor_enqueue_output(m, p, n);
                if (r < 0)
                        return log_error_errno(r, "Failed to enqueue pseudo TTY output for monitor: %m");
        }

        return (int) n;
}

int pseudo_tty_sync_winsize(PseudoTTY *pty) {
        assert(pty);

        /* Determines the minimum terminal dimensions of all monitors that track their dimensions via mode
         * 2048 size reports, and propagates them to the pty. */

        if (pty->frontend_fd < 0)
                return 0;

        unsigned columns = 0, lines = 0;
        LIST_FOREACH(monitors, m, pty->monitors) {
                if (!m->inband_resize)
                        continue;

                if (m->columns > 0)
                        columns = columns > 0 ? MIN(columns, m->columns) : m->columns;
                if (m->lines > 0)
                        lines = lines > 0 ? MIN(lines, m->lines) : m->lines;
        }

        if (columns == 0 || lines == 0) /* No monitor reported dimensions so far, leave things as they are */
                return 0;

        if (pty->terminal_settings.columns == columns && pty->terminal_settings.lines == lines)
                return 0;

        pty->terminal_settings.columns = columns;
        pty->terminal_settings.lines = lines;

        return terminal_settings_sync_size_fd(&pty->terminal_settings, pty->frontend_fd, pty->backend_path);
}

static int pseudo_tty_set_events_full(PseudoTTY *pty, uint32_t rearm) {
        int r;

        assert(pty);

        uint32_t events = 0;
        if (pty->frontend_write_buffer.iov_len > 0)
                events |= EPOLLOUT;

        bool readable = pty->frontend_read_buffer.iov_len < BUFFER_MAX;
        LIST_FOREACH(monitors, monitor, pty->monitors)  {
                readable = readable && pseudo_tty_monitor_space(monitor) > 0;

                /* Also refresh the monitors, since they read directly into our write buffer */
                r = pseudo_tty_monitor_set_events(monitor);
                if (r < 0)
                        return r;
        }

        if (readable)
                events |= EPOLLIN;

        if (!pty->io_event_source) /* Might already be gone, e.g. while a vhangup() is in progress */
                return 0;

        /* We watch the frontend edge-triggered, since in ignore-hangup mode EPOLLHUP would otherwise be
         * reported continuously while the backend is closed. sd-event re-registers edge-triggered event
         * sources on every call, and the kernel then immediately reports any pending EPOLLHUP again, hence
         * only re-arm if the mask actually changed, or if the caller asks us to for one of the events in the
         * mask: if we stopped reading before hitting EAGAIN, and thus need to be woken up again for the
         * remaining data, or if data was queued for writing after our last write attempt. */
        events |= EPOLLET;
        if ((events & rearm) == 0) {
                uint32_t current;
                r = sd_event_source_get_io_events(pty->io_event_source, &current);
                if (r < 0)
                        return log_error_errno(r, "Failed to get I/O event mask for pseudo TTY: %m");
                if (current == events)
                        return 0;
        }

        r = sd_event_source_set_io_events(pty->io_event_source, events);
        if (r < 0)
                return log_error_errno(r, "Failed to adjust I/O event mask for pseudo TTY: %m");

        return 0;
}

int pseudo_tty_set_events(PseudoTTY *pty) {
        return pseudo_tty_set_events_full(pty, /* rearm= */ 0);
}

static int pseudo_tty_log_line(PseudoTTY *pty, const char *line) {
        assert(pty);
        assert(line);

        if (pty->frontend_type != FRONTEND_LOG)
                return 0;

        _cleanup_free_ char *j = NULL;
        if (pty->tag) {
                j = strjoin(pty->tag, ": ", line);
                if (!j)
                        return log_oom();

                line = j;
        }

        /* Only add the fields that are actually set: an empty item would be serialized as a bare newline,
         * which the native journal protocol interprets as entry separator. */
        _cleanup_(iovw_done_free) struct iovec_wrapper iovw = {};
        if (iovw_put_string_field(&iovw, "MESSAGE=", line) < 0 ||
            iovw_put_string_field(&iovw, "SYSLOG_IDENTIFIER=", pty->tag ?: pty->name) < 0 ||
            iovw_put_string_field(&iovw, "PTY=", pty->name) < 0 ||
            iovw_put_string_fieldf(&iovw, "PTY_OWNER_PID=", PID_FMT, pty->owner_pidref.pid) < 0 ||
            iovw_put_string_fieldf(&iovw, "PTY_OWNER_UID=", UID_FMT, pty->owner_uid) < 0 ||
            iovw_put_string_fieldf(&iovw, "PTY_OWNER_GID=", GID_FMT, pty->owner_gid) < 0)
                return log_oom();

        /* The pidfd inode number is only available on kernel 6.9+, hence drop the field if we couldn't
         * acquire it. */
        if (pty->owner_pidref.fd_id > 0 &&
            iovw_put_string_fieldf(&iovw, "PTY_OWNER_PIDFDID=", "%" PRIu64, pty->owner_pidref.fd_id) < 0)
                return log_oom();

        /* If we started a shell unit on the pty, associate the output with it, so that it shows up in
         * 'journalctl -u' for the unit */
        if (pty->unit &&
            iovw_put_string_field(&iovw,
                                  pty->manager && pty->manager->scope == RUNTIME_SCOPE_USER ? "OBJECT_SYSTEMD_USER_UNIT=" : "OBJECT_SYSTEMD_UNIT=",
                                  pty->unit) < 0)
                return log_oom();

        log_struct_iovec(LOG_INFO, iovw.iovec, iovw.count);

        return 0;
}

static int pseudo_tty_dispatch_line(PseudoTTY *pty, const char *p, size_t n) {
        int r;

        assert(pty);

        _cleanup_free_ char *line = memdup_suffix0(p, n);
        if (!line)
                return log_oom();

        if (!strip_tab_ansi(&line, /* _isz= */ NULL, /* highlight= */ NULL))
                return log_oom();

        /* Suppress empty lines */
        if (isempty(line))
                return 0;

        /* The track buffer is returned as JSON strings, which must be valid UTF-8. Hence replace invalid
         * sequences (i.e. binary output, or a multi-byte character we split at LONG_LINE_MAX) */
        if (!utf8_is_valid(line)) {
                char *escaped = utf8_escape_invalid(line);
                if (!escaped)
                        return log_oom();

                free_and_replace(line, escaped);
        }

        /* If logging is enabled, log to the journal */
        r = pseudo_tty_log_line(pty, line);
        if (r < 0)
                return r;

        /* Append it to the track buffer */
        r = pseudo_tty_track_buffer_add_line(pty, line);
        if (r == -E2BIG) {
                log_debug("Line of pseudo TTY '%s' too long for the track buffer, not tracking it.", strna(pty->name));
                return 0;
        }
        if (r < 0)
                return log_error_errno(r, "Failed to add line to track buffer: %m");

        TAKE_PTR(line);

        return 0;
}

static int pseudo_tty_process_line(PseudoTTY *pty, bool force_flush) {
        int r;

        assert(pty);

        char *begin = NULL, *e = pty->frontend_read_buffer.iov_base;
        size_t l = pty->frontend_read_buffer.iov_len;
        EndOfLine eol_mask = pty->eol_mask;

        while (l > 0) {
                size_t n_drop_extra;
                EndOfLine eol_found = end_of_line_from_char(*e);
                if (eol_found == EOL_NONE) {
                        /* A regular character */
                        if (!begin)
                                begin = e;

                        /* Check if this is maybe the last character in the buffer, and a flush is forced. If
                         * so, this is also an EOL marker. Also, imply a forced flush if we hit more than
                         * LONG_LINE_MAX characters */

                        if (e - begin >= (ptrdiff_t) LONG_LINE_MAX)
                                eol_found |= EOL_TOO_LONG;
                        if (force_flush && l <= 1)
                                eol_found |= EOL_FORCE_FLUSH;

                        if (eol_found == EOL_NONE) {
                                /* This is just a regular character. Yay. Let's now look for all EOL types again */
                                eol_mask = _EOL_MASK_ALL;
                                e++;
                                l--;
                                continue;
                        }

                        if (FLAGS_SET(eol_found, EOL_FORCE_FLUSH)) {
                                /* This is a forced flush: include the final character in the line and consume
                                 * it, so that we are guaranteed to make progress and terminate. */
                                e++;
                                l--;
                        }
                        /* Otherwise this is an overly long line: break before the current character, it shall
                         * start the next line. */

                        n_drop_extra = 0; /* There's no actual EOL character to eat up */
                } else
                        n_drop_extra = 1;

                /* Check if this is an EOL marker we are looking for */
                if (FLAGS_SET(eol_mask, eol_found)) {
                        /* We hit a new EOL marker. Let's generate a line from this */
                        if (begin)
                                r = pseudo_tty_dispatch_line(pty, begin, e - begin);
                        else
                                r = pseudo_tty_dispatch_line(pty, /* p= */ NULL, /* n= */ 0);
                        if (r < 0)
                                return r;

                        /* Let's drop what we processed from the buffer */
                        assert_se(iovec_consume(&pty->frontend_read_buffer, (e - (char*) pty->frontend_read_buffer.iov_base) + n_drop_extra));

                        /* Restart with an empty line indicator. */
                        begin = NULL;
                        e = pty->frontend_read_buffer.iov_base;
                        l = pty->frontend_read_buffer.iov_len;

                        /* None of the other EOL types shall be recognized as line breaks until we hit another one of the one we just hit. */
                        pty->eol_mask = eol_mask = (eol_found & (EOL_TOO_LONG|EOL_FORCE_FLUSH)) != 0 ? _EOL_MASK_ALL : (eol_found|EOL_TOO_LONG|EOL_FORCE_FLUSH);
                        continue;
                }

                /* If we hit this EOL marker, but ignored it because it was used in conjunction with another
                 * one, then do honour it if it shows up the next time. */
                eol_mask |= eol_found;

                e++;
                l--;
        }

        return 0;
}

static void pseudo_tty_flush_monitors(PseudoTTY *pty) {
        assert(pty);

        LIST_FOREACH(monitors, monitor, pty->monitors)
                (void) pseudo_tty_monitor_flush(monitor);
}

static int pseudo_tty_read_queued(PseudoTTY *pty, size_t min_budget) {
        int r;

        assert(pty);
        assert(pty->frontend_fd >= 0);

        /* Reads whatever is currently queued in the kernel and passes it on to the log, the track buffer and
         * the monitors – the latter on a best-effort basis, i.e. only as much as their connections take
         * without blocking. We read no more than (twice) what was queued when we started, but at least
         * min_budget bytes, so that a backend that keeps writing cannot stall our event loop. Returns 0 if we
         * hit EAGAIN (or EIO), > 0 if we stopped early, i.e. if there might be more left to read. Note that
         * FIONREAD undercounts, see PSEUDO_TTY_HANGUP_DRAIN_MIN for details. */

        int queued = 0;
        if (ioctl(pty->frontend_fd, FIONREAD, &queued) < 0)
                log_debug_errno(errno, "Failed to query number of queued bytes on pseudo TTY, ignoring: %m");

        /* Double the value, to leave some leeway */
        size_t budget = MAX((size_t) MAX(queued, 0) * 2, min_budget), total = 0;

        for (;;) {
                r = pseudo_tty_process_line(pty, /* force_flush= */ false);
                if (r < 0)
                        return r;

                pseudo_tty_flush_monitors(pty);

                if (pseudo_tty_read_space(pty) <= 0)
                        return 1;

                r = pseudo_tty_read(pty);
                if (r <= 0)
                        return r;

                total += r;
                if (total >= budget)
                        return 1;
        }
}

static int pseudo_tty_process_hangup(PseudoTTY *pty, uint32_t revents) {
        assert(pty);

        if (pty->frontend_fd < 0)
                return -ECONNRESET;

        /* The backend might be reopened later, hence keep the pty around */
        if (pty->ignore_hangup)
                return 0;

        if (FLAGS_SET(revents, EPOLLHUP)) {
                /* Before giving up on the pty, read whatever output is still queued in the kernel, with a
                 * minimum budget that covers the flip buffers too (see PSEUDO_TTY_HANGUP_DRAIN_MIN). */
                (void) pseudo_tty_read_queued(pty, PSEUDO_TTY_HANGUP_DRAIN_MIN);
                return -ECONNRESET;
        }

        return 0;
}

static void pseudo_tty_add_to_free_queue(PseudoTTY *pty) {
        assert(pty);
        assert(pty->state == PSEUDO_TTY_HUNG_UP);
        assert(set_isempty(pty->watch_links));
        assert(!pty->starting);

        if (pty->in_free_queue)
                return;

        log_debug("Queuing PTY '%s' for removal.", strna(pty->name));

        LIST_PREPEND(free_queue, pty->manager->ptys_free_queue, pty);
        pty->in_free_queue = true;

        /* Trigger the deferred drain of the free queue. We don't free right here since we may be called from
         * within one of this PTY's own I/O callbacks. */
        (void) sd_event_source_set_enabled(pty->manager->ptys_free_queue_event_source, SD_EVENT_ONESHOT);
}

static int pseudo_tty_describe(PseudoTTY *pty, sd_json_variant **ret) {
        assert(pty);
        assert(ret);

        return sd_json_buildo(
                        ret,
                        SD_JSON_BUILD_PAIR_STRING("name", pty->name),
                        JSON_BUILD_PAIR_STRING_NON_EMPTY("description", pty->description),
                        JSON_BUILD_PAIR_ENUM("frontendType", frontend_type_to_string(pty->frontend_type)),
                        JSON_BUILD_PAIR_ENUM("backendType", backend_type_to_string(pty->backend_type)),
                        JSON_BUILD_PAIR_STRING_NON_EMPTY("tag", pty->tag),
                        JSON_BUILD_PAIR_STRING_NON_EMPTY("backendPath", pty->backend_path),
                        JSON_BUILD_PAIR_STRING_NON_EMPTY("unit", pty->unit),
                        JSON_BUILD_PAIR_PIDREF_NON_NULL("owner", &pty->owner_pidref),
                        SD_JSON_BUILD_PAIR_CONDITION(uid_is_valid(pty->owner_uid), "ownerUID", SD_JSON_BUILD_UNSIGNED(pty->owner_uid)),
                        SD_JSON_BUILD_PAIR_CONDITION(gid_is_valid(pty->owner_gid), "ownerGID", SD_JSON_BUILD_UNSIGNED(pty->owner_gid)),
                        JSON_BUILD_PAIR_ENUM("state", pseudo_tty_state_to_string(pty->state)));
}

int pseudo_tty_reply_description(PseudoTTY *pty, sd_varlink *link, bool more) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *description = NULL;
        int r;

        assert(pty);
        assert(link);

        r = pseudo_tty_describe(pty, &description);
        if (r < 0)
                return r;

        return more ? sd_varlink_notify(link, description) : sd_varlink_reply(link, description);
}

int pseudo_tty_notify_watchers(PseudoTTY *pty) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *description = NULL;
        int r;

        assert(pty);

        if (set_isempty(pty->watch_links))
                return 0;

        r = pseudo_tty_describe(pty, &description);
        if (r < 0)
                return r;

        return varlink_many_notify(pty->watch_links, description);
}

void pseudo_tty_close(PseudoTTY *pty) {
        int r;

        assert(pty);

        if (pty->in_free_queue)
                return;

        if (pty->state != PSEUDO_TTY_HUNG_UP) {
                pty->state = PSEUDO_TTY_HUNG_UP;
                pseudo_tty_flush_monitors(pty);
                pseudo_tty_close_io(pty);

                r = pseudo_tty_notify_watchers(pty);
                if (r < 0) {
                        log_warning_errno(r, "Failed to notify PTY watchers, disconnecting: %m");
                        pseudo_tty_close_watchers(pty);
                }
        }

        /* Watchers keep the allocation and its unit reference alive, but not terminal I/O. */
        if (set_isempty(pty->watch_links) && !pty->starting)
                pseudo_tty_add_to_free_queue(pty);
}

void pseudo_tty_close_watchers(PseudoTTY *pty) {
        sd_varlink *link;

        assert(pty);

        while ((link = set_steal_first(pty->watch_links)))
                sd_varlink_close_unref(link);
        pty->watch_links = set_free(pty->watch_links);
}

static int io_callback(sd_event_source *s, int fd, uint32_t revents, void *userdata) {
        PseudoTTY *pty = ASSERT_PTR(userdata);
        int r;

        assert(s);

        /* We watch the frontend edge-triggered, hence we have to write and read until EAGAIN, since we won't
         * be woken up again otherwise. If we stop reading early, explicitly re-arm the event source below. */
        int k;
        do
                k = pseudo_tty_write(pty);
        while (k > 0);
        r = k;

        /* Processing the pty output might queue replies to the payload's queries in our write buffer (see
         * pseudo_tty_monitor_reply_mode()). If the write loop above emptied the buffer without hitting
         * EAGAIN, EPOLLOUT might still be in our event mask, and since we watch edge-triggered we'd not be
         * woken up for them. Hence re-arm in that case. */
        size_t queued = pty->frontend_write_buffer.iov_len;

        k = pseudo_tty_read_queued(pty, /* min_budget= */ 0);
        uint32_t rearm = (k > 0 ? EPOLLIN : 0) |
                (pty->frontend_write_buffer.iov_len > queued ? EPOLLOUT : 0);
        RET_GATHER(r, k);

        RET_GATHER(r, pseudo_tty_process_hangup(pty, revents));
        RET_GATHER(r, pseudo_tty_process_line(pty, r < 0));
        if (r >= 0)
                r = pseudo_tty_set_events_full(pty, rearm);
        if (r < 0) {
                pseudo_tty_close(pty);
                return r;
        }

        return 0;
}

int pseudo_tty_new(PseudoTTY **ret) {
        assert(ret);

        _cleanup_(pseudo_tty_freep) PseudoTTY *pty = new(PseudoTTY, 1);
        if (!pty)
                return -ENOMEM;

        *pty = (PseudoTTY) {
                .state = PSEUDO_TTY_ACQUIRING,
                .frontend_type = _FRONTEND_TYPE_INVALID,
                .backend_type = _BACKEND_TYPE_INVALID,
                .frontend_fd = -EBADF,
                .backend_fd = -EBADF,
                .pin_fd = -EBADF,
                .eol_mask = _EOL_MASK_ALL,
                .owner_pidref = PIDREF_NULL,
                .owner_uid = UID_INVALID,
                .owner_gid = GID_INVALID,
        };

        *ret = TAKE_PTR(pty);
        return 0;
}

DEFINE_PRIVATE_HASH_OPS_WITH_VALUE_DESTRUCTOR(
                pseudo_tty_hashops,
                char,
                string_hash_func,
                string_compare_func,
                PseudoTTY,
                pseudo_tty_free);

int pseudo_tty_link(PseudoTTY *pty, Manager *m) {
        int r;

        assert(pty);
        assert(m);
        assert(pty->name);

        r = hashmap_ensure_put(&m->ptys, &pseudo_tty_hashops, pty->name, pty);
        if (r < 0)
                return r;

        pty->manager = m;
        return 0;
}

int pseudo_tty_watch_frontend_fd(PseudoTTY *pty, sd_event *event) {
        int r;
        assert(pty);

        if (pty->frontend_fd < 0)
                return 0;

        r = fd_nonblock(pty->frontend_fd, /* nonblock= */ true);
        if (r < 0)
                return log_error_errno(r, "Failed to mark pty fd is non-blocking: %m");

        r = sd_event_add_io(event, &pty->io_event_source, pty->frontend_fd, /* events= */ 0, io_callback, pty);
        if (r < 0)
                return log_error_errno(r, "Failed to allocate IO event source: %m");

        r = pseudo_tty_set_events(pty);
        if (r < 0)
                return log_error_errno(r, "Failed to set IO events to watch for: %m");

        return 0;
}

static int backend_node_inotify_callback(sd_event_source *s, const struct inotify_event *event, void *userdata) {
        PseudoTTY *pty = ASSERT_PTR(userdata);

        assert(s);

        /* The backend ('slave') device node was removed from /dev/pts/, which the kernel does once the last
         * frontend ('master') reference is gone, i.e. the PTY has been destroyed. This is our hang-up signal
         * for the FRONTEND_TAKE case: there we handed the frontend fd to the client and closed our own copy,
         * so there is no fd left on which we'd see EPOLLHUP. Tear the PTY object down, just like io_callback()
         * does when it sees a hangup on a frontend fd we do keep.
         *
         * Verify the node is actually gone before acting. */

        struct stat st;
        if (fstat(pty->pin_fd, &st) < 0)
                log_debug_errno(errno, "Failed to fstat() backend inode, assuming pty is dead: %m");
        else if (st.st_nlink > 0) {
                log_debug("Got IN_DELETE_SELF event, but inode is still there, ignoring.");
                return 0;
        }

        pty->backend_inotify_event_source = sd_event_source_disable_unref(pty->backend_inotify_event_source);

        /* If a vhangup is queued, then let the child process exit cause the clean-up */
        if (pty->vhangup_event_source)
                return 0;

        pseudo_tty_close(pty);
        return 0;
}

int pseudo_tty_watch_backend_node(PseudoTTY *pty, sd_event *event) {
        int r;

        assert(pty);
        assert(event);

        if (pty->pin_fd < 0)
                return 0;

        /* Watch the backend device node for removal via the pinning O_PATH fd we keep around. */
        r = sd_event_add_inotify_fd(event, &pty->backend_inotify_event_source, pty->pin_fd, IN_DELETE_SELF, backend_node_inotify_callback, pty);
        if (r < 0)
                return log_error_errno(r, "Failed to watch PTY backend node for removal: %m");

        return 0;
}

int pseudo_tty_track_buffer_to_json(PseudoTTY *pty, size_t n_lines, sd_json_variant **ret) {
        int r;

        assert(pty);
        assert(ret);

        size_t n = MIN(n_lines, pty->track_buffer_allocated_lines);
        if (n <= 0) {
                *ret = NULL;
                return 0;
        }

        /* NB: new0() so that the array is NUL terminated even if every slot in the window turns out to
         * be empty and the loop below never writes anything */
        _cleanup_free_ const char **array = new0(const char*, n + 1);
        if (!array)
                return -ENOMEM;

        size_t start = pty->track_buffer_next_line + pty->track_buffer_allocated_lines - n;

        /* track_buffer_next_line points at the oldest line of the (always fully populated) ring; return the
         * most recent n lines, in the order they were logged */
        for (size_t i = 0, j = 0; i < n; i++) {
                char *line = pty->track_buffer[(start + i) % pty->track_buffer_allocated_lines];
                if (!line) /* when the buffer size is hit we might NULL out some older lines, skip over them
                            * here */
                        continue;

                array[j++] = line;
                array[j] = NULL;
        }

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *l = NULL;
        r = sd_json_variant_new_array_strv(&l, (char**) array);
        if (r < 0)
                return r;

        *ret = TAKE_PTR(l);
        return 0;
}

static int vhangup_callback(sd_event_source *s, const siginfo_t *si, void *userdata) {
        PseudoTTY *pty = ASSERT_PTR(userdata);

        pseudo_tty_close(pty);
        return 0;
}

int pseudo_tty_vhangup(PseudoTTY *pty) {
        int r;

        assert(pty);

        if (pty->vhangup_event_source)
                return 0;

        log_debug("Hanging up PTY '%s'.", strna(pty->name));

        if (pty->pin_fd < 0)
                return -ENOTTY;

        /* Read whatever output is still queued in the kernel, just like we do when the backend hung up by
         * itself. Do so before forking off the child below: hanging up the backend discards the output still
         * queued in the frontend's flip buffers (the kernel's pty_flush_buffer() flushes those of the peer).
         * If we fail below, the pty stays as it is, hence remember whether we have to re-arm the event
         * source, like io_callback() does. */
        uint32_t rearm = 0;
        if (pty->frontend_fd >= 0) {
                size_t queued = pty->frontend_write_buffer.iov_len;

                if (pseudo_tty_read_queued(pty, PSEUDO_TTY_HANGUP_DRAIN_MIN) > 0)
                        rearm |= EPOLLIN;
                if (pty->frontend_write_buffer.iov_len > queued)
                        rearm |= EPOLLOUT;
        }

        int pin_fd = pty->pin_fd;

        /* NB: until the child event source takes ownership of the child below, an error path kills and
         * reaps it, so that it doesn't linger as zombie */
        _cleanup_(pidref_done_sigkill_wait) PidRef pidref = PIDREF_NULL;
        r = pidref_safe_fork_full(
                        "(vhangup)",
                        /* stdio_fds= */ NULL,
                        /* except_fds= */ &pin_fd,
                        /* n_except_fds= */ 1,
                        FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|FORK_DEATHSIG_SIGKILL,
                        /* ret= */ &pidref);
        if (r < 0) {
                (void) pseudo_tty_set_events_full(pty, rearm);
                return log_error_errno(r, "Failed to fork off vhangup() child: %m");
        }
        if (r == 0) {
                _cleanup_close_ int fd = fd_reopen(pin_fd, O_RDWR|O_NOCTTY);
                if (fd < 0)
                        goto child_fail;

                pin_fd = safe_close(pin_fd);

                if (terminal_vhangup_fd(fd) < 0)
                        goto child_fail;

                fd = safe_close(fd);
                _exit(EXIT_SUCCESS);

        child_fail:
                _exit(EXIT_FAILURE);
        }

        /* Watch the child before we drop our fds and I/O event source: if we can't, we leave the pty as it
         * was, so that the usual hangup paths remain in effect (rather than leaving the pty around without
         * anything ever queuing it for removal). */
        r = event_add_child_pidref(
                        pty->manager->event,
                        &pty->vhangup_event_source,
                        &pidref,
                        WEXITED,
                        vhangup_callback,
                        pty);
        if (r < 0) {
                (void) pseudo_tty_set_events_full(pty, rearm);
                return log_error_errno(r, "Failed to watch vhangup() child: %m");
        }

        r = sd_event_source_set_child_process_own(pty->vhangup_event_source, /* own= */ true);
        if (r < 0) {
                pty->vhangup_event_source = sd_event_source_disable_unref(pty->vhangup_event_source);
                (void) pseudo_tty_set_events_full(pty, rearm);
                return log_error_errno(r, "Failed to pass ownership of vhangup() child to event source: %m");
        }

        /* The event source owns the child now, hence disarm the cleanup handler */
        pidref_done(&pidref);

        /* We close the frontend below, hence flush out any incomplete line we read */
        if (pty->frontend_fd >= 0)
                (void) pseudo_tty_process_line(pty, /* force_flush= */ true);

        pty->io_event_source = sd_event_source_disable_unref(pty->io_event_source);
        pty->frontend_fd = safe_close(pty->frontend_fd);
        pty->backend_fd = safe_close(pty->backend_fd);
        pty->pin_fd = safe_close(pty->pin_fd);

        return 0;
}

static const char* const frontend_type_table[_FRONTEND_TYPE_MAX] = {
        [FRONTEND_TAKE] = "take",
        [FRONTEND_NULL] = "null",
        [FRONTEND_LOG]  = "log",
};
DEFINE_STRING_TABLE_LOOKUP(frontend_type, FrontendType);

static const char* const backend_type_table[_BACKEND_TYPE_MAX] = {
        [BACKEND_TAKE]  = "take",
        [BACKEND_SHELL] = "shell",
};
DEFINE_STRING_TABLE_LOOKUP(backend_type, BackendType);

static const char* const pseudo_tty_state_table[_PSEUDO_TTY_STATE_MAX] = {
        [PSEUDO_TTY_ACQUIRING] = "acquiring",
        [PSEUDO_TTY_PAUSED]    = "paused",
        [PSEUDO_TTY_RUNNING]   = "running",
        [PSEUDO_TTY_HUNG_UP]   = "hung-up",
};
DEFINE_STRING_TABLE_LOOKUP(pseudo_tty_state, PseudoTTYState);
