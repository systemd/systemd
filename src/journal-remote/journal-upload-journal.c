/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-daemon.h"
#include "sd-event.h"
#include "sd-journal.h"

#include "alloc-util.h"
#include "journal-def.h"
#include "journal-upload.h"
#include "log.h"
#include "string-util.h"
#include "time-util.h"
#include "unaligned.h"
#include "utf8.h"

/* journal-remote rejects uploads whose size exceeds ENTRY_SIZE_MAX. Keep each
 * request at half that, so that a large backlog is sent as several requests
 * that are each accepted, instead of one request that is cut off mid-stream
 * after entries have already been written. */
#define JOURNAL_UPLOAD_MAX_BATCH (ENTRY_SIZE_MAX / 2)

/* Upper bound for the serialized size of the entry the journal is positioned
 * at: cursor and timestamp lines, plus every field at full size with the
 * binary field framing added. */
static size_t entry_serialized_size(Uploader *u) {
        const void *data;
        size_t len, size = 256;
        int r;

        sd_journal_restart_data(u->journal);

        for (;;) {
                r = sd_journal_enumerate_data(u->journal, &data, &len);
                if (r < 0) {
                        size = SIZE_MAX; /* undecidable, end the request */
                        break;
                }
                if (r == 0)
                        break;
                size = size_add(size, size_add(len, 16));
                if (size == SIZE_MAX)
                        break;
        }

        /* Leave the field enumeration fresh for write_entry(). */
        sd_journal_restart_data(u->journal);
        return size;
}

/**
 * Write up to size bytes to buf. Return negative on error, and number of
 * bytes written otherwise. The last case is a kind of an error too.
 */
static ssize_t write_entry(char *buf, size_t size, Uploader *u) {
        int r;
        size_t pos = 0;

        assert(size <= SSIZE_MAX);

        for (;;) {

                switch (u->entry_state) {
                case ENTRY_CURSOR: {
                        u->current_cursor = mfree(u->current_cursor);

                        r = sd_journal_get_cursor(u->journal, &u->current_cursor);
                        if (r == -EBADMSG) {
                                log_debug("Encountered bad or partially written entry while acquiring cursor, leaving.");
                                u->entry_state = ENTRY_OUTRO;
                                continue;
                        }
                        if (r < 0)
                                return log_error_errno(r, "Failed to get cursor: %m");

                        r = snprintf(buf + pos, size - pos,
                                     "__CURSOR=%s\n", u->current_cursor);
                        assert(r >= 0);
                        if ((size_t) r > size - pos)
                                /* not enough space */
                                return pos;

                        u->entry_state++;

                        if (pos + r == size) {
                                /* exactly one character short, but we don't need it */
                                buf[size - 1] = '\n';
                                return size;
                        }

                        pos += r;
                }
                        _fallthrough_;
                case ENTRY_REALTIME: {
                        usec_t realtime;

                        r = sd_journal_get_realtime_usec(u->journal, &realtime);
                        if (r == -EBADMSG) {
                                log_debug("Encountered bad or partially written realtime timestamp, leaving.");
                                u->entry_state = ENTRY_OUTRO;
                                continue;
                        }
                        if (r < 0)
                                return log_error_errno(r, "Failed to get realtime timestamp: %m");

                        r = snprintf(buf + pos, size - pos,
                                     "__REALTIME_TIMESTAMP="USEC_FMT"\n", realtime);
                        assert(r >= 0);
                        if ((size_t) r > size - pos)
                                /* not enough space */
                                return pos;

                        u->entry_state++;

                        if (r + pos == size) {
                                /* exactly one character short, but we don't need it */
                                buf[size - 1] = '\n';
                                return size;
                        }

                        pos += r;
                }
                        _fallthrough_;
                case ENTRY_MONOTONIC: {
                        usec_t monotonic;
                        sd_id128_t boot_id;

                        r = sd_journal_get_monotonic_usec(u->journal, &monotonic, &boot_id);
                        if (r == -EBADMSG) {
                                log_debug("Encountered bad or partially written monotonic timestamp, leaving.");
                                u->entry_state = ENTRY_OUTRO;
                                continue;
                        }
                        if (r < 0)
                                return log_error_errno(r, "Failed to get monotonic timestamp: %m");

                        r = snprintf(buf + pos, size - pos,
                                     "__MONOTONIC_TIMESTAMP="USEC_FMT"\n", monotonic);
                        assert(r >= 0);
                        if ((size_t) r > size - pos)
                                /* not enough space */
                                return pos;

                        u->entry_state++;

                        if (r + pos == size) {
                                /* exactly one character short, but we don't need it */
                                buf[size - 1] = '\n';
                                return size;
                        }

                        pos += r;
                }
                        _fallthrough_;
                case ENTRY_BOOTTIME: {
                        usec_t boottime;

                        r = sd_journal_get_boottime_usec(u->journal, &boottime, &(sd_id128_t) {});
                        if (r < 0 && !IN_SET(r, -EBADMSG, -ENODATA))
                                return log_error_errno(r, "Failed to get boottime timestamp: %m");
                        if (r >= 0) {
                                r = snprintf(buf + pos, size - pos,
                                             "__BOOTTIME_TIMESTAMP="USEC_FMT"\n", boottime);
                                assert(r >= 0);
                                if ((size_t) r > size - pos)
                                        /* not enough space */
                                        return pos;

                                u->entry_state++;

                                if (r + pos == size) {
                                        /* exactly one character short, but we don't need it */
                                        buf[size - 1] = '\n';
                                        return size;
                                }

                                pos += r;
                        } else {
                                /* The boottime timestamp is optional, skip it if not available */
                                log_debug_errno(r, "Boottime timestamp of entry not available, not including it: %m");
                                u->entry_state++;
                        }
                }
                        _fallthrough_;
                case ENTRY_BOOT_ID: {
                        sd_id128_t boot_id;

                        r = sd_journal_get_monotonic_usec(u->journal, /* ret_monotonic= */ NULL, &boot_id);
                        if (r == -EBADMSG) {
                                log_debug("Encountered bad or partially written boot ID, leaving.");
                                u->entry_state = ENTRY_OUTRO;
                                continue;
                        }
                        if (r < 0)
                                return log_error_errno(r, "Failed to get monotonic timestamp: %m");

                        r = snprintf(buf + pos, size - pos,
                                     "_BOOT_ID=%s\n", SD_ID128_TO_STRING(boot_id));
                        assert(r >= 0);
                        if ((size_t) r > size - pos)
                                /* not enough space */
                                return pos;

                        u->entry_state++;

                        if (r + pos == size) {
                                /* exactly one character short, but we don't need it */
                                buf[size - 1] = '\n';
                                return size;
                        }

                        pos += r;
                }
                        _fallthrough_;
                case ENTRY_NEW_FIELD: {
                        u->field_pos = 0;

                        r = sd_journal_enumerate_data(u->journal,
                                                      &u->field_data,
                                                      &u->field_length);
                        if (r == -EBADMSG) {
                                log_debug("Encountered bad or partially written data field, leaving.");
                                u->entry_state = ENTRY_OUTRO;
                                continue;
                        }
                        if (r < 0)
                                return log_error_errno(r, "Failed to move to next field in entry: %m");
                        if (r == 0) {
                                u->entry_state = ENTRY_OUTRO;
                                continue;
                        }

                        /* We already printed the boot id from the data in
                         * the header, hence let's suppress it here */
                        if (memory_startswith(u->field_data, u->field_length, "_BOOT_ID="))
                                continue;

                        if (!utf8_is_printable_newline(u->field_data, u->field_length, /* allow_newline= */ false)) {
                                u->entry_state = ENTRY_BINARY_FIELD_START;
                                continue;
                        }

                        u->entry_state++;
                }
                        _fallthrough_;
                case ENTRY_TEXT_FIELD:
                case ENTRY_BINARY_FIELD: {
                        bool done;
                        size_t tocopy;

                        done = size - pos > u->field_length - u->field_pos;
                        if (done)
                                tocopy = u->field_length - u->field_pos;
                        else
                                tocopy = size - pos;

                        memcpy(buf + pos,
                               (char*) u->field_data + u->field_pos,
                               tocopy);

                        if (done) {
                                buf[pos + tocopy] = '\n';
                                pos += tocopy + 1;
                                u->entry_state = ENTRY_NEW_FIELD;
                                continue;
                        }

                        u->field_pos += tocopy;
                        return size;
                }

                case ENTRY_BINARY_FIELD_START: {
                        const char *c;
                        size_t len;

                        c = memchr(u->field_data, '=', u->field_length);
                        if (!c || c == u->field_data) {
                                log_debug("Encountered field without '='. Assuming field is still being written, leaving.");
                                u->entry_state = ENTRY_OUTRO;
                                continue;
                        }

                        len = c - (const char*)u->field_data;

                        /* need space for label + '\n' */
                        if (size - pos < len + 1)
                                return pos;

                        memcpy(buf + pos, u->field_data, len);
                        buf[pos + len] = '\n';
                        pos += len + 1;

                        u->field_pos = len + 1;
                        u->entry_state++;

                        _fallthrough_;
                }
                case ENTRY_BINARY_FIELD_SIZE:
                        /* need space for uint64_t */
                        if (size - pos < sizeof(uint64_t))
                                return pos;

                        unaligned_write_le64(buf + pos, u->field_length - u->field_pos);
                        pos += sizeof(uint64_t);

                        u->entry_state++;
                        continue;

                case ENTRY_OUTRO:
                        /* need space for '\n' */
                        if (size - pos < 1)
                                return pos;

                        buf[pos++] = '\n';
                        u->entry_state++;
                        u->entries_sent++;

                        return pos;

                default:
                        assert_not_reached();
                }
        }
        assert_not_reached();
}

static void check_update_watchdog(Uploader *u) {
        usec_t after;
        usec_t elapsed_time;

        if (u->watchdog_usec <= 0)
                return;

        after = now(CLOCK_MONOTONIC);
        elapsed_time = usec_sub_unsigned(after, u->watchdog_timestamp);
        if (elapsed_time > u->watchdog_usec / 2) {
                log_debug("Update watchdog timer");
                sd_notify(/* unset_environment= */ false, "WATCHDOG=1");
                u->watchdog_timestamp = after;
        }
}

static size_t journal_input_callback(void *buf, size_t size, size_t nmemb, void *userp) {
        Uploader *u = ASSERT_PTR(userp);
        _cleanup_free_ char *compression_buffer = NULL;
        int r;
        sd_journal *j;
        size_t filled = 0;
        ssize_t w;

        assert(nmemb <= SSIZE_MAX / size);

        check_update_watchdog(u);

        j = u->journal;

        if (u->compression) {
                compression_buffer = malloc_multiply(nmemb, size);
                if (!compression_buffer) {
                        log_oom();
                        return CURL_READFUNC_ABORT;
                }
        }

        while (j && filled < size * nmemb) {
                if (u->batch_end)
                        /* The limit for this request was reached. End it here;
                         * entry_state says whether the next request continues
                         * with the entry that is current now. */
                        break;

                if (u->entry_state == ENTRY_DONE) {
                        r = sd_journal_next(j);
                        if (r == 0) {
                                if (u->input_event)
                                        log_debug("No more entries, waiting for journal.");
                                else {
                                        log_info("No more entries, closing journal.");
                                        close_journal_input(u);
                                }

                                u->uploading = false;
                                break;
                        }
                        if (r == -EBADMSG) {
                                if (u->input_event)
                                        log_debug("Read bad or partially written entry, waiting for journal.");
                                else {
                                        log_info("Read bad or partially written entry, waiting for journal.");
                                        close_journal_input(u);
                                }

                                u->uploading = false;
                                break;
                        }
                        if (r < 0) {
                                log_error_errno(r, "Failed to move to next entry in journal: %m");
                                return CURL_READFUNC_ABORT;
                        }

                        /* Start the next entry only if it fits into this
                         * request; an oversized single entry is sent on its
                         * own. */
                        size_t entry_size = entry_serialized_size(u);

                        if (u->batch_bytes > 0 &&
                            (entry_size == SIZE_MAX || size_add(u->batch_bytes, entry_size) > JOURNAL_UPLOAD_MAX_BATCH)) {
                                log_debug("Serialized %zu bytes for this request, ending it at an entry boundary.",
                                          u->batch_bytes);
                                u->batch_end = true;
                                u->entry_state = ENTRY_CURSOR;
                                /* Remember the pending entry: journal file changes may
                                 * detach the reader's location before the next request
                                 * starts, and the next request must not skip it. */
                                r = sd_journal_get_cursor(j, &u->pending_cursor);
                                if (r < 0) {
                                        log_error_errno(r, "Failed to get cursor of the pending entry: %m");
                                        return CURL_READFUNC_ABORT;
                                }
                                /* An earlier exhaustion in this request may have
                                 * cleared this; the current entry is pending, so
                                 * the next request must be started. */
                                u->uploading = true;
                                break;
                        }

                        u->entry_state = ENTRY_CURSOR;
                }

                w = write_entry((compression_buffer ?: (char*) buf) + filled, size * nmemb - filled, u);
                if (w < 0)
                        return CURL_READFUNC_ABORT;
                filled += w;
                u->batch_bytes += w;

                if (filled == 0) {
                        log_error("Buffer space is too small to write entry.");
                        return CURL_READFUNC_ABORT;
                } else if (u->entry_state != ENTRY_DONE)
                        /* This means that all available space was used up */
                        break;

                log_debug("Entry %zu (%s) has been uploaded.",
                          u->entries_sent, u->current_cursor);
        }

        if (filled > 0 && u->compression) {
                size_t compressed_size;
                r = compress_blob(u->compression->algorithm, compression_buffer, filled, buf, size * nmemb, &compressed_size, u->compression->level);
                if (r < 0) {
                        log_error_errno(r, "Failed to compress %zu bytes by %s with level %i: %m",
                                        filled, compression_to_string(u->compression->algorithm), u->compression->level);
                        return CURL_READFUNC_ABORT;
                }

                assert(compressed_size <= size * nmemb);
                return compressed_size;
        }

        return filled;
}

void close_journal_input(Uploader *u) {
        assert(u);

        if (u->journal) {
                log_debug("Closing journal input.");

                sd_journal_close(u->journal);
                u->journal = NULL;
        }
        u->timeout = 0;
}

static int process_journal_input(Uploader *u, int skip) {
        int r;

        if (u->uploading)
                return 0;

        r = sd_journal_next_skip(u->journal, skip);
        if (r < 0)
                return log_error_errno(r, "Failed to skip to next entry: %m");
        else if (r < skip)
                return 0;

        /* have data */
        u->entry_state = ENTRY_CURSOR;
        return start_upload(u, journal_input_callback, u);
}

int check_journal_input(Uploader *u) {
        /* Keep the journal position stable until a pending entry has been sent
         * by the next request, even if the journal rotates in the meantime. */
        if (u->uploading)
                return 0;

        if (u->input_event) {
                int r;

                r = sd_journal_process(u->journal);
                if (r < 0) {
                        log_error_errno(r, "Failed to process journal: %m");
                        close_journal_input(u);
                        return r;
                }

                if (r == SD_JOURNAL_NOP)
                        return 0;
        }

        return process_journal_input(u, 1);
}

static int dispatch_journal_input(sd_event_source *event,
                                  int fd,
                                  uint32_t revents,
                                  void *userp) {
        Uploader *u = ASSERT_PTR(userp);

        if (u->uploading)
                return 0;

        log_debug("Detected journal input, checking for new data.");
        return check_journal_input(u);
}

int open_journal_for_upload(Uploader *u,
                            sd_journal *j,
                            const char *cursor,
                            bool after_cursor,
                            bool follow) {
        int fd, r, events;

        u->journal = j;

        if (follow) {
                fd = sd_journal_get_fd(j);
                if (fd < 0)
                        return log_error_errno(fd, "sd_journal_get_fd failed: %m");

                events = sd_journal_get_events(j);

                r = sd_journal_reliable_fd(j);
                assert(r >= 0);
                if (r > 0)
                        u->timeout = -1;
                else
                        u->timeout = JOURNAL_UPLOAD_POLL_TIMEOUT;

                r = sd_event_add_io(u->event, &u->input_event,
                                    fd, events, dispatch_journal_input, u);
                if (r < 0)
                        return log_error_errno(r, "Failed to register input event: %m");

                log_debug("Listening for journal events on fd:%d, timeout %d",
                          fd, u->timeout == UINT64_MAX ? -1 : (int) u->timeout);
        } else
                log_debug("Not listening for journal events.");

        if (cursor) {
                r = sd_journal_seek_cursor(j, cursor);
                if (r < 0)
                        return log_error_errno(r, "Failed to seek to cursor %s: %m",
                                               cursor);
        }

        return process_journal_input(u, !!after_cursor);
}
