/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>

#include "alloc-util.h"
#include "escape.h"
#include "hashmap.h"
#include "journal-file-util.h"
#include "journal-remote.h"
#include "journal-remote-write.h"
#include "journal-vacuum.h"
#include "log.h"
#include "path-util.h"
#include "stat-util.h"

int writer_new(RemoteServer *server, Writer **ret) {
        _cleanup_(writer_unrefp) Writer *w = NULL;
        int r;

        assert(server);
        assert(ret);

        w = new(Writer, 1);
        if (!w)
                return -ENOMEM;

        *w = (Writer) {
                .n_ref = 1,
                .metrics = server->metrics,
                .server = server,
        };

        w->mmap = mmap_cache_new();
        if (!w->mmap)
                return -ENOMEM;

        if (is_dir(server->output, /* follow= */ true) > 0) {
                w->output = strdup(server->output);
                if (!w->output)
                        return -ENOMEM;
        } else {
                r = path_extract_directory(server->output, &w->output);
                if (r < 0)
                        return r;
        }

        *ret = TAKE_PTR(w);
        return 0;
}

static Writer* writer_free(Writer *w) {
        if (!w)
                return NULL;

        if (w->journal) {
                log_debug("Closing journal file %s.", w->journal->path);
                journal_file_offline_close(w->journal);
        }

        if (w->server && w->hashmap_key)
                hashmap_remove(w->server->writers, w->hashmap_key);

        free(w->hashmap_key);

        if (w->mmap)
                mmap_cache_unref(w->mmap);

        free(w->output);

        return mfree(w);
}

DEFINE_TRIVIAL_REF_UNREF_FUNC(Writer, writer, writer_free);

int writer_open_journal(Writer *w) {
        _cleanup_free_ char *_filename = NULL;
        const char *filename;
        int r;

        assert(w);
        assert(!w->journal);

        RemoteServer *s = ASSERT_PTR(w->server);

        switch (s->split_mode) {
        case JOURNAL_WRITE_SPLIT_NONE:
                filename = s->output;
                break;

        case JOURNAL_WRITE_SPLIT_HOST: {
                _cleanup_free_ char *name = xescape(ASSERT_PTR(w->hashmap_key), "/ ");
                if (!name)
                        return log_oom();

                r = asprintf(&_filename, "%s/remote-%s.journal", s->output, name);
                if (r < 0)
                        return log_oom();

                filename = _filename;
                break;
        }

        default:
                assert_not_reached();
        }

        r = journal_file_open_reliably(
                        filename,
                        O_RDWR|O_CREAT,
                        s->file_flags,
                        0640,
                        UINT64_MAX,
                        &w->metrics,
                        w->mmap,
                        /* seqnum_id= */ NULL,
                        &w->journal);
        if (r < 0)
                return log_error_errno(r, "Failed to open output journal %s: %m", filename);

        log_debug("Opened output file %s", w->journal->path);
        return 0;
}

static int writer_rotate(Writer *w) {
        int r;

        assert(w);
        assert(w->server);

        r = journal_file_rotate(
                        &w->journal, w->mmap, w->server->file_flags, UINT64_MAX,
                        /* seqnum_id= */ NULL, /* deferred_closes= */ NULL);
        if (r < 0) {
                if (w->journal)
                        log_error_errno(r, "Failed to rotate %s: %m", w->journal->path);
                else
                        log_error_errno(r, "Failed to create rotated journal: %m");
        }

        return r;
}

int writer_write(Writer *w,
                 const struct iovec_wrapper *iovw,
                 const triple_timestamp *ts,
                 const sd_id128_t *boot_id) {
        int r;

        assert(w);
        assert(!iovw_isempty(iovw));

        if (!w->journal || journal_file_rotate_suggested(w->journal, /* max_file_usec= */ 0, LOG_DEBUG)) {
                /* A writer can outlive the connection that triggered rotation. If journal_file_rotate()
                 * archived the old file but failed to create its replacement, retry opening it now. */
                if (!w->journal)
                        r = writer_open_journal(w);
                else {
                        log_info("%s: Journal header limits reached or header out-of-date, rotating",
                                 w->journal->path);

                        r = writer_rotate(w);
                }
                if (r < 0)
                        return r;

                r = journal_directory_vacuum(w->output, w->metrics.max_use, w->metrics.n_max_files, /* max_retention_usec= */ 0, /* oldest_usec= */ NULL, /* verbose= */ true);
                if (r < 0)
                        return r;
        }

        r = journal_file_append_entry(
                        w->journal,
                        ts,
                        boot_id,
                        iovw->iovec,
                        iovw->count,
                        &w->seqnum,
                        /* seqnum_id= */ NULL,
                        /* ret_object= */ NULL,
                        /* ret_offset= */ NULL);
        if (r >= 0) {
                if (w->server)
                        w->server->event_count += 1;
                return 0;
        }
        if (r == -EBADMSG)
                return r;

        log_debug_errno(r, "%s: Write failed, rotating: %m", w->journal->path);
        r = writer_rotate(w);
        if (r < 0)
                return r;

        log_debug("%s: Successfully rotated journal", w->journal->path);
        r = journal_directory_vacuum(w->output, w->metrics.max_use, w->metrics.n_max_files, /* max_retention_usec= */ 0, /* oldest_usec= */ NULL, /* verbose= */ true);
        if (r < 0)
                return r;

        log_debug("Retrying write.");
        r = journal_file_append_entry(
                        w->journal,
                        ts,
                        boot_id,
                        iovw->iovec, iovw->count,
                        &w->seqnum,
                        /* seqnum_id= */ NULL,
                        /* ret_object= */ NULL,
                        /* ret_offset= */ NULL);
        if (r < 0)
                return r;

        if (w->server)
                w->server->event_count += 1;
        return 0;
}
