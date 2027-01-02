/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <sys/xattr.h>

#include "alloc-util.h"
#include "dirent-util.h"
#include "escape.h"
#include "fd-util.h"
#include "hash-funcs.h"
#include "hashmap.h"
#include "journal-file-util.h"
#include "journal-remote.h"
#include "journal-remote-write.h"
#include "journal-vacuum.h"
#include "log.h"
#include "path-util.h"
#include "set.h"
#include "stat-util.h"
#include "string-util.h"
#include "time-util.h"
#include "xattr-util.h"

#define FIRST_ENTRY_XATTR "user.journal_remote.first_entry_usec"

static usec_t file_rotation_usec(JournalFile *f, usec_t max_file_usec) {
        usec_t started;
        le64_t le;
        ssize_t n;

        assert(f);

        if (max_file_usec == 0 || le64toh(f->header->n_entries) == 0)
                return USEC_INFINITY;

        n = fgetxattr(f->fd, FIRST_ENTRY_XATTR, &le, sizeof(le));
        if (n < 0 && !IN_SET(errno, ENODATA, EOPNOTSUPP))
                log_debug_errno(errno, "Failed to read first entry time for '%s', ignoring: %m", f->path);

        if (n == sizeof(le) && timestamp_is_set(le64toh(le)))
                started = le64toh(le);
        else if (fd_getcrtime(f->fd, &started) < 0)
                started = timespec_load(&f->last_stat.st_mtim);

        return usec_add(now(CLOCK_MONOTONIC),
                        usec_sub_unsigned(max_file_usec, usec_sub_unsigned(now(CLOCK_REALTIME), started)));
}

static void writer_start_file(Writer *w) {
        le64_t le;
        int r;

        assert(w);
        assert(w->journal);

        if (w->server->max_file_usec == 0 || le64toh(w->journal->header->n_entries) > 0)
                return;

        w->file_rotation_usec = usec_add(now(CLOCK_MONOTONIC), w->server->max_file_usec);
        le = htole64(now(CLOCK_REALTIME));
        r = xsetxattr_full(w->journal->fd, /* path= */ NULL, AT_EMPTY_PATH, FIRST_ENTRY_XATTR,
                          (const char*) &le, sizeof(le), /* xattr_flags= */ 0);
        if (r < 0)
                log_debug_errno(r, "Failed to save first entry time for '%s', ignoring: %m", w->journal->path);
}

static int writer_vacuum(Writer *w) {
        assert(w);

        return journal_directory_vacuum_full(w->output, w->metrics.max_use, w->metrics.n_max_files,
                                             w->server->max_retention_usec, /* oldest_usec= */ NULL,
                                             /* verbose= */ true, /* use_mtime= */ w->server->max_retention_usec > 0);
}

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

static int writer_open_path(Writer *w, const char *filename) {
        int r;

        assert(w);
        assert(!w->journal);
        assert(filename);

        r = journal_file_open_reliably(
                        filename,
                        O_RDWR|O_CREAT,
                        w->server->file_flags,
                        0640,
                        UINT64_MAX,
                        &w->metrics,
                        w->mmap,
                        /* seqnum_id= */ NULL,
                        &w->journal);
        if (r < 0)
                return log_error_errno(r, "Failed to open output journal '%s': %m", filename);

        w->file_rotation_usec = file_rotation_usec(w->journal, w->server->max_file_usec);
        log_debug("Opened output file %s", w->journal->path);
        return 0;
}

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

        return writer_open_path(w, filename);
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
        } else
                w->file_rotation_usec = USEC_INFINITY;

        return r;
}

static bool writer_file_age_reached(Writer *w) {
        assert(w);
        assert(w->journal);

        return w->server->max_file_usec > 0 &&
                le64toh(w->journal->header->n_entries) > 0 &&
                now(CLOCK_MONOTONIC) >= w->file_rotation_usec;
}

int writer_maintain(Writer *w, bool archive) {
        int r;

        assert(w);

        if (!w->journal || !writer_file_age_reached(w))
                return 0;

        log_info("%s: File age limit reached, %s", w->journal->path, archive ? "archiving" : "rotating");
        r = archive ? journal_file_archive(w->journal, /* ret_previous_path= */ NULL) :
                      writer_rotate(w);
        if (r < 0)
                return r;

        if (archive)
                w->journal = journal_file_offline_close(w->journal);

        return writer_vacuum(w);
}

/* The set borrows each journal's last_stat, so it must not free its keys. */
DEFINE_PRIVATE_HASH_OPS(active_inode_hash_ops, struct stat, inode_hash_func, inode_compare_func);

int writer_maintain_directory(RemoteServer *s) {
        _cleanup_closedir_ DIR *d = NULL;
        _cleanup_set_free_ Set *active_inodes = NULL;
        Writer *active;
        int r;

        assert(s);

        if (s->split_mode != JOURNAL_WRITE_SPLIT_HOST)
                return 0;

        d = opendir(s->output);
        if (!d)
                return -errno;

        /* The output path may contain symlinks, while journal paths are resolved through /proc/self/fd. */
        HASHMAP_FOREACH(active, s->writers) {
                if (!active->journal)
                        continue;

                r = set_ensure_put(&active_inodes, &active_inode_hash_ops, &active->journal->last_stat);
                if (r < 0)
                        return r;
        }

        FOREACH_DIRENT(de, d, return -errno) {
                _cleanup_(writer_unrefp) Writer *w = NULL;
                _cleanup_free_ char *path = NULL;

                if (!dirent_is_file(de) || !startswith(de->d_name, "remote-") || !endswith(de->d_name, ".journal") ||
                    strchr(de->d_name, '@'))
                        continue;

                if (!set_isempty(active_inodes)) {
                        struct stat st;

                        if (fstatat(dirfd(d), de->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
                                log_warning_errno(errno, "Failed to stat journal '%s/%s', ignoring: %m",
                                                  s->output, de->d_name);
                                continue;
                        }
                        if (set_contains(active_inodes, &st))
                                continue;
                }

                path = path_join(s->output, de->d_name);
                if (!path)
                        return -ENOMEM;

                r = writer_new(s, &w);
                if (r < 0)
                        return r;

                r = journal_file_open(/* fd= */ -EBADF, path, O_RDONLY|O_NOFOLLOW, /* file_flags= */ 0,
                                      /* mode= */ 0, /* compress_threshold_bytes= */ UINT64_MAX,
                                      /* metrics= */ NULL, w->mmap, /* template= */ NULL, &w->journal);
                if (r < 0) {
                        log_warning_errno(r, "Failed to open idle journal '%s', ignoring: %m", path);
                        continue;
                }
                w->file_rotation_usec = file_rotation_usec(w->journal, s->max_file_usec);
                if (w->journal->header->state == STATE_ARCHIVED || !writer_file_age_reached(w))
                        continue;

                bool unclean = w->journal->header->state == STATE_ONLINE;
                w->journal = journal_file_close(w->journal);

                /* A crash can leave a journal ONLINE without a writer. As on reopen after an unclean
                 * shutdown, rename it to .journal~ so it can be vacuumed. */
                if (unclean) {
                        r = journal_file_dispose(dirfd(d), de->d_name);
                        if (r >= 0)
                                r = writer_vacuum(w);
                } else {
                        r = writer_open_path(w, path);
                        if (r < 0)
                                continue;

                        r = writer_maintain(w, /* archive= */ true);
                }
                if (r < 0)
                        log_warning_errno(r, "Failed to maintain idle journal '%s', ignoring: %m", path);
        }

        return 0;
}

int writer_write(Writer *w,
                 const struct iovec_wrapper *iovw,
                 const triple_timestamp *ts,
                 const sd_id128_t *boot_id) {
        int r;

        assert(w);
        assert(!iovw_isempty(iovw));

        if (!w->journal ||
            journal_file_rotate_suggested(w->journal, /* max_file_usec= */ 0, LOG_DEBUG) ||
            writer_file_age_reached(w)) {
                /* A writer can outlive the connection that triggered rotation. If journal_file_rotate()
                 * archived the old file but failed to create its replacement, retry opening it now. */
                if (!w->journal)
                        r = writer_open_journal(w);
                else {
                        log_info("%s: Journal limits reached or header out-of-date, rotating",
                                 w->journal->path);

                        r = writer_rotate(w);
                }
                if (r < 0)
                        return r;

                r = writer_vacuum(w);
                if (r < 0)
                        return r;
        }

        writer_start_file(w);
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
        r = writer_vacuum(w);
        if (r < 0)
                return r;

        log_debug("Retrying write.");
        writer_start_file(w);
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
