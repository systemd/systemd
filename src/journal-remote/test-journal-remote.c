/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <unistd.h>

#include "iovec-util.h"
#include "iovec-wrapper.h"
#include "journal-remote.h"
#include "journal-remote-write.h"
#include "path-util.h"
#include "rm-rf.h"
#include "stat-util.h"
#include "tests.h"
#include "time-util.h"
#include "tmpfile-util.h"

TEST(writer_reopen_after_failed_rotation) {
        JournalWriteSplitMode mode;

        FOREACH_ARGUMENT(mode, JOURNAL_WRITE_SPLIT_NONE, JOURNAL_WRITE_SPLIT_HOST) {
                _cleanup_(rm_rf_physical_and_freep) char *dir = NULL;
                ASSERT_OK(mkdtemp_malloc("/var/tmp/test-journal-remote-XXXXXX", &dir));

                _cleanup_free_ char *path = ASSERT_NOT_NULL(path_join(dir, "remote-host.journal"));
                _cleanup_(journal_remote_server_destroy) RemoteServer s = {
                        .metrics.max_size = 512 * U64_MB,
                };
                ASSERT_OK(journal_remote_server_init(&s, mode == JOURNAL_WRITE_SPLIT_NONE ? path : dir,
                                                     mode, JOURNAL_STRICT_ORDER));

                _cleanup_(writer_unrefp) Writer *w = NULL;
                ASSERT_OK(journal_remote_get_writer(&s, "host", &w));

                struct iovec iov = IOVEC_MAKE_STRING("MESSAGE=test");
                const struct iovec_wrapper iovw = { .iovec = &iov, .count = 1 };
                triple_timestamp ts = { .realtime = 2, .monotonic = 1 };
                ASSERT_OK(writer_write(w, &iovw, &ts, /* boot_id= */ NULL));

                /* Going back in time forces rotation. Make the new journal's data hash table exceed
                 * the available space, both during rotation and on the next write. */
                ts.realtime--;
                w->journal->metrics.keep_free = w->metrics.keep_free = UINT64_C(1) << 60;
                ASSERT_ERROR(writer_write(w, &iovw, &ts, /* boot_id= */ NULL), ENOSPC);
                ASSERT_NULL(w->journal);
                ASSERT_ERROR(writer_write(w, &iovw, &ts, /* boot_id= */ NULL), ENOSPC);
                ASSERT_NULL(w->journal);

                w->metrics.keep_free = 0;
                ASSERT_OK(writer_write(w, &iovw, &ts, /* boot_id= */ NULL));
                ASSERT_STREQ(w->journal->path, path);
                ASSERT_EQ(s.event_count, 2U);
        }
}

TEST(writer_maintain_directory_symlink) {
        _cleanup_(rm_rf_physical_and_freep) char *dir = NULL;
        ASSERT_OK(mkdtemp_malloc("/var/tmp/test-journal-remote-XXXXXX", &dir));

        _cleanup_free_ char *alias = ASSERT_NOT_NULL(path_join(dir, "alias"));
        ASSERT_OK_ERRNO(symlink(".", alias));

        _cleanup_(journal_remote_server_destroy) RemoteServer s = {
                .metrics.max_size = 512 * U64_MB,
                .max_file_usec = USEC_PER_HOUR,
        };
        ASSERT_OK(journal_remote_server_init(&s, alias, JOURNAL_WRITE_SPLIT_HOST, JOURNAL_STRICT_ORDER));

        _cleanup_(writer_unrefp) Writer *w = NULL;
        ASSERT_OK(journal_remote_get_writer(&s, "host", &w));

        struct iovec iov = IOVEC_MAKE_STRING("MESSAGE=test");
        const struct iovec_wrapper iovw = { .iovec = &iov, .count = 1 };
        triple_timestamp ts;
        ASSERT_OK(writer_write(w, &iovw, triple_timestamp_now(&ts), /* boot_id= */ NULL));

        /* Make the journal appear expired on disk while the writer's monotonic deadline is still
         * in the future, as can happen after a forward jump of the realtime clock. */
        s.max_file_usec = 1;
        ASSERT_OK(usleep_safe(USEC_PER_MSEC));

        _cleanup_free_ char *path = ASSERT_NOT_NULL(path_join(dir, "remote-host.journal"));
        ASSERT_OK(writer_maintain_directory(&s));
        ASSERT_OK_POSITIVE(inode_same_at(w->journal->fd, /* filea= */ NULL, AT_FDCWD, path, AT_EMPTY_PATH));

        /* Once the writer disconnects, the same journal is eligible for archiving. */
        w = writer_unref(w);
        ASSERT_OK(writer_maintain_directory(&s));
        ASSERT_ERROR_ERRNO(access(path, F_OK), ENOENT);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
