/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <unistd.h>

#include "sd-journal.h"

#include "alloc-util.h"
#include "chattr-util.h"
#include "iovec-util.h"
#include "journal-file-util.h"
#include "journal-internal.h"
#include "parse-util.h"
#include "path-util.h"
#include "rm-rf.h"
#include "tests.h"
#include "time-util.h"
#include "tmpfile-util.h"

#define N_ENTRIES 200u

static void verify_contents(sd_journal *j, unsigned skip) {
        unsigned i;

        ASSERT_NOT_NULL(j);

        i = 0;
        SD_JOURNAL_FOREACH(j) {
                const void *d;
                char *k, *c;
                size_t l;
                unsigned u = 0;

                ASSERT_OK(sd_journal_get_cursor(j, &k));
                printf("cursor: %s\n", k);
                free(k);

                ASSERT_OK(sd_journal_get_data(j, "MAGIC", &d, &l));
                printf("\t%.*s\n", (int) l, (const char*) d);

                ASSERT_OK(sd_journal_get_data(j, "NUMBER", &d, &l));
                ASSERT_NOT_NULL(k = strndup(d, l));
                printf("\t%s\n", k);

                if (skip > 0) {
                        ASSERT_OK(safe_atou(k + 7, &u));
                        ASSERT_EQ(i, u);
                        i += skip;
                }

                free(k);

                ASSERT_OK(sd_journal_get_cursor(j, &c));
                ASSERT_OK_POSITIVE(sd_journal_test_cursor(j, c));
                free(c);
        }

        if (skip > 0)
                ASSERT_EQ(i, N_ENTRIES);
}

static void run_test(void) {
        _cleanup_(mmap_cache_unrefp) MMapCache *m = NULL;
        JournalFile *one, *two, *three;
        char t[] = "/var/tmp/journal-stream-XXXXXX";
        unsigned i;
        _cleanup_(sd_journal_closep) sd_journal *j = NULL;
        char *z;
        const void *data;
        size_t l;
        triple_timestamp previous_ts = TRIPLE_TIMESTAMP_NULL;

        ASSERT_NOT_NULL(m = mmap_cache_new());

        ASSERT_NOT_NULL(mkdtemp(t));
        ASSERT_OK_ERRNO(chdir(t));
        (void) chattr_path(t, FS_NOCOW_FL, FS_NOCOW_FL);

        ASSERT_OK_ZERO(journal_file_open(-EBADF, "one.journal", O_RDWR|O_CREAT, JOURNAL_COMPRESS, 0666, UINT64_MAX, /* metrics= */ NULL, m, /* template= */ NULL, &one));
        ASSERT_OK_ZERO(journal_file_open(-EBADF, "two.journal", O_RDWR|O_CREAT, JOURNAL_COMPRESS, 0666, UINT64_MAX, /* metrics= */ NULL, m, /* template= */ NULL, &two));
        ASSERT_OK_ZERO(journal_file_open(-EBADF, "three.journal", O_RDWR|O_CREAT, JOURNAL_COMPRESS, 0666, UINT64_MAX, /* metrics= */ NULL, m, /* template= */ NULL, &three));

        for (i = 0; i < N_ENTRIES; i++) {
                char *p, *q;
                triple_timestamp ts;
                struct iovec iovec[2];

                triple_timestamp_now(&ts);

                if (ts.monotonic <= previous_ts.monotonic)
                        ts.monotonic = previous_ts.monotonic + 1;

                if (ts.realtime <= previous_ts.realtime)
                        ts.realtime = previous_ts.realtime + 1;

                previous_ts = ts;

                ASSERT_OK_ERRNO(asprintf(&p, "NUMBER=%u", i));
                iovec[0] = IOVEC_MAKE_STRING(p);

                ASSERT_OK_ERRNO(asprintf(&q, "MAGIC=%s", i % 5 == 0 ? "quux" : "waldo"));

                iovec[1] = IOVEC_MAKE_STRING(q);

                if (i % 10 == 0)
                        ASSERT_OK_ZERO(journal_file_append_entry(three, &ts, /* boot_id= */ NULL, iovec, 2, /* seqnum= */ NULL, /* seqnum_id= */ NULL, /* ret_object= */ NULL, /* ret_offset= */ NULL));
                else {
                        if (i % 3 == 0)
                                ASSERT_OK_ZERO(journal_file_append_entry(
                                                two,
                                                &ts,
                                                /* boot_id= */ NULL,
                                                iovec,
                                                2,
                                                /* seqnum= */ NULL,
                                                /* seqnum_id= */ NULL,
                                                /* ret_object= */ NULL,
                                                /* ret_offset= */ NULL));

                        ASSERT_OK_ZERO(journal_file_append_entry(one, &ts, /* boot_id= */ NULL, iovec, 2, /* seqnum= */ NULL, /* seqnum_id= */ NULL, /* ret_object= */ NULL, /* ret_offset= */ NULL));
                }

                free(p);
                free(q);
        }

        (void) journal_file_offline_close(one);
        (void) journal_file_offline_close(two);
        (void) journal_file_offline_close(three);

        ASSERT_OK(sd_journal_open_directory(&j, t, SD_JOURNAL_ASSUME_IMMUTABLE));

        ASSERT_OK(sd_journal_add_match(j, "MAGIC=quux", SIZE_MAX));
        SD_JOURNAL_FOREACH_BACKWARDS(j) {
                _cleanup_free_ char *c;

                ASSERT_OK(sd_journal_get_data(j, "NUMBER", &data, &l));
                printf("\t%.*s\n", (int) l, (const char*) data);

                ASSERT_OK(sd_journal_get_cursor(j, &c));
                ASSERT_OK_POSITIVE(sd_journal_test_cursor(j, c));
        }

        SD_JOURNAL_FOREACH(j) {
                _cleanup_free_ char *c;

                ASSERT_OK(sd_journal_get_data(j, "NUMBER", &data, &l));
                printf("\t%.*s\n", (int) l, (const char*) data);

                ASSERT_OK(sd_journal_get_cursor(j, &c));
                ASSERT_OK_POSITIVE(sd_journal_test_cursor(j, c));
        }

        sd_journal_flush_matches(j);

        verify_contents(j, 1);

        printf("NEXT TEST\n");
        ASSERT_OK(sd_journal_add_match(j, "MAGIC=quux", SIZE_MAX));

        ASSERT_NOT_NULL(z = journal_make_match_string(j));
        printf("resulting match expression is: %s\n", z);
        free(z);

        verify_contents(j, 5);

        printf("NEXT TEST\n");
        sd_journal_flush_matches(j);
        ASSERT_OK(sd_journal_add_match(j, "MAGIC=waldo", SIZE_MAX));
        ASSERT_OK(sd_journal_add_match(j, "NUMBER=10", SIZE_MAX));
        ASSERT_OK(sd_journal_add_match(j, "NUMBER=11", SIZE_MAX));
        ASSERT_OK(sd_journal_add_match(j, "NUMBER=12", SIZE_MAX));

        ASSERT_NOT_NULL(z = journal_make_match_string(j));
        printf("resulting match expression is: %s\n", z);
        free(z);

        verify_contents(j, /* skip= */ 0);

        ASSERT_OK(sd_journal_query_unique(j, "NUMBER"));
        SD_JOURNAL_FOREACH_UNIQUE(j, data, l)
                printf("%.*s\n", (int) l, (const char*) data);

        ASSERT_OK(rm_rf(t, REMOVE_ROOT|REMOVE_PHYSICAL));
}

TEST(journal_stream_without_keyed_hash) {
        ASSERT_OK_ERRNO(setenv("SYSTEMD_JOURNAL_KEYED_HASH", "0", 1));
        run_test();
}

TEST(journal_stream_with_keyed_hash) {
        ASSERT_OK_ERRNO(setenv("SYSTEMD_JOURNAL_KEYED_HASH", "1", 1));
        run_test();
}

TEST(journal_stream_not_compact) {
        ASSERT_OK_ERRNO(setenv("SYSTEMD_JOURNAL_COMPACT", "0", 1));
        run_test();
}

TEST(journal_stream_compact) {
        ASSERT_OK_ERRNO(setenv("SYSTEMD_JOURNAL_COMPACT", "1", 1));
        run_test();
}

TEST(unique_across_files) {
        /* Exercise the entry and byte limits independently, and keep a small field in the exact set. */
        enum {
                IDS_PER_FILE = JOURNAL_UNIQUE_SET_MAX + 4,
                N_VALUES = 2 * IDS_PER_FILE,
                SMALL_PER_FILE = 16,
                N_SMALL = 2 * SMALL_PER_FILE,
                LONG_SIZE = JOURNAL_UNIQUE_SET_BYTES_MAX / 2,
        };
        _cleanup_free_ uint8_t *large = NULL;
        _cleanup_(rm_rf_physical_and_freep) char *dir = NULL;
        _cleanup_(mmap_cache_unrefp) MMapCache *m = NULL;
        _cleanup_(sd_journal_closep) sd_journal *j = NULL;
        const void *data;
        size_t size;

        ASSERT_NOT_NULL(large = new0(uint8_t, LONG_SIZE));
        memcpy(large, "LONG=", STRLEN("LONG="));

        ASSERT_OK(mkdtemp_malloc("/var/tmp/journal-unique-XXXXXX", &dir));
        ASSERT_NOT_NULL(m = mmap_cache_new());

        unsigned file_index = 0;
        FOREACH_STRING(name, "a.journal", "b.journal", "c.journal") {
                _cleanup_(journal_file_offline_closep) JournalFile *f = NULL;
                _cleanup_free_ char *path = NULL;

                ASSERT_NOT_NULL(path = path_join(dir, name));
                ASSERT_OK(journal_file_open(-EBADF, path, O_RDWR|O_CREAT, JOURNAL_COMPRESS, 0600, UINT64_MAX,
                                            /* metrics= */ NULL, m, /* template= */ NULL, &f));

                /* Adjacent files share half their values, both before and after migration. */
                for (uint32_t i = 0; i < IDS_PER_FILE; i++) {
                        uint32_t id = i + file_index * (IDS_PER_FILE / 2);
                        uint8_t field[STRLEN("ID=") + sizeof(id)] = "ID=";
                        uint8_t small[] = { 'S', '=', i % SMALL_PER_FILE + file_index * (SMALL_PER_FILE / 2) };
                        struct iovec iov[] = {
                                IOVEC_MAKE(field, sizeof(field)),
                                IOVEC_MAKE(small, sizeof(small)),
                                IOVEC_MAKE(large, LONG_SIZE),
                        };

                        memcpy(field + STRLEN("ID="), &id, sizeof(id));
                        /* Only the first three entries carry large values. */
                        large[LONG_SIZE - 1] = (uint8_t) i;
                        ASSERT_OK(journal_file_append_entry(f, /* ts= */ NULL, /* boot_id= */ NULL,
                                                            iov, i < 3 ? 3 : 2, /* seqnum= */ NULL,
                                                            /* seqnum_id= */ NULL, /* ret_object= */ NULL,
                                                            /* ret_offset= */ NULL));
                }
                file_index++;
        }

        ASSERT_OK(sd_journal_open_directory(&j, dir, SD_JOURNAL_ASSUME_IMMUTABLE));
        ASSERT_OK(sd_journal_query_unique(j, "ID"));

        /* Restart once with a partial set and once after migration to the filter. */
        const unsigned limits[] = { JOURNAL_UNIQUE_SET_MAX, JOURNAL_UNIQUE_SET_MAX + 1, N_VALUES };
        FOREACH_ELEMENT(limit, limits) {
                bool seen[N_VALUES] = {};

                sd_journal_restart_unique(j);
                for (unsigned i = 0; i < *limit; i++) {
                        uint32_t id;

                        ASSERT_OK_POSITIVE(sd_journal_enumerate_unique(j, &data, &size));
                        ASSERT_EQ(size, STRLEN("ID=") + sizeof(id));
                        ASSERT_MEMEQ(data, "ID=", STRLEN("ID="));
                        memcpy(&id, (const uint8_t*) data + STRLEN("ID="), sizeof(id));
                        ASSERT_LT(id, (uint32_t) N_VALUES);
                        ASSERT_FALSE(seen[id]);
                        seen[id] = true;

                        /* Force a Bloom hit for every remaining ID. New IDs must still be returned. */
                        if (i + 1 == IDS_PER_FILE) {
                                ASSERT_NOT_NULL(j->unique_bloom);
                                memset(j->unique_bloom, 0xff, JOURNAL_UNIQUE_BLOOM_BYTES);
                        }
                }
                ASSERT_EQ(!!j->unique_bloom, *limit > JOURNAL_UNIQUE_SET_MAX);
        }
        ASSERT_OK_ZERO(sd_journal_enumerate_unique(j, &data, &size));

        /* Duplicates in the second and third files must be suppressed by the exact set. */
        bool small_seen[N_SMALL] = {};
        ASSERT_OK(sd_journal_query_unique(j, "S"));
        for (unsigned i = 0; i < N_SMALL; i++) {
                ASSERT_OK_POSITIVE(sd_journal_enumerate_unique(j, &data, &size));
                ASSERT_EQ(size, 3U);
                ASSERT_MEMEQ(data, "S=", STRLEN("S="));
                uint8_t id = ((const uint8_t*) data)[2];
                ASSERT_LT(id, (unsigned) N_SMALL);
                ASSERT_FALSE(small_seen[id]);
                small_seen[id] = true;
        }
        ASSERT_NOT_NULL(j->unique_keys);
        ASSERT_OK_ZERO(sd_journal_enumerate_unique(j, &data, &size));

        /* Two long keys fit exactly. Only the third should trigger migration. */
        bool long_seen[3] = {};
        ASSERT_OK(sd_journal_query_unique(j, "LONG"));
        for (unsigned i = 0; i < ELEMENTSOF(long_seen); i++) {
                ASSERT_OK_POSITIVE(sd_journal_enumerate_unique(j, &data, &size));
                ASSERT_EQ(size, (size_t) LONG_SIZE);
                ASSERT_MEMEQ(data, large, LONG_SIZE - 1);
                uint8_t id = ((const uint8_t*) data)[LONG_SIZE - 1];
                ASSERT_LT(id, ELEMENTSOF(long_seen));
                ASSERT_FALSE(long_seen[id]);
                long_seen[id] = true;
                ASSERT_EQ(!!j->unique_bloom, (i + 1) * LONG_SIZE > JOURNAL_UNIQUE_SET_BYTES_MAX);
        }
        ASSERT_OK_ZERO(sd_journal_enumerate_unique(j, &data, &size));
}

static int intro(void) {
        /* journal_file_open() requires a valid machine id */
        if (access("/etc/machine-id", F_OK) != 0)
                return log_tests_skipped_errno(errno, "/etc/machine-id not found");

        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_DEBUG, intro);
