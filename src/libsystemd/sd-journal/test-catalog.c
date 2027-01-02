/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <locale.h>
#include <stdlib.h>
#include <unistd.h>

#include "sd-journal.h"
#include "sd-messages.h"

#include "alloc-util.h"
#include "catalog.h"
#include "fd-util.h"
#include "fileio.h"
#include "hashmap.h"
#include "iovec-util.h"
#include "journal-file-util.h"
#include "journal-file.h"
#include "log.h"
#include "memstream-util.h"
#include "mmap-cache.h"
#include "path-util.h"
#include "rm-rf.h"
#include "strv.h"
#include "tests.h"
#include "time-util.h"
#include "tmpfile-util.h"
#include "unaligned.h"

static char** catalog_dirs = NULL;
static const char *no_catalog_dirs[] = {
        "/bin/hopefully/with/no/catalog",
        NULL
};

STATIC_DESTRUCTOR_REGISTER(catalog_dirs, strv_freep);

static OrderedHashmap* test_import(const char* contents, ssize_t size, int code) {
        _cleanup_(unlink_tempfilep) char name[] = "/tmp/test-catalog.XXXXXX";
        _cleanup_close_ int fd = -EBADF;
        OrderedHashmap *h = NULL;

        if (size < 0)
                size = strlen(contents);

        ASSERT_OK(fd = mkostemp_safe(name));
        ASSERT_EQ(write(fd, contents, size), size);

        ASSERT_EQ(catalog_import_file(&h, fd, name), code);

        return h;
}

TEST(catalog_import_invalid) {
        _cleanup_ordered_hashmap_free_ OrderedHashmap *h = NULL;

        h = test_import("xxx", -1, -EINVAL);
        ASSERT_TRUE(ordered_hashmap_isempty(h));
}

TEST(catalog_import_badid) {
        _unused_ _cleanup_ordered_hashmap_free_ OrderedHashmap *h = NULL;
        const char *input =
"-- 0027229ca0644181a76c4e92458afaff dededededededededededededededede\n" \
"Subject: message\n" \
"\n" \
"payload\n";
        h = test_import(input, -1, -EINVAL);
}

TEST(catalog_import_one) {
        _cleanup_ordered_hashmap_free_ OrderedHashmap *h = NULL;
        char *payload;

        const char *input =
"-- 0027229ca0644181a76c4e92458afaff dededededededededededededededed\n" \
"Subject: message\n" \
"\n" \
"payload\n";
        const char *expect =
"Subject: message\n" \
"\n" \
"payload\n";

        h = test_import(input, -1, /* code= */ 0);
        ASSERT_EQ(ordered_hashmap_size(h), 1u);

        ORDERED_HASHMAP_FOREACH(payload, h) {
                printf("expect: %s\n", expect);
                printf("actual: %s\n", payload);
                ASSERT_STREQ(expect, payload);
        }
}

TEST(catalog_import_merge) {
        _cleanup_ordered_hashmap_free_ OrderedHashmap *h = NULL;
        char *payload;

        const char *input =
"-- 0027229ca0644181a76c4e92458afaff dededededededededededededededed\n" \
"Subject: message\n" \
"Defined-By: me\n" \
"\n" \
"payload\n" \
"\n" \
"-- 0027229ca0644181a76c4e92458afaff dededededededededededededededed\n" \
"Subject: override subject\n" \
"X-Header: hello\n" \
"\n" \
"override payload\n";

        const char *combined =
"Subject: override subject\n" \
"X-Header: hello\n" \
"Subject: message\n" \
"Defined-By: me\n" \
"\n" \
"override payload\n";

        h = test_import(input, -1, /* code= */ 0);
        ASSERT_EQ(ordered_hashmap_size(h), 1u);

        ORDERED_HASHMAP_FOREACH(payload, h)
                ASSERT_STREQ(combined, payload);
}

TEST(catalog_import_merge_no_body) {
        _cleanup_ordered_hashmap_free_ OrderedHashmap *h = NULL;
        char *payload;

        const char *input =
"-- 0027229ca0644181a76c4e92458afaff dededededededededededededededed\n" \
"Subject: message\n" \
"Defined-By: me\n" \
"\n" \
"payload\n" \
"\n" \
"-- 0027229ca0644181a76c4e92458afaff dededededededededededededededed\n" \
"Subject: override subject\n" \
"X-Header: hello\n" \
"\n";

        const char *combined =
"Subject: override subject\n" \
"X-Header: hello\n" \
"Subject: message\n" \
"Defined-By: me\n" \
"\n" \
"payload\n";

        h = test_import(input, -1, /* code= */ 0);
        ASSERT_EQ(ordered_hashmap_size(h), 1u);

        ORDERED_HASHMAP_FOREACH(payload, h)
                ASSERT_STREQ(combined, payload);
}

static void test_catalog_update(const char *database) {
        /* Test what happens if there are no files. */
        ASSERT_OK_ZERO(catalog_update(database, /* root= */ NULL, /* dirs= */ NULL));

        /* Test what happens if there are no files in the directory. */
        ASSERT_OK_ZERO(catalog_update(database, /* root= */ NULL, no_catalog_dirs));

        /* Make sure that we at least have some files loaded or the
         * catalog_list below will fail. */
        ASSERT_OK_ZERO(catalog_update(database, /* root= */ NULL, (const char * const *) catalog_dirs));
}

TEST(catalog_file_lang) {
        _cleanup_free_ char *lang = NULL, *lang2 = NULL, *lang3 = NULL, *lang4 = NULL;

        ASSERT_EQ(catalog_file_lang("systemd.de_DE.catalog", &lang), 1);
        ASSERT_STREQ(lang, "de_DE");

        ASSERT_OK_ZERO(catalog_file_lang("systemd..catalog", &lang2));
        ASSERT_NULL(lang2);

        ASSERT_EQ(catalog_file_lang("systemd.fr.catalog", &lang2), 1);
        ASSERT_STREQ(lang2, "fr");

        ASSERT_OK_ZERO(catalog_file_lang("systemd.fr.catalog.gz", &lang3));
        ASSERT_NULL(lang3);

        ASSERT_OK_ZERO(catalog_file_lang("systemd.01234567890123456789012345678901.catalog", &lang3));
        ASSERT_NULL(lang3);

        ASSERT_EQ(catalog_file_lang("systemd.0123456789012345678901234567890.catalog", &lang3), 1);
        ASSERT_STREQ(lang3, "0123456789012345678901234567890");

        ASSERT_OK_ZERO(catalog_file_lang("/x/y/systemd.catalog", &lang4));
        ASSERT_NULL(lang4);

        ASSERT_EQ(catalog_file_lang("/x/y/systemd.ru_RU.catalog", &lang4), 1);
        ASSERT_STREQ(lang4, "ru_RU");
}

static void test_catalog_oob_offset_one(uint64_t item_offset, size_t strings_size) {
        /* Builds a hostile single-item catalog database and verifies the reader rejects it instead of
         * chasing the item's string offset out of the mapping. The blob is laid out from the real struct
         * offsets so it keeps matching catalog_file_open() if CatalogHeader/CatalogItem ever change. */
        _cleanup_(unlink_tempfilep) char db[] = "/tmp/test-catalog.XXXXXX";
        _cleanup_close_ int fd = -EBADF;
        _cleanup_free_ char *text = NULL;
        _cleanup_free_ uint8_t *blob = NULL;
        size_t blob_size = sizeof(CatalogHeader) + sizeof(CatalogItem) + strings_size;

        ASSERT_NOT_NULL(blob = new0(uint8_t, blob_size));
        uint8_t *item = blob + sizeof(CatalogHeader);

        memcpy(blob + offsetof(CatalogHeader, signature),
               (const uint8_t[]) CATALOG_SIGNATURE, sizeof_field(CatalogHeader, signature));
        unaligned_write_le64(blob + offsetof(CatalogHeader, header_size), sizeof(CatalogHeader));
        unaligned_write_le64(blob + offsetof(CatalogHeader, n_items), 1);
        unaligned_write_le64(blob + offsetof(CatalogHeader, catalog_item_size), sizeof(CatalogItem));

        memset(item + offsetof(CatalogItem, id), 0x42, sizeof_field(CatalogItem, id));
        /* item language left zero so the C-locale lookup matches */
        unaligned_write_le64(item + offsetof(CatalogItem, offset), item_offset);

        /* Any trailing string store is filled with non-NUL bytes, so an in-bounds offset still has no
         * terminator before EOF. */
        memset(blob + sizeof(CatalogHeader) + sizeof(CatalogItem), 0x41, strings_size);

        ASSERT_OK(fd = mkostemp_safe(db));
        ASSERT_OK_EQ_ERRNO(write(fd, blob, blob_size), (ssize_t) blob_size);

        sd_id128_t id;
        memset(&id, 0x42, sizeof(id));

        ASSERT_ERROR(catalog_get(db, id, &text), ENOENT);
        ASSERT_NULL(text);

        /* Listing the same database must walk every item without dereferencing the bad offset, and the
         * corrupt item must be skipped rather than emitted. Capture the output and assert its id is absent
         * so a regressed guard is caught here and not only under a sanitizer. */
        bool oneline;
        FOREACH_ARGUMENT(oneline, true, false) {
                _cleanup_(memstream_done) MemStream m = {};
                _cleanup_free_ char *out = NULL;
                FILE *f;

                ASSERT_NOT_NULL(f = memstream_init(&m));
                ASSERT_OK(catalog_list(f, db, oneline));
                ASSERT_OK(memstream_finalize(&m, &out, /* ret_size= */ NULL));
                ASSERT_NULL(strstr(out, SD_ID128_TO_STRING(id)));
        }
}

TEST(catalog_oob_offset) {
        /* Offset lands far past EOF: rejected by the bounds check. */
        test_catalog_oob_offset_one(/* item_offset= */ UINT64_C(0x4000000000), /* strings_size= */ 0);

        /* Offset is in bounds but its string runs to EOF with no terminator: rejected by memchr(). */
        test_catalog_oob_offset_one(/* item_offset= */ 0, /* strings_size= */ 16);
}

static void test_catalog_file(const char *database) {
        _cleanup_(catalog_file_freep) CatalogFile *c = NULL;
        _cleanup_free_ char *text = NULL;
        const char *a, *b;

        ASSERT_ERROR(catalog_file_open("/nonexistent/catalog.db", &c), ENOENT);
        ASSERT_NULL(c);

        ASSERT_OK(catalog_file_open(database, &c));
        ASSERT_NOT_NULL(c);

        /* Repeated lookups on the same object return the same string, and pointers stay valid across
         * lookups, since they point into the mapping. */
        ASSERT_OK(catalog_file_lookup(c, SD_MESSAGE_COREDUMP, &a));
        ASSERT_OK(catalog_file_lookup(c, SD_MESSAGE_COREDUMP, &b));
        ASSERT_PTR_EQ(a, b);

        ASSERT_ERROR(catalog_file_lookup(c, SD_ID128_NULL, &b), ENOENT);
        ASSERT_PTR_EQ(b, a); /* not touched on failure */

        ASSERT_OK(catalog_get(database, SD_MESSAGE_COREDUMP, &text));
        ASSERT_STREQ(a, text);
}

static void test_catalog_fallback_language(const char *database) {
        _cleanup_free_ char *saved = NULL;

        /* Regardless of LC_MESSAGES, a lookup must fall back to the untranslated entry if there's no
         * matching translation, including for locales whose language part has no "_" separator. */

        ASSERT_NOT_NULL(saved = strdup(ASSERT_PTR(setlocale(LC_MESSAGES, NULL))));

        FOREACH_STRING(loc, "C", "C.UTF-8", "POSIX", "de_DE.UTF-8", "en_US.UTF-8") {
                _cleanup_free_ char *text = NULL;

                if (!setlocale(LC_MESSAGES, loc)) {
                        log_info("Locale %s not available, skipping.", loc);
                        continue;
                }

                log_info("Looking up catalog entry with LC_MESSAGES=%s", loc);
                ASSERT_OK(catalog_get(database, SD_MESSAGE_COREDUMP, &text));
                ASSERT_NOT_NULL(text);
        }

        ASSERT_NOT_NULL(setlocale(LC_MESSAGES, saved));
}

TEST(catalog_database) {
        _cleanup_(unlink_tempfilep) char database[] = "/tmp/test-catalog.XXXXXX";
        _cleanup_close_ int fd = -EBADF;
        _cleanup_free_ char *text = NULL;

        ASSERT_OK(fd = mkostemp_safe(database));

        test_catalog_update(database);

        ASSERT_OK(catalog_list(NULL, database, /* oneline= */ true));

        ASSERT_OK(catalog_list(NULL, database, /* oneline= */ false));

        ASSERT_OK(catalog_get(database, SD_MESSAGE_COREDUMP, &text));
        printf(">>>%s<<<\n", text);

        test_catalog_file(database);
        test_catalog_fallback_language(database);
}

static void test_catalog_fields_one(const char *dir, const char *entry_fields, const char *expected) {
        _cleanup_(mmap_cache_unrefp) MMapCache *m = NULL;
        _cleanup_(sd_journal_closep) sd_journal *j = NULL;
        _cleanup_strv_free_ char **fields = NULL;
        _cleanup_free_ struct iovec *iovec = NULL;
        _cleanup_free_ char *path = NULL, *text = NULL;
        triple_timestamp ts;
        JournalFile *f;
        size_t n = 0;

        ASSERT_NOT_NULL(path = path_join(dir, "test.journal"));
        ASSERT_NOT_NULL(fields = strv_split(entry_fields, " "));
        ASSERT_OK(strv_extend(&fields, "MESSAGE_ID=" SD_MESSAGE_UNIT_FAILURE_RESULT_STR));

        ASSERT_NOT_NULL(iovec = new(struct iovec, strv_length(fields)));
        STRV_FOREACH(i, fields)
                iovec[n++] = IOVEC_MAKE_STRING(*i);

        ASSERT_NOT_NULL(m = mmap_cache_new());
        ASSERT_OK(journal_file_open(-EBADF, path, O_RDWR|O_CREAT, /* file_flags= */ 0, 0666, UINT64_MAX, /* metrics= */ NULL, m, /* template= */ NULL, &f));
        ASSERT_NOT_NULL(triple_timestamp_now(&ts));
        ASSERT_OK(journal_file_append_entry(f, &ts, /* boot_id= */ NULL, iovec, n, /* seqnum= */ NULL, /* seqnum_id= */ NULL, /* ret_object= */ NULL, /* ret_offset= */ NULL));
        f = journal_file_offline_close(f);

        ASSERT_OK(sd_journal_open_files(&j, (const char**) STRV_MAKE(path), /* flags= */ 0));
        ASSERT_OK_POSITIVE(sd_journal_next(j));
        ASSERT_OK(sd_journal_get_catalog(j, &text));
        ASSERT_STREQ(text, expected);

        ASSERT_OK_ERRNO(unlink(path));
}

TEST(catalog_fields) {
        _cleanup_(rm_rf_physical_and_freep) char *dir = NULL;
        _cleanup_free_ char *source = NULL, *database = NULL;

        ASSERT_OK(mkdtemp_malloc("/var/tmp/test-catalog-XXXXXX", &dir));
        ASSERT_NOT_NULL(source = path_join(dir, "test.catalog"));
        ASSERT_NOT_NULL(database = path_join(dir, "database"));

        ASSERT_OK(write_string_file(
                        source,
                        "-- " SD_MESSAGE_UNIT_FAILURE_RESULT_STR "\n"
                        "Subject: @A@\n"
                        "\n"
                        "@A:B@ @B:A@ @C:B:A@\n",
                        WRITE_STRING_FILE_CREATE));
        ASSERT_OK(catalog_update(database, /* root= */ NULL, STRV_MAKE_CONST(dir)));
        ASSERT_OK_ERRNO(setenv("SYSTEMD_CATALOG", database, /* overwrite= */ true));

        /* Only the first field, only the second, both, none */
        test_catalog_fields_one(dir, "A=1", "Subject: 1\n\n1 1 1\n");
        test_catalog_fields_one(dir, "B=2", "Subject: A\n\n2 2 2\n");
        test_catalog_fields_one(dir, "A=1 B=2", "Subject: 1\n\n1 2 2\n");
        test_catalog_fields_one(dir, "D=4", "Subject: A\n\nA B C\n");

        /* A field that is set to the empty string is available, too */
        test_catalog_fields_one(dir, "A= B=2", "Subject: \n\n 2 2\n");

        ASSERT_OK_ERRNO(unsetenv("SYSTEMD_CATALOG"));
}

static int intro(void) {
        setlocale(LC_ALL, "de_DE.UTF-8");

        /* If test-catalog is located at the build directory, then use catalogs in that.
         * If it is not, e.g. installed by systemd-tests package, then use installed catalogs. */
        catalog_dirs = ASSERT_NOT_NULL(strv_new(get_catalog_dir()));

        ASSERT_OK_ERRNO(access(catalog_dirs[0], F_OK));
        log_notice("Using catalog directory '%s'", catalog_dirs[0]);

        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_DEBUG, intro);
