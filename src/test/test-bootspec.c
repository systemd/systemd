/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-json.h"

#include "bootspec.h"
#include "fileio.h"
#include "path-util.h"
#include "rm-rf.h"
#include "string-util.h"
#include "strv.h"
#include "tests.h"
#include "tmpfile-util.h"

TEST_RET(bootspec_sort) {

        static const struct {
                const char *fname;
                const char *contents;
        } entries[] = {
                {
                        .fname = "a-10.conf",
                        .contents =
                        "title A\n"
                        "version 10\n"
                        "machine-id dd235d00696545768f6f693bfd23b15f\n",
                },
                {
                        .fname = "a-5.conf",
                        .contents =
                        "title A\n"
                        "version 5\n"
                        "machine-id dd235d00696545768f6f693bfd23b15f\n",
                },
                {
                        .fname = "b.conf",
                        .contents =
                        "title B\n"
                        "version 3\n"
                        "machine-id b75451ad92f94feeab50b0b442768dbd\n",
                },
                {
                        .fname = "c.conf",
                        .contents =
                        "title C\n"
                        "sort-key xxxx\n"
                        "version 5\n"
                        "machine-id 309de666fd5044268a9a26541ac93176\n",
                },
                {
                        .fname = "cx.conf",
                        .contents =
                        "title C\n"
                        "sort-key xxxx\n"
                        "version 10\n"
                        "machine-id 309de666fd5044268a9a26541ac93176\n",
                },
                {
                        .fname = "d.conf",
                        .contents =
                        "title D\n"
                        "sort-key kkkk\n"
                        "version 100\n"
                        "machine-id 81c6e3147cf544c19006af023e22b292\n",
                },
        };

        _cleanup_(rm_rf_physical_and_freep) char *d = NULL;
        _cleanup_(boot_config_free) BootConfig config = BOOT_CONFIG_NULL;

        ASSERT_OK(mkdtemp_malloc("/tmp/bootspec-testXXXXXX", &d));

        FOREACH_ELEMENT(entry, entries) {
                _cleanup_free_ char *j = NULL;

                j = ASSERT_NOT_NULL(path_join(d, "/loader/entries/", entry->fname));

                ASSERT_OK(write_string_file(j, entry->contents, WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_MKDIR_0755));
        }

        ASSERT_OK(boot_config_load(&config, d, /* xbootldr_path= */ NULL));

        ASSERT_EQ(config.n_entries, 6U);

        /* First, because has sort key, and its the lowest one */
        ASSERT_STREQ(config.entries[0].id, "d.conf");

        /* These two have a sort key, and newest must be first */
        ASSERT_STREQ(config.entries[1].id, "cx.conf");
        ASSERT_STREQ(config.entries[2].id, "c.conf");

        /* The following ones have no sort key, hence order by version compared ids, lowest first */
        ASSERT_STREQ(config.entries[3].id, "b.conf");
        ASSERT_STREQ(config.entries[4].id, "a-10.conf");
        ASSERT_STREQ(config.entries[5].id, "a-5.conf");

        return 0;
}

static void test_extract_tries_one(const char *fname, int ret, const char *stripped, unsigned tries_left, unsigned tries_done) {
        _cleanup_free_ char *p = NULL;
        unsigned l, d;

        ASSERT_EQ(boot_filename_extract_tries(fname, &p, &l, &d), ret);
        if (ret < 0)
                return;

        ASSERT_STREQ(p, stripped);
        ASSERT_EQ(l, tries_left);
        ASSERT_EQ(d, tries_done);
}

TEST_RET(bootspec_extract_tries) {
        test_extract_tries_one("foo.conf", /* ret= */ 0, "foo.conf", UINT_MAX, UINT_MAX);

        test_extract_tries_one("foo+0.conf", /* ret= */ 0, "foo.conf", /* tries_left= */ 0, UINT_MAX);
        test_extract_tries_one("foo+1.conf", /* ret= */ 0, "foo.conf", 1, UINT_MAX);
        test_extract_tries_one("foo+2.conf", /* ret= */ 0, "foo.conf", 2, UINT_MAX);
        test_extract_tries_one("foo+33.conf", /* ret= */ 0, "foo.conf", 33, UINT_MAX);

        assert_cc(INT_MAX == INT32_MAX);
        test_extract_tries_one("foo+2147483647.conf", /* ret= */ 0, "foo.conf", 2147483647, UINT_MAX);
        test_extract_tries_one("foo+2147483648.conf", -ERANGE, /* stripped= */ NULL, UINT_MAX, UINT_MAX);

        test_extract_tries_one("foo+33-0.conf", /* ret= */ 0, "foo.conf", 33, /* tries_done= */ 0);
        test_extract_tries_one("foo+33-1.conf", /* ret= */ 0, "foo.conf", 33, 1);
        test_extract_tries_one("foo+33-107.conf", /* ret= */ 0, "foo.conf", 33, 107);
        test_extract_tries_one("foo+33-107.efi", /* ret= */ 0, "foo.efi", 33, 107);
        test_extract_tries_one("foo+33-2147483647.conf", /* ret= */ 0, "foo.conf", 33, 2147483647);
        test_extract_tries_one("foo+33-2147483648.conf", -ERANGE, /* stripped= */ NULL, UINT_MAX, UINT_MAX);

        test_extract_tries_one("foo+007-000008.conf", /* ret= */ 0, "foo.conf", 7, 8);

        test_extract_tries_one("foo-1.conf", /* ret= */ 0, "foo-1.conf", UINT_MAX, UINT_MAX);
        test_extract_tries_one("foo-999.conf", /* ret= */ 0, "foo-999.conf", UINT_MAX, UINT_MAX);
        test_extract_tries_one("foo-.conf", /* ret= */ 0, "foo-.conf", UINT_MAX, UINT_MAX);

        test_extract_tries_one("foo+.conf", /* ret= */ 0, "foo+.conf", UINT_MAX, UINT_MAX);
        test_extract_tries_one("+.conf", /* ret= */ 0, "+.conf", UINT_MAX, UINT_MAX);
        test_extract_tries_one("-.conf", /* ret= */ 0, "-.conf", UINT_MAX, UINT_MAX);
        test_extract_tries_one("", /* ret= */ 0, "", UINT_MAX, UINT_MAX);

        test_extract_tries_one("+1.", /* ret= */ 0, ".", 1, UINT_MAX);
        test_extract_tries_one("+1-7.", /* ret= */ 0, ".", 1, 7);

        test_extract_tries_one("some+name+24324-22.efi", /* ret= */ 0, "some+name.efi", 24324, 22);
        test_extract_tries_one("sels+2-3+7-6.", /* ret= */ 0, "sels+2-3.", 7, 6);
        test_extract_tries_one("a+1-2..", /* ret= */ 0, "a+1-2..", UINT_MAX, UINT_MAX);
        test_extract_tries_one("ses.sgesge.+4-1.efi", /* ret= */ 0, "ses.sgesge..efi", 4, 1);
        test_extract_tries_one("abc+0x4.conf", /* ret= */ 0, "abc+0x4.conf", UINT_MAX, UINT_MAX);
        test_extract_tries_one("def+1-0x3.conf", /* ret= */ 0, "def+1-0x3.conf", UINT_MAX, UINT_MAX);

        return 0;
}

TEST_RET(bootspec_boot_config_find_entry) {

        static const struct {
                const char *fname;
                const char *contents;
        } entries[] = {
                {
                        .fname = "a-10.conf",
                        .contents =
                        "title A\n"
                        "version 10\n"
                        "machine-id dd235d00696545768f6f693bfd23b15f\n",
                },
                {
                        .fname = "a-05.conf",
                        .contents =
                        "title A\n"
                        "version 10\n"
                        "machine-id dd235d00696545768f6f693bfd23b15f\n",
                },
        };

        _cleanup_(rm_rf_physical_and_freep) char *d = NULL;
        _cleanup_(boot_config_free) BootConfig config = BOOT_CONFIG_NULL;

        ASSERT_OK(mkdtemp_malloc("/tmp/bootspec-testXXXXXX", &d));

        FOREACH_ELEMENT(entry, entries) {
                _cleanup_free_ char *j = NULL;

                j = ASSERT_NOT_NULL(path_join(d, "/loader/entries/", entry->fname));

                ASSERT_OK(write_string_file(j, entry->contents, WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_MKDIR_0755));
        }

        ASSERT_OK(boot_config_load(&config, d, /* xbootldr_path= */ NULL));
        ASSERT_EQ(config.n_entries, 2U);

        /* Test finding the first entry */
        BootEntry *entry = boot_config_find_entry(&config, "a-10.conf");
        ASSERT_NOT_NULL(entry);
        ASSERT_STREQ(entry->id, "a-10.conf");

        /* Test finding the second entry */
        entry = boot_config_find_entry(&config, "a-05.conf");
        ASSERT_NOT_NULL(entry);
        ASSERT_STREQ(entry->id, "a-05.conf");

        /* Test finding a non-existent entry */
        entry = boot_config_find_entry(&config, "nonexistent.conf");
        ASSERT_NULL(entry);

        /* Test case-insensitivity */
        entry = boot_config_find_entry(&config, "A-10.CONF");
        ASSERT_NOT_NULL(entry);
        ASSERT_STREQ(entry->id, "a-10.conf");

        return 0;
}

static void check_is_reported(const BootConfig *config, const char *id, int expected) {
        for (size_t i = 0; i < config->n_entries; i++) {
                if (!streq_ptr(config->entries[i].id, id))
                        continue;

                _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
                ASSERT_OK(boot_entry_to_json(config, i, &v));

                sd_json_variant *w = sd_json_variant_by_key(v, "isReported");
                if (expected < 0)
                        ASSERT_NULL(w);
                else {
                        ASSERT_NOT_NULL(w);
                        ASSERT_TRUE(sd_json_variant_is_boolean(w));
                        ASSERT_EQ(sd_json_variant_boolean(w), expected > 0);
                }
                return;
        }

        assert_not_reached();
}

TEST(boot_entry_is_reported) {
        _cleanup_(rm_rf_physical_and_freep) char *d = NULL;
        _cleanup_(boot_config_free) BootConfig config = BOOT_CONFIG_NULL;

        ASSERT_OK(mkdtemp_malloc("/tmp/bootspec-testXXXXXX", &d));

        FOREACH_STRING(fname, "a.conf", "b.conf") {
                _cleanup_free_ char *j = ASSERT_NOT_NULL(path_join(d, "/loader/entries/", fname));

                ASSERT_OK(write_string_file(j, "title X\n", WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_MKDIR_0755));
        }

        ASSERT_OK(boot_config_load(&config, d, /* xbootldr_path= */ NULL));
        ASSERT_EQ(config.n_entries, 2U);

        /* As long as we don't know what the boot loader reported, the field must not be there */
        check_is_reported(&config, "a.conf", /* expected= */ -1);
        check_is_reported(&config, "b.conf", /* expected= */ -1);

        ASSERT_OK(boot_config_augment_from_loader(&config, STRV_MAKE("a.conf", "auto-reboot"), /* auto_only= */ false));
        ASSERT_EQ(config.n_entries, 3U);

        check_is_reported(&config, "a.conf", /* expected= */ true);
        check_is_reported(&config, "b.conf", /* expected= */ false);
        check_is_reported(&config, "auto-reboot", /* expected= */ true);
}

DEFINE_TEST_MAIN(LOG_INFO);
