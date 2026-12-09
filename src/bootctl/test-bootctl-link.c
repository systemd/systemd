/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Exercises the bootctl link/link-auto verbs against a throwaway root/ESP tree under a temporary
 * directory. Linking a Unified Kernel Image requires a structurally valid UKI; instead of shipping a
 * binary fixture, the test fabricates one at run time: a minimal synthetic ELF kernel image that the
 * test emits itself, wrapped by the ukify tool and the boot stub from this build tree (both located
 * relative to the test binary's own path). If the tooling is unavailable (no python3 interpreter, or
 * no stub built), the UKI-dependent tests skip with a notice; the pure-rejection tests still run.
 * As in test-bootctl-install.c, $SYSTEMD_RELAX_ESP_CHECKS relaxes the ESP verification and --root=
 * confines everything below the sandboxed tree, so the tests never touch host mounts or firmware. */

#include <dirent.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>

#include "alloc-util.h"
#include "boot-entry.h"
#include "bootctl.h"
#include "bootctl-link.h"
#include "crypto-util.h"
#include "dirent-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "find-esp.h"
#include "fs-util.h"
#include "id128-util.h"
#include "io-util.h"
#include "log.h"
#include "pager.h"
#include "path-util.h"
#include "sd-json.h"
#include "stat-util.h"
#include "string-util.h"
#include "strv.h"
#include "test-bootctl-support.h"
#include "tests.h"
#include "tmpfile-util.h"

/* -------------------------------------------------------------------- sandbox */

static void sandbox_init(Sandbox *sb) {
        _cleanup_free_ char *mid = NULL;

        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &sb->root));
        ASSERT_EQ(mkdir_rel(sb->root, "etc"), 0);
        ASSERT_EQ(mkdir_rel(sb->root, "esp"), 0);

        /* A fixed machine ID below the root keeps the derived entry token and the machine-id entry
         * line deterministic. */
        mid = path_join(sb->root, "etc/machine-id");
        ASSERT_NOT_NULL(mid);
        ASSERT_OK(write_string_file(mid, "11112222333344445555666677778888\n",
                                    WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_TRUNCATE));

        /* Relaxed ESP/XBOOTLDR verification for the whole process; the tests only ever touch
         * sandboxed paths, never host mounts or partitions. */
        ASSERT_EQ(setenv("SYSTEMD_RELAX_ESP_CHECKS", "1", /* overwrite= */ true), 0);
        ASSERT_EQ(setenv("SYSTEMD_RELAX_XBOOTLDR_CHECKS", "1", /* overwrite= */ true), 0);
}

/* ---------------------------------------------------------------- verb drivers */

/* link takes the kernel path positionally, unlike the driven install-family verbs. */
static int run_link_verb(const char *kernel) {
        char *argv[] = { (char *) "link", (char *) kernel, NULL };

        args_restore(); /* every invocation starts from the test's pristine command line */
        return verb_link(2, argv, 0, NULL);
}

static int run_link_auto_verb(void) {
        char *argv[] = { (char *) "link-auto", NULL };

        args_restore();
        return verb_link_auto(1, argv, 0, NULL);
}


/* ------------------------------------------------------- entry file interrogation */

/* Collects the names of the *.conf files in an entries directory; transfers ownership. */
static char **entry_files(const char *dir) {
        DIR *dp;
        struct dirent *de;
        char **names = NULL;

        dp = opendir(dir);
        if (!dp)
                return NULL;

        while ((de = readdir(dp)))
                if (endswith(de->d_name, ".conf") && strv_extend(&names, de->d_name) < 0)
                        break;

        (void) closedir(dp);
        return names;
}

/* The 'uki /<token>/<filename>' line names the token directory the UKI was copied into. */
static char *entry_token_of(const char *text) {
        const char *line = entry_line(text, "uki /");
        const char *rest, *sep;

        if (!line)
                return NULL;

        rest = line + strlen("uki /");
        sep = strchr(rest, '/');
        if (!sep)
                return NULL;

        return strndup(rest, (size_t) (sep - rest));
}

/* Byte-compares the copy of a linked resource below the sandboxed $BOOT against the source. */
static void assert_copies_match(const Sandbox *sb, const char *token, const char *resource,
                                const void *src, size_t src_size) {
        _cleanup_free_ char *dst = NULL, *got = NULL;
        size_t got_size = 0;

        dst = path_join(sb->root, "esp/", token, resource);
        ASSERT_NOT_NULL(dst);
        ASSERT_OK(read_full_file_full(AT_FDCWD, dst, /* offset= */ 0, /* size= */ (size_t) -1,
                                      /* flags= */ 0, /* bind_name= */ NULL, &got, &got_size));
        ASSERT_EQ(got_size, src_size);
        ASSERT_MEMEQ(got, src, src_size);
}

/* ------------------------------------------------------------------------ tests */

/* Full happy path: a valid UKI below the sandbox root is linked with --root= and a relative ESP
 * path. The entry file lands below the sandboxed $BOOT, its token directory holds a byte-identical
 * copy of the UKI, and every line of the entry file is deterministic under the fixed machine ID,
 * the test title and the fabricated os-release data. */
TEST(link_creates_boot_entry) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *entries = NULL, *conf_path = NULL, *text = NULL, *token = NULL;
        _cleanup_free_ char *expected_name = NULL, *expected = NULL;
        _cleanup_free_ char *uki_src = NULL, *uki_path = NULL;
        _cleanup_strv_free_ char **confs = NULL;
        size_t ukisize = 0;
        int r; /* used for read_full_file_full() below */

        FACTORY_REQUIRED();

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        arg_entry_title = strdup("BCTL Test Kernel");
        ASSERT_NOT_NULL(arg_entry_title);

        uki_path = sandbox_path(&sb, "fixtures/bctl-uki.efi");
        ASSERT_NOT_NULL(uki_path);
        ASSERT_EQ(mkdir_rel(sb.root, "fixtures"), 0);
        ASSERT_OK(factory_write_uki(uki_path));
        r = read_full_file_full(AT_FDCWD, uki_path, /* offset= */ 0, /* size= */ (size_t) -1,
                                /* flags= */ 0, /* bind_name= */ NULL, &uki_src, &ukisize);
        ASSERT_OK(r);

        args_save();

        ASSERT_OK(run_link_verb(uki_path));

        /* Exactly one entry file was created. */
        entries = sandbox_path(&sb, "esp/loader/entries");
        ASSERT_NOT_NULL(entries);
        confs = entry_files(entries);
        ASSERT_NOT_NULL(confs);
        ASSERT_EQ(strv_length(confs), (size_t) 1);

        /* Its name derives from the entry token, the first commit and the os-release version. */
        conf_path = path_join(entries, confs[0]);
        ASSERT_NOT_NULL(conf_path);
        ASSERT_OK(read_text_file(conf_path, &text));
        token = entry_token_of(text);
        ASSERT_NOT_NULL(token);
        expected_name = asprintf_safe("%s-commit_1.1.0.conf", token);
        ASSERT_NOT_NULL(expected_name);
        ASSERT_STREQ(confs[0], expected_name);

        /* The whole entry text is deterministic. */
        expected = asprintf_safe(
                        "title BCTL Test Kernel\n"
                        "uki /%s/bctl-uki.efi\n"
                        "version 1.1.0\n"
                        "sort-key bctltest\n"
                        "machine-id 11112222333344445555666677778888\n",
                        token);
        ASSERT_NOT_NULL(expected);
        ASSERT_STREQ(text, expected);

        /* The UKI was copied into the token directory, byte identical to the source. */
        assert_copies_match(&sb, token, "bctl-uki.efi", uki_src, ukisize);

        args_reset();
}

/* A second invocation in a fresh command line (modelled by args_restore()) picks the next commit
 * number, so linking the same UKI again creates a sibling entry instead of colliding. The kernel
 * copy below $BOOT is not rewritten. */
TEST(link_again_increments_commit) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *entries = NULL, *conf_path = NULL, *text = NULL, *token = NULL;
        _cleanup_free_ char *uki_path = NULL;
        _cleanup_strv_free_ char **confs = NULL;

        FACTORY_REQUIRED();

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);

        uki_path = sandbox_path(&sb, "fixtures/bctl-uki.efi");
        ASSERT_NOT_NULL(uki_path);
        ASSERT_EQ(mkdir_rel(sb.root, "fixtures"), 0);
        ASSERT_OK(factory_write_uki(uki_path));

        args_save();

        ASSERT_OK(run_link_verb(uki_path));
        ASSERT_OK(run_link_verb(uki_path));

        entries = sandbox_path(&sb, "esp/loader/entries");
        ASSERT_NOT_NULL(entries);
        confs = entry_files(entries);
        ASSERT_NOT_NULL(confs);
        ASSERT_EQ(strv_length(confs), (size_t) 2);

        /* readdir() order is unspecified, so canonicalise before comparing. */
        strv_sort(confs);

        conf_path = path_join(entries, confs[0]);
        ASSERT_NOT_NULL(conf_path);
        ASSERT_OK(read_text_file(conf_path, &text));
        token = entry_token_of(text);
        ASSERT_NOT_NULL(token);

        ASSERT_STREQ(confs[0], strjoina(token, "-commit_1.1.0.conf"));
        ASSERT_STREQ(confs[1], strjoina(token, "-commit_2.1.0.conf"));

        args_reset();
}

/* Forcing an already taken commit number (--entry-commit=) refuses with EEXIST and adds nothing. */
TEST(link_forced_existing_commit_refused) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *entries = NULL, *uki_path = NULL;
        _cleanup_strv_free_ char **confs = NULL;

        FACTORY_REQUIRED();

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);

        uki_path = sandbox_path(&sb, "fixtures/bctl-uki.efi");
        ASSERT_NOT_NULL(uki_path);
        ASSERT_EQ(mkdir_rel(sb.root, "fixtures"), 0);
        ASSERT_OK(factory_write_uki(uki_path));

        args_save();

        ASSERT_OK(run_link_verb(uki_path));

        /* The first invocation absolutised the acquired path globals; reinstate the pristine
         * command line before configuring the next invocation, restoring the
         * one-process-per-invocation model (saving the mutated state instead would chase a
         * double-prefixed path below the root). */
        args_restore();
        arg_entry_commit = 1;
        args_save();
        ASSERT_ERROR(run_link_verb(uki_path), EEXIST);

        entries = sandbox_path(&sb, "esp/loader/entries");
        ASSERT_NOT_NULL(entries);
        confs = entry_files(entries);
        ASSERT_NOT_NULL(confs);
        ASSERT_EQ(strv_length(confs), (size_t) 1);

        args_reset();
}

/* Kernels that are not Unified Kernel Images are refused: both a bare ELF kernel and a plain text
 * file classify as non-UKI images and converge on the synthetic EOPNOTSUPP rejection. A
 * non-existent path is refused as well. */
TEST(link_refuses_invalid_kernels) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *bare_elf = NULL, *garbage = NULL;

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        ASSERT_EQ(mkdir_rel(sb.root, "fixtures"), 0);

        bare_elf = sandbox_path(&sb, "fixtures/bare.elf");
        ASSERT_NOT_NULL(bare_elf);
        ASSERT_OK(write_dummy_kernel(bare_elf, factory.e_machine));

        garbage = sandbox_path(&sb, "fixtures/not-a-kernel.efi");
        ASSERT_NOT_NULL(garbage);
        ASSERT_OK(write_string_file(garbage, "this is definitely not a kernel image\n",
                                    WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_TRUNCATE));

        args_save();

        _cleanup_free_ char *missing = NULL, *loader = NULL;

        ASSERT_ERROR(run_link_verb(bare_elf), EOPNOTSUPP);
        ASSERT_ERROR(run_link_verb(garbage), EOPNOTSUPP);

        missing = path_join(sb.root, "fixtures/missing.efi");
        ASSERT_NOT_NULL(missing);
        ASSERT_ERROR(run_link_verb(missing), ENOENT);

        /* None of the refusals materialized an entry. */
        loader = sandbox_path(&sb, "esp/loader");
        ASSERT_NOT_NULL(loader);
        ASSERT_FALSE(path_exists(loader));

        args_reset();
}

/* An extra whose name promises an addon (*.addon.efi) must pass addon validation; plain text does
 * not, and the whole link is refused. */
TEST(link_bad_addon_extra_refused) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *uki_path = NULL, *bad_addon = NULL;

        FACTORY_REQUIRED();

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        ASSERT_EQ(mkdir_rel(sb.root, "fixtures"), 0);

        uki_path = sandbox_path(&sb, "fixtures/bctl-uki.efi");
        bad_addon = sandbox_path(&sb, "fixtures/bad.addon.efi");
        ASSERT_NOT_NULL(uki_path);
        ASSERT_NOT_NULL(bad_addon);
        ASSERT_OK(factory_write_uki(uki_path));
        ASSERT_OK(write_string_file(bad_addon, "definitely not an addon UKI\n",
                                    WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_TRUNCATE));

        arg_extras = strv_new(bad_addon);
        ASSERT_NOT_NULL(arg_extras);
        args_save();

        ASSERT_ERROR(run_link_verb(uki_path), EBADMSG);

        args_reset();
}

/* A credential extra carries no structural contract: it is copied through into the token directory
 * and referenced by the entry file. */
TEST(link_credential_extra_follows_uki) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *entries = NULL, *conf_path = NULL, *text = NULL, *token = NULL;
        _cleanup_free_ char *uki_path = NULL, *cred = NULL;
        _cleanup_strv_free_ char **confs = NULL;

        FACTORY_REQUIRED();

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        ASSERT_EQ(mkdir_rel(sb.root, "fixtures"), 0);

        uki_path = sandbox_path(&sb, "fixtures/bctl-uki.efi");
        cred = sandbox_path(&sb, "fixtures/good.cred");
        ASSERT_NOT_NULL(uki_path);
        ASSERT_NOT_NULL(cred);
        ASSERT_OK(factory_write_uki(uki_path));
        ASSERT_OK(write_string_file(cred, "password=bctl-secret\n",
                                    WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_TRUNCATE));

        arg_extras = strv_new(cred);
        ASSERT_NOT_NULL(arg_extras);
        args_save();

        ASSERT_OK(run_link_verb(uki_path));

        entries = sandbox_path(&sb, "esp/loader/entries");
        ASSERT_NOT_NULL(entries);
        confs = entry_files(entries);
        ASSERT_NOT_NULL(confs);
        ASSERT_EQ(strv_length(confs), (size_t) 1);
        conf_path = path_join(entries, confs[0]);
        ASSERT_NOT_NULL(conf_path);
        ASSERT_OK(read_text_file(conf_path, &text));
        token = entry_token_of(text);
        ASSERT_NOT_NULL(token);

        /* entry_line() hands out a pointer into the file, so match the line by prefix. */
        ASSERT_TRUE(startswith(entry_line(text, "extra "), strjoina("extra /", token, "/good.cred")));
        assert_copies_match(&sb, token, "good.cred", "password=bctl-secret\n",
                            strlen("password=bctl-secret\n"));

        args_reset();
}

/* With --root= set, an explicit $BOOT path that escapes the root is refused: the path is chased
 * below the root, where an absolute foreign path cannot resolve (ENOENT, as in the installer's
 * equivalent check), and the link never reaches the point where it would write below a $BOOT
 * outside the sandbox. */
TEST(link_dollar_boot_outside_root_refused) {
        _cleanup_(sandbox_unlink) Sandbox sb = {}, other = {};
        _cleanup_free_ char *esp_main = NULL, *esp_outside = NULL;
        _cleanup_free_ char *uki_path = NULL, *outside = NULL;

        FACTORY_REQUIRED();

        args_reset();
        sandbox_init(&sb);
        sandbox_init(&other);

        uki_path = sandbox_path(&sb, "fixtures/bctl-uki.efi");
        ASSERT_NOT_NULL(uki_path);
        ASSERT_EQ(mkdir_rel(sb.root, "fixtures"), 0);
        ASSERT_OK(factory_write_uki(uki_path));

        outside = sandbox_path(&other, "esp");
        ASSERT_NOT_NULL(outside);
        ASSERT_EQ(strdup_to(&arg_root, sb.root), 0);
        ASSERT_EQ(strdup_to(&arg_esp_path, outside), 0);
        args_save();

        ASSERT_ERROR(run_link_verb(uki_path), ENOENT);

        /* ...and neither tree's ESP was touched. */
        esp_main = sandbox_path(&sb, "esp");
        esp_outside = sandbox_path(&other, "esp");
        ASSERT_NOT_NULL(esp_main);
        ASSERT_NOT_NULL(esp_outside);
        ASSERT_EQ(dir_is_empty(esp_main, /* ignore_hidden_or_backup= */ false), 1);
        ASSERT_EQ(dir_is_empty(esp_outside, /* ignore_hidden_or_backup= */ false), 1);

        args_reset();
}

/* link-auto discovers a staged kernel.efi (plus extras.d/ resources) below the system root and
 * links it; the title comes from the fabricated os-release PRETTY_NAME, the version line from its
 * VERSION_ID, and the discovered credential is copied along with the UKI. */
TEST(link_auto_discovers_staged_uki) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *entries = NULL, *conf_path = NULL, *text = NULL, *token = NULL;
        _cleanup_free_ char *expected = NULL;
        _cleanup_free_ char *kernel = NULL, *cred = NULL;
        _cleanup_strv_free_ char **confs = NULL;

        FACTORY_REQUIRED();

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        ASSERT_EQ(mkdir_rel(sb.root, "etc/systemd/uki/extras.d"), 0);

        kernel = sandbox_path(&sb, "etc/systemd/uki/kernel.efi");
        ASSERT_NOT_NULL(kernel);
        ASSERT_OK(factory_write_uki(kernel));
        cred = sandbox_path(&sb, "etc/systemd/uki/extras.d/probe.cred");
        ASSERT_NOT_NULL(cred);
        ASSERT_OK(write_string_file(cred, "password=bctl-secret\n",
                                    WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_TRUNCATE));

        args_save();

        ASSERT_OK(run_link_auto_verb());

        entries = sandbox_path(&sb, "esp/loader/entries");
        ASSERT_NOT_NULL(entries);
        confs = entry_files(entries);
        ASSERT_NOT_NULL(confs);
        ASSERT_EQ(strv_length(confs), (size_t) 1);
        conf_path = path_join(entries, confs[0]);
        ASSERT_NOT_NULL(conf_path);
        ASSERT_OK(read_text_file(conf_path, &text));
        token = entry_token_of(text);
        ASSERT_NOT_NULL(token);

        expected = asprintf_safe(
                        "title BCTL Test OS\n"
                        "uki /%s/kernel.efi\n"
                        "version 1.1.0\n"
                        "sort-key bctltest\n"
                        "machine-id 11112222333344445555666677778888\n"
                        "extra /%s/probe.cred\n",
                        token, token);
        ASSERT_NOT_NULL(expected);
        ASSERT_STREQ(text, expected);

        assert_copies_match(&sb, token, "kernel.efi", factory.buffer, factory.size);
        assert_copies_match(&sb, token, "probe.cred", "password=bctl-secret\n",
                            strlen("password=bctl-secret\n"));

        args_reset();
}

/* With no UKI staged anywhere, link-auto is a clean success that materializes nothing. */
TEST(link_auto_without_uki_is_noop) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *esp = NULL;

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        args_save();

        ASSERT_OK(run_link_auto_verb());

        esp = sandbox_path(&sb, "esp");
        ASSERT_NOT_NULL(esp);
        ASSERT_EQ(dir_is_empty(esp, /* ignore_hidden_or_backup= */ false), 1);

        args_reset();
}

DEFINE_TEST_MAIN(LOG_INFO);
