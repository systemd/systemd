/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Exercises the bootctl unlink, cleanup and the two kernel-inspection verbs (kernel-identify,
 * kernel-inspect) against a throwaway root/ESP tree under a temporary directory. Like
 * test-bootctl-link.c, the verbs address everything through --root=/--esp= option globals, so
 * $SYSTEMD_RELAX_ESP_CHECKS plus the sandboxed paths confine every file operation below the
 * temporary tree; none of the exercised code paths performs an EFI-variable access (under --root
 * the boot-config loader also skips the loader variables), so the tests never touch host mounts
 * or firmware. Boot entries are hand-crafted Type #1 configuration files with real backing files,
 * following the naming grammar of the link verb (<machine-id hex>-commit_N[.version].conf). The
 * kernel-identification tests additionally use the same run-time fabricated UKI as the link test
 * when the ukify tooling of this build tree is usable; without it those legs skip with a notice
 * while the rejection legs still run. */

#include <elf.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "alloc-util.h"
#include "bootctl-cleanup.h"
#include "bootctl-uki.h"
#include "bootctl-unlink.h"
#include "bootctl.h"
#include "fd-util.h"
#include "fileio.h"
#include "fs-util.h"
#include "log.h"
#include "mkdir.h"
#include "path-util.h"
#include "rm-rf.h"
#include "string-util.h"
#include "test-bootctl-support.h"
#include "tests.h"
#include "tmpfile-util.h"

/* -------------------------------------------------------------------- sandbox */

/* The fixed machine ID below the root: its 32-character hexadecimal form is the entry token of
 * the machine-id token scheme, which keeps both the entry names and the token directory
 * deterministic across all tests. */
#define SANDBOX_MACHINE_ID "11112222333344445555666677778888"

static void sandbox_init(Sandbox *sb) {
        _cleanup_free_ char *mid = NULL;

        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &sb->root));
        ASSERT_EQ(mkdir_rel(sb->root, "etc"), 0);
        ASSERT_EQ(mkdir_rel(sb->root, "esp"), 0);

        mid = path_join(sb->root, "etc/machine-id");
        ASSERT_NOT_NULL(mid);
        ASSERT_OK(write_string_file(mid, SANDBOX_MACHINE_ID "\n",
                                    WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_TRUNCATE));

        /* Relaxed ESP/XBOOTLDR verification for the whole process; the tests only ever touch
         * sandboxed paths, never host mounts or partitions. */
        ASSERT_EQ(setenv("SYSTEMD_RELAX_ESP_CHECKS", "1", /* overwrite= */ true), 0);
        ASSERT_EQ(setenv("SYSTEMD_RELAX_XBOOTLDR_CHECKS", "1", /* overwrite= */ true), 0);
}

/* ------------------------------------------------------------------- fixtures */

/* Creates a Type #1 entry configuration file below the sandboxed ESP. The entry id follows the
 * link verb's commit-file grammar (<token>-commit_N.conf); the optional extra_lines carry the
 * resource lines (uki/linux/initrd) pointing at real files the test places below the ESP. */
static int entry_conf_create(const Sandbox *sb, const char *id, const char *extra_lines) {
        _cleanup_free_ char *dir = NULL, *path = NULL, *contents = NULL;

        dir = sandbox_path(sb, "esp/loader/entries");
        ASSERT_NOT_NULL(dir);
        ASSERT_EQ(mkdir_p(dir, 0755), 0);

        path = path_join(dir, id);
        ASSERT_NOT_NULL(path);
        contents = asprintf_safe("title BCTL Test Entry\n"
                                 "version 1.0\n"
                                 "sort-key bctltest\n"
                                 "machine-id 11112222-3333-4444-5555-666677778888\n"
                                 "%s",
                                 empty_to_null(extra_lines));
        ASSERT_NOT_NULL(contents);

        return write_string_file(path, contents,
                                 WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_ATOMIC|WRITE_STRING_FILE_TRUNCATE);
}

static int fixture_file(const Sandbox *sb, const char *rel, const char *contents) {
        _cleanup_free_ char *p = NULL, *parent = NULL;

        p = sandbox_path(sb, rel);
        ASSERT_NOT_NULL(p);
        ASSERT_OK(path_extract_directory(p, &parent));
        ASSERT_EQ(mkdir_p(parent, 0755), 0);
        return write_string_file(p, contents,
                                 WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_ATOMIC|WRITE_STRING_FILE_TRUNCATE);
}

/* Seeds the target's /etc/os-release. The cleanup verb settles its entry token through
 * boot_entry_token_ensure(), which — with the machine-id global unset, exactly as the real
 * dispatch leaves it — falls back to the ID= field of the *target's* os-release below the root.
 * The entry token directories of the fixtures therefore sit below this ID. */
static int sandbox_seed_os_release(const Sandbox *sb) {
        return fixture_file(sb, "etc/os-release",
                            "NAME=bctltest\n"
                            "ID=bctltest\n"
                            "VERSION_ID=1.0\n");
}

/* -------------------------------------------------------------- verb drivers */

/* unlink takes the entry id positionally (may be omitted for the automatic-oldest mode).
 * cleanup takes no positional argument. */
static int run_unlink_verb(const char *id) {
        char *argv[] = { (char *) "unlink", (char *) id, NULL };

        args_restore(); /* every invocation starts from the test's pristine command line */
        return verb_unlink(id ? 2 : 1, argv, /* _data= */ 0, /* userdata= */ NULL);
}

static int run_cleanup_verb(void) {
        char *argv[] = { (char *) "cleanup", NULL };

        args_restore();
        return verb_cleanup(1, argv, /* _data= */ 0, /* userdata= */ NULL);
}

/* The kernel-inspection verbs print their verdict to stdout (puts) rather than returning it, so
 * the capture below redirects stdout to a file for the duration of the call. The FILE* stream is
 * line-buffered for pipes and fully buffered for regular files, hence the explicit fflush before
 * the restoration. */
typedef int (kernel_verb_fn_t)(const char *path);

/* The kernel-inspection verbs print their verdict to stdout (puts) rather than returning it, so
 * the capture below redirects stdout to a file for the duration of the call. The FILE* stream is
 * fully buffered for regular files, hence the explicit fflush before the restoration. */
static int run_kernel_verb_captured(kernel_verb_fn_t fn, const char *path, char **ret_output) {
        _cleanup_close_ int orig = -EBADF;
        _cleanup_close_ int sink = -EBADF;
        _cleanup_free_ char *sink_root = NULL, *sink_file = NULL, *contents = NULL;
        int r;

        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &sink_root));
        sink_file = path_join(sink_root, "out");
        ASSERT_NOT_NULL(sink_file);

        orig = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 0);
        ASSERT_GE(orig, 0);
        sink = xopenat_full(AT_FDCWD, sink_file, O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC, /* xopen_flags= */ 0, 0644);
        ASSERT_GE(sink, 0);
        ASSERT_EQ(dup2(sink, STDOUT_FILENO), STDOUT_FILENO);

        r = fn(path);

        fflush(stdout);
        ASSERT_EQ(dup2(orig, STDOUT_FILENO), STDOUT_FILENO);

        ASSERT_OK(read_full_file_full(AT_FDCWD, sink_file, /* offset= */ 0, /* size= */ (size_t) -1,
                                      /* flags= */ 0, /* bind_name= */ NULL, &contents, /* ret_size= */ NULL));
        ASSERT_EQ(rm_rf(sink_root, REMOVE_PHYSICAL|REMOVE_ROOT), 0);
        *ret_output = TAKE_PTR(contents);
        return r;
}

static int kernel_identify_argv(const char *path) {
        char *argv[] = { (char *) "kernel-identify", (char *) path, NULL };
        return verb_kernel_identify(2, argv, /* _data= */ 0, /* userdata= */ NULL);
}

static int kernel_inspect_argv(const char *path) {
        char *argv[] = { (char *) "kernel-inspect", (char *) path, NULL };
        return verb_kernel_inspect(2, argv, /* _data= */ 0, /* userdata= */ NULL);
}

/* ------------------------------------------------------------------------ tests */

/* Full happy path: a hand-crafted Type #1 entry whose uki/linux/initrd lines point at real files
 * below the sandboxed ESP is unlinked by explicit id. The configuration file and every referenced
 * resource disappear, and the emptied token directory is pruned. */
TEST(unlink_removes_single_entry) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *conf = NULL, *uki = NULL, *klng = NULL, *inrd = NULL, *tokdir = NULL;
        const char *id = "11112222333344445555666677778888-commit_1.conf";
        int r;

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        args_save();

        ASSERT_EQ(fixture_file(&sb, "esp/11112222333344445555666677778888/a-uki.efi", "UKI"), 0);
        ASSERT_EQ(fixture_file(&sb, "esp/a-linux", "KERNEL"), 0);
        ASSERT_EQ(fixture_file(&sb, "esp/a-initrd", "INITRD"), 0);
        ASSERT_EQ(entry_conf_create(&sb, id,
                                    "uki /11112222333344445555666677778888/a-uki.efi\n"
                                    "linux /a-linux\n"
                                    "initrd /a-initrd\n"),
                  0);

        conf = sandbox_path(&sb, strjoina("esp/loader/entries/", id));
        uki = sandbox_path(&sb, "esp/11112222333344445555666677778888/a-uki.efi");
        klng = sandbox_path(&sb, "esp/a-linux");
        inrd = sandbox_path(&sb, "esp/a-initrd");
        tokdir = sandbox_path(&sb, "esp/11112222333344445555666677778888");
        ASSERT_NOT_NULL(conf);

        ASSERT_TRUE(path_exists(conf));

        r = run_unlink_verb(id);
        ASSERT_OK(r);

        ASSERT_FALSE(path_exists(conf));
        ASSERT_FALSE(path_exists(uki));
        ASSERT_FALSE(path_exists(klng));
        ASSERT_FALSE(path_exists(inrd));
        /* the emptied token directory is removed together with the last file inside it */
        ASSERT_FALSE(path_exists(tokdir));
}

/* Reference counting: a resource file claimed by two entries must survive the unlink of one of
 * them and only disappear once the last claimant is gone. */
TEST(unlink_shared_resource_survives_last_claimant) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *conf_a = NULL, *conf_b = NULL, *shared = NULL;
        const char *id_a = "11112222333344445555666677778888-commit_1.conf";
        const char *id_b = "11112222333344445555666677778888-commit_2.conf";
        int r;

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        args_save();

        ASSERT_EQ(fixture_file(&sb, "esp/11112222333344445555666677778888/shared.efi", "SHARED"), 0);
        ASSERT_EQ(fixture_file(&sb, "esp/a-linux", "KA"), 0);
        ASSERT_EQ(fixture_file(&sb, "esp/b-linux", "KB"), 0);
        ASSERT_EQ(entry_conf_create(&sb, id_a,
                                    "uki /11112222333344445555666677778888/shared.efi\n"
                                    "linux /a-linux\n"),
                  0);
        ASSERT_EQ(entry_conf_create(&sb, id_b,
                                    "uki /11112222333344445555666677778888/shared.efi\n"
                                    "linux /b-linux\n"),
                  0);

        conf_a = sandbox_path(&sb, strjoina("esp/loader/entries/", id_a));
        conf_b = sandbox_path(&sb, strjoina("esp/loader/entries/", id_b));
        shared = sandbox_path(&sb, "esp/11112222333344445555666677778888/shared.efi");
        ASSERT_NOT_NULL(shared);

        r = run_unlink_verb(id_a);
        ASSERT_OK(r);
        ASSERT_FALSE(path_exists(conf_a));
        ASSERT_TRUE(path_exists(conf_b));
        ASSERT_TRUE(path_exists(shared));      /* still claimed by B */

        r = run_unlink_verb(id_b);
        ASSERT_OK(r);
        ASSERT_FALSE(path_exists(conf_b));
        ASSERT_FALSE(path_exists(shared));     /* last claimant gone */
}

/* --dry-run: the verb must not remove a single byte. */
TEST(unlink_dry_run_preserves_tree) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *conf = NULL, *uki = NULL;
        const char *id = "11112222333344445555666677778888-commit_1.conf";
        int r;

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        arg_dry_run = true;
        args_save();

        ASSERT_EQ(fixture_file(&sb, "esp/11112222333344445555666677778888/a-uki.efi", "UKI"), 0);
        ASSERT_EQ(entry_conf_create(&sb, id,
                                    "uki /11112222333344445555666677778888/a-uki.efi\n"),
                  0);

        conf = sandbox_path(&sb, strjoina("esp/loader/entries/", id));
        uki = sandbox_path(&sb, "esp/11112222333344445555666677778888/a-uki.efi");
        ASSERT_NOT_NULL(conf);

        r = run_unlink_verb(id);
        ASSERT_OK(r);

        ASSERT_TRUE(path_exists(conf));
        ASSERT_TRUE(path_exists(uki));
}

/* Automatic mode (the --oldest= flag without an id): the verb determines the oldest commit of
 * the machine's entry token from the committed entries and removes exactly that one. */
TEST(unlink_automatic_mode_drops_oldest_commit) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *conf_1 = NULL, *conf_2 = NULL, *conf_3 = NULL, *uki_1 = NULL;
        int r;

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        arg_oldest = true;
        args_save();

        ASSERT_EQ(fixture_file(&sb, "esp/11112222333344445555666677778888/c1.efi", "C1"), 0);
        ASSERT_EQ(fixture_file(&sb, "esp/11112222333344445555666677778888/c2.efi", "C2"), 0);
        ASSERT_EQ(fixture_file(&sb, "esp/11112222333344445555666677778888/c3.efi", "C3"), 0);
        ASSERT_EQ(entry_conf_create(&sb, "11112222333344445555666677778888-commit_1.conf",
                                    "uki /11112222333344445555666677778888/c1.efi\n"), 0);
        ASSERT_EQ(entry_conf_create(&sb, "11112222333344445555666677778888-commit_2.conf",
                                    "uki /11112222333344445555666677778888/c2.efi\n"), 0);
        ASSERT_EQ(entry_conf_create(&sb, "11112222333344445555666677778888-commit_3.conf",
                                    "uki /11112222333344445555666677778888/c3.efi\n"), 0);

        conf_1 = sandbox_path(&sb, "esp/loader/entries/11112222333344445555666677778888-commit_1.conf");
        conf_2 = sandbox_path(&sb, "esp/loader/entries/11112222333344445555666677778888-commit_2.conf");
        conf_3 = sandbox_path(&sb, "esp/loader/entries/11112222333344445555666677778888-commit_3.conf");
        uki_1 = sandbox_path(&sb, "esp/11112222333344445555666677778888/c1.efi");
        ASSERT_NOT_NULL(conf_1);

        r = run_unlink_verb(/* id= */ NULL);
        ASSERT_OK(r);

        ASSERT_FALSE(path_exists(conf_1));   /* the oldest commit is dropped */
        ASSERT_FALSE(path_exists(uki_1));
        ASSERT_TRUE(path_exists(conf_2));    /* younger commits survive */
        ASSERT_TRUE(path_exists(conf_3));
}

/* An id that matches no committed entry is a silent no-op (the verb reports nothing to remove
 * and leaves the tree untouched). */
TEST(unlink_unknown_id_is_noop) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *conf = NULL, *uki = NULL;
        const char *id = "11112222333344445555666677778888-commit_1.conf";
        int r;

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        args_save();

        ASSERT_EQ(fixture_file(&sb, "esp/11112222333344445555666677778888/a-uki.efi", "UKI"), 0);
        ASSERT_EQ(entry_conf_create(&sb, id,
                                    "uki /11112222333344445555666677778888/a-uki.efi\n"),
                  0);

        conf = sandbox_path(&sb, strjoina("esp/loader/entries/", id));
        uki = sandbox_path(&sb, "esp/11112222333344445555666677778888/a-uki.efi");
        ASSERT_NOT_NULL(conf);

        r = run_unlink_verb("some-other-token-commit_1.conf");
        ASSERT_OK(r);

        ASSERT_TRUE(path_exists(conf));
        ASSERT_TRUE(path_exists(uki));
}

/* Selection grammar: without both an entry id and the --oldest= flag (or with both), the verb
 * refuses before touching anything. Pinned: a bare invocation fails with EINVAL, the tree stays
 * intact. */
TEST(unlink_without_selection_refused) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *conf = NULL;
        const char *id = "11112222333344445555666677778888-commit_1.conf";
        int r;

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        args_save();

        ASSERT_EQ(fixture_file(&sb, "esp/11112222333344445555666677778888/a-uki.efi", "UKI"), 0);
        ASSERT_EQ(entry_conf_create(&sb, id,
                                    "uki /11112222333344445555666677778888/a-uki.efi\n"),
                  0);

        conf = sandbox_path(&sb, strjoina("esp/loader/entries/", id));
        ASSERT_NOT_NULL(conf);

        r = run_unlink_verb(/* id= */ NULL);
        ASSERT_EQ(r, -EINVAL);

        ASSERT_TRUE(path_exists(conf));
}

/* cleanup: files below the entry-token directory that no committed entry references are orphans
 * and are removed; files a committed entry references survive. Note the token divergence from
 * the unlink tests: the cleanup verb settles its token through settle_entry_token(), and the
 * live dispatch never sets the machine-id global, so the token is the target's os-release ID=
 * (here "bctltest"), not the machine-id hex. */
TEST(cleanup_removes_orphans_only) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *kept = NULL, *orphan = NULL, *lonely_dir = NULL;
        int r;

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        args_save();

        ASSERT_EQ(sandbox_seed_os_release(&sb), 0);
        ASSERT_EQ(fixture_file(&sb, "esp/bctltest/kept.efi", "KEPT"), 0);
        ASSERT_EQ(fixture_file(&sb, "esp/bctltest/orphan.efi", "ORPHAN"), 0);
        ASSERT_EQ(fixture_file(&sb, "esp/bctltest/subdir/lonely.blob", "LONE"), 0);
        ASSERT_EQ(entry_conf_create(&sb, "11112222333344445555666677778888-commit_1.conf",
                                    "uki /bctltest/kept.efi\n"),
                  0);

        kept = sandbox_path(&sb, "esp/bctltest/kept.efi");
        orphan = sandbox_path(&sb, "esp/bctltest/orphan.efi");
        lonely_dir = sandbox_path(&sb, "esp/bctltest/subdir");
        ASSERT_NOT_NULL(kept);

        r = run_cleanup_verb();
        ASSERT_OK(r);

        ASSERT_TRUE(path_exists(kept));
        ASSERT_FALSE(path_exists(orphan));
        /* files in subdirectories are visited too; the verb removes files only — an emptied
         * subdirectory is left behind (unlinkat on a directory fails with EISDIR and is
         * deliberately ignored by the walker) */
        _cleanup_free_ char *lonely_blob = sandbox_path(&sb, "esp/bctltest/subdir/lonely.blob");
        ASSERT_NOT_NULL(lonely_blob);
        ASSERT_FALSE(path_exists(lonely_blob));
        ASSERT_TRUE(path_exists(lonely_dir));
}

/* cleanup --dry-run: every orphan must still be in place afterwards. */
TEST(cleanup_dry_run_preserves_orphans) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *orphan = NULL;
        int r;

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        arg_dry_run = true;
        args_save();

        ASSERT_EQ(sandbox_seed_os_release(&sb), 0);
        ASSERT_EQ(fixture_file(&sb, "esp/bctltest/orphan.efi", "ORPHAN"), 0);
        ASSERT_EQ(entry_conf_create(&sb, "11112222333344445555666677778888-commit_1.conf",
                                    "uki /bctltest/referenced.efi\n"),
                  0);

        orphan = sandbox_path(&sb, "esp/bctltest/orphan.efi");
        ASSERT_NOT_NULL(orphan);

        r = run_cleanup_verb();
        ASSERT_OK(r);

        ASSERT_TRUE(path_exists(orphan));
}

/* kernel-identify/kernel-inspect: the classification is a read-only property of the inspected
 * file. The taxonomy of this tree is PE-centric (uki/addon/pe/unknown): garbage data, a plain
 * ELF kernel image, and input larger than PE_IMAGE_SIZE_MAX all classify as "unknown" — the PE
 * parser rejects non-PE input and the oversized-input guard refuses before any parsing. A
 * unified kernel image (fabricated by the ukify tooling of this build tree) classifies as "uki"
 * with the fabricated uname/cmdline/os-release data extracted by kernel-inspect. */
TEST(kernel_identify_classifies_images) {
        _cleanup_free_ char *garbage = NULL, *elf = NULL, *huge = NULL, *uki = NULL, *out = NULL;
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        int r;

        args_reset();
        sandbox_init(&sb);
        args_save(); /* the kernel verbs take absolute paths; no ESP involvement */

        ASSERT_EQ(fixture_file(&sb, "probe-garbage.bin", "THIS IS DEFINITELY NOT A KERNEL IMAGE\n"), 0);
        garbage = sandbox_path(&sb, "probe-garbage.bin");
        ASSERT_NOT_NULL(garbage);

        elf = sandbox_path(&sb, "probe-kernel.elf");
        ASSERT_NOT_NULL(elf);
        ASSERT_EQ(write_dummy_kernel(elf, EM_X86_64), 0);

        huge = sandbox_path(&sb, "probe-huge.bin");
        ASSERT_NOT_NULL(huge);
        ASSERT_EQ(fixture_file(&sb, "probe-huge.bin", ""), 0);
        /* sparse: nothing is actually allocated; only the apparent size matters for the guard */
        ASSERT_EQ(truncate(huge, (off_t) UINT32_MAX + 1), 0);

        r = run_kernel_verb_captured(kernel_identify_argv, garbage, &out);
        ASSERT_OK(r);
        ASSERT_STREQ(out, "unknown\n");
        out = mfree(out);

        r = run_kernel_verb_captured(kernel_identify_argv, elf, &out);
        ASSERT_OK(r);
        /* a valid *ELF* image still classifies as unknown: the classifier is PE-centric and there
         * is no ELF type in this taxonomy (the PE header parse rejects the ELF magic) */
        ASSERT_STREQ(out, "unknown\n");
        out = mfree(out);

        r = run_kernel_verb_captured(kernel_identify_argv, huge, &out);
        ASSERT_OK(r);
        ASSERT_STREQ(out, "unknown\n");
        out = mfree(out);

        {
                _cleanup_free_ char *missing = sandbox_path(&sb, "probe-missing.bin");
                ASSERT_NOT_NULL(missing);
                r = run_kernel_verb_captured(kernel_identify_argv, missing, &out);
                ASSERT_LT(r, 0); /* a missing input file is a hard error, not a classification */
                out = mfree(out);
        }

        uki = sandbox_path(&sb, "probe-uki.efi");
        ASSERT_NOT_NULL(uki);
        if (factory_ensure() < 0) {
                log_notice("Skipping the UKI leg of %s(): the ukify toolchain of this build tree is not usable.",
                           __func__);
                return;
        }
        ASSERT_EQ(factory_write_uki(uki), 0);

        r = run_kernel_verb_captured(kernel_identify_argv, uki, &out);
        ASSERT_OK(r);
        ASSERT_STREQ(out, "uki\n");
        out = mfree(out);

        r = run_kernel_verb_captured(kernel_inspect_argv, uki, &out);
        ASSERT_OK(r);
        /* the fabricated UKI carries the uname/cmdline/os-release data of the factory invocation;
         * the detail lines are indented by the verb */
        ASSERT_NOT_NULL(entry_line(out, "Kernel Type: uki"));
        ASSERT_NOT_NULL(entry_line(out, "    Cmdline: console=ttyS0 console=tty1"));
        ASSERT_NOT_NULL(entry_line(out, "    Version: 6.6.6-bctl"));
        ASSERT_NOT_NULL(entry_line(out, "         OS: BCTL Test OS"));
        out = mfree(out);
}

DEFINE_TEST_MAIN(LOG_INFO);
