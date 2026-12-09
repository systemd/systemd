/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Exercises the bootctl install/update/remove/is-installed verbs against a throwaway root/ESP tree
 * under a temporary directory: no UEFI, no root privileges, no block devices. The ESP verification
 * checks (FAT filesystem type, partition device) are relaxed via $SYSTEMD_RELAX_ESP_CHECKS, the
 * documented switch for exactly this scenario (see bootctl(1)). With --root= set, the EFI variable
 * phase is never entered (empty_or_root()), so the tests never touch host firmware. */

#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include "bootctl.h"
#include "bootctl-install.h"
#include "efivars.h"
#include "errno-util.h"
#include "fileio.h"
#include "log.h"
#include "path-util.h"
#include "rm-rf.h"
#include "stat-util.h"
#include "string-util.h"
#include "test-bootctl-support.h"
#include "tests.h"
#include "tmpfile-util.h"

static const char* const loader_arches[] = { "x64", "ia32", "aa64" };

static void sandbox_init(Sandbox *sb) {
        _cleanup_free_ char *bootlib = NULL, *mid = NULL;

        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &sb->root));
        ASSERT_EQ(mkdir_rel(sb->root, "etc"), 0);
        ASSERT_EQ(mkdir_rel(sb->root, "esp"), 0);
        ASSERT_EQ(mkdir_rel(sb->root, "usr/lib/systemd/boot/efi"), 0);

        /* A fixed machine ID below the root keeps the derived entry token deterministic. */
        mid = path_join(sb->root, "etc/machine-id");
        ASSERT_NOT_NULL(mid);
        ASSERT_OK(write_string_file(mid, "11112222333344445555666677778888\n", WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_TRUNCATE));

        bootlib = path_join(sb->root, "usr/lib/systemd/boot/efi");
        ASSERT_NOT_NULL(bootlib);
        /* Flat naming, as in a packaged system: /usr/lib/systemd/boot/efi/systemd-boot<arch>.efi. */
        for (size_t j = 0; j < ELEMENTSOF(loader_arches); j++) {
                _cleanup_free_ char *fn = NULL;

                fn = path_join(bootlib, strjoina("systemd-boot", loader_arches[j], ".efi"));
                ASSERT_NOT_NULL(fn);
                ASSERT_OK(write_string_file(fn, strjoina("FAKELOADER-", loader_arches[j], "\n"),
                                            WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_TRUNCATE));
        }

        /* Relaxed ESP/XBOOTLDR verification for the whole process; the tests only ever touch
         * sandboxed paths, never host mounts or partitions. */
        ASSERT_EQ(setenv("SYSTEMD_RELAX_ESP_CHECKS", "1", /* overwrite= */ true), 0);
        ASSERT_EQ(setenv("SYSTEMD_RELAX_XBOOTLDR_CHECKS", "1", /* overwrite= */ true), 0);
}

TEST(install_roundtrip) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *p = NULL, *expected = NULL, *actual = NULL;

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        arg_arch_all = true;
        args_save();

        /* Before install: nothing installed. */
        ASSERT_EQ(run_verb(verb_is_installed, "is-installed"), EXIT_FAILURE);

        ASSERT_OK(run_verb(verb_install, "install"));

        /* The loader binaries are present in vendor and fallback location, byte identical to the
         * source below the root. */
        p = sandbox_path(&sb, "esp/EFI/systemd/systemd-bootx64.efi");
        ASSERT_NOT_NULL(p);
        ASSERT_TRUE(path_exists(p));
        p = mfree(p);

        p = sandbox_path(&sb, "esp/EFI/BOOT/BOOTX64.EFI");
        ASSERT_NOT_NULL(p);
        ASSERT_TRUE(path_exists(p));
        p = mfree(p);

        p = sandbox_path(&sb, "esp/EFI/systemd/systemd-bootx64.efi");
        ASSERT_NOT_NULL(p);
        ASSERT_OK(read_text_file(p, &expected));
        p = mfree(p);
        ASSERT_STREQ(expected, "FAKELOADER-x64\n");

        p = sandbox_path(&sb, "esp/EFI/BOOT/BOOTX64.EFI");
        ASSERT_NOT_NULL(p);
        ASSERT_OK(read_text_file(p, &actual));
        p = mfree(p);
        ASSERT_STREQ(actual, "FAKELOADER-x64\n");

        /* loader.conf is created with the fixed template; no "default" line, as entry directories
         * are disabled by default (arg_make_entry_directory == false). */
        p = sandbox_path(&sb, "esp/loader/loader.conf");
        ASSERT_NOT_NULL(p);
        actual = mfree(actual);
        ASSERT_OK(read_text_file(p, &actual));
        p = mfree(p);
        ASSERT_STREQ(actual, "#timeout 3\n#console-mode keep\n");

        /* The entry specification is announced via entries.srel, and the entries dir exists. */
        p = sandbox_path(&sb, "esp/loader/entries.srel");
        ASSERT_NOT_NULL(p);
        actual = mfree(actual);
        ASSERT_OK(read_text_file(p, &actual));
        p = mfree(p);
        ASSERT_STREQ(actual, "type1\n");

        p = sandbox_path(&sb, "esp/loader/entries");
        ASSERT_NOT_NULL(p);
        ASSERT_TRUE(path_exists(p));
        p = mfree(p);

        /* Now installed. */
        ASSERT_EQ(run_verb(verb_is_installed, "is-installed"), EXIT_SUCCESS);

        args_reset();
}

TEST(install_does_not_rewrite_existing_loader_conf) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *conf = NULL, *actual = NULL;

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        arg_arch_all = true;
        args_save();

        /* Pre-seed a customized loader.conf; the installer must leave it alone. */
        conf = sandbox_path(&sb, "esp/loader/loader.conf");
        ASSERT_NOT_NULL(conf);
        ASSERT_EQ(mkdir_rel(sb.root, "esp/loader"), 0);
        ASSERT_OK(write_string_file(conf, "default my-custom\n", WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_TRUNCATE));

        ASSERT_OK(run_verb(verb_install, "install"));

        ASSERT_OK(read_text_file(conf, &actual));
        ASSERT_STREQ(actual, "default my-custom\n");

        args_reset();
}

TEST(update_without_installation_is_noop) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *esp = NULL;

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        arg_arch_all = true;
        args_save();

        /* Updating when sd-boot is not installed is a clean no-op, not an error. */
        ASSERT_EQ(run_verb(verb_install, "update"), 0);

        /* The ESP must still be empty (no directories materialized). */
        esp = sandbox_path(&sb, "esp");
        ASSERT_NOT_NULL(esp);
        ASSERT_EQ(dir_is_empty(esp, /* ignore_hidden_or_backup= */ false), 1);

        args_reset();
}

/* The fixture loaders are plain text files carrying no PE version information, so the version
 * check gating an in-place binary replacement refuses to update (-ESRCH). The installation state
 * and the customized loader.conf must survive the refusal. */
TEST(update_versionless_loader_refused) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *conf = NULL, *bin = NULL, *actual = NULL;

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        arg_arch_all = true;
        args_save();

        ASSERT_OK(run_verb(verb_install, "install"));

        conf = sandbox_path(&sb, "esp/loader/loader.conf");
        ASSERT_NOT_NULL(conf);
        ASSERT_OK(write_string_file(conf, "default my-custom\n", WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_TRUNCATE));

        ASSERT_ERROR(run_verb(verb_install, "update"), ESRCH);

        /* Neither the customized configuration nor the installed binaries are disturbed by the
         * refused update. */
        ASSERT_OK(read_text_file(conf, &actual));
        ASSERT_STREQ(actual, "default my-custom\n");

        bin = sandbox_path(&sb, "esp/EFI/systemd/systemd-bootx64.efi");
        ASSERT_NOT_NULL(bin);
        ASSERT_TRUE(path_exists(bin));

        args_reset();
}

TEST(remove_flow) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *p = NULL;

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        arg_arch_all = true;
        args_save();

        ASSERT_OK(run_verb(verb_install, "install"));
        ASSERT_EQ(run_verb(verb_is_installed, "is-installed"), EXIT_SUCCESS);

        ASSERT_OK(run_verb(verb_remove, "remove"));

        /* The loader bookkeeping is gone... */
        p = sandbox_path(&sb, "esp/loader");
        ASSERT_NOT_NULL(p);
        ASSERT_FALSE(path_exists(p));
        p = mfree(p);

        /* ...as are the vendor binaries... */
        p = sandbox_path(&sb, "esp/EFI/systemd");
        ASSERT_NOT_NULL(p);
        ASSERT_FALSE(path_exists(p));
        p = mfree(p);

        /* ...while the fallback binaries of other loaders are deliberately kept. */
        p = sandbox_path(&sb, "esp/EFI/BOOT/BOOTX64.EFI");
        ASSERT_NOT_NULL(p);
        ASSERT_TRUE(path_exists(p));
        p = mfree(p);

        /* And the install state reports "not installed". */
        ASSERT_EQ(run_verb(verb_is_installed, "is-installed"), EXIT_FAILURE);

        args_reset();
}

TEST(esp_outside_root_rejected) {
        _cleanup_(sandbox_unlink) Sandbox sb = {}, other = {};
        _cleanup_free_ char *outside = NULL;

        args_reset();
        sandbox_init(&sb);
        sandbox_init(&other);

        ASSERT_EQ(strdup_to(&arg_root, sb.root), 0);
        /* An absolute path outside of --root= is chased relative to the root, where it does not
         * exist, and the installation is refused. */
        outside = path_join(other.root, "esp");
        ASSERT_NOT_NULL(outside);
        ASSERT_EQ(strdup_to(&arg_esp_path, outside), 0);
        arg_arch_all = true;
        args_save();

        ASSERT_ERROR(run_verb(verb_install, "install"), ENOENT);

        args_reset();
}

/* With the relaxed ESP checks in force, a merely missing explicit ESP path is not refused: the
 * installer creates the tree it needs. An ESP path occupied by a regular file, on the other hand,
 * cannot be turned into a directory, and the installation fails (ENOTDIR) when it tries to create
 * its subdirectories. */
TEST(esp_path_occupied_by_file_rejected) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *esp = NULL;

        args_reset();
        sandbox_init(&sb);
        esp = path_join(sb.root, "esp");
        ASSERT_NOT_NULL(esp);
        ASSERT_EQ(rm_rf(esp, REMOVE_PHYSICAL|REMOVE_ROOT), 0);
        ASSERT_OK(write_string_file(esp, "not a directory\n", WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_TRUNCATE));

        args_use_sandbox(&sb);
        arg_arch_all = true;
        args_save();

        ASSERT_ERROR(run_verb(verb_install, "install"), ENOTDIR);

        args_reset();
}

TEST(missing_root_rejected) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};

        args_reset();
        sandbox_init(&sb);

        ASSERT_EQ(strdup_to(&arg_root, "/nonexistent-bctl-root"), 0);
        ASSERT_EQ(strdup_to(&arg_esp_path, "esp"), 0);
        arg_arch_all = true;
        args_save();

        ASSERT_ERROR(run_verb(verb_install, "install"), ENOENT);

        args_reset();
}

/* Install without --root=: the ESP is addressed by an absolute path and the system root is the host
 * root, so the EFI variable phase is entered (empty_or_root() is true). Whether it fails or succeeds
 * depends on the execution environment, and each outcome is asserted explicitly:
 *   - writable variables : only possible with elevated privileges on UEFI hardware; the test refuses
 *                          to run there, as it would write Boot options into the host firmware.
 *   - denied (EACCES)    : UEFI system without write access (the usual dev/CI situation); the file
 *                          system phase has completed when the variable write fails.
 *   - no EFI variables   : BIOS system or container; the variable phase is skipped and the
 *                          installation fully succeeds. */
TEST(install_without_root_variables_phase) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *esp_abs = NULL, *conf = NULL;
        uint8_t probe = 1;
        int pr;

        args_reset();
        sandbox_init(&sb);
        /* No --root=: live-style addressing. Both the ESP and $BOOT are pinned to the sandboxed
         * mount point (the same path, so $BOOT collapses onto the ESP), keeping the whole file
         * system phase inside the sandbox; only the EFI variable phase touches the real system. */
        esp_abs = sandbox_path(&sb, "esp");
        ASSERT_NOT_NULL(esp_abs);
        ASSERT_EQ(strdup_to(&arg_esp_path, esp_abs), 0);
        ASSERT_EQ(strdup_to(&arg_xbootldr_path, esp_abs), 0);
        arg_arch_all = true;
        args_save();

        pr = efi_set_variable("BctlNvramProbe", &probe, sizeof probe);
        if (pr >= 0) {
                /* Writable variables: refuse to touch the host firmware. */
                ASSERT_EQ(efi_set_variable("BctlNvramProbe", /* value= */ NULL, /* size= */ 0), 0);
                log_notice("EFI variables are writable; skipping install_without_root_variables_phase to avoid touching host NVRAM.");
                goto finish;
        }

        conf = sandbox_path(&sb, "esp/loader/loader.conf");
        ASSERT_NOT_NULL(conf);

        if (ERRNO_IS_PRIVILEGE(pr)) {
                ASSERT_ERROR(run_verb(verb_install, "install"), EACCES);
                /* The file system phase ran to completion before the variable write failed. */
                ASSERT_TRUE(path_exists(conf));
        } else {
                /* No EFI variables (BIOS or container): the variable phase is skipped. With no
                 * --root= the loader binaries are sourced from the host, which a container may
                 * lack; bootctl must then report ENOENT instead of half-installing. */
                int r = run_verb(verb_install, "install");
                if (r == -ENOENT)
                        ASSERT_FALSE(path_exists(conf));
                else {
                        ASSERT_EQ(r, 0);
                        ASSERT_TRUE(path_exists(conf));
                }
        }

finish:
        args_reset();
}

TEST(is_installed_graceful_no_esp) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *esp = NULL;

        args_reset();
        sandbox_init(&sb);
        ASSERT_OK(strdup_to(&arg_root, sb.root));
        /* No explicit --esp=: nothing discoverable remains below the root once the seeded one is
         * gone. */
        esp = sandbox_path(&sb, "esp");
        ASSERT_NOT_NULL(esp);
        ASSERT_OK(rmdir(esp));

        test_graceful_mode = ARG_GRACEFUL_FORCE;
        args_save();

        /* The missing ESP is not an error: the verb settles on "not installed". */
        ASSERT_EQ(run_verb(verb_is_installed, "is-installed"), EXIT_FAILURE);

        test_graceful_mode = ARG_GRACEFUL_NO;
        args_reset();
}

TEST(is_installed_probe_refused) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *boot = NULL;

        NON_ROOT_REQUIRED();

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        arg_arch_all = true;
        args_save();

        ASSERT_OK(run_verb(verb_install, "install"));
        ASSERT_EQ(run_verb(verb_is_installed, "is-installed"), EXIT_SUCCESS);

        /* Strip the search permission from $BOOT: the context still opens the directory itself,
         * but the probe walking into it must fail with EACCES, which the verb returns as-is. */
        boot = sandbox_path(&sb, "esp");
        ASSERT_NOT_NULL(boot);
        ASSERT_OK(chmod(boot, 0444));
        ASSERT_ERROR(run_verb(verb_is_installed, "is-installed"), EACCES);
        ASSERT_OK(chmod(boot, 0755));

        args_reset();
}

TEST(is_installed_missing_root_rejected) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};

        args_reset();
        sandbox_init(&sb);

        ASSERT_EQ(strdup_to(&arg_root, "/nonexistent-bctl-root"), 0);
        ASSERT_EQ(strdup_to(&arg_esp_path, "esp"), 0);
        arg_arch_all = true;
        args_save();

        /* The context-setup failure passes through as-is, like in missing_root_rejected, but via
         * the is-installed frame. */
        ASSERT_ERROR(run_verb(verb_is_installed, "is-installed"), ENOENT);

        args_reset();
}

DEFINE_TEST_MAIN(LOG_INFO);
