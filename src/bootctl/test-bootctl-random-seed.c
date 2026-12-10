/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Exercises bootctl random-seed against a throwaway ESP tree under a temporary directory: no UEFI,
 * no block devices. The ESP verification checks (FAT filesystem type, partition device) are
 * relaxed via $SYSTEMD_RELAX_ESP_CHECKS, the documented switch for exactly this scenario (see
 * bootctl(1)). Most tests run with --root= set, which keeps the EFI variable phase of
 * install_random_seed() away from the host. The exception (random_seed_system_token_host_variance)
 * probes the host's variable backing first and only ever exercises the read or refused-write sides
 * of the token phase; on machines with writable variables it skips, as it would initialise
 * firmware state. */

#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include "bootctl.h"
#include "bootctl-random-seed.h"
#include "bootctl-util.h"
#include "efivars.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "fs-util.h"
#include "io-util.h"
#include "log.h"
#include "mkdir.h"
#include "path-util.h"
#include "random-util.h"
#include "string-util.h"
#include "test-bootctl-support.h"
#include "tests.h"
#include "tmpfile-util.h"

static int sandbox_init(Sandbox *sb) {
        _cleanup_free_ char *esp = NULL;

        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &sb->root));
        esp = path_join(sb->root, "esp");
        ASSERT_NOT_NULL(esp);
        ASSERT_EQ(mkdir_p(esp, 0755), 0);

        /* Relaxed ESP/XBOOTLDR verification for the whole process; the tests only ever touch
         * sandboxed paths, never host mounts or partitions. */
        ASSERT_EQ(setenv("SYSTEMD_RELAX_ESP_CHECKS", "1", /* overwrite= */ true), 0);
        ASSERT_EQ(setenv("SYSTEMD_RELAX_XBOOTLDR_CHECKS", "1", /* overwrite= */ true), 0);
        return 0;
}

static void read_seed(const char *path, uint8_t buf[static RANDOM_EFI_SEED_SIZE]) {
        _cleanup_close_ int fd = xopenat(AT_FDCWD, path, O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
        ssize_t n;

        ASSERT_GE(fd, 0);
        n = read(fd, buf, RANDOM_EFI_SEED_SIZE);
        ASSERT_EQ(n, (ssize_t) RANDOM_EFI_SEED_SIZE);
}

TEST(random_seed_missing_root_rejected) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};

        args_reset();
        ASSERT_OK(sandbox_init(&sb));
        ASSERT_EQ(strdup_to(&arg_root, "/nonexistent-bctl-rs-root"), 0);
        ASSERT_EQ(strdup_to(&arg_esp_path, "esp"), 0);
        args_save();

        ASSERT_ERROR(run_verb(verb_random_seed, "random-seed"), ENOENT);

        args_reset();
}

TEST(random_seed_no_esp_rejected) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *esp = NULL;

        args_reset();
        ASSERT_OK(sandbox_init(&sb));
        ASSERT_EQ(strdup_to(&arg_root, sb.root), 0);
        args_save();

        /* No --esp-path=: nothing discoverable remains below the root once the seeded one is gone,
         * and a missing ESP is a hard error without graceful mode. */
        esp = sandbox_path(&sb, "esp");
        ASSERT_NOT_NULL(esp);
        ASSERT_OK(rmdir(esp));

        ASSERT_ERROR(run_verb(verb_random_seed, "random-seed"), ENOKEY);

        args_reset();
}

TEST(random_seed_no_esp_graceful) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *esp = NULL;

        args_reset();
        ASSERT_OK(sandbox_init(&sb));
        ASSERT_EQ(strdup_to(&arg_root, sb.root), 0);
        test_graceful_mode = ARG_GRACEFUL_FORCE;
        args_save();

        esp = sandbox_path(&sb, "esp");
        ASSERT_NOT_NULL(esp);
        ASSERT_OK(rmdir(esp));

        /* The missing ESP is not an error: no seed, no harm. */
        ASSERT_EQ(run_verb(verb_random_seed, "random-seed"), 0);

        args_reset();
}

TEST(random_seed_flag_disabled) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *loader = NULL;
        struct stat st;

        args_reset();
        ASSERT_OK(sandbox_init(&sb));
        ASSERT_EQ(strdup_to(&arg_root, sb.root), 0);
        ASSERT_EQ(strdup_to(&arg_esp_path, "esp"), 0);
        arg_install_random_seed = false;
        args_save();

        ASSERT_EQ(run_verb(verb_random_seed, "random-seed"), 0);

        /* The file system phase was skipped wholesale: not even the loader directory was created. */
        loader = sandbox_path(&sb, "esp/loader");
        ASSERT_NOT_NULL(loader);
        ASSERT_LT(stat(loader, &st), 0);
        ASSERT_EQ(errno, ENOENT);

        args_reset();
}

TEST(random_seed_first_write) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *seed = NULL;
        struct stat st;

        args_reset();
        ASSERT_OK(sandbox_init(&sb));
        ASSERT_EQ(strdup_to(&arg_root, sb.root), 0);
        ASSERT_EQ(strdup_to(&arg_esp_path, "esp"), 0);
        args_save();

        ASSERT_EQ(run_verb(verb_random_seed, "random-seed"), 0);

        seed = sandbox_path(&sb, "esp/loader/random-seed");
        ASSERT_NOT_NULL(seed);
        ASSERT_OK(fstatat(AT_FDCWD, seed, &st, 0));
        ASSERT_EQ(st.st_mode & 07777U, 0600U);
        ASSERT_EQ(st.st_size, (off_t) RANDOM_EFI_SEED_SIZE);

        args_reset();
}

TEST(random_seed_refresh_mixes_old_seed) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *seed = NULL;
        uint8_t old[RANDOM_EFI_SEED_SIZE], neu[RANDOM_EFI_SEED_SIZE];
        struct stat st;

        args_reset();
        ASSERT_OK(sandbox_init(&sb));
        ASSERT_EQ(strdup_to(&arg_root, sb.root), 0);
        ASSERT_EQ(strdup_to(&arg_esp_path, "esp"), 0);
        args_save();

        ASSERT_EQ(run_verb(verb_random_seed, "random-seed"), 0);

        seed = sandbox_path(&sb, "esp/loader/random-seed");
        ASSERT_NOT_NULL(seed);
        read_seed(seed, old);
        ASSERT_EQ(run_verb(verb_random_seed, "random-seed"), 0);
        read_seed(seed, neu);

        /* The previous seed is hashed into the new one, so the file must still be 32 bytes and
         * must have changed. */
        ASSERT_OK(fstatat(AT_FDCWD, seed, &st, 0));
        ASSERT_EQ(st.st_size, (off_t) RANDOM_EFI_SEED_SIZE);
        ASSERT_NE(memcmp(old, neu, sizeof old), 0);

        args_reset();
}

TEST(random_seed_short_old_seed_refreshed) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *seed = NULL;
        uint8_t partial[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        struct stat st;

        args_reset();
        ASSERT_OK(sandbox_init(&sb));
        ASSERT_EQ(strdup_to(&arg_root, sb.root), 0);
        ASSERT_EQ(strdup_to(&arg_esp_path, "esp"), 0);
        args_save();

        /* A short, world readable seed: the world-readable file warning fires and any non-empty
         * remainder counts as a refresh. */
        seed = sandbox_path(&sb, "esp/loader/random-seed");
        ASSERT_NOT_NULL(seed);
        ASSERT_OK(mkdir_parents(seed, 0755));
        {
                _cleanup_close_ int fd = xopenat_full(AT_FDCWD, seed, O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC|O_NOFOLLOW, /* xopen_flags= */ 0, 0644);

                ASSERT_GE(fd, 0);
                ASSERT_OK(loop_write(fd, partial, sizeof partial));
        }
        ASSERT_EQ(run_verb(verb_random_seed, "random-seed"), 0);
        ASSERT_OK(fstatat(AT_FDCWD, seed, &st, 0));
        ASSERT_EQ(st.st_mode & 07777U, 0600U);
        ASSERT_EQ(st.st_size, (off_t) RANDOM_EFI_SEED_SIZE);

        args_reset();
}

TEST(random_seed_empty_old_seed_written) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *seed = NULL;
        struct stat st;

        args_reset();
        ASSERT_OK(sandbox_init(&sb));
        ASSERT_EQ(strdup_to(&arg_root, sb.root), 0);
        ASSERT_EQ(strdup_to(&arg_esp_path, "esp"), 0);
        args_save();

        /* An empty seed leaves nothing to mix in: a zero-length read means "written", not
         * "refreshed". */
        seed = sandbox_path(&sb, "esp/loader/random-seed");
        ASSERT_NOT_NULL(seed);
        ASSERT_OK(mkdir_parents(seed, 0755));
        {
                _cleanup_close_ int fd = xopenat_full(AT_FDCWD, seed, O_WRONLY|O_CREAT|O_CLOEXEC|O_NOFOLLOW, /* xopen_flags= */ 0, 0644);

                ASSERT_GE(fd, 0);
        }
        ASSERT_EQ(run_verb(verb_random_seed, "random-seed"), 0);
        ASSERT_OK(fstatat(AT_FDCWD, seed, &st, 0));
        ASSERT_EQ(st.st_size, (off_t) RANDOM_EFI_SEED_SIZE);

        args_reset();
}

TEST(random_seed_broken_old_seed_symlink) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *seed = NULL;

        args_reset();
        ASSERT_OK(sandbox_init(&sb));
        ASSERT_EQ(strdup_to(&arg_root, sb.root), 0);
        ASSERT_EQ(strdup_to(&arg_esp_path, "esp"), 0);
        args_save();

        /* A symlink in seed position is refused by O_NOFOLLOW with ELOOP before the read. */
        seed = sandbox_path(&sb, "esp/loader/random-seed");
        ASSERT_NOT_NULL(seed);
        ASSERT_OK(mkdir_parents(seed, 0755));
        ASSERT_OK(symlink("../bctl-rs-nowhere", seed));
        ASSERT_ERROR(run_verb(verb_random_seed, "random-seed"), ELOOP);

        args_reset();
}

TEST(random_seed_loader_occupied_by_file) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *loader = NULL;

        args_reset();
        ASSERT_OK(sandbox_init(&sb));
        ASSERT_EQ(strdup_to(&arg_root, sb.root), 0);
        ASSERT_EQ(strdup_to(&arg_esp_path, "esp"), 0);
        args_save();

        /* With the loader path taken by a regular file, the directory open/create dance is
         * refused. */
        loader = sandbox_path(&sb, "esp/loader");
        ASSERT_NOT_NULL(loader);
        ASSERT_OK(write_string_file(loader, "occupied\n", WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_TRUNCATE));
        ASSERT_ERROR(run_verb(verb_random_seed, "random-seed"), EEXIST);

        args_reset();
}

TEST(random_seed_system_token_host_variance) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *esp_abs = NULL;
        uint8_t probe = 1;
        size_t toksize = 0;
        int pw, tw, gw;

        args_reset();
        ASSERT_OK(sandbox_init(&sb));
        /* Live-style addressing without --root=: the seed file still lands in the sandbox, only the
         * system token phase can talk to the real variables. */
        esp_abs = sandbox_path(&sb, "esp");
        ASSERT_NOT_NULL(esp_abs);
        ASSERT_EQ(strdup_to(&arg_esp_path, esp_abs), 0);
        args_save();

        pw = efi_set_variable("BctlRsNvramProbe", &probe, sizeof probe);
        tw = touch_variables();
        gw = efi_get_variable(EFI_LOADER_VARIABLE_STR("LoaderSystemToken"), /* ret_attribute= */ NULL,
                              /* ret_value= */ NULL, &toksize);

        if (pw >= 0) {
                /* Writable variables: refuse to touch the host firmware. */
                ASSERT_EQ(efi_set_variable("BctlRsNvramProbe", /* value= */ NULL, /* size= */ 0), 0);
                log_notice("EFI variables are writable; skipping random_seed_system_token_host_variance "
                           "to avoid touching host NVRAM.");
                goto finish;
        }
        if (!tw) {
                log_notice("No EFI variables available on this host; the production code skips the "
                           "token phase wholesale, leaving nothing to assert.");
                goto finish;
        }

        /* Variables exist but writes are refused (the usual UEFI configuration for a containerised
         * or unprivileged build host). The token write below must hit the same refusal, nowhere
         * near the firmware. */
        if (!ERRNO_IS_PRIVILEGE(pw)) {
                log_notice("efi_set_variable() probe failed with %d rather than a privilege denial; "
                           "skipping %s() as the host's variable backend does not match the expected shape.",
                           pw, __func__);
                goto finish;
        }

        if (gw >= 0 && toksize >= RANDOM_EFI_SEED_SIZE) {
                /* A full-sized token already exists: the production code short-circuits before any
                 * write, so there is no write outcome to pin on this host. */
                log_notice("A full-sized LoaderSystemToken already exists on this host; the token "
                           "phase takes its short-circuit, skipping.");
                goto finish;
        }

        if (!(gw == -ENOENT || gw == -ENODATA)) {
                /* A failed token validity probe aborts the token phase with that exact error. */
                ASSERT_ERROR(run_verb(verb_random_seed, "random-seed"), -gw);
                goto finish;
        }

        /* No usable token: the fresh-write branch attempts the variable write and propagates the
         * host's refusal. */
        ASSERT_ERROR(run_verb(verb_random_seed, "random-seed"), -pw);

        /* $SYSTEMD_WRITE_SYSTEM_TOKEN=false cuts the token phase off before any variable traffic. */
        ASSERT_EQ(setenv("SYSTEMD_WRITE_SYSTEM_TOKEN", "false", /* overwrite= */ true), 0);
        ASSERT_EQ(run_verb(verb_random_seed, "random-seed"), 0);

        /* A malformed value is logged as a warning and ignored, leaving the write (and its
         * refusal) in force. */
        ASSERT_EQ(setenv("SYSTEMD_WRITE_SYSTEM_TOKEN", "junk", /* overwrite= */ true), 0);
        ASSERT_ERROR(run_verb(verb_random_seed, "random-seed"), -pw);
        ASSERT_EQ(unsetenv("SYSTEMD_WRITE_SYSTEM_TOKEN"), 0);

finish:
        args_reset();
}

DEFINE_TEST_MAIN(LOG_INFO);
