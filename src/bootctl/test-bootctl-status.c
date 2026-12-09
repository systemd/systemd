/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Exercises the bootctl status, list and the two print frames (print-esp-path,
 * print-dollar-boot-path) against throwaway root/ESP trees under temporary directories. The
 * status and list verbs address everything through the --root=/--esp=/--xbootldr= option
 * globals; the print frames refuse --root= in the real dispatch and are driven with explicit
 * absolute --esp=/--xbootldr= paths instead. With $SYSTEMD_RELAX_ESP_CHECKS and
 * $SYSTEMD_RELAX_XBOOTLDR_CHECKS set, every file operation below is confined to the temporary
 * tree. Boot entries are hand-crafted Type #1 configuration files.
 *
 * Host premises (as in test-bootctl-link.c):
 * - the tests run as a non-root user: the EACCES legs strip the execute bit from a sandboxed
 *   directory, which root would walk right past;
 * - the print frames run without --root=, where the unqualified xbootldr probe reaches the
 *   host: the $BOOT leg probes the host itself and pins whichever of the two deterministic
 *   answers applies (hosts with and without an XBOOTLDR partition both pass);
 * - the stdout pins assume colourised output is off: on a tty the status sections decorate
 *   names with ANSI escapes, so the intro enables $NO_COLOR for the whole process;
 * - EFI-ness of the host is irrelevant to the pins: on an EFI host the verb additionally
 *   prints host-derived sections (System:/Current Boot Loader:) which are never asserted,
 *   and we assume reading the host's EFI variables does not fail.
 *
 * Deliberately not pinned (with reasons):
 * - vl_method_list_boot_entries(): the Varlink endpoint needs a live varlink transport;
 * - the print_efi_option()/status_variables() bodies: pure host-efivarfs surface whose output
 *   varies per host; exercising them is incidental (the code runs implicitly on an EFI host);
 * - the EFI variable read legs of verb_status() (the *_and_warn helpers): ENOENT is silently
 *   dropped everywhere else, the remaining errors require a hostile host;
 * - status_entries()' happy default-entry rendering: the broken-default case covers
 *   show_boot_entry()'s positive-return route and list_shows_default_entry covers the
 *   rendering itself; a byte-stable happy rendering additionally needs a kernel on the host.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "sd-json.h"

#include "alloc-util.h"
#include "boot-entry.h"
#include "bootctl-status.h"
#include "bootctl-util.h"
#include "bootctl.h"
#include "bootspec-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "find-esp.h"
#include "id128-util.h"
#include "log.h"
#include "pager.h"
#include "path-util.h"
#include "string-util.h"
#include "test-bootctl-support.h"
#include "tests.h"
#include "tmpfile-util.h"

#define BCTL_MACHINE_ID "11112222333344445555666677778888"
#define BCTL_OS_RELEASE_ID "bctltest"

/* ------------------------------------------------------------- sandbox plumbing */

static void write_file_below(Sandbox *sb, const char *rel, const char *contents) {
        _cleanup_free_ char *p = NULL, *dir = NULL;
        char *slash;

        ASSERT_OK(strdup_to(&dir, rel));
        /* The caller always passes a relative path with at least one slash; carve the parent
         * directory out of it (this tree predates a dirname_safe()-style helper). */
        slash = strrchr(dir, '/');
        ASSERT_NOT_NULL(slash);
        *slash = '\0';
        ASSERT_OK(mkdir_rel(sb->root, dir));

        p = path_join(sb->root, rel);
        ASSERT_NOT_NULL(p);
        ASSERT_OK(write_string_file(p, contents, WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_TRUNCATE));
}

static void sandbox_init(Sandbox *sb) {
        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &sb->root));
        ASSERT_EQ(mkdir_rel(sb->root, "etc"), 0);
        ASSERT_EQ(mkdir_rel(sb->root, "esp"), 0);

        /* A fixed machine ID below the root (for completeness; the token resolution below does
         * not consult it). */
        _cleanup_free_ char *mid = path_join(sb->root, "etc/machine-id");
        ASSERT_NOT_NULL(mid);
        ASSERT_OK(write_string_file(mid, BCTL_MACHINE_ID "\n",
                                    WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_TRUNCATE));

        /* Seed the target's /etc/os-release: settle_entry_token() settles the entry token
         * through boot_entry_token_ensure(), which — with the machine-id global unset, exactly
         * as the real dispatch leaves it — falls back to the ID= field of the target's
         * os-release below the root. This keeps the token printed by status deterministic. */
        write_file_below(sb, "etc/os-release",
                         "NAME=bctltest\n"
                         "ID=bctltest\n"
                         "VERSION_ID=1.0\n");
}

/* ------------------------------------------------------- stdout capture for pins */

/* The status verbs render their report with printf() into the process' stdout. To assert on
 * the report (and not just the exit code) the window between the begin/end pair swaps the
 * stdout descriptor onto a pipe; log_* output goes to stderr and is unaffected. Colours are
 * off for the whole process (test_intro sets $NO_COLOR), so the pins are plain text. */

static int cap_rd = -EBADF, cap_wd = -EBADF;

static int stdout_capture_begin(void) {
        int p[2];

        if (pipe(p) < 0)
                return -errno;

        fflush(stdout);
        cap_wd = dup(STDOUT_FILENO);
        if (cap_wd < 0) {
                int e = errno;
                safe_close_pair(p);
                return -e;
        }
        if (dup2(p[1], STDOUT_FILENO) < 0) {
                int e = errno;
                cap_wd = safe_close(cap_wd);
                safe_close_pair(p);
                return -e;
        }
        safe_close(p[1]);
        cap_rd = TAKE_FD(p[0]);
        return 0;
}

static char *stdout_capture_end(void) {
        _cleanup_free_ char *out = NULL;
        size_t out_len = 0;
        char chunk[8192];
        int r = 0;

        fflush(stdout);
        if (dup2(cap_wd, STDOUT_FILENO) < 0)
                r = -errno;
        cap_wd = safe_close(cap_wd);

        for (;;) {
                ssize_t l;

                l = read(cap_rd, chunk, sizeof(chunk));
                if (l < 0) {
                        if (errno == EINTR)
                                continue;
                        if (r >= 0)
                                r = -errno;
                        break;
                }
                if (l <= 0)
                        break;

                if (!GREEDY_REALLOC(out, out_len + (size_t) l + 1)) {
                        r = -ENOMEM;
                        break;
                }
                mempcpy(out + out_len, chunk, (size_t) l);
                out_len += (size_t) l;
                out[out_len] = '\0';
        }
        cap_rd = safe_close(cap_rd);

        if (r < 0) {
                free(out);
                return NULL;
        }
        return TAKE_PTR(out);
}

/* ---------------------------------------------------------------------- the tests */

/* The print frames (print-esp-path/print-dollar-boot-path) refuse --root= in the real dispatch,
 * so these legs drive the verbs with explicit absolute --esp=/--xbootldr= paths only. */

TEST(print_esp_path_missing) {
        args_reset();
        ASSERT_EQ(strdup_to(&arg_esp_path, "/nonexistent-bctl-esp"), 0);
        arg_print_esp_path = true;
        args_save();

        /* Chasing the explicit --esp= into thin air fails with ENOENT, and the print-esp frame
         * surfaces it. */
        ASSERT_ERROR(run_verb(verb_status, "status"), ENOENT);

        args_reset();
}

TEST(print_esp_path_ok) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *esp = NULL, *captured = NULL;
        char *expected;

        args_reset();
        sandbox_init(&sb);
        esp = sandbox_path(&sb, "esp");
        ASSERT_NOT_NULL(esp);
        ASSERT_EQ(strdup_to(&arg_esp_path, esp), 0);
        arg_print_esp_path = true;
        args_save();

        ASSERT_OK(stdout_capture_begin());
        ASSERT_EQ(run_verb(verb_status, "status"), 0);
        captured = stdout_capture_end();

        expected = strjoina(esp, "\n");
        ASSERT_NOT_NULL(captured);
        ASSERT_STREQ(captured, expected);

        args_reset();
}

TEST(print_esp_path_eaccess) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *esp = NULL, *root = NULL;

        args_reset();
        sandbox_init(&sb);
        esp = sandbox_path(&sb, "esp");
        root = strdup(sb.root);
        ASSERT_NOT_NULL(esp);
        ASSERT_NOT_NULL(root);
        ASSERT_EQ(strdup_to(&arg_esp_path, esp), 0);
        arg_print_esp_path = true;
        args_save();

        /* Strip the search permission from the sandbox root itself: the relaxed check trusts
         * an explicit --esp= directory without opening it, so the EACCES must come from the
         * chase walking into the sealed parent. The print-esp frame logs it and returns it. */
        ASSERT_OK(chmod(root, 0444));
        ASSERT_ERROR(run_verb(verb_status, "status"), EACCES);
        ASSERT_OK(chmod(root, 0700));

        args_reset();
}

TEST(print_dollar_boot_esp_only) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *esp = NULL, *captured = NULL, *host_xboot = NULL;
        sd_id128_t host_xboot_uuid = SD_ID128_NULL;
        dev_t host_xboot_devid = 0;
        int hx;

        args_reset();
        sandbox_init(&sb);
        esp = sandbox_path(&sb, "esp");
        ASSERT_NOT_NULL(esp);
        ASSERT_EQ(strdup_to(&arg_esp_path, esp), 0);
        arg_print_dollar_boot_path = true;
        args_save();

        /* Without --root= the xbootldr probe reaches the host, and on a host that carries an
         * XBOOTLDR partition $BOOT is that partition — probe the host and pin whichever of
         * the two deterministic answers applies. */
        hx = find_xbootldr_and_warn_full(/* root= */ NULL, /* xbootldr= */ NULL, /* unprivileged_mode= */ -1,
                                         &host_xboot, /* ret_fd= */ NULL, &host_xboot_uuid, &host_xboot_devid);
        if (hx < 0 && hx != -ENOKEY) {
                /* The probe neither found the partition nor answered "not present"; without
                 * that distinction the leg cannot be pinned, so announce and bail. */
                log_notice_errno(hx, "Host XBOOTLDR probe inconclusive, skipping leg: %m");
                return;
        }

        ASSERT_OK(stdout_capture_begin());
        ASSERT_EQ(run_verb(verb_status, "status"), 0);
        captured = stdout_capture_end();

        ASSERT_NOT_NULL(captured);
        if (hx >= 0 && host_xboot)
                /* $BOOT is the host's XBOOTLDR partition. */
                ASSERT_STREQ(captured, strjoina(host_xboot, "\n"));
        else
                /* No XBOOTLDR: $BOOT falls back to the ESP. */
                ASSERT_STREQ(captured, strjoina(esp, "\n"));

        args_reset();
}

TEST(print_dollar_boot_xbootldr_preferred) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *esp = NULL, *xboot = NULL, *captured = NULL;

        args_reset();
        sandbox_init(&sb);
        ASSERT_EQ(mkdir_rel(sb.root, "xboot"), 0);
        esp = sandbox_path(&sb, "esp");
        xboot = sandbox_path(&sb, "xboot");
        ASSERT_NOT_NULL(esp);
        ASSERT_NOT_NULL(xboot);
        ASSERT_EQ(strdup_to(&arg_esp_path, esp), 0);
        ASSERT_EQ(strdup_to(&arg_xbootldr_path, xboot), 0);
        arg_print_dollar_boot_path = true;
        args_save();

        ASSERT_OK(stdout_capture_begin());
        ASSERT_EQ(run_verb(verb_status, "status"), 0);
        captured = stdout_capture_end();

        /* With an XBOOTLDR path $BOOT is the XBOOTLDR. */
        ASSERT_NOT_NULL(captured);
        ASSERT_STREQ(captured, strjoina(xboot, "\n"));

        args_reset();
}

TEST(print_dollar_boot_refused) {
        args_reset();
        ASSERT_EQ(strdup_to(&arg_esp_path, "/nonexistent-bctl-esp"), 0);
        ASSERT_EQ(strdup_to(&arg_xbootldr_path, "/nonexistent-bctl-xboot"), 0);
        arg_print_dollar_boot_path = true;
        args_save();

        /* The $BOOT frame does not paper over a missing --xbootldr=: the chase error passes
         * through. */
        ASSERT_ERROR(run_verb(verb_status, "status"), ENOENT);

        args_reset();
}

TEST(status_bare_esp) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *esp = NULL, *captured = NULL;
        char *esp_line, *token_line; /* strjoina stack buffers, deliberately not cleaned up */

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        args_save();

        ASSERT_OK(stdout_capture_begin());
        ASSERT_EQ(run_verb(verb_status, "status"), 0);
        captured = stdout_capture_end();

        esp = sandbox_path(&sb, "esp");
        ASSERT_NOT_NULL(esp);
        ASSERT_NOT_NULL(captured);

        /* ESP section: no partition UUID (the shim does not publish one) and no XBOOTLDR, so
         * the ESP doubles as $BOOT in parentheses. */
        esp_line = strjoina("          ESP: ", esp, " ($BOOT)");
        ASSERT_TRUE(strstr(captured, esp_line));

        /* No loader.conf below the ESP: the config line gains an error suffix (colon plus a
         * localized strerror, hence pinned by the colon only). */
        ASSERT_TRUE(strstr(captured, "/loader/loader.conf:"));

        /* The token settles from the ID= field of the os-release below the root. */
        token_line = strjoina("        token: ", BCTL_OS_RELEASE_ID);
        ASSERT_TRUE(strstr(captured, token_line));

        /* Nothing to select as default. */
        ASSERT_TRUE(strstr(captured, "0 entries, no entry could be determined as default."));

        args_reset();
}

TEST(status_binaries_listed) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *captured = NULL;

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        ASSERT_OK(mkdir_rel(sb.root, "esp/EFI/systemd"));
        ASSERT_OK(mkdir_rel(sb.root, "esp/EFI/BOOT"));
        write_file_below(&sb, "esp/EFI/systemd/systemd-bootx64.efi", "FAKELOADER\n");
        write_file_below(&sb, "esp/EFI/BOOT/BOOTX64.EFI", "FAKEFALLBACK\n");
        args_save();

        ASSERT_OK(stdout_capture_begin());
        ASSERT_EQ(run_verb(verb_status, "status"), 0);
        captured = stdout_capture_end();

        ASSERT_NOT_NULL(captured);
        ASSERT_TRUE(strstr(captured, "systemd-bootx64.efi"));
        ASSERT_TRUE(strstr(captured, "BOOTX64.EFI"));
        /* Both directories yielded binaries, so the "not installed" notices stay away. */
        ASSERT_NULL(strstr(captured, "not installed in ESP"));
        ASSERT_NULL(strstr(captured, "No default/fallback boot loader"));

        args_reset();
}

TEST(status_broken_default_entry) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *captured = NULL;

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        /* One Type #1 entry whose loader.conf names it as default, pointing at a kernel that
         * exists nowhere. */
        write_file_below(&sb, "esp/loader/loader.conf", "default\tbroken\n");
        write_file_below(&sb, "esp/loader/entries/broken.conf",
                         "title\tBctl Broken Kernel\nlinux\t/vmlinuz-bctl-ghost\n");
        args_save();

        ASSERT_OK(stdout_capture_begin());
        ASSERT_EQ(run_verb(verb_status, "status"), 0);
        captured = stdout_capture_end();

        ASSERT_NOT_NULL(captured);
        ASSERT_TRUE(strstr(captured, "Default Boot Loader Entry:"));
        ASSERT_TRUE(strstr(captured, "Bctl Broken Kernel"));
        /* show_boot_entry() reported the missing kernel file by returning > 0. */
        ASSERT_TRUE(strstr(captured, "WARNING: default boot entry is broken"));
        /* A successfully read loader.conf still gets its config line (with a truthy status);
         * the error suffix stays away. */
        ASSERT_TRUE(strstr(captured, "/loader/loader.conf"));
        ASSERT_NULL(strstr(captured, "/loader/loader.conf:"));

        args_reset();
}

TEST(status_xbootldr_section) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *xboot = NULL, *captured = NULL;
        char *xboot_line; /* strjoina stack buffer, deliberately not cleaned up */

        args_reset();
        sandbox_init(&sb);
        ASSERT_EQ(mkdir_rel(sb.root, "xboot"), 0);
        args_use_sandbox(&sb);
        ASSERT_EQ(strdup_to(&arg_xbootldr_path, "xboot"), 0);
        args_save();

        ASSERT_OK(stdout_capture_begin());
        ASSERT_EQ(run_verb(verb_status, "status"), 0);
        captured = stdout_capture_end();

        xboot = sandbox_path(&sb, "xboot");
        ASSERT_NOT_NULL(xboot);
        ASSERT_NOT_NULL(captured);
        xboot_line = strjoina("     XBOOTLDR: ", xboot, " ($BOOT)");
        ASSERT_TRUE(strstr(captured, xboot_line));
        /* The ESP line loses its $BOOT annotation once an XBOOTLDR partition exists. */
        ASSERT_NULL(strstr(captured, "esp ($BOOT)"));

        args_reset();
}

TEST(status_esp_read_denied) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *esp = NULL, *captured = NULL;

        args_reset();
        sandbox_init(&sb);
        ASSERT_OK(mkdir_rel(sb.root, "esp/EFI/systemd"));
        write_file_below(&sb, "esp/EFI/systemd/systemd-bootx64.efi", "FAKELOADER\n");
        args_use_sandbox(&sb);
        args_save();

        /* Strip the search permission from $BOOT: enumerating the boot loaders below it fails
         * with EACCES, which renders as the "(can't access)" line and is returned by the verb. */
        esp = sandbox_path(&sb, "esp");
        ASSERT_NOT_NULL(esp);
        ASSERT_OK(chmod(esp, 0444));

        ASSERT_OK(stdout_capture_begin());
        int r = run_verb(verb_status, "status");
        captured = stdout_capture_end();
        ASSERT_OK(chmod(esp, 0755));

        ASSERT_ERROR(r, EACCES);
        ASSERT_NOT_NULL(captured);
        ASSERT_TRUE(strstr(captured, "(can't access"));

        args_reset();
}

TEST(status_missing_root_tolerated) {
        _cleanup_free_ char *captured = NULL;

        args_reset();
        ASSERT_EQ(strdup_to(&arg_root, "/nonexistent-bctl-status-root"), 0);
        ASSERT_EQ(strdup_to(&arg_esp_path, "esp"), 0);
        args_save();

        /* Unlike the print frames the full status tolerates a lost ESP acquisition and just
         * shows what it can; the boot-config load below the dangling --esp= yields zero
         * entries rather than an error. */
        ASSERT_OK(stdout_capture_begin());
        int r = run_verb(verb_status, "status");
        captured = stdout_capture_end();
        ASSERT_EQ(r, 0);
        ASSERT_NOT_NULL(captured);
        ASSERT_TRUE(strstr(captured, "0 entries, no entry could be determined as default."));
        ASSERT_TRUE(strstr(captured, "Available Boot Loaders on ESP:"));

        args_reset();
}

TEST(list_bare_esp) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        args_save();

        /* No entries anywhere: the verb settles on the "No boot loader entries found."
         * log-info and exits successfully. */
        ASSERT_EQ(run_verb(verb_list, "list"), 0);

        args_reset();
}

TEST(list_missing_root_rejected) {
        args_reset();
        ASSERT_EQ(strdup_to(&arg_root, "/nonexistent-bctl-status-root"), 0);
        ASSERT_EQ(strdup_to(&arg_esp_path, "esp"), 0);
        args_save();

        /* list does not tolerate a lost ESP acquisition: the ENOENT passes through. */
        ASSERT_ERROR(run_verb(verb_list, "list"), ENOENT);

        args_reset();
}

TEST(list_shows_default_entry) {
        _cleanup_(sandbox_unlink) Sandbox sb = {};
        _cleanup_free_ char *captured = NULL;

        args_reset();
        sandbox_init(&sb);
        args_use_sandbox(&sb);
        write_file_below(&sb, "esp/loader/loader.conf", "default\tbroken\n");
        write_file_below(&sb, "esp/loader/entries/broken.conf",
                         "title\tBctl Broken Kernel\nlinux\t/vmlinuz-bctl-ghost\n");
        args_save();

        ASSERT_OK(stdout_capture_begin());
        int r = run_verb(verb_list, "list");
        captured = stdout_capture_end();

        /* A broken default entry does not sink list: show_boot_entries() ignores the
         * positive return of show_boot_entry(). */
        ASSERT_EQ(r, 0);
        ASSERT_NOT_NULL(captured);
        ASSERT_TRUE(strstr(captured, "Bctl Broken Kernel"));
        ASSERT_TRUE(strstr(captured, " (default)"));
        ASSERT_TRUE(strstr(captured, "broken"));

        args_reset();
}

static int test_intro(void) {
        /* Keep the printf pins stable when the test binary's stdout is a tty: with colours on
         * the status sections surround names in ANSI escapes. */
        if (setenv("NO_COLOR", "1", /* overwrite= */ true) < 0)
                return EXIT_FAILURE;
        /* Relaxed ESP/XBOOTLDR verification for the whole process; the tests only ever touch
         * sandboxed paths, never host mounts or partitions. */
        if (setenv("SYSTEMD_RELAX_ESP_CHECKS", "1", /* overwrite= */ true) < 0)
                return EXIT_FAILURE;
        return setenv("SYSTEMD_RELAX_XBOOTLDR_CHECKS", "1", /* overwrite= */ true) >= 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_INFO, test_intro);
