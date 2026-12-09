/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Shared support routines for the bootctl verb unit tests; see test-bootctl-support.h. */

#include <assert.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "alloc-util.h"
#include "boot-entry.h"
#include "crypto-util.h"
#include "fd-util.h"
#include "find-esp.h"
#include "fs-util.h"
#include "io-util.h"
#include "log.h"
#include "macro.h"
#include "mkdir.h"
#include "pager.h"
#include "path-util.h"
#include "rm-rf.h"
#include "sd-json.h"
#include "string-util.h"
#include "strv.h"
#include "tests.h"
#include "tmpfile-util.h"
#include "uki.h"

#include "test-bootctl-support.h"

/* --- bootctl option globals ----------------------------------------------------------------------------
 * bootctl.c owns these in the real tool; the unit tests link the verb TUs without it, so this TU
 * supplies the definitions. Defaults mirror bootctl.c. */

char *arg_esp_path = NULL;
char *arg_xbootldr_path = NULL;
bool arg_print_esp_path = false;
bool arg_print_dollar_boot_path = false;
bool arg_print_loader_path = false;
bool arg_print_stub_path = false;
bool arg_print_efi_architecture = false;
unsigned arg_print_root_device = 0;
int arg_touch_variables = -1;
bool arg_install_random_seed = true;
PagerFlags arg_pager_flags = 0;
bool arg_quiet = false;
int arg_make_entry_directory = false;
sd_id128_t arg_machine_id = SD_ID128_NULL;
char *arg_install_layout = NULL;
BootEntryTokenType arg_entry_token_type = BOOT_ENTRY_TOKEN_AUTO;
char *arg_entry_token = NULL;
sd_json_format_flags_t arg_json_format_flags = SD_JSON_FORMAT_OFF;
bool arg_arch_all = false;
char *arg_root = NULL;
char *arg_image = NULL;
InstallSource arg_install_source = INSTALL_SOURCE_AUTO;
char *arg_efi_boot_option_description = NULL;
bool arg_efi_boot_option_description_with_device = false;
bool arg_dry_run = false;
ImagePolicy *arg_image_policy = NULL;
bool arg_varlink = false;
bool arg_secure_boot_auto_enroll = false;
char *arg_certificate = NULL;
CertificateSourceType arg_certificate_source_type = OPENSSL_CERTIFICATE_SOURCE_FILE;
char *arg_certificate_source = NULL;
char *arg_private_key = NULL;
KeySourceType arg_private_key_source_type = OPENSSL_KEY_SOURCE_FILE;
char *arg_private_key_source = NULL;
bool arg_oldest = false;
uint64_t arg_keep_free = KEEP_FREE_BYTES_DEFAULT;
char *arg_entry_title = NULL;
char *arg_entry_version = NULL;
uint64_t arg_entry_commit = 0;
char **arg_extras = NULL;
unsigned arg_tries_left = UINT_MAX;

/* bootctl.c's arg_graceful() consults a static and auto-enables graceful mode inside chroots; this
 * stand-in keeps the mode fully under test control (the tests never run in a chroot). */
GracefulMode test_graceful_mode = ARG_GRACEFUL_NO;
GracefulMode arg_graceful(void) {
        return test_graceful_mode;
}

/* acquire_esp()/acquire_xbootldr() belong to bootctl.c, the dispatch TU the tests do not link. The
 * definitions below behave like theirs: they resolve the paths through the same find-esp logic that
 * honours --root= and the relaxation switches, and publish the resolved paths in the option globals. */
int acquire_esp(int unprivileged_mode,
                bool graceful,
                int *ret_fd,
                uint32_t *ret_part,
                uint64_t *ret_pstart,
                uint64_t *ret_psize,
                sd_id128_t *ret_uuid,
                dev_t *ret_devid) {
        _cleanup_free_ char *np = NULL;
        int r;

        r = find_esp_and_warn_full(arg_root, arg_esp_path, unprivileged_mode, &np, ret_fd,
                                   ret_part, ret_pstart, ret_psize, ret_uuid, ret_devid);
        if (r == -ENOKEY) {
                if (graceful)
                        return log_full_errno(arg_quiet ? LOG_DEBUG : LOG_INFO, r,
                                              "Couldn't find EFI system partition, skipping.");
                return log_error_errno(r, "Couldn't find EFI system partition.");
        }
        if (r < 0)
                return r;

        free_and_replace(arg_esp_path, np);
        log_debug("Using EFI System Partition at %s.", arg_esp_path);
        return 1; /* found, like bootctl.c */
}

int acquire_xbootldr(int unprivileged_mode, int *ret_fd, sd_id128_t *ret_uuid, dev_t *ret_devid) {
        _cleanup_free_ char *np = NULL;
        _cleanup_close_ int fd = -EBADF;
        int r;

        r = find_xbootldr_and_warn_full(arg_root, arg_xbootldr_path, unprivileged_mode, &np,
                                        ret_fd ? &fd : NULL, ret_uuid, ret_devid);
        if (r == -ENOKEY || (r >= 0 && arg_esp_path && path_equal(np, arg_esp_path))) {
                arg_xbootldr_path = mfree(arg_xbootldr_path);

                if (ret_fd)
                        *ret_fd = -EBADF;
                if (ret_uuid)
                        *ret_uuid = SD_ID128_NULL;
                if (ret_devid)
                        *ret_devid = 0;

                return 0; /* not found, like bootctl.c */
        }
        if (r < 0)
                return r;

        free_and_replace(arg_xbootldr_path, np);
        log_debug("Using XBOOTLDR partition at %s as $BOOT.", arg_xbootldr_path);

        if (ret_fd)
                *ret_fd = TAKE_FD(fd);
        return 1; /* found */
}

/* --- args_* snapshot/restore --------------------------------------------------------------------------
 * In real bootctl every verb runs in a fresh process with a fresh argv, so a verb never observes a
 * predecessor's mutation of the option globals. The tests drive several verbs in one process, so
 * args_save() snapshots the command line a test configures and args_restore() (called from run_verb)
 * reinstates it before every verb call, modelling the one-process-per-invocation boundary.
 * args_reset() returns everything to the bootctl.c defaults. */

typedef struct ArgState {
        char *root;
        char *esp_path;
        char *xbootldr_path;
        char *entry_title;
        bool arch_all;
        InstallSource install_source;
        uint64_t entry_commit;
        char **extras;
} ArgState;

static ArgState arg_state_saved = {};
static bool args_saved_valid = false;

void args_reset(void) {
        arg_esp_path = mfree(arg_esp_path);
        arg_xbootldr_path = mfree(arg_xbootldr_path);
        arg_root = mfree(arg_root);
        arg_image = mfree(arg_image);
        arg_install_layout = mfree(arg_install_layout);
        arg_entry_token = mfree(arg_entry_token);
        arg_efi_boot_option_description = mfree(arg_efi_boot_option_description);
        arg_certificate = mfree(arg_certificate);
        arg_certificate_source = mfree(arg_certificate_source);
        arg_private_key = mfree(arg_private_key);
        arg_private_key_source = mfree(arg_private_key_source);
        arg_entry_title = mfree(arg_entry_title);
        arg_entry_version = mfree(arg_entry_version);
        arg_extras = strv_free(arg_extras);
        arg_print_esp_path = false;
        arg_print_dollar_boot_path = false;
        arg_print_loader_path = false;
        arg_print_stub_path = false;
        arg_print_efi_architecture = false;
        arg_print_root_device = 0;
        arg_touch_variables = -1;
        arg_install_random_seed = true;
        arg_pager_flags = 0;
        arg_quiet = false;
        arg_make_entry_directory = false;
        arg_machine_id = SD_ID128_NULL;
        arg_entry_token_type = BOOT_ENTRY_TOKEN_AUTO;
        arg_json_format_flags = SD_JSON_FORMAT_OFF;
        arg_arch_all = false;
        arg_install_source = INSTALL_SOURCE_AUTO;
        arg_efi_boot_option_description_with_device = false;
        arg_dry_run = false;
        arg_varlink = false;
        arg_secure_boot_auto_enroll = false;
        arg_certificate_source_type = OPENSSL_CERTIFICATE_SOURCE_FILE;
        arg_private_key_source_type = OPENSSL_KEY_SOURCE_FILE;
        arg_oldest = false;
        arg_keep_free = KEEP_FREE_BYTES_DEFAULT;
        arg_entry_commit = 0;
        arg_tries_left = UINT_MAX;
        test_graceful_mode = ARG_GRACEFUL_NO;

        free(arg_state_saved.root);
        free(arg_state_saved.esp_path);
        free(arg_state_saved.xbootldr_path);
        free(arg_state_saved.entry_title);
        strv_free(arg_state_saved.extras);
        memset(&arg_state_saved, 0, sizeof(arg_state_saved));
        args_saved_valid = false;
}

void args_save(void) {
        free(arg_state_saved.root);
        free(arg_state_saved.esp_path);
        free(arg_state_saved.xbootldr_path);
        free(arg_state_saved.entry_title);
        strv_free(arg_state_saved.extras);
        arg_state_saved.root = strdup_allow_null(arg_root);
        arg_state_saved.esp_path = strdup_allow_null(arg_esp_path);
        arg_state_saved.xbootldr_path = strdup_allow_null(arg_xbootldr_path);
        arg_state_saved.entry_title = strdup_allow_null(arg_entry_title);
        arg_state_saved.arch_all = arg_arch_all;
        arg_state_saved.install_source = arg_install_source;
        arg_state_saved.entry_commit = arg_entry_commit;
        arg_state_saved.extras = strv_copy(arg_extras);
        args_saved_valid = true;
}

void args_restore(void) {
        if (!args_saved_valid)
                return;

        free(arg_root);
        free(arg_esp_path);
        free(arg_xbootldr_path);
        free(arg_entry_title);
        strv_free(arg_extras);
        arg_root = strdup_allow_null(arg_state_saved.root);
        arg_esp_path = strdup_allow_null(arg_state_saved.esp_path);
        arg_xbootldr_path = strdup_allow_null(arg_state_saved.xbootldr_path);
        arg_entry_title = strdup_allow_null(arg_state_saved.entry_title);
        arg_arch_all = arg_state_saved.arch_all;
        arg_install_source = arg_state_saved.install_source;
        arg_entry_commit = arg_state_saved.entry_commit;
        arg_extras = strv_copy(arg_state_saved.extras);
}

int run_verb(verb_func *func, const char *name) {
        char *argv[] = { (char *) name, NULL };

        args_restore(); /* every invocation starts from the test's pristine command line */
        return func(1, argv, 0, NULL);
}

char *sandbox_path(const Sandbox *sb, const char *rel) {
        return path_join(sb->root, rel);
}

void sandbox_unlink(Sandbox *sb) {
        if (sb->root) {
                /* REMOVE_ROOT: rm_rf() drops the contents only, the top-level directory itself
                 * stays behind unless flagged. */
                ASSERT_EQ(rm_rf(sb->root, REMOVE_PHYSICAL|REMOVE_ROOT), 0);
                sb->root = mfree(sb->root);
        }
}

int mkdir_rel(const char *root, const char *rel) {
        _cleanup_free_ char *p = NULL;

        p = path_join(root, rel);
        if (!p)
                return -ENOMEM;
        return mkdir_p(p, 0755);
}

void args_use_sandbox(Sandbox *sb) {
        ASSERT_EQ(strdup_to(&arg_root, sb->root), 0);
        ASSERT_EQ(strdup_to(&arg_esp_path, "esp"), 0);
}

char *strdup_allow_null(const char *s) {
        return s ? strdup(s) : NULL; /* glibc's strdup(NULL) is undefined behaviour */
}

bool path_exists(const char *path) {
        struct stat st;
        return stat(path, &st) >= 0;
}

int write_dummy_kernel(const char *path, uint16_t e_machine) {
        _cleanup_close_ int fd = -EBADF;
        uint8_t img[184];
        Elf64_Ehdr *eh;
        Elf64_Phdr *ph;

        assert(sizeof(Elf64_Ehdr) == 64);
        assert(sizeof(Elf64_Phdr) == 56);

        fd = xopenat_full(AT_FDCWD, path, O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, /* xopen_flags= */ 0, 0644);
        if (fd < 0)
                return fd;

        memset(img, 0, sizeof img);
        memcpy(img, ELFMAG, SELFMAG);
        eh = (Elf64_Ehdr*) img;
        eh->e_ident[EI_CLASS] = ELFCLASS64;
        eh->e_ident[EI_DATA] = ELFDATA2LSB;
        eh->e_ident[EI_VERSION] = EV_CURRENT;
        eh->e_type = ET_EXEC;
        eh->e_machine = e_machine;
        eh->e_version = EV_CURRENT;
        eh->e_entry = 0x1000;
        eh->e_phoff = sizeof(Elf64_Ehdr);
        eh->e_ehsize = sizeof(Elf64_Ehdr);
        eh->e_phentsize = sizeof(Elf64_Phdr);
        eh->e_phnum = 1;

        ph = (Elf64_Phdr*) (img + sizeof(Elf64_Ehdr));
        ph->p_type = PT_LOAD;
        ph->p_flags = PF_R|PF_W|PF_X;
        ph->p_offset = sizeof(Elf64_Ehdr) + sizeof(Elf64_Phdr);
        ph->p_vaddr = 0x1000;
        ph->p_paddr = 0x1000;
        ph->p_filesz = 64;
        ph->p_memsz = 64;
        ph->p_align = 0x1000;

        memset(img + sizeof(Elf64_Ehdr) + sizeof(Elf64_Phdr), 0x90 /* NOP on x86 */, 64);

        return loop_write(fd, img, sizeof img);
}

struct StubArch {
        const char *stub;
        uint16_t machine;     /* ELF e_machine, stamped into the dummy kernel */
        uint16_t pe_machine;  /* PE machine type, matched against _IMAGE_FILE_MACHINE_NATIVE */
};

static const struct StubArch stub_arches[] = {
        { "linuxx64.efi.stub",     EM_X86_64,  UINT16_C(0x8664) },
        { "linuxaarch64.efi.stub", EM_AARCH64, UINT16_C(0xaa64) },
        { "linuxarm.efi.stub",     EM_ARM,     UINT16_C(0x01c0) },
        { "linuxia32.efi.stub",    EM_386,     UINT16_C(0x014c) },
};

Factory factory = {
        .e_machine = EM_X86_64,
        .status = -ENOENT,
};

/* The test binary is placed below the build root (typically in src/bootctl/); ukify is generated
 * at the build root. Walk up from the binary's directory until ukify is found. */
static int factory_locate_build_root(char **ret) {
        char exe[PATH_MAX];
        _cleanup_free_ char *resolved = NULL, *dir = NULL;
        ssize_t r;

        r = readlink("/proc/self/exe", exe, sizeof exe - 1);
        if (r < 0)
                return -errno;

        exe[r] = '\0';

        resolved = realpath(exe, /* resolved= */ NULL);
        if (!resolved)
                return -errno;

        dir = strdup(resolved);
        if (!dir)
                return -ENOMEM;
        char *slash = strrchr(dir, '/');
        if (!slash)
                return -ENOENT;
        *slash = '\0';

        for (;;) {
                _cleanup_free_ char *candidate = path_join(dir, "ukify");

                if (!candidate)
                        return -ENOMEM;
                if (access(candidate, F_OK) >= 0) {
                        *ret = TAKE_PTR(dir);
                        return 0;
                }
                if (STR_IN_SET(dir, "/", ""))
                        break;
                slash = strrchr(dir, '/');
                if (!slash)
                        break;
                *slash = '\0';
        }

        return -ENOENT;
}

static int factory_run_ukify(
                const char *ukify,
                const char *kernel,
                const char *stub,
                const char *output) {
        _cleanup_close_ int devnull = -EBADF;
        pid_t pid;
        int status;

        devnull = xopenat(AT_FDCWD, "/dev/null", O_RDWR|O_CLOEXEC);
        if (devnull < 0)
                return devnull;

        pid = fork();
        if (pid < 0)
                return -errno;
        if (pid == 0) {
                (void) dup2(devnull, STDIN_FILENO);
                (void) dup2(devnull, STDOUT_FILENO);
                (void) close_all_fds(/* except= */ (int[]) { STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO }, 3);
                /* stderr stays connected, so a broken build fails visibly in the test log. */
                execv(ukify, (char *[]) {
                        (char *) "ukify",
                        (char *) "build",
                        (char *) "--linux", (char *) kernel,
                        (char *) "--stub", (char *) stub,
                        (char *) "--uname", (char *) "6.6.6-bctl",
                        (char *) "--cmdline", (char *) "console=ttyS0 console=tty1",
                        (char *) "--os-release",
                        (char *) "NAME=bctltest\nPRETTY_NAME=\"BCTL Test OS\"\nID=bctltest\nVERSION_ID=1.0\n",
                        (char *) "--output", (char *) output,
                        NULL
                });
                _exit(EXIT_FAILURE);
        }

        if (waitpid(pid, &status, 0) < 0)
                return -errno;
        if (!WIFEXITED(status))
                return -ECHILD;
        return WEXITSTATUS(status);
}

int factory_ensure(void) {
        _cleanup_free_ char *build_root = NULL, *working = NULL;
        _cleanup_free_ char *kernel_path = NULL, *stub_path = NULL, *output_path = NULL;
        _cleanup_free_ char *buffer = NULL;
        size_t sz;
        int r;

        if (factory.initialized)
                return factory.status;
        factory.initialized = true;

        r = factory_locate_build_root(&build_root);
        if (r < 0)
                goto unavailable;

        /* pe_find_uki_sections() skips foreign-arch UKIs, so only the stub for this build's
         * native PE machine is usable; if it was not built, the tests skip via "unavailable". */
        for (size_t i = 0; i < ELEMENTSOF(stub_arches); i++) {
                if (stub_arches[i].pe_machine != _IMAGE_FILE_MACHINE_NATIVE)
                        continue;
                stub_path = path_join(build_root, "src/boot/", stub_arches[i].stub);
                if (!stub_path)
                        return -ENOMEM;
                if (access(stub_path, R_OK) >= 0) {
                        factory.e_machine = stub_arches[i].machine;
                        break;
                }
                stub_path = mfree(stub_path);
        }
        if (!stub_path)
                goto unavailable;

        r = mkdtemp_malloc(/* template= */ NULL, &working);
        if (r < 0)
                goto unavailable;

        kernel_path = path_join(working, "kernel.elf");
        output_path = path_join(working, "bctl-uki.efi");
        if (!kernel_path || !output_path)
                return -ENOMEM;
        r = write_dummy_kernel(kernel_path, factory.e_machine);
        if (r < 0)
                goto unavailable;

        r = factory_run_ukify(strjoina(build_root, "/ukify"), kernel_path, stub_path, output_path);
        if (r != 0) {
                log_debug("ukify exited with status %d (broken toolchain or missing python3 interpreter).", r);
                goto unavailable;
        }

        /* No decode flags: the bytes are loaded verbatim. */
        r = read_full_file_full(AT_FDCWD, output_path, /* offset= */ 0, /* size= */ (size_t) -1,
                                /* flags= */ 0, /* bind_name= */ NULL, &buffer, &sz);
        if (r < 0)
                goto unavailable;

        factory.buffer = TAKE_PTR(buffer);
        factory.size = sz;
        factory.status = 0;
        return 0;

unavailable:
        factory.buffer = mfree(factory.buffer);
        factory.size = 0;
        factory.status = -ENOENT;
        return factory.status;
}

int factory_write_uki(const char *path) {
        if (factory_ensure() < 0)
                return -ENOENT;

        _cleanup_close_ int fd = xopenat_full(AT_FDCWD, path, O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, /* xopen_flags= */ 0, 0644);
        if (fd < 0)
                return fd;
        return loop_write(fd, factory.buffer, factory.size);
}

const char *entry_line(const char *text, const char *prefix) {
        const char *line, *newline;
        size_t n, prefix_len;

        assert(text);

        prefix_len = strlen(prefix);
        for (line = text;; line += n + 1) {
                newline = strchr(line, '\n');
                n = newline ? (size_t) (newline - line) : strlen(line);

                if (n >= prefix_len && strncmp(line, prefix, prefix_len) == 0)
                        return line;
                if (!newline)
                        break;
        }
        return NULL;
}
