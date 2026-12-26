/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/magic.h>
#include <unistd.h>

#include "sd-json.h"
#include "sd-varlink.h"

#include "alloc-util.h"
#include "ansi-color.h"
#include "build.h"
#include "bus-polkit.h"
#include "bus-util.h"
#include "creds-util.h"
#include "dirent-util.h"
#include "dlopen-note.h"
#include "errno-util.h"
#include "escape.h"
#include "fileio.h"
#include "format-table.h"
#include "fs-util.h"
#include "hashmap.h"
#include "hexdecoct.h"
#include "initrd-cpio.h"
#include "io-util.h"
#include "iovec-util.h"
#include "json-util.h"
#include "libmount-util.h"
#include "log.h"
#include "machine-credential.h"
#include "main-func.h"
#include "memfd-util.h"
#include "memory-util.h"
#include "pager.h"
#include "parse-argument.h"
#include "parse-util.h"
#include "pe-addon.h"
#include "polkit-agent.h"
#include "stat-util.h"
#include "string-table.h"
#include "string-util.h"
#include "strv.h"
#include "terminal-util.h"
#include "time-util.h"
#include "tpm2-pcr.h"
#include "tpm2-util.h"
#include "user-util.h"
#include "varlink-io.systemd.Credentials.h"
#include "varlink-util.h"
#include "verbs.h"

typedef enum TranscodeMode {
        TRANSCODE_OFF,
        TRANSCODE_BASE64,
        TRANSCODE_UNBASE64,
        TRANSCODE_HEX,
        TRANSCODE_UNHEX,
        _TRANSCODE_MAX,
        _TRANSCODE_INVALID = -EINVAL,
} TranscodeMode;

static sd_json_format_flags_t arg_json_format_flags = SD_JSON_FORMAT_OFF;
static PagerFlags arg_pager_flags = 0;
static bool arg_legend = true;
static bool arg_system = false;
static TranscodeMode arg_transcode = TRANSCODE_OFF;
static int arg_newline = -1;
static sd_id128_t arg_with_key = _CRED_AUTO;
static const char *arg_tpm2_device = NULL;
static uint32_t arg_tpm2_pcr_mask = UINT32_MAX;
static char *arg_tpm2_public_key = NULL;
static uint32_t arg_tpm2_public_key_pcr_mask = UINT32_MAX;
static char *arg_tpm2_signature = NULL;
static const char *arg_name = NULL;
static bool arg_name_any = false;
static usec_t arg_timestamp = USEC_INFINITY;
static usec_t arg_not_after = USEC_INFINITY;
static bool arg_pretty = false;
static bool arg_quiet = false;
static bool arg_varlink = false;
static uid_t arg_uid = UID_INVALID;
static CredentialFlags arg_credential_flags = 0;
static bool arg_ask_password = true;

STATIC_DESTRUCTOR_REGISTER(arg_tpm2_public_key, freep);
STATIC_DESTRUCTOR_REGISTER(arg_tpm2_signature, freep);

COMMAND(
        "systemd-creds\0",
        "Display and process credentials.",
        .man_page = "systemd-creds(1)",
        .pager_flags = &arg_pager_flags,
);

static const char* transcode_mode_table[_TRANSCODE_MAX] = {
        [TRANSCODE_OFF]      = "off",
        [TRANSCODE_BASE64]   = "base64",
        [TRANSCODE_UNBASE64] = "unbase64",
        [TRANSCODE_HEX]      = "hex",
        [TRANSCODE_UNHEX]    = "unhex",
};

DEFINE_PRIVATE_STRING_TABLE_LOOKUP(transcode_mode, TranscodeMode);

typedef enum CredKeyType {
        CRED_KEY_TYPE_AUTO,
        CRED_KEY_TYPE_AUTO_INITRD,
        CRED_KEY_TYPE_HOST,
        CRED_KEY_TYPE_TPM2,
        CRED_KEY_TYPE_TPM2_PUBLIC,
        CRED_KEY_TYPE_HOST_TPM2,
        CRED_KEY_TYPE_TPM2_HOST,
        CRED_KEY_TYPE_HOST_TPM2_PUBLIC,
        CRED_KEY_TYPE_TPM2_PUBLIC_HOST,
        CRED_KEY_TYPE_NULL,
        CRED_KEY_TYPE_TPM2_ABSENT,
        _CRED_KEY_TYPE_MAX,
        _CRED_KEY_TYPE_INVALID = -EINVAL,
} CredKeyType;

static const char* cred_key_type_table[_CRED_KEY_TYPE_MAX] = {
        [CRED_KEY_TYPE_AUTO]             = "auto",
        [CRED_KEY_TYPE_AUTO_INITRD]      = "auto-initrd",
        [CRED_KEY_TYPE_HOST]             = "host",
        [CRED_KEY_TYPE_TPM2]             = "tpm2",
        [CRED_KEY_TYPE_TPM2_PUBLIC]      = "tpm2-with-public-key",
        [CRED_KEY_TYPE_HOST_TPM2]        = "host+tpm2",
        [CRED_KEY_TYPE_TPM2_HOST]        = "tpm2+host",
        [CRED_KEY_TYPE_HOST_TPM2_PUBLIC] = "host+tpm2-with-public-key",
        [CRED_KEY_TYPE_TPM2_PUBLIC_HOST] = "tpm2-with-public-key+host",
        [CRED_KEY_TYPE_NULL]             = "null",
        [CRED_KEY_TYPE_TPM2_ABSENT]      = "tpm2-absent",  /* legacy alias */
};

DEFINE_PRIVATE_STRING_TABLE_LOOKUP(cred_key_type, CredKeyType);

static sd_id128_t cred_key_id[_CRED_KEY_TYPE_MAX] = {
        [CRED_KEY_TYPE_AUTO]             = _CRED_AUTO,
        [CRED_KEY_TYPE_AUTO_INITRD]      = _CRED_AUTO_INITRD,
        [CRED_KEY_TYPE_HOST]             = CRED_AES256_GCM_BY_HOST,
        [CRED_KEY_TYPE_TPM2]             = CRED_AES256_GCM_BY_TPM2_HMAC_PINNED_SRK,
        [CRED_KEY_TYPE_TPM2_PUBLIC]      = CRED_AES256_GCM_BY_TPM2_HMAC_WITH_PK_PINNED_SRK,
        [CRED_KEY_TYPE_HOST_TPM2]        = CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_PINNED_SRK,
        [CRED_KEY_TYPE_TPM2_HOST]        = CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_PINNED_SRK,
        [CRED_KEY_TYPE_HOST_TPM2_PUBLIC] = CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_WITH_PK_PINNED_SRK,
        [CRED_KEY_TYPE_TPM2_PUBLIC_HOST] = CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_WITH_PK_PINNED_SRK,
        [CRED_KEY_TYPE_NULL]             = CRED_AES256_GCM_BY_NULL,
        [CRED_KEY_TYPE_TPM2_ABSENT]      = CRED_AES256_GCM_BY_NULL,
};

static int open_credential_directory(
                bool encrypted,
                DIR **ret_dir,
                const char **ret_prefix) {

        const char *p;
        DIR *d;
        int r;

        assert(ret_dir);

        if (arg_system)
                /* PID 1 ensures that system credentials are always accessible under the same fixed path. It
                 * will create symlinks if necessary to guarantee that. */
                r = (encrypted ? get_encrypted_system_credentials_dir : get_system_credentials_dir)(&p);
        else
                /* Otherwise take the dirs from the env vars we got passed */
                r = (encrypted ? get_encrypted_credentials_dir : get_credentials_dir)(&p);
        if (r == -ENXIO) /* No environment variable? */
                goto not_found;
        if (r < 0)
                return log_error_errno(r, "Failed to get credentials directory: %m");

        d = opendir(p);
        if (!d) {
                /* No such dir? Then no creds where passed. (We conditionalize this on arg_system, since for
                 * the per-service case a non-existing path would indicate an issue since the env var would
                 * be set incorrectly in that case.) */
                if (arg_system && errno == ENOENT)
                        goto not_found;

                return log_error_errno(errno, "Failed to open credentials directory '%s': %m", p);
        }

        *ret_dir = d;

        if (ret_prefix)
                *ret_prefix = p;

        return 1;

not_found:
        *ret_dir = NULL;

        if (ret_prefix)
                *ret_prefix = NULL;

        return 0;
}

static int is_tmpfs_with_noswap(dev_t devno) {
        _cleanup_(mnt_free_tablep) struct libmnt_table *table = NULL;
        int r;

        r = dlopen_libmount(LOG_DEBUG);
        if (r < 0)
                return r;

        table = sym_mnt_new_table();
        if (!table)
                return -ENOMEM;

        r = sym_mnt_table_parse_mtab(table, /* filename= */ NULL);
        if (r < 0)
                return r;

        struct libmnt_fs *fs = sym_mnt_table_find_devno(table, devno, MNT_ITER_FORWARD);
        if (!fs)
                return -ENODEV;

        r = sym_mnt_fs_get_option(fs, "noswap", /* value= */ NULL, /* valsz= */ NULL);
        if (r < 0)
                return r;

        return r == 0;
}

static int add_credentials_to_table(Table *t, bool encrypted) {
        _cleanup_closedir_ DIR *d = NULL;
        const char *prefix;
        int r;

        assert(t);

        r = open_credential_directory(encrypted, &d, &prefix);
        if (r < 0)
                return r;
        if (!d)
                return 0; /* No creds dir set */

        for (;;) {
                _cleanup_free_ char *j = NULL;
                const char *secure, *secure_color = NULL;
                _cleanup_close_ int fd = -EBADF;
                struct dirent *de;
                struct stat st;

                errno = 0;
                de = readdir_no_dot(d);
                if (!de) {
                        if (errno == 0)
                                break;

                        return log_error_errno(errno, "Failed to read credentials directory: %m");
                }

                if (!IN_SET(de->d_type, DT_REG, DT_UNKNOWN))
                        continue;

                if (!credential_name_valid(de->d_name))
                        continue;

                fd = xopenat(dirfd(d), de->d_name, O_PATH|O_NOFOLLOW);
                if (fd < 0) {
                        if (fd == -ENOENT) /* Vanished by now? */
                                continue;

                        return log_error_errno(fd, "Failed to open credential '%s': %m", de->d_name);
                }

                if (fstat(fd, &st) < 0)
                        return log_error_errno(errno, "Failed to stat credential '%s': %m", de->d_name);

                if (!S_ISREG(st.st_mode))
                        continue;

                if (encrypted) {
                        secure = "encrypted";
                        secure_color = ansi_highlight_green();
                } else if ((st.st_mode & 0377) != 0) {
                        secure = "insecure"; /* Anything that is accessible more than read-only to its owner is insecure */
                        secure_color = ansi_highlight_red();
                } else {
                        struct statfs sfs;
                        if (fstatfs(fd, &sfs) < 0)
                                return log_error_errno(errno, "fstatfs() failed on '%s': %m", de->d_name);

                        bool is_secure;
                        if (is_fs_type(&sfs, RAMFS_MAGIC))
                                is_secure = true; /* ramfs is not swappable, hence "secure" */
                        else if (is_fs_type(&sfs, TMPFS_MAGIC)) {
                                r = is_tmpfs_with_noswap(st.st_dev);
                                if (r < 0)
                                        log_debug_errno(r, "Failed to determine if file system of '%s' has 'noswap' enabled, assuming not: %m", de->d_name);

                                is_secure = r > 0;
                        } else
                                is_secure = false; /* everything else we assume is not "secure" */

                        secure = is_secure ? "secure" : "weak";
                        secure_color = is_secure ? ansi_highlight_green() : ansi_highlight_yellow4();
                }

                j = path_join(prefix, de->d_name);
                if (!j)
                        return log_oom();

                r = table_add_many(
                                t,
                                TABLE_STRING, de->d_name,
                                TABLE_STRING, secure,
                                TABLE_SET_COLOR, secure_color,
                                TABLE_SIZE, (uint64_t) st.st_size,
                                TABLE_STRING, j);
                if (r < 0)
                        return table_log_add_error(r);
        }

        return 1; /* Creds dir set */
}

VERB_DEFAULT_NOARG(verb_list, "list", "Show list of passed credentials");
static int verb_list(int argc, char *argv[], uintptr_t _data, void *userdata) {
        _cleanup_(table_unrefp) Table *t = NULL;
        int r, q;

        t = table_new("name", "secure", "size", "path");
        if (!t)
                return log_oom();

        (void) table_set_align_percent(t, table_get_cell(t, /* row= */ 0, 2), 100);

        r = add_credentials_to_table(t, /* encrypted= */ true);
        if (r < 0)
                return r;

        q = add_credentials_to_table(t, /* encrypted= */ false);
        if (q < 0)
                return q;

        if (r == 0 && q == 0) {
                if (arg_system)
                        return log_error_errno(SYNTHETIC_ERRNO(ENXIO), "No credentials passed to system.");

                return log_error_errno(SYNTHETIC_ERRNO(ENXIO), "No credentials passed. (i.e. $CREDENTIALS_DIRECTORY not set.)");
        }

        if (table_isempty(t) && !sd_json_format_enabled(arg_json_format_flags)) {
                log_info("No credentials");
                return 0;
        }

        return table_print_with_pager(t, arg_json_format_flags, arg_pager_flags, arg_legend);
}

static int transcode(
                const void *input,
                size_t input_size,
                void **ret_output,
                size_t *ret_output_size) {

        int r;

        assert(input);
        assert(input_size);
        assert(ret_output);
        assert(ret_output_size);

        switch (arg_transcode) {

        case TRANSCODE_BASE64: {
                char *buf;
                ssize_t l;

                l = base64mem_full(input, input_size, 79, &buf);
                if (l < 0)
                        return l;

                *ret_output = buf;
                *ret_output_size = l;
                return 0;
        }

        case TRANSCODE_UNBASE64:
                r = unbase64mem_full(input, input_size, /* secure= */ true, ret_output, ret_output_size);
                if (r == -EPIPE) /* Uneven number of chars */
                        return -EINVAL;

                return r;

        case TRANSCODE_HEX: {
                char *buf;

                buf = hexmem(input, input_size);
                if (!buf)
                        return -ENOMEM;

                *ret_output = buf;
                *ret_output_size = input_size * 2;
                return 0;
        }

        case TRANSCODE_UNHEX:
                r = unhexmem_full(input, input_size, /* secure= */ true, ret_output, ret_output_size);
                if (r == -EPIPE) /* Uneven number of chars */
                        return -EINVAL;

                return r;

        default:
                assert_not_reached();
        }
}

static int print_newline(FILE *f, const char *data, size_t l) {
        assert(f);
        assert(data || l == 0);

        /* If turned off explicitly, don't print newline */
        if (arg_newline == 0)
                return 0;

        /* If data already has newline, don't print either */
        if (l > 0 && data[l-1] == '\n')
                return 0;

        /* If not explicitly requested, don't bother if the output is not a tty */
        if (arg_newline < 0) {
                int fd = fileno(f);
                if (fd >= 0 && !isatty_safe(fd))
                        return 0;
        }

        if (fputc('\n', f) == EOF)
                return log_error_errno(errno, "Failed to write trailing newline: %m");

        return 1;
}

static int write_blob(FILE *f, const void *data, size_t size) {
        _cleanup_(erase_and_freep) void *transcoded = NULL;
        int r;

        if (arg_transcode == TRANSCODE_OFF &&
            sd_json_format_enabled(arg_json_format_flags)) {
                _cleanup_(erase_and_freep) char *suffixed = NULL;
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;

                r = make_cstring(data, size, MAKE_CSTRING_REFUSE_TRAILING_NUL, &suffixed);
                if (r < 0)
                        return log_error_errno(r, "Unable to convert binary string to C string: %m");

                r = sd_json_parse(suffixed, SD_JSON_PARSE_SENSITIVE, &v, /* reterr_line= */ NULL, /* reterr_column= */ NULL);
                if (r < 0)
                        return log_error_errno(r, "Failed to parse JSON: %m");

                sd_json_variant_dump(v, arg_json_format_flags, f, /* prefix= */ NULL);
                return 0;
        }

        if (arg_transcode != TRANSCODE_OFF) {
                r = transcode(data, size, &transcoded, &size);
                if (r < 0)
                        return log_error_errno(r, "Failed to transcode data: %m");

                data = transcoded;
        }

        if (fwrite(data, 1, size, f) != size)
                return log_error_errno(SYNTHETIC_ERRNO(EIO), "Failed to write credential data.");

        r = print_newline(f, data, size);
        if (r < 0)
                return r;

        r = fflush_and_check(f);
        if (r < 0)
                return log_error_errno(r, "Failed to flush output: %m");

        return 0;
}

VERB(verb_cat, "cat", "CREDENTIAL...\0", 2, VERB_ANY, 0,
     "Show contents of specified credentials");
static int verb_cat(int argc, char *argv[], uintptr_t _data, void *userdata) {
        usec_t timestamp;
        int r, ret = 0;

        timestamp = arg_timestamp != USEC_INFINITY ? arg_timestamp : now(CLOCK_REALTIME);

        STRV_FOREACH(cn, strv_skip(argv, 1)) {
                _cleanup_(erase_and_freep) void *content = NULL;
                size_t size = 0;
                int encrypted;

                if (!credential_name_valid(*cn)) {
                        RET_GATHER(ret, log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Credential name '%s' is not valid.", *cn));
                        continue;
                }

                /* Look both in regular and in encrypted credentials */
                for (encrypted = 0; encrypted < 2; encrypted++) {
                        _cleanup_closedir_ DIR *d = NULL;

                        r = open_credential_directory(encrypted, &d, /* ret_prefix= */ NULL);
                        if (r < 0)
                                return log_error_errno(r, "Failed to open credentials directory: %m");
                        if (!d) /* Not set */
                                continue;

                        ReadFullFileFlags flags = READ_FULL_FILE_SECURE|READ_FULL_FILE_WARN_WORLD_READABLE;
                        if (encrypted)
                                flags |= READ_FULL_FILE_UNBASE64;

                        r = read_full_file_full(
                                        dirfd(d), *cn,
                                        UINT64_MAX, SIZE_MAX,
                                        flags,
                                        /* bind_name= */ NULL,
                                        (char**) &content, &size);
                        if (r == -ENOENT) /* Not found */
                                continue;
                        if (r >= 0) /* Found */
                                break;

                        RET_GATHER(ret, log_error_errno(r, "Failed to read credential '%s': %m", *cn));
                }

                if (encrypted >= 2) { /* Found nowhere */
                        RET_GATHER(ret, log_error_errno(SYNTHETIC_ERRNO(ENOENT), "Credential '%s' not set.", *cn));
                        continue;
                }

                if (encrypted) {
                        _cleanup_(iovec_done_erase) struct iovec plaintext = {};

                        if (geteuid() != 0)
                                r = ipc_decrypt_credential(
                                                *cn,
                                                timestamp,
                                                uid_is_valid(arg_uid) ? arg_uid : getuid(),
                                                &IOVEC_MAKE(content, size),
                                                arg_credential_flags | CREDENTIAL_ANY_SCOPE,
                                                &plaintext);
                        else
                                r = decrypt_credential_and_warn(
                                                *cn,
                                                timestamp,
                                                arg_tpm2_device,
                                                arg_tpm2_signature,
                                                uid_is_valid(arg_uid) ? arg_uid : getuid(),
                                                &IOVEC_MAKE(content, size),
                                                arg_credential_flags | CREDENTIAL_ANY_SCOPE,
                                                &plaintext);
                        if (r < 0)
                                return r;

                        erase_and_free(content);
                        content = TAKE_PTR(plaintext.iov_base);
                        size = plaintext.iov_len;
                }

                r = write_blob(stdout, content, size);
                if (r < 0)
                        return r;
        }

        return ret;
}

static int read_plaintext(const char *input, struct iovec *ret) {
        _cleanup_(iovec_done_erase) struct iovec plaintext = {};
        int r;

        assert(ret);

        /* Reads a plaintext credential from the specified file, or from stdin if NULL, empty or "-" */

        if (!empty_or_dash(input))
                r = read_full_file_full(
                                AT_FDCWD,
                                input,
                                UINT64_MAX,
                                CREDENTIAL_SIZE_MAX,
                                READ_FULL_FILE_SECURE | READ_FULL_FILE_FAIL_WHEN_LARGER,
                                /* bind_name= */ NULL,
                                (char **) &plaintext.iov_base,
                                &plaintext.iov_len);
        else
                r = read_full_stream_full(
                                stdin,
                                /* filename= */ NULL,
                                UINT64_MAX,
                                CREDENTIAL_SIZE_MAX,
                                READ_FULL_FILE_SECURE | READ_FULL_FILE_FAIL_WHEN_LARGER,
                                (char **) &plaintext.iov_base,
                                &plaintext.iov_len);
        if (r == -E2BIG)
                return log_error_errno(r, "Plaintext too long for credential (allowed size: %zu).", (size_t) CREDENTIAL_SIZE_MAX);
        if (r < 0)
                return log_error_errno(r, "Failed to read plaintext: %m");

        *ret = TAKE_STRUCT(plaintext);
        return 0;
}

VERB(verb_encrypt, "encrypt", "INPUT OUTPUT\0", 3, 3, 0,
     "Encrypt plaintext credential file and write to ciphertext credential file");
static int verb_encrypt(int argc, char *argv[], uintptr_t _data, void *userdata) {
        _cleanup_(iovec_done_erase) struct iovec plaintext = {}, output = {};
        _cleanup_free_ char *base64_buf = NULL, *fname = NULL;
        const char *output_path, *name;
        ssize_t base64_size;
        usec_t timestamp;
        int r;

        assert(argc == 3);

        r = read_plaintext(argv[1], &plaintext);
        if (r < 0)
                return r;

        output_path = empty_or_dash(argv[2]) ? NULL : argv[2];

        if (arg_name_any)
                name = NULL;
        else if (arg_name)
                name = arg_name;
        else if (output_path) {
                r = path_extract_filename(output_path, &fname);
                if (r < 0)
                        return log_error_errno(r, "Failed to extract filename from '%s': %m", output_path);
                if (r == O_DIRECTORY)
                        return log_error_errno(SYNTHETIC_ERRNO(EISDIR), "Path '%s' refers to directory, refusing.", output_path);

                name = fname;
        } else {
                log_warning("No credential name specified, not embedding credential name in encrypted data. (Disable this warning with --name=)");
                name = NULL;
        }

        timestamp = arg_timestamp != USEC_INFINITY ? arg_timestamp : now(CLOCK_REALTIME);

        if (arg_not_after != USEC_INFINITY && arg_not_after <= timestamp)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Credential is invalidated before or when it becomes valid.");

        if (geteuid() != 0 && !sd_id128_equal(arg_with_key, CRED_AES256_GCM_BY_NULL)) {
                (void) polkit_agent_open_if_enabled(BUS_TRANSPORT_LOCAL, arg_ask_password);

                r = ipc_encrypt_credential(
                                name,
                                timestamp,
                                arg_not_after,
                                arg_uid,
                                &plaintext,
                                arg_credential_flags,
                                &output);
        } else
                r = encrypt_credential_and_warn(
                                arg_with_key,
                                name,
                                timestamp,
                                arg_not_after,
                                arg_tpm2_device,
                                arg_tpm2_pcr_mask,
                                arg_tpm2_public_key,
                                arg_tpm2_public_key_pcr_mask,
                                arg_uid,
                                &plaintext,
                                arg_credential_flags,
                                &output);
        if (r < 0)
                return r;

        base64_size = base64mem_full(output.iov_base, output.iov_len, arg_pretty ? 69 : 79, &base64_buf);
        if (base64_size < 0)
                return base64_size;

        /* Pretty print makes sense only if we're printing stuff to stdout
         * and if a cred name is provided via --name= (since we can't use
         * the output file name as the cred name here) */
        if (arg_pretty && !output_path && name) {
                _cleanup_free_ char *escaped = NULL, *indented = NULL, *j = NULL;

                escaped = cescape(name);
                if (!escaped)
                        return log_oom();

                indented = strreplace(base64_buf, "\n", " \\\n        ");
                if (!indented)
                        return log_oom();

                j = strjoin("SetCredentialEncrypted=", escaped, ": \\\n        ", indented, "\n");
                if (!j)
                        return log_oom();

                free_and_replace(base64_buf, j);
        }

        if (output_path)
                r = write_string_file(output_path, base64_buf, WRITE_STRING_FILE_ATOMIC|WRITE_STRING_FILE_CREATE);
        else
                r = write_string_stream(stdout, base64_buf, /* flags= */ 0);
        if (r < 0)
                return log_error_errno(r, "Failed to write result: %m");

        return EXIT_SUCCESS;
}

VERB(verb_decrypt, "decrypt", "INPUT [OUTPUT]\0", 2, 3, 0,
     "Decrypt ciphertext credential file and write to plaintext credential file");
static int verb_decrypt(int argc, char *argv[], uintptr_t _data, void *userdata) {
        _cleanup_(iovec_done_erase) struct iovec input = {}, plaintext = {};
        _cleanup_free_ char *fname = NULL;
        _cleanup_fclose_ FILE *output_file = NULL;
        const char *input_path, *output_path, *name;
        usec_t timestamp;
        FILE *f;
        int r;

        assert(IN_SET(argc, 2, 3));

        input_path = empty_or_dash(argv[1]) ? NULL : argv[1];

        if (input_path)
                r = read_full_file_full(
                                AT_FDCWD,
                                argv[1],
                                UINT64_MAX,
                                CREDENTIAL_ENCRYPTED_SIZE_MAX,
                                READ_FULL_FILE_UNBASE64 | READ_FULL_FILE_FAIL_WHEN_LARGER,
                                /* bind_name= */ NULL,
                                (char **) &input,
                                &input.iov_len);
        else
                r = read_full_stream_full(
                                stdin,
                                /* filename= */ NULL,
                                UINT64_MAX,
                                CREDENTIAL_ENCRYPTED_SIZE_MAX,
                                READ_FULL_FILE_UNBASE64 | READ_FULL_FILE_FAIL_WHEN_LARGER,
                                (char **) &input,
                                &input.iov_len);
        if (r == -E2BIG)
                return log_error_errno(r, "Data too long for encrypted credential (allowed size: %zu).", (size_t) CREDENTIAL_ENCRYPTED_SIZE_MAX);
        if (r < 0)
                return log_error_errno(r, "Failed to read encrypted credential data: %m");

        output_path = (argc < 3 || empty_or_dash(argv[2])) ? NULL : argv[2];

        if (arg_name_any)
                name = NULL;
        else if (arg_name)
                name = arg_name;
        else if (input_path) {
                r = path_extract_filename(input_path, &fname);
                if (r < 0)
                        return log_error_errno(r, "Failed to extract filename from '%s': %m", input_path);
                if (r == O_DIRECTORY)
                        return log_error_errno(SYNTHETIC_ERRNO(EISDIR), "Path '%s' refers to directory, refusing.", input_path);

                name = fname;
        } else {
                log_warning("No credential name specified, not validating credential name embedded in encrypted data. (Disable this warning with --name=.)");
                name = NULL;
        }

        timestamp = arg_timestamp != USEC_INFINITY ? arg_timestamp : now(CLOCK_REALTIME);

        if (geteuid() != 0) {
                (void) polkit_agent_open_if_enabled(BUS_TRANSPORT_LOCAL, arg_ask_password);

                r = ipc_decrypt_credential(
                                name,
                                timestamp,
                                arg_uid,
                                &input,
                                arg_credential_flags,
                                &plaintext);
        } else
                r = decrypt_credential_and_warn(
                                name,
                                timestamp,
                                arg_tpm2_device,
                                arg_tpm2_signature,
                                arg_uid,
                                &input,
                                arg_credential_flags,
                                &plaintext);
        if (r < 0)
                return r;

        if (output_path) {
                output_file = fopen(output_path, "we");
                if (!output_file)
                        return log_error_errno(errno, "Failed to create output file '%s': %m", output_path);

                f = output_file;
        } else
                f = stdout;

        r = write_blob(f, plaintext.iov_base, plaintext.iov_len);
        if (r < 0)
                return r;

        return EXIT_SUCCESS;
}

static bool addon_credential_name_valid(const char *name) {
        /* The credential is stored as "<name>.cred" in the cpio archive, and the kernel silently skips
         * files whose name exceeds NAME_MAX when unpacking it, hence refuse names that would not fit. */
        return credential_name_valid(name) && strlen(name) <= NAME_MAX - STRLEN(".cred");
}

static int make_addon(const char *name, const struct iovec *data, const char *stub, struct iovec *ret) {
        int r;

        assert(addon_credential_name_valid(name));
        assert(data);
        assert(stub);
        assert(ret);

        /* Wraps the plaintext credential in a cpio archive, in the same layout systemd-firstboot uses for
         * its addons, i.e. .extra/system_credentials/<name>.cred, which PID 1 imports into the trusted
         * system credentials. That archive is then placed in the .initrd section of an (unsigned, i.e.
         * only usable via trust on first use) systemd-stub addon. */

        _cleanup_(machine_credential_context_done) MachineCredentialContext creds = {};
        r = machine_credential_add(&creds, name, data->iov_base, data->iov_len);
        if (r < 0)
                return log_error_errno(r, "Failed to add credential '%s': %m", name);

        _cleanup_(iovec_done_erase) struct iovec cpio = {};
        r = initrd_cpio_credentials_to_memory(&creds, &cpio);
        if (r < 0)
                return r;

        /* The PE writer wants a regular file to write to, hence build the addon in a memfd first */
        _cleanup_close_ int fd = memfd_new("addon");
        if (fd < 0)
                return log_error_errno(fd, "Failed to allocate memory file: %m");

        r = pe_addon_make(stub, /* cmdline= */ NULL, &cpio, fd);
        if (r < 0)
                return r;

        char *addon;
        size_t size;
        r = read_full_file_full(
                        fd,
                        /* filename= */ NULL,
                        /* offset= */ 0,
                        SIZE_MAX,
                        READ_FULL_FILE_SECURE,
                        /* bind_name= */ NULL,
                        &addon,
                        &size);
        if (r < 0)
                return log_error_errno(r, "Failed to read addon: %m");

        *ret = IOVEC_MAKE(addon, size);
        return 0;
}

static int addon_name_from_path(const char *path, char **ret) {
        _cleanup_free_ char *fname = NULL;
        int r;

        assert(path);
        assert(ret);

        /* Derives the credential name from the output file name, with the usual addon suffix removed, so
         * that "foo.addon.efi" carries the credential "foo". The suffix is matched case-insensitively, since
         * addons typically live on the (case-insensitive) VFAT file system of the ESP, and systemd-stub
         * matches the suffix case-insensitively too. */

        r = path_extract_filename(path, &fname);
        if (r < 0)
                return log_error_errno(r, "Failed to extract filename from '%s': %m", path);
        if (r == O_DIRECTORY)
                return log_error_errno(SYNTHETIC_ERRNO(EISDIR), "Path '%s' refers to directory, refusing.", path);

        FOREACH_STRING(suffix, ".addon.efi", ".efi") {
                char *e = endswith_no_case(fname, suffix);
                if (e) {
                        *e = 0;
                        break;
                }
        }

        if (!addon_credential_name_valid(fname))
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "Credential name '%s' derived from '%s' is not valid, specify one with --name=.",
                                       fname, path);

        *ret = TAKE_PTR(fname);
        return 0;
}

VERB(verb_make_addon, "make-addon", "INPUT OUTPUT\0", 3, 3, 0,
     "Wrap plaintext credential file in an (unsigned) systemd-stub addon");
static int verb_make_addon(int argc, char *argv[], uintptr_t _data, void *userdata) {
        _cleanup_(iovec_done_erase) struct iovec plaintext = {}, addon = {};
        _cleanup_free_ char *fname = NULL;
        const char *output_path, *name;
        int r;

        assert(argc == 3);

        /* The addon carries the credential in plaintext, hence refuse the options that only make sense
         * when encrypting, rather than silently ignoring them */
        if (!sd_id128_equal(arg_with_key, _CRED_AUTO) || uid_is_valid(arg_uid))
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Addons carry plaintext credentials, --with-key=, -H, -T, --user and --uid= are not supported.");
        if (arg_timestamp != USEC_INFINITY || arg_not_after != USEC_INFINITY)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Addons carry plaintext credentials, --timestamp= and --not-after= are not supported.");
        if (arg_tpm2_device || arg_tpm2_public_key || arg_tpm2_signature)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Addons carry plaintext credentials, --tpm2-device=, --tpm2-public-key= and --tpm2-signature= are not supported.");
        if (arg_pretty)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "--pretty is not supported for addons.");

        output_path = empty_or_dash(argv[2]) ? NULL : argv[2];

        /* The credential name becomes the file name, hence unlike when encrypting, it is mandatory */
        if (arg_name_any)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "A credential name is required for addons, refusing empty --name=.");
        if (arg_name) {
                if (!addon_credential_name_valid(arg_name))
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Credential name '%s' is too long for an addon.", arg_name);

                name = arg_name;
        } else if (output_path) {
                r = addon_name_from_path(output_path, &fname);
                if (r < 0)
                        return r;

                name = fname;
        } else
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "A credential name is required when writing the addon to standard output, specify one with --name=.");

        r = read_plaintext(argv[1], &plaintext);
        if (r < 0)
                return r;

        r = make_addon(name, &plaintext, secure_getenv("SYSTEMD_ADDON_STUB") ?: PE_ADDON_STUB_PATH, &addon);
        if (r < 0)
                return r;

        /* The addon carries the credential in plaintext, hence don't make it readable to anyone else */
        if (output_path)
                r = write_data_file_atomic_at(AT_FDCWD, output_path, &addon, WRITE_DATA_FILE_MODE_0400);
        else
                r = loop_write(STDOUT_FILENO, addon.iov_base, addon.iov_len);
        if (r < 0)
                return log_error_errno(r, "Failed to write addon: %m");

        return EXIT_SUCCESS;
}

VERB_NOARG(verb_setup, "setup",
           "Generate credentials host key, if not existing yet");
static int verb_setup(int argc, char *argv[], uintptr_t _data, void *userdata) {
        _cleanup_(iovec_done_erase) struct iovec host_key = {};
        int r;

        r = get_credential_host_secret(CREDENTIAL_SECRET_GENERATE|CREDENTIAL_SECRET_WARN_NOT_ENCRYPTED, &host_key);
        if (r < 0)
                return log_error_errno(r, "Failed to setup credentials host key: %m");

        log_info("%zu byte credentials host key set up.", host_key.iov_len);

        return EXIT_SUCCESS;
}

/* For backward compatibility. Hidden from help. */
VERB(verb_has_tpm2, "has-tpm2", NULL, VERB_ANY, 1, 0, /* help= */ NULL);
static int verb_has_tpm2(int argc, char *argv[], uintptr_t _data, void *userdata) {
        if (!arg_quiet)
                log_notice("The 'systemd-creds %1$s' command has been replaced by 'systemd-analyze %1$s'. Redirecting invocation.", argv[0]);

        return verb_has_tpm2_generic(arg_quiet);
}

VERB_COMMON_HELP_AUTO();

static int parse_argv(int argc, char *argv[], char ***ret_args) {
        assert(argc >= 0);
        assert(argv);

        OptionParser opts = { argc, argv };
        int r;

        FOREACH_OPTION_OR_RETURN(c, &opts)
                switch (c) {

                OPTION_COMMON_HELP:
                        return command_print_help();

                OPTION_COMMON_VERSION:
                        return version();

                OPTION_COMMON_NO_PAGER:
                        arg_pager_flags |= PAGER_DISABLE;
                        break;

                OPTION_COMMON_NO_LEGEND:
                        arg_legend = false;
                        break;

                OPTION_COMMON_JSON:
                        r = parse_json_argument(opts.arg, &arg_json_format_flags);
                        if (r <= 0)
                                return r;
                        break;

                OPTION_LONG("system", NULL, "Show credentials passed to system"):
                        arg_system = true;
                        break;

                OPTION_LONG("transcode", "METHOD",
                            "Transcode credential data (base64, unbase64, hex, unhex)"):
                        if (streq(opts.arg, "help")) {
                                if (arg_legend)
                                        puts("Supported transcode types:");

                                return DUMP_STRING_TABLE(transcode_mode, TranscodeMode, _TRANSCODE_MAX);
                        }

                        if (parse_boolean(opts.arg) == 0) /* If specified as "false", turn transcoding off */
                                arg_transcode = TRANSCODE_OFF;
                        else {
                                TranscodeMode m;

                                m = transcode_mode_from_string(opts.arg);
                                if (m < 0)
                                        return log_error_errno(m, "Failed to parse transcode mode: %m");

                                arg_transcode = m;
                        }
                        break;

                OPTION_LONG("newline", "auto|yes|no", "Suffix output with newline"):
                        r = parse_tristate_argument_with_auto("--newline=", opts.arg, &arg_newline);
                        if (r < 0)
                                return r;
                        break;

                OPTION('p', "pretty", NULL, "Output as SetCredentialEncrypted= line"):
                        arg_pretty = true;
                        break;

                OPTION_LONG("name", "NAME",
                            "Override filename included in encrypted credential"):
                        if (isempty(opts.arg)) {
                                arg_name = NULL;
                                arg_name_any = true;
                                break;
                        }

                        if (!credential_name_valid(opts.arg))
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Invalid credential name: %s", opts.arg);

                        arg_name = opts.arg;
                        arg_name_any = false;
                        break;

                OPTION_LONG("timestamp", "TIME",
                            "Include specified timestamp in encrypted credential"):
                        r = parse_timestamp(opts.arg, &arg_timestamp);
                        if (r < 0)
                                return log_error_errno(r, "Failed to parse timestamp: %s", opts.arg);
                        break;

                OPTION_LONG("not-after", "TIME",
                            "Include specified invalidation time in encrypted credential"):
                        r = parse_timestamp(opts.arg, &arg_not_after);
                        if (r < 0)
                                return log_error_errno(r, "Failed to parse --not-after= timestamp: %s", opts.arg);
                        break;

                OPTION_LONG("with-key", "KEY",
                            "Which keys to encrypt with (host, tpm2, host+tpm2, null, auto, auto-initrd)"):
                        if (streq(opts.arg, "help")) {
                                if (arg_legend)
                                        puts("Supported key types:");
                                return DUMP_STRING_TABLE(cred_key_type, CredKeyType, _CRED_KEY_TYPE_MAX);
                        }

                        if (isempty(opts.arg))
                                arg_with_key = _CRED_AUTO;
                        else {
                                CredKeyType t = cred_key_type_from_string(opts.arg);
                                if (t < 0)
                                        return log_error_errno(t, "Failed to parse key type: %m");

                                arg_with_key = cred_key_id[t];
                        }
                        break;

                OPTION_SHORT('H', NULL, "Shortcut for --with-key=host"):
                        arg_with_key = CRED_AES256_GCM_BY_HOST;
                        break;

                OPTION_SHORT('T', NULL, "Shortcut for --with-key=tpm2"):
                        arg_with_key = _CRED_AUTO_TPM2;
                        break;

                OPTION_LONG("tpm2-device", "PATH", "Pick TPM2 device"):
                        if (streq(opts.arg, "list"))
                                return tpm2_list_devices(arg_legend, arg_quiet);

                        arg_tpm2_device = streq(opts.arg, "auto") ? NULL : opts.arg;
                        break;

                OPTION_LONG("tpm2-pcrs", "PCR1+PCR2+PCR3+…",
                            "Specify TPM2 PCRs to seal against (fixed hash)"):
                        /* For fixed hash PCR policies only */
                        r = tpm2_parse_pcr_argument_to_mask(opts.arg, &arg_tpm2_pcr_mask);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("tpm2-public-key", "PATH",
                            "Specify PEM certificate to seal against"):
                        r = parse_path_argument(opts.arg, /* suppress_root= */ false, &arg_tpm2_public_key);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("tpm2-public-key-pcrs", "PCR1+PCR2+…",
                            "Specify TPM2 PCRs to seal against (public key)"):
                        /* For public key PCR policies only */
                        r = tpm2_parse_pcr_argument_to_mask(opts.arg, &arg_tpm2_public_key_pcr_mask);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("tpm2-signature", "PATH",
                            "Specify signature for public key PCR policy"):
                        r = parse_path_argument(opts.arg, /* suppress_root= */ false, &arg_tpm2_signature);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("user", NULL, "Select user-scoped credential encryption"):
                        if (!uid_is_valid(arg_uid))
                                arg_uid = getuid();
                        break;

                OPTION_LONG("uid", "UID", "Select user for scoped credentials"):
                        if (isempty(opts.arg))
                                arg_uid = UID_INVALID;
                        else if (streq(opts.arg, "self"))
                                arg_uid = getuid();
                        else {
                                r = get_user_creds(
                                                opts.arg,
                                                /* flags= */ 0,
                                                /* ret_username= */ NULL,
                                                &arg_uid,
                                                /* ret_gid= */ NULL,
                                                /* ret_home= */ NULL,
                                                /* ret_shell= */ NULL);
                                if (r < 0)
                                        return log_error_errno(r, "Failed to resolve user '%s': %s",
                                                               opts.arg, STRERROR_USER(r));
                        }
                        break;

                OPTION_LONG("allow-null", NULL,
                            "Allow decrypting credentials with null key"):
                        arg_credential_flags &= ~CREDENTIAL_REFUSE_NULL;
                        arg_credential_flags |= CREDENTIAL_ALLOW_NULL;
                        break;

                OPTION_LONG("refuse-null", NULL,
                            "Refuse decrypting credentials with null key"):
                        arg_credential_flags |= CREDENTIAL_REFUSE_NULL;
                        arg_credential_flags &= ~CREDENTIAL_ALLOW_NULL;
                        break;

                OPTION_COMMON_NO_ASK_PASSWORD:
                        arg_ask_password = false;
                        break;

                OPTION('q', "quiet", NULL, "Suppress informational messages"):
                        arg_quiet = true;
                        break;

                OPTION_COMMON_INTROSPECT_CLI:
                        return introspect_cli(arg_json_format_flags);
                }

        SET_FLAG(arg_credential_flags, CREDENTIAL_IPC_ALLOW_INTERACTIVE, arg_ask_password);

        if (uid_is_valid(arg_uid)) {
                /* If a UID is specified, then switch to scoped credentials */

                if (sd_id128_equal(arg_with_key, _CRED_AUTO))
                        arg_with_key = _CRED_AUTO_SCOPED;
                else if (sd_id128_in_set(arg_with_key, CRED_AES256_GCM_BY_HOST, CRED_AES256_GCM_BY_HOST_SCOPED))
                        arg_with_key = CRED_AES256_GCM_BY_HOST_SCOPED;
                else if (sd_id128_in_set(arg_with_key, CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC, CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_SCOPED))
                        arg_with_key = CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_SCOPED;
                else if (sd_id128_in_set(arg_with_key, CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_WITH_PK, CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_WITH_PK_SCOPED))
                        arg_with_key = CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_WITH_PK_SCOPED;
                else if (sd_id128_in_set(arg_with_key, CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_PINNED_SRK, CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_SCOPED_PINNED_SRK))
                        arg_with_key = CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_SCOPED_PINNED_SRK;
                else if (sd_id128_in_set(arg_with_key, CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_WITH_PK_PINNED_SRK, CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_WITH_PK_SCOPED_PINNED_SRK))
                        arg_with_key = CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_WITH_PK_SCOPED_PINNED_SRK;
                else
                        return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "Selected key not available in --uid= scoped mode, refusing.");
        }

        if (arg_tpm2_pcr_mask == UINT32_MAX)
                arg_tpm2_pcr_mask = 0;
        if (arg_tpm2_public_key_pcr_mask == UINT32_MAX)
                arg_tpm2_public_key_pcr_mask = UINT32_C(1) << TPM2_PCR_KERNEL_BOOT;

        r = sd_varlink_invocation(SD_VARLINK_ALLOW_ACCEPT);
        if (r < 0)
                return log_error_errno(r, "Failed to check if invoked in Varlink mode: %m");
        arg_varlink = r;

        *ret_args = option_parser_get_args(&opts);
        return 1;
}

#define TIMESTAMP_FRESH_MAX (30*USEC_PER_SEC)

static bool timestamp_is_fresh(usec_t x) {
        usec_t n = now(CLOCK_REALTIME);

        /* We'll only allow unprivileged encryption/decryption for somehwhat "fresh" timestamps */

        if (x > n)
                return x - n <= TIMESTAMP_FRESH_MAX;
        else
                return n - x <= TIMESTAMP_FRESH_MAX;
}

typedef enum CredentialScope {
        CREDENTIAL_SYSTEM,
        CREDENTIAL_USER,
        /* One day we should add more here, for example, per-app/per-service credentials */
        _CREDENTIAL_SCOPE_MAX,
        _CREDENTIAL_SCOPE_INVALID = -EINVAL,
} CredentialScope;

static const char* credential_scope_table[_CREDENTIAL_SCOPE_MAX] = {
        [CREDENTIAL_SYSTEM] = "system",
        [CREDENTIAL_USER]   = "user",
};

DEFINE_PRIVATE_STRING_TABLE_LOOKUP_FROM_STRING(credential_scope, CredentialScope);
static JSON_DISPATCH_ENUM_DEFINE(dispatch_credential_scope, CredentialScope, credential_scope_from_string);

typedef struct MethodEncryptParameters {
        const char *name;
        const char *text;
        struct iovec data;
        uint64_t timestamp;
        uint64_t not_after;
        CredentialScope scope;
        sd_id128_t with_key;
        uid_t uid;
} MethodEncryptParameters;

static void method_encrypt_parameters_done(MethodEncryptParameters *p) {
        assert(p);

        iovec_done_erase(&p->data);
}

static int settle_scope(
                sd_varlink *link,
                CredentialScope *scope,
                uid_t *uid,
                CredentialFlags *flags,
                bool *any_scope_after_polkit) {

        uid_t peer_uid;
        int r;

        assert(link);
        assert(scope);
        assert(uid);
        assert(flags);

        r = sd_varlink_get_peer_uid(link, &peer_uid);
        if (r < 0)
                return r;

        if (*scope < 0) {
                if (uid_is_valid(*uid))
                        *scope = CREDENTIAL_USER;
                else {
                        *scope = CREDENTIAL_SYSTEM;  /* When encrypting, we spit out a system credential */
                        *uid = peer_uid;             /* When decrypting a user credential, use this UID */
                }

                if (peer_uid == 0)
                        *flags |= CREDENTIAL_ANY_SCOPE;

                if (any_scope_after_polkit)
                        *any_scope_after_polkit = true;
        } else if (*scope == CREDENTIAL_USER) {
                if (!uid_is_valid(*uid))
                        *uid = peer_uid;
        } else {
                assert(*scope == CREDENTIAL_SYSTEM);
                if (uid_is_valid(*uid))
                        return sd_varlink_error_invalid_parameter_name(link, "uid");
        }

        return 0;
}

static char normalize_separator(char c) {
        if (IN_SET(c, '-', '+', '_'))
                return '_';

        return c;
}

static bool enum_name_equal(const char *x, const char *y) {
        if (x == y)
                return true;
        if (!x || !y)
                return false;

        for (;; x++, y++) {
                char a = normalize_separator(*x), b = normalize_separator(*y);
                if (a != b)
                        return false;
                if (a == 0)
                        return true;
        }
}

static CredKeyType cred_key_type_from_string_harder(const char *s) {
        if (!s)
                return _CRED_KEY_TYPE_INVALID;

        CredKeyType t = cred_key_type_from_string(s);
        if (t >= 0)
                return t;

        /* Varlink doesn't like dashes and plusses in enum names. Try to match when considering them equal to underscores */
        for (t = 0; t < _CRED_KEY_TYPE_MAX; t++)
                if (enum_name_equal(cred_key_type_table[t], s))
                        return t;

        return _CRED_KEY_TYPE_INVALID;
}

static int dispatch_credential_key_type(
                const char *name,
                sd_json_variant *variant,
                sd_json_dispatch_flags_t flags,
                void *userdata) {

        sd_id128_t *id = ASSERT_PTR(userdata);

        if (sd_json_variant_is_null(variant)) {
                *id = SD_ID128_NULL;
                return 0;
        }

        const char *s = sd_json_variant_string(variant);
        if (isempty(s)) {
                *id = SD_ID128_NULL;
                return 0;
        }

        CredKeyType t = cred_key_type_from_string_harder(s);
        if (t < 0)
                return json_log(variant, flags, t, "JSON field '%s' is not a valid key type.", strna(name));

        *id = cred_key_id[t];
        return 0;
}

static int vl_method_encrypt(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {

        static const sd_json_dispatch_field dispatch_table[] = {
                { "name",      SD_JSON_VARIANT_STRING,        sd_json_dispatch_const_string, offsetof(MethodEncryptParameters, name),      0 },
                { "text",      SD_JSON_VARIANT_STRING,        sd_json_dispatch_const_string, offsetof(MethodEncryptParameters, text),      0 },
                { "data",      SD_JSON_VARIANT_STRING,        json_dispatch_unbase64_iovec,  offsetof(MethodEncryptParameters, data),      0 },
                { "timestamp", _SD_JSON_VARIANT_TYPE_INVALID, sd_json_dispatch_uint64,       offsetof(MethodEncryptParameters, timestamp), 0 },
                { "notAfter",  _SD_JSON_VARIANT_TYPE_INVALID, sd_json_dispatch_uint64,       offsetof(MethodEncryptParameters, not_after), 0 },
                { "scope",     SD_JSON_VARIANT_STRING,        dispatch_credential_scope,     offsetof(MethodEncryptParameters, scope),     0 },
                { "withKey",   SD_JSON_VARIANT_STRING,        dispatch_credential_key_type,  offsetof(MethodEncryptParameters, with_key),  SD_JSON_NULLABLE },
                { "uid",       _SD_JSON_VARIANT_TYPE_INVALID, sd_json_dispatch_uid_gid,      offsetof(MethodEncryptParameters, uid),       0 },
                VARLINK_DISPATCH_POLKIT_FIELD,
                {}
        };
        _cleanup_(method_encrypt_parameters_done) MethodEncryptParameters p = {
                .timestamp = UINT64_MAX,
                .not_after = UINT64_MAX,
                .scope = _CREDENTIAL_SCOPE_INVALID,
                .uid = UID_INVALID,
        };
        _cleanup_(iovec_done) struct iovec output = {};
        Hashmap **polkit_registry = ASSERT_PTR(userdata);
        CredentialFlags cflags = 0;
        bool timestamp_fresh;
        uid_t peer_uid;
        int r;

        assert(link);

        r = sd_varlink_dispatch(link, parameters, dispatch_table, &p);
        if (r != 0)
                return r;

        if (p.name && !credential_name_valid(p.name))
                return sd_varlink_error_invalid_parameter_name(link, "name");
        /* Specifying both or neither the text string and the binary data is not allowed */
        if (!!p.text == !!p.data.iov_base)
                return sd_varlink_error_invalid_parameter_name(link, "data");
        if (p.timestamp == UINT64_MAX) {
                p.timestamp = now(CLOCK_REALTIME);
                timestamp_fresh = true;
        } else
                timestamp_fresh = timestamp_is_fresh(p.timestamp);
        if (p.not_after != UINT64_MAX && p.not_after <= p.timestamp)
                return sd_varlink_error_invalid_parameter_name(link, "notAfter");

        r = settle_scope(link, &p.scope, &p.uid, &cflags, /* any_scope_after_polkit= */ NULL);
        if (r < 0)
                return r;

        r = sd_varlink_get_peer_uid(link, &peer_uid);
        if (r < 0)
                return r;

        bool explicit_system_key = !sd_id128_is_null(p.with_key) &&
                !sd_id128_equal(p.with_key, CRED_AES256_GCM_BY_NULL) &&
                !CRED_KEY_IS_SCOPED(p.with_key);

        /* Map an explicitly requested key to its scoped variant for user scope, like parse_argv()
         * does for --uid=, and refuse keys that have no scoped variant. */
        if (p.scope == CREDENTIAL_USER && !sd_id128_is_null(p.with_key)) {
                if (sd_id128_equal(p.with_key, _CRED_AUTO))
                        p.with_key = _CRED_AUTO_SCOPED;
                else if (sd_id128_in_set(p.with_key, CRED_AES256_GCM_BY_HOST, CRED_AES256_GCM_BY_HOST_SCOPED))
                        p.with_key = CRED_AES256_GCM_BY_HOST_SCOPED;
                else if (sd_id128_in_set(p.with_key, CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC, CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_SCOPED))
                        p.with_key = CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_SCOPED;
                else if (sd_id128_in_set(p.with_key, CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_WITH_PK, CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_WITH_PK_SCOPED))
                        p.with_key = CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_WITH_PK_SCOPED;
                else if (sd_id128_in_set(p.with_key, CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_PINNED_SRK, CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_SCOPED_PINNED_SRK))
                        p.with_key = CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_SCOPED_PINNED_SRK;
                else if (sd_id128_in_set(p.with_key, CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_WITH_PK_PINNED_SRK, CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_WITH_PK_SCOPED_PINNED_SRK))
                        p.with_key = CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_WITH_PK_SCOPED_PINNED_SRK;
                else if (!sd_id128_equal(p.with_key, CRED_AES256_GCM_BY_NULL))
                        return sd_varlink_error_invalid_parameter_name(link, "withKey");
        }

        /* Relax security requirements if peer wants to encrypt credentials for themselves, but only
         * with a user-scoped (or null) key: an explicitly requested system key (host/TPM2) must go
         * through polkit even when the credential is scoped to the peer's own UID. */
        bool own_scope = !explicit_system_key && p.scope == CREDENTIAL_USER && p.uid == peer_uid &&
                (sd_id128_is_null(p.with_key) || CRED_KEY_IS_SCOPED(p.with_key) ||
                 sd_id128_equal(p.with_key, CRED_AES256_GCM_BY_NULL));

        if (!own_scope || !timestamp_fresh) {
                /* Insist on PK if client wants to encrypt for another user or the system, or if the timestamp was explicitly overridden. */
                r = varlink_verify_polkit_async(
                                link,
                                /* bus= */ NULL,
                                "io.systemd.credentials.encrypt",
                                /* details= */ NULL,
                                polkit_registry);
                if (r <= 0)
                        return r;
        }

        r = encrypt_credential_and_warn(
                        sd_id128_is_null(p.with_key) ? (p.scope == CREDENTIAL_USER ? _CRED_AUTO_SCOPED : _CRED_AUTO) : p.with_key,
                        p.name,
                        p.timestamp,
                        p.not_after,
                        arg_tpm2_device,
                        arg_tpm2_pcr_mask,
                        arg_tpm2_public_key,
                        arg_tpm2_public_key_pcr_mask,
                        p.uid,
                        p.text ? &IOVEC_MAKE_STRING(p.text) : &p.data,
                        cflags,
                        &output);
        if (r == -ESRCH)
                return sd_varlink_error(link, "io.systemd.Credentials.NoSuchUser", /* parameters= */ NULL);
        if (r < 0)
                return r;

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *reply = NULL;

        r = sd_json_buildo(&reply, JSON_BUILD_PAIR_IOVEC_BASE64("blob", &output));
        if (r < 0)
                return r;

        /* Let's also mark the (theoretically encrypted) reply as sensitive, in case the NULL encryption scheme was used. */
        sd_json_variant_sensitive(reply);

        return sd_varlink_reply(link, reply);
}

typedef struct MethodDecryptParameters {
        const char *name;
        struct iovec blob;
        uint64_t timestamp;
        CredentialScope scope;
        uid_t uid;
        int allow_null;
} MethodDecryptParameters;

static void method_decrypt_parameters_done(MethodDecryptParameters *p) {
        assert(p);

        iovec_done_erase(&p->blob);
}

static int vl_method_decrypt(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {

        static const sd_json_dispatch_field dispatch_table[] = {
                { "name",      SD_JSON_VARIANT_STRING,        sd_json_dispatch_const_string, offsetof(MethodDecryptParameters, name),       0                 },
                { "blob",      SD_JSON_VARIANT_STRING,        json_dispatch_unbase64_iovec,  offsetof(MethodDecryptParameters, blob),       SD_JSON_MANDATORY },
                { "timestamp", _SD_JSON_VARIANT_TYPE_INVALID, sd_json_dispatch_uint64,       offsetof(MethodDecryptParameters, timestamp),  0                 },
                { "scope",     SD_JSON_VARIANT_STRING,        dispatch_credential_scope,     offsetof(MethodDecryptParameters, scope),      0                 },
                { "uid",       _SD_JSON_VARIANT_TYPE_INVALID, sd_json_dispatch_uid_gid,      offsetof(MethodDecryptParameters, uid),        0                 },
                { "allowNull", SD_JSON_VARIANT_BOOLEAN,       sd_json_dispatch_tristate,     offsetof(MethodDecryptParameters, allow_null), SD_JSON_NULLABLE  },
                VARLINK_DISPATCH_POLKIT_FIELD,
                {}
        };
        _cleanup_(method_decrypt_parameters_done) MethodDecryptParameters p = {
                .timestamp = UINT64_MAX,
                .scope = _CREDENTIAL_SCOPE_INVALID,
                .uid = UID_INVALID,
                .allow_null = -1,
        };
        bool timestamp_fresh, any_scope_after_polkit = false;
        _cleanup_(iovec_done_erase) struct iovec output = {};
        Hashmap **polkit_registry = ASSERT_PTR(userdata);
        CredentialFlags cflags = 0;
        uid_t peer_uid;
        int r;

        assert(link);

        r = sd_varlink_dispatch(link, parameters, dispatch_table, &p);
        if (r != 0)
                return r;

        if (p.name && !credential_name_valid(p.name))
                return sd_varlink_error_invalid_parameter_name(link, "name");
        if (p.timestamp == UINT64_MAX) {
                p.timestamp = now(CLOCK_REALTIME);
                timestamp_fresh = true;
        } else
                timestamp_fresh = timestamp_is_fresh(p.timestamp);

        r = settle_scope(link, &p.scope, &p.uid, &cflags, &any_scope_after_polkit);
        if (r < 0)
                return r;

        if (p.allow_null > 0)
                cflags |= CREDENTIAL_ALLOW_NULL;
        else if (p.allow_null == 0)
                cflags |= CREDENTIAL_REFUSE_NULL;

        r = sd_varlink_get_peer_uid(link, &peer_uid);
        if (r < 0)
                return r;

        /* Relax security requirements if peer wants to encrypt credentials for themselves */
        bool own_scope = p.scope == CREDENTIAL_USER && p.uid == peer_uid;
        bool ask_polkit = !own_scope || !timestamp_fresh;
        for (;;) {
                if (ask_polkit) {
                        r = varlink_verify_polkit_async(
                                        link,
                                        /* bus= */ NULL,
                                        "io.systemd.credentials.decrypt",
                                        /* details= */ NULL,
                                        polkit_registry);
                        if (r <= 0)
                                return r;

                        /* Now that we have authenticated, it's fine to allow unpriv clients access to system secrets */
                        if (any_scope_after_polkit)
                                cflags |= CREDENTIAL_ANY_SCOPE;
                }

                r = decrypt_credential_and_warn(
                                p.name,
                                p.timestamp,
                                arg_tpm2_device,
                                arg_tpm2_signature,
                                p.uid,
                                &p.blob,
                                cflags,
                                &output);
                if (r != -EMEDIUMTYPE || ask_polkit || !any_scope_after_polkit)
                        break;

                /* So the secret was apparently intended for the system. Let's retry decrypting it after
                 * acquiring polkit's permission. */
                ask_polkit = true;
        }

        if (ERRNO_IS_NEG_TPM2_UNSEAL_BAD_PCR(r))
                return sd_varlink_error(link, "io.systemd.Credentials.UnexpectedPCRState", /* parameters= */ NULL);
        if (r < 0) {
                const CredentialsVarlinkError *e = credentials_varlink_error_by_errno(r);
                if (e)
                        return sd_varlink_error(link, e->id, /* parameters= */ NULL);

                return r;
        }

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *reply = NULL;

        r = sd_json_buildo(&reply, JSON_BUILD_PAIR_IOVEC_BASE64("data", &output));
        if (r < 0)
                return r;

        sd_json_variant_sensitive(reply);

        return sd_varlink_reply(link, reply);
}

typedef struct MethodMakeAddonParameters {
        const char *name;
        const char *text;
        struct iovec data;
} MethodMakeAddonParameters;

static void method_make_addon_parameters_done(MethodMakeAddonParameters *p) {
        assert(p);

        iovec_done_erase(&p->data);
}

static int vl_method_make_addon(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {

        static const sd_json_dispatch_field dispatch_table[] = {
                { "name", SD_JSON_VARIANT_STRING, sd_json_dispatch_const_string, offsetof(MethodMakeAddonParameters, name), SD_JSON_MANDATORY },
                { "text", SD_JSON_VARIANT_STRING, sd_json_dispatch_const_string, offsetof(MethodMakeAddonParameters, text), SD_JSON_NULLABLE  },
                { "data", SD_JSON_VARIANT_STRING, json_dispatch_unbase64_iovec,  offsetof(MethodMakeAddonParameters, data), SD_JSON_NULLABLE  },
                {}
        };
        _cleanup_(method_make_addon_parameters_done) MethodMakeAddonParameters p = {};
        _cleanup_(iovec_done_erase) struct iovec addon = {};
        int r;

        assert(link);

        r = sd_varlink_dispatch(link, parameters, dispatch_table, &p);
        if (r != 0)
                return r;

        if (!addon_credential_name_valid(p.name))
                return sd_varlink_error_invalid_parameter_name(link, "name");
        /* Specifying both or neither the text string and the binary data is not allowed */
        if (!!p.text == !!p.data.iov_base)
                return sd_varlink_error_invalid_parameter_name(link, "data");

        const struct iovec *plaintext = p.text ? &IOVEC_MAKE_STRING(p.text) : &p.data;
        if (plaintext->iov_len > CREDENTIAL_SIZE_MAX)
                return sd_varlink_error_invalid_parameter_name(link, p.text ? "text" : "data");

        /* No Polkit authentication needed: this involves no key material and no privileged resources, it
         * merely transforms plaintext the client passed in. For the same reason the stub is not
         * configurable by clients. */
        r = make_addon(p.name, plaintext, PE_ADDON_STUB_PATH, &addon);
        if (r == -ENOENT)
                return sd_varlink_error(link, "io.systemd.Credentials.NoAddonStub", /* parameters= */ NULL);
        if (r < 0)
                return r;

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *reply = NULL;
        r = sd_json_buildo(&reply, JSON_BUILD_PAIR_IOVEC_BASE64("blob", &addon));
        if (r < 0)
                return r;

        /* The addon carries the credential in plaintext */
        sd_json_variant_sensitive(reply);

        return sd_varlink_reply(link, reply);
}

static int vl_server(void) {
        _cleanup_(sd_varlink_server_unrefp) sd_varlink_server *varlink_server = NULL;
        _cleanup_hashmap_free_ Hashmap *polkit_registry = NULL;
        int r;

        /* Invocation as Varlink service */

        r = varlink_server_new(
                        &varlink_server,
                        SD_VARLINK_SERVER_ACCOUNT_UID|SD_VARLINK_SERVER_INHERIT_USERDATA|SD_VARLINK_SERVER_INPUT_SENSITIVE,
                        &polkit_registry);
        if (r < 0)
                return log_error_errno(r, "Failed to allocate Varlink server: %m");

        r = sd_varlink_server_add_interface(varlink_server, &vl_interface_io_systemd_Credentials);
        if (r < 0)
                return log_error_errno(r, "Failed to add Varlink interface: %m");

        r = sd_varlink_server_bind_method_many(
                        varlink_server,
                        "io.systemd.Credentials.Encrypt",   vl_method_encrypt,
                        "io.systemd.Credentials.Decrypt",   vl_method_decrypt,
                        "io.systemd.Credentials.MakeAddon", vl_method_make_addon);
        if (r < 0)
                return log_error_errno(r, "Failed to bind Varlink methods: %m");

        r = sd_varlink_server_loop_auto(varlink_server);
        if (r < 0)
                return log_error_errno(r, "Failed to run Varlink event loop: %m");

        return 0;
}

static int run(int argc, char *argv[]) {
        int r;

        LIBCRYPTO_NOTE(suggested);
        LIBMOUNT_NOTE(recommended);
        TPM2_NOTE(suggested);

        log_setup();

        char **args = NULL;
        r = parse_argv(argc, argv, &args);
        if (r <= 0)
                return r;

        if (arg_varlink)
                return vl_server();

        return dispatch_verb(args, NULL);
}

DEFINE_MAIN_FUNCTION_WITH_POSITIVE_FAILURE(run);
