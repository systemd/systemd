/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <unistd.h>

#include "sd-json.h"

#include "alloc-util.h"
#include "ask-password-api.h"
#include "authenticode.h"
#include "build.h"
#include "copy.h"
#include "crypto-util.h"
#include "data-fd-util.h"
#include "dlopen-note.h"
#include "fd-util.h"
#include "fileio.h"
#include "format-util.h"
#include "fs-util.h"
#include "io-util.h"
#include "log.h"
#include "main-func.h"
#include "parse-argument.h"
#include "pe-binary.h"
#include "string-util.h"
#include "terminal-util.h"
#include "tmpfile-util.h"
#include "verbs.h"

static char *arg_output = NULL;
static char *arg_certificate = NULL;
static CertificateSourceType arg_certificate_source_type = OPENSSL_CERTIFICATE_SOURCE_FILE;
static char *arg_certificate_source = NULL;
static char *arg_private_key = NULL;
static KeySourceType arg_private_key_source_type = OPENSSL_KEY_SOURCE_FILE;
static char *arg_private_key_source = NULL;
static bool arg_prepare_offline_signing = false;
static char *arg_signed_data = NULL;
static char *arg_signed_data_signature = NULL;

STATIC_DESTRUCTOR_REGISTER(arg_output, freep);
STATIC_DESTRUCTOR_REGISTER(arg_certificate, freep);
STATIC_DESTRUCTOR_REGISTER(arg_certificate_source, freep);
STATIC_DESTRUCTOR_REGISTER(arg_private_key, freep);
STATIC_DESTRUCTOR_REGISTER(arg_private_key_source, freep);
STATIC_DESTRUCTOR_REGISTER(arg_signed_data, freep);
STATIC_DESTRUCTOR_REGISTER(arg_signed_data_signature, freep);

COMMAND(
        "systemd-sbsign\0",
        "Sign PE binaries for EFI Secure Boot.",
        .man_page = "systemd-sbsign(1)",
);

VERB_COMMON_HELP_AUTO_HIDDEN();

static int acquire_pe_fd(const char *path) {
        int fd;

        if (path)
                fd = open_seekable_data_fd(AT_FDCWD, path, PE_IMAGE_SIZE_MAX);
        else
                fd = seekable_data_fd(STDIN_FILENO, PE_IMAGE_SIZE_MAX);
        if (fd == -EFBIG)
                return log_error_errno(fd, "PE binary %s is larger than the maximum supported size of %s.",
                                       path ?: "from stdin", FORMAT_BYTES(PE_IMAGE_SIZE_MAX));
        if (fd < 0)
                return log_error_errno(fd, "Failed to open %s: %m", path ?: "stdin");

        return fd;
}

static int parse_argv(int argc, char *argv[], char ***ret_args) {
        assert(argc >= 0);
        assert(argv);
        assert(ret_args);

        OptionParser opts = { argc, argv };
        int r;

        FOREACH_OPTION_OR_RETURN(c, &opts)
                switch (c) {

                OPTION_COMMON_HELP:
                        return command_print_help();

                OPTION_COMMON_VERSION:
                        return version();

                OPTION_LONG("output", "PATH",
                            "Where to write the signed PE binary, or '-' for stdout"):
                        if (streq(opts.arg, "-"))
                                r = free_and_strdup_warn(&arg_output, opts.arg);
                        else
                                r = parse_path_argument(opts.arg, /* suppress_root= */ false, &arg_output);
                        if (r < 0)
                                return r;

                        break;

                OPTION_COMMON_CERTIFICATE("PEM certificate to use for signing"):
                        r = free_and_strdup_warn(&arg_certificate, opts.arg);
                        if (r < 0)
                                return r;
                        break;

                OPTION_COMMON_CERTIFICATE_SOURCE:
                        r = parse_openssl_certificate_source_argument(
                                        opts.arg,
                                        &arg_certificate_source,
                                        &arg_certificate_source_type);
                        if (r < 0)
                                return r;
                        break;

                OPTION_COMMON_PRIVATE_KEY("Private key (PEM) to sign with"):
                        r = free_and_strdup_warn(&arg_private_key, opts.arg);
                        if (r < 0)
                                return r;

                        break;

                OPTION_COMMON_PRIVATE_KEY_SOURCE:
                        r = parse_openssl_key_source_argument(
                                        opts.arg,
                                        &arg_private_key_source,
                                        &arg_private_key_source_type);
                        if (r < 0)
                                return r;

                        break;

                OPTION_LONG("prepare-offline-signing", NULL, /* help= */ NULL):
                        arg_prepare_offline_signing = true;
                        break;

                OPTION_LONG("signed-data", "PATH", /* help= */ NULL):
                        r = parse_path_argument(opts.arg, /* suppress_root= */ false, &arg_signed_data);
                        if (r < 0)
                                return r;

                        break;

                OPTION_LONG("signed-data-signature", "PATH", /* help= */ NULL):
                        r = parse_path_argument(opts.arg, /* suppress_root= */ false, &arg_signed_data_signature);
                        if (r < 0)
                                return r;

                        break;

                OPTION_COMMON_INTROSPECT_CLI:
                        return introspect_cli(SD_JSON_FORMAT_OFF);
                }

        if (arg_private_key_source && !arg_certificate)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "When using --private-key-source=, --certificate= must be specified.");

        if (!!arg_signed_data != !!arg_signed_data_signature)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "--signed-data= and --signed-data-signature= must always be used together.");

        if (arg_prepare_offline_signing && (arg_private_key || arg_signed_data || arg_signed_data_signature))
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "--prepare-offline-signing cannot be used with --private-key=, --signed-data= or --signed-data-signature=");

        *ret_args = option_parser_get_args(&opts);
        return 1;
}

static int finalize_output(int fd, const char *tmp, bool to_stdout) {
        int r;

        assert(fd >= 0);

        if (to_stdout) {
                if (lseek(fd, 0, SEEK_SET) < 0)
                        return log_error_errno(errno, "Failed to seek to beginning of temporary file: %m");

                r = copy_bytes(fd, STDOUT_FILENO, UINT64_MAX, /* copy_flags= */ 0);
                if (r < 0)
                        return log_error_errno(r, "Failed to write to stdout: %m");

                return 0;
        }

        r = link_tmpfile(fd, tmp, arg_output, LINK_TMPFILE_REPLACE|LINK_TMPFILE_SYNC);
        if (r < 0)
                return log_error_errno(r, "Failed to link temporary file to %s: %m", arg_output);

        return 0;
}

VERB(verb_sign, "sign", "[BINARY]\0", VERB_ANY, 2, 0,
     "Sign the given binary for EFI Secure Boot");
static int verb_sign(int argc, char *argv[], uintptr_t _data, void *userdata) {
        _cleanup_(openssl_ask_password_ui_freep) OpenSSLAskPasswordUI *ui = NULL;
        _cleanup_(EVP_PKEY_freep) EVP_PKEY *private_key = NULL;
        _cleanup_(X509_freep) X509 *certificate = NULL;
        _cleanup_(x509_attribute_free_manyp) STACK_OF(X509_ATTRIBUTE) *signed_attributes = NULL;
        _cleanup_(iovec_done) struct iovec signed_attributes_signature = {};
        const char *input = argc >= 2 ? argv[1] : NULL;
        int r;

        r = dlopen_libcrypto(LOG_ERR);
        if (r < 0)
                return r;

        if (!input && isatty_safe(STDIN_FILENO))
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "No input file specified and stdin is a terminal, refusing.");

        if (!arg_certificate)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "No certificate specified, use --certificate=");

        if (!arg_private_key && !arg_signed_data_signature && !arg_prepare_offline_signing)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "No private key or signed data signature specified, use --private-key= or --signed-data-signature=.");

        if (!arg_output)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "No output specified, use --output=");

        bool to_stdout = streq(arg_output, "-");
        if (to_stdout && isatty_safe(STDOUT_FILENO))
                return log_error_errno(SYNTHETIC_ERRNO(EBADF), "Refusing to write output to a TTY.");

        if (arg_certificate_source_type == OPENSSL_CERTIFICATE_SOURCE_FILE) {
                r = parse_path_argument(arg_certificate, /* suppress_root= */ false, &arg_certificate);
                if (r < 0)
                        return r;
        }

        if (arg_private_key && arg_private_key_source_type == OPENSSL_KEY_SOURCE_FILE) {
                r = parse_path_argument(arg_private_key, /* suppress_root= */ false, &arg_private_key);
                if (r < 0)
                        return r;
        }

        r = openssl_load_key_pair(
                        arg_private_key_source_type,
                        arg_private_key_source,
                        arg_private_key,
                        arg_certificate_source_type,
                        arg_certificate_source,
                        arg_certificate,
                        /* public_key= */ NULL,
                        ASK_PASSWORD_PRIVATE_KEY_PIN("sbsign", arg_private_key),
                        &private_key,
                        &certificate,
                        /* ret_public_key= */ NULL,
                        &ui);
        if (r < 0)
                return r;

        if (arg_signed_data) {
                _cleanup_free_ void *content = NULL;
                size_t contentsz;

                r = read_full_file(arg_signed_data, (char**) &content, &contentsz);
                if (r < 0)
                        return log_error_errno(r, "Failed to read signed attributes file '%s': %m", arg_signed_data);

                const uint8_t *p = content;
                if (!sym_ASN1_item_d2i((ASN1_VALUE **) &signed_attributes, &p, contentsz, sym_PKCS7_ATTR_SIGN_it()))
                        return log_openssl_errors(LOG_ERR, "Failed to parse signed attributes");
        }

        if (arg_signed_data_signature) {
                _cleanup_free_ void *content = NULL;
                size_t contentsz;

                r = read_full_file(arg_signed_data_signature, (char**) &content, &contentsz);
                if (r < 0)
                        return log_error_errno(r, "Failed to read signed attributes signature file '%s': %m", arg_signed_data_signature);
                if (contentsz == 0)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Signed attributes signature file '%s' is empty.", arg_signed_data_signature);

                signed_attributes_signature = IOVEC_MAKE(TAKE_PTR(content), contentsz);
        }

        _cleanup_close_ int srcfd = acquire_pe_fd(input);
        if (srcfd < 0)
                return srcfd;

        const char *output_name = to_stdout ? "stdout" : arg_output;

        _cleanup_(unlink_and_freep) char *tmp = NULL;
        _cleanup_close_ int dstfd = -EBADF;
        if (to_stdout)
                dstfd = open_tmpfile_unlinkable(/* directory= */ NULL, O_RDWR);
        else
                dstfd = open_tmpfile_linkable(arg_output, O_RDWR, &tmp);
        if (dstfd < 0)
                return log_error_errno(dstfd, "Failed to open temporary file: %m");

        if (!to_stdout) {
                r = fchmod_umask(dstfd, 0666);
                if (r < 0)
                        log_debug_errno(r, "Failed to change temporary file mode: %m");
        }

        if (arg_prepare_offline_signing) {
                _cleanup_free_ void *pehash = NULL;
                size_t pehashsz;
                r = pe_hash(srcfd, sym_EVP_sha256(), &pehash, &pehashsz);
                if (r < 0)
                        return log_error_errno(r, "Failed to hash PE binary: %m");

                _cleanup_free_ uint8_t *idcraw = NULL;
                size_t idcrawsz = 0; /* avoid false maybe-uninitialized warning */
                r = authenticode_spc_indirect_data_content_new(pehash, pehashsz, &idcraw, &idcrawsz);
                if (r < 0)
                        return log_error_errno(r, "Failed to create SpcIndirectDataContent: %m");

                _cleanup_(PKCS7_freep) PKCS7 *p7 = NULL;
                PKCS7_SIGNER_INFO *si = NULL; /* avoid false maybe-uninitialized warning */
                r = authenticode_pkcs7_new(certificate, private_key, signed_attributes, &p7, &si);
                if (r < 0)
                        return log_error_errno(r, "Failed to create PKCS#7 signing context: %m");

                TAKE_PTR(signed_attributes);

                _cleanup_(BIO_free_allp) BIO *bio = NULL;
                r = authenticode_pkcs7_data_bio(p7, idcraw, idcrawsz, &bio);
                if (r < 0)
                        return log_error_errno(r, "Failed to populate PKCS#7 data: %m");

                r = authenticode_pkcs7_add_digest_attribute(bio, si);
                if (r < 0)
                        return log_error_errno(r, "Failed to add digest attribute: %m");

                _cleanup_free_ unsigned char *abuf = NULL;
                int alen = sym_ASN1_item_i2d((ASN1_VALUE *)si->auth_attr, &abuf, sym_PKCS7_ATTR_SIGN_it());
                if (alen < 0 || !abuf)
                        return log_openssl_errors(LOG_ERR, "Failed to convert signed attributes ASN.1 to DER");

                r = loop_write(dstfd, abuf, alen);
                if (r < 0)
                        return log_error_errno(r, "Failed to write PKCS#7 DER-encoded signed attributes blob to temporary file: %m");

                r = finalize_output(dstfd, tmp, to_stdout);
                if (r < 0)
                        return r;

                log_info("Wrote PKCS#7 DER-encoded signed attributes blob to %s", output_name);
                return 0;
        }

        /* For a regular file on stdin, srcfd shares the file offset with stdin, which might not be at the
         * beginning. pe_hash() reads from offset 0, so copy from there as well. */
        uint64_t offset = 0;
        r = copy_bytes_offset(srcfd, &offset, dstfd, /* toffset= */ NULL, UINT64_MAX, /* copy_flags= */ 0);
        if (r < 0)
                return log_error_errno(r, "Failed to copy PE binary to temporary file: %m");

        r = authenticode_sign_pe_full(dstfd, certificate, private_key, &signed_attributes, &signed_attributes_signature);
        if (r < 0)
                return log_error_errno(r, "Failed to sign PE binary: %m");

        r = finalize_output(dstfd, tmp, to_stdout);
        if (r < 0)
                return r;

        log_info("Wrote signed PE binary to %s", output_name);
        return 0;
}

static int run(int argc, char *argv[]) {
        int r;

        LIBCRYPTO_NOTE(required);

        log_setup();

        char **args = NULL;
        r = parse_argv(argc, argv, &args);
        if (r <= 0)
                return r;

        return dispatch_verb(args, NULL);
}

DEFINE_MAIN_FUNCTION(run);
