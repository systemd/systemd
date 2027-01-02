/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-json.h"
#include "sd-messages.h"
#include "sd-varlink.h"

#include "alloc-util.h"
#include "argv-util.h"
#include "build.h"
#include "crypto-util.h"
#include "dlopen-note.h"
#include "efi-loader.h"
#include "escape.h"
#include "json-util.h"
#include "main-func.h"
#include "parse-argument.h"
#include "pcrextend-util.h"
#include "proc-cmdline.h"
#include "string-table.h"
#include "string-util.h"
#include "strv.h"
#include "tpm2-pcr.h"
#include "tpm2-util.h"
#include "user-record.h"
#include "user-util.h"
#include "userdb.h"
#include "varlink-io.systemd.PCRExtend.h"
#include "varlink-util.h"
#include "verbs.h"

static bool arg_graceful = false;
static char *arg_tpm2_device = NULL;
static char **arg_banks = NULL;
static char *arg_file_system = NULL;
static bool arg_machine_id = false;
static bool arg_product_id = false;
static UserRecord *arg_login = NULL;
static uint32_t arg_pcr_mask = 0;
static char *arg_nvpcr_name = NULL;
static bool arg_varlink = false;
static Tpm2UserspaceEventType arg_event_type = _TPM2_USERSPACE_EVENT_TYPE_INVALID;

STATIC_DESTRUCTOR_REGISTER(arg_banks, strv_freep);
STATIC_DESTRUCTOR_REGISTER(arg_tpm2_device, freep);
STATIC_DESTRUCTOR_REGISTER(arg_file_system, freep);
STATIC_DESTRUCTOR_REGISTER(arg_nvpcr_name, freep);
STATIC_DESTRUCTOR_REGISTER(arg_login, user_record_unrefp);

COMMAND(
        "systemd-pcrextend\0",
        "Extend a TPM2 PCR with boot phase, machine ID, file system ID or user record.",
        .argspec =
                "WORD\0"
                "--file-system=PATH\0"
                "--machine-id\0"
                "--product-id\0"
                "--login=UID|USER\0",
        .man_page = "systemd-pcrextend(8)",
);

#define EXTENSION_STRING_SAFE_LIMIT 1024

/* The policy configured via the "systemd.pcrosseparator=" kernel command line option: which of the OS
 * separator measurements should actually be made. */
typedef enum OsSeparatorMode {
        OS_SEPARATOR_NO,          /* Make no OS separator measurement at all. */
        OS_SEPARATOR_PRE_INITRD,  /* Measure the "os-separator" when the initrd initializes. */
        OS_SEPARATOR_POST_INITRD, /* Measure the "os-initrd-separator" when the initrd transitions into the host OS. */
        OS_SEPARATOR_BOTH,        /* Make both of the above measurements. */
        _OS_SEPARATOR_MODE_MAX,
        _OS_SEPARATOR_MODE_INVALID = -EINVAL,
} OsSeparatorMode;

static const char* const os_separator_mode_table[_OS_SEPARATOR_MODE_MAX] = {
        [OS_SEPARATOR_NO]          = "no",
        [OS_SEPARATOR_PRE_INITRD]  = "pre-initrd",
        [OS_SEPARATOR_POST_INITRD] = "post-initrd",
        [OS_SEPARATOR_BOTH]        = "both",
};

/* A true boolean maps to the default "pre-initrd" behaviour, a false boolean to "no" (index 0). */
DEFINE_PRIVATE_STRING_TABLE_LOOKUP_FROM_STRING_WITH_BOOLEAN(os_separator_mode, OsSeparatorMode, OS_SEPARATOR_PRE_INITRD);

#define OS_SEPARATOR_MODE_DEFAULT OS_SEPARATOR_PRE_INITRD

static int os_separator_mode_from_cmdline(OsSeparatorMode *ret) {
        _cleanup_free_ char *value = NULL;
        int r;

        assert(ret);

        r = proc_cmdline_get_key("systemd.pcrosseparator", PROC_CMDLINE_STRIP_RD_PREFIX, &value);
        if (r < 0)
                return log_error_errno(r, "Failed to read systemd.pcrosseparator= kernel command line option: %m");
        if (r == 0 || !value) {
                *ret = OS_SEPARATOR_MODE_DEFAULT;
                return 0;
        }

        OsSeparatorMode m = os_separator_mode_from_string(value);
        if (m < 0) {
                log_warning("Invalid systemd.pcrosseparator= value '%s', using default.", value);
                *ret = OS_SEPARATOR_MODE_DEFAULT;
                return 0;
        }

        *ret = m;
        return 0;
}

/* Returns whether the OS separator measurement with the given event type is enabled by the configured
 * "systemd.pcrosseparator=" policy. */
static bool os_separator_mode_enables(OsSeparatorMode mode, Tpm2UserspaceEventType event) {
        switch (event) {
        case TPM2_EVENT_OS_SEPARATOR:
                return IN_SET(mode, OS_SEPARATOR_PRE_INITRD, OS_SEPARATOR_BOTH);
        case TPM2_EVENT_OS_INITRD_SEPARATOR:
                return IN_SET(mode, OS_SEPARATOR_POST_INITRD, OS_SEPARATOR_BOTH);
        default:
                assert_not_reached();
        }
}

/* Returns true if the OS separator measurement with the given event type should be skipped. The
 * "systemd.pcrosseparator=" kernel command line option is only honored for invocations by systemd (i.e. the
 * "systemd-pcrosseparator.service" unit), so that a manual "systemd-pcrextend" call is never silently
 * skipped. For non-separator event types this is always false. */
static int os_separator_measurement_skip(Tpm2UserspaceEventType event, bool *ret) {
        OsSeparatorMode mode;
        int r;

        assert(ret);

        if (!IN_SET(event, TPM2_EVENT_OS_SEPARATOR, TPM2_EVENT_OS_INITRD_SEPARATOR) || !invoked_by_systemd()) {
                *ret = false;
                return 0;
        }

        r = os_separator_mode_from_cmdline(&mode);
        if (r < 0)
                return r;

        *ret = !os_separator_mode_enables(mode, event);
        return 0;
}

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

                OPTION_LONG("bank", "DIGEST", "Select TPM PCR bank (SHA1, SHA256)"): {
                        const EVP_MD *implementation;

                        r = dlopen_libcrypto(LOG_ERR);
                        if (r < 0)
                                return r;

                        implementation = sym_EVP_get_digestbyname(opts.arg);
                        if (!implementation)
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Unknown bank '%s', refusing.", opts.arg);

                        if (strv_extend(&arg_banks, sym_EVP_MD_get0_name(implementation)) < 0)
                                return log_oom();

                        break;
                }

                OPTION_LONG("pcr", "INDEX", "Select TPM PCR index (0…23)"):
                        if (isempty(opts.arg)) {
                                arg_pcr_mask = 0;
                                break;
                        }

                        r = tpm2_pcr_index_from_string(opts.arg);
                        if (r < 0)
                                return log_error_errno(r, "Failed to parse PCR index: %s", opts.arg);

                        arg_pcr_mask |= INDEX_TO_MASK(uint32_t, r);
                        break;

                OPTION_LONG("nvpcr", "NAME", "Select TPM PCR mode nvindex name"):
                        if (!tpm2_nvpcr_name_is_valid(opts.arg))
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "NvPCR name is not valid: %s", opts.arg);

                        r = free_and_strdup_warn(&arg_nvpcr_name, opts.arg);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("tpm2-device", "PATH", "Use specified TPM2 device"): {
                        _cleanup_free_ char *device = NULL;

                        if (streq(opts.arg, "list"))
                                return tpm2_list_devices(/* legend= */ true, /* quiet= */ false);

                        if (!streq(opts.arg, "auto")) {
                                device = strdup(opts.arg);
                                if (!device)
                                        return log_oom();
                        }

                        free_and_replace(arg_tpm2_device, device);
                        break;
                }

                OPTION_LONG("graceful", NULL,
                            "Exit gracefully if no TPM2 device is found"):
                        arg_graceful = true;
                        break;

                OPTION_LONG("file-system", "PATH",
                            "Measure UUID/labels of file system into PCR 15"):
                        r = parse_path_argument(opts.arg, /* suppress_root= */ false, &arg_file_system);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("machine-id", NULL, "Measure machine ID into PCR 15"):
                        arg_machine_id = true;
                        break;

                OPTION_LONG("product-id", NULL,
                            "Measure SMBIOS product ID into NvPCR 'hardware'"):
                        arg_product_id = true;
                        break;

                OPTION_LONG("login", "UID|USER",
                            "Measure a user's record into NvPCR 'login'"): {
                        _cleanup_(user_record_unrefp) UserRecord *ur = NULL;

                        r = userdb_by_name(opts.arg, /* match= */ NULL, USERDB_PARSE_NUMERIC|USERDB_SUPPRESS_SHADOW, &ur);
                        if (r < 0)
                                return log_error_errno(r, "Failed to look up user '%s': %s", opts.arg, STRERROR_USER(r));

                        user_record_unref(arg_login);
                        arg_login = TAKE_PTR(ur);
                        break;
                }

                OPTION_LONG("event-type", "TYPE",
                            "Event type to include in the event log"):
                        if (streq(opts.arg, "help"))
                                return DUMP_STRING_TABLE(tpm2_userspace_event_type, Tpm2UserspaceEventType, _TPM2_USERSPACE_EVENT_TYPE_MAX);

                        arg_event_type = tpm2_userspace_event_type_from_string(opts.arg);
                        if (arg_event_type < 0)
                                return log_error_errno(arg_event_type, "Failed to parse --event-type= argument: %s", opts.arg);
                        break;

                OPTION_COMMON_INTROSPECT_CLI:
                        return introspect_cli(SD_JSON_FORMAT_OFF);
                }

        /* Suppress duplicates: otherwise we'd extend the same bank twice, and write a measurement log
         * record listing the same digest twice, which readers refuse. */
        strv_sort_uniq(arg_banks);

        if (!!arg_file_system + arg_machine_id + arg_product_id + !!arg_login > 1)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "--file-system=, --machine-id, --product-id, --login= may not be combined.");

        if (arg_pcr_mask != 0 && arg_nvpcr_name)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "--pcr= and --nvpcr= may not be combined.");

        r = sd_varlink_invocation(SD_VARLINK_ALLOW_ACCEPT);
        if (r < 0)
                return log_error_errno(r, "Failed to check if invoked in Varlink mode: %m");
        if (r > 0)
                arg_varlink = true;
        else if (arg_pcr_mask == 0 && !arg_nvpcr_name) {
                arg_pcr_mask =
                        (arg_file_system || arg_machine_id) ? INDEX_TO_MASK(uint32_t, TPM2_PCR_SYSTEM_IDENTITY) : /* → PCR 15 */
                              (arg_product_id || arg_login) ? 0 :                                                 /* → NvPCR */
                                                              INDEX_TO_MASK(uint32_t, TPM2_PCR_KERNEL_BOOT);      /* → PCR 11 */

                r = free_and_strdup_warn(&arg_nvpcr_name,
                                         arg_product_id  ? "hardware" :
                                         arg_login       ? "login" :
                                                           NULL);
                if (r < 0)
                        return r;
        }

        *ret_args = option_parser_get_args(&opts);
        return 1;
}

static int determine_banks(Tpm2Context *c, uint32_t target_pcr_mask) {
        _cleanup_strv_free_ char **l = NULL;
        int r;

        assert(c);

        if (!strv_isempty(arg_banks)) /* Explicitly configured? Then use that */
                return 0;

        r = tpm2_get_good_pcr_banks_strv(c, target_pcr_mask, &l);
        if (r < 0)
                return log_error_errno(r, "Could not verify pcr banks: %m");

        return strv_free_and_replace(arg_banks, l);
}

static int escape_and_truncate_data(const struct iovec *data, char **ret) {
        _cleanup_free_ char *safe = NULL;

        assert(data);
        assert(iovec_is_valid(data));
        assert(ret);

        if (data->iov_len > EXTENSION_STRING_SAFE_LIMIT) {
                safe = cescape_length(data->iov_base, EXTENSION_STRING_SAFE_LIMIT);
                if (!safe)
                        return -ENOMEM;

                if (!strextend(&safe, "..."))
                        return -ENOMEM;
        } else {
                safe = cescape_length(data->iov_base, data->iov_len);
                if (!safe)
                        return -ENOMEM;
        }

        *ret = TAKE_PTR(safe);
        return 0;
}

static int tpm2_context_new_for_measurement(Tpm2Context **ret) {
        int r;

        assert(ret);

        /* Wrapper around tpm2_context_new_or_warn() that translates a missing TPM device from -ENOENT to
         * -EOPNOTSUPP, for two reasons:
         *
         *  - It disambiguates -ENOENT on the NvPCR path. There -ENOENT also means "no such NvPCR definition"
         *    (from tpm2_nvpcr_extend_bytes() → nvpcr_data_load()), which vl_method_extend() maps to the
         *    io.systemd.PCRExtend.NoSuchNvPCR error. If "no TPM device" stayed -ENOENT it would be
         *    misreported as a missing NvPCR definition. So we keep each errno single-meaning: -ENOENT = "no
         *    such NvPCR definition", -EOPNOTSUPP = "TPM cannot be used for this measurement" (also what
         *    tpm2_context_new_or_warn() already returns for missing crypto / an OpenSSL-less build, and what
         *    extend_pcr_now() returns when no PCR bank is enabled).
         *
         *  - It lets the --graceful skip in run() match a single errno (-EOPNOTSUPP).
         *
         * We deliberately translate *only* -ENOENT here, not every "TPM unusable" errno:
         *
         *  - Genuine absence (no TPM hardware, no tpm2 libraries) never reaches this point under --graceful:
         *    run() bails out earlier at the tpm2_is_mostly_supported() guard, which requires the kernel
         *    driver + tpm subsystem + libtss2 esys/rc/mu. So broadening the set buys nothing for the common
         *    "no TPM" case.
         *
         *  - -ENOPKG (TCTI driver libtss2-tcti-device.so.0 not loadable) can therefore only happen when the
         *    rest of the stack *is* present — i.e. a half-installed tpm2-tss, a misconfiguration.
         *
         *  - -ENOTRECOVERABLE (TCTI/Esys init or TPM startup failed) means a TPM is present but
         *    malfunctioning.
         *
         * Both of the latter are real faults we want to surface and fail on, not silently skip:
         * --graceful's contract is "no TPM2 device is found", i.e. absence, not breakage. -EINVAL (bad
         * device string), -ENOMEM, etc. likewise stay hard errors. */

        r = tpm2_context_new_or_warn(arg_tpm2_device, ret);
        if (r == -ENOENT)
                return -EOPNOTSUPP;

        return r;
}

static int extend_pcr_now(
                uint32_t pcr_mask,
                const struct iovec *data,
                const struct iovec *secret,
                Tpm2UserspaceEventType event) {

        _cleanup_(tpm2_context_unrefp) Tpm2Context *c = NULL;
        int r;

        assert(pcr_mask != 0);

        r = tpm2_context_new_for_measurement(&c);
        if (r < 0)
                return r;

        r = determine_banks(c, pcr_mask);
        if (r < 0)
                return r;
        if (strv_isempty(arg_banks)) /* Still none? */
                return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "Found a TPM2 without enabled PCR banks. Can't operate.");

        _cleanup_free_ char *joined_banks = NULL;
        joined_banks = strv_join(arg_banks, ", ");
        if (!joined_banks)
                return log_oom();

        _cleanup_free_ char *safe = NULL;
        if (escape_and_truncate_data(data, &safe) < 0)
                return log_oom();

        BIT_FOREACH(pcr, pcr_mask) {
                log_debug("Measuring '%s' into PCR index %i, banks %s.", safe, pcr, joined_banks);

                r = tpm2_pcr_extend_bytes(c, arg_banks, pcr, data, secret, event, safe);
                if (r < 0)
                        return log_error_errno(r, "Could not extend PCR: %m");

                log_struct(LOG_INFO,
                           LOG_MESSAGE_ID(SD_MESSAGE_TPM_PCR_EXTEND_STR),
                           LOG_MESSAGE("Extended PCR index %i with '%s' (banks %s).", pcr, safe, joined_banks),
                           LOG_ITEM("MEASURING=%s", safe),
                           LOG_ITEM("PCR=%i", pcr),
                           LOG_ITEM("BANKS=%s", joined_banks));
        }

        return 0;
}

static int extend_nvpcr_now(
                const char *name,
                const struct iovec *data,
                const struct iovec *secret,
                Tpm2UserspaceEventType event) {

        _cleanup_(tpm2_context_unrefp) Tpm2Context *c = NULL;
        int r;

        assert(name);

        r = tpm2_context_new_for_measurement(&c);
        if (r < 0)
                return r;

        _cleanup_free_ char *safe = NULL;
        if (escape_and_truncate_data(data, &safe) < 0)
                return log_oom();

        log_debug("Measuring '%s' into NvPCR index '%s'.", safe, name);

        r = tpm2_nvpcr_extend_bytes(
                        c,
                        /* session= */ NULL,
                        name,
                        data,
                        secret,
                        event,
                        safe);
        if (r == -ENOBUFS)
                return r; /* NV space exhausted; let caller handle gracefully */
        if (r == -ENETDOWN)
                return log_error_errno(r, "NvPCR '%s' is not initialized, cannot extend it.", name);
        if (r < 0)
                return log_error_errno(r, "Could not extend NvPCR: %m");

        log_struct(LOG_INFO,
                   "MESSAGE_ID=" SD_MESSAGE_TPM_NVPCR_EXTEND_STR,
                   LOG_MESSAGE("Extended NvPCR index '%s' with '%s'.", name, safe),
                   "MEASURING=%s", safe,
                   "NVPCR=%s", name);

        return 0;
}

typedef struct MethodExtendParameters {
        unsigned pcr;
        const char *nvpcr;
        const char *text;
        struct iovec data;
        struct iovec secret;
        Tpm2UserspaceEventType event_type;
} MethodExtendParameters;

static void method_extend_parameters_done(MethodExtendParameters *p) {
        assert(p);

        iovec_done(&p->data);
        iovec_done_erase(&p->secret);
}

static JSON_DISPATCH_ENUM_DEFINE(json_dispatch_tpm2_userspace_event_type, Tpm2UserspaceEventType, tpm2_userspace_event_type_from_string);

static int vl_method_extend(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {

        static const sd_json_dispatch_field dispatch_table[] = {
                { "pcr",       _SD_JSON_VARIANT_TYPE_INVALID, sd_json_dispatch_uint,                   offsetof(MethodExtendParameters, pcr),        0 },
                { "nvpcr",     SD_JSON_VARIANT_STRING,        sd_json_dispatch_const_string,           offsetof(MethodExtendParameters, nvpcr),      0 },
                { "text",      SD_JSON_VARIANT_STRING,        sd_json_dispatch_const_string,           offsetof(MethodExtendParameters, text),       0 },
                { "data",      SD_JSON_VARIANT_STRING,        json_dispatch_unbase64_iovec,            offsetof(MethodExtendParameters, data),       0 },
                { "secret",    SD_JSON_VARIANT_STRING,        json_dispatch_unbase64_iovec,            offsetof(MethodExtendParameters, secret),     0 },
                { "eventType", SD_JSON_VARIANT_STRING,        json_dispatch_tpm2_userspace_event_type, offsetof(MethodExtendParameters, event_type), 0 },
                {}
        };
        _cleanup_(method_extend_parameters_done) MethodExtendParameters p = {
                .pcr = UINT_MAX,
                .event_type = _TPM2_USERSPACE_EVENT_TYPE_INVALID,
        };
        int r;

        assert(link);

        r = sd_varlink_dispatch(link, parameters, dispatch_table, &p);
        if (r != 0)
                return r;

        if (p.nvpcr) {
                /* Specifying both nvpcr name and pcr doesn't make sense */
                if (p.pcr != UINT_MAX)
                        return sd_varlink_error_invalid_parameter_name(link, "nvpcr");

                if (!tpm2_nvpcr_name_is_valid(p.nvpcr))
                        return sd_varlink_error_invalid_parameter_name(link, "nvpcr");

        } else if (!TPM2_PCR_INDEX_VALID(p.pcr))
                return sd_varlink_error_invalid_parameter_name(link, "pcr");

        struct iovec *extend_iovec, text_iovec;

        if (p.text) {
                /* Specifying both the text string and the binary data is not allowed */
                if (p.data.iov_base)
                        return sd_varlink_error_invalid_parameter_name(link, "data");

                text_iovec = IOVEC_MAKE_STRING(p.text);
                extend_iovec = &text_iovec;

        } else if (p.data.iov_base)
                extend_iovec = &p.data;
        else
                return sd_varlink_error_invalid_parameter_name(link, "text");

        if (!iovec_is_set(extend_iovec))
                return sd_varlink_error_invalid_parameter_name(link, p.text ? "text" : "data");

        if (p.nvpcr) {
                r = extend_nvpcr_now(p.nvpcr, extend_iovec, &p.secret, p.event_type);
                if (IN_SET(r, -ENOENT, -ENODEV, -ENETDOWN))
                        return sd_varlink_error(link, "io.systemd.PCRExtend.NoSuchNvPCR", /* parameters= */ NULL);
                if (r == -ENOBUFS)
                        return sd_varlink_error(link, "io.systemd.PCRExtend.NvPCRSpaceExhausted", /* parameters= */ NULL);
        } else
                r = extend_pcr_now(INDEX_TO_MASK(uint32_t, p.pcr), extend_iovec, &p.secret, p.event_type);
        if (r < 0)
                return r;

        return sd_varlink_reply(link, /* parameters= */ NULL);
}

static int vl_server(void) {
        _cleanup_(sd_varlink_server_unrefp) sd_varlink_server *varlink_server = NULL;
        int r;

        r = varlink_server_new(&varlink_server,
                               SD_VARLINK_SERVER_ROOT_ONLY | SD_VARLINK_SERVER_MYSELF_ONLY | SD_VARLINK_SERVER_INPUT_SENSITIVE,
                               /* userdata= */ NULL);
        if (r < 0)
                return log_error_errno(r, "Failed to allocate Varlink server: %m");

        r = sd_varlink_server_add_interface(varlink_server, &vl_interface_io_systemd_PCRExtend);
        if (r < 0)
                return log_error_errno(r, "Failed to add Varlink interface: %m");

        r = sd_varlink_server_bind_method(varlink_server, "io.systemd.PCRExtend.Extend", vl_method_extend);
        if (r < 0)
                return log_error_errno(r, "Failed to bind Varlink method: %m");

        r = sd_varlink_server_loop_auto(varlink_server);
        if (r < 0)
                return log_error_errno(r, "Failed to run Varlink event loop: %m");

        return 0;
}

static int run(int argc, char *argv[]) {
        _cleanup_free_ char *word = NULL;
        Tpm2UserspaceEventType event = _TPM2_USERSPACE_EVENT_TYPE_INVALID;
        int r;

        LIBBLKID_NOTE(recommended);
        LIBCRYPTO_NOTE(required);
        TPM2_NOTE(suggested);

        log_setup();

        char **args = NULL;
        r = parse_argv(argc, argv, &args);
        if (r <= 0)
                return r;

        size_t n_args = strv_length(args);

        if (arg_varlink)
                return vl_server(); /* Invocation as Varlink service */

        if (arg_file_system) {
                if (n_args != 0)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Expected no argument.");

                r = pcrextend_file_system_word(arg_file_system, &word, /* ret_normalized_path= */ NULL);
                if (r < 0)
                        return r;

                event = TPM2_EVENT_FILESYSTEM;

        } else if (arg_machine_id) {

                if (n_args != 0)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Expected no argument.");

                r = pcrextend_machine_id_word(&word);
                if (r < 0)
                        return r;

                event = TPM2_EVENT_MACHINE_ID;

        } else if (arg_product_id)  {

                if (n_args != 0)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Expected no argument.");

                r = pcrextend_product_id_word(&word);
                if (r < 0)
                        return r;

                event = TPM2_EVENT_PRODUCT_ID;

        } else if (arg_login) {

                if (n_args != 0)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Expected no argument.");

                r = pcrextend_login_word(arg_login, &word);
                if (r < 0)
                        return r;

                event = TPM2_EVENT_LOGIN;
        } else {
                if (n_args != 1)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Expected a single argument.");

                word = strdup(args[0]);
                if (!word)
                        return log_oom();

                /* Refuse to measure an empty word. We want to be able to write the series of measured words
                 * separated by colons, where multiple separating colons are collapsed. Thus it makes sense to
                 * disallow an empty word to avoid ambiguities. */
                if (isempty(word))
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "String to measure cannot be empty, refusing.");

                event = TPM2_EVENT_PHASE;
        }

        /* Override with explicitly configured event type */
        if (arg_event_type >= 0)
                event = arg_event_type;

        /* The OS separator measurements made by "systemd-pcrosseparator.service" can be disabled via the
         * "systemd.pcrosseparator=" kernel command line option. */
        bool skip;
        r = os_separator_measurement_skip(event, &skip);
        if (r < 0)
                return r;
        if (skip) {
                log_info("OS separator measurement disabled via systemd.pcrosseparator=, skipping.");
                return EXIT_SUCCESS;
        }

        if (arg_graceful && !tpm2_is_mostly_supported()) {
                log_notice("No complete TPM2 support detected, exiting gracefully.");
                return EXIT_SUCCESS;
        }

        /* Skip logic if measured OS functionality is not enabled. */
        r = efi_measured_os(LOG_ERR);
        if (r < 0)
                return r;
        if (r == 0) {
                log_info("OS measurements not explicitly requested and kernel stub did not measure kernel image into PCR %i, skipping userspace measurement, too.", TPM2_PCR_KERNEL_BOOT);
                return EXIT_SUCCESS;
        }

        if (arg_nvpcr_name)
                r = extend_nvpcr_now(arg_nvpcr_name, &IOVEC_MAKE_STRING(word), /* secret= */ NULL, event);
        else
                r = extend_pcr_now(arg_pcr_mask, &IOVEC_MAKE_STRING(word), /* secret= */ NULL, event);
        /* Both extend paths report "TPM cannot be used for this measurement" (no PCR bank, missing crypto,
         * no TPM device — see tpm2_context_new_for_measurement()) as -EOPNOTSUPP. Under --graceful we skip
         * those rather than fail and block boot. Genuine faults keep their own errno and are never
         * suppressed. */
        if (arg_graceful && r == -EOPNOTSUPP) {
                log_notice_errno(r, "TPM2 cannot be used for measurement (no usable PCR bank, missing device, or missing crypto support), skipping gracefully.");
                return EXIT_SUCCESS;
        }
        if (r == -ENOBUFS) {
                /* Not logged by extend_nvpcr_now(), so that we can decide here whether to skip it. */
                if (!arg_graceful)
                        return log_error_errno(r, "TPM NV index space is exhausted, NvPCR '%s' could not be initialized.", arg_nvpcr_name);

                log_notice_errno(r, "TPM NV index space is exhausted, NvPCR '%s' could not be initialized, skipping gracefully.", arg_nvpcr_name);
                return EXIT_SUCCESS;
        }
        if (r < 0)
                return r;

        return EXIT_SUCCESS;
}

DEFINE_MAIN_FUNCTION(run);
