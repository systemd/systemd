/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "sd-bus.h"
#include "sd-daemon.h"
#include "sd-event.h"
#include "sd-id128.h"
#include "sd-json.h"
#include "sd-varlink.h"

#include "alloc-util.h"
#include "architecture.h"
#include "bootspec.h"
#include "build-path.h"
#include "build.h"
#include "bus-error.h"
#include "bus-internal.h"
#include "bus-locator.h"
#include "bus-util.h"
#include "capability-util.h"
#include "chattr-util.h"
#include "common-signal.h"
#include "copy.h"
#include "data-fd-util.h"
#include "discover-image.h"
#include "dissect-image.h"
#include "dlopen-note.h"
#include "escape.h"
#include "ether-addr-util.h"
#include "event-util.h"
#include "extract-word.h"
#include "fd-util.h"
#include "fdset.h"
#include "fileio.h"
#include "fork-notify.h"
#include "format-util.h"
#include "fs-util.h"
#include "gpt.h"
#include "group-record.h"
#include "hexdecoct.h"
#include "hostname-setup.h"
#include "hostname-util.h"
#include "id128-util.h"
#include "initrd-cpio.h"
#include "io-util.h"
#include "kernel-image.h"
#include "lock-util.h"
#include "log.h"
#include "log-ratelimit.h"
#include "machine-bind-user.h"
#include "machine-credential.h"
#include "machine-register.h"
#include "main-func.h"
#include "memfd-util.h"
#include "mkdir.h"
#include "mount-util.h"
#include "namespace-util.h"
#include "netif-util.h"
#include "nsresource.h"
#include "osc-context.h"
#include "pager.h"
#include "parse-argument.h"
#include "parse-util.h"
#include "path-lookup.h"
#include "path-util.h"
#include "pidref.h"
#include "polkit-agent.h"
#include "pretty-print.h"
#include "proc-cmdline.h"
#include "process-util.h"
#include "ptybroker-client.h"
#include "ptyfwd.h"
#include "random-util.h"
#include "ratelimit.h"
#include "rm-rf.h"
#include "set.h"
#include "sha256.h"
#include "signal-util.h"
#include "snapshot-util.h"
#include "socket-util.h"
#include "ssh-util.h"
#include "stat-util.h"
#include "stdio-util.h"
#include "string-table.h"
#include "string-util.h"
#include "strv.h"
#include "swtpm-util.h"
#include "sync-util.h"
#include "terminal-util.h"
#include "tmpfile-util.h"
#include "uid-classification.h"
#include "unit-name.h"
#include "user-record.h"
#include "user-util.h"
#include "utf8.h"
#include "verbs.h"
#include "vmspawn-bind-volume.h"
#include "vmspawn-memory.h"
#include "vmspawn-mount.h"
#include "vmspawn-qemu-config.h"
#include "vmspawn-qmp.h"
#include "vmspawn-scope.h"
#include "vmspawn-settings.h"
#include "vmspawn-userns.h"
#include "vmspawn-util.h"
#include "vmspawn-varlink.h"

#define VM_TAP_HASH_KEY SD_ID128_MAKE(01,d0,c6,4c,2b,df,24,fb,c0,f8,b2,09,7d,59,b2,93)

#define DISK_SERIAL_MAX_LEN_SCSI        30
#define DISK_SERIAL_MAX_LEN_NVME        20
#define DISK_SERIAL_MAX_LEN_VIRTIO_BLK  20

/* Well-known endpoints for the host's TDX Quote Generation Service (qgsd), auto-discovered so the
 * guest can obtain TD Quotes. The Intel reference qgsd listens on a unix socket; the common
 * deployment listens on vsock port 4050 (cid 2 = host). */
#define TDX_QGS_UNIX_SOCKET_PATH "/run/tdx-qgs/qgs.socket"
#define TDX_QGS_VSOCK_CID        "2"
#define TDX_QGS_VSOCK_PORT       "4050"

/* Anyone on the host may connect to our notification socket, hence don't let them flood the logs */
#define NOTIFY_LOG_RATELIMIT ((const RateLimit) { .interval = 60 * USEC_PER_SEC, .burst = 3 })

/* First and one-past-last pcie.0 device-numbers used for multifunction-packed
 * pcie-root-ports. Sits above the auto-assigned virtio devices (0x01-0x03) and
 * below 0x1f, which q35 reserves for ICH9 LPC at 0x1f.0 (single-function). */
#define VMSPAWN_PCIE_PACK_BASE_SLOT 0x10
#define VMSPAWN_PCIE_PACK_END_SLOT  0x1f
#define VMSPAWN_PCIE_PACK_MAX_PORTS ((VMSPAWN_PCIE_PACK_END_SLOT - VMSPAWN_PCIE_PACK_BASE_SLOT) * 8)

/* An enum controlling how auxiliary state for the VM are maintained, i.e. the TPM state and the EFI variable
 * NVRAM. */
typedef enum StateMode {
        STATE_OFF,      /* keep no state around */
        STATE_AUTO,     /* keep state around if not ephemeral, derive path from image/directory */
        STATE_PATH,     /* explicitly specified location */
        _STATE_MODE_MAX,
        _STATE_MODE_INVALID = -EINVAL,
} StateMode;

typedef struct SSHInfo {
        unsigned cid;
        char *private_key_path;
        unsigned port;
} SSHInfo;

typedef struct ShutdownInfo {
        SSHInfo *ssh_info;
        PidRef *pidref;
} ShutdownInfo;

static bool arg_quiet = false;
static PagerFlags arg_pager_flags = 0;
static char *arg_directory = NULL;
static char *arg_image = NULL;
static ImageFormat arg_image_format = IMAGE_FORMAT_RAW;
static char *arg_machine = NULL;
static char *arg_slice = NULL;
static char **arg_property = NULL;
static char *arg_cpus = NULL;
static uint64_t arg_ram = UINT64_C(2) * U64_GB;
static uint64_t arg_ram_max = 0;
static unsigned arg_ram_slots = 0;
static int arg_kvm = -1;
static int arg_vsock = -1;
static unsigned arg_vsock_cid = VMADDR_CID_ANY;
static int arg_tpm = -1;
static char *arg_linux = NULL;
static KernelImageType arg_linux_image_type = _KERNEL_IMAGE_TYPE_INVALID;
static char **arg_initrds = NULL;
static ConsoleMode arg_console_mode = CONSOLE_INTERACTIVE;
static ConsoleTransport arg_console_transport = CONSOLE_TRANSPORT_VIRTIO;
static NetworkStack arg_network_stack = NETWORK_STACK_NONE;
static MachineCredentialContext arg_credentials = {};
static uid_t arg_uid_shift = UID_INVALID, arg_uid_range = USERNS_RANGE_SIZE;
static RuntimeMountContext arg_runtime_mounts = {};
static char *arg_firmware = NULL;
static Firmware arg_firmware_type = _FIRMWARE_INVALID;
static bool arg_firmware_describe = false;
static bool arg_firmware_list = false;
static Set *arg_firmware_features_include = NULL;
static Set *arg_firmware_features_exclude = NULL;
static FirmwareInterface arg_firmware_interface = FIRMWARE_INTERFACE_AUTO;
static ConfidentialComputing arg_confidential_computing = COCO_NO;
static char *arg_forward_journal = NULL;
static uint64_t arg_forward_journal_max_use = UINT64_MAX;
static uint64_t arg_forward_journal_keep_free = UINT64_MAX;
static uint64_t arg_forward_journal_max_file_size = UINT64_MAX;
static uint64_t arg_forward_journal_max_files = UINT64_MAX;
static int arg_register = -1;
static bool arg_keep_unit = false;
static int arg_userns = -1;
static sd_id128_t arg_uuid = {};
static char **arg_kernel_cmdline_extra = NULL;
static ExtraDriveContext arg_extra_drives = {};
static BindVolumes arg_bind_volumes = {};
static char *arg_background = NULL;
static bool arg_pass_ssh_key = true;
static OpenSSHKeyType arg_ssh_key_type = OPENSSH_KEY_TYPE_ED25519;
static bool arg_discard_disk = true;
static DiskType arg_image_disk_type = DISK_TYPE_VIRTIO_BLK;
static struct ether_addr arg_network_provided_mac = {};
static char **arg_smbios11 = NULL;
static uint64_t arg_grow_image = 0;
static char *arg_tpm_state_path = NULL;
static StateMode arg_tpm_state_mode = STATE_AUTO;
static char *arg_efi_nvram_template = NULL;
static char *arg_efi_nvram_state_path = NULL;
static StateMode arg_efi_nvram_state_mode = STATE_AUTO;
static bool arg_ask_password = true;
static bool arg_notify_ready = true;
static char **arg_bind_user = NULL;
static char *arg_bind_user_shell = NULL;
static bool arg_bind_user_shell_copy = false;
static char **arg_bind_user_groups = NULL;
static bool arg_ephemeral = false;
static RuntimeScope arg_runtime_scope = _RUNTIME_SCOPE_INVALID;

STATIC_DESTRUCTOR_REGISTER(arg_directory, freep);
STATIC_DESTRUCTOR_REGISTER(arg_image, freep);
STATIC_DESTRUCTOR_REGISTER(arg_machine, freep);
STATIC_DESTRUCTOR_REGISTER(arg_slice, freep);
STATIC_DESTRUCTOR_REGISTER(arg_cpus, freep);
STATIC_DESTRUCTOR_REGISTER(arg_credentials, machine_credential_context_done);
STATIC_DESTRUCTOR_REGISTER(arg_firmware, freep);
STATIC_DESTRUCTOR_REGISTER(arg_firmware_features_include, set_freep);
STATIC_DESTRUCTOR_REGISTER(arg_firmware_features_exclude, set_freep);
STATIC_DESTRUCTOR_REGISTER(arg_linux, freep);
STATIC_DESTRUCTOR_REGISTER(arg_initrds, strv_freep);
STATIC_DESTRUCTOR_REGISTER(arg_runtime_mounts, runtime_mount_context_done);
STATIC_DESTRUCTOR_REGISTER(arg_forward_journal, freep);
STATIC_DESTRUCTOR_REGISTER(arg_kernel_cmdline_extra, strv_freep);
STATIC_DESTRUCTOR_REGISTER(arg_extra_drives, extra_drive_context_done);
STATIC_DESTRUCTOR_REGISTER(arg_bind_volumes, bind_volumes_done);
STATIC_DESTRUCTOR_REGISTER(arg_background, freep);
STATIC_DESTRUCTOR_REGISTER(arg_smbios11, strv_freep);
STATIC_DESTRUCTOR_REGISTER(arg_tpm_state_path, freep);
STATIC_DESTRUCTOR_REGISTER(arg_efi_nvram_template, freep);
STATIC_DESTRUCTOR_REGISTER(arg_efi_nvram_state_path, freep);
STATIC_DESTRUCTOR_REGISTER(arg_property, strv_freep);
STATIC_DESTRUCTOR_REGISTER(arg_bind_user, strv_freep);
STATIC_DESTRUCTOR_REGISTER(arg_bind_user_shell, freep);
STATIC_DESTRUCTOR_REGISTER(arg_bind_user_groups, strv_freep);

COMMAND(
        "systemd-vmspawn\0",
        "Spawn a command or OS in a virtual machine.",
        .argspec = "[ARGUMENTS…]\0",
        .man_page = "systemd-vmspawn(1)",
        .pager_flags = &arg_pager_flags,
        .flags = COMMAND_EXPERIMENTAL,
);

static int parse_environment(void) {
        const char *e;
        int r;

        e = getenv("SYSTEMD_VMSPAWN_NETWORK_MAC");
        if (e) {
                r = parse_ether_addr(e, &arg_network_provided_mac);
                if (r < 0)
                        return log_error_errno(r, "Failed to parse provided MAC address via environment variable");
        }

        return 0;
}

static int parse_ram(const char *s) {
        _cleanup_free_ char *ram = NULL, *ram_max = NULL, *ram_slots = NULL;
        int r;

        assert(s);

        const char *p = s;
        r = extract_many_words(&p, ":", EXTRACT_DONT_COALESCE_SEPARATORS, &ram, &ram_max, &ram_slots);
        if (r < 0)
                return log_error_errno(r, "Failed to parse --ram=%s: %m", s);
        if (r == 0)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Failed to parse --ram=%s", s);
        if (!isempty(p))
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Unexpected trailing data in --ram=%s", s);

        r = parse_size(ram, 1024, &arg_ram);
        if (r < 0)
                return log_error_errno(r, "Failed to parse --ram=%s: %m", s);

        if (!isempty(ram_max)) {
                r = parse_size(ram_max, 1024, &arg_ram_max);
                if (r < 0)
                        return log_error_errno(r, "Failed to parse --ram=%s: %m", s);
        } else
                arg_ram_max = 0;

        if (!isempty(ram_slots)) {
                r = safe_atou(ram_slots, &arg_ram_slots);
                if (r < 0)
                        return log_error_errno(r, "Failed to parse --ram=%s: %m", s);
        } else
                arg_ram_slots = 0;

        return 0;
}

/* Only valid once all options are parsed, --image-disk-type= may come after --extra-drive=. */
static DiskType extra_drive_disk_type(const ExtraDrive *d) {
        assert(d);

        return d->disk_type >= 0 ? d->disk_type : arg_image_disk_type;
}

static int parse_argv(int argc, char *argv[]) {
        int r;

        /* Firmware with enrolled keys has been known to cause issues, skip by default */
        r = set_put_strdup(&arg_firmware_features_exclude, "enrolled-keys");
        if (r < 0)
                return log_oom();

        assert(argc >= 0);
        assert(argv);

        /* Our positional arguments are kernel command line arguments rather than a command to
         * execute, and those never begin with a dash, so there's no reason to stop looking for
         * options at the first of them. "--" still ends option parsing, for the rare argument that
         * does look like an option. */
        OptionParser opts = { argc, argv };

        FOREACH_OPTION_OR_RETURN(c, &opts)
                switch (c) {

                OPTION_COMMON_HELP:
                        return command_print_help();

                OPTION_COMMON_VERSION:
                        return version();

                OPTION('q', "quiet", NULL, "Do not show status information"):
                        arg_quiet = true;
                        break;

                OPTION_COMMON_NO_PAGER:
                        arg_pager_flags |= PAGER_DISABLE;
                        break;

                OPTION_COMMON_NO_ASK_PASSWORD:
                        arg_ask_password = false;
                        break;

                OPTION_LONG("system", NULL, "Run in the system service manager scope"):
                        arg_runtime_scope = RUNTIME_SCOPE_SYSTEM;
                        break;

                OPTION_LONG("user", NULL, "Run in the user service manager scope"):
                        arg_runtime_scope = RUNTIME_SCOPE_USER;
                        break;

                OPTION_GROUP("Image"): {}

                OPTION('D', "directory", "PATH", "Root directory for the VM"):
                        r = parse_path_argument(opts.arg, /* suppress_root= */ false, &arg_directory);
                        if (r < 0)
                                return r;
                        break;

                OPTION('x', "ephemeral", NULL, "Run VM with snapshot of the disk or directory"):
                        arg_ephemeral = true;
                        break;

                OPTION('i', "image", "FILE|DEVICE", "Root file system disk image or device for the VM"):
                        r = parse_path_argument(opts.arg, /* suppress_root= */ false, &arg_image);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("image-format", "FORMAT", "Specify disk image format (raw, qcow2; default: raw)"):
                        arg_image_format = image_format_from_string(opts.arg);
                        if (arg_image_format < 0)
                                return log_error_errno(arg_image_format,
                                                       "Invalid image format: %s", opts.arg);
                        break;

                OPTION_LONG("image-disk-type", "TYPE",
                            "Specify disk type (virtio-blk, virtio-scsi, nvme, scsi-cd; default: virtio-blk)"):
                        arg_image_disk_type = disk_type_from_string(opts.arg);
                        if (arg_image_disk_type < 0)
                                return log_error_errno(arg_image_disk_type,
                                                       "Invalid image disk type: %s", opts.arg);
                        break;

                OPTION_LONG("discard-disk", "BOOL", "Control processing of discard requests"):
                        r = parse_boolean_argument("--discard-disk=", opts.arg, &arg_discard_disk);
                        if (r < 0)
                                return r;
                        break;

                OPTION('G', "grow-image", "BYTES", "Grow image file to specified size in bytes"):
                        if (isempty(opts.arg)) {
                                arg_grow_image = 0;
                                break;
                        }

                        r = parse_size(opts.arg, 1024, &arg_grow_image);
                        if (r < 0)
                                return log_error_errno(r, "Failed to parse --grow-image= parameter: %s", opts.arg);

                        if (arg_grow_image > UINT64_MAX - 4095)
                                return log_error_errno(SYNTHETIC_ERRNO(ERANGE),
                                                       "Specified --grow-image= size too large: %s", opts.arg);
                        arg_grow_image = ROUND_UP(arg_grow_image, 4096);
                        break;

                OPTION_GROUP("Host Configuration"): {}

                OPTION_LONG("cpus", "CPUS", "Configure number of CPUs in guest"): {}
                OPTION_LONG("qemu-smp", "CPUS", /* help= */ NULL):  /* Compat alias */
                        r = free_and_strdup_warn(&arg_cpus, opts.arg);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("ram", "BYTES[:MAXBYTES[:SLOTS]]",
                            "Configure guest's RAM size (and max/slots for hotplug)"): {}
                OPTION_LONG("qemu-mem", "BYTES", /* help= */ NULL):  /* Compat alias */
                        r = parse_ram(opts.arg);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("kvm", "BOOL", "Enable use of KVM"): {}
                OPTION_LONG("qemu-kvm", "BOOL", /* help= */ NULL):  /* Compat alias */
                        r = parse_tristate_argument_with_auto("--kvm=", opts.arg, &arg_kvm);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("vsock", "BOOL", "Override autodetection of VSOCK support"): {}
                OPTION_LONG("qemu-vsock", "BOOL", /* help= */ NULL):  /* Compat alias */
                        r = parse_tristate_argument_with_auto("--vsock=", opts.arg, &arg_vsock);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("vsock-cid", "CID", "Specify the CID to use for the guest's VSOCK support"):
                        if (isempty(opts.arg))
                                arg_vsock_cid = VMADDR_CID_ANY;
                        else {
                                unsigned cid;

                                r = vsock_parse_cid(opts.arg, &cid);
                                if (r < 0)
                                        return log_error_errno(r, "Failed to parse --vsock-cid: %s", opts.arg);
                                if (!VSOCK_CID_IS_REGULAR(cid))
                                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Specified CID is not regular, refusing: %u", cid);

                                arg_vsock_cid = cid;
                        }
                        break;

                OPTION_LONG("tpm", "BOOL", "Enable use of a virtual TPM"):
                        r = parse_tristate_argument_with_auto("--tpm=", opts.arg, &arg_tpm);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("tpm-state", "off|auto|PATH", "Where to store TPM state"):
                        r = isempty(opts.arg) ? false :
                                streq(opts.arg, "auto") ? true :
                                parse_boolean(opts.arg);
                        if (r >= 0) {
                                arg_tpm_state_mode = r ? STATE_AUTO : STATE_OFF;
                                arg_tpm_state_path = mfree(arg_tpm_state_path);
                                break;
                        }

                        if (!path_is_valid(opts.arg))
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Invalid path in --tpm-state= parameter: %s", opts.arg);

                        if (!path_is_absolute(opts.arg) && !startswith(opts.arg, "./"))
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Path in --tpm-state= parameter must be absolute or start with './': %s", opts.arg);

                        r = parse_path_argument(opts.arg, /* suppress_root= */ false, &arg_tpm_state_path);
                        if (r < 0)
                                return r;

                        arg_tpm_state_mode = STATE_PATH;
                        break;

                OPTION_LONG("efi-nvram-template", "PATH", "Set the path to the EFI NVRAM template file to use"):
                        if (!isempty(opts.arg) && !path_is_absolute(opts.arg) && !startswith(opts.arg, "./"))
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Absolute path or path starting with './' required.");

                        r = parse_path_argument(opts.arg, /* suppress_root= */ false, &arg_efi_nvram_template);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("efi-nvram-state", "off|auto|PATH", "Where to store EFI Variable NVRAM state"):
                        r = isempty(opts.arg) ? false :
                                streq(opts.arg, "auto") ? true :
                                parse_boolean(opts.arg);
                        if (r >= 0) {
                                arg_efi_nvram_state_mode = r ? STATE_AUTO : STATE_OFF;
                                arg_efi_nvram_state_path = mfree(arg_efi_nvram_state_path);
                                break;
                        }

                        if (!path_is_valid(opts.arg))
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Invalid path in --efi-nvram-state= parameter: %s", opts.arg);

                        if (!path_is_absolute(opts.arg) && !startswith(opts.arg, "./"))
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Path in --efi-nvram-state= parameter must be absolute or start with './': %s", opts.arg);

                        r = parse_path_argument(opts.arg, /* suppress_root= */ false, &arg_efi_nvram_state_path);
                        if (r < 0)
                                return r;

                        arg_efi_nvram_state_mode = STATE_PATH;
                        break;

                OPTION_LONG("secure-boot", "BOOL|auto", "Enable searching for firmware supporting SecureBoot"): {
                        int b;

                        r = parse_tristate_argument_with_auto("--secure-boot=", opts.arg, &b);
                        if (r < 0)
                                return r;

                        free(set_remove(arg_firmware_features_include, "secure-boot"));
                        free(set_remove(arg_firmware_features_exclude, "secure-boot"));

                        if (b >= 0) {
                                r = set_put_strdup(b > 0 ? &arg_firmware_features_include : &arg_firmware_features_exclude, "secure-boot");
                                if (r < 0)
                                        return log_oom();
                        }
                        break;
                }

                OPTION_LONG("firmware", "auto|uefi|bios|none|PATH|list|describe",
                            "Select firmware to use, or a firmware definition file (or list/describe available)"): {
                        if (isempty(opts.arg) || streq(opts.arg, "auto")) {
                                arg_firmware = mfree(arg_firmware);
                                arg_firmware_type = _FIRMWARE_INVALID;
                                arg_firmware_describe = arg_firmware_list = false;
                                break;
                        }

                        /* "list" and "describe" are handled after argument parsing so that the options
                         * that narrow down the firmware search are taken into account. Both only look
                         * for UEFI firmware. */
                        if (streq(opts.arg, "list")) {
                                arg_firmware = mfree(arg_firmware);
                                arg_firmware_type = FIRMWARE_UEFI;
                                arg_firmware_describe = false;
                                arg_firmware_list = true;
                                break;
                        }

                        if (streq(opts.arg, "describe")) {
                                arg_firmware = mfree(arg_firmware);
                                arg_firmware_type = FIRMWARE_UEFI;
                                arg_firmware_describe = true;
                                arg_firmware_list = false;
                                break;
                        }

                        Firmware f = firmware_from_string(opts.arg);
                        if (f >= 0) {
                                arg_firmware = mfree(arg_firmware);
                                arg_firmware_type = f;
                                arg_firmware_describe = arg_firmware_list = false;
                                break;
                        }

                        if (!path_is_absolute(opts.arg) && !startswith(opts.arg, "./"))
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                                       "Expected one of 'auto', 'uefi', 'bios', 'none', 'list', 'describe', or an absolute path or path starting with './', got: %s",
                                                       opts.arg);

                        r = parse_path_argument(opts.arg, /* suppress_root= */ false, &arg_firmware);
                        if (r < 0)
                                return r;

                        arg_firmware_type = FIRMWARE_UEFI;
                        arg_firmware_describe = arg_firmware_list = false;
                        break;
                }

                OPTION_LONG("firmware-features", "FEATURE,...|list",
                            "Require/exclude specific firmware features"): {
                        if (isempty(opts.arg)) {
                                arg_firmware_features_include = set_free(arg_firmware_features_include);
                                arg_firmware_features_exclude = set_free(arg_firmware_features_exclude);
                                break;
                        }

                        if (streq(opts.arg, "list")) {
                                _cleanup_strv_free_ char **l = NULL;

                                r = list_ovmf_firmware_features(&l);
                                if (r < 0)
                                        return log_error_errno(r, "Failed to list firmware features: %m");

                                bool nl = false;
                                fputstrv(stdout, l, "\n", &nl);
                                if (nl)
                                        putchar('\n');

                                return 0;
                        }

                        _cleanup_strv_free_ char **features = strv_split(opts.arg, ",");
                        if (!features)
                                return log_oom();

                        STRV_FOREACH(feature, features) {
                                const char *e = startswith(*feature, "~");
                                r = set_put_strdup(e ? &arg_firmware_features_exclude : &arg_firmware_features_include, e ?: *feature);
                                if (r < 0)
                                        return log_oom();
                        }
                        break;
                }

                OPTION_LONG("firmware-interface", "auto|uefi|svsm",
                            "Select firmware by the interface it provides"): {
                        if (isempty(opts.arg)) {
                                arg_firmware_interface = FIRMWARE_INTERFACE_AUTO;
                                break;
                        }

                        FirmwareInterface fi = firmware_interface_from_string(opts.arg);
                        if (fi < 0)
                                return log_error_errno(fi, "Unknown --firmware-interface= value: %s", opts.arg);
                        arg_firmware_interface = fi;
                        break;
                }

                OPTION_LONG("coco", "no|sev-snp|tdx", "Run the guest as a confidential VM"): {
                        ConfidentialComputing cc = confidential_computing_from_string(opts.arg);
                        if (cc < 0)
                                return log_error_errno(cc, "Unknown --coco= value: %s", opts.arg);
                        arg_confidential_computing = cc;
                        break;
                }

                OPTION_GROUP("Networking"): {}

                OPTION('n', "network-tap", NULL, "Create a TAP device for networking"):
                        arg_network_stack = NETWORK_STACK_TAP;
                        break;

                OPTION_LONG("network-user-mode", NULL, "Use user mode networking"):
                        arg_network_stack = NETWORK_STACK_USER;
                        break;

                OPTION_GROUP("Execution"): {}

                OPTION_LONG("linux", "PATH", "Specify the linux kernel for direct kernel boot"):
                        r = parse_path_argument(opts.arg, /* suppress_root= */ false, &arg_linux);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("initrd", "PATH", "Specify the initrd for direct kernel boot"): {
                        _cleanup_free_ char *initrd_path = NULL;
                        r = parse_path_argument(opts.arg, /* suppress_root= */ false, &initrd_path);
                        if (r < 0)
                                return r;

                        r = strv_consume(&arg_initrds, TAKE_PTR(initrd_path));
                        if (r < 0)
                                return log_oom();
                        break;
                }

                OPTION('s', "smbios11", "STRING", "Pass an arbitrary SMBIOS Type #11 string to the VM"):
                        if (isempty(opts.arg)) {
                                arg_smbios11 = strv_free(arg_smbios11);
                                break;
                        }

                        if (!utf8_is_valid(opts.arg))
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "SMBIOS Type 11 string is not UTF-8 clean, refusing: %s", opts.arg);

                        if (strv_extend(&arg_smbios11, opts.arg) < 0)
                                return log_oom();
                        break;

                OPTION_LONG("notify-ready", "BOOL", "Wait for ready notification from the VM"):
                        r = parse_boolean_argument("--notify-ready=", opts.arg, &arg_notify_ready);
                        if (r < 0)
                                return r;
                        break;

                OPTION_GROUP("System Identity"): {}

                OPTION('M', "machine", "NAME", "Set the machine name for the VM"):
                        if (isempty(opts.arg))
                                arg_machine = mfree(arg_machine);
                        else {
                                if (!hostname_is_valid(opts.arg, /* flags= */ 0))
                                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                                               "Invalid machine name: %s", opts.arg);

                                r = free_and_strdup(&arg_machine, opts.arg);
                                if (r < 0)
                                        return log_oom();
                        }
                        break;

                OPTION_LONG("uuid", "UUID", "Set a specific machine UUID for the VM"):
                        r = id128_from_string_nonzero(opts.arg, &arg_uuid);
                        if (r == -ENXIO)
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Machine UUID may not be all zeroes.");
                        if (r < 0)
                                return log_error_errno(r, "Invalid UUID: %s", opts.arg);
                        break;

                OPTION_GROUP("Properties"): {}

                OPTION('S', "slice", "SLICE", "Place the VM in the specified slice"): {
                        _cleanup_free_ char *mangled = NULL;

                        r = unit_name_mangle_with_suffix(opts.arg, /* operation= */ NULL, UNIT_NAME_MANGLE_WARN, ".slice", &mangled);
                        if (r < 0)
                                return log_error_errno(r, "Failed to turn '%s' into unit name: %m", opts.arg);

                        free_and_replace(arg_slice, mangled);
                        break;
                }

                OPTION_LONG("property", "NAME=VALUE", "Set scope unit property"):
                        if (strv_extend(&arg_property, opts.arg) < 0)
                                return log_oom();
                        break;

                OPTION_LONG("register", "BOOLEAN", "Register VM as machine"):
                        r = parse_tristate_argument_with_auto("--register=", opts.arg, &arg_register);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("keep-unit", NULL,
                            "Do not register a scope for the machine, reuse the service unit vmspawn is running in"):
                        arg_keep_unit = true;
                        break;

                OPTION_GROUP("User Namespacing"): {}

                OPTION_LONG("userns", "BOOL", "Run the VM and its helper processes in user namespaces"):
                        r = parse_tristate_argument_with_auto("--userns=", opts.arg, &arg_userns);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("private-users", "UIDBASE[:NUIDS]",
                            "Configure the UID/GID range to map into the virtiofsd namespace"):
                        r = parse_userns_uid_range(opts.arg, &arg_uid_shift, &arg_uid_range);
                        if (r < 0)
                                return r;
                        break;

                OPTION_GROUP("Mounts"): {}

                OPTION_LONG("bind", "SOURCE[:TARGET]", "Mount a file or directory from the host into the VM"): {}
                OPTION_LONG("bind-ro", "SOURCE[:TARGET]", "Mount a file or directory, but read-only"): {
                        bool read_only = streq(opts.opt->long_code, "bind-ro");
                        r = runtime_mount_parse(&arg_runtime_mounts, opts.arg, read_only);
                        if (r < 0)
                                return log_error_errno(r, "Failed to parse --%s= argument %s: %m",
                                                       opts.opt->long_code, opts.arg);
                        break;
                }

                OPTION_LONG("extra-drive", "[FORMAT:][DISKTYPE:][ro:]PATH", "Adds an additional disk to the VM"): {
                        ImageFormat format = IMAGE_FORMAT_RAW;
                        DiskType extra_disk_type = _DISK_TYPE_INVALID;
                        bool read_only = false;
                        _cleanup_free_ char *drive_path = NULL;

                        r = parse_disk_spec(opts.arg, &format, &extra_disk_type, &read_only, &drive_path);
                        if (r < 0)
                                return r;

                        if (!GREEDY_REALLOC(arg_extra_drives.drives, arg_extra_drives.n_drives + 1))
                                return log_oom();

                        arg_extra_drives.drives[arg_extra_drives.n_drives++] = (ExtraDrive) {
                                .path = TAKE_PTR(drive_path),
                                .format = format,
                                .disk_type = extra_disk_type,
                                .read_only = read_only,
                        };
                        break;
                }

                OPTION_LONG("bind-volume", "PROVIDER:VOLUME[:CONFIG][:KEY=VALUE,...]",
                            "Acquire a storage volume from a StorageProvider and attach it to the VM"): {
                        _cleanup_(bind_volume_freep) BindVolume *bv = NULL;

                        r = bind_volume_parse(opts.arg, &bv);
                        if (r < 0)
                                return log_error_errno(r, "Failed to parse --bind-volume= argument '%s': %m", opts.arg);

                        if (disk_type_from_bind_volume_config(bv->config) < 0) {
                                _cleanup_free_ char *valid = NULL;
                                for (DiskType t = 0; t < _DISK_TYPE_MAX; t++)
                                        if (!strextend_with_separator(&valid, ", ", disk_type_to_string(t)))
                                                return log_oom();
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                                       "Unknown device type '%s' for --bind-volume=. Valid values: %s.",
                                                       bv->config, valid);
                        }

                        FOREACH_ARRAY(it, arg_bind_volumes.items, arg_bind_volumes.n_items)
                                if (streq((*it)->provider, bv->provider) && streq((*it)->volume, bv->volume))
                                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                                               "Volume '%s:%s' specified more than once for --bind-volume=.",
                                                               bv->provider, bv->volume);

                        if (!GREEDY_REALLOC(arg_bind_volumes.items, arg_bind_volumes.n_items + 1))
                                return log_oom();
                        arg_bind_volumes.items[arg_bind_volumes.n_items++] = TAKE_PTR(bv);
                        break;
                }

                OPTION_LONG("bind-user", "NAME", "Bind user from host to virtual machine"):
                        if (!valid_user_group_name(opts.arg, /* flags= */ 0))
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Invalid user name to bind: %s", opts.arg);

                        if (strv_extend(&arg_bind_user, opts.arg) < 0)
                                return log_oom();
                        break;

                OPTION_LONG("bind-user-shell", "BOOL|PATH",
                            "Configure the shell to use for --bind-user= users"): {
                        bool copy = false;
                        char *sh = NULL;
                        r = parse_user_shell(opts.arg, &sh, &copy);
                        if (r == -ENOMEM)
                                return log_oom();
                        if (r < 0)
                                return log_error_errno(r, "Invalid user shell to bind: %s", opts.arg);

                        free_and_replace(arg_bind_user_shell, sh);
                        arg_bind_user_shell_copy = copy;
                        break;
                }

                OPTION_LONG("bind-user-group", "GROUP", "Add an auxiliary group to --bind-user= users"):
                        if (!valid_user_group_name(opts.arg, /* flags= */ 0))
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Invalid bind user auxiliary group name: %s", opts.arg);

                        if (strv_extend(&arg_bind_user_groups, opts.arg) < 0)
                                return log_oom();
                        break;

                OPTION_GROUP("Logging"): {}

                OPTION_LONG("forward-journal", "FILE|DIR", "Forward the VM's journal to the host"):
                        r = parse_path_argument(opts.arg, /* suppress_root= */ false, &arg_forward_journal);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("forward-journal-max-use", "BYTES", "Maximum disk space for forwarded journal"):
                        r = parse_size(opts.arg, 1024, &arg_forward_journal_max_use);
                        if (r < 0)
                                return log_error_errno(r, "Failed to parse --forward-journal-max-use= value: %s", opts.arg);
                        break;

                OPTION_LONG("forward-journal-keep-free", "BYTES", "Minimum disk space to keep free"):
                        r = parse_size(opts.arg, 1024, &arg_forward_journal_keep_free);
                        if (r < 0)
                                return log_error_errno(r, "Failed to parse --forward-journal-keep-free= value: %s", opts.arg);
                        break;

                OPTION_LONG("forward-journal-max-file-size", "BYTES", "Maximum size of individual journal files"):
                        r = parse_size(opts.arg, 1024, &arg_forward_journal_max_file_size);
                        if (r < 0)
                                return log_error_errno(r, "Failed to parse --forward-journal-max-file-size= value: %s", opts.arg);
                        break;

                OPTION_LONG("forward-journal-max-files", "N", "Maximum number of journal files to keep"):
                        r = safe_atou64(opts.arg, &arg_forward_journal_max_files);
                        if (r < 0)
                                return log_error_errno(r, "Failed to parse --forward-journal-max-files= value: %s", opts.arg);
                        break;

                OPTION_GROUP("SSH"): {}

                OPTION_LONG("pass-ssh-key", "BOOL", "Create an SSH key to access the VM"):
                        r = parse_boolean_argument("--pass-ssh-key=", opts.arg, &arg_pass_ssh_key);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("ssh-key-type", "TYPE", "Choose what type of SSH key to pass"):
                        if (isempty(opts.arg)) {
                                arg_ssh_key_type = OPENSSH_KEY_TYPE_ED25519;
                                break;
                        }

                        arg_ssh_key_type = openssh_key_keygen_type_from_string(opts.arg);
                        if (arg_ssh_key_type < 0)
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Invalid value for --ssh-key-type=: %s", opts.arg);
                        break;

                OPTION_GROUP("Input/Output"): {}

                OPTION_LONG("console", "MODE",
                            "Console mode (interactive, native, gui, read-only, headless, broker or broker-log)"):
                        arg_console_mode = console_mode_from_string(opts.arg);
                        if (arg_console_mode < 0)
                                return log_error_errno(arg_console_mode, "Failed to parse specified console mode: %s", opts.arg);
                        break;

                OPTION_LONG("console-transport", "TRANSPORT", "Console transport (virtio or serial)"):
                        arg_console_transport = console_transport_from_string(opts.arg);
                        if (arg_console_transport < 0)
                                return log_error_errno(arg_console_transport, "Failed to parse specified console transport: %s", opts.arg);
                        break;

                OPTION_LONG("qemu-gui", NULL, /* help= */ NULL):  /* Compat alias */
                        arg_console_mode = CONSOLE_GUI;
                        break;

                OPTION_LONG("background", "COLOR", "Set ANSI color for background"):
                        r = parse_background_argument(opts.arg, &arg_background);
                        if (r < 0)
                                return r;
                        break;

                OPTION_GROUP("Credentials"): {}

                OPTION_LONG("set-credential", "ID:VALUE", "Pass a credential with literal value to the VM"):
                        r = machine_credential_set(&arg_credentials, opts.arg);
                        if (r < 0)
                                return r;
                        break;

                OPTION_LONG("load-credential", "ID:PATH",
                            "Load credential for the VM from file or AF_UNIX stream socket"):
                        r = machine_credential_load(&arg_credentials, opts.arg);
                        if (r < 0)
                                return r;
                        break;

                OPTION_COMMON_INTROSPECT_CLI:
                        return introspect_cli(SD_JSON_FORMAT_OFF);
                }

        /* Drop duplicate --bind-user= and --bind-user-group= entries */
        strv_uniq(arg_bind_user);
        strv_uniq(arg_bind_user_groups);

        if (arg_bind_user_shell && strv_isempty(arg_bind_user))
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Cannot use --bind-user-shell= without --bind-user=");

        if (!strv_isempty(arg_bind_user_groups) && strv_isempty(arg_bind_user))
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Cannot use --bind-user-group= without --bind-user=");

        if (arg_ram_max > 0 && arg_ram_max < arg_ram)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Maximum RAM size must be greater than or equal to initial RAM size");

        if (arg_ram_slots > 0 && arg_ram_max == 0)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Memory hotplug slots require a maximum RAM size");

        if ((arg_forward_journal_max_use != UINT64_MAX ||
             arg_forward_journal_keep_free != UINT64_MAX ||
             arg_forward_journal_max_file_size != UINT64_MAX ||
             arg_forward_journal_max_files != UINT64_MAX) && !arg_forward_journal)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "--forward-journal-max-use=/--forward-journal-keep-free=/--forward-journal-max-file-size=/--forward-journal-max-files= require --forward-journal=.");

        /* QEMU refuses writes to a read-only NVMe drive, but does not tell the guest that it is read-only. */
        FOREACH_ARRAY(d, arg_extra_drives.drives, arg_extra_drives.n_drives)
                if (d->read_only && extra_drive_disk_type(d) == DISK_TYPE_NVME)
                        return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                               "Read-only --extra-drive= is not supported with disk type nvme: '%s'.",
                                               d->path);

        /* Extra drives get no ephemeral overlay, so the guest must not be able to write to them. */
        if (arg_ephemeral)
                FOREACH_ARRAY(d, arg_extra_drives.drives, arg_extra_drives.n_drives)
                        if (!d->read_only && !disk_type_is_read_only(extra_drive_disk_type(d)))
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                                       "--ephemeral only supports read-only --extra-drive= (prefix ro: or disk type scsi-cd), not '%s' with disk type %s.",
                                                       d->path, disk_type_to_string(extra_drive_disk_type(d)));

        /* Checked here rather than in verify_arguments() so that --firmware=list honors it too. */
        if (arg_firmware_interface == FIRMWARE_INTERFACE_SVSM && arg_confidential_computing != COCO_SEV_SNP)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "--firmware-interface=svsm requires --coco=sev-snp.");

        if (uid_is_valid(arg_uid_shift) && !arg_directory)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "--private-users= is only supported in combination with --directory=.");

        if (arg_directory && !uid_is_valid(arg_uid_shift)) {
                struct stat st;
                if (stat(arg_directory, &st) < 0)
                        return log_error_errno(errno, "Failed to stat '%s': %m", arg_directory);

                r = stat_verify_directory(&st);
                if (r < 0)
                        return log_error_errno(r, "'%s' is not a directory: %m", arg_directory);

                arg_uid_shift = st.st_uid;
                arg_uid_range = USERNS_RANGE_SIZE;
        }

        char **args = option_parser_get_args(&opts);
        if (!strv_isempty(args)) {
                arg_kernel_cmdline_extra = strv_copy(args);
                if (!arg_kernel_cmdline_extra)
                        return log_oom();
        }

        return 1;
}

static int open_vsock(void) {
        static const union sockaddr_union bind_addr = {
                .vm.svm_family = AF_VSOCK,
                .vm.svm_cid = VMADDR_CID_ANY,
                .vm.svm_port = VMADDR_PORT_ANY,
        };

        _cleanup_close_ int vsock_fd = xsocket(AF_VSOCK, SOCK_STREAM, /* protocol= */ 0);
        if (vsock_fd < 0)
                return log_error_errno(vsock_fd, "Failed to open AF_VSOCK socket: %m");

        if (bind(vsock_fd, &bind_addr.sa, sizeof(bind_addr.vm)) < 0)
                return log_error_errno(errno, "Failed to bind to VSOCK address %u:%u: %m", bind_addr.vm.svm_cid, bind_addr.vm.svm_port);

        if (listen(vsock_fd, SOMAXCONN_DELUXE) < 0)
                return log_error_errno(errno, "Failed to listen on VSOCK: %m");

        return TAKE_FD(vsock_fd);
}

typedef struct NotifyServerData {
        unsigned cid; /* The CID of our VM, we'll only accept notifications from there */
        int exit_status; /* The exit status reported by the VM, or INT_MAX if none was reported yet */
} NotifyServerData;

typedef struct NotifyConnectionData {
        char buffer[NOTIFY_BUFFER_MAX+1];
        size_t full;
        NotifyServerData *server;
} NotifyConnectionData;

static int read_vsock_notify(NotifyConnectionData *d, int fd) {
        int r;

        assert(d);
        assert(fd >= 0);

        for (;;) {
                assert(d->full < sizeof(d->buffer));

                ssize_t n = read(fd, d->buffer + d->full, sizeof(d->buffer) - d->full);
                if (n < 0) {
                        if (ERRNO_IS_TRANSIENT(errno))
                                return 0;

                        return log_error_errno(errno, "Failed to read notification message: %m");
                }
                if (n == 0) /* We hit EOF! Let's parse this */
                        break;

                if ((size_t) n >= sizeof(d->buffer) - d->full)
                        return log_error_errno(SYNTHETIC_ERRNO(EBADMSG), "Received notify message exceeded maximum size.");

                d->full += n;
        }

        /* We reached EOF, now parse the thing */
        assert(d->full < sizeof(d->buffer));
        d->buffer[d->full] = 0;

        _cleanup_strv_free_ char **tags = strv_split(d->buffer, "\n\r");
        if (!tags)
                return log_oom();

        if (DEBUG_LOGGING) {
                _cleanup_free_ char *j = strv_join(tags, " ");
                log_debug("Received notification message with tags: %s", strnull(j));
        }

        const char *status = strv_find_startswith(tags, "STATUS=");
        if (status)
                (void) sd_notifyf(/* unset_environment= */ false, "STATUS=VM running: %s", status);

        if (strv_contains(tags, "READY=1")) {
                r = sd_notify(/* unset_environment= */ false, "READY=1");
                if (r < 0)
                        log_warning_errno(r, "Failed to send readiness notification, ignoring: %m");

                if (!status)
                        (void) sd_notifyf(/* unset_environment= */ false, "STATUS=VM running.");
        }

        const char *p = strv_find_startswith(tags, "EXIT_STATUS=");
        if (p) {
                uint8_t k = 0;
                r = safe_atou8(p, &k);
                if (r < 0)
                        log_warning_errno(r, "Failed to parse exit status from %s, ignoring: %m", p);
                else
                        d->server->exit_status = k;
        }

        return 1; /* done */
}

static int vmspawn_dispatch_notify_fd(sd_event_source *source, int fd, uint32_t revents, void *userdata) {
        NotifyConnectionData *d = ASSERT_PTR(userdata);
        int r;

        assert(source);
        assert(fd >= 0);

        r = read_vsock_notify(d, fd);
        if (r != 0) {
                int q;

                /* If we are done or are seeing an error we'll turn off floating mode, which means the event
                 * loop itself won't keep the event source pinned anymore, and since no one else (hopefully!)
                 * keeps a reference anymore the whole thing will be released once we exit from this handler
                 * here. */

                q = sd_event_source_set_floating(source, false);
                if (q < 0)
                        log_warning_errno(q, "Failed to disable floating mode of event source, ignoring: %m");

                return r;
        }

        return 0;
}

static int vmspawn_dispatch_vsock_connections(sd_event_source *source, int fd, uint32_t revents, void *userdata) {
        NotifyServerData *server = ASSERT_PTR(userdata);
        _cleanup_close_ int conn_fd = -EBADF;
        sd_event *event;
        int r;

        assert(source);
        assert(fd >= 0);

        if (revents != EPOLLIN) {
                log_warning("Got unexpected poll event for VSOCK fd.");
                return 0;
        }

        union sockaddr_union peer = {};
        socklen_t peer_len = sizeof(peer);
        conn_fd = accept4(fd, &peer.sa, &peer_len, SOCK_CLOEXEC|SOCK_NONBLOCK);
        if (conn_fd < 0) {
                if (ERRNO_IS_TRANSIENT(errno))
                        return 0;

                log_warning_errno(errno, "Failed to accept connection from VSOCK connection, ignoring: %m");
                return 0;
        }

        /* We listen on VMADDR_CID_ANY, hence other VMs and local processes can connect to us too. Only
         * process notifications that originate from our own VM. */
        assert(peer_len >= sizeof(peer.vm));
        assert(peer.vm.svm_family == AF_VSOCK);
        if (peer.vm.svm_cid != server->cid) {
                log_ratelimit_warning(NOTIFY_LOG_RATELIMIT,
                                      "Got notification connection from unexpected VSOCK CID %u (expected %u), ignoring.",
                                      peer.vm.svm_cid, server->cid);
                return 0;
        }

        /* sd_notify() always binds to a privileged port when talking AF_VSOCK, if it has the privileges to.
         * Hence insist on that, so that unprivileged code inside the VM cannot send us notifications. */
        if (peer.vm.svm_port > VSOCK_PORT_PRIVILEGED_MAX) {
                log_ratelimit_warning(NOTIFY_LOG_RATELIMIT,
                                      "Got notification connection from unprivileged VSOCK port %u, ignoring.",
                                      peer.vm.svm_port);
                return 0;
        }

        event = sd_event_source_get_event(source);
        if (!event)
                return log_error_errno(SYNTHETIC_ERRNO(ENOENT), "Failed to retrieve event from event source, exiting task");

        _cleanup_free_ NotifyConnectionData *d = new(NotifyConnectionData, 1);
        if (!d)
                return log_oom();

        *d = (NotifyConnectionData) {
                .server = server,
        };

        /* add a new floating task to read from the connection */
        _cleanup_(sd_event_source_unrefp) sd_event_source *s = NULL;
        r = sd_event_add_io(event, &s, conn_fd, EPOLLIN, vmspawn_dispatch_notify_fd, d);
        if (r < 0)
                return log_error_errno(r, "Failed to allocate notify connection event source: %m");

        r = sd_event_source_set_io_fd_own(s, /* own= */ true);
        if (r < 0)
                return log_error_errno(r, "Failed to pass ownership of notify to event source: %m");
        TAKE_FD(conn_fd); /* conn_fd is now owned by the event loop so don't clean it up */

        r = sd_event_source_set_destroy_callback(s, free);
        if (r < 0)
                return log_error_errno(r, "Failed to set destroy callback on event source: %m");
        TAKE_PTR(d); /* The data object will now automatically be freed by the event source when it goes away */

        /* Finally, make sure the event loop pins the event source */
        r = sd_event_source_set_floating(s, true);
        if (r < 0)
                return log_error_errno(r, "Failed to set event source to floating mode: %m");

        (void) sd_event_source_set_description(s, "vmspawn-notify-socket-connection");

        return 0;
}

static int setup_notify_parent(
                sd_event *event,
                int fd,
                NotifyServerData *server,
                sd_event_source **ret_notify_event_source) {

        int r;

        assert(event);
        assert(fd >= 0);
        assert(server);
        assert(VSOCK_CID_IS_REGULAR(server->cid));
        assert(ret_notify_event_source);

        r = sd_event_add_io(event, ret_notify_event_source, fd, EPOLLIN, vmspawn_dispatch_vsock_connections, server);
        if (r < 0)
                return log_error_errno(r, "Failed to allocate notify socket event source: %m");

        (void) sd_event_source_set_description(*ret_notify_event_source, "vmspawn-notify-socket-listen");

        return 0;
}

static int bus_open_in_machine(sd_bus **ret, unsigned cid, unsigned port, const char *private_key_path) {
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *bus = NULL;
        _cleanup_free_ char *ssh_escaped = NULL, *bus_address = NULL;
        char port_str[DECIMAL_STR_MAX(unsigned)], cid_str[DECIMAL_STR_MAX(unsigned)];
        int r;

        assert(ret);
        assert(private_key_path);

        r = sd_bus_new(&bus);
        if (r < 0)
                return r;

        const char *ssh = secure_getenv("SYSTEMD_SSH") ?: "ssh";
        ssh_escaped = bus_address_escape(ssh);
        if (!ssh_escaped)
                return -ENOMEM;

        xsprintf(port_str, "%u", port);
        xsprintf(cid_str, "%u", cid);

        bus_address = strjoin(
                "unixexec:path=", ssh_escaped,
                /* -x: Disable X11 forwarding
                 * -T: Disable PTY allocation */
                ",argv1=-xT",
                ",argv2=-o,argv3=IdentitiesOnly yes",
                ",argv4=-o,argv5=IdentityFile=", private_key_path,
                ",argv6=-p,argv7=", port_str,
                ",argv8=--",
                ",argv9=root@vsock/", cid_str,
                ",argv10=systemd-stdio-bridge"
        );
        if (!bus_address)
                return -ENOMEM;

        free_and_replace(bus->address, bus_address);
        bus->bus_client = true;
        bus->trusted = true;
        bus->runtime_scope = RUNTIME_SCOPE_SYSTEM;
        bus->is_local = false;

        r = sd_bus_start(bus);
        if (r < 0)
                return r;

        *ret = TAKE_PTR(bus);
        return 0;
}

static int shutdown_vm_graceful(sd_event_source *s, const struct signalfd_siginfo *si, void *userdata) {
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *bus = NULL;
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        ShutdownInfo *shutdown_info = ASSERT_PTR(userdata);
        SSHInfo *ssh_info = ASSERT_PTR(shutdown_info->ssh_info);
        int r;

        assert(s);
        assert(si);

        /* If we don't have the vsock address and the SSH key, go to fallback */
        if (ssh_info->cid == VMADDR_CID_ANY || !ssh_info->private_key_path)
                goto fallback;

        /*
         * In order we should try:
         * 1. PowerOff from logind respects inhibitors but might not be available
         * 2. PowerOff from systemd heavy handed but should always be available
         * 3. SIGKILL qemu (this waits for qemu to die still)
         * 4. kill ourselves by shutting down our event loop (this does not wait for qemu)
         */

        r = bus_open_in_machine(&bus, ssh_info->cid, ssh_info->port, ssh_info->private_key_path);
        if (r < 0) {
                log_warning_errno(r, "Failed to connect to VM to forward signal, ignoring: %m");
                goto fallback;
        }

        r = bus_call_method(bus, bus_login_mgr, "PowerOff", &error, /* ret_reply= */ NULL, "b", false);
        if (r >= 0) {
                log_info("Requested powering off VM through D-Bus.");
                return 0;
        }

        log_warning_errno(r, "Failed to shutdown VM via logind, ignoring: %s", bus_error_message(&error, r));
        sd_bus_error_free(&error);

        r = bus_call_method(bus, bus_systemd_mgr, "PowerOff", &error, /* ret_reply= */ NULL, /* types= */ NULL);
        if (r >= 0) {
                log_info("Requested powering off VM through D-Bus.");
                return 0;
        }

        log_warning_errno(r, "Failed to shutdown VM via systemd, ignoring: %s", bus_error_message(&error, r));

fallback:
        /* at this point SSH clearly isn't working so don't try it again */
        TAKE_STRUCT(*ssh_info);

        /* Backup method to shut down the VM when D-BUS access over SSH is not available */
        if (shutdown_info->pidref) {
                r = pidref_kill(shutdown_info->pidref, SIGKILL);
                if (r < 0)
                        log_warning_errno(r, "Failed to kill qemu, terminating: %m");
                else {
                        TAKE_PTR(shutdown_info->pidref);
                        log_info("Trying to halt qemu. Send SIGTERM again to trigger vmspawn to immediately terminate.");
                        return 0;
                }
        }

        return sd_event_exit(sd_event_source_get_event(s), /* code= */ 0);
}

/* QEMU's stdio is the console PTY, which nothing reads before the PTY forwarder starts. When we fail before
 * the guest runs, copy what QEMU wrote (e.g. why it refused to start) to stderr, so that error messages
 * aren't lost. */
static void flush_console_to_stderrp(int *master) {
        char buf[4096];
        ssize_t n;

        assert(master);

        if (*master < 0)
                return;

        /* The PTY master is non-blocking. It fails with EIO once QEMU has exited and the buffer is empty. */
        while ((n = read(*master, buf, sizeof(buf))) > 0)
                (void) loop_write(STDERR_FILENO, buf, n);
        if (n < 0 && !IN_SET(errno, EAGAIN, EIO))
                log_debug_errno(errno, "Failed to read QEMU console output, ignoring: %m");
}

static int on_child_exit(sd_event_source *s, const siginfo_t *si, void *userdata) {
        assert(s);
        assert(si);

        /* Let's first do some logging about the exit status of the child. */

        int ret;
        if (si->si_code == CLD_EXITED) {
                if (si->si_status == EXIT_SUCCESS)
                        log_debug("Child process " PID_FMT " exited successfully.", si->si_pid);
                else
                        log_error("Child process " PID_FMT " died with a failure exit status %i.", si->si_pid, si->si_status);

                ret = si->si_status;
        } else if (si->si_code == CLD_KILLED)
                ret = log_error_errno(SYNTHETIC_ERRNO(EPROTO),
                                      "Child process " PID_FMT " was killed by signal %s.",
                                      si->si_pid, signal_to_string(si->si_status));
        else if (si->si_code == CLD_DUMPED)
                ret = log_error_errno(SYNTHETIC_ERRNO(EPROTO),
                                      "Child process " PID_FMT " dumped core by signal %s.",
                                      si->si_pid, signal_to_string(si->si_status));
        else
                ret = log_error_errno(SYNTHETIC_ERRNO(EPROTO),
                                      "Got unexpected exit code %i from child.",
                                      si->si_code);

        /* Regardless of whether the main qemu process or an auxiliary process died, let's exit either way
         * as it's very likely that the main qemu process won't be able to operate properly anymore if one
         * of the auxiliary processes died. */

        sd_event_exit(sd_event_source_get_event(s), ret);
        return 0;
}

static bool smbios_supported(void) {
        /* SMBIOS is always available on x86 (via SeaBIOS fallback), but on
         * other architectures it requires UEFI firmware to be loaded. */
        return ARCHITECTURE_SUPPORTS_SMBIOS &&
               (IN_SET(native_architecture(), ARCHITECTURE_X86, ARCHITECTURE_X86_64) || arg_firmware_type == FIRMWARE_UEFI);
}

static int add_vsock_credential(int vsock_fd) {
        assert(vsock_fd >= 0);

        union sockaddr_union addr;
        socklen_t addr_len = sizeof addr.vm;
        if (getsockname(vsock_fd, &addr.sa, &addr_len) < 0)
                return -errno;

        assert(addr_len >= sizeof addr.vm);
        assert(addr.vm.svm_family == AF_VSOCK);

        _cleanup_free_ char *value = NULL;
        if (asprintf(&value, "vsock-stream:%u:%u", (unsigned) VMADDR_CID_HOST, addr.vm.svm_port) < 0)
                return -ENOMEM;

        return machine_credential_add(&arg_credentials, "vmm.notify_socket", value, SIZE_MAX);
}

static int append_credential(const char *id, const char *data) {
        int r;

        assert(id);
        assert(data);

        MachineCredential *existing = machine_credential_find(&arg_credentials, id);
        if (!existing) {
                r = machine_credential_add(&arg_credentials, id, data, SIZE_MAX);
                if (r < 0)
                        return log_error_errno(r, "Failed to add %s credential: %m", id);

                return 0;
        }

        if (existing->size >= INT_MAX)
                return log_error_errno(SYNTHETIC_ERRNO(EFBIG),
                                       "Existing %s credential is too large (%zu bytes).",
                                       id, existing->size);

        _cleanup_free_ char *combined = NULL;
        if (existing->size > 0 && existing->data[existing->size - 1] != '\n')
                r = asprintf(&combined, "%.*s\n%s", (int) existing->size, existing->data, data);
        else
                r = asprintf(&combined, "%.*s%s", (int) existing->size, existing->data, data);
        if (r < 0)
                return log_oom();

        free_and_replace_full(existing->data, combined, erase_and_free);
        existing->size = r;

        return 0;
}

/* Passes an fd to QEMU that QEMU shall access via a regular path, for all the options that don't understand
 * fdsets. Takes possession of the fd, and places it in owned_fds.
 *
 * Opening the returned /proc/self/fd/ path reopens the inode, i.e. is subject to the usual access checks.
 * QEMU possibly runs under a different UID than we do, hence if the inode isn't accessible to everyone pass a
 * copy in a memfd instead. */
static int pass_file(FDSet *owned_fds, int **pass_fds, size_t *n_pass_fds, int _fd, const char *name, char **ret_path) {
        _cleanup_close_ int fd = TAKE_FD(_fd);
        int r;

        assert(owned_fds);
        assert(pass_fds);
        assert(n_pass_fds);
        assert(fd >= 0);
        assert(name);
        assert(ret_path);

        struct stat st;
        if (fstat(fd, &st) < 0)
                return log_error_errno(errno, "Failed to stat '%s': %m", name);

        if (!S_ISREG(st.st_mode) || !FLAGS_SET(st.st_mode, S_IROTH)) {
                _cleanup_close_ int copy_fd = memfd_clone_fd(fd, "vmspawn-file", O_RDONLY|O_CLOEXEC);
                if (copy_fd < 0)
                        return log_error_errno(copy_fd, "Failed to copy '%s' into memory: %m", name);

                close_and_replace(fd, copy_fd);
        }

        _cleanup_free_ char *path = strdup(FORMAT_PROC_FD_PATH(fd));
        if (!path)
                return log_oom();

        if (!GREEDY_REALLOC(*pass_fds, *n_pass_fds + 1))
                return log_oom();

        int fd_nr = fd;
        r = fdset_consume(owned_fds, TAKE_FD(fd));
        if (r < 0)
                return log_oom();

        (*pass_fds)[(*n_pass_fds)++] = fd_nr;

        *ret_path = TAKE_PTR(path);
        return 0;
}

static int pass_path(FDSet *owned_fds, int **pass_fds, size_t *n_pass_fds, const char *path, char **ret_path) {
        assert(path);

        int fd = xopenat(AT_FDCWD, path, O_RDONLY);
        if (fd < 0)
                return log_error_errno(fd, "Failed to open '%s': %m", path);

        return pass_file(owned_fds, pass_fds, n_pass_fds, fd, path, ret_path);
}

static int pass_data(FDSet *owned_fds, int **pass_fds, size_t *n_pass_fds, const struct iovec *data, const char *name, char **ret_path) {
        assert(data);
        assert(name);

        int fd = data_fd_from_iovec("vmspawn-data", data);
        if (fd < 0)
                return log_error_errno(fd, "Failed to allocate memfd for '%s': %m", name);

        return pass_file(owned_fds, pass_fds, n_pass_fds, fd, name, ret_path);
}

static int cmdline_add_smbios11_string(
                char ***cmdline,
                FDSet *owned_fds,
                int **pass_fds,
                size_t *n_pass_fds,
                const char *content,
                const char *name) {
        int r;

        assert(cmdline);
        assert(content);

        _cleanup_free_ char *p = NULL;
        r = pass_data(owned_fds, pass_fds, n_pass_fds, &IOVEC_MAKE_STRING(content), name, &p);
        if (r < 0)
                return r;

        if (strv_extend(cmdline, "-smbios") < 0)
                return log_oom();

        if (strv_extend_joined(cmdline, "type=11,path=", p) < 0)
                return log_oom();

        return 0;
}

static int cmdline_add_kernel_cmdline(char ***cmdline, FDSet *owned_fds, int **pass_fds, size_t *n_pass_fds) {
        int r;

        assert(cmdline);

        if (strv_isempty(arg_kernel_cmdline_extra))
                return 0;

        _cleanup_free_ char *kcl = strv_join(arg_kernel_cmdline_extra, " ");
        if (!kcl)
                return log_oom();

        size_t kcl_len = strlen(kcl);
        if (kcl_len >= KERNEL_CMDLINE_SIZE)
                return log_error_errno(SYNTHETIC_ERRNO(E2BIG),
                                       "Kernel command line length (%zu) exceeds the kernel's COMMAND_LINE_SIZE (%d).",
                                       kcl_len, KERNEL_CMDLINE_SIZE);

        if (arg_linux_image_type >= 0 && arg_linux_image_type != KERNEL_IMAGE_TYPE_UKI) {
                if (strv_extend_many(cmdline, "-append", kcl) < 0)
                        return log_oom();
        } else {
                if (!smbios_supported()) {
                        log_warning("Cannot append extra args to kernel cmdline, native architecture doesn't support SMBIOS, ignoring.");
                        return 0;
                }

                FOREACH_STRING(id, "io.systemd.stub.kernel-cmdline-extra", "io.systemd.boot.kernel-cmdline-extra") {
                        _cleanup_free_ char *content = strjoin(id, "=", kcl);
                        if (!content)
                                return log_oom();

                        r = cmdline_add_smbios11_string(cmdline, owned_fds, pass_fds, n_pass_fds, content, id);
                        if (r < 0)
                                return r;
                }
        }

        return 0;
}

static int cmdline_add_credentials(char ***cmdline, FDSet *owned_fds, int **pass_fds, size_t *n_pass_fds) {
        int r;

        assert(cmdline);

        FOREACH_ARRAY(cred, arg_credentials.credentials, arg_credentials.n_credentials) {
                _cleanup_free_ char *cred_data_b64 = NULL;
                ssize_t n;

                n = base64mem(cred->data, cred->size, &cred_data_b64);
                if (n < 0)
                        return log_oom();

                if (smbios_supported()) {
                        _cleanup_(erase_and_freep) char *content = NULL;
                        if (asprintf(&content, "io.systemd.credential.binary:%s=%s", cred->id, cred_data_b64) < 0)
                                return log_oom();

                        r = cmdline_add_smbios11_string(cmdline, owned_fds, pass_fds, n_pass_fds, content, cred->id);
                        if (r < 0)
                                return r;

                } else if (ARCHITECTURE_SUPPORTS_FW_CFG) {
                        /* fw_cfg keys are limited to 55 characters */
                        _cleanup_free_ char *key = strjoin("opt/io.systemd.credentials/", cred->id);
                        if (!key)
                                return log_oom();

                        if (strlen(key) <= QEMU_FW_CFG_MAX_KEY_LEN) {
                                _cleanup_free_ char *p = NULL;
                                r = pass_data(owned_fds, pass_fds, n_pass_fds, &IOVEC_MAKE(cred->data, cred->size), cred->id, &p);
                                if (r < 0)
                                        return r;

                                if (strv_extend(cmdline, "-fw_cfg") < 0)
                                        return log_oom();

                                if (strv_extendf(cmdline, "name=%s,file=%s", key, p) < 0)
                                        return log_oom();

                                continue;
                        }

                        /* Fall through to kernel command line if key is too long */
                        log_notice("fw_cfg key '%s' exceeds %d character limit, passing credential via kernel command line. "
                                   "Note that this will make literal credentials readable to unprivileged userspace.",
                                   key, QEMU_FW_CFG_MAX_KEY_LEN);

                        if (arg_linux_image_type < 0)
                                return log_error_errno(
                                                SYNTHETIC_ERRNO(E2BIG),
                                                "Cannot pass credential '%s' to VM, fw_cfg key exceeds %d character limit and no kernel for direct boot specified.",
                                                cred->id,
                                                QEMU_FW_CFG_MAX_KEY_LEN);

                        if (strv_extendf(&arg_kernel_cmdline_extra,
                                         "systemd.set_credential_binary=%s:%s", cred->id, cred_data_b64) < 0)
                                return log_oom();

                } else if (arg_linux_image_type >= 0) {
                        log_notice("Both SMBIOS and fw_cfg are not supported, passing credential via kernel command line. "
                                   "Note that this will make literal credentials readable to unprivileged userspace.");
                        if (strv_extendf(&arg_kernel_cmdline_extra,
                                         "systemd.set_credential_binary=%s:%s", cred->id, cred_data_b64) < 0)
                                return log_oom();
                } else
                        return log_error_errno(
                                        SYNTHETIC_ERRNO(EOPNOTSUPP),
                                        "Cannot pass credential '%s' to VM, native architecture doesn't support SMBIOS or fw_cfg and no kernel for direct boot specified.",
                                        cred->id);
        }

        return 0;
}

static int cmdline_add_smbios11(char ***cmdline, FDSet *owned_fds, int **pass_fds, size_t *n_pass_fds) {
        int r;

        assert(cmdline);

        if (strv_isempty(arg_smbios11))
                return 0;

        if (!smbios_supported()) {
                log_warning("Cannot issue SMBIOS Type #11 strings, native architecture doesn't support SMBIOS, ignoring.");
                return 0;
        }

        STRV_FOREACH(i, arg_smbios11) {
                r = cmdline_add_smbios11_string(cmdline, owned_fds, pass_fds, n_pass_fds, *i, "smbios11");
                if (r < 0)
                        return r;
        }

        return 0;
}

static int cmdline_add_smbios1(char ***cmdline) {
        assert(cmdline);

        if (!smbios_supported())
                return 0;

        /* Make ourselves identifiable to the VM payload via the SMBIOS Type #1 "System Information"
         * structure, similar to what OpenStack Nova or RHV do. We leave the manufacturer ("QEMU") and
         * the product name (e.g. "Standard PC (Q35 + ICH9, 2009)" or "KVM Virtual Machine") at QEMU's
         * defaults though, since payloads (including systemd-detect-virt) look at these to recognize QEMU
         * and KVM. Instead, we only set the family field, which QEMU leaves empty by default, and which
         * the guest kernel exposes in /sys/class/dmi/id/product_family. */
        if (strv_extend_many(cmdline, "-smbios", "type=1,family=systemd-vmspawn") < 0)
                return log_oom();

        return 0;
}

static int handle_userns_error(int error, const char *what) {
        assert(error < 0);
        assert(what);

        /* Unless user namespaces were explicitly requested, continue without if we cannot have them. Returns
         * zero in that case. */

        if (arg_userns > 0)
                return log_error_errno(error, "Failed to set up user namespace for %s: %m", what);

        log_notice_errno(error, "Failed to set up user namespace for %s, continuing without: %m", what);
        return 0;
}

static int acquire_tpm_userns(const char *state_dir, int *ret_userns_fd, int ret_mount_fds[static 2]) {
        int r;

        assert(state_dir);
        assert(ret_userns_fd);
        assert(ret_mount_fds);

        _cleanup_close_ int userns_fd = nsresource_allocate_userns(/* vl= */ NULL, /* name= */ NULL, NSRESOURCE_UIDS_1);
        if (userns_fd < 0)
                return userns_fd;

        _cleanup_close_ int state_dir_fd = xopenat(AT_FDCWD, state_dir, O_DIRECTORY|O_PATH);
        if (state_dir_fd < 0)
                return log_debug_errno(state_dir_fd, "Failed to open TPM state directory '%s': %m", state_dir);

        /* We run two processes one after the other, each in its own mount namespace. The mount goes away
         * along with the mount namespace, hence acquire it twice. */
        _cleanup_close_pair_ int mount_fds[2] = EBADF_PAIR;
        FOREACH_ELEMENT(fd, mount_fds) {
                r = vmspawn_userns_mount_directory(userns_fd, state_dir_fd, geteuid(), /* uid_range= */ 1, fd);
                if (r < 0)
                        return r;
        }

        *ret_userns_fd = TAKE_FD(userns_fd);
        ret_mount_fds[0] = TAKE_FD(mount_fds[0]);
        ret_mount_fds[1] = TAKE_FD(mount_fds[1]);
        return 0;
}

static int start_tpm(
                const char *swtpm,
                const char *runtime_dir,
                int *ret_fd,
                PidRef *ret_pidref) {

        int r;

        assert(swtpm);
        assert(runtime_dir);
        assert(ret_fd);
        assert(ret_pidref);

        _cleanup_free_ char *transient_state_dir = NULL;
        const char *state_dir;
        if (arg_tpm_state_path)
                state_dir = arg_tpm_state_path;
        else {
                transient_state_dir = path_join(runtime_dir, "tpm");
                if (!transient_state_dir)
                        return log_oom();

                state_dir = transient_state_dir;
        }

        r = mkdir_p(state_dir, 0700);
        if (r < 0)
                return log_error_errno(r, "Failed to create TPM state directory '%s': %m", state_dir);

        _cleanup_close_ int userns_fd = -EBADF;
        _cleanup_close_pair_ int mount_fds[2] = EBADF_PAIR;
        if (arg_userns != 0) {
                r = acquire_tpm_userns(state_dir, &userns_fd, mount_fds);
                if (r < 0) {
                        r = handle_userns_error(r, "swtpm");
                        if (r < 0)
                                return r;
                }
        }

        if (userns_fd >= 0) {
                /* nsresourced prohibits creating files on the mounts of the host, hence provide a private /tmp/,
                 * which swtpm_setup needs. */
                r = namespace_fork_full(
                                "(swtpm-manufacture-ns)",
                                "(swtpm-manufacture)",
                                /* stdio_fds= */ NULL,
                                &mount_fds[0], 1,
                                FORK_RESET_SIGNALS|FORK_DEATHSIG_SIGTERM|FORK_CLOSE_ALL_FDS|FORK_REOPEN_LOG|FORK_LOG|FORK_WAIT|
                                FORK_NEW_MOUNTNS|FORK_MOUNTNS_SLAVE|FORK_PRIVATE_TMP,
                                /* pidns_fd= */ -EBADF,
                                /* mntns_fd= */ -EBADF,
                                /* netns_fd= */ -EBADF,
                                userns_fd,
                                /* root_fd= */ -EBADF,
                                /* namespace_flags= */ 0,
                                /* ret= */ NULL);
                if (r < 0)
                        return r;
                if (r == 0) {
                        /* Child */

                        r = vmspawn_userns_attach_mount(mount_fds[0]);
                        if (r < 0)
                                _exit(EXIT_FAILURE);

                        /* swtpm_setup calls initgroups(), even if it doesn't change UID */
                        r = capability_bounding_set_drop(
                                        (UINT64_C(1) << CAP_SETUID)|(UINT64_C(1) << CAP_SETGID),
                                        /* right_now= */ true);
                        if (r < 0) {
                                log_error_errno(r, "Failed to drop capabilities for swtpm_setup: %m");
                                _exit(EXIT_FAILURE);
                        }

                        /* swtpm_setup needs a place for temporary files, make sure it uses the private /tmp/ */
                        if (unsetenv("TMPDIR") < 0) {
                                log_error_errno(errno, "Failed to unset $TMPDIR: %m");
                                _exit(EXIT_FAILURE);
                        }

                        r = manufacture_swtpm(COMMON_PREPARE_ROOTFS_MOUNT_PATH, /* secret= */ NULL);
                        _exit(r < 0 ? EXIT_FAILURE : EXIT_SUCCESS);
                }

                state_dir = COMMON_PREPARE_ROOTFS_MOUNT_PATH;
        } else {
                r = manufacture_swtpm(state_dir, /* secret= */ NULL);
                if (r < 0)
                        return r;
        }

        _cleanup_close_pair_ int pair[2] = EBADF_PAIR;
        r = xsocketpair_full(AF_UNIX, SOCK_STREAM, /* protocol= */ 0, XSOCKET_ACCEPT_FD, pair);
        if (r < 0)
                return log_error_errno(r, "Failed to create TPM socketpair: %m");

        _cleanup_strv_free_ char **argv = NULL;
        argv = strv_new(swtpm, "socket", "--tpm2", "--tpmstate");
        if (!argv)
                return log_oom();

        r = strv_extend_joined(&argv, "dir=", state_dir);
        if (r < 0)
                return log_oom();

        r = strv_extend_many(&argv, "--ctrl", "type=unixio,clientfd=3");
        if (r < 0)
                return log_oom();

        /* The control socket must come first, so that it ends up as fd 3 */
        int fds[] = { pair[0], mount_fds[1] };
        r = namespace_fork_full(
                        "(swtpm-ns)",
                        "(swtpm)",
                        (const int[3]) { -EBADF, STDOUT_FILENO, STDERR_FILENO },
                        fds, userns_fd >= 0 ? 2 : 1,
                        FORK_RESET_SIGNALS|FORK_DEATHSIG_SIGTERM|FORK_CLOSE_ALL_FDS|FORK_REOPEN_LOG|FORK_REARRANGE_STDIO|FORK_PACK_FDS|FORK_CLOEXEC_OFF|FORK_LOG|
                        (userns_fd >= 0 ? FORK_NEW_MOUNTNS|FORK_MOUNTNS_SLAVE|FORK_PRIVATE_TMP : 0),
                        /* pidns_fd= */ -EBADF,
                        /* mntns_fd= */ -EBADF,
                        /* netns_fd= */ -EBADF,
                        userns_fd,
                        /* root_fd= */ -EBADF,
                        /* namespace_flags= */ 0,
                        ret_pidref);
        if (r < 0)
                return r;
        if (r == 0) {
                /* Child */

                if (userns_fd >= 0) {
                        /* Note that FORK_PACK_FDS updated the array with the new fd numbers */
                        r = vmspawn_userns_attach_mount(fds[1]);
                        if (r < 0)
                                _exit(EXIT_FAILURE);

                        safe_close(fds[1]);

                        r = capability_bounding_set_drop(/* keep= */ 0, /* right_now= */ true);
                        if (r < 0) {
                                log_error_errno(r, "Failed to drop capabilities for swtpm: %m");
                                _exit(EXIT_FAILURE);
                        }
                }

                execv(argv[0], argv);
                log_error_errno(errno, "Failed to execute '%s': %m", argv[0]);
                _exit(EXIT_FAILURE);
        }

        *ret_fd = TAKE_FD(pair[1]);

        return 0;
}

static int discover_root(char **ret) {
        int r;
        _cleanup_(dissected_image_unrefp) DissectedImage *image = NULL;
        _cleanup_free_ char *root = NULL;

        assert(ret);

        r = dissect_image_file_and_warn(
                        arg_image,
                        /* verity= */ NULL,
                        /* mount_options= */ NULL,
                        /* image_policy= */ NULL,
                        /* filter= */ NULL,
                        /* flags= */ 0,
                        &image);
        if (r < 0)
                return r;

        if (image->partitions[PARTITION_ROOT].found)
                root = strjoin("root=PARTUUID=", SD_ID128_TO_UUID_STRING(image->partitions[PARTITION_ROOT].uuid));
        else if (image->partitions[PARTITION_USR].found)
                root = strjoin("mount.usr=PARTUUID=", SD_ID128_TO_UUID_STRING(image->partitions[PARTITION_USR].uuid));
        else
                return log_error_errno(SYNTHETIC_ERRNO(ENOENT), "Cannot perform a direct kernel boot without a root or usr partition, refusing");

        if (!root)
                return log_oom();

        *ret = TAKE_PTR(root);
        return 0;
}

static int find_virtiofsd(char **ret) {
        int r;

        assert(ret);

        r = find_executable("virtiofsd", ret);
        if (r >= 0)
                return 0;
        if (r != -ENOENT)
                return log_error_errno(r, "Error while searching for virtiofsd: %m");

        FOREACH_STRING(file, "/usr/libexec/virtiofsd", "/usr/lib/virtiofsd") {
                if (access(file, X_OK) >= 0) {
                        _cleanup_free_ char *copy = strdup(file);
                        if (!copy)
                                return log_oom();

                        *ret = TAKE_PTR(copy);
                        return 0;
                }

                if (!IN_SET(errno, ENOENT, EACCES))
                        return log_error_errno(errno, "Error while searching for virtiofsd: %m");
        }

        return log_error_errno(SYNTHETIC_ERRNO(ENOENT), "Failed to find virtiofsd binary.");
}

static int acquire_virtiofsd_userns(
                const char *directory,
                uid_t source_uid,
                uid_t uid_range,
                int *ret_userns_fd,
                int *ret_mount_fd) {

        int r;

        assert(directory);
        assert(ret_userns_fd);
        assert(ret_mount_fd);

        _cleanup_close_ int directory_fd = xopenat(AT_FDCWD, directory, O_DIRECTORY|O_PATH);
        if (directory_fd < 0)
                return log_debug_errno(directory_fd, "Failed to open '%s': %m", directory);

        /* The ID mapped mount only covers the directory itself, but not any mounts below it. */
        r = fd_has_submounts(directory_fd);
        if (r < 0)
                return r;
        if (r > 0)
                return log_debug_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "Directory '%s' contains further mounts, cannot map it into user namespace.", directory);

        _cleanup_close_ int userns_fd = nsresource_allocate_userns(/* vl= */ NULL, /* name= */ NULL, NSRESOURCE_UIDS_64K);
        if (userns_fd < 0)
                return userns_fd;

        r = vmspawn_userns_mount_directory(userns_fd, directory_fd, source_uid, uid_range, ret_mount_fd);
        if (r < 0)
                return r;

        *ret_userns_fd = TAKE_FD(userns_fd);
        return 0;
}

static int virtiofsd_translate_ids(
                char ***argv,
                uid_t guest_uid,
                gid_t guest_gid,
                uid_t host_uid,
                gid_t host_gid,
                uid_t range) {

        assert(argv);

        if (strv_extend(argv, "--translate-uid") < 0)
                return log_oom();

        if (strv_extendf(argv, "map:" UID_FMT ":" UID_FMT ":" UID_FMT, guest_uid, host_uid, range) < 0)
                return log_oom();

        if (strv_extend(argv, "--translate-gid") < 0)
                return log_oom();

        if (strv_extendf(argv, "map:" GID_FMT ":" GID_FMT ":" GID_FMT, guest_gid, host_gid, range) < 0)
                return log_oom();

        return 0;
}

static int start_virtiofsd(
                const char *directory,
                uid_t source_uid,
                uid_t target_uid,
                uid_t uid_range,
                const char *runtime_dir,
                int *ret_fd,
                PidRef *ret_pidref) {

        int r;

        assert(directory);
        assert(runtime_dir);
        assert(ret_fd);

        _cleanup_free_ char *virtiofsd = NULL;
        r = find_virtiofsd(&virtiofsd);
        if (r < 0)
                return r;

        /* A VM may run several virtiofsd instances (one per shared dir), so the random suffix keeps their
         * sockets distinct within the machine's runtime directory. */
        _cleanup_free_ char *listen_address = NULL;
        if (asprintf(&listen_address, "%s/sock-%"PRIx64, runtime_dir, random_u64()) < 0)
                return log_oom();

        _cleanup_close_ int sock = xsocket_full(AF_UNIX, SOCK_STREAM, /* protocol= */ 0, XSOCKET_ACCEPT_FD);
        if (sock < 0)
                return log_error_errno(sock, "Failed to create unix socket: %m");

        r = bind_unix_path(sock, AT_FDCWD, listen_address);
        if (r < 0)
                return log_error_errno(r, "Failed to bind unix socket to '%s': %m", listen_address);

        if (listen(sock, SOMAXCONN_DELUXE) < 0)
                return log_error_errno(errno, "Failed to listen on unix socket '%s': %m", listen_address);

        /* The socket path contains the machine name and doesn't fit into sun_path if the name is long. QEMU
         * can only connect to paths that fit, so we connect to virtiofsd ourselves and pass the connected
         * socket to QEMU. */
        _cleanup_close_ int fd = xsocket_full(AF_UNIX, SOCK_STREAM, /* protocol= */ 0, XSOCKET_ACCEPT_FD);
        if (fd < 0)
                return log_error_errno(fd, "Failed to create unix socket: %m");

        r = connect_unix_path(fd, AT_FDCWD, listen_address);
        if (r < 0)
                return log_error_errno(r, "Failed to connect to unix socket '%s': %m", listen_address);

        _cleanup_free_ char *sockstr = NULL;
        if (asprintf(&sockstr, "%i", sock) < 0)
                return log_oom();

        _cleanup_close_ int userns_fd = -EBADF, mapped_fd = -EBADF;

        /* If no UID is specified the IDs are supposed to be passed through as they are. For root we then map
         * the whole system/regular user range, otherwise we can only map our own user. */
        bool foreign = source_uid == FOREIGN_UID_MIN;
        uid_t map_uid = uid_is_valid(source_uid) ? source_uid : geteuid(),
                map_range = uid_is_valid(source_uid) ? MIN(uid_range, NSRESOURCE_UIDS_64K) :
                            geteuid() == 0 ? NSRESOURCE_UIDS_64K : 1;

        if (!foreign && arg_userns != 0) {
                r = acquire_virtiofsd_userns(directory, map_uid, map_range, &userns_fd, &mapped_fd);
                if (r < 0) {
                        r = handle_userns_error(r, "virtiofsd");
                        if (r < 0)
                                return r;
                }
        }

        /* QEMU doesn't support submounts so don't announce them */
        _cleanup_strv_free_ char **argv = strv_new(
                        virtiofsd,
                        "--shared-dir", foreign || userns_fd >= 0 ? COMMON_PREPARE_ROOTFS_MOUNT_PATH : directory,
                        "--xattr",
                        "--fd", sockstr,
                        "--no-announce-submounts",
                        "--log-level=error",
                        "--modcaps=-mknod");
        if (!argv)
                return log_oom();

        if (foreign) {
                assert(target_uid == 0);
                assert(uid_range == USERNS_RANGE_SIZE);

                userns_fd = nsresource_allocate_userns(/* vl= */ NULL, /* name= */ NULL, NSRESOURCE_UIDS_64K);
                if (userns_fd < 0)
                        return log_error_errno(userns_fd, "Failed to allocate user namespace for virtiofsd: %m");

                _cleanup_close_ int directory_fd = xopenat(AT_FDCWD, directory, O_DIRECTORY|O_PATH);
                if (directory_fd < 0)
                        return log_error_errno(directory_fd, "Failed to open '%s': %m", directory);

                r = mountfsd_mount_directory_fd(/* vl= */ NULL, directory_fd, userns_fd, DISSECT_IMAGE_FOREIGN_UID, &mapped_fd);
                if (r < 0)
                        return r;

        } else if (userns_fd >= 0) {
                /* The mount maps the source range to the range starting at 0 in the user namespace. Translate
                 * this to what the guest shall see. */
                uid_t guest_uid = uid_is_valid(target_uid) ? target_uid : map_uid;
                gid_t guest_gid = uid_is_valid(target_uid) ? (gid_t) target_uid :
                                  uid_is_valid(source_uid) ? (gid_t) source_uid : getegid();

                if (guest_uid != 0 || guest_gid != 0) {
                        r = virtiofsd_translate_ids(&argv, guest_uid, guest_gid, /* host_uid= */ 0, /* host_gid= */ 0, map_range);
                        if (r < 0)
                                return r;
                }

        } else if (source_uid != UID_INVALID && target_uid != UID_INVALID && uid_range != UID_INVALID &&
                   source_uid != target_uid) {
                r = virtiofsd_translate_ids(&argv, target_uid, target_uid, source_uid, source_uid, uid_range);
                if (r < 0)
                        return r;
        }

        r = namespace_fork_full(
                        "(virtiofsd-ns)",
                        "(virtiofsd)",
                        (const int[3]) { -EBADF, STDOUT_FILENO, STDERR_FILENO },
                        (int[]) { sock, mapped_fd }, mapped_fd >= 0 ? 2 : 1,
                        FORK_RESET_SIGNALS|FORK_DEATHSIG_SIGTERM|FORK_CLOSE_ALL_FDS|FORK_REOPEN_LOG|FORK_REARRANGE_STDIO|FORK_LOG|
                        (mapped_fd >= 0 ? FORK_NEW_MOUNTNS|FORK_MOUNTNS_SLAVE : 0),
                        /* pidns_fd= */ -EBADF,
                        /* mntns_fd= */ -EBADF,
                        /* netns_fd= */ -EBADF,
                        userns_fd,
                        /* root_fd= */ -EBADF,
                        /* namespace_flags= */ 0,
                        ret_pidref);
        if (r < 0)
                return r;
        if (r == 0) {
                /* Child */

                if (mapped_fd >= 0) {
                        r = vmspawn_userns_attach_mount(mapped_fd);
                        if (r < 0)
                                _exit(EXIT_FAILURE);
                }

                r = fd_cloexec(sock, /* cloexec= */ false);
                if (r < 0) {
                        log_error_errno(r, "Failed to disable cloexec on socket: %m");
                        _exit(EXIT_FAILURE);
                }

                r = invoke_callout_binary(argv[0], argv);
                log_error_errno(r, "Failed to execute '%s': %m", argv[0]);
                _exit(EXIT_FAILURE);
        }

        *ret_fd = TAKE_FD(fd);

        return 0;
}

static int bind_user_setup(
                const MachineBindUserContext *context,
                MachineCredentialContext *credentials,
                RuntimeMountContext *mounts) {

        int r;

        assert(credentials);
        assert(mounts);

        if (!context)
                return 0;

        FOREACH_ARRAY(bind_user, context->data, context->n_data) {
                _cleanup_free_ char *formatted = NULL;
                r = sd_json_variant_format(bind_user->payload_user->json, SD_JSON_FORMAT_NEWLINE, &formatted);
                if (r < 0)
                        return log_error_errno(r, "Failed to format JSON user record: %m");

                _cleanup_free_ char *cred = strjoin("userdb.transient.user.", bind_user->payload_user->user_name);
                if (!cred)
                        return log_oom();

                r = machine_credential_add(credentials, cred, formatted, SIZE_MAX);
                if (r < 0)
                        return r;

                formatted = mfree(formatted);
                r = sd_json_variant_format(bind_user->payload_group->json, SD_JSON_FORMAT_NEWLINE, &formatted);
                if (r < 0)
                        return log_error_errno(r, "Failed to format JSON group record: %m");

                free(cred);
                cred = strjoin("userdb.transient.group.", bind_user->payload_group->group_name);
                if (!cred)
                        return log_oom();

                r = machine_credential_add(credentials, cred, formatted, SIZE_MAX);
                if (r < 0)
                        return r;

                _cleanup_(runtime_mount_done) RuntimeMount mount = {
                        .source = strdup(user_record_home_directory(bind_user->host_user)),
                        .source_uid = bind_user->host_user->uid,
                        .target = strdup(user_record_home_directory(bind_user->payload_user)),
                        .target_uid = bind_user->payload_user->uid,
                };
                if (!mount.source || !mount.target)
                        return log_oom();

                if (!GREEDY_REALLOC(mounts->mounts, mounts->n_mounts + 1))
                        return log_oom();

                mounts->mounts[mounts->n_mounts++] = TAKE_STRUCT(mount);
        }

        return 0;
}

static int kernel_cmdline_extra_has_key(const char *key) {
        assert(key);

        /* Checks whether the extra kernel command line contains the given key, with or without a value. Note
         * that a single entry might contain multiple words, hence parse the joined command line, just like
         * the kernel will see it. */

        _cleanup_free_ char *cmdline = strv_join(arg_kernel_cmdline_extra, " ");
        if (!cmdline)
                return -ENOMEM;

        _cleanup_free_ char *value = NULL;
        return cmdline_get_key(cmdline, key, PROC_CMDLINE_VALUE_OPTIONAL, &value);
}

static int kernel_cmdline_maybe_append_root(void) {
        int r;

        if (strv_find_startswith(arg_kernel_cmdline_extra, "root=") ||
            strv_find_startswith(arg_kernel_cmdline_extra, "mount.usr="))
                return 0;

        _cleanup_free_ char *root = NULL;
        r = discover_root(&root);
        if (r < 0)
                return r;

        log_debug("Determined root file system '%s' from dissected image", root);

        if (strv_consume(&arg_kernel_cmdline_extra, TAKE_PTR(root)) < 0)
                return log_oom();

        return 0;
}

static int discover_boot_entry(const char *root, char **ret_linux, char ***ret_initrds) {
        _cleanup_(boot_config_free) BootConfig config = BOOT_CONFIG_NULL;
        _cleanup_free_ char *esp_path = NULL, *xbootldr_path = NULL;
        int r;

        assert(root);
        assert(ret_linux);
        assert(ret_initrds);

        esp_path = path_join(root, "efi");
        if (!esp_path)
                return log_oom();

        xbootldr_path = path_join(root, "boot");
        if (!xbootldr_path)
                return log_oom();

        r = boot_config_load(&config, esp_path, xbootldr_path);
        if (r < 0)
                return r;

        r = boot_config_select_special_entries(&config, /* skip_efivars= */ true);
        if (r < 0)
                return log_error_errno(r, "Failed to find special boot config entries: %m");

        const BootEntry *boot_entry = boot_config_default_entry(&config);

        if (boot_entry && !IN_SET(boot_entry->type, BOOT_ENTRY_TYPE1, BOOT_ENTRY_TYPE2))
                boot_entry = NULL;

        /* If we cannot determine a default entry search for UKIs (Type #2 EFI Unified Kernel Images)
         * then .conf files (Type #1 Boot Loader Specification Entries).
         * https://uapi-group.org/specifications/specs/boot_loader_specification */
        if (!boot_entry)
                FOREACH_ARRAY(entry, config.entries, config.n_entries)
                        if (entry->type == BOOT_ENTRY_TYPE2) { /* UKI */
                                boot_entry = entry;
                                break;
                        }

        if (!boot_entry)
                FOREACH_ARRAY(entry, config.entries, config.n_entries)
                        if (entry->type == BOOT_ENTRY_TYPE1) { /* .conf */
                                boot_entry = entry;
                                break;
                        }

        if (!boot_entry)
                return log_error_errno(SYNTHETIC_ERRNO(ENOENT), "Failed to discover any boot entries.");

        log_debug("Discovered boot entry %s (%s)", boot_entry->id, boot_entry_type_description_to_string(boot_entry->type));

        _cleanup_free_ char *linux_kernel = NULL;
        _cleanup_strv_free_ char **initrds = NULL;
        if (boot_entry->type == BOOT_ENTRY_TYPE2) { /* UKI */
                linux_kernel = path_join(boot_entry->root, boot_entry->kernel);
                if (!linux_kernel)
                        return log_oom();
        } else if (boot_entry->type == BOOT_ENTRY_TYPE1) { /* .conf */
                linux_kernel = path_join(boot_entry->root, boot_entry->kernel);
                if (!linux_kernel)
                        return log_oom();

                STRV_FOREACH(initrd, boot_entry->initrd) {
                        _cleanup_free_ char *initrd_path = path_join(boot_entry->root, *initrd);
                        if (!initrd_path)
                                return log_oom();

                        r = strv_consume(&initrds, TAKE_PTR(initrd_path));
                        if (r < 0)
                                return log_oom();
                }
        } else
                assert_not_reached();

        *ret_linux = TAKE_PTR(linux_kernel);
        *ret_initrds = TAKE_PTR(initrds);

        return 0;
}

static int merge_initrds(void) {
        int r;

        _cleanup_close_ int fd = memfd_new("vmspawn-initrd");
        if (fd < 0)
                return log_error_errno(fd, "Failed to allocate memfd for merged initrd: %m");

        r = initrd_concatenate(arg_initrds, fd);
        if (r < 0)
                return log_error_errno(r, "Failed to merge initrds: %m");

        return TAKE_FD(fd);
}

static int grow_image(const char *path, uint64_t size) {
        int r;

        assert(path);

        if (size == 0)
                return 0;

        _cleanup_close_ int fd = xopenat_full(AT_FDCWD, path, O_RDWR, XO_REGULAR, /* mode= */ 0);
        if (fd < 0)
                return log_error_errno(fd, "Failed to open image file '%s': %m", path);

        struct stat st;
        if (fstat(fd, &st) < 0)
                return log_error_errno(errno, "Failed to stat '%s': %m", path);
        if ((uint64_t) st.st_size >= size) {
                log_debug("Not growing image '%s' to %s, size already at %s.", path,
                          FORMAT_BYTES(size), FORMAT_BYTES(st.st_size));
                return 0;
        }

        if (ftruncate(fd, size) < 0)
                return log_error_errno(errno, "Failed to grow image file '%s' from %s to %s: %m", path,
                                       FORMAT_BYTES(st.st_size), FORMAT_BYTES(size));

        r = fsync_full(fd);
        if (r < 0)
                return log_error_errno(r, "Failed to sync image file '%s' after growing to %s: %m", path, FORMAT_BYTES(size));

        if (!arg_quiet)
                log_info("Image file '%s' successfully grown from %s to %s.", path, FORMAT_BYTES(st.st_size), FORMAT_BYTES(size));

        return 1;
}

static int on_request_stop(sd_bus_message *m, void *userdata, sd_bus_error *error) {
        assert(m);

        log_info("VM termination requested. Exiting.");
        sd_event_exit(sd_bus_get_event(sd_bus_message_get_bus(m)), /* code= */ 0);

        return 0;
}

static int make_sidecar_path(const char *suffix, char **ret) {
        int r;

        assert(suffix);
        assert(ret);

        const char *p = ASSERT_PTR(arg_image ?: arg_directory);

        _cleanup_free_ char *parent = NULL, *filename = NULL;
        r = path_split_prefix_filename(p, &parent, &filename);
        if (r < 0)
                return log_error_errno(r, "Failed to extract parent directory and filename from '%s': %m", p);

        if (!strextend(&filename, suffix))
                return log_oom();

        _cleanup_free_ char *j = path_join(parent, filename);
        if (!j)
                return log_oom();

        *ret = TAKE_PTR(j);
        return 0;
}

/* Device serial numbers have length limits (e.g. 20 for NVMe, 30 for SCSI).
 * If the filename fits, use it directly; otherwise hash it with SHA-256 and
 * take the first max_len hex characters. max_len must be even and <= 64.
 * The filename should already be QEMU-escaped (commas doubled) so that the
 * result can be embedded directly in a -device argument. */
static int disk_serial(const char *filename, size_t max_len, char **ret) {
        assert(filename);
        assert(ret);
        assert(max_len % 2 == 0);
        assert(max_len <= SHA256_DIGEST_SIZE * 2);

        if (strlen(filename) <= max_len)
                return strdup_to(ret, filename);

        uint8_t hash[SHA256_DIGEST_SIZE];
        sha256_direct(filename, strlen(filename), hash);

        _cleanup_free_ char *serial = hexmem(hash, max_len / 2);
        if (!serial)
                return -ENOMEM;

        *ret = TAKE_PTR(serial);
        return 0;
}

/* Instantiate the EFI variable store from the template: either persistently at the --efi-nvram-state=
 * path (which defaults to the image path plus sidecar_suffix), or as an unlinked temporary copy. Returns
 * an fd to the store, opened for reading and writing. */
static int prepare_efi_variable_store(const char *template, const char *sidecar_suffix, int *ret_fd) {
        int r;

        assert(template);
        assert(sidecar_suffix);
        assert(ret_fd);

        if (arg_efi_nvram_state_mode == STATE_AUTO && !arg_ephemeral) {
                assert(!arg_efi_nvram_state_path);

                r = make_sidecar_path(sidecar_suffix, &arg_efi_nvram_state_path);
                if (r < 0)
                        return r;

                log_debug("Storing EFI variables persistently under '%s'.", arg_efi_nvram_state_path);
        }

        _cleanup_close_ int target_fd = -EBADF;
        _cleanup_(unlink_and_freep) char *destroy_path = NULL;
        bool newly_created;
        if (arg_efi_nvram_state_path) {
                _cleanup_free_ char *d = strdup(arg_efi_nvram_state_path);
                if (!d)
                        return log_oom();

                target_fd = openat_report_new(AT_FDCWD, arg_efi_nvram_state_path, O_RDWR|O_CREAT, 0600, &newly_created);
                if (target_fd < 0)
                        return log_error_errno(target_fd, "Failed to open EFI variable store at %s: %m", arg_efi_nvram_state_path);

                if (newly_created)
                        destroy_path = TAKE_PTR(d);
                else {
                        r = fd_verify_regular(target_fd);
                        if (r < 0)
                                return log_error_errno(r, "EFI variable store at %s is not a regular file: %m", arg_efi_nvram_state_path);
                }
        } else {
                target_fd = open_tmpfile_unlinkable(/* directory= */ NULL, O_RDWR);
                if (target_fd < 0)
                        return log_error_errno(target_fd, "Failed to create temporary EFI variable store: %m");

                newly_created = true;
        }

        if (newly_created) {
                _cleanup_close_ int source_fd = xopenat(AT_FDCWD, template, O_RDONLY);
                if (source_fd < 0)
                        return log_error_errno(source_fd, "Failed to open EFI variable store template %s: %m", template);

                r = copy_bytes(source_fd, target_fd, UINT64_MAX, /* copy_flags= */ 0);
                if (r < 0)
                        return log_error_errno(r, "Failed to copy EFI variable store template %s: %m", template);

                /* This isn't always available so don't raise an error if it fails */
                (void) copy_times(source_fd, target_fd, /* flags= */ 0);
        }

        destroy_path = mfree(destroy_path); /* disarm auto-destroy */

        *ret_fd = TAKE_FD(target_fd);
        return 0;
}

/* Passes an fd to QEMU in the given fdset on its command line. The caller keeps owning the fd. */
static int cmdline_add_fdset(char ***cmdline, int **pass_fds, size_t *n_pass_fds, QemuFdset fdset, int fd, const char *opaque) {
        int r;

        assert(cmdline);
        assert(pass_fds);
        assert(n_pass_fds);
        assert(fd >= 0);
        assert(opaque);

        r = strv_extend(cmdline, "--add-fd");
        if (r < 0)
                return log_oom();

        r = strv_extendf(cmdline, "fd=%d,set=%i,opaque=%s", fd, fdset, opaque);
        if (r < 0)
                return log_oom();

        if (!GREEDY_REALLOC(*pass_fds, *n_pass_fds + 1))
                return log_oom();

        (*pass_fds)[(*n_pass_fds)++] = fd;
        return 0;
}

static int cmdline_add_ovmf(
                FILE *config_file,
                char ***cmdline,
                FDSet *owned_fds,
                int **pass_fds,
                size_t *n_pass_fds,
                const OvmfConfig *ovmf_config,
                int ret_vars_fds[static 2]) {
        int r;

        assert(config_file);
        assert(ret_vars_fds);

        if (!ovmf_config) {
                ret_vars_fds[0] = ret_vars_fds[1] = -EBADF;
                return 0;
        }

        int code_fd = xopenat(AT_FDCWD, ovmf_config->path, O_RDONLY);
        if (code_fd < 0)
                return log_error_errno(code_fd, "Failed to open firmware '%s': %m", ovmf_config->path);

        r = fdset_consume(owned_fds, code_fd);
        if (r < 0)
                return log_oom();

        r = cmdline_add_fdset(cmdline, pass_fds, n_pass_fds, QEMU_FDSET_FIRMWARE, code_fd, "ovmf-code");
        if (r < 0)
                return r;

        r = qemu_config_section(config_file, "drive", "ovmf-code",
                                "if", "pflash",
                                "format", ovmf_config_format(ovmf_config),
                                "readonly", "on",
                                "file", FORMAT_QEMU_FDSET_PATH(QEMU_FDSET_FIRMWARE));
        if (r < 0)
                return r;

        /* Firmware with a host-side variable store doesn't use pflash for it, see cmdline_add_uefi_vars(). */
        if (ovmf_config_has_host_uefi_vars(ovmf_config) || (!ovmf_config->vars && !arg_efi_nvram_template)) {
                ret_vars_fds[0] = ret_vars_fds[1] = -EBADF;
                return 0;
        }

        _cleanup_close_pair_ int vars_fds[2] = EBADF_PAIR;
        r = prepare_efi_variable_store(arg_efi_nvram_template ?: ovmf_config->vars, ".efinvramstate", &vars_fds[0]);
        if (r < 0)
                return r;

        /* QEMU's block layer opens the drive read-only first, so it needs a matching fd in the fdset. */
        vars_fds[1] = fd_reopen(vars_fds[0], O_RDONLY);
        if (vars_fds[1] < 0)
                return log_error_errno(vars_fds[1], "Failed to reopen EFI variable store read-only: %m");

        FOREACH_ELEMENT(fd, vars_fds) {
                r = cmdline_add_fdset(cmdline, pass_fds, n_pass_fds, QEMU_FDSET_EFI_VARS, *fd, "efi-vars");
                if (r < 0)
                        return r;
        }

        /* Mark the UEFI variable store pflash as requiring SMM access. This
         * prevents the guest OS from writing to pflash directly, ensuring all
         * variable updates go through the firmware's validation checks. Without
         * this, secure boot keys could be overwritten by the OS. Firmware built
         * without SMM support could not write its variables at all then. */
        if (ARCHITECTURE_SUPPORTS_SMM && ovmf_config_has_feature(ovmf_config, "requires-smm")) {
                r = qemu_config_section(config_file, "global", /* id= */ NULL,
                                        "driver", "cfi.pflash01",
                                        "property", "secure",
                                        "value", "on");
                if (r < 0)
                        return r;
        }

        r = qemu_config_section(config_file, "drive", "ovmf-vars",
                                "file", FORMAT_QEMU_FDSET_PATH(QEMU_FDSET_EFI_VARS),
                                "if", "pflash",
                                "format", ovmf_config_format(ovmf_config));
        if (r < 0)
                return r;

        ret_vars_fds[0] = TAKE_FD(vars_fds[0]);
        ret_vars_fds[1] = TAKE_FD(vars_fds[1]);
        return 0;
}

static int cmdline_add_uefi_vars(
                FILE *config_file,
                char ***cmdline,
                int **pass_fds,
                size_t *n_pass_fds,
                const OvmfConfig *ovmf_config,
                int *ret_fd) {
        int r;

        assert(config_file);
        assert(ret_fd);

        if (!ovmf_config || !ovmf_config_has_host_uefi_vars(ovmf_config)) {
                *ret_fd = -EBADF;
                return 0;
        }

        /* Firmware with the "host-uefi-vars" feature keeps its UEFI variables in a QEMU device instead of
         * pflash. QEMU persists them as JSON, so keep that apart from pflash NVRAM state files. The
         * firmware needs the device from its first instruction, so it can't be hotplugged via QMP. */
        const char *device = QEMU_UEFI_VARS_DEVICE;
        assert(device); /* checked when selecting the firmware */

        _cleanup_close_ int fd = -EBADF;
        r = prepare_efi_variable_store(
                        ASSERT_PTR(arg_efi_nvram_template ?: ovmf_config->uefi_vars_template),
                        ".efivarstate.json",
                        &fd);
        if (r < 0)
                return r;

        /* Unlike pflash drives, QEMU doesn't lock the JSON file, so VMs sharing it would overwrite each
         * other's variables. Lock it for as long as the VM runs, QEMU shares the lock through its fd. */
        r = lock_generic(fd, LOCK_BSD, LOCK_EX|LOCK_NB);
        if (r == -EWOULDBLOCK)
                return log_error_errno(r, "EFI variable store %s is in use by another VM.", arg_efi_nvram_state_path);
        if (r < 0)
                return log_error_errno(r, "Failed to lock EFI variable store: %m");

        r = cmdline_add_fdset(cmdline, pass_fds, n_pass_fds, QEMU_FDSET_EFI_VARS, fd, "efi-vars");
        if (r < 0)
                return r;

        r = qemu_config_section(config_file, "device", "uefi-vars",
                                "driver", device,
                                "jsonfile", FORMAT_QEMU_FDSET_PATH(QEMU_FDSET_EFI_VARS));
        if (r < 0)
                return r;

        *ret_fd = TAKE_FD(fd);
        return 0;
}

/* Create a QMP control socketpair, add QEMU's end to pass_fds, and write the chardev + monitor
 * config sections. Returns with bridge_fds populated: [0] is vmspawn's end, [1] is QEMU's end
 * (also in pass_fds). FORK_CLOEXEC_OFF clears CLOEXEC on pass_fds in the child. */
static int qemu_config_add_qmp_monitor(FILE *config_file, int bridge_fds[2], int **pass_fds, size_t *n_pass_fds) {
        int r;

        assert(config_file);
        assert(bridge_fds);
        assert(pass_fds);
        assert(n_pass_fds);

        r = xsocketpair_full(AF_UNIX, SOCK_STREAM, /* protocol= */ 0, XSOCKET_ACCEPT_FD1, bridge_fds);
        if (r < 0)
                return log_error_errno(r, "Failed to create QMP socketpair: %m");

        if (!GREEDY_REALLOC(*pass_fds, *n_pass_fds + 1))
                return log_oom();
        (*pass_fds)[(*n_pass_fds)++] = bridge_fds[1];

        r = qemu_config_section(config_file, "chardev", "qmp",
                                "backend", "socket");
        if (r < 0)
                return r;

        r = qemu_config_keyf(config_file, "fd", "%d", bridge_fds[1]);
        if (r < 0)
                return r;

        return qemu_config_section(config_file, "mon", "qmp",
                                   "chardev", "qmp",
                                   "mode", "control");
}

static int resolve_disk_driver(DiskType dt, const char *filename, DriveInfo *info) {
        size_t serial_max;
        int r;

        assert(filename);
        assert(info);

        switch (dt) {
        case DISK_TYPE_VIRTIO_BLK:
                serial_max = DISK_SERIAL_MAX_LEN_VIRTIO_BLK;
                break;
        case DISK_TYPE_VIRTIO_SCSI:
        case DISK_TYPE_VIRTIO_SCSI_CDROM:
                serial_max = DISK_SERIAL_MAX_LEN_SCSI;
                break;
        case DISK_TYPE_NVME:
                serial_max = DISK_SERIAL_MAX_LEN_NVME;
                break;
        default:
                assert_not_reached();
        }

        if (disk_type_is_read_only(dt))
                info->flags |= QMP_DRIVE_READ_ONLY;

        info->disk_driver = strdup(ASSERT_PTR(qemu_device_driver_to_string(dt)));
        if (!info->disk_driver)
                return log_oom();

        r = disk_serial(filename, serial_max, &info->serial);
        if (r < 0)
                return r;

        return 0;
}

static int prepare_primary_drive(DriveInfos *drives) {
        int r;

        assert(drives);

        if (!arg_image)
                return 0;

        _cleanup_free_ char *image_fn = NULL;
        r = path_extract_filename(arg_image, &image_fn);
        if (r < 0)
                return log_error_errno(r, "Failed to extract filename from path '%s': %m", arg_image);

        _cleanup_(drive_info_unrefp) DriveInfo *d = drive_info_new();
        if (!d)
                return log_oom();

        r = resolve_disk_driver(arg_image_disk_type, image_fn, d);
        if (r < 0)
                return log_error_errno(r, "Failed to resolve disk driver for '%s': %m", image_fn);

        int open_flags = ((arg_ephemeral || FLAGS_SET(d->flags, QMP_DRIVE_READ_ONLY)) ? O_RDONLY : O_RDWR) | O_NOCTTY;

        _cleanup_close_ int image_fd = xopenat(AT_FDCWD, arg_image, open_flags);
        if (image_fd < 0)
                return log_error_errno(image_fd, "Failed to open '%s': %m", arg_image);

        struct stat st;
        if (fstat(image_fd, &st) < 0)
                return log_error_errno(errno, "Failed to stat '%s': %m", arg_image);

        r = stat_verify_regular_or_block(&st);
        if (r < 0)
                return log_error_errno(r, "Expected regular file or block device for image: %s", arg_image);

        d->path = strdup(arg_image);
        d->format = strdup(ASSERT_PTR(image_format_to_string(arg_image_format)));
        if (!d->path || !d->format)
                return log_oom();
        d->fd = TAKE_FD(image_fd);
        if (S_ISBLK(st.st_mode))
                d->flags |= QMP_DRIVE_BLOCK_DEVICE;
        if (arg_discard_disk && !FLAGS_SET(d->flags, QMP_DRIVE_READ_ONLY))
                d->flags |= QMP_DRIVE_DISCARD;
        d->flags |= QMP_DRIVE_BOOT;

        /* For ephemeral mode, create an anonymous overlay file. QEMU will format it
         * as qcow2 via blockdev-create, so no filesystem path is needed.
         * Skip for read-only drives (e.g. CDROM) where overlays are not meaningful. */
        if (arg_ephemeral && !FLAGS_SET(d->flags, QMP_DRIVE_READ_ONLY)) {
                _cleanup_close_ int overlay_fd = -EBADF;
                _cleanup_free_ char *image_dir = NULL;
                const char *overlay_dir = NULL;

                /* /dev/ is a devtmpfs. An overlay next to a block device would therefore use host memory. A
                 * memfd or a deleted file has no links, and therefore no directory to create the overlay in.
                 * fd_get_path() returns the path of the opened file. If arg_image is a symlink, the overlay is
                 * therefore created next to the symlink target. */
                if (S_ISREG(st.st_mode) && st.st_nlink > 0) {
                        _cleanup_free_ char *image_path = NULL;
                        r = fd_get_path(d->fd, &image_path);
                        if (r < 0)
                                return log_error_errno(r, "Failed to get path of '%s': %m", arg_image);

                        r = path_extract_directory(image_path, &image_dir);
                        if (r < 0)
                                return log_error_errno(r, "Failed to extract directory from '%s': %m", image_path);

                        overlay_fd = open_tmpfile_unlinkable(image_dir, O_RDWR);
                        if (overlay_fd < 0)
                                log_debug_errno(overlay_fd,
                                                "Failed to create ephemeral overlay in '%s', using the directory for large temporary files instead: %m",
                                                image_dir);
                        else
                                overlay_dir = image_dir;
                }

                if (overlay_fd < 0) {
                        r = var_tmp_dir(&overlay_dir);
                        if (r < 0)
                                return log_error_errno(r, "Failed to determine directory for large temporary files: %m");

                        overlay_fd = open_tmpfile_unlinkable(overlay_dir, O_RDWR);
                        if (overlay_fd < 0)
                                return log_error_errno(overlay_fd, "Failed to create ephemeral overlay in '%s': %m", overlay_dir);
                }

                /* The guest makes small random writes to the overlay. On btrfs, small random writes fragment a
                 * copy-on-write file. FS_NOCOW_FL only takes effect while the file is still empty. */
                r = chattr_fd(overlay_fd, FS_NOCOW_FL, FS_NOCOW_FL);
                if (r < 0)
                        log_debug_errno(r, "Failed to disable copy-on-write for ephemeral overlay, ignoring: %m");

                log_debug("Created ephemeral overlay in '%s'.", overlay_dir);

                d->overlay_fd = TAKE_FD(overlay_fd);
                d->flags |= QMP_DRIVE_NO_FLUSH;
                d->grow_to = arg_grow_image;
        }

        drives->drives[drives->n_drives++] = TAKE_PTR(d);
        return 0;
}

static int prepare_extra_drives(DriveInfos *drives) {
        int r;

        assert(drives);

        FOREACH_ARRAY(drive, arg_extra_drives.drives, arg_extra_drives.n_drives) {
                _cleanup_free_ char *drive_fn = NULL;
                r = path_extract_filename(drive->path, &drive_fn);
                if (r < 0)
                        return log_error_errno(r, "Failed to extract filename from path '%s': %m", drive->path);

                _cleanup_(drive_info_unrefp) DriveInfo *d = drive_info_new();
                if (!d)
                        return log_oom();

                r = resolve_disk_driver(extra_drive_disk_type(drive), drive_fn, d);
                if (r < 0)
                        return log_error_errno(r, "Failed to resolve disk driver for '%s': %m", drive_fn);
                if (drive->read_only)
                        d->flags |= QMP_DRIVE_READ_ONLY;

                _cleanup_close_ int drive_fd = xopenat(AT_FDCWD, drive->path, (FLAGS_SET(d->flags, QMP_DRIVE_READ_ONLY) ? O_RDONLY : O_RDWR) | O_NOCTTY);
                if (drive_fd < 0)
                        return log_error_errno(drive_fd, "Failed to open '%s': %m", drive->path);

                struct stat drive_st;
                if (fstat(drive_fd, &drive_st) < 0)
                        return log_error_errno(errno, "Failed to stat '%s': %m", drive->path);
                r = stat_verify_regular_or_block(&drive_st);
                if (r < 0)
                        return log_error_errno(r, "Expected regular file or block device, not '%s'.", drive->path);
                if (S_ISBLK(drive_st.st_mode) && drive->format == IMAGE_FORMAT_QCOW2)
                        return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                               "Block device '%s' cannot be used with 'qcow2' format, only 'raw' is supported.",
                                               drive->path);

                d->path = strdup(drive->path);
                d->format = strdup(ASSERT_PTR(image_format_to_string(drive->format)));
                if (!d->path || !d->format)
                        return log_oom();
                d->fd = TAKE_FD(drive_fd);
                if (S_ISBLK(drive_st.st_mode))
                        d->flags |= QMP_DRIVE_BLOCK_DEVICE;
                d->flags |= QMP_DRIVE_NO_FLUSH;

                drives->drives[drives->n_drives++] = TAKE_PTR(d);
        }

        return 0;
}

/* Assign PCIe root port names to devices. The ports were pre-allocated in the config
 * file. Each PCI device that will be hotplugged via QMP device_add gets a port. */
static int assign_pcie_ports(MachineConfig *c) {
        assert(c);

        if (!ARCHITECTURE_NEEDS_PCIE_ROOT_PORTS)
                return 0;

        DriveInfos *drives = &c->drives;
        NetworkInfo *network = &c->network;
        VirtiofsInfos *virtiofs = &c->virtiofs;
        VsockInfo *vsock = &c->vsock;

        size_t port = 0;

        /* Non-SCSI drives get individual ports. SCSI controllers (if any) allocate
         * from the hotplug-spares pool on demand at device-add time. */
        FOREACH_ARRAY(d, drives->drives, drives->n_drives) {
                DriveInfo *drive = *d;
                if (STR_IN_SET(drive->disk_driver, "scsi-hd", "scsi-cd"))
                        continue;
                if (asprintf(&drive->pcie_port, "vmspawn-pcieport-%zu", port++) < 0)
                        return log_oom();
        }

        if (network->type)
                if (asprintf(&network->pcie_port, "vmspawn-pcieport-%zu", port++) < 0)
                        return log_oom();

        FOREACH_ARRAY(v, virtiofs->entries, virtiofs->n_entries)
                if (asprintf(&v->pcie_port, "vmspawn-pcieport-%zu", port++) < 0)
                        return log_oom();

        if (vsock->fd >= 0)
                if (asprintf(&vsock->pcie_port, "vmspawn-pcieport-%zu", port++) < 0)
                        return log_oom();

        return 0;
}

static int prepare_device_info(MachineConfig *c) {
        int r;

        assert(c);

        DriveInfos *drives = &c->drives;

        /* Build drive info for QMP-based setup. vmspawn opens all image files and
         * passes fds to QEMU via add-fd — QEMU never needs filesystem access. */
        drives->drives = new0(DriveInfo*, 1 + arg_extra_drives.n_drives + arg_bind_volumes.n_items);
        if (!drives->drives)
                return log_oom();

        r = prepare_primary_drive(drives);
        if (r < 0)
                return r;

        r = prepare_extra_drives(drives);
        if (r < 0)
                return r;

        r = vmspawn_bind_volume_prepare_boot(arg_runtime_scope, &arg_bind_volumes, drives);
        if (r < 0)
                return r;

        return assign_pcie_ports(c);
}

/* Maps a confidential computing mode to the firmware descriptor feature that firmware must declare
 * to support it. Note that the feature names are defined by the QEMU firmware interop spec and
 * deviate slightly from our own names for the same modes (cf. confidential_computing_to_string()):
 * "sev-snp" vs. "amd-sev-snp", and "tdx" vs. "intel-tdx". */
static const char* const coco_firmware_feature_table[_COCO_MAX] = {
        [COCO_SEV_SNP] = "amd-sev-snp",
        [COCO_TDX]     = "intel-tdx",
};

DEFINE_PRIVATE_STRING_TABLE_LOOKUP_TO_STRING(coco_firmware_feature, ConfidentialComputing);

/* Adds what the other options require of the firmware to the requested firmware features, and
 * returns the matching search flags. */
static int ovmf_search_criteria(FindOvmfConfigFlags *ret_flags) {
        int r;

        assert(ret_flags);

        const char *coco_feature = coco_firmware_feature_to_string(arg_confidential_computing);
        if (coco_feature) {
                r = set_put_strdup(&arg_firmware_features_include, coco_feature);
                if (r < 0)
                        return log_oom();

                /* CoCo firmware is stateless, so Secure Boot keys cannot be enrolled at runtime
                 * but must have baked-in, enrolled keys, which we avoid in other cases. */
                if (set_contains(arg_firmware_features_include, "secure-boot")) {
                        r = set_put_strdup(&arg_firmware_features_include, "enrolled-keys");
                        if (r < 0)
                                return log_oom();
                }
        }

        FindOvmfConfigFlags flags = arg_confidential_computing != COCO_NO ? FIND_OVMF_STATELESS|FIND_OVMF_REQUIRE_RAW : 0;
        if (arg_firmware_interface == FIRMWARE_INTERFACE_UEFI)
                flags |= FIND_OVMF_NO_SVSM;
        else if (arg_firmware_interface == FIRMWARE_INTERFACE_SVSM)
                flags |= FIND_OVMF_SVSM;

        *ret_flags = flags;
        return 0;
}

static int list_firmware(void) {
        _cleanup_strv_free_ char **l = NULL;
        FindOvmfConfigFlags flags = 0;
        int r;

        r = ovmf_search_criteria(&flags);
        if (r < 0)
                return r;

        r = list_eligible_ovmf_config(arg_firmware_features_include, arg_firmware_features_exclude, flags,
                                      &l, /* ret_first= */ NULL, /* ret_first_json= */ NULL);
        if (r < 0)
                return log_error_errno(r, "Failed to list firmwares: %m");

        bool nl = false;
        fputstrv(stdout, l, "\n", &nl);
        if (nl)
                putchar('\n');

        return 0;
}

/* The coco firmware features only declare that firmware can run in a confidential VM, not that it is a
 * build whose measurements can be relied upon: generic OVMF builds declare them too, but don't verify the
 * kernel hashes under SEV-SNP, and carry a TPM driver that may divert measurements away from the RTMRs
 * under TDX. Since the descriptors can't tell these apart, leave the choice to the user rather than
 * guessing. */
static int log_coco_requires_firmware(void) {
        const char *coco = confidential_computing_to_string(arg_confidential_computing);

        return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                               "--coco=%s requires a firmware descriptor selected with --firmware=PATH, "
                               "as firmware descriptors don't declare whether a firmware build is suitable for attestation. "
                               "Use --coco=%s --firmware=list to list candidates.",
                               coco, coco);
}

static int discover_ovmf_config(OvmfConfig **ret, sd_json_variant **ret_firmware_json) {
        int r;

        assert(ret);

        if (arg_confidential_computing != COCO_NO)
                return log_coco_requires_firmware();

        r = find_ovmf_config(arg_firmware_features_include, arg_firmware_features_exclude, /* flags= */ 0, ret, ret_firmware_json);
        if (r < 0)
                return log_error_errno(r, "Failed to find OVMF config: %m");

        return 0;
}

static int run_virtual_machine(int kvm_device_fd, int vhost_device_fd) {
        _cleanup_(ovmf_config_freep) OvmfConfig *ovmf_config = NULL;
        _cleanup_free_ char *qemu_binary = NULL, *mem = NULL;
        /* Always assigned paths below the runtime directory, whose removal takes them along. */
        _cleanup_free_ char *ssh_private_key_path = NULL, *ssh_public_key_path = NULL;
        _cleanup_(rm_rf_subvolume_and_freep) char *snapshot_directory = NULL;
        _cleanup_(release_lock_file) LockFile tree_global_lock = LOCK_FILE_INIT, tree_local_lock = LOCK_FILE_INIT;
        _cleanup_close_ int notify_sock_fd = -EBADF;
        _cleanup_strv_free_ char **cmdline = NULL;
        _cleanup_free_ int *pass_fds = NULL;
        _cleanup_fdset_free_ FDSet *owned_fds = NULL; /* fds passed to QEMU that we have no other use for */
        _cleanup_(machine_config_done) MachineConfig config = {
                .network = { .fd = -EBADF },
                .vsock   = { .fd = -EBADF },
        };
        /* Declared before the CLEANUP_ARRAY() below, so that cleanup order (reverse of declaration) lets
         * fork_notify_terminate_many() reap the helpers before this directory goes away: their sockets
         * and state all live below it, and pulling it out from under them gives
         * spurious errors and can leave the directory behind. */
        _cleanup_(rm_rf_physical_and_freep) char *runtime_dir = NULL;
        sd_event_source **children = NULL;
        size_t n_children = 0, n_pass_fds = 0;
        bool balloon = arg_confidential_computing == COCO_NO;
        uint64_t ram;
        int r;

        CLEANUP_ARRAY(children, n_children, fork_notify_terminate_many);

        owned_fds = fdset_new();
        if (!owned_fds)
                return log_oom();

        polkit_agent_open();

        /* Registration always happens on the system bus */
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *system_bus = NULL;
        if (arg_register != 0 || arg_runtime_scope == RUNTIME_SCOPE_SYSTEM) {
                r = sd_bus_default_system(&system_bus);
                if (r < 0)
                        return log_error_errno(r, "Failed to open system bus: %m");

                r = sd_bus_set_close_on_exit(system_bus, false);
                if (r < 0)
                        return log_error_errno(r, "Failed to disable close-on-exit behaviour: %m");

                (void) sd_bus_set_allow_interactive_authorization(system_bus, arg_ask_password);
        }

        /* Scope allocation and machine registration happen on the user bus if we are unpriv, otherwise system bus. */
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *user_bus = NULL;
        _cleanup_(sd_bus_unrefp) sd_bus *runtime_bus = NULL;
        if (arg_register != 0 || !arg_keep_unit) {
                if (arg_runtime_scope == RUNTIME_SCOPE_SYSTEM)
                        runtime_bus = sd_bus_ref(system_bus);
                else {
                        r = sd_bus_default_user(&user_bus);
                        if (r < 0)
                                return log_error_errno(r, "Failed to open user bus: %m");

                        r = sd_bus_set_close_on_exit(user_bus, false);
                        if (r < 0)
                                return log_error_errno(r, "Failed to disable close-on-exit behaviour: %m");

                        runtime_bus = sd_bus_ref(user_bus);
                }
        }

        /* QEMU gets all resources it needs passed as file descriptors, hence a single UID is sufficient. */
        _cleanup_close_ int qemu_userns_fd = -EBADF;
        if (arg_userns != 0) {
                qemu_userns_fd = nsresource_allocate_userns(/* vl= */ NULL, /* name= */ NULL, NSRESOURCE_UIDS_1);
                if (qemu_userns_fd < 0) {
                        r = handle_userns_error(qemu_userns_fd, "QEMU");
                        if (r < 0)
                                return r;

                        arg_userns = false; /* Don't bother with the helper processes then */
                }
        }

        bool use_kvm = arg_kvm > 0;
        if (arg_kvm < 0) {
                r = qemu_check_kvm_support();
                if (r < 0)
                        return log_error_errno(r, "Failed to check for KVM support: %m");
                use_kvm = r;
        }

        if (arg_confidential_computing != COCO_NO && !use_kvm)
                return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                       "--coco= requires KVM, but KVM is not available.");

        if (arg_firmware_type == FIRMWARE_UEFI) {
                if (arg_firmware) {
                        r = load_ovmf_config(arg_firmware, &ovmf_config);
                        if (r < 0)
                                return log_error_errno(r, "Failed to load firmware descriptor '%s': %m", arg_firmware);
                } else {
                        r = discover_ovmf_config(&ovmf_config, /* ret_firmware_json= */ NULL);
                        if (r < 0)
                                return r;
                }

                /* Flash mode "combined" places the variable store in the (writable) executable,
                 * which would have to be cloned for each guest. */
                if (streq_ptr(ovmf_config->mode, "combined"))
                        return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                               "Firmware descriptor '%s' declares flash mode 'combined', which is not supported.",
                                               arg_firmware ?: ovmf_config->path);

                if (ovmf_config_has_host_uefi_vars(ovmf_config)) {
                        if (!QEMU_UEFI_VARS_DEVICE)
                                return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                                       "Firmware descriptor '%s' requires a host-side UEFI variable store, which QEMU doesn't provide on %s.",
                                                       arg_firmware ?: ovmf_config->path, architecture_to_string(native_architecture()));
                        if (!arg_efi_nvram_template && !ovmf_config->uefi_vars_template)
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                                       "Firmware descriptor '%s' requires a host-side UEFI variable store, but declares no template for it. "
                                                       "Specify one with --efi-nvram-template=.",
                                                       arg_firmware ?: ovmf_config->path);
                }

                bool sb = ovmf_config_has_feature(ovmf_config, "secure-boot");
                if (set_contains(arg_firmware_features_include, "secure-boot") && !sb)
                        return log_error_errno(SYNTHETIC_ERRNO(EMEDIUMTYPE),
                                               "Secure Boot requested, but selected OVMF firmware doesn't support it.");

                /* Same rules as in firmware_data_is_eligible(), for descriptors passed via --firmware=. */
                bool svsm = ovmf_config_is_svsm(ovmf_config);
                bool igvm = ovmf_config_is_igvm(ovmf_config);
                if (svsm && !igvm)
                        return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                               "Firmware descriptor '%s' declares the 'svsm' interface type, "
                                               "but SVSM firmware is only supported in IGVM format.",
                                               arg_firmware ?: ovmf_config->path);
                if (igvm && !svsm)
                        return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                               "Firmware descriptor '%s' describes IGVM firmware without the 'svsm' interface type, "
                                               "but IGVM firmware is only supported with an SVSM.",
                                               arg_firmware ?: ovmf_config->path);
                if (arg_firmware_interface == FIRMWARE_INTERFACE_SVSM && !svsm)
                        return log_error_errno(SYNTHETIC_ERRNO(EMEDIUMTYPE),
                                               "--firmware-interface=svsm requested, but firmware descriptor '%s' "
                                               "does not declare the 'svsm' interface type.",
                                               arg_firmware ?: ovmf_config->path);
                if (arg_firmware_interface == FIRMWARE_INTERFACE_UEFI && svsm)
                        return log_error_errno(SYNTHETIC_ERRNO(EMEDIUMTYPE),
                                               "--firmware-interface=uefi requested, but firmware descriptor '%s' "
                                               "declares the 'svsm' interface type.",
                                               arg_firmware ?: ovmf_config->path);

                if (arg_confidential_computing != COCO_NO) {
                        const char *coco_feature = coco_firmware_feature_to_string(arg_confidential_computing);

                        if (!ovmf_config_has_feature(ovmf_config, coco_feature))
                                return log_error_errno(SYNTHETIC_ERRNO(EMEDIUMTYPE),
                                                       "Firmware descriptor '%s' does not declare the '%s' feature, but "
                                                       "--coco=%s requires firmware built specifically for it.",
                                                       arg_firmware ?: ovmf_config->path, coco_feature,
                                                       confidential_computing_to_string(arg_confidential_computing));
                        if (!ovmf_config_is_stateless(ovmf_config))
                                return log_error_errno(SYNTHETIC_ERRNO(EMEDIUMTYPE),
                                                       "Firmware descriptor '%s' does not describe stateless firmware, "
                                                       "but --coco=%s requires stateless firmware.",
                                                       arg_firmware ?: ovmf_config->path,
                                                       confidential_computing_to_string(arg_confidential_computing));
                        if (!streq(ovmf_config_format(ovmf_config), "raw"))
                                return log_error_errno(SYNTHETIC_ERRNO(EMEDIUMTYPE),
                                                       "Firmware image '%s' is in %s format, "
                                                       "but --coco=%s requires a raw image.",
                                                       ovmf_config->path, ovmf_config_format(ovmf_config),
                                                       confidential_computing_to_string(arg_confidential_computing));
                        /* Secure Boot keys can't be enrolled at runtime, see ovmf_search_criteria(). */
                        if (set_contains(arg_firmware_features_include, "secure-boot") &&
                            !ovmf_config_has_feature(ovmf_config, "enrolled-keys"))
                                return log_error_errno(SYNTHETIC_ERRNO(EMEDIUMTYPE),
                                                       "Secure Boot requested, but firmware descriptor '%s' does not declare the 'enrolled-keys' feature, "
                                                       "which --coco=%s requires as keys cannot be enrolled at runtime in stateless firmware.",
                                                       arg_firmware ?: ovmf_config->path,
                                                       confidential_computing_to_string(arg_confidential_computing));

                        if (arg_confidential_computing == COCO_SEV_SNP) {
                                if (!svsm && !arg_linux)
                                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                                               "--coco=sev-snp requires either direct kernel boot via --linux= "
                                                               "or firmware with SVSM support, to ensure the guest boot can be measured.");
                                if (svsm && arg_directory)
                                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                                               "SVSM firmware boots the guest from a disk image, --directory= is not supported with it.");
                                /* SVSM firmware is loaded via IGVM and hence gets no kernel hashes (see below), so
                                 * OVMF built for SEV (OvmfPkg/AmdSev) refuses the kernel, initrd and command line
                                 * passed via fw_cfg and boots from disk instead, so --linux= would silently have no
                                 * effect. */
                                if (svsm && arg_linux)
                                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                                               "SVSM firmware boots the guest from disk, --linux= is not supported with it.");
                                if (svsm && arg_tpm > 0)
                                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                                               "SVSM firmware provides the guest's vTPM, refusing to attach a second "
                                                               "one with --tpm=yes.");
                        }
                }

                /* An SVSM runs below the guest in an SEV-SNP VM, there is nothing to run it on otherwise. */
                if (svsm && arg_confidential_computing != COCO_SEV_SNP)
                        return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "SVSM firmware is only supported with --coco=sev-snp.");

                log_debug("Using OVMF firmware %s Secure Boot support.", sb ? "with" : "without");
        }

        _cleanup_(machine_bind_user_context_freep) MachineBindUserContext *bind_user_context = NULL;
        r = machine_bind_user_prepare(
                        /* directory= */ NULL,
                        arg_bind_user,
                        arg_bind_user_shell,
                        arg_bind_user_shell_copy,
                        "/run/vmhost/home",
                        arg_bind_user_groups,
                        &bind_user_context);
        if (r < 0)
                return r;

        r = bind_user_setup(bind_user_context, &arg_credentials, &arg_runtime_mounts);
        if (r < 0)
                return r;

        r = find_qemu_binary(&qemu_binary);
        if (r == -EOPNOTSUPP)
                return log_error_errno(r, "Native architecture is not supported by qemu.");
        if (r < 0)
                return log_error_errno(r, "Failed to find QEMU binary: %m");

        ram = DIV_ROUND_UP(arg_ram, U64_MB) * U64_MB;
        if (asprintf(&mem, "%" PRIu64 "M", ram / U64_MB) < 0)
                return log_oom();

        /* Create our runtime directory. We need this for the QMP varlink control socket, TPM state,
         * virtiofsd sockets, runtime mounts, and SSH key material. */
        r = runtime_directory_make(arg_runtime_scope, "systemd/vmspawn", arg_machine, &runtime_dir);
        if (r < 0)
                return log_error_errno(r, "Failed to create runtime directory: %m");

        /* If a previous vmspawn instance was killed without cleanup (e.g. SIGKILL), the directory may
         * already exist with stale contents. This is harmless: varlink's sockaddr_un_unlink() removes stale
         * sockets before bind(), and other files (SSH keys) are created fresh. This matches
         * nspawn's approach of not proactively cleaning stale runtime directories. */

        log_debug("Using runtime directory: %s", runtime_dir);

        /* Build a QEMU config file for -readconfig. Items that can be expressed as QemuOpts sections go
         * here; things that require cmdline-only switches (e.g. -kernel, -smbios, -nographic, --add-fd)
         * are added to the cmdline strv below. */
        _cleanup_fclose_ FILE *config_file = NULL;
        _cleanup_close_ int config_fd = memfd_new("vmspawn-qemu-config");
        if (config_fd < 0)
                return log_error_errno(config_fd, "Failed to allocate memfd for QEMU config file: %m");

        r = fdopen_independent(config_fd, "we", &config_file);
        if (r < 0)
                return log_error_errno(r, "Failed to open QEMU config file: %m");

        r = qemu_config_section(config_file, "machine", /* id= */ NULL,
                                "type", QEMU_MACHINE_TYPE);
        if (r < 0)
                return r;

        if (arg_confidential_computing != COCO_NO) {
                r = qemu_config_key(config_file, "kernel-irqchip", "split");
                if (r < 0)
                        return r;
        }

        if (ovmf_config_is_igvm(ovmf_config)) {
                r = qemu_config_key(config_file, "igvm-cfg", "igvm0");
                if (r < 0)
                        return r;
        }

        if (arg_confidential_computing == COCO_SEV_SNP && ovmf_config_is_svsm(ovmf_config)) {
                /* Mirrors COCONUT-SVSM's GUEST_VMPL, fixed for now. */
                r = qemu_config_key(config_file, "device-plane", "2");
                if (r < 0)
                        return r;
        }

        if (ovmf_config && ARCHITECTURE_SUPPORTS_SMM && arg_confidential_computing == COCO_NO) {
                r = qemu_config_key(config_file, "smm", on_off(ovmf_config_has_feature(ovmf_config, "requires-smm")));
                if (r < 0)
                        return r;
        }

        if (ARCHITECTURE_SUPPORTS_CXL && arg_confidential_computing == COCO_NO) {
                r = qemu_config_key(config_file, "cxl", "on");
                if (r < 0)
                        return r;
        }

        if (arg_directory || arg_runtime_mounts.n_mounts != 0) {
                r = qemu_config_key(config_file, "memory-backend", "mem");
                if (r < 0)
                        return r;
        }

        if (ARCHITECTURE_SUPPORTS_HPET) {
                r = qemu_config_key(config_file, "hpet", "off");
                if (r < 0)
                        return r;
        }

        if (arg_confidential_computing == COCO_SEV_SNP) {
                r = qemu_config_key(config_file, "confidential-guest-support", "snp0");
                if (r < 0)
                        return r;
        } else if (arg_confidential_computing == COCO_TDX) {
                r = qemu_config_key(config_file, "confidential-guest-support", "tdx0");
                if (r < 0)
                        return r;
        }

        r = qemu_config_section(config_file, "smp-opts", /* id= */ NULL,
                                "cpus", arg_cpus ?: "1");
        if (r < 0)
                return r;

        r = qemu_config_section(config_file, "memory", /* id= */ NULL,
                                "size", mem);
        if (r < 0)
                return r;

        if (arg_ram_max > 0) {
                r = qemu_config_keyf(config_file, "maxmem", "%" PRIu64 "M", DIV_ROUND_UP(arg_ram_max, U64_MB));
                if (r < 0)
                        return r;

                r = qemu_config_keyf(config_file, "slots", "%u", arg_ram_slots > 0 ? arg_ram_slots : 1u);
                if (r < 0)
                        return r;
        }

        r = qemu_config_section(config_file, "object", "rng0",
                                "qom-type", "rng-random",
                                "filename", "/dev/urandom");
        if (r < 0)
                return r;

        r = qemu_config_section(config_file, "device", "rng-device0",
                                "driver", "virtio-rng-pci",
                                "rng", "rng0");
        if (r < 0)
                return r;

        if (balloon) {
                r = qemu_config_section(config_file, "device", "balloon0",
                                        "driver", "virtio-balloon",
                                        "deflate-on-oom", "on",
                                        "free-page-reporting", "on");
                if (r < 0)
                        return r;
        }

        if (ARCHITECTURE_SUPPORTS_VMGENID) {
                sd_id128_t vmgenid;
                r = sd_id128_get_invocation_app_specific(SD_ID128_MAKE(bd,84,6d,e3,e4,7d,4b,6c,a6,85,4a,87,0f,3c,a3,a0), &vmgenid);
                if (r < 0) {
                        log_debug_errno(r, "Failed to get invocation ID, making up randomized vmgenid: %m");

                        r = sd_id128_randomize(&vmgenid);
                        if (r < 0)
                                return log_error_errno(r, "Failed to make up randomized vmgenid: %m");
                }

                r = qemu_config_section(config_file, "device", "vmgenid0",
                                        "driver", "vmgenid");
                if (r < 0)
                        return r;

                r = qemu_config_keyf(config_file, "guid", SD_ID128_UUID_FORMAT_STR, SD_ID128_FORMAT_VAL(vmgenid));
                if (r < 0)
                        return r;
        }

        /* Start building the cmdline for items that must remain as command line arguments.
         * -S starts QEMU with vCPUs paused — we set up devices via QMP then resume with "cont". */
        cmdline = strv_new(qemu_binary,
                           "-S",
                           "-no-user-config");
        if (!cmdline)
                return log_oom();

        if (!sd_id128_is_null(arg_uuid))
                if (strv_extend_many(&cmdline, "-uuid", SD_ID128_TO_UUID_STRING(arg_uuid)) < 0)
                        return log_oom();

        _cleanup_close_ int delegate_userns_fd = -EBADF, tap_fd = -EBADF;
        _cleanup_free_ char *tap_name = NULL;
        struct ether_addr mac_vm = {};

        if (arg_network_stack == NETWORK_STACK_TAP) {
                if (have_effective_cap(CAP_NET_ADMIN) <= 0) {
                        /* Without CAP_NET_ADMIN we use nsresourced to create a TAP device.
                         * The TAP fd is passed to QEMU via QMP getfd + SCM_RIGHTS after
                         * the handshake, then referenced by name in netdev_add. */
                        delegate_userns_fd = userns_acquire_self_root();
                        if (delegate_userns_fd < 0)
                                return log_error_errno(delegate_userns_fd, "Failed to acquire userns: %m");

                        _cleanup_free_ char *userns_name = NULL;
                        if (asprintf(&userns_name, "vmspawn-" PID_FMT "-%s", getpid_cached(), arg_machine) < 0)
                                return log_oom();

                        _cleanup_(sd_varlink_unrefp) sd_varlink *nsresource_link = NULL;
                        r = nsresource_connect(&nsresource_link);
                        if (r < 0)
                                return log_error_errno(r, "Failed to connect to nsresourced: %m");

                        r = nsresource_register_userns(nsresource_link, userns_name, delegate_userns_fd);
                        if (r < 0)
                                return log_error_errno(r, "Failed to register user namespace with systemd-nsresourced: %m");

                        tap_fd = nsresource_add_netif_tap(nsresource_link, delegate_userns_fd, /* ret_host_ifname= */ NULL);
                        if (tap_fd < 0)
                                return log_error_errno(tap_fd, "Failed to allocate network tap device: %m");

                        config.network = (NetworkInfo) {
                                .type = "tap",
                                .fd   = TAKE_FD(tap_fd),
                        };
                } else {
                        /* With CAP_NET_ADMIN we create the TAP interface ourselves, under a predictable
                         * name, and pass the fd to QEMU, like above. */
                        tap_name = strjoin("vt-", arg_machine);
                        if (!tap_name)
                                return log_oom();

                        (void) net_shorten_ifname(tap_name, /* check_naming_scheme= */ false);

                        if (ether_addr_is_null(&arg_network_provided_mac)) {
                                r = net_generate_mac(arg_machine, &mac_vm, VM_TAP_HASH_KEY, /* idx= */ 0);
                                if (r < 0)
                                        return log_error_errno(r, "Failed to generate predictable MAC address for VM side: %m");
                        } else
                                mac_vm = arg_network_provided_mac;

                        tap_fd = net_open_tap(tap_name);
                        if (tap_fd < 0)
                                return log_error_errno(tap_fd, "Failed to create network tap device '%s': %m", tap_name);

                        config.network = (NetworkInfo) {
                                .type    = "tap",
                                .mac     = mac_vm,
                                .mac_set = true,
                                .fd      = TAKE_FD(tap_fd),
                        };
                }
        } else if (arg_network_stack == NETWORK_STACK_USER) {
                config.network = (NetworkInfo) {
                        .type = "user",
                        .fd   = -EBADF,
                };
        } else {
                r = strv_extend_many(&cmdline, "-nic", "none");
                if (r < 0)
                        return log_oom();
        }

        /* A shared memory backend might increase ram usage so only add one if actually necessary for virtiofsd. */
        if (arg_directory || arg_runtime_mounts.n_mounts != 0) {
                r = qemu_config_section(config_file, "object", "mem",
                                        "qom-type", "memory-backend-memfd",
                                        "size", mem,
                                        "share", "on");
                if (r < 0)
                        return r;
        }

        bool use_vsock = arg_vsock > 0;
        if (arg_vsock < 0) {
                r = qemu_check_vsock_support();
                if (r < 0)
                        return log_error_errno(r, "Failed to check for VSOCK support: %m");

                use_vsock = r;
        }

        if (!use_kvm && kvm_device_fd >= 0) {
                log_warning("KVM is disabled but fd for /dev/kvm was passed, closing fd and ignoring");
                kvm_device_fd = safe_close(kvm_device_fd);
        }

        _cleanup_close_ int opened_kvm_device_fd = -EBADF;
        if (use_kvm && kvm_device_fd < 0) {
                opened_kvm_device_fd = xopenat(AT_FDCWD, "/dev/kvm", O_RDWR);
                if (opened_kvm_device_fd < 0)
                        return log_error_errno(opened_kvm_device_fd, "Failed to open /dev/kvm: %m");

                kvm_device_fd = opened_kvm_device_fd;
        }

        if (use_kvm) {
                r = cmdline_add_fdset(&cmdline, &pass_fds, &n_pass_fds, QEMU_FDSET_KVM, kvm_device_fd, "/dev/kvm");
                if (r < 0)
                        return r;

                r = qemu_config_section(config_file, "accel", /* id= */ NULL,
                                        "accel", "kvm",
                                        "device", FORMAT_QEMU_FDSET_PATH(QEMU_FDSET_KVM));
                if (r < 0)
                        return r;
        } else {
                r = qemu_config_section(config_file, "accel", /* id= */ NULL,
                                        "accel", "tcg");
                if (r < 0)
                        return r;
        }

        if (arg_confidential_computing == COCO_SEV_SNP) {
                /* SNP marks encrypted guest pages via the "C-bit" in the page table entry. On all
                 * SNP-capable processors (Milan and later) the C-bit lives at bit 51, which reduces
                 * the usable guest physical address space by one bit. */
                r = qemu_config_section(config_file, "object", "snp0",
                                        "qom-type", "sev-snp-guest",
                                        "cbitpos", "51",
                                        "reduced-phys-bits", "1");
                if (r < 0)
                        return r;

                /* Embed the hashes of kernel, initrd and cmdline into the firmware so they are covered by the
                 * launch measurement and the guest's boot chain starts from a measured state. QEMU cannot do
                 * that for IGVM-loaded firmware, it never parses the OVMF GUID table in IGVM mode. */
                if (!ovmf_config_is_igvm(ovmf_config)) {
                        r = qemu_config_key(config_file, "kernel-hashes", "on");
                        if (r < 0)
                                return r;
                }
        } else if (arg_confidential_computing == COCO_TDX) {
                r = qemu_config_section(config_file, "object", "tdx0",
                                        "qom-type", "tdx-guest");
                if (r < 0)
                        return r;

                /* The guest needs a connection to the TDX Quote Generation Service (QGS) running on
                 * the host to obtain TD Quotes (e.g. via the systemd-report-sign-tsm). There are two
                 * well-known interfaces for QGS: a well-known unix socket, or vsock port 4050. QEMU
                 * only connects on a GetQuote request, and pointing at an absent QGS is harmless,
                 * the request just fails and the guest gets no quote. */
                r = is_socket(TDX_QGS_UNIX_SOCKET_PATH);
                if (r < 0)
                        log_debug_errno(r, "Failed to check for QGS socket '%s', falling back to vsock: %m", TDX_QGS_UNIX_SOCKET_PATH);
                if (r > 0) {
                        r = qemu_config_key(config_file, "quote-generation-socket.type", "unix");
                        if (r < 0)
                                return r;
                        r = qemu_config_key(config_file, "quote-generation-socket.path", TDX_QGS_UNIX_SOCKET_PATH);
                        if (r < 0)
                                return r;
                        log_debug("Using TDX Quote Generation Service at unix socket %s.", TDX_QGS_UNIX_SOCKET_PATH);
                } else {
                        r = qemu_config_key(config_file, "quote-generation-socket.type", "vsock");
                        if (r < 0)
                                return r;
                        r = qemu_config_key(config_file, "quote-generation-socket.cid", TDX_QGS_VSOCK_CID);
                        if (r < 0)
                                return r;
                        r = qemu_config_key(config_file, "quote-generation-socket.port", TDX_QGS_VSOCK_PORT);
                        if (r < 0)
                                return r;
                        log_debug("No QGS unix socket found, pointing TDX quote generation at vsock %s:%s.",
                                  TDX_QGS_VSOCK_CID, TDX_QGS_VSOCK_PORT);
                }
        }

        unsigned child_cid = arg_vsock_cid;
        if (use_vsock) {
                config.vsock.fd = TAKE_FD(vhost_device_fd);

                if (config.vsock.fd < 0) {
                        config.vsock.fd = xopenat(AT_FDCWD, "/dev/vhost-vsock", O_RDWR);
                        if (config.vsock.fd < 0)
                                return log_error_errno(config.vsock.fd, "Failed to open /dev/vhost-vsock as read/write: %m");
                }

                r = vsock_fix_child_cid(config.vsock.fd, &child_cid, arg_machine);
                if (r < 0)
                        return log_error_errno(r, "Failed to fix CID for the guest VSOCK socket: %m");

                config.vsock.cid = child_cid;
        }

        /* -cpu stays on cmdline since not all flags are supported in config. SNP needs a stable,
         * named CPU model so the launch measurement is reproducible across hosts; EPYC-v4 is the
         * baseline that covers all SNP-capable processors (Milan and later). TDX requires host
         * CPU model. */
        const char *cpu_model =
#ifdef __x86_64__
                arg_confidential_computing == COCO_SEV_SNP ? "EPYC-v4" :
                arg_confidential_computing == COCO_TDX     ? "host"    :
                                                             "max,hv_relaxed,hv-vapic,hv-time";
#else
                "max";
#endif
        r = strv_extend_many(&cmdline, "-cpu", cpu_model);
        if (r < 0)
                return log_oom();

        _cleanup_close_ int master = -EBADF, console_backend_fd = -EBADF;
        _cleanup_free_ char *console_pty_name = NULL;
        PTYForwardFlags ptyfwd_flags = 0;
        switch (arg_console_mode) {

        case CONSOLE_NATIVE:
                /* Use a PTY instead of chardev stdio to prevent QEMU from setting O_NONBLOCK on
                 * our stdio file descriptions (see qemu's chardev/char-stdio.c and char-fd.c).
                 * Use PTY_FORWARD_DUMB_TERMINAL|PTY_FORWARD_TRANSPARENT so the forwarder just
                 * shovels bytes without any terminal manipulation or escape sequence handling. */
                ptyfwd_flags |= PTY_FORWARD_DUMB_TERMINAL|PTY_FORWARD_TRANSPARENT;

                _fallthrough_;

        case CONSOLE_READ_ONLY:
                if (arg_console_mode == CONSOLE_READ_ONLY)
                        /* Nothing can answer terminal queries in read-only mode, hence do so ourselves */
                        ptyfwd_flags |= PTY_FORWARD_READ_ONLY|PTY_FORWARD_ANSWER_QUERIES;

                _fallthrough_;

        case CONSOLE_INTERACTIVE: {
                master = openpt_allocate(O_RDWR|O_NONBLOCK, /* ret_peer_path= */ NULL);
                if (master < 0)
                        return log_error_errno(master, "Failed to setup pty: %m");

                console_backend_fd = pty_open_peer(master, O_RDWR|O_NOCTTY);
                if (console_backend_fd < 0)
                        return log_error_errno(console_backend_fd, "Failed to open PTY slave: %m");

                r = cmdline_add_fdset(&cmdline, &pass_fds, &n_pass_fds, QEMU_FDSET_CONSOLE, console_backend_fd, "/dev/console");
                if (r < 0)
                        return r;

                r = strv_extend_many(&cmdline, "-nographic", "-nodefaults");
                if (r < 0)
                        return log_oom();

                /* Enable mux for native console so the QEMU monitor is accessible via Ctrl-a c */
                r = qemu_config_section(config_file, "chardev", "console",
                                        "backend", "serial",
                                        "path", FORMAT_QEMU_FDSET_PATH(QEMU_FDSET_CONSOLE),
                                        "mux", on_off(arg_console_mode == CONSOLE_NATIVE));
                if (r < 0)
                        return r;

                if (arg_console_mode == CONSOLE_NATIVE) {
                        r = qemu_config_section(config_file, "mon", "mon0",
                                                "chardev", "console");
                        if (r < 0)
                                return r;
                }

                break;
        }

        case CONSOLE_BROKER:
        case CONSOLE_BROKER_LOG:
                /* In broker mode ptybrokerd owns the frontend (the "master" side) of the pseudo TTY and
                 * takes care of its output itself — discarding it, or, for broker-log, additionally writing
                 * it to the logs. It hands us a monitor connection which we forward the local terminal to
                 * (used as PTY forwarder "master"), plus the backend (the "slave" side) which we pass on to
                 * QEMU as its console. */
                /* The broker's operations are gated by polkit, hence make sure an authentication agent is
                 * around in case we need to authenticate interactively. */
                (void) polkit_agent_open_if_enabled(BUS_TRANSPORT_LOCAL, arg_ask_password);

                r = pty_broker_acquire_pty(
                                arg_runtime_scope,
                                arg_console_mode == CONSOLE_BROKER_LOG ? "log" : "null",
                                /* name= */ NULL,
                                arg_ask_password,
                                &master,
                                &console_backend_fd,
                                &console_pty_name);
                if (r < 0)
                        return r;

                if (!arg_quiet && !isempty(console_pty_name))
                        log_info("Broker registered console pseudo TTY under name '%s'.", console_pty_name);

                r = strv_extend_many(&cmdline, "-nographic", "-nodefaults");
                if (r < 0)
                        return log_oom();

                /* Hand QEMU the already-open backend (slave) fd rather than a filesystem path: register it
                 * in an fd set and point the chardev at it. The fd survives the fork because it's added to
                 * pass_fds (QEMU is forked with FORK_CLOEXEC_OFF). */
                r = cmdline_add_fdset(&cmdline, &pass_fds, &n_pass_fds, QEMU_FDSET_CONSOLE, console_backend_fd, "/dev/console");
                if (r < 0)
                        return r;

                r = qemu_config_section(config_file, "chardev", "console",
                                        "backend", "serial",
                                        "path", FORMAT_QEMU_FDSET_PATH(QEMU_FDSET_CONSOLE),
                                        "mux", "off");
                if (r < 0)
                        return r;

                break;

        case CONSOLE_GUI:
                /* -vga is a convenience option, keep on cmdline */
                r = strv_extend_many(&cmdline, "-vga", "virtio");
                if (r < 0)
                        return log_oom();

                r = qemu_config_section(config_file, "device", "virtio-serial0",
                                        "driver", "virtio-serial");
                if (r < 0)
                        return r;

                r = qemu_config_section(config_file, "chardev", "vdagent",
                                        "backend", "qemu-vdagent",
                                        "clipboard", "on",
                                        "debug", "0");
                if (r < 0)
                        return r;

                r = qemu_config_section(config_file, "device", "vdagent-port0",
                                        "driver", "virtserialport",
                                        "chardev", "vdagent",
                                        "name", "org.qemu.guest_agent.0");
                if (r < 0)
                        return r;

                /* Attach a USB xHCI controller and a USB keyboard. We prefer USB over the implicit PS/2
                 * keyboard so that EDK2's UsbKbDxe driver runs, which registers the default HII keyboard
                 * layout package — the PS/2 driver does not. That makes
                 * EFI_HII_DATABASE_PROTOCOL.GetKeyboardLayout() return a usable layout, which systemd-boot
                 * then exports via the LoaderKeyboardLayout EFI variable, which is useful for testing that
                 * codepath actually works. */
                r = qemu_config_section(config_file, "device", "xhci0",
                                        "driver", "qemu-xhci");
                if (r < 0)
                        return r;

                r = qemu_config_section(config_file, "device", "usb-kbd0",
                                        "driver", "usb-kbd",
                                        "bus", "xhci0.0");
                if (r < 0)
                        return r;

                /* When using --console=gui the QEMU window closes immediately when the VM has stopped, so
                 * any console output at shutdown is lost, which makes debugging difficult. Ensure the VM
                 * stays booted for a minimum of 15s. */
                r = strv_prepend(&arg_kernel_cmdline_extra, "systemd.minimum_uptime_sec=15");
                if (r < 0)
                        return log_oom();

                break;

        case CONSOLE_HEADLESS:
                r = strv_extend_many(&cmdline, "-nographic", "-nodefaults");
                if (r < 0)
                        return log_oom();

                break;

        default:
                assert_not_reached();
        }

        if (!IN_SET(arg_console_mode, CONSOLE_GUI, CONSOLE_HEADLESS)) {
                if (arg_console_transport == CONSOLE_TRANSPORT_SERIAL) {
                        /* Use -serial to connect the chardev to the platform's default serial
                         * device (e.g. isa-serial on x86, PL011 on ARM). On some platforms the
                         * serial device is a sysbus device that can only be connected via
                         * serial_hd() which is populated by -serial, not via the config file. */
                        r = strv_extend_many(&cmdline, "-serial", "chardev:console");
                        if (r < 0)
                                return log_oom();
                } else {
                        r = qemu_config_section(config_file, "device", "vmspawn-virtio-serial-pci",
                                                "driver", "virtio-serial-pci");
                        if (r < 0)
                                return r;

                        r = qemu_config_section(config_file, "device", "virtconsole0",
                                                "driver", "virtconsole",
                                                "chardev", "console");
                        if (r < 0)
                                return r;
                }
        }

        /* Memory-mapped firmware asks for -bios loading by definition. Under
         * confidential computing -bios is used even for (stateless) flash firmware.
         * IGVM firmware is passed via object. */
        _cleanup_close_pair_ int ovmf_vars_fds[2] = EBADF_PAIR;
        if (ovmf_config_is_igvm(ovmf_config)) {
                _cleanup_free_ char *firmware_path = NULL;
                r = pass_path(owned_fds, &pass_fds, &n_pass_fds, ovmf_config->path, &firmware_path);
                if (r < 0)
                        return r;

                r = qemu_config_section(config_file, "object", "igvm0",
                                        "qom-type", "igvm-cfg",
                                        "file", firmware_path);
                if (r < 0)
                        return r;
        } else if (ovmf_config && (arg_confidential_computing != COCO_NO || streq_ptr(ovmf_config->device, "memory"))) {
                _cleanup_free_ char *firmware_path = NULL;
                r = pass_path(owned_fds, &pass_fds, &n_pass_fds, ovmf_config->path, &firmware_path);
                if (r < 0)
                        return r;

                r = strv_extend_many(&cmdline, "-bios", firmware_path);
                if (r < 0)
                        return log_oom();
        } else {
                r = cmdline_add_ovmf(config_file, &cmdline, owned_fds, &pass_fds, &n_pass_fds, ovmf_config, ovmf_vars_fds);
                if (r < 0)
                        return r;
        }

        _cleanup_close_ int uefi_vars_fd = -EBADF;
        r = cmdline_add_uefi_vars(config_file, &cmdline, &pass_fds, &n_pass_fds, ovmf_config, &uefi_vars_fd);
        if (r < 0)
                return r;

        if (arg_linux) {
                _cleanup_free_ char *linux_path = NULL;
                r = pass_path(owned_fds, &pass_fds, &n_pass_fds, arg_linux, &linux_path);
                if (r < 0)
                        return r;

                r = strv_extend_many(&cmdline, "-kernel", linux_path);
                if (r < 0)
                        return log_oom();

                /* We can't rely on gpt-auto-generator when direct kernel booting so synthesize a root=
                 * kernel argument instead. */
                if (arg_linux_image_type != KERNEL_IMAGE_TYPE_UKI && arg_image) {
                        r = kernel_cmdline_maybe_append_root();
                        if (r < 0)
                                return r;
                }
        }

        if (arg_image) {
                assert(!arg_directory);

                if (arg_image_format == IMAGE_FORMAT_QCOW2) {
                        r = verify_regular_at(AT_FDCWD, arg_image, /* follow= */ true);
                        if (r < 0)
                                return log_error_errno(r,
                                                       "Block device '%s' cannot be used with 'qcow2' format, only 'raw' is supported: %m",
                                                       arg_image);
                }

                if (disk_type_is_read_only(arg_image_disk_type)) {
                        /* Override any "rw" on the kernel command line. */
                        if (strv_contains(arg_kernel_cmdline_extra, "rw") &&
                            strv_extend(&arg_kernel_cmdline_extra, "ro") < 0)
                                return log_oom();
                } else if (!arg_ephemeral) {
                        /* In ephemeral mode the original image is never written to, the requested size is
                         * applied to the qcow2 overlay instead, see prepare_primary_drive(). */
                        r = grow_image(arg_image, arg_grow_image);
                        if (r < 0)
                                return r;
                }
        }

        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        r = sd_event_new(&event);
        if (r < 0)
                return log_error_errno(r, "Failed to get default event loop: %m");

        (void) sd_event_set_watchdog(event, true);

        _cleanup_free_ char *unit = NULL;
        r = unit_name_mangle_with_suffix(arg_machine, "as machine name", /* flags= */ 0, ".scope", &unit);
        if (r < 0)
                return log_error_errno(r, "Failed to mangle scope name: %m");

        if (arg_directory) {
                _cleanup_close_ int virtiofsd_fd = -EBADF;
                _cleanup_(fork_notify_terminate) PidRef child = PIDREF_NULL;

                if (!GREEDY_REALLOC(children, n_children + 1))
                        return log_oom();

                if (arg_ephemeral) {
                        r = create_ephemeral_snapshot(arg_directory,
                                                      arg_runtime_scope,
                                                      /* read_only= */ false,
                                                      &tree_global_lock,
                                                      &tree_local_lock,
                                                      &snapshot_directory);
                        if (r < 0)
                                return log_error_errno(r, "Failed to create ephemeral snapshot of '%s': %m", arg_directory);

                        r = free_and_strdup(&arg_directory, snapshot_directory);
                        if (r < 0)
                                return log_oom();
                }

                r = start_virtiofsd(
                                arg_directory,
                                /* source_uid= */ arg_uid_shift,
                                /* target_uid= */ 0,
                                /* uid_range= */ arg_uid_range,
                                runtime_dir,
                                &virtiofsd_fd,
                                &child);
                if (r < 0)
                        return r;

                _cleanup_(sd_event_source_unrefp) sd_event_source *source = NULL;
                r = event_add_child_pidref(event, &source, &child, WEXITED, on_child_exit, /* userdata= */ NULL);
                if (r < 0)
                        return r;

                pidref_done(&child);
                children[n_children++] = TAKE_PTR(source);

                _cleanup_free_ char *id = strdup("rootdir"), *tag = strdup("root");
                if (!id || !tag)
                        return log_oom();

                if (!GREEDY_REALLOC(config.virtiofs.entries, config.virtiofs.n_entries + 1))
                        return log_oom();

                config.virtiofs.entries[config.virtiofs.n_entries++] = (VirtiofsInfo) {
                        .id  = TAKE_PTR(id),
                        .fd  = TAKE_FD(virtiofsd_fd),
                        .tag = TAKE_PTR(tag),
                };

                if (strv_extend(&arg_kernel_cmdline_extra, "root=root rootfstype=virtiofs rw") < 0)
                        return log_oom();
        }

        /* Extra drive validation is done in the post-fork drive info construction loop
         * to avoid stat()'ing each drive twice. */

        if (!IN_SET(arg_console_mode, CONSOLE_GUI, CONSOLE_HEADLESS)) {
                const char *tty = arg_console_transport == CONSOLE_TRANSPORT_SERIAL ? QEMU_SERIAL_CONSOLE_NAME : "hvc0";

                /* Propagate the host's $TERM into the VM via the kernel command line. TERM= is
                 * picked up by PID 1 and inherited by services on /dev/console, and
                 * systemd.tty.term.<tty>= is used by services directly attached to the console tty
                 * (such as serial-getty). While systemd can auto-detect the terminal type via DCS
                 * XTGETTCAP, not all terminal emulators implement this, so let's always propagate
                 * $TERM if we have it. If we are not connected to a capable terminal (for example,
                 * because we are invoked as a service with output going to the journal), pass
                 * TERM=dumb, just like nspawn does. Except in broker mode: there real terminals
                 * attach later via ptybrokerd, hence let the guest auto-detect in that case. Don't
                 * propagate any key the user explicitly configured on the kernel command line. */
                _cleanup_free_ char *tty_term_key = strjoin("systemd.tty.term.", tty);
                if (!tty_term_key)
                        return log_oom();

                const char *term;
                if (!terminal_is_dumb())
                        term = getenv("TERM");
                else if (IN_SET(arg_console_mode, CONSOLE_BROKER, CONSOLE_BROKER_LOG))
                        term = NULL;
                else
                        term = "dumb";

                if (term_env_valid(term))
                        FOREACH_STRING(key, tty_term_key, "TERM") {
                                r = kernel_cmdline_extra_has_key(key);
                                if (r < 0)
                                        return log_error_errno(r, "Failed to parse extra kernel command line: %m");
                                if (r > 0) {
                                        log_debug("%s= explicitly configured on kernel command line, not propagating $TERM.", key);
                                        continue;
                                }

                                _cleanup_free_ char *p = strjoin(key, "=", term);
                                if (!p)
                                        return log_oom();

                                if (strv_consume_prepend(&arg_kernel_cmdline_extra, TAKE_PTR(p)) < 0)
                                        return log_oom();
                        }

                _cleanup_free_ char *console = strjoin("console=", tty);
                if (!console)
                        return log_oom();

                if (strv_consume_prepend(&arg_kernel_cmdline_extra, TAKE_PTR(console)) < 0)
                        return log_oom();
        }

        _cleanup_free_ char *fstab_extra = NULL, *fstab_extra_initrd = NULL;

        for (size_t j = 0; j < arg_runtime_mounts.n_mounts; j++) {
                RuntimeMount *m = arg_runtime_mounts.mounts + j;
                _cleanup_free_ char *id = NULL, *tag = NULL;
                _cleanup_close_ int virtiofsd_fd = -EBADF;
                _cleanup_(fork_notify_terminate) PidRef child = PIDREF_NULL;

                if (!GREEDY_REALLOC(children, n_children + 1))
                        return log_oom();

                r = start_virtiofsd(
                                m->source,
                                /* source_uid= */ m->source_uid,
                                /* target_uid= */ m->target_uid,
                                /* uid_range= */ 1U,
                                runtime_dir,
                                &virtiofsd_fd,
                                &child);
                if (r < 0)
                        return r;

                _cleanup_(sd_event_source_unrefp) sd_event_source *source = NULL;
                r = event_add_child_pidref(event, &source, &child, WEXITED, on_child_exit, /* userdata= */ NULL);
                if (r < 0)
                        return r;

                pidref_done(&child);
                children[n_children++] = TAKE_PTR(source);

                if (asprintf(&id, "mnt%zu", j) < 0)
                        return log_oom();

                tag = strdup(id);
                if (!tag)
                        return log_oom();

                /* fstab uses whitespace as field separator, so octal-escape spaces in paths */
                _cleanup_free_ char *escaped_target = octescape_full(m->target, SIZE_MAX, " \t");
                if (!escaped_target)
                        return log_oom();

                /* switch-root moves the initrd's /run onto /sysroot/run. The moved /run hides any mount that
                 * the initrd placed below /sysroot/run. We therefore mount targets below /run at /run in the
                 * initrd. switch-root then moves the mount together with /run. fstab-generator reads
                 * fstab.extra.initrd only in the initrd. The fstab.extra entry without x-initrd.mount mounts
                 * the target when the VM boots without an initrd. A target such as /run/x/../../srv resolves
                 * to /srv. An fstab.extra.initrd entry for that target would mount over /srv in the initrd.
                 * path_startswith() doesn't check the components after the prefix. path_is_safe() therefore
                 * refuses every ".." component in the target. */
                bool below_run = path_is_safe(m->target) && !isempty(path_startswith(m->target, "/run"));

                if (below_run &&
                    strextendf(&fstab_extra_initrd, "%s %s virtiofs %s\n",
                               id, escaped_target, m->read_only ? "ro" : "rw") < 0)
                        return log_oom();

                if (strextendf(&fstab_extra, "%s %s virtiofs %s%s\n",
                               id, escaped_target, m->read_only ? "ro" : "rw",
                               below_run ? "" : ",x-initrd.mount") < 0)
                        return log_oom();

                if (!GREEDY_REALLOC(config.virtiofs.entries, config.virtiofs.n_entries + 1))
                        return log_oom();

                config.virtiofs.entries[config.virtiofs.n_entries++] = (VirtiofsInfo) {
                        .id  = TAKE_PTR(id),
                        .fd  = TAKE_FD(virtiofsd_fd),
                        .tag = TAKE_PTR(tag),
                };
        }

        if (fstab_extra) {
                r = append_credential("fstab.extra", fstab_extra);
                if (r < 0)
                        return r;
        }

        if (fstab_extra_initrd) {
                r = append_credential("fstab.extra.initrd", fstab_extra_initrd);
                if (r < 0)
                        return r;
        }

        r = cmdline_add_smbios1(&cmdline);
        if (r < 0)
                return r;

        r = cmdline_add_smbios11(&cmdline, owned_fds, &pass_fds, &n_pass_fds);
        if (r < 0)
                return r;

        /* disable TPM autodetection if the user's hardware doesn't support it */
        if (!ARCHITECTURE_SUPPORTS_TPM) {
                if (arg_tpm > 0)
                        return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "TPM not supported on %s, refusing", architecture_to_string(native_architecture()));
                if (arg_tpm < 0) {
                        arg_tpm = false;
                        log_debug("TPM not supported on %s, disabling tpm autodetection and continuing", architecture_to_string(native_architecture()));
                }
        }

        _cleanup_free_ char *swtpm = NULL;
        if (arg_tpm != 0) {
                if (arg_tpm_state_mode == STATE_AUTO && !arg_ephemeral) {
                        assert(!arg_tpm_state_path);

                        r = make_sidecar_path(".tpmstate", &arg_tpm_state_path);
                        if (r < 0)
                                return r;

                        log_debug("Storing TPM state persistently under '%s'.", arg_tpm_state_path);
                }

                r = find_executable("swtpm", &swtpm);
                if (r < 0) {
                        /* log if the user asked for swtpm and we cannot find it */
                        if (arg_tpm > 0)
                                return log_error_errno(r, "Failed to find swtpm binary: %m");
                        /* also log if we got an error other than ENOENT from find_executable */
                        if (r != -ENOENT && arg_tpm < 0)
                                return log_error_errno(r, "Error detecting swtpm: %m");
                }
        }

        _cleanup_close_ int tpm_fd = -EBADF;
        if (swtpm) {
                _cleanup_(fork_notify_terminate) PidRef child = PIDREF_NULL;

                if (!GREEDY_REALLOC(children, n_children + 1))
                        return log_oom();

                r = start_tpm(swtpm, runtime_dir, &tpm_fd, &child);
                if (r < 0) {
                        /* only bail if the user asked for a tpm */
                        if (arg_tpm > 0)
                                return log_error_errno(r, "Failed to start tpm: %m");

                        log_debug_errno(r, "Failed to start tpm, ignoring: %m");
                } else {
                        _cleanup_(sd_event_source_unrefp) sd_event_source *source = NULL;
                        r = event_add_child_pidref(event, &source, &child, WEXITED, on_child_exit, /* userdata= */ NULL);
                        if (r < 0)
                                return r;

                        pidref_done(&child);
                        children[n_children++] = TAKE_PTR(source);
                }
        }

        if (tpm_fd >= 0) {
                if (!GREEDY_REALLOC(pass_fds, n_pass_fds + 1))
                        return log_oom();

                pass_fds[n_pass_fds++] = tpm_fd;

                r = qemu_config_section(config_file, "chardev", "chrtpm",
                                        "backend", "socket");
                if (r < 0)
                        return r;

                r = qemu_config_keyf(config_file, "fd", "%d", tpm_fd);
                if (r < 0)
                        return r;

                r = qemu_config_section(config_file, "tpmdev", "tpm0",
                                        "type", "emulator",
                                        "chardev", "chrtpm");
                if (r < 0)
                        return r;

                const char *tpm_driver;
                if (native_architecture() == ARCHITECTURE_X86_64)
                        tpm_driver = "tpm-tis";
                else if (IN_SET(native_architecture(), ARCHITECTURE_ARM64, ARCHITECTURE_ARM64_BE))
                        tpm_driver = "tpm-tis-device";
                else
                        tpm_driver = NULL;

                if (tpm_driver) {
                        r = qemu_config_section(config_file, "device", "tpmdev0",
                                                "driver", tpm_driver,
                                                "tpmdev", "tpm0");
                        if (r < 0)
                                return r;
                }
        }

        if (arg_forward_journal) {
                _cleanup_free_ char *listen_address = NULL;
                if (asprintf(&listen_address, "vsock:2:%u", child_cid) < 0)
                        return log_oom();

                if (!GREEDY_REALLOC(children, n_children + 1))
                        return log_oom();

                _cleanup_(fork_notify_terminate) PidRef child = PIDREF_NULL;
                r = fork_journal_remote(
                                listen_address,
                                arg_forward_journal,
                                arg_forward_journal_max_use,
                                arg_forward_journal_keep_free,
                                arg_forward_journal_max_file_size,
                                arg_forward_journal_max_files,
                                &child);
                if (r < 0)
                        return r;

                _cleanup_(sd_event_source_unrefp) sd_event_source *source = NULL;
                r = event_add_child_pidref(event, &source, &child, WEXITED, on_child_exit, /* userdata= */ NULL);
                if (r < 0)
                        return r;

                pidref_done(&child);
                children[n_children++] = TAKE_PTR(source);

                r = machine_credential_add(&arg_credentials, "journal.forward_to_socket", listen_address, SIZE_MAX);
                if (r < 0)
                        return r;
        }

        if (arg_pass_ssh_key) {
                _cleanup_free_ char *privkey_path = NULL, *pubkey_path = NULL;
                const char *key_type = openssh_key_keygen_type_to_string(arg_ssh_key_type);

                privkey_path = path_join(runtime_dir, key_type);
                if (!privkey_path)
                        return log_oom();

                pubkey_path = strjoin(privkey_path, ".pub");
                if (!pubkey_path)
                        return log_oom();

                r = openssh_key_generate(privkey_path, arg_ssh_key_type);
                if (r < 0)
                        return log_error_errno(r, "Failed to generate SSH keypair at %s: %m", privkey_path);

                ssh_private_key_path = TAKE_PTR(privkey_path);
                ssh_public_key_path = TAKE_PTR(pubkey_path);
        }

        if (ssh_public_key_path && ssh_private_key_path) {
                _cleanup_free_ char *cred_path = NULL;

                cred_path = strjoin("ssh.ephemeral-authorized_keys-all:", ssh_public_key_path);
                if (!cred_path)
                        return log_oom();

                r = machine_credential_load(&arg_credentials, cred_path);
                if (r < 0)
                        return log_error_errno(r, "Failed to load credential %s: %m", cred_path);

                /* on distros that provide their own sshd@.service file we need to provide a dropin which
                 * picks up our public key credential */
                /* sshd reads AuthorizedKeysFile after dropping to the authenticating user's UID, so the
                 * 0400 credential file under %d/ is unreadable for non-root users. Materialize a 0444
                 * copy in a RuntimeDirectory so the ephemeral key works for any user. */
                r = machine_credential_add(
                                &arg_credentials,
                                "systemd.unit-dropin.sshd-vsock@.service",
                                "[Service]\n"
                                "ExecStartPre=systemd-tmpfiles --create --inline 'f^ /run/sshd-vsock-%i/authorized_keys 0444 root root - ssh.ephemeral-authorized_keys-all'\n"
                                "ExecStart=\n"
                                "ExecStart=-sshd -i -o 'AuthorizedKeysFile=/run/sshd-vsock-%i/authorized_keys .ssh/authorized_keys'\n"
                                "ImportCredential=ssh.ephemeral-authorized_keys-all\n"
                                "RuntimeDirectory=sshd-vsock-%i\n",
                                SIZE_MAX);
                if (r < 0)
                        return log_error_errno(r, "Failed to set credential systemd.unit-dropin.sshd-vsock@.service: %m");
        }

        if (use_vsock) {
                notify_sock_fd = open_vsock();
                if (notify_sock_fd < 0)
                        return log_error_errno(notify_sock_fd, "Failed to open VSOCK: %m");

                r = add_vsock_credential(notify_sock_fd);
                if (r < 0)
                        return log_error_errno(r, "Failed to add VSOCK credential: %m");
        }

        /* Under --coco=sev-snp the SMBIOS and fw_cfg channels normally used to deliver credentials are
         * not covered by the launch measurement and are silently discarded by the guest PID1 in
         * confidential VMs. Instead, package credentials into a cpio archive appended to the initrd
         * (mirroring what systemd-stub does for ESP credentials) so they enter the launch measurement
         * via QEMU's "kernel-hashes=on".
         * Under --coco=tdx the guest PID1 accepts SMBIOS credentials only if systemd-stub or systemd-boot
         * measured the SMBIOS table (the firmware's own SMBIOS measurement zeroes the OEM strings), so
         * direct linux boot uses the cpio as well. The Linux EFI stub measures the initrd into RTMR 2
         * there.
         * With SVSM firmware under --coco=sev-snp the SMBIOS path is used instead: systemd-stub measures
         * the OEM strings into the SVSM's vTPM, the same way it does under TDX.
         * The initrd path requires a guest PID1 that knows about /.extra/system_credentials/, so it stays
         * limited to these cases and everything else continues to use the SMBIOS path below, which works
         * with older systemd versions too.
         * Must run after all credential-mutating calls above so the cpio captures the complete set. */
        bool use_initrd_cpio = arg_credentials.n_credentials > 0 &&
                               ((arg_confidential_computing == COCO_SEV_SNP && !ovmf_config_is_svsm(ovmf_config)) ||
                                (arg_confidential_computing == COCO_TDX && arg_linux && arg_linux_image_type != KERNEL_IMAGE_TYPE_UKI));

        _cleanup_(unlink_and_freep) char *credentials_cpio_path = NULL;
        if (use_initrd_cpio) {
                r = initrd_cpio_credentials_to_tempfile(&arg_credentials, &credentials_cpio_path);
                if (r < 0)
                        return r;
                r = strv_extend(&arg_initrds, credentials_cpio_path);
                if (r < 0)
                        return log_oom();
        }

        _cleanup_free_ char *initrd = NULL;
        size_t n_initrds = strv_length(arg_initrds);

        if (n_initrds == 1) {
                r = pass_path(owned_fds, &pass_fds, &n_pass_fds, arg_initrds[0], &initrd);
                if (r < 0)
                        return r;
        } else if (n_initrds > 1) {
                int initrd_fd = merge_initrds();
                if (initrd_fd < 0)
                        return initrd_fd;

                r = pass_file(owned_fds, &pass_fds, &n_pass_fds, initrd_fd, "merged initrd", &initrd);
                if (r < 0)
                        return r;
        }

        if (initrd) {
                r = strv_extend_many(&cmdline, "-initrd", initrd);
                if (r < 0)
                        return log_oom();
        }

        /* Where the initrd cpio carries the credentials (see above), skip the host channels. For
         * everyone else, use the SMBIOS/fw_cfg/cmdline path. */
        if (!use_initrd_cpio) {
                r = cmdline_add_credentials(&cmdline, owned_fds, &pass_fds, &n_pass_fds);
                if (r < 0)
                        return r;
        }

        r = cmdline_add_kernel_cmdline(&cmdline, owned_fds, &pass_fds, &n_pass_fds);
        if (r < 0)
                return r;

        _cleanup_close_pair_ int bridge_fds[2] = EBADF_PAIR;
        r = qemu_config_add_qmp_monitor(config_file, bridge_fds, &pass_fds, &n_pass_fds);
        if (r < 0)
                return r;

        /* Pre-allocate PCIe root ports for QMP device_add hotplug. On PCIe machine types
         * (q35, virt), QMP device_add is always hotplug — the root bus (pcie.0) does not support
         * it. Each root port provides one slot for hotplug. We create enough ports for all devices
         * that will be set up via QMP, plus VMSPAWN_PCIE_HOTPLUG_SPARES spare ports for future
         * runtime hotplug. */
        if (ARCHITECTURE_NEEDS_PCIE_ROOT_PORTS) {
                /* Count the PCI devices that assign_pcie_ports() will place on a builtin port:
                 * one per non-SCSI drive (root + extras + bind volumes; SCSI drives share a
                 * virtio-scsi-pci controller drawn from the hotplug pool, see
                 * assign_pcie_ports()), one if network is configured, one per virtiofs entry,
                 * one if vsock is in use. Plus a fixed pool of hotplug spares for runtime
                 * device_add. */
                size_t n_drive_ports = 0;
                if (!IN_SET(arg_image_disk_type, DISK_TYPE_VIRTIO_SCSI, DISK_TYPE_VIRTIO_SCSI_CDROM))
                        n_drive_ports++;
                FOREACH_ARRAY(d, arg_extra_drives.drives, arg_extra_drives.n_drives)
                        if (!IN_SET(extra_drive_disk_type(d), DISK_TYPE_VIRTIO_SCSI, DISK_TYPE_VIRTIO_SCSI_CDROM))
                                n_drive_ports++;
                FOREACH_ARRAY(bv, arg_bind_volumes.items, arg_bind_volumes.n_items) {
                        DiskType dt = disk_type_from_bind_volume_config((*bv)->config);
                        if (dt < 0)
                                continue; /* unreachable: parser rejects invalid configs */
                        if (!IN_SET(dt, DISK_TYPE_VIRTIO_SCSI, DISK_TYPE_VIRTIO_SCSI_CDROM))
                                n_drive_ports++;
                }

                size_t n_pcie_ports =
                        n_drive_ports +                                    /* non-SCSI drives */
                        (arg_network_stack != NETWORK_STACK_NONE ? 1 : 0) + /* network */
                        (arg_directory ? 1 : 0) +                          /* rootdir virtiofs */
                        arg_runtime_mounts.n_mounts +                      /* runtime virtiofs */
                        (use_vsock ? 1 : 0) +                              /* vsock */
                        VMSPAWN_PCIE_HOTPLUG_SPARES;                       /* hotplug pool */

                /* Guard the unsigned subtraction below against future refactors that might drop the
                 * fixed additions. */
                assert(n_pcie_ports >= VMSPAWN_PCIE_HOTPLUG_SPARES);

                /* Cap derived from the packing range: cannot exceed VMSPAWN_PCIE_PACK_MAX_PORTS
                 * (= 15 slots × 8 functions = 120) without running into the 0x1f LPC slot. */
                if (n_pcie_ports > VMSPAWN_PCIE_PACK_MAX_PORTS)
                        return log_error_errno(SYNTHETIC_ERRNO(E2BIG),
                                               "Too many PCIe root ports requested (%zu, max %u). "
                                               "Reduce the number of extra drives or runtime mounts.",
                                               n_pcie_ports, (unsigned) VMSPAWN_PCIE_PACK_MAX_PORTS);

                size_t n_builtin_ports = n_pcie_ports - VMSPAWN_PCIE_HOTPLUG_SPARES;
                for (size_t i = 0; i < n_pcie_ports; i++) {
                        char id[STRLEN("vmspawn-hotplug-pci-root-port-") + DECIMAL_STR_MAX(size_t)];
                        if (i < n_builtin_ports)
                                xsprintf(id, "vmspawn-pcieport-%zu", i);
                        else
                                xsprintf(id, "vmspawn-hotplug-pci-root-port-%zu", i - n_builtin_ports);

                        r = qemu_config_section(config_file, "device", id,
                                                "driver", "pcie-root-port");
                        if (r < 0)
                                return r;

                        /* chassis/slot are the PCIe-chassis identity (ACPI hotplug paths),
                         * independent of the PCI bus address below. */
                        r = qemu_config_keyf(config_file, "chassis", "%zu", i + 1);
                        if (r < 0)
                                return r;

                        r = qemu_config_keyf(config_file, "slot", "%zu", i + 1);
                        if (r < 0)
                                return r;

                        /* Pack 8 root ports per pcie.0 device-number as multifunction, so 14
                         * ports cost 2 slots on pcie.0 instead of 14. Each function remains
                         * independently hot-pluggable (QEMU docs/pcie.txt §5.1). */
                        size_t pci_slot = VMSPAWN_PCIE_PACK_BASE_SLOT + i / 8;
                        size_t pci_fn   = i % 8;
                        assert(pci_slot < VMSPAWN_PCIE_PACK_END_SLOT);
                        r = qemu_config_keyf(config_file, "addr", "0x%zx.%zu", pci_slot, pci_fn);
                        if (r < 0)
                                return r;
                        if (pci_fn == 0) {
                                r = qemu_config_key(config_file, "multifunction", "on");
                                if (r < 0)
                                        return r;
                        }
                }
        }

        /* Finalize the config file and add -readconfig to the cmdline */
        r = fflush_and_check(config_file);
        if (r < 0)
                return log_error_errno(r, "Failed to write QEMU config file: %m");
        config_file = safe_fclose(config_file);

        _cleanup_free_ char *config_path = NULL;
        r = pass_file(owned_fds, &pass_fds, &n_pass_fds, TAKE_FD(config_fd), "QEMU config file", &config_path);
        if (r < 0)
                return r;

        r = strv_extend_many(&cmdline, "-readconfig", config_path);
        if (r < 0)
                return log_oom();

        const char *e = secure_getenv("SYSTEMD_VMSPAWN_QEMU_EXTRA");
        if (e) {
                r = strv_split_and_extend_full(&cmdline, e,
                                               /* separators= */ NULL, /* filter_duplicates= */ false,
                                               EXTRACT_CUNESCAPE|EXTRACT_UNQUOTE);
                if (r < 0)
                        return log_error_errno(r, "Failed to parse $SYSTEMD_VMSPAWN_QEMU_EXTRA: %m");
        }

        if (DEBUG_LOGGING) {
                _cleanup_free_ char *config_contents = NULL;

                r = read_full_file(config_path, &config_contents, /* ret_size= */ NULL);
                if (r < 0)
                        log_debug_errno(r, "Failed to read back QEMU config file, ignoring: %m");
                else
                        log_debug("QEMU config file %s:\n%s", config_path, config_contents);

                _cleanup_free_ char *joined = quote_command_line(cmdline, SHELL_ESCAPE_EMPTY);
                if (!joined)
                        return log_oom();

                log_debug("Executing: %s", joined);
        }

        _cleanup_close_ int child_pty = -EBADF;
        if (console_backend_fd >= 0) {
                /* Reopen the backend (slave) side of the console, to get an independent open file
                 * description for QEMU's stdio, so FORK_REARRANGE_STDIO can move it onto
                 * stdin/stdout/stderr without disturbing the fd we hand QEMU's console chardev via the fd
                 * set. Note that in broker mode 'master' is the monitor connection, and the backend cannot
                 * be derived from it. */
                child_pty = fd_reopen(console_backend_fd, O_RDWR|O_NOCTTY);
                if (child_pty < 0)
                        return log_error_errno(child_pty, "Failed to reopen PTY backend: %m");
        }

        /* SIGTERM, not SIGKILL — let QEMU flush state on error-path early exits. */
        _cleanup_(pidref_done_sigterm_wait) PidRef child_pidref = PIDREF_NULL;
        r = namespace_fork_full(
                        "(qemu-ns)",
                        qemu_binary,
                        child_pty >= 0 ? (const int[]) { child_pty, child_pty, child_pty } : NULL,
                        pass_fds, n_pass_fds,
                        FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|FORK_DEATHSIG_SIGTERM|FORK_LOG|FORK_CLOEXEC_OFF|FORK_RLIMIT_NOFILE_SAFE|
                        (child_pty >= 0 ? FORK_REARRANGE_STDIO : 0),
                        /* pidns_fd= */ -EBADF,
                        /* mntns_fd= */ -EBADF,
                        /* netns_fd= */ -EBADF,
                        qemu_userns_fd,
                        /* root_fd= */ -EBADF,
                        /* namespace_flags= */ 0,
                        &child_pidref);
        if (r < 0)
                return r;
        if (r == 0) {
                if (qemu_userns_fd >= 0) {
                        r = capability_bounding_set_drop(/* keep= */ 0, /* right_now= */ true);
                        if (r < 0) {
                                log_error_errno(r, "Failed to drop capabilities for QEMU: %m");
                                goto fail;
                        }
                }

                if (setenv("LANG", "C.UTF-8", 0) < 0) {
                        log_oom();
                        goto fail;
                }

                execv(qemu_binary, cmdline);
                log_error_errno(errno, "Failed to execve %s: %m", qemu_binary);
        fail:
                _exit(EXIT_FAILURE);
        }

        /* Not owned. Disarmed once the guest runs, as then the console has its output instead of QEMU's. In
         * broker mode 'master' is the monitor connection to ptybrokerd rather than a non-blocking PTY master:
         * it is blocking and never hits EOF/EIO, hence don't try to flush it. */
        _cleanup_(flush_console_to_stderrp) int early_console =
                IN_SET(arg_console_mode, CONSOLE_BROKER, CONSOLE_BROKER_LOG) ? -EBADF : master;

        /* QEMU keeps the user namespace pinned now. */
        qemu_userns_fd = safe_close(qemu_userns_fd);

        /* Close QEMU's end of the QMP socketpair in the parent. We don't need it anymore. */
        child_pty = safe_close(child_pty);
        bridge_fds[1] = safe_close(bridge_fds[1]);

        /* swtpm exits when every copy of QEMU's end of the TPM socketpair is closed. Close our copy, so that
         * swtpm exits when QEMU exits. */
        tpm_fd = safe_close(tpm_fd);

        /* QEMU has inherited the console backend (slave) fd via the fd set; release our copy so we don't keep
         * the pseudo TTY's backend side pinned open for the VM's entire lifetime. */
        console_backend_fd = safe_close(console_backend_fd);

        /* Similar, release the files and memfds we passed to QEMU. */
        owned_fds = fdset_free(owned_fds);

        r = prepare_device_info(&config);
        if (r < 0)
                return r;

        /* Connect to VMM backend */
        _cleanup_(vmspawn_qmp_bridge_freep) VmspawnQmpBridge *bridge = NULL;
        r = vmspawn_qmp_init(&bridge, TAKE_FD(bridge_fds[0]), event);
        if (r < 0)
                return r;

        /* Probe QEMU feature availability synchronously before device setup consumes the flags. */
        r = vmspawn_qmp_probe_features(bridge);
        if (r < 0)
                return r;

        /* Device setup — all before resuming vCPUs */
        r = vmspawn_qmp_setup_drives(bridge, &config.drives);
        if (r < 0)
                return r;

        if (config.network.type) {
                r = vmspawn_qmp_setup_network(bridge, &config.network);
                if (r < 0)
                        return r;
        }

        r = vmspawn_qmp_setup_virtiofs(bridge, &config.virtiofs);
        if (r < 0)
                return r;

        r = vmspawn_qmp_setup_vsock(bridge, &config.vsock);
        if (r < 0)
                return r;

        r = vmspawn_memory_setup(bridge, ram, balloon);
        if (r < 0)
                return r;

        /* Resume vCPUs and switch to async event processing. The reset is only needed to power the
         * PCIe root port slots of boot-time devices. QEMU can only reset confidential guests if it can
         * rebuild their protected state, older versions shut them down instead. They only exist on x86,
         * where q35's default ACPI hotplug does not need the reset. */
        r = vmspawn_qmp_start(bridge, /* reset_machine= */ ARCHITECTURE_NEEDS_PCIE_ROOT_PORTS &&
                                                           arg_confidential_computing == COCO_NO);
        if (r < 0)
                return r;

        early_console = -EBADF;

        /* Varlink server for VM control */
        _cleanup_(vmspawn_varlink_context_freep) VmspawnVarlinkContext *varlink_ctx = NULL;
        _cleanup_free_ char *control_address = NULL;
        r = vmspawn_varlink_setup(&varlink_ctx, bridge, runtime_dir, &control_address);
        if (r < 0)
                return r;

        TAKE_PTR(bridge);

        if (!arg_keep_unit) {
                /* When a new scope is created for this container, then we'll be registered as its controller, in which
                 * case PID 1 will send us a friendly RequestStop signal, when it is asked to terminate the
                 * scope. Let's hook into that, and cleanly shut down the container, and print a friendly message. */

                r = sd_bus_match_signal_async(
                                runtime_bus,
                                /* ret= */ NULL,
                                "org.freedesktop.systemd1",
                                /* path= */ NULL,
                                "org.freedesktop.systemd1.Scope",
                                "RequestStop",
                                on_request_stop,
                                /* install_callback= */ NULL,
                                /* userdata= */ NULL);
                if (r < 0)
                        return log_error_errno(r, "Failed to request RequestStop match: %m");
        }

        bool scope_allocated = false;
        if (!arg_keep_unit && (arg_register == 0 || arg_runtime_scope != RUNTIME_SCOPE_SYSTEM)) {
                r = allocate_scope(
                                runtime_bus,
                                arg_machine,
                                &child_pidref,
                                children,
                                n_children,
                                unit,
                                arg_slice,
                                arg_property,
                                /* allow_pidfd= */ true);
                if (r < 0)
                        return r;

                scope_allocated = true;
        } else {
                if (arg_runtime_scope == RUNTIME_SCOPE_SYSTEM)
                        r = cg_pid_get_unit(/* pid= */ 0, &unit);
                else
                        r = cg_pid_get_user_unit(/* pid= */ 0, &unit);
                if (r < 0)
                        return log_error_errno(r, "Failed to get our own unit: %m");
        }

        MachineRegistrationContext machine_ctx = {
                .scope      = arg_runtime_scope == RUNTIME_SCOPE_SYSTEM ? RUNTIME_SCOPE_SYSTEM : _RUNTIME_SCOPE_INVALID,
                .system_bus = system_bus,
                .user_bus   = runtime_bus,
        };
        if (arg_register != 0) {
                char vm_address[STRLEN("vsock/") + DECIMAL_STR_MAX(unsigned)];
                xsprintf(vm_address, "vsock/%u", child_cid);

                const MachineRegistration reg = {
                        .name                 = arg_machine,
                        .id                   = arg_uuid,
                        .service              = "systemd-vmspawn",
                        .class                = "vm",
                        .pidref               = &child_pidref,
                        .root_directory       = arg_directory,
                        .vsock_cid            = child_cid,
                        .ssh_address          = child_cid != VMADDR_CID_ANY ? vm_address : NULL,
                        .ssh_private_key_path = ssh_private_key_path,
                        .control_address      = control_address,
                        .allocate_unit        = !arg_keep_unit,
                };

                r = register_machine_with_fallback_and_log(
                                &machine_ctx,
                                &reg,
                                /* graceful= */ arg_register < 0);
                if (r < 0)
                        return r;
        }

        /* Report that the VM is now set up */
        (void) sd_notifyf(/* unset_environment= */ false,
                          "STATUS=VM started.\n"
                          "X_VMSPAWN_LEADER_PID=" PID_FMT, child_pidref.pid);
        if (!arg_notify_ready) {
                r = sd_notify(/* unset_environment= */ false, "READY=1\n");
                if (r < 0)
                        log_warning_errno(r, "Failed to send readiness notification, ignoring: %m");
        }

        /* All operations that might need Polkit authorizations (i.e. machine registration, netif
         * acquisition, …) are complete now, get rid of the agent again, so that we retain exclusive control
         * of the TTY from now on. */
        polkit_agent_close();

        _cleanup_(sd_event_source_unrefp) sd_event_source *notify_event_source = NULL;

        if (system_bus) {
                r = sd_bus_attach_event(system_bus, event, /* priority= */ 0);
                if (r < 0)
                        return log_error_errno(r, "Failed to attach system bus to event loop: %m");
        }

        if (user_bus) {
                r = sd_bus_attach_event(user_bus, event, /* priority= */ 0);
                if (r < 0)
                        return log_error_errno(r, "Failed to attach user bus to event loop: %m");
        }

        NotifyServerData notify_server = {
                .cid = child_cid,
                .exit_status = INT_MAX,
        };
        if (use_vsock) {
                r = setup_notify_parent(event, notify_sock_fd, &notify_server, &notify_event_source);
                if (r < 0)
                        return log_error_errno(r, "Failed to setup event loop to handle VSOCK notify events: %m");
        }

        /* Used when talking to pid1 via SSH, but must survive until the function ends. */
        SSHInfo ssh_info = {
                .cid = child_cid,
                .private_key_path = ssh_private_key_path,
                .port = 22,
        };
        ShutdownInfo shutdown_info = {
                .ssh_info = &ssh_info,
                .pidref = &child_pidref,
        };

        (void) sd_event_add_signal(event, /* ret= */ NULL, SIGINT | SD_EVENT_SIGNAL_PROCMASK, shutdown_vm_graceful, &shutdown_info);
        (void) sd_event_add_signal(event, /* ret= */ NULL, SIGTERM | SD_EVENT_SIGNAL_PROCMASK, shutdown_vm_graceful, &shutdown_info);
        (void) sd_event_add_signal(event, /* ret= */ NULL, (SIGRTMIN+4) | SD_EVENT_SIGNAL_PROCMASK, shutdown_vm_graceful, &shutdown_info);

        (void) sd_event_add_signal(event, /* ret= */ NULL, (SIGRTMIN+18) | SD_EVENT_SIGNAL_PROCMASK, sigrtmin18_handler, /* userdata= */ NULL);

        r = sd_event_add_memory_pressure(event, /* ret= */ NULL, /* callback= */ NULL, /* userdata= */ NULL);
        if (r < 0)
                log_debug_errno(r, "Failed to allocate memory pressure event source, ignoring: %m");

        /* Exit when the child exits */
        r = event_add_child_pidref(event, /* ret= */ NULL, &child_pidref, WEXITED, on_child_exit, /* userdata= */ NULL);
        if (r < 0)
                return log_error_errno(r, "Failed to watch qemu process: %m");

        _cleanup_(osc_context_closep) sd_id128_t osc_context_id = SD_ID128_NULL;
        _cleanup_(pty_forward_freep) PTYForward *forward = NULL;
        if (master >= 0) {
                r = pty_forward_new(event, master, ptyfwd_flags, &forward);
                if (r < 0)
                        return log_error_errno(r, "Failed to create PTY forwarder: %m");

                if (!FLAGS_SET(ptyfwd_flags, PTY_FORWARD_DUMB_TERMINAL)) {
                        if (!terminal_is_dumb()) {
                                r = osc_context_open_vm(arg_machine, /* ret_seq= */ NULL, &osc_context_id);
                                if (r < 0)
                                        return r;
                        }

                        if (!arg_background) {
                                _cleanup_free_ char *bg = NULL;

                                r = terminal_tint_color(130 /* green */, &bg);
                                if (r < 0)
                                        log_debug_errno(r, "Failed to determine terminal background color, not tinting.");
                                else
                                        (void) pty_forward_set_background_color(forward, bg);
                        } else if (!isempty(arg_background))
                                (void) pty_forward_set_background_color(forward, arg_background);

                        (void) pty_forward_set_window_title(forward, GLYPH_GREEN_CIRCLE, /* hostname= */ NULL,
                                                            STRV_MAKE("Virtual Machine", arg_machine));
                }
        }

        r = sd_event_loop(event);
        if (r < 0)
                return log_error_errno(r, "Failed to run event loop: %m");

        /* Kill if it is not dead yet anyway */
        if (scope_allocated)
                terminate_scope(runtime_bus, arg_machine);

        unregister_machine_with_fallback_and_log(&machine_ctx, arg_machine);

        if (use_vsock) {
                if (notify_server.exit_status == INT_MAX) {
                        log_debug("Couldn't retrieve inner EXIT_STATUS from VSOCK");
                        return EXIT_SUCCESS;
                }
                if (notify_server.exit_status != 0)
                        log_warning("Non-zero exit code received: %d", notify_server.exit_status);
                return notify_server.exit_status;
        }

        return 0;
}

static int determine_names(void) {
        int r;

        if (!arg_directory && !arg_image) {
                if (arg_machine) {
                        _cleanup_(image_unrefp) Image *i = NULL;

                        /* Use both user and system images in user mode, use only system images in system mode. */
                        r = image_find(arg_runtime_scope == RUNTIME_SCOPE_USER ? _RUNTIME_SCOPE_INVALID : arg_runtime_scope,
                                       IMAGE_MACHINE,
                                       arg_machine,
                                       /* root= */ NULL,
                                       &i);
                        if (r == -ENOENT)
                                return log_error_errno(r, "No image for machine '%s'.", arg_machine);
                        if (r < 0)
                                return log_error_errno(r, "Failed to find image for machine '%s': %m", arg_machine);

                        switch (i->type) {
                        case IMAGE_RAW:
                        case IMAGE_BLOCK:
                                r = free_and_strdup(&arg_image, i->path);
                                break;

                        case IMAGE_DIRECTORY:
                        case IMAGE_SUBVOLUME:
                                r = free_and_strdup(&arg_directory, i->path);
                                break;

                        default:
                                return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                                       "Image '%s' at '%s' has unsupported type '%s'. "
                                                       "Please use 'systemd-nspawn -M %s' instead.",
                                                       arg_machine, i->path, image_type_to_string(i->type), arg_machine);
                        }
                        if (r < 0)
                                return log_oom();
                } else {
                        r = safe_getcwd(&arg_directory);
                        if (r < 0)
                                return log_error_errno(r, "Failed to determine current directory: %m");
                }
        }

        if (!arg_machine) {
                if (arg_directory && path_equal(arg_directory, "/")) {
                        arg_machine = gethostname_malloc();
                        if (!arg_machine)
                                return log_oom();
                } else if (arg_image) {
                        char *e;

                        r = path_extract_filename(arg_image, &arg_machine);
                        if (r < 0)
                                return log_error_errno(r, "Failed to extract file name from '%s': %m", arg_image);

                        /* Truncate suffix if there is one */
                        e = endswith(arg_machine, ".raw");
                        if (e)
                                *e = 0;
                } else {
                        r = path_extract_filename(arg_directory, &arg_machine);
                        if (r < 0)
                                return log_error_errno(r, "Failed to extract file name from '%s': %m", arg_directory);
                }
                /* Add a random suffix when this is an ephemeral machine, so that we can run many
                 * instances at once without manually having to specify -M each time. */
                if (arg_ephemeral)
                        if (strextendf(&arg_machine, "-%016" PRIx64, random_u64()) < 0)
                                return log_oom();

                hostname_cleanup(arg_machine);
                if (!hostname_is_valid(arg_machine, /* flags= */ 0))
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Failed to determine machine name automatically, please use -M.");
        }

        return 0;
}

static int determine_kernel(void) {
        int r;

        if (!arg_linux && arg_directory) {
                /* A kernel is required for directory type images so attempt to find one under /boot and /efi.
                 * Reject a user --initrd= first: discovery would overwrite (and leak) it, and the
                 * --initrd=/--linux= consistency check in verify_arguments() is bypassed once discovery
                 * sets arg_linux. */
                if (!strv_isempty(arg_initrds))
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                               "--initrd= cannot be used with --directory= unless --linux= is also specified.");

                r = discover_boot_entry(arg_directory, &arg_linux, &arg_initrds);
                if (r < 0)
                        return log_error_errno(r, "Failed to locate UKI in directory type image, please specify one with --linux=.");

                log_debug("Discovered UKI image at %s", arg_linux);
        }

        if (!arg_linux) {
                if (arg_firmware_type == _FIRMWARE_INVALID)
                        arg_firmware_type = FIRMWARE_UEFI;
                return 0;
        }

        r = inspect_kernel(AT_FDCWD, arg_linux, &arg_linux_image_type);
        if (r < 0)
                return log_error_errno(r, "Failed to determine '%s' kernel image type: %m", arg_linux);

        if (arg_linux_image_type == KERNEL_IMAGE_TYPE_UNKNOWN) {
                if (arg_firmware_type == FIRMWARE_UEFI)
                        return log_error_errno(
                                        SYNTHETIC_ERRNO(EINVAL),
                                        "Kernel image '%s' is not a PE binary, --firmware=uefi (or a firmware path) is not supported.",
                                        arg_linux);
                if (arg_firmware_type == _FIRMWARE_INVALID)
                        arg_firmware_type = FIRMWARE_NONE;
        }

        if (arg_firmware_type == _FIRMWARE_INVALID)
                arg_firmware_type = FIRMWARE_UEFI;

        return 0;
}

static int verify_arguments(void) {
        if (arg_userns != 0) {
                /* In GUI mode QEMU needs access to the graphical session of the user, and for confidential
                 * computing to device nodes that it only opens by path. */
                const char *reason =
                        arg_console_mode == CONSOLE_GUI ? "--console=gui" :
                        arg_confidential_computing != COCO_NO ? "--coco=" : NULL;
                if (reason) {
                        if (arg_userns > 0)
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "--userns=yes cannot be combined with %s.", reason);

                        log_debug("Not using user namespaces, because of %s.", reason);
                        arg_userns = false;
                }
        }

        if (!strv_isempty(arg_initrds) && !arg_linux)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Option --initrd= cannot be used without --linux=.");

        if (arg_firmware_type != FIRMWARE_UEFI && arg_linux_image_type == KERNEL_IMAGE_TYPE_UKI)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "Booting a UKI requires --firmware=uefi.");

        if (arg_firmware_type == FIRMWARE_NONE && !arg_linux)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "--firmware=none requires --linux= to be specified.");

        if (disk_type_is_read_only(arg_image_disk_type)) {
                const char *disk_type = disk_type_to_string(arg_image_disk_type);

                if (arg_ephemeral)
                        log_warning("--ephemeral has no effect with read-only --image-disk-type=%s.", disk_type);
                if (arg_discard_disk)
                        log_warning("--discard-disk has no effect with read-only --image-disk-type=%s.", disk_type);
                if (arg_grow_image)
                        log_warning("--grow-image has no effect with read-only --image-disk-type=%s.", disk_type);
        }

        /* In ephemeral mode the size is picked when creating the qcow2 overlay, so the base image format
         * doesn't matter. */
        if (arg_grow_image && arg_image_format == IMAGE_FORMAT_QCOW2 && !arg_ephemeral)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "--grow-image is not supported for qcow2 images, use 'qemu-img resize FILE SIZE'.");

        if (arg_confidential_computing != COCO_NO) {
                if (arg_firmware_type == FIRMWARE_UEFI && !arg_firmware)
                        return log_coco_requires_firmware();

                /* Confidential computing firmware is stateless, there is no NVRAM to instantiate from a
                 * template or to persist. */
                if (arg_efi_nvram_template)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                               "--efi-nvram-template= cannot be used with --coco=, "
                                               "confidential computing firmware is stateless.");
                if (arg_efi_nvram_state_mode == STATE_PATH)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                               "An explicit --efi-nvram-state= path cannot be used with --coco=, "
                                               "confidential computing firmware is stateless. Use 'off' or 'auto'.");

                /* A TPM emulated by the host is under the host's control and adds no trust to a confidential
                 * VM: attestation rests on the launch measurement and the VM's measurement registers, and
                 * whatever the guest measures into or seals with such a TPM is open to the host. Hence only
                 * attach one if explicitly requested. */
                if (arg_tpm > 0)
                        log_warning("A TPM attached with --tpm=yes is under the host's control and can't be trusted by the confidential VM.");
                else
                        arg_tpm = false;
        }

        if (arg_confidential_computing == COCO_SEV_SNP) {
                if (native_architecture() != ARCHITECTURE_X86_64)
                        return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                               "--coco=sev-snp is only supported on x86_64.");
                if (arg_kvm == 0)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                               "--coco=sev-snp requires KVM, remove --kvm=no.");
                if (arg_firmware_type != FIRMWARE_UEFI)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                               "--coco=sev-snp can't be used with %s firmware",
                                               firmware_to_string(arg_firmware_type));
        }

        if (arg_confidential_computing == COCO_TDX) {
                if (native_architecture() != ARCHITECTURE_X86_64)
                        return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                               "--coco=tdx is only supported on x86_64.");
                if (arg_kvm == 0)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                               "--coco=tdx requires KVM, remove --kvm=no.");
                if (arg_firmware_type != FIRMWARE_UEFI)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                               "--coco=tdx can't be used with %s firmware",
                                               firmware_to_string(arg_firmware_type));
        }

        return 0;
}

static int run(int argc, char *argv[]) {
        int r, kvm_device_fd = -EBADF, vhost_device_fd = -EBADF;
        _cleanup_strv_free_ char **names = NULL;

        LIBBLKID_NOTE(recommended);
        LIBSELINUX_NOTE(recommended);

        log_setup();

        arg_runtime_scope = getuid() == 0 ? RUNTIME_SCOPE_SYSTEM : RUNTIME_SCOPE_USER;

        r = parse_environment();
        if (r < 0)
                return r;

        r = parse_argv(argc, argv);
        if (r <= 0)
                return r;

        if (arg_firmware_list)
                return list_firmware();

        if (arg_firmware_describe) {
                _cleanup_(ovmf_config_freep) OvmfConfig *ovmf_config = NULL;
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *json = NULL;

                r = discover_ovmf_config(&ovmf_config, &json);
                if (r < 0)
                        return r;

                r = sd_json_variant_dump(json, SD_JSON_FORMAT_PRETTY|SD_JSON_FORMAT_COLOR_AUTO, stdout, /* prefix= */ NULL);
                if (r < 0)
                        return log_error_errno(r, "Failed to output JSON: %m");

                return 0;
        }

        r = determine_names();
        if (r < 0)
                return r;

        r = determine_kernel();
        if (r < 0)
                return r;

        r = verify_arguments();
        if (r < 0)
                return r;

        if (!arg_quiet && arg_console_mode != CONSOLE_GUI) {
                _cleanup_free_ char *u = NULL;
                const char *vm_path = arg_image ?: arg_directory;
                (void) terminal_urlify_path(vm_path, vm_path, &u);

                log_info("%s %sSpawning VM %s on %s.%s",
                         glyph(GLYPH_LIGHT_SHADE), ansi_grey(), arg_machine, u ?: vm_path, ansi_normal());

                if (IN_SET(arg_console_mode, CONSOLE_INTERACTIVE, CONSOLE_BROKER, CONSOLE_BROKER_LOG) && ptyfwd_allow_hotkeys())
                        log_info("%s %sPress %sCtrl-]%s three times within 1s to kill VM.%s",
                                 glyph(GLYPH_LIGHT_SHADE), ansi_grey(), ansi_highlight(), ansi_grey(), ansi_normal());
                else if (arg_console_mode == CONSOLE_NATIVE)
                        log_info("%s %sPress %sCtrl-a x%s to kill VM.%s",
                                 glyph(GLYPH_LIGHT_SHADE), ansi_grey(), ansi_highlight(), ansi_grey(), ansi_normal());
        }

        int n = sd_listen_fds_with_names(/* unset_environment= */ true, &names);
        if (n < 0)
                return log_error_errno(n, "Failed to get passed file descriptors: %m");

        for (int i = 0; i < n; i++) {
                int fd = SD_LISTEN_FDS_START + i;
                if (streq(names[i], "kvm"))
                        kvm_device_fd = fd;
                else if (streq(names[i], "vhost-vsock"))
                        vhost_device_fd = fd;
                else {
                        log_notice("Couldn't recognize passed fd %d (%s), closing fd and ignoring...", fd, names[i]);
                        safe_close(fd);
                }
        }

        return run_virtual_machine(kvm_device_fd, vhost_device_fd);
}

DEFINE_MAIN_FUNCTION_WITH_POSITIVE_FAILURE(run);
