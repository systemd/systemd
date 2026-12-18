/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <unistd.h>

#include "sd-hwdb.h"

#include "alloc-util.h"
#include "confidential-virt.h"
#include "dropin.h"
#include "fileio.h"
#include "generator.h"
#include "imds-util.h"
#include "initrd-util.h"
#include "log.h"
#include "parse-util.h"
#include "path-util.h"
#include "proc-cmdline.h"
#include "special.h"
#include "string-util.h"
#include "verbs.h"
#include "virt.h"

COMMAND(
        "systemd-imds-generator\0",
        "Enable IMDS support in supporting environments.",
        .argspec = GENERATOR_ARGSPEC,
        .man_page = "systemd-imds-generator(8)",
        .option_namespace = "common",
);

static int arg_enabled = -1;  /* Whether we shall offer local IMDS APIs */
static int arg_import = -1;   /* Whether we shall import IMDS credentials, SSH keys, … into the local system */
static ImdsNetworkMode arg_network_mode = IMDS_NETWORK_DEFAULT;
static bool arg_network_mode_explicit = false;

static int parse_proc_cmdline_item(const char *key, const char *value, void *data) {
        int r;

        assert(key);

        if (proc_cmdline_key_streq(key, "systemd.imds")) {
                if (proc_cmdline_value_missing(key, value))
                        return 0;

                r = parse_tristate_full(value, "auto", &arg_enabled);
                if (r < 0)
                        log_warning_errno(r, "Failed to parse systemd.imds= value, ignoring: %m");

        } else if (proc_cmdline_key_streq(key, "systemd.imds.import")) {
                if (proc_cmdline_value_missing(key, value))
                        return 0;

                r = parse_boolean(value);
                if (r < 0)
                        log_warning_errno(r, "Failed to parse systemd.imds.import= value, ignoring: %m");
                else
                        arg_import = r;
        } else if (proc_cmdline_key_streq(key, "systemd.imds.network")) {
                if (proc_cmdline_value_missing(key, value))
                        return 0;

                ImdsNetworkMode m = imds_network_mode_from_string(value);
                if (m < 0)
                        log_warning_errno(m, "Failed to parse systemd.imds.network= value, ignoring: %m");
                else {
                        arg_network_mode = m;
                        arg_network_mode_explicit = true;
                }
        }

        return 0;
}

static int smbios_get_modalias(char **ret) {
        int r;

        assert(ret);

        _cleanup_free_ char *modalias = NULL;
        r = read_full_virtual_file("/sys/devices/virtual/dmi/id/modalias", &modalias, /* ret_size= */ NULL);
        if (r < 0)
                return r;

        truncate_nl(modalias);

        /* To detect Azure we need to check the chassis asset tag. Unfortunately the kernel does not include
         * it in the modalias string right now. Let's hence append it manually. This matches similar logic in
         * rules.d/60-dmi-id.rules. */
        _cleanup_free_ char *cat = NULL;
        r = read_virtual_file("/sys/devices/virtual/dmi/id/chassis_asset_tag", SIZE_MAX, &cat, /* ret_size= */ NULL);
        if (r < 0)
                log_debug_errno(r, "Failed to read chassis asset tag, ignoring: %m");
        else {
                truncate_nl(cat);

                if (!isempty(cat) && !string_has_cc(cat, /* ok= */ NULL) && !strextend(&modalias, "cat", cat, ":"))
                        return -ENOMEM;
        }

        log_debug("Constructed SMBIOS modalias string: %s", modalias);
        *ret = TAKE_PTR(modalias);
        return 0;
}

static int smbios_query(void) {
        int r;

        /* Let's check whether the DMI device's hwdb data suggests IMDS support is available. Note, we cannot
         * ask udev for this, as we typically run long before udev. Hence we'll do the hwdb lookup via
         * sd-hwdb directly. */

        _cleanup_free_ char *modalias = NULL;
        r = smbios_get_modalias(&modalias);
        if (r == -ENOENT) {
                log_debug_errno(r, "No DMI device found, assuming IMDS is not available.");
                return false;
        }
        if (r < 0)
                return log_error_errno(r, "Failed to read DMI modalias: %m");

        _cleanup_(sd_hwdb_unrefp) sd_hwdb *hwdb = NULL;
        r = sd_hwdb_new(&hwdb);
        if (r < 0)
                return log_error_errno(r, "Failed to open hwdb: %m");

        r = sd_hwdb_seek(hwdb, modalias);
        if (r < 0)
                return log_error_errno(r, "Failed to seek in hwdb for '%s': %m", modalias);

        for (;;) {
                const char *key, *value;
                r = sd_hwdb_enumerate(hwdb, &key, &value);
                if (r < 0)
                        return log_error_errno(r, "Failed to enumerate hwdb entry for '%s': %m", modalias);
                if (r == 0)
                        break;

                if (streq(key, "IMDS_VENDOR"))
                        return true;
        }

        log_debug("IMDS_VENDOR= property for DMI device not set, assuming IMDS is not available.");
        return false;
}

static int imds_autodetect(void) {
        int r;

        Virtualization v = detect_container();
        if (v < 0)
                return log_error_errno(v, "Container detection failed: %m");
        if (v > 0) {
                log_debug("Running in a container, disabling IMDS logic.");
                return false;
        }

        r = smbios_query();
        if (r <= 0)
                return r;

        /* IMDS data is provided by the cloud provider's infrastructure, i.e. the host, which is not trusted
         * in confidential computing environments. Hence do not enable IMDS automatically there. It may still
         * be enabled explicitly via systemd.imds=1. */
        ConfidentialVirtualization cv = detect_confidential_virtualization();
        if (cv < 0) {
                log_warning_errno(cv, "Failed to detect confidential virtualization, disabling IMDS logic: %m");
                return false;
        }
        if (cv > 0) {
                log_notice("Running in a confidential virtualization environment (%s), disabling IMDS logic. Use systemd.imds=1 to enable it explicitly.",
                           confidential_virtualization_to_string(cv));
                return false;
        }

        return true;
}

static int add_dmi_id_dependency(const char *dest, const char *unit) {
        int r;

        /* Order the IMDS service after the SMBIOS device, so that it has all properties properly
         * initialized. If IMDS is enabled explicitly, or we only set up the networking because
         * systemd.imds.network= is specified explicitly, we did not check the SMBIOS device. Do not wait
         * for it if it does not exist, the job would only time out. */

        if (access("/sys/devices/virtual/dmi/id", F_OK) < 0) {
                if (errno != ENOENT)
                        log_debug_errno(errno, "Failed to check if DMI device exists, assuming it does not: %m");

                return 0;
        }

        r = write_drop_in(
                        dest,
                        unit,
                        50, "dmi-id",
                        "# Automatically generated by systemd-imds-generator\n\n"
                        "[Unit]\n"
                        "Wants=sys-devices-virtual-dmi-id.device\n"
                        "After=sys-devices-virtual-dmi-id.device\n");
        if (r < 0)
                return log_error_errno(r, "Failed to hook DMI id device before %s: %m", unit);

        return 0;
}

static int add_early_network(const char *dest) {
        int r;

        r = generator_add_symlink(dest, SPECIAL_SYSINIT_TARGET, "wants", SYSTEM_DATA_UNIT_DIR "/systemd-imds-early-network.service");
        if (r < 0)
                return log_error_errno(r, "Failed to hook in systemd-imds-early-network.service: %m");

        return add_dmi_id_dependency(dest, "systemd-imds-early-network.service");
}

static int run(const char *dest, const char *dest_early, const char *dest_late) {
        int r;

        r = proc_cmdline_parse(parse_proc_cmdline_item, /* userdata= */ NULL, PROC_CMDLINE_STRIP_RD_PREFIX);
        if (r < 0)
                log_warning_errno(r, "Failed to parse kernel command line, ignoring: %m");

        if (arg_enabled < 0) {
                r = imds_autodetect();
                if (r < 0)
                        return r;

                arg_enabled = r > 0;
        }

        assert(arg_enabled >= 0);
        if (!arg_enabled) {
                /* If systemd.imds.network= is specified explicitly, honour it even if IMDS is otherwise
                 * turned off, so that e.g. systemd.imds.network=locked blocks direct IMDS access by
                 * unprivileged processes also in confidential computing environments. Note that only
                 * explicit configuration on the kernel command line counts here, not the build-time
                 * default (-Dimds-network=): the automatic logic shall never do any IMDS setup in
                 * confidential computing environments. */
                if (arg_network_mode_explicit && arg_network_mode != IMDS_NETWORK_OFF) {
                        log_info("IMDS not enabled, but systemd.imds.network= specified explicitly, pulling in IMDS networking unit only.");
                        return add_early_network(dest_early);
                }

                log_debug("IMDS not enabled, skipping generator.");
                return 0;
        }

        log_info("IMDS support enabled, pulling in IMDS units.");

        /* Enable IMDS early networking, so that we can actually reach the IMDS server. */
        if (arg_network_mode != IMDS_NETWORK_OFF) {
                r = add_early_network(dest_early);
                if (r < 0)
                        return r;
        }

        /* Enable the IMDS service socket */
        r = generator_add_symlink(dest_early, SPECIAL_SOCKETS_TARGET, "wants", SYSTEM_DATA_UNIT_DIR "/systemd-imdsd.socket");
        if (r < 0)
                return log_error_errno(r, "Failed to hook in systemd-imdsd.socket: %m");

        r = add_dmi_id_dependency(dest_early, "systemd-imdsd@.service");
        if (r < 0)
                return r;

        if (arg_import < 0)
                arg_import = in_initrd();
        if (arg_import > 0) {
                /* Enable the import of IMDS data. The initrd has its own unit, which doesn't wait for
                 * network-online.target. */
                const char *unit = in_initrd() ? "systemd-imds-import-initrd.service" : "systemd-imds-import.service";
                _cleanup_free_ char *path = path_join(SYSTEM_DATA_UNIT_DIR, unit);
                if (!path)
                        return log_oom();

                r = generator_add_symlink(dest_early, SPECIAL_SYSINIT_TARGET, "wants", path);
                if (r < 0)
                        return log_error_errno(r, "Failed to hook in %s: %m", unit);
        }

        /* Enable IMDS metrics in case IMDS is supported */
        r = generator_add_symlink(dest_early, SPECIAL_SOCKETS_TARGET, "wants", SYSTEM_DATA_UNIT_DIR "/systemd-imds-metrics.socket");
        if (r < 0)
                return log_error_errno(r, "Failed to hook in systemd-imds-metrics.socket: %m");

        return 0;
}

DEFINE_MAIN_GENERATOR_FUNCTION(run);
