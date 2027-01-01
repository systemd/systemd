/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <unistd.h>

#include "sd-device.h"

#include "alloc-util.h"
#include "device-util.h"
#include "devnum-util.h"
#include "dlopen-note.h"
#include "dropin.h"
#include "efivars.h"
#include "fileio.h"
#include "generator.h"
#include "initrd-util.h"
#include "log.h"
#include "module-util.h"
#include "parse-util.h"
#include "path-util.h"
#include "proc-cmdline.h"
#include "special.h"
#include "strv.h"
#include "swtpm-util.h"
#include "tpm2-util.h"
#include "udev-util.h"
#include "verbs.h"

COMMAND(
        "systemd-tpm2-generator\0",
        "Insert a TPM2 synchronization point in the boot process.",
        .argspec = GENERATOR_ARGSPEC,
        .man_page = "systemd-tpm2-generator(8)",
        .option_namespace = "common",
);

/* A small generator that enqueues tpm2.target as synchronization point if the TPM2 device hasn't shown up
 * yet, but the firmware reports it to exist. This is supposed to deal with systems where the TPM2 driver
 * support is built as kmod and must be loaded before it's ready to be used. By default, the tpm2.target is
 * enqueued if firmware says there is a TPM2 device, our userspace support for TPM2 is fully available but
 * the TPM2 device hasn't shown up in /dev/ yet. It is also enqueued if the TPM2 device is present but udev
 * hasn't processed it yet, since units ordered after tpm2.target may need its udev properties. */

static const char *arg_dest = NULL;
static int arg_tpm2_wait = -1; /* tri-state: negative → don't know */
static bool arg_tpm2_software_fallback = false;

static int parse_proc_cmdline_item(const char *key, const char *value, void *data) {
        int r;

        assert(key);

        if (proc_cmdline_key_streq(key, "systemd.tpm2_wait")) {
                r = value ? parse_boolean(value) : 1;
                if (r < 0)
                        log_warning_errno(r, "Failed to parse 'systemd.tpm2_wait=' kernel command line argument, ignoring: %s", value);
                else
                        arg_tpm2_wait = r;

        } else if (proc_cmdline_key_streq(key, "systemd.tpm2_software_fallback")) {
                r = value ? parse_boolean(value) : 1;
                if (r < 0)
                        log_warning_errno(r, "Failed to parse 'systemd.tpm2_software_fallback=' kernel command line argument, ignoring: %s", value);
                else
                        arg_tpm2_software_fallback = r;
        }

        return 0;
}

static bool tpm2_device_ready(void) {
        _cleanup_(sd_device_unrefp) sd_device *d = NULL;
        int r;

        /* Returns false if tpmrm0 exists but udev hasn't processed it yet. That's the case after switching
         * root, since initrd-udevadm-cleanup-db.service flushes the udev database, and with a built-in TPM2
         * driver, since generators run before udev's coldplug. tpm2.target waits for dev-tpmrm0.device,
         * hence check exactly that device, like PID 1 does when deciding whether it is plugged. Without
         * udev, nothing would ever process it, so consider the device ready then. */

        if (!udev_available()) {
                log_debug("udev is not available, assuming the TPM2 device is ready.");
                return true;
        }

        r = sd_device_new_from_subsystem_sysname(&d, "tpmrm", "tpmrm0");
        if (r < 0) {
                log_debug_errno(r, "Failed to acquire tpmrm0 device, assuming the device is ready, ignoring: %m");
                return true;
        }

        r = device_is_processed(d);
        if (r < 0) {
                log_device_debug_errno(d, r, "Failed to check whether udev has processed tpmrm0, assuming the device is ready, ignoring: %m");
                return true;
        }

        return r;
}

static int generate_tpm_target_symlink(Tpm2Support support, bool software_fallback_enabled) {
        int r;

        if (arg_tpm2_wait == 0) {
                log_debug("Not generating tpm2.target synchronization point, as this was explicitly turned off via kernel command line.");
                return 0;
        }

        if (arg_tpm2_wait < 0 && !software_fallback_enabled) {
                if (FLAGS_SET(support, TPM2_SUPPORT_DRIVER)) {
                        if (tpm2_device_ready()) {
                                log_debug("Not generating tpm2.target synchronization point, as TPM2 device is already present.");
                                return 0;
                        }

                        log_debug("TPM2 device is already present, but udev hasn't processed it yet, generating tpm2.target synchronization point.");
                } else if (!FLAGS_SET(support, TPM2_SUPPORT_FIRMWARE)) {
                        log_debug("Not generating tpm2.target synchronization point, as firmware reports no TPM2 present.");
                        return 0;
                }
        }

        r = generator_add_symlink(arg_dest, SPECIAL_SYSINIT_TARGET, "wants", SYSTEM_DATA_UNIT_DIR "/" SPECIAL_TPM2_TARGET);
        if (r < 0)
                return log_error_errno(r, "Failed to hook in tpm2.target: %m");

        return 0;
}

static int generate_initrd_ordering(bool software_fallback_enabled) {
        int r;

        /* systemd-sysext-initrd.service and systemd-confext-initrd.service might have to unlock LUKS
         * encrypted extension images via the TPM2, hence order them after tpm2.target and after the
         * "enter-initrd" PCR measurement. This cannot be done statically in the units: they run before
         * local-fs-pre.target, but the software TPM fallback only becomes available after the early ESP
         * mount, which is ordered after local-fs-pre.target, so with the fallback the ordering would be
         * a cycle. Hence add it here, and only if the fallback is not in use. */

        if (!in_initrd())
                return 0;

        if (software_fallback_enabled) {
                log_debug("Not ordering initrd extension image and hibernation resume units after tpm2.target, as the software TPM fallback is in use.");
                return 0;
        }

        FOREACH_STRING(u, "systemd-sysext-initrd.service", "systemd-confext-initrd.service") {
                r = write_drop_in(
                                arg_dest,
                                u,
                                50, "tpm2",
                                "# Automatically generated by systemd-tpm2-generator\n\n"
                                "[Unit]\n"
                                "After=tpm2.target systemd-pcrphase-initrd.service\n");
                if (r < 0)
                        return log_error_errno(r, "Failed to order %s after tpm2.target: %m", u);
        }

        /* systemd-hibernate-resume.service measures "hibernate-thaw" via systemd-pcrextend.socket right
         * before it resumes, which must happen after "enter-initrd" was measured. Similarly, the separators
         * must have been measured and the NvPCRs initialized, as nothing would do that anymore once the
         * hibernated system took over. These dependencies might look harmless enough to be placed in the
         * unit file, but with the software TPM fallback they'd result in this ordering cycle (where "→"
         * means "is ordered after"):
         *
         *     sysefi.mount → local-fs-pre.target → systemd-hibernate-resume.service → tpm2.target →
         *     systemd-tpm2-swtpm.service → sysefi.mount
         *
         * PID 1 would break the cycle by dropping one of the jobs, for example the ESP mount, i.e. where the
         * software TPM keeps its state. Listing only some of the dependencies doesn't help, since
         * the socket and the other services are ordered after tpm2.target themselves. And we cannot mount the
         * ESP before resuming either, since the hibernated system might still have it mounted, and we'd risk
         * corrupting it. Hence, with the fallback the resume has to take place before the TPM is available,
         * and is not measured. */
        r = write_drop_in(
                        arg_dest,
                        SPECIAL_HIBERNATE_RESUME_SERVICE,
                        50, "tpm2",
                        "# Automatically generated by systemd-tpm2-generator\n\n"
                        "[Unit]\n"
                        "After=tpm2.target systemd-pcrextend.socket systemd-pcrphase-initrd.service\n"
                        "After=systemd-pcrosseparator.service systemd-tpm2-setup-early.service systemd-pcrnvdone.service\n");
        if (r < 0)
                return log_error_errno(r, "Failed to order " SPECIAL_HIBERNATE_RESUME_SERVICE " after tpm2.target: %m");

        return 0;
}

static bool swtpm_proxy_device_exists(void) {
        int r;

        /* Checks whether the TPM device that exists is the vTPM proxy device systemd-tpm2-swtpm allocated
         * earlier (typically in the initrd) and keeps in its fdstore. That's always tpm0, and since vTPM
         * proxy devices have no parent device it is placed below /sys/devices/virtual/. To make sure it is
         * really ours, compare its device number with the one systemd-tpm2-swtpm recorded. */

        _cleanup_free_ char *recorded = NULL;
        r = read_one_line_file(SWTPM_DEVNO_PATH, &recorded);
        if (r < 0) {
                if (r != -ENOENT)
                        log_debug_errno(r, "Failed to read '%s', ignoring: %m", SWTPM_DEVNO_PATH);
                return false;
        }

        dev_t recorded_devnum;
        r = parse_devnum(recorded, &recorded_devnum);
        if (r < 0) {
                log_debug_errno(r, "Failed to parse device number '%s' in '%s', ignoring: %m", recorded, SWTPM_DEVNO_PATH);
                return false;
        }

        _cleanup_free_ char *actual = NULL;
        r = read_one_line_file("/sys/devices/virtual/tpm/tpm0/dev", &actual);
        if (r < 0) {
                if (r != -ENOENT)
                        log_debug_errno(r, "Failed to read device number of virtual tpm0, ignoring: %m");
                return false;
        }

        dev_t actual_devnum;
        r = parse_devnum(actual, &actual_devnum);
        if (r < 0) {
                log_debug_errno(r, "Failed to parse device number '%s' of virtual tpm0, ignoring: %m", actual);
                return false;
        }

        if (recorded_devnum != actual_devnum) {
                log_debug("Virtual tpm0 has device number " DEVNUM_FORMAT_STR ", but software TPM recorded " DEVNUM_FORMAT_STR ", not ours.",
                          DEVNUM_FORMAT_VAL(actual_devnum), DEVNUM_FORMAT_VAL(recorded_devnum));
                return false;
        }

        return true;
}

static int swtpm_fallback_possible(Tpm2Support support) {
        int r;

        /* Returns > 0 if the software TPM fallback is requested and can be used, 0 otherwise. */

        if (!arg_tpm2_software_fallback)
                return 0;

        if (FLAGS_SET(support, TPM2_SUPPORT_DRIVER) || FLAGS_SET(support, TPM2_SUPPORT_FIRMWARE)) {
                log_debug("Not generating software TPM units, as a TPM2 device is otherwise available.");
                return 0;
        }

        if (!is_efi_boot()) { /* We need the ESP to store the TPM state. */
                log_warning("TPM software fallback requested but not booted in EFI mode, not pulling in software TPM unit.");
                return 0;
        }

        r = find_executable("swtpm", /* ret_filename= */ NULL);
        if (r == -ENOENT) {
                log_warning_errno(r, "TPM software fallback requested but swtpm not available, not pulling in software TPM unit.");
                return 0;
        }
        if (r < 0)
                return log_error_errno(r, "Failed to determine if 'swtpm' is available: %m");

        /* Make sure the kernel module needed by the software TPM is available, so that we do not pull in
         * tpm2.target and then wait for a TPM2 device that can never appear. */
        r = module_is_loadable("tpm_vtpm_proxy");
        if (r == 0) {
                log_warning("TPM software fallback requested but the 'tpm_vtpm_proxy' kernel module is not available, not pulling in software TPM unit.");
                return 0;
        }
        if (r < 0)
                log_warning_errno(r, "Failed to determine whether the 'tpm_vtpm_proxy' kernel module is available, ignoring: %m");

        return 1;
}

static int generate_swtpm_symlink(Tpm2Support support, bool swtpm_device_exists) {
        int r;

        if (swtpm_device_exists)
                /* The software TPM's vTPM proxy device already exists (i.e. was allocated in the initrd and
                 * is pinned in the service's fdstore). Without swtpm running nothing serves it, and TPM
                 * clients would hang, hence pull the service in unconditionally, regardless of the kernel
                 * command line (rd.systemd.tpm2_software_fallback= is not seen on the host) and of the
                 * checks in swtpm_fallback_possible(). */
                log_debug("TPM2 device is the software TPM's vTPM proxy device, generating software TPM units.");
        else {
                r = swtpm_fallback_possible(support);
                if (r <= 0)
                        return r;
        }

        r = generator_add_symlink(arg_dest, SPECIAL_SYSINIT_TARGET, "wants", SYSTEM_DATA_UNIT_DIR "/systemd-tpm2-swtpm.service");
        if (r < 0)
                return log_error_errno(r, "Failed to hook in systemd-tpm2-swtpm.service: %m");

        if (in_initrd())
                /* Order + pull in the early ESP mount so that swtpm has a place to store its data. */
                r = write_drop_in(
                                arg_dest,
                                "systemd-tpm2-swtpm.service",
                                50, "esp",
                                "# Automatically generated by systemd-tpm2-generator\n\n"
                                "[Unit]\n"
                                "Wants=sysefi.mount\n"
                                "After=sysefi.mount\n");
        else
                /* Order (but not pull in) the regular ESP automount so that swtpm has a place to store its
                 * data. Note that it might be mounted to two different places depending on the existence of
                 * XBOOTLDR, hence order after both. We also order after the .mount units (not just the
                 * .automount units): ordering after the automount is enough for start-up, but only an
                 * ordering against the actual mount unit ensures swtpm is stopped (releasing the ESP) before
                 * the file system is unmounted on shutdown. This is a no-op at start-up, as the mount has no
                 * job of its own there (it is triggered on access via the automount). */
                r = write_drop_in(
                                arg_dest,
                                "systemd-tpm2-swtpm.service",
                                50, "esp",
                                "# Automatically generated by systemd-tpm2-generator\n\n"
                                "[Unit]\n"
                                "After=boot.automount efi.automount boot.mount efi.mount\n");
        if (r < 0)
                return log_error_errno(r, "Failed to hook ESP mount before systemd-tpm2-swtpm.service: %m");

        return 1; /* Tell caller we now created swtpm units */
}

static int generate_now(void) {
        int r;

        /* If the software TPM's vTPM proxy device already exists we must pull in the service serving it,
         * whatever else is configured. */
        bool swtpm_device_exists = swtpm_proxy_device_exists();

        /* Let's shortcut things before we check for TPM2 support if no one cares anyway */
        if (!swtpm_device_exists && arg_tpm2_wait == 0 && !arg_tpm2_software_fallback) {
                log_debug("Not generating tpm2.target synchronization point or activating software TPM, as turned off via kernel command line.");
                /* The boot phases are measured regardless of this, if there's a TPM, hence keep the order. */
                return generate_initrd_ordering(/* software_fallback_enabled= */ false);
        }

        /* We are supposed to sync on TPM or do a software fallback, let's first and unconditionally validate this makes sense at
         * all, i.e. if we have a suitable kernel+userspace.
         *
         * Note that the tpm subsystem might be built as a kernel module that has not been loaded yet, as generators run before
         * udev's coldplug processing. Hence, when the software TPM fallback is requested explicitly, do not require the
         * subsystem to be available: the generated units load the necessary kernel modules themselves. */
        Tpm2Support support = tpm2_support();
        if (!swtpm_device_exists &&
            (!FLAGS_SET(support, TPM2_SUPPORT_SYSTEM|TPM2_SUPPORT_LIBRARIES) ||
             (!arg_tpm2_software_fallback && !FLAGS_SET(support, TPM2_SUPPORT_SUBSYSTEM)))) {

                /* Raise log level if things were explicitly configured */
                log_full((arg_tpm2_wait > 0 ||
                          arg_tpm2_software_fallback) ? LOG_NOTICE : LOG_DEBUG,
                          "Not generating tpm2.target synchronization point or activating software TPM, as userspace support for TPM2 is not complete.");
                /* The TPM subsystem might still show up later, hence order things in any case. */
                return generate_initrd_ordering(/* software_fallback_enabled= */ false);
        }

        r = generate_swtpm_symlink(support, swtpm_device_exists);
        if (r < 0)
                return r;

        bool software_fallback_enabled = r > 0;

        r = generate_tpm_target_symlink(support, software_fallback_enabled);
        if (r < 0)
                return r;

        r = generate_initrd_ordering(software_fallback_enabled);
        if (r < 0)
                return r;

        return 0;
}

static int run(const char *dest, const char *dest_early, const char *dest_late) {
        int r;

        assert_se(arg_dest = dest);

        LIBKMOD_NOTE(suggested);
        LIBTSS2_ESYS_NOTE(suggested);
        LIBTSS2_MU_NOTE(suggested);
        LIBTSS2_RC_NOTE(suggested);

        r = proc_cmdline_parse(parse_proc_cmdline_item, /* userdata= */ NULL, PROC_CMDLINE_STRIP_RD_PREFIX);
        if (r < 0)
                log_warning_errno(r, "Failed to parse kernel command line, ignoring: %m");

        return generate_now();
}

DEFINE_MAIN_GENERATOR_FUNCTION(run);
