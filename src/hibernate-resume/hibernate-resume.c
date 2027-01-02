/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>

#include "sd-json.h"

#include "blockdev-util.h"
#include "build.h"
#include "device-util.h"
#include "devnum-util.h"
#include "dlopen-note.h"
#include "efi-loader.h"
#include "fd-util.h"
#include "fs-util.h"
#include "hibernate-resume-config.h"
#include "hibernate-util.h"
#include "initrd-util.h"
#include "log.h"
#include "main-func.h"
#include "parse-util.h"
#include "pcrextend-util.h"
#include "sleep-config.h"
#include "stat-util.h"
#include "static-destruct.h"
#include "strv.h"
#include "tpm2-pcr.h"
#include "tpm2-util.h"
#include "verbs.h"

static HibernateInfo arg_info = {};
static bool arg_clear = false;

STATIC_DESTRUCTOR_REGISTER(arg_info, hibernate_info_done);

COMMAND(
        "systemd-hibernate-resume\0",
        "Initiate resume from hibernation.",
        .argspec =
                "[DEVICE [OFFSET]]\0"
                "--clear\0",
        .man_page = "systemd-hibernate-resume(8)",
);

static int parse_argv(int argc, char *argv[], char ***ret_args) {
        assert(argc >= 0);
        assert(argv);
        assert(ret_args);

        OptionParser opts = { argc, argv };

        FOREACH_OPTION_OR_RETURN(c, &opts)
                switch (c) {

                OPTION_COMMON_HELP:
                        return command_print_help();

                OPTION_COMMON_VERSION:
                        return version();

                OPTION_LONG("clear", NULL,
                            "Clear hibernation storage information from EFI and exit"):
                        arg_clear = true;
                        break;

                OPTION_COMMON_INTROSPECT_CLI:
                        return introspect_cli(SD_JSON_FORMAT_OFF);
                }

        if (option_parser_get_n_args(&opts) > 0 && arg_clear)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "Extraneous arguments specified with --clear, refusing.");

        *ret_args = option_parser_get_args(&opts);
        return 1;
}

static int setup_hibernate_info_and_warn(void) {
        int r;

        r = acquire_hibernate_info(&arg_info);
        if (r == -ENODEV) {
                log_info_errno(r, "No resume device found, exiting.");
                return 0;
        }
        if (r < 0)
                return r;

        compare_hibernate_location_and_warn(&arg_info);

        return 1;
}

static int action_clear(void) {
        int r;

        assert(arg_clear);

        /* Let's insist that the system identifier is verified still. After all if things don't match,
         * the resume wouldn't get triggered in the first place. We should not erase the var if booted
         * from LiveCD/portable systems/... */
        r = get_efi_hibernate_location(/* ret= */ NULL);
        if (r <= 0)
                return r;

        r = clear_efi_hibernate_location_and_warn();
        if (r > 0)
                log_notice("Successfully cleared HibernateLocation EFI variable.");
        return r;
}

static int measure_hibernate_thaw(void) {
        int r;

        /* Measures a phase string into PCR 11 right before we ask the kernel to resume.
         *
         * This must happen before the resume, and cannot be left to the resumed system: the initrd is part
         * of our TCB, but the system we thaw is not. Resuming is one way to leave the initrd, just like the
         * regular transition to the host, for which "leave-initrd" is measured. Hence, just like there, we
         * need to destroy access to all resources that are protected via the phase logic (i.e. TPM policies
         * bound to "enter-initrd") while the initrd is still in control. */

        /* Same check as ConditionSecurity=measured-os in systemd-pcrphase-initrd.service, i.e. if this is
         * not set, then the other phases are not measured either. */
        if (efi_measured_os(LOG_DEBUG) <= 0) {
                log_debug("Not booted with measured OS, not measuring resume from hibernation.");
                return 0;
        }

        /* Same check as in "systemd-pcrextend --graceful", i.e. if there's no TPM, then "enter-initrd" has not
         * been measured either, and there's nothing to protect. This also covers the software TPM fallback,
         * where the TPM only becomes available after us. */
        if (!tpm2_is_mostly_supported()) {
                log_notice("No complete TPM2 support detected, not measuring resume from hibernation.");
                return 0;
        }

        /* Note that -ENOENT, i.e. that the measurement service is not around, is a failure: "enter-initrd"
         * might have been measured nonetheless, hence we must not resume without measuring. */
        r = pcrextend_pcr_now(TPM2_PCR_KERNEL_BOOT, "hibernate-thaw", /* secret= */ NULL, "phase");
        if (r == -EOPNOTSUPP) {
                /* "systemd-pcrextend --graceful" ignores this, too. */
                log_warning_errno(r, "TPM cannot be used for measurements, not measuring resume from hibernation: %m");
                return 0;
        }
        if (r < 0)
                return log_error_errno(r, "Failed to measure resume from hibernation, not resuming: %m");

        return 1;
}

static void invalidate_image(dev_t devno) {
        _cleanup_close_ int lock_fd = -EBADF, fd = -EBADF;
        int r;

        /* The kernel invalidates the image before it reads it, but it doesn't get that far if the measurement
         * failed, or if it cannot open or write to the device. If we'd leave the image in place and resume= is
         * used, we'd find it again after the reboot, and might reboot over and over again. */

        /* We are about to change the signature udev probes for, hence keep it away while we do so. */
        lock_fd = lock_whole_block_device(devno, O_WRONLY, LOCK_EX);
        if (lock_fd < 0)
                log_warning_errno(lock_fd, "Failed to lock device '%s', ignoring: %m", arg_info.device);

        fd = r = device_open_from_devnum(S_IFBLK, devno, O_RDWR|O_NONBLOCK|O_NOCTTY, /* ret_devname= */ NULL);
        if (r >= 0)
                r = hibernation_image_invalidate(fd, arg_info.offset);
        if (r < 0)
                log_warning_errno(r, "Failed to invalidate hibernation image on device '%s', ignoring: %m", arg_info.device);
        else if (r > 0)
                log_notice("Invalidated hibernation image on device '%s'.", arg_info.device);
}

static int resume_from_image(dev_t devno, bool explicit_device) {
        bool measured;
        int r;

        /* We know that there's an image. If we measure there's no way back to a regular boot: PCR 11 doesn't
         * match a regular boot anymore, and if the measurement failed we don't know what state the TPM is
         * in. Hence, any failure we return in that case makes our service fail, and it has
         * FailureAction=reboot-force set. */

        r = measure_hibernate_thaw();
        if (r < 0) {
                invalidate_image(devno);
                return r;
        }
        measured = r > 0;

        /* This does not return if the resume succeeds. The kernel does not report failures to resume as
         * write error, hence getting here at all means that it didn't work. */
        r = write_resume_config(devno, arg_info.offset, arg_info.device);
        if (r >= 0)
                r = log_error_errno(SYNTHETIC_ERRNO(EIO),
                                    "Failed to resume from hibernation image on device '%s' (" DEVNUM_FORMAT_STR ") offset %" PRIu64 ".",
                                    arg_info.device, DEVNUM_FORMAT_VAL(devno), arg_info.offset);

        if (!measured && !explicit_device) {
                log_notice("Nothing was measured, continuing boot process.");
                return 0;
        }

        if (measured)
                invalidate_image(devno);

        return r;
}

static int find_image(int log_level, dev_t *ret_devno) {
        _cleanup_close_ int fd = -EBADF;
        struct stat st;
        int r;

        assert(ret_devno);

        /* Returns > 0 if there's a hibernation image we can ask the kernel to resume from, and 0 if there's
         * none. The device number is returned in either case. */

        fd = xopenat(AT_FDCWD, arg_info.device, O_RDONLY|O_NONBLOCK|O_NOCTTY);
        if (fd < 0)
                return log_full_errno(log_level, fd, "Failed to open resume device '%s': %m", arg_info.device);

        if (fstat(fd, &st) < 0)
                return log_full_errno(log_level, errno, "Failed to stat resume device '%s': %m", arg_info.device);

        r = stat_verify_block(&st);
        if (r < 0)
                return log_full_errno(log_level, r, "Resume device '%s' is not a block device: %m", arg_info.device);

        r = hibernation_image_present(fd, arg_info.offset);
        if (r < 0)
                return log_full_errno(log_level, r, "Failed to check for hibernation image on device '%s' offset %" PRIu64 ": %m",
                                      arg_info.device, arg_info.offset);
        if (r > 0) {
                /* If hibernation is turned off (nohibernate, kernel lockdown, …) the kernel ignores the
                 * image, and doesn't invalidate it either. Check for this before we measure, otherwise we'd
                 * reboot for no reason. */
                r = sleep_state_supported(STRV_MAKE("disk"));
                if (r <= 0)
                        return log_full_errno(log_level, r < 0 ? r : SYNTHETIC_ERRNO(EOPNOTSUPP),
                                              "Found hibernation image on device '%s', but the kernel does not support hibernation: %m",
                                              arg_info.device);
        }

        *ret_devno = st.st_rdev;
        return r;
}

static int run(int argc, char *argv[]) {
        dev_t devno;
        int r;

        LIBTSS2_ESYS_NOTE(suggested);
        LIBTSS2_MU_NOTE(suggested);
        LIBTSS2_RC_NOTE(suggested);

        log_setup();

        char **args = NULL;
        r = parse_argv(argc, argv, &args);
        if (r <= 0)
                return r;

        size_t n_args = strv_length(args);

        if (n_args > 2)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "This program expects zero, one, or two arguments.");

        umask(0022);

        if (arg_clear)
                return action_clear();

        if (!in_initrd())
                return log_error_errno(SYNTHETIC_ERRNO(ENOTRECOVERABLE),
                                       "Not running in initrd, refusing to initiate resume from hibernation.");

        /* If our service fails the system is rebooted. That's what we want if there's an image that we cannot
         * resume from, but as long as we have not found one, runtime problems are not a reason to prevent the
         * system from booting up. Hence, only log about them, and exit cleanly. The service doesn't pass any
         * arguments, hence if a device is specified explicitly do report failures to the caller. */

        if (n_args == 0) {
                r = setup_hibernate_info_and_warn();
                if (r <= 0)
                        return 0;

                if (arg_info.efi)
                        (void) clear_efi_hibernate_location_and_warn();
        } else {
                arg_info.device = ASSERT_PTR(args[0]);

                if (n_args == 2) {
                        r = safe_atou64(args[1], &arg_info.offset);
                        if (r < 0)
                                return log_error_errno(r, "Failed to parse resume offset %s: %m", args[1]);
                }
        }

        r = find_image(n_args > 0 ? LOG_ERR : LOG_WARNING, &devno);
        if (r < 0) {
                if (n_args > 0)
                        return r;

                log_notice("Continuing boot process.");
                return 0;
        }
        if (r > 0)
                return resume_from_image(devno, /* explicit_device= */ n_args > 0);

        log_full(arg_info.efi ? LOG_WARNING : LOG_INFO,
                 "No hibernation image found on device '%s' (" DEVNUM_FORMAT_STR ") offset %" PRIu64 ", continuing boot process.",
                 arg_info.device, DEVNUM_FORMAT_VAL(devno), arg_info.offset);

        /* Telling the kernel about the device makes it look for an image on its own, and resume from it if it
         * finds one. If the device doesn't return the same data as for us this would be a resume we didn't
         * measure. Hence don't, if we'd have to measure. systemd-sleep configures the device before it
         * hibernates if that's not done yet. */
        if (efi_measured_os(LOG_DEBUG) > 0) {
                log_debug("Booted with measured OS, not configuring resume device in the kernel.");
                return 0;
        }

        /* There's nothing to resume from, but the kernel remembers the device, and that's where the system is
         * going to hibernate to later. */
        r = write_resume_config(devno, arg_info.offset, arg_info.device);
        return n_args > 0 ? r : 0;
}

DEFINE_MAIN_FUNCTION(run);
