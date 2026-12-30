/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <sys/stat.h>

#include "sd-json.h"

#include "build.h"
#include "devnum-util.h"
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

        r = pcrextend_pcr_now(TPM2_PCR_KERNEL_BOOT, "hibernate-thaw", /* secret= */ NULL, "phase");
        if (IN_SET(r, -EOPNOTSUPP, -ENOENT)) {
                /* No usable TPM (yet, in case of the software TPM fallback, which only becomes available
                 * after us), or the measurement service is not included in the initrd. */
                log_warning_errno(r, "TPM measurements not available, not measuring resume from hibernation: %m");
                return 0;
        }
        if (r < 0)
                return log_error_errno(r, "Failed to measure resume from hibernation, not resuming: %m");

        return 1;
}

static int resume_from_image(dev_t devno) {
        int r;

        /* We know that there's an image. From here on there's no way back to a regular boot: once we
         * measured, PCR 11 doesn't match a regular boot anymore, and if the measurement failed we don't know
         * what state the TPM is in. Hence, any failure we return here makes our service fail, and it has
         * FailureAction=reboot-force set.
         *
         * If the kernel fails to load the image we won't find it again after the reboot, since the kernel
         * invalidates it first. If the measurement fails the image is left in place. */

        r = measure_hibernate_thaw();
        if (r < 0)
                return r;

        /* This does not return if the resume succeeds. The kernel does not report failures to resume as
         * write error, hence getting here at all means that it didn't work. */
        r = write_resume_config(devno, arg_info.offset, arg_info.device);
        if (r < 0)
                return r;

        return log_error_errno(SYNTHETIC_ERRNO(EIO),
                               "Failed to resume from hibernation image on device '%s' (" DEVNUM_FORMAT_STR ") offset %" PRIu64 ".",
                               arg_info.device, DEVNUM_FORMAT_VAL(devno), arg_info.offset);
}

static int run(int argc, char *argv[]) {
        _cleanup_close_ int fd = -EBADF;
        struct stat st;
        int r;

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
         * system from booting up. Hence, only log about them, and exit cleanly. */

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

        fd = xopenat(AT_FDCWD, arg_info.device, O_RDONLY|O_NONBLOCK|O_NOCTTY);
        if (fd < 0) {
                log_error_errno(fd, "Failed to open resume device '%s', continuing boot process: %m", arg_info.device);
                return 0;
        }

        if (fstat(fd, &st) < 0) {
                log_error_errno(errno, "Failed to stat resume device '%s', continuing boot process: %m", arg_info.device);
                return 0;
        }

        r = stat_verify_block(&st);
        if (r < 0) {
                log_error_errno(r, "Resume device '%s' is not a block device, continuing boot process: %m", arg_info.device);
                return 0;
        }

        r = hibernation_image_present(fd, arg_info.offset);
        if (r < 0) {
                log_error_errno(r, "Failed to check for hibernation image on device '%s' offset %" PRIu64 ", continuing boot process: %m",
                                arg_info.device, arg_info.offset);
                return 0;
        }

        fd = safe_close(fd);

        if (r > 0) {
                /* If hibernation is turned off (nohibernate, kernel lockdown, …) the kernel ignores the
                 * image, and doesn't invalidate it either. Check for this before we measure, otherwise we'd
                 * reboot over and over again. */
                r = sleep_state_supported(STRV_MAKE("disk"));
                if (r <= 0) {
                        log_full_errno(LOG_WARNING, r < 0 ? r : SYNTHETIC_ERRNO(EOPNOTSUPP),
                                       "Found hibernation image on device '%s', but the kernel does not support hibernation, continuing boot process: %m",
                                       arg_info.device);
                        return 0;
                }

                return resume_from_image(st.st_rdev);
        }

        log_full(arg_info.efi ? LOG_WARNING : LOG_INFO,
                 "No hibernation image found on device '%s' (" DEVNUM_FORMAT_STR ") offset %" PRIu64 ", continuing boot process.",
                 arg_info.device, DEVNUM_FORMAT_VAL(st.st_rdev), arg_info.offset);

        /* Tell the kernel about the device anyway. There's nothing to resume from, but it remembers the
         * device, and that's where the system is going to hibernate to later. */
        (void) write_resume_config(st.st_rdev, arg_info.offset, arg_info.device);
        return 0;
}

DEFINE_MAIN_FUNCTION(run);
