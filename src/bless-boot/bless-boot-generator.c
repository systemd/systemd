/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <unistd.h>

#include "efivars.h"
#include "generator.h"
#include "initrd-util.h"
#include "log.h"
#include "special.h"
#include "verbs.h"
#include "virt.h"

COMMAND(
        "systemd-bless-boot-generator\0",
        "Pull in systemd-bless-boot.service when boot counting is in effect.",
        .argspec = GENERATOR_ARGSPEC,
        .man_page = "systemd-bless-boot-generator(8)",
        .option_namespace = "common",
);

/* This generator pulls systemd-bless-boot.service into the initial transaction if the "LoaderBootCountPath"
 * EFI variable is set, i.e. the system boots up with boot counting in effect, which means we should mark the
 * boot as "good" if we manage to boot up far enough. */

static int run(const char *dest, const char *dest_early, const char *dest_late) {
        assert(dest_early);

        if (in_initrd()) {
                log_debug("Skipping generator, running in the initrd.");
                return 0;
        }

        if (detect_container() > 0) {
                log_debug("Skipping generator, running in a container.");
                return 0;
        }

        if (generator_soft_rebooted()) {
                log_debug("Skipping generator, current system is entered via soft-reboot.");
                return 0;
        }

        if (!is_efi_boot()) {
                log_debug("Skipping generator, not an EFI boot.");
                return 0;
        }

        const char *p = EFIVAR_PATH(EFI_LOADER_VARIABLE_STR("LoaderBootCountPath"));
        if (access(p, F_OK) < 0) {
                if (errno == ENOENT) {
                        log_debug_errno(errno, "Skipping generator, not booted with boot counting in effect.");
                        return 0;
                }

                return log_error_errno(errno, "Failed to check if LoaderBootCountPath EFI variable exists: %m");
        }

        /* We pull this in from basic.target so that it ends up in all "regular" boot ups, but not in
         * rescue.target or even emergency.target. */
        return generator_add_symlink(dest_early, SPECIAL_BASIC_TARGET, "wants", "systemd-bless-boot.service");
}

DEFINE_MAIN_GENERATOR_FUNCTION(run);
