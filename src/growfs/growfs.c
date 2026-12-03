/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <sys/vfs.h>

#include "sd-json.h"

#include "alloc-util.h"
#include "blockdev-util.h"
#include "btrfs-util.h"
#include "build.h"
#include "cryptsetup-util.h"
#include "device-util.h"
#include "devnum-util.h"
#include "dissect-image.h"
#include "dlopen-note.h"
#include "fd-util.h"
#include "format-util.h"
#include "fs-util.h"
#include "log.h"
#include "main-func.h"
#include "mountpoint-util.h"
#include "resize-fs.h"
#include "string-util.h"
#include "verbs.h"

static const char *arg_target = NULL;
static bool arg_dry_run = false;

COMMAND(
        "systemd-growfs\0",
        "Grow filesystem or encrypted payload to device size.",
        .argspec = "MOUNTPOINT\0",
        .man_page = "systemd-growfs@.service(8)",
);

#if HAVE_LIBCRYPTSETUP
static int resize_crypt_luks_device(dev_t devno, const char *fstype, dev_t main_devno) {
        _cleanup_free_ char *devpath = NULL, *main_devpath = NULL;
        _cleanup_(crypt_freep) struct crypt_device *cd = NULL;
        _cleanup_close_ int main_devfd = -EBADF, devfd = -EBADF;
        struct crypt_active_device cad;
        uint64_t size, backing_size, data_offset, new_size;
        int r;

        r = dlopen_cryptsetup(LOG_WARNING);
        if (r < 0)
                return r;

        main_devfd = r = device_open_from_devnum(S_IFBLK, main_devno, O_RDONLY, &main_devpath);
        if (r < 0)
                return log_error_errno(r, "Failed to open main block device " DEVNUM_FORMAT_STR ": %m",
                                       DEVNUM_FORMAT_VAL(main_devno));

        r = blockdev_get_device_size(main_devfd, &size);
        if (r < 0)
                return log_error_errno(r, "Failed to query size of \"%s\" (before resize): %m",
                                       main_devpath);

        log_debug("%s is %"PRIu64" bytes", main_devpath, size);

        devfd = r = device_open_from_devnum(S_IFBLK, devno, O_RDONLY, &devpath);
        if (r < 0)
                return log_error_errno(r, "Failed to open block device " DEVNUM_FORMAT_STR ": %m",
                                       DEVNUM_FORMAT_VAL(devno));

        r = blockdev_get_device_size(devfd, &backing_size);
        if (r < 0)
                return log_error_errno(r, "Failed to query size of \"%s\": %m", devpath);
        devfd = safe_close(devfd);

        r = sym_crypt_init(&cd, devpath);
        if (r < 0)
                return log_error_errno(r, "crypt_init(\"%s\") failed: %m", devpath);

        cryptsetup_enable_logging(cd);

        r = sym_crypt_load(cd, CRYPT_LUKS, /* params= */ NULL);
        if (r < 0)
                return log_debug_errno(r, "Failed to load LUKS metadata for %s: %m", devpath);

        /* With a size of 0, crypt_resize() uses all of the backing device, and refuses if that isn't a
         * multiple of the encryption sector size. So round down ourselves. All sizes are in 512 byte
         * sectors here. */
        data_offset = sym_crypt_get_data_offset(cd);
        if (backing_size / 512 <= data_offset)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "%s is smaller than its LUKS data offset.", devpath);
        new_size = backing_size / 512 - data_offset;
        new_size -= new_size % (sym_crypt_get_sector_size(cd) / 512);

        /* Common case on most boots: avoid loading the volume key if there is nothing to grow. */
        if (size / 512 >= new_size) {
                log_debug("%s already has the maximum size for %s, not resizing it.", main_devpath, devpath);
                return 0;
        }

        if (arg_dry_run)
                return 0;

        r = sym_crypt_get_active_device(cd, main_devpath, &cad);
        if (r < 0)
                return log_error_errno(r, "Failed to query active LUKS device %s: %m", main_devpath);

        /* crypt_resize() fails with EPERM for a volume key that is in the kernel keyring, unless this
         * context put the key into the keyring itself. This needs an unlock, so get a token. */
        if (FLAGS_SET(cad.flags, CRYPT_ACTIVATE_KEYRING_KEY)) {
                r = sym_crypt_activate_by_token_pin(cd, /* name= */ NULL, /* type= */ NULL, CRYPT_ANY_TOKEN,
                                                    /* pin= */ NULL, /* pin_size= */ 0, /* usrptr= */ NULL,
                                                    CRYPT_ACTIVATE_KEYRING_KEY);
                if (r == -ENOENT)
                        return log_error_errno(r, "Failed to grow %s, its volume key is only in the kernel keyring and it has no usable LUKS2 token.",
                                               devpath);
                if (r < 0)
                        return log_error_errno(r, "Failed to grow %s, its volume key is only in the kernel keyring and no LUKS2 token unlocks it: %m",
                                               devpath);
        }

        r = sym_crypt_resize(cd, main_devpath, new_size);
        if (r < 0)
                return log_error_errno(r, "crypt_resize() of %s failed: %m", devpath);

        r = blockdev_get_device_size(main_devfd, &size);
        if (r < 0)
                log_warning_errno(r, "Failed to query size of \"%s\" (after resize): %m", devpath);
        else
                log_debug("%s is now %"PRIu64" bytes", main_devpath, size);

        return 1;
}
#endif

static int maybe_resize_underlying_device(
                int mountfd,
                const char *mountpath,
                dev_t main_devno) {

        _cleanup_free_ char *devpath = NULL, *fstype = NULL;
        dev_t devno;
        int r;

        assert(mountfd >= 0);
        assert(mountpath);

        r = get_block_device_harder_fd(mountfd, &devno);
        if (r < 0)
                return log_error_errno(r, "Failed to determine underlying block device of \"%s\": %m",
                                       mountpath);
        if (devno == 0)
                return log_error_errno(SYNTHETIC_ERRNO(ENODEV), "File system \"%s\" not backed by block device.", arg_target);

        log_debug("Underlying device " DEVNUM_FORMAT_STR ", main dev " DEVNUM_FORMAT_STR ", %s",
                  DEVNUM_FORMAT_VAL(devno),
                  DEVNUM_FORMAT_VAL(main_devno),
                  devno == main_devno ? "same" : "different");
        if (devno == main_devno)
                return 0;

        r = devname_from_devnum(S_IFBLK, devno, &devpath);
        if (r < 0)
                return log_error_errno(r, "Failed to get devpath for block device " DEVNUM_FORMAT_STR ": %m",
                                       DEVNUM_FORMAT_VAL(devno));

        r = probe_filesystem(devpath, &fstype);
        if (r == -EUCLEAN)
                return log_warning_errno(r, "Cannot reliably determine probe \"%s\", refusing to proceed.", devpath);
        if (r < 0)
                return log_warning_errno(r, "Failed to probe \"%s\": %m", devpath);

#if HAVE_LIBCRYPTSETUP
        if (streq_ptr(fstype, "crypto_LUKS"))
                return resize_crypt_luks_device(devno, fstype, main_devno);
#endif

        log_debug("Don't know how to resize %s of type %s, ignoring.", devpath, strnull(fstype));
        return 0;
}

static int parse_argv(int argc, char *argv[]) {
        assert(argc >= 0);
        assert(argv);

        OptionParser opts = { argc, argv };

        FOREACH_OPTION_OR_RETURN(c, &opts)
                switch (c) {

                OPTION_COMMON_HELP:
                        return command_print_help();

                OPTION_COMMON_VERSION:
                        return version();

                OPTION('n', "dry-run", NULL, "Just print what would be done"):
                        arg_dry_run = true;
                        break;

                OPTION_COMMON_INTROSPECT_CLI:
                        return introspect_cli(SD_JSON_FORMAT_OFF);
                }

        if (option_parser_get_n_args(&opts) != 1)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "%s expects exactly one argument (the mount point).",
                                       program_invocation_short_name);

        arg_target = option_parser_get_arg(&opts, 0);
        return 1;
}

static int run(int argc, char *argv[]) {
        _cleanup_close_ int mountfd = -EBADF, devfd = -EBADF;
        _cleanup_free_ char *devpath = NULL;
        uint64_t size, newsize;
        dev_t devno;
        int r;

        LIBBLKID_NOTE(recommended);
        LIBCRYPTSETUP_NOTE(recommended);

        log_setup();

        r = parse_argv(argc, argv);
        if (r <= 0)
                return r;

        r = path_is_mount_point(arg_target);
        if (r < 0)
                return log_error_errno(r, "Failed to check if \"%s\" is a mount point: %m", arg_target);
        if (r == 0)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "\"%s\" is not a mount point.", arg_target);

        mountfd = xopenat(AT_FDCWD, arg_target, O_RDONLY|O_DIRECTORY);
        if (mountfd < 0)
                return log_error_errno(mountfd, "Failed to open \"%s\": %m", arg_target);

        r = get_block_device_fd(mountfd, &devno);
        if (r == -EUCLEAN)
                return btrfs_log_dev_root(LOG_ERR, r, arg_target);
        if (r < 0)
                return log_error_errno(r, "Failed to determine block device of \"%s\": %m", arg_target);
        if (devno == 0)
                return log_error_errno(SYNTHETIC_ERRNO(ENODEV), "File system \"%s\" not backed by block device.", arg_target);

        r = maybe_resize_underlying_device(mountfd, arg_target, devno);
        if (r < 0)
                log_warning_errno(r, "Unable to resize underlying device of \"%s\", proceeding anyway: %m", arg_target);

        devfd = r = device_open_from_devnum(S_IFBLK, devno, O_RDONLY, &devpath);
        if (r < 0)
                return log_error_errno(r, "Failed to open block device " DEVNUM_FORMAT_STR ": %m",
                                       DEVNUM_FORMAT_VAL(devno));

        r = blockdev_get_device_size(devfd, &size);
        if (r < 0)
                return log_error_errno(r, "Failed to query size of \"%s\": %m", devpath);

        log_debug("Resizing \"%s\" to %"PRIu64" bytes...", arg_target, size);

        if (arg_dry_run)
                return 0;

        r = resize_fs(mountfd, size, &newsize);
        if (r < 0)
                return log_error_errno(r, "Failed to resize \"%s\" to %"PRIu64" bytes: %m",
                                       arg_target, size);
        if (newsize == size)
                log_info("Successfully resized \"%s\" to %s bytes.",
                         arg_target,
                         FORMAT_BYTES(newsize));
        else
                log_info("Successfully resized \"%s\" to %s bytes (%"PRIu64" bytes lost due to blocksize).",
                         arg_target,
                         FORMAT_BYTES(newsize),
                         size - newsize);
        return 0;
}

DEFINE_MAIN_FUNCTION(run);
