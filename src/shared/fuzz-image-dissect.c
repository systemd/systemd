/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Fuzz target for disk image dissection.
 *
 * dissect_image_file() is the entry point used by systemd-sysext, systemd-confext,
 * systemd-sysupdate, systemd-importctl, systemd-nspawn, systemd-machined and
 * systemd-mountfsd when inspecting image files an attacker may control
 * (downloaded or pushed images, composited mount stacks).
 *
 * The OSS-Fuzz fuzz build enables blkid support (tools/oss-fuzz.sh adds
 * -Dblkid=enabled, except for MSAN builds where the uninstrumented distro
 * libblkid would trip use-of-uninitialized-value reports): without it every
 * partition-table probe is compiled out or stubbed to -EOPNOTSUPP, and the
 * policy/verity/partition selection logic below is unreachable from any fuzz
 * target.
 *
 * Expected input: two selector bytes followed by raw disk image bytes (a GPT
 * with well-known type GUIDs, an MBR, or a naked file system image). The
 * selectors sweep the DissectImageFlags matrix and the image policy presets.
 */

#include <unistd.h>

#include "dissect-image.h"
#include "fd-util.h"
#include "fs-util.h"
#include "fuzz.h"
#include "image-policy.h"
#include "memfd-util.h"

/* Flag bits worth sweeping. Mount/fsck/growfs/discard flags are deliberately
 * excluded: they need loop devices and kernel privileges the fuzzer must not
 * depend on. GPT_ONLY and NO_PARTITION_TABLE are mutually exclusive (asserted
 * in dissect_image()), so that combination is masked out below. */
static const DissectImageFlags flag_table[] = {
        DISSECT_IMAGE_GPT_ONLY,
        DISSECT_IMAGE_GENERIC_ROOT,
        DISSECT_IMAGE_NO_PARTITION_TABLE,
        DISSECT_IMAGE_REQUIRE_ROOT,
        DISSECT_IMAGE_USR_NO_ROOT,
        DISSECT_IMAGE_RELAX_VAR_CHECK,
        DISSECT_IMAGE_VALIDATE_OS,
        DISSECT_IMAGE_VALIDATE_OS_EXT,
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
        if (outside_size_range(size, /* lower= */ 2, 16 * 1024 * 1024))
                return 0;

        fuzz_setup_logging();

        /* Byte 0: flag bits, byte 1: image policy selector, the rest: the image. */
        static const ImagePolicy *const policy_table[] = {
                /* 0 */ NULL,
                /* 1 */ &image_policy_sysext,
                /* 2 */ &image_policy_sysext_strict,
                /* 3 */ &image_policy_container,
                /* 4 */ &image_policy_service,
        };
        const ImagePolicy *policy = policy_table[data[1] % ELEMENTSOF(policy_table)];

        DissectImageFlags flags = 0;
        for (size_t i = 0; i < ELEMENTSOF(flag_table); i++)
                if (data[0] & (1u << i))
                        flags |= flag_table[i];
        if (FLAGS_SET(flags, DISSECT_IMAGE_GPT_ONLY | DISSECT_IMAGE_NO_PARTITION_TABLE))
                flags &= ~((DissectImageFlags) DISSECT_IMAGE_NO_PARTITION_TABLE);

        _cleanup_close_ int fd = memfd_new("fuzz-image-dissect");
        if (fd < 0)
                return 0;

        ssize_t w = write(fd, data + 2, size - 2);
        if (w < 0 || (size_t) w != size - 2)
                return 0;

        /* dissect_image_file() insists on a path and re-opens it; a memfd
         * reaches the parser through its /proc/self/fd link and is already
         * regular and unlinked. */
        char path[STRLEN("/proc/self/fd/") + DECIMAL_STR_MAX(int)];
        snprintf(path, sizeof(path), "/proc/self/fd/%i", fd);

        _cleanup_(verity_settings_done) VeritySettings verity = VERITY_SETTINGS_DEFAULT;

        _cleanup_(dissected_image_unrefp) DissectedImage *m = NULL;
        int r = dissect_image_file(path, &verity, /* mount_options= */ NULL, policy,
                                   /* filter= */ NULL, flags, &m);
        if (r < 0)
                return 0;

        /* Non-mounting follow-ups: guess the verity root hash from partition
         * labels, and read the verity signature partition (PKCS#7 verification
         * when OpenSSL support is compiled in). */
        (void) dissected_image_guess_verity_roothash(m, &verity);

        _cleanup_close_ int rfd = xopenat(AT_FDCWD, path, O_RDONLY|O_CLOEXEC);
        if (rfd >= 0)
                (void) dissected_image_load_verity_sig_partition(m, rfd, &verity);
        DO_NOT_OPTIMIZE(verity.designator);

        return 0;
}
