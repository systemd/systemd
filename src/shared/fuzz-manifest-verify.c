/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Fuzz target for file manifest verification.
 *
 * manifest_verify() parses and checks file manifests in the "list",
 * "sha256sums" and "UAPI.16" formats against a directory tree — the code
 * path used by systemd-sysext, systemd-confext, systemd-sysupdate,
 * systemd-mountfsd and updatectl when consuming manifests shipped inside
 * images or directory trees whose contents an attacker may influence. The
 * manifest bytes are the untrusted input here; the fixture tree only
 * provides stable lookup targets so the verification/mismatch logic runs
 * against real inodes.
 *
 * (mtree manifests are generation-only upstream: verification returns
 * -EOPNOTSUPP, hence that format is not in the matrix.)
 *
 * Expected input: two selector bytes followed by the manifest itself:
 *   byte 0: format (0=list, 1=sha256sums, 2=UAPI.16)
 *   byte 1: field-mask tweaks (bit 0: drop the hash field, bit 1: add
 *           mtime, bit 2: add user xattrs, bit 3: add user/group names)
 */

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "alloc-util.h"
#include "fd-util.h"
#include "fs-util.h"
#include "fuzz.h"
#include "manifest-util.h"
#include "path-util.h"
#include "rm-rf.h"
#include "string-util.h"
#include "tmpfile-util.h"

/* Cap manifest size so a huge input cannot dominate run time; the parsers
 * stream line-by-line or record-by-record, so this bounds per-iteration work. */
#define FUZZ_MANIFEST_MAX (4u * 1024u * 1024u)

static int fixture_write(int dir_fd, const char *path, const void *buf, size_t n) {
        _cleanup_close_ int fd = openat(dir_fd, path, O_WRONLY|O_CREAT|O_CLOEXEC|O_EXCL, 0644);
        if (fd < 0)
                return fd;

        ssize_t w = write(fd, buf, n);
        if (w < 0 || (size_t) w != n)
                return -EIO;

        return 0;
}

static int fixture_setup(int dir_fd) {
        int r;

        r = fixture_write(dir_fd, "foo", "fuzz\n", 5);
        if (r < 0)
                return r;

        r = mkdirat(dir_fd, "bar", 0755);
        if (r < 0 && r != -EEXIST)
                return r;

        r = fixture_write(dir_fd, "bar/baz", "data", 4);
        if (r < 0)
                return r;

        (void) mkdirat(dir_fd, "dir", 0755);
        (void) symlinkat("foo", dir_fd, "qux");

        return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
        if (outside_size_range(size, /* lower= */ 2, FUZZ_MANIFEST_MAX))
                return 0;

        fuzz_setup_logging();

        ManifestFormat format;
        switch (data[0] % 3) {
        case 0:
                format = MANIFEST_FORMAT_LIST;
                break;
        case 1:
                format = MANIFEST_FORMAT_SHA256SUMS;
                break;
        default:
                format = MANIFEST_FORMAT_UAPI16;
                break;
        }

        ManifestField fields = _MANIFEST_FIELD_DEFAULT;
        if (data[1] & 1)
                fields &= ~MANIFEST_FIELD_HASH;
        if (data[1] & 2)
                fields |= MANIFEST_FIELD_MTIME;
        if (data[1] & 4)
                fields |= MANIFEST_FIELD_USER_XATTR;
        if (data[1] & 8)
                fields |= MANIFEST_FIELD_USER_NAME | MANIFEST_FIELD_GROUP_NAME;

        ManifestContext c = MANIFEST_CONTEXT_NULL;
        c.format = format;
        c.fields = fields;

        _cleanup_free_ char *tmp = NULL;
        _cleanup_close_ int dir_fd = mkdtemp_open("/tmp/fuzz-manifest-verify-XXXXXX", /* flags= */ 0, &tmp);
        if (dir_fd < 0)
                return 0;

        int r = fixture_setup(dir_fd);
        if (r >= 0) {
                _cleanup_fclose_ FILE *f = data_to_file(data + 2, size - 2);
                if (f) {
                        /* Mismatches (unknown names, wrong hashes, escapes) are
                         * expected findings of the verification logic itself and
                         * are reported through the context, not crashes. */
                        (void) manifest_verify(&c, dir_fd, f);
                }
        }

        manifest_context_done(&c);
        (void) rm_rf(tmp, REMOVE_PHYSICAL|REMOVE_ROOT|REMOVE_MISSING_OK);
        return 0;
}
