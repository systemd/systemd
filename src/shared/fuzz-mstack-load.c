/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Fuzz target for the mountfsd mount-stack loader.
 *
 * mstack_load() parses composited-image "stack" directories: entries named
 * "root", "rw", "layer@<sortkey>", "bind@<path>", "robind@<path>", raw
 * images "foo.raw", and versioned picks "<name>.v"/"<name>.raw.v" whose
 * contents are resolved per architecture via path_pick(). Mount stacks are
 * handed to systemd-mountfsd by unprivileged clients through varlink, so
 * both the entry names and the directory layout are attacker-influenceable
 * input; the loader validates suffixes, sort-key uniqueness, duplicates and
 * unescapes bind paths (unit_name_path_unescape()).
 *
 * Only the load path is exercised: mstack_open_images()/mstack_make_mounts()
 * need loop devices and kernel privileges a fuzzer must not depend on.
 *
 * Expected input: newline-separated entry names (up to 8). Names ending in
 * ".raw" are created as regular files, everything else as directories;
 * names are sanitized for the fixture, but the raw names are what the
 * loader sees.
 */

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "alloc-util.h"
#include "fd-util.h"
#include "fs-util.h"
#include "fuzz.h"
#include "mstack.h"
#include "path-util.h"
#include "rm-rf.h"
#include "string-util.h"
#include "strv.h"
#include "tmpfile-util.h"

#define FUZZ_PAYLOAD_MAX (8u * 1024u)
#define FUZZ_NAME_MAX 96u
#define FUZZ_NAMES_MAX 8u

static bool fixture_name_sane(const char *name) {
        if (isempty(name) || strlen(name) > FUZZ_NAME_MAX)
                return false;
        if (path_is_absolute(name) || strstr(name, ".."))
                return false;
        return !streq(name, ".");
}

static int fixture_add(int dir_fd, const char *name) {
        if (endswith(name, ".raw")) {
                _cleanup_close_ int fd = xopenat_full(dir_fd, name, O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, /* xopen_flags= */ 0, 0644);
                if (fd < 0)
                        return fd;
                /* A minimal protective-MBR-only image; content is irrelevant
                 * for the load path, size matters for stat(). */
                static const uint8_t zeros[512] = {};
                ssize_t w = write(fd, zeros, sizeof(zeros));
                if (w < 0 || (size_t) w != sizeof(zeros))
                        return -EIO;
                return 0;
        }

        if (mkdirat(dir_fd, name, 0755) < 0)
                return -errno;

        return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
        if (outside_size_range(size, /* lower= */ 1, FUZZ_PAYLOAD_MAX))
                return 0;

        fuzz_setup_logging();

        _cleanup_free_ char *blob = strndup((const char *) data, size);
        if (!blob)
                return 0;
        _cleanup_strv_free_ char **names = strv_split(blob, "\n");
        if (!names)
                return 0;

        _cleanup_free_ char *dir = NULL;
        _cleanup_close_ int dir_fd = mkdtemp_open("/tmp/fuzz-mstack-load-XXXXXX", /* flags= */ 0, &dir);
        if (dir_fd < 0)
                return 0;

        size_t created = 0;
        STRV_FOREACH(n, names) {
                if (created >= FUZZ_NAMES_MAX)
                        break;
                if (!fixture_name_sane(*n))
                        continue;
                if (fixture_add(dir_fd, *n) >= 0)
                        created++;
        }

        _cleanup_(mstack_freep) MStack *mstack = NULL;
        int r = mstack_load(dir, dir_fd, &mstack);
        DO_NOT_OPTIMIZE(r);

        (void) rm_rf(dir, REMOVE_PHYSICAL|REMOVE_ROOT|REMOVE_MISSING_OK);
        return 0;
}
