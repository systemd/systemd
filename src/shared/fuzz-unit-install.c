/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Fuzz target for unit file install machinery.
 *
 * unit_file_enable()/disable()/reenable()/preset()/mask()/unmask()/link()/
 * revert() implement the systemctl enable/mask/preset family: symlink
 * farming into the search path, alias chain walking, [Install] section
 * handling and preset file application, all inside a root_dir. Unit files
 * and preset files are attacker-influenceable inputs (they arrive inside
 * packages, images and extension trees), and the install logic itself is
 * path- and symlink-heavy.
 *
 * Everything operates on a fresh fixture root per iteration:
 *   usr/lib/systemd/system/fuzz.service   (the fuzzed unit content)
 *   <first fuzzed name, path-sanitized>   (same content, when sane)
 *   etc/systemd/system-preset/90-fuzz.preset (the fuzzed preset content)
 * so enable/disable actually find units to link, and presets have a file
 * to apply.
 *
 * Expected input: three selector bytes and three NUL-separated segments:
 *   byte 0: operation (0=enable 1=disable 2=reenable 3=preset-full
 *           4=preset-disable-only 5=mask 6=unmask 7=link 8=revert)
 *   byte 1: UnitFileFlags bits (RUNTIME FORCE DRY_RUN VENDOR PORTABLE
 *           IGNORE_AUXILIARY_FAILURE)
 *   byte 2: unused
 *   segment 1: unit names, one per line
 *   segment 2: unit file content (written as fuzz.service and name[0])
 *   segment 3: preset file content
 */

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "alloc-util.h"
#include "fd-util.h"
#include "fs-util.h"
#include "fuzz.h"
#include "install.h"
#include "path-util.h"
#include "rm-rf.h"
#include "string-util.h"
#include "strv.h"
#include "tmpfile-util.h"

#define FUZZ_PAYLOAD_MAX (256u * 1024u)
#define FUZZ_UNIT_MAX (64u * 1024u)
#define FUZZ_NAME_MAX 256u

static int fixture_write(int dir_fd, const char *path, const void *buf, size_t n) {
        _cleanup_close_ int fd = xopenat_full(dir_fd, path, O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, /* xopen_flags= */ 0, 0644);
        if (fd < 0)
                return fd;

        ssize_t w = write(fd, buf, n);
        if (w < 0 || (size_t) w != n)
                return -EIO;

        return 0;
}

/* Create the parent directories of "path" below dir_fd, refusing escapes:
 * each component must be a sane name, and at most two levels are created. */
static int fixture_mkdir_parents(int dir_fd, const char *path) {
        _cleanup_free_ char *parent = NULL;
        int r;

        parent = strjoin(path, "/");
        if (!parent)
                return -ENOMEM;

        char *slash = strrchr(parent, '/');
        *slash = 0;
        if (isempty(parent))
                return 0;

        size_t depth = 0;
        for (const char *p = parent;; ) {
                const char *q = strchr(p, '/');
                size_t l = q ? (size_t) (q - p) : strlen(p);

                if (l == 0 || l > FUZZ_NAME_MAX || (l == 1 && *p == '.') || (l == 2 && p[0] == '.' && p[1] == '.') || memchr(p, '/', l))
                        return -EINVAL;
                if (++depth > 2)
                        return -EINVAL;

                _cleanup_free_ char *prefix = strndup(p, l);
                if (!prefix)
                        return -ENOMEM;

                r = mkdirat(dir_fd, prefix, 0755);
                if (r < 0 && errno != EEXIST)
                        return -errno;

                if (!q)
                        break;
                p = q + 1;
        }

        return 0;
}


/* Only write the unit file under a fuzzed name when the path stays inside
 * the fixture (the raw name is still handed to the install machinery). */
static bool fixture_name_sane(const char *name) {
        if (isempty(name) || strlen(name) > FUZZ_NAME_MAX)
                return false;
        if (path_is_absolute(name) || strstr(name, ".."))
                return false;
        return !streq(name, ".");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
        if (outside_size_range(size, /* lower= */ 3, FUZZ_PAYLOAD_MAX))
                return 0;

        fuzz_setup_logging();

        unsigned op = data[0] % 9;

        UnitFileFlags flags = 0;
        if (data[1] & 1)
                flags |= UNIT_FILE_RUNTIME;
        if (data[1] & 2)
                flags |= UNIT_FILE_FORCE;
        if (data[1] & 4)
                flags |= UNIT_FILE_DRY_RUN;
        if (data[1] & 8)
                flags |= UNIT_FILE_VENDOR;
        if (data[1] & 16)
                flags |= UNIT_FILE_PORTABLE;
        if (data[1] & 32)
                flags |= UNIT_FILE_IGNORE_AUXILIARY_FAILURE;

        /* Segment 1: names (newline separated), segment 2: unit content,
         * segment 3: preset content. */
        const uint8_t *body = data + 3;
        size_t body_size = size - 3;
        const uint8_t *nul = memchr(body, 0, body_size);
        size_t names_size = nul ? (size_t) (nul - body) : body_size;

        _cleanup_free_ char *names_blob = strndup((const char *) body, names_size);
        if (!names_blob)
                return 0;
        _cleanup_strv_free_ char **names = strv_split(names_blob, "\n");

        size_t rest_off = nul ? (size_t) (nul - body) + 1 : body_size;
        const uint8_t *rest = body + rest_off;
        size_t rest_size = body_size - rest_off;
        const uint8_t *nul2 = memchr(rest, 0, rest_size);
        size_t unit_size = nul2 ? (size_t) (nul2 - rest) : rest_size;
        if (unit_size > FUZZ_UNIT_MAX)
                return 0;
        const uint8_t *preset = nul2 ? rest + unit_size + 1 : NULL;
        size_t preset_size = nul2 ? rest_size - unit_size - 1 : 0;

        static const char default_unit[] = "[Install]\nWantedBy=multi-user.target\n";
        const void *unit_data = unit_size > 0 ? (const void *) rest : (const void *) default_unit;
        size_t unit_len = unit_size > 0 ? unit_size : sizeof(default_unit) - 1;

        _cleanup_free_ char *root = NULL;
        _cleanup_close_ int root_fd = mkdtemp_open("/tmp/fuzz-unit-install-XXXXXX", /* flags= */ 0, &root);
        if (root_fd < 0)
                return 0;

        const char *dirs[] = {
                "etc/systemd/system",
                "etc/systemd/system-preset",
                "usr/lib/systemd/system",
                "run/systemd/system",
        };
        FOREACH_ARRAY(d, dirs, ELEMENTSOF(dirs))
                (void) mkdirat(root_fd, *d, 0755);

        (void) fixture_write(root_fd, "usr/lib/systemd/system/fuzz.service", unit_data, unit_len);

        const char *name0 = names && names[0] ? names[0] : NULL;
        if (name0 && fixture_name_sane(name0)) {
                /* strjoin() (heap), not strjoina() (stack): the path is handed
                 * to a _cleanup_free_ cleanup below. */
                _cleanup_free_ char *upath = strjoin("usr/lib/systemd/system/", name0, NULL);
                if (upath && fixture_mkdir_parents(root_fd, upath) >= 0)
                        (void) fixture_write(root_fd, upath, unit_data, unit_len);
        }

        if (preset && preset_size > 0)
                (void) fixture_write(root_fd, "etc/systemd/system-preset/90-fuzz.preset", preset, preset_size);

        InstallChange *changes = NULL;
        size_t n_changes = 0;
        int r;
        switch (op) {
        case 0:
                r = unit_file_enable(RUNTIME_SCOPE_SYSTEM, flags, root, names, &changes, &n_changes);
                break;
        case 1:
                r = unit_file_disable(RUNTIME_SCOPE_SYSTEM, flags, root, names, &changes, &n_changes);
                break;
        case 2:
                r = unit_file_reenable(RUNTIME_SCOPE_SYSTEM, flags, root, names, &changes, &n_changes);
                break;
        case 3:
                r = unit_file_preset(RUNTIME_SCOPE_SYSTEM, flags, root, names, UNIT_FILE_PRESET_FULL, &changes, &n_changes);
                break;
        case 4:
                r = unit_file_preset(RUNTIME_SCOPE_SYSTEM, flags, root, names, UNIT_FILE_PRESET_DISABLE_ONLY, &changes, &n_changes);
                break;
        case 5:
                r = unit_file_mask(RUNTIME_SCOPE_SYSTEM, flags, root, names, &changes, &n_changes);
                break;
        case 6:
                r = unit_file_unmask(RUNTIME_SCOPE_SYSTEM, flags, root, names, &changes, &n_changes);
                break;
        case 7:
                r = unit_file_link(RUNTIME_SCOPE_SYSTEM, flags, root, names, &changes, &n_changes);
                break;
        default:
                r = unit_file_revert(RUNTIME_SCOPE_SYSTEM, root, names, &changes, &n_changes);
                break;
        }
        DO_NOT_OPTIMIZE(r);

        UnitFileState state = _UNIT_FILE_STATE_INVALID;
        if (name0)
                (void) unit_file_get_state(RUNTIME_SCOPE_SYSTEM, root, name0, &state);
        (void) unit_file_get_state(RUNTIME_SCOPE_SYSTEM, root, "fuzz.service", &state);
        DO_NOT_OPTIMIZE(state);

        install_changes_free(changes, n_changes);
        (void) rm_rf(root, REMOVE_PHYSICAL|REMOVE_ROOT|REMOVE_MISSING_OK);
        return 0;
}

