/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "filesystems-gperf.h"
#include "stat-util.h"
#include "stdio-util.h"
#include "string-util.h"

int fs_type_from_string(const char *name, const statfs_f_type_t **ret) {
        const struct FilesystemMagic *fs_magic;

        assert(name);
        assert(ret);

        fs_magic = filesystems_gperf_lookup(name, strlen(name));
        if (!fs_magic)
                return -EINVAL;

        *ret = filesystem_magics + fs_magic->magic_index;
        return 0;
}

const char* format_fs_type(char (*buf)[FS_TYPE_STRING_MAX], statfs_f_type_t magic) {
        assert(buf);

        const char *s = fs_type_to_string(magic);
        if (s)
                return s;

        /* f_type is a signed integer on some architectures. Go through the unsigned type of the same
         * width, so that a magic with the highest bit set is not sign-extended. */
        assert_cc(sizeof(magic) == sizeof(uint32_t) || sizeof(magic) == sizeof(uint64_t));
        xsprintf(*buf, "0x%" PRIx64,
                 sizeof(magic) == sizeof(uint32_t) ? (uint64_t) (uint32_t) magic : (uint64_t) magic);
        return *buf;
}

const FilesystemSet* filesystem_set_find(const char *name) {
        if (isempty(name) || name[0] != '@')
                return NULL;

        for (FilesystemGroups i = 0; i < _FILESYSTEM_SET_MAX; i++)
                if (streq(filesystem_sets[i].name, name))
                        return filesystem_sets + i;

        return NULL;
}
