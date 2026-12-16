/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"
#include "stat-util.h"

typedef enum FilesystemGroups {
        /* Please leave BASIC_API first and KNOWN last, but sort the rest alphabetically */
        FILESYSTEM_SET_BASIC_API,
        FILESYSTEM_SET_ANONYMOUS,
        FILESYSTEM_SET_APPLICATION,
        FILESYSTEM_SET_AUXILIARY_API,
        FILESYSTEM_SET_COMMON_BLOCK,
        FILESYSTEM_SET_HISTORICAL_BLOCK,
        FILESYSTEM_SET_NETWORK,
        FILESYSTEM_SET_PRIVILEGED_API,
        FILESYSTEM_SET_SECURITY,
        FILESYSTEM_SET_TEMPORARY,
        FILESYSTEM_SET_KNOWN,
        _FILESYSTEM_SET_MAX,
        _FILESYSTEM_SET_INVALID = -EINVAL,
} FilesystemGroups;

typedef struct FilesystemSet {
        const char *name;
        const char *help;
        const char *value;
} FilesystemSet;

extern const FilesystemSet filesystem_sets[];

const FilesystemSet *filesystem_set_find(const char *name);

const char* fs_type_to_string(statfs_f_type_t magic);

/* Like fs_type_to_string(), but never returns NULL: if the magic is not known, it is formatted as a
 * hexadecimal number into the supplied buffer. Use this when the result is shown to the user. */
#define FS_TYPE_STRING_MAX (STRLEN("0x") + 2 * sizeof(uint64_t) + 1)
const char* format_fs_type(char (*buf)[FS_TYPE_STRING_MAX], statfs_f_type_t magic);
#define FORMAT_FS_TYPE(magic) \
        format_fs_type(&(char[FS_TYPE_STRING_MAX]) {}, (magic))

/* Returns the zero-terminated list of magic numbers of the filesystem with the specified name. */
int fs_type_from_string(const char *name, const statfs_f_type_t **ret);
bool fs_in_group(const struct statfs *s, enum FilesystemGroups fs_group);

/* gperf prototypes */
const struct FilesystemMagic* filesystems_gperf_lookup(const char *str, GPERF_LEN_TYPE length);
