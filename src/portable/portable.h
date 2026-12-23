/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"
#include "runtime-scope.h"
#include "string-util.h"

/* The first line of the 20-portable.conf drop-in of each attached unit names the image the unit was attached
 * from, followed by the extension images, separated by colons. */
#define PORTABLE_DROPIN_MARKER_BEGIN "# Drop-in created for image '"
#define PORTABLE_DROPIN_MARKER_END "', do not edit."

/* The second line of the drop-in is a JSON object with the parameters of the attach operation: "matches",
 * "profile", "copyMode", "forceAttach", "forceExtension" and "pinProtection". portable_list_attachments()
 * reads it, so that an image can be reattached with the same parameters. */
#define PORTABLE_DROPIN_PARAMETERS_PREFIX "# Attached with parameters: "

typedef struct PortableMetadata {
        int fd;
        char *source;
        char *image_path;
        char *selinux_label;
        char name[];
} PortableMetadata;

#define PORTABLE_METADATA_IS_OS_RELEASE(m) (streq((m)->name, "/etc/os-release"))
#define PORTABLE_METADATA_IS_EXTENSION_RELEASE(m) (startswith_strv((m)->name, STRV_MAKE("/usr/lib/extension-release.d/extension-release.", "/etc/extension-release.d/extension-release.")))
#define PORTABLE_METADATA_IS_UNIT(m) (!IN_SET((m)->name[0], 0, '/'))

typedef enum PortableFlags {
        PORTABLE_RUNTIME         = 1 << 0, /* Public API via DBUS, do not change */
        PORTABLE_FORCE_ATTACH    = 1 << 1, /* Public API via DBUS, do not change */
        PORTABLE_FORCE_EXTENSION = 1 << 2, /* Public API via DBUS, do not change */
        PORTABLE_PIN_PROTECTION  = 1 << 3, /* Public API via DBUS, do not change */
        PORTABLE_PREFER_COPY     = 1 << 4,
        PORTABLE_PREFER_SYMLINK  = 1 << 5,
        PORTABLE_MIXED_COPY_LINK = 1 << 6,
        PORTABLE_REATTACH        = 1 << 7,
        _PORTABLE_MASK_PUBLIC    = PORTABLE_RUNTIME | PORTABLE_FORCE_ATTACH | PORTABLE_FORCE_EXTENSION | PORTABLE_PIN_PROTECTION,
        _PORTABLE_TYPE_MAX,
        _PORTABLE_TYPE_INVALID   = -EINVAL,
} PortableFlags;

/* This enum is anonymous, since we usually store it in an 'int', as we overload it with negative errno
 * values. */
enum {
        PORTABLE_COPY,
        PORTABLE_SYMLINK,
        PORTABLE_UNLINK,
        PORTABLE_WRITE,
        PORTABLE_MKDIR,
        _PORTABLE_CHANGE_TYPE_MAX,
        _PORTABLE_CHANGE_TYPE_INVALID = -EINVAL,
};

typedef enum PortableState {
        PORTABLE_DETACHED,
        PORTABLE_ATTACHED,
        PORTABLE_ATTACHED_RUNTIME,
        PORTABLE_ENABLED,
        PORTABLE_ENABLED_RUNTIME,
        PORTABLE_RUNNING,
        PORTABLE_RUNNING_RUNTIME,
        _PORTABLE_STATE_MAX,
        _PORTABLE_STATE_INVALID = -EINVAL,
} PortableState;

typedef struct PortableChange {
        int type_or_errno; /* PORTABLE_COPY, PORTABLE_SYMLINK, … if positive, errno if negative */
        char *path;
        char *source;
} PortableChange;

typedef struct PortableAttachment {
        /* The first entry of "images" is the base image. The extension images follow. */
        char **images;

        /* The parameters of the attach operation are only set if the drop-in contains them. */
        bool has_parameters;
        /* The same image can be attached more than once with different unit file matches. The units then
         * do not all have the same parameters. */
        bool parameters_differ;
        char *parameters;
        char **matches;
        char *profile;
        PortableFlags flags;
} PortableAttachment;

PortableMetadata *portable_metadata_unref(PortableMetadata *i);
DEFINE_TRIVIAL_CLEANUP_FUNC(PortableMetadata*, portable_metadata_unref);

int portable_metadata_hashmap_to_sorted_array(Hashmap *unit_files, PortableMetadata ***ret);

int portable_extract(
                RuntimeScope scope,
                const char *name_or_path,
                char **matches,
                char **extension_image_paths,
                const ImagePolicy *image_policy,
                PortableFlags flags,
                PortableMetadata **ret_os_release,
                OrderedHashmap **ret_extension_releases,
                Hashmap **ret_unit_files,
                char ***ret_valid_prefixes,
                sd_bus_error *error);

int portable_attach(
                RuntimeScope scope,
                sd_bus *bus,
                const char *name_or_path,
                char **matches,
                const char *profile,
                char **extension_image_paths,
                const ImagePolicy* image_policy,
                PortableFlags flags,
                PortableChange **changes,
                size_t *n_changes,
                PortableChange **detach_changes,
                size_t *n_detach_changes,
                sd_bus_error *error);

int portable_detach(
                RuntimeScope scope,
                sd_bus *bus,
                const char *name_or_path,
                char **extension_image_paths,
                PortableFlags flags,
                PortableChange **changes,
                size_t *n_changes,
                sd_bus_error *error);

int portable_get_state(
                RuntimeScope scope,
                sd_bus *bus,
                const char *name_or_path,
                char **extension_image_paths,
                PortableFlags flags,
                PortableState *ret,
                sd_bus_error *error);

PortableAttachment* portable_attachment_free(PortableAttachment *a);
DEFINE_TRIVIAL_CLEANUP_FUNC(PortableAttachment*, portable_attachment_free);
void portable_attachment_free_many(PortableAttachment **attachments, size_t n);

int portable_list_attachments(RuntimeScope scope, PortableAttachment ***ret, size_t *ret_n);

int portable_get_profiles(RuntimeScope scope, char ***ret);
int portable_profile_validate(RuntimeScope scope, const char *profile, sd_bus_error *reterr_error);

void portable_changes_free(PortableChange *array, size_t n);

DECLARE_STRING_TABLE_LOOKUP(portable_change_type, int);

DECLARE_STRING_TABLE_LOOKUP(portable_state, PortableState);
