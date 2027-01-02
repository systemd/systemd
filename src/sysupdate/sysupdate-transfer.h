/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "sd-id128.h"

#include "manifest-util.h"
#include "sysupdate-forward.h"
#include "sysupdate-partition.h"
#include "sysupdate-resource.h"

typedef struct Transfer {
        char *id;

        char *min_version;
        char *max_version;
        char **protected_versions;
        char *current_symlink;
        int verify; /* tristate, unset means yes */

        char **features;
        char **requisite_features;
        bool enabled;
        size_t index; /* Position in Context.transfers if enabled, SIZE_MAX otherwise */

        Resource source, target;

        /* The format of the manifest to write to and keep up-to-date in the target directory, if any. */
        ManifestFormat write_manifest;

        uint64_t instances_max;
        int remove_temporary; /* tristate, unset means yes */

        char **changelog;
        char **appstream;

        /* When creating a new partition/file, optionally override these attributes explicitly */
        sd_id128_t partition_uuid;
        bool partition_uuid_set;
        uint64_t partition_flags;
        bool partition_flags_set;
        mode_t mode;
        uint64_t tries_left, tries_done;
        int no_auto;
        int read_only;
        int growfs;
        int zero_fill;

        /* If we create a new file/dir/subvol in the fs, the temporary and final path we create it under, as well as the read-only flag for it */
        char *temporary_partial_path;
        char *temporary_pending_path;
        char *final_path;
        int install_parent_fd;
        int staging_fd;
        int install_read_only;

        /* If we write to a partition in a partition table, the metrics of it */
        PartitionInfo partition_info;
        PartitionChange partition_change;
        char *final_partition_label;

        /* Derived partition type UUIDs used to indicate partial/pending state on the partition type level,
         * instead of polluting the partition label with prefixes */
        sd_id128_t partition_type_partial;
        sd_id128_t partition_type_pending;

        Context *context;
} Transfer;

/* Progress of a transfer, as reported by the helper doing it */
typedef struct TransferProgressInfo {
        unsigned percent;
        usec_t time_elapsed;    /* Time that passed since the transfer started, USEC_INFINITY if not known */
        usec_t time_total;      /* Estimated total time the transfer is going to take, USEC_INFINITY if not known */
        uint64_t done_bytes;    /* Bytes transferred so far, UINT64_MAX if not known */
        uint64_t total_bytes;   /* Total bytes to transfer, UINT64_MAX if not known */
        uint64_t bytes_per_sec; /* Transfer rate, UINT64_MAX if not known */
} TransferProgressInfo;

typedef int (*TransferProgress)(const Transfer *t, const Instance *inst, const TransferProgressInfo *info);

Transfer* transfer_new(Context *ctx);
Transfer* transfer_free(Transfer *t);
DEFINE_TRIVIAL_CLEANUP_FUNC(Transfer*, transfer_free);

int transfer_read_definition(Transfer *t, const char *path, const char **dirs, Hashmap *features);
int transfer_from_json(Transfer *t, sd_json_variant *v, const char *origin, Hashmap *features);

int transfer_resolve_paths(Transfer *t);

int transfer_vacuum(Transfer *t, uint64_t space, const char *extra_protected_version);

int transfer_compute_temporary_paths(Transfer *t, Instance *i, InstanceMetadata *f);
int transfer_acquire_instance(Transfer *t, Instance *i, InstanceMetadata *f, TransferProgress cb, void *userdata);
int transfer_process_partial_and_pending_instance(Transfer *t, Instance *i);

int transfer_install_instance(Transfer *t, Instance *i);
