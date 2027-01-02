/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/magic.h>
#include <linux/nsfs.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "sd-daemon.h"
#include "sd-json.h"
#include "sd-netlink.h"

#include "alloc-util.h"
#include "chase.h"
#include "clean-ipc.h"
#include "clean-keyring.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "format-util.h"
#include "fs-util.h"
#include "json-util.h"
#include "namespace-util.h"
#include "path-util.h"
#include "recurse-dir.h"
#include "rm-rf.h"
#include "stat-util.h"
#include "string-util.h"
#include "strv.h"
#include "uid-classification.h"
#include "uid-range.h"
#include "user-util.h"
#include "userns-registry.h"
#include "userns-restrict.h"

int userns_registry_open_fd(void) {
        int fd;

        fd = chase_and_open(
                        "/run/systemd/nsresource/registry",
                        /* root= */ NULL,
                        CHASE_MKDIR_0755,
                        O_DIRECTORY|O_CREAT,
                        /* ret_path= */ NULL);
        if (fd < 0)
                return log_debug_errno(fd, "Failed to open registry dir: %m");

        return fd;
}

int userns_registry_lock(int dir_fd) {
        _cleanup_close_ int registry_fd = -EBADF, lock_fd = -EBADF;

        if (dir_fd < 0) {
                registry_fd = userns_registry_open_fd();
                if (registry_fd < 0)
                        return registry_fd;

                dir_fd = registry_fd;
        }

        lock_fd = xopenat_lock_full(dir_fd, "lock", O_CREAT|O_RDWR, /* xopen_flags= */ 0, 0600, LOCK_BSD, LOCK_EX);
        if (lock_fd < 0)
                return log_debug_errno(lock_fd, "Failed to open nsresource registry lock file: %m");

        return TAKE_FD(lock_fd);
}

void delegated_userns_info_done(DelegatedUserNamespaceInfo *info) {
        if (!info)
                return;

        info->ancestor_userns = mfree(info->ancestor_userns);
        info->n_ancestor_userns = 0;
}

static DEFINE_ARRAY_FREE_FUNC(delegated_userns_info_free_array, DelegatedUserNamespaceInfo, delegated_userns_info_done);

UserNamespaceInfo* userns_info_new(void) {
        UserNamespaceInfo *info = new(UserNamespaceInfo, 1);
        if (!info)
                return NULL;

        *info = (UserNamespaceInfo) {
                .owner = UID_INVALID,
                .start_uid = UID_INVALID,
                .target_uid = UID_INVALID,
                .start_gid = GID_INVALID,
                .target_gid = GID_INVALID,
                .setgroups_deny = -1,
        };

        return info;
}

UserNamespaceInfo *userns_info_free(UserNamespaceInfo *userns) {
        if (!userns)
                return NULL;

        free(userns->cgroups);
        free(userns->name);

        delegated_userns_info_free_array(userns->delegates, userns->n_delegates);

        strv_free(userns->netifs);

        return mfree(userns);
}

static int dispatch_cgroups_array(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        UserNamespaceInfo *info = ASSERT_PTR(userdata);
        _cleanup_free_ uint64_t *cgroups = NULL;
        size_t n_cgroups = 0;

        if (sd_json_variant_is_null(variant)) {
                info->cgroups = mfree(info->cgroups);
                info->n_cgroups = 0;
                return 0;
        }

        if (!sd_json_variant_is_array(variant))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not an array.", strna(name));

        cgroups = new(uint64_t, sd_json_variant_elements(variant));
        if (!cgroups)
                return json_log_oom(variant, flags);

        sd_json_variant *e;
        JSON_VARIANT_ARRAY_FOREACH(e, variant) {
                bool found = false;

                if (!sd_json_variant_is_unsigned(e))
                        return json_log(e, flags, SYNTHETIC_ERRNO(EINVAL), "JSON array element is not a number.");

                FOREACH_ARRAY(cg, cgroups, n_cgroups)
                        if (*cg == sd_json_variant_unsigned(e)) {
                                found = true;
                                break;
                        }
                if (found) /* suppress duplicate */
                        continue;

                cgroups[n_cgroups++] = sd_json_variant_unsigned(e);
        }

        assert(n_cgroups <= sd_json_variant_elements(variant));

        free_and_replace(info->cgroups, cgroups);
        info->n_cgroups = n_cgroups;

        return 0;
}

static int dispatch_delegates_array(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        UserNamespaceInfo *info = ASSERT_PTR(userdata);
        DelegatedUserNamespaceInfo *delegates = NULL;
        size_t n = 0;
        int r;

        CLEANUP_ARRAY(delegates, n, delegated_userns_info_free_array);

        if (sd_json_variant_is_null(variant)) {
                CLEANUP_ARRAY(info->delegates, info->n_delegates, delegated_userns_info_free_array);
                return 0;
        }

        if (!sd_json_variant_is_array(variant))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not an array.", strna(name));

        size_t elements = sd_json_variant_elements(variant);
        if (elements > USER_NAMESPACE_DELEGATIONS_MAX)
                return json_log(variant, flags, SYNTHETIC_ERRNO(E2BIG), "Too many delegations.");

        delegates = new(DelegatedUserNamespaceInfo, elements);
        if (!delegates)
                return json_log_oom(variant, flags);

        sd_json_variant *e;
        JSON_VARIANT_ARRAY_FOREACH(e, variant) {
                static const sd_json_dispatch_field delegate_dispatch_table[] = {
                        { "userns",   SD_JSON_VARIANT_UNSIGNED, sd_json_dispatch_uint64,  offsetof(DelegatedUserNamespaceInfo, userns_inode), 0                 },
                        { "start",    SD_JSON_VARIANT_UNSIGNED, sd_json_dispatch_uid_gid, offsetof(DelegatedUserNamespaceInfo, start_uid),    SD_JSON_MANDATORY },
                        { "startGid", SD_JSON_VARIANT_UNSIGNED, sd_json_dispatch_uid_gid, offsetof(DelegatedUserNamespaceInfo, start_gid),    SD_JSON_MANDATORY },
                        { "size",     SD_JSON_VARIANT_UNSIGNED, sd_json_dispatch_uint32,  offsetof(DelegatedUserNamespaceInfo, size),         SD_JSON_MANDATORY },
                        {}
                };

                delegates[n] = DELEGATED_USER_NAMESPACE_INFO_NULL;

                r = sd_json_dispatch(e, delegate_dispatch_table, flags, &delegates[n]);
                if (r < 0)
                        return r;

                if (!uid_is_valid(delegates[n].start_uid) || !gid_is_valid(delegates[n].start_gid))
                        return json_log(e, flags, SYNTHETIC_ERRNO(EINVAL), "Invalid delegate UID/GID.");

                if (delegates[n].size == 0)
                        return json_log(e, flags, SYNTHETIC_ERRNO(EINVAL), "Invalid delegate size.");

                n++;
        }

        delegated_userns_info_free_array(info->delegates, info->n_delegates);
        info->delegates = TAKE_PTR(delegates);
        info->n_delegates = n;

        return 0;
}

static int dispatch_ancestor_userns_array(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        DelegatedUserNamespaceInfo *info = ASSERT_PTR(userdata);
        _cleanup_free_ uint64_t *ancestor_userns = NULL;
        size_t n = 0;

        if (sd_json_variant_is_null(variant)) {
                info->ancestor_userns = mfree(info->ancestor_userns);
                info->n_ancestor_userns = 0;
                return 0;
        }

        if (!sd_json_variant_is_array(variant))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not an array.", strna(name));

        ancestor_userns = new(uint64_t, sd_json_variant_elements(variant));
        if (!ancestor_userns)
                return json_log_oom(variant, flags);

        sd_json_variant *e;
        JSON_VARIANT_ARRAY_FOREACH(e, variant) {
                if (!sd_json_variant_is_unsigned(e))
                        return json_log(e, flags, SYNTHETIC_ERRNO(EINVAL), "JSON array element is not an unsigned integer.");

                uint64_t v = sd_json_variant_unsigned(e);
                if (v == 0)
                        return json_log(e, flags, SYNTHETIC_ERRNO(EINVAL), "Invalid ancestor userns inode 0.");

                ancestor_userns[n++] = v;
        }

        free_and_replace(info->ancestor_userns, ancestor_userns);
        info->n_ancestor_userns = n;

        return 0;
}

static int userns_registry_load(int dir_fd, const char *fn, UserNamespaceInfo **ret) {

        static const sd_json_dispatch_field dispatch_table[] = {
                { "owner",         SD_JSON_VARIANT_UNSIGNED, sd_json_dispatch_uid_gid,  offsetof(UserNamespaceInfo, owner),          SD_JSON_MANDATORY },
                { "name",          SD_JSON_VARIANT_STRING,   sd_json_dispatch_string,   offsetof(UserNamespaceInfo, name),           SD_JSON_MANDATORY },
                { "userns",        SD_JSON_VARIANT_UNSIGNED, sd_json_dispatch_uint64,   offsetof(UserNamespaceInfo, userns_inode),   SD_JSON_MANDATORY },
                { "usernsId",      SD_JSON_VARIANT_UNSIGNED, sd_json_dispatch_uint64,   offsetof(UserNamespaceInfo, userns_id),      0                 },
                { "size",          SD_JSON_VARIANT_UNSIGNED, sd_json_dispatch_uint32,   offsetof(UserNamespaceInfo, size),           0                 },
                { "start",         SD_JSON_VARIANT_UNSIGNED, sd_json_dispatch_uid_gid,  offsetof(UserNamespaceInfo, start_uid),      0                 },
                { "target",        SD_JSON_VARIANT_UNSIGNED, sd_json_dispatch_uid_gid,  offsetof(UserNamespaceInfo, target_uid),     0                 },
                { "startGid",      SD_JSON_VARIANT_UNSIGNED, sd_json_dispatch_uid_gid,  offsetof(UserNamespaceInfo, start_gid),      0                 },
                { "targetGid",     SD_JSON_VARIANT_UNSIGNED, sd_json_dispatch_uid_gid,  offsetof(UserNamespaceInfo, target_gid),     0                 },
                { "setgroupsDeny", SD_JSON_VARIANT_BOOLEAN,  sd_json_dispatch_tristate, offsetof(UserNamespaceInfo, setgroups_deny), 0                 },
                { "cgroups",       SD_JSON_VARIANT_ARRAY,    dispatch_cgroups_array,    0,                                           0                 },
                { "netifs",        SD_JSON_VARIANT_ARRAY,    sd_json_dispatch_strv,     offsetof(UserNamespaceInfo, netifs),         0                 },
                { "delegates",     SD_JSON_VARIANT_ARRAY,    dispatch_delegates_array,  0,                                           0                 },
                {}
        };

        _cleanup_(userns_info_freep) UserNamespaceInfo *userns_info = NULL;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
        _cleanup_close_ int registry_fd = -EBADF;
        int r;

        if (dir_fd < 0) {
                registry_fd = userns_registry_open_fd();
                if (registry_fd < 0)
                        return registry_fd;

                dir_fd = registry_fd;
        }

        r = sd_json_parse_file_at(NULL, dir_fd, fn, /* flags= */ 0, &v, /* reterr_line= */ NULL, /* reterr_column= */ NULL);
        if (r < 0)
                return r;

        userns_info = userns_info_new();
        if (!userns_info)
                return -ENOMEM;

        r = sd_json_dispatch(v, dispatch_table, /* flags= */ 0, userns_info);
        if (r < 0)
                return r;

        if (userns_info->userns_inode == 0)
                return -EBADMSG;

        if (userns_info->size == 0) {
                if (uid_is_valid(userns_info->start_uid) || uid_is_valid(userns_info->target_uid))
                        return -EBADMSG;

                if (gid_is_valid(userns_info->start_gid) || gid_is_valid(userns_info->target_gid))
                        return -EBADMSG;
        } else {
                if (!uid_is_valid(userns_info->start_uid) || !uid_is_valid(userns_info->target_uid))
                        return -EBADMSG;

                if (userns_info->size > UINT32_MAX - userns_info->start_uid ||
                    userns_info->size > UINT32_MAX - userns_info->target_uid)
                        return -EBADMSG;

                /* Older versions of the registry didn't maintain UID/GID separately, hence copy over if not
                 * set */
                if (!gid_is_valid(userns_info->start_gid))
                        userns_info->start_gid = userns_info->start_uid;
                if (!gid_is_valid(userns_info->target_gid))
                        userns_info->target_gid = userns_info->target_uid;

                if (userns_info->size > UINT32_MAX - userns_info->start_gid ||
                    userns_info->size > UINT32_MAX - userns_info->target_gid)
                        return -EBADMSG;
        }

        if (ret)
                *ret = TAKE_PTR(userns_info);
        return 0;
}

int userns_registry_uid_exists(int dir_fd, uid_t start) {
        _cleanup_free_ char *fn = NULL;

        assert(dir_fd >= 0);

        if (!uid_is_valid(start))
                return -ENOENT;

        if (start == 0)
                return true;

        if (asprintf(&fn, "u" UID_FMT ".userns", start) < 0)
                return -ENOMEM;

        if (faccessat(dir_fd, fn, F_OK, AT_SYMLINK_NOFOLLOW) < 0)
                return errno == ENOENT ? false : -errno;

        return true;
}

int userns_registry_gid_exists(int dir_fd, gid_t start) {
        _cleanup_free_ char *fn = NULL;

        assert(dir_fd >= 0);

        if (!gid_is_valid(start))
                return -ENOENT;

        if (start == 0)
                return true;

        if (asprintf(&fn, "g" GID_FMT ".userns", start) < 0)
                return -ENOMEM;

        if (faccessat(dir_fd, fn, F_OK, AT_SYMLINK_NOFOLLOW) < 0)
                return errno == ENOENT ? false : -errno;

        return true;
}

int userns_registry_name_exists(int dir_fd, const char *name) {
        _cleanup_free_ char *fn = NULL;

        assert(dir_fd >= 0);

        if (!userns_name_is_valid(name))
                return -EINVAL;

        fn = strjoin("n", name, ".userns");
        if (!fn)
                return -ENOMEM;

        if (faccessat(dir_fd, fn, F_OK, AT_SYMLINK_NOFOLLOW) < 0)
                return errno == ENOENT ? false : -errno;

        return true;
}

int userns_registry_load_by_start_uid(int dir_fd, uid_t start, UserNamespaceInfo **ret) {
        _cleanup_(userns_info_freep) UserNamespaceInfo *userns_info = NULL;
        _cleanup_close_ int registry_fd = -EBADF;
        _cleanup_free_ char *fn = NULL;
        int r;

        if (!uid_is_valid(start))
                return -ENOENT;

        if (dir_fd < 0) {
                registry_fd = userns_registry_open_fd();
                if (registry_fd < 0)
                        return registry_fd;

                dir_fd = registry_fd;
        }

        if (asprintf(&fn, "u" UID_FMT ".userns", start) < 0)
                return -ENOMEM;

        r = userns_registry_load(dir_fd, fn, &userns_info);
        if (r < 0)
                return r;

        if (userns_info->start_uid != start)
                return -EBADMSG;

        if (ret)
                *ret = TAKE_PTR(userns_info);

        return 0;
}

int userns_registry_load_by_start_gid(int dir_fd, gid_t start, UserNamespaceInfo **ret) {
        _cleanup_(userns_info_freep) UserNamespaceInfo *userns_info = NULL;
        _cleanup_close_ int registry_fd = -EBADF;
        _cleanup_free_ char *fn = NULL;
        int r;

        if (!gid_is_valid(start))
                return -ENOENT;

        if (dir_fd < 0) {
                registry_fd = userns_registry_open_fd();
                if (registry_fd < 0)
                        return registry_fd;

                dir_fd = registry_fd;
        }

        if (asprintf(&fn, "g" GID_FMT ".userns", start) < 0)
                return -ENOMEM;

        r = userns_registry_load(dir_fd, fn, &userns_info);
        if (r < 0)
                return r;

        if (userns_info->start_gid != start)
                return -EBADMSG;

        if (ret)
                *ret = TAKE_PTR(userns_info);

        return 0;
}

int userns_registry_load_by_userns_inode(int dir_fd, uint64_t inode, UserNamespaceInfo **ret) {
        _cleanup_(userns_info_freep) UserNamespaceInfo *userns_info = NULL;
        _cleanup_close_ int registry_fd = -EBADF;
        _cleanup_free_ char *fn = NULL;
        int r;

        if (inode == 0)
                return -ENOENT;

        if (dir_fd < 0) {
                registry_fd = userns_registry_open_fd();
                if (registry_fd < 0)
                        return registry_fd;

                dir_fd = registry_fd;
        }

        if (asprintf(&fn, "i%" PRIu64 ".userns", inode) < 0)
                return -ENOMEM;

        r = userns_registry_load(dir_fd, fn, &userns_info);
        if (r < 0)
                return r;

        if (userns_info->userns_inode != inode)
                return -EBADMSG;

        if (ret)
                *ret = TAKE_PTR(userns_info);

        return 0;
}

static void release_userns_inode_resources(struct userns_restrict_bpf *bpf, uint64_t inode) {
        int r;

        assert(inode != 0);

        if (bpf) {
                r = userns_restrict_reset_by_inode(bpf, inode);
                if (r < 0)
                        log_warning_errno(r, "Failed to remove namespace inode from BPF map, ignoring: %m");
        }

        r = sd_notifyf(/* unset_environment= */ false,
                       "FDSTOREREMOVE=1\n"
                       "FDNAME=userns-%" PRIu64 "\n", inode);
        if (r < 0)
                log_warning_errno(r, "Failed to send fd store removal message, ignoring: %m");
}

static bool id_range_is_transient(uid_t start, uint32_t size) {
        uid_t end;

        if (size == 0 || size - 1 > UINT32_MAX - start)
                return false;

        end = start + size - 1;

        /* Both ends must be in the same transient range, as both ranges are contiguous, but there are
         * other UIDs between them. */
        return (uid_is_dynamic(start) && uid_is_dynamic(end)) ||
                (uid_is_container(start) && uid_is_container(end));
}

static bool range_is_transient(uid_t start_uid, gid_t start_gid, uint32_t size) {

        /* The ranges come from registry files on disk, hence don't assume anything about them: check the
         * whole range without overflowing, and only accept the transient ranges we hand out. */

        return id_range_is_transient(start_uid, size) && id_range_is_transient((uid_t) start_gid, size);
}

static void ipc_cleanup_done(IPCCleanup *c) {
        assert(c);

        c->uids = uid_range_free(c->uids);
        c->gids = uid_range_free(c->gids);
}

static int ipc_cleanup_add(IPCCleanup *c, uid_t start_uid, gid_t start_gid, uint32_t size) {
        int r;

        assert(c);

        /* Only ever touch the transient ranges we hand out, never anything else. */
        if (!range_is_transient(start_uid, start_gid, size))
                return 0;

        r = uid_range_add_internal(&c->uids, start_uid, size, /* coalesce= */ false);
        if (r < 0)
                return log_warning_errno(r, "Failed to queue removal of IPC objects of UID range " UID_FMT "…" UID_FMT ", ignoring: %m",
                                         start_uid, start_uid + size - 1);

        r = uid_range_add_internal(&c->gids, (uid_t) start_gid, size, /* coalesce= */ false);
        if (r < 0)
                return log_warning_errno(r, "Failed to queue removal of IPC objects of GID range " GID_FMT "…" GID_FMT ", ignoring: %m",
                                         start_gid, start_gid + size - 1);

        return 1;
}

int userns_registry_queue_clean_ipc(int dir_fd, IPCCleanup *c, uid_t start_uid, gid_t start_gid, uint32_t size) {
        int r;

        assert(dir_fd >= 0);
        assert(c);

        /* Queues removal of all IPC objects (SysV and POSIX) in our IPC namespace that are owned by a UID
         * or GID of the specified transient range. Processes of a user namespace may create such objects in
         * IPC namespaces they do not own (those in IPC namespaces owned by the user namespace go away
         * together with it), and these objects outlive the user namespace. Hence we remove them when a user
         * namespace is released, and also before we hand out a range again, so that its new user never gets
         * access to objects of a previous user.
         *
         * The same applies to the kernel keyrings of these UIDs in our user namespace, which processes may
         * have populated before they entered the user namespace. Hence we clear them at the same time.
         *
         * Ranges that are allocated from a range delegated to a user namespace are left alone: once
         * released they go back to that namespace, which has them mapped and might still use them itself.
         *
         * The queued ranges are taken care of in one go by ipc_cleanup_execute(), so that we have to go
         * through all IPC objects only once. */

        if (!range_is_transient(start_uid, start_gid, size))
                return 0;

        r = userns_registry_delegation_uid_exists(dir_fd, start_uid);
        if (r < 0)
                return log_warning_errno(r, "Failed to check if UID " UID_FMT " is delegated, not removing IPC objects: %m", start_uid);
        if (r > 0) {
                log_debug("UID range " UID_FMT " is delegated, not removing IPC objects.", start_uid);
                return 0;
        }

        r = userns_registry_delegation_gid_exists(dir_fd, start_gid);
        if (r < 0)
                return log_warning_errno(r, "Failed to check if GID " GID_FMT " is delegated, not removing IPC objects: %m", start_gid);
        if (r > 0) {
                log_debug("GID range " GID_FMT " is delegated, not removing IPC objects.", start_gid);
                return 0;
        }

        return ipc_cleanup_add(c, start_uid, start_gid, size);
}

void ipc_cleanup_execute(IPCCleanup *c) {
        int r;

        assert(c);

        if (!uid_range_is_empty(c->uids) || !uid_range_is_empty(c->gids)) {
                /* The ranges are queued without coalescing, as re-sorting the whole set for every added
                 * range would make queueing many of them quadratic. Coalesce once now instead, as the
                 * lookups below go through all entries for each IPC object. */
                uid_range_coalesce(c->uids);
                uid_range_coalesce(c->gids);

                /* clean_ipc_by_ranges() logs about failures on its own. */
                r = clean_ipc_by_ranges(c->uids, c->gids);
                if (r < 0)
                        log_debug_errno(r, "Failed to remove IPC objects of released UID/GID ranges, ignoring: %m");
                else if (r > 0)
                        log_debug("Removed IPC objects of released UID/GID ranges.");

                /* Similar, also logs on its own. The range might be handed out to somebody else next, hence
                 * clear the persistent keyrings, too. */
                r = clean_keyring_by_ranges(c->uids, CLEAN_KEYRING_PERSISTENT);
                if (r < 0)
                        log_debug_errno(r, "Failed to clear kernel keyrings of released UID ranges, ignoring: %m");
                else if (r > 0)
                        log_debug("Cleared kernel keyrings of released UID ranges.");
        }

        ipc_cleanup_done(c);
}

void userns_registry_release_by_info(struct userns_restrict_bpf *bpf, int dir_fd, UserNamespaceInfo *info, IPCCleanup *ipc) {
        _cleanup_(ipc_cleanup_execute) IPCCleanup local_ipc = {};
        int r;

        assert(dir_fd >= 0);
        assert(info);
        assert(info->userns_inode != 0);

        if (DEBUG_LOGGING) {
                if (uid_is_valid(info->start_uid))
                        log_debug("Removing user namespace mapping %" PRIu64 " for UID " UID_FMT ".", info->userns_inode, info->start_uid);
                else
                        log_debug("Removing user namespace mapping %" PRIu64 ".", info->userns_inode);
        }

        release_userns_inode_resources(bpf, info->userns_inode);

        r = userns_info_remove_cgroups(info);
        if (r < 0)
                log_warning_errno(r, "Failed to remove cgroups of user namespace, ignoring: %m");

        r = userns_info_remove_netifs(info);
        if (r < 0)
                log_warning_errno(r, "Failed to remove netifs of user namespace, ignoring: %m");

        /* A "self" allocation maps the owner's own UID, which outlives the user namespace, hence leave its
         * IPC objects alone. Ranges delegated to the user namespace are taken care of by
         * userns_registry_remove(), as only it knows whether they are released or go back to an
         * ancestor. */
        if (!ipc)
                ipc = &local_ipc;
        if (info->start_uid != info->owner)
                (void) userns_registry_queue_clean_ipc(dir_fd, ipc, info->start_uid, info->start_gid, info->size);

        r = userns_registry_remove(dir_fd, info, ipc);
        if (r < 0)
                log_warning_errno(r, "Failed to remove user namespace '%s', ignoring.", info->name);
}

void userns_registry_release_by_userns_inode(struct userns_restrict_bpf *bpf, int dir_fd, uint64_t inode, IPCCleanup *ipc) {
        _cleanup_(userns_info_freep) UserNamespaceInfo *userns_info = NULL;
        int r;

        assert(dir_fd >= 0);
        assert(inode != 0);

        r = userns_registry_load_by_userns_inode(dir_fd, inode, &userns_info);
        if (r >= 0)
                return userns_registry_release_by_info(bpf, dir_fd, userns_info, ipc);

        log_full_errno(r == -ENOENT ? LOG_DEBUG : LOG_WARNING, r,
                       "Failed to find userns for inode %" PRIu64 ", ignoring: %m", inode);
        log_debug("Removing user namespace mapping %" PRIu64 ".", inode);

        /* No registry entry — still clean up the inode-keyed kernel resources (BPF map allowlist and
         * fdstore fd), which can outlive a missing registry record. */
        release_userns_inode_resources(bpf, inode);
}

int userns_registry_reap_if_dead(struct userns_restrict_bpf *bpf, int dir_fd, uint64_t inode, IPCCleanup *ipc, UserNamespaceInfo **ret_info) {
        _cleanup_(userns_info_freep) UserNamespaceInfo *info = NULL;
        int r;

        assert(dir_fd >= 0);
        assert(inode != 0);

        if (ret_info)
                *ret_info = NULL;

        /* This is the shared engine behind both the runtime allocation hot path and the startup
         * registry sweep: it reclaims ranges blocked by a dead namespace that no BPF death event
         * cleaned up, without waiting for the manager to restart. */

        r = userns_registry_load_by_userns_inode(dir_fd, inode, &info);
        if (r == -ENOENT)
                /* No entry is registered for this inode any more (already gone) — e.g. a dead ancestor
                 * still referenced by a delegation chain. Nothing to reap. */
                return USERNS_REAP_INDETERMINATE;
        if (r < 0)
                return r;

        if (info->userns_id == 0) {
                /* Entry predates ns id tracking, can't probe authoritatively. */
                if (ret_info)
                        *ret_info = TAKE_PTR(info);
                return USERNS_REAP_INDETERMINATE;
        }

        _cleanup_close_ int probe_fd = namespace_open_by_id(info->userns_id);
        if (probe_fd >= 0) {
                /* Still alive (or the inode was recycled for a live namespace). */
                if (ret_info)
                        *ret_info = TAKE_PTR(info);
                return USERNS_REAP_ALIVE;
        }
        if (ERRNO_IS_NEG_PRIVILEGE(probe_fd) || ERRNO_IS_NEG_NOT_SUPPORTED(probe_fd) || probe_fd == -EINVAL) {
                /* EPERM/EACCES (not in the initial user namespace, missing CAP_SYS_ADMIN), or
                 * ENOTSUP/ENOSYS/EINVAL (kernel new enough for NS_GET_ID but too old for
                 * open_by_handle_at() lookup by id on nsfs) — we can't confirm death for this or any
                 * other entry. The userns_id == 0 case is already handled above, so -EINVAL here means
                 * the lookup is unsupported rather than a bad id. */
                if (ret_info)
                        *ret_info = TAKE_PTR(info);
                return USERNS_REAP_UNSUPPORTED;
        }
        if (probe_fd != -ESTALE)
                return probe_fd; /* Unexpected probe error. */

        log_debug("User namespace %" PRIu64 " (id %" PRIu64 ") refers to a dead namespace, reclaiming its resources.",
                  inode, info->userns_id);

        userns_registry_release_by_info(bpf, dir_fd, info, ipc);
        return USERNS_REAP_RELEASED;
}

int userns_info_verify_fd(int userns_fd, const UserNamespaceInfo *info) {
        uint64_t live_id;

        assert(userns_fd >= 0);
        assert(info);

        /* Verifies that userns_fd refers to the same user namespace described by info, distinguishing a
         * live namespace from a different one that happens to have inherited the same inode after the
         * original was destroyed. Returns 0 on match (also when the check cannot be performed because
         * the stored or live id is unavailable on older kernels), -ESTALE on mismatch, or another
         * negative errno on unexpected failure. */

        if (info->userns_id == 0)
                return 0;

        if (ioctl(userns_fd, NS_GET_ID, &live_id) < 0) {
                if (ERRNO_IS_IOCTL_NOT_SUPPORTED(errno))
                        return 0;
                return -errno;
        }

        return live_id == info->userns_id ? 0 : -ESTALE;
}

int userns_registry_load_by_name(int dir_fd, const char *name, UserNamespaceInfo **ret) {
        _cleanup_(userns_info_freep) UserNamespaceInfo *userns_info = NULL;
        _cleanup_close_ int registry_fd = -EBADF;
        _cleanup_free_ char *fn = NULL;
        int r;

        assert(name);

        if (!userns_name_is_valid(name)) /* Invalid names never exist */
                return -ENOENT;

        if (dir_fd < 0) {
                registry_fd = userns_registry_open_fd();
                if (registry_fd < 0)
                        return registry_fd;

                dir_fd = registry_fd;
        }

        fn = strjoin("n", name, ".userns");
        if (!fn)
                return -ENOMEM;

        r = userns_registry_load(dir_fd, fn, &userns_info);
        if (r < 0)
                return r;

        if (!streq_ptr(userns_info->name, name))
                return -EBADMSG;

        if (ret)
                *ret = TAKE_PTR(userns_info);

        return 0;
}

int userns_registry_store(int dir_fd, UserNamespaceInfo *info) {
        _cleanup_close_ int registry_fd = -EBADF;
        int r;

        assert(info);

        if (!uid_is_valid(info->owner) ||
            !info->name ||
            info->userns_inode == 0)
                return -EINVAL;

        if (dir_fd < 0) {
                registry_fd = userns_registry_open_fd();
                if (registry_fd < 0)
                        return registry_fd;

                dir_fd = registry_fd;
        }

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *cgroup_array = NULL;
        FOREACH_ARRAY(cg, info->cgroups, info->n_cgroups) {
                r = sd_json_variant_append_arrayb(
                                &cgroup_array,
                                SD_JSON_BUILD_UNSIGNED(*cg));
                if (r < 0)
                        return r;
        }

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *delegates_array = NULL;
        FOREACH_ARRAY(delegate, info->delegates, info->n_delegates) {
                r = sd_json_variant_append_arraybo(
                                &delegates_array,
                                SD_JSON_BUILD_PAIR_UNSIGNED("userns", delegate->userns_inode),
                                SD_JSON_BUILD_PAIR_UNSIGNED("start", delegate->start_uid),
                                SD_JSON_BUILD_PAIR_UNSIGNED("startGid", delegate->start_gid),
                                SD_JSON_BUILD_PAIR_UNSIGNED("size", delegate->size));
                if (r < 0)
                        return r;
        }

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *def = NULL;
        r = sd_json_buildo(
                        &def,
                        SD_JSON_BUILD_PAIR_UNSIGNED("owner", info->owner),
                        SD_JSON_BUILD_PAIR_STRING("name", info->name),
                        SD_JSON_BUILD_PAIR_UNSIGNED("userns", info->userns_inode),
                        SD_JSON_BUILD_PAIR_CONDITION(info->userns_id != 0, "usernsId", SD_JSON_BUILD_UNSIGNED(info->userns_id)),
                        SD_JSON_BUILD_PAIR_CONDITION(info->size > 0, "size", SD_JSON_BUILD_UNSIGNED(info->size)),
                        SD_JSON_BUILD_PAIR_CONDITION(uid_is_valid(info->start_uid), "start", SD_JSON_BUILD_UNSIGNED(info->start_uid)),
                        SD_JSON_BUILD_PAIR_CONDITION(uid_is_valid(info->target_uid), "target", SD_JSON_BUILD_UNSIGNED(info->target_uid)),
                        SD_JSON_BUILD_PAIR_CONDITION(gid_is_valid(info->start_gid), "startGid", SD_JSON_BUILD_UNSIGNED(info->start_gid)),
                        SD_JSON_BUILD_PAIR_CONDITION(gid_is_valid(info->target_gid), "targetGid", SD_JSON_BUILD_UNSIGNED(info->target_gid)),
                        SD_JSON_BUILD_PAIR_CONDITION(info->setgroups_deny >= 0, "setgroupsDeny", SD_JSON_BUILD_BOOLEAN(info->setgroups_deny > 0)),
                        SD_JSON_BUILD_PAIR_CONDITION(!!cgroup_array, "cgroups", SD_JSON_BUILD_VARIANT(cgroup_array)),
                        JSON_BUILD_PAIR_STRV_NON_EMPTY("netifs", info->netifs),
                        SD_JSON_BUILD_PAIR_CONDITION(!!delegates_array, "delegates", SD_JSON_BUILD_VARIANT(delegates_array)));
        if (r < 0)
                return r;

        _cleanup_free_ char *reg_fn = NULL, *link1_fn = NULL, *link2_fn = NULL, *link3_fn = NULL, *owner_fn = NULL, *uid_fn = NULL;
        if (asprintf(&reg_fn, "i%" PRIu64 ".userns", info->userns_inode) < 0)
                return log_oom_debug();

        r = json_variant_write_file_at(dir_fd, reg_fn, def, /* format_flags= */ 0, WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_ATOMIC);
        if (r < 0)
                return log_debug_errno(r, "Failed to write userns data to '%s' in registry: %m", reg_fn);

        link1_fn = strjoin("n", info->name, ".userns");
        if (!link1_fn) {
                r = log_oom_debug();
                goto fail;
        }

        r = linkat_replace(dir_fd, reg_fn, dir_fd, link1_fn);
        if (r < 0) {
                log_debug_errno(r, "Failed to link userns data to '%s' in registry: %m", link1_fn);
                goto fail;
        }

        if (uid_is_transient(info->start_uid)) {
                if (asprintf(&link2_fn, "u" UID_FMT ".userns", info->start_uid) < 0) {
                        r = log_oom_debug();
                        goto fail;
                }

                r = linkat_replace(dir_fd, reg_fn, dir_fd, link2_fn);
                if (r < 0) {
                        log_debug_errno(r, "Failed to link userns data to '%s' in registry: %m", link2_fn);
                        goto fail;
                }
        }

        if (gid_is_transient(info->start_gid)) {
                if (asprintf(&link3_fn, "g" GID_FMT ".userns", info->start_gid) < 0) {
                        r = log_oom_debug();
                        goto fail;
                }

                r = linkat_replace(dir_fd, reg_fn, dir_fd, link3_fn);
                if (r < 0) {
                        log_debug_errno(r, "Failed to link userns data to '%s' in registry: %m", link3_fn);
                        goto fail;
                }
        }

        if (asprintf(&uid_fn, "o" UID_FMT ".owns", info->owner) < 0) {
                r = log_oom_debug();
                goto fail;
        }

        if (mkdirat(dir_fd, uid_fn, 0755) < 0 && errno != EEXIST) {
                r = log_debug_errno(errno, "Failed to create per-UID subdir '%s' of registry: %m", uid_fn);
                goto fail;
        }

        if (asprintf(&owner_fn, "%s/i%" PRIu64 ".userns", uid_fn, info->userns_inode) < 0) {
                r = log_oom_debug();
                goto fail;
        }

        r = linkat_replace(dir_fd, reg_fn, dir_fd, owner_fn);
        if (r < 0) {
                log_debug_errno(r, "Failed to link userns data to '%s' in registry: %m", owner_fn);
                goto fail;
        }

        /* Store delegation files */
        FOREACH_ARRAY(delegate, info->delegates, info->n_delegates) {
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *delegate_def = NULL, *ancestor_array = NULL;
                _cleanup_free_ char *delegate_uid_fn = NULL, *delegate_gid_fn = NULL;

                if (asprintf(&delegate_uid_fn, "u" UID_FMT ".delegate", delegate->start_uid) < 0) {
                        r = log_oom_debug();
                        goto fail;
                }

                /* Check if this delegation already exists. If so, this is a recursive
                 * subdelegation: we need to preserve the chain of previous owners so that
                 * ownership can be restored when the current owner goes away. */
                _cleanup_(delegated_userns_info_done) DelegatedUserNamespaceInfo existing = DELEGATED_USER_NAMESPACE_INFO_NULL;

                r = userns_registry_load_delegation_by_uid(dir_fd, delegate->start_uid, &existing);
                if (r >= 0) {
                        /* Delegation file exists — append old owner to ancestor chain */
                        FOREACH_ARRAY(ancestor_userns, existing.ancestor_userns, existing.n_ancestor_userns) {
                                r = sd_json_variant_append_arrayb(
                                                &ancestor_array,
                                                SD_JSON_BUILD_UNSIGNED(*ancestor_userns));
                                if (r < 0)
                                        goto fail;
                        }

                        /* userns_registry_store() is also called to update existing entries in the registry
                         * in which case we don't need to update the ownership of the delegated UID ranges. */
                        if (delegate->userns_inode != existing.userns_inode) {
                                r = sd_json_variant_append_arrayb(
                                                &ancestor_array,
                                                SD_JSON_BUILD_UNSIGNED(existing.userns_inode));
                                if (r < 0)
                                        goto fail;
                        }

                } else if (r != -ENOENT) {
                        log_debug_errno(r, "Failed to load existing delegation for UID " UID_FMT ": %m", delegate->start_uid);
                        goto fail;
                }

                r = sd_json_buildo(
                                &delegate_def,
                                SD_JSON_BUILD_PAIR_UNSIGNED("userns", delegate->userns_inode),
                                SD_JSON_BUILD_PAIR_UNSIGNED("start", delegate->start_uid),
                                SD_JSON_BUILD_PAIR_UNSIGNED("startGid", delegate->start_gid),
                                SD_JSON_BUILD_PAIR_UNSIGNED("size", delegate->size),
                                SD_JSON_BUILD_PAIR_CONDITION(!!ancestor_array, "ancestorUserns", SD_JSON_BUILD_VARIANT(ancestor_array)));
                if (r < 0)
                        goto fail;

                r = json_variant_write_file_at(dir_fd, delegate_uid_fn, delegate_def, /* format_flags= */ 0, WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_ATOMIC);
                if (r < 0) {
                        log_debug_errno(r, "Failed to write delegation data to '%s' in registry: %m", delegate_uid_fn);
                        goto fail;
                }

                /* Create GID symlink pointing to the UID file */
                if (asprintf(&delegate_gid_fn, "g" GID_FMT ".delegate", delegate->start_gid) < 0) {
                        r = log_oom_debug();
                        goto fail;
                }

                r = linkat_replace(dir_fd, delegate_uid_fn, dir_fd, delegate_gid_fn);
                if (r < 0) {
                        log_debug_errno(r, "Failed to link delegation data to '%s' in registry: %m", delegate_gid_fn);
                        goto fail;
                }
        }

        return 0;

fail:
        if (reg_fn)
                (void) unlinkat(dir_fd, reg_fn, /* flags= */ 0);
        if (link1_fn)
                (void) unlinkat(dir_fd, link1_fn, /* flags= */ 0);
        if (link2_fn)
                (void) unlinkat(dir_fd, link2_fn, /* flags= */ 0);
        if (link3_fn)
                (void) unlinkat(dir_fd, link3_fn, /* flags= */ 0);
        if (owner_fn)
                (void) unlinkat(dir_fd, owner_fn, /* flags= */ 0);
        if (uid_fn)
                (void) unlinkat(dir_fd, uid_fn, AT_REMOVEDIR);

        /* Clean up any delegation files we created */
        FOREACH_ARRAY(delegate, info->delegates, info->n_delegates) {
                _cleanup_free_ char *delegate_uid_fn = NULL, *delegate_gid_fn = NULL;

                if (asprintf(&delegate_uid_fn, "u" UID_FMT ".delegate", delegate->start_uid) >= 0)
                        (void) unlinkat(dir_fd, delegate_uid_fn, /* flags= */ 0);

                if (asprintf(&delegate_gid_fn, "g" GID_FMT ".delegate", delegate->start_gid) >= 0)
                        (void) unlinkat(dir_fd, delegate_gid_fn, /* flags= */ 0);
        }

        return r;
}

int userns_registry_remove(int dir_fd, UserNamespaceInfo *info, IPCCleanup *ipc) {
        _cleanup_close_ int registry_fd = -EBADF;
        int ret = 0, r;

        assert(info);

        if (dir_fd < 0) {
                registry_fd = userns_registry_open_fd();
                if (registry_fd < 0)
                        return registry_fd;

                dir_fd = registry_fd;
        }

        _cleanup_free_ char *reg_fn = NULL;
        if (asprintf(&reg_fn, "i%" PRIu64 ".userns", info->userns_inode) < 0)
                return log_oom_debug();

        r = RET_NERRNO(unlinkat(dir_fd, reg_fn, 0));
        if (r < 0)
                RET_GATHER(ret, log_debug_errno(r, "Failed to remove %s: %m", reg_fn));

        _cleanup_free_ char *link1_fn = NULL;
        link1_fn = strjoin("n", info->name, ".userns");
        if (!link1_fn)
                return log_oom_debug();

        r = RET_NERRNO(unlinkat(dir_fd, link1_fn, 0));
        if (r < 0)
                RET_GATHER(ret, log_debug_errno(r, "Failed to remove %s: %m", link1_fn));

        if (uid_is_transient(info->start_uid)) {
                _cleanup_free_ char *link2_fn = NULL;

                if (asprintf(&link2_fn, "u" UID_FMT ".userns", info->start_uid) < 0)
                        return log_oom_debug();

                r = RET_NERRNO(unlinkat(dir_fd, link2_fn, 0));
                if (r < 0)
                        RET_GATHER(ret, log_debug_errno(r, "Failed to remove %s: %m", link2_fn));
        }

        if (gid_is_transient(info->start_gid)) {
                _cleanup_free_ char *link3_fn = NULL;

                if (asprintf(&link3_fn, "g" GID_FMT ".userns", info->start_gid) < 0)
                        return log_oom_debug();

                r = RET_NERRNO(unlinkat(dir_fd, link3_fn, 0));
                if (r < 0)
                        RET_GATHER(ret, log_debug_errno(r, "Failed to remove %s: %m", link3_fn));
        }

        _cleanup_free_ char *uid_fn = NULL;
        if (asprintf(&uid_fn, "o" UID_FMT ".owns", info->owner) < 0)
                return log_oom_debug();

        _cleanup_free_ char *owner_fn = NULL;
        if (asprintf(&owner_fn, "%s/i%" PRIu64 ".userns", uid_fn, info->userns_inode) < 0)
                return log_oom_debug();

        r = RET_NERRNO(unlinkat(dir_fd, owner_fn, 0));
        if (r < 0)
                RET_GATHER(ret, log_debug_errno(r, "Failed to remove %s: %m", owner_fn));

        r = RET_NERRNO(unlinkat(dir_fd, uid_fn, AT_REMOVEDIR));
        if (r < 0 && r != -ENOTEMPTY)
                RET_GATHER(ret, log_debug_errno(r, "Failed to remove %s: %m", uid_fn));

        /* Remove or restore delegation files */
        FOREACH_ARRAY(delegate, info->delegates, info->n_delegates) {
                /* Check if this delegation has ancestor user namespaces. If so, restore ownership to
                 * the last ancestor instead of removing the delegation file entirely. */
                _cleanup_(delegated_userns_info_done) DelegatedUserNamespaceInfo existing = DELEGATED_USER_NAMESPACE_INFO_NULL;

                r = userns_registry_load_delegation_by_uid(dir_fd, delegate->start_uid, &existing);
                if (r < 0) {
                        log_debug_errno(r,
                                        "Failed to load delegated UID range starting at "UID_FMT":"GID_FMT" for userns %"PRIu64": %m",
                                        delegate->start_uid, delegate->start_gid, delegate->userns_inode);
                        RET_GATHER(ret, r);
                        continue;
                }

                _cleanup_free_ char *delegate_uid_fn = NULL, *delegate_gid_fn = NULL;
                if (asprintf(&delegate_uid_fn, "u" UID_FMT ".delegate", delegate->start_uid) < 0)
                        return log_oom_debug();
                if (asprintf(&delegate_gid_fn, "g" GID_FMT ".delegate", delegate->start_gid) < 0)
                        return log_oom_debug();

                if (existing.n_ancestor_userns > 0) {
                        _cleanup_(sd_json_variant_unrefp) sd_json_variant *delegate_def = NULL, *ancestor_array = NULL;

                        /* Pop the last ancestor userns inode to become the new owner */
                        uint64_t new_owner = existing.ancestor_userns[existing.n_ancestor_userns - 1];

                        log_debug("Moving ownership of delegated UID range from %"PRIu64" to %"PRIu64".",
                                  delegate->userns_inode, new_owner);

                        /* Rebuild ancestor array without the last entry */
                        for (size_t j = 0; j + 1 < existing.n_ancestor_userns; j++) {
                                r = sd_json_variant_append_arrayb(
                                                &ancestor_array,
                                                SD_JSON_BUILD_UNSIGNED(existing.ancestor_userns[j]));
                                if (r < 0)
                                        return log_debug_errno(r, "Failed to append to JSON array: %m");
                        }

                        r = sd_json_buildo(
                                        &delegate_def,
                                        SD_JSON_BUILD_PAIR_UNSIGNED("userns", new_owner),
                                        SD_JSON_BUILD_PAIR_UNSIGNED("start", existing.start_uid),
                                        SD_JSON_BUILD_PAIR_UNSIGNED("startGid", existing.start_gid),
                                        SD_JSON_BUILD_PAIR_UNSIGNED("size", existing.size),
                                        SD_JSON_BUILD_PAIR_CONDITION(!!ancestor_array, "ancestorUserns", SD_JSON_BUILD_VARIANT(ancestor_array)));
                        if (r < 0)
                                return log_debug_errno(r, "Failed to build delegate JSON object: %m");

                        r = json_variant_write_file_at(dir_fd, delegate_uid_fn, delegate_def, /* format_flags= */ 0, WRITE_STRING_FILE_CREATE|WRITE_STRING_FILE_ATOMIC);
                        if (r < 0) {
                                RET_GATHER(ret, log_debug_errno(r, "Failed to write restored delegation data to '%s' in registry: %m", delegate_uid_fn));
                                continue;
                        }

                        /* The atomic write above replaced the UID file with a new inode, so the
                         * hardlink to the GID file is now broken. Re-create it to keep the two in
                         * sync. */
                        r = linkat_replace(dir_fd, delegate_uid_fn, dir_fd, delegate_gid_fn);
                        if (r < 0)
                                RET_GATHER(ret, log_debug_errno(r, "Failed to re-link '%s' to '%s' in registry: %m", delegate_uid_fn, delegate_gid_fn));

                        continue;
                }

                log_debug("Removing delegated UID range starting at "UID_FMT":"GID_FMT" for userns %"PRIu64 ".",
                          delegate->start_uid, delegate->start_gid, delegate->userns_inode);

                /* No ancestor chain — just remove the delegation files */
                r = RET_NERRNO(unlinkat(dir_fd, delegate_uid_fn, 0));
                if (r < 0)
                        RET_GATHER(ret, log_debug_errno(r, "Failed to remove %s: %m", delegate_uid_fn));
                else if (ipc)
                        /* The range is released for good now, hence remove the IPC objects of its UIDs/GIDs */
                        (void) ipc_cleanup_add(ipc, existing.start_uid, existing.start_gid, existing.size);

                r = RET_NERRNO(unlinkat(dir_fd, delegate_gid_fn, 0));
                if (r < 0)
                        RET_GATHER(ret, log_debug_errno(r, "Failed to remove %s: %m", delegate_gid_fn));
        }

        return ret;
}

bool userns_info_has_cgroup(UserNamespaceInfo *userns, uint64_t cgroup_id) {
        assert(userns);

        FOREACH_ARRAY(i, userns->cgroups, userns->n_cgroups)
                if (*i == cgroup_id)
                        return true;

        return false;
}

int userns_info_add_cgroup(UserNamespaceInfo *userns, uint64_t cgroup_id) {
        assert(userns);

        if (userns_info_has_cgroup(userns, cgroup_id))
                return 0;

        if (!GREEDY_REALLOC(userns->cgroups, userns->n_cgroups+1))
                return -ENOMEM;

        userns->cgroups[userns->n_cgroups++] = cgroup_id;
        return 1;
}

static int userns_destroy_cgroup(uint64_t cgroup_id) {
        _cleanup_close_ int cgroup_fd = -EBADF, parent_fd = -EBADF;
        int r;

        cgroup_fd = cg_cgroupid_open(/* cgroupfs_fd= */ -EBADF, cgroup_id);
        if (cgroup_fd == -ESTALE) {
                log_debug_errno(cgroup_fd, "Control group %" PRIu64 " already gone, ignoring.", cgroup_id);
                return 0;
        }
        if (cgroup_fd < 0)
                return log_debug_errno(cgroup_fd, "Failed to open cgroup %" PRIu64 ", ignoring: %m", cgroup_id);

        _cleanup_free_ char *path = NULL;
        r = fd_get_path(cgroup_fd, &path);
        if (r < 0)
                return log_debug_errno(r, "Failed to get path of cgroup %" PRIu64 ", ignoring: %m", cgroup_id);

        const char *e = path_startswith(path, "/sys/fs/cgroup/");
        if (!e)
                return log_debug_errno(SYNTHETIC_ERRNO(EPERM), "Got cgroup path that doesn't start with /sys/fs/cgroup/, refusing: %s", path);
        if (isempty(e))
                return log_debug_errno(SYNTHETIC_ERRNO(EPERM), "Got root cgroup path, which can't be right, refusing.");

        log_debug("Destroying cgroup %" PRIu64 " (%s)", cgroup_id, path);

        _cleanup_free_ char *fname = NULL;
        r = path_extract_filename(path, &fname);
        if (r < 0)
                return log_debug_errno(r, "Failed to extract name of cgroup %" PRIu64 ", ignoring: %m", cgroup_id);

        parent_fd = xopenat(cgroup_fd, "..", O_DIRECTORY);
        if (parent_fd < 0)
                return log_debug_errno(parent_fd, "Failed to open parent cgroup of %" PRIu64 ", ignoring: %m", cgroup_id);

        /* Safety check, never leave cgroupfs */
        r = fd_is_fs_type(parent_fd, CGROUP2_SUPER_MAGIC);
        if (r < 0)
                return log_debug_errno(r, "Failed to determine if parent directory of cgroup %" PRIu64 " is still a cgroup, ignoring: %m", cgroup_id);
        if (!r)
                return log_debug_errno(SYNTHETIC_ERRNO(EPERM), "Parent directory of cgroup %" PRIu64 " is not a cgroup, refusing.", cgroup_id);

        cgroup_fd = safe_close(cgroup_fd);

        r = rm_rf_child(parent_fd, fname, REMOVE_ONLY_DIRECTORIES|REMOVE_CHMOD);
        if (r < 0)
                log_debug_errno(r, "Failed to remove delegated cgroup %" PRIu64 ", ignoring: %m", cgroup_id);

        return 0;
}

int userns_info_remove_cgroups(UserNamespaceInfo *userns) {
        int ret = 0;

        assert(userns);

        FOREACH_ARRAY(c, userns->cgroups, userns->n_cgroups)
                RET_GATHER(ret, userns_destroy_cgroup(*c));

        userns->cgroups = mfree(userns->cgroups);
        userns->n_cgroups = 0;

        return ret;
}

int userns_info_add_netif(UserNamespaceInfo *userns, const char *netif) {
        int r;

        assert(userns);
        assert(netif);

        if (strv_contains(userns->netifs, netif))
                return 0;

        r = strv_extend(&userns->netifs, netif);
        if (r < 0)
                return r;

        return 1;
}

static int userns_destroy_netif(sd_netlink **rtnl, const char *name) {
        int r;

        assert(rtnl);
        assert(name);

        log_debug("Removing delegated network interface '%s'", name);

        if (!*rtnl) {
                r = sd_netlink_open(rtnl);
                if (r < 0)
                        return log_debug_errno(r, "Failed to connect to netlink: %m");
        }

        _cleanup_(sd_netlink_message_unrefp) sd_netlink_message *m = NULL;
        r = sd_rtnl_message_new_link(*rtnl, &m, RTM_DELLINK, /* ifindex= */ 0);
        if (r < 0)
                return r;

        r = sd_netlink_message_append_string(m, IFLA_IFNAME, name);
        if (r < 0)
                return r;

        r = sd_netlink_call(*rtnl, m, /* timeout= */ 0, /* ret= */ NULL);
        if (ERRNO_IS_NEG_DEVICE_ABSENT(r)) /* Already gone? */
                return 0;
        if (r < 0)
                return log_debug_errno(r, "Failed to remove interface %s: %m", name);

        return 1;
}

int userns_info_remove_netifs(UserNamespaceInfo *userns) {
        _cleanup_(sd_netlink_unrefp) sd_netlink *rtnl = NULL;
        int ret = 0;

        assert(userns);

        STRV_FOREACH(c, userns->netifs)
                RET_GATHER(ret, userns_destroy_netif(&rtnl, *c));

        userns->netifs = strv_free(userns->netifs);
        return ret;
}

bool userns_name_is_valid(const char *name) {

        /* Checks if the specified string is suitable as user namespace name. */

        if (isempty(name))
                return false;

        if (strlen(name) > NAME_MAX) /* before we use alloca(), let's check for size */
                return false;

        const char *f = strjoina("n", name, ".userns"); /* Make sure we can name our lookup symlink with this name */
        if (!filename_is_valid(f))
                return false;

        const char *u = strjoina("ns-", name, "-65535"); /* Make sure we can turn this into valid user names */
        if (!valid_user_group_name(u, /* flags= */ 0))
                return false;

        return true;
}

int userns_registry_per_uid(int dir_fd, uid_t owner) {
        _cleanup_close_ int registry_fd = -EBADF;
        int n = 0, r;

        if (dir_fd < 0) {
                registry_fd = userns_registry_open_fd();
                if (registry_fd < 0)
                        return registry_fd;

                dir_fd = registry_fd;
        }

        _cleanup_free_ char *uid_fn = NULL;
        if (asprintf(&uid_fn, "o" UID_FMT ".owns", owner) < 0)
                return log_oom_debug();

        _cleanup_free_ DirectoryEntries *de = NULL;

        r = readdir_all_at(dir_fd, uid_fn, RECURSE_DIR_IGNORE_DOT|RECURSE_DIR_MUST_BE_REGULAR, &de);
        if (r == -ENOENT)
                return 0;
        if (r < 0)
                return log_debug_errno(r, "Failed to enumerate contents of '%s' sub-directory: %m", uid_fn);

        FOREACH_ARRAY(i, de->entries, de->n_entries) {
                struct dirent *e = *i;

                if (!startswith(e->d_name, "i") || !endswith(e->d_name, ".userns"))
                        continue;

                n++;

                if (n == INT_MAX) /* overflow safety check, just in case */
                        break;
        }

        return n;
}

int userns_registry_delegation_uid_exists(int dir_fd, uid_t start) {
        _cleanup_free_ char *fn = NULL;

        assert(dir_fd >= 0);

        if (!uid_is_valid(start))
                return -ENOENT;

        if (start == 0)
                return true;

        if (asprintf(&fn, "u" UID_FMT ".delegate", start) < 0)
                return -ENOMEM;

        if (faccessat(dir_fd, fn, F_OK, AT_SYMLINK_NOFOLLOW) < 0)
                return errno == ENOENT ? false : -errno;

        return true;
}

int userns_registry_delegation_gid_exists(int dir_fd, gid_t start) {
        _cleanup_free_ char *fn = NULL;

        assert(dir_fd >= 0);

        if (!gid_is_valid(start))
                return -ENOENT;

        if (start == 0)
                return true;

        if (asprintf(&fn, "g" GID_FMT ".delegate", start) < 0)
                return -ENOMEM;

        if (faccessat(dir_fd, fn, F_OK, AT_SYMLINK_NOFOLLOW) < 0)
                return errno == ENOENT ? false : -errno;

        return true;
}

static int userns_registry_load_delegation(int dir_fd, const char *filename, DelegatedUserNamespaceInfo *ret) {

        static const sd_json_dispatch_field dispatch_table[] = {
                { "userns",         SD_JSON_VARIANT_UNSIGNED, sd_json_dispatch_uint64,        offsetof(DelegatedUserNamespaceInfo, userns_inode), SD_JSON_MANDATORY },
                { "start",          SD_JSON_VARIANT_UNSIGNED, sd_json_dispatch_uid_gid,       offsetof(DelegatedUserNamespaceInfo, start_uid),    SD_JSON_MANDATORY },
                { "startGid",       SD_JSON_VARIANT_UNSIGNED, sd_json_dispatch_uid_gid,       offsetof(DelegatedUserNamespaceInfo, start_gid),    0                 },
                { "size",           SD_JSON_VARIANT_UNSIGNED, sd_json_dispatch_uint32,        offsetof(DelegatedUserNamespaceInfo, size),         SD_JSON_MANDATORY },
                { "ancestorUserns", SD_JSON_VARIANT_ARRAY,    dispatch_ancestor_userns_array, 0,                                                  0                 },
                {}
        };

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
        _cleanup_close_ int registry_fd = -EBADF;
        int r;

        if (dir_fd < 0) {
                registry_fd = userns_registry_open_fd();
                if (registry_fd < 0)
                        return registry_fd;

                dir_fd = registry_fd;
        }

        r = sd_json_parse_file_at(/* f= */ NULL, dir_fd, filename, /* flags= */ 0, &v, /* reterr_line= */ NULL, /* reterr_column= */ NULL);
        if (r < 0)
                return r;

        _cleanup_(delegated_userns_info_done) DelegatedUserNamespaceInfo data = DELEGATED_USER_NAMESPACE_INFO_NULL;

        r = sd_json_dispatch(v, dispatch_table, /* flags= */ 0, &data);
        if (r < 0)
                return r;

        if (data.userns_inode == 0)
                return -EBADMSG;
        if (data.size == 0)
                return -EBADMSG;

        if (ret)
                *ret = TAKE_GENERIC(data, DelegatedUserNamespaceInfo, DELEGATED_USER_NAMESPACE_INFO_NULL);

        return 0;
}

int userns_registry_load_delegation_by_uid(int dir_fd, uid_t start, DelegatedUserNamespaceInfo *ret) {
        _cleanup_free_ char *fn = NULL;
        int r;

        if (!uid_is_valid(start))
                return -ENOENT;

        if (asprintf(&fn, "u" UID_FMT ".delegate", start) < 0)
                return -ENOMEM;

        _cleanup_(delegated_userns_info_done) DelegatedUserNamespaceInfo data = DELEGATED_USER_NAMESPACE_INFO_NULL;
        r = userns_registry_load_delegation(dir_fd, fn, &data);
        if (r < 0)
                return r;

        if (data.start_uid != start)
                return -EBADMSG;

        if (ret)
                *ret = TAKE_GENERIC(data, DelegatedUserNamespaceInfo, DELEGATED_USER_NAMESPACE_INFO_NULL);

        return 0;
}

int userns_registry_load_delegation_by_gid(int dir_fd, gid_t start, DelegatedUserNamespaceInfo *ret) {
        _cleanup_free_ char *fn = NULL;
        int r;

        if (!gid_is_valid(start))
                return -ENOENT;

        if (asprintf(&fn, "g" UID_FMT ".delegate", start) < 0)
                return -ENOMEM;

        _cleanup_(delegated_userns_info_done) DelegatedUserNamespaceInfo data = DELEGATED_USER_NAMESPACE_INFO_NULL;
        r = userns_registry_load_delegation(dir_fd, fn, &data);
        if (r < 0)
                return r;

        if (data.start_gid != start)
                return -EBADMSG;

        if (ret)
                *ret = TAKE_GENERIC(data, DelegatedUserNamespaceInfo, DELEGATED_USER_NAMESPACE_INFO_NULL);

        return 0;
}
