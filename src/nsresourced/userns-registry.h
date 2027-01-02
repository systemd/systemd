/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

struct userns_restrict_bpf;

#define USER_NAMESPACE_CGROUPS_DELEGATE_MAX 16U
#define USER_NAMESPACE_NETIFS_DELEGATE_MAX 16U
#define USER_NAMESPACE_DELEGATIONS_MAX 16U

typedef struct DelegatedUserNamespaceInfo {
        uint64_t userns_inode;
        uid_t start_uid;
        gid_t start_gid;
        uint32_t size;
        /* We track all the previous owners of the delegation so we can restore the previous owner of each
         * delegated range when a user namespace with delegated ranges is freed. */
        uint64_t *ancestor_userns;
        size_t n_ancestor_userns;
} DelegatedUserNamespaceInfo;

#define DELEGATED_USER_NAMESPACE_INFO_NULL (DelegatedUserNamespaceInfo) {       \
        .start_uid = UID_INVALID,                                               \
        .start_gid = GID_INVALID,                                               \
}

void delegated_userns_info_done(DelegatedUserNamespaceInfo *info);

typedef struct UserNamespaceInfo {
        uid_t owner;
        char *name;
        uint64_t userns_inode;
        uint64_t userns_id; /* Unique namespace identifier from NS_GET_ID, 0 if unavailable */
        uint32_t size;
        uid_t start_uid;
        uid_t target_uid;
        gid_t start_gid;
        gid_t target_gid;
        int setgroups_deny; /* Whether setgroups() is denied for this namespace via the BPF-LSM, so the
                             * denial can be re-established after a restart that reset the BPF maps.
                             * Negative in entries written before we recorded this, and stays that way
                             * when such an entry is updated, so the answer is never faked. */
        uint64_t *cgroups;
        size_t n_cgroups;
        char **netifs;
        DelegatedUserNamespaceInfo *delegates;
        size_t n_delegates;
} UserNamespaceInfo;

UserNamespaceInfo* userns_info_new(void);
UserNamespaceInfo* userns_info_free(UserNamespaceInfo *userns);

DEFINE_TRIVIAL_CLEANUP_FUNC(UserNamespaceInfo*, userns_info_free);

bool userns_info_has_cgroup(UserNamespaceInfo *userns, uint64_t cgroup_id);
int userns_info_add_cgroup(UserNamespaceInfo *userns, uint64_t cgroup_id);
int userns_info_remove_cgroups(UserNamespaceInfo *userns);

int userns_info_add_netif(UserNamespaceInfo *userns, const char *netif);
int userns_info_remove_netifs(UserNamespaceInfo *userns);

bool userns_name_is_valid(const char *name);

int userns_registry_open_fd(void);
int userns_registry_lock(int dir_fd);

int userns_registry_load_by_start_uid(int dir_fd, uid_t start, UserNamespaceInfo **ret);
int userns_registry_load_by_start_gid(int dir_fd, gid_t start, UserNamespaceInfo **ret);
int userns_registry_load_by_userns_inode(int dir_fd, uint64_t inode, UserNamespaceInfo **ret);
int userns_registry_load_by_name(int dir_fd, const char *name, UserNamespaceInfo **ret);

int userns_info_verify_fd(int userns_fd, const UserNamespaceInfo *info);

/* The UID/GID ranges whose IPC objects shall be removed and whose kernel keyrings shall be cleared, collected
 * so that we have to go through all of them only once. */
typedef struct IPCCleanup {
        UIDRange *uids;
        UIDRange *gids;
} IPCCleanup;

/* Releases all resources tied to a user namespace: removes BPF allowlist entries (if a bpf handle is
 * given), drops the corresponding fd from systemd's fdstore, removes cgroups and netifs recorded for
 * it, removes IPC objects owned by its transient UID/GID ranges, and unlinks the registry entry. The
 * caller must already hold the registry lock (e.g. via userns_registry_lock()). The _by_inode variant
 * loads the registry entry; prefer the _by_info variant where the caller already has it. If ipc is
 * non-NULL the removal of IPC objects is only queued in it, so that callers releasing multiple user
 * namespaces can remove them in one go, otherwise it happens right away. */
void userns_registry_release_by_info(struct userns_restrict_bpf *bpf, int dir_fd, UserNamespaceInfo *info, IPCCleanup *ipc);
void userns_registry_release_by_userns_inode(struct userns_restrict_bpf *bpf, int dir_fd, uint64_t inode, IPCCleanup *ipc);

typedef enum UserNamespaceReapStatus {
        USERNS_REAP_RELEASED,      /* Confirmed dead via its kernel id — registry entry released. */
        USERNS_REAP_ALIVE,         /* Still alive — left untouched. */
        USERNS_REAP_INDETERMINATE, /* Liveness couldn't be determined for this entry — it predates id
                                      tracking, or no entry is registered for the inode any more (e.g. a
                                      dead ancestor still referenced by a delegation chain). */
        USERNS_REAP_UNSUPPORTED,   /* Namespaces can't be looked up by id in this environment at all (old
                                      kernel, or not in the initial user namespace). Applies to every
                                      entry, so callers sweeping many of them can stop probing. */
        _USERNS_REAP_MAX,
        _USERNS_REAP_INVALID = -EINVAL,
} UserNamespaceReapStatus;

/* Probes the registered user namespace with the given inode for liveness via its recorded kernel
 * namespace id and, if it is authoritatively dead, releases its registry entry (restoring any ranges
 * it received via delegation to their ancestors). Returns a non-negative UserNamespaceReapStatus
 * describing what happened, or a negative errno on genuine failure. The caller must hold the registry
 * lock (or otherwise be free of concurrent writers). If ret_info is passed it receives the entry this
 * had to load anyway, so that callers that go on to work on the entry need not parse it a second time.
 * It is set to NULL whenever no entry survives the call. ipc is passed on to
 * userns_registry_release_by_info(). */
int userns_registry_reap_if_dead(struct userns_restrict_bpf *bpf, int dir_fd, uint64_t inode, IPCCleanup *ipc, UserNamespaceInfo **ret_info);

/* Queues removal of the IPC objects owned by the specified transient UID/GID range, unless it is allocated
 * from a delegated range. The caller must hold the registry lock. */
int userns_registry_queue_clean_ipc(int dir_fd, IPCCleanup *c, uid_t start_uid, gid_t start_gid, uint32_t size);

/* Removes the IPC objects and clears the kernel keyrings of all queued ranges, and empties the queue.
 * Suitable as cleanup handler. */
void ipc_cleanup_execute(IPCCleanup *c);

int userns_registry_store(int dir_fd, UserNamespaceInfo *info);
/* If ipc is non-NULL, also queues removal of the IPC objects owned by delegated ranges that are released for
 * good, i.e. not handed back to an ancestor. Pass NULL if the ranges were never verified to be mapped. */
int userns_registry_remove(int dir_fd, UserNamespaceInfo *info, IPCCleanup *ipc);

int userns_registry_name_exists(int dir_fd, const char *name);
int userns_registry_uid_exists(int dir_fd, uid_t start);
int userns_registry_gid_exists(int dir_fd, gid_t start);

int userns_registry_per_uid(int dir_fd, uid_t owner);

int userns_registry_delegation_uid_exists(int dir_fd, uid_t start);
int userns_registry_delegation_gid_exists(int dir_fd, gid_t start);
int userns_registry_load_delegation_by_uid(int dir_fd, uid_t start, DelegatedUserNamespaceInfo *ret);
int userns_registry_load_delegation_by_gid(int dir_fd, gid_t start, DelegatedUserNamespaceInfo *ret);
