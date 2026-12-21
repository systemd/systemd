/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdbool.h>
#include <stdint.h>
#include <sys/stat.h>

#include "sd-varlink.h"

#include "alloc-util.h"
#include "bpf-socket-ratelimit.h"
#include "cgroup.h"
#include "fd-util.h"
#include "log.h"
#include "lsm-util.h"
#include "manager.h"
#include "mkdir.h"
#include "path-util.h"
#include "serialize.h"
#include "string-util.h"
#include "strv.h"
#include "unit.h"
#include "user-util.h"
#include "varlink-util.h"

#if ENABLE_BPF_SOCKET_RATELIMIT
#include "bpf-link.h"
#include "bpf-util.h"
#include "socket-ratelimit-skel.h"

#define SOCKET_RATELIMIT_MAP_PIN_PREFIX "/sys/fs/bpf/systemd/socket-ratelimit"

static struct socket_ratelimit_bpf *socket_ratelimit_bpf_free(struct socket_ratelimit_bpf *obj) {
        socket_ratelimit_bpf__destroy(obj);
        return NULL;
}

DEFINE_TRIVIAL_CLEANUP_FUNC(struct socket_ratelimit_bpf*, socket_ratelimit_bpf_free);

bool bpf_socket_ratelimit_supported(void) {
        static int supported = -1;
        int r;

        if (supported >= 0)
                return supported;

        r = lsm_supported("bpf");
        if (r == -ENOPKG) {
                log_debug_errno(r, "bpf-socket-ratelimit: securityfs not mounted, BPF LSM support not available.");
                return (supported = false);
        }
        if (r < 0) {
                log_warning_errno(r, "bpf-socket-ratelimit: Can't determine whether the BPF LSM module is used: %m");
                return (supported = false);
        }
        if (r == 0) {
                log_info("bpf-socket-ratelimit: BPF LSM hook not enabled in the kernel, BPF LSM not supported.");
                return (supported = false);
        }

        if (dlopen_bpf(LOG_WARNING) < 0)
                return (supported = false);

        return (supported = bpf_kernel_has_kfunc("bpf_sock_read_xattr"));
}

int bpf_socket_ratelimit_get_user_map(Manager *m, uid_t uid) {
        _cleanup_close_ int fd = -EBADF, btf_fd = -EBADF;
        struct bpf_map_info info = {};
        uint32_t size = sizeof(info), id;
        int outer_fd, r;

        assert(m);
        assert(MANAGER_IS_SYSTEM(m));
        assert(uid_is_valid(uid));

        if (!m->socket_ratelimit)
                return -EOPNOTSUPP;

        outer_fd = sym_bpf_map__fd(m->socket_ratelimit->maps.socket_ratelimit_maps);
        if (sym_bpf_map_lookup_elem(outer_fd, &uid, &id) == 0)
                return RET_NERRNO(sym_bpf_map_get_fd_by_id(id));
        if (errno != ENOENT)
                return -errno;

        /* Preserve the template's BTF, including the spin lock in the value. A map created with only
         * matching key/value sizes cannot be used by the program's bpf_spin_lock() calls. */
        r = RET_NERRNO(sym_bpf_obj_get_info_by_fd(
                              sym_bpf_map__fd(m->socket_ratelimit->maps.socket_ratelimit_inner_map),
                              &info, &size));
        if (r < 0)
                return r;

        btf_fd = sym_bpf_btf_get_fd_by_id(info.btf_id);
        if (btf_fd < 0)
                return -errno;

        struct bpf_map_create_opts opts = {
                .sz = sizeof(opts),
                .map_flags = info.map_flags,
                .btf_fd = btf_fd,
                .btf_key_type_id = info.btf_key_type_id,
                .btf_value_type_id = info.btf_value_type_id,
        };

        fd = sym_bpf_map_create(info.type, "sd_notify_limit", info.key_size, info.value_size, info.max_entries, &opts);
        if (fd < 0)
                return -errno;

        r = RET_NERRNO(sym_bpf_map_update_elem(outer_fd, &uid, &fd, BPF_NOEXIST));
        if (r < 0)
                return r;

        return TAKE_FD(fd);
}

static int socket_ratelimit_acquire_user_map(void) {
        static const sd_json_dispatch_field dispatch_table[] = {
                { "mapFileDescriptor", _SD_JSON_VARIANT_TYPE_INVALID, sd_json_dispatch_uint, 0, SD_JSON_MANDATORY },
                {}
        };
        _cleanup_(sd_varlink_unrefp) sd_varlink *link = NULL;
        sd_json_variant *reply = NULL;
        const char *error_id;
        unsigned fd_index;
        int r;

        r = sd_varlink_connect_address(&link, "/run/systemd/io.systemd.Manager");
        if (r < 0)
                return r;

        r = sd_varlink_set_allow_fd_passing_input(link, true);
        if (r < 0)
                return r;

        r = sd_varlink_call(link, "io.systemd.Manager.GetSocketRateLimitMap", /* parameters= */ NULL, &reply, &error_id);
        if (r < 0)
                return r;
        if (error_id)
                return sd_varlink_error_to_errno(error_id, reply);

        r = sd_json_dispatch(reply, dispatch_table, SD_JSON_ALLOW_EXTENSIONS, &fd_index);
        if (r < 0)
                return r;

        return sd_varlink_take_fd(link, fd_index);
}

void bpf_socket_ratelimit_remove_user(Unit *u) {
        uid_t uid;
        int r;

        assert(u);

        if (!MANAGER_IS_SYSTEM(u->manager) || !u->manager->socket_ratelimit)
                return;

        if (!u->instance || !unit_has_name(u, strjoina("user@", u->instance, ".service")))
                return;

        /* UID 0's map is also used by PID 1 and must outlive user@0.service. */
        if (parse_uid(u->instance, &uid) < 0 || uid == 0)
                return;

        r = RET_NERRNO(sym_bpf_map_delete_elem(
                              sym_bpf_map__fd(u->manager->socket_ratelimit->maps.socket_ratelimit_maps), &uid));
        if (r < 0 && r != -ENOENT)
                log_unit_warning_errno(u, r, "Failed to remove user's socket rate limit map, ignoring: %m");
}

int bpf_socket_ratelimit_setup(Manager *m) {
        _cleanup_(socket_ratelimit_bpf_freep) struct socket_ratelimit_bpf *obj = NULL;
        _cleanup_(bpf_link_freep) struct bpf_link *link = NULL;
        struct bpf_map *map;
        int r;

        assert(m);

        r = dlopen_bpf(LOG_DEBUG);
        if (r < 0)
                return r;

        if (MANAGER_IS_USER(m)) {
                if (m->socket_ratelimit_map_fd >= 0)
                        return 0;

                r = socket_ratelimit_acquire_user_map();
                if (r < 0)
                        return r;

                m->socket_ratelimit_map_fd = r;
                return 0;
        }

        if (m->socket_ratelimit)
                return 0;

        if (!bpf_socket_ratelimit_supported())
                return 0;

        if (!sym_bpf_map_create)
                return -EOPNOTSUPP;

        obj = socket_ratelimit_bpf__open();
        if (!obj)
                return log_error_errno(errno, "bpf-socket-ratelimit: Failed to open BPF object: %m");

        (void) mkdir_p(SOCKET_RATELIMIT_MAP_PIN_PREFIX, 0755);

        map = sym_bpf_object__next_map(obj->obj, NULL);
        while (map) {
                const char *name = sym_bpf_map__name(map);

                if (!STR_IN_SET(name, "socket_ratelimit_flag_map", "socket_ratelimit_maps")) {
                        map = sym_bpf_object__next_map(obj->obj, map);
                        continue;
                }

                _cleanup_free_ char *fn = NULL;

                fn = path_join(SOCKET_RATELIMIT_MAP_PIN_PREFIX, name);
                if (!fn)
                        return log_oom();

                r = sym_bpf_map__set_pin_path(map, fn);
                if (r < 0)
                        return log_error_errno(r, "bpf-socket-ratelimit: Failed to set pin path to '%s': %m", fn);

                map = sym_bpf_object__next_map(obj->obj, map);
        }

        r = socket_ratelimit_bpf__load(obj);
        if (r != 0)
                return log_error_errno(r, "bpf-socket-ratelimit: Failed to load BPF object: %m");

        r = sym_bpf_object__pin_maps(obj->obj, NULL);
        if (r < 0)
                return log_error_errno(r, "bpf-socket-ratelimit: Failed to pin BPF maps: %m");

        link = sym_bpf_program__attach_lsm(obj->progs.sd_socket_ratelimit_send);
        r = bpf_get_error_translated(link);
        if (r != 0)
                return log_error_errno(r, "bpf-socket-ratelimit: Failed to attach '%s' LSM BPF program: %m",
                                       sym_bpf_program__name(obj->progs.sd_socket_ratelimit_send));
        obj->links.sd_socket_ratelimit_send = TAKE_PTR(link);

        link = sym_bpf_program__attach_lsm(obj->progs.sd_socket_ratelimit_bind);
        r = bpf_get_error_translated(link);
        if (r != 0)
                return log_error_errno(r, "bpf-socket-ratelimit: Failed to attach '%s' LSM BPF program: %m",
                                       sym_bpf_program__name(obj->progs.sd_socket_ratelimit_bind));
        obj->links.sd_socket_ratelimit_bind = TAKE_PTR(link);

        m->socket_ratelimit = TAKE_PTR(obj);

        r = bpf_socket_ratelimit_get_user_map(m, 0);
        if (r < 0) {
                m->socket_ratelimit = socket_ratelimit_bpf_free(m->socket_ratelimit);
                return r;
        }
        close_and_replace(m->socket_ratelimit_map_fd, r);

        m->initial_socket_ratelimit_send_link_fd = safe_close(m->initial_socket_ratelimit_send_link_fd);
        m->initial_socket_ratelimit_bind_link_fd = safe_close(m->initial_socket_ratelimit_bind_link_fd);

        return 0;
}

int bpf_socket_ratelimit_install(Unit *u, uint64_t interval, uint64_t burst) {
        /* Match the BPF layout also on architectures with 32-bit alignment for uint64_t. */
        struct {
                uint32_t lock;
                uint64_t interval _align_(8);
                uint32_t burst;
                uint32_t num;
                uint64_t begin;
        } value = {
                .interval = interval,
                .burst = burst,
        };
        CGroupRuntime *crt;
        int r;

        assert(u);

        if (u->manager->socket_ratelimit_map_fd < 0)
                return 0;

        crt = unit_get_cgroup_runtime(u);
        if (!crt)
                return 0;

        if (crt->cgroup_id == 0)
                return 0;

        uint64_t key = crt->cgroup_id;
        r = RET_NERRNO(sym_bpf_map_update_elem(u->manager->socket_ratelimit_map_fd, &key, &value, BPF_NOEXIST));
        if (r == -EEXIST)
                return 0;
        if (r < 0)
                return log_unit_error_errno(u, r, "bpf-socket-ratelimit: Failed to add cgroup to rate limit map: %m");

        return 0;
}

int bpf_socket_ratelimit_cleanup(Unit *u) {
        CGroupRuntime *crt;

        assert(u);
        assert(u->manager);

        if (u->manager->socket_ratelimit_map_fd < 0)
                return 0;

        crt = unit_get_cgroup_runtime(u);
        if (!crt)
                return 0;

        if (crt->cgroup_id == 0)
                return 0;

        if (sym_bpf_map_delete_elem(u->manager->socket_ratelimit_map_fd, &crt->cgroup_id) != 0 && errno != ENOENT)
                return log_unit_debug_errno(u, errno, "bpf-socket-ratelimit: Failed to remove cgroup from rate limit map: %m");

        return 0;
}

void bpf_socket_ratelimit_destroy(struct socket_ratelimit_bpf *obj) {
        socket_ratelimit_bpf__destroy(obj);
}

int bpf_socket_ratelimit_serialize(Manager *m, FILE *f, FDSet *fds) {
        int r;

        assert(m);
        assert(f);
        assert(fds);

        if (m->socket_ratelimit_map_fd >= 0) {
                r = serialize_fd(f, fds, "socket-ratelimit-map-fd", m->socket_ratelimit_map_fd);
                if (r < 0)
                        return r;
        }

        if (!m->socket_ratelimit)
                return 0;

        r = bpf_serialize_link(f, fds, "socket-ratelimit-bind-fd", m->socket_ratelimit->links.sd_socket_ratelimit_bind);
        if (r < 0)
                return r;

        return bpf_serialize_link(f, fds, "socket-ratelimit-send-fd", m->socket_ratelimit->links.sd_socket_ratelimit_send);
}

#else /* ! ENABLE_BPF_SOCKET_RATELIMIT */

int bpf_socket_ratelimit_get_user_map(Manager *m, uid_t uid) {
        return -EOPNOTSUPP;
}

void bpf_socket_ratelimit_remove_user(Unit *u) {
}

bool bpf_socket_ratelimit_supported(void) {
        return false;
}

int bpf_socket_ratelimit_setup(Manager *m) {
        return 0;
}

int bpf_socket_ratelimit_install(Unit *u, uint64_t interval, uint64_t burst) {
        return 0;
}

int bpf_socket_ratelimit_cleanup(Unit *u) {
        return 0;
}

void bpf_socket_ratelimit_destroy(struct socket_ratelimit_bpf *obj) {
}

int bpf_socket_ratelimit_serialize(Manager *m, FILE *f, FDSet *fds) {
        return 0;
}

#endif
