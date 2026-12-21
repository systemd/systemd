/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <linux/bpf.h>
#include <stdio.h>
#include <unistd.h>

#include "alloc-util.h"
#include "bpf-firewall.h"
#include "bpf-program.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fs-util.h"
#include "in-addr-prefix-util.h"
#include "manager.h"
#include "memory-util.h"
#include "set.h"
#include "strv.h"
#include "unit.h"
#include "virt.h"

static int bpf_firewall_count_access_items(Unit *u, bool allow, size_t *ret_n_ipv4, size_t *ret_n_ipv6) {
        size_t n_ipv4 = 0, n_ipv6 = 0;
        int r;

        assert(u);
        assert(ret_n_ipv4);
        assert(ret_n_ipv6);

        /* Leaf nodes incorporate all IP access rules set on all their parent nodes. */

        for (Unit *p = u; p; p = UNIT_GET_SLICE(p)) {
                struct in_addr_prefix *a;
                CGroupContext *cc;
                Set *prefixes;
                bool *reduced;

                cc = unit_get_cgroup_context(p);
                if (!cc)
                        continue;

                prefixes = allow ? cc->ip_address_allow : cc->ip_address_deny;
                reduced = allow ? &cc->ip_address_allow_reduced : &cc->ip_address_deny_reduced;

                if (!*reduced) {
                        r = in_addr_prefixes_reduce(prefixes);
                        if (r < 0)
                                return r;

                        *reduced = true;
                }

                SET_FOREACH(a, prefixes)
                        switch (a->family) {

                        case AF_INET:
                                n_ipv4++;
                                break;

                        case AF_INET6:
                                n_ipv6++;
                                break;

                        default:
                                return -EAFNOSUPPORT;
                        }
        }

        *ret_n_ipv4 = n_ipv4;
        *ret_n_ipv6 = n_ipv6;
        return 0;
}

void bpf_firewall_detach(Unit *u, CGroupRuntime *crt) {
        static bool warned = false;
        int r;

        assert(u);
        assert(u->manager);
        assert(crt);

        /* Releasing the links detaches them */
        crt->ip_bpf_ingress_link_fd = safe_close(crt->ip_bpf_ingress_link_fd);
        crt->ip_bpf_egress_link_fd = safe_close(crt->ip_bpf_egress_link_fd);

        /* The programs attached by older versions have to be detached explicitly. If that fails (e.g.
         * because libbpf is not available), keep track of them, so that we can try again later. */
        r = bpf_program_detach_and_free_set(&crt->legacy_ip_bpf_installed);
        if (r < 0) {
                /* This is called whenever the firewall is compiled, hence warn only once */
                log_unit_full_errno(u, warned || MANAGER_IS_TEST_RUN(u->manager) ? LOG_DEBUG : LOG_WARNING, r,
                                    "bpf-firewall: Failed to detach the IP firewall attached by a previous version of the service manager, keeping it in place: %m");
                warned = true;
        }
}

static void bpf_firewall_unavailable(Unit *u, CGroupRuntime *crt) {
        static bool warned = false;

        assert(u);
        assert(u->manager);
        assert(crt);

        /* We cannot build our firewall (e.g. because libbpf went missing since the previous version of the
         * service manager attached one), hence keep the firewall attached so far in place: it implements
         * the configuration from back then, which is closer to the one requested now than no firewall. */
        if (crt->ip_bpf_ingress_link_fd >= 0 || crt->ip_bpf_egress_link_fd >= 0 ||
            !set_isempty(crt->legacy_ip_bpf_installed)) {
                /* This is called whenever the firewall is compiled, hence warn only once */
                log_unit_full(u, warned || MANAGER_IS_TEST_RUN(u->manager) ? LOG_DEBUG : LOG_WARNING,
                              "bpf-firewall: Cannot build the IP firewall and accounting BPF program, keeping the one attached previously in place.\n"
                              "(This warning is only shown for the first unit this applies to.)");
                warned = true;
        } else
                emit_bpf_firewall_warning(u);
}

#if BPF_FRAMEWORK
/* libbpf, clang and llc compile time dependencies are satisfied */

#include "bpf-link.h"
#include "bpf-util.h"
#include "ip-firewall-api.bpf.h"
#include "ip-firewall-skel.h"

static struct ip_firewall_bpf *ip_firewall_bpf_free(struct ip_firewall_bpf *obj) {
        ip_firewall_bpf__destroy(obj);
        return NULL;
}

DEFINE_TRIVIAL_CLEANUP_FUNC(struct ip_firewall_bpf *, ip_firewall_bpf_free);

static int bpf_firewall_add_access_items(Unit *u, bool allow, struct bpf_map *ipv4_map, struct bpf_map *ipv6_map) {
        int ipv4_map_fd, ipv6_map_fd;
        uint8_t value = 1;

        assert(u);
        assert(ipv4_map);
        assert(ipv6_map);

        ipv4_map_fd = sym_bpf_map__fd(ipv4_map);
        ipv6_map_fd = sym_bpf_map__fd(ipv6_map);

        for (Unit *p = u; p; p = UNIT_GET_SLICE(p)) {
                struct in_addr_prefix *a;
                CGroupContext *cc;

                cc = unit_get_cgroup_context(p);
                if (!cc)
                        continue;

                SET_FOREACH(a, allow ? cc->ip_address_allow : cc->ip_address_deny)
                        switch (a->family) {

                        case AF_INET: {
                                struct ip_firewall_ipv4_key key = {
                                        .prefixlen = a->prefixlen,
                                };

                                memcpy(key.address, &a->address.in, sizeof(key.address));

                                if (sym_bpf_map_update_elem(ipv4_map_fd, &key, &value, BPF_ANY) != 0)
                                        return -errno;
                                break;
                        }

                        case AF_INET6: {
                                struct ip_firewall_ipv6_key key = {
                                        .prefixlen = a->prefixlen,
                                };

                                memcpy(key.address, &a->address.in6, sizeof(key.address));

                                if (sym_bpf_map_update_elem(ipv6_map_fd, &key, &value, BPF_ANY) != 0)
                                        return -errno;
                                break;
                        }

                        default:
                                return -EAFNOSUPPORT;
                        }
        }

        return 0;
}

static int prepare_ip_firewall_bpf(
                size_t n_ipv4_allow,
                size_t n_ipv6_allow,
                size_t n_ipv4_deny,
                size_t n_ipv6_deny,
                int accounting_ingress_map_fd,
                int accounting_egress_map_fd,
                struct ip_firewall_bpf **ret) {

        _cleanup_(ip_firewall_bpf_freep) struct ip_firewall_bpf *obj = NULL;
        int r;

        assert(ret);

        obj = ip_firewall_bpf__open();
        if (!obj)
                return log_debug_errno(errno, "bpf-firewall: Failed to open BPF object: %m");

        const struct {
                struct bpf_map *map;
                size_t n_entries;
        } prefix_maps[] = {
                { obj->maps.sd_fw_allow4, n_ipv4_allow },
                { obj->maps.sd_fw_allow6, n_ipv6_allow },
                { obj->maps.sd_fw_deny4,  n_ipv4_deny  },
                { obj->maps.sd_fw_deny6,  n_ipv6_deny  },
        };

        /* Empty maps are not allowed, hence size them for at least one entry */
        FOREACH_ELEMENT(i, prefix_maps) {
                r = sym_bpf_map__set_max_entries(i->map, MAX(i->n_entries, 1u));
                if (r != 0)
                        return log_debug_errno(r, "bpf-firewall: Failed to resize BPF map '%s': %m", sym_bpf_map__name(i->map));

                if (i->n_entries > 0)
                        continue;

                /* Creating LPM tries requires CAP_BPF. An empty hash map with the same key matches nothing
                 * either, and may be created without, hence IPAccounting= alone doesn't need CAP_BPF. */
                r = sym_bpf_map__set_type(i->map, BPF_MAP_TYPE_HASH);
                if (r != 0)
                        return log_debug_errno(r, "bpf-firewall: Failed to change type of BPF map '%s': %m", sym_bpf_map__name(i->map));
        }

        /* Keep counting in the existing accounting maps, if there are any */
        if (accounting_ingress_map_fd >= 0) {
                r = sym_bpf_map__reuse_fd(obj->maps.sd_fw_acct_in, accounting_ingress_map_fd);
                if (r != 0)
                        return log_debug_errno(r, "bpf-firewall: Failed to reuse ingress accounting BPF map: %m");
        }

        if (accounting_egress_map_fd >= 0) {
                r = sym_bpf_map__reuse_fd(obj->maps.sd_fw_acct_out, accounting_egress_map_fd);
                if (r != 0)
                        return log_debug_errno(r, "bpf-firewall: Failed to reuse egress accounting BPF map: %m");
        }

        r = ip_firewall_bpf__load(obj);
        if (r != 0)
                return log_debug_errno(r, "bpf-firewall: Failed to load BPF object: %m");

        *ret = TAKE_PTR(obj);
        return 0;
}

int bpf_firewall_supported(void) {
        _cleanup_(ip_firewall_bpf_freep) struct ip_firewall_bpf *obj = NULL;
        static int supported = -1;
        int r;

        if (supported >= 0)
                return supported;

        if (bpf_program_supported() <= 0)
                return (supported = false);

        r = prepare_ip_firewall_bpf(
                        /* n_ipv4_allow= */ 0,
                        /* n_ipv6_allow= */ 0,
                        /* n_ipv4_deny= */ 0,
                        /* n_ipv6_deny= */ 0,
                        /* accounting_ingress_map_fd= */ -EBADF,
                        /* accounting_egress_map_fd= */ -EBADF,
                        &obj);
        if (r < 0)
                return (supported = false);

        return (supported = bpf_can_link_program(obj->progs.sd_fw_ingress));
}

static int dup_bpf_fd(int fd) {
        assert(fd >= 0);

        /* Takes a copy of an fd owned by a libbpf object, so that it survives the destruction of the object */
        return RET_NERRNO(fcntl(fd, F_DUPFD_CLOEXEC, 3));
}

int bpf_firewall_compile(Unit *u) {
        _cleanup_(ip_firewall_bpf_freep) struct ip_firewall_bpf *obj = NULL;
        _cleanup_close_ int ingress_prog_fd = -EBADF, egress_prog_fd = -EBADF,
                accounting_ingress_map_fd = -EBADF, accounting_egress_map_fd = -EBADF;
        size_t n_ipv4_allow = 0, n_ipv6_allow = 0, n_ipv4_deny = 0, n_ipv6_deny = 0;
        CGroupContext *cc;
        CGroupRuntime *crt;
        int r;

        assert(u);

        cc = unit_get_cgroup_context(u);
        if (!cc)
                return -EINVAL;

        crt = unit_get_cgroup_runtime(u);
        if (!crt)
                return -ESTALE;

        /* Note that when we compile a new firewall we first flush out the access maps and the BPF programs
         * themselves, but we reuse the accounting maps. That way the firewall in effect always maps to the
         * actual configuration, but we don't flush out the accounting unnecessarily */

        crt->ip_bpf_ingress_prog_fd = safe_close(crt->ip_bpf_ingress_prog_fd);
        crt->ip_bpf_egress_prog_fd = safe_close(crt->ip_bpf_egress_prog_fd);

        if (!cc->ip_accounting) {
                crt->ip_accounting_ingress_map_fd = safe_close(crt->ip_accounting_ingress_map_fd);
                crt->ip_accounting_egress_map_fd = safe_close(crt->ip_accounting_egress_map_fd);

                zero(crt->ip_accounting_extra);
        }

        if (u->type != UNIT_SLICE) {
                /* In inner nodes we only do accounting, we do not actually bother with access control. However,
                 * leaf nodes will incorporate all IP access rules set on all their parent nodes. This has the
                 * benefit that they can optionally cancel out system-wide rules. Since inner nodes can't contain
                 * processes this means that all configure IP access rules *will* take effect on processes, even
                 * though we never compile them for inner nodes. */

                r = bpf_firewall_count_access_items(u, /* allow= */ true, &n_ipv4_allow, &n_ipv6_allow);
                if (r < 0)
                        return log_unit_error_errno(u, r, "bpf-firewall: Preparation of BPF allow maps failed: %m");

                r = bpf_firewall_count_access_items(u, /* allow= */ false, &n_ipv4_deny, &n_ipv6_deny);
                if (r < 0)
                        return log_unit_error_errno(u, r, "bpf-firewall: Preparation of BPF deny maps failed: %m");
        }

        bool access_enabled = n_ipv4_allow > 0 || n_ipv6_allow > 0 || n_ipv4_deny > 0 || n_ipv6_deny > 0;
        if (!access_enabled && !cc->ip_accounting) {
                bpf_firewall_detach(u, crt);
                return 0;
        }

        if (bpf_firewall_supported() <= 0) {
                bpf_firewall_unavailable(u, crt);
                return 0;
        }

        r = prepare_ip_firewall_bpf(
                        n_ipv4_allow,
                        n_ipv6_allow,
                        n_ipv4_deny,
                        n_ipv6_deny,
                        crt->ip_accounting_ingress_map_fd,
                        crt->ip_accounting_egress_map_fd,
                        &obj);
        if (r < 0)
                return log_unit_error_errno(u, r, "bpf-firewall: Failed to prepare BPF program: %m");

        if (access_enabled) {
                r = bpf_firewall_add_access_items(u, /* allow= */ true, obj->maps.sd_fw_allow4, obj->maps.sd_fw_allow6);
                if (r < 0)
                        return log_unit_error_errno(u, r, "bpf-firewall: Failed to fill BPF allow maps: %m");

                r = bpf_firewall_add_access_items(u, /* allow= */ false, obj->maps.sd_fw_deny4, obj->maps.sd_fw_deny6);
                if (r < 0)
                        return log_unit_error_errno(u, r, "bpf-firewall: Failed to fill BPF deny maps: %m");
        }

        ingress_prog_fd = dup_bpf_fd(sym_bpf_program__fd(obj->progs.sd_fw_ingress));
        if (ingress_prog_fd < 0)
                return log_unit_error_errno(u, ingress_prog_fd, "bpf-firewall: Failed to duplicate BPF program fd: %m");

        egress_prog_fd = dup_bpf_fd(sym_bpf_program__fd(obj->progs.sd_fw_egress));
        if (egress_prog_fd < 0)
                return log_unit_error_errno(u, egress_prog_fd, "bpf-firewall: Failed to duplicate BPF program fd: %m");

        if (cc->ip_accounting && crt->ip_accounting_ingress_map_fd < 0) {
                accounting_ingress_map_fd = dup_bpf_fd(sym_bpf_map__fd(obj->maps.sd_fw_acct_in));
                if (accounting_ingress_map_fd < 0)
                        return log_unit_error_errno(u, accounting_ingress_map_fd, "bpf-firewall: Failed to duplicate BPF map fd: %m");
        }

        if (cc->ip_accounting && crt->ip_accounting_egress_map_fd < 0) {
                accounting_egress_map_fd = dup_bpf_fd(sym_bpf_map__fd(obj->maps.sd_fw_acct_out));
                if (accounting_egress_map_fd < 0)
                        return log_unit_error_errno(u, accounting_egress_map_fd, "bpf-firewall: Failed to duplicate BPF map fd: %m");
        }

        crt->ip_bpf_ingress_prog_fd = TAKE_FD(ingress_prog_fd);
        crt->ip_bpf_egress_prog_fd = TAKE_FD(egress_prog_fd);

        if (accounting_ingress_map_fd >= 0)
                crt->ip_accounting_ingress_map_fd = TAKE_FD(accounting_ingress_map_fd);
        if (accounting_egress_map_fd >= 0)
                crt->ip_accounting_egress_map_fd = TAKE_FD(accounting_egress_map_fd);

        return 0;
}

static int install_program(Unit *u, int cgroup_fd, const char *path, enum bpf_attach_type attach_type, int *prog_fd, int *link_fd) {
        _cleanup_close_ int new_link_fd = -EBADF;

        assert(u);
        assert(cgroup_fd >= 0);
        assert(path);
        assert(prog_fd);
        assert(link_fd);

        /* If there is no program to attach, keep the previous one: either bpf_firewall_compile() already
         * released it because the unit doesn't need a firewall anymore, or we could not build a new one. */
        if (*prog_fd < 0)
                return 0;

        new_link_fd = sym_bpf_link_create(*prog_fd, cgroup_fd, attach_type, /* opts= */ NULL);
        if (new_link_fd < 0)
                return log_unit_error_errno(u, errno, "bpf-firewall: Attaching %s BPF program to cgroup %s failed: %m",
                                            bpf_cgroup_attach_type_to_string(attach_type), path);

        /* The link references the program now. Release the previous link (which detaches its program) only
         * now that the new one is in place, so that there's no time window where neither program is attached.
         * (There will be a window where both are attached, but that's OK, since this is a security feature where
         * we rather want to lock down too much than too little.) */
        *prog_fd = safe_close(*prog_fd);
        close_and_replace(*link_fd, new_link_fd);
        return 0;
}

int bpf_firewall_read_accounting(int map_fd, uint64_t *ret_bytes, uint64_t *ret_packets) {
        uint64_t packets, bytes;
        uint32_t key;

        if (map_fd < 0)
                return -EBADF;

        /* We have a map fd, hence libbpf has been loaded already */

        if (ret_packets) {
                key = IP_FIREWALL_ACCOUNTING_PACKETS;
                if (sym_bpf_map_lookup_elem(map_fd, &key, &packets) != 0)
                        return -errno;
        }

        if (ret_bytes) {
                key = IP_FIREWALL_ACCOUNTING_BYTES;
                if (sym_bpf_map_lookup_elem(map_fd, &key, &bytes) != 0)
                        return -errno;
        }

        if (ret_packets)
                *ret_packets = packets;
        if (ret_bytes)
                *ret_bytes = bytes;

        return 0;
}

int bpf_firewall_reset_accounting(int map_fd) {
        uint64_t value = 0;

        if (map_fd < 0)
                return -EBADF;

        for (uint32_t key = 0; key < _IP_FIREWALL_ACCOUNTING_MAX; key++)
                if (sym_bpf_map_update_elem(map_fd, &key, &value, BPF_ANY) != 0)
                        return -errno;

        return 0;
}

#else /* ! BPF_FRAMEWORK */
int bpf_firewall_supported(void) {
        return 0;
}

int bpf_firewall_compile(Unit *u) {
        size_t n_ipv4_allow = 0, n_ipv6_allow = 0, n_ipv4_deny = 0, n_ipv6_deny = 0;
        CGroupContext *cc;
        CGroupRuntime *crt;
        int r;

        assert(u);

        cc = unit_get_cgroup_context(u);
        if (!cc)
                return -EINVAL;

        crt = unit_get_cgroup_runtime(u);
        if (!crt)
                return -ESTALE;

        /* Without the BPF framework there are no programs or maps of our own, but we can still attach custom
         * BPF programs. Warn if the unit configures anything we would need our own program for. */

        if (u->type != UNIT_SLICE) {
                r = bpf_firewall_count_access_items(u, /* allow= */ true, &n_ipv4_allow, &n_ipv6_allow);
                if (r < 0)
                        return log_unit_error_errno(u, r, "bpf-firewall: Preparation of BPF allow maps failed: %m");

                r = bpf_firewall_count_access_items(u, /* allow= */ false, &n_ipv4_deny, &n_ipv6_deny);
                if (r < 0)
                        return log_unit_error_errno(u, r, "bpf-firewall: Preparation of BPF deny maps failed: %m");
        }

        if (cc->ip_accounting || n_ipv4_allow > 0 || n_ipv6_allow > 0 || n_ipv4_deny > 0 || n_ipv6_deny > 0)
                bpf_firewall_unavailable(u, crt);
        else
                bpf_firewall_detach(u, crt);

        return 0;
}

static int install_program(Unit *u, int cgroup_fd, const char *path, enum bpf_attach_type attach_type, int *prog_fd, int *link_fd) {
        assert(prog_fd);
        assert(link_fd);
        assert(*prog_fd < 0);

        /* There's never a program of our own to attach, keep the one attached so far, see above. */
        return 0;
}

int bpf_firewall_read_accounting(int map_fd, uint64_t *ret_bytes, uint64_t *ret_packets) {
        return -EBADF;
}

int bpf_firewall_reset_accounting(int map_fd) {
        return -EBADF;
}
#endif

static int load_bpf_progs_from_fs_to_set(Unit *u, char **filter_paths, Set **set) {
        assert(set);

        set_clear(*set);

        STRV_FOREACH(bpf_fs_path, filter_paths) {
                _cleanup_(bpf_program_freep) BPFProgram *prog = NULL;
                int r;

                r = bpf_program_new_from_bpffs_path(*bpf_fs_path, &prog);
                if (r < 0)
                        return log_unit_error_errno(u, r, "bpf-firewall: Loading of BPF program %s failed: %m", *bpf_fs_path);

                r = set_ensure_consume(set, &bpf_program_hash_ops, TAKE_PTR(prog));
                if (r < 0)
                        return log_oom();
        }

        return 0;
}

int bpf_firewall_load_custom(Unit *u) {
        CGroupContext *cc;
        CGroupRuntime *crt;
        int r;

        assert(u);

        cc = unit_get_cgroup_context(u);
        if (!cc)
                return 0;
        crt = unit_get_cgroup_runtime(u);
        if (!crt)
                return 0;

        if (!(cc->ip_filters_ingress || cc->ip_filters_egress))
                return 0;

        if (bpf_program_supported() <= 0)
                return log_unit_debug_errno(u, SYNTHETIC_ERRNO(EOPNOTSUPP),
                                            "bpf-firewall: BPF firewalling not supported, cannot attach custom BPF programs.");

        r = load_bpf_progs_from_fs_to_set(u, cc->ip_filters_ingress, &crt->ip_bpf_custom_ingress);
        if (r < 0)
                return r;
        r = load_bpf_progs_from_fs_to_set(u, cc->ip_filters_egress, &crt->ip_bpf_custom_egress);
        if (r < 0)
                return r;

        return 0;
}

static int attach_custom_bpf_progs(Unit *u, const char *path, int attach_type, Set **set, Set **set_installed) {
        BPFProgram *prog;
        int r;

        assert(u);
        assert(set);
        assert(set_installed);

        set_clear(*set_installed);
        r = set_ensure_allocated(set_installed, &bpf_program_hash_ops);
        if (r < 0)
                return log_oom();

        SET_FOREACH_MOVE(prog, *set_installed, *set) {
                r = bpf_program_cgroup_attach(prog, attach_type, path, BPF_F_ALLOW_MULTI);
                if (r < 0)
                        return log_unit_error_errno(u, r, "bpf-firewall: Attaching custom egress BPF program to cgroup %s failed: %m", path);
        }
        return 0;
}

int bpf_firewall_install(Unit *u) {
        _cleanup_free_ char *path = NULL;
        _cleanup_close_ int cgroup_fd = -EBADF;
        CGroupContext *cc;
        CGroupRuntime *crt;
        int r;

        assert(u);

        cc = unit_get_cgroup_context(u);
        if (!cc)
                return -EINVAL;

        crt = unit_get_cgroup_runtime(u);
        if (!crt || !crt->cgroup_path)
                return -EOWNERDEAD;

        if (bpf_program_supported() <= 0)
                return log_unit_debug_errno(u, SYNTHETIC_ERRNO(EOPNOTSUPP),
                                            "bpf-firewall: BPF firewalling not supported, proceeding without.");

        r = cg_get_path(crt->cgroup_path, /* suffix= */ NULL, &path);
        if (r < 0)
                return log_unit_error_errno(u, r, "bpf-firewall: Failed to determine cgroup path: %m");

        cgroup_fd = xopenat(AT_FDCWD, path, O_DIRECTORY|O_RDONLY);
        if (cgroup_fd < 0)
                return log_unit_error_errno(u, cgroup_fd, "bpf-firewall: Failed to open cgroup %s: %m", path);

        r = install_program(u, cgroup_fd, path, BPF_CGROUP_INET_EGRESS, &crt->ip_bpf_egress_prog_fd, &crt->ip_bpf_egress_link_fd);
        if (r < 0)
                return r;

        r = install_program(u, cgroup_fd, path, BPF_CGROUP_INET_INGRESS, &crt->ip_bpf_ingress_prog_fd, &crt->ip_bpf_ingress_link_fd);
        if (r < 0)
                return r;

        /* And now that their replacements are in place, get rid of the programs attached by older versions,
         * which detaches them. If we couldn't build any, we keep them, see bpf_firewall_unavailable(). */
        if (crt->ip_bpf_ingress_link_fd >= 0 || crt->ip_bpf_egress_link_fd >= 0)
                crt->legacy_ip_bpf_installed = set_free(crt->legacy_ip_bpf_installed);

        r = attach_custom_bpf_progs(u, path, BPF_CGROUP_INET_EGRESS, &crt->ip_bpf_custom_egress, &crt->ip_bpf_custom_egress_installed);
        if (r < 0)
                return r;

        r = attach_custom_bpf_progs(u, path, BPF_CGROUP_INET_INGRESS, &crt->ip_bpf_custom_ingress, &crt->ip_bpf_custom_ingress_installed);
        if (r < 0)
                return r;

        return 0;
}

void emit_bpf_firewall_warning(Unit *u) {
        static bool warned = false;
        int r;

        assert(u);
        assert(u->manager);

        if (warned || MANAGER_IS_TEST_RUN(u->manager))
                return;

        r = bpf_program_supported();
        if (r == 0)
                r = -EOPNOTSUPP;
        if (r > 0)
                /* The kernel supports cgroup BPF programs, but we cannot build or load our own firewall */
                log_unit_warning(u, "unit configures an IP firewall, but the IP firewall BPF program cannot be built or loaded.\n"
                                 "(This warning is only shown for the first unit using IP firewalling.)");
        else {
                bool quiet = ERRNO_IS_NEG_PRIVILEGE(r) && detect_container() > 0;

                log_unit_full_errno(u, quiet ? LOG_DEBUG : LOG_WARNING, r,
                                    "unit configures an IP firewall, but %s.\n"
                                    "(This warning is only shown for the first unit using IP firewalling.)",
                                    getuid() != 0 ? "not running as root" :
                                    "the local system does not support BPF/cgroup firewalling");
        }
        warned = true;
}

void bpf_firewall_close(CGroupRuntime *crt) {
        assert(crt);

        crt->ip_accounting_ingress_map_fd = safe_close(crt->ip_accounting_ingress_map_fd);
        crt->ip_accounting_egress_map_fd = safe_close(crt->ip_accounting_egress_map_fd);

        crt->ip_bpf_ingress_prog_fd = safe_close(crt->ip_bpf_ingress_prog_fd);
        crt->ip_bpf_egress_prog_fd = safe_close(crt->ip_bpf_egress_prog_fd);
        crt->ip_bpf_ingress_link_fd = safe_close(crt->ip_bpf_ingress_link_fd);
        crt->ip_bpf_egress_link_fd = safe_close(crt->ip_bpf_egress_link_fd);

        crt->legacy_ip_bpf_installed = set_free(crt->legacy_ip_bpf_installed);

        crt->ip_bpf_custom_ingress = set_free(crt->ip_bpf_custom_ingress);
        crt->ip_bpf_custom_egress = set_free(crt->ip_bpf_custom_egress);
        crt->ip_bpf_custom_ingress_installed = set_free(crt->ip_bpf_custom_ingress_installed);
        crt->ip_bpf_custom_egress_installed = set_free(crt->ip_bpf_custom_egress_installed);
}
