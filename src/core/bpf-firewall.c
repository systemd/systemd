/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <linux/bpf.h>
#include <stdio.h>
#include <unistd.h>

#include "sd-event.h"

#include "alloc-util.h"
#include "bpf-firewall.h"
#include "bpf-program.h"
#include "errno-util.h"
#include "event-util.h"
#include "extract-word.h"
#include "fd-util.h"
#include "fdset.h"
#include "fs-util.h"
#include "hash-funcs.h"
#include "hashmap.h"
#include "in-addr-prefix-util.h"
#include "manager.h"
#include "memory-util.h"
#include "parse-util.h"
#include "serialize.h"
#include "set.h"
#include "string-util.h"
#include "strv.h"
#include "time-util.h"
#include "unit.h"
#include "virt.h"

/* How long to wait until checking whether the kernel detached the links of released cgroups, initially and at most */
#define ORPHANED_IP_FIREWALLS_INTERVAL_MIN_USEC (1 * USEC_PER_SEC)
#define ORPHANED_IP_FIREWALLS_INTERVAL_MAX_USEC (1 * USEC_PER_HOUR)

/* Summary of an IPAddressAllow= or IPAddressDeny= list */
typedef struct AccessItems {
        size_t n_ipv4;  /* Number of prefixes to add to the maps, zero if all addresses match anyway */
        size_t n_ipv6;
        bool any_ipv4;  /* Whether 0.0.0.0/0 is listed */
        bool any_ipv6;  /* Whether ::/0 is listed */
} AccessItems;

static bool access_items_isempty(const AccessItems *items) {
        assert(items);

        return items->n_ipv4 == 0 && items->n_ipv6 == 0 && !items->any_ipv4 && !items->any_ipv6;
}

static int bpf_firewall_count_access_items(Unit *u, bool allow, AccessItems *ret) {
        AccessItems items = {};
        int r;

        assert(u);
        assert(ret);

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
                                items.n_ipv4++;
                                if (a->prefixlen == 0)
                                        items.any_ipv4 = true;
                                break;

                        case AF_INET6:
                                items.n_ipv6++;
                                if (a->prefixlen == 0)
                                        items.any_ipv6 = true;
                                break;

                        default:
                                return -EAFNOSUPPORT;
                        }
        }

        /* If all addresses of a family match, the individual prefixes don't matter. Matching all addresses is
         * implemented with a flag rather than a map entry, because creating LPM tries requires CAP_BPF, and
         * "any" shall work without. */
        if (items.any_ipv4)
                items.n_ipv4 = 0;
        if (items.any_ipv6)
                items.n_ipv6 = 0;

        *ret = items;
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

/* The BPF links of the IP firewall of a cgroup that was released */
typedef struct OrphanedIPFirewall {
        uint64_t cgroup_id;
        FDSet *link_fds;
} OrphanedIPFirewall;

static OrphanedIPFirewall* orphaned_ip_firewall_free(OrphanedIPFirewall *o) {
        if (!o)
                return NULL;

        fdset_free(o->link_fds);
        return mfree(o);
}

DEFINE_TRIVIAL_CLEANUP_FUNC(OrphanedIPFirewall*, orphaned_ip_firewall_free);

DEFINE_PRIVATE_HASH_OPS_WITH_VALUE_DESTRUCTOR(
                orphaned_ip_firewall_hash_ops,
                uint64_t, uint64_hash_func, uint64_compare_func,
                OrphanedIPFirewall, orphaned_ip_firewall_free);

static bool bpf_link_is_detached(int fd);
static int on_sweep_orphaned_ip_firewalls(sd_event_source *s, uint64_t usec, void *userdata);

static int schedule_sweep_orphaned_ip_firewalls(Manager *m, usec_t interval) {
        int r;

        assert(m);

        r = event_reset_time_relative(
                        m->event,
                        &m->orphaned_ip_firewalls_event_source,
                        CLOCK_MONOTONIC,
                        interval,
                        /* accuracy= */ USEC_PER_SEC,
                        on_sweep_orphaned_ip_firewalls,
                        m,
                        SD_EVENT_PRIORITY_IDLE,
                        "orphaned-ip-firewalls",
                        /* force_reset= */ true);
        if (r < 0)
                return log_warning_errno(r, "bpf-firewall: Failed to schedule release of BPF links of released cgroups, ignoring: %m");

        m->orphaned_ip_firewalls_interval = interval;
        return 0;
}

static int on_sweep_orphaned_ip_firewalls(sd_event_source *s, uint64_t usec, void *userdata) {
        Manager *m = ASSERT_PTR(userdata);
        OrphanedIPFirewall *o;
        int fd;

        /* Closes the links the kernel detached because their cgroup is entirely gone */

        HASHMAP_FOREACH(o, m->orphaned_ip_firewalls) {
                FDSET_FOREACH(fd, o->link_fds)
                        if (bpf_link_is_detached(fd))
                                safe_close(fdset_remove(o->link_fds, fd));

                if (fdset_isempty(o->link_fds))
                        orphaned_ip_firewall_free(hashmap_remove(m->orphaned_ip_firewalls, &o->cgroup_id));
        }

        /* Sockets might keep the remaining ones around for long, hence check for them less and less often */
        if (!hashmap_isempty(m->orphaned_ip_firewalls))
                (void) schedule_sweep_orphaned_ip_firewalls(
                                m, MIN(m->orphaned_ip_firewalls_interval * 2, ORPHANED_IP_FIREWALLS_INTERVAL_MAX_USEC));

        return 0;
}

static int bpf_firewall_add_orphaned_link(Manager *m, uint64_t cgroup_id, int fd) {
        _cleanup_close_ int link_fd = ASSERT_FD(fd);
        OrphanedIPFirewall *o;
        int r;

        assert(m);

        /* Takes possession of the fd, also on failure */

        o = hashmap_get(m->orphaned_ip_firewalls, &cgroup_id);
        if (!o) {
                _cleanup_(orphaned_ip_firewall_freep) OrphanedIPFirewall *n = NULL;

                n = new(OrphanedIPFirewall, 1);
                if (!n)
                        return log_oom_warning();

                *n = (OrphanedIPFirewall) {
                        .cgroup_id = cgroup_id,
                        .link_fds = fdset_new(),
                };
                if (!n->link_fds)
                        return log_oom_warning();

                r = hashmap_ensure_put(&m->orphaned_ip_firewalls, &orphaned_ip_firewall_hash_ops, &n->cgroup_id, n);
                if (r < 0)
                        return log_warning_errno(r, "bpf-firewall: Failed to keep track of released cgroup, ignoring: %m");

                o = TAKE_PTR(n);
        }

        r = fdset_consume(o->link_fds, TAKE_FD(link_fd));
        if (r < 0)
                return log_warning_errno(r, "bpf-firewall: Failed to keep BPF link of released cgroup, ignoring: %m");

        /* The kernel detaches the links asynchronously, once the cgroup is removed and has no sockets anymore,
         * and doesn't notify us about it. Hence check a bit later, for everything released until then. */
        if (sd_event_source_get_enabled(m->orphaned_ip_firewalls_event_source, /* ret= */ NULL) <= 0 ||
            m->orphaned_ip_firewalls_interval > ORPHANED_IP_FIREWALLS_INTERVAL_MIN_USEC)
                (void) schedule_sweep_orphaned_ip_firewalls(m, ORPHANED_IP_FIREWALLS_INTERVAL_MIN_USEC);

        return 0;
}

void bpf_firewall_orphan_links(Manager *m, CGroupRuntime *crt) {
        assert(m);
        assert(crt);

        /* Called when the cgroup of a unit is released. Sockets may outlive the cgroup (e.g. if passed to
         * some other service or kept in the fdstore), and must remain subject to its firewall. But closing the
         * links would detach it, hence hand them over to the manager, which keeps them until the kernel
         * detached them on its own, once the last socket is gone. This also means that the links the unit
         * itself references always belong to its current cgroup. */

        if (crt->ip_bpf_ingress_link_fd >= 0)
                (void) bpf_firewall_add_orphaned_link(m, crt->cgroup_id, TAKE_FD(crt->ip_bpf_ingress_link_fd));
        if (crt->ip_bpf_egress_link_fd >= 0)
                (void) bpf_firewall_add_orphaned_link(m, crt->cgroup_id, TAKE_FD(crt->ip_bpf_egress_link_fd));

        /* The programs attached by older versions don't use links, and remain attached to the removed cgroup
         * without our help. */
        crt->legacy_ip_bpf_installed = set_free(crt->legacy_ip_bpf_installed);
}

void bpf_firewall_drop_orphaned_links(Manager *m, uint64_t cgroup_id) {
        assert(m);

        /* Called when a cgroup is realized. If it was released before but could not be removed, it is used
         * again now, and the previous firewall must not remain in effect for it. */

        orphaned_ip_firewall_free(hashmap_remove(m->orphaned_ip_firewalls, &cgroup_id));
}

int bpf_firewall_serialize_orphaned_links(Manager *m, FILE *f, FDSet *fds) {
        OrphanedIPFirewall *o;
        int fd;

        assert(m);
        assert(f);
        assert(fds);

        HASHMAP_FOREACH(o, m->orphaned_ip_firewalls)
                FDSET_FOREACH(fd, o->link_fds) {
                        int copy;

                        copy = fdset_put_dup(fds, fd);
                        if (copy < 0)
                                return log_error_errno(copy, "bpf-firewall: Failed to add BPF link to serialization set: %m");

                        (void) serialize_item_format(f, "orphaned-ip-bpf-link", "%" PRIu64 " %i", o->cgroup_id, copy);
                }

        return 0;
}

int bpf_firewall_deserialize_orphaned_link(Manager *m, const char *value, FDSet *fds) {
        _cleanup_free_ char *id = NULL;
        const char *p = ASSERT_PTR(value);
        uint64_t cgroup_id;
        int r, fd;

        assert(m);

        r = extract_first_word(&p, &id, /* separators= */ NULL, /* flags= */ 0);
        if (r < 0)
                return log_warning_errno(r, "bpf-firewall: Failed to parse serialized BPF link '%s', ignoring: %m", value);
        if (r == 0 || isempty(p))
                return log_warning_errno(SYNTHETIC_ERRNO(EINVAL), "bpf-firewall: Serialized BPF link '%s' is incomplete, ignoring.", value);

        r = safe_atou64(id, &cgroup_id);
        if (r < 0)
                return log_warning_errno(r, "bpf-firewall: Failed to parse cgroup ID '%s', ignoring: %m", id);

        fd = deserialize_fd(fds, p);
        if (fd < 0)
                return log_warning_errno(fd, "bpf-firewall: Failed to deserialize BPF link '%s', ignoring: %m", value);

        return bpf_firewall_add_orphaned_link(m, cgroup_id, fd);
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

static bool bpf_link_is_detached(int fd) {
        assert(fd >= 0);

        if (dlopen_bpf(LOG_DEBUG) < 0)
                return false;

        /* struct bpf_link_info contains a union, and compilers do not necessarily clear all of it (nor any
         * padding) with structured initialization. The kernel refuses the structure if anything beyond the
         * part it knows is non-zero, hence clear it explicitly. */
        struct bpf_link_info info;
        zero(info);
        uint32_t len = sizeof(info);

        if (sym_bpf_obj_get_info_by_fd(fd, &info, &len) != 0) {
                log_debug_errno(errno, "bpf-firewall: Failed to query BPF link, assuming it is still attached: %m");
                return false;
        }

        /* The kernel reports a zero cgroup ID for links it detached because the cgroup is entirely gone */
        return info.cgroup.cgroup_id == 0;
}

static int bpf_firewall_add_access_items(Unit *u, bool allow, const AccessItems *items, struct ip_firewall_bpf *obj) {
        int ipv4_map_fd, ipv6_map_fd, any_map_fd;
        uint8_t value = 1;

        assert(u);
        assert(items);
        assert(obj);

        ipv4_map_fd = sym_bpf_map__fd(allow ? obj->maps.sd_fw_allow4 : obj->maps.sd_fw_deny4);
        ipv6_map_fd = sym_bpf_map__fd(allow ? obj->maps.sd_fw_allow6 : obj->maps.sd_fw_deny6);
        any_map_fd = sym_bpf_map__fd(obj->maps.sd_fw_any);

        if (items->any_ipv4) {
                uint32_t key = allow ? IP_FIREWALL_ANY_IPV4_ALLOW : IP_FIREWALL_ANY_IPV4_DENY;

                if (sym_bpf_map_update_elem(any_map_fd, &key, &value, BPF_ANY) != 0)
                        return -errno;
        }

        if (items->any_ipv6) {
                uint32_t key = allow ? IP_FIREWALL_ANY_IPV6_ALLOW : IP_FIREWALL_ANY_IPV6_DENY;

                if (sym_bpf_map_update_elem(any_map_fd, &key, &value, BPF_ANY) != 0)
                        return -errno;
        }

        for (Unit *p = u; p; p = UNIT_GET_SLICE(p)) {
                struct in_addr_prefix *a;
                CGroupContext *cc;

                cc = unit_get_cgroup_context(p);
                if (!cc)
                        continue;

                SET_FOREACH(a, allow ? cc->ip_address_allow : cc->ip_address_deny)
                        switch (a->family) {

                        case AF_INET: {
                                if (items->any_ipv4)
                                        break;

                                struct ip_firewall_ipv4_key key = {
                                        .prefixlen = a->prefixlen,
                                };

                                memcpy(key.address, &a->address.in, sizeof(key.address));

                                if (sym_bpf_map_update_elem(ipv4_map_fd, &key, &value, BPF_ANY) != 0)
                                        return -errno;
                                break;
                        }

                        case AF_INET6: {
                                if (items->any_ipv6)
                                        break;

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
                const AccessItems *allow,
                const AccessItems *deny,
                int accounting_ingress_map_fd,
                int accounting_egress_map_fd,
                struct ip_firewall_bpf **ret) {

        _cleanup_(ip_firewall_bpf_freep) struct ip_firewall_bpf *obj = NULL;
        int r;

        assert(allow);
        assert(deny);
        assert(ret);

        obj = ip_firewall_bpf__open();
        if (!obj)
                return log_debug_errno(errno, "bpf-firewall: Failed to open BPF object: %m");

        const struct {
                struct bpf_map *map;
                size_t n_entries;
        } prefix_maps[] = {
                { obj->maps.sd_fw_allow4, allow->n_ipv4 },
                { obj->maps.sd_fw_allow6, allow->n_ipv6 },
                { obj->maps.sd_fw_deny4,  deny->n_ipv4  },
                { obj->maps.sd_fw_deny6,  deny->n_ipv6  },
        };

        /* Empty maps are not allowed, hence size them for at least one entry */
        FOREACH_ELEMENT(i, prefix_maps) {
                r = sym_bpf_map__set_max_entries(i->map, MAX(i->n_entries, 1u));
                if (r != 0)
                        return log_debug_errno(r, "bpf-firewall: Failed to resize BPF map '%s': %m", sym_bpf_map__name(i->map));

                if (i->n_entries > 0)
                        continue;

                /* Creating LPM tries requires CAP_BPF. An empty hash map with the same key matches nothing
                 * either, and may be created without, hence IPAccounting= and matching all addresses don't
                 * need CAP_BPF. */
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
                        /* allow= */ &(const AccessItems) {},
                        /* deny= */ &(const AccessItems) {},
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
        AccessItems allow = {}, deny = {};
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

                r = bpf_firewall_count_access_items(u, /* allow= */ true, &allow);
                if (r < 0)
                        return log_unit_error_errno(u, r, "bpf-firewall: Preparation of BPF allow maps failed: %m");

                r = bpf_firewall_count_access_items(u, /* allow= */ false, &deny);
                if (r < 0)
                        return log_unit_error_errno(u, r, "bpf-firewall: Preparation of BPF deny maps failed: %m");
        }

        bool access_enabled = !access_items_isempty(&allow) || !access_items_isempty(&deny);
        if (!access_enabled && !cc->ip_accounting) {
                bpf_firewall_detach(u, crt);
                return 0;
        }

        if (bpf_firewall_supported() <= 0) {
                bpf_firewall_unavailable(u, crt);
                return 0;
        }

        r = prepare_ip_firewall_bpf(
                        &allow,
                        &deny,
                        crt->ip_accounting_ingress_map_fd,
                        crt->ip_accounting_egress_map_fd,
                        &obj);
        if (r < 0)
                return log_unit_error_errno(u, r, "bpf-firewall: Failed to prepare BPF program: %m");

        if (access_enabled) {
                r = bpf_firewall_add_access_items(u, /* allow= */ true, &allow, obj);
                if (r < 0)
                        return log_unit_error_errno(u, r, "bpf-firewall: Failed to fill BPF allow maps: %m");

                r = bpf_firewall_add_access_items(u, /* allow= */ false, &deny, obj);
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
static bool bpf_link_is_detached(int fd) {
        /* We cannot query the links without libbpf, hence keep any we got passed */
        return false;
}

int bpf_firewall_supported(void) {
        return 0;
}

int bpf_firewall_compile(Unit *u) {
        AccessItems allow = {}, deny = {};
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
                r = bpf_firewall_count_access_items(u, /* allow= */ true, &allow);
                if (r < 0)
                        return log_unit_error_errno(u, r, "bpf-firewall: Preparation of BPF allow maps failed: %m");

                r = bpf_firewall_count_access_items(u, /* allow= */ false, &deny);
                if (r < 0)
                        return log_unit_error_errno(u, r, "bpf-firewall: Preparation of BPF deny maps failed: %m");
        }

        if (cc->ip_accounting || !access_items_isempty(&allow) || !access_items_isempty(&deny))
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
