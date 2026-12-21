/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fnmatch.h>
#include <linux/bpf.h>
#include <sys/stat.h>

#include "alloc-util.h"
#include "bpf-devices.h"
#include "bpf-program.h"
#include "cgroup.h"
#include "devnum-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "fs-util.h"
#include "log.h"
#include "manager.h"
#include "nulstr-util.h"
#include "parse-util.h"
#include "path-util.h"
#include "stat-util.h"
#include "string-util.h"
#include "unit.h"
#include "virt.h"

/* Ensure the high level flags we use and the low-level BPF flags exposed on the kernel are defined the same way */
assert_cc((unsigned) BPF_DEVCG_ACC_MKNOD == (unsigned) CGROUP_DEVICE_MKNOD);
assert_cc((unsigned) BPF_DEVCG_ACC_READ  == (unsigned) CGROUP_DEVICE_READ);
assert_cc((unsigned) BPF_DEVCG_ACC_WRITE == (unsigned) CGROUP_DEVICE_WRITE);

void bpf_devices_allow_list_done(BPFDeviceAllowList *l) {
        assert(l);

        l->rules = mfree(l->rules);
        l->n_rules = 0;
}

static int allow_list_device_pattern(
                BPFDeviceAllowList *l,
                char type,
                unsigned major,
                unsigned minor,
                CGroupDevicePermissions p) {

        assert(l);
        assert(IN_SET(type, 'b', 'c'));

        /* A device can be listed multiple times, merge the permissions in that case */
        FOREACH_ARRAY(rule, l->rules, l->n_rules)
                if (rule->type == type && rule->major == major && rule->minor == minor) {
                        rule->permissions |= p;
                        return 1;
                }

        if (!GREEDY_REALLOC(l->rules, l->n_rules + 1))
                return log_oom();

        l->rules[l->n_rules++] = (BPFDeviceRule) {
                .type = type,
                .major = major,
                .minor = minor,
                .permissions = p,
        };

        return 1; /* return 1 → we did something */
}

int bpf_devices_allow_list_device(
                BPFDeviceAllowList *l,
                const char *node,
                CGroupDevicePermissions p) {

        mode_t mode;
        dev_t rdev;
        int r;

        assert(l);
        assert(node);
        assert(p >= 0 && p < _CGROUP_DEVICE_PERMISSIONS_MAX);

        log_trace("%s: %s %s", __func__, node, cgroup_device_permissions_to_string(p));

        /* Some special handling for /dev/block/%u:%u, /dev/char/%u:%u, /run/systemd/inaccessible/chr and
         * /run/systemd/inaccessible/blk paths. Instead of stat()ing these we parse out the major/minor directly. This
         * means clients can use these path without the device node actually around */
        r = device_path_parse_major_minor(node, &mode, &rdev);
        if (r < 0) {
                if (r != -ENODEV)
                        return log_warning_errno(r, "Couldn't parse major/minor from device path '%s': %m", node);

                struct stat st;
                if (stat(node, &st) < 0) {
                        if (errno == ENOENT) {
                                log_debug_errno(errno, "Device '%s' does not exist, skipping.", node);
                                return 0; /* returning 0 means → skipped */
                        }

                        return log_warning_errno(errno, "Couldn't stat device %s: %m", node);
                }

                r = stat_verify_device_node(&st);
                if (r < 0)
                        return log_warning_errno(r, "'%s' is not a device node.", node);

                mode = st.st_mode;
                rdev = (dev_t) st.st_rdev;
        }

        return allow_list_device_pattern(l, S_ISCHR(mode) ? 'c' : 'b', major(rdev), minor(rdev), p);
}

int bpf_devices_allow_list_major(
                BPFDeviceAllowList *l,
                const char *name,
                char type,
                CGroupDevicePermissions permissions) {

        unsigned major;
        int r;

        assert(l);
        assert(name);
        assert(IN_SET(type, 'b', 'c'));
        assert(permissions >= 0 && permissions < _CGROUP_DEVICE_PERMISSIONS_MAX);

        if (streq(name, "*"))
                /* If the name is a wildcard, then apply this list to all devices of this type */
                return allow_list_device_pattern(l, type, /* major= */ UINT_MAX, /* minor= */ UINT_MAX, permissions);

        if (safe_atou(name, &major) >= 0 && DEVICE_MAJOR_VALID(major))
                /* The name is numeric and suitable as major. In that case, let's take its major, and create
                 * the entry directly. */
                return allow_list_device_pattern(l, type, major, /* minor= */ UINT_MAX, permissions);

        _cleanup_fclose_ FILE *f = NULL;
        bool good = false, any = false;

        f = fopen("/proc/devices", "re");
        if (!f)
                return log_warning_errno(errno, "Cannot open /proc/devices to resolve %s: %m", name);

        for (;;) {
                _cleanup_free_ char *line = NULL;
                char *w, *p;

                r = read_line(f, LONG_LINE_MAX, &line);
                if (r < 0)
                        return log_warning_errno(r, "Failed to read /proc/devices: %m");
                if (r == 0)
                        break;

                if (type == 'c' && streq(line, "Character devices:")) {
                        good = true;
                        continue;
                }

                if (type == 'b' && streq(line, "Block devices:")) {
                        good = true;
                        continue;
                }

                if (isempty(line)) {
                        good = false;
                        continue;
                }

                if (!good)
                        continue;

                p = strstrip(line);

                w = strpbrk(p, WHITESPACE);
                if (!w)
                        continue;
                *w = 0;

                r = safe_atou(p, &major);
                if (r < 0)
                        continue;
                if (major <= 0)
                        continue;

                w++;
                w += strspn(w, WHITESPACE);

                if (fnmatch(name, w, 0) != 0)
                        continue;

                r = allow_list_device_pattern(l, type, major, /* minor= */ UINT_MAX, permissions);
                if (r < 0)
                        return r;
                if (r > 0)
                        any = true;
        }

        if (!any)
                return log_debug_errno(SYNTHETIC_ERRNO(ENOENT),
                                       "Device allow list pattern \"%s\" did not match anything.", name);

        return any;
}

int bpf_devices_allow_list_static(BPFDeviceAllowList *l) {

        static const char auto_devices[] =
                "/dev/null\0" "rwm\0"
                "/dev/zero\0" "rwm\0"
                "/dev/full\0" "rwm\0"
                "/dev/random\0" "rwm\0"
                "/dev/urandom\0" "rwm\0"
                "/dev/tty\0" "rwm\0"
                "/dev/ptmx\0" "rwm\0"
                /* Allow /run/systemd/inaccessible/{chr,blk} devices for mapping InaccessiblePaths */
                "/run/systemd/inaccessible/chr\0" "rwm\0"
                "/run/systemd/inaccessible/blk\0" "rwm\0";
        int r = 0, k;

        NULSTR_FOREACH_PAIR(node, acc, auto_devices) {
                k = bpf_devices_allow_list_device(l, node, cgroup_device_permissions_from_string(acc));
                if ((r >= 0 && k < 0) || (r >= 0 && k > 0))
                        r = k;
        }

        /* PTS (/dev/pts) devices may not be duplicated, but accessed */
        k = bpf_devices_allow_list_major(l, "pts", 'c', CGROUP_DEVICE_READ|CGROUP_DEVICE_WRITE);
        if ((r >= 0 && k < 0) || (r >= 0 && k > 0))
                r = k;

        return r;
}

#if BPF_FRAMEWORK
/* libbpf, clang and llc compile time dependencies are satisfied */

#include "bpf-link.h"
#include "bpf-util.h"
#include "devices-api.bpf.h"
#include "devices-skel.h"

static struct devices_bpf *devices_bpf_free(struct devices_bpf *obj) {
        devices_bpf__destroy(obj);
        return NULL;
}

DEFINE_TRIVIAL_CLEANUP_FUNC(struct devices_bpf *, devices_bpf_free);

static int prepare_devices_bpf(const BPFDeviceAllowList *l, struct devices_bpf **ret) {
        _cleanup_(devices_bpf_freep) struct devices_bpf *obj = NULL;
        int r, map_fd;

        assert(l);
        assert(ret);

        obj = devices_bpf__open();
        if (!obj)
                return log_debug_errno(errno, "bpf-devices: Failed to open BPF object: %m");

        r = sym_bpf_map__set_max_entries(obj->maps.sd_devallow, MAX(l->n_rules, 1u));
        if (r != 0)
                return log_debug_errno(r, "bpf-devices: Failed to resize BPF map '%s': %m",
                                       sym_bpf_map__name(obj->maps.sd_devallow));

        r = devices_bpf__load(obj);
        if (r != 0)
                return log_debug_errno(r, "bpf-devices: Failed to load BPF object: %m");

        map_fd = sym_bpf_map__fd(obj->maps.sd_devallow);

        FOREACH_ARRAY(rule, l->rules, l->n_rules) {
                struct device_rule_key key = {
                        .type = rule->type == 'c' ? BPF_DEVCG_DEV_CHAR : BPF_DEVCG_DEV_BLOCK,
                        .major = rule->major == UINT_MAX ? DEVICE_RULE_ANY : rule->major,
                        .minor = rule->minor == UINT_MAX ? DEVICE_RULE_ANY : rule->minor,
                };
                uint32_t access = rule->permissions;

                if (sym_bpf_map_update_elem(map_fd, &key, &access, BPF_ANY) != 0)
                        return log_debug_errno(errno, "bpf-devices: Failed to update BPF map '%s': %m",
                                               sym_bpf_map__name(obj->maps.sd_devallow));
        }

        *ret = TAKE_PTR(obj);
        return 0;
}

int bpf_devices_supported(void) {
        _cleanup_(devices_bpf_freep) struct devices_bpf *obj = NULL;
        static int supported = -1;
        int r;

        if (supported >= 0)
                return supported;

        if (dlopen_bpf(LOG_WARNING) < 0)
                return (supported = false);

        r = prepare_devices_bpf(&(const BPFDeviceAllowList) {}, &obj);
        if (r < 0)
                return (supported = false);

        return (supported = bpf_can_link_program(obj->progs.sd_devices));
}

int bpf_devices_install(const BPFDeviceAllowList *l, const char *cgroup_path, int *link_fd) {
        _cleanup_(devices_bpf_freep) struct devices_bpf *obj = NULL;
        _cleanup_free_ char *path = NULL;
        _cleanup_close_ int cgroup_fd = -EBADF, new_link_fd = -EBADF;
        int r;

        assert(cgroup_path);
        assert(link_fd);

        if (!l) {
                *link_fd = safe_close(*link_fd);
                return 0;
        }

        if (bpf_devices_supported() <= 0)
                return log_debug_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "bpf-devices: BPF device control is not supported.");

        r = prepare_devices_bpf(l, &obj);
        if (r < 0)
                return r;

        r = cg_get_path(cgroup_path, /* suffix= */ NULL, &path);
        if (r < 0)
                return log_debug_errno(r, "bpf-devices: Failed to determine cgroup path: %m");

        cgroup_fd = xopenat(AT_FDCWD, path, O_DIRECTORY|O_RDONLY);
        if (cgroup_fd < 0)
                return log_debug_errno(cgroup_fd, "bpf-devices: Failed to open cgroup %s: %m", empty_to_root(cgroup_path));

        new_link_fd = sym_bpf_link_create(sym_bpf_program__fd(obj->progs.sd_devices), cgroup_fd, BPF_CGROUP_DEVICE, /* opts= */ NULL);
        if (new_link_fd < 0)
                return log_debug_errno(errno, "bpf-devices: Attaching device control BPF program to cgroup %s failed: %m",
                                       empty_to_root(cgroup_path));

        /* Release the previous filter (which detaches it) only now that the new one is in place */
        close_and_replace(*link_fd, new_link_fd);
        return 0;
}

#else /* ! BPF_FRAMEWORK */
int bpf_devices_supported(void) {
        return 0;
}

int bpf_devices_install(const BPFDeviceAllowList *l, const char *cgroup_path, int *link_fd) {
        assert(link_fd);

        if (!l) {
                *link_fd = safe_close(*link_fd);
                return 0;
        }

        return log_debug_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                               "bpf-devices: Failed to install; BPF programs built from source code are not supported.");
}
#endif

void emit_bpf_devices_warning(Unit *u) {
        static bool warned_keep = false, warned_open = false;
        CGroupRuntime *crt;
        int r;

        assert(u);
        assert(u->manager);

        /* Called if we cannot build or load our own device control program, because the kernel lacks
         * cgroup BPF support, libbpf is missing, or loading the program fails. If a device ACL was attached
         * to the cgroup before (possibly by an older version of the service manager), we keep it in place,
         * since it is closer to what is requested than no ACL at all. We warn once for either case, since a
         * unit that fails open shouldn't go unnoticed just because some other unit kept its ACL. */

        crt = unit_get_cgroup_runtime(u);
        bool keep = crt && (crt->bpf_device_control_link_fd >= 0 || crt->legacy_bpf_device_control_installed);
        bool *warned = keep ? &warned_keep : &warned_open;

        if (*warned || MANAGER_IS_TEST_RUN(u->manager))
                return;

        /* Lacking the privileges for BPF is expected in user managers and containers, hence don't complain
         * loudly there */
        r = bpf_program_supported();
        bool quiet = ERRNO_IS_NEG_PRIVILEGE(r) && (MANAGER_IS_USER(u->manager) || detect_container() > 0);

        log_unit_full(u, quiet ? LOG_DEBUG : LOG_WARNING,
                      "Unit configures device ACL, but the BPF device control program cannot be built or loaded.\n"
                      "%s\n"
                      "(This warning is only shown for the first loaded unit this applies to.)",
                      keep ? "Keeping the device ACL attached previously in place." :
                             "Proceeding WITHOUT applying ACL (all devices will be accessible)!");
        *warned = true;
}
