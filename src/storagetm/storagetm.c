/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdlib.h>
#include <sys/file.h>
#include <unistd.h>

#include "sd-event.h"
#include "sd-json.h"
#include "sd-netlink.h"

#include "alloc-util.h"
#include "blockdev-list.h"
#include "blockdev-util.h"
#include "build.h"
#include "creds-util.h"
#include "daemon-util.h"
#include "device-private.h"
#include "device-util.h"
#include "dlopen-note.h"
#include "fd-util.h"
#include "fs-util.h"
#include "hashmap.h"
#include "local-addresses.h"
#include "lock-util.h"
#include "main-func.h"
#include "mountpoint-util.h"
#include "parse-util.h"
#include "path-util.h"
#include "plymouth-util.h"
#include "proc-cmdline.h"
#include "siphash24.h"
#include "socket-util.h"
#include "stat-util.h"
#include "storagetm.h"
#include "storagetm-http.h"
#include "storagetm-nvme.h"
#include "storagetm-nvme-tls.h"
#include "storagetm-pin.h"
#include "string-table.h"
#include "string-util.h"
#include "strv.h"
#include "terminal-util.h"
#include "time-util.h"
#include "udev-util.h"
#include "verbs.h"

static const char* const nvme_mode_table[_NVME_MODE_MAX] = {
        [NVME_NO]       = "no",
        [NVME_YES]      = "yes",
        [NVME_INSECURE] = "insecure",
};

DEFINE_PRIVATE_STRING_TABLE_LOOKUP_FROM_STRING_WITH_BOOLEAN(nvme_mode, NvmeMode, NVME_YES);

static const char* const http_mode_table[_HTTP_MODE_MAX] = {
        [HTTP_NO]       = "no",
        [HTTP_YES]      = "yes",
        [HTTP_INSECURE] = "insecure",
};

DEFINE_PRIVATE_STRING_TABLE_LOOKUP_FROM_STRING_WITH_BOOLEAN(http_mode, HttpMode, HTTP_YES);

static char **arg_devices = NULL;
static char *arg_nqn = NULL;
static int arg_all = 0;
static HttpMode arg_http = HTTP_YES;
static uint16_t arg_http_port = 0; /* 0 → default port of the mode */
static NvmeMode arg_nvme = NVME_YES;

STATIC_DESTRUCTOR_REGISTER(arg_devices, strv_freep);
STATIC_DESTRUCTOR_REGISTER(arg_nqn, freep);

COMMAND(
        "systemd-storagetm\0",
        "Expose a block device or regular file as NVMe-TCP volume and via HTTPS.",
        .argspec =
                "DEVICE…\0"
                "--all\0"
                "--list-devices\0",
        .man_page = "systemd-storagetm(8)",
);

static int parse_proc_cmdline_item(const char *key, const char *value, void *data) {
        assert(key);

        if (proc_cmdline_key_streq(key, "systemd.storagetm.http")) {
                HttpMode m = value ? http_mode_from_string(value) : HTTP_YES;
                if (m < 0)
                        log_warning_errno(m, "Failed to parse %s= kernel command line argument, ignoring: %s", key, value);
                else
                        arg_http = m;

        } else if (proc_cmdline_key_streq(key, "systemd.storagetm.nvme")) {
                NvmeMode m = value ? nvme_mode_from_string(value) : NVME_YES;
                if (m < 0)
                        log_warning_errno(m, "Failed to parse %s= kernel command line argument, ignoring: %s", key, value);
                else
                        arg_nvme = m;
        }

        return 0;
}

static int parse_argv(int argc, char *argv[]) {
        assert(argc >= 0);
        assert(argv);

        OptionParser opts = { argc, argv };
        int r;

        FOREACH_OPTION_OR_RETURN(c, &opts)
                switch (c) {

                OPTION_COMMON_HELP:
                        return command_print_help();

                OPTION_COMMON_VERSION:
                        return version();

                OPTION_LONG("nqn", "STRING",
                            "Select NQN (NVMe Qualified Name)"):
                        if (!filename_is_valid(opts.arg))
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "NQN invalid: %s", opts.arg);

                        if (free_and_strdup(&arg_nqn, opts.arg) < 0)
                                return log_oom();

                        break;

                OPTION('a', "all", NULL, "Expose all devices"):
                        arg_all++;
                        break;

                OPTION_LONG("http", "BOOL|insecure",
                            "Expose devices read-only via HTTPS (default), or unencrypted HTTP"):
                        arg_http = http_mode_from_string(opts.arg);
                        if (arg_http < 0)
                                return log_error_errno(arg_http, "Failed to parse --http= argument: %s", opts.arg);
                        break;

                OPTION_LONG("http-port", "PORT",
                            "Select TCP port for HTTP(S) (default: 443, or 80 if insecure)"):
                        r = parse_ip_port(opts.arg, &arg_http_port);
                        if (r < 0)
                                return log_error_errno(r, "Failed to parse --http-port= argument: %s", opts.arg);
                        break;

                OPTION_LONG("nvme", "BOOL|insecure",
                            "Expose devices via NVMe-TCP with TLS (default), or unencrypted NVMe-TCP"):
                        arg_nvme = nvme_mode_from_string(opts.arg);
                        if (arg_nvme < 0)
                                return log_error_errno(arg_nvme, "Failed to parse --nvme= argument: %s", opts.arg);
                        break;

                OPTION_LONG("list-devices", NULL,
                            "List candidate block devices to operate on"):
                        r = blockdev_list(BLOCKDEV_LIST_SHOW_SYMLINKS|BLOCKDEV_LIST_IGNORE_RAMDISK,
                                          /* ret_devices= */ NULL, /* ret_n_devices= */ NULL);
                        if (r < 0)
                                return r;

                        return 0;

                OPTION_COMMON_INTROSPECT_CLI:
                        return introspect_cli(SD_JSON_FORMAT_OFF);
                }

        char **args = option_parser_get_args(&opts);
        if (arg_all > 0) {
                if (!strv_isempty(args))
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Expects no further arguments if --all/-a is specified.");
        } else {
                if (strv_isempty(args))
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Expecting device name or --all/-a.");

                STRV_FOREACH(a, args)
                        if (!path_is_valid(*a))
                                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Invalid path: %s", *a);

                arg_devices = strv_copy(args);
                if (!arg_devices)
                        return log_oom();
        }

        if (arg_http_port != 0 && arg_http == HTTP_NO)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "--http-port= specified, but HTTP is not enabled, refusing.");

        if (arg_http_port == 0)
                arg_http_port = http_mode_default_port(arg_http);

        if (arg_nvme == NVME_NO && arg_http == HTTP_NO)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Neither NVMe-TCP nor HTTP enabled, refusing.");

        if (!arg_nqn) {
                sd_id128_t id;

                r = sd_id128_get_machine_app_specific(SD_ID128_MAKE(b4,f9,4e,52,b8,e2,45,db,88,84,6e,2e,c3,f4,ef,18), &id);
                if (r < 0)
                        return log_error_errno(r, "Failed to get machine ID: %m");

                /* See NVM Express Base Specification 2.0c, 4.5 "NVMe Qualified Names" */
                if (asprintf(&arg_nqn, "nqn.2023-10.io.systemd:storagetm." SD_ID128_FORMAT_STR, SD_ID128_FORMAT_VAL(id)) < 0)
                        return log_oom();
        }

        return 1;
}

static ExposedDevice* exposed_device_destroy(ExposedDevice *d) {
        if (!d)
                return NULL;

        /* Remove the NVMe subsystem first, as it references the device fd */
        nvme_subsystem_done(d);
        http_device_done(d);

        safe_close(d->device_fd);
        free(d->device);

        return mfree(d);
}

DEFINE_TRIVIAL_CLEANUP_FUNC(ExposedDevice*, exposed_device_destroy);

static int context_open_flags(Context *c) {
        assert(c);

        /* Only NVMe-TCP permits writing, HTTP access is read-only. Hence open the devices read-only if
         * NVMe-TCP is off, so that write-protected media can be exposed too. */
        return (c->nvme == NVME_NO ? O_RDONLY : O_RDWR)|O_NONBLOCK;
}

static int exposed_device_add(Context *c, const char *node, int consumed_fd, sd_device *device, ExposedDevice **ret) {
        _cleanup_(sd_device_unrefp) sd_device *allocated_device = NULL;
        _cleanup_close_ int fd = consumed_fd; /* always take possession of the fd */
        int r;

        assert(c);
        assert(node);
        assert(ret);

        if (fd < 0) {
                fd = xopenat(AT_FDCWD, node, context_open_flags(c));
                if (fd < 0)
                        return log_error_errno(fd, "Failed to open '%s': %m", node);
        }

        struct stat st;
        if (fstat(fd, &st) < 0)
                return log_error_errno(errno, "Failed to fstat '%s': %m", node);
        if (S_ISBLK(st.st_mode)) {
                if (!device) {
                        r = sd_device_new_from_devnum(&allocated_device, 'b', st.st_rdev);
                        if (r < 0)
                                return log_error_errno(r, "Failed to get device information for device '%s': %m", node);

                        device = allocated_device;
                }
        } else {
                r = stat_verify_regular(&st);
                if (r < 0)
                        return log_error_errno(r, "Not a block device or regular file, refusing: %s", node);
        }

        /* Let's lock this device continuously while we are operating on it */
        r = lock_generic_with_timeout(fd, LOCK_BSD, LOCK_EX, 10 * USEC_PER_SEC);
        if (r < 0)
                return log_error_errno(r, "Failed to lock block device: %m");

        _cleanup_(exposed_device_destroyp) ExposedDevice *d = new(ExposedDevice, 1);
        if (!d)
                return log_oom();

        *d = (ExposedDevice) {
                .context = c,
                .device_fd = TAKE_FD(fd),
                .device_stat = st,
                .nvme_all_subsystems_fd = -EBADF,
                .nvme_our_subsystem_fd = -EBADF,
                .nvme_tls_key = -1,
        };

        d->device = strdup(node);
        if (!d->device)
                return log_oom();

        if (c->nvme != NVME_NO) {
                r = nvme_subsystem_add(d, arg_nqn, device, c->nvme_tls_hostnqn ? c->access_pin : NULL, c->nvme_tls_hostnqn);
                if (r < 0)
                        return r;
        }

        *ret = TAKE_PTR(d);
        return 0;
}

static void exposed_device_report(ExposedDevice *d, NvmePort *ipv4, NvmePort *ipv6) {
        assert(d);

        (void) nvme_subsystem_report(d, ipv4, ipv6);
        (void) http_device_report(d);
}

static void device_hash_func(const struct stat *q, struct siphash *state) {
        assert(q);

        mode_t m = q->st_mode & S_IFMT;
        siphash24_compress_typesafe(m, state);

        if (S_ISBLK(q->st_mode) || S_ISCHR(q->st_mode)) {
                siphash24_compress_typesafe(q->st_rdev, state);
                return;
        }

        return inode_hash_func(q, state);
}

static int device_compare_func(const struct stat *a, const struct stat *b) {
        int r;

        assert(a);
        assert(b);

        r = CMP(a->st_mode & S_IFMT, b->st_mode & S_IFMT);
        if (r != 0)
                return r;

        if (S_ISBLK(a->st_mode) || S_ISCHR(a->st_mode)) {
                r = CMP(major(a->st_rdev), major(b->st_rdev));
                if (r != 0)
                        return r;

                r = CMP(minor(a->st_rdev), minor(b->st_rdev));
                if (r != 0)
                        return r;

                return 0;
        }

        return inode_compare_func(a, b);
}

DEFINE_PRIVATE_HASH_OPS_WITH_VALUE_DESTRUCTOR(
                exposed_device_hash_ops,
                struct stat,
                device_hash_func,
                device_compare_func,
                ExposedDevice,
                exposed_device_destroy);

static void context_done(Context *c) {
        assert(c);

        c->ipv4_port = nvme_port_destroy(c->ipv4_port);
        c->ipv6_port = nvme_port_destroy(c->ipv6_port);

        c->exposed_devices = hashmap_free(c->exposed_devices);

        /* Free this after the exposed devices, as they are registered with it */
        http_server_done(c);

        nvme_tls_psk_removep(&c->nvme_tls_discovery_key);
        c->nvme_tls_hostnqn = mfree(c->nvme_tls_hostnqn);
        c->access_pin = erase_and_free(c->access_pin);
}

static int context_expose_http(Context *c, ExposedDevice *d) {
        assert(c);
        assert(d);

        if (!c->http_daemon)
                return 0;

        return http_server_add_device(c, d);
}

static void context_unlink_nvme_ports(Context *c, ExposedDevice *d) {
        assert(c);
        assert(d);

        if (c->ipv4_port)
                (void) nvme_port_unlink_subsystem(c->ipv4_port, d);
        if (c->ipv6_port)
                (void) nvme_port_unlink_subsystem(c->ipv6_port, d);
}

static int context_link_nvme_ports(Context *c, ExposedDevice *d) {
        int r;

        assert(c);
        assert(d);

        /* Links the NVMe subsystem of the device to the ports, either to all of them or to none */

        if (c->ipv4_port) {
                r = nvme_port_link_subsystem(c->ipv4_port, d);
                if (r < 0)
                        return r;
        }

        if (c->ipv6_port) {
                r = nvme_port_link_subsystem(c->ipv6_port, d);
                if (r < 0) {
                        context_unlink_nvme_ports(c, d);
                        return r;
                }
        }

        return 0;
}

static int context_plymouth_report(Context *c) {
        int r;

        assert(c);

        /* Plymouth doesn't have much space, and shows only a single message at a time, hence show how to
         * connect via a single address only. Prefer IPv4, since it is shorter (and easy to type off
         * screen). */

        _cleanup_free_ struct local_address *addresses = NULL;
        int n_addresses = local_addresses(/* context= */ NULL, /* ifindex= */ 0, AF_INET, &addresses);
        if (n_addresses == 0 && socket_ipv6_is_enabled()) {
                addresses = mfree(addresses);
                n_addresses = local_addresses(/* context= */ NULL, /* ifindex= */ 0, AF_INET6, &addresses);
        }
        if (n_addresses < 0)
                return log_error_errno(n_addresses, "Failed to determine local IP addresses: %m");
        if (n_addresses == 0)
                return plymouth_send_msg("Network disconnected.", /* pause_spinner= */ true);

        const struct local_address *a = addresses;

        _cleanup_free_ char *nvme = NULL;
        NvmePort *port = a->family == AF_INET ? c->ipv4_port : c->ipv6_port;
        if (port) {
                r = nvme_cli_connect_command(
                                /* subnqn= */ NULL,
                                a->family,
                                &a->address,
                                port->portnr,
                                port->tls_pin,
                                port->tls_hostnqn,
                                &nvme);
                if (r < 0)
                        return log_oom();
        }

        _cleanup_free_ char *http = NULL;
        if (c->http_daemon) {
                r = http_server_format_url(c, a, &http);
                if (r == -ENOMEM)
                        return log_oom();
                if (r < 0)
                        log_debug_errno(r, "Failed to format HTTP URL for Plymouth, ignoring: %m");
                else if (c->http_mode == HTTP_YES && !(port && port->tls_pin)) {
                        /* Show the PIN needed for HTTP basic authentication, unless already shown above */
                        if (!strextend(&http, " (PIN: ", c->access_pin, ")"))
                                return log_oom();
                }
        }

        _cleanup_free_ char *both = NULL;
        if (nvme && http) {
                both = strjoin(nvme, " | ", http);
                if (!both)
                        return log_oom();
        }

        /* Plymouth messages are limited in size, hence fall back to less information if they are too long */
        const char *candidates[] = { both, nvme, http };
        FOREACH_ELEMENT(m, candidates)
                if (*m && strlen(*m) < UCHAR_MAX)
                        return plymouth_send_msg(*m, /* pause_spinner= */ true);

        log_debug("Connection information too long for Plymouth, not showing it there.");
        return 0;
}

static void device_track_back(sd_device *d, sd_device **ret) {
        int r;

        assert(d);
        assert(ret);

        const char *devname = NULL;
        (void) sd_device_get_devname(d, &devname);

        _cleanup_(sd_device_unrefp) sd_device *d_originating = NULL;
        r = block_device_get_originating(d, &d_originating, /* recursive= */ true);
        if (r < 0 && r != -ENOENT)
                log_device_debug_errno(d, r, "Failed to get originating device for '%s', ignoring: %m", strna(devname));

        sd_device *d_whole = NULL;
        r = block_device_get_whole_disk(d_originating ?: d, &d_whole); /* does not ref returned device */
        if (r < 0)
                log_device_debug_errno(d, r, "Failed to get whole device for '%s', ignoring: %m", strna(devname));

        *ret = d_whole ? sd_device_ref(d_whole) : d_originating ? TAKE_PTR(d_originating) : sd_device_ref(d);
}

static int device_is_same(sd_device *a, sd_device *b) {
        dev_t devnum_a, devnum_b;
        int r;

        assert(a);
        assert(b);

        r = sd_device_get_devnum(a, &devnum_a);
        if (r < 0)
                return r;

        r = sd_device_get_devnum(b, &devnum_b);
        if (r < 0)
                return r;

        return devnum_a == devnum_b;
}

static bool device_is_allowed(sd_device *d) {
        int r;

        assert(d);

        if (arg_all >= 2) /* If --all is specified twice we allow even the root fs to shared */
                return true;

        const char *devname;
        r = sd_device_get_devname(d, &devname);
        if (r < 0)
                return log_device_error_errno(d, r, "Failed to get device name: %m");

        dev_t root_devnum;
        r = get_block_device("/", &root_devnum);
        if (r < 0) {
                log_warning_errno(r, "Failed to get backing device of the root file system: %m");
                return false; /* Better safe */
        }
        if (root_devnum == 0) /* Not backed by a block device? */
                return true;

        _cleanup_(sd_device_unrefp) sd_device *root_device = NULL;
         r = sd_device_new_from_devnum(&root_device, 'b', root_devnum);
        if (r < 0) {
                log_warning_errno(r, "Failed to get root block device, assuming device '%s' is same as root device: %m", devname);
                return false;
        }

        _cleanup_(sd_device_unrefp) sd_device *whole_root_device = NULL;
        device_track_back(root_device, &whole_root_device);

        _cleanup_(sd_device_unrefp) sd_device *whole_d = NULL;
        device_track_back(d, &whole_d);

        r = device_is_same(whole_root_device, whole_d);
        if (r < 0) {
                log_warning_errno(r, "Failed to determine if root device and device '%s' are the same, assuming they are: %m", devname);
                return false; /* Better safe */
        }

        return !r;
}

static int device_added(Context *c, sd_device *device) {
        int r;

        assert(c);
        assert(device);

        const char *sysname;
        r = sd_device_get_sysname(device, &sysname);
        if (r < 0)
                return log_device_error_errno(device, r, "Failed to get device name: %m");

        log_device_debug(device, "new block device '%s'", sysname);

        if (STARTSWITH_SET(sysname, "loop", "ram", "zram")) /* Ignore some devices */
                return 0;

        const char *devname;
        r = sd_device_get_devname(device, &devname);
        if (r < 0)
                return log_device_error_errno(device, r, "Failed to get device node path: %m");

        struct stat lookup_key = {
                .st_mode = S_IFBLK,
        };

        /* MIPS OABI declares st_rdev as unsigned long instead of dev_t.
         * Use a temp var to avoid passing an incompatible pointer.
         * https://sourceware.org/bugzilla/show_bug.cgi?id=21278 */
        dev_t devnum;
        r = sd_device_get_devnum(device, &devnum);
        if (r < 0)
                return log_device_error_errno(device, r, "Failed to get major/minor from device: %m");
        lookup_key.st_rdev = devnum;

        if (hashmap_contains(c->exposed_devices, &lookup_key)) {
                log_debug("Device '%s' already seen.", devname);
                return 0;
        }

        if (!device_is_allowed(device)) {
                log_device_debug(device, "Not exposing device '%s', as it is backed by root disk.", devname);
                return 0;
        }

        int fd = device_open(device, context_open_flags(c));
        if (fd < 0) {
                log_device_warning_errno(device, fd, "Failed to open newly acquired device '%s', ignoring device: %m", devname);
                return 0;
        }

        _cleanup_(exposed_device_destroyp) ExposedDevice *d = NULL;
        r = exposed_device_add(c, devname, TAKE_FD(fd), device, &d);
        if (r < 0)
                return r;

        r = context_expose_http(c, d);
        if (r < 0)
                return r;

        /* Link the subsystem to the ports last, as it is visible to clients then, and has to be unlinked
         * again explicitly if anything fails after that */
        r = context_link_nvme_ports(c, d);
        if (r < 0)
                return r;

        r = hashmap_ensure_put(&c->exposed_devices, &exposed_device_hash_ops, &d->device_stat, d);
        if (r < 0) {
                context_unlink_nvme_ports(c, d);
                return log_error_errno(r, "Failed to add exposed device to hash table: %m");
        }

        exposed_device_report(d, c->ipv4_port, c->ipv6_port);

        TAKE_PTR(d);
        return 1;
}

static int device_removed(Context *c, sd_device *device) {
        int r;

        assert(device);

        struct stat lookup_key = {
                .st_mode = S_IFBLK,
        };

        /* MIPS OABI declares st_rdev as unsigned long instead of dev_t.
         * Use a temp var to avoid passing an incompatible pointer.
         * https://sourceware.org/bugzilla/show_bug.cgi?id=21278 */
        dev_t devnum;
        r = sd_device_get_devnum(device, &devnum);
        if (r < 0)
                return log_device_error_errno(device, r, "Failed to get major/minor from device: %m");
        lookup_key.st_rdev = devnum;

        ExposedDevice *d = hashmap_remove(c->exposed_devices, &lookup_key);
        if (!d)
                return 0;

        log_device_debug(device, "removed block device '%s'", d->device);

        context_unlink_nvme_ports(c, d);

        d = exposed_device_destroy(d);
        return 1;
}

static int device_monitor_handler(sd_device_monitor *monitor, sd_device *device, void *userdata) {
        Context *c = ASSERT_PTR(userdata);

        if (device_for_action(device, SD_DEVICE_REMOVE))
                device_removed(c, device);
        else
                device_added(c, device);

        return 0;
}

static int on_display_refresh(sd_event_source *s, uint64_t usec, void *userdata) {
        Context *c = ASSERT_PTR(userdata);

        assert(s);

        c->display_refresh_scheduled = false;

        if (isatty_safe(STDERR_FILENO))
                fputs(ANSI_HOME_CLEAR, stderr);

        (void) nvme_port_report(c->ipv4_port);
        (void) nvme_port_report(c->ipv6_port);
        (void) http_server_report(c);
        (void) context_plymouth_report(c);

        ExposedDevice *i;
        HASHMAP_FOREACH(i, c->exposed_devices)
                exposed_device_report(i, c->ipv4_port, c->ipv6_port);

        return 0;
}

static int on_address_change(sd_netlink *rtnl, sd_netlink_message *mm, void *userdata) {
        Context *c = ASSERT_PTR(userdata);
        int r, family;

        assert(rtnl);
        assert(mm);

        r = sd_rtnl_message_addr_get_family(mm, &family);
        if (r < 0) {
                log_warning_errno(r, "Failed to get address family from netlink address message, ignoring: %m");
                return 0;
        }

        if (!c->display_refresh_scheduled) {
                r = sd_event_add_time_relative(
                                sd_netlink_get_event(rtnl),
                                /* ret= */ NULL,
                                CLOCK_MONOTONIC,
                                750 * USEC_PER_MSEC,
                                /* accuracy= */ 0,
                                on_display_refresh,
                                c);
                if (r < 0)
                        log_warning_errno(r, "Failed to schedule display refresh, ignoring: %m");
                else
                        c->display_refresh_scheduled = true;
        }

        return 0;
}

static int context_setup_access_pin(Context *c) {
        int r;

        assert(c);
        assert(!c->access_pin);

        _cleanup_(erase_and_freep) char *pin = NULL;
        /* Without a size return parameter, embedded NUL bytes are refused */
        r = read_credential("storagetm.pin", (void**) &pin, /* ret_size= */ NULL);
        if (r >= 0) {
                /* Be nice to credentials written with "echo" */
                delete_trailing_chars(pin, NEWLINE);

                if (!access_pin_is_valid(pin))
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                               "PIN passed via credential 'storagetm.pin' is not valid (it must consist of %u…%u ASCII letters and digits), refusing.",
                                               ACCESS_PIN_MIN, ACCESS_PIN_MAX);

                log_debug("Using PIN passed via credential.");
        } else {
                if (!IN_SET(r, -ENXIO, -ENOENT))
                        return log_error_errno(r, "Failed to read credential 'storagetm.pin': %m");

                r = access_pin_generate(&pin);
                if (r < 0)
                        return log_error_errno(r, "Failed to generate PIN: %m");
        }

        c->access_pin = TAKE_PTR(pin);
        return 0;
}

static int context_turn_off_nvme(Context *c, int error, bool http_available) {
        assert(c);
        assert(error < 0);

        if (!http_available)
                return log_error_errno(error, "TLS support for NVMe-TCP not available, and HTTP not available either, refusing.");

        /* Never fall back to unencrypted NVMe-TCP, but turn it off */
        log_notice_errno(error, "TLS support for NVMe-TCP not available (the kernel lacks it, or tlshd from ktls-utils is not installed), not exposing devices via NVMe-TCP: %m");

        c->ipv4_port = nvme_port_destroy(c->ipv4_port);
        c->ipv6_port = nvme_port_destroy(c->ipv6_port);
        nvme_tls_psk_removep(&c->nvme_tls_discovery_key);
        c->nvme_tls_hostnqn = mfree(c->nvme_tls_hostnqn);

        c->nvme = NVME_NO;
        return 0;
}

static int context_add_nvme_ports(Context *c) {
        int r;

        assert(c);

        if (c->nvme == NVME_NO)
                return 0;

        /* The ports are set up before any device is exposed, so that we can still turn off NVMe-TCP if the
         * kernel turns out to lack TLS support for NVMe target mode (which nvme_port_add() reports as
         * -EOPNOTSUPP) */
        const char *tls_pin = c->nvme_tls_hostnqn ? c->access_pin : NULL;
        r = nvme_port_add(arg_nqn, AF_INET, tls_pin, c->nvme_tls_hostnqn, &c->ipv4_port);
        if (r >= 0 && socket_ipv6_is_enabled())
                r = nvme_port_add(arg_nqn, AF_INET6, tls_pin, c->nvme_tls_hostnqn, &c->ipv6_port);
        if (r == -EOPNOTSUPP)
                return context_turn_off_nvme(c, r, /* http_available= */ !!c->http_daemon);
        if (r < 0)
                return r;

        (void) nvme_port_report(c->ipv4_port);
        (void) nvme_port_report(c->ipv6_port);

        return 0;
}

static int run(int argc, char* argv[]) {
         _cleanup_(sd_device_monitor_unrefp) sd_device_monitor *monitor = NULL;
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        int r;

        LIBMICROHTTPD_NOTE(suggested);
        LIBCRYPTO_NOTE(suggested);

        log_setup();

        /* The kernel command line provides defaults, the command line overrides them */
        r = proc_cmdline_parse(parse_proc_cmdline_item, /* userdata= */ NULL, PROC_CMDLINE_STRIP_RD_PREFIX);
        if (r < 0)
                log_warning_errno(r, "Failed to parse kernel command line, ignoring: %m");

        r = parse_argv(argc, argv);
        if (r <= 0)
                return r;

        _cleanup_(context_done) Context context = {
                .nvme = arg_nvme,
                .nvme_tls_discovery_key = -1,
                .http_mode = arg_http,
                .http_port = arg_http_port,
                .http_ip_family = AF_UNSPEC,
        };

        /* If systemd-storagetm is invoked outside of it's unit /sys/kernel/config/ might not be mounted yet,
         * so let's check explicitly whether it is mounted or not. */
        if (context.nvme != NVME_NO) {
                r = path_is_mount_point("/sys/kernel/config");
                if (r < 0)
                        return log_error_errno(r, "Failed to check if the configfs filesystem is mounted at /sys/kernel/config/: %m");
                if (r == 0)
                        return log_error_errno(SYNTHETIC_ERRNO(ENOENT), "The configfs filesystem must be mounted at /sys/kernel/config/ to be able to expose devices via NVMe-TCP.");
        }

        if (context.nvme == NVME_YES || context.http_mode == HTTP_YES) {
                r = context_setup_access_pin(&context);
                if (r < 0)
                        return r;
        }

        if (context.nvme == NVME_YES) {
                r = nvme_tls_setup(context.access_pin, &context.nvme_tls_hostnqn, &context.nvme_tls_discovery_key);
                if (r == -EOPNOTSUPP) {
                        r = context_turn_off_nvme(&context, r, /* http_available= */ context.http_mode != HTTP_NO);
                        if (r < 0)
                                return r;
                } else if (r < 0)
                        return r;
        }

        r = sd_event_new(&event);
        if (r < 0)
                return log_error_errno(r, "Failed to allocate event loop: %m");

        r = sd_event_set_signal_exit(event, true);
        if (r < 0)
                return log_error_errno(r, "Failed to install exit signal handlers: %m");

        if (context.http_mode != HTTP_NO) {
                r = http_server_setup(&context, event);
                if (r == -EOPNOTSUPP) {
                        http_server_done(&context);
                        context.http_mode = HTTP_NO;

                        if (context.nvme == NVME_NO)
                                return log_error_errno(r, "HTTP support not available, and NVMe-TCP disabled, refusing.");

                        log_notice_errno(r, "HTTP support not available, not exposing devices via HTTP: %m");
                } else if (r < 0)
                        return r;
        }

        r = context_add_nvme_ports(&context);
        if (r < 0)
                return r;

        STRV_FOREACH(i, arg_devices) {
                _cleanup_(exposed_device_destroyp) ExposedDevice *d = NULL;

                r = exposed_device_add(&context, *i, -EBADF, /* device= */ NULL, &d);
                if (r < 0)
                        return r;

                if (hashmap_contains(context.exposed_devices, &d->device_stat)) {
                        log_warning("Duplicate device '%s' specified, skipping.", *i);
                        continue;
                }

                r = context_expose_http(&context, d);
                if (r < 0)
                        return r;

                r = hashmap_ensure_put(&context.exposed_devices, &exposed_device_hash_ops, &d->device_stat, d);
                if (r < 0)
                        return log_error_errno(r, "Failed to add exposed device to hash table: %m");

                TAKE_PTR(d);
        }

        (void) http_server_report(&context);
        (void) context_plymouth_report(&context);

        ExposedDevice *i;
        HASHMAP_FOREACH(i, context.exposed_devices) {
                r = context_link_nvme_ports(&context, i);
                if (r < 0)
                        return r;

                exposed_device_report(i, context.ipv4_port, context.ipv6_port);
        }

        if (arg_all > 0) {
                r = sd_device_monitor_new(&monitor);
                if (r < 0)
                        return log_error_errno(r, "Failed to allocate device monitor: %m");

                r = sd_device_monitor_filter_add_match_subsystem_devtype(monitor, "block", "disk");
                if (r < 0)
                        return log_error_errno(r, "Failed to configure device monitor match: %m");

                r = sd_device_monitor_attach_event(monitor, event);
                if (r < 0)
                        return log_error_errno(r, "Failed to attach device monitor to event loop: %m");

                r = sd_device_monitor_start(monitor, device_monitor_handler, &context);
                if (r < 0)
                        return log_error_errno(r, "Failed to start device monitor: %m");

                _cleanup_(sd_device_enumerator_unrefp) sd_device_enumerator *enumerator = NULL;
                r = sd_device_enumerator_new(&enumerator);
                if (r < 0)
                        return log_error_errno(r, "Failed to allocate enumerator: %m");

                r = sd_device_enumerator_add_match_subsystem(enumerator, "block", /* match= */ true);
                if (r < 0)
                        return log_error_errno(r, "Failed to match block devices: %m");

                r = sd_device_enumerator_add_match_property(enumerator, "DEVTYPE", "disk");
                if (r < 0)
                        return log_error_errno(r, "Failed to match whole block devices: %m");

                r = sd_device_enumerator_add_nomatch_sysname(enumerator, "loop*");
                if (r < 0)
                        return log_error_errno(r, "Failed to exclude loop devices: %m");

                FOREACH_DEVICE(enumerator, device) {
                        if (device_is_processed(device) <= 0)
                                continue;
                        device_added(&context, device);
                }
        }

        _cleanup_(sd_netlink_unrefp) sd_netlink *rtnl = NULL;
        r = sd_netlink_open(&rtnl);
        if (r < 0)
                return log_error_errno(r, "Failed to connect to netlink: %m");

        r = sd_netlink_attach_event(rtnl, event, SD_EVENT_PRIORITY_NORMAL);
        if (r < 0)
                return log_error_errno(r, "Failed to attach netlink socket to event loop: %m");

        r = sd_netlink_add_match(rtnl, /* ret_slot= */ NULL, RTM_NEWADDR, on_address_change, /* destroy_callback= */ NULL, &context, "storagetm-newaddr");
        if (r < 0)
                return log_error_errno(r, "Failed to subscribe to RTM_NEWADDR events: %m");

        r = sd_netlink_add_match(rtnl, /* ret_slot= */ NULL, RTM_DELADDR, on_address_change, /* destroy_callback= */ NULL, &context, "storagetm-deladdr");
        if (r < 0)
                return log_error_errno(r, "Failed to subscribe to RTM_DELADDR events: %m");

        if (isatty_safe(STDIN_FILENO))
                log_info("Hit Ctrl-C to exit target mode.");

        _unused_ _cleanup_(notify_on_cleanup) const char *notify_message =
                notify_start("READY=1\n"
                             "STATUS=Exposing disks in target mode...",
                             NOTIFY_STOPPING_MESSAGE);

        r = sd_event_loop(event);
        if (r < 0)
                return log_error_errno(r, "Failed to run event loop: %m");

        log_info("Exiting target mode.");
        return r;
}

DEFINE_MAIN_FUNCTION_WITH_POSITIVE_FAILURE(run);
