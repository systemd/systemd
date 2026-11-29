/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/stat.h>
#include <unistd.h>

#include "sd-device.h"
#include "sd-event.h"
#include "sd-gpt.h"
#include "sd-json.h"

#include "alloc-util.h"
#include "blockdev-util.h"
#include "crypto-util.h"
#include "device-private.h"
#include "device-util.h"
#include "dissect-image.h"
#include "escape.h"
#include "event-util.h"
#include "fd-util.h"
#include "format-util.h"
#include "glyph-util.h"
#include "gpt.h"
#include "hashmap.h"
#include "hexdecoct.h"
#include "in-addr-util.h"
#include "json-util.h"
#include "local-addresses.h"
#include "log.h"
#include "log-ratelimit.h"
#include "manifest-util.h"
#include "memstream-util.h"
#include "memory-util.h"
#include "microhttpd-util.h"
#include "parse-util.h"
#include "path-util.h"
#include "set.h"
#include "sha256.h"
#include "socket-util.h"
#include "sort-util.h"
#include "stat-util.h"
#include "stdio-util.h"
#include "storagetm.h"
#include "storagetm-http.h"
#include "storagetm-nvme.h"
#include "storagetm-pin.h"
#include "string-util.h"
#include "strv.h"
#include "uapi16-manifest.h"
#include "web-util.h"

uint16_t http_mode_default_port(HttpMode m) {
        switch (m) {

        case HTTP_NO:
                return 0;

        case HTTP_YES:
                return STORAGETM_HTTPS_PORT_DEFAULT;

        case HTTP_INSECURE:
                return STORAGETM_HTTP_PORT_DEFAULT;

        default:
                assert_not_reached();
        }
}

#if HAVE_MICROHTTPD

/* What we show instead of the public key pin of the certificate where it is served over the very connection
 * it is supposed to authenticate, see http_index_write_access() */
#define PUBLIC_KEY_PIN_PLACEHOLDER "<KEY-PIN>"

/* The media type for disk images with a GPT partition table, as registered by the UEFI Forum with IANA */
#define MEDIA_TYPE_GPT_DISK_IMAGE "application/vnd.efi.img"
/* The media type for arbitrary raw disk images, as defined by shared-mime-info */
#define MEDIA_TYPE_RAW_DISK_IMAGE "application/x-raw-disk-image"

/* The response header field carrying the native (i.e. logical) sector size of the device */
#define HTTP_HEADER_SECTOR_SIZE "X-Sector-Size"

#define STORAGETM_HTTP_MEMORY_MAX (128U*1024U)

/* Idle connections are closed after this time, and each client may only have this many connections open
 * at the same time, so that a single client cannot exhaust the connections the server accepts */
#define STORAGETM_HTTP_CONNECTION_TIMEOUT_SEC 60U
#define STORAGETM_HTTP_CONNECTIONS_PER_IP_MAX 16U

/* Anyone who can reach the server can trigger the log message about a wrong PIN, hence rate limit it */
#define STORAGETM_HTTP_WRONG_PIN_LOG_RATELIMIT ((const RateLimit) { .interval = 60 * USEC_PER_SEC, .burst = 5 })

/* How many requests with a wrong PIN we accept per time window. Once exceeded, any request that requires
 * authentication is refused for a full window, without even looking at the PIN, which makes guessing the
 * PIN online impractical. This is global rather than per peer, as attackers might have many addresses at
 * their disposal. */
#define STORAGETM_HTTP_AUTH_RATELIMIT ((const RateLimit) { .interval = 10 * USEC_PER_SEC, .burst = 10 })

/* We generate a new certificate whenever we are started, but we might run for a while */
#define STORAGETM_HTTPS_CERTIFICATE_VALIDITY_DAYS 365U

/* A file we expose: either a whole device, or a partition on it */
typedef struct HttpEntry {
        char *name;           /* The file name below /by-name/ */
        char *diskseq_name;   /* The file name below /by-diskseq/, NULL for regular files */
        char *source;         /* What to reference in the manifest to acquire the data from */
        const ExposedDevice *device;
        uint64_t offset;      /* Offset of the file's data on the device */
        uint64_t size;
        uint64_t device_size; /* Size of the whole device */
        uint32_t sector_size;
        bool partition;
        bool gpt;             /* For whole devices: carries a GPT partition table. For partitions: is a GPT partition. */
        unsigned partno;
        char *gpt_label;
        sd_id128_t gpt_uuid, gpt_type_uuid;
        uint64_t gpt_flags;
        bool gpt_uuid_set, gpt_type_uuid_set, gpt_flags_set;
        sd_id128_t gpt_disk_uuid; /* For whole block devices with a GPT partition table only */
        bool gpt_disk_uuid_set;
        int read_only;        /* For whole devices only (negative if unknown): for partitions this is the GPT partition flag */
        bool partition_flags_unknown; /* For whole devices that are partitions themselves */
} HttpEntry;

static int http_entry_get_read_only(const HttpEntry *e) {
        assert(e);

        /* Returns > 0 if read-only, 0 if not, and -ENODATA if we don't know */

        if (!e->partition)
                return e->read_only >= 0 ? e->read_only : -ENODATA;

        /* Only GPT partitions have a read-only flag */
        if (!e->gpt)
                return 0;
        if (!e->gpt_flags_set)
                return -ENODATA;

        return FLAGS_SET(e->gpt_flags, SD_GPT_FLAG_READ_ONLY);
}

static void http_entry_done(HttpEntry *e) {
        assert(e);

        e->name = mfree(e->name);
        e->diskseq_name = mfree(e->diskseq_name);
        e->source = mfree(e->source);
        e->gpt_label = mfree(e->gpt_label);
}

static void http_entry_array_free(HttpEntry *e, size_t n) {
        FOREACH_ARRAY(i, e, n)
                http_entry_done(i);

        free(e);
}

static int http_entry_compare(const HttpEntry *a, const HttpEntry *b) {
        /* UAPI.16 manifests list objects in codepoint order, which for UTF-8 is the same as byte order */
        return strcmp(a->name, b->name);
}

static const char* http_entry_media_type(const HttpEntry *e) {
        assert(e);

        /* Partitions never carry a partition table of their own, hence are just a range of bytes */
        return !e->partition && e->gpt ? MEDIA_TYPE_GPT_DISK_IMAGE : MEDIA_TYPE_RAW_DISK_IMAGE;
}

static int device_get_sysattr_sectors(sd_device *d, const char *attr, uint64_t *ret) {
        uint64_t u;
        int r;

        assert(d);
        assert(attr);
        assert(ret);

        /* The "size" and "start" attributes of block devices are always in units of 512 bytes, regardless
         * of the actual sector size */

        r = device_get_sysattr_u64(d, attr, &u);
        if (r < 0)
                return r;
        if (!MUL_ASSIGN_SAFE(&u, 512U))
                return -ERANGE;

        *ret = u;
        return 0;
}

static int device_get_name(sd_device *d, const char *node, char **ret) {
        const char *p = NULL;
        int r;

        assert(d);
        assert(ret);

        /* Determines the name to expose a block device under below /by-name/: the path of the specified
         * device node (which might be a symlink) relative to /dev/, with slashes escaped. If the node is
         * not located below /dev/, the kernel's device node name is used. */

        if (node)
                p = path_startswith(node, "/dev/");
        if (!p) {
                const char *devname;

                if (sd_device_get_devname(d, &devname) >= 0)
                        p = path_startswith(devname, "/dev/");
        }
        if (!p) {
                r = sd_device_get_sysname(d, &p);
                if (r < 0)
                        return r;
        }

        _cleanup_free_ char *simplified = NULL;
        r = path_simplify_alloc(p, &simplified);
        if (r < 0)
                return r;

        char *escaped = xescape(simplified, "/");
        if (!escaped)
                return -ENOMEM;

        *ret = escaped;
        return 0;
}

static int device_get_whole_diskseq(sd_device *d, uint64_t *ret) {
        int r;

        assert(d);
        assert(ret);

        /* Partitions carry the disk sequence number of their whole disk. For whole disks this returns the
         * device itself. */
        sd_device *whole;
        r = block_device_get_whole_disk(d, &whole);
        if (r < 0)
                return r;

        return sd_device_get_diskseq(whole, ret);
}

static int device_get_diskseq_name(sd_device *d, char **ret) {
        uint64_t diskseq;
        unsigned partno = 0;
        int r;

        assert(d);
        assert(ret);

        /* Determines the name to expose a block device under below /by-diskseq/, following the naming of
         * udev's /dev/disk/by-diskseq/ symlinks: the disk sequence number, suffixed by "-partN" for
         * partitions. Since the disk sequence number changes whenever the medium does, references by it
         * stop working rather than silently referring to different data. Returns 0 and NULL if the kernel
         * does not expose a disk sequence number for the device. */

        /* Only partitions have this attribute */
        r = device_get_sysattr_unsigned(d, "partition", &partno);
        if (r < 0 && r != -ENOENT)
                return r;
        if (r >= 0 && partno == 0)
                return -EINVAL;

        r = device_get_whole_diskseq(d, &diskseq);
        if (r == -ENOENT) {
                *ret = NULL;
                return 0;
        }
        if (r < 0)
                return r;

        char *n = partno > 0 ?
                asprintf_safe("%" PRIu64 "-part%u", diskseq, partno) :
                asprintf_safe("%" PRIu64, diskseq);
        if (!n)
                return -ENOMEM;

        *ret = n;
        return 1;
}

static int http_entry_set_source(HttpEntry *e, const HttpEntry *whole) {
        assert(e);
        assert(!e->source);
        assert(whole);

        /* The manifest references the data of the whole device by disk sequence number if there is one, so
         * that clients do not acquire data from a different medium than the manifest describes. */

        char *source = whole->diskseq_name ?
                strjoin("by-diskseq/", whole->diskseq_name) :
                strjoin("by-name/", whole->name);
        if (!source)
                return -ENOMEM;

        e->source = source;
        return 0;
}

static void partition_read_gpt_fields(sd_device *p, HttpEntry *e) {
        const char *v;
        int r;

        assert(p);
        assert(e);

        /* Fills in the GPT partition entry fields from the udev database (where libblkid already put them
         * via the "blkid" udev builtin), so that we don't have to parse the partition table ourselves */

        if (sd_device_get_property_value(p, "ID_PART_ENTRY_SCHEME", &v) < 0 || !streq(v, "gpt"))
                return;

        e->gpt = true;

        if (sd_device_get_property_value(p, "ID_PART_ENTRY_NAME", &v) >= 0) {
                _cleanup_free_ char *unescaped = NULL;

                /* The label is escaped with blkid_encode_string(), i.e. in \x style */
                if (cunescape(v, UNESCAPE_RELAX, &unescaped) < 0)
                        log_device_debug(p, "Failed to unescape partition label '%s', ignoring.", v);
                else if (!isempty(unescaped) && gpt_label_is_valid(unescaped))
                        e->gpt_label = TAKE_PTR(unescaped);
        }

        if (sd_device_get_property_value(p, "ID_PART_ENTRY_UUID", &v) >= 0) {
                r = sd_id128_from_string(v, &e->gpt_uuid);
                if (r < 0)
                        log_device_debug_errno(p, r, "Failed to parse partition UUID '%s', ignoring: %m", v);
                else
                        e->gpt_uuid_set = true;
        }

        if (sd_device_get_property_value(p, "ID_PART_ENTRY_TYPE", &v) >= 0) {
                r = sd_id128_from_string(v, &e->gpt_type_uuid);
                if (r < 0)
                        log_device_debug_errno(p, r, "Failed to parse partition type UUID '%s', ignoring: %m", v);
                else
                        e->gpt_type_uuid_set = true;
        }

        /* libblkid only sets this if any flag is set, hence its absence means all flags are cleared */
        if (sd_device_get_property_value(p, "ID_PART_ENTRY_FLAGS", &v) >= 0) {
                /* Formatted as hexadecimal number with "0x" prefix */
                r = safe_atou64_full(v, /* base= */ 0, &e->gpt_flags);
                if (r < 0)
                        log_device_debug_errno(p, r, "Failed to parse partition flags '%s', ignoring: %m", v);
                else
                        e->gpt_flags_set = true;
        } else
                e->gpt_flags_set = true;
}

static int http_entries_append(HttpEntry **entries, size_t *n_entries, HttpEntry *e) {
        assert(entries);
        assert(n_entries);
        assert(e);

        if (!GREEDY_REALLOC(*entries, *n_entries + 1))
                return log_oom();

        (*entries)[(*n_entries)++] = TAKE_STRUCT(*e);
        return 0;
}

static int http_device_collect(const ExposedDevice *d, HttpEntry **entries, size_t *n_entries) {
        int r;

        assert(d);
        assert(entries);
        assert(n_entries);

        /* Collects the whole device, and its partitions. This is determined fresh on each request, since
         * the partition table might be changed via NVMe-TCP while we are running. */

        _cleanup_(http_entry_done) HttpEntry whole = {
                .device = d,
                .read_only = -1,
        };

        whole.name = strdup(d->http_name);
        if (!whole.name)
                return log_oom();

        if (!S_ISBLK(d->device_stat.st_mode)) {
                assert(S_ISREG(d->device_stat.st_mode));

                /* Determine size and read-only state fresh, as the image file might have been changed
                 * since we opened it. The read-only state is derived from the access mode, the same way
                 * "systemd-manifest make" does for regular files. */
                struct stat st;
                if (fstat(d->device_fd, &st) < 0)
                        return log_error_errno(errno, "Failed to stat '%s': %m", d->device);

                r = get_inode_size_stat(d->device_fd, &st, &whole.size);
                if (r < 0)
                        return log_error_errno(r, "Failed to determine size of '%s': %m", d->device);

                whole.device_size = whole.size;
                whole.read_only = (st.st_mode & 0222) == 0;

                /* There's no udev database for regular files, hence look for a GPT partition table
                 * ourselves, which tells us the sector size the image is meant for. */
                r = probe_sector_size(d->device_fd, &whole.sector_size);
                if (r == -ENOTUNIQ) {
                        /* GPT headers for multiple sector sizes: don't claim it's a GPT image */
                        whole.sector_size = 512;
                        r = 0;
                } else if (r < 0)
                        return log_error_errno(r, "Failed to probe '%s' for GPT partition table: %m", d->device);

                whole.gpt = r > 0;

                if (http_entry_set_source(&whole, &whole) < 0)
                        return log_oom();

                return http_entries_append(entries, n_entries, &whole);
        }

        assert(S_ISBLK(d->device_stat.st_mode));

        /* Allocate a new device object each time, so that we see the current udev database contents */
        _cleanup_(sd_device_unrefp) sd_device *dev = NULL;
        r = sd_device_new_from_devnum(&dev, 'b', d->device_stat.st_rdev);
        if (r < 0)
                return log_error_errno(r, "Failed to get device object for '%s': %m", d->device);

        r = device_get_sysattr_sectors(dev, "size", &whole.size);
        if (r < 0)
                return log_device_error_errno(dev, r, "Failed to read size of '%s': %m", d->device);

        whole.device_size = whole.size;

        r = blockdev_get_read_only(d->device_fd);
        if (r < 0)
                log_device_debug_errno(dev, r, "Failed to determine whether '%s' is read-only, ignoring: %m", d->device);
        else
                whole.read_only = r;

        /* A partition might be exposed on its own, which then is a whole device to us. We don't look into
         * the partition table it is part of, i.e. we don't know its partition flags. */
        r = device_is_devtype(dev, "partition");
        if (r < 0)
                return log_device_error_errno(dev, r, "Failed to determine device type of '%s': %m", d->device);
        whole.partition_flags_unknown = r > 0;

        r = blockdev_get_sector_size(d->device_fd, &whole.sector_size);
        if (r < 0)
                return log_device_error_errno(dev, r, "Failed to read sector size of '%s': %m", d->device);
        if (whole.sector_size < 512 || !ISPOWEROF2(whole.sector_size))
                return log_device_error_errno(dev, SYNTHETIC_ERRNO(EINVAL), "Invalid sector size %" PRIu32 " of '%s'.", whole.sector_size, d->device);

        const char *pttype;
        whole.gpt = sd_device_get_property_value(dev, "ID_PART_TABLE_TYPE", &pttype) >= 0 && streq(pttype, "gpt");

        const char *ptuuid;
        if (whole.gpt && sd_device_get_property_value(dev, "ID_PART_TABLE_UUID", &ptuuid) >= 0) {
                r = sd_id128_from_string(ptuuid, &whole.gpt_disk_uuid);
                if (r < 0)
                        log_device_debug_errno(dev, r, "Failed to parse disk UUID '%s', ignoring: %m", ptuuid);
                else
                        whole.gpt_disk_uuid_set = true;
        }

        r = device_get_diskseq_name(dev, &whole.diskseq_name);
        if (r < 0)
                return log_device_error_errno(dev, r, "Failed to determine disk sequence number of '%s': %m", d->device);

        if (http_entry_set_source(&whole, &whole) < 0)
                return log_oom();

        _cleanup_(sd_device_enumerator_unrefp) sd_device_enumerator *e = NULL;
        r = partition_enumerator_new(dev, &e);
        if (r == -ENXIO) /* Not a whole disk, hence no partitions */
                return http_entries_append(entries, n_entries, &whole);
        if (r < 0)
                return log_device_error_errno(dev, r, "Failed to enumerate partitions of '%s': %m", d->device);

        FOREACH_DEVICE(e, p) {
                const char *sysname;

                r = sd_device_get_sysname(p, &sysname);
                if (r < 0) {
                        log_device_debug_errno(p, r, "Failed to get partition device name, ignoring: %m");
                        continue;
                }

                _cleanup_(http_entry_done) HttpEntry part = {
                        .device = d,
                        .device_size = whole.device_size,
                        .sector_size = whole.sector_size,
                        .partition = true,
                };

                r = device_get_sysattr_sectors(p, "start", &part.offset);
                if (r < 0) {
                        log_device_debug_errno(p, r, "Failed to read start of partition '%s', ignoring: %m", sysname);
                        continue;
                }

                r = device_get_sysattr_sectors(p, "size", &part.size);
                if (r < 0) {
                        log_device_debug_errno(p, r, "Failed to read size of partition '%s', ignoring: %m", sysname);
                        continue;
                }

                if (part.offset > whole.size || part.size > whole.size - part.offset) {
                        log_device_debug(p, "Partition '%s' does not fit into '%s', ignoring.", sysname, d->device);
                        continue;
                }

                r = device_get_sysattr_unsigned(p, "partition", &part.partno);
                if (r < 0)
                        log_device_debug_errno(p, r, "Failed to read partition number of '%s', ignoring: %m", sysname);

                partition_read_gpt_fields(p, &part);

                r = device_get_name(p, /* node= */ NULL, &part.name);
                if (r < 0)
                        return log_device_error_errno(p, r, "Failed to determine name of partition '%s': %m", sysname);

                if (whole.diskseq_name && part.partno > 0) {
                        part.diskseq_name = asprintf_safe("%s-part%u", whole.diskseq_name, part.partno);
                        if (!part.diskseq_name)
                                return log_oom();
                }

                /* Partitions are acquired by cutting them out of the whole device */
                if (http_entry_set_source(&part, &whole) < 0)
                        return log_oom();

                if (!uapi16_name_is_valid(part.name)) {
                        log_device_debug(p, "Partition name '%s' is not suitable for exposing, ignoring.", part.name);
                        continue;
                }

                r = http_entries_append(entries, n_entries, &part);
                if (r < 0)
                        return r;
        }

        return http_entries_append(entries, n_entries, &whole);
}

static int http_device_collect_graceful(const ExposedDevice *d, HttpEntry **entries, size_t *n_entries) {
        int r;

        assert(d);
        assert(entries);
        assert(n_entries);

        /* A device might go away or change while we are running (for example if the medium is removed),
         * which shall not break access to all other devices. Hence skip devices we fail to collect (the
         * error has been logged already), and drop whatever of them we collected before the failure. Only
         * fail on OOM. */

        size_t n = *n_entries;
        r = http_device_collect(d, entries, n_entries);
        if (r == -ENOMEM)
                return r;
        if (r < 0) {
                for (size_t i = n; i < *n_entries; i++)
                        http_entry_done(*entries + i);
                *n_entries = n;
        }

        return 0;
}

static ExposedDevice* http_lookup_diskseq(Context *c, const char *name) {
        assert(c);
        assert(name);

        /* "N" for whole disks, "N-partM" for partitions, see device_get_diskseq_name(). Partitions may be
         * exposed explicitly, otherwise they are found via the whole disk. */
        ExposedDevice *d = hashmap_get(c->http_devices_by_diskseq, name);
        if (d)
                return d;

        const char *dash = strchr(name, '-');
        if (!dash)
                return NULL;

        return hashmap_get(c->http_devices_by_diskseq, strndupa_safe(name, dash - name));
}

static int http_refresh_diskseq_names(Context *c) {
        int r;

        assert(c);

        /* The disk sequence number of a device changes when its medium is changed (for example in a card
         * reader), while we keep exposing the device. Hence update the names the devices are found under
         * below /by-diskseq/. The names of the old media are dropped, so that they never refer to the new
         * ones. */

        ExposedDevice *d;
        HASHMAP_FOREACH(d, c->http_devices_by_name) {
                if (!S_ISBLK(d->device_stat.st_mode))
                        continue;

                _cleanup_(sd_device_unrefp) sd_device *dev = NULL;
                _cleanup_free_ char *diskseq_name = NULL;
                r = sd_device_new_from_devnum(&dev, 'b', d->device_stat.st_rdev);
                if (r >= 0)
                        r = device_get_diskseq_name(dev, &diskseq_name);
                if (r == -ENOMEM)
                        return r;
                if (r < 0) {
                        log_debug_errno(r, "Failed to determine disk sequence number of '%s', ignoring: %m", d->device);
                        continue;
                }

                if (streq_ptr(diskseq_name, d->http_diskseq_name))
                        continue;

                if (d->http_diskseq_name) {
                        hashmap_remove_value(c->http_devices_by_diskseq, d->http_diskseq_name, d);
                        d->http_diskseq_name = mfree(d->http_diskseq_name);
                }

                if (!diskseq_name)
                        continue;

                r = hashmap_ensure_put(&c->http_devices_by_diskseq, &string_hash_ops, diskseq_name, d);
                if (r == -EEXIST) {
                        log_debug("Disk sequence number '%s' of '%s' is already taken, ignoring.", diskseq_name, d->device);
                        continue;
                }
                if (r < 0)
                        return r;

                d->http_diskseq_name = TAKE_PTR(diskseq_name);
        }

        return 0;
}

static bool diskseq_name_is_valid(const char *name) {
        uint64_t diskseq;
        unsigned partno;

        assert(name);

        /* "N" for whole disks, "N-partM" for partitions, see device_get_diskseq_name() */

        const char *dash = strchr(name, '-');
        if (safe_atou64(dash ? strndupa_safe(name, dash - name) : name, &diskseq) < 0)
                return false;
        if (!dash)
                return true;

        const char *p = startswith(dash, "-part");
        return p && safe_atou(p, &partno) >= 0 && partno > 0;
}

static int http_find_device_by_diskseq(Context *c, const char *name, ExposedDevice **ret) {
        int r;

        assert(c);
        assert(name);
        assert(ret);

        /* Returns > 0 and the device if found, 0 if not */

        /* Refuse anything else early, so that we don't refresh the disk sequence numbers for it below */
        if (!diskseq_name_is_valid(name))
                return 0;

        ExposedDevice *d = http_lookup_diskseq(c, name);
        if (!d) {
                /* Maybe the medium was changed since we determined the disk sequence numbers */
                r = http_refresh_diskseq_names(c);
                if (r < 0)
                        return r;

                d = http_lookup_diskseq(c, name);
                if (!d)
                        return 0;
        }

        *ret = d;
        return 1;
}

static int http_find_device_by_name(Context *c, const char *name, ExposedDevice **ret) {
        int r;

        assert(c);
        assert(name);
        assert(ret);

        /* Returns > 0 and the device if found, 0 if not */

        ExposedDevice *d = hashmap_get(c->http_devices_by_name, name);
        if (d) {
                *ret = d;
                return 1;
        }

        /* Partitions of exposed disks are named after the kernel's name of their device node, hence look
         * the name up in sysfs, and find the disk via the disk sequence number of the partition. Any
         * failure other than OOM just means there is no such partition. */
        _cleanup_free_ char *u = NULL;
        r = cunescape(name, /* flags= */ 0, &u);
        if (r == -ENOMEM)
                return r;
        if (r < 0 || !path_is_normalized(u))
                return 0;

        _cleanup_(sd_device_unrefp) sd_device *dev = NULL;
        r = sd_device_new_from_subsystem_sysname(&dev, "block", u);
        if (r == -ENOMEM)
                return r;
        if (r < 0)
                return 0;

        _cleanup_free_ char *diskseq_name = NULL;
        r = device_get_diskseq_name(dev, &diskseq_name);
        if (r == -ENOMEM)
                return r;
        if (r <= 0)
                return 0;

        return http_find_device_by_diskseq(c, diskseq_name, ret);
}

static int http_collect(Context *c, HttpEntry **ret, size_t *ret_n) {
        HttpEntry *entries = NULL;
        size_t n_entries = 0;
        int r;

        assert(c);
        assert(ret);
        assert(ret_n);

        CLEANUP_ARRAY(entries, n_entries, http_entry_array_free);

        ExposedDevice *d;
        HASHMAP_FOREACH(d, c->http_devices_by_name) {
                r = http_device_collect_graceful(d, &entries, &n_entries);
                if (r < 0)
                        return r;
        }

        typesafe_qsort(entries, n_entries, http_entry_compare);
        /* If a partition device is exposed explicitly, and its whole disk too, the partition would show up
         * twice. Drop the duplicates, the names must be unique. The same partition might show up under
         * different names (if exposed via a symlink), but then still has the same disk sequence name. The
         * set does not own the names, the entries do. */
        _cleanup_set_free_ Set *diskseq_names = NULL;
        size_t k = 0;
        FOREACH_ARRAY(e, entries, n_entries) {
                bool duplicate = k > 0 && streq(entries[k-1].name, e->name);

                if (!duplicate && e->diskseq_name) {
                        r = set_ensure_put(&diskseq_names, &string_hash_ops, e->diskseq_name);
                        if (r < 0)
                                return r;

                        duplicate = r == 0;
                }

                if (duplicate) {
                        http_entry_done(e);
                        continue;
                }

                /* Leaves the moved entry zeroed, so that it is not freed twice should we fail later on */
                HttpEntry moved = TAKE_STRUCT(*e);
                entries[k++] = moved;
        }
        n_entries = k;

        *ret = TAKE_PTR(entries);
        *ret_n = TAKE_GENERIC(n_entries, size_t, 0);
        return 0;
}

static mhd_result http_respond_buffer(
                struct MHD_Connection *connection,
                unsigned code,
                const char *media_type,
                char *buffer, /* donated */
                size_t size) {

        assert(connection);
        assert(media_type);

        _cleanup_free_ char *b = buffer; /* always take possession */

        _cleanup_(MHD_destroy_responsep) struct MHD_Response *response =
                sym_MHD_create_response_from_buffer(size, b, MHD_RESPMEM_MUST_FREE);
        if (!response)
                return respond_oom(connection);

        TAKE_PTR(b);

        if (sym_MHD_add_response_header(response, "Content-Type", media_type) == MHD_NO ||
            sym_MHD_add_response_header(response, "Cache-Control", "no-store") == MHD_NO)
                return respond_oom(connection);

        return sym_MHD_queue_response(connection, code, response);
}

static mhd_result http_respond_error_with_header(
                struct MHD_Connection *connection,
                unsigned status,
                const char *message,
                const char *header,
                const char *value) {

        assert(connection);
        assert(message);
        assert(header);
        assert(value);

        /* Like mhd_respond(), but with an additional header field. The message must be static. */

        _cleanup_(MHD_destroy_responsep) struct MHD_Response *response =
                sym_MHD_create_response_from_buffer(strlen(message), (char*) message, MHD_RESPMEM_PERSISTENT);
        if (!response)
                return respond_oom(connection);

        if (sym_MHD_add_response_header(response, "Content-Type", "text/plain") == MHD_NO ||
            sym_MHD_add_response_header(response, header, value) == MHD_NO)
                return respond_oom(connection);

        return sym_MHD_queue_response(connection, status, response);
}

static int http_format_url(const struct local_address *a, uint16_t port, HttpMode mode, char **ret) {
        _cleanup_free_ char *url = NULL;

        assert(a);
        assert(IN_SET(mode, HTTP_YES, HTTP_INSECURE));
        assert(ret);

        const char *scheme = mode == HTTP_YES ? "https://" : "http://";

        /* Link-local IPv6 addresses need a zone (RFC 6874), but our own interface name or index means nothing
         * on the client, which has to add its own. Hence leave it out, like for the NVMe-TCP command lines. */
        if (a->family == AF_INET6)
                url = strjoin(scheme, "[", IN6_ADDR_TO_STRING(&a->address.in6), "]");
        else
                url = strjoin(scheme, IN4_ADDR_TO_STRING(&a->address.in));
        if (!url)
                return -ENOMEM;

        if (port != http_mode_default_port(mode) && strextendf(&url, ":%" PRIu16, port) < 0)
                return -ENOMEM;

        if (!strextend(&url, "/"))
                return -ENOMEM;

        *ret = TAKE_PTR(url);
        return 0;
}

static int http_device_get_path(const ExposedDevice *d, char **ret) {
        assert(d);
        assert(ret);

        /* Prefer the disk sequence number, as with it we never end up acquiring a different medium than
         * the one we showed the command line for */

        if (S_ISBLK(d->device_stat.st_mode)) {
                _cleanup_(sd_device_unrefp) sd_device *dev = NULL;
                _cleanup_free_ char *diskseq_name = NULL;

                if (sd_device_new_from_devnum(&dev, 'b', d->device_stat.st_rdev) >= 0 &&
                    device_get_diskseq_name(dev, &diskseq_name) > 0) {
                        char *p = strjoin("by-diskseq/", diskseq_name);
                        if (!p)
                                return -ENOMEM;

                        *ret = p;
                        return 0;
                }
        }

        _cleanup_free_ char *escaped = urlescape(d->http_name);
        if (!escaped)
                return -ENOMEM;

        char *p = strjoin("by-name/", escaped);
        if (!p)
                return -ENOMEM;

        *ret = p;
        return 0;
}

static const char* http_access_pin(const Context *c) {
        assert(c);

        /* Never send the PIN over an unencrypted connection, as that would reveal it */
        return c->http_mode == HTTP_YES ? c->access_pin : NULL;
}

static uint16_t http_nvme_port(const Context *c, int family) {
        assert(c);

        NvmePort *p = family == AF_INET ? c->ipv4_port : c->ipv6_port;
        return p ? p->portnr : 0;
}

static int http_format_curl_command(const ExposedDevice *d, const struct local_address *a, bool show_secrets, char **ret) {
        int r;

        assert(d);
        assert(d->context);
        assert(d->http_name);
        assert(a);
        assert(ret);

        Context *c = d->context;

        _cleanup_free_ char *path = NULL;
        r = http_device_get_path(d, &path);
        if (r < 0)
                return r;

        _cleanup_free_ char *output = shell_maybe_quote(d->http_name, /* flags= */ 0);
        if (!output)
                return -ENOMEM;

        _cleanup_free_ char *options = NULL;
        if (c->http_public_key_pin) {
                /* -k disables the usual validation against the PKI, as the certificate is self-signed, the
                 * pinned public key authenticates the server instead */
                _cleanup_free_ char *quoted = shell_maybe_quote(show_secrets ? c->http_public_key_pin : PUBLIC_KEY_PIN_PLACEHOLDER, /* flags= */ 0);
                if (!quoted)
                        return -ENOMEM;

                options = strjoin(" -k --pinnedpubkey ", quoted);
                if (!options)
                        return -ENOMEM;
        }

        if (http_access_pin(c)) {
                _cleanup_(erase_and_freep) char *credentials =
                        strjoin(STORAGETM_HTTP_USER ":", show_secrets ? http_access_pin(c) : ACCESS_PIN_PLACEHOLDER);
                if (!credentials)
                        return -ENOMEM;

                _cleanup_(erase_and_freep) char *quoted = shell_maybe_quote(credentials, /* flags= */ 0);
                if (!quoted)
                        return -ENOMEM;

                if (!strextend(&options, " -u ", quoted))
                        return -ENOMEM;
        }

        _cleanup_free_ char *url = NULL;
        r = http_format_url(a, c->http_port, c->http_mode, &url);
        if (r < 0)
                return r;

        if (!strextend(&url, path))
                return -ENOMEM;

        _cleanup_free_ char *quoted_url = shell_maybe_quote(url, /* flags= */ 0);
        if (!quoted_url)
                return -ENOMEM;

        char *command = strjoin("curl", strempty(options), " -o ", output, " ", quoted_url);
        if (!command)
                return -ENOMEM;

        *ret = command;
        return 0;
}

static int http_connection_get_local_address(struct MHD_Connection *connection, struct local_address *ret) {
        assert(connection);
        assert(ret);

        /* Determines the address the client reached us on, as that's what it should use for connecting to
         * us otherwise too */

        const union MHD_ConnectionInfo *info = sym_MHD_get_connection_info(connection, MHD_CONNECTION_INFO_CONNECTION_FD);
        if (!info)
                return -EOPNOTSUPP;

        union sockaddr_union sa;
        socklen_t sl = sizeof(sa);
        if (getsockname(info->connect_fd, &sa.sa, &sl) < 0)
                return -errno;

        struct local_address a = {};
        switch (sa.sa.sa_family) {

        case AF_INET:
                a.family = AF_INET;
                a.address.in = sa.in.sin_addr;
                break;

        case AF_INET6:
                if (in6_addr_is_ipv4_mapped_address(&sa.in6.sin6_addr)) {
                        /* A dual-stack socket, reached via IPv4, i.e. an IPv4-mapped IPv6 address
                         * (RFC 4291, section 2.5.5.2) */
                        a.family = AF_INET;
                        memcpy(&a.address.in, sa.in6.sin6_addr.s6_addr + 12, sizeof(a.address.in));
                } else {
                        a.family = AF_INET6;
                        a.address.in6 = sa.in6.sin6_addr;
                        a.ifindex = (int) sa.in6.sin6_scope_id;
                }
                break;

        default:
                return -EAFNOSUPPORT;
        }

        *ret = a;
        return 0;
}

static void http_index_write_command(const char *title, const char *command, FILE *f) {
        assert(title);
        assert(command);
        assert(f);

        fputs("<p>", f);
        fputs_html_escaped(title, f);
        fputs(":</p>\n<pre>", f);
        fputs_html_escaped(command, f);
        fputs("</pre>\n", f);
}

static int http_index_write_access(Context *c, const struct local_address *a, const HttpEntry *entries, size_t n_entries, FILE *f) {
        int r;

        assert(c);
        assert(a);
        assert(entries || n_entries == 0);
        assert(f);

        /* Shows the same command lines as we show on the console, but only for the address we have been
         * reached on */

        uint16_t nvme_port = http_nvme_port(c, a->family);

        fputs("<h2>Access</h2>\n", f);

        /* Whoever can see the page can see the commands, hence the PIN is only shown on the console of the
         * storage target, and never served */
        if (http_access_pin(c) || (nvme_port > 0 && c->nvme_tls_hostnqn)) {
                fputs("<p>Replace <code>", f);
                fputs_html_escaped(ACCESS_PIN_PLACEHOLDER, f);
                fputs("</code> by the PIN shown on the console of the storage target.</p>\n", f);
        }

        /* The public key pin authenticates the connection the page is served over, hence a man in the
         * middle could show their own one here. It is hence only shown on the console too. */
        if (c->http_public_key_pin) {
                fputs("<p>Replace <code>", f);
                fputs_html_escaped(PUBLIC_KEY_PIN_PLACEHOLDER, f);
                fputs("</code> by the HTTPS certificate public key pin shown on the console of the storage target.</p>\n", f);
        }

        if (http_access_pin(c))
                fputs("<p>HTTPS basic authentication: user name <code>" STORAGETM_HTTP_USER "</code>, with the PIN</p>\n", f);

        if (nvme_port > 0) {
                fprintf(f, "<p>NVMe-TCP: port %" PRIu16 " (%s)</p>\n", nvme_port, c->nvme_tls_hostnqn ? "TLS with PIN" : "unencrypted");

                if (c->nvme_tls_hostnqn) {
                        fputs("<p>NVMe host NQN: <code>", f);
                        fputs_html_escaped(c->nvme_tls_hostnqn, f);
                        fputs("</code></p>\n", f);
                }

                _cleanup_free_ char *command = NULL;
                r = nvme_cli_connect_command(/* subnqn= */ NULL, a->family, &a->address, nvme_port,
                                             c->nvme_tls_hostnqn ? ACCESS_PIN_PLACEHOLDER : NULL, c->nvme_tls_hostnqn, &command);
                if (r < 0)
                        return r;

                http_index_write_command("All devices via NVMe-TCP", command, f);
        }

        /* Partitions are not exposed via NVMe-TCP, and are better acquired via the whole device (or the
         * manifest) via HTTP, hence only show the commands for the devices themselves */
        FOREACH_ARRAY(e, entries, n_entries) {
                if (e->partition)
                        continue;

                const ExposedDevice *d = e->device;

                fputs("<h3>", f);
                fputs_html_escaped(d->http_name, f);
                fputs("</h3>\n", f);

                _cleanup_free_ char *curl = NULL;
                r = http_format_curl_command(d, a, /* show_secrets= */ false, &curl);
                if (r < 0)
                        return r;

                http_index_write_command(c->http_mode == HTTP_YES ? "Via HTTPS" : "Via HTTP", curl, f);

                if (nvme_port > 0 && d->nvme_nqn) {
                        _cleanup_free_ char *command = NULL;
                        r = nvme_cli_connect_command(d->nvme_nqn, a->family, &a->address, nvme_port,
                                                     c->nvme_tls_hostnqn ? ACCESS_PIN_PLACEHOLDER : NULL, c->nvme_tls_hostnqn, &command);
                        if (r < 0)
                                return r;

                        http_index_write_command("Via NVMe-TCP", command, f);
                }
        }

        return 0;
}

static mhd_result http_respond_index(Context *c, struct MHD_Connection *connection) {
        HttpEntry *entries = NULL;
        size_t n_entries = 0;
        int r;

        assert(c);
        assert(connection);

        CLEANUP_ARRAY(entries, n_entries, http_entry_array_free);

        r = http_collect(c, &entries, &n_entries);
        if (r < 0)
                return mhd_respondf(connection, r, MHD_HTTP_INTERNAL_SERVER_ERROR, "Failed to enumerate devices: %m");

        _cleanup_(memstream_done) MemStream m = {};
        FILE *f = memstream_init(&m);
        if (!f)
                return respond_oom(connection);

        fputs("<!DOCTYPE html>\n"
              "<html>\n"
              "<head>\n"
              "<meta charset=\"utf-8\">\n"
              "<title>Storage Target Mode</title>\n"
              "<style>\n"
              "table { border-collapse: collapse; }\n"
              "th, td { padding: 0.2em 0.8em; text-align: left; }\n"
              "th { background: rgba(127, 127, 127, 0.3); }\n"
              "tr:nth-child(odd) td { background: rgba(127, 127, 127, 0.08); }\n"
              "tr:nth-child(even) td { background: rgba(127, 127, 127, 0.16); }\n"
              ".num { text-align: right; }\n"
              "pre { padding: 0.4em 0.8em; background: rgba(127, 127, 127, 0.1); white-space: pre-wrap; word-break: break-all; }\n"
              "</style>\n"
              "</head>\n"
              "<body>\n"
              "<h1>Storage Target Mode</h1>\n", f);

        if (n_entries == 0)
                fputs("<p>No devices exposed.</p>\n", f);
        else {
                /* The label and UUID columns only carry GPT fields, hence hide them if there's no GPT */
                bool gpt = false;
                FOREACH_ARRAY(e, entries, n_entries)
                        if (e->gpt) {
                                gpt = true;
                                break;
                        }

                fputs("<table>\n"
                      "<tr><th>Name</th><th class=\"num\">Size</th><th class=\"num\">Sector Size</th><th>Type</th><th class=\"num\">Partition</th>", f);
                if (gpt)
                        fputs("<th>Label</th><th>UUID</th>", f);
                fputs("</tr>\n", f);

                FOREACH_ARRAY(e, entries, n_entries) {
                        /* Show the name, as that's what humans can read, but link via the disk sequence
                         * number if there is one, so that the link never refers to a different medium */
                        _cleanup_free_ char *escaped = urlescape(e->diskseq_name ?: e->name);
                        if (!escaped)
                                return respond_oom(connection);

                        fprintf(f, "<tr><td><a href=\"%s/%s\">", e->diskseq_name ? "by-diskseq" : "by-name", escaped);
                        fputs_html_escaped(e->name, f);
                        fprintf(f, "</a></td><td class=\"num\">%s</td><td class=\"num\">%" PRIu32 "</td><td>",
                                FORMAT_BYTES(e->size), e->sector_size);

                        if (e->partition) {
                                if (e->gpt_type_uuid_set)
                                        fputs_html_escaped(GPT_PARTITION_TYPE_UUID_TO_STRING_HARDER(e->gpt_type_uuid), f);
                                else
                                        fputs("partition", f);
                        } else
                                fputs(e->gpt ? "GPT disk" : "disk", f);

                        fputs("</td><td class=\"num\">", f);
                        if (e->partition && e->partno > 0)
                                fprintf(f, "%u", e->partno);
                        else
                                fputs("-", f);

                        if (gpt) {
                                fputs("</td><td>", f);
                                if (e->gpt_label)
                                        fputs_html_escaped(e->gpt_label, f);
                                else
                                        fputs("-", f);

                                /* For partitions the partition UUID, for whole devices the disk UUID */
                                fputs("</td><td>", f);
                                if (e->gpt_uuid_set)
                                        fprintf(f, "<code>%s</code>", SD_ID128_TO_UUID_STRING(e->gpt_uuid));
                                else if (e->gpt_disk_uuid_set)
                                        fprintf(f, "<code>%s</code>", SD_ID128_TO_UUID_STRING(e->gpt_disk_uuid));
                                else
                                        fputs("-", f);
                        }

                        fputs("</td></tr>\n", f);
                }

                fputs("</table>\n", f);
        }

        fputs("<p>UAPI.16 manifest: <a href=\"" UAPI16_MANIFEST_FILENAME "\">" UAPI16_MANIFEST_FILENAME "</a></p>\n", f);

        struct local_address a;
        r = http_connection_get_local_address(connection, &a);
        if (r < 0)
                log_debug_errno(r, "Failed to determine local address of connection, not showing access information: %m");
        else {
                r = http_index_write_access(c, &a, entries, n_entries, f);
                if (r < 0)
                        return respond_oom(connection);
        }

        fputs("</body>\n"
              "</html>\n", f);

        _cleanup_free_ char *buf = NULL;
        size_t sz;
        r = memstream_finalize(&m, &buf, &sz);
        if (r < 0)
                return respond_oom(connection);

        return http_respond_buffer(connection, MHD_HTTP_OK, "text/html; charset=utf-8", TAKE_PTR(buf), sz);
}

static int http_entry_build_json(const HttpEntry *e, ManifestField fields, sd_json_variant **ret) {
        int r;

        assert(e);
        assert(ret);

        /* Partitions are not acquired via their own files, but by cutting them out of the whole device via
         * HTTP range requests, so that clients replicating everything listed only have to talk to one
         * resource. */
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *contents = NULL;
        r = sd_json_build(&contents, SD_JSON_BUILD_ARRAY(
                                          SD_JSON_BUILD_OBJECT(
                                                          SD_JSON_BUILD_PAIR_STRING("file", e->source),
                                                          SD_JSON_BUILD_PAIR_CONDITION(e->partition, "offset", SD_JSON_BUILD_UNSIGNED(e->offset)),
                                                          SD_JSON_BUILD_PAIR_CONDITION(e->partition, "originalSize", SD_JSON_BUILD_UNSIGNED(e->device_size)))));
        if (r < 0)
                return r;

        /* The individual flag fields are only included if set, as their absence means they are cleared,
         * see below. If their features are not listed, the flags are not included at all. */
        bool flags = e->gpt_flags_set && FLAGS_SET(fields, MANIFEST_FIELD_GPT_FLAGS);
        bool read_only = FLAGS_SET(fields, MANIFEST_FIELD_READ_ONLY) && http_entry_get_read_only(e) > 0;

        return sd_json_buildo(
                        ret,
                        SD_JSON_BUILD_PAIR_STRING("name", e->name),
                        SD_JSON_BUILD_PAIR_UNSIGNED("size", e->size),
                        JSON_BUILD_PAIR_STRING_NON_EMPTY("gptLabel", e->gpt_label),
                        SD_JSON_BUILD_PAIR_CONDITION(e->gpt_uuid_set, "gptUuid", SD_JSON_BUILD_UUID(e->gpt_uuid)),
                        SD_JSON_BUILD_PAIR_CONDITION(e->gpt_type_uuid_set, "gptTypeUuid", SD_JSON_BUILD_UUID(e->gpt_type_uuid)),
                        SD_JSON_BUILD_PAIR_CONDITION(flags, "gptFlags", SD_JSON_BUILD_UNSIGNED(e->gpt_flags)),
                        SD_JSON_BUILD_PAIR_CONDITION(flags && FLAGS_SET(e->gpt_flags, SD_GPT_FLAG_NO_AUTO), "gptFlagNoAuto", SD_JSON_BUILD_BOOLEAN(true)),
                        SD_JSON_BUILD_PAIR_CONDITION(flags && FLAGS_SET(e->gpt_flags, SD_GPT_FLAG_GROWFS), "gptFlagGrowFileSystem", SD_JSON_BUILD_BOOLEAN(true)),
                        SD_JSON_BUILD_PAIR_CONDITION(read_only, "readOnly", SD_JSON_BUILD_BOOLEAN(true)),
                        SD_JSON_BUILD_PAIR_VARIANT("contents", contents));
}

static int http_build_manifest(const HttpEntry *entries, size_t n_entries, FILE *f) {
        int r;

        assert(entries || n_entries == 0);
        assert(f);

        _cleanup_(manifest_context_done) ManifestContext c = MANIFEST_CONTEXT_NULL;
        c.format = MANIFEST_FORMAT_UAPI16;
        c.output = f;

        r = manifest_uapi16_begin(&c);
        if (r < 0)
                return r;

        /* We list sizes, and the GPT partition entry fields if there are any GPT partitions. Note that
         * we do not list SHA256 digests: we'd have to read the full devices for that, on every request.
         * Also note that once the features of the partition flags are listed, the absence of the
         * individual flag fields means the flag is cleared. We hence list them only if all partition
         * entries are GPT partitions whose flags we know, as we'd claim otherwise that other partitions
         * have the flags cleared. Whole devices have no partition flags, and if "gptFlags" is absent it
         * follows "readOnly" (see UAPI.16), i.e. they are correctly listed, unless they are partitions
         * exposed on their own, whose flags we don't know. Similarly, once "read-only" is listed, the
         * absence of "readOnly" means writable, hence we list it only if we know the read-only state of
         * every entry: for whole devices it's their own, for partitions the GPT partition flag. (The
         * disk UUID applies to the top-level object only, but we list multiple devices.) */
        ManifestField fields = MANIFEST_FIELD_SIZE;
        bool all_gpt_flags = true, all_read_only = true;
        FOREACH_ARRAY(e, entries, n_entries) {
                if (http_entry_get_read_only(e) < 0)
                        all_read_only = false;

                if (!e->partition) {
                        if (e->partition_flags_unknown)
                                all_gpt_flags = false;
                        continue;
                }

                if (e->gpt)
                        fields |= MANIFEST_FIELD_GPT_LABEL|MANIFEST_FIELD_GPT_UUID|MANIFEST_FIELD_GPT_TYPE_UUID;
                if (!e->gpt || !e->gpt_flags_set)
                        all_gpt_flags = false;
        }
        if (all_gpt_flags)
                fields |= MANIFEST_FIELD_GPT_FLAGS|MANIFEST_FIELD_GPT_FLAG_NO_AUTO|MANIFEST_FIELD_GPT_FLAG_GROWFS;
        if (all_read_only)
                fields |= MANIFEST_FIELD_READ_ONLY;

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *features = NULL;
        r = uapi16_features_build_json(fields, &features);
        if (r < 0)
                return log_error_errno(r, "Failed to build features JSON array: %m");

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
        r = sd_json_buildo(
                        &v,
                        SD_JSON_BUILD_PAIR("mediaType", JSON_BUILD_CONST_STRING(UAPI16_MANIFEST_MEDIA_TYPE)),
                        SD_JSON_BUILD_PAIR_VARIANT("features", features),
                        /* http_collect() sorts the entries by name, i.e. in code point order */
                        SD_JSON_BUILD_PAIR("order", JSON_BUILD_CONST_STRING("codepoint")));
        if (r < 0)
                return log_error_errno(r, "Failed to build JSON object: %m");

        r = manifest_uapi16_write_object(&c, v);
        if (r < 0)
                return r;

        FOREACH_ARRAY(e, entries, n_entries) {
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *o = NULL;

                r = http_entry_build_json(e, fields, &o);
                if (r < 0)
                        return log_error_errno(r, "Failed to build JSON object: %m");

                r = manifest_uapi16_write_object(&c, o);
                if (r < 0)
                        return r;
        }

        return manifest_uapi16_end(&c);
}

static mhd_result http_respond_manifest(Context *c, struct MHD_Connection *connection) {
        HttpEntry *entries = NULL;
        size_t n_entries = 0;
        int r;

        assert(c);
        assert(connection);

        CLEANUP_ARRAY(entries, n_entries, http_entry_array_free);

        r = http_collect(c, &entries, &n_entries);
        if (r < 0)
                return mhd_respondf(connection, r, MHD_HTTP_INTERNAL_SERVER_ERROR, "Failed to enumerate devices: %m");

        _cleanup_(memstream_done) MemStream m = {};
        FILE *f = memstream_init(&m);
        if (!f)
                return respond_oom(connection);

        r = http_build_manifest(entries, n_entries, f);
        if (r < 0)
                return mhd_respondf(connection, r, MHD_HTTP_INTERNAL_SERVER_ERROR, "Failed to generate manifest: %m");

        _cleanup_free_ char *buf = NULL;
        size_t sz;
        r = memstream_finalize(&m, &buf, &sz);
        if (r < 0)
                return respond_oom(connection);

        return http_respond_buffer(connection, MHD_HTTP_OK, UAPI16_MANIFEST_MEDIA_TYPE, TAKE_PTR(buf), sz);
}

static mhd_result http_respond_data(struct MHD_Connection *connection, const char *method, const HttpEntry *e) {
        uint64_t start = 0, length;
        bool partial = false;
        int r;

        assert(connection);
        assert(method);
        assert(e);

        length = e->size;

        /* Range requests are only defined for GET, for any other method (i.e. HEAD) RFC 9110 requires the
         * "Range" header to be ignored. We have no validators (the device contents might change any time),
         * hence if the client asks for a range only if the representation is unchanged, send it the full
         * representation, as RFC 9110 requires for validators we cannot match. */
        const char *range = NULL;
        if (streq(method, "GET"))
                range = sym_MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "Range");
        if (range && !sym_MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "If-Range")) {
                uint64_t range_start, range_length;

                r = parse_http_range(range, e->size, &range_start, &range_length);
                if (r == -ERANGE) {
                        char cr[STRLEN("bytes */") + DECIMAL_STR_MAX(uint64_t)];
                        xsprintf(cr, "bytes */%" PRIu64, e->size);

                        return http_respond_error_with_header(
                                        connection,
                                        MHD_HTTP_RANGE_NOT_SATISFIABLE,
                                        "Range not satisfiable.\n",
                                        "Content-Range", cr);
                }
                if (r < 0)
                        return respond_oom(connection);
                if (r > 0) {
                        start = range_start;
                        length = range_length;
                        partial = true;
                }
        }

        /* Open a new read-only file descriptor for each response, as μhttpd takes possession of it */
        _cleanup_close_ int fd = fd_reopen(e->device->device_fd, O_RDONLY|O_CLOEXEC);
        if (fd < 0)
                return mhd_respondf(connection, fd, MHD_HTTP_INTERNAL_SERVER_ERROR, "Failed to reopen device: %m");

        _cleanup_(MHD_destroy_responsep) struct MHD_Response *response =
                sym_MHD_create_response_from_fd_at_offset64(length, fd, e->offset + start);
        if (!response)
                return respond_oom(connection);

        TAKE_FD(fd);

        char ss[DECIMAL_STR_MAX(uint32_t)];
        xsprintf(ss, "%" PRIu32, e->sector_size);

        if (sym_MHD_add_response_header(response, "Content-Type", http_entry_media_type(e)) == MHD_NO ||
            sym_MHD_add_response_header(response, "Accept-Ranges", "bytes") == MHD_NO ||
            sym_MHD_add_response_header(response, "Cache-Control", "no-store") == MHD_NO ||
            sym_MHD_add_response_header(response, HTTP_HEADER_SECTOR_SIZE, ss) == MHD_NO)
                return respond_oom(connection);

        if (partial) {
                char cr[STRLEN("bytes -/") + DECIMAL_STR_MAX(uint64_t) * 3];
                xsprintf(cr, "bytes %" PRIu64 "-%" PRIu64 "/%" PRIu64, start, start + length - 1, e->size);

                if (sym_MHD_add_response_header(response, "Content-Range", cr) == MHD_NO)
                        return respond_oom(connection);
        }

        log_debug("Serving %s%s, offset %" PRIu64 ", %" PRIu64 " bytes.", e->name, partial ? " partially" : "", start, length);

        return sym_MHD_queue_response(connection, partial ? MHD_HTTP_PARTIAL_CONTENT : MHD_HTTP_OK, response);
}

static int http_connection_check_pin(Context *c, struct MHD_Connection *connection) {
        int r;

        assert(c);
        assert(connection);

        /* Validates the HTTP basic authentication (RFC 7617) of the request, if a PIN is set. The user
         * name is not checked, the PIN alone authenticates. Returns -EPERM if the request is not
         * authenticated, and -EBUSY if too many requests with a wrong PIN were made recently, in which
         * case the PIN is not even looked at. */

        const char *expected = http_access_pin(c);
        if (!expected)
                return 0;

        if (ratelimit_exceeded_at(&c->http_auth_ratelimit, now(CLOCK_BOOTTIME)))
                return -EBUSY;

        const char *h = sym_MHD_lookup_connection_value(connection, MHD_HEADER_KIND, MHD_HTTP_HEADER_AUTHORIZATION);
        if (!h)
                return -EPERM;

        /* The scheme is case-insensitive, see RFC 9110, section 11.1 */
        const char *p = startswith_no_case(h, "Basic");
        if (!p || !IN_SET(*p, ' ', '\t'))
                return -EPERM;
        p += strspn(p, " \t");

        _cleanup_(erase_and_freep) char *decoded = NULL;
        size_t n;
        r = unbase64mem_full(p, SIZE_MAX, /* secure= */ true, (void**) &decoded, &n);
        if (r == -ENOMEM)
                return r;
        if (r < 0)
                return -EPERM;

        const char *colon = memchr(decoded, ':', n);
        if (!colon)
                return -EPERM;

        const char *pin = colon + 1;
        size_t l = n - (pin - decoded), k = strlen(expected);
        if (l != k || !memeq_constant_time(pin, expected, k)) {
                /* Every request with a wrong PIN counts, and once we're above the limit, requests are
                 * refused for a full window from now on, rather than only for the rest of the window the
                 * first wrong PIN opened, which might be over right away. */
                usec_t ts = now(CLOCK_BOOTTIME);
                if (!ratelimit_below_at(&c->http_auth_ratelimit, ts)) {
                        ratelimit_restart_window_at(&c->http_auth_ratelimit, ts);
                        log_ratelimit_warning(STORAGETM_HTTP_WRONG_PIN_LOG_RATELIMIT,
                                              "Too many HTTP requests with wrong PIN, refusing all requests requiring authentication for %s.",
                                              FORMAT_TIMESPAN(c->http_auth_ratelimit.interval, USEC_PER_SEC));
                } else
                        log_ratelimit_notice(STORAGETM_HTTP_WRONG_PIN_LOG_RATELIMIT, "HTTP request with wrong PIN refused.");
                return -EPERM;
        }

        return 0;
}

static mhd_result http_respond_file(
                Context *c,
                struct MHD_Connection *connection,
                const char *method,
                const char *url) {

        HttpEntry *entries = NULL;
        size_t n_entries = 0;
        int r;

        assert(c);
        assert(connection);
        assert(method);
        assert(url);

        CLEANUP_ARRAY(entries, n_entries, http_entry_array_free);

        bool by_diskseq = true;
        const char *name = startswith(url, "/by-diskseq/");
        if (!name) {
                by_diskseq = false;
                name = startswith(url, "/by-name/");
                if (!name)
                        return mhd_respond(connection, MHD_HTTP_NOT_FOUND, "Not found.");
        }

        r = http_connection_check_pin(c, connection);
        if (r == -ENOMEM)
                return respond_oom(connection);
        if (r == -EBUSY) {
                char retry[DECIMAL_STR_MAX(usec_t)];
                xsprintf(retry, USEC_FMT, DIV_ROUND_UP(ratelimit_left(&c->http_auth_ratelimit), USEC_PER_SEC));
                return http_respond_error_with_header(
                                connection,
                                MHD_HTTP_TOO_MANY_REQUESTS,
                                "Too many requests with wrong PIN, try again later.\n",
                                MHD_HTTP_HEADER_RETRY_AFTER, retry);
        }
        if (r < 0)
                return http_respond_error_with_header(
                                connection,
                                MHD_HTTP_UNAUTHORIZED,
                                "Authentication required, use the PIN shown on the console of the storage target.\n",
                                MHD_HTTP_HEADER_WWW_AUTHENTICATE, "Basic realm=\"" STORAGETM_HTTP_REALM "\", charset=\"UTF-8\"");

        if (!filename_is_valid(name))
                return mhd_respond(connection, MHD_HTTP_NOT_FOUND, "Not found.");

        ExposedDevice *d;
        r = by_diskseq ?
                http_find_device_by_diskseq(c, name, &d) :
                http_find_device_by_name(c, name, &d);
        if (r < 0)
                return mhd_respondf(connection, r, MHD_HTTP_INTERNAL_SERVER_ERROR, "Failed to look up device: %m");
        if (r == 0)
                return mhd_respond(connection, MHD_HTTP_NOT_FOUND, "Not found.");

        /* The device itself, or one of its partitions */
        r = http_device_collect_graceful(d, &entries, &n_entries);
        if (r < 0)
                return respond_oom(connection);

        FOREACH_ARRAY(e, entries, n_entries)
                if (streq_ptr(by_diskseq ? e->diskseq_name : e->name, name))
                        return http_respond_data(connection, method, e);

        return mhd_respond(connection, MHD_HTTP_NOT_FOUND, "Not found.");
}

static mhd_result http_request_handler(
                void *cls,
                struct MHD_Connection *connection,
                const char *url,
                const char *method,
                const char *version,
                const char *upload_data,
                size_t *upload_data_size,
                void **connection_cls) {

        Context *c = ASSERT_PTR(cls);

        assert(connection);
        assert(url);
        assert(method);
        assert(upload_data_size);
        assert(connection_cls);

        if (!STR_IN_SET(method, "GET", "HEAD"))
                return http_respond_error_with_header(
                                connection,
                                MHD_HTTP_METHOD_NOT_ALLOWED,
                                "Method not allowed, only GET and HEAD are supported.\n",
                                "Allow", "GET, HEAD");

        /* The first invocation is for the request header only, respond once we got everything */
        if (!*connection_cls) {
                *connection_cls = c; /* any non-NULL marker will do */
                return MHD_YES;
        }

        if (*upload_data_size > 0)
                return mhd_respond(connection, MHD_HTTP_BAD_REQUEST, "Request body not supported.");

        log_debug("HTTP %s %s", method, url);

        if (STR_IN_SET(url, "/", "/index.html"))
                return http_respond_index(c, connection);

        if (streq(url, "/" UAPI16_MANIFEST_FILENAME))
                return http_respond_manifest(c, connection);

        return http_respond_file(c, connection, method, url);
}

static int http_server_dispatch(Context *c);

static int on_http_io(sd_event_source *es, int fd, uint32_t revents, void *userdata) {
        return http_server_dispatch(ASSERT_PTR(userdata));
}

static int on_http_timer(sd_event_source *es, uint64_t usec, void *userdata) {
        return http_server_dispatch(ASSERT_PTR(userdata));
}

static int http_server_dispatch(Context *c) {
        int r;

        assert(c);

        if (sym_MHD_run(c->http_daemon) == MHD_NO)
                log_warning("Failed to process HTTP connections, ignoring.");

        MHD_UNSIGNED_LONG_LONG timeout;
        if (sym_MHD_get_timeout(c->http_daemon, &timeout) == MHD_NO) {
                /* No timeout pending */
                (void) event_source_disable(c->http_timer_event_source);
                return 0;
        }

        r = event_reset_time_relative(
                        sd_event_source_get_event(c->http_io_event_source),
                        &c->http_timer_event_source,
                        CLOCK_MONOTONIC,
                        timeout >= USEC_INFINITY / USEC_PER_MSEC ? USEC_INFINITY - 1 : (usec_t) timeout * USEC_PER_MSEC,
                        /* accuracy= */ 0,
                        on_http_timer,
                        c,
                        SD_EVENT_PRIORITY_NORMAL,
                        "storagetm-http-timer",
                        /* force_reset= */ true);
        if (r < 0)
                log_warning_errno(r, "Failed to arm HTTP timer, ignoring: %m");

        return 0;
}

static int http_server_setup_tls(Context *c) {
#if HAVE_OPENSSL
        int r;

        assert(c);

        /* Generates a key and a self-signed certificate for it. These are never written to disk, and hence
         * forgotten once we exit. Clients are supposed to pin the public key we show on screen. */

        _cleanup_(EVP_PKEY_freep) EVP_PKEY *pkey = NULL;
        r = ecc_pkey_new(NID_X9_62_prime256v1, &pkey);
        if (r < 0)
                return log_error_errno(r, "Failed to generate private key: %m");

        _cleanup_(X509_freep) X509 *certificate = NULL;
        r = x509_new_self_signed(pkey, "systemd-storagetm", STORAGETM_HTTPS_CERTIFICATE_VALIDITY_DAYS, &certificate);
        if (r < 0)
                return log_error_errno(r, "Failed to generate self-signed certificate: %m");

        r = openssl_private_key_to_pem_traditional(pkey, &c->http_key_pem);
        if (r < 0)
                return log_error_errno(r, "Failed to format private key as PEM: %m");

        r = x509_to_pem(certificate, &c->http_certificate_pem);
        if (r < 0)
                return log_error_errno(r, "Failed to format certificate as PEM: %m");

        /* curl pins the SHA256 digest of the DER encoded SubjectPublicKeyInfo */
        _cleanup_(OPENSSL_freep) void *der = NULL;
        int n = sym_i2d_PUBKEY(pkey, (unsigned char**) &der);
        if (n < 0)
                return log_openssl_errors(LOG_ERR, "Failed to convert public key to DER");

        _cleanup_free_ char *b64 = NULL;
        if (base64mem(SHA256_DIRECT(der, n), SHA256_DIGEST_SIZE, &b64) < 0)
                return log_oom();

        c->http_public_key_pin = strjoin("sha256//", b64);
        if (!c->http_public_key_pin)
                return log_oom();

        return 0;
#else
        return log_debug_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "OpenSSL support is not compiled in.");
#endif
}

static void http_logger(void *arg, const char *fmt, va_list ap) {
        /* libmicrohttpd logs errors of individual connections, for example when a client aborts the TLS
         * handshake because it does not trust our self-signed certificate, which browsers do until the user
         * accepted it ("received handshake message out of context"). That's expected and nothing to act
         * on, and would only clutter the console we show the connection information on, hence log at debug
         * level only. */

        const char *f = strjoina("microhttpd: ", fmt);

        DISABLE_WARNING_FORMAT_NONLITERAL;
        log_internalv(LOG_DEBUG, /* error= */ 0, /* file= */ NULL, /* line= */ 0, /* func= */ NULL, /* build_id= */ NULL, f, ap);
        REENABLE_WARNING;
}

int http_server_setup(Context *c, sd_event *event) {
        int r;

        assert(c);
        assert(event);
        assert(IN_SET(c->http_mode, HTTP_YES, HTTP_INSECURE));
        assert(c->http_port > 0);
        assert(!c->http_daemon);

        c->http_auth_ratelimit = STORAGETM_HTTP_AUTH_RATELIMIT;

        r = dlopen_microhttpd(LOG_DEBUG);
        if (r < 0)
                return r;

        c->http_ip_family = socket_ipv6_is_enabled() ? AF_INET6 : AF_INET;

        bool tls = c->http_mode == HTTP_YES;
        if (tls) {
                r = http_server_setup_tls(c);
                if (r < 0)
                        return r;
        }

        /* μhttpd uses the key and certificate as long as it runs, hence we keep them around */
        struct MHD_OptionItem opts[] = {
                { MHD_OPTION_EXTERNAL_LOGGER,                       (intptr_t) http_logger,                NULL                    },
                { MHD_OPTION_CONNECTION_MEMORY_LIMIT,               STORAGETM_HTTP_MEMORY_MAX,             NULL                    },
                { MHD_OPTION_CONNECTION_TIMEOUT,                    STORAGETM_HTTP_CONNECTION_TIMEOUT_SEC, NULL                    },
                { MHD_OPTION_PER_IP_CONNECTION_LIMIT,               STORAGETM_HTTP_CONNECTIONS_PER_IP_MAX, NULL                    },
                { tls ? MHD_OPTION_HTTPS_MEM_KEY : MHD_OPTION_END,  0,                                     c->http_key_pem         },
                { tls ? MHD_OPTION_HTTPS_MEM_CERT : MHD_OPTION_END, 0,                                     c->http_certificate_pem },
                { MHD_OPTION_END,                                   0,                                     NULL                    },
        };

        c->http_daemon = sym_MHD_start_daemon(
                        MHD_USE_DEBUG|MHD_USE_EPOLL|(c->http_ip_family == AF_INET6 ? MHD_USE_DUAL_STACK : 0)|(tls ? MHD_USE_TLS : 0),
                        c->http_port,
                        /* apc= */ NULL,
                        /* apc_cls= */ NULL,
                        http_request_handler,
                        /* dh_cls= */ c,
                        MHD_OPTION_ARRAY,
                        opts,
                        MHD_OPTION_END);
        /* μhttpd does not tell us why it failed (the port might be in use, or TLS not supported), hence
         * use a generic error */
        if (!c->http_daemon)
                return log_error_errno(SYNTHETIC_ERRNO(EIO),
                                       "Failed to start %s server on port %" PRIu16 "%s.",
                                       tls ? "HTTPS" : "HTTP", c->http_port,
                                       tls ? " (libmicrohttpd might lack TLS support)" : "");

        const union MHD_DaemonInfo *info = sym_MHD_get_daemon_info(c->http_daemon, MHD_DAEMON_INFO_EPOLL_FD_LINUX_ONLY);
        if (!info)
                return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "Failed to acquire epoll fd of HTTP server.");

        r = sd_event_add_io(event, &c->http_io_event_source, info->listen_fd, EPOLLIN, on_http_io, c);
        if (r < 0)
                return log_error_errno(r, "Failed to add HTTP server to event loop: %m");

        (void) sd_event_source_set_description(c->http_io_event_source, "storagetm-http-io");

        /* Process anything pending right-away, and arm the timer */
        (void) http_server_dispatch(c);

        return 0;
}

void http_server_done(Context *c) {
        assert(c);

        /* The devices are owned by the context, and are expected to have been removed already */
        assert(hashmap_isempty(c->http_devices_by_name));
        assert(hashmap_isempty(c->http_devices_by_diskseq));
        c->http_devices_by_name = hashmap_free(c->http_devices_by_name);
        c->http_devices_by_diskseq = hashmap_free(c->http_devices_by_diskseq);

        c->http_io_event_source = sd_event_source_disable_unref(c->http_io_event_source);
        c->http_timer_event_source = sd_event_source_disable_unref(c->http_timer_event_source);

        if (c->http_daemon) {
                sym_MHD_stop_daemon(c->http_daemon);
                c->http_daemon = NULL;
        }

        c->http_key_pem = erase_and_free(c->http_key_pem);
        c->http_certificate_pem = mfree(c->http_certificate_pem);
        c->http_public_key_pin = mfree(c->http_public_key_pin);
}

int http_server_add_device(Context *c, ExposedDevice *d) {
        int r;

        assert(c);
        assert(c->http_daemon);
        assert(d);
        assert(d->context == c);
        assert(d->device);
        assert(!d->http_name);
        assert(!d->http_diskseq_name);

        _cleanup_free_ char *name = NULL, *diskseq_name = NULL;
        if (S_ISBLK(d->device_stat.st_mode)) {
                _cleanup_(sd_device_unrefp) sd_device *dev = NULL;

                r = sd_device_new_from_devnum(&dev, 'b', d->device_stat.st_rdev);
                if (r < 0)
                        return log_error_errno(r, "Failed to get device object for '%s': %m", d->device);

                r = device_get_name(dev, d->device, &name);
                if (r < 0)
                        return log_device_error_errno(dev, r, "Failed to determine name of '%s': %m", d->device);

                r = device_get_diskseq_name(dev, &diskseq_name);
                if (r < 0)
                        return log_device_error_errno(dev, r, "Failed to determine disk sequence number of '%s': %m", d->device);
        } else {
                assert(S_ISREG(d->device_stat.st_mode));

                r = path_extract_filename(d->device, &name);
                if (r < 0)
                        return log_error_errno(r, "Failed to extract file name from '%s': %m", d->device);
        }

        if (!uapi16_name_is_valid(name)) {
                log_warning("File name '%s' of '%s' is not suitable for HTTP, not exposing it via HTTP.", name, d->device);
                return 0;
        }

        if (hashmap_contains(c->http_devices_by_name, name)) {
                log_warning("File name '%s' of '%s' is already taken, not exposing it via HTTP.", name, d->device);
                return 0;
        }

        /* The same device is never exposed twice, but be safe */
        if (diskseq_name && hashmap_contains(c->http_devices_by_diskseq, diskseq_name)) {
                log_warning("Disk sequence number '%s' of '%s' is already taken, not exposing it via HTTP.", diskseq_name, d->device);
                return 0;
        }

        r = hashmap_ensure_put(&c->http_devices_by_name, &string_hash_ops, name, d);
        if (r < 0)
                return log_error_errno(r, "Failed to add device to hash table: %m");

        d->http_name = TAKE_PTR(name);

        if (diskseq_name) {
                r = hashmap_ensure_put(&c->http_devices_by_diskseq, &string_hash_ops, diskseq_name, d);
                if (r < 0) {
                        http_device_done(d);
                        return log_error_errno(r, "Failed to add device to hash table: %m");
                }

                d->http_diskseq_name = TAKE_PTR(diskseq_name);
        }

        log_debug("Exposing '%s' via HTTP as '%s'.", d->device, d->http_name);
        return 1;
}

void http_device_done(ExposedDevice *d) {
        assert(d);

        if (d->http_name)
                hashmap_remove_value(d->context->http_devices_by_name, d->http_name, d);
        if (d->http_diskseq_name)
                hashmap_remove_value(d->context->http_devices_by_diskseq, d->http_diskseq_name, d);

        d->http_name = mfree(d->http_name);
        d->http_diskseq_name = mfree(d->http_diskseq_name);
}

static const char* http_server_label(Context *c) {
        assert(c);
        return c->http_mode == HTTP_YES ? "HTTPS:   " : "HTTP:    ";
}

static int http_server_get_addresses(Context *c, struct local_address **ret) {
        int n;

        assert(c);
        assert(ret);

        n = local_addresses(/* context= */ NULL, /* ifindex= */ 0, c->http_ip_family == AF_INET6 ? AF_UNSPEC : AF_INET, ret);
        if (n < 0)
                return log_error_errno(n, "Failed to determine local IP addresses: %m");

        return n;
}

int http_server_format_url(Context *c, const struct local_address *a, char **ret) {
        assert(c);
        assert(a);
        assert(ret);

        if (!c->http_daemon)
                return -EOPNOTSUPP;

        if (a->family == AF_INET6 && c->http_ip_family != AF_INET6)
                return -EAFNOSUPPORT;

        return http_format_url(a, c->http_port, c->http_mode, ret);
}

int http_server_report(Context *c) {
        int r;

        assert(c);

        if (!c->http_daemon)
                return 0;

        _cleanup_free_ struct local_address *addresses = NULL;
        int n_addresses = http_server_get_addresses(c, &addresses);
        if (n_addresses < 0)
                return n_addresses;

        log_notice("%s %s %s%sListening on port %" PRIu16 " (read-only%s)",
                   http_server_label(c),
                   glyph(GLYPH_ARROW_RIGHT),
                   optional_glyph(GLYPH_WORLD), optional_glyph(GLYPH_SPACE),
                   c->http_port,
                   c->http_mode == HTTP_YES ? ", self-signed certificate" : ", unencrypted");

        if (c->http_public_key_pin)
                log_info("          %s Certificate public key pin: %s",
                         glyph(http_access_pin(c) || n_addresses > 0 ? GLYPH_TREE_BRANCH : GLYPH_TREE_RIGHT),
                         c->http_public_key_pin);

        if (http_access_pin(c))
                log_info("          %s User name: %s, PIN: %s",
                         glyph(n_addresses > 0 ? GLYPH_TREE_BRANCH : GLYPH_TREE_RIGHT),
                         STORAGETM_HTTP_USER, http_access_pin(c));

        FOREACH_ARRAY(a, addresses, n_addresses) {
                _cleanup_free_ char *url = NULL;

                r = http_format_url(a, c->http_port, c->http_mode, &url);
                if (r < 0)
                        return log_oom();

                log_info("          %s Try in web browser: %s",
                         glyph(a >= addresses + (n_addresses - 1) ? GLYPH_TREE_RIGHT : GLYPH_TREE_BRANCH),
                         url);
        }

        return 0;
}

int http_device_report(ExposedDevice *d) {
        int r;

        assert(d);

        if (!d->http_name)
                return 0;

        Context *c = ASSERT_PTR(d->context);

        _cleanup_free_ struct local_address *addresses = NULL;
        int n_addresses = http_server_get_addresses(c, &addresses);
        if (n_addresses < 0)
                return n_addresses;

        log_notice("%s %s %s%s%s (%s)",
                   http_server_label(c),
                   glyph(GLYPH_ARROW_RIGHT),
                   optional_glyph(GLYPH_COMPUTER_DISK), optional_glyph(GLYPH_SPACE),
                   d->http_name, d->device);

        FOREACH_ARRAY(a, addresses, n_addresses) {
                _cleanup_free_ char *command = NULL;

                r = http_format_curl_command(d, a, /* show_secrets= */ true, &command);
                if (r < 0)
                        return log_oom();

                log_info("          %s Try for specific device: %s",
                         glyph(a >= addresses + (n_addresses - 1) ? GLYPH_TREE_RIGHT : GLYPH_TREE_BRANCH),
                         command);
        }

        return 0;
}

#else

int http_server_setup(Context *c, sd_event *event) {
        return log_debug_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "libmicrohttpd support is not compiled in.");
}

void http_server_done(Context *c) {
        assert(c);
        assert(!c->http_daemon);
}

int http_server_add_device(Context *c, ExposedDevice *d) {
        assert(c);
        assert(d);

        /* Not reached, as http_server_setup() never sets up a daemon in this case */
        return -EOPNOTSUPP;
}

void http_device_done(ExposedDevice *d) {
        assert(d);
        assert(!d->http_name);
}

int http_server_format_url(Context *c, const struct local_address *a, char **ret) {
        return -EOPNOTSUPP;
}

int http_server_report(Context *c) {
        return 0;
}

int http_device_report(ExposedDevice *d) {
        assert(d);
        assert(!d->http_name);
        return 0;
}

#endif
