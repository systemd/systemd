/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-device.h"
#include "sd-json.h"
#include "sd-varlink.h"

#include "alloc-util.h"
#include "cgroup-util.h"
#include "device-util.h"
#include "devnum-util.h"
#include "extract-word.h"
#include "fd-util.h"
#include "fileio.h"
#include "hashmap.h"
#include "json-util.h"
#include "log.h"
#include "macro.h"
#include "metrics.h"
#include "parse-util.h"
#include "report-cgroup.h"
#include "string-util.h"

static int io_device_node_lookup(dev_t devno, char **ret) {
        _cleanup_(sd_device_unrefp) sd_device *dev = NULL;
        const char *node;
        int r;

        assert(ret);

        /* The device node is only a human readable label, it's okay if we fail to look it up. */
        r = sd_device_new_from_devnum(&dev, 'b', devno);
        if (r < 0) {
                log_debug_errno(r, "Failed to get block device " DEVNUM_FORMAT_STR ", ignoring: %m",
                                DEVNUM_FORMAT_VAL(devno));
                *ret = NULL;
                return 0;
        }

        r = sd_device_get_devname(dev, &node);
        if (r < 0) {
                log_device_debug_errno(dev, r, "Failed to get device node, ignoring: %m");
                *ret = NULL;
                return 0;
        }

        return strdup_to(ret, node);
}

static int io_device_node(Hashmap **cache, dev_t devno, const char **ret) {
        _cleanup_free_ char *node = NULL;
        const char *cached;
        int r;

        assert(cache);
        assert(ret);

        cached = hashmap_get(*cache, DEVNUM_TO_PTR(devno));
        if (cached || hashmap_contains(*cache, DEVNUM_TO_PTR(devno))) {
                *ret = cached;
                return 0;
        }

        r = io_device_node_lookup(devno, &node);
        if (r < 0)
                return r;

        /* Cache NULL too, so missing device nodes are only looked up once per scrape. */
        r = hashmap_ensure_put(cache, &trivial_hash_ops_value_free, DEVNUM_TO_PTR(devno), node);
        if (r < 0)
                return r;

        *ret = TAKE_PTR(node);
        return 0;
}

static int io_device_send(
                const MetricFamily *mf,
                sd_varlink *link,
                const char *unit,
                const char *device,
                const char *node,
                const char *type,
                uint64_t value) {

        _cleanup_(sd_json_variant_unrefp) sd_json_variant *fields = NULL;
        int r;

        assert(mf);
        assert(link);
        assert(unit);

        if (device || node || type) {
                r = sd_json_buildo(
                        &fields,
                        JSON_BUILD_PAIR_STRING_NON_EMPTY("device", device),
                        JSON_BUILD_PAIR_STRING_NON_EMPTY("deviceNode", node),
                        JSON_BUILD_PAIR_STRING_NON_EMPTY("type", type));
                if (r < 0)
                        return r;
        }

        return metric_build_send_unsigned(mf, link, unit, value, fields);
}

static int io_open(const char *path, const char *attribute, FILE **ret) {
        _cleanup_free_ char *fn = NULL;
        int r;

        assert(path);
        assert(attribute);
        assert(ret);

        r = cg_get_path(path, attribute, &fn);
        if (r < 0)
                return r;

        FILE *f = fopen(fn, "re");
        if (!f) {
                /* Not every cgroup has these files, and io.weight needs CONFIG_BLK_CGROUP_IOCOST */
                if (errno != ENOENT)
                        log_debug_errno(errno, "Failed to open %s, ignoring: %m", fn);
                *ret = NULL;
                return 0;
        }

        *ret = f;
        return 1;
}

/* Reads the next "MAJ:MIN key=value ..." line. Returns 0 at EOF, > 0 if a line was read. Lines
 * without a valid device number are returned with *ret_majmin set to NULL. *ret_rest points into
 * *ret_line, after the device number. */
static int io_read_device_line(
                FILE *f,
                char **ret_line,
                char **ret_majmin,
                dev_t *ret_devno,
                const char **ret_rest) {
        _cleanup_free_ char *line = NULL, *majmin = NULL;
        const char *p;
        int r;

        assert(f);
        assert(ret_line);
        assert(ret_majmin);
        assert(ret_devno);
        assert(ret_rest);

        r = read_line(f, LONG_LINE_MAX, &line);
        if (r <= 0)
                return r;

        p = line;
        r = extract_first_word(&p, &majmin, /* separators= */ NULL, /* flags= */ 0);
        if (r < 0)
                return r;
        if (r == 0 || parse_devnum(majmin, ret_devno) < 0)
                majmin = mfree(majmin);

        *ret_rest = p;
        *ret_line = TAKE_PTR(line);
        *ret_majmin = TAKE_PTR(majmin);
        return 1;
}

static int io_stat_send(
                const MetricFamily mf[static _CGROUP_METRIC_FAMILY_MAX],
                sd_varlink *link,
                const char *path,
                const char *unit,
                Hashmap **device_nodes) {

        static const struct {
                const char *key;
                const char *type;
                CGroupMetricFamily per_device;
                CGroupMetricFamily total;
        } map[] = {
                { "rbytes=", "read",    CGROUP_IO_PER_DEVICE_BYTES,      CGROUP_IO_BYTES      },
                { "wbytes=", "write",   CGROUP_IO_PER_DEVICE_BYTES,      CGROUP_IO_BYTES      },
                { "dbytes=", "discard", CGROUP_IO_PER_DEVICE_BYTES,      CGROUP_IO_BYTES      },
                { "rios=",   "read",    CGROUP_IO_PER_DEVICE_OPERATIONS, CGROUP_IO_OPERATIONS },
                { "wios=",   "write",   CGROUP_IO_PER_DEVICE_OPERATIONS, CGROUP_IO_OPERATIONS },
                { "dios=",   "discard", CGROUP_IO_PER_DEVICE_OPERATIONS, CGROUP_IO_OPERATIONS },
        };
        _cleanup_fclose_ FILE *f = NULL;
        uint64_t totals[ELEMENTSOF(map)] = {};
        int r;

        r = io_open(path, "io.stat", &f);
        if (r <= 0)
                return r;

        for (;;) {
                _cleanup_free_ char *line = NULL, *majmin = NULL;
                const char *p, *node;
                dev_t devno = 0;

                r = io_read_device_line(f, &line, &majmin, &devno, &p);
                if (r < 0) {
                        if (r == -ENOMEM)
                                return r;
                        log_debug_errno(r, "Failed to read %s/io.stat, ignoring: %m", path);
                        return 0;
                }
                if (r == 0)
                        break;
                if (!majmin)
                        continue;

                r = io_device_node(device_nodes, devno, &node);
                if (r < 0)
                        return r;

                for (;;) {
                        _cleanup_free_ char *word = NULL;

                        r = extract_first_word(&p, &word, /* separators= */ NULL, /* flags= */ 0);
                        if (r < 0)
                                return r;
                        if (r == 0)
                                break;

                        FOREACH_ELEMENT(m, map) {
                                const char *s = startswith(word, m->key);
                                uint64_t v;

                                if (!s)
                                        continue;

                                r = safe_atou64(s, &v);
                                if (r < 0) {
                                        log_debug_errno(r, "Failed to parse '%s' in %s/io.stat, ignoring: %m", word, path);
                                        break;
                                }

                                r = io_device_send(mf + m->per_device, link, unit, majmin, node, m->type, v);
                                if (r < 0)
                                        return r;

                                size_t i = m - map;
                                totals[i] = saturate_add(totals[i], v, UINT64_MAX);
                                break;
                        }
                }
        }

        /* Per unit totals across all devices, labeled by operation type.
         * Sent whenever io.stat is readable, even if no device has done IO yet.
         * Totals saturate at UINT64_MAX on overflow. */
        for (size_t i = 0; i < ELEMENTSOF(map); i++) {
                r = io_device_send(mf + map[i].total, link, unit,
                                   /* device= */ NULL, /* node= */ NULL, map[i].type, totals[i]);
                if (r < 0)
                        return r;
        }

        return 0;
}

static int io_max_send(
                const MetricFamily mf[static _CGROUP_METRIC_FAMILY_MAX],
                sd_varlink *link,
                const char *path,
                const char *unit,
                Hashmap **device_nodes) {

        static const struct {
                const char *key;
                const char *type;
                CGroupMetricFamily family;
        } map[] = {
                { "rbps=",  "read",  CGROUP_IO_PER_DEVICE_MAX_BYTES_PER_SEC      },
                { "wbps=",  "write", CGROUP_IO_PER_DEVICE_MAX_BYTES_PER_SEC      },
                { "riops=", "read",  CGROUP_IO_PER_DEVICE_MAX_OPERATIONS_PER_SEC },
                { "wiops=", "write", CGROUP_IO_PER_DEVICE_MAX_OPERATIONS_PER_SEC },
        };
        _cleanup_fclose_ FILE *f = NULL;
        int r;

        r = io_open(path, "io.max", &f);
        if (r <= 0)
                return r;

        for (;;) {
                _cleanup_free_ char *line = NULL, *majmin = NULL;
                const char *p, *node;
                dev_t devno = 0;

                r = io_read_device_line(f, &line, &majmin, &devno, &p);
                if (r < 0) {
                        if (r == -ENOMEM)
                                return r;
                        log_debug_errno(r, "Failed to read %s/io.max, ignoring: %m", path);
                        return 0;
                }
                if (r == 0)
                        break;
                if (!majmin)
                        continue;

                r = io_device_node(device_nodes, devno, &node);
                if (r < 0)
                        return r;

                for (;;) {
                        _cleanup_free_ char *word = NULL;

                        r = extract_first_word(&p, &word, /* separators= */ NULL, /* flags= */ 0);
                        if (r < 0)
                                return r;
                        if (r == 0)
                                break;

                        FOREACH_ELEMENT(m, map) {
                                const char *s = startswith(word, m->key);
                                uint64_t v;

                                if (!s)
                                        continue;

                                if (streq(s, "max"))
                                        v = CGROUP_LIMIT_MAX;
                                else {
                                        r = safe_atou64(s, &v);
                                        if (r < 0) {
                                                log_debug_errno(r, "Failed to parse '%s' in %s/io.max, ignoring: %m", word, path);
                                                break;
                                        }
                                }

                                r = io_device_send(mf + m->family, link, unit, majmin, node, m->type, v);
                                if (r < 0)
                                        return r;

                                break;
                        }
                }
        }

        return 0;
}

static int io_weight_send(
                const MetricFamily mf[static _CGROUP_METRIC_FAMILY_MAX],
                sd_varlink *link,
                const char *path,
                const char *unit,
                Hashmap **device_nodes) {

        _cleanup_fclose_ FILE *f = NULL;
        int r;

        r = io_open(path, "io.weight", &f);
        if (r <= 0)
                return r;

        for (;;) {
                _cleanup_free_ char *line = NULL, *key = NULL, *val = NULL;
                const char *p, *node = NULL;
                uint64_t weight;
                dev_t devno = 0;
                bool is_default;

                r = read_line(f, LONG_LINE_MAX, &line);
                if (r < 0) {
                        if (r == -ENOMEM)
                                return r;
                        log_debug_errno(r, "Failed to read %s/io.weight, ignoring: %m", path);
                        return 0;
                }
                if (r == 0)
                        break;

                p = line;
                r = extract_many_words(&p, /* separators= */ NULL, /* flags= */ 0, &key, &val);
                if (r < 0)
                        return r;
                if (r < 2)
                        continue;

                is_default = streq(key, "default");
                if (!is_default && parse_devnum(key, &devno) < 0)
                        continue;

                r = safe_atou64(val, &weight);
                if (r < 0) {
                        log_debug_errno(r, "Failed to parse '%s' in %s/io.weight, ignoring: %m", line, path);
                        continue;
                }

                if (!is_default) {
                        r = io_device_node(device_nodes, devno, &node);
                        if (r < 0)
                                return r;
                }

                r = io_device_send(mf + CGROUP_IO_PER_DEVICE_WEIGHT, link, unit,
                                   is_default ? NULL : key, node, /* type= */ NULL, weight);
                if (r < 0)
                        return r;
        }

        return 0;
}

int report_cgroup_io_send(
                const MetricFamily *mf,
                sd_varlink *link,
                const char *path,
                const char *unit,
                Hashmap **device_nodes) {

        int r;

        assert(mf);
        assert(link);
        assert(path);
        assert(unit);
        assert(device_nodes);

        r = io_stat_send(mf, link, path, unit, device_nodes);
        if (r < 0)
                return r;

        r = io_max_send(mf, link, path, unit, device_nodes);
        if (r < 0)
                return r;

        return io_weight_send(mf, link, path, unit, device_nodes);
}
