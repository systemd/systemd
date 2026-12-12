/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <linux/dm-ioctl.h>

#include "alloc-util.h"
#include "extract-word.h"
#include "devmapper-util.h"
#include "log.h"
#include "parse-util.h"
#include "string-util.h"
#include "strv.h"
#include "fd-util.h"
#include "fs-util.h"
#include "errno-util.h"

int dm_ioctl_run(const char *name, uint32_t cmd, struct dm_ioctl *data, size_t data_size) {
        _cleanup_close_ int fd = -EBADF;
        struct dm_ioctl *dm = data;
        int r;

        assert(name);
        assert(data);
        assert(data_size >= sizeof(struct dm_ioctl));

        if (data_size > UINT32_MAX)
                return log_debug_errno(SYNTHETIC_ERRNO(EOVERFLOW), "DM ioctl data too large.");

        dm->version[0] = DM_VERSION_MAJOR;
        dm->version[1] = DM_VERSION_MINOR;
        dm->version[2] = DM_VERSION_PATCHLEVEL;
        dm->data_size = data_size;

        if (strlen(name) >= sizeof_field(struct dm_ioctl, name))
                return log_debug_errno(SYNTHETIC_ERRNO(ENAMETOOLONG),
                               "DM device name too long: %s", name);
        strncpy_exact(dm->name, name, sizeof(dm->name));

        fd = xopenat(AT_FDCWD, "/dev/mapper/control", O_RDWR);
        if (fd < 0)
                return log_debug_errno(fd, "Failed to open /dev/mapper/control: %m");

        r = RET_NERRNO(ioctl(fd, cmd, dm));
        if (r < 0) {
                if (r == -ENXIO && cmd == DM_DEV_REMOVE) {
                        log_full_errno(LOG_DEBUG, r, "Device \"%s\" is already inactive, ignoring: %m", dm->name);
                        return 0;
                }
                return log_debug_errno(r, "DM ioctl failed: %m");
        }
        return 0;
}

static int dm_load_table(const char *name, const char *target_type, uint64_t start, uint64_t size, const char *target_params, uint32_t flags) {
        char *params_buf;
        size_t params_len, target_size, dm_size;
        _cleanup_free_ struct dm_ioctl *dm = NULL;
        struct dm_target_spec *tgt;

        assert(name);
        assert(target_params);

        params_len = strlen(target_params);
        target_size = sizeof(struct dm_target_spec);
        if (!ADD_SAFE(&params_len, params_len, 1) ||
            !ADD_SAFE(&target_size, target_size, params_len))
                return log_debug_errno(SYNTHETIC_ERRNO(EOVERFLOW), "DM target parameters too long.");

        /* ensure that dm_size is always aligned, so it makes the buffer actually match what .next claims */
        target_size = ALIGN8(target_size);
        dm_size = ALIGN8(sizeof(struct dm_ioctl));
        if (target_size == SIZE_MAX ||
            !ADD_SAFE(&dm_size, dm_size, target_size))
                return log_debug_errno(SYNTHETIC_ERRNO(EOVERFLOW), "DM target parameters too long.");

        dm = malloc0(dm_size);
        if (!dm)
                return log_oom();
        *dm = (struct dm_ioctl) {
                .data_start = ALIGN8(sizeof(struct dm_ioctl)),
                .target_count = 1,
                .flags = flags,
        };

        tgt = CAST_ALIGN_PTR(struct dm_target_spec, (uint8_t *) dm + dm->data_start);
        *tgt = (struct dm_target_spec) {
                .sector_start = start,
                .length = size,
                /* Per linux/dm-ioctl.h: next is the byte offset from this dm_target_spec to the next one,
                 * rounded up to 8-byte alignment. With target_count == 1 next == 0 works, but set it
                 * correctly to avoid silent breakage if a second target is ever added. */
                .next = target_size,
        };
        strncpy(tgt->target_type, target_type, sizeof(tgt->target_type));

        params_buf = (char *) tgt + ALIGN8(sizeof(struct dm_target_spec));
        memcpy(params_buf, target_params, params_len);

        return dm_ioctl_run(name, DM_TABLE_LOAD, dm, dm_size);
}

static int resume(const char *name) {
        struct dm_ioctl dm = {};
        int r;

        r = dm_ioctl_run(name, DM_DEV_SUSPEND, &dm, sizeof(dm));
        if (r < 0)
                return r;

        return 0;
}

static int get_params(const char *name, uint64_t *start, uint64_t *size, char **ret) {
        _cleanup_free_ struct dm_ioctl *dm = NULL;
        size_t data_size = 16384;
        struct dm_target_spec *tgt;
        char *params;
        size_t params_max_len;
        int r;

        assert(ret);
        assert(start);
        assert(size);

        dm = malloc0(data_size);
        if (!dm)
                return log_oom();

        *dm = (struct dm_ioctl) {
                .data_start = ALIGN8(sizeof(struct dm_ioctl)),
                .flags = DM_STATUS_TABLE_FLAG,
        };

        r = dm_ioctl_run(name, DM_TABLE_STATUS, dm, data_size);
        if (r < 0)
                return r;

        assert(dm->data_size >= sizeof(struct dm_ioctl));

        if (dm->target_count != 1)
                return -EINVAL;

        tgt = CAST_ALIGN_PTR(struct dm_target_spec, (uint8_t *)dm + dm->data_start);

        assert((uint8_t *)dm + dm->data_size >= (uint8_t *)tgt + sizeof(struct dm_target_spec));

        if (!streq(tgt->target_type, "verity"))
                return -EINVAL;

        params = (char *)tgt + ALIGN8(sizeof(struct dm_target_spec));
        params_max_len = (char *)dm + dm->data_size - params;

        *ret = strndup(params, params_max_len);
        if (!*ret)
                return log_oom();
        *start = tgt->sector_start;
        *size = tgt->length;

        return 0;
}

static int reload_params(const char *name, const char *params, uint64_t start, uint64_t size) {
        return dm_load_table(name, "verity", start, size, params, DM_READONLY_FLAG);
}

static int device_name(dev_t dev, char **ret) {
        assert(ret);
        assert(!*ret);

        if (asprintf(ret, "%u:%u", major(dev), minor(dev)) < 0)
                return -ENOMEM;

        return 0;
}

static int parse_verity_table(const char *params, char ***ret) {
        _cleanup_strv_free_ char **parsed = NULL;
        _cleanup_free_ char *opt_size_str = NULL;
        size_t i = 0;
        unsigned opt_size;
        int r;

        assert(params);
        assert(ret);
        assert(!*ret);

        for (; i < 10; ++i) {
                _cleanup_free_ char *param = NULL;

                r = extract_first_word(&params, &param, " ", /* flags= */ 0);
                if (r < 0)
                        return r;

                if (r == 0)
                        return -EINVAL;

                r = strv_extend(&parsed, param);
                if (r < 0)
                        return r;
        }

        r = extract_first_word(&params, &opt_size_str, " ", /* flags= */ 0);
        if (r < 0)
                return r;
        if (r == 0) {
                *ret = TAKE_PTR(parsed);
                return 0;
        }

        r = safe_atou(opt_size_str, &opt_size);
        if (r < 0)
                return r;

        for (; i < (10 + opt_size + 1); ++i) {
                _cleanup_free_ char *param = NULL;

                r = extract_first_word(&params, &param, " ", /* flags= */ 0);
                if (r < 0)
                        return r;
                if (i == 10 + opt_size) {
                        if (r == 1)
                                return -EINVAL;
                } else {
                        if (r == 0)
                                return -EINVAL;

                        r = strv_extend(&parsed, param);
                        if (r < 0)
                                return r;
                }
        }

        *ret = TAKE_PTR(parsed);
        return 0;
}

static int unparse_verity_table(char * const*params, char **ret) {
        _cleanup_strv_free_ char **main_params = NULL;
        _cleanup_free_ char *main = NULL, *options = NULL;
        size_t nparams;

        assert(params);
        assert(ret);
        assert(!*ret);

        nparams = strv_length(params);
        if (nparams < 10)
                return -EINVAL;

        if (nparams == 10) {
                *ret = strv_join(params, " ");
                if (!*ret)
                        return log_oom();
                return 0;
        }

        main_params = strv_copy_n(params, 10);
        if (!main_params)
                return log_oom();

        main = strv_join(main_params, " ");
        if (!main)
                return log_oom();

        options = strv_join(params + 10, " ");
        if (!options)
                return log_oom();

        if (asprintf(ret, "%s %zu %s", main, nparams - 10, options) < 0)
                return log_oom();

        return 0;
}



static int update_params(const char *src_params, dev_t new_dev, dev_t new_hash_dev, char **ret) {
        _cleanup_strv_free_ char **parsed = NULL;
        _cleanup_free_ char *new_dev_formatted = NULL;
        _cleanup_free_ char *new_hash_dev_formatted = NULL;
        int r;

        assert(ret);
        assert(!*ret);

        r = parse_verity_table(src_params, &parsed);
        if (r < 0)
                return r;

        for (size_t i = 10; parsed[i]; ++i) {
                /* use_fec_from_device may reference to a device that
                 * is not swapped. */
                if (streq(parsed[i], "use_fec_from_device"))
                        return -EINVAL;
        }

        if (new_dev) {
                r = device_name(new_dev, &new_dev_formatted);
                if (r < 0)
                        return r;

                free_and_replace(parsed[1], new_dev_formatted);
        }

        if (new_hash_dev) {
                r = device_name(new_hash_dev, &new_hash_dev_formatted);
                if (r < 0)
                        return r;

                free_and_replace(parsed[2], new_hash_dev_formatted);
        }

        r = unparse_verity_table(parsed, ret);
        if (r < 0)
                return r;

        return 0;
}

int swap_verity_devices(const char *name, dev_t new_dev, dev_t new_hash_dev) {
        _cleanup_free_ char* src_params = NULL;
        _cleanup_free_ char* new_params = NULL;
        uint64_t start = UINT64_MAX, size = UINT64_MAX;
        int r;

        assert(name);
        assert(new_dev || new_hash_dev);

        r = get_params(name, &start, &size, &src_params);
        if (r < 0)
                return r;

        assert(start != UINT64_MAX);
        assert(size != UINT64_MAX);

        r = update_params(src_params, new_dev, new_hash_dev, &new_params);
        if (r < 0)
                return r;

        r = reload_params(name, new_params, start, size);
        if (r < 0)
                return r;

        r = resume(name);
        if (r < 0)
                return r;

        return 0;
}

int dm_is_verity(const char *name, char **ret_dev, char **ret_hash_dev) {
        _cleanup_free_ struct dm_ioctl *dm = NULL;
        struct dm_target_spec *tgt;
        _cleanup_strv_free_ char **parsed = NULL;
        _cleanup_free_ char* params_copied = NULL;
        char *params;
        size_t params_max_len;
        int r;
        size_t data_size = 16384;

        assert(ret_dev);
        assert(ret_hash_dev);

        dm = malloc0(data_size);
        if (!dm)
                return log_oom();

        *dm = (struct dm_ioctl) {
                .data_start = ALIGN8(sizeof(struct dm_ioctl)),
                .flags = DM_STATUS_TABLE_FLAG,
        };

        r = dm_ioctl_run(name, DM_TABLE_STATUS, dm, data_size);
        if (r < 0)
                return r;

        assert(dm->data_size >= sizeof(struct dm_ioctl));

        if (dm->target_count != 1)
                return 0;

        tgt = CAST_ALIGN_PTR(struct dm_target_spec, (uint8_t *)dm + dm->data_start);

        assert((uint8_t *)dm + dm->data_size >= (uint8_t *)tgt + sizeof(struct dm_target_spec));

        if (!streq(tgt->target_type, "verity"))
                return 0;

        params = (char *)tgt + ALIGN8(sizeof(struct dm_target_spec));
        params_max_len = (char *)dm + dm->data_size - params;

        params_copied = strndup(params, params_max_len);
        if (!params_copied)
                return log_oom();

        r = parse_verity_table(params_copied, &parsed);
        if (r < 0)
                return r;

        if (asprintf(ret_dev, "/dev/block/%s", parsed[1]) < 0) {
                return log_oom();
        }

        if (asprintf(ret_hash_dev, "/dev/block/%s", parsed[2]) < 0) {
                return log_oom();
        }

        return 1;
}
