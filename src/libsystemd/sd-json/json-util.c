/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <netinet/in.h>
#include <sys/sysmacros.h>

#include "alloc-util.h"
#include "devnum-util.h"
#include "env-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "glyph-util.h"
#include "in-addr-util.h"
#include "iovec-util.h"
#include "json-util.h"
#include "log.h"
#include "memory-util.h"
#include "mountpoint-util.h"
#include "parse-util.h"
#include "path-util.h"
#include "pidref.h"
#include "process-util.h"
#include "stat-util.h"
#include "stdio-util.h"
#include "string-util.h"
#include "strv.h"
#include "syslog-util.h"
#include "time-util.h"
#include "unit-name.h"
#include "user-util.h"
#include "web-util.h"

int json_dispatch_unhex_iovec(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        _cleanup_free_ void *buffer = NULL;
        struct iovec *iov = ASSERT_PTR(userdata);
        size_t sz;
        int r;

        if (sd_json_variant_is_null(variant)) {
                iovec_done(iov);
                return 0;
        }

        if (!sd_json_variant_is_string(variant))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not a string.", strna(name));

        r = sd_json_variant_unhex(variant, &buffer, &sz);
        if (r < 0)
                return json_log(variant, flags, r, "JSON field '%s' is not valid hex data.", strna(name));

        free_and_replace(iov->iov_base, buffer);
        iov->iov_len = sz;
        return 0;
}

int json_dispatch_unhex_iovec32(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        struct iovec *iov = ASSERT_PTR(userdata);
        int r;

        /* This is just like json_dispatch_unhex_iovec() but parses/writes exactly 32 bytes. (Great for
         * SHA256 hashes and such) */

        if (sd_json_variant_is_null(variant)) {
                iovec_done(iov);
                return 0;
        }

        _cleanup_(iovec_done) struct iovec t = {};
        r = json_dispatch_unhex_iovec(name, variant, flags, &t);
        if (r < 0)
                return r;

        if (t.iov_len != 32)
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' has unexpected size (expected 32, got %zu).", strna(name), t.iov_len);

        iovec_done(iov);
        *iov = TAKE_STRUCT(t);
        return 0;
}

int json_dispatch_unbase64_iovec(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        _cleanup_free_ void *buffer = NULL;
        struct iovec *iov = ASSERT_PTR(userdata);
        size_t sz;
        int r;

        if (sd_json_variant_is_null(variant)) {
                iovec_done(iov);
                return 0;
        }

        if (!sd_json_variant_is_string(variant))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not a string.", strna(name));

        r = sd_json_variant_unbase64(variant, &buffer, &sz);
        if (r < 0)
                return json_log(variant, flags, r, "JSON field '%s' is not valid Base64 data.", strna(name));

        free_and_replace(iov->iov_base, buffer);
        iov->iov_len = sz;
        return 0;
}

int json_dispatch_byte_array_iovec(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        _cleanup_free_ uint8_t *buffer = NULL;
        struct iovec *iov = ASSERT_PTR(userdata);
        size_t sz, k = 0;

        assert(variant);

        if (sd_json_variant_is_null(variant)) {
                iovec_done(iov);
                return 0;
        }

        if (!sd_json_variant_is_array(variant))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not an array.", strna(name));

        sz = sd_json_variant_elements(variant);

        buffer = new(uint8_t, sz + 1);
        if (!buffer)
                return json_log(variant, flags, SYNTHETIC_ERRNO(ENOMEM), "Out of memory.");

        sd_json_variant *i;
        JSON_VARIANT_ARRAY_FOREACH(i, variant) {
                uint64_t b;

                if (!sd_json_variant_is_unsigned(i))
                        return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "Element %zu of JSON field '%s' is not an unsigned integer.", k, strna(name));

                b = sd_json_variant_unsigned(i);
                if (b > 0xff)
                        return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL),
                                        "Element %zu of JSON field '%s' is out of range 0%s255.",
                                        k, strna(name), glyph(GLYPH_ELLIPSIS));

                buffer[k++] = (uint8_t) b;
        }
        assert(k == sz);

        /* Append a NUL byte for safety, like we do in memdup_suffix0() and others. */
        buffer[sz] = 0;

        free_and_replace(iov->iov_base, buffer);
        iov->iov_len = sz;
        return 0;
}

int json_dispatch_user_group_name(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        char **s = ASSERT_PTR(userdata);
        const char *n;
        int r;

        r = json_dispatch_const_user_group_name(name, variant, flags, &n);
        if (r < 0)
                return r;

        r = free_and_strdup(s, n);
        if (r < 0)
                return json_log(variant, flags, r, "Failed to allocate string: %m");

        return 0;
}

int json_dispatch_const_user_group_name(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        const char **s = ASSERT_PTR(userdata), *n;

        if (sd_json_variant_is_null(variant)) {
                *s = NULL;
                return 0;
        }

        if (!sd_json_variant_is_string(variant))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not a string.", strna(name));

        n = sd_json_variant_string(variant);
        if (!valid_user_group_name(n, FLAGS_SET(flags, SD_JSON_RELAX) ? VALID_USER_RELAX : 0))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not a valid user/group name.", strna(name));

        *s = n;
        return 0;
}

int json_dispatch_const_unit_name(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        const char **s = ASSERT_PTR(userdata), *n;
        UnitNameFlags unitname_flags;

        if (sd_json_variant_is_null(variant)) {
                *s = NULL;
                return 0;
        }

        if (!sd_json_variant_is_string(variant))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not a string.", strna(name));

        if (FLAGS_SET(flags, SD_JSON_STRICT))
                unitname_flags = UNIT_NAME_PLAIN;
        else if (FLAGS_SET(flags, SD_JSON_RELAX))
                unitname_flags = UNIT_NAME_ANY;
        else
                unitname_flags = UNIT_NAME_PLAIN | UNIT_NAME_INSTANCE;

        n = sd_json_variant_string(variant);
        if (!unit_name_is_valid(n, unitname_flags))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not a valid unit name.", strna(name));

        *s = n;
        return 0;
}

int json_dispatch_in_addr(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        struct in_addr *address = ASSERT_PTR(userdata);
        _cleanup_(iovec_done) struct iovec iov = {};
        int r;

        if (sd_json_variant_is_null(variant)) {
                *address = (struct in_addr) {};
                return 0;
        }

        /* We support a more human readable string based encoding, and an array based encoding */
        if (sd_json_variant_is_string(variant)) {
                union in_addr_union a;
                r = in_addr_from_string(AF_INET, sd_json_variant_string(variant), &a);
                if (r < 0)
                        return json_log(variant, flags, r,
                                        "JSON field '%s' is not a valid IPv4 address string: %s", strna(name), sd_json_variant_string(variant));

                *address = a.in;
                return 0;
        }

        r = json_dispatch_byte_array_iovec(name, variant, flags, &iov);
        if (r < 0)
                return r;

        if (iov.iov_len != sizeof(struct in_addr))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL),
                                "Expected JSON field '%s' to be an array of %zu bytes.", strna(name), sizeof(struct in_addr));

        memcpy(address, iov.iov_base, iov.iov_len);
        return 0;
}

int json_dispatch_in6_addr(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        struct in6_addr *address = ASSERT_PTR(userdata);
        _cleanup_(iovec_done) struct iovec iov = {};
        int r;

        if (sd_json_variant_is_null(variant)) {
                *address = (struct in6_addr) {};
                return 0;
        }

        /* We support both a more human readable string based encoding and an array based encoding */
        if (sd_json_variant_is_string(variant)) {
                union in_addr_union a;
                r = in_addr_from_string(AF_INET6, sd_json_variant_string(variant), &a);
                if (r < 0)
                        return json_log(variant, flags, r,
                                        "JSON field '%s' is not a valid IPv6 address string: %s", strna(name), sd_json_variant_string(variant));

                *address = a.in6;
                return 0;
        }

        r = json_dispatch_byte_array_iovec(name, variant, flags, &iov);
        if (r < 0)
                return r;

        if (iov.iov_len != sizeof(struct in6_addr))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL),
                                "Expected JSON field '%s' to be an array of %zu bytes.", strna(name), sizeof(struct in6_addr));

        memcpy(address, iov.iov_base, iov.iov_len);
        return 0;
}

int json_dispatch_in_addr_data(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        struct in_addr_data *ret = ASSERT_PTR(userdata), data = { .family = AF_UNSPEC, .address = IN_ADDR_NULL };
        int r;

        assert(variant);

        if (sd_json_variant_is_null(variant)) {
                *ret = data;
                return 0;
        }

        /* We support both a more human readable string based encoding and an array based encoding */
        if (sd_json_variant_is_string(variant)) {
                r = in_addr_from_string_auto(sd_json_variant_string(variant), &data.family, &data.address);
                if (r < 0)
                        return json_log(variant, flags, r,
                                        "JSON field '%s' is not a valid IPv4 or IPv6 address string: %s", strna(name), sd_json_variant_string(variant));
                *ret = data;
                return 0;
        }

        if (!sd_json_variant_is_array(variant))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not an array.", strna(name));

        switch (sd_json_variant_elements(variant)) {
        case sizeof(struct in_addr):
                data.family = AF_INET;
                break;
        case sizeof(struct in6_addr):
                data.family = AF_INET6;
                break;
        default:
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is array of unexpected size.", strna(name));
        }

        size_t k = 0;
        sd_json_variant *i;
        JSON_VARIANT_ARRAY_FOREACH(i, variant) {
                if (!sd_json_variant_is_integer(i))
                        return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "Element %zu of JSON field '%s' is not an integer.", k, strna(name));

                int64_t b = sd_json_variant_integer(i);
                if (b < 0 || b > 0xff)
                        return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL),
                                        "Element %zu of JSON field '%s' is out of range 0%s255.",
                                        k, strna(name), glyph(GLYPH_ELLIPSIS));

                data.address.bytes[k++] = (uint8_t) b;
        }
        assert(k == FAMILY_ADDRESS_SIZE_SAFE(data.family));

        *ret = data;
        return 0;
}

int json_dispatch_dual_timestamp(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        dual_timestamp *ts = ASSERT_PTR(userdata);

        /* The inverse of JSON_BUILD_DUAL_TIMESTAMP(): decodes a { "realtime": …, "monotonic": … } object
         * into a dual_timestamp. */

        if (sd_json_variant_is_null(variant)) {
                *ts = DUAL_TIMESTAMP_NULL;
                return 0;
        }

        if (!sd_json_variant_is_object(variant))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL),
                                "JSON field '%s' is not an object.", strna(name));

        static const sd_json_dispatch_field table[] = {
                { "realtime",  _SD_JSON_VARIANT_TYPE_INVALID, sd_json_dispatch_uint64, voffsetof(*ts, realtime),  0 },
                { "monotonic", _SD_JSON_VARIANT_TYPE_INVALID, sd_json_dispatch_uint64, voffsetof(*ts, monotonic), 0 },
                {}
        };

        return sd_json_dispatch(variant, table, flags, ts);
}

int json_dispatch_const_path(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        const char **p = ASSERT_PTR(userdata), *path;

        assert(variant);

        if (sd_json_variant_is_null(variant)) {
                *p = NULL;
                return 0;
        }

        if (!sd_json_variant_is_string(variant))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not a string.", strna(name));

        path = sd_json_variant_string(variant);
        if (!((flags & SD_JSON_STRICT) ? path_is_normalized(path) : path_is_valid(path)))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not a normalized file system path.", strna(name));
        if (!path_is_absolute(path))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not an absolute file system path.", strna(name));

        *p = path;
        return 0;
}

int json_dispatch_path(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        char **p = ASSERT_PTR(userdata);
        const char *path;
        int r;

        assert(variant);

        r = json_dispatch_const_path(name, variant, flags, &path);
        if (r < 0)
                return r;

        if (free_and_strdup(p, path) < 0)
                return json_log_oom(variant, flags);

        return 0;
}

int json_dispatch_strv_path(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        _cleanup_strv_free_ char **n = NULL;
        char ***l = ASSERT_PTR(userdata);
        size_t s = 0;
        int r;

        assert(variant);

        if (sd_json_variant_is_null(variant)) {
                *l = strv_free(*l);
                return 0;
        }

        if (!sd_json_variant_is_array(variant))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not an array.", strna(name));

        sd_json_variant *i;
        JSON_VARIANT_ARRAY_FOREACH(i, variant) {
                const char *a;
                r = json_dispatch_const_path(name, i, flags, &a);
                if (r < 0)
                        return r;

                r = strv_extend_with_size(&n, &s, a);
                if (r < 0)
                        return json_log_oom(variant, flags);
        }

        return strv_free_and_replace(*l, n);
}

int json_dispatch_const_filename(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        const char **n = ASSERT_PTR(userdata);

        if (sd_json_variant_is_null(variant)) {
                *n = NULL;
                return 0;
        }

        if (!sd_json_variant_is_string(variant))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not a string.", strna(name));

        const char *filename = sd_json_variant_string(variant);

        /* If the "strict" flag is set we are more restrictive and refuse CCs and non-UTF8 */
        if (!(FLAGS_SET(flags, SD_JSON_STRICT) ?
              string_is_safe(filename, STRING_FILENAME|STRING_ALLOW_BACKSLASHES|STRING_ALLOW_QUOTES|STRING_ALLOW_GLOBS) :
              filename_is_valid(filename)))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not a valid file name.", strna(name));

        *n = filename;
        return 0;
}

int json_dispatch_filename(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        char **n = ASSERT_PTR(userdata);
        const char *filename;
        int r;

        assert(variant);

        r = json_dispatch_const_filename(name, variant, flags, &filename);
        if (r < 0)
                return r;

        if (free_and_strdup(n, filename) < 0)
                return json_log_oom(variant, flags);

        return 0;
}

int json_dispatch_http_url(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        char **s = ASSERT_PTR(userdata);

        assert(variant);

        if (sd_json_variant_is_null(variant)) {
                *s = mfree(*s);
                return 0;
        }

        if (!sd_json_variant_is_string(variant))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not a string.", strna(name));

        if (!http_url_is_valid(sd_json_variant_string(variant)))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not a valid HTTP URL.", strna(name));

        if (free_and_strdup(s, sd_json_variant_string(variant)) < 0)
                return json_log_oom(variant, flags);

        return 0;
}

int json_dispatch_http_urls(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        _cleanup_strv_free_ char **l = NULL;
        char ***s = ASSERT_PTR(userdata);
        int r;

        assert(variant);

        r = sd_json_dispatch_strv(name, variant, flags, &l);
        if (r < 0)
                return r;

        STRV_FOREACH(i, l)
                if (!http_url_is_valid(*i))
                        return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' contains an invalid HTTP URL: %s", strna(name), *i);

        return strv_free_and_replace(*s, l);
}

int json_dispatch_const_version(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        const char **n = ASSERT_PTR(userdata);

        assert(variant);

        if (sd_json_variant_is_null(variant)) {
                *n = NULL;
                return 0;
        }

        if (!sd_json_variant_is_string(variant))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not a string.", strna(name));

        const char *version = sd_json_variant_string(variant);
        if (!version_is_valid(version, FLAGS_SET(flags, SD_JSON_STRICT) ? 0 : VERSION_ALLOW_UNDERSCORE|VERSION_ALLOW_PLUS))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not a valid version string.", strna(name));

        *n = version;
        return 0;
}

int json_dispatch_version(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        char **n = ASSERT_PTR(userdata);
        const char *version;
        int r;

        assert(variant);

        r = json_dispatch_const_version(name, variant, flags, &version);
        if (r < 0)
                return r;

        if (free_and_strdup(n, version) < 0)
                return json_log_oom(variant, flags);

        return 0;
}

int json_dispatch_versions(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        _cleanup_strv_free_ char **l = NULL;
        char ***s = ASSERT_PTR(userdata);
        int r;

        assert(variant);

        r = sd_json_dispatch_strv(name, variant, flags, &l);
        if (r < 0)
                return r;

        STRV_FOREACH(i, l)
                if (!version_is_valid(*i, FLAGS_SET(flags, SD_JSON_STRICT) ? 0 : VERSION_ALLOW_UNDERSCORE|VERSION_ALLOW_PLUS))
                        return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' contains an invalid version string: %s", strna(name), *i);

        return strv_free_and_replace(*s, l);
}

int json_variant_new_pidref_full(sd_json_variant **ret, PidRef *pidref, PidRefFlags flags) {
        sd_id128_t boot_id = SD_ID128_NULL;
        int r;

        assert(!FLAGS_SET(flags, PIDREF_REFUSE_THREAD|PIDREF_REFUSE_PROCESS));

        /* Turns a PidRef into a triplet of PID, pidfd inode nr, and the boot ID. The triplet should uniquely
         * identify the process globally, and be good enough to turn back into a pidfd + PidRef. For thread
         * PidRefs the triplet carries the TID and the inode nr of the thread pidfd instead. Since the triplet
         * itself does not say whether it refers to a process or a thread, the caller has to declare which
         * kind of PidRef it expects, via PIDREF_REFUSE_THREAD or PIDREF_REFUSE_PROCESS, and the other kind
         * is refused with -EBADR. */

        if (!pidref_is_set(pidref))
                return sd_json_variant_new_null(ret);

        if (FLAGS_SET(flags, pidref_is_thread(pidref) ? PIDREF_REFUSE_THREAD : PIDREF_REFUSE_PROCESS))
                return -EBADR;

        if (!pidref_is_remote(pidref)) {
                r = pidref_acquire_pidfd_id(pidref);
                if (r < 0 && !ERRNO_IS_NEG_NOT_SUPPORTED(r) && r != -ENOMEDIUM)
                        return r;

                /* If we have the pidfd inode number, also acquire the boot ID, to make things universally unique */
                if (pidref->fd_id > 0) {
                        r = sd_id128_get_boot(&boot_id);
                        if (r < 0)
                                return r;
                }
        }

        return sd_json_buildo(
                        ret,
                        SD_JSON_BUILD_PAIR_INTEGER("pid", pidref_get_pid_or_tid(pidref)),
                        SD_JSON_BUILD_PAIR_CONDITION(pidref->fd_id > 0, "pidfdId", SD_JSON_BUILD_UNSIGNED(pidref->fd_id)),
                        SD_JSON_BUILD_PAIR_CONDITION(!sd_id128_is_null(boot_id), "bootId", SD_JSON_BUILD_ID128(boot_id)));
}

int json_variant_new_pidref(sd_json_variant **ret, PidRef *pidref) {
        return json_variant_new_pidref_full(ret, pidref, PIDREF_REFUSE_THREAD);
}

int json_dispatch_pidref_full(
                const char *name,
                sd_json_variant *variant,
                sd_json_dispatch_flags_t flags,
                PidRefFlags pidref_flags,
                PidRef *pidref) {

        int r;

        assert(variant);
        assert(pidref);
        assert(!FLAGS_SET(pidref_flags, PIDREF_REFUSE_THREAD|PIDREF_REFUSE_PROCESS));

        /* Turns a JSON PID triplet back into a PidRef, i.e. the reverse of json_variant_new_pidref_full()
         * above. If SD_JSON_STRICT is set this will acquire a pidfd for the process, and validate that the
         * auxiliary fields match it. Otherwise, this will just store the pid and the pidfd inode number (the
         * latter not if the provided boot id differs from the local one), and not attempt to get a pidfd for
         * it, or authenticate it.
         *
         * Since the triplet does not say whether it refers to a process or a thread, it is taken as
         * referring to a thread if PIDREF_REFUSE_PROCESS is specified, and to a process otherwise, see
         * pidref_set_pid_full().
         *
         * If SD_JSON_RELAX is specified, a specified but zero/empty PID will be mapped to PIDREF_AUTOMATIC,
         * which is supposed to indicate that the PID shall be automatically derived, typically from the
         * connection peer.
         *
         * Note that SD_JSON_RELAX and SD_JSON_STRICT can be combined. */

        if (sd_json_variant_is_null(variant)) {
                pidref_done(pidref);
                return 0;
        }

        struct {
                uint64_t pid, fd_id;
                sd_id128_t boot_id;
        } data = {};

        if (sd_json_variant_is_integer(variant))
                /* Permit a simple classic integer based format */
                data.pid = sd_json_variant_integer(variant);
        else if (sd_json_variant_is_string(variant)) {
                /* As usual, allow integers be encoded as strings too */
                r = safe_atou64(sd_json_variant_string(variant), &data.pid);
                if (r < 0)
                        return json_log(variant, flags, r, "JSON field '%s' is not a numeric PID.", strna(name));
        } else if (sd_json_variant_is_object(variant)) {

                static const sd_json_dispatch_field dispatch_table[] = {
                        { "pid",     _SD_JSON_VARIANT_TYPE_INVALID, sd_json_dispatch_uint64, voffsetof(data, pid),     SD_JSON_MANDATORY },
                        { "pidfdId", _SD_JSON_VARIANT_TYPE_INVALID, sd_json_dispatch_uint64, voffsetof(data, fd_id),   0                 },
                        { "bootId",  SD_JSON_VARIANT_STRING,        sd_json_dispatch_id128,  voffsetof(data, boot_id), 0                 },
                        {}
                };

                r = sd_json_dispatch(variant, dispatch_table, flags, &data);
                if (r < 0)
                        return r;
        } else
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is neither a numeric PID nor a PID object.", strna(name));

        /* If SD_JSON_RELAX is set then we'll take a specified but zero field as request for "automatic" PID derivation */
        if ((flags & SD_JSON_RELAX) && data.pid == 0 && data.fd_id == 0 && sd_id128_is_null(data.boot_id)) {
                pidref_done(pidref);
                *pidref = PIDREF_AUTOMATIC;
                return 0;
        }

        /* Before casting the 64bit data.pid field to pid_t, let's ensure it fits the pid_t range. Note that
         * pid_is_valid() also refuses values with PIDREF_THREAD_MARKER set, since they are above TASKS_MAX. */
        if (data.pid > PID_T_MAX || !pid_is_valid(data.pid))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' does not contain a valid PID.", strna(name));

        int local_boot_id = -1; /* tristate */
        if (!sd_id128_is_null(data.boot_id)) {
                sd_id128_t my_boot_id;

                r = sd_id128_get_boot(&my_boot_id);
                if (r < 0) {
                        json_log(variant, flags | (FLAGS_SET(flags, SD_JSON_STRICT) ? 0 : SD_JSON_DEBUG), r, "Unable to get local boot ID to validate JSON field '%s': %m", strna(name));
                        if (FLAGS_SET(flags, SD_JSON_STRICT))
                                return r;
                } else {
                        local_boot_id = sd_id128_equal(data.boot_id, my_boot_id);
                        if (!local_boot_id) {
                                json_log(variant, flags | (FLAGS_SET(flags, SD_JSON_STRICT) ? 0 : SD_JSON_DEBUG), 0, "JSON field '%s' refers to non-local PID%s.", strna(name), FLAGS_SET(flags, SD_JSON_STRICT) ? "" : ", proceeding");
                                if (FLAGS_SET(flags, SD_JSON_STRICT))
                                        return -ESRCH;
                        }
                }
        }

        bool thread = FLAGS_SET(pidref_flags, PIDREF_REFUSE_PROCESS);
        _cleanup_(pidref_done) PidRef np = PIDREF_NULL;
        if (local_boot_id == 0)
                /* If this is definitely not the local boot ID, then mark the PidRef as remote in the sense of pidref_is_remote() */
                np = (PidRef) {
                        .pid = thread ? (pid_t) data.pid | PIDREF_THREAD_MARKER : (pid_t) data.pid,
                        .fd = -EREMOTE,
                        .fd_id = data.fd_id,
                };
        else {
                /* Try to acquire a pidfd if this is or might be a local PID */
                r = pidref_set_pid_full(&np, data.pid, pidref_flags);
                if (r == -ENOENT && !thread && FLAGS_SET(flags, SD_JSON_STRICT))
                        /* The kernel refuses to allocate a process pidfd for a thread other than the main
                         * thread with ENOENT (EINVAL on older kernels) */
                        return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' references a thread, not a process.", strna(name));
                if (r < 0) {
                        json_log(variant, flags | (FLAGS_SET(flags, SD_JSON_STRICT) ? 0 : SD_JSON_DEBUG), r, "Unable to get fd for PID in JSON field '%s': %m", strna(name));
                        if (FLAGS_SET(flags, SD_JSON_STRICT))
                                return r;

                        /* If the PID is dead or we otherwise can't get a pidfd of it, then store at least the PID number */
                        np = PIDREF_MAKE_FROM_PID(thread ? (pid_t) data.pid | PIDREF_THREAD_MARKER : (pid_t) data.pid);
                }

                /* If the pidfd inode nr is specified, validate it or at least state */
                if (data.fd_id > 0) {
                        if (np.fd >= 0) {
                                r = pidref_acquire_pidfd_id(&np);
                                if (r < 0 && !ERRNO_IS_NOT_SUPPORTED(r))
                                        return json_log(variant, flags, r, "Unable to get pidfd ID to validate JSON field '%s': %m", strna(name));

                                if (data.fd_id != np.fd_id) {
                                        json_log(variant, flags | (FLAGS_SET(flags, SD_JSON_STRICT) ? 0 : SD_JSON_DEBUG), 0, "JSON field '%s' references PID with non-matching inode number.", strna(name));
                                        if (FLAGS_SET(flags, SD_JSON_STRICT))
                                                return -ESRCH;
                                }
                        } else {
                                json_log(variant, flags|SD_JSON_DEBUG, 0, "Not validating PID inode number on JSON field '%s', because operating without pidfd.", strna(name));
                                np.fd_id = data.fd_id;
                        }
                }

                /* In strict mode, don't trust the sender to tell processes and threads apart: verify that a
                 * PID that shall refer to a process is a thread group leader, and that a TID that shall
                 * refer to a thread exists. The kernel checks either when we allocate a pidfd, but we might
                 * be operating without one. */
                if (FLAGS_SET(flags, SD_JSON_STRICT)) {
                        pid_t tgid;

                        r = pidref_get_tgid(&np, &tgid);
                        if (r < 0)
                                return json_log(variant, flags, r, "Unable to verify %s referenced in JSON field '%s': %m", thread ? "thread" : "process", strna(name));
                        if (!thread && tgid != np.pid)
                                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' references a thread, not a process.", strna(name));
                }
        }

        pidref_done(pidref);
        *pidref = TAKE_PIDREF(np);

        return 0;
}

int json_dispatch_pidref(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        return json_dispatch_pidref_full(name, variant, flags, PIDREF_REFUSE_THREAD, ASSERT_PTR(userdata));
}

int json_dispatch_ifindex(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        int *ifi = ASSERT_PTR(userdata), r, t;

        if (sd_json_variant_is_null(variant)) {
                *ifi = 0;
                return 0;
        }

        r = sd_json_dispatch_int(name, variant, flags, &t);
        if (r < 0)
                return r;

        /* If SD_JSON_RELAX is set allow a zero interface index, otherwise refuse. */
        if (t < (FLAGS_SET(flags, SD_JSON_RELAX) ? 0 : 1))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is out of bounds for an interface index.", strna(name));

        *ifi = t;
        return 0;
}

int json_dispatch_log_level(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        int *log_level = ASSERT_PTR(userdata), r, t;

        /* If SD_JSON_STRICT is set, we'll refuse attempts to set the log level to null. If SD_JSON_RELAX is
         * set we'll turn null (and any negative log level) into LOG_NULL (which when used as max log level
         * means: no logging). Otherwise we turn null into LOG_INFO (which is typically our default). */

        if (sd_json_variant_is_null(variant)) {
                if (FLAGS_SET(flags, SD_JSON_STRICT))
                        return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' may not be null.", strna(name));

                *log_level = FLAGS_SET(flags, SD_JSON_RELAX) ? LOG_NULL : LOG_INFO;
                return 0;
        }

        r = sd_json_dispatch_int(name, variant, flags, &t);
        if (r < 0)
                return r;

        if (FLAGS_SET(flags, SD_JSON_RELAX) && t < 0)
                t = LOG_NULL;
        else if (!log_level_is_valid(t))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not a valid log level.", strna(name));

        *log_level = t;
        return 0;
}

int json_variant_new_devnum(sd_json_variant **ret, dev_t devnum) {
        if (devnum == 0)
                return sd_json_variant_new_null(ret);

        return sd_json_buildo(
                        ret,
                        SD_JSON_BUILD_PAIR_UNSIGNED("major", major(devnum)),
                        SD_JSON_BUILD_PAIR_UNSIGNED("minor", minor(devnum)));
}

int json_dispatch_devnum(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        dev_t *ret = ASSERT_PTR(userdata);
        int r;

        assert(variant);

        if (sd_json_variant_is_null(variant)) {
                *ret = 0;
                return 0;
        }

        struct {
                uint32_t major;
                uint32_t minor;
        } data;

        static const sd_json_dispatch_field dispatch_table[] = {
                { "major", _SD_JSON_VARIANT_TYPE_INVALID, sd_json_dispatch_uint32, voffsetof(data, major), SD_JSON_MANDATORY },
                { "minor", _SD_JSON_VARIANT_TYPE_INVALID, sd_json_dispatch_uint32, voffsetof(data, minor), SD_JSON_MANDATORY },
                {}
        };

        r = sd_json_dispatch(variant, dispatch_table, flags, &data);
        if (r < 0)
                return r;

        if (!DEVICE_MAJOR_VALID(data.major) || !DEVICE_MINOR_VALID(data.minor))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not a valid device number.", strna(name));

        *ret = makedev(data.major, data.minor);
        return 0;
}

int json_dispatch_strv_environment(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        char ***l = ASSERT_PTR(userdata);
        _cleanup_strv_free_ char **n = NULL;
        int r;

        if (sd_json_variant_is_null(variant)) {
                *l = strv_free(*l);
                return 0;
        }

        if (!sd_json_variant_is_array(variant))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not an array.", strna(name));

        if (sd_json_variant_elements(variant) > ENVIRONMENT_ASSIGNMENTS_MAX)
                return json_log(variant, flags, SYNTHETIC_ERRNO(E2BIG), "Too many environment variable assignments.");

        sd_json_variant *i;
        JSON_VARIANT_ARRAY_FOREACH(i, variant) {
                const char *e;

                if (!sd_json_variant_is_string(i))
                        return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not an array of strings.", strna(name));

                e = ASSERT_PTR(sd_json_variant_string(i));
                if (!env_assignment_is_valid(e))
                        return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL),
                                        "JSON field '%s' contains invalid environment variable assignment.", strna(name));

                r = strv_env_replace_strdup(&n, e);
                if (r < 0)
                        return json_log_oom(variant, flags);
        }

        return strv_free_and_replace(*l, n);
}

static int json_variant_new_stat(sd_json_variant **ret, const struct stat *st) {
        char mode[STRLEN("0755")+1];

        assert(st);

        if (!stat_is_set(st))
                return sd_json_variant_new_null(ret);

        xsprintf(mode, "%04o", st->st_mode & ~S_IFMT);

        return sd_json_buildo(
                        ret,
                        JSON_BUILD_PAIR_DEVNUM("dev", st->st_dev),
                        SD_JSON_BUILD_PAIR_UNSIGNED("inode", st->st_ino),
                        JSON_BUILD_PAIR_STRING_NON_EMPTY("type", inode_type_to_string(st->st_mode)),
                        SD_JSON_BUILD_PAIR_STRING("mode", mode),
                        SD_JSON_BUILD_PAIR_UNSIGNED("linkCount", st->st_nlink),
                        SD_JSON_BUILD_PAIR_UNSIGNED("uid", st->st_uid),
                        SD_JSON_BUILD_PAIR_UNSIGNED("gid", st->st_gid),
                        SD_JSON_BUILD_PAIR_CONDITION(
                                        S_ISCHR(st->st_mode) || S_ISBLK(st->st_mode),
                                        "rdev",
                                        JSON_BUILD_DEVNUM(st->st_rdev)),
                        SD_JSON_BUILD_PAIR_UNSIGNED("size", st->st_size),
                        SD_JSON_BUILD_PAIR_UNSIGNED("blockSize", st->st_blksize),
                        SD_JSON_BUILD_PAIR_UNSIGNED("blocks", st->st_blocks));
}

static int json_variant_new_file_handle(sd_json_variant **ret, const struct file_handle *fid) {
        assert(ret);

        if (!fid)
                return sd_json_variant_new_null(ret);

        return sd_json_buildo(
                        ret,
                        SD_JSON_BUILD_PAIR_INTEGER("type", fid->handle_type),
                        SD_JSON_BUILD_PAIR_BASE64("handle", fid->f_handle, fid->handle_bytes));
}

int json_variant_new_fd_info(sd_json_variant **ret, int fd) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL, *w = NULL;
        _cleanup_free_ char *path = NULL;
        _cleanup_free_ struct file_handle *fid = NULL;
        struct stat st;
        int mntid = -1, r;

        assert(fd >= 0 || fd == AT_FDCWD);

        r = fd_get_path(fd, &path);
        if (r < 0)
                return r;

        /* If AT_FDCWD is specified, show information about the current working directory.  */
        if (fstatat(fd, "", &st, AT_EMPTY_PATH) < 0)
                return -errno;

        r = json_variant_new_stat(&v, &st);
        if (r < 0)
                return r;

        r = name_to_handle_at_try_fid(fd, "", &fid, &mntid, /* ret_unique_mnt_id = */ NULL, AT_EMPTY_PATH);
        if (r < 0 && is_name_to_handle_at_fatal_error(r))
                return r;

        r = json_variant_new_file_handle(&w, fid);
        if (r < 0)
                return r;

        return sd_json_buildo(
                        ret,
                        JSON_BUILD_PAIR_INTEGER_NON_NEGATIVE("fd", fd),
                        SD_JSON_BUILD_PAIR_STRING("path", path),
                        SD_JSON_BUILD_PAIR_VARIANT("stat", v),
                        JSON_BUILD_PAIR_INTEGER_NON_NEGATIVE("mountId", mntid),
                        SD_JSON_BUILD_PAIR_VARIANT("fileHandle", w));
}

int json_dispatch_access_mode(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        mode_t *m = ASSERT_PTR(userdata);
        int r;

        if (sd_json_variant_is_null(variant)) {
                *m = MODE_INVALID;
                return 0;
        }

        /* Let the SD_JSON_STRICT determine if we allow suid/sgid/sticky or not */
        mode_t limit = FLAGS_SET(flags, SD_JSON_STRICT) ? 0777 : 07777;

        if (sd_json_variant_is_string(variant)) {
                /* NB: we parse the mode in the usual octal if a string is specified. */

                mode_t mode;
                r = parse_mode(sd_json_variant_string(variant), &mode);
                if (r < 0)
                        return json_log(variant, flags, r, "JSON field '%s' is not a valid access mode string.", strna(name));

                if (mode > limit)
                        return json_log(variant, flags, SYNTHETIC_ERRNO(ERANGE),
                                        "JSON field '%s' outside of valid range 0%s0%o.",
                                        strna(name), glyph(GLYPH_ELLIPSIS), limit);

                *m = mode;

        } else if (sd_json_variant_is_unsigned(variant)) {

                uint64_t k = sd_json_variant_unsigned(variant);
                if (k > (uint64_t) limit)
                        return json_log(variant, flags, SYNTHETIC_ERRNO(ERANGE),
                                        "JSON field '%s' outside of valid range 0%s0%o.",
                                        strna(name), glyph(GLYPH_ELLIPSIS), limit);

                *m = (mode_t) k;
        } else
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is neither a number nor a string.", strna(name));

        return 0;
}

int json_dispatch_job_id(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        uint32_t *id = ASSERT_PTR(userdata);
        uint32_t k;
        int r;

        if (sd_json_variant_is_null(variant)) {
                *id = 0;
                return 0;
        }

        r = sd_json_dispatch_uint32(name, variant, flags, &k);
        if (r < 0)
                return r;

        if (k == 0)
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL), "JSON field '%s' is not a valid job ID.", strna(name));

        *id = k;
        return 0;
}

/* Matches JSON_BUILD_PAIR_YES_NO() for fields represented as strings rather than JSON booleans. */
int json_dispatch_yes_no_string(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        int *b = ASSERT_PTR(userdata);
        int r;

        assert(variant);

        if (sd_json_variant_is_null(variant)) {
                *b = -1;
                return 0;
        }

        if (!sd_json_variant_is_string(variant))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL),
                                "JSON field '%s' is not a string.", strna(name));

        r = parse_boolean(sd_json_variant_string(variant));
        if (r < 0)
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL),
                                "Value of JSON field '%s' is not a boolean string: %s",
                                strna(name), sd_json_variant_string(variant));

        *b = r;
        return 0;
}

int json_variant_compare(sd_json_variant *a, sd_json_variant *b) {
        int r;

        r = CMP(!!a, !!b);
        if (r != 0)
                return r;

        if (sd_json_variant_equal(a, b))
                return 0;

        if (sd_json_variant_is_null(a))
                return -1;
        if (sd_json_variant_is_null(b))
                return 1;

        if (sd_json_variant_is_string(a) &&
            sd_json_variant_is_string(b))
                return strcmp(sd_json_variant_string(a), sd_json_variant_string(b));

        if (sd_json_variant_is_integer(a) &&
            sd_json_variant_is_integer(b))
                return CMP(sd_json_variant_integer(a), sd_json_variant_integer(b));

        if (sd_json_variant_is_unsigned(a) &&
            sd_json_variant_is_unsigned(b))
                return CMP(sd_json_variant_unsigned(a), sd_json_variant_unsigned(b));

        /* We cannot necessarily compare 64bit signed with unsigned, hence we go via sign checking instead */
        if (sd_json_variant_is_number(a) && sd_json_variant_is_number(b)) {
                if (sd_json_variant_is_negative(a) &&
                    !sd_json_variant_is_negative(b))
                        return -1;

                if (!sd_json_variant_is_negative(a) &&
                    sd_json_variant_is_negative(b))
                        return 1;
        }

        if (sd_json_variant_is_real(a) &&
            sd_json_variant_is_real(b))
                return CMP(sd_json_variant_real(a), sd_json_variant_real(b));

        if (sd_json_variant_is_boolean(a) &&
            sd_json_variant_is_boolean(b))
                return CMP(sd_json_variant_boolean(a), sd_json_variant_boolean(b));

        if (sd_json_variant_is_array(a) &&
            sd_json_variant_is_array(b)) {

                size_t n = sd_json_variant_elements(a),
                        m = sd_json_variant_elements(b);
                for (size_t i = 0; i < n || i < m; i++) {

                        if (i >= n)
                                return -1;
                        if (i >= m)
                                return 1;

                        r = json_variant_compare(
                                        sd_json_variant_by_index(a, i),
                                        sd_json_variant_by_index(b, i));
                        if (r != 0)
                                return r;
                }

                return 0;
        }

        if (sd_json_variant_is_object(a) &&
            sd_json_variant_is_object(b)) {
                const char *k, *lowest = NULL;
                sd_json_variant *v;
                int result = 0;

                JSON_VARIANT_OBJECT_FOREACH(k, v, a) {
                        if (lowest && strcmp(k, lowest) >= 0)
                                continue;

                        r = json_variant_compare(v, sd_json_variant_by_key(b, k));
                        if (r != 0) {
                                lowest = k;
                                result = r;
                        }
                }

                JSON_VARIANT_OBJECT_FOREACH(k, v, b) {
                        if (lowest && strcmp(k, lowest) >= 0)
                                continue;

                        r = json_variant_compare(v, sd_json_variant_by_key(a, k));
                        if (r != 0) {
                                lowest = k;
                                result = -r;
                        }
                }

                return result;
        }

        return CMP(sd_json_variant_type(a), sd_json_variant_type(b));
}

int json_dispatch_address_family(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        int *family = ASSERT_PTR(userdata), r;

        assert(variant);

        if (sd_json_variant_is_negative(variant))
                return json_log(variant, flags, SYNTHETIC_ERRNO(EINVAL),
                                "JSON field '%s' for an address family cannot be negative.", strna(name));

        int k = AF_UNSPEC;
        if (!sd_json_variant_is_null(variant)) {
                r = sd_json_dispatch_int(name, variant, flags, &k);
                if (r < 0)
                        return r;
        }

        if (!IN_SET(k, AF_INET, AF_INET6) && !(FLAGS_SET(flags, SD_JSON_RELAX) && k == AF_UNSPEC))
                return json_log(variant, flags, SYNTHETIC_ERRNO(ERANGE),
                                "JSON field '%s' out of range for an address family.", strna(name));

        *family = k;
        return 0;
}

int json_seq_extract(
                const char **p,
                size_t *left,
                sd_json_parse_flags_t flags,
                bool eol,
                sd_json_variant **ret) {

        int r;

        /* Parses a JSON-SEQ object from a stream. p/left are supposed to point to the data to parse, and are
         * moved ahead/decremented for every object we read.
         *
         * If 'eol' is true the buffer is assumed to contain the end of the stream, i.e. an object that is not
         * terminated by a record separator is parsed as the last object of the stream. If 'eol' is false
         * such an object is considered incomplete instead, and 0 is returned with *ret set to NULL, without
         * consuming anything, so that callers can read more data and try again.
         *
         * Empty (or whitespace-only) records are silently skipped, as suggested by RFC 7464.
         *
         * Note: for now this aborts whenever an object is encountered in the sequence that doesn't parse
         * correctly. */

        assert(p);
        assert(left);
        assert(ret);

        for (;;) {
                const char *q = *p;
                size_t l = *left;

                if (l <= 0) {
                        *ret = NULL;
                        return 0; /* Last item in stream */
                }

                if (*q != 0x1E) /* ASCII RS */
                        return log_debug_errno(SYNTHETIC_ERRNO(EBADMSG), "Found byte 0x%02x instead of expected record separator.", (uint8_t) *q);

                q++, l--;

                const char *e = memchr(q, 0x1E, l);
                if (!e && !eol) {
                        *ret = NULL;
                        return 0; /* Incomplete object, wait for more data */
                }

                size_t m = e ? (size_t) (e - q) : l;

                if (memchr(q, 0, m))
                        return log_debug_errno(SYNTHETIC_ERRNO(EBADMSG), "Found embedded NUL byte in JSON-SEQ stream, refusing.");

                _cleanup_free_ char *s = memdup_suffix0(q, m);
                if (!s)
                        return log_oom_debug();

                if (isempty(strstrip(s))) {
                        /* Skip empty records */
                        *p = q + m;
                        *left = l - m;
                        continue;
                }

                _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
                r = sd_json_parse(s, flags, &v, /* reterr_line= */ NULL, /* reterr_column= */ NULL);
                if (r < 0)
                        return log_debug_errno(r, "Failed to parse JSON-SEQ object: %m");

                *p = q + m;
                *left = l - m;

                *ret = TAKE_PTR(v);
                return 1;
        }
}

int json_dispatch_string_non_empty(const char *name, sd_json_variant *variant, sd_json_dispatch_flags_t flags, void *userdata) {
        char **str = ASSERT_PTR(userdata);
        int r;

        assert(variant);

        _cleanup_free_ char *s = NULL;
        r = sd_json_dispatch_string(name, variant, flags, &s);
        if (r < 0)
                return r;

        if (isempty(s))
                *str = NULL;
        else
                *str = TAKE_PTR(s);

        return 0;

}

int json_variant_write_file_at(
                int dir_fd,
                const char *path,
                sd_json_variant *v,
                sd_json_format_flags_t format_flags,
                WriteStringFileFlags write_flags) {

        _cleanup_(erase_and_freep) char *text = NULL;
        int r;

        assert(dir_fd >= 0 || dir_fd == AT_FDCWD);

        /* Formats the specified JSON variant and writes it to the specified file, i.e. combines
         * sd_json_variant_format() and write_string_file_at(). The format flags and write flags are passed
         * to these two functions as they are. Note that unless WRITE_STRING_FILE_AVOID_NEWLINE is specified
         * the written JSON text is always terminated by a newline, regardless of SD_JSON_FORMAT_NEWLINE.
         *
         * We format the JSON text into a memory buffer first (rather than streaming it into the file),
         * since some of the write flags (e.g. WRITE_STRING_FILE_VERIFY_ON_FAILURE) need the full string
         * anyway. Since the JSON object might contain sensitive data, the buffer is erased after use. */

        r = sd_json_variant_format(v, format_flags, &text);
        if (r < 0)
                return r;

        return write_string_file_at(dir_fd, path, text, write_flags);
}
