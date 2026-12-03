/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* We make an exception here to our usual "include system headers first" rule because we need one of these
 * macros to disable a warning triggered by the glib headers. */
#include "macro.h"

#if HAVE_GLIB
#ifndef SYSTEMD_CFLAGS_MARKER_LIBGLIB
#  error "missing libglib_cflags in meson dependency."
#endif
DISABLE_WARNING_FORMAT_NONLITERAL
#include <gio/gio.h> /* NOLINT */
REENABLE_WARNING
#endif

#if HAVE_DBUS
#ifndef SYSTEMD_CFLAGS_MARKER_LIBDBUS
#  error "missing libdbus_cflags in meson dependency."
#endif
#include <dbus/dbus.h>
#endif

#include "sd-bus.h"

#include "alloc-util.h"
#include "bus-internal.h"
#include "bus-label.h"
#include "bus-message.h"
#include "bus-util.h"
#include "dlfcn-util.h"
#include "escape.h"
#include "fd-util.h"
#include "log.h"
#include "memfd-util.h"
#include "memstream-util.h"
#include "stat-util.h"
#include "tests.h"

#if HAVE_GLIB
static DLSYM_PROTOTYPE(g_dbus_message_new_from_blob) = NULL;
static DLSYM_PROTOTYPE(g_dbus_message_print)         = NULL;
static DLSYM_PROTOTYPE(g_free)                       = NULL;
static DLSYM_PROTOTYPE(g_object_unref)               = NULL;

static int dlopen_glib(void) {
        static void *glib_dl = NULL;

        return dlopen_many_sym_or_warn(
                        &glib_dl, "libgio-2.0.so.0", LOG_DEBUG,
                        DLSYM_ARG(g_dbus_message_new_from_blob),
                        DLSYM_ARG(g_dbus_message_print),
                        DLSYM_ARG(g_free),
                        DLSYM_ARG(g_object_unref));
}
#endif

#if HAVE_DBUS
static DLSYM_PROTOTYPE(dbus_error_init)        = NULL;
static DLSYM_PROTOTYPE(dbus_error_free)        = NULL;
static DLSYM_PROTOTYPE(dbus_message_demarshal) = NULL;
static DLSYM_PROTOTYPE(dbus_message_unref)     = NULL;

static int dlopen_libdbus(void) {
        static void *libdbus_dl = NULL;

        return dlopen_many_sym_or_warn(
                        &libdbus_dl, "libdbus-1.so.3", LOG_DEBUG,
                        DLSYM_ARG(dbus_error_init),
                        DLSYM_ARG(dbus_error_free),
                        DLSYM_ARG(dbus_message_demarshal),
                        DLSYM_ARG(dbus_message_unref));
}
#endif

TEST(bus_path_encode_unique) {
        _cleanup_free_ char *a = NULL, *b = NULL, *c = NULL, *d = NULL, *e = NULL;

        assert_se(bus_path_encode_unique(NULL, "/foo/bar", "some.sender", "a.suffix", &a) >= 0 && streq_ptr(a, "/foo/bar/some_2esender/a_2esuffix"));
        assert_se(bus_path_decode_unique(a, "/foo/bar", &b, &c) > 0 && streq_ptr(b, "some.sender") && streq_ptr(c, "a.suffix"));
        assert_se(bus_path_decode_unique(a, "/bar/foo", &d, &d) == 0 && !d);
        assert_se(bus_path_decode_unique("/foo/bar/onlyOneSuffix", "/foo/bar", &d, &d) == 0 && !d);
        assert_se(bus_path_decode_unique("/foo/bar/_/_", "/foo/bar", &d, &e) > 0 && streq_ptr(d, "") && streq_ptr(e, ""));
}

TEST(bus_path_encode) {
        _cleanup_free_ char *a = NULL, *b = NULL, *c = NULL, *d = NULL, *e = NULL, *f = NULL, *g = NULL;

        assert_se(sd_bus_path_encode("/foo/bar", "waldo", &a) >= 0 && streq(a, "/foo/bar/waldo"));
        assert_se(sd_bus_path_decode(a, "/waldo", &b) == 0 && b == NULL);
        assert_se(sd_bus_path_decode(a, "/foo/bar", &b) > 0 && streq(b, "waldo"));

        ASSERT_RETURN_EXPECTED_SE(sd_bus_path_encode("xxxx", "waldo", &c) < 0);
        ASSERT_RETURN_EXPECTED_SE(sd_bus_path_encode("/foo/", "waldo", &c) < 0);

        assert_se(sd_bus_path_encode("/foo/bar", "", &c) >= 0 && streq(c, "/foo/bar/_"));
        assert_se(sd_bus_path_decode(c, "/foo/bar", &d) > 0 && streq(d, ""));

        assert_se(sd_bus_path_encode("/foo/bar", "foo.bar", &e) >= 0 && streq(e, "/foo/bar/foo_2ebar"));
        assert_se(sd_bus_path_decode(e, "/foo/bar", &f) > 0 && streq(f, "foo.bar"));

        assert_se(sd_bus_path_decode("/waldo", "/waldo", &g) > 0 && streq(g, ""));
}

TEST(bus_path_encode_many) {
        _cleanup_free_ char *a = NULL, *b = NULL, *c = NULL, *d = NULL, *e = NULL, *f = NULL;

        assert_se(sd_bus_path_decode_many("/foo/bar", "/prefix/%", NULL) == 0);
        assert_se(sd_bus_path_decode_many("/prefix/bar", "/prefix/%bar", NULL) == 1);
        assert_se(sd_bus_path_decode_many("/foo/bar", "/prefix/%/suffix", NULL) == 0);
        assert_se(sd_bus_path_decode_many("/prefix/foobar/suffix", "/prefix/%/suffix", &a) == 1 && streq_ptr(a, "foobar"));
        assert_se(sd_bus_path_decode_many("/prefix/one_foo_two/mid/three_bar_four/suffix", "/prefix/one_%_two/mid/three_%_four/suffix", &b, &c) == 1 && streq_ptr(b, "foo") && streq_ptr(c, "bar"));
        assert_se(sd_bus_path_decode_many("/prefix/one_foo_two/mid/three_bar_four/suffix", "/prefix/one_%_two/mid/three_%_four/suffix", NULL, &d) == 1 && streq_ptr(d, "bar"));

        assert_se(sd_bus_path_decode_many("/foo/bar", "/foo/bar/%", NULL) == 0);
        assert_se(sd_bus_path_decode_many("/foo/bar/suffix", "/foo/bar%", NULL) == 0);
        assert_se(sd_bus_path_decode_many("/foo/bar/suffix", "/foo/%/bar", NULL) == 0);
        assert_se(sd_bus_path_decode_many("/foo/bar/suffix", "/foo/%bar", NULL) == 0);
        assert_se(sd_bus_path_decode_many("/foo/bar/suffix", "/foo/bar/suffix") == 1);
        assert_se(sd_bus_path_decode_many("/foo/bar/suffix", "/foo/%%/suffix", NULL, NULL) == 0); /* multiple '%' are treated verbatim */
        assert_se(sd_bus_path_decode_many("/foo/bar/suffix", "/foo/%/suffi", NULL) == 0);
        assert_se(sd_bus_path_decode_many("/foo/bar/suffix", "/foo/%/suffix", &e) == 1 && streq_ptr(e, "bar"));
        assert_se(sd_bus_path_decode_many("/foo/bar/suffix", "/foo/%/%", NULL, NULL) == 1);
        assert_se(sd_bus_path_decode_many("/foo/bar/suffix", "/%/%/%", NULL, NULL, NULL) == 1);
        assert_se(sd_bus_path_decode_many("/foo/bar/suffix", "%/%/%", NULL, NULL, NULL) == 0);
        assert_se(sd_bus_path_decode_many("/foo/bar/suffix", "/%/%", NULL, NULL) == 0);
        assert_se(sd_bus_path_decode_many("/foo/bar/suffix", "/%/%/", NULL, NULL) == 0);
        assert_se(sd_bus_path_decode_many("/foo/bar/suffix", "/%/", NULL) == 0);
        assert_se(sd_bus_path_decode_many("/foo/bar/suffix", "/%", NULL) == 0);
        assert_se(sd_bus_path_decode_many("/foo/bar/suffix", "%", NULL) == 0);

        assert_se(sd_bus_path_encode_many(&f, "/prefix/one_%_two/mid/three_%_four/suffix", "foo", "bar") >= 0 && streq_ptr(f, "/prefix/one_foo_two/mid/three_bar_four/suffix"));
}

static void test_bus_label_escape_one(const char *a, const char *b) {
        _cleanup_free_ char *t = NULL, *x = NULL, *y = NULL;

        assert_se(t = bus_label_escape(a));
        assert_se(streq(t, b));

        assert_se(x = bus_label_unescape(t));
        assert_se(streq(a, x));

        assert_se(y = bus_label_unescape(b));
        assert_se(streq(a, y));
}

static ino_t get_inode(int fd) {
        struct stat st;
        assert_se(fstat(fd, &st) >= 0);
        return st.st_ino;
}

TEST(bus_fds_truncated) {
        _cleanup_(sd_bus_unrefp) sd_bus *bus = NULL;
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL;
        _cleanup_close_ int memfd0 = -EBADF, memfd1 = -EBADF;
        _cleanup_free_ void *blob = NULL;
        _cleanup_free_ int *fds = NULL;
        ino_t ino0, ino1;
        size_t blob_size;
        int fd;

        /* Create two memfds and record their inodes for later verification */
        memfd0 = ASSERT_OK(memfd_create_wrapper("test-fd-0", 0));
        ino0 = get_inode(memfd0);

        memfd1 = ASSERT_OK(memfd_create_wrapper("test-fd-1", 0));
        ino1 = get_inode(memfd1);

        /* Create a bus for message operations (no actual connection needed) */
        ASSERT_OK(sd_bus_new(&bus));
        bus->state = BUS_RUNNING; /* Fake state to allow message creation */
        bus->can_fds = true;      /* Allow fd passing */

        /* Build a message containing two fds */
        ASSERT_OK(sd_bus_message_new_method_call(bus, &m, "foo.bar", "/", "foo.bar", "Ping"));
        ASSERT_OK(sd_bus_message_append(m, "hh", memfd0, memfd1));
        ASSERT_OK(sd_bus_message_seal(m, 1, 0));

        /* Serialize the message to a blob */
        ASSERT_OK(bus_message_get_blob(m, &blob, &blob_size));
        m = sd_bus_message_unref(m);

        /* Duplicate the fds since bus_message_from_malloc() takes ownership */
        fds = ASSERT_NOT_NULL(new(int, 2));
        fds[0] = ASSERT_OK_ERRNO(fcntl(memfd0, F_DUPFD_CLOEXEC, 3));
        fds[1] = ASSERT_OK_ERRNO(fcntl(memfd1, F_DUPFD_CLOEXEC, 3));

        /* Test 1: Parse with correct fd count, no truncation - should succeed */
        log_info("Test 1: Exact fd count match, got_ctrunc=false");
        void *blob_copy = ASSERT_NOT_NULL(memdup(blob, blob_size));
        ASSERT_OK(bus_message_from_malloc(bus, blob_copy, blob_size, fds, 2, /* got_ctrunc= */ false, NULL, &m));

        /* Verify we can read both fds and they have the expected inodes */
        ASSERT_OK(sd_bus_message_read_basic(m, 'h', &fd));
        ASSERT_EQ(get_inode(fd), ino0);
        ASSERT_OK(sd_bus_message_read_basic(m, 'h', &fd));
        ASSERT_EQ(get_inode(fd), ino1);

        m = sd_bus_message_unref(m);
        fds = NULL; /* ownership transferred */

        /* Test 2: Parse with fewer fds than declared, no truncation flag - should fail */
        log_info("Test 2: Fewer fds than declared, got_ctrunc=false");
        fds = ASSERT_NOT_NULL(new(int, 1));
        fds[0] = ASSERT_OK_ERRNO(fcntl(memfd0, F_DUPFD_CLOEXEC, 3));

        blob_copy = ASSERT_NOT_NULL(memdup(blob, blob_size));
        ASSERT_ERROR(bus_message_from_malloc(bus, blob_copy, blob_size, fds, 1, /* got_ctrunc= */ false, NULL, &m), EBADMSG);
        free(blob_copy);
        close(fds[0]);
        fds = mfree(fds);

        /* Test 3: Parse with fewer fds than declared, with truncation flag - parsing should succeed */
        log_info("Test 3: Fewer fds than declared, got_ctrunc=true");
        fds = ASSERT_NOT_NULL(new(int, 1));
        fds[0] = ASSERT_OK_ERRNO(fcntl(memfd0, F_DUPFD_CLOEXEC, 3));

        blob_copy = ASSERT_NOT_NULL(memdup(blob, blob_size));
        ASSERT_OK(bus_message_from_malloc(bus, blob_copy, blob_size, fds, 1, /* got_ctrunc= */ true, NULL, &m));

        /* First fd should be readable and have correct inode */
        ASSERT_OK(sd_bus_message_read_basic(m, 'h', &fd));
        ASSERT_EQ(get_inode(fd), ino0);

        /* Second fd was truncated - reading it should fail */
        ASSERT_ERROR(sd_bus_message_read_basic(m, 'h', &fd), EBADMSG);

        m = sd_bus_message_unref(m);
        fds = NULL; /* ownership transferred */

        /* Test 4: Parse with more fds than declared, with truncation flag - should fail */
        log_info("Test 4: More fds than declared, got_ctrunc=true");
        fds = ASSERT_NOT_NULL(new(int, 3));
        fds[0] = ASSERT_OK_ERRNO(fcntl(memfd0, F_DUPFD_CLOEXEC, 3));
        fds[1] = ASSERT_OK_ERRNO(fcntl(memfd1, F_DUPFD_CLOEXEC, 3));
        fds[2] = ASSERT_OK_ERRNO(fcntl(memfd0, F_DUPFD_CLOEXEC, 3));

        blob_copy = ASSERT_NOT_NULL(memdup(blob, blob_size));
        ASSERT_ERROR(bus_message_from_malloc(bus, blob_copy, blob_size, fds, 3, /* got_ctrunc= */ true, NULL, &m), EBADMSG);
        free(blob_copy);
        close(fds[0]);
        close(fds[1]);
        close(fds[2]);
        fds = mfree(fds);

        /* Test 5: Parse with zero fds when two were declared, with truncation flag - should succeed */
        log_info("Test 5: Zero fds when some declared, got_ctrunc=true");
        blob_copy = ASSERT_NOT_NULL(memdup(blob, blob_size));
        ASSERT_OK(bus_message_from_malloc(bus, blob_copy, blob_size, NULL, 0, /* got_ctrunc= */ true, NULL, &m));

        /* Both fd reads should fail since all were truncated */
        ASSERT_ERROR(sd_bus_message_read_basic(m, 'h', &fd), EBADMSG);

        m = sd_bus_message_unref(m);

        log_info("All fd truncation tests passed");
}

TEST(bus_nested_variant_depth_limit) {
        /* Craft a raw D-Bus message with an unknown header field whose value is a variant
         * containing a variant containing a variant... nested beyond BUS_CONTAINER_DEPTH.
         * Without the depth limit in message_skip_fields(), this causes unbounded recursion
         * and stack overflow. With the fix, it should be rejected with -EBADMSG. */

        _cleanup_(sd_bus_unrefp) sd_bus *bus = NULL;
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL;
        const unsigned depth = BUS_CONTAINER_DEPTH + 1; /* one past the limit */

        /* Each nesting level in the fields area is: 1 byte sig_len + 1 byte 'v' + 1 byte NUL = 3 bytes.
         * The innermost level has sig_len=1, 'u', NUL, then 4 bytes for the uint32 value.
         * The field header is: 1 byte field_code + 1 byte sig_len + 1 byte 'v' + 1 byte NUL = 4 bytes. */
        size_t fields_size = 4 + (depth * 3) + 4; /* field header + nested variant sigs + uint32 */
        size_t padded_fields = ALIGN8(fields_size);
        size_t total = sizeof(BusMessageHeader) + padded_fields;

        _cleanup_free_ void *buf = ASSERT_PTR(malloc0(total));

        BusMessageHeader *h = buf;
        *h = (BusMessageHeader) {
                .endian = BUS_NATIVE_ENDIAN,
                .type = SD_BUS_MESSAGE_METHOD_CALL,
                .version = 1,
                .serial = 1,
                .fields_size = (uint32_t) fields_size,
        };

        uint8_t *p = (uint8_t *) buf + sizeof(BusMessageHeader);

        /* Unknown field code (triggers default: in message_parse_fields) */
        *p++ = 0xFF;
        /* Field signature: variant */
        *p++ = 1;    /* sig length */
        *p++ = 'v';
        *p++ = '\0';

        /* Nested variant signatures: each level declares its content is another variant */
        for (unsigned i = 0; i < depth; i++) {
                *p++ = 1;    /* sig length */
                *p++ = 'v';
                *p++ = '\0';
        }

        /* Innermost value: a uint32 */
        memset(p, 0, 4);

        ASSERT_OK(sd_bus_new(&bus));

        ASSERT_ERROR(bus_message_from_malloc(bus, buf, total, NULL, 0, false, NULL, &m), EBADMSG);
}

static int parse_message_with_unknown_field(const void *field, size_t field_size, sd_bus_message **ret) {
        _cleanup_(sd_bus_unrefp) sd_bus *bus = NULL;
        uint32_t v;
        int r;

        /* Header fields area: the passed unknown field, followed by a PATH field with value "/" and a
         * MEMBER field with value "Foo". Each field is a (yv) struct, hence starts at an 8-byte boundary. */
        size_t path_offset = ALIGN8(field_size);
        size_t member_offset = path_offset + 16;
        size_t fields_size = member_offset + 12;
        size_t total = sizeof(BusMessageHeader) + ALIGN8(fields_size);

        _cleanup_free_ void *buf = ASSERT_PTR(malloc0(total));

        BusMessageHeader *h = buf;
        *h = (BusMessageHeader) {
                .endian = BUS_NATIVE_ENDIAN,
                .type = SD_BUS_MESSAGE_METHOD_CALL,
                .version = 1,
                .serial = 1,
                .fields_size = (uint32_t) fields_size,
        };

        uint8_t *f = (uint8_t *) buf + sizeof(BusMessageHeader);

        memcpy(f, field, field_size);

        memcpy(f + path_offset, (const uint8_t[]) { 1, 1, 'o', '\0' }, 4);
        v = 1;
        memcpy(f + path_offset + 4, &v, sizeof(v));
        memcpy(f + path_offset + 8, "/", 2);

        memcpy(f + member_offset, (const uint8_t[]) { 3, 1, 's', '\0' }, 4);
        v = 3;
        memcpy(f + member_offset + 4, &v, sizeof(v));
        memcpy(f + member_offset + 8, "Foo", 4);

        r = sd_bus_new(&bus);
        if (r < 0)
                return r;

        r = bus_message_from_malloc(bus, buf, total, /* fds= */ NULL, /* n_fds= */ 0, /* got_ctrunc= */ false, /* label= */ NULL, ret);
        if (r < 0)
                return r;

        /* bus_message_from_malloc() takes ownership of buf only on success */
        TAKE_PTR(buf);
        return 0;
}

TEST(bus_unknown_field_array_skip) {
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL;
        uint8_t field[56] = {};
        uint32_t v;

        /* An unknown header field containing an array with multiple elements must be skipped as a
         * whole, so that the fields following it are parsed correctly. */

        /* Array of a trivial type, offsets relative to the start of the field:
         *  0: code 0xFE, signature "au"
         *  8: array length
         * 12: three uint32 elements
         * 24: end */
        memcpy(field, (const uint8_t[]) { 0xFE, 2, 'a', 'u', '\0' }, 5);
        v = 12;
        memcpy(field + 8, &v, sizeof(v));
        for (size_t i = 0; i < 3; i++) {
                v = 0xdeadbeef;
                memcpy(field + 12 + i * 4, &v, sizeof(v));
        }

        ASSERT_OK(parse_message_with_unknown_field(field, 24, &m));
        ASSERT_STREQ(sd_bus_message_get_path(m), "/");
        ASSERT_STREQ(sd_bus_message_get_member(m), "Foo");
        m = sd_bus_message_unref(m);

        /* An array length that is not a multiple of the element size must be refused. Clear the
         * elements, so that the padding check after the array cannot refuse the message first
         * and only the size check can. */
        memzero(field + 12, 12);
        v = 10;
        memcpy(field + 8, &v, sizeof(v));
        ASSERT_ERROR(parse_message_with_unknown_field(field, 24, &m), EBADMSG);

        /* The same for unix fds, which are of fixed size too */
        field[3] = 'h';
        ASSERT_ERROR(parse_message_with_unknown_field(field, 24, &m), EBADMSG);

        /* An array length that points beyond the end of the header fields must be refused */
        field[3] = 'u';
        v = 256;
        memcpy(field + 8, &v, sizeof(v));
        ASSERT_ERROR(parse_message_with_unknown_field(field, 24, &m), EBADMSG);

        /* Array of a non-trivial type, offsets relative to the start of the field:
         *  0: code 0xFE, signature "as"
         *  8: array length
         * 12: string "a" (length 1, chars + NUL, padding)
         * 20: string "bc" (length 2, chars + NUL)
         * 27: end */
        zero(field);
        memcpy(field, (const uint8_t[]) { 0xFE, 2, 'a', 's', '\0' }, 5);
        v = 15;
        memcpy(field + 8, &v, sizeof(v));
        v = 1;
        memcpy(field + 12, &v, sizeof(v));
        memcpy(field + 16, "a", 2);
        v = 2;
        memcpy(field + 20, &v, sizeof(v));
        memcpy(field + 24, "bc", 3);

        ASSERT_OK(parse_message_with_unknown_field(field, 27, &m));
        ASSERT_STREQ(sd_bus_message_get_path(m), "/");
        ASSERT_STREQ(sd_bus_message_get_member(m), "Foo");
        m = sd_bus_message_unref(m);

        /* An array of dict entries, offsets relative to the start of the field:
         *  0: code 0xFE, signature "a{sv}"
         *  8: array length
         * 12: padding to the 8-byte dict entry alignment
         * 16: first entry: key "a", variant signature "y", byte
         * 26: padding to the 8-byte dict entry alignment
         * 32: second entry: key "bc", variant signature "s", padding, string "x"
         * 50: end */
        zero(field);
        memcpy(field, (const uint8_t[]) { 0xFE, 5, 'a', '{', 's', 'v', '}', '\0' }, 8);
        v = 50 - 16;
        memcpy(field + 8, &v, sizeof(v));

        v = 1;
        memcpy(field + 16, &v, sizeof(v));
        memcpy(field + 20, "a", 2);
        memcpy(field + 22, (const uint8_t[]) { 1, 'y', '\0', 0x42 }, 4);

        v = 2;
        memcpy(field + 32, &v, sizeof(v));
        memcpy(field + 36, "bc", 3);
        memcpy(field + 39, (const uint8_t[]) { 1, 's', '\0' }, 3);
        v = 1;
        memcpy(field + 44, &v, sizeof(v));
        memcpy(field + 48, "x", 2);

        ASSERT_OK(parse_message_with_unknown_field(field, 50, &m));
        ASSERT_STREQ(sd_bus_message_get_path(m), "/");
        ASSERT_STREQ(sd_bus_message_get_member(m), "Foo");
        m = sd_bus_message_unref(m);

        /* Test bad dict entry padding */
        field[12] = 1;
        ASSERT_ERROR(parse_message_with_unknown_field(field, 50, &m), EBADMSG);
}

TEST(bus_unknown_field_struct_skip) {
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL;
        uint8_t field[40] = {};
        uint32_t v;

        /* Unknown header fields containing structs must be skipped as a whole, so that the fields
         * following them are parsed correctly. */

        /* A struct, offsets relative to the start of the field:
         *  0: code 0xFE, signature "(yu)"
         *  7: padding to the 8-byte struct alignment
         *  8: byte
         * 12: uint32
         * 16: end */
        memcpy(field, (const uint8_t[]) { 0xFE, 4, '(', 'y', 'u', ')', '\0' }, 7);
        field[8] = 0x42;
        v = 0xdeadbeef;
        memcpy(field + 12, &v, sizeof(v));

        ASSERT_OK(parse_message_with_unknown_field(field, 16, &m));
        ASSERT_STREQ(sd_bus_message_get_path(m), "/");
        ASSERT_STREQ(sd_bus_message_get_member(m), "Foo");
        m = sd_bus_message_unref(m);

        /* Non-zero padding in front of the struct must be refused */
        field[7] = 1;
        ASSERT_ERROR(parse_message_with_unknown_field(field, 16, &m), EBADMSG);

        /* Nested structs, with a member following the inner one, offsets relative to the start of
         * the field:
         *  0: code 0xFE, signature "(y(yu)u)"
         * 11: padding to the 8-byte struct alignment
         * 16: byte
         * 17: padding to the 8-byte struct alignment
         * 24: byte
         * 28: uint32
         * 32: uint32
         * 36: end */
        zero(field);
        memcpy(field, (const uint8_t[]) { 0xFE, 8, '(', 'y', '(', 'y', 'u', ')', 'u', ')', '\0' }, 11);
        field[16] = 0x42;
        field[24] = 0x42;
        v = 0xdeadbeef;
        memcpy(field + 28, &v, sizeof(v));
        memcpy(field + 32, &v, sizeof(v));

        ASSERT_OK(parse_message_with_unknown_field(field, 36, &m));
        ASSERT_STREQ(sd_bus_message_get_path(m), "/");
        ASSERT_STREQ(sd_bus_message_get_member(m), "Foo");
        m = sd_bus_message_unref(m);

        /* Dict entries are only valid as array elements, a bare one must be refused. The same data
         * is accepted with a struct signature, hence only the signature can cause the refusal.
         * Offsets relative to the start of the field:
         *  0: code 0xFE, signature "(su)", then "{su}"
         *  7: padding to the 8-byte struct or dict entry alignment
         *  8: string "a"
         * 16: uint32
         * 20: end */
        zero(field);
        memcpy(field, (const uint8_t[]) { 0xFE, 4, '(', 's', 'u', ')', '\0' }, 7);
        v = 1;
        memcpy(field + 8, &v, sizeof(v));
        memcpy(field + 12, "a", 2);
        v = 0xdeadbeef;
        memcpy(field + 16, &v, sizeof(v));

        ASSERT_OK(parse_message_with_unknown_field(field, 20, &m));
        m = sd_bus_message_unref(m);

        field[2] = '{';
        field[5] = '}';
        ASSERT_ERROR(parse_message_with_unknown_field(field, 20, &m), EBADMSG);

        /* The same when the bare dict entry is the contents of a nested variant:
         *  0: code 0xFE, signature "v"
         *  4: variant signature "(su)", then "{su}"
         * 10: padding to the 8-byte struct or dict entry alignment
         * 16: string "a"
         * 24: uint32
         * 28: end */
        zero(field);
        memcpy(field, (const uint8_t[]) { 0xFE, 1, 'v', '\0', 4, '(', 's', 'u', ')', '\0' }, 10);
        v = 1;
        memcpy(field + 16, &v, sizeof(v));
        memcpy(field + 20, "a", 2);
        v = 0xdeadbeef;
        memcpy(field + 24, &v, sizeof(v));

        ASSERT_OK(parse_message_with_unknown_field(field, 28, &m));
        m = sd_bus_message_unref(m);

        field[5] = '{';
        field[8] = '}';
        ASSERT_ERROR(parse_message_with_unknown_field(field, 28, &m), EBADMSG);
}

TEST(bus_label_escape) {
        test_bus_label_escape_one("foo123bar", "foo123bar");
        test_bus_label_escape_one("foo.bar", "foo_2ebar");
        test_bus_label_escape_one("foo_2ebar", "foo_5f2ebar");
        test_bus_label_escape_one("", "_");
        test_bus_label_escape_one("_", "_5f");
        test_bus_label_escape_one("1", "_31");
        test_bus_label_escape_one(":1", "_3a1");
}

TEST(marshal) {
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *m = NULL, *copy = NULL;
        _cleanup_free_ char *h = NULL, *first = NULL, *second = NULL, *third = NULL;
        const int32_t integer_array[] = { -1, -2, 0, 1, 2 }, *return_array;
        const char *x, *x2, *y, *z, *a, *b, *c, *d, *a_signature;
        size_t sz, first_size, second_size = 0, third_size = 0;
        _cleanup_(sd_bus_unrefp) sd_bus *bus = NULL;
        _cleanup_(memstream_done) MemStream ms = {};
        void *buffer = NULL;
        int r, boolean;
        uint64_t u64;
        uint8_t u, v;
        double dbl;
        FILE *mf;
        char *s;

        r = sd_bus_default_user(&bus);
        if (r < 0)
                r = sd_bus_default_system(&bus);
        if (r < 0)
                return (void) log_tests_skipped_errno(r, "Failed to connect to bus");

        r = sd_bus_message_new_method_call(bus, &m, "foobar.waldo", "/", "foobar.waldo", "Piep");
        assert_se(r >= 0);

        r = sd_bus_message_append(m, "");
        assert_se(r >= 0);

        r = sd_bus_message_append(m, "s", "a string");
        assert_se(r >= 0);

        r = sd_bus_message_append(m, "s", NULL);
        assert_se(r >= 0);

        r = sd_bus_message_append(m, "asg", 2, "string #1", "string #2", "sba(tt)ss");
        assert_se(r >= 0);

        r = sd_bus_message_append(m, "sass", "foobar", 5, "foo", "bar", "waldo", "piep", "pap", "after");
        assert_se(r >= 0);

        r = sd_bus_message_append(m, "a{yv}", 2, 3, "s", "foo", 5, "s", "waldo");
        assert_se(r >= 0);

        r = sd_bus_message_append(m, "y(ty)y(yt)y", 8, 777ULL, 7, 9, 77, 7777ULL, 10);
        assert_se(r >= 0);

        r = sd_bus_message_append(m, "()");
        assert_se(r == -EINVAL);

        r = sd_bus_message_append(m, "ba(ss)", 255, 3, "aaa", "1", "bbb", "2", "ccc", "3");
        assert_se(r >= 0);

        r = sd_bus_message_open_container(m, 'a', "s");
        assert_se(r >= 0);

        r = sd_bus_message_append_basic(m, 's', "foobar");
        assert_se(r >= 0);

        r = sd_bus_message_append_basic(m, 's', "waldo");
        assert_se(r >= 0);

        r = sd_bus_message_close_container(m);
        assert_se(r >= 0);

        r = sd_bus_message_append_string_space(m, 5, &s);
        assert_se(r >= 0);
        strcpy(s, "hallo");

        r = sd_bus_message_append_array(m, 'i', integer_array, sizeof(integer_array));
        assert_se(r >= 0);

        r = sd_bus_message_append_array(m, 'u', NULL, 0);
        assert_se(r >= 0);

        r = sd_bus_message_append(m, "a(stdo)", 1, "foo", 815ULL, 47.0, "/");
        assert_se(r >= 0);

        r = sd_bus_message_seal(m, 4711, 0);
        assert_se(r >= 0);

        sd_bus_message_dump(m, stdout, SD_BUS_MESSAGE_DUMP_WITH_HEADER);

        assert_se(mf = memstream_init(&ms));
        sd_bus_message_dump(m, mf, 0);
        assert_se(memstream_finalize(&ms, &first, &first_size) >= 0);

        r = bus_message_get_blob(m, &buffer, &sz);
        assert_se(r >= 0);

        h = cescape_length(buffer, sz);
        assert_se(h);
        log_info("message size = %zu, contents =\n%s", sz, h);

#if HAVE_GLIB
        if (dlopen_glib() >= 0) {
                GDBusMessage *g;
                char *p;

                g = sym_g_dbus_message_new_from_blob(buffer, sz, 0, NULL);
                p = sym_g_dbus_message_print(g, 0);
                log_info("%s", p);
                sym_g_free(p);
                sym_g_object_unref(g);
        }
#endif

#if HAVE_DBUS
        if (dlopen_libdbus() >= 0) {
                DBusMessage *w;
                DBusError error;

                sym_dbus_error_init(&error);

                w = sym_dbus_message_demarshal(buffer, sz, &error);
                if (!w)
                        log_error("%s", error.message);
                else
                        sym_dbus_message_unref(w);

                sym_dbus_error_free(&error);
        }
#endif

        m = sd_bus_message_unref(m);

        r = bus_message_from_malloc(bus, buffer, sz, NULL, 0, /* got_ctrunc= */ false, NULL, &m);
        assert_se(r >= 0);

        sd_bus_message_dump(m, stdout, SD_BUS_MESSAGE_DUMP_WITH_HEADER);

        assert_se(mf = memstream_init(&ms));
        sd_bus_message_dump(m, mf, 0);
        assert_se(memstream_finalize(&ms, &second, &second_size) >= 0);
        assert_se(first_size == second_size);
        assert_se(memcmp(first, second, first_size) == 0);

        assert_se(sd_bus_message_rewind(m, true) >= 0);

        r = sd_bus_message_read(m, "ssasg", &x, &x2, 2, &y, &z, &a_signature);
        assert_se(r > 0);
        assert_se(streq(x, "a string"));
        assert_se(streq(x2, ""));
        assert_se(streq(y, "string #1"));
        assert_se(streq(z, "string #2"));
        assert_se(streq(a_signature, "sba(tt)ss"));

        r = sd_bus_message_read(m, "sass", &x, 5, &y, &z, &a, &b, &c, &d);
        assert_se(r > 0);
        assert_se(streq(x, "foobar"));
        assert_se(streq(y, "foo"));
        assert_se(streq(z, "bar"));
        assert_se(streq(a, "waldo"));
        assert_se(streq(b, "piep"));
        assert_se(streq(c, "pap"));
        assert_se(streq(d, "after"));

        r = sd_bus_message_read(m, "a{yv}", 2, &u, "s", &x, &v, "s", &y);
        assert_se(r > 0);
        assert_se(u == 3);
        assert_se(streq(x, "foo"));
        assert_se(v == 5);
        assert_se(streq(y, "waldo"));

        r = sd_bus_message_read(m, "y(ty)", &v, &u64, &u);
        assert_se(r > 0);
        assert_se(v == 8);
        assert_se(u64 == 777);
        assert_se(u == 7);

        r = sd_bus_message_read(m, "y(yt)", &v, &u, &u64);
        assert_se(r > 0);
        assert_se(v == 9);
        assert_se(u == 77);
        assert_se(u64 == 7777);

        r = sd_bus_message_read(m, "y", &v);
        assert_se(r > 0);
        assert_se(v == 10);

        r = sd_bus_message_read(m, "()");
        assert_se(r < 0);

        r = sd_bus_message_read(m, "ba(ss)", &boolean, 3, &x, &y, &a, &b, &c, &d);
        assert_se(r > 0);
        assert_se(boolean);
        assert_se(streq(x, "aaa"));
        assert_se(streq(y, "1"));
        assert_se(streq(a, "bbb"));
        assert_se(streq(b, "2"));
        assert_se(streq(c, "ccc"));
        assert_se(streq(d, "3"));

        assert_se(sd_bus_message_verify_type(m, 'a', "s") > 0);

        r = sd_bus_message_read(m, "as", 2, &x, &y);
        assert_se(r > 0);
        assert_se(streq(x, "foobar"));
        assert_se(streq(y, "waldo"));

        r = sd_bus_message_read_basic(m, 's', &s);
        assert_se(r > 0);
        assert_se(streq(s, "hallo"));

        r = sd_bus_message_read_array(m, 'i', (const void**) &return_array, &sz);
        assert_se(r > 0);
        assert_se(sz == sizeof(integer_array));
        assert_se(memcmp(integer_array, return_array, sz) == 0);

        r = sd_bus_message_read_array(m, 'u', (const void**) &return_array, &sz);
        assert_se(r > 0);
        assert_se(sz == 0);

        r = sd_bus_message_read(m, "a(stdo)", 1, &x, &u64, &dbl, &y);
        assert_se(r > 0);
        assert_se(streq(x, "foo"));
        assert_se(u64 == 815ULL);
        assert_se(ABS(dbl - 47.0) < 0.1);
        assert_se(streq(y, "/"));

        r = sd_bus_message_peek_type(m, NULL, NULL);
        assert_se(r == 0);

        r = sd_bus_message_new_method_call(bus, &copy, "foobar.waldo", "/", "foobar.waldo", "Piep");
        assert_se(r >= 0);

        r = sd_bus_message_rewind(m, true);
        assert_se(r >= 0);

        r = sd_bus_message_copy(copy, m, true);
        assert_se(r >= 0);

        r = sd_bus_message_seal(copy, 4712, 0);
        assert_se(r >= 0);

        assert_se(mf = memstream_init(&ms));
        sd_bus_message_dump(copy, mf, 0);
        assert_se(memstream_finalize(&ms, &third, &third_size) >= 0);

        printf("<%.*s>\n", (int) first_size, first);
        printf("<%.*s>\n", (int) third_size, third);

        assert_se(first_size == third_size);
        assert_se(memcmp(first, third, third_size) == 0);

        r = sd_bus_message_rewind(m, true);
        assert_se(r >= 0);

        assert_se(sd_bus_message_verify_type(m, 's', NULL) > 0);

        r = sd_bus_message_skip(m, "ssasg");
        assert_se(r > 0);

        assert_se(sd_bus_message_verify_type(m, 's', NULL) > 0);

        r = sd_bus_message_skip(m, "sass");
        assert_se(r >= 0);

        assert_se(sd_bus_message_verify_type(m, 'a', "{yv}") > 0);

        r = sd_bus_message_skip(m, "a{yv}y(ty)y(yt)y");
        assert_se(r >= 0);

        assert_se(sd_bus_message_verify_type(m, 'b', NULL) > 0);

        r = sd_bus_message_read(m, "b", &boolean);
        assert_se(r > 0);
        assert_se(boolean);

        r = sd_bus_message_enter_container(m, 0, NULL);
        assert_se(r > 0);

        r = sd_bus_message_read(m, "(ss)", &x, &y);
        assert_se(r > 0);

        r = sd_bus_message_read(m, "(ss)", &a, &b);
        assert_se(r > 0);

        r = sd_bus_message_read(m, "(ss)", &c, &d);
        assert_se(r > 0);

        r = sd_bus_message_read(m, "(ss)", &x, &y);
        assert_se(r == 0);

        r = sd_bus_message_exit_container(m);
        assert_se(r >= 0);

        assert_se(streq(x, "aaa"));
        assert_se(streq(y, "1"));
        assert_se(streq(a, "bbb"));
        assert_se(streq(b, "2"));
        assert_se(streq(c, "ccc"));
        assert_se(streq(d, "3"));
}

DEFINE_TEST_MAIN(LOG_INFO);
