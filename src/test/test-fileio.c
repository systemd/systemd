/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

#include "alloc-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "fs-util.h"
#include "iovec-util.h"
#include "memfd-util.h"
#include "parse-util.h"
#include "path-util.h"
#include "pidref.h"
#include "process-util.h"
#include "random-util.h"
#include "rm-rf.h"
#include "socket-util.h"
#include "string-util.h"
#include "strv.h"
#include "tests.h"
#include "tmpfile-util.h"

TEST(script_get_shebang_interpreter) {
        _cleanup_(unlink_tempfilep) char t[] = "/tmp/test-fileio-XXXXXX";
        _cleanup_fclose_ FILE *f = NULL;
        _cleanup_free_ char *command = NULL;

        ASSERT_OK(fmkostemp_safe(t, "w", &f));
        fputs("#! /bin/script -a -b \ngoo goo", f);
        fflush(f);

        ASSERT_OK(script_get_shebang_interpreter(t, &command));
        ASSERT_STREQ(command, "/bin/script");
        command = mfree(command);

        ASSERT_ERROR(script_get_shebang_interpreter("/bin/sh", /* ret= */ NULL), EMEDIUMTYPE);

        if (script_get_shebang_interpreter("/usr/bin/yum", &command) >= 0)
                ASSERT_NOT_NULL(startswith(command, "/"));
}

TEST(get_proc_field) {
        _cleanup_free_ char *p = NULL, *s = NULL;
        unsigned long long total = 0, buffers = 0;
        int r;

        r = get_proc_field("/proc/meminfo", "MemTotal", &p);
        if (!IN_SET(r, -ENOENT, -ENOSYS)) {
                ASSERT_OK(r);
                puts(p);
                ASSERT_OK(safe_atollu(p, &total));
        }

        r = get_proc_field("/proc/meminfo", "Buffers", &s);
        if (!IN_SET(r, -ENOENT, -ENOSYS)) {
                ASSERT_OK(r);
                puts(s);
                ASSERT_OK(safe_atollu(s, &buffers));
        }

        if (p)
                ASSERT_LT(buffers, total);
}

TEST(read_one_line_file) {
        _cleanup_(unlink_tempfilep) char fn[] = "/tmp/test-fileio-1lf-XXXXXX";
        int fd;
        _cleanup_fclose_ FILE *f = NULL;
        _cleanup_free_ char *buf, *buf2, *buf3, *buf4, *buf5;

        ASSERT_OK(fd = mkostemp_safe(fn));

        ASSERT_NOT_NULL(f = fdopen(fd, "we"));

        ASSERT_OK_EQ(read_one_line_file(fn, &buf), 0);
        ASSERT_STREQ(buf, "");
        ASSERT_OK_EQ(read_one_line_file(fn, &buf2), 0);
        ASSERT_STREQ(buf2, "");

        ASSERT_OK(write_string_stream(f, "x", WRITE_STRING_FILE_AVOID_NEWLINE));
        fflush(f);

        ASSERT_OK_EQ(read_one_line_file(fn, &buf3), 1);
        ASSERT_STREQ(buf3, "x");

        ASSERT_OK(write_string_stream(f, "\n", WRITE_STRING_FILE_AVOID_NEWLINE));
        fflush(f);

        ASSERT_OK_EQ(read_one_line_file(fn, &buf4), 2);
        ASSERT_STREQ(buf4, "x");

        ASSERT_OK(write_string_stream(f, "\n", WRITE_STRING_FILE_AVOID_NEWLINE));
        fflush(f);

        ASSERT_OK_EQ(read_one_line_file(fn, &buf5), 2);
        ASSERT_STREQ(buf5, "x");
}

TEST(write_string_stream) {
        _cleanup_(unlink_tempfilep) char fn[] = "/tmp/test-write_string_stream-XXXXXX";
        _cleanup_fclose_ FILE *f = NULL;
        int fd;

        ASSERT_OK(fd = mkostemp_safe(fn));

        ASSERT_NOT_NULL(f = fdopen(fd, "r"));
        ASSERT_ERROR(write_string_stream(f, "boohoo", /* flags= */ 0), EBADF);
        f = safe_fclose(f);

        ASSERT_NOT_NULL(f = fopen(fn, "r+"));
        ASSERT_OK(write_string_stream(f, "boohoo", /* flags= */ 0));
        rewind(f);

        _cleanup_free_ char *buf = NULL;
        ASSERT_OK(read_full_file(fn, &buf, /* ret_size= */ NULL));
        ASSERT_STREQ(buf, "boohoo\n");
        buf = mfree(buf);
        f = safe_fclose(f);

        ASSERT_NOT_NULL(f = fopen(fn, "w+"));
        ASSERT_OK(write_string_stream(f, "boohoo", WRITE_STRING_FILE_AVOID_NEWLINE));
        rewind(f);

        ASSERT_OK(read_full_file(fn, &buf, /* ret_size= */ NULL));
        ASSERT_STREQ(buf, "boohoo");
}

TEST(write_string_file) {
        _cleanup_(unlink_tempfilep) char fn[] = "/tmp/test-write_string_file-XXXXXX";
        char buf[64] = {};
        _cleanup_close_ int fd = -EBADF;

        ASSERT_OK(fd = mkostemp_safe(fn));

        ASSERT_OK(write_string_file(fn, "boohoo", WRITE_STRING_FILE_CREATE));

        ASSERT_OK_EQ_ERRNO(read(fd, buf, sizeof(buf)), 7);
        ASSERT_STREQ(buf, "boohoo\n");
}

TEST(write_string_file_no_create) {
        _cleanup_(unlink_tempfilep) char fn[] = "/tmp/test-write_string_file_no_create-XXXXXX";
        _cleanup_close_ int fd = -EBADF;
        char buf[64] = {};

        ASSERT_ERROR(write_string_file("/a/file/which/does/not/exists/i/guess", "boohoo", /* flags= */ 0), ENOENT);

        ASSERT_OK(fd = mkostemp_safe(fn));
        ASSERT_OK(write_string_file(fn, "boohoo", /* flags= */ 0));
        ASSERT_OK_EQ_ERRNO(read(fd, buf, sizeof buf), (ssize_t) strlen("boohoo\n"));
        ASSERT_STREQ(buf, "boohoo\n");
}

TEST(write_string_file_verify) {
        _cleanup_free_ char *buf = NULL, *buf2 = NULL;
        int r;

        r = read_one_line_file("/proc/version", &buf);
        if (ERRNO_IS_NEG_PRIVILEGE(r))
                return;
        ASSERT_OK(r);
        ASSERT_NOT_NULL(buf2 = strjoin(buf, "\n"));

        r = write_string_file("/proc/version", buf, /* flags= */ 0);
        ASSERT_TRUE(IN_SET(r, -EACCES, -EIO));
        r = write_string_file("/proc/version", buf2, /* flags= */ 0);
        ASSERT_TRUE(IN_SET(r, -EACCES, -EIO));

        ASSERT_OK(write_string_file("/proc/version", buf, WRITE_STRING_FILE_VERIFY_ON_FAILURE));
        ASSERT_OK(write_string_file("/proc/version", buf2, WRITE_STRING_FILE_VERIFY_ON_FAILURE));

        r = write_string_file("/proc/version", buf, WRITE_STRING_FILE_VERIFY_ON_FAILURE|WRITE_STRING_FILE_AVOID_NEWLINE);
        ASSERT_TRUE(IN_SET(r, -EACCES, -EIO));
        ASSERT_OK(write_string_file("/proc/version", buf2, WRITE_STRING_FILE_VERIFY_ON_FAILURE|WRITE_STRING_FILE_AVOID_NEWLINE));
}

TEST(search_and_fopen) {
        static const char* const dirs[] = {
                "/tmp/foo/bar",
                "/tmp",
                NULL
        };
        char name[] = "/tmp/test-search_and_fopen.XXXXXX";
        _cleanup_fclose_ FILE *f = NULL;
        _cleanup_free_ char *p = NULL, *bn = NULL;
        _cleanup_close_ int fd = -EBADF;

        ASSERT_OK(fd = mkostemp_safe(name));
        fd = safe_close(fd);

        ASSERT_OK(path_extract_filename(name, &bn));
        ASSERT_OK(search_and_fopen(bn, "re", /* root= */ NULL, (const char**) dirs, &f, &p));
        ASSERT_STREQ(bn, path_startswith(p, "/tmp/"));
        f = safe_fclose(f);
        p = mfree(p);

        ASSERT_OK(search_and_fopen(bn, /* mode= */ NULL, /* root= */ NULL, (const char**) dirs, /* ret_file= */ NULL, &p));
        ASSERT_STREQ(bn, path_startswith(p, "/tmp/"));
        p = mfree(p);

        ASSERT_OK(search_and_fopen(name, "re", /* root= */ NULL, (const char**) dirs, &f, &p));
        ASSERT_TRUE(path_equal(name, p));
        f = safe_fclose(f);
        p = mfree(p);

        ASSERT_OK(search_and_fopen(name, /* mode= */ NULL, /* root= */ NULL, (const char**) dirs, /* ret_file= */ NULL, &p));
        ASSERT_TRUE(path_equal(name, p));
        p = mfree(p);

        ASSERT_OK(search_and_fopen(bn, "re", "/", (const char**) dirs, &f, &p));
        ASSERT_STREQ(bn, path_startswith(p, "/tmp/"));
        f = safe_fclose(f);
        p = mfree(p);

        ASSERT_OK(search_and_fopen(bn, /* mode= */ NULL, "/", (const char**) dirs, /* ret_file= */ NULL, &p));
        ASSERT_STREQ(bn, path_startswith(p, "/tmp/"));
        p = mfree(p);

        ASSERT_ERROR(search_and_fopen("/a/file/which/does/not/exist/i/guess", "re", /* root= */ NULL, (const char**) dirs, &f, &p), ENOENT);
        ASSERT_ERROR(search_and_fopen("/a/file/which/does/not/exist/i/guess", /* mode= */ NULL, /* root= */ NULL, (const char**) dirs, /* ret_file= */ NULL, &p), ENOENT);
        ASSERT_ERROR(search_and_fopen("afilewhichdoesnotexistiguess", "re", /* root= */ NULL, (const char**) dirs, &f, &p), ENOENT);
        ASSERT_ERROR(search_and_fopen("afilewhichdoesnotexistiguess", /* mode= */ NULL, /* root= */ NULL, (const char**) dirs, /* ret_file= */ NULL, &p), ENOENT);

        ASSERT_OK_ERRNO(unlink(name));

        ASSERT_ERROR(search_and_fopen(bn, "re", /* root= */ NULL, (const char**) dirs, &f, &p), ENOENT);
        ASSERT_ERROR(search_and_fopen(bn, /* mode= */ NULL, /* root= */ NULL, (const char**) dirs, /* ret_file= */ NULL, &p), ENOENT);
}

TEST(search_and_fopen_nulstr) {
        static const char dirs[] =
                "/tmp/foo/bar\0"
                "/tmp\0";

        _cleanup_(unlink_tempfilep) char name[] = "/tmp/test-search_and_fopen.XXXXXX";
        _cleanup_fclose_ FILE *f = NULL;
        _cleanup_free_ char *p = NULL, *bn = NULL;
        _cleanup_close_ int fd = -EBADF;

        ASSERT_OK(fd = mkostemp_safe(name));
        fd = safe_close(fd);

        ASSERT_OK(path_extract_filename(name, &bn));
        ASSERT_OK(search_and_fopen_nulstr(bn, "re", /* root= */ NULL, dirs, &f, &p));
        ASSERT_STREQ(bn, path_startswith(p, "/tmp/"));
        f = safe_fclose(f);
        p = mfree(p);

        ASSERT_OK(search_and_fopen_nulstr(name, "re", /* root= */ NULL, dirs, &f, &p));
        ASSERT_TRUE(path_equal(name, p));
        f = safe_fclose(f);
        p = mfree(p);

        ASSERT_ERROR(search_and_fopen_nulstr("/a/file/which/does/not/exist/i/guess", "re", /* root= */ NULL, dirs, &f, &p), ENOENT);
        ASSERT_ERROR(search_and_fopen_nulstr("afilewhichdoesnotexistiguess", "re", /* root= */ NULL, dirs, &f, &p), ENOENT);

        ASSERT_OK_ERRNO(unlink(name));

        ASSERT_ERROR(search_and_fopen_nulstr(bn, "re", /* root= */ NULL, dirs, &f, &p), ENOENT);
}

static const char chars[] =
        "Aąę„”\n루\377";

DISABLE_WARNING_TYPE_LIMITS;

TEST(safe_fgetc) {
        _cleanup_fclose_ FILE *f = NULL;
        char c;

        ASSERT_NOT_NULL(f = fmemopen_unlocked((void*) chars, sizeof(chars), "r"));

        for (size_t i = 0; i < sizeof(chars); i++) {
                ASSERT_OK_POSITIVE(safe_fgetc(f, &c));
                ASSERT_EQ(c, chars[i]);

                if (ungetc(c, f) == EOF) {
                        /* EOF is -1, and hence we can't push value 255 in this way – if char is signed */
                        ASSERT_EQ(c, (char) EOF);
                        ASSERT_EQ(CHAR_MIN, -128); /* verify that char is signed on this platform */
                } else {
                        ASSERT_OK_POSITIVE(safe_fgetc(f, &c));
                        ASSERT_EQ(c, chars[i]);
                }

                /* But it works when we push it properly cast */
                ASSERT_TRUE(ungetc((unsigned char) c, f) != EOF);
                ASSERT_OK_POSITIVE(safe_fgetc(f, &c));
                ASSERT_EQ(c, chars[i]);
        }

        ASSERT_OK_ZERO(safe_fgetc(f, &c));
}

REENABLE_WARNING;

static const char buffer[] =
        "Some test data\n"
        "루Non-ascii chars: ąę„”\n"
        "terminators\r\n"
        "and even more\n\r"
        "now the same with a NUL\n\0"
        "and more\r\0"
        "and even more\r\n\0"
        "and yet even more\n\r\0"
        "With newlines, and a NUL byte\0"
        "\n"
        "an empty line\n"
        "an ignored line\n"
        "and a very long line that is supposed to be truncated, because it is so long\n";

static void test_read_line_one_file(FILE *f) {
        _cleanup_free_ char *line = NULL;

        ASSERT_OK_EQ(read_line(f, SIZE_MAX, &line), 15);
        ASSERT_STREQ(line, "Some test data");
        line = mfree(line);

        ASSERT_OK_POSITIVE(read_line(f, SIZE_MAX, &line));
        ASSERT_STREQ(line, "루Non-ascii chars: ąę„”");
        line = mfree(line);

        ASSERT_OK_EQ(read_line(f, SIZE_MAX, &line), 13);
        ASSERT_STREQ(line, "terminators");
        line = mfree(line);

        ASSERT_OK_EQ(read_line(f, SIZE_MAX, &line), 15);
        ASSERT_STREQ(line, "and even more");
        line = mfree(line);

        ASSERT_OK_EQ(read_line(f, SIZE_MAX, &line), 25);
        ASSERT_STREQ(line, "now the same with a NUL");
        line = mfree(line);

        ASSERT_OK_EQ(read_line(f, SIZE_MAX, &line), 10);
        ASSERT_STREQ(line, "and more");
        line = mfree(line);

        ASSERT_OK_EQ(read_line(f, SIZE_MAX, &line), 16);
        ASSERT_STREQ(line, "and even more");
        line = mfree(line);

        ASSERT_OK_EQ(read_line(f, SIZE_MAX, &line), 20);
        ASSERT_STREQ(line, "and yet even more");
        line = mfree(line);

        ASSERT_OK_EQ(read_line(f, 1024, &line), 30);
        ASSERT_STREQ(line, "With newlines, and a NUL byte");
        line = mfree(line);

        ASSERT_OK_EQ(read_line(f, 1024, &line), 1);
        ASSERT_STREQ(line, "");
        line = mfree(line);

        ASSERT_OK_EQ(read_line(f, 1024, &line), 14);
        ASSERT_STREQ(line, "an empty line");
        line = mfree(line);

        ASSERT_OK_EQ(read_line(f, SIZE_MAX, /* ret= */ NULL), 16);

        ASSERT_ERROR(read_line(f, 16, &line), ENOBUFS);
        line = mfree(line);

        /* read_line() stopped when it hit the limit, that means when we continue reading we'll read at the first
         * character after the previous limit. Let's make use of that to continue our test. */
        ASSERT_OK_EQ(read_line(f, 1024, &line), 62);
        ASSERT_STREQ(line, "line that is supposed to be truncated, because it is so long");
        line = mfree(line);

        ASSERT_OK_EQ(read_line(f, 1024, &line), 0);
        ASSERT_STREQ(line, "");
}

TEST(read_line_one_file_1) {
        _cleanup_fclose_ FILE *f = NULL;

        ASSERT_NOT_NULL(f = fmemopen_unlocked((void*) buffer, sizeof(buffer), "r"));
        test_read_line_one_file(f);
}

TEST(reaad_line_one_file_2) {
        _cleanup_(unlink_tempfilep) char name[] = "/tmp/test-fileio.XXXXXX";
        int fd;
        _cleanup_fclose_ FILE *f = NULL;

        ASSERT_OK(fd = mkostemp_safe(name));
        ASSERT_OK_EQ_ERRNO(write(fd, buffer, sizeof(buffer)), (ssize_t) sizeof(buffer));

        ASSERT_OK_ERRNO(lseek(fd, 0, SEEK_SET));
        ASSERT_NOT_NULL(f = fdopen(fd, "r"));

        test_read_line_one_file(f);
}

TEST(read_line_one_file_3) {
        _cleanup_fclose_ FILE *f = NULL;
        _cleanup_free_ char *line = NULL;
        int r;

        f = fopen("/proc/uptime", "re");
        if (!f && IN_SET(errno, ENOENT, EPERM))
                return;
        ASSERT_NOT_NULL(f);

        ASSERT_OK(r = read_line(f, LINE_MAX, &line));
        if (r == 0) {
                ASSERT_NOT_NULL(line);
                ASSERT_STREQ(line, "");
        } else
                ASSERT_EQ((size_t) r, strlen(line) + 1);

        ASSERT_OK_EQ(read_line(f, LINE_MAX, /* ret= */ NULL), 0);
}

TEST(read_line_one_file_4) {
        static const struct {
                size_t length;
                const char *string;
        } eof_endings[] = {
                /* Each of these will be followed by EOF and should generate the one same single string */
                { 3, "foo" },
                { 4, "foo\n" },
                { 4, "foo\r" },
                { 4, "foo\0" },
                { 5, "foo\n\0" },
                { 5, "foo\r\0" },
                { 5, "foo\r\n" },
                { 5, "foo\n\r" },
                { 6, "foo\r\n\0" },
                { 6, "foo\n\r\0" },
        };

        FOREACH_ELEMENT(ending, eof_endings) {
                _cleanup_fclose_ FILE *f = NULL;
                _cleanup_free_ char *s = NULL;

                ASSERT_NOT_NULL(f = fmemopen_unlocked((void*) ending->string, ending->length, "r"));

                ASSERT_OK_EQ(read_line(f, SIZE_MAX, &s), (ssize_t) ending->length);
                ASSERT_STREQ(s, "foo");

                ASSERT_OK_EQ(read_line(f, SIZE_MAX, /* ret= */ NULL), 0); /* Ensure we hit EOF */
        }
}

TEST(read_nul_string) {
        static const char test[] = "string nr. 1\0"
                "string nr. 2\n\0"
                "\377empty string follows\0"
                "\0"
                "final string\n is empty\0"
                "\0";

        _cleanup_fclose_ FILE *f = NULL;
        _cleanup_free_ char *s = NULL;

        ASSERT_NOT_NULL(f = fmemopen_unlocked((void*) test, sizeof(test)-1, "r"));

        ASSERT_OK_EQ(read_nul_string(f, LONG_LINE_MAX, &s), 13);
        ASSERT_STREQ(s, "string nr. 1");
        s = mfree(s);

        ASSERT_OK_EQ(read_nul_string(f, LONG_LINE_MAX, &s), 14);
        ASSERT_STREQ(s, "string nr. 2\n");
        s = mfree(s);

        ASSERT_OK_EQ(read_nul_string(f, LONG_LINE_MAX, &s), 22);
        ASSERT_STREQ(s, "\377empty string follows");
        s = mfree(s);

        ASSERT_OK_EQ(read_nul_string(f, LONG_LINE_MAX, &s), 1);
        ASSERT_STREQ(s, "");
        s = mfree(s);

        ASSERT_OK_EQ(read_nul_string(f, LONG_LINE_MAX, &s), 23);
        ASSERT_STREQ(s, "final string\n is empty");
        s = mfree(s);

        ASSERT_OK_EQ(read_nul_string(f, LONG_LINE_MAX, &s), 1);
        ASSERT_STREQ(s, "");
        s = mfree(s);

        ASSERT_OK_EQ(read_nul_string(f, LONG_LINE_MAX, &s), 0);
        ASSERT_STREQ(s, "");
}

TEST(read_full_file_socket) {
        _cleanup_(rm_rf_physical_and_freep) char *z = NULL;
        _cleanup_close_ int listener = -EBADF;
        _cleanup_free_ char *data = NULL, *clientname = NULL;
        union sockaddr_union sa;
        const char *j, *jj;
        size_t size;
        int r;

        ASSERT_OK(listener = socket(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, 0));

        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &z));
        ASSERT_NOT_NULL(j = strjoina(z, "/socket"));

        ASSERT_OK(sockaddr_un_set_path(&sa.un, j));

        ASSERT_OK_ERRNO(bind(listener, &sa.sa, sockaddr_un_len(&sa.un)));
        ASSERT_OK_ERRNO(listen(listener, 1));

        /* Make sure the socket doesn't fit into a struct sockaddr_un, but we can still access it */
        ASSERT_NOT_NULL(jj = strjoina(z, "/a_very_long_patha_very_long_patha_very_long_patha_very_long_patha_very_long_patha_very_long_patha_very_long_patha_very_long_path"));
        ASSERT_GT(strlen(jj), sizeof_field(struct sockaddr_un, sun_path));
        ASSERT_OK_ERRNO(rename(j, jj));

        /* Bind the *client* socket to some randomized name, to verify that this works correctly. */
        ASSERT_OK(asprintf(&clientname, "@%" PRIx64 "/test-bindname", random_u64()));

        _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;
        r = ASSERT_OK(pidref_safe_fork("(server)", FORK_DEATHSIG_SIGTERM|FORK_LOG, &pidref));
        if (r == 0) {
                union sockaddr_union peer = {};
                socklen_t peerlen = sizeof(peer);
                _cleanup_close_ int rfd = -EBADF;
                /* child */

                ASSERT_OK(rfd = accept4(listener, NULL, NULL, SOCK_CLOEXEC));

                ASSERT_OK_ERRNO(getpeername(rfd, &peer.sa, &peerlen));

                ASSERT_EQ(peer.un.sun_family, AF_UNIX);
                ASSERT_GT(peerlen, offsetof(struct sockaddr_un, sun_path));
                ASSERT_EQ(peer.un.sun_path[0], 0);
                ASSERT_STREQ(peer.un.sun_path + 1, clientname + 1);

#define TEST_STR "This is a test\nreally."

                ASSERT_OK_EQ_ERRNO(write(rfd, TEST_STR, strlen(TEST_STR)), (ssize_t) strlen(TEST_STR));
                _exit(EXIT_SUCCESS);
        }

        ASSERT_ERROR(read_full_file_full(AT_FDCWD, jj, UINT64_MAX, SIZE_MAX, /* flags= */ 0, /* bind_name= */ NULL, &data, &size), ENXIO);
        ASSERT_OK(read_full_file_full(AT_FDCWD, jj, UINT64_MAX, SIZE_MAX, READ_FULL_FILE_CONNECT_SOCKET, clientname, &data, &size));
        ASSERT_EQ(size, strlen(TEST_STR));
        ASSERT_STREQ(data, TEST_STR);

        ASSERT_OK(pidref_wait_for_terminate_and_check("(server)", &pidref, WAIT_LOG));
#undef TEST_STR
}

TEST(read_full_file_seqpacket) {
        _cleanup_(rm_rf_physical_and_freep) char *z = NULL;
        _cleanup_close_ int listener = -EBADF;
        union sockaddr_union sa;
        _cleanup_free_ uint8_t *large = NULL;
        size_t large_size = 100000;
        uint64_t id;
        const char *j;
        int r;

        /* A SOCK_SEQPACKET message must fit in the server's SO_SNDBUF, or send() fails with EMSGSIZE */
        ASSERT_NOT_NULL(large = malloc(large_size));
        random_bytes(large, large_size);

        static const char text[] = "This is a test\nreally.";
        const struct {
                const void *data;
                size_t size;
                bool hang_up;
        } replies[] = {
                { text,  strlen(text)  },
                { "",    0             },
                { .hang_up = true      },
                { large, large_size    },
        };

        ASSERT_OK(listener = socket(AF_UNIX, SOCK_SEQPACKET|SOCK_CLOEXEC, 0));

        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &z));
        ASSERT_NOT_NULL(j = strjoina(z, "/socket"));

        ASSERT_OK(sockaddr_un_set_path(&sa.un, j));

        ASSERT_OK_ERRNO(bind(listener, &sa.sa, sockaddr_un_len(&sa.un)));
        ASSERT_OK_ERRNO(listen(listener, 1));

        id = random_u64();

        _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;
        r = ASSERT_OK(pidref_safe_fork("(server)", FORK_DEATHSIG_SIGTERM|FORK_LOG, &pidref));
        if (r == 0) {
                FOREACH_ELEMENT(reply, replies) {
                        union sockaddr_union peer = {};
                        socklen_t peerlen = sizeof(peer);
                        _cleanup_close_ int rfd = -EBADF;
                        _cleanup_free_ char *clientname = NULL;

                        ASSERT_OK(rfd = accept4(listener, NULL, NULL, SOCK_CLOEXEC));

                        ASSERT_OK_ERRNO(getpeername(rfd, &peer.sa, &peerlen));
                        ASSERT_OK(asprintf(&clientname, "%" PRIx64 "/test-bindname/%zu", id, (size_t) (reply - replies)));
                        ASSERT_EQ(peer.un.sun_family, AF_UNIX);
                        ASSERT_EQ(peer.un.sun_path[0], 0);
                        ASSERT_STREQ(peer.un.sun_path + 1, clientname);

                        if (reply->hang_up)
                                continue;

                        ASSERT_OK_EQ_ERRNO(send(rfd, reply->data, reply->size, MSG_NOSIGNAL), (ssize_t) reply->size);
                        (void) send(rfd, "trailing", STRLEN("trailing"), MSG_NOSIGNAL);
                }

                _exit(EXIT_SUCCESS);
        }

        FOREACH_ELEMENT(reply, replies) {
                _cleanup_free_ char *data = NULL, *clientname = NULL;
                size_t size;

                ASSERT_OK(asprintf(&clientname, "@%" PRIx64 "/test-bindname/%zu", id, (size_t) (reply - replies)));

                r = read_full_file_full(AT_FDCWD, j, UINT64_MAX, SIZE_MAX, READ_FULL_FILE_CONNECT_SOCKET, clientname, &data, &size);
                if (reply->hang_up) {
                        ASSERT_ERROR(r, ENOENT);
                        continue;
                }

                ASSERT_OK(r);
                ASSERT_MEMEQ_NN(data, size, reply->data, reply->size);
                ASSERT_EQ(data[size], 0);
        }

        ASSERT_OK(pidref_wait_for_terminate_and_check("(server)", &pidref, WAIT_LOG));
}

TEST(read_full_file_full) {
        _cleanup_fclose_ FILE *f = NULL;
        _cleanup_(unlink_and_freep) char *fn = NULL;
        _cleanup_free_ char *rbuf = NULL;
        size_t rbuf_size;
        uint8_t buf[4711];

        random_bytes(buf, sizeof(buf));

        ASSERT_OK(tempfn_random_child(NULL, /* extra= */ NULL, &fn));
        ASSERT_NOT_NULL(f = fopen(fn, "we"));
        ASSERT_EQ(fwrite(buf, 1, sizeof(buf), f), sizeof(buf));
        ASSERT_OK(fflush_and_check(f));

        ASSERT_OK(read_full_file_full(AT_FDCWD, fn, UINT64_MAX, SIZE_MAX, /* flags= */ 0, /* bind_name= */ NULL, &rbuf, &rbuf_size));
        ASSERT_MEMEQ_NN(buf, sizeof(buf), rbuf, rbuf_size);
        rbuf = mfree(rbuf);

        ASSERT_OK(read_full_file_full(AT_FDCWD, fn, UINT64_MAX, 128, /* flags= */ 0, /* bind_name= */ NULL, &rbuf, &rbuf_size));
        ASSERT_EQ(rbuf_size, 128U);
        ASSERT_MEMEQ(buf, rbuf, rbuf_size);
        rbuf = mfree(rbuf);

        ASSERT_ERROR(read_full_file_full(AT_FDCWD, fn, UINT64_MAX, 128, READ_FULL_FILE_FAIL_WHEN_LARGER, /* bind_name= */ NULL, &rbuf, &rbuf_size), E2BIG);
        ASSERT_ERROR(read_full_file_full(AT_FDCWD, fn, UINT64_MAX, sizeof(buf)-1, READ_FULL_FILE_FAIL_WHEN_LARGER, /* bind_name= */ NULL, &rbuf, &rbuf_size), E2BIG);
        ASSERT_OK(read_full_file_full(AT_FDCWD, fn, UINT64_MAX, sizeof(buf), READ_FULL_FILE_FAIL_WHEN_LARGER, /* bind_name= */ NULL, &rbuf, &rbuf_size));
        ASSERT_MEMEQ_NN(buf, sizeof(buf), rbuf, rbuf_size);
        rbuf = mfree(rbuf);

        ASSERT_ERROR(read_full_file_full(AT_FDCWD, fn, 47, 128, READ_FULL_FILE_FAIL_WHEN_LARGER, /* bind_name= */ NULL, &rbuf, &rbuf_size), E2BIG);
        ASSERT_ERROR(read_full_file_full(AT_FDCWD, fn, 47, sizeof(buf)-47-1, READ_FULL_FILE_FAIL_WHEN_LARGER, /* bind_name= */ NULL, &rbuf, &rbuf_size), E2BIG);
        ASSERT_OK(read_full_file_full(AT_FDCWD, fn, 47, sizeof(buf)-47, READ_FULL_FILE_FAIL_WHEN_LARGER, /* bind_name= */ NULL, &rbuf, &rbuf_size));
        ASSERT_MEMEQ_NN(buf+47, sizeof(buf)-47, rbuf, rbuf_size);
        rbuf = mfree(rbuf);

        ASSERT_OK(read_full_file_full(AT_FDCWD, fn, UINT64_MAX, sizeof(buf)+1, READ_FULL_FILE_FAIL_WHEN_LARGER, /* bind_name= */ NULL, &rbuf, &rbuf_size));
        ASSERT_MEMEQ_NN(buf, sizeof(buf), rbuf, rbuf_size);
        rbuf = mfree(rbuf);

        ASSERT_OK(read_full_file_full(AT_FDCWD, fn, 1234, SIZE_MAX, /* flags= */ 0, /* bind_name= */ NULL, &rbuf, &rbuf_size));
        ASSERT_MEMEQ_NN(buf + 1234, sizeof(buf) - 1234, rbuf, rbuf_size);
        rbuf = mfree(rbuf);

        ASSERT_OK(read_full_file_full(AT_FDCWD, fn, 2345, 777, /* flags= */ 0, /* bind_name= */ NULL, &rbuf, &rbuf_size));
        ASSERT_EQ(rbuf_size, 777U);
        ASSERT_MEMEQ(buf + 2345, rbuf, rbuf_size);
        rbuf = mfree(rbuf);

        ASSERT_OK(read_full_file_full(AT_FDCWD, fn, 4700, 20, /* flags= */ 0, /* bind_name= */ NULL, &rbuf, &rbuf_size));
        ASSERT_MEMEQ_NN(buf + 4700, 11U, rbuf, rbuf_size);
        rbuf = mfree(rbuf);

        ASSERT_OK(read_full_file_full(AT_FDCWD, fn, 10000, 99, /* flags= */ 0, /* bind_name= */ NULL, &rbuf, &rbuf_size));
        ASSERT_EQ(rbuf_size, 0U);
        rbuf = mfree(rbuf);

        /* A NULL filename reads the file the fd refers to */
        _cleanup_close_ int fd = -EBADF;
        ASSERT_OK(fd = xopenat(AT_FDCWD, fn, O_RDONLY));
        ASSERT_OK(read_full_file_at(fd, /* filename= */ NULL, &rbuf, &rbuf_size));
        ASSERT_MEMEQ_NN(buf, sizeof(buf), rbuf, rbuf_size);
}

TEST(xfopenat_empty_path) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_close_ int tfd = -EBADF, fd = -EBADF;
        _cleanup_fclose_ FILE *f = NULL;
        _cleanup_free_ char *line = NULL;

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_OK(write_string_file_at(tfd, "file", "hello", WRITE_STRING_FILE_CREATE));
        ASSERT_OK(fd = xopenat(tfd, "file", O_RDONLY));

        /* A NULL or empty path reopens the fd for reading... */
        ASSERT_OK(xfopenat(fd, /* path= */ NULL, "re", /* open_flags= */ 0, &f));
        ASSERT_OK(read_line(f, SIZE_MAX, &line));
        ASSERT_STREQ(line, "hello");
        f = safe_fclose(f);
        ASSERT_OK(xfopenat(fd, "", "re", /* open_flags= */ 0, &f));
        f = safe_fclose(f);

        /* ...but creating something needs a name */
        ASSERT_ERROR(xfopenat(tfd, "", "we", /* open_flags= */ 0, &f), ENOENT);
        ASSERT_ERROR(xfopenat(tfd, /* path= */ NULL, "ae", /* open_flags= */ 0, &f), ENOENT);

        /* AT_FDCWD has no fd to reopen, "" fails like with fopen() */
        ASSERT_ERROR(xfopenat(AT_FDCWD, "", "re", /* open_flags= */ 0, &f), ENOENT);
        ASSERT_ERROR(xfopenat(AT_FDCWD, /* path= */ NULL, "re", /* open_flags= */ 0, &f), EBADF);
        ASSERT_ERROR(fopen_unlocked("", "re", &f), ENOENT);
        ASSERT_ERROR(read_one_line_file("", &line), ENOENT);
}

static void test_read_virtual_file_one(size_t max_size) {
        int r;

        log_debug("/* %s (max_size=%zu) */", __func__, max_size);

        FOREACH_STRING(filename,
                       "/proc/1/cmdline",
                       "/etc/nsswitch.conf",
                       "/sys/kernel/uevent_seqnum",
                       "/proc/kcore",
                       "/proc/kallsyms",
                       "/proc/self/exe",
                       "/proc/self/pagemap") {

                _cleanup_free_ char *buf = NULL;
                size_t size = 0;

                r = read_virtual_file(filename, max_size, &buf, &size);
                if (!ERRNO_IS_NEG_PRIVILEGE(r) && /* /proc/kcore is not accessible to unpriv */
                    !IN_SET(r,
                            -ENOENT,   /* Some of the files might be absent */
                            -EINVAL,   /* too small reads from /proc/self/pagemap trigger EINVAL */
                            -EFBIG,    /* /proc/kcore and /proc/self/pagemap should be too large */
                            -EBADF)) { /* /proc/kcore is masked when we are running in docker. */
                        ASSERT_OK(r);
                        log_debug("read_virtual_file(\"%s\", %zu): %s (%zu bytes)", filename, max_size, r ? "non-truncated" : "truncated", size);
                }
        }
}

TEST(read_virtual_file) {
        test_read_virtual_file_one(/* max_size= */ 0);
        test_read_virtual_file_one(1);
        test_read_virtual_file_one(2);
        test_read_virtual_file_one(20);
        test_read_virtual_file_one(4096);
        test_read_virtual_file_one(4097);
        test_read_virtual_file_one(SIZE_MAX);
}

TEST(fdopen_independent) {
#define TEST_TEXT "this is some random test text we are going to write to a memfd"
        _cleanup_close_ int fd = -EBADF;
        _cleanup_fclose_ FILE *f = NULL;
        char buf[STRLEN(TEST_TEXT) + 1];
        int r;

        fd = memfd_new("fdopen_independent");
        if (ERRNO_IS_NEG_NOT_SUPPORTED(fd))
                return;
        ASSERT_OK(fd);

        ASSERT_OK_EQ_ERRNO(write(fd, TEST_TEXT, strlen(TEST_TEXT)), (ssize_t) strlen(TEST_TEXT));
        /* we'll leave the read offset at the end of the memfd, the fdopen_independent() descriptors should
         * start at the beginning anyway */

        ASSERT_OK(fdopen_independent(fd, "re", &f));
        zero(buf);
        ASSERT_EQ(fread(buf, 1, sizeof(buf), f), strlen(TEST_TEXT));
        ASSERT_STREQ(buf, TEST_TEXT);
        ASSERT_OK_ERRNO(r = fcntl(fileno(f), F_GETFL));
        ASSERT_EQ((r & O_ACCMODE_STRICT), O_RDONLY);
        ASSERT_OK_ERRNO(r = fcntl(fileno(f), F_GETFD));
        ASSERT_TRUE(FLAGS_SET(r, FD_CLOEXEC));
        f = safe_fclose(f);

        ASSERT_OK(fdopen_independent(fd, "r", &f));
        zero(buf);
        ASSERT_EQ(fread(buf, 1, sizeof(buf), f), strlen(TEST_TEXT));
        ASSERT_STREQ(buf, TEST_TEXT);
        ASSERT_OK_ERRNO(r = fcntl(fileno(f), F_GETFL));
        ASSERT_EQ((r & O_ACCMODE_STRICT), O_RDONLY);
        ASSERT_OK_ERRNO(r = fcntl(fileno(f), F_GETFD));
        ASSERT_TRUE(FLAGS_SET(r, FD_CLOEXEC));
        f = safe_fclose(f);

        ASSERT_OK(fdopen_independent(fd, "r+e", &f));
        zero(buf);
        ASSERT_EQ(fread(buf, 1, sizeof(buf), f), strlen(TEST_TEXT));
        ASSERT_STREQ(buf, TEST_TEXT);
        ASSERT_OK_ERRNO(r = fcntl(fileno(f), F_GETFL));
        ASSERT_EQ((r & O_ACCMODE_STRICT), O_RDWR);
        ASSERT_OK_ERRNO(r = fcntl(fileno(f), F_GETFD));
        ASSERT_TRUE(FLAGS_SET(r, FD_CLOEXEC));
        f = safe_fclose(f);
}

TEST(write_data_file_atomic_at) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        int r;

        ASSERT_OK(mkdtemp_malloc("/tmp/test-wdfaa-XXXXXX", &t));
        ASSERT_TRUE(path_is_absolute(t));

        const char *abs_wdfa = strjoina(t, "/wdfa");
        const char *rel_wdfa = abs_wdfa + 1; /* path relative to / */
        const char *abs_zzz = strjoina(t, "/zzz");
        const char *abs_zzz_wdfa = strjoina(t, "/zzz/wdfa");
        const char *rel_zzz_wdfa = abs_zzz_wdfa + 1;

        struct iovec a = IOVEC_MAKE_STRING("hallo");
        ASSERT_OK(write_data_file_atomic_at(AT_FDCWD, abs_wdfa, &a, /* flags= */ 0));

        _cleanup_(iovec_done) struct iovec ra = {};
        ASSERT_OK(read_full_file(abs_wdfa, (char**) &ra.iov_base, &ra.iov_len));
        ASSERT_IOVEC_EQ(&a, &ra);
        ASSERT_OK_ERRNO(unlink(abs_wdfa));

        ASSERT_OK(write_data_file_atomic_at(XAT_FDROOT, rel_wdfa, &a, /* flags= */ 0));
        iovec_done(&ra);
        ASSERT_OK(read_full_file(abs_wdfa, (char**) &ra.iov_base, &ra.iov_len));
        ASSERT_IOVEC_EQ(&a, &ra);
        ASSERT_OK_ERRNO(unlink(abs_wdfa));

        ASSERT_ERROR(write_data_file_atomic_at(AT_FDCWD, /* path= */ NULL, &a, /* flags= */ 0), EINVAL);
        ASSERT_ERROR(write_data_file_atomic_at(AT_FDCWD, "", &a, /* flags= */ 0), EINVAL);
        ASSERT_ERROR(write_data_file_atomic_at(AT_FDCWD, "/", &a, /* flags= */ 0), EISDIR);
        ASSERT_ERROR(write_data_file_atomic_at(AT_FDCWD, ".", &a, /* flags= */ 0), EISDIR);
        ASSERT_ERROR(write_data_file_atomic_at(AT_FDCWD, strjoina(t, "/"), &a, /* flags= */ 0), EISDIR);

        _cleanup_free_ char *cwd = NULL;
        ASSERT_OK(safe_getcwd(&cwd));
        ASSERT_OK_ERRNO(chdir(t));

        ASSERT_OK(write_data_file_atomic_at(AT_FDCWD, "wdfa", &a, /* flags= */ 0));
        iovec_done(&ra);
        ASSERT_OK(read_full_file(abs_wdfa, (char**) &ra.iov_base, &ra.iov_len));
        ASSERT_IOVEC_EQ(&a, &ra);
        ASSERT_OK_ERRNO(unlink(abs_wdfa));

        ASSERT_OK(write_data_file_atomic_at(XAT_FDROOT, rel_wdfa, &a, /* flags= */ 0));
        iovec_done(&ra);
        ASSERT_OK(read_full_file(abs_wdfa, (char**) &ra.iov_base, &ra.iov_len));
        ASSERT_IOVEC_EQ(&a, &ra);
        ASSERT_OK_ERRNO(unlink(abs_wdfa));

        ASSERT_OK_ERRNO(chdir(cwd));

        ASSERT_ERROR(write_data_file_atomic_at(XAT_FDROOT, rel_zzz_wdfa, &a, /* flags= */ 0), ENOENT);
        ASSERT_OK(write_data_file_atomic_at(XAT_FDROOT, rel_zzz_wdfa, &a, WRITE_DATA_FILE_MKDIR_0755));
        iovec_done(&ra);
        ASSERT_OK(read_full_file(abs_zzz_wdfa, (char**) &ra.iov_base, &ra.iov_len));
        ASSERT_IOVEC_EQ(&a, &ra);
        ASSERT_OK_ERRNO(unlink(abs_zzz_wdfa));

        r = write_data_file_atomic_at(AT_FDCWD, abs_zzz, &a, /* flags= */ 0);
        /* In Gitlab CI this fails with EISDIR */
        ASSERT_TRUE(IN_SET(r, -EEXIST, -EISDIR));

        ASSERT_OK_ERRNO(rmdir(abs_zzz));
}

TEST(read_one_line_file_at_xat_fdroot) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_free_ char *fn = NULL, *buf = NULL;

        ASSERT_OK(mkdtemp_malloc("/tmp/test-r1lf-xatfd-XXXXXX", &t));
        ASSERT_TRUE(path_is_absolute(t));

        ASSERT_NOT_NULL(fn = path_join(t, "hello"));
        ASSERT_OK(write_string_file(fn, "first line\nsecond line", WRITE_STRING_FILE_CREATE));

        /* XAT_FDROOT is supposed to root the path at the host's "/"; the implementation prepends a "/" so
         * we pass the path without leading slash. */
        ASSERT_OK_EQ(read_one_line_file_at(XAT_FDROOT, fn + 1, &buf), (int) STRLEN("first line\n"));
        ASSERT_STREQ(buf, "first line");
        buf = mfree(buf);

        /* Sanity check: AT_FDCWD with the absolute path gives the same result. */
        ASSERT_OK_EQ(read_one_line_file_at(AT_FDCWD, fn, &buf), (int) STRLEN("first line\n"));
        ASSERT_STREQ(buf, "first line");
        buf = mfree(buf);

        /* /proc/version should always be readable via XAT_FDROOT (some build envs may restrict it; tolerate
         * that). */
        int r = read_one_line_file_at(XAT_FDROOT, "proc/version", &buf);
        if (!ERRNO_IS_NEG_PRIVILEGE(r)) {
                ASSERT_OK(r);
                ASSERT_FALSE(isempty(buf));
                buf = mfree(buf);
        }

        /* Non-existent path through XAT_FDROOT should yield -ENOENT. */
        ASSERT_ERROR(read_one_line_file_at(XAT_FDROOT, "tmp/this/path/really/should/not/exist", &buf), ENOENT);

        /* Now create a Unix socket in the same temp dir, and verify that read_one_line_file_at() returns
         * -ENXIO when pointed at it via XAT_FDROOT — read_one_line_file_at() does not enable the socket
         * fallback. */
        _cleanup_free_ char *sockpath = NULL;
        ASSERT_NOT_NULL(sockpath = path_join(t, "socket"));

        _cleanup_close_ int listener = -EBADF;
        ASSERT_OK(listener = socket(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, /* protocol= */ 0));

        union sockaddr_union sa;
        ASSERT_OK(sockaddr_un_set_path(&sa.un, sockpath));
        ASSERT_OK_ERRNO(bind(listener, &sa.sa, sockaddr_un_len(&sa.un)));
        ASSERT_OK_ERRNO(listen(listener, 1));

        ASSERT_ERROR(read_one_line_file_at(XAT_FDROOT, sockpath + 1, &buf), ENXIO);

        /* But read_full_file_full() with READ_FULL_FILE_CONNECT_SOCKET *does* enable the socket fallback,
         * which routes through xfopenat_unix_socket() and connect_unix_path() — both now teach the
         * XAT_FDROOT codepath. Use that to exercise the socket open via XAT_FDROOT. */
        static const char test_sock_str[] = "hello via xat_fdroot socket\n";

        _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;
        int pr = ASSERT_OK(pidref_safe_fork("(server)", FORK_DEATHSIG_SIGTERM|FORK_LOG, &pidref));
        if (pr == 0) {
                _cleanup_close_ int rfd = -EBADF;
                ASSERT_OK(rfd = accept4(listener, /* addr= */ NULL, /* addrlen= */ NULL, SOCK_CLOEXEC));
                ASSERT_OK_EQ_ERRNO(write(rfd, test_sock_str, sizeof(test_sock_str) - 1),
                                   (ssize_t) sizeof(test_sock_str) - 1);
                _exit(EXIT_SUCCESS);
        }

        _cleanup_free_ char *data = NULL;
        size_t size;
        ASSERT_OK(read_full_file_full(XAT_FDROOT, sockpath + 1,
                                      /* offset= */ UINT64_MAX, /* size= */ SIZE_MAX,
                                      READ_FULL_FILE_CONNECT_SOCKET, /* bind_name= */ NULL,
                                      &data, &size));
        ASSERT_EQ(size, sizeof(test_sock_str) - 1);
        ASSERT_STREQ(data, test_sock_str);

        ASSERT_OK(pidref_wait_for_terminate_and_check("(server)", &pidref, WAIT_LOG));
}

TEST(read_boolean_file) {
        _cleanup_(unlink_tempfilep) char fn[] = "/tmp/test-read-boolean-file-XXXXXX";
        _cleanup_close_ int fd = -EBADF, dfd = -EBADF;
        const char *rel;

        ASSERT_OK(fd = mkostemp_safe(fn));

        ASSERT_OK(write_string_file(fn, "yes", WRITE_STRING_FILE_TRUNCATE));
        ASSERT_OK_EQ(read_boolean_file(fn), true);
        ASSERT_OK_EQ(read_boolean_file_at(AT_FDCWD, fn), true);

        ASSERT_OK(write_string_file(fn, "0", WRITE_STRING_FILE_TRUNCATE));
        ASSERT_OK_EQ(read_boolean_file(fn), false);
        ASSERT_OK_EQ(read_boolean_file_at(AT_FDCWD, fn), false);

        ASSERT_OK(write_string_file(fn, "true\nignored\n", WRITE_STRING_FILE_TRUNCATE));
        ASSERT_OK_EQ(read_boolean_file(fn), true);

        ASSERT_OK(write_string_file(fn, "garbage", WRITE_STRING_FILE_TRUNCATE));
        ASSERT_ERROR(read_boolean_file(fn), EINVAL);

        ASSERT_ERROR(read_boolean_file("/tmp/this-file-better-not-exist-XXX"), ENOENT);

        /* Now test XAT_FDROOT: filename is relative, looked up against "/" */
        ASSERT_TRUE(path_startswith(fn, "/"));
        rel = fn + 1;

        ASSERT_OK(write_string_file(fn, "on", WRITE_STRING_FILE_TRUNCATE));
        ASSERT_OK_EQ(read_boolean_file_at(XAT_FDROOT, rel), true);

        ASSERT_OK(write_string_file(fn, "off", WRITE_STRING_FILE_TRUNCATE));
        ASSERT_OK_EQ(read_boolean_file_at(XAT_FDROOT, rel), false);

        ASSERT_ERROR(read_boolean_file_at(XAT_FDROOT, "tmp/this-file-better-not-exist-XXX"), ENOENT);

        /* And confirm XAT_FDROOT ignores the cwd: chdir somewhere unrelated, then look up
         * the same relative-to-/ path. */
        _cleanup_free_ char *cwd = NULL;
        ASSERT_OK(safe_getcwd(&cwd));
        ASSERT_OK_ERRNO(chdir("/usr"));

        ASSERT_OK(write_string_file(fn, "yes", WRITE_STRING_FILE_TRUNCATE));
        ASSERT_OK_EQ(read_boolean_file_at(XAT_FDROOT, rel), true);

        ASSERT_OK_ERRNO(chdir(cwd));

        /* Also test the dir_fd >= 0 path using an actual fd for /tmp. */
        ASSERT_OK(dfd = xopenat(AT_FDCWD, "/tmp", O_DIRECTORY));
        ASSERT_OK(write_string_file(fn, "1", WRITE_STRING_FILE_TRUNCATE));
        _cleanup_free_ char *bn = NULL;
        ASSERT_OK(path_extract_filename(fn, &bn));
        ASSERT_OK_EQ(read_boolean_file_at(dfd, bn), true);
}

TEST(xfopenat_dangling_symlink) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_fclose_ FILE *f = NULL;
        _cleanup_close_ int tfd = -EBADF;

        ASSERT_OK(tfd = mkdtemp_open(/* template= */ NULL, /* flags= */ 0, &t));
        ASSERT_OK_ERRNO(symlinkat("target", tfd, "link"));

        /* The creating modes go through openat_report_new() now, which refuses to create through a dangling symlink */
        ASSERT_ERROR(xfopenat(tfd, "link", "w", /* open_flags= */ 0, &f), ELOOP);
        ASSERT_ERROR(xfopenat(tfd, "link", "a", /* open_flags= */ 0, &f), ELOOP);

        /* Once the target exists the symlink is followed as before */
        ASSERT_OK(xfopenat(tfd, "target", "w", /* open_flags= */ 0, &f));
        f = safe_fclose(f);
        ASSERT_OK(xfopenat(tfd, "link", "w", /* open_flags= */ 0, &f));
}

TEST(xfopenat_cloexec) {
        _cleanup_fclose_ FILE *f = NULL;
        _cleanup_close_ int fd = -EBADF;
        int fl;

        /* O_CLOEXEC is implied, even without "e" in the mode */
        ASSERT_OK(xfopenat(AT_FDCWD, "/proc/self/status", "r", /* open_flags= */ 0, &f));
        ASSERT_OK_ERRNO(fl = fcntl(fileno(f), F_GETFD));
        ASSERT_TRUE(FLAGS_SET(fl, FD_CLOEXEC));

        ASSERT_OK(search_and_open("/proc/self/status", O_RDONLY, /* root= */ NULL, /* search= */ NULL, &fd, /* ret_path= */ NULL));
        ASSERT_OK_ERRNO(fl = fcntl(fd, F_GETFD));
        ASSERT_TRUE(FLAGS_SET(fl, FD_CLOEXEC));
}

DEFINE_TEST_MAIN(LOG_DEBUG);
