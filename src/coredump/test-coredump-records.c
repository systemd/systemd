/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <linux/coredump.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "alloc-util.h"
#include "coredump-records.h"
#include "errno-util.h"
#include "fd-util.h"
#include "io-util.h"
#include "memory-util.h"
#include "pidref.h"
#include "process-util.h"
#include "socket-util.h"
#include "tests.h"
#include "tmpfile-util.h"

#define CHUNK (16U * U64_KB)
#define PAGE 4096U

static uint8_t data[CHUNK];

/* Runs in the child that sends the coredump. If the reader already stopped, the write fails, which is
 * expected for truncated and invalid coredumps, so just exit. */
static void send_bytes(int fd, const void *p, size_t n) {
        if (loop_write(fd, p, n) < 0)
                _exit(EXIT_SUCCESS);
}

static void send_header(int fd, uint32_t size, uint32_t type, uint64_t flags, uint64_t offset, uint64_t len) {
        struct coredump_record_header h = {
                .size = size,
                .type = type,
                .flags = flags,
                .offset = offset,
                .len = len,
        };

        send_bytes(fd, &h, sizeof(h));
}

static void send_record(int fd, uint32_t type, uint64_t offset, uint64_t len) {
        send_header(fd, sizeof(struct coredump_record_header), type, /* flags= */ 0, offset, len);
        if (type == COREDUMP_RECORD_DATA)
                send_bytes(fd, data, len);
}

/* Sends DATA, ZERO, DATA, ZERO, optionally followed by END, so there is a hole in the middle and one at the
 * end of the coredump. */
static void send_coredump(int fd, bool end) {
        send_record(fd, COREDUMP_RECORD_DATA, /* offset= */ 0, CHUNK);
        send_record(fd, COREDUMP_RECORD_ZERO, CHUNK, 2 * CHUNK);
        send_record(fd, COREDUMP_RECORD_DATA, 3 * CHUNK, CHUNK);
        send_record(fd, COREDUMP_RECORD_ZERO, 4 * CHUNK, CHUNK);
        if (end)
                send_record(fd, COREDUMP_RECORD_END, 5 * CHUNK, /* len= */ 0);
}

/* The sender runs in a child, so that coredumps larger than the socket buffer can be sent. */
static CoredumpRecordsResult copy_from_socket(void (*sender)(int fd), uint64_t max_size, int *ret_fd) {
        _cleanup_(pidref_done) PidRef pid = PIDREF_NULL;
        _cleanup_close_pair_ int pair[2] = EBADF_PAIR;
        _cleanup_close_ int fd = -EBADF;
        int r;

        ASSERT_OK(xsocketpair(AF_UNIX, SOCK_STREAM, /* protocol= */ 0, pair));

        r = ASSERT_OK(pidref_safe_fork("(sender)", FORK_DEATHSIG_SIGKILL|FORK_LOG, &pid));
        if (r == 0) {
                pair[0] = safe_close(pair[0]);
                (void) signal(SIGPIPE, SIG_IGN);
                sender(pair[1]);
                _exit(EXIT_SUCCESS);
        }

        pair[1] = safe_close(pair[1]);

        fd = ASSERT_OK(open_tmpfile_unlinkable("/var/tmp", O_RDWR|O_CLOEXEC));

        CoredumpRecordsResult result = coredump_copy_records(pair[0], fd, max_size);

        /* Close our end first, so a sender that still has data to send for a coredump we stopped reading
         * early doesn't block. */
        pair[0] = safe_close(pair[0]);
        ASSERT_OK(pidref_wait_for_terminate(&pid, /* ret_si= */ NULL));

        if (result >= 0 && ret_fd)
                *ret_fd = TAKE_FD(fd);
        return result;
}

static void assert_chunk(int fd, uint64_t offset, bool zero) {
        _cleanup_free_ uint8_t *buf = ASSERT_NOT_NULL(malloc(CHUNK));

        ASSERT_OK_EQ_ERRNO(pread(fd, buf, CHUNK, offset), (ssize_t) CHUNK);
        if (zero)
                ASSERT_TRUE(memeqzero(buf, CHUNK));
        else
                ASSERT_EQ(memcmp(buf, data, CHUNK), 0);
}

static void assert_size(int fd, uint64_t size) {
        struct stat st;

        ASSERT_OK_ERRNO(fstat(fd, &st));
        ASSERT_EQ((uint64_t) st.st_size, size);
}

static bool holes_supported(void) {
        _cleanup_close_ int fd = -EBADF;
        struct stat st;
        int r;

        fd = ASSERT_OK(open_tmpfile_unlinkable("/var/tmp", O_RDWR|O_CLOEXEC));

        r = RET_NERRNO(fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, 1));
        if (ERRNO_IS_NOT_SUPPORTED(r))
                return false;
        ASSERT_OK(r);

        ASSERT_OK_ERRNO(fstat(fd, &st));
        return (size_t) st.st_blksize <= CHUNK;
}

static void send_complete(int fd) {
        send_coredump(fd, /* end= */ true);
}

TEST(complete) {
        _cleanup_close_ int fd = -EBADF;

        ASSERT_OK_ZERO(copy_from_socket(send_complete, UINT64_MAX, &fd));
        assert_size(fd, 5 * CHUNK);

        assert_chunk(fd, /* offset= */ 0, /* zero= */ false);
        assert_chunk(fd, CHUNK, /* zero= */ true);
        assert_chunk(fd, 2 * CHUNK, /* zero= */ true);
        assert_chunk(fd, 3 * CHUNK, /* zero= */ false);
        assert_chunk(fd, 4 * CHUNK, /* zero= */ true);

        if (!holes_supported())
                return (void) log_tests_skipped("Filesystem doesn't support holes of the test's size");

        /* The zero records must not have been written. */
        ASSERT_OK_EQ_ERRNO(lseek(fd, 0, SEEK_HOLE), (off_t) CHUNK);
        ASSERT_OK_EQ_ERRNO(lseek(fd, CHUNK, SEEK_DATA), (off_t) (3 * CHUNK));
        ASSERT_OK_EQ_ERRNO(lseek(fd, 3 * CHUNK, SEEK_HOLE), (off_t) (4 * CHUNK));
        ASSERT_ERROR_ERRNO(lseek(fd, 4 * CHUNK, SEEK_DATA), ENXIO);
}

TEST(truncated) {
        _cleanup_close_ int fd = -EBADF;

        /* Cut off in the middle of the first zero record. */
        ASSERT_OK_EQ(copy_from_socket(send_complete, 2 * CHUNK, &fd), COREDUMP_RECORDS_TRUNCATED);
        assert_size(fd, 2 * CHUNK);
        assert_chunk(fd, /* offset= */ 0, /* zero= */ false);
        assert_chunk(fd, CHUNK, /* zero= */ true);
        fd = safe_close(fd);

        /* Cut off in the middle of the second data record. */
        ASSERT_OK_EQ(copy_from_socket(send_complete, 3 * CHUNK + CHUNK / 2, &fd), COREDUMP_RECORDS_TRUNCATED);
        assert_size(fd, 3 * CHUNK + CHUNK / 2);
        assert_chunk(fd, 2 * CHUNK, /* zero= */ true);
        fd = safe_close(fd);

        /* Exactly at the end of a record, with more records following. */
        ASSERT_OK_EQ(copy_from_socket(send_complete, CHUNK, &fd), COREDUMP_RECORDS_TRUNCATED);
        assert_size(fd, CHUNK);
        assert_chunk(fd, /* offset= */ 0, /* zero= */ false);
        fd = safe_close(fd);

        /* Exactly at the end of the coredump, so nothing is lost. */
        ASSERT_OK_ZERO(copy_from_socket(send_complete, 5 * CHUNK, &fd));
        assert_size(fd, 5 * CHUNK);
        fd = safe_close(fd);

        ASSERT_OK_EQ(copy_from_socket(send_complete, /* max_size= */ 0, &fd), COREDUMP_RECORDS_TRUNCATED);
        assert_size(fd, /* size= */ 0);
}

static void send_without_end(int fd) {
        send_coredump(fd, /* end= */ false);
}

static void send_cut_in_data(int fd) {
        send_header(fd, sizeof(struct coredump_record_header), COREDUMP_RECORD_DATA, /* flags= */ 0, /* offset= */ 0, CHUNK);
        send_bytes(fd, data, CHUNK / 2);
}

static void send_cut_in_header(int fd) {
        struct coredump_record_header h = {
                .size = sizeof(h),
                .type = COREDUMP_RECORD_END,
                .offset = CHUNK,
        };

        send_record(fd, COREDUMP_RECORD_DATA, /* offset= */ 0, CHUNK);
        send_bytes(fd, &h, sizeof(h) / 2);
}

TEST(incomplete) {
        _cleanup_close_ int fd = -EBADF;

        /* Without an end record the coredump is incomplete, but what arrived is kept. */
        ASSERT_OK_EQ(copy_from_socket(send_without_end, UINT64_MAX, &fd), COREDUMP_RECORDS_INCOMPLETE);
        assert_size(fd, 5 * CHUNK);
        fd = safe_close(fd);

        /* The stream may also end in the middle of a data record... */
        ASSERT_OK_EQ(copy_from_socket(send_cut_in_data, UINT64_MAX, &fd), COREDUMP_RECORDS_INCOMPLETE);
        assert_size(fd, CHUNK / 2);
        fd = safe_close(fd);

        /* ... or in the middle of a header. */
        ASSERT_OK_EQ(copy_from_socket(send_cut_in_header, UINT64_MAX, &fd), COREDUMP_RECORDS_INCOMPLETE);
        assert_size(fd, CHUNK);
        assert_chunk(fd, /* offset= */ 0, /* zero= */ false);
}

/* Like the kernel, send every page as a record of its own, with a hole after every HOLE_EVERY pages.
 * N_PAGES is large enough to fill and refill the reader's buffers many times, so that headers and data
 * records straddle buffer boundaries. Each page has its own content, so that reordering is noticed. */
#define N_PAGES 1000U
#define HOLE_EVERY 100U

static uint8_t page_byte(unsigned i) {
        return (uint8_t) (i % 251 + 1);
}

static void send_pages(int fd) {
        uint8_t page[PAGE];
        uint64_t offset = 0;

        for (unsigned i = 0; i < N_PAGES; i++) {
                if (i > 0 && i % HOLE_EVERY == 0) {
                        send_record(fd, COREDUMP_RECORD_ZERO, offset, CHUNK);
                        offset += CHUNK;
                }

                memset(page, page_byte(i), sizeof(page));
                send_header(fd, sizeof(struct coredump_record_header), COREDUMP_RECORD_DATA, /* flags= */ 0, offset, sizeof(page));
                send_bytes(fd, page, sizeof(page));
                offset += sizeof(page);
        }

        send_record(fd, COREDUMP_RECORD_END, offset, /* len= */ 0);
}

TEST(pages) {
        _cleanup_close_ int fd = -EBADF;
        uint8_t page[PAGE];

        ASSERT_OK_ZERO(copy_from_socket(send_pages, UINT64_MAX, &fd));
        assert_size(fd, (uint64_t) N_PAGES * PAGE + (N_PAGES - 1) / HOLE_EVERY * CHUNK);

        uint64_t offset = 0;
        for (unsigned i = 0; i < N_PAGES; i++) {
                if (i > 0 && i % HOLE_EVERY == 0) {
                        assert_chunk(fd, offset, /* zero= */ true);
                        offset += CHUNK;
                }

                ASSERT_OK_EQ_ERRNO(pread(fd, page, sizeof(page), offset), (ssize_t) sizeof(page));
                ASSERT_TRUE(memeqbyte(page_byte(i), page, sizeof(page)));
                offset += sizeof(page);
        }
}

static void send_larger_header(int fd) {
        struct {
                struct coredump_record_header h;
                uint64_t unknown_field;
        } big = {
                .h.size = sizeof(big),
                .h.type = COREDUMP_RECORD_DATA,
                .h.len = CHUNK,
                .unknown_field = UINT64_MAX,
        };

        send_bytes(fd, &big, sizeof(big));
        send_bytes(fd, data, CHUNK);
        send_record(fd, COREDUMP_RECORD_END, CHUNK, /* len= */ 0);
}

TEST(larger_header) {
        _cleanup_close_ int fd = -EBADF;

        /* A header from a newer kernel may be larger, the unknown fields are skipped. */
        ASSERT_OK_ZERO(copy_from_socket(send_larger_header, UINT64_MAX, &fd));
        assert_size(fd, CHUNK);
        assert_chunk(fd, /* offset= */ 0, /* zero= */ false);
}

static void send_bad_offset(int fd) {
        send_record(fd, COREDUMP_RECORD_DATA, /* offset= */ 0, CHUNK);
        send_record(fd, COREDUMP_RECORD_END, 2 * CHUNK, /* len= */ 0);
}

static void send_bad_type(int fd) {
        send_record(fd, COREDUMP_RECORD_ZERO + 1, /* offset= */ 0, CHUNK);
}

static void send_bad_flags(int fd) {
        send_header(fd, sizeof(struct coredump_record_header), COREDUMP_RECORD_ZERO, /* flags= */ 1, /* offset= */ 0, CHUNK);
}

static void send_small_header(int fd) {
        send_header(fd, COREDUMP_RECORD_HEADER_SIZE_VER0 - 1, COREDUMP_RECORD_ZERO, /* flags= */ 0, /* offset= */ 0, CHUNK);
}

static void send_huge_header(int fd) {
        send_header(fd, UINT32_MAX, COREDUMP_RECORD_ZERO, /* flags= */ 0, /* offset= */ 0, CHUNK);
}

static void send_bad_end(int fd) {
        send_record(fd, COREDUMP_RECORD_END, /* offset= */ 0, /* len= */ 1);
}

static void send_too_long(int fd) {
        send_record(fd, COREDUMP_RECORD_ZERO, /* offset= */ 0, UINT64_MAX);
}

TEST(invalid) {
        ASSERT_ERROR(copy_from_socket(send_bad_offset, UINT64_MAX, /* ret_fd= */ NULL), EBADMSG);
        ASSERT_ERROR(copy_from_socket(send_bad_type, UINT64_MAX, /* ret_fd= */ NULL), EBADMSG);
        ASSERT_ERROR(copy_from_socket(send_bad_flags, UINT64_MAX, /* ret_fd= */ NULL), EBADMSG);
        ASSERT_ERROR(copy_from_socket(send_small_header, UINT64_MAX, /* ret_fd= */ NULL), EBADMSG);
        ASSERT_ERROR(copy_from_socket(send_huge_header, UINT64_MAX, /* ret_fd= */ NULL), EBADMSG);
        ASSERT_ERROR(copy_from_socket(send_bad_end, UINT64_MAX, /* ret_fd= */ NULL), EBADMSG);
        ASSERT_ERROR(copy_from_socket(send_too_long, UINT64_MAX, /* ret_fd= */ NULL), EFBIG);
}

static int intro(void) {
        memset(data, 'x', sizeof(data));
        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_DEBUG, intro);
