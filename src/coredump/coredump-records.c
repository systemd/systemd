/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/coredump.h>
#include <unistd.h>

#include "alloc-util.h"
#include "coredump-records.h"
#include "io-util.h"
#include "log.h"

/* The kernel sends every page of data as a record of its own, so read and write in large chunks instead
 * of record by record. */
#define RECORDS_BUFFER_SIZE (256U * U64_KB)

/* The header may grow in later kernels, but a page is plenty. */
#define RECORD_HEADER_SIZE_MAX 4096U

typedef struct RecordStream {
        int input_fd;
        int output_fd;

        uint8_t *in;            /* bytes read from input_fd, in[in_pos..in_size) are not consumed yet */
        size_t in_pos, in_size;

        uint8_t *out;           /* data waiting to be written to output_fd */
        size_t out_size;
} RecordStream;

/* Consumes up to n bytes of the input, copying them to p unless it is NULL. Returns the number of bytes
 * consumed, which is less than n only at the end of the input, or a negative errno. */
static ssize_t stream_read(RecordStream *s, void *p, size_t n) {
        size_t done = 0;

        assert(s);

        while (done < n) {
                if (s->in_pos == s->in_size) {
                        ssize_t k = read(s->input_fd, s->in, RECORDS_BUFFER_SIZE);
                        if (k < 0) {
                                if (errno == EINTR)
                                        continue;
                                return -errno;
                        }
                        if (k == 0)
                                break;

                        s->in_pos = 0;
                        s->in_size = k;
                }

                size_t m = MIN(n - done, s->in_size - s->in_pos);
                if (p)
                        memcpy((uint8_t*) p + done, s->in + s->in_pos, m);
                s->in_pos += m;
                done += m;
        }

        return done;
}

static int stream_flush(RecordStream *s) {
        int r;

        assert(s);

        if (s->out_size == 0)
                return 0;

        r = loop_write(s->output_fd, s->out, s->out_size);
        if (r < 0)
                return r;

        s->out_size = 0;
        return 0;
}

/* Copies n bytes of data from the input to the output. Adjacent data records are merged in the output
 * buffer. Returns 1 if all n bytes were copied, 0 if the input ended before. */
static int stream_copy(RecordStream *s, uint64_t n) {
        int r;

        assert(s);

        while (n > 0) {
                if (s->out_size == RECORDS_BUFFER_SIZE) {
                        r = stream_flush(s);
                        if (r < 0)
                                return r;
                }

                size_t m = MIN(n, (uint64_t) (RECORDS_BUFFER_SIZE - s->out_size));
                ssize_t k = stream_read(s, s->out + s->out_size, m);
                if (k < 0)
                        return (int) k;

                s->out_size += k;
                n -= k;

                if ((size_t) k < m)
                        return 0;
        }

        return 1;
}

/* Returns 1 if a header was read, 0 if the input ended before a complete header. */
static int stream_read_header(RecordStream *s, struct coredump_record_header *ret) {
        struct coredump_record_header h = {};
        ssize_t n;

        assert(s);
        assert(ret);

        /* The size comes first, so that the kernel can grow the header later. */
        n = stream_read(s, &h.size, sizeof(h.size));
        if (n < 0)
                return (int) n;
        if ((size_t) n != sizeof(h.size))
                return 0;
        if (h.size < COREDUMP_RECORD_HEADER_SIZE_VER0)
                return log_debug_errno(SYNTHETIC_ERRNO(EBADMSG),
                                       "Coredump record header is too small (%"PRIu32" < %i).",
                                       h.size, COREDUMP_RECORD_HEADER_SIZE_VER0);
        if (h.size > RECORD_HEADER_SIZE_MAX)
                return log_debug_errno(SYNTHETIC_ERRNO(EBADMSG),
                                       "Coredump record header is too large (%"PRIu32" > %u).",
                                       h.size, RECORD_HEADER_SIZE_MAX);

        size_t k = MIN((size_t) h.size, sizeof(h)) - sizeof(h.size);
        n = stream_read(s, (uint8_t*) &h + sizeof(h.size), k);
        if (n < 0)
                return (int) n;
        if ((size_t) n != k)
                return 0;

        /* Discard the fields of a newer, larger header that we don't know. */
        k = LESS_BY((size_t) h.size, sizeof(h));
        n = stream_read(s, /* p= */ NULL, k);
        if (n < 0)
                return (int) n;
        if ((size_t) n != k)
                return 0;

        *ret = h;
        return 1;
}

/* Writes a coredump that the kernel sends as records (COREDUMP_RECORDS) to output_fd, at most max_size
 * bytes of it. Zero records (COREDUMP_SPARSE) become holes, so the zeros are neither transferred nor
 * written. Returns COREDUMP_RECORDS_COMPLETE if the whole coredump was written, COREDUMP_RECORDS_TRUNCATED
 * if it was cut off at max_size, COREDUMP_RECORDS_INCOMPLETE if the kernel didn't send all of it, and a
 * negative errno on failure. */
CoredumpRecordsResult coredump_copy_records(int input_fd, int output_fd, uint64_t max_size) {
        _cleanup_free_ uint8_t *in = NULL, *out = NULL;
        uint64_t offset = 0; /* coredump bytes covered by the records so far */
        CoredumpRecordsResult result = COREDUMP_RECORDS_COMPLETE;
        int r;

        assert(input_fd >= 0);
        assert(output_fd >= 0);

        in = malloc(RECORDS_BUFFER_SIZE);
        out = malloc(RECORDS_BUFFER_SIZE);
        if (!in || !out)
                return -ENOMEM;

        RecordStream s = {
                .input_fd = input_fd,
                .output_fd = output_fd,
                .in = in,
                .out = out,
        };

        for (;;) {
                struct coredump_record_header h = {};

                r = stream_read_header(&s, &h);
                if (r < 0)
                        return r;
                if (r == 0) {
                        /* The kernel didn't send an end record. */
                        result = COREDUMP_RECORDS_INCOMPLETE;
                        break;
                }

                if (h.flags != 0)
                        return log_debug_errno(SYNTHETIC_ERRNO(EBADMSG),
                                               "Coredump record has unknown flags (%"PRIx64").",
                                               (uint64_t) h.flags);
                if (h.offset != offset)
                        return log_debug_errno(SYNTHETIC_ERRNO(EBADMSG),
                                               "Coredump record starts at %"PRIu64", expected %"PRIu64".",
                                               (uint64_t) h.offset, offset);
                if (h.len > INT64_MAX - offset)
                        return log_debug_errno(SYNTHETIC_ERRNO(EFBIG),
                                               "Coredump record of %"PRIu64" bytes at %"PRIu64" is too large.",
                                               (uint64_t) h.len, offset);

                if (h.type == COREDUMP_RECORD_END) {
                        if (h.len != 0)
                                return log_debug_errno(SYNTHETIC_ERRNO(EBADMSG),
                                                       "Coredump end record has non-zero length (%"PRIu64").",
                                                       (uint64_t) h.len);
                        break;
                }
                if (!IN_SET(h.type, COREDUMP_RECORD_DATA, COREDUMP_RECORD_ZERO))
                        return log_debug_errno(SYNTHETIC_ERRNO(EBADMSG),
                                               "Coredump record has unknown type (%"PRIu32").", h.type);

                uint64_t n = MIN((uint64_t) h.len, LESS_BY(max_size, offset));

                if (h.type == COREDUMP_RECORD_DATA) {
                        r = stream_copy(&s, n);
                        if (r < 0)
                                return r;
                        if (r == 0) {
                                result = COREDUMP_RECORDS_INCOMPLETE;
                                break;
                        }
                } else if (n > 0) {
                        /* The data before the hole must be written first. */
                        r = stream_flush(&s);
                        if (r < 0)
                                return r;

                        if (lseek(output_fd, (off_t) n, SEEK_CUR) < 0)
                                return -errno;
                }

                offset += h.len;

                if (n < h.len) {
                        /* Reached max_size. The rest is not read, the caller closes the socket. */
                        result = COREDUMP_RECORDS_TRUNCATED;
                        break;
                }
        }

        r = stream_flush(&s);
        if (r < 0)
                return r;

        /* A hole at the end only becomes part of the file once the file size covers it. */
        off_t end = lseek(output_fd, 0, SEEK_CUR);
        if (end < 0)
                return -errno;
        if (ftruncate(output_fd, end) < 0)
                return -errno;

        return result;
}
