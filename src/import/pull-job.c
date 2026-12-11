/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "sd-event.h"
#include "sd-varlink.h"

#include "alloc-util.h"
#include "compress.h"
#include "crypto-util.h"
#include "curl-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "format-util.h"
#include "hexdecoct.h"
#include "import-common.h"
#include "io-util.h"
#include "iovec-util.h"
#include "log.h"
#include "parse-util.h"
#include "pull-job.h"
#include "string-util.h"
#include "strv.h"
#include "sync-util.h"
#include "time-util.h"
#include "uapi16-manifest.h"
#include "web-util.h"
#include "xattr-util.h"

/* The same limit as libcurl's default for CURLOPT_MAXREDIRS, for the redirects we follow ourselves */
#define PULL_JOB_REDIRECTS_MAX 30U

static int http_status_ok(CURLcode status) {
        /* Consider all HTTP status code in the 2xx range as OK */
        return status >= 200 && status <= 299;
}

static int http_status_etag_exists(CURLcode status) {
        /* This one is special, it's triggered by our etag mgmt logic */
        return status == 304;
}

static int http_status_need_authentication(CURLcode status) {
        return status == 401;
}

static bool http_status_redirect(long status) {
        /* The redirect status codes that come with a "Location:" header, see RFC 9110, section 15.4 */
        return IN_SET(status, 301, 302, 303, 307, 308);
}

void pull_job_close_disk_fd(PullJob *j) {
        if (!j)
                return;

        if (j->close_disk_fd)
                safe_close(j->disk_fd);

        j->disk_fd = -EBADF;
}

static void pull_job_provider_done(PullJob *j) {
        assert(j);

        j->provider_source = sd_event_source_disable_unref(j->provider_source);
        j->provider_link = sd_varlink_close_unref(j->provider_link);
        j->provider_fd = safe_close(j->provider_fd);
}

PullJob* pull_job_unref(PullJob *j) {
        if (!j)
                return NULL;

        pull_job_close_disk_fd(j);

        curl_slot_unref(j->slot);
        pull_job_provider_done(j);
        if (j->request_header) /* libcurl might not even be loaded if we never had a curl transfer */
                sym_curl_slist_free_all(j->request_header);
        if (j->request_header_effective)
                sym_curl_slist_free_all(j->request_header_effective);
        sd_event_unref(j->event);

        j->compress = compressor_free(j->compress);

        if (j->checksum_ctx)
                sym_EVP_MD_CTX_free(j->checksum_ctx);

        free(j->url);
        free(j->redirect_url);
        strv_free_erase(j->http_headers);
        free(j->http_headers_origin);
        free(j->main_filename);
        uapi16_certificates_free(j->uapi16_certificates, j->n_uapi16_certificates);
        free(j->etag);
        strv_free(j->old_etags);
        iovec_done(&j->payload);
        iovec_done(&j->checksum);
        iovec_done(&j->expected_checksum);
        free(j->content_type);

        if (j->free_userdata)
                j->free_userdata(j->userdata);
        free(j->description);
        free(j->authentication_challenge);

        return mfree(j);
}

static const char* pull_job_description(PullJob *j) {
        assert(j);

        return j->description ?: j->url;
}

static int pull_job_finish(PullJob *j, int ret) {
        assert(j);

        /* Returns 0 so callers in int-returning paths can `return pull_job_finish(...)` directly. */

        if (IN_SET(j->state, PULL_JOB_DONE, PULL_JOB_FAILED))
                return 0;

        /* Stop listening for further data and release the connection, if we are using the Varlink
         * transport. This matters if we finish early (i.e. once we acquired the requested source range),
         * since otherwise the provider would remain blocked writing to us until the job is freed. The curl
         * transport similarly aborts the transfer in that case. */
        pull_job_provider_done(j);

        if (ret == 0) {
                j->state = PULL_JOB_DONE;
                j->progress_percent = 100;
                log_info("Download of %s complete.", pull_job_description(j));
        } else {
                j->state = PULL_JOB_FAILED;
                j->error = ret;
        }

        if (j->on_finished)
                j->on_finished(j);

        return 0;
}

static int pull_job_reset_and_begin(PullJob *j) {
        int r;

        assert(j);

        j->state = PULL_JOB_INIT;
        j->error = 0;
        iovec_done(&j->payload);
        j->written_compressed = 0;
        j->written_uncompressed = 0;
        j->decoded_total = 0;
        j->range_requested = j->range_applied = false;
        j->content_length = UINT64_MAX;
        j->etag = mfree(j->etag);
        j->etag_exists = false;
        j->mtime = 0;
        iovec_done(&j->checksum);
        j->content_type = mfree(j->content_type);

        j->slot = curl_slot_unref(j->slot);
        pull_job_provider_done(j);

        j->compress = compressor_free(j->compress);

        if (j->checksum_ctx) {
                sym_EVP_MD_CTX_free(j->checksum_ctx);
                j->checksum_ctx = NULL;
        }

        r = pull_job_begin(j);
        if (r < 0)
                return r;

        return 0;
}

int pull_job_restart(PullJob *j, const char *new_url) {
        int r;

        assert(j);

        /* If an URL is specified we retry the same request, just towards a different URL. If the URL is NULL
         * then we'll fire the same request again (which is useful if some parameters have been changed) */

        if (new_url) {
                r = free_and_strdup(&j->url, new_url);
                if (r < 0)
                        return r;

                /* Reset expectations if the URL changes */
                iovec_done(&j->expected_checksum);
                j->expected_content_length = UINT64_MAX;
        }

        /* Start from the beginning, i.e. forget any redirects we followed */
        j->redirect_url = mfree(j->redirect_url);
        j->n_redirects = 0;

        return pull_job_reset_and_begin(j);
}

static int pull_job_follow_redirect(PullJob *j, CURL *curl) {
        char *location = NULL;

        assert(j);
        assert(curl);

        if (sym_curl_easy_getinfo(curl, CURLINFO_REDIRECT_URL, &location) != CURLE_OK || !location)
                return log_error_errno(SYNTHETIC_ERRNO(EPROTO), "HTTP redirect without target for %s, refusing.", pull_job_description(j));

        /* Same restriction as CURLOPT_REDIR_PROTOCOLS in curl_glue_make() */
        if (!http_url_is_valid(location))
                return log_error_errno(SYNTHETIC_ERRNO(EPROTO), "HTTP redirect to unsupported URL '%s' for %s, refusing.", location, pull_job_description(j));

        if (j->n_redirects >= PULL_JOB_REDIRECTS_MAX)
                return log_error_errno(SYNTHETIC_ERRNO(ELOOP), "Too many HTTP redirects for %s, refusing.", pull_job_description(j));

        /* Copy the URL, as it is owned by the curl handle, which is released when we restart the job */
        _cleanup_free_ char *u = strdup(location);
        if (!u)
                return log_oom();

        log_debug("Following HTTP redirect for %s to %s.", pull_job_description(j), u);

        free_and_replace(j->redirect_url, u);
        j->n_redirects++;

        /* Note that the job keeps its URL, as well as its expectations about the data, as it is still the
         * same resource we are acquiring */
        return pull_job_reset_and_begin(j);
}

static uint64_t pull_job_content_length_effective(PullJob *j) {
        assert(j);

        if (j->expected_content_length != UINT64_MAX)
                return j->expected_content_length;

        return j->content_length;
}

static int pull_job_write_uncompressed(const void *p, size_t sz, void *userdata) {
        PullJob *j = ASSERT_PTR(userdata);
        bool too_much = false;
        int r;

        assert(p);
        assert(sz > 0);

        /* Only pass on the requested range of the decoded data, i.e. skip over everything before it and
         * drop everything after it. Note that the dropped data is still covered by the checksum of the
         * download, as that is calculated from the encoded data. */
        if (j->decoded_total > UINT64_MAX - sz)
                return log_error_errno(SYNTHETIC_ERRNO(EOVERFLOW), "File too large, overflow");

        uint64_t pos = j->decoded_total;
        j->decoded_total += sz;

        if (j->decoded_total <= j->source_offset)
                return 0;
        if (pos < j->source_offset) {
                p = (const uint8_t*) p + (j->source_offset - pos);
                sz -= j->source_offset - pos;
        }

        if (j->source_size != UINT64_MAX) {
                if (j->written_uncompressed >= j->source_size)
                        return 0;

                sz = MIN(sz, j->source_size - j->written_uncompressed);
        }

        if (j->written_uncompressed > UINT64_MAX - sz)
                return log_error_errno(SYNTHETIC_ERRNO(EOVERFLOW), "File too large, overflow");

        if (j->written_uncompressed >= j->uncompressed_max) {
                too_much = true;
                goto finish;
        }

        if (j->written_uncompressed + sz > j->uncompressed_max) {
                too_much = true;
                sz = j->uncompressed_max - j->written_uncompressed; /* since we have the data in memory
                                                                     * already, we might as well write it to
                                                                     * disk to the max */
        }

        import_digest_update(&j->decoded_digest, p, sz);

        if (j->disk_fd >= 0) {

                if (S_ISREG(j->disk_stat.st_mode) && j->offset == UINT64_MAX) {
                        ssize_t n;

                        n = sparse_write(j->disk_fd, p, sz, 64);
                        if (n < 0)
                                return log_error_errno((int) n, "Failed to write file: %m");
                        if ((size_t) n < sz)
                                return log_error_errno(SYNTHETIC_ERRNO(EIO), "Short write");
                } else {
                        r = loop_write(j->disk_fd, p, sz);
                        if (r < 0)
                                return log_error_errno(r, "Failed to write file: %m");
                }
        }

        if (j->disk_fd < 0 || j->force_memory) {
                uint8_t *a = j->payload.iov_base;

                if (!GREEDY_REALLOC(a, j->payload.iov_len + sz + 1))
                        return log_oom();

                *((uint8_t*) mempcpy(a + j->payload.iov_len, p, sz)) = 0;
                j->payload.iov_base = a;
                j->payload.iov_len += sz;
        }

        j->written_uncompressed += sz;

finish:
        if (too_much)
                return log_error_errno(SYNTHETIC_ERRNO(EFBIG), "File overly large, refusing.");

        return 0;
}

static int pull_job_write_compressed(PullJob *j, const struct iovec *data) {
        int r;

        assert(j);
        assert(iovec_is_valid(data));

        if (!iovec_is_set(data))
                return 0;

        if (j->written_compressed + data->iov_len < j->written_compressed)
                return log_error_errno(SYNTHETIC_ERRNO(EOVERFLOW), "File too large, overflow");

        if (j->written_compressed + data->iov_len > j->compressed_max)
                return log_error_errno(SYNTHETIC_ERRNO(EFBIG), "File overly large, refusing.");

        uint64_t cl = pull_job_content_length_effective(j);
        if (cl != UINT64_MAX &&
            j->written_compressed + data->iov_len > cl)
                return log_error_errno(SYNTHETIC_ERRNO(EFBIG),
                                       "Content length incorrect.");

        if (j->checksum_ctx) {
                r = sym_EVP_DigestUpdate(j->checksum_ctx, data->iov_base, data->iov_len);
                if (r == 0)
                        return log_error_errno(SYNTHETIC_ERRNO(EIO),
                                               "Could not hash chunk.");
        }

        r = decompressor_push(j->compress, data->iov_base, data->iov_len, pull_job_write_uncompressed, j);
        if (r < 0)
                return r;

        j->written_compressed += data->iov_len;

        return 0;
}

static int pull_job_open_disk(PullJob *j) {
        int r;

        assert(j);

        if (j->on_open_disk) {
                r = j->on_open_disk(j);
                if (r < 0)
                        return r;
        }

        if (j->disk_fd >= 0) {
                if (fstat(j->disk_fd, &j->disk_stat) < 0)
                        return log_error_errno(errno, "Failed to stat disk file: %m");

                if (j->offset != UINT64_MAX) {
                        if (lseek(j->disk_fd, j->offset, SEEK_SET) < 0)
                                return log_error_errno(errno, "Failed to seek on file descriptor: %m");
                }
        }

        /* Start from scratch, in case we are restarted */
        import_digest_reset(&j->decoded_digest);

        if (j->calc_checksum) {
                r = dlopen_libcrypto(LOG_ERR);
                if (r < 0)
                        return r;

                j->checksum_ctx = sym_EVP_MD_CTX_new();
                if (!j->checksum_ctx)
                        return log_oom();

                r = sym_EVP_DigestInit_ex(j->checksum_ctx, sym_EVP_sha256(), /* impl= */ NULL);
                if (r == 0)
                        return log_error_errno(SYNTHETIC_ERRNO(EIO),
                                               "Failed to initialize hash context.");
        }

        return 0;
}

static int pull_job_begin_running(PullJob *j) {
        int r;

        assert(j);
        assert(j->state == PULL_JOB_ANALYZING);
        assert(j->compress);

        r = pull_job_open_disk(j);
        if (r < 0)
                return r;

        /* Now, take the payload we read so far, and decompress it */
        _cleanup_(iovec_done) struct iovec stub = TAKE_STRUCT(j->payload);

        j->state = PULL_JOB_RUNNING;

        r = pull_job_write_compressed(j, &stub);
        if (r < 0)
                return r;

        return 0;
}

static bool pull_job_source_range_done(PullJob *j) {
        assert(j);

        /* Returns true if we have written out the complete requested source range, and the rest of the
         * download is of no interest to us, since we need no checksum of it as a whole */

        return j->state == PULL_JOB_RUNNING &&
                !j->checksum_ctx &&
                j->source_size != UINT64_MAX &&
                j->written_uncompressed >= j->source_size;
}

static int pull_job_complete(PullJob *j, bool early) {
        int r;

        assert(j);

        /* Called once the transport delivered all data of the download: finalizes decompression, verifies
         * the size and checksum, and finishes off the target file. Returns 0 like pull_job_finish(). */

        if (j->state == PULL_JOB_ANALYZING) {
                /* When the transfer finished while we were still looking for a compression magic header, use
                 * the configured algorithm, or assume the content isn't compressed and write it out as is. */
                r = decompressor_force(&j->compress, j->compression >= 0 ? j->compression : COMPRESSION_NONE);
                if (r < 0)
                        return pull_job_finish(j, r);

                r = pull_job_begin_running(j);
                if (r < 0)
                        return pull_job_finish(j, r);
        }

        if (j->state != PULL_JOB_RUNNING)
                return pull_job_finish(j, log_error_errno(SYNTHETIC_ERRNO(EIO), "Premature connection termination."));

        /* If we stop early, after the requested source range, the stream is incomplete by design, hence
         * neither finalize the decompressor nor check the length in that case. */
        if (!early) {
                /* Finalize decompressor. */
                r = decompressor_push(j->compress, /* data= */ NULL, /* size= */ 0, pull_job_write_uncompressed, j);
                if (r < 0)
                        return pull_job_finish(j, r);

                if (j->decoded_total < j->source_offset ||
                    (j->source_size != UINT64_MAX && j->written_uncompressed < j->source_size))
                        return pull_job_finish(j, log_error_errno(SYNTHETIC_ERRNO(EBADMSG), "Decoded data of %s ends before the requested range does, refusing.", pull_job_description(j)));

                uint64_t cl = pull_job_content_length_effective(j);
                if (cl != UINT64_MAX &&
                    cl != j->written_compressed)
                        return pull_job_finish(j, log_error_errno(SYNTHETIC_ERRNO(EIO), "Download truncated."));
        }

        if (j->checksum_ctx) {
                unsigned checksum_len;

                iovec_done(&j->checksum);
                j->checksum.iov_base = malloc(EVP_MAX_MD_SIZE);
                if (!j->checksum.iov_base)
                        return pull_job_finish(j, log_oom());

                r = sym_EVP_DigestFinal_ex(j->checksum_ctx, j->checksum.iov_base, &checksum_len);
                if (r == 0)
                        return pull_job_finish(j, log_error_errno(SYNTHETIC_ERRNO(EIO), "Failed to get checksum."));
                assert(checksum_len <= EVP_MAX_MD_SIZE);
                j->checksum.iov_len = checksum_len;

                if (DEBUG_LOGGING) {
                        _cleanup_free_ char *h = hexmem(j->checksum.iov_base, j->checksum.iov_len);
                        if (!h)
                                return pull_job_finish(j, log_oom());

                        log_debug("%s of %s is %s.", sym_EVP_MD_CTX_get0_name(j->checksum_ctx), pull_job_description(j), h);
                }

                if (iovec_is_set(&j->expected_checksum) &&
                    !iovec_equal(&j->checksum, &j->expected_checksum))
                        return pull_job_finish(j, log_error_errno(SYNTHETIC_ERRNO(EBADMSG), "Checksum of downloaded resource does not match expected checksum, yikes."));
        }

        r = import_digest_verify(&j->decoded_digest);
        if (r < 0)
                return pull_job_finish(j, r);

        if (j->disk_fd >= 0 && j->zero_fill) {
                r = import_zero_fill(j->disk_fd, j->offset, j->uncompressed_max, j->written_uncompressed);
                if (r < 0)
                        return pull_job_finish(j, r);
        }

        /* Do a couple of finishing disk operations, but only if we are the sole owner of the file (i.e. no
         * offset is specified, which indicates we only own the file partially) */

        if (j->disk_fd >= 0) {

                if (S_ISREG(j->disk_stat.st_mode)) {

                        if (j->offset == UINT64_MAX) {

                                if (j->written_compressed > 0) {
                                        /* Make sure the file size is right, in case the file was sparse and
                                         * we just moved to the last part. */
                                        if (ftruncate(j->disk_fd, j->written_uncompressed) < 0)
                                                return pull_job_finish(j, log_error_errno(errno, "Failed to truncate file: %m"));
                                }

                                if (j->source_xattrs) {
                                        if (j->etag)
                                                (void) fsetxattr(j->disk_fd, "user.source_etag", j->etag, strlen(j->etag), 0);
                                        if (j->url)
                                                (void) fsetxattr(j->disk_fd, "user.source_url", j->url, strlen(j->url), 0);
                                }

                                if (j->mtime != 0) {
                                        struct timespec ut;

                                        timespec_store(&ut, j->mtime);

                                        if (futimens(j->disk_fd, (struct timespec[]) { ut, ut }) < 0)
                                                log_debug_errno(errno, "Failed to adjust atime/mtime of created image, ignoring: %m");

                                        r = fd_setcrtime(j->disk_fd, j->mtime);
                                        if (r < 0)
                                                log_debug_errno(r, "Failed to adjust crtime of created image, ignoring: %m");
                                }
                        }

                        if (j->sync) {
                                r = fsync_full(j->disk_fd);
                                if (r < 0)
                                        return pull_job_finish(j, log_error_errno(r, "Failed to synchronize file to disk: %m"));
                        }

                } else if (S_ISBLK(j->disk_stat.st_mode) && j->sync) {

                        if (fsync(j->disk_fd) < 0)
                                return pull_job_finish(j, log_error_errno(errno, "Failed to synchronize block device: %m"));
                }
        }

        log_info("Acquired %s for %s.", FORMAT_BYTES(j->written_uncompressed), pull_job_description(j));

        return pull_job_finish(j, /* ret= */ 0);
}

static int pull_job_curl_on_finished(CurlSlot *slot, CURL *curl, CURLcode result, void *userdata) {
        PullJob *j = ASSERT_PTR(userdata);
        char *scheme = NULL;
        CURLcode code;
        int r;

        if (IN_SET(j->state, PULL_JOB_DONE, PULL_JOB_FAILED))
                return 0;

        code = sym_curl_easy_getinfo(curl, CURLINFO_SCHEME, &scheme);
        if (code != CURLE_OK || !scheme)
                return pull_job_finish(j, log_error_errno(SYNTHETIC_ERRNO(EIO), "Failed to retrieve URL scheme."));

        if (strcaseeq(scheme, "FILE") && result == CURLE_FILE_COULDNT_READ_FILE && j->on_not_found) {
                _cleanup_free_ char *new_url = NULL;

                /* This resource wasn't found, but the implementer wants to maybe let us know a new URL, query for it. */
                r = j->on_not_found(j, &new_url);
                if (r < 0)
                        return pull_job_finish(j, r);
                if (r > 0) { /* A new url to use */
                        assert(new_url);

                        r = pull_job_restart(j, new_url);
                        if (r < 0)
                                return pull_job_finish(j, r);

                        return 0;
                }

                /* if this didn't work, handle like any other error below */
        }

        if (result != CURLE_OK)
                return pull_job_finish(j, log_error_errno(SYNTHETIC_ERRNO(EIO), "Transfer failed: %s", sym_curl_easy_strerror(result)));

        if (STRCASE_IN_SET(scheme, "HTTP", "HTTPS")) {
                long status;

                code = sym_curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
                if (code != CURLE_OK)
                        return pull_job_finish(j, log_error_errno(SYNTHETIC_ERRNO(EIO), "Failed to retrieve response code: %s", sym_curl_easy_strerror(code)));

                if (http_status_redirect(status)) {
                        r = pull_job_follow_redirect(j, curl);
                        if (r < 0)
                                return pull_job_finish(j, r);

                        return 0;
                }

                if (http_status_etag_exists(status)) {
                        log_info("Image already downloaded. Skipping download.");
                        j->etag_exists = true;
                        return pull_job_finish(j, /* ret= */ 0);
                } else if (http_status_need_authentication(status)) {
                        log_info("Access to image requires authentication.");
                        return pull_job_finish(j, -ENOKEY);
                } else if (status >= 300) {

                        if (status == 404 && j->on_not_found) {
                                _cleanup_free_ char *new_url = NULL;

                                /* This resource wasn't found, but the implementer wants to maybe let us know a new URL, query for it. */
                                r = j->on_not_found(j, &new_url);
                                if (r < 0)
                                        return pull_job_finish(j, r);

                                if (r > 0) { /* A new url to use */
                                        assert(new_url);

                                        r = pull_job_restart(j, new_url);
                                        if (r < 0)
                                                return pull_job_finish(j, r);

                                        code = sym_curl_easy_getinfo(curl_slot_get_easy(j->slot), CURLINFO_RESPONSE_CODE, &status);
                                        if (code != CURLE_OK)
                                                return pull_job_finish(j, log_error_errno(SYNTHETIC_ERRNO(EIO), "Failed to retrieve response code: %s", sym_curl_easy_strerror(code)));

                                        if (status == 0)
                                                return 0;
                                }
                        }

                        return pull_job_finish(j, log_notice_errno(
                                        status == 404 ? SYNTHETIC_ERRNO(ENOMEDIUM) : SYNTHETIC_ERRNO(EIO), /* Make the most common error recognizable */
                                        "HTTP request to %s failed with code %li.", j->url, status));
                } else if (status < 200)
                        return pull_job_finish(j, log_error_errno(SYNTHETIC_ERRNO(EIO), "HTTP request to %s finished with unexpected code %li.", j->url, status));
        }

        return pull_job_complete(j, /* early= */ false);
}

static bool pull_job_http_status_ok(PullJob *j) {
        long status;

        assert(j);

        /* Returns false if this is an HTTP transfer and the response so far isn't a 2xx one */

        if (!j->slot)
                return true;

        if (sym_curl_easy_getinfo(curl_slot_get_easy(j->slot), CURLINFO_RESPONSE_CODE, &status) != CURLE_OK)
                return true;

        return status == 0 || http_status_ok(status);
}

static int pull_job_detect_compression(PullJob *j) {
        int r;

        assert(j);

        if (j->compression >= 0) {
                /* The body of an HTTP error response (e.g. a 404 page) is not encoded with the algorithm we
                 * expect, hence don't feed it into the decompressor, but drop it. The job will fail with the
                 * HTTP error once the transfer finished. */
                if (!pull_job_http_status_ok(j)) {
                        iovec_done(&j->payload);
                        return 0;
                }

                /* We were told which algorithm to expect, hence don't guess from the data, but strictly use
                 * that one. */
                r = decompressor_force(&j->compress, j->compression);
                if (r < 0)
                        return log_error_errno(r, "Failed to initialize decompressor: %m");

                log_debug("Using configured compression: %s", compression_to_string(j->compression));
                return pull_job_begin_running(j);
        }

        r = decompressor_detect(&j->compress, j->payload.iov_base, j->payload.iov_len);
        if (r < 0)
                return log_error_errno(r, "Failed to initialize compressor: %m");
        if (r == 0)
                return 0;

        log_debug("Stream is compressed: %s", compression_to_string(compressor_type(j->compress)));

        return pull_job_begin_running(j);
}

static int pull_job_process_data(PullJob *j, const void *p, size_t sz) {
        int r;

        assert(j);
        assert(p || sz == 0);

        /* Feeds a chunk of downloaded data into the job, regardless of the transport it arrived through */

        switch (j->state) {

        case PULL_JOB_ANALYZING:
                /* Let's first check what it actually is */
                if (!iovec_append(&j->payload, &IOVEC_MAKE((void*) p, sz)))
                        return log_oom();

                return pull_job_detect_compression(j);

        case PULL_JOB_RUNNING:
                r = pull_job_write_compressed(j, &IOVEC_MAKE((void*) p, sz));
                if (r < 0)
                        return r;

                /* Once we have the requested source range, there's no need to download (and decode) the
                 * rest, unless we need the checksum of the whole download. Don't do this for HTTP error
                 * responses though, whose body is not what we asked for: such a transfer has to run to
                 * its end, so that it fails with the HTTP error. */
                if (pull_job_http_status_ok(j) && pull_job_source_range_done(j)) {
                        log_debug("Acquired requested range of %s, ending transfer.", pull_job_description(j));
                        return pull_job_complete(j, /* early= */ true);
                }

                return 0;

        case PULL_JOB_DONE:
        case PULL_JOB_FAILED:
                return -ESTALE;

        default:
                assert_not_reached();
        }
}

static size_t pull_job_write_callback(void *contents, size_t size, size_t nmemb, void *userdata) {
        PullJob *j = ASSERT_PTR(userdata);
        size_t sz = size * nmemb;
        int r;

        assert(contents);

        /* We follow redirects ourselves, and the body of a redirect response is not what we asked for (but
         * typically a short HTML page pointing to the new location), hence drop it */
        long status;
        if (sym_curl_easy_getinfo(curl_slot_get_easy(j->slot), CURLINFO_RESPONSE_CODE, &status) != CURLE_OK)
                status = 0;

        if (http_status_redirect(status))
                return sz;

        /* If the server replied with partial content we must know where it starts. (If it replied with the
         * full content instead, we cut out the range ourselves.) */
        if (j->range_requested && !j->range_applied && status == 206) {
                pull_job_finish(j, log_error_errno(SYNTHETIC_ERRNO(EPROTO),
                                                   "Server returned partial content without range information for %s, refusing.",
                                                   pull_job_description(j)));
                return 0;
        }

        r = pull_job_process_data(j, contents, sz);
        if (r < 0) {
                pull_job_finish(j, r);
                return 0;
        }

        /* If we are done already (because we have everything we need), abort the transfer */
        if (PULL_JOB_IS_COMPLETE(j))
                return 0;

        return sz;
}

static bool pull_job_content_range_ok(PullJob *j, uint64_t start, uint64_t end, uint64_t total) {
        assert(j);

        /* Checks whether the range the server returned is the one we asked for */

        if (!j->range_requested || start != j->source_offset)
                return false;

        /* For an open-ended request the server must return everything up to the end of the source,
         * which we can only tell if it tells us the total size */
        if (j->source_size == UINT64_MAX)
                return total != UINT64_MAX && end == total - 1;

        /* For a closed range it must not return more than we asked for. (If it returns less, because the
         * source is shorter, we'll notice once the download finished.) */
        return end <= j->source_offset + j->source_size - 1;
}

static size_t pull_job_header_callback(void *contents, size_t size, size_t nmemb, void *userdata) {
        _cleanup_free_ char *length = NULL, *last_modified = NULL, *etag = NULL, *ct = NULL;
        size_t sz = size * nmemb;
        PullJob *j = ASSERT_PTR(userdata);
        CURLcode code;
        long status;
        int r;

        assert(contents);

        if (IN_SET(j->state, PULL_JOB_DONE, PULL_JOB_FAILED)) {
                r = -ESTALE;
                goto fail;
        }

        assert(j->state == PULL_JOB_ANALYZING);

        code = sym_curl_easy_getinfo(curl_slot_get_easy(j->slot), CURLINFO_RESPONSE_CODE, &status);
        if (code != CURLE_OK) {
                r = log_error_errno(SYNTHETIC_ERRNO(EIO), "Failed to retrieve response code: %s", sym_curl_easy_strerror(code));
                goto fail;
        }

        if (http_status_need_authentication(status)) {
                _cleanup_free_ char *challenge = NULL;

                r = curl_header_strdup(contents, sz, "WWW-Authenticate:", &challenge);
                if (r < 0) {
                        log_oom();
                        goto fail;
                }
                if (r > 0)
                        free_and_replace(j->authentication_challenge, challenge);
                return sz;
        }

        if (status == 206) {
                _cleanup_free_ char *range = NULL;

                r = curl_header_strdup(contents, sz, "Content-Range:", &range);
                if (r < 0) {
                        log_oom();
                        goto fail;
                }
                if (r > 0) {
                        /* The server sent us only the range we asked for, hence the data we receive starts
                         * at its beginning rather than at the start of the source. */
                        uint64_t start, end, total;
                        r = parse_content_range(range, &start, &end, &total);
                        if (r == -ENOMEM) {
                                log_oom();
                                goto fail;
                        }
                        if (r < 0 || !pull_job_content_range_ok(j, start, end, total)) {
                                r = log_error_errno(SYNTHETIC_ERRNO(EPROTO), "Server returned unexpected range '%s' for %s, refusing.", range, pull_job_description(j));
                                goto fail;
                        }

                        log_debug("Server honoured range request for %s, starting at offset %" PRIu64 ".", pull_job_description(j), start);
                        j->decoded_total = start;
                        j->range_applied = true;
                        return sz;
                }
        }

        if (http_status_ok(status) || http_status_etag_exists(status)) {
                /* Check Etag on OK and etag exists responses. */

                r = curl_header_strdup(contents, sz, "ETag:", &etag);
                if (r < 0) {
                        log_oom();
                        goto fail;
                }
                if (r > 0) {
                        free_and_replace(j->etag, etag);

                        if (strv_contains(j->old_etags, j->etag)) {
                                log_info("Image already downloaded. Skipping download. (%s)", j->etag);
                                j->etag_exists = true;
                                pull_job_finish(j, /* ret= */ 0);
                                return sz;
                        }

                        return sz;
                }
        }

        if (!http_status_ok(status)) /* Let's ignore the rest here, these requests are probably redirects and
                                      * stuff where the headers aren't interesting to us */
                return sz;

        r = curl_header_strdup(contents, sz, "Content-Length:", &length);
        if (r < 0) {
                log_oom();
                goto fail;
        }
        if (r > 0) {
                (void) safe_atou64(length, &j->content_length);

                if (j->content_length != UINT64_MAX) {
                        if (j->content_length > j->compressed_max) {
                                r = log_error_errno(SYNTHETIC_ERRNO(EFBIG), "Content too large.");
                                goto fail;
                        }

                        if (j->expected_content_length != UINT64_MAX &&
                            j->expected_content_length != j->content_length) {
                                r = log_error_errno(SYNTHETIC_ERRNO(EPROTO), "Content does not have expected size.");
                                goto fail;
                        }

                        log_info("Downloading %s for %s.", FORMAT_BYTES(j->content_length), pull_job_description(j));
                }

                return sz;
        }

        r = curl_header_strdup(contents, sz, "Last-Modified:", &last_modified);
        if (r < 0) {
                log_oom();
                goto fail;
        }
        if (r > 0) {
                (void) curl_parse_http_time(last_modified, &j->mtime);
                return sz;
        }

        r = curl_header_strdup(contents, sz, "Content-Type:", &ct);
        if (r < 0) {
                log_oom();
                goto fail;
        }
        if (r > 0) {
                free_and_replace(j->content_type, ct);
                return sz;
        }

        if (j->on_header) {
                r = j->on_header(j, contents, sz);
                if (r < 0)
                        goto fail;
        }

        return sz;

fail:
        pull_job_finish(j, r);
        return 0;
}

static void pull_job_report_progress(PullJob *j, uint64_t total, uint64_t current) {
        unsigned percent;
        usec_t n;

        assert(j);

        /* Reports download progress, regardless of the transport. 'total' may be UINT64_MAX or zero if the
         * total size is unknown, in which case nothing is reported. */

        if (total <= 0 || total == UINT64_MAX || current > total)
                return;

        percent = ((100 * current) / total);
        n = now(CLOCK_MONOTONIC);

        if (n > j->last_status_usec + USEC_PER_SEC &&
            percent != j->progress_percent &&
            current < total) {

                if (n - j->start_usec > USEC_PER_SEC && current > 0) {
                        usec_t left, done;

                        done = n - j->start_usec;
                        left = (usec_t) (((double) done * (double) total) / current) - done;

                        log_info("Got %u%% of %s. %s left at %s/s.",
                                 percent,
                                 pull_job_description(j),
                                 FORMAT_TIMESPAN(left, USEC_PER_SEC),
                                 FORMAT_BYTES((uint64_t) ((double) current / ((double) done / (double) USEC_PER_SEC))));
                } else
                        log_info("Got %u%% of %s.", percent, pull_job_description(j));

                j->progress_percent = percent;
                j->last_status_usec = n;

                if (j->on_progress)
                        j->on_progress(j);
        }
}

static int pull_job_progress_callback(void *userdata, curl_off_t dltotal, curl_off_t dlnow, curl_off_t ultotal, curl_off_t ulnow) {
        PullJob *j = ASSERT_PTR(userdata);

        if (dltotal <= 0 || dlnow < 0)
                return 0;

        pull_job_report_progress(j, (uint64_t) dltotal, (uint64_t) dlnow);
        return 0;
}

int pull_job_new(
                PullJob **ret,
                const char *url,
                sd_event *event,
                CurlGlue *glue,
                void *userdata) {

        _cleanup_(pull_job_unrefp) PullJob *j = NULL;
        _cleanup_free_ char *u = NULL;

        assert(url);
        assert(event);
        assert(!glue || curl_glue_get_event(glue) == event);
        assert(ret);

        u = strdup(url);
        if (!u)
                return -ENOMEM;

        j = new(PullJob, 1);
        if (!j)
                return -ENOMEM;

        *j = (PullJob) {
                .state = PULL_JOB_INIT,
                .disk_fd = -EBADF,
                .compression = _COMPRESSION_INVALID,
                .close_disk_fd = true,
                .provider_fd = -EBADF,
                .userdata = userdata,
                .event = sd_event_ref(event),
                .glue = glue,
                .content_length = UINT64_MAX,
                .start_usec = now(CLOCK_MONOTONIC),
                .compressed_max = 64LLU * 1024LLU * 1024LLU * 1024LLU, /* 64GB safety limit */
                .uncompressed_max = 64LLU * 1024LLU * 1024LLU * 1024LLU, /* 64GB safety limit */
                .url = TAKE_PTR(u),
                .offset = UINT64_MAX,
                .source_size = UINT64_MAX,
                .sync = true,
                .source_xattrs = true,
                .expected_content_length = UINT64_MAX,
        };

        *ret = TAKE_PTR(j);

        return 0;
}

int pull_job_add_request_header(PullJob *j, const char *hdr) {
        assert(j);
        assert(hdr);

        if (j->request_header) {
                struct curl_slist *l;

                l = sym_curl_slist_append(j->request_header, hdr);
                if (!l)
                        return -ENOMEM;

                j->request_header = l;
        } else {
                j->request_header = curl_slist_new(hdr, NULL);
                if (!j->request_header)
                        return -ENOMEM;
        }

        return 0;
}

static int pull_job_provider_on_io(sd_event_source *s, int fd, uint32_t revents, void *userdata) {
        PullJob *j = ASSERT_PTR(userdata);
        uint8_t buffer[32 * 1024];
        ssize_t n;
        int r;

        assert(fd >= 0);

        n = read(fd, buffer, sizeof(buffer));
        if (n < 0) {
                if (ERRNO_IS_TRANSIENT(errno))
                        return 0;

                return pull_job_finish(j, log_error_errno(errno, "Failed to read from resource provider for %s: %m", j->url));
        }
        if (n == 0) /* EOF: the provider has sent everything */
                return pull_job_complete(j, /* early= */ false);

        r = pull_job_process_data(j, buffer, (size_t) n);
        if (r < 0)
                return pull_job_finish(j, r);
        if (PULL_JOB_IS_COMPLETE(j)) /* We have everything we need already */
                return 0;

        pull_job_report_progress(j, pull_job_content_length_effective(j), j->written_compressed);
        return 0;
}

static int pull_job_provider_on_upgrade(sd_varlink *link, int input_fd, int output_fd, void *userdata) {
        _cleanup_close_ int in = input_fd, out = output_fd; /* We own these now */
        PullJob *j = ASSERT_PTR(userdata);
        int r;

        assert(link);

        if (IN_SET(j->state, PULL_JOB_DONE, PULL_JOB_FAILED))
                return 0;

        /* The provider accepted the request, from now on the connection carries the raw resource data. We
         * only ever read from it, hence close the output side right-away. */
        out = safe_close(out);

        r = fd_nonblock(in, /* nonblock= */ true);
        if (r < 0)
                return pull_job_finish(j, log_error_errno(r, "Failed to make resource provider connection non-blocking: %m"));

        r = sd_event_add_io(j->event, &j->provider_source, in, EPOLLIN, pull_job_provider_on_io, j);
        if (r < 0)
                return pull_job_finish(j, log_error_errno(r, "Failed to add resource provider connection to event loop: %m"));

        (void) sd_event_source_set_description(j->provider_source, "pull-provider-io");

        j->provider_fd = TAKE_FD(in);
        return 0;
}

static int pull_job_provider_on_reply(
                sd_varlink *link,
                sd_json_variant *parameters,
                const char *error_id,
                sd_varlink_reply_flags_t flags,
                void *userdata) {

        PullJob *j = ASSERT_PTR(userdata);
        int r;

        assert(link);

        if (IN_SET(j->state, PULL_JOB_DONE, PULL_JOB_FAILED))
                return 0;

        if (error_id) {
                if (streq(error_id, "io.systemd.ResourceProvider.NoSuchResource")) {

                        if (j->on_not_found) {
                                _cleanup_free_ char *new_url = NULL;

                                /* This resource wasn't found, but the implementer wants to maybe let us know a new URL, query for it. */
                                r = j->on_not_found(j, &new_url);
                                if (r < 0)
                                        return pull_job_finish(j, r);
                                if (r > 0) { /* A new url to use */
                                        assert(new_url);

                                        r = pull_job_restart(j, new_url);
                                        if (r < 0)
                                                return pull_job_finish(j, r);

                                        return 0;
                                }
                        }

                        return pull_job_finish(j, log_notice_errno(SYNTHETIC_ERRNO(ENOMEDIUM), "Resource provider request for %s failed: resource does not exist.", j->url));
                }

                return pull_job_finish(j, log_error_errno(SYNTHETIC_ERRNO(EIO), "Resource provider request for %s failed: %s", j->url, error_id));
        }

        /* The provider may announce the size of the resource, which we use for progress reporting and to detect truncation */
        struct {
                uint64_t size;
        } p = {
                .size = UINT64_MAX,
        };

        static const sd_json_dispatch_field dispatch_table[] = {
                { "size", _SD_JSON_VARIANT_TYPE_INVALID, sd_json_dispatch_uint64, voffsetof(p, size), 0 },
                {},
        };

        r = sd_json_dispatch(parameters, dispatch_table, SD_JSON_LOG|SD_JSON_ALLOW_EXTENSIONS, &p);
        if (r < 0)
                return pull_job_finish(j, log_error_errno(r, "Resource provider returned invalid reply for %s: %m", j->url));

        if (p.size != UINT64_MAX) {
                j->content_length = p.size;

                uint64_t cl = pull_job_content_length_effective(j);
                if (cl != UINT64_MAX && cl > j->compressed_max)
                        return pull_job_finish(j, log_error_errno(SYNTHETIC_ERRNO(EFBIG), "Resource too large: %" PRIu64 " bytes.", cl));
        }

        /* The upgrade callback is invoked next, and takes it from there */
        return 0;
}

static int pull_job_begin_provider(PullJob *j) {
        _cleanup_free_ char *socket_path = NULL, *resource = NULL;
        int r;

        assert(j);

        /* Transport for "provider:[/path/to/socket]/resource" URLs: connect to the specified Varlink service,
         * request the resource with a protocol upgrade, and then read the raw data from the connection. */

        r = provider_url_parse(j->url, &socket_path, &resource);
        if (r < 0)
                return log_error_errno(r, "Failed to parse provider URL '%s': %m", j->url);

        _cleanup_(sd_varlink_unrefp) sd_varlink *vl = NULL;
        r = sd_varlink_connect_address(&vl, socket_path);
        if (r < 0)
                return log_error_errno(r, "Failed to connect to resource provider '%s': %m", socket_path);

        (void) sd_varlink_set_description(vl, socket_path);
        sd_varlink_set_userdata(vl, j);

        r = sd_varlink_attach_event(vl, j->event, SD_EVENT_PRIORITY_NORMAL);
        if (r < 0)
                return log_error_errno(r, "Failed to attach resource provider connection to event loop: %m");

        r = sd_varlink_bind_reply(vl, pull_job_provider_on_reply);
        if (r < 0)
                return log_error_errno(r, "Failed to bind reply callback: %m");

        r = sd_varlink_bind_upgrade(vl, pull_job_provider_on_upgrade);
        if (r < 0)
                return log_error_errno(r, "Failed to bind upgrade callback: %m");

        r = sd_varlink_invoke_and_upgradebo(
                        vl,
                        "io.systemd.ResourceProvider.AcquireResource",
                        SD_JSON_BUILD_PAIR_STRING("name", resource));
        if (r < 0)
                return log_error_errno(r, "Failed to request resource '%s' from '%s': %m", resource, socket_path);

        log_debug("Requesting resource '%s' from resource provider '%s'.", resource, socket_path);

        j->provider_link = TAKE_PTR(vl);
        j->state = PULL_JOB_ANALYZING;

        return 0;
}

static int pull_job_apply_pinned_public_key(const char *url, CURL *easy) {
        int r;

        assert(url);
        assert(easy);

        /* Allows authenticating servers by their public key instead of via the PKI, for example servers
         * with ephemeral self-signed certificates such as systemd-storagetm's. For now this is only
         * available via an environment variable, as it is not clear yet whether and how to support this
         * officially. Takes one or more pins in curl's format, i.e. "sha256//" followed by the Base64
         * encoded SHA256 digest of the DER encoded SubjectPublicKeyInfo, separated by ";". */

        const char *pins = empty_to_null(secure_getenv("SYSTEMD_PULL_PINNED_PUBLIC_KEY"));
        if (!pins)
                return 0;

        /* Only HTTPS can authenticate the server by its key, hence don't silently download from anything
         * else without the authentication that was asked for. Note that this is checked for each request,
         * i.e. also for the locations we are redirected to. */
        if (!startswith_no_case(url, "https://"))
                return log_error_errno(SYNTHETIC_ERRNO(EPROTONOSUPPORT),
                                       "Pinned public key specified via $SYSTEMD_PULL_PINNED_PUBLIC_KEY, but URL '%s' is not HTTPS, refusing.", url);

        /* curl also accepts paths to key files here, but we only accept digests */
        _cleanup_strv_free_ char **l = strv_split(pins, ";");
        if (!l)
                return log_oom();

        STRV_FOREACH(i, l) {
                _cleanup_(iovec_done) struct iovec digest = {};

                const char *b64 = startswith(*i, "sha256//");
                if (!b64)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Pinned public key '%s' in $SYSTEMD_PULL_PINNED_PUBLIC_KEY lacks 'sha256//' prefix, refusing.", *i);

                r = unbase64mem(b64, &digest.iov_base, &digest.iov_len);
                if (r == -ENOMEM)
                        return log_oom();
                if (r < 0 || digest.iov_len != SHA256_DIGEST_SIZE)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Pinned public key '%s' in $SYSTEMD_PULL_PINNED_PUBLIC_KEY is not a valid SHA256 digest, refusing.", *i);
        }

        if (sym_curl_easy_setopt(easy, CURLOPT_PINNEDPUBLICKEY, pins) != CURLE_OK)
                return log_error_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "Failed to set pinned public key, libcurl might lack support for it.");

        /* The pinned key authenticates the server, not the PKI, hence don't validate the certificate chain
         * nor the host name the certificate is for: such servers usually use self-signed certificates. */
        if (sym_curl_easy_setopt(easy, CURLOPT_SSL_VERIFYPEER, 0L) != CURLE_OK ||
            sym_curl_easy_setopt(easy, CURLOPT_SSL_VERIFYHOST, 0L) != CURLE_OK)
                return -EIO;

        log_debug("Authenticating server by pinned public key, not via PKI.");
        return 0;
}

static int pull_job_append_http_headers(PullJob *j, const char *url, struct curl_slist **list) {
        int r;

        assert(j);
        assert(url);
        assert(list);

        if (strv_isempty(j->http_headers))
                return 0;

        /* The additional header fields might carry credentials, hence only send them to the origin they
         * are intended for, and never to whatever a redirect points to. */
        _cleanup_free_ char *origin = NULL;
        r = http_url_get_origin(url, &origin);
        if (r < 0 && r != -EINVAL)
                return r;
        if (r == -EINVAL || !streq(origin, j->http_headers_origin)) {
                log_debug("Not sending additional HTTP header fields to %s, as it is not of origin %s.", url, j->http_headers_origin);
                return 0;
        }

        STRV_FOREACH_PAIR(a, b, j->http_headers) {
                /* curl drops a header field if it is specified without value ("Name:"), and expects the
                 * "Name;" syntax for fields with an empty value instead. */
                _cleanup_(erase_and_freep) char *f = isempty(*b) ? strjoin(*a, ";") : strjoin(*a, ": ", *b);
                if (!f)
                        return -ENOMEM;

                r = curl_append_to_header(list, STRV_MAKE(f));
                if (r < 0)
                        return r;
        }

        return 0;
}

int pull_job_begin(PullJob *j) {
        int r;

        assert(j);

        if (j->state != PULL_JOB_INIT)
                return -EBUSY;

        if (provider_url_is_valid(j->url))
                return pull_job_begin_provider(j);

        /* Everything else is transported via curl */
        assert(j->glue);

        /* If we have been redirected (and follow redirects ourselves), talk to the new location */
        const char *url = j->redirect_url ?: j->url;

        _cleanup_(curl_easy_cleanupp) CURL *easy = NULL;
        r = curl_glue_make(&easy, url);
        if (r < 0)
                return r;

        /* Build the list of header fields for this specific request from scratch, so that per-request fields
         * don't accumulate if the job is restarted */
        _cleanup_(curl_slist_free_allp) struct curl_slist *header = NULL;
        for (struct curl_slist *i = j->request_header; i; i = i->next) {
                r = curl_append_to_header(&header, STRV_MAKE(i->data));
                if (r < 0)
                        return r;
        }

        if (!strv_isempty(j->old_etags)) {
                _cleanup_free_ char *cc = NULL, *hdr = NULL;

                cc = strv_join(j->old_etags, ", ");
                if (!cc)
                        return -ENOMEM;

                hdr = strjoin("If-None-Match: ", cc);
                if (!hdr)
                        return -ENOMEM;

                r = curl_append_to_header(&header, STRV_MAKE(hdr));
                if (r < 0)
                        return r;
        }

        r = pull_job_append_http_headers(j, url, &header);
        if (r < 0)
                return r;

        if (header) {
                if (sym_curl_easy_setopt(easy, CURLOPT_HTTPHEADER, header) != CURLE_OK)
                        return -EIO;
        }

        /* Always follow redirects ourselves, never let curl do it: curl would send our additional header
         * fields to wherever a redirect points to, while we only send them to the origin they are intended
         * for, see pull_job_append_http_headers(). */
        if (sym_curl_easy_setopt(easy, CURLOPT_FOLLOWLOCATION, 0L) != CURLE_OK)
                return -EIO;

        r = pull_job_apply_pinned_public_key(url, easy);
        if (r < 0)
                return r;

        /* If we only need a range of the data, let's ask the server for just that. This is only possible if
         * the data is not encoded (as we cannot decode from the middle of a stream), and if we don't have to
         * verify the download as a whole. Only do this for HTTP, where we can tell from the response whether
         * the server complied, and fall back to cutting out the range ourselves if it did not. */
        if (j->allow_range_request &&
            j->compression == COMPRESSION_NONE &&
            (j->source_offset > 0 || j->source_size != UINT64_MAX) &&
            j->source_size != 0 &&
            http_url_is_valid(j->url)) {
                _cleanup_free_ char *range = NULL;

                if (j->source_size == UINT64_MAX)
                        r = asprintf(&range, "%" PRIu64 "-", j->source_offset);
                else
                        r = asprintf(&range, "%" PRIu64 "-%" PRIu64, j->source_offset, j->source_offset + j->source_size - 1);
                if (r < 0)
                        return -ENOMEM;

                if (sym_curl_easy_setopt(easy, CURLOPT_RANGE, range) != CURLE_OK)
                        return -EIO;

                log_debug("Requesting range %s of %s.", range, pull_job_description(j));
                j->range_requested = true;
        }

        if (sym_curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, pull_job_write_callback) != CURLE_OK)
                return -EIO;

        if (sym_curl_easy_setopt(easy, CURLOPT_WRITEDATA, j) != CURLE_OK)
                return -EIO;

        if (sym_curl_easy_setopt(easy, CURLOPT_HEADERFUNCTION, pull_job_header_callback) != CURLE_OK)
                return -EIO;

        if (sym_curl_easy_setopt(easy, CURLOPT_HEADERDATA, j) != CURLE_OK)
                return -EIO;

        if (sym_curl_easy_setopt(easy, CURLOPT_XFERINFOFUNCTION, pull_job_progress_callback) != CURLE_OK)
                return -EIO;

        if (sym_curl_easy_setopt(easy, CURLOPT_XFERINFODATA, j) != CURLE_OK)
                return -EIO;

        if (sym_curl_easy_setopt(easy, CURLOPT_NOPROGRESS, 0L) != CURLE_OK)
                return -EIO;

        r = curl_glue_perform_async(j->glue, easy, pull_job_curl_on_finished, j, &j->slot);
        if (r < 0)
                return r;
        TAKE_PTR(easy);

        /* The header list needs to stay around as long as the request is running */
        if (j->request_header_effective)
                sym_curl_slist_free_all(j->request_header_effective);
        j->request_header_effective = TAKE_PTR(header);

        j->state = PULL_JOB_ANALYZING;

        return 0;
}

int pull_job_set_accept(PullJob *j, char * const *l) {
        assert(j);

        if (strv_isempty(l))
                return 0;

        _cleanup_free_ char *joined = strv_join(l, ", ");
        if (!joined)
                return -ENOMEM;

        _cleanup_free_ char *f = strjoin("Accept: ", joined);
        if (!f)
                return -ENOMEM;

        return pull_job_add_request_header(j, f);
}

int pull_job_set_bearer_token(PullJob *j, const char *token) {
        assert(j);
        assert(token);

        /* The token is intended for the server the job talks to, hence bind it to its origin, so that it is
         * not sent to wherever a redirect points to (e.g. a CDN serving the blobs of an OCI registry) */
        _cleanup_(erase_and_freep) char *v = strjoin("Bearer ", token);
        if (!v)
                return -ENOMEM;

        return pull_job_set_http_headers(j, STRV_MAKE("Authorization", v), j->url);
}

int pull_job_set_http_headers(PullJob *j, char * const *headers, const char *origin_url) {
        int r;

        assert(j);
        assert(origin_url);

        /* Configures additional HTTP header fields to send, but only in requests to the origin of the
         * specified URL. (This is typically the URL of the main download, also for auxiliary jobs.) Fields
         * that are already configured are replaced. All fields of a job must be bound to the same origin. */

        if (strv_isempty(headers))
                return 0;

        _cleanup_free_ char *origin = NULL;
        r = http_url_get_origin(origin_url, &origin);
        if (r == -EINVAL) {
                log_debug("Not an HTTP URL, not sending additional HTTP header fields: %s", origin_url);
                return 0;
        }
        if (r < 0)
                return r;

        if (j->http_headers_origin && !streq(j->http_headers_origin, origin))
                return -EXDEV;

        _cleanup_strv_free_erase_ char **l = strv_copy(j->http_headers);
        if (!l && j->http_headers)
                return -ENOMEM;

        STRV_FOREACH_PAIR(a, b, headers) {
                bool found = false;

                STRV_FOREACH_PAIR(c, d, l)
                        if (strcaseeq(*a, *c)) {
                                /* The value might be a credential, hence erase the old one */
                                char *t = strdup(*b);
                                if (!t)
                                        return -ENOMEM;

                                erase_and_free(*d);
                                *d = t;

                                found = true;
                                break;
                        }

                if (!found) {
                        r = strv_extend_many(&l, *a, *b);
                        if (r < 0)
                                return r;
                }
        }

        free_and_replace_full(j->http_headers, l, strv_free_erase);
        free_and_replace(j->http_headers_origin, origin);

        return 0;
}
