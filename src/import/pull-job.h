/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <sys/stat.h>
#include <sys/uio.h>

#include "compress.h"
#include "import-common.h"
#include "pull-forward.h"

typedef enum PullJobState {
        PULL_JOB_INIT,
        PULL_JOB_ANALYZING, /* Still reading into ->payload, to figure out what we have */
        PULL_JOB_RUNNING,   /* Writing to destination */
        PULL_JOB_DONE,
        PULL_JOB_FAILED,
        _PULL_JOB_STATE_MAX,
        _PULL_JOB_STATE_INVALID = -EINVAL,
} PullJobState;

#define PULL_JOB_IS_COMPLETE(j) (IN_SET((j)->state, PULL_JOB_DONE, PULL_JOB_FAILED))

typedef struct PullJob {
        PullJobState state;
        int error;

        char *url;

        void *userdata;
        free_func_t free_userdata;

        char *description;

        PullJobFinished on_finished;
        PullJobOpenDisk on_open_disk;
        PullJobHeader on_header;
        PullJobProgress on_progress;
        PullJobNotFound on_not_found;

        sd_event *event;
        CurlGlue *glue; /* May be NULL if the URL is transported via a resource provider rather than curl */
        CurlSlot *slot;
        struct curl_slist *request_header;
        struct curl_slist *request_header_effective; /* The above, plus per-request fields, as passed to curl */

        /* Additional HTTP header fields (as name/value pairs) to send, but only to the origin they are
         * intended for. We follow HTTP redirects ourselves, so that we can leave them out when redirected
         * elsewhere. */
        char **http_headers;
        char *http_headers_origin;

        /* The URL we have been redirected to (if any), and how often */
        char *redirect_url;
        unsigned n_redirects;

        /* For provider:[…]/… URLs, which are transported via a Varlink connection instead of curl */
        sd_varlink *provider_link;
        int provider_fd;
        sd_event_source *provider_source;

        char *etag;
        char **old_etags;
        bool etag_exists;

        uint64_t content_length;
        uint64_t written_compressed;
        uint64_t written_uncompressed;
        uint64_t offset;

        /* The range of the decoded data to write out (anything before and after it is dropped), and the
         * number of decoded bytes seen so far, including the dropped ones */
        uint64_t source_offset;
        uint64_t source_size;
        uint64_t decoded_total;

        /* Whether we may ask an HTTP server for just the source range (i.e. if the data is not encoded and
         * the download needs not be verified as a whole), whether we did, and whether the server complied */
        bool allow_range_request;
        bool range_requested;
        bool range_applied;

        uint64_t uncompressed_max;
        uint64_t compressed_max;

        uint64_t expected_content_length;

        struct iovec payload;

        int disk_fd;
        bool close_disk_fd;
        struct stat disk_stat;

        usec_t mtime;
        char *content_type;

        Compression compression; /* the algorithm to decompress with, or _COMPRESSION_INVALID to detect it from the data */
        Compressor *compress;

        unsigned progress_percent;
        usec_t start_usec;
        usec_t last_status_usec;

        bool calc_checksum;
        EVP_MD_CTX *checksum_ctx;

        /* For checksum jobs: the file name of the download to verify, to derive the names of alternative
         * checksum files to try from */
        char *main_filename;

        /* For UAPI.16 manifest jobs: the certificates to verify the inline signature with */
        X509 **uapi16_certificates;
        size_t n_uapi16_certificates;

        struct iovec checksum;
        struct iovec expected_checksum;

        ImportDigest decoded_digest; /* digest of the decoded data, to verify if enabled */

        bool sync;
        bool source_xattrs; /* Record source URL and ETag in user.source_url/user.source_etag xattrs */
        bool force_memory;
        bool zero_fill;

        char *authentication_challenge;
} PullJob;

int pull_job_new(PullJob **ret, const char *url, sd_event *event, CurlGlue *glue, void *userdata);
PullJob* pull_job_unref(PullJob *job);

int pull_job_begin(PullJob *j);

void pull_job_close_disk_fd(PullJob *j);

int pull_job_add_request_header(PullJob *j, const char *hdr);
int pull_job_set_accept(PullJob *j, char * const *l);
int pull_job_set_bearer_token(PullJob *j, const char *token);
int pull_job_set_http_headers(PullJob *j, char * const *headers, const char *origin_url);

int pull_job_restart(PullJob *j, const char *new_url);

/* The size of the resource, if known (from the Content-Length or from what we were told to expect), UINT64_MAX otherwise */
uint64_t pull_job_content_length_effective(PullJob *j);

DEFINE_TRIVIAL_CLEANUP_FUNC(PullJob*, pull_job_unref);
