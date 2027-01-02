/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <unistd.h>

#include "sd-id128.h"

#include "alloc-util.h"
#include "copy.h"
#include "dirent-util.h"
#include "escape.h"
#include "fd-util.h"
#include "fileio.h"
#include "hexdecoct.h"
#include "io-util.h"
#include "iovec-util.h"
#include "log.h"
#include "memfd-util.h"
#include "memory-util.h"
#include "os-util.h"
#include "path-util.h"
#include "pidref.h"
#include "process-util.h"
#include "pull-common.h"
#include "pull-job.h"
#include "rm-rf.h"
#include "siphash24.h"
#include "string-util.h"
#include "strv.h"
#include "tmpfile-util.h"
#include "uapi16-manifest.h"
#include "web-util.h"

#define FILENAME_ESCAPE "/.#\"\'"

/* The VOA context (see voa-util.h) the certificates to verify UAPI.16 manifests with are looked up in */
#define IMPORT_VOA_CONTEXT "import"
#define HASH_URL_THRESHOLD_LENGTH (_POSIX_PATH_MAX - 16)

int pull_find_old_etags(
                const char *url,
                const char *image_root,
                int dt,
                const char *prefix,
                const char *suffix,
                char ***etags) {

        int r;

        assert(url);
        assert(image_root);
        assert(etags);

        _cleanup_free_ char *escaped_url = xescape(url, FILENAME_ESCAPE);
        if (!escaped_url)
                return -ENOMEM;

        _cleanup_closedir_ DIR *d = opendir(image_root);
        if (!d) {
                if (errno == ENOENT) {
                        *etags = NULL;
                        return 0;
                }

                return -errno;
        }

        _cleanup_strv_free_ char **ans = NULL;

        FOREACH_DIRENT_ALL(de, d, return -errno) {
                _cleanup_free_ char *u = NULL;
                const char *a, *b;

                if (de->d_type != DT_UNKNOWN &&
                    de->d_type != dt)
                        continue;

                if (prefix) {
                        a = startswith(de->d_name, prefix);
                        if (!a)
                                continue;
                } else
                        a = de->d_name;

                a = startswith(a, escaped_url);
                if (!a)
                        continue;

                a = startswith(a, ".");
                if (!a)
                        continue;

                if (suffix) {
                        b = endswith(de->d_name, suffix);
                        if (!b)
                                continue;
                } else
                        b = strchr(de->d_name, 0);

                if (a >= b)
                        continue;

                ssize_t l = cunescape_length(a, b - a, /* flags= */ 0, &u);
                if (l < 0) {
                        assert(l >= INT8_MIN);
                        return l;
                }

                if (!http_etag_is_valid(u))
                        continue;

                r = strv_consume(&ans, TAKE_PTR(u));
                if (r < 0)
                        return r;
        }

        *etags = TAKE_PTR(ans);

        return 0;
}

static int hash_url(const char *url, char **ret) {
        uint64_t h;
        static const sd_id128_t k = SD_ID128_ARRAY(df,89,16,87,01,cc,42,30,98,ab,4a,19,a6,a5,63,4f);

        assert(url);

        h = siphash24(url, strlen(url), k.bytes);
        if (asprintf(ret, "%"PRIx64, h) < 0)
                return -ENOMEM;

        return 0;
}

static int keyring_add_if_exists(char ***keyrings, const char *path) {
        assert(keyrings);
        assert(path);

        if (access(path, F_OK) < 0) {
                if (errno != ENOENT)
                        log_warning_errno(errno,
                                          "Failed to check if keyring '%s' exists, ignoring: %m",
                                          path);

                return 0;
        }

        return strv_extend(keyrings, path);
}

int pull_make_path(const char *url, const char *etag, const char *image_root, const char *prefix, const char *suffix, char **ret) {
        _cleanup_free_ char *escaped_url = NULL, *escaped_etag = NULL;
        char *path;

        assert(url);
        assert(image_root);
        assert(ret);

        escaped_url = xescape(url, FILENAME_ESCAPE);
        if (!escaped_url)
                return -ENOMEM;

        if (etag) {
                escaped_etag = xescape(etag, FILENAME_ESCAPE);
                if (!escaped_etag)
                        return -ENOMEM;
        }

        path = strjoin(image_root, "/", strempty(prefix), escaped_url, escaped_etag ? "." : "",
                       strempty(escaped_etag), strempty(suffix));
        if (!path)
                return -ENOMEM;

        /* URLs might make the path longer than the maximum allowed length for a file name.
         * When that happens, a URL hash is used instead. Paths returned by this function
         * can be later used with tempfn_random() which adds 16 bytes to the resulting name. */
        if (strlen(path) >= HASH_URL_THRESHOLD_LENGTH) {
                _cleanup_free_ char *hash = NULL;
                int r;

                free(path);

                r = hash_url(url, &hash);
                if (r < 0)
                        return r;

                path = strjoin(image_root, "/", strempty(prefix), hash, escaped_etag ? "." : "",
                               strempty(escaped_etag), strempty(suffix));
                if (!path)
                        return -ENOMEM;
        }

        *ret = path;
        return 0;
}

int pull_make_auxiliary_job(
                PullJob **ret,
                const char *url,
                int (*strip_suffixes)(const char *name, char **ret),
                const char *suffix,
                ImportVerify verify,
                sd_event *event,
                CurlGlue *glue,
                PullJobOpenDisk on_open_disk,
                PullJobFinished on_finished,
                void *userdata) {

        _cleanup_free_ char *last_component = NULL, *ll = NULL, *auxiliary_url = NULL;
        _cleanup_(pull_job_unrefp) PullJob *job = NULL;
        const char *q;
        int r;

        assert(ret);
        assert(url);
        assert(strip_suffixes);
        assert(event);

        r = import_url_last_component(url, &last_component);
        if (r < 0)
                return r;

        r = strip_suffixes(last_component, &ll);
        if (r < 0)
                return r;

        q = strjoina(ll, suffix);

        r = import_url_change_last_component(url, q, &auxiliary_url);
        if (r < 0)
                return r;

        r = pull_job_new(&job, auxiliary_url, event, glue, userdata);
        if (r < 0)
                return r;

        job->on_open_disk = on_open_disk;
        job->on_finished = on_finished;
        job->compressed_max = job->uncompressed_max = 1ULL * 1024ULL * 1024ULL;
        job->calc_checksum = IN_SET(verify, IMPORT_VERIFY_CHECKSUM, IMPORT_VERIFY_SIGNATURE);

        *ret = TAKE_PTR(job);
        return 0;
}

static bool is_uapi16_manifest_file(const char *fn) {
        /* Returns true if the specified filename refers to a UAPI.16 manifest */

        if (!fn)
                return false;

        return streq(fn, UAPI16_MANIFEST_FILENAME) || uapi16_manifest_filename_is_suffixed(fn);
}

static bool pull_job_is_uapi16_manifest(PullJob *j) {
        _cleanup_free_ char *fn = NULL;

        /* Returns true if the specified job downloads a UAPI.16 manifest, whose signature is inline, and
         * which hence needs no separate signature file */

        if (!j || !j->url)
                return false;

        if (import_url_last_component(j->url, &fn) < 0)
                return false;

        return is_uapi16_manifest_file(fn);
}

bool pull_signature_job_deferred(PullJob *checksum_job, PullJob *signature_job) {
        /* If the checksum job starts out with a UAPI.16 manifest, we only know whether we need the detached
         * signature once it finished, since UAPI.16 manifests carry their signature inline. Otherwise the
         * signature job can be started right away. */

        return checksum_job && signature_job && pull_job_is_uapi16_manifest(checksum_job);
}

int pull_signature_job_begin(PullJob *checksum_job, PullJob **signature_job) {
        int r;

        assert(checksum_job);
        assert(signature_job);

        /* Only do something if the signature job was deferred, see pull_signature_job_deferred() */
        if (!*signature_job || (*signature_job)->state != PULL_JOB_INIT)
                return 0;

        /* UAPI.16 manifests carry their signature inline, hence drop the signature job without ever starting
         * it in that case */
        if (pull_job_is_uapi16_manifest(checksum_job)) {
                *signature_job = pull_job_unref(*signature_job);
                return 0;
        }

        /* If we fell back to SHA256SUMS, go directly for its signature, instead of trying the per-file
         * signature files first, which cannot match. */
        VerificationStyle style;
        r = verification_style_from_url(checksum_job->url, &style);
        if (r < 0)
                return r;
        if (style == VERIFICATION_PER_DIRECTORY) {
                _cleanup_free_ char *url = NULL;

                r = import_url_change_last_component(checksum_job->url, "SHA256SUMS.gpg", &url);
                if (r < 0)
                        return r;

                free_and_replace((*signature_job)->url, url);
        }

        return pull_job_begin(*signature_job);
}

static bool is_checksum_file(const char *fn, ImportFlags flags) {
        /* Returns true if the specified filename refers to a checksum file we grok. If the caller told us
         * explicitly whether it is one, we follow that, otherwise we decide based on the name. */

        assert(!FLAGS_SET(flags, IMPORT_PULL_CHECKSUM_FILE_YES|IMPORT_PULL_CHECKSUM_FILE_NO));

        if (FLAGS_SET(flags, IMPORT_PULL_CHECKSUM_FILE_YES))
                return true;
        if (FLAGS_SET(flags, IMPORT_PULL_CHECKSUM_FILE_NO))
                return false;

        if (!fn)
                return false;

        return streq(fn, "SHA256SUMS") || endswith(fn, ".sha256") || is_uapi16_manifest_file(fn);
}

static SignatureStyle signature_style_from_filename(const char *fn) {
        /* Returns true if the specified filename refers to a signature file we grok */

        if (!fn)
                return _SIGNATURE_STYLE_INVALID;

        if (streq(fn, "SHA256SUMS.gpg"))
                return SIGNATURE_GPG_PER_DIRECTORY;

        if (streq(fn, "SHA256SUMS.asc"))
                return SIGNATURE_ASC_PER_DIRECTORY;

        if (endswith(fn, ".sha256.gpg"))
                return SIGNATURE_GPG_PER_FILE;

        if (endswith(fn, ".sha256.asc"))
                return SIGNATURE_ASC_PER_FILE;

        return _SIGNATURE_STYLE_INVALID;
}

static int pull_job_restart_with_signature_asc(PullJob *j, char **ret) {
        _cleanup_free_ char *last = NULL;
        int r;

        assert(j);
        assert(ret);

        /* PullJobNotFound handler for the detached signature of a checksum file that is the main download:
         * after "<checksum file>.gpg" try "<checksum file>.asc", then give up. */

        r = import_url_last_component(j->url, &last);
        if (r < 0)
                return log_error_errno(r, "Failed to extract filename from URL '%s': %m", j->url);

        char *ext = endswith(last, ".gpg");
        if (!ext) { /* Nothing to do anymore */
                *ret = NULL;
                return 0;
        }

        log_debug("Got 404 for '%s', now trying to get .asc signature instead.", j->url);

        strcpy(ext, ".asc");

        r = import_url_change_last_component(j->url, last, ret);
        if (r < 0)
                return log_error_errno(r, "Failed to replace .gpg suffix: %m");

        return 1;
}

int pull_make_verification_jobs(
                PullJob **ret_checksum_job,
                PullJob **ret_signature_job,
                ImportVerify verify,
                ImportFlags flags,
                const char *url,
                sd_event *event,
                CurlGlue *glue,
                PullJobFinished on_finished,
                void *userdata) {

        _cleanup_(pull_job_unrefp) PullJob *checksum_job = NULL, *signature_job = NULL;
        _cleanup_free_ char *fn = NULL;
        int r;

        assert(ret_checksum_job);
        assert(ret_signature_job);
        assert(verify == _IMPORT_VERIFY_INVALID || verify < _IMPORT_VERIFY_MAX);
        assert(verify == _IMPORT_VERIFY_INVALID || verify >= 0);
        assert(url);
        assert(event);

        /* If verification is turned off, or if the checksum to validate is already specified we don't need
         * to download a checksum file or signature, hence shortcut things */
        if (verify < 0 ||                  /* verification already done (via literal checksum) */
            verify == IMPORT_VERIFY_NO) {  /* verification turned off */
                *ret_checksum_job = *ret_signature_job = NULL;
                return 0;
        }

        r = import_url_last_component(url, &fn);
        if (r == -EADDRNOTAVAIL) {
                /* EADDRNOTAVAIL means there was no last component, which is OK for us, we'll just assume it's
                 * not a checksum/signature file. Unless we are told it is a checksum file, in which case we
                 * need the name to derive the signature file name from. */
                if (FLAGS_SET(flags, IMPORT_PULL_CHECKSUM_FILE_YES))
                        return r;
        } else if (r < 0)
                return r;

        bool checksum_file = is_checksum_file(fn, flags);

        /* Acquire the checksum file if verification or signature verification is requested and the main file
         * to acquire isn't a checksum or signature file anyway */
        if (!checksum_file && signature_style_from_filename(fn) < 0) {
                _cleanup_free_ char *checksum_url = NULL;

                /* Queue jobs for the checksum file for the image. Start with a UAPI.16 manifest, then try
                 * the suse-style checksum (if there's a base filename), then the ubuntu-style one, see
                 * pull_job_restart_with_sha256sum(). If signature verification is requested, UAPI.16
                 * manifests are only useful if certificates to verify them with are installed. If there
                 * are none, skip them, and go directly for the SHA256SUMS flavours, which are verified with
                 * gpg. */

                X509 **certificates = NULL;
                size_t n_certificates = 0;
                CLEANUP_ARRAY(certificates, n_certificates, uapi16_certificates_free);

                /* If the main download itself is named like a UAPI.16 manifest (but was declared not to be a
                 * checksum file), a manifest next to it would be the very same file, hence skip it. */
                bool try_uapi16 = !is_uapi16_manifest_file(fn);
                if (try_uapi16 && verify == IMPORT_VERIFY_SIGNATURE) {
                        /* Failing to load the certificates is not fatal: we can still fall back to the
                         * gpg-signed checksum files. (The failure has been logged already by the loader.) */
                        r = uapi16_load_voa_certificates(XAT_FDROOT, IMPORT_VOA_CONTEXT, &certificates, &n_certificates);
                        if (r < 0) {
                                log_debug_errno(r, "Failed to load certificates for verifying UAPI.16 manifests, not trying to acquire one: %m");
                                try_uapi16 = false;
                        } else if (n_certificates == 0) {
                                log_debug("No certificates for verifying UAPI.16 manifests installed, not trying to acquire one.");
                                try_uapi16 = false;
                        }
                }

                const char *checksum_fn;
                if (try_uapi16)
                        checksum_fn = UAPI16_MANIFEST_FILENAME;
                else if (fn)
                        checksum_fn = strjoina(fn, ".sha256");
                else
                        checksum_fn = "SHA256SUMS";

                r = import_url_change_last_component(url, checksum_fn, &checksum_url);
                if (r < 0)
                        return r;

                r = pull_job_new(&checksum_job, checksum_url, event, glue, userdata);
                if (r < 0)
                        return r;

                /* Keep the certificates around for verifying the manifest, so that we load them only once */
                checksum_job->uapi16_certificates = TAKE_PTR(certificates);
                checksum_job->n_uapi16_certificates = TAKE_GENERIC(n_certificates, size_t, 0);

                r = strdup_to(&checksum_job->main_filename, fn);
                if (r < 0)
                        return r;

                checksum_job->on_finished = on_finished;
                checksum_job->uncompressed_max = checksum_job->compressed_max = 1ULL * 1024ULL * 1024ULL;
                checksum_job->on_not_found = pull_job_restart_with_sha256sum;
        }

        /* Acquire the detached signature file if signature verification is requested. If the checksum job
         * starts out with a UAPI.16 manifest, this job is only started once that one finished, and only if
         * it fell back to a different checksum file, since UAPI.16 manifests carry their signature inline,
         * see pull_signature_job_begin(). UAPI.16 manifests that are the main download (and are treated as
         * checksum files) need no detached signature file either. */
        if (verify == IMPORT_VERIFY_SIGNATURE &&
            signature_style_from_filename(fn) < 0 &&
            !(checksum_file && is_uapi16_manifest_file(fn))) {
                _cleanup_free_ char *signature_url = NULL;
                PullJobNotFound on_not_found;
                const char *suffixed;

                if (checksum_file) {
                        /* If the main download is a checksum file itself, then its detached signature is
                         * named after it, with a .gpg or .asc suffix (in that order). */
                        assert(fn);
                        suffixed = strjoina(fn, ".gpg");
                        on_not_found = pull_job_restart_with_signature_asc;
                } else {
                        if (fn)
                                suffixed = strjoina(fn, ".sha256.asc"); /* Start with the suse-style checksum (if there's a base filename) */
                        else
                                suffixed = "SHA256SUMS.gpg";

                        on_not_found = pull_job_restart_with_signature;
                }

                /* Queue job for the signature file for the image. */
                r = import_url_change_last_component(url, suffixed, &signature_url);
                if (r < 0)
                        return r;

                r = pull_job_new(&signature_job, signature_url, event, glue, userdata);
                if (r < 0)
                        return r;

                signature_job->on_finished = on_finished;
                signature_job->uncompressed_max = signature_job->compressed_max = 1ULL * 1024ULL * 1024ULL;
                signature_job->on_not_found = on_not_found;
        }

        *ret_checksum_job = TAKE_PTR(checksum_job);
        *ret_signature_job = TAKE_PTR(signature_job);
        return 0;
}

static int verify_one(PullJob *checksum_job, PullJob *job, ImportFlags flags) {
        _cleanup_free_ char *fn = NULL;
        int r;

        assert(checksum_job);

        if (!job)
                return 0;

        assert(IN_SET(job->state, PULL_JOB_DONE, PULL_JOB_FAILED));

        /* Don't verify the checksum if we didn't actually successfully download something new */
        if (job->state != PULL_JOB_DONE)
                return 0;
        if (job->error != 0)
                return 0;
        if (job->etag_exists)
                return 0;

        assert(job->calc_checksum);
        assert(iovec_is_set(&job->checksum));

        r = import_url_last_component(job->url, &fn);
        if (r < 0)
                return log_error_errno(r, "Failed to extract filename from URL '%s': %m", job->url);

        if (!filename_is_valid(fn))
                return log_error_errno(SYNTHETIC_ERRNO(EBADMSG),
                                       "Cannot verify checksum, could not determine server-side file name.");

        if (is_checksum_file(fn, flags) || signature_style_from_filename(fn) >= 0 || /* We cannot verify checksum files or signature files with a checksum file */
            streq(job->url, checksum_job->url))                                     /* … nor any file with itself */
                return log_error_errno(SYNTHETIC_ERRNO(ELOOP),
                                       "Cannot verify checksum/signature files via themselves.");

        _cleanup_free_ char *cs = hexmem(job->checksum.iov_base, job->checksum.iov_len);
        if (!cs)
                return log_oom();

        const char *p = NULL;
        FOREACH_STRING(separator,
                       " *", /* separator for binary mode */
                       "  ", /* separator for text mode */
                       " "   /* non-standard separator used by linuxcontainers.org */) {
                _cleanup_free_ char *line = NULL;

                line = strjoin(cs, separator, fn, "\n");
                if (!line)
                        return log_oom();

                p = memmem_safe(checksum_job->payload.iov_base,
                                checksum_job->payload.iov_len,
                                line,
                                strlen(line));
                if (p)
                        break;
        }

        /* Only counts if found at beginning of a line */
        if (!p || (p != (char*) checksum_job->payload.iov_base && p[-1] != '\n'))
                return log_error_errno(SYNTHETIC_ERRNO(EBADMSG),
                                       "DOWNLOAD INVALID: Checksum of %s file did not check out, file has been tampered with.", fn);

        log_info("SHA256 checksum of %s is valid.", job->url);
        return 1;
}

typedef struct Uapi16VerifyItem {
        PullJob *job;
        char *filename;
        bool verified;
} Uapi16VerifyItem;

typedef struct Uapi16VerifyContext {
        Uapi16VerifyItem *items;
        size_t n_items;
} Uapi16VerifyContext;

static void uapi16_verify_context_done(Uapi16VerifyContext *c) {
        assert(c);

        FOREACH_ARRAY(i, c->items, c->n_items)
                free(i->filename);

        c->items = mfree(c->items);
        c->n_items = 0;
}

static int uapi16_verify_object(Uapi16Object *o, size_t index, void *userdata) {
        Uapi16VerifyContext *c = ASSERT_PTR(userdata);
        int r;

        assert(o);

        /* The leading object describes the manifest itself: honour its validity properties */
        if (index == 0) {
                r = uapi16_object_check_validity(o);
                if (r < 0)
                        return log_error_errno(r, "DOWNLOAD INVALID: Manifest is marked invalid: %m");

                return 0;
        }

        FOREACH_ARRAY(i, c->items, c->n_items) {
                if (!streq_ptr(o->name, i->filename))
                        continue;

                r = uapi16_object_check_validity(o);
                if (r < 0)
                        return log_error_errno(r, "DOWNLOAD INVALID: %s is marked invalid in manifest: %m", i->filename);

                if (!iovec_is_set(&o->sha256))
                        return log_error_errno(SYNTHETIC_ERRNO(EBADMSG),
                                               "DOWNLOAD INVALID: Manifest entry for %s carries no SHA256 digest.", i->filename);

                if (iovec_memcmp(&o->sha256, &i->job->checksum) != 0)
                        return log_error_errno(SYNTHETIC_ERRNO(EBADMSG),
                                               "DOWNLOAD INVALID: Checksum of %s file did not check out, file has been tampered with.", i->filename);

                i->verified = true;
        }

        return 0;
}

static int verify_uapi16(
                ImportVerify verify,
                ImportFlags flags,
                PullJob *manifest_job,
                PullJob *const *jobs,
                size_t n_jobs) {

        _cleanup_(uapi16_verify_context_done) Uapi16VerifyContext c = {};
        int r;

        assert(IN_SET(verify, IMPORT_VERIFY_CHECKSUM, IMPORT_VERIFY_SIGNATURE));
        assert(manifest_job);
        assert(jobs || n_jobs == 0);

        /* Verifies the specified jobs against the UAPI.16 manifest downloaded by manifest_job, and the
         * manifest itself against its inline PKCS#7 signature, if signature verification is requested. */

        c.items = new0(Uapi16VerifyItem, n_jobs);
        if (!c.items)
                return log_oom();

        FOREACH_ARRAY(j, jobs, n_jobs) {
                _cleanup_free_ char *fn = NULL;

                if (!*j)
                        continue;

                assert(IN_SET((*j)->state, PULL_JOB_DONE, PULL_JOB_FAILED));

                /* Don't verify the checksum if we didn't actually successfully download something new */
                if ((*j)->state != PULL_JOB_DONE || (*j)->error != 0 || (*j)->etag_exists)
                        continue;

                assert((*j)->calc_checksum);
                assert(iovec_is_set(&(*j)->checksum));

                r = import_url_last_component((*j)->url, &fn);
                if (r < 0)
                        return log_error_errno(r, "Failed to extract filename from URL '%s': %m", (*j)->url);

                if (!filename_is_valid(fn))
                        return log_error_errno(SYNTHETIC_ERRNO(EBADMSG),
                                               "Cannot verify checksum, could not determine server-side file name.");

                /* Whether the main download (the first job) is a checksum file might have been specified
                 * explicitly, but the auxiliary files are always classified by their name. */
                if (is_checksum_file(fn, j == jobs ? flags : 0) || signature_style_from_filename(fn) >= 0)
                        return log_error_errno(SYNTHETIC_ERRNO(ELOOP),
                                               "Cannot verify checksum/signature files via themselves.");

                c.items[c.n_items++] = (Uapi16VerifyItem) {
                        .job = *j,
                        .filename = TAKE_PTR(fn),
                };
        }

        /* If the manifest was acquired as checksum file, the certificates have been loaded already when the
         * job was created. If it is the main download, load them now. */
        if (verify == IMPORT_VERIFY_SIGNATURE) {
                if (manifest_job->n_uapi16_certificates == 0) {
                        r = uapi16_load_voa_certificates(
                                        XAT_FDROOT,
                                        IMPORT_VOA_CONTEXT,
                                        &manifest_job->uapi16_certificates,
                                        &manifest_job->n_uapi16_certificates);
                        if (r < 0)
                                return r; /* already logged */
                }
                if (manifest_job->n_uapi16_certificates == 0)
                        return log_error_errno(SYNTHETIC_ERRNO(ENOKEY),
                                               "Signature verification of UAPI.16 manifest requested, but no certificates found in the VOA hierarchy (role '%s', context '%s'), refusing. (Try --verify=checksum?)",
                                               UAPI16_VOA_ROLE, IMPORT_VOA_CONTEXT);
        }

        if (!iovec_is_set(&manifest_job->payload))
                return log_error_errno(SYNTHETIC_ERRNO(EBADMSG), "Manifest is empty, cannot verify.");

        _cleanup_fclose_ FILE *f = fmemopen_unlocked(manifest_job->payload.iov_base, manifest_job->payload.iov_len, "r");
        if (!f)
                return log_error_errno(errno, "Failed to open manifest as stream: %m");

        /* Note that the signature is only verified at the very end, hence only trust the results once this
         * returned successfully. */
        r = uapi16_manifest_read(
                        f,
                        verify == IMPORT_VERIFY_SIGNATURE ? manifest_job->uapi16_certificates : NULL,
                        verify == IMPORT_VERIFY_SIGNATURE ? manifest_job->n_uapi16_certificates : 0,
                        uapi16_verify_object,
                        &c);
        if (r < 0)
                return r; /* already logged */

        if (verify == IMPORT_VERIFY_SIGNATURE)
                log_info("UAPI.16 manifest signature verification succeeded.");

        FOREACH_ARRAY(i, c.items, c.n_items) {
                if (!i->verified)
                        return log_error_errno(SYNTHETIC_ERRNO(EBADMSG),
                                               "DOWNLOAD INVALID: %s is not listed in UAPI.16 manifest, cannot verify.", i->filename);

                log_info("SHA256 checksum of %s is valid.", i->job->url);
        }

        return 0;
}

static int verify_gpg_status(int _fd) {
        _cleanup_close_ int fd = ASSERT_FD(_fd); /* donated fd */
        int r;

        /* Parses the output gpg generated via --status-fd=, and checks that there's at least one good
         * signature by a key that has not been revoked. gpg's exit status does not tell us that: it is zero
         * for good signatures by revoked keys too.
         *
         * Returns > 0 if there is such a signature, 0 if all good signatures are by revoked keys, and
         * -ENODATA if there are no good signatures at all. */

        if (lseek(fd, 0, SEEK_SET) < 0)
                return -errno;

        _cleanup_fclose_ FILE *f = take_fdopen(&fd, "r");
        if (!f)
                return -errno;

        bool good = false, revoked = false, any_revoked = false;
        for (;;) {
                _cleanup_free_ char *line = NULL;

                r = read_line(f, LONG_LINE_MAX, &line);
                if (r < 0)
                        return r;

                const char *status = r > 0 ? startswith(line, "[GNUPG:] ") : NULL;

                /* NEWSIG is generated before each signature, hence on NEWSIG and on EOF the information about
                 * the previous signature is complete. */
                if (r == 0 || (status && first_word(status, "NEWSIG"))) {
                        if (good && !revoked)
                                return 1;

                        any_revoked = any_revoked || revoked;
                        good = revoked = false;
                }
                if (r == 0)
                        break;
                if (!status)
                        continue;

                /* Exactly one of GOODSIG, EXPKEYSIG, REVKEYSIG is generated for each good signature. If a key
                 * is both expired and revoked we only get EXPKEYSIG, but there's a separate KEYREVOKED in
                 * that case. Note that we do accept expired keys. */
                if (first_word(status, "GOODSIG") || first_word(status, "EXPKEYSIG"))
                        good = true;
                else if (first_word(status, "REVKEYSIG") || first_word(status, "KEYREVOKED"))
                        revoked = true;
        }

        return any_revoked ? 0 : -ENODATA;
}

static int verify_gpg(
                const struct iovec *payload,
                const struct iovec *signature) {

        _cleanup_close_pair_ int gpg_pipe[2] = EBADF_PAIR;
        _cleanup_close_ int status_fd = -EBADF;
        _cleanup_(rm_rf_physical_and_freep) char *gpg_home = NULL;
        char sig_file_path[] = "/tmp/sigXXXXXX";
        _cleanup_(pidref_done_sigkill_wait) PidRef pidref = PIDREF_NULL;
        _cleanup_strv_free_ char **cmd = NULL;
        _cleanup_strv_free_ char **keyring_sources = NULL, **keyring_copies = NULL;
        const char *keyring_override;
        int r;

        assert(iovec_is_valid(payload));
        assert(iovec_is_set(signature));

        /* Support using a custom keyring, see docs/ENVIRONMENT.md. */
        keyring_override = empty_to_null(secure_getenv("SYSTEMD_OPENPGP_KEYRING"));
        if (keyring_override && !(path_is_absolute(keyring_override) && path_is_normalized(keyring_override)))
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "$SYSTEMD_OPENPGP_KEYRING must be an absolute, normalized path, got '%s'.",
                                       keyring_override);

        r = pipe2(gpg_pipe, O_CLOEXEC);
        if (r < 0)
                return log_error_errno(errno, "Failed to create pipe for gpg: %m");

        /* Use a memfd rather than a pipe here, so that gpg never blocks on us reading the status output while
         * we are still busy writing the payload. */
        status_fd = memfd_new("gpg-status");
        if (status_fd < 0)
                return log_error_errno(status_fd, "Failed to allocate memfd for gpg status output: %m");

        {
                _cleanup_close_ int sig_file = -EBADF;

                sig_file = mkostemp_safe(sig_file_path);
                if (sig_file < 0)
                        return log_error_errno(sig_file, "Failed to create temporary file: %m");

                r = loop_write(sig_file, signature->iov_base, signature->iov_len);
                if (r < 0) {
                        log_error_errno(r, "Failed to write to temporary file: %m");
                        goto finish;
                }
        }

        r = mkdtemp_malloc("/tmp/gpghomeXXXXXX", &gpg_home);
        if (r < 0) {
                log_error_errno(r, "Failed to create temporary home for gpg: %m");
                goto finish;
        }

        if (keyring_override) {
                r = strv_extend(&keyring_sources, keyring_override);
                if (r < 0) {
                        log_error_errno(r, "Failed to store custom keyring path: %m");
                        goto finish;
                }
        } else {
                r = keyring_add_if_exists(&keyring_sources, USER_KEYRING_PATH);
                if (r < 0) {
                        log_error_errno(r, "Failed to collect keyring '%s': %m", USER_KEYRING_PATH);
                        goto finish;
                }

                if (strv_isempty(keyring_sources)) {
                        r = keyring_add_if_exists(&keyring_sources, USER_KEYRING_PATH_LEGACY);
                        if (r < 0) {
                                log_error_errno(r, "Failed to collect keyring '%s': %m", USER_KEYRING_PATH_LEGACY);
                                goto finish;
                        }
                }

                r = keyring_add_if_exists(&keyring_sources, VENDOR_KEYRING_PATH);
                if (r < 0) {
                        log_error_errno(r, "Failed to collect keyring '%s': %m", VENDOR_KEYRING_PATH);
                        goto finish;
                }
        }

        if (strv_isempty(keyring_sources)) {
                r = log_error_errno(SYNTHETIC_ERRNO(ENOENT),
                                    "No OpenPGP keyrings found, checked '%s', '%s', and '%s'.",
                                    USER_KEYRING_PATH, USER_KEYRING_PATH_LEGACY, VENDOR_KEYRING_PATH);
                goto finish;
        }

        /* For whatever reason gpg --auto-key-import writes the key material embedded in the signature
         * (the signing subkey) back into the keyring it verifies against instead of just using it
         * temporarily. Verify against a throwaway copy in the tmp home so we never write to the
         * original keyring. */
        STRV_FOREACH(keyring_source, keyring_sources) {
                _cleanup_free_ char *copy = NULL;

                if (asprintf(&copy, "%s/keyring-%zu.gpg", gpg_home, strv_length(keyring_copies)) < 0) {
                        r = log_oom();
                        goto finish;
                }

                r = copy_file(*keyring_source, copy, /* open_flags= */ 0, 0600, /* copy_flags= */ 0);
                if (r < 0) {
                        log_error_errno(r, "Failed to copy keyring '%s': %m", *keyring_source);
                        goto finish;
                }

                r = strv_consume(&keyring_copies, TAKE_PTR(copy));
                if (r < 0) {
                        log_error_errno(r, "Failed to store temporary keyring path: %m");
                        goto finish;
                }
        }

        /* Note that we use the "direct" trust model rather than "always", since gpg does not look for
         * revocations with the latter if the key is also expired. As our temporary home carries no ownertrust
         * information, this has no effect on which keys are accepted otherwise. */
        cmd = strv_new(
                        "gpg",
                        "--no-options",
                        "--no-default-keyring",
                        "--no-auto-key-locate",
                        "--no-auto-check-trustdb",
                        "--batch",
                        "--trust-model=direct",
                        "--status-fd=1",
                        "--auto-key-import",
                        "--import-options=merge-only,import-clean");
        if (!cmd) {
                r = log_oom();
                goto finish;
        }

        r = strv_extendf(&cmd, "--homedir=%s", gpg_home);
        if (r < 0) {
                log_error_errno(r, "Failed to build gpg command line: %m");
                goto finish;
        }

        STRV_FOREACH(keyring_source, keyring_copies) {
                r = strv_extendf(&cmd, "--keyring=%s", *keyring_source);
                if (r < 0) {
                        log_error_errno(r, "Failed to build gpg command line: %m");
                        goto finish;
                }
        }

        r = strv_extend_many(&cmd, "--verify", sig_file_path, "-");
        if (r < 0) {
                log_error_errno(r, "Failed to build gpg command line: %m");
                goto finish;
        }

        r = pidref_safe_fork_full(
                        "(gpg)",
                        (int[]) { gpg_pipe[0], status_fd, STDERR_FILENO },
                        /* except_fds= */ NULL, /* n_except_fds= */ 0,
                        FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|FORK_DEATHSIG_SIGTERM|FORK_REARRANGE_STDIO|FORK_LOG|FORK_RLIMIT_NOFILE_SAFE,
                        &pidref);
        if (r < 0)
                goto finish;
        if (r == 0) {
                /* Child */

                (void) execvp_safe("gpg2", cmd);
                r = execvp_safe("gpg", cmd);
                log_error_errno(r, "Failed to execute gpg: %m");
                _exit(EXIT_FAILURE);
        }

        gpg_pipe[0] = safe_close(gpg_pipe[0]);

        if (iovec_is_set(payload)) {
                r = loop_write(gpg_pipe[1], payload->iov_base, payload->iov_len);
                if (r < 0) {
                        log_error_errno(r, "Failed to write to pipe: %m");
                        goto finish;
                }
        }

        gpg_pipe[1] = safe_close(gpg_pipe[1]);

        r = pidref_wait_for_terminate_and_check("gpg", &pidref, WAIT_LOG_ABNORMAL);
        if (r < 0)
                goto finish;
        pidref_done(&pidref);
        if (r != EXIT_SUCCESS) {
                r = log_error_errno(SYNTHETIC_ERRNO(EBADMSG),
                                    "DOWNLOAD INVALID: Signature verification failed.");
                goto finish;
        }

        r = verify_gpg_status(TAKE_FD(status_fd));
        if (r == -ENODATA) {
                r = log_error_errno(SYNTHETIC_ERRNO(EBADMSG),
                                    "DOWNLOAD INVALID: gpg reported no good signature.");
                goto finish;
        }
        if (r < 0) {
                log_error_errno(r, "Failed to parse gpg status output: %m");
                goto finish;
        }
        if (r == 0) {
                r = log_error_errno(SYNTHETIC_ERRNO(EBADMSG),
                                    "DOWNLOAD INVALID: Signature was made with a revoked key.");
                goto finish;
        }

        log_info("Signature verification succeeded.");
        r = 0;

finish:
        (void) unlink(sig_file_path);

        return r;
}

int pull_verify(ImportVerify verify,
                ImportFlags flags,
                PullJob *main_job,
                PullJob *checksum_job,
                PullJob *signature_job,
                PullJob *settings_job,
                PullJob *roothash_job,
                PullJob *roothash_signature_job,
                PullJob *verity_job) {

        _cleanup_free_ char *fn = NULL;
        PullJob *verify_job;
        int r;

        assert(verify == _IMPORT_VERIFY_INVALID || verify < _IMPORT_VERIFY_MAX);
        assert(verify == _IMPORT_VERIFY_INVALID || verify >= 0);
        assert(main_job);
        assert(main_job->state == PULL_JOB_DONE);

        if (verify < 0 ||               /* verification already done (via literal checksum) */
            verify == IMPORT_VERIFY_NO) /* verification turned off */
                return 0;

        r = import_url_last_component(main_job->url, &fn);
        if (r < 0)
                return log_error_errno(r, "Failed to extract filename from URL '%s': %m", main_job->url);

        if (signature_style_from_filename(fn) >= 0)
                return log_error_errno(SYNTHETIC_ERRNO(ELOOP),
                                       "Main download is a signature file, can't verify it.");

        if (is_checksum_file(fn, flags)) {
                log_debug("Main download is a checksum file, can't validate its checksum with itself, skipping.");
                verify_job = main_job;
        } else {
                assert(main_job->calc_checksum);
                assert(iovec_is_set(&main_job->checksum));
                assert(checksum_job);
                assert(checksum_job->state == PULL_JOB_DONE);

                /* UAPI.16 manifests carry their signature inline, hence verify them in one go */
                if (pull_job_is_uapi16_manifest(checksum_job)) {
                        PullJob *const jobs[] = {
                                main_job,
                                settings_job,
                                roothash_job,
                                roothash_signature_job,
                                verity_job,
                        };

                        return verify_uapi16(verify, flags, checksum_job, jobs, ELEMENTSOF(jobs));
                }

                if (!iovec_is_set(&checksum_job->payload))
                        return log_error_errno(SYNTHETIC_ERRNO(EBADMSG),
                                               "Checksum is empty, cannot verify.");

                /* Whether the main download is a checksum file might have been specified explicitly, but
                 * the auxiliary files are always classified by their name. */
                r = verify_one(checksum_job, main_job, flags);
                if (r < 0)
                        return r;

                PullJob *j;
                FOREACH_ARGUMENT(j, settings_job, roothash_job, roothash_signature_job, verity_job) {
                        r = verify_one(checksum_job, j, /* flags= */ 0);
                        if (r < 0)
                                return r;
                }

                verify_job = checksum_job;
        }

        if (verify != IMPORT_VERIFY_SIGNATURE)
                return 0;

        assert(verify_job);

        /* If the main download is a UAPI.16 manifest, verify its inline signature */
        if (pull_job_is_uapi16_manifest(verify_job))
                return verify_uapi16(verify, flags, verify_job, /* jobs= */ NULL, /* n_jobs= */ 0);

        assert(signature_job);
        assert(signature_job->state == PULL_JOB_DONE);

        if (!iovec_is_set(&signature_job->payload))
                return log_error_errno(SYNTHETIC_ERRNO(EBADMSG),
                                       "Signature is empty, cannot verify.");

        return verify_gpg(&verify_job->payload, &signature_job->payload);
}

int verification_style_from_url(const char *url, VerificationStyle *ret) {
        _cleanup_free_ char *last = NULL;
        int r;

        assert(url);
        assert(ret);

        /* Determines which kind of verification style is appropriate for this url */

        r = import_url_last_component(url, &last);
        if (r < 0)
                return r;

        if (streq(last, UAPI16_MANIFEST_FILENAME)) {
                *ret = VERIFICATION_UAPI16_MANIFEST;
                return 0;
        }

        if (streq(last, "SHA256SUMS")) {
                *ret = VERIFICATION_PER_DIRECTORY;
                return 0;
        }

        if (endswith(last, ".sha256")) {
                *ret = VERIFICATION_PER_FILE;
                return 0;
        }

        return -EINVAL;
}

int pull_job_restart_with_sha256sum(PullJob *j, char **ret) {
        VerificationStyle style;
        int r;

        assert(j);
        assert(ret);

        /* Generic implementation of a PullJobNotFound handler, that restarts the job requesting the next
         * checksum file: after the UAPI.16 manifest the *.sha256 file (if we know the file name of the
         * download), and then SHA256SUMS. */

        r = verification_style_from_url(j->url, &style);
        if (r < 0)
                return log_error_errno(r, "Failed to determine verification style of URL '%s': %m", j->url);

        if (style == VERIFICATION_PER_DIRECTORY) { /* Nothing to do anymore */
                *ret = NULL;
                return 0;
        }

        if (style == VERIFICATION_UAPI16_MANIFEST) {
                _cleanup_free_ char *next = j->main_filename ? strjoin(j->main_filename, ".sha256") : strdup("SHA256SUMS");
                if (!next)
                        return log_oom();

                log_debug("Got 404 for '%s', now trying to get %s instead.", j->url, next);

                r = import_url_change_last_component(j->url, next, ret);
                if (r < 0)
                        return log_error_errno(r, "Failed to replace %s suffix: %m", UAPI16_MANIFEST_FILENAME);

                return 1;
        }

        assert(style == VERIFICATION_PER_FILE); /* This must have been .sha256 style URL before */

        log_debug("Got 404 for '%s', now trying to get SHA256SUMS instead.", j->url);

        r = import_url_change_last_component(j->url, "SHA256SUMS", ret);
        if (r < 0)
                return log_error_errno(r, "Failed to replace SHA256SUMS suffix: %m");

        return 1;
}

int signature_style_from_url(const char *url, SignatureStyle *ret, char **ret_filename) {
        _cleanup_free_ char *last = NULL;
        SignatureStyle style;
        int r;

        assert(url);
        assert(ret);
        assert(ret_filename);

        /* Determines which kind of signature style is appropriate for this url */

        r = import_url_last_component(url, &last);
        if (r < 0)
                return r;

        style = signature_style_from_filename(last);
        if (style < 0)
                return style;

        *ret_filename = TAKE_PTR(last);
        *ret = style;
        return 0;
}

int pull_job_restart_with_signature(PullJob *j, char **ret) {
        _cleanup_free_ char *last = NULL;
        SignatureStyle style;
        int r;

        assert(j);
        assert(ret);

        /* Generic implementation of a PullJobNotFound handler, that restarts the job requesting a different
         * signature file. After the initial file, additional *.sha256.gpg, SHA256SUMS.gpg and SHA256SUMS.asc
         * are tried in this order. */

        r = signature_style_from_url(j->url, &style, &last);
        if (r < 0)
                return log_error_errno(r, "Failed to determine signature style of URL '%s': %m", j->url);

        switch (style) {

        case SIGNATURE_ASC_PER_DIRECTORY: /* Nothing to do anymore */
                *ret = NULL;
                return 0;

        case SIGNATURE_ASC_PER_FILE: { /* Try .sha256.gpg next */
                char *ext;

                log_debug("Got 404 for '%s', now trying to get .sha256.gpg instead.", j->url);

                ext = endswith(last, ".asc");
                assert(ext);
                strcpy(ext, ".gpg");

                r = import_url_change_last_component(j->url, last, ret);
                if (r < 0)
                        return log_error_errno(r, "Failed to replace .sha256.asc suffix: %m");
                break;
        }

        case SIGNATURE_GPG_PER_FILE: /* Try SHA256SUMS.gpg next */
                log_debug("Got 404 for '%s', now trying to get SHA256SUMS.gpg instead.", j->url);
                r = import_url_change_last_component(j->url, "SHA256SUMS.gpg", ret);
                if (r < 0)
                        return log_error_errno(r, "Failed to replace SHA256SUMS suffix: %m");
                break;

        case SIGNATURE_GPG_PER_DIRECTORY:
                log_debug("Got 404 for '%s', now trying to get SHA256SUMS.asc instead.", j->url);
                r = import_url_change_last_component(j->url, "SHA256SUMS.asc", ret);
                if (r < 0)
                        return log_error_errno(r, "Failed to replace SHA256SUMS.gpg suffix: %m");
                break;

        default:
                assert_not_reached();
        }

        return 1;
}

bool pull_validate_local(const char *name, ImportFlags flags) {

        if (FLAGS_SET(flags, IMPORT_DIRECT))
                return path_is_valid(name);

        return image_name_is_valid(name);
}

int pull_url_needs_checksum(const char *url, ImportFlags flags) {
        _cleanup_free_ char *fn = NULL;
        int r;

        /* Returns true if we need to validate this resource via a hash value. This returns true for all
         * files — except for gpg signature files and SHA256SUMS files and the like, which are validated with
         * a validation tool like gpg. */

        r = import_url_last_component(url, &fn);
        if (r == -EADDRNOTAVAIL) /* no last component? then let's assume it's not a signature/checksum file */
                return false;
        if (r < 0)
                return r;

        return !is_checksum_file(fn, flags) && signature_style_from_filename(fn) < 0;
}
