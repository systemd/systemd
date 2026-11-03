/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <unistd.h>

#include "sd-id128.h"

#include "alloc-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "format-util.h"
#include "fs-util.h"
#include "io-util.h"
#include "iovec-util.h"
#include "log.h"
#include "parse-util.h"
#include "process-util.h"
#include "stdio-util.h"
#include "tsm-report.h"

#define TSM_REPORT_PATH "/sys/kernel/config/tsm/report"

TsmReport *tsm_report_free(TsmReport *report) {
        if (!report)
                return NULL;

        free(report->provider);
        iovec_done(&report->outblob);
        iovec_done(&report->auxblob);
        iovec_done(&report->manifestblob);

        return mfree(report);
}

static int read_generation(int entry_fd, uint64_t *ret) {
        _cleanup_free_ char *s = NULL;
        int r;

        assert(entry_fd >= 0);
        assert(ret);

        /* The kernel bumps this counter on every option write to the entry. We snapshot it before writing
         * and re-check it after reading the report to detect a writer racing us on this entry. */

        r = read_one_line_file_at(entry_fd, "generation", &s);
        if (r < 0)
                return log_debug_errno(r, "Failed to read 'generation' attribute: %m");

        r = safe_atou64(s, ret);
        if (r < 0)
                return log_debug_errno(r, "Failed to parse 'generation' attribute: %m");

        return 0;
}

static int tsm_report_fill(
                int entry_fd,
                const struct iovec *report_data,
                const TsmReportOptions *options,
                TsmReport **ret) {

        _cleanup_close_ int inblob_fd = -EBADF;
        _cleanup_(tsm_report_freep) TsmReport *report = NULL;
        _cleanup_free_ char *floor = NULL;
        static const TsmReportOptions defaults = {};
        bool has_privlevel = false, has_floor = false;
        unsigned privlevel = 0, privlevel_floor = 0;
        int r;

        assert(entry_fd >= 0);
        assert(report_data);
        assert(ret);

        if (!options)
                options = &defaults;

        if (options->privlevel_set && options->service_provider)
                return log_debug_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "'privlevel' and 'service_provider' are mutually exclusive.");
        if (options->service_guid_set && !options->service_provider)
                return log_debug_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "'service_guid' requires 'service_provider' to be set.");
        if (options->service_manifest_version_set && !options->service_guid_set)
                return log_debug_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "'service_manifest_version' requires 'service_guid' to be set.");

        r = read_one_line_file_at(entry_fd, "privlevel_floor", &floor);
        if (r >= 0) {
                r = safe_atou(floor, &privlevel_floor);
                if (r < 0)
                        return log_debug_errno(r, "Failed to parse 'privlevel_floor' attribute: %m");
                has_floor = true;
        } else if (r != -ENOENT)
                return log_debug_errno(r, "Failed to read 'privlevel_floor' attribute: %m");
        /* -ENOENT: provider has no privlevel concept, leave it unset. */

        if (options->privlevel_set) {
                if (!has_floor)
                        return log_debug_errno(SYNTHETIC_ERRNO(EINVAL),
                                               "TSM provider does not support 'privlevel'.");

                if (options->privlevel < privlevel_floor)
                        return log_debug_errno(SYNTHETIC_ERRNO(EINVAL),
                                               "Requested privlevel %u is below the provider's floor %u.",
                                               options->privlevel, privlevel_floor);

                privlevel = options->privlevel;
                has_privlevel = true;
        } else if (has_floor) {
                privlevel = privlevel_floor;
                has_privlevel = true;
        }

        /* Snapshot the write-generation counter before touching any input. Note that tracking generations
         * is defense in-depth, as we are already operating on a private directory per report request. */
        uint64_t generation;
        r = read_generation(entry_fd, &generation);
        if (r < 0)
                return r;

        /* Write inputs. Each successful option write bumps the kernel's generation by one. */

        if (options->service_provider) {
                r = write_string_file_at(entry_fd, "service_provider",
                                         options->service_provider,
                                         WRITE_STRING_FILE_DISABLE_BUFFER);
                if (r == -ENOENT)
                        return log_debug_errno(SYNTHETIC_ERRNO(EPROTONOSUPPORT),
                                               "TSM provider does not support service attestation.");
                if (r < 0)
                        return log_debug_errno(r, "Failed to write 'service_provider' attribute: %m");
                generation++;

                if (options->service_guid_set) {
                        r = write_string_file_at(entry_fd, "service_guid",
                                                 SD_ID128_TO_UUID_STRING(options->service_guid),
                                                 WRITE_STRING_FILE_DISABLE_BUFFER);
                        if (r < 0)
                                return log_debug_errno(r, "Failed to write 'service_guid' attribute: %m");
                        generation++;
                }

                if (options->service_manifest_version_set) {
                        char manifest_version_buf[DECIMAL_STR_MAX(unsigned)];
                        xsprintf(manifest_version_buf, "%u", options->service_manifest_version);

                        r = write_string_file_at(entry_fd, "service_manifest_version",
                                                 manifest_version_buf,
                                                 WRITE_STRING_FILE_DISABLE_BUFFER);
                        if (r < 0)
                                return log_debug_errno(r, "Failed to write 'service_manifest_version' attribute: %m");
                        generation++;
                }
        } else if (has_privlevel) {
                char privlvl_buf[DECIMAL_STR_MAX(unsigned)];
                xsprintf(privlvl_buf, "%u", privlevel);

                r = write_string_file_at(entry_fd, "privlevel",
                                         privlvl_buf,
                                         WRITE_STRING_FILE_DISABLE_BUFFER);
                if (r < 0)
                        return log_debug_errno(r, "Failed to write 'privlevel' attribute: %m");
                generation++;
        }

        inblob_fd = xopenat(entry_fd, "inblob", O_WRONLY);
        if (inblob_fd < 0)
                return log_debug_errno(inblob_fd, "Failed to open 'inblob' attribute: %m");
        r = loop_write(inblob_fd, report_data->iov_base, report_data->iov_len);
        if (r < 0)
                return log_debug_errno(r, "Failed to write 'inblob' attribute: %m");
        inblob_fd = safe_close(inblob_fd);  /* configfs commits the buffered write only on close. */
        generation++;

        /* Read output. */

        report = new0(TsmReport, 1);
        if (!report)
                return log_oom_debug();

        r = read_full_file_at(entry_fd, "outblob",
                              (char**) &report->outblob.iov_base, &report->outblob.iov_len);
        if (r < 0)
                return log_debug_errno(r, "Failed to read 'outblob' attribute: %m");

        r = read_one_line_file_at(entry_fd, "provider", &report->provider);
        if (r < 0)
                return log_debug_errno(r, "Failed to read 'provider' attribute: %m");

        /* A zero-length outblob is never a valid attestation report, e.g. under Intel TDX the kernel
         * yields an empty quote when the GetQuote round-trip to the host's Quote Generation Service
         * produced nothing. */
        if (!iovec_is_set(&report->outblob))
                return log_debug_errno(SYNTHETIC_ERRNO(ENODATA),
                                       "TSM provider '%s' returned an empty 'outblob'; no attestation report available.",
                                       report->provider);

        r = read_full_file_at(entry_fd, "auxblob",
                              (char**) &report->auxblob.iov_base, &report->auxblob.iov_len);
        if (r < 0 && r != -ENOENT) /* auxblob is optional */
                return log_debug_errno(r, "Failed to read 'auxblob' attribute: %m");

        r = read_full_file_at(entry_fd, "manifestblob",
                              (char**) &report->manifestblob.iov_base, &report->manifestblob.iov_len);
        if (r < 0 && r != -ENOENT) /* manifestblob is optional */
                return log_debug_errno(r, "Failed to read 'manifestblob' attribute: %m");

        /* Providers without service attestation may accept the service options and silently return a
         * plain report (e.g. Arm CCA, which hides no attributes). A service report always has a manifest. */
        if (options->service_provider && !iovec_is_set(&report->manifestblob))
                return log_debug_errno(SYNTHETIC_ERRNO(EPROTONOSUPPORT),
                                       "TSM provider '%s' returned no 'manifestblob' for a service attestation request.",
                                       report->provider);

        uint64_t generation_now;
        r = read_generation(entry_fd, &generation_now);
        if (r < 0)
                return r;
        if (generation_now != generation)
                return log_debug_errno(SYNTHETIC_ERRNO(EBUSY),
                                       "TSM report generation changed during acquisition (%" PRIu64 " != %" PRIu64 "), concurrent access?",
                                       generation_now, generation);

        *ret = TAKE_PTR(report);
        return 0;
}

int tsm_report_acquire(
                const struct iovec *report_data,
                const TsmReportOptions *options,
                TsmReport **ret) {

        _cleanup_close_ int report_fd = -EBADF, entry_fd = -EBADF;
        _cleanup_free_ char *name = NULL;
        sd_id128_t rnd;
        int r;

        assert(ret);

        if (!report_data || !iovec_is_set(report_data))
                return log_debug_errno(SYNTHETIC_ERRNO(EINVAL), "Report data can't be empty");
        if (report_data->iov_len != TSM_REPORT_DATA_SIZE)
                return log_debug_errno(SYNTHETIC_ERRNO(EINVAL), "Report data must be %u bytes.",
                                       TSM_REPORT_DATA_SIZE);

        report_fd = xopenat(AT_FDCWD, TSM_REPORT_PATH, O_DIRECTORY|O_RDONLY);
        if (report_fd < 0) {
                if (report_fd == -ENOENT)
                        return log_debug_errno(SYNTHETIC_ERRNO(EOPNOTSUPP),
                                               "configfs-tsm interface not available at " TSM_REPORT_PATH ".");
                return log_debug_errno(report_fd, "Failed to open " TSM_REPORT_PATH ": %m");
        }

        /* Private, unique entry name so we don't race with other callers.
         * PID is included for attribution. */
        r = sd_id128_randomize(&rnd);
        if (r < 0)
                return log_debug_errno(r, "Failed to generate report entry name: %m");
        r = asprintf(&name, "systemd-report-" PID_FMT "-%s", getpid_cached(), SD_ID128_TO_STRING(rnd));
        if (r < 0)
                return log_oom_debug();

        entry_fd = open_mkdir_at(report_fd, name, O_EXCL|O_RDONLY, 0700);
        if (entry_fd < 0)
                return log_debug_errno(entry_fd, "Failed to create TSM report entry: %m");

        r = tsm_report_fill(entry_fd, report_data, options, ret);

        /* Remove the entry regardless of success/failure. */
        if (unlinkat(report_fd, name, AT_REMOVEDIR) < 0)
                log_debug_errno(errno, "Failed to remove TSM report entry '%s', ignoring: %m", name);

        return r;
}
