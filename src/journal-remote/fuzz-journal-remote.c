/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sd-journal.h"

#include "env-util.h"
#include "fd-util.h"
#include "fs-util.h"
#include "fuzz.h"
#include "journal-remote.h"
#include "logs-show.h"
#include "memfd-util.h"
#include "output-mode.h"
#include "path-util.h"
#include "rm-rf.h"
#include "tests.h"
#include "tmpfile-util.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
        _cleanup_close_ int fdin_close = -EBADF, fdout = -EBADF;
        _cleanup_(rm_rf_physical_and_freep) char *tmp = NULL;
        _cleanup_(unlink_and_freep) char *name = NULL;
        _cleanup_(sd_journal_closep) sd_journal *j = NULL;
        _cleanup_(journal_remote_server_destroy) RemoteServer s = {
                .add_client_certificate_subject = size % 3 != 0,
        };
        int fdin, r;

        if (outside_size_range(size, 3, 65536))
                return 0;

        fuzz_setup_logging();

        /* Also cover the generation of clickable links, which is off by default */
        ASSERT_OK_ERRNO(setenv("SYSTEMD_URLIFY", "1", /* overwrite= */ true));
        ASSERT_OK_ERRNO(setenv("SYSTEMD_JOURNAL_SOURCE_LINKS", "1", /* overwrite= */ true));
        ASSERT_OK_ERRNO(setenv("DEBUGINFOD_URLS", "https://debuginfod.example.com/", /* overwrite= */ true));

        ASSERT_OK(mkdtemp_malloc("/tmp/fuzz-journal-remote-XXXXXX", &tmp));
        name = ASSERT_NOT_NULL(path_join(tmp, "fuzz-journal-remote.XXXXXX.journal"));

        fdin = fdin_close = memfd_new_and_seal("fuzz-journal-remote", data, size);
        if (fdin < 0)
                return log_error_errno(fdin, "memfd_new_and_map() failed: %m");

        fdout = mkostemps(name, STRLEN(".journal"), O_CLOEXEC);
        if (fdout < 0)
                return log_error_errno(errno, "mkostemps() failed: %m");

        /* In */

        r = journal_remote_server_init(&s, name, JOURNAL_WRITE_SPLIT_NONE, /* file_flags= */ 0, /* max_upload= */ UINT64_MAX);
        if (r < 0) {
                ASSERT_TRUE(IN_SET(r, -ENOMEM, -EMFILE, -ENFILE));
                return r;
        }

        ASSERT_OK_POSITIVE(journal_remote_add_source(&s, fdin, (char*) "fuzz-data", /* own_name= */ false));
        TAKE_FD(fdin_close);

        if (size % 3 == 2)
                s.sources[fdin]->client_certificate_subject = ASSERT_NOT_NULL(strdup(REMOTE_CERTIFICATE_SUBJECT_FIELD "CN=fuzz"));

        while (s.active)
                ASSERT_OK(journal_remote_handle_raw_source(/* event= */ NULL, fdin, /* revents= */ 0, &s));

        ASSERT_ERROR_ERRNO(close(fdin), EBADF); /* Check that the fd is closed already */

        /* Out */

        r = sd_journal_open_files(&j, (const char**) STRV_MAKE(name), SD_JOURNAL_ASSUME_IMMUTABLE);
        if (r < 0) {
                log_error_errno(r, "sd_journal_open_files([\"%s\"]) failed: %m", name);
                ASSERT_TRUE(IN_SET(r, -ENOMEM, -EMFILE, -ENFILE, -ENODATA));
                return r;
        }

        _cleanup_fclose_ FILE *dev_null = NULL;
        if (secure_getenv_bool("SYSTEMD_FUZZ_OUTPUT") <= 0) {
                dev_null = fopen("/dev/null", "we");
                if (!dev_null)
                        return log_error_errno(errno, "fopen(\"/dev/null\") failed: %m");
        }

        for (OutputMode mode = 0; mode < _OUTPUT_MODE_MAX; mode++) {
                if (!dev_null)
                        log_info("/* %s */", output_mode_to_string(mode));
                ASSERT_OK(show_journal(dev_null ?: stdout, j, mode, /* n_columns= */ 0, /* not_before= */ 0, -1, /* flags= */ 0, /* ellipsized= */ NULL));
                ASSERT_OK(sd_journal_seek_head(j));
        }

        return 0;
}
