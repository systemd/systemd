/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <unistd.h>

#include "fd-util.h"
#include "fuzz.h"
#include "fuzz-journald-util.h"
#include "journald-context.h"
#include "journald-native.h"
#include "memfd-util.h"
#include "pidref.h"
#include "process-util.h"
#include "tests.h"
#include "tmpfile-util.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
        _cleanup_(manager_freep) Manager *m = NULL;
        _cleanup_close_ int sealed_fd = -EBADF, unsealed_fd = -EBADF;
        _cleanup_(unlink_tempfilep) char name[] = "/tmp/fuzz-journald-native-fd.XXXXXX";
        struct ucred ucred;
        struct timeval *tv = NULL;

        fuzz_setup_logging();

        dummy_manager_new(&m, /* buffer= */ NULL, /* size= */ 0);

        sealed_fd = memfd_new_and_seal(/* name= */ NULL, data, size);
        ASSERT_OK(sealed_fd);
        ucred = (struct ucred) {
                .pid = getpid_cached(),
                .uid = geteuid(),
                .gid = getegid(),
        };
        _cleanup_(pidref_done) PidRef self = PIDREF_NULL;
        ClientContext *context;
        ASSERT_OK(pidref_set_self(&self));
        ASSERT_OK(client_context_acquire(m, &self, &ucred, /* label= */ NULL, /* unit_id= */ NULL, &context));
        (void) manager_process_native_file(m, sealed_fd, &ucred, tv, context);

        unsealed_fd = mkostemp_safe(name);
        ASSERT_OK(unsealed_fd);
        ASSERT_EQ(write(unsealed_fd, data, size), (ssize_t) size);
        ASSERT_OK_ZERO_ERRNO(lseek(unsealed_fd, 0, SEEK_SET));
        (void) manager_process_native_file(m, unsealed_fd, &ucred, tv, context);
        client_context_release(m, context);

        return 0;
}
