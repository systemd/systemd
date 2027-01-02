/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/socket.h>
#include <sys/stat.h>

#include "fd-util.h"
#include "label-util.h"
#include "log.h"
#include "pidref.h"
#include "selinux-util.h"
#include "socket-util.h"
#include "string-util.h"
#include "tests.h"
#include "time-util.h"

static void test_testing(void) {
        bool b;

        log_info("============ %s ==========", __func__);

        b = mac_selinux_use();
        log_info("mac_selinux_use → %s", yes_no(b));

        b = mac_selinux_use();
        log_info("mac_selinux_use → %s", yes_no(b));

        mac_selinux_retest();

        b = mac_selinux_use();
        log_info("mac_selinux_use → %s", yes_no(b));

        b = mac_selinux_use();
        log_info("mac_selinux_use → %s", yes_no(b));
}

static void test_loading(void) {
        usec_t n1, n2;
        int r;

        log_info("============ %s ==========", __func__);

        n1 = now(CLOCK_MONOTONIC);
        r = mac_selinux_init();
        n2 = now(CLOCK_MONOTONIC);
        log_info_errno(r, "mac_selinux_init → %d %.2fs (%m)", r, (n2 - n1)/1e6);
}

static void test_cleanup(void) {
        usec_t n1, n2;

        log_info("============ %s ==========", __func__);

        n1 = now(CLOCK_MONOTONIC);
        mac_selinux_finish();
        n2 = now(CLOCK_MONOTONIC);
        log_info("mac_selinux_finish → %.2fs", (n2 - n1)/1e6);
}

static void test_reinit(void) {
        int r, q;

        log_info("============ %s ==========", __func__);

        /* mac_selinux_finish() must return everything to the initial state, hence initializing again must
         * have the same result as the first time. */
        r = mac_selinux_init();
        mac_selinux_finish();
        q = mac_selinux_init();
        ASSERT_EQ(r, q);
        mac_selinux_finish();

        /* Invoking it again without prior initialization must be safe too */
        mac_selinux_finish();
}

static void test_lazy(void) {
        static const LabelOps other_label_ops = {};

        log_info("============ %s ==========", __func__);

        if (!mac_selinux_use())
                return (void) log_tests_skipped("SELinux is not available");

        /* The label operations must be installed right away, and be gone again afterwards */
        ASSERT_OK(mac_selinux_init_lazy());
        ASSERT_ERROR(label_ops_set(&other_label_ops), EBUSY);
        ASSERT_OK(label_ops_pre(AT_FDCWD, "/run/systemd", S_IFDIR, /* label_context= */ NULL));
        ASSERT_OK(label_ops_post(AT_FDCWD, "/run/systemd", /* created= */ false, /* label_context= */ NULL));
        mac_selinux_finish();

        ASSERT_OK(label_ops_set(&other_label_ops));
        label_ops_reset(&other_label_ops);
}

static void test_misc(const char* fname) {
        _cleanup_freecon_ char *label = NULL, *label2 = NULL, *label3 = NULL, *label4 = NULL;
        int r;
        _cleanup_close_ int fd = -EBADF;

        log_info("============ %s ==========", __func__);

        r = mac_selinux_get_our_label(&label);
        log_info_errno(r, "mac_selinux_get_our_label → %d, \"%s\" (%m)",
                       r, strnull(label));

        r = mac_selinux_get_create_label_from_exe(fname, &label2);
        log_info_errno(r, "mac_selinux_create_label_from_exe → %d, \"%s\" (%m)",
                       r, strnull(label2));

        fd = ASSERT_OK(xsocket(AF_INET, SOCK_DGRAM, /* protocol= */ 0));

        r = mac_selinux_get_child_mls_label(fd, fname, label2, &label3);
        log_info_errno(r, "mac_selinux_get_child_mls_label → %d, \"%s\" (%m)",
                       r, strnull(label3));

        r = mac_selinux_get_peer_label(fd, &label4);
        log_info_errno(r, "mac_selinux_get_peer_label → %d, \"%s\" (%m)",
                       r, strnull(label4));
}

static void test_pidref_getcon_raw(void) {
        _cleanup_(pidref_done) PidRef self = PIDREF_NULL, other = PIDREF_NULL;
        _cleanup_freecon_ char *label = NULL, *expected = NULL;

        ASSERT_ERROR(pidref_getcon_raw(&PIDREF_NULL, &label), ESRCH);
        ASSERT_OK(pidref_set_self(&self));
        if (!mac_selinux_use()) {
                ASSERT_ERROR(pidref_getcon_raw(&self, &label), EOPNOTSUPP);
                return;
        }

        ASSERT_OK(mac_selinux_get_our_label(&expected));
        ASSERT_OK(pidref_getcon_raw(&self, &label));
        ASSERT_STREQ(label, expected);

        ASSERT_OK(pidref_set_parent(&other));
        if (other.fd >= 0 && other.pid != self.pid) {
                other.pid = self.pid;
                char *saved = label;
                ASSERT_ERROR(pidref_getcon_raw(&other, &label), ESRCH);
                ASSERT_PTR_EQ(label, saved);
        }
}

static void test_label_ops_pre(const char *fname) {
        int r;

        log_info("============ %s ==========", __func__);

        /* The label operations are only installed once we are initialized */
        r = mac_selinux_init();
        log_info_errno(r, "mac_selinux_init → %d (%m)", r);

        r = label_ops_pre(AT_FDCWD, fname, S_IFREG, /* label_context= */ NULL);
        log_info_errno(r, "label_ops_pre → %d (%m)", r);

        ASSERT_OK(label_ops_post(AT_FDCWD, fname, /* created= */ false, /* label_context= */ NULL));

        mac_selinux_finish();
}

int main(int argc, char **argv) {
        const char *path = SYSTEMD_BINARY_PATH;
        if (argc >= 2)
                path = argv[1];

        test_setup_logging(LOG_DEBUG);

        test_testing();
        test_loading();
        test_misc(path);
        test_pidref_getcon_raw();
        test_label_ops_pre(path);
        test_cleanup();
        test_reinit();
        test_lazy();

        return 0;
}
