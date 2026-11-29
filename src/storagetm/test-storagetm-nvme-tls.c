/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "alloc-util.h"
#include "hexdecoct.h"
#include "iovec-util.h"
#include "memory-util.h"
#include "storagetm-nvme-tls.h"
#include "string-util.h"
#include "tests.h"

TEST(nvme_tls_hostnqn_generate) {
        _cleanup_free_ char *a = NULL, *b = NULL;

        ASSERT_OK(nvme_tls_hostnqn_generate(&a));
        ASSERT_OK(nvme_tls_hostnqn_generate(&b));

        ASSERT_NOT_NULL(startswith(a, "nqn.2014-08.org.nvmexpress:uuid:"));
        ASSERT_EQ(strlen(a), STRLEN("nqn.2014-08.org.nvmexpress:uuid:") + 36);
        ASSERT_FALSE(streq(a, b));
}

TEST(nvme_tls_configured_psk_from_pin) {
        _cleanup_(iovec_done_erase) struct iovec psk = {};
        _cleanup_free_ char *h = NULL;

        /* From libnvme/tests/raw-secret.c, i.e. what "nvme connect --tls-key=pin:1234" uses */
        ASSERT_OK(nvme_tls_configured_psk_from_pin("1234", &psk));
        ASSERT_EQ(psk.iov_len, NVME_TLS_PSK_SIZE);
        ASSERT_NOT_NULL(h = hexmem(psk.iov_base, psk.iov_len));
        ASSERT_STREQ(h, "f70098550a83bc00e3188668eaafefd927e65d9aaa90d6bd4dcbd8bbdecbcb74");
}

TEST(nvme_tls_derive_psk) {
        _cleanup_(iovec_done_erase) struct iovec configured = {}, psk = {};
        _cleanup_free_ char *identity = NULL, *h = NULL;
        int r;

        static const uint8_t configured_psk[] = {
                0x55, 0x12, 0xDB, 0xB6, 0x73, 0x7D, 0x01, 0x06,
                0xF6, 0x59, 0x75, 0xB7, 0x73, 0xDF, 0xB0, 0x11,
                0xFF, 0xC3, 0x44, 0xBC, 0xF4, 0x42, 0xE2, 0xDD,
                0x6D, 0x8B, 0xC4, 0x87, 0x0B, 0x5D, 0x5B, 0x03,
        };

        /* The identity from libnvme/tests/psk.c, which covers the derivation of the retained PSK and the
         * digest of the TLS PSK */
        r = nvme_tls_derive_psk(&IOVEC_MAKE((void*) configured_psk, sizeof(configured_psk)),
                                "nqn.psk-test-host", "nqn.psk-test-subsys",
                                &identity, &psk);
        if (r == -EOPNOTSUPP)
                return (void) log_tests_skipped("OpenSSL support not available");
        ASSERT_OK(r);
        ASSERT_STREQ(identity, "NVMe1R01 nqn.psk-test-host nqn.psk-test-subsys iSbjiStwJ/1TrTvDlt2fjFmzvsytOJelidNnA+X5lEU=");
        ASSERT_EQ(psk.iov_len, NVME_TLS_PSK_SIZE);
        identity = mfree(identity);
        iovec_done_erase(&psk);

        /* libnvme has no test vector for the TLS PSK itself, this one has been calculated independently, by
         * reimplementing libnvme's derivation in Python */
        ASSERT_OK(nvme_tls_configured_psk_from_pin("1234", &configured));
        ASSERT_OK(nvme_tls_derive_psk(&configured, "nqn.psk-test-host", "nqn.psk-test-subsys", &identity, &psk));
        ASSERT_STREQ(identity, "NVMe1R01 nqn.psk-test-host nqn.psk-test-subsys fospkzMBUdCSywywQ3WmJxxQ6YD6+gYhR2kpIBZVF2s=");
        ASSERT_NOT_NULL(h = hexmem(psk.iov_base, psk.iov_len));
        ASSERT_STREQ(h, "01781124670a61ce47ca001579698054a35d7a4661a59b3abb4ad27c32906b0e");
}

DEFINE_TEST_MAIN(LOG_DEBUG);
