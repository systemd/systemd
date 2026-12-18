/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "machine-credential.h"
#include "tests.h"

TEST(machine_credential_context_total_size) {
        _cleanup_(machine_credential_context_done) MachineCredentialContext creds = {};
        uint64_t total;

        ASSERT_OK(machine_credential_context_total_size(&creds, &total));
        ASSERT_EQ(total, UINT64_C(0));

        ASSERT_OK(machine_credential_add(&creds, "foo", "hello", 5));
        ASSERT_OK(machine_credential_add(&creds, "bar", "", /* size= */ 0));
        ASSERT_OK(machine_credential_add(&creds, "baz", "world!", SIZE_MAX));
        ASSERT_OK(machine_credential_context_total_size(&creds, &total));
        ASSERT_EQ(total, UINT64_C(11));
}

TEST(machine_credential_context_total_size_overflow) {
        /* Only sizes that don't fit in memory can overflow, hence fake them */
        MachineCredential fake[] = {
                { .size = SIZE_MAX },
                { .size = SIZE_MAX },
        };
        MachineCredentialContext creds = {
                .credentials = fake,
                .n_credentials = ELEMENTSOF(fake),
        };
        uint64_t total;

        if (sizeof(size_t) < sizeof(uint64_t)) {
                /* Two size_t values always fit into 64 bit */
                ASSERT_OK(machine_credential_context_total_size(&creds, &total));
                ASSERT_EQ(total, (uint64_t) SIZE_MAX * 2);
                return;
        }

        ASSERT_ERROR(machine_credential_context_total_size(&creds, &total), EOVERFLOW);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
