/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "in-addr-util.h"
#include "storagetm-nvme.h"
#include "tests.h"

TEST(nvme_cli_connect_command) {
        union in_addr_union ipv4 = {}, ipv6 = {};
        _cleanup_free_ char *c = NULL;

        ASSERT_OK(in_addr_from_string(AF_INET, "192.168.0.1", &ipv4));
        ASSERT_OK(in_addr_from_string(AF_INET6, "fe80::1", &ipv6));

        /* All subsystems, via the discovery subsystem, unencrypted */
        ASSERT_OK(nvme_cli_connect_command(/* subnqn= */ NULL, AF_INET, &ipv4, 4711, /* pin= */ NULL, /* hostnqn= */ NULL, &c));
        ASSERT_STREQ(c, "nvme connect-all -t tcp -a 192.168.0.1 -s 4711");
        c = mfree(c);

        /* A specific subsystem, via IPv6 */
        ASSERT_OK(nvme_cli_connect_command("nqn.2023-10.io.systemd:storagetm.foo.sda", AF_INET6, &ipv6, 4712, /* pin= */ NULL, /* hostnqn= */ NULL, &c));
        ASSERT_STREQ(c, "nvme connect -t tcp -n nqn.2023-10.io.systemd:storagetm.foo.sda -a fe80::1 -s 4712");
        c = mfree(c);

        /* A subsystem NQN that needs quoting, since it is derived from the device name */
        ASSERT_OK(nvme_cli_connect_command("nqn.foo.my disk", AF_INET, &ipv4, 4711, /* pin= */ NULL, /* hostnqn= */ NULL, &c));
        ASSERT_STREQ(c, "nvme connect -t tcp -n \"nqn.foo.my disk\" -a 192.168.0.1 -s 4711");
        c = mfree(c);

        /* With TLS */
        ASSERT_OK(nvme_cli_connect_command(/* subnqn= */ NULL, AF_INET6, &ipv6, 4712, "ABCD2345", "nqn.host", &c));
        ASSERT_STREQ(c, "nvme connect-all -t tcp -a fe80::1 -s 4712 --tls --tls-key=pin:ABCD2345 --hostnqn=nqn.host");
        c = mfree(c);

        ASSERT_OK(nvme_cli_connect_command("nqn.sub", AF_INET, &ipv4, 4711, "<PIN>", "nqn.host", &c));
        ASSERT_STREQ(c, "nvme connect -t tcp -n nqn.sub -a 192.168.0.1 -s 4711 --tls --tls-key=pin:<PIN> --hostnqn=nqn.host");
        c = mfree(c);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
