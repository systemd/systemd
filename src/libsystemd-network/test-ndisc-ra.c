/* SPDX-License-Identifier: LGPL-2.1-or-later */
/***
  Copyright © 2017 Intel Corporation. All rights reserved.
***/

#include <net/ethernet.h>
#include <netinet/icmp6.h>
#include <unistd.h>

#include "sd-event.h"
#include "sd-ndisc-protocol.h"
#include "sd-radv.h"

#include "alloc-util.h"
#include "fd-util.h"
#include "icmp6-test-util.h"
#include "in-addr-util.h"
#include "radv-internal.h"
#include "socket-util.h"
#include "tests.h"

static struct ether_addr mac_addr = {
        .ether_addr_octet = { 0x78, 0x2b, 0xcb, 0xb3, 0x6d, 0x53 }
};

static bool test_stopped;
static struct {
        struct in6_addr address;
        unsigned char prefixlen;
        uint32_t valid;
        uint32_t preferred;
        bool successful;
} prefix[] = {
        { { { { 0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } } }, 64,
          500, 440, true },
        { { { { 0x20, 0x01, 0x0d, 0xb8, 0x0b, 0x16, 0xd0, 0x0d,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } } }, 64,
          /* indicate default valid and preferred lifetimes for the test code */
          0, 0, true },
        { { { { 0x20, 0x01, 0x0d, 0xb8, 0x0b, 0x16, 0xd0, 0x0d,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } } }, 58,
          0, 0,
          /* indicate that this prefix already exists */
          false },
        { { { { 0x20, 0x01, 0x0d, 0xb8, 0x0b, 0x16, 0xd0, 0x0d,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } } }, 120,
          0, 0,
          /* indicate that this prefix already exists */
          false },
        { { { { 0x20, 0x01, 0x0d, 0xb8, 0x0b, 0x16, 0xd0, 0x0d,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } } }, 12,
          0, 0,
          /* indicate that this prefix already exists */
          false },
        { { { { 0x20, 0x01, 0x0d, 0xb8, 0xc0, 0x01, 0x0d, 0xad,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } } }, 48,
          0, 0, true },
        { { { { 0x20, 0x01, 0x0d, 0xb8, 0xc0, 0x01, 0x0d, 0xad,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } } }, 60,
          0, 0,
          /* indicate that this prefix already exists */
          false },
};

static const struct in6_addr test_rdnss = { { { 0x20, 0x01, 0x0d, 0xb8,
                                                0xde, 0xad, 0xbe, 0xef,
                                                0x00, 0x00, 0x00, 0x00,
                                                0x00, 0x00, 0x00, 0x01 } } };
static const char *test_dnssl[] = { "lab.intra",
                                    NULL };

TEST(radv) {
        sd_radv *ra;

        ASSERT_OK(sd_radv_new(&ra));
        ASSERT_NOT_NULL(ra);

        ASSERT_RETURN_EXPECTED(ASSERT_ERROR(sd_radv_set_ifindex(/* ra= */ NULL, /* ifindex= */ 0), EINVAL));
        ASSERT_RETURN_EXPECTED(ASSERT_ERROR(sd_radv_set_ifindex(ra, /* ifindex= */ 0), EINVAL));
        ASSERT_RETURN_EXPECTED(ASSERT_ERROR(sd_radv_set_ifindex(ra, -1), EINVAL));
        ASSERT_RETURN_EXPECTED(ASSERT_ERROR(sd_radv_set_ifindex(ra, -2), EINVAL));
        ASSERT_OK(sd_radv_set_ifindex(ra, 42));

        /* header */
        ASSERT_RETURN_EXPECTED(ASSERT_ERROR(sd_radv_set_hop_limit(/* ra= */ NULL, /* hop_limit= */ 0), EINVAL));
        ASSERT_OK(sd_radv_set_hop_limit(ra, /* hop_limit= */ 0));
        ASSERT_OK(sd_radv_set_hop_limit(ra, ~0));

        ASSERT_RETURN_EXPECTED(ASSERT_ERROR(sd_radv_set_router_lifetime(/* ra= */ NULL, /* usec= */ 0), EINVAL));
        ASSERT_OK(sd_radv_set_router_lifetime(ra, /* usec= */ 0));
        ASSERT_ERROR(sd_radv_set_router_lifetime(ra, USEC_INFINITY), EINVAL);
        ASSERT_ERROR(sd_radv_set_router_lifetime(ra, USEC_PER_YEAR), EINVAL);
        ASSERT_OK(sd_radv_set_router_lifetime(ra, 300 * USEC_PER_SEC));

        ASSERT_RETURN_EXPECTED(ASSERT_ERROR(sd_radv_set_preference(/* ra= */ NULL, /* preference= */ 0), EINVAL));
        ASSERT_OK(sd_radv_set_preference(ra, SD_NDISC_PREFERENCE_LOW));
        ASSERT_OK(sd_radv_set_preference(ra, SD_NDISC_PREFERENCE_MEDIUM));
        ASSERT_OK(sd_radv_set_preference(ra, SD_NDISC_PREFERENCE_HIGH));
        ASSERT_RETURN_EXPECTED(ASSERT_ERROR(sd_radv_set_preference(ra, ~0), EINVAL));

        ASSERT_RETURN_EXPECTED(ASSERT_ERROR(sd_radv_set_managed_information(/* ra= */ NULL, true), EINVAL));
        ASSERT_OK(sd_radv_set_managed_information(ra, true));
        ASSERT_OK(sd_radv_set_managed_information(ra, false));

        ASSERT_RETURN_EXPECTED(ASSERT_ERROR(sd_radv_set_other_information(/* ra= */ NULL, true), EINVAL));
        ASSERT_OK(sd_radv_set_other_information(ra, true));
        ASSERT_OK(sd_radv_set_other_information(ra, false));

        ASSERT_RETURN_EXPECTED(ASSERT_ERROR(sd_radv_set_reachable_time(/* ra= */ NULL, 10 * USEC_PER_MSEC), EINVAL));
        ASSERT_OK(sd_radv_set_reachable_time(ra, 10 * USEC_PER_MSEC));
        ASSERT_OK(sd_radv_set_reachable_time(ra, /* usec= */ 0));
        ASSERT_OK(sd_radv_set_reachable_time(ra, USEC_INFINITY));

        ASSERT_RETURN_EXPECTED(ASSERT_ERROR(sd_radv_set_retransmit(/* ra= */ NULL, 10 * USEC_PER_MSEC), EINVAL));
        ASSERT_OK(sd_radv_set_retransmit(ra, 10 * USEC_PER_MSEC));
        ASSERT_OK(sd_radv_set_retransmit(ra, /* usec= */ 0));
        ASSERT_OK(sd_radv_set_retransmit(ra, USEC_INFINITY));

        /* options */
        ASSERT_RETURN_EXPECTED(ASSERT_ERROR(sd_radv_set_mac(/* ra= */ NULL, /* mac_addr= */ NULL), EINVAL));
        ASSERT_OK(sd_radv_set_mac(ra, /* mac_addr= */ NULL));
        ASSERT_OK(sd_radv_set_mac(ra, &mac_addr));
        sd_radv_unset_mac(ra);

        ASSERT_RETURN_EXPECTED(ASSERT_ERROR(sd_radv_set_mtu(/* ra= */ NULL, /* mtu= */ 0), EINVAL));
        ASSERT_RETURN_EXPECTED(ASSERT_ERROR(sd_radv_set_mtu(ra, /* mtu= */ 0), EINVAL));
        ASSERT_RETURN_EXPECTED(ASSERT_ERROR(sd_radv_set_mtu(ra, 1279), EINVAL));
        ASSERT_OK(sd_radv_set_mtu(ra, 1280));
        ASSERT_OK(sd_radv_set_mtu(ra, 9999));
        sd_radv_unset_mtu(ra);

        ASSERT_RETURN_EXPECTED(ASSERT_ERROR(sd_radv_add_rdnss(/* ra= */ NULL, /* n_dns= */ 0, /* dns= */ NULL, /* lifetime_usec= */ 0, /* valid_until= */ 0), EINVAL));
        ASSERT_RETURN_EXPECTED(ASSERT_ERROR(sd_radv_add_rdnss(ra, /* n_dns= */ 0, /* dns= */ NULL, /* lifetime_usec= */ 0, /* valid_until= */ 0), EINVAL));
        ASSERT_ERROR(sd_radv_add_rdnss(ra, /* n_dns= */ 0, &test_rdnss, 600 * USEC_PER_SEC, USEC_INFINITY), EINVAL);
        ASSERT_OK(sd_radv_add_rdnss(ra, 1, &test_rdnss, 600 * USEC_PER_SEC, USEC_INFINITY));
        ASSERT_OK(sd_radv_add_rdnss(ra, 1, &test_rdnss, /* lifetime_usec= */ 0, /* valid_until= */ 0));
        sd_radv_clear_rdnss(ra);

        ASSERT_RETURN_EXPECTED(ASSERT_ERROR(sd_radv_add_dnssl(/* ra= */ NULL, /* domains= */ NULL, /* lifetime_usec= */ 0, /* valid_until= */ 0), EINVAL));
        ASSERT_ERROR(sd_radv_add_dnssl(ra, /* domains= */ NULL, /* lifetime_usec= */ 0, /* valid_until= */ 0), EINVAL);
        ASSERT_ERROR(sd_radv_add_dnssl(ra, /* domains= */ NULL, 600 * USEC_PER_SEC, USEC_INFINITY), EINVAL);
        ASSERT_OK(sd_radv_add_dnssl(ra, (char**) test_dnssl, 600 * USEC_PER_SEC, USEC_INFINITY));
        ASSERT_OK(sd_radv_add_dnssl(ra, (char**) test_dnssl, /* lifetime_usec= */ 0, /* valid_until= */ 0));
        sd_radv_clear_dnssl(ra);

        ASSERT_RETURN_EXPECTED(ASSERT_ERROR(sd_radv_set_home_agent(/* ra= */ NULL, /* preference= */ 0, /* lifetime_usec= */ 0, /* valid_until= */ 0), EINVAL));
        ASSERT_OK(sd_radv_set_home_agent(ra, /* preference= */ 0, /* lifetime_usec= */ 0, /* valid_until= */ 0));
        ASSERT_OK(sd_radv_set_home_agent(ra, 10, 300 * USEC_PER_SEC, USEC_INFINITY));
        sd_radv_unset_home_agent(ra);

        ra = sd_radv_unref(ra);
        ASSERT_NULL(ra);
}

static void dump_message(const uint8_t *buf, size_t len) {
        assert(len >= sizeof(struct nd_router_advert));

        printf("Received Router Advertisement with lifetime %i sec\n",
               (buf[6] << 8) + buf[7]);

        for (size_t i = 0; i < len; i++) {
                if (!(i % 8))
                        printf("%3zu: ", i);

                printf("0x%02x", buf[i]);

                if ((i + 1) % 8)
                        printf(", ");
                else
                        printf("\n");
        }
}

static void verify_message(const uint8_t *buf, size_t len) {
        static const uint8_t advertisement[] = {
                /* ICMPv6 Router Advertisement, no checksum */
                0x86, 0x00, 0x00, 0x00, 0x40, 0xc0, 0x00, 0xb4,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                /* Source Link Layer Address Option */
                0x01, 0x01, 0x78, 0x2b, 0xcb, 0xb3, 0x6d, 0x53,
                /* Prefix Information Option */
                0x03, 0x04, 0x30, 0xc0, 0x00, 0x00, 0x0e, 0x10,
                0x00, 0x00, 0x07, 0x08, 0x00, 0x00, 0x00, 0x00,
                0x20, 0x01, 0x0d, 0xb8, 0xc0, 0x01, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                /* Prefix Information Option */
                0x03, 0x04, 0x40, 0xc0, 0x00, 0x00, 0x0e, 0x10,
                0x00, 0x00, 0x07, 0x08, 0x00, 0x00, 0x00, 0x00,
                0x20, 0x01, 0x0d, 0xb8, 0x0b, 0x16, 0xd0, 0x0d,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                /* Prefix Information Option */
                0x03, 0x04, 0x40, 0xc0, 0x00, 0x00, 0x01, 0xf4,
                0x00, 0x00, 0x01, 0xb8, 0x00, 0x00, 0x00, 0x00,
                0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                /* Recursive DNS Server Option */
                0x19, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3c,
                0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
                /* DNS Search List Option */
                0x1f, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3c,
                0x03, 0x6c, 0x61, 0x62, 0x05, 0x69, 0x6e, 0x74,
                0x72, 0x61, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        };

        /* verify only up to known options, rest is not yet implemented */
        for (size_t i = 0, m = MIN(len, sizeof(advertisement)); i < m; i++) {
                if (test_stopped)
                        /* on stop, many header fields are zero */
                        switch (i) {
                        case 4: /* hop limit */
                        case 5: /* flags */
                        case 6 ... 7: /* router lifetime */
                        case 8 ... 11: /* reachable time */
                        case 12 ... 15: /* retrans timer */
                                ASSERT_EQ(buf[i], 0);
                                continue;
                        }

                ASSERT_EQ(buf[i], advertisement[i]);
        }
}

static int radv_recv(sd_event_source *s, int fd, uint32_t revents, void *userdata) {
        sd_radv *ra = ASSERT_PTR(userdata);
        _cleanup_free_ uint8_t *buf = NULL;
        ssize_t buflen;

        buflen = ASSERT_OK(next_datagram_size_fd(fd));
        ASSERT_NOT_NULL((buf = new0(uint8_t, buflen)));

        ASSERT_OK_EQ_ERRNO(read(fd, buf, buflen), buflen);

        dump_message(buf, buflen);
        verify_message(buf, buflen);

        if (test_stopped) {
                ASSERT_OK(sd_event_exit(sd_radv_get_event(ra), /* code= */ 0));
                return 0;
        }

        ASSERT_OK(sd_radv_stop(ra));
        test_stopped = true;
        return 0;
}

TEST(ra_ifindex_mismatch) {
        static const struct nd_router_solicit rs = {
                .nd_rs_type = ND_ROUTER_SOLICIT,
        };

        _cleanup_free_ uint8_t *buf = NULL;
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_radv_unrefp) sd_radv *ra = NULL;
        ssize_t buflen;

        ASSERT_OK_ERRNO(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, test_fd));

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_radv_new(&ra));
        ASSERT_OK(sd_radv_attach_event(ra, e, /* priority= */ 0));
        ASSERT_OK(sd_radv_set_ifindex(ra, 42));
        ASSERT_OK(sd_radv_start(ra));

        ASSERT_OK(sd_event_run(e, UINT64_MAX));
        buflen = ASSERT_OK(next_datagram_size_fd(test_fd[0]));
        ASSERT_NOT_NULL((buf = new(uint8_t, buflen)));
        ASSERT_OK_EQ_ERRNO(read(test_fd[0], buf, buflen), buflen);

        test_ifindex = 43;
        ASSERT_OK_EQ_ERRNO(write(test_fd[0], &rs, sizeof(rs)), (ssize_t) sizeof(rs));
        ASSERT_OK(sd_event_run(e, UINT64_MAX));
        ASSERT_ERROR(next_datagram_size_fd(test_fd[0]), EAGAIN);

        ASSERT_OK(sd_radv_stop(ra));
        test_fd[0] = safe_close(test_fd[0]);
}

TEST(ra_unspecified_rs_rate_limit) {
        static const struct nd_router_solicit rs = {
                .nd_rs_type = ND_ROUTER_SOLICIT,
        };

        _cleanup_free_ uint8_t *buf = NULL;
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_radv_unrefp) sd_radv *ra = NULL;
        struct in6_addr saved_sender = test_sender_address;
        usec_t next, scheduled;
        ssize_t buflen;

        ASSERT_OK_ERRNO(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, test_fd));

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_radv_new(&ra));
        ASSERT_OK(sd_radv_attach_event(ra, e, /* priority= */ 0));
        ASSERT_OK(sd_radv_set_ifindex(ra, 42));
        ASSERT_OK(sd_radv_start(ra));

        /* The first unsolicited RA. */
        ASSERT_OK(sd_event_run(e, UINT64_MAX));
        buflen = ASSERT_OK(next_datagram_size_fd(test_fd[0]));
        ASSERT_NOT_NULL((buf = new(uint8_t, buflen)));
        ASSERT_OK_EQ_ERRNO(read(test_fd[0], buf, buflen), buflen);
        ASSERT_GT(ra->last_multicast_usec, 0u);

        /* An RS from the unspecified address is answered with a multicast RA, which must not be sent
         * right away, but MIN_DELAY_BETWEEN_RAS plus a random delay after the previous one. */
        test_sender_address = (struct in6_addr) {};
        ASSERT_OK_EQ_ERRNO(write(test_fd[0], &rs, sizeof(rs)), (ssize_t) sizeof(rs));
        ASSERT_OK(sd_event_run(e, UINT64_MAX));
        ASSERT_ERROR(next_datagram_size_fd(test_fd[0]), EAGAIN);

        ASSERT_OK(sd_event_source_get_time(ra->timeout_event_source, &scheduled));
        ASSERT_GE(scheduled, ra->last_multicast_usec + RADV_MIN_DELAY_BETWEEN_RAS_USEC);
        ASSERT_LT(scheduled, ra->last_multicast_usec + RADV_MIN_DELAY_BETWEEN_RAS_USEC + RADV_MAX_RA_DELAY_TIME_USEC);

        /* More solicitations send nothing, and only ever move the scheduled RA earlier, never before
         * MIN_DELAY_BETWEEN_RAS after the previous one. */
        for (unsigned i = 0; i < 10; i++) {
                ASSERT_OK_EQ_ERRNO(write(test_fd[0], &rs, sizeof(rs)), (ssize_t) sizeof(rs));
                ASSERT_OK(sd_event_run(e, UINT64_MAX));
                ASSERT_ERROR(next_datagram_size_fd(test_fd[0]), EAGAIN);
                ASSERT_OK(sd_event_source_get_time(ra->timeout_event_source, &next));
                ASSERT_LE(next, scheduled);
                ASSERT_GE(next, ra->last_multicast_usec + RADV_MIN_DELAY_BETWEEN_RAS_USEC);
                scheduled = next;
        }

        test_sender_address = saved_sender;
        ASSERT_OK(sd_radv_stop(ra));
        test_fd[0] = safe_close(test_fd[0]);
}

static bool ra_has_prefix(const uint8_t *buf, size_t len, const struct in6_addr *address) {
        for (size_t offset = sizeof(struct nd_router_advert); offset + 2 <= len; ) {
                size_t optlen = buf[offset + 1] * 8;

                ASSERT_GT(optlen, 0u);
                ASSERT_LE(offset + optlen, len);

                if (buf[offset] == ND_OPT_PREFIX_INFORMATION) {
                        const struct nd_opt_prefix_info *pi =
                                (const struct nd_opt_prefix_info*) (buf + offset);

                        if (in6_addr_equal(&pi->nd_opt_pi_prefix, address))
                                return true;
                }

                offset += optlen;
        }

        return false;
}

TEST(ra_drop_expired_prefix) {
        static const struct nd_router_solicit rs = {
                .nd_rs_type = ND_ROUTER_SOLICIT,
        };
        static const struct in6_addr
                valid = { { { 0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef } } },
                expired = { { { 0x20, 0x01, 0x0d, 0xb8, 0x0b, 0x16, 0xd0, 0x0d } } };

        _cleanup_free_ uint8_t *buf = NULL;
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_radv_unrefp) sd_radv *ra = NULL;
        usec_t time_now;
        ssize_t buflen;

        ASSERT_OK_ERRNO(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, test_fd));

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_now(e, CLOCK_BOOTTIME, &time_now));
        ASSERT_OK(sd_radv_new(&ra));
        ASSERT_OK(sd_radv_attach_event(ra, e, /* priority= */ 0));
        ASSERT_OK(sd_radv_set_ifindex(ra, 42));

        ASSERT_OK(sd_radv_add_prefix(ra, &valid, 64, ND_OPT_PI_FLAG_ONLINK | ND_OPT_PI_FLAG_AUTO,
                                     RADV_DEFAULT_VALID_LIFETIME_USEC, RADV_DEFAULT_PREFERRED_LIFETIME_USEC,
                                     USEC_INFINITY, USEC_INFINITY));
        ASSERT_OK(sd_radv_add_prefix(ra, &expired, 64, ND_OPT_PI_FLAG_ONLINK | ND_OPT_PI_FLAG_AUTO,
                                     RADV_DEFAULT_VALID_LIFETIME_USEC, RADV_DEFAULT_PREFERRED_LIFETIME_USEC,
                                     time_now, time_now));

        ASSERT_OK(sd_radv_start(ra));
        ASSERT_OK(sd_event_run(e, UINT64_MAX));

        buflen = ASSERT_OK(next_datagram_size_fd(test_fd[0]));
        ASSERT_NOT_NULL((buf = new(uint8_t, buflen)));
        ASSERT_OK_EQ_ERRNO(read(test_fd[0], buf, buflen), buflen);

        ASSERT_TRUE(ra_has_prefix(buf, buflen, &valid));
        ASSERT_FALSE(ra_has_prefix(buf, buflen, &expired));

        /* Solicited RAs too. */
        ASSERT_OK(sd_radv_add_prefix(ra, &expired, 64, ND_OPT_PI_FLAG_ONLINK | ND_OPT_PI_FLAG_AUTO,
                                     RADV_DEFAULT_VALID_LIFETIME_USEC, RADV_DEFAULT_PREFERRED_LIFETIME_USEC,
                                     time_now, time_now));
        ASSERT_OK_EQ_ERRNO(write(test_fd[0], &rs, sizeof(rs)), (ssize_t) sizeof(rs));
        ASSERT_OK(sd_event_run(e, UINT64_MAX));

        buf = mfree(buf);
        buflen = ASSERT_OK(next_datagram_size_fd(test_fd[0]));
        ASSERT_NOT_NULL((buf = new(uint8_t, buflen)));
        ASSERT_OK_EQ_ERRNO(read(test_fd[0], buf, buflen), buflen);

        ASSERT_TRUE(ra_has_prefix(buf, buflen, &valid));
        ASSERT_FALSE(ra_has_prefix(buf, buflen, &expired));

        ASSERT_OK(sd_radv_stop(ra));
        test_fd[0] = safe_close(test_fd[0]);
}

TEST(ra) {
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_event_source_unrefp) sd_event_source *recv_router_advertisement = NULL;
        _cleanup_(sd_radv_unrefp) sd_radv *ra = NULL;
        int r;

        ASSERT_OK_ERRNO(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, test_fd));

        ASSERT_OK(sd_event_new(&e));

        ASSERT_OK(sd_radv_new(&ra));
        ASSERT_NOT_NULL(ra);

        ASSERT_OK(sd_radv_attach_event(ra, e, /* priority= */ 0));

        ASSERT_OK(sd_radv_set_ifindex(ra, 42));
        ASSERT_OK(sd_radv_set_router_lifetime(ra, 180 * USEC_PER_SEC));
        ASSERT_OK(sd_radv_set_hop_limit(ra, 64));
        ASSERT_OK(sd_radv_set_managed_information(ra, true));
        ASSERT_OK(sd_radv_set_other_information(ra, true));
        ASSERT_OK(sd_radv_set_mac(ra, &mac_addr));
        ASSERT_OK(sd_radv_add_rdnss(ra, 1, &test_rdnss, 60 * USEC_PER_SEC, USEC_INFINITY));
        ASSERT_OK(sd_radv_add_dnssl(ra, (char**) test_dnssl, 60 * USEC_PER_SEC, USEC_INFINITY));

        FOREACH_ARRAY(p, prefix, ELEMENTSOF(prefix)) {
                usec_t valid = p->valid > 0 ? p->valid * USEC_PER_SEC : RADV_DEFAULT_VALID_LIFETIME_USEC;
                usec_t preferred = p->preferred > 0 ? p->preferred * USEC_PER_SEC :
                                                      RADV_DEFAULT_PREFERRED_LIFETIME_USEC;

                printf("Test prefix %s\n", IN6_ADDR_PREFIX_TO_STRING(&p->address, p->prefixlen));

                /* If the first call succeeds, then the second call for the same prefix succeeds too. */
                for (unsigned i = 0; i < 2; i++) {
                        r = sd_radv_add_prefix(
                                        ra,
                                        &p->address,
                                        p->prefixlen,
                                        ND_OPT_PI_FLAG_ONLINK | ND_OPT_PI_FLAG_AUTO,
                                        valid,
                                        preferred,
                                        USEC_INFINITY,
                                        USEC_INFINITY);
                        if (p->successful)
                                ASSERT_OK(r);
                        else
                                ASSERT_ERROR(r, EEXIST);
                }
        }

        ASSERT_OK(sd_event_add_io(e, &recv_router_advertisement, test_fd[0], EPOLLIN, radv_recv, ra));
        ASSERT_OK(sd_event_source_set_io_fd_own(recv_router_advertisement, /* own= */ true));

        ASSERT_OK(sd_event_add_time_relative(e, /* ret= */ NULL, CLOCK_BOOTTIME,
                                             30 * USEC_PER_SEC, /* accuracy= */ 0,
                                             /* callback= */ NULL, INT_TO_PTR(-ETIMEDOUT)));

        ASSERT_OK(sd_radv_start(ra));

        ASSERT_OK(sd_event_loop(e));
}

DEFINE_TEST_MAIN(LOG_DEBUG);
