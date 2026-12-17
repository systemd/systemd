/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <unistd.h>

#include "sd-event.h"
#include "sd-ndisc.h"
#include "sd-radv.h"

#include "fd-util.h"
#include "fuzz.h"
#include "icmp6-packet.h"
#include "icmp6-test-util.h"
#include "icmp6-util.h"
#include "ndisc-option.h"
#include "set.h"
#include "socket-util.h"
#include "tests.h"

static void test_with_sd_ndisc(const uint8_t *data, size_t size) {
        struct ether_addr mac_addr = {
                .ether_addr_octet = {'A', 'B', 'C', '1', '2', '3'}
        };
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_ndisc_unrefp) sd_ndisc *nd = NULL;

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_ndisc_new(&nd));
        ASSERT_OK(sd_ndisc_attach_event(nd, e, /* priority= */ 0));
        ASSERT_OK(sd_ndisc_set_ifindex(nd, 42));
        ASSERT_OK(sd_ndisc_set_mac(nd, &mac_addr));
        ASSERT_OK(sd_ndisc_start(nd));
        ASSERT_EQ(write(test_fd[1], data, size), (ssize_t) size);
        (void) sd_event_run(e, UINT64_MAX);
        ASSERT_OK(sd_ndisc_stop(nd));
        test_fd[1] = safe_close(test_fd[1]);
        TAKE_FD(test_fd[0]); /* It should be already closed by sd_ndisc_stop(). */
}

static void test_with_sd_radv(const uint8_t *data, size_t size) {
        struct ether_addr mac_addr = {
                .ether_addr_octet = {'A', 'B', 'C', '1', '2', '3'}
        };
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;
        _cleanup_(sd_radv_unrefp) sd_radv *ra = NULL;

        ASSERT_OK(xsocketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK, /* protocol= */ 0, test_fd));

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_radv_new(&ra));
        ASSERT_OK(sd_radv_attach_event(ra, e, /* priority= */ 0));
        ASSERT_OK(sd_radv_set_ifindex(ra, 42));
        ASSERT_OK(sd_radv_set_mac(ra, &mac_addr));
        ASSERT_OK(sd_radv_start(ra));
        ASSERT_EQ(write(test_fd[0], data, size), (ssize_t) size);
        (void) sd_event_run(e, UINT64_MAX);
        ASSERT_OK(sd_radv_stop(ra));
        test_fd[0] = safe_close(test_fd[0]);
        TAKE_FD(test_fd[1]); /* It should be already closed by sd_radv_stop(). */
}

static void test_with_icmp6_packet(const uint8_t *data, size_t size) {
        _cleanup_close_pair_ int fd_pair[2] = EBADF_PAIR;
        _cleanup_(icmp6_packet_unrefp) ICMP6Packet *packet = NULL;
        _cleanup_set_free_ Set *options = NULL;

        ASSERT_OK(xsocketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, /* protocol= */ 0, fd_pair));
        ASSERT_EQ(write(fd_pair[1], data, size), (ssize_t) size);

        if (icmp6_packet_receive(fd_pair[0], &packet) < 0)
                return;

        if (ndisc_parse_options(packet, &options) < 0)
                return;

        if (ndisc_send(fd_pair[1], &IN6_ADDR_ALL_ROUTERS_MULTICAST,
                       icmp6_packet_get_header(packet), options, /* timestamp= */ 0) < 0)
                return;

        packet = icmp6_packet_unref(packet);
        options = set_free(options);

        if (icmp6_packet_receive(fd_pair[0], &packet) < 0)
                return;

        ASSERT_OK(ndisc_parse_options(packet, &options));
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
        if (outside_size_range(size, /* lower= */ 0, 2048))
                return 0;

        fuzz_setup_logging();

        test_with_sd_ndisc(data, size);
        test_with_sd_radv(data, size);
        test_with_icmp6_packet(data, size);
        return 0;
}
