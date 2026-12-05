/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/if_infiniband.h>
#include <net/if_arp.h>

#include "sd-json.h"

#include "alloc-util.h"
#include "dhcp-client-id-internal.h"
#include "dhcp-message.h"
#include "dhcp-message-dump.h"
#include "dhcp-route.h"
#include "dns-packet.h"
#include "dns-resolver-internal.h"
#include "ether-addr-util.h"
#include "fd-util.h"
#include "iovec-util.h"
#include "iovec-wrapper.h"
#include "ip-util.h"
#include "random-util.h"
#include "set.h"
#include "socket-util.h"
#include "strv.h"
#include "tests.h"

static void verify_header(sd_dhcp_message *m, uint32_t xid, const struct hw_addr_data *hw_addr) {
        ASSERT_EQ(be32toh(m->header.xid), xid);

        ASSERT_FALSE(dhcp_message_has_broadcast_flag(m));
        dhcp_message_set_broadcast_flag(m, true);
        ASSERT_TRUE(dhcp_message_has_broadcast_flag(m));
        dhcp_message_set_broadcast_flag(m, false);
        ASSERT_FALSE(dhcp_message_has_broadcast_flag(m));

        struct hw_addr_data a;
        ASSERT_OK(dhcp_message_get_hw_addr(m, &a));
        ASSERT_TRUE(hw_addr_equal(&a, hw_addr));
}

static void verify_flag(sd_dhcp_message *m) {
        ASSERT_TRUE(dhcp_message_has_option(m, SD_DHCP_OPTION_RAPID_COMMIT));
        ASSERT_OK(dhcp_message_get_option_flag(m, SD_DHCP_OPTION_RAPID_COMMIT));
        ASSERT_ERROR(dhcp_message_get_option_u8(m, SD_DHCP_OPTION_RAPID_COMMIT, /* ret= */ NULL), ENODATA); /* size mismatch */
}

static void verify_u8(sd_dhcp_message *m, uint8_t expected) {
        uint8_t u;
        ASSERT_OK(dhcp_message_get_option_u8(m, SD_DHCP_OPTION_MESSAGE_TYPE, &u));
        ASSERT_EQ(u, expected);
}

static void verify_u16(sd_dhcp_message *m, uint16_t expected) {
        uint16_t u;
        ASSERT_OK(dhcp_message_get_option_u16(m, SD_DHCP_OPTION_MAXIMUM_MESSAGE_SIZE, &u));
        ASSERT_EQ(u, expected);
}

static void verify_sec(sd_dhcp_message *m, usec_t expected) {
        usec_t t;
        ASSERT_OK(dhcp_message_get_option_sec(m, SD_DHCP_OPTION_IP_ADDRESS_LEASE_TIME, /* max_as_infinity= */ false, &t));
        ASSERT_EQ(t, expected);
        ASSERT_OK(dhcp_message_get_option_sec(m, SD_DHCP_OPTION_IP_ADDRESS_LEASE_TIME, /* max_as_infinity= */ true, &t));
        ASSERT_EQ(t, expected);
        ASSERT_OK(dhcp_message_get_option_sec(m, SD_DHCP_OPTION_RENEWAL_TIME, /* max_as_infinity= */ false, &t));
        ASSERT_EQ(t, UINT32_MAX * USEC_PER_SEC);
        ASSERT_OK(dhcp_message_get_option_sec(m, SD_DHCP_OPTION_RENEWAL_TIME, /* max_as_infinity= */ true, &t));
        ASSERT_EQ(t, USEC_INFINITY);
}

static void verify_address(sd_dhcp_message *m, const struct in_addr *expected) {
        struct in_addr a;
        ASSERT_OK(dhcp_message_get_option_be32(m, SD_DHCP_OPTION_REQUESTED_IP_ADDRESS, &a.s_addr));
        ASSERT_EQ(a.s_addr, expected->s_addr);
        ASSERT_OK(dhcp_message_get_option_address(m, SD_DHCP_OPTION_REQUESTED_IP_ADDRESS, &a));
        ASSERT_EQ(a.s_addr, expected->s_addr);
}

static void verify_addresses(
                sd_dhcp_message *m,
                size_t n_ntp, const struct in_addr *ntp,
                size_t n_sip, const struct in_addr *sip) {

        struct in_addr a;
        ASSERT_OK(dhcp_message_get_option_be32(m, SD_DHCP_OPTION_NTP_SERVER, &a.s_addr));
        ASSERT_EQ(a.s_addr, ntp->s_addr);
        ASSERT_OK(dhcp_message_get_option_address(m, SD_DHCP_OPTION_NTP_SERVER, &a));
        ASSERT_EQ(a.s_addr, ntp->s_addr);

        size_t n;
        _cleanup_free_ struct in_addr *addrs = NULL;
        ASSERT_OK(dhcp_message_get_option_addresses(m, SD_DHCP_OPTION_NTP_SERVER, &n, &addrs));
        ASSERT_MEMEQ_NN(addrs, sizeof(struct in_addr) * n, ntp, sizeof(struct in_addr) * n_ntp);

        ASSERT_ERROR(dhcp_message_get_option_be32(m, SD_DHCP_OPTION_SIP_SERVER, /* ret= */ NULL), ENODATA);
        ASSERT_ERROR(dhcp_message_get_option_address(m, SD_DHCP_OPTION_SIP_SERVER, /* ret= */ NULL), ENODATA);

        addrs = mfree(addrs);
        ASSERT_OK(dhcp_message_get_option_addresses(m, SD_DHCP_OPTION_SIP_SERVER, &n, &addrs));
        ASSERT_MEMEQ_NN(addrs, sizeof(struct in_addr) * n, sip, sizeof(struct in_addr) * n_sip);
}

static void verify_string(sd_dhcp_message *m, const char *expected) {
        _cleanup_free_ char *s = NULL;
        ASSERT_OK(dhcp_message_get_option_string(m, SD_DHCP_OPTION_VENDOR_CLASS_IDENTIFIER, &s));
        ASSERT_STREQ(s, expected);
}

static void verify_multiple_strings(sd_dhcp_message *m, char * const *expected) {
        _cleanup_free_ char *s = NULL;
        ASSERT_OK(dhcp_message_get_option_string(m, SD_DHCP_OPTION_ROOT_PATH, &s));
        _cleanup_free_ char *joined = ASSERT_NOT_NULL(strv_join(expected, /* separator= */ ""));
        ASSERT_STREQ(s, joined);
}

static void verify_routes(sd_dhcp_message *m, size_t n_expected, const sd_dhcp_route *expected) {
        uint8_t code;
        FOREACH_ARGUMENT(code,
                         SD_DHCP_OPTION_STATIC_ROUTE,
                         SD_DHCP_OPTION_CLASSLESS_STATIC_ROUTE,
                         SD_DHCP_OPTION_PRIVATE_CLASSLESS_STATIC_ROUTE) {

                _cleanup_free_ sd_dhcp_route *routes = NULL;
                size_t n;
                ASSERT_OK(dhcp_message_get_option_routes(m, code, &n, &routes));
                ASSERT_EQ(n, n_expected);
                for (size_t i = 0; i < n; i++) {
                        ASSERT_EQ(routes[i].dst_addr.s_addr, expected[i].dst_addr.s_addr);
                        ASSERT_EQ(routes[i].gw_addr.s_addr, expected[i].gw_addr.s_addr);
                        ASSERT_EQ(routes[i].dst_prefixlen, expected[i].dst_prefixlen);
                }
        }
}

static void verify_6rd(
                sd_dhcp_message *m,
                uint8_t expected_ipv4masklen,
                uint8_t expected_prefixlen,
                const struct in6_addr *expected_prefix,
                size_t expected_n_br_addresses,
                const struct in_addr *expected_br_addresses) {

        uint8_t ipv4masklen, prefixlen;
        struct in6_addr prefix;
        size_t n_br_addresses;
        _cleanup_free_ struct in_addr *br_addresses = NULL;

        ASSERT_OK(dhcp_message_get_option_6rd(m, /* ret_ipv4masklen= */ NULL, /* ret_prefixlen= */ NULL, /* ret_prefix= */ NULL, /* ret_n_br_addresses= */ NULL, /* ret_br_addresses= */ NULL));
        ASSERT_OK(dhcp_message_get_option_6rd(m, &ipv4masklen, &prefixlen, &prefix, &n_br_addresses, &br_addresses));
        ASSERT_EQ(ipv4masklen, expected_ipv4masklen);
        ASSERT_EQ(prefixlen, expected_prefixlen);
        ASSERT_TRUE(in6_addr_equal(&prefix, expected_prefix));
        ASSERT_MEMEQ_NN(br_addresses, sizeof(struct in_addr) * n_br_addresses, expected_br_addresses, sizeof(struct in_addr) * expected_n_br_addresses);
}

static void verify_client_id(sd_dhcp_message *m, const sd_dhcp_client_id *expected) {
        sd_dhcp_client_id id = {};
        ASSERT_OK(dhcp_message_get_option_client_id(m, &id));
        ASSERT_EQ(client_id_compare_func(&id, expected), 0);
}

static void verify_prl(sd_dhcp_message *m, Set *expected) {
        _cleanup_set_free_ Set *set = NULL;
        ASSERT_OK(dhcp_message_get_option_parameter_request_list(m, &set));
        ASSERT_TRUE(set_equal(set, expected));
}

static void verify_hostname(sd_dhcp_message *m, const char *expected) {
        _cleanup_free_ char *s = NULL;
        ASSERT_OK(dhcp_message_get_option_hostname(m, &s));
        ASSERT_STREQ(s, expected);
}

static void verify_sub_tlv(sd_dhcp_message *m, TLV *expected) {
        _cleanup_(tlv_unrefp) TLV *tlv = NULL;
        ASSERT_OK(dhcp_message_get_option_sub_tlv(
                                  m,
                                  SD_DHCP_OPTION_VENDOR_SPECIFIC_INFORMATION,
                                  TLV_DHCP4_SUBOPTION,
                                  &tlv));

        _cleanup_(iovec_done) struct iovec iov = {}, iov_expected = {};
        ASSERT_OK(tlv_build(tlv, &iov));
        ASSERT_OK(tlv_build(expected, &iov_expected));
        ASSERT_IOVEC_EQ(&iov, &iov_expected);
}

static void verify_length_prefixed_data(sd_dhcp_message *m, const struct iovec_wrapper *expected) {
        _cleanup_(iovw_done_free) struct iovec_wrapper iovw = {};
        ASSERT_OK(dhcp_message_get_option_length_prefixed_data(m, SD_DHCP_OPTION_USER_CLASS, 1, &iovw));
        ASSERT_IOVW_EQ(&iovw, expected);
}

static void verify_send_udp(sd_dhcp_message *message, uint32_t xid, const struct hw_addr_data *hw_addr) {
        _cleanup_close_pair_ int socket_fd[2] = EBADF_PAIR;
        ASSERT_OK_ERRNO(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, socket_fd));

        ASSERT_OK(dhcp_message_send_udp(
                                  message,
                                  socket_fd[0],
                                  /* src_addr= */ htobe32(0xC0000201), /* 192.0.2.1 */
                                  /* dst_addr= */ htobe32(0xC0000202), /* 192.0.2.2 */
                                  /* dst_port= */ DHCP_PORT_CLIENT));

        ssize_t buflen = ASSERT_OK_POSITIVE(next_datagram_size_fd(socket_fd[1]));
        _cleanup_free_ void *buf = ASSERT_NOT_NULL(malloc0(buflen));

        struct msghdr msg = {
                .msg_iov = &IOVEC_MAKE(buf, buflen),
                .msg_iovlen = 1,
        };
        ssize_t len = ASSERT_OK_ERRNO(recvmsg_safe(socket_fd[1], &msg, MSG_DONTWAIT));
        ASSERT_EQ((size_t) len, dhcp_message_payload_size(message));

        _cleanup_(sd_dhcp_message_unrefp) sd_dhcp_message *m = NULL;
        ASSERT_OK(dhcp_message_parse(
                                  &IOVEC_MAKE(buf, len),
                                  BOOTREQUEST,
                                  &xid,
                                  ARPHRD_ETHER,
                                  hw_addr,
                                  &m));

        /* Verify the received message. */
        _cleanup_(iovw_done_free) struct iovec_wrapper iovw = {}, iovw2 = {};
        ASSERT_OK(dhcp_message_build(message, &iovw));
        ASSERT_OK(dhcp_message_build(m, &iovw2));
        ASSERT_IOVW_EQ(&iovw, &iovw2);
}

static void verify_send_raw(sd_dhcp_message *message, uint32_t xid, const struct hw_addr_data *hw_addr) {
        _cleanup_close_pair_ int socket_fd[2] = EBADF_PAIR;
        ASSERT_OK_ERRNO(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, socket_fd));

        ASSERT_OK(dhcp_message_send_raw(
                                  message,
                                  socket_fd[0],
                                  /* ifindex= */ 42,
                                  /* src_addr= */ htobe32(0xC0000201), /* 192.0.2.1 */
                                  /* src_port= */ DHCP_PORT_SERVER,
                                  /* dst_hw_addr= */ &(struct hw_addr_data) {
                                          .length = 6,
                                          .ether = {{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, }},
                                  },
                                  /* dst_addr= */ htobe32(0xC0000202), /* 192.0.2.2 */
                                  /* dst_port= */ DHCP_PORT_CLIENT,
                                  /* ip_service_type= */ IPTOS_CLASS_CS6));

        ssize_t buflen = ASSERT_OK_POSITIVE(next_datagram_size_fd(socket_fd[1]));
        _cleanup_free_ void *buf = ASSERT_NOT_NULL(malloc0(buflen));

        struct msghdr msg = {
                .msg_iov = &IOVEC_MAKE(buf, buflen),
                .msg_iovlen = 1,
        };
        ssize_t len = ASSERT_OK_ERRNO(recvmsg_safe(socket_fd[1], &msg, MSG_DONTWAIT));
        ASSERT_EQ((size_t) len, dhcp_message_packet_size(message));

        struct iovec payload;
        ASSERT_OK(udp_packet_verify(
                                  &IOVEC_MAKE(buf, len),
                                  DHCP_PORT_CLIENT,
                                  /* checksum= */ true,
                                  &payload));

        _cleanup_(sd_dhcp_message_unrefp) sd_dhcp_message *m = NULL;
        ASSERT_OK(dhcp_message_parse(
                                  &payload,
                                  BOOTREQUEST,
                                  &xid,
                                  ARPHRD_ETHER,
                                  hw_addr,
                                  &m));

        /* Verify the received message. */
        _cleanup_(iovw_done_free) struct iovec_wrapper iovw = {}, iovw2 = {};
        ASSERT_OK(dhcp_message_build(message, &iovw));
        ASSERT_OK(dhcp_message_build(m, &iovw2));
        ASSERT_IOVW_EQ(&iovw, &iovw2);
}

TEST(dhcp_message) {
        _cleanup_(sd_dhcp_message_unrefp) sd_dhcp_message *m = NULL;

        ASSERT_OK(dhcp_message_new(&m));
        ASSERT_NOT_NULL(m);

        uint32_t xid = random_u32();

        struct hw_addr_data hw_addr = {
                .length = ETH_ALEN,
                .ether = {{ 'A', 'B', 'C', '1', '2', '3' }},
        };

        usec_t lease_time = USEC_PER_DAY;

        /* 192.0.2.42 */
        struct in_addr addr = { .s_addr = htobe32(0xC000022a) };

        /* 192.0.2.1 - 4 */
        struct in_addr ntp[4] = {
                { .s_addr = htobe32(0xC0000201) },
                { .s_addr = htobe32(0xC0000202) },
                { .s_addr = htobe32(0xC0000203) },
                { .s_addr = htobe32(0xC0000204) },
        };

        /* 192.0.2.17 - 20 */
        struct in_addr sip[4] = {
                { .s_addr = htobe32(0xC0000211) },
                { .s_addr = htobe32(0xC0000212) },
                { .s_addr = htobe32(0xC0000213) },
                { .s_addr = htobe32(0xC0000214) },
        };

        struct sd_dhcp_route routes[3] = {
                { /* class A: 10.0.0.0/8 -> 192.0.2.33 */
                        .dst_addr = { .s_addr = htobe32(0x0A000000) },
                        .gw_addr  = { .s_addr = htobe32(0xC0000221) },
                        .dst_prefixlen = 8,
                },
                { /* class B: 172.16.0.0/16 -> 192.0.2.34 */
                        .dst_addr = { .s_addr = htobe32(0xAC100000) },
                        .gw_addr  = { .s_addr = htobe32(0xC0000222) },
                        .dst_prefixlen = 16,
                },
                { /* class C: 192.168.0.0/24 -> 192.0.2.35 */
                        .dst_addr = { .s_addr = htobe32(0xC0A80000) },
                        .gw_addr  = { .s_addr = htobe32(0xC0000223) },
                        .dst_prefixlen = 24,
                },
        };

        uint8_t sixrd_ipv4masklen = 24;
        uint8_t sixrd_prefixlen = 64;
        struct in6_addr sixrd_prefix = {
                .s6_addr = { 0x20, 0x01, 0x0d, 0xb8, },
        };
        struct in_addr sixrd_br_addresses[3] = {
                { .s_addr = htobe32(0xC0000231) },
                { .s_addr = htobe32(0xC0000232) },
                { .s_addr = htobe32(0xC0000233) },
        };

        sd_dhcp_client_id id = {
                .raw = { 1, 3, 3, 3, 3, 3, 3, },
                .size = 7,
        };

        _cleanup_set_free_ Set *prl = NULL;
        for (uint8_t i = SD_DHCP_OPTION_PRIVATE_BASE; i <= SD_DHCP_OPTION_PRIVATE_LAST; i++)
                ASSERT_OK(set_ensure_put(&prl, /* hash_ops= */ NULL, UINT_TO_PTR(i)));

        const char *hostname = "test-node.example.com";
        const char *vendor_class = "hogehoge";
        char **root_path = STRV_MAKE("/path/to/root", "/hogehoge/foofoo");

        _cleanup_(iovw_done_free) struct iovec_wrapper user_class = {}, user_class_1 = {}, user_class_2 = {};
        FOREACH_STRING(s, "hoge", "foo", "bar") {
                ASSERT_OK(iovw_extend(&user_class, s, strlen(s)));
                ASSERT_OK(iovw_extend(&user_class_1, s, strlen(s)));
        }
        FOREACH_STRING(s, "aaa", "bbb", "ccc") {
                ASSERT_OK(iovw_extend(&user_class, s, strlen(s)));
                ASSERT_OK(iovw_extend(&user_class_2, s, strlen(s)));
        }

        _cleanup_(tlv_done) TLV vendor = TLV_INIT(TLV_DHCP4_SUBOPTION);
        for (unsigned i = 0; i < 3; i++) {
                uint8_t buf[255];
                memset(buf, 42 + i, sizeof(buf));
                ASSERT_OK(tlv_append(&vendor, i + 1, 255, buf));
        }

        ASSERT_OK(dhcp_message_init_header(
                                  m,
                                  BOOTREQUEST,
                                  xid,
                                  ARPHRD_ETHER,
                                  &hw_addr));

        /* header */
        verify_header(m, xid, &hw_addr);

        ASSERT_ERROR(dhcp_message_append_option(m, SD_DHCP_OPTION_PAD, /* length= */ 0, /* data= */ NULL), EINVAL);
        ASSERT_ERROR(dhcp_message_append_option(m, SD_DHCP_OPTION_END, /* length= */ 0, /* data= */ NULL), EINVAL);

        /* multiple strings */
        STRV_FOREACH(s, root_path)
                ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_ROOT_PATH, strlen(*s), *s));
        verify_multiple_strings(m, root_path);

        /* flag */
        ASSERT_ERROR(dhcp_message_get_option_flag(m, SD_DHCP_OPTION_RAPID_COMMIT), ENODATA);
        ASSERT_OK(dhcp_message_append_option_flag(m, SD_DHCP_OPTION_RAPID_COMMIT));
        ASSERT_ERROR(dhcp_message_append_option_flag(m, SD_DHCP_OPTION_RAPID_COMMIT), EEXIST);
        verify_flag(m);

        /* u8 */
        ASSERT_ERROR(dhcp_message_get_option_u8(m, SD_DHCP_OPTION_MESSAGE_TYPE, /* ret= */ NULL), ENODATA);
        ASSERT_OK(dhcp_message_append_option_u8(m, SD_DHCP_OPTION_MESSAGE_TYPE, DHCP_DISCOVER));
        ASSERT_ERROR(dhcp_message_append_option_u8(m, SD_DHCP_OPTION_MESSAGE_TYPE, DHCP_REQUEST), EEXIST);
        verify_u8(m, DHCP_DISCOVER);

        /* u16 */
        ASSERT_OK(dhcp_message_append_option_u16(m, SD_DHCP_OPTION_MAXIMUM_MESSAGE_SIZE, 512));
        ASSERT_ERROR(dhcp_message_append_option_u16(m, SD_DHCP_OPTION_MAXIMUM_MESSAGE_SIZE, 1024), EEXIST);
        ASSERT_ERROR(dhcp_message_append_option_u8(m, SD_DHCP_OPTION_MAXIMUM_MESSAGE_SIZE, 32), EEXIST);
        verify_u16(m, 512);

        /* sec */
        ASSERT_OK(dhcp_message_append_option_sec(m, SD_DHCP_OPTION_IP_ADDRESS_LEASE_TIME, lease_time));
        ASSERT_OK(dhcp_message_append_option_sec(m, SD_DHCP_OPTION_RENEWAL_TIME, USEC_INFINITY));
        verify_sec(m, lease_time);

        /* address */
        ASSERT_OK(dhcp_message_append_option_be32(m, SD_DHCP_OPTION_REQUESTED_IP_ADDRESS, addr.s_addr));
        ASSERT_ERROR(dhcp_message_append_option_be32(m, SD_DHCP_OPTION_REQUESTED_IP_ADDRESS, addr.s_addr), EEXIST);
        ASSERT_ERROR(dhcp_message_append_option_address(m, SD_DHCP_OPTION_REQUESTED_IP_ADDRESS, &addr), EEXIST);
        dhcp_message_remove_option(m, SD_DHCP_OPTION_REQUESTED_IP_ADDRESS);
        ASSERT_OK(dhcp_message_append_option_address(m, SD_DHCP_OPTION_REQUESTED_IP_ADDRESS, &addr));
        verify_address(m, &addr);

        /* multiple addresses */
        ASSERT_OK(dhcp_message_append_option_address(m, SD_DHCP_OPTION_NTP_SERVER, &ntp[0]));
        ASSERT_OK(dhcp_message_append_option_addresses(m, SD_DHCP_OPTION_NTP_SERVER, ELEMENTSOF(ntp) - 1, ntp + 1));
        ASSERT_OK(dhcp_message_append_option_addresses(m, SD_DHCP_OPTION_SIP_SERVER, ELEMENTSOF(sip), sip));
        ASSERT_ERROR(dhcp_message_append_option_addresses(m, SD_DHCP_OPTION_SIP_SERVER, ELEMENTSOF(sip), sip), EEXIST);
        ASSERT_OK(dhcp_message_append_option_addresses(m, SD_DHCP_OPTION_SIP_SERVER, /* n_addr= */ 0, /* addr= */ NULL));
        verify_addresses(m, ELEMENTSOF(ntp), ntp, ELEMENTSOF(sip), sip);

        /* string */
        ASSERT_ERROR(dhcp_message_get_option_string(m, SD_DHCP_OPTION_VENDOR_CLASS_IDENTIFIER, /* ret= */ NULL), ENODATA);
        ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_VENDOR_CLASS_IDENTIFIER, /* length= */ 0, /* data= */ NULL));
        ASSERT_ERROR(dhcp_message_get_option_string(m, SD_DHCP_OPTION_VENDOR_CLASS_IDENTIFIER, /* ret= */ NULL), ENODATA);
        ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_VENDOR_CLASS_IDENTIFIER, 1, "\0"));
        ASSERT_ERROR(dhcp_message_get_option_string(m, SD_DHCP_OPTION_VENDOR_CLASS_IDENTIFIER, /* ret= */ NULL), ENODATA);
        ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_VENDOR_CLASS_IDENTIFIER, 9, "hoge\0hoge"));
        ASSERT_ERROR(dhcp_message_get_option_string(m, SD_DHCP_OPTION_VENDOR_CLASS_IDENTIFIER, /* ret= */ NULL), EBADMSG);
        ASSERT_ERROR(dhcp_message_append_option_string(m, SD_DHCP_OPTION_VENDOR_CLASS_IDENTIFIER, vendor_class), EEXIST);
        dhcp_message_remove_option(m, SD_DHCP_OPTION_VENDOR_CLASS_IDENTIFIER);
        ASSERT_OK(dhcp_message_append_option_string(m, SD_DHCP_OPTION_VENDOR_CLASS_IDENTIFIER, vendor_class));
        verify_string(m, vendor_class);

        /* routes */
        ASSERT_OK(dhcp_message_append_option_routes(m, SD_DHCP_OPTION_STATIC_ROUTE, ELEMENTSOF(routes), routes));
        ASSERT_OK(dhcp_message_append_option_routes(m, SD_DHCP_OPTION_CLASSLESS_STATIC_ROUTE, ELEMENTSOF(routes), routes));
        ASSERT_OK(dhcp_message_append_option_routes(m, SD_DHCP_OPTION_PRIVATE_CLASSLESS_STATIC_ROUTE, ELEMENTSOF(routes), routes));
        verify_routes(m, ELEMENTSOF(routes), routes);

        /* 6rd */
        ASSERT_ERROR(dhcp_message_append_option_6rd(m, 33, sixrd_prefixlen, &sixrd_prefix, 1, sixrd_br_addresses), EINVAL);
        ASSERT_ERROR(dhcp_message_append_option_6rd(m, sixrd_ipv4masklen, 127, &sixrd_prefix, 1, sixrd_br_addresses), EINVAL);
        ASSERT_ERROR(dhcp_message_append_option_6rd(m, 32, /* prefixlen= */ 0, &sixrd_prefix, 1, sixrd_br_addresses), EINVAL);
        ASSERT_ERROR(dhcp_message_append_option_6rd(m, sixrd_ipv4masklen, sixrd_prefixlen, &sixrd_prefix, /* n_br_addresses= */ 0, sixrd_br_addresses), EINVAL);
        ASSERT_ERROR(dhcp_message_append_option_6rd(m, sixrd_ipv4masklen, sixrd_prefixlen, &sixrd_prefix, SIZE_MAX, sixrd_br_addresses), ENOBUFS);
        ASSERT_OK(dhcp_message_append_option_6rd(m, sixrd_ipv4masklen, sixrd_prefixlen, &sixrd_prefix, 1, sixrd_br_addresses));
        ASSERT_ERROR(dhcp_message_append_option_6rd(m, sixrd_ipv4masklen, sixrd_prefixlen, &sixrd_prefix, 1, sixrd_br_addresses), EEXIST);
        ASSERT_OK(dhcp_message_append_option_addresses(m, SD_DHCP_OPTION_6RD, ELEMENTSOF(sixrd_br_addresses) - 1, sixrd_br_addresses + 1));
        verify_6rd(m, sixrd_ipv4masklen, sixrd_prefixlen, &sixrd_prefix, ELEMENTSOF(sixrd_br_addresses), sixrd_br_addresses);

        /* client ID */
        ASSERT_OK(dhcp_message_append_option_client_id(m, &id));
        verify_client_id(m, &id);

        /* parameter request list */
        ASSERT_OK(dhcp_message_append_option_parameter_request_list(m, prl));
        ASSERT_OK(dhcp_message_append_option_parameter_request_list(m, prl));
        verify_prl(m, prl);

        /* hostname */
        ASSERT_OK(dhcp_message_append_option_hostname(m, /* flags= */ 0, /* is_client= */ false, "hogehoge"));
        ASSERT_ERROR(dhcp_message_append_option_hostname(m, /* flags= */ 0, /* is_client= */ false, hostname), EEXIST);
        dhcp_message_remove_option(m, SD_DHCP_OPTION_FQDN);
        ASSERT_ERROR(dhcp_message_append_option_hostname(m, /* flags= */ 0, /* is_client= */ false, hostname), EEXIST);
        dhcp_message_remove_option(m, SD_DHCP_OPTION_HOST_NAME);
        ASSERT_OK(dhcp_message_append_option_hostname(m, /* flags= */ 0, /* is_client= */ false, "hogehoge.example.com"));
        ASSERT_ERROR(dhcp_message_append_option_hostname(m, /* flags= */ 0, /* is_client= */ false, hostname), EEXIST);
        dhcp_message_remove_option(m, SD_DHCP_OPTION_HOST_NAME);
        ASSERT_ERROR(dhcp_message_append_option_hostname(m, /* flags= */ 0, /* is_client= */ false, hostname), EEXIST);
        dhcp_message_remove_option(m, SD_DHCP_OPTION_FQDN);
        ASSERT_OK(dhcp_message_append_option_hostname(m, /* flags= */ 0, /* is_client= */ false, hostname));
        verify_hostname(m, hostname);

        /* vendor specific */
        ASSERT_OK(dhcp_message_append_option_sub_tlv(m, SD_DHCP_OPTION_VENDOR_SPECIFIC_INFORMATION, &vendor));
        ASSERT_ERROR(dhcp_message_append_option_sub_tlv(m, SD_DHCP_OPTION_VENDOR_SPECIFIC_INFORMATION, &vendor), EEXIST);
        verify_sub_tlv(m, &vendor);

        /* user class */
        ASSERT_OK(dhcp_message_append_option_length_prefixed_data(m, SD_DHCP_OPTION_USER_CLASS, 1, &user_class_1));
        ASSERT_OK(dhcp_message_append_option_length_prefixed_data(m, SD_DHCP_OPTION_USER_CLASS, 1, &user_class_2));
        verify_length_prefixed_data(m, &user_class);

        /* build and parse */
        _cleanup_(iovw_done_free) struct iovec_wrapper iovw = {};
        ASSERT_OK(dhcp_message_build(m, &iovw));

        _cleanup_(iovec_done) struct iovec joined = {};
        ASSERT_OK(iovw_concat(&iovw, &joined));
        ASSERT_EQ(joined.iov_len, dhcp_message_payload_size(m));

        _cleanup_(sd_dhcp_message_unrefp) sd_dhcp_message *m2 = NULL;
        ASSERT_OK(dhcp_message_parse(
                                  &joined,
                                  BOOTREQUEST,
                                  &xid,
                                  ARPHRD_ETHER,
                                  &hw_addr,
                                  &m2));

        ASSERT_MEMEQ(&m2->header, &m->header, sizeof(m->header));

        /* verify parsed message */
        verify_header(m2, xid, &hw_addr);
        verify_multiple_strings(m2, root_path);
        verify_flag(m2);
        verify_u8(m2, DHCP_DISCOVER);
        verify_u16(m2, 512);
        verify_sec(m2, lease_time);
        verify_address(m2, &addr);
        verify_addresses(m2, ELEMENTSOF(ntp), ntp, ELEMENTSOF(sip), sip);
        verify_string(m2, vendor_class);
        verify_routes(m2, ELEMENTSOF(routes), routes);
        verify_6rd(m2, sixrd_ipv4masklen, sixrd_prefixlen, &sixrd_prefix, ELEMENTSOF(sixrd_br_addresses), sixrd_br_addresses);
        verify_client_id(m2, &id);
        verify_prl(m2, prl);
        verify_hostname(m2, hostname);
        verify_sub_tlv(m2, &vendor);
        verify_length_prefixed_data(m2, &user_class);

        /* build again, and verify the packet */
        _cleanup_(iovw_done_free) struct iovec_wrapper iovw2 = {};
        ASSERT_OK(dhcp_message_build(m2, &iovw2));
        ASSERT_IOVW_EQ(&iovw, &iovw2);

        /* json */
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *v = NULL;
        ASSERT_OK(dhcp_message_build_json(m, &v));

        _cleanup_(sd_dhcp_message_unrefp) sd_dhcp_message *m3 = NULL;
        ASSERT_OK(dhcp_message_parse_json(v, &m3));

        _cleanup_(iovw_done_free) struct iovec_wrapper iovw3 = {};
        ASSERT_OK(dhcp_message_build(m3, &iovw3));
        ASSERT_IOVW_EQ(&iovw, &iovw3);

        /* send */
        verify_send_udp(m, xid, &hw_addr);
        verify_send_raw(m, xid, &hw_addr);

        /* dump */
        ASSERT_OK(dump_dhcp_message(m, /* args= */ NULL, DUMP_DHCP_MESSAGE_LEGEND | DUMP_DHCP_MESSAGE_FULL));
}

TEST(dhcp_message_infiniband) {
        /* RFC 4390 section 2.1: on IPoIB, htype is 32, hlen is 0 and chaddr is zeroed. Hence, the
         * link-layer address of the client is never carried in the header and cannot be verified. */

        _cleanup_(sd_dhcp_message_unrefp) sd_dhcp_message *m = NULL;
        ASSERT_OK(dhcp_message_new(&m));
        ASSERT_NOT_NULL(m);

        uint32_t xid = random_u32();

        struct hw_addr_data hw_addr = { .length = INFINIBAND_ALEN };
        for (size_t i = 0; i < INFINIBAND_ALEN; i++)
                hw_addr.bytes[i] = i + 1;

        ASSERT_OK(dhcp_message_init_header(
                                  m,
                                  BOOTREPLY,
                                  xid,
                                  ARPHRD_INFINIBAND,
                                  &hw_addr));

        ASSERT_EQ(m->header.htype, ARPHRD_INFINIBAND);
        ASSERT_EQ(m->header.hlen, 0u);
        ASSERT_EQ(memcmp(m->header.chaddr, (const uint8_t[sizeof_field(DHCPMessageHeader, chaddr)]) {},
                         sizeof(m->header.chaddr)), 0);

        ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_MESSAGE_TYPE, 1, &(uint8_t) { DHCP_OFFER }));

        _cleanup_(iovw_done_free) struct iovec_wrapper iovw = {};
        ASSERT_OK(dhcp_message_build(m, &iovw));

        _cleanup_(iovec_done) struct iovec joined = {};
        ASSERT_OK(iovw_concat(&iovw, &joined));

        /* The message must be accepted even though chaddr does not contain the client's address. */
        _cleanup_(sd_dhcp_message_unrefp) sd_dhcp_message *m2 = NULL;
        ASSERT_OK(dhcp_message_parse(
                                  &joined,
                                  BOOTREPLY,
                                  &xid,
                                  ARPHRD_INFINIBAND,
                                  &hw_addr,
                                  &m2));
        ASSERT_EQ(memcmp(&m2->header, &m->header, sizeof(m->header)), 0);

        /* A non-zero hlen is a protocol violation on InfiniBand. */
        DHCPMessageHeader *header = joined.iov_base;
        header->hlen = ETH_ALEN;

        _cleanup_(sd_dhcp_message_unrefp) sd_dhcp_message *m3 = NULL;
        ASSERT_ERROR(dhcp_message_parse(
                                  &joined,
                                  BOOTREPLY,
                                  &xid,
                                  ARPHRD_INFINIBAND,
                                  &hw_addr,
                                  &m3), EBADMSG);
}

static void test_domains_one(size_t len, const uint8_t *data, char * const *expected) {
        _cleanup_strv_free_ char **strv = NULL;
        _cleanup_(sd_dhcp_message_unrefp) sd_dhcp_message *m = NULL;
        ASSERT_OK(dhcp_message_new(&m));

        ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_DOMAIN_SEARCH, len, data));
        ASSERT_OK(dhcp_message_get_option_domains(m, SD_DHCP_OPTION_DOMAIN_SEARCH, &strv));
        ASSERT_STRV_EQ(strv, expected);

        dhcp_message_remove_option(m, SD_DHCP_OPTION_DOMAIN_SEARCH);
        strv = strv_free(strv);

        ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_DOMAIN_SEARCH, len / 2, data));
        ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_DOMAIN_SEARCH, len - len / 2, data + len / 2));
        ASSERT_OK(dhcp_message_get_option_domains(m, SD_DHCP_OPTION_DOMAIN_SEARCH, &strv));
        ASSERT_STRV_EQ(strv, expected);

        strv = strv_free(strv);

        _cleanup_free_ uint8_t *sip = new(uint8_t, len + 1);
        sip[0] = 0;
        memcpy(sip + 1, data, len);

        ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_SIP_SERVER, len + 1, sip));
        ASSERT_OK(dhcp_message_get_option_domains(m, SD_DHCP_OPTION_SIP_SERVER, &strv));
        ASSERT_STRV_EQ(strv, expected);

        dhcp_message_remove_option(m, SD_DHCP_OPTION_SIP_SERVER);
        strv = strv_free(strv);

        ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_SIP_SERVER, (len + 1) / 2, sip));
        ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_SIP_SERVER, len + 1 - (len + 1) / 2, sip + (len + 1) / 2));
        ASSERT_OK(dhcp_message_get_option_domains(m, SD_DHCP_OPTION_SIP_SERVER, &strv));
        ASSERT_STRV_EQ(strv, expected);

        ASSERT_OK(dump_dhcp_message(m, STRV_MAKE("119", "120"), DUMP_DHCP_MESSAGE_LEGEND | DUMP_DHCP_MESSAGE_FULL));
}

TEST(6rd_zero_prefixlen) {
        _cleanup_(sd_dhcp_message_unrefp) sd_dhcp_message *m = NULL;
        ASSERT_OK(dhcp_message_new(&m));

        /* IPv4MaskLen=32 and 6rdPrefixLen=0 make the delegated prefix ::/0. */
        static const uint8_t option[] = {
                32, 0,
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                192, 0, 2, 1,
        };

        ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_6RD, sizeof(option), option));
        ASSERT_ERROR(dhcp_message_get_option_6rd(
                        m,
                        /* ret_ipv4masklen= */ NULL,
                        /* ret_prefixlen= */ NULL,
                        /* ret_prefix= */ NULL,
                        /* ret_n_br_addresses= */ NULL,
                        /* ret_br_addresses= */ NULL), EBADMSG);
}

static void test_domains_fail(size_t len, const uint8_t *data) {
        _cleanup_(sd_dhcp_message_unrefp) sd_dhcp_message *m = NULL;
        ASSERT_OK(dhcp_message_new(&m));

        ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_DOMAIN_SEARCH, len, data));
        ASSERT_ERROR(dhcp_message_get_option_domains(m, SD_DHCP_OPTION_DOMAIN_SEARCH, /* ret= */ NULL), EBADMSG);

        dhcp_message_remove_option(m, SD_DHCP_OPTION_DOMAIN_SEARCH);

        _cleanup_free_ uint8_t *sip = new(uint8_t, len + 1);
        sip[0] = 0;
        memcpy(sip + 1, data, len);

        ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_SIP_SERVER, len + 1, sip));
        ASSERT_ERROR(dhcp_message_get_option_domains(m, SD_DHCP_OPTION_SIP_SERVER, /* ret= */ NULL), EBADMSG);
}

TEST(domains) {
        /* simple */
        static uint8_t simple[] = {
                7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
                3, 'c', 'o', 'm',
                0,
                4, 'h', 'o', 'g', 'e',
                3, 'f', 'o', 'o',
                0,
        };
        test_domains_one(ELEMENTSOF(simple), simple,
                         STRV_MAKE("example.com", "hoge.foo"));

        /* compressed */
        static uint8_t compressed[] = {
                4, 'h', 'o', 'g', 'e',
                7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
                3, 'c', 'o', 'm',
                0,
                3, 'f', 'o', 'o',
                0xc0, 5,
                3, 'b', 'a', 'r',
                0xc0, 18,
                3, 'b', 'a', 'z',
                0xc0, 0,
        };
        test_domains_one(ELEMENTSOF(compressed), compressed,
                         STRV_MAKE("hoge.example.com", "foo.example.com", "bar.foo.example.com", "baz.hoge.example.com"));

        /* invalid pointer */
        static uint8_t invalid[] = {
                7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
                3, 'c', 'o', 'm',
                0,
                3, 'f', 'o', 'o',
                0xc0, 0xff,
        };
        test_domains_fail(ELEMENTSOF(invalid), invalid);

        /* forward pointer */
        static uint8_t forward[] = {
                4, 'h', 'o', 'g', 'e',
                0xc0, 11,
                3, 'f', 'o', 'o',
                7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
                3, 'c', 'o', 'm',
                0,
        };
        test_domains_fail(ELEMENTSOF(forward), forward);

        /* infinite loop */
        static uint8_t loop1[] = {
                0xc0, 0x00,
        };
        test_domains_fail(ELEMENTSOF(loop1), loop1);

        static uint8_t loop2[] = {
                0xc0, 0x02,
                0xc0, 0x00,
        };
        test_domains_fail(ELEMENTSOF(loop2), loop2);

        static uint8_t loop3[] = {
                7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
                0xc0, 0x00,
        };
        test_domains_fail(ELEMENTSOF(loop3), loop3);

        /* unterminated */
        static uint8_t unterminated[] = {
                7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
                3, 'c', 'o', 'm',
        };
        test_domains_fail(ELEMENTSOF(unterminated), unterminated);

        /* truncated label */
        static uint8_t truncated[] = {
                7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
                3, 'c', 'o',
        };
        test_domains_fail(ELEMENTSOF(truncated), truncated);
}

TEST(dnr) {
        _cleanup_(sd_dhcp_message_unrefp) sd_dhcp_message *m = NULL;
        ASSERT_OK(dhcp_message_new(&m));

        sd_dns_resolver *resolvers = NULL;
        size_t n_resolvers = 0;
        CLEANUP_ARRAY(resolvers, n_resolvers, dns_resolver_free_array);

        static uint8_t data[] = {
                /* Instance 1 */
                /* length */
                0, 78,
                /* priority */
                0, 1,
                /* authentication domain name */
                22,
                8, 'r', 'e', 's', 'o', 'l', 'v', 'e', 'r',
                7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
                3, 'c', 'o', 'm',
                0,
                /* addresses */
                8,
                192, 0, 2, 1,
                192, 0, 2, 2,
                /* service parameters */
                /* ALPN */
                0, DNS_SVC_PARAM_KEY_ALPN,
                0, 14,
                2, 'h', '2',
                2, 'h', '3',
                3, 'd', 'o', 't',
                3, 'd', 'o', 'q',
                /* port */
                0, DNS_SVC_PARAM_KEY_PORT,
                0, 2,
                0, 42,
                /* DoH path*/
                0, DNS_SVC_PARAM_KEY_DOHPATH,
                0, 16,
                '/', 'd', 'n', 's', '-', 'q', 'u', 'e', 'r', 'y', '{', '?', 'd', 'n', 's', '}',

                /* Instance 2 */
                /* length */
                0, 44,
                /* priority */
                0, 2,
                /* authentication domain name */
                22,
                8, 'h', 'o', 'g', 'e', 'h', 'o', 'g', 'e',
                7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
                3, 'c', 'o', 'm',
                0,
                /* addresses */
                4,
                192, 0, 2, 3,
                /* service parameters */
                /* ALPN */
                0, DNS_SVC_PARAM_KEY_ALPN,
                0, 4,
                3, 'd', 'o', 't',
                /* port */
                0, DNS_SVC_PARAM_KEY_PORT,
                0, 2,
                0, 33,

                /* Instance 3 (no address, ignored) */
                /* length */
                0, 20,
                /* priority */
                0, 3,
                /* authentication domain name */
                17,
                3, 'f', 'o', 'o',
                7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
                3, 'c', 'o', 'm',
                0,

                /* Instance 4 (unknown alpn, ignored) */
                /* length */
                0, 37,
                /* priority */
                0, 4,
                /* authentication domain name */
                20,
                6, 'b', 'a', 'r', 'b', 'a', 'z',
                7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
                3, 'c', 'o', 'm',
                0,
                /* addresses */
                4,
                192, 0, 2, 4,
                /* service parameters */
                /* ALPN */
                0, DNS_SVC_PARAM_KEY_ALPN,
                0, 5,
                4, 'h', 'o', 'g', 'e',
        };

        ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_V4_DNR, ELEMENTSOF(data), data));
        ASSERT_OK(dhcp_message_get_option_dnr(m, &n_resolvers, &resolvers));
        ASSERT_EQ(n_resolvers, 2u);

        ASSERT_EQ(resolvers[0].priority, 1u);
        ASSERT_STREQ(resolvers[0].auth_name, "resolver.example.com");
        ASSERT_EQ(resolvers[0].family, AF_INET);
        ASSERT_EQ(resolvers[0].n_addrs, 2u);
        ASSERT_STREQ(IN_ADDR_TO_STRING(resolvers[0].family, &resolvers[0].addrs[0]), "192.0.2.1");
        ASSERT_STREQ(IN_ADDR_TO_STRING(resolvers[0].family, &resolvers[0].addrs[1]), "192.0.2.2");
        ASSERT_EQ(resolvers[0].transports, SD_DNS_ALPN_HTTP_2_TLS | SD_DNS_ALPN_HTTP_3 | SD_DNS_ALPN_DOT | SD_DNS_ALPN_DOQ);
        ASSERT_EQ(resolvers[0].port, 42u);
        ASSERT_STREQ(resolvers[0].dohpath, "/dns-query{?dns}");

        ASSERT_EQ(resolvers[1].priority, 2u);
        ASSERT_STREQ(resolvers[1].auth_name, "hogehoge.example.com");
        ASSERT_EQ(resolvers[1].family, AF_INET);
        ASSERT_EQ(resolvers[1].n_addrs, 1u);
        ASSERT_STREQ(IN_ADDR_TO_STRING(resolvers[1].family, &resolvers[1].addrs[0]), "192.0.2.3");
        ASSERT_EQ(resolvers[1].transports, SD_DNS_ALPN_DOT);
        ASSERT_EQ(resolvers[1].port, 33u);
        ASSERT_NULL(resolvers[1].dohpath);

        ASSERT_OK(dump_dhcp_message(m, STRV_MAKE("162"), DUMP_DHCP_MESSAGE_LEGEND | DUMP_DHCP_MESSAGE_FULL));

        /* missing DoH path */
        static uint8_t invalid[] = {
                /* length */
                0, 35,
                /* priority */
                0, 5,
                /* authentication domain name */
                20,
                6, 'b', 'a', 'r', 'b', 'a', 'z',
                7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
                3, 'c', 'o', 'm',
                0,
                /* addresses */
                4,
                192, 0, 2, 5,
                /* service parameters */
                /* ALPN */
                0, DNS_SVC_PARAM_KEY_ALPN,
                0, 3,
                2, 'h', '2',
        };
        ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_V4_DNR, ELEMENTSOF(invalid), invalid));
        ASSERT_ERROR(dhcp_message_get_option_dnr(m, /* ret_n_resolvers= */ NULL, /* ret_resolvers= */ NULL), EBADMSG);

        dhcp_message_remove_option(m, SD_DHCP_OPTION_V4_DNR);

        /* missing ALPN */
        static uint8_t invalid2[] = {
                /* length */
                0, 28,
                /* priority */
                0, 6,
                /* authentication domain name */
                20,
                6, 'b', 'a', 'r', 'b', 'a', 'z',
                7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
                3, 'c', 'o', 'm',
                0,
                /* addresses */
                4,
                192, 0, 2, 6,
        };
        ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_V4_DNR, ELEMENTSOF(invalid2), invalid2));
        ASSERT_ERROR(dhcp_message_get_option_dnr(m, /* ret_n_resolvers= */ NULL, /* ret_resolvers= */ NULL), EBADMSG);

        dhcp_message_remove_option(m, SD_DHCP_OPTION_V4_DNR);

        /* truncated domain name */
        static uint8_t invalid3[] = {
                /* length */
                0, 34,
                /* priority */
                0, 7,
                /* authentication domain name */
                18,
                6, 'b', 'a', 'r', 'b', 'a', 'z',
                7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
                3, 'c', 'o',
                /* addresses */
                4,
                192, 0, 2, 7,
                /* service parameters */
                /* ALPN */
                0, DNS_SVC_PARAM_KEY_ALPN,
                0, 4,
                3, 'd', 'o', 't',
        };
        ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_V4_DNR, ELEMENTSOF(invalid3), invalid3));
        ASSERT_ERROR(dhcp_message_get_option_dnr(m, /* ret_n_resolvers= */ NULL, /* ret_resolvers= */ NULL), EMSGSIZE);

        dhcp_message_remove_option(m, SD_DHCP_OPTION_V4_DNR);

        /* mandatory with an empty value: malformed (RFC9460 § 8 lists one or more keys) */
        static uint8_t mand_empty[] = {
                0, 37,
                0, 8,
                17, 3, 'f', 'o', 'o', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
                4, 192, 0, 2, 8,
                0, 0, 0, 0,
                0, 1, 0, 4, 3, 'd', 'o', 't',
        };
        ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_V4_DNR, ELEMENTSOF(mand_empty), mand_empty));
        ASSERT_ERROR(dhcp_message_get_option_dnr(m, /* ret_n_resolvers= */ NULL, /* ret_resolvers= */ NULL), EBADMSG);

        dhcp_message_remove_option(m, SD_DHCP_OPTION_V4_DNR);

        /* mandatory listing itself (key 0): malformed */
        static uint8_t mand_key0[] = {
                0, 39,
                0, 8,
                17, 3, 'f', 'o', 'o', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
                4, 192, 0, 2, 8,
                0, 0, 0, 2, 0, 0,
                0, 1, 0, 4, 3, 'd', 'o', 't',
        };
        ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_V4_DNR, ELEMENTSOF(mand_key0), mand_key0));
        ASSERT_ERROR(dhcp_message_get_option_dnr(m, /* ret_n_resolvers= */ NULL, /* ret_resolvers= */ NULL), EBADMSG);

        dhcp_message_remove_option(m, SD_DHCP_OPTION_V4_DNR);

        /* mandatory list not in increasing order: malformed. port is present so only the order
         * check can reject the record. */
        static uint8_t mand_order[] = {
                0, 47,
                0, 8,
                17, 3, 'f', 'o', 'o', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
                4, 192, 0, 2, 8,
                0, 0, 0, 4, 0, 3, 0, 1,
                0, 1, 0, 4, 3, 'd', 'o', 't',
                0, 3, 0, 2, 0, 53,
        };
        ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_V4_DNR, ELEMENTSOF(mand_order), mand_order));
        ASSERT_ERROR(dhcp_message_get_option_dnr(m, /* ret_n_resolvers= */ NULL, /* ret_resolvers= */ NULL), EBADMSG);

        dhcp_message_remove_option(m, SD_DHCP_OPTION_V4_DNR);

        /* mandatory listing an unsupported key: incompatible, instance skipped (not malformed) */
        static uint8_t mand_unknown[] = {
                0, 43,
                0, 8,
                17, 3, 'f', 'o', 'o', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
                4, 192, 0, 2, 8,
                0, 0, 0, 2, 0xff, 0xa4,
                0, 1, 0, 4, 3, 'd', 'o', 't',
                0xff, 0xa4, 0, 0,
        };
        ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_V4_DNR, ELEMENTSOF(mand_unknown), mand_unknown));
        ASSERT_ERROR(dhcp_message_get_option_dnr(m, /* ret_n_resolvers= */ NULL, /* ret_resolvers= */ NULL), ENODATA);

        dhcp_message_remove_option(m, SD_DHCP_OPTION_V4_DNR);

        /* mandatory listing a supported key that is absent: malformed (self-consistency, § 2.4.3) */
        static uint8_t mand_absent[] = {
                0, 39,
                0, 8,
                17, 3, 'f', 'o', 'o', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
                4, 192, 0, 2, 8,
                0, 0, 0, 2, 0, 3,
                0, 1, 0, 4, 3, 'd', 'o', 't',
        };
        ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_V4_DNR, ELEMENTSOF(mand_absent), mand_absent));
        ASSERT_ERROR(dhcp_message_get_option_dnr(m, /* ret_n_resolvers= */ NULL, /* ret_resolvers= */ NULL), EBADMSG);

        dhcp_message_remove_option(m, SD_DHCP_OPTION_V4_DNR);

        /* mandatory with an odd value length: malformed */
        static uint8_t mand_odd[] = {
                0, 40,
                0, 8,
                17, 3, 'f', 'o', 'o', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
                4, 192, 0, 2, 8,
                0, 0, 0, 3, 0, 1, 1,
                0, 1, 0, 4, 3, 'd', 'o', 't',
        };
        ASSERT_OK(dhcp_message_append_option(m, SD_DHCP_OPTION_V4_DNR, ELEMENTSOF(mand_odd), mand_odd));
        ASSERT_ERROR(dhcp_message_get_option_dnr(m, /* ret_n_resolvers= */ NULL, /* ret_resolvers= */ NULL), EBADMSG);
}

TEST(dump_vendor) {
        _cleanup_(sd_dhcp_message_unrefp) sd_dhcp_message *m = NULL;
        ASSERT_OK(dhcp_message_new(&m));

        /* Vendor Specific Information (43) -- TLV */
        static uint8_t option_43[] = {
                1, 6, 'm', 'o', 'd', 'e', 'm', '1',
                2, 6, 's', 't', 'a', 't', 'u', 's',
                3, 6, 1, 2, 3, 4, 5, 6,
        };

        /* Vendor Class Identifier (60) -- typically string */
        static uint8_t option_60[] = {
                'n', 'e', 't', 'w', 'o', 'r', 'k', 'd',
        };

        /* User Class (77) -- length-prefixed data, typically strings */
        static uint8_t option_77[] = {
                6, 'l', 'a', 'p', 't', 'o', 'p',
                4, 'c', 'o', 'r', 'p',
        };

        /* Vendor-Identifying Vendor Class -- length-prefixed data tagged with enterprise number */
        static uint8_t option_124[] = {
                0x00, 0x00, 0x00, 0x09, /* enterprise number: 9 */
                13,
                5, 'c', 'i', 's', 'c', 'o',
                6, 'f', 'o', 'o', 'b', 'a', 'r',
                0x00, 0x00, 0x11, 0x8b, /* enterprise number: 4491 */
                21,
                9,  'd', 'o', 'c', 's', 'i', 's', '3', '.', '0',
                10, 'e', 'R', 'o', 'u', 't', 'e', 'r', '1', '.', '0',
        };

        /* Vendor-Identifying Vendor-Specific Information (125) -- sub TLVs with enterprise number */
        static uint8_t option_125[] = {
                0x00, 0x00, 0x00, 0x09, /* enterprise number: 9 */
                12,
                1, 4, 'C', 'i', 's', 'c',
                2, 4, 'I', 'O', 'S', 'X',
                0x00, 0x00, 0x11, 0x8b, /* enterprise number: 4491 */
                16,
                1, 6, 'm', 'o', 'd', 'e', 'm', '1',
                2, 6, 's', 't', 'a', 't', 'u', 's',
        };

        ASSERT_OK(dhcp_message_append_option(m, 43, ELEMENTSOF(option_43), option_43));
        ASSERT_OK(dhcp_message_append_option(m, 60, ELEMENTSOF(option_60), option_60));
        ASSERT_OK(dhcp_message_append_option(m, 77, ELEMENTSOF(option_77), option_77));
        ASSERT_OK(dhcp_message_append_option(m, 124, ELEMENTSOF(option_124), option_124));
        ASSERT_OK(dhcp_message_append_option(m, 125, ELEMENTSOF(option_125), option_125));

        ASSERT_OK(dump_dhcp_message(m, STRV_MAKE("43", "60", "77", "124", "125"),
                                    DUMP_DHCP_MESSAGE_LEGEND | DUMP_DHCP_MESSAGE_FULL));
}

DEFINE_TEST_MAIN(LOG_DEBUG);
