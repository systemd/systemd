/* SPDX-License-Identifier: LGPL-2.1-or-later */
/***
  Copyright © 2014 Intel Corporation. All rights reserved.
***/

#include <net/ethernet.h>
#include <net/if_arp.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "sd-dhcp6-client.h"
#include "sd-dhcp6-protocol.h"
#include "sd-dns-resolver.h"
#include "sd-event.h"

#include "dhcp6-internal.h"
#include "dhcp6-lease-internal.h"
#include "dhcp6-protocol.h"
#include "fd-util.h"
#include "in-addr-util.h"
#include "memory-util.h"
#include "socket-util.h"
#include "strv.h"
#include "tests.h"
#include "time-util.h"
#include "unaligned.h"

#define DHCP6_CLIENT_EVENT_TEST_ADVERTISED 77
#define IA_ID_BYTES                                                     \
        0x0e, 0xcf, 0xa3, 0x7d
#define IA_NA_ADDRESS1_BYTES                                            \
        0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef, 0x78, 0xee, 0x1c, 0xf3, 0x09, 0x3c, 0x55, 0xad
#define IA_NA_ADDRESS2_BYTES                                            \
        0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef, 0x78, 0xee, 0x1c, 0xf3, 0x09, 0x3c, 0x55, 0xae
#define IA_PD_PREFIX1_BYTES                                             \
        0x2a, 0x02, 0x81, 0x0d, 0x98, 0x80, 0x37, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
#define IA_PD_PREFIX2_BYTES                                             \
        0x2a, 0x02, 0x81, 0x0d, 0x98, 0x80, 0x37, 0xc1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
#define DNS1_BYTES                                                      \
        0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
#define DNS2_BYTES                                                      \
        0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02
#define SNTP1_BYTES                                                     \
        0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03
#define SNTP2_BYTES                                                     \
        0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04
#define NTP1_BYTES                                                      \
        0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05
#define NTP2_BYTES                                                      \
        0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06
#define SIP1_BYTES                                                      \
        0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07
#define SIP2_BYTES                                                      \
        0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08
#define CLIENT_ID_BYTES                                                 \
        0x00, 0x02, 0x00, 0x00, 0xab, 0x11, 0x61, 0x77, 0x40, 0xde, 0x13, 0x42, 0xc3, 0xa2
#define SERVER_ID_BYTES                                                 \
        0x00, 0x01, 0x00, 0x01, 0x19, 0x40, 0x5c, 0x53, 0x78, 0x2b, 0xcb, 0xb3, 0x6d, 0x53
#define VENDOR_SUBOPTION_BYTES                                         \
        0x01

static const struct in6_addr local_address =
        { { { 0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, } } };
static const struct in6_addr mcast_address = IN6_ADDR_ALL_DHCP6_RELAY_AGENTS_AND_SERVERS;
static const struct in6_addr ia_na_address1 = { { { IA_NA_ADDRESS1_BYTES } } };
static const struct in6_addr ia_na_address2 = { { { IA_NA_ADDRESS2_BYTES } } };
static const struct in6_addr ia_pd_prefix1 = { { { IA_PD_PREFIX1_BYTES } } };
static const struct in6_addr ia_pd_prefix2 = { { { IA_PD_PREFIX2_BYTES } } };
static const struct in6_addr dns1 = { { { DNS1_BYTES } } };
static const struct in6_addr dns2 = { { { DNS2_BYTES } } };
static const struct in6_addr sntp1 = { { { SNTP1_BYTES } } };
static const struct in6_addr sntp2 = { { { SNTP2_BYTES } } };
static const struct in6_addr ntp1 = { { { NTP1_BYTES } } };
static const struct in6_addr ntp2 = { { { NTP2_BYTES } } };
static const struct in6_addr sip1 = { { { SIP1_BYTES } } };
static const struct in6_addr sip2 = { { { SIP2_BYTES } } };
static const uint8_t client_id[] = { CLIENT_ID_BYTES };
static const uint8_t server_id[] = { SERVER_ID_BYTES };
static uint8_t vendor_suboption_data[] = { VENDOR_SUBOPTION_BYTES };
static const struct ether_addr mac = {
        .ether_addr_octet = { 'A', 'B', 'C', '1', '2', '3' },
};
static int test_fd[2] = EBADF_PAIR;
static sd_dhcp6_option vendor_suboption = {
        .n_ref = 1,
        .enterprise_identifier = 32,
        .option = 247,
        .data = vendor_suboption_data,
        .length = 1,
};
static int test_ifindex = 42;
static unsigned test_client_sent_message_count = 0;
static sd_dhcp6_client *client_ref = NULL;

TEST(client_basic) {
        _cleanup_(sd_dhcp6_client_unrefp) sd_dhcp6_client *client = NULL;
        int v;

        ASSERT_OK(sd_dhcp6_client_new(&client));
        ASSERT_NOT_NULL(client);

        ASSERT_OK_ZERO(sd_dhcp6_client_set_ifindex(client, 15));
        ASSERT_OK(sd_dhcp6_client_set_ifindex(client, 42));

        ASSERT_OK(sd_dhcp6_client_set_mac(client, mac.ether_addr_octet, sizeof(mac), ARPHRD_ETHER));

        ASSERT_OK_EQ(sd_dhcp6_client_set_fqdn(client, "host"), 1);
        ASSERT_OK_EQ(sd_dhcp6_client_set_fqdn(client, "host.domain"), 1);
        ASSERT_OK_EQ(sd_dhcp6_client_set_fqdn(client, /* fqdn= */ NULL), 1);
        ASSERT_ERROR(sd_dhcp6_client_set_fqdn(client, "~host"), EINVAL);
        ASSERT_ERROR(sd_dhcp6_client_set_fqdn(client, "~host.domain"), EINVAL);

        ASSERT_ERROR(sd_dhcp6_client_set_request_option(client, SD_DHCP6_OPTION_CLIENTID), EINVAL);
        ASSERT_OK(sd_dhcp6_client_set_request_option(client, SD_DHCP6_OPTION_DNS_SERVER));
        ASSERT_OK(sd_dhcp6_client_set_request_option(client, SD_DHCP6_OPTION_NTP_SERVER));
        ASSERT_OK(sd_dhcp6_client_set_request_option(client, SD_DHCP6_OPTION_SNTP_SERVER));
        ASSERT_OK(sd_dhcp6_client_set_request_option(client, SD_DHCP6_OPTION_SIP_SERVER_ADDRESS));
        ASSERT_OK(sd_dhcp6_client_set_request_option(client, SD_DHCP6_OPTION_SIP_SERVER_DOMAIN_NAME));
        ASSERT_OK(sd_dhcp6_client_set_request_option(client, SD_DHCP6_OPTION_VENDOR_OPTS));
        ASSERT_OK(sd_dhcp6_client_set_request_option(client, SD_DHCP6_OPTION_DOMAIN));
        ASSERT_ERROR(sd_dhcp6_client_set_request_option(client, 10), EINVAL);
        ASSERT_OK(sd_dhcp6_client_set_request_option(client, SD_DHCP6_OPTION_NIS_SERVER));
        ASSERT_OK(sd_dhcp6_client_set_request_option(client, SD_DHCP6_OPTION_NISP_SERVER));
        ASSERT_ERROR(sd_dhcp6_client_set_request_option(client, SD_DHCP6_OPTION_NIS_SERVER), EEXIST);
        ASSERT_ERROR(sd_dhcp6_client_set_request_option(client, SD_DHCP6_OPTION_NISP_SERVER), EEXIST);

        ASSERT_OK(sd_dhcp6_client_set_information_request(client, 1));
        v = 0;
        ASSERT_OK(sd_dhcp6_client_get_information_request(client, &v));
        ASSERT_TRUE(v);
        ASSERT_OK(sd_dhcp6_client_set_information_request(client, /* enabled= */ 0));
        v = 42;
        ASSERT_OK(sd_dhcp6_client_get_information_request(client, &v));
        ASSERT_FALSE(v);

        v = 0;
        ASSERT_OK(sd_dhcp6_client_get_address_request(client, &v));
        ASSERT_TRUE(v);
        v = 0;
        ASSERT_OK(sd_dhcp6_client_set_address_request(client, 1));
        ASSERT_OK(sd_dhcp6_client_get_address_request(client, &v));
        ASSERT_TRUE(v);
        v = 42;
        ASSERT_OK(sd_dhcp6_client_set_address_request(client, 1));
        ASSERT_OK(sd_dhcp6_client_get_address_request(client, &v));
        ASSERT_TRUE(v);

        ASSERT_OK(sd_dhcp6_client_set_address_request(client, 1));
        ASSERT_OK(sd_dhcp6_client_set_prefix_delegation(client, 1));
        v = 0;
        ASSERT_OK(sd_dhcp6_client_get_address_request(client, &v));
        ASSERT_TRUE(v);
        v = 0;
        ASSERT_OK(sd_dhcp6_client_get_prefix_delegation(client, &v));
        ASSERT_TRUE(v);

        ASSERT_OK(sd_dhcp6_client_set_callback(client, /* cb= */ NULL, /* userdata= */ NULL));

        ASSERT_OK(sd_dhcp6_client_detach_event(client));
}

TEST(parse_domain) {
        _cleanup_free_ char *domain = NULL;
        _cleanup_strv_free_ char **list = NULL;
        uint8_t *data;

        data = (uint8_t []) { 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0 };
        ASSERT_OK(dhcp6_option_parse_domainname(data, 13, &domain));
        ASSERT_NOT_NULL(domain);
        ASSERT_STREQ(domain, "example.com");
        domain = mfree(domain);

        data = (uint8_t []) { 4, 't', 'e', 's', 't' };
        ASSERT_OK(dhcp6_option_parse_domainname(data, 5, &domain));
        ASSERT_STREQ(domain, "test");
        domain = mfree(domain);

        data = (uint8_t []) { 0 };
        ASSERT_ERROR(dhcp6_option_parse_domainname(data, 1, &domain), ENODATA);

        data = (uint8_t []) { 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
                              6, 'f', 'o', 'o', 'b', 'a', 'r', 0 };
        ASSERT_OK(dhcp6_option_parse_domainname_list(data, 21, &list));
        ASSERT_NOT_NULL(list);
        ASSERT_STREQ(list[0], "example.com");
        ASSERT_STREQ(list[1], "foobar");
        ASSERT_NULL(list[2]);
        list = strv_free(list);

        data = (uint8_t []) { 1, 'a', 0, 20, 'b', 'c' };
        ASSERT_ERROR(dhcp6_option_parse_domainname_list(data, 6, &list), EINVAL);

        data = (uint8_t []) { 1, 'a', 0, 20, 'b', 'c', 0 };
        ASSERT_ERROR(dhcp6_option_parse_domainname_list(data, 7, &list), EMSGSIZE);

        data = (uint8_t []) { 0 , 0 };
        ASSERT_ERROR(dhcp6_option_parse_domainname_list(data, 2, &list), EBADMSG);
}

TEST(option) {
        static const uint8_t packet[] = {
                'F', 'O', 'O', 'H', 'O', 'G', 'E',
                0x00, SD_DHCP6_OPTION_ORO, 0x00, 0x07,
                'A', 'B', 'C', 'D', 'E', 'F', 'G',
                0x00, SD_DHCP6_OPTION_VENDOR_CLASS, 0x00, 0x09,
                '1', '2', '3', '4', '5', '6', '7', '8', '9',
                'B', 'A', 'R',
        };
        static const uint8_t result[] = {
                'F', 'O', 'O', 'H', 'O', 'G', 'E',
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                'B', 'A', 'R',
        };
        _cleanup_free_ uint8_t *buf = NULL;
        size_t offset, pos, optlen;
        const uint8_t *optval;
        uint16_t optcode;

        ASSERT_EQ(sizeof(packet), sizeof(result));

        offset = 0;
        ASSERT_ERROR(dhcp6_option_parse(packet, /* buflen= */ 0, &offset, &optcode, &optlen, &optval), EBADMSG);

        offset = 3;
        ASSERT_ERROR(dhcp6_option_parse(packet, /* buflen= */ 0, &offset, &optcode, &optlen, &optval), EBADMSG);

        /* Tests for reading unaligned data. */
        ASSERT_NOT_NULL(buf = new(uint8_t, sizeof(packet)));
        for (size_t i = 0; i <= 7; i++) {
                memcpy(buf, packet + i, sizeof(packet) - i);
                offset = 7 - i;
                ASSERT_OK(dhcp6_option_parse(buf, sizeof(packet), &offset, &optcode, &optlen, &optval));

                ASSERT_EQ(optcode, SD_DHCP6_OPTION_ORO);
                ASSERT_EQ(optlen, 7u);
                ASSERT_PTR_EQ(optval, buf + 11 - i);
        }

        offset = 7;
        ASSERT_OK(dhcp6_option_parse(packet, sizeof(packet), &offset, &optcode, &optlen, &optval));

        ASSERT_EQ(optcode, SD_DHCP6_OPTION_ORO);
        ASSERT_EQ(optlen, 7u);
        ASSERT_PTR_EQ(optval, packet + 11);

        free(buf);
        ASSERT_NOT_NULL(buf = memdup(result, sizeof(result)));
        pos = 7;
        ASSERT_OK(dhcp6_option_append(&buf, &pos, optcode, optlen, optval));

        ASSERT_OK(dhcp6_option_parse(packet, sizeof(packet), &offset, &optcode, &optlen, &optval));

        ASSERT_EQ(optcode, SD_DHCP6_OPTION_VENDOR_CLASS);
        ASSERT_EQ(optlen, 9u);
        ASSERT_PTR_EQ(optval, packet + 22);

        ASSERT_OK(dhcp6_option_append(&buf, &pos, optcode, optlen, optval));

        ASSERT_MEMEQ(packet, buf, sizeof(packet));
}

TEST(option_status) {
        uint8_t option1[] = {
                /* IA NA */
                0x00, 0x03, 0x00, 0x12, 0x1a, 0x1d, 0x1a, 0x1d,
                0x00, 0x01, 0x00, 0x01, 0x00, 0x02, 0x00, 0x02,
                /* status option */
                0x00, 0x0d, 0x00, 0x02, 0x00, 0x01,
        };
        static const uint8_t option2[] = {
                /* IA NA */
                0x00, 0x03, 0x00, 0x2e, 0x1a, 0x1d, 0x1a, 0x1d,
                0x00, 0x01, 0x00, 0x01, 0x00, 0x02, 0x00, 0x02,
                /* IA Addr */
                0x00, 0x05, 0x00, 0x1e,
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
                0x01, 0x02, 0x03, 0x04, 0x0a, 0x0b, 0x0c, 0x0d,
                /* IA address status option */
                0x00, 0x0d, 0x00, 0x02, 0x00, 0x01,
        };
        static const uint8_t option3[] = {
                /* IA NA */
                0x00, 0x03, 0x00, 0x34, 0x1a, 0x1d, 0x1a, 0x1d,
                0x00, 0x01, 0x00, 0x01, 0x00, 0x02, 0x00, 0x02,
                /* IA Addr */
                0x00, 0x05, 0x00, 0x24,
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
                0x01, 0x02, 0x03, 0x04, 0x0a, 0x0b, 0x0c, 0x0d,
                /* IA address status option */
                0x00, 0x0d, 0x00, 0x08, 0x00, 0x00, 'f',  'o',
                'o',  'b',  'a',  'r',
        };
        static const uint8_t option4[] = {
                /* IA PD */
                0x00, 0x19, 0x00, 0x2f, 0x1a, 0x1d, 0x1a, 0x1d,
                0x00, 0x01, 0x00, 0x01, 0x00, 0x02, 0x00, 0x02,
                /* IA PD Prefix */
                0x00, 0x1a, 0x00, 0x1f,
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                0x80, 0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe,
                0xef, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00,
                /* PD prefix status option */
                0x00, 0x0d, 0x00, 0x02, 0x00, 0x00,
        };
        static const uint8_t option5[] = {
                /* IA PD */
                0x00, 0x19, 0x00, 0x52, 0x1a, 0x1d, 0x1a, 0x1d,
                0x00, 0x01, 0x00, 0x01, 0x00, 0x02, 0x00, 0x02,
                /* IA PD Prefix #1 */
                0x00, 0x1a, 0x00, 0x1f,
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                0x80, 0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe,
                0xef, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00,
                /* PD prefix status option */
                0x00, 0x0d, 0x00, 0x02, 0x00, 0x00,
                /* IA PD Prefix #2 */
                0x00, 0x1a, 0x00, 0x1f,
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                0x80, 0x20, 0x01, 0x0d, 0xb8, 0xc0, 0x0l, 0xd0,
                0x0d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00,
                /* PD prefix status option */
                0x00, 0x0d, 0x00, 0x02, 0x00, 0x00,
        };
        static const uint8_t option6[] = {
                /* IA PD */
                0x00, 0x19, 0x00, 0x29, 0x1a, 0x1d, 0x1a, 0x1d,
                0x00, 0x01, 0x00, 0x01, 0x00, 0x02, 0x00, 0x02,
                /* IA PD Prefix, with an invalid prefix length of 0 */
                0x00, 0x1a, 0x00, 0x19,
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00,
        };
        _cleanup_(dhcp6_ia_freep) DHCP6IA *ia = NULL;
        DHCP6Option *option;
        be32_t iaid;
        int r;

        memcpy(&iaid, option1 + 4, sizeof(iaid));

        option = (DHCP6Option*) option1;
        ASSERT_EQ(sizeof(option1), sizeof(DHCP6Option) + be16toh(option->len));

        r = dhcp6_option_parse_ia(/* client= */ NULL, /* iaid= */ 0, be16toh(option->code), be16toh(option->len), option->data, &ia);
        ASSERT_ERROR(r, ENOANO);

        r = dhcp6_option_parse_ia(/* client= */ NULL, iaid, be16toh(option->code), be16toh(option->len), option->data, &ia);
        ASSERT_ERROR(r, EINVAL);

        option->len = htobe16(17);
        r = dhcp6_option_parse_ia(/* client= */ NULL, iaid, be16toh(option->code), be16toh(option->len), option->data, &ia);
        ASSERT_ERROR(r, EBADMSG);

        option->len = htobe16(sizeof(DHCP6Option));
        r = dhcp6_option_parse_ia(/* client= */ NULL, iaid, be16toh(option->code), be16toh(option->len), option->data, &ia);
        ASSERT_ERROR(r, EBADMSG);

        option = (DHCP6Option*) option2;
        ASSERT_EQ(sizeof(option2), sizeof(DHCP6Option) + be16toh(option->len));
        r = dhcp6_option_parse_ia(/* client= */ NULL, iaid, be16toh(option->code), be16toh(option->len), option->data, &ia);
        ASSERT_ERROR(r, ENODATA);

        option = (DHCP6Option*) option3;
        ASSERT_EQ(sizeof(option3), sizeof(DHCP6Option) + be16toh(option->len));
        r = dhcp6_option_parse_ia(/* client= */ NULL, iaid, be16toh(option->code), be16toh(option->len), option->data, &ia);
        ASSERT_OK(r);
        ASSERT_NOT_NULL(ia);
        ASSERT_NOT_NULL(ia->addresses);
        ia = dhcp6_ia_free(ia);

        option = (DHCP6Option*) option4;
        ASSERT_EQ(sizeof(option4), sizeof(DHCP6Option) + be16toh(option->len));
        r = dhcp6_option_parse_ia(/* client= */ NULL, iaid, be16toh(option->code), be16toh(option->len), option->data, &ia);
        ASSERT_OK(r);
        ASSERT_NOT_NULL(ia);
        ASSERT_NOT_NULL(ia->addresses);
        ASSERT_EQ(be32toh(ia->header.id), unaligned_read_be32(&option4[4]));
        ASSERT_EQ(be32toh(ia->header.lifetime_t1), unaligned_read_be32(&option4[8]));
        ASSERT_EQ(be32toh(ia->header.lifetime_t2), unaligned_read_be32(&option4[12]));
        ia = dhcp6_ia_free(ia);

        option = (DHCP6Option*) option5;
        ASSERT_EQ(sizeof(option5), sizeof(DHCP6Option) + be16toh(option->len));
        r = dhcp6_option_parse_ia(/* client= */ NULL, iaid, be16toh(option->code), be16toh(option->len), option->data, &ia);
        ASSERT_OK(r);
        ASSERT_NOT_NULL(ia);
        ASSERT_NOT_NULL(ia->addresses);
        ia = dhcp6_ia_free(ia);

        /* An IA_PD whose only prefix carries an invalid (zero) prefix length must be refused, leaving no
         * valid prefix behind. */
        option = (DHCP6Option*) option6;
        ASSERT_EQ(sizeof(option6), sizeof(DHCP6Option) + be16toh(option->len));
        r = dhcp6_option_parse_ia(/* client= */ NULL, iaid, be16toh(option->code), be16toh(option->len), option->data, &ia);
        ASSERT_ERROR(r, ENODATA);
        ASSERT_NULL(ia);
}

TEST(lease_timezone) {
        _cleanup_(sd_dhcp6_lease_unrefp) sd_dhcp6_lease *lease = NULL;
        const char *str;

        ASSERT_OK(dhcp6_lease_new(&lease));

        /* "UTC" in the main test messages bypasses the tzfile check in
         * verify_timezone(); exercise the validation with invalid inputs. */
        ASSERT_ERROR(dhcp6_lease_set_timezone(lease, (const uint8_t *) "", /* optlen= */ 0), EINVAL);
        ASSERT_ERROR(dhcp6_lease_set_timezone(lease, (const uint8_t *) "UTC\0", 4), EINVAL);
        ASSERT_ERROR(dhcp6_lease_set_timezone(lease, (const uint8_t *) "/etc/passwd", 11), EINVAL);
        ASSERT_ERROR(dhcp6_lease_set_timezone(lease, (const uint8_t *) "../passwd", 9), EINVAL);
        ASSERT_ERROR(sd_dhcp6_lease_get_timezone(lease, &str), ENODATA);

        ASSERT_OK(dhcp6_lease_set_timezone(lease, (const uint8_t *) "UTC", 3));
        ASSERT_OK(sd_dhcp6_lease_get_timezone(lease, &str));
        ASSERT_STREQ(str, "UTC");
}

TEST(client_parse_message_issue_22099) {
        static const uint8_t msg[] = {
                /* Message type */
                DHCP6_MESSAGE_REPLY,
                /* Transaction ID */
                0x7c, 0x4c, 0x16,
                /* Rapid commit */
                0x00, SD_DHCP6_OPTION_RAPID_COMMIT, 0x00, 0x00,
                /* NTP servers */
                0x00, SD_DHCP6_OPTION_NTP_SERVER, 0x00, 0x14,
                /* NTP server (broken sub option and sub option length) */
                0x01, 0x00, 0x10, 0x00,
                0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xde, 0x15, 0xc8, 0xff, 0xfe, 0xef, 0x1e, 0x4e,
                /* Client ID */
                0x00, SD_DHCP6_OPTION_CLIENTID, 0x00, 0x0e,
                0x00, 0x02, /* DUID-EN */
                0x00, 0x00, 0xab, 0x11, /* pen */
                0x5c, 0x6b, 0x90, 0xec, 0xda, 0x95, 0x15, 0x45, /* id */
                /* Server ID */
                0x00, SD_DHCP6_OPTION_SERVERID, 0x00, 0x0a,
                0x00, 0x03, /* DUID-LL */
                0x00, 0x01, /* htype */
                0xdc, 0x15, 0xc8, 0xef, 0x1e, 0x4e, /* haddr */
                /* preference */
                0x00, SD_DHCP6_OPTION_PREFERENCE, 0x00, 0x01,
                0x00,
                /* DNS servers */
                0x00, SD_DHCP6_OPTION_DNS_SERVER, 0x00, 0x10,
                0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xde, 0x15, 0xc8, 0xff, 0xfe, 0xef, 0x1e, 0x4e,
                /* v6 pcp server */
                0x00, SD_DHCP6_OPTION_V6_PCP_SERVER, 0x00, 0x10,
                0x2a, 0x02, 0x81, 0x0d, 0x98, 0x80, 0x37, 0x00, 0xde, 0x15, 0xc8, 0xff, 0xfe, 0xef, 0x1e, 0x4e,
                /* IA_NA */
                0x00, SD_DHCP6_OPTION_IA_NA, 0x00, 0x28,
                0xcc, 0x59, 0x11, 0x7b, /* iaid */
                0x00, 0x00, 0x07, 0x08, /* lifetime T1 */
                0x00, 0x00, 0x0b, 0x40, /* lifetime T2 */
                /* IA_NA (iaaddr suboption) */
                0x00, SD_DHCP6_OPTION_IAADDR, 0x00, 0x18,
                0x2a, 0x02, 0x81, 0x0d, 0x98, 0x80, 0x37, 0x00, 0x6a, 0x05, 0xca, 0xff, 0xfe, 0xf1, 0x51, 0x53, /* address */
                0x00, 0x00, 0x0e, 0x10, /* preferred lifetime */
                0x00, 0x00, 0x1c, 0x20, /* valid lifetime */
                /* IA_PD */
                0x00, SD_DHCP6_OPTION_IA_PD, 0x00, 0x29,
                0xcc, 0x59, 0x11, 0x7b, /* iaid */
                0x00, 0x00, 0x07, 0x08, /* lifetime T1 */
                0x00, 0x00, 0x0b, 0x40, /* lifetime T2 */
                /* IA_PD (iaprefix suboption) */
                0x00, SD_DHCP6_OPTION_IA_PD_PREFIX, 0x00, 0x19,
                0x00, 0x00, 0x0e, 0x10, /* preferred lifetime */
                0x00, 0x00, 0x1c, 0x20, /* valid lifetime */
                0x3a, /* prefixlen */
                0x2a, 0x02, 0x81, 0x0d, 0x98, 0x80, 0x37, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, /* prefix */
        };
        static const uint8_t duid[] = {
                0x00, 0x00, 0xab, 0x11, 0x5c, 0x6b, 0x90, 0xec, 0xda, 0x95, 0x15, 0x45,
        };
        _cleanup_(sd_dhcp6_client_unrefp) sd_dhcp6_client *client = NULL;
        _cleanup_(sd_dhcp6_lease_unrefp) sd_dhcp6_lease *lease = NULL;

        ASSERT_OK(sd_dhcp6_client_new(&client));
        ASSERT_OK(sd_dhcp6_client_set_iaid(client, 0xcc59117b));
        ASSERT_OK(sd_dhcp6_client_set_duid_raw(client, 2, duid, sizeof(duid)));

        ASSERT_OK(dhcp6_lease_new_from_message(client, (const DHCP6Message*) msg, sizeof(msg),
                                               /* timestamp= */ NULL, /* server_address= */ NULL, &lease));
}

TEST(client_parse_message_issue_24002) {
        static const uint8_t msg[] = {
                /* Message Type */
                0x07,
                /* Transaction ID */
                0x0e, 0xa5, 0x7c,
                /* Client ID */
                0x00, SD_DHCP6_OPTION_CLIENTID, 0x00, 0x0e,
                0x00, 0x02, /* DUID-EN */
                0x00, 0x00, 0xab, 0x11, /* pen */
                0x5c, 0x6b, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, /* id */
                /* Server ID */
                0x00, 0x02, 0x00, 0x1a,
                0x00, 0x02, 0x00, 0x00, 0x05, 0x83, 0x30, 0x63, 0x3a, 0x38, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
                0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
                /* IA_PD */
                0x00, 0x19, 0x00, 0x29,
                0xaa, 0xbb, 0xcc, 0xdd, /* iaid */
                0x00, 0x00, 0x03, 0x84, /* lifetime (T1) */
                0x00, 0x00, 0x05, 0xa0, /* lifetime (T2) */
                /* IA_PD (iaprefix suboption) */
                0x00, 0x1a, 0x00, 0x19,
                0x00, 0x00, 0x07, 0x08, /* preferred lifetime */
                0x00, 0x00, 0x38, 0x40, /* valid lifetime */
                0x38, /* prefixlen */
                0x20, 0x03, 0x00, 0xff, 0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, /* prefix */
                /* Rapid commit */
                0x00, 0x0e, 0x00, 0x00,
                /* Trailing invalid byte at the end. See issue #28183. */
                00,
        };
        static const uint8_t duid[] = {
                0x00, 0x00, 0xab, 0x11, 0x5c, 0x6b, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        };
        _cleanup_(sd_dhcp6_client_unrefp) sd_dhcp6_client *client = NULL;
        _cleanup_(sd_dhcp6_lease_unrefp) sd_dhcp6_lease *lease = NULL;

        ASSERT_OK(sd_dhcp6_client_new(&client));
        ASSERT_OK(sd_dhcp6_client_set_iaid(client, 0xaabbccdd));
        ASSERT_OK(sd_dhcp6_client_set_duid_raw(client, 2, duid, sizeof(duid)));

        ASSERT_OK(dhcp6_lease_new_from_message(client, (const DHCP6Message*) msg, sizeof(msg),
                                               /* timestamp= */ NULL, /* server_address= */ NULL, &lease));
}

#define DNR_ADN_BYTES                                                   \
        0x00, 0x12, /* ADN length */                                    \
        0x08, 'r', 'e', 's', 'o', 'l', 'v', 'e', 'r',                   \
        0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x00
#define DNR_ADDR_BYTES                                                  \
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x53
#define DNR_ALPN_DOT_BYTES                                              \
        0x00, 0x01, 0x00, 0x04, 0x03, 'd', 'o', 't' /* alpn=dot */

static const struct in6_addr dnr_addr = { { { DNR_ADDR_BYTES } } };

/* Build a Reply carrying IA_NA, one or two DNR options, then a DNS server option, and parse it. The DNS
 * option is placed after the DNR option(s) so that a successfully installed lease also proves the parser
 * continued past a discarded DNR option. See issue #45206. */
static void test_client_parse_message_dnr(
                const uint8_t *dnr, size_t dnr_len,
                const uint8_t *dnr2, size_t dnr2_len,
                sd_dhcp6_lease **ret) {

        static const uint8_t prefix[] = {
                /* Message type */
                DHCP6_MESSAGE_REPLY,
                /* Transaction ID */
                0x0f, 0xb4, 0xe5,
                /* Client ID */
                0x00, SD_DHCP6_OPTION_CLIENTID, 0x00, 0x0e,
                CLIENT_ID_BYTES,
                /* Server ID */
                0x00, SD_DHCP6_OPTION_SERVERID, 0x00, 0x0e,
                SERVER_ID_BYTES,
                /* IA_NA */
                0x00, SD_DHCP6_OPTION_IA_NA, 0x00, 0x28,
                IA_ID_BYTES,
                0x00, 0x00, 0x00, 0x50, /* lifetime T1 */
                0x00, 0x00, 0x00, 0x78, /* lifetime T2 */
                /* IA_NA (IAADDR suboption) */
                0x00, SD_DHCP6_OPTION_IAADDR, 0x00, 0x18,
                IA_NA_ADDRESS1_BYTES,
                0x00, 0x00, 0x00, 0x96, /* preferred lifetime */
                0x00, 0x00, 0x00, 0xb4, /* valid lifetime */
        };
        static const uint8_t suffix[] = {
                /* DNS servers */
                0x00, SD_DHCP6_OPTION_DNS_SERVER, 0x00, 0x10,
                DNS1_BYTES,
        };
        uint8_t msg[sizeof(prefix) + sizeof(suffix) + 2 * (4 + 128)];
        _cleanup_(sd_dhcp6_client_unrefp) sd_dhcp6_client *client = NULL;
        _cleanup_(sd_dhcp6_lease_unrefp) sd_dhcp6_lease *lease = NULL;
        const struct in6_addr *dns;
        size_t n;

        assert(ret);
        assert(dnr_len <= 128 && dnr2_len <= 128);

        memcpy(msg, prefix, sizeof(prefix));
        n = sizeof(prefix);

        msg[n++] = 0;
        msg[n++] = SD_DHCP6_OPTION_V6_DNR;
        msg[n++] = dnr_len >> 8;
        msg[n++] = dnr_len & 0xff;
        memcpy_safe(msg + n, dnr, dnr_len);
        n += dnr_len;

        if (dnr2) {
                msg[n++] = 0;
                msg[n++] = SD_DHCP6_OPTION_V6_DNR;
                msg[n++] = dnr2_len >> 8;
                msg[n++] = dnr2_len & 0xff;
                memcpy_safe(msg + n, dnr2, dnr2_len);
                n += dnr2_len;
        }

        memcpy(msg + n, suffix, sizeof(suffix));
        n += sizeof(suffix);

        ASSERT_OK(sd_dhcp6_client_new(&client));
        ASSERT_OK(sd_dhcp6_client_set_iaid(client, unaligned_read_be32((uint8_t[]) { IA_ID_BYTES })));
        ASSERT_OK(sd_dhcp6_client_set_duid_raw(client, 2, client_id + 2, sizeof(client_id) - 2));

        ASSERT_OK(dhcp6_lease_new_from_message(client, (const DHCP6Message*) msg, n,
                                               /* timestamp= */ NULL, /* server_address= */ NULL, &lease));

        /* The address and the DNS server must be installed regardless of the DNR option(s). */
        ASSERT_TRUE(sd_dhcp6_lease_has_address(lease));
        ASSERT_OK_EQ(sd_dhcp6_lease_get_dns(lease, &dns), 1);
        ASSERT_TRUE(in6_addr_equal(&dns[0], &dns1));

        *ret = TAKE_PTR(lease);
}

static void test_dnr_verify_valid_dot(sd_dhcp6_lease *lease, uint16_t expected_priority) {
        _cleanup_free_ const struct in6_addr *addrs = NULL;
        sd_dns_alpn_flags alpn;
        sd_dns_resolver *res;
        const char *adn;
        uint16_t prio;
        size_t n_addrs;

        ASSERT_OK_EQ(sd_dhcp6_lease_get_dnr(lease, &res), 1);
        ASSERT_OK(sd_dns_resolver_get_priority(res, &prio));
        ASSERT_EQ(prio, expected_priority);
        ASSERT_OK(sd_dns_resolver_get_adn(res, &adn));
        ASSERT_STREQ(adn, "resolver.example");
        ASSERT_OK(sd_dns_resolver_get_inet6_addresses(res, &addrs, &n_addrs));
        ASSERT_EQ(n_addrs, 1u);
        ASSERT_TRUE(in6_addr_equal(&addrs[0], &dnr_addr));
        ASSERT_OK(sd_dns_resolver_get_alpn(res, &alpn));
        ASSERT_EQ(alpn, SD_DNS_ALPN_DOT);
}

TEST(client_parse_message_issue_45206) {
        _cleanup_(sd_dhcp6_lease_unrefp) sd_dhcp6_lease *lease = NULL;
        sd_dns_resolver *res;

        /* A valid DoT DNR: priority 1, resolver.example., 2001:db8::53, alpn=dot */
        static const uint8_t dnr_valid[] = {
                0x00, 0x01, /* service priority */
                DNR_ADN_BYTES,
                0x00, 0x10, /* address list length */
                DNR_ADDR_BYTES,
                DNR_ALPN_DOT_BYTES,
        };
        /* ADN-only mode (RFC9463 § 3.1.6): not supported, but not invalid */
        static const uint8_t dnr_adn_only[] = {
                0x00, 0x01, /* service priority */
                DNR_ADN_BYTES,
        };
        /* Loopback ::1 followed by a valid address, as sent by Kea in the issue report */
        static const uint8_t dnr_loopback_valid[] = {
                0x00, 0x64, /* service priority 100 */
                DNR_ADN_BYTES,
                0x00, 0x20, /* address list length */
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, /* ::1 */
                DNR_ADDR_BYTES,
                DNR_ALPN_DOT_BYTES,
        };
        /* Only loopback and multicast addresses: the whole instance is discarded */
        static const uint8_t dnr_all_loopback[] = {
                0x00, 0x01, /* service priority */
                DNR_ADN_BYTES,
                0x00, 0x20, /* address list length */
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, /* ::1 */
                0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, /* ff02::1 */
                DNR_ALPN_DOT_BYTES,
        };
        /* SvcParams start with key 0 (mandatory) carrying an empty value: malformed (RFC9460 § 8) */
        static const uint8_t dnr_empty_mandatory[] = {
                0x00, 0x01, /* service priority */
                DNR_ADN_BYTES,
                0x00, 0x10, /* address list length */
                DNR_ADDR_BYTES,
                0x00, 0x00, 0x00, 0x00, /* mandatory with an empty value */
                DNR_ALPN_DOT_BYTES,
        };
        /* Non-empty mandatory listing an unsupported key (65444): incompatible, ignored but not malformed */
        static const uint8_t dnr_mandatory_unknown[] = {
                0x00, 0x01, /* service priority */
                DNR_ADN_BYTES,
                0x00, 0x10, /* address list length */
                DNR_ADDR_BYTES,
                0x00, 0x00, 0x00, 0x02, 0xff, 0xa4, /* mandatory=key65444 */
                DNR_ALPN_DOT_BYTES,
                0xff, 0xa4, 0x00, 0x00, /* key65444 with an empty value */
        };
        /* ADN length says 32 bytes, but only 4 bytes follow: malformed */
        static const uint8_t dnr_truncated_adn[] = {
                0x00, 0x01, /* service priority */
                0x00, 0x20, /* ADN length */
                0x03, 'b', 'a', 'd',
        };
        /* Non-empty mandatory listing only a supported key (alpn): the record stays usable */
        static const uint8_t dnr_mandatory_supported[] = {
                0x00, 0x01, /* service priority */
                DNR_ADN_BYTES,
                0x00, 0x10, /* address list length */
                DNR_ADDR_BYTES,
                0x00, 0x00, 0x00, 0x02, 0x00, 0x01, /* mandatory=alpn */
                DNR_ALPN_DOT_BYTES,
        };
        /* alpn (key 1) before mandatory (key 0): SvcParamKeys not in increasing order, malformed */
        static const uint8_t dnr_out_of_order[] = {
                0x00, 0x01, /* service priority */
                DNR_ADN_BYTES,
                0x00, 0x10, /* address list length */
                DNR_ADDR_BYTES,
                DNR_ALPN_DOT_BYTES,
                0x00, 0x00, 0x00, 0x02, 0x00, 0x01, /* mandatory=alpn: supported, so only the order check can reject */
        };

        /* A valid DNR is installed. */
        test_client_parse_message_dnr(dnr_valid, sizeof(dnr_valid), /* dnr2= */ NULL, /* dnr2_len= */ 0, &lease);
        test_dnr_verify_valid_dot(lease, /* expected_priority= */ 1);
        lease = sd_dhcp6_lease_unref(lease);

        /* ADN-only mode is ignored, the lease survives. */
        test_client_parse_message_dnr(dnr_adn_only, sizeof(dnr_adn_only), /* dnr2= */ NULL, /* dnr2_len= */ 0, &lease);
        ASSERT_ERROR(sd_dhcp6_lease_get_dnr(lease, &res), ENODATA);
        lease = sd_dhcp6_lease_unref(lease);

        /* The loopback address is silently discarded, the valid one is kept. */
        test_client_parse_message_dnr(dnr_loopback_valid, sizeof(dnr_loopback_valid), /* dnr2= */ NULL, /* dnr2_len= */ 0, &lease);
        test_dnr_verify_valid_dot(lease, /* expected_priority= */ 100);
        lease = sd_dhcp6_lease_unref(lease);

        /* All addresses discarded: the instance is dropped, the lease survives. */
        test_client_parse_message_dnr(dnr_all_loopback, sizeof(dnr_all_loopback), /* dnr2= */ NULL, /* dnr2_len= */ 0, &lease);
        ASSERT_ERROR(sd_dhcp6_lease_get_dnr(lease, &res), ENODATA);
        lease = sd_dhcp6_lease_unref(lease);

        /* Empty mandatory is malformed: the instance is dropped, the lease survives. */
        test_client_parse_message_dnr(dnr_empty_mandatory, sizeof(dnr_empty_mandatory), /* dnr2= */ NULL, /* dnr2_len= */ 0, &lease);
        ASSERT_ERROR(sd_dhcp6_lease_get_dnr(lease, &res), ENODATA);
        lease = sd_dhcp6_lease_unref(lease);

        /* Mandatory listing an unsupported key: the instance is ignored, the lease survives. */
        test_client_parse_message_dnr(dnr_mandatory_unknown, sizeof(dnr_mandatory_unknown), /* dnr2= */ NULL, /* dnr2_len= */ 0, &lease);
        ASSERT_ERROR(sd_dhcp6_lease_get_dnr(lease, &res), ENODATA);
        lease = sd_dhcp6_lease_unref(lease);

        /* Truncated ADN is malformed: the instance is dropped, the lease survives. */
        test_client_parse_message_dnr(dnr_truncated_adn, sizeof(dnr_truncated_adn), /* dnr2= */ NULL, /* dnr2_len= */ 0, &lease);
        ASSERT_ERROR(sd_dhcp6_lease_get_dnr(lease, &res), ENODATA);
        lease = sd_dhcp6_lease_unref(lease);

        /* Mandatory listing only supported keys keeps the record usable. */
        test_client_parse_message_dnr(dnr_mandatory_supported, sizeof(dnr_mandatory_supported), /* dnr2= */ NULL, /* dnr2_len= */ 0, &lease);
        test_dnr_verify_valid_dot(lease, /* expected_priority= */ 1);
        lease = sd_dhcp6_lease_unref(lease);

        /* Out-of-order SvcParamKeys are malformed: the instance is dropped, the lease survives. */
        test_client_parse_message_dnr(dnr_out_of_order, sizeof(dnr_out_of_order), /* dnr2= */ NULL, /* dnr2_len= */ 0, &lease);
        ASSERT_ERROR(sd_dhcp6_lease_get_dnr(lease, &res), ENODATA);
        lease = sd_dhcp6_lease_unref(lease);

        /* A malformed instance followed by a valid one: only the valid resolver is kept. */
        test_client_parse_message_dnr(dnr_truncated_adn, sizeof(dnr_truncated_adn),
                                      dnr_valid, sizeof(dnr_valid), &lease);
        test_dnr_verify_valid_dot(lease, /* expected_priority= */ 1);
}

static const uint8_t msg_information_request[] = {
        /* Message type */
        DHCP6_MESSAGE_INFORMATION_REQUEST,
        /* Transaction ID */
        0x0f, 0xb4, 0xe5,
        /* MUD URL */
        /* ORO */
        0x00, SD_DHCP6_OPTION_ORO, 0x00, 0x0c,
        0x00, SD_DHCP6_OPTION_DNS_SERVER,
        0x00, SD_DHCP6_OPTION_DOMAIN,
        0x00, SD_DHCP6_OPTION_SNTP_SERVER,
        0x00, SD_DHCP6_OPTION_INFORMATION_REFRESH_TIME,
        0x00, SD_DHCP6_OPTION_NTP_SERVER,
        0x00, SD_DHCP6_OPTION_INF_MAX_RT,
        /* Client ID */
        0x00, SD_DHCP6_OPTION_CLIENTID, 0x00, 0x0e,
        CLIENT_ID_BYTES,
        /* Extra options */
        /* Elapsed time */
        0x00, SD_DHCP6_OPTION_ELAPSED_TIME, 0x00, 0x02,
        0x00, 0x00,
};

static const uint8_t msg_solicit[] = {
        /* Message type */
        DHCP6_MESSAGE_SOLICIT,
        /* Transaction ID */
        0x0f, 0xb4, 0xe5,
        /* Rapid commit */
        0x00, SD_DHCP6_OPTION_RAPID_COMMIT, 0x00, 0x00,
        /* IA_NA */
        0x00, SD_DHCP6_OPTION_IA_NA, 0x00, 0x0c,
        IA_ID_BYTES,
        0x00, 0x00, 0x00, 0x00, /* lifetime T1 */
        0x00, 0x00, 0x00, 0x00, /* lifetime T2 */
        /* IA_PD */
        0x00, SD_DHCP6_OPTION_IA_PD, 0x00, 0x0c,
        IA_ID_BYTES,
        0x00, 0x00, 0x00, 0x00, /* lifetime T1 */
        0x00, 0x00, 0x00, 0x00, /* lifetime T2 */
        /* Client FQDN */
        0x00, SD_DHCP6_OPTION_CLIENT_FQDN, 0x00, 0x11,
        DHCP6_FQDN_FLAG_S,
        0x04, 'h', 'o', 's', 't', 0x03, 'l', 'a', 'b', 0x05, 'i', 'n', 't', 'r', 'a', 0x00,
        /* User Class */
        /* Vendor Class */
        /* Vendor Options */
        /* MUD URL */
        /* ORO */
        0x00, SD_DHCP6_OPTION_ORO, 0x00, 0x0a,
        0x00, SD_DHCP6_OPTION_DNS_SERVER,
        0x00, SD_DHCP6_OPTION_DOMAIN,
        0x00, SD_DHCP6_OPTION_SNTP_SERVER,
        0x00, SD_DHCP6_OPTION_NTP_SERVER,
        0x00, SD_DHCP6_OPTION_SOL_MAX_RT,
        /* Client ID */
        0x00, SD_DHCP6_OPTION_CLIENTID, 0x00, 0x0e,
        CLIENT_ID_BYTES,
        /* Extra options */
        /* Elapsed time */
        0x00, SD_DHCP6_OPTION_ELAPSED_TIME, 0x00, 0x02,
        0x00, 0x00,
};

static const uint8_t msg_request[] = {
        /* Message type */
        DHCP6_MESSAGE_REQUEST,
        /* Transaction ID */
        0x00, 0x00, 0x00,
        /* Server ID */
        0x00, SD_DHCP6_OPTION_SERVERID, 0x00, 0x0e,
        SERVER_ID_BYTES,
        /* IA_NA */
        0x00, SD_DHCP6_OPTION_IA_NA, 0x00, 0x44,
        IA_ID_BYTES,
        0x00, 0x00, 0x00, 0x00, /* lifetime T1 */
        0x00, 0x00, 0x00, 0x00, /* lifetime T2 */
        /* IA_NA (IAADDR suboption) */
        0x00, SD_DHCP6_OPTION_IAADDR, 0x00, 0x18,
        IA_NA_ADDRESS1_BYTES,
        0x00, 0x00, 0x00, 0x00, /* preferred lifetime */
        0x00, 0x00, 0x00, 0x00, /* valid lifetime */
        /* IA_NA (IAADDR suboption) */
        0x00, SD_DHCP6_OPTION_IAADDR, 0x00, 0x18,
        IA_NA_ADDRESS2_BYTES,
        0x00, 0x00, 0x00, 0x00, /* preferred lifetime */
        0x00, 0x00, 0x00, 0x00, /* valid lifetime */
        /* IA_PD */
        0x00, SD_DHCP6_OPTION_IA_PD, 0x00, 0x46,
        IA_ID_BYTES,
        0x00, 0x00, 0x00, 0x00, /* lifetime T1 */
        0x00, 0x00, 0x00, 0x00, /* lifetime T2 */
        /* IA_PD (IA_PD_PREFIX suboption) */
        0x00, SD_DHCP6_OPTION_IA_PD_PREFIX, 0x00, 0x19,
        0x00, 0x00, 0x00, 0x00, /* preferred lifetime */
        0x00, 0x00, 0x00, 0x00, /* valid lifetime */
        0x40, /* prefixlen */
        IA_PD_PREFIX1_BYTES,
        /* IA_PD (IA_PD_PREFIX suboption) */
        0x00, SD_DHCP6_OPTION_IA_PD_PREFIX, 0x00, 0x19,
        0x00, 0x00, 0x00, 0x00, /* preferred lifetime */
        0x00, 0x00, 0x00, 0x00, /* valid lifetime */
        0x40, /* prefixlen */
        IA_PD_PREFIX2_BYTES,
        /* Client FQDN */
        0x00, SD_DHCP6_OPTION_CLIENT_FQDN, 0x00, 0x11,
        DHCP6_FQDN_FLAG_S,
        0x04, 'h', 'o', 's', 't', 0x03, 'l', 'a', 'b', 0x05, 'i', 'n', 't', 'r', 'a', 0x00,
        /* User Class */
        /* Vendor Class */
        /* Vendor Options */
        /* MUD URL */
        /* ORO */
        0x00, SD_DHCP6_OPTION_ORO, 0x00, 0x08,
        0x00, SD_DHCP6_OPTION_DNS_SERVER,
        0x00, SD_DHCP6_OPTION_DOMAIN,
        0x00, SD_DHCP6_OPTION_SNTP_SERVER,
        0x00, SD_DHCP6_OPTION_NTP_SERVER,
        /* Client ID */
        0x00, SD_DHCP6_OPTION_CLIENTID, 0x00, 0x0e,
        CLIENT_ID_BYTES,
        /* Extra options */
        /* Elapsed time */
        0x00, SD_DHCP6_OPTION_ELAPSED_TIME, 0x00, 0x02,
        0x00, 0x00,
};

/* RFC 3315 section 18.1.6. The DHCP6 Release message must include:
    - transaction id
    - server identifier
    - client identifier
    - all released IA with addresses included
    - elapsed time (required for all messages).
    All other options aren't required. */
static const uint8_t msg_release[] = {
        /* Message type */
        DHCP6_MESSAGE_RELEASE,
        /* Transaction ID */
        0x00, 0x00, 0x00,
        /* Server ID */
        0x00, SD_DHCP6_OPTION_SERVERID, 0x00, 0x0e,
        SERVER_ID_BYTES,
        /* IA_NA */
        0x00, SD_DHCP6_OPTION_IA_NA, 0x00, 0x44,
        IA_ID_BYTES,
        0x00, 0x00, 0x00, 0x00, /* lifetime T1 */
        0x00, 0x00, 0x00, 0x00, /* lifetime T2 */
        /* IA_NA (IAADDR suboption) */
        0x00, SD_DHCP6_OPTION_IAADDR, 0x00, 0x18,
        IA_NA_ADDRESS1_BYTES,
        0x00, 0x00, 0x00, 0x00, /* preferred lifetime */
        0x00, 0x00, 0x00, 0x00, /* valid lifetime */
        /* IA_NA (IAADDR suboption) */
        0x00, SD_DHCP6_OPTION_IAADDR, 0x00, 0x18,
        IA_NA_ADDRESS2_BYTES,
        0x00, 0x00, 0x00, 0x00, /* preferred lifetime */
        0x00, 0x00, 0x00, 0x00, /* valid lifetime */
        /* IA_PD */
        0x00, SD_DHCP6_OPTION_IA_PD, 0x00, 0x46,
        IA_ID_BYTES,
        0x00, 0x00, 0x00, 0x00, /* lifetime T1 */
        0x00, 0x00, 0x00, 0x00, /* lifetime T2 */
        /* IA_PD (IA_PD_PREFIX suboption) */
        0x00, SD_DHCP6_OPTION_IA_PD_PREFIX, 0x00, 0x19,
        0x00, 0x00, 0x00, 0x00, /* preferred lifetime */
        0x00, 0x00, 0x00, 0x00, /* valid lifetime */
        0x40, /* prefixlen */
        IA_PD_PREFIX1_BYTES,
        /* IA_PD (IA_PD_PREFIX suboption) */
        0x00, SD_DHCP6_OPTION_IA_PD_PREFIX, 0x00, 0x19,
        0x00, 0x00, 0x00, 0x00, /* preferred lifetime */
        0x00, 0x00, 0x00, 0x00, /* valid lifetime */
        0x40, /* prefixlen */
        IA_PD_PREFIX2_BYTES,
        /* Client ID */
        0x00, SD_DHCP6_OPTION_CLIENTID, 0x00, 0x0e,
        CLIENT_ID_BYTES,
        /* Extra options */
        /* Elapsed time */
        0x00, SD_DHCP6_OPTION_ELAPSED_TIME, 0x00, 0x02,
        0x00, 0x00,
};

static const uint8_t msg_reply[] = {
        /* Message type */
        DHCP6_MESSAGE_REPLY,
        /* Transaction ID */
        0x0f, 0xb4, 0xe5,
        /* Client ID */
        0x00, SD_DHCP6_OPTION_CLIENTID, 0x00, 0x0e,
        CLIENT_ID_BYTES,
        /* Server ID */
        0x00, SD_DHCP6_OPTION_SERVERID, 0x00, 0x0e,
        SERVER_ID_BYTES,
        /* Rapid commit */
        0x00, SD_DHCP6_OPTION_RAPID_COMMIT, 0x00, 0x01,
        0x00,
        /* IA_NA */
        0x00, SD_DHCP6_OPTION_IA_NA, 0x00, 0x66,
        IA_ID_BYTES,
        0x00, 0x00, 0x00, 0x50, /* lifetime T1 */
        0x00, 0x00, 0x00, 0x78, /* lifetime T2 */
        /* IA_NA (IAADDR suboption) */
        0x00, SD_DHCP6_OPTION_IAADDR, 0x00, 0x18,
        IA_NA_ADDRESS2_BYTES,
        0x00, 0x00, 0x00, 0x96, /* preferred lifetime */
        0x00, 0x00, 0x00, 0xb4, /* valid lifetime */
        /* IA_NA (IAADDR suboption) */
        0x00, SD_DHCP6_OPTION_IAADDR, 0x00, 0x18,
        IA_NA_ADDRESS1_BYTES,
        0x00, 0x00, 0x00, 0x96, /* preferred lifetime */
        0x00, 0x00, 0x00, 0xb4, /* valid lifetime */
        /* IA_NA (status code suboption) */
        0x00, SD_DHCP6_OPTION_STATUS_CODE, 0x00, 0x1e,
        0x00, 0x00, /* status code */
        0x41, 0x6c, 0x6c, 0x20, 0x61, 0x64, 0x64, 0x72, 0x65, 0x73, 0x73, 0x65, 0x73, 0x20, 0x77, 0x65,
        0x72, 0x65, 0x20, 0x61, 0x73, 0x73, 0x69, 0x67, 0x6e, 0x65, 0x64, 0x2e, /* status message */
        /* IA_PD */
        0x00, SD_DHCP6_OPTION_IA_PD, 0x00, 0x46,
        IA_ID_BYTES,
        0x00, 0x00, 0x00, 0x50, /* lifetime T1 */
        0x00, 0x00, 0x00, 0x78, /* lifetime T2 */
        /* IA_PD (IA_PD_PREFIX suboption) */
        0x00, SD_DHCP6_OPTION_IA_PD_PREFIX, 0x00, 0x19,
        0x00, 0x00, 0x00, 0x96, /* preferred lifetime */
        0x00, 0x00, 0x00, 0xb4, /* valid lifetime */
        0x40, /* prefixlen */
        IA_PD_PREFIX2_BYTES,
        /* IA_PD (IA_PD_PREFIX suboption) */
        0x00, SD_DHCP6_OPTION_IA_PD_PREFIX, 0x00, 0x19,
        0x00, 0x00, 0x00, 0x96, /* preferred lifetime */
        0x00, 0x00, 0x00, 0xb4, /* valid lifetime */
        0x40, /* prefixlen */
        IA_PD_PREFIX1_BYTES,
        /* DNS servers */
        0x00, SD_DHCP6_OPTION_DNS_SERVER, 0x00, 0x20,
        DNS1_BYTES,
        DNS2_BYTES,
        /* SNTP servers */
        0x00, SD_DHCP6_OPTION_SNTP_SERVER, 0x00, 0x20,
        SNTP1_BYTES,
        SNTP2_BYTES,
        /* NTP servers */
        0x00, SD_DHCP6_OPTION_NTP_SERVER, 0x00, 0x37,
        /* NTP server (address suboption) */
        0x00, DHCP6_NTP_SUBOPTION_SRV_ADDR, 0x00, 0x10,
        NTP1_BYTES,
        /* NTP server (address suboption) */
        0x00, DHCP6_NTP_SUBOPTION_SRV_ADDR, 0x00, 0x10,
        NTP2_BYTES,
        /* NTP server (fqdn suboption) */
        0x00, DHCP6_NTP_SUBOPTION_SRV_FQDN, 0x00, 0x0b,
        0x03, 'n', 't', 'p', 0x05, 'i', 'n', 't', 'r', 'a', 0x00,
        /* SIP server addresses */
        0x00, SD_DHCP6_OPTION_SIP_SERVER_ADDRESS, 0x00, 0x20,
        SIP1_BYTES,
        SIP2_BYTES,
        /* SIP server domains */
        0x00, SD_DHCP6_OPTION_SIP_SERVER_DOMAIN_NAME, 0x00, 0x0b,
        0x03, 's', 'i', 'p', 0x05, 'i', 'n', 't', 'r', 'a', 0x00,
        /* Domain list */
        0x00, SD_DHCP6_OPTION_DOMAIN, 0x00, 0x0b,
        0x03, 'l', 'a', 'b', 0x05, 'i', 'n', 't', 'r', 'a', 0x00,
        /* Client FQDN */
        0x00, SD_DHCP6_OPTION_CLIENT_FQDN, 0x00, 0x13,
        0x01, 0x06, 'c', 'l', 'i', 'e', 'n', 't', 0x03, 'l', 'a', 'b', 0x05, 'i', 'n', 't', 'r', 'a', 0x00,
        /* Time Zone (TZ Database name) */
        0x00, SD_DHCP6_OPTION_TZDB_TIMEZONE, 0x00, 0x03,
        'U', 'T', 'C',
        /* Vendor specific options */
        0x00, SD_DHCP6_OPTION_VENDOR_OPTS, 0x00, 0x09,
        0x00, 0x00, 0x00, 0x20, 0x00, 0xf7, 0x00, 0x01, VENDOR_SUBOPTION_BYTES,
};

static const uint8_t msg_advertise[] = {
        /* Message type */
        DHCP6_MESSAGE_ADVERTISE,
        /* Transaction ID */
        0x0f, 0xb4, 0xe5,
        /* Client ID */
        0x00, SD_DHCP6_OPTION_CLIENTID, 0x00, 0x0e,
        CLIENT_ID_BYTES,
        /* Server ID */
        0x00, SD_DHCP6_OPTION_SERVERID, 0x00, 0x0e,
        SERVER_ID_BYTES,
        /* Preference */
        0x00, SD_DHCP6_OPTION_PREFERENCE, 0x00, 0x01,
        0xff,
        /* IA_NA */
        0x00, SD_DHCP6_OPTION_IA_NA, 0x00, 0x7a,
        IA_ID_BYTES,
        0x00, 0x00, 0x00, 0x50, /* lifetime T1 */
        0x00, 0x00, 0x00, 0x78, /* lifetime T2 */
        /* IA_NA (IAADDR suboption) */
        0x00, SD_DHCP6_OPTION_IAADDR, 0x00, 0x18,
        IA_NA_ADDRESS2_BYTES, /* address */
        0x00, 0x00, 0x00, 0x96, /* preferred lifetime */
        0x00, 0x00, 0x00, 0xb4, /* valid lifetime */
        /* IA_NA (IAADDR suboption) */
        0x00, SD_DHCP6_OPTION_IAADDR, 0x00, 0x18,
        IA_NA_ADDRESS1_BYTES, /* address */
        0x00, 0x00, 0x00, 0x96, /* preferred lifetime */
        0x00, 0x00, 0x00, 0xb4, /* valid lifetime */
        /* IA_NA (status code suboption) */
        0x00, SD_DHCP6_OPTION_STATUS_CODE, 0x00, 0x32,
        0x00, 0x00, /* status code */
        0x41, 0x64, 0x64, 0x72, 0x65, 0x73, 0x73, 0x28, 0x65, 0x73, 0x29, 0x20, 0x72, 0x65, 0x6e, 0x65,
        0x77, 0x65, 0x64, 0x2e, 0x20, 0x47, 0x72, 0x65, 0x65, 0x74, 0x69, 0x6e, 0x67, 0x73, 0x20, 0x66,
        0x72, 0x6f, 0x6d, 0x20, 0x70, 0x6c, 0x61, 0x6e, 0x65, 0x74, 0x20, 0x45, 0x61, 0x72, 0x74, 0x68, /* status message */
        /* IA_PD */
        0x00, SD_DHCP6_OPTION_IA_PD, 0x00, 0x46,
        IA_ID_BYTES,
        0x00, 0x00, 0x00, 0x50, /* lifetime T1 */
        0x00, 0x00, 0x00, 0x78, /* lifetime T2 */
        /* IA_PD (IA_PD_PREFIX suboption) */
        0x00, SD_DHCP6_OPTION_IA_PD_PREFIX, 0x00, 0x19,
        0x00, 0x00, 0x00, 0x96, /* preferred lifetime */
        0x00, 0x00, 0x00, 0xb4, /* valid lifetime */
        0x40, /* prefixlen */
        IA_PD_PREFIX2_BYTES,
        /* IA_PD (IA_PD_PREFIX suboption) */
        0x00, SD_DHCP6_OPTION_IA_PD_PREFIX, 0x00, 0x19,
        0x00, 0x00, 0x00, 0x96, /* preferred lifetime */
        0x00, 0x00, 0x00, 0xb4, /* valid lifetime */
        0x40, /* prefixlen */
        IA_PD_PREFIX1_BYTES,
        /* DNS servers */
        0x00, SD_DHCP6_OPTION_DNS_SERVER, 0x00, 0x20,
        DNS1_BYTES,
        DNS2_BYTES,
        /* SNTP servers */
        0x00, SD_DHCP6_OPTION_SNTP_SERVER, 0x00, 0x20,
        SNTP1_BYTES,
        SNTP2_BYTES,
        /* NTP servers */
        0x00, SD_DHCP6_OPTION_NTP_SERVER, 0x00, 0x37,
        /* NTP server (address suboption) */
        0x00, DHCP6_NTP_SUBOPTION_SRV_ADDR, 0x00, 0x10,
        NTP1_BYTES,
        /* NTP server (address suboption) */
        0x00, DHCP6_NTP_SUBOPTION_SRV_ADDR, 0x00, 0x10,
        NTP2_BYTES,
        /* NTP server (fqdn suboption) */
        0x00, DHCP6_NTP_SUBOPTION_SRV_FQDN, 0x00, 0x0b,
        0x03, 'n', 't', 'p', 0x05, 'i', 'n', 't', 'r', 'a', 0x00,
        /* SIP server addresses */
        0x00, SD_DHCP6_OPTION_SIP_SERVER_ADDRESS, 0x00, 0x20,
        SIP1_BYTES,
        SIP2_BYTES,
        /* SIP server domains */
        0x00, SD_DHCP6_OPTION_SIP_SERVER_DOMAIN_NAME, 0x00, 0x0b,
        0x03, 's', 'i', 'p', 0x05, 'i', 'n', 't', 'r', 'a', 0x00,
        /* Domain list */
        0x00, SD_DHCP6_OPTION_DOMAIN, 0x00, 0x0b,
        0x03, 'l', 'a', 'b', 0x05, 'i', 'n', 't', 'r', 'a', 0x00,
        /* Client FQDN */
        0x00, SD_DHCP6_OPTION_CLIENT_FQDN, 0x00, 0x13,
        0x01, 0x06, 'c', 'l', 'i', 'e', 'n', 't', 0x03, 'l', 'a', 'b', 0x05, 'i', 'n', 't', 'r', 'a', 0x00,
        /* Time Zone (TZ Database name) */
        0x00, SD_DHCP6_OPTION_TZDB_TIMEZONE, 0x00, 0x03,
        'U', 'T', 'C',
        /* Vendor specific options */
        0x00, SD_DHCP6_OPTION_VENDOR_OPTS, 0x00, 0x09,
        0x00, 0x00, 0x00, 0x20, 0x00, 0xf7, 0x00, 0x01, VENDOR_SUBOPTION_BYTES,
};

static void test_client_verify_information_request(const DHCP6Message *msg, size_t len) {
        log_debug("/* %s */", __func__);

        ASSERT_EQ(len, sizeof(msg_information_request));
        /* The elapsed time value is not deterministic. Skip it. */
        ASSERT_MEMEQ(msg, msg_information_request, len - sizeof(be16_t));
}

static void test_client_verify_solicit(const DHCP6Message *msg, size_t len) {
        log_debug("/* %s */", __func__);

        ASSERT_EQ(len, sizeof(msg_solicit));
        /* The elapsed time value is not deterministic. Skip it. */
        ASSERT_MEMEQ(msg, msg_solicit, len - sizeof(be16_t));
}

/* The FQDN set while the client is running, in the wire format. */
static const uint8_t new_fqdn[] = {
        0x04, 'n', 'e', 'x', 't', 0x03, 'l', 'a', 'b', 0x05, 'i', 'n', 't', 'r', 'a', 0x00,
};

static void test_client_verify_solicit_with_new_fqdn(const DHCP6Message *msg, size_t len) {
        static const uint8_t old_fqdn[] = {
                0x04, 'h', 'o', 's', 't', 0x03, 'l', 'a', 'b', 0x05, 'i', 'n', 't', 'r', 'a', 0x00,
        };
        uint8_t expected[sizeof(msg_solicit)];
        uint8_t *p;

        log_debug("/* %s */", __func__);

        /* Same as msg_solicit, but with the FQDN set while the client was running. */
        memcpy(expected, msg_solicit, sizeof(expected));
        p = memmem_safe(expected, sizeof(expected), old_fqdn, sizeof(old_fqdn));
        ASSERT_NOT_NULL(p);
        memcpy(p, new_fqdn, sizeof(new_fqdn));

        ASSERT_EQ(len, sizeof(expected));
        /* The elapsed time value is not deterministic. Skip it. */
        ASSERT_MEMEQ(msg, expected, len - sizeof(be16_t));
}

static void test_client_verify_renew_with_new_fqdn(const DHCP6Message *msg, size_t len) {
        const uint8_t *options = msg->options;
        size_t options_len = len - offsetof(DHCP6Message, options);

        log_debug("/* %s */", __func__);

        ASSERT_EQ(msg->type, DHCP6_MESSAGE_RENEW);
        /* RENEW is sent to the server which provided the lease, and carries the new FQDN. */
        ASSERT_NOT_NULL(memmem_safe(options, options_len, server_id, sizeof(server_id)));
        ASSERT_NOT_NULL(memmem_safe(options, options_len, new_fqdn, sizeof(new_fqdn)));
}

static void test_client_verify_release(const DHCP6Message *msg, size_t len) {
        log_debug("/* %s */", __func__);

        ASSERT_EQ(len, sizeof(msg_release));
        ASSERT_EQ(msg->type, DHCP6_MESSAGE_RELEASE);
        /* The transaction ID and elapsed time value are not deterministic. Skip them. */
        ASSERT_MEMEQ(msg->options, msg_release + offsetof(DHCP6Message, options),
                     len - offsetof(DHCP6Message, options) - sizeof(be16_t));
}

static void test_client_verify_request(const DHCP6Message *msg, size_t len) {
        log_debug("/* %s */", __func__);

        ASSERT_EQ(len, sizeof(msg_request));
        ASSERT_EQ(msg->type, DHCP6_MESSAGE_REQUEST);
        /* The transaction ID and elapsed time value are not deterministic. Skip them. */
        ASSERT_MEMEQ(msg->options, msg_request + offsetof(DHCP6Message, options),
                     len - offsetof(DHCP6Message, options) - sizeof(be16_t));
}

static void test_lease_common(sd_dhcp6_client *client) {
        sd_dhcp6_lease *lease;
        sd_dhcp6_option **suboption;
        const struct in6_addr *addrs;
        const char *str;
        char **strv;
        uint8_t *id;
        size_t len;

        ASSERT_OK(sd_dhcp6_client_get_lease(client, &lease));

        ASSERT_OK(dhcp6_lease_get_clientid(lease, &id, &len));
        ASSERT_MEMEQ_NN(id, len, client_id, sizeof(client_id));

        ASSERT_OK_EQ(sd_dhcp6_lease_get_domains(lease, &strv), 1);
        ASSERT_STREQ(strv[0], "lab.intra");
        ASSERT_NULL(strv[1]);

        ASSERT_OK(sd_dhcp6_lease_get_fqdn(lease, &str));
        ASSERT_STREQ(str, "client.lab.intra");

        ASSERT_OK(sd_dhcp6_lease_get_timezone(lease, &str));
        ASSERT_STREQ(str, "UTC");

        ASSERT_OK_EQ(sd_dhcp6_lease_get_dns(lease, &addrs), 2);
        ASSERT_TRUE(in6_addr_equal(&addrs[0], &dns1));
        ASSERT_TRUE(in6_addr_equal(&addrs[1], &dns2));

        ASSERT_OK_EQ(sd_dhcp6_lease_get_ntp_addrs(lease, &addrs), 2);
        ASSERT_TRUE(in6_addr_equal(&addrs[0], &ntp1));
        ASSERT_TRUE(in6_addr_equal(&addrs[1], &ntp2));

        ASSERT_OK_EQ(sd_dhcp6_lease_get_ntp_fqdn(lease, &strv), 1);
        ASSERT_STREQ(strv[0], "ntp.intra");
        ASSERT_NULL(strv[1]);

        ASSERT_OK_EQ(sd_dhcp6_lease_get_sip_addrs(lease, &addrs), 2);
        ASSERT_TRUE(in6_addr_equal(&addrs[0], &sip1));
        ASSERT_TRUE(in6_addr_equal(&addrs[1], &sip2));

        ASSERT_OK_EQ(sd_dhcp6_lease_get_sip_domains(lease, &strv), 1);
        ASSERT_STREQ(strv[0], "sip.intra");
        ASSERT_NULL(strv[1]);

        ASSERT_EQ(lease->sntp_count, 2u);
        ASSERT_TRUE(in6_addr_equal(&lease->sntp[0], &sntp1));
        ASSERT_TRUE(in6_addr_equal(&lease->sntp[1], &sntp2));

        ASSERT_OK_EQ(sd_dhcp6_lease_get_vendor_options(lease, &suboption), 1);
        ASSERT_EQ((*suboption)->enterprise_identifier, vendor_suboption.enterprise_identifier);
        ASSERT_EQ((*suboption)->option, vendor_suboption.option);
        ASSERT_EQ(*(uint8_t*)(*suboption)->data, *(uint8_t*)vendor_suboption.data);
}

static void test_lease_managed(sd_dhcp6_client *client) {
        sd_dhcp6_lease *lease;
        struct in6_addr addr;
        usec_t lt_pref, lt_valid;
        uint8_t *id, prefixlen;
        size_t len;

        ASSERT_OK(sd_dhcp6_client_get_lease(client, &lease));

        ASSERT_OK(dhcp6_lease_get_serverid(lease, &id, &len));
        ASSERT_MEMEQ_NN(id, len, server_id, sizeof(server_id));

        ASSERT_TRUE(sd_dhcp6_lease_has_address(lease));
        ASSERT_TRUE(sd_dhcp6_lease_has_pd_prefix(lease));

        for (unsigned i = 0; i < 2; i++) {
                ASSERT_TRUE(sd_dhcp6_lease_address_iterator_reset(lease));
                ASSERT_OK(sd_dhcp6_lease_get_address(lease, &addr));
                ASSERT_OK(sd_dhcp6_lease_get_address_lifetime(lease, &lt_pref, &lt_valid));
                ASSERT_TRUE(in6_addr_equal(&addr, &ia_na_address1));
                ASSERT_EQ(lt_pref, 150 * USEC_PER_SEC);
                ASSERT_EQ(lt_valid, 180 * USEC_PER_SEC);
                ASSERT_TRUE(sd_dhcp6_lease_address_iterator_next(lease));
                ASSERT_OK(sd_dhcp6_lease_get_address(lease, &addr));
                ASSERT_OK(sd_dhcp6_lease_get_address_lifetime(lease, &lt_pref, &lt_valid));
                ASSERT_TRUE(in6_addr_equal(&addr, &ia_na_address2));
                ASSERT_EQ(lt_pref, 150 * USEC_PER_SEC);
                ASSERT_EQ(lt_valid, 180 * USEC_PER_SEC);
                ASSERT_FALSE(sd_dhcp6_lease_address_iterator_next(lease));

                ASSERT_TRUE(sd_dhcp6_lease_pd_iterator_reset(lease));
                ASSERT_OK(sd_dhcp6_lease_get_pd_prefix(lease, &addr, &prefixlen));
                ASSERT_OK(sd_dhcp6_lease_get_pd_lifetime(lease, &lt_pref, &lt_valid));
                ASSERT_TRUE(in6_addr_equal(&addr, &ia_pd_prefix1));
                ASSERT_EQ(prefixlen, 64);
                ASSERT_EQ(lt_pref, 150 * USEC_PER_SEC);
                ASSERT_EQ(lt_valid, 180 * USEC_PER_SEC);
                ASSERT_TRUE(sd_dhcp6_lease_pd_iterator_next(lease));
                ASSERT_OK(sd_dhcp6_lease_get_pd_prefix(lease, &addr, &prefixlen));
                ASSERT_OK(sd_dhcp6_lease_get_pd_lifetime(lease, &lt_pref, &lt_valid));
                ASSERT_TRUE(in6_addr_equal(&addr, &ia_pd_prefix2));
                ASSERT_EQ(prefixlen, 64);
                ASSERT_EQ(lt_pref, 150 * USEC_PER_SEC);
                ASSERT_EQ(lt_valid, 180 * USEC_PER_SEC);
                ASSERT_FALSE(sd_dhcp6_lease_pd_iterator_next(lease));
        }

        test_lease_common(client);
}

static void test_client_callback(sd_dhcp6_client *client, int event, void *userdata) {
        switch (event) {
        case SD_DHCP6_CLIENT_EVENT_STOP:
                log_debug("/* %s (event=stop) */", __func__);
                return;

        case SD_DHCP6_CLIENT_EVENT_INFORMATION_REQUEST:
                log_debug("/* %s (event=information-request) */", __func__);

                ASSERT_TRUE(IN_SET(test_client_sent_message_count, 1, 2));

                test_lease_common(client);

                if (test_client_sent_message_count == 1) {
                        /* Starting the client again, e.g. on RA, is refused within the information refresh
                         * time, but the lease must be kept. */
                        ASSERT_OK(sd_dhcp6_client_start(client));
                        ASSERT_FALSE(sd_dhcp6_client_is_running(client));
                        test_lease_common(client);

                        /* In the information request mode, the information is requested again. */
                        ASSERT_OK(sd_dhcp6_client_send_renew(client));
                        ASSERT_OK(dhcp6_client_set_transaction_id(
                                        client, ((const DHCP6Message*) msg_reply)->transaction_id));
                        break;
                }

                ASSERT_OK(sd_dhcp6_client_set_information_request(client, /* enabled= */ false));
                ASSERT_OK(sd_dhcp6_client_start(client));
                ASSERT_OK(dhcp6_client_set_transaction_id(
                                client, ((const DHCP6Message*) msg_advertise)->transaction_id));
                break;

        case SD_DHCP6_CLIENT_EVENT_IP_ACQUIRE:
                log_debug("/* %s (event=ip-acquire) */", __func__);

                ASSERT_TRUE(IN_SET(test_client_sent_message_count, 4, 6, 7));

                test_lease_managed(client);

                switch (test_client_sent_message_count) {
                case 4:
                        /* The FQDN can be changed while the client is running, and the new one is sent
                         * in the following messages. */
                        ASSERT_OK(sd_dhcp6_client_set_fqdn(client, "next.lab.intra"));

                        ASSERT_OK(sd_dhcp6_client_stop(client));
                        ASSERT_OK(sd_dhcp6_client_start(client));
                        ASSERT_OK(dhcp6_client_set_transaction_id(
                                        client, ((const DHCP6Message*) msg_reply)->transaction_id));
                        break;

                case 6:
                        /* Renew the lease on request, e.g. to send the new FQDN immediately. */
                        ASSERT_OK(sd_dhcp6_client_send_renew(client));
                        ASSERT_OK(dhcp6_client_set_transaction_id(
                                        client, ((const DHCP6Message*) msg_reply)->transaction_id));
                        break;

                case 7:
                        ASSERT_OK(sd_event_exit(sd_dhcp6_client_get_event(client), /* code= */ 0));
                        break;

                default:
                        assert_not_reached();
                }

                break;

        case DHCP6_CLIENT_EVENT_TEST_ADVERTISED: {
                sd_dhcp6_lease *lease;
                uint8_t preference;

                log_debug("/* %s (event=test-advertised) */", __func__);

                ASSERT_EQ(test_client_sent_message_count, 3u);

                test_lease_managed(client);

                ASSERT_OK(sd_dhcp6_client_get_lease(client, &lease));
                ASSERT_OK(dhcp6_lease_get_preference(lease, &preference));
                ASSERT_EQ(preference, 0xff);

                ASSERT_OK(dhcp6_client_set_transaction_id(
                                client, ((const DHCP6Message*) msg_reply)->transaction_id));
                break;
        }
        default:
                assert_not_reached();
        }
}

int dhcp6_network_send_udp_socket(int s, const struct in6_addr *a, const void *packet, size_t len) {
        log_debug("/* %s(count=%u) */", __func__, test_client_sent_message_count);

        ASSERT_NOT_NULL(a);
        ASSERT_TRUE(in6_addr_equal(a, &mcast_address));
        ASSERT_NOT_NULL(packet);
        ASSERT_GE(len, sizeof(DHCP6Message));

        switch (test_client_sent_message_count) {
        case 0:
        case 1:
                test_client_verify_information_request(packet, len);
                ASSERT_OK_EQ_ERRNO(write(test_fd[1], msg_reply, sizeof(msg_reply)),
                                   (ssize_t) sizeof(msg_reply));
                break;

        case 2:
                test_client_verify_solicit(packet, len);
                ASSERT_OK_EQ_ERRNO(write(test_fd[1], msg_advertise, sizeof(msg_advertise)),
                                   (ssize_t) sizeof(msg_advertise));
                break;

        case 3:
                test_client_callback(client_ref, DHCP6_CLIENT_EVENT_TEST_ADVERTISED, /* userdata= */ NULL);
                test_client_verify_request(packet, len);
                ASSERT_OK_EQ_ERRNO(write(test_fd[1], msg_reply, sizeof(msg_reply)),
                                   (ssize_t) sizeof(msg_reply));
                break;

        case 4:
                test_client_verify_release(packet, len);
                /* when stopping, dhcp6 client doesn't wait for release server reply */
                ASSERT_OK_EQ_ERRNO(write(test_fd[1], msg_reply, sizeof(msg_reply)),
                                   (ssize_t) sizeof(msg_reply));
                break;

        case 5:
                test_client_verify_solicit_with_new_fqdn(packet, len);
                ASSERT_OK_EQ_ERRNO(write(test_fd[1], msg_reply, sizeof(msg_reply)),
                                   (ssize_t) sizeof(msg_reply));
                break;

        case 6:
                test_client_verify_renew_with_new_fqdn(packet, len);
                ASSERT_OK_EQ_ERRNO(write(test_fd[1], msg_reply, sizeof(msg_reply)),
                                   (ssize_t) sizeof(msg_reply));
                break;

        default:
                assert_not_reached();
        }

        test_client_sent_message_count++;
        return len;
}

int dhcp6_network_bind_udp_socket(int ifindex, const struct in6_addr *a) {
        ASSERT_EQ(ifindex, test_ifindex);
        ASSERT_NOT_NULL(a);
        ASSERT_TRUE(in6_addr_equal(a, &local_address));

        ASSERT_OK(xsocketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, /* protocol= */ 0, test_fd));
        return TAKE_FD(test_fd[0]);
}

TEST(dhcp6_client) {
        _cleanup_(sd_dhcp6_client_unrefp) sd_dhcp6_client *client = NULL;
        _cleanup_(sd_event_unrefp) sd_event *e = NULL;

        ASSERT_OK(sd_event_new(&e));
        ASSERT_OK(sd_event_add_time_relative(e, /* ret= */ NULL, CLOCK_BOOTTIME,
                                             30 * USEC_PER_SEC, /* accuracy= */ 0,
                                             /* callback= */ NULL, INT_TO_PTR(-ETIMEDOUT)));

        ASSERT_OK(sd_dhcp6_client_new(&client));
        ASSERT_OK(sd_dhcp6_client_attach_event(client, e, /* priority= */ 0));
        ASSERT_OK_ZERO(sd_dhcp6_client_set_ifindex(client, test_ifindex));
        ASSERT_OK(sd_dhcp6_client_set_local_address(client, &local_address));
        ASSERT_OK(sd_dhcp6_client_set_fqdn(client, "host.lab.intra"));
        ASSERT_OK(sd_dhcp6_client_set_iaid(client, unaligned_read_be32((uint8_t[]) { IA_ID_BYTES })));
        ASSERT_OK(sd_dhcp6_client_set_send_release(client, /* enable= */ true));

        ASSERT_OK(sd_dhcp6_client_set_request_option(client, SD_DHCP6_OPTION_DNS_SERVER));
        ASSERT_OK(sd_dhcp6_client_set_request_option(client, SD_DHCP6_OPTION_DOMAIN));
        ASSERT_OK(sd_dhcp6_client_set_request_option(client, SD_DHCP6_OPTION_NTP_SERVER));
        ASSERT_OK(sd_dhcp6_client_set_request_option(client, SD_DHCP6_OPTION_SNTP_SERVER));

        ASSERT_OK(sd_dhcp6_client_set_information_request(client, /* enabled= */ true));
        ASSERT_OK(sd_dhcp6_client_set_callback(client, test_client_callback, /* userdata= */ NULL));

        /* Nothing to renew when the client is not running. */
        ASSERT_OK_ZERO(sd_dhcp6_client_send_renew(client));

        ASSERT_OK(sd_dhcp6_client_start(client));

        ASSERT_OK(dhcp6_client_set_transaction_id(
                        client, ((const DHCP6Message*) msg_reply)->transaction_id));

        ASSERT_NOT_NULL(client_ref = sd_dhcp6_client_ref(client));

        ASSERT_OK(sd_event_loop(e));

        ASSERT_EQ(test_client_sent_message_count, 7u);

        ASSERT_NULL(sd_dhcp6_client_unref(client_ref));
        test_fd[1] = safe_close(test_fd[1]);
}

static int intro(void) {
        ASSERT_OK_ERRNO(setenv("SYSTEMD_NETWORK_TEST_MODE", "1", 1));
        return 0;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_DEBUG, intro);
