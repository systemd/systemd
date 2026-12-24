/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <errno.h>
#include <string.h>

#include "sd-dhcp6-lease.h"

#include "alloc-util.h"
#include "dhcp6-lease-internal.h"
#include "dhcp6-protocol.h"
#include "env-file.h"
#include "hashmap.h"
#include "macro.h"
#include "networkd-dns.h"
#include "networkd-link.h"
#include "networkd-manager.h"
#include "networkd-ndisc.h"
#include "networkd-network.h"
#include "networkd-ntp.h"
#include "networkd-state-file.h"
#include "networkd-util.h"
#include "ordered-set.h"
#include "path-util.h"
#include "rm-rf.h"
#include "set.h"
#include "string-util.h"
#include "strv.h"
#include "tests.h"
#include "tmpfile-util.h"

TEST(network_config_state_to_string_alloc) {
        for (unsigned i = 1; i <= NETWORK_CONFIG_STATE_REMOVING; i <<= 1) {
                _cleanup_free_ char *x;

                ASSERT_OK_ZERO(network_config_state_to_string_alloc(i, &x));
                log_debug("%u → %s", i, x);
        }

        _cleanup_free_ char *x;
        ASSERT_OK_ZERO(network_config_state_to_string_alloc(~0u, &x));
        log_debug("%u → %s", ~0u, x);
};

TEST(ndisc_domains_state_file) {
        _cleanup_(rm_rf_physical_and_freep) char *dir = NULL;
        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &dir));

        Manager manager = { .state_file = ASSERT_NOT_NULL(path_join(dir, "state")) };
        Network network = { .filename = (char[]) { "test.network" } };
        Link link = {
                .manager = &manager,
                .network = &network,
                .ifindex = 1,
                .carrier_state = LINK_CARRIER_STATE_OFF,
                .state_file = ASSERT_NOT_NULL(path_join(dir, "link")),
        };
        ASSERT_OK(hashmap_ensure_put(&manager.links_by_index, /* hash_ops= */ NULL, INT_TO_PTR(link.ifindex), &link));

        /* The two-label name must remain distinct from the single label he\.he. */
        ASSERT_OK(ordered_set_put_strdup(&network.search_domains, "he.he"));

        FOREACH_STRING(domain, "he\\.he", "\\000\\001\\002\\003\\004", "example.org", "a\\\\b", "a\\..b",
                       "12345678901234567890123456789012345678901234567890123456789012\\.") {
                _cleanup_free_ char *search = ASSERT_NOT_NULL(strjoin("he.he ", domain));
                _cleanup_free_ NDiscDNSSL *dnssl = ASSERT_NOT_NULL(malloc0(ALIGN(sizeof(NDiscDNSSL)) + strlen(domain) + 1));
                strcpy(ndisc_dnssl_domain(dnssl), domain);
                ASSERT_OK(set_ensure_put(&link.ndisc_dnssl, /* hash_ops= */ NULL, dnssl));

                UseDomains use;
                FOREACH_ARGUMENT(use, USE_DOMAINS_YES, USE_DOMAINS_ROUTE) {
                        const char *key = use == USE_DOMAINS_YES ? "DOMAINS" : "ROUTE_DOMAINS";

                        network.ndisc_use_domains = use;
                        ASSERT_OK(link_save_and_clean_full(&link, /* also_save_manager= */ true));

                        FOREACH_STRING(path, link.state_file, manager.state_file) {
                                _cleanup_free_ char *value = NULL;

                                ASSERT_OK(parse_env_file(NULL, path, key, &value));
                                ASSERT_STREQ(value, use == USE_DOMAINS_YES ? search : domain);
                        }
                }

                set_clear(link.ndisc_dnssl);
        }

        ordered_set_free(network.search_domains);
        set_free(link.ndisc_dnssl);
        hashmap_free(manager.links_by_index);
        free(link.state_file);
        free(manager.state_file);
}

TEST(ntp_server_normalize) {
        _cleanup_free_ char *server = ASSERT_NOT_NULL(strdup("a..b"));

        ASSERT_ERROR(ntp_server_normalize(&server), EINVAL);
        ASSERT_STREQ(server, "a..b");
}

TEST(server_names_state_file) {
        static const uint8_t ntp[] = {
                0, DHCP6_NTP_SUBOPTION_SRV_FQDN, 0, 5,
                3, 'a', '.', 'b', 0,
        };
        static const uint8_t sip_addr[16] = { 0x20, 0x01, 0x0d, 0xb8, [15] = 1 };
        static const uint8_t sip[] = { 3, 'c', '\\', 'd', 0 };
        _cleanup_(sd_dhcp6_lease_unrefp) sd_dhcp6_lease *lease = NULL;
        _cleanup_(rm_rf_physical_and_freep) char *dir = NULL;

        ASSERT_OK(mkdtemp_malloc(/* template= */ NULL, &dir));
        ASSERT_OK(dhcp6_lease_new(&lease));
        ASSERT_OK(dhcp6_lease_add_ntp(lease, ntp, sizeof(ntp)));
        ASSERT_OK(dhcp6_lease_add_sip_addrs(lease, sip_addr, sizeof(sip_addr)));
        ASSERT_OK(dhcp6_lease_add_sip_domains(lease, sip, sizeof(sip)));

        Manager manager = { .state_file = ASSERT_NOT_NULL(path_join(dir, "state")) };
        Network network = {
                .filename = (char[]) { "test.network" },
                .dhcp6_use_ntp = true,
                .dhcp6_use_sip = true,
        };
        Link link = {
                .manager = &manager,
                .network = &network,
                .ifindex = 1,
                .carrier_state = LINK_CARRIER_STATE_OFF,
                .state_file = ASSERT_NOT_NULL(path_join(dir, "link")),
                .dhcp6_lease = lease,
        };
        ASSERT_OK(hashmap_ensure_put(&manager.links_by_index, /* hash_ops= */ NULL, INT_TO_PTR(link.ifindex), &link));
        ASSERT_OK(config_parse_ntp("network", network.filename, 1, "Network", 1, "NTP", /* ltype= */ 0,
                                   "192.0.2.1 a..b a.b ntp\\\\.server foo\\ bar.", &network.ntp, &network));
        ASSERT_OK(config_parse_dnssec_negative_trust_anchors(
                          "network", network.filename, 1, "Network", 1, "DNSSECNegativeTrustAnchors", /* ltype= */ 0,
                          "nta\\ name.example. a..b nta\\\\032name.example", &network.dnssec_negative_trust_anchors, &network));
        ASSERT_EQ(set_size(network.dnssec_negative_trust_anchors), 1U);
        ASSERT_STREQ(set_first(network.dnssec_negative_trust_anchors), "nta\\032name.example");

        /* The static two-label name a.b and the single label a\.b from DHCPv6 must stay distinct. */
        ASSERT_OK(link_save_and_clean_full(&link, /* also_save_manager= */ true));
        FOREACH_STRING(path, link.state_file, manager.state_file) {
                _cleanup_free_ char *servers = NULL, *domains = NULL;

                ASSERT_OK(parse_env_file(NULL, path, "NTP", &servers, "SIP", &domains));
                ASSERT_STREQ(servers, "192.0.2.1 a.b ntp\\.server foo\\032bar. a\\.b");
                ASSERT_STREQ(domains, "2001:db8::1 c\\\\d");
        }

        _cleanup_free_ char *anchors = NULL;
        ASSERT_OK(parse_env_file(NULL, link.state_file, "DNSSEC_NTA", &anchors));
        ASSERT_STREQ(anchors, "nta\\032name.example");

        /* A runtime NTP override replaces both static and DHCPv6 servers. */
        link.ntp = ASSERT_NOT_NULL(strv_new("\"other\\.server", "2001:db8::1"));
        STRV_FOREACH(server, link.ntp)
                ASSERT_OK(ntp_server_normalize(server));
        ASSERT_OK(dnssec_negative_trust_anchor_add(&link.dnssec_negative_trust_anchors, "'nta name.example"));
        ASSERT_ERROR(dnssec_negative_trust_anchor_add(&link.dnssec_negative_trust_anchors, "a..b"), EINVAL);
        ASSERT_EQ(set_size(link.dnssec_negative_trust_anchors), 1U);
        ASSERT_STREQ(set_first(link.dnssec_negative_trust_anchors), "\\039nta\\032name.example");
        ASSERT_OK(link_save_and_clean_full(&link, /* also_save_manager= */ true));
        FOREACH_STRING(path, link.state_file, manager.state_file) {
                _cleanup_free_ char *servers = NULL, *domains = NULL;

                ASSERT_OK(parse_env_file(NULL, path, "NTP", &servers, "SIP", &domains));
                ASSERT_STREQ(servers, "\\034other\\.server 2001:db8::1");
                ASSERT_STREQ(domains, "2001:db8::1 c\\\\d");
        }

        anchors = mfree(anchors);
        ASSERT_OK(parse_env_file(NULL, link.state_file, "DNSSEC_NTA", &anchors));
        ASSERT_STREQ(anchors, "\\039nta\\032name.example");

        set_free(link.dnssec_negative_trust_anchors);
        strv_free(link.ntp);
        strv_free(network.ntp);
        set_free(network.dnssec_negative_trust_anchors);
        hashmap_free(manager.links_by_index);
        free(link.state_file);
        free(manager.state_file);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
