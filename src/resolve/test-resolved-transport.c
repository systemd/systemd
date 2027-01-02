/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/socket.h>

#include "sd-event.h"

#include "bitfield.h"
#include "dns-packet.h"
#include "errno-util.h"
#include "fd-util.h"
#include "resolved-dns-scope.h"
#include "resolved-dns-server.h"
#include "resolved-dns-stream.h"
#include "resolved-dns-transaction.h"
#include "resolved-dns-transport.h"
#include "resolved-dns-transport-dns.h"
#include "resolved-dns-transport-dot.h"
#include "resolved-link.h"
#include "resolved-manager.h"
#include "socket-netlink.h"
#include "socket-util.h"
#include "string-util.h"
#include "tests.h"

/* All feature levels, in the documented order from worst to best */
static const DnsServerFeatureLevel levels_in_order[] = {
        { .transport = DNS_TRANSPORT_DNS, .edns = DNS_SERVER_EDNS_LEVEL_NONE,  .ipproto = IPPROTO_TCP },
        { .transport = DNS_TRANSPORT_DNS, .edns = DNS_SERVER_EDNS_LEVEL_NONE,  .ipproto = IPPROTO_UDP },
        { .transport = DNS_TRANSPORT_DNS, .edns = DNS_SERVER_EDNS_LEVEL_EDNS0, .ipproto = IPPROTO_UDP },
        { .transport = DNS_TRANSPORT_DOT, .edns = DNS_SERVER_EDNS_LEVEL_EDNS0, .ipproto = IPPROTO_TCP },
        { .transport = DNS_TRANSPORT_DNS, .edns = DNS_SERVER_EDNS_LEVEL_DO,    .ipproto = IPPROTO_UDP },
        { .transport = DNS_TRANSPORT_DOT, .edns = DNS_SERVER_EDNS_LEVEL_DO,    .ipproto = IPPROTO_TCP },
};

static const char* const level_names[] = {
        "TCP",
        "UDP",
        "UDP+EDNS0",
        "TLS+EDNS0",
        "UDP+EDNS0+DO",
        "TLS+EDNS0+DO",
};

assert_cc(ELEMENTSOF(levels_in_order) == ELEMENTSOF(level_names));

TEST(feature_level_compare_order) {
        for (size_t i = 0; i < ELEMENTSOF(levels_in_order); i++)
                for (size_t j = 0; j < ELEMENTSOF(levels_in_order); j++) {
                        ASSERT_EQ(dns_server_feature_level_compare(levels_in_order[i], levels_in_order[j]), CMP(i, j));
                        ASSERT_EQ(dns_server_feature_level_equal(levels_in_order[i], levels_in_order[j]), i == j);
                }
}

TEST(feature_level_to_string) {
        for (size_t i = 0; i < ELEMENTSOF(levels_in_order); i++)
                ASSERT_STREQ(dns_server_feature_level_to_string(levels_in_order[i]), level_names[i]);

        ASSERT_NULL(dns_server_feature_level_to_string(_DNS_SERVER_FEATURE_LEVEL_INVALID));
}

TEST(feature_level_constants) {
        ASSERT_TRUE(dns_server_feature_level_equal(DNS_SERVER_FEATURE_LEVEL_TCP, levels_in_order[0]));
        ASSERT_TRUE(dns_server_feature_level_equal(DNS_SERVER_FEATURE_LEVEL_UDP, levels_in_order[1]));

        /* The best level of the best transport this build supports */
#if ENABLE_DNS_OVER_TLS
        ASSERT_TRUE(dns_server_feature_level_equal(dns_server_feature_level_best(), levels_in_order[5]));
#else
        ASSERT_TRUE(dns_server_feature_level_equal(dns_server_feature_level_best(), levels_in_order[4]));
#endif
}

TEST(feature_level_for_transport) {
        /* Classic DNS does datagrams, at every EDNS level */
        for (DnsServerEdnsLevel e = 0; e < _DNS_SERVER_EDNS_LEVEL_MAX; e++) {
                DnsServerFeatureLevel l = dns_server_feature_level_for_transport(DNS_TRANSPORT_DNS, e);

                ASSERT_EQ((DnsTransportKind) l.transport, DNS_TRANSPORT_DNS);
                ASSERT_EQ((DnsServerEdnsLevel) l.edns, e);
                ASSERT_EQ((int) l.ipproto, IPPROTO_UDP);
        }

#if ENABLE_DNS_OVER_TLS
        /* DNS-over-TLS is stream-only and requires EDNS0, lower EDNS levels are raised to that */
        for (DnsServerEdnsLevel e = 0; e < _DNS_SERVER_EDNS_LEVEL_MAX; e++) {
                DnsServerFeatureLevel l = dns_server_feature_level_for_transport(DNS_TRANSPORT_DOT, e);

                ASSERT_EQ((DnsTransportKind) l.transport, DNS_TRANSPORT_DOT);
                ASSERT_EQ((DnsServerEdnsLevel) l.edns, MAX(e, DNS_SERVER_EDNS_LEVEL_EDNS0));
                ASSERT_EQ((int) l.ipproto, IPPROTO_TCP);
        }
#endif
}

TEST(feature_level_invalid) {
        ASSERT_FALSE(dns_server_feature_level_is_valid(_DNS_SERVER_FEATURE_LEVEL_INVALID));
        ASSERT_TRUE(dns_server_feature_level_equal(_DNS_SERVER_FEATURE_LEVEL_INVALID, _DNS_SERVER_FEATURE_LEVEL_INVALID));

        /* Invalid feature levels sort before all valid ones */
        FOREACH_ELEMENT(l, levels_in_order) {
                ASSERT_TRUE(dns_server_feature_level_is_valid(*l));
                ASSERT_LT(dns_server_feature_level_compare(_DNS_SERVER_FEATURE_LEVEL_INVALID, *l), 0);
                ASSERT_GT(dns_server_feature_level_compare(*l, _DNS_SERVER_FEATURE_LEVEL_INVALID), 0);
        }
}

TEST(encryption_mode_from_dns_over_tls_mode) {
        ASSERT_EQ(dns_encryption_mode_from_dns_over_tls_mode(DNS_OVER_TLS_NO), DNS_ENCRYPTION_NO);
        ASSERT_EQ(dns_encryption_mode_from_dns_over_tls_mode(DNS_OVER_TLS_OPPORTUNISTIC), DNS_ENCRYPTION_OPPORTUNISTIC);
        ASSERT_EQ(dns_encryption_mode_from_dns_over_tls_mode(DNS_OVER_TLS_YES), DNS_ENCRYPTION_REQUIRED);
}

static void test_transport_policy_one(DnsEncryptionMode mode, const DnsTransportKind *expected, size_t n_expected) {
        DnsTransportPolicy p;

        log_debug("/* %s(%s) */", __func__, dns_encryption_mode_to_string(mode));

        dns_transport_policy_init(mode, &p);

        /* The permitted transports, in order of preference, each falling back to the next one */
        ASSERT_EQ(dns_transport_policy_best(p), expected[0]);
        for (size_t i = 0; i < n_expected; i++) {
                ASSERT_TRUE(dns_transport_policy_contains(p, expected[i]));
                ASSERT_EQ(dns_transport_policy_next(p, expected[i]),
                          i + 1 < n_expected ? expected[i + 1] : _DNS_TRANSPORT_KIND_INVALID);
        }

        /* Transports not permitted are neither contained nor fallen back from */
        for (DnsTransportKind k = 0; k < _DNS_TRANSPORT_KIND_MAX; k++) {
                bool permitted = false;

                for (size_t i = 0; i < n_expected; i++)
                        if (expected[i] == k)
                                permitted = true;
                if (permitted)
                        continue;

                ASSERT_FALSE(dns_transport_policy_contains(p, k));
                ASSERT_EQ(dns_transport_policy_next(p, k), _DNS_TRANSPORT_KIND_INVALID);
        }

        ASSERT_FALSE(dns_transport_policy_contains(p, _DNS_TRANSPORT_KIND_INVALID));
        ASSERT_EQ(dns_transport_policy_next(p, _DNS_TRANSPORT_KIND_INVALID), _DNS_TRANSPORT_KIND_INVALID);
}

TEST(transport_policy) {
        /* A policy permitting nothing has no transport to use or fall back to */
        ASSERT_EQ(dns_transport_policy_best(0), _DNS_TRANSPORT_KIND_INVALID);
        ASSERT_EQ(dns_transport_policy_next(0, DNS_TRANSPORT_DOT), _DNS_TRANSPORT_KIND_INVALID);

        test_transport_policy_one(DNS_ENCRYPTION_NO,
                                  (const DnsTransportKind[]) { DNS_TRANSPORT_DNS }, 1);
        test_transport_policy_one(DNS_ENCRYPTION_OPPORTUNISTIC,
                                  (const DnsTransportKind[]) { DNS_TRANSPORT_DOT, DNS_TRANSPORT_DNS }, 2);
        test_transport_policy_one(DNS_ENCRYPTION_REQUIRED,
                                  (const DnsTransportKind[]) { DNS_TRANSPORT_DOT }, 1);
}

TEST(transport_scheme) {
        for (DnsTransportKind k = 0; k < _DNS_TRANSPORT_KIND_MAX; k++) {
                const DnsTransportVTable *vt = dns_transport_vtable[k];
                _cleanup_(in_addr_full_freep) struct in_addr_full *a = NULL;
                _cleanup_free_ char *u = NULL, *p = NULL;
                DnsTransportPolicy policy;
                uint16_t downgrade_port;

                if (!vt)
                        continue;

                log_debug("/* %s(%s) */", __func__, vt->scheme);

                /* Every transport this build supports has its own scheme, mapping back to it */
                ASSERT_STREQ(dns_transport_kind_to_string(k), vt->scheme);
                ASSERT_EQ(dns_transport_kind_from_scheme(vt->scheme), k);
                for (DnsTransportKind j = 0; j < k; j++)
                        if (dns_transport_vtable[j])
                                ASSERT_FALSE(streq(dns_transport_vtable[j]->scheme, vt->scheme));

                /* Only encrypted transports downgrade, to an unencrypted transport, which is always built */
                if (vt->downgrade >= 0) {
                        ASSERT_TRUE(vt->encrypted);
                        ASSERT_FALSE(ASSERT_PTR(dns_transport_vtable[vt->downgrade])->encrypted);
                }

                /* A path is accepted exactly where the transport takes one, and the downgrade parameter
                 * exactly where it has a transport to downgrade to */
                p = ASSERT_PTR(strjoin(vt->scheme, "://192.0.2.1/dns-query"));
                if (vt->path) {
                        ASSERT_OK(dns_server_parse_string(p, &a, &policy, &downgrade_port));
                        a = in_addr_full_free(a);
                } else
                        ASSERT_ERROR(dns_server_parse_string(p, &a, &policy, &downgrade_port), EINVAL);

                u = ASSERT_PTR(strjoin(vt->scheme, "://192.0.2.1#downgrade"));
                if (vt->downgrade >= 0)
                        ASSERT_OK(dns_server_parse_string(u, &a, &policy, &downgrade_port));
                else
                        ASSERT_ERROR(dns_server_parse_string(u, &a, &policy, &downgrade_port), EINVAL);
        }

        ASSERT_STREQ(dns_transport_kind_to_string(DNS_TRANSPORT_DNS), "dns");
        ASSERT_NULL(dns_transport_kind_to_string(_DNS_TRANSPORT_KIND_INVALID));
        ASSERT_EQ(dns_transport_kind_from_scheme("dot"), _DNS_TRANSPORT_KIND_INVALID);
        ASSERT_EQ(dns_transport_kind_from_scheme(/* scheme= */ NULL), _DNS_TRANSPORT_KIND_INVALID);
#if ENABLE_DNS_OVER_TLS
        ASSERT_STREQ(dns_transport_kind_to_string(DNS_TRANSPORT_DOT), "dnss");
#else
        /* Transports this build doesn't support have no scheme */
        ASSERT_NULL(dns_transport_kind_to_string(DNS_TRANSPORT_DOT));
        ASSERT_EQ(dns_transport_kind_from_scheme("dnss"), _DNS_TRANSPORT_KIND_INVALID);
#endif
}

TEST(encryption_mode_from_transport_policy) {
        /* The inverse of dns_transport_policy_init() */
        for (DnsEncryptionMode mode = 0; mode < _DNS_ENCRYPTION_MODE_MAX; mode++) {
                DnsTransportPolicy p;

                dns_transport_policy_init(mode, &p);
#if ENABLE_DNS_OVER_TLS
                ASSERT_EQ(dns_encryption_mode_from_transport_policy(p), mode);
#else
                /* Without an encrypted transport in the build, nothing is ever encrypted */
                ASSERT_EQ(dns_encryption_mode_from_transport_policy(p), DNS_ENCRYPTION_NO);
#endif
        }
}

typedef struct ParseStringResult {
        uint16_t port;
        DnsTransportPolicy policy;
        uint16_t downgrade_port;
} ParseStringResult;

static void test_dns_server_parse_string_one(const char *str, ParseStringResult expected) {
        _cleanup_(in_addr_full_freep) struct in_addr_full *a = NULL;
        DnsTransportPolicy policy;
        uint16_t downgrade_port;

        log_debug("/* %s(%s) */", __func__, str);

        ASSERT_OK(dns_server_parse_string(str, &a, &policy, &downgrade_port));
        ASSERT_EQ(a->port, expected.port);
        ASSERT_EQ(policy, expected.policy);
        ASSERT_EQ(downgrade_port, expected.downgrade_port);
}

static void test_dns_server_parse_string_refused(const char *str) {
        _cleanup_(in_addr_full_freep) struct in_addr_full *a = NULL;
        DnsTransportPolicy policy;
        uint16_t downgrade_port;

        log_debug("/* %s(%s) */", __func__, str);

        ASSERT_ERROR(dns_server_parse_string(str, &a, &policy, &downgrade_port), EINVAL);
}

TEST(dns_server_parse_string) {
        const DnsTransportPolicy dns = INDEX_TO_MASK(DnsTransportPolicy, DNS_TRANSPORT_DNS);

        /* Without a scheme DNSOverTLS= decides, and the default port of either transport means none */
        test_dns_server_parse_string_one("192.0.2.1", (ParseStringResult) {});
        test_dns_server_parse_string_one("192.0.2.1:53", (ParseStringResult) {});
        test_dns_server_parse_string_one("192.0.2.1:853", (ParseStringResult) {});
        test_dns_server_parse_string_one("192.0.2.1:5353#example.com", (ParseStringResult) { .port = 5353 });

        /* With a scheme only the default port of the selected transport means none */
        test_dns_server_parse_string_one("dns://192.0.2.1", (ParseStringResult) { .policy = dns });
        test_dns_server_parse_string_one("dns://192.0.2.1:53", (ParseStringResult) { .policy = dns });
        test_dns_server_parse_string_one("dns://192.0.2.1:853", (ParseStringResult) { .port = 853, .policy = dns });
        test_dns_server_parse_string_one("DNS://[2001:db8::1]:5353", (ParseStringResult) { .port = 5353, .policy = dns });

        /* Classic DNS has nothing to downgrade to, other schemes and parts are refused */
        test_dns_server_parse_string_refused("dns://192.0.2.1#downgrade");
        test_dns_server_parse_string_refused("dnz://192.0.2.1");
        test_dns_server_parse_string_refused("dns://192.0.2.1/dns-query");
        test_dns_server_parse_string_refused("dns://192.0.2.1?dns=x");
        test_dns_server_parse_string_refused("dns://192.0.2.1#port=53");

#if ENABLE_DNS_OVER_TLS
        const DnsTransportPolicy dot = INDEX_TO_MASK(DnsTransportPolicy, DNS_TRANSPORT_DOT);

        test_dns_server_parse_string_one("dnss://192.0.2.1", (ParseStringResult) { .policy = dot });
        test_dns_server_parse_string_one("dnss://192.0.2.1:853", (ParseStringResult) { .policy = dot });
        test_dns_server_parse_string_one("dnss://192.0.2.1:53", (ParseStringResult) { .port = 53, .policy = dot });
        test_dns_server_parse_string_one("dnss://192.0.2.1#name=example.com", (ParseStringResult) { .policy = dot });

        /* The downgrade parameter permits classic DNS too, on its default port unless given */
        test_dns_server_parse_string_one("dnss://192.0.2.1#downgrade", (ParseStringResult) { .policy = dot | dns });
        test_dns_server_parse_string_one("dnss://192.0.2.1#downgrade=", (ParseStringResult) { .policy = dot | dns });
        test_dns_server_parse_string_one("dnss://192.0.2.1#downgrade=53", (ParseStringResult) { .policy = dot | dns });
        test_dns_server_parse_string_one("dnss://192.0.2.1:8853#downgrade=5353",
                                         (ParseStringResult) { .port = 8853, .policy = dot | dns, .downgrade_port = 5353 });
        test_dns_server_parse_string_refused("dnss://192.0.2.1#downgrade=0");
        test_dns_server_parse_string_refused("dnss://192.0.2.1#downgrade=dns");
#else
        /* Schemes of transports this build doesn't support are refused like unknown ones */
        test_dns_server_parse_string_refused("dnss://192.0.2.1");
#endif
}

/* Indexes into levels_in_order[] */
enum {
        LEVEL_TCP,
        LEVEL_UDP,
        LEVEL_UDP_EDNS0,
        LEVEL_TLS_EDNS0,
        LEVEL_UDP_DO,
        LEVEL_TLS_DO,
        LEVEL_NONE = -1,        /* Nothing left to reduce to */
};

static void test_feature_level_reduce_one(DnsServer *s, int from, int expected) {
        DnsServerFeatureLevel l;

        log_debug("/* %s(%s → %s) */", __func__,
                  level_names[from], expected >= 0 ? level_names[expected] : "none");

        if (expected < 0) {
                ASSERT_FALSE(dns_server_feature_level_reduce(s, levels_in_order[from], &l));
                return;
        }

        ASSERT_TRUE(dns_server_feature_level_reduce(s, levels_in_order[from], &l));
        ASSERT_STREQ(dns_server_feature_level_to_string(l), level_names[expected]);
        ASSERT_TRUE(dns_server_feature_level_equal(l, levels_in_order[expected]));
}

TEST(feature_level_reduce) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        union in_addr_union address = { .in.s_addr = htobe32(0xc0000201) };
        Manager manager = {};
        DnsServer *s = NULL;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        ASSERT_OK(dns_server_new(&manager, &s, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 AF_INET, &address, /* port= */ 0, /* ifindex= */ 0, /* server_name= */ NULL,
                                 /* transport_policy= */ 0, /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));

        /* Classic DNS: first the EDNS level is lowered, down to plain UDP */
        manager.dns_over_tls_mode = DNS_OVER_TLS_NO;
        test_feature_level_reduce_one(s, LEVEL_UDP_DO, LEVEL_UDP_EDNS0);
        test_feature_level_reduce_one(s, LEVEL_UDP_EDNS0, LEVEL_UDP);
        test_feature_level_reduce_one(s, LEVEL_UDP, LEVEL_NONE);
        test_feature_level_reduce_one(s, LEVEL_TCP, LEVEL_NONE);

#if ENABLE_DNS_OVER_TLS
        /* Opportunistic DNS-over-TLS: TLS requires EDNS0, below that we fall back to classic DNS */
        manager.dns_over_tls_mode = DNS_OVER_TLS_OPPORTUNISTIC;
        test_feature_level_reduce_one(s, LEVEL_TLS_DO, LEVEL_TLS_EDNS0);
        test_feature_level_reduce_one(s, LEVEL_TLS_EDNS0, LEVEL_UDP_EDNS0);
        test_feature_level_reduce_one(s, LEVEL_UDP_DO, LEVEL_UDP_EDNS0);
        test_feature_level_reduce_one(s, LEVEL_UDP_EDNS0, LEVEL_UDP);
        test_feature_level_reduce_one(s, LEVEL_UDP, LEVEL_NONE);

        /* Strict DNS-over-TLS: never fall back to classic DNS */
        manager.dns_over_tls_mode = DNS_OVER_TLS_YES;
        test_feature_level_reduce_one(s, LEVEL_TLS_DO, LEVEL_TLS_EDNS0);
        test_feature_level_reduce_one(s, LEVEL_TLS_EDNS0, LEVEL_NONE);

        /* Only the fallback to another transport consults the policy. A level of a transport the policy
         * doesn't permit anymore, from a transaction started before it changed, is reduced within its
         * transport. dns_server_possible_feature_level_clamped() then drops the resulting clamp, see
         * test_possible_feature_level_clamped(). */
        test_feature_level_reduce_one(s, LEVEL_UDP_DO, LEVEL_UDP_EDNS0);
        ASSERT_FALSE(dns_server_feature_level_permitted(s, levels_in_order[LEVEL_UDP_EDNS0]));
#endif

        dns_server_unlink(s);
}

TEST(feature_level_permitted) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        union in_addr_union address = { .in.s_addr = htobe32(0xc0000201) };
        Manager manager = {};
        DnsServer *s = NULL;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        ASSERT_OK(dns_server_new(&manager, &s, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 AF_INET, &address, /* port= */ 0, /* ifindex= */ 0, /* server_name= */ NULL,
                                 /* transport_policy= */ 0, /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));

        FOREACH_ELEMENT(l, levels_in_order) {
                manager.dns_over_tls_mode = DNS_OVER_TLS_NO;
                ASSERT_EQ(dns_server_feature_level_permitted(s, *l), l->transport == DNS_TRANSPORT_DNS);
#if ENABLE_DNS_OVER_TLS
                manager.dns_over_tls_mode = DNS_OVER_TLS_OPPORTUNISTIC;
                ASSERT_TRUE(dns_server_feature_level_permitted(s, *l));
                manager.dns_over_tls_mode = DNS_OVER_TLS_YES;
                ASSERT_EQ(dns_server_feature_level_permitted(s, *l), l->transport == DNS_TRANSPORT_DOT);
#endif
        }

        dns_server_unlink(s);
}

static void possible_feature_level_setup(Manager *m, DnsServer *s, DnsOverTlsMode dns_over_tls, DnssecMode dnssec) {
        m->dns_over_tls_mode = dns_over_tls;
        m->dnssec_mode = dnssec;
        dns_server_reset_features(s);
}

static void assert_possible_feature_level(DnsServer *s, const char *expected) {
        ASSERT_STREQ(dns_server_feature_level_to_string(dns_server_possible_feature_level(s)), expected);
}

static void lose_packets(DnsServer *s, int protocol, unsigned n) {
        for (unsigned i = 0; i < n; i++)
                dns_server_packet_lost(s, protocol, dns_server_possible_feature_level(s));
}

TEST(possible_feature_level) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        union in_addr_union address = { .in.s_addr = htobe32(0xc0000201) };
        Manager manager = {};
        DnsServer *s = NULL;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        ASSERT_OK(dns_server_new(&manager, &s, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 AF_INET, &address, /* port= */ 0, /* ifindex= */ 0, /* server_name= */ NULL,
                                 /* transport_policy= */ 0, /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));

        /* Classic DNS: lost UDP packets first lower the EDNS level, then switch to TCP. Lost TCP
         * connections there switch back to UDP. */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_NO, DNSSEC_NO);
        assert_possible_feature_level(s, "UDP+EDNS0");
        lose_packets(s, IPPROTO_UDP, DNS_SERVER_FEATURE_RETRY_ATTEMPTS - 1);
        assert_possible_feature_level(s, "UDP+EDNS0");
        lose_packets(s, IPPROTO_UDP, 1);
        assert_possible_feature_level(s, "UDP");
        lose_packets(s, IPPROTO_UDP, DNS_SERVER_FEATURE_RETRY_ATTEMPTS);
        assert_possible_feature_level(s, "TCP");
        lose_packets(s, IPPROTO_TCP, DNS_SERVER_FEATURE_RETRY_ATTEMPTS);
        assert_possible_feature_level(s, "UDP");

        /* Classic DNS: invalid replies lower the EDNS level, down to plain UDP */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_NO, DNSSEC_ALLOW_DOWNGRADE);
        assert_possible_feature_level(s, "UDP+EDNS0+DO");
        dns_server_packet_invalid(s, dns_server_possible_feature_level(s));
        assert_possible_feature_level(s, "UDP+EDNS0");
        dns_server_packet_invalid(s, dns_server_possible_feature_level(s));
        assert_possible_feature_level(s, "UDP");
        dns_server_packet_invalid(s, dns_server_possible_feature_level(s));
        assert_possible_feature_level(s, "UDP");

        /* Classic DNS: a missing OPT RR turns EDNS0 off */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_NO, DNSSEC_NO);
        dns_server_packet_bad_opt(s, dns_server_possible_feature_level(s));
        assert_possible_feature_level(s, "UDP");

        /* Classic DNS: if replies got truncated and TCP doesn't work either, the EDNS level is lowered, in
         * the hope that the reply then fits into a datagram */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_NO, DNSSEC_ALLOW_DOWNGRADE);
        assert_possible_feature_level(s, "UDP+EDNS0+DO");
        dns_server_packet_truncated(s, dns_server_possible_feature_level(s));
        lose_packets(s, IPPROTO_TCP, DNS_SERVER_FEATURE_RETRY_ATTEMPTS - 1);
        assert_possible_feature_level(s, "UDP+EDNS0+DO");
        lose_packets(s, IPPROTO_TCP, 1);
        assert_possible_feature_level(s, "UDP+EDNS0");

        /* ... but strict DNSSEC mode requires the DO bit */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_NO, DNSSEC_YES);
        dns_server_packet_truncated(s, dns_server_possible_feature_level(s));
        lose_packets(s, IPPROTO_TCP, DNS_SERVER_FEATURE_RETRY_ATTEMPTS);
        assert_possible_feature_level(s, "UDP+EDNS0+DO");

        /* Classic DNS: a server that doesn't copy the DO bit, or doesn't send RRSIGs, isn't asked for DNSSEC
         * data anymore */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_NO, DNSSEC_ALLOW_DOWNGRADE);
        dns_server_packet_do_off(s, dns_server_possible_feature_level(s));
        assert_possible_feature_level(s, "UDP+EDNS0");

        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_NO, DNSSEC_ALLOW_DOWNGRADE);
        dns_server_packet_rrsig_missing(s, dns_server_possible_feature_level(s));
        assert_possible_feature_level(s, "UDP+EDNS0");

        /* ... unless DNSSEC is strict */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_NO, DNSSEC_YES);
        dns_server_packet_do_off(s, dns_server_possible_feature_level(s));
        assert_possible_feature_level(s, "UDP+EDNS0+DO");

        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_NO, DNSSEC_YES);
        dns_server_packet_rrsig_missing(s, dns_server_possible_feature_level(s));
        assert_possible_feature_level(s, "UDP+EDNS0+DO");

#if ENABLE_DNS_OVER_TLS
        /* DNS-over-TLS requires EDNS0, invalid replies don't lower the EDNS level below that */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_OPPORTUNISTIC, DNSSEC_ALLOW_DOWNGRADE);
        assert_possible_feature_level(s, "TLS+EDNS0+DO");
        dns_server_packet_invalid(s, dns_server_possible_feature_level(s));
        assert_possible_feature_level(s, "TLS+EDNS0");
        dns_server_packet_invalid(s, dns_server_possible_feature_level(s));
        assert_possible_feature_level(s, "TLS+EDNS0");

        /* Over DNS-over-TLS too, a dropped DO bit or missing RRSIGs turn DNSSEC off, keeping the transport */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_OPPORTUNISTIC, DNSSEC_ALLOW_DOWNGRADE);
        dns_server_packet_do_off(s, dns_server_possible_feature_level(s));
        assert_possible_feature_level(s, "TLS+EDNS0");

        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_OPPORTUNISTIC, DNSSEC_ALLOW_DOWNGRADE);
        dns_server_packet_rrsig_missing(s, dns_server_possible_feature_level(s));
        assert_possible_feature_level(s, "TLS+EDNS0");

        /* Opportunistic: a failed TLS connection falls back to the next transport, keeping the EDNS level */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_OPPORTUNISTIC, DNSSEC_NO);
        assert_possible_feature_level(s, "TLS+EDNS0");
        lose_packets(s, IPPROTO_TCP, 1);
        assert_possible_feature_level(s, "UDP+EDNS0");

        /* Strict: there is no transport to fall back to */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_YES, DNSSEC_NO);
        assert_possible_feature_level(s, "TLS+EDNS0");
        lose_packets(s, IPPROTO_TCP, DNS_SERVER_FEATURE_RETRY_ATTEMPTS);
        assert_possible_feature_level(s, "TLS+EDNS0");

        /* A missing OPT RR only turns EDNS0 off if the policy permits classic DNS */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_OPPORTUNISTIC, DNSSEC_NO);
        dns_server_packet_bad_opt(s, dns_server_possible_feature_level(s));
        assert_possible_feature_level(s, "UDP");

        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_YES, DNSSEC_NO);
        dns_server_packet_bad_opt(s, dns_server_possible_feature_level(s));
        assert_possible_feature_level(s, "TLS+EDNS0");

        /* If the policy changes without the features being reset, a transport it no longer permits is
         * dropped right away */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_OPPORTUNISTIC, DNSSEC_NO);
        assert_possible_feature_level(s, "TLS+EDNS0");
        manager.dns_over_tls_mode = DNS_OVER_TLS_NO;
        assert_possible_feature_level(s, "UDP+EDNS0");
#endif

        dns_server_unlink(s);
}

TEST(possible_feature_level_clamped) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        union in_addr_union address = { .in.s_addr = htobe32(0xc0000201) };
        Manager manager = {};
        DnsServerFeatureLevel clamp;
        DnsServer *s = NULL;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        ASSERT_OK(dns_server_new(&manager, &s, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 AF_INET, &address, /* port= */ 0, /* ifindex= */ 0, /* server_name= */ NULL,
                                 /* transport_policy= */ 0, /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));

        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_NO, DNSSEC_NO);

        /* Without a clamp, the possible feature level is used */
        clamp = _DNS_SERVER_FEATURE_LEVEL_INVALID;
        ASSERT_STREQ(dns_server_feature_level_to_string(dns_server_possible_feature_level_clamped(s, &clamp)), "UDP+EDNS0");

        /* A clamp lowers the feature level, but never raises it */
        clamp = levels_in_order[LEVEL_UDP];
        ASSERT_STREQ(dns_server_feature_level_to_string(dns_server_possible_feature_level_clamped(s, &clamp)), "UDP");
        ASSERT_TRUE(dns_server_feature_level_equal(clamp, levels_in_order[LEVEL_UDP]));

        clamp = levels_in_order[LEVEL_UDP_DO];
        ASSERT_STREQ(dns_server_feature_level_to_string(dns_server_possible_feature_level_clamped(s, &clamp)), "UDP+EDNS0");
        ASSERT_TRUE(dns_server_feature_level_equal(clamp, levels_in_order[LEVEL_UDP_DO]));

#if ENABLE_DNS_OVER_TLS
        /* A clamp determined before the policy stopped permitting its transport is dropped, rather than
         * sending queries over classic DNS although DNS-over-TLS is required now */
        clamp = levels_in_order[LEVEL_UDP];
        manager.dns_over_tls_mode = DNS_OVER_TLS_YES;
        ASSERT_STREQ(dns_server_feature_level_to_string(dns_server_possible_feature_level_clamped(s, &clamp)), "TLS+EDNS0");
        ASSERT_FALSE(dns_server_feature_level_is_valid(clamp));
#endif

        dns_server_unlink(s);
}

TEST(dnssec_supported) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        union in_addr_union address = { .in.s_addr = htobe32(0xc0000201) };
        Manager manager = {};
        DnsServer *s = NULL;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        ASSERT_OK(dns_server_new(&manager, &s, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 AF_INET, &address, /* port= */ 0, /* ifindex= */ 0, /* server_name= */ NULL,
                                 /* transport_policy= */ 0, /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));

        /* DNSSEC servers need working TCP (RFC 5966): classic DNS rules DNSSEC out after too many failed TCP
         * connections */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_NO, DNSSEC_ALLOW_DOWNGRADE);
        ASSERT_TRUE(dns_server_dnssec_supported(s));
        lose_packets(s, IPPROTO_TCP, DNS_SERVER_FEATURE_RETRY_ATTEMPTS - 1);
        ASSERT_TRUE(dns_server_dnssec_supported(s));
        lose_packets(s, IPPROTO_TCP, 1);
        ASSERT_FALSE(dns_server_dnssec_supported(s));

        /* In strict DNSSEC mode DNSSEC is always assumed to be supported */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_NO, DNSSEC_YES);
        lose_packets(s, IPPROTO_TCP, DNS_SERVER_FEATURE_RETRY_ATTEMPTS);
        ASSERT_TRUE(dns_server_dnssec_supported(s));

#if ENABLE_DNS_OVER_TLS
        /* Only the transport in use is asked: TCP failures classic DNS counted before we moved on to
         * DNS-over-TLS don't rule DNSSEC out */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_OPPORTUNISTIC, DNSSEC_ALLOW_DOWNGRADE);
        assert_possible_feature_level(s, "TLS+EDNS0+DO");
        ASSERT_PTR(DNS_TRANSPORT_TO_DNS(s->transports[DNS_TRANSPORT_DNS]))->n_failed_tcp =
                DNS_SERVER_FEATURE_RETRY_ATTEMPTS;
        ASSERT_TRUE(dns_server_dnssec_supported(s));
#endif

        dns_server_unlink(s);
}

TEST(packet_rcode_downgrade) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        union in_addr_union address = { .in.s_addr = htobe32(0xc0000201) };
        Manager manager = {};
        DnsServer *s = NULL;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        ASSERT_OK(dns_server_new(&manager, &s, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 AF_INET, &address, /* port= */ 0, /* ifindex= */ 0, /* server_name= */ NULL,
                                 /* transport_policy= */ 0, /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));
        DnsTransportDns *d = ASSERT_PTR(DNS_TRANSPORT_TO_DNS(s->transports[DNS_TRANSPORT_DNS]));

        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_NO, DNSSEC_ALLOW_DOWNGRADE);
        assert_possible_feature_level(s, "UDP+EDNS0+DO");
        s->verified_feature_level = levels_in_order[LEVEL_UDP_DO];
        lose_packets(s, IPPROTO_UDP, DNS_SERVER_FEATURE_RETRY_ATTEMPTS - 1);
        ASSERT_EQ(d->n_failed_udp, DNS_SERVER_FEATURE_RETRY_ATTEMPTS - 1);

        /* A lower feature level that made an rcode error go away lowers both the possible and the verified
         * feature level right away, and restarts counting failures */
        dns_server_packet_rcode_downgrade(s, levels_in_order[LEVEL_UDP_EDNS0]);
        ASSERT_STREQ(dns_server_feature_level_to_string(s->possible_feature_level), "UDP+EDNS0");
        ASSERT_STREQ(dns_server_feature_level_to_string(s->verified_feature_level), "UDP+EDNS0");
        ASSERT_EQ(d->n_failed_udp, 0U);

        /* It never raises them though */
        lose_packets(s, IPPROTO_UDP, 1);
        dns_server_packet_rcode_downgrade(s, levels_in_order[LEVEL_UDP_DO]);
        ASSERT_STREQ(dns_server_feature_level_to_string(s->possible_feature_level), "UDP+EDNS0");
        ASSERT_STREQ(dns_server_feature_level_to_string(s->verified_feature_level), "UDP+EDNS0");
        ASSERT_EQ(d->n_failed_udp, 1U);

        s->verified_feature_level = levels_in_order[LEVEL_UDP];
        dns_server_packet_rcode_downgrade(s, levels_in_order[LEVEL_UDP_EDNS0]);
        ASSERT_STREQ(dns_server_feature_level_to_string(s->verified_feature_level), "UDP");

        dns_server_unlink(s);
}

static DnsPacket* adjusted_query(DnsServer *s, DnsServerFeatureLevel level) {
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        DnsPacket *copy = NULL;

        ASSERT_OK(dns_packet_new_query(&p, DNS_PROTOCOL_DNS, /* min_alloc_dsize= */ 0, /* dnssec_checking_disabled= */ false));
        ASSERT_OK(dns_server_adjust_opt(s, p, level));

        /* Return a parsed copy of the query, to inspect the OPT RR */
        ASSERT_OK(dns_packet_dup(&copy, p));
        ASSERT_OK(dns_packet_extract(copy));

        return copy;
}

static uint16_t announced_udp_size(DnsServer *s) {
        _cleanup_(dns_packet_unrefp) DnsPacket *p = adjusted_query(s, dns_server_possible_feature_level(s));

        ASSERT_NOT_NULL(p->opt);
        return dns_packet_payload_size_max(p);
}

TEST(adjust_opt) {
        union in_addr_union address = { .in.s_addr = htobe32(0xc0000201) };
        Manager manager = {};
        DnsServer *s = NULL;

        ASSERT_OK(dns_server_new(&manager, &s, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 AF_INET, &address, /* port= */ 0, /* ifindex= */ 0, /* server_name= */ NULL,
                                 /* transport_policy= */ 0, /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));

        /* Below EDNS0 no OPT RR is added, from EDNS0 on it is, with the DO bit only set at DNSSEC levels */
        FOREACH_ELEMENT(l, levels_in_order) {
                _cleanup_(dns_packet_unrefp) DnsPacket *p = adjusted_query(s, *l);

                log_debug("/* %s(%s) */", __func__, dns_server_feature_level_to_string(*l));

                if (!DNS_SERVER_FEATURE_LEVEL_IS_EDNS0(*l)) {
                        ASSERT_NULL(p->opt);
                        continue;
                }

                ASSERT_NOT_NULL(p->opt);
                ASSERT_EQ(dns_packet_do(p), DNS_SERVER_FEATURE_LEVEL_IS_DNSSEC(*l));
        }

        dns_server_unlink(s);
}

TEST(udp_fragment_size) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        union in_addr_union address = { .in.s_addr = htobe32(0xc0000201) };
        Manager manager = {};
        DnsServer *s = NULL;
        Link *link = NULL;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        /* Attach the server to a link, so that the MTU towards it is known */
        ASSERT_OK(link_new(&manager, &link, 1));
        link->mtu = 1500;
        ASSERT_OK(dns_server_new(&manager, &s, DNS_SERVER_LINK, link, /* delegate= */ NULL,
                                 AF_INET, &address, /* port= */ 0, /* ifindex= */ 0, /* server_name= */ NULL,
                                 /* transport_policy= */ 0, /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_NO, DNSSEC_NO);

        /* Without fragments, the MTU minus the IPv4 and UDP headers is announced, but never less than the
         * classic DNS limit */
        ASSERT_EQ(announced_udp_size(s), 1500U - UDP4_PACKET_HEADER_SIZE);

        link->mtu = 300;
        ASSERT_EQ(announced_udp_size(s), (size_t) DNS_PACKET_UNICAST_SIZE_MAX);
        link->mtu = 1500;

        /* Once the server's replies got fragmented, the announced size is capped at the largest fragment */
        dns_server_packet_udp_fragmented(s, 1200);
        ASSERT_EQ(announced_udp_size(s), 1200U);

        dns_server_packet_udp_fragmented(s, 1400);
        ASSERT_EQ(announced_udp_size(s), 1400U);

        /* Neither the MTU nor the fragments raise it above 4K */
        link->mtu = 9000;
        dns_server_packet_udp_fragmented(s, 8000);
        ASSERT_EQ(announced_udp_size(s), 4096U);

        dns_server_unlink(s);
        link = link_free(link);
        manager.links = hashmap_free(manager.links);
}

static void assert_verified_feature_level(DnsServer *s, const char *expected) {
        ASSERT_STREQ(dns_server_feature_level_to_string(s->verified_feature_level), expected);
}

TEST(packet_received) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        union in_addr_union address = { .in.s_addr = htobe32(0xc0000201) };
        Manager manager = {};
        DnsServer *s = NULL;
        DnsTransportDns *d;

        /* Verifying a feature level records when that happened, which takes the time from the event loop. The
         * loop never has to run for that though. */
        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        ASSERT_OK(dns_server_new(&manager, &s, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 AF_INET, &address, /* port= */ 0, /* ifindex= */ 0, /* server_name= */ NULL,
                                 /* transport_policy= */ 0, /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));
        d = ASSERT_PTR(DNS_TRANSPORT_TO_DNS(s->transports[DNS_TRANSPORT_DNS]));

        /* A UDP reply verifies the level it was received at, resets the UDP failure counter, and records the
         * size of the datagram */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_NO, DNSSEC_NO);
        lose_packets(s, IPPROTO_UDP, DNS_SERVER_FEATURE_RETRY_ATTEMPTS - 1);
        ASSERT_EQ(d->n_failed_udp, DNS_SERVER_FEATURE_RETRY_ATTEMPTS - 1);
        dns_server_packet_received(s, IPPROTO_UDP, dns_server_possible_feature_level(s), 1000);
        ASSERT_EQ(d->n_failed_udp, 0U);
        ASSERT_EQ(d->received_udp_fragment_max, 1000U);
        assert_verified_feature_level(s, "UDP+EDNS0");

        /* Once verified, lost packets don't degrade the level anymore */
        lose_packets(s, IPPROTO_UDP, DNS_SERVER_FEATURE_RETRY_ATTEMPTS);
        assert_possible_feature_level(s, "UDP+EDNS0");

        /* A TCP reply resets the TCP failure counter, but only verifies the TCP level, and isn't a datagram */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_NO, DNSSEC_NO);
        lose_packets(s, IPPROTO_TCP, DNS_SERVER_FEATURE_RETRY_ATTEMPTS - 1);
        ASSERT_EQ(d->n_failed_tcp, DNS_SERVER_FEATURE_RETRY_ATTEMPTS - 1);
        dns_server_packet_received(s, IPPROTO_TCP, dns_server_possible_feature_level(s), 1000);
        ASSERT_EQ(d->n_failed_tcp, 0U);
        ASSERT_EQ(d->received_udp_fragment_max, (size_t) DNS_PACKET_UNICAST_SIZE_MAX);
        assert_verified_feature_level(s, "TCP");

        /* A late reply to a query sent at another feature level than the possible one says nothing about
         * the latter, hence doesn't reset the failure counters */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_NO, DNSSEC_NO);
        lose_packets(s, IPPROTO_UDP, DNS_SERVER_FEATURE_RETRY_ATTEMPTS - 1);
        dns_server_packet_received(s, IPPROTO_UDP, levels_in_order[LEVEL_UDP], /* fragsize= */ 0);
        ASSERT_EQ(d->n_failed_udp, DNS_SERVER_FEATURE_RETRY_ATTEMPTS - 1);
        lose_packets(s, IPPROTO_TCP, DNS_SERVER_FEATURE_RETRY_ATTEMPTS - 1);
        dns_server_packet_received(s, IPPROTO_TCP, levels_in_order[LEVEL_TCP], /* fragsize= */ 0);
        ASSERT_EQ(d->n_failed_tcp, DNS_SERVER_FEATURE_RETRY_ATTEMPTS - 1);

        /* Without RRSIGs, a reply sent with the DO bit only verifies EDNS0 */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_NO, DNSSEC_ALLOW_DOWNGRADE);
        dns_server_packet_rrsig_missing(s, levels_in_order[LEVEL_UDP_DO]);
        dns_server_packet_received(s, IPPROTO_UDP, levels_in_order[LEVEL_UDP_DO], /* fragsize= */ 0);
        assert_verified_feature_level(s, "UDP+EDNS0");

        /* Once the OPT RR got lost, a reply sent with EDNS0 only verifies plain UDP */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_NO, DNSSEC_NO);
        dns_server_packet_bad_opt(s, levels_in_order[LEVEL_UDP_EDNS0]);
        dns_server_packet_received(s, IPPROTO_UDP, levels_in_order[LEVEL_UDP_EDNS0], /* fragsize= */ 0);
        assert_verified_feature_level(s, "UDP");

#if ENABLE_DNS_OVER_TLS
        /* DNS-over-TLS replies arrive via TCP, but verify the TLS level itself */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_OPPORTUNISTIC, DNSSEC_NO);
        dns_server_packet_received(s, IPPROTO_TCP, dns_server_possible_feature_level(s), /* fragsize= */ 0);
        assert_verified_feature_level(s, "TLS+EDNS0");

        /* Once verified, a failed TLS connection doesn't make us fall back to classic DNS */
        lose_packets(s, IPPROTO_TCP, 1);
        assert_possible_feature_level(s, "TLS+EDNS0");

        /* ... unless the policy no longer permits DNS-over-TLS, in which case the verified level is ignored */
        manager.dns_over_tls_mode = DNS_OVER_TLS_NO;
        assert_possible_feature_level(s, "UDP+EDNS0");
        assert_possible_feature_level(s, "UDP+EDNS0"); /* ... and doesn't take over again later */

        /* It is forgotten even, as it ranks above what classic DNS gets verified at. Otherwise those replies
         * wouldn't count as verifications, which restart the grace period. */
        ASSERT_FALSE(dns_server_feature_level_is_valid(s->verified_feature_level));
        s->verified_usec = 1;
        dns_server_packet_received(s, IPPROTO_UDP, levels_in_order[LEVEL_UDP_EDNS0], /* fragsize= */ 0);
        assert_verified_feature_level(s, "UDP+EDNS0");
        ASSERT_GT(s->verified_usec, 1U);

        /* The other way round, a level verified via classic DNS is forgotten once DNS-over-TLS is required.
         * Otherwise, as it ranks above the DNS-over-TLS level we degrade to, we'd switch to plaintext. */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_NO, DNSSEC_ALLOW_DOWNGRADE);
        dns_server_packet_received(s, IPPROTO_UDP, dns_server_possible_feature_level(s), /* fragsize= */ 0);
        assert_verified_feature_level(s, "UDP+EDNS0+DO");

        manager.dns_over_tls_mode = DNS_OVER_TLS_YES;
        assert_possible_feature_level(s, "TLS+EDNS0+DO");
        ASSERT_FALSE(dns_server_feature_level_is_valid(s->verified_feature_level));
        dns_server_packet_invalid(s, dns_server_possible_feature_level(s));
        assert_possible_feature_level(s, "TLS+EDNS0");
        assert_possible_feature_level(s, "TLS+EDNS0"); /* ... and stays there */
#endif

        dns_server_unlink(s);
}

TEST(grace_period) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        union in_addr_union address = { .in.s_addr = htobe32(0xc0000201) };
        Manager manager = {};
        DnsServer *s = NULL;
        DnsTransportDns *d;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        ASSERT_OK(dns_server_new(&manager, &s, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 AF_INET, &address, /* port= */ 0, /* ifindex= */ 0, /* server_name= */ NULL,
                                 /* transport_policy= */ 0, /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));
        d = ASSERT_PTR(DNS_TRANSPORT_TO_DNS(s->transports[DNS_TRANSPORT_DNS]));

        /* Verify a low feature level, and degrade because of missing RRSIGs */
        possible_feature_level_setup(&manager, s, DNS_OVER_TLS_NO, DNSSEC_ALLOW_DOWNGRADE);
        dns_server_packet_received(s, IPPROTO_UDP, levels_in_order[LEVEL_UDP], /* fragsize= */ 0);
        dns_server_packet_rrsig_missing(s, levels_in_order[LEVEL_UDP_DO]);
        assert_possible_feature_level(s, "UDP+EDNS0");

        /* Verifying the lower level restarts the grace period, and within it we stay there */
        s->verified_usec = 1;
        dns_server_packet_received(s, IPPROTO_UDP, levels_in_order[LEVEL_UDP_EDNS0], /* fragsize= */ 0);
        ASSERT_GT(s->verified_usec, 1U);
        lose_packets(s, IPPROTO_UDP, 1);
        ASSERT_EQ(d->n_failed_udp, 1U);
        assert_possible_feature_level(s, "UDP+EDNS0");

        /* Once the grace period after the last level change is over, the full feature set is tried again:
         * the counters are reset, what we learnt about the server is forgotten, and the next grace period
         * is longer. The clock is CLOCK_BOOTTIME, which might not be past the default grace period yet
         * shortly after boot, hence shorten it. */
        s->features_grace_period_usec = 1;
        s->verified_usec = 1;
        assert_possible_feature_level(s, "UDP+EDNS0+DO");
        ASSERT_FALSE(s->packet_rrsig_missing);
        ASSERT_FALSE(s->packet_bad_opt);
        ASSERT_EQ(d->n_failed_udp, 0U);
        ASSERT_EQ(s->features_grace_period_usec, 2U);

        dns_server_unlink(s);
}

static int on_stream_packet_unexpected(DnsStream *s, DnsPacket *p) {
        assert_not_reached();
}

static bool loopback_unreachable(int r) {
        /* Build environments may run the tests without network, not even loopback, or a sandbox may refuse
         * connecting */
        if (!IN_SET(r, -ENETUNREACH, -ENETDOWN) && !ERRNO_IS_NEG_PRIVILEGE(r))
                return false;

        log_tests_skipped_errno(r, "Cannot connect via loopback");
        return true;
}

static DnsStream* idle_stream_new(Manager *m, int *ret_peer) {
        _cleanup_close_pair_ int fd[2] = EBADF_PAIR;
        DnsStream *stream;

        assert(m);
        assert(ret_peer);

        /* A stream on one end of a socket pair, which never sees any traffic */
        ASSERT_OK(xsocketpair(AF_UNIX, SOCK_STREAM, /* protocol= */ 0, fd));
        ASSERT_OK(dns_stream_new(m, &stream, DNS_STREAM_LOOKUP, DNS_PROTOCOL_DNS, fd[0], /* tfo_address= */ NULL,
                                 on_stream_packet_unexpected, /* complete= */ NULL, USEC_PER_HOUR));
        TAKE_FD(fd[0]);
        *ret_peer = TAKE_FD(fd[1]);

        return stream;
}

static void new_server_from_string(Manager *m, const char *str, DnsServer **ret) {
        _cleanup_(in_addr_full_freep) struct in_addr_full *a = NULL;
        DnsTransportPolicy policy;
        uint16_t downgrade_port;

        ASSERT_OK(dns_server_parse_string(str, &a, &policy, &downgrade_port));
        ASSERT_OK(dns_server_new(m, ret, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 a->family, &a->address, a->port, a->ifindex, a->server_name,
                                 policy, downgrade_port,
                                 RESOLVE_CONFIG_SOURCE_DBUS));
}

TEST(server_transport_policy) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        union in_addr_union address = { .in.s_addr = htobe32(0xc0000201) };
        Manager manager = {};
        DnsServer *s = NULL;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        /* A scheme overrides DNSOverTLS=, in both directions */
        new_server_from_string(&manager, "dns://192.0.2.1", &s);
        manager.dns_over_tls_mode = DNS_OVER_TLS_YES;
        ASSERT_EQ(dns_server_get_encryption_mode(s), DNS_ENCRYPTION_NO);
        dns_server_reset_features(s);
        assert_possible_feature_level(s, "UDP+EDNS0");
        ASSERT_STREQ(dns_server_string_full(s), "dns://192.0.2.1");

        /* The scheme is part of the identity, so the same address in another form is another server */
        ASSERT_PTR_EQ(dns_server_find(manager.dns_servers, AF_INET, &address, /* port= */ 0, /* ifindex= */ 0,
                                      /* name= */ NULL, INDEX_TO_MASK(DnsTransportPolicy, DNS_TRANSPORT_DNS),
                                      /* downgrade_port= */ 0),
                      s);
        ASSERT_NULL(dns_server_find(manager.dns_servers, AF_INET, &address, /* port= */ 0, /* ifindex= */ 0,
                                    /* name= */ NULL, /* transport_policy= */ 0, /* downgrade_port= */ 0));
        dns_server_unlink(s);

#if ENABLE_DNS_OVER_TLS
        manager.dns_over_tls_mode = DNS_OVER_TLS_NO;

        new_server_from_string(&manager, "dnss://192.0.2.1#name=example.com", &s);
        ASSERT_EQ(dns_server_get_encryption_mode(s), DNS_ENCRYPTION_REQUIRED);
        dns_server_reset_features(s);
        assert_possible_feature_level(s, "TLS+EDNS0");
        ASSERT_STREQ(dns_server_string_full(s), "dnss://192.0.2.1#name=example.com");
        /* Without downgrading, classic DNS isn't used, but reports its default port */
        ASSERT_EQ(dns_server_transport_port(s->transports[DNS_TRANSPORT_DOT]), 853U);
        ASSERT_EQ(dns_server_port(s), 53U);
        dns_server_unlink(s);

        /* With downgrading, each transport uses its own port */
        new_server_from_string(&manager, "dnss://192.0.2.1:8853#downgrade=5353", &s);
        ASSERT_EQ(dns_server_get_encryption_mode(s), DNS_ENCRYPTION_OPPORTUNISTIC);
        dns_server_reset_features(s);
        assert_possible_feature_level(s, "TLS+EDNS0");
        ASSERT_STREQ(dns_server_string_full(s), "dnss://192.0.2.1:8853#downgrade=5353");
        ASSERT_EQ(dns_server_transport_port(s->transports[DNS_TRANSPORT_DOT]), 8853U);
        ASSERT_EQ(dns_server_transport_port(s->transports[DNS_TRANSPORT_DNS]), 5353U);
        ASSERT_EQ(dns_server_port(s), 5353U);
        dns_server_unlink(s);

        new_server_from_string(&manager, "dnss://192.0.2.1#downgrade", &s);
        ASSERT_STREQ(dns_server_string_full(s), "dnss://192.0.2.1#downgrade");
        ASSERT_EQ(dns_server_transport_port(s->transports[DNS_TRANSPORT_DNS]), 53U);
        dns_server_unlink(s);
#endif
}

static void assert_server_uri(DnsServer *s, bool with_ifindex, const char *expected) {
        _cleanup_free_ char *uri = NULL;

        ASSERT_OK(dns_server_to_uri(s, with_ifindex, &uri));
        ASSERT_STREQ(uri, expected);
}

TEST(server_to_uri) {
        union in_addr_union address = { .in.s_addr = htobe32(0xc0000201) };
        union in_addr_union link_local = { .in6.s6_addr = { 0xfe, 0x80, [15] = 0x01 } };
        Manager manager = {};
        DnsServer *s = NULL;

        /* Without a scheme, the legacy form, which shows the interface only for link-local addresses */
        ASSERT_OK(dns_server_new(&manager, &s, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 AF_INET, &address, /* port= */ 5353, /* ifindex= */ 7, "example.com",
                                 /* transport_policy= */ 0, /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));
        assert_server_uri(s, /* with_ifindex= */ true, "192.0.2.1:5353#example.com");
        dns_server_unlink(s);

        ASSERT_OK(dns_server_new(&manager, &s, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 AF_INET6, &link_local, /* port= */ 5353, /* ifindex= */ 7, "example.com",
                                 /* transport_policy= */ 0, /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));
        assert_server_uri(s, /* with_ifindex= */ true, "[fe80::1]:5353%7#example.com");
        assert_server_uri(s, /* with_ifindex= */ false, "[fe80::1]:5353#example.com");
        dns_server_unlink(s);

        ASSERT_OK(dns_server_new(&manager, &s, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 AF_INET, &address, /* port= */ 0, /* ifindex= */ 7, /* server_name= */ NULL,
                                 INDEX_TO_MASK(DnsTransportPolicy, DNS_TRANSPORT_DNS), /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));
        assert_server_uri(s, /* with_ifindex= */ true, "dns://192.0.2.1#ifname=7");
        assert_server_uri(s, /* with_ifindex= */ false, "dns://192.0.2.1");
        dns_server_unlink(s);
}

TEST(server_transport_from_address) {
        _cleanup_(in_addr_full_freep) struct in_addr_full *a = NULL;
        DnsTransportPolicy policy;
        uint16_t downgrade_port;

        /* Addresses that were read without systemd-resolved's transports, e.g. from D-Bus, are normalized
         * the same way as when parsed */
        ASSERT_OK(in_addr_full_new_from_string("dns://192.0.2.1:53", &a));
        ASSERT_OK(dns_server_transport_from_address(a, &policy, &downgrade_port));
        ASSERT_EQ(policy, INDEX_TO_MASK(DnsTransportPolicy, DNS_TRANSPORT_DNS));
        ASSERT_EQ(downgrade_port, 0U);
        ASSERT_EQ(a->port, 0U);

        /* Doing it again changes nothing */
        ASSERT_OK(dns_server_transport_from_address(a, &policy, &downgrade_port));
        ASSERT_EQ(policy, INDEX_TO_MASK(DnsTransportPolicy, DNS_TRANSPORT_DNS));
        ASSERT_EQ(a->port, 0U);
        a = in_addr_full_free(a);

        ASSERT_OK(in_addr_full_new_from_string("dnz://192.0.2.1", &a));
        ASSERT_ERROR(dns_server_transport_from_address(a, &policy, &downgrade_port), EINVAL);
}

TEST(transport_port) {
        union in_addr_union address = { .in.s_addr = htobe32(0xc0000201) };
        Manager manager = {};
        DnsServer *s = NULL, *s_port = NULL;

        ASSERT_OK(dns_server_new(&manager, &s, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 AF_INET, &address, /* port= */ 0, /* ifindex= */ 0, /* server_name= */ NULL,
                                 /* transport_policy= */ 0, /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));
        ASSERT_OK(dns_server_new(&manager, &s_port, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 AF_INET, &address, /* port= */ 5353, /* ifindex= */ 0, /* server_name= */ NULL,
                                 /* transport_policy= */ 0, /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));

        /* Without a port configured, each transport uses its own well-known port. A configured port is used
         * for all transports. */
        ASSERT_EQ(dns_server_transport_port(s->transports[DNS_TRANSPORT_DNS]), 53U);
        ASSERT_EQ(dns_server_transport_port(s_port->transports[DNS_TRANSPORT_DNS]), 5353U);

        /* The server's port is the one of classic DNS */
        ASSERT_EQ(dns_server_port(s), 53U);
        ASSERT_EQ(dns_server_port(s_port), 5353U);
#if ENABLE_DNS_OVER_TLS
        ASSERT_EQ(dns_server_transport_port(s->transports[DNS_TRANSPORT_DOT]), 853U);
        ASSERT_EQ(dns_server_transport_port(s_port->transports[DNS_TRANSPORT_DOT]), 5353U);
#endif

        dns_server_unlink(s);
        dns_server_unlink(s_port);
}

TEST(transport_stream) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        union in_addr_union address = { .in.s_addr = htobe32(0xc0000201) };
        Manager manager = {};
        _cleanup_close_ int peer_old = -EBADF, peer_cur = -EBADF;
        DnsServer *s = NULL;
        DnsServerTransport *tr;
        DnsStream *stream_old, *stream_cur;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        ASSERT_OK(dns_server_new(&manager, &s, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 AF_INET, &address, /* port= */ 0, /* ifindex= */ 0, /* server_name= */ NULL,
                                 /* transport_policy= */ 0, /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));
        tr = ASSERT_PTR(s->transports[DNS_TRANSPORT_DNS]);
        ASSERT_EQ(s->n_ref, 1U);

        /* A stream registered as the transport's long-lived one belongs to that transport, and keeps the
         * server alive */
        stream_old = idle_stream_new(&manager, &peer_old);
        dns_server_transport_set_stream(tr, stream_old);
        ASSERT_PTR_EQ(tr->stream, stream_old);
        ASSERT_PTR_EQ(stream_old->transport, tr);
        ASSERT_EQ(s->n_ref, 2U);

        /* A new one replaces it, the old one keeps belonging to the transport while it is still referenced
         * elsewhere, by us here, standing in for a transaction */
        stream_cur = idle_stream_new(&manager, &peer_cur);
        dns_server_transport_set_stream(tr, stream_cur);
        ASSERT_PTR_EQ(tr->stream, stream_cur);
        ASSERT_PTR_EQ(stream_old->transport, tr);
        ASSERT_PTR_EQ(stream_cur->transport, tr);
        ASSERT_EQ(s->n_ref, 3U);

        /* Transactions reuse the long-lived stream, rather than opening a new one */
        DnsStream *reused = NULL;
        ASSERT_OK(dns_server_transport_open_stream(tr, /* t= */ NULL, &reused));
        ASSERT_PTR_EQ(reused, stream_cur);
        dns_stream_unref(reused);

        /* Detaching a stream that isn't the long-lived one anymore leaves the current one alone */
        dns_stream_detach(stream_old);
        ASSERT_PTR_EQ(tr->stream, stream_cur);

        /* Detaching the long-lived one unregisters it */
        dns_stream_detach(stream_cur);
        ASSERT_NULL(tr->stream);

        /* The server is only released together with the streams */
        ASSERT_EQ(s->n_ref, 3U);
        dns_stream_unref(stream_old);
        dns_stream_unref(stream_cur);
        ASSERT_EQ(s->n_ref, 1U);

        dns_server_unlink(s);
}

TEST(transport_stream_replace_last_reference) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        union in_addr_union address = { .in.s_addr = htobe32(0xc0000201) };
        Manager manager = {};
        _cleanup_close_ int peer_old = -EBADF, peer_new = -EBADF;
        DnsServer *s = NULL;
        DnsServerTransport *tr;
        DnsStream *stream_old, *stream_new;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        ASSERT_OK(dns_server_new(&manager, &s, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 AF_INET, &address, /* port= */ 0, /* ifindex= */ 0, /* server_name= */ NULL,
                                 /* transport_policy= */ 0, /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));
        tr = ASSERT_PTR(s->transports[DNS_TRANSPORT_DNS]);

        /* Leave the long-lived stream holding the only reference to the server. Unlinking drops the
         * server's streams too, hence register the stream only afterwards, while we hold a reference. */
        dns_server_ref(s);
        dns_server_unlink(s);
        stream_old = idle_stream_new(&manager, &peer_old);
        dns_server_transport_set_stream(tr, stream_old);
        dns_stream_unref(stream_old);
        dns_server_unref(s);
        ASSERT_EQ(s->n_ref, 1U);

        /* Replacing that stream must not free the server along with it */
        stream_new = idle_stream_new(&manager, &peer_new);
        dns_server_transport_set_stream(tr, stream_new);
        ASSERT_EQ(s->n_ref, 1U);
        ASSERT_PTR_EQ(tr->stream, stream_new);

        /* Dropping the last stream releases the server */
        dns_stream_detach(stream_new);
        dns_stream_unref(stream_new);
}

TEST(transport_open_stream) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        union in_addr_union address = { .in.s_addr = htobe32(INADDR_LOOPBACK) };
        Manager manager = { .dns_over_tls_mode = DNS_OVER_TLS_OPPORTUNISTIC };
        DnsScope *scope = NULL;
        DnsServer *s = NULL;
        int r;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        ASSERT_OK(dns_scope_new(&manager, &scope, DNS_SCOPE_GLOBAL, /* link= */ NULL, /* delegate= */ NULL,
                                DNS_PROTOCOL_DNS, AF_INET));
        ASSERT_OK(dns_server_new(&manager, &s, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 AF_INET, &address, /* port= */ 0, /* ifindex= */ 0, /* server_name= */ NULL,
                                 /* transport_policy= */ 0, /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));

        /* Opening a connection only needs the transaction's scope. The connection is established with
         * TCP Fast Open on the first write, hence nothing needs to listen on the other side. */
        DnsTransaction t = {
                .scope = scope,
                .current_feature_level = DNS_SERVER_FEATURE_LEVEL_TCP,
        };

        for (DnsTransportKind k = 0; k < _DNS_TRANSPORT_KIND_MAX; k++) {
                DnsServerTransport *tr = s->transports[k];
                DnsStream *opened = NULL, *reused = NULL;

                if (!tr)
                        continue;

#if ENABLE_DNS_OVER_TLS
                if (k == DNS_TRANSPORT_DOT) {
                        t.current_feature_level = dns_server_possible_feature_level(s);
                        ASSERT_EQ((DnsTransportKind) t.current_feature_level.transport, DNS_TRANSPORT_DOT);

                        /* Without libssl/libcrypto, fail like a lost TLS connection, so that opportunistic
                         * mode degrades to plain DNS */
                        r = dnstls_manager_init(&manager);
                        if (r == -EOPNOTSUPP) {
                                ASSERT_ERROR(dns_server_transport_open_stream(tr, &t, &opened), ECONNREFUSED);
                                ASSERT_NULL(opened);
                                ASSERT_NULL(tr->stream);
                                continue;
                        }
                        ASSERT_OK(r);
                }
#endif

                /* Without a long-lived stream a new one is opened, which becomes the long-lived one */
                ASSERT_NULL(tr->stream);
                r = dns_server_transport_open_stream(tr, &t, &opened);
                if (loopback_unreachable(r)) {
                        ASSERT_NULL(tr->stream);
                        continue;
                }
                ASSERT_OK(r);
                ASSERT_NOT_NULL(opened);
                ASSERT_PTR_EQ(tr->stream, opened);
                ASSERT_PTR_EQ(opened->transport, tr);
                ASSERT_EQ((bool) opened->encrypted, k == DNS_TRANSPORT_DOT);

                /* The next transaction reuses it */
                ASSERT_OK(dns_server_transport_open_stream(tr, &t, &reused));
                ASSERT_PTR_EQ(reused, opened);

                dns_stream_unref(reused);
                dns_stream_unref(opened);
        }

        dns_server_unlink(s);
        dns_scope_free(scope);
#if ENABLE_DNS_OVER_TLS
        dnstls_manager_free(&manager);
#endif
}

TEST(transport_open_datagram) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        union in_addr_union address = { .in.s_addr = htobe32(INADDR_LOOPBACK) };
        Manager manager = {};
        _cleanup_close_ int fd = -EBADF;
        union sockaddr_union peer;
        socklen_t peer_len = sizeof(peer);
        DnsScope *scope = NULL;
        DnsServer *s = NULL;
        int type;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        ASSERT_OK(dns_scope_new(&manager, &scope, DNS_SCOPE_GLOBAL, /* link= */ NULL, /* delegate= */ NULL,
                                DNS_PROTOCOL_DNS, AF_INET));
        ASSERT_OK(dns_server_new(&manager, &s, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 AF_INET, &address, /* port= */ 5353, /* ifindex= */ 0, /* server_name= */ NULL,
                                 /* transport_policy= */ 0, /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));

        /* Classic DNS opens a UDP socket connected to the server, on the transport's port */
        fd = dns_server_transport_open_datagram(ASSERT_PTR(s->transports[DNS_TRANSPORT_DNS]), scope);
        if (!loopback_unreachable(fd)) {
                ASSERT_OK(fd);
                ASSERT_OK(getsockopt_int(fd, SOL_SOCKET, SO_TYPE, &type));
                ASSERT_EQ(type, SOCK_DGRAM);
                ASSERT_OK_ERRNO(getpeername(fd, &peer.sa, &peer_len));
                ASSERT_EQ(peer.in.sin_addr.s_addr, address.in.s_addr);
                ASSERT_EQ(be16toh(peer.in.sin_port), 5353U);
        }

        dns_server_unlink(s);
        dns_scope_free(scope);
}

#if ENABLE_DNS_OVER_TLS
TEST(unref_streams_last_reference) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        union in_addr_union address = { .in.s_addr = htobe32(0xc0000201) };
        Manager manager = {};
        _cleanup_close_ int peer = -EBADF;
        DnsServer *s = NULL;
        DnsStream *stream;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        ASSERT_OK(dns_server_new(&manager, &s, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 AF_INET, &address, /* port= */ 0, /* ifindex= */ 0, /* server_name= */ NULL,
                                 /* transport_policy= */ 0, /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));

        /* Leave the long-lived stream of classic DNS holding the only reference to the server, while
         * DNS-over-TLS, which comes after it, has none. Unlinking drops the server's streams too, hence
         * register the stream only afterwards, while we hold a reference. */
        dns_server_ref(s);
        dns_server_unlink(s);
        stream = idle_stream_new(&manager, &peer);
        dns_server_transport_set_stream(s->transports[DNS_TRANSPORT_DNS], stream);
        dns_stream_unref(stream);
        dns_server_unref(s);
        ASSERT_EQ(s->n_ref, 1U);
        ASSERT_NULL(s->transports[DNS_TRANSPORT_DOT]->stream);

        /* Dropping the streams releases the server, which must not be accessed anymore while going through
         * the remaining transports. This is only caught reliably by valgrind or ASan. */
        dns_server_unref_streams(s);
}

TEST(policy_drops_stream) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        union in_addr_union address = { .in.s_addr = htobe32(0xc0000201) };
        Manager manager = {};
        _cleanup_close_ int peer = -EBADF;
        DnsServer *s = NULL;
        DnsStream *stream;
        DnssecMode dnssec;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        ASSERT_OK(dns_server_new(&manager, &s, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 AF_INET, &address, /* port= */ 0, /* ifindex= */ 0, /* server_name= */ NULL,
                                 /* transport_policy= */ 0, /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));

        /* The long-lived stream of a transport the policy no longer permits is closed, both if the transport
         * is dropped because the best feature level is lower (DNSSEC off), and because the policy doesn't
         * permit it (DNSSEC on, where the best level is UDP+EDNS0+DO, which ranks above TLS+EDNS0) */
        FOREACH_ARGUMENT(dnssec, DNSSEC_NO, DNSSEC_ALLOW_DOWNGRADE) {
                possible_feature_level_setup(&manager, s, DNS_OVER_TLS_OPPORTUNISTIC, dnssec);
                if (dnssec != DNSSEC_NO)
                        dns_server_packet_do_off(s, dns_server_possible_feature_level(s));
                assert_possible_feature_level(s, "TLS+EDNS0");

                stream = idle_stream_new(&manager, &peer);
                dns_server_transport_set_stream(s->transports[DNS_TRANSPORT_DOT], stream);

                manager.dns_over_tls_mode = DNS_OVER_TLS_NO;
                ASSERT_EQ((DnsTransportKind) dns_server_possible_feature_level(s).transport, DNS_TRANSPORT_DNS);
                ASSERT_NULL(s->transports[DNS_TRANSPORT_DOT]->stream);

                dns_stream_unref(stream);
                peer = safe_close(peer);
        }

        dns_server_unlink(s);
}

TEST(reset_features_detaches_tls_streams) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        union in_addr_union address = { .in.s_addr = htobe32(0xc0000201) };
        Manager manager = {};
        _cleanup_close_ int peer_old = -EBADF, peer_cur = -EBADF, peer_dns = -EBADF;
        DnsTlsServerData other = {};
        DnsServer *s = NULL;
        DnsStream *stream_old, *stream_cur, *stream_dns;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        ASSERT_OK(dns_server_new(&manager, &s, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 AF_INET, &address, /* port= */ 0, /* ifindex= */ 0, /* server_name= */ NULL,
                                 /* transport_policy= */ 0, /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));

        DnsTransportDot *dot = ASSERT_PTR(DNS_TRANSPORT_TO_DOT(s->transports[DNS_TRANSPORT_DOT]));

        /* Two streams that save their TLS session to the server when shut down: one that has been replaced
         * as the default stream but is still referenced (by us, standing in for a transaction), and the
         * current default stream. */
        stream_old = idle_stream_new(&manager, &peer_old);
        stream_old->dnstls_data.server_data = &dot->tls_data;
        dns_server_transport_set_stream(&dot->meta, stream_old);

        stream_cur = idle_stream_new(&manager, &peer_cur);
        stream_cur->dnstls_data.server_data = &dot->tls_data;
        dns_server_transport_set_stream(&dot->meta, stream_cur);
        ASSERT_PTR_EQ(dot->meta.stream, stream_cur);

        /* A stream of another transport is left alone */
        stream_dns = idle_stream_new(&manager, &peer_dns);
        stream_dns->dnstls_data.server_data = &other;
        dns_server_transport_set_stream(s->transports[DNS_TRANSPORT_DNS], stream_dns);

        /* A session saved earlier. We have no real one without a TLS handshake, but forgetting the session
         * clears its verification state too. */
        dot->tls_data.session_verified = true;

        /* Resetting the features must not only forget the session, but also keep streams that outlive the
         * reset from saving theirs back, as it might have been negotiated without verifying the server. */
        dns_server_reset_features(s);
        ASSERT_NULL(dot->tls_data.session);
        ASSERT_FALSE(dot->tls_data.session_verified);
        ASSERT_NULL(dot->meta.stream);
        ASSERT_NULL(stream_old->dnstls_data.server_data);
        ASSERT_NULL(stream_cur->dnstls_data.server_data);
        ASSERT_PTR_EQ(stream_dns->dnstls_data.server_data, &other);

        dns_stream_unref(stream_old);
        dns_stream_unref(stream_cur);
        dns_stream_unref(stream_dns);
        dns_server_unlink(s);
}

TEST(unverified_tls_stream_not_reused) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        union in_addr_union address = { .in.s_addr = htobe32(0xc0000201) };
        Manager manager = {};
        _cleanup_close_ int peer_unverified = -EBADF, peer_verified = -EBADF;
        DnsServer *s = NULL;
        DnsServerTransport *tr;
        DnsStream *unverified, *verified;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        ASSERT_OK(dns_server_new(&manager, &s, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 AF_INET, &address, /* port= */ 0, /* ifindex= */ 0, /* server_name= */ NULL,
                                 /* transport_policy= */ 0, /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));
        tr = ASSERT_PTR(s->transports[DNS_TRANSPORT_DOT]);

        /* A connection established in opportunistic mode, hence without verifying the server certificate,
         * is reused as long as verification isn't required */
        manager.dns_over_tls_mode = DNS_OVER_TLS_OPPORTUNISTIC;
        unverified = idle_stream_new(&manager, &peer_unverified);
        unverified->dnstls_data.verify = false;
        dns_server_transport_set_stream(tr, unverified);
        ASSERT_PTR_EQ(dns_server_transport_reusable_stream(tr), unverified);

        /* Once verification is required, it is dropped, even if the server features weren't reset */
        manager.dns_over_tls_mode = DNS_OVER_TLS_YES;
        ASSERT_NULL(dns_server_transport_reusable_stream(tr));
        ASSERT_NULL(tr->stream);

        /* A verified connection is still good though */
        verified = idle_stream_new(&manager, &peer_verified);
        verified->dnstls_data.verify = true;
        dns_server_transport_set_stream(tr, verified);
        ASSERT_PTR_EQ(dns_server_transport_reusable_stream(tr), verified);

        dns_stream_unref(unverified);
        dns_stream_unref(verified);
        dns_server_unlink(s);
}

TEST(open_stream_drops_last_reference) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        union in_addr_union address = { .in.s_addr = htobe32(INADDR_LOOPBACK) };
        Manager manager = { .dns_over_tls_mode = DNS_OVER_TLS_YES };
        _cleanup_close_ int peer = -EBADF;
        DnsStream *unverified, *opened = NULL;
        DnsScope *scope = NULL;
        DnsServerTransport *tr;
        DnsServer *s = NULL;
        int r, tls;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        ASSERT_OK(dns_scope_new(&manager, &scope, DNS_SCOPE_GLOBAL, /* link= */ NULL, /* delegate= */ NULL,
                                DNS_PROTOCOL_DNS, AF_INET));
        ASSERT_OK(dns_server_new(&manager, &s, DNS_SERVER_SYSTEM, /* link= */ NULL, /* delegate= */ NULL,
                                 AF_INET, &address, /* port= */ 0, /* ifindex= */ 0, /* server_name= */ NULL,
                                 /* transport_policy= */ 0, /* downgrade_port= */ 0,
                                 RESOLVE_CONFIG_SOURCE_DBUS));
        tr = ASSERT_PTR(s->transports[DNS_TRANSPORT_DOT]);

        /* Leave a long-lived stream established without verification holding the only reference to the
         * server. Unlinking drops the server's streams too, hence register the stream only afterwards, while
         * we hold a reference. */
        dns_server_ref(s);
        dns_server_unlink(s);
        unverified = idle_stream_new(&manager, &peer);
        unverified->dnstls_data.verify = false;
        dns_server_transport_set_stream(tr, unverified);
        dns_stream_unref(unverified);
        dns_server_unref(s);
        ASSERT_EQ(s->n_ref, 1U);

        tls = dnstls_manager_init(&manager);
        if (tls != -EOPNOTSUPP)
                ASSERT_OK(tls);

        DnsTransaction t = {
                .scope = scope,
                .current_feature_level = dns_server_feature_level_for_transport(DNS_TRANSPORT_DOT,
                                                                                DNS_SERVER_EDNS_LEVEL_EDNS0),
        };

        /* Verification is required, hence the stream may not be reused and is dropped. That releases the
         * server, which is still needed to open a new stream though. This is only caught reliably by
         * valgrind or ASan. */
        r = dns_server_transport_open_stream(tr, &t, &opened);
        if (r < 0)
                /* Without libssl/libcrypto, or without network, no new stream is opened, and the server is
                 * gone now */
                ASSERT_TRUE((tls == -EOPNOTSUPP && r == -ECONNREFUSED) || loopback_unreachable(r));
        else {
                /* The new stream verifies the server, hence it is the long-lived one, which holds the last
                 * reference now, and may be reused */
                ASSERT_TRUE(opened->dnstls_data.verify);
                ASSERT_PTR_EQ(tr->stream, opened);
                ASSERT_PTR_EQ(dns_server_transport_reusable_stream(tr), opened);
                dns_stream_unref(opened);
                dns_server_unref_streams(tr->server);
        }

        dns_scope_free(scope);
        dnstls_manager_free(&manager);
}
#endif

DEFINE_TEST_MAIN(LOG_DEBUG)
