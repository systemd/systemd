/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "alloc-util.h"
#include "bitmap.h"
#include "dns-answer.h"
#include "dns-rr.h"
#include "hexdecoct.h"
#include "resolved-dns-dnssec.h"
#include "string-util.h"
#include "test-dns-dnssec-util.h"
#include "tests.h"

DnsAnswer *make_nsec_answer(const char *name, const uint16_t *types, size_t n_types, bool authenticated) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *nsec = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;

        assert(name);

        nsec = ASSERT_NOT_NULL(dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_NSEC, name));
        nsec->ttl = 3600;

        nsec->nsec.next_domain_name = strdup("zzz.example.com");
        ASSERT_NOT_NULL(nsec->nsec.next_domain_name);

        nsec->nsec.types = bitmap_new();
        ASSERT_NOT_NULL(nsec->nsec.types);
        for (size_t i = 0; i < n_types; i++)
                ASSERT_OK(bitmap_set(nsec->nsec.types, types[i]));

        /* What validating the RRSIG of the NSEC RR leaves behind, and what the NSEC logic relies on: not
         * expanded from a wildcard, and signed by the parent zone, unless it is the NSEC of the apex. */
        nsec->n_skip_labels_source = 0;
        nsec->n_skip_labels_signer = bitmap_isset(nsec->nsec.types, DNS_TYPE_SOA) ? 0 : 1;

        answer = ASSERT_NOT_NULL(dns_answer_new(1));
        ASSERT_OK(
                        dns_answer_add(answer,
                                       nsec,
                                       /* ifindex= */ 0,
                                       authenticated ? DNS_ANSWER_AUTHENTICATED : 0,
                                       /* rrsig= */ NULL));

        return TAKE_PTR(answer);
}

#define TEST_NSEC3_ITERATIONS 2

static const uint8_t test_nsec3_salt[] = { 0xab, 0xcd, 0xef };

static DnsResourceRecord *
                make_nsec3_rr(const char *owner,
                              uint8_t flags,
                              const uint8_t *next,
                              size_t next_size,
                              const uint16_t *types,
                              size_t n_types) {

        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *nsec3 = NULL;

        assert(owner);
        assert(next);

        nsec3 = ASSERT_NOT_NULL(dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_NSEC3, owner));
        nsec3->ttl = 3600;

        nsec3->nsec3.algorithm = DNSSEC_DIGEST_SHA1;
        nsec3->nsec3.flags = flags;
        nsec3->nsec3.iterations = TEST_NSEC3_ITERATIONS;
        nsec3->nsec3.salt = ASSERT_NOT_NULL(memdup(test_nsec3_salt, sizeof(test_nsec3_salt)));
        nsec3->nsec3.salt_size = sizeof(test_nsec3_salt);
        nsec3->nsec3.next_hashed_name = ASSERT_NOT_NULL(memdup(next, next_size));
        nsec3->nsec3.next_hashed_name_size = next_size;

        nsec3->nsec3.types = bitmap_new();
        ASSERT_NOT_NULL(nsec3->nsec3.types);
        for (size_t i = 0; i < n_types; i++)
                ASSERT_OK(bitmap_set(nsec3->nsec3.types, types[i]));

        /* What validating the RRSIG of the NSEC3 RR leaves behind: not expanded from a wildcard, and one
         * label below the zone that signed it. */
        nsec3->n_skip_labels_source = 0;
        nsec3->n_skip_labels_signer = 1;

        return TAKE_PTR(nsec3);
}

size_t nsec3_test_hash(const char *name, uint8_t *ret) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *params = NULL;
        static const uint8_t dummy[20] = {};
        static const uint16_t types[] = { DNS_TYPE_NS };

        params = make_nsec3_rr(
                        "params.example", /* flags= */ 0, dummy, sizeof(dummy), types, ELEMENTSOF(types));

        return ASSERT_OK(dnssec_nsec3_hash(params, name, ret));
}

void nsec3_test_hash_step(uint8_t *hash, size_t size, bool up) {
        assert(hash);

        for (size_t i = size; i > 0; i--) {
                if (up) {
                        if (++hash[i - 1] != 0)
                                return;
                } else {
                        if (hash[i - 1]-- != 0)
                                return;
                }
        }
}

char *nsec3_test_owner(const uint8_t *hash, size_t size, const char *zone) {
        _cleanup_free_ char *label = NULL;

        label = ASSERT_NOT_NULL(base32hexmem(hash, size, /* padding= */ false));
        return ASSERT_NOT_NULL(strjoin(label, ".", zone));
}

void answer_add_rr(DnsAnswer **answer, DnsResourceRecord *rr, bool authenticated) {
        assert(answer);
        assert(rr);

        if (!*answer)
                *answer = ASSERT_NOT_NULL(dns_answer_new(2));

        ASSERT_OK(
                        dns_answer_add(*answer,
                                       rr,
                                       /* ifindex= */ 0,
                                       authenticated ? DNS_ANSWER_AUTHENTICATED : 0,
                                       /* rrsig= */ NULL));
}

DnsAnswer *make_nsec3_exact_answer(
                const char *name, const char *zone, const uint16_t *types, size_t n_types, bool authenticated) {

        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *nsec3 = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;
        _cleanup_free_ char *owner = NULL;
        uint8_t hash[DNSSEC_HASH_SIZE_MAX], next[DNSSEC_HASH_SIZE_MAX];
        size_t size;

        size = nsec3_test_hash(name, hash);
        memcpy(next, hash, size);
        nsec3_test_hash_step(next, size, /* up= */ true);

        owner = nsec3_test_owner(hash, size, zone);
        nsec3 = make_nsec3_rr(owner, /* flags= */ 0, next, size, types, n_types);
        answer_add_rr(&answer, nsec3, authenticated);

        return TAKE_PTR(answer);
}

DnsAnswer *make_nsec3_optout_answer(
                const char *name,
                const char *zone,
                bool covering_optout,
                bool apex_authenticated,
                bool covering_authenticated) {

        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *apex = NULL, *covering = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;
        _cleanup_free_ char *apex_owner = NULL, *covering_owner = NULL;
        static const uint16_t apex_types[] = {
                DNS_TYPE_SOA, DNS_TYPE_NS, DNS_TYPE_RRSIG, DNS_TYPE_DNSKEY, DNS_TYPE_NSEC3PARAM
        };
        static const uint16_t covering_types[] = { DNS_TYPE_A, DNS_TYPE_RRSIG };
        uint8_t zone_hash[DNSSEC_HASH_SIZE_MAX], zone_next[DNSSEC_HASH_SIZE_MAX];
        uint8_t name_hash[DNSSEC_HASH_SIZE_MAX], before[DNSSEC_HASH_SIZE_MAX], after[DNSSEC_HASH_SIZE_MAX];
        size_t size;

        size = nsec3_test_hash(zone, zone_hash);
        memcpy(zone_next, zone_hash, size);
        nsec3_test_hash_step(zone_next, size, /* up= */ true);

        apex_owner = nsec3_test_owner(zone_hash, size, zone);
        apex = make_nsec3_rr(apex_owner, /* flags= */ 1, zone_next, size, apex_types, ELEMENTSOF(apex_types));

        /* The chain link that covers the name starts right before the hash of the name, and ends right
         * after it. */
        ASSERT_EQ(nsec3_test_hash(name, name_hash), size);
        memcpy(before, name_hash, size);
        nsec3_test_hash_step(before, size, /* up= */ false);
        memcpy(after, name_hash, size);
        nsec3_test_hash_step(after, size, /* up= */ true);

        covering_owner = nsec3_test_owner(before, size, zone);
        covering = make_nsec3_rr(
                        covering_owner,
                        covering_optout ? 1 : 0,
                        after,
                        size,
                        covering_types,
                        ELEMENTSOF(covering_types));

        answer_add_rr(&answer, apex, apex_authenticated);
        answer_add_rr(&answer, covering, covering_authenticated);

        return TAKE_PTR(answer);
}
