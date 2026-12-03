/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Fuzz target for the resolved DNS cache.
 *
 * dns_cache_put()/dns_cache_lookup()/dns_cache_prune()/
 * dns_cache_check_conflicts()/dns_cache_export_shared_to_packet() form the
 * cache-poisoning defense core of systemd-resolved: everything a DNS server
 * answers is folded into the cache through these calls, so a hostile or
 * on-path DNS server directly controls the RRsets, TTLs, RCODEs and
 * owner addresses that flow in here.
 *
 * The harness reuses the fuzz-dns-packet.c pattern to parse the payload as
 * a DNS packet (the same wire format a server would send), then drives the
 * full cache lifecycle over the parsed answer.
 *
 * Expected input: four selector bytes followed by a DNS packet:
 *   byte 0: DnsCacheMode (no/yes/no-negative)
 *   byte 1: DnsProtocol (dns/mdns/llmnr)
 *   byte 2: RCODE
 *   byte 3: low nibble SD_RESOLVED_* query flags, high nibble DnssecResult;
 *           bit 0 of the nibble selects stale retention
 */

#include <arpa/inet.h>
#include <sys/socket.h>

#include "dns-answer.h"
#include "dns-packet.h"
#include "dns-question.h"
#include "fuzz.h"
#include "in-addr-util.h"
#include "resolve-util.h"
#include "resolved-dns-cache.h"
#include "resolved-dns-dnssec.h"
#include "time-util.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
        if (outside_size_range(size, /* lower= */ 4, DNS_PACKET_SIZE_MAX))
                return 0;

        fuzz_setup_logging();

        DnsCacheMode cache_mode = (DnsCacheMode) (data[0] % _DNS_CACHE_MODE_MAX);
        DnsProtocol protocol = (DnsProtocol) (data[1] % _DNS_PROTOCOL_MAX);
        int rcode = (int) (data[2] % 16);
        uint64_t query_flags = (uint64_t) (data[3] & 0xF);
        DnssecResult dnssec_result = (DnssecResult) ((data[3] >> 4) % _DNSSEC_RESULT_MAX);

        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        if (dns_packet_new(&p, protocol, /* min_alloc_dsize= */ 0, DNS_PACKET_SIZE_MAX) < 0)
                return 0;
        p->size = 0; /* by default append starts after the header, undo that */
        if (dns_packet_append_blob(p, data + 4, size - 4, /* start= */ NULL) < 0)
                return 0;
        if (size - 4 < DNS_PACKET_HEADER_SIZE) {
                /* make sure we pad the packet back up to the minimum header size */
                memzero(DNS_PACKET_DATA(p) + size - 4, DNS_PACKET_HEADER_SIZE - (size - 4));
                p->size = DNS_PACKET_HEADER_SIZE;
        }
        (void) dns_packet_extract(p);

        DnsCache cache = {
                .cache_max = DEFAULT_CACHE_MAX,
        };

        usec_t ts = now(CLOCK_MONOTONIC);
        union in_addr_union owner = { .in.s_addr = htobe32(0x01020304u) };

        /* key=NULL: dns_cache_put() derives the cache keys from the full
         * packet's question, exactly like the resolved transaction path. */
        (void) dns_cache_put(
                        &cache,
                        cache_mode,
                        protocol,
                        /* key= */ NULL,
                        rcode,
                        p->answer,
                        p,
                        query_flags,
                        dnssec_result,
                        /* nsec_ttl= */ 3600,
                        AF_INET,
                        &owner,
                        (data[3] & 1) ? CACHE_STALE_TTL_MAX_USEC : 0);

        DnsResourceKey *key = p->question ? dns_question_first_key(p->question) : NULL;
        if (key) {
                int ret_rcode = 0;
                uint64_t ret_query_flags = 0;
                DnssecResult ret_dnssec = _DNSSEC_RESULT_INVALID;
                _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;
                _cleanup_(dns_packet_unrefp) DnsPacket *full = NULL;

                (void) dns_cache_lookup(&cache, key, query_flags, &ret_rcode, &answer, &full, &ret_query_flags, &ret_dnssec);
                DO_NOT_OPTIMIZE(ret_rcode);
        }

        (void) dns_cache_prune(&cache);

        if (p->answer && dns_answer_size(p->answer) > 0) {
                DnsResourceRecord *rr = NULL;
                DNS_ANSWER_FOREACH(rr, p->answer)
                        break;
                if (rr)
                        (void) dns_cache_check_conflicts(&cache, rr, AF_INET, &owner);
        }

        /* dns_cache_export_shared_to_packet() is mDNS-only (asserts on the
         * protocol), matching its legitimate callers in resolved-mdns. */
        if (protocol == DNS_PROTOCOL_MDNS) {
                _cleanup_(dns_packet_unrefp) DnsPacket *q = NULL;
                if (dns_packet_new(&q, protocol, /* min_alloc_dsize= */ 0, DNS_PACKET_SIZE_MAX) >= 0)
                        (void) dns_cache_export_shared_to_packet(&cache, q, ts, /* max_rr= */ 16);
        }

        dns_cache_flush(&cache);
        return 0;
}
