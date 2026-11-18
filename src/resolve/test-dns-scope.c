/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdio.h>
#include <sys/socket.h>
#include <sys/uio.h>

#include "sd-event.h"

#include "bitmap.h"
#include "dns-answer.h"
#include "dns-packet.h"
#include "dns-question.h"
#include "dns-rr.h"
#include "fd-util.h"
#include "hashmap.h"
#include "parse-util.h"
#include "resolved-dns-cache.h"
#include "resolved-dns-scope.h"
#include "resolved-dns-transaction.h"
#include "resolved-dns-zone.h"
#include "resolved-dnssd.h"
#include "resolved-link.h"
#include "resolved-llmnr.h"
#include "resolved-manager.h"
#include "resolved-mdns.h"
#include "tests.h"

typedef struct ScopeEnv {
        Manager manager;
        DnsScope scope;
        Link link;
        int sockets[2];
} ScopeEnv;

/* Wrap the libc boundary: LTO can resolve calls to the internal manager_send() before linker wrapping. */
/* NOLINTNEXTLINE(misc-use-internal-linkage) */
_public_ ssize_t __wrap_sendmsg(int fd, const struct msghdr *message, int flags);
/* glibc redirects sendmsg() to __sendmsg64() on 32-bit systems with 64-bit time_t. */
/* NOLINTNEXTLINE(misc-use-internal-linkage) */
_public_ ssize_t __wrap___sendmsg64(int fd, const struct msghdr *message, int flags);

/* The port of the protocol under test, set by scope_env_setup(). */
static uint16_t expected_port;

ssize_t __wrap_sendmsg(int fd, const struct msghdr *message, int flags) {
        const struct sockaddr_in *destination;

        assert(message);

        destination = message->msg_name;

        ASSERT_NOT_NULL(destination);
        ASSERT_EQ(destination->sin_family, AF_INET);
        ASSERT_EQ(be16toh(destination->sin_port), expected_port);
        ASSERT_EQ(message->msg_iovlen, (typeof(message->msg_iovlen)) 1);

        /* Preserve the datagram bytes, but deliver them only to the local socketpair. */
        return send(fd, message->msg_iov[0].iov_base, message->msg_iov[0].iov_len, flags);
}

ssize_t __wrap___sendmsg64(int fd, const struct msghdr *message, int flags) {
        return __wrap_sendmsg(fd, message, flags);
}

static void scope_env_setup(ScopeEnv *env, DnsProtocol protocol) {
        assert(env);

        expected_port = protocol == DNS_PROTOCOL_LLMNR ? LLMNR_PORT : MDNS_PORT;

        *env = (ScopeEnv) {
                .manager.enable_cache = DNS_CACHE_MODE_YES,
                .sockets = EBADF_PAIR,
        };

        ASSERT_OK_ERRNO(socketpair(AF_UNIX, SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK, 0, env->sockets));
        env->manager.llmnr_ipv4_udp_fd = env->sockets[0];
        env->manager.mdns_ipv4_fd = env->sockets[0];
        ASSERT_OK(sd_event_new(&env->manager.event));
        env->link = (Link) { .manager = &env->manager, .ifindex = 1 };

        /* Not created via dns_scope_new(), as multicast scopes require a link and would join the multicast
         * groups on real sockets. Only what dns_scope_check_conflicts() needs is set up here. */
        env->scope = (DnsScope) {
                .manager = &env->manager,
                .link = &env->link,
                .protocol = protocol,
                .family = AF_INET,
                .cache.cache_max = DEFAULT_CACHE_MAX,
        };
}

static void scope_env_teardown(ScopeEnv *env) {
        assert(env);

        ordered_hashmap_free(env->scope.conflict_queue);
        sd_event_source_disable_unref(env->scope.conflict_event_source);
        sd_event_source_disable_unref(env->scope.announce_event_source);
        sd_event_source_disable_unref(env->manager.dnssd_rename_event_source);
        dns_cache_flush(&env->scope.cache);
        dns_zone_flush(&env->scope.zone);
        while (env->scope.transactions)
                dns_transaction_free(env->scope.transactions);
        hashmap_free(env->scope.transactions_by_key);
        hashmap_free(env->manager.dns_transactions);
        safe_close_pair(env->sockets);
        sd_event_unref(env->manager.event);
}

static void assert_no_packet(ScopeEnv *env) {
        uint8_t byte;

        assert(env);

        ASSERT_ERROR_ERRNO(recv(env->sockets[1], &byte, sizeof(byte), MSG_DONTWAIT), EAGAIN);
}

static DnsResourceRecord* a_rr(const char *name, uint32_t addr) {
        DnsResourceRecord *rr;

        rr = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_A, name);
        ASSERT_NOT_NULL(rr);
        rr->ttl = 120;
        rr->a.in_addr.s_addr = htobe32(addr);

        return rr;
}

static DnsResourceRecord* ptr_rr(const char *name, const char *target) {
        DnsResourceRecord *rr;

        rr = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_PTR, name);
        ASSERT_NOT_NULL(rr);
        rr->ttl = 120;
        ASSERT_NOT_NULL(rr->ptr.name = strdup(target));

        return rr;
}

static DnsResourceRecord* srv_rr(const char *name) {
        DnsResourceRecord *rr;

        rr = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_SRV, name);
        ASSERT_NOT_NULL(rr);
        rr->ttl = 120;
        rr->srv.port = 80;
        ASSERT_NOT_NULL(rr->srv.name = strdup("host.local"));

        return rr;
}

/* Put 'rr' into the scope's zone, established, as the link does with the host's own records: without
 * goodbyes. */
static void zone_put_host_record(ScopeEnv *env, DnsResourceRecord *rr) {
        ASSERT_OK(dns_zone_put_full(&env->scope.zone, &env->scope, rr, /* probe= */ false,
                                    /* allow_goodbye= */ false));
}

/* Put 'rr' into the scope's zone, in the given state. */
static void zone_put_in_state(ScopeEnv *env, DnsResourceRecord *rr, DnsZoneItemState state) {
        DnsZoneItem *i;

        ASSERT_OK(dns_zone_put(&env->scope.zone, &env->scope, rr, /* probe= */ false));
        ASSERT_NOT_NULL(i = dns_zone_get(&env->scope.zone, rr));
        i->state = state;
}

/* Receive the next datagram the scope sent, as an extracted mDNS packet. */
static DnsPacket* recv_mdns_packet(ScopeEnv *env) {
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;

        ASSERT_OK(dns_packet_new(&p, DNS_PROTOCOL_MDNS, DNS_PACKET_SIZE_MAX, DNS_PACKET_SIZE_MAX));
        ssize_t n = ASSERT_OK_ERRNO(recv(env->sockets[1], DNS_PACKET_DATA(p), p->allocated, MSG_DONTWAIT));
        ASSERT_GE(n, (ssize_t) DNS_PACKET_HEADER_SIZE);
        p->size = (size_t) n;
        ASSERT_OK(dns_packet_extract(p));

        return TAKE_PTR(p);
}

/* The datagram must carry a goodbye (TTL 0) for 'rr', with the cache-flush bit iff 'unique'. */
static void assert_goodbye_for(DnsPacket *p, DnsResourceRecord *rr, bool unique) {
        DnsAnswerItem *item;

        DNS_ANSWER_FOREACH_ITEM(item, p->answer)
                if (dns_resource_record_equal(item->rr, rr) > 0) {
                        ASSERT_EQ(item->rr->ttl, 0u);
                        ASSERT_EQ(!FLAGS_SET(item->flags, DNS_ANSWER_SHARED_OWNER), unique);
                        return;
                }

        log_test_failed("No goodbye for %s in the datagram", dns_resource_record_to_string(rr));
}

/* The next datagram must be a goodbye for exactly 'rr'. */
static void assert_goodbye_sent(ScopeEnv *env, DnsResourceRecord *rr, bool unique) {
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;

        p = recv_mdns_packet(env);
        ASSERT_EQ(dns_answer_size(p->answer), 1u);
        assert_goodbye_for(p, rr, unique);
}

/* The next datagram must carry goodbyes for exactly the 'n' records: the DNS-SD PTRs shared, the others
 * unique. */
static void assert_goodbyes_sent_n(ScopeEnv *env, DnsResourceRecord **rrs, size_t n) {
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;

        p = recv_mdns_packet(env);
        ASSERT_EQ(dns_answer_size(p->answer), n);
        FOREACH_ARRAY(rr, rrs, n)
                assert_goodbye_for(p, *rr, /* unique= */ (*rr)->key->type != DNS_TYPE_PTR);
}

#define assert_goodbyes_sent(env, ...)                                                  \
        assert_goodbyes_sent_n(env, (DnsResourceRecord*[]) { __VA_ARGS__ },             \
                               ELEMENTSOF(((DnsResourceRecord*[]) { __VA_ARGS__ })))

static void cache_put_from(DnsScope *scope, DnsResourceRecord *rr, const union in_addr_union *owner) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;

        answer = dns_answer_new(1);
        ASSERT_NOT_NULL(answer);
        ASSERT_OK(dns_answer_add(answer, rr, /* ifindex= */ 0, DNS_ANSWER_CACHEABLE, /* rrsig= */ NULL));

        ASSERT_OK(dns_cache_put(&scope->cache, DNS_CACHE_MODE_YES, scope->protocol, rr->key,
                                DNS_RCODE_SUCCESS, answer, /* full_packet= */ NULL, /* query_flags= */ 0,
                                DNSSEC_UNSIGNED, /* nsec_ttl= */ UINT32_MAX, AF_INET, owner,
                                /* stale_retention_usec= */ 0));
}

/* Builds a reply carrying the specified record, as received from the specified sender. */
static DnsPacket* make_reply(DnsProtocol protocol, DnsResourceRecord *rr, const union in_addr_union *sender) {
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;

        assert(sender);

        ASSERT_OK(dns_packet_new(&p, protocol, /* min_alloc_dsize= */ 0, DNS_PACKET_SIZE_MAX));

        /* mDNS replies are authoritative, LLMNR replies must not carry the "C" bit (which is the AA bit) */
        DNS_PACKET_HEADER(p)->flags = htobe16(DNS_PACKET_MAKE_FLAGS(
                                                              1 /* qr */,
                                                              0 /* opcode */,
                                                              protocol == DNS_PROTOCOL_MDNS /* aa */,
                                                              0 /* tc */,
                                                              0 /* rd */,
                                                              0 /* ra */,
                                                              0 /* ad */,
                                                              0 /* cd */,
                                                              DNS_RCODE_SUCCESS));
        ASSERT_OK(dns_packet_append_rr(p, rr, /* flags= */ 0, /* start= */ NULL, /* rdata_start= */ NULL));
        DNS_PACKET_HEADER(p)->ancount = htobe16(1);

        p->family = AF_INET;
        p->sender = *sender;

        return TAKE_PTR(p);
}

/* ================================================================
 * dns_scope_check_conflicts()
 * ================================================================ */

/* Two responders answer for the same name with different data: the first answer is cached, the second
 * one is checked for conflicts against it. */
static void check_conflicts_between_two_responders(ScopeEnv *env) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *cached = NULL, *received = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        union in_addr_union first = { .in.s_addr = htobe32(0xc0000201) },  /* 192.0.2.1 */
                            second = { .in.s_addr = htobe32(0xc0000202) }; /* 192.0.2.2 */

        assert(env);

        cached = a_rr("host.local", 0xc0000264);   /* 192.0.2.100 */
        received = a_rr("host.local", 0xc0000265); /* 192.0.2.101 */

        cache_put_from(&env->scope, cached, &first);
        ASSERT_EQ(dns_cache_size(&env->scope.cache), 1u);
        ASSERT_OK_POSITIVE(dns_cache_check_conflicts(&env->scope.cache, received, AF_INET, &second));

        p = make_reply(env->scope.protocol, received, &second);
        dns_scope_check_conflicts(&env->scope, p);
}

TEST(dns_scope_check_conflicts_llmnr_sends_advisory) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *expected = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *sent = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_LLMNR);
        check_conflicts_between_two_responders(&env);

        /* LLMNR announces the conflict with a query that has the "C" bit set */
        ASSERT_EQ(ordered_hashmap_size(env.scope.conflict_queue), 1u);
        ASSERT_NOT_NULL(env.scope.conflict_event_source);

        ASSERT_OK(sd_event_source_set_time(env.scope.conflict_event_source, /* usec= */ 0));
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, /* timeout= */ 0));
        ASSERT_OK(dns_packet_new(&sent, DNS_PROTOCOL_LLMNR, DNS_PACKET_SIZE_MAX, DNS_PACKET_SIZE_MAX));
        ssize_t n = ASSERT_OK_ERRNO(recv(env.sockets[1], DNS_PACKET_DATA(sent), sent->allocated, MSG_DONTWAIT));
        ASSERT_GE(n, (ssize_t) DNS_PACKET_HEADER_SIZE);
        sent->size = (size_t) n;
        assert_no_packet(&env);
        ASSERT_EQ(DNS_PACKET_QR(sent), 0);
        ASSERT_EQ(DNS_PACKET_LLMNR_C(sent), 1);
        ASSERT_EQ(DNS_PACKET_QDCOUNT(sent), 1);
        ASSERT_EQ(DNS_PACKET_ANCOUNT(sent), 0);
        ASSERT_EQ(DNS_PACKET_NSCOUNT(sent), 0);
        ASSERT_EQ(DNS_PACKET_ARCOUNT(sent), 1);
        ASSERT_OK(dns_packet_extract(sent));
        expected = a_rr("host.local", 0xc0000265);
        ASSERT_EQ(dns_question_size(sent->question), 1u);
        ASSERT_OK_POSITIVE(dns_question_contains_key(sent->question, expected->key));
        ASSERT_EQ(dns_answer_size(sent->answer), 1u);
        ASSERT_TRUE(dns_answer_contains(sent->answer, expected));
        ASSERT_TRUE(ordered_hashmap_isempty(env.scope.conflict_queue));
        ASSERT_NULL(env.scope.conflict_event_source);
}

/* RFC 6762 section 8.4: withdrawing one record of a unique RRSet, e.g. one of several TXT records of a
 * service, sends no goodbye while the zone holds the others. Their next announcement drops it from peer
 * caches, whereas a goodbye would need the cache-flush bit, which would drop them too. */
TEST(dns_scope_withdraw_rrs_part_of_a_unique_rrset) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *kept = NULL, *dropped = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *first = NULL, *last = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        kept = a_rr("host.local", 0xc0000201);
        dropped = a_rr("host.local", 0xc0000202);
        ASSERT_OK(dns_zone_put(&env.scope.zone, &env.scope, kept, /* probe= */ false));
        ASSERT_OK(dns_zone_put(&env.scope.zone, &env.scope, dropped, /* probe= */ false));

        ASSERT_OK(dns_answer_add_extend(&first, dropped, /* ifindex= */ 0, /* flags= */ 0,
                                        /* rrsig= */ NULL));
        dns_scope_withdraw_rrs(&env.scope, first);
        assert_no_packet(&env);
        ASSERT_NULL(dns_zone_get(&env.scope.zone, dropped));
        ASSERT_NOT_NULL(dns_zone_get(&env.scope.zone, kept));

        /* The last one of the set does get its goodbye. */
        ASSERT_OK(dns_answer_add_extend(&last, kept, /* ifindex= */ 0, /* flags= */ 0, /* rrsig= */ NULL));
        dns_scope_withdraw_rrs(&env.scope, last);
        assert_goodbye_sent(&env, kept, /* unique= */ true);
        assert_no_packet(&env);
        ASSERT_NULL(dns_zone_get(&env.scope.zone, kept));
}

static void withdraw_one(ScopeEnv *env, DnsResourceRecord *rr) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *a = NULL;

        ASSERT_OK(dns_answer_add_extend(&a, rr, /* ifindex= */ 0, /* flags= */ 0, /* rrsig= */ NULL));
        dns_scope_withdraw_rrs(&env->scope, a);
        ASSERT_NULL(dns_zone_get(&env->scope.zone, rr));
}

/* A shared record, e.g. one instance's PTR among those of its type, carries no cache-flush bit: it gets its
 * goodbye while the others stay, which leaves them in peer caches. */
TEST(dns_scope_withdraw_rrs_part_of_a_shared_rrset) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr_a = NULL, *ptr_b = NULL, *srv_a = NULL,
                *srv_b = NULL;
        DnsResourceRecord *rr;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        ptr_a = ptr_rr("_http._tcp.local", "a._http._tcp.local");
        ptr_b = ptr_rr("_http._tcp.local", "b._http._tcp.local");
        srv_a = srv_rr("a._http._tcp.local");
        srv_b = srv_rr("b._http._tcp.local");
        FOREACH_ARGUMENT(rr, ptr_a, ptr_b, srv_a, srv_b)
                ASSERT_OK(dns_zone_put(&env.scope.zone, &env.scope, rr, /* probe= */ false));

        withdraw_one(&env, ptr_a);
        assert_goodbye_sent(&env, ptr_a, /* unique= */ false);
        assert_no_packet(&env);
        ASSERT_NOT_NULL(dns_zone_get(&env.scope.zone, ptr_b));
}

/* A goodbye goes only for what this host stands behind: none for a record still probing or lost to a
 * conflict, nor for a PTR to such a record, which the winner publishes too (RFC 6762 sections 8.1 and 9).
 * A record being re-verified does get one: it was announced before. */
TEST(dns_scope_withdraw_rrs_only_established_records) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = NULL, *lost = NULL, *probing = NULL,
                *verifying = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        ptr = ptr_rr("_http._tcp.local", "lost._http._tcp.local");
        lost = srv_rr("lost._http._tcp.local");
        probing = a_rr("probing.local", 0xc0000203);
        verifying = a_rr("verifying.local", 0xc0000204);
        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, lost, DNS_ZONE_ITEM_WITHDRAWN);
        zone_put_in_state(&env, probing, DNS_ZONE_ITEM_PROBING);
        zone_put_in_state(&env, verifying, DNS_ZONE_ITEM_VERIFYING);

        withdraw_one(&env, ptr);
        withdraw_one(&env, lost);
        withdraw_one(&env, probing);
        assert_no_packet(&env);

        withdraw_one(&env, verifying);
        assert_goodbye_sent(&env, verifying, /* unique= */ true);
}

TEST(dns_scope_check_conflicts_mdns_no_advisory) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        check_conflicts_between_two_responders(&env);

        /* mDNS has no such advisory, differing answers from several responders are not our business */
        ASSERT_TRUE(ordered_hashmap_isempty(env.scope.conflict_queue));
        ASSERT_NULL(env.scope.conflict_event_source);
        ASSERT_OK(sd_event_run(env.manager.event, /* timeout= */ 0));
        assert_no_packet(&env);
}

TEST(dns_scope_check_conflicts_mdns_nsec_no_advisory) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *cached = NULL, *received = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        union in_addr_union first = { .in.s_addr = htobe32(0xc0000201) },
                            second = { .in.s_addr = htobe32(0xc0000202) };

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        cached = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_NSEC, "host.local");
        ASSERT_NOT_NULL(cached);
        cached->ttl = 120;
        cached->nsec.next_domain_name = strdup("host.local");
        ASSERT_NOT_NULL(cached->nsec.next_domain_name);
        cached->nsec.types = bitmap_new();
        ASSERT_NOT_NULL(cached->nsec.types);
        ASSERT_OK(bitmap_set(cached->nsec.types, DNS_TYPE_AAAA));

        received = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_NSEC, "host.local");
        ASSERT_NOT_NULL(received);
        received->ttl = 120;
        received->nsec.next_domain_name = strdup("host.local");
        ASSERT_NOT_NULL(received->nsec.next_domain_name);
        received->nsec.types = bitmap_new();
        ASSERT_NOT_NULL(received->nsec.types);
        ASSERT_OK(bitmap_set(received->nsec.types, DNS_TYPE_AAAA));
        ASSERT_OK(bitmap_set(received->nsec.types, DNS_TYPE_A));

        cache_put_from(&env.scope, cached, &first);
        ASSERT_OK_POSITIVE(dns_cache_check_conflicts(&env.scope.cache, received, AF_INET, &second));
        p = make_reply(DNS_PROTOCOL_MDNS, received, &second);
        dns_scope_check_conflicts(&env.scope, p);
        ASSERT_TRUE(ordered_hashmap_isempty(env.scope.conflict_queue));
        ASSERT_NULL(env.scope.conflict_event_source);
        ASSERT_OK(sd_event_run(env.manager.event, /* timeout= */ 0));
        assert_no_packet(&env);
}

TEST(dns_scope_check_conflicts_mdns_own_record) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *own = NULL, *received = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        union in_addr_union sender = { .in.s_addr = htobe32(0xc0000202) };
        DnsTransaction *t;
        DnsZoneItem *item;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        own = a_rr("host.local", 0xc0000264);
        received = a_rr("host.local", 0xc0000265);
        ASSERT_OK(dns_zone_put(&env.scope.zone, &env.scope, own, /* probe= */ false));
        item = dns_zone_get(&env.scope.zone, own);
        ASSERT_NOT_NULL(item);
        ASSERT_EQ((int) item->state, DNS_ZONE_ITEM_ESTABLISHED);

        /* Reuse a pending probe so verification does not need real sockets or multicast membership. */
        key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_ANY, "host.local");
        ASSERT_NOT_NULL(key);
        ASSERT_OK(dns_transaction_new(&t, &env.scope, key, /* bypass= */ NULL,
                                      SD_RESOLVED_NO_CACHE|SD_RESOLVED_NO_ZONE));
        t->state = DNS_TRANSACTION_PENDING;

        p = make_reply(DNS_PROTOCOL_MDNS, own, &sender);
        dns_scope_check_conflicts(&env.scope, p);
        ASSERT_EQ((int) item->state, DNS_ZONE_ITEM_ESTABLISHED);
        ASSERT_NULL(item->probe_transaction);

        p = dns_packet_unref(p);
        p = make_reply(DNS_PROTOCOL_MDNS, received, &sender);
        dns_scope_check_conflicts(&env.scope, p);
        ASSERT_EQ((int) item->state, DNS_ZONE_ITEM_VERIFYING);
        ASSERT_PTR_EQ(item->probe_transaction, t);
        ASSERT_TRUE(t->probing);
        ASSERT_TRUE(ordered_hashmap_isempty(env.scope.conflict_queue));
        ASSERT_NULL(env.scope.conflict_event_source);
}

/* A service whose records failed to render, e.g. after a hostname change made its name too long, has none:
 * adding the services to a scope, and a conflict on a name, must skip it rather than crash. */
TEST(dnssd_service_without_records) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        DnssdRegisteredService s = {
                .id = (char*) "norecords",
                .manager = &env.manager,
        };

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        ASSERT_OK(hashmap_ensure_put(&env.manager.dnssd_registered_services, &string_hash_ops, s.id, &s));

        ASSERT_OK(dns_scope_add_dnssd_registered_services(&env.scope));
        ASSERT_TRUE(dns_zone_is_empty(&env.scope.zone));
        ASSERT_OK(dnssd_signal_conflict(&env.manager, "printer._http._tcp.local"));
        ASSERT_FALSE(s.withdrawn);

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
}

/* A goodbye leaves out the host's own records, as the host outlives its resolver, and records still
 * probing. Those alone make no goodbye. */
TEST(dns_scope_shutdown_goodbye) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *host = NULL, *reverse = NULL, *srv = NULL,
                *probing = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        host = a_rr("host.local", 0xc0000201);
        reverse = ptr_rr("1.2.0.192.in-addr.arpa", "host.local");
        srv = srv_rr("a._http._tcp.local");
        probing = srv_rr("b._http._tcp.local");

        zone_put_host_record(&env, host);
        zone_put_host_record(&env, reverse);
        zone_put_in_state(&env, probing, DNS_ZONE_ITEM_PROBING);
        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ true));
        assert_no_packet(&env);

        zone_put_in_state(&env, srv, DNS_ZONE_ITEM_ESTABLISHED);
        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ true));
        assert_goodbye_sent(&env, srv, /* unique= */ true);
        assert_no_packet(&env);

        /* A goodbye arms no second announcement. */
        ASSERT_NULL(env.scope.announce_event_source);
}

/* A PTR goes only with its target: none for an instance that lost its name, whose PTR the winner publishes
 * too, and none for its type's enumeration PTR while no other instance of the type is left. The enumeration
 * PTR goes with any instance of the type that goes, also when the zone lists a lost one first. */
TEST(dns_scope_goodbye_ptr_only_with_its_target) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *types = NULL, *ptr = NULL, *srv = NULL,
                *ptr_b = NULL, *srv_b = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        types = ptr_rr("_services._dns-sd._udp.local", "_http._tcp.local");
        ptr = ptr_rr("_http._tcp.local", "a._http._tcp.local");
        srv = srv_rr("a._http._tcp.local");
        ptr_b = ptr_rr("_http._tcp.local", "b._http._tcp.local");
        srv_b = srv_rr("b._http._tcp.local");
        zone_put_in_state(&env, types, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, srv, DNS_ZONE_ITEM_WITHDRAWN);

        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ true));
        assert_no_packet(&env);

        /* With the instance established, all three go, but nothing of another instance that lost its
         * name, put last so that the zone lists it first. */
        zone_put_in_state(&env, ptr_b, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, srv_b, DNS_ZONE_ITEM_WITHDRAWN);
        dns_zone_get(&env.scope.zone, srv)->state = DNS_ZONE_ITEM_ESTABLISHED;
        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ true));
        p = recv_mdns_packet(&env);
        ASSERT_EQ(dns_answer_size(p->answer), 3u);
        assert_goodbye_for(p, types, /* unique= */ false);
        assert_goodbye_for(p, ptr, /* unique= */ false);
        assert_goodbye_for(p, srv, /* unique= */ true);
        assert_no_packet(&env);

        /* So do they with an instance being re-verified, e.g. right after a reload: it was announced
         * before. */
        p = dns_packet_unref(p);
        dns_zone_get(&env.scope.zone, srv)->state = DNS_ZONE_ITEM_VERIFYING;
        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ true));
        p = recv_mdns_packet(&env);
        ASSERT_EQ(dns_answer_size(p->answer), 3u);
        assert_goodbye_for(p, types, /* unique= */ false);
        assert_goodbye_for(p, ptr, /* unique= */ false);
        assert_no_packet(&env);

        /* An announcement still leaves it out until it is verified. */
        p = dns_packet_unref(p);
        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ false));
        p = recv_mdns_packet(&env);
        ASSERT_TRUE(dns_answer_contains(p->answer, ptr));
        ASSERT_FALSE(dns_answer_contains(p->answer, srv));
        assert_no_packet(&env);
}

/* Nor does anything at a name that lost a conflict while part of it is still established, e.g. the TXT of
 * an instance whose SRV alone probed again, after a reload changed the port, and lost: the name is the
 * winner's now, and so are the PTRs to it. */
TEST(dns_scope_goodbye_leaves_out_a_name_that_lost) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *types = NULL, *ptr = NULL, *srv = NULL,
                *txt = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        types = ptr_rr("_services._dns-sd._udp.local", "_http._tcp.local");
        ptr = ptr_rr("_http._tcp.local", "printer._http._tcp.local");
        srv = srv_rr("printer._http._tcp.local");
        ASSERT_NOT_NULL(txt = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_TXT,
                                                           "printer._http._tcp.local"));
        txt->ttl = 120;
        ASSERT_OK(dns_txt_item_new_empty(&txt->txt.items));
        zone_put_in_state(&env, types, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, srv, DNS_ZONE_ITEM_WITHDRAWN);
        zone_put_in_state(&env, txt, DNS_ZONE_ITEM_ESTABLISHED);

        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ true));
        assert_no_packet(&env);
}

/* The shutdown goodbye does not wait for a probe still under way, e.g. of a service registered a moment ago:
 * it carries only records that passed probing, and holding it back would leave them in peer caches for their
 * full TTL. Nor does it add the type enumeration PTRs that an announcement adds, which carry a positive
 * TTL. */
TEST(dns_scope_shutdown_goodbye_does_not_wait_for_probes) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = NULL, *srv = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        DnsTransaction *t;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        ptr = ptr_rr("_http._tcp.local", "a._http._tcp.local");
        srv = srv_rr("a._http._tcp.local");
        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, srv, DNS_ZONE_ITEM_ESTABLISHED);

        ASSERT_NOT_NULL(key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_ANY, "b._http._tcp.local"));
        ASSERT_OK(dns_transaction_new(&t, &env.scope, key, /* bypass= */ NULL,
                                      SD_RESOLVED_NO_CACHE|SD_RESOLVED_NO_ZONE));
        t->probing = true;
        t->state = DNS_TRANSACTION_PENDING;

        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ true));
        p = recv_mdns_packet(&env);
        ASSERT_EQ(dns_answer_size(p->answer), 2u);
        assert_goodbye_for(p, ptr, /* unique= */ false);
        assert_goodbye_for(p, srv, /* unique= */ true);
        assert_no_packet(&env);
}

/* An exit sends the goodbyes, on every mDNS scope, from the exit handler, which the exiting event loop runs
 * before it finishes, so that they still go out, and without the host's own records. */
TEST(on_mdns_exit) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *host = NULL, *srv = NULL;
        DnssdRegisteredService s = {
                .id = (char*) "printer",
                .manager = &env.manager,
        };

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        Link other_link = {
                .manager = &env.manager,
                .ifindex = 2,
        };
        DnsScope other = {
                .manager = &env.manager,
                .link = &other_link,
                .protocol = DNS_PROTOCOL_MDNS,
                .family = AF_INET,
                .cache.cache_max = DEFAULT_CACHE_MAX,
        };
        LIST_PREPEND(scopes, env.manager.dns_scopes, &other);
        LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
        host = a_rr("host.local", 0xc0000201);
        s.srv_rr = srv = srv_rr("printer._http._tcp.local");
        ASSERT_OK(hashmap_ensure_put(&env.manager.dnssd_registered_services, &string_hash_ops, s.id, &s));
        zone_put_host_record(&env, host);
        zone_put_in_state(&env, srv, DNS_ZONE_ITEM_ESTABLISHED);
        ASSERT_OK(dns_zone_put(&other.zone, &other, srv, /* probe= */ false));

        /* Registered as manager_new() does, and run by the loop on its way out. */
        ASSERT_OK(sd_event_add_exit(env.manager.event, /* ret= */ NULL, on_mdns_exit, &env.manager));
        ASSERT_OK(sd_event_exit(env.manager.event, /* code= */ 0));
        ASSERT_OK(sd_event_loop(env.manager.event));
        ASSERT_EQ(sd_event_get_state(env.manager.event), SD_EVENT_FINISHED);
        assert_goodbye_sent(&env, srv, /* unique= */ true);
        assert_goodbye_sent(&env, srv, /* unique= */ true);
        assert_no_packet(&env);

        dns_zone_flush(&other.zone);
        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &other);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}


/* A service of type _http._tcp registered via D-Bus, with its records rendered. */
static DnssdRegisteredService* service_new(Manager *m, const char *name, uint16_t port) {
        DnssdRegisteredService *s;
        DnssdTxtData *txt;

        ASSERT_NOT_NULL(s = new0(DnssdRegisteredService, 1));
        ASSERT_NOT_NULL(s->id = strdup(name));
        ASSERT_NOT_NULL(s->name_template = strdup(name));
        ASSERT_NOT_NULL(s->type = strdup("_http._tcp"));
        s->port = port;
        s->config_source = RESOLVE_CONFIG_SOURCE_DBUS;
        ASSERT_NOT_NULL(txt = new0(DnssdTxtData, 1));
        ASSERT_OK(dns_txt_item_new_empty(&txt->txts));
        LIST_PREPEND(items, s->txt_data_items, txt);
        s->manager = m;
        ASSERT_OK(hashmap_ensure_put(&m->dnssd_registered_services, &dnssd_registered_service_hash_ops,
                                     s->id, s));
        ASSERT_OK(dnssd_update_rrs(s));

        return s;
}

/* A unique record that a remaining service publishes with other data, e.g. an SRV with a new port after a
 * reload, leaves the zones without a goodbye: the new record's announcement flushes it from peer caches
 * (RFC 6762 section 8.4). It leaves every zone that holds it, and the scopes that held it, but no others,
 * owe that announcement. A record no service publishes any more still gets its goodbye. */
TEST(dnssd_withdraw_filtered_changed_unique_record) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *old_srv = NULL, *gone = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *candidates = NULL;
        DnsResourceRecord *rr;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        Link other_link = {
                .manager = &env.manager,
                .ifindex = 2,
        }, unrelated_link = {
                .manager = &env.manager,
                .ifindex = 3,
        };
        DnsScope other = {
                .manager = &env.manager,
                .link = &other_link,
                .protocol = DNS_PROTOCOL_MDNS,
                .family = AF_INET,
                .cache.cache_max = DEFAULT_CACHE_MAX,
                .announced = true,
        }, unrelated = {
                .manager = &env.manager,
                .link = &unrelated_link,
                .protocol = DNS_PROTOCOL_MDNS,
                .family = AF_INET,
                .cache.cache_max = DEFAULT_CACHE_MAX,
                .announced = true,
        };
        LIST_PREPEND(scopes, env.manager.dns_scopes, &unrelated);
        LIST_PREPEND(scopes, env.manager.dns_scopes, &other);
        LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));

        /* The service as the reload loads it, on port 81 now. */
        service_new(&env.manager, "a", 81);

        old_srv = srv_rr("a._http._tcp.local");
        gone = srv_rr("b._http._tcp.local");
        FOREACH_ARGUMENT(rr, old_srv, gone) {
                ASSERT_OK(dns_zone_put(&env.scope.zone, &env.scope, rr, /* probe= */ false));
                ASSERT_OK(dns_answer_add_extend(&candidates, rr, /* ifindex= */ 0, /* flags= */ 0,
                                                /* rrsig= */ NULL));
        }
        ASSERT_OK(dns_zone_put(&other.zone, &other, old_srv, /* probe= */ false));
        env.scope.announced = true;

        ASSERT_OK(dnssd_withdraw_filtered(&env.manager, candidates, /* except= */ NULL));
        ASSERT_NULL(dns_zone_get(&env.scope.zone, old_srv));
        ASSERT_NULL(dns_zone_get(&env.scope.zone, gone));
        ASSERT_NULL(dns_zone_get(&other.zone, old_srv));
        assert_goodbye_sent(&env, gone, /* unique= */ true);
        assert_no_packet(&env);
        ASSERT_FALSE(env.scope.announced);
        ASSERT_FALSE(other.announced);
        ASSERT_TRUE(unrelated.announced);

        dns_zone_flush(&other.zone);
        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &unrelated);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &other);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* A reload that gives a service another port and TXT, and drops its subtype: the old SRV and TXT leave
 * without a goodbye, as new data replaces them, and the new data is to be announced. The subtype PTR,
 * which nothing replaces, gets its goodbye, judged with its target still in the zone. */
TEST(dnssd_withdraw_filtered_dropped_subtype) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *types = NULL, *ptr = NULL, *sub_ptr = NULL,
                *srv = NULL, *txt = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *old = NULL;
        DnssdRegisteredService *s;
        DnsResourceRecord *rr;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));

        s = service_new(&env.manager, "printer", 631);
        s->config_source = RESOLVE_CONFIG_SOURCE_FILE;
        ASSERT_NOT_NULL(s->subtype = strdup("_universal"));
        ASSERT_OK(dnssd_update_rrs(s));
        types = ptr_rr("_services._dns-sd._udp.local", "_http._tcp.local");
        ptr = dns_resource_record_ref(s->ptr_rr);
        sub_ptr = dns_resource_record_ref(s->sub_ptr_rr);
        srv = dns_resource_record_ref(s->srv_rr);
        txt = dns_resource_record_ref(s->txt_data_items->rr);
        FOREACH_ARGUMENT(rr, types, ptr, sub_ptr, srv, txt)
                zone_put_in_state(&env, rr, DNS_ZONE_ITEM_ESTABLISHED);
        env.scope.announced = true;

        dnssd_snapshot_file_service_rrs(&env.manager, &old);
        ASSERT_EQ(dns_answer_size(old), 5u);

        /* What the reload loads anew. */
        s->subtype = mfree(s->subtype);
        s->port = 632;
        dns_txt_item_free_all(s->txt_data_items->txts);
        ASSERT_OK(dnssd_txt_item_new_from_data("k", "v", 1, &s->txt_data_items->txts));
        ASSERT_OK(dnssd_update_rrs(s));

        ASSERT_OK(dnssd_withdraw_filtered(&env.manager, old, /* except= */ NULL));
        assert_goodbye_sent(&env, sub_ptr, /* unique= */ false);
        assert_no_packet(&env);
        FOREACH_ARGUMENT(rr, sub_ptr, srv, txt)
                ASSERT_NULL(dns_zone_get(&env.scope.zone, rr));
        FOREACH_ARGUMENT(rr, types, ptr)
                ASSERT_NOT_NULL(dns_zone_get(&env.scope.zone, rr));
        ASSERT_FALSE(env.scope.announced);

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* A reload loads a service renamed after a conflict anew, under the name its file configures: it gets its
 * new name back, as long as the file still configures the same one. */
TEST(dnssd_renamed_names_survive_a_reload) {
        _cleanup_hashmap_free_ Hashmap *renamed = NULL;
        Manager manager = {
                .mdns_hostname = (char*) "host.local",
        };
        DnssdRegisteredService *s;

        s = service_new(&manager, "printer", 631);
        s->config_source = RESOLVE_CONFIG_SOURCE_FILE;
        ASSERT_NOT_NULL(s->config_name_template = strdup("printer"));
        ASSERT_OK(free_and_strdup(&s->name_template, "printer2"));
        dnssd_snapshot_renamed_names(&manager, &renamed);
        dnssd_registered_service_free(s);

        s = service_new(&manager, "printer", 631);
        s->config_source = RESOLVE_CONFIG_SOURCE_FILE;
        ASSERT_NOT_NULL(s->config_name_template = strdup("printer"));
        dnssd_restore_renamed_names(&manager, renamed);
        ASSERT_STREQ(s->name_template, "printer2");
        ASSERT_STREQ(dns_resource_key_name(s->srv_rr->key), "printer2._http._tcp.local");
        dnssd_registered_service_free(s);

        /* A file that configures another name now gets that one. */
        s = service_new(&manager, "printer", 631);
        s->config_source = RESOLVE_CONFIG_SOURCE_FILE;
        ASSERT_NOT_NULL(s->config_name_template = strdup("scanner"));
        ASSERT_OK(free_and_strdup(&s->name_template, "scanner"));
        dnssd_restore_renamed_names(&manager, renamed);
        ASSERT_STREQ(s->name_template, "scanner");
        dnssd_registered_service_free(s);

        manager.dnssd_registered_services = hashmap_free(manager.dnssd_registered_services);
}

/* A reload notes the records of the services its files configure, their types' enumeration PTRs included, to
 * withdraw those that do not come back. A service registered via D-Bus stays, and so do its records. A
 * service whose records failed to render, e.g. as its file configures a name with an invalid escape, adds
 * none, rather than crash. */
TEST(dnssd_snapshot_file_service_rrs) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *snapshot = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *types = NULL;
        Manager manager = {
                .mdns_hostname = (char*) "host.local",
        };
        DnssdRegisteredService *file, *bus, *norecords;

        file = service_new(&manager, "printer", 631);
        file->config_source = RESOLVE_CONFIG_SOURCE_FILE;
        bus = service_new(&manager, "scanner", 80);
        norecords = service_new(&manager, "fax", 9100);
        norecords->config_source = RESOLVE_CONFIG_SOURCE_FILE;
        norecords->ptr_rr = dns_resource_record_unref(norecords->ptr_rr);
        norecords->srv_rr = dns_resource_record_unref(norecords->srv_rr);
        norecords->txt_data_items->rr = dns_resource_record_unref(norecords->txt_data_items->rr);
        types = ptr_rr("_services._dns-sd._udp.local", "_http._tcp.local");

        dnssd_snapshot_file_service_rrs(&manager, &snapshot);
        ASSERT_EQ(dns_answer_size(snapshot), 4u);
        ASSERT_TRUE(dns_answer_contains(snapshot, types));
        ASSERT_TRUE(dns_answer_contains(snapshot, file->ptr_rr));
        ASSERT_TRUE(dns_answer_contains(snapshot, file->srv_rr));
        ASSERT_TRUE(dns_answer_contains(snapshot, file->txt_data_items->rr));
        ASSERT_FALSE(dns_answer_contains(snapshot, bus->srv_rr));

        manager.dnssd_registered_services = hashmap_free(manager.dnssd_registered_services);
}

/* The goodbyes are picked before anything leaves the zone: a PTR withdrawn along with its target gets its
 * goodbye even if the target comes first. */
TEST(dns_scope_withdraw_rrs_ptr_with_its_target) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = NULL, *srv = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *candidates = NULL;
        DnsResourceRecord *rr;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        ptr = ptr_rr("_http._tcp.local", "a._http._tcp.local");
        srv = srv_rr("a._http._tcp.local");
        FOREACH_ARGUMENT(rr, ptr, srv)
                ASSERT_OK(dns_zone_put(&env.scope.zone, &env.scope, rr, /* probe= */ false));
        FOREACH_ARGUMENT(rr, srv, ptr)
                ASSERT_OK(dns_answer_add_extend(&candidates, rr, /* ifindex= */ 0, /* flags= */ 0,
                                                /* rrsig= */ NULL));

        dns_scope_withdraw_rrs(&env.scope, candidates);
        assert_goodbyes_sent(&env, srv, ptr);
        assert_no_packet(&env);
        ASSERT_TRUE(dns_zone_is_empty(&env.scope.zone));
}

/* UnregisterService() of the last service of its type: in one datagram, its records and the type's
 * enumeration PTR (RFC 6763 section 9) leave the zone with a goodbye, the PTRs without the cache-flush bit.
 * A service of the type whose records failed to render publishes nothing, the type included. Withdrawing
 * what is gone already sends nothing, and neither does unregistering the service without records, which
 * must not crash either. */
TEST(dnssd_unregister_last_of_its_type) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *types = NULL, *ptr = NULL, *sub_ptr = NULL,
                *srv = NULL, *txt = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *gone = NULL;
        DnssdRegisteredService *s, *norecords;
        DnsResourceRecord *rr;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));

        s = service_new(&env.manager, "printer", 631);
        ASSERT_NOT_NULL(s->subtype = strdup("_universal"));
        ASSERT_OK(dnssd_update_rrs(s));
        types = ptr_rr("_services._dns-sd._udp.local", "_http._tcp.local");
        ptr = dns_resource_record_ref(s->ptr_rr);
        sub_ptr = dns_resource_record_ref(s->sub_ptr_rr);
        srv = dns_resource_record_ref(s->srv_rr);
        txt = dns_resource_record_ref(s->txt_data_items->rr);
        FOREACH_ARGUMENT(rr, types, ptr, sub_ptr, srv, txt)
                zone_put_in_state(&env, rr, DNS_ZONE_ITEM_ESTABLISHED);

        norecords = service_new(&env.manager, "scanner", 80);
        norecords->ptr_rr = dns_resource_record_unref(norecords->ptr_rr);
        norecords->srv_rr = dns_resource_record_unref(norecords->srv_rr);
        norecords->txt_data_items->rr = dns_resource_record_unref(norecords->txt_data_items->rr);

        dnssd_registered_service_unregister(s);
        assert_goodbyes_sent(&env, types, ptr, sub_ptr, srv, txt);
        assert_no_packet(&env);
        ASSERT_TRUE(dns_zone_is_empty(&env.scope.zone));

        ASSERT_OK(dns_answer_add_extend(&gone, srv, /* ifindex= */ 0, /* flags= */ 0, /* rrsig= */ NULL));
        ASSERT_OK(dnssd_withdraw_filtered(&env.manager, gone, /* except= */ NULL));
        assert_no_packet(&env);

        dnssd_registered_service_unregister(norecords);
        assert_no_packet(&env);
        ASSERT_TRUE(hashmap_isempty(env.manager.dnssd_registered_services));

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* UnregisterService() of one of two services of a type: its PTR gets its goodbye, without the cache-flush
 * bit, which would evict the other service's PTR from peer caches, although the zone still holds the other
 * PTR under the same name. The type's enumeration PTR stays, as the other service still publishes it, and
 * so do that service's records, which are not announced again. */
TEST(dnssd_unregister_one_of_two_of_a_type) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *types = NULL, *ptr = NULL, *srv = NULL,
                *txt = NULL;
        DnssdRegisteredService *a, *b;
        DnsResourceRecord *rr;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        env.manager.mdns_support = env.link.mdns_support = RESOLVE_SUPPORT_YES;
        LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));

        a = service_new(&env.manager, "printer", 631);
        b = service_new(&env.manager, "scanner", 80);
        types = ptr_rr("_services._dns-sd._udp.local", "_http._tcp.local");
        ptr = dns_resource_record_ref(a->ptr_rr);
        srv = dns_resource_record_ref(a->srv_rr);
        txt = dns_resource_record_ref(a->txt_data_items->rr);
        FOREACH_ARGUMENT(rr, types, ptr, srv, txt, b->ptr_rr, b->srv_rr, b->txt_data_items->rr)
                zone_put_in_state(&env, rr, DNS_ZONE_ITEM_ESTABLISHED);
        env.scope.announced = true;

        dnssd_registered_service_unregister(a);
        assert_goodbyes_sent(&env, ptr, srv, txt);
        assert_no_packet(&env);
        FOREACH_ARGUMENT(rr, types, b->ptr_rr, b->srv_rr, b->txt_data_items->rr)
                ASSERT_NOT_NULL(dns_zone_get(&env.scope.zone, rr));

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* A service unregistered after a peer won its name gets no goodbye: the name is the winner's now, and so is
 * the same PTR, so a goodbye would drop the winner's records from peer caches. */
TEST(dnssd_unregister_after_a_lost_conflict) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        DnssdRegisteredService *s;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        env.manager.mdns_support = env.link.mdns_support = RESOLVE_SUPPORT_YES;
        LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));

        s = service_new(&env.manager, "printer", 631);
        zone_put_in_state(&env, s->ptr_rr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, s->srv_rr, DNS_ZONE_ITEM_WITHDRAWN);
        zone_put_in_state(&env, s->txt_data_items->rr, DNS_ZONE_ITEM_WITHDRAWN);
        s->withdrawn = true;

        dnssd_registered_service_unregister(s);
        assert_no_packet(&env);
        ASSERT_TRUE(dns_zone_is_empty(&env.scope.zone));

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* UnregisterService() withdraws the service on every mDNS scope that holds its records, each with a goodbye
 * of its own, and takes them out of every zone. */
TEST(dnssd_unregister_withdraws_on_every_scope) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *srv = NULL;
        DnssdRegisteredService *s;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        Link other_link = {
                .manager = &env.manager,
                .ifindex = 2,
        };
        DnsScope other = {
                .manager = &env.manager,
                .link = &other_link,
                .protocol = DNS_PROTOCOL_MDNS,
                .family = AF_INET,
                .cache.cache_max = DEFAULT_CACHE_MAX,
        };
        LIST_PREPEND(scopes, env.manager.dns_scopes, &other);
        LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));

        s = service_new(&env.manager, "printer", 631);
        srv = dns_resource_record_ref(s->srv_rr);
        zone_put_in_state(&env, srv, DNS_ZONE_ITEM_ESTABLISHED);
        ASSERT_OK(dns_zone_put(&other.zone, &other, srv, /* probe= */ false));

        dnssd_registered_service_unregister(s);
        assert_goodbye_sent(&env, srv, /* unique= */ true);
        assert_goodbye_sent(&env, srv, /* unique= */ true);
        assert_no_packet(&env);
        ASSERT_TRUE(dns_zone_is_empty(&env.scope.zone));
        ASSERT_TRUE(dns_zone_is_empty(&other.zone));

        dns_zone_flush(&other.zone);
        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &other);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* A name lost on one address family of a link is lost on the whole link: the record leaves the other
 * family's announcements, answers and goodbyes too, as the winner publishes the name there as well. */
TEST(dns_zone_item_conflict_withdraws_on_the_other_family) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *srv = NULL, *srv_b = NULL, *srv_c = NULL;
        DnsZoneItem *i, *j;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        DnsScope ipv6 = {
                .manager = &env.manager,
                .link = &env.link,
                .protocol = DNS_PROTOCOL_MDNS,
                .family = AF_INET6,
                .cache.cache_max = DEFAULT_CACHE_MAX,
        };
        env.link.mdns_ipv4_scope = &env.scope;
        env.link.mdns_ipv6_scope = &ipv6;

        srv = srv_rr("a._http._tcp.local");
        zone_put_in_state(&env, srv, DNS_ZONE_ITEM_ESTABLISHED);
        ASSERT_OK(dns_zone_put(&ipv6.zone, &ipv6, srv, /* probe= */ false));
        ASSERT_NOT_NULL(i = dns_zone_get(&env.scope.zone, srv));
        ASSERT_NOT_NULL(j = dns_zone_get(&ipv6.zone, srv));

        dns_zone_item_conflict(i);
        ASSERT_EQ((int) i->state, DNS_ZONE_ITEM_WITHDRAWN);
        ASSERT_EQ((int) j->state, DNS_ZONE_ITEM_WITHDRAWN);

        /* A copy still probing stops probing, or the probe's end would establish the lost name again. */
        srv_b = srv_rr("b._http._tcp.local");
        zone_put_in_state(&env, srv_b, DNS_ZONE_ITEM_ESTABLISHED);
        ASSERT_OK(dns_zone_put(&ipv6.zone, &ipv6, srv_b, /* probe= */ true));
        ASSERT_NOT_NULL(j = dns_zone_get(&ipv6.zone, srv_b));
        ASSERT_NOT_NULL(j->probe_transaction);
        dns_zone_item_conflict(dns_zone_get(&env.scope.zone, srv_b));
        ASSERT_EQ((int) j->state, DNS_ZONE_ITEM_WITHDRAWN);
        ASSERT_NULL(j->probe_transaction);

        /* And a name lost on IPv6 is withdrawn on IPv4. */
        srv_c = srv_rr("c._http._tcp.local");
        zone_put_in_state(&env, srv_c, DNS_ZONE_ITEM_ESTABLISHED);
        ASSERT_OK(dns_zone_put(&ipv6.zone, &ipv6, srv_c, /* probe= */ false));
        dns_zone_item_conflict(dns_zone_get(&ipv6.zone, srv_c));
        ASSERT_EQ((int) dns_zone_get(&env.scope.zone, srv_c)->state, DNS_ZONE_ITEM_WITHDRAWN);

        dns_zone_flush(&ipv6.zone);
        while (ipv6.transactions)
                dns_transaction_free(ipv6.transactions);
        hashmap_free(ipv6.transactions_by_key);
        env.link.mdns_ipv4_scope = env.link.mdns_ipv6_scope = NULL;
}

/* A conflict loses the whole name: every record under it is withdrawn, on both address families, e.g. the TXT
 * of an instance whose SRV lost, or it would go on being answered and announced with the cache-flush bit
 * while the rename waits. The PTRs stay, and so do the records under other names. On LLMNR, only the record
 * that lost is withdrawn. */
TEST(dns_zone_item_conflict_withdraws_the_whole_name) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *other = NULL, *a1 = NULL, *a2 = NULL;
        DnsResourceRecord *rr;

        other = srv_rr("scanner._http._tcp.local");
        a1 = a_rr("other", 0xc0000201);
        a2 = a_rr("other", 0xc0000202);

        {
                _cleanup_(scope_env_teardown) ScopeEnv env = {};
                DnssdRegisteredService *s;

                scope_env_setup(&env, DNS_PROTOCOL_MDNS);
                DnsScope ipv6 = {
                        .manager = &env.manager,
                        .link = &env.link,
                        .protocol = DNS_PROTOCOL_MDNS,
                        .family = AF_INET6,
                        .cache.cache_max = DEFAULT_CACHE_MAX,
                };
                env.link.mdns_ipv4_scope = &env.scope;
                env.link.mdns_ipv6_scope = &ipv6;
                ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));

                s = service_new(&env.manager, "printer", 631);
                FOREACH_ARGUMENT(rr, s->ptr_rr, s->srv_rr, s->txt_data_items->rr, other) {
                        zone_put_in_state(&env, rr, DNS_ZONE_ITEM_ESTABLISHED);
                        ASSERT_OK(dns_zone_put(&ipv6.zone, &ipv6, rr, /* probe= */ false));
                }

                dns_zone_item_conflict(dns_zone_get(&env.scope.zone, s->srv_rr));
                ASSERT_TRUE(s->withdrawn);
                FOREACH_ARGUMENT(rr, s->srv_rr, s->txt_data_items->rr) {
                        ASSERT_EQ((int) dns_zone_get(&env.scope.zone, rr)->state, DNS_ZONE_ITEM_WITHDRAWN);
                        ASSERT_EQ((int) dns_zone_get(&ipv6.zone, rr)->state, DNS_ZONE_ITEM_WITHDRAWN);
                }
                FOREACH_ARGUMENT(rr, s->ptr_rr, other) {
                        ASSERT_EQ((int) dns_zone_get(&env.scope.zone, rr)->state, DNS_ZONE_ITEM_ESTABLISHED);
                        ASSERT_EQ((int) dns_zone_get(&ipv6.zone, rr)->state, DNS_ZONE_ITEM_ESTABLISHED);
                }

                dns_zone_flush(&ipv6.zone);
                env.link.mdns_ipv4_scope = env.link.mdns_ipv6_scope = NULL;
                env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
                env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        }

        {
                _cleanup_(scope_env_teardown) ScopeEnv env = {};

                scope_env_setup(&env, DNS_PROTOCOL_LLMNR);
                zone_put_in_state(&env, a1, DNS_ZONE_ITEM_ESTABLISHED);
                zone_put_in_state(&env, a2, DNS_ZONE_ITEM_ESTABLISHED);

                dns_zone_item_conflict(dns_zone_get(&env.scope.zone, a1));
                ASSERT_EQ((int) dns_zone_get(&env.scope.zone, a1)->state, DNS_ZONE_ITEM_WITHDRAWN);
                ASSERT_EQ((int) dns_zone_get(&env.scope.zone, a2)->state, DNS_ZONE_ITEM_ESTABLISHED);
        }
}

/* While a service awaits its new name, the announcement passes wait for the rename: they would announce
 * the lost name on the links where the conflict was not seen, only to withdraw it a moment later. */
TEST(dns_scope_announce_waits_for_a_pending_rename) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *srv = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        DnssdRegisteredService s = {
                .id = (char*) "lost",
                .manager = &env.manager,
                .withdrawn = true,
        };

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        srv = srv_rr("a._http._tcp.local");
        zone_put_in_state(&env, srv, DNS_ZONE_ITEM_ESTABLISHED);
        ASSERT_OK(hashmap_ensure_put(&env.manager.dnssd_registered_services, &string_hash_ops, s.id, &s));
        manager_schedule_dnssd_rename(&env.manager, /* conflict= */ true);

        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ false));
        assert_no_packet(&env);

        /* With nothing left to rename, the pass goes ahead. */
        s.withdrawn = false;
        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ false));
        p = recv_mdns_packet(&env);
        ASSERT_TRUE(dns_answer_contains(p->answer, srv));

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
}

/* A pass before the repeat of the previous one is due, e.g. a registration while the repeat of the last
 * announcement is pending, re-arms that repeat rather than replacing it: the replaced event source leaked,
 * and could fire for a freed scope. */
TEST(dns_scope_announce_rearms_the_pending_repeat) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *srv = NULL;
        sd_event_source *first;
        usec_t before, due;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        srv = srv_rr("a._http._tcp.local");
        zone_put_in_state(&env, srv, DNS_ZONE_ITEM_ESTABLISHED);

        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ false));
        ASSERT_NOT_NULL(first = env.scope.announce_event_source);

        /* The repeat moves to a second after the new pass, as that one announced new records first. */
        ASSERT_OK(sd_event_source_set_time(first, 1));
        env.scope.announced = false;
        before = now(CLOCK_BOOTTIME);
        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ false));
        ASSERT_PTR_EQ(env.scope.announce_event_source, first);
        ASSERT_OK(sd_event_source_get_time(first, &due));
        ASSERT_GE(due, usec_add(before, USEC_PER_SEC));
}

/* Nor does the shutdown goodbye wait for a pending rename: holding it back would leave the records in peer
 * caches for their full TTL. */
TEST(dns_scope_goodbye_does_not_wait_for_a_pending_rename) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *srv = NULL;
        DnssdRegisteredService s = {
                .id = (char*) "lost",
                .manager = &env.manager,
                .withdrawn = true,
        };

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        srv = srv_rr("a._http._tcp.local");
        zone_put_in_state(&env, srv, DNS_ZONE_ITEM_ESTABLISHED);
        ASSERT_OK(hashmap_ensure_put(&env.manager.dnssd_registered_services, &string_hash_ops, s.id, &s));
        manager_schedule_dnssd_rename(&env.manager, /* conflict= */ true);

        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ true));
        assert_goodbye_sent(&env, srv, /* unique= */ true);
        assert_no_packet(&env);

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
}

/* A service that lost a conflict keeps awaiting its new name when it is added to a scope again, e.g. one
 * that came up since, rather than probing the lost name anew. A service loaded anew by a reload, without
 * that mark, gets it back from a zone that holds its record as lost, and its rename is scheduled. Neither
 * counts as another conflict. */
TEST(dns_scope_add_dnssd_registered_service_pending_rename) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        DnssdRegisteredService *s;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));
        s = service_new(&env.manager, "printer", 631);

        s->withdrawn = true;
        dns_scope_add_dnssd_registered_service(&env.scope, s);
        ASSERT_TRUE(s->withdrawn);
        ASSERT_NULL(env.manager.dnssd_rename_event_source);

        dns_zone_flush(&env.scope.zone);
        zone_put_in_state(&env, s->srv_rr, DNS_ZONE_ITEM_WITHDRAWN);
        s->withdrawn = false;
        dns_scope_add_dnssd_registered_service(&env.scope, s);
        ASSERT_TRUE(s->withdrawn);
        ASSERT_NOT_NULL(env.manager.dnssd_rename_event_source);
        ASSERT_EQ(env.manager.dnssd_conflict_next, 0u);

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
}

/* A conflict before the bus is up, early in boot, still marks the service for a new name and schedules its
 * rename, which counts towards the conflict rate limit: only the Conflicted signal needs the bus. */
TEST(dnssd_signal_conflict_before_the_bus_is_up) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        DnssdRegisteredService *s;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));
        s = service_new(&env.manager, "printer", 631);

        ASSERT_OK(dnssd_signal_conflict(&env.manager, "printer._http._tcp.local"));
        ASSERT_TRUE(s->withdrawn);
        ASSERT_NOT_NULL(env.manager.dnssd_rename_event_source);
        ASSERT_EQ(env.manager.dnssd_conflict_next, 1u);

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
}

/* A refresh probes every service anew, so a service that awaits its new name probes the old one again. */
TEST(manager_refresh_rrs_clears_a_pending_rename) {
        Manager manager = {
                .mdns_hostname = (char*) "host.local",
                .mdns_support = RESOLVE_SUPPORT_YES,
        };
        DnssdRegisteredService *s;

        s = service_new(&manager, "printer", 631);
        s->withdrawn = true;

        manager_refresh_rrs(&manager);
        ASSERT_FALSE(s->withdrawn);

        manager.dnssd_registered_services = hashmap_free(manager.dnssd_registered_services);
}

/* When its timer fires, the rename pass renames a service that lost a conflict, but not while a scope that
 * publishes still probes, which gives a new hostname its chance first: a scope on a link that only resolves,
 * which never probes, runs no pass. The probe's end runs it. With nothing left to rename, the timer runs the
 * pass only on a scope that still owes an announcement: on the others, it would only announce the zones
 * again. */
TEST(dnssd_rename_pass) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *other = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        DnssdRegisteredService *s;
        DnsTransaction *t;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        env.manager.mdns_support = env.link.mdns_support = RESOLVE_SUPPORT_YES;
        Link resolving_link = {
                .manager = &env.manager,
                .ifindex = 2,
                .mdns_support = RESOLVE_SUPPORT_RESOLVE,
        };
        DnsScope resolving = {
                .manager = &env.manager,
                .link = &resolving_link,
                .protocol = DNS_PROTOCOL_MDNS,
                .family = AF_INET,
                .cache.cache_max = DEFAULT_CACHE_MAX,
        };
        LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
        LIST_PREPEND(scopes, env.manager.dns_scopes, &resolving);
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));
        s = service_new(&env.manager, "printer", 631);
        other = srv_rr("scanner._http._tcp.local");
        zone_put_in_state(&env, other, DNS_ZONE_ITEM_ESTABLISHED);

        env.scope.announced = true;
        manager_schedule_dnssd_rename(&env.manager, /* conflict= */ false);
        ASSERT_OK(sd_event_source_set_time(env.manager.dnssd_rename_event_source, 1));
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, /* timeout= */ 0));
        ASSERT_NULL(env.manager.dnssd_rename_event_source);
        assert_no_packet(&env);

        env.scope.announced = false;
        manager_schedule_dnssd_rename(&env.manager, /* conflict= */ false);
        ASSERT_OK(sd_event_source_set_time(env.manager.dnssd_rename_event_source, 1));
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, /* timeout= */ 0));
        p = recv_mdns_packet(&env);
        ASSERT_TRUE(dns_answer_contains(p->answer, other));
        assert_no_packet(&env);
        ASSERT_TRUE(env.scope.announced);

        ASSERT_NOT_NULL(key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_ANY, "other._http._tcp.local"));
        ASSERT_OK(dns_transaction_new(&t, &env.scope, key, /* bypass= */ NULL,
                                      SD_RESOLVED_NO_CACHE|SD_RESOLVED_NO_ZONE));
        t->probing = true;
        t->state = DNS_TRANSACTION_PENDING;
        s->withdrawn = true;
        manager_schedule_dnssd_rename(&env.manager, /* conflict= */ true);
        ASSERT_OK(sd_event_source_set_time(env.manager.dnssd_rename_event_source, 1));
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, /* timeout= */ 0));
        ASSERT_NULL(env.manager.dnssd_rename_event_source);
        ASSERT_TRUE(s->withdrawn);
        ASSERT_STREQ(s->name_template, "printer");

        dns_transaction_free(t);
        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ false));
        ASSERT_FALSE(s->withdrawn);
        ASSERT_NOT_NULL(startswith(s->name_template, "printer"));
        ASSERT_FALSE(streq(s->name_template, "printer"));

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &resolving);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* A pass that a pending rename holds back may be the repeat of an announcement (RFC 6762 section 8.3): the
 * scope then counts as not announced, so that a later pass announces it again, repeat included. With nothing
 * left to rename, e.g. once the service that lost got a fresh try, that is the timer's pass. */
TEST(dnssd_rename_hold_keeps_the_repeat) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        DnssdRegisteredService *lost, *other;
        DnsResourceRecord *rr;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        env.manager.mdns_support = env.link.mdns_support = RESOLVE_SUPPORT_YES;
        LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));
        lost = service_new(&env.manager, "printer", 631);
        other = service_new(&env.manager, "scanner", 80);
        FOREACH_ARGUMENT(rr, other->ptr_rr, other->srv_rr, other->txt_data_items->rr)
                zone_put_in_state(&env, rr, DNS_ZONE_ITEM_ESTABLISHED);

        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ false));
        p = recv_mdns_packet(&env);
        ASSERT_TRUE(env.scope.announced);

        lost->withdrawn = true;
        manager_schedule_dnssd_rename(&env.manager, /* conflict= */ true);
        ASSERT_OK(sd_event_source_set_time(env.scope.announce_event_source, 1));
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, /* timeout= */ 0));
        assert_no_packet(&env);
        ASSERT_FALSE(env.scope.announced);

        lost->withdrawn = false;
        ASSERT_OK(sd_event_source_set_time(env.manager.dnssd_rename_event_source, 1));
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, /* timeout= */ 0));
        p = dns_packet_unref(p);
        p = recv_mdns_packet(&env);
        ASSERT_TRUE(dns_answer_contains(p->answer, other->srv_rr));
        assert_no_packet(&env);
        ASSERT_TRUE(env.scope.announced);
        ASSERT_NOT_NULL(env.scope.announce_event_source);

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* A service none of whose records needs probing, e.g. one under a name that the host publishes already, is
 * announced right away, as no probe will: as a first announcement, with its type's enumeration PTR (RFC 6763
 * section 9), and repeated a second later (RFC 6762 section 8.3). */
TEST(dnssd_registered_service_publish_announces_right_away) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *types = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        DnssdRegisteredService *s, *namesake;
        DnsResourceRecord *rr;
        DnsZoneItem *i;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        env.manager.mdns_support = env.link.mdns_support = RESOLVE_SUPPORT_YES;
        LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));

        /* Announced already, under the name that the new service takes. */
        namesake = service_new(&env.manager, "printer-copy", 80);
        ASSERT_OK(free_and_strdup(&namesake->name_template, "printer"));
        ASSERT_OK(dnssd_update_rrs(namesake));
        FOREACH_ARGUMENT(rr, namesake->ptr_rr, namesake->srv_rr, namesake->txt_data_items->rr)
                zone_put_in_state(&env, rr, DNS_ZONE_ITEM_ESTABLISHED);
        env.scope.announced = true;

        s = service_new(&env.manager, "printer", 631);
        ASSERT_OK(dnssd_registered_service_publish(s));
        ASSERT_NOT_NULL(i = dns_zone_get(&env.scope.zone, s->srv_rr));
        ASSERT_EQ((int) i->state, DNS_ZONE_ITEM_ESTABLISHED);

        types = ptr_rr("_services._dns-sd._udp.local", "_http._tcp.local");
        p = recv_mdns_packet(&env);
        ASSERT_TRUE(dns_answer_contains(p->answer, s->srv_rr));
        ASSERT_TRUE(dns_answer_contains(p->answer, types));
        assert_no_packet(&env);
        ASSERT_TRUE(env.scope.announced);
        ASSERT_NOT_NULL(env.scope.announce_event_source);

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* RegisterService() renders the new service's records and publishes them alone, on the mDNS scopes of the
 * links that publish: not on a link that only resolves, nor on an LLMNR scope. The records of the other
 * services stay as they are, instead of probing again. */
TEST(dnssd_registered_service_publish) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        DnssdRegisteredService *s, *other;
        DnsResourceRecord *rr;
        DnsZoneItem *i;
        size_t n;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        env.manager.mdns_support = env.link.mdns_support = RESOLVE_SUPPORT_YES;
        Link resolving_link = {
                .manager = &env.manager,
                .ifindex = 2,
                .mdns_support = RESOLVE_SUPPORT_RESOLVE,
        };
        DnsScope resolving = {
                .manager = &env.manager,
                .link = &resolving_link,
                .protocol = DNS_PROTOCOL_MDNS,
                .family = AF_INET,
                .cache.cache_max = DEFAULT_CACHE_MAX,
        };
        DnsScope llmnr = {
                .manager = &env.manager,
                .link = &env.link,
                .protocol = DNS_PROTOCOL_LLMNR,
                .family = AF_INET,
                .cache.cache_max = DEFAULT_CACHE_MAX,
        };
        LIST_PREPEND(scopes, env.manager.dns_scopes, &llmnr);
        LIST_PREPEND(scopes, env.manager.dns_scopes, &resolving);
        LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));

        other = service_new(&env.manager, "scanner", 80);
        FOREACH_ARGUMENT(rr, other->ptr_rr, other->srv_rr, other->txt_data_items->rr)
                zone_put_in_state(&env, rr, DNS_ZONE_ITEM_ESTABLISHED);

        /* As loaded, before its records are rendered. */
        s = service_new(&env.manager, "printer", 631);
        s->ptr_rr = dns_resource_record_unref(s->ptr_rr);
        s->srv_rr = dns_resource_record_unref(s->srv_rr);
        s->txt_data_items->rr = dns_resource_record_unref(s->txt_data_items->rr);
        ASSERT_NOT_NULL(s->subtype = strdup("_universal"));

        ASSERT_OK(dnssd_registered_service_publish(s));
        ASSERT_NOT_NULL(dns_zone_get(&env.scope.zone, s->ptr_rr));
        ASSERT_NOT_NULL(dns_zone_get(&env.scope.zone, s->sub_ptr_rr));
        ASSERT_NOT_NULL(i = dns_zone_get(&env.scope.zone, s->srv_rr));
        ASSERT_EQ((int) i->state, DNS_ZONE_ITEM_PROBING);
        ASSERT_NOT_NULL(i = dns_zone_get(&env.scope.zone, s->txt_data_items->rr));
        ASSERT_EQ((int) i->state, DNS_ZONE_ITEM_PROBING);
        ASSERT_TRUE(dns_zone_is_empty(&resolving.zone));
        ASSERT_TRUE(dns_zone_is_empty(&llmnr.zone));
        ASSERT_NOT_NULL(i = dns_zone_get(&env.scope.zone, other->srv_rr));
        ASSERT_EQ((int) i->state, DNS_ZONE_ITEM_ESTABLISHED);
        assert_no_packet(&env);

        /* A name whose records cannot be rendered fails the registration, which publishes nothing. An
         * escape that starts with a digit takes three digits. */
        n = hashmap_size(env.scope.zone.by_key);
        s = service_new(&env.manager, "bad", 80);
        ASSERT_OK(free_and_strdup(&s->name_template, "bad\\1x"));
        ASSERT_ERROR(dnssd_registered_service_publish(s), EINVAL);
        ASSERT_NULL(s->srv_rr);
        ASSERT_EQ(hashmap_size(env.scope.zone.by_key), n);

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &llmnr);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &resolving);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* Unregistering a service takes its records out alone: the other services' records stay established, rather
 * than probing again as a full refresh would make them. A scope that still owes its announcement, as the
 * service was still probing, gets it now: the withdrawal stopped that probe, whose end would have run it. */
TEST(dnssd_unregister_keeps_the_other_services) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *types = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        DnssdRegisteredService *a, *b;
        DnsResourceRecord *rr;
        DnsAnswerItem *item;
        DnsZoneItem *i;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        env.manager.mdns_support = env.link.mdns_support = RESOLVE_SUPPORT_YES;
        env.link.mdns_ipv4_scope = &env.scope;
        LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
        ASSERT_OK(hashmap_ensure_put(&env.manager.links, /* hash_ops= */ NULL, INT_TO_PTR(env.link.ifindex),
                                     &env.link));
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));

        a = service_new(&env.manager, "printer", 631);
        b = service_new(&env.manager, "scanner", 80);
        types = ptr_rr("_services._dns-sd._udp.local", "_http._tcp.local");
        FOREACH_ARGUMENT(rr, types, b->ptr_rr, b->srv_rr, b->txt_data_items->rr, a->ptr_rr)
                zone_put_in_state(&env, rr, DNS_ZONE_ITEM_ESTABLISHED);
        ASSERT_OK(dns_zone_put(&env.scope.zone, &env.scope, a->srv_rr, /* probe= */ true));
        ASSERT_OK(dns_zone_put(&env.scope.zone, &env.scope, a->txt_data_items->rr, /* probe= */ true));

        dnssd_registered_service_unregister(a);

        /* No goodbye, as its SRV and TXT never passed probing: the one datagram is the announcement. */
        p = recv_mdns_packet(&env);
        ASSERT_TRUE(dns_answer_contains(p->answer, b->srv_rr));
        DNS_ANSWER_FOREACH_ITEM(item, p->answer)
                ASSERT_GT(item->rr->ttl, 0u);
        assert_no_packet(&env);
        ASSERT_TRUE(env.scope.announced);
        ASSERT_NOT_NULL(i = dns_zone_get(&env.scope.zone, b->srv_rr));
        ASSERT_EQ((int) i->state, DNS_ZONE_ITEM_ESTABLISHED);

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        env.manager.links = hashmap_free(env.manager.links);
        env.link.mdns_ipv4_scope = NULL;
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* Two services configured with the same name and type, one with another TXT: unregistering one takes its
 * TXT out without a goodbye, as the other's replaces it (RFC 6762 section 8.4), and the other's is
 * announced again, with the cache-flush bit that drops the old TXT from peer caches. */
TEST(dnssd_unregister_namesake_announces_the_remaining_txt) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *txt_a = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        DnssdRegisteredService *a, *b;
        DnsAnswerItem *item;
        bool found = false;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        env.manager.mdns_support = env.link.mdns_support = RESOLVE_SUPPORT_YES;
        LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));

        a = service_new(&env.manager, "printer", 631);
        b = service_new(&env.manager, "printer-copy", 631);
        free(b->name_template);
        ASSERT_NOT_NULL(b->name_template = strdup("printer"));
        dns_txt_item_free_all(b->txt_data_items->txts);
        ASSERT_OK(dnssd_txt_item_new_from_data("k", "v", 1, &b->txt_data_items->txts));
        ASSERT_OK(dnssd_update_rrs(b));
        txt_a = dns_resource_record_ref(a->txt_data_items->rr);
        zone_put_in_state(&env, a->ptr_rr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, a->srv_rr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, a->txt_data_items->rr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, b->txt_data_items->rr, DNS_ZONE_ITEM_ESTABLISHED);
        env.scope.announced = true;

        dnssd_registered_service_unregister(a);
        ASSERT_NULL(dns_zone_get(&env.scope.zone, txt_a));

        p = recv_mdns_packet(&env);
        DNS_ANSWER_FOREACH_ITEM(item, p->answer)
                if (dns_resource_record_equal(item->rr, b->txt_data_items->rr) > 0) {
                        ASSERT_GT(item->rr->ttl, 0u);
                        ASSERT_FALSE(FLAGS_SET(item->flags, DNS_ANSWER_SHARED_OWNER));
                        found = true;
                }
        ASSERT_TRUE(found);
        assert_no_packet(&env);
        ASSERT_TRUE(env.scope.announced);

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* The pass that an unregistration runs leaves out the scopes that publish nothing, like the rename pass:
 * they never probe, so the pass would rename a service that lost a conflict there before the scopes that
 * publish are done probing, e.g. for a new hostname. */
TEST(dnssd_unregister_pass_leaves_out_scopes_that_publish_nothing) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        DnssdRegisteredService *lost, *gone;
        DnsTransaction *t;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        env.manager.mdns_support = env.link.mdns_support = RESOLVE_SUPPORT_YES;
        Link resolving_link = {
                .manager = &env.manager,
                .ifindex = 2,
                .mdns_support = RESOLVE_SUPPORT_RESOLVE,
        };
        DnsScope resolving = {
                .manager = &env.manager,
                .link = &resolving_link,
                .protocol = DNS_PROTOCOL_MDNS,
                .family = AF_INET,
                .cache.cache_max = DEFAULT_CACHE_MAX,
        };
        LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
        LIST_PREPEND(scopes, env.manager.dns_scopes, &resolving);
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));
        lost = service_new(&env.manager, "printer", 631);
        lost->withdrawn = true;
        gone = service_new(&env.manager, "scanner", 80);

        ASSERT_NOT_NULL(key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_ANY, "host2.local"));
        ASSERT_OK(dns_transaction_new(&t, &env.scope, key, /* bypass= */ NULL,
                                      SD_RESOLVED_NO_CACHE|SD_RESOLVED_NO_ZONE));
        t->probing = true;
        t->state = DNS_TRANSACTION_PENDING;

        dnssd_registered_service_unregister(gone);
        ASSERT_TRUE(lost->withdrawn);
        ASSERT_STREQ(lost->name_template, "printer");
        assert_no_packet(&env);

        dns_transaction_free(t);
        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &resolving);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* The unregistration of a service that lost a conflict, e.g. by a client that gives up on it, runs the
 * announcement pass on a scope whose repeat the pending rename held back. */
TEST(dnssd_unregister_announces_a_held_back_repeat) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        DnssdRegisteredService *lost, *other;
        DnsResourceRecord *rr;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        env.manager.mdns_support = env.link.mdns_support = RESOLVE_SUPPORT_YES;
        LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));
        lost = service_new(&env.manager, "printer", 631);
        other = service_new(&env.manager, "scanner", 80);
        FOREACH_ARGUMENT(rr, other->ptr_rr, other->srv_rr, other->txt_data_items->rr)
                zone_put_in_state(&env, rr, DNS_ZONE_ITEM_ESTABLISHED);

        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ false));
        p = recv_mdns_packet(&env);
        ASSERT_TRUE(env.scope.announced);

        lost->withdrawn = true;
        manager_schedule_dnssd_rename(&env.manager, /* conflict= */ true);
        ASSERT_OK(sd_event_source_set_time(env.scope.announce_event_source, 1));
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, /* timeout= */ 0));
        assert_no_packet(&env);
        ASSERT_FALSE(env.scope.announced);

        dnssd_registered_service_unregister(lost);
        p = dns_packet_unref(p);
        p = recv_mdns_packet(&env);
        ASSERT_TRUE(dns_answer_contains(p->answer, other->srv_rr));
        assert_no_packet(&env);
        ASSERT_TRUE(env.scope.announced);
        ASSERT_NOT_NULL(env.scope.announce_event_source);

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* A rename to a name that fails to render leaves the records under the old name published: they leave the
 * zones only once the new ones are rendered. */
TEST(dnssd_rename_to_a_bad_name_keeps_the_old_records) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        DnssdRegisteredService *s;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));

        s = service_new(&env.manager, "printer", 631);
        zone_put_in_state(&env, s->ptr_rr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, s->srv_rr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, s->txt_data_items->rr, DNS_ZONE_ITEM_ESTABLISHED);

        /* An escape that starts with a digit takes three digits. */
        ASSERT_ERROR(dnssd_registered_service_rename(s, "printer\\1x"), EINVAL);
        ASSERT_NOT_NULL(dns_zone_get(&env.scope.zone, s->srv_rr));
        ASSERT_NOT_NULL(dns_zone_get(&env.scope.zone, s->ptr_rr));
        assert_no_packet(&env);

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* The rename pass moves the records of a service that lost a conflict over to a new name, and leaves the
 * others as they are. The old ones leave the link where the name was lost without a goodbye, as the winner
 * publishes the same PTR there. They leave its other links with one, so that peers there drop the old name.
 * The type's enumeration PTR stays. */
TEST(dnssd_rename_moves_the_records) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *types = NULL, *ptr = NULL, *srv = NULL,
                *txt = NULL;
        DnssdRegisteredService *s;
        DnsResourceRecord *rr;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        env.manager.mdns_support = env.link.mdns_support = RESOLVE_SUPPORT_YES;
        Link other_link = {
                .manager = &env.manager,
                .ifindex = 2,
                .mdns_support = RESOLVE_SUPPORT_YES,
        };
        DnsScope other = {
                .manager = &env.manager,
                .link = &other_link,
                .protocol = DNS_PROTOCOL_MDNS,
                .family = AF_INET,
                .cache.cache_max = DEFAULT_CACHE_MAX,
        };
        env.link.mdns_ipv4_scope = &env.scope;
        other_link.mdns_ipv4_scope = &other;
        LIST_PREPEND(scopes, env.manager.dns_scopes, &other);
        LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
        ASSERT_OK(hashmap_ensure_put(&env.manager.links, /* hash_ops= */ NULL, INT_TO_PTR(env.link.ifindex),
                                     &env.link));
        ASSERT_OK(hashmap_ensure_put(&env.manager.links, /* hash_ops= */ NULL,
                                     INT_TO_PTR(other_link.ifindex), &other_link));
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));

        s = service_new(&env.manager, "printer", 631);
        types = ptr_rr("_services._dns-sd._udp.local", "_http._tcp.local");
        ptr = dns_resource_record_ref(s->ptr_rr);
        srv = dns_resource_record_ref(s->srv_rr);
        txt = dns_resource_record_ref(s->txt_data_items->rr);
        FOREACH_ARGUMENT(rr, types, ptr, srv, txt) {
                ASSERT_OK(dns_zone_put(&env.scope.zone, &env.scope, rr, /* probe= */ false));
                ASSERT_OK(dns_zone_put(&other.zone, &other, rr, /* probe= */ false));
        }

        /* Lost on the first link, where the conflict withdrew the records under the name. */
        dns_zone_get(&env.scope.zone, srv)->state = DNS_ZONE_ITEM_WITHDRAWN;
        dns_zone_get(&env.scope.zone, txt)->state = DNS_ZONE_ITEM_WITHDRAWN;
        s->withdrawn = true;

        ASSERT_TRUE(manager_next_dnssd_names(&env.manager));
        ASSERT_FALSE(s->withdrawn);
        ASSERT_OK_ZERO(dns_resource_record_equal(s->srv_rr, srv));
        assert_goodbyes_sent(&env, ptr, srv, txt);
        assert_no_packet(&env);

        FOREACH_ARGUMENT(rr, ptr, srv, txt) {
                ASSERT_NULL(dns_zone_get(&env.scope.zone, rr));
                ASSERT_NULL(dns_zone_get(&other.zone, rr));
        }
        FOREACH_ARGUMENT(rr, types, s->ptr_rr, s->srv_rr, s->txt_data_items->rr) {
                ASSERT_NOT_NULL(dns_zone_get(&env.scope.zone, rr));
                ASSERT_NOT_NULL(dns_zone_get(&other.zone, rr));
        }

        while (other.transactions)
                dns_transaction_free(other.transactions);
        hashmap_free(other.transactions_by_key);
        sd_event_source_disable_unref(other.announce_event_source);
        dns_zone_flush(&other.zone);
        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        env.manager.links = hashmap_free(env.manager.links);
        env.link.mdns_ipv4_scope = other_link.mdns_ipv4_scope = NULL;
        LIST_REMOVE(scopes, env.manager.dns_scopes, &other);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* Services under the same name share its fate, and those with identical records share the zone items too,
 * so a conflict on the name marks them all for a new name: one left unmarked would keep the lost name, with
 * nothing to rename it. It counts as one conflict, and leaves the services under other names alone. */
TEST(dnssd_signal_conflict_marks_every_namesake) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        DnssdRegisteredService *s[3], *other;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));
        s[0] = service_new(&env.manager, "printer-a", 631);
        s[1] = service_new(&env.manager, "printer-b", 631);
        s[2] = service_new(&env.manager, "printer-c", 631);
        FOREACH_ELEMENT(i, s) {
                ASSERT_OK(free_and_strdup(&(*i)->name_template, "printer"));
                ASSERT_OK(dnssd_update_rrs(*i));
        }
        other = service_new(&env.manager, "scanner", 631);

        ASSERT_OK(dnssd_signal_conflict(&env.manager, "printer._http._tcp.local"));
        FOREACH_ELEMENT(i, s)
                ASSERT_TRUE((*i)->withdrawn);
        ASSERT_FALSE(other->withdrawn);
        ASSERT_NOT_NULL(env.manager.dnssd_rename_event_source);
        ASSERT_EQ(env.manager.dnssd_conflict_next, 1u);

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
}

/* A rename whose new name needs no probing, e.g. as the host publishes records under it already, announces
 * the zone at once, from within the pass that renames. That pass must leave the announcement as it is, or
 * its repeat would count as a first announcement, and be repeated once more (RFC 6762 section 8.3). */
TEST(dnssd_rename_announced_at_once_is_repeated_once) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        DnssdRegisteredService *s;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        env.manager.mdns_support = env.link.mdns_support = RESOLVE_SUPPORT_YES;
        LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));

        /* Every name the rename may pick, printer2 to printer11, holds an established record already. */
        for (unsigned u = 2; u <= 11; u++) {
                _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *taken = NULL;
                _cleanup_free_ char *name = NULL;

                ASSERT_OK_ERRNO(asprintf(&name, "printer%u._http._tcp.local", u));
                taken = a_rr(name, 0xc0000201);
                zone_put_in_state(&env, taken, DNS_ZONE_ITEM_ESTABLISHED);
        }

        /* Lost on this link. */
        s = service_new(&env.manager, "printer", 631);
        zone_put_in_state(&env, s->ptr_rr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, s->srv_rr, DNS_ZONE_ITEM_WITHDRAWN);
        zone_put_in_state(&env, s->txt_data_items->rr, DNS_ZONE_ITEM_WITHDRAWN);
        s->withdrawn = true;
        env.scope.announced = true;

        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ false));
        ASSERT_FALSE(s->withdrawn);
        p = recv_mdns_packet(&env);
        ASSERT_TRUE(dns_answer_contains(p->answer, s->srv_rr));
        assert_no_packet(&env);
        ASSERT_TRUE(env.scope.announced);

        ASSERT_OK(sd_event_source_set_time(env.scope.announce_event_source, 1));
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, /* timeout= */ 0));
        p = dns_packet_unref(p);
        p = recv_mdns_packet(&env);
        ASSERT_TRUE(dns_answer_contains(p->answer, s->srv_rr));
        assert_no_packet(&env);
        ASSERT_NULL(env.scope.announce_event_source);

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* A rename leaves the records alone that another service configured with the same name and type publishes
 * too: they stay in the zones, without a goodbye. */
TEST(dnssd_rename_keeps_what_another_service_publishes) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = NULL, *srv = NULL, *txt = NULL;
        DnssdRegisteredService *s, *namesake;
        DnsResourceRecord *rr;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        env.manager.mdns_support = env.link.mdns_support = RESOLVE_SUPPORT_YES;
        LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));

        s = service_new(&env.manager, "printer", 631);
        namesake = service_new(&env.manager, "printer-copy", 631);
        ASSERT_OK(free_and_strdup(&namesake->name_template, "printer"));
        ASSERT_OK(dnssd_update_rrs(namesake));
        ptr = dns_resource_record_ref(s->ptr_rr);
        srv = dns_resource_record_ref(s->srv_rr);
        txt = dns_resource_record_ref(s->txt_data_items->rr);
        FOREACH_ARGUMENT(rr, ptr, srv, txt)
                zone_put_in_state(&env, rr, DNS_ZONE_ITEM_ESTABLISHED);

        s->withdrawn = true;
        ASSERT_TRUE(manager_next_dnssd_names(&env.manager));
        ASSERT_FALSE(s->withdrawn);
        assert_no_packet(&env);
        FOREACH_ARGUMENT(rr, ptr, srv, txt)
                ASSERT_NOT_NULL(dns_zone_get(&env.scope.zone, rr));

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* The number that a rename counts up follows the last character of the name, never the digits of an escape
 * such as \065: replaced by a number, they would break it. */
TEST(dnssd_rename_after_a_trailing_escape) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        DnssdRegisteredService *s;
        const char *number;
        unsigned u;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));

        s = service_new(&env.manager, "printer\\065", 631);
        s->withdrawn = true;

        ASSERT_TRUE(manager_next_dnssd_names(&env.manager));
        ASSERT_FALSE(s->withdrawn);
        ASSERT_NOT_NULL(number = startswith(s->name_template, "printer\\065"));
        ASSERT_OK(safe_atou(number, &u));
        ASSERT_GE(u, 2u);
        ASSERT_LE(u, 11u);
        ASSERT_STREQ(dns_resource_key_name(s->srv_rr->key),
                     strjoina("printerA", number, "._http._tcp.local"));

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
