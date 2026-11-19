/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdio.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>

#include "sd-event.h"

#include "bitmap.h"
#include "dns-answer.h"
#include "dns-packet.h"
#include "dns-question.h"
#include "dns-rr.h"
#include "fd-util.h"
#include "hashmap.h"
#include "in-addr-util.h"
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
#include "string-util.h"
#include "strv.h"
#include "tests.h"
#include "time-util.h"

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
        dns_answer_unref(env->scope.pending_withdrawals);
        sd_event_source_disable_unref(env->scope.announce_event_source);
        sd_event_source_disable_unref(env->manager.mdns_withdrawal_retransmit_event_source);
        sd_event_source_disable_unref(env->manager.dnssd_rename_event_source);
        dns_cache_flush(&env->scope.cache);
        dns_zone_flush(&env->scope.zone);
        dns_answer_unref(env->scope.mdns_pending_refresh);
        sd_event_source_disable_unref(env->scope.mdns_refresh_event_source);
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
        if (protocol == DNS_PROTOCOL_MDNS)
                p->destination.in = MDNS_MULTICAST_IPV4_ADDRESS;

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
        ASSERT_FALSE(dns_scope_withdraw_rrs(&env.scope, first));
        assert_no_packet(&env);
        ASSERT_NULL(dns_zone_get(&env.scope.zone, dropped));
        ASSERT_NOT_NULL(dns_zone_get(&env.scope.zone, kept));

        /* The last one of the set does get its goodbye, queued to go out a second time. */
        ASSERT_OK(dns_answer_add_extend(&last, kept, /* ifindex= */ 0, /* flags= */ 0, /* rrsig= */ NULL));
        ASSERT_TRUE(dns_scope_withdraw_rrs(&env.scope, last));
        assert_goodbye_sent(&env, kept, /* unique= */ true);
        assert_no_packet(&env);
        ASSERT_NULL(dns_zone_get(&env.scope.zone, kept));
        ASSERT_EQ(dns_answer_size(env.scope.pending_withdrawals), 1u);
        ASSERT_TRUE(dns_answer_contains(env.scope.pending_withdrawals, kept));
}

static void withdraw_one(ScopeEnv *env, DnsResourceRecord *rr, bool expect_goodbye) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *a = NULL;

        ASSERT_OK(dns_answer_add_extend(&a, rr, /* ifindex= */ 0, /* flags= */ 0, /* rrsig= */ NULL));
        ASSERT_EQ(dns_scope_withdraw_rrs(&env->scope, a), expect_goodbye);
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

        withdraw_one(&env, ptr_a, /* expect_goodbye= */ true);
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

        withdraw_one(&env, ptr, /* expect_goodbye= */ false);
        withdraw_one(&env, lost, /* expect_goodbye= */ false);
        withdraw_one(&env, probing, /* expect_goodbye= */ false);
        assert_no_packet(&env);

        withdraw_one(&env, verifying, /* expect_goodbye= */ true);
        assert_goodbye_sent(&env, verifying, /* unique= */ true);
}

/* The goodbye's second transmission skips what the zone publishes again: the record itself, e.g. restored
 * by a reload, and for a unique record any data under its name and type, e.g. a new port, which the
 * repeat's cache-flush bit would evict from peer caches (RFC 6762 sections 8.3 and 8.4). */
TEST(dns_scope_flush_pending_withdrawals) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *old_a = NULL, *new_a = NULL, *ptr = NULL,
                *srv = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        old_a = a_rr("host.local", 0xc0000201);
        new_a = a_rr("host.local", 0xc0000202);
        ptr = ptr_rr("_http._tcp.local", "a._http._tcp.local");
        srv = srv_rr("a._http._tcp.local");

        /* Nothing published again: the goodbye goes out a second time, and the queue is empty afterwards. */
        ASSERT_OK(dns_zone_put(&env.scope.zone, &env.scope, old_a, /* probe= */ false));
        withdraw_one(&env, old_a, /* expect_goodbye= */ true);
        assert_goodbye_sent(&env, old_a, /* unique= */ true);
        dns_scope_flush_pending_withdrawals(&env.scope);
        assert_goodbye_sent(&env, old_a, /* unique= */ true);
        assert_no_packet(&env);
        ASSERT_TRUE(dns_answer_isempty(env.scope.pending_withdrawals));

        /* New data under the unique record's name and type. */
        ASSERT_OK(dns_zone_put(&env.scope.zone, &env.scope, old_a, /* probe= */ false));
        withdraw_one(&env, old_a, /* expect_goodbye= */ true);
        assert_goodbye_sent(&env, old_a, /* unique= */ true);
        ASSERT_OK(dns_zone_put(&env.scope.zone, &env.scope, new_a, /* probe= */ false));
        dns_scope_flush_pending_withdrawals(&env.scope);
        assert_no_packet(&env);

        /* A shared record published again. */
        ASSERT_OK(dns_zone_put(&env.scope.zone, &env.scope, srv, /* probe= */ false));
        ASSERT_OK(dns_zone_put(&env.scope.zone, &env.scope, ptr, /* probe= */ false));
        withdraw_one(&env, ptr, /* expect_goodbye= */ true);
        assert_goodbye_sent(&env, ptr, /* unique= */ false);
        ASSERT_OK(dns_zone_put(&env.scope.zone, &env.scope, ptr, /* probe= */ false));
        dns_scope_flush_pending_withdrawals(&env.scope);
        assert_no_packet(&env);
}

/* A scope that goes away, e.g. with its link, within a second of a withdrawal drops what is queued for the
 * second transmission, without leaking it. */
TEST(dns_scope_free_drops_pending_withdrawals) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *srv = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *gone = NULL;
        DnsScope *s;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        env.link.ifname = (char*) "test0";
        ASSERT_NOT_NULL(s = new(DnsScope, 1));
        *s = (DnsScope) {
                .manager = &env.manager,
                .link = &env.link,
                .protocol = DNS_PROTOCOL_MDNS,
                .family = AF_INET,
                .cache.cache_max = DEFAULT_CACHE_MAX,
        };
        LIST_PREPEND(scopes, env.manager.dns_scopes, s);

        srv = srv_rr("a._http._tcp.local");
        ASSERT_OK(dns_zone_put(&s->zone, s, srv, /* probe= */ false));
        ASSERT_OK(dns_answer_add_extend(&gone, srv, /* ifindex= */ 0, /* flags= */ 0, /* rrsig= */ NULL));
        ASSERT_TRUE(dns_scope_withdraw_rrs(s, gone));
        assert_goodbye_sent(&env, srv, /* unique= */ true);
        ASSERT_EQ(dns_answer_size(s->pending_withdrawals), 1u);

        ASSERT_NULL(dns_scope_free(s));
        ASSERT_NULL(env.manager.dns_scopes);
        assert_no_packet(&env);
        env.link.ifname = NULL;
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

/* The shutdown goodbye leaves out the host's own records, as the host outlives its resolver, and records
 * still probing. Those alone make no goodbye, on the link's IPv6 scope either. */
TEST(dns_scope_shutdown_goodbye) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *host = NULL, *srv = NULL, *probing = NULL,
                *host6 = NULL, *reverse6 = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        host = a_rr("host.local", 0xc0000201);
        srv = srv_rr("a._http._tcp.local");
        probing = srv_rr("b._http._tcp.local");

        LinkAddress address = {
                .link = &env.link,
                .family = AF_INET,
                .mdns_address_rr = host,
        };
        LIST_PREPEND(addresses, env.link.addresses, &address);

        zone_put_in_state(&env, host, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, probing, DNS_ZONE_ITEM_PROBING);
        ASSERT_FALSE(dns_scope_shutdown_goodbye_has_content(&env.scope));
        zone_put_in_state(&env, srv, DNS_ZONE_ITEM_ESTABLISHED);
        ASSERT_TRUE(dns_scope_shutdown_goodbye_has_content(&env.scope));

        DnsScope ipv6 = {
                .manager = &env.manager,
                .link = &env.link,
                .protocol = DNS_PROTOCOL_MDNS,
                .family = AF_INET6,
                .cache.cache_max = DEFAULT_CACHE_MAX,
        };
        ASSERT_NOT_NULL(host6 = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_AAAA, "host.local"));
        host6->ttl = 120;
        host6->aaaa.in6_addr = (struct in6_addr) { .s6_addr = { 0x20, 0x01, 0x0d, 0xb8, [15] = 0x01 } };
        reverse6 = ptr_rr("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
                          "host.local");
        LinkAddress address6 = {
                .link = &env.link,
                .family = AF_INET6,
                .mdns_address_rr = host6,
                .mdns_ptr_rr = reverse6,
        };
        LIST_PREPEND(addresses, env.link.addresses, &address6);
        ASSERT_OK(dns_zone_put(&ipv6.zone, &ipv6, host6, /* probe= */ false));
        ASSERT_OK(dns_zone_put(&ipv6.zone, &ipv6, reverse6, /* probe= */ false));
        ASSERT_FALSE(dns_scope_shutdown_goodbye_has_content(&ipv6));
        dns_zone_flush(&ipv6.zone);
        LIST_REMOVE(addresses, env.link.addresses, &address6);

        env.manager.mdns_shutting_down = true;
        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ true));
        assert_goodbye_sent(&env, srv, /* unique= */ true);
        assert_no_packet(&env);

        /* A goodbye arms no second announcement. */
        ASSERT_NULL(env.scope.announce_event_source);

        LIST_REMOVE(addresses, env.link.addresses, &address);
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

        ASSERT_FALSE(dns_scope_shutdown_goodbye_has_content(&env.scope));
        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ true));
        assert_no_packet(&env);

        /* With the instance established, all three go, but nothing of another instance that lost its
         * name, put last so that the zone lists it first. */
        zone_put_in_state(&env, ptr_b, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, srv_b, DNS_ZONE_ITEM_WITHDRAWN);
        dns_zone_get(&env.scope.zone, srv)->state = DNS_ZONE_ITEM_ESTABLISHED;
        ASSERT_TRUE(dns_scope_shutdown_goodbye_has_content(&env.scope));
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

        env.manager.mdns_shutting_down = true;
        ASSERT_FALSE(dns_scope_shutdown_goodbye_has_content(&env.scope));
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

        env.manager.mdns_shutting_down = true;
        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ true));
        p = recv_mdns_packet(&env);
        ASSERT_EQ(dns_answer_size(p->answer), 2u);
        assert_goodbye_for(p, ptr, /* unique= */ false);
        assert_goodbye_for(p, srv, /* unique= */ true);
        assert_no_packet(&env);
}

/* An exit other than by a stop signal sends the goodbyes once, on every mDNS scope, from the exit handler,
 * which the exiting event loop runs before it finishes, so that they still go out, and without the host's
 * own records. */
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
        LinkAddress address = {
                .link = &env.link,
                .family = AF_INET,
                .mdns_address_rr = host,
        };
        LIST_PREPEND(addresses, env.link.addresses, &address);
        zone_put_in_state(&env, host, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, srv, DNS_ZONE_ITEM_ESTABLISHED);
        ASSERT_OK(dns_zone_put(&other.zone, &other, srv, /* probe= */ false));

        /* Registered as manager_new() does, and run by the loop on its way out. */
        ASSERT_OK(sd_event_add_exit(env.manager.event, /* ret= */ NULL, on_mdns_exit, &env.manager));
        ASSERT_OK(sd_event_exit(env.manager.event, /* code= */ 0));
        ASSERT_OK(sd_event_loop(env.manager.event));
        ASSERT_EQ(sd_event_get_state(env.manager.event), SD_EVENT_FINISHED);
        ASSERT_TRUE(env.manager.mdns_shutting_down);
        assert_goodbye_sent(&env, srv, /* unique= */ true);
        assert_goodbye_sent(&env, srv, /* unique= */ true);
        assert_no_packet(&env);

        dns_zone_flush(&other.zone);
        LIST_REMOVE(addresses, env.link.addresses, &address);
        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &other);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* A multicast mDNS query for the 'type' records of 'name', from a peer on port 5353, as on_mdns_packet()
 * hands it on after the socket read. */
static DnsPacket* make_query(uint16_t type, const char *name) {
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;

        ASSERT_NOT_NULL(key = dns_resource_key_new(DNS_CLASS_IN, type, name));
        ASSERT_OK(dns_packet_new(&p, DNS_PROTOCOL_MDNS, /* min_alloc_dsize= */ 0, DNS_PACKET_SIZE_MAX));
        ASSERT_OK(dns_packet_append_key(p, key, /* flags= */ 0, /* start= */ NULL));
        DNS_PACKET_HEADER(p)->qdcount = htobe16(1);

        p->family = AF_INET;
        p->sender.in.s_addr = htobe32(0xc0000209);
        p->sender_port = MDNS_PORT;
        p->destination.in = MDNS_MULTICAST_IPV4_ADDRESS;
        p->ifindex = 1;

        return TAKE_PTR(p);
}

/* During the grace second, after the goodbyes went out, a query is answered with the host's own records
 * only, the reverse mappings of its addresses included: the others would go back into the caches the
 * goodbyes just cleaned, while a peer probing for our hostname must still see it defended (RFC 6762
 * section 8.1). */
TEST(mdns_query_during_the_stop_hold_answers_host_records_only) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *host = NULL, *reverse = NULL, *other = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *host_query = NULL, *reverse_query = NULL,
                *other_query = NULL, *control = NULL, *reply = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        host = a_rr("host.local", 0xc0000201);
        reverse = ptr_rr("1.2.0.192.in-addr.arpa", "host.local");
        other = a_rr("printer.local", 0xc0000202);

        LinkAddress address = {
                .link = &env.link,
                .family = AF_INET,
                .mdns_address_rr = host,
                .mdns_ptr_rr = reverse,
        };
        LIST_PREPEND(addresses, env.link.addresses, &address);
        ASSERT_OK(dns_zone_put(&env.scope.zone, &env.scope, host, /* probe= */ false));
        ASSERT_OK(dns_zone_put(&env.scope.zone, &env.scope, reverse, /* probe= */ false));
        ASSERT_OK(dns_zone_put(&env.scope.zone, &env.scope, other, /* probe= */ false));

        /* Control: outside the grace second, the other record is answered too. */
        control = make_query(DNS_TYPE_A, "printer.local");
        ASSERT_OK(mdns_scope_process_packet(&env.scope, control));
        reply = recv_mdns_packet(&env);
        ASSERT_TRUE(dns_answer_contains(reply->answer, other));
        reply = dns_packet_unref(reply);

        env.manager.mdns_shutting_down = true;

        host_query = make_query(DNS_TYPE_A, "host.local");
        ASSERT_OK(mdns_scope_process_packet(&env.scope, host_query));
        reply = recv_mdns_packet(&env);
        ASSERT_TRUE(dns_answer_contains(reply->answer, host));
        reply = dns_packet_unref(reply);

        reverse_query = make_query(DNS_TYPE_PTR, "1.2.0.192.in-addr.arpa");
        ASSERT_OK(mdns_scope_process_packet(&env.scope, reverse_query));
        reply = recv_mdns_packet(&env);
        ASSERT_TRUE(dns_answer_contains(reply->answer, reverse));

        other_query = make_query(DNS_TYPE_A, "printer.local");
        ASSERT_OK(mdns_scope_process_packet(&env.scope, other_query));
        assert_no_packet(&env);

        LIST_REMOVE(addresses, env.link.addresses, &address);
}

/* During the grace second, a peer's conflicting answer starts no re-verification, which would hardly
 * finish before we exit. LLMNR is not affected: it still sends its conflict advisory. */
TEST(dns_scope_check_conflicts_during_the_stop_hold) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *own = NULL, *received = NULL;
        union in_addr_union sender = { .in.s_addr = htobe32(0xc0000202) };

        {
                _cleanup_(scope_env_teardown) ScopeEnv env = {};
                _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
                DnsZoneItem *item;

                scope_env_setup(&env, DNS_PROTOCOL_MDNS);
                own = a_rr("host.local", 0xc0000264);
                received = a_rr("host.local", 0xc0000265);
                ASSERT_OK(dns_zone_put(&env.scope.zone, &env.scope, own, /* probe= */ false));
                ASSERT_NOT_NULL(item = dns_zone_get(&env.scope.zone, own));

                env.manager.mdns_shutting_down = true;
                p = make_reply(DNS_PROTOCOL_MDNS, received, &sender);
                dns_scope_check_conflicts(&env.scope, p);
                ASSERT_EQ((int) item->state, DNS_ZONE_ITEM_ESTABLISHED);
                ASSERT_NULL(item->probe_transaction);
        }

        {
                _cleanup_(scope_env_teardown) ScopeEnv env = {};

                scope_env_setup(&env, DNS_PROTOCOL_LLMNR);
                env.manager.mdns_shutting_down = true;
                check_conflicts_between_two_responders(&env);
                ASSERT_EQ(ordered_hashmap_size(env.scope.conflict_queue), 1u);
        }
}

/* A conflict on the hostname in the grace second still withdraws the address record, deferring to the
 * winner, but renames no host: the next instance probes anew. LLMNR is not affected: its conflict still
 * renames the host. */
TEST(dns_zone_item_conflict_on_the_host_name_during_the_stop_hold) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *mdns_host = NULL, *llmnr_host = NULL;

        mdns_host = a_rr("host.local", 0xc0000201);
        llmnr_host = a_rr("host", 0xc0000201);

        for (unsigned llmnr = 0; llmnr < 2; llmnr++) {
                _cleanup_(scope_env_teardown) ScopeEnv env = {};
                DnsResourceRecord *host = llmnr ? llmnr_host : mdns_host;
                DnsZoneItem *i;

                scope_env_setup(&env, llmnr ? DNS_PROTOCOL_LLMNR : DNS_PROTOCOL_MDNS);
                ASSERT_NOT_NULL(env.manager.llmnr_hostname = strdup("host"));
                ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));
                zone_put_in_state(&env, host, DNS_ZONE_ITEM_ESTABLISHED);
                ASSERT_NOT_NULL(i = dns_zone_get(&env.scope.zone, host));

                env.manager.mdns_shutting_down = true;
                dns_zone_item_conflict(i);
                ASSERT_EQ((int) i->state, DNS_ZONE_ITEM_WITHDRAWN);
                ASSERT_EQ(streq(env.manager.llmnr_hostname, "host"), !llmnr);
                ASSERT_EQ(streq(env.manager.mdns_hostname, "host.local"), !llmnr);

                env.manager.llmnr_hostname = mfree(env.manager.llmnr_hostname);
                env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        }
}

/* During the grace second, announcements stay off: a completing probe or a pending repeat must not publish
 * what the goodbyes took back. The goodbye itself still goes out. */
TEST(dns_scope_announce_during_the_stop_hold) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *srv = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        srv = srv_rr("a._http._tcp.local");
        zone_put_in_state(&env, srv, DNS_ZONE_ITEM_ESTABLISHED);

        env.manager.mdns_shutting_down = true;
        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ false));
        assert_no_packet(&env);

        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ true));
        assert_goodbye_sent(&env, srv, /* unique= */ true);
        assert_no_packet(&env);
}

/* During the grace second, nothing puts back what the goodbyes took: adding the services to a scope, e.g.
 * one that came up meanwhile, adds nothing, and taking them out of a scope keeps the zone, which the
 * goodbye's second transmission is built from. A resume from suspend starts no re-verification, whose probes
 * would put the records back on the wire, and an address change leaves the host's own records in place, on
 * either address family, and publishes no address that comes up meanwhile. */
TEST(dns_scope_publishing_frozen_during_the_stop_hold) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = NULL, *srv = NULL, *host = NULL,
                *host6 = NULL;
        DnssdRegisteredService s = {
                .id = (char*) "printer",
                .manager = &env.manager,
        };
        DnsZoneItem *i;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
        env.link.mdns_ipv4_scope = &env.scope;
        s.ptr_rr = ptr = ptr_rr("_http._tcp.local", "printer._http._tcp.local");
        s.srv_rr = srv = srv_rr("printer._http._tcp.local");
        host = a_rr("host.local", 0xc0000201);
        ASSERT_OK(hashmap_ensure_put(&env.manager.dnssd_registered_services, &string_hash_ops, s.id, &s));

        LinkAddress address = {
                .link = &env.link,
                .family = AF_INET,
                .mdns_address_rr = dns_resource_record_ref(host),
        };

        env.manager.mdns_shutting_down = true;

        ASSERT_OK(dns_scope_add_dnssd_registered_services(&env.scope));
        ASSERT_TRUE(dns_zone_is_empty(&env.scope.zone));

        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, srv, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, host, DNS_ZONE_ITEM_ESTABLISHED);
        ASSERT_OK(dns_scope_remove_dnssd_registered_services(&env.scope));
        ASSERT_NOT_NULL(dns_zone_get(&env.scope.zone, ptr));
        ASSERT_NOT_NULL(i = dns_zone_get(&env.scope.zone, srv));

        manager_verify_all(&env.manager);
        ASSERT_EQ((int) i->state, DNS_ZONE_ITEM_ESTABLISHED);
        ASSERT_NULL(i->probe_transaction);

        link_address_add_rrs(&address, /* force_remove= */ true);
        ASSERT_NOT_NULL(dns_zone_get(&env.scope.zone, host));
        ASSERT_PTR_EQ(address.mdns_address_rr, host);

        env.manager.mdns_support = env.link.mdns_support = RESOLVE_SUPPORT_YES;
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));
        LinkAddress fresh = {
                .link = &env.link,
                .family = AF_INET,
                .in_addr.in.s_addr = htobe32(0xc0000202),
        };
        link_address_add_rrs(&fresh, /* force_remove= */ false);
        ASSERT_NULL(fresh.mdns_address_rr);

        DnsScope ipv6 = {
                .manager = &env.manager,
                .link = &env.link,
                .protocol = DNS_PROTOCOL_MDNS,
                .family = AF_INET6,
                .cache.cache_max = DEFAULT_CACHE_MAX,
        };
        env.link.mdns_ipv6_scope = &ipv6;
        ASSERT_NOT_NULL(host6 = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_AAAA, "host.local"));
        host6->ttl = 120;
        host6->aaaa.in6_addr = (struct in6_addr) { .s6_addr = { 0x20, 0x01, 0x0d, 0xb8, [15] = 0x01 } };
        LinkAddress address6 = {
                .link = &env.link,
                .family = AF_INET6,
                .in_addr.in6 = host6->aaaa.in6_addr,
                .mdns_address_rr = dns_resource_record_ref(host6),
        };
        ASSERT_OK(dns_zone_put(&ipv6.zone, &ipv6, host6, /* probe= */ false));
        link_address_add_rrs(&address6, /* force_remove= */ true);
        ASSERT_NOT_NULL(dns_zone_get(&ipv6.zone, host6));
        ASSERT_PTR_EQ(address6.mdns_address_rr, host6);

        LinkAddress fresh6 = {
                .link = &env.link,
                .family = AF_INET6,
                .in_addr.in6.s6_addr = { 0x20, 0x01, 0x0d, 0xb8, [15] = 0x02 },
        };
        link_address_add_rrs(&fresh6, /* force_remove= */ false);
        ASSERT_NULL(fresh6.mdns_address_rr);

        dns_resource_record_unref(address6.mdns_address_rr);
        dns_zone_flush(&ipv6.zone);
        env.link.mdns_ipv6_scope = NULL;
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        dns_resource_record_unref(address.mdns_address_rr);
        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.link.mdns_ipv4_scope = NULL;
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* Point $NOTIFY_SOCKET at an abstract datagram socket of our own, and return that. */
static int notify_socket_new(void) {
        struct sockaddr_un sa = { .sun_family = AF_UNIX };
        int fd, n;

        fd = ASSERT_OK_ERRNO(socket(AF_UNIX, SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK, 0));
        n = snprintf(sa.sun_path + 1, sizeof(sa.sun_path) - 1, "test-dns-scope-%i", (int) getpid());
        ASSERT_OK_ERRNO(bind(fd, (struct sockaddr*) &sa, offsetof(struct sockaddr_un, sun_path) + 1 + n));
        ASSERT_OK_ERRNO(setenv("NOTIFY_SOCKET", strjoina("@", sa.sun_path + 1), /* overwrite= */ true));

        return fd;
}

/* A stop signal sends the goodbyes, without the host's own records, and holds the exit for a second: then
 * they go out again (RFC 6762 section 8.3), and the loop exits. A second signal during the grace second
 * exits right away, and so does a signal with nothing to withdraw. The exit handler sends nothing more. */
TEST(manager_dispatch_exit_signal) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *host = NULL, *srv = NULL;
        usec_t before, after, due;
        int code;

        host = a_rr("host.local", 0xc0000201);
        srv = srv_rr("printer._http._tcp.local");

        for (unsigned second_signal = 0; second_signal < 2; second_signal++) {
                _cleanup_(scope_env_teardown) ScopeEnv env = {};
                DnssdRegisteredService s = {
                        .id = (char*) "printer",
                        .manager = &env.manager,
                        .srv_rr = srv,
                };

                scope_env_setup(&env, DNS_PROTOCOL_MDNS);
                LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
                ASSERT_OK(hashmap_ensure_put(&env.manager.dnssd_registered_services, &string_hash_ops,
                                             s.id, &s));
                LinkAddress address = {
                        .link = &env.link,
                        .family = AF_INET,
                        .mdns_address_rr = host,
                };
                LIST_PREPEND(addresses, env.link.addresses, &address);
                zone_put_in_state(&env, host, DNS_ZONE_ITEM_ESTABLISHED);
                zone_put_in_state(&env, srv, DNS_ZONE_ITEM_ESTABLISHED);

                _cleanup_close_ int notify_fd = notify_socket_new();
                char notified[128] = {};

                /* Run the loop once and wait a little, so that its cached time lags behind, as after a slow
                 * send: the grace second counts from after the goodbyes, not from the loop's wakeup. */
                ASSERT_OK(sd_event_run(env.manager.event, /* timeout= */ 0));
                ASSERT_OK(usleep_safe(USEC_PER_MSEC));

                before = now(CLOCK_BOOTTIME);
                ASSERT_OK(manager_dispatch_exit_signal(/* s= */ NULL, /* si= */ NULL, &env.manager));
                after = now(CLOCK_BOOTTIME);
                ASSERT_TRUE(env.manager.mdns_shutting_down);
                ASSERT_OK_ERRNO(unsetenv("NOTIFY_SOCKET"));
                /* The unit leaves the running state with the goodbyes, not only a second later. */
                ASSERT_OK_ERRNO(recv(notify_fd, notified, sizeof(notified) - 1, MSG_DONTWAIT));
                ASSERT_NOT_NULL(strstr(notified, "STOPPING=1"));
                assert_goodbye_sent(&env, srv, /* unique= */ true);
                assert_no_packet(&env);
                ASSERT_ERROR(sd_event_get_exit_code(env.manager.event, &code), ENODATA);
                ASSERT_NOT_NULL(env.manager.mdns_goodbye_retransmit_event_source);
                ASSERT_OK(sd_event_source_get_time(env.manager.mdns_goodbye_retransmit_event_source, &due));
                ASSERT_GE(due, usec_add(before, USEC_PER_SEC));
                ASSERT_LE(due, usec_add(after, USEC_PER_SEC));

                if (second_signal) {
                        ASSERT_OK(manager_dispatch_exit_signal(/* s= */ NULL, /* si= */ NULL, &env.manager));
                        assert_no_packet(&env);
                } else {
                        ASSERT_OK(sd_event_source_set_time(
                                        env.manager.mdns_goodbye_retransmit_event_source, 1));
                        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, /* timeout= */ 0));
                        assert_goodbye_sent(&env, srv, /* unique= */ true);
                        assert_no_packet(&env);
                }
                ASSERT_OK(sd_event_get_exit_code(env.manager.event, &code));

                ASSERT_OK(on_mdns_exit(/* s= */ NULL, &env.manager));
                assert_no_packet(&env);

                env.manager.mdns_goodbye_retransmit_event_source =
                        sd_event_source_disable_unref(env.manager.mdns_goodbye_retransmit_event_source);
                LIST_REMOVE(addresses, env.link.addresses, &address);
                env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
                LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
        }

        /* Nothing to withdraw: the host's own records alone get no goodbye and do not hold the exit. */
        {
                _cleanup_(scope_env_teardown) ScopeEnv env = {};

                scope_env_setup(&env, DNS_PROTOCOL_MDNS);
                LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
                zone_put_in_state(&env, host, DNS_ZONE_ITEM_ESTABLISHED);

                ASSERT_OK(manager_dispatch_exit_signal(/* s= */ NULL, /* si= */ NULL, &env.manager));
                assert_no_packet(&env);
                ASSERT_NULL(env.manager.mdns_goodbye_retransmit_event_source);
                ASSERT_OK(sd_event_get_exit_code(env.manager.event, &code));

                LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
        }

        /* Nor does a registered service whose records are all still probing, e.g. one registered a moment
         * ago, next to the host's own records. */
        {
                _cleanup_(scope_env_teardown) ScopeEnv env = {};
                DnssdRegisteredService s = {
                        .id = (char*) "printer",
                        .manager = &env.manager,
                        .srv_rr = srv,
                };

                scope_env_setup(&env, DNS_PROTOCOL_MDNS);
                LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
                ASSERT_OK(hashmap_ensure_put(&env.manager.dnssd_registered_services, &string_hash_ops,
                                             s.id, &s));
                LinkAddress address = {
                        .link = &env.link,
                        .family = AF_INET,
                        .mdns_address_rr = host,
                };
                LIST_PREPEND(addresses, env.link.addresses, &address);
                zone_put_in_state(&env, host, DNS_ZONE_ITEM_ESTABLISHED);
                zone_put_in_state(&env, srv, DNS_ZONE_ITEM_PROBING);

                ASSERT_OK(manager_dispatch_exit_signal(/* s= */ NULL, /* si= */ NULL, &env.manager));
                assert_no_packet(&env);
                ASSERT_NULL(env.manager.mdns_goodbye_retransmit_event_source);
                ASSERT_OK(sd_event_get_exit_code(env.manager.event, &code));

                LIST_REMOVE(addresses, env.link.addresses, &address);
                env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
                LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
        }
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

        ASSERT_TRUE(dns_scope_withdraw_rrs(&env.scope, candidates));
        assert_goodbyes_sent(&env, srv, ptr);
        assert_no_packet(&env);
        ASSERT_TRUE(dns_zone_is_empty(&env.scope.zone));
}

/* UnregisterService() of the last service of its type: in one datagram, its records and the type's
 * enumeration PTR (RFC 6763 section 9) leave the zone with a goodbye, the PTRs without the cache-flush bit.
 * A service of the type whose records failed to render publishes nothing, the type included. The goodbye
 * goes out again a second later, like an announcement (RFC 6762 section 8.3), after which the queue and its
 * timer are done. Withdrawing what is gone already sends nothing and arms nothing, and neither does
 * unregistering the service without records, which must not crash either. */
TEST(dnssd_unregister_last_of_its_type) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *types = NULL, *ptr = NULL, *sub_ptr = NULL,
                *srv = NULL, *txt = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *gone = NULL;
        DnssdRegisteredService *s, *norecords;
        DnsResourceRecord *rr;
        usec_t before, after, due;
        int code;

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

        before = now(CLOCK_BOOTTIME);
        dnssd_registered_service_unregister(s);
        after = now(CLOCK_BOOTTIME);
        assert_goodbyes_sent(&env, types, ptr, sub_ptr, srv, txt);
        assert_no_packet(&env);
        ASSERT_TRUE(dns_zone_is_empty(&env.scope.zone));

        ASSERT_NOT_NULL(env.manager.mdns_withdrawal_retransmit_event_source);
        ASSERT_OK(sd_event_source_get_time(env.manager.mdns_withdrawal_retransmit_event_source, &due));
        ASSERT_GE(due, usec_add(before, USEC_PER_SEC));
        ASSERT_LE(due, usec_add(after, USEC_PER_SEC));

        ASSERT_OK(sd_event_source_set_time(env.manager.mdns_withdrawal_retransmit_event_source, 1));
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, /* timeout= */ 0));
        assert_goodbyes_sent(&env, types, ptr, sub_ptr, srv, txt);
        assert_no_packet(&env);
        ASSERT_TRUE(dns_answer_isempty(env.scope.pending_withdrawals));
        ASSERT_NULL(env.manager.mdns_withdrawal_retransmit_event_source);
        /* Outside a stop, the second transmission ends no event loop. */
        ASSERT_ERROR(sd_event_get_exit_code(env.manager.event, &code), ENODATA);

        ASSERT_OK(dns_answer_add_extend(&gone, srv, /* ifindex= */ 0, /* flags= */ 0, /* rrsig= */ NULL));
        ASSERT_OK(dnssd_withdraw_filtered(&env.manager, gone, /* except= */ NULL));
        assert_no_packet(&env);
        ASSERT_NULL(env.manager.mdns_withdrawal_retransmit_event_source);

        dnssd_registered_service_unregister(norecords);
        assert_no_packet(&env);
        ASSERT_NULL(env.manager.mdns_withdrawal_retransmit_event_source);
        ASSERT_TRUE(hashmap_isempty(env.manager.dnssd_registered_services));

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* UnregisterService() of one of two services of a type: its PTR gets its goodbye, without the cache-flush
 * bit, which would evict the other service's PTR from peer caches, and so does the second transmission,
 * although the zone still holds the other PTR under the same name. The type's enumeration PTR stays, as the
 * other service still publishes it, and so do that service's records, which are not announced again. */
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

        ASSERT_NOT_NULL(env.manager.mdns_withdrawal_retransmit_event_source);
        ASSERT_OK(sd_event_source_set_time(env.manager.mdns_withdrawal_retransmit_event_source, 1));
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, /* timeout= */ 0));
        assert_goodbyes_sent(&env, ptr, srv, txt);
        assert_no_packet(&env);

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* A service unregistered within a second of a namesake's withdrawal, after a peer won the name: the name is
 * the winner's now, and so is the same PTR, so the namesake's queued goodbyes must not go out a second
 * time, which would drop the winner's records from peer caches. That holds whatever data the namesake
 * published under the name, e.g. another port. */
TEST(dnssd_unregister_after_a_lost_conflict_drops_queued_goodbyes) {
        for (uint16_t port = 631; port <= 632; port++) {
                _cleanup_(scope_env_teardown) ScopeEnv env = {};
                _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = NULL, *srv = NULL, *txt = NULL;
                DnssdRegisteredService *a, *b;
                DnsResourceRecord *rr;

                scope_env_setup(&env, DNS_PROTOCOL_MDNS);
                env.manager.mdns_support = env.link.mdns_support = RESOLVE_SUPPORT_YES;
                LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
                ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));

                a = service_new(&env.manager, "printer", 631);
                ptr = dns_resource_record_ref(a->ptr_rr);
                srv = dns_resource_record_ref(a->srv_rr);
                txt = dns_resource_record_ref(a->txt_data_items->rr);
                FOREACH_ARGUMENT(rr, ptr, srv, txt)
                        zone_put_in_state(&env, rr, DNS_ZONE_ITEM_ESTABLISHED);
                env.scope.announced = true;

                dnssd_registered_service_unregister(a);
                assert_goodbyes_sent(&env, ptr, srv, txt);
                assert_no_packet(&env);
                ASSERT_NOT_NULL(env.manager.mdns_withdrawal_retransmit_event_source);

                /* Registered again, on the same port or another one, and the name lost to a peer. */
                b = service_new(&env.manager, "printer", port);
                zone_put_in_state(&env, b->ptr_rr, DNS_ZONE_ITEM_ESTABLISHED);
                zone_put_in_state(&env, b->srv_rr, DNS_ZONE_ITEM_WITHDRAWN);
                zone_put_in_state(&env, b->txt_data_items->rr, DNS_ZONE_ITEM_WITHDRAWN);
                b->withdrawn = true;

                dnssd_registered_service_unregister(b);
                assert_no_packet(&env);

                ASSERT_OK(sd_event_source_set_time(env.manager.mdns_withdrawal_retransmit_event_source, 1));
                ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, /* timeout= */ 0));
                assert_no_packet(&env);

                env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
                env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
                LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
        }
}

/* The same on two links, where the namesake lost the name on the first one only, and was still probing on
 * the other: there, the goodbyes queued are the first service's alone, and they still go out a second time,
 * as the namesake's withdrawal sends none for records that never passed probing. */
TEST(dnssd_unregister_after_a_lost_conflict_keeps_queued_goodbyes_elsewhere) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = NULL, *srv = NULL, *txt = NULL;
        DnssdRegisteredService *a, *b;
        DnsResourceRecord *rr;
        DnsZoneItem *i;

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

        a = service_new(&env.manager, "printer", 631);
        ptr = dns_resource_record_ref(a->ptr_rr);
        srv = dns_resource_record_ref(a->srv_rr);
        txt = dns_resource_record_ref(a->txt_data_items->rr);
        FOREACH_ARGUMENT(rr, ptr, srv, txt) {
                zone_put_in_state(&env, rr, DNS_ZONE_ITEM_ESTABLISHED);
                ASSERT_OK(dns_zone_put(&other.zone, &other, rr, /* probe= */ false));
        }

        dnssd_registered_service_unregister(a);
        assert_goodbyes_sent(&env, ptr, srv, txt);
        assert_goodbyes_sent(&env, ptr, srv, txt);
        assert_no_packet(&env);

        /* Registered again with the same records: lost on the first link, still probing on the other. */
        b = service_new(&env.manager, "printer", 631);
        zone_put_in_state(&env, b->ptr_rr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, b->srv_rr, DNS_ZONE_ITEM_WITHDRAWN);
        zone_put_in_state(&env, b->txt_data_items->rr, DNS_ZONE_ITEM_WITHDRAWN);
        FOREACH_ARGUMENT(rr, b->ptr_rr, b->srv_rr, b->txt_data_items->rr)
                ASSERT_OK(dns_zone_put(&other.zone, &other, rr, /* probe= */ false));
        FOREACH_ARGUMENT(rr, b->srv_rr, b->txt_data_items->rr) {
                ASSERT_NOT_NULL(i = dns_zone_get(&other.zone, rr));
                i->state = DNS_ZONE_ITEM_PROBING;
        }
        b->withdrawn = true;

        dnssd_registered_service_unregister(b);
        assert_no_packet(&env);
        ASSERT_TRUE(dns_answer_isempty(env.scope.pending_withdrawals));
        ASSERT_EQ(dns_answer_size(other.pending_withdrawals), 3u);

        ASSERT_OK(sd_event_source_set_time(env.manager.mdns_withdrawal_retransmit_event_source, 1));
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, /* timeout= */ 0));
        assert_goodbyes_sent(&env, ptr, srv, txt);
        assert_no_packet(&env);

        dns_answer_unref(other.pending_withdrawals);
        dns_zone_flush(&other.zone);
        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &other);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* UnregisterService() withdraws the service on every mDNS scope that holds its records, each with a goodbye
 * of its own, queued there for the second transmission, and takes them out of every zone. */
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
        ASSERT_TRUE(dns_answer_contains(env.scope.pending_withdrawals, srv));
        ASSERT_TRUE(dns_answer_contains(other.pending_withdrawals, srv));

        dns_answer_unref(other.pending_withdrawals);
        dns_zone_flush(&other.zone);
        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &other);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* A withdrawal waiting for its second transmission holds the exit too, also without any registered service:
 * until that goes out, a second after the first, and the goodbyes' pass at the end of the grace second has
 * run. When the event loop exits otherwise, e.g. on a second stop signal, the exit handler sends what is
 * still queued, as the timer no longer fires then. */
TEST(manager_exit_sends_queued_withdrawals) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *srv = NULL;

        srv = srv_rr("printer._http._tcp.local");

        /* 0: an exit without a stop signal; 1: a stop signal, held until the timer; 2: a second signal. */
        for (unsigned variant = 0; variant < 3; variant++) {
                _cleanup_(scope_env_teardown) ScopeEnv env = {};
                _cleanup_(dns_answer_unrefp) DnsAnswer *gone = NULL;
                int code;

                scope_env_setup(&env, DNS_PROTOCOL_MDNS);
                LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
                zone_put_in_state(&env, srv, DNS_ZONE_ITEM_ESTABLISHED);
                ASSERT_OK(dns_answer_add_extend(&gone, srv, /* ifindex= */ 0, /* flags= */ 0,
                                                /* rrsig= */ NULL));
                ASSERT_TRUE(dns_scope_withdraw_rrs(&env.scope, gone));
                manager_arm_mdns_withdrawal_retransmit(&env.manager);
                assert_goodbye_sent(&env, srv, /* unique= */ true);

                if (variant > 0) {
                        ASSERT_OK(manager_dispatch_exit_signal(/* s= */ NULL, /* si= */ NULL, &env.manager));
                        assert_no_packet(&env);
                        ASSERT_TRUE(env.manager.mdns_shutting_down);
                        ASSERT_NOT_NULL(env.manager.mdns_goodbye_retransmit_event_source);
                        ASSERT_ERROR(sd_event_get_exit_code(env.manager.event, &code), ENODATA);
                }

                if (variant == 1) {
                        ASSERT_OK(sd_event_source_set_time(
                                        env.manager.mdns_withdrawal_retransmit_event_source, 1));
                        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, /* timeout= */ 0));
                        assert_goodbye_sent(&env, srv, /* unique= */ true);
                        assert_no_packet(&env);
                        ASSERT_ERROR(sd_event_get_exit_code(env.manager.event, &code), ENODATA);

                        /* The goodbyes' pass, with nothing to carry here. */
                        ASSERT_OK(sd_event_source_set_time(
                                        env.manager.mdns_goodbye_retransmit_event_source, 1));
                        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, /* timeout= */ 0));
                        ASSERT_OK(sd_event_get_exit_code(env.manager.event, &code));
                } else {
                        if (variant == 2) {
                                ASSERT_OK(manager_dispatch_exit_signal(/* s= */ NULL, /* si= */ NULL,
                                                                       &env.manager));
                                assert_no_packet(&env);
                                ASSERT_OK(sd_event_get_exit_code(env.manager.event, &code));
                        }

                        ASSERT_OK(on_mdns_exit(/* s= */ NULL, &env.manager));
                        assert_goodbye_sent(&env, srv, /* unique= */ true);
                }

                assert_no_packet(&env);
                ASSERT_NULL(env.manager.mdns_withdrawal_retransmit_event_source);

                env.manager.mdns_goodbye_retransmit_event_source =
                        sd_event_source_disable_unref(env.manager.mdns_goodbye_retransmit_event_source);
                LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
        }
}

/* A stop held only for a withdrawal's second transmission, as every published record was still probing, e.g.
 * right after a hostname change: the goodbyes' pass at the end of the grace second covers the records whose
 * probes finished meanwhile, as they may have been announced before. */
TEST(manager_exit_hold_covers_probes_finished_meanwhile) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *srv = NULL, *other = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *gone = NULL;
        int code;

        srv = srv_rr("printer._http._tcp.local");
        other = srv_rr("scanner._http._tcp.local");

        DnssdRegisteredService s = {
                .id = (char*) "printer",
                .manager = &env.manager,
                .srv_rr = srv,
        };

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
        ASSERT_OK(hashmap_ensure_put(&env.manager.dnssd_registered_services, &string_hash_ops, s.id, &s));
        zone_put_in_state(&env, srv, DNS_ZONE_ITEM_PROBING);
        zone_put_in_state(&env, other, DNS_ZONE_ITEM_ESTABLISHED);
        ASSERT_OK(dns_answer_add_extend(&gone, other, /* ifindex= */ 0, /* flags= */ 0, /* rrsig= */ NULL));
        ASSERT_TRUE(dns_scope_withdraw_rrs(&env.scope, gone));
        manager_arm_mdns_withdrawal_retransmit(&env.manager);
        assert_goodbye_sent(&env, other, /* unique= */ true);

        ASSERT_OK(manager_dispatch_exit_signal(/* s= */ NULL, /* si= */ NULL, &env.manager));
        assert_no_packet(&env);

        /* The probe finishes. */
        dns_zone_get(&env.scope.zone, srv)->state = DNS_ZONE_ITEM_ESTABLISHED;

        ASSERT_OK(sd_event_source_set_time(env.manager.mdns_withdrawal_retransmit_event_source, 1));
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, /* timeout= */ 0));
        assert_goodbye_sent(&env, other, /* unique= */ true);
        assert_no_packet(&env);
        ASSERT_ERROR(sd_event_get_exit_code(env.manager.event, &code), ENODATA);

        ASSERT_OK(sd_event_source_set_time(env.manager.mdns_goodbye_retransmit_event_source, 1));
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, /* timeout= */ 0));
        assert_goodbye_sent(&env, srv, /* unique= */ true);
        assert_no_packet(&env);
        ASSERT_OK(sd_event_get_exit_code(env.manager.event, &code));

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* The exit waits for both second transmissions, the shutdown goodbyes' and a withdrawal's, in either order:
 * here of a withdrawal queued just before the stop signal, or during the grace second. */
TEST(manager_exit_waits_for_both_retransmissions) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *srv = NULL, *other = NULL;

        srv = srv_rr("printer._http._tcp.local");
        other = srv_rr("scanner._http._tcp.local");

        for (unsigned before_stop = 0; before_stop < 2; before_stop++) {
                _cleanup_(scope_env_teardown) ScopeEnv env = {};
                _cleanup_(dns_answer_unrefp) DnsAnswer *gone = NULL;
                DnssdRegisteredService s = {
                        .id = (char*) "printer",
                        .manager = &env.manager,
                        .srv_rr = srv,
                };
                int code;

                scope_env_setup(&env, DNS_PROTOCOL_MDNS);
                LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
                ASSERT_OK(hashmap_ensure_put(&env.manager.dnssd_registered_services, &string_hash_ops,
                                             s.id, &s));
                zone_put_in_state(&env, srv, DNS_ZONE_ITEM_ESTABLISHED);
                zone_put_in_state(&env, other, DNS_ZONE_ITEM_ESTABLISHED);
                ASSERT_OK(dns_answer_add_extend(&gone, other, /* ifindex= */ 0, /* flags= */ 0,
                                                /* rrsig= */ NULL));

                if (before_stop) {
                        ASSERT_TRUE(dns_scope_withdraw_rrs(&env.scope, gone));
                        manager_arm_mdns_withdrawal_retransmit(&env.manager);
                        assert_goodbye_sent(&env, other, /* unique= */ true);

                        ASSERT_OK(manager_dispatch_exit_signal(/* s= */ NULL, /* si= */ NULL, &env.manager));
                        assert_goodbye_sent(&env, srv, /* unique= */ true);
                        assert_no_packet(&env);

                        ASSERT_OK(sd_event_source_set_time(
                                        env.manager.mdns_withdrawal_retransmit_event_source, 1));
                        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, /* timeout= */ 0));
                        assert_goodbye_sent(&env, other, /* unique= */ true);
                        assert_no_packet(&env);
                        ASSERT_ERROR(sd_event_get_exit_code(env.manager.event, &code), ENODATA);

                        ASSERT_OK(sd_event_source_set_time(
                                        env.manager.mdns_goodbye_retransmit_event_source, 1));
                        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, /* timeout= */ 0));
                        assert_goodbye_sent(&env, srv, /* unique= */ true);
                } else {
                        ASSERT_OK(manager_dispatch_exit_signal(/* s= */ NULL, /* si= */ NULL, &env.manager));
                        assert_goodbyes_sent(&env, srv, other);
                        assert_no_packet(&env);

                        ASSERT_TRUE(dns_scope_withdraw_rrs(&env.scope, gone));
                        manager_arm_mdns_withdrawal_retransmit(&env.manager);
                        assert_goodbye_sent(&env, other, /* unique= */ true);

                        ASSERT_OK(sd_event_source_set_time(
                                        env.manager.mdns_goodbye_retransmit_event_source, 1));
                        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, /* timeout= */ 0));
                        assert_goodbye_sent(&env, srv, /* unique= */ true);
                        assert_no_packet(&env);
                        ASSERT_ERROR(sd_event_get_exit_code(env.manager.event, &code), ENODATA);

                        ASSERT_OK(sd_event_source_set_time(
                                        env.manager.mdns_withdrawal_retransmit_event_source, 1));
                        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, /* timeout= */ 0));
                        assert_goodbye_sent(&env, other, /* unique= */ true);
                }
                assert_no_packet(&env);
                ASSERT_OK(sd_event_get_exit_code(env.manager.event, &code));

                env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
                LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
        }
}

/* UnregisterService() during the stop's grace second, e.g. by a client that exits at the stop too: the
 * service goes, but the zones stay frozen, and the shutdown goodbyes' second transmission covers it, also
 * when it was the last one. Nothing else goes out, and nothing else holds the exit. */
TEST(dnssd_unregister_during_the_stop_hold) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *types = NULL, *ptr = NULL, *srv = NULL,
                *txt = NULL;
        DnssdRegisteredService *s;
        DnsResourceRecord *rr;
        int code;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        env.manager.mdns_support = env.link.mdns_support = RESOLVE_SUPPORT_YES;
        LIST_PREPEND(scopes, env.manager.dns_scopes, &env.scope);
        ASSERT_NOT_NULL(env.manager.mdns_hostname = strdup("host.local"));

        s = service_new(&env.manager, "printer", 631);
        types = ptr_rr("_services._dns-sd._udp.local", "_http._tcp.local");
        ptr = dns_resource_record_ref(s->ptr_rr);
        srv = dns_resource_record_ref(s->srv_rr);
        txt = dns_resource_record_ref(s->txt_data_items->rr);
        FOREACH_ARGUMENT(rr, types, ptr, srv, txt)
                zone_put_in_state(&env, rr, DNS_ZONE_ITEM_ESTABLISHED);

        ASSERT_OK(manager_dispatch_exit_signal(/* s= */ NULL, /* si= */ NULL, &env.manager));
        assert_goodbyes_sent(&env, types, ptr, srv, txt);
        assert_no_packet(&env);

        dnssd_registered_service_unregister(s);
        assert_no_packet(&env);
        ASSERT_TRUE(hashmap_isempty(env.manager.dnssd_registered_services));
        ASSERT_NULL(env.manager.mdns_withdrawal_retransmit_event_source);
        FOREACH_ARGUMENT(rr, types, ptr, srv, txt)
                ASSERT_NOT_NULL(dns_zone_get(&env.scope.zone, rr));

        ASSERT_OK(sd_event_source_set_time(env.manager.mdns_goodbye_retransmit_event_source, 1));
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, /* timeout= */ 0));
        assert_goodbyes_sent(&env, types, ptr, srv, txt);
        assert_no_packet(&env);
        ASSERT_OK(sd_event_get_exit_code(env.manager.event, &code));

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.mdns_hostname = mfree(env.manager.mdns_hostname);
        LIST_REMOVE(scopes, env.manager.dns_scopes, &env.scope);
}

/* A conflict lost in the grace second still withdraws the record, deferring to the winner, on both address
 * families, as the goodbye's second transmission would otherwise carry it on the other one. But it marks no
 * service for a new name and schedules no rename: the next instance probes anew. */
TEST(dns_zone_item_conflict_during_the_stop_hold) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *srv = NULL;
        DnssdRegisteredService s = {
                .id = (char*) "lost",
                .manager = &env.manager,
        };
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
        s.srv_rr = srv = srv_rr("lost._http._tcp.local");
        ASSERT_OK(hashmap_ensure_put(&env.manager.dnssd_registered_services, &string_hash_ops, s.id, &s));
        zone_put_in_state(&env, srv, DNS_ZONE_ITEM_ESTABLISHED);
        ASSERT_NOT_NULL(i = dns_zone_get(&env.scope.zone, srv));
        ASSERT_OK(dns_zone_put(&ipv6.zone, &ipv6, srv, /* probe= */ false));
        ASSERT_NOT_NULL(j = dns_zone_get(&ipv6.zone, srv));

        env.manager.mdns_shutting_down = true;
        dns_zone_item_conflict(i);
        ASSERT_EQ((int) i->state, DNS_ZONE_ITEM_WITHDRAWN);
        ASSERT_EQ((int) j->state, DNS_ZONE_ITEM_WITHDRAWN);
        ASSERT_FALSE(s.withdrawn);
        ASSERT_NULL(env.manager.dnssd_rename_event_source);

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        dns_zone_flush(&ipv6.zone);
        env.link.mdns_ipv4_scope = env.link.mdns_ipv6_scope = NULL;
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
        ASSERT_TRUE(dns_scope_shutdown_goodbye_has_content(&ipv6));

        dns_zone_item_conflict(i);
        ASSERT_EQ((int) i->state, DNS_ZONE_ITEM_WITHDRAWN);
        ASSERT_EQ((int) j->state, DNS_ZONE_ITEM_WITHDRAWN);
        ASSERT_FALSE(dns_scope_shutdown_goodbye_has_content(&ipv6));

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

        env.manager.mdns_shutting_down = true;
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
        ASSERT_NULL(env.manager.mdns_withdrawal_retransmit_event_source);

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
 * publishes the same PTR there, and a goodbye still queued for them there is dropped. They leave its other
 * links with one, sent again a second later, so that peers there drop the old name. The type's enumeration
 * PTR stays. */
TEST(dnssd_rename_moves_the_records) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *types = NULL, *ptr = NULL, *srv = NULL,
                *txt = NULL, *namesake = NULL;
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

        /* Goodbyes for the name, still queued on the first link, e.g. from an unregistration of the same
         * service, or of a namesake on another port, a moment before it was registered again and lost the
         * name. */
        namesake = srv_rr("printer._http._tcp.local");
        FOREACH_ARGUMENT(rr, ptr, srv, txt, namesake)
                ASSERT_OK(dns_answer_add_extend(&env.scope.pending_withdrawals, rr, /* ifindex= */ 0,
                                                /* flags= */ 0, /* rrsig= */ NULL));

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

        /* The second transmission, flushed directly: the loop would also run the new records' probes. */
        ASSERT_TRUE(dns_answer_isempty(env.scope.pending_withdrawals));
        ASSERT_NOT_NULL(env.manager.mdns_withdrawal_retransmit_event_source);
        dns_scope_flush_pending_withdrawals(&env.scope);
        dns_scope_flush_pending_withdrawals(&other);
        assert_goodbyes_sent(&env, ptr, srv, txt);
        assert_no_packet(&env);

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
        ASSERT_NULL(env.manager.mdns_withdrawal_retransmit_event_source);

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

/* A real zone holds what its PTRs lead to, and a refresh, like a goodbye, carries a PTR only with its target.
 * Put an established record under each PTR target that the zone lacks, an SRV for a DNS-SD instance and an
 * A record for a host, so that the refresh tests can set up the PTRs alone. */
static void zone_put_ptr_targets(DnsScope *scope) {
        _cleanup_strv_free_ char **targets = NULL;
        DnsZoneItem *z;

        HASHMAP_FOREACH(z, scope->zone.by_key)
                LIST_FOREACH(by_key, i, z)
                        if (i->rr->key->type == DNS_TYPE_PTR &&
                            !hashmap_contains(scope->zone.by_name, i->rr->ptr.name))
                                ASSERT_OK(strv_extend(&targets, i->rr->ptr.name));

        STRV_FOREACH(t, targets) {
                _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;

                if (hashmap_contains(scope->zone.by_name, *t))
                        continue;

                rr = endswith(*t, "._tcp.local") || endswith(*t, "._udp.local") ? srv_rr(*t) :
                                                                                     a_rr(*t, 0xc0000201);
                ASSERT_OK(dns_zone_put(&scope->zone, scope, rr, /* probe= */ false));
        }
}

/* Another responder, 192.0.2.2, multicasts a copy of 'rr' with the given TTL, which 'scope' receives. */
static void receive_copy_on(DnsScope *scope, DnsResourceRecord *rr, uint32_t ttl) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *copy = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        union in_addr_union sender = { .in.s_addr = htobe32(0xc0000202) };

        zone_put_ptr_targets(scope);
        ASSERT_NOT_NULL(copy = dns_resource_record_copy(rr));
        copy->ttl = ttl;
        p = make_reply(DNS_PROTOCOL_MDNS, copy, &sender);
        dns_scope_check_conflicts(scope, p);
}

static void receive_copy(ScopeEnv *env, DnsResourceRecord *rr, uint32_t ttl) {
        receive_copy_on(&env->scope, rr, ttl);
}

/* Another responder, 192.0.2.2, multicasts one response with all of 'rrs', each with its TTL from 'ttls',
 * and with the cache-flush bit iff 'unique', e.g. the goodbye packet of a host that leaves. */
static void receive_response(
                ScopeEnv *env,
                DnsResourceRecord *const *rrs,
                const uint32_t *ttls,
                const bool *unique,
                size_t n) {

        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;

        ASSERT_OK(dns_packet_new(&p, DNS_PROTOCOL_MDNS, /* min_alloc_dsize= */ 0, DNS_PACKET_SIZE_MAX));
        DNS_PACKET_HEADER(p)->flags = htobe16(DNS_PACKET_MAKE_FLAGS(
                                                              1 /* qr */,
                                                              0 /* opcode */,
                                                              1 /* aa */,
                                                              0 /* tc */,
                                                              0 /* rd */,
                                                              0 /* ra */,
                                                              0 /* ad */,
                                                              0 /* cd */,
                                                              DNS_RCODE_SUCCESS));

        for (size_t k = 0; k < n; k++) {
                _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *copy = NULL;

                ASSERT_NOT_NULL(copy = dns_resource_record_copy(rrs[k]));
                copy->ttl = ttls[k];
                ASSERT_OK(dns_packet_append_rr(p, copy, unique[k] ? DNS_ANSWER_CACHE_FLUSH : 0,
                                               /* start= */ NULL, /* rdata_start= */ NULL));
        }
        DNS_PACKET_HEADER(p)->ancount = htobe16((uint16_t) n);

        p->family = AF_INET;
        p->sender.in.s_addr = htobe32(0xc0000202);
        p->destination.in = MDNS_MULTICAST_IPV4_ADDRESS;

        zone_put_ptr_targets(&env->scope);
        dns_scope_check_conflicts(&env->scope, p);
}

/* Another responder sends a copy of 'rr' with the given TTL, from 'sender' to 'destination'. */
static void receive_copy_from_to(
                ScopeEnv *env,
                DnsResourceRecord *rr,
                uint32_t ttl,
                int family,
                const char *sender,
                const char *destination) {

        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *copy = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        union in_addr_union s, d;

        ASSERT_OK(in_addr_from_string(family, sender, &s));
        ASSERT_OK(in_addr_from_string(family, destination, &d));
        ASSERT_NOT_NULL(copy = dns_resource_record_copy(rr));
        copy->ttl = ttl;
        p = make_reply(env->scope.protocol, copy, &s);
        p->family = family;
        p->destination = d;
        zone_put_ptr_targets(&env->scope);
        dns_scope_check_conflicts(&env->scope, p);
}

/* Check whether the scope's refresh timer is armed. */
static bool refresh_armed(ScopeEnv *env) {
        sd_event_source *s = env->scope.mdns_refresh_event_source;

        return ASSERT_OK(sd_event_source_get_enabled(s, /* ret= */ NULL)) > 0;
}

/* Run the event loop until the refresh timer, which must be armed, has fired. */
static void run_until_refresh(ScopeEnv *env) {
        ASSERT_TRUE(refresh_armed(env));

        for (unsigned n = 0; refresh_armed(env); n++) {
                ASSERT_LT(n, 50u);
                ASSERT_OK(sd_event_run(env->manager.event, 100 * USEC_PER_MSEC));
        }
}

/* Run the event loop until the scope has sent a datagram. */
static void run_until_packet(ScopeEnv *env) {
        for (unsigned n = 0;; n++) {
                uint8_t byte;

                if (recv(env->sockets[1], &byte, sizeof(byte), MSG_PEEK|MSG_DONTWAIT) >= 0)
                        return;
                ASSERT_EQ(errno, EAGAIN);

                ASSERT_LT(n, 50u);
                ASSERT_OK(sd_event_run(env->manager.event, 100 * USEC_PER_MSEC));
        }
}

/* The time the refresh timer, which must be armed, is armed for. */
static usec_t refresh_time(ScopeEnv *env) {
        usec_t t;

        ASSERT_TRUE(refresh_armed(env));
        ASSERT_OK(sd_event_source_get_time(env->scope.mdns_refresh_event_source, &t));
        return t;
}

/* The next datagram must announce exactly 'rrs', each with our TTL, and with the cache-flush bit iff
 * 'unique'. */
static void assert_refresh_sent_n(
                ScopeEnv *env,
                DnsResourceRecord *const *rrs,
                const bool *unique,
                size_t n) {

        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;

        p = recv_mdns_packet(env);
        ASSERT_EQ(DNS_PACKET_QR(p), 1);
        ASSERT_EQ(dns_answer_size(p->answer), n);
        for (size_t k = 0; k < n; k++) {
                DnsAnswerItem *item, *found = NULL;

                DNS_ANSWER_FOREACH_ITEM(item, p->answer)
                        if (dns_resource_record_equal(item->rr, rrs[k]) > 0)
                                found = item;

                ASSERT_NOT_NULL(found);
                ASSERT_EQ(found->rr->ttl, rrs[k]->ttl);
                ASSERT_EQ(!FLAGS_SET(found->flags, DNS_ANSWER_SHARED_OWNER), unique[k]);
        }
}

static void assert_refresh_sent(ScopeEnv *env, DnsResourceRecord *rr, bool unique) {
        assert_refresh_sent_n(env, &rr, &unique, 1);
}

/* RFC 6762 section 6.6: a goodbye from another host for a record we publish too, here the shared PTR of a
 * DNS-SD instance, would have queriers drop it a second later (section 10.1). We announce it again, with our
 * TTL, after the 20-120 ms of section 6. */
TEST(dns_scope_check_conflicts_mdns_refresh_after_goodbye) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = NULL;
        usec_t before, when, again;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        ptr = ptr_rr("_http._tcp.local", "shared._http._tcp.local");
        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);

        before = now(CLOCK_BOOTTIME);
        receive_copy(&env, ptr, /* ttl= */ 0);
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 1u);
        ASSERT_OK(sd_event_source_get_time(env.scope.mdns_refresh_event_source, &when));
        ASSERT_GE(when, before + 20 * USEC_PER_MSEC);
        ASSERT_LE(when, now(CLOCK_BOOTTIME) + 120 * USEC_PER_MSEC);

        /* A second goodbye before the refresh goes out neither queues the record again nor moves the
         * timer. */
        receive_copy(&env, ptr, /* ttl= */ 0);
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 1u);
        ASSERT_OK(sd_event_source_get_time(env.scope.mdns_refresh_event_source, &again));
        ASSERT_EQ(again, when);

        run_until_refresh(&env);
        assert_refresh_sent(&env, ptr, /* unique= */ false);
        assert_no_packet(&env);
        ASSERT_NULL(env.scope.mdns_pending_refresh);
}

/* Unique records sent with less than half our TTL: their refresh carries the cache-flush bit, like our
 * announcements. The PTR of an address is one too, unlike the PTRs of DNS-SD. */
TEST(dns_scope_check_conflicts_mdns_refresh_unique_record) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *a = NULL, *reverse = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        a = a_rr("host.local", 0xc0000264);
        reverse = ptr_rr("100.2.0.192.in-addr.arpa", "host.local");
        zone_put_in_state(&env, a, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, reverse, DNS_ZONE_ITEM_ESTABLISHED);

        DnsResourceRecord *rrs[] = { a, reverse };
        const uint32_t ttls[] = { 59, 59 };
        const bool unique[] = { true, true };
        receive_response(&env, rrs, ttls, unique, ELEMENTSOF(rrs));
        run_until_refresh(&env);
        assert_refresh_sent_n(&env, rrs, unique, ELEMENTSOF(rrs));
        assert_no_packet(&env);
}

/* The goodbye packet of a host that leaves carries all its records. We refresh those we publish too, here
 * the shared PTRs of a DNS-SD instance and of its service type, both without the cache-flush bit. We
 * refresh neither the PTR of the host's own instance, though it has the same name and type as ours, nor
 * the host's address. */
TEST(dns_scope_check_conflicts_mdns_refresh_records_of_a_goodbye_packet) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *address = NULL, *theirs = NULL,
                *instance = NULL, *enumeration = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        address = a_rr("other.local", 0xc0000202);
        theirs = ptr_rr("_http._tcp.local", "other._http._tcp.local");
        instance = ptr_rr("_http._tcp.local", "shared._http._tcp.local");
        enumeration = ptr_rr("_services._dns-sd._udp.local", "_http._tcp.local");
        zone_put_in_state(&env, instance, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, enumeration, DNS_ZONE_ITEM_ESTABLISHED);

        DnsResourceRecord *goodbye[] = { address, theirs, instance, enumeration };
        const uint32_t ttls[] = { 0, 0, 0, 0 };
        const bool goodbye_unique[] = { true, false, false, false };
        receive_response(&env, goodbye, ttls, goodbye_unique, ELEMENTSOF(goodbye));
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 2u);

        DnsResourceRecord *ours[] = { instance, enumeration };
        const bool unique[] = { false, false };
        run_until_refresh(&env);
        assert_refresh_sent_n(&env, ours, unique, ELEMENTSOF(ours));
        assert_no_packet(&env);
}

/* Exactly half our TTL calls for no refresh, less than half does (RFC 6762 section 6.6). */
TEST(dns_scope_check_conflicts_mdns_refresh_below_half_the_ttl) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *a = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        a = a_rr("host.local", 0xc0000264);
        zone_put_in_state(&env, a, DNS_ZONE_ITEM_ESTABLISHED);

        receive_copy(&env, a, 60);
        ASSERT_NULL(env.scope.mdns_pending_refresh);
        ASSERT_NULL(env.scope.mdns_refresh_event_source);

        receive_copy(&env, a, 59);
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 1u);
        ASSERT_TRUE(refresh_armed(&env));
}

/* Against a TTL of 121, 60 is less than half and 61 is not. resolved publishes all its mDNS records with a
 * TTL of 120 (MDNS_DEFAULT_TTL), so this pins the comparison, not a case seen today. */
TEST(dns_scope_check_conflicts_mdns_refresh_below_half_an_odd_ttl) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *a = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        a = a_rr("host.local", 0xc0000264);
        a->ttl = 121;
        zone_put_in_state(&env, a, DNS_ZONE_ITEM_ESTABLISHED);

        receive_copy(&env, a, 61);
        ASSERT_NULL(env.scope.mdns_pending_refresh);

        receive_copy(&env, a, 60);
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 1u);
}

/* RFC 6762 section 7.4: a copy with at least our TTL, sent while our refresh waits, does what the refresh
 * would do for that record, which then stays unsent. A copy with less than our TTL leaves the refresh
 * pending. */
TEST(dns_scope_check_conflicts_mdns_refresh_suppressed_by_our_ttl) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = NULL, *enumeration = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        ptr = ptr_rr("_http._tcp.local", "shared._http._tcp.local");
        enumeration = ptr_rr("_services._dns-sd._udp.local", "_http._tcp.local");
        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, enumeration, DNS_ZONE_ITEM_ESTABLISHED);

        receive_copy(&env, ptr, /* ttl= */ 0);
        receive_copy(&env, enumeration, /* ttl= */ 0);
        receive_copy(&env, ptr, 119);
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 2u);
        receive_copy(&env, ptr, 120);
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 1u);
        ASSERT_TRUE(dns_answer_contains(env.scope.mdns_pending_refresh, enumeration));
        receive_copy(&env, enumeration, 4500);
        ASSERT_NULL(env.scope.mdns_pending_refresh);

        /* Nothing goes out, also once the refresh would have been due, so the next refresh of either need not
         * wait a second. */
        if (refresh_armed(&env))
                run_until_refresh(&env);
        assert_no_packet(&env);
        ASSERT_EQ(dns_zone_get(&env.scope.zone, ptr)->mdns_refreshed_usec, 0u);
        ASSERT_EQ(dns_zone_get(&env.scope.zone, enumeration)->mdns_refreshed_usec, 0u);
}

/* Only what the zone has established is refreshed: nothing being verified, and nothing removed from the
 * zone, or withdrawn, before the refresh is due. The type's enumeration PTR goes out as long as another
 * instance of the type stays. */
TEST(dns_scope_check_conflicts_mdns_refresh_only_established_records) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *verifying = NULL, *ptr = NULL,
                *withdrawn = NULL, *enumeration = NULL, *kept = NULL;
        DnsZoneItem *i;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        verifying = a_rr("verifying.local", 0xc0000204);
        zone_put_in_state(&env, verifying, DNS_ZONE_ITEM_VERIFYING);
        receive_copy(&env, verifying, /* ttl= */ 0);
        ASSERT_NULL(env.scope.mdns_pending_refresh);
        ASSERT_NULL(env.scope.mdns_refresh_event_source);

        ptr = ptr_rr("_http._tcp.local", "shared._http._tcp.local");
        withdrawn = ptr_rr("_http._tcp.local", "withdrawn._http._tcp.local");
        enumeration = ptr_rr("_services._dns-sd._udp.local", "_http._tcp.local");
        kept = ptr_rr("_http._tcp.local", "kept._http._tcp.local");
        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, withdrawn, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, enumeration, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, kept, DNS_ZONE_ITEM_ESTABLISHED);
        receive_copy(&env, ptr, /* ttl= */ 0);
        receive_copy(&env, withdrawn, /* ttl= */ 0);
        receive_copy(&env, enumeration, /* ttl= */ 0);
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 3u);

        /* Remove one record from the zone, and withdraw another, as dns_scope_announce() does with a PTR
         * whose instance is gone. */
        dns_zone_remove_rr(&env.scope.zone, ptr);
        ASSERT_NOT_NULL(i = dns_zone_get(&env.scope.zone, withdrawn));
        i->state = DNS_ZONE_ITEM_WITHDRAWN;
        run_until_refresh(&env);
        assert_refresh_sent(&env, enumeration, /* unique= */ false);
        assert_no_packet(&env);
}

/* RFC 6762 section 6: a record goes out at most once a second, so its refresh right after the last one waits
 * until a second has passed, and no longer: the second after a goodbye is all the time there is (section
 * 10.1). The wait is the record's own: another record's refresh still goes out after the usual 20-120 ms,
 * without the waiting record. */
TEST(dns_scope_check_conflicts_mdns_refresh_at_most_once_a_second) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = NULL, *other = NULL;
        usec_t before, when, last;
        DnsZoneItem *i;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        ptr = ptr_rr("_http._tcp.local", "shared._http._tcp.local");
        other = ptr_rr("_http._tcp.local", "other._http._tcp.local");
        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, other, DNS_ZONE_ITEM_ESTABLISHED);
        ASSERT_NOT_NULL(i = dns_zone_get(&env.scope.zone, ptr));

        receive_copy(&env, ptr, /* ttl= */ 0);
        before = now(CLOCK_BOOTTIME);
        run_until_refresh(&env);
        assert_refresh_sent(&env, ptr, /* unique= */ false);

        /* The time of the last refresh is when it went out, on CLOCK_BOOTTIME like the timer. */
        ASSERT_GE(i->mdns_refreshed_usec, before);
        ASSERT_LE(i->mdns_refreshed_usec, now(CLOCK_BOOTTIME));
        last = i->mdns_refreshed_usec;

        receive_copy(&env, ptr, /* ttl= */ 0);
        ASSERT_EQ(refresh_time(&env), last + USEC_PER_SEC);

        before = now(CLOCK_BOOTTIME);
        receive_copy(&env, other, /* ttl= */ 0);
        ASSERT_OK(sd_event_source_get_time(env.scope.mdns_refresh_event_source, &when));
        ASSERT_GE(when, before + 20 * USEC_PER_MSEC);
        ASSERT_LE(when, now(CLOCK_BOOTTIME) + 120 * USEC_PER_MSEC);

        /* The record's own second is still to come, and the timer is armed for exactly then. */
        run_until_packet(&env);
        assert_refresh_sent(&env, other, /* unique= */ false);
        ASSERT_EQ(refresh_time(&env), last + USEC_PER_SEC);

        run_until_refresh(&env);
        assert_refresh_sent(&env, ptr, /* unique= */ false);
        assert_no_packet(&env);
        ASSERT_GE(i->mdns_refreshed_usec, last + USEC_PER_SEC);
}

/* Records that wait for their own second go out as soon as it has passed, each: the timer is armed for the
 * one that is due first, not for the last one that waits. */
TEST(dns_scope_check_conflicts_mdns_refresh_earliest_due_first) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *x = NULL, *y = NULL, *z = NULL;
        usec_t x_last, y_last;
        DnsZoneItem *ix, *iy;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        x = ptr_rr("_http._tcp.local", "x._http._tcp.local");
        y = ptr_rr("_http._tcp.local", "y._http._tcp.local");
        z = ptr_rr("_ipp._tcp.local", "z._ipp._tcp.local");
        zone_put_in_state(&env, x, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, y, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, z, DNS_ZONE_ITEM_ESTABLISHED);
        ASSERT_NOT_NULL(ix = dns_zone_get(&env.scope.zone, x));
        ASSERT_NOT_NULL(iy = dns_zone_get(&env.scope.zone, y));

        /* x goes out, and y a little later. */
        receive_copy(&env, x, /* ttl= */ 0);
        run_until_refresh(&env);
        assert_refresh_sent(&env, x, /* unique= */ false);
        x_last = ix->mdns_refreshed_usec;
        ASSERT_OK(usleep_safe(200 * USEC_PER_MSEC));
        receive_copy(&env, y, /* ttl= */ 0);
        run_until_refresh(&env);
        assert_refresh_sent(&env, y, /* unique= */ false);
        y_last = iy->mdns_refreshed_usec;
        ASSERT_GE(y_last, x_last + 200 * USEC_PER_MSEC);

        /* Goodbyes for x and y, which both wait, and z, which goes out after the usual 20-120 ms. */
        receive_copy(&env, x, /* ttl= */ 0);
        receive_copy(&env, y, /* ttl= */ 0);
        receive_copy(&env, z, /* ttl= */ 0);
        run_until_packet(&env);
        assert_refresh_sent(&env, z, /* unique= */ false);
        ASSERT_EQ(refresh_time(&env), x_last + USEC_PER_SEC);

        run_until_packet(&env);
        assert_refresh_sent(&env, x, /* unique= */ false);
        ASSERT_EQ(refresh_time(&env), y_last + USEC_PER_SEC);

        run_until_refresh(&env);
        assert_refresh_sent(&env, y, /* unique= */ false);
        assert_no_packet(&env);
}

/* A record queued while a refresh is pending, which is due within the 20-120 ms that the record waits
 * anyway, goes out with that refresh, whatever wait the record drew: the timer stays as it is. */
TEST(dns_scope_check_conflicts_mdns_refresh_joins_pending_refresh) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = NULL, *enumeration = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        ptr = ptr_rr("_http._tcp.local", "shared._http._tcp.local");
        enumeration = ptr_rr("_services._dns-sd._udp.local", "_http._tcp.local");
        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, enumeration, DNS_ZONE_ITEM_ESTABLISHED);

        /* The record's own wait is earlier than the pending refresh in about half of the rounds. */
        for (unsigned n = 0; n < 100; n++) {
                sd_event_source *s = env.scope.mdns_refresh_event_source;
                usec_t when;

                /* Disarm, so that the first record schedules the refresh anew. */
                if (s)
                        ASSERT_OK(sd_event_source_set_enabled(s, SD_EVENT_OFF));

                receive_copy(&env, ptr, /* ttl= */ 0);
                when = refresh_time(&env);
                receive_copy(&env, enumeration, /* ttl= */ 0);
                ASSERT_EQ(refresh_time(&env), when);
        }

        DnsResourceRecord *rrs[] = { ptr, enumeration };
        const bool unique[] = { false, false };
        run_until_refresh(&env);
        assert_refresh_sent_n(&env, rrs, unique, ELEMENTSOF(rrs));
        assert_no_packet(&env);
}

/* The rest of a unique RRset that a refresh carries is what the zone has established: not an address that
 * is still being probed, e.g. one the link just got. A record of another type under the same name belongs
 * to another RRset and stays out too. */
TEST(dns_scope_check_conflicts_mdns_refresh_rrset_established_only) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *a = NULL, *b = NULL, *probing = NULL,
                *aaaa = NULL;
        union in_addr_union address;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        a = a_rr("host.local", 0xc0000264);
        probing = a_rr("host.local", 0xc0000266);
        b = a_rr("host.local", 0xc0000265);
        ASSERT_NOT_NULL(aaaa = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_AAAA, "host.local"));
        aaaa->ttl = 120;
        ASSERT_OK(in_addr_from_string(AF_INET6, "2001:db8::64", &address));
        aaaa->aaaa.in6_addr = address.in6;

        /* The zone lists the records of a key newest first, so the probing one sits between the others. */
        zone_put_in_state(&env, a, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, probing, DNS_ZONE_ITEM_PROBING);
        zone_put_in_state(&env, b, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, aaaa, DNS_ZONE_ITEM_ESTABLISHED);

        receive_copy(&env, a, /* ttl= */ 0);
        run_until_refresh(&env);

        DnsResourceRecord *rrs[] = { a, b };
        const bool unique[] = { true, true };
        assert_refresh_sent_n(&env, rrs, unique, ELEMENTSOF(rrs));
        assert_no_packet(&env);
        ASSERT_EQ(dns_zone_get(&env.scope.zone, probing)->mdns_refreshed_usec, 0u);
        ASSERT_EQ(dns_zone_get(&env.scope.zone, aaaa)->mdns_refreshed_usec, 0u);
}

/* A refresh of a unique record carries the rest of its RRset, each with the cache-flush bit, or queriers
 * would flush the others (RFC 6762 section 10.2): here the other address of the host. When copies of both
 * come with a short TTL, the RRset goes out once, not again a second later for the other. */
TEST(dns_scope_check_conflicts_mdns_refresh_whole_rrset) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *a = NULL, *b = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        a = a_rr("host.local", 0xc0000264);
        b = a_rr("host.local", 0xc0000265);
        zone_put_in_state(&env, a, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, b, DNS_ZONE_ITEM_ESTABLISHED);

        receive_copy(&env, a, /* ttl= */ 0);
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 1u);

        DnsResourceRecord *rrs[] = { a, b };
        const bool unique[] = { true, true };
        run_until_refresh(&env);
        assert_refresh_sent_n(&env, rrs, unique, ELEMENTSOF(rrs));
        assert_no_packet(&env);
        ASSERT_GT(dns_zone_get(&env.scope.zone, b)->mdns_refreshed_usec, 0u);

        /* A second later, one goodbye packet carries both. */
        ASSERT_OK(usleep_safe(USEC_PER_SEC));
        const uint32_t ttls[] = { 0, 0 };
        receive_response(&env, rrs, ttls, unique, ELEMENTSOF(rrs));
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 2u);
        run_until_refresh(&env);
        assert_refresh_sent_n(&env, rrs, unique, ELEMENTSOF(rrs));
        assert_no_packet(&env);
}

/* A member of a unique RRset that waits for its second goes out anyway with a member that is due, as a
 * refresh carries the whole RRset (RFC 6762 section 10.2), e.g. an address the link got since the last
 * refresh: once, whichever of the two the goodbye packet lists first, and not again a second later. */
TEST(dns_scope_check_conflicts_mdns_refresh_takes_a_waiting_member_along) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *a = NULL, *b = NULL;

        a = a_rr("host.local", 0xc0000264);
        b = a_rr("host.local", 0xc0000265);

        for (unsigned waiting_first = 0; waiting_first < 2; waiting_first++) {
                _cleanup_(scope_env_teardown) ScopeEnv env = {};
                DnsResourceRecord *ab[] = { a, b }, *ba[] = { b, a };
                const uint32_t ttls[] = { 0, 0 };
                const bool unique[] = { true, true };

                scope_env_setup(&env, DNS_PROTOCOL_MDNS);
                zone_put_in_state(&env, a, DNS_ZONE_ITEM_ESTABLISHED);
                receive_copy(&env, a, /* ttl= */ 0);
                run_until_refresh(&env);
                assert_refresh_sent(&env, a, /* unique= */ true);

                zone_put_in_state(&env, b, DNS_ZONE_ITEM_ESTABLISHED);
                receive_response(&env, waiting_first ? ab : ba, ttls, unique, ELEMENTSOF(ab));
                run_until_refresh(&env);
                assert_refresh_sent_n(&env, ab, unique, ELEMENTSOF(ab));
                assert_no_packet(&env);
                ASSERT_TRUE(dns_answer_isempty(env.scope.mdns_pending_refresh));
                ASSERT_FALSE(refresh_armed(&env));
        }
}

/* Only a response multicast to the mDNS group calls for a refresh: one sent to us alone did not reach the
 * other queriers, nor did one sent to another group, e.g. LLMNR's, that reached the socket. The same holds
 * for IPv6. */
TEST(dns_scope_check_conflicts_mdns_refresh_only_after_multicast) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        ptr = ptr_rr("_http._tcp.local", "shared._http._tcp.local");
        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);

        receive_copy_from_to(&env, ptr, /* ttl= */ 0, AF_INET, "192.0.2.2", "192.0.2.1");
        receive_copy_from_to(&env, ptr, /* ttl= */ 0, AF_INET, "192.0.2.2", "224.0.0.252");
        receive_copy_from_to(&env, ptr, /* ttl= */ 0, AF_INET6, "fe80::2", "fe80::1");
        receive_copy_from_to(&env, ptr, /* ttl= */ 0, AF_INET6, "fe80::2", "ff02::1:3");
        ASSERT_NULL(env.scope.mdns_pending_refresh);
        ASSERT_NULL(env.scope.mdns_refresh_event_source);

        receive_copy_from_to(&env, ptr, /* ttl= */ 0, AF_INET, "192.0.2.2", "224.0.0.251");
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 1u);

        /* Dropped again by a copy with our TTL (section 7.4), and queued again by an IPv6 goodbye. */
        receive_copy_from_to(&env, ptr, /* ttl= */ 120, AF_INET6, "fe80::2", "ff02::fb");
        ASSERT_NULL(env.scope.mdns_pending_refresh);
        receive_copy_from_to(&env, ptr, /* ttl= */ 0, AF_INET6, "fe80::2", "ff02::fb");
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 1u);
}

/* An LLMNR scope refreshes nothing, not even after a reply that came to the mDNS group: its socket, bound to
 * any address, receives those too when they are sent to its port. */
TEST(dns_scope_check_conflicts_llmnr_no_refresh) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *a = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_LLMNR);
        a = a_rr("host", 0xc0000264);
        zone_put_in_state(&env, a, DNS_ZONE_ITEM_ESTABLISHED);

        receive_copy_from_to(&env, a, /* ttl= */ 0, AF_INET, "192.0.2.2", "224.0.0.251");
        ASSERT_NULL(env.scope.mdns_pending_refresh);
        ASSERT_NULL(env.scope.mdns_refresh_event_source);
}

/* The 20-120 ms delay of RFC 6762 section 6 is random, so that responders that would refresh the same
 * record do not all send at once. Every delay falls within that range, the delays cover all of it, and the
 * timer fires on time. */
TEST(dns_scope_check_conflicts_mdns_refresh_delay_spread) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = NULL;
        usec_t shortest = USEC_INFINITY, longest = 0, accuracy;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        ptr = ptr_rr("_http._tcp.local", "shared._http._tcp.local");
        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);

        for (unsigned n = 0; n < 200; n++) {
                usec_t before, after, when;

                before = now(CLOCK_BOOTTIME);
                receive_copy(&env, ptr, /* ttl= */ 0);
                after = now(CLOCK_BOOTTIME);
                ASSERT_OK(sd_event_source_get_time(env.scope.mdns_refresh_event_source, &when));
                ASSERT_GE(when, before + 20 * USEC_PER_MSEC);
                ASSERT_LE(when, after + 120 * USEC_PER_MSEC);
                shortest = MIN(shortest, when - before);
                longest = MAX(longest, when - after);

                /* Disarm, so that the next goodbye schedules the refresh anew. */
                ASSERT_OK(sd_event_source_set_enabled(env.scope.mdns_refresh_event_source, SD_EVENT_OFF));
        }

        /* With 200 delays spread evenly over 100 ms, the odds that none falls into the first 10 ms are
         * 0.9^200, below 1e-9, and the same holds for the last 10 ms. */
        ASSERT_LT(shortest, 30 * USEC_PER_MSEC);
        ASSERT_GT(longest, 110 * USEC_PER_MSEC);

        /* sd-event's default accuracy would let the timer fire up to 250 ms late. */
        ASSERT_OK(sd_event_source_get_time_accuracy(env.scope.mdns_refresh_event_source, &accuracy));
        ASSERT_LE(accuracy, USEC_PER_MSEC);
}

/* During the stop's grace second, a refresh queued before it stays unsent: the shutdown goodbyes took the
 * record back. */
TEST(dns_scope_check_conflicts_mdns_refresh_not_during_the_stop_hold) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = NULL, *srv = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        ptr = ptr_rr("_http._tcp.local", "shared._http._tcp.local");
        srv = srv_rr("shared._http._tcp.local");
        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, srv, DNS_ZONE_ITEM_ESTABLISHED);

        receive_copy(&env, ptr, /* ttl= */ 0);
        ASSERT_TRUE(refresh_armed(&env));

        env.manager.mdns_shutting_down = true;
        run_until_refresh(&env);
        assert_no_packet(&env);
}

/* A PTR whose target lost a conflict is not refreshed, nor is the type's enumeration PTR that leads to it:
 * the winner holds the name, and the rename takes ours away. Neither when the goodbye comes after the
 * conflict, nor when the conflict comes while the refresh waits. */
TEST(dns_scope_check_conflicts_mdns_refresh_not_for_a_lost_name) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = NULL, *types = NULL, *srv = NULL;

        ptr = ptr_rr("_http._tcp.local", "lost._http._tcp.local");
        types = ptr_rr("_services._dns-sd._udp.local", "_http._tcp.local");
        srv = srv_rr("lost._http._tcp.local");

        for (unsigned conflict_first = 0; conflict_first < 2; conflict_first++) {
                _cleanup_(scope_env_teardown) ScopeEnv env = {};
                DnsResourceRecord *rr;

                scope_env_setup(&env, DNS_PROTOCOL_MDNS);
                FOREACH_ARGUMENT(rr, ptr, types, srv)
                        zone_put_in_state(&env, rr, DNS_ZONE_ITEM_ESTABLISHED);

                if (conflict_first)
                        dns_zone_get(&env.scope.zone, srv)->state = DNS_ZONE_ITEM_WITHDRAWN;

                receive_copy(&env, ptr, /* ttl= */ 0);
                receive_copy(&env, types, /* ttl= */ 0);

                if (conflict_first) {
                        ASSERT_TRUE(dns_answer_isempty(env.scope.mdns_pending_refresh));
                        continue;
                }

                ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 2u);
                dns_zone_get(&env.scope.zone, srv)->state = DNS_ZONE_ITEM_WITHDRAWN;
                run_until_refresh(&env);
                assert_no_packet(&env);
        }
}

/* A scope that goes away, e.g. with its link, takes a pending refresh with it. */
TEST(dns_scope_free_mdns_pending_refresh) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = NULL;
        DnsScope *scope;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);

        /* Joining the multicast group fails on the socketpair, which dns_scope_new() ignores. */
        ASSERT_OK(dns_scope_new(&env.manager, &scope, DNS_SCOPE_LINK, &env.link, /* delegate= */ NULL,
                                DNS_PROTOCOL_MDNS, AF_INET));
        ptr = ptr_rr("_http._tcp.local", "shared._http._tcp.local");
        ASSERT_OK(dns_zone_put(&scope->zone, scope, ptr, /* probe= */ false));

        receive_copy_on(scope, ptr, /* ttl= */ 0);
        ASSERT_EQ(dns_answer_size(scope->mdns_pending_refresh), 1u);
        ASSERT_OK_POSITIVE(sd_event_source_get_enabled(scope->mdns_refresh_event_source, /* ret= */ NULL));

        dns_scope_free(scope);

        /* Nothing is left to fire. */
        ASSERT_OK_ZERO(sd_event_run(env.manager.event, 200 * USEC_PER_MSEC));
        assert_no_packet(&env);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
