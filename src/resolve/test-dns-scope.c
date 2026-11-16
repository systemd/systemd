/* SPDX-License-Identifier: LGPL-2.1-or-later */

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
#include "resolved-dns-cache.h"
#include "resolved-dns-scope.h"
#include "resolved-dns-transaction.h"
#include "resolved-dns-zone.h"
#include "resolved-dnssd.h"
#include "resolved-link.h"
#include "resolved-llmnr.h"
#include "resolved-manager.h"
#include "resolved-mdns.h"
#include "socket-util.h"
#include "stdio-util.h"
#include "tests.h"

typedef struct ScopeEnv {
        Manager manager;
        DnsScope scope;
        Link link;
        int sockets[2];
} ScopeEnv;

static int mdns_family = AF_UNSPEC;

/* Wrap the libc boundary: LTO can resolve calls to the internal manager_send() before linker wrapping. */
/* NOLINTNEXTLINE(misc-use-internal-linkage) */
_public_ ssize_t __wrap_sendmsg(int fd, const struct msghdr *message, int flags);
/* glibc redirects sendmsg() to __sendmsg64() on 32-bit systems with 64-bit time_t. */
/* NOLINTNEXTLINE(misc-use-internal-linkage) */
_public_ ssize_t __wrap___sendmsg64(int fd, const struct msghdr *message, int flags);

ssize_t __wrap_sendmsg(int fd, const struct msghdr *message, int flags) {
        unsigned port;

        assert(message);

        const struct sockaddr *destination = message->msg_name;
        ASSERT_NOT_NULL(destination);
        ASSERT_OK(sockaddr_port(destination, &port));
        ASSERT_EQ(destination->sa_family, mdns_family == AF_UNSPEC ? AF_INET : mdns_family);
        ASSERT_EQ(port, (unsigned) (mdns_family == AF_UNSPEC ? LLMNR_PORT : MDNS_PORT));
        ASSERT_EQ(message->msg_iovlen, (typeof(message->msg_iovlen)) 1);

        /* Preserve the datagram bytes, but deliver them only to the local socketpair. */
        return send(fd, message->msg_iov[0].iov_base, message->msg_iov[0].iov_len, flags);
}

ssize_t __wrap___sendmsg64(int fd, const struct msghdr *message, int flags) {
        return __wrap_sendmsg(fd, message, flags);
}

static void scope_env_setup(ScopeEnv *env, DnsProtocol protocol) {
        assert(env);

        *env = (ScopeEnv) {
                .manager.enable_cache = DNS_CACHE_MODE_YES,
                .sockets = EBADF_PAIR,
        };

        ASSERT_OK(xsocketpair(AF_UNIX, SOCK_DGRAM|SOCK_NONBLOCK, /* protocol= */ 0, env->sockets));
        env->manager.llmnr_ipv4_udp_fd = env->sockets[0];
        env->manager.mdns_ipv4_fd = env->sockets[0];
        env->manager.mdns_ipv6_fd = env->sockets[0];
        ASSERT_OK(sd_event_new(&env->manager.event));
        env->link = (Link) { .manager = &env->manager, .ifindex = 1 };

        /* Not created via dns_scope_new(), as multicast scopes require a link and would join the multicast
         * groups on real sockets. */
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

static DnsTransaction* start_mdns_query(
                ScopeEnv *env,
                uint16_t class,
                uint16_t type,
                const char *name,
                uint64_t flags) {

        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        DnsTransaction *t;

        key = dns_resource_key_new(class, type, name);
        ASSERT_NOT_NULL(key);
        ASSERT_OK(dns_transaction_new(&t, &env->scope, key, /* bypass= */ NULL, SD_RESOLVED_MDNS|flags));

        /* Schedule the initial jitter. The next call builds and sends the query. */
        ASSERT_OK_POSITIVE(dns_transaction_go(t));
        return t;
}

/* Check the datagrams on the socketpair, including TC and the sections allowed on continuations. */
static DnsAnswer* send_mdns_query(ScopeEnv *env, DnsTransaction *t, unsigned qd, unsigned an, unsigned ns) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *records = NULL;
        unsigned remaining = an;

        mdns_family = env->scope.family;
        ASSERT_OK_POSITIVE(dns_transaction_go(t));
        mdns_family = AF_UNSPEC;

        for (bool first = true;; first = false) {
                _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;

                ASSERT_OK(dns_packet_new(&p, DNS_PROTOCOL_MDNS, env->link.mtu, env->link.mtu));
                ssize_t n = ASSERT_OK_ERRNO(recv(env->sockets[1], DNS_PACKET_DATA(p), p->allocated, MSG_TRUNC));
                ASSERT_GE(n, (ssize_t) DNS_PACKET_HEADER_SIZE);
                ASSERT_LE((size_t) n + udp_header_size(env->scope.family), env->link.mtu);
                p->size = (size_t) n;
                ASSERT_OK(dns_packet_extract(p));
                ASSERT_EQ(DNS_PACKET_QR(p), 0);
                ASSERT_EQ(DNS_PACKET_QDCOUNT(p), first ? qd : 0U);
                ASSERT_EQ(DNS_PACKET_NSCOUNT(p), first ? ns : 0U);
                ASSERT_EQ(DNS_PACKET_ARCOUNT(p), 0);
                if (first)
                        ASSERT_OK_POSITIVE(dns_question_contains_key(p->question, t->key));
                else
                        ASSERT_GT(DNS_PACKET_ANCOUNT(p), 0);
                ASSERT_LE(DNS_PACKET_ANCOUNT(p), remaining);
                remaining -= DNS_PACKET_ANCOUNT(p);
                ASSERT_EQ(DNS_PACKET_TC(p), remaining > 0);
                ASSERT_OK(dns_answer_extend(&records, p->answer));
                if (remaining == 0)
                        break;
        }
        assert_no_packet(env);
        ASSERT_EQ(dns_answer_size(records), an + ns);
        return TAKE_PTR(records);
}

static void cache_ptr(ScopeEnv *env, const char *name, const char *target) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;
        union in_addr_union owner = { .in.s_addr = htobe32(0xc0000201) };

        rr = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_PTR, name);
        ASSERT_NOT_NULL(rr);
        rr->ptr.name = strdup(target);
        ASSERT_NOT_NULL(rr->ptr.name);
        rr->ttl = 3600;
        ASSERT_OK(dns_answer_add_extend(&answer, rr, 1, DNS_ANSWER_CACHEABLE|DNS_ANSWER_SHARED_OWNER,
                                        /* rrsig= */ NULL));
        ASSERT_OK(dns_cache_put(&env->scope.cache, DNS_CACHE_MODE_YES, DNS_PROTOCOL_MDNS, /* key= */ NULL,
                                DNS_RCODE_SUCCESS, answer, /* full_packet= */ NULL, /* query_flags= */ 0,
                                DNSSEC_UNSIGNED, /* nsec_ttl= */ UINT32_MAX, AF_INET, &owner,
                                /* stale_retention_usec= */ 0));
}

TEST(mdns_known_answers_mtu) {
        int family;

        FOREACH_ARGUMENT(family, AF_INET, AF_INET6) {
                _cleanup_(scope_env_teardown) ScopeEnv env = {};
                DnsTransaction *t;
                DnsResourceRecord *rr;

                scope_env_setup(&env, DNS_PROTOCOL_MDNS);
                env.scope.family = family;
                env.link.mtu = 1500;
                for (unsigned i = 0; i < 64; i++) {
                        char target[64];

                        xsprintf(target, "web-server-%03u._http._tcp.local", i);
                        cache_ptr(&env, "_http._tcp.local", target);
                }

                t = start_mdns_query(&env, DNS_CLASS_IN, DNS_TYPE_PTR, "142.2.168.192.in-addr.arpa",
                                     family == AF_INET ? 0 : SD_RESOLVED_NO_CACHE);
                ASSERT_NULL(send_mdns_query(&env, t, 1, /* an= */ 0, /* ns= */ 0));
                dns_transaction_free(t);

                cache_ptr(&env, "_ipp._tcp.local", "printer._ipp._tcp.local");
                t = start_mdns_query(&env, DNS_CLASS_IN, DNS_TYPE_PTR, "_HTTP._tcp.local",
                                     SD_RESOLVED_NO_CACHE|SD_RESOLVED_QUERY_CONTINUOUS);
                _cleanup_(dns_answer_unrefp) DnsAnswer *answer = send_mdns_query(&env, t, 1, 64, /* ns= */ 0);
                /* 34 bytes for the question and header, then 29 bytes per compressed PTR. */
                ASSERT_EQ(DNS_PACKET_ANCOUNT(t->sent), family == AF_INET ? 49 : 48);
                ASSERT_NOT_NULL(t->sent->more);
                ASSERT_NULL(t->sent->more->more);
                DNS_ANSWER_FOREACH(rr, answer)
                        ASSERT_OK_POSITIVE(dns_resource_key_equal(rr->key, t->key));
        }
}

TEST(mdns_known_answers_single) {
        uint16_t class;

        FOREACH_ARGUMENT(class, DNS_CLASS_ANY, DNS_CLASS_IN) {
                _cleanup_(scope_env_teardown) ScopeEnv env = {};
                const char *name = "_http._tcp.local";

                scope_env_setup(&env, DNS_PROTOCOL_MDNS);
                env.link.mtu = 1500;
                cache_ptr(&env, name, "web._http._tcp.local");
                DnsTransaction *t = start_mdns_query(&env, class, DNS_TYPE_PTR, name,
                                                     SD_RESOLVED_NO_CACHE|SD_RESOLVED_QUERY_CONTINUOUS);
                dns_answer_unref(send_mdns_query(&env, t, 1, class == DNS_CLASS_IN, /* ns= */ 0));
                ASSERT_NULL(t->sent->more);
        }
}

TEST(mdns_known_answers_oversized) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        const char *name = "_http._tcp.local";

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        /* Each short PTR fits alone, but not alongside the question. */
        env.link.mtu = udp_header_size(AF_INET) + 57;
        cache_ptr(&env, name, "web-server-001._http._tcp.local");
        cache_ptr(&env, name, "this-instance-is-too-large._http._tcp.local");
        cache_ptr(&env, name, "web-server-002._http._tcp.local");

        DnsTransaction *t = start_mdns_query(&env, DNS_CLASS_IN, DNS_TYPE_PTR, name,
                                             SD_RESOLVED_NO_CACHE|SD_RESOLVED_QUERY_CONTINUOUS);
        dns_answer_unref(send_mdns_query(&env, t, 1, 2, /* ns= */ 0));
        ASSERT_EQ(DNS_PACKET_ANCOUNT(t->sent), 0);
}

TEST(mdns_known_answers_coalesced) {
        bool fits;

        FOREACH_ARGUMENT(fits, false, true) {
                _cleanup_(scope_env_teardown) ScopeEnv env = {};
                _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *own = a_rr("host.local", 0xc0000201);
                uint64_t flags = SD_RESOLVED_NO_CACHE|SD_RESOLVED_QUERY_CONTINUOUS;

                scope_env_setup(&env, DNS_PROTOCOL_MDNS);
                env.link.mtu = udp_header_size(AF_INET) + (fits ? 80 : 60);
                ASSERT_OK(dns_zone_put(&env.scope.zone, &env.scope, own, /* probe= */ false));
                cache_ptr(&env, "_http._tcp.local", "web._http._tcp.local");
                cache_ptr(&env, "_ipp._tcp.local", "printer._ipp._tcp.local");

                /* Transactions are prepended. Try the probe before IPP so that even when the probe
                 * does not fit, the smaller IPP question should still be included. */
                DnsTransaction *ipp = start_mdns_query(&env, DNS_CLASS_IN, DNS_TYPE_PTR, "_ipp._tcp.local", flags);
                DnsTransaction *probe = start_mdns_query(&env, DNS_CLASS_IN, DNS_TYPE_ANY, "host.local",
                                                        SD_RESOLVED_NO_ZONE);
                DnsTransaction *http = start_mdns_query(&env, DNS_CLASS_IN, DNS_TYPE_PTR, "_http._tcp.local", flags);
                _cleanup_(dns_answer_unrefp) DnsAnswer *answer = send_mdns_query(&env, http, fits ? 3 : 2, 2, fits);
                ASSERT_OK_POSITIVE(dns_answer_match_key(answer, http->key, /* ret_flags= */ NULL));
                ASSERT_OK_POSITIVE(dns_answer_match_key(answer, ipp->key, /* ret_flags= */ NULL));
                if (fits) {
                        /* The authority record only needs space in the first packet. */
                        ASSERT_NOT_NULL(http->sent->more);
                        ASSERT_NULL(http->sent->more->more);
                } else {
                        ASSERT_EQ(probe->state, DNS_TRANSACTION_PENDING);
                        ASSERT_EQ(probe->n_attempts, 0U);
                        ASSERT_NOT_NULL(probe->timeout_event_source);
                        answer = dns_answer_unref(answer);
                        answer = send_mdns_query(&env, probe, 1, /* an= */ 0, 1);
                }
                ASSERT_TRUE(dns_answer_contains(answer, own));
        }
}

/* A service whose records failed to render, e.g. after a hostname change made its name too long, has none:
 * adding the services to a scope must skip it rather than hit an assertion. */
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

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
}

TEST(dns_scope_find_transaction_continuous) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        DnsTransaction *t;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_PTR, "_http._tcp.local");
        ASSERT_NOT_NULL(key);
        ASSERT_OK(dns_transaction_new(&t, &env.scope, key, /* bypass= */ NULL,
                                      SD_RESOLVED_NO_CACHE|SD_RESOLVED_QUERY_CONTINUOUS));

        /* A one-shot query must not join a continuous one, but another continuous query may */
        ASSERT_NULL(dns_scope_find_transaction(&env.scope, key, SD_RESOLVED_NO_CACHE));
        ASSERT_NULL(dns_scope_find_transaction(&env.scope, key, /* query_flags= */ 0));
        ASSERT_PTR_EQ(dns_scope_find_transaction(&env.scope, key, SD_RESOLVED_NO_CACHE|SD_RESOLVED_QUERY_CONTINUOUS), t);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
