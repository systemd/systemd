/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/socket.h>
#include <sys/uio.h>

#include "sd-event.h"

#include "alloc-util.h"
#include "bitmap.h"
#include "dns-answer.h"
#include "dns-packet.h"
#include "dns-question.h"
#include "dns-rr.h"
#include "fd-util.h"
#include "hashmap.h"
#include "list.h"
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
/* The port of the protocol under test, set by scope_env_setup(). */
static uint16_t expected_port;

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
        ASSERT_EQ(port, (unsigned) expected_port);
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
        sd_event_source_disable_unref(env->scope.announce_event_source);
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
        DnsResourceRecord *rr = ASSERT_NOT_NULL(dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_PTR, name));
        rr->ttl = 120;
        rr->ptr.name = ASSERT_NOT_NULL(strdup(target));

        return rr;
}

static DnsResourceRecord* srv_rr(const char *name) {
        DnsResourceRecord *rr = ASSERT_NOT_NULL(dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_SRV, name));
        rr->ttl = 120;
        rr->srv.port = 80;
        rr->srv.name = ASSERT_NOT_NULL(strdup("host.local"));

        return rr;
}

/* Put 'rr' into the scope's zone, in the given state. */
static void zone_put_in_state_full(ScopeEnv *env, DnsResourceRecord *rr, DnsZoneItemState state, bool keep_on_exit) {
        ASSERT_OK(dns_zone_put_full(&env->scope.zone, &env->scope, rr, /* probe= */ false, keep_on_exit));
        DnsZoneItem *i = ASSERT_NOT_NULL(dns_zone_get(&env->scope.zone, rr));
        i->state = state;
}

static void zone_put_in_state(ScopeEnv *env, DnsResourceRecord *rr, DnsZoneItemState state) {
        zone_put_in_state_full(env, rr, state, /* keep_on_exit= */ false);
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

        log_test_failed("No goodbye for %s in the datagram.", dns_resource_record_to_string(rr));
}

/* The next datagram must be a goodbye for exactly 'rr'. */
static void assert_goodbye_sent(ScopeEnv *env, DnsResourceRecord *rr, bool unique) {
        _cleanup_(dns_packet_unrefp) DnsPacket *p = recv_mdns_packet(env);
        ASSERT_EQ(dns_answer_size(p->answer), 1u);
        assert_goodbye_for(p, rr, unique);
}

static int on_exit_announce_goodbye(sd_event_source *s, void *userdata) {
        ASSERT_OK(dns_scope_announce(ASSERT_PTR(userdata), /* goodbye= */ true));
        return 0;
}

/* Sends a goodbye from an exit handler, as the goodbyes sent when resolved stops. */
static void announce_goodbye_on_exit(ScopeEnv *env) {
        ASSERT_OK(sd_event_add_exit(env->manager.event, /* ret= */ NULL, on_exit_announce_goodbye, &env->scope));
        ASSERT_OK(sd_event_exit(env->manager.event, /* code= */ 0));
        ASSERT_OK(sd_event_loop(env->manager.event));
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

/* The shutdown goodbye leaves out the host's own records, as the host outlives its resolver, and records
 * still probing. Those alone make no goodbye, on the link's IPv6 scope either. */
TEST(dns_scope_shutdown_goodbye) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        scope_env_setup(&env, DNS_PROTOCOL_MDNS);

        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *host = a_rr("host.local", 0xc0000201);
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *srv = srv_rr("a._http._tcp.local");
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *probing = srv_rr("b._http._tcp.local");

        zone_put_in_state_full(&env, host, DNS_ZONE_ITEM_ESTABLISHED, /* keep_on_exit= */ true);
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
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *host6 =
                ASSERT_NOT_NULL(dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_AAAA, "host.local"));
        host6->ttl = 120;
        host6->aaaa.in6_addr = (struct in6_addr) { .s6_addr = { 0x20, 0x01, 0x0d, 0xb8, [15] = 0x01 } };
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *reverse6 =
                ptr_rr("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
                       "host.local");
        ASSERT_OK(dns_zone_put_full(&ipv6.zone, &ipv6, host6, /* probe= */ false, /* keep_on_exit= */ true));
        ASSERT_OK(dns_zone_put_full(&ipv6.zone, &ipv6, reverse6, /* probe= */ false, /* keep_on_exit= */ true));
        ASSERT_FALSE(dns_scope_shutdown_goodbye_has_content(&ipv6));
        dns_zone_flush(&ipv6.zone);

        announce_goodbye_on_exit(&env);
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
        scope_env_setup(&env, DNS_PROTOCOL_MDNS);

        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *types =
                ptr_rr("_services._dns-sd._udp.local", "_http._tcp.local");
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr =
                ptr_rr("_http._tcp.local", "a._http._tcp.local");
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *srv = srv_rr("a._http._tcp.local");
        zone_put_in_state(&env, types, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, srv, DNS_ZONE_ITEM_WITHDRAWN);

        ASSERT_FALSE(dns_scope_shutdown_goodbye_has_content(&env.scope));
        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ true));
        assert_no_packet(&env);

        /* With the instance established, all three go, but nothing of another instance that lost its
         * name, put last so that the zone lists it first. */
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr_b =
                ptr_rr("_http._tcp.local", "b._http._tcp.local");
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *srv_b = srv_rr("b._http._tcp.local");
        zone_put_in_state(&env, ptr_b, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, srv_b, DNS_ZONE_ITEM_WITHDRAWN);
        dns_zone_get(&env.scope.zone, srv)->state = DNS_ZONE_ITEM_ESTABLISHED;
        ASSERT_TRUE(dns_scope_shutdown_goodbye_has_content(&env.scope));
        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ true));
        _cleanup_(dns_packet_unrefp) DnsPacket *p = recv_mdns_packet(&env);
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
        assert_goodbye_for(p, srv, /* unique= */ true);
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
        scope_env_setup(&env, DNS_PROTOCOL_MDNS);

        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *types =
                ptr_rr("_services._dns-sd._udp.local", "_http._tcp.local");
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr =
                ptr_rr("_http._tcp.local", "printer._http._tcp.local");
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *srv = srv_rr("printer._http._tcp.local");
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *txt =
                ASSERT_NOT_NULL(dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_TXT,
                                                             "printer._http._tcp.local"));
        txt->ttl = 120;
        ASSERT_OK(dns_txt_item_new_empty(&txt->txt.items));
        zone_put_in_state(&env, types, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, srv, DNS_ZONE_ITEM_WITHDRAWN);
        zone_put_in_state(&env, txt, DNS_ZONE_ITEM_ESTABLISHED);

        ASSERT_FALSE(dns_scope_shutdown_goodbye_has_content(&env.scope));
        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ true));
        assert_no_packet(&env);
}

static DnssdRegisteredService* dnssd_service_new(ScopeEnv *env, const char *id) {
        _cleanup_(dnssd_registered_service_freep) DnssdRegisteredService *s =
                ASSERT_NOT_NULL(new0(DnssdRegisteredService, 1));

        s->manager = &env->manager;
        s->id = ASSERT_NOT_NULL(strdup(id));
        s->name_template = ASSERT_NOT_NULL(strdup(id));
        s->type = ASSERT_NOT_NULL(strdup("_http._tcp"));
        s->port = 80;

        DnssdTxtData *txt_data = ASSERT_NOT_NULL(new0(DnssdTxtData, 1));
        LIST_PREPEND(items, s->txt_data_items, txt_data);
        ASSERT_OK(dns_txt_item_new_empty(&txt_data->txts));

        ASSERT_OK(dnssd_update_rrs(s));
        ASSERT_OK(hashmap_ensure_put(&env->manager.dnssd_registered_services, &string_hash_ops, s->id, s));

        return TAKE_PTR(s);
}

/* Unregistering a service sends goodbyes for its records, except for the ones at a name that lost a
 * conflict and the PTRs to it, as the name is the winner's now. */
TEST(dnssd_unregister_goodbye_leaves_out_a_name_that_lost) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        scope_env_setup(&env, DNS_PROTOCOL_MDNS);

        env.manager.llmnr_hostname = (char*) "myhost";
        env.manager.mdns_hostname = (char*) "myhost.local";
        env.link.mdns_ipv4_scope = &env.scope;
        ASSERT_OK(hashmap_ensure_put(&env.manager.links, /* hash_ops= */ NULL, INT_TO_PTR(env.link.ifindex), &env.link));

        DnssdRegisteredService *s = dnssd_service_new(&env, "printer");
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = dns_resource_record_ref(s->ptr_rr);
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *srv = dns_resource_record_ref(s->srv_rr);
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *txt = dns_resource_record_ref(s->txt_data_items->rr);
        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, srv, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, txt, DNS_ZONE_ITEM_ESTABLISHED);

        dnssd_registered_service_unregister(s);

        _cleanup_(dns_packet_unrefp) DnsPacket *p = recv_mdns_packet(&env);
        ASSERT_EQ(dns_answer_size(p->answer), 3u);
        assert_goodbye_for(p, ptr, /* unique= */ false);
        assert_goodbye_for(p, srv, /* unique= */ true);
        assert_goodbye_for(p, txt, /* unique= */ true);
        assert_no_packet(&env);

        /* Now with the SRV having lost a conflict. */
        s = dnssd_service_new(&env, "printer");
        zone_put_in_state(&env, s->ptr_rr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, s->srv_rr, DNS_ZONE_ITEM_WITHDRAWN);
        zone_put_in_state(&env, s->txt_data_items->rr, DNS_ZONE_ITEM_ESTABLISHED);

        dnssd_registered_service_unregister(s);
        assert_no_packet(&env);

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.links = hashmap_free(env.manager.links);
}

static void zone_put_service_in_state(ScopeEnv *env, DnssdRegisteredService *s, DnsZoneItemState state) {
        zone_put_in_state(env, s->ptr_rr, state);
        zone_put_in_state(env, s->srv_rr, state);
        LIST_FOREACH(items, txt_data, s->txt_data_items)
                zone_put_in_state(env, txt_data->rr, state);
}

/* The type's enumeration PTR goes only with the last service of the type. */
TEST(dnssd_unregister_goodbye_type_enumeration_ptr) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        scope_env_setup(&env, DNS_PROTOCOL_MDNS);

        env.manager.llmnr_hostname = (char*) "myhost";
        env.manager.mdns_hostname = (char*) "myhost.local";
        env.link.mdns_ipv4_scope = &env.scope;
        ASSERT_OK(hashmap_ensure_put(&env.manager.links, /* hash_ops= */ NULL, INT_TO_PTR(env.link.ifindex), &env.link));

        DnssdRegisteredService *a = dnssd_service_new(&env, "a"), *b = dnssd_service_new(&env, "b");
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *types =
                ptr_rr("_services._dns-sd._udp.local", "_http._tcp.local");
        zone_put_in_state(&env, types, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_service_in_state(&env, a, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_service_in_state(&env, b, DNS_ZONE_ITEM_ESTABLISHED);

        dnssd_registered_service_unregister(a);
        _cleanup_(dns_packet_unrefp) DnsPacket *p = recv_mdns_packet(&env);
        ASSERT_EQ(dns_answer_size(p->answer), 3u);
        ASSERT_FALSE(dns_answer_contains(p->answer, types));
        assert_no_packet(&env);

        /* The refresh on unregistration puts the records back into probing, and drops the enumeration
         * PTR until the next announcement. */
        p = dns_packet_unref(p);
        zone_put_in_state(&env, types, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_service_in_state(&env, b, DNS_ZONE_ITEM_ESTABLISHED);
        dnssd_registered_service_unregister(b);
        p = recv_mdns_packet(&env);
        ASSERT_EQ(dns_answer_size(p->answer), 4u);
        assert_goodbye_for(p, types, /* unique= */ false);
        assert_no_packet(&env);

        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.links = hashmap_free(env.manager.links);
}

/* A conflict marks all services under the name for renaming, not only the first one. */
TEST(dnssd_signal_conflict) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        scope_env_setup(&env, DNS_PROTOCOL_MDNS);

        env.manager.llmnr_hostname = (char*) "myhost";
        env.manager.mdns_hostname = (char*) "myhost.local";

        _cleanup_(dnssd_registered_service_freep) DnssdRegisteredService
                *a = dnssd_service_new(&env, "a"),
                *b = dnssd_service_new(&env, "b"),
                *c = dnssd_service_new(&env, "c");
        ASSERT_OK(free_and_strdup(&b->name_template, "a"));
        ASSERT_OK(dnssd_update_rrs(b));

        ASSERT_OK(dnssd_signal_conflict(&env.manager, dns_resource_key_name(a->srv_rr->key)));
        ASSERT_TRUE(a->withdrawn);
        ASSERT_TRUE(b->withdrawn);
        ASSERT_FALSE(c->withdrawn);

        a = dnssd_registered_service_free(a);
        b = dnssd_registered_service_free(b);
        c = dnssd_registered_service_free(c);
        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
}

/* Replacing a service sends no goodbye for a unique record whose name and type stay, e.g. the SRV record
 * with a changed port: the goodbye would carry the cache-flush bit, and peers would also flush the new
 * record. The announcement of the new record flushes the old one instead. */
TEST(dnssd_replace_goodbye_leaves_out_unique_records_that_stay) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        scope_env_setup(&env, DNS_PROTOCOL_MDNS);

        env.manager.llmnr_hostname = (char*) "myhost";
        env.manager.mdns_hostname = (char*) "myhost.local";
        env.link.mdns_ipv4_scope = &env.scope;
        ASSERT_OK(hashmap_ensure_put(&env.manager.links, /* hash_ops= */ NULL, INT_TO_PTR(env.link.ifindex), &env.link));

        DnssdRegisteredService *s = dnssd_service_new(&env, "printer");
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *srv = dns_resource_record_ref(s->srv_rr);
        zone_put_service_in_state(&env, s, DNS_ZONE_ITEM_ESTABLISHED);

        _cleanup_(dnssd_registered_service_freep) DnssdRegisteredService *n =
                ASSERT_NOT_NULL(new0(DnssdRegisteredService, 1));
        n->id = ASSERT_NOT_NULL(strdup("printer"));
        n->name_template = ASSERT_NOT_NULL(strdup("printer"));
        n->type = ASSERT_NOT_NULL(strdup("_http._tcp"));
        n->port = 8080;
        ASSERT_OK(dnssd_registered_service_add(&env.manager, n, /* replace= */ true));

        assert_no_packet(&env);
        ASSERT_NULL(dns_zone_get(&env.scope.zone, srv));

        n = dnssd_registered_service_free(n);
        env.manager.dnssd_registered_services = hashmap_free(env.manager.dnssd_registered_services);
        env.manager.dnssd_overridden_services = hashmap_free(env.manager.dnssd_overridden_services);
        env.manager.links = hashmap_free(env.manager.links);
}

/* The shutdown goodbye does not wait for a probe still under way, e.g. of a service registered a moment ago:
 * it carries only records that passed probing, and holding it back would leave them in peer caches for their
 * full TTL. Nor does it add the type enumeration PTRs that an announcement adds, which carry a positive
 * TTL. */
TEST(dns_scope_shutdown_goodbye_does_not_wait_for_probes) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        scope_env_setup(&env, DNS_PROTOCOL_MDNS);

        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr =
                ptr_rr("_http._tcp.local", "a._http._tcp.local");
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *srv = srv_rr("a._http._tcp.local");
        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, srv, DNS_ZONE_ITEM_ESTABLISHED);

        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key =
                ASSERT_NOT_NULL(dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_ANY, "b._http._tcp.local"));
        DnsTransaction *t;
        ASSERT_OK(dns_transaction_new(&t, &env.scope, key, /* bypass= */ NULL,
                                      SD_RESOLVED_NO_CACHE|SD_RESOLVED_NO_ZONE));
        t->probing = true;
        t->state = DNS_TRANSACTION_PENDING;

        ASSERT_OK(dns_scope_announce(&env.scope, /* goodbye= */ true));
        _cleanup_(dns_packet_unrefp) DnsPacket *p = recv_mdns_packet(&env);
        ASSERT_EQ(dns_answer_size(p->answer), 2u);
        assert_goodbye_for(p, ptr, /* unique= */ false);
        assert_goodbye_for(p, srv, /* unique= */ true);
        assert_no_packet(&env);
}

/* An exit sends the goodbyes, on every mDNS scope, from the exit handler, which the exiting event loop runs
 * before it finishes, so that they still go out, and without the host's own records. */
TEST(on_mdns_exit) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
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
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *host = a_rr("host.local", 0xc0000201);
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *srv = srv_rr("printer._http._tcp.local");
        DnssdRegisteredService s = {
                .id = (char*) "printer",
                .manager = &env.manager,
                .srv_rr = srv,
        };
        ASSERT_OK(hashmap_ensure_put(&env.manager.dnssd_registered_services, &string_hash_ops, s.id, &s));
        zone_put_in_state_full(&env, host, DNS_ZONE_ITEM_ESTABLISHED, /* keep_on_exit= */ true);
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

DEFINE_TEST_MAIN(LOG_DEBUG);
