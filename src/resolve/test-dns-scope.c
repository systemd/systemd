/* SPDX-License-Identifier: LGPL-2.1-or-later */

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

DEFINE_TEST_MAIN(LOG_DEBUG);
