/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <unistd.h>

#include "sd-event.h"

#include "alloc-util.h"
#include "dns-answer.h"
#include "dns-packet.h"
#include "dns-question.h"
#include "dns-rr.h"
#include "hash-funcs.h"
#include "hashmap.h"
#include "resolved-dns-cache.h"
#include "resolved-dns-scope.h"
#include "resolved-dns-server.h"
#include "resolved-dns-transaction.h"
#include "resolved-dns-trust-anchor.h"
#include "resolved-link.h"
#include "resolved-manager.h"
#include "set.h"
#include "test-dns-dnssec-util.h"
#include "tests.h"

/* The levels used here: classic DNS over plain UDP, UDP with EDNS0, and EDNS0 with the DO bit. */
static const DnsServerFeatureLevel level_edns0 = {
        .transport = DNS_TRANSPORT_DNS, .edns = DNS_SERVER_EDNS_LEVEL_EDNS0, .ipproto = IPPROTO_UDP,
};
static const DnsServerFeatureLevel level_do = {
        .transport = DNS_TRANSPORT_DNS, .edns = DNS_SERVER_EDNS_LEVEL_DO, .ipproto = IPPROTO_UDP,
};

typedef struct TransactionEnv {
        Manager manager;
        DnsScope *scope;
        DnsServer *server;
} TransactionEnv;

static void transaction_env_teardown(TransactionEnv *env) {
        assert(env);

        dns_scope_free(env->scope);
        if (env->server)
                dns_server_unlink(env->server);
        hashmap_free(env->manager.dns_transactions);
        dns_trust_anchor_flush(&env->manager.trust_anchor);
        sd_event_unref(env->manager.event);
}

static void transaction_env_setup(TransactionEnv *env, DnssecMode dnssec_mode) {
        union in_addr_union server_addr = { .in.s_addr = htobe32(0xc0000201) }; /* 192.0.2.1 */

        assert(env);

        env->manager = (Manager) {
                .dnssec_mode = dnssec_mode,
                .enable_cache = DNS_CACHE_MODE_YES,
                .cache_max[DNS_PROTOCOL_DNS] = DEFAULT_CACHE_MAX,
        };

        ASSERT_OK(sd_event_new(&env->manager.event));

        ASSERT_OK(dns_scope_new(&env->manager, &env->scope, DNS_SCOPE_GLOBAL, /* link= */ NULL,
                                /* delegate= */ NULL, DNS_PROTOCOL_DNS, AF_INET));
        ASSERT_NOT_NULL(env->scope);
        ASSERT_EQ(env->scope->dnssec_mode, dnssec_mode);

        ASSERT_OK(dns_server_new(&env->manager, &env->server, DNS_SERVER_SYSTEM, /* link= */ NULL,
                                 /* delegate= */ NULL, AF_INET, &server_addr, 53, /* ifindex= */ 0,
                                 /* server_name= */ NULL, RESOLVE_CONFIG_SOURCE_DBUS));
        ASSERT_NOT_NULL(env->server);
}

/* Builds a client query for the specified key as the stub would hand it to a bypass transaction, i.e.
 * already extracted, with an OPT RR that carries the specified DO bit. */
static void make_bypass_packet(DnsResourceKey *key, bool edns0_do, DnsPacket **ret) {
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;

        assert(key);
        assert(ret);

        ASSERT_OK(dns_packet_new_query(&p, DNS_PROTOCOL_DNS, /* min_alloc_dsize= */ 0, /* dnssec_checking_disabled= */ false));
        ASSERT_OK(dns_packet_append_key(p, key, /* flags= */ 0, /* start= */ NULL));
        DNS_PACKET_HEADER(p)->qdcount = htobe16(1);
        ASSERT_OK(dns_packet_append_opt(p, DNS_PACKET_UNICAST_SIZE_MAX, edns0_do,
                                        /* include_rfc6975= */ false, /* nsid= */ NULL,
                                        DNS_RCODE_SUCCESS, /* ret_start= */ NULL));
        ASSERT_OK(dns_packet_extract(p));
        ASSERT_EQ(dns_packet_do(p), edns0_do);

        *ret = TAKE_PTR(p);
}

/* Sets up a transaction as if its query had been sent at the specified feature level, and builds a matching
 * reply with a single unsigned A RR, plus an OPT RR (with DO, if applicable) as a server at that level would
 * send it. If bypass_do is non-negative, this is a bypass transaction for a client query with that DO bit:
 * such a query goes out as the client built it, so the DO bit of query and reply is the client's then, and
 * the feature level only says what the server is at. */
static void transaction_setup_sent(
                TransactionEnv *env,
                DnsServerFeatureLevel level,
                int bypass_do,
                DnsTransaction **ret_transaction,
                DnsPacket **ret_reply) {

        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;
        _cleanup_(dns_question_unrefp) DnsQuestion *question = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL, *bypass = NULL;
        DnsTransaction *t = NULL;
        bool sent_do;

        assert(env);
        assert(ret_transaction);
        assert(ret_reply);

        sent_do = bypass_do >= 0 ? bypass_do > 0 : DNS_SERVER_FEATURE_LEVEL_IS_DNSSEC(level);

        key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_A, "www.example.com");
        ASSERT_NOT_NULL(key);

        /* Auxiliary DNSSEC transactions fail at once with network-down, as the test manager has no links.
         * They inherit NO_NETWORK, so they wouldn't use the network either way. */
        if (bypass_do >= 0) {
                make_bypass_packet(key, sent_do, &bypass);
                ASSERT_OK(dns_transaction_new(&t, env->scope, /* key= */ NULL, bypass,
                                              SD_RESOLVED_NO_NETWORK));
        } else
                ASSERT_OK(dns_transaction_new(&t, env->scope, key, /* bypass= */ NULL,
                                              SD_RESOLVED_NO_NETWORK));
        ASSERT_NOT_NULL(t);

        /* Keep the transaction around for inspection once it completed */
        t->block_gc++;

        /* What dns_transaction_pick_server() and dns_transaction_prepare() would have done. */
        t->server = dns_server_ref(env->server);
        t->n_picked_servers = 1;
        t->current_feature_level = level;
        t->state = DNS_TRANSACTION_PENDING;
        t->n_attempts = 1;

        if (bypass_do >= 0)
                /* What dns_transaction_make_packet() does for a bypass transaction */
                ASSERT_OK(dns_packet_dup(&t->sent, t->bypass));
        else {
                ASSERT_OK(dns_packet_new_query(&t->sent, DNS_PROTOCOL_DNS, /* min_alloc_dsize= */ 0,
                                               /* dnssec_checking_disabled= */ true));
                ASSERT_OK(dns_packet_append_key(t->sent, key, /* flags= */ 0, /* start= */ NULL));
                DNS_PACKET_HEADER(t->sent)->qdcount = htobe16(1);

                /* What dns_transaction_emit_udp() then does for a regular transaction */
                ASSERT_OK(dns_server_adjust_opt(env->server, t->sent, level));
        }
        DNS_PACKET_HEADER(t->sent)->id = t->id;

        rr = dns_resource_record_new(key);
        ASSERT_NOT_NULL(rr);
        rr->a.in_addr.s_addr = htobe32(0xc0000202); /* 192.0.2.2 */
        rr->ttl = 3600;

        question = dns_question_new(1);
        ASSERT_NOT_NULL(question);
        ASSERT_OK(dns_question_add(question, key, /* flags= */ 0));

        answer = dns_answer_new(1);
        ASSERT_NOT_NULL(answer);
        ASSERT_OK(dns_answer_add(answer, rr, /* ifindex= */ 0, /* flags= */ 0, /* rrsig= */ NULL));

        ASSERT_OK(dns_scope_make_reply_packet(env->scope, t->id, DNS_RCODE_SUCCESS, question, answer,
                                              /* soa= */ NULL, /* tentative= */ false, &reply));
        if (bypass_do >= 0 || DNS_SERVER_FEATURE_LEVEL_IS_EDNS0(level))
                ASSERT_OK(dns_packet_append_opt(reply, DNS_PACKET_UNICAST_SIZE_MAX, sent_do,
                                                /* include_rfc6975= */ false, /* nsid= */ NULL,
                                                DNS_RCODE_SUCCESS, /* ret_start= */ NULL));
        reply->ipproto = IPPROTO_UDP;
        reply->family = env->server->family;
        reply->sender = env->server->address;

        *ret_transaction = t;
        *ret_reply = TAKE_PTR(reply);
}

/* Appends an OPT RR carrying an EDE option, like a filtering resolver would send it. */
static void append_opt_ede(DnsPacket *p, bool edns0_do, uint16_t ede_code) {
        size_t saved_size;

        assert(p);

        saved_size = p->size;

        ASSERT_OK(dns_packet_append_uint8(p, 0, /* start= */ NULL)); /* root name */
        ASSERT_OK(dns_packet_append_uint16(p, DNS_TYPE_OPT, /* start= */ NULL));
        ASSERT_OK(dns_packet_append_uint16(p, DNS_PACKET_UNICAST_SIZE_MAX, /* start= */ NULL));
        ASSERT_OK(dns_packet_append_uint16(p, 0, /* start= */ NULL)); /* extended rcode, version */
        ASSERT_OK(dns_packet_append_uint16(p, edns0_do ? 0x8000 : 0, /* start= */ NULL)); /* DO */
        ASSERT_OK(dns_packet_append_uint16(p, 6, /* start= */ NULL)); /* RDLENGTH */
        ASSERT_OK(dns_packet_append_uint16(p, DNS_EDNS_OPT_EXT_ERROR, /* start= */ NULL));
        ASSERT_OK(dns_packet_append_uint16(p, 2, /* start= */ NULL)); /* OPTION-LENGTH */
        ASSERT_OK(dns_packet_append_uint16(p, ede_code, /* start= */ NULL));

        DNS_PACKET_HEADER(p)->arcount = htobe16(DNS_PACKET_ARCOUNT(p) + 1);
        p->opt_start = saved_size;
        p->opt_size = p->size - saved_size;
}

/* Builds a classic DNS reply with independently controlled AA, OPT, SOA, EDE, and positive A answer. The
 * DO bit of an included OPT RR matches the transaction's feature level. */
static void make_reply(
                TransactionEnv *env,
                DnsTransaction *t,
                int rcode,
                bool aa,
                bool with_opt,
                bool with_soa,
                bool with_a,
                int ede_code,
                DnsPacket **ret) {
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;
        _cleanup_(dns_question_unrefp) DnsQuestion *question = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL, *soa = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL;
        unsigned n = 0;

        assert(env);
        assert(t);
        assert(ret);
        assert(ede_code < 0 || with_opt);

        key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_A, "www.example.com");
        ASSERT_NOT_NULL(key);

        question = dns_question_new(1);
        ASSERT_NOT_NULL(question);
        ASSERT_OK(dns_question_add(question, key, /* flags= */ 0));

        ASSERT_OK(dns_packet_new(&reply, DNS_PROTOCOL_DNS, /* min_alloc_dsize= */ 0, DNS_PACKET_SIZE_MAX));
        DNS_PACKET_HEADER(reply)->id = t->id;
        DNS_PACKET_HEADER(reply)->flags = htobe16(DNS_PACKET_MAKE_FLAGS(
                                                              /* qr= */ 1,
                                                              /* opcode= */ 0,
                                                              aa,
                                                              /* tc= */ 0,
                                                              /* rd= */ 0,
                                                              /* ra= */ 0,
                                                              /* ad= */ 0,
                                                              /* cd= */ 0,
                                                              rcode));
        ASSERT_OK(dns_packet_append_question(reply, question));
        DNS_PACKET_HEADER(reply)->qdcount = htobe16(1);

        if (with_a) {
                rr = dns_resource_record_new(key);
                ASSERT_NOT_NULL(rr);
                rr->a.in_addr.s_addr = htobe32(0xc0000202); /* 192.0.2.2 */
                rr->ttl = 3600;

                answer = dns_answer_new(1);
                ASSERT_NOT_NULL(answer);
                ASSERT_OK(dns_answer_add(answer, rr, /* ifindex= */ 0, /* flags= */ 0, /* rrsig= */ NULL));
                ASSERT_OK(dns_packet_append_answer(reply, answer, &n));
                DNS_PACKET_HEADER(reply)->ancount = htobe16(n);
        }

        if (with_soa) {
                soa = dns_answer_new(1);
                ASSERT_NOT_NULL(soa);
                ASSERT_OK_POSITIVE(dns_answer_add_soa(soa, "example.com", 3600, /* ifindex= */ 0));
                n = 0;
                ASSERT_OK(dns_packet_append_answer(reply, soa, &n));
                DNS_PACKET_HEADER(reply)->nscount = htobe16(n);
        }

        if (with_opt) {
                /* Match the DO bit of the query, so that the reply doesn't look like a dropped DO bit. */
                bool edns0_do = DNS_SERVER_FEATURE_LEVEL_IS_DNSSEC(t->current_feature_level);

                if (ede_code >= 0)
                        append_opt_ede(reply, edns0_do, ede_code);
                else
                        ASSERT_OK(dns_packet_append_opt(reply, DNS_PACKET_UNICAST_SIZE_MAX, edns0_do,
                                                        /* include_rfc6975= */ false, /* nsid= */ NULL,
                                                        /* rcode= */ 0, /* ret_start= */ NULL));
        }
        reply->ipproto = IPPROTO_UDP;
        reply->family = env->server->family;
        reply->sender = env->server->address;

        *ret = TAKE_PTR(reply);
}

/* ================================================================
 * dns_transaction_process_reply()
 * ================================================================ */

/* Feeds an unsigned reply to a transaction sent at the specified feature level, to a server that is at that
 * level. Unless server_incapable is set, nothing marks the server as DNSSEC-incapable, which below DO is the
 * state packet loss leaves behind. See transaction_setup_sent() for bypass_do. */
static DnsTransaction* process_unsigned_reply(
                TransactionEnv *env,
                DnssecMode dnssec_mode,
                DnsServerFeatureLevel level,
                int bypass_do,
                bool server_incapable) {

        _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL;
        DnsTransaction *t;

        assert(env);

        transaction_env_setup(env, dnssec_mode);

        env->server->verified_feature_level = level;
        env->server->possible_feature_level = level;
        env->server->packet_rrsig_missing = server_incapable;
        ASSERT_EQ(dns_server_dnssec_supported(env->server), !server_incapable);

        transaction_setup_sent(env, level, bypass_do, &t, &reply);

        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        return t;
}

TEST(dns_transaction_process_reply_no_do_allow_downgrade) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        DnsTransaction *t;

        t = process_unsigned_reply(&env, DNSSEC_ALLOW_DOWNGRADE, DNS_SERVER_FEATURE_LEVEL_TCP,
                                   /* bypass_do= */ -1, /* server_incapable= */ false);

        /* Accepted as unsigned, without auxiliary lookups, and without blaming the server */
        ASSERT_EQ(t->state, DNS_TRANSACTION_SUCCESS);
        ASSERT_EQ(t->answer_dnssec_result, DNSSEC_INCOMPATIBLE_SERVER);
        ASSERT_FALSE(FLAGS_SET(t->answer_query_flags, SD_RESOLVED_AUTHENTICATED));
        ASSERT_TRUE(set_isempty(t->dnssec_transactions));
        ASSERT_EQ(dns_answer_size(t->answer), 1u);
        ASSERT_FALSE(env.server->warned_downgrade);

        /* But not cached, as later lookups may go out with DO again before the cache is flushed */
        ASSERT_EQ(dns_cache_size(&env.scope->cache), 0u);

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));
}

TEST(dns_transaction_process_reply_no_do_strict) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        DnsTransaction *t;

        t = process_unsigned_reply(&env, DNSSEC_YES, DNS_SERVER_FEATURE_LEVEL_TCP,
                                   /* bypass_do= */ -1, /* server_incapable= */ false);

        /* Still validated, so it fails on the DS lookup this needs, not on the server */
        ASSERT_EQ(t->state, DNS_TRANSACTION_DNSSEC_FAILED);
        ASSERT_EQ(t->answer_dnssec_result, DNSSEC_FAILED_AUXILIARY);
        ASSERT_FALSE(FLAGS_SET(t->answer_query_flags, SD_RESOLVED_AUTHENTICATED));

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));
}

TEST(dns_transaction_process_reply_do_allow_downgrade) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        DnsTransaction *t;

        t = process_unsigned_reply(&env, DNSSEC_ALLOW_DOWNGRADE, level_do,
                                   /* bypass_do= */ -1, /* server_incapable= */ false);

        /* Sent with DO, so the reply is validated as usual: the DS lookup is requested, and fails here */
        ASSERT_EQ(t->state, DNS_TRANSACTION_DNSSEC_FAILED);
        ASSERT_EQ(t->answer_dnssec_result, DNSSEC_FAILED_AUXILIARY);
        ASSERT_FALSE(set_isempty(t->dnssec_transactions));
        ASSERT_TRUE(dns_server_dnssec_supported(env.server));

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));
}

TEST(dns_transaction_process_reply_no_do_incapable_server) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        DnsTransaction *t;

        t = process_unsigned_reply(&env, DNSSEC_ALLOW_DOWNGRADE, DNS_SERVER_FEATURE_LEVEL_TCP,
                                   /* bypass_do= */ -1, /* server_incapable= */ true);

        /* Same outcome, but this time the server is to blame, and the downgrade notice is due */
        ASSERT_EQ(t->state, DNS_TRANSACTION_SUCCESS);
        ASSERT_EQ(t->answer_dnssec_result, DNSSEC_INCOMPATIBLE_SERVER);
        ASSERT_TRUE(env.server->warned_downgrade);

        /* Cached too, later lookups cannot be validated either */
        ASSERT_GT(dns_cache_size(&env.scope->cache), 0u);

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));
}

TEST(dns_transaction_process_reply_no_do_server_back_at_do) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL;
        DnsTransaction *t;

        transaction_env_setup(&env, DNSSEC_ALLOW_DOWNGRADE);
        env.server->verified_feature_level = level_do;
        env.server->possible_feature_level = level_do;

        /* A query sent below DO while the server was degraded, whose reply arrives once the server is back
         * at DO, e.g. because the grace period ended in between */
        transaction_setup_sent(&env, level_edns0, /* bypass_do= */ -1, &t, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        /* Accepted as unsigned, as it cannot be validated, but not cached, as later lookups go out with DO
         * and get validated */
        ASSERT_EQ(t->state, DNS_TRANSACTION_SUCCESS);
        ASSERT_EQ(t->answer_dnssec_result, DNSSEC_INCOMPATIBLE_SERVER);
        ASSERT_STREQ(dns_server_feature_level_to_string(dns_server_possible_feature_level(env.server)),
                     dns_server_feature_level_to_string(level_do));
        ASSERT_EQ(dns_cache_size(&env.scope->cache), 0u);

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));
}

TEST(dns_transaction_process_reply_bypass_do_degraded_server) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        DnsTransaction *t;

        /* A client query with DO, passed on as is to a server that packet loss degraded below DO */
        t = process_unsigned_reply(&env, DNSSEC_ALLOW_DOWNGRADE, level_edns0,
                                   /* bypass_do= */ 1, /* server_incapable= */ false);

        /* The query went out with DO whatever the server is at, so the reply is validated as usual: the DS
         * lookup is requested, and fails here */
        ASSERT_EQ(t->state, DNS_TRANSACTION_DNSSEC_FAILED);
        ASSERT_EQ(t->answer_dnssec_result, DNSSEC_FAILED_AUXILIARY);
        ASSERT_FALSE(set_isempty(t->dnssec_transactions));
        ASSERT_TRUE(dns_server_dnssec_supported(env.server));

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));
}

TEST(dns_transaction_process_reply_bypass_no_do) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        DnsTransaction *t;

        /* A client query without DO, passed on as is to a server that is at DO */
        t = process_unsigned_reply(&env, DNSSEC_ALLOW_DOWNGRADE, level_do,
                                   /* bypass_do= */ 0, /* server_incapable= */ false);

        /* The query went out without DO whatever the server is at, so the reply is accepted as unsigned,
         * without auxiliary lookups, and without blaming the server */
        ASSERT_EQ(t->state, DNS_TRANSACTION_SUCCESS);
        ASSERT_EQ(t->answer_dnssec_result, DNSSEC_INCOMPATIBLE_SERVER);
        ASSERT_FALSE(FLAGS_SET(t->answer_query_flags, SD_RESOLVED_AUTHENTICATED));
        ASSERT_TRUE(set_isempty(t->dnssec_transactions));
        ASSERT_TRUE(dns_server_dnssec_supported(env.server));
        ASSERT_FALSE(env.server->warned_downgrade);

        /* But not cached, as later lookups would go out with DO and get validated */
        ASSERT_EQ(dns_cache_size(&env.scope->cache), 0u);

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));
}

TEST(dns_transaction_process_reply_do_cached_auxiliary) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL;
        DnsTransaction *t, *aux = NULL;

        transaction_env_setup(&env, DNSSEC_ALLOW_DOWNGRADE);
        env.server->verified_feature_level = level_do;
        env.server->possible_feature_level = level_do;

        /* The DS lookup the reply needs, already answered from the cache on a retry, so that server and
         * feature level are still those of an earlier attempt that went out below DO */
        key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_DS, "www.example.com");
        ASSERT_NOT_NULL(key);
        ASSERT_OK(dns_transaction_new(&aux, env.scope, key, /* bypass= */ NULL, SD_RESOLVED_NO_NETWORK));
        aux->block_gc++;
        aux->server = dns_server_ref(env.server);
        aux->current_feature_level = DNS_SERVER_FEATURE_LEVEL_TCP;
        aux->answer_source = DNS_TRANSACTION_CACHE;
        aux->answer_rcode = DNS_RCODE_SUCCESS;
        aux->state = DNS_TRANSACTION_SUCCESS;

        transaction_setup_sent(&env, level_do, /* bypass_do= */ -1, &t, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        /* The stale feature level of the auxiliary transaction must not turn off validation */
        ASSERT_TRUE(set_contains(t->dnssec_transactions, aux));
        ASSERT_NE(t->answer_dnssec_result, DNSSEC_INCOMPATIBLE_SERVER);
        ASSERT_FALSE(FLAGS_SET(t->answer_query_flags, SD_RESOLVED_AUTHENTICATED));

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));
        aux->block_gc--;
        ASSERT_NULL(dns_transaction_gc(aux));
}

TEST(dns_transaction_process_reply_wrong_protocol) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL;
        DnsTransaction *t;

        transaction_env_setup(&env, DNSSEC_NO);
        env.server->verified_feature_level = DNS_SERVER_FEATURE_LEVEL_UDP;
        env.server->possible_feature_level = DNS_SERVER_FEATURE_LEVEL_UDP;

        transaction_setup_sent(&env, DNS_SERVER_FEATURE_LEVEL_UDP, /* bypass_do= */ -1, &t, &reply);

        /* A reply received via another protocol (here: LLMNR, whose socket accepts packets from anyone)
         * must not be accepted as reply to a classic DNS transaction, even if the ID matches */
        reply->protocol = DNS_PROTOCOL_LLMNR;
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        ASSERT_EQ(t->state, DNS_TRANSACTION_PENDING);
        ASSERT_NULL(t->received);
        ASSERT_NULL(t->answer);
        ASSERT_EQ(dns_cache_size(&env.scope->cache), 0u);

        /* The very same reply via the right protocol is accepted */
        reply->protocol = DNS_PROTOCOL_DNS;
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        ASSERT_EQ(t->state, DNS_TRANSACTION_SUCCESS);
        ASSERT_PTR_EQ(t->received, reply);

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));
}

TEST(dns_transaction_process_reply_nxdomain_without_soa) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL;
        DnsTransaction *t;

        transaction_env_setup(&env, DNSSEC_NO);
        env.server->verified_feature_level = level_edns0;
        env.server->possible_feature_level = level_edns0;

        /* A broken server answers EDNS0 queries with an authoritative empty NXDOMAIN that carries OPT but
         * no SOA record or EDE. This must be retried once at plain UDP, without demoting the server. */
        transaction_setup_sent(&env, level_edns0, /* bypass_do= */ -1, &t, &reply);
        reply = dns_packet_unref(reply);
        make_reply(&env, t, DNS_RCODE_NXDOMAIN,
                   /* aa= */ true, /* with_opt= */ true, /* with_soa= */ false, /* with_a= */ false,
                   /* ede_code= */ -1, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        ASSERT_TRUE(dns_server_feature_level_equal(t->clamp_feature_level_servfail,
                                                   DNS_SERVER_FEATURE_LEVEL_UDP));
        ASSERT_TRUE(t->clamp_feature_level_nxdomain);
        ASSERT_TRUE(dns_server_feature_level_equal(dns_server_possible_feature_level(env.server),
                                                   level_edns0));
        ASSERT_TRUE(dns_server_feature_level_equal(env.server->verified_feature_level, level_edns0));

        /* The retry at plain UDP returns a real A record. The NXDOMAIN-driven clamp is not made permanent,
         * so the server stays at EDNS0 and the next lookup starts there again. */
        t->state = DNS_TRANSACTION_PENDING;
        t->current_feature_level = DNS_SERVER_FEATURE_LEVEL_UDP;
        ASSERT_OK(dns_server_adjust_opt(env.server, t->sent, DNS_SERVER_FEATURE_LEVEL_UDP));
        reply = dns_packet_unref(reply);
        make_reply(&env, t, DNS_RCODE_SUCCESS,
                   /* aa= */ false, /* with_opt= */ false, /* with_soa= */ false, /* with_a= */ true,
                   /* ede_code= */ -1, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        ASSERT_EQ(t->state, DNS_TRANSACTION_SUCCESS);
        ASSERT_EQ(dns_answer_size(t->answer), 1u);
        ASSERT_TRUE(dns_server_feature_level_equal(dns_server_possible_feature_level(env.server),
                                                   level_edns0));
        ASSERT_TRUE(dns_server_feature_level_equal(env.server->verified_feature_level, level_edns0));

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));

        /* An NXDOMAIN at plain UDP does not trigger another retry or demote the server. */
        env.server->verified_feature_level = level_edns0;
        env.server->possible_feature_level = level_edns0;
        reply = dns_packet_unref(reply);
        transaction_setup_sent(&env, level_edns0, /* bypass_do= */ -1, &t, &reply);
        reply = dns_packet_unref(reply);
        make_reply(&env, t, DNS_RCODE_NXDOMAIN,
                   /* aa= */ true, /* with_opt= */ true, /* with_soa= */ false, /* with_a= */ false,
                   /* ede_code= */ -1, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        ASSERT_TRUE(dns_server_feature_level_equal(t->clamp_feature_level_servfail,
                                                   DNS_SERVER_FEATURE_LEVEL_UDP));
        ASSERT_TRUE(t->clamp_feature_level_nxdomain);

        t->state = DNS_TRANSACTION_PENDING;
        t->current_feature_level = DNS_SERVER_FEATURE_LEVEL_UDP;
        ASSERT_OK(dns_server_adjust_opt(env.server, t->sent, DNS_SERVER_FEATURE_LEVEL_UDP));
        reply = dns_packet_unref(reply);
        make_reply(&env, t, DNS_RCODE_NXDOMAIN,
                   /* aa= */ true, /* with_opt= */ false, /* with_soa= */ false, /* with_a= */ false,
                   /* ede_code= */ -1, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        ASSERT_EQ(t->state, DNS_TRANSACTION_RCODE_FAILURE);
        ASSERT_TRUE(dns_server_feature_level_equal(dns_server_possible_feature_level(env.server),
                                                   level_edns0));
        ASSERT_TRUE(dns_server_feature_level_equal(env.server->verified_feature_level, level_edns0));

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));
}

TEST(dns_transaction_process_reply_nxdomain_without_soa_do) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL;
        DnsTransaction *t;

        transaction_env_setup(&env, DNSSEC_ALLOW_DOWNGRADE);
        env.server->verified_feature_level = level_do;
        env.server->possible_feature_level = level_do;

        /* At DO the authoritative empty NXDOMAIN with OPT jumps straight to plain UDP, since the clamp
         * prevents another NXDOMAIN-driven retry. Other retries remain possible. */
        transaction_setup_sent(&env, level_do, /* bypass_do= */ -1, &t, &reply);
        reply = dns_packet_unref(reply);
        make_reply(&env, t, DNS_RCODE_NXDOMAIN,
                   /* aa= */ true, /* with_opt= */ true, /* with_soa= */ false, /* with_a= */ false,
                   /* ede_code= */ -1, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        ASSERT_TRUE(dns_server_feature_level_equal(t->clamp_feature_level_servfail,
                                                   DNS_SERVER_FEATURE_LEVEL_UDP));
        ASSERT_TRUE(t->clamp_feature_level_nxdomain);
        ASSERT_TRUE(dns_server_feature_level_equal(dns_server_possible_feature_level(env.server), level_do));

        /* The plain-UDP retry returns an unsigned A record. It is accepted as incompatible with DNSSEC, but
         * not cached and not made permanent, so the server stays at DO. */
        t->state = DNS_TRANSACTION_PENDING;
        t->current_feature_level = DNS_SERVER_FEATURE_LEVEL_UDP;
        ASSERT_OK(dns_server_adjust_opt(env.server, t->sent, DNS_SERVER_FEATURE_LEVEL_UDP));
        reply = dns_packet_unref(reply);
        make_reply(&env, t, DNS_RCODE_SUCCESS,
                   /* aa= */ false, /* with_opt= */ false, /* with_soa= */ false, /* with_a= */ true,
                   /* ede_code= */ -1, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        ASSERT_EQ(t->state, DNS_TRANSACTION_SUCCESS);
        ASSERT_EQ(t->answer_dnssec_result, DNSSEC_INCOMPATIBLE_SERVER);
        ASSERT_EQ(dns_answer_size(t->answer), 1u);
        ASSERT_TRUE(dns_server_feature_level_equal(dns_server_possible_feature_level(env.server), level_do));
        ASSERT_TRUE(dns_server_feature_level_equal(env.server->verified_feature_level, level_do));
        ASSERT_EQ(dns_cache_size(&env.scope->cache), 0u);

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));
}

TEST(dns_transaction_process_reply_nxdomain_with_ede) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL;
        DnsTransaction *t;

        transaction_env_setup(&env, DNSSEC_NO);
        env.server->verified_feature_level = level_edns0;
        env.server->possible_feature_level = level_edns0;

        /* Otherwise identical to the positive trigger, but EDE proves EDNS0 works, so the reply must not be
         * retried over plain UDP, which would lose the EDE. */
        transaction_setup_sent(&env, level_edns0, /* bypass_do= */ -1, &t, &reply);
        reply = dns_packet_unref(reply);
        make_reply(&env, t, DNS_RCODE_NXDOMAIN,
                   /* aa= */ true, /* with_opt= */ true, /* with_soa= */ false, /* with_a= */ false,
                   DNS_EDE_RCODE_BLOCKED, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        ASSERT_FALSE(dns_server_feature_level_is_valid(t->clamp_feature_level_servfail));
        ASSERT_FALSE(t->clamp_feature_level_nxdomain);
        ASSERT_EQ(t->answer_ede_rcode, DNS_EDE_RCODE_BLOCKED);
        ASSERT_EQ(t->state, DNS_TRANSACTION_RCODE_FAILURE);
        ASSERT_TRUE(dns_server_feature_level_equal(dns_server_possible_feature_level(env.server),
                                                   level_edns0));

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));
}

TEST(dns_transaction_process_reply_nxdomain_requires_aa_and_empty_answer) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL;
        DnsTransaction *t;

        transaction_env_setup(&env, DNSSEC_NO);
        env.server->verified_feature_level = level_edns0;
        env.server->possible_feature_level = level_edns0;

        /* An ordinary recursive empty NXDOMAIN has AA clear and must not trigger the authoritative-server
         * quirk, even when it carries OPT. */
        transaction_setup_sent(&env, level_edns0, /* bypass_do= */ -1, &t, &reply);
        reply = dns_packet_unref(reply);
        make_reply(&env, t, DNS_RCODE_NXDOMAIN,
                   /* aa= */ false, /* with_opt= */ true, /* with_soa= */ false, /* with_a= */ false,
                   /* ede_code= */ -1, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        ASSERT_FALSE(dns_server_feature_level_is_valid(t->clamp_feature_level_servfail));
        ASSERT_FALSE(t->clamp_feature_level_nxdomain);
        ASSERT_EQ(t->state, DNS_TRANSACTION_RCODE_FAILURE);
        ASSERT_TRUE(dns_server_feature_level_equal(dns_server_possible_feature_level(env.server),
                                                   level_edns0));
        ASSERT_TRUE(dns_server_feature_level_equal(env.server->verified_feature_level, level_edns0));

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));

        /* A SOA record makes the answer nonempty, so this authoritative reply is not retried. */
        reply = dns_packet_unref(reply);
        transaction_setup_sent(&env, level_edns0, /* bypass_do= */ -1, &t, &reply);
        reply = dns_packet_unref(reply);
        make_reply(&env, t, DNS_RCODE_NXDOMAIN,
                   /* aa= */ true, /* with_opt= */ true, /* with_soa= */ true, /* with_a= */ false,
                   /* ede_code= */ -1, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        ASSERT_FALSE(dns_server_feature_level_is_valid(t->clamp_feature_level_servfail));
        ASSERT_FALSE(t->clamp_feature_level_nxdomain);
        ASSERT_EQ(t->state, DNS_TRANSACTION_RCODE_FAILURE);
        ASSERT_EQ(dns_answer_size(t->answer), 1u);
        ASSERT_TRUE(dns_server_feature_level_equal(dns_server_possible_feature_level(env.server),
                                                   level_edns0));
        ASSERT_TRUE(dns_server_feature_level_equal(env.server->verified_feature_level, level_edns0));

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));
}

TEST(dns_transaction_process_reply_nxdomain_without_opt) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL;
        DnsTransaction *t;

        transaction_env_setup(&env, DNSSEC_NO);
        env.server->verified_feature_level = level_edns0;
        env.server->possible_feature_level = level_edns0;

        /* Without OPT this is not the NXDOMAIN quirk. The existing bad-OPT path downgrades the server and
         * restarts the transaction instead. */
        transaction_setup_sent(&env, level_edns0, /* bypass_do= */ -1, &t, &reply);
        reply = dns_packet_unref(reply);
        make_reply(&env, t, DNS_RCODE_NXDOMAIN,
                   /* aa= */ true, /* with_opt= */ false, /* with_soa= */ false, /* with_a= */ false,
                   /* ede_code= */ -1, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        ASSERT_FALSE(dns_server_feature_level_is_valid(t->clamp_feature_level_servfail));
        ASSERT_FALSE(t->clamp_feature_level_nxdomain);
        ASSERT_TRUE(env.server->packet_bad_opt);
        ASSERT_TRUE(dns_server_feature_level_equal(env.server->verified_feature_level,
                                                   DNS_SERVER_FEATURE_LEVEL_UDP));
        ASSERT_TRUE(dns_server_feature_level_equal(dns_server_possible_feature_level(env.server),
                                                   DNS_SERVER_FEATURE_LEVEL_UDP));
        ASSERT_EQ(t->state, DNS_TRANSACTION_NETWORK_DOWN);

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));
}

TEST(dns_transaction_process_reply_nxdomain_strict_scope) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL;
        DnsTransaction *t;

        transaction_env_setup(&env, DNSSEC_YES);
        env.server->verified_feature_level = level_edns0;
        env.server->possible_feature_level = level_edns0;

        /* Scopes copy the DNSSEC mode at creation, while servers read the manager's current mode. */
        env.manager.dnssec_mode = DNSSEC_ALLOW_DOWNGRADE;
        ASSERT_EQ(env.scope->dnssec_mode, DNSSEC_YES);
        ASSERT_EQ(dns_server_get_dnssec_mode(env.server), DNSSEC_ALLOW_DOWNGRADE);

        transaction_setup_sent(&env, level_edns0, /* bypass_do= */ -1, &t, &reply);
        reply = dns_packet_unref(reply);
        make_reply(&env, t, DNS_RCODE_NXDOMAIN,
                   /* aa= */ true, /* with_opt= */ true, /* with_soa= */ false, /* with_a= */ false,
                   /* ede_code= */ -1, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        ASSERT_FALSE(dns_server_feature_level_is_valid(t->clamp_feature_level_servfail));
        ASSERT_FALSE(t->clamp_feature_level_nxdomain);
        ASSERT_TRUE(dns_server_feature_level_equal(t->current_feature_level, level_edns0));

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));
}

TEST(dns_transaction_process_reply_nxdomain_preserves_earlier_clamp) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL;
        DnsTransaction *t;

        transaction_env_setup(&env, DNSSEC_ALLOW_DOWNGRADE);
        env.server->verified_feature_level = level_do;
        env.server->possible_feature_level = level_do;

        transaction_setup_sent(&env, level_do, /* bypass_do= */ -1, &t, &reply);
        reply = dns_packet_unref(reply);
        make_reply(&env, t, DNS_RCODE_SERVFAIL,
                   /* aa= */ false, /* with_opt= */ true, /* with_soa= */ false, /* with_a= */ false,
                   /* ede_code= */ -1, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        ASSERT_TRUE(dns_server_feature_level_equal(t->clamp_feature_level_servfail, level_do));

        t->state = DNS_TRANSACTION_PENDING;
        reply = dns_packet_unref(reply);
        make_reply(&env, t, DNS_RCODE_SERVFAIL,
                   /* aa= */ false, /* with_opt= */ true, /* with_soa= */ false, /* with_a= */ false,
                   /* ede_code= */ -1, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        ASSERT_TRUE(dns_server_feature_level_equal(t->clamp_feature_level_servfail, level_edns0));

        t->state = DNS_TRANSACTION_PENDING;
        t->current_feature_level = level_edns0;
        ASSERT_OK(dns_server_adjust_opt(env.server, t->sent, level_edns0));
        reply = dns_packet_unref(reply);
        make_reply(&env, t, DNS_RCODE_NXDOMAIN,
                   /* aa= */ true, /* with_opt= */ true, /* with_soa= */ false, /* with_a= */ false,
                   /* ede_code= */ -1, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        ASSERT_TRUE(dns_server_feature_level_equal(env.server->verified_feature_level, level_edns0));
        ASSERT_TRUE(dns_server_feature_level_equal(dns_server_possible_feature_level(env.server),
                                                   level_edns0));
        ASSERT_TRUE(dns_server_feature_level_equal(t->clamp_feature_level_servfail,
                                                   DNS_SERVER_FEATURE_LEVEL_UDP));
        ASSERT_TRUE(t->clamp_feature_level_nxdomain);

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));

        /* An ordinary NXDOMAIN with SOA records the earlier clamp's demotion from DO to EDNS0, without
         * setting the NXDOMAIN flag. */
        env.server->verified_feature_level = level_do;
        env.server->possible_feature_level = level_do;
        reply = dns_packet_unref(reply);
        transaction_setup_sent(&env, level_edns0, /* bypass_do= */ -1, &t, &reply);
        reply = dns_packet_unref(reply);
        make_reply(&env, t, DNS_RCODE_SERVFAIL,
                   /* aa= */ false, /* with_opt= */ true, /* with_soa= */ false, /* with_a= */ false,
                   /* ede_code= */ -1, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        ASSERT_TRUE(dns_server_feature_level_equal(t->clamp_feature_level_servfail, level_edns0));

        t->state = DNS_TRANSACTION_PENDING;
        ASSERT_OK(dns_server_adjust_opt(env.server, t->sent, level_edns0));
        reply = dns_packet_unref(reply);
        make_reply(&env, t, DNS_RCODE_NXDOMAIN,
                   /* aa= */ true, /* with_opt= */ true, /* with_soa= */ true, /* with_a= */ false,
                   /* ede_code= */ -1, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        ASSERT_TRUE(dns_server_feature_level_equal(env.server->verified_feature_level, level_edns0));
        ASSERT_TRUE(dns_server_feature_level_equal(dns_server_possible_feature_level(env.server),
                                                   level_edns0));
        ASSERT_FALSE(t->clamp_feature_level_nxdomain);

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));
}

/* Seeds the scope's cache with a positive entry whose TTL has already lapsed, but which stale
 * retention keeps around. */
static void seed_expired_cache_entry(DnsScope *scope, DnsResourceKey *key) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;
        union in_addr_union owner = { .in.s_addr = htobe32(0xc0000201) };

        assert(scope);
        assert(key);

        rr = dns_resource_record_new(key);
        ASSERT_NOT_NULL(rr);
        rr->ttl = 1;
        rr->a.in_addr.s_addr = htobe32(0xc0000202);

        answer = dns_answer_new(1);
        ASSERT_NOT_NULL(answer);
        ASSERT_OK(dns_answer_add(answer, rr, /* ifindex= */ 0, DNS_ANSWER_CACHEABLE, /* rrsig= */ NULL));

        ASSERT_OK(dns_cache_put(&scope->cache, DNS_CACHE_MODE_YES, DNS_PROTOCOL_DNS, key,
                                DNS_RCODE_SUCCESS, answer, /* full_packet= */ NULL, /* query_flags= */ 0,
                                DNSSEC_UNSIGNED, /* nsec_ttl= */ UINT32_MAX, AF_INET, &owner,
                                /* stale_retention_usec= */ USEC_PER_HOUR));
}

TEST(dns_transaction_prepare_nxdomain_retry_ignores_stale_cache) {
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        Manager manager = {
                .enable_cache = DNS_CACHE_MODE_YES,
                .cache_max[DNS_PROTOCOL_DNS] = DEFAULT_CACHE_MAX,
                .stale_retention_usec = USEC_PER_HOUR,
        };
        Link *link = NULL;
        DnsScope *scope = NULL;
        DnsTransaction *t;

        ASSERT_OK(sd_event_new(&manager.event));

        /* A link-backed scope, so that dns_scope_network_good() lets prepare() reach the cache. */
        ASSERT_OK(link_new(&manager, &link, 1));
        ASSERT_OK(dns_scope_new(&manager, &scope, DNS_SCOPE_LINK, link, /* delegate= */ NULL,
                                DNS_PROTOCOL_DNS, AF_INET));

        key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_A, "www.example.com");
        ASSERT_NOT_NULL(key);

        seed_expired_cache_entry(scope, key);
        ASSERT_EQ(dns_cache_size(&scope->cache), 1u);
        sleep(2);

        /* The retry after an authoritative empty NXDOMAIN with OPT needs a fresh response, whether or not
         * that response is genuine. Stale cache data must not replace it. */
        ASSERT_OK(dns_transaction_new(&t, scope, key, /* bypass= */ NULL, SD_RESOLVED_NO_NETWORK));
        t->block_gc++;
        t->n_attempts = 1;
        t->clamp_feature_level_nxdomain = true;
        ASSERT_OK_ZERO(dns_transaction_go(t));
        ASSERT_EQ(t->state, DNS_TRANSACTION_NO_SOURCE);
        ASSERT_NE(t->answer_source, DNS_TRANSACTION_CACHE);

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));

        /* Control: without the NXDOMAIN clamp the stale entry is served, proving the seed is live. */
        ASSERT_OK(dns_transaction_new(&t, scope, key, /* bypass= */ NULL, SD_RESOLVED_NO_NETWORK));
        t->block_gc++;
        t->n_attempts = 1;
        ASSERT_OK_ZERO(dns_transaction_go(t));
        ASSERT_EQ(t->state, DNS_TRANSACTION_SUCCESS);
        ASSERT_EQ(t->answer_source, DNS_TRANSACTION_CACHE);

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));

        dns_scope_free(scope);
        link = link_free(link);
        hashmap_free(manager.links);
        hashmap_free(manager.dns_transactions);
        sd_event_unref(manager.event);
}


/* Pre-creates the DS lookup for the specified name, in the state it is in if the specified answer came from
 * the cache. A transaction that needs this DS lookup picks this one, instead of starting a lookup of its
 * own, which would fail at once with network-down. */
static DnsTransaction *make_cached_ds_lookup(
                TransactionEnv *env, const char *name, DnsAnswer *answer, bool authenticated) {
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        DnsTransaction *aux = NULL;

        assert(env);
        assert(name);
        assert(answer);

        key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_DS, name);
        ASSERT_NOT_NULL(key);
        ASSERT_OK(dns_transaction_new(&aux, env->scope, key, /* bypass= */ NULL, SD_RESOLVED_NO_NETWORK));
        ASSERT_NOT_NULL(aux);

        aux->block_gc++;
        aux->answer = dns_answer_ref(answer);
        aux->answer_source = DNS_TRANSACTION_CACHE;
        aux->answer_rcode = DNS_RCODE_SUCCESS;
        aux->answer_query_flags = authenticated ? SD_RESOLVED_AUTHENTICATED : 0;
        aux->state = DNS_TRANSACTION_SUCCESS;

        return aux;
}

DEFINE_PRIVATE_HASH_OPS_WITH_VALUE_DESTRUCTOR(
                test_trust_anchor_hash_ops,
                DnsResourceKey,
                dns_resource_key_hash_func,
                dns_resource_key_compare_func,
                DnsAnswer,
                dns_answer_unref);

/* Adds a positive DNSKEY trust anchor for the specified name, making it a secure entry point of its own.
 * Unlike a DS trust anchor, dns_transaction_request_dnssec_rr_full() doesn't short-circuit a DS lookup for
 * such a name, so it is up to dns_transaction_judge_failed_ds() to still recognise it as one. */
static void add_dnskey_trust_anchor(TransactionEnv *env, const char *name) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *dnskey = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;

        assert(env);
        assert(name);

        dnskey = ASSERT_NOT_NULL(dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_DNSKEY, name));
        dnskey->dnskey.flags = DNSKEY_FLAG_ZONE_KEY;
        dnskey->dnskey.protocol = 3;
        dnskey->dnskey.algorithm = DNSSEC_ALGORITHM_ECDSAP256SHA256;
        dnskey->dnskey.key = ASSERT_NOT_NULL(memdup(&(const uint8_t){ 0 }, 1));
        dnskey->dnskey.key_size = 1;

        answer = ASSERT_NOT_NULL(dns_answer_new(1));
        ASSERT_OK(dns_answer_add(
                        answer, dnskey, /* ifindex= */ 0, DNS_ANSWER_AUTHENTICATED, /* rrsig= */ NULL));

        ASSERT_OK(hashmap_ensure_put(
                        &env->manager.trust_anchor.positive_by_key,
                        &test_trust_anchor_hash_ops,
                        dnskey->key,
                        answer));
        TAKE_PTR(answer);
}

/* Feeds an unsigned reply for www.example.com to a transaction in strict DNSSEC mode. The DS lookup for
 * www.example.com that this needs fails (network-down). The DS lookup for the parent example.com is
 * provided with the specified answer, if there is one, and fails in the same way otherwise. */
static DnsTransaction *process_unsigned_reply_with_parent_ds(
                TransactionEnv *env,
                DnsAnswer *parent_ds_answer,
                bool parent_ds_authenticated,
                DnsTransaction **ret_parent_ds) {

        _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL;
        DnsTransaction *t, *parent_ds = NULL;

        assert(env);
        assert(ret_parent_ds);

        transaction_env_setup(env, DNSSEC_YES);
        env->server->verified_feature_level = level_do;
        env->server->possible_feature_level = level_do;

        if (parent_ds_answer)
                parent_ds = make_cached_ds_lookup(
                                env, "example.com", parent_ds_answer, parent_ds_authenticated);

        transaction_setup_sent(env, level_do, /* bypass_do= */ -1, &t, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        *ret_parent_ds = parent_ds;
        return t;
}

static void release_transactions(DnsTransaction *t, DnsTransaction *aux) {
        assert(t);

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));

        if (aux) {
                aux->block_gc--;
                ASSERT_NULL(dns_transaction_gc(aux));
        }
}

static void check_failed_ds_with_parent_answer(
                DnsAnswer *answer, bool transaction_authenticated, bool expect_insecure) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        DnsTransaction *t, *parent_ds;

        t = process_unsigned_reply_with_parent_ds(&env, answer, transaction_authenticated, &parent_ds);

        if (expect_insecure) {
                ASSERT_EQ(t->state, DNS_TRANSACTION_SUCCESS);
                ASSERT_EQ(t->answer_dnssec_result, DNSSEC_UNSIGNED);
                ASSERT_FALSE(FLAGS_SET(t->answer_query_flags, SD_RESOLVED_AUTHENTICATED));
        } else {
                ASSERT_EQ(t->state, DNS_TRANSACTION_DNSSEC_FAILED);
                ASSERT_EQ(t->answer_dnssec_result, DNSSEC_FAILED_AUXILIARY);
        }

        release_transactions(t, parent_ds);
}

TEST(dns_transaction_failed_ds_insecure_parent) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;
        DnsTransaction *t, *parent_ds;

        /* example.com is proven to be a delegation without a DS RR: an authenticated NSEC for it, with NS
         * set, and DS and SOA clear (RFC 4035, Section 5.2, RFC 6840, Section 4.4). Whether the DS lookup
         * for www.example.com below it works, is thus irrelevant, as there is no chain of trust to it. */
        answer = make_nsec_answer(
                        "example.com",
                        (const uint16_t[]){ DNS_TYPE_NS, DNS_TYPE_RRSIG, DNS_TYPE_NSEC },
                        3,
                        /* authenticated= */ true);

        t = process_unsigned_reply_with_parent_ds(
                        &env, answer, /* parent_ds_authenticated= */ true, &parent_ds);

        /* The reply is rightfully unsigned, hence accepted as such */
        ASSERT_EQ(t->state, DNS_TRANSACTION_SUCCESS);
        ASSERT_EQ(t->answer_dnssec_result, DNSSEC_UNSIGNED);
        ASSERT_FALSE(FLAGS_SET(t->answer_query_flags, SD_RESOLVED_AUTHENTICATED));
        ASSERT_TRUE(set_contains(t->dnssec_transactions, parent_ds));

        release_transactions(t, parent_ds);
}

TEST(dns_transaction_failed_ds_parent_not_a_delegation) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;

        /* There is no DS RR for example.com either, but its NSEC has no NS bit, so it is not a delegation,
         * and that proves nothing about the delegations above it. Such lookups must fail. */
        answer = make_nsec_answer(
                        "example.com",
                        (const uint16_t[]){ DNS_TYPE_A, DNS_TYPE_RRSIG, DNS_TYPE_NSEC },
                        3,
                        /* authenticated= */ true);

        check_failed_ds_with_parent_answer(
                        answer, /* transaction_authenticated= */ true, /* expect_insecure= */ false);
}

TEST(dns_transaction_failed_ds_parent_child_side_nsec) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;

        /* An NSEC with NS and SOA set is from the apex of the zone, i.e. from the child side of a
         * delegation. It says nothing about whether the delegation has a DS RR. */
        answer = make_nsec_answer(
                        "example.com",
                        (const uint16_t[]){ DNS_TYPE_NS, DNS_TYPE_SOA, DNS_TYPE_RRSIG, DNS_TYPE_NSEC },
                        4,
                        /* authenticated= */ true);

        check_failed_ds_with_parent_answer(
                        answer, /* transaction_authenticated= */ true, /* expect_insecure= */ false);
}

TEST(dns_transaction_failed_ds_parent_unauthenticated) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;

        /* Same as the first case, but the NSEC is not authenticated, so it proves nothing. */
        answer = make_nsec_answer(
                        "example.com",
                        (const uint16_t[]){ DNS_TYPE_NS, DNS_TYPE_RRSIG, DNS_TYPE_NSEC },
                        3,
                        /* authenticated= */ false);

        check_failed_ds_with_parent_answer(
                        answer, /* transaction_authenticated= */ false, /* expect_insecure= */ false);
}

TEST(dns_transaction_failed_ds_parent_has_ds) {
        static const uint8_t digest[32] = {};

        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ds = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;

        /* example.com has a DS RR, so it is a secure delegation, and the failed DS lookup for the name below
         * it must remain fatal. */
        ds = ASSERT_NOT_NULL(dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_DS, "example.com"));
        ds->ttl = 3600;
        ds->ds.key_tag = 4711;
        ds->ds.algorithm = DNSSEC_ALGORITHM_RSASHA256;
        ds->ds.digest_type = DNSSEC_DIGEST_SHA256;
        ds->ds.digest_size = sizeof(digest);
        ds->ds.digest = memdup(digest, sizeof(digest));
        ASSERT_NOT_NULL(ds->ds.digest);

        answer = ASSERT_NOT_NULL(dns_answer_new(1));
        ASSERT_OK(dns_answer_add(answer, ds, /* ifindex= */ 0, DNS_ANSWER_AUTHENTICATED, /* rrsig= */ NULL));

        check_failed_ds_with_parent_answer(
                        answer, /* transaction_authenticated= */ true, /* expect_insecure= */ false);
}

TEST(dns_transaction_failed_ds_parent_lookup_fails) {
        /* The DS lookup for example.com fails too, so nothing proves anything. */
        check_failed_ds_with_parent_answer(
                        /* answer= */ NULL,
                        /* transaction_authenticated= */ false,
                        /* expect_insecure= */ false);
}

TEST(dns_transaction_failed_ds_insecure_parent_nsec3) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;

        /* Same as with NSEC: the NSEC3 RR of example.com says it is a delegation, and has no DS RR */
        answer = make_nsec3_exact_answer(
                        "example.com", "com", (const uint16_t[]){ DNS_TYPE_NS }, 1, /* authenticated= */ true);

        check_failed_ds_with_parent_answer(
                        answer, /* transaction_authenticated= */ true, /* expect_insecure= */ true);
}

TEST(dns_transaction_failed_ds_insecure_parent_nsec3_optout) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;

        /* example.com has no NSEC3 RR, but an opt-out NSEC3 RR covers it. The transaction of the DS lookup
         * itself is flagged as unauthenticated here, as that is how an opt-out proof is rated (the data is
         * insecure). That must not matter: what counts is that the NSEC3 RRs are authenticated. */
        answer = make_nsec3_optout_answer(
                        "example.com",
                        "com",
                        /* covering_optout= */ true,
                        /* apex_authenticated= */ true,
                        /* covering_authenticated= */ true);

        check_failed_ds_with_parent_answer(
                        answer, /* transaction_authenticated= */ false, /* expect_insecure= */ true);
}

TEST(dns_transaction_failed_ds_parent_nsec3_not_a_delegation) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;

        /* The NSEC3 RR matches, but it has no NS bit */
        answer = make_nsec3_exact_answer(
                        "example.com",
                        "com",
                        (const uint16_t[]){ DNS_TYPE_A, DNS_TYPE_RRSIG },
                        2,
                        /* authenticated= */ true);

        check_failed_ds_with_parent_answer(
                        answer, /* transaction_authenticated= */ true, /* expect_insecure= */ false);
}

TEST(dns_transaction_failed_ds_parent_nsec3_malformed) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;

        /* NS and SOA are set: the NSEC3 RR of the apex of the child zone, which isn't valid in an answer
         * to a DS lookup. */
        answer = make_nsec3_exact_answer(
                        "example.com",
                        "com",
                        (const uint16_t[]){ DNS_TYPE_NS, DNS_TYPE_SOA },
                        2,
                        /* authenticated= */ true);

        check_failed_ds_with_parent_answer(
                        answer, /* transaction_authenticated= */ true, /* expect_insecure= */ false);
}

TEST(dns_transaction_failed_ds_parent_nsec3_unauthenticated) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;

        answer = make_nsec3_exact_answer(
                        "example.com", "com", (const uint16_t[]){ DNS_TYPE_NS }, 1, /* authenticated= */ false);

        check_failed_ds_with_parent_answer(
                        answer, /* transaction_authenticated= */ false, /* expect_insecure= */ false);
}

TEST(dns_transaction_failed_ds_parent_nsec3_no_optout_flag) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;

        /* The covering NSEC3 RR is not an opt-out one, so it says nothing about a delegation */
        answer = make_nsec3_optout_answer(
                        "example.com",
                        "com",
                        /* covering_optout= */ false,
                        /* apex_authenticated= */ true,
                        /* covering_authenticated= */ true);

        check_failed_ds_with_parent_answer(
                        answer, /* transaction_authenticated= */ true, /* expect_insecure= */ false);
}

TEST(dns_transaction_failed_ds_parent_nsec3_optout_unauthenticated) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;

        /* The covering opt-out NSEC3 RR is not authenticated */
        answer = make_nsec3_optout_answer(
                        "example.com",
                        "com",
                        /* covering_optout= */ true,
                        /* apex_authenticated= */ true,
                        /* covering_authenticated= */ false);

        check_failed_ds_with_parent_answer(
                        answer, /* transaction_authenticated= */ false, /* expect_insecure= */ false);
}

TEST(dns_transaction_failed_ds_aborted) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;
        DnsTransaction *t, *aux;

        /* A lookup is aborted when the scope is torn down. The failure of such a DS lookup must not make us
         * start lookups for its ancestors, as these would be aborted again at once. We rely on the aborted
         * lookup being picked up by the transaction, and then check that it is the only one it has. */
        transaction_env_setup(&env, DNSSEC_YES);
        env.server->verified_feature_level = level_do;
        env.server->possible_feature_level = level_do;

        answer = ASSERT_NOT_NULL(dns_answer_new(1));
        aux = make_cached_ds_lookup(&env, "www.example.com", answer, /* authenticated= */ false);
        aux->state = DNS_TRANSACTION_ABORTED;

        transaction_setup_sent(&env, level_do, /* bypass_do= */ -1, &t, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        ASSERT_TRUE(set_contains(t->dnssec_transactions, aux));
        ASSERT_EQ(set_size(t->dnssec_transactions), 1u);

        ASSERT_EQ(t->state, DNS_TRANSACTION_DNSSEC_FAILED);
        ASSERT_EQ(t->answer_dnssec_result, DNSSEC_FAILED_AUXILIARY);

        release_transactions(t, aux);
}

/* ================================================================
 * Failed DS lookups: the delegations further up
 * ================================================================ */

static DnsAnswer *make_ds_answer(const char *name, bool authenticated) {
        static const uint8_t digest[32] = {};

        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ds = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;

        assert(name);

        ds = ASSERT_NOT_NULL(dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_DS, name));
        ds->ttl = 3600;
        ds->ds.key_tag = 4711;
        ds->ds.algorithm = DNSSEC_ALGORITHM_RSASHA256;
        ds->ds.digest_type = DNSSEC_DIGEST_SHA256;
        ds->ds.digest_size = sizeof(digest);
        ds->ds.digest = memdup(digest, sizeof(digest));
        ASSERT_NOT_NULL(ds->ds.digest);

        answer_add_rr(&answer, ds, authenticated);

        return TAKE_PTR(answer);
}

/* Like process_unsigned_reply_with_parent_ds(), but the DS lookup for the grandparent, com, can be answered
 * too. A lookup that isn't, fails at once with network-down. */
static DnsTransaction *process_unsigned_reply_with_ancestor_ds(
                TransactionEnv *env,
                DnsAnswer *parent_ds_answer,
                bool parent_ds_authenticated,
                DnsAnswer *grandparent_ds_answer,
                bool grandparent_ds_authenticated,
                DnsTransaction **ret_parent_ds,
                DnsTransaction **ret_grandparent_ds) {

        _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL;
        DnsTransaction *t, *parent_ds = NULL, *grandparent_ds = NULL;

        assert(env);
        assert(ret_parent_ds);
        assert(ret_grandparent_ds);

        transaction_env_setup(env, DNSSEC_YES);
        env->server->verified_feature_level = level_do;
        env->server->possible_feature_level = level_do;

        if (parent_ds_answer)
                parent_ds = make_cached_ds_lookup(
                                env, "example.com", parent_ds_answer, parent_ds_authenticated);
        if (grandparent_ds_answer)
                grandparent_ds = make_cached_ds_lookup(
                                env, "com", grandparent_ds_answer, grandparent_ds_authenticated);

        /* NOTE: this call must look like the one in process_unsigned_reply_with_parent_ds() */
        transaction_setup_sent(env, level_do, /* bypass_do= */ -1, &t, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        *ret_parent_ds = parent_ds;
        *ret_grandparent_ds = grandparent_ds;
        return t;
}

static void check_failed_ds_with_ancestor_answers(
                DnsAnswer *parent_ds_answer,
                bool parent_ds_authenticated,
                DnsAnswer *grandparent_ds_answer,
                bool grandparent_ds_authenticated,
                bool expect_insecure) {

        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        DnsTransaction *t, *parent_ds, *grandparent_ds;

        t = process_unsigned_reply_with_ancestor_ds(
                        &env,
                        parent_ds_answer,
                        parent_ds_authenticated,
                        grandparent_ds_answer,
                        grandparent_ds_authenticated,
                        &parent_ds,
                        &grandparent_ds);

        if (expect_insecure) {
                ASSERT_EQ(t->state, DNS_TRANSACTION_SUCCESS);
                ASSERT_EQ(t->answer_dnssec_result, DNSSEC_UNSIGNED);
                ASSERT_FALSE(FLAGS_SET(t->answer_query_flags, SD_RESOLVED_AUTHENTICATED));
        } else {
                ASSERT_EQ(t->state, DNS_TRANSACTION_DNSSEC_FAILED);
                ASSERT_EQ(t->answer_dnssec_result, DNSSEC_FAILED_AUXILIARY);
        }

        release_transactions(t, parent_ds);
        if (grandparent_ds) {
                grandparent_ds->block_gc--;
                ASSERT_NULL(dns_transaction_gc(grandparent_ds));
        }
}

TEST(dns_transaction_failed_ds_parent_fails_grandparent_insecure) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *grandparent = NULL;

        /* The DS lookup for example.com fails, so we can't tell anything from it. But com is proven to be a
         * delegation without a DS RR, which makes everything below it insecure, example.com included. The
         * NSEC for com is from the root zone, hence NS is set, and DS and SOA are clear. */
        grandparent = make_nsec_answer(
                        "com",
                        (const uint16_t[]){ DNS_TYPE_NS, DNS_TYPE_RRSIG, DNS_TYPE_NSEC },
                        3,
                        /* authenticated= */ true);

        check_failed_ds_with_ancestor_answers(
                        /* parent_ds_answer= */ NULL,
                        /* parent_ds_authenticated= */ false,
                        grandparent,
                        /* grandparent_ds_authenticated= */ true,
                        /* expect_insecure= */ true);
}

TEST(dns_transaction_failed_ds_parent_unauthenticated_ds_grandparent_insecure) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *parent = NULL, *grandparent = NULL;

        /* The DS lookup for example.com returned a DS RR, but it is not authenticated, so it doesn't make
         * example.com a secure delegation, and doesn't stop us from looking further up. com is proven to be
         * an insecure delegation. */
        parent = make_ds_answer("example.com", /* authenticated= */ false);
        grandparent = make_nsec_answer(
                        "com",
                        (const uint16_t[]){ DNS_TYPE_NS, DNS_TYPE_RRSIG, DNS_TYPE_NSEC },
                        3,
                        /* authenticated= */ true);

        check_failed_ds_with_ancestor_answers(
                        parent,
                        /* parent_ds_authenticated= */ false,
                        grandparent,
                        /* grandparent_ds_authenticated= */ true,
                        /* expect_insecure= */ true);
}

TEST(dns_transaction_failed_ds_parent_fails_grandparent_has_ds) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *grandparent = NULL;

        /* The DS lookup for example.com fails, and com has an authenticated DS RR, i.e. it is a secure
         * delegation. Skipping the failed lookup must not excuse anything then. */
        grandparent = make_ds_answer("com", /* authenticated= */ true);

        check_failed_ds_with_ancestor_answers(
                        /* parent_ds_answer= */ NULL,
                        /* parent_ds_authenticated= */ false,
                        grandparent,
                        /* grandparent_ds_authenticated= */ true,
                        /* expect_insecure= */ false);
}

TEST(dns_transaction_failed_ds_parent_unauthenticated_ds_nothing_above) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *parent = NULL;

        /* An unauthenticated DS RR for example.com is not a proof of anything, and the DS lookup for com,
         * which would be the next place to look, fails. Nothing was proven, so the failure remains fatal. */
        parent = make_ds_answer("example.com", /* authenticated= */ false);

        check_failed_ds_with_ancestor_answers(
                        parent,
                        /* parent_ds_authenticated= */ false,
                        /* grandparent_ds_answer= */ NULL,
                        /* grandparent_ds_authenticated= */ false,
                        /* expect_insecure= */ false);
}

TEST(dns_transaction_failed_ds_parent_unauthenticated_ds_grandparent_unauthenticated) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *parent = NULL, *grandparent = NULL;

        /* Same as the first case with the unauthenticated DS RR, but the NSEC for com isn't authenticated,
         * so it proves nothing either. */
        parent = make_ds_answer("example.com", /* authenticated= */ false);
        grandparent = make_nsec_answer(
                        "com",
                        (const uint16_t[]){ DNS_TYPE_NS, DNS_TYPE_RRSIG, DNS_TYPE_NSEC },
                        3,
                        /* authenticated= */ false);

        check_failed_ds_with_ancestor_answers(
                        parent,
                        /* parent_ds_authenticated= */ false,
                        grandparent,
                        /* grandparent_ds_authenticated= */ false,
                        /* expect_insecure= */ false);
}

TEST(dns_transaction_failed_ds_grandparent_insecure_but_parent_is_anchor) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *grandparent = NULL;
        DnsTransaction *t, *grandparent_ds;

        /* com is proven to be a delegation without a DS RR, which would normally make everything below it,
         * example.com included, insecure. But example.com is itself configured as a secure entry point, via
         * a DNSKEY trust anchor rather than a DS one (which dns_transaction_request_dnssec_rr_full() already
         * special-cases). That makes example.com the boundary of the chain of trust: what com proves about
         * its own delegation doesn't apply below example.com, so the failed DS lookup for www.example.com
         * must remain fatal. */
        grandparent = make_nsec_answer(
                        "com",
                        (const uint16_t[]){ DNS_TYPE_NS, DNS_TYPE_RRSIG, DNS_TYPE_NSEC },
                        3,
                        /* authenticated= */ true);

        transaction_env_setup(&env, DNSSEC_YES);
        env.server->verified_feature_level = level_do;
        env.server->possible_feature_level = level_do;

        add_dnskey_trust_anchor(&env, "example.com");
        grandparent_ds = make_cached_ds_lookup(&env, "com", grandparent, /* authenticated= */ true);

        /* NOTE: this call must look like the one in process_unsigned_reply_with_parent_ds() */
        transaction_setup_sent(&env, level_do, /* bypass_do= */ -1, &t, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        ASSERT_EQ(t->state, DNS_TRANSACTION_DNSSEC_FAILED);
        ASSERT_EQ(t->answer_dnssec_result, DNSSEC_FAILED_AUXILIARY);

        release_transactions(t, grandparent_ds);
}

TEST(dns_transaction_ds_nodata_not_a_delegation) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL;
        DnsTransaction *t, *ds;

        /* www.example.com has no DS record, but the authenticated NSEC
         * proof shows that it is not a delegation (NS is absent).
         * Consequently, the unsigned A RRset must still require an RRSIG. */
        transaction_env_setup(&env, DNSSEC_YES);
        env.server->verified_feature_level = level_do;
        env.server->possible_feature_level = level_do;

        answer = make_nsec_answer(
                        "www.example.com",
                        (const uint16_t[]){
                                        DNS_TYPE_A,
                                        DNS_TYPE_RRSIG,
                                        DNS_TYPE_NSEC,
                        },
                        3,
                        /* authenticated= */ true);

        ds = make_cached_ds_lookup(
                        &env,
                        "www.example.com",
                        answer,
                        /* authenticated= */ true);

        transaction_setup_sent(&env, level_do, /* bypass_do= */ -1, &t, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        /* The NSEC proof establishes DS NODATA, but not an insecure
         * delegation. The unsigned A RRset must therefore be rejected. */
        ASSERT_EQ(t->state, DNS_TRANSACTION_DNSSEC_FAILED);
        ASSERT_EQ(t->answer_dnssec_result, DNSSEC_NO_SIGNATURE);

        ASSERT_TRUE(set_contains(t->dnssec_transactions, ds));

        release_transactions(t, ds);
}

TEST(dns_transaction_negative_ds_nodata_not_a_delegation) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        _cleanup_(dns_question_unrefp) DnsQuestion *question = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *ds_answer = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *empty_answer = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL;
        DnsTransaction *t, *ds;

        transaction_env_setup(&env, DNSSEC_YES);
        env.server->verified_feature_level = level_do;
        env.server->possible_feature_level = level_do;

        /*
         * www.example.com is an ordinary name, not a delegation.
         * The authenticated NSEC proof establishes that it has no DS,
         * but its bitmap contains A and does not contain NS.
         */
        ds_answer = make_nsec_answer(
                        "www.example.com",
                        (const uint16_t[]){
                                        DNS_TYPE_A,
                                        DNS_TYPE_RRSIG,
                                        DNS_TYPE_NSEC,
                        },
                        3,
                        /* authenticated= */ true);

        ds = make_cached_ds_lookup(
                        &env,
                        "www.example.com",
                        ds_answer,
                        /* authenticated= */ true);

        /*
         * Create an AAAA transaction for www.example.com.
         * The server returns NODATA without an NSEC/NSEC3 proof.
         */
        key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_AAAA, "www.example.com");
        ASSERT_NOT_NULL(key);

        ASSERT_OK(dns_transaction_new(
                        &t,
                        env.scope,
                        key,
                        /* bypass= */ NULL,
                        SD_RESOLVED_NO_NETWORK));
        ASSERT_NOT_NULL(t);

        /* Keep the transaction around for inspection. */
        t->block_gc++;

        t->server = dns_server_ref(env.server);
        t->n_picked_servers = 1;
        t->current_feature_level = level_do;
        t->state = DNS_TRANSACTION_PENDING;
        t->n_attempts = 1;

        ASSERT_OK(dns_packet_new_query(
                        &t->sent,
                        DNS_PROTOCOL_DNS,
                        /* min_alloc_dsize= */ 0,
                        /* dnssec_checking_disabled= */ true));
        ASSERT_OK(dns_packet_append_key(
                        t->sent,
                        key,
                        /* flags= */ 0,
                        /* start= */ NULL));
        DNS_PACKET_HEADER(t->sent)->qdcount = htobe16(1);
        ASSERT_OK(dns_server_adjust_opt(env.server, t->sent, level_do));
        DNS_PACKET_HEADER(t->sent)->id = t->id;

        /*
         * Construct an empty successful response (NODATA).
         * There are deliberately no NSEC/NSEC3 records in it.
         */
        question = dns_question_new(1);
        ASSERT_NOT_NULL(question);
        ASSERT_OK(dns_question_add(question, key, /* flags= */ 0));

        empty_answer = dns_answer_new(0);
        ASSERT_NOT_NULL(empty_answer);

        ASSERT_OK(dns_scope_make_reply_packet(
                        env.scope,
                        t->id,
                        DNS_RCODE_SUCCESS,
                        question,
                        empty_answer,
                        /* soa= */ NULL,
                        /* tentative= */ false,
                        &reply));

        ASSERT_OK(dns_packet_append_opt(
                        reply,
                        DNS_PACKET_UNICAST_SIZE_MAX,
                        /* edns0_do= */ true,
                        /* include_rfc6975= */ false,
                        /* nsid= */ NULL,
                        DNS_RCODE_SUCCESS,
                        /* ret_start= */ NULL));

        reply->ipproto = IPPROTO_UDP;
        reply->family = env.server->family;
        reply->sender = env.server->address;

        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        /*
         * The authenticated DS NODATA response does not prove an
         * insecure delegation. Therefore the negative AAAA response
         * must contain authenticated NSEC/NSEC3 proof.
         */
        ASSERT_EQ(t->state, DNS_TRANSACTION_DNSSEC_FAILED);
        ASSERT_EQ(t->answer_dnssec_result, DNSSEC_NO_SIGNATURE);
        ASSERT_TRUE(set_contains(t->dnssec_transactions, ds));

        release_transactions(t, ds);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
