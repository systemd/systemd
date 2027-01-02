/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/if.h>

#include "sd-event.h"

#include "bitmap.h"
#include "dns-answer.h"
#include "dns-packet.h"
#include "dns-question.h"
#include "dns-rr.h"
#include "resolved-dns-cache.h"
#include "resolved-dns-scope.h"
#include "resolved-dns-server.h"
#include "resolved-dns-transaction.h"
#include "resolved-link.h"
#include "resolved-manager.h"
#include "set.h"
#include "tests.h"
#include "time-util.h"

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
        dns_server_unlink_all(env->manager.dns_servers);
        hashmap_free(env->manager.links);
        hashmap_free(env->manager.dns_transactions);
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

static void transaction_cache_stale(TransactionEnv *env, DnsTransaction *t) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;
        DnsResourceKey *key = dns_transaction_key(t);

        env->manager.stale_retention_usec = USEC_PER_HOUR;
        rr = dns_resource_record_new(key);
        ASSERT_NOT_NULL(rr);
        rr->a.in_addr.s_addr = htobe32(0xc0000203);
        rr->ttl = 60;
        rr->expiry = 0; /* Expire immediately, without sleeping through the TTL. */

        ASSERT_OK(dns_answer_add_extend(&answer, rr, /* ifindex= */ 0, DNS_ANSWER_CACHEABLE, /* rrsig= */ NULL));
        ASSERT_OK(dns_cache_put(&env->scope->cache, DNS_CACHE_MODE_YES, DNS_PROTOCOL_DNS, key,
                                DNS_RCODE_SUCCESS, answer, /* full_packet= */ NULL, /* query_flags= */ 0,
                                DNSSEC_UNSIGNED, UINT32_MAX, AF_INET, &env->server->address,
                                env->manager.stale_retention_usec));
        ASSERT_EQ(dns_cache_size(&env->scope->cache), 1U);
        ASSERT_EQ(dns_cache_lookup(&env->scope->cache, key, SD_RESOLVED_NO_STALE,
                                   /* ret_rcode= */ NULL,
                                   /* ret_answer= */ NULL,
                                   /* ret_full_packet= */ NULL,
                                   /* ret_query_flags= */ NULL,
                                   /* ret_dnssec_result= */ NULL), 0);
}

TEST(dns_transaction_udp_connection_refused) {
        static const struct {
                bool cached;
                usec_t retention;
                uint64_t flags;
                bool nxdomain_retry;
                bool success;
        } cases[] = {
                { true,  USEC_PER_HOUR, 0,                    false, true  },
                { false, USEC_PER_HOUR, 0,                    false, false },
                { true,  0,             0,                    false, false },
                { true,  USEC_PER_HOUR, SD_RESOLVED_NO_STALE, false, false },
                { true,  USEC_PER_HOUR, SD_RESOLVED_NO_CACHE, false, false },
                { true,  USEC_PER_HOUR, 0,                    true,  false },
        };

        FOREACH_ELEMENT(c, cases) {
                _cleanup_(transaction_env_teardown) TransactionEnv env = {};
                _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL;
                DnsTransaction *t;

                transaction_env_setup(&env, DNSSEC_NO);
                transaction_setup_sent(&env, level_edns0, /* bypass_do= */ -1, &t, &reply);
                if (c->cached)
                        transaction_cache_stale(&env, t);
                env.manager.stale_retention_usec = c->retention;
                t->query_flags |= c->flags;
                if (c->nxdomain_retry) {
                        t->n_attempts = 2;
                        t->clamp_feature_level_nxdomain = true;
                }

                ASSERT_OK(dns_transaction_handle_udp_error(t, -ECONNREFUSED));
                ASSERT_EQ(env.manager.n_failure_responses_total, 0U);
                ASSERT_EQ(env.manager.n_failure_responses_served_stale_total, 0U);
                ASSERT_EQ(env.manager.n_timeouts_total, 0U);
                ASSERT_EQ(env.manager.n_timeouts_served_stale_total, 0U);
                ASSERT_EQ(t->n_attempts, c->nxdomain_retry ? 2U : 1U);
                if (c->success) {
                        ASSERT_EQ(t->state, DNS_TRANSACTION_SUCCESS);
                        ASSERT_EQ(t->answer_source, DNS_TRANSACTION_CACHE);
                        ASSERT_EQ(dns_answer_size(t->answer), 1U);
                } else {
                        ASSERT_EQ(t->state, DNS_TRANSACTION_ERRNO);
                        ASSERT_EQ(t->answer_errno, ECONNREFUSED);
                }

                t->block_gc--;
                ASSERT_NULL(dns_transaction_gc(t));
        }
}

TEST(dns_transaction_udp_disconnect_nsec_miss) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL, *packet = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;
        DnsTransaction *t;

        transaction_env_setup(&env, DNSSEC_NO);
        transaction_setup_sent(&env, level_edns0, /* bypass_do= */ 0, &t, &reply);
        t->query_flags |= SD_RESOLVED_REQUIRE_PRIMARY | SD_RESOLVED_NO_CNAME;
        env.manager.stale_retention_usec = USEC_PER_HOUR;

        /* The NSEC bitmap lists A, so the cached packet cannot answer our A query with NODATA. */
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = ASSERT_NOT_NULL(
                        dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_NSEC, "www.example.com"));
        rr->ttl = 60;
        rr->expiry = 0;
        rr->nsec.next_domain_name = ASSERT_NOT_NULL(strdup("x.example.com"));
        rr->nsec.types = ASSERT_NOT_NULL(bitmap_new());
        ASSERT_OK(bitmap_set(rr->nsec.types, DNS_TYPE_A));

        _cleanup_(dns_question_unrefp) DnsQuestion *question = ASSERT_NOT_NULL(dns_question_new(1));
        ASSERT_OK(dns_question_add(question, rr->key, /* flags= */ 0));
        ASSERT_OK(dns_answer_add_extend(&answer, rr, /* ifindex= */ 0, DNS_ANSWER_CACHEABLE, /* rrsig= */ NULL));
        ASSERT_OK(dns_scope_make_reply_packet(env.scope, t->id, DNS_RCODE_SUCCESS, question, answer,
                                              /* soa= */ NULL, /* tentative= */ false, &packet));
        ASSERT_OK(dns_cache_put(&env.scope->cache, DNS_CACHE_MODE_YES, DNS_PROTOCOL_DNS, rr->key,
                                DNS_RCODE_SUCCESS, answer, packet, SD_RESOLVED_CONFIDENTIAL,
                                DNSSEC_UNSIGNED, UINT32_MAX, AF_INET, &env.server->address,
                                env.manager.stale_retention_usec));
        ASSERT_EQ(dns_cache_size(&env.scope->cache), 1U);

        ASSERT_OK(dns_transaction_handle_udp_error(t, -ECONNREFUSED));
        ASSERT_EQ(t->state, DNS_TRANSACTION_ERRNO);
        ASSERT_EQ(t->answer_errno, ECONNREFUSED);
        ASSERT_NULL(t->received);
        ASSERT_NULL(t->answer);
        ASSERT_EQ(t->answer_query_flags, 0U);
        ASSERT_EQ(t->answer_dnssec_result, _DNSSEC_RESULT_INVALID);

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));
}

TEST(dns_transaction_udp_connection_refused_next_server) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL;
        union in_addr_union address = { .in.s_addr = htobe32(0xc0000204) };
        DnsServer *second;
        DnsTransaction *t;

        transaction_env_setup(&env, DNSSEC_NO);
        transaction_setup_sent(&env, level_edns0, /* bypass_do= */ -1, &t, &reply);
        transaction_cache_stale(&env, t);
        manager_set_dns_server(&env.manager, env.server);
        ASSERT_OK(dns_server_new(&env.manager, &second, DNS_SERVER_SYSTEM, /* link= */ NULL,
                                 /* delegate= */ NULL, AF_INET, &address, 53, /* ifindex= */ 0,
                                 /* server_name= */ NULL, RESOLVE_CONFIG_SOURCE_DBUS));

        /* The normal retry switches servers, then stops because the test manager has no links. */
        ASSERT_OK(dns_transaction_handle_udp_error(t, -ECONNREFUSED));
        ASSERT_PTR_EQ(env.manager.current_dns_server, second);
        ASSERT_EQ(t->state, DNS_TRANSACTION_NETWORK_DOWN);

        dns_server_unlink(second);
        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));
}

TEST(dns_transaction_dns_refused) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL;
        DnsTransaction *t;

        transaction_env_setup(&env, DNSSEC_NO);
        transaction_setup_sent(&env, DNS_SERVER_FEATURE_LEVEL_UDP, /* bypass_do= */ -1, &t, &reply);
        transaction_cache_stale(&env, t);
        DNS_PACKET_HEADER(reply)->flags |= htobe16(DNS_RCODE_REFUSED);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);
        ASSERT_EQ(t->state, DNS_TRANSACTION_RCODE_FAILURE);
        ASSERT_EQ(t->answer_rcode, DNS_RCODE_REFUSED);
        ASSERT_EQ(env.manager.n_failure_responses_total, 1U);
        ASSERT_EQ(env.manager.n_failure_responses_served_stale_total, 0U);

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));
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
        rr->expiry = 0; /* Expire immediately without sleeping through the TTL. */
        rr->a.in_addr.s_addr = htobe32(0xc0000202);

        answer = dns_answer_new(1);
        ASSERT_NOT_NULL(answer);
        ASSERT_OK(dns_answer_add(answer, rr, /* ifindex= */ 0, DNS_ANSWER_CACHEABLE, /* rrsig= */ NULL));

        ASSERT_OK(dns_cache_put(&scope->cache, DNS_CACHE_MODE_YES, DNS_PROTOCOL_DNS, key,
                                DNS_RCODE_SUCCESS, answer, /* full_packet= */ NULL, /* query_flags= */ 0,
                                DNSSEC_UNSIGNED, /* nsec_ttl= */ UINT32_MAX, AF_INET, &owner,
                                /* stale_retention_usec= */ USEC_PER_HOUR));

        /* NO_STALE rejects an entry only once the clock has advanced past its expiry. */
        ASSERT_OK(usleep_safe(1));
        ASSERT_OK_ZERO(dns_cache_lookup(&scope->cache, key, SD_RESOLVED_NO_STALE,
                                        /* ret_rcode= */ NULL,
                                        /* ret_answer= */ NULL,
                                        /* ret_full_packet= */ NULL,
                                        /* ret_query_flags= */ NULL,
                                        /* ret_dnssec_result= */ NULL));
}

TEST(dns_transaction_stale_retry_statistics) {
        enum { NO_REPLY, TIMEOUT, REFUSED } cause;

        FOREACH_ARGUMENT(cause, NO_REPLY, TIMEOUT, REFUSED) {
                _cleanup_(transaction_env_teardown) TransactionEnv env = {};
                _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL;
                _cleanup_(link_freep) Link *link = NULL;
                union in_addr_union address = { .in.s_addr = htobe32(0xc0000204) };
                DnsServer *second;
                DnsTransaction *t;

                transaction_env_setup(&env, DNSSEC_NO);
                env.manager.stale_retention_usec = USEC_PER_HOUR;
                transaction_setup_sent(&env, level_edns0, /* bypass_do= */ -1, &t, &reply);
                seed_expired_cache_entry(env.scope, dns_transaction_key(t));
                manager_set_dns_server(&env.manager, env.server);
                ASSERT_OK(dns_server_new(&env.manager, &second, DNS_SERVER_SYSTEM, /* link= */ NULL,
                                         /* delegate= */ NULL, AF_INET, &address, 53, /* ifindex= */ 0,
                                         /* server_name= */ NULL, RESOLVE_CONFIG_SOURCE_DBUS));

                /* Let prepare() reach the cache. SD_RESOLVED_NO_NETWORK still prevents sending packets. */
                union in_addr_union local = { .in.s_addr = htobe32(0xc0000202) };
                ASSERT_OK(link_new(&env.manager, &link, 1));
                link->flags = IFF_UP | IFF_LOWER_UP;
                link->operstate = IF_OPER_UP;
                ASSERT_OK(link_address_new(link, /* ret= */ NULL, AF_INET, &local, &local));

                if (cause == REFUSED) {
                        reply = dns_packet_unref(reply);
                        make_reply(&env, t, DNS_RCODE_REFUSED,
                                   /* aa= */ false, /* with_opt= */ true, /* with_soa= */ false, /* with_a= */ false,
                                   /* ede_code= */ -1, &reply);
                        dns_transaction_process_reply(t, reply, /* encrypted= */ false);
                } else {
                        /* Model the retry after a UDP disconnect or timeout without using a socket. */
                        t->seen_timeout = cause == TIMEOUT;
                        dns_scope_next_dns_server(env.scope, t->server);
                        ASSERT_OK_ZERO(dns_transaction_go(t));
                }

                ASSERT_PTR_EQ(env.manager.current_dns_server, second);
                ASSERT_EQ(t->n_attempts, 2u);
                ASSERT_EQ(t->state, DNS_TRANSACTION_SUCCESS);
                ASSERT_EQ(t->answer_source, DNS_TRANSACTION_CACHE);
                ASSERT_EQ(env.manager.n_failure_responses_total, cause == REFUSED ? 1u : 0u);
                ASSERT_EQ(env.manager.n_failure_responses_served_stale_total, cause == REFUSED ? 1u : 0u);
                ASSERT_EQ(env.manager.n_timeouts_total, cause == TIMEOUT ? 1u : 0u);
                ASSERT_EQ(env.manager.n_timeouts_served_stale_total, cause == TIMEOUT ? 1u : 0u);

                t->block_gc--;
                ASSERT_NULL(dns_transaction_gc(t));
        }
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

DEFINE_TEST_MAIN(LOG_DEBUG);
