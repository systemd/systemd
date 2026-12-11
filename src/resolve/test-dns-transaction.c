/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/if.h>

#include "sd-event.h"

#include "dns-answer.h"
#include "dns-packet.h"
#include "dns-question.h"
#include "dns-rr.h"
#include "errno-util.h"
#include "fd-util.h"
#include "resolved-dns-cache.h"
#include "resolved-dns-scope.h"
#include "resolved-dns-server.h"
#include "resolved-dns-stream.h"
#include "resolved-dns-transaction.h"
#include "resolved-link.h"
#include "resolved-manager.h"
#include "resolved-socket-graveyard.h"
#include "set.h"
#include "socket-util.h"
#include "tests.h"

/* The levels used here: classic DNS via UDP with EDNS0, and with the DO bit on top */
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

static void make_servfail_dnssec_ede_reply(
                DnsScope *scope,
                DnsServer *server,
                uint16_t id,
                int ipproto,
                DnsPacket **ret) {

        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        _cleanup_(dns_question_unrefp) DnsQuestion *question = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *reply = NULL;
        size_t saved_size;

        assert(scope);
        assert(server);
        assert(ret);

        key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_A, "www.example.com");
        ASSERT_NOT_NULL(key);
        question = dns_question_new(1);
        ASSERT_NOT_NULL(question);
        ASSERT_OK(dns_question_add(question, key, /* flags= */ 0));

        ASSERT_OK(dns_scope_make_reply_packet(scope, id, DNS_RCODE_SERVFAIL, question,
                                              /* answer= */ NULL, /* soa= */ NULL,
                                              /* tentative= */ false, &reply));

        saved_size = reply->size;
        ASSERT_OK(dns_packet_append_uint8(reply, 0, /* start= */ NULL));
        ASSERT_OK(dns_packet_append_uint16(reply, DNS_TYPE_OPT, /* start= */ NULL));
        ASSERT_OK(dns_packet_append_uint16(reply, DNS_PACKET_UNICAST_SIZE_MAX, /* start= */ NULL));
        ASSERT_OK(dns_packet_append_uint16(reply, 0, /* start= */ NULL));
        ASSERT_OK(dns_packet_append_uint16(reply, 0, /* start= */ NULL));
        ASSERT_OK(dns_packet_append_uint16(reply, 2 + 2 + 2, /* start= */ NULL));
        ASSERT_OK(dns_packet_append_uint16(reply, DNS_EDNS_OPT_EXT_ERROR, /* start= */ NULL));
        ASSERT_OK(dns_packet_append_uint16(reply, 2, /* start= */ NULL));
        ASSERT_OK(dns_packet_append_uint16(reply, DNS_EDE_RCODE_DNSSEC_BOGUS, /* start= */ NULL));

        DNS_PACKET_HEADER(reply)->arcount = htobe16(DNS_PACKET_ARCOUNT(reply) + 1);
        reply->opt_start = saved_size;
        reply->opt_size = reply->size - saved_size;
        reply->ipproto = ipproto;
        reply->family = server->family;
        reply->sender = server->address;

        *ret = TAKE_PTR(reply);
}

TEST(dns_transaction_process_reply_servfail_dnssec_ede_retries_next_server) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        _cleanup_(dns_packet_unrefp) DnsPacket *unused_reply = NULL, *reply = NULL;
        union in_addr_union server2_addr = { .in.s_addr = htobe32(0xc0000203) }; /* 192.0.2.3 */
        DnsServer *server2 = NULL;
        DnsTransaction *t;

        transaction_env_setup(&env, DNSSEC_NO);
        env.server->verified_feature_level = level_edns0;
        env.server->possible_feature_level = level_edns0;

        ASSERT_OK(dns_server_new(&env.manager, &server2, DNS_SERVER_SYSTEM, /* link= */ NULL,
                                 /* delegate= */ NULL, AF_INET, &server2_addr, 53, /* ifindex= */ 0,
                                 /* server_name= */ NULL, RESOLVE_CONFIG_SOURCE_DBUS));
        ASSERT_NOT_NULL(server2);

        ASSERT_PTR_EQ(dns_scope_get_dns_server(env.scope), env.server);
        transaction_setup_sent(&env, level_edns0, /* bypass_do= */ -1, &t, &unused_reply);

        make_servfail_dnssec_ede_reply(env.scope, env.server, t->id, IPPROTO_UDP, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        /* Must switch to the second server rather than failing immediately on the first */
        ASSERT_EQ(t->state, DNS_TRANSACTION_NETWORK_DOWN);
        ASSERT_EQ(t->answer_dnssec_result, _DNSSEC_RESULT_INVALID);
        ASSERT_PTR_EQ(dns_scope_get_dns_server(env.scope), server2);

        dns_server_unlink(server2);
        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));
}

TEST(dns_transaction_process_reply_servfail_dnssec_ede_single_server) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        _cleanup_(dns_packet_unrefp) DnsPacket *unused_reply = NULL, *reply = NULL;
        DnsTransaction *t;

        transaction_env_setup(&env, DNSSEC_NO);
        env.server->verified_feature_level = level_edns0;
        env.server->possible_feature_level = level_edns0;

        ASSERT_PTR_EQ(dns_scope_get_dns_server(env.scope), env.server);
        transaction_setup_sent(&env, level_edns0, /* bypass_do= */ -1, &t, &unused_reply);

        make_servfail_dnssec_ede_reply(env.scope, env.server, t->id, IPPROTO_UDP, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        ASSERT_EQ(t->state, DNS_TRANSACTION_DNSSEC_FAILED);
        ASSERT_EQ(t->answer_dnssec_result, DNSSEC_UPSTREAM_FAILURE);
        ASSERT_EQ(t->n_picked_servers, 1u);
        ASSERT_EQ(t->n_attempts, 1u);

        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));
}

TEST(dns_transaction_process_reply_servfail_dnssec_ede_ignores_fallback_servers) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        _cleanup_(dns_packet_unrefp) DnsPacket *unused_reply = NULL, *reply = NULL;
        union in_addr_union fb1_addr = { .in.s_addr = htobe32(0xc0000204) }; /* 192.0.2.4 */
        union in_addr_union fb2_addr = { .in.s_addr = htobe32(0xc0000205) }; /* 192.0.2.5 */
        DnsServer *fb1 = NULL, *fb2 = NULL;
        DnsTransaction *t;

        transaction_env_setup(&env, DNSSEC_NO);
        env.server->verified_feature_level = level_edns0;
        env.server->possible_feature_level = level_edns0;

        ASSERT_OK(dns_server_new(&env.manager, &fb1, DNS_SERVER_FALLBACK, /* link= */ NULL,
                                 /* delegate= */ NULL, AF_INET, &fb1_addr, 53, /* ifindex= */ 0,
                                 /* server_name= */ NULL, RESOLVE_CONFIG_SOURCE_DBUS));
        ASSERT_OK(dns_server_new(&env.manager, &fb2, DNS_SERVER_FALLBACK, /* link= */ NULL,
                                 /* delegate= */ NULL, AF_INET, &fb2_addr, 53, /* ifindex= */ 0,
                                 /* server_name= */ NULL, RESOLVE_CONFIG_SOURCE_DBUS));

        ASSERT_PTR_EQ(dns_scope_get_dns_server(env.scope), env.server);
        transaction_setup_sent(&env, level_edns0, /* bypass_do= */ -1, &t, &unused_reply);

        make_servfail_dnssec_ede_reply(env.scope, env.server, t->id, IPPROTO_UDP, &reply);
        dns_transaction_process_reply(t, reply, /* encrypted= */ false);

        /* FallbackDNS= servers must not trigger futile retries on the single configured server */
        ASSERT_EQ(t->state, DNS_TRANSACTION_DNSSEC_FAILED);
        ASSERT_EQ(t->answer_dnssec_result, DNSSEC_UPSTREAM_FAILURE);
        ASSERT_EQ(t->n_picked_servers, 1u);
        ASSERT_EQ(t->n_attempts, 1u);
        ASSERT_PTR_EQ(dns_scope_get_dns_server(env.scope), env.server);

        dns_server_unlink(fb1);
        dns_server_unlink(fb2);
        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));
}

TEST(dns_transaction_on_stream_packet_servfail_dnssec_ede_retries_next_server) {
        _cleanup_(transaction_env_teardown) TransactionEnv env = {};
        _cleanup_(dns_packet_unrefp) DnsPacket *unused_reply = NULL, *reply = NULL, *reply2 = NULL;
        _cleanup_close_ int udp_sink_fd = -EBADF;
        union sockaddr_union sink_sa = {
                .in = {
                        .sin_family = AF_INET,
                        .sin_addr.s_addr = htobe32(INADDR_LOOPBACK),
                },
        };
        socklen_t sink_salen = sizeof(sink_sa.in);
        union in_addr_union link_ip = { .in.s_addr = htobe32(0xc0a84301) }; /* 192.168.67.1 */
        union in_addr_union server2_addr = { .in.s_addr = htobe32(INADDR_LOOPBACK) };
        LinkAddress *address = NULL;
        Link *link = NULL;
        DnsServer *server2 = NULL;
        DnsStream stream = { .encrypted = true };
        DnsTransaction *t;
        int r;

        udp_sink_fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (udp_sink_fd < 0)
                return (void) log_tests_skipped_errno(errno, "AF_INET UDP socket unavailable");

        r = RET_NERRNO(bind(udp_sink_fd, &sink_sa.sa, sizeof(sink_sa.in)));
        if (r < 0)
                return (void) log_tests_skipped_errno(r, "Failed to bind loopback UDP sink");

        ASSERT_OK_ERRNO(getsockname(udp_sink_fd, &sink_sa.sa, &sink_salen));

        transaction_env_setup(&env, DNSSEC_NO);
        env.server->verified_feature_level = level_edns0;
        env.server->possible_feature_level = level_edns0;

        /* Give the manager a routable link in memory so the retry can send without SD_RESOLVED_NO_NETWORK */
        ASSERT_OK(link_new(&env.manager, &link, 1));
        link->flags = IFF_UP | IFF_LOWER_UP;
        link->operstate = IF_OPER_UP;
        ASSERT_OK(link_address_new(link, &address, AF_INET, &link_ip, &link_ip));

        ASSERT_OK(dns_server_new(&env.manager, &server2, DNS_SERVER_SYSTEM, /* link= */ NULL,
                                 /* delegate= */ NULL, AF_INET, &server2_addr,
                                 be16toh(sink_sa.in.sin_port), /* ifindex= */ 0,
                                 /* server_name= */ NULL, RESOLVE_CONFIG_SOURCE_DBUS));
        ASSERT_NOT_NULL(server2);
        server2->verified_feature_level = level_edns0;
        server2->possible_feature_level = level_edns0;

        ASSERT_PTR_EQ(dns_scope_get_dns_server(env.scope), env.server);
        transaction_setup_sent(&env, level_edns0, /* bypass_do= */ -1, &t, &unused_reply);
        t->query_flags &= ~SD_RESOLVED_NO_NETWORK;

        make_servfail_dnssec_ede_reply(env.scope, env.server, t->id, IPPROTO_TCP, &reply);
        ASSERT_OK(dns_transaction_on_stream_packet(t, &stream, reply));

        /* Stream handler must keep the retried transaction PENDING instead of aborting as INVALID_REPLY */
        ASSERT_EQ(t->state, DNS_TRANSACTION_PENDING);
        ASSERT_EQ(t->n_picked_servers, 2u);
        ASSERT_EQ(t->n_attempts, 2u);
        ASSERT_PTR_EQ(t->server, server2);
        ASSERT_PTR_EQ(dns_scope_get_dns_server(env.scope), server2);

        /* When the second server also fails over stream, the transaction must finish as DNSSEC_FAILED */
        make_servfail_dnssec_ede_reply(env.scope, server2, t->id, IPPROTO_TCP, &reply2);
        ASSERT_OK(dns_transaction_on_stream_packet(t, &stream, reply2));
        ASSERT_EQ(t->state, DNS_TRANSACTION_DNSSEC_FAILED);
        ASSERT_EQ(t->answer_dnssec_result, DNSSEC_UPSTREAM_FAILURE);
        ASSERT_EQ(t->n_picked_servers, 2u);
        ASSERT_EQ(t->n_attempts, 2u);

        dns_server_unlink(server2);
        t->block_gc--;
        ASSERT_NULL(dns_transaction_gc(t));
        manager_socket_graveyard_clear(&env.manager);
        link_free(link);
        hashmap_free(env.manager.links);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
