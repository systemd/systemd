/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <linux/if.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "sd-event.h"
#include "sd-json.h"

#include "dns-answer.h"
#include "dns-question.h"
#include "dns-rr.h"
#include "fd-util.h"
#include "fs-util.h"
#include "json-util.h"
#include "resolved-dns-browse-services.h"
#include "resolved-dns-query.h"
#include "resolved-dns-scope.h"
#include "resolved-dns-transaction.h"
#include "resolved-link.h"
#include "resolved-manager.h"
#include "resolved-mdns.h"
#include "tests.h"
#include "time-util.h"

static DnsResourceRecord *new_service_rr(const char *instance, uint32_t ttl) {
        DnsResourceRecord *rr;

        rr = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_PTR, "_http._tcp.local");
        ASSERT_NOT_NULL(rr);

        rr->ttl = ttl;
        rr->ptr.name = strdup(instance);
        ASSERT_NOT_NULL(rr->ptr.name);

        return rr;
}

static DnsResourceRecord *new_test_service_rr(uint32_t ttl) {
        return new_service_rr("Same Service._http._tcp.local", ttl);
}

static void assert_browse_entry(
                sd_json_variant *entry,
                const char *update,
                int family,
                const char *name,
                const char *type,
                int ifindex) {

        ASSERT_STREQ(sd_json_variant_string(sd_json_variant_by_key(entry, "updateFlag")), update);
        ASSERT_EQ(sd_json_variant_integer(sd_json_variant_by_key(entry, "family")), (int64_t) family);
        /* No name at all where the record names no instance (NULL here), rather than an empty one. */
        ASSERT_STREQ(sd_json_variant_string(sd_json_variant_by_key(entry, "name")), name);
        ASSERT_STREQ(sd_json_variant_string(sd_json_variant_by_key(entry, "type")), type);
        ASSERT_STREQ(sd_json_variant_string(sd_json_variant_by_key(entry, "domain")), "local");
        ASSERT_EQ(sd_json_variant_integer(sd_json_variant_by_key(entry, "ifindex")), (int64_t) ifindex);
}

/* What a browse reports for a record: the update, the family and link it was seen on, and the
 * instance split into its three parts. A service type enumeration answer (RFC 6763 section 9) names
 * a type with no instance in front: the type is reported, without a name, rather than the
 * enumeration question's own name. */
TEST(browse_service_update_append) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *instance = NULL, *enumerated = NULL,
                *nsec = NULL, *unparsable = NULL, *domain = NULL, *instance_as_type = NULL,
                *type_as_instance = NULL;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *array = NULL;
        _cleanup_free_ char *label = NULL;

        ASSERT_NOT_NULL(instance = new_test_service_rr(120));
        ASSERT_OK_POSITIVE(browse_service_update_append(&array, instance, AF_INET, /* ifindex= */ 2,
                                                        BROWSE_SERVICE_UPDATE_ADDED));

        enumerated = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_PTR,
                                                  "_services._dns-sd._udp.local");
        ASSERT_NOT_NULL(enumerated);
        ASSERT_NOT_NULL(enumerated->ptr.name = strdup("_ipp._tcp.local"));
        ASSERT_OK_POSITIVE(browse_service_update_append(&array, enumerated, AF_INET, /* ifindex= */ 2,
                                                        BROWSE_SERVICE_UPDATE_ADDED));

        ASSERT_OK_POSITIVE(browse_service_update_append(&array, instance, AF_INET6, /* ifindex= */ 3,
                                                        BROWSE_SERVICE_UPDATE_REMOVED));
        ASSERT_OK_POSITIVE(browse_service_update_append(&array, enumerated, AF_INET6, /* ifindex= */ 3,
                                                        BROWSE_SERVICE_UPDATE_REMOVED));

        /* Dropped without failing the batch: a record that is not a PTR, such as the NSEC a cache
         * lookup hands back with the PTR key, a PTR whose target does not parse, and one whose target
         * names no type, as a domain enumeration answer (RFC 6763 section 11) does. */
        nsec = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_NSEC, "_http._tcp.local");
        ASSERT_NOT_NULL(nsec);
        ASSERT_OK_ZERO(browse_service_update_append(&array, nsec, AF_INET, /* ifindex= */ 2,
                                                    BROWSE_SERVICE_UPDATE_ADDED));

        unparsable = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_PTR, "_http._tcp.local");
        ASSERT_NOT_NULL(unparsable);
        ASSERT_NOT_NULL(label = strrep("a", DNS_LABEL_MAX + 1));
        ASSERT_NOT_NULL(unparsable->ptr.name = strjoin(label, "._http._tcp.local"));
        ASSERT_OK_ZERO(browse_service_update_append(&array, unparsable, AF_INET, /* ifindex= */ 2,
                                                    BROWSE_SERVICE_UPDATE_ADDED));

        domain = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_PTR, "b._dns-sd._udp.local");
        ASSERT_NOT_NULL(domain);
        ASSERT_NOT_NULL(domain->ptr.name = strdup("local"));
        ASSERT_OK_ZERO(browse_service_update_append(&array, domain, AF_INET, /* ifindex= */ 2,
                                                    BROWSE_SERVICE_UPDATE_ADDED));

        /* Nor one of the wrong kind for its question: an instance among the types an enumeration
         * lists, or a type among the instances a browse lists. */
        instance_as_type = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_PTR,
                                                        "_services._dns-sd._udp.local");
        ASSERT_NOT_NULL(instance_as_type);
        ASSERT_NOT_NULL(instance_as_type->ptr.name = strdup("Weird._ipp._tcp.local"));
        ASSERT_OK_ZERO(browse_service_update_append(&array, instance_as_type, AF_INET, /* ifindex= */ 2,
                                                    BROWSE_SERVICE_UPDATE_ADDED));

        type_as_instance = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_PTR, "_http._tcp.local");
        ASSERT_NOT_NULL(type_as_instance);
        ASSERT_NOT_NULL(type_as_instance->ptr.name = strdup("_ipp._tcp.local"));
        ASSERT_OK_ZERO(browse_service_update_append(&array, type_as_instance, AF_INET, /* ifindex= */ 2,
                                                    BROWSE_SERVICE_UPDATE_ADDED));

        ASSERT_EQ(sd_json_variant_elements(array), 4u);

        assert_browse_entry(sd_json_variant_by_index(array, /* index= */ 0),
                            "added", AF_INET, "Same Service", "_http._tcp", /* ifindex= */ 2);
        assert_browse_entry(sd_json_variant_by_index(array, /* index= */ 1),
                            "added", AF_INET, /* name= */ NULL, "_ipp._tcp", /* ifindex= */ 2);
        assert_browse_entry(sd_json_variant_by_index(array, /* index= */ 2),
                            "removed", AF_INET6, "Same Service", "_http._tcp", /* ifindex= */ 3);
        assert_browse_entry(sd_json_variant_by_index(array, /* index= */ 3),
                            "removed", AF_INET6, /* name= */ NULL, "_ipp._tcp", /* ifindex= */ 3);
}

/* The queries skip our own zone, which on a scope where we publish the type would answer them and
 * keep the question off the network, and leave the querier's identity flags as they are. Only a
 * query that the cache may answer goes without NO_CACHE. */
TEST(mdns_querier_query_flags) {
        DnsServiceQuerier sq = {
                .flags = SD_RESOLVED_MDNS | SD_RESOLVED_NO_SYNTHESIZE,
        };

        ASSERT_EQ(mdns_querier_query_flags(&sq, /* cache_ok= */ true),
                  SD_RESOLVED_MDNS | SD_RESOLVED_NO_SYNTHESIZE | SD_RESOLVED_QUERY_CONTINUOUS |
                  SD_RESOLVED_NO_ZONE);
        ASSERT_EQ(mdns_querier_query_flags(&sq, /* cache_ok= */ false),
                  SD_RESOLVED_MDNS | SD_RESOLVED_NO_SYNTHESIZE | SD_RESOLVED_QUERY_CONTINUOUS |
                  SD_RESOLVED_NO_ZONE | SD_RESOLVED_NO_CACHE);
}

/* A connection for a subscription. Nothing goes over it: subscribing only starts a query, and an
 * empty snapshot sends nothing. A notification sent over it fails, as no call is open. */
static sd_varlink* new_quiet_link(void) {
        _cleanup_close_pair_ int fds[2] = EBADF_PAIR;
        sd_varlink *link;

        ASSERT_OK_ERRNO(socketpair(AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC, 0, fds));
        ASSERT_OK(sd_varlink_connect_fd(&link, TAKE_FD(fds[0])));

        return link;
}

/* A client that subscribes and leaves in a loop must not get a new querier, and a new query, each
 * time: the last subscriber leaving keeps the querier until a second after its last query, and a
 * subscriber coming back within it joins that querier. Manager teardown lets go of a kept querier. */
TEST(browse_querier_is_kept_until_a_second_after_its_last_query) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(sd_varlink_unrefp) sd_varlink *a = NULL, *b = NULL, *c = NULL;
        DnsServiceQuerier *sq;
        Manager manager = {};
        usec_t t, due;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;
        a = new_quiet_link();
        b = new_quiet_link();
        c = new_quiet_link();

        ASSERT_OK(dns_subscribe_browse_service(&manager, a, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_EQ(hashmap_size(manager.dns_service_queriers), 1u);
        ASSERT_NOT_NULL(sq = hashmap_first(manager.dns_service_queriers));

        /* Subscribers leaving while another stays keep nothing, whether they joined first or last. */
        ASSERT_OK(dns_subscribe_browse_service(&manager, b, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_OK(dns_subscribe_browse_service(&manager, c, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        sq->last_wire_query_usec = now(CLOCK_BOOTTIME);
        dns_unsubscribe_browse_service(&manager, a);
        ASSERT_NULL(sq->retire_event);
        dns_unsubscribe_browse_service(&manager, c);
        ASSERT_NULL(sq->retire_event);
        sq->last_wire_query_usec = 0;
        dns_unsubscribe_browse_service(&manager, b);
        ASSERT_TRUE(hashmap_isempty(manager.dns_service_queriers));
        ASSERT_OK(dns_subscribe_browse_service(&manager, a, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_NOT_NULL(sq = hashmap_first(manager.dns_service_queriers));

        /* The question went out just now: leaving keeps the querier, held by its timer alone. */
        sq->last_wire_query_usec = t = now(CLOCK_BOOTTIME);
        dns_unsubscribe_browse_service(&manager, a);
        ASSERT_PTR_EQ(hashmap_first(manager.dns_service_queriers), sq);
        ASSERT_EQ(sq->n_ref, 1u);
        ASSERT_NOT_NULL(sq->retire_event);
        ASSERT_OK(sd_event_source_get_time(sq->retire_event, &due));
        ASSERT_EQ(due, usec_add(t, USEC_PER_SEC));

        /* Coming back within that second joins it, and ends the hold. */
        ASSERT_OK(dns_subscribe_browse_service(&manager, b, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_EQ(hashmap_size(manager.dns_service_queriers), 1u);
        ASSERT_PTR_EQ(hashmap_first(manager.dns_service_queriers), sq);
        ASSERT_NULL(sq->retire_event);

        /* Leaving again keeps it once more, until the second is over. */
        dns_unsubscribe_browse_service(&manager, b);
        ASSERT_NOT_NULL(sq->retire_event);
        while (!hashmap_isempty(manager.dns_service_queriers))
                ASSERT_OK_POSITIVE(sd_event_run(event, 3 * USEC_PER_SEC));

        /* Control: with no query in the last second, leaving retires the querier at once. */
        ASSERT_OK(dns_subscribe_browse_service(&manager, a, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_EQ(hashmap_size(manager.dns_service_queriers), 1u);
        dns_unsubscribe_browse_service(&manager, a);
        ASSERT_TRUE(hashmap_isempty(manager.dns_service_queriers));

        /* Kept when the manager goes: freeing the registry lets go of it, as LeakSanitizer checks. */
        ASSERT_OK(dns_subscribe_browse_service(&manager, a, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_NOT_NULL(sq = hashmap_first(manager.dns_service_queriers));
        sq->last_wire_query_usec = now(CLOCK_BOOTTIME);
        dns_unsubscribe_browse_service(&manager, a);
        ASSERT_NOT_NULL(sq->retire_event);

        /* It is stopped, too, for whoever still holds it. */
        dns_service_querier_ref(sq);
        ASSERT_EQ(manager.n_dns_queries, 0u);
        hashmap_free(manager.dns_service_browsers);
        hashmap_free(manager.dns_service_queriers);
        ASSERT_TRUE(sq->retired);
        ASSERT_NULL(sq->schedule_event);
        ASSERT_NULL(sq->retire_event);
        ASSERT_EQ(sq->n_ref, 1u);
        dns_service_querier_unref(sq);
}

static sd_varlink *browse_server_link = NULL;

static int method_browse(
                sd_varlink *link,
                sd_json_variant *parameters,
                sd_varlink_method_flags_t flags,
                void *userdata) {

        Manager *m = ASSERT_PTR(sd_varlink_server_get_userdata(sd_varlink_get_server(link)));

        ASSERT_OK(dns_subscribe_browse_service(m, link, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        browse_server_link = link;
        return 0;
}

static int reply_browse(
                sd_varlink *link,
                sd_json_variant *parameters,
                const char *error_id,
                sd_varlink_reply_flags_t flags,
                void *userdata) {

        int *error = ASSERT_PTR(userdata);

        /* The error the subscription failed with, not a disconnect. */
        ASSERT_STREQ(error_id, SD_VARLINK_ERROR_SYSTEM);
        *error = sd_varlink_error_to_errno(error_id, parameters);
        return sd_event_exit(sd_varlink_get_event(link), EXIT_SUCCESS);
}

/* The query monitor names the client of a browse query only while its question has one subscriber: with
 * several, a query asks on behalf of all of them. */
TEST(dns_service_querier_sole_client) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(sd_varlink_unrefp) sd_varlink *a = NULL, *b = NULL;
        DnsServiceQuerier *sq;
        Manager manager = {};

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;
        a = new_quiet_link();
        b = new_quiet_link();

        ASSERT_NULL(dns_service_querier_sole_client(/* sq= */ NULL));
        ASSERT_OK(dns_subscribe_browse_service(&manager, a, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_NOT_NULL(sq = hashmap_first(manager.dns_service_queriers));
        ASSERT_PTR_EQ(dns_service_querier_sole_client(sq), a);

        ASSERT_OK(dns_subscribe_browse_service(&manager, b, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_PTR_EQ(hashmap_first(manager.dns_service_queriers), sq);
        ASSERT_NULL(dns_service_querier_sole_client(sq));

        dns_unsubscribe_browse_service(&manager, a);
        ASSERT_PTR_EQ(dns_service_querier_sole_client(sq), b);

        dns_unsubscribe_browse_service(&manager, b);
        ASSERT_TRUE(hashmap_isempty(manager.dns_service_queriers));
        hashmap_free(manager.dns_service_browsers);
        hashmap_free(manager.dns_service_queriers);
}

/* A subscription that fails ends its call with the error, so that the client knows to resubscribe.
 * The error being queued must not be taken for a failure to queue it, which closes the connection
 * instead. */
TEST(dns_service_browser_fail_replies_with_the_error) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(sd_varlink_server_unrefp) sd_varlink_server *server = NULL;
        _cleanup_(sd_varlink_unrefp) sd_varlink *client = NULL;
        int fds[2], error = 0;
        Manager manager = {};

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        ASSERT_OK(sd_varlink_server_new(&server, /* flags= */ 0));
        sd_varlink_server_set_userdata(server, &manager);
        ASSERT_OK(sd_varlink_server_attach_event(server, event, /* priority= */ 0));
        ASSERT_OK(sd_varlink_server_bind_method(server, "io.systemd.Resolve.BrowseServices", method_browse));

        ASSERT_OK_ERRNO(socketpair(AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC, 0, fds));
        ASSERT_OK(sd_varlink_server_add_connection(server, fds[0], /* ret= */ NULL));
        ASSERT_OK(sd_varlink_connect_fd(&client, fds[1]));
        ASSERT_OK(sd_varlink_attach_event(client, event, /* priority= */ 0));
        sd_varlink_set_userdata(client, &error);
        ASSERT_OK(sd_varlink_bind_reply(client, reply_browse));
        ASSERT_OK(sd_varlink_observebo(client, "io.systemd.Resolve.BrowseServices",
                                       SD_JSON_BUILD_PAIR_STRING("type", "_http._tcp")));

        while (!browse_server_link)
                ASSERT_OK_POSITIVE(sd_event_run(event, 3 * USEC_PER_SEC));

        dns_service_browser_fail(&manager, browse_server_link, -ENOMEM);
        ASSERT_TRUE(hashmap_isempty(manager.dns_service_browsers));
        ASSERT_OK(sd_event_loop(event));
        ASSERT_EQ(error, -ENOMEM);

        browse_server_link = NULL;
        hashmap_free(manager.dns_service_browsers);
        hashmap_free(manager.dns_service_queriers);
}

/* An mDNS link with a scope per family, listed with the manager, so that the queriers' revisits read
 * their caches and queries go out on them. Queries stay pending with their first packet due, as
 * nothing runs the loop for that. */
typedef struct LinkEnv {
        Manager manager;
        Link link;
        char ifname[16];
        DnsScope v4, v6;
} LinkEnv;

static void link_env_setup(LinkEnv *env) {
        assert(env);

        *env = (LinkEnv) {
                .manager.enable_cache = DNS_CACHE_MODE_YES,
                .link.ifindex = 2,
                .ifname = "test0",
        };
        env->link.manager = &env->manager;
        env->link.ifname = env->ifname;
        ASSERT_OK(sd_event_new(&env->manager.event));

        FOREACH_ELEMENT(s, ((DnsScope*[]) { &env->v4, &env->v6 })) {
                **s = (DnsScope) {
                        .manager = &env->manager,
                        .link = &env->link,
                        .protocol = DNS_PROTOCOL_MDNS,
                        .family = *s == &env->v4 ? AF_INET : AF_INET6,
                        .cache.cache_max = DEFAULT_CACHE_MAX,
                };
                LIST_PREPEND(scopes, env->manager.dns_scopes, *s);
        }
}

static void link_env_teardown(LinkEnv *env) {
        assert(env);

        while (env->manager.dns_queries)
                dns_query_free(env->manager.dns_queries);
        FOREACH_ELEMENT(s, ((DnsScope*[]) { &env->v4, &env->v6 })) {
                (*s)->mdns_goodbye_event_source =
                        sd_event_source_disable_unref((*s)->mdns_goodbye_event_source);
                while ((*s)->transactions)
                        dns_transaction_free((*s)->transactions);
                hashmap_free((*s)->transactions_by_key);
                dns_cache_flush(&(*s)->cache);
                LIST_REMOVE(scopes, env->manager.dns_scopes, *s);
        }
        hashmap_free(env->manager.dns_transactions);
        hashmap_free(env->manager.dns_service_browsers);
        hashmap_free(env->manager.dns_service_queriers);
        sd_event_unref(env->manager.event);
}

/* The transactions on the scope that are waiting for their first packet to go out. */
static unsigned pending_unsent(DnsScope *s) {
        unsigned n = 0;

        LIST_FOREACH(transactions_by_scope, t, s->transactions)
                if (t->state == DNS_TRANSACTION_PENDING && t->n_attempts == 0)
                        n++;
        return n;
}

static int on_nothing(sd_event_source *s, uint64_t usec, void *userdata) {
        return 0;
}

/* Run the loop once, so that it has a time of its own, which the floor is stamped with. */
static usec_t loop_time_after_one_run(sd_event *event) {
        usec_t t;

        ASSERT_OK(sd_event_add_time_relative(event, /* ret= */ NULL, CLOCK_BOOTTIME, /* usec= */ 0,
                                             /* accuracy= */ 0, on_nothing, /* userdata= */ NULL));
        ASSERT_OK_POSITIVE(sd_event_run(event, 3 * USEC_PER_SEC));
        ASSERT_OK_ZERO(sd_event_now(event, CLOCK_BOOTTIME, &t));
        return t;
}

/* An mDNS reply from 10.0.0.1, port 5353, to the mDNS group, carrying the record, as on_mdns_packet()
 * hands it on after the socket read, for the link of a LinkEnv. */
static DnsPacket* make_mdns_reply(DnsResourceRecord *rr) {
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
        ASSERT_OK(dns_packet_append_rr(p, rr, /* flags= */ 0, /* start= */ NULL, /* rdata_start= */ NULL));
        DNS_PACKET_HEADER(p)->ancount = htobe16(1);

        p->family = AF_INET;
        p->ifindex = 2;
        p->sender.in.s_addr = htobe32(0x0a000001);
        p->destination.in = MDNS_MULTICAST_IPV4_ADDRESS;
        p->sender_port = MDNS_PORT;

        return TAKE_PTR(p);
}

static void querier_done(DnsServiceQuerier *sq) {
        assert(sq);

        while (sq->dns_services)
                dns_remove_service(sq, sq->dns_services);
        sq->maintenance_event = sd_event_source_disable_unref(sq->maintenance_event);
        sq->schedule_event = sd_event_source_disable_unref(sq->schedule_event);
}

/* A query asking on several scopes completes with the first answer, and the transactions it leaves on
 * the other scopes take theirs without completing anything the querier waits on. Their answers reach
 * the querier all the same. */
TEST(mdns_answer_completing_a_transaction_reaches_the_querier) {
        _cleanup_(link_env_teardown) LinkEnv env = {};
        _cleanup_(dns_question_unrefp) DnsQuestion *question = NULL;
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        DnsTransaction *t;

        link_env_setup(&env);
        ASSERT_NOT_NULL(key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_PTR, "_http._tcp.local"));
        ASSERT_NOT_NULL(question = dns_question_new(1));
        ASSERT_OK(dns_question_add(question, key, /* flags= */ 0));
        ASSERT_NOT_NULL(rr = new_test_service_rr(120));

        DnsServiceQuerier sq = {
                .n_ref = 1,
                .manager = &env.manager,
                .key = key,
                .question_idna = question,
                .question_utf8 = question,
                .flags = SD_RESOLVED_MDNS,
        };
        ASSERT_OK(hashmap_ensure_put(&env.manager.dns_service_queriers, /* hash_ops= */ NULL, &sq, &sq));

        /* What a query that completed on another scope leaves here: sent, and waiting for an answer. */
        ASSERT_OK(dns_transaction_new(&t, &env.v4, key, /* bypass= */ NULL,
                                      SD_RESOLVED_QUERY_CONTINUOUS));
        t->state = DNS_TRANSACTION_PENDING;
        t->n_attempts = 1;
        t->wait_for_answer = true;

        p = make_mdns_reply(rr);
        ASSERT_OK(mdns_scope_process_packet(&env.v4, p));

        /* The transaction took the answer, and is gone. */
        ASSERT_NULL(env.v4.transactions);
        ASSERT_NOT_NULL(sq.dns_services);
        ASSERT_EQ(sq.dns_services->family, AF_INET);
        querier_done(&sq);
}

TEST(dns_service_match_and_update_goodbye_and_expiry) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;

        ASSERT_NOT_NULL(rr = new_test_service_rr(120));

        DnssdDiscoveredService service = {
                .rr = rr,
                .family = AF_INET,
                .ifindex = 2,
                .until = 10,
        };

        ASSERT_OK_POSITIVE(dns_service_match_and_update(&service, rr, AF_INET, 2, 100));
        ASSERT_EQ(service.until, (usec_t) 100);

        /* A shorter expiry is taken too: it is the cache's, and the ladder is armed off it. */
        ASSERT_OK_POSITIVE(dns_service_match_and_update(&service, rr, AF_INET, 2, 75));
        ASSERT_EQ(service.until, (usec_t) 75);

        /* A cached goodbye (TTL 0 on the wire, 1 in the cache) is taken too: its expiry is when the
         * cache drops the record. */
        rr = dns_resource_record_unref(rr);
        ASSERT_NOT_NULL(rr = new_test_service_rr(1));
        service.rr = rr;
        service.until = 10;

        ASSERT_OK_POSITIVE(dns_service_match_and_update(&service, rr, AF_INET, 2, 200));
        ASSERT_EQ(service.until, (usec_t) 200);
}

TEST(dns_service_match_and_update_ifindex) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;

        ASSERT_NOT_NULL(rr = new_test_service_rr(120));

        DnssdDiscoveredService service = {
                .rr = rr,
                .family = AF_INET,
                .ifindex = 2,
        };

        ASSERT_OK_ZERO(dns_service_match_and_update(&service, rr, AF_INET, 3, 100));
        ASSERT_EQ(service.until, (usec_t) 0);

        ASSERT_OK_POSITIVE(dns_service_match_and_update(&service, rr, AF_INET, 2, 100));
        ASSERT_EQ(service.until, (usec_t) 100);
}

TEST(dns_service_match_and_update_ifindex_list) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;
        DnssdDiscoveredService *services = NULL;

        ASSERT_NOT_NULL(rr = new_test_service_rr(120));

        DnssdDiscoveredService service2 = {
                .rr = rr,
                .family = AF_INET,
                .ifindex = 2,
                .until = 10,
        };
        DnssdDiscoveredService service3 = {
                .rr = rr,
                .family = AF_INET,
                .ifindex = 3,
                .until = 20,
        };

        LIST_PREPEND(dns_services, services, &service3);
        LIST_PREPEND(dns_services, services, &service2);

        ASSERT_OK_POSITIVE(dns_service_match_and_update(services, rr, AF_INET, 3, 100));
        ASSERT_EQ(service2.until, (usec_t) 10);
        ASSERT_EQ(service3.until, (usec_t) 100);
}

TEST(dns_service_match_and_update_error) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL, *other = NULL;

        ASSERT_NOT_NULL(rr = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_PTR, ".."));
        ASSERT_NOT_NULL(other = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_PTR, ".."));

        DnssdDiscoveredService service = {
                .rr = rr,
                .family = AF_INET,
                .ifindex = 2,
        };

        ASSERT_ERROR(dns_service_match_and_update(&service, other, AF_INET, 2, 100), EINVAL);
}

TEST(mdns_answer_contains_service_ifindex) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer2 = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer3 = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;

        ASSERT_NOT_NULL(answer = dns_answer_new(0));
        ASSERT_NOT_NULL(answer2 = dns_answer_new(0));
        ASSERT_NOT_NULL(answer3 = dns_answer_new(0));
        ASSERT_NOT_NULL(rr = new_test_service_rr(120));

        DnsServiceQuerier sq_all = {
                .ifindex = 0,
        };
        DnsServiceQuerier sq_scoped = {
                .ifindex = 2,
        };
        DnssdDiscoveredService service = {
                .rr = rr,
                .family = AF_INET,
                .ifindex = 2,
        };

        ASSERT_OK_POSITIVE(dns_answer_add(answer, rr, 3, DNS_ANSWER_CACHEABLE, /* rrsig= */ NULL));
        ASSERT_OK_ZERO(mdns_answer_contains_service(&sq_all, answer, &service));

        ASSERT_OK_POSITIVE(dns_answer_add(answer, rr, 2, DNS_ANSWER_CACHEABLE, /* rrsig= */ NULL));
        ASSERT_OK_POSITIVE(mdns_answer_contains_service(&sq_all, answer, &service));

        ASSERT_OK_POSITIVE(dns_answer_add(answer2, rr, /* ifindex= */ 0, DNS_ANSWER_CACHEABLE, /* rrsig= */ NULL));
        ASSERT_OK_POSITIVE(mdns_answer_contains_service(&sq_scoped, answer2, &service));

        ASSERT_OK_POSITIVE(dns_answer_add(answer3, rr, 3, DNS_ANSWER_CACHEABLE, /* rrsig= */ NULL));
        ASSERT_OK_ZERO(mdns_answer_contains_service(&sq_scoped, answer3, &service));

        sq_scoped.ifindex = 3;
        ASSERT_OK_ZERO(mdns_answer_contains_service(&sq_scoped, answer2, &service));
}

/* A client of a real varlink connection, recording the browse entries it is sent, or its error. */
typedef struct BrowseClient {
        sd_varlink *link;
        sd_json_variant *entries;
        char *error_id;
        char *error_parameter;
} BrowseClient;

/* The server side of the connections whose browse was subscribed, in order. */
static sd_varlink *browse_server_links[4] = {};

/* Keep the browse queries off the network: the tests hand the scopes their answers. */
static void push_browse_queries_out(Manager *m) {
        DnsServiceQuerier *sq;

        HASHMAP_FOREACH(sq, m->dns_service_queriers)
                ASSERT_OK(sd_event_source_set_time_relative(sq->schedule_event, USEC_PER_HOUR));
}

static int method_browse_recorded(
                sd_varlink *link,
                sd_json_variant *parameters,
                sd_varlink_method_flags_t flags,
                void *userdata) {

        Manager *m = ASSERT_PTR(sd_varlink_server_get_userdata(sd_varlink_get_server(link)));
        int r;

        r = dns_subscribe_browse_service(
                        m,
                        link,
                        sd_json_variant_string(sd_json_variant_by_key(parameters, "domain")),
                        sd_json_variant_string(sd_json_variant_by_key(parameters, "type")),
                        sd_json_variant_integer(sd_json_variant_by_key(parameters, "ifindex")),
                        SD_RESOLVED_MDNS);
        if (r < 0)
                return r;

        push_browse_queries_out(m);
        FOREACH_ELEMENT(l, browse_server_links)
                if (!*l) {
                        *l = link;
                        break;
                }
        return 0;
}

static int reply_record(
                sd_varlink *link,
                sd_json_variant *parameters,
                const char *error_id,
                sd_varlink_reply_flags_t flags,
                void *userdata) {

        BrowseClient *c = ASSERT_PTR(userdata);
        sd_json_variant *e;

        if (error_id) {
                const char *parameter;

                parameter = sd_json_variant_string(sd_json_variant_by_key(parameters, "parameter"));
                ASSERT_NOT_NULL(c->error_id = strdup(error_id));
                if (parameter)
                        ASSERT_NOT_NULL(c->error_parameter = strdup(parameter));
                return 0;
        }

        JSON_VARIANT_ARRAY_FOREACH(e, sd_json_variant_by_key(parameters, "browserServiceData"))
                ASSERT_OK(sd_json_variant_append_array(&c->entries, e));
        return 0;
}

static void browse_server_new(sd_varlink_server **ret, sd_event *event, Manager *m) {
        ASSERT_OK(sd_varlink_server_new(ret, /* flags= */ 0));
        sd_varlink_server_set_userdata(*ret, m);
        ASSERT_OK(sd_varlink_server_attach_event(*ret, event, /* priority= */ 0));
        ASSERT_OK(sd_varlink_server_bind_method(*ret, "io.systemd.Resolve.BrowseServices",
                                                method_browse_recorded));
}

static void browse_client_connect(
                sd_varlink_server *server,
                sd_event *event,
                BrowseClient *c,
                const char *domain,
                const char *type,
                int ifindex) {

        int fds[2];

        ASSERT_OK_ERRNO(socketpair(AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC, 0, fds));
        ASSERT_OK(sd_varlink_server_add_connection(server, fds[0], /* ret= */ NULL));
        ASSERT_OK(sd_varlink_connect_fd(&c->link, fds[1]));
        ASSERT_OK(sd_varlink_attach_event(c->link, event, /* priority= */ 0));
        sd_varlink_set_userdata(c->link, c);
        ASSERT_OK(sd_varlink_bind_reply(c->link, reply_record));
        ASSERT_OK(sd_varlink_observebo(c->link, "io.systemd.Resolve.BrowseServices",
                                       SD_JSON_BUILD_PAIR_STRING("domain", domain),
                                       SD_JSON_BUILD_PAIR_CONDITION(!!type, "type",
                                                                    SD_JSON_BUILD_STRING(type)),
                                       SD_JSON_BUILD_PAIR_INTEGER("ifindex", ifindex)));
}

/* Run the loop until the client has been sent n entries, or an error, for five seconds at most. */
static void browse_client_wait(sd_event *event, BrowseClient *c, size_t n) {
        usec_t deadline = usec_add(now(CLOCK_MONOTONIC), 5 * USEC_PER_SEC);

        while (sd_json_variant_elements(c->entries) < n && !c->error_id) {
                ASSERT_LT(now(CLOCK_MONOTONIC), deadline);
                ASSERT_OK(sd_event_run(event, 100 * USEC_PER_MSEC));
        }
}

/* Run the loop until nothing is left to do right away, so that whatever was going to be sent is. */
static void browse_settle(sd_event *event) {
        for (unsigned idle = 0; idle < 3;)
                idle = ASSERT_OK(sd_event_run(event, /* timeout= */ 0)) == 0 ? idle + 1 : 0;
}

/* How many of the client's entries match the given event, family, name, type and link, in domain local. */
static unsigned browse_client_count(
                BrowseClient *c,
                const char *update,
                int family,
                const char *name,
                const char *type,
                int ifindex) {

        sd_json_variant *e;
        unsigned n = 0;

        JSON_VARIANT_ARRAY_FOREACH(e, c->entries)
                if (streq_ptr(sd_json_variant_string(sd_json_variant_by_key(e, "updateFlag")), update) &&
                    sd_json_variant_integer(sd_json_variant_by_key(e, "family")) == family &&
                    streq_ptr(sd_json_variant_string(sd_json_variant_by_key(e, "name")), name) &&
                    streq_ptr(sd_json_variant_string(sd_json_variant_by_key(e, "type")), type) &&
                    streq_ptr(sd_json_variant_string(sd_json_variant_by_key(e, "domain")), "local") &&
                    sd_json_variant_integer(sd_json_variant_by_key(e, "ifindex")) == ifindex)
                        n++;
        return n;
}

/* Unsubscribe every recorded connection, close the clients, and let the loop's exit close the server's
 * side of the connections. */
static void browse_teardown(Manager *m, sd_event *event, BrowseClient **clients, size_t n) {
        FOREACH_ELEMENT(l, browse_server_links)
                if (*l) {
                        dns_unsubscribe_browse_service(m, *l);
                        *l = NULL;
                }

        FOREACH_ARRAY(c, clients, n) {
                (*c)->link = sd_varlink_close_unref((*c)->link);
                (*c)->entries = sd_json_variant_unref((*c)->entries);
                (*c)->error_id = mfree((*c)->error_id);
                (*c)->error_parameter = mfree((*c)->error_parameter);
        }

        ASSERT_TRUE(hashmap_isempty(m->dns_service_queriers));
        m->dns_service_browsers = hashmap_free(m->dns_service_browsers);
        m->dns_service_queriers = hashmap_free(m->dns_service_queriers);

        ASSERT_OK(sd_event_exit(event, EXIT_SUCCESS));
        ASSERT_OK(sd_event_loop(event));
}

/* An mDNS reply from 10.0.0.1 or fe80::1, port 5353, to the mDNS group, with the records, as
 * on_mdns_packet() hands it on. */
static DnsPacket* make_mdns_reply_of(int family, int ifindex, DnsResourceRecord **rrs, size_t n) {
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;

        ASSERT_OK(dns_packet_new(&p, DNS_PROTOCOL_MDNS, /* min_alloc_dsize= */ 0, DNS_PACKET_SIZE_MAX));
        DNS_PACKET_HEADER(p)->flags = htobe16(DNS_PACKET_MAKE_FLAGS(1, 0, 1, 0, 0, 0, 0, 0,
                                                                      DNS_RCODE_SUCCESS));
        FOREACH_ARRAY(rr, rrs, n)
                ASSERT_OK(dns_packet_append_rr(p, *rr, /* flags= */ 0, /* start= */ NULL,
                                               /* rdata_start= */ NULL));
        DNS_PACKET_HEADER(p)->ancount = htobe16(n);
        p->family = family;
        p->ifindex = ifindex;
        if (family == AF_INET) {
                p->sender.in.s_addr = htobe32(0x0a000001);
                p->destination.in = MDNS_MULTICAST_IPV4_ADDRESS;
        } else {
                p->sender.in6 = (struct in6_addr) { .s6_addr = { 0xfe, 0x80, [15] = 0x01 } };
                p->destination.in6 = MDNS_MULTICAST_IPV6_ADDRESS;
        }
        p->sender_port = MDNS_PORT;

        return TAKE_PTR(p);
}

static DnsResourceRecord* new_ptr_rr(const char *owner, const char *target) {
        DnsResourceRecord *rr;

        ASSERT_NOT_NULL(rr = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_PTR, owner));
        rr->ttl = 120;
        ASSERT_NOT_NULL(rr->ptr.name = strdup(target));
        return rr;
}

/* A service type enumeration browse (RFC 6763 section 9) reports the types it finds, without a name,
 * and an instance browse the instances. Each skips a record of the other kind as bogus, and the
 * enumeration also one whose target names no type. A browse of any of the domain enumeration names
 * (section 11), which would never report anything, is refused. */
TEST(browse_reports_types_and_instances) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(sd_varlink_server_unrefp) sd_varlink_server *server = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *type = NULL, *instance = NULL,
                *instance_as_type = NULL, *type_as_instance = NULL, *typeless = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        BrowseClient types = {}, instances = {}, domains[5] = {};
        Manager manager = {
                .enable_cache = DNS_CACHE_MODE_YES,
        };
        Link link = {
                .manager = &manager,
                .ifindex = 2,
        };
        DnsScope scope = {
                .manager = &manager,
                .link = &link,
                .protocol = DNS_PROTOCOL_MDNS,
                .family = AF_INET,
                .cache.cache_max = DEFAULT_CACHE_MAX,
        };

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;
        LIST_PREPEND(scopes, manager.dns_scopes, &scope);
        browse_server_new(&server, event, &manager);

        browse_client_connect(server, event, &types, "_services._dns-sd._udp.local", /* type= */ NULL,
                              /* ifindex= */ 0);
        browse_client_connect(server, event, &instances, "local", "_http._tcp", /* ifindex= */ 0);
        /* The browse, default browse, registration, default registration and legacy browse domains. */
        static const char *const enumerations[] = { "b", "db", "r", "dr", "lb" };
        assert_cc(ELEMENTSOF(enumerations) == ELEMENTSOF(domains));
        for (size_t i = 0; i < ELEMENTSOF(domains); i++) {
                _cleanup_free_ char *name = NULL;

                ASSERT_NOT_NULL(name = strjoin(enumerations[i], "._dns-sd._udp.local"));
                browse_client_connect(server, event, &domains[i], name, /* type= */ NULL, /* ifindex= */ 0);
        }
        FOREACH_ELEMENT(d, domains) {
                browse_client_wait(event, d, 1);
                ASSERT_STREQ(d->error_id, SD_VARLINK_ERROR_INVALID_PARAMETER);
                ASSERT_STREQ(d->error_parameter, "domain");
        }
        browse_settle(event);
        ASSERT_EQ(hashmap_size(manager.dns_service_browsers), 2u);

        type = new_ptr_rr("_services._dns-sd._udp.local", "_http._tcp.local");
        instance = new_ptr_rr("_http._tcp.local", "Foo._http._tcp.local");
        instance_as_type = new_ptr_rr("_services._dns-sd._udp.local", "Weird._ipp._tcp.local");
        type_as_instance = new_ptr_rr("_http._tcp.local", "_ipp._tcp.local");
        typeless = new_ptr_rr("_services._dns-sd._udp.local", "local");
        p = make_mdns_reply_of(
                        AF_INET,
                        /* ifindex= */ 2,
                        (DnsResourceRecord*[]) {
                                type, instance, instance_as_type, type_as_instance, typeless,
                        },
                        5);
        ASSERT_OK(mdns_scope_process_packet(&scope, p));

        browse_client_wait(event, &types, 1);
        browse_client_wait(event, &instances, 1);
        browse_settle(event);
        ASSERT_EQ(sd_json_variant_elements(types.entries), 1u);
        ASSERT_EQ(browse_client_count(&types, "added", AF_INET, /* name= */ NULL, "_http._tcp", 2), 1u);
        ASSERT_EQ(sd_json_variant_elements(instances.entries), 1u);
        ASSERT_EQ(browse_client_count(&instances, "added", AF_INET, "Foo", "_http._tcp", 2), 1u);

        /* Nor are the skipped records listed, which would have the ladder re-confirm them. */
        DnsServiceQuerier *sq;
        HASHMAP_FOREACH(sq, manager.dns_service_queriers) {
                ASSERT_NOT_NULL(sq->dns_services);
                ASSERT_NULL(sq->dns_services->dns_services_next);
        }

        browse_teardown(&manager, event,
                        (BrowseClient*[]) {
                                &types, &instances, &domains[0], &domains[1], &domains[2], &domains[3],
                                &domains[4],
                        },
                        7);
        dns_cache_flush(&scope.cache);
}

/* The querier tracks its query by pointer, which must be gone once the query ends, including when
 * dns_query_go() completes it synchronously, as it does with no scope to send to. */
TEST(mdns_querier_in_flight_query_is_untracked_when_it_ends) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(dns_question_unrefp) DnsQuestion *question = NULL;
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        Manager manager = {};

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        ASSERT_NOT_NULL(key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_PTR, "_http._tcp.local"));
        ASSERT_NOT_NULL(question = dns_question_new(1));
        ASSERT_OK(dns_question_add(question, key, /* flags= */ 0));

        DnsServiceQuerier sq = {
                .n_ref = 1,
                .manager = &manager,
                .question_idna = question,
                .question_utf8 = question,
                .rr_ttl_state = DNS_RECORD_TTL_STATE_80_PERCENT,
        };

        mdns_querier_run_maintenance(&sq);

        ASSERT_EQ(sq.rr_ttl_state, DNS_RECORD_TTL_STATE_85_PERCENT);

        /* End the query if it has not completed already. Either way the querier must have let go
         * of it, and nothing may be left behind. */
        if (sq.in_flight_query)
                dns_query_complete(sq.in_flight_query, DNS_TRANSACTION_ABORTED);

        ASSERT_NULL(sq.in_flight_query);
        ASSERT_EQ(sq.n_ref, 1u);
        ASSERT_EQ(manager.n_dns_queries, 0u);
}

/* A rung within a second of the last query (the one-second floor) advances but sends nothing.
 * The pending query shows it: a send would supersede and free it. */
TEST(mdns_querier_maintenance_honours_query_floor) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(dns_question_unrefp) DnsQuestion *question = NULL;
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        DnsQuery *pending = NULL;
        Manager manager = {};

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        ASSERT_NOT_NULL(key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_PTR, "_http._tcp.local"));
        ASSERT_NOT_NULL(question = dns_question_new(1));
        ASSERT_OK(dns_question_add(question, key, /* flags= */ 0));
        ASSERT_OK(dns_query_new(&manager, &pending, question, question, /* question_bypass= */ NULL,
                                /* ifindex= */ 0, SD_RESOLVED_MDNS));

        /* The querier owns the query from here: superseding it frees it. */
        DnsServiceQuerier sq = {
                .n_ref = 1,
                .manager = &manager,
                .question_idna = question,
                .question_utf8 = question,
                .rr_ttl_state = DNS_RECORD_TTL_STATE_80_PERCENT,
                .in_flight_query = pending,
                .last_wire_query_usec = now(CLOCK_BOOTTIME),
        };

        mdns_querier_run_maintenance(&sq);

        ASSERT_EQ(sq.rr_ttl_state, DNS_RECORD_TTL_STATE_85_PERCENT);
        ASSERT_PTR_EQ(sq.in_flight_query, pending);
        ASSERT_EQ(manager.n_dns_queries, 1u);

        /* The floor lasts the whole second. */
        sq.rr_ttl_state = DNS_RECORD_TTL_STATE_80_PERCENT;
        sq.last_wire_query_usec = usec_sub_unsigned(now(CLOCK_BOOTTIME), 600 * USEC_PER_MSEC);
        mdns_querier_run_maintenance(&sq);

        ASSERT_EQ(sq.rr_ttl_state, DNS_RECORD_TTL_STATE_85_PERCENT);
        ASSERT_PTR_EQ(sq.in_flight_query, pending);
        ASSERT_EQ(manager.n_dns_queries, 1u);

        /* Control: with the floor lifted, the same rung sends and supersedes the pending query.
         * End the new query if it has not completed already. */
        sq.rr_ttl_state = DNS_RECORD_TTL_STATE_80_PERCENT;
        sq.last_wire_query_usec = usec_sub_unsigned(now(CLOCK_BOOTTIME), USEC_PER_SEC);
        mdns_querier_run_maintenance(&sq);

        ASSERT_EQ(sq.rr_ttl_state, DNS_RECORD_TTL_STATE_85_PERCENT);
        if (sq.in_flight_query)
                dns_query_complete(sq.in_flight_query, DNS_TRANSACTION_ABORTED);
        ASSERT_NULL(sq.in_flight_query);
        ASSERT_EQ(manager.n_dns_queries, 0u);
        ASSERT_EQ(sq.n_ref, 1u);
}

/* A rung whose query the one-second floor holds back still arms the next rung: the ladder must keep
 * running, or an instance that vanished without a goodbye would stay listed. */
TEST(mdns_querier_ladder_carries_on_past_a_rung_the_floor_skips) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;
        usec_t until, deadline;

        ASSERT_OK(sd_event_new(&event));

        Manager manager = {
                .event = event,
        };
        DnsServiceQuerier sq = {
                .n_ref = 1,
                .manager = &manager,
                .ifindex = 2,
        };

        ASSERT_NOT_NULL(rr = new_test_service_rr(120));
        until = usec_add(now(CLOCK_BOOTTIME), 60 * USEC_PER_SEC);
        ASSERT_OK(dns_add_new_service(&sq, rr, AF_INET, /* ifindex= */ 2, until));

        /* The 80% rung armed for it fires within a second of the last query. */
        sq.maintenance_until = until;
        sq.rr_ttl_state = DNS_RECORD_TTL_STATE_80_PERCENT;
        sq.last_wire_query_usec = now(CLOCK_BOOTTIME);
        mdns_querier_run_maintenance(&sq);

        /* Nothing is sent, and the 85% rung is armed: 15% of 120 s before the expiry, plus up to 2% of
         * jitter. */
        ASSERT_NULL(sq.in_flight_query);
        ASSERT_EQ(sq.rr_ttl_state, DNS_RECORD_TTL_STATE_85_PERCENT);
        ASSERT_OK_POSITIVE(sd_event_source_get_enabled(sq.maintenance_event, /* ret= */ NULL));
        ASSERT_OK(sd_event_source_get_time(sq.maintenance_event, &deadline));
        ASSERT_GE(deadline, usec_sub_unsigned(until, 18 * USEC_PER_SEC));
        ASSERT_LE(deadline, usec_sub_unsigned(until, 18 * USEC_PER_SEC - 2 * 120 * USEC_PER_SEC / 100));

        querier_done(&sq);
}

/* The terminal rung reconciles with the cache and starts the ladder over. With nothing to
 * reconcile it must still reset the rung, without sending a query: a send would supersede the
 * pending one. */
TEST(mdns_querier_maintenance_terminal_rung_resets_ladder) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(dns_question_unrefp) DnsQuestion *question = NULL;
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        DnsQuery *pending = NULL;
        Manager manager = {};

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        ASSERT_NOT_NULL(key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_PTR, "_http._tcp.local"));
        ASSERT_NOT_NULL(question = dns_question_new(1));
        ASSERT_OK(dns_question_add(question, key, /* flags= */ 0));
        ASSERT_OK(dns_query_new(&manager, &pending, question, question, /* question_bypass= */ NULL,
                                /* ifindex= */ 0, SD_RESOLVED_MDNS));

        DnsServiceQuerier sq = {
                .n_ref = 1,
                .manager = &manager,
                .question_idna = question,
                .question_utf8 = question,
                .rr_ttl_state = DNS_RECORD_TTL_STATE_100_PERCENT,
                .in_flight_query = pending,
        };

        mdns_querier_run_maintenance(&sq);

        ASSERT_EQ(sq.rr_ttl_state, DNS_RECORD_TTL_STATE_80_PERCENT);
        ASSERT_PTR_EQ(sq.in_flight_query, pending);
        /* With nothing discovered, the ladder stays off. */
        ASSERT_NULL(sq.maintenance_event);
        ASSERT_EQ(sq.n_ref, 1u);

        sq.in_flight_query = dns_query_free(pending);
        ASSERT_EQ(manager.n_dns_queries, 0u);
}

/* The terminal rung with a discovered service and no scope left to answer for it: the service is
 * removed, and with nothing left the ladder stops, sending nothing. */
TEST(mdns_querier_maintenance_terminal_rung_reconciles_services) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(dns_question_unrefp) DnsQuestion *question = NULL;
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;
        DnsQuery *pending = NULL;
        usec_t t = now(CLOCK_BOOTTIME);

        ASSERT_OK(sd_event_new(&event));

        Manager manager = {
                .event = event,
        };

        ASSERT_NOT_NULL(key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_PTR, "_http._tcp.local"));
        ASSERT_NOT_NULL(question = dns_question_new(1));
        ASSERT_OK(dns_question_add(question, key, /* flags= */ 0));
        ASSERT_OK(dns_query_new(&manager, &pending, question, question, /* question_bypass= */ NULL,
                                /* ifindex= */ 0, SD_RESOLVED_MDNS));

        DnsServiceQuerier sq = {
                .n_ref = 1,
                .manager = &manager,
                .question_idna = question,
                .question_utf8 = question,
                .ifindex = 2,
                .in_flight_query = pending,
        };

        ASSERT_NOT_NULL(rr = new_test_service_rr(120));
        ASSERT_OK(dns_add_new_service(&sq, rr, AF_INET, /* ifindex= */ 2, usec_add(t, 60 * USEC_PER_SEC)));
        sq.rr_ttl_state = DNS_RECORD_TTL_STATE_100_PERCENT;
        ASSERT_NOT_NULL(sq.dns_services);

        mdns_querier_run_maintenance(&sq);

        /* Reconciled away, and with nothing left the ladder winds down instead of re-arming. */
        ASSERT_NULL(sq.dns_services);
        ASSERT_EQ(sq.rr_ttl_state, DNS_RECORD_TTL_STATE_80_PERCENT);
        ASSERT_PTR_EQ(sq.in_flight_query, pending);
        ASSERT_NULL(sq.maintenance_event);
        ASSERT_EQ(sq.n_ref, 1u);

        sq.in_flight_query = dns_query_free(pending);
        ASSERT_EQ(manager.n_dns_queries, 0u);
}

/* The ladder starts over when the soonest expiry changes, as when the soonest instance goes. An
 * instance that expires later changes nothing. */
TEST(mdns_querier_ladder_starts_over_for_a_new_soonest_expiry) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *first = NULL, *both = NULL, *second = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *a = NULL, *b = NULL;
        usec_t t = now(CLOCK_BOOTTIME);

        ASSERT_OK(sd_event_new(&event));

        Manager manager = {
                .event = event,
        };
        DnsServiceQuerier sq = {
                .n_ref = 1,
                .manager = &manager,
                .ifindex = 2,
        };

        ASSERT_NOT_NULL(a = new_service_rr("A._http._tcp.local", 120));
        ASSERT_NOT_NULL(b = new_service_rr("B._http._tcp.local", 120));
        ASSERT_OK(dns_answer_add_extend_full(&first, a, /* ifindex= */ 2, DNS_ANSWER_CACHEABLE,
                                             /* rrsig= */ NULL, usec_add(t, 60 * USEC_PER_SEC)));
        ASSERT_OK(dns_answer_add_extend_full(&both, a, /* ifindex= */ 2, DNS_ANSWER_CACHEABLE,
                                             /* rrsig= */ NULL, usec_add(t, 60 * USEC_PER_SEC)));
        ASSERT_OK(dns_answer_add_extend_full(&both, b, /* ifindex= */ 2, DNS_ANSWER_CACHEABLE,
                                             /* rrsig= */ NULL, usec_add(t, 90 * USEC_PER_SEC)));
        ASSERT_OK(dns_answer_add_extend_full(&second, b, /* ifindex= */ 2, DNS_ANSWER_CACHEABLE,
                                             /* rrsig= */ NULL, usec_add(t, 90 * USEC_PER_SEC)));

        /* A is the soonest, so the ladder runs against it. Say it got to its last query rung. */
        ASSERT_OK(mdns_manage_services_answer(&sq, first, AF_INET));
        ASSERT_EQ(sq.maintenance_until, usec_add(t, 60 * USEC_PER_SEC));
        sq.rr_ttl_state = DNS_RECORD_TTL_STATE_95_PERCENT;

        /* B expires later: the ladder carries on for A. */
        ASSERT_OK(mdns_manage_services_answer(&sq, both, AF_INET));
        ASSERT_EQ(sq.rr_ttl_state, DNS_RECORD_TTL_STATE_95_PERCENT);

        /* A goes, and B is the soonest now: the ladder starts over for it. */
        ASSERT_OK(mdns_manage_services_answer(&sq, second, AF_INET));
        ASSERT_EQ(sq.maintenance_until, usec_add(t, 90 * USEC_PER_SEC));
        ASSERT_EQ(sq.rr_ttl_state, DNS_RECORD_TTL_STATE_80_PERCENT);

        /* B goes too: with nothing left to re-confirm, the ladder stops. */
        ASSERT_OK(mdns_manage_services_answer(&sq, /* answer= */ NULL, AF_INET));
        ASSERT_NULL(sq.dns_services);
        ASSERT_NULL(sq.maintenance_event);
}

/* The ladder also starts over when an answer refreshes the soonest instance's expiry, as every
 * answered maintenance query does. The list stays as it is, and the ladder is re-armed against it. */
TEST(mdns_querier_ladder_starts_over_on_refresh) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;
        usec_t t = now(CLOCK_BOOTTIME);

        ASSERT_OK(sd_event_new(&event));

        Manager manager = {
                .event = event,
        };
        DnsServiceQuerier sq = {
                .n_ref = 1,
                .manager = &manager,
                .ifindex = 2,
        };

        ASSERT_NOT_NULL(rr = new_test_service_rr(120));

        /* The first answer arms the ladder against its expiry. */
        ASSERT_OK(dns_answer_add_extend_full(
                          &answer, rr, /* ifindex= */ 2, DNS_ANSWER_CACHEABLE, /* rrsig= */ NULL,
                          usec_add(t, 60 * USEC_PER_SEC)));
        ASSERT_OK(mdns_manage_services_answer(&sq, answer, AF_INET));
        ASSERT_EQ(sq.maintenance_until, usec_add(t, 60 * USEC_PER_SEC));
        ASSERT_NOT_NULL(sq.maintenance_event);

        /* Further up the ladder, a refresh that moves the expiry starts it over. */
        sq.rr_ttl_state = DNS_RECORD_TTL_STATE_95_PERCENT;
        answer = dns_answer_unref(answer);
        ASSERT_OK(dns_answer_add_extend_full(
                          &answer, rr, /* ifindex= */ 2, DNS_ANSWER_CACHEABLE, /* rrsig= */ NULL,
                          usec_add(t, 120 * USEC_PER_SEC)));
        ASSERT_OK(mdns_manage_services_answer(&sq, answer, AF_INET));

        ASSERT_EQ(sq.rr_ttl_state, DNS_RECORD_TTL_STATE_80_PERCENT);
        ASSERT_EQ(sq.maintenance_until, usec_add(t, 120 * USEC_PER_SEC));
        ASSERT_NOT_NULL(sq.dns_services);
        ASSERT_NULL(sq.dns_services->dns_services_next);
        ASSERT_EQ(sq.dns_services->until, usec_add(t, 120 * USEC_PER_SEC));
        ASSERT_NOT_NULL(sq.maintenance_event);

        sq.maintenance_event = sd_event_source_disable_unref(sq.maintenance_event);
        dns_remove_service(&sq, sq.dns_services);
}

/* A revisit that changes nothing must not cost the ladder a rung, even one that lands between the
 * rung's nominal time and its jittered timer, where arming it again would skip it. */
TEST(mdns_querier_ladder_keeps_its_rung_on_an_unchanged_revisit) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;
        usec_t until = 0, nominal = 0, armed = 0, deadline;

        ASSERT_OK(sd_event_new(&event));

        Manager manager = {
                .event = event,
        };
        DnsServiceQuerier sq = {
                .n_ref = 1,
                .manager = &manager,
                .ifindex = 2,
        };

        ASSERT_NOT_NULL(rr = new_test_service_rr(120));

        for (unsigned i = 0;; i++) {
                _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;

                /* Discover the instance with its 80% rung a second away: 24 s, a fifth of 120 s, before
                 * its expiry. The ladder arms that rung, plus up to 2.4 s of jitter. */
                until = usec_add(now(CLOCK_BOOTTIME), 25 * USEC_PER_SEC);
                nominal = usec_sub_unsigned(until, 24 * USEC_PER_SEC);
                ASSERT_OK(dns_answer_add_extend_full(&answer, rr, /* ifindex= */ 2, DNS_ANSWER_CACHEABLE,
                                                     /* rrsig= */ NULL, until));
                ASSERT_OK(mdns_manage_services_answer(&sq, answer, AF_INET));
                ASSERT_EQ(sq.rr_ttl_state, DNS_RECORD_TTL_STATE_80_PERCENT);
                ASSERT_OK(sd_event_source_get_time(sq.maintenance_event, &armed));

                /* Need room between the nominal time and the armed one, a second at least, so that a
                 * slow run cannot oversleep the armed time below. */
                if (armed >= usec_add(nominal, USEC_PER_SEC))
                        break;

                while (sq.dns_services)
                        dns_remove_service(&sq, sq.dns_services);
                sq.maintenance_event = sd_event_source_disable_unref(sq.maintenance_event);
                ASSERT_LT(i, 50u);
        }

        /* Past the nominal time, before the armed one, the same answer again. */
        ASSERT_OK(usleep_safe(usec_sub_unsigned(nominal, now(CLOCK_BOOTTIME)) + 100 * USEC_PER_MSEC));
        ASSERT_LT(now(CLOCK_BOOTTIME), armed);
        {
                _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;

                ASSERT_OK(dns_answer_add_extend_full(&answer, rr, /* ifindex= */ 2, DNS_ANSWER_CACHEABLE,
                                                     /* rrsig= */ NULL, until));
                ASSERT_OK(mdns_manage_services_answer(&sq, answer, AF_INET));
        }

        /* The 80% rung is still the one armed, for the same time. */
        ASSERT_EQ(sq.rr_ttl_state, DNS_RECORD_TTL_STATE_80_PERCENT);
        ASSERT_OK(sd_event_source_get_time(sq.maintenance_event, &deadline));
        ASSERT_EQ(deadline, armed);

        sq.maintenance_event = sd_event_source_disable_unref(sq.maintenance_event);
        while (sq.dns_services)
                dns_remove_service(&sq, sq.dns_services);
}

/* A cached goodbye (TTL 1, RFC 6762 section 10.1) gets no re-confirmation query: the ladder goes straight
 * to the terminal rung, armed at the record's expiry. */
TEST(mdns_querier_ladder_does_not_query_for_goodbye) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL, *goodbye = NULL,
                *short_lived = NULL;
        usec_t t = now(CLOCK_BOOTTIME);
        usec_t until = usec_add(t, 10 * USEC_PER_SEC);
        usec_t deadline;

        ASSERT_OK(sd_event_new(&event));

        Manager manager = {
                .event = event,
        };
        DnsServiceQuerier sq = {
                .n_ref = 1,
                .manager = &manager,
                .ifindex = 2,
        };

        ASSERT_NOT_NULL(rr = new_test_service_rr(120));
        ASSERT_OK(dns_add_new_service(&sq, rr, AF_INET, /* ifindex= */ 2, usec_add(t, 60 * USEC_PER_SEC)));

        /* What the cache holds after the goodbye: the same record with TTL 1. The ladder reads only the TTL
         * and the expiry, which lies further out than a goodbye's second, so that a slow runner does not
         * pass it before the ladder is armed. */
        ASSERT_NOT_NULL(goodbye = new_test_service_rr(1));
        ASSERT_OK(dns_answer_add_extend_full(
                          &answer, goodbye, /* ifindex= */ 2, DNS_ANSWER_CACHEABLE, /* rrsig= */ NULL,
                          until));
        ASSERT_OK(mdns_manage_services_answer(&sq, answer, AF_INET));

        /* The service takes the goodbye's TTL, which the ladder reads. */
        ASSERT_EQ(sq.dns_services->rr->ttl, 1u);
        ASSERT_EQ(sq.rr_ttl_state, DNS_RECORD_TTL_STATE_100_PERCENT);
        ASSERT_NOT_NULL(sq.maintenance_event);
        ASSERT_OK(sd_event_source_get_time(sq.maintenance_event, &deadline));
        ASSERT_EQ(deadline, until);

        /* Control: a record with a TTL of 2 is no goodbye, and is re-confirmed at 80% of it. */
        sq.maintenance_event = sd_event_source_disable_unref(sq.maintenance_event);
        dns_remove_service(&sq, sq.dns_services);
        ASSERT_NOT_NULL(short_lived = new_test_service_rr(2));
        until = usec_add(now(CLOCK_BOOTTIME), 2 * USEC_PER_SEC);
        answer = dns_answer_unref(answer);
        ASSERT_OK(dns_answer_add_extend_full(
                          &answer, short_lived, /* ifindex= */ 2, DNS_ANSWER_CACHEABLE, /* rrsig= */ NULL,
                          until));
        ASSERT_OK(mdns_manage_services_answer(&sq, answer, AF_INET));
        ASSERT_EQ(sq.rr_ttl_state, DNS_RECORD_TTL_STATE_80_PERCENT);

        sq.maintenance_event = sd_event_source_disable_unref(sq.maintenance_event);
        dns_remove_service(&sq, sq.dns_services);
}

/* A goodbye (TTL 0 on the wire, RFC 6762 section 10.1) is reported as a removal once the cache drops the
 * record a second later, with nothing else asking. */
TEST(mdns_querier_reports_a_goodbye_a_second_later) {
        _cleanup_(link_env_teardown) LinkEnv env = {};
        _cleanup_(dns_question_unrefp) DnsQuestion *question = NULL;
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL, *goodbye = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL, *bye = NULL;
        usec_t t, deadline;

        link_env_setup(&env);
        ASSERT_NOT_NULL(key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_PTR, "_http._tcp.local"));
        ASSERT_NOT_NULL(question = dns_question_new(1));
        ASSERT_OK(dns_question_add(question, key, /* flags= */ 0));
        ASSERT_NOT_NULL(rr = new_test_service_rr(120));
        ASSERT_NOT_NULL(goodbye = new_test_service_rr(/* ttl= */ 0));

        DnsServiceQuerier sq = {
                .n_ref = 1,
                .manager = &env.manager,
                .key = key,
                .question_idna = question,
                .question_utf8 = question,
                .flags = SD_RESOLVED_MDNS,
        };
        ASSERT_OK(hashmap_ensure_put(&env.manager.dns_service_queriers, /* hash_ops= */ NULL, &sq, &sq));

        p = make_mdns_reply(rr);
        ASSERT_OK(mdns_scope_process_packet(&env.v4, p));
        ASSERT_NOT_NULL(sq.dns_services);

        t = now(CLOCK_BOOTTIME);
        bye = make_mdns_reply(goodbye);
        ASSERT_OK(mdns_scope_process_packet(&env.v4, bye));
        ASSERT_NOT_NULL(sq.dns_services);

        deadline = usec_add(t, 3 * USEC_PER_SEC);
        while (sq.dns_services) {
                ASSERT_LT(now(CLOCK_BOOTTIME), deadline);
                ASSERT_OK(sd_event_run(env.manager.event, 100 * USEC_PER_MSEC));
        }
        ASSERT_GE(now(CLOCK_BOOTTIME), usec_add(t, USEC_PER_SEC));

        querier_done(&sq);
        ASSERT_EQ(sq.n_ref, 1u);
}

/* With 5% of the span under a second, the ladder goes from the 80% query straight to the terminal
 * check: a TTL of 2 must step 80% -> terminal, not 80% -> 85%. */
TEST(mdns_querier_maintenance_collapses_short_ttl_ladder) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(dns_question_unrefp) DnsQuestion *question = NULL;
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;
        usec_t t = now(CLOCK_BOOTTIME);
        usec_t until = usec_add(t, 2 * USEC_PER_SEC);
        usec_t deadline;

        ASSERT_OK(sd_event_new(&event));
        ASSERT_NOT_NULL(key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_PTR, "_http._tcp.local"));
        ASSERT_NOT_NULL(question = dns_question_new(1));
        ASSERT_OK(dns_question_add(question, key, /* flags= */ 0));

        Manager manager = {
                .event = event,
        };
        DnsServiceQuerier sq = {
                .n_ref = 1,
                .manager = &manager,
                .question_idna = question,
                .question_utf8 = question,
                .ifindex = 2,
        };

        ASSERT_NOT_NULL(rr = new_test_service_rr(2));
        ASSERT_OK(dns_add_new_service(&sq, rr, AF_INET, /* ifindex= */ 2, until));

        /* The 80% rung of the ladder armed for it fires. */
        sq.maintenance_until = until;
        mdns_querier_run_maintenance(&sq);

        ASSERT_EQ(sq.rr_ttl_state, DNS_RECORD_TTL_STATE_100_PERCENT);

        /* The terminal rung is the expiry check itself: armed at the record's expiry, no jitter. */
        ASSERT_NOT_NULL(sq.maintenance_event);
        ASSERT_OK(sd_event_source_get_time(sq.maintenance_event, &deadline));
        ASSERT_EQ(deadline, until);

        sq.maintenance_event = sd_event_source_disable_unref(sq.maintenance_event);
        dns_remove_service(&sq, sq.dns_services);
}

/* The span is capped at CACHE_TTL_MAX_USEC like the cache's lifetime: a record announced with a
 * multi-hour TTL that expires soon must keep its intermediate rungs, the 85% one 15% of the capped two
 * hours before its expiry, plus up to 2% of jitter. */
TEST(mdns_querier_maintenance_span_is_capped_not_wire_ttl) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(dns_question_unrefp) DnsQuestion *question = NULL;
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;
        usec_t t = now(CLOCK_BOOTTIME);
        usec_t until = usec_add(t, 30 * USEC_PER_MINUTE);
        usec_t deadline;

        ASSERT_OK(sd_event_new(&event));
        ASSERT_NOT_NULL(key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_PTR, "_http._tcp.local"));
        ASSERT_NOT_NULL(question = dns_question_new(1));
        ASSERT_OK(dns_question_add(question, key, /* flags= */ 0));

        Manager manager = {
                .event = event,
        };
        DnsServiceQuerier sq = {
                .n_ref = 1,
                .manager = &manager,
                .question_idna = question,
                .question_utf8 = question,
                .ifindex = 2,
        };

        /* 100000s of wire TTL against a 2h cap; the entry expires half an hour out. */
        ASSERT_NOT_NULL(rr = new_test_service_rr(100000));
        ASSERT_OK(dns_add_new_service(&sq, rr, AF_INET, /* ifindex= */ 2, until));

        /* The 80% rung of the ladder armed for it fires. */
        sq.maintenance_until = until;
        mdns_querier_run_maintenance(&sq);

        /* The 85% rung, counted back from the expiry with the capped span. Uncapped, every rung but
         * the terminal one would lie in the past, and the deadline would be the expiry itself. */
        ASSERT_EQ(sq.rr_ttl_state, DNS_RECORD_TTL_STATE_85_PERCENT);
        ASSERT_NOT_NULL(sq.maintenance_event);
        ASSERT_OK(sd_event_source_get_time(sq.maintenance_event, &deadline));
        ASSERT_GE(deadline, usec_sub_unsigned(until, 15 * CACHE_TTL_MAX_USEC / 100));
        ASSERT_LE(deadline, usec_sub_unsigned(until, (15 - 2) * CACHE_TTL_MAX_USEC / 100));

        sq.maintenance_event = sd_event_source_disable_unref(sq.maintenance_event);
        dns_remove_service(&sq, sq.dns_services);
}

/* The querier's queries as they go out: on both scopes of its link, skipping our own zone, past the
 * cache unless it may answer, and stamping the one-second floor with the loop's time. A series' first
 * query, which the cache may answer, stamps it all the same when the cache answers on one scope and
 * the other scope still asks, but not when the caches answer everywhere. A joiner's query goes past
 * the cache. */
TEST(mdns_querier_queries_go_out) {
        _cleanup_(link_env_teardown) LinkEnv env = {};
        _cleanup_(dns_question_unrefp) DnsQuestion *question = NULL;
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        usec_t loop;

        link_env_setup(&env);
        ASSERT_NOT_NULL(key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_PTR, "_http._tcp.local"));
        ASSERT_NOT_NULL(question = dns_question_new(1));
        ASSERT_OK(dns_question_add(question, key, /* flags= */ 0));
        ASSERT_NOT_NULL(rr = new_test_service_rr(120));

        /* Past the series' first query, which a joiner leaves to the schedule. */
        DnsServiceQuerier sq = {
                .n_ref = 1,
                .manager = &env.manager,
                .key = key,
                .question_idna = question,
                .question_utf8 = question,
                .flags = SD_RESOLVED_MDNS,
                .delay = USEC_PER_SEC,
        };
        ASSERT_OK(hashmap_ensure_put(&env.manager.dns_service_queriers, /* hash_ops= */ NULL, &sq, &sq));

        loop = loop_time_after_one_run(env.manager.event);
        ASSERT_OK(usleep_safe(10 * USEC_PER_MSEC));

        /* A ladder query: on both scopes, past the cache. */
        mdns_querier_run_maintenance(&sq);
        ASSERT_NOT_NULL(sq.in_flight_query);
        ASSERT_EQ(sq.in_flight_query->state, DNS_TRANSACTION_PENDING);
        ASSERT_EQ(sq.in_flight_query->ifindex, 0);
        ASSERT_EQ(sq.in_flight_query->flags & SD_RESOLVED_MDNS, SD_RESOLVED_MDNS);
        ASSERT_TRUE(FLAGS_SET(sq.in_flight_query->flags,
                              SD_RESOLVED_QUERY_CONTINUOUS | SD_RESOLVED_NO_ZONE | SD_RESOLVED_NO_CACHE));
        ASSERT_EQ(pending_unsent(&env.v4), 1u);
        ASSERT_EQ(pending_unsent(&env.v6), 1u);
        ASSERT_EQ(sq.last_wire_query_usec, loop);

        /* Once its packets are out, the next ladder query supersedes it and asks anew, rather than join
         * its transactions, which would send nothing. */
        FOREACH_ELEMENT(s, ((DnsScope*[]) { &env.v4, &env.v6 }))
                LIST_FOREACH(transactions_by_scope, t, (*s)->transactions)
                        t->n_attempts = 1;
        sq.last_wire_query_usec = usec_sub_unsigned(now(CLOCK_BOOTTIME), USEC_PER_SEC);
        mdns_querier_run_maintenance(&sq);
        ASSERT_NOT_NULL(sq.in_flight_query);
        ASSERT_EQ(pending_unsent(&env.v4), 1u);
        ASSERT_EQ(pending_unsent(&env.v6), 1u);
        sq.in_flight_query = dns_query_free(sq.in_flight_query);

        /* The instance, cached over IPv4 only. A series' first query, which may use the cache, is
         * answered there at once, and the IPv6 scope still asks, which stamps the floor. */
        p = make_mdns_reply(rr);
        ASSERT_OK(mdns_scope_process_packet(&env.v4, p));
        ASSERT_NOT_NULL(sq.dns_services);
        sq.last_wire_query_usec = 0;
        dns_browse_services_restart(&env.manager, /* ifindex= */ 0);
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, 200 * USEC_PER_MSEC));
        ASSERT_OK(sd_event_now(env.manager.event, CLOCK_BOOTTIME, &loop));
        ASSERT_NULL(sq.in_flight_query);
        ASSERT_EQ(sq.last_wire_query_usec, loop);
        ASSERT_EQ(pending_unsent(&env.v4), 0u);
        ASSERT_EQ(pending_unsent(&env.v6), 1u);

        /* Its answer over IPv6 completes that transaction. Cached on both scopes, the next series'
         * first query is answered everywhere at once: nothing goes out, and nothing is stamped. */
        LIST_FOREACH(transactions_by_scope, t, env.v6.transactions)
                t->n_attempts = 1;
        p = dns_packet_unref(p);
        p = make_mdns_reply(rr);
        p->family = AF_INET6;
        p->destination.in6 = MDNS_MULTICAST_IPV6_ADDRESS;
        ASSERT_OK(mdns_scope_process_packet(&env.v6, p));
        ASSERT_NULL(env.v6.transactions);
        sq.last_wire_query_usec = 0;
        dns_browse_services_restart(&env.manager, /* ifindex= */ 0);
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, 200 * USEC_PER_MSEC));
        ASSERT_NULL(sq.in_flight_query);
        ASSERT_EQ(sq.last_wire_query_usec, 0u);
        ASSERT_EQ(pending_unsent(&env.v4), 0u);
        ASSERT_EQ(pending_unsent(&env.v6), 0u);

        /* A joiner's query asks on both scopes all the same: the snapshot served it what the caches
         * hold, and a query they answer on one scope only would close the floor for both. */
        loop = loop_time_after_one_run(env.manager.event);
        mdns_querier_ask_for_joiner(&sq);
        ASSERT_NOT_NULL(sq.in_flight_query);
        ASSERT_TRUE(FLAGS_SET(sq.in_flight_query->flags, SD_RESOLVED_NO_CACHE));
        ASSERT_EQ(pending_unsent(&env.v4), 1u);
        ASSERT_EQ(pending_unsent(&env.v6), 1u);
        ASSERT_EQ(sq.last_wire_query_usec, loop);
        sq.in_flight_query = dns_query_free(sq.in_flight_query);

        querier_done(&sq);
        ASSERT_EQ(sq.n_ref, 1u);
}

/* The schedule and a joining subscriber keep the one-second floor too, and a joiner is served by a
 * query in flight. Past the floor, the joiner's query goes out. */
TEST(mdns_querier_schedule_and_joiner_keep_the_floor) {
        _cleanup_(link_env_teardown) LinkEnv env = {};
        _cleanup_(dns_question_unrefp) DnsQuestion *question = NULL;
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        DnsQuery *pending;

        link_env_setup(&env);
        ASSERT_NOT_NULL(key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_PTR, "_http._tcp.local"));
        ASSERT_NOT_NULL(question = dns_question_new(1));
        ASSERT_OK(dns_question_add(question, key, /* flags= */ 0));
        ASSERT_OK(dns_query_new(&env.manager, &pending, question, question, /* question_bypass= */ NULL,
                                /* ifindex= */ 0, SD_RESOLVED_MDNS));

        DnsServiceQuerier sq = {
                .n_ref = 1,
                .manager = &env.manager,
                .key = key,
                .question_idna = question,
                .question_utf8 = question,
                .flags = SD_RESOLVED_MDNS,
                .in_flight_query = pending,
                .last_wire_query_usec = now(CLOCK_BOOTTIME),
        };
        ASSERT_OK(hashmap_ensure_put(&env.manager.dns_service_queriers, /* hash_ops= */ NULL, &sq, &sq));

        /* The schedule's first query comes due within the floor: skipped, the backoff advanced. */
        dns_browse_services_restart(&env.manager, /* ifindex= */ 0);
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, 3 * USEC_PER_SEC));
        ASSERT_EQ(sq.delay, USEC_PER_SEC);
        ASSERT_PTR_EQ(sq.in_flight_query, pending);
        sq.schedule_event = sd_event_source_disable_unref(sq.schedule_event);

        /* A joiner is served by the query in flight, also past the floor. */
        sq.last_wire_query_usec = usec_sub_unsigned(now(CLOCK_BOOTTIME), USEC_PER_SEC);
        mdns_querier_ask_for_joiner(&sq);
        ASSERT_PTR_EQ(sq.in_flight_query, pending);
        ASSERT_EQ(pending_unsent(&env.v4), 0u);

        /* With none in flight, the floor still holds its query back. */
        sq.in_flight_query = dns_query_free(sq.in_flight_query);
        sq.last_wire_query_usec = now(CLOCK_BOOTTIME);
        mdns_querier_ask_for_joiner(&sq);
        ASSERT_NULL(sq.in_flight_query);
        ASSERT_EQ(pending_unsent(&env.v4), 0u);

        /* Past the floor, it goes out. */
        sq.last_wire_query_usec = usec_sub_unsigned(now(CLOCK_BOOTTIME), USEC_PER_SEC);
        mdns_querier_ask_for_joiner(&sq);
        ASSERT_NOT_NULL(sq.in_flight_query);
        ASSERT_EQ(pending_unsent(&env.v4), 1u);
        ASSERT_EQ(pending_unsent(&env.v6), 1u);

        sq.in_flight_query = dns_query_free(sq.in_flight_query);
        ASSERT_EQ(sq.n_ref, 1u);
}

/* A subscription's first query may come from the cache. Retiring the querier with its query in
 * flight frees the query, which would otherwise keep the querier until the query timed out. */
TEST(mdns_querier_retired_with_its_query_in_flight) {
        _cleanup_(link_env_teardown) LinkEnv env = {};
        _cleanup_(sd_varlink_unrefp) sd_varlink *a = NULL;
        DnsServiceQuerier *sq;

        link_env_setup(&env);
        a = new_quiet_link();

        ASSERT_OK(dns_subscribe_browse_service(&env.manager, a, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_NOT_NULL(sq = hashmap_first(env.manager.dns_service_queriers));
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, 3 * USEC_PER_SEC));
        ASSERT_NOT_NULL(sq->in_flight_query);
        ASSERT_FALSE(FLAGS_SET(sq->in_flight_query->flags, SD_RESOLVED_NO_CACHE));
        ASSERT_EQ(env.manager.n_dns_queries, 1u);

        /* Long enough after the last query that the querier is not kept. */
        sq->last_wire_query_usec = 0;
        dns_unsubscribe_browse_service(&env.manager, a);
        ASSERT_TRUE(hashmap_isempty(env.manager.dns_service_queriers));
        ASSERT_EQ(env.manager.n_dns_queries, 0u);
        ASSERT_EQ(pending_unsent(&env.v4), 0u);
}

/* The first query is answered from the cache, and the only subscriber cannot take the update and goes,
 * retiring the querier from inside the query's completion: the completion handler, not the retirement,
 * frees the query. */
TEST(mdns_querier_retired_inside_its_query_completion) {
        _cleanup_(link_env_teardown) LinkEnv env = {};
        _cleanup_(sd_varlink_unrefp) sd_varlink *a = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;

        link_env_setup(&env);
        a = new_quiet_link();
        ASSERT_NOT_NULL(rr = new_test_service_rr(120));

        p = make_mdns_reply(rr);
        ASSERT_OK(mdns_scope_process_packet(&env.v4, p));

        ASSERT_OK(dns_subscribe_browse_service(&env.manager, a, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, 3 * USEC_PER_SEC));

        ASSERT_TRUE(hashmap_isempty(env.manager.dns_service_browsers));
        ASSERT_TRUE(hashmap_isempty(env.manager.dns_service_queriers));
        ASSERT_EQ(env.manager.n_dns_queries, 0u);
}

/* The first query is answered from both caches, and the only subscriber cannot take the update: the
 * first family's revisit retires the querier. The second family's revisit then leaves it alone, and its
 * ladder unarmed. */
TEST(mdns_querier_retired_by_a_revisit_stays_stopped) {
        _cleanup_(link_env_teardown) LinkEnv env = {};
        _cleanup_(sd_varlink_unrefp) sd_varlink *a = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *x = NULL, *y = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p4 = NULL, *p6 = NULL;
        DnsServiceQuerier *sq;

        link_env_setup(&env);
        a = new_quiet_link();
        ASSERT_NOT_NULL(x = new_service_rr("X._http._tcp.local", 120));
        ASSERT_NOT_NULL(y = new_service_rr("Y._http._tcp.local", 120));

        p4 = make_mdns_reply(x);
        ASSERT_OK(mdns_scope_process_packet(&env.v4, p4));
        p6 = make_mdns_reply(y);
        p6->family = AF_INET6;
        p6->destination.in6 = MDNS_MULTICAST_IPV6_ADDRESS;
        ASSERT_OK(mdns_scope_process_packet(&env.v6, p6));

        ASSERT_OK(dns_subscribe_browse_service(&env.manager, a, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_NOT_NULL(sq = hashmap_first(env.manager.dns_service_queriers));
        dns_service_querier_ref(sq);

        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, 3 * USEC_PER_SEC));
        ASSERT_TRUE(hashmap_isempty(env.manager.dns_service_browsers));
        ASSERT_TRUE(hashmap_isempty(env.manager.dns_service_queriers));
        ASSERT_TRUE(sq->retired);
        ASSERT_NULL(sq->schedule_event);
        ASSERT_NULL(sq->maintenance_event);
        ASSERT_EQ(env.manager.n_dns_queries, 0u);

        /* What the IPv4 revisit listed is all there is: the IPv6 one was skipped. */
        ASSERT_NOT_NULL(sq->dns_services);
        LIST_FOREACH(dns_services, s, sq->dns_services)
                ASSERT_EQ(s->family, AF_INET);

        ASSERT_EQ(sq->n_ref, 1u);
        dns_service_querier_unref(sq);
}

/* Clients asking the same question share a querier unless the link or a flag that changes what an
 * mDNS browse sees sets them apart. */
TEST(browse_queriers_are_shared_by_question_link_and_mdns_relevant_flags) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(sd_varlink_unrefp) sd_varlink *a = NULL, *b = NULL, *c = NULL, *d = NULL, *e = NULL,
                *f = NULL;
        Manager manager = {};
        sd_varlink *vl;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;
        a = new_quiet_link();
        b = new_quiet_link();
        c = new_quiet_link();
        d = new_quiet_link();
        e = new_quiet_link();
        f = new_quiet_link();

        ASSERT_OK(dns_subscribe_browse_service(&manager, a, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_EQ(hashmap_size(manager.dns_service_queriers), 1u);

        /* Bits that change nothing for an mDNS browse: it joins. */
        ASSERT_OK(dns_subscribe_browse_service(&manager, b, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS | SD_RESOLVED_NO_ZONE |
                                               SD_RESOLVED_NO_STALE | SD_RESOLVED_NO_CACHE |
                                               SD_RESOLVED_DNS | SD_RESOLVED_LLMNR | SD_RESOLVED_NO_CNAME));
        ASSERT_EQ(hashmap_size(manager.dns_service_queriers), 1u);

        /* A cache-only browse, and one bound to a link, get their own. */
        ASSERT_OK(dns_subscribe_browse_service(&manager, c, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS | SD_RESOLVED_NO_NETWORK));
        ASSERT_EQ(hashmap_size(manager.dns_service_queriers), 2u);
        ASSERT_OK(dns_subscribe_browse_service(&manager, d, "local", "_http._tcp", /* ifindex= */ 2,
                                               SD_RESOLVED_MDNS));
        ASSERT_EQ(hashmap_size(manager.dns_service_queriers), 3u);

        /* So do a browse without synthesized records, and one for another type. */
        ASSERT_OK(dns_subscribe_browse_service(&manager, e, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS | SD_RESOLVED_NO_SYNTHESIZE));
        ASSERT_EQ(hashmap_size(manager.dns_service_queriers), 4u);
        ASSERT_OK(dns_subscribe_browse_service(&manager, f, "local", "_ipp._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_EQ(hashmap_size(manager.dns_service_queriers), 5u);

        FOREACH_ARGUMENT(vl, a, b, c, d, e, f)
                dns_unsubscribe_browse_service(&manager, vl);
        ASSERT_TRUE(hashmap_isempty(manager.dns_service_queriers));
        ASSERT_EQ(manager.n_dns_queries, 0u);
        hashmap_free(manager.dns_service_browsers);
        hashmap_free(manager.dns_service_queriers);
}

/* A joiner is sent what the querier knows, and one that cannot take it is refused. A subscriber that
 * cannot take an update is dropped, so that it resubscribes; the last one takes the querier along. */
TEST(browse_subscriber_that_cannot_take_an_update_is_dropped) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(sd_varlink_unrefp) sd_varlink *a = NULL, *b = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL, *other = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;
        DnsServiceQuerier *sq;
        Manager manager = {};
        usec_t until;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;
        a = new_quiet_link();
        b = new_quiet_link();
        ASSERT_NOT_NULL(rr = new_test_service_rr(120));
        ASSERT_NOT_NULL(other = new_service_rr("Other Service._http._tcp.local", 120));
        until = usec_add(now(CLOCK_BOOTTIME), 60 * USEC_PER_SEC);

        ASSERT_OK(dns_subscribe_browse_service(&manager, a, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_NOT_NULL(sq = hashmap_first(manager.dns_service_queriers));
        ASSERT_OK(dns_add_new_service(sq, rr, AF_INET, /* ifindex= */ 2, until));

        /* The snapshot cannot go over this connection: the joiner is refused, the querier stays. */
        ASSERT_FAIL(dns_subscribe_browse_service(&manager, b, "local", "_http._tcp", /* ifindex= */ 0,
                                                 SD_RESOLVED_MDNS));
        ASSERT_FALSE(hashmap_contains(manager.dns_service_browsers, b));
        ASSERT_TRUE(hashmap_contains(manager.dns_service_browsers, a));
        ASSERT_PTR_EQ(hashmap_first(manager.dns_service_queriers), sq);

        /* Neither can an update: the subscriber is dropped, and with it the querier. */
        ASSERT_OK(dns_answer_add_extend_full(&answer, rr, /* ifindex= */ 2, DNS_ANSWER_CACHEABLE,
                                             /* rrsig= */ NULL, until));
        ASSERT_OK(dns_answer_add_extend_full(&answer, other, /* ifindex= */ 2, DNS_ANSWER_CACHEABLE,
                                             /* rrsig= */ NULL, until));
        ASSERT_OK(mdns_manage_services_answer(sq, answer, AF_INET));
        ASSERT_TRUE(hashmap_isempty(manager.dns_service_browsers));
        ASSERT_TRUE(hashmap_isempty(manager.dns_service_queriers));

        ASSERT_EQ(manager.n_dns_queries, 0u);
        hashmap_free(manager.dns_service_browsers);
        hashmap_free(manager.dns_service_queriers);
}

/* A batch that cannot be reconciled is lost: every subscriber is failed, so that it resubscribes for a
 * fresh snapshot, and the last one takes the querier along. Here matching fails on names that cannot be
 * compared; in resolved only running out of memory gets there. */
TEST(browse_subscribers_are_failed_when_a_batch_is_lost) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(sd_varlink_unrefp) sd_varlink *a = NULL, *b = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *listed = NULL, *answered = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;
        DnsServiceQuerier *sq;
        Manager manager = {};
        usec_t until;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;
        a = new_quiet_link();
        b = new_quiet_link();
        until = usec_add(now(CLOCK_BOOTTIME), 60 * USEC_PER_SEC);

        ASSERT_OK(dns_subscribe_browse_service(&manager, a, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_OK(dns_subscribe_browse_service(&manager, b, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_NOT_NULL(sq = hashmap_first(manager.dns_service_queriers));

        ASSERT_NOT_NULL(listed = new_ptr_rr("..", "Foo._http._tcp.local"));
        ASSERT_NOT_NULL(answered = new_ptr_rr("..", "Foo._http._tcp.local"));
        ASSERT_OK(dns_add_new_service(sq, listed, AF_INET, /* ifindex= */ 2, until));
        ASSERT_OK(dns_answer_add_extend_full(&answer, answered, /* ifindex= */ 2, DNS_ANSWER_CACHEABLE,
                                             /* rrsig= */ NULL, until));

        ASSERT_ERROR(mdns_manage_services_answer(sq, answer, AF_INET), EINVAL);
        ASSERT_TRUE(hashmap_isempty(manager.dns_service_browsers));
        ASSERT_TRUE(hashmap_isempty(manager.dns_service_queriers));

        ASSERT_EQ(manager.n_dns_queries, 0u);
        hashmap_free(manager.dns_service_browsers);
        hashmap_free(manager.dns_service_queriers);
}

/* Removals are per family: an instance found over both families is listed once per family, and gone
 * from one of them it stays listed for the other. */
TEST(mdns_querier_lists_each_family_apart) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;

        ASSERT_OK(sd_event_new(&event));

        Manager manager = {
                .event = event,
        };
        DnsServiceQuerier sq = {
                .n_ref = 1,
                .manager = &manager,
                .ifindex = 2,
        };

        ASSERT_NOT_NULL(rr = new_test_service_rr(120));
        ASSERT_OK(dns_answer_add_extend_full(&answer, rr, /* ifindex= */ 2, DNS_ANSWER_CACHEABLE,
                                             /* rrsig= */ NULL,
                                             usec_add(now(CLOCK_BOOTTIME), 60 * USEC_PER_SEC)));

        ASSERT_OK(mdns_manage_services_answer(&sq, answer, AF_INET));
        ASSERT_OK(mdns_manage_services_answer(&sq, answer, AF_INET6));
        ASSERT_NOT_NULL(sq.dns_services);
        ASSERT_NOT_NULL(sq.dns_services->dns_services_next);
        ASSERT_NULL(sq.dns_services->dns_services_next->dns_services_next);

        ASSERT_OK(mdns_manage_services_answer(&sq, /* answer= */ NULL, AF_INET6));
        ASSERT_NOT_NULL(sq.dns_services);
        ASSERT_NULL(sq.dns_services->dns_services_next);
        ASSERT_EQ(sq.dns_services->family, AF_INET);

        querier_done(&sq);
}

/* A querier for all links reconciles once against the scopes of a family combined: an instance seen on
 * one link only stays listed while another link's scope answers without it. */
TEST(mdns_querier_combines_the_scopes_of_a_family) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(dns_question_unrefp) DnsQuestion *question = NULL;
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *a = NULL, *b = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *pa = NULL, *pb = NULL, *pa2 = NULL;
        Manager manager = {
                .enable_cache = DNS_CACHE_MODE_YES,
        };
        Link link2 = { .ifindex = 2, .manager = &manager }, link3 = { .ifindex = 3, .manager = &manager };

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;
        ASSERT_NOT_NULL(key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_PTR, "_http._tcp.local"));
        ASSERT_NOT_NULL(question = dns_question_new(1));
        ASSERT_OK(dns_question_add(question, key, /* flags= */ 0));
        ASSERT_NOT_NULL(a = new_service_rr("A._http._tcp.local", 120));
        ASSERT_NOT_NULL(b = new_service_rr("B._http._tcp.local", 120));

        DnsScope on_2 = {
                .manager = &manager,
                .link = &link2,
                .protocol = DNS_PROTOCOL_MDNS,
                .family = AF_INET,
                .cache.cache_max = DEFAULT_CACHE_MAX,
        };
        DnsScope on_3 = {
                .manager = &manager,
                .link = &link3,
                .protocol = DNS_PROTOCOL_MDNS,
                .family = AF_INET,
                .cache.cache_max = DEFAULT_CACHE_MAX,
        };
        LIST_PREPEND(scopes, manager.dns_scopes, &on_2);
        LIST_PREPEND(scopes, manager.dns_scopes, &on_3);

        DnsServiceQuerier sq = {
                .n_ref = 1,
                .manager = &manager,
                .key = key,
                .question_idna = question,
                .question_utf8 = question,
                .flags = SD_RESOLVED_MDNS,
        };
        ASSERT_OK(hashmap_ensure_put(&manager.dns_service_queriers, /* hash_ops= */ NULL, &sq, &sq));
        DnsServiceQuerier sq_2 = {
                .n_ref = 1,
                .manager = &manager,
                .key = key,
                .question_idna = question,
                .question_utf8 = question,
                .flags = SD_RESOLVED_MDNS,
                .ifindex = 2,
        };
        ASSERT_OK(hashmap_ensure_put(&manager.dns_service_queriers, /* hash_ops= */ NULL, &sq_2, &sq_2));

        pa = make_mdns_reply(a);
        ASSERT_OK(mdns_scope_process_packet(&on_2, pa));
        pb = make_mdns_reply(b);
        pb->ifindex = 3;
        ASSERT_OK(mdns_scope_process_packet(&on_3, pb));

        ASSERT_NOT_NULL(sq.dns_services);
        ASSERT_NOT_NULL(sq.dns_services->dns_services_next);
        ASSERT_NULL(sq.dns_services->dns_services_next->dns_services_next);

        /* One bound to link 2 lists what link 2 caches, and nothing of link 3's, also when it looks
         * again. */
        pa2 = make_mdns_reply(a);
        ASSERT_OK(mdns_scope_process_packet(&on_2, pa2));
        ASSERT_NOT_NULL(sq_2.dns_services);
        ASSERT_NULL(sq_2.dns_services->dns_services_next);
        ASSERT_EQ(sq_2.dns_services->ifindex, 2);

        querier_done(&sq);
        querier_done(&sq_2);
        FOREACH_ELEMENT(s, ((DnsScope*[]) { &on_2, &on_3 })) {
                dns_cache_flush(&(*s)->cache);
                LIST_REMOVE(scopes, manager.dns_scopes, *s);
        }
        hashmap_free(manager.dns_service_queriers);
}

/* The ladder's rung times: a span whose 5% is a second keeps its rungs, the 85% one 15% of the span
 * before the expiry, plus up to 2% of jitter; one under that goes from the 80% query straight to the
 * expiry check. A record already past its expiry is checked again a second later. */
TEST(mdns_querier_ladder_rung_times) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(dns_question_unrefp) DnsQuestion *question = NULL;
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *late = NULL;
        usec_t t, until, deadline;

        ASSERT_OK(sd_event_new(&event));
        ASSERT_NOT_NULL(key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_PTR, "_http._tcp.local"));
        ASSERT_NOT_NULL(question = dns_question_new(1));
        ASSERT_OK(dns_question_add(question, key, /* flags= */ 0));

        Manager manager = {
                .event = event,
        };
        DnsServiceQuerier sq = {
                .n_ref = 1,
                .manager = &manager,
                .question_idna = question,
                .question_utf8 = question,
                .ifindex = 2,
        };

        struct {
                uint32_t ttl;
                DnsRecordTTLState state;
                usec_t min_before, max_before; /* how long before the expiry the next rung is armed */
        } cases[] = {
                { 20, DNS_RECORD_TTL_STATE_85_PERCENT,
                  (15 - 2) * 20 * USEC_PER_SEC / 100, 15 * 20 * USEC_PER_SEC / 100 },
                { 19, DNS_RECORD_TTL_STATE_100_PERCENT, 0, 0 },
        };

        FOREACH_ELEMENT(c, cases) {
                _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;

                ASSERT_NOT_NULL(rr = new_test_service_rr(c->ttl));
                until = usec_add(now(CLOCK_BOOTTIME), c->ttl * USEC_PER_SEC);
                ASSERT_OK(dns_add_new_service(&sq, rr, AF_INET, /* ifindex= */ 2, until));

                /* The 80% rung fires. */
                sq.maintenance_until = until;
                sq.rr_ttl_state = DNS_RECORD_TTL_STATE_80_PERCENT;
                mdns_querier_run_maintenance(&sq);

                ASSERT_EQ(sq.rr_ttl_state, c->state);
                ASSERT_OK(sd_event_source_get_time(sq.maintenance_event, &deadline));
                ASSERT_GE(deadline, usec_sub_unsigned(until, c->max_before));
                ASSERT_LE(deadline, usec_sub_unsigned(until, c->min_before));

                sq.maintenance_event = sd_event_source_disable_unref(sq.maintenance_event);
                sq.maintenance_until = 0;
                dns_remove_service(&sq, sq.dns_services);
        }

        /* Past its expiry already. */
        ASSERT_NOT_NULL(late = new_test_service_rr(120));
        t = now(CLOCK_BOOTTIME);
        ASSERT_OK(dns_add_new_service(&sq, late, AF_INET, /* ifindex= */ 2,
                                      usec_sub_unsigned(t, USEC_PER_SEC)));
        ASSERT_OK(mdns_manage_services_answer(&sq, /* answer= */ NULL, AF_INET6));
        ASSERT_EQ(sq.rr_ttl_state, DNS_RECORD_TTL_STATE_100_PERCENT);
        ASSERT_OK(sd_event_source_get_time(sq.maintenance_event, &deadline));
        ASSERT_GE(deadline, usec_add(t, USEC_PER_SEC));
        ASSERT_LE(deadline, usec_add(now(CLOCK_BOOTTIME), USEC_PER_SEC));

        querier_done(&sq);
}

/* The first query of a series waits a random 20-120 ms (RFC 6762 section 5.2), timed to the
 * millisecond: a new querier's, and one after a restart, which also begins the backoff anew. Sampled
 * often enough that a missing bound shows. */
TEST(mdns_querier_first_query_waits_20_to_120_ms) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(sd_varlink_unrefp) sd_varlink *a = NULL;
        DnsServiceQuerier *sq;
        Manager manager = {};
        usec_t before, due, accuracy, shortest = USEC_INFINITY, longest = 0;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;
        a = new_quiet_link();

        before = now(CLOCK_BOOTTIME);
        ASSERT_OK(dns_subscribe_browse_service(&manager, a, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_NOT_NULL(sq = hashmap_first(manager.dns_service_queriers));

        for (unsigned i = 0; i < 100; i++) {
                if (i > 0) {
                        sq->delay = 8 * USEC_PER_SEC;
                        before = now(CLOCK_BOOTTIME);
                        dns_browse_services_restart(&manager, /* ifindex= */ 0);
                        ASSERT_EQ(sq->delay, (usec_t) 0);
                }

                ASSERT_OK(sd_event_source_get_time(sq->schedule_event, &due));
                ASSERT_GE(due, usec_add(before, 20 * USEC_PER_MSEC));
                ASSERT_LE(due, usec_add(now(CLOCK_BOOTTIME), 120 * USEC_PER_MSEC));
                ASSERT_OK(sd_event_source_get_time_accuracy(sq->schedule_event, &accuracy));
                ASSERT_EQ(accuracy, USEC_PER_MSEC);
                shortest = MIN(shortest, usec_sub_unsigned(due, before));
                longest = MAX(longest, usec_sub_unsigned(due, before));
        }

        /* Random within the range, not one fixed delay: 100 draws spread over half of it at least. */
        ASSERT_GE(longest - shortest, 50 * USEC_PER_MSEC);

        dns_unsubscribe_browse_service(&manager, a);
        ASSERT_TRUE(hashmap_isempty(manager.dns_service_queriers));
        hashmap_free(manager.dns_service_browsers);
        hashmap_free(manager.dns_service_queriers);
}

/* A subscriber that joins before the series' first query leaves it to that query, which waits its
 * random 20-120 ms, rather than asking at once. */
TEST(mdns_querier_joiner_waits_for_the_first_query) {
        _cleanup_(link_env_teardown) LinkEnv env = {};
        _cleanup_(sd_varlink_unrefp) sd_varlink *a = NULL, *b = NULL;
        DnsServiceQuerier *sq;

        link_env_setup(&env);
        a = new_quiet_link();
        b = new_quiet_link();

        ASSERT_OK(dns_subscribe_browse_service(&env.manager, a, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_OK(dns_subscribe_browse_service(&env.manager, b, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_EQ(hashmap_size(env.manager.dns_service_queriers), 1u);
        ASSERT_NOT_NULL(sq = hashmap_first(env.manager.dns_service_queriers));
        ASSERT_NULL(sq->in_flight_query);
        ASSERT_EQ(pending_unsent(&env.v4), 0u);

        /* The first query then goes out, for both. */
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, 3 * USEC_PER_SEC));
        ASSERT_NOT_NULL(sq->in_flight_query);
        ASSERT_EQ(pending_unsent(&env.v4), 1u);
        ASSERT_EQ(pending_unsent(&env.v6), 1u);

        /* Long enough after the last query that the querier is not kept. */
        dns_unsubscribe_browse_service(&env.manager, a);
        sq->last_wire_query_usec = 0;
        dns_unsubscribe_browse_service(&env.manager, b);
        ASSERT_TRUE(hashmap_isempty(env.manager.dns_service_queriers));
}

/* A purge reconciles and leaves the continuous query as it is. A restart re-asks only for the
 * queriers covering the link. */
TEST(dns_browse_services_purge_and_restart) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(sd_varlink_unrefp) sd_varlink *a = NULL, *b = NULL;
        DnsServiceQuerier *all, *on_2;
        Manager manager = {};
        usec_t due, before;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;
        a = new_quiet_link();
        b = new_quiet_link();

        ASSERT_OK(dns_subscribe_browse_service(&manager, a, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_NOT_NULL(all = hashmap_first(manager.dns_service_queriers));
        ASSERT_OK(dns_subscribe_browse_service(&manager, b, "local", "_http._tcp", /* ifindex= */ 2,
                                               SD_RESOLVED_MDNS));
        ASSERT_EQ(hashmap_size(manager.dns_service_queriers), 2u);
        on_2 = hashmap_get(manager.dns_service_queriers, &(DnsServiceQuerier) {
                                   .key = all->key,
                                   .ifindex = 2,
                                   .flags = all->flags,
                           });
        ASSERT_NOT_NULL(on_2);

        /* Further along its backoff, a purge leaves the schedule alone. */
        all->delay = 8 * USEC_PER_SEC;
        ASSERT_OK(sd_event_source_get_time(all->schedule_event, &before));
        dns_browse_services_purge(&manager, AF_UNSPEC, /* ifindex= */ 0);
        ASSERT_OK_POSITIVE(sd_event_source_get_enabled(all->schedule_event, /* ret= */ NULL));
        ASSERT_OK(sd_event_source_get_time(all->schedule_event, &due));
        ASSERT_EQ(due, before);
        ASSERT_EQ(all->delay, 8 * USEC_PER_SEC);

        /* A restart for link 3 begins the backoff anew for the querier covering all links, whose first
         * query may use the cache again, and leaves the one bound to link 2 alone. */
        on_2->delay = 8 * USEC_PER_SEC;
        all->initial_query_done = on_2->initial_query_done = true;
        dns_browse_services_restart(&manager, /* ifindex= */ 3);
        ASSERT_EQ(all->delay, (usec_t) 0);
        ASSERT_FALSE(all->initial_query_done);
        ASSERT_EQ(on_2->delay, 8 * USEC_PER_SEC);
        ASSERT_TRUE(on_2->initial_query_done);

        /* One for all links, as after a cache flush, re-asks that one too. */
        dns_browse_services_restart(&manager, /* ifindex= */ 0);
        ASSERT_EQ(on_2->delay, (usec_t) 0);

        dns_unsubscribe_browse_service(&manager, a);
        dns_unsubscribe_browse_service(&manager, b);
        ASSERT_TRUE(hashmap_isempty(manager.dns_service_queriers));
        hashmap_free(manager.dns_service_browsers);
        hashmap_free(manager.dns_service_queriers);
}

/* Flushing the caches reports what was browsed as removed, and asks again at once rather than when the
 * RFC 6762 section 5.2 backoff next allows, its first query letting the cache answer again. */
TEST(browse_cache_flush_reports_removals_and_asks_again) {
        _cleanup_(link_env_teardown) LinkEnv env = {};
        _cleanup_(dns_question_unrefp) DnsQuestion *question = NULL;
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;

        link_env_setup(&env);
        ASSERT_NOT_NULL(key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_PTR, "_http._tcp.local"));
        ASSERT_NOT_NULL(question = dns_question_new(1));
        ASSERT_OK(dns_question_add(question, key, /* flags= */ 0));
        ASSERT_NOT_NULL(rr = new_test_service_rr(120));

        /* Far along its backoff. */
        DnsServiceQuerier sq = {
                .n_ref = 1,
                .manager = &env.manager,
                .key = key,
                .question_idna = question,
                .question_utf8 = question,
                .flags = SD_RESOLVED_MDNS,
                .delay = 8 * USEC_PER_SEC,
                .initial_query_done = true,
        };
        ASSERT_OK(hashmap_ensure_put(&env.manager.dns_service_queriers, /* hash_ops= */ NULL, &sq, &sq));

        p = make_mdns_reply(rr);
        ASSERT_OK(mdns_scope_process_packet(&env.v4, p));
        ASSERT_NOT_NULL(sq.dns_services);

        manager_flush_caches(&env.manager, LOG_DEBUG);
        ASSERT_NULL(sq.dns_services);
        ASSERT_EQ(sq.delay, (usec_t) 0);
        ASSERT_FALSE(sq.initial_query_done);
        ASSERT_OK_POSITIVE(sd_event_source_get_enabled(sq.schedule_event, /* ret= */ NULL));

        sq.schedule_event = sd_event_source_disable_unref(sq.schedule_event);
        querier_done(&sq);
        ASSERT_EQ(sq.n_ref, 1u);
}

static DnsScope* mdns_scope_new(Manager *m, Link *l, int family) {
        DnsScope *s;

        ASSERT_NOT_NULL(s = new(DnsScope, 1));
        *s = (DnsScope) {
                .manager = m,
                .link = l,
                .protocol = DNS_PROTOCOL_MDNS,
                .family = family,
                .cache.cache_max = DEFAULT_CACHE_MAX,
        };
        LIST_PREPEND(scopes, m->dns_scopes, s);
        return s;
}

static void mdns_reply_to(DnsScope *s, DnsResourceRecord *rr) {
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;

        p = make_mdns_reply_of(s->family, s->link->ifindex, &rr, 1);
        ASSERT_OK(mdns_scope_process_packet(s, p));
}

/* Freeing a scope, e.g. as its link goes down, reports what it saw removed, to the subscribers covering its
 * link and for its family only. A subscriber bound to another link is told nothing, and every continuous
 * query keeps its schedule. */
TEST(browse_scope_going_away) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(sd_varlink_server_unrefp) sd_varlink_server *server = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *foo = NULL, *bar = NULL;
        BrowseClient all = {}, on_3 = {};
        Manager manager = {
                .enable_cache = DNS_CACHE_MODE_YES,
        };
        Link link2 = {
                .manager = &manager,
                .ifindex = 2,
        };
        Link link3 = {
                .manager = &manager,
                .ifindex = 3,
        };
        DnsServiceQuerier *sq;
        DnsScope *v4_on_2, *v6_on_2, *v4_on_3;
        usec_t due[2], after;
        size_t i = 0;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;
        /* Leaving the multicast groups, freeing a scope fails on these without touching a network. */
        ASSERT_OK(manager.mdns_ipv4_fd = xopenat(AT_FDCWD, "/dev/null", O_RDWR|O_CLOEXEC));
        ASSERT_OK(manager.mdns_ipv6_fd = xopenat(AT_FDCWD, "/dev/null", O_RDWR|O_CLOEXEC));
        v4_on_2 = mdns_scope_new(&manager, &link2, AF_INET);
        v6_on_2 = mdns_scope_new(&manager, &link2, AF_INET6);
        v4_on_3 = mdns_scope_new(&manager, &link3, AF_INET);
        browse_server_new(&server, event, &manager);

        browse_client_connect(server, event, &all, "local", "_http._tcp", /* ifindex= */ 0);
        browse_client_connect(server, event, &on_3, "local", "_http._tcp", 3);
        while (!browse_server_links[1])
                ASSERT_OK_POSITIVE(sd_event_run(event, 3 * USEC_PER_SEC));
        ASSERT_EQ(hashmap_size(manager.dns_service_queriers), 2u);

        foo = new_service_rr("Foo._http._tcp.local", 120);
        bar = new_service_rr("Bar._http._tcp.local", 120);
        mdns_reply_to(v4_on_2, foo);
        mdns_reply_to(v6_on_2, foo);
        mdns_reply_to(v4_on_3, bar);
        browse_client_wait(event, &all, 3);
        browse_client_wait(event, &on_3, 1);
        browse_settle(event);
        ASSERT_EQ(browse_client_count(&on_3, "added", AF_INET, "Bar", "_http._tcp", 3), 1u);
        HASHMAP_FOREACH(sq, manager.dns_service_queriers)
                ASSERT_OK(sd_event_source_get_time(sq->schedule_event, &due[i++]));

        dns_scope_free(v4_on_2);
        browse_settle(event);
        ASSERT_EQ(sd_json_variant_elements(all.entries), 4u);
        ASSERT_EQ(browse_client_count(&all, "removed", AF_INET, "Foo", "_http._tcp", 2), 1u);
        ASSERT_EQ(sd_json_variant_elements(on_3.entries), 1u);
        i = 0;
        HASHMAP_FOREACH(sq, manager.dns_service_queriers) {
                ASSERT_OK_POSITIVE(sd_event_source_get_enabled(sq->schedule_event, /* ret= */ NULL));
                ASSERT_OK(sd_event_source_get_time(sq->schedule_event, &after));
                ASSERT_EQ(after, due[i++]);
        }

        browse_teardown(&manager, event, (BrowseClient*[]) { &all, &on_3 }, 2);
        dns_scope_free(v6_on_2);
        dns_scope_free(v4_on_3);
        safe_close(manager.mdns_ipv4_fd);
        safe_close(manager.mdns_ipv6_fd);
}

/* A link gaining an mDNS scope re-asks the browse questions covering it, those bound to it and those
 * across all links, and leaves those bound to another link alone. */
TEST(browse_link_gaining_an_mdns_scope_restarts_only_its_queriers) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(sd_varlink_unrefp) sd_varlink *a = NULL, *b = NULL, *c = NULL;
        DnsServiceQuerier *sq, *by_ifindex[4] = {};
        Manager manager = {
                .mdns_support = RESOLVE_SUPPORT_YES,
        };
        Link *link;
        sd_varlink *vl;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;
        /* Joining and leaving the multicast groups fails on these without touching a network. */
        ASSERT_OK(manager.mdns_ipv4_fd = xopenat(AT_FDCWD, "/dev/null", O_RDWR|O_CLOEXEC));
        ASSERT_OK(manager.mdns_ipv6_fd = xopenat(AT_FDCWD, "/dev/null", O_RDWR|O_CLOEXEC));
        a = new_quiet_link();
        b = new_quiet_link();
        c = new_quiet_link();

        /* Across all links, bound to link 2, and bound to link 3, all far along their backoff. */
        ASSERT_OK(dns_subscribe_browse_service(&manager, a, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_OK(dns_subscribe_browse_service(&manager, b, "local", "_http._tcp", /* ifindex= */ 2,
                                               SD_RESOLVED_MDNS));
        ASSERT_OK(dns_subscribe_browse_service(&manager, c, "local", "_http._tcp", /* ifindex= */ 3,
                                               SD_RESOLVED_MDNS));
        HASHMAP_FOREACH(sq, manager.dns_service_queriers) {
                sq->delay = 8 * USEC_PER_SEC;
                by_ifindex[sq->ifindex] = sq;
        }
        ASSERT_NOT_NULL(by_ifindex[0]);
        ASSERT_NOT_NULL(by_ifindex[2]);
        ASSERT_NOT_NULL(by_ifindex[3]);

        /* Link 2 comes up, with an IPv4 address for mDNS to use. */
        ASSERT_OK(link_new(&manager, &link, 2));
        link->flags = IFF_UP | IFF_LOWER_UP | IFF_MULTICAST;
        link->operstate = IF_OPER_UP;
        ASSERT_OK(link_address_new(link, /* ret= */ NULL, AF_INET,
                                   &(union in_addr_union) { .in.s_addr = htobe32(0xc0a84301) },
                                   &(union in_addr_union) { .in.s_addr = htobe32(0xc0a843ff) }));
        link_allocate_scopes(link);
        ASSERT_NOT_NULL(link->mdns_ipv4_scope);

        ASSERT_EQ(by_ifindex[0]->delay, (usec_t) 0);
        ASSERT_EQ(by_ifindex[2]->delay, (usec_t) 0);
        ASSERT_EQ(by_ifindex[3]->delay, 8 * USEC_PER_SEC);

        link_free(link);
        FOREACH_ARGUMENT(vl, a, b, c)
                dns_unsubscribe_browse_service(&manager, vl);
        ASSERT_TRUE(hashmap_isempty(manager.dns_service_queriers));
        hashmap_free(manager.dns_service_browsers);
        hashmap_free(manager.dns_service_queriers);
        hashmap_free(manager.links);
        safe_close(manager.mdns_ipv4_fd);
        safe_close(manager.mdns_ipv6_fd);
}

static int method_browse_one_family(
                sd_varlink *link,
                sd_json_variant *parameters,
                sd_varlink_method_flags_t flags,
                void *userdata) {

        Manager *m = ASSERT_PTR(sd_varlink_server_get_userdata(sd_varlink_get_server(link)));

        return dns_subscribe_browse_service(m, link, "local", "_http._tcp", /* ifindex= */ 0,
                                            SD_RESOLVED_MDNS_IPV4);
}

static int on_no_reply(sd_event_source *s, uint64_t usec, void *userdata) {
        log_error("No reply to the browse within 5s.");
        assert_not_reached();
}

static int reply_invalid_flags(
                sd_varlink *link,
                sd_json_variant *parameters,
                const char *error_id,
                sd_varlink_reply_flags_t flags,
                void *userdata) {

        bool *replied = ASSERT_PTR(userdata);

        ASSERT_STREQ(error_id, SD_VARLINK_ERROR_INVALID_PARAMETER);
        ASSERT_STREQ(sd_json_variant_string(sd_json_variant_by_key(parameters, "parameter")), "flags");
        *replied = true;
        return sd_event_exit(sd_varlink_get_event(link), EXIT_SUCCESS);
}

/* A browse that does not ask over mDNS on both families is refused as an invalid parameter, and
 * nothing is subscribed. */
TEST(browse_without_mdns_is_an_invalid_parameter) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(sd_varlink_server_unrefp) sd_varlink_server *server = NULL;
        _cleanup_(sd_varlink_unrefp) sd_varlink *client = NULL;
        int fds[2];
        bool replied = false;
        Manager manager = {};

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        ASSERT_OK(sd_varlink_server_new(&server, /* flags= */ 0));
        sd_varlink_server_set_userdata(server, &manager);
        ASSERT_OK(sd_varlink_server_attach_event(server, event, /* priority= */ 0));
        ASSERT_OK(sd_varlink_server_bind_method(server, "io.systemd.Resolve.BrowseServices",
                                                method_browse_one_family));

        ASSERT_OK_ERRNO(socketpair(AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC, 0, fds));
        ASSERT_OK(sd_varlink_server_add_connection(server, fds[0], /* ret= */ NULL));
        ASSERT_OK(sd_varlink_connect_fd(&client, fds[1]));
        ASSERT_OK(sd_varlink_attach_event(client, event, /* priority= */ 0));
        sd_varlink_set_userdata(client, &replied);
        ASSERT_OK(sd_varlink_bind_reply(client, reply_invalid_flags));
        ASSERT_OK(sd_varlink_observebo(client, "io.systemd.Resolve.BrowseServices",
                                       SD_JSON_BUILD_PAIR_STRING("type", "_http._tcp")));

        /* A browse accepted by mistake gets no reply at all: fail within seconds rather than at meson's
         * timeout. */
        ASSERT_OK(sd_event_add_time_relative(event, /* ret= */ NULL, CLOCK_MONOTONIC, 5 * USEC_PER_SEC,
                                             /* accuracy= */ 0, on_no_reply, /* userdata= */ NULL));
        ASSERT_OK(sd_event_loop(event));
        ASSERT_TRUE(replied);
        ASSERT_TRUE(hashmap_isempty(manager.dns_service_browsers));
        ASSERT_TRUE(hashmap_isempty(manager.dns_service_queriers));
}

/* A joiner is sent what the querier knows, each instance "added" with the family it was seen over, and
 * from then on every diff reaches every subscriber. */
TEST(browse_joiner_gets_a_snapshot_and_every_subscriber_every_diff) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(sd_varlink_server_unrefp) sd_varlink_server *server = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *a = NULL, *b = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *v4 = NULL, *v6 = NULL, *only_b = NULL;
        BrowseClient first = {}, joiner = {};
        DnsServiceQuerier *sq;
        Manager manager = {};
        usec_t until;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;
        browse_server_new(&server, event, &manager);

        ASSERT_NOT_NULL(a = new_service_rr("A._http._tcp.local", 120));
        ASSERT_NOT_NULL(b = new_service_rr("B._http._tcp.local", 120));
        until = usec_add(now(CLOCK_BOOTTIME), 60 * USEC_PER_SEC);
        ASSERT_OK(dns_answer_add_extend_full(&v4, a, /* ifindex= */ 2, DNS_ANSWER_CACHEABLE,
                                             /* rrsig= */ NULL, until));
        ASSERT_OK(dns_answer_add_extend_full(&v4, b, /* ifindex= */ 2, DNS_ANSWER_CACHEABLE,
                                             /* rrsig= */ NULL, until));
        ASSERT_OK(dns_answer_add_extend_full(&v6, a, /* ifindex= */ 2, DNS_ANSWER_CACHEABLE,
                                             /* rrsig= */ NULL, until));
        ASSERT_OK(dns_answer_add_extend_full(&only_b, b, /* ifindex= */ 2, DNS_ANSWER_CACHEABLE,
                                             /* rrsig= */ NULL, until));

        browse_client_connect(server, event, &first, "local", "_http._tcp", /* ifindex= */ 0);
        while (!browse_server_links[0])
                ASSERT_OK_POSITIVE(sd_event_run(event, 3 * USEC_PER_SEC));
        ASSERT_NOT_NULL(sq = hashmap_first(manager.dns_service_queriers));

        /* A and B over IPv4, A over IPv6 as well. */
        ASSERT_OK(mdns_manage_services_answer(sq, v4, AF_INET));
        ASSERT_OK(mdns_manage_services_answer(sq, v6, AF_INET6));
        browse_client_wait(event, &first, 3);

        /* The joiner is sent all three at once. */
        browse_client_connect(server, event, &joiner, "local", "_http._tcp", /* ifindex= */ 0);
        browse_client_wait(event, &joiner, 3);
        ASSERT_EQ(hashmap_size(manager.dns_service_queriers), 1u);
        FOREACH_ELEMENT(c, ((BrowseClient*[]) { &first, &joiner })) {
                ASSERT_EQ(browse_client_count(*c, "added", AF_INET, "A", "_http._tcp", 2), 1u);
                ASSERT_EQ(browse_client_count(*c, "added", AF_INET, "B", "_http._tcp", 2), 1u);
                ASSERT_EQ(browse_client_count(*c, "added", AF_INET6, "A", "_http._tcp", 2), 1u);
        }

        /* A goes away over IPv4: both are told, and nothing else. */
        ASSERT_OK(mdns_manage_services_answer(sq, only_b, AF_INET));
        FOREACH_ELEMENT(c, ((BrowseClient*[]) { &first, &joiner })) {
                browse_client_wait(event, *c, 4);
                ASSERT_EQ(browse_client_count(*c, "removed", AF_INET, "A", "_http._tcp", 2), 1u);
                ASSERT_EQ(sd_json_variant_elements((*c)->entries), 4u);
        }

        browse_teardown(&manager, event, (BrowseClient*[]) { &first, &joiner }, 2);
}

/* After the series' first query, a subscriber joining asks once more, past the cache, which its
 * snapshot served, and leaving the shared backoff alone. The schedule's next query goes past the cache
 * too. */
TEST(mdns_querier_queries_after_the_first) {
        _cleanup_(link_env_teardown) LinkEnv env = {};
        _cleanup_(sd_varlink_unrefp) sd_varlink *a = NULL, *b = NULL;
        DnsServiceQuerier *sq;
        usec_t due, due_after;

        link_env_setup(&env);
        a = new_quiet_link();
        b = new_quiet_link();

        ASSERT_OK(dns_subscribe_browse_service(&env.manager, a, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_NOT_NULL(sq = hashmap_first(env.manager.dns_service_queriers));

        /* The first query goes out, and the backoff is at a second. */
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, 3 * USEC_PER_SEC));
        ASSERT_NOT_NULL(sq->in_flight_query);
        ASSERT_EQ(sq->delay, USEC_PER_SEC);

        /* Once it is done and the floor has passed, a joiner asks again. */
        sq->in_flight_query = dns_query_free(sq->in_flight_query);
        sq->last_wire_query_usec = usec_sub_unsigned(now(CLOCK_BOOTTIME), USEC_PER_SEC);
        ASSERT_OK(sd_event_source_get_time(sq->schedule_event, &due));
        ASSERT_OK(dns_subscribe_browse_service(&env.manager, b, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_EQ(hashmap_size(env.manager.dns_service_queriers), 1u);
        ASSERT_NOT_NULL(sq->in_flight_query);
        ASSERT_TRUE(FLAGS_SET(sq->in_flight_query->flags, SD_RESOLVED_NO_CACHE));
        ASSERT_EQ(pending_unsent(&env.v4), 1u);
        ASSERT_EQ(pending_unsent(&env.v6), 1u);
        ASSERT_EQ(sq->delay, USEC_PER_SEC);
        ASSERT_OK(sd_event_source_get_time(sq->schedule_event, &due_after));
        ASSERT_EQ(due_after, due);

        /* The schedule's next query, made due now, goes past the cache. */
        sq->in_flight_query = dns_query_free(sq->in_flight_query);
        sq->last_wire_query_usec = usec_sub_unsigned(now(CLOCK_BOOTTIME), USEC_PER_SEC);
        ASSERT_OK(sd_event_source_set_time_relative(sq->schedule_event, /* usec= */ 0));
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, 3 * USEC_PER_SEC));
        ASSERT_NOT_NULL(sq->in_flight_query);
        ASSERT_TRUE(FLAGS_SET(sq->in_flight_query->flags, SD_RESOLVED_NO_CACHE));
        ASSERT_EQ(sq->delay, 2 * USEC_PER_SEC);

        /* Long enough after the last query that the querier is not kept. */
        sq->last_wire_query_usec = 0;
        dns_unsubscribe_browse_service(&env.manager, a);
        dns_unsubscribe_browse_service(&env.manager, b);
        ASSERT_TRUE(hashmap_isempty(env.manager.dns_service_queriers));
        ASSERT_EQ(env.manager.n_dns_queries, 0u);
}

/* A querier kept for a second after its last subscriber left asks nothing, neither on its schedule nor on
 * its ladder, although its one-second floor is over: nobody listens for the answers. */
TEST(browse_querier_kept_without_subscribers_asks_nothing) {
        _cleanup_(link_env_teardown) LinkEnv env = {};
        _cleanup_(sd_varlink_unrefp) sd_varlink *a = NULL;
        DnsServiceQuerier *sq;
        usec_t delay;

        link_env_setup(&env);
        a = new_quiet_link();
        ASSERT_OK(dns_subscribe_browse_service(&env.manager, a, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_NOT_NULL(sq = hashmap_first(env.manager.dns_service_queriers));

        /* The first query goes out and closes the floor, so that leaving keeps the querier. */
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, 3 * USEC_PER_SEC));
        ASSERT_NOT_NULL(sq->in_flight_query);
        sq->in_flight_query = dns_query_free(sq->in_flight_query);
        dns_unsubscribe_browse_service(&env.manager, a);
        ASSERT_PTR_EQ(hashmap_first(env.manager.dns_service_queriers), sq);
        ASSERT_NOT_NULL(sq->retire_event);

        /* The schedule comes due past the floor: it advances, and asks nothing. */
        sq->last_wire_query_usec = usec_sub_unsigned(now(CLOCK_BOOTTIME), USEC_PER_SEC);
        delay = sq->delay;
        ASSERT_OK(sd_event_source_set_time_relative(sq->schedule_event, /* usec= */ 0));
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, 3 * USEC_PER_SEC));
        ASSERT_NOT_NULL(sq->retire_event);
        ASSERT_GT(sq->delay, delay);
        ASSERT_NULL(sq->in_flight_query);

        /* So does a ladder rung. */
        sq->rr_ttl_state = DNS_RECORD_TTL_STATE_80_PERCENT;
        mdns_querier_run_maintenance(sq);
        ASSERT_NULL(sq->in_flight_query);
        ASSERT_EQ(pending_unsent(&env.v4), 0u);
        ASSERT_EQ(pending_unsent(&env.v6), 0u);

        /* Its retire timer then retires it. */
        ASSERT_OK(sd_event_source_set_time_relative(sq->retire_event, /* usec= */ 0));
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, 3 * USEC_PER_SEC));
        ASSERT_TRUE(hashmap_isempty(env.manager.dns_service_queriers));
        ASSERT_EQ(env.manager.n_dns_queries, 0u);
}

/* A record that lapses without a goodbye is reported removed by the ladder's terminal rung, which has to
 * prune the cache first: a lookup still returns a record past its expiry. The querier is a cache-only one,
 * so that its 80% query completes at once instead of leaving transactions for the loop to send. */
TEST(mdns_querier_terminal_rung_prunes_a_lapsed_record) {
        _cleanup_(link_env_teardown) LinkEnv env = {};
        _cleanup_(dns_question_unrefp) DnsQuestion *question = NULL;
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        usec_t deadline;

        link_env_setup(&env);
        ASSERT_NOT_NULL(key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_PTR, "_http._tcp.local"));
        ASSERT_NOT_NULL(question = dns_question_new(1));
        ASSERT_OK(dns_question_add(question, key, /* flags= */ 0));
        ASSERT_NOT_NULL(rr = new_test_service_rr(2));

        DnsServiceQuerier sq = {
                .n_ref = 1,
                .manager = &env.manager,
                .key = key,
                .question_idna = question,
                .question_utf8 = question,
                .flags = SD_RESOLVED_MDNS | SD_RESOLVED_NO_NETWORK,
        };
        ASSERT_OK(hashmap_ensure_put(&env.manager.dns_service_queriers, /* hash_ops= */ NULL, &sq, &sq));

        /* Cached for two seconds, with no goodbye to follow and nobody else to look at the cache. */
        p = make_mdns_reply(rr);
        ASSERT_OK(mdns_scope_process_packet(&env.v4, p));
        ASSERT_NOT_NULL(sq.dns_services);
        ASSERT_NULL(env.v4.mdns_goodbye_event_source);

        deadline = usec_add(now(CLOCK_BOOTTIME), 6 * USEC_PER_SEC);
        while (sq.dns_services) {
                ASSERT_LT(now(CLOCK_BOOTTIME), deadline);
                ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, 3 * USEC_PER_SEC));
        }

        querier_done(&sq);
        ASSERT_EQ(sq.n_ref, 1u);
}

/* A service discovered late in its lifetime, as one a new browse finds in the cache, skips only the
 * rungs already past: the next one ahead still re-confirms it. */
TEST(mdns_querier_ladder_skips_only_the_rungs_already_past) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;
        usec_t until, deadline;

        ASSERT_OK(sd_event_new(&event));

        Manager manager = {
                .event = event,
        };
        DnsServiceQuerier sq = {
                .n_ref = 1,
                .manager = &manager,
                .ifindex = 2,
        };

        /* 100 s of TTL with 12 s left: the 80% and 85% rungs are past, the 90% one, 10 s before the
         * expiry, is 2 s away, plus up to 2 s of jitter. */
        ASSERT_NOT_NULL(rr = new_test_service_rr(100));
        until = usec_add(now(CLOCK_BOOTTIME), 12 * USEC_PER_SEC);
        ASSERT_OK(dns_answer_add_extend_full(&answer, rr, /* ifindex= */ 2, DNS_ANSWER_CACHEABLE,
                                             /* rrsig= */ NULL, until));
        ASSERT_OK(mdns_manage_services_answer(&sq, answer, AF_INET));

        ASSERT_EQ(sq.rr_ttl_state, DNS_RECORD_TTL_STATE_90_PERCENT);
        ASSERT_OK(sd_event_source_get_time(sq.maintenance_event, &deadline));
        ASSERT_GE(deadline, usec_sub_unsigned(until, 10 * USEC_PER_SEC));
        ASSERT_LE(deadline, usec_sub_unsigned(until, (10 - 2) * USEC_PER_SEC));

        querier_done(&sq);
}

/* A revisit of both families whose first pass cannot notify the last subscriber drops it, and with it the
 * querier's last reference but the revisit's own: the purge and the ladder hold the querier until their
 * second pass is done, which ASAN checks. */
TEST(mdns_querier_revisit_that_drops_the_last_subscriber) {
        _cleanup_(link_env_teardown) LinkEnv env = {};
        _cleanup_(sd_varlink_unrefp) sd_varlink *a = NULL, *b = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *rr = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        DnsServiceQuerier *sq;

        link_env_setup(&env);
        a = new_quiet_link();
        b = new_quiet_link();
        ASSERT_NOT_NULL(rr = new_test_service_rr(120));

        /* Cached before anybody browses: the purge's IPv4 pass finds it, and cannot tell the subscriber. */
        p = make_mdns_reply(rr);
        ASSERT_OK(mdns_scope_process_packet(&env.v4, p));
        ASSERT_OK(dns_subscribe_browse_service(&env.manager, a, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_EQ(hashmap_size(env.manager.dns_service_queriers), 1u);
        dns_browse_services_purge(&env.manager, AF_UNSPEC, /* ifindex= */ 0);
        ASSERT_TRUE(hashmap_isempty(env.manager.dns_service_browsers));
        ASSERT_TRUE(hashmap_isempty(env.manager.dns_service_queriers));

        /* The ladder's terminal rung, for an instance gone from the cache: its IPv4 pass cannot tell the
         * subscriber either. */
        dns_cache_flush(&env.v4.cache);
        ASSERT_OK(dns_subscribe_browse_service(&env.manager, b, "local", "_http._tcp", /* ifindex= */ 0,
                                               SD_RESOLVED_MDNS));
        ASSERT_NOT_NULL(sq = hashmap_first(env.manager.dns_service_queriers));
        ASSERT_OK(dns_add_new_service(sq, rr, AF_INET, /* ifindex= */ 2,
                                      usec_add(now(CLOCK_BOOTTIME), 60 * USEC_PER_SEC)));
        sq->rr_ttl_state = DNS_RECORD_TTL_STATE_100_PERCENT;
        mdns_querier_run_maintenance(sq);
        ASSERT_TRUE(hashmap_isempty(env.manager.dns_service_browsers));
        ASSERT_TRUE(hashmap_isempty(env.manager.dns_service_queriers));
        ASSERT_EQ(env.manager.n_dns_queries, 0u);
}

static unsigned count_services(DnsServiceQuerier *sq, int family, const char *instance) {
        unsigned n = 0;

        LIST_FOREACH(dns_services, s, sq->dns_services)
                if (s->family == family && streq(s->rr->ptr.name, instance))
                        n++;
        return n;
}

/* Each family's list comes from that family's caches alone, and a series' first query, which the caches
 * answer and which completes on one family, lists what both hold: A cached over IPv4 only, B over IPv6
 * only. */
TEST(mdns_querier_lists_what_each_family_caches) {
        _cleanup_(link_env_teardown) LinkEnv env = {};
        _cleanup_(dns_question_unrefp) DnsQuestion *question = NULL;
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *a = NULL, *b = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *pa = NULL, *pb = NULL;

        link_env_setup(&env);
        ASSERT_NOT_NULL(key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_PTR, "_http._tcp.local"));
        ASSERT_NOT_NULL(question = dns_question_new(1));
        ASSERT_OK(dns_question_add(question, key, /* flags= */ 0));
        ASSERT_NOT_NULL(a = new_service_rr("A._http._tcp.local", 120));
        ASSERT_NOT_NULL(b = new_service_rr("B._http._tcp.local", 120));

        /* Cached before the querier exists, so that only its own query brings them in. */
        pa = make_mdns_reply(a);
        ASSERT_OK(mdns_scope_process_packet(&env.v4, pa));
        pb = make_mdns_reply(b);
        pb->family = AF_INET6;
        pb->destination.in6 = MDNS_MULTICAST_IPV6_ADDRESS;
        ASSERT_OK(mdns_scope_process_packet(&env.v6, pb));

        DnsServiceQuerier sq = {
                .n_ref = 1,
                .manager = &env.manager,
                .key = key,
                .question_idna = question,
                .question_utf8 = question,
                .flags = SD_RESOLVED_MDNS,
        };
        ASSERT_OK(hashmap_ensure_put(&env.manager.dns_service_queriers, /* hash_ops= */ NULL, &sq, &sq));

        dns_browse_services_restart(&env.manager, /* ifindex= */ 0);
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, 200 * USEC_PER_MSEC));
        ASSERT_NULL(sq.in_flight_query);
        ASSERT_EQ(count_services(&sq, AF_INET, "A._http._tcp.local"), 1u);
        ASSERT_EQ(count_services(&sq, AF_INET6, "B._http._tcp.local"), 1u);
        ASSERT_EQ(count_services(&sq, AF_INET, "B._http._tcp.local"), 0u);
        ASSERT_EQ(count_services(&sq, AF_INET6, "A._http._tcp.local"), 0u);

        querier_done(&sq);
        ASSERT_EQ(sq.n_ref, 1u);
}

static int intro(void) {
        /* Disable hooks in order to make test cases hermetic */
        ASSERT_OK_ERRNO(setenv("SYSTEMD_RESOLVED_HOOK", "0", /* overwrite= */ false));
        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_DEBUG, intro);
