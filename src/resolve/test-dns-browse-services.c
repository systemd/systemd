/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <string.h>
#include <sys/socket.h>

#include "sd-event.h"
#include "sd-json.h"

#include "dns-answer.h"
#include "dns-rr.h"
#include "json-util.h"
#include "resolved-dns-browse-services.h"
#include "resolved-dns-scope.h"
#include "resolved-link.h"
#include "resolved-manager.h"
#include "resolved-mdns.h"
#include "tests.h"

static DnsResourceRecord *new_test_service_rr(uint32_t ttl) {
        DnsResourceRecord *rr;

        rr = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_PTR, "_http._tcp.local");
        ASSERT_NOT_NULL(rr);

        rr->ttl = ttl;
        rr->ptr.name = strdup("Same Service._http._tcp.local");
        ASSERT_NOT_NULL(rr->ptr.name);

        return rr;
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

        ASSERT_OK_POSITIVE(dns_service_match_and_update(&service, rr, AF_INET, 2, 75));
        ASSERT_EQ(service.until, (usec_t) 100);

        rr = dns_resource_record_unref(rr);
        ASSERT_NOT_NULL(rr = new_test_service_rr(1));
        service.rr = rr;
        service.until = 10;

        ASSERT_OK_POSITIVE(dns_service_match_and_update(&service, rr, AF_INET, 2, 200));
        ASSERT_EQ(service.until, (usec_t) 10);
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

        DnsServiceBrowser sb_all = {
                .ifindex = 0,
        };
        DnsServiceBrowser sb_scoped = {
                .ifindex = 2,
        };
        DnssdDiscoveredService service = {
                .rr = rr,
                .family = AF_INET,
                .ifindex = 2,
        };

        ASSERT_OK_POSITIVE(dns_answer_add(answer, rr, 3, DNS_ANSWER_CACHEABLE, /* rrsig= */ NULL));
        ASSERT_OK_ZERO(mdns_answer_contains_service(&sb_all, answer, &service));

        ASSERT_OK_POSITIVE(dns_answer_add(answer, rr, 2, DNS_ANSWER_CACHEABLE, /* rrsig= */ NULL));
        ASSERT_OK_POSITIVE(mdns_answer_contains_service(&sb_all, answer, &service));

        ASSERT_OK_POSITIVE(dns_answer_add(answer2, rr, /* ifindex= */ 0, DNS_ANSWER_CACHEABLE, /* rrsig= */ NULL));
        ASSERT_OK_POSITIVE(mdns_answer_contains_service(&sb_scoped, answer2, &service));

        ASSERT_OK_POSITIVE(dns_answer_add(answer3, rr, 3, DNS_ANSWER_CACHEABLE, /* rrsig= */ NULL));
        ASSERT_OK_ZERO(mdns_answer_contains_service(&sb_scoped, answer3, &service));

        sb_scoped.ifindex = 3;
        ASSERT_OK_ZERO(mdns_answer_contains_service(&sb_scoped, answer2, &service));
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
        DnsServiceBrowser *sb;

        HASHMAP_FOREACH(sb, m->dns_service_browsers)
                ASSERT_OK(sd_event_source_set_time_relative(sb->schedule_event, USEC_PER_HOUR));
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
                        DnsServiceBrowser *sb = hashmap_get(m->dns_service_browsers, *l);

                        if (sb)
                                dns_service_browser_detach(sb);
                        *l = NULL;
                }

        FOREACH_ARRAY(c, clients, n) {
                (*c)->link = sd_varlink_close_unref((*c)->link);
                (*c)->entries = sd_json_variant_unref((*c)->entries);
                (*c)->error_id = mfree((*c)->error_id);
                (*c)->error_parameter = mfree((*c)->error_parameter);
        }

        m->dns_service_browsers = hashmap_free(m->dns_service_browsers);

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

        browse_teardown(&manager, event,
                        (BrowseClient*[]) {
                                &types, &instances, &domains[0], &domains[1], &domains[2], &domains[3],
                                &domains[4],
                        },
                        7);
        dns_cache_flush(&scope.cache);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
