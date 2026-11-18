/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "af-list.h"
#include "alloc-util.h"
#include "dns-domain.h"
#include "dns-question.h"
#include "dns-rr.h"
#include "event-util.h"
#include "json-util.h"
#include "log.h"
#include "random-util.h"
#include "resolved-dns-browse-services.h"
#include "resolved-dns-cache.h"
#include "resolved-dns-query.h"
#include "resolved-dns-scope.h"
#include "resolved-manager.h"
#include "siphash24.h"
#include "string-table.h"
#include "string-util.h"
#include "strv.h"

/* One per varlink BrowseServices subscription: the client's connection and its entry in the
 * querier's subscriber list. */
struct DnsServiceBrowser {
        sd_varlink *link;
        DnsServiceQuerier *querier;
        LIST_FIELDS(DnsServiceBrowser, subscribers);
};

static const char * const browse_service_update_event_table[_BROWSE_SERVICE_UPDATE_MAX] = {
        [BROWSE_SERVICE_UPDATE_ADDED]   = "added",
        [BROWSE_SERVICE_UPDATE_REMOVED] = "removed",
};

DEFINE_PRIVATE_STRING_TABLE_LOOKUP_TO_STRING(browse_service_update_event, BrowseServiceUpdateEvent);

/* Wrap one batch of browse events in the varlink notification envelope and send it to a single
 * subscriber. */
static int browse_service_notify(sd_varlink *link, sd_json_variant *array) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *vm = NULL;
        int r;

        assert(link);

        if (sd_json_variant_is_blank_array(array))
                return 0;

        r = sd_json_buildo(&vm, SD_JSON_BUILD_PAIR_VARIANT("browserServiceData", array));
        if (r < 0)
                return r;

        return sd_varlink_notify(link, vm);
}

/* A PTR answer's owner name is the browse question. Under a service type enumeration name (RFC 6763
 * section 9) its targets are types, without an instance; under any other, instances. A record of the
 * other kind is bogus, as is one whose owner name does not parse. */
static bool browse_target_fits_question(DnsResourceRecord *rr, const char *name) {
        int r;

        assert(rr);

        r = dns_name_startswith(dns_resource_key_name(rr->key), "_services._dns-sd._udp");
        if (r < 0)
                return false;

        return (r > 0) == !name;
}

/* Split the service name out of a PTR record's target and append one browserServiceData entry to the
 * array. Returns > 0 when an entry was appended, 0 when the record describes no service. */
int browse_service_update_append(
                sd_json_variant **array,
                DnsResourceRecord *rr,
                int family,
                int ifindex,
                BrowseServiceUpdateEvent event) {

        _cleanup_free_ char *name = NULL, *type = NULL, *domain = NULL;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *entry = NULL;
        int r;

        assert(array);
        assert(rr);

        /* A cache lookup for a PTR key can also hand back the CNAME/DNAME/NSEC items it
         * followed, and an mDNS responder does send NSEC for a name it owns but has no record of
         * this type for (RFC 6762 section 6.1). Only a PTR names a service. */
        if (rr->key->type != DNS_TYPE_PTR)
                return 0;

        /* A target that does not parse is bad data off the wire: skip the record rather than fail
         * the whole batch. Only resource errors propagate. */
        r = dns_service_split(rr->ptr.name, &name, &type, &domain);
        if (r == -ENOMEM)
                return r;
        if (r < 0)
                return 0;

        /* A target with a type but no instance is a service type enumeration answer (RFC 6763
         * section 9), reported without a name. One that names no type, such as a domain enumeration
         * answer (section 11), describes no service. */
        if (!type)
                return 0;

        if (!browse_target_fits_question(rr, name))
                return 0;

        log_debug("Browsed service %s: %s, %s, %s, %s, %d",
                  browse_service_update_event_to_string(event),
                  strna(name),
                  strna(type),
                  strna(domain),
                  strna(af_to_ipv4_ipv6(family)),
                  ifindex);

        /* Type and domain are always there, as the varlink IDL requires; the name only when the
         * record names an instance, the same way in added and removed events, so that a consumer can
         * pair them. */
        r = sd_json_buildo(
                        &entry,
                        SD_JSON_BUILD_PAIR_STRING(
                                        "updateFlag",
                                        browse_service_update_event_to_string(event)),
                        SD_JSON_BUILD_PAIR_INTEGER("family", family),
                        JSON_BUILD_PAIR_STRING_NON_EMPTY("name", name),
                        SD_JSON_BUILD_PAIR_STRING("type", type),
                        SD_JSON_BUILD_PAIR_STRING("domain", strempty(domain)),
                        SD_JSON_BUILD_PAIR_INTEGER("ifindex", ifindex));
        if (r < 0)
                return r;

        r = sd_json_variant_append_array(array, entry);
        if (r < 0)
                return r;

        return 1;
}

/* RFC6762 5.2
 * The intervals between successive queries MUST increase by at least a
 * factor of two. When the interval between queries reaches or exceeds
 * 60 minutes, perform subsequent queries at a steady-state rate of one
 * query per hour. */
static usec_t mdns_calculate_next_query_delay(usec_t current_delay) {
        assert(current_delay <= 60 * 60 * USEC_PER_SEC);

        if (current_delay == 0)
                return USEC_PER_SEC;

        return current_delay < 60 * 60 / 2 * USEC_PER_SEC ? current_delay * 2 : 60 * 60 * USEC_PER_SEC;
}

/* RFC 6762 section 5.2
 * The querier should plan to issue a query at 80% of
 * the record lifetime, and then if no answer is received, at 85%, 90%, and 95%. */
static inline int DNS_RECORD_TTL_STATE_TO_PERCENT(DnsRecordTTLState ttl_state) {
        static const int ttl_percent_table[_DNS_RECORD_TTL_STATE_MAX] = {
                [DNS_RECORD_TTL_STATE_80_PERCENT]  = 80,
                [DNS_RECORD_TTL_STATE_85_PERCENT]  = 85,
                [DNS_RECORD_TTL_STATE_90_PERCENT]  = 90,
                [DNS_RECORD_TTL_STATE_95_PERCENT]  = 95,
                [DNS_RECORD_TTL_STATE_100_PERCENT] = 100,
        };
        if (ttl_state < 0 || ttl_state >= _DNS_RECORD_TTL_STATE_MAX)
                return -EINVAL;
        return ttl_percent_table[ttl_state];
}

static usec_t mdns_maintenance_next_time(usec_t until, usec_t span, DnsRecordTTLState ttl_state) {
        assert(ttl_state >= DNS_RECORD_TTL_STATE_80_PERCENT);
        assert(ttl_state < _DNS_RECORD_TTL_STATE_MAX);

        int percent = DNS_RECORD_TTL_STATE_TO_PERCENT(ttl_state);
        assert(percent > 0);
        assert(percent <= 100);

        return usec_sub_unsigned(until, (100 - percent) * span / 100);
}

/* The lifetime the ladder spreads its rungs over: the wire TTL, capped at CACHE_TTL_MAX_USEC as the
 * cache caps it. Counted back from the expiry, an uncapped TTL above ten hours would put rungs before
 * the record was even cached, and from 40 hours on all of them, so that nothing would be re-confirmed. */
static usec_t mdns_maintenance_span(DnsResourceRecord *rr) {
        assert(rr);

        return MIN(rr->ttl * USEC_PER_SEC, CACHE_TTL_MAX_USEC);
}

/* The discovered service whose cache entry expires first: the one the shared ladder tracks. */
static DnssdDiscoveredService* mdns_querier_soonest_service(DnsServiceQuerier *sq) {
        DnssdDiscoveredService *soonest = NULL;

        assert(sq);

        LIST_FOREACH(dns_services, s, sq->dns_services)
                if (!soonest || s->until < soonest->until)
                        soonest = s;

        return soonest;
}

/* The rungs sit 5% of the span apart, but the ladder asks at most once a second (see
 * mdns_querier_may_query_now()). With 5% of the span under a second, go straight from the 80% query
 * to the terminal expiry check, which does not query. */
static DnsRecordTTLState mdns_maintenance_next_state(usec_t span, DnsRecordTTLState ttl_state) {
        assert(ttl_state < _DNS_RECORD_TTL_STATE_MAX);

        if (span / 20 < USEC_PER_SEC && ttl_state < DNS_RECORD_TTL_STATE_100_PERCENT)
                return DNS_RECORD_TTL_STATE_100_PERCENT;

        return ttl_state + 1;
}

/* RFC 6762 section 5.2
 * A random variation of 2% of the record TTL should
 * be added to maintenance queries. */
static usec_t mdns_maintenance_jitter(usec_t span) {
        return random_u64_range(2 * span / 100);
}

static DnsServiceBrowser* dns_service_browser_free(DnsServiceBrowser *sb);
DEFINE_TRIVIAL_CLEANUP_FUNC(DnsServiceBrowser *, dns_service_browser_free);

static void mdns_querier_schedule_maintenance(DnsServiceQuerier *sq);
static int mdns_querier_revisit_cache(DnsServiceQuerier *sq, int owner_family);
static bool dns_service_querier_covers_ifindex(DnsServiceQuerier *sq, int ifindex);

static DnssdDiscoveredService* dnssd_discovered_service_free(DnssdDiscoveredService *service);
DEFINE_TRIVIAL_CLEANUP_FUNC(DnssdDiscoveredService *, dnssd_discovered_service_free);

/* Revisit one family's cache, or both for AF_UNSPEC. Failures are logged and ignored here, for all
 * callers. */
static void mdns_querier_revisit_cache_family(DnsServiceQuerier *sq, int family) {
        int af, r;

        assert(sq);

        FOREACH_ARGUMENT(af, AF_INET, AF_INET6) {
                if (family != AF_UNSPEC && family != af)
                        continue;

                /* The first family's revisit can drop the last subscriber, which retires the querier,
                 * unless it is kept for a second after its last query. */
                if (sq->retired)
                        return;

                r = mdns_querier_revisit_cache(sq, af);
                if (r < 0)
                        log_warning_errno(r, "Failed to revisit cache for %s, ignoring: %m",
                                          af_to_ipv4_ipv6(af));
        }
}

static void mdns_querier_query_complete(DnsQuery *q) {
        _cleanup_(dns_service_querier_unrefp) DnsServiceQuerier *sq = NULL;
        _cleanup_(dns_query_freep) DnsQuery *query = q;

        assert(query);
        assert(query->manager);

        sq = dns_service_querier_ref(ASSERT_PTR(query->service_querier_request));

        if (query->state != DNS_TRANSACTION_SUCCESS)
                return;

        mdns_querier_revisit_cache_family(sq, AF_UNSPEC);
}

/* Free the query in flight, and with it any transaction nobody else waits on. Nothing is lost: the
 * cache still takes in every mDNS response, including the answers to a query already sent. */
static void mdns_querier_drop_query(DnsServiceQuerier *sq) {
        assert(sq);

        if (!sq->in_flight_query)
                return;

        /* We may be inside the query's completion handler, which owns the query until it returns:
         * a failed notify there can drop the last subscriber and get us here. */
        if (!DNS_TRANSACTION_IS_LIVE(sq->in_flight_query->state))
                return;

        sq->in_flight_query = dns_query_free(sq->in_flight_query);
}

/* Called by dns_query_free(): forget the query if it is the one in flight. */
void dns_service_querier_forget_query(DnsServiceQuerier *sq, DnsQuery *q) {
        assert(q);

        if (sq && sq->in_flight_query == q)
                sq->in_flight_query = NULL;
}

/* The connection of the querier's only subscriber, to name the client its queries are for. NULL with
 * several subscribers, as a query then asks on behalf of all of them, or with none. */
sd_varlink* dns_service_querier_sole_client(const DnsServiceQuerier *sq) {
        if (!sq || !sq->subscribers || sq->subscribers->subscribers_next)
                return NULL;

        return sq->subscribers->link;
}

/* The flags the querier's queries go out with. sq->flags stays as it is: it is part of the querier's
 * identity. The queries skip our own zone: the querier reads only the cache, and on a scope where we
 * publish the type the zone would answer, keeping the question off the network. With cache_ok, a
 * query may be answered from the cache, which is how a fresh querier serves its first subscriber
 * what is already cached. */
uint64_t mdns_querier_query_flags(DnsServiceQuerier *sq, bool cache_ok) {
        assert(sq);

        return sq->flags | SD_RESOLVED_QUERY_CONTINUOUS | SD_RESOLVED_NO_ZONE |
                (cache_ok ? 0 : SD_RESOLVED_NO_CACHE);
}

/* Whether a transaction for the querier's question is pending on a scope the querier covers, e.g. one
 * that a query answered from another scope's cache left behind: it goes out all the same. */
static bool mdns_querier_question_pending(DnsServiceQuerier *sq) {
        assert(sq);

        LIST_FOREACH(scopes, scope, sq->manager->dns_scopes) {
                DnsTransaction *first;

                if (scope->protocol != DNS_PROTOCOL_MDNS ||
                    !dns_service_querier_covers_ifindex(sq, dns_scope_ifindex(scope)))
                        continue;

                first = hashmap_get(scope->transactions_by_key, sq->key);
                LIST_FOREACH(transactions_by_key, t, first)
                        if (t->state == DNS_TRANSACTION_PENDING)
                                return true;
        }

        return false;
}

/* Ask the querier's browse question once: each answer received revisits the querier, and so does the
 * query's successful completion. At most one such query in flight per querier: one still pending when
 * the next is due is superseded. */
static int mdns_querier_send_question(DnsServiceQuerier *sq, bool cache_ok) {
        _cleanup_(dns_service_querier_unrefp) DnsServiceQuerier *pin = NULL;
        _cleanup_(dns_query_freep) DnsQuery *q = NULL;
        int r;

        /* dns_query_go() can run a completion handler that drops the last subscriber, and sq is
         * still used after it. */
        pin = dns_service_querier_ref(ASSERT_PTR(sq));

        r = dns_query_new(
                        sq->manager,
                        &q,
                        sq->question_utf8,
                        sq->question_idna,
                        /* question_bypass= */ NULL,
                        sq->ifindex,
                        mdns_querier_query_flags(sq, cache_ok));
        if (r < 0)
                return r;

        /* Drop the old query before starting the new one, which would otherwise join its pending
         * transaction and send nothing. */
        mdns_querier_drop_query(sq);

        q->complete = mdns_querier_query_complete;
        q->service_querier_request = dns_service_querier_ref(sq);

        /* Track the query before starting it: dns_query_go() can complete it synchronously, and
         * the completion handler then frees it and clears this field. */
        sq->in_flight_query = TAKE_PTR(q);

        r = dns_query_go(sq->in_flight_query);
        if (r < 0) {
                sq->in_flight_query = dns_query_free(sq->in_flight_query);
                return r;
        }

        /* Stamp the one-second floor if the question goes out: if the query is still in flight (a
         * resolver hook holding it mostly lets it through), or if the cache answered it on one scope,
         * completing it inside dns_query_go(), while another scope still sends it. Not if the caches
         * answered it everywhere: nothing was sent. The stamp is the loop's time, which the
         * schedule's timers count from, so that the schedule's next query never finds the floor
         * closed by its own last one. */
        if (sq->in_flight_query || mdns_querier_question_pending(sq))
                assert_se(sd_event_now(sq->manager->event, CLOCK_BOOTTIME, &sq->last_wire_query_usec) >= 0);

        return 0;
}

/* RFC 6762 section 8.1 calls at least a second between repetitions of the same question the normal
 * rule. The ladder, the schedule and a joining subscriber simply skip their query, since the one
 * just sent asked the same thing. */
static bool mdns_querier_may_query_now(DnsServiceQuerier *sq) {
        assert(sq);

        return sq->last_wire_query_usec == 0 ||
                now(CLOCK_BOOTTIME) >= usec_add(sq->last_wire_query_usec, USEC_PER_SEC);
}

/* One RFC 6762 section 5.2 re-confirmation ladder per querier, run against the soonest expiry: each
 * rung re-issues the browse question, which every publisher whose cached record is past half its
 * TTL answers (section 7.1). */
void mdns_querier_run_maintenance(DnsServiceQuerier *sq) {
        _cleanup_(dns_service_querier_unrefp) DnsServiceQuerier *pin = NULL;
        int r;

        /* A revisit can drop the last subscriber, and with it the last reference. */
        pin = dns_service_querier_ref(ASSERT_PTR(sq));

        /* Terminal rung: the soonest expiry has passed. Reconcile with the cache, pruning the expired
         * records and reporting them removed, and start the ladder over. */
        if (sq->rr_ttl_state == DNS_RECORD_TTL_STATE_100_PERCENT) {
                sq->rr_ttl_state = DNS_RECORD_TTL_STATE_80_PERCENT;
                mdns_querier_revisit_cache_family(sq, AF_UNSPEC);

                /* A successful revisit re-armed the ladder already; this covers a failed one, so
                 * that the ladder keeps running, also for a querier kept without subscribers that
                 * one rejoins. A retired querier's ladder stays disarmed. */
                mdns_querier_schedule_maintenance(sq);

                return;
        }

        /* Advance the ladder and re-issue the question. Errors are only logged: failing the
         * handler would make sd-event disable the timer for good. */
        DnssdDiscoveredService *soonest = mdns_querier_soonest_service(sq);
        sq->rr_ttl_state = soonest ?
                mdns_maintenance_next_state(mdns_maintenance_span(soonest->rr), sq->rr_ttl_state) :
                sq->rr_ttl_state + 1;

        mdns_querier_schedule_maintenance(sq);

        /* A querier kept for a second after its last subscriber left (its retire timer is armed until
         * one joins) asks nothing: nobody listens for the answers (RFC 6762 section 5.2). The ladder
         * stays armed for a subscriber that rejoins. */
        if (sq->retire_event)
                return;

        /* The one-second floor: the ladder and the continuous schedule run on independent timers and
         * can fire within a second of each other, and the query just sent re-confirms the records too. */
        if (!mdns_querier_may_query_now(sq)) {
                log_debug("Browse question was just asked, skipping the maintenance query.");
                return;
        }

        r = mdns_querier_send_question(sq, /* cache_ok= */ false);
        if (r < 0)
                log_warning_errno(r, "Failed to send mDNS maintenance query, ignoring: %m");
}

static int on_mdns_querier_maintenance(sd_event_source *s, uint64_t usec, void *userdata) {
        mdns_querier_run_maintenance(userdata);
        return 0;
}

/* (Re)arm the querier's single re-confirmation ladder against the soonest-expiring
 * discovered service. Disables the timer when no services remain or the querier is retired. */
static void mdns_querier_schedule_maintenance(DnsServiceQuerier *sq) {
        DnssdDiscoveredService *soonest;
        usec_t next_time = 0;
        int r;

        assert(sq);

        soonest = mdns_querier_soonest_service(sq);
        if (!soonest || sq->retired) {
                sq->maintenance_event = sd_event_source_disable_unref(sq->maintenance_event);
                return;
        }

        /* A new soonest expiry starts the ladder over. For the same one, a rung still armed stays as it
         * is: arming it again would roll new jitter, or skip it once its nominal time has passed. */
        if (soonest->until != sq->maintenance_until) {
                sq->maintenance_until = soonest->until;
                sq->rr_ttl_state = DNS_RECORD_TTL_STATE_80_PERCENT;
        } else if (sd_event_source_get_enabled(sq->maintenance_event, /* ret= */ NULL) > 0)
                return;

        /* A cached goodbye (TTL 0 on the wire, 1 in the cache, RFC 6762 section 10.1) only gets the
         * terminal expiry check, not a re-confirmation query: its publisher has withdrawn it. */
        if (soonest->rr->ttl <= 1)
                sq->rr_ttl_state = DNS_RECORD_TTL_STATE_100_PERCENT;

        usec_t span = mdns_maintenance_span(soonest->rr);
        usec_t usec = now(CLOCK_BOOTTIME);

        /* Skip the rungs whose time has already passed (e.g. for a service discovered late in its
         * lifetime, or a lingering expired one). */
        while (sq->rr_ttl_state < _DNS_RECORD_TTL_STATE_MAX) {
                next_time = mdns_maintenance_next_time(soonest->until, span, sq->rr_ttl_state);
                if (next_time >= usec)
                        break;

                sq->rr_ttl_state = mdns_maintenance_next_state(span, sq->rr_ttl_state);
        }

        if (next_time < usec) {
                /* At or past the expiry already: check again shortly, so that the terminal rung
                 * prunes the record from the cache and reports the removal. */
                next_time = usec_add(usec, USEC_PER_SEC);
                sq->rr_ttl_state = DNS_RECORD_TTL_STATE_100_PERCENT;
        }

        /* The 2% jitter keeps the hosts on a link from sending their RFC 6762 section 5.2
         * re-confirmation queries at once. The terminal rung is our own expiry check, not a query, so
         * arming it past the expiry would only delay the removal. */
        usec_t jitter = sq->rr_ttl_state == DNS_RECORD_TTL_STATE_100_PERCENT ?
                0 : mdns_maintenance_jitter(span);

        r = event_reset_time(
                        sq->manager->event,
                        &sq->maintenance_event,
                        CLOCK_BOOTTIME,
                        usec_add(next_time, jitter),
                        /* accuracy= */ 0,
                        on_mdns_querier_maintenance,
                        sq,
                        /* priority= */ 0,
                        "mdns-querier-maintenance",
                        /* force_reset= */ true);
        if (r < 0)
                log_warning_errno(r, "Failed to schedule mDNS maintenance query, ignoring: %m");
}

int dns_add_new_service(
                DnsServiceQuerier *sq,
                DnsResourceRecord *rr,
                int owner_family,
                int ifindex,
                usec_t until) {

        _cleanup_(dnssd_discovered_service_freep) DnssdDiscoveredService *s = NULL;

        assert(sq);
        assert(rr);

        s = new(DnssdDiscoveredService, 1);
        if (!s)
                return -ENOMEM;

        *s = (DnssdDiscoveredService) {
                .rr = dns_resource_record_copy(rr),
                .family = owner_family,
                .ifindex = ifindex,
                .until = until,
        };
        if (!s->rr)
                return -ENOMEM;

        LIST_PREPEND(dns_services, sq->dns_services, s);
        TAKE_PTR(s);

        return 0;
}

void dns_remove_service(DnsServiceQuerier *sq, DnssdDiscoveredService *service) {
        assert(sq);
        assert(service);

        LIST_REMOVE(dns_services, sq->dns_services, service);
        dnssd_discovered_service_free(service);
}

static DnssdDiscoveredService* dnssd_discovered_service_free(DnssdDiscoveredService *service) {
        if (!service)
                return NULL;

        service->rr = dns_resource_record_unref(service->rr);

        return mfree(service);
}

static void mdns_service_update(DnssdDiscoveredService *service, DnsResourceRecord *rr, usec_t until) {
        assert(service);
        assert(rr);

        service->until = until;
        service->rr->ttl = rr->ttl;
}

static int mdns_answer_item_ifindex(DnsServiceQuerier *sq, DnsAnswerItem *item) {
        assert(sq);
        assert(item);

        return item->ifindex > 0 ? item->ifindex : sq->ifindex;
}

/* Whether the querier covers the given link. A querier with ifindex 0 covers all links, and the
 * caller passes 0 to mean any link. */
static bool dns_service_querier_covers_ifindex(DnsServiceQuerier *sq, int ifindex) {
        assert(sq);

        return ifindex <= 0 || sq->ifindex == 0 || sq->ifindex == ifindex;
}

static int dns_service_matches(
                DnssdDiscoveredService *service,
                DnsResourceRecord *rr,
                int owner_family,
                int ifindex) {

        int r;

        assert(service);
        assert(rr);

        r = dns_resource_record_equal(service->rr, rr);
        if (r <= 0)
                return r;

        return service->family == owner_family && service->ifindex == ifindex;
}

int dns_service_match_and_update(
                DnssdDiscoveredService *services,
                DnsResourceRecord *rr,
                int owner_family,
                int ifindex,
                usec_t until) {

        int r;

        /* Find the discovered service matching the record, owner family and ifindex, and take the
         * cache's expiry for it even if shorter: the ladder is armed off it, and a re-announcement
         * may lower the TTL, or a goodbye cut it to a second. Returns positive if found, zero
         * otherwise. */

        LIST_FOREACH(dns_services, service, services) {
                r = dns_service_matches(service, rr, owner_family, ifindex);
                if (r < 0)
                        return r;
                if (r == 0)
                        continue;

                if (service->until != until)
                        mdns_service_update(service, rr, until);

                return 1;
        }

        return 0;
}

int mdns_answer_contains_service(
                DnsServiceQuerier *sq,
                DnsAnswer *answer,
                DnssdDiscoveredService *service) {

        DnsAnswerItem *item;
        int r;

        assert(sq);
        assert(service);

        DNS_ANSWER_FOREACH_ITEM(item, answer) {
                r = dns_service_matches(
                                service,
                                item->rr,
                                service->family,
                                mdns_answer_item_ifindex(sq, item));
                if (r < 0)
                        return r;
                if (r > 0)
                        return 1;
        }

        return 0;
}

/* Revisit the queriers covering 'ifindex' (0: all) for 'family' (AF_UNSPEC: both) and, if 'match'
 * is given, only those whose question it answers. The registry holds no reference, and a revisit
 * can drop a querier's last subscriber, so each querier is pinned across its revisit. */
static void mdns_queriers_revisit(Manager *m, int family, int ifindex, DnsAnswer *match) {
        DnsServiceQuerier *sq;
        int r;

        assert(m);

        HASHMAP_FOREACH(sq, m->dns_service_queriers) {
                if (!dns_service_querier_covers_ifindex(sq, ifindex))
                        continue;

                if (match) {
                        r = dns_answer_match_key(match, sq->key, /* ret_flags= */ NULL);
                        if (r < 0) {
                                log_warning_errno(r, "Failed to match answer to a querier, ignoring: %m");
                                continue;
                        }
                        if (r == 0)
                                continue;
                }

                _cleanup_(dns_service_querier_unrefp) DnsServiceQuerier *pin =
                        dns_service_querier_ref(sq);

                mdns_querier_revisit_cache_family(pin, family);
        }
}

void dns_browse_services_purge(Manager *m, int family) {
        DnsServiceQuerier *sq;
        int r;

        /* Called after caches are flushed: report the removals, and stop the continuous queries until
         * dns_browse_services_restart() starts them again. */
        assert(m);

        HASHMAP_FOREACH(sq, m->dns_service_queriers) {
                r = sd_event_source_set_enabled(sq->schedule_event, SD_EVENT_OFF);
                if (r < 0)
                        log_warning_errno(r, "Failed to stop the continuous browse query, ignoring: %m");
        }

        mdns_queriers_revisit(m, family, /* ifindex= */ 0, /* match= */ NULL);
}

/* A goodbye's records have left the scope's cache: report them removed. */
void mdns_queriers_notify_goodbye(DnsScope *scope) {
        assert(scope);
        assert(scope->manager);

        mdns_queriers_revisit(scope->manager, scope->family, /* ifindex= */ 0, /* match= */ NULL);
}

/* Fail a subscription and drop it. If even the error cannot be queued, the client is not reading:
 * close its connection, so that it does not wait on a call that has ended. */
void dns_service_browser_fail(Manager *m, sd_varlink *link, int error) {
        _cleanup_(sd_varlink_unrefp) sd_varlink *pin = sd_varlink_ref(ASSERT_PTR(link));

        assert(m);

        dns_unsubscribe_browse_service(m, pin);

        /* sd_varlink_error_errno() returns the error it was given even when it queued the reply, so
         * ask the connection whether the call is still open. */
        (void) sd_varlink_error_errno(pin, error);
        if (sd_varlink_wants_reply(pin) > 0)
                (void) sd_varlink_close(pin);
}

int mdns_manage_services_answer(DnsServiceQuerier *sq, DnsAnswer *answer, int owner_family) {
        _cleanup_(dns_service_querier_unrefp) DnsServiceQuerier *pin = NULL;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *array = NULL;
        DnsAnswerItem *item;
        int r;

        assert(sq);

        /* Pin the querier: a failed notify below unregisters its subscriber, and the last one going
         * would free it. */
        pin = dns_service_querier_ref(sq);

        /* Check for new service added */
        DNS_ANSWER_FOREACH_ITEM(item, answer) {
                int ifindex = mdns_answer_item_ifindex(sq, item);

                r = dns_service_match_and_update(sq->dns_services, item->rr, owner_family, ifindex,
                                                 item->until);
                if (r < 0) {
                        log_debug_errno(r, "Failed to match DNS service: %m");
                        goto finish;
                }
                if (r > 0)
                        continue;

                r = browse_service_update_append(
                                &array, item->rr, owner_family, ifindex, BROWSE_SERVICE_UPDATE_ADDED);
                if (r < 0) {
                        log_debug_errno(r, "Failed to append 'added' service event: %m");
                        goto finish;
                }
                if (r == 0)
                        continue;

                r = dns_add_new_service(sq, item->rr, owner_family, ifindex, item->until);
                if (r < 0) {
                        log_debug_errno(r, "Failed to add new DNS service: %m");
                        goto finish;
                }
        }

        /* Check for services removed */
        LIST_FOREACH(dns_services, service, sq->dns_services) {
                if (service->family != owner_family)
                        continue;

                r = mdns_answer_contains_service(sq, answer, service);
                if (r < 0) {
                        log_debug_errno(r, "Failed to match DNS answer against service list: %m");
                        goto finish;
                }
                if (r > 0)
                        continue;

                r = browse_service_update_append(
                                &array, service->rr, owner_family, service->ifindex,
                                BROWSE_SERVICE_UPDATE_REMOVED);
                if (r < 0) {
                        log_debug_errno(r, "Failed to append 'removed' service event: %m");
                        goto finish;
                }

                dns_remove_service(sq, service);
        }

        /* Re-arm the ladder once, for the reconciled list. */
        mdns_querier_schedule_maintenance(sq);

        /* A subscriber we fail to notify has missed changes that are already applied to the shared
         * list and will not be reported again: fail its call and unregister it, so that it
         * resubscribes for a fresh snapshot, and carry on with the others. */
        LIST_FOREACH(subscribers, sb, sq->subscribers) {
                r = browse_service_notify(sb->link, array);
                if (r < 0) {
                        log_debug_errno(r,
                                        "Failed to notify a browse subscriber, dropping it: %m");
                        dns_service_browser_fail(sq->manager, sb->link, r);
                }
        }

        return 0;

finish:
        /* The events of this batch are lost, so fail every subscription; the clients resubscribe
         * and get a fresh snapshot. */
        LIST_FOREACH(subscribers, sb, sq->subscribers)
                dns_service_browser_fail(sq->manager, sb->link, r);

        return r;
}

static int mdns_querier_revisit_cache(DnsServiceQuerier *sq, int owner_family) {
        int r;

        assert(sq);
        assert(sq->manager);

        /* Combine the cached answers of all matching scopes and reconcile once: removals are found
         * by diffing the list against the answer, so reconciling per scope would remove instances
         * seen on other links and add them back. With no matching scope the answer is empty, and
         * everything still listed for this family is removed. */
        _cleanup_(dns_answer_unrefp) DnsAnswer *combined = NULL;

        LIST_FOREACH(scopes, scope, sq->manager->dns_scopes) {
                _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;
                DnsAnswerItem *item;

                if (scope->protocol != DNS_PROTOCOL_MDNS)
                        continue;

                if (scope->family != owner_family)
                        continue;

                if (!dns_service_querier_covers_ifindex(sq, dns_scope_ifindex(scope)))
                        continue;

                dns_cache_prune(&scope->cache);

                r = dns_cache_lookup(
                                &scope->cache,
                                sq->key,
                                sq->flags,
                                /* ret_rcode= */ NULL,
                                &answer,
                                /* ret_full_packet= */ NULL,
                                /* ret_query_flags= */ NULL,
                                /* ret_dnssec_result= */ NULL);
                if (r < 0)
                        return log_debug_errno(r,
                                               "Failed to look up cache for the browse key on scope %s: %m",
                                               dns_scope_ifname(scope) ?: "global");

                /* Merge preserving each item's ifindex, flags, rrsig and cache expiry:
                 * dns_answer_extend() would reset 'until' to USEC_INFINITY, which the ladder is
                 * armed off. */
                DNS_ANSWER_FOREACH_ITEM(item, answer) {
                        r = dns_answer_add_extend_full(&combined, item->rr, item->ifindex,
                                                       item->flags, item->rrsig, item->until);
                        if (r < 0)
                                return log_debug_errno(r,
                                                       "Failed to merge cache answer from scope %s: %m",
                                                       dns_scope_ifname(scope) ?: "global");
                }
        }

        return mdns_manage_services_answer(sq, combined, owner_family);
}

/* Revisit the queriers whose question matches an answer received on the scope. */
void mdns_queriers_notify_answer(DnsScope *scope, DnsAnswer *answer, int owner_family) {
        assert(scope);
        assert(scope->manager);

        if (!answer)
                return;

        mdns_queriers_revisit(scope->manager, owner_family, dns_scope_ifindex(scope), answer);
}

static int on_mdns_querier_next_query(sd_event_source *s, uint64_t usec, void *userdata) {
        _cleanup_(dns_service_querier_unrefp) DnsServiceQuerier *sq = NULL;
        bool first;
        int r;

        sq = dns_service_querier_ref(ASSERT_PTR(userdata));

        /* Re-arm before querying, and never fail the handler, which would make sd-event disable
         * the source: a failed query then costs one interval rather than the subscription. */
        first = !sq->initial_query_done;
        sq->initial_query_done = true;
        sq->delay = mdns_calculate_next_query_delay(sq->delay);

        r = event_reset_time_relative(
                        sq->manager->event,
                        &sq->schedule_event,
                        CLOCK_BOOTTIME,
                        sq->delay,
                        /* accuracy= */ 0,
                        on_mdns_querier_next_query,
                        sq,
                        /* priority= */ 0,
                        "mdns-next-query-schedule",
                        /* force_reset= */ true);
        if (r < 0)
                log_warning_errno(r, "Failed to schedule next continuous browse query, ignoring: %m");

        /* A querier kept for a second after its last subscriber left (its retire timer is armed until
         * one joins) asks nothing: nobody listens for the answers (RFC 6762 section 5.2). The schedule
         * stays armed for a subscriber that rejoins. */
        if (sq->retire_event)
                return 0;

        /* Only the schedule's first query may be answered from the cache; the later ones are meant
         * for the network. Skipping one for the one-second floor costs nothing, as the backoff has
         * advanced. */
        if (!mdns_querier_may_query_now(sq)) {
                log_debug("Browse question was just asked, skipping this scheduled query.");
                return 0;
        }

        r = mdns_querier_send_question(sq, /* cache_ok= */ first);
        if (r < 0)
                log_warning_errno(r, "Failed to send continuous browse query, ignoring: %m");

        return 0;
}

/* RFC 6762 section 5.2: "To avoid accidental synchronization when, for some reason, multiple clients
 * begin querying at exactly the same moment (e.g., because of some common external trigger event), a
 * Multicast DNS querier SHOULD also delay the first query of the series by a randomly chosen amount
 * in the range 20-120 ms." The timer gets a millisecond's accuracy for that. */
static usec_t mdns_first_query_delay(void) {
        return 20 * USEC_PER_MSEC + random_u64_range(100 * USEC_PER_MSEC);
}

/* Restart the continuous query after the first query's random delay, and begin the RFC 6762 section
 * 5.2 backoff anew. */
static void mdns_querier_restart_schedule(DnsServiceQuerier *sq) {
        int r;

        assert(sq);

        sq->delay = 0;
        sq->initial_query_done = false;

        r = event_reset_time_relative(
                        sq->manager->event,
                        &sq->schedule_event,
                        CLOCK_BOOTTIME,
                        mdns_first_query_delay(),
                        USEC_PER_MSEC,
                        on_mdns_querier_next_query,
                        sq,
                        /* priority= */ 0,
                        "mdns-next-query-schedule",
                        /* force_reset= */ true);
        if (r < 0)
                log_warning_errno(r, "Failed to restart continuous browse query, ignoring: %m");
}

/* Re-ask the browse questions, restarting their section 5.2 backoff. */
void dns_browse_services_restart(Manager *m) {
        DnsServiceQuerier *sq;

        assert(m);

        HASHMAP_FOREACH(sq, m->dns_service_queriers)
                mdns_querier_restart_schedule(sq);
}

static void dns_service_querier_hash_func(const DnsServiceQuerier *sq, struct siphash *state) {
        assert(sq);

        dns_resource_key_hash_func(sq->key, state);
        siphash24_compress_typesafe(sq->ifindex, state);
        siphash24_compress_typesafe(sq->flags, state);
}

static int dns_service_querier_compare_func(const DnsServiceQuerier *a, const DnsServiceQuerier *b) {
        int r;

        assert(a);
        assert(b);

        r = dns_resource_key_compare_func(a->key, b->key);
        if (r != 0)
                return r;

        r = CMP(a->ifindex, b->ifindex);
        if (r != 0)
                return r;

        return CMP(a->flags, b->flags);
}

/* The browsers map owns its entries: freeing the map at manager teardown frees them, while
 * hashmap_remove(), which dns_unsubscribe_browse_service() uses, hands the browser back instead. */
DEFINE_PRIVATE_HASH_OPS_WITH_VALUE_DESTRUCTOR(
                dns_service_browser_hash_ops,
                void,
                trivial_hash_func,
                trivial_compare_func,
                DnsServiceBrowser,
                dns_service_browser_free);

static void dns_service_querier_stop(DnsServiceQuerier *sq);

/* The registry holds no references of its own. Freeing it, at manager teardown, drops the one a
 * querier's retire timer holds until a second after its last query, and stops that querier. */
static void dns_service_querier_let_go(DnsServiceQuerier *sq) {
        if (!sq || !sq->retire_event)
                return;

        sq->retire_event = sd_event_source_disable_unref(sq->retire_event);
        dns_service_querier_stop(sq);
        dns_service_querier_unref(sq);
}

DEFINE_PRIVATE_HASH_OPS_WITH_VALUE_DESTRUCTOR(
                dns_service_querier_hash_ops,
                DnsServiceQuerier,
                dns_service_querier_hash_func,
                dns_service_querier_compare_func,
                DnsServiceQuerier,
                dns_service_querier_let_go);

/* Bring a subscriber that joined an already-running querier up to speed: synthesize "added" events
 * for everything discovered so far, mirroring what a first cache-served query would have yielded. */
static int dns_service_browser_send_snapshot(DnsServiceBrowser *sb) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *array = NULL;
        int r;

        assert(sb);
        assert(sb->querier);

        LIST_FOREACH(dns_services, service, sb->querier->dns_services) {
                r = browse_service_update_append(
                                &array, service->rr, service->family, service->ifindex,
                                BROWSE_SERVICE_UPDATE_ADDED);
                if (r < 0)
                        return r;
        }

        return browse_service_notify(sb->link, array);
}

static int dns_service_querier_new(
                Manager *m,
                DnsQuestion *question_utf8,
                DnsQuestion *question_idna,
                int ifindex,
                uint64_t flags,
                DnsServiceQuerier **ret) {

        _cleanup_(dns_service_querier_unrefp) DnsServiceQuerier *sq = NULL;
        int r;

        assert(m);
        assert(question_utf8);
        assert(question_idna);
        assert(ret);

        sq = new(DnsServiceQuerier, 1);
        if (!sq)
                return log_oom();

        *sq = (DnsServiceQuerier) {
                .n_ref = 1,
                .manager = m,
                .question_utf8 = dns_question_ref(question_utf8),
                .question_idna = dns_question_ref(question_idna),
                .key = dns_resource_key_ref(dns_question_first_key(question_utf8)),
                .ifindex = ifindex,
                .flags = flags,
        };

        r = event_reset_time_relative(
                        m->event,
                        &sq->schedule_event,
                        CLOCK_BOOTTIME,
                        mdns_first_query_delay(),
                        USEC_PER_MSEC,
                        on_mdns_querier_next_query,
                        sq,
                        /* priority= */ 0,
                        "mdns-next-query-schedule",
                        /* force_reset= */ true);
        if (r < 0)
                return log_error_errno(r, "Failed to arm the continuous browse query timer: %m");

        *ret = TAKE_PTR(sq);
        return 0;
}

/* Stop the querier for good: its schedule and ladder timers, and the query in flight. A completion
 * handler still running holds its own reference, and finds the querier retired. */
static void dns_service_querier_stop(DnsServiceQuerier *sq) {
        assert(sq);

        sq->retired = true;
        sq->schedule_event = sd_event_source_disable_unref(sq->schedule_event);
        sq->maintenance_event = sd_event_source_disable_unref(sq->maintenance_event);

        /* A query in flight holds a reference that would keep the orphaned querier alive until
         * the query completed on its own. */
        mdns_querier_drop_query(sq);
}

/* Take the querier out of service: it leaves the registry and stops. */
static void dns_service_querier_retire(DnsServiceQuerier *sq) {
        assert(sq);

        hashmap_remove(sq->manager->dns_service_queriers, sq);
        dns_service_querier_stop(sq);
}

static int on_dns_service_querier_retire(sd_event_source *s, uint64_t usec, void *userdata) {
        DnsServiceQuerier *sq = ASSERT_PTR(userdata);

        /* A subscriber joining cancels this timer, so nobody is left. */
        assert(!sq->subscribers);

        sq->retire_event = sd_event_source_disable_unref(sq->retire_event);
        dns_service_querier_retire(sq);

        /* Drop the reference the timer held. */
        dns_service_querier_unref(sq);
        return 0;
}

/* Keep a querier whose last subscriber is leaving until its one-second floor is over (see
 * mdns_querier_may_query_now()): a client that subscribes and leaves in a loop would otherwise get a
 * new querier, and a new query, each time. The timer holds a reference until then. */
static void dns_service_querier_retain(DnsServiceQuerier *sq) {
        int r;

        assert(sq);

        if (sq->retire_event || mdns_querier_may_query_now(sq))
                return;

        r = event_reset_time(
                        sq->manager->event,
                        &sq->retire_event,
                        CLOCK_BOOTTIME,
                        usec_add(sq->last_wire_query_usec, USEC_PER_SEC),
                        /* accuracy= */ 0,
                        on_dns_service_querier_retire,
                        sq,
                        /* priority= */ 0,
                        "dns-service-querier-retire",
                        /* force_reset= */ true);
        if (r < 0) {
                log_debug_errno(r, "Failed to arm the browse querier's retire timer, retiring it now: %m");
                return;
        }

        dns_service_querier_ref(sq);
}

/* Detach a subscriber. When the last one goes, the querier is retired, unless it is kept until a
 * second after its last query (see dns_service_querier_retain()). */
static void dns_service_querier_detach(DnsServiceQuerier *sq, DnsServiceBrowser *sb) {
        assert(sq);
        assert(sb);

        LIST_REMOVE(subscribers, sq->subscribers, sb);

        if (sq->subscribers || sq->retire_event)
                return;

        dns_service_querier_retire(sq);
}

/* Ask once more for a subscriber that joined a running querier: the snapshot can miss instances, and
 * the next scheduled query may be an hour away. Ask the network, not the cache, which the snapshot
 * already served: a query that the caches answer on some scopes would still close the one-second
 * floor for all of them, and hold back the re-confirmation of what the others list. Leave the shared
 * RFC 6762 section 5.2 backoff alone. */
void mdns_querier_ask_for_joiner(DnsServiceQuerier *sq) {
        int r;

        assert(sq);

        /* Not before the series' first query, which waits a random 20-120 ms so that hosts with a
         * common trigger do not all ask at once (see mdns_first_query_delay()): it serves this
         * subscriber too. */
        if (sq->delay == 0 && sd_event_source_get_enabled(sq->schedule_event, /* ret= */ NULL) > 0)
                return;

        /* Not while a query is in flight: its answers reach this subscriber too, and a client
         * subscribing in a loop must not keep superseding it. */
        if (sq->in_flight_query) {
                log_debug("Browse query in flight, serving the joining subscriber from it.");
                return;
        }

        /* The one-second floor matters most here: any unprivileged client can subscribe at will,
         * and with nothing cached every subscription would query. */
        if (!mdns_querier_may_query_now(sq)) {
                log_debug("Browse question was just asked, serving the joining subscriber from that.");
                return;
        }

        r = mdns_querier_send_question(sq, /* cache_ok= */ false);
        if (r < 0)
                log_warning_errno(r, "Failed to query for a joining subscriber, ignoring: %m");
}

int dns_subscribe_browse_service(
                Manager *m,
                sd_varlink *link,
                const char *domain,
                const char *type,
                int ifindex,
                uint64_t flags) {

        _cleanup_(dns_service_querier_unrefp) DnsServiceQuerier *sq = NULL;
        _cleanup_(dns_service_browser_freep) DnsServiceBrowser *sb = NULL;
        _cleanup_(dns_question_unrefp) DnsQuestion *question_idna = NULL, *question_utf8 = NULL;
        int r;

        assert(m);
        assert(link);
        assert(ifindex >= 0);

        /* Refuse multiple requests. */
        if (hashmap_contains(m->dns_service_browsers, link))
                return -EBUSY;

        if (ifindex == 0)
                log_debug("BrowseServices: browsing all mDNS interfaces");

        if (isempty(type))
                type = NULL;
        else if (!dnssd_srv_type_is_valid(type))
                return sd_varlink_error_invalid_parameter_name(link, "type");

        if (isempty(domain))
                domain = "local";
        else {
                r = dns_name_is_valid(domain);
                if (r < 0)
                        return r;
                if (r == 0)
                        return sd_varlink_error_invalid_parameter_name(link, "domain");
        }

        /* A domain enumeration (RFC 6763 section 11) answers with domains rather than services, so a
         * browse for one would never report anything. */
        if (!type)
                FOREACH_STRING(prefix, "b._dns-sd._udp", "db._dns-sd._udp", "r._dns-sd._udp",
                               "dr._dns-sd._udp", "lb._dns-sd._udp") {
                        r = dns_name_startswith(domain, prefix);
                        if (r < 0)
                                return r;
                        if (r > 0)
                                return sd_varlink_error_invalid_parameter_name(link, "domain");
                }

        /* Only mDNS continuous querying is currently supported. See RFC 6762 */
        if (!FLAGS_SET(flags, SD_RESOLVED_MDNS))
                return -EINVAL;

        /* The flags are part of the querier's identity, and clients asking the same question must
         * share a querier, so keep only those that change what an mDNS browse sees: NO_NETWORK (cache
         * only) and NO_SYNTHESIZE (static records at the browse name), besides the mDNS family bits,
         * which are always both set (see above). NO_ZONE changes nothing, as the queries skip our
         * own zone anyway (see mdns_querier_query_flags()). NO_CACHE is decided per query. NO_STALE
         * would make a cache revisit miss the whole key over one lapsed instance and report all the
         * others as removed; the mDNS cache serves nothing stale anyway. */
        flags &= SD_RESOLVED_MDNS_IPV4 | SD_RESOLVED_MDNS_IPV6 |
                SD_RESOLVED_NO_NETWORK | SD_RESOLVED_NO_SYNTHESIZE;

        /* Without a type the question is PTR <domain>, so 'domain' can carry the full browse name.
         * RFC 6763 section 9 service type enumeration is asked that way, as _services._dns-sd._udp.<domain>,
         * which 'type' would refuse. */
        r = dns_question_new_service_pointer(
                        &question_utf8, type, domain, /* convert_idna= */ false);
        if (r < 0)
                return log_error_errno(r, "Failed to create DNS question for UTF8 version: %m");

        /* One querier per browse question: if somebody is asking this already, join them instead of
         * multicasting the same question a second time. */
        DnsServiceQuerier *shared = hashmap_get(
                        m->dns_service_queriers,
                        &(DnsServiceQuerier) {
                                .key = dns_question_first_key(question_utf8),
                                .ifindex = ifindex,
                                .flags = flags,
                        });
        if (shared) {
                char key_str[DNS_RESOURCE_KEY_STRING_MAX];

                sq = dns_service_querier_ref(shared);

                log_debug("Joining existing browse querier for %s.",
                          dns_resource_key_to_string(sq->key, key_str, sizeof key_str));
        } else {
                r = dns_question_new_service_pointer(
                                &question_idna, type, domain, /* convert_idna= */ true);
                if (r < 0)
                        return log_error_errno(r, "Failed to create DNS question for IDNA version: %m");

                r = dns_service_querier_new(m, question_utf8, question_idna, ifindex, flags, &sq);
                if (r < 0)
                        return r;
        }

        /* Subscribe first, register afterwards: once the subscriber is in, any failure unwinds through
         * dns_service_browser_free() and dns_service_querier_detach(), whose registry removal is a
         * no-op for a querier never inserted. */
        sb = new(DnsServiceBrowser, 1);
        if (!sb)
                return log_oom();

        *sb = (DnsServiceBrowser) {
                .link = sd_varlink_ref(link),
                .querier = dns_service_querier_ref(sq),
        };

        LIST_PREPEND(subscribers, sq->subscribers, sb);

        /* A querier kept after its last subscriber left serves this subscriber now. */
        if (sq->retire_event) {
                sq->retire_event = sd_event_source_disable_unref(sq->retire_event);
                dns_service_querier_unref(sq);
        }

        if (!shared) {
                r = hashmap_ensure_put(&m->dns_service_queriers, &dns_service_querier_hash_ops, sq, sq);
                if (r < 0)
                        return log_error_errno(r, "Failed to add service querier to the hashmap: %m");
        }

        r = hashmap_ensure_put(&m->dns_service_browsers, &dns_service_browser_hash_ops, link, sb);
        if (r < 0)
                return log_error_errno(r, "Failed to add service browser to the hashmap: %m");

        /* A late joiner gets a snapshot of what the querier knows, then the usual diffs. If the
         * snapshot fails, fail the call, so that the client is not left subscribed with an empty
         * view. */
        if (shared) {
                r = dns_service_browser_send_snapshot(sb);
                if (r < 0) {
                        hashmap_remove(m->dns_service_browsers, link);
                        return log_error_errno(r, "Failed to send initial browse snapshot: %m");
                }
        }

        /* The browsers map owns the browser now. The query below can free it: a cache hit
         * completes synchronously, and a failed notify drops the subscription. */
        TAKE_PTR(sb);

        if (shared)
                mdns_querier_ask_for_joiner(sq);

        return 0;
}

/* Drop the subscription of a varlink connection, if it has one. */
void dns_unsubscribe_browse_service(Manager *m, sd_varlink *link) {
        DnsServiceBrowser *sb;

        assert(m);
        assert(link);

        sb = hashmap_remove(m->dns_service_browsers, link);
        if (!sb)
                return;

        /* The last subscriber is leaving: keep the querier until a second after its last query. */
        if (sb->querier && sb->querier->subscribers == sb && !sb->subscribers_next)
                dns_service_querier_retain(sb->querier);

        dns_service_browser_free(sb);
}

static DnsServiceBrowser* dns_service_browser_free(DnsServiceBrowser *sb) {
        if (!sb)
                return NULL;

        if (sb->querier) {
                dns_service_querier_detach(sb->querier, sb);
                sb->querier = dns_service_querier_unref(sb->querier);
        }

        sb->link = sd_varlink_unref(sb->link);

        return mfree(sb);
}

static DnsServiceQuerier* dns_service_querier_free(DnsServiceQuerier *sq) {
        if (!sq)
                return NULL;

        assert(!sq->subscribers);

        LIST_CLEAR(dns_services, sq->dns_services, dnssd_discovered_service_free);

        sq->schedule_event = sd_event_source_disable_unref(sq->schedule_event);
        sq->maintenance_event = sd_event_source_disable_unref(sq->maintenance_event);
        sq->retire_event = sd_event_source_disable_unref(sq->retire_event);

        sq->question_idna = dns_question_unref(sq->question_idna);
        sq->question_utf8 = dns_question_unref(sq->question_utf8);
        sq->key = dns_resource_key_unref(sq->key);

        return mfree(sq);
}

DEFINE_TRIVIAL_REF_UNREF_FUNC(DnsServiceQuerier, dns_service_querier, dns_service_querier_free);
