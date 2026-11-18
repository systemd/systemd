/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "sd-varlink.h"

#include "dns-answer.h"
#include "dns-question.h"
#include "dns-rr.h"

typedef struct DnsServiceBrowser DnsServiceBrowser;
typedef struct DnsServiceQuerier DnsServiceQuerier;
typedef struct DnssdDiscoveredService DnssdDiscoveredService;
typedef struct DnsQuery DnsQuery;
typedef struct DnsScope DnsScope;
typedef struct Manager Manager;
typedef enum DnsRecordTTLState DnsRecordTTLState;

typedef enum BrowseServiceUpdateEvent {
        BROWSE_SERVICE_UPDATE_ADDED,
        BROWSE_SERVICE_UPDATE_REMOVED,
        _BROWSE_SERVICE_UPDATE_MAX,
        _BROWSE_SERVICE_UPDATE_INVALID = -EINVAL,
} BrowseServiceUpdateEvent;

enum DnsRecordTTLState {
        DNS_RECORD_TTL_STATE_80_PERCENT,
        DNS_RECORD_TTL_STATE_85_PERCENT,
        DNS_RECORD_TTL_STATE_90_PERCENT,
        DNS_RECORD_TTL_STATE_95_PERCENT,
        DNS_RECORD_TTL_STATE_100_PERCENT,
        _DNS_RECORD_TTL_STATE_MAX,
        _DNS_RECORD_TTL_STATE_INVALID = -EINVAL
};

struct DnssdDiscoveredService {
        DnsResourceRecord *rr;
        int family;
        int ifindex;
        usec_t until;
        LIST_FIELDS(DnssdDiscoveredService, dns_services);
};

/* Everything that keeps one browse question answered: the continuous query, the TTL re-confirmation
 * ladder and the discovered services. One per (question, ifindex, flags), shared by all its clients. */
struct DnsServiceQuerier {
        unsigned n_ref;
        Manager *manager;
        DnsQuestion *question_idna;
        DnsQuestion *question_utf8;
        DnsResourceKey *key;
        uint64_t flags;
        int ifindex;
        usec_t delay;
        sd_event_source *schedule_event;      /* continuous browse query (RFC 6762 section 5.2 backoff) */
        sd_event_source *maintenance_event;   /* single TTL re-confirmation ladder for the whole RRset */
        sd_event_source *retire_event;        /* holds a reference that keeps the querier until a
                                                 second after its last query, once its last
                                                 subscriber left */
        DnsQuery *in_flight_query;            /* the single query in flight, whoever sent it;
                                                 cleared by dns_query_free() */
        DnsRecordTTLState rr_ttl_state;       /* the ladder's next rung for maintenance_until */
        usec_t maintenance_until;             /* the soonest expiry the ladder runs against; when it
                                                 changes, the ladder starts over at 80%, skipping
                                                 rungs already past */
        usec_t last_wire_query_usec;          /* when this question last went out on any of its
                                                 scopes, for the one-second floor */
        bool initial_query_done;              /* whether the schedule's first query, the only one of
                                                 its queries the cache may answer, has gone out */
        bool retired;                         /* out of the registry and stopped, for good */
        LIST_HEAD(DnssdDiscoveredService, dns_services);
        LIST_HEAD(DnsServiceBrowser, subscribers);
};

DECLARE_TRIVIAL_REF_UNREF_FUNC(DnsServiceQuerier, dns_service_querier);
DEFINE_TRIVIAL_CLEANUP_FUNC(DnsServiceQuerier *, dns_service_querier_unref);

void dns_browse_services_purge(Manager *m, int family);
void dns_browse_services_restart(Manager *m);

int dns_subscribe_browse_service(
                Manager *m,
                sd_varlink *link,
                const char *domain,
                const char *type,
                int ifindex,
                uint64_t flags);
void dns_unsubscribe_browse_service(Manager *m, sd_varlink *link);
void dns_service_querier_forget_query(DnsServiceQuerier *sq, DnsQuery *q);
sd_varlink* dns_service_querier_sole_client(const DnsServiceQuerier *sq);
void mdns_queriers_notify_answer(DnsScope *scope, DnsAnswer *answer, int owner_family);
void mdns_queriers_notify_goodbye(DnsScope *scope);

/* Exposed for src/resolve/test-dns-browse-services.c only; not part of the interface above. */
void dns_remove_service(DnsServiceQuerier *sq, DnssdDiscoveredService *service);
int dns_service_match_and_update(
                DnssdDiscoveredService *services,
                DnsResourceRecord *rr,
                int owner_family,
                int ifindex,
                usec_t until);
int mdns_answer_contains_service(
                DnsServiceQuerier *sq,
                DnsAnswer *answer,
                DnssdDiscoveredService *service);
int mdns_manage_services_answer(DnsServiceQuerier *sq, DnsAnswer *answer, int owner_family);
int dns_add_new_service(
                DnsServiceQuerier *sq,
                DnsResourceRecord *rr,
                int owner_family,
                int ifindex,
                usec_t until);
void mdns_querier_run_maintenance(DnsServiceQuerier *sq);
int browse_service_update_append(
                sd_json_variant **array,
                DnsResourceRecord *rr,
                int family,
                int ifindex,
                BrowseServiceUpdateEvent event);
uint64_t mdns_querier_query_flags(DnsServiceQuerier *sq, bool cache_ok);
void mdns_querier_ask_for_joiner(DnsServiceQuerier *sq);
void dns_service_browser_fail(Manager *m, sd_varlink *link, int error);
