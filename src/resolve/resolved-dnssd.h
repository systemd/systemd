/* SPDX-License-Identifier: LGPL-2.1-or-later */

#pragma once

#include "list.h"
#include "resolved-conf.h"
#include "resolved-forward.h"

typedef enum DnsTxtItemType {
        DNS_TXT_ITEM_TEXT,
        DNS_TXT_ITEM_DATA,
        _DNS_TXT_ITEM_MAX,
        _DNS_TXT_ITEM_INVALID = -EINVAL,
} DnsTxtItemType;

typedef struct DnssdTxtData {
        DnsResourceRecord *rr;

        LIST_HEAD(DnsTxtItem, txts);

        LIST_FIELDS(DnssdTxtData, items);
} DnssdTxtData;

/* RFC 6763 section 6.2: Using TXT records larger than 1300 bytes is NOT RECOMMENDED. As we announce the
 * records, let's refuse them. */
#define DNSSD_TXT_SIZE_MAX 1300U

typedef struct DnssdRegisteredService {
        char *path;
        char *id;
        char *name_template;
        /* Set on conflict. Replaces the trailing digits of the rendered template. 0 if not renamed. */
        uint64_t name_suffix;
        char *type;
        char **subtypes;
        uint16_t port;
        uint16_t priority;
        uint16_t weight;

        DnsResourceRecord *ptr_rr;
        /* The service type enumeration PTR (RFC 6763 section 9). It is put into the zones by
         * dns_scope_announce(), and kept here to send a goodbye for it when the last service of the type
         * is withdrawn. */
        DnsResourceRecord *enumeration_ptr_rr;
        DnsResourceRecord **sub_ptr_rrs;
        size_t n_sub_ptr_rrs;
        DnsResourceRecord *srv_rr;

        /* Section 6.8 of RFC 6763 allows having service
         * instances with multiple TXT resource records. */
        LIST_HEAD(DnssdTxtData, txt_data_items);

        Manager *manager;

        /* Tracks the D-Bus client that registered the service, so that it can be unregistered when the
         * client disconnects from the bus. Only set for services registered via D-Bus. */
        sd_bus_track *bus_track;

        /* The Varlink connection of the client that registered the service, if the service is bound to it.
         * The service is unregistered when the client disconnects. */
        sd_varlink *varlink;

        /* Services registered via D-Bus are not removed on reload */
        ResolveConfigSource config_source;

        bool withdrawn:1;
} DnssdRegisteredService;

/* A mask is an empty service registered at runtime, so that the service loaded from the .dnssd file with
 * the same ID is not published. */
static inline bool dnssd_registered_service_is_mask(const DnssdRegisteredService *s) {
        return !ASSERT_PTR(s)->type;
}

extern const struct hash_ops dnssd_registered_service_hash_ops;

DnssdTxtData* dnssd_txtdata_free(DnssdTxtData *txt_data);
DEFINE_TRIVIAL_CLEANUP_FUNC(DnssdTxtData*, dnssd_txtdata_free);

DnssdRegisteredService* dnssd_registered_service_free(DnssdRegisteredService *service);
DEFINE_TRIVIAL_CLEANUP_FUNC(DnssdRegisteredService*, dnssd_registered_service_free);

int dnssd_registered_service_add(Manager *m, DnssdRegisteredService *service, bool replace);
void dnssd_registered_service_unregister(DnssdRegisteredService *service);
int dnssd_registered_service_mask(DnssdRegisteredService *service, ResolveConfigSource source, sd_varlink *link);

int dnssd_render_instance_name(Manager *m, DnssdRegisteredService *s, char **ret);
void dnssd_registered_service_next_name(DnssdRegisteredService *s);
unsigned dnssd_services_max(void);
int dnssd_load(Manager *manager);
int dnssd_reload(Manager *m);
int dnssd_revert(Manager *m);
unsigned dnssd_txt_records_max(void);
unsigned dnssd_subtypes_max(void);
int dnssd_txt_data_add_item(DnssdTxtData *txt_data, const char *key, const void *data, size_t size);
int dnssd_update_rrs(DnssdRegisteredService *s);
int dnssd_signal_conflict(Manager *manager, const char *name);

const struct ConfigPerfItem* resolved_dnssd_gperf_lookup(const char *str, GPERF_LEN_TYPE length);

CONFIG_PARSER_PROTOTYPE(config_parse_dnssd_name);
CONFIG_PARSER_PROTOTYPE(config_parse_dnssd_subtype);
CONFIG_PARSER_PROTOTYPE(config_parse_dnssd_type);
CONFIG_PARSER_PROTOTYPE(config_parse_dnssd_txt);
