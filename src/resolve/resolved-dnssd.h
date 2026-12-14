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

        /* Services registered via D-Bus are not removed on reload */
        ResolveConfigSource config_source;

        bool withdrawn:1;
        /* Set for a service registered at runtime, if it replaced or hides a service loaded from a .dnssd
         * file with the same ID. */
        bool shadows_file:1;
} DnssdRegisteredService;

extern const struct hash_ops dnssd_registered_service_hash_ops;

typedef struct DnssdMaskedService {
        Manager *manager;
        char *id;

        /* Tracks the D-Bus client that unregistered the service. The mask is dropped when the client
         * disconnects from the bus. */
        sd_bus_track *bus_track;
} DnssdMaskedService;

extern const struct hash_ops dnssd_masked_service_hash_ops;

DnssdMaskedService* dnssd_masked_service_free(DnssdMaskedService *mask);
DEFINE_TRIVIAL_CLEANUP_FUNC(DnssdMaskedService*, dnssd_masked_service_free);

DnssdTxtData* dnssd_txtdata_free(DnssdTxtData *txt_data);
DEFINE_TRIVIAL_CLEANUP_FUNC(DnssdTxtData*, dnssd_txtdata_free);

DnssdRegisteredService* dnssd_registered_service_free(DnssdRegisteredService *service);
DEFINE_TRIVIAL_CLEANUP_FUNC(DnssdRegisteredService*, dnssd_registered_service_free);

void dnssd_registered_service_withdraw(Manager *m, DnssdRegisteredService *service);
void dnssd_registered_service_unregister(DnssdRegisteredService *service, bool restore_file);

int dnssd_render_instance_name(Manager *m, DnssdRegisteredService *s, char **ret);
void dnssd_registered_service_next_name(DnssdRegisteredService *s);
uint64_t dnssd_services_max(void);
int dnssd_load(Manager *manager);
int dnssd_load_one(Manager *m, const char *id);
int dnssd_reload(Manager *m);
bool dnssd_txt_key_is_valid(const char *key);
bool dnssd_txt_items_contain_key(DnsTxtItem *items, const char *key);
size_t dnssd_txt_items_size(DnsTxtItem *items);
int dnssd_txt_item_new_from_data(const char *key, const void *data, size_t size, DnsTxtItem **ret_item);
int dnssd_update_rrs(DnssdRegisteredService *s);
int dnssd_signal_conflict(Manager *manager, const char *name);

const struct ConfigPerfItem* resolved_dnssd_gperf_lookup(const char *str, GPERF_LEN_TYPE length);

CONFIG_PARSER_PROTOTYPE(config_parse_dnssd_name);
CONFIG_PARSER_PROTOTYPE(config_parse_dnssd_subtype);
CONFIG_PARSER_PROTOTYPE(config_parse_dnssd_type);
CONFIG_PARSER_PROTOTYPE(config_parse_dnssd_txt);
