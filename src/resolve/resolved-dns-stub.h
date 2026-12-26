/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "in-addr-util.h"
#include "resolved-forward.h"

typedef enum DnsStubListenerMode {
        DNS_STUB_LISTENER_NO,
        DNS_STUB_LISTENER_UDP = 1 << 0,
        DNS_STUB_LISTENER_TCP = 1 << 1,
        DNS_STUB_LISTENER_YES = DNS_STUB_LISTENER_UDP | DNS_STUB_LISTENER_TCP,
        _DNS_STUB_LISTENER_MODE_MAX,
        _DNS_STUB_LISTENER_MODE_INVALID = -EINVAL,
} DnsStubListenerMode;

typedef struct DnsStubListenerExtra {
        Manager *manager;

        DnsStubListenerMode mode;

        int family;
        union in_addr_union address;
        uint16_t port;
        int ifindex;

        sd_event_source *udp_event_source;
        sd_event_source *tcp_event_source;

        Hashmap *queries_by_packet;
} DnsStubListenerExtra;

extern const struct hash_ops dns_stub_listener_extra_hash_ops;

int dns_stub_listener_extra_new(Manager *m, DnsStubListenerExtra **ret);
DnsStubListenerExtra *dns_stub_listener_extra_free(DnsStubListenerExtra *p);
static inline uint16_t dns_stub_listener_extra_port(DnsStubListenerExtra *p) {
        assert(p);

        return p->port > 0 ? p->port : 53;
}

void manager_dns_stub_stop(Manager *m);
int manager_dns_stub_start(Manager *m);

/* Only for test-dns-stub */
int dns_stub_patch_bypass_reply_packet(
                DnsPacket **ret,
                DnsPacket *original,
                DnsPacket *request,
                bool validated,
                bool authenticated);

DECLARE_STRING_TABLE_LOOKUP(dns_stub_listener_mode, DnsStubListenerMode);
