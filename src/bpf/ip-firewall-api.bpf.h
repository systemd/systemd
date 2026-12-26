/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <linux/types.h>

/* Keys of the LPM trie maps with the IPv4 and IPv6 address prefixes to allow or deny. The layout matches
 * struct bpf_lpm_trie_key. The address is in network byte order. The value of the map entries is not used. */
struct ip_firewall_ipv4_key {
        __u32 prefixlen;
        __u8 address[4];
};

struct ip_firewall_ipv6_key {
        __u32 prefixlen;
        __u8 address[16];
};

/* Keys of the array map with the flags that tell whether all addresses of a family are allowed or denied */
enum {
        IP_FIREWALL_ANY_IPV4_ALLOW,
        IP_FIREWALL_ANY_IPV6_ALLOW,
        IP_FIREWALL_ANY_IPV4_DENY,
        IP_FIREWALL_ANY_IPV6_DENY,
        _IP_FIREWALL_ANY_MAX,
};

/* Keys of the accounting array maps */
enum {
        IP_FIREWALL_ACCOUNTING_PACKETS,
        IP_FIREWALL_ACCOUNTING_BYTES,
        _IP_FIREWALL_ACCOUNTING_MAX,
};
