/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

/* The SPDX header above is actually correct in claiming this was
 * LGPL-2.1-or-later, because it is. Since the kernel doesn't consider that
 * compatible with GPL we will claim this to be GPL however, which should be
 * fine given that LGPL-2.1-or-later downgrades to GPL if needed.
 */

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

/* Keys of the accounting array maps */
enum {
        IP_FIREWALL_ACCOUNTING_PACKETS,
        IP_FIREWALL_ACCOUNTING_BYTES,
        _IP_FIREWALL_ACCOUNTING_MAX,
};
