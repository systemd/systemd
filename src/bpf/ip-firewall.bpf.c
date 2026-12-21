/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "ip-firewall-api.bpf.h"
/* <linux/bpf.h> must precede <bpf/bpf_helpers.h> due to integer types
 * in bpf helpers signatures.
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <stdbool.h>
#include <stddef.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

/* The address prefixes to allow and to deny. max_entries is set from userspace with
 * bpf_map__set_max_entries(), and empty maps are turned into hash maps, which unlike LPM tries may be
 * created without CAP_BPF. */
struct ipv4_prefix_map_t {
        __uint(type, BPF_MAP_TYPE_LPM_TRIE);
        __uint(map_flags, BPF_F_NO_PREALLOC);
        __type(key, struct ip_firewall_ipv4_key);
        __type(value, __u8);
};

struct ipv6_prefix_map_t {
        __uint(type, BPF_MAP_TYPE_LPM_TRIE);
        __uint(map_flags, BPF_F_NO_PREALLOC);
        __type(key, struct ip_firewall_ipv6_key);
        __type(value, __u8);
};

struct ipv4_prefix_map_t sd_fw_allow4 SEC(".maps");
struct ipv4_prefix_map_t sd_fw_deny4 SEC(".maps");
struct ipv6_prefix_map_t sd_fw_allow6 SEC(".maps");
struct ipv6_prefix_map_t sd_fw_deny6 SEC(".maps");

/* Whether 0.0.0.0/0 and ::/0 are on the lists above. These prefixes are not added to the maps above, so that
 * matching all addresses doesn't need an LPM trie, and hence no CAP_BPF. */
struct {
        __uint(type, BPF_MAP_TYPE_ARRAY);
        __uint(max_entries, _IP_FIREWALL_ANY_MAX);
        __type(key, __u32);
        __type(value, __u8);
} sd_fw_any SEC(".maps");

/* Packet and byte counters of the packets let through, per direction */
struct accounting_map_t {
        __uint(type, BPF_MAP_TYPE_ARRAY);
        __uint(max_entries, _IP_FIREWALL_ACCOUNTING_MAX);
        __type(key, __u32);
        __type(value, __u64);
};

struct accounting_map_t sd_fw_acct_in SEC(".maps");
struct accounting_map_t sd_fw_acct_out SEC(".maps");

#define DROP 0
#define PASS 1

static __always_inline bool match_any(__u32 key) {
        __u8 *flag;

        flag = bpf_map_lookup_elem(&sd_fw_any, &key);
        return flag && *flag;
}

static __always_inline void account(void *map, __u32 key, __u64 n) {
        __u64 *counter;

        counter = bpf_map_lookup_elem(map, &key);
        if (counter)
                __sync_fetch_and_add(counter, n);
}

static __always_inline int ip_firewall_impl(struct __sk_buff *skb, bool is_ingress, void *accounting_map) {
        bool allow = false, deny = false;

        /* For ingress traffic we check the source address, for egress traffic the destination address. If
         * the address cannot be loaded, bpf_skb_load_bytes() zeroes the buffer, hence the lookup is done for
         * the all-zero address in that case. */

        if (skb->protocol == bpf_htons(ETH_P_IP)) {
                struct ip_firewall_ipv4_key key = {
                        .prefixlen = 32,
                };

                (void) bpf_skb_load_bytes(
                                skb,
                                is_ingress ? offsetof(struct iphdr, saddr) : offsetof(struct iphdr, daddr),
                                key.address,
                                sizeof(key.address));

                allow = match_any(IP_FIREWALL_ANY_IPV4_ALLOW) || bpf_map_lookup_elem(&sd_fw_allow4, &key);
                deny = match_any(IP_FIREWALL_ANY_IPV4_DENY) || bpf_map_lookup_elem(&sd_fw_deny4, &key);

        } else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
                struct ip_firewall_ipv6_key key = {
                        .prefixlen = 128,
                };

                (void) bpf_skb_load_bytes(
                                skb,
                                is_ingress ? offsetof(struct ipv6hdr, saddr) : offsetof(struct ipv6hdr, daddr),
                                key.address,
                                sizeof(key.address));

                allow = match_any(IP_FIREWALL_ANY_IPV6_ALLOW) || bpf_map_lookup_elem(&sd_fw_allow6, &key);
                deny = match_any(IP_FIREWALL_ANY_IPV6_DENY) || bpf_map_lookup_elem(&sd_fw_deny6, &key);
        }

        /* Access is granted if the address is on the allow list, otherwise denied if it is on the deny list,
         * and otherwise granted. Denied packets are not accounted. */
        if (deny && !allow)
                return DROP;

        account(accounting_map, IP_FIREWALL_ACCOUNTING_PACKETS, 1);
        account(accounting_map, IP_FIREWALL_ACCOUNTING_BYTES, skb->len);

        return PASS;
}

SEC("cgroup_skb/ingress")
int sd_fw_ingress(struct __sk_buff *skb) {
        return ip_firewall_impl(skb, /* is_ingress= */ true, &sd_fw_acct_in);
}

SEC("cgroup_skb/egress")
int sd_fw_egress(struct __sk_buff *skb) {
        return ip_firewall_impl(skb, /* is_ingress= */ false, &sd_fw_acct_out);
}

static const char _license[] SEC("license") = "LGPL-2.1-or-later";
