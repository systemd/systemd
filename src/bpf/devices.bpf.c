/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "devices-api.bpf.h"
/* <linux/bpf.h> must precede <bpf/bpf_helpers.h> due to integer types
 * in bpf helpers signatures.
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

/* The device allow list. max_entries is set from userspace with bpf_map__set_max_entries(). Devices not
 * covered by it are denied, hence an empty map denies access to all devices. */
struct {
        __uint(type, BPF_MAP_TYPE_HASH);
        __type(key, struct device_rule_key);
        __type(value, __u32);
} sd_devallow SEC(".maps");

static __always_inline __u32 allowed_access(__u32 type, __u32 major, __u32 minor) {
        struct device_rule_key key = {
                .type = type,
                .major = major,
                .minor = minor,
        };
        __u32 *access;

        access = bpf_map_lookup_elem(&sd_devallow, &key);
        return access ? *access : 0;
}

SEC("cgroup/dev")
int sd_devices(struct bpf_cgroup_dev_ctx *ctx) {
        __u32 type = ctx->access_type & 0xFFFF,
                access = ctx->access_type >> 16,
                allowed;

        allowed = allowed_access(type, ctx->major, ctx->minor) |
                allowed_access(type, ctx->major, DEVICE_RULE_ANY) |
                allowed_access(type, DEVICE_RULE_ANY, DEVICE_RULE_ANY);

        /* 1 → allow, 0 → deny */
        return (access & ~allowed) == 0;
}

static const char _license[] SEC("license") = "LGPL-2.1-or-later";
