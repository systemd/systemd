/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Trivial cgroup BPF programs that refuse everything, used by the test suite to have something to pin to
 * the BPF file system and attach via BPFProgram=, IPIngressFilterPath= and IPEgressFilterPath=. */

/* <linux/bpf.h> must precede <bpf/bpf_helpers.h> due to integer types
 * in bpf helpers signatures.
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

/* No expected attach type, so that the program can be attached to both the ingress and the egress hook */
SEC("cgroup/skb")
int sd_trivial_skb(struct __sk_buff *skb) {
        return 0; /* drop */
}

SEC("cgroup/sock")
int sd_trivial_sock(struct bpf_sock *sk) {
        return 0; /* refuse */
}

static const char _license[] SEC("license") = "LGPL-2.1-or-later";
