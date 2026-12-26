/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <sys/keyctl.h>

#include "forward.h"

/* NVMe-TCP with TLS 1.3, authenticated by a pre-shared key (PSK) derived from a short PIN, compatible with
 * nvme-cli's "nvme connect --tls --tls-key=pin:…" (as of nvme-cli 3.3). The PSK is derived from the PIN
 * along the steps of the NVMe-over-TCP specification: a "configured PSK" is generated from the PIN, from
 * which the "retained PSK" for a specific host NQN is derived, from which in turn the "TLS PSK" for a
 * specific subsystem NQN is derived. Since the host NQN goes into the derivation, the target has to know it
 * in advance, hence we pick one, and tell clients to use it. Note that a PSK derived from a short PIN can be
 * found by brute force by anyone who recorded a handshake. */

/* The NQN of the discovery subsystem, see the NVMe-over-Fabrics specification */
#define NVME_DISCOVERY_NQN "nqn.2014-08.org.nvmexpress.discovery"

/* The size of the PSKs, we always use SHA256 as hash function for the derivation */
#define NVME_TLS_PSK_SIZE 32U

int nvme_tls_hostnqn_generate(char **ret);

/* The individual derivation steps, exposed for testing */
int nvme_tls_configured_psk_from_pin(const char *pin, struct iovec *ret);
int nvme_tls_derive_psk(
                const struct iovec *configured_psk,
                const char *hostnqn,
                const char *subnqn,
                char **ret_identity,
                struct iovec *ret_psk);

/* Derives the TLS PSK for the specified host and subsystem NQNs from the PIN, and adds it to the kernel's
 * .nvme keyring, where nvmet looks for it (via tlshd). Returns -EOPNOTSUPP if TLS support for NVMe is not
 * available. */
int nvme_tls_psk_add(const char *pin, const char *hostnqn, const char *subnqn, key_serial_t *ret);
void nvme_tls_psk_remove(key_serial_t key);
static inline void nvme_tls_psk_removep(key_serial_t *key) {
        assert(key);

        nvme_tls_psk_remove(*key);
        *key = -1;
}
