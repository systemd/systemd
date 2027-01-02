/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/keyctl.h>

#include "sd-id128.h"

#include "alloc-util.h"
#include "crypto-util.h"
#include "hexdecoct.h"
#include "hmac.h"
#include "iovec-util.h"
#include "keyring-util.h"
#include "log.h"
#include "memory-util.h"
#include "sha256.h"
#include "sparse-endian.h"
#include "storagetm-nvme-tls.h"
#include "string-util.h"
#include "unaligned.h"

/* The NVMe-TCP PSK identity format version and the hash function identifier (01 = SHA256) we use, see
 * section 3.6.1.3 of the NVMe-over-TCP specification. Version 1 identities carry a digest of the PSK, so
 * that targets can tell different PSKs for the same pair of NQNs apart. */
#define NVME_TLS_IDENTITY_PREFIX "NVMe1R01"
#define NVME_TLS_HASH_ID "01"

int nvme_tls_hostnqn_generate(char **ret) {
        sd_id128_t id;
        int r;

        assert(ret);

        /* A UUID based host NQN, see section 4.7 of the NVMe Base specification */

        r = sd_id128_randomize(&id);
        if (r < 0)
                return r;

        char *nqn = strjoin("nqn.2014-08.org.nvmexpress:uuid:", SD_ID128_TO_UUID_STRING(id));
        if (!nqn)
                return -ENOMEM;

        *ret = nqn;
        return 0;
}

int nvme_tls_configured_psk_from_pin(const char *pin, struct iovec *ret) {
        assert(pin);
        assert(ret);

        /* Generates the configured PSK from the PIN the way nvme-cli's "--tls-key=pin:…" does it: the
         * PIN, followed by a 32-bit big-endian counter, starting at zero, is hashed with SHA256, and the
         * results concatenated until the requested size is reached. We only need a single block. */

        assert_cc(NVME_TLS_PSK_SIZE == SHA256_DIGEST_SIZE);

        struct sha256_ctx ctx;
        sha256_init_ctx(&ctx);
        sha256_process_string(pin, &ctx);

        be32_t counter = htobe32(/* value= */ 0);
        sha256_process_bytes(&counter, sizeof(counter), &ctx);

        _cleanup_(erase_and_freep) uint8_t *psk = new(uint8_t, NVME_TLS_PSK_SIZE);
        if (!psk)
                return -ENOMEM;

        sha256_finish_ctx(&ctx, psk);
        explicit_bzero_safe(&ctx, sizeof(ctx));

        *ret = IOVEC_MAKE(TAKE_PTR(psk), NVME_TLS_PSK_SIZE);
        return 0;
}

static int hkdf_label_info(const char *label, const char *context, struct iovec *ret) {
        assert(label);
        assert(context);
        assert(ret);

        /* Builds the HkdfLabel structure TLS 1.3 uses as HKDF info (RFC 8446, section 7.1): the length of
         * the key to derive as 16-bit big-endian integer, followed by the label prefixed with "tls13 ",
         * followed by the context, both prefixed by their length as a single byte. */

        size_t label_len = STRLEN("tls13 ") + strlen(label), context_len = strlen(context);
        if (label_len > UINT8_MAX || context_len > UINT8_MAX)
                return -EINVAL;

        size_t n = 2 + 1 + label_len + 1 + context_len;
        _cleanup_free_ uint8_t *info = new(uint8_t, n);
        if (!info)
                return -ENOMEM;

        uint8_t *p = info;
        unaligned_write_be16(p, NVME_TLS_PSK_SIZE);
        p += 2;
        *(p++) = label_len;
        p = mempcpy(p, "tls13 ", STRLEN("tls13 "));
        p = mempcpy(p, label, strlen(label));
        *(p++) = context_len;
        p = mempcpy(p, context, context_len);
        assert((size_t) (p - info) == n);

        *ret = IOVEC_MAKE(TAKE_PTR(info), n);
        return 0;
}

int nvme_tls_derive_psk(
                const struct iovec *configured_psk,
                const char *hostnqn,
                const char *subnqn,
                char **ret_identity,
                struct iovec *ret_psk) {

        int r;

        assert(configured_psk);
        assert(configured_psk->iov_len == NVME_TLS_PSK_SIZE);
        assert(hostnqn);
        assert(subnqn);
        assert(ret_identity);
        assert(ret_psk);

        /* See section 3.6.1.3 of the NVMe-over-TCP specification. First, the retained PSK is derived from
         * the configured PSK for the host NQN. */
        _cleanup_(iovec_done) struct iovec retained_info = {};
        r = hkdf_label_info("HostNQN", hostnqn, &retained_info);
        if (r < 0)
                return r;

        _cleanup_(iovec_done_erase) struct iovec retained = {};
        r = kdf_hkdf_sha256(configured_psk, /* salt= */ NULL, &retained_info, NVME_TLS_PSK_SIZE, &retained);
        if (r < 0)
                return r;

        /* Then, the PSK digest, that is part of the identity, from the retained PSK and both NQNs */
        _cleanup_free_ char *digest_input = strjoin(hostnqn, " ", subnqn, " NVMe-over-Fabrics");
        if (!digest_input)
                return -ENOMEM;

        uint8_t digest[SHA256_DIGEST_SIZE];
        hmac_sha256(retained.iov_base, retained.iov_len, digest_input, strlen(digest_input), digest);

        _cleanup_free_ char *digest_b64 = NULL;
        if (base64mem(digest, sizeof(digest), &digest_b64) < 0)
                return -ENOMEM;

        /* And finally the TLS PSK from the retained PSK, for the hash function and the digest */
        _cleanup_free_ char *context = strjoin(NVME_TLS_HASH_ID " ", digest_b64);
        if (!context)
                return -ENOMEM;

        _cleanup_(iovec_done) struct iovec tls_info = {};
        r = hkdf_label_info("nvme-tls-psk", context, &tls_info);
        if (r < 0)
                return r;

        _cleanup_(iovec_done_erase) struct iovec psk = {};
        r = kdf_hkdf_sha256(&retained, /* salt= */ NULL, &tls_info, NVME_TLS_PSK_SIZE, &psk);
        if (r < 0)
                return r;

        char *identity = strjoin(NVME_TLS_IDENTITY_PREFIX " ", hostnqn, " ", subnqn, " ", digest_b64);
        if (!identity)
                return -ENOMEM;

        *ret_identity = identity;
        *ret_psk = TAKE_STRUCT(psk);
        return 0;
}

int nvme_tls_psk_add(const char *pin, const char *hostnqn, const char *subnqn, key_serial_t *ret) {
        key_serial_t keyring;
        int r;

        assert(pin);
        assert(hostnqn);
        assert(subnqn);
        assert(ret);

        /* The kernel creates the .nvme keyring when TLS support for NVMe is available. nvmet passes it to
         * tlshd, which then looks up the PSK by the identity the client sends. */
        r = keyring_find_by_name(".nvme", /* owner= */ 0, &keyring);
        if (r == -ENOKEY)
                return log_debug_errno(SYNTHETIC_ERRNO(EOPNOTSUPP), "Kernel keyring .nvme not found, TLS support for NVMe not available.");
        if (r < 0)
                return log_debug_errno(r, "Failed to find kernel keyring .nvme: %m");

        _cleanup_(iovec_done_erase) struct iovec configured = {};
        r = nvme_tls_configured_psk_from_pin(pin, &configured);
        if (r < 0)
                return log_debug_errno(r, "Failed to generate configured PSK: %m");

        _cleanup_free_ char *identity = NULL;
        _cleanup_(iovec_done_erase) struct iovec psk = {};
        r = nvme_tls_derive_psk(&configured, hostnqn, subnqn, &identity, &psk);
        if (r < 0)
                return log_debug_errno(r, "Failed to derive TLS PSK: %m");

        key_serial_t key = add_key("psk", identity, psk.iov_base, psk.iov_len, keyring);
        if (key < 0)
                return log_debug_errno(errno, "Failed to add TLS PSK '%s' to kernel keyring .nvme: %m", identity);

        log_debug("Added TLS PSK '%s' to kernel keyring .nvme as key %" PRIi32 ".", identity, key);

        *ret = key;
        return 0;
}

void nvme_tls_psk_remove(key_serial_t key) {
        key_serial_t keyring;
        int r;

        if (key <= 0)
                return;

        /* We do not possess the key, and hence may not revoke or invalidate it. But we may remove it from
         * the .nvme keyring, after which it is garbage collected. */
        r = keyring_find_by_name(".nvme", /* owner= */ 0, &keyring);
        if (r < 0) {
                log_debug_errno(r, "Failed to find kernel keyring .nvme, cannot remove TLS PSK %" PRIi32 ", ignoring: %m", key);
                return;
        }

        r = keyring_unlink_key(keyring, key);
        if (r < 0 && r != -ENOKEY)
                log_debug_errno(r, "Failed to remove TLS PSK %" PRIi32 " from kernel keyring .nvme, ignoring: %m", key);
}
