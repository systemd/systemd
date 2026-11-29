/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <sys/keyctl.h>
#include <sys/stat.h>

#include "forward.h"
#include "ratelimit.h"
#include "storagetm-http.h"

typedef struct NvmePort NvmePort;
struct MHD_Daemon;

/* Deliberately separate from HttpMode, even if the user-visible values are the same */
typedef enum NvmeMode {
        NVME_NO,       /* no NVMe-TCP at all */
        NVME_YES,      /* NVMe-TCP with TLS, with a PSK derived from an ephemeral PIN */
        NVME_INSECURE, /* unencrypted NVMe-TCP */
        _NVME_MODE_MAX,
        _NVME_MODE_INVALID = -EINVAL,
} NvmeMode;

typedef struct Context {
        /* Initialized from arg_nvme, but turned off if TLS turns out not to be available */
        NvmeMode nvme;

        Hashmap *exposed_devices;
        NvmePort *ipv4_port, *ipv6_port;

        /* The PIN, from the "storagetm.pin" credential or generated on each invocation (and then never
         * stored anywhere). In NVME_YES mode the TLS PSKs are derived from it, in HTTP_YES mode it is used
         * for HTTP basic authentication. */
        char *access_pin;

        /* In NVME_YES mode: the host NQN clients have to use (as it is part of the PSK derivation),
         * generated on each invocation, and the PSK for the discovery subsystem. */
        char *nvme_tls_hostnqn;
        key_serial_t nvme_tls_discovery_key;

        /* The HTTP(S) server, see storagetm-http.c. Initialized from arg_http, but turned off if HTTP turns
         * out not to be available. */
        HttpMode http_mode;
        uint16_t http_port;
        int http_ip_family; /* AF_INET6 means dual-stack */

        /* In HTTPS mode, the self-signed certificate and its key, which only live as long as we do, and
         * the public key pin, in the format curl's --pinnedpubkey= expects it */
        char *http_key_pem;
        char *http_certificate_pem;
        char *http_public_key_pin;

        struct MHD_Daemon *http_daemon;
        sd_event_source *http_io_event_source;
        sd_event_source *http_timer_event_source;

        /* The devices exposed via HTTP, by their name below /by-name/, and (for block devices) by their name
         * below /by-diskseq/. The latter is keyed by "N" or "N-partM" rather than the disk sequence number
         * alone, since partitions carry the number of their whole disk, and might be exposed explicitly
         * next to each other. Neither owns the devices. */
        Hashmap *http_devices_by_name;
        Hashmap *http_devices_by_diskseq;

        /* Counts requests with a wrong PIN, see STORAGETM_HTTP_AUTH_RATELIMIT in storagetm-http.c */
        RateLimit http_auth_ratelimit;

        bool display_refresh_scheduled;
} Context;

typedef struct ExposedDevice {
        Context *context;

        char *device;            /* The path of the device node or regular file */
        struct stat device_stat;
        int device_fd;           /* Kept open (and locked) for as long as we expose the device */

        /* The following fields are only relevant if NVMe-TCP is enabled */
        char *nvme_nqn;             /* The NQN of the subsystem, NULL if not exposed via NVMe-TCP */
        int nvme_all_subsystems_fd; /* The /sys/kernel/config/nvmet/subsystems/ dir, that contains all subsystems */
        int nvme_our_subsystem_fd;  /* Our private subsystem dir below it. */
        key_serial_t nvme_tls_key;  /* The TLS PSK for this subsystem, in TLS mode */

        /* The following fields are only relevant if HTTP is enabled */
        char *http_name;          /* The file name below /by-name/, NULL if not exposed via HTTP */
        char *http_diskseq_name;  /* The file name below /by-diskseq/, NULL if none */
} ExposedDevice;
