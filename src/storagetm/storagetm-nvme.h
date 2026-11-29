/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <sys/keyctl.h>

#include "forward.h"

/* Exposing block devices and regular files via the kernel's NVMe-over-TCP target (nvmet), which is
 * configured via configfs below /sys/kernel/config/nvmet/. Each device is exposed as subsystem of its own,
 * with a single namespace, and the subsystems are linked to one port per IP protocol. */

typedef struct ExposedDevice ExposedDevice;

typedef struct NvmePort {
        uint16_t portnr; /* used for both the IP and the NVME port number */

        int nvme_port_fd;
        int nvme_ports_fd;

        int ip_family;

        /* In TLS mode: the PIN the PSKs are derived from, and the host NQN clients have to use, so that we
         * can show how to connect. NULL otherwise. */
        char *tls_pin;
        char *tls_hostnqn;
} NvmePort;

/* Formats the nvme-cli command line to connect to the specified subsystem (or with a NULL subsystem NQN all
 * subsystems, via the discovery subsystem) on the specified address and port. If the PIN is specified, the
 * arguments for TLS are appended. */
int nvme_cli_connect_command(
                const char *subnqn,
                int family,
                const union in_addr_union *address,
                uint16_t port,
                const char *pin,
                const char *hostnqn,
                char **ret);

/* Generates the host NQN clients have to use with TLS, and adds the TLS PSK for the discovery subsystem,
 * derived from the PIN. Returns -EOPNOTSUPP if TLS support for NVMe is not available, or tlshd is not
 * installed. */
int nvme_tls_setup(const char *pin, char **ret_hostnqn, key_serial_t *ret_discovery_key);

/* Creates a subsystem named "<nqn>.<file name of the device>", with a namespace backed by the device fd,
 * and stores it in the NVMe fields of the device object. If the PIN and host NQN are specified, a TLS PSK
 * derived from them is added for the subsystem. */
int nvme_subsystem_add(ExposedDevice *d, const char *nqn, sd_device *device, const char *tls_pin, const char *tls_hostnqn);
/* Removes the subsystem again, and resets the NVMe fields of the device object */
void nvme_subsystem_done(ExposedDevice *d);

/* Shows how to connect to the subsystem of the device, if it is exposed via NVMe-TCP */
int nvme_subsystem_report(ExposedDevice *d, NvmePort *ipv4, NvmePort *ipv6);

/* Creates a port for the specified IP protocol, with a port number derived from the specified name. If the
 * PIN and host NQN are specified, the port requires TLS, and -EOPNOTSUPP is returned if the kernel lacks TLS
 * support for NVMe target mode. */
int nvme_port_add(const char *name, int ip_family, const char *tls_pin, const char *tls_hostnqn, NvmePort **ret);
NvmePort* nvme_port_destroy(NvmePort *p);
DEFINE_TRIVIAL_CLEANUP_FUNC(NvmePort*, nvme_port_destroy);

int nvme_port_link_subsystem(NvmePort *port, ExposedDevice *d);
int nvme_port_unlink_subsystem(NvmePort *port, ExposedDevice *d);

/* Shows how to connect to all subsystems via the specified port */
int nvme_port_report(NvmePort *port);
