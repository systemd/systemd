/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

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
} NvmePort;

/* Creates a subsystem named "<nqn>.<file name of the device>", with a namespace backed by the device fd,
 * and stores it in the NVMe fields of the device object. */
int nvme_subsystem_add(ExposedDevice *d, const char *nqn, sd_device *device);
/* Removes the subsystem again, and resets the NVMe fields of the device object */
void nvme_subsystem_done(ExposedDevice *d);

/* Shows how to connect to the subsystem of the device */
int nvme_subsystem_report(ExposedDevice *d, NvmePort *ipv4, NvmePort *ipv6);

/* Creates a port for the specified IP protocol, with a port number derived from the specified name */
int nvme_port_add(const char *name, int ip_family, NvmePort **ret);
NvmePort* nvme_port_destroy(NvmePort *p);
DEFINE_TRIVIAL_CLEANUP_FUNC(NvmePort*, nvme_port_destroy);

int nvme_port_link_subsystem(NvmePort *port, ExposedDevice *d);
int nvme_port_unlink_subsystem(NvmePort *port, ExposedDevice *d);

/* Shows how to connect to all subsystems via the specified port, on the console and (unless already done
 * for another port) via Plymouth */
int nvme_port_report(NvmePort *port, bool *plymouth_done);
