/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

#include "../fundamental/confidential-virt.h"   /* IWYU pragma: export */

typedef enum ConfidentialVirtualization {
        CONFIDENTIAL_VIRTUALIZATION_NONE = 0,

        CONFIDENTIAL_VIRTUALIZATION_SEV,
        CONFIDENTIAL_VIRTUALIZATION_SEV_ES,
        CONFIDENTIAL_VIRTUALIZATION_SEV_SNP,
        CONFIDENTIAL_VIRTUALIZATION_TDX,
        CONFIDENTIAL_VIRTUALIZATION_PROTVIRT,
        CONFIDENTIAL_VIRTUALIZATION_CCA,

        _CONFIDENTIAL_VIRTUALIZATION_MAX,
        _CONFIDENTIAL_VIRTUALIZATION_INVALID = -EINVAL,
        _CONFIDENTIAL_VIRTUALIZATION_ERRNO_MAX = -ERRNO_MAX, /* ensure full range of errno fits into this enum */
} ConfidentialVirtualization;

ConfidentialVirtualization detect_confidential_virtualization(void);

/* Whether the guest runs under an SVSM that provides a vTPM at a more privileged VMPL, i.e. one that is
 * part of the confidential VM's launch measurement rather than host-emulated. Based on the "tpm-svsm"
 * platform device, which the kernel registers during early init only under SEV-SNP when the SVSM
 * advertises its vTPM protocol, independently of the tpm_svsm driver being loaded yet, hence usable early
 * during boot. As the device is identified by name only, also requires the guest to run below VMPL 0,
 * which the kernel determines from hardware. */
bool detect_svsm_vtpm(void);

/* Whether the confidential VM has a runtime measurement register that the boot loader can measure into and
 * that is part of the guest's trusted computing base, so that its measurements are covered by the
 * attestation evidence: under TDX the RTMRs, which the loader extends via the CC measurement protocol, under
 * SEV-SNP with an SVSM the PCRs of the SVSM's vTPM. A host-emulated TPM doesn't qualify, hence SEV-SNP
 * without an SVSM, SEV and SEV-ES have none. */
bool detect_coco_trusted_runtime_measurement(void);

DECLARE_STRING_TABLE_LOOKUP(confidential_virtualization, ConfidentialVirtualization);
