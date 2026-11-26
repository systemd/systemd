/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

/* Written by systemd-tpm2-swtpm into its runtime directory once it allocated the vTPM proxy device (which is
 * always tpm0) and placed it in its fdstore. Contains the device's "major:minor", so that
 * systemd-tpm2-generator can recognize the TPM as the software TPM's own one after the initrd→host
 * transition. The service's RuntimeDirectory= is preserved when the service is stopped. */
#define SWTPM_DEVNO_FILENAME "devno"
#define SWTPM_DEVNO_PATH "/run/systemd/swtpm/" SWTPM_DEVNO_FILENAME

int manufacture_swtpm(const char *state_dir, const char *secret);
int swtpm_has_feature(const char *swtpm, const char *feature);
