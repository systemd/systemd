#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# systemd-tpm2-setup.service needs the udev properties of the TPM2 device. After switching root, the device
# is present but unprocessed (assuming the TPM2 driver was loaded in the initrd, as in our images), so
# systemd-tpm2-generator must pull in tpm2.target, which waits for dev-tpmrm0.device.
#
# The VM gets a udev rule (udev.rules.99-test-tpm2-delay) that delays udev's processing of tpmrm0 after
# switching root and then sets TEST_TPM2_PROCESSED=1 on it, and a drop-in for systemd-tpm2-setup.service
# (systemd.unit-dropin.systemd-tpm2-setup.service) that records the udev properties of tpmrm0 right before
# systemd-tpm2-setup runs, see test/integration-tests/TEST-70-TPM2/. Unlike the other TEST-70-TPM2 tests,
# this test unit doesn't pull in tpm2.target itself, as that would hide the bug.

PROPERTIES=/run/test-tpm2-setup-udev-properties

# The test configures all of this itself, so don't skip if something is missing.
[[ -c /dev/tpmrm0 ]]
[[ -e /run/udev/rules.d/99-test-tpm2-delay.rules ]]
[[ "$(systemctl show -P ExecMainStartTimestampMonotonic systemd-tpm2-setup.service)" != 0 ]]

# Nothing orders this test after udev's processing of tpmrm0, so wait for it before checking the rule's
# result.
udevadm wait --settle --timeout=60 /dev/tpmrm0

# Make sure the rule applied, so that a failure below can only mean systemd-tpm2-setup ran too early.
[[ "$(udevadm info --query=property --property=TEST_TPM2_PROCESSED --value /dev/tpmrm0)" == 1 ]]

# systemd-tpm2-setup only ran once udev had processed the TPM2 device.
cat "$PROPERTIES"
grep -x 'TEST_TPM2_PROCESSED=1' "$PROPERTIES" >/dev/null

touch /testok
