#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# SEV-SNP, direct kernel boot: launch confidential guests with --linux=/--initrd=.

set -eux
set -o pipefail

# shellcheck source=test/units/TEST-94-COCO/lib.sh
. "$(dirname "$0")"/TEST-94-COCO/lib.sh

if [[ "${COCO_TYPE:?}" != "sev-snp" ]]; then
    echo "host coco type is '$COCO_TYPE', not sev-snp, skipping"
    exit 77
fi

# systemd-report is optional, and a large part of the tests below will fail
# without it. Skip the whole test for simplicity.
[ -x /usr/lib/systemd/systemd-report ] || exit 77

IMAGE_DIR="$(vmspawn_images_dir)"

# vmspawn never selects firmware for confidential VMs on its own, whatever is installed.
assert_fail systemd-vmspawn --coco=sev-snp --firmware=describe

# Use the build from OvmfPkg/AmdSev, which verifies the kernel hashes QEMU installs for direct boot.
# Generic OVMF builds declaring amd-sev-snp don't.
FIRMWARE="/usr/share/qemu/firmware/61-edk2-ovmf-x64-amdsev.json"

MACHINE="coco-snp-direct-$$"
WORKDIR="$(mktemp -d)"
mkdir -p "$WORKDIR/honest" "$WORKDIR/hostile"
at_exit() {
    set +e
    jobs -p | xargs -r kill 2>/dev/null
    machinectl terminate "$MACHINE-honest" 2>/dev/null || :
    machinectl terminate "$MACHINE-hostile" 2>/dev/null || :
    rm -rf "$WORKDIR"
}
trap at_exit EXIT

# General test case for SNP direct boot.
TESTCASES=(
    detect_virt         # systemd-detect-virt --cvm detects SNP as the CVM type
    no_host_tpm         # vmspawn attached no TPM by default
    creds_vmspawn       # credential transport by vmspawn is working (via initrd for SNP)
    creds_cmdline       # credential transport via cmdline is working (cmdline is measured on SNP)
    tsm_signer_sign     # the tsm report signer returns exactly one signature
    tsm_signer_rejects  # the tsm report signer rejects malformed requests
    report_pipeline     # signing a report via io.systemd.Report; the result is verified below, host-side
    imds                # IMDS is off by default, explicit systemd.imds.network= trusts only minimal DHCP information
)
vmspawn_boot_coco "$MACHINE-honest" "$COCO_TYPE" "$WORKDIR/honest" \
    "${TESTCASES[*]}" \
    --image="$IMAGE_DIR/image.raw" \
    --firmware="$FIRMWARE" \
    --linux="$IMAGE_DIR/image.vmlinuz" \
    --initrd="$IMAGE_DIR/image.initrd" \
    --set-credential="$COCO_CRED_TRUSTED_ID:$COCO_CRED_TRUSTED_VALUE" \
    selinux=0 systemd.firstboot=no rw \
    "systemd.set_credential=$COCO_CRED_CMDLINE_ID:$COCO_CRED_CMDLINE_VALUE"

# The report_pipeline check exported the signed report; verify it as a real verifier would.
test -s "$WORKDIR/honest/artifacts/$COCO_ARTIFACT_SIGNED_REPORT"
coco_verify_snp_signed_report "$WORKDIR/honest/artifacts/$COCO_ARTIFACT_SIGNED_REPORT" "$WORKDIR/honest"
echo "SEV-SNP direct-boot guest correctly reported confidential virtualization and trusted credentials"

# Offensive test: ensure the guest isn't tricked into consuming untrusted/unmeasured credentials.
TESTCASES=(
    detect_virt           # systemd-detect-virt --cvm detects SNP as the CVM type
    creds_vmspawn         # the trusted credential still arrives via vmspawn
    creds_hostile_fwcfg   # unmeasured fw_cfg credentials are ignored
    creds_hostile_smbios  # unmeasured SMBIOS credentials are ignored
    creds_hostile_shadow  # an SMBIOS credential can't overwrite a trusted one of the same name
)
QEMU_EXTRA=(
    -smbios "type=11,value=io.systemd.credential:$COCO_CRED_SMBIOS_ID=$COCO_CRED_SMBIOS_VALUE"
    -smbios "type=11,value=io.systemd.credential:$COCO_CRED_TRUSTED_ID=$COCO_CRED_SMBIOS_VALUE"
    -fw_cfg "name=opt/io.systemd.credentials/$COCO_CRED_FWCFG_ID,string=$COCO_CRED_FWCFG_VALUE"
)

SYSTEMD_VMSPAWN_QEMU_EXTRA="${QEMU_EXTRA[*]}" \
vmspawn_boot_coco "$MACHINE-hostile" "$COCO_TYPE" "$WORKDIR/hostile" \
    "${TESTCASES[*]}" \
    --image="$IMAGE_DIR/image.raw" \
    --firmware="$FIRMWARE" \
    --linux="$IMAGE_DIR/image.vmlinuz" \
    --initrd="$IMAGE_DIR/image.initrd" \
    --set-credential="$COCO_CRED_TRUSTED_ID:$COCO_CRED_TRUSTED_VALUE" \
    selinux=0 systemd.firstboot=no rw
echo "SEV-SNP direct-boot guest correctly ignored the host-injected credentials"
