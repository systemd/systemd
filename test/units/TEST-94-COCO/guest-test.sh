# SPDX-License-Identifier: LGPL-2.1-or-later
# shellcheck shell=bash
#
# Guest-side checks for the confidential computing integration test (TEST-94-COCO). Sourced by
# guest-test-runner.sh inside the confidential guest; each testcase_coco_* function is one
# sub-subtest, and a boot scenario names the checks it requires via $COCO_TESTCASES.

if [[ "${BASH_SOURCE[0]}" -ef "$0" ]]; then
    echo >&2 "This file should not be executed directly"
    exit 1
fi

# shellcheck source=test/units/TEST-94-COCO/fixtures.sh
. "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/fixtures.sh"

# _coco_assert_cred_absent ID
# Assert no credential named ID reached the guest at all, neither trusted nor encrypted.
_coco_assert_cred_absent() {
    local id="${1:?}"
    local system_creds_dir=/run/credentials/@system
    local encrypted_creds_dir=/run/credentials/@encrypted

    assert_fail test -e "$system_creds_dir/$id"
    assert_fail test -e "$encrypted_creds_dir/$id"
}

# _coco_assert_smbios_injected ID
# Assert the guest received an SMBIOS type #11 OEM string carrying credential ID. The scenario
# injected it, so a miss means the injection was lost on the way in and concluding anything from the
# credential's absence afterwards would be meaningless.
_coco_assert_smbios_injected() {
    local id="${1:?}" raw

    [[ -d /sys/firmware/dmi/entries ]] || modprobe dmi-sysfs || :

    for raw in /sys/firmware/dmi/entries/11-*/raw; do
        [[ -e "$raw" ]] || continue
        # The entry is a blob of NUL-separated strings: --text to search it anyway, --fixed-strings
        # because credential names contain dots. Redirect rather than -q, which would exit early and
        # risk SIGPIPE on the reader.
        if grep --text --fixed-strings "io.systemd.credential:$id=" "$raw" >/dev/null; then
            return 0
        fi
    done

    echo "FAIL: no SMBIOS OEM string for credential '$id' in the guest's DMI type #11 tables" >&2
    return 1
}

# Assert the guest observes the confidential-virtualization technology the host launched it with.
# COCO_TYPE is provided by the injected guest unit (Environment=, see lib.sh).
testcase_coco_detect_virt() {
    assert_eq "$(systemd-detect-virt --cvm)" "${COCO_TYPE:?}"

    # Unprivileged callers cannot read the SEV MSR. On SEV-SNP they have to rely on the SEV status the
    # kernel exposes in sysfs (since kernel 7.4). If the kernel does not provide that file, detection
    # must not fail open, but report plain SEV.
    local expected="$COCO_TYPE"
    if [[ "$COCO_TYPE" == "sev-snp" && ! -e /sys/devices/system/cpu/sev/sev_status ]]; then
        expected="sev"
    fi
    assert_eq "$(setpriv --reuid=65534 --regid=65534 --clear-groups systemd-detect-virt --cvm)" "$expected"

    # If the kernel exposes the SEV status in sysfs, hide it in a private mount namespace, so that the MSR
    # fallback (as root) and the fail-safe (unprivileged, i.e. without access to the MSR) are covered too.
    if [[ -d /sys/devices/system/cpu/sev ]]; then
        assert_eq \
            "$(unshare --mount bash -c 'mount -t tmpfs tmpfs /sys/devices/system/cpu/sev && systemd-detect-virt --cvm')" \
            "$COCO_TYPE"

        expected="$COCO_TYPE"
        if [[ "$COCO_TYPE" == "sev-snp" ]]; then
            expected="sev"
        fi
        assert_eq \
            "$(unshare --mount bash -c 'mount -t tmpfs tmpfs /sys/devices/system/cpu/sev && setpriv --reuid=65534 --regid=65534 --clear-groups systemd-detect-virt --cvm')" \
            "$expected"
    fi
}

# IMDS is off by default in confidential guests: systemd-imdsd neither sets up IMDS networking nor
# accesses IMDS, unless enabled explicitly. An explicit systemd.imds.network= sets up the networking
# anyway, but then only the DHCP information about addressing, routing, the link and DNS servers is
# trusted, as it is provided by the untrusted host. The IMDS endpoint is passed on the kernel command line
# via $SYSTEMD_PROC_CMDLINE, and networkd is not reloaded, i.e. the generated .network file is never
# applied.
testcase_coco_imds() {
    local imdsd=/usr/lib/systemd/systemd-imdsd
    local network=/run/systemd/network/85-imds-early.network
    local rr=/run/systemd/resolve/static.d/imds-endpoint.rr
    local endpoint="systemd.imds.data_url=http://169.254.169.254 systemd.imds.address_ipv4=169.254.169.254"

    if [[ ! -x "$imdsd" ]]; then
        echo "systemd-imdsd not installed, skipping"
        return 0
    fi

    rm -f "$network" "$rr"

    # Off by default: neither networking nor data access
    assert_rc 6 env SYSTEMD_PROC_CMDLINE="$endpoint" "$imdsd" --setup-network
    assert_fail test -e "$network"
    assert_rc 6 env SYSTEMD_PROC_CMDLINE="$endpoint" "$imdsd" /hostname

    # Explicit systemd.imds.network=: networking with minimal DHCP information, but still no data access
    SYSTEMD_PROC_CMDLINE="$endpoint systemd.imds.network=locked" "$imdsd" --setup-network
    cat "$network"
    grep -Fx "Type=prohibit" "$network" >/dev/null
    # In [DHCPv4] and [DHCPv6], UseDomains=no also in [IPv6AcceptRA]
    assert_eq "$(grep -Fxc "UseHostname=no" "$network")" 2
    assert_eq "$(grep -Fxc "UseNTP=no" "$network")" 2
    assert_eq "$(grep -Fxc "UseDomains=no" "$network")" 3
    assert_eq "$(grep -Fxc "UseTimezone=no" "$network")" 2
    assert_fail grep -Fx "UseHostname=yes" "$network"
    assert_rc 6 env SYSTEMD_PROC_CMDLINE="$endpoint systemd.imds.network=locked" "$imdsd" /hostname

    # systemd.imds.network=off sets up nothing, and does not lift the refusal
    rm -f "$network" "$rr"
    assert_rc 6 env SYSTEMD_PROC_CMDLINE="$endpoint systemd.imds.network=off" "$imdsd" --setup-network
    assert_fail test -e "$network"

    # IMDS enabled explicitly via systemd.imds=1: not refused, and the DHCP information is fully used
    SYSTEMD_PROC_CMDLINE="$endpoint systemd.imds=1" "$imdsd" --setup-network
    grep -Fx "UseHostname=yes" "$network" >/dev/null
    assert_fail grep -Fx "UseNTP=no" "$network"
    rm -f "$network" "$rr"

    # Also with an explicit systemd.imds.network=
    SYSTEMD_PROC_CMDLINE="$endpoint systemd.imds=1 systemd.imds.network=locked" "$imdsd" --setup-network
    grep -Fx "Type=prohibit" "$network" >/dev/null
    grep -Fx "UseHostname=yes" "$network" >/dev/null
    assert_fail grep -Fx "UseNTP=no" "$network"

    rm -f "$network" "$rr"
}

# Assert the host attached no TPM: systemd-vmspawn doesn't offer one to confidential guests by default.
testcase_coco_no_host_tpm() {
    assert_fail test -e /sys/class/tpm/tpm0
}

# Assert a credential handed to systemd-vmspawn --set-credential lands in the trusted bucket.
#
# SNP: creds should be delivered via the initrd cpio channel.
testcase_coco_creds_vmspawn() {
    assert_eq "$(systemd-creds --system cat "$COCO_CRED_TRUSTED_ID")" "$COCO_CRED_TRUSTED_VALUE"
    assert_not_in "$COCO_CRED_TRUSTED_ID" "$(</proc/cmdline)"
}

# Assert a credential passed on the kernel command line lands in the trusted bucket.
#
# Credentials passed on the cmdline should be accepted on every coco platform.
testcase_coco_creds_cmdline() {
    assert_in "systemd.set_credential=$COCO_CRED_CMDLINE_ID:$COCO_CRED_CMDLINE_VALUE" "$(</proc/cmdline)"
    assert_eq "$(systemd-creds --system cat "$COCO_CRED_CMDLINE_ID")" "$COCO_CRED_CMDLINE_VALUE"
}

# fw_cfg is unmeasured on every platform and import_credentials_qemu() drops it for any confidential
# guest, so this applies to SNP and TDX alike.
testcase_coco_creds_hostile_fwcfg() {
    local fwcfg_dir=/sys/firmware/qemu_fw_cfg/by_name

    [[ -d "$fwcfg_dir" ]] || modprobe qemu_fw_cfg || :

    assert_ok test -e "$fwcfg_dir/opt/io.systemd.credentials/$COCO_CRED_FWCFG_ID/raw"
    _coco_assert_cred_absent "$COCO_CRED_FWCFG_ID"
}

# Direct kernel boot: no boot loader ran, so nobody measured the SMBIOS table (the firmware's own
# SMBIOS measurement zeroes the type #11 OEM strings before hashing), and import_credentials_smbios()
# drops the strings in any confidential VM. Applies to SNP and TDX alike.
testcase_coco_creds_hostile_smbios() {
    _coco_assert_smbios_injected "$COCO_CRED_SMBIOS_ID"
    _coco_assert_cred_absent "$COCO_CRED_SMBIOS_ID"
}

# A host-injected SMBIOS string must not displace a credential the measured channel already
# delivered: boot-channel credentials import first and names are never overwritten, on every
# platform. The probe proves the overwrite was attempted.
testcase_coco_creds_hostile_shadow() {
    _coco_assert_smbios_injected "$COCO_CRED_TRUSTED_ID"
    assert_eq "$(systemd-creds --system cat "$COCO_CRED_TRUSTED_ID")" "$COCO_CRED_TRUSTED_VALUE"
}

# Drive the tsm report signer directly over its varlink socket: Sign() must return a hardware-signed
# attestation report that embeds the digest it was asked to sign.
testcase_coco_tsm_signer_varlink_snp() {
    local signer=/run/systemd/report.sign/tsm
    local nonce reply report

    # The signer socket is gated on ConditionSecurity=cvm, which must hold in a confidential guest.
    assert_eq "$(systemctl show -P ActiveState systemd-report-sign-tsm.socket)" "active"

    # A fresh digest per boot, so the REPORT_DATA echo below can't be satisfied by stale data.
    nonce="$(openssl rand -hex 32)"
    reply="$(varlinkctl call "$signer" io.systemd.Report.Signer.Sign \
        "{\"digest\":\"$nonce\",\"algorithm\":\"SHA256\"}")"

    # Without a configfs-tsm provider Sign() reports success with an empty signature set, so require
    # exactly the one signature the SNP provider must produce.
    assert_eq "$(jq '.data | length' <<<"$reply")" "1"
    assert_eq "$(jq -r '.data[0].provider' <<<"$reply")" "sev_guest"

    # Hex-encode the report so fields can be sliced by string offset (2 hex chars per byte).
    report="$(jq -r '.data[0].outblob' <<<"$reply" | base64 -d | od -An -vtx1 | tr -d ' \n')"
    assert_eq "$((${#report} / 2))" "1184"
    # REPORT_DATA sits at byte offset 0x50: the digest, zero-padded to 64 bytes.
    assert_eq "${report:2*0x50:64}" "$nonce"
    assert_eq "${report:2*0x70:64}" "$(printf '00%.0s' {1..32})"

    # Unsupported digest algorithms and digest sizes must be rejected.
    assert_fail varlinkctl call "$signer" io.systemd.Report.Signer.Sign \
        "{\"digest\":\"$nonce\",\"algorithm\":\"SHA384\"}"
    assert_fail varlinkctl call "$signer" io.systemd.Report.Signer.Sign \
        "{\"digest\":\"${nonce:0:32}\",\"algorithm\":\"SHA256\"}"

    # Report acquisition works on a private configfs entry that must be removed when done.
    test -d /sys/kernel/config/tsm/report
    assert_eq "$(ls -A /sys/kernel/config/tsm/report)" ""
}

# Sign a real system report through the io.systemd.Report pipeline and export the result (the
# report plus its signature records) for the host to check, as a real verifier would. No assertions
# here beyond a produced document: what the signatures must prove is decided on the untrusted side.
testcase_coco_report_pipeline() {
    local report_seq="${COCO_ARTIFACTS_DIR:?}/$COCO_ARTIFACT_SIGNED_REPORT"

    systemctl start systemd-report.socket

    # The reply carries the signed report as base64-encoded JSON-SEQ: the first record is the
    # report itself, each further record is one signer backend's signature.
    varlinkctl call /run/systemd/io.systemd.Report io.systemd.Report.GenerateSigned \
        '{"matches":["io.systemd.Manager.UnitsTotal"]}' |
        jq -er .reportData | base64 -d >"$report_seq"

    test -s "$report_seq"
}
