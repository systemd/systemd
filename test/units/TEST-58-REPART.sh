#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# shellcheck disable=SC2317
set -eux
set -o pipefail

if ! command -v systemd-repart >/dev/null; then
    echo "no systemd-repart" >/skipped
    exit 77
fi

# shellcheck source=test/units/test-control.sh
. "$(dirname "$0")"/test-control.sh
# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

export SYSTEMD_LOG_LEVEL=debug
export PAGER=cat

# Disable use of special glyphs such as →
export SYSTEMD_UTF8=0

# Sanitizer runs are significantly slower, so give udevadm wait 3 times longer timeouts
if [[ -v ASAN_OPTIONS || -v UBSAN_OPTIONS ]]; then
    UDEVADM_WAIT_TIMEOUT=180
else
    UDEVADM_WAIT_TIMEOUT=60
fi

seed=750b6cd5c4ae4012a15e7be3c29e6a47

esp_guid=C12A7328-F81F-11D2-BA4B-00A0C93EC93B
xbootldr_guid=BC13C2FF-59E6-4262-A352-B275FD6F7172

machine="$(uname -m)"
if [ "${machine}" = "x86_64" ]; then
    root_guid=4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709
    root_uuid=60F33797-1D71-4DCB-AA6F-20564F036CD0
    root_uuid2=73A4CCD2-EAF5-44DA-A366-F99188210FDC
    usr_guid=8484680C-9521-48C6-9C11-B0720656F69E
    usr_uuid=7E3369DD-D653-4513-ADF5-B993A9F20C16
    architecture="x86-64"
elif [ "${machine}" = "i386" ] || [ "${machine}" = "i686" ] || [ "${machine}" = "x86" ]; then
    root_guid=44479540-F297-41B2-9AF7-D131D5F0458A
    root_uuid=02B4253F-29A4-404E-8972-1669D3B03C87
    root_uuid2=268E0FD3-B468-4806-A823-E533FE9BB9CC
    usr_guid=75250D76-8CC6-458E-BD66-BD47CC81A812
    usr_uuid=7B42FFB0-B0E1-4395-B20B-C78F4A571648
    architecture="x86"
elif [ "${machine}" = "aarch64" ] || [ "${machine}" = "aarch64_be" ] || [ "${machine}" = "armv8b" ] || [ "${machine}" = "armv8l" ]; then
    root_guid=B921B045-1DF0-41C3-AF44-4C6F280D3FAE
    root_uuid=055D0227-53A6-4033-85C3-9A5973EFF483
    root_uuid2=F7DBBE48-8FD0-4833-8411-AA34E7C8E60A
    usr_guid=B0E01050-EE5F-4390-949A-9101B17104E9
    usr_uuid=FCE3C75E-D6A4-44C0-87F0-4C105183FB1F
    architecture="arm64"
elif [ "${machine}" = "arm" ]; then
    root_guid=69DAD710-2CE4-4E3C-B16C-21A1D49ABED3
    root_uuid=567DA89E-8DE2-4499-8D10-18F212DFF034
    root_uuid2=813ECFE5-4C89-4193-8A52-437493F2F96E
    usr_guid=7D0359A3-02B3-4F0A-865C-654403E70625
    usr_uuid=71E93DC2-5073-42CB-8A84-A354E64D8966
    architecture="arm"
elif [ "${machine}" = "loongarch64" ]; then
    root_guid=77055800-792C-4F94-B39A-98C91B762BB6
    root_uuid=D8EFC2D2-0133-41E4-BDCB-3B9F4CFDDDE8
    root_uuid2=36499F9E-0688-40C1-A746-EA8FD9543C56
    usr_guid=E611C702-575C-4CBE-9A46-434FA0BF7E3F
    usr_uuid=031FFA75-00BB-49B6-A70D-911D2D82A5B7
    architecture="loongarch64"
elif [ "${machine}" = "ia64" ]; then
    root_guid=993D8D3D-F80E-4225-855A-9DAF8ED7EA97
    root_uuid=DCF33449-0896-4EA9-BC24-7D58AEEF522D
    root_uuid2=C2A6CAB7-ABEA-4FBA-8C48-CB4C52E6CA38
    usr_guid=4301D2A6-4E3B-4B2A-BB94-9E0B2C4225EA
    usr_uuid=BC2BCCE7-80D6-449A-85CC-637424CE5241
    architecture="ia64"
elif [ "${machine}" = "s390x" ]; then
    root_guid=5EEAD9A9-FE09-4A1E-A1D7-520D00531306
    root_uuid=7EBE0C85-E27E-48EC-B164-F4807606232E
    root_uuid2=2A074E1C-2A19-4094-A0C2-24B1A5D52FCB
    usr_guid=8A4F5770-50AA-4ED3-874A-99B710DB6FEA
    usr_uuid=51171D30-35CF-4A49-B8B5-9478B9B796A5
    architecture="s390x"
elif [ "${machine}" = "ppc64le" ]; then
    root_guid=C31C45E6-3F39-412E-80FB-4809C4980599
    root_uuid=061E67A1-092F-482F-8150-B525D50D6654
    root_uuid2=A6687CEF-4E4F-44E7-90B3-CDA52EA81739
    usr_guid=15BB03AF-77E7-4D4A-B12B-C0D084F7491C
    usr_uuid=C0D0823B-8040-4C7C-A629-026248E297FB
    architecture="ppc64-le"
else
    echo "Unexpected uname -m: ${machine} in TEST-58-REPART.sh, please fix me"
    exit 1
fi

testcase_cow() {
    local attrs cow_image default_nocow defs image imgs nocow_image probe

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN

    # Skip the checks entirely if the underlying filesystem does not support the attribute.
    if ! chattr -C "$imgs"; then
        echo "NOCOW is not supported on $imgs, skipping tests"
        return
    fi

    probe="$imgs/probe"
    touch "$probe"
    if ! chattr +C "$probe"; then
        echo "NOCOW is not supported on $imgs, skipping tests"
        return
    fi
    if ! chattr -C "$probe"; then
        echo "COW is not supported on $imgs, skipping tests"
        return
    fi
    rm "$probe"

    chattr +C "$imgs"

    image="$imgs/inherit-nocow.raw"
    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --empty=create \
                   --size=16M \
                   --cow=auto \
                   --dry-run=no \
                   "$image"

    attrs="$(lsattr -d -- "$image")"
    assert_neq "$attrs" ""
    read -r attrs _ <<<"$attrs"
    assert_in "C" "$attrs"

    cow_image="$imgs/cow.raw"
    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --empty=create \
                   --size=16M \
                   --cow=yes \
                   --dry-run=no \
                   "$cow_image"

    attrs="$(lsattr -d -- "$cow_image")"
    assert_neq "$attrs" ""
    read -r attrs _ <<<"$attrs"
    assert_not_in "C" "$attrs"

    chattr -C "$imgs"

    probe="$imgs/probe"
    touch "$probe"
    attrs="$(lsattr -d -- "$probe")"
    assert_neq "$attrs" ""
    read -r attrs _ <<<"$attrs"
    if [[ "$attrs" == *C* ]]; then
        default_nocow=1
    else
        default_nocow=0
    fi
    rm "$probe"

    image="$imgs/inherit-cow.raw"
    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --empty=create \
                   --size=16M \
                   --dry-run=no \
                   "$image"

    attrs="$(lsattr -d -- "$image")"
    assert_neq "$attrs" ""
    read -r attrs _ <<<"$attrs"
    if (( default_nocow )); then
        assert_in "C" "$attrs"
    else
        assert_not_in "C" "$attrs"
    fi

    nocow_image="$imgs/nocow.raw"
    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --empty=create \
                   --size=16M \
                   --cow=no \
                   --dry-run=no \
                   "$nocow_image"

    attrs="$(lsattr -d -- "$nocow_image")"
    assert_neq "$attrs" ""
    read -r attrs _ <<<"$attrs"
    assert_in "C" "$attrs"
}

testcase_basic() {
    local defs imgs output
    local loop volume

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    echo "*** 1. create an empty image ***"

    systemd-repart --offline="$OFFLINE" \
                   --empty=create \
                   --size=1G \
                   --seed="$seed" \
                   "$imgs/zzz"

    output=$(sfdisk -d "$imgs/zzz" | grep -v -e 'sector-size' -e '^$')

    assert_eq "$output" "label: gpt
label-id: 1D2CE291-7CCE-4F7D-BC83-FDB49AD74EBD
device: $imgs/zzz
unit: sectors
first-lba: 2048
last-lba: 2097118"

    echo "*** 2. Testing with root, root2, home, and swap ***"

    tee "$defs/root.conf" <<EOF
[Partition]
Type=root
Format=vfat
EOF

    ln -s root.conf "$defs/root2.conf"

    tee "$defs/home.conf" <<EOF
[Partition]
Type=home
Label=home-first
Label=home-always-too-long-xxxxxxxxxxxxxx-%v
Format=vfat
EOF

    tee "$defs/swap.conf" <<EOF
[Partition]
Type=swap
SizeMaxBytes=64M
PaddingMinBytes=92M
EOF

    systemd-repart --definitions="$defs" \
                   -n \
                   --seed="$seed" \
                   --include-partitions=home,swap \
                   "-"

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --dry-run=no \
                   --seed="$seed" \
                   --include-partitions=home,swap \
                   --offline="$OFFLINE" \
                   "$imgs/zzz"

    output=$(sfdisk -d "$imgs/zzz" | grep -v -e 'sector-size' -e '^$')

    assert_eq "$output" "label: gpt
label-id: 1D2CE291-7CCE-4F7D-BC83-FDB49AD74EBD
device: $imgs/zzz
unit: sectors
first-lba: 2048
last-lba: 2097118
$imgs/zzz1 : start=        2048, size=     1775576, type=933AC7E1-2EB4-4F13-B844-0E14E2AEF915, uuid=4980595D-D74A-483A-AA9E-9903879A0EE5, name=\"home-first\", attrs=\"GUID:59\"
$imgs/zzz2 : start=     1777624, size=      131072, type=0657FD6D-A4AB-43C4-84E5-0933C84B4F4F, uuid=78C92DB8-3D2B-4823-B0DC-792B78F66F1E, name=\"swap\""

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --empty=create \
                   --size=50M \
                   --seed="$seed" \
                   --include-partitions=root,home \
                   "$imgs/qqq"

    sfdisk -d "$imgs/qqq" | grep -v -e 'sector-size' -e '^$'

    systemd-repart --offline="$OFFLINE" \
                   --empty=create \
                   --size=1G \
                   --dry-run=no \
                   --seed="$seed" \
                   --definitions "" \
                   --copy-from="$imgs/qqq" \
                   --copy-from="$imgs/qqq" \
                   "$imgs/copy"

    output=$(sfdisk -d "$imgs/copy" | grep -v -e 'sector-size' -e '^$')

    assert_eq "$output" "label: gpt
label-id: 1D2CE291-7CCE-4F7D-BC83-FDB49AD74EBD
device: $imgs/copy
unit: sectors
first-lba: 2048
last-lba: 2097118
$imgs/copy1 : start=        2048, size=       33432, type=933AC7E1-2EB4-4F13-B844-0E14E2AEF915, uuid=4980595D-D74A-483A-AA9E-9903879A0EE5, name=\"home-first\", attrs=\"GUID:59\"
$imgs/copy2 : start=       35480, size=       33440, type=${root_guid}, uuid=${root_uuid}, name=\"root-${architecture}\", attrs=\"GUID:59\"
$imgs/copy3 : start=       68920, size=       33440, type=${root_guid}, uuid=${root_uuid2}, name=\"root-${architecture}-2\", attrs=\"GUID:59\"
$imgs/copy4 : start=      102360, size=       33432, type=933AC7E1-2EB4-4F13-B844-0E14E2AEF915, uuid=4980595D-D74A-483A-AA9E-9903879A0EE5, name=\"home-first\", attrs=\"GUID:59\"
$imgs/copy5 : start=      135792, size=       33440, type=${root_guid}, uuid=${root_uuid}, name=\"root-${architecture}\", attrs=\"GUID:59\"
$imgs/copy6 : start=      169232, size=       33440, type=${root_guid}, uuid=${root_uuid2}, name=\"root-${architecture}-2\", attrs=\"GUID:59\""

    rm "$imgs/qqq" "$imgs/copy" # Save disk space

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --dry-run=no \
                   --seed="$seed" \
                   --empty=force \
                   --defer-partitions=home,root \
                   "$imgs/zzz"

    output=$(sfdisk -d "$imgs/zzz" | grep -v -e 'sector-size' -e '^$')

    assert_eq "$output" "label: gpt
label-id: 1D2CE291-7CCE-4F7D-BC83-FDB49AD74EBD
device: $imgs/zzz
unit: sectors
first-lba: 2048
last-lba: 2097118
$imgs/zzz4 : start=     1777624, size=      131072, type=0657FD6D-A4AB-43C4-84E5-0933C84B4F4F, uuid=78C92DB8-3D2B-4823-B0DC-792B78F66F1E, name=\"swap\""

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --dry-run=no \
                   --seed="$seed" \
                   "$imgs/zzz"

    output=$(sfdisk -d "$imgs/zzz" | grep -v -e 'sector-size' -e '^$')

    assert_eq "$output" "label: gpt
label-id: 1D2CE291-7CCE-4F7D-BC83-FDB49AD74EBD
device: $imgs/zzz
unit: sectors
first-lba: 2048
last-lba: 2097118
$imgs/zzz1 : start=        2048, size=      591856, type=933AC7E1-2EB4-4F13-B844-0E14E2AEF915, uuid=4980595D-D74A-483A-AA9E-9903879A0EE5, name=\"home-first\", attrs=\"GUID:59\"
$imgs/zzz2 : start=      593904, size=      591856, type=${root_guid}, uuid=${root_uuid}, name=\"root-${architecture}\", attrs=\"GUID:59\"
$imgs/zzz3 : start=     1185760, size=      591864, type=${root_guid}, uuid=${root_uuid2}, name=\"root-${architecture}-2\", attrs=\"GUID:59\"
$imgs/zzz4 : start=     1777624, size=      131072, type=0657FD6D-A4AB-43C4-84E5-0933C84B4F4F, uuid=78C92DB8-3D2B-4823-B0DC-792B78F66F1E, name=\"swap\""

    echo "*** 3. Testing with root, root2, home, swap, and another partition ***"

    tee "$defs/swap.conf" <<EOF
[Partition]
Type=swap
SizeMaxBytes=64M
EOF

    tee "$defs/extra.conf" <<EOF
[Partition]
Type=linux-generic
Label=custom_label
UUID=a0a1a2a3a4a5a6a7a8a9aaabacadaeaf
EOF

    echo "Label=ignored_label" >>"$defs/home.conf"
    echo "UUID=b0b1b2b3b4b5b6b7b8b9babbbcbdbebf" >>"$defs/home.conf"

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --dry-run=no \
                   --seed="$seed" \
                   "$imgs/zzz"

    output=$(sfdisk -d "$imgs/zzz" | grep -v -e 'sector-size' -e '^$')

    assert_eq "$output" "label: gpt
label-id: 1D2CE291-7CCE-4F7D-BC83-FDB49AD74EBD
device: $imgs/zzz
unit: sectors
first-lba: 2048
last-lba: 2097118
$imgs/zzz1 : start=        2048, size=      591856, type=933AC7E1-2EB4-4F13-B844-0E14E2AEF915, uuid=4980595D-D74A-483A-AA9E-9903879A0EE5, name=\"home-first\", attrs=\"GUID:59\"
$imgs/zzz2 : start=      593904, size=      591856, type=${root_guid}, uuid=${root_uuid}, name=\"root-${architecture}\", attrs=\"GUID:59\"
$imgs/zzz3 : start=     1185760, size=      591864, type=${root_guid}, uuid=${root_uuid2}, name=\"root-${architecture}-2\", attrs=\"GUID:59\"
$imgs/zzz4 : start=     1777624, size=      131072, type=0657FD6D-A4AB-43C4-84E5-0933C84B4F4F, uuid=78C92DB8-3D2B-4823-B0DC-792B78F66F1E, name=\"swap\"
$imgs/zzz5 : start=     1908696, size=      188416, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid=A0A1A2A3-A4A5-A6A7-A8A9-AAABACADAEAF, name=\"custom_label\""

    echo "*** 4. Resizing to 2G ***"

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --size=2G \
                   --dry-run=no \
                   --seed="$seed" \
                   "$imgs/zzz"

    output=$(sfdisk -d "$imgs/zzz" | grep -v -e 'sector-size' -e '^$')

    assert_eq "$output" "label: gpt
label-id: 1D2CE291-7CCE-4F7D-BC83-FDB49AD74EBD
device: $imgs/zzz
unit: sectors
first-lba: 2048
last-lba: 4194270
$imgs/zzz1 : start=        2048, size=      591856, type=933AC7E1-2EB4-4F13-B844-0E14E2AEF915, uuid=4980595D-D74A-483A-AA9E-9903879A0EE5, name=\"home-first\", attrs=\"GUID:59\"
$imgs/zzz2 : start=      593904, size=      591856, type=${root_guid}, uuid=${root_uuid}, name=\"root-${architecture}\", attrs=\"GUID:59\"
$imgs/zzz3 : start=     1185760, size=      591864, type=${root_guid}, uuid=${root_uuid2}, name=\"root-${architecture}-2\", attrs=\"GUID:59\"
$imgs/zzz4 : start=     1777624, size=      131072, type=0657FD6D-A4AB-43C4-84E5-0933C84B4F4F, uuid=78C92DB8-3D2B-4823-B0DC-792B78F66F1E, name=\"swap\"
$imgs/zzz5 : start=     1908696, size=     2285568, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid=A0A1A2A3-A4A5-A6A7-A8A9-AAABACADAEAF, name=\"custom_label\""

    echo "*** 5. Testing with root, root2, home, swap, another partition, and partition copy ***"

    dd if=/dev/urandom of="$imgs/block-copy" bs=4096 count=10240

    tee "$defs/extra2.conf" <<EOF
[Partition]
Type=linux-generic
Label=block-copy
UUID=2a1d97e1d0a346cca26eadc643926617
CopyBlocks=$imgs/block-copy
EOF

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --size=3G \
                   --dry-run=no \
                   --seed="$seed" \
                   "$imgs/zzz"

    output=$(sfdisk -d "$imgs/zzz" | grep -v -e 'sector-size' -e '^$')

    assert_eq "$output" "label: gpt
label-id: 1D2CE291-7CCE-4F7D-BC83-FDB49AD74EBD
device: $imgs/zzz
unit: sectors
first-lba: 2048
last-lba: 6291422
$imgs/zzz1 : start=        2048, size=      591856, type=933AC7E1-2EB4-4F13-B844-0E14E2AEF915, uuid=4980595D-D74A-483A-AA9E-9903879A0EE5, name=\"home-first\", attrs=\"GUID:59\"
$imgs/zzz2 : start=      593904, size=      591856, type=${root_guid}, uuid=${root_uuid}, name=\"root-${architecture}\", attrs=\"GUID:59\"
$imgs/zzz3 : start=     1185760, size=      591864, type=${root_guid}, uuid=${root_uuid2}, name=\"root-${architecture}-2\", attrs=\"GUID:59\"
$imgs/zzz4 : start=     1777624, size=      131072, type=0657FD6D-A4AB-43C4-84E5-0933C84B4F4F, uuid=78C92DB8-3D2B-4823-B0DC-792B78F66F1E, name=\"swap\"
$imgs/zzz5 : start=     1908696, size=     2285568, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid=A0A1A2A3-A4A5-A6A7-A8A9-AAABACADAEAF, name=\"custom_label\"
$imgs/zzz6 : start=     4194264, size=     2097152, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid=2A1D97E1-D0A3-46CC-A26E-ADC643926617, name=\"block-copy\""

    cmp --bytes=$((4096*10240)) --ignore-initial=0:$((512*4194264)) "$imgs/block-copy" "$imgs/zzz"

    echo "*** 6. Testing Format=/Encrypt=/CopyFiles= ***"

    tee "$defs/extra3.conf" <<EOF
[Partition]
Type=srv
Label=luks-format-copy
UUID=7b93d1f2-595d-4ce3-b0b9-837fbd9e63b0
Format=ext4
Encrypt=yes
EncryptKDF=pbkdf2
CopyFiles=$defs:/def
SizeMinBytes=48M
VolumeLabel=schrupfel
EOF

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --size=auto \
                   --dry-run=no \
                   --seed="$seed" \
                   "$imgs/zzz"

    output=$(sfdisk -d "$imgs/zzz" | grep -v -e 'sector-size' -e '^$')

    assert_eq "$output" "label: gpt
label-id: 1D2CE291-7CCE-4F7D-BC83-FDB49AD74EBD
device: $imgs/zzz
unit: sectors
first-lba: 2048
last-lba: 6422487
$imgs/zzz1 : start=        2048, size=      591856, type=933AC7E1-2EB4-4F13-B844-0E14E2AEF915, uuid=4980595D-D74A-483A-AA9E-9903879A0EE5, name=\"home-first\", attrs=\"GUID:59\"
$imgs/zzz2 : start=      593904, size=      591856, type=${root_guid}, uuid=${root_uuid}, name=\"root-${architecture}\", attrs=\"GUID:59\"
$imgs/zzz3 : start=     1185760, size=      591864, type=${root_guid}, uuid=${root_uuid2}, name=\"root-${architecture}-2\", attrs=\"GUID:59\"
$imgs/zzz4 : start=     1777624, size=      131072, type=0657FD6D-A4AB-43C4-84E5-0933C84B4F4F, uuid=78C92DB8-3D2B-4823-B0DC-792B78F66F1E, name=\"swap\"
$imgs/zzz5 : start=     1908696, size=     2285568, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid=A0A1A2A3-A4A5-A6A7-A8A9-AAABACADAEAF, name=\"custom_label\"
$imgs/zzz6 : start=     4194264, size=     2097152, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid=2A1D97E1-D0A3-46CC-A26E-ADC643926617, name=\"block-copy\"
$imgs/zzz7 : start=     6291416, size=      131072, type=3B8F8425-20E0-4F3B-907F-1A25A76F98E8, uuid=7B93D1F2-595D-4CE3-B0B9-837FBD9E63B0, name=\"luks-format-copy\", attrs=\"GUID:59\""

    if systemd-detect-virt --quiet --container; then
        echo "Skipping encrypt mount tests in container."
        return
    fi

    loop="$(losetup -P --show --find "$imgs/zzz")"
    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "${loop:?}p7"

    cryptsetup luksDump "${loop}p7" | grep 'Flags:[[:space:]]*allow-discards' >/dev/null

    volume="test-repart-$RANDOM"

    touch "$imgs/empty-password"
    cryptsetup open --type=luks2 --key-file="$imgs/empty-password" "${loop}p7" "$volume"
    mkdir -p "$imgs/mount"
    mount -t ext4 "/dev/mapper/$volume" "$imgs/mount"
    # Use deferred closing on the mapper and autoclear on the loop, so they are cleaned up on umount
    cryptsetup close --deferred "$volume"
    losetup -d "$loop"
    diff -r "$imgs/mount/def" "$defs" >/dev/null
    umount "$imgs/mount"

    # Validate that the VolumeLabel= had the desired effect
    PASSWORD="" systemd-dissect "$imgs/zzz" -M "$imgs/mount"
    udevadm info /dev/disk/by-label/schrupfel | grep ID_FS_TYPE=crypto_LUKS >/dev/null
    systemd-dissect -U "$imgs/mount"

    echo "*** 7. Testing Discard=no ***"

    tee "$defs/extra4.conf" <<EOF
[Partition]
Type=var
Label=luks-no-discards
UUID=329b9db2-dfd9-4f39-8ebf-53b582b05fcd
Format=ext4
Encrypt=yes
CopyFiles=$defs:/def
SizeMinBytes=48M
Discard=no
EOF

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --size=auto \
                   --dry-run=no \
                   --seed="$seed" \
                   "$imgs/zzz"

    output=$(sfdisk -d "$imgs/zzz" | grep -v -e 'sector-size' -e '^$')

    assert_eq "$output" "label: gpt
label-id: 1D2CE291-7CCE-4F7D-BC83-FDB49AD74EBD
device: $imgs/zzz
unit: sectors
first-lba: 2048
last-lba: 6553559
$imgs/zzz1 : start=        2048, size=      591856, type=933AC7E1-2EB4-4F13-B844-0E14E2AEF915, uuid=4980595D-D74A-483A-AA9E-9903879A0EE5, name=\"home-first\", attrs=\"GUID:59\"
$imgs/zzz2 : start=      593904, size=      591856, type=${root_guid}, uuid=${root_uuid}, name=\"root-${architecture}\", attrs=\"GUID:59\"
$imgs/zzz3 : start=     1185760, size=      591864, type=${root_guid}, uuid=${root_uuid2}, name=\"root-${architecture}-2\", attrs=\"GUID:59\"
$imgs/zzz4 : start=     1777624, size=      131072, type=0657FD6D-A4AB-43C4-84E5-0933C84B4F4F, uuid=78C92DB8-3D2B-4823-B0DC-792B78F66F1E, name=\"swap\"
$imgs/zzz5 : start=     1908696, size=     2285568, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid=A0A1A2A3-A4A5-A6A7-A8A9-AAABACADAEAF, name=\"custom_label\"
$imgs/zzz6 : start=     4194264, size=     2097152, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid=2A1D97E1-D0A3-46CC-A26E-ADC643926617, name=\"block-copy\"
$imgs/zzz7 : start=     6291416, size=      131072, type=3B8F8425-20E0-4F3B-907F-1A25A76F98E8, uuid=7B93D1F2-595D-4CE3-B0B9-837FBD9E63B0, name=\"luks-format-copy\", attrs=\"GUID:59\"
$imgs/zzz8 : start=     6422488, size=      131072, type=4D21B016-B534-45C2-A9FB-5C16E091FD2D, uuid=329B9DB2-DFD9-4F39-8EBF-53B582B05FCD, name=\"luks-no-discards\", attrs=\"GUID:59\""

    loop="$(losetup -P --show --find "$imgs/zzz")"
    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "${loop:?}p8"

    cryptsetup luksDump "${loop}p8" | grep 'Flags:[[:space:]]*(no flags)' >/dev/null
    losetup -d "$loop"
}

testcase_empty_force_block_device() {
    local defs imgs loop before partition_fd

    if systemd-detect-virt --quiet --container; then
        echo "Skipping block device overwrite tests in container."
        return
    fi

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN

    # Repart enforces a 32M minimum for ext4, even if SizeMaxBytes= is smaller.
    tee "$defs/10-data.conf" <<EOF
[Partition]
Type=linux-generic
Label=original
Format=ext4
SizeMinBytes=32M
SizeMaxBytes=32M
EOF

    tee "$defs/20-extra.conf" <<EOF
[Partition]
Type=linux-generic
Label=extra
SizeMinBytes=32M
SizeMaxBytes=32M
EOF

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --empty=create \
                   --size=128M \
                   --dry-run=no \
                   "$imgs/force.img"

    loop="$(losetup --partscan --show --find "$imgs/force.img")"
    # shellcheck disable=SC2064
    trap "losetup -d '$loop'; rm -rf '$defs' '$imgs'" RETURN ERR
    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "${loop:?}p1" "${loop:?}p2"

    # Test dry run mode
    before="$(sfdisk -d "$loop")"
    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --empty=force \
                   --discard=no \
                   --dry-run=yes \
                   "$loop"

    assert_eq "$(sfdisk -d "$loop")" "$before"
    assert_eq "$(blockdev --getsize64 "${loop}p1")" "$((32 * 1024 * 1024))"
    assert_eq "$(blockdev --getsize64 "${loop}p2")" "$((32 * 1024 * 1024))"

    # An open partition prevents the initial BLKRRPART, but must not prevent an offline overwrite.
    if [[ "$OFFLINE" == yes ]]; then
        exec {partition_fd}<"${loop}p2"
    fi

    # Recreating even the same layout must not collide with the old kernel partition devices.
    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --empty=force \
                   --discard=no \
                   --dry-run=no \
                   "$loop" 2>&1 | tee "$imgs/recreate.log"

    if [[ "$OFFLINE" == yes ]]; then
        exec {partition_fd}<&-
        if built_with_musl; then
            grep -F "Failed to reread partition table after wiping, ignoring: Resource busy" "$imgs/recreate.log"
        else
            grep -F "Failed to reread partition table after wiping, ignoring: Device or resource busy" "$imgs/recreate.log"
        fi
    fi

    assert_eq "$(grep -Fc 'Informing kernel about changed partitions...' "$imgs/recreate.log")" 1

    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "${loop}p1" "${loop}p2"
    assert_eq "$(sfdisk -d "$loop")" "$before"
    assert_eq "$(blkid -p -s TYPE -o value "${loop}p1")" ext4
    assert_eq "$(blkid -p -s LABEL -o value "${loop}p1")" original

    # Also replace the layout with a partition overlapping both old partitions.
    rm "$defs/20-extra.conf"
    sed -i -e 's/Label=original/Label=replacement/' -e 's/32M/64M/g' "$defs/10-data.conf"

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --empty=force \
                   --discard=no \
                   --dry-run=no \
                   "$loop"

    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "${loop}p1"
    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --removed --settle "${loop}p2"
    assert_eq "$(blockdev --getsize64 "${loop}p1")" "$((64 * 1024 * 1024))"
    assert_eq "$(blkid -p -s TYPE -o value "${loop}p1")" ext4
    assert_eq "$(blkid -p -s LABEL -o value "${loop}p1")" replacement
    assert_not_in "${loop}p2 :" "$(sfdisk -d "$loop")"
}

testcase_copy_from_grain_padding() {
    local defs imgs output

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    truncate -s 80MiB "$imgs/copy_from"
    sfdisk "$imgs/copy_from" <<EOF
label: gpt
grain: 4194304

size=40961, type=${root_guid}, uuid=837c3d67-21b3-478e-be82-7e7f83bf96d3
size=10240, type=${xbootldr_guid}, uuid=4985c03e-eecb-4fe0-9f65-3f6345782214
EOF

    output=$(sfdisk --dump "$imgs/copy_from")

    # Padding between partition 1 and 2 is 8191 sectors
    assert_in "$imgs/copy_from1 : start=        8192, size=       40961, type=${root_guid}," "$output"
    assert_in "$imgs/copy_from2 : start=       57344, size=       10240, type=${xbootldr_guid}," "$output"

    truncate -s 100MiB "$imgs/copy_to"
    output=$(systemd-repart --offline="$OFFLINE" \
                            --empty=allow \
                            --definitions="$defs" \
                            --seed="$seed" \
                            --dry-run=no \
                            --json=pretty \
                            --copy-from="$imgs/copy_from" \
                            --grain-size=512 \
                            "$imgs/copy_to")

    output=$(sfdisk --dump "$imgs/copy_to")

    assert_in "$imgs/copy_to1 : start=        2048, size=       40961, type=${root_guid}," "$output"
    # We set new grain-size to 1 sector, so padding now should be 8191 sectors again
    assert_in "$imgs/copy_to2 : start=       51200, size=       10240, type=${xbootldr_guid}," "$output"
}

testcase_copy_from_respects_new_grain() {
    local defs imgs output

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    truncate -s 80MiB "$imgs/copy_from"
    sfdisk "$imgs/copy_from" <<EOF
label: gpt

size=20480, type=${root_guid}, uuid=837c3d67-21b3-478e-be82-7e7f83bf96d3
size=10240, type=${xbootldr_guid}, uuid=4985c03e-eecb-4fe0-9f65-3f6345782214
EOF

    truncate -s 100MiB "$imgs/copy_to"
    output=$(systemd-repart --offline="$OFFLINE" \
                            --empty=allow \
                            --definitions="$defs" \
                            --seed="$seed" \
                            --dry-run=no \
                            --json=pretty \
                            --copy-from="$imgs/copy_from" \
                            --grain-size=4194304 \
                            "$imgs/copy_to")

    output=$(sfdisk --dump "$imgs/copy_to")

    assert_in "$imgs/copy_to1 : start=        8192, size=       24576, type=${root_guid}," "$output"
    assert_in "$imgs/copy_to2 : start=       32768, size=       16384, type=${xbootldr_guid}," "$output"
}

testcase_copy_from_no_padding_at_beginning_and_end() {
    local defs imgs output

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    tee "$defs/03-esp.conf" <<EOF
[Partition]
Type=esp
EOF

    truncate -s 80MiB "$imgs/copy_from"
    sfdisk "$imgs/copy_from" <<EOF
label: gpt

start=2280, size=20480, type=${root_guid}, uuid=837c3d67-21b3-478e-be82-7e7f83bf96d3
start=22760, size=10240, type=${xbootldr_guid}, uuid=4985c03e-eecb-4fe0-9f65-3f6345782214
EOF

    truncate -s 60MiB "$imgs/copy_to"
    output=$(systemd-repart --offline="$OFFLINE" \
                            --empty=allow \
                            --definitions="$defs" \
                            --seed="$seed" \
                            --dry-run=no \
                            --json=pretty \
                            --copy-from="$imgs/copy_from" \
                            "$imgs/copy_to")

    output=$(sfdisk --dump "$imgs/copy_to")

    assert_in "first-lba: 2048" "$output"
    assert_in "last-lba: 122846" "$output"
    assert_in "$imgs/copy_to1 : start=        2048, size=       20480, type=${root_guid}," "$output"
    assert_in "$imgs/copy_to2 : start=       22528, size=       10240, type=${xbootldr_guid}," "$output"
    assert_in "$imgs/copy_to3 : start=       32768, size=       90072, type=${esp_guid}," "$output"
}

testcase_size_auto_with_grain_size() {
    local defs imgs output

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    tee "$defs/01-esp.conf" <<EOF
[Partition]
Type=esp
SizeMinBytes=10M
EOF

    tee "$defs/02-usr.conf" <<EOF
[Partition]
Type=usr-${architecture}
SizeMinBytes=10M
EOF

    tee "$defs/03-root.conf" <<EOF
[Partition]
Type=root-${architecture}
SizeMinBytes=10M
EOF

    systemd-repart --offline="$OFFLINE" \
                   --empty=create \
                   --size=auto \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --dry-run=no \
                   --grain-size=2097152 \
                   "$imgs/auto"

    output=$(sfdisk --dump "$imgs/auto")

    assert_in "first-lba: 2048" "$output"
    assert_in "last-lba: 65535" "$output"
    assert_in "$imgs/auto1 : start=        4096, size=       20480, type=${esp_guid}," "$output"
    assert_in "$imgs/auto2 : start=       24576, size=       20480, type=${usr_guid}," "$output"
    assert_in "$imgs/auto3 : start=       45056, size=       20480, type=${root_guid}," "$output"
}

testcase_size_auto_foreign_partitions() {
    local defs imgs output

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    echo "*** Adding a partition with --size=auto to an image with foreign partitions ***"

    # --size=auto reloads the partition table, which must not lose the UUID and label of the existing
    # partitions that have no definition.
    truncate -s 12M "$imgs/foreign.img"
    sfdisk "$imgs/foreign.img" <<EOF
label: gpt
size=10M, type=${esp_guid}, uuid=${root_uuid2}, name="foreign",
EOF

    tee "$defs/usr.conf" <<EOF
[Partition]
Type=usr
Label=new
SizeMinBytes=10M
SizeMaxBytes=10M
EOF

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --size=auto \
                   --dry-run=no \
                   "$imgs/foreign.img"

    output=$(sfdisk --dump "$imgs/foreign.img")

    assert_in "$imgs/foreign.img1 : start=        2048, size=       20480, type=${esp_guid}, uuid=${root_uuid2}, name=\"foreign\"" "$output"
    assert_in "$imgs/foreign.img2 : start=       22528, size=       20480, type=${usr_guid}, uuid=${usr_uuid}, name=\"new\"" "$output"
}

testcase_dropin() {
    local defs imgs output

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    tee "$defs/root.conf" <<EOF
[Partition]
Type=swap
SizeMaxBytes=64M
UUID=837c3d67-21b3-478e-be82-7e7f83bf96d3
EOF

    mkdir -p "$defs/root.conf.d"
    tee "$defs/root.conf.d/override1.conf" <<EOF
[Partition]
Label=label1
SizeMaxBytes=32M
EOF

    tee "$defs/root.conf.d/override2.conf" <<EOF
[Partition]
Label=label2
EOF

    output=$(systemd-repart --offline="$OFFLINE" \
                            --definitions="$defs" \
                            --empty=create \
                            --size=100M \
                            --json=pretty \
                            "$imgs/zzz")

    diff -u - <<EOF <(echo "$output")
[
	{
		"type" : "swap",
		"label" : "label2",
		"uuid" : "837c3d67-21b3-478e-be82-7e7f83bf96d3",
		"partno" : 0,
		"file" : "$defs/root.conf",
		"node" : "$imgs/zzz1",
		"offset" : 1048576,
		"old_size" : 0,
		"raw_size" : 33554432,
		"size" : "-> 32M",
		"old_padding" : 0,
		"raw_padding" : 70234112,
		"padding" : "-> 66.9M",
		"activity" : "create",
		"drop-in_files" : [
			"$defs/root.conf.d/override1.conf",
			"$defs/root.conf.d/override2.conf"
		]
	}
]
EOF
}

testcase_multiple_definitions() {
    local defs imgs output

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    mkdir -p "$defs/1"
    tee "$defs/1/root1.conf" <<EOF
[Partition]
Type=swap
SizeMaxBytes=32M
UUID=7b93d1f2-595d-4ce3-b0b9-837fbd9e63b0
Label=label1
EOF

    mkdir -p "$defs/2"
    tee "$defs/2/root2.conf" <<EOF
[Partition]
Type=swap
SizeMaxBytes=32M
UUID=837c3d67-21b3-478e-be82-7e7f83bf96d3
Label=label2
EOF

    output=$(systemd-repart --offline="$OFFLINE" \
                            --definitions="$defs/1" \
                            --definitions="$defs/2" \
                            --empty=create \
                            --size=100M \
                            --json=pretty \
                            "$imgs/zzz")

    diff -u - <<EOF <(echo "$output")
[
	{
		"type" : "swap",
		"label" : "label1",
		"uuid" : "7b93d1f2-595d-4ce3-b0b9-837fbd9e63b0",
		"partno" : 0,
		"file" : "$defs/1/root1.conf",
		"node" : "$imgs/zzz1",
		"offset" : 1048576,
		"old_size" : 0,
		"raw_size" : 33554432,
		"size" : "-> 32M",
		"old_padding" : 0,
		"raw_padding" : 0,
		"padding" : "-> 0B",
		"activity" : "create"
	},
	{
		"type" : "swap",
		"label" : "label2",
		"uuid" : "837c3d67-21b3-478e-be82-7e7f83bf96d3",
		"partno" : 1,
		"file" : "$defs/2/root2.conf",
		"node" : "$imgs/zzz2",
		"offset" : 34603008,
		"old_size" : 0,
		"raw_size" : 33554432,
		"size" : "-> 32M",
		"old_padding" : 0,
		"raw_padding" : 36679680,
		"padding" : "-> 34.9M",
		"activity" : "create"
	}
]
EOF
}

testcase_copy_blocks() {
    local defs imgs output

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    echo "*** First, create a disk image and verify its in order ***"

    tee "$defs/esp.conf" <<EOF
[Partition]
Type=esp
SizeMinBytes=10M
Format=vfat
EOF

    tee "$defs/usr.conf" <<EOF
[Partition]
Type=usr-${architecture}
SizeMinBytes=10M
Format=ext4
ReadOnly=yes
EOF

    tee "$defs/root.conf" <<EOF
[Partition]
Type=root-${architecture}
SizeMinBytes=10M
Format=ext4
MakeDirectories=/usr /efi
EOF

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --empty=create \
                   --size=auto \
                   --seed="$seed" \
                   "$imgs/zzz"

    output=$(sfdisk --dump "$imgs/zzz")

    assert_in "$imgs/zzz1 : start=        2048, size=      532480, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, uuid=39107B09-615D-48FB-BA37-C663885FCE67, name=\"esp\"" "$output"
    assert_in "$imgs/zzz2 : start=      534528, size=       65536, type=${root_guid}, uuid=${root_uuid}, name=\"root-${architecture}\", attrs=\"GUID:59\"" "$output"
    assert_in "$imgs/zzz3 : start=      600064, size=       65536, type=${usr_guid}, uuid=${usr_uuid}, name=\"usr-${architecture}\", attrs=\"GUID:60\"" "$output"

    if systemd-detect-virt --quiet --container; then
        echo "Skipping second part of copy blocks tests in container."
        return
    fi

    echo "*** Second, create another image with CopyBlocks=auto ***"

    tee "$defs/esp.conf" <<EOF
[Partition]
Type=esp
CopyBlocks=auto
EOF

    tee "$defs/usr.conf" <<EOF
[Partition]
Type=usr-${architecture}
ReadOnly=yes
CopyBlocks=auto
EOF

    tee "$defs/root.conf" <<EOF
[Partition]
Type=root-${architecture}
CopyBlocks=auto
EOF

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --empty=create \
                   --size=auto \
                   --seed="$seed" \
                   --image="$imgs/zzz" \
                   "$imgs/yyy"

    cmp "$imgs/zzz" "$imgs/yyy"
}

testcase_unaligned_partition() {
    local defs imgs output

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    echo "*** Operate on an image with unaligned partition ***"

    tee "$defs/root.conf" <<EOF
[Partition]
Type=root-${architecture}
EOF

    truncate -s 10g "$imgs/unaligned"
    sfdisk "$imgs/unaligned" <<EOF
label: gpt

start=2048, size=69044
start=71092, size=3591848
EOF

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --dry-run=no \
                   "$imgs/unaligned"

    output=$(sfdisk --dump "$imgs/unaligned")

    assert_in "$imgs/unaligned1 : start=        2048, size=       69044," "$output"
    assert_in "$imgs/unaligned2 : start=       71092, size=     3591848," "$output"
    assert_in "$imgs/unaligned3 : start=     3662944, size=    17308536, type=${root_guid}, uuid=${root_uuid}, name=\"root-${architecture}\", attrs=\"GUID:59\"" "$output"
}

testcase_output_order() {
    local defs imgs output

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    echo "*** Ensure the order of the partition list is correct ***"

    # make this one min size 20MiB so that it has to be assigned slot 4
    tee "$defs/01-home.conf" <<EOF
[Partition]
Type=home
SizeMinBytes=20971520
EOF

    tee "$defs/02-swap.conf" <<EOF
[Partition]
Type=swap
EOF

    tee "$defs/03-esp.conf" <<EOF
[Partition]
Type=esp
EOF

    tee "$defs/04-root.conf" <<EOF
[Partition]
Type=root-${architecture}
EOF

    truncate -s 80MiB "$imgs/order"
    sfdisk "$imgs/order" <<EOF
label: gpt

size=10M, type=${root_guid}, uuid=837c3d67-21b3-478e-be82-7e7f83bf96d3
size=5M, type=${xbootldr_guid}, uuid=4985c03e-eecb-4fe0-9f65-3f6345782214
start=30M, size=10M, type=${esp_guid}, uuid=91c30bc9-0187-4db6-81a2-c648294197f8
EOF

    output=$(systemd-repart --offline="$OFFLINE" \
                            --definitions="$defs" \
                            --seed="$seed" \
                            --dry-run=no \
                            --json=pretty \
                            "$imgs/order")

    diff -u - <<EOF <(echo "$output")
[
	{
		"type" : "root-$architecture",
		"label" : "root-$architecture",
		"uuid" : "837c3d67-21b3-478e-be82-7e7f83bf96d3",
		"partno" : 0,
		"file" : "$defs/04-root.conf",
		"node" : "$imgs/order1",
		"offset" : 1048576,
		"old_size" : 10485760,
		"raw_size" : 10485760,
		"size" : "10M",
		"old_padding" : 0,
		"raw_padding" : 0,
		"padding" : "0B",
		"activity" : "unchanged"
	},
	{
		"type" : "xbootldr",
		"label" : "xbootldr",
		"uuid" : "4985c03e-eecb-4fe0-9f65-3f6345782214",
		"partno" : 1,
		"file" : null,
		"node" : "$imgs/order2",
		"offset" : 11534336,
		"old_size" : 5242880,
		"raw_size" : 5242880,
		"size" : "5M",
		"old_padding" : 14680064,
		"raw_padding" : 0,
		"padding" : "14M -> 0B",
		"activity" : "unchanged"
	},
	{
		"type" : "swap",
		"label" : "swap",
		"uuid" : "78c92db8-3d2b-4823-b0dc-792b78f66f1e",
		"partno" : 3,
		"file" : "$defs/02-swap.conf",
		"node" : "$imgs/order4",
		"offset" : 16777216,
		"old_size" : 0,
		"raw_size" : 14680064,
		"size" : "-> 14M",
		"old_padding" : 0,
		"raw_padding" : 0,
		"padding" : "-> 0B",
		"activity" : "create"
	},
	{
		"type" : "esp",
		"label" : "esp",
		"uuid" : "91c30bc9-0187-4db6-81a2-c648294197f8",
		"partno" : 2,
		"file" : "$defs/03-esp.conf",
		"node" : "$imgs/order3",
		"offset" : 31457280,
		"old_size" : 10485760,
		"raw_size" : 26202112,
		"size" : "10M -> 24.9M",
		"old_padding" : 41922560,
		"raw_padding" : 0,
		"padding" : "39.9M -> 0B",
		"activity" : "resize"
	},
	{
		"type" : "home",
		"label" : "home",
		"uuid" : "4980595d-d74a-483a-aa9e-9903879a0ee5",
		"partno" : 4,
		"file" : "$defs/01-home.conf",
		"node" : "$imgs/order5",
		"offset" : 57659392,
		"old_size" : 0,
		"raw_size" : 26206208,
		"size" : "-> 24.9M",
		"old_padding" : 0,
		"raw_padding" : 0,
		"padding" : "-> 0B",
		"activity" : "create"
	}
]
EOF

    output=$(sfdisk --dump "$imgs/order")

    assert_in "$imgs/order1 : start=        2048, size=       20480, type=${root_guid}," "$output"
    assert_in "$imgs/order2 : start=       22528, size=       10240, type=${xbootldr_guid}," "$output"
    assert_in "$imgs/order3 : start=       61440, size=       51176, type=${esp_guid}," "$output"
    assert_in "$imgs/order4 : start=       32768, size=       28672, type=0657FD6D-A4AB-43C4-84E5-0933C84B4F4F," "$output"
    assert_in "$imgs/order5 : start=      112616, size=       51184, type=933AC7E1-2EB4-4F13-B844-0E14E2AEF915," "$output"
}

testcase_issue_21817() {
    local defs imgs output

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    echo "*** testcase for #21817 ***"

    tee "$defs/test.conf" <<EOF
[Partition]
Type=root
EOF

    truncate -s 100m "$imgs/21817.img"
    sfdisk "$imgs/21817.img" <<EOF
label: gpt

size=50M, type=${root_guid}
,
EOF

    systemd-repart --offline="$OFFLINE" \
                   --pretty=yes \
                   --definitions "$imgs" \
                   --seed="$seed" \
                   --dry-run=no \
                   "$imgs/21817.img"

    output=$(sfdisk --dump "$imgs/21817.img")

    assert_in "$imgs/21817.img1 : start=        2048, size=      102400, type=${root_guid}," "$output"
    # Accept both unpadded (pre-v2.38 util-linux) and padded (v2.38+ util-linux) sizes
    assert_in "$imgs/21817.img2 : start=      104448, size=      (100319| 98304)," "$output"
}

testcase_issue_24553() {
    local defs imgs output

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    echo "*** testcase for #24553 ***"

    tee "$defs/root.conf" <<EOF
[Partition]
Type=root
SizeMinBytes=10G
SizeMaxBytes=120G
EOF

    tee "$imgs/partscript" <<EOF
label: gpt
label-id: C9FFE979-A415-C449-B729-78C7AA664B10
unit: sectors
first-lba: 40

start=40, size=524288, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, uuid=F2E89C8A-DC5D-4C4C-A29C-6CFB643B74FD, name="ESP System Partition"
start=524328, size=14848000, type=${root_guid}, uuid=${root_uuid}, name="root-${architecture}"
EOF

    echo "*** 1. Operate on a small image compared with SizeMinBytes= ***"
    truncate -s 8g "$imgs/zzz"
    sfdisk "$imgs/zzz" <"$imgs/partscript"

    # This should fail, but not trigger assertions.
    assert_rc 1 systemd-repart --offline="$OFFLINE" \
                               --definitions="$defs" \
                               --seed="$seed" \
                               --dry-run=no \
                               "$imgs/zzz"

    output=$(sfdisk --dump "$imgs/zzz")
    assert_in "$imgs/zzz2 : start=      524328, size=    14848000, type=${root_guid}, uuid=${root_uuid}, name=\"root-${architecture}\"" "$output"

    echo "*** 2. Operate on an larger image compared with SizeMinBytes= ***"
    rm -f "$imgs/zzz"
    truncate -s 12g "$imgs/zzz"
    sfdisk "$imgs/zzz" <"$imgs/partscript"

    # This should succeed.
    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --dry-run=no \
                   "$imgs/zzz"

    output=$(sfdisk --dump "$imgs/zzz")
    assert_in "$imgs/zzz2 : start=      524328, size=    24641456, type=${root_guid}, uuid=${root_uuid}, name=\"root-${architecture}\"" "$output"

    echo "*** 3. Multiple partitions with Priority= (small disk) ***"
    tee "$defs/root.conf" <<EOF
[Partition]
Type=root
SizeMinBytes=10G
SizeMaxBytes=120G
Priority=100
EOF

    tee "$defs/usr.conf" <<EOF
[Partition]
Type=usr
SizeMinBytes=10M
Priority=10
EOF

    rm -f "$imgs/zzz"
    truncate -s 8g "$imgs/zzz"
    sfdisk "$imgs/zzz" <"$imgs/partscript"

    # This should also succeed, but root is not extended.
    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --dry-run=no \
                   "$imgs/zzz"

    output=$(sfdisk --dump "$imgs/zzz")
    assert_in "$imgs/zzz2 : start=      524328, size=    14848000, type=${root_guid}, uuid=${root_uuid}, name=\"root-${architecture}\"" "$output"
    assert_in "$imgs/zzz3 : start=    15372328, size=     1404848, type=${usr_guid}, uuid=${usr_uuid}, name=\"usr-${architecture}\", attrs=\"GUID:59\"" "$output"

    echo "*** 4. Multiple partitions with Priority= (large disk) ***"
    rm -f "$imgs/zzz"
    truncate -s 12g "$imgs/zzz"
    sfdisk "$imgs/zzz" <"$imgs/partscript"

    # This should also succeed, and root is extended.
    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --dry-run=no \
                   "$imgs/zzz"

    output=$(sfdisk --dump "$imgs/zzz")
    assert_in "$imgs/zzz2 : start=      524328, size=    20971520, type=${root_guid}, uuid=${root_uuid}, name=\"root-${architecture}\"" "$output"
    assert_in "$imgs/zzz3 : start=    21495848, size=     3669936, type=${usr_guid}, uuid=${usr_uuid}, name=\"usr-${architecture}\", attrs=\"GUID:59\"" "$output"
}

testcase_zero_uuid() {
    local defs imgs output

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    echo "*** Test image with zero UUID ***"

    tee "$defs/root.conf" <<EOF
[Partition]
Type=root-${architecture}
UUID=null
EOF

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --dry-run=no \
                   --empty=create \
                   --size=auto \
                   "$imgs/zero"

    output=$(sfdisk --dump "$imgs/zero")

    assert_in "$imgs/zero1 : start=        2048, size=       20480, type=${root_guid}, uuid=00000000-0000-0000-0000-000000000000" "$output"
}

testcase_verity() {
    local defs imgs output join_defs join_output join_roothash join_sig_start join_sig_size

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    echo "*** dm-verity ***"

    tee "$defs/verity-data.conf" <<EOF
[Partition]
Type=root-${architecture}
CopyFiles=${defs}
Verity=data
VerityMatchKey=root
Minimize=guess
EOF

    tee "$defs/verity-hash.conf" <<EOF
[Partition]
Type=root-${architecture}-verity
Verity=hash
VerityMatchKey=root
Minimize=yes
EOF

    tee "$defs/verity-sig.conf" <<EOF
[Partition]
Type=root-${architecture}-verity-sig
Verity=signature
VerityMatchKey=root
EOF

    # Unfortunately OpenSSL insists on reading some config file, hence provide one with mostly placeholder contents
    tee >"$defs/verity.openssl.cnf" <<EOF
[ req ]
prompt = no
distinguished_name = req_distinguished_name

[ req_distinguished_name ]
C = DE
ST = Test State
L = Test Locality
O = Org Name
OU = Org Unit Name
CN = Common Name
emailAddress = test@email.com
EOF

    openssl req \
            -config "$defs/verity.openssl.cnf" \
            -new -x509 \
            -newkey rsa:1024 \
            -keyout "$defs/verity.key" \
            -out "$defs/verity.crt" \
            -days 365 \
            -nodes

    mkdir -p /run/verity.d
    ln -sf "$defs/verity.crt" /run/verity.d/ok.crt

    # Manifests are signed with a key of their own, separate from the verity one
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$defs/manifest.key" -out "$defs/manifest.crt" -subj /CN=manifest -days 2 2>/dev/null

    # Restrict the images to specific systems, if the file system supports user xattrs
    local -a match_args=()
    touch "$imgs/xattr-probe"
    if setfattr -n user.probe -v 1 "$imgs/xattr-probe"; then
        match_args=(--match-xattr-hostname='web*'
                    --match-xattr-hostname=db1
                    --match-xattr-machine-tags=dropped
                    --match-xattr-machine-tags=
                    --match-xattr-os-version='>= 40')
    fi
    rm -f "$imgs/xattr-probe"

    output=$(systemd-repart --offline="$OFFLINE" \
                            --definitions="$defs" \
                            --seed="$seed" \
                            --dry-run=no \
                            --empty=create \
                            --size=auto \
                            --split=yes \
                            --manifest=yes \
                            --manifest-gpt=yes \
                            --manifest-fields=size,hash,fs-uuid,fs-label,fat-serial \
                            --manifest-private-key="$defs/manifest.key" \
                            --manifest-certificate="$defs/manifest.crt" \
                            "${match_args[@]}" \
                            --json=pretty \
                            --private-key="$defs/verity.key" \
                            --certificate="$defs/verity.crt" \
                            "$imgs/verity")

    drh=$(jq -r ".[] | select(.type == \"root-${architecture}\") | .roothash" <<<"$output")
    hrh=$(jq -r ".[] | select(.type == \"root-${architecture}-verity\") | .roothash" <<<"$output")
    srh=$(jq -r ".[] | select(.type == \"root-${architecture}-verity-sig\") | .roothash" <<<"$output")

    assert_eq "$drh" "$hrh"
    assert_eq "$hrh" "$srh"

    # The split-out verity signature file should be a valid JSON document (i.e. trailing NUL padding
    # from the on-disk partition must be trimmed when writing the split file).
    sig_split=$(jq -r ".[] | select(.type == \"root-${architecture}-verity-sig\") | .split_path" <<<"$output")
    assert_neq "$sig_split" ""
    assert_neq "$sig_split" "null"
    jq . "$sig_split" >/dev/null

    # The manifest of the root partition's file system tree lists the files copied into it, and the manifest
    # of the partition table describes the partitions, with the split artifacts as sources, hence it must
    # verify against the directory the split artifacts are in.
    root_manifest=$(jq -r ".[] | select(.type == \"root-${architecture}\") | .manifest_path" <<<"$output")
    assert_eq "$root_manifest" "$imgs/verity.root-${architecture}.Uapi16Manifest"
    # CopyFiles= places the definitions directory at the same path inside the partition
    jq --seq -s -e ".[] | select(.name == \"${defs#/}/verity-data.conf\")" <"$root_manifest" >/dev/null
    # Only the requested fields are included
    jq --seq -s -e ".[] | select(.name == \"${defs#/}/verity-data.conf\") | has(\"size\") and has(\"sha256\") and (has(\"mode\") | not)" <"$root_manifest" >/dev/null
    # In offline mode the tree is populated from a staging directory, whose file system identity has nothing
    # to do with the one of the partition, hence it must not be recorded
    # The root object declares the requested fields as features, minus the ones that do not apply
    if [[ "$OFFLINE" == "yes" ]]; then
        jq --seq -s -e '.[0] | (has("fsUUID") or has("fsLabel") or has("fatSerial")) | not' <"$root_manifest" >/dev/null
        jq --seq -s -e '.[0].features == ["sha256","size"]' <"$root_manifest" >/dev/null
    else
        # FS_IOC_GETFSUUID requires kernel 6.9, fs-uuid is not declared if the UUID cannot be queried
        jq --seq -s -e '.[0] | .features == (["fat-serial","fs-label"] + (if has("fsUUID") then ["fs-uuid"] else [] end) + ["sha256","size"])' <"$root_manifest" >/dev/null
    fi
    # The manifest is signed with the manifest key, not the verity key
    systemd-manifest verify --certificate="$defs/manifest.crt" / "$root_manifest"
    (! systemd-manifest verify --certificate="$defs/verity.crt" / "$root_manifest")
    assert_eq "$(jq -r ".[] | select(.type == \"root-${architecture}-verity-sig\") | .manifest_path" <<<"$output")" "-"

    gpt_manifest="$imgs/verity.Uapi16Manifest"
    jq --seq -s -e '.[] | select(.mediaType == "application/vnd.uapi.16.signature") | .mechanism == "pkcs7"' <"$gpt_manifest" >/dev/null
    # The root object declares the recorded features, which include extended attributes only if configured.
    # The individual partition attribute flags are only included if set, as their features are listed.
    if [[ ${#match_args[@]} -gt 0 ]]; then
        jq --seq -s -e '.[0].features == ["gpt-disk-uuid","gpt-flag-grow-file-system","gpt-flag-no-auto","gpt-flags","gpt-label","gpt-type-uuid","gpt-uuid","read-only","sha256","size","user-xattr"]' <"$gpt_manifest" >/dev/null
    else
        jq --seq -s -e '.[0].features == ["gpt-disk-uuid","gpt-flag-grow-file-system","gpt-flag-no-auto","gpt-flags","gpt-label","gpt-type-uuid","gpt-uuid","read-only","sha256","size"]' <"$gpt_manifest" >/dev/null
    fi
    jq --seq -s -e 'all(.[]; .gptFlagNoAuto != false and .gptFlagGrowFileSystem != false and .readOnly != false)' <"$gpt_manifest" >/dev/null
    # The image as a whole is covered too
    jq --seq -s -e ".[] | select(.name == \"verity\") | .size == $(stat -c %s "$imgs/verity") and .sha256 == \"$(sha256sum "$imgs/verity" | cut -d' ' -f1)\"" <"$gpt_manifest" >/dev/null
    root_split=$(jq -r ".[] | select(.type == \"root-${architecture}\") | .split_path" <<<"$output")
    jq --seq -s -e ".[] | select(.name == \"$(basename "$root_split")\") | (.contents | length) == 1 and .contents[0].file == \"$(basename "$imgs/verity")\" and .contents[0].offset > 0 and .gptLabel != null" <"$gpt_manifest" >/dev/null
    # The verity signature partition is described like its split artifact, i.e. without the NUL padding
    jq --seq -s -e ".[] | select(.name == \"$(basename "$sig_split")\") | (.contents | length) == 1 and .size == $(stat -c %s "$sig_split")" <"$gpt_manifest" >/dev/null
    systemd-manifest verify --certificate="$defs/manifest.crt" "$imgs" "$gpt_manifest"
    (! systemd-manifest verify --certificate="$defs/verity.crt" "$imgs" "$gpt_manifest")

    # A verity signature partition without any signature in it (e.g. an empty B slot) is described with
    # its full size, rather than failing
    mkdir "$defs/empty-sig"
    tee "$defs/empty-sig/10-sig.conf" <<EOF
[Partition]
Type=root-${architecture}-verity-sig
SplitName=-
EOF
    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs/empty-sig" \
                   --seed="$seed" \
                   --dry-run=no \
                   --empty=create \
                   --size=auto \
                   --manifest-gpt=yes \
                   "$imgs/empty-sig"
    sig_size=$(sfdisk --json "$imgs/empty-sig" | jq '.partitiontable.partitions[0].size * .partitiontable.sectorsize')
    jq --seq -s -e ".[] | select(.name == \"empty-sig.0\") | .size == $sig_size" <"$imgs/empty-sig.Uapi16Manifest" >/dev/null

    # Colliding names in the partition table manifest (here: an A/B pair of root partitions with the
    # default SplitName=) are refused before the partition table is written
    mkdir "$defs/collide"
    for i in a b; do
        tee "$defs/collide/10-root-$i.conf" <<EOF
[Partition]
Type=root-${architecture}
SizeMinBytes=10M
EOF
    done
    truncate -s 64M "$imgs/collide"
    (! systemd-repart --offline="$OFFLINE" \
                      --definitions="$defs/collide" \
                      --seed="$seed" \
                      --dry-run=no \
                      --empty=allow \
                      --manifest-gpt=yes \
                      "$imgs/collide")
    (! sfdisk --dump "$imgs/collide")
    [[ ! -e "$imgs/collide.Uapi16Manifest" ]]

    if [[ ${#match_args[@]} -gt 0 ]]; then
        # The image and the split artifacts carry the requested xattrs, and the partition table manifest
        # records them for the image and each partition, hence it verifies including the xattrs
        for f in "$imgs/verity" "$root_split" "$sig_split"; do
            assert_eq "$(getfattr --only-values -n user.uapi.match_hostname "$f" | tr '\0' ' ')" "web* db1"
            assert_eq "$(getfattr --only-values -n user.uapi.match_os_version "$f")" ">= 40"
            (! getfattr -n user.uapi.match_machine_tags "$f")
        done
        jq --seq -s -e '.[] | select(.name == "verity") | .extendedAttributes.user["uapi.match_os_version"].text == ">= 40" and .extendedAttributes.user["uapi.match_hostname"].base64 != null and (.extendedAttributes.user | has("uapi.match_machine_tags") | not)' <"$gpt_manifest" >/dev/null
        jq --seq -s -e ".[] | select(.name == \"$(basename "$root_split")\") | .extendedAttributes.user[\"uapi.match_os_version\"].text == \">= 40\"" <"$gpt_manifest" >/dev/null
        systemd-manifest verify --field=+user-xattr --certificate="$defs/manifest.crt" "$imgs" "$gpt_manifest"
        setfattr -n user.uapi.match_os_version -v '>= 41' "$root_split"
        (! systemd-manifest verify --field=+user-xattr --certificate="$defs/manifest.crt" "$imgs" "$gpt_manifest")
        (! systemd-repart --match-xattr-os-version='>=' "$imgs/invalid" 2>&1) | grep -F "Invalid argument to --match-xattr-os-version=: >=" >/dev/null
    fi

    # Check that offline signing works and the resulting image is valid

    output=$(systemd-repart --offline="$OFFLINE" \
                            --definitions="$defs" \
                            --seed="$seed" \
                            --dry-run=no \
                            --empty=create \
                            --size=auto \
                            --json=pretty \
                            --defer-partitions=root-${architecture}-verity-sig \
                            "$imgs/offline")

    offline_drh=$(jq -r ".[] | select(.type == \"root-${architecture}\") | .roothash" <<<"$output")

    echo -n "$offline_drh" | \
        openssl smime -sign -in /dev/stdin \
                      -inkey "$defs/verity.key" \
                      -signer "$defs/verity.crt" \
                      -noattr -binary -outform der \
                      -out "$imgs/offline.roothash.p7s"

    systemd-repart --offline "$OFFLINE" \
                   --definitions "$defs" \
                   --dry-run no \
                   --join-signature "$offline_drh:$imgs/offline.roothash.p7s" \
                   --certificate "$defs/verity.crt" \
                   "$imgs/offline"

    # A type-only verity signature partition (e.g. an empty B slot) must remain empty when a
    # joined signature is supplied, since it has no data/hash siblings to sign.
    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs/empty-sig" \
                   --seed="$seed" \
                   --dry-run=no \
                   --empty=create \
                   --size=auto \
                   --join-signature="$offline_drh:$imgs/offline.roothash.p7s" \
                   --certificate="$defs/verity.crt" \
                   "$imgs/empty-sig-joined"

    output=$(sfdisk --json "$imgs/empty-sig-joined")
    sig_start=$(jq -r '.partitiontable.partitions[0].start * .partitiontable.sectorsize' <<<"$output")
    sig_size=$(jq -r '.partitiontable.partitions[0].size * .partitiontable.sectorsize' <<<"$output")
    cmp --bytes="$sig_size" \
        --ignore-initial=0:"$sig_start" \
        /dev/zero "$imgs/empty-sig-joined"

    # Join a signature into an existing image with a deferred Verity=signature partition
    # that uses a custom partition type.
    join_defs="$imgs/join-defs"
    mkdir "$join_defs"

    tee "$join_defs/verity-data.conf" <<EOF
[Partition]
Type=root-${architecture}
CopyFiles=${defs}
Verity=data
VerityMatchKey=root
Minimize=guess
EOF

    tee "$join_defs/verity-hash.conf" <<EOF
[Partition]
Type=root-${architecture}-verity
Verity=hash
VerityMatchKey=root
Minimize=yes
EOF

    tee "$join_defs/verity-sig.conf" <<EOF
[Partition]
Type=linux-generic
Verity=signature
VerityMatchKey=root
EOF

    output=$(systemd-repart --offline="$OFFLINE" \
                            --definitions="$join_defs" \
                            --seed="$seed" \
                            --dry-run=no \
                            --empty=create \
                            --size=auto \
                            --json=pretty \
                            --defer-partitions=linux-generic \
                            "$imgs/join-source")

    join_roothash=$(jq -r ".[] | select(.type == \"root-${architecture}\") | .roothash" <<<"$output")

    echo -n "$join_roothash" | \
        openssl smime -sign -in /dev/stdin \
                      -inkey "$defs/verity.key" \
                      -signer "$defs/verity.crt" \
                      -noattr -binary -outform der \
                      -out "$imgs/join.roothash.p7s"

    # Exercise the inline base64 form of --join-signature.
    join_output=$(systemd-repart --offline="$OFFLINE" \
                                  --definitions="$join_defs" \
                                  --seed="$seed" \
                                  --dry-run=no \
                                  --json=pretty \
                                  --join-signature="$join_roothash:base64:$(base64 -w0 "$imgs/join.roothash.p7s")" \
                                  --certificate="$defs/verity.crt" \
                                  "$imgs/join-source")

    assert_eq "$join_roothash" "$(jq -r ".[] | select(.type == \"linux-generic\") | .roothash" <<<"$join_output")"
    join_sig_start=$(jq -r '.[] | select(.type == "linux-generic") | .offset' <<<"$join_output")
    join_sig_size=$(jq -r '.[] | select(.type == "linux-generic") | .raw_size' <<<"$join_output")
    dd if="$imgs/join-source" iflag=skip_bytes,count_bytes skip="$join_sig_start" count="$join_sig_size" status=none |
        tr -d '\000' |
        jq -e --arg roothash "$join_roothash" '.rootHash == $roothash and (.signature | type == "string" and length > 0)' >/dev/null

    # Check that we can dissect, mount and unmount a repart verity image. (and that the image UUID is deterministic)

    if systemd-detect-virt --quiet --container; then
        echo "Skipping verity test dissect part in container."
        return
    fi

    systemd-dissect "$imgs/verity" --root-hash "$drh"
    systemd-dissect "$imgs/verity" --root-hash "$drh" --json=short | grep '"imageUuid":"1d2ce291-7cce-4f7d-bc83-fdb49ad74ebd"' >/dev/null
    systemd-dissect "$imgs/verity" --root-hash "$drh" -M "$imgs/mnt"
    systemd-dissect -U "$imgs/mnt"

    systemd-dissect "$imgs/offline" --root-hash "$offline_drh"
    systemd-dissect "$imgs/offline" --root-hash "$offline_drh" --json=short | grep '"imageUuid":"1d2ce291-7cce-4f7d-bc83-fdb49ad74ebd"' >/dev/null
    systemd-dissect "$imgs/offline" --root-hash "$offline_drh" -M "$imgs/mnt"
    systemd-dissect -U "$imgs/mnt"
}

testcase_verity_explicit_block_size() {
    local defs imgs loop

    if systemd-detect-virt --quiet --container; then
        echo "Skipping verity block size tests in container."
        return
    fi

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"

    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    echo "*** varying-dm-verity-block-sizes ***"

    tee "$defs/verity-data.conf" <<EOF
[Partition]
Type=root-${architecture}
CopyFiles=${defs}
Verity=data
VerityMatchKey=root
Minimize=guess
EOF

    tee "$defs/verity-hash.conf" <<EOF
[Partition]
Type=root-${architecture}-verity
Verity=hash
VerityMatchKey=root
VerityHashBlockSizeBytes=1024
VerityDataBlockSizeBytes=4096
Minimize=yes
EOF

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --dry-run=no \
                   --empty=create \
                   --size=auto \
                   --json=pretty \
                   "$imgs/verity"

    loop="$(losetup --partscan --show --find "$imgs/verity")"

    # Make sure the loopback device gets cleaned up
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs' ; losetup -d '$loop'" RETURN ERR

    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "${loop:?}p1" "${loop:?}p2"

    # Check that the verity block sizes are as expected
    veritysetup dump "${loop}p2" | grep 'Data block size:' | grep '4096' >/dev/null
    veritysetup dump "${loop}p2" | grep 'Hash block size:' | grep '1024' >/dev/null
}

testcase_verity_signature_reproducible() {
    local defs imgs key output roothash deterministic=1
    local -a sigs

    # systemd-repart signs the root hash without signed attributes, so the signature only depends on the
    # key and the root hash. An ECDSA signature also contains a nonce. systemd-repart has to derive the
    # nonce from the key and the root hash (RFC 6979). Otherwise the signature, and with it the image,
    # differs on every build. Build the same image twice with a P-256 key and twice with an RSA key. Check
    # that every signature verifies against its certificate, and that the two builds with the same key
    # have the same signature. For the RSA key, also check that `openssl smime` creates the same
    # signature. Finally, check that systemd-repart refuses a private key that doesn't belong to the
    # certificate.

    if ! command -v mkfs.erofs >/dev/null; then
        echo "mkfs.erofs not found, skipping."
        return
    fi

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
            -keyout "$defs/ecdsa.key" -out "$defs/ecdsa.crt" -subj /CN=verity -days 2 2>/dev/null
    openssl req -x509 -newkey rsa:2048 -nodes \
            -keyout "$defs/rsa.key" -out "$defs/rsa.crt" -subj /CN=verity -days 2 2>/dev/null

    # OpenSSL supports deterministic nonces since 3.2. With an older OpenSSL, the ECDSA signatures differ.
    if ! openssl dgst -sha256 -sign "$defs/ecdsa.key" -sigopt nonce-type:1 -out /dev/null /dev/null; then
        echo "OpenSSL doesn't support deterministic ECDSA nonces, not comparing the ECDSA signatures."
        deterministic=0
    fi

    mkdir "$defs/tree"
    echo verity >"$defs/tree/file"

    tee "$defs/verity-data.conf" <<EOF
[Partition]
Type=root-${architecture}
Format=erofs
CopyFiles=$defs/tree:/
Verity=data
VerityMatchKey=root
Minimize=best
EOF

    tee "$defs/verity-hash.conf" <<EOF
[Partition]
Type=root-${architecture}-verity
Verity=hash
VerityMatchKey=root
Minimize=best
EOF

    tee "$defs/verity-sig.conf" <<EOF
[Partition]
Type=root-${architecture}-verity-sig
Verity=signature
VerityMatchKey=root
EOF

    for key in ecdsa rsa; do
        sigs=()
        for i in 1 2; do
            output=$(env SOURCE_DATE_EPOCH=0 \
                         systemd-repart --offline="$OFFLINE" \
                                        --definitions="$defs" \
                                        --seed="$seed" \
                                        --dry-run=no \
                                        --empty=create \
                                        --size=auto \
                                        --split=yes \
                                        --json=pretty \
                                        --private-key="$defs/$key.key" \
                                        --certificate="$defs/$key.crt" \
                                        "$imgs/$key$i")
            sigs+=("$(jq -r ".[] | select(.type == \"root-${architecture}-verity-sig\") | .split_path" <<<"$output")")
        done

        roothash="$(jq -r .rootHash "${sigs[0]}")"
        assert_eq "$roothash" "$(jq -r .rootHash "${sigs[1]}")"
        if [[ "$key" == rsa || "$deterministic" == 1 ]]; then
            assert_eq "$(jq -r .signature "${sigs[0]}")" "$(jq -r .signature "${sigs[1]}")"
        fi

        # Check that the signature verifies against the certificate.
        jq -r .signature "${sigs[0]}" | base64 --decode >"$imgs/$key.p7s"
        printf '%s' "$roothash" >"$imgs/roothash"
        openssl cms -verify -inform DER -binary -nointern -purpose any \
                -certfile "$defs/$key.crt" -CAfile "$defs/$key.crt" \
                -in "$imgs/$key.p7s" -content "$imgs/roothash" -out /dev/null
    done

    # A signature with an RSA key has no nonce. Check that systemd-repart creates the same signature as
    # `openssl smime` creates for the root hash.
    openssl smime -sign -noattr -binary -outform DER \
            -signer "$defs/rsa.crt" -inkey "$defs/rsa.key" \
            -in "$imgs/roothash" -out "$imgs/rsa-openssl.p7s"
    cmp "$imgs/rsa.p7s" "$imgs/rsa-openssl.p7s"

    # A private key that doesn't belong to the certificate must be refused.
    (! systemd-repart --offline="$OFFLINE" \
                      --definitions="$defs" \
                      --seed="$seed" \
                      --dry-run=no \
                      --empty=create \
                      --size=auto \
                      --split=yes \
                      --private-key="$defs/ecdsa.key" \
                      --certificate="$defs/rsa.crt" \
                      "$imgs/mismatch")
}

testcase_verity_hash_size_from_data_size() {
    local defs imgs loop

    if systemd-detect-virt --quiet --container; then
        echo "Skipping verity hash size from data size test in container."
        return
    fi

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"

    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    echo "*** dm-verity-hash-size-from-data-size ***"

    # create minimized data partition with SizeMaxBytes=
    tee "$defs/verity-data.conf" <<EOF
[Partition]
Type=root-${architecture}
CopyFiles=${defs}
Verity=data
VerityMatchKey=root
Minimize=guess
SizeMaxBytes=10G
EOF

    # create hash partition, its size will be derived from SizeMaxBytes= of the data partition
    tee "$defs/verity-hash.conf" <<EOF
[Partition]
Type=root-${architecture}-verity
Verity=hash
VerityMatchKey=root
VerityHashBlockSizeBytes=4096
VerityDataBlockSizeBytes=4096
EOF

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --dry-run=no \
                   --empty=create \
                   --size=auto \
                   --json=pretty \
                   "$imgs/verity"

    loop="$(losetup --partscan --show --find "$imgs/verity")"

    # Make sure the loopback device gets cleaned up
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs' ; losetup -d '$loop'" RETURN ERR

    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "${loop:?}p1" "${loop:?}p2"

    output=$(sfdisk -J "$loop")

    # size of the hash partition, as determined by calculate_verity_hash_size()
    # for 10GiB data partition and hash / data block size of 4096B
    hash_bytes=84557824
    hash_sectors_expected=$((hash_bytes / 512))

    hash_sectors_actual=$(jq -r ".partitiontable.partitions | map(select(.name == \"root-${architecture}-verity\")) | .[].size" <<<"$output")

    assert_eq "$hash_sectors_expected" "$hash_sectors_actual"

    data_sectors=$(jq -r ".partitiontable.partitions | map(select(.name == \"root-${architecture}\")) | .[].size" <<<"$output")
    data_bytes=$((data_sectors * 512))
    data_verity_blocks=$((data_bytes / 4096))

    # The actual data partition is much smaller than 10GiB, i.e. also smaller than 100MiB
    assert_rc 0 test $data_bytes -lt $((100 * 1024 * 1024))

    # Check that the verity hash tree is created from the actual on-disk data, not the custom size
    veritysetup dump "${loop}p2" | grep 'Data blocks:' | grep "$data_verity_blocks" >/dev/null
}

testcase_verity_encrypt() {
    local defs imgs output loop drh hrh part_size dm_devno verity_dep

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    echo "*** dm-verity + LUKS2 (verity envelope around encrypted data) ***"

    echo -n "wetterfrosch" >"$imgs/key"

    # Encrypting verity hash partitions must be refused
    tee "$defs/verity-data.conf" <<EOF
[Partition]
Type=root-${architecture}
CopyFiles=${defs}
Verity=data
VerityMatchKey=root
Encrypt=key-file
SizeMaxBytes=1G
EOF

    tee "$defs/verity-hash.conf" <<EOF
[Partition]
Type=root-${architecture}-verity
Verity=hash
VerityMatchKey=root
Encrypt=key-file
EOF

    (! systemd-repart --offline="$OFFLINE" \
                      --definitions="$defs" \
                      --seed="$seed" \
                      --dry-run=yes \
                      --empty=create \
                      --size=auto \
                      --key-file="$imgs/key" \
                      "$imgs/refused")

    # Minimize= on the hash partition of an encrypted data partition must be refused. Set Minimize= on the
    # data partition as well, so that the generic "data partition does not set CopyBlocks= or Minimize="
    # check doesn't fire first and the encryption-specific check is actually reached.
    tee "$defs/verity-data.conf" <<EOF
[Partition]
Type=root-${architecture}
Format=ext4
CopyFiles=${defs}
Verity=data
VerityMatchKey=root
Encrypt=key-file
Minimize=guess
SizeMaxBytes=1G
EOF

    tee "$defs/verity-hash.conf" <<EOF
[Partition]
Type=root-${architecture}-verity
Verity=hash
VerityMatchKey=root
Minimize=yes
EOF

    (! systemd-repart --offline="$OFFLINE" \
                      --definitions="$defs" \
                      --seed="$seed" \
                      --dry-run=yes \
                      --empty=create \
                      --size=auto \
                      --key-file="$imgs/key" \
                      "$imgs/refused") |& grep "Minimize= cannot be set for verity hash partitions whose data partition is encrypted" >/dev/null

    # Now a valid combination: the hash partition is sized via SizeMaxBytes= of the data partition
    tee "$defs/verity-data.conf" <<EOF
[Partition]
Type=root-${architecture}
CopyFiles=${defs}
Verity=data
VerityMatchKey=root
Encrypt=key-file
SizeMaxBytes=1G
EOF

    tee "$defs/verity-hash.conf" <<EOF
[Partition]
Type=root-${architecture}-verity
Verity=hash
VerityMatchKey=root
EOF

    output=$(systemd-repart --offline="$OFFLINE" \
                            --definitions="$defs" \
                            --seed="$seed" \
                            --dry-run=no \
                            --empty=create \
                            --size=auto \
                            --key-file="$imgs/key" \
                            --json=pretty \
                            "$imgs/verity-encrypt")

    drh=$(jq -r ".[] | select(.type == \"root-${architecture}\") | .roothash" <<<"$output")
    hrh=$(jq -r ".[] | select(.type == \"root-${architecture}-verity\") | .roothash" <<<"$output")

    assert_neq "$drh" "null"
    assert_eq "$drh" "$hrh"

    if systemd-detect-virt --quiet --container; then
        echo "Skipping verity+encrypt test dissect part in container."
        return
    fi

    loop="$(systemd-dissect --attach "$imgs/verity-encrypt")"

    # Make sure the loopback device gets cleaned up
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs' ; systemd-dissect --detach '$loop'" RETURN ERR

    # The data partition must contain LUKS ciphertext as its outermost layer ...
    blkid --output value --match-tag TYPE "${loop}p1" | grep -x crypto_LUKS

    # ... and the verity hash data must cover exactly that ciphertext
    veritysetup verify "${loop}p1" "${loop}p2" "$drh"

    # Dissection must set up verity as the outer envelope and LUKS inside of it. The LUKS passphrase is
    # picked up via the dissect.passphrase credential.
    mkdir -p "$imgs/creds"
    echo -n "wetterfrosch" >"$imgs/creds/dissect.passphrase"

    systemd-dissect --root-hash "$drh" "$imgs/verity-encrypt"
    systemd-dissect --root-hash "$drh" --validate --image-policy "root=encrypted+verity" "$imgs/verity-encrypt"
    # A policy that doesn't allow encryption must be refused
    (! systemd-dissect --root-hash "$drh" --validate --image-policy "root=verity" "$imgs/verity-encrypt")

    CREDENTIALS_DIRECTORY="$imgs/creds" systemd-dissect --root-hash "$drh" -M "$imgs/verity-encrypt" "$imgs/mnt"

    # shellcheck disable=SC2064
    trap "umount --quiet --recursive '$imgs/mnt' || : ; rm -rf '$defs' '$imgs' ; systemd-dissect --detach '$loop'" RETURN ERR

    # Check that both DM layers are stacked as expected: the mounted device is a LUKS volume backed by a
    # dm-verity device
    dm_devno=$(findmnt --noheadings --output MAJ:MIN "$imgs/mnt" | tr -d ' ')
    [[ "$(dmsetup table -j "${dm_devno%%:*}" -m "${dm_devno##*:}" | cut -d' ' -f3)" == "crypt" ]]
    verity_dep=$(dmsetup deps -o devname -j "${dm_devno%%:*}" -m "${dm_devno##*:}" | sed 's/.*(\(.*\))/\1/')
    [[ "$(dmsetup table "$verity_dep" | cut -d' ' -f3)" == "verity" ]]

    # The copied-in files must be intact
    cmp "$defs/verity-data.conf" "$imgs/mnt$defs/verity-data.conf"

    systemd-dissect -U "$imgs/mnt"

    # Now corrupt a block in the middle of the encrypted data partition and check that verification fails
    part_size=$(blockdev --getsize64 "${loop}p1")
    dd if=/dev/urandom of="${loop}p1" bs=4096 count=1 seek=$(( part_size / 2 / 4096 )) oflag=direct conv=notrunc
    (! veritysetup verify "${loop}p1" "${loop}p2" "$drh")
}

testcase_exclude_files() {
    local defs imgs root output

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    root="$(mktemp --directory "/var/tmp/test-repart.root.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs' '$root'" RETURN
    chmod 0755 "$defs"

    echo "*** file exclusion ***"

    touch "$root/abc"
    mkdir "$root/usr"
    touch "$root/usr/def"
    touch "$root/usr/qed"
    mkdir "$root/tmp"
    touch "$root/tmp/prs"
    mkdir "$root/proc"
    touch "$root/proc/prs"
    mkdir "$root/zzz"
    mkdir "$root/zzz/usr"
    touch "$root/zzz/usr/prs"
    mkdir "$root/zzz/proc"
    touch "$root/zzz/proc/prs"

    tee "$defs/00-root.conf" <<EOF
[Partition]
Type=root-${architecture}
CopyFiles=/
CopyFiles=/zzz:/
CopyFiles=/:/oiu
ExcludeFilesTarget=/oiu/usr
EOF

    tee "$defs/10-usr.conf" <<EOF
[Partition]
Type=usr-${architecture}
CopyFiles=/usr:/
ExcludeFiles=/usr/qed
EOF

    output=$(systemd-repart --offline="$OFFLINE" \
                            --definitions="$defs" \
                            --seed="$seed" \
                            --dry-run=no \
                            --empty=create \
                            --size=auto \
                            --json=pretty \
                            --root="$root" \
                            "$imgs/zzz")

    if systemd-detect-virt --quiet --container; then
        echo "Skipping issue 24786 test loop/mount parts in container."
        return
    fi

    loop=$(losetup -P --show -f "$imgs/zzz")
    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "${loop:?}p1" "${loop:?}p2"

    # Test that /usr/def did not end up in the root partition but other files did.
    mkdir "$imgs/mnt"
    mount -t ext4 "${loop}p1" "$imgs/mnt"
    assert_rc 0 ls "$imgs/mnt/abc"
    assert_rc 0 ls "$imgs/mnt/usr"
    assert_rc 2 ls "$imgs/mnt/usr/def"

    # Test that /zzz/usr/prs did not end up in the root partition under /usr but did end up in /zzz/usr/prs
    assert_rc 2 ls "$imgs/mnt/usr/prs"
    assert_rc 0 ls "$imgs/mnt/zzz/usr/prs"

    # Test that /tmp/prs did not end up in the root partition but /tmp did.
    assert_rc 0 ls "$imgs/mnt/tmp"
    assert_rc 2 ls "$imgs/mnt/tmp/prs"

    # Test that /usr/qed did not end up in the usr partition but /usr/def did.
    mount -t ext4 "${loop}p2" "$imgs/mnt/usr"
    assert_rc 0 ls "$imgs/mnt/usr/def"
    assert_rc 2 ls "$imgs/mnt/usr/qed"

    # Test that /zzz/proc/prs did not end up in the root partition but /proc did.
    assert_rc 0 ls "$imgs/mnt/proc"
    assert_rc 2 ls "$imgs/mnt/proc/prs"

    # Test that /zzz/usr/prs did not end up in the usr partition.
    assert_rc 2 ls "$imgs/mnt/usr/prs"

    # Test that /oiu/ and /oiu/zzz ended up in the root partition but /oiu/usr did not.
    assert_rc 0 ls "$imgs/mnt/oiu"
    assert_rc 0 ls "$imgs/mnt/oiu/zzz"
    assert_rc 2 ls "$imgs/mnt/oiu/usr"

    umount -R "$imgs/mnt"
    losetup -d "$loop"
}

testcase_minimize() {
    local defs imgs output

    echo "*** minimization ***"

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN

    for format in ext4 vfat erofs; do
        if ! command -v "mkfs.$format" >/dev/null; then
            continue
        fi

        tee "$defs/root-$format.conf" <<EOF
[Partition]
Type=root-${architecture}
Format=${format}
CopyFiles=${defs}
Minimize=guess
EOF
    done

    if command -v mkfs.btrfs >/dev/null; then
        for minimize in guess best; do
            tee "$defs/root-btrfs-${minimize}.conf" <<EOF
[Partition]
Type=root-${architecture}
Format=btrfs
CopyFiles=${defs}
Minimize=${minimize}
EOF
        done
    fi

    if command -v mksquashfs >/dev/null; then
        tee "$defs/root-squashfs.conf" <<EOF
[Partition]
Type=root-${architecture}
Format=squashfs
CopyFiles=${defs}
Minimize=best
EOF
    fi

    output=$(systemd-repart --offline="$OFFLINE" \
                            --definitions="$defs" \
                            --seed="$seed" \
                            --dry-run=no \
                            --empty=create \
                            --size=auto \
                            --json=pretty \
                            "$imgs/zzz")

    # Check that we can dissect, mount and unmount a minimized image.

    if systemd-detect-virt --quiet --container; then
        echo "Skipping minimize dissect, mount and unmount test in container."
        return
    fi

    systemd-dissect "$imgs/zzz"
    systemd-dissect "$imgs/zzz" -M "$imgs/mnt"
    systemd-dissect -U "$imgs/mnt"
}

testcase_free_area_calculation() {
    local defs imgs output

    if ! command -v mksquashfs >/dev/null; then
        echo "Skipping free area calculation test without squashfs."
        return
    fi

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    # https://github.com/systemd/systemd/issues/28225
    echo "*** free area calculation ***"

    tee "$defs/00-ESP.conf" <<EOF
[Partition]
Type         = esp
Label        = ESP
Format       = vfat

SizeMinBytes = 128M
SizeMaxBytes = 128M

# Sufficient for testing
CopyFiles    = /etc:/
EOF

    tee "$defs/10-os.conf" <<EOF
[Partition]
Type           = root-${architecture}
Label          = test
Format         = squashfs

Minimize       = best
# Sufficient for testing
CopyFiles      = /etc/:/

VerityMatchKey = os
Verity         = data
EOF

    tee "$defs/11-os-verity.conf" <<EOF
[Partition]
Type           = root-${architecture}-verity
Label          = test

Minimize       = best

VerityMatchKey = os
Verity         = hash
EOF

    # Set sector size for VFAT to 512 bytes because there will not be enough FAT clusters otherwise
    output1=$(SYSTEMD_REPART_MKFS_OPTIONS_VFAT="-S 512" systemd-repart \
                                              --definitions="$defs" \
                                              --seed="$seed" \
                                              --dry-run=no \
                                              --empty=create \
                                              --size=auto \
                                              --sector-size=4096 \
                                              --defer-partitions=esp \
                                              --json=pretty \
                                              "$imgs/zzz")

    # The second invocation
    output2=$(SYSTEMD_REPART_MKFS_OPTIONS_VFAT="-S 512" systemd-repart \
                                              --definitions="$defs" \
                                              --seed="$seed" \
                                              --dry-run=no \
                                              --empty=allow \
                                              --size=auto \
                                              --sector-size=4096 \
                                              --defer-partitions=esp \
                                              --json=pretty \
                                              "$imgs/zzz")

    diff -u <(echo "$output1" | grep -E "(offset|raw_size|raw_padding)") \
            <(echo "$output2" | grep -E "(offset|raw_size|raw_padding)")
}

test_sector() {
    local defs imgs output loop
    local start size ratio
    local sector="${1?}"

    if systemd-detect-virt --quiet --container; then
        echo "Skipping sector size tests in container."
        return
    fi

    echo "*** sector sizes ***"

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN

    tee "$defs/a.conf" <<EOF
[Partition]
Type=root
SizeMaxBytes=15M
SizeMinBytes=15M
EOF
    tee "$defs/b.conf" <<EOF
[Partition]
Type=linux-generic
Weight=250
EOF

    tee "$defs/c.conf" <<EOF
[Partition]
Type=linux-generic
Weight=750
EOF

    truncate -s 100m "$imgs/$sector.img"
    loop=$(losetup -b "$sector" -P --show -f "$imgs/$sector.img" )
    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "${loop:?}"

    systemd-repart --offline="$OFFLINE" \
                   --pretty=yes \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --empty=require \
                   --dry-run=no \
                   "$loop"

    sfdisk --verify "$loop"
    output=$(sfdisk --dump "$loop")
    losetup -d "$loop"

    ratio=$(( sector / 512 ))
    start=$(( 2048 / ratio ))
    size=$(( 30720 / ratio ))
    assert_in "${loop}p1 : start= *${start}, size= *${size}, type=${root_guid}, uuid=${root_uuid}, name=\"root-${architecture}\", attrs=\"GUID:59\"" "$output"
    start=$(( start + size ))
    size=$(( 42992 / ratio ))
    assert_in "${loop}p2 : start= *${start}, size= *${size}, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid=DF71F5E3-080A-4D16-824B-18591B881380, name=\"linux-generic\"" "$output"
    start=$(( start + size ))
    size=$(( 129000 / ratio ))
    assert_in "${loop}p3 : start= *${start}, size= *${size}, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid=DB081670-07AE-48CA-9F5E-813D5E40B976, name=\"linux-generic-2\"" "$output"
}

testcase_sector() {
    # Valid block sizes on the Linux block layer are >= 512 and <= PAGE_SIZE, and
    # must be powers of 2. Which leaves exactly four different ones to test on
    # typical hardware
    test_sector 512
    test_sector 1024
    test_sector 2048
    test_sector 4096
}

testcase_dropped_partitions() {
    local workdir image defs

    workdir="$(mktemp --directory "/tmp/test-repart.dropped-partitions.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '${workdir:?}'" RETURN

    image="$workdir/image.img"
    truncate -s 32M "$image"

    defs="$workdir/defs"
    mkdir "$defs"
    echo -ne "[Partition]\nType=root\n" >"$defs/10-part1.conf"
    echo -ne "[Partition]\nType=root\nSizeMinBytes=1T\nPriority=1\n" >"$defs/11-dropped-first.conf"
    echo -ne "[Partition]\nType=root\n" >"$defs/12-part2.conf"
    echo -ne "[Partition]\nType=root\nSizeMinBytes=1T\nPriority=2\n" >"$defs/13-dropped-second.conf"

    systemd-repart --empty=allow --pretty=yes --dry-run=no --definitions="$defs" "$image"

    sfdisk -q -l "$image"
    [[ "$(sfdisk -q -l "$image" | grep -c "$image")" -eq 2 ]]
}

testcase_urandom() {
    local workdir image defs

    workdir="$(mktemp --directory "/tmp/test-repart.urandom.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '${workdir:?}'" RETURN

    image="$workdir/image.img"
    truncate -s 32M "$image"

    defs="$workdir/defs"
    mkdir "$defs"
    echo -ne "[Partition]\nType=swap\nCopyBlocks=/dev/urandom\n" >"$defs/10-urandom.conf"

    systemd-repart --empty=force --pretty=yes --dry-run=no --definitions="$defs" "$image"

    sfdisk -q -l "$image"
    [[ "$(sfdisk -q -l "$image" | grep -c "$image")" -eq 1 ]]
}

testcase_list_devices() {
    systemd-repart --list-devices
}

testcase_compression() {
    local workdir image defs

    workdir="$(mktemp --directory "/tmp/test-repart.compression.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '${workdir:?}'" RETURN

    image="$workdir/image.img"
    defs="$workdir/defs"
    mkdir "$defs"

    # TODO: add btrfs once btrfs-progs v6.11 is available in distributions.
    for format in squashfs erofs; do
        case "$format" in
            squashfs)
                command -v mksquashfs >/dev/null || continue ;;
            *)
                command -v "mkfs.$format" || continue ;;
        esac

        [[ "$format" == "squashfs" ]] && compression=zstd
        [[ "$format" == "erofs" ]] && compression=lz4hc

        tee "$defs/10-root.conf" <<EOF
[Partition]
Type=root
Format=$format
Compression=$compression
CompressionLevel=3
CopyFiles=$defs:/def
SizeMinBytes=48M
EOF

        rm -f "$image"
        systemd-repart --empty=create --size=auto --pretty=yes --dry-run=no --definitions="$defs" "$image"
    done
}

testcase_random_seed() {
    local defs imgs output

    # For issue #34257

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    tee "$defs/root.conf" <<EOF
[Partition]
Type=root
EOF

    tee "$defs/home.conf" <<EOF
[Partition]
Type=home
Label=home-first
EOF

    tee "$defs/swap.conf" <<EOF
[Partition]
Type=swap
SizeMaxBytes=64M
PaddingMinBytes=92M
EOF

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --empty=create \
                   --size=1G \
                   --dry-run=no \
                   --seed=random \
                   --offline="$OFFLINE" \
                   --json=pretty \
                   "$imgs/zzz"

    sfdisk -d "$imgs/zzz"
    [[ "$(sfdisk -d "$imgs/zzz" | grep -F 'uuid=' | awk '{ print $8 }' | sort -u | wc -l)" == "3" ]]
}

testcase_make_symlinks() {
    local defs imgs output epoch

    if systemd-detect-virt --quiet --container; then
        echo "Skipping MakeSymlinks= test in container."
        return
    fi

    # For issue #34257

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    tee "$defs/root.conf" <<EOF
[Partition]
Type=root
MakeDirectories=/dir
MakeSymlinks=/foo:/bar
MakeSymlinks=/dir/foo:/bar
MakeSymlinks=/dir/foo-%a:/bar-%a
MakeSymlinks=/dir/bar-%a:../bar-%a
EOF

    # Build with an epoch, so that this also covers do_make_symlinks()' time stamping. It has to
    # stamp the symlink itself and repair the directory it lands in, because creating an entry there
    # bumps that directory back to the wall clock.
    epoch=1700000000

    env SOURCE_DATE_EPOCH="$epoch" \
        systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --empty=create \
                   --size=1G \
                   --dry-run=no \
                   --offline="$OFFLINE" \
                   --json=pretty \
                   "$imgs/zzz"

    systemd-dissect "$imgs/zzz" -M "$imgs/mnt"
    assert_eq "$(readlink "$imgs/mnt/foo")" "/bar"
    assert_eq "$(readlink "$imgs/mnt/dir/foo")" "/bar"
    assert_eq "$(readlink "$imgs/mnt/dir/foo-${architecture}")" "/bar-${architecture}"
    assert_eq "$(readlink "$imgs/mnt/dir/bar-${architecture}")" "../bar-${architecture}"

    # the symlink's own mtime (no -L)
    assert_eq "$(stat -c %Y "$imgs/mnt/dir/foo")" "$epoch"
    # a MakeDirectories= dir, stamped with the epoch and then bumped by the symlinks below it.
    assert_eq "$(stat -c %Y "$imgs/mnt/dir")" "$epoch"

    systemd-dissect -U "$imgs/mnt"
}

testcase_make_mount_nodes() {
    local defs imgs epoch

    if systemd-detect-virt --quiet --container; then
        echo "Skipping MakeMountNodes= test in container."
        return
    fi

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    tee "$defs/root.conf" <<EOF
[Partition]
Type=root
Format=ext4
MakeDirectories=/existing
MakeMountNodes=/usr /home /existing /a/b/c
EOF

    epoch=1700000000

    env SOURCE_DATE_EPOCH="$epoch" \
        systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --empty=create \
                   --size=1G \
                   --dry-run=no \
                   --json=pretty \
                   "$imgs/zzz"

    systemd-dissect "$imgs/zzz" -M "$imgs/mnt"

    for d in usr home existing a/b/c; do
        assert_eq "$(stat -c %F:%a "$imgs/mnt/$d")" "directory:0"
        assert_eq "$(stat -c %Y "$imgs/mnt/$d")" "$epoch"
        assert_eq "$(find "$imgs/mnt/$d" -mindepth 1 | wc -l)" "0"
    done

    # Parent directories are created with the usual MakeDirectories= mode, and their mtime is clamped
    assert_eq "$(stat -c %a "$imgs/mnt/a/b")" "755"
    assert_eq "$(stat -c %Y "$imgs/mnt/a/b")" "$epoch"

    # The immutable flag is only set when populating the mounted file system, mkfs does not carry it over
    # from a staging directory.
    if [[ "$OFFLINE" == "no" ]]; then
        for d in usr home existing a/b/c; do
            assert_in "i" "$(lsattr -d "$imgs/mnt/$d" | cut -d " " -f1)"
        done
        (! mkdir "$imgs/mnt/usr/foo")
    fi

    systemd-dissect -U "$imgs/mnt"

    # A mount node that is not empty is refused
    rm -f "$imgs/zzz"
    tee "$defs/root.conf" <<EOF
[Partition]
Type=root
Format=ext4
MakeDirectories=/srv/foo
MakeMountNodes=/srv
EOF

    (! systemd-repart --offline="$OFFLINE" \
                      --definitions="$defs" \
                      --empty=create \
                      --size=1G \
                      --dry-run=no \
                      "$imgs/zzz")

    # The root directory and nested mount nodes are refused
    for nodes in "/" "/a /a/b" "/a/b /a"; do
        rm -f "$imgs/zzz"
        tee "$defs/root.conf" <<EOF
[Partition]
Type=root
Format=ext4
MakeMountNodes=$nodes
EOF

        (! systemd-repart --offline="$OFFLINE" \
                          --definitions="$defs" \
                          --empty=create \
                          --size=1G \
                          --dry-run=no \
                          "$imgs/zzz")
    done
}

testcase_fallback_partitions() {
    local workdir image defs

    workdir="$(mktemp --directory "/tmp/test-repart.fallback.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '${workdir:?}'" RETURN

    image="$workdir/image.img"
    defs="$workdir/defs"
    mkdir "$defs"

    tee "$defs/10-esp.conf" <<EOF
[Partition]
Type=esp
Format=vfat
SizeMinBytes=10M
EOF

    tee "$defs/20-xbootldr.conf" <<EOF
[Partition]
Type=xbootldr
Format=vfat
SizeMinBytes=100M
SupplementFor=10-esp
EOF

    # Blank disk => big ESP should be created

    systemd-repart --empty=create --size=auto --dry-run=no --definitions="$defs" "$image"

    output=$(sfdisk -d "$image")
    assert_in "${image}1 : start=        2048, size=      532480, type=${esp_guid}" "$output"
    assert_not_in "${image}2" "$output"

    # Disk with small ESP => ESP grows

    sfdisk "$image" <<EOF
label: gpt
size=10M, type=${esp_guid}
EOF

    systemd-repart --dry-run=no --definitions="$defs" "$image"

    output=$(sfdisk -d "$image")
    assert_in "${image}1 : start=        2048, size=      532480, type=${esp_guid}" "$output"
    assert_not_in "${image}2" "$output"

    # Disk with small ESP that can't grow => XBOOTLDR created

    truncate -s 400M "$image"
    sfdisk "$image" <<EOF
label: gpt
size=10M, type=${esp_guid},
size=10M, type=${root_guid},
EOF

    systemd-repart --dry-run=no --definitions="$defs" "$image"

    output=$(sfdisk -d "$image")
    assert_in "${image}1 : start=        2048, size=       20480, type=${esp_guid}" "$output"
    assert_in "${image}3 : start=       43008, size=      776152, type=${xbootldr_guid}" "$output"

    # Disk with existing XBOOTLDR partition => XBOOTLDR grows, small ESP created

    sfdisk "$image" <<EOF
label: gpt
size=10M, type=${xbootldr_guid},
EOF

    systemd-repart --dry-run=no --definitions="$defs" "$image"

    output=$(sfdisk -d "$image")
    assert_in "${image}1 : start=        2048, size=      284632, type=${xbootldr_guid}" "$output"
    assert_in "${image}2 : start=      286680, size=      532480, type=${esp_guid}" "$output"
}

testcase_fallback_partitions_copy_files() {
    local workdir defs image root output

    if ! command -v mtype >/dev/null; then
        echo "Skipping fallback partition copy test, mtools is not installed."
        return 0
    fi

    workdir="$(mktemp --directory /var/tmp/test-repart.fallback-copy.XXXXXXXXXX)"
    # shellcheck disable=SC2064
    trap "rm -rf '${workdir:?}'" RETURN

    defs="$workdir/defs"
    image="$workdir/image.raw"
    root="$workdir/root"
    mkdir -p "$defs" "$root/efi/EFI/BOOT" "$root/boot/EFI/Linux"
    echo bootloader >"$root/efi/EFI/BOOT/loader.efi"
    echo kernel >"$root/boot/EFI/Linux/kernel.efi"

    tee "$defs/10-esp.conf" <<EOF
[Partition]
Type=esp
Format=vfat
CopyFiles=/efi:/
SizeMinBytes=10M
SplitName=esp
EOF

    tee "$defs/20-xbootldr.conf" <<EOF
[Partition]
Type=xbootldr
Format=vfat
CopyFiles=/boot:/
SizeMinBytes=100M
SupplementFor=10-esp
EOF

    # Neither definition has subvolumes, but both CopyFiles= entries must survive the merge.
    systemd-repart --offline="$OFFLINE" \
                   --root="$root" \
                   --definitions="$defs" \
                   --empty=create \
                   --size=auto \
                   --dry-run=no \
                   --split=yes \
                   "$image"

    output="$(sfdisk --json "$image")"
    assert_eq "$(jq '.partitiontable.partitions | length' <<<"$output")" 1
    assert_eq "$(jq -r '.partitiontable.partitions[0].type' <<<"$output")" "$esp_guid"
    assert_eq "$(env MTOOLS_SKIP_CHECK=1 mtype -i "$workdir/image.esp.raw" ::/EFI/BOOT/loader.efi)" \
        bootloader
    assert_eq "$(env MTOOLS_SKIP_CHECK=1 mtype -i "$workdir/image.esp.raw" ::/EFI/Linux/kernel.efi)" \
        kernel
}

testcase_fallback_partitions_subvolumes() {
    local workdir defs image root output version

    if ! command -v btrfs >/dev/null || ! command -v mkfs.btrfs >/dev/null; then
        echo "Skipping fallback partition subvolume test, btrfs-progs is not installed."
        return 0
    fi

    version="$(btrfs --version)"
    version="${version%%$'\n'*}"
    if [[ "$OFFLINE" == "yes" ]] && \
        ! systemd-analyze compare-versions "${version#btrfs-progs }" ge v6.12; then
        echo "Skipping offline fallback partition subvolume test, btrfs-progs is older than v6.12."
        return 0
    fi

    if systemd-detect-virt --quiet --container; then
        echo "Skipping fallback partition subvolume test, mounting images requires loop devices."
        return 0
    fi

    workdir="$(mktemp --directory /var/tmp/test-repart.fallback-subvolumes.XXXXXXXXXX)"
    # shellcheck disable=SC2064
    trap "rm -rf '${workdir:?}'" RETURN

    defs="$workdir/defs"
    image="$workdir/image.raw"
    root="$workdir/root"
    mkdir -p "$defs" "$root/source/from-target" "$root/source/from-supplement" "$root/extra"
    echo target >"$root/source/from-target/file"
    echo supplement >"$root/source/from-supplement/file"
    echo extra >"$root/extra/extra-file"

    tee "$defs/10-root.conf" <<EOF
[Partition]
Type=root
Format=btrfs
CopyFiles=/source:/
Subvolumes=/from-target
SizeMinBytes=256M
EOF

    tee "$defs/20-supplement.conf" <<EOF
[Partition]
Type=linux-generic
Format=btrfs
CopyFiles=/extra:/
Subvolumes=/from-supplement
SupplementFor=10-root
EOF

    # Both path and source-inode maps have entries from each definition when copying /source.
    systemd-repart --offline="$OFFLINE" \
                   --root="$root" \
                   --definitions="$defs" \
                   --empty=create \
                   --size=auto \
                   --dry-run=no \
                   "$image"

    output="$(sfdisk --json "$image")"
    assert_eq "$(jq '.partitiontable.partitions | length' <<<"$output")" 1
    assert_eq "$(jq -r '.partitiontable.partitions[0].type' <<<"$output")" "$root_guid"
    # shellcheck disable=SC2016
    systemd-dissect --read-only --with "$image" bash -eux -c '
        btrfs subvolume show from-target
        btrfs subvolume show from-supplement
        cmp "$1/source/from-target/file" from-target/file
        cmp "$1/source/from-supplement/file" from-supplement/file
        cmp "$1/extra/extra-file" extra-file
    ' bash "$root"
}

testcase_btrfs() {
    local defs imgs output root

    if ! systemd-analyze compare-versions "$(btrfs --version | head -n 1 | awk '{ print $2 }')" ge v6.12; then
        echo "btrfs-progs is not installed or older than v6.12, skipping test."
        return 0
    fi

    if [[ "$OFFLINE" != "yes" ]]; then
        return 0
    fi

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    root="$(mktemp --directory "/var/test-repart.root.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs' '$root'" RETURN
    chmod 0755 "$defs"

    echo "*** testcase for btrfs ***"

    tee "$defs/root.conf" <<EOF
[Partition]
Type=root
Format=btrfs
MakeDirectories=/@ /@home
Subvolumes=/@ /@home
DefaultSubvolume=/@
MountPoint=/:"subvol=@,zstd:1,noatime,lazytime"
MountPoint=/home:"subvol=@home,zstd:1,noatime,lazytime"
EOF

    mkdir -p "$root"/etc

    systemd-repart --pretty=yes \
                   --definitions "$defs" \
                   --empty=create \
                   --size=1G \
                   --seed="$seed" \
                   --dry-run=no \
                   --offline=yes \
                   --generate-fstab "$root"/etc/fstab \
                   "$imgs/btrfs.img"

    sfdisk --dump "$imgs/btrfs.img"

    cat "$root"/etc/fstab
    grep -q 'UUID=[0-9a-f-]* / btrfs rw,nodev,suid,exec,subvol=@,zstd:1,noatime,lazytime 0 1' "$root"/etc/fstab
    grep -q 'UUID=[0-9a-f-]* /home btrfs rw,nodev,suid,exec,subvol=@home,zstd:1,noatime,lazytime 0 1' "$root"/etc/fstab
}

testcase_generate_fstab_var_tmp() {
    local defs imgs root

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    root="$(mktemp --directory "/var/test-repart.root.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs' '$root'" RETURN
    chmod 0755 "$defs"

    echo "*** testcase for mount options of /var/tmp/ in generated fstab ***"

    tee "$defs/tmp.conf" <<EOF
[Partition]
Type=tmp
Format=ext4
SizeMinBytes=64M
MountPoint=/should-be-reset-1
MountPoint=/should-be-reset-2:noatime
MountPoint=
MountPoint=/var/tmp
MountPoint=/var/tmp2:noatime
EOF

    tee "$defs/generic.conf" <<EOF
[Partition]
Type=linux-generic
Format=ext4
SizeMinBytes=64M
MountPoint=/tmp
MountPoint=/other
EOF

    mkdir -p "$root"/etc

    systemd-repart --pretty=yes \
                   --definitions "$defs" \
                   --empty=create \
                   --size=auto \
                   --seed="$seed" \
                   --dry-run=no \
                   --offline="$OFFLINE" \
                   --generate-fstab "$root"/etc/fstab \
                   "$imgs/tmp.img"

    cat "$root"/etc/fstab
    # By default the flags should match those of tmp.mount, but an explicitly configured atime mode wins
    grep '^UUID=[0-9a-f-]* /var/tmp ext4 rw,nodev,nosuid,exec,strictatime 0 2$' "$root"/etc/fstab >/dev/null
    grep '^UUID=[0-9a-f-]* /var/tmp2 ext4 rw,nodev,nosuid,exec,noatime 0 2$' "$root"/etc/fstab >/dev/null
    # The flags for /tmp/ and /var/tmp/ should not depend on the partition type
    grep '^UUID=[0-9a-f-]* /tmp ext4 rw,nodev,nosuid,exec,strictatime 0 2$' "$root"/etc/fstab >/dev/null
    grep '^UUID=[0-9a-f-]* /other ext4 rw,nodev,suid,exec 0 2$' "$root"/etc/fstab >/dev/null
    # An empty assignment resets the list
    (! grep 'should-be-reset' "$root"/etc/fstab)
}

testcase_btrfs_compression() {
    local defs imgs loop output

    if ! systemd-analyze compare-versions "$(btrfs --version | head -n 1 | awk '{ print $2 }')" ge v6.13; then
        echo "btrfs-progs is not installed or older than v6.13, skipping test."
        return 0
    fi

    defs="$(mktemp -d)"
    imgs="$(mktemp -d)"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    echo "*** testcase for btrfs compression with CopyFiles (OFFLINE=$OFFLINE) ***"

    # Must not be in tmpfs due to exclusions. It also must be large and
    # compressible so that the compression check succeeds later.
    src=/etc/test-source-file
    fallocate -l 1M "$src"

    tee "$defs/btrfs-compressed.conf" <<EOF
[Partition]
Type=linux-generic
Format=btrfs
Compression=zstd
CopyFiles=$src:/test-file
SizeMinBytes=100M
SizeMaxBytes=100M
EOF

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --empty=create \
                   --size=auto \
                   --dry-run=no \
                   --seed="$seed" \
                   "$imgs/btrfs-compressed.img" 2>&1 | tee "$imgs/repart-output.txt"
    rm "$src"

    output=$(cat "$imgs/repart-output.txt")

    assert_in "Rootdir from:" "$output"
    assert_in "Compress:" "$output"

    if [[ "$OFFLINE" == "yes" ]] || systemd-detect-virt --quiet --container; then
        echo "Skipping mount verification (requires loop devices)"
        return 0
    fi
    loop="$(losetup -P --show --find "$imgs/btrfs-compressed.img")"
    # shellcheck disable=SC2064
    trap "umount '$imgs/mount' 2>/dev/null || true; losetup -d '$loop' 2>/dev/null || true; rm -rf '$defs' '$imgs'" RETURN
    echo "Loop device: $loop"
    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "${loop:?}p1"

    mkdir -p "$imgs/mount"
    mount -t btrfs "${loop:?}p1" "$imgs/mount"

    [[ -f "$imgs/mount/test-file" ]]
    [[ "$(stat -c%s "$imgs/mount/test-file")" == "1048576" ]]

    if command -v compsize &>/dev/null; then
        output=$(compsize "$imgs/mount/test-file" 2>&1)
        assert_in "zstd" "$output"
    fi

    umount "$imgs/mount"
    losetup -d "$loop"
}

testcase_varlink_list_devices() {
    REPART="$(which systemd-repart)"
    varlinkctl introspect "$REPART"
    varlinkctl call "$REPART" --graceful=io.systemd.Repart.NoCandidateDevices --collect io.systemd.Repart.ListCandidateDevices '{}'
    varlinkctl call "$REPART" --graceful=io.systemd.Repart.NoCandidateDevices --collect io.systemd.Repart.ListCandidateDevices '{"ignoreRoot":true}'
    varlinkctl call "$REPART" --graceful=io.systemd.Repart.NoCandidateDevices --collect io.systemd.Repart.ListCandidateDevices '{"ignoreEmpty":true}'
    varlinkctl call "$REPART" --graceful=io.systemd.Repart.NoCandidateDevices --collect io.systemd.Repart.ListCandidateDevices '{"ignoreEmpty":true,"ignoreRoot":true}'

    varlinkctl call /run/systemd/io.systemd.Repart --graceful=io.systemd.Repart.NoCandidateDevices --collect io.systemd.Repart.ListCandidateDevices '{"ignoreEmpty":true,"ignoreRoot":true}'
}

testcase_varlink_subscribe_devices() {
    local imgs subscribe_log pre_existing_log loop loop2 mark non_sub_output
    local sub_unit="test-repart-subscribe.service"
    local pre_unit="test-repart-subscribe-pre.service"

    # The uevent monitor in the spawned systemd-repart only sees events from the host's kernel
    # uevent namespace, which an nspawn container with --private-network filters away. Loopback
    # creation also fails inside many container setups.
    if systemd-detect-virt --container >/dev/null 2>&1; then
        echo "Skipping subscribe tests inside container."
        return
    fi

    REPART="$(which systemd-repart)"
    imgs="$(mktemp --directory "/var/tmp/test-repart.subscribe.XXXXXXXXXX")"
    subscribe_log="$(mktemp "/var/tmp/test-repart.subscribe-log.XXXXXXXXXX")"
    pre_existing_log="$(mktemp "/var/tmp/test-repart.pre-log.XXXXXXXXXX")"
    loop=""
    loop2=""

    # Single-quoted trap body so $loop / $loop2 are expanded at trap-fire time, not now.
    # shellcheck disable=SC2016
    trap '
        systemctl stop "$sub_unit" "$pre_unit" 2>/dev/null || true
        [[ -n "${loop:-}"  ]] && systemd-dissect --detach "$loop"  2>/dev/null || true
        [[ -n "${loop2:-}" ]] && systemd-dissect --detach "$loop2" 2>/dev/null || true
        rm -rf "$imgs" "$subscribe_log" "$subscribe_log.err" "$pre_existing_log" "$pre_existing_log.err"
    ' RETURN

    # systemd-dissect --attach requires a dissectable image; a plain ext4 single-filesystem image
    # is the simplest thing it accepts.
    truncate -s 50M "$imgs/loop.img"
    truncate -s 50M "$imgs/loop2.img"
    mkfs.ext4 -F -q -L test-repart-1 "$imgs/loop.img"
    mkfs.ext4 -F -q -L test-repart-2 "$imgs/loop2.img"

    # Make sure no stale unit is sitting around from a previous failed run, then arrange cleanup.
    systemctl reset-failed "$sub_unit" "$pre_unit" 2>/dev/null || true
    systemctl stop "$sub_unit" "$pre_unit" 2>/dev/null || true

    # Start a varlinkctl subscriber as a transient Type=notify service. systemd-run blocks until the
    # service notifies READY=1 -- which varlinkctl does on receipt of the first reply (see
    # src/varlinkctl/varlinkctl.c reply_callback). For us that's either the first "add" of the
    # initial enumeration or the "ready" sentinel; either way we are guaranteed the server-side
    # monitor is up before we trigger any uevents.
    start_subscriber() {
        local unit="$1" log="$2" params="$3"

        systemd-run \
            --quiet \
            --unit="$unit" \
            --collect \
            --service-type=notify \
            --property=StandardOutput="truncate:$log" \
            --property=StandardError="truncate:$log.err" \
            -- \
            varlinkctl --more --timeout=infinity --json=short call \
            "$REPART" io.systemd.Repart.ListCandidateDevices "$params"
    }

    # Poll for a regex match in $1 of the named log file ($3, default $subscribe_log), starting from
    # byte offset $2. Prints the new byte offset (post-match) on stdout so the caller can advance.
    expect_event() {
        local pat="$1" mark_="$2" file="${3:-$subscribe_log}"
        local deadline_=$((SECONDS + UDEVADM_WAIT_TIMEOUT))
        local cur

        while (( SECONDS < deadline_ )); do
            cur=$(stat -c%s "$file" 2>/dev/null || echo 0)
            if (( cur > mark_ )) && \
               tail -c +"$((mark_ + 1))" "$file" | grep -a -E "$pat" >/dev/null; then
                printf '%s\n' "$cur"
                return 0
            fi
            sleep 0.1
        done

        echo "FAIL: pattern '$pat' did not appear within ${UDEVADM_WAIT_TIMEOUT}s. Output past offset $mark_:" >&2
        tail -c +"$((mark_ + 1))" "$file" >&2 || true
        return 1
    }

    # === Test 1: subscribing produces a "ready" sentinel even on an empty initial set ===
    start_subscriber "$sub_unit" "$subscribe_log" \
        '{"ignoreRoot":true,"ignoreEmpty":true,"subscribe":true}'
    mark=$(expect_event '"action":"ready"' 0) || return 1

    # === Test 2: a freshly-added loopback produces an "add" event ===
    loop="$(systemd-dissect --attach --loop-ref=test-repart-1 "$imgs/loop.img")"
    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "$loop"
    mark=$(expect_event "\"action\":\"add\".*\"node\":\"$loop\"" "$mark") || return 1

    # === Test 3: detaching the loopback produces a "remove" event ===
    # Wait for the subscriber's event, not for /dev/loopN to disappear: the number can already be reused.
    systemd-dissect --detach "$loop"
    mark=$(expect_event "\"action\":\"remove\".*\"node\":\"$loop\"" "$mark") || return 1
    loop=""

    # === Test 4: five add/remove cycles in a row stay in sync ===
    for _ in 1 2 3 4 5; do
        loop="$(systemd-dissect --attach --loop-ref=test-repart-1 "$imgs/loop.img")"
        udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "$loop"
        mark=$(expect_event "\"action\":\"add\".*\"node\":\"$loop\"" "$mark") || return 1

        systemd-dissect --detach "$loop"
        mark=$(expect_event "\"action\":\"remove\".*\"node\":\"$loop\"" "$mark") || return 1
        loop=""
    done

    # === Test 5: two coexisting loop devices each produce their own events ===
    # Set them up (and tear them down) one at a time and wait for each device in turn, so events
    # appear in a strict order and we can advance our mark monotonically.
    loop="$(systemd-dissect --attach --loop-ref=test-repart-1 "$imgs/loop.img")"
    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "$loop"
    mark=$(expect_event "\"action\":\"add\".*\"node\":\"$loop\"" "$mark") || return 1

    loop2="$(systemd-dissect --attach --loop-ref=test-repart-2 "$imgs/loop2.img")"
    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "$loop2"
    mark=$(expect_event "\"action\":\"add\".*\"node\":\"$loop2\"" "$mark") || return 1

    systemd-dissect --detach "$loop2"
    mark=$(expect_event "\"action\":\"remove\".*\"node\":\"$loop2\"" "$mark") || return 1
    loop2=""

    systemd-dissect --detach "$loop"
    mark=$(expect_event "\"action\":\"remove\".*\"node\":\"$loop\"" "$mark") || return 1
    loop=""

    # Tear down the first subscriber before starting the next one.
    systemctl stop "$sub_unit"

    # === Test 6: a device that exists *before* subscribe starts shows up in the initial enumeration,
    # and "ready" arrives only after it ===
    loop="$(systemd-dissect --attach --loop-ref=test-repart-1 "$imgs/loop.img")"
    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "$loop"

    start_subscriber "$pre_unit" "$pre_existing_log" \
        '{"ignoreRoot":true,"subscribe":true}'

    # systemd-run returned (Type=notify => first reply already received), but "ready" may not be
    # written yet -- poll for it.
    expect_event '"action":"ready"' 0 "$pre_existing_log" >/dev/null || return 1

    # Everything up to (but excluding) "ready" is the initial enumeration; it must contain $loop.
    if ! sed -n '/"action":"ready"/q;p' "$pre_existing_log" | \
            grep -a -E "\"action\":\"add\".*\"node\":\"$loop\"" >/dev/null; then
        echo "FAIL: pre-existing loop device $loop not in initial enumeration:" >&2
        cat "$pre_existing_log" >&2
        return 1
    fi

    systemctl stop "$pre_unit"

    # === Test 7: without subscribe the reply has no "action" field (back-compat for older clients) ===
    non_sub_output="$(varlinkctl --collect --json=short call \
        "$REPART" --graceful=io.systemd.Repart.NoCandidateDevices \
        io.systemd.Repart.ListCandidateDevices '{"ignoreRoot":true}')"
    assert_not_in '"action"' "$non_sub_output"
    # Sanity-check: our $loop *is* in that output (so the assertion above wasn't vacuous).
    assert_in "\"node\":\"$loop\"" "$non_sub_output"

    systemd-dissect --detach "$loop"
    loop=""
}

testcase_get_size() {
    local defs

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs'" RETURN

    tee "$defs/a.conf" <<EOF
[Partition]
Type=root
SizeMinBytes=15M
EOF
    tee "$defs/b.conf" <<EOF
[Partition]
Type=linux-generic
SizeMinBytes=23M
EOF

    output="$(systemd-repart --definitions="$defs" - 2>&1)"
    assert_in "Automatically determined minimal disk image size as 39M." "$output"
}

testcase_varlink_run() {
    local defs imgs output

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN

    tee "$defs/a.conf" <<EOF
[Partition]
Type=root
Format=empty
EOF
    tee "$defs/b.conf" <<EOF
[Partition]
Type=linux-generic
Format=empty
EOF

    systemd-repart --pretty=yes \
                   --definitions "$defs" \
                   --empty=create \
                   --size=50M \
                   --seed="$seed" \
                   --dry-run=no \
                   --offline=yes \
                   "$imgs/disk1.img"

    REPART="$(which systemd-repart)"
    truncate -s 50M "$imgs/disk2.img"
    varlinkctl call "$REPART" io.systemd.Repart.Run '{"definitions":["'"$defs"'"],"empty":"force","seed":"'"$seed"'","dryRun":false,"node":"'"$imgs/disk2.img"'"}'

    # Compare that the version from the command line and via Varlink result in the bit exact same output
    cmp "$imgs/disk1.img" "$imgs/disk2.img"

    # Try once more, this time with progress info and partition dump
    truncate -s 50M "$imgs/disk3.img"
    output="$(varlinkctl --more --collect call "$REPART" io.systemd.Repart.Run '{"definitions":["'"$defs"'"],"empty":"force","seed":"'"$seed"'","dryRun":false,"node":"'"$imgs/disk3.img"'"}')"

    jq -e --seq \
    --argjson phases "11" \
    --argjson partitions "2" \
    '
    ([.[] | select(has("phase"))] | length) == $phases and
    ([.[] | select(has("partition"))] | length) == $partitions
    ' <<<"$output" >/dev/null

    cmp "$imgs/disk1.img" "$imgs/disk3.img"
}

_test_luks2_integrity() {
    local defs imgs output root

    if [[ "$OFFLINE" != "no" ]]; then
        return 0
    fi

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    root="$(mktemp --directory "/var/test-repart.root.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs' '$root'" RETURN
    chmod 0755 "$defs"

    echo "*** testcase for LUKS2 integrity ***"

    tee "$defs/root.conf" <<EOF
[Partition]
Type=root
Format=ext4
Encrypt=key-file
Integrity=inline
EOF

    [ -n "$1" ] && echo "IntegrityAlgorithm=$1" >> "$defs/root.conf"

    systemd-repart --pretty=yes \
                   --definitions "$defs" \
                   --empty=create \
                   --size=100M \
                   --seed="$seed" \
                   --dry-run=no \
                   --offline=no \
                   "$imgs/encint.img"

    loop="$(losetup -P --show --find "$imgs/encint.img")"
    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "${loop:?}p1"

    volume="test-repart-luksint-$RANDOM"
    dmstatus="$imgs/dmsetup-$RANDOM"

    touch "$imgs/empty-password"

    # the expectation for hmac-sha256 is 'integrity: hmac(sha256)'
    cryptsetup luksDump "${loop}p1" | grep "integrity: $(echo "$1" | sed -r 's/^hmac-(.*)$/hmac(\1)/')" >/dev/null

    cryptsetup open --type=luks2 --key-file="$imgs/empty-password" "${loop}p1" "$volume"
    dmsetup status > "$dmstatus"
    cryptsetup close "$volume"
    losetup -d "$loop"
    # Check that there's a dm-integrity entry
    grep -q "$volume""_dif.* integrity " "$dmstatus"
}

testcase_luks2_integrity() {
    _test_luks2_integrity ""
    _test_luks2_integrity "hmac-sha1"
    _test_luks2_integrity "hmac-sha256"
    _test_luks2_integrity "hmac-sha512"
}

testcase_ext_reproducibility() {
    local defs imgs ts

    # Online mode mounts the filesystem which updates inode timestamps non-deterministically
    if [[ "$OFFLINE" != "yes" ]]; then
        echo "Skipping ext reproducibility test in online mode."
        return 0
    fi

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN

    tee "$defs/root.conf" <<EOF
[Partition]
Type=root
Format=ext4
EOF

    # Build the image twice with the same seed and verify they are identical
    ts=$(date +%s)
    env SOURCE_DATE_EPOCH="$ts" \
        systemd-repart \
        --offline="$OFFLINE" \
        --definitions="$defs" \
        --empty=create \
        --size=50M \
        --seed="$seed" \
        --dry-run=no \
        "$imgs/test1.img"

    sleep 2

    env SOURCE_DATE_EPOCH="$ts" \
        systemd-repart \
        --offline="$OFFLINE" \
        --definitions="$defs" \
        --empty=create \
        --size=50M \
        --seed="$seed" \
        --dry-run=no \
        "$imgs/test2.img"

    cmp "$imgs/test1.img" "$imgs/test2.img"
}

testcase_vfat_reproducibility() {
    local defs imgs img dot_efi dot_linux

    if ! command -v mdir >/dev/null; then
        echo "Skipping vfat reproducibility test, mtools is not installed."
        return 0
    fi

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN

    tee "$defs/esp.conf" <<EOF
[Partition]
Type=esp
Format=vfat
CopyFiles=/:/
EOF

    # $SOURCE_DATE_EPOCH is a clamp, not an override, so put one file on either side of it to cover
    # both directions.
    mkdir -p "$imgs/tree/EFI/Linux"
    echo old >"$imgs/tree/EFI/Linux/old.efi"
    echo new >"$imgs/tree/EFI/Linux/new.efi"
    touch --date=@1600000000 "$imgs/tree/EFI/Linux/old.efi"
    touch --date=@1750000000 "$imgs/tree/EFI/Linux/new.efi"

    # The timestamps as mdir(1) reports them.
    local -r time_epoch="2023-11-14  22:13"   # $SOURCE_DATE_EPOCH below, i.e. @1700000000
    local -r time_old="2020-09-13  12:26"     # old.efi's mtime, before the epoch
    local -r time_new="2025-06-15  15:06"     # new.efi's mtime, after the epoch

    # Build $1 from the tree and set $img to it, in the "file@@offset" form mdir(1) wants. The
    # remaining arguments are passed to env(1), to control $SOURCE_DATE_EPOCH.
    build_image() {
        local name="$1" output offset
        shift

        output=$(env "$@" \
            systemd-repart \
            --offline="$OFFLINE" \
            --definitions="$defs" \
            --empty=create \
            --size=auto \
            --seed="$seed" \
            --dry-run=no \
            --root="$imgs/tree" \
            --json=pretty \
            "$imgs/$name")

        offset=$(jq -r '.[0].offset' <<<"$output")
        img="$imgs/$name@@$offset"

        # dump listing for debugging
        fat_entry -/ ::/
    }

    # Print $img's mdir(1) entry for the given path. mdir lists a directory's contents; a trailing `*`
    # gets the directory's own entry instead. Insensitive path matching, thus works with mtools' 8.3
    # lower case and kernel vfat's upper case names.
    fat_entry() {
        env MTOOLS_SKIP_CHECK=1 TZ=UTC mdir -i "$img" "$@"
    }

    # Same, for the "." entry of directory $1, which cannot be addressed directly.
    fat_dot_entry() {
        fat_entry "$1" | grep -E '^\. +<DIR>'
    }

    build_image epoch.img SOURCE_DATE_EPOCH=1700000000

    # The directories and the file newer than the epoch are clamped down to it, ...
    assert_in "$time_epoch" "$(fat_entry '::/EFI*')"
    assert_in "$time_epoch" "$(fat_entry '::/EFI/Linux*')"
    assert_in "$time_epoch" "$(fat_entry '::/EFI/Linux/new.efi')"
    # ... while the older one keeps its own mtime.
    assert_in "$time_old" "$(fat_entry '::/EFI/Linux/old.efi')"

    # "." and ".." behave differently
    dot_efi=$(fat_dot_entry '::/EFI')
    dot_linux=$(fat_dot_entry '::/EFI/Linux')
    if [[ "$OFFLINE" == "yes" ]]; then
        # mmd creates them and respects SOURCE_DATE_EPOCH
        assert_in "$time_epoch" "$dot_efi"
        assert_in "$time_epoch" "$dot_linux"
    else
        # The kernel's vfat driver creates them with wallclock mtime. Our utimensat()
        # afterwards only rewrites the directory's entry in its *parent*, never this pair.
        # Out of reach from userspace, remains unreproducible. Just log them.
        echo "'.' entries carry the wall clock, as expected online: $dot_efi / $dot_linux"
    fi

    # Without an epoch, both files keep their own mtime.
    build_image wallclock.img -u SOURCE_DATE_EPOCH

    assert_in "$time_new" "$(fat_entry '::/EFI/Linux/new.efi')"
    assert_in "$time_old" "$(fat_entry '::/EFI/Linux/old.efi')"

    # A value we cannot parse is dropped rather than passed on
    build_image bogus.img SOURCE_DATE_EPOCH=99999999999999999999

    assert_in "$time_new" "$(fat_entry '::/EFI/Linux/new.efi')"
    assert_in "$time_old" "$(fat_entry '::/EFI/Linux/old.efi')"

    # SOURCE_DATE_EPOCH in hex - we do parse that, but mtools doesn't
    build_image hex.img SOURCE_DATE_EPOCH=0x6553F100

    assert_in "$time_epoch" "$(fat_entry '::/EFI*')"

    # Note the images still are not reproducible byte for byte: the volume label entry carries
    # mkfs.fat's wall clock, in *both* modes, and that needs a dosfstools with $SOURCE_DATE_EPOCH
    # support (https://github.com/dosfstools/dosfstools/commit/8da7bc93315c, release > 4.2). Once
    # that lands, offline mode can move to a `cmp` like in testcase_ext_reproducibility; online
    # mode cannot, because of the "." and ".." entries above.
}

testcase_luks2_keyhash() {
    local defs imgs output root

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    root="$(mktemp --directory "/var/test-repart.root.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs' '$root'" RETURN
    chmod 0755 "$defs"

    echo "*** testcase for fixate-volume-key ***"

    volume="test-repart-lukskeyhash-$RANDOM"

    tee "$defs/root.conf" <<EOF
[Partition]
Type=linux-generic
Format=ext4
Encrypt=key-file
EncryptedVolume=$volume:::fixate-volume-key
EOF

    systemd-repart --pretty=yes \
                   --definitions "$defs" \
                   --empty=create \
                   --size=100M \
                   --seed="$seed" \
                   --dry-run=no \
                   --offline="$OFFLINE" \
                   --generate-crypttab="$imgs/crypttab" \
                   "$imgs/enckeyhash.img"

    loop="$(losetup -P --show --find "$imgs/enckeyhash.img")"
    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "${loop:?}p1"

    touch "$imgs/empty-password"

    # Check that the volume can be attached with the correct hash
    expected_hash="$(grep UUID= "$imgs/crypttab" | sed s,.*fixate-volume-key=,,)"
    echo "Expected hash: $expected_hash"
    echo "Trying to attach the volume"
    systemd-cryptsetup attach $volume "${loop}p1" "$imgs/empty-password" "fixate-volume-key=$expected_hash"
    echo "Trying to detach the volume"
    systemd-cryptsetup detach $volume
    echo "Success!"

    # Check that the volume cannot be attached with incorrect hash
    echo "Trying to attach the volume with wrong hash"
    systemd-cryptsetup attach $volume "${loop}p1" "$imgs/empty-password" "fixate-volume-key=aaaaaabbbbbbccccccddddddeeeeeeffffff1111112222223333334444445555" && exit 1
    # Verify the volume is not attached
    [ ! -f "/dev/mapper/$volume" ] || exit 1

    losetup -d "$loop"
}

testcase_encrypt_add_token() {
    local defs imgs loop token_json metadata_json metadata_b64

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    echo "*** testcase for EncryptAddToken= (plain type name, no extra data) ***"

    tee "$defs/root.conf" <<EOF
[Partition]
Type=linux-generic
Format=ext4
Encrypt=key-file
EncryptAddToken=test-dummy-token
EOF

    systemd-repart --pretty=yes \
                   --definitions "$defs" \
                   --empty=create \
                   --size=100M \
                   --seed="$seed" \
                   --dry-run=no \
                   --offline=no \
                   "$imgs/enctoken-plain.img"

    loop="$(losetup -P --show --find "$imgs/enctoken-plain.img")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'; losetup -d '$loop'" RETURN
    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "${loop:?}p1"

    cryptsetup luksDump "${loop}p1" | grep "test-dummy-token" >/dev/null

    token_json="$(cryptsetup token export --token-id 0 "${loop}p1")"
    echo "$token_json" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d['type'] == 'test-dummy-token', 'Wrong token type: {}'.format(d['type'])
assert '0' in d.get('keyslots', []), 'keyslot 0 not referenced by token: {}'.format(d)
"

    losetup -d "$loop"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN

    echo "*** testcase for EncryptAddToken= (type + extra data via :data: base64) ***"

    rm -f "$defs/root.conf"

    # Build base64-encoded JSON for the extra metadata (no type/keyslots)
    metadata_json='{"trustee.kbs.url":"http://kbs-service:8080"}'
    metadata_b64="$(echo -n "$metadata_json" | base64 -w0)"

    tee "$defs/root.conf" <<EOF
[Partition]
Type=linux-generic
Format=ext4
Encrypt=key-file
EncryptAddToken=test-dummy-token:data:${metadata_b64}
EOF

    systemd-repart --pretty=yes \
                   --definitions "$defs" \
                   --empty=create \
                   --size=100M \
                   --seed="$seed" \
                   --dry-run=no \
                   --offline=no \
                   "$imgs/enctoken-data.img"

    loop="$(losetup -P --show --find "$imgs/enctoken-data.img")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'; losetup -d '$loop'" RETURN
    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "${loop:?}p1"

    cryptsetup luksDump "${loop}p1" | grep "test-dummy-token" >/dev/null

    token_json="$(cryptsetup token export --token-id 0 "${loop}p1")"
    echo "$token_json" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d['type'] == 'test-dummy-token', 'Wrong token type: {}'.format(d['type'])
assert d.get('trustee.kbs.url') == 'http://kbs-service:8080', 'Extra field not preserved: {}'.format(d)
assert '0' in d.get('keyslots', []), 'keyslot 0 not referenced by token: {}'.format(d)
"

    losetup -d "$loop"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN

    echo "*** testcase for EncryptAddToken= (type + extra data via :file:) ***"

    rm -f "$defs/root.conf"

    echo -n '{"trustee.kbs.url":"http://kbs-service:9090"}' > "$imgs/token-meta.json"

    tee "$defs/root.conf" <<EOF
[Partition]
Type=linux-generic
Format=ext4
Encrypt=key-file
EncryptAddToken=test-dummy-token:file:${imgs}/token-meta.json
EOF

    systemd-repart --pretty=yes \
                   --definitions "$defs" \
                   --empty=create \
                   --size=100M \
                   --seed="$seed" \
                   --dry-run=no \
                   --offline=no \
                   "$imgs/enctoken-file.img"

    loop="$(losetup -P --show --find "$imgs/enctoken-file.img")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'; losetup -d '$loop'" RETURN
    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "${loop:?}p1"

    token_json="$(cryptsetup token export --token-id 0 "${loop}p1")"
    echo "$token_json" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d['type'] == 'test-dummy-token', 'Wrong token type: {}'.format(d['type'])
assert d.get('trustee.kbs.url') == 'http://kbs-service:9090', 'Extra field from file not preserved: {}'.format(d)
assert '0' in d.get('keyslots', []), 'keyslot 0 not referenced by token: {}'.format(d)
"

    losetup -d "$loop"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN

    echo "*** testcase for EncryptAddToken= (multiple tokens on one partition) ***"

    rm -f "$defs/root.conf"

    metadata_b64="$(echo -n '{"extra-key":"extra-val"}' | base64 -w0)"

    tee "$defs/root.conf" <<EOF
[Partition]
Type=linux-generic
Format=ext4
Encrypt=key-file
EncryptAddToken=first-token
EncryptAddToken=second-token:data:${metadata_b64}
EOF

    systemd-repart --pretty=yes \
                   --definitions "$defs" \
                   --empty=create \
                   --size=100M \
                   --seed="$seed" \
                   --dry-run=no \
                   --offline=no \
                   "$imgs/enctoken-multi.img"

    loop="$(losetup -P --show --find "$imgs/enctoken-multi.img")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'; losetup -d '$loop'" RETURN
    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "${loop:?}p1"

    # Both tokens should appear in luksDump
    cryptsetup luksDump "${loop}p1" | grep "first-token" >/dev/null
    cryptsetup luksDump "${loop}p1" | grep "second-token" >/dev/null

    # Verify each token individually
    cryptsetup token export --token-id 0 "${loop}p1" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d['type'] == 'first-token', 'Wrong first token type: {}'.format(d['type'])
assert '0' in d.get('keyslots', []), 'keyslot not in first token: {}'.format(d)
"
    cryptsetup token export --token-id 1 "${loop}p1" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d['type'] == 'second-token', 'Wrong second token type: {}'.format(d['type'])
assert d.get('extra-key') == 'extra-val', 'Extra field missing in second token: {}'.format(d)
assert '0' in d.get('keyslots', []), 'keyslot not in second token: {}'.format(d)
"

    losetup -d "$loop"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
}

testcase_fstab_crypttab_in_repart() {
    local defs imgs root volume

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    root="$(mktemp --directory "/var/test-repart.root.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs' '$root'" RETURN
    chmod 0755 "$defs"

    echo "*** testcase for including fstab/crypttab into repart created volume ***"

    volume="test-repart-fstab-crypttab-$RANDOM"

    mkdir -p "$root/etc"
    tee "$defs/root.conf" <<EOF
[Partition]
Type=linux-generic
Format=ext4
CopyFiles=/etc
Encrypt=key-file
EncryptedVolume=$volume
MountPoint=/mnt/volume
EOF

    systemd-repart --pretty=yes \
                   --definitions "$defs" \
                   --empty=create \
                   --size=100M \
                   --seed="$seed" \
                   --dry-run=no \
                   --offline="$OFFLINE" \
                   --generate-fstab="/etc/fstab" \
                   --generate-crypttab="/etc/crypttab" \
                   --root="$root" \
                   "$imgs/fstabcrypttabrepart.img"

    loop="$(losetup -P --show --find "$imgs/fstabcrypttabrepart.img")"
    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "${loop:?}p1"

    touch "$imgs/empty-password"

    mkdir -p "$imgs/mount"

    systemd-cryptsetup attach "$volume" "${loop}p1" "$imgs/empty-password"

    mount -t ext4 "/dev/mapper/$volume" "$imgs/mount"

    echo "Testing /etc/fstab presence"
    test -f "$imgs/mount/etc/fstab"
    grep -q "/mnt/volume" "$imgs/mount/etc/fstab"

    echo "Testing /etc/crypttab presence"
    test -f "$imgs/mount/etc/crypttab"
    grep -q "$volume" "$imgs/mount/etc/crypttab"

    umount "$imgs/mount"
    systemd-cryptsetup detach "$volume"

    losetup -d "$loop"
}

testcase_generate_fstab_dry_run() {
    local defs root

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    root="$(mktemp --directory "/var/test-repart.root.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$root'" RETURN
    chmod 0755 "$defs"

    echo "*** testcase for skipping generated fstab in dry-run mode ***"

    mkdir -p "$root/etc"
    tee "$defs/root.conf" <<EOF
[Partition]
Type=root
Format=ext4
MountPoint=/
EOF

    systemd-repart --pretty=yes \
                   --definitions "$defs" \
                   --dry-run=yes \
                   --seed="$seed" \
                   --generate-fstab="$root/etc/fstab" \
                   -

    test ! -e "$root/etc/fstab"
}

testcase_encrypted_volume_empty_name() {
    local defs imgs

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    echo "*** testcase for EncryptedVolume= with empty volume name ***"

    tee "$defs/root.conf" <<EOF
[Partition]
Type=linux-generic
Format=ext4
Encrypt=key-file
EncryptedVolume=:none:discard
EOF

    systemd-repart --pretty=yes \
                   --definitions "$defs" \
                   --empty=create \
                   --size=100M \
                   --seed="$seed" \
                   --dry-run=no \
                   --offline="$OFFLINE" \
                   --generate-crypttab="$imgs/crypttab" \
                   "$imgs/emptyvolname.img"

    # systemd-repart should fill in volume name as luks-UUID
    grep -Eq '^luks-[0-9a-f-]{36} UUID=[0-9a-f-]{36} none discard$' \
        "$imgs/crypttab"
}

testcase_block_device_replace_btrfs() {
    if [[ "$OFFLINE" == "yes" ]]; then
        return 0
    fi

    if ! command -v btrfs >/dev/null; then
        echo "btrfs not found, skipping."
        return 0
    fi

    if ! command -v mkfs.btrfs >/dev/null; then
        echo "mkfs.btrfs not found, skipping."
        return 0
    fi

    local defs imgs btrfs_mntpoint_plain btrfs_mntpoint_encrypted
    local loop loop_btrfs_plain loop_btrfs_encrypted
    local dm_btrfs_encrypted encrypted_device

    btrfs_mntpoint_plain="$(mktemp --directory "/tmp/test-repart.btrfs-mntpoint-plain.XXXXXXXXXX")"
    btrfs_mntpoint_encrypted="$(mktemp --directory "/tmp/test-repart.btrfs-mntpoint-encrypted.XXXXXXXXXX")"
    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs' '$btrfs_mntpoint_plain' '$btrfs_mntpoint_encrypted'" RETURN
    chmod 0755 "$defs"

    truncate --size 500M "${imgs}/btrfs-plain"
    mkfs.btrfs "${imgs}/btrfs-plain"
    loop_btrfs_plain="$(losetup --show --find "$imgs/btrfs-plain")"
    # shellcheck disable=SC2064
    trap "losetup -d '${loop_btrfs_plain}'; rm -rf '$defs' '$imgs' '$btrfs_mntpoint_plain' '$btrfs_mntpoint_encrypted'" RETURN

    mount "${loop_btrfs_plain}" "${btrfs_mntpoint_plain}"
    echo tada >"${btrfs_mntpoint_plain}/magic-plain"

    # shellcheck disable=SC2064
    trap "umount '${btrfs_mntpoint_plain}'; losetup -d '${loop_btrfs_plain}'; rm -rf '$defs' '$imgs' '$btrfs_mntpoint_plain' '$btrfs_mntpoint_encrypted'" RETURN

    truncate --size 500M "${imgs}/btrfs-encrypted"
    mkfs.btrfs "${imgs}/btrfs-encrypted"
    loop_btrfs_encrypted="$(losetup --show --find "$imgs/btrfs-encrypted")"
    # shellcheck disable=SC2064
    trap "losetup -d '${loop_btrfs_encrypted}'; umount '${btrfs_mntpoint_plain}'; losetup -d '${loop_btrfs_plain}'; rm -rf '$defs' '$imgs' '$btrfs_mntpoint_plain' '$btrfs_mntpoint_encrypted'" RETURN

    mount "${loop_btrfs_encrypted}" "${btrfs_mntpoint_encrypted}"
    echo tada >"${btrfs_mntpoint_encrypted}/magic-encrypted"

    # shellcheck disable=SC2064
    trap "umount '${btrfs_mntpoint_encrypted}'; losetup -d '${loop_btrfs_encrypted}'; umount '${btrfs_mntpoint_plain}'; losetup -d '${loop_btrfs_plain}'; rm -rf '$defs' '$imgs' '$btrfs_mntpoint_plain' '$btrfs_mntpoint_encrypted'" RETURN

    truncate --size 2G "${imgs}/img"

    tee "$defs/01-plain.conf" <<EOF
[Partition]
Type=linux-generic
Label=plain
BlockDeviceReplace=${btrfs_mntpoint_plain}
EOF

    tee "$defs/02-encrypted.conf" <<EOF
[Partition]
Type=linux-generic
Label=encrypted
Encrypt=key-file
BlockDeviceReplace=${btrfs_mntpoint_encrypted}
VolumeName=btrfs-replace-encrypted
EOF

    loop="$(losetup -P --show --find "${imgs}/img")"
    # shellcheck disable=SC2064
    trap "umount '${btrfs_mntpoint_encrypted}'; cryptsetup close btrfs-replace-encrypted || true; losetup -d '${loop_btrfs_encrypted}'; umount '${btrfs_mntpoint_plain}'; losetup -d '${loop_btrfs_plain}'; losetup -d '${loop}'; rm -rf '$defs' '$imgs' '$btrfs_mntpoint_plain' '$btrfs_mntpoint_encrypted'" RETURN

    touch "${imgs}/empty-password"

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --empty=require \
                   --key-file="${imgs}/empty-password" \
                   --seed="$seed" \
                   --dry-run=no \
                   "${loop}"

    assert_eq "$(findmnt "${btrfs_mntpoint_plain}" -o SOURCE -n)" "${loop}p1"
    dm_btrfs_encrypted="$(findmnt "${btrfs_mntpoint_encrypted}" -o SOURCE -n)"
    if [[ "$dm_btrfs_encrypted" != "/dev/mapper/btrfs-replace-encrypted" ]]; then
        # When libdevmapper is built without UDEV_SYNC_SUPPORT (e.g. on Alpine/Nura),
        # it creates a device node under /dev/mapper/ instead of relying on udev to create a symlink.
        # In this case, verify that both device nodes refer to the same underlying device.
        assert_eq "$(stat -c %Hr:%Lr "$dm_btrfs_encrypted")" "$(stat -c %Hr:%Lr /dev/mapper/btrfs-replace-encrypted)"
    fi
    encrypted_device="/sys/dev/block/$(dmsetup table /dev/mapper/btrfs-replace-encrypted | cut -d" " -f7)"
    assert_eq "$(udevadm info --query=property --property=DEVNAME --value "${encrypted_device}")" "${loop}p2"
    grep -q tada "${btrfs_mntpoint_plain}/magic-plain"
    grep -q tada "${btrfs_mntpoint_encrypted}/magic-encrypted"
}

testcase_block_device_replace_dm_verity() {
    if [[ "$OFFLINE" == "yes" ]]; then
        return 0
    fi

    if ! command -v mkfs.erofs >/dev/null; then
        echo "mkfs.erofs not found, skipping."
        return 0
    fi

    local erofs_template dm_verity_mntpoint
    local imgs defs
    local loop_source loop_target
    local volume

    erofs_template="$(mktemp --directory "/tmp/test-repart.erofs-template.XXXXXXXXXX")"
    dm_verity_mntpoint="$(mktemp --directory "/tmp/test-repart.dm-verity-mntpoint.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$erofs_template' '$dm_verity_mntpoint' '$imgs' '$defs'" RETURN

    echo tada >"${erofs_template}/magic"
    mkfs.erofs "${imgs}/erofs.img" "${erofs_template}"
    veritysetup format "${imgs}/erofs.img" "${imgs}/hash.img" --root-hash-file "${imgs}/root-hash"

    truncate -s 13M "$imgs/verity.img"
    sfdisk "$imgs/verity.img" <<EOF
label: gpt
grain: 1M
size=5M, uuid=21937215-B917-4C85-B15F-BFE0F49BA53D, name="data"
uuid=4772305B-18C6-4B4B-9555-01423719024D, name="hash"
EOF
    loop_source="$(losetup -P --show --find "${imgs}/verity.img")"
    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "${loop_source}p1" "${loop_source}p2"
    # shellcheck disable=SC2064
    trap "losetup -d '${loop_source}'; rm -rf '$erofs_template' '$dm_verity_mntpoint' '$imgs' '$defs'" RETURN

    dd if="${imgs}/erofs.img" of="${loop_source}p1"
    dd if="${imgs}/hash.img" of="${loop_source}p2"

    volume="test-repart-$RANDOM"
    veritysetup open "${loop_source}p1" "${volume}" "${loop_source}p2" --root-hash-file "${imgs}/root-hash"
    # shellcheck disable=SC2064
    trap "veritysetup close '${volume}'; losetup -d '${loop_source}'; rm -rf '$erofs_template' '$dm_verity_mntpoint' '$imgs' '$defs'" RETURN

    mount -o ro -t erofs "/dev/mapper/${volume}" "${dm_verity_mntpoint}"
    # shellcheck disable=SC2064
    trap "umount -l '${dm_verity_mntpoint}'; veritysetup close '${volume}'; losetup -d '${loop_source}'; rm -rf '$erofs_template' '$dm_verity_mntpoint' '$imgs' '$defs'" RETURN

    truncate -s 15M "$imgs/target.img"
    loop_target="$(losetup -P --show --find "${imgs}/target.img")"
    udevadm wait --timeout="$UDEVADM_WAIT_TIMEOUT" --settle "${loop_target}"

    # shellcheck disable=SC2064
    trap "umount -l '${dm_verity_mntpoint}'; veritysetup close '${volume}'; losetup -d '${loop_target}'; losetup -d '${loop_source}'; rm -rf '$erofs_template' '$dm_verity_mntpoint' '$imgs' '$defs'" RETURN

    tee "$defs/01-data.conf" <<EOF
[Partition]
Type=usr
BlockDeviceReplace=data:${dm_verity_mntpoint}
EOF

    tee "$defs/02-verity.conf" <<EOF
[Partition]
Type=usr-verity
BlockDeviceReplace=hash:${dm_verity_mntpoint}
EOF

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --empty=require \
                   --seed="$seed" \
                   --dry-run=no \
                   "${loop_target}"


    assert_eq "$(veritysetup status "${volume}" | sed -n "/^ *data device: */s///p")" "${loop_target}p1"
    assert_eq "$(veritysetup status "${volume}" | sed -n "/^ *hash device: */s///p")" "${loop_target}p2"

    assert_eq "$(blkid -p -o value --match-tag PART_ENTRY_UUID "${loop_target}p1")" 21937215-b917-4c85-b15f-bfe0f49ba53d
    assert_eq "$(blkid -p -o value --match-tag PART_ENTRY_UUID "${loop_target}p2")" 4772305b-18c6-4b4b-9555-01423719024d

    grep -q tada "${dm_verity_mntpoint}/magic"
}

testcase_insert_into_gap() {
    local defs imgs output

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    echo "*** Inserting a new partition into a gap between two existing partitions ***"

    truncate -s 71M "$imgs/gap.img"
    sfdisk "$imgs/gap.img" <<EOF
label: gpt
size=10M, type=${esp_guid}, name="part-a",
start=60M, size=10M, type=${root_guid}, name="part-c",
EOF

    tee "$defs/new.conf" <<EOF
[Partition]
Type=usr
Label=part-b
SizeMinBytes=10M
SizeMaxBytes=10M
EOF

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --dry-run=no \
                   "$imgs/gap.img"

    output=$(sfdisk --dump "$imgs/gap.img")

    assert_in "$imgs/gap.img1 : start=        2048, size=       20480," "$output"
    assert_in "$imgs/gap.img2 : start=      122880, size=       20480," "$output"

    # New partition B must start at the beginning of the gap (after A), not at
    # the end (before C).
    assert_in "$imgs/gap.img3 : start=       22528, size=       20480, type=$usr_guid, uuid=$usr_uuid, name=\"part-b\"" "$output"
}

testcase_distribute_leftover_space() {
    local defs imgs output

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    echo "*** Left over space after distributing according to weights should still be assigned ***"

    tee "$defs/01-esp.conf" <<EOF
[Partition]
Type=esp
Weight=1
SizeMinBytes=5M
EOF

    tee "$defs/02-usr.conf" <<EOF
[Partition]
Type=usr-${architecture}
Weight=1000
SizeMinBytes=1M
SizeMaxBytes=2M
EOF

    truncate -s 20M "$imgs/leftover.img"
    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --dry-run=no \
                   --empty=allow \
                   "$imgs/leftover.img"

    output=$(sfdisk --dump "$imgs/leftover.img")

    # esp should get all the leftover space
    assert_in "$imgs/leftover.img1 : start=        2048, size=       34776, type=$esp_guid," "$output"
    assert_in "$imgs/leftover.img2 : start=       36824, size=        4096, type=$usr_guid," "$output"

    rm "$defs/01-esp.conf"
    rm "$defs/02-usr.conf"
    rm "$imgs/leftover.img"

    tee "$defs/01-xbootldr.conf" <<EOF
[Partition]
Type=xbootldr
SizeMaxBytes=10M
EOF

    tee "$defs/02-usr.conf" <<EOF
[Partition]
Type=usr-${architecture}
Weight=1000
SizeMinBytes=1M
SizeMaxBytes=2M
EOF

    tee "$defs/03-esp.conf" <<EOF
[Partition]
Type=esp
Weight=1
SizeMinBytes=5M
EOF

    truncate -s 25M "$imgs/leftover2.img"
    sfdisk "$imgs/leftover2.img" <<EOF
label: gpt
size=3M, type=${xbootldr_guid},
EOF

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --dry-run=no \
                   --empty=allow \
                   "$imgs/leftover2.img"

    output=$(sfdisk --dump "$imgs/leftover2.img")

    # xbootldr should get the leftover space and grow to 10M, then esp should get the rest
    assert_in "$imgs/leftover2.img1 : start=        2048, size=       20480, type=$xbootldr_guid," "$output"
    assert_in "$imgs/leftover2.img2 : start=       22528, size=        4096, type=$usr_guid," "$output"
    assert_in "$imgs/leftover2.img3 : start=       26624, size=       24536, type=$esp_guid," "$output"
}

testcase_partition_number_gap() {
    local defs imgs image output before after

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    image="$imgs/gap.img"

    tee "$defs/10-a.conf" <<EOF
[Partition]
Type=linux-generic
Label=a
SizeMinBytes=20M
SizeMaxBytes=20M
EOF

    tee "$defs/20-b.conf" <<EOF
[Partition]
Type=linux-generic
Label=b
SizeMinBytes=10M
SizeMaxBytes=10M
EOF

    # Initially create two partitions with consecutive partition numbers.
    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --empty=create \
                   --size=64M \
                   --dry-run=no \
                   "$image"

    output="$(sfdisk -d "$image")"
    assert_in "${image}1 :" "$output"
    assert_in "${image}2 :" "$output"

    # Remove the first partition, leaving partition number 1 unused while
    # partition number 2 remains occupied.
    sfdisk --delete "$image" 1

    output="$(sfdisk -d "$image")"
    assert_not_in "${image}1 :" "$output"
    assert_in "${image}2 :" "$output"

    # Repart should append the new partition after the highest existing
    # partition of the same type instead of filling the lower-numbered gap.
    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --dry-run=no \
                   "$image"

    output="$(sfdisk -d "$image")"
    assert_not_in "${image}1 :" "$output"
    assert_in "${image}2 : start=       43008, size=       40960, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4," "$output"
    assert_in "${image}3 : start=        2048, size=       20480, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4," "$output"

    # A subsequent invocation should not rematch the definitions and modify
    # the partition table again.
    before="$output"

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --dry-run=no \
                   "$image"

    after="$(sfdisk -d "$image")"
    assert_eq "$after" "$before"
}

testcase_fixed_offset() {
    local defs imgs output before after

    defs="$(mktemp --directory "/tmp/test-repart.defs.XXXXXXXXXX")"
    imgs="$(mktemp --directory "/var/tmp/test-repart.imgs.XXXXXXXXXX")"
    # shellcheck disable=SC2064
    trap "rm -rf '$defs' '$imgs'" RETURN
    chmod 0755 "$defs"

    echo "*** FixedOffsetBytes= on a new disk lowers the first LBA and places the partition exactly ***"

    tee "$defs/01-boot.conf" <<EOF
[Partition]
Type=linux-generic
FixedOffsetBytes=36K
SizeMinBytes=1M
SizeMaxBytes=1M
EOF

    tee "$defs/02-root.conf" <<EOF
[Partition]
Type=root-${architecture}
SizeMinBytes=10M
EOF

    truncate -s 64M "$imgs/fixed.img"
    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --dry-run=no \
                   --empty=require \
                   "$imgs/fixed.img"

    output=$(sfdisk --dump "$imgs/fixed.img")

    assert_in "first-lba: 72" "$output"
    # The fixed offset is not rounded to the grain size, and the root partition gets the rest
    assert_in "$imgs/fixed.img1 : start=          72, size=        2048, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4," "$output"
    assert_in "$imgs/fixed.img2 : start=        2120, size=      128912, type=${root_guid}," "$output"

    echo "*** A second run does not change anything ***"

    before="$output"
    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --dry-run=no \
                   "$imgs/fixed.img"
    after=$(sfdisk --dump "$imgs/fixed.img")
    assert_eq "$after" "$before"

    echo "*** Space around fixed offset partitions is available to other partitions ***"

    rm "$defs/02-root.conf" "$imgs/fixed.img"

    tee "$defs/02-home.conf" <<EOF
[Partition]
Type=home
SizeMinBytes=1M
SizeMaxBytes=1M
EOF

    tee "$defs/03-fixed2.conf" <<EOF
[Partition]
Type=linux-generic
FixedOffsetBytes=8M
SizeMinBytes=1M
SizeMaxBytes=1M
EOF

    truncate -s 64M "$imgs/fixed.img"
    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --dry-run=no \
                   --empty=require \
                   "$imgs/fixed.img"

    output=$(sfdisk --dump "$imgs/fixed.img")

    assert_in "$imgs/fixed.img1 : start=          72, size=        2048, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4," "$output"
    # The home partition is placed right behind the first fixed offset partition
    assert_in "$imgs/fixed.img2 : start=        2120, size=        2048, type=933AC7E1-2EB4-4F13-B844-0E14E2AEF915," "$output"
    assert_in "$imgs/fixed.img3 : start=       16384, size=        2048, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4," "$output"

    echo "*** The size of a fixed offset partition follows SizeMinBytes= and SizeMaxBytes= ***"

    rm "$defs/02-home.conf" "$defs/03-fixed2.conf" "$imgs/fixed.img"

    tee "$defs/01-boot.conf" <<EOF
[Partition]
Type=linux-generic
FixedOffsetBytes=3M
SizeMinBytes=1M
SizeMaxBytes=2M
EOF

    truncate -s 64M "$imgs/fixed.img"
    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --dry-run=no \
                   --empty=require \
                   "$imgs/fixed.img"

    output=$(sfdisk --dump "$imgs/fixed.img")

    assert_in "first-lba: 2048" "$output"
    assert_in "$imgs/fixed.img1 : start=        6144, size=        4096, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4," "$output"

    echo "*** CopyBlocks= into a fixed offset partition below the default first LBA ***"

    rm "$imgs/fixed.img"
    head -c 3M /dev/urandom >"$imgs/blob"

    tee "$defs/01-boot.conf" <<EOF
[Partition]
Type=linux-generic
FixedOffsetBytes=32K
SizeMinBytes=3M
SizeMaxBytes=3M
CopyBlocks=$imgs/blob
EOF

    truncate -s 64M "$imgs/fixed.img"
    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --dry-run=no \
                   --empty=require \
                   "$imgs/fixed.img"

    output=$(sfdisk --dump "$imgs/fixed.img")

    assert_in "first-lba: 64" "$output"
    assert_in "$imgs/fixed.img1 : start=          64, size=        6144, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4," "$output"
    dd if="$imgs/fixed.img" bs=512 skip=64 count=6144 status=none | cmp - "$imgs/blob"

    echo "*** A fixed offset that is not aligned to the grain size, and the partitions behind it ***"

    rm "$imgs/fixed.img"

    tee "$defs/01-boot.conf" <<EOF
[Partition]
Type=linux-generic
FixedOffsetBytes=33K
SizeMinBytes=1M
SizeMaxBytes=1M
EOF

    tee "$defs/02-root.conf" <<EOF
[Partition]
Type=root-${architecture}
SizeMinBytes=10M
EOF

    truncate -s 64M "$imgs/fixed.img"
    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --dry-run=no \
                   --empty=require \
                   "$imgs/fixed.img"

    output=$(sfdisk --dump "$imgs/fixed.img")

    assert_in "first-lba: 66" "$output"
    assert_in "$imgs/fixed.img1 : start=          66, size=        2048, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4," "$output"
    # The partition behind the unaligned one starts on the grain again
    assert_in "$imgs/fixed.img2 : start=        2120, size=      128912, type=${root_guid}," "$output"

    # The unaligned partition must not make a second run fail
    before="$output"
    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --dry-run=no \
                   "$imgs/fixed.img"
    after=$(sfdisk --dump "$imgs/fixed.img")
    assert_eq "$after" "$before"

    rm "$defs/02-root.conf" "$imgs/fixed.img"

    echo "*** FixedOffsetBytes= together with --size=auto ***"

    tee "$defs/01-boot.conf" <<EOF
[Partition]
Type=linux-generic
FixedOffsetBytes=8M
SizeMinBytes=1M
SizeMaxBytes=1M
EOF

    tee "$defs/02-root.conf" <<EOF
[Partition]
Type=root-${architecture}
SizeMinBytes=10M
SizeMaxBytes=10M
EOF

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --dry-run=no \
                   --empty=create \
                   --size=auto \
                   "$imgs/fixed.img"

    output=$(sfdisk --dump "$imgs/fixed.img")

    assert_in "$imgs/fixed.img1 : start=       16384, size=        2048, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4," "$output"
    assert_in "$imgs/fixed.img2 : start=       18432, size=       20480, type=${root_guid}," "$output"

    rm "$defs/02-root.conf" "$imgs/fixed.img"

    echo "*** --size=auto grows an existing image to hold a fixed offset partition ***"

    tee "$defs/01-boot.conf" <<EOF
[Partition]
Type=linux-generic
FixedOffsetBytes=20M
SizeMinBytes=1M
SizeMaxBytes=1M
EOF

    truncate -s 8M "$imgs/fixed.img"
    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --dry-run=no \
                   --empty=allow \
                   --size=auto \
                   "$imgs/fixed.img"

    output=$(sfdisk --dump "$imgs/fixed.img")

    assert_in "$imgs/fixed.img1 : start=       40960, size=        2048, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4," "$output"

    # Without --size=auto there is no room for the partition
    truncate -s 8M "$imgs/fixed2.img"
    (! systemd-repart --offline="$OFFLINE" --definitions="$defs" --seed="$seed" --dry-run=yes \
                      --empty=allow "$imgs/fixed2.img")
    rm "$imgs/fixed.img" "$imgs/fixed2.img" "$defs/01-boot.conf"

    # Restore the definition used by the following test cases
    tee "$defs/01-boot.conf" <<EOF
[Partition]
Type=linux-generic
FixedOffsetBytes=2M
SizeMinBytes=1M
SizeMaxBytes=1M
EOF

    echo "*** A fixed offset partition is placed in front of existing partitions ***"

    rm -f "$imgs/fixed.img" "$imgs/blob"

    tee "$defs/01-boot.conf" <<EOF
[Partition]
Type=linux-generic
FixedOffsetBytes=2M
SizeMinBytes=1M
SizeMaxBytes=1M
EOF

    truncate -s 64M "$imgs/fixed.img"
    sfdisk "$imgs/fixed.img" <<EOF
label: gpt
start=8192, size=2048, type=home
EOF

    systemd-repart --offline="$OFFLINE" \
                   --definitions="$defs" \
                   --seed="$seed" \
                   --dry-run=no \
                   "$imgs/fixed.img"

    output=$(sfdisk --dump "$imgs/fixed.img")

    assert_in "$imgs/fixed.img1 : start=        8192, size=        2048," "$output"
    assert_in "$imgs/fixed.img2 : start=        4096, size=        2048, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4," "$output"

    echo "*** Fixed offsets that cannot be honoured are refused ***"

    rm "$imgs/fixed.img"

    # Not a multiple of the sector size
    tee "$defs/01-boot.conf" <<EOF
[Partition]
Type=linux-generic
FixedOffsetBytes=100
EOF
    (! systemd-repart --offline="$OFFLINE" --definitions="$defs" --seed="$seed" --dry-run=yes \
                      --empty=create --size=64M "$imgs/refused.img")

    # Zero
    tee "$defs/01-boot.conf" <<EOF
[Partition]
Type=linux-generic
FixedOffsetBytes=0
EOF
    (! systemd-repart --offline="$OFFLINE" --definitions="$defs" --seed="$seed" --dry-run=yes \
                      --empty=create --size=64M "$imgs/refused.img")

    # Inside the GPT header and partition entry array
    tee "$defs/01-boot.conf" <<EOF
[Partition]
Type=linux-generic
FixedOffsetBytes=512
EOF
    (! systemd-repart --offline="$OFFLINE" --definitions="$defs" --seed="$seed" --dry-run=yes \
                      --empty=create --size=64M "$imgs/refused.img")

    # Beyond the end of the disk
    tee "$defs/01-boot.conf" <<EOF
[Partition]
Type=linux-generic
FixedOffsetBytes=1G
SizeMinBytes=1M
EOF
    (! systemd-repart --offline="$OFFLINE" --definitions="$defs" --seed="$seed" --dry-run=yes \
                      --empty=create --size=64M "$imgs/refused.img")

    # Overlapping fixed offset partitions
    tee "$defs/01-boot.conf" <<EOF
[Partition]
Type=linux-generic
FixedOffsetBytes=1M
SizeMinBytes=5M
SizeMaxBytes=5M
EOF
    tee "$defs/02-other.conf" <<EOF
[Partition]
Type=home
FixedOffsetBytes=2M
SizeMinBytes=1M
SizeMaxBytes=1M
EOF
    (! systemd-repart --offline="$OFFLINE" --definitions="$defs" --seed="$seed" --dry-run=yes \
                      --empty=create --size=64M "$imgs/refused.img")
    rm "$defs/02-other.conf"

    # Below the first usable LBA of an existing partition table
    tee "$defs/01-boot.conf" <<EOF
[Partition]
Type=linux-generic
FixedOffsetBytes=36K
SizeMinBytes=1M
SizeMaxBytes=1M
EOF
    truncate -s 64M "$imgs/refused.img"
    sfdisk "$imgs/refused.img" <<EOF
label: gpt
start=2048, size=2048, type=home
EOF
    (! systemd-repart --offline="$OFFLINE" --definitions="$defs" --seed="$seed" --dry-run=yes \
                      "$imgs/refused.img")

    # Replacing an existing partition table cannot lower the first usable LBA either, and must leave
    # the image untouched when refusing
    before=$(sha256sum "$imgs/refused.img")
    (! systemd-repart --offline="$OFFLINE" --definitions="$defs" --seed="$seed" --dry-run=no \
                      --empty=force "$imgs/refused.img" 2>&1 | tee "$imgs/refused.log")
    grep "Use a blank device or --empty=create instead" "$imgs/refused.log" >/dev/null
    after=$(sha256sum "$imgs/refused.img")
    assert_eq "$before" "$after"
    rm "$imgs/refused.img" "$imgs/refused.log"

    echo "*** Unsupported combinations are refused ***"

    tee "$defs/01-boot.conf" <<EOF
[Partition]
Type=linux-generic
FixedOffsetBytes=1M
Priority=1
EOF
    (! systemd-repart --offline="$OFFLINE" --definitions="$defs" --seed="$seed" --dry-run=yes \
                      --empty=create --size=64M "$imgs/refused.img")

    tee "$defs/01-boot.conf" <<EOF
[Partition]
Type=root-${architecture}
FixedOffsetBytes=1M
SizeMinBytes=1M
SizeMaxBytes=1M
EOF
    tee "$defs/02-verity-sig.conf" <<EOF
[Partition]
Type=root-${architecture}-verity-sig
SupplementFor=01-boot
EOF
    (! systemd-repart --offline="$OFFLINE" --definitions="$defs" --seed="$seed" --dry-run=yes \
                      --empty=create --size=64M "$imgs/refused.img")
}

OFFLINE="yes"
run_testcases

# Online image builds need loop devices so we can't run them in nspawn.
if ! systemd-detect-virt --container; then
    OFFLINE="no"
    run_testcases
fi

touch /testok
