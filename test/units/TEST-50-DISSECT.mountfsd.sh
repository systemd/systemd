#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

if [[ ! -f /usr/lib/systemd/system/systemd-mountfsd.socket ]] ||
   [[ ! -f /usr/lib/systemd/system/systemd-nsresourced.socket ]] ||
   ! command -v mksquashfs ||
   ! grep -q bpf /sys/kernel/security/lsm ||
   ! find /usr/lib* -name libbpf.so.1 2>/dev/null | grep . ||
   systemd-analyze compare-versions "$(uname -r)" lt 6.5 ||
   systemd-analyze compare-versions "$(pkcheck --version | awk '{print $3}')" lt 124; then
    echo "Skipping mountfsd/nsresourced tests"
    exit 77
fi

at_exit() {
    set +e

    systemd-dissect --rmdir --umount "$IMAGE_DIR/verity-shared"
    systemd-dissect --rmdir --umount "$IMAGE_DIR/verity-copy-privileged"
    umount -R /tmp/unpriv/mount
    rmdir /tmp/unpriv
    rm -f /tmp/test-50-unpriv-privkey.key /tmp/test-50-unpriv-cert.crt /run/verity.d/test-50-unpriv-cert.crt
    rm -f /var/tmp/unpriv.raw /tmp/unpriv.raw.mtree /tmp/unpriv2.raw.mtree
    rm -f /tmp/unpriv.out /tmp/unpriv.out2 /tmp/unpriv.out3 /tmp/unpriv.err
    rm -f /etc/polkit-1/rules.d/untrusted.rules /var/tmp/test-50-badsig.gpt
    rm -f /run/test-50-ipc.sh /tmp/test-50-ipc-msqid /tmp/test-50-ipc-release
    rm -rf /var/tmp/test-50-badsig-srv.gpt /var/tmp/test-50-srv.repart.d
}

trap at_exit EXIT

systemctl start systemd-mountfsd.socket systemd-nsresourced.socket

openssl req -config "$OPENSSL_CONFIG" -subj="/CN=waldo" \
            -x509 -sha256 -nodes -days 365 -newkey rsa:4096 \
            -keyout /tmp/test-50-unpriv-privkey.key -out /tmp/test-50-unpriv-cert.crt

systemd-dissect --mkdir --mount "$MINIMAL_IMAGE.raw" /tmp/unpriv/mount
SYSTEMD_REPART_OVERRIDE_FSTYPE=squashfs \
    systemd-repart -P \
                   -s /tmp/unpriv/mount \
                   --certificate=/tmp/test-50-unpriv-cert.crt \
                   --private-key=/tmp/test-50-unpriv-privkey.key \
                   /var/tmp/unpriv.raw
systemd-dissect --rmdir --umount /tmp/unpriv/mount

systemd-dissect --image-policy='root=unprotected:=absent+unused' /var/tmp/unpriv.raw
systemd-dissect --image-policy='root=unprotected:=absent+unused' --mtree /var/tmp/unpriv.raw >/tmp/unpriv.raw.mtree

# Run unpriv, should fail due to lack of privs
(! runas testuser systemd-dissect /var/tmp/unpriv.raw)
(! runas testuser systemd-dissect --mtree /var/tmp/unpriv.raw)

if (SYSTEMD_LOG_TARGET=console varlinkctl call \
        /run/systemd/userdb/io.systemd.NamespaceResource \
        io.systemd.NamespaceResource.AllocateUserRange \
        '{"name":"test-supported","size":65536,"userNamespaceFileDescriptor":0}' 2>&1 || true) |
            grep "io.systemd.NamespaceResource.UserNamespaceInterfaceNotSupported" >/dev/null; then
    echo "User namespace interface not supported, skipping mountfsd/nsresourced tests"
    exit 0
fi

# Test delegated UID ranges
# Verify that delegated ranges show up in uid_map (6 lines: 1 primary + 2 container ranges + 3 dynamic users)
test "$(run0 -u testuser --pipe unshare --user varlinkctl --exec call \
        --push-fd=/proc/self/ns/user \
        /run/systemd/userdb/io.systemd.NamespaceResource \
        io.systemd.NamespaceResource.AllocateUserRange \
        '{"name":"test-delegate","size":65536,"userNamespaceFileDescriptor":0,"delegateContainerRanges":2}' \
        -- cat /proc/self/uid_map | wc -l)" -eq 3

# Test that delegateContainerRanges > 16 fails with TooManyDelegations error
(! run0 -u testuser --pipe unshare --user varlinkctl call \
        --push-fd=/proc/self/ns/user \
        /run/systemd/userdb/io.systemd.NamespaceResource \
        io.systemd.NamespaceResource.AllocateUserRange \
        '{"name":"test-fail","size":65536,"userNamespaceFileDescriptor":0,"delegateContainerRanges":17}') |&
            grep "io.systemd.NamespaceResource.TooManyDelegations" >/dev/null

# Test self mapping
# Verify that self mapping maps the peer UID to root (uid_map should show "0 <peer_uid> 1")
test "$(run0 -u testuser --pipe unshare --user varlinkctl --exec call \
        --push-fd=/proc/self/ns/user \
        /run/systemd/userdb/io.systemd.NamespaceResource \
        io.systemd.NamespaceResource.AllocateUserRange \
        '{"name":"test-id","target":0,"size":1,"userNamespaceFileDescriptor":0,"type":"self"}' \
        -- cat /proc/self/uid_map | awk '{print $1, $3}')" = "0 1"

# Test nested delegation with self mapping
test "$(run0 -u testuser --pipe unshare --user varlinkctl --exec call \
        --push-fd=/proc/self/ns/user \
        /run/systemd/userdb/io.systemd.NamespaceResource \
        io.systemd.NamespaceResource.AllocateUserRange \
        '{"name":"test-delegate2","type":"self","size":1,"userNamespaceFileDescriptor":0,"delegateContainerRanges":3}' \
        -- unshare --user varlinkctl --exec call \
            --push-fd=/proc/self/ns/user \
            /run/systemd/userdb/io.systemd.NamespaceResource \
            io.systemd.NamespaceResource.AllocateUserRange \
            '{"name":"test-delegate3","size":65536,"userNamespaceFileDescriptor":0,"delegateContainerRanges":2}' \
            -- cat /proc/self/uid_map | wc -l)" -eq 3

# Test mapForeign parameter
# Verify that the foreign UID range is mapped into the user namespace
# When mapForeign is true, uid_map should have 2 lines: primary range + foreign range
test "$(run0 -u testuser --pipe unshare --user varlinkctl --exec call \
        --push-fd=/proc/self/ns/user \
        /run/systemd/userdb/io.systemd.NamespaceResource \
        io.systemd.NamespaceResource.AllocateUserRange \
        '{"name":"test-foreign","size":65536,"userNamespaceFileDescriptor":0,"mapForeign":true}' \
        -- cat /proc/self/uid_map | wc -l)" -eq 2

# Verify the foreign range is mapped 1:1.
test "$(run0 -u testuser --pipe unshare --user varlinkctl --exec call \
        --push-fd=/proc/self/ns/user \
        /run/systemd/userdb/io.systemd.NamespaceResource \
        io.systemd.NamespaceResource.AllocateUserRange \
        '{"name":"test-foreign2","size":65536,"userNamespaceFileDescriptor":0,"mapForeign":true}' \
        -- cat /proc/self/uid_map | grep -c 2147352576)" -eq 1

# Test that SysV IPC objects owned by the UID range of a user namespace are removed once it is released,
# except for "self" allocations, and for ranges allocated from a range delegated to a parent namespace. We
# use message queues: unlike shared memory segments, they do not keep the user namespace alive. The script
# lives in /run/, as DynamicUser= services get their own /tmp/.
cat >/run/test-50-ipc.sh <<'EOF'
#!/usr/bin/env bash
set -eux
set -o pipefail

# The UID we allocate user namespaces as, determined before we enter any of them
: "${OWNER_UID:=$(id -u)}"
export OWNER_UID

registry_entry() {
    echo "/run/systemd/nsresource/registry/n$OWNER_UID-$1.userns"
}

wait_userns_released() {
    local entry
    entry="$(registry_entry "$1")"
    timeout 120 bash -c "while [[ -e $entry ]]; do sleep .5; done"
}

msg_exists() {
    awk -v id="$1" 'NR > 1 && $2 == id { found = 1 } END { exit !found }' /proc/sysvipc/msg
}

wait_msg_removed() {
    export -f msg_exists
    timeout 30 bash -c "while msg_exists $1; do sleep .5; done"
}

allocate() {
    local params="$1"
    shift
    # --keep-caps, so that the command still may change its UID once the user namespace is set up
    unshare --user --keep-caps varlinkctl --exec call \
        --push-fd=/proc/self/ns/user \
        /run/systemd/userdb/io.systemd.NamespaceResource \
        io.systemd.NamespaceResource.AllocateUserRange \
        "$params" \
        -- "$@"
}

case "$1" in
    # Creates a SysV message queue as UID/GID 0 of the user namespace, i.e. owned by its range, and prints
    # its ID. Checks that the queue exists here, as the user namespace might be released right after we
    # exit.
    ipcmk)
        msqid="$(setpriv --reuid=0 --regid=0 --clear-groups ipcmk -Q | awk '{ print $NF }')"
        msg_exists "$msqid"
        echo "$msqid"
        ;;

    # Same, for "self" user namespaces, which deny setgroups(), and in which we already are UID/GID 0
    ipcmk-self)
        msqid="$(ipcmk -Q | awk '{ print $NF }')"
        msg_exists "$msqid"
        echo "$msqid"
        ;;

    transient)
        msqid="$(allocate '{"name":"test-ipc","size":65536,"target":0,"userNamespaceFileDescriptor":0}' "$0" ipcmk)"
        wait_userns_released test-ipc
        wait_msg_removed "$msqid"
        ;;

    self)
        msqid="$(allocate '{"name":"test-ipc-self","type":"self","target":0,"size":1,"userNamespaceFileDescriptor":0}' "$0" ipcmk-self)"
        wait_userns_released test-ipc-self
        msg_exists "$msqid"
        ipcrm -q "$msqid"
        ;;

    delegated)
        allocate '{"name":"test-ipc-parent","type":"self","size":1,"userNamespaceFileDescriptor":0,"delegateContainerRanges":1}' "$0" delegated-parent >/tmp/test-50-ipc-msqid
        msqid="$(cat /tmp/test-50-ipc-msqid)"
        wait_userns_released test-ipc-parent
        wait_msg_removed "$msqid"
        ;;

    # Keeps the user namespace alive until /tmp/test-50-ipc-release shows up, so that the caller can stop
    # nsresourced before the user namespace goes away.
    hold)
        allocate '{"name":"test-ipc-restart","size":65536,"target":0,"userNamespaceFileDescriptor":0}' "$0" ipcmk-hold
        ;;

    ipcmk-hold)
        "$0" ipcmk
        timeout 120 bash -c "until [[ -e /tmp/test-50-ipc-release ]]; do sleep .5; done"
        ;;

    exists)
        msg_exists "$2"
        ;;

    wait-released)
        wait_userns_released "$2"
        wait_msg_removed "$3"
        ;;

    # Runs in the parent user namespace: the child's range comes from the range delegated to it, hence
    # must survive the child's release, as the parent might still use it.
    delegated-parent)
        msqid="$(allocate '{"name":"test-ipc-child","size":65536,"target":0,"userNamespaceFileDescriptor":0}' "$0" ipcmk)"
        wait_userns_released test-ipc-child
        msg_exists "$msqid"
        echo "$msqid"
        ;;
esac
EOF
chmod 755 /run/test-50-ipc.sh

run0 -u testuser --pipe /run/test-50-ipc.sh transient
run0 -u testuser --pipe /run/test-50-ipc.sh self
# A "self" allocation of a transient UID, which nsresourced would otherwise clean up like any other
# transient range
systemd-run --wait --pipe -p DynamicUser=yes /run/test-50-ipc.sh self
run0 -u testuser --pipe /run/test-50-ipc.sh delegated

# A user namespace that goes away while nsresourced is not running is released once it is started again,
# either by the registry sweep at startup or by the death notification that the pinned BPF ring buffer
# kept for it. Either way, its IPC objects have to be removed too.
rm -f /tmp/test-50-ipc-msqid /tmp/test-50-ipc-release
run0 -u testuser --pipe /run/test-50-ipc.sh hold </dev/null >/tmp/test-50-ipc-msqid &
holder=$!
timeout 60 bash -c 'until [[ -s /tmp/test-50-ipc-msqid ]]; do sleep .5; done'
msqid="$(cat /tmp/test-50-ipc-msqid)"
# Stopping the service also releases its fd store, which would otherwise keep the user namespace alive. Stop
# the socket too, so that nothing activates the service again before we checked the IPC object is still there.
systemctl stop systemd-nsresourced.socket systemd-nsresourced.service
touch /tmp/test-50-ipc-release
wait "$holder"
/run/test-50-ipc.sh exists "$msqid"
systemctl start systemd-nsresourced.socket systemd-nsresourced.service
OWNER_UID="$(id -u testuser)" /run/test-50-ipc.sh wait-released test-ipc-restart "$msqid"

rm -f /run/test-50-ipc.sh /tmp/test-50-ipc-msqid /tmp/test-50-ipc-release

# This should work without the key
systemd-dissect --image-policy='root=verity:=absent+unused' --mtree /var/tmp/unpriv.raw >/dev/null
systemd-dissect --image-policy='root=verity+signed:=absent+unused' --mtree /var/tmp/unpriv.raw >/dev/null

# This should fail before we install the key
(! systemd-dissect --image-policy='root=signed:=absent+unused' --mtree /var/tmp/unpriv.raw >/dev/null)

# If the client's image policy requires a signature that no trusted key validates, the policy for trusted
# images refuses the image too. mountfsd must not ask polkit for the policy for trusted images then. mountfsd
# returns KeyNotFound instead. If mountfsd asks polkit, polkit refuses testuser and the client gets
# InteractiveAuthenticationRequired.
(! runas testuser systemd-dissect --image-policy='root=signed:=absent+unused' --mtree /var/tmp/unpriv.raw >/dev/null 2>/tmp/unpriv.err)
grep "no trusted key validates its signature" /tmp/unpriv.err >/dev/null
(! grep InteractiveAuthenticationRequired /tmp/unpriv.err >/dev/null)
# If the client's image policy allows Verity without a signature, the policy for trusted images can allow the
# image. mountfsd asks polkit in that case.
(! runas testuser systemd-dissect --image-policy='root=verity+signed:=absent+unused' --mtree /var/tmp/unpriv.raw >/dev/null 2>/tmp/unpriv.err)
grep InteractiveAuthenticationRequired /tmp/unpriv.err >/dev/null

# mountfsd returns an image policy that pins the partitions and the protection found in the image. For root,
# mountfsd uses the policy for trusted images, which allows Verity without a signature. The image therefore
# mounts, although no trusted key validates its signature. With pinImagePolicy, mountfsd also enforces the
# pinned policy and refuses the image.
varlinkctl --exec --push-fd=/var/tmp/unpriv.raw call \
    /run/systemd/io.systemd.MountFileSystem io.systemd.MountFileSystem.MountImage '{"imageFileDescriptor":0}' -- \
    jq -e '.pinnedImagePolicy | test("(^|:)root=signed\\+[^:]*squashfs")' >/dev/null
(! varlinkctl --push-fd=/var/tmp/unpriv.raw call \
    /run/systemd/io.systemd.MountFileSystem io.systemd.MountFileSystem.MountImage '{"imageFileDescriptor":0,"pinImagePolicy":true}' \
    >/dev/null 2>/tmp/unpriv.out)
grep -F "io.systemd.MountFileSystem.KeyNotFound" /tmp/unpriv.out >/dev/null

# Unprivileged user units can use signed verity images if the kernel supports signature verification.
if [ "$VERITY_SIG_SUPPORTED" -eq 1 ]; then
    SYSTEMD_VERITY_SHARING=1 systemd-dissect --mkdir --mount "$MINIMAL_IMAGE.gpt" "$IMAGE_DIR/verity-shared"
    shared_device="$(stat -c %D "$IMAGE_DIR/verity-shared")"

    assert_eq "$(systemd-run -M testuser@ --user --pipe --wait \
        --property RootImage="$MINIMAL_IMAGE.gpt" \
        stat -c %D /)" "$shared_device"

    ln "$MINIMAL_IMAGE.gpt" "$IMAGE_DIR/verity-hardlink.gpt"
    assert_eq "$(systemd-run -M testuser@ --user --pipe --wait \
        --property RootImage="$IMAGE_DIR/verity-hardlink.gpt" \
        stat -c %D /)" "$shared_device"

    cp --reflink=auto "$MINIMAL_IMAGE.gpt" "$IMAGE_DIR/verity-copy.gpt"
    copy_device="$(systemd-run -M testuser@ --user --pipe --wait \
        --property RootImage="$IMAGE_DIR/verity-copy.gpt" \
        stat -c %D /)"
    assert_neq "$copy_device" "$shared_device"

    SYSTEMD_VERITY_SHARING=1 systemd-dissect --mkdir --mount "$IMAGE_DIR/verity-copy.gpt" "$IMAGE_DIR/verity-copy-privileged"
    assert_eq "$(stat -c %D "$IMAGE_DIR/verity-copy-privileged")" "$shared_device"
    systemd-dissect --rmdir --umount "$IMAGE_DIR/verity-copy-privileged"

    privileged_device="$(varlinkctl --exec --push-fd="$IMAGE_DIR/verity-copy.gpt" call \
        /run/systemd/io.systemd.MountFileSystem io.systemd.MountFileSystem.MountImage \
        '{"imageFileDescriptor":0,"veritySharing":true}' -- stat -Lc %D /proc/self/fd/3)"
    assert_eq "$privileged_device" "$shared_device"

    cp --reflink=auto "$MINIMAL_IMAGE.gpt" "$IMAGE_DIR/verity-forged.gpt"
    mkdir "$IMAGE_DIR/verity-forged-root"
    mksquashfs "$IMAGE_DIR/verity-forged-root" "$IMAGE_DIR/verity-forged.squashfs" -noappend
    dd if="$IMAGE_DIR/verity-forged.squashfs" of="$IMAGE_DIR/verity-forged.gpt" \
        bs=512 seek="$(sfdisk --json "$IMAGE_DIR/verity-forged.gpt" | jq -r '.partitiontable.partitions[0].start')" conv=notrunc
    (! systemd-run -M testuser@ --user --pipe --wait \
        --property RootImage="$IMAGE_DIR/verity-forged.gpt" \
        true)

    systemd-dissect --rmdir --umount "$IMAGE_DIR/verity-shared"

    systemd-run -M testuser@ --user --pipe --wait \
        --property RootImage="$MINIMAL_IMAGE.gpt" \
        test -e "/dev/mapper/${MINIMAL_IMAGE_ROOTHASH}-verity"

    systemd-run -M testuser@ --user --pipe --wait \
        --property RootImage="$MINIMAL_IMAGE.raw" \
        --property ExtensionImages=/tmp/app0.raw \
        bash -c "test -e \"/dev/mapper/${MINIMAL_IMAGE_ROOTHASH}-verity\" && test -e \"/dev/mapper/$(</tmp/app0.roothash)-verity\""

    # Without a signature this should not work, as mountfsd should reject it, even if we explicitly ask to
    # trust it
    mv /tmp/app0.roothash.p7s /tmp/app0.roothash.p7s.bak
    (! systemd-run -M testuser@ --user --pipe --wait \
        --property RootImage="$MINIMAL_IMAGE.raw" \
        --property ExtensionImages=/tmp/app0.raw \
        true)
    (! systemd-run -M testuser@ --user --pipe --wait \
        --property RootImage="$MINIMAL_IMAGE.raw" \
        --property ExtensionImages=/tmp/app0.raw \
        --property ExtensionImagePolicy=root=verity+signed+absent:usr=verity+signed+absent \
        true)
    mv /tmp/app0.roothash.p7s.bak /tmp/app0.roothash.p7s

    # Mount options should not be allowed without elevated privileges
    (! systemd-run -M testuser@ --user --pipe --wait \
        --property RootImage="$MINIMAL_IMAGE.gpt" \
        --property RootImageOptions="root:ro,noatime,nosuid home:ro,dev nosuid,dev" \
        --property RootImageOptions="home:ro,dev nosuid,dev,%%foo" \
        true)
    (! systemd-run -M testuser@ --user --pipe --wait \
        --property RootImage="$MINIMAL_IMAGE.raw" \
        --property ExtensionImages=/tmp/app0.raw \
        --property MountImages=/tmp/app0.raw:/var/tmp:noatime,nosuid \
        true)

    mkdir -p /etc/polkit-1/rules.d
    cat >/etc/polkit-1/rules.d/mountoptions.rules <<'EOF'
polkit.addRule(function(action, subject) {
    if (action.id == "io.systemd.mount-file-system.mount-untrusted-image-privately" &&
            action.lookup("mount_options") == "root:nosuid") {
        return polkit.Result.YES;
    }
});
EOF
    systemctl try-reload-or-restart polkit.service

    systemd-run -M testuser@ --user --pipe --wait \
        --property RootImage="$MINIMAL_IMAGE.gpt" \
        --property RootImageOptions="root:nosuid" \
        sh -c "test -e \"/dev/mapper/${MINIMAL_IMAGE_ROOTHASH}-verity\" && mount | grep -F squashfs | grep -F nosuid >/dev/null"

    systemd-run -M testuser@ --user --pipe --wait \
        --property RootImage="$MINIMAL_IMAGE.raw" \
        --property ExtensionImages=/tmp/app0.raw \
        --property MountImages=/tmp/app0.raw:/var/tmp:nosuid \
        sh -c "mount | grep -F /var/tmp | grep -F nosuid >/dev/null"

    rm -f /etc/polkit-1/rules.d/mountoptions.rules
    systemctl try-reload-or-restart polkit.service
fi

# Bare squashfs without any verity or signature also should be rejected, even if we ask to trust it
(! systemd-run -M testuser@ --user --pipe --wait \
    --property ExtensionImages=/tmp/app1.raw \
    true)
(! systemd-run -M testuser@ --user --pipe --wait \
    --property ExtensionImages=/tmp/app1.raw \
    --property ExtensionImagePolicy=root=verity+signed+unprotected+absent:usr=verity+signed+unprotected+absent \
    true)

# An image with an invalid signature partition passes the untrusted image policy during dissection, but is
# refused when Verity is set up. mountfsd must ask polkit then too, so that a polkit rule can allow it.
cp "$MINIMAL_IMAGE.gpt" /var/tmp/test-50-badsig.gpt
printf 'garbage' | dd of=/var/tmp/test-50-badsig.gpt \
    bs=512 seek="$(sfdisk --json /var/tmp/test-50-badsig.gpt | jq -r '.partitiontable.partitions[2].start')" conv=notrunc
(! systemd-run -M testuser@ --user --pipe --wait \
    --property RootImage=/var/tmp/test-50-badsig.gpt \
    true)
mkdir -p /etc/polkit-1/rules.d
cat >/etc/polkit-1/rules.d/untrusted.rules <<'EOF'
polkit.addRule(function(action, subject) {
    if (action.id == "io.systemd.mount-file-system.mount-untrusted-image-privately") {
        return polkit.Result.YES;
    }
});
EOF
systemctl try-reload-or-restart polkit.service
systemd-run -M testuser@ --user --pipe --wait \
    --property RootImage=/var/tmp/test-50-badsig.gpt \
    true
# A client policy that doesn't overlap with the policy for untrusted images is handled like a refusal by the
# image policy, so polkit is asked too.
systemd-run -M testuser@ --user --pipe --wait \
    --property RootImage=/var/tmp/test-50-badsig.gpt \
    --property RootImagePolicy=root=verity:=unused+absent \
    true
# mountfsd grants root clients the polkit action without asking polkit, so for root it retries within the
# same method call. The retry must dissect the image again with the policy for trusted images, because the
# policy for untrusted images ignores the /srv partition.
cp /var/tmp/test-50-badsig.gpt /var/tmp/test-50-badsig-srv.gpt
mkdir -p /var/tmp/test-50-srv.repart.d
cat >/var/tmp/test-50-srv.repart.d/srv.conf <<'EOF'
[Partition]
Type=srv
Format=ext4
SizeMinBytes=16M
EOF
# The gaps between existing partitions make systemd-repart --size=auto underestimate the required image size.
systemd-repart --dry-run=no \
               --size="$(( $(stat -c %s /var/tmp/test-50-badsig-srv.gpt) + 32 * 1024 * 1024 ))" \
               --definitions=/var/tmp/test-50-srv.repart.d \
               /var/tmp/test-50-badsig-srv.gpt
varlinkctl --exec --push-fd=/var/tmp/test-50-badsig-srv.gpt call \
    /run/systemd/io.systemd.MountFileSystem io.systemd.MountFileSystem.MountImage '{"imageFileDescriptor":0}' -- \
    jq -e '.partitions | map(.designator) | index("srv")' >/dev/null
rm -rf /var/tmp/test-50-badsig-srv.gpt /var/tmp/test-50-srv.repart.d
rm -f /etc/polkit-1/rules.d/untrusted.rules /var/tmp/test-50-badsig.gpt
systemctl try-reload-or-restart polkit.service

# Install key in keychain
mkdir -p /run/verity.d
cp /tmp/test-50-unpriv-cert.crt /run/verity.d/

# This should work now
systemd-dissect --image-policy='root=signed:=absent+unused' --mtree /var/tmp/unpriv.raw >/dev/null

# This should still work
systemd-dissect --image-policy='root=verity:=absent+unused' --mtree /var/tmp/unpriv.raw >/dev/null
systemd-dissect --image-policy='root=verity+signed:=absent+unused' --mtree /var/tmp/unpriv.raw >/dev/null

# Now run unpriv again, should be OK now.
runas testuser systemd-dissect /var/tmp/unpriv.raw
runas testuser systemd-dissect --mtree /var/tmp/unpriv.raw >/tmp/unpriv2.raw.mtree

# Check that unpriv and priv run yielded same results
cmp /tmp/unpriv.raw.mtree /tmp/unpriv2.raw.mtree

# Make sure nspawn works unpriv, too (for now do not nest)
if ! systemd-detect-virt -c; then
    systemd-nspawn --pipe -i /var/tmp/unpriv.raw --read-only echo thisisatest >/tmp/unpriv.out
    echo thisisatest | cmp /tmp/unpriv.out -

    # The unpriv user has no rights to lock the image or write to it. Let's
    # turn off both for this test, so that we don't have to copy the image
    # around.
    systemd-run -M testuser@ --user --pipe \
                -p Environment=SYSTEMD_NSPAWN_LOCK=0 \
                -p Delegate=1 \
                -p DelegateSubgroup=supervisor \
                -p Environment=SYSTEMD_LOG_LEVEL=debug \
                --wait -- \
                systemd-nspawn --keep-unit --register=no -i /var/tmp/unpriv.raw --read-only --pipe echo thisisatest >/tmp/unpriv.out2
    echo thisisatest | cmp /tmp/unpriv.out2 -
fi

systemd-run -M testuser@ --user --pipe -p RootImage=/var/tmp/unpriv.raw -p PrivateUsers=1 --wait echo thisisatest >/tmp/unpriv.out3
echo thisisatest | cmp /tmp/unpriv.out3 -

# make sure MakeDirectory() works correctly
assert_eq "$(run0 -u testuser varlinkctl --exec call  /run/systemd/io.systemd.MountFileSystem io.systemd.MountFileSystem.MakeDirectory --push-fd=./ '{ "parentFileDescriptor" : 0, "name" : "foreignuidowned" }' -- stat -Lc "%u" /proc/self/fd/3)" 2147352576
assert_eq "$(stat -c "%u" ~testuser/foreignuidowned)" 2147352576
rmdir ~testuser/foreignuidowned
