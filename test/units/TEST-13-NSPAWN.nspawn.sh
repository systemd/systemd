#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# shellcheck disable=SC2016
#
# Notes on coverage: when collecting coverage we need the $BUILD_DIR present
# and writable in the container as well. To do this in the least intrusive way,
# two things are going on in the background (only when built with -Db_coverage=true):
#   1) the systemd-nspawn@.service is copied to /etc/systemd/system/ with
#      --bind=$BUILD_DIR appended to the ExecStart= line
#   2) each create_dummy_container() call also creates an .nspawn file in /run/systemd/nspawn/
#      with the last fragment from the path used as a name
#
# The first change is quite self-contained and applies only to containers run
# with machinectl. The second one might cause some unexpected side-effects, namely:
#   - nspawn config (setting) files don't support dropins, so tests that test
#     the config files might need some tweaking (as seen below with
#     the $COVERAGE_BUILD_DIR shenanigans) since they overwrite the .nspawn file
#   - also a note - if /etc/systemd/nspawn/cont-name.nspawn exists, it takes
#     precedence and /run/systemd/nspawn/cont-name.nspawn won't be read even
#     if it exists
#   - also a note 2 - --bind= overrides any Bind= from a config file
#   - in some cases we don't create a test container using create_dummy_container(),
#     so in that case an explicit call to coverage_create_nspawn_dropin() is needed
#
# However, even after jumping through all these hooks, there still might (and is)
# some "incorrectly" missing coverage, especially in the window between spawning
# the inner child process and bind-mounting the coverage $BUILD_DIR
set -eux
set -o pipefail

# shellcheck source=test/units/test-control.sh
. "$(dirname "$0")"/test-control.sh
# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh


export SYSTEMD_LOG_LEVEL=debug
export SYSTEMD_LOG_TARGET=journal

at_exit() {
    set +e

    mountpoint -q /var/lib/machines && umount --recursive /var/lib/machines
    rm -f /run/systemd/nspawn/*.nspawn

    rm -fr /var/tmp/TEST-13-NSPAWN.*
    rm -f /run/verity.d/test-13-nspawn-*.crt
}

trap at_exit EXIT

# check cgroup namespaces
IS_CGNS_SUPPORTED=no
if [[ -f /proc/1/ns/cgroup ]]; then
    IS_CGNS_SUPPORTED=yes
fi

IS_USERNS_SUPPORTED=no
# On some systems (e.g. CentOS 7) the default limit for user namespaces
# is set to 0, which causes the following unshare syscall to fail, even
# with enabled user namespaces support. By setting this value explicitly
# we can ensure the user namespaces support to be detected correctly.
sysctl -w user.max_user_namespaces=10000
if unshare -U bash -c :; then
    IS_USERNS_SUPPORTED=yes
fi

# Mount temporary directory over /var/lib/machines to not pollute the image
mkdir -p /var/lib/machines
mount --bind "$(mktemp --tmpdir=/var/tmp -d)" /var/lib/machines

testcase_sanity() {
    local template root image uuid tmpdir output

    tmpdir="$(mktemp -d)"
    template="$(mktemp -d /tmp/nspawn-template.XXX)"
    create_dummy_container "$template"
    # Create a simple image from the just created container template
    image="$(mktemp /var/lib/machines/TEST-13-NSPAWN.image-XXX.img)"
    truncate -s 384M "$image"
    mkfs.ext4 "$image"
    mkdir -p /mnt
    mount -o loop "$image" /mnt
    cp -r "$template"/* /mnt/
    umount /mnt

    systemd-nspawn --help --no-pager
    systemd-nspawn --version

    # Explicit invalid container-side veth names must be rejected instead of
    # silently replaced with the host-side name.
    if output=$(SYSTEMD_LOG_TARGET=console systemd-nspawn --network-veth-extra=host0:bad/name --directory=/nonexistent 2>&1); then
        echo >&2 "invalid --network-veth-extra= container interface name was accepted"
        return 1
    fi
    assert_in "Failed to parse --network-veth-extra= parameter" "$output"

    # --template=
    root="$(mktemp -u -d /var/lib/machines/TEST-13-NSPAWN.sanity.XXX)"
    coverage_create_nspawn_dropin "$root"
    (! systemd-nspawn --register=no --directory="$root" bash -xec 'echo hello')
    # Initialize $root from $template (the $root directory must not exist, hence
    # the `mktemp -u` above)
    systemd-nspawn --register=no --directory="$root" --template="$template" bash -xec 'echo hello'
    systemd-nspawn --register=no --directory="$root" bash -xec 'echo hello; touch /initialized'
    test -e "$root/initialized"
    # Check if the $root doesn't get re-initialized once it's not empty
    systemd-nspawn --register=no --directory="$root" --template="$template" bash -xec 'echo hello'
    test -e "$root/initialized"

    systemd-nspawn --register=no --directory="$root" --ephemeral bash -xec 'touch /ephemeral'
    test ! -e "$root/ephemeral"
    (! systemd-nspawn --register=no \
                      --directory="$root" \
                      --read-only \
                      bash -xec 'touch /nope')
    test ! -e "$root/nope"
    systemd-nspawn --register=no --image="$image" bash -xec 'echo hello'

    # --volatile=
    touch "$root/usr/has-usr"
    # volatile(=yes): rootfs is tmpfs, /usr/ from the OS tree is mounted read only
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --volatile \
                   --restrict-address-families=unix,inet \
                   bash -xec 'test -e /usr/has-usr; touch /usr/read-only && exit 1; touch /nope'
    test ! -e "$root/nope"
    test ! -e "$root/usr/read-only"
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --volatile=yes \
                   --restrict-address-families='unix inet' \
                   bash -xec 'test -e /usr/has-usr; touch /usr/read-only && exit 1; touch /nope'
    test ! -e "$root/nope"
    test ! -e "$root/usr/read-only"
    # volatile=state: rootfs is read-only, /var/ is tmpfs
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --volatile=state \
                   --restrict-address-families=unix,inet,inet6 \
                   bash -xec 'test -e /usr/has-usr; mountpoint /var; touch /read-only && exit 1; touch /var/nope'
    test ! -e "$root/read-only"
    test ! -e "$root/var/nope"
    # volatile=overlay: tmpfs overlay is mounted over rootfs
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --volatile=overlay \
                   bash -xec 'test -e /usr/has-usr; touch /nope; touch /var/also-nope; touch /usr/nope-too'
    test ! -e "$root/nope"
    test ! -e "$root/var/also-nope"
    test ! -e "$root/usr/nope-too"

    # --volatile= with -U
    touch "$root/usr/has-usr"
    # volatile(=yes): rootfs is tmpfs, /usr/ from the OS tree is mounted read only
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --volatile \
                   -U \
                   bash -xec 'test -e /usr/has-usr; touch /usr/read-only && exit 1; touch /nope'
    test ! -e "$root/nope"
    test ! -e "$root/usr/read-only"
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --volatile=yes \
                   -U \
                   bash -xec 'test -e /usr/has-usr; touch /usr/read-only && exit 1; touch /nope'
    test ! -e "$root/nope"
    test ! -e "$root/usr/read-only"
    # volatile=state: rootfs is read-only, /var/ is tmpfs
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --volatile=state \
                   -U \
                   bash -xec 'test -e /usr/has-usr; mountpoint /var; touch /read-only && exit 1; touch /var/nope'
    test ! -e "$root/read-only"
    test ! -e "$root/var/nope"
    # volatile=overlay: tmpfs overlay is mounted over rootfs
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --volatile=overlay \
                   -U \
                   bash -xec 'test -e /usr/has-usr; touch /nope; touch /var/also-nope; touch /usr/nope-too'
    test ! -e "$root/nope"
    test ! -e "$root/var/also-nope"
    test ! -e "$root/usr/nope-too"

    # --machine=, --hostname=
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --machine="foo-bar.baz" \
                   bash -xec '[[ $(hostname) == foo-bar.baz ]]'
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --hostname="hello.world.tld" \
                   bash -xec '[[ $(hostname) == hello.world.tld ]]'
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --machine="foo-bar.baz" \
                   --hostname="hello.world.tld" \
                   bash -xec '[[ $(hostname) == hello.world.tld ]]'

    # --uuid=
    rm -f "$root/etc/machine-id"
    uuid="deadbeef-dead-dead-beef-000000000000"
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --uuid="$uuid" \
                   bash -xec "[[ \$container_uuid == $uuid ]]"

    # --as-pid2
    systemd-nspawn --register=no --directory="$root" bash -xec '[[ $$ -eq 1 ]]'
    systemd-nspawn --register=no --directory="$root" --as-pid2 bash -xec '[[ $$ -eq 2 ]]'

    # --uid=
    # "Fake" getent passwd's bare minimum, so we don't have to pull it in
    # with all the DSO shenanigans
    cat >"$root/bin/getent" <<'EOF'
#!/usr/bin/env bash

if [[ $# -eq 0 ]]; then
    :
elif [[ $1 == passwd ]]; then
    echo "testuser:x:1000:1000:testuser:/:/bin/sh"
elif [[ $1 == initgroups ]]; then
    echo "testuser"
fi
EOF
    chmod +x "$root/bin/getent"
    # The useradd is important here so the user is added to /etc/passwd. If the user is not in /etc/passwd,
    # bash will end up loading libnss_systemd.so which breaks when libnss_systemd.so is built with sanitizers
    # as bash isn't invoked with the necessary environment variables for that.
    useradd --root="$root" --uid 1000 --user-group --create-home testuser
    systemd-nspawn --register=no --directory="$root" bash -xec '[[ $USER == root ]]'
    systemd-nspawn --register=no --directory="$root" --uid=testuser bash -xec '[[ $USER == testuser ]]'
    # Backward compat: --user NAME (space-separated) and --user=testuser should still work
    systemd-nspawn --register=no --directory="$root" --user testuser bash -xec '[[ $USER == testuser ]]'
    systemd-nspawn --register=no --directory="$root" --user=testuser bash -xec '[[ $USER == testuser ]]'

    # --settings= + .nspawn files
    mkdir -p /run/systemd/nspawn/
    uuid="deadbeef-dead-dead-beef-000000000000"
    echo -ne "[Exec]\nMachineID=deadbeef-dead-dead-beef-111111111111" >/run/systemd/nspawn/foo-bar.nspawn
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --machine=foo-bar \
                   --settings=yes \
                   bash -xec '[[ $container_uuid == deadbeef-dead-dead-beef-111111111111 ]]'
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --machine=foo-bar \
                   --uuid="$uuid" \
                   --settings=yes \
                   bash -xec "[[ \$container_uuid == $uuid ]]"
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --machine=foo-bar \
                   --uuid="$uuid" \
                   --settings=override \
                   bash -xec '[[ $container_uuid == deadbeef-dead-dead-beef-111111111111 ]]'
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --machine=foo-bar \
                   --uuid="$uuid" \
                   --settings=trusted \
                   bash -xec "[[ \$container_uuid == $uuid ]]"

    # Mounts
    mkdir "$tmpdir"/{1,2,3}
    touch "$tmpdir/1/one" "$tmpdir/2/two" "$tmpdir/3/three"
    touch "$tmpdir/foo"
    # --bind=
    systemd-nspawn --register=no \
                   --directory="$root" \
                   ${COVERAGE_BUILD_DIR:+--bind="$COVERAGE_BUILD_DIR"} \
                   --bind="$tmpdir:/foo" \
                   --bind="$tmpdir:/also-foo:noidmap,norbind" \
                   bash -xec 'test -e /foo/foo; touch /foo/bar; test -e /also-foo/bar'
    # --bind= recursive
    rm -f "$tmpdir/bar"
    mount --bind "$tmpdir/1" "$tmpdir/2"
    systemd-nspawn --register=no \
                   --directory="$root" \
                   ${COVERAGE_BUILD_DIR:+--bind="$COVERAGE_BUILD_DIR"} \
                   --bind="$tmpdir:/foo" \
                   --bind="$tmpdir:/also-foo:noidmap,norbind" \
                   bash -xec 'test -e /foo/2/one; ! test -e /foo/2/two; test -e /also-foo/2/two; ! test -e /also-foo/2/one; test -e /foo/foo; touch /foo/bar; test -e /also-foo/bar'
    umount "$tmpdir/2"
    test -e "$tmpdir/bar"
    # --bind-ro=
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --bind-ro="$tmpdir:/foo" \
                   --bind-ro="$tmpdir:/bar:noidmap,norbind" \
                   bash -xec 'test -e /foo/foo; touch /foo/baz && exit 1; touch /bar && exit 1; true'
    # --inaccessible=
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --inaccessible=/var \
                   bash -xec 'touch /var/foo && exit 1; true'
    # --tmpfs=
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --tmpfs=/var:rw,nosuid,noexec \
                   bash -xec 'touch /var/nope'
    test ! -e "$root/var/nope"
    # --tmpfs with --private-users and uid/gid options
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --private-users=pick \
                   --tmpfs=/test:rw,nosuid,noexec,uid=1000,gid=1000 \
                   bash -xec '[[ "$(stat -c %u /test)" == 1000 ]] && [[ "$(stat -c %g /test)" == 1000 ]]'
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --private-users=pick \
                   --tmpfs=/test:rw,nosuid,noexec,uid=1000 \
                   bash -xec '[[ "$(stat -c %u:%g /test)" == "1000:0" ]]'
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --private-users=pick \
                   --tmpfs=/test:rw,nosuid,noexec,gid=1000 \
                   bash -xec '[[ "$(stat -c %u:%g /test)" == "0:1000" ]]'
    (! systemd-nspawn --register=no \
                      --directory="$root" \
                      --private-users=65536:1 \
                      --tmpfs=/test:rw,nosuid,noexec,uid=1 \
                      true)
    # --overlay=
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --overlay="$tmpdir/1:$tmpdir/2:$tmpdir/3:/var" \
                   bash -xec 'test -e /var/one; test -e /var/two; test -e /var/three; touch /var/foo'
    test -e "$tmpdir/3/foo"
    # --overlay-ro=
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --overlay-ro="$tmpdir/1:$tmpdir/2:$tmpdir/3:/var" \
                   bash -xec 'test -e /var/one; test -e /var/two; test -e /var/three; touch /var/nope && exit 1; true'
    test ! -e "$tmpdir/3/nope"
    rm -fr "$tmpdir"

    # --port (sanity only)
    systemd-nspawn --register=no --network-veth --directory="$root" --port=80 --port=90 true
    systemd-nspawn --register=no --network-veth --directory="$root" --port=80:8080 true
    systemd-nspawn --register=no --network-veth --directory="$root" --port=tcp:80 true
    systemd-nspawn --register=no --network-veth --directory="$root" --port=tcp:80:8080 true
    systemd-nspawn --register=no --network-veth --directory="$root" --port=udp:80 true
    systemd-nspawn --register=no --network-veth --directory="$root" --port=udp:80:8080 --port=tcp:80:8080 true
    (! systemd-nspawn --register=no --network-veth --directory="$root" --port= true)
    (! systemd-nspawn --register=no --network-veth --directory="$root" --port=-1 true)
    (! systemd-nspawn --register=no --network-veth --directory="$root" --port=: true)
    (! systemd-nspawn --register=no --network-veth --directory="$root" --port=icmp:80:8080 true)
    (! systemd-nspawn --register=no --network-veth --directory="$root" --port=tcp::8080 true)
    (! systemd-nspawn --register=no --network-veth --directory="$root" --port=8080: true)
    # Exercise adding/removing ports from an interface
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --network-veth \
                   --port=6667 \
                   --port=80:8080 \
                   --port=udp:53 \
                   --port=tcp:22:2222 \
                   bash -xec 'ip addr add dev host0 10.0.0.10/24; ip a; ip addr del dev host0 10.0.0.10/24'

    # --load-credential=, --set-credential=
    echo "foo bar" >/tmp/cred.path
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --load-credential=cred.path:/tmp/cred.path \
                   --set-credential="cred.set:hello world" \
                   bash -xec '[[ "$(</run/host/credentials/cred.path)" == "foo bar" ]]; [[ "$(</run/host/credentials/cred.set)" == "hello world" ]]'
    # Combine with --uid to ensure creds are still readable
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --uid=testuser \
                   --no-new-privileges=yes \
                   --load-credential=cred.path:/tmp/cred.path \
                   --set-credential="cred.set:hello world" \
                   bash -xec '[[ "$(</run/host/credentials/cred.path)" == "foo bar" ]]; [[ "$(</run/host/credentials/cred.set)" == "hello world" ]]'
    rm -f /tmp/cred.path

    # Assorted tests
    systemd-nspawn --register=no --directory="$root" --suppress-sync=yes bash -xec 'echo hello'
    systemd-nspawn --capability=help
    systemd-nspawn --register=no --directory="$root" --capability=all bash -xec 'echo hello'
    systemd-nspawn --resolv-conf=help
    systemd-nspawn --timezone=help

    # The payload's resource limits must not depend on the caller's, regardless of whether .nspawn files are read
    for settings in yes no override; do
        assert_eq "$(ulimit -Sn 512; systemd-nspawn --register=no --directory="$root" --settings="$settings" --pipe bash -c 'ulimit -Sn')" "1024"
        assert_eq "$(systemd-nspawn --register=no --directory="$root" --settings="$settings" --rlimit=NOFILE=77 --pipe bash -c 'ulimit -Sn')" "77"
    done

    # Handling of invalid arguments
    opts=(
        bind
        bind-ro
        bind-user
        chdir
        console
        inaccessible
        kill-signal
        link-journal
        load-credential
        network-{interface,macvlan,ipvlan,veth-extra,bridge,zone}
        no-new-privileges
        oom-score-adjust
        overlay
        overlay-ro
        personality
        pivot-root
        port
        private-users
        private-users-ownership
        register
        resolv-conf
        rlimit
        root-hash
        root-hash-sig
        set-credential
        settings
        suppress-sync
        timezone
        tmpfs
        uuid
    )
    for opt in "${opts[@]}"; do
        (! systemd-nspawn "--$opt")
        [[ "$opt" == network-zone ]] && continue
        (! systemd-nspawn "--$opt=''")
        (! systemd-nspawn "--$opt=%\$š")
    done
    (! systemd-nspawn --volatile="")
    (! systemd-nspawn --volatile=-1)
    (! systemd-nspawn --rlimit==)
}

testcase_restrict_address_families() {
    local root

    root="$(mktemp -u -d /var/lib/machines/TEST-13-NSPAWN.restrict-af.XXX)"
    create_dummy_container "$root"

    # ip(8) needs an AF_NETLINK socket, so it must fail when netlink is not allowed...
    (! systemd-nspawn --register=no --directory="$root" --restrict-address-families=unix,inet ip link show lo)
    (! systemd-nspawn --register=no --directory="$root" --restrict-address-families='AF_UNIX AF_INET' ip link show lo)
    (! systemd-nspawn --register=no --directory="$root" --restrict-address-families=~netlink ip link show lo)
    (! systemd-nspawn --register=no --directory="$root" --restrict-address-families=none ip link show lo)
    # ...and work when it is, however the list is spelled.
    systemd-nspawn --register=no --directory="$root" --restrict-address-families=unix,inet,netlink ip link show lo
    systemd-nspawn --register=no --directory="$root" --restrict-address-families='unix inet AF_NETLINK' ip link show lo
    systemd-nspawn --register=no --directory="$root" --restrict-address-families=~packet ip link show lo
    systemd-nspawn --register=no --directory="$root" --restrict-address-families=none true
    # Repeated options are combined.
    systemd-nspawn --register=no --directory="$root" \
                   --restrict-address-families=unix,inet \
                   --restrict-address-families=netlink \
                   ip link show lo

    # An empty RestrictAddressFamilies= in a .nspawn file overrides the command line with --settings=override.
    mkdir -p /run/systemd/nspawn/
    echo -ne "[Exec]\nRestrictAddressFamilies=\n" >/run/systemd/nspawn/restrict-af.nspawn
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --machine=restrict-af \
                   --settings=override \
                   --restrict-address-families=unix,inet \
                   ip link show lo
    rm -f /run/systemd/nspawn/restrict-af.nspawn

    rm -fr "$root"
}

testcase_check_default_inaccessible_paths() {
    local root container inaccessible_paths path exp

    # Taken from src/nspawn/nspawn-mount.c:mount_all()
    inaccessible_paths=(
        "/proc/kallsyms"
        "/proc/keys"
        "/proc/sysrq-trigger"
        "/proc/timer_list"
    )

    # /proc/kcore may not exist on some kernels, e.g. Alpine/Nura.
    if [[ -e /proc/kcore ]]; then
        inaccessible_paths+=(
            "/proc/kcore"
        )
    fi

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.default_inaccessible_paths.XXX)"
    container="$(basename "$root")"
    create_dummy_container "$root"

    # Each inaccessible path should have zeroed permissions, which stat's %a reports as a single 0
    for path in "${inaccessible_paths[@]}"; do
        systemd-nspawn --register=no --directory="$root" \
                       bash -xec "ls -l $path; [[ \$(stat --format=%a $path) -eq 0 ]]"
    done

    # SYSTEMD_NSPAWN_API_VFS_WRITABLE=yes mounts certain API directories under /sys/ and /proc/sys/
    # as writable, and it also skips the path masking (by dropping the MOUNT_APPLY_APIVFS_RO flag)
    for path in "${inaccessible_paths[@]}"; do
        exp="$(stat --format=%a "$path")"
        SYSTEMD_NSPAWN_API_VFS_WRITABLE=yes systemd-nspawn --register=no --directory="$root" \
                       bash -xec "ls -l $path; [[ \$(stat --format=%a $path) -eq $exp ]]"
    done

    # SYSTEMD_NSPAWN_API_VFS_WRITABLE=network mounts only /proc/sys/net/ as writable but doesn't
    # drop the MOUNT_APPLY_APIVFS_RO flag, so the masking should still apply
    for path in "${inaccessible_paths[@]}"; do
        SYSTEMD_NSPAWN_API_VFS_WRITABLE=network systemd-nspawn --register=no --directory="$root" \
                       bash -xec "ls -l $path; [[ \$(stat --format=%a $path) -eq 0 ]]"
    done

    rm -fr "$root"
}

nspawn_settings_cleanup() {
    for dev in sd-host-only sd-shared{1,2,3} sd-macvlan{1,2} sd-ipvlan{1,2}; do
        ip link del "$dev" || :
    done

    return 0
}

testcase_nspawn_settings() {
    local root container dev private_users wlan_names

    mkdir -p /run/systemd/nspawn
    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.nspawn-settings.XXX)"
    container="$(basename "$root")"
    create_dummy_container "$root"
    rm -f "/etc/systemd/nspawn/$container.nspawn"
    mkdir -p "$root/tmp" "$root"/opt/{tmp,inaccessible,also-inaccessible}

    # add virtual wlan interfaces
    if modprobe mac80211_hwsim radios=2; then
        wlan_names="wlan0 wlan1:wl-renamed1"
    fi

    for dev in sd-host-only sd-shared{1,2,3} sd-macvlan{1,2} sd-macvlanloong sd-ipvlan{1,2} sd-ipvlanlooong; do
        ip link add "$dev" type dummy
    done
    udevadm settle --timeout=30
    ip link property add dev sd-shared3 altname sd-altname3 altname sd-altname-tooooooooooooo-long
    ip link
    trap nspawn_settings_cleanup RETURN

    # Let's start with one huge config to test as much as we can at once
    cat >"/run/systemd/nspawn/$container.nspawn" <<EOF
[Exec]
Boot=no
Ephemeral=no
ProcessTwo=no
Parameters=bash /entrypoint.sh "foo bar" 'bar baz'
Environment=FOO=bar
Environment=BAZ="hello world"
User=root
WorkingDirectory=/tmp
Capability=CAP_BLOCK_SUSPEND CAP_BPF CAP_CHOWN
DropCapability=CAP_AUDIT_CONTROL CAP_AUDIT_WRITE
AmbientCapability=CAP_BPF CAP_CHOWN
NoNewPrivileges=no
MachineID=f28f129b51874b1280a89421ec4b4ad4
PrivateUsers=no
NotifyReady=no
SystemCallFilter=@basic-io @chown
SystemCallFilter=~ @clock
LimitNOFILE=1024:2048
LimitRTPRIO=8:16
OOMScoreAdjust=32
CPUAffinity=0,0-5,1-5
Hostname=nspawn-settings
ResolvConf=copy-host
Timezone=delete
LinkJournal=no
SuppressSync=no

[Files]
ReadOnly=no
Volatile=no
TemporaryFileSystem=/tmp
TemporaryFileSystem=/opt/tmp
Inaccessible=/opt/inaccessible
Inaccessible=/opt/also-inaccessible
PrivateUsersOwnership=auto
Overlay=+/var::/var
${COVERAGE_BUILD_DIR:+"Bind=$COVERAGE_BUILD_DIR"}

[Network]
Private=yes
VirtualEthernet=yes
VirtualEthernetExtra=my-fancy-veth1
VirtualEthernetExtra=fancy-veth2:my-fancy-veth2
Interface=sd-shared1 sd-shared2:sd-renamed2 sd-shared3:sd-altname3 ${wlan_names:-}
MACVLAN=sd-macvlan1 sd-macvlan2:my-macvlan2 sd-macvlanloong
IPVLAN=sd-ipvlan1 sd-ipvlan2:my-ipvlan2 sd-ipvlanlooong
Zone=sd-zone0
Port=80
Port=81:8181
Port=tcp:60
Port=udp:60:61
EOF
    cat >"$root/entrypoint.sh" <<'EOF'
#!/usr/bin/env bash
set -ex

env

[[ "$1" == "foo bar" ]]
[[ "$2" == "bar baz" ]]

[[ "$USER" == root ]]
[[ "$FOO" == bar ]]
[[ "$BAZ" == "hello world" ]]
[[ "$PWD" == /tmp ]]
[[ "$container_uuid" == f28f129b-5187-4b12-80a8-9421ec4b4ad4 ]]
[[ "$(ulimit -S -n)" -eq 1024 ]]
[[ "$(ulimit -H -n)" -eq 2048 ]]
[[ "$(ulimit -S -r)" -eq 8 ]]
[[ "$(ulimit -H -r)" -eq 16 ]]
[[ "$(</proc/self/oom_score_adj)" -eq 32 ]]
[[ "$(hostname)" == nspawn-settings ]]
[[ -e /etc/resolv.conf ]]
[[ ! -e /etc/localtime ]]

mountpoint /tmp
touch /tmp/foo
mountpoint /opt/tmp
touch /opt/tmp/foo
touch /opt/inaccessible/foo && exit 1
touch /opt/also-inaccessible/foo && exit 1
mountpoint /var

ip link
ip link | grep host-only && exit 1
ip link | grep host0@
ip link | grep my-fancy-veth1@
ip link | grep my-fancy-veth2@
ip link | grep sd-shared1
ip link | grep sd-renamed2
ip link | grep sd-shared3
ip link | grep sd-altname3
ip link | grep sd-altname-tooooooooooooo-long
ip link | grep mv-sd-macvlan1@
ip link | grep my-macvlan2@
ip link | grep iv-sd-ipvlan1@
ip link | grep my-ipvlan2@
EOF
    if [[ -n "${wlan_names:-}" ]]; then
        cat >>"$root/entrypoint.sh" <<'EOF'
ip link | grep wlan0
ip link | grep wl-renamed1
EOF
    fi

    timeout --foreground 30 systemd-nspawn --directory="$root"

    # And now for stuff that needs to run separately
    #
    # Note on the condition below: since our container tree is owned by root,
    # both "yes" and "identity" private users settings will behave the same
    # as PrivateUsers=0:65535, which makes BindUser= fail as the UID already
    # exists there, so skip setting it in such case
    for private_users in "131072:65536" yes identity pick; do
        cat >"/run/systemd/nspawn/$container.nspawn" <<EOF
[Exec]
Hostname=private-users
PrivateUsers=$private_users

[Files]
PrivateUsersOwnership=auto
BindUser=
$([[ "$private_users" =~ (yes|identity) ]] || echo "BindUser=testuser")
${COVERAGE_BUILD_DIR:+"Bind=$COVERAGE_BUILD_DIR"}
EOF
        cat "/run/systemd/nspawn/$container.nspawn"
        chown -R root:root "$root"
        systemd-nspawn --directory="$root" bash -xec '[[ "$(hostname)" == private-users ]]'
    done

    rm -fr "$root" "/run/systemd/nspawn/$container.nspawn"
}

testcase_nspawn_settings_credentials() {
    local root container

    mkdir -p /run/systemd/nspawn
    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.nspawn-settings-credentials.XXX)"
    container="$(basename "$root")"
    create_dummy_container "$root"
    rm -f "/etc/systemd/nspawn/$container.nspawn"
    echo "foo bar" >/tmp/cred.path
    rm -f /tmp/cred.missing

    # Settings files in /run/systemd/nspawn/ are trusted, hence may load credentials from the host
    cat >"/run/systemd/nspawn/$container.nspawn" <<EOF
[Exec]
SetCredential=cred.reset:nope
SetCredential=
LoadCredential=cred.load-reset:/tmp/cred.path
LoadCredential=
SetCredential=cred.set:hello world
SetCredential=cred.escaped:a\\nb
SetCredential=cred.replaced:old
SetCredential=cred.replaced:new
LoadCredential=cred.path:/tmp/cred.missing
LoadCredential=cred.path:/tmp/cred.path
LoadCredential=cred.load-wins:/tmp/cred.path
SetCredential=cred.load-wins:fallback
SetCredential=cred.fallback:fallback
LoadCredential=cred.fallback:/tmp/cred.missing
LoadCredential=cred.inherited:svc.cred
LoadCredential=cred.inherited-missing:svc.missing
LoadCredential=cred.inherited-fallback:svc.missing
SetCredential=cred.inherited-fallback:fallback
SetCredential=cred.no-separator
LoadCredential=cred.no-separator
SetCredential=cred/invalid:value
LoadCredential=cred/invalid:/tmp/cred.path
LoadCredential=cred.relative:tmp/cred.path
LoadCredential=cred.unnormalized:/tmp/../tmp/cred.path

[Files]
${COVERAGE_BUILD_DIR:+"Bind=$COVERAGE_BUILD_DIR"}
EOF
    cat >"$root/creds.sh" <<'EOF'
#!/usr/bin/env bash
set -ex

[[ "$CREDENTIALS_DIRECTORY" == /run/host/credentials ]]
[[ "$(</run/host/credentials/cred.set)" == "hello world" ]]
[[ "$(</run/host/credentials/cred.escaped)" == $'a\nb' ]]
[[ "$(</run/host/credentials/cred.replaced)" == new ]]
[[ "$(</run/host/credentials/cred.path)" == "foo bar" ]]
[[ "$(</run/host/credentials/cred.load-wins)" == "foo bar" ]]
[[ "$(</run/host/credentials/cred.fallback)" == fallback ]]
[[ ! -e /run/host/credentials/cred.reset ]]
[[ ! -e /run/host/credentials/cred.load-reset ]]
# Invalid assignments are ignored
[[ ! -e /run/host/credentials/cred.no-separator ]]
[[ ! -e /run/host/credentials/cred.relative ]]
[[ ! -e /run/host/credentials/cred.unnormalized ]]
[[ ! -e /run/host/credentials/cred ]]
if [[ -n "${EXPECTED_INHERITED:-}" ]]; then
    [[ "$(</run/host/credentials/cred.inherited)" == "$EXPECTED_INHERITED" ]]
else
    [[ ! -e /run/host/credentials/cred.inherited ]]
fi
EOF
    # A credential to be inherited from systemd-nspawn is skipped if it wasn't passed to it...
    systemd-nspawn --register=no --directory="$root" bash /creds.sh

    # ... and passed on if it was
    systemd-run --wait \
                -p SetCredential=svc.cred:from-service \
                systemd-nspawn --register=no \
                               --directory="$root" \
                               --setenv=EXPECTED_INHERITED=from-service \
                               bash /creds.sh

    # Credentials on the command line take precedence over all credential settings
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --set-credential=cred.cmdline:yes \
                   bash -xec 'test -e /run/host/credentials/cred.cmdline; test ! -e /run/host/credentials/cred.set'

    # ... unless --settings=override is used, in which case the settings replace the command line ones
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --settings=override \
                   --set-credential=cred.set:cmdline \
                   --set-credential=cred.cmdline:yes \
                   bash -xec '[[ "$(</run/host/credentials/cred.set)" == "hello world" ]]; test ! -e /run/host/credentials/cred.cmdline'

    # A settings file next to the image isn't trusted, so it may not load credentials from the host, and
    # SetCredential= is used instead. Bind= is ignored in untrusted files too, hence pass the coverage
    # directory on the command line.
    mv "/run/systemd/nspawn/$container.nspawn" "/var/lib/machines/$container.nspawn"
    systemd-nspawn --register=no \
                   --directory="$root" \
                   ${COVERAGE_BUILD_DIR:+--bind="$COVERAGE_BUILD_DIR"} \
                   bash -xec '[[ "$(</run/host/credentials/cred.load-wins)" == fallback ]]; test ! -e /run/host/credentials/cred.path'

    # A missing credential file is fatal if there is no fallback
    cat >"/run/systemd/nspawn/$container.nspawn" <<EOF
[Exec]
LoadCredential=cred.missing:/tmp/cred.missing

[Files]
${COVERAGE_BUILD_DIR:+"Bind=$COVERAGE_BUILD_DIR"}
EOF
    (! systemd-nspawn --register=no --directory="$root" true)

    rm -fr "$root" "/run/systemd/nspawn/$container.nspawn" "/var/lib/machines/$container.nspawn" /tmp/cred.path
}

bind_user_cleanup() {
    userdel --force --remove nspawn-bind-user-1
    userdel --force --remove nspawn-bind-user-2
}

testcase_bind_user() {
    local root dir

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.bind-user.XXX)"
    create_dummy_container "$root"
    useradd --create-home --user-group nspawn-bind-user-1
    useradd --create-home --user-group nspawn-bind-user-2
    trap bind_user_cleanup RETURN
    touch /home/nspawn-bind-user-1/foo
    touch /home/nspawn-bind-user-2/bar
    # Add a couple of POSIX ACLs to test the patch-uid stuff
    mkdir -p "$root/opt"
    setfacl -R -m 'd:u:nspawn-bind-user-1:rwX' -m 'u:nspawn-bind-user-1:rwX' "$root/opt"
    setfacl -R -m 'd:g:nspawn-bind-user-1:rwX' -m 'g:nspawn-bind-user-1:rwX' "$root/opt"

    systemd-nspawn --directory="$root" \
                   --private-users=pick \
                   --bind-user=nspawn-bind-user-1 \
                   bash -xec 'test -e /run/host/home/nspawn-bind-user-1/foo'

    systemd-nspawn --directory="$root" \
                   --private-users=pick \
                   --private-users-ownership=chown \
                   --bind-user=nspawn-bind-user-1 \
                   --bind-user=nspawn-bind-user-2 \
                   bash -xec 'test -e /run/host/home/nspawn-bind-user-1/foo; test -e /run/host/home/nspawn-bind-user-2/bar'
    chown -R root:root "$root"

    # User/group name collision
    for dir in etc usr/lib; do
        echo "nspawn-bind-user-2:x:1000:1000:nspawn-bind-user-2:/home/nspawn-bind-user-2:/bin/bash" >"$root/$dir/passwd"
        (! systemd-nspawn --directory="$root" \
                          --private-users=pick \
                          --bind-user=nspawn-bind-user-1 \
                          --bind-user=nspawn-bind-user-2 \
                          true)
        rm -f "$root/$dir/passwd"

        echo "nspawn-bind-user-2:x:1000:" >"$root/$dir/group"
        (! systemd-nspawn --directory="$root" \
                          --private-users=pick \
                          --bind-user=nspawn-bind-user-1 \
                          --bind-user=nspawn-bind-user-2 \
                          true)
        rm -f "$root/$dir/group"
    done

    rm -fr "$root"
}

testcase_bind_user_shell() {
    local root

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.bind-user.XXX)"
    create_dummy_container "$root"
    useradd --create-home --user-group --shell=/usr/bin/bash nspawn-bind-user-1
    useradd --create-home --user-group --shell=/usr/bin/sh   nspawn-bind-user-2
    trap bind_user_cleanup RETURN

    systemd-nspawn --directory="$root" \
                   --private-users=pick \
                   --bind-user=nspawn-bind-user-1 \
                   bash -xec 'grep -qv "\"shell\"" /run/host/userdb/nspawn-bind-user-1.user'

    systemd-nspawn --directory="$root" \
                   --private-users=pick \
                   --bind-user=nspawn-bind-user-1 \
                   --bind-user-shell=no \
                   bash -xec 'grep -qv "\"shell\"" /run/host/userdb/nspawn-bind-user-1.user'

    systemd-nspawn --directory="$root" \
                   --private-users=pick \
                   --bind-user=nspawn-bind-user-1 \
                   --bind-user-shell=yes \
                   bash -xec 'grep -q "\"shell\":\"/usr/bin/bash\"" /run/host/userdb/nspawn-bind-user-1.user'

    systemd-nspawn --directory="$root" \
                   --private-users=pick \
                   --bind-user=nspawn-bind-user-1 \
                   --bind-user-shell=/bin/bash \
                   bash -xec 'grep -q "\"shell\":\"/bin/bash\"" /run/host/userdb/nspawn-bind-user-1.user'

    (! systemd-nspawn --directory="$root" \
                      --private-users=pick \
                      --bind-user=nspawn-bind-user-1 \
                      --bind-user-shell=bad-argument \
                      bash -xec 'true')

    systemd-nspawn --directory="$root" \
                   --private-users=pick \
                   --bind-user=nspawn-bind-user-1 \
                   --bind-user=nspawn-bind-user-2 \
                   bash -xec 'grep -qv "\"shell\"" /run/host/userdb/nspawn-bind-user-1.user && grep -qv "\"shell\"" /run/host/userdb/nspawn-bind-user-2.user'

    systemd-nspawn --directory="$root" \
                   --private-users=pick \
                   --bind-user=nspawn-bind-user-1 \
                   --bind-user=nspawn-bind-user-2 \
                   --bind-user-shell=yes \
                   bash -xec 'grep -q "\"shell\":\"/usr/bin/bash\"" /run/host/userdb/nspawn-bind-user-1.user && grep -q "\"shell\":\"/usr/bin/sh\"" /run/host/userdb/nspawn-bind-user-2.user'

    systemd-nspawn --directory="$root" \
                   --private-users=pick \
                   --bind-user=nspawn-bind-user-1 \
                   --bind-user=nspawn-bind-user-2 \
                   --bind-user-shell=/bin/sh \
                   bash -xec 'grep -q "\"shell\":\"/bin/sh\"" /run/host/userdb/nspawn-bind-user-1.user && grep -q "\"shell\":\"/bin/sh\"" /run/host/userdb/nspawn-bind-user-2.user'

    mach=$(basename "$root")
    mkdir -p /run/systemd/nspawn
    conf=/run/systemd/nspawn/"$mach".nspawn

    cat <<'EOF' >"$conf"
# [Files]
# BindUserShell=no by default
EOF
    systemd-nspawn --directory="$root" \
                   --private-users=pick \
                   --bind-user=nspawn-bind-user-2 \
                   bash -xec 'grep -qv "\"shell\"" /run/host/userdb/nspawn-bind-user-2.user'

    cat <<'EOF' >"$conf"
[Files]
BindUserShell=no
EOF
    systemd-nspawn --directory="$root" \
                   --private-users=pick \
                   --bind-user=nspawn-bind-user-2 \
                   bash -xec 'grep -qv "\"shell\"" /run/host/userdb/nspawn-bind-user-2.user'

    cat <<'EOF' >"$conf"
[Files]
BindUserShell=yes
EOF
    systemd-nspawn --directory="$root" \
                   --private-users=pick \
                   --bind-user=nspawn-bind-user-2 \
                   bash -xec 'grep -q "\"shell\":\"/usr/bin/sh\"" /run/host/userdb/nspawn-bind-user-2.user'

    cat <<'EOF' >"$conf"
[Files]
BindUserShell=/bin/sh
EOF
    systemd-nspawn --directory="$root" \
                   --private-users=pick \
                   --bind-user=nspawn-bind-user-2 \
                   bash -xec 'grep -q "\"shell\":\"/bin/sh\"" /run/host/userdb/nspawn-bind-user-2.user'

    cat <<'EOF' >"$conf"
# [Files]
# BindUserShell=no default doesn't override
EOF
    systemd-nspawn --directory="$root" \
                   --private-users=pick \
                   --settings=override \
                   --bind-user=nspawn-bind-user-2 \
                   --bind-user-shell=yes \
                   bash -xec 'grep -q "\"shell\":\"/usr/bin/sh\"" /run/host/userdb/nspawn-bind-user-2.user'

    cat <<'EOF' >"$conf"
[Files]
BindUserShell=no
EOF
    systemd-nspawn --directory="$root" \
                   --private-users=pick \
                   --settings=override \
                   --bind-user=nspawn-bind-user-2 \
                   --bind-user-shell=yes \
                   bash -xec 'grep -qv "\"shell\"" /run/host/userdb/nspawn-bind-user-2.user'

    cat <<'EOF' >"$conf"
[Files]
BindUserShell=no
EOF
    systemd-nspawn --directory="$root" \
                   --private-users=pick \
                   --settings=override \
                   --bind-user=nspawn-bind-user-2 \
                   --bind-user-shell=/foo \
                   bash -xec 'grep -qv "\"shell\"" /run/host/userdb/nspawn-bind-user-2.user'

    cat <<'EOF' >"$conf"
[Files]
BindUserShell=/bin/sh
EOF
    systemd-nspawn --directory="$root" \
                   --private-users=pick \
                   --settings=override \
                   --bind-user=nspawn-bind-user-2 \
                   --bind-user-shell=yes \
                   bash -xec 'grep -q "\"shell\":\"/bin/sh\"" /run/host/userdb/nspawn-bind-user-2.user'

    rm -fr "$root"
}

testcase_bind_tmp_path() {
    # https://github.com/systemd/systemd/issues/4789
    local root

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.bind-tmp-path.XXX)"
    create_dummy_container "$root"
    : >/tmp/bind
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --bind=/tmp/bind \
                   bash -c 'test -e /tmp/bind'

    rm -fr "$root" /tmp/bind
}

testcase_norbind() {
    # https://github.com/systemd/systemd/issues/13170
    local root

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.norbind-path.XXX)"
    mkdir -p /tmp/binddir/subdir
    echo -n "outer" >/tmp/binddir/subdir/file
    mount -t tmpfs tmpfs /tmp/binddir/subdir
    echo -n "inner" >/tmp/binddir/subdir/file
    create_dummy_container "$root"

    systemd-nspawn --register=no \
                   --directory="$root" \
                   --bind=/tmp/binddir:/mnt:norbind \
                   bash -c 'CONTENT=$(cat /mnt/subdir/file); if [[ $CONTENT != "outer" ]]; then echo "*** unexpected content: $CONTENT"; exit 1; fi'

    umount /tmp/binddir/subdir
    rm -fr "$root" /tmp/binddir/
}

testcase_pivot_root() {
    local root out

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.pivot-root.XXX)"
    create_dummy_container "$root"
    create_dummy_container "$root/sub"
    touch "$root/outer-marker" "$root/sub/inner-marker"
    mkdir -p "$root/sub/oldroot" "$root/sub/old"

    systemd-nspawn --register=no \
                   --directory="$root" \
                   --pivot-root=/sub \
                   bash -xec 'test -e /inner-marker; test ! -e /outer-marker'
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --pivot-root=/sub:/oldroot \
                   bash -xec 'test -e /inner-marker; test -e /oldroot/outer-marker'

    # Symlinks in the paths must be resolved within the container tree, and never escape it
    ln -s / "$root/escape"
    ln -s / "$root/sub/oldlink"
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --pivot-root=/escape/sub \
                   bash -xec 'test -e /inner-marker; test ! -e /outer-marker'
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --pivot-root=/escape/sub:/oldlink/old \
                   bash -xec 'test -e /inner-marker; test -e /old/outer-marker'
    # Same for relative symlinks that try to climb out via ".."
    ln -s ../../.. "$root/up"
    ln -s .. "$root/sub/uplink"
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --pivot-root=/up/sub:/uplink/old \
                   bash -xec 'test -e /inner-marker; test -e /old/outer-marker'

    if out="$(SYSTEMD_LOG_TARGET=console systemd-nspawn --register=no --directory="$root" --pivot-root=/nonexistent true 2>&1)"; then
        echo "$out"
        exit 1
    fi
    assert_in "Failed to open directory .*/nonexistent" "$out"
    if out="$(SYSTEMD_LOG_TARGET=console systemd-nspawn --register=no --directory="$root" --pivot-root=/sub:/nonexistent true 2>&1)"; then
        echo "$out"
        exit 1
    fi
    assert_in "Failed to resolve '/nonexistent' below '/sub'" "$out"
    # Both must be directories
    if out="$(SYSTEMD_LOG_TARGET=console systemd-nspawn --register=no --directory="$root" --pivot-root=/outer-marker true 2>&1)"; then
        echo "$out"
        exit 1
    fi
    assert_in "Failed to open directory .*/outer-marker" "$out"
    if out="$(SYSTEMD_LOG_TARGET=console systemd-nspawn --register=no --directory="$root" --pivot-root=/sub:/inner-marker true 2>&1)"; then
        echo "$out"
        exit 1
    fi
    assert_in "Failed to resolve '/inner-marker' below '/sub'" "$out"
    # The old root must not be the new root itself
    if out="$(SYSTEMD_LOG_TARGET=console systemd-nspawn --register=no --directory="$root" --pivot-root=/sub:/ true 2>&1)"; then
        echo "$out"
        exit 1
    fi
    assert_in "resolves to the new root directory" "$out"
    if out="$(SYSTEMD_LOG_TARGET=console systemd-nspawn --register=no --directory="$root" --pivot-root=/sub:/oldlink true 2>&1)"; then
        echo "$out"
        exit 1
    fi
    assert_in "resolves to the new root directory" "$out"
    # None of the pivots above, successful or refused, may leave the temporary directory behind. Note
    # that the refusals all happen before it is created, so this does not cover cleanup after a failure
    # once the new root is mounted there, which cannot easily be triggered from here.
    (! ls -d /tmp/nspawn-pivot-* 2>/dev/null)

    # The /usr/ check in non-boot mode must look at the new root too
    if out="$(SYSTEMD_LOG_TARGET=console systemd-nspawn --register=no --directory="$root" --pivot-root=/sub/oldroot true 2>&1)"; then
        echo "$out"
        exit 1
    fi
    assert_in "Directory .*/sub/oldroot doesn't look like it has an OS tree" "$out"

    # The OS tree check in --boot mode must look at the new root within the container tree too
    mkdir -p "$root/noos/usr"
    ln -s "$root/sub" "$root/hostlink"
    if out="$(SYSTEMD_LOG_TARGET=console systemd-nspawn --register=no --directory="$root" --pivot-root=/noos --boot 2>&1)"; then
        echo "$out"
        exit 1
    fi
    assert_in "os-release file is missing" "$out"
    if out="$(SYSTEMD_LOG_TARGET=console systemd-nspawn --register=no --directory="$root" --pivot-root=/hostlink --boot 2>&1)"; then
        echo "$out"
        exit 1
    fi
    assert_in "Failed to open directory .*/hostlink" "$out"

    rm -fr "$root"
}

rootidmap_cleanup() {
    local dir="${1:?}"

    mountpoint -q "$dir/bind" && umount "$dir/bind"
    rm -fr "$dir"
}

testcase_rootidmap() {
    local root cmd permissions
    local owner=1000

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.rootidmap-path.XXX)"
    # Create ext4 image, as ext4 supports idmapped-mounts.
    mkdir -p /tmp/rootidmap/bind
    truncate -s $((4096*2048)) /tmp/rootidmap/ext4.img
    mkfs.ext4 /tmp/rootidmap/ext4.img
    mount /tmp/rootidmap/ext4.img /tmp/rootidmap/bind
    trap "rootidmap_cleanup /tmp/rootidmap/" RETURN

    touch /tmp/rootidmap/bind/file
    chown -R "$owner:$owner" /tmp/rootidmap/bind

    create_dummy_container "$root"
    cmd='PERMISSIONS=$(stat -c "%u:%g" /mnt/file); if [[ $PERMISSIONS != "0:0" ]]; then echo "*** wrong permissions: $PERMISSIONS"; return 1; fi; touch /mnt/other_file'
    if ! SYSTEMD_LOG_TARGET=console \
            systemd-nspawn --register=no \
                           --directory="$root" \
                           --bind=/tmp/rootidmap/bind:/mnt:rootidmap \
                           bash -c "$cmd" |& tee nspawn.out; then
        if grep -q "Failed to map ids for bind mount.*: Function not implemented" nspawn.out; then
            echo "idmapped mounts are not supported, skipping the test..."
            return 0
        fi

        return 1
    fi

    permissions=$(stat -c "%u:%g" /tmp/rootidmap/bind/other_file)
    if [[ $permissions != "$owner:$owner" ]]; then
        echo "*** wrong permissions: $permissions"
        [[ "$IS_USERNS_SUPPORTED" == "yes" ]] && return 1
    fi
}

owneridmap_cleanup() {
    local dir="${1:?}"

    mountpoint -q "$dir/bind" && umount "$dir/bind"
    rm -fr "$dir"
}

testcase_owneridmap() {
    local root cmd permissions
    local owner=1000

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.owneridmap-path.XXX)"
    # Create ext4 image, as ext4 supports idmapped-mounts.
    mkdir -p /tmp/owneridmap/bind
    truncate -s $((4096*2048)) /tmp/owneridmap/ext4.img
    mkfs.ext4 /tmp/owneridmap/ext4.img
    mount /tmp/owneridmap/ext4.img /tmp/owneridmap/bind
    trap "owneridmap_cleanup /tmp/owneridmap/" RETURN

    touch /tmp/owneridmap/bind/file
    chown -R "$owner:$owner" /tmp/owneridmap/bind

    # Allow users to read and execute / in order to execute binaries
    chmod o+rx "$root"

    create_dummy_container "$root"

    # --uid=
    # "Fake" getent passwd's bare minimum, so we don't have to pull it in
    # with all the DSO shenanigans
    cat >"$root/bin/getent" <<'EOF'
#!/usr/bin/env bash

if [[ $# -eq 0 ]]; then
    :
elif [[ $1 == passwd ]]; then
    echo "testuser:x:1010:1010:testuser:/:/bin/sh"
elif [[ $1 == initgroups ]]; then
    echo "testuser"
fi
EOF
    chmod +x "$root/bin/getent"

    # The useradd is important here so the user is added to /etc/passwd. If the user is not in /etc/passwd,
    # bash will end up loading libnss_systemd.so which breaks when libnss_systemd.so is built with sanitizers
    # as bash isn't invoked with the necessary environment variables for that.
    useradd --root="$root" --uid 1010 --user-group --create-home testuser

    cmd='PERMISSIONS=$(stat -c "%u:%g" /home/testuser/file); if [[ $PERMISSIONS != "1010:1010" ]]; then echo "*** wrong permissions: $PERMISSIONS"; return 1; fi; touch /home/testuser/other_file'
    if ! SYSTEMD_LOG_TARGET=console \
            systemd-nspawn --register=no \
                           --directory="$root" \
                           -U \
                           --uid=testuser \
                           --bind=/tmp/owneridmap/bind:/home/testuser:owneridmap \
                           ${COVERAGE_BUILD_DIR:+--bind="$COVERAGE_BUILD_DIR"} \
                           bash -c "$cmd" |& tee nspawn.out; then
        if grep -q "Failed to map ids for bind mount.*: Function not implemented" nspawn.out; then
            echo "idmapped mounts are not supported, skipping the test..."
            return 0
        fi

        return 1
    fi

    permissions=$(stat -c "%u:%g" /tmp/owneridmap/bind/other_file)
    if [[ $permissions != "$owner:$owner" ]]; then
        echo "*** wrong permissions: $permissions"
        [[ "$IS_USERNS_SUPPORTED" == "yes" ]] && return 1
    fi
}

testcase_notification_socket() {
    # https://github.com/systemd/systemd/issues/4944
    local root
    local cmd='echo a | ncat -U -u -w 1 /run/host/notify'

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.check_notification_socket.XXX)"
    create_dummy_container "$root"

    systemd-nspawn --register=no --directory="$root" bash -x -c "$cmd"
    systemd-nspawn --register=no --directory="$root" -U bash -x -c "$cmd"

    rm -fr "$root"
}

testcase_fdstore_wipe() {
    local root commands n_fds names unit=test-nspawn-fdstore-wipe.service

    if ! dummy_container_has /usr/bin/test-fdstore; then
        echo "test-fdstore is not available in the container template, skipping the test..."
        return 0
    fi

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.fdstore_wipe.XXX)"
    create_dummy_container "$root"

    cat >"$root/entrypoint.sh" <<'EOF'
#!/usr/bin/env bash
set -e
exec /usr/bin/test-fdstore store
EOF
    chmod +x "$root/entrypoint.sh"

    # FD-store wipes must work without access to either manager bus.
    systemd-run --unit="$unit" -p Type=notify -p NotifyAccess=all -p KillMode=mixed \
        -p StartLimitIntervalSec=0 \
        -p 'InaccessiblePaths=-/run/dbus -/run/systemd/private' \
        -p Delegate=yes -p DelegateSubgroup=supervisor \
        -p FileDescriptorStoreMax=4 -p FileDescriptorStorePreserve=yes \
        -p 'ExecReload=/bin/sh -c "exec systemd-notify --fd=3 --fdname=nspawn-only 3</dev/null"' \
        systemd-nspawn --register=no --keep-unit --directory="$root" \
        --notify-ready=yes --kill-signal=SIGTERM /entrypoint.sh
    timeout 30s bash -c \
        'until [[ "$(systemctl show "$1" -P NFileDescriptorStore)" -eq 2 ]]; do sleep 0.5; done' _ "$unit"

    systemctl reload "$unit"
    assert_eq "$(systemctl show "$unit" -P NFileDescriptorStore)" 3

    for commands in "check wipe=missing*" "check wipe=" "check wipe=1" "check wipe=test-fd-" \
                    "check wipe=test-fd-[[:alpha:]]" "check wipe=test-fd-[a]" "wipe=test-fd-?" "store wipe=test-fd-[a-z]" \
                    "store wipe=*" "wipe"; do
        case "$commands" in
            "check wipe=missing*"|"check wipe="|"check wipe=1"|"check wipe=test-fd-"|"check wipe=test-fd-[[:alpha:]]")
                n_fds=3
                names='["nspawn-only", "payload-test-fd-a", "payload-test-fd-b"]'
                ;;
            "check wipe=test-fd-[a]")
                n_fds=2
                names='["nspawn-only", "payload-test-fd-b"]'
                ;;
            *)
                n_fds=1
                names='["nspawn-only"]'
                ;;
        esac

        cat >"$root/entrypoint.sh" <<EOF
#!/usr/bin/env bash
set -ef
exec /usr/bin/test-fdstore $commands
EOF
        systemctl restart "$unit"
        timeout 30s bash -c \
            'until [[ "$(systemctl show "$1" -P NFileDescriptorStore)" -eq "$2" ]]; do sleep 0.5; done' _ "$unit" "$n_fds"
        systemd-analyze fdstore "$unit" --json=short | jq -e --argjson names "$names" '[.[].fdname] | sort == $names'
        systemctl is-active --quiet "$unit"
    done

    systemctl stop "$unit"
    systemctl clean "$unit" --what=fdstore
    rm -fr "$root"
}

testcase_socket_activation() {
    # Verify that the socket activation environment variables are properly propagated into the
    # container, i.e. that $LISTEN_FDNAMES survives, and that $LISTEN_PID refers to the process that
    # actually ends up running the payload (PID 2 when --as-pid2 is used).
    # https://github.com/systemd/systemd/issues/43764
    local root entrypoint socket1 socket2 nspawn

    if ! dummy_container_has /usr/bin/test-fdstore; then
        echo "test-fdstore is not available in the container template, skipping the test..."
        return 0
    fi

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.socket-activation.XXX)"
    create_dummy_container "$root"

    entrypoint="$root/entrypoint.sh"
    socket1="/run/TEST-13-NSPAWN-socket-activation-1.sock"
    socket2="/run/TEST-13-NSPAWN-socket-activation-2.sock"
    rm -f "$socket1" "$socket2"

    cat >"$entrypoint" <<'EOF'
#!/usr/bin/env bash
set -ex

env | grep '^LISTEN_'
test "$LISTEN_FDS" = "${EXPECTED_FDS:-1}"
test "${LISTEN_FDNAMES-unset}" = "$EXPECTED_FDNAMES"
if [[ -v EXPECTED_PID ]]; then
    test "$LISTEN_PID" = "$EXPECTED_PID"
    # $LISTEN_PIDFDID must not refer to a different process than $LISTEN_PID
    test "${LISTEN_PIDFDID-unset}" = "unset"
else
    test "$LISTEN_PID" = "$$"
fi
for ((fd = 3; fd < 3 + LISTEN_FDS; fd++)); do
    test -S "/proc/self/fd/$fd"
done
if [[ ! -v EXPECTED_PID ]]; then
    # sd_listen_fds() only accepts the fds if both $LISTEN_PID and $LISTEN_PIDFDID refer to the calling
    # process. exec keeps both our PID and our pidfd inode ID.
    exec /usr/bin/test-fdstore listen exit
fi
EOF
    chmod +x "$entrypoint"

    nspawn=(systemd-nspawn --register=no --directory="$root")

    # Without --as-pid2 the payload is PID 1 in the container...
    systemd-socket-activate --listen="$socket1" --fdname=hoge --now -- \
        "${nspawn[@]}" --setenv=EXPECTED_FDNAMES=hoge "${entrypoint##"$root"}"
    rm -f "$socket1"

    # ...and with --as-pid2 it's PID 2, as the stub PID 1 forks it off.
    systemd-socket-activate --listen="$socket1" --fdname=hoge --now -- \
        "${nspawn[@]}" --as-pid2 --setenv=EXPECTED_FDNAMES=hoge "${entrypoint##"$root"}"
    rm -f "$socket1"

    # Multiple file descriptors are passed on in order
    systemd-socket-activate --listen="$socket1" --listen="$socket2" --fdname=hoge --fdname=fuga --now -- \
        "${nspawn[@]}" --as-pid2 --setenv=EXPECTED_FDS=2 --setenv=EXPECTED_FDNAMES=hoge:fuga \
                       "${entrypoint##"$root"}"
    rm -f "$socket1" "$socket2"

    # Escape sequences in $LISTEN_FDNAMES are resolved the same way sd_listen_fds_with_names() does, and the
    # names are escaped again when passed on, so that the payload ends up with the same names
    systemd-socket-activate --listen="$socket1" --listen="$socket2" \
                            --fdname='ho\ge' --fdname='fu\\ga' --now -- \
        "${nspawn[@]}" --as-pid2 --setenv=EXPECTED_FDS=2 --setenv='EXPECTED_FDNAMES=hoge:fu\\ga' \
                       "${entrypoint##"$root"}"
    rm -f "$socket1" "$socket2"

    # The prefix nspawn adds to the names of fd store entries it forwards upstream is stripped again, but
    # only if nspawn actually forwards fd store entries, i.e. it has an upstream fd store
    systemd-socket-activate --listen="$socket1" --fdname=payload-hoge --now -- \
        "${nspawn[@]}" --as-pid2 --setenv=EXPECTED_FDNAMES=payload-hoge "${entrypoint##"$root"}"
    rm -f "$socket1"
    systemd-run --wait --pipe -p Type=notify -p NotifyAccess=all -p FileDescriptorStoreMax=1 -- \
        bash -c 'exec systemd-socket-activate -E NOTIFY_SOCKET -E FDSTORE "$@"' _ \
            --listen="$socket1" --fdname=payload-hoge --now -- \
            "${nspawn[@]}" --keep-unit --as-pid2 --setenv=EXPECTED_FDNAMES=hoge "${entrypoint##"$root"}"
    rm -f "$socket1"

    # $LISTEN_FDNAMES is not passed on if it is not set, ...
    systemd-socket-activate --listen="$socket1" --now -- \
        "${nspawn[@]}" --as-pid2 --setenv=EXPECTED_FDNAMES=unset "${entrypoint##"$root"}"
    rm -f "$socket1"

    # ...doesn't match the number of file descriptors, ...
    systemd-socket-activate --listen="$socket1" --fdname=hoge --fdname=fuga --now -- \
        "${nspawn[@]}" --as-pid2 --setenv=EXPECTED_FDNAMES=unset "${entrypoint##"$root"}"
    rm -f "$socket1"

    # ...cannot be parsed, ...
    # shellcheck disable=SC1003
    systemd-socket-activate --listen="$socket1" --fdname='hoge\' --now -- \
        "${nspawn[@]}" --as-pid2 --setenv=EXPECTED_FDNAMES=unset "${entrypoint##"$root"}"
    rm -f "$socket1"

    # ...or contains invalid names
    systemd-socket-activate --listen="$socket1" --fdname=$'ho\tge' --now -- \
        "${nspawn[@]}" --as-pid2 --setenv=EXPECTED_FDNAMES=unset "${entrypoint##"$root"}"
    rm -f "$socket1"

    # An explicit --setenv= takes precedence over the socket activation variables, and $LISTEN_PIDFDID is
    # not set if $LISTEN_PID is overridden
    systemd-socket-activate --listen="$socket1" --fdname=hoge --now -- \
        "${nspawn[@]}" --as-pid2 \
                       --setenv=LISTEN_FDNAMES=override --setenv=EXPECTED_FDNAMES=override \
                       --setenv=LISTEN_PID=4711 --setenv=EXPECTED_PID=4711 \
                       "${entrypoint##"$root"}"
    rm -f "$socket1"

    rm -fr "$root"
}

testcase_os_release() {
    local root entrypoint os_release_source

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.os-release.XXX)"
    create_dummy_container "$root"
    entrypoint="$root/entrypoint.sh"
    cat >"$entrypoint" <<'EOF'
#!/usr/bin/env bash
set -ex

. /tmp/os-release
[[ -n "${ID:-}" && "$ID" != "$container_host_id" ]] && exit 1
[[ -n "${VERSION_ID:-}" && "$VERSION_ID" != "$container_host_version_id" ]] && exit 1
[[ -n "${BUILD_ID:-}" && "$BUILD_ID" != "$container_host_build_id" ]] && exit 1
[[ -n "${VARIANT_ID:-}" && "$VARIANT_ID" != "$container_host_variant_id" ]] && exit 1

cd /tmp
(cd /run/host && md5sum os-release) | md5sum -c
EOF
    chmod +x "$entrypoint"

    os_release_source="/etc/os-release"
    if [[ ! -r "$os_release_source" ]]; then
        os_release_source="/usr/lib/os-release"
    elif [[ -L "$os_release_source" ]]; then
        # Ensure that /etc always wins if available
        cp --remove-destination -fv /usr/lib/os-release /etc/os-release
        echo MARKER=1 >>/etc/os-release
    fi

    systemd-nspawn --register=no \
                   --directory="$root" \
                   --bind="$os_release_source:/tmp/os-release" \
                   "${entrypoint##"$root"}"

    if grep -q MARKER /etc/os-release; then
        ln -svrf /usr/lib/os-release /etc/os-release
    fi

    rm -fr "$root"
}

testcase_machinectl_bind() {
    local service_path service_name root container_name ec
    local cmd="timeout 10 bash -c 'until [[ -f /tmp/marker ]] && [[ -f /tmp/marker-varlink ]]; do sleep .5; done'; sleep 3"

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.machinectl-bind.XXX)"
    create_dummy_container "$root"
    container_name="$(basename "$root")"

    service_path="$(mktemp /run/systemd/system/nspawn-machinectl-bind-XXX.service)"
    service_name="${service_path##*/}"
    cat >"$service_path" <<EOF
[Service]
Type=notify
ExecStart=systemd-nspawn --directory="$root" --notify-ready=no bash -xec "$cmd"
EOF

    systemctl daemon-reload
    systemctl start "$service_name"
    touch /tmp/marker
    machinectl bind --mkdir "$container_name" /tmp/marker
    touch /tmp/marker-varlink
    varlinkctl call /run/systemd/machine/io.systemd.Machine io.systemd.Machine.BindMount "{\"name\": \"$container_name\", \"source\": \"/tmp/marker-varlink\", \"mkdir\": true}"

    timeout 10 bash -c "while [[ '\$(systemctl show -P SubState $service_name)' == running ]]; do sleep .2; done"
    ec="$(systemctl show -P ExecMainStatus "$service_name")"
    systemctl stop "$service_name"

    rm -fr "$root" "$service_path"

    return "$ec"
}

testcase_selinux() {
    # Basic test coverage to avoid issues like https://github.com/systemd/systemd/issues/19976
    if ! command -v selinuxenabled >/dev/null || ! selinuxenabled; then
        echo >&2 "SELinux is not enabled, skipping SELinux-related tests"
        return 0
    fi

    local root

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.selinux.XXX)"
    create_dummy_container "$root"
    chcon -R -t container_t "$root"

    systemd-nspawn --register=no \
                   --boot \
                   --directory="$root" \
                   --selinux-apifs-context=system_u:object_r:container_file_t:s0:c0,c1 \
                   --selinux-context=system_u:system_r:container_t:s0:c0,c1

    rm -fr "$root"
}

testcase_ephemeral_config() {
    # https://github.com/systemd/systemd/issues/13297
    local root container_name

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.ephemeral-config.XXX)"
    create_dummy_container "$root"
    container_name="$(basename "$root")"

    mkdir -p /run/systemd/nspawn/
    rm -f "/etc/systemd/nspawn/$container_name.nspawn"
    cat >"/run/systemd/nspawn/$container_name.nspawn" <<EOF
[Files]
${COVERAGE_BUILD_DIR:+"Bind=$COVERAGE_BUILD_DIR"}
BindReadOnly=/tmp/ephemeral-config
EOF
    touch /tmp/ephemeral-config

    systemd-nspawn --register=no \
                   --directory="$root" \
                   --ephemeral \
                   bash -x -c "test -f /tmp/ephemeral-config"

    systemd-nspawn --register=no \
                   --directory="$root" \
                   --ephemeral \
                   --machine=foobar \
                   bash -x -c "! test -f /tmp/ephemeral-config"

    rm -fr "$root" "/run/systemd/nspawn/$container_name.nspawn"
}

matrix_run_one() {
    local use_cgns="${1:?}"
    local api_vfs_writable="${2:?}"
    local root

    if [[ "$use_cgns" == "yes" && "$IS_CGNS_SUPPORTED" == "no" ]];  then
        echo >&2 "CGroup namespaces are not supported, skipping..."
        return 0
    fi

    root="$(mktemp -d "/var/lib/machines/TEST-13-NSPAWN.cgns-$1-api-vfs-writable-$2.XXX")"
    create_dummy_container "$root"

    SYSTEMD_NSPAWN_USE_CGNS="$use_cgns" SYSTEMD_NSPAWN_API_VFS_WRITABLE="$api_vfs_writable" \
        systemd-nspawn --register=no \
                       --directory="$root" \
                       --boot

    SYSTEMD_NSPAWN_USE_CGNS="$use_cgns" SYSTEMD_NSPAWN_API_VFS_WRITABLE="$api_vfs_writable" \
        systemd-nspawn --register=no \
                       --directory="$root" \
                       --private-network \
                       --boot

    if SYSTEMD_NSPAWN_USE_CGNS="$use_cgns" SYSTEMD_NSPAWN_API_VFS_WRITABLE="$api_vfs_writable" \
        systemd-nspawn --register=no \
                       --directory="$root" \
                       --private-users=pick \
                       --boot; then
        [[ "$IS_USERNS_SUPPORTED" == "yes" && "$api_vfs_writable" == "network" ]] && return 1
    else
        [[ "$IS_USERNS_SUPPORTED" == "no" && "$api_vfs_writable" == "network" ]] && return 1
    fi

    if SYSTEMD_NSPAWN_USE_CGNS="$use_cgns" SYSTEMD_NSPAWN_API_VFS_WRITABLE="$api_vfs_writable" \
        systemd-nspawn --register=no \
                       --directory="$root" \
                       --private-network \
                       --private-users=pick \
                       --boot; then
        [[ "$IS_USERNS_SUPPORTED" == "yes" && "$api_vfs_writable" == "yes" ]] && return 1
    else
        [[ "$IS_USERNS_SUPPORTED" == "no" && "$api_vfs_writable" = "yes" ]] && return 1
    fi

    local netns_opt="--network-namespace-path=/proc/self/ns/net"
    local net_opt
    local net_opts=(
        "--network-bridge=lo"
        "--network-interface=lo"
        "--network-ipvlan=lo"
        "--network-macvlan=lo"
        "--network-veth"
        "--network-veth-extra=lo"
        "--network-zone=zone"
    )

    # --network-namespace-path and network-related options cannot be used together
    for net_opt in "${net_opts[@]}"; do
        echo "$netns_opt in combination with $net_opt should fail"
        if SYSTEMD_NSPAWN_USE_CGNS="$use_cgns" SYSTEMD_NSPAWN_API_VFS_WRITABLE="$api_vfs_writable" \
            systemd-nspawn --register=no \
                           --directory="$root" \
                           --boot \
                           "$netns_opt" \
                           "$net_opt"; then
            echo >&2 "unexpected pass"
            return 1
        fi
    done

    # allow combination of --network-namespace-path and --private-network
    SYSTEMD_NSPAWN_USE_CGNS="$use_cgns" SYSTEMD_NSPAWN_API_VFS_WRITABLE="$api_vfs_writable" \
        systemd-nspawn --register=no \
                       --directory="$root" \
                       --boot \
                       --private-network \
                       "$netns_opt"

    # test --network-namespace-path works with a network namespace created by "ip netns"
    ip netns add nspawn_test
    netns_opt="--network-namespace-path=/run/netns/nspawn_test"
    SYSTEMD_NSPAWN_USE_CGNS="$use_cgns" SYSTEMD_NSPAWN_API_VFS_WRITABLE="$api_vfs_writable" \
        systemd-nspawn --register=no \
                       --directory="$root" \
                       --network-namespace-path=/run/netns/nspawn_test \
                       ip a | grep -v -E '^1: lo.*UP'
    ip netns del nspawn_test

    # test --network-namespace-path works when combined with --private-users=pick
    ip netns add nspawn_test
    ip netns exec nspawn_test ip link add foo type dummy

    if [[ "$IS_USERNS_SUPPORTED" == "yes" && "$api_vfs_writable" == "no" ]]; then
        SYSTEMD_NSPAWN_USE_CGNS="$use_cgns" SYSTEMD_NSPAWN_API_VFS_WRITABLE="$api_vfs_writable" \
            systemd-nspawn --register=no \
                           --directory="$root" \
                           --private-users=pick \
                           --network-namespace-path=/run/netns/nspawn_test \
                           ip link show dev foo
    fi

    ip netns del nspawn_test

    rm -fr "$root"

    return 0
}

testcase_ping_group_range() {
    local range root

    if [[ "$IS_USERNS_SUPPORTED" == "no" ]]; then
        echo "Skipping user namespace test..."
        return 0
    fi

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.ping-group-range.XXX)"
    create_dummy_container "$root"
    trap 'rm -fr "$root"' RETURN ERR

    range="$(systemd-nspawn --pipe --register=no \
                            --directory="$root" \
                            --private-network \
                            --private-users=pick \
                            cat /proc/sys/net/ipv4/ping_group_range)"
    assert_eq "${range//[[:space:]]/ }" "0 65535"
}

testcase_api_vfs() {
    local api_vfs_writable

    for api_vfs_writable in yes no network; do
        matrix_run_one no  $api_vfs_writable
        matrix_run_one yes $api_vfs_writable
    done
}

testcase_check_os_release() {
    # https://github.com/systemd/systemd/issues/29185
    local base common_opts root

    base="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.check_os_release_base.XXX)"
    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.check_os_release.XXX)"
    create_dummy_container "$base"
    cp -d "$base"/{bin,sbin,lib} "$root/"
    if [ -d "$base"/lib64 ]; then
        cp -d "$base"/lib64 "$root/"
    fi
    common_opts=(
        --boot
        --register=no
        --directory="$root"
        --bind-ro="$base/usr:/usr"
    )

    # Might be needed to find libraries
    if [ -f "$base/etc/ld.so.cache" ]; then
        common_opts+=("--bind-ro=$base/etc/ld.so.cache:/etc/ld.so.cache")
    fi

    # Empty /etc/ & /usr/
    (! systemd-nspawn "${common_opts[@]}")
    (! SYSTEMD_NSPAWN_CHECK_OS_RELEASE=1 systemd-nspawn "${common_opts[@]}")
    (! SYSTEMD_NSPAWN_CHECK_OS_RELEASE=foo systemd-nspawn "${common_opts[@]}")
    SYSTEMD_NSPAWN_CHECK_OS_RELEASE=0 systemd-nspawn "${common_opts[@]}"

    # Empty /usr/ + a broken /etc/os-release -> /usr/os-release symlink
    ln -svrf "$root/etc/os-release" "$root/usr/os-release"
    (! systemd-nspawn "${common_opts[@]}")
    (! SYSTEMD_NSPAWN_CHECK_OS_RELEASE=1 systemd-nspawn "${common_opts[@]}")
    SYSTEMD_NSPAWN_CHECK_OS_RELEASE=0 systemd-nspawn "${common_opts[@]}"

    rm -fr "$root" "$base"
}

testcase_ip_masquerade() {
    local root

    if ! command -v networkctl >/dev/null; then
        echo "This test requires systemd-networkd, skipping..."
        return 0
    fi

    systemctl unmask systemd-networkd.service
    systemctl edit --runtime --stdin systemd-networkd.service --drop-in=debug.conf <<EOF
[Service]
Environment=SYSTEMD_LOG_LEVEL=debug
EOF
    systemctl start systemd-networkd.service

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.ip_masquerade.XXX)"
    create_dummy_container "$root"

    systemd-run --unit=nspawn-hoge.service \
                systemd-nspawn \
                --register=no \
                --directory="$root" \
                --ephemeral \
                --machine=hoge \
                --network-veth \
                bash -x -c "ip link set host0 up; sleep 30s"

    /usr/lib/systemd/systemd-networkd-wait-online -i ve-hoge --timeout 30s

    # Check IPMasquerade= for ve-* and friends enabled IP forwarding.
    [[ "$(cat /proc/sys/net/ipv4/conf/all/forwarding)" == "1" ]]
    [[ "$(cat /proc/sys/net/ipv4/conf/default/forwarding)" == "1" ]]
    [[ "$(cat /proc/sys/net/ipv6/conf/all/forwarding)" == "1" ]]
    [[ "$(cat /proc/sys/net/ipv6/conf/default/forwarding)" == "1" ]]

    systemctl stop nspawn-hoge.service || :
    systemctl stop systemd-networkd.service
    systemctl mask systemd-networkd.service

    rm -fr "$root"
}

create_dummy_ddi() {
    local outdir="${1:?}"
    local container_name="${2:?}"

    cat >"$outdir"/openssl.conf <<EOF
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

    openssl req -config "$outdir"/openssl.conf -subj="/CN=waldo" \
            -x509 -sha256 -nodes -days 365 -newkey rsa:4096 \
            -keyout "${outdir}/${container_name}.key" -out "${outdir}/${container_name}.crt"

    mkdir -p /run/verity.d
    cp "${outdir}/${container_name}.crt" "/run/verity.d/test-13-nspawn-${container_name}.crt"

    SYSTEMD_REPART_OVERRIDE_FSTYPE=squashfs \
        systemd-repart --make-ddi=portable \
                       --copy-source=/usr/share/TEST-13-NSPAWN-container-template \
                       --certificate="${outdir}/${container_name}.crt" \
                       --private-key="${outdir}/${container_name}.key" \
                       "${outdir}/${container_name}.raw"
}

testcase_unpriv() {
    if ! can_do_rootless_nspawn; then
        echo "Skipping rootless test..."
        return 0
    fi

    local tmpdir name
    tmpdir="$(mktemp -d /var/tmp/TEST-13-NSPAWN.unpriv.XXX)"
    # Note: we pick the machine name short enough to be a valid machine name,
    # but definitely longer than 16 chars, so that userns name mangling in the
    # nsresourced userns allocation logic is triggered and tested. */
    name="unprv-${tmpdir##*.}-somelongsuffix"
    trap 'rm -fr ${tmpdir@Q} || true; rm -f /run/verity.d/test-13-nspawn-${name@Q} || true' RETURN ERR
    create_dummy_ddi "$tmpdir" "$name"
    chown --recursive testuser: "$tmpdir"

    run0 --pipe -u testuser systemd-run \
        --user \
        --pipe \
        --property=Delegate=yes \
        -- \
        systemd-nspawn --pipe --private-network --register=no --keep-unit --image="$tmpdir/$name.raw" echo hello >"$tmpdir/stdout.txt"
    echo hello | cmp "$tmpdir/stdout.txt" -

    # Make sure per-user search path logic works
    run0 -u testuser --pipe mkdir -p /home/testuser/.local/state/machines
    run0 -u testuser --pipe ln -s "$tmpdir/$name.raw" /home/testuser/.local/state/machines/"x$name.raw"
    run0 --pipe -u testuser systemd-run \
        --user \
        --pipe \
        --property=Delegate=yes \
        -- \
        systemd-nspawn --pipe --private-network --register=no --keep-unit --machine="x$name" echo hello >"$tmpdir/stdout.txt"
    echo hello | cmp "$tmpdir/stdout.txt" -
}

testcase_fuse() {
    # On some kernels reading from /dev/fuse without an attached connection blocks indefinitely
    # rather than returning EPERM, so guard the probe with a short timeout and skip the test
    # whenever we don't get the expected error string.
    if [[ "$(timeout --foreground 5 cat <>/dev/fuse 2>&1)" != 'cat: -: Operation not permitted' ]]; then
        echo "FUSE is not supported, skipping the test..."
        return 0
    fi

    # Assume that the tests are running on a kernel that is new enough for FUSE
    # to have user-namespace support; and so we should expect that nspawn
    # enables FUSE.  This test does not validate that the version check
    # disables FUSE on old kernels.

    local root

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.fuse.XXX)"
    create_dummy_container "$root"

    # To avoid adding any complex dependencies to the test, we simply check
    # that /dev/fuse can be opened for reading and writing (O_RDWR), but that
    # actually reading from it fails with EPERM.  This can be done with a
    # simple Bash script: run `cat <>/dev/fuse` and if the EPERM error message
    # comes from "bash" then we know it couldn't be opened, while if it comes
    # from "cat" then we know that it was opened but not read.  If we are able
    # to read from the file, then this indicates that it's not a real FUSE
    # device (which requires us to mount a type="fuse" filesystem with the
    # option string "fd=${num}" for /dev/fuse FD before reading from it will
    # return anything other than EPERM); if this happens then most likely
    # nspawn didn't create the file at all and Bash "<>" simply created a new
    # normal file.
    #
    #    "cat: -: Operation not permitted"                   # pass the test; opened but not read
    #    "bash: line 1: /dev/fuse: Operation not permitted"  # fail the test; could not open
    #    ""                                                  # fail the test; reading worked
    [[ "$(timeout --foreground 30 systemd-nspawn --register=no --pipe --directory="$root" \
              bash -c 'cat <>/dev/fuse' 2>&1)" == 'cat: -: Operation not permitted' ]]

    rm -fr "$root"
}

testcase_unpriv_fuse() {
    # Same as above, but for unprivileged operation.

    if [[ "$(timeout --foreground 5 cat <>/dev/fuse 2>&1)" != 'cat: -: Operation not permitted' ]]; then
        echo "FUSE is not supported, skipping the test..."
        return 0
    fi
    if ! can_do_rootless_nspawn; then
        echo "Skipping rootless test..."
        return 0
    fi

    local tmpdir name
    tmpdir="$(mktemp -d /var/tmp/TEST-13-NSPAWN.unpriv-fuse.XXX)"
    # $name must be such that len("ns-$(id -u testuser)-nspawn-${name}-65535")
    # <= 31, or nsresourced will reject the request for a namespace.
    # Therefore; len($name) <= 10 bytes.
    name="ufuse-${tmpdir##*.}"
    trap 'rm -fr ${tmpdir@Q} || true; rm -f /run/verity.d/test-13-nspawn-${name@Q} || true' RETURN ERR
    create_dummy_ddi "$tmpdir" "$name"
    chown --recursive testuser: "$tmpdir"

    [[ "$(timeout --foreground 60 run0 -u testuser --pipe systemd-run \
              --user \
              --pipe \
              --property=Delegate=yes \
              --setenv=SYSTEMD_LOG_LEVEL \
              --setenv=SYSTEMD_LOG_TARGET \
              -- \
              systemd-nspawn --pipe --private-network --register=no --keep-unit --image="$tmpdir/$name.raw" \
                  bash -c 'cat <>/dev/fuse' 2>&1)" == *'cat: -: Operation not permitted' ]]
}

test_tun() {
    systemd-nspawn --register=no "$@" bash -xec '[[ -c /dev/net/tun ]]; [[ "$(stat /dev/net/tun --format=%u)" == 0 ]]; [[ "$(stat /dev/net/tun --format=%g)" == 0 ]]'

    # check if the owner of the host device is unchanged, see issue #34243.
    [[ "$(stat /dev/net/tun --format=%u)" == 0 ]]
    [[ "$(stat /dev/net/tun --format=%g)" == 0 ]]

    # Without DeviceAllow= for /dev/net/tun, see issue #35116.
    systemd-run \
        --wait -p Environment=SYSTEMD_LOG_LEVEL=debug -p DevicePolicy=closed -p DeviceAllow="char-pts rw" \
        systemd-nspawn --register=no "$@" bash -xec '[[ ! -e /dev/net/tun ]]'

    [[ "$(stat /dev/net/tun --format=%u)" == 0 ]]
    [[ "$(stat /dev/net/tun --format=%g)" == 0 ]]
}

testcase_dev_net_tun() {
    local root

    if [[ ! -c /dev/net/tun ]]; then
        echo "/dev/net/tun does not exist, skipping tests"
        return 0
    fi

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.tun.XXX)"
    create_dummy_container "$root"

    test_tun --ephemeral --directory="$root" --private-users=no
    test_tun --ephemeral --directory="$root" --private-users=yes
    test_tun --ephemeral --directory="$root" --private-users=pick
    test_tun --ephemeral --directory="$root" --private-users=no   --private-network
    test_tun --ephemeral --directory="$root" --private-users=yes  --private-network
    test_tun --ephemeral --directory="$root" --private-users=pick --private-network

    rm -fr "$root"
}

testcase_unpriv_dir() {
    if ! can_do_rootless_nspawn; then
        echo "Skipping rootless test..."
        return 0
    fi

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.unpriv.XXX)"
    create_dummy_container "$root"

    assert_eq "$(systemd-nspawn --pipe --register=no -D "$root" --private-users=no bash -c 'echo foobar')" "foobar"

    # Use an image owned by some freshly acquired container user
    assert_eq "$(systemd-nspawn --pipe --register=no -D "$root" --private-users=pick --private-users-ownership=chown bash -c 'echo foobar')" "foobar"
    assert_eq "$(systemd-nspawn --pipe --register=no -D "$root" --private-users=yes --private-users-ownership=chown bash -c 'echo foobar')" "foobar"

    # Now move back to root owned, and try to use fs idmapping
    systemd-dissect --shift "$root" 0
    assert_eq "$(systemd-nspawn --pipe --register=no -D "$root" --private-users=no --private-users-ownership=no bash -c 'echo foobar')" "foobar"
    assert_eq "$(systemd-nspawn --pipe --register=no -D "$root" --private-users=pick --private-users-ownership=map bash -c 'echo foobar')" "foobar"

    # Use an image owned by the foreign UID range first via direct mapping, and than via the managed uid logic
    systemd-dissect --shift "$root" foreign
    assert_eq "$(systemd-nspawn --pipe --register=no -D "$root" --private-users=pick --private-users-ownership=foreign bash -c 'echo foobar')" "foobar"
    assert_eq "$(systemd-nspawn --pipe --register=no -D "$root" --private-users=managed --private-network bash -c 'echo foobar')" "foobar"

    # Test unprivileged operation
    chown testuser:testuser "$root/.."

    ls -al "/var/lib/machines"
    ls -al "$root"

    assert_eq "$(run0 --pipe -u testuser systemd-nspawn --pipe --register=no -D "$root" --private-users=managed --private-network bash -c 'echo foobar')" "foobar"
    assert_eq "$(run0 --pipe -u testuser systemd-nspawn --pipe --register=no -D "$root" --private-network bash -c 'echo foobar')" "foobar"

    # The OS tree checks must also work if the foreign-owned root directory isn't accessible to the
    # unprivileged user, both for /usr/ (non-boot) and os-release (--boot)
    chmod 0700 "$root"
    assert_eq "$(run0 --pipe -u testuser systemd-nspawn --pipe --register=no -D "$root" --private-network bash -c 'echo foobar')" "foobar"
    run0 --pipe -u testuser systemd-nspawn --pipe --register=no -D "$root" --private-network --boot

    # If the directory is owned by the user itself, its group must be mapped to root, but only if the user is a
    # member of it. Otherwise the user's primary group must be used, regardless of whether its GID matches the UID.
    local owned primary member other
    owned="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.unpriv-owned.XXX)"
    create_dummy_container "$owned"
    chmod 0755 "$owned"
    primary="nspawn-$RANDOM"
    member="$primary-member"
    other="$primary-other"
    groupadd "$primary"
    groupadd "$member"
    groupadd "$other"

    chown -hR "testuser:$member" "$owned"
    run0 --pipe -u testuser -g "$primary" --property=SupplementaryGroups="$member" \
        systemd-nspawn --pipe --register=no -D "$owned" --private-network \
            bash -xec '[[ "$(stat -c %u:%g /)" == 0:0 ]]; touch /member'
    assert_eq "$(stat -c %U:%G "$owned/member")" "testuser:$member"

    # Inodes whose group is not mapped cannot be written to, not even by the owner
    chown -hR "testuser:$primary" "$owned"
    chown "testuser:$other" "$owned"
    run0 --pipe -u testuser -g "$primary" --property=SupplementaryGroups="$member" \
        systemd-nspawn --pipe --register=no -D "$owned" --private-network \
            bash -xec '[[ "$(stat -c %u:%g /)" == 0:65534 ]]; (! touch /other); touch /var/primary'
    assert_eq "$(stat -c %U:%G "$owned/var/primary")" "testuser:$primary"

    rm -rf "$owned"
    groupdel "$primary"
    groupdel "$member"
    groupdel "$other"

    rm -f "$root/etc/os-release" "$root/usr/lib/os-release"
    (! run0 --pipe -u testuser systemd-nspawn --pipe --register=no -D "$root" --private-network --boot)
    run0 --pipe -u testuser --setenv=SYSTEMD_NSPAWN_CHECK_OS_RELEASE=0 \
        systemd-nspawn --pipe --register=no -D "$root" --private-network --boot
    chown root:root "$root/.."

    rm -rf "$root"
}

testcase_unpriv_dir_gid_matches_uid() {
    local root primary

    if ! can_do_rootless_nspawn; then
        echo "Skipping rootless test..."
        return 0
    fi

    # The mapping of the directory's group must be derived from the client's groups, not from its UID: a group
    # the client isn't a member of must not become accessible just because its GID matches the client's UID.
    assert_eq "$(getent group testuser | cut -d: -f3)" "$(id -u testuser)"

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.unpriv-gid.XXX)"
    create_dummy_container "$root"
    chmod 0755 "$root"
    chown -hR testuser:testuser "$root"
    chown testuser:testuser "$root/.."
    primary="nspawn-$RANDOM"
    groupadd "$primary"

    # As member of the group: mapped
    run0 --pipe -u testuser -g "$primary" --property=SupplementaryGroups=testuser \
        systemd-nspawn --pipe --register=no -D "$root" --private-network \
            bash -xec '[[ "$(stat -c %u:%g /)" == 0:0 ]]; touch /member'
    assert_eq "$(stat -c %U:%G "$root/member")" "testuser:testuser"

    # Same directory, but not a member of the group: not mapped. When switching the primary group the user loses
    # access to the original one, let's make sure that's really the case.
    assert_eq "$(run0 --pipe -u testuser -g "$primary" id -Gn)" "$primary"
    run0 --pipe -u testuser -g "$primary" \
        systemd-nspawn --pipe --register=no -D "$root" --private-network \
            bash -xec '[[ "$(stat -c %u:%g /)" == 0:65534 ]]; (! touch /non-member)'
    [[ ! -e "$root/non-member" ]]

    chown root:root "$root/.."
    rm -rf "$root"
    groupdel "$primary"
}

testcase_unpriv_dir_idmapped_group() {
    local root mnt member other uid member_gid other_gid

    if ! can_do_rootless_nspawn; then
        echo "Skipping rootless test..."
        return 0
    fi

    # mountfsd needs open_tree_attr() to drop the ID mapping of a mount
    if systemd-analyze compare-versions "$(uname -r)" lt 6.15; then
        echo "Kernel cannot drop ID mappings of mounts, skipping test..."
        return 0
    fi

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.unpriv-idmap.XXX)"
    mnt="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.unpriv-idmap-mnt.XXX)"
    create_dummy_container "$root"
    chmod 0755 "$root"
    chown testuser:testuser "$root/.."
    member="nspawn-$RANDOM-member"
    other="$member-other"
    groupadd "$member"
    groupadd "$other"
    uid="$(id -u testuser)"
    member_gid="$(getent group "$member" | cut -d: -f3)"
    other_gid="$(getent group "$other" | cut -d: -f3)"

    # An ID-mapped mount that doesn't change the owner or group of the directory is fine
    chown -hR "testuser:$member" "$root"
    mount --bind -o X-mount.idmap="u:$uid:$uid:1 g:$member_gid:$member_gid:1" "$root" "$mnt"
    assert_eq "$(stat -c %U:%G "$mnt")" "testuser:$member"
    run0 --pipe -u testuser --property=SupplementaryGroups="$member" \
        systemd-nspawn --pipe --register=no -D "$mnt" --private-network \
            bash -xec '[[ "$(stat -c %u:%g /)" == 0:0 ]]'
    umount "$mnt"

    # But if dropping the ID mapping changes the group the mount must be refused, even if the user is a member of
    # the group that actually owns the directory, as the ID-mapped mount doesn't give access to that group.
    mount --bind -o X-mount.idmap="u:$uid:$uid:1 g:$member_gid:$other_gid:1" "$root" "$mnt"
    assert_eq "$(stat -c %U:%G "$mnt")" "testuser:$other"
    (! run0 --pipe -u testuser --property=SupplementaryGroups="$member" \
        systemd-nspawn --pipe --register=no -D "$mnt" --private-network true)
    umount "$mnt"

    # The same applies if the user is only a member of the group the directory appears to be owned by. Only
    # change the group of the top-level directory, so that the container would be able to start if the mount was
    # not refused.
    chown -hR testuser:testuser "$root"
    chown "testuser:$other" "$root"
    mount --bind -o X-mount.idmap="u:$uid:$uid:1 g:$other_gid:$member_gid:1" "$root" "$mnt"
    assert_eq "$(stat -c %U:%G "$mnt")" "testuser:$member"
    (! run0 --pipe -u testuser --property=SupplementaryGroups="$member" \
        systemd-nspawn --pipe --register=no -D "$mnt" --private-network true)
    umount "$mnt"

    chown root:root "$root/.."
    rmdir "$mnt"
    rm -rf "$root"
    groupdel "$member"
    groupdel "$other"
}

testcase_link_journal_host() {
    local root hoge i

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.link-journal.XXX)"
    create_dummy_container "$root"

    systemd-id128 new >"$root"/etc/machine-id

    hoge="/var/log/journal/$(cat "$root"/etc/machine-id)/"
    mkdir -p "$hoge"
    # The systemd-journal group is not mapped, so ensure the directory is owned by root:root
    chown root:root "$hoge"

    for i in no yes pick; do
        systemd-nspawn \
            --register=no --directory="$root" --private-users="$i" --link-journal=host \
            bash -xec 'p="/var/log/journal/$(cat /etc/machine-id)"; mountpoint "$p"; [[ "$(stat "$p" --format=%u)" == 0 ]]; touch "$p/hoge"'

        [[ "$(stat "${hoge}/hoge" --format=%u)" == 0 ]]
        rm "${hoge}/hoge"
    done

    rm -fr "$root" "$hoge"
}

testcase_volatile_link_journal_no_userns() {
    local root machine_id journal_dir acl_output

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.volatile-journal.XXX)"
    create_dummy_container "$root"

    machine_id="$(systemd-id128 new)"
    echo "$machine_id" >"$root/etc/machine-id"

    journal_dir="/var/log/journal/$machine_id"
    mkdir -p "$journal_dir"
    chown root:root "$journal_dir"

    systemd-nspawn --register=no \
                   --directory="$root" \
                   --boot \
                   --volatile=yes \
                   --link-journal=host \
                   systemd.unit=systemd-tmpfiles-setup.service

    local gid
    gid="$(stat -c '%g' "$journal_dir")"

    # Ensure GID is not 4294967295 (GID_INVALID)
    [[ "$gid" != "4294967295" ]]

    # Ensure the directory is owned by a valid user (root or systemd-journal
    # group). The GID should be either 0 (root) or the systemd-journal GID, not
    # some bombastically large number
    [[ "$gid" -lt 65535 ]]

    # Ensure the invalid GID doesn't appear in ACLs
    acl_output="$(getfacl "$journal_dir" || true)"
    grep -q "4294967295" <<< "$acl_output" && exit 1

    rm -fr "$root" "$journal_dir"
}

testcase_boot_param_split() {
    local root outdir

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.boot-param-split.XXX)"
    outdir="$(mktemp -d)"
    create_dummy_container "$root"

    # Replace the init binary with a stub that records the argv and environment nspawn passes to it,
    # so we can verify that kernel-cmdline-style KEY=VALUE arguments are split between PID 1's
    # environment and argv the same way the kernel splits them.
    mkdir -p "$root/usr/lib/systemd"
    cat >"$root/usr/lib/systemd/systemd" <<'EOF'
#!/bin/bash
set -e
printf '%s\n' "$@" >/output/argv
env >/output/env
EOF
    chmod +x "$root/usr/lib/systemd/systemd"

    # Cover the assignments that should land in env (FOO=bar, baz-qux=hello → baz_qux), the
    # dotted assignments that should stay as argv (systemd.unit=…, some.thing=…), and the malformed
    # entries that look env-like but must also stay as argv: empty key (=value), key starting with
    # a digit (123=foo), key with characters that aren't valid in an env var name (foo!=bar).
    systemd-nspawn --register=no \
                   --directory="$root" \
                   --bind="$outdir:/output" \
                   --boot \
                   FOO=bar baz-qux=hello systemd.unit=foo.target some.thing=yes plain-arg \
                   =empty-key 123=leading-digit 'foo!=bad-char'

    diff <(printf 'systemd.unit=foo.target\nsome.thing=yes\nplain-arg\n=empty-key\n123=leading-digit\nfoo!=bad-char\n') "$outdir/argv"
    grep '^FOO=bar$' >/dev/null "$outdir/env"
    grep '^baz_qux=hello$' >/dev/null "$outdir/env"
    (! grep -E '^(systemd\.unit|some\.thing)=' >/dev/null "$outdir/env")
    (! grep -E '^(FOO|baz_qux)=' >/dev/null "$outdir/argv")
    (! grep -E '^(123|foo!?)=' >/dev/null "$outdir/env")
    (! grep -E '^=' >/dev/null "$outdir/env")

    rm -fr "$root" "$outdir"
}

testcase_cap_net_bind_service() {
    local root

    root="$(mktemp -d /var/lib/machines/TEST-13-NSPAWN.cap-net-bind-service.XXX)"
    create_dummy_container "$root"

    # Check that CAP_NET_BIND_SERVICE is available without --private-users
    systemd-nspawn --register=no --directory="$root" capsh --has-p=cap_net_bind_service

    # Check that CAP_NET_BIND_SERVICE is not available with --private-users=identity
    (! systemd-nspawn --register=no --directory="$root" --private-users=identity capsh --has-p=cap_net_bind_service)

    # Check that CAP_NET_BIND_SERVICE is not available with --private-users=pick
    (! systemd-nspawn --register=no --directory="$root" --private-users=pick capsh --has-p=cap_net_bind_service)

    rm -fr "$root"
}

run_testcases
