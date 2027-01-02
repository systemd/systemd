#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later

# Utility functions for shell tests

# shellcheck disable=SC2034
[[ -e /var/tmp/.systemd_reboot_count ]] && REBOOT_COUNT="$(</var/tmp/.systemd_reboot_count)" || REBOOT_COUNT=0

assert_ok() (
    set +ex

    local rc

    "$@"
    rc=$?
    if [[ "$rc" -ne 0 ]]; then
        echo "FAIL: command '$*' failed with exit code $rc" >&2
        exit 1
    fi
)

assert_fail() (
    set +ex

    local rc

    if "$@"; then
        echo "FAIL: command '$*' unexpectedly succeeded" >&2
        exit 1
    fi
)

assert_eq() (
    set +ex

    if [[ "${1?}" != "${2?}" ]]; then
        echo "FAIL: expected: '$2' actual: '$1'" >&2
        exit 1
    fi
)

assert_neq() (
    set +ex

    if [[ "${1?}" = "${2?}" ]]; then
        echo "FAIL: not expected: '$2' actual: '$1'" >&2
        exit 1
    fi
)

assert_empty() (
    set +ex

    if [[ -n "${1?}" ]]; then
        echo "FAIL: expected an empty string, actual: '$1'" >&2
        exit 1
    fi
)

assert_not_empty() (
    set +ex

    if [[ -z "${1?}" ]]; then
        echo "FAIL: expected a non-empty string" >&2
        exit 1
    fi
)

assert_lt() (
    set +ex

    if [[ "${1:?}" -ge "${2:?}" ]]; then
        echo "FAIL: '$1' >= '$2'" >&2
        exit 1
    fi
)

assert_le() (
    set +ex

    if [[ "${1:?}" -gt "${2:?}" ]]; then
        echo "FAIL: '$1' > '$2'" >&2
        exit 1
    fi
)

assert_gt() (
    set +ex

    if [[ "${1:?}" -le "${2:?}" ]]; then
        echo "FAIL: '$1' <= '$2'" >&2
        exit 1
    fi
)

assert_ge() (
    set +ex

    if [[ "${1:?}" -lt "${2:?}" ]]; then
        echo "FAIL: '$1' < '$2'" >&2
        exit 1
    fi
)

assert_in() (
    set +ex

    if ! [[ "${2?}" =~ ${1?} ]]; then
        echo "FAIL: '$1' not found in:" >&2
        echo "$2" >&2
        exit 1
    fi
)

assert_not_in() (
    set +ex

    if [[ "${2?}" =~ ${1?} ]]; then
        echo "FAIL: '$1' found in:" >&2
        echo "$2" >&2
        exit 1
    fi
)

assert_rc() (
    set +ex

    local rc exp="${1?}"

    shift
    "$@"
    rc=$?
    assert_eq "$rc" "$exp"
)

assert_not_reached() {
    echo >&2 "Code should not be reached at ${BASH_SOURCE[1]}:${BASH_LINENO[1]}, function ${FUNCNAME[1]}()"
    exit 1
}

run_and_grep() (
    set +ex

    local expression
    local log ec
    local exp_ec=0

    # Invert the grep condition - i.e. check if the expression is _not_ in command's output
    if [[ "${1:?}" == "-n" ]]; then
        exp_ec=1
        shift
    fi

    expression="${1:?}"
    shift

    if [[ $# -eq 0 ]]; then
        echo >&2 "FAIL: Not enough arguments for ${FUNCNAME[0]}()"
        return 1
    fi

    log="$(mktemp)"
    if ! "$@" |& tee "${log:?}"; then
        echo >&2 "FAIL: Command '$*' failed"
        return 1
    fi

    grep -qE "$expression" "$log" && ec=0 || ec=$?
    if [[ "$exp_ec" -eq 0 && "$ec" -ne 0 ]]; then
        echo >&2 "FAIL: Expression '$expression' not found in the output of '$*'"
        return 1
    elif [[ "$exp_ec" -ne 0 && "$ec" -eq 0 ]]; then
        echo >&2 "FAIL: Expression '$expression' found in the output of '$*'"
        return 1
    fi

    rm -f "$log"
)

runas() {
    local userid="${1:?}"
    shift
    XDG_RUNTIME_DIR=/run/user/"$(id -u "$userid")" setpriv --reuid="$userid" --init-groups "$@"
}

coverage_create_nspawn_dropin() {
    # If we're collecting coverage, bind mount the $BUILD_DIR into the nspawn
    # container so gcov can update the counters. This is mostly for standalone
    # containers, as machinectl stuff is handled by overriding the systemd-nspawn@.service
    local root="${1:?}"
    local container

    if [[ -z "${COVERAGE_BUILD_DIR:-}" ]]; then
        return 0
    fi

    container="$(basename "$root")"
    mkdir -p "/run/systemd/nspawn"
    echo -ne "[Files]\nBind=$COVERAGE_BUILD_DIR\n" >"/run/systemd/nspawn/${container:?}.nspawn"
}

dummy_container_has() {
    local binary="${1:?}"

    if [[ ! -f "/usr/share/TEST-13-NSPAWN-container-template/$binary" ]]; then
        echo "No $binary in the container template" >>/skipped
        return 1
    fi

    return 0
}

create_dummy_container() {
    local root="${1:?}"

    if [[ ! -d /usr/share/TEST-13-NSPAWN-container-template ]]; then
        echo >&2 "Missing container template, probably not running in TEST-13-NSPAWN?"
        exit 1
    fi

    mkdir -p "$root"
    chmod 555 "$root"
    cp -a /usr/share/TEST-13-NSPAWN-container-template/* "$root"
    coverage_create_nspawn_dropin "$root"
}

can_do_rootless_nspawn() {
    # Our create_dummy_ddi() uses squashfs and openssl.
    command -v mksquashfs &&
    command -v openssl &&

    # Need to have bpf-lsm
    grep -q bpf /sys/kernel/security/lsm &&
    # ...and libbpf installed
    find /usr/lib* -name "libbpf.so.*" 2>/dev/null | grep . >/dev/null &&

    # Ensure mountfsd/nsresourced are listening
    systemctl start systemd-mountfsd.socket systemd-nsresourced.socket &&

    # mountfsd must be enabled...
    [[ -S /run/systemd/io.systemd.MountFileSystem ]] &&
    # ...and have pidfd support for unprivileged operation.
    systemd-analyze compare-versions "$(uname -r)" ge 6.5 &&
    systemd-analyze compare-versions "$(pkcheck --version | awk '{print $3}')" ge 124 &&

    # nsresourced must be enabled...
    [[ -S /run/systemd/userdb/io.systemd.NamespaceResource ]] &&
    # ...and must support the UserNamespaceInterface.
    ! (SYSTEMD_LOG_TARGET=console varlinkctl call \
           /run/systemd/userdb/io.systemd.NamespaceResource \
           io.systemd.NamespaceResource.AllocateUserRange \
           '{"name":"test-supported","size":65536,"userNamespaceFileDescriptor":0}' \
           2>&1 || true) |
        grep "io.systemd.NamespaceResource.UserNamespaceInterfaceNotSupported" >/dev/null
}

# Create a Python script that records si_code and the enqueued value of the first SIGTERM (or other signal, if
# specified as second argument) it receives in the file specified as first argument, and creates "<file>.ready"
# once it is ready to receive it.
create_receive_sigterm_script() {
    local script="${1:?}"

    cat >"$script" <<'EOF'
import ctypes
import os
import signal
import struct
import sys

libc = ctypes.CDLL(None, use_errno=True)
sig = signal.Signals[sys.argv[2]] if len(sys.argv) > 2 else signal.SIGTERM

# systemd-shutdown follows up with SIGHUP if we have a controlling TTY
signal.signal(signal.SIGHUP, signal.SIG_IGN)
signal.pthread_sigmask(signal.SIG_BLOCK, [sig])
mask = ctypes.create_string_buffer(128)
libc.sigemptyset(mask)
libc.sigaddset(mask, sig)
fd = libc.signalfd(-1, mask, 0)
if fd < 0:
    sys.exit(f"signalfd() failed: {os.strerror(ctypes.get_errno())}")

open(sys.argv[1] + ".ready", "w").close()

# struct signalfd_siginfo: ssi_signo, ssi_errno, ssi_code, ssi_pid, ssi_uid, ssi_fd, ssi_tid, ssi_band,
# ssi_overrun, ssi_trapno, ssi_status, ssi_int, …
info = struct.unpack_from("=IiiIIiIIIIii", os.read(fd, 128))
with open(sys.argv[1], "w") as f:
    f.write(f"{info[2]} {info[11]:#x}\n")
EOF
}

# Bump the reboot counter and call systemctl with the given arguments
systemctl_final() {
    local counter

    if [[ $# -eq 0 ]]; then
        echo >&2 "Missing arguments"
        exit 1
    fi

    [[ -e /var/tmp/.systemd_reboot_count ]] && counter="$(</var/tmp/.systemd_reboot_count)" || counter=0
    echo "$((counter + 1))" >/var/tmp/.systemd_reboot_count

    systemctl "$@"
}

cgroupfs_supports_user_xattrs() {
    local xattr

    xattr="user.supported_$RANDOM"
    # shellcheck disable=SC2064
    trap "setfattr --remove=$xattr /sys/fs/cgroup || :" RETURN

    setfattr --name="$xattr" --value=254 /sys/fs/cgroup
    [[ "$(getfattr --name="$xattr" --absolute-names --only-values /sys/fs/cgroup)" -eq 254 ]]
}

socket_inode_supports_user_xattrs() {
    local socket xattr

    # The XAttr*= socket settings and "varlinkctl list-sockets" rely on extended
    # attributes on socket inodes. This needs a sufficiently new kernel, but the
    # kernel version alone is not a reliable indicator: some kernels that report
    # >= 7.0 still reject user.* xattrs on socket inodes (with EPERM/EOPNOTSUPP).
    # Hence probe for actual support, mirroring socket_xattr_supported() in the
    # C code, by binding a throwaway socket and trying to tag it.
    socket="$(mktemp -u /run/socket-xattr-probe.XXXXXX.sock)"
    xattr="user.probe_$RANDOM"
    # shellcheck disable=SC2064
    trap "rm -f '$socket'" RETURN

    python3 -c 'import socket, sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$socket" || return 1
    setfattr --name="$xattr" --value=1 "$socket" 2>/dev/null
}

tpm_has_pcr() {
    local algorithm="${1:?}"
    local pcr="${2:?}"

    [[ -f "/sys/class/tpm/tpm0/pcr-$algorithm/$pcr" ]]
}

openssl_supports_kdf() {
    local kdf="${1:?}"

    # The arguments will need to be adjusted to make this work for other KDFs than SSKDF,
    # but let's do that when/if the need arises
    openssl kdf -keylen 16 -kdfopt digest:SHA2-256 -kdfopt key:foo -out /dev/null "$kdf"
}

# Read one field of os-release, e.g. os_release_field ID_LIKE, falling back to
# /usr/lib/os-release.
os_release_field() {
    local field="${1:?}" os_release=/etc/os-release

    [[ -e $os_release ]] || os_release=/usr/lib/os-release
    # shellcheck disable=SC1090
    (. "$os_release" 2>/dev/null; echo "${!field:-}")
}

# Check whether the ID field in os-release matches one of the given IDs, e.g.
# os_release_id_is ubuntu debian. Returns 1 if it matches none of them, and 2 when no ID is
# given.
os_release_id_is() {
    local expected id

    if [[ $# -eq 0 ]]; then
        echo "At least one distribution ID is required" >&2
        return 2
    fi

    id="$(os_release_field ID)"

    for expected in "$@"; do
        if [[ "$id" == "$expected" ]]; then
            return 0
        fi
    done

    return 1
}

# Check whether the ID_LIKE field in os-release contains one of the given IDs, e.g.
# os_release_id_like alpine. Returns 1 if it contains none of them, and 2 when no ID is
# given.
os_release_id_like() {
    local expected item like

    if [[ $# -eq 0 ]]; then
        echo "At least one distribution ID is required" >&2
        return 2
    fi

    like="$(os_release_field ID_LIKE)"

    for item in $like; do
        for expected in "$@"; do
            if [[ "$item" == "$expected" ]]; then
                return 0
            fi
        done
    done

    return 1
}

# Compare the VERSION_ID field in os-release with the given version, e.g. os_release_version_compare
# ge 10. The operator is one of lt, le, eq, ne, ge and gt, as accepted by systemd-analyze
# compare-versions. Returns 1 if VERSION_ID is unset or empty, or the comparison does not hold,
# and 2 on usage errors.
os_release_version_compare() {
    local operator version version_id

    if [[ $# -ne 2 ]]; then
        echo "Exactly one comparison operator and one version are required" >&2
        return 2
    fi

    operator="$1"
    version="$2"

    version_id="$(os_release_field VERSION_ID)"
    [[ -n "$version_id" ]] || return 1

    systemd-analyze compare-versions "$version_id" "$operator" "$version"
}

kernel_supports_lsm() {
    local lsm="${1:?}"
    local items item

    if [[ ! -e /sys/kernel/security/lsm ]]; then
        echo "/sys/kernel/security/lsm doesn't exist, assuming $lsm is not supported"
        return 1
    fi

    mapfile -t -d, items </sys/kernel/security/lsm
    for item in "${items[@]}"; do
        if [[ "$item" == "$lsm" ]]; then
            return 0
        fi
    done

    return 1
}

machine_supports_verity_keyring() {
    # Requires kernel built with certain kconfigs, as listed in README:
    # https://oracle.github.io/kconfigs/?config=UTS_RELEASE&config=DM_VERITY_VERIFY_ROOTHASH_SIG&config=DM_VERITY_VERIFY_ROOTHASH_SIG_SECONDARY_KEYRING&config=DM_VERITY_VERIFY_ROOTHASH_SIG_PLATFORM_KEYRING&config=IMA_ARCH_POLICY&config=INTEGRITY_MACHINE_KEYRING
    # Only the keyrings dm-verity consults count, .fs-verity holds the same certificate without implying
    # verity signature support
    if { keyctl list %:.dm-verity; keyctl list %:.platform; keyctl list %:.machine; keyctl list %:.secondary_trusted_keys; :; } 2>/dev/null |
            grep -F "$(openssl x509 -noout -subject -in /usr/share/mkosi.crt | sed 's/^.*CN=//')" >/dev/null && \
            ( ! os_release_id_is centos || os_release_version_compare ge 10 ) && \
            ( ! os_release_id_is debian || ! os_release_version_compare lt 13 ) && \
            ( ! os_release_id_is ubuntu || os_release_version_compare ge 24.04 ) && \
            systemd-analyze compare-versions "$(cryptsetup --version | sed 's/^cryptsetup \([0-9]*\.[0-9]*\.[0-9]*\) .*/\1/')" ge 2.3.0; then
        return 0
    fi

    return 1
}

install_extension_images() {
        local os_release
        os_release="$(test -e /etc/os-release && echo /etc/os-release || echo /usr/lib/os-release)"

        # Rolling distros like Arch do not set VERSION_ID
        local version_id=""
        if grep -q "^VERSION_ID=" "$os_release"; then
            version_id="$(grep "^VERSION_ID=" "$os_release")"
        fi

        local initdir="/var/tmp/app0"
        mkdir -p "$initdir/usr/lib/extension-release.d" "$initdir/opt"
        grep "^ID=" "$os_release" >"$initdir/usr/lib/extension-release.d/extension-release.app0"
        echo "$version_id" >>"$initdir/usr/lib/extension-release.d/extension-release.app0"
        (
            echo "$version_id"
            echo "SYSEXT_IMAGE_ID=app"
        ) >>"$initdir/usr/lib/extension-release.d/extension-release.app0"
        for scope in system user; do
            mkdir -p "$initdir/usr/lib/systemd/$scope"
            cat >"$initdir/usr/lib/systemd/$scope/app0.service" <<EOF
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/opt/script0.sh
TemporaryFileSystem=/var/lib /home
StateDirectory=app0
RuntimeDirectory=app0
EOF
        done
        cat >"$initdir/opt/script0.sh" <<EOF
#!/usr/bin/env bash
set -e
test -e /usr/lib/os-release
echo bar >\${STATE_DIRECTORY}/foo
cat /usr/lib/extension-release.d/extension-release.app0
EOF
        chmod +x "$initdir/opt/script0.sh"
        echo MARKER=1 >"$initdir/usr/lib/systemd/system/some_file"
        mksquashfs "$initdir" /tmp/app0.raw -noappend
        # TEST-50 references the shared verity devices as <hex root hash>-verity, which only fits
        # in a device-mapper name for small hashes, so pin one explicitly: some distributions
        # default to SHA-512, whose encoding is too long.
        veritysetup format /tmp/app0.raw /tmp/app0.verity --hash=sha256 --root-hash-file /tmp/app0.roothash
        openssl smime -sign -nocerts -noattr -binary \
                -in /tmp/app0.roothash \
                -inkey /usr/share/mkosi.key \
                -signer /usr/share/mkosi.crt \
                -outform der \
                -out /tmp/app0.roothash.p7s
        chmod go+r /tmp/app0*

        initdir="/var/tmp/conf0"
        mkdir -p "$initdir/etc/extension-release.d" "$initdir/etc/systemd/system" "$initdir/opt"
        grep "^ID=" "$os_release" >"$initdir/etc/extension-release.d/extension-release.conf0"
        echo "$version_id" >>"$initdir/etc/extension-release.d/extension-release.conf0"
        (
            echo "$version_id"
            echo "CONFEXT_IMAGE_ID=app"
        ) >>"$initdir/etc/extension-release.d/extension-release.conf0"
        echo MARKER_1 >"$initdir/etc/systemd/system/some_file"
        mksquashfs "$initdir" /tmp/conf0.raw -noappend
        veritysetup format /tmp/conf0.raw /tmp/conf0.verity --hash=sha256 --root-hash-file /tmp/conf0.roothash
        openssl smime -sign -nocerts -noattr -binary \
                -in /tmp/conf0.roothash \
                -inkey /usr/share/mkosi.key \
                -signer /usr/share/mkosi.crt \
                -outform der \
                -out /tmp/conf0.roothash.p7s
        chmod go+r /tmp/conf0*

        initdir="/var/tmp/app1"
        mkdir -p "$initdir/usr/lib/extension-release.d" "$initdir/opt"
        grep "^ID=" "$os_release" >"$initdir/usr/lib/extension-release.d/extension-release.app2"
        (
            echo "$version_id"
            echo "SYSEXT_SCOPE=portable"
            echo "SYSEXT_IMAGE_ID=app"
            echo "SYSEXT_IMAGE_VERSION=1"
            echo "PORTABLE_PREFIXES=app1"
        ) >>"$initdir/usr/lib/extension-release.d/extension-release.app2"
        setfattr -n user.extension-release.strict -v false "$initdir/usr/lib/extension-release.d/extension-release.app2"
        for scope in system user; do
            mkdir -p "$initdir/usr/lib/systemd/$scope"
            cat >"$initdir/usr/lib/systemd/$scope/app1.service" <<EOF
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/opt/script1.sh
TemporaryFileSystem=/home
StateDirectory=app1
RuntimeDirectory=app1
EOF
        done
        cat >"$initdir/opt/script1.sh" <<EOF
#!/usr/bin/env bash
set -e
test -e /usr/lib/os-release
echo baz >\${STATE_DIRECTORY}/foo
cat /usr/lib/extension-release.d/extension-release.app2
EOF
        chmod +x "$initdir/opt/script1.sh"
        echo MARKER=1 >"$initdir/usr/lib/systemd/system/other_file"
        mksquashfs "$initdir" /tmp/app1.raw -noappend

        # Create a data-only extension image (no unit files) to test that
        # ExtensionImages= is added to the drop-in even when the extension
        # does not carry any units.
        initdir="/var/tmp/app-data-only"
        mkdir -p "$initdir/usr/lib/extension-release.d" "$initdir/opt"
        (
            echo "ID=_any"
            echo "ARCHITECTURE=_any"
        ) >"$initdir/usr/lib/extension-release.d/extension-release.app-data-only"
        echo "MARKER_DATA_ONLY=1" >"$initdir/opt/data-file"
        mksquashfs "$initdir" /tmp/app-data-only.raw -noappend

        initdir="/var/tmp/app-nodistro"
        mkdir -p "$initdir/usr/lib/extension-release.d" "$initdir/usr/lib/systemd/system"
        (
            echo "ID=_any"
            echo "ARCHITECTURE=_any"
        ) >"$initdir/usr/lib/extension-release.d/extension-release.app-nodistro"
        echo MARKER=1 >"$initdir/usr/lib/systemd/system/some_file"
        mksquashfs "$initdir" /tmp/app-nodistro.raw -noappend

        initdir="/var/tmp/service-scoped-test"
        mkdir -p "$initdir/etc/extension-release.d" "$initdir/etc/systemd/system"
        (
            echo "ID=_any"
            echo "ARCHITECTURE=_any"
        ) >"$initdir/etc/extension-release.d/extension-release.service-scoped-test"
        echo MARKER_CONFEXT_123 >"$initdir/etc/systemd/system/some_file"
        mksquashfs "$initdir" /etc/service-scoped-test.raw -noappend

        # We need to create a dedicated sysext image to test the reload mechanism. If we share an image to install the
        # 'foo.service' it will be loaded from another test run, which will impact the targeted test.
        initdir="/var/tmp/app-reload"
        mkdir -p "$initdir/usr/lib/extension-release.d" "$initdir/usr/lib/systemd/system"
        (
            echo "ID=_any"
            echo "ARCHITECTURE=_any"
            echo "EXTENSION_RELOAD_MANAGER=1"
        ) >"$initdir/usr/lib/extension-release.d/extension-release.app-reload"
        mkdir -p "$initdir/usr/lib/systemd/system/multi-user.target.d"
        cat >"$initdir/usr/lib/systemd/system/foo.service" <<EOF
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=echo foo

[Install]
WantedBy=multi-user.target
EOF
        echo -e "[Unit]\nUpholds=foo.service" >"$initdir/usr/lib/systemd/system/multi-user.target.d/10-foo-service.conf"
        mksquashfs "$initdir" /tmp/app-reload.raw -noappend
}

restore_locale() {
    if [[ -d /usr/lib/locale/xx_XX.UTF-8 ]]; then
        rmdir /usr/lib/locale/xx_XX.UTF-8
    fi

    if [[ -f /tmp/locale.conf.bak ]]; then
        mv /tmp/locale.conf.bak /etc/locale.conf
    else
        rm -f /etc/locale.conf
    fi

    if [[ -f /tmp/default-locale.bak ]]; then
        mv /tmp/default-locale.bak /etc/default/locale
    else
        rm -rf /etc/default
    fi

    if [[ -f /tmp/locale.gen.bak ]]; then
        mv /tmp/locale.gen.bak /etc/locale.gen
    else
        rm -f /etc/locale.gen
    fi
}

generate_locale() {
    local locale="${1:?}"

    if command -v locale-gen >/dev/null && ! localectl list-locales | grep -F "$locale"; then
        echo "$locale UTF-8" >/etc/locale.gen
        locale-gen "$locale"
    fi
}

built_with_musl() (
    set +ex
    ! systemd-analyze --quiet condition 'ConditionVersion=glibc $= ?*'
)

check_nss_module() (
    set +e

    local name="${1:?}"
    local have=
    local i

    if [[ ! -e /etc/nsswitch.conf ]]; then
        : "/etc/nsswitch.conf not found."
        return 1
    fi

    if ! find /usr/lib* -name "libnss_${name}.so.*" 2>/dev/null | grep . >/dev/null; then
        : "NSS module $name not found."
        return 1
    fi

    if [[ "$name" == systemd ]]; then
        for i in passwd group shadow; do
            if ! grep -qE "^$i:.*[[:space:]]*systemd" /etc/nsswitch.conf; then
                : "systemd NSS module is not enabled for $i database."
                return 1
            fi
        done
    else
        if ! grep -qE "^hosts:.*[[:space:]]*$name" /etc/nsswitch.conf; then
            : "$name NSS module is not enabled for hosts database."
            return 1
        fi
    fi

    return 0
)

find_qemu_binary() {
    # Mirrors find_qemu_binary() from src/vmspawn/vmspawn-util.c.
    # Returns 0 if a usable QEMU binary exists, 1 otherwise.
    for binary in qemu qemu-kvm; do
        if command -v "$binary" >/dev/null 2>&1; then
            return 0
        fi
    done

    if test -x /usr/libexec/qemu-kvm; then
        return 0
    fi

    local arch
    case "$(uname -m)" in
        x86_64)      arch=x86_64 ;;
        i?86)        arch=i386 ;;
        aarch64)     arch=aarch64 ;;
        armv*l|arm*) arch=arm ;;
        alpha)       arch=alpha ;;
        loongarch64) arch=loongarch64 ;;
        mips*)       arch=mips ;;
        parisc*)     arch=hppa ;;
        ppc64*|ppc*) arch=ppc ;;
        riscv32)     arch=riscv32 ;;
        riscv64)     arch=riscv64 ;;
        s390x)       arch=s390x ;;
        *)           return 1 ;;
    esac

    command -v "qemu-system-$arch" >/dev/null 2>&1
}

# Waits for a systemd-vmspawn machine to register with machined. If vmspawn bailed out because
# vhost-user-fs isn't available (e.g. inside a nested VM) the test is skipped gracefully; any other
# early vmspawn exit is treated as a failure. Args: machine name, vmspawn PID, vmspawn console log.
wait_for_machine() {
    local machine="$1" pid="$2" log="$3"
    timeout 30 bash -c "
        while ! machinectl list --no-legend 2>/dev/null | grep >/dev/null '$machine'; do
            if ! kill -0 $pid 2>/dev/null; then
                if grep >/dev/null 'virtiofs.*QMP\|vhost-user-fs-pci' '$log'; then
                    echo 'vhost-user-fs not supported (nested VM?), skipping'
                    exit 77
                fi
                echo 'vmspawn exited before registering'
                cat '$log'
                exit 1
            fi
            sleep .5
        done
    "
}

assert_unit_state() {
    local unit=${1:?}
    local activestate=${2:?}
    local substate=${3:?}
    local syspath=${4:-}

    assert_eq "$(systemctl show -q --property=ActiveState --value "$unit")" "$activestate"
    assert_eq "$(systemctl show -q --property=SubState --value "$unit")" "$substate"

    if [[ -n "$syspath" ]]; then
        assert_eq "$(systemctl show -q --property=SysFSPath --value "$unit")" "$syspath"
    fi
}

assert_wc_l() {
    local path=${1:?}
    local expected=${2:?}
    local lines=0

    if [[ -f "$path" ]]; then
        lines=$(wc -l <"$path")
    fi

    assert_eq "$lines" "$expected"
}

start_bound_service() {
    local path=${1:?}
    local name=${2:?}
    local escaped

    escaped=$(systemd-escape --path "$path")
    escaped=${escaped//\\/\\\\} # escape backslash, as systemd-run unescapes it.

    systemd-run \
        -p After="${escaped}.device" \
        -p BindsTo="${escaped}.device" \
        -p ReloadPropagatedFrom="${escaped}.device" \
        -p ExecStartPre="rm -f /tmp/testsleep-reload-${name}.txt" \
        -p ExecReload="bash -c 'echo reloaded >>/tmp/testsleep-reload-${name}.txt'" \
        -u "testsleep-${name}.service" \
        sleep 1h

    assert_unit_state "testsleep-${name}.service" active running
    assert_wc_l "/tmp/testsleep-reload-${name}.txt" 0
}

get_invocation_id() {
    local unit=${1:?}

    systemctl show -q --property=InvocationID --value "$unit"
}

wait_for_inactive() {
    local unit=${1:?}

    # Note that do not use 'systemctl stop foo.device' to wait for the device unit to become inactive. Unlike
    # 'systemctl start foo.device', which waits for the device unit to become active,
    # 'systemctl stop foo.device' also kills device units with the same sysfs path and the units that depend
    # on these device units.

    # shellcheck disable=SC2016
    timeout 30 bash -c 'until [[ "$(systemctl show -q --property=ActiveState --value '"$unit"')" == inactive ]]; do sleep .5; done'
}

kill_sleep_by_udevd() {
    local pid comm
    local -a pids

    # Collect PIDs first, then kill: killing while reading cgroup.procs would
    # mutate the set we are iterating over.

    while read -r pid; do
        read -r comm <"/proc/$pid/comm" 2>/dev/null || continue
        [[ "$comm" == sleep ]] && pids+=("$pid")
    done <"/sys/fs/cgroup$(systemctl show -P ControlGroup systemd-udevd.service)/workers/cgroup.procs"

    for pid in "${pids[@]}"; do
        kill "$pid" || :
    done

    return 0
}

device_get_udev_db() {
    local dev=${1:?}
    local id

    id=$(udevadm info "$dev" | awk '/^J:/ { print $2 }')
    echo /run/udev/data/"$id"
}

# Waits until no PTY registered with systemd-ptybrokerd carries the specified string in any column of
# "ptyctl list" anymore (i.e. as its name, or as its description for PTYs acquired by the service manager on
# behalf of a unit). Deregistration happens asynchronously, hence poll for it. A failing "ptyctl list" is
# fatal here, rather than being mistaken for the entry being gone.
wait_for_pty_deregistration() {
    local name="${1:?}" listing

    for _ in {1..20}; do
        listing="$(ptyctl list)"
        if ! tr -s ' ' '\n' <<<"$listing" | grep -Fx "$name" >/dev/null; then
            return 0
        fi
        sleep .5
    done

    echo >&2 "PTY '$name' was not deregistered in time:"
    echo >&2 "$listing"
    return 1
}

# Prints the io.systemd.MachineInstance varlink address machined reports for MACHINE.
# Returns 1 if the machine is unknown or has no control address.
machine_control_address() {
    local machine="${1:?}" address
    address="$(varlinkctl call /run/systemd/machine/io.systemd.Machine \
        io.systemd.Machine.List "{\"name\":\"$machine\"}" | jq -r '.controlAddress')"
    [[ -n "$address" && "$address" != null ]] || return 1
    echo "$address"
}

# Prints the directory with the built guest image, kernel and initrd from /work/vm-images for
# tests declaring 'vm-images'. Returns 1 if any file is missing.
vmspawn_images_dir() {
    local dir=/work/vm-images f
    for f in image.raw image.vmlinuz image.initrd; do
        [[ -f "$dir/$f" ]] || return 1
    done
    echo "$dir"
}

# Prerequisites for launching any guest with systemd-vmspawn in the test environment.
# Prints the reason and returns 1 if one is missing, so callers can put it in their skip message.
can_run_vmspawn() {
    if [[ -v ASAN_OPTIONS ]]; then
        echo "vmspawn launches QEMU which doesn't work under ASan"
        return 1
    fi
    if ! command -v systemd-vmspawn >/dev/null 2>&1; then
        echo "systemd-vmspawn not found"
        return 1
    fi
    if ! find_qemu_binary; then
        echo "QEMU not found"
        return 1
    fi
}
