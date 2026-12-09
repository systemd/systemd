#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# The kernel only lets a controller be turned off in a cgroup once none of the cgroups below it have it
# enabled for their own children, which is why the tests here use nested slices.

# shellcheck source=test/units/test-control.sh
. "$(dirname "$0")"/test-control.sh
# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

if ! grep -w io /sys/fs/cgroup/cgroup.controllers >/dev/null; then
    echo "Skipping $0 as the io controller is not available"
    exit 77
fi

start_io_service() {
    local unit="${1:?}" slice="${2:?}"

    cat >"/run/systemd/system/${unit}" <<EOF
[Service]
Slice=${slice}
ExecStart=sleep infinity
EOF
    mkdir -p "/run/systemd/system/${unit}.d"
    printf '[Service]\nIOAccounting=yes\n' >"/run/systemd/system/${unit}.d/io.conf"

    systemctl daemon-reload
    systemctl start "${unit}"
}

slice_cgroups() {
    local cgroup

    cgroup="$(systemctl show -P ControlGroup "${1:?}")"
    while [[ "${cgroup}" != / ]]; do
        echo "/sys/fs/cgroup${cgroup}"
        cgroup="$(dirname "${cgroup}")"
    done
}

io_enabled() {
    grep -w io "${1:?}/cgroup.subtree_control" >/dev/null
}

wait_for_io_disabled() {
    timeout 30 bash -c "while grep -w io '${1:?}/cgroup.subtree_control' >/dev/null; do sleep .5; done"
}

testcase_reload() {
    # Regression test for https://github.com/systemd/systemd/issues/33819
    #
    # After a reload the slices are realized in no particular order, so use a deep chain of them to make
    # sure that at least one comes up before the slice below it.

    local unit="test19-disable-reload.service"
    local slice="test19reload-a-b-c-d-e.slice"
    local cgroup
    local -a cgroups

    # shellcheck disable=SC2329
    cleanup() (
        set +e
        systemctl stop "${unit}"
        rm -rf "/run/systemd/system/${unit}" "/run/systemd/system/${unit}.d"
        systemctl daemon-reload
    )
    trap cleanup RETURN

    start_io_service "${unit}" "${slice}"

    mapfile -t cgroups < <(slice_cgroups "${slice}")
    assert_eq "${#cgroups[@]}" 6
    for cgroup in "${cgroups[@]}"; do
        io_enabled "${cgroup}"
    done

    rm "/run/systemd/system/${unit}.d/io.conf"
    systemctl daemon-reload

    for cgroup in "${cgroups[@]}"; do
        wait_for_io_disabled "${cgroup}"
    done
}

testcase_set_property() {
    # The slices below the one that gets DisableControllers= are not realized on their own here, so it
    # is up to the slice itself to take the controller away from them.

    local unit="test19-disable-property.service"
    local slice="test19property-a-b.slice"
    local cgroup
    local -a cgroups

    # shellcheck disable=SC2329
    cleanup() (
        set +e
        systemctl stop "${unit}"
        rm -rf "/run/systemd/system/${unit}" "/run/systemd/system/${unit}.d"
        rm -rf /run/systemd/system.control/test19property.slice.d
        systemctl daemon-reload
    )
    trap cleanup RETURN

    start_io_service "${unit}" "${slice}"

    mapfile -t cgroups < <(slice_cgroups "${slice}")
    assert_eq "${#cgroups[@]}" 3
    for cgroup in "${cgroups[@]}"; do
        io_enabled "${cgroup}"
    done

    systemctl set-property --runtime test19property.slice DisableControllers=io

    for cgroup in "${cgroups[@]}"; do
        wait_for_io_disabled "${cgroup}"
    done
}

run_testcases
