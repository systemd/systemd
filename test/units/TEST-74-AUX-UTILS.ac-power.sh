#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

if ! command -v systemd-ac-power >/dev/null; then
    echo "systemd-ac-power is not installed, skipping test."
    exit 77
fi

: "ac-power: CLI flags"
systemd-ac-power --help
systemd-ac-power --version

(! systemd-ac-power foo)
(! systemd-ac-power --bar)

if [[ ! -d /sys/class/power_supply ]]; then
    echo "/sys/class/power_supply not found, skipping mocked sysfs tests."
    exit 0
fi

# shellcheck disable=SC2016
unshare --mount bash -euxo pipefail -c '
    export SYSTEMD_DEVICE_VERIFY_SYSFS=0

    mount -t tmpfs tmpfs /sys/class/power_supply

    : "ac-power: empty /sys/class/power_supply defaults to AC"
    systemd-ac-power
    [[ "$(systemd-ac-power -v)" == "yes" ]]
    [[ "$(systemd-ac-power --verbose)" == "yes" ]]

    : "ac-power: Mains online"
    mkdir -p /sys/class/power_supply/AC
    ln -s /sys/class/power_supply /sys/class/power_supply/AC/subsystem
    touch /sys/class/power_supply/AC/uevent
    echo "Mains" >/sys/class/power_supply/AC/type
    echo "1" >/sys/class/power_supply/AC/online
    systemd-ac-power
    [[ "$(systemd-ac-power -v)" == "yes" ]]

    : "ac-power: Mains offline"
    echo "0" >/sys/class/power_supply/AC/online
    systemd-ac-power
    [[ "$(systemd-ac-power -v)" == "yes" ]]

    : "ac-power: --low with no battery"
    (! systemd-ac-power --low)
    [[ "$(systemd-ac-power --low -v)" == "no" ]]

    : "ac-power: --low with battery discharging and low"
    mkdir -p /sys/class/power_supply/BAT0
    ln -s /sys/class/power_supply /sys/class/power_supply/BAT0/subsystem
    touch /sys/class/power_supply/BAT0/uevent
    echo "Battery" >/sys/class/power_supply/BAT0/type
    echo "Discharging" >/sys/class/power_supply/BAT0/status
    echo "5" >/sys/class/power_supply/BAT0/capacity
    echo "1" >/sys/class/power_supply/BAT0/present
    (! systemd-ac-power)
    [[ "$(systemd-ac-power -v)" == "no" ]]
    systemd-ac-power --low
    [[ "$(systemd-ac-power --low -v)" == "yes" ]]

    : "ac-power: AC online with discharging battery"
    echo "1" >/sys/class/power_supply/AC/online
    systemd-ac-power
    [[ "$(systemd-ac-power -v)" == "yes" ]]
    (! systemd-ac-power --low)
    [[ "$(systemd-ac-power --low -v)" = "no" ]]
    echo "0" >/sys/class/power_supply/AC/online

    : "ac-power: --low with battery discharging and just high enough to not trigger --low"
    echo "6" >/sys/class/power_supply/BAT0/capacity
    (! systemd-ac-power --low)
    [[ "$(systemd-ac-power --low -v)" == "no" ]]

    : "ac-power: --low with battery discharging and healthy"
    echo "100" >/sys/class/power_supply/BAT0/capacity
    (! systemd-ac-power --low)
    [[ "$(systemd-ac-power --low -v)" == "no" ]]

    : "ac-power: negative capacity"
    echo "-1" >/sys/class/power_supply/BAT0/capacity
    (! systemd-ac-power --low)
    [[ "$(systemd-ac-power --low -v)" == "no" ]]
'
