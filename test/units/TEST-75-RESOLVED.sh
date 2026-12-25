#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# vi: ts=4 sw=4 tw=0 et:

# TODO:
#   - IPv6-only stack
#   - mDNS
#   - LLMNR
#   - DoT/DoH

set -eux
set -o pipefail

# shellcheck source=test/units/test-control.sh
. "$(dirname "$0")"/test-control.sh
# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

if ! command -v knotc >/dev/null; then
    echo "command knotc not found, skipping..." | tee --append /skipped
    exit 77
fi

if ! command -v resolvectl >/dev/null || ! command -v networkctl >/dev/null; then
    echo "resolved/networkd not found, skipping..." | tee --append /skipped
    exit 77
fi

# We need at least Knot 3.0 which support (among others) the ds-push directive
knotc -c /usr/lib/systemd/tests/testdata/knot-data/knot.conf conf-check

RUN_OUT="$(mktemp)"

run() {
    "$@" |& tee "$RUN_OUT"
}

run_delv() {
    # Since [0] delv no longer loads /etc/(bind/)bind.keys by default, so we
    # have to do that explicitly for each invocation
    run delv -a /etc/bind.keys "$@"
}

disable_ipv6() {
    sysctl -w net.ipv6.conf.all.disable_ipv6=1
}

enable_ipv6() {
    sysctl -w net.ipv6.conf.all.disable_ipv6=0
    networkctl reconfigure dns0
    /usr/lib/systemd/systemd-networkd-wait-online --ipv4 --ipv6 --interface=dns0:routable --timeout=30
}

monitor_check_rr() (
    set +x
    local since="${1:?}"
    local match="${2:?}"

    # Wait until the first mention of the specified log message is
    # displayed. We turn off pipefail for this, since we don't care about the
    # lhs of this pipe expression, we only care about the rhs' result to be
    # clean
    set +o pipefail
    timeout -v 30s journalctl -u resolvectl-monitor.service --since "$since" -f --full | grep -m1 "$match"
)

restart_resolved() {
    systemctl stop systemd-resolved-monitor.socket systemd-resolved-varlink.socket
    systemctl stop systemd-resolved.service
    (! systemctl is-failed systemd-resolved.service)
    # Reset the restart counter since we call this method a bunch of times
    # and can occasionally hit the default rate limit
    systemctl reset-failed systemd-resolved.service
    systemctl start systemd-resolved-monitor.socket systemd-resolved-varlink.socket
    systemctl start systemd-resolved.service
}

setup() {
    : "SETUP BEGIN"

    : "Setup - Configure network"
    hostnamectl hostname ns1.unsigned.test
    cat >>/etc/hosts <<EOF
10.0.0.1               ns1.unsigned.test
fd00:dead:beef:cafe::1 ns1.unsigned.test

127.128.0.5     localhost5 localhost5.localdomain localhost5.localdomain4 localhost.localdomain5 localhost5.localdomain5
EOF

    mkdir -p /run/systemd/network
    cat >/run/systemd/network/10-dns0.netdev <<EOF
[NetDev]
Name=dns0
Kind=dummy
EOF
    cat >/run/systemd/network/10-dns0.network <<EOF
[Match]
Name=dns0

[Network]
IPv6AcceptRA=no
Address=10.0.0.1/24
Address=fd00:dead:beef:cafe::1/64
DNSSEC=allow-downgrade
DNS=10.0.0.1
DNS=fd00:dead:beef:cafe::1
EOF
    cat >/run/systemd/network/10-dns1.netdev <<EOF
[NetDev]
Name=dns1
Kind=dummy
EOF
    cat >/run/systemd/network/10-dns1.network <<EOF
[Match]
Name=dns1

[Network]
IPv6AcceptRA=no
Address=10.99.0.1/24
DNSSEC=no
EOF
    systemctl edit --stdin --full --runtime --force "resolved-dummy-server.service" <<EOF
[Service]
Type=notify
Environment=SYSTEMD_LOG_LEVEL=debug
ExecStart=/usr/lib/systemd/tests/unit-tests/manual/test-resolved-dummy-server 10.99.0.1:53
EOF

    DNS_ADDRESSES=(
        "10.0.0.1"
        "fd00:dead:beef:cafe::1"
    )

    mkdir -p /run/systemd/resolved.conf.d
    {
        echo "[Resolve]"
        echo "FallbackDNS="
        echo "DNSSEC=allow-downgrade"
        echo "DNSOverTLS=opportunistic"
    } >/run/systemd/resolved.conf.d/10-test.conf
    ln -svf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
    # Override the default NTA list, which turns off DNSSEC validation for (among
    # others) the test. domain
    mkdir -p "/etc/dnssec-trust-anchors.d/"
    echo local >/etc/dnssec-trust-anchors.d/local.negative

    # Copy over our knot configuration
    mkdir -p /var/lib/knot/zones/ /etc/knot/
    cp -rfv /usr/lib/systemd/tests/testdata/knot-data/zones/* /var/lib/knot/zones/
    cp -fv /usr/lib/systemd/tests/testdata/knot-data/knot.conf /etc/knot/knot.conf
    chgrp -R knot /etc/knot/ /var/lib/knot/
    chmod -R ug+rwX /var/lib/knot/
    chmod -R g+r /etc/knot/

    : "Setup - Sign the root zone"
    keymgr . generate algorithm=ECDSAP256SHA256 ksk=yes zsk=yes
    # Create a trust anchor for resolved with our root zone
    keymgr . ds | sed 's/ DS/ IN DS/g' >/etc/dnssec-trust-anchors.d/root.positive
    # Create a bind-compatible trust anchor (for delv)
    # Note: managed-keys was removed in version 9.21, use the newer trust-anchors directive
    {
        if systemd-analyze compare-versions "$(delv -v | awk '{print $2}')" ge 9.21; then
            echo 'trust-anchors {'
        else
            echo 'managed-keys {'
        fi
        keymgr . dnskey | sed -r 's/^\. DNSKEY ([0-9]+ [0-9]+ [0-9]+) (.+)$/. static-key \1 "\2";/g'
        echo '};'
    } >/etc/bind.keys
    # Create an /etc/bind/bind.keys symlink, which is used by delv on Ubuntu
    mkdir -p /etc/bind
    ln -svf /etc/bind.keys /etc/bind/bind.keys

    # Start the services
    systemctl unmask systemd-networkd
    systemctl restart systemd-networkd
    /usr/lib/systemd/systemd-networkd-wait-online --interface=dns1:routable --timeout=60
    systemctl reload systemd-resolved
    systemctl start resolved-dummy-server

    # Create knot's runtime dir, since from certain version it's provided only by
    # the package and not created by tmpfiles/systemd
    if [[ ! -d /run/knot ]]; then
        mkdir -p /run/knot
        chown -R knot:knot /run/knot
    fi
    systemctl start knot
    # Wait for signed.test's zone DS records to get pushed to the parent zone
    timeout 60s bash -xec 'until knotc zone-read test. signed.test. ds | grep -E "signed\.test\. [0-9]+ DS"; do sleep 2; done'

    systemctl status resolved-dummy-server
    networkctl status
    resolvectl status
    resolvectl log-level debug

    : "Setup - Start monitoring queries"
    systemd-run -u resolvectl-monitor.service -p Type=notify resolvectl monitor
    systemd-run -u resolvectl-monitor-json.service -p Type=notify resolvectl monitor --json=short

    : "Setup - Check if all the zones are valid"
    # FIXME: knot, unfortunately, incorrectly complains about missing zone files for zones
    #        that are forwarded using the `dnsproxy` module. Until the issue is resolved,
    #        let's fall back to pre-processing the `zone-check` output a bit before checking it
    #
    # See: https://gitlab.nic.cz/knot/knot-dns/-/issues/913
    run knotc zone-check || :
    sed -i '/forwarded.test./d' "$RUN_OUT"
    [[ ! -s "$RUN_OUT" ]]
    # We need to manually propagate the DS records of onlinesign.test. to the parent
    # zone, since they're generated online
    knotc zone-begin test.
    if knotc zone-get test. onlinesign.test. ds | grep .; then
        # Drop any old DS records, if present (e.g. on test re-run)
        knotc zone-unset test. onlinesign.test. ds
    fi

    : "Setup - Propagate the new DS records"
    while read -ra line; do
        knotc zone-set test. "${line[0]}" 600 "${line[@]:1}"
    done < <(keymgr onlinesign.test. ds)
    knotc zone-commit test.

    knotc reload
    sleep 2

    : "SETUP END"
}

# Test for resolvectl, resolvconf
manual_testcase_01_resolvectl() {
    ip link add hoge type dummy
    ip link add hoge.foo type dummy

    # Cleanup
    # shellcheck disable=SC2317,SC2329
    cleanup() {
        ip link del hoge
        ip link del hoge.foo
    }

    trap cleanup RETURN

    resolvectl dns hoge 10.0.0.1 10.0.0.2
    resolvectl dns hoge.foo 10.0.0.3 10.0.0.4
    assert_in '10.0.0.1 10.0.0.2' "$(resolvectl dns hoge)"
    assert_in '10.0.0.3 10.0.0.4' "$(resolvectl dns hoge.foo)"
    resolvectl dns hoge 10.0.1.1 10.0.1.2
    resolvectl dns hoge.foo 10.0.1.3 10.0.1.4
    assert_in '10.0.1.1 10.0.1.2' "$(resolvectl dns hoge)"
    assert_in '10.0.1.3 10.0.1.4' "$(resolvectl dns hoge.foo)"

    # DNS servers
    echo nameserver 10.0.2.1 10.0.2.2 | SYSTEMD_INVOKED_AS=resolvconf resolvectl -a hoge
    echo nameserver 10.0.2.3 10.0.2.4 | SYSTEMD_INVOKED_AS=resolvconf resolvectl -a hoge.foo
    assert_in '10.0.2.1 10.0.2.2' "$(resolvectl dns hoge)"
    assert_in '10.0.2.3 10.0.2.4' "$(resolvectl dns hoge.foo)"
    echo nameserver 10.0.3.1 10.0.3.2 | SYSTEMD_INVOKED_AS=resolvconf resolvectl -a hoge.inet.ipsec.192.168.35
    echo nameserver 10.0.3.3 10.0.3.4 | SYSTEMD_INVOKED_AS=resolvconf resolvectl -a hoge.foo.dhcp
    assert_in '10.0.3.1 10.0.3.2' "$(resolvectl dns hoge)"
    assert_in '10.0.3.3 10.0.3.4' "$(resolvectl dns hoge.foo)"

    # domain
    # without domain/search clears existing domain
    resolvectl domain hoge test-domain.example.com
    assert_in 'test-domain.example.com' "$(resolvectl domain hoge)"
    echo nameserver 10.0.2.1 10.0.2.2 | SYSTEMD_INVOKED_AS=resolvconf resolvectl -a hoge
    assert_not_in 'test-domain.example.com' "$(resolvectl domain hoge)"
    # cannot set domain without DNS servers
    (! echo domain test-domain.example.com | SYSTEMD_INVOKED_AS=resolvconf resolvectl -a hoge)
    # can set domain with DNS server(s)
    echo -e "nameserver 10.0.2.1 10.0.2.2\ndomain test-domain1.example.com test-domain2.example.com\nsearch test-search-domain.example.com" | \
        SYSTEMD_INVOKED_AS=resolvconf resolvectl -a hoge
    assert_in 'test-domain1.example.com' "$(resolvectl domain hoge)"
    assert_in 'test-domain2.example.com' "$(resolvectl domain hoge)"
    assert_in 'test-search-domain.example.com' "$(resolvectl domain hoge)"
    resolvectl domain hoge keep.example
    (! echo -e "nameserver 10.0.2.1\nsearch \"unterminated" | SYSTEMD_INVOKED_AS=resolvconf resolvectl -a hoge)
    assert_in 'keep.example' "$(resolvectl domain hoge)"

    # Tests for 'resolvconf -x'
    echo nameserver 10.0.2.1 | SYSTEMD_INVOKED_AS=resolvconf resolvectl -x -a hoge
    assert_in '~.' "$(resolvectl domain hoge)"
    resolvectl domain hoge "hoge.example.com"
    assert_in 'hoge.example.com' "$(resolvectl domain hoge)"
    assert_not_in '~.' "$(resolvectl domain hoge)"

    local hoge_state
    hoge_state="/run/systemd/resolve/netif/$(cat /sys/class/net/hoge/ifindex)"
    resolvectl domain hoge "route-only-change.example.com"
    assert_in "DOMAINS=route-only-change.example.com" "$(cat "$hoge_state")"
    assert_in "route-only-change.example.com" "$(cat /run/systemd/resolve/resolv.conf /run/systemd/resolve/stub-resolv.conf)"
    resolvectl domain hoge "~route-only-change.example.com"
    assert_in "DOMAINS=~route-only-change.example.com" "$(cat "$hoge_state")"
    assert_not_in "route-only-change.example.com" "$(cat /run/systemd/resolve/resolv.conf /run/systemd/resolve/stub-resolv.conf)"

    resolvectl domain hoge "old.example.com"
    local domains=()
    for i in {1..1025}; do
        domains+=("too-many-$i.example.com")
    done
    (! resolvectl domain hoge "${domains[@]}")
    assert_in 'old.example.com' "$(resolvectl domain hoge)"

    domains=()
    for i in {1..1024}; do
        domains+=("replacement-$i.example.com")
    done
    resolvectl domain hoge "${domains[@]}"
    assert_not_in 'old.example.com' "$(resolvectl domain hoge)"
    assert_in 'replacement-1024.example.com' "$(resolvectl domain hoge)"
    echo -e "nameserver 10.0.2.1\ndomain test-domain.example.com" | SYSTEMD_INVOKED_AS=resolvconf resolvectl -x -a hoge
    assert_in 'test-domain.example.com' "$(resolvectl domain hoge)"
    assert_in '~.' "$(resolvectl domain hoge)"

    # Tests for 'resolvconf -p'
    resolvectl default-route hoge yes
    assert_in 'yes' "$(resolvectl default-route hoge)"
    echo nameserver 10.0.3.3 10.0.3.4 | SYSTEMD_INVOKED_AS=resolvconf resolvectl -p -a hoge
    assert_in 'no' "$(resolvectl default-route hoge)"

    # Tests for 'resolvconf -d'
    resolvectl dns hoge 10.0.3.1 10.0.3.2
    resolvectl domain hoge test-domain.example.com
    SYSTEMD_INVOKED_AS=resolvconf resolvectl -d hoge
    assert_not_in '10.0.3.1' "$(resolvectl dns hoge)"
    assert_not_in '10.0.3.2' "$(resolvectl dns hoge)"
    assert_not_in 'test-domain.example.com' "$(resolvectl domain hoge)"

    # Tests for _localdnsstub and _localdnsproxy
    assert_in '127.0.0.53' "$(resolvectl query _localdnsstub)"
    assert_in '_localdnsstub' "$(resolvectl query 127.0.0.53)"
    assert_in '127.0.0.54' "$(resolvectl query _localdnsproxy)"
    assert_in '_localdnsproxy' "$(resolvectl query 127.0.0.54)"

    assert_in '127.0.0.53' "$(dig @127.0.0.53 _localdnsstub)"
    assert_in '_localdnsstub' "$(dig @127.0.0.53 -x 127.0.0.53)"
    assert_in '127.0.0.54' "$(dig @127.0.0.53 _localdnsproxy)"
    assert_in '_localdnsproxy' "$(dig @127.0.0.53 -x 127.0.0.54)"

    resolvectl log-level warning
    assert_eq "$(resolvectl log-level)" "warning"
    resolvectl log-level debug
    assert_eq "$(resolvectl log-level)" "debug"
}

# Tests for mDNS and LLMNR settings
manual_testcase_02_mdns_llmnr() {
    ip link add hoge type dummy
    ip link add hoge.foo type dummy

    # Cleanup
    # shellcheck disable=SC2317,SC2329
    cleanup() {
        rm -f /run/systemd/resolved.conf.d/90-mdns-llmnr.conf
        ip link del hoge
        ip link del hoge.foo
    }

    trap cleanup RETURN

    mkdir -p /run/systemd/resolved.conf.d
    {
        echo "[Resolve]"
        echo "MulticastDNS=no"
        echo "LLMNR=no"
    } >/run/systemd/resolved.conf.d/90-mdns-llmnr.conf
    restart_resolved
    # make sure networkd is not running.
    systemctl stop systemd-networkd.socket systemd-networkd-varlink.socket
    systemctl stop systemd-networkd.service
    assert_in 'no' "$(resolvectl mdns hoge)"
    assert_in 'no' "$(resolvectl llmnr hoge)"
    # Tests that reloading works
    {
        echo "[Resolve]"
        echo "MulticastDNS=yes"
        echo "LLMNR=yes"
    } >/run/systemd/resolved.conf.d/90-mdns-llmnr.conf
    systemctl reload systemd-resolved.service
    # defaults to yes (both the global and per-link settings are yes)
    assert_in 'yes' "$(resolvectl mdns hoge)"
    assert_in 'yes' "$(resolvectl llmnr hoge)"
    lsof -p "$(systemctl show --property MainPID --value systemd-resolved.service)" | grep ":mdns\|:5353" >/dev/null
    # set per-link setting
    resolvectl mdns hoge yes
    resolvectl llmnr hoge yes
    assert_in 'yes' "$(resolvectl mdns hoge)"
    assert_in 'yes' "$(resolvectl llmnr hoge)"
    resolvectl mdns hoge resolve
    resolvectl llmnr hoge resolve
    assert_in 'resolve' "$(resolvectl mdns hoge)"
    assert_in 'resolve' "$(resolvectl llmnr hoge)"
    resolvectl mdns hoge no
    resolvectl llmnr hoge no
    assert_in 'no' "$(resolvectl mdns hoge)"
    assert_in 'no' "$(resolvectl llmnr hoge)"
    # downgrade global setting to resolve
    {
        echo "[Resolve]"
        echo "MulticastDNS=resolve"
        echo "LLMNR=resolve"
    } >/run/systemd/resolved.conf.d/90-mdns-llmnr.conf
    systemctl reload systemd-resolved.service
    # set per-link setting
    resolvectl mdns hoge yes
    resolvectl llmnr hoge yes
    assert_in 'resolve' "$(resolvectl mdns hoge)"
    assert_in 'resolve' "$(resolvectl llmnr hoge)"
    resolvectl mdns hoge resolve
    resolvectl llmnr hoge resolve
    assert_in 'resolve' "$(resolvectl mdns hoge)"
    assert_in 'resolve' "$(resolvectl llmnr hoge)"
    resolvectl mdns hoge no
    resolvectl llmnr hoge no
    assert_in 'no' "$(resolvectl mdns hoge)"
    assert_in 'no' "$(resolvectl llmnr hoge)"
    # downgrade global setting to no
    {
        echo "[Resolve]"
        echo "MulticastDNS=no"
        echo "LLMNR=no"
    } >/run/systemd/resolved.conf.d/90-mdns-llmnr.conf
    systemctl reload systemd-resolved.service
    (! lsof -p "$(systemctl show --property MainPID --value systemd-resolved.service)" | grep ":mdns\|:5353" >/dev/null)
    # set per-link setting
    resolvectl mdns hoge yes
    resolvectl llmnr hoge yes
    assert_in 'no' "$(resolvectl mdns hoge)"
    assert_in 'no' "$(resolvectl llmnr hoge)"
    resolvectl mdns hoge resolve
    resolvectl llmnr hoge resolve
    assert_in 'no' "$(resolvectl mdns hoge)"
    assert_in 'no' "$(resolvectl llmnr hoge)"
    resolvectl mdns hoge no
    resolvectl llmnr hoge no
    assert_in 'no' "$(resolvectl mdns hoge)"
    assert_in 'no' "$(resolvectl llmnr hoge)"
}

# Test for the D-Bus RegisterService()/UnregisterService() API
manual_testcase_03_register_service() {
    local cursor_file="" invocation_id

    # Cleanup
    # shellcheck disable=SC2317,SC2329
    cleanup() {
        rm -f /run/systemd/resolved.conf.d/90-mdns.conf "${cursor_file:-}"
        ip link del mdns99 2>/dev/null || :
        systemctl reload systemd-resolved.service
    }

    trap cleanup RETURN ERR

    mkdir -p /run/systemd/resolved.conf.d
    {
        echo "[Resolve]"
        echo "MulticastDNS=yes"
    } >/run/systemd/resolved.conf.d/90-mdns.conf
    restart_resolved
    resolvectl log-level debug

    # resolved is restarted automatically if it crashes (Restart=always), which would let the checks below
    # pass for the wrong reason, so remember the invocation and verify it stayed the same at the end.
    invocation_id=$(systemctl show -P InvocationID systemd-resolved.service)

    # Make sure at least one link carries mDNS scopes, so that unregistration actually runs the
    # per-scope goodbye/zone teardown.
    ip link add mdns99 type dummy
    ip link set mdns99 up
    resolvectl mdns mdns99 yes

    cursor_file=$(mktemp)
    journalctl -n 0 --cursor-file="$cursor_file"

    # The lifetime of a registered service is bound to the bus connection of the client that registered
    # it. busctl disconnects right after the call, so the service should be unregistered again shortly
    # after. Wait for the vanish handler log message as proof that the client tracking triggered the
    # unregistration. See testcase_15_wait_online_dns() for why journalctl -f | grep -m1 is not used here.
    assert_in '/org/freedesktop/resolve1/dnssd/testservice' \
              "$(busctl call org.freedesktop.resolve1 /org/freedesktop/resolve1 org.freedesktop.resolve1.Manager \
                     RegisterService 'sssqqqaa{say}' testservice '%H' _testservice._tcp 1234 0 0 0)"

    timeout 30 bash -c "until journalctl --after-cursor=\"\$(cat \"$cursor_file\")\" SYSLOG_IDENTIFIER=systemd-resolved --grep \"Client of DNS-SD service 'testservice' vanished, unregistering.\" >/dev/null 2>&1; do sleep .5; done"

    assert_not_in 'dnssd/testservice' "$(busctl tree org.freedesktop.resolve1)"

    # Unregistering it again should fail specifically because the service is gone (busctl prints the
    # D-Bus error message, not the error name), i.e. not because resolved crashed or the bus connection
    # failed.
    assert_in "DNS-SD service 'testservice' not known" \
              "$(busctl call org.freedesktop.resolve1 /org/freedesktop/resolve1 org.freedesktop.resolve1.Manager \
                     UnregisterService 'o' /org/freedesktop/resolve1/dnssd/testservice 2>&1 || :)"

    # Re-registering the same identifier must succeed: before client tracking worked, the identifier
    # stayed taken by the vanished client's service and this failed with DNSSD_SERVICE_EXISTS. Take a
    # fresh cursor so the wait below cannot match the first round's identical message.
    rm -f "$cursor_file"
    journalctl -n 0 --cursor-file="$cursor_file"
    assert_in '/org/freedesktop/resolve1/dnssd/testservice' \
              "$(busctl call org.freedesktop.resolve1 /org/freedesktop/resolve1 org.freedesktop.resolve1.Manager \
                     RegisterService 'sssqqqaa{say}' testservice '%H' _testservice._tcp 1234 0 0 0)"

    timeout 30 bash -c "until journalctl --after-cursor=\"\$(cat \"$cursor_file\")\" SYSLOG_IDENTIFIER=systemd-resolved --grep \"Client of DNS-SD service 'testservice' vanished, unregistering.\" >/dev/null 2>&1; do sleep .5; done"

    assert_not_in 'dnssd/testservice' "$(busctl tree org.freedesktop.resolve1)"

    # resolved must not have crashed and gotten restarted along the way.
    assert_eq "$(systemctl show -P InvocationID systemd-resolved.service)" "$invocation_id"
    systemctl is-active systemd-resolved.service
}

testcase_03_23951() {
    : "--- nss-resolve/nss-myhostname tests"

    if ! check_nss_module resolve; then
        return 0
    fi

    # Sanity check
    TIMESTAMP=$(date '+%F %T')
    # Issue: https://github.com/systemd/systemd/issues/23951
    # With IPv6 enabled
    run getent -s resolve ahosts ns1.unsigned.test
    grep -qE "^fd00:dead:beef:cafe::1\s+STREAM\s+ns1\.unsigned\.test" "$RUN_OUT"
    monitor_check_rr "$TIMESTAMP" "ns1.unsigned.test IN AAAA fd00:dead:beef:cafe::1"
    # With IPv6 disabled
    # Issue: https://github.com/systemd/systemd/issues/23951
    disable_ipv6
    run getent -s resolve ahosts ns1.unsigned.test
    grep -qE "^10\.0\.0\.1\s+STREAM\s+ns1\.unsigned\.test" "$RUN_OUT"
    (! grep -qE "fd00:dead:beef:cafe::1" "$RUN_OUT")
    monitor_check_rr "$TIMESTAMP" "ns1.unsigned.test IN A 10.0.0.1"
    enable_ipv6
}

testcase_04_18812() {
    if ! check_nss_module resolve; then
        return 0
    fi

    # Issue: https://github.com/systemd/systemd/issues/18812
    # PR: https://github.com/systemd/systemd/pull/18896
    # Follow-up issue: https://github.com/systemd/systemd/issues/23152
    # Follow-up PR: https://github.com/systemd/systemd/pull/23161
    # With IPv6 enabled
    run getent -s resolve ahosts localhost
    grep -qE "^::1\s+STREAM\s+localhost" "$RUN_OUT"
    run getent -s myhostname ahosts localhost
    grep -qE "^::1\s+STREAM\s+localhost" "$RUN_OUT"
    # With IPv6 disabled
    disable_ipv6
    run getent -s resolve ahosts localhost
    grep -qE "^127\.0\.0\.1\s+STREAM\s+localhost" "$RUN_OUT"
    (! grep -qE "::1" "$RUN_OUT")
    run getent -s myhostname ahosts localhost
    grep -qE "^127\.0\.0\.1\s+STREAM\s+localhost" "$RUN_OUT"
    enable_ipv6
}

testcase_05_25088() {
    if ! check_nss_module resolve; then
        return 0
    fi

    # Issue: https://github.com/systemd/systemd/issues/25088
    run getent -s resolve hosts 127.128.0.5
    grep -qEx '127\.128\.0\.5\s+localhost5(\s+localhost5?\.localdomain[45]?){4}' "$RUN_OUT"
    [ "$(wc -l <"$RUN_OUT")" -eq 1 ]
}

testcase_06_20158() {
    # Issue: https://github.com/systemd/systemd/issues/20158
    run dig +noall +answer +additional localhost5.
    grep -qEx 'localhost5\.\s+0\s+IN\s+A\s+127\.128\.0\.5' "$RUN_OUT"
    [ "$(wc -l <"$RUN_OUT")" -eq 1 ]
    run dig +noall +answer +additional localhost5.localdomain4.
    grep -qEx 'localhost5\.localdomain4\.\s+0\s+IN\s+CNAME\s+localhost5\.' "$RUN_OUT"
    grep -qEx 'localhost5\.\s+0\s+IN\s+A\s+127\.128\.0\.5' "$RUN_OUT"
    [ "$(wc -l <"$RUN_OUT")" -eq 2 ]
}

testcase_07_22229() {
    : "--- Basic resolved tests ---"
    # Issue: https://github.com/systemd/systemd/issues/22229
    # PR: https://github.com/systemd/systemd/pull/22231
    FILTERED_NAMES=(
        "0.in-addr.arpa"
        "255.255.255.255.in-addr.arpa"
        "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa"
        "hello.invalid"
        "hello.alt"
        "hello.onion"
    )

    for name in "${FILTERED_NAMES[@]}"; do
        (! run host "$name")
        grep -qF "NXDOMAIN" "$RUN_OUT"
    done

    # Follow-up
    # Issue: https://github.com/systemd/systemd/issues/22401
    # PR: https://github.com/systemd/systemd/pull/22414
    run dig +noall +authority +comments SRV .
    grep -qF "status: NOERROR" "$RUN_OUT"
    grep -qE "IN\s+SOA\s+ns1\.unsigned\.test\." "$RUN_OUT"
}

testcase_08_resolved() {
    run resolvectl query -t SVCB svcb.test
    grep -qF 'alpn="dot"' "$RUN_OUT"
    grep -qF "ipv4hint=10.0.0.1" "$RUN_OUT"

    run resolvectl query -t HTTPS https.test
    grep -qF 'alpn="h2,h3"' "$RUN_OUT"

    : "--- ZONE: unsigned.test. ---"
    run dig @ns1.unsigned.test +short unsigned.test A unsigned.test AAAA
    grep -qF "10.0.0.101" "$RUN_OUT"
    grep -qF "fd00:dead:beef:cafe::101" "$RUN_OUT"
    run resolvectl query unsigned.test
    grep -qF "10.0.0.10" "$RUN_OUT"
    grep -qF "fd00:dead:beef:cafe::101" "$RUN_OUT"
    grep -qF "authenticated: no" "$RUN_OUT"
    run dig @ns1.unsigned.test +short MX unsigned.test
    grep -qF "15 mail.unsigned.test." "$RUN_OUT"
    run resolvectl query --legend=no -t MX unsigned.test
    grep -qF "unsigned.test IN MX 15 mail.unsigned.test" "$RUN_OUT"
    run dig @ns1.unsigned.test +noall +comments unsigned.test CNAME
    grep -qF "status: NOERROR" "$RUN_OUT"

    : "--- ZONE: signed.test (static DNSSEC) ---"
    # Check the trust chain (with and without systemd-resolved in between
    # Issue: https://github.com/systemd/systemd/issues/22002
    # PR: https://github.com/systemd/systemd/pull/23289
    run_delv @ns1.unsigned.test signed.test
    grep -qF "; fully validated" "$RUN_OUT"
    run_delv signed.test
    grep -qF "; fully validated" "$RUN_OUT"

    for addr in "${DNS_ADDRESSES[@]}"; do
        run_delv "@$addr" -t A mail.signed.test
        grep -qF "; fully validated" "$RUN_OUT"
        run_delv "@$addr" -t AAAA mail.signed.test
        grep -qF "; fully validated" "$RUN_OUT"
    done
    run resolvectl query mail.signed.test
    grep -qF "10.0.0.11" "$RUN_OUT"
    grep -qF "fd00:dead:beef:cafe::11" "$RUN_OUT"
    grep -qF "authenticated: yes" "$RUN_OUT"

    run dig +nostats signed.test
    grep -qF "10.0.0.10" "$RUN_OUT"
    grep -q "flags:[^;]* ad" "$RUN_OUT"
    run dig +nostats +cd signed.test
    grep -qF "10.0.0.10" "$RUN_OUT"
    grep -q "flags:[^;]* cd" "$RUN_OUT"
    grep -qv "flags:[^;]* ad" "$RUN_OUT"
    run dig +nostats +do signed.test
    grep -qF "10.0.0.10" "$RUN_OUT"
    grep -q "flags:[^;]* ad" "$RUN_OUT"
    grep -qv "flags:[^;]* cd" "$RUN_OUT"
    run resolvectl query signed.test
    grep -qF "signed.test: 10.0.0.10" "$RUN_OUT"
    grep -qF "authenticated: yes" "$RUN_OUT"
    (! run resolvectl --raw query localhost)
    grep -qF -- "--raw may only be combined with --type= or dns: URIs." "$RUN_OUT"
    resolvectl --raw=packet query --type=A signed.test >"$RUN_OUT"
    test -s "$RUN_OUT"
    run dig @ns1.unsigned.test +short MX signed.test
    grep -qF "10 mail.signed.test." "$RUN_OUT"
    run resolvectl query --legend=no -t MX signed.test
    grep -qF "signed.test IN MX 10 mail.signed.test" "$RUN_OUT"
    # Check a non-existent domain
    run dig +dnssec this.does.not.exist.signed.test
    grep -qF "status: NXDOMAIN" "$RUN_OUT"
    # Check a wildcard record
    run resolvectl query -t TXT this.should.be.authenticated.wild.signed.test
    grep -qF 'this.should.be.authenticated.wild.signed.test IN TXT "this is a wildcard"' "$RUN_OUT"
    grep -qF "authenticated: yes" "$RUN_OUT"
    # Check SRV support
    run resolvectl service _mysvc._tcp signed.test
    grep -qF "myservice.signed.test:1234" "$RUN_OUT"
    (! grep -qF "This is TXT for myservice" "$RUN_OUT")
    grep -qF "10.0.0.20" "$RUN_OUT"
    grep -qF "fd00:dead:beef:cafe::17" "$RUN_OUT"
    grep -qF "authenticated: yes" "$RUN_OUT"
    run resolvectl service "" _mysvc._tcp signed.test
    grep -qF "myservice.signed.test:1234" "$RUN_OUT"
    grep -qF "This is TXT for myservice" "$RUN_OUT"

    # Test service resolve over Varlink
    run varlinkctl call /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.ResolveService '{"name":"","type":"_mysvc._tcp","domain":"signed.test"}'
    grep -qF '"services":[{"priority":10,"weight":5,"port":1234,"hostname":"myservice.signed.test","canonicalName":"myservice.signed.test","addresses":[{"ifindex":' "$RUN_OUT"
    grep -qF '"family":10,"address":[253,0,222,173,190,239,202,254,0,0,0,0,0,0,0,23]' "$RUN_OUT"
    grep -qF '"family":2,"address":[10,0,0,20]' "$RUN_OUT"
    grep -qF '}]}],"txt":["This is TXT for myservice"],"canonical":{"name":null,"type":"_mysvc._tcp","domain":"signed.test"},"flags":' "$RUN_OUT"

    # without name
    run varlinkctl call /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.ResolveService '{"type":"_mysvc._tcp","domain":"signed.test"}'
    # A full service name in domain also works with explicitly null name and type.
    run varlinkctl call /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.ResolveService \
        '{"name":null,"type":null,"domain":"_mysvc._tcp.signed.test"}'
    jq -e 'any(.services[]; .hostname == "myservice.signed.test" and .port == 1234)' "$RUN_OUT"
    # without txt (SD_RESOLVE_NO_TXT)
    run varlinkctl call /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.ResolveService '{"type":"_mysvc._tcp","domain":"signed.test","flags":64}'
    (! grep -qF '"txt"' "$RUN_OUT")
    # without address (SD_RESOLVE_NO_ADDRESS)
    run varlinkctl call /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.ResolveService '{"type":"_mysvc._tcp","domain":"signed.test","flags":128}'
    (! grep -qF '"addresses"' "$RUN_OUT")
    # without txt and address
    run varlinkctl call /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.ResolveService '{"type":"_mysvc._tcp","domain":"signed.test","flags":192}'
    (! grep -qF '"txt"' "$RUN_OUT")
    (! grep -qF '"addresses"' "$RUN_OUT")

    (! run resolvectl service _invalidsvc._udp signed.test)
    grep -qE "invalidservice\.signed\.test' not found" "$RUN_OUT"
    run resolvectl service _untrustedsvc._udp signed.test
    grep -qF "myservice.untrusted.test:1111" "$RUN_OUT"
    grep -qF "10.0.0.123" "$RUN_OUT"
    grep -qF "fd00:dead:beef:cafe::123" "$RUN_OUT"
    grep -qF "authenticated: yes" "$RUN_OUT"
    # Check OPENPGPKEY support
    run_delv -t OPENPGPKEY 5a786cdc59c161cdafd818143705026636962198c66ed4c5b3da321e._openpgpkey.signed.test
    grep -qF "; fully validated" "$RUN_OUT"
    run resolvectl openpgp mr.smith@signed.test
    grep -qF "5a786cdc59c161cdafd818143705026636962198c66ed4c5b3da321e._openpgpkey.signed.test" "$RUN_OUT"
    grep -qF "authenticated: yes" "$RUN_OUT"
    run resolvectl openpgp mr.smith@signed.test --json=short
    grep -qF '"key":{"class":1,"type":61,"name":"5a786cdc59c161cdafd818143705026636962198c66ed4c5b3da321e._openpgpkey.signed.test"}' "$RUN_OUT"
    grep -qF '"data":"' "$RUN_OUT"
    (! run resolvectl openpgp mr.smith@untrusted.test --json=short)
    grep -qF "Refusing to output unauthenticated DNS records that require authentication in JSON format." "$RUN_OUT"
    run resolvectl openpgp mr.smith@signed.test --json=short --type=OPENPGPKEY
    grep -qF '"key":{"class":1,"type":61,"name":"5a786cdc59c161cdafd818143705026636962198c66ed4c5b3da321e._openpgpkey.signed.test"}' "$RUN_OUT"
    grep -qF '"data":"' "$RUN_OUT"
    (! run resolvectl openpgp mr.smith@signed.test --json=short --type=A)
    grep -qF -- "The openpgp command may only be combined with --type=OPENPGPKEY." "$RUN_OUT"
    (! run resolvectl openpgp nobody@signed.test)
    grep -qF "6382b3cc881412b77bfcaeed026001c00d9e3025e66c20f6e7e92f07._openpgpkey.signed.test" "$RUN_OUT"
    (! grep -qF "efc75004" "$RUN_OUT")
    (! run resolvectl openpgp nobody@signed.test --json=short)
    grep -qF "6382b3cc881412b77bfcaeed026001c00d9e3025e66c20f6e7e92f07._openpgpkey.signed.test" "$RUN_OUT"
    (! grep -qF "efc75004" "$RUN_OUT")
    (! run resolvectl tlsa tcp)
    grep -qF -- "The tlsa command requires at least one domain." "$RUN_OUT"
    (! run resolvectl tlsa signed.test:invalid --json=short)
    grep -qF 'Invalid port "invalid".' "$RUN_OUT"
    (! run resolvectl tlsa signed.test --json=short --type=A)
    grep -qF -- "The tlsa command may only be combined with --type=TLSA." "$RUN_OUT"
    # Check zone transfers (AXFR/IXFR)
    # Note: since resolved doesn't support zone transfers, let's just make sure it
    #       simply refuses such requests without choking on them
    # See: https://github.com/systemd/systemd/pull/30809#issuecomment-1880102804
    run dig @ns1.unsigned.test AXFR signed.test
    grep -qE "SOA\s+ns1.unsigned.test. root.unsigned.test." "$RUN_OUT"
    run dig AXFR signed.test
    grep -qF "; Transfer failed" "$RUN_OUT"
    run dig @ns1.unsigned.test IXFR=43 signed.test
    grep -qE "SOA\s+ns1.unsigned.test. root.unsigned.test." "$RUN_OUT"
    run dig IXFR=43 signed.test
    grep -qF "; Transfer failed" "$RUN_OUT"

    # DNSSEC validation with multiple records of the same type for the same name
    # Issue: https://github.com/systemd/systemd/issues/22002
    # PR: https://github.com/systemd/systemd/pull/23289
    check_domain() {
        local domain="${1:?}"
        local record="${2:?}"
        local message="${3:?}"
        local addr

        for addr in "${DNS_ADDRESSES[@]}"; do
            run_delv "@$addr" -t "$record" "$domain"
            grep -qF "$message" "$RUN_OUT"
        done

        run_delv -t "$record" "$domain"
        grep -qF "$message" "$RUN_OUT"

        run resolvectl query "$domain"
        grep -qF "authenticated: yes" "$RUN_OUT"
    }

    check_domain "dupe.signed.test"       "A"    "; fully validated"
    check_domain "dupe.signed.test"       "AAAA" "; negative response, fully validated"
    check_domain "dupe-ipv6.signed.test"  "AAAA" "; fully validated"
    check_domain "dupe-ipv6.signed.test"  "A"    "; negative response, fully validated"
    check_domain "dupe-mixed.signed.test" "A"    "; fully validated"
    check_domain "dupe-mixed.signed.test" "AAAA" "; fully validated"

    # Test resolution of CNAME chains
    TIMESTAMP=$(date '+%F %T')
    run resolvectl query -t A cname-chain.signed.test
    grep -qF "follow14.final.signed.test IN A 10.0.0.14" "$RUN_OUT"
    grep -qF "authenticated: yes" "$RUN_OUT"

    monitor_check_rr "$TIMESTAMP" "follow10.so.close.signed.test IN CNAME follow11.yet.so.far.signed.test"
    monitor_check_rr "$TIMESTAMP" "follow11.yet.so.far.signed.test IN CNAME follow12.getting.hot.signed.test"
    monitor_check_rr "$TIMESTAMP" "follow12.getting.hot.signed.test IN CNAME follow13.almost.final.signed.test"
    monitor_check_rr "$TIMESTAMP" "follow13.almost.final.signed.test IN CNAME follow14.final.signed.test"
    monitor_check_rr "$TIMESTAMP" "follow14.final.signed.test IN A 10.0.0.14"

    # Non-existing RR + CNAME chain
    #run dig +dnssec AAAA cname-chain.signed.test
    #grep -qF "status: NOERROR" "$RUN_OUT"
    #grep -qE "^follow14\.final\.signed\.test\..+IN\s+NSEC\s+" "$RUN_OUT"


    : "--- ZONE: onlinesign.test (dynamic DNSSEC) ---"
    # Check the trust chain (with and without systemd-resolved in between
    # Issue: https://github.com/systemd/systemd/issues/22002
    # PR: https://github.com/systemd/systemd/pull/23289
    run_delv @ns1.unsigned.test sub.onlinesign.test
    grep -qF "; fully validated" "$RUN_OUT"
    run_delv sub.onlinesign.test
    grep -qF "; fully validated" "$RUN_OUT"

    run dig +short sub.onlinesign.test
    grep -qF "10.0.0.133" "$RUN_OUT"
    run resolvectl query sub.onlinesign.test
    grep -qF "sub.onlinesign.test: 10.0.0.133" "$RUN_OUT"
    grep -qF "authenticated: yes" "$RUN_OUT"
    run dig @ns1.unsigned.test +short TXT onlinesign.test
    grep -qF '"hello from onlinesign"' "$RUN_OUT"
    run resolvectl query --legend=no -t TXT onlinesign.test
    grep -qF 'onlinesign.test IN TXT "hello from onlinesign"' "$RUN_OUT"

    for addr in "${DNS_ADDRESSES[@]}"; do
        run_delv "@$addr" -t A dual.onlinesign.test
        grep -qF "10.0.0.135" "$RUN_OUT"
        run_delv "@$addr" -t AAAA dual.onlinesign.test
        grep -qF "fd00:dead:beef:cafe::135" "$RUN_OUT"
        run_delv "@$addr" -t ANY ipv6.onlinesign.test
        grep -qF "fd00:dead:beef:cafe::136" "$RUN_OUT"
    done
    run resolvectl query dual.onlinesign.test
    grep -qF "10.0.0.135" "$RUN_OUT"
    grep -qF "fd00:dead:beef:cafe::135" "$RUN_OUT"
    grep -qF "authenticated: yes" "$RUN_OUT"
    run resolvectl query ipv6.onlinesign.test
    grep -qF "fd00:dead:beef:cafe::136" "$RUN_OUT"
    grep -qF "authenticated: yes" "$RUN_OUT"

    # Check a non-existent domain
    # Note: mod-onlinesign utilizes Minimally Covering NSEC Records, hence the
    #       different response than with "standard" DNSSEC
    run dig +dnssec this.does.not.exist.onlinesign.test
    grep -qF "status: NOERROR" "$RUN_OUT"
    grep -qF "NSEC \\000.this.does.not.exist.onlinesign.test." "$RUN_OUT"
    # Check a wildcard record
    run resolvectl query -t TXT this.should.be.authenticated.wild.onlinesign.test
    grep -qF 'this.should.be.authenticated.wild.onlinesign.test IN TXT "this is an onlinesign wildcard"' "$RUN_OUT"
    grep -qF "authenticated: yes" "$RUN_OUT"

    # Resolve via dbus method
    TIMESTAMP=$(date '+%F %T')
    run busctl call org.freedesktop.resolve1 /org/freedesktop/resolve1 org.freedesktop.resolve1.Manager ResolveHostname 'isit' 0 secondsub.onlinesign.test 0 0
    grep -qF '10 0 0 134 "secondsub.onlinesign.test"' "$RUN_OUT"
    monitor_check_rr "$TIMESTAMP" "secondsub.onlinesign.test IN A 10.0.0.134"


    : "--- ZONE: untrusted.test (DNSSEC without propagated DS records) ---"
    # Issue: https://github.com/systemd/systemd/issues/23955
    # FIXME
    resolvectl flush-caches
    #run dig +short untrusted.test A untrusted.test AAAA
    #grep -qF "10.0.0.121" "$RUN_OUT"
    #grep -qF "fd00:dead:beef:cafe::121" "$RUN_OUT"
    run resolvectl query untrusted.test
    grep -qF "untrusted.test:" "$RUN_OUT"
    grep -qF "10.0.0.121" "$RUN_OUT"
    grep -qF "fd00:dead:beef:cafe::121" "$RUN_OUT"
    grep -qF "authenticated: no" "$RUN_OUT"
    run resolvectl service _mysvc._tcp untrusted.test
    grep -qF "myservice.untrusted.test:1234" "$RUN_OUT"
    grep -qF "10.0.0.123" "$RUN_OUT"
    grep -qF "fd00:dead:beef:cafe::123" "$RUN_OUT"

    # Issue: https://github.com/systemd/systemd/issues/19472
    # 1) Query for a non-existing RR should return NOERROR + NSEC (?), not NXDOMAIN
    # FIXME: re-enable once the issue is resolved
    #run dig +dnssec AAAA untrusted.test
    #grep -qF "status: NOERROR" "$RUN_OUT"
    #grep -qE "^untrusted\.test\..+IN\s+NSEC\s+" "$RUN_OUT"
    ## 2) Query for a non-existing name should return NXDOMAIN, not SERVFAIL
    #run dig +dnssec this.does.not.exist.untrusted.test
    #grep -qF "status: NXDOMAIN" "$RUN_OUT"

    : "--- ZONE: forwarded.test (queries forwarded to our dummy test server) ---"
    JOURNAL_CURSOR="$(mktemp)"
    journalctl -n0 -q --cursor-file="$JOURNAL_CURSOR"

    # See "test-resolved-dummy-server.c" for the server part
    (! run resolvectl query nope.forwarded.test)
    grep -qF "nope.forwarded.test" "$RUN_OUT"
    grep -qF "not found" "$RUN_OUT"
    (! run resolvectl --json=short query -t A nope.forwarded.test)
    jq -e '.name == "nope.forwarded.test" and .error == "io.systemd.Resolve.DNSError" and .rcode == 3 and .queryString == "nope.forwarded.test"' "$RUN_OUT"

    # SERVFAIL + EDE code 6: DNSSEC Bogus
    (! run resolvectl query edns-bogus-dnssec.forwarded.test)
    grep -qE "^edns-bogus-dnssec.forwarded.test:.+: upstream-failure \(DNSSEC Bogus\)" "$RUN_OUT"
    (! run resolvectl --json=short query -t A edns-bogus-dnssec.forwarded.test)
    jq -e '.name == "edns-bogus-dnssec.forwarded.test" and .error == "io.systemd.Resolve.DNSSECValidationFailed" and .result == "upstream-failure" and .extendedDNSErrorCode == 6' "$RUN_OUT"
    # Same thing, but over Varlink
    (! run varlinkctl call /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.ResolveHostname '{"name" : "edns-bogus-dnssec.forwarded.test"}')
    grep -qF "io.systemd.Resolve.DNSSECValidationFailed" "$RUN_OUT"
    grep -qF '{"result":"upstream-failure","extendedDNSErrorCode":6}' "$RUN_OUT"
    journalctl --sync
    journalctl -u systemd-resolved.service --cursor-file="$JOURNAL_CURSOR" --grep "Server returned error: SERVFAIL \(DNSSEC Bogus\). Lookup failed."

    # SERVFAIL + EDE code 16: Censored + extra text
    (! run resolvectl query edns-extra-text.forwarded.test)
    grep -qE "^edns-extra-text.forwarded.test.+: SERVFAIL \(Censored: Nothing to see here!\)" "$RUN_OUT"
    (! run resolvectl --json=short query -t A edns-extra-text.forwarded.test)
    jq -e '.name == "edns-extra-text.forwarded.test" and .error == "io.systemd.Resolve.DNSError" and .rcode == 2 and .extendedDNSErrorCode == 16 and .extendedDNSErrorMessage == "Nothing to see here!" and .queryString == "edns-extra-text.forwarded.test"' "$RUN_OUT"
    (! run varlinkctl call /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.ResolveHostname '{"name" : "edns-extra-text.forwarded.test"}')
    grep -qF "io.systemd.Resolve.DNSError" "$RUN_OUT"
    grep -qF '{"rcode":2,"extendedDNSErrorCode":16,"extendedDNSErrorMessage":"Nothing to see here!","queryString":"edns-extra-text.forwarded.test"}' "$RUN_OUT"
    journalctl --sync
    journalctl -u systemd-resolved.service --cursor-file="$JOURNAL_CURSOR" --grep "Server returned error: SERVFAIL \(Censored: Nothing to see here!\)"

    # SERVFAIL + EDE code 0: Other + extra text
    (! run resolvectl query edns-code-zero.forwarded.test)
    grep -qE "^edns-code-zero.forwarded.test:.+: SERVFAIL \(Other: 🐱\)" "$RUN_OUT"
    (! run varlinkctl call /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.ResolveHostname '{"name" : "edns-code-zero.forwarded.test"}')
    grep -qF "io.systemd.Resolve.DNSError" "$RUN_OUT"
    grep -qF '{"rcode":2,"extendedDNSErrorCode":0,"extendedDNSErrorMessage":"🐱","queryString":"edns-code-zero.forwarded.test"}' "$RUN_OUT"
    journalctl --sync
    journalctl -u systemd-resolved.service --cursor-file="$JOURNAL_CURSOR" --grep "Server returned error: SERVFAIL \(Other: 🐱\)"

    # SERVFAIL + invalid EDE code
    (! run resolvectl query edns-invalid-code.forwarded.test)
    grep -qE "^edns-invalid-code.forwarded.test:.+: SERVFAIL \([0-9]+\)" "$RUN_OUT"
    (! run varlinkctl call /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.ResolveHostname '{"name" : "edns-invalid-code.forwarded.test"}')
    grep -qF "io.systemd.Resolve.DNSError" "$RUN_OUT"
    grep -qE '{"rcode":2,"extendedDNSErrorCode":[0-9]+,"queryString":"edns-invalid-code.forwarded.test"}' "$RUN_OUT"
    journalctl --sync
    journalctl -u systemd-resolved.service --cursor-file="$JOURNAL_CURSOR" --grep "Server returned error: SERVFAIL \(\d+\)"

    # SERVFAIL + invalid EDE code + extra text
    (! run resolvectl query edns-invalid-code-with-extra-text.forwarded.test)
    grep -qE '^edns-invalid-code-with-extra-text.forwarded.test:.+: SERVFAIL \([0-9]+: Hello \[#\]\$%~ World\)' "$RUN_OUT"
    (! run varlinkctl call /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.ResolveHostname '{"name" : "edns-invalid-code-with-extra-text.forwarded.test"}')
    grep -qF "io.systemd.Resolve.DNSError" "$RUN_OUT"
    grep -qE '{"rcode":2,"extendedDNSErrorCode":[0-9]+,"extendedDNSErrorMessage":"Hello \[#\]\$%~ World","queryString":"edns-invalid-code-with-extra-text.forwarded.test"}' "$RUN_OUT"
    journalctl --sync
    journalctl -u systemd-resolved.service --cursor-file="$JOURNAL_CURSOR" --grep "Server returned error: SERVFAIL \(\d+: Hello \[\#\]\\$%~ World\)"
}

testcase_09_resolvectl_showcache() {
    # Cleanup
    # shellcheck disable=SC2317,SC2329
    cleanup() {
        rm -f /run/systemd/resolved.conf.d/90-resolved.conf
        rm -f /run/systemd/network/10-dns2.netdev
        rm -f /run/systemd/network/10-dns2.network
        networkctl reload
        systemctl reload systemd-resolved.service
        resolvectl revert dns0
    }

    trap cleanup RETURN

    ### Test resolvectl show-cache
    run resolvectl show-cache
    run resolvectl show-cache --json=short
    run resolvectl show-cache --json=pretty

    # Use resolvectl show-cache to check that reloding resolved updates scope
    # DNSSEC and DNSOverTLS modes.
    {
        echo "[NetDev]"
        echo "Name=dns2"
        echo "Kind=dummy"
    } >/run/systemd/network/10-dns2.netdev
    {
        echo "[Match]"
        echo "Name=dns2"
        echo "[Network]"
        echo "IPv6AcceptRA=no"
        echo "Address=10.123.0.1/24"
        echo "DNS=10.0.0.1"
    } >/run/systemd/network/10-dns2.network
    networkctl reload
    networkctl reconfigure dns2
    /usr/lib/systemd/systemd-networkd-wait-online --timeout=60 --dns --interface=dns2

    mkdir -p /run/systemd/resolved.conf.d/
    {
        echo "[Resolve]"
        echo "DNSSEC=no"
        echo "DNSOverTLS=no"
    } >/run/systemd/resolved.conf.d/90-resolved.conf
    systemctl reload systemd-resolved.service

    test "$(resolvectl show-cache --json=short | jq -rc '.[] | select(.ifname == "dns2" and .protocol == "dns") | .dnssec')" == 'no'
    test "$(resolvectl show-cache --json=short | jq -rc '.[] | select(.ifname == "dns2" and .protocol == "dns") | .dnsOverTLS')" == 'no'

    {
        echo "[Resolve]"
        echo "DNSSEC=allow-downgrade"
        echo "DNSOverTLS=opportunistic"
    } >/run/systemd/resolved.conf.d/90-resolved.conf
    systemctl reload systemd-resolved.service

    test "$(resolvectl show-cache --json=short | jq -rc '.[] | select(.ifname == "dns2" and .protocol == "dns") | .dnssec')" == 'allow-downgrade'
    test "$(resolvectl show-cache --json=short | jq -rc '.[] | select(.ifname == "dns2" and .protocol == "dns") | .dnsOverTLS')" == 'opportunistic'
}

testcase_10_resolvectl_json() {
    local expected_pid has_cgroup_id=false expect_peer_pidfd=false since_ts status_json tcp_id udp_id

    # Cleanup
    # shellcheck disable=SC2317,SC2329
    cleanup() {
        rm -f /run/test-monitor-client.pid /run/systemd/resolved.conf.d/{90-fallback,90-monitor}.conf
        systemctl reload systemd-resolved.service
        resolvectl revert dns0
    }

    trap cleanup RETURN ERR

    if systemd-analyze compare-versions "$(uname -r)" ge 6.13; then
        has_cgroup_id=true
    fi

    if systemd-analyze compare-versions "$(uname -r)" ge 6.5; then
        expect_peer_pidfd=true
    fi

    {
        echo "[Resolve]"
        echo "DNSStubListenerExtra=udp:127.0.0.155:9953"
    } >/run/systemd/resolved.conf.d/90-monitor.conf
    systemctl reload systemd-resolved.service

    since_ts="$(date '+%F %T.%N')"
    systemd-run --unit=resolved-monitor-client --collect --wait --expand-environment=no \
        sh -c 'echo $$ >/run/test-monitor-client.pid; exec resolvectl query unsigned.test'
    expected_pid="$(</run/test-monitor-client.pid)"
    # Parse the query ID from dig's reply. Newer dig versions support
    # +qid=12345, but CentOS 9's dig does not. Consider using +qid
    # once the CentOS 9 suite is dropped.
    udp_id="$(dig @127.0.0.155 -p 9953 unsigned.test. A |
        sed -nE 's/^;; ->>HEADER<<-.* id: ([0-9]+)[[:space:]]*$/\1/p')"
    tcp_id="$(dig +tcp @127.0.0.53 unsigned.test. A |
        sed -nE 's/^;; ->>HEADER<<-.* id: ([0-9]+)[[:space:]]*$/\1/p')"
    [[ "$udp_id" =~ ^[0-9]+$ ]]
    [[ "$tcp_id" =~ ^[0-9]+$ ]]
    busctl call org.freedesktop.resolve1 /org/freedesktop/resolve1 \
        org.freedesktop.resolve1.Manager ResolveService isssit 0 '' _mysvc._tcp signed.test 0 0

    # Issue: https://github.com/systemd/systemd/issues/29580 (part #1)
    dig @127.0.0.54 signed.test

    monitor_check_rr "$since_ts" '[[:space:]]signed[.]test IN A 10[.]0[.]0[.]10$'
    (
        set +o pipefail
        timeout -v 30s journalctl -p info -o cat _SYSTEMD_UNIT=resolvectl-monitor-json.service --since "$since_ts" -f |
            jq -ne 'first(inputs | select(
                any(.question[]?; .name == "signed.test") and
                .client.transport == "stub_udp" and
                .client.listenerAddress == [127, 0, 0, 54] and
                .client.listenerPort == 53) | true) // false' >/dev/null
    )

    systemctl stop resolvectl-monitor.service
    systemctl stop resolvectl-monitor-json.service

    # Issue: https://github.com/systemd/systemd/issues/29580 (part #2)
    #
    # Check for any warnings regarding malformed messages
    (! journalctl -u resolvectl-monitor.service -u reseolvectl-monitor-json.service -p warning --grep malformed)
    # Verify that all queries recorded by `resolvectl monitor --json` produced a valid JSON
    # with expected fields
    journalctl -p info -o cat _SYSTEMD_UNIT="resolvectl-monitor-json.service" | while read -r line; do
        # Check that both "question" and "answer" fields are arrays
        #
        # The expression is slightly more complicated due to the fact that the "answer" field is optional,
        # so we need to select it only if it's present, otherwise the type == "array" check would fail
        echo "$line" | jq -e '[. | .question, (select(has("answer")) | .answer) | type == "array"] | all'
    done

    journalctl -p info -o cat _SYSTEMD_UNIT="resolvectl-monitor-json.service" --since "$since_ts" |
        jq -e -s --argjson pid "$expected_pid" --argjson expect_peer_pidfd "$expect_peer_pidfd" --argjson has_cg "$has_cgroup_id" \
            --argjson udp_id "$udp_id" --argjson tcp_id "$tcp_id" '
            2 as $AF_INET |
            any(.[];
                any(.question[]?; .name == "unsigned.test") and
                .client.transport == "varlink" and
                .client.pid.pid == $pid and
                .client.uid == 0 and
                (($expect_peer_pidfd | not) or (
                    (($has_cg | not) or .client.controlGroupId > 0) and
                    .client.controlGroup == "/system.slice/resolved-monitor-client.service" and
                    .client.commandLine == ["resolvectl", "query", "unsigned.test"]))) and
            any(.[];
                any(.question[]?; .name == "unsigned.test") and
                .state == "success" and
                .client.transport == "stub_udp" and
                .client.family == $AF_INET and
                .client.address == [127, 0, 0, 1] and
                .client.port > 0 and
                .client.listenerAddress == [127, 0, 0, 155] and
                .client.listenerPort == 9953 and
                .client.dnsPacketId == $udp_id) and
            any(.[];
                any(.question[]?; .name == "unsigned.test") and
                .state == "success" and
                .client.transport == "stub_tcp" and
                .client.family == $AF_INET and
                .client.address == [127, 0, 0, 1] and
                .client.port > 0 and
                .client.listenerAddress == [127, 0, 0, 53] and
                .client.listenerPort == 53 and
                .client.dnsPacketId == $tcp_id) and
            any(.[];
                any(.question[]?;
                    .name == "myservice.signed.test" and (.type == 1 or .type == 28)) and
                .state == "success" and
                .client == {"transport": "dbus"}) and
            any(.[];
                any(.question[]?; .name == "signed.test") and
                .client.transport == "stub_udp" and
                .client.listenerAddress == [127, 0, 0, 54] and
                .client.listenerPort == 53)'

    journalctl -p info -o cat _SYSTEMD_UNIT="resolvectl-monitor.service" --since "$since_ts" |
        grep -F "O: varlink pid=${expected_pid} uid=0" >/dev/null
    if "$expect_peer_pidfd"; then
        journalctl -p info -o cat _SYSTEMD_UNIT="resolvectl-monitor.service" --since "$since_ts" |
            grep -F "O: varlink pid=${expected_pid} uid=0 cgroup=/system.slice/resolved-monitor-client.service" >/dev/null
    fi
    journalctl -p info -o cat _SYSTEMD_UNIT="resolvectl-monitor.service" --since "$since_ts" | grep "O: stub_udp 127.0.0.1:" >/dev/null
    journalctl -p info -o cat _SYSTEMD_UNIT="resolvectl-monitor.service" --since "$since_ts" | grep "O: stub_tcp 127.0.0.1:" >/dev/null

    # Test some global-only settings.
    mkdir -p /run/systemd/resolved.conf.d
    {
        echo "[Resolve]"
        echo "FallbackDNS=10.0.0.1 10.0.0.2"
    } >/run/systemd/resolved.conf.d/90-fallback.conf
    systemctl reload systemd-resolved

    status_json="$(mktemp)"
    resolvectl --json=short >"$status_json"

    # Delegates field should be empty when no delegates are configured.
    (! jq -rce '.[] | select(.delegate != null)' "$status_json")

    # Test that some links are present.
    jq -rce '.[] | select(.ifname == "dns0")' "$status_json"

    # Test some global-specific configuration.
    assert_eq \
        "$(jq -rc '.[] | select(.ifindex == null and .delegate == null) | [ .fallbackServers[] | .addressString ]' "$status_json")" \
        '["10.0.0.1","10.0.0.2"]'
    assert_eq \
        "$(jq -rc '.[] | select(.ifindex == null and .delegate == null) | .resolvConfMode' "$status_json")" \
        'stub'

    # Test link status.
    resolvectl dns dns0 '1.2.3.4'
    resolvectl domain dns0 'foo'
    resolvectl default-route dns0 'false'
    resolvectl llmnr dns0 'no'
    resolvectl mdns dns0 'no'
    resolvectl dnsovertls dns0 'opportunistic'
    resolvectl dnssec dns0 'yes'
    resolvectl nta dns0 'bar'

    resolvectl --json=short status dns0  >"$status_json"

    assert_eq "$(resolvectl --json=short dns dns0 | jq -rc '.[0].servers | .[0].addressString')" '1.2.3.4'
    assert_eq "$(jq -rc '.[0].servers | .[0].addressString' "$status_json")" '1.2.3.4'

    assert_eq "$(resolvectl --json=short domain dns0 | jq -rc '.[0].searchDomains| .[0].name')" 'foo'
    assert_eq "$(jq -rc '.[0].searchDomains | .[0].name' "$status_json")" 'foo'

    assert_eq "$(resolvectl --json=short default-route dns0 | jq -rc '.[0].defaultRoute')" 'false'
    assert_eq "$(jq -rc '.[0].defaultRoute' "$status_json")" 'false'

    assert_eq "$(resolvectl --json=short llmnr dns0 | jq -rc '.[0].llmnr')" 'no'
    assert_eq "$(jq -rc '.[0].llmnr' "$status_json")" 'no'

    assert_eq "$(resolvectl --json=short mdns dns0 | jq -rc '.[0].mDNS')" 'no'
    assert_eq "$(jq -rc '.[0].mDNS' "$status_json")" 'no'

    assert_eq "$(resolvectl --json=short dnsovertls dns0 | jq -rc '.[0].dnsOverTLS')" 'opportunistic'
    assert_eq "$(jq -rc '.[0].dnsOverTLS' "$status_json")" 'opportunistic'

    assert_eq "$(resolvectl --json=short dnssec dns0 | jq -rc '.[0].dnssec')" 'yes'
    assert_eq "$(jq -rc '.[0].dnssec' "$status_json")" 'yes'

    assert_eq "$(resolvectl --json=short nta dns0 | jq -rc '.[0].negativeTrustAnchors | .[0]')" 'bar'
    assert_eq "$(jq -rc '.[0].negativeTrustAnchors | .[0]' "$status_json")" 'bar'

    # Test that currentServer is non-empty.
    jq -rce '.[0].currentServer' "$status_json"
}

# Test serve stale feature and NFTSet= if nftables is installed
testcase_11_nft() {
    if ! command -v nft >/dev/null; then
        echo "nftables is not installed. Skipped serve stale feature tests."
        return 0
    fi

    ### Test without serve stale feature ###
    NFT_FILTER_NAME=dns_port_filter

    drop_dns_outbound_traffic() {
        nft add table inet $NFT_FILTER_NAME
        nft add chain inet $NFT_FILTER_NAME output \{ type filter hook output priority 0 \; \}
        nft add rule inet $NFT_FILTER_NAME output ip daddr 10.0.0.1 udp dport 53 drop
        nft add rule inet $NFT_FILTER_NAME output ip daddr 10.0.0.1 tcp dport 53 drop
        nft add rule inet $NFT_FILTER_NAME output ip6 daddr fd00:dead:beef:cafe::1 udp dport 53 drop
        nft add rule inet $NFT_FILTER_NAME output ip6 daddr fd00:dead:beef:cafe::1 tcp dport 53 drop
    }

    run dig stale1.unsigned.test -t A
    grep -qE "NOERROR" "$RUN_OUT"
    sleep 2
    drop_dns_outbound_traffic
    set +e
    # Make sure we give sd-resolved enough time to timeout (5-10s) before giving up
    # See: https://github.com/systemd/systemd/issues/31639#issuecomment-2009152617
    run dig +tries=1 +timeout=15 stale1.unsigned.test -t A
    set -eux
    grep -qE "no servers could be reached" "$RUN_OUT"
    nft flush ruleset

    ### Test TIMEOUT with serve stale feature ###

    mkdir -p /run/systemd/resolved.conf.d
    {
        echo "[Resolve]"
        echo "StaleRetentionSec=1d"
    } >/run/systemd/resolved.conf.d/10-test.conf
    systemctl reload systemd-resolved.service

    run dig stale1.unsigned.test -t A
    grep -qE "NOERROR" "$RUN_OUT"
    sleep 2
    drop_dns_outbound_traffic
    # Make sure we give sd-resolved enough time to timeout (5-10s) and serve the stale data (see above)
    run dig +tries=1 +timeout=15 stale1.unsigned.test -t A
    grep -qE "NOERROR" "$RUN_OUT"
    grep -qE "10.0.0.112" "$RUN_OUT"

    nft flush ruleset

    ### Test NXDOMAIN with serve stale feature ###
    # NXDOMAIN response should replace the cache with NXDOMAIN response
    run dig stale1.unsigned.test -t A
    grep -qE "NOERROR" "$RUN_OUT"
    # Delete stale1 record from zone
    knotc zone-begin unsigned.test
    knotc zone-unset unsigned.test stale1 A
    knotc zone-commit unsigned.test
    knotc reload
    sleep 2
    run dig stale1.unsigned.test -t A
    grep -qE "NXDOMAIN" "$RUN_OUT"

    nft flush ruleset
}

# Test resolvectl show-server-state
testcase_12_resolvectl2() {
    # Cleanup
    # shellcheck disable=SC2317,SC2329
    cleanup() {
        rm -f /run/systemd/resolved.conf.d/90-reload.conf
        systemctl reload systemd-resolved.service
        resolvectl revert dns0
    }

    trap cleanup RETURN

    run resolvectl show-server-state
    grep -qF "10.0.0.1" "$RUN_OUT"
    grep -qF "Interface" "$RUN_OUT"

    run resolvectl show-server-state --json=short
    grep -qF "10.0.0.1" "$RUN_OUT"
    grep -qF "Interface" "$RUN_OUT"

    run resolvectl show-server-state --json=pretty
    grep -qF "10.0.0.1" "$RUN_OUT"
    grep -qF "Interface" "$RUN_OUT"

    ### Test resolvectl statistics ###
    run resolvectl statistics
    grep -qF "Transactions" "$RUN_OUT"
    grep -qF "Cache" "$RUN_OUT"
    grep -qF "Failure Transactions" "$RUN_OUT"
    grep -qF "DNSSEC Verdicts" "$RUN_OUT"

    run resolvectl statistics --json=short
    grep -qF "transactions" "$RUN_OUT"
    grep -qF "cache" "$RUN_OUT"
    grep -qF "dnssec" "$RUN_OUT"

    run resolvectl statistics --json=pretty
    grep -qF "transactions" "$RUN_OUT"
    grep -qF "cache" "$RUN_OUT"
    grep -qF "dnssec" "$RUN_OUT"

    ### Test resolvectl reset-statistics ###
    run resolvectl reset-statistics

    run resolvectl reset-statistics --json=pretty

    run resolvectl reset-statistics --json=short

    test "$(resolvectl --json=short query -t AAAA localhost)" == '{"key":{"class":1,"type":28,"name":"localhost"},"address":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1]}'
    test "$(resolvectl --json=short query -t A localhost)" == '{"key":{"class":1,"type":1,"name":"localhost"},"address":[127,0,0,1]}'

    # Null query flags select the default behavior.
    varlinkctl call /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.ResolveHostname '{"name":"localhost","family":2,"flags":null}' --json=short |
        jq -e 'any(.addresses[]; .address == [127,0,0,1])'
    varlinkctl call /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.ResolveAddress '{"family":2,"address":[127,0,0,1],"flags":null}' --json=short |
        jq -e 'any(.names[]; .name == "localhost")'

    # ResolveRecord defaults to class IN for both null and omitted class.
    test "$(varlinkctl call /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.ResolveRecord '{"name":"localhost","type":1,"class":null}' --json=short | jq -rc 'del(.rrs | .[] | .ifindex)')" == '{"rrs":[{"rr":{"key":{"class":1,"type":1,"name":"localhost"},"address":[127,0,0,1]},"raw":"CWxvY2FsaG9zdAAAAQABAAAAAAAEfwAAAQ=="}],"flags":786945}'
    test "$(varlinkctl call /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.ResolveRecord '{"name":"localhost","type":28,"flags":null}' --json=short | jq -rc 'del(.rrs | .[] | .ifindex)')" == '{"rrs":[{"rr":{"key":{"class":1,"type":28,"name":"localhost"},"address":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1]},"raw":"CWxvY2FsaG9zdAAAHAABAAAAAAAQAAAAAAAAAAAAAAAAAAAAAQ=="}],"flags":786945}'

    # Ensure that reloading keeps the manually configured address
    {
        echo "[Resolve]"
        echo "DNS=8.8.8.8"
        echo "DNSStubListenerExtra=127.0.0.153"
        echo "Domains=reload1.test"
    } >/run/systemd/resolved.conf.d/90-reload.conf
    resolvectl dns dns0 1.1.1.1
    systemctl reload systemd-resolved.service
    resolvectl status

    run resolvectl dns dns0
    grep -qF "1.1.1.1" "$RUN_OUT"

    run resolvectl dns
    grep -qF "8.8.8.8" "$RUN_OUT"

    run resolvectl domain
    grep -qF "reload1.test" "$RUN_OUT"

    run ss -4nl
    grep -qF '127.0.0.153' "$RUN_OUT"

    {
        echo "[Resolve]"
        echo "DNS=8.8.4.4"
        echo "DNSStubListenerExtra=127.0.0.154"
        echo "Domains=reload2.test"
    } >/run/systemd/resolved.conf.d/90-reload.conf
    systemctl reload systemd-resolved.service
    resolvectl status

    run resolvectl dns dns0
    grep -qF "1.1.1.1" "$RUN_OUT"

    run resolvectl dns
    (! grep -qF "8.8.8.8" "$RUN_OUT")
    grep -qF "8.8.4.4" "$RUN_OUT"

    run resolvectl domain
    (! grep -qF "reload1.test" "$RUN_OUT")
    grep -qF "reload2.test" "$RUN_OUT"

    run ss -4nl
    (! grep -qF '127.0.0.153' "$RUN_OUT")
    grep -qF '127.0.0.154' "$RUN_OUT"

    # Check if resolved exits cleanly.
    restart_resolved
}

# Test io.systemd.Resolve.Monitor.SubscribeDNSConfiguration
testcase_13_varlink_subscribe_dns_configuration() {
    # FIXME: for some reasons, the test case unexpectedly fail when running on sanitizers.
    if [[ -v ASAN_OPTIONS ]]; then
        return 0
    fi

    # Cleanup
    # shellcheck disable=SC2317,SC2329
    cleanup() {
        echo "===== io.systemd.Resolve.Monitor.SubscribeDNSConfiguration output: ====="
        cat "$tmpfile"
        echo "=========="
        rm -f /run/systemd/resolved.conf.d/90-global-dns.conf
        restart_resolved
        resolvectl revert dns0
    }

    trap cleanup RETURN ERR

    local unit
    local tmpfile

    unit="subscribe-dns-configuration-$(systemd-id128 new -u).service"
    tmpfile=$(mktemp)

    # Clear global and per-interface DNS before monitoring the configuration change.
    mkdir -p /run/systemd/resolved.conf.d/
    {
        echo "[Resolve]"
        echo "DNS="
    } >/run/systemd/resolved.conf.d/90-global-dns.conf
    systemctl reload systemd-resolved.service
    resolvectl dns dns0 ""
    resolvectl domain dns0 ""

    # Start the call to io.systemd.Resolve.Monitor.SubscribeDNSConfiguration
    systemd-run -u "$unit" -p "Type=exec" -p "StandardOutput=truncate:$tmpfile" \
        varlinkctl call --more --timeout=5 --graceful=io.systemd.TimedOut /run/systemd/resolve/io.systemd.Resolve.Monitor io.systemd.Resolve.Monitor.SubscribeDNSConfiguration '{}'

    # Wait until the initial configuration has been received.
    timeout 5 bash -c "until [[ -s $tmpfile ]]; do sleep 0.1; done"

    # Update the global configuration.
    mkdir -p /run/systemd/resolved.conf.d/
    {
        echo "[Resolve]"
        echo "DNS=8.8.8.8"
        echo "Domains=lan"
    } >/run/systemd/resolved.conf.d/90-global-dns.conf
    systemctl reload systemd-resolved.service

    # Update a link configuration.
    resolvectl dns dns0 8.8.4.4 1.1.1.1
    resolvectl domain dns0 ~.

    # Wait for the monitor to exit gracefully.
    while systemctl --quiet is-active "$unit"; do
        sleep 0.5
    done

    # Hack to remove the "Method call returned expected error" line from the output.
    sed -i '/^Method call.*returned expected error/d' "$tmpfile"

    # Check that an initial reply was given with the settings applied BEFORE the monitor started.
    grep -qF \
        '{"global":{"servers":null,"domains":null}}' \
        <(jq -cr --seq  '.configuration[] | select(.ifname == null) | {"global": {servers: .servers, domains: .searchDomains}}' "$tmpfile")
    grep -qF \
        '{"dns0":{"servers":null,"domains":null}}' \
        <(jq -cr --seq  '.configuration[] | select(.ifname == "dns0") | {"dns0": {servers: .servers, domains: .searchDomains}}' "$tmpfile")

    # Check that the global configuration change was reflected.
    grep -qF \
        '{"global":{"servers":[[8,8,8,8]],"domains":["lan"]}}' \
        <(jq -cr --seq  '.configuration[] | select(.ifname == null and .servers != null and .searchDomains != null) | {"global":{servers: [.servers[] | .address], domains: [.searchDomains[] | .name]}}' "$tmpfile")

    # Check that the link configuration change was reflected.
    grep -qF \
        '{"dns0":{"servers":[[8,8,4,4],[1,1,1,1]],"domains":["."]}}' \
        <(jq -cr --seq  '.configuration[] | select(.ifname == "dns0" and .servers != null and .searchDomains != null) | {"dns0":{servers: [.servers[] | .address], domains: [.searchDomains[] | .name]}}' "$tmpfile")
}

# Test RefuseRecordTypes
testcase_14_refuse_record_types() {
    # shellcheck disable=SC2317,SC2329
    cleanup() {
        rm -f /run/systemd/resolved.conf.d/90-refuserecords.conf
        restart_resolved
    }
    trap cleanup RETURN ERR

    mkdir -p /run/systemd/resolved.conf.d
    {
        echo "[Resolve]"
        echo "RefuseRecordTypes=AAAA SRV TXT"
    } >/run/systemd/resolved.conf.d/90-refuserecords.conf
    systemctl reload systemd-resolved.service

    run dig localhost -t AAAA
    grep -qF "status: REFUSED" "$RUN_OUT"

    run dig localhost @127.0.0.54 -t AAAA
    grep -qF "status: REFUSED" "$RUN_OUT"

    run dig localhost -t SRV
    grep -qF "status: REFUSED" "$RUN_OUT"

    run dig localhost @127.0.0.54 -t SRV
    grep -qF "status: REFUSED" "$RUN_OUT"

    run dig localhost -t TXT
    grep -qF "status: REFUSED" "$RUN_OUT"

    run dig localhost @127.0.0.54 -t TXT
    grep -qF "status: REFUSED" "$RUN_OUT"

    run dig localhost -t A
    grep -qF "status: NOERROR" "$RUN_OUT"

    run dig localhost @127.0.0.54 -t A
    grep -qF "status: NOERROR" "$RUN_OUT"

    run resolvectl query localhost5
    grep -qF "127.128.0.5" "$RUN_OUT"

    (! run resolvectl query localhost5 --type=SRV)
    grep -qF "DNS query type refused" "$RUN_OUT"

    (! run resolvectl query localhost5 --type=TXT)
    grep -qF "DNS query type refused" "$RUN_OUT"

    (! run resolvectl query localhost5 --type=AAAA)
    grep -qF "DNS query type refused" "$RUN_OUT"

    run resolvectl query localhost5 --type=A
    grep -qF "127.128.0.5" "$RUN_OUT"

    (! run resolvectl service _mysvc._tcp signed.test)
    (! run varlinkctl call /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.ResolveService '{"name":"","type":"_mysvc._tcp","domain":"signed.test"}')

    # Filter only AAAA
    {
        echo "[Resolve]"
        echo "RefuseRecordTypes=AAAA"
    } >/run/systemd/resolved.conf.d/90-refuserecords.conf
    systemctl reload systemd-resolved.service

    run dig localhost -t SRV
    grep -qF "status: NOERROR" "$RUN_OUT"

    run dig localhost @127.0.0.54 -t SRV
    grep -qF "status: NOERROR" "$RUN_OUT"

    run dig localhost -t TXT
    grep -qF "status: NOERROR" "$RUN_OUT"

    run dig localhost @127.0.0.54 -t TXT
    grep -qF "status: NOERROR" "$RUN_OUT"

    run dig localhost -t AAAA
    grep -qF "status: REFUSED" "$RUN_OUT"

    run dig localhost @127.0.0.54 -t AAAA
    grep -qF "status: REFUSED" "$RUN_OUT"

    (! run resolvectl query localhost5 --type=SRV)
    grep -qF "does not have any RR of the requested type" "$RUN_OUT"

    (! run resolvectl query localhost5 --type=TXT)
    grep -qF "does not have any RR of the requested type" "$RUN_OUT"

    (! run resolvectl query localhost5 --type=AAAA)
    grep -qF "DNS query type refused" "$RUN_OUT"

    run resolvectl service _mysvc._tcp signed.test
    grep -qF "myservice.signed.test:1234" "$RUN_OUT"
    (! grep -qF "This is TXT for myservice" "$RUN_OUT")
    grep -qF "10.0.0.20" "$RUN_OUT"
    (! grep -qF "fd00:dead:beef:cafe::17" "$RUN_OUT")
    grep -qF "authenticated: yes" "$RUN_OUT"

    run varlinkctl call /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.ResolveService '{"name":"","type":"_mysvc._tcp","domain":"signed.test"}'
    grep -qF '"services":[{"priority":10,"weight":5,"port":1234,"hostname":"myservice.signed.test","canonicalName":"myservice.signed.test"' "$RUN_OUT"
    grep -qF '"addresses":[{"ifindex":' "$RUN_OUT"
    grep -qF '"family":2,"address":[10,0,0,20]' "$RUN_OUT"
    (! grep -qF '"family":10,"address":[253,0,222,173,190,239,202,254,0,0,0,0,0,0,0,23]' "$RUN_OUT")
    grep -qF '"txt":["This is TXT for myservice"]' "$RUN_OUT"
    grep -qF '"canonical":{"name":null,"type":"_mysvc._tcp","domain":"signed.test"}' "$RUN_OUT"

    # Filter both A and AAAA
    {
        echo "[Resolve]"
        echo "RefuseRecordTypes=A AAAA"
    } >/run/systemd/resolved.conf.d/90-refuserecords.conf
    systemctl reload systemd-resolved.service

    run resolvectl service _mysvc._tcp signed.test
    grep -qF "myservice.signed.test:1234" "$RUN_OUT"
    (! grep -qF "This is TXT for myservice" "$RUN_OUT")
    (! grep -qF "10.0.0.20" "$RUN_OUT")
    (! grep -qF "fd00:dead:beef:cafe::17" "$RUN_OUT")
    grep -qF "authenticated: yes" "$RUN_OUT"

    run varlinkctl call /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.ResolveService '{"name":"","type":"_mysvc._tcp","domain":"signed.test"}'
    grep -qF '"services":[{"priority":10,"weight":5,"port":1234,"hostname":"myservice.signed.test"}]' "$RUN_OUT"
    (! grep -qF '"addresses":[{"ifindex":' "$RUN_OUT")
    (! grep -qF '"family":2,"address":[10,0,0,20]' "$RUN_OUT")
    (! grep -qF '"family":10,"address":[253,0,222,173,190,239,202,254,0,0,0,0,0,0,0,23]' "$RUN_OUT")
    grep -qF '"txt":["This is TXT for myservice"]' "$RUN_OUT"
    grep -qF '"canonical":{"name":null,"type":"_mysvc._tcp","domain":"signed.test"}' "$RUN_OUT"

    # Filter AAAA and TXT
    {
        echo "[Resolve]"
        echo "RefuseRecordTypes=AAAA TXT"
    } >/run/systemd/resolved.conf.d/90-refuserecords.conf
    systemctl reload systemd-resolved.service

    run resolvectl service _mysvc._tcp signed.test
    grep -qF "myservice.signed.test:1234" "$RUN_OUT"
    grep -qF "10.0.0.20" "$RUN_OUT"
    (! grep -qF "fd00:dead:beef:cafe::17" "$RUN_OUT")
    grep -qF "authenticated: yes" "$RUN_OUT"

    run varlinkctl call /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.ResolveService '{"name":"","type":"_mysvc._tcp","domain":"signed.test"}'
    grep -qF '"services":[{"priority":10,"weight":5,"port":1234,"hostname":"myservice.signed.test","canonicalName":"myservice.signed.test"' "$RUN_OUT"
    grep -qF '"addresses":[{"ifindex":' "$RUN_OUT"
    grep -qF '"family":2,"address":[10,0,0,20]' "$RUN_OUT"
    (! grep -qF '"family":10,"address":[253,0,222,173,190,239,202,254,0,0,0,0,0,0,0,23]' "$RUN_OUT")
    (! grep -qF '"txt":["This is TXT for myservice"]' "$RUN_OUT")
    grep -qF '"canonical":{"name":null,"type":"_mysvc._tcp","domain":"signed.test"}' "$RUN_OUT"

    # Filter SRV
    {
        echo "[Resolve]"
        echo "RefuseRecordTypes=SRV"
    } >/run/systemd/resolved.conf.d/90-refuserecords.conf
    systemctl reload systemd-resolved.service

    (! run resolvectl service _mysvc._tcp signed.test)
    (! run varlinkctl call /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.ResolveService '{"name":"","type":"_mysvc._tcp","domain":"signed.test"}')
}

# Test systemd-networkd-wait-online interactions with systemd-resolved
testcase_15_wait_online_dns() {
    # Cleanup
    # shellcheck disable=SC2317,SC2329
    cleanup() {
        echo "===== journalctl -u $unit ====="
        journalctl -b --no-pager --no-hostname --full -u "$unit"
        echo "=========="
        rm -f "$override" "$cursor_file"
        restart_resolved
        resolvectl revert dns0
    }

    trap cleanup RETURN ERR

    local unit
    local override
    local cursor_file

    unit="wait-online-dns-$(systemd-id128 new -u).service"
    override="/run/systemd/resolved.conf.d/90-global-dns.conf"

    # Clear global and per-interface DNS before monitoring the configuration change.
    mkdir -p "$(dirname "$override")"
    {
        echo "[Resolve]"
        echo "DNS="
        echo "FallbackDNS="
    } >"$override"
    systemctl reload systemd-resolved.service
    resolvectl dns dns0 ""
    resolvectl domain dns0 ""

    # Stop systemd-resolved before calling systemd-networkd-wait-online. It should retry connections.
    systemctl stop systemd-resolved-monitor.socket systemd-resolved-varlink.socket
    systemctl stop systemd-resolved.service
    systemctl start systemd-resolved-monitor.socket systemd-resolved-varlink.socket

    # Capture a journal cursor before starting the unit so we can match only on
    # log messages emitted afterwards. We deliberately do not filter on
    # _SYSTEMD_UNIT= because journald may attach stale cgroup metadata
    # (e.g. _SYSTEMD_UNIT=init.scope) to the very first messages emitted by a
    # freshly-spawned process, before its cgroup migration into the new service
    # is observed. Filtering by SYSLOG_IDENTIFIER and a cursor is not affected
    # by that race.
    cursor_file=$(mktemp)
    journalctl -n 0 --cursor-file="$cursor_file"

    # Begin systemd-networkd-wait-online --dns
    systemd-run -u "$unit" -p "Environment=SYSTEMD_LOG_LEVEL=debug" -p "Environment=SYSTEMD_LOG_TARGET=journal" --service-type=exec \
        /usr/lib/systemd/systemd-networkd-wait-online --timeout=0 --dns --interface=dns0

    # Wait until it blocks waiting for updated DNS config.
    # Note: don't use 'journalctl -f | grep -m1 ...' here. Once grep exits on
    # match, journalctl -f will only notice the closed pipe on its next write
    # attempt, which may never come for an otherwise idle unit, causing the
    # pipeline to hang.
    timeout 30 bash -c "until journalctl --after-cursor=\"\$(cat \"$cursor_file\")\" SYSLOG_IDENTIFIER=systemd-networkd-wait-online --grep 'dns0: No.*DNS server is accessible' >/dev/null 2>&1; do sleep 0.5; done"

    # Update the global configuration. Restart rather than reload systemd-resolved so that
    # systemd-networkd-wait-online has to re-connect to the varlink service.
    {
        echo "[Resolve]"
        echo "DNS=10.0.0.1"
    } >"$override"
    systemctl restart systemd-resolved.service

    # Wait for the monitor to exit gracefully.
    timeout 30 bash -c "while systemctl --quiet is-active $unit; do sleep 0.5; done"
    journalctl --sync

    # Check that a disconnect happened, and was handled.
    journalctl --after-cursor="$(cat "$cursor_file")" SYSLOG_IDENTIFIER=systemd-networkd-wait-online --grep="DNS configuration monitor disconnected, reconnecting..." >/dev/null

    # Check that dns0 was found to be online.
    journalctl --after-cursor="$(cat "$cursor_file")" SYSLOG_IDENTIFIER=systemd-networkd-wait-online --grep="dns0: link is configured by networkd and online." >/dev/null
}

testcase_delegate() {
    # Before we install the delegation file the DNS name should be directly resolvable via our DNS server
    run resolvectl query delegation.exercise.test
    grep -qF "1.2.3.4" "$RUN_OUT"

    mkdir -p /run/systemd/dns-delegate.d/
    cat >/run/systemd/dns-delegate.d/testcase.dns-delegate <<EOF
[Delegate]
DNS=192.168.77.78 192.168.77.78 192.168.77.79
Domains=exercise.test
FirewallMark=42
EOF
    systemctl reload systemd-resolved
    resolvectl status

    assert_eq "$(resolvectl --json=short | jq -rc '.[] | select(.delegate == "testcase") | .servers | .[0].addressString')" '192.168.77.78'
    assert_eq "$(resolvectl --json=short | jq -rc '.[] | select(.delegate == "testcase") | .servers | .[1].addressString')" '192.168.77.79'
    assert_eq "$(resolvectl --json=short | jq -rc '.[] | select(.delegate == "testcase") | .searchDomains | .[0].name')" 'exercise.test'

    # Now that we installed the delegation the resolution should fail, because nothing is listening on that IP address
    (! resolvectl query delegation.exercise.test)

    # Now make that IP address connectible
    ip link add delegate0 type dummy
    ip addr add 192.168.77.78 dev delegate0

    # This should work now
    run resolvectl query delegation.exercise.test
    grep -qF "1.2.3.4" "$RUN_OUT"

    ip link del delegate0

    # Let's restart here, as a way to ensure the rtnetlink delete is definitely processed.
    systemctl restart systemd-resolved

    # Should no longer work
    (! resolvectl query delegation.exercise.test)

    rm /run/systemd/dns-delegate.d/testcase.dns-delegate
    systemctl reload systemd-resolved

    # Should work again without delegation in the mix
    run resolvectl query delegation.exercise.test
    grep -qF "1.2.3.4" "$RUN_OUT"
}

# Issue: https://github.com/systemd/systemd/issues/44813
testcase_search_domain_special_use_names() {
    # Cleanup
    # shellcheck disable=SC2317,SC2329
    cleanup() {
        resolvectl revert dns0
    }

    trap cleanup RETURN

    # A bare "onion" and "alt" must still be resolvable via a search domain
    resolvectl domain dns0 unsigned.test

    run resolvectl query onion
    grep -qF "10.0.0.150" "$RUN_OUT"
    grep -qF "onion.unsigned.test" "$RUN_OUT"

    run resolvectl query alt
    grep -qF "10.0.0.151" "$RUN_OUT"
    grep -qF "alt.unsigned.test" "$RUN_OUT"

    # "invalid" is refused even as a single-label name, a search domain does not change that
    (! run resolvectl query invalid)
    grep -qF "not found" "$RUN_OUT"

    # Without a search domain, these names must all be refused
    resolvectl domain dns0 ""
    for name in hello.onion hello.alt hello.invalid invalid; do
        (! run resolvectl query "$name")
        grep -qF "not found" "$RUN_OUT"
    done
}

# Issue: https://github.com/systemd/systemd/issues/44813
# If the lookup of "onion.<search domain>" fails, that failure must be reported, and must not be replaced
# by a synthesized NXDOMAIN for the bare name "onion".
testcase_special_use_names_search_domain_failure() {
    local cursor_file

    # shellcheck disable=SC2317,SC2329
    cleanup() {
        rm -f "${cursor_file:-}"
        resolvectl revert dns0
    }

    trap cleanup RETURN

    resolvectl flush-caches
    # There is no "onion" record in signed.test, so "onion.signed.test" gives NXDOMAIN.
    resolvectl domain dns0 signed.test

    cursor_file="$(mktemp)"
    journalctl --sync
    journalctl -n0 -q --cursor-file="$cursor_file"

    (! run resolvectl query onion)
    grep -qF "not found" "$RUN_OUT"

    journalctl --sync
    # The lookup through the search domain really happened.
    journalctl -u systemd-resolved.service --after-cursor="$(cat "$cursor_file")" --grep "Firing .* transaction .* for <onion.signed.test IN A>"
    (! journalctl -u systemd-resolved.service --after-cursor="$(cat "$cursor_file")" --grep "Found synthetic NXDOMAIN response")
}

# Regression test for CVE/strict-DoT verification: when the global
# DNSOverTLS= is "no" or "opportunistic" but a specific link is configured
# with DNSOverTLS=yes (per-link strict mode), resolved must still enable
# OpenSSL peer certificate verification and host/IP name checking on that
# link. Previously dnstls_stream_connect_tls() looked at the manager-wide
# field directly instead of dns_server_get_dns_over_tls_mode(), so a
# self-signed/untrusted DoT server would be silently accepted on a strict
# link, allowing trivial MITM.
testcase_dot_strict_per_link_verify() {
    if ! command -v openssl >/dev/null; then
        echo "openssl not found, skipping per-link strict DoT test"
        return 0
    fi

    local certdir s_server_pid="" link_addr="10.123.99.1"
    local journal_cursor

    certdir="$(mktemp -d)"

    # shellcheck disable=SC2317,SC2329
    cleanup() {
        if [[ -n "$s_server_pid" ]] && kill -0 "$s_server_pid" 2>/dev/null; then
            kill "$s_server_pid" || :
            wait "$s_server_pid" 2>/dev/null || :
        fi
        rm -f /run/systemd/resolved.conf.d/95-strict-dot-test.conf
        rm -f /run/systemd/network/10-dns3-strict-dot.netdev
        rm -f /run/systemd/network/10-dns3-strict-dot.network
        networkctl reload || :
        ip link del dns3-sdot 2>/dev/null || :
        systemctl reload systemd-resolved.service || :
        rm -rf "$certdir" "$journal_cursor"
    }

    trap cleanup RETURN ERR

    # Self-signed cert for CN=strict-dot.test, with a SAN matching the link
    # IP. It is intentionally NOT in the system CA store, so peer
    # verification (when actually enabled) MUST reject it.
    openssl req -x509 -newkey rsa:2048 -nodes \
        -keyout "$certdir/key.pem" -out "$certdir/cert.pem" \
        -subj "/CN=strict-dot.test" \
        -addext "subjectAltName=IP:${link_addr},DNS:strict-dot.test" \
        -days 1

    # Dummy interface that hosts both the fake DoT server and the strict
    # client-side configuration.
    {
        echo "[NetDev]"
        echo "Name=dns3-sdot"
        echo "Kind=dummy"
    } >/run/systemd/network/10-dns3-strict-dot.netdev
    {
        echo "[Match]"
        echo "Name=dns3-sdot"
        echo ""
        echo "[Network]"
        echo "IPv6AcceptRA=no"
        echo "Address=${link_addr}/24"
        echo "DNS=${link_addr}"
        echo "DNSOverTLS=yes"
        echo "DNSSEC=no"
    } >/run/systemd/network/10-dns3-strict-dot.network

    # Force the manager-wide DoT mode to "no". Before the fix this would
    # cause SSL_VERIFY_PEER to NOT be set, even though the link is strict.
    {
        echo "[Resolve]"
        echo "DNSOverTLS=no"
    } >/run/systemd/resolved.conf.d/95-strict-dot-test.conf

    networkctl reload
    networkctl reconfigure dns3-sdot
    /usr/lib/systemd/systemd-networkd-wait-online --timeout=30 --interface=dns3-sdot --dns

    systemctl reload systemd-resolved.service

    assert_eq "$(resolvectl --json=short dnsovertls dns3-sdot | jq -rc '.[0].dnsOverTLS')" 'yes'

    # Start an unauthenticated TLS listener using the self-signed cert.
    # -naccept lets resolved reconnect a few times during retries.
    openssl s_server \
        -accept "${link_addr}:853" \
        -cert "$certdir/cert.pem" -key "$certdir/key.pem" \
        -quiet -naccept 8 </dev/null >/dev/null 2>&1 &
    s_server_pid=$!

    timeout 10s bash -c "until ss -lnt 'sport = :853' | grep -F ${link_addr} >/dev/null; do sleep 0.2; done"

    journal_cursor="$(mktemp)"
    journalctl -n0 -q --cursor-file="$journal_cursor"

    # The query must fail: a strict-DoT link must refuse an untrusted cert.
    set +e
    timeout 15s resolvectl query -i dns3-sdot strict-dot.test
    local rc=$?
    set -e
    if [[ $rc -eq 0 ]]; then
        echo "resolvectl query against untrusted DoT server on strict link succeeded, should have failed"
        return 1
    fi

    # Ensure the test failed for the right reason
    journalctl --sync
    journalctl -u systemd-resolved.service --cursor-file="$journal_cursor" \
        --grep "Failed to invoke SSL_do_handshake.*(certificate verify failed|self[- ]signed certificate|unable to get local issuer)"
}

testcase_rfc9619_multi_question() {
    # RFC 9619: queries with OPCODE = 0 and QDCOUNT > 1 must be answered with FORMERR. The query carries an
    # EDNS OPT RR, which must be reflected in the reply. The questions must not be echoed back.
    python3 - <<'EOF'
import socket
import struct

query = struct.pack(">HHHHHH", 0x4242, 0x0100, 2, 0, 0, 1)
query += b"\x09localhost\x00" + struct.pack(">HH", 1, 1)     # localhost IN A
query += b"\x09localhost\x00" + struct.pack(">HH", 28, 1)    # localhost IN AAAA
query += b"\x00" + struct.pack(">HHIH", 41, 1232, 0, 0)      # OPT

def check(reply):
    rid, flags, qdcount, ancount, nscount, arcount = struct.unpack(">HHHHHH", reply[:12])
    assert rid == 0x4242, rid
    assert flags & 0x8000, flags          # QR
    assert (flags & 0x000f) == 1, flags   # FORMERR
    assert qdcount == 0, qdcount
    assert ancount == 0, ancount
    assert arcount == 1, arcount          # OPT

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(10)
    s.sendto(query, ("127.0.0.53", 53))
    check(s.recv(4096))

with socket.create_connection(("127.0.0.53", 53), timeout=10) as s:
    s.sendall(struct.pack(">H", len(query)) + query)
    buf = b""
    while len(buf) < 2 or len(buf) < 2 + struct.unpack(">H", buf[:2])[0]:
        data = s.recv(4096)
        assert data, "connection closed early"
        buf += data
    check(buf[2:])
EOF
}

testcase_icmp_errors_ignored() {
    local unit="resolved-icmp-server.service" script journal_cursor resolved_pid

    # shellcheck disable=SC2317,SC2329
    cleanup() {
        systemctl stop "$unit"
        # In case the server got stopped while it had resolved stopped
        if [[ -n "${resolved_pid:-}" ]]; then
            kill -CONT "$resolved_pid" || :
        fi
        rm -f "$script" "$journal_cursor"
        resolvectl revert dns1
        resolvectl flush-caches
    }
    trap cleanup RETURN ERR

    # ICMP errors are not authenticated, hence those we have no use for must not fail the lookup. The DNS
    # server below forges ICMP "fragmentation needed" and "source route failed" errors quoting each query
    # it receives, and answers only after that. For names starting with "refused." it forges a "port
    # unreachable" ahead of those, and does not answer: that must not get lost among the ignored ones.
    # resolved is stopped while the errors are forged, so that they are all queued up by the time it
    # looks at them, whichever order the kernel delivers them in relative to its wakeups.
    script="$(mktemp --suffix=.py)"
    journal_cursor="$(mktemp)"
    cat >"$script" <<'EOF'
import os
import signal
import socket
import struct
import sys
import time

SERVER = ("10.99.0.1", 5300)
RESOLVED_PID = int(sys.argv[1])

def checksum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return ~s & 0xffff

def notify_ready():
    address = os.environ["NOTIFY_SOCKET"]
    if address.startswith("@"):
        address = "\0" + address[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        s.connect(address)
        s.sendall(b"READY=1")

def forge_icmp_errors(icmp, query, address, port, codes):
    # The quoted datagram: the IPv4 header and the UDP header of the query, as the client sent it
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + 8 + len(query), 0, 0x4000, 64, socket.IPPROTO_UDP, 0,
                     socket.inet_aton(address), socket.inet_aton(SERVER[0]))
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    udp = struct.pack("!HHHH", port, SERVER[1], 8 + len(query), 0)

    # Destination unreachable, code 3: port unreachable (ECONNREFUSED), code 4: fragmentation needed
    # (EMSGSIZE), code 5: source route failed (EOPNOTSUPP). For code 4 claim the largest possible MTU, so
    # that no path MTU is cached that could affect other tests.
    for code in codes:
        packet = struct.pack("!BBHHH", 3, code, 0, 0, 65535 if code == 4 else 0) + ip + udp
        packet = packet[:2] + struct.pack("!H", checksum(packet)) + packet[4:]
        icmp.sendto(packet, (address, 0))

def forge_icmp_errors_queued(icmp, query, address, port, codes):
    os.kill(RESOLVED_PID, signal.SIGSTOP)
    try:
        forge_icmp_errors(icmp, query, address, port, codes)
        # Give the kernel time to deliver them all
        time.sleep(0.1)
    finally:
        os.kill(RESOLVED_PID, signal.SIGCONT)

def make_reply(query):
    end = 12
    while query[end]:
        end += query[end] + 1
    end += 5
    question = query[12:end]
    qtype = struct.unpack("!H", query[end - 4:end - 2])[0]

    reply = query[:2] + struct.pack("!HHHHH", 0x8180, 1, 1 if qtype == 1 else 0, 0, 0) + question
    if qtype == 1:
        reply += struct.pack("!HHHIH4s", 0xc00c, 1, 1, 60, 4, socket.inet_aton("10.0.0.99"))
    return reply

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server, \
     socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as icmp:
    server.bind(SERVER)
    notify_ready()

    while True:
        query, (address, port) = server.recvfrom(4096)
        if query[12:20] == b"\x07refused":
            forge_icmp_errors_queued(icmp, query, address, port, (3, 4, 5, 4, 5))
            continue

        # Several of them, so that they queue up
        forge_icmp_errors_queued(icmp, query, address, port, (4, 5, 4, 5, 4))
        # Well below resolved's minimal retransmission timeout
        time.sleep(0.2)
        server.sendto(make_reply(query), (address, port))
EOF
    resolved_pid="$(systemctl show -P MainPID systemd-resolved.service)"
    systemd-run -u "$unit" -p Type=notify --collect python3 "$script" "$resolved_pid"

    resolvectl dns dns1 10.99.0.1:5300
    resolvectl domain dns1 '~icmp.test'
    resolvectl dnsovertls dns1 no
    resolvectl dnssec dns1 no
    resolvectl flush-caches

    journalctl -n0 -q --cursor-file="$journal_cursor"
    run resolvectl query --cache=no -t A forged.icmp.test
    grep -qF "10.0.0.99" "$RUN_OUT"

    # Make sure the forged errors actually made it to resolved, via the error queue. Match on the ERRNO=
    # field rather than on the strerror() text, as the latter differs between libcs.
    journalctl --sync
    journalctl -u systemd-resolved.service --after-cursor="$(cat "$journal_cursor")" \
        "ERRNO=$(python3 -c 'import errno; print(errno.EMSGSIZE)')" \
        --grep "Received ICMP error on DNS UDP socket, ignoring"
    journalctl -u systemd-resolved.service --after-cursor="$(cat "$journal_cursor")" \
        "ERRNO=$(python3 -c 'import errno; print(errno.EOPNOTSUPP)')" \
        --grep "Received ICMP error on DNS UDP socket, ignoring"

    # The port unreachable is acted upon, even though ignored errors are queued behind it. Empty the cursor
    # file first, as journalctl would otherwise continue from the cursor in it, instead of the end.
    : >"$journal_cursor"
    journalctl -n0 -q --cursor-file="$journal_cursor"
    (! run resolvectl query --cache=no -t A refused.icmp.test)
    journalctl --sync
    journalctl -u systemd-resolved.service --after-cursor="$(cat "$journal_cursor")" \
        "ERRNO=$(python3 -c 'import errno; print(errno.ECONNREFUSED)')" \
        --grep "Connection failure for DNS UDP packet"
}

testcase_cd_bypass_not_cached() {
    # shellcheck disable=SC2317,SC2329
    cleanup() {
        resolvectl revert dns0
        resolvectl flush-caches
    }
    trap cleanup RETURN ERR

    # Queries with DO=1 CD=1 are passed on upstream as they are, CD bit included, hence the upstream server
    # may skip checks for them. Their answers must not be cached for other clients, even if we don't
    # validate on our own.
    resolvectl dnssec dns0 no
    resolvectl flush-caches
    run dig +nostats +do +cd signed.test
    grep -qF "10.0.0.10" "$RUN_OUT"
    (! resolvectl query --type=A --network=no signed.test)
    # … while answers to the same queries without CD are
    run dig +nostats +do signed.test
    grep -qF "10.0.0.10" "$RUN_OUT"
    resolvectl query --type=A --network=no signed.test
}

testcase_static_record() {
    local long_label short_label long_target

    printf -v long_label "%63s" ""
    long_label="${long_label// /a}"
    printf -v short_label "%60s" ""
    short_label="${short_label// /a}"
    long_target="$long_label.$long_label.$long_label.$short_label"

    mkdir -p /run/systemd/resolve/static.d/
    cat >/run/systemd/resolve/static.d/statictest.rr <<EOF
{
        "key": { "name" : "statictest.waldo", "type" : 1 },
        "address" : [ 5, 7, 9, 11 ]
}
EOF
    cat >/run/systemd/resolve/static.d/statictest2.rr <<EOF
[
        {
                "key": { "name" : "statictest2.waldo", "type" : 1 },
                "address" : [ 5, 7, 9, 12 ]
        },
        {
                "key": { "name" : "statictest2.waldo", "type" : 28 },
                "address" : [ 10, 11, 10, 11, 10, 11, 10, 11, 10, 11, 10, 11, 10, 11, 10, 12 ]
        }
]
EOF
    cat >/run/systemd/resolve/static.d/statictest-dname.rr <<EOF
[
        {
                "key": { "name" : "dname.waldo", "type" : 39 },
                "name": "target.waldo"
        },
        {
                "key": { "name" : "foo.dname.waldo", "type" : 1 },
                "address" : [ 1, 2, 3, 4 ]
        },
        {
                "key": { "name" : "foo.target.waldo", "type" : 1 },
                "address" : [ 5, 7, 9, 13 ]
        },
        {
                "key": { "name" : "bar.foo.target.waldo", "type" : 1 },
                "address" : [ 5, 7, 9, 15 ]
        },
        {
                "key": { "name" : "target.waldo", "type" : 1 },
                "address" : [ 5, 7, 9, 14 ]
        },
        {
                "key": { "name" : "long-dname.waldo", "type" : 39 },
                "name": "$long_target"
        }
]
EOF
    cat >/run/systemd/resolve/static.d/garbage.rr <<EOF
[
        {
                "key": { "name" : "invalid...domain", "type" : 1 },
                "address" : [ 5, 7, 9, 12 ]
        },
]
EOF
    cat >/run/systemd/resolve/static.d/garbage2.rr <<EOF
[
        {
                "key": { "name" : "piff", "type" : 9 },
        },
]
EOF

    systemctl reload systemd-resolved

    run resolvectl query statictest.waldo
    grep -qF 5.7.9.11 "$RUN_OUT"

    run resolvectl query statictest2.waldo
    grep -qF 5.7.9.12 "$RUN_OUT"
    grep -qF a0b:a0b:a0b:a0b:a0b:a0b:a0b:a0c "$RUN_OUT"

    run resolvectl query foo.dname.waldo
    grep -qF 5.7.9.13 "$RUN_OUT"

    run dig @127.0.0.53 foo.dname.waldo +noall +answer
    grep -qEx 'dname\.waldo\.\s+[0-9]+\s+IN\s+DNAME\s+target\.waldo\.' "$RUN_OUT"
    grep -qEx 'foo\.dname\.waldo\.\s+[0-9]+\s+IN\s+CNAME\s+foo\.target\.waldo\.' "$RUN_OUT"
    grep -qEx 'foo\.target\.waldo\.\s+[0-9]+\s+IN\s+A\s+5\.7\.9\.13' "$RUN_OUT"
    (! grep -qF "1.2.3.4" "$RUN_OUT")

    run resolvectl query bar.foo.dname.waldo
    grep -qF "5.7.9.15" "$RUN_OUT"

    run resolvectl query target.waldo
    grep -qF "5.7.9.14" "$RUN_OUT"

    # A DNAME redirects names below its owner, but not the owner itself.
    (! run resolvectl query dname.waldo)
    grep -qF "does not have any RR of the requested type" "$RUN_OUT"

    run resolvectl query --type=DNAME dname.waldo
    grep -qF target.waldo "$RUN_OUT"

    run dig @127.0.0.53 foo.long-dname.waldo +noall +comments +answer
    grep -qF "status: YXDOMAIN" "$RUN_OUT"
    grep -qEx 'long-dname\.waldo\.\s+[0-9]+\s+IN\s+DNAME\s+[a.]+\.' "$RUN_OUT"
    (! grep -qF "CNAME" "$RUN_OUT")

    rm /run/systemd/resolve/static.d/statictest*.rr /run/systemd/resolve/static.d/garbage*.rr
    systemctl reload systemd-resolved
}

do_test_varlink_link_methods() {
    local ifname ifindex socket orig_config

    ifname="${1:?}"
    ifindex="$(cat "/sys/class/net/$ifname/ifindex")"
    socket="${2:?}"

    orig_config="$(resolvectl --json=pretty status "$ifname")"

    # io.systemd.Resolve.Link.SetDNS
    varlinkctl call "$socket" io.systemd.Resolve.Link.SetDNS \
        '{"ifindex":"'"$ifindex"'","servers":[{"family":2,"address":[10,0,0,2],"port":53},{"family":10,"address":[253,0,222,173,190,239,202,254,0,0,0,0,0,0,0,2]}]}'

    [[ "$socket" == "/run/systemd/resolve/io.systemd.Resolve" ]] || systemctl reload systemd-resolved
    assert_in '10.0.0.2' "$(resolvectl dns "$ifname")"
    assert_in 'fd00:dead:beef:cafe::2' "$(resolvectl dns "$ifname")"

    varlinkctl call "$socket" io.systemd.Resolve.Link.SetDNS \
        '{"ifindex":"'"$ifindex"'","servers":[]}'

    [[ "$socket" == "/run/systemd/resolve/io.systemd.Resolve" ]] || systemctl reload systemd-resolved
    assert_eq "$(resolvectl --json=short dns "$ifname" | jq -rc '.[0].servers')" 'null'

    # io.systemd.Resolve.Link.SetDomains
    varlinkctl call "$socket" io.systemd.Resolve.Link.SetDomains \
        '{"ifindex":"'"$ifindex"'","searchDomains":[{"name":"example.test","routeOnly":false},{"name":"internal.test","routeOnly":true}]}'

    [[ "$socket" == "/run/systemd/resolve/io.systemd.Resolve" ]] || systemctl reload systemd-resolved
    assert_in 'example.test' "$(resolvectl domain "$ifindex")"
    assert_in '~internal.test' "$(resolvectl domain "$ifindex")"

    varlinkctl call "$socket" io.systemd.Resolve.Link.SetDomains \
        '{"ifindex":"'"$ifindex"'","searchDomains":[]}'

    [[ "$socket" == "/run/systemd/resolve/io.systemd.Resolve" ]] || systemctl reload systemd-resolved
    assert_eq "$(resolvectl --json=short domain "$ifname" | jq -rc '.[0].searchDomains')" 'null'

    # io.systemd.Resolve.Link.SetDNSSECNegativeTrustAnchors
    varlinkctl call "$socket" io.systemd.Resolve.Link.SetDNSSECNegativeTrustAnchors \
        '{"ifindex":"'"$ifindex"'","negativeTrustAnchors":["local","test"]}'

    [[ "$socket" == "/run/systemd/resolve/io.systemd.Resolve" ]] || systemctl reload systemd-resolved
    assert_eq \
        "$(resolvectl --json=short nta "$ifindex" | jq -rc '.[0].negativeTrustAnchors')" \
        '["local","test"]'

    varlinkctl call "$socket" io.systemd.Resolve.Link.SetDNSSECNegativeTrustAnchors \
        '{"ifindex":"'"$ifindex"'","negativeTrustAnchors":[]}'

    [[ "$socket" == "/run/systemd/resolve/io.systemd.Resolve" ]] || systemctl reload systemd-resolved
    assert_eq "$(resolvectl --json=short nta "$ifindex" | jq -rc '.[0].negativeTrustAnchors')" 'null'

    # io.systemd.Resolve.Link.SetDNSDefaultRoute
    varlinkctl call "$socket" io.systemd.Resolve.Link.SetDNSDefaultRoute \
        '{"ifindex":"'"$ifindex"'","defaultRoute":true}'

    [[ "$socket" == "/run/systemd/resolve/io.systemd.Resolve" ]] || systemctl reload systemd-resolved
    assert_in 'yes' "$(resolvectl default-route "$ifname")"

    varlinkctl call "$socket" io.systemd.Resolve.Link.SetDNSDefaultRoute \
        '{"ifindex":"'"$ifindex"'","defaultRoute":false}'

    [[ "$socket" == "/run/systemd/resolve/io.systemd.Resolve" ]] || systemctl reload systemd-resolved
    assert_in 'no' "$(resolvectl default-route "$ifname")"

    # io.systemd.Resolve.Link.SetLLMNR
    varlinkctl call "$socket" io.systemd.Resolve.Link.SetLLMNR \
        '{"ifindex":"'"$ifindex"'","llmnr":"yes"}'

    [[ "$socket" == "/run/systemd/resolve/io.systemd.Resolve" ]] || systemctl reload systemd-resolved
    assert_in 'yes' "$(resolvectl llmnr "$ifname")"

    varlinkctl call "$socket" io.systemd.Resolve.Link.SetLLMNR \
        '{"ifindex":"'"$ifindex"'","llmnr":"resolve"}'

    [[ "$socket" == "/run/systemd/resolve/io.systemd.Resolve" ]] || systemctl reload systemd-resolved
    assert_in 'resolve' "$(resolvectl llmnr "$ifname")"

    # io.systemd.Resolve.Link.SetMulticastDNS
    varlinkctl call "$socket" io.systemd.Resolve.Link.SetMulticastDNS \
        '{"ifindex":"'"$ifindex"'","mDNS":"yes"}'

    [[ "$socket" == "/run/systemd/resolve/io.systemd.Resolve" ]] || systemctl reload systemd-resolved
    assert_in 'yes' "$(resolvectl mdns "$ifname")"

    varlinkctl call "$socket" io.systemd.Resolve.Link.SetMulticastDNS \
        '{"ifindex":"'"$ifindex"'","mDNS":"resolve"}'

    [[ "$socket" == "/run/systemd/resolve/io.systemd.Resolve" ]] || systemctl reload systemd-resolved
    assert_in 'resolve' "$(resolvectl mdns "$ifname")"

    # io.systemd.Resolve.Link.SetDNSOverTLS
    varlinkctl call "$socket" io.systemd.Resolve.Link.SetDNSOverTLS \
        '{"ifindex":"'"$ifindex"'","dnsOverTLS":"opportunistic"}'

    [[ "$socket" == "/run/systemd/resolve/io.systemd.Resolve" ]] || systemctl reload systemd-resolved
    assert_in 'opportunistic' "$(resolvectl dnsovertls "$ifname")"

    varlinkctl call "$socket" io.systemd.Resolve.Link.SetDNSOverTLS \
        '{"ifindex":"'"$ifindex"'","dnsOverTLS":"yes"}'

    [[ "$socket" == "/run/systemd/resolve/io.systemd.Resolve" ]] || systemctl reload systemd-resolved
    assert_in 'yes' "$(resolvectl dnsovertls "$ifname")"

    # io.systemd.Resolve.Link.SetDNSSEC
    varlinkctl call "$socket" io.systemd.Resolve.Link.SetDNSSEC \
        '{"ifindex":"'"$ifindex"'","dnssec":"allow-downgrade"}'

    [[ "$socket" == "/run/systemd/resolve/io.systemd.Resolve" ]] || systemctl reload systemd-resolved
    assert_in 'allow-downgrade' "$(resolvectl dnssec "$ifname")"

    varlinkctl call "$socket" io.systemd.Resolve.Link.SetDNSSEC \
        '{"ifindex":"'"$ifindex"'","dnssec":"yes"}'

    [[ "$socket" == "/run/systemd/resolve/io.systemd.Resolve" ]] || systemctl reload systemd-resolved
    assert_in 'yes' "$(resolvectl dnssec "$ifname")"

    # io.systemd.Resolve.Link.RevertDNS
    varlinkctl call "$socket" io.systemd.Resolve.Link.RevertDNS \
        '{"ifindex":"'"$ifindex"'"}'

    [[ "$socket" == "/run/systemd/resolve/io.systemd.Resolve" ]] || systemctl reload systemd-resolved
    assert_eq "$(resolvectl --json=pretty status "$ifname")" "$orig_config"
}

do_test_varlink_link_error() {
    local ifname ifindex socket error

    ifname="${1:?}"
    ifindex="$(cat "/sys/class/net/$ifname/ifindex")"
    socket="${2:?}"
    error="${3:?}"

    assert_in \
        "$error" \
        "$(varlinkctl call --graceful="$error" "$socket" io.systemd.Resolve.Link.SetDNS \
            '{"ifindex":"'"$ifindex"'","servers":[{"family":2,"address":[10,0,0,2],"port":53},{"family":10,"address":[253,0,222,173,190,239,202,254,0,0,0,0,0,0,0,2]}]}' 2>&1)"

    assert_in \
        "$error" \
        "$(varlinkctl call --graceful="$error" "$socket" io.systemd.Resolve.Link.SetDomains \
        '{"ifindex":"'"$ifindex"'","searchDomains":[{"name":"example.test","routeOnly":false},{"name":"internal.test","routeOnly":true}]}' 2>&1)"

    assert_in \
        "$error" \
        "$(varlinkctl call --graceful="$error" "$socket" io.systemd.Resolve.Link.SetDNSSECNegativeTrustAnchors \
        '{"ifindex":"'"$ifindex"'","negativeTrustAnchors":["local","test"]}' 2>&1)"

    assert_in \
        "$error" \
        "$(varlinkctl call --graceful="$error" "$socket" io.systemd.Resolve.Link.SetDNSDefaultRoute \
            '{"ifindex":"'"$ifindex"'","defaultRoute":true}' 2>&1)"

    assert_in \
        "$error" \
        "$(varlinkctl call --graceful="$error" "$socket" io.systemd.Resolve.Link.SetLLMNR \
            '{"ifindex":"'"$ifindex"'","llmnr":"yes"}' 2>&1)"

    assert_in \
        "$error" \
        "$(varlinkctl call --graceful="$error" "$socket" io.systemd.Resolve.Link.SetMulticastDNS \
            '{"ifindex":"'"$ifindex"'","mDNS":"yes"}' 2>&1)"

    assert_in \
        "$error" \
        "$(varlinkctl call --graceful="$error" "$socket" io.systemd.Resolve.Link.SetDNSOverTLS \
            '{"ifindex":"'"$ifindex"'","dnsOverTLS":"yes"}' 2>&1)"

    assert_in \
        "$error" \
        "$(varlinkctl call --graceful="$error" "$socket" io.systemd.Resolve.Link.SetDNSSEC \
            '{"ifindex":"'"$ifindex"'","dnssec":"yes"}' 2>&1)"

    assert_in \
        "$error" \
        "$(varlinkctl call --graceful="$error" "$socket" io.systemd.Resolve.Link.RevertDNS \
            '{"ifindex":"'"$ifindex"'"}' 2>&1)"
}

do_test_varlink_link_invalid_parameters() {
    local ifname ifindex socket

    ifname="${1:?}"
    ifindex="$(cat "/sys/class/net/$ifname/ifindex")"
    socket="${2:?}"

    # Address and family are inconsistent
    assert_in "io.systemd.System" "$(varlinkctl call --graceful=io.systemd.System "$socket" \
        io.systemd.Resolve.Link.SetDNS \
        '{"ifindex":"'"$ifindex"'","servers":[{"family":2,"address":[10,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2]}]}' 2>&1)"

    # Unspecified address
    assert_in "io.systemd.System" "$(varlinkctl call --graceful=io.systemd.System "$socket" \
        io.systemd.Resolve.Link.SetDNS \
        '{"ifindex":"'"$ifindex"'","servers":[{"family":2,"address":[0,0,0,0]}]}' 2>&1)"

    # Interface index of a server does not match with the request
    assert_in '"parameter":"servers"' "$(varlinkctl call --graceful=org.varlink.service.InvalidParameter \
        "$socket" io.systemd.Resolve.Link.SetDNS \
        '{"ifindex":"'"$ifindex"'","servers":[{"family":2,"address":[10,0,0,2],"ifindex":1}]}' 2>&1)"

    # Root domain as search domain
    assert_in "io.systemd.System" "$(varlinkctl call --graceful=io.systemd.System "$socket" \
        io.systemd.Resolve.Link.SetDomains \
        '{"ifindex":"'"$ifindex"'","searchDomains":[{"name":"."}]}' 2>&1)"

    # Invalid search domain
    assert_in "io.systemd.System" "$(varlinkctl call --graceful=io.systemd.System "$socket" \
        io.systemd.Resolve.Link.SetDomains \
        '{"ifindex":"'"$ifindex"'","searchDomains":[{"name":".."}]}' 2>&1)"

    # routeOnly may be null
    varlinkctl call "$socket" io.systemd.Resolve.Link.SetDomains \
        '{"ifindex":"'"$ifindex"'","searchDomains":[{"name":"example.test","routeOnly":null}]}'

    [[ "$socket" == "/run/systemd/resolve/io.systemd.Resolve" ]] || systemctl reload systemd-resolved
    assert_in 'example.test' "$(resolvectl domain "$ifname")"
    assert_not_in '~example.test' "$(resolvectl domain "$ifname")"

    # Invalid DNSSEC mode
    assert_in "org.varlink.service.InvalidParameter" "$(varlinkctl call --graceful=org.varlink.service.InvalidParameter \
        "$socket" io.systemd.Resolve.Link.SetDNSSEC \
        '{"ifindex":"'"$ifindex"'","dnssec":"bogus"}' 2>&1)"

    # Invalid NTA domain
    assert_in "io.systemd.System" "$(varlinkctl call --graceful=io.systemd.System "$socket" \
        io.systemd.Resolve.Link.SetDNSSECNegativeTrustAnchors \
        '{"ifindex":"'"$ifindex"'","negativeTrustAnchors":[".."]}' 2>&1)"

    # Cleanup
    varlinkctl call "$socket" io.systemd.Resolve.Link.RevertDNS '{"ifindex":"'"$ifindex"'"}'
}

testcase_16_varlink_link_methods() {
    # Cleanup
    # shellcheck disable=SC2317,SC2329
    cleanup() (
        set +e
        resolvectl revert dns0
        ip link del hoge0
        rm -f /run/systemd/resolved.conf.d/90-mdns-llmnr.conf
        systemctl reload systemd-resolved.service
    )
    trap cleanup RETURN ERR

    {
        echo "[Resolve]"
        echo "MulticastDNS=yes"
        echo "LLMNR=yes"
    } >/run/systemd/resolved.conf.d/90-mdns-llmnr.conf
    systemctl reload systemd-resolved.service

    ip link add hoge0 type dummy
    ip link set hoge0 up

    /usr/lib/systemd/systemd-networkd-wait-online --timeout=60 --interface=hoge0:degraded

    do_test_varlink_link_methods "hoge0" "/run/systemd/resolve/io.systemd.Resolve"
    do_test_varlink_link_methods "dns0" "/run/systemd/netif/io.systemd.Network"

    do_test_varlink_link_invalid_parameters "hoge0" "/run/systemd/resolve/io.systemd.Resolve"
    do_test_varlink_link_invalid_parameters "dns0" "/run/systemd/netif/io.systemd.Network"

    do_test_varlink_link_error "dns0" "/run/systemd/resolve/io.systemd.Resolve" "io.systemd.Resolve.Link.ManagedByNetworkd"
    do_test_varlink_link_error "hoge0" "/run/systemd/netif/io.systemd.Network" "io.systemd.Network.Link.InterfaceUnmanaged"
    do_test_varlink_link_error "lo" "/run/systemd/resolve/io.systemd.Resolve" "io.systemd.Resolve.Link.IsLoopback"
    do_test_varlink_link_error "lo" "/run/systemd/netif/io.systemd.Network" "io.systemd.Resolve.Link.IsLoopback"
}

# Test for the Varlink RegisterService()/UnregisterService()/RevertServices()/ListServices() API
testcase_17_varlink_dnssd_services() {
    local cursor_file="" invocation_id output context long_data long_name parameters
    local socket=/run/systemd/resolve/io.systemd.Resolve

    # Cleanup
    # shellcheck disable=SC2317,SC2329
    cleanup() (
        set +e
        varlinkctl call -q "$socket" io.systemd.Resolve.RevertServices '{}'
        rm -f /run/systemd/dnssd/vlfile.dnssd /run/systemd/resolved.conf.d/90-mdns-dnssd.conf "$cursor_file"
        systemctl reload systemd-resolved.service
    )
    trap cleanup RETURN ERR

    dnssd_call() {
        varlinkctl call --json=short "$socket" "io.systemd.Resolve.$1" "$2"
    }

    dnssd_call_error() {
        assert_in "returned expected error: $1" \
                  "$(varlinkctl call --graceful="$1" "$socket" "io.systemd.Resolve.$2" "$3" 2>&1)"
    }

    dnssd_source() {
        dnssd_call ListServices "{\"id\":\"$1\"}" | jq -r .runtime.source
    }

    dnssd_reset_cursor() {
        rm -f "$cursor_file"
        journalctl -n 0 --cursor-file="$cursor_file"
    }

    # Wait for the disconnect handler as proof that the entry was bound to the varlinkctl connection.
    dnssd_wait_vanished() {
        timeout 30 bash -c "until journalctl --after-cursor=\"\$(cat \"$cursor_file\")\" SYSLOG_IDENTIFIER=systemd-resolved --grep \"Varlink client of DNS-SD service '$1' vanished, unregistering.\" >/dev/null 2>&1; do sleep .5; done"
    }

    mkdir -p /run/systemd/resolved.conf.d /run/systemd/dnssd
    {
        echo "[Resolve]"
        echo "MulticastDNS=yes"
    } >/run/systemd/resolved.conf.d/90-mdns-dnssd.conf
    systemctl reload systemd-resolved.service
    resolvectl log-level debug

    # resolved is restarted automatically if it crashes, so remember the invocation and verify it stayed the
    # same at the end.
    invocation_id=$(systemctl show -P InvocationID systemd-resolved.service)
    cursor_file=$(mktemp)

    # Listing all services requires the 'more' flag.
    dnssd_call_error org.varlink.service.ExpectedMore ListServices '{}'
    dnssd_call_error io.systemd.Resolve.NoSuchDNSSDService ListServices '{"id":"vltest"}'
    dnssd_call_error io.systemd.Resolve.NoSuchDNSSDService UnregisterService '{"id":"vltest"}'

    # Register a service not bound to the connection, and check that the context is listed as specified.
    context='{"name":"Test %H","type":"_vltest._tcp","subtypes":["_printer","_scanner"],"port":1234,"priority":1,"weight":2,"txt":[{"items":[{"key":"bool"},{"key":"empty","data":""},{"key":"path","data":"L3Rlc3Q="}]},{}]}'
    dnssd_call RegisterService "{\"id\":\"vltest\",\"context\":$context,\"bindToConnection\":false}"
    output="$(dnssd_call ListServices '{"id":"vltest"}')"
    assert_eq "$(jq -c .context <<<"$output")" "$context"
    assert_eq "$(jq -r .runtime.source <<<"$output")" varlink
    assert_eq "$(jq -r .runtime.withdrawn <<<"$output")" false
    assert_in "Test " "$(jq -r .runtime.instanceName <<<"$output")"

    # Defaults are not listed, except for the priority and the weight.
    dnssd_call RegisterService '{"id":"vltest2","context":{"name":"Test2","type":"_vltest._tcp","port":1},"bindToConnection":false}'
    assert_eq "$(dnssd_call ListServices '{"id":"vltest2"}' | jq -c .context)" \
              '{"name":"Test2","type":"_vltest._tcp","port":1,"priority":0,"weight":0}'

    # The listed context can be used to register a service.
    dnssd_call RegisterService "{\"id\":\"vltest2\",\"context\":$context,\"bindToConnection\":false}"
    assert_eq "$(dnssd_call ListServices '{"id":"vltest2"}' | jq -c .context)" "$context"

    output="$(varlinkctl call --more --json=short "$socket" io.systemd.Resolve.ListServices '{}' | jq --seq -r .id)"
    assert_in vltest "$output"
    assert_in vltest2 "$output"

    # An existing service is replaced.
    dnssd_call RegisterService '{"id":"vltest","context":{"name":"Test","type":"_vltest._tcp","port":5678},"bindToConnection":false}'
    assert_eq "$(dnssd_call ListServices '{"id":"vltest"}' | jq -r .context.port)" 5678

    # Invalid parameters.
    long_data="$(head -c 300 /dev/zero | base64 -w0)"
    long_name="$(printf 'a%.0s' {1..64})"
    many_subtypes="$(jq -cn '[range(17) | "_s\(.)"]')"
    for parameters in \
            '{"id":"a/b","context":{"name":"Test","type":"_vltest._tcp","port":1}}' \
            '{"id":"vltest","context":{"name":"Test","type":"vltest","port":1}}' \
            '{"id":"vltest","context":{"name":"Test","type":"_vltest._tcp","port":0}}' \
            '{"id":"vltest","context":{"name":"Test","type":"_vltest._tcp","port":65536}}' \
            '{"id":"vltest","context":{"name":"Test","type":"_vltest._tcp","subtypes":["_a","_A"],"port":1}}' \
            "{\"id\":\"vltest\",\"context\":{\"name\":\"Test\",\"type\":\"_vltest._tcp\",\"subtypes\":$many_subtypes,\"port\":1}}" \
            '{"id":"vltest","context":{"name":"Test %y","type":"_vltest._tcp","port":1}}' \
            "{\"id\":\"vltest\",\"context\":{\"name\":\"$long_name\",\"type\":\"_vltest._tcp\",\"port\":1}}" \
            '{"id":"vltest","context":{"name":"Test","type":"_vltest._tcp","port":1,"txt":[{"items":[{"key":"a=b"}]}]}}' \
            '{"id":"vltest","context":{"name":"Test","type":"_vltest._tcp","port":1,"txt":[{"items":[{"key":""}]}]}}' \
            '{"id":"vltest","context":{"name":"Test","type":"_vltest._tcp","port":1,"txt":[{"items":[{"key":"a"},{"key":"A"}]}]}}' \
            '{"id":"vltest","context":{"name":"Test","type":"_vltest._tcp","port":1,"txt":[{"items":[{"key":"a","data":"!!!"}]}]}}' \
            "{\"id\":\"vltest\",\"context\":{\"name\":\"Test\",\"type\":\"_vltest._tcp\",\"port\":1,\"txt\":[{\"items\":[{\"key\":\"a\",\"data\":\"$long_data\"}]}]}}"; do
        dnssd_call_error org.varlink.service.InvalidParameter RegisterService "$parameters"
    done
    # The service is unchanged.
    assert_eq "$(dnssd_call ListServices '{"id":"vltest"}' | jq -r .context.port)" 5678

    # A service bound to the connection is unregistered when the client disconnects.
    dnssd_reset_cursor
    dnssd_call RegisterService '{"id":"vlbound","context":{"name":"Bound","type":"_vltest._tcp","port":1}}'
    dnssd_wait_vanished vlbound
    dnssd_call_error io.systemd.Resolve.NoSuchDNSSDService ListServices '{"id":"vlbound"}'

    # A service configured in a .dnssd file.
    cat >/run/systemd/dnssd/vlfile.dnssd <<EOF
[Service]
Name=File
Type=_vlfile._tcp
Port=4321
EOF
    systemctl reload systemd-resolved.service
    assert_eq "$(dnssd_source vlfile)" file

    # A service replacing it and bound to the connection is replaced by the file again on disconnect.
    dnssd_reset_cursor
    dnssd_call RegisterService '{"id":"vlfile","context":{"name":"Runtime","type":"_vlfile._tcp","port":1}}'
    dnssd_wait_vanished vlfile
    assert_eq "$(dnssd_source vlfile)" file

    # A service registered at runtime takes precedence over the file, even on reload.
    dnssd_call RegisterService '{"id":"vlfile","context":{"name":"Runtime","type":"_vlfile._tcp","port":1},"bindToConnection":false}'
    assert_eq "$(dnssd_source vlfile)" varlink
    systemctl reload systemd-resolved.service
    assert_eq "$(dnssd_source vlfile)" varlink

    # Unregistering it masks the file, even on reload.
    dnssd_call UnregisterService '{"id":"vlfile","bindToConnection":false}'
    dnssd_call_error io.systemd.Resolve.NoSuchDNSSDService ListServices '{"id":"vlfile"}'
    systemctl reload systemd-resolved.service
    dnssd_call_error io.systemd.Resolve.NoSuchDNSSDService ListServices '{"id":"vlfile"}'

    # A registration supersedes the mask, and unregistering it masks the file again.
    dnssd_call RegisterService '{"id":"vlfile","context":{"name":"Runtime","type":"_vlfile._tcp","port":1},"bindToConnection":false}'
    assert_eq "$(dnssd_source vlfile)" varlink
    dnssd_call UnregisterService '{"id":"vlfile","bindToConnection":false}'
    dnssd_call_error io.systemd.Resolve.NoSuchDNSSDService ListServices '{"id":"vlfile"}'

    # Reverting drops all services and masks registered at runtime.
    dnssd_call RevertServices '{}'
    assert_eq "$(dnssd_source vlfile)" file
    dnssd_call_error io.systemd.Resolve.NoSuchDNSSDService ListServices '{"id":"vltest"}'
    dnssd_call_error io.systemd.Resolve.NoSuchDNSSDService ListServices '{"id":"vltest2"}'

    # A mask bound to the connection is dropped when the client disconnects.
    dnssd_reset_cursor
    dnssd_call UnregisterService '{"id":"vlfile"}'
    dnssd_wait_vanished vlfile
    assert_eq "$(dnssd_source vlfile)" file

    # Unregistering via D-Bus masks the file until reverted.
    busctl call org.freedesktop.resolve1 /org/freedesktop/resolve1 org.freedesktop.resolve1.Manager \
           UnregisterService 'o' /org/freedesktop/resolve1/dnssd/vlfile
    dnssd_call_error io.systemd.Resolve.NoSuchDNSSDService ListServices '{"id":"vlfile"}'
    systemctl reload systemd-resolved.service
    dnssd_call_error io.systemd.Resolve.NoSuchDNSSDService ListServices '{"id":"vlfile"}'
    dnssd_call RevertServices '{}'
    assert_eq "$(dnssd_source vlfile)" file

    # Registration is refused when mDNS is disabled.
    {
        echo "[Resolve]"
        echo "MulticastDNS=no"
    } >/run/systemd/resolved.conf.d/90-mdns-dnssd.conf
    systemctl reload systemd-resolved.service
    dnssd_call_error io.systemd.Resolve.MulticastDNSDisabled RegisterService \
                     '{"id":"vltest","context":{"name":"Test","type":"_vltest._tcp","port":1}}'

    # resolved must not have crashed and gotten restarted along the way.
    assert_eq "$(systemctl show -P InvocationID systemd-resolved.service)" "$invocation_id"
    systemctl is-active systemd-resolved.service
}

# PRE-SETUP
systemctl unmask systemd-resolved.service
systemctl enable --now systemd-resolved.service

# Need to be run before SETUP, otherwise things will break
manual_testcase_01_resolvectl
manual_testcase_02_mdns_llmnr
manual_testcase_03_register_service

# Run setup
setup

# Run tests
run_testcases

touch /testok
