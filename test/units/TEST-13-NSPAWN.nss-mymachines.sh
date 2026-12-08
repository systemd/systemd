#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# shellcheck disable=SC2016
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

# All lookups below explicitly select the module via "getent -s mymachines", hence we only need the module
# to be installed, not to be enabled in /etc/nsswitch.conf.
if ! find /usr/lib* -name "libnss_mymachines.so.*" 2>/dev/null | grep . >/dev/null; then
    echo "nss-mymachines is not installed, skipping test."
    exit 0
fi

at_exit() {
    set +e

    machinectl kill --signal=KILL nss-mymachines-{noip,singleip,manyips}
    for name in nss-mymachines-reg nss-mymachines-reg.example.com; do
        varlinkctl call /run/systemd/machine/io.systemd.Machine io.systemd.Machine.Unregister "{\"name\":\"$name\"}"
    done
    [[ ${#REG_PIDS[@]} -gt 0 ]] && kill "${REG_PIDS[@]}"
    [[ -n "${REG_DIR:-}" ]] && rm -rf "$REG_DIR"
    mountpoint -q /var/lib/machines && timeout 30 bash -c "until umount /var/lib/machines; do sleep .5; done"
    rm -f /run/systemd/nspawn/*.nspawn
}

REG_PIDS=()
trap at_exit EXIT

# Mount temporary directory over /var/lib/machines to not pollute the image
mkdir -p /var/lib/machines
mount --bind "$(mktemp --tmpdir=/var/tmp -d)" /var/lib/machines

# Create a bunch of containers that:
# 1) Have no IP addresses assigned
create_dummy_container /var/lib/machines/nss-mymachines-noip
cat >/var/lib/machines/nss-mymachines-noip/sbin/init <<'EOF'
#!/usr/bin/env bash
set -ex

ip addr show dev ve-noip
touch /initialized
sleep infinity &
# Run the sleep command asynchronously, so bash is able to process signals
while :; do
    wait || :
done
EOF
# 2) Have one IP address assigned (IPv4 only)
create_dummy_container /var/lib/machines/nss-mymachines-singleip
cat >/var/lib/machines/nss-mymachines-singleip/sbin/init <<'EOF'
#!/usr/bin/env bash
set -ex

ip addr add 10.1.0.2/24 dev ve-singleip
ip addr show dev ve-singleip
touch /initialized
sleep infinity &
while :; do
    wait || :
done
EOF
# 3) Have bunch of IP addresses assigned (both IPv4 and IPv6)
create_dummy_container /var/lib/machines/nss-mymachines-manyips
cat >/var/lib/machines/nss-mymachines-manyips/sbin/init <<'EOF'
#!/usr/bin/env bash
set -ex

ip addr add 10.2.0.2/24 dev ve-manyips
for i in {100..120}; do
    ip addr add 10.2.0.$i/24 dev ve-manyips
done
ip addr add fd00:dead:beef:cafe::2/64 dev ve-manyips nodad
ip addr show dev ve-manyips
touch /initialized
sleep infinity
while :; do
    wait || :
done
EOF
# Create the respective .nspawn config files
mkdir -p /run/systemd/nspawn
for container in noip singleip manyips; do
    cat >"/run/systemd/nspawn/nss-mymachines-$container.nspawn" <<EOF
[Exec]
Boot=yes

[Network]
VirtualEthernetExtra=ve-$container
EOF
done

# Start the containers and wait until all of them are initialized
machinectl start nss-mymachines-{noip,singleip,manyips}
for container in nss-mymachines-{noip,singleip,manyips}; do
    timeout 30 bash -xec "while [[ ! -e /var/lib/machines/$container/initialized ]]; do sleep .5; done"
done

# We need to configure the dummy interfaces on the "outside" as well for `getent {ahosts4,ahosts6}` to work
# properly. This is caused by getaddrinfo() calling _check_pf() that iterates through all interfaces and
# notes if any of them has an IPv4/IPv6 - this is then used together with AF_INET/AF_INET6 to determine if we
# can ever return a valid answer, and if we configured the container interfaces only in the container, we
# would have no valid IPv4/IPv6 on the "outside" (as we don't set up any other netdev) which would make
# getaddrinfo() return EAI_NONAME without ever asking nss-mymachines.
ip addr add 10.1.0.1/24 dev ve-singleip
ip addr add 10.2.0.1/24 dev ve-manyips
ip addr add fd00:dead:beef:cafe::1/64 dev ve-manyips nodad

getent hosts -s mymachines
getent ahosts -s mymachines

# And finally check if we can resolve the containers via nss-mymachines
for database in hosts ahosts{,v4,v6}; do
    (! getent "$database" -s mymachines nss-mymachines-noip)
done

run_and_grep "^10\.1\.0\.2\s+nss-mymachines-singleip$" getent hosts -s mymachines nss-mymachines-singleip
run_and_grep "^10\.1\.0\.2\s+STREAM" getent ahosts -s mymachines nss-mymachines-singleip
run_and_grep "^10\.1\.0\.2\s+STREAM" getent ahostsv4 -s mymachines nss-mymachines-singleip
run_and_grep "^::ffff:10\.1\.0\.2\s+STREAM" getent ahostsv6 -s mymachines nss-mymachines-singleip

run_and_grep "^fd00:dead:beef:cafe::2\s+nss-mymachines-manyips$" getent hosts -s mymachines nss-mymachines-manyips
run_and_grep "^fd00:dead:beef:cafe::2\s+STREAM" getent ahosts -s mymachines nss-mymachines-manyips
run_and_grep "^10\.2\.0\.2\s+STREAM" getent ahosts -s mymachines nss-mymachines-manyips
for i in {100..120}; do
    run_and_grep "^10\.2\.0\.$i\s+STREAM" getent ahosts -s mymachines nss-mymachines-manyips
    run_and_grep "^10\.2\.0\.$i\s+STREAM" getent ahostsv4 -s mymachines nss-mymachines-manyips
done
run_and_grep "^fd00:dead:beef:cafe::2\s+STREAM" getent ahostsv6 -s mymachines nss-mymachines-manyips
run_and_grep -n "^fd00:" getent ahostsv4 -s mymachines nss-mymachines-manyips
run_and_grep -n "^10\.2:" getent ahostsv6 -s mymachines nss-mymachines-manyips

# Multiple machines at once
run_and_grep "^10\.1\.0\.2\s+nss-mymachines-singleip$" getent hosts -s mymachines nss-mymachines-{singleip,manyips}
run_and_grep "^fd00:dead:beef:cafe::2\s+nss-mymachines-manyips$" getent hosts -s mymachines nss-mymachines-{singleip,manyips}
run_and_grep "^10\.1\.0\.2\s+STREAM" getent ahosts -s mymachines nss-mymachines-{singleip,manyips}
run_and_grep "^10\.2\.0\.2\s+STREAM" getent ahosts -s mymachines nss-mymachines-{singleip,manyips}
run_and_grep "^fd00:dead:beef:cafe::2\s+STREAM" getent ahosts -s mymachines nss-mymachines-{singleip,manyips}

for database in hosts ahosts ahostsv4 ahostsv6; do
    (! getent "$database" -s mymachines foo-bar-baz)
done

# getgrid(), getgrnam(), getpwuid(), and getpwnam() are explicitly handled by nss-mymachines, so probe them
# as well
(! getent group -s mymachines foo 11)
(! getent passwd -s mymachines foo 11)

# Now check the machined's hook for resolved too
run_and_grep "10\.1\.0\.2" resolvectl query nss-mymachines-singleip

run_and_grep "fd00:dead:beef:cafe::2" resolvectl query nss-mymachines-manyips
for i in {100..120}; do
    run_and_grep "10\.2\.0\.$i" resolvectl query nss-mymachines-manyips
done

hook_question='{"question":[{"key":{"class":1,"type":1,"name":"nss-mymachines-singleip"}},{"key":{"class":1,"type":1,"name":"nss-mymachines-manyips"}}]}'
hook_answer="$(varlinkctl --json=short call /run/systemd/resolve.hook/io.systemd.Machine io.systemd.Resolve.Hook.ResolveRecord "$hook_question")"
jq -e '.answer[] | select(.rr.key.name == "nss-mymachines-singleip" and .rr.address == [10, 1, 0, 2])' <<<"$hook_answer"
jq -e '.answer[] | select(.rr.key.name == "nss-mymachines-manyips" and .rr.address == [10, 2, 0, 2])' <<<"$hook_answer"
(! jq -e '.answer[] | select(.rr.key.name == "nss-mymachines-manyips" and .rr.address == [10, 1, 0, 2])' <<<"$hook_answer")

# Machine names may contain dots, but only single-label names shall be exposed via nss-mymachines and the
# resolved hook. Register two machines directly via Varlink, each backed by a process in its own network
# namespace with an address assigned: one with a single-label name (as control), one with a dotted name.
REG_DIR="$(mktemp -d)"
for i in 3 4; do
    unshare --net bash -ec "
        ip link add reg0 type dummy
        ip link set reg0 addrgenmode none
        ip link set reg0 up
        ip addr add 10.$i.0.2/24 dev reg0
        touch $REG_DIR/ready-$i
        exec sleep infinity" &
    REG_PIDS+=("$!")
    timeout 30 bash -c "until [[ -e $REG_DIR/ready-$i ]]; do sleep .5; done"
done

varlinkctl call /run/systemd/machine/io.systemd.Machine io.systemd.Machine.Register \
           "{\"name\":\"nss-mymachines-reg\",\"class\":\"container\",\"allocateUnit\":true,\"leader\":${REG_PIDS[0]}}"
varlinkctl call /run/systemd/machine/io.systemd.Machine io.systemd.Machine.Register \
           "{\"name\":\"nss-mymachines-reg.example.com\",\"class\":\"container\",\"allocateUnit\":true,\"leader\":${REG_PIDS[1]}}"
machinectl status nss-mymachines-reg nss-mymachines-reg.example.com

# Make sure machined itself sees the addresses of both machines, so that the negative checks below are
# meaningful
run_and_grep "10\.3\.0\.2" machinectl status nss-mymachines-reg
run_and_grep "10\.4\.0\.2" machinectl status nss-mymachines-reg.example.com

# The single-label machine resolves via nss-mymachines, the dotted one doesn't
run_and_grep "^10\.3\.0\.2\s+nss-mymachines-reg$" getent hosts -s mymachines nss-mymachines-reg
run_and_grep "^10\.3\.0\.2\s+STREAM" getent ahosts -s mymachines nss-mymachines-reg
for database in hosts ahosts ahostsv4; do
    (! getent "$database" -s mymachines nss-mymachines-reg.example.com)
done

# The filter domain list of the hook only contains the single-label machine, and only single-label names
# are routed to the hook
filter="$(varlinkctl --json=short call /run/systemd/resolve.hook/io.systemd.Machine io.systemd.Resolve.Hook.QueryFilter '{}')"
jq -e '.filterDomains | index("nss-mymachines-reg") != null' <<<"$filter"
jq -e '.filterDomains | index("nss-mymachines-reg.example.com") == null' <<<"$filter"
jq -e '.filterLabelsMax == 1' <<<"$filter"

# The hook answers for the single-label machine…
hook_question='{"question":[{"key":{"class":1,"type":1,"name":"nss-mymachines-reg"}}]}'
hook_answer="$(varlinkctl --json=short call /run/systemd/resolve.hook/io.systemd.Machine io.systemd.Resolve.Hook.ResolveRecord "$hook_question")"
jq -e '.answer[] | select(.rr.key.name == "nss-mymachines-reg" and .rr.address == [10, 3, 0, 2])' <<<"$hook_answer"

# …but leaves names below it, the dotted name and the names below that alone, i.e. returns an empty reply
for name in foo.nss-mymachines-reg nss-mymachines-reg.example.com foo.nss-mymachines-reg.example.com; do
    hook_question="{\"question\":[{\"key\":{\"class\":1,\"type\":1,\"name\":\"$name\"}}]}"
    hook_answer="$(varlinkctl --json=short call /run/systemd/resolve.hook/io.systemd.Machine io.systemd.Resolve.Hook.ResolveRecord "$hook_question")"
    jq -e '.rcode == null and .answer == null' <<<"$hook_answer"
done

for name in nss-mymachines-reg nss-mymachines-reg.example.com; do
    varlinkctl call /run/systemd/machine/io.systemd.Machine io.systemd.Machine.Unregister "{\"name\":\"$name\"}"
done

machinectl stop nss-mymachines-{noip,singleip,manyips}
