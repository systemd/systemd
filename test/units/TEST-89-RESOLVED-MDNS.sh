#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# shellcheck source=test/units/test-control.sh
. "$(dirname "$0")"/test-control.sh

SERVICE_TYPE_COUNT=10
SERVICE_COUNT=20
CONTAINER_ZONE="test-$RANDOM"
CONTAINER_1="test-mdns-1"
CONTAINER_2="test-mdns-2"

# SD_RESOLVED_MDNS_IPV4|SD_RESOLVED_MDNS_IPV6|SD_RESOLVED_NO_ZONE|SD_RESOLVED_NO_STALE
# (src/shared/resolved-def.h): browse over mDNS only, never from our own zone. NO_STALE is inert
# for a browse: the mDNS cache serves nothing stale.
BROWSE_FLAGS=$(((1 << 3) | (1 << 4) | (1 << 13) | (1 << 24)))

# The io.systemd.Resolve.BrowseServices parameters blob, for a name to browse,
# such as a service type, given without its .local suffix, on one interface --
# 0 for all of them. An explicit third argument overrides the default flags.
browse_params() {
    printf '{ "domain": "%s.local", "type": "", "ifindex": %s, "flags": %s }' \
        "${1:?}" "${2:?}" "${3:-$BROWSE_FLAGS}"
}

# Prepare containers
create_container() {
    local container="${1:?}"
    local stype sid svc

    # Prepare container's /etc
    #
    # Since we also need the various test suite related dropins from the host's /etc,
    # we'll overlay our customizations on top of that
    mkdir -p "/var/lib/machines/$container/etc/systemd/dnssd"
    # Create 20 test services for each service type (_testServiceX._udp) and number them sequentially,
    # i.e. create services 0-19 for _testService0._udp, services 20-39 for _testService1._udp, and so on
    for stype in $(seq 0 $((SERVICE_TYPE_COUNT - 1))); do
        for sid in $(seq 0 $((SERVICE_COUNT - 1))); do
            svc=$((stype * SERVICE_COUNT + sid))

            cat >"/var/lib/machines/$container/etc/systemd/dnssd/test-service-$container-$svc.dnssd" <<EOF
[Service]
Name=Test Service $svc on %H
Type=_testService$stype._udp
Port=98010
TxtText=DC=Device PN=123456 SN=1234567890
EOF
        done
    done

    # To make things fast, spawn the container with a transient version of what's currently the host's
    # rootfs, with a couple of tweaks to make the container unique enough
    mkdir -p "/run/systemd/system/systemd-nspawn@$container.service.d"
    cat >"/run/systemd/system/systemd-nspawn@$container.service.d/override.conf" <<EOF
[Service]
ExecStart=
ExecStart=systemd-nspawn --quiet --link-journal=try-guest --keep-unit --machine=%i --boot \
                         --volatile=yes --directory=/ \
                         --inaccessible=/etc/machine-id \
                         --inaccessible=/etc/hostname \
                         --resolv-conf=replace-stub \
                         --network-zone=$CONTAINER_ZONE \
                         --overlay=/etc:/var/lib/machines/$container/etc::/etc \
                         --hostname=$container
EOF
}

check_both() {
    local service_id="${1:?}"
    local result_file="${2:?}"
    local i svc

    # We should get 20 services per container, 40 total
    if [[ "$(wc -l <"$result_file")" -ge 40 ]]; then
        # Check if the services we got are the correct ones
        for i in $(seq 0 $((SERVICE_TYPE_COUNT - 1))); do
            svc=$((service_id * SERVICE_COUNT + i))
            if ! grep "Test Service $svc on $CONTAINER_1" "$result_file" ||
               ! grep "Test Service $svc on $CONTAINER_2" "$result_file"; then
                return 1
            fi
        done

        # We got all records and all of them are what we expect
        return 0
    fi

    return 1
}

check_first() {
    local service_id="${1:?}"
    local result_file="${2:?}"
    local i svc

    # We should get 20 services per container
    if [[ "$(wc -l <"$result_file")" -ge 20 ]]; then
        # Check if the services we got are the correct ones
        for i in $(seq 0 $((SERVICE_TYPE_COUNT - 1))); do
            svc=$((service_id * SERVICE_COUNT + i))
            if ! grep "Test Service $svc on $CONTAINER_1" "$result_file"; then
                return 1
            fi
            # This check assumes the second container is unreachable, so this shouldn't happen
            if grep "Test Service $svc on $CONTAINER_2" "$result_file"; then
                echo >&2 "Found a record from an unreachable container"
                cat "$result_file"
                exit 1
            fi
        done

        # We got all records and all of them are what we expect
        return 0
    fi

    return 1
}

# The 'removed' events that arrived in $1 after byte offset $2, one match per line.
removed_events() {
    local file="${1:?}" off="${2:?}"

    tail -c "+$((off + 1))" "$file" | { grep -oE '"updateFlag":"removed"[^}]*"name":"[^"]*"' || :; }
}

# Did $1 get a 'removed' event after byte offset $2 whose text, up to and including the quoted
# name, contains the literal $3? Without $3, any removal counts.
removed_since() {
    local file="${1:?}" off="${2:?}" needle="${3:-}"

    removed_events "$file" "$off" | grep -F -e "$needle" >/dev/null
}

run_and_check_services() {
    local service_id="${1:?}"
    local check_func="${2:?}"
    local unit_name="varlinkctl-$service_id-$SRANDOM.service"
    local error_file out_file parameters service_type tmp_file

    out_file="$(mktemp)"
    error_file="$(mktemp)"
    tmp_file="$(mktemp)"
    service_type="_testService$service_id._udp"
    parameters="{ \"domain\": null, \"type\": \"$service_type\", \"ifindex\": ${BRIDGE_INDEX:?}, \"flags\": 16785432 }"

    # shellcheck disable=SC2064
    # Note: unregister the trap once it's fired, otherwise it'll get propagated to functions that call this
    #       one, *sigh*
    # The stop comes first, so the unit is gone before its output files are
    # removed, and is best-effort: a unit which already exited on its own must
    # not make the removal be skipped.
    trap "trap - RETURN; systemctl stop $unit_name 2>/dev/null || :; rm -f $out_file $error_file $tmp_file" RETURN

    systemd-run --unit="$unit_name" --service-type=exec -p StandardOutput="file:$out_file" -p StandardError="file:$error_file" \
        varlinkctl call --more /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.BrowseServices "$parameters"

    for _ in {0..14}; do
        # The response format, for reference (it's JSON-SEQ):
        #
        # {
        #   "browser_service_data": [
        #     {
        #       "updateFlag": true,
        #       "family": 10,
        #       "name": "Test Service 13 on test-mdns-1",
        #       "type": "_testService0._udp",
        #       "domain": "local",
        #       "interface": 3
        #     },
        #     ...
        #   ]
        # }
        if [[ -s "$out_file" ]]; then
            # Extract the service name from each valid record...
            # jq --slurp --raw-output \
            #     ".[].browser_service_data[] | select(.updateFlag == true and .type == \"$service_type\" and .family == 10).name" "$out_file" | sort | tee "$tmp_file"
            grep -o '"name":"[^"]*"' "$out_file" | sed 's/"name":"//;s/"//g' | sort | tee "$tmp_file"
            # ...and compare them with what we expect
            if "$check_func" "$service_id" "$tmp_file"; then
                return 0
            fi
        fi

        sleep 2
    done

    cat "$out_file"
    cat "$error_file"
    return 1
}

testcase_all_sequential() {
    : "Test each service type (sequentially)"
    resolvectl flush-caches
    for id in $(seq 0 $((SERVICE_TYPE_COUNT - 1))); do
        run_and_check_services "$id" check_both
    done

    echo testcase_end
}

testcase_all_parallel() {
    : "Test each service type (in parallel)"
    local pid pids=() rc=0
    resolvectl flush-caches
    for id in $(seq 0 $((SERVICE_TYPE_COUNT - 1))); do
        run_and_check_services "$id" check_both &
        pids+=("$!")
    done
    for pid in "${pids[@]}"; do
        wait "$pid" || rc=1
    done
    return "$rc"
}

testcase_single_service_multiple_times() {
    : "Test one service type multiple times"
    resolvectl flush-caches
    for _ in {0..4}; do
        run_and_check_services 4 check_both
    done
}

# Helper function to run browse services with a custom ifindex
run_and_check_services_with_ifindex() {
    local service_id="${1:?}"
    local check_func="${2:?}"
    local ifindex="${3:?}"
    local unit_name="varlinkctl-$service_id-$SRANDOM.service"
    local error_file out_file parameters service_type tmp_file

    out_file="$(mktemp)"
    error_file="$(mktemp)"
    tmp_file="$(mktemp)"
    service_type="_testService$service_id._udp"
    parameters="{ \"domain\": \"$service_type.local\", \"type\": null, \"ifindex\": $ifindex, \"flags\": 16785432 }"

    # shellcheck disable=SC2064
    # Note: same as above about unregistering the trap once it's fired
    trap "trap - RETURN; systemctl stop $unit_name 2>/dev/null || :; rm -f $out_file $error_file $tmp_file" RETURN

    systemd-run --unit="$unit_name" --service-type=exec -p StandardOutput="file:$out_file" -p StandardError="file:$error_file" \
        varlinkctl call --more /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.BrowseServices "$parameters"

    for _ in {0..14}; do
        if [[ -s "$out_file" ]]; then
            grep -o '"name":"[^"]*"' "$out_file" | sed 's/"name":"//;s/"//g' | sort | tee "$tmp_file"
            if "$check_func" "$service_id" "$tmp_file"; then
                return 0
            fi
        fi

        sleep 2
    done

    cat "$out_file"
    cat "$error_file"
    return 1
}

testcase_browse_all_interfaces_ifindex_zero() {
    : "Test browsing all interfaces with ifindex=0"
    resolvectl flush-caches
    # Both zero and null should discover services on all mDNS interfaces.
    run_and_check_services_with_ifindex 0 check_both 0
    run_and_check_services_with_ifindex 0 check_both null
}

testcase_browse_ifindex_zero_no_flap() {
    : "ifindex=0 browse must not emit spurious 'removed' events while publishers stay up"
    resolvectl flush-caches

    local out_file unit_name service_type added removed since orig_level
    local dummy="ravc-noflap"

    out_file="$(mktemp)"
    unit_name="varlinkctl-noflap-$SRANDOM.service"
    service_type="_testService5._udp"
    orig_level="$(resolvectl log-level)"
    since="$(date '+%Y-%m-%d %H:%M:%S')"

    # The flap only manifests when the browser reconciles >=2 same-family mDNS
    # scopes: the pre-fix code diffed the browser's global service list against
    # each scope's partial answer, spuriously removing services absent from that
    # one scope. The host normally has only the container bridge as an mDNS
    # interface, so add a service-less dummy link with mDNS enabled to guarantee a
    # second (empty) scope that the ifindex=0 reconciliation must combine. This
    # must succeed -- without the second scope the testcase asserts nothing, hence
    # assert_mdns_scope_exists() below.
    # Arm the cleanup before anything else can fail, so neither the fixed-name
    # link nor the output file leaks into later testcases: run_testcases runs
    # each testcase in its own subshell, whose EXIT trap fires however the
    # testcase ends. The browse unit may not exist yet, hence the best-effort
    # stop.
    # shellcheck disable=SC2064
    trap "resolvectl log-level $orig_level || :; systemctl stop $unit_name 2>/dev/null || :; \
          ip link del $dummy 2>/dev/null || :; rm -f $out_file" EXIT

    resolvectl log-level debug
    mdns_dummy_link_up "$dummy" 169.254.171.171/16
    assert_mdns_scope_exists "$dummy" "$since"

    # Long-running browse across *all* interfaces (ifindex=0). With the
    # combined-answer reconciliation there must be no 'removed' event as long as
    # every publisher stays up. Use --timeout=infinity: the subscription goes idle
    # once everything is discovered, and varlinkctl's default 45s idle timeout
    # would sever it (and the assertion) mid-observation.
    systemd-run --unit="$unit_name" --service-type=exec -p StandardOutput="file:$out_file" \
        varlinkctl call --more --timeout=infinity /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.BrowseServices \
        "$(browse_params "$service_type" "0")"

    # Wait until both containers' services (20 each, 40 total) have been
    # discovered. Count occurrences, not lines: varlinkctl --more emits compact
    # JSON-SEQ and one notify batches many entries onto a single line.
    for _ in {0..14}; do
        added="$(added_count "$out_file")"
        [[ "$added" -ge 40 ]] && break
        sleep 2
    done
    if [[ "${added:-0}" -lt 40 ]]; then
        echo >&2 "Did not discover the expected services on ifindex=0"
        cat "$out_file" >&2
        return 1
    fi

    # Observe a further window during which several continuous-query revisits
    # happen; a correct ifindex=0 browse emits zero 'removed' events while every
    # publisher stays up.
    sleep 12

    removed="$( { grep -o '"updateFlag":"removed"' "$out_file" || :; } | wc -l)"
    if [[ "${removed:-0}" -ne 0 ]]; then
        echo >&2 "Got $removed spurious 'removed' event(s) on ifindex=0 while all publishers were up:"
        grep -oE '"updateFlag":"removed"[^}]*"name":"[^"]*"' "$out_file" >&2 || :
        return 1
    fi

    echo testcase_end
}

# How many distinct instances has $1 seen added, counted once per address family?
added_instances() {
    { grep -oE '"updateFlag":"added"[^}]*"family":(2|10)[^}]*"name":"[^"]*"' "${1:?}" || :; } |
        sort -u | wc -l
}

# How many 'added' events has $1 seen?
added_count() {
    { grep -o '"updateFlag":"added"' "${1:?}" || :; } | wc -l
}

# Bring up a dummy link without services and with mDNS on, giving resolved an empty mDNS scope on
# it, one per address family. The caller's EXIT trap removes it. An interrupted earlier run may
# have left the link behind, so remove it first.
mdns_dummy_link_up() {
    local dummy="${1:?}" addr="${2:?}"

    ip link del "$dummy" 2>/dev/null || :
    ip link add "$dummy" type dummy
    ip link set "$dummy" up multicast on
    ip address add "$addr" dev "$dummy"
    resolvectl mdns "$dummy" yes
    [[ "$(resolvectl mdns "$dummy")" =~ :\ yes$ ]]
}

# Wait for resolved to log, since journal time $2, that it created an mDNS scope for link $1:
# resolvectl only shows the configured setting, and the scope also depends on link_relevant().
# Needs debug logging.
assert_mdns_scope_exists() {
    local ifname="${1:?}" since="${2:?}"
    local i

    for ((i = 0; i < 15; i++)); do
        if { journalctl -u systemd-resolved.service --since "$since" || :; } |
               grep "New scope on link $ifname, protocol mdns" >/dev/null; then
            return 0
        fi
        sleep 1
    done

    echo >&2 "resolved never created an mDNS scope for $ifname; the checks below would assert nothing"
    journalctl -u systemd-resolved.service --since "$since" >&2 || :
    return 1
}

# Wait up to ~10s for at least $3 subscriptions to join the querier for service type $2, as logged
# by resolved since journal time $1. Prints the count reached.
wait_for_joins() {
    local since="${1:?}" service_type="${2:?}" want="${3:?}" joins=0

    for _ in {0..9}; do
        joins="$( { journalctl -u systemd-resolved.service --since "$since" || :; } \
                  | { grep -c "Joining existing browse querier for $service_type" || :; })"
        [[ "$joins" -ge "$want" ]] && break
        sleep 1
    done
    echo "$joins"
    [[ "$joins" -ge "$want" ]]
}

testcase_browse_shared_querier() {
    : "Concurrent subscribers of one service type share a querier and each receives updates"
    resolvectl flush-caches

    local out1 out2 out3 err1 err2 err3 unit1 unit2 unit3 service_type params params3 n1 n2 n3 since joins
    local orig_level ok
    service_type="_testService8._udp"
    params="$(browse_params "$service_type" "${BRIDGE_INDEX:?}")"
    # The late joiner adds DNS|LLMNR_IPV4|LLMNR_IPV6|NO_CNAME, bits that do not change what an
    # mDNS browse sees, so it must still join the shared querier.
    params3="$(browse_params "$service_type" "${BRIDGE_INDEX:?}" \
        "$((BROWSE_FLAGS | (1 << 0) | (1 << 1) | (1 << 2) | (1 << 5)))")"
    out1="$(mktemp)"
    out2="$(mktemp)"
    out3="$(mktemp)"
    err1="$(mktemp)"
    err2="$(mktemp)"
    err3="$(mktemp)"
    unit1="varlinkctl-shared1-$SRANDOM.service"
    unit2="varlinkctl-shared2-$SRANDOM.service"
    unit3="varlinkctl-shared3-$SRANDOM.service"

    # An EXIT trap, since RETURN traps do not run when set -e aborts: the browse units must not
    # outlive the testcase, and the second container must get its network back. Restore the log
    # level we found, not a fixed one.
    orig_level="$(resolvectl log-level)"
    # shellcheck disable=SC2064
    trap "systemctl stop $unit1 $unit2 $unit3 2>/dev/null || :; resolvectl log-level $orig_level || :; \
          systemd-run -M $CONTAINER_2 --wait --pipe -- networkctl up host0 2>/dev/null || :; \
          rm -f $out1 $out2 $out3 $err1 $err2 $err3" EXIT

    # Debug logging, so that the sharing itself can be checked in the journal.
    resolvectl log-level debug
    since="$(date '+%Y-%m-%d %H:%M:%S')"

    # Two concurrent subscriptions to the same question, the second started once the first is served,
    # so that the first is the one that creates the querier. --timeout=infinity, as they go idle for
    # longer than varlinkctl's 45s default timeout, and the one that stays must last through the
    # ~120s expiry phase below.
    systemd-run --unit="$unit1" --service-type=exec \
        -p StandardOutput="file:$out1" -p StandardError="file:$err1" \
        varlinkctl call --more --timeout=infinity /run/systemd/resolve/io.systemd.Resolve \
        io.systemd.Resolve.BrowseServices "$params"
    local served=0
    for _ in {0..14}; do
        if [[ -s "$out1" ]]; then
            served=1
            break
        fi
        sleep 1
    done
    if [[ "$served" -ne 1 ]]; then
        echo >&2 "The first subscriber was never served"
        cat "$err1" >&2
        return 1
    fi
    systemd-run --unit="$unit2" --service-type=exec \
        -p StandardOutput="file:$out2" -p StandardError="file:$err2" \
        varlinkctl call --more --timeout=infinity /run/systemd/resolve/io.systemd.Resolve \
        io.systemd.Resolve.BrowseServices "$params"

    # Both subscribers must see all 40 services, 20 per container, over both families: 80 distinct
    # (family, instance) pairs.
    local both=0
    for _ in {0..14}; do
        n1="$(added_instances "$out1")"
        n2="$(added_instances "$out2")"
        if [[ "$n1" -ge 80 && "$n2" -ge 80 ]]; then
            both=1
            break
        fi
        sleep 2
    done
    if [[ "$both" -ne 1 ]]; then
        echo >&2 "Concurrent subscribers did not both discover both containers' services" \
                 "(n1=${n1:-0} n2=${n2:-0})"
        cat "$out1" "$err1" "$out2" "$err2" >&2
        return 1
    fi

    # The two subscriptions must share one querier: resolved logs that the second joined the first
    # one's querier.
    # One querier per subscriber would pass every other check in this testcase.
    if ! joins="$(wait_for_joins "$since" "$service_type" 1)"; then
        echo >&2 "The second subscriber did not join the first one's querier"
        journalctl -u systemd-resolved.service --since "$since" >&2 || :
        return 1
    fi

    # A late joiner of the same question is served a snapshot of the querier state and must not
    # need to wait for any wire traffic -- poll briefly only to absorb event-loop scheduling.
    systemd-run --unit="$unit3" --service-type=exec \
        -p StandardOutput="file:$out3" -p StandardError="file:$err3" \
        varlinkctl call --more --timeout=infinity /run/systemd/resolve/io.systemd.Resolve \
        io.systemd.Resolve.BrowseServices "$params3"
    local snap=0
    for _ in {0..9}; do
        n3="$(added_instances "$out3")"
        if [[ "$n3" -ge 80 ]]; then
            snap=1
            break
        fi
        sleep 1
    done
    if [[ "$snap" -ne 1 ]]; then
        echo >&2 "Late joiner did not receive the full initial snapshot (n3=${n3:-0})"
        cat "$out3" "$err3" >&2
        return 1
    fi

    # And it must have joined rather than started its own querier, whose first query the cache
    # would have answered with the same snapshot.
    if ! joins="$(wait_for_joins "$since" "$service_type" 2)"; then
        echo >&2 "The late joiner with extra non-mDNS flags started its own querier instead of joining" \
                 "(joins=$joins)"
        journalctl -u systemd-resolved.service --since "$since" >&2 || :
        return 1
    fi

    # When the subscriber that created the querier leaves, the others must not notice: every instance
    # is known and every publisher stays up, so for the next 12 seconds they must get nothing, neither
    # a removal nor an addition sent again. The removals below show that they are still served.
    local off2 off3
    off2="$(wc -c <"$out2")"
    off3="$(wc -c <"$out3")"

    systemctl stop "$unit1"
    sleep 12

    if tail -c "+$((off2 + 1))" "$out2" | grep '"updateFlag":' >/dev/null; then
        echo >&2 "Detaching a subscriber disturbed a surviving subscriber:"
        tail -c "+$((off2 + 1))" "$out2" >&2
        return 1
    fi
    if tail -c "+$((off3 + 1))" "$out3" | grep '"updateFlag":' >/dev/null; then
        echo >&2 "Detaching a subscriber disturbed the late joiner:"
        tail -c "+$((off3 + 1))" "$out3" >&2
        return 1
    fi

    # Take the second container off the network: once its records expire, every remaining
    # subscriber must get the removals of all of its instances on both address families, late
    # joiner included. Each removal's text up to the name holds its family.
    systemd-run -M "$CONTAINER_2" --wait --pipe -- networkctl down host0

    local removed2=0 removed3=0
    for _ in {0..99}; do
        removed2="$(removed_events "$out2" "$off2" | { grep "on $CONTAINER_2" || :; } |
                    sort -u | { grep -c . || :; })"
        removed3="$(removed_events "$out3" "$off3" | { grep "on $CONTAINER_2" || :; } |
                    sort -u | { grep -c . || :; })"
        [[ "$removed2" -ge $((2 * SERVICE_COUNT)) && "$removed3" -ge $((2 * SERVICE_COUNT)) ]] && break
        sleep 2
    done

    if [[ "$removed2" -lt $((2 * SERVICE_COUNT)) || "$removed3" -lt $((2 * SERVICE_COUNT)) ]]; then
        echo >&2 "Expiry removals were not fanned out to all subscribers" \
                 "(removed2=$removed2 removed3=$removed3, of $((2 * SERVICE_COUNT)) each)"
        cat "$out2" "$err2" "$out3" "$err3" >&2
        return 1
    fi

    # Only the second container's instances may go: the first one keeps answering.
    if removed_since "$out2" "$off2" "on $CONTAINER_1" ||
       removed_since "$out3" "$off3" "on $CONTAINER_1"; then
        echo >&2 "The expiry of $CONTAINER_2's records also removed $CONTAINER_1's instances:"
        cat "$out2" "$out3" >&2
        return 1
    fi

    # Restore the second container for the testcases that follow, and fail here if that does not
    # work rather than in one of them. wait-online is retried for loaded runners.
    systemd-run -M "$CONTAINER_2" --wait --pipe -- networkctl up host0
    ok=0
    for _ in {0..2}; do
        if systemd-run -M "$CONTAINER_2" --wait --pipe -- \
               /usr/lib/systemd/systemd-networkd-wait-online --ipv4 --ipv6 --interface=host0 \
               --operational-state=degraded --timeout=30; then
            ok=1
            break
        fi
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "Could not restore $CONTAINER_2's network; later testcases would fail against it"
        return 1
    fi

    echo testcase_end
}

testcase_browse_type_enumeration() {
    : "A browse of _services._dns-sd._udp must report the published types as types"

    local out_file error_file unit_name ok id pattern
    out_file="$(mktemp)"
    error_file="$(mktemp)"
    unit_name="varlinkctl-enum-$SRANDOM.service"

    # shellcheck disable=SC2064
    trap "systemctl stop $unit_name 2>/dev/null || :; rm -f $out_file $error_file" EXIT

    # RFC 6763 section 9: the enumeration question is a PTR query like any browse, asked through
    # the domain field, and its answers name types, not instances.
    systemd-run --unit="$unit_name" --service-type=exec \
        -p StandardOutput="file:$out_file" -p StandardError="file:$error_file" \
        varlinkctl call --more --timeout=infinity /run/systemd/resolve/io.systemd.Resolve \
        io.systemd.Resolve.BrowseServices "$(browse_params _services._dns-sd._udp "${BRIDGE_INDEX:?}")"

    # Every type the containers publish must be reported as a type, without an instance name, over
    # both families. A name would sit between the family and the type.
    ok=0
    for _ in {0..14}; do
        ok=1
        for id in $(seq 0 $((SERVICE_TYPE_COUNT - 1))); do
            pattern="\"updateFlag\":\"added\",\"family\":(2|10),\"type\":\"_testService$id\\._udp\""
            if [[ "$( { grep -oE "$pattern" "$out_file" || :; } | sort -u | wc -l)" -lt 2 ]]; then
                ok=0
                break
            fi
        done
        [[ "$ok" -eq 1 ]] && break
        sleep 2
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "The type enumeration did not report every published type without a name"
        cat "$out_file" "$error_file" >&2
        return 1
    fi

    # And none as the enumeration name itself.
    if grep -F '"name":"_services","type":"_dns-sd._udp"' "$out_file" >/dev/null; then
        echo >&2 "A type enumeration answer was reported as the enumeration question's own name:"
        cat "$out_file" >&2
        return 1
    fi

    echo testcase_end
}

testcase_browse_unrelated_scope_teardown() {
    : "Losing one link's mDNS scope must not withdraw services discovered on another link"
    resolvectl flush-caches

    local out0 outb err0 errb unit0 unitb service_type off0 offb params0 paramsb since orig_level
    local dummy="ravc-scoped" kept="ravc-kept"

    out0="$(mktemp)"
    outb="$(mktemp)"
    err0="$(mktemp)"
    errb="$(mktemp)"
    unit0="varlinkctl-scoped0-$SRANDOM.service"
    unitb="varlinkctl-scopedb-$SRANDOM.service"
    service_type="_testService9._udp"
    params0="$(browse_params "$service_type" "0")"
    paramsb="$(browse_params "$service_type" "${BRIDGE_INDEX:?}")"
    orig_level="$(resolvectl log-level)"
    since="$(date '+%Y-%m-%d %H:%M:%S')"

    # shellcheck disable=SC2064
    trap "resolvectl log-level $orig_level || :; systemctl stop $unit0 $unitb 2>/dev/null || :; \
          systemd-run -M $CONTAINER_1 --wait --pipe -- \
              rm -f /etc/systemd/dnssd/scopedalive.dnssd 2>/dev/null || :; \
          systemd-run -M $CONTAINER_1 --wait --pipe -- \
              systemctl reload systemd-resolved.service 2>/dev/null || :; \
          ip link del $dummy 2>/dev/null || :; ip link del $kept 2>/dev/null || :; \
          rm -f $out0 $outb $err0 $errb" EXIT

    # A second mDNS link, whose scope goes away while the browses run, and a third, which stays;
    # the services under test are on the bridge.
    resolvectl log-level debug
    mdns_dummy_link_up "$dummy" 169.254.172.172/16
    mdns_dummy_link_up "$kept" 169.254.173.173/16
    assert_mdns_scope_exists "$dummy" "$since"
    assert_mdns_scope_exists "$kept" "$since"

    # Two live subscriptions: one across all interfaces, one bound to the bridge. The purge that
    # the teardown below triggers is scoped to the vanishing link, so the bridge-bound one is skipped
    # outright while the ifindex=0 one reconciles against the scopes that remain.
    systemd-run --unit="$unit0" --service-type=exec \
        -p StandardOutput="file:$out0" -p StandardError="file:$err0" \
        varlinkctl call --more --timeout=infinity /run/systemd/resolve/io.systemd.Resolve \
        io.systemd.Resolve.BrowseServices "$params0"
    systemd-run --unit="$unitb" --service-type=exec \
        -p StandardOutput="file:$outb" -p StandardError="file:$errb" \
        varlinkctl call --more --timeout=infinity /run/systemd/resolve/io.systemd.Resolve \
        io.systemd.Resolve.BrowseServices "$paramsb"

    local ready=0 n0 nb
    for _ in {0..14}; do
        n0="$(added_instances "$out0")"
        nb="$(added_instances "$outb")"
        if [[ "$n0" -ge 80 && "$nb" -ge 80 ]]; then
            ready=1
            break
        fi
        sleep 2
    done
    if [[ "$ready" -ne 1 ]]; then
        echo >&2 "The subscribers did not both discover the services over both families (n0=${n0:-0} nb=${nb:-0})"
        cat "$out0" "$err0" "$outb" "$errb" >&2
        return 1
    fi

    # Checkpoint, then take the unrelated link's mDNS scope away and wait until resolved has
    # dropped it: the checks below would pass without the teardown too.
    off0="$(wc -c <"$out0")"
    offb="$(wc -c <"$outb")"
    since="$(date '+%Y-%m-%d %H:%M:%S')"
    resolvectl mdns "$dummy" no
    [[ "$(resolvectl mdns "$dummy")" =~ :\ no$ ]]
    local gone=0
    for _ in {0..14}; do
        if { journalctl -u systemd-resolved.service --since "$since" || :; } |
               grep "Removing scope on link $dummy, protocol mdns" >/dev/null; then
            gone=1
            break
        fi
        sleep 1
    done
    if [[ "$gone" -ne 1 ]]; then
        echo >&2 "resolved never removed the mDNS scope of $dummy; the checks below would assert nothing"
        journalctl -u systemd-resolved.service --since "$since" >&2 || :
        return 1
    fi

    # The continuous query covering all links must keep going: at this point of the backoff the
    # next one is due within about 32s, while the TTL re-confirmation queries are not due before
    # the records reach 80% of their 120s TTL. Only that browse asks on $kept: on the bridge, the
    # bridge-bound browse, which the teardown leaves alone, would pass the check by itself. Every
    # line logged before the teardown is in the journal by now, so the checkpoint can be exact.
    local asked_since asked=0
    asked_since="$(date '+%Y-%m-%d %H:%M:%S.%6N')"
    for _ in {0..44}; do
        if { journalctl -u systemd-resolved.service --since "$asked_since" -o cat || :; } |
               grep -F "for <$service_type.local IN PTR> scope mdns on $kept/" >/dev/null; then
            asked=1
            break
        fi
        sleep 1
    done
    if [[ "$asked" -ne 1 ]]; then
        echo >&2 "The browses stopped asking after an unrelated link's mDNS scope went away"
        journalctl -u systemd-resolved.service --since "$asked_since" >&2 || :
        return 1
    fi

    # Check first that the services still resolve.
    local ok=0
    for _ in {0..14}; do
        if resolvectl service "Test Service 180 on $CONTAINER_1" "$service_type" local >/dev/null; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "Services stopped resolving after an unrelated link's mDNS scope went away"
        return 1
    fi

    # Resolving works even with both subscriptions dead, and a dead subscription reports no
    # removals either. So check that both are alive: publish a new instance and require both to
    # report it. The EXIT trap drops its file only after the check below, which a goodbye for it
    # would trip.
    systemd-run -M "$CONTAINER_1" --wait --pipe -- tee /etc/systemd/dnssd/scopedalive.dnssd <<EOF
[Service]
Name=Scope Teardown Liveness Canary
Type=$service_type
Port=8010
TxtText=DC=Device PN=123456 SN=1234567890
EOF
    systemd-run -M "$CONTAINER_1" --wait --pipe -- systemctl reload systemd-resolved.service

    local alive=0
    for _ in {0..14}; do
        if grep "Scope Teardown Liveness Canary" "$out0" >/dev/null &&
           grep "Scope Teardown Liveness Canary" "$outb" >/dev/null; then
            alive=1
            break
        fi
        sleep 2
    done
    if [[ "$alive" -ne 1 ]]; then
        echo >&2 "A browse subscription did not survive the unrelated scope teardown:"
        cat "$out0" "$err0" "$outb" "$errb" >&2
        return 1
    fi

    # The check this testcase is named for: neither subscription reported a removal.
    if removed_since "$out0" "$off0" || removed_since "$outb" "$offb"; then
        echo >&2 "Tearing down an unrelated link's mDNS scope withdrew services from the browse:"
        tail -c "+$((off0 + 1))" "$out0" >&2
        tail -c "+$((offb + 1))" "$outb" >&2
        return 1
    fi

    echo testcase_end
}

testcase_second_unreachable() {
    : "Test each service type while the second container is unreachable"
    systemd-run -M "$CONTAINER_2" --wait --pipe -- networkctl down host0
    resolvectl flush-caches
    for id in $(seq 0 $((SERVICE_TYPE_COUNT - 1))); do
        run_and_check_services "$id" check_first
    done


    : "Test each service type after bringing the second container back up again"
    systemd-run -M "$CONTAINER_2" --wait --pipe -- networkctl up host0
    systemd-run -M "$CONTAINER_2" --wait --pipe -- \
        /usr/lib/systemd/systemd-networkd-wait-online --ipv4 --ipv6 --interface=host0 --operational-state=degraded --timeout=30
    for id in $(seq 0 $((SERVICE_TYPE_COUNT - 1))); do
        run_and_check_services "$id" check_both
    done
}

testcase_browse_remove_on_expiry() {
    : "A service that vanishes without a goodbye must be removed when its records expire"

    local out_file error_file unit_name service_type
    out_file="$(mktemp)"
    error_file="$(mktemp)"
    unit_name="varlinkctl-expiry-$SRANDOM.service"
    service_type="_testExpiry._udp"

    # An EXIT trap, since RETURN traps do not run when set -e aborts: the browse unit must not
    # outlive the testcase, and the second container must get its network back and drop the
    # canary's file however the testcase ends.
    # shellcheck disable=SC2064
    trap "systemctl stop $unit_name 2>/dev/null || :; \
          systemd-run -M $CONTAINER_2 --wait --pipe -- networkctl up host0 2>/dev/null || :; \
          systemd-run -M $CONTAINER_2 --wait --pipe -- \
              rm -f /etc/systemd/dnssd/expiry-canary.dnssd 2>/dev/null || :; \
          systemd-run -M $CONTAINER_2 --wait --pipe -- \
              systemctl reload systemd-resolved.service 2>/dev/null || :; \
          rm -f $out_file $error_file" EXIT

    # Publish a service type from the second container only: with a second publisher left, the
    # continuous query's answers would report the removal even without a working ladder.
    systemd-run -M "$CONTAINER_2" --wait --pipe -- tee /etc/systemd/dnssd/expiry-canary.dnssd <<EOF
[Service]
Name=Expiry Canary on %H
Type=$service_type
Port=8010
TxtText=DC=Device PN=123456 SN=1234567890
EOF
    # Reload to pick up the new file: a restart would also re-probe the container's other services.
    systemd-run -M "$CONTAINER_2" --wait --pipe -- systemctl reload systemd-resolved.service

    resolvectl flush-caches

    # --timeout=infinity: the subscription has to outlive the 120s TTL, and varlinkctl's default
    # 45s timeout would end it first.
    systemd-run --unit="$unit_name" --service-type=exec \
        -p StandardOutput="file:$out_file" -p StandardError="file:$error_file" \
        varlinkctl call --more --timeout=infinity /run/systemd/resolve/io.systemd.Resolve \
        io.systemd.Resolve.BrowseServices "$(browse_params "$service_type" "${BRIDGE_INDEX:?}")"

    # Wait until the canary has been discovered.
    local ok=0
    for _ in {0..14}; do
        if grep "on $CONTAINER_2" >/dev/null "$out_file"; then
            ok=1
            break
        fi
        sleep 2
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "Never discovered the expiry canary on $CONTAINER_2"
        cat "$out_file" "$error_file" >&2
        return 1
    fi

    # Checkpoint: only removals after the container goes away count.
    local off
    off="$(wc -c <"$out_file")"

    # Yank the second container off the network abruptly, without a goodbye, and without flushing
    # caches: with the canary's only publisher gone, the removal must come from the ladder pruning
    # the unanswered records at TTL expiry.
    systemd-run -M "$CONTAINER_2" --wait --pipe -- networkctl down host0

    # The records have MDNS_DEFAULT_TTL (120s), so poll for ~200s.
    local removed=0
    for _ in {0..99}; do
        if removed_since "${out_file}" "${off}" "on $CONTAINER_2"; then
            removed=1
            break
        fi
        sleep 2
    done

    if [[ "$removed" -ne 1 ]]; then
        echo >&2 "$CONTAINER_2 services were not removed after their records expired"
        cat "$out_file" "$error_file" >&2
        return 1
    fi

    # Restore the second container for the testcases that follow, and fail here if that does not
    # work. The EXIT trap drops the canary's file.
    systemd-run -M "$CONTAINER_2" --wait --pipe -- networkctl up host0
    ok=0
    for _ in {0..2}; do
        if systemd-run -M "$CONTAINER_2" --wait --pipe -- \
               /usr/lib/systemd/systemd-networkd-wait-online --ipv4 --ipv6 --interface=host0 \
               --operational-state=degraded --timeout=30; then
            ok=1
            break
        fi
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "Could not restore $CONTAINER_2's network; later testcases would fail against it"
        return 1
    fi

    echo testcase_end
}

: "Setup host & containers"
# Note: create the drop-in intentionally under /run/ and copy it manually into the containers
mkdir -p /run/systemd/resolved.conf.d/
cat >/run/systemd/resolved.conf.d/99-mdns-llmnr.conf <<EOF
[Resolve]
MulticastDNS=yes
LLMNR=yes
EOF

systemctl unmask systemd-resolved.service systemd-networkd.{service,socket} systemd-machined.service
systemctl enable --now systemd-resolved.service systemd-networkd.{socket,service} systemd-machined.service
systemctl reload systemd-resolved.service systemd-networkd.service

for container in "$CONTAINER_1" "$CONTAINER_2"; do
    create_container "$container"
    mkdir -p "/var/lib/machines/$container/etc/systemd/resolved.conf.d/"
    cp /run/systemd/resolved.conf.d/99-mdns-llmnr.conf "/var/lib/machines/$container/etc/systemd/resolved.conf.d/"
    touch "/var/lib/machines/$container/etc/hostname"
    systemctl daemon-reload
    machinectl start "$container"
    # Wait for the system bus to start...
    timeout 30s bash -xec "while ! systemd-run -M '$container' --wait --pipe true; do sleep 1; done"
    # ...and from there wait for the machine bootup to finish. We don't really care if the container
    # boots up in a degraded state, hence the `:`
    timeout 30s systemd-run -M "$container" --wait --pipe -- systemctl --wait is-system-running || :
    # Wait until the veth interface is configured and turn on mDNS and LLMNR
    systemd-run -M "$container" --wait --pipe -- \
        /usr/lib/systemd/systemd-networkd-wait-online --ipv4 --ipv6 --interface=host0 --operational-state=degraded --timeout=30
    systemd-run -M "$container" --wait --pipe -- resolvectl mdns host0 yes
    systemd-run -M "$container" --wait --pipe -- resolvectl llmnr host0 yes
    systemd-run -M "$container" --wait --pipe -- networkctl status --no-pager
    systemd-run -M "$container" --wait --pipe -- resolvectl status --no-pager
    [[ "$(systemd-run -M "$container" --wait --pipe -- resolvectl mdns host0)" =~ :\ yes$ ]]
    [[ "$(systemd-run -M "$container" --wait --pipe -- resolvectl llmnr host0)" =~ :\ yes$ ]]
done

BRIDGE_INDEX="$(<"/sys/class/net/vz-$CONTAINER_ZONE/ifindex")"
machinectl list
resolvectl mdns "vz-$CONTAINER_ZONE" on
resolvectl llmnr "vz-$CONTAINER_ZONE" on
networkctl status
resolvectl status

# Run the actual test cases (functions prefixed by testcase_)
run_testcases

touch /testok
