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

# Start a BrowseServices subscription on the bridge, writing its notifications to $2 and its errors
# to $3. It can idle for longer than varlinkctl's default 45s timeout, hence --timeout=infinity.
start_browse() {
    local unit_name="${1:?}" out_file="${2:?}" error_file="${3:?}" service_type="${4:?}"

    systemd-run --unit="$unit_name" --service-type=exec --collect \
        -p StandardOutput="file:$out_file" -p StandardError="file:$error_file" \
        varlinkctl call --more --timeout=infinity /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.BrowseServices \
        "$(browse_params "$service_type" "${BRIDGE_INDEX:?}")"
}

# The publishing container's resolved journal since $1, further arguments passed to journalctl.
publisher_journal() {
    local since="${1:?}"
    shift

    journalctl -M "$CONTAINER_2" -u systemd-resolved.service --since "$since" "$@" || :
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

# Start the second container's resolved again and check that mDNS is still on for host0.
restore_second_container_resolved() {
    systemd-run -M "$CONTAINER_2" --wait --pipe -- systemctl start systemd-resolved.service || return 1
    if ! [[ "$(systemd-run -M "$CONTAINER_2" --wait --pipe -- resolvectl mdns host0)" =~ :\ yes$ ]]; then
        echo >&2 "mDNS is off on $CONTAINER_2's host0 after restarting its resolved"
        return 1
    fi
}

testcase_mdns_goodbye_on_stop() {
    : "Stopping resolved must withdraw its published services promptly via goodbye"
    resolvectl flush-caches

    local out_file error_file unit_name service_type orig_level
    out_file="$(mktemp)"
    error_file="$(mktemp)"
    unit_name="varlinkctl-goodbye-$SRANDOM.service"
    service_type="_testService6._udp"
    orig_level="$(systemd-run -M "$CONTAINER_2" --wait --pipe -- resolvectl log-level)"

    # An EXIT trap, as an abort under set -e skips RETURN traps, armed before the testcase changes
    # anything. It also starts the container's resolved again for the testcases that follow, and puts
    # back its log level, which the restart resets but a failure before the stop leaves at debug.
    # shellcheck disable=SC2064
    trap "systemctl stop $unit_name 2>/dev/null || :; rm -f $out_file $error_file; \
          restore_second_container_resolved || exit 1; \
          systemd-run -M $CONTAINER_2 --wait --pipe -- resolvectl log-level $orig_level 2>/dev/null || :" EXIT

    start_browse "$unit_name" "$out_file" "$error_file" "$service_type"

    # Wait for all of the second container's instances of this type, over both address families:
    # the browser only reports 'removed' for what it has seen, and the check below counts every
    # instance per family. Each event's text up to the name holds its family.
    local ok=0 seen
    for _ in {0..29}; do
        seen="$( { grep -oE '"updateFlag":"added"[^}]*"name":"[^"]*"' "$out_file" || :; } \
                 | { grep "on $CONTAINER_2" || :; } | sort -u | { grep -c . || :; })"
        if [[ "$seen" -ge $((2 * SERVICE_COUNT)) ]]; then ok=1; break; fi
        sleep 2
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "Only discovered $seen of $((2 * SERVICE_COUNT)) $CONTAINER_2 instances, counted per address family"
        cat "$out_file" "$error_file" >&2
        return 1
    fi

    # The goodbyes must not withdraw the container's own address records. Get them into the cache, A
    # and AAAA, to check after the stop that each of them is still there. Match address records only:
    # the container's name also appears in the records of its 200 services, which would still match
    # after the flush this check is meant to catch.
    local addrs
    for _ in {0..9}; do
        resolvectl query -p mdns "$CONTAINER_2.local" >/dev/null || :
        addrs="$( { resolvectl show-cache || :; } | { grep -E "$CONTAINER_2\.local IN (A|AAAA) " || :; } | sort -u)"
        if [[ "$addrs" == *" IN A "* && "$addrs" == *" IN AAAA "* ]]; then break; fi
        sleep 1
    done
    if [[ "$addrs" != *" IN A "* || "$addrs" != *" IN AAAA "* ]]; then
        echo >&2 "Expected $CONTAINER_2's A and AAAA records in the cache, got: $addrs"
        resolvectl show-cache >&2 || :
        return 1
    fi

    # Debug logging for the probing and retransmission checks below; runtime-only, reset by the
    # restart.
    systemd-run -M "$CONTAINER_2" --wait --pipe -- resolvectl log-level debug
    local since journal
    since="$(systemd-run -M "$CONTAINER_2" --wait --pipe -- date '+%Y-%m-%d %H:%M:%S')"

    # Registering a service and unregistering it again, as busctl's disconnect does, must leave the
    # other records alone: probing them again would also cost them their goodbye below. Wait for the
    # withdrawal, then give any probing the two changes started time to finish.
    systemd-run -M "$CONTAINER_2" --wait --pipe -- \
        busctl call org.freedesktop.resolve1 /org/freedesktop/resolve1 org.freedesktop.resolve1.Manager \
        RegisterService "sssqqqaa{say}" regcanary "Registration Canary" _regcanary._udp 4711 0 0 0
    ok=0
    for _ in {0..9}; do
        if publisher_journal "$since" | grep -E "Withdrawing [0-9]+ DNS-SD record" >/dev/null; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "The registration canary was never withdrawn"
        publisher_journal "$since" >&2
        return 1
    fi
    sleep 2
    # Both checks on one copy of the journal, so that a failed journalctl cannot pass the second.
    # SRV and TXT lines only, as an address appearing on host0 gets probed too.
    journal="$(publisher_journal "$since")"
    if ! grep -E "Withdrawing [0-9]+ DNS-SD record" >/dev/null <<<"$journal"; then
        echo >&2 "Could not read back the publisher's journal"
        return 1
    fi
    if grep -E " IN (SRV|TXT) .* successfully probed" <<<"$journal" | grep -v "_regcanary" >&2; then
        echo >&2 "Registering and unregistering a service probed the records above again"
        return 1
    fi

    # Checkpoint the output, so that only 'removed' events after the stop count.
    local off
    off="$(wc -c <"$out_file")"

    # Stop resolved in the second container right after one more registration: its goodbyes must
    # make the browser report 'removed' well before the 120s TTL, and still carry every SRV and TXT
    # record (checked below). RegisterService() calls during the stop must fail with the
    # ShuttingDown error, matched by its message, as busctl does not print error names. They start
    # with the stop, so that waiting for the unit's state does not use up the second in which they
    # are refused: calls before the goodbyes are still accepted, but none may succeed once one was
    # refused. --auto-start=no keeps a call from queueing an activation job that cancels the stop.
    # shellcheck disable=SC2016
    systemd-run -M "$CONTAINER_2" --wait --pipe -- bash -ec '
        busctl --auto-start=no call org.freedesktop.resolve1 /org/freedesktop/resolve1 \
            org.freedesktop.resolve1.Manager RegisterService "sssqqqaa{say}" \
            stop-canary "Stop Canary" _stopcanary._udp 4711 0 0 0 >/dev/null
        systemctl stop systemd-resolved.service &
        stop_pid=$!
        seen=0
        for i in $(seq 1 1000); do
            kill -0 "$stop_pid" 2>/dev/null || break
            if out="$(busctl --auto-start=no call org.freedesktop.resolve1 /org/freedesktop/resolve1 \
                          org.freedesktop.resolve1.Manager RegisterService "sssqqqaa{say}" \
                          "shutdown-canary-$i" "Shutdown Canary $i" _shutdownbye._udp 4711 0 0 0 2>&1)"; then
                if [ "$seen" -eq 1 ]; then
                    echo "RegisterService() succeeded after one was refused" >&2
                    exit 1
                fi
            else
                case "$out" in
                    *"Refusing to register a DNS-SD service while shutting down"*) seen=1 ;;
                esac
            fi
            sleep 0.01
        done
        wait "$stop_pid"
        if [ "$seen" -ne 1 ]; then
            echo "No RegisterService() call was refused while systemd-resolved was shutting down" >&2
            exit 1
        fi'

    # Count distinct withdrawn instances per address family rather than stop at the first: each of
    # host0's two scopes sends its own goodbye, the goodbye for 200 services spans several
    # packets, and a truncated emission would still withdraw a random subset.
    local removed_names removed=0
    for _ in {0..29}; do  # up to 60s, well below the 120s record TTL
        removed_names="$(removed_events "$out_file" "$off" \
                         | { grep "on $CONTAINER_2" || :; } \
                         | sed 's/.*"family":\([0-9]*\),"name":"\(.*\)"$/\1 \2/' | sort -u)"
        removed="$(printf '%s\n' "$removed_names" | { grep -c . || :; })"
        if [[ "$removed" -ge $((2 * SERVICE_COUNT)) ]]; then
            break
        fi
        sleep 2
    done

    if [[ "$removed" -lt $((2 * SERVICE_COUNT)) ]]; then
        echo >&2 "Only $removed of $((2 * SERVICE_COUNT)) $CONTAINER_2 instances, counted per address family, were 'removed' after stopping its resolved (goodbye missing on a scope, or truncated?):"
        printf '%s\n' "$removed_names" >&2
        cat "$out_file" "$error_file" >&2
        return 1
    fi

    # The container's address records must have survived the goodbyes. A goodbye keeps a record
    # cached for another second (RFC 6762 section 10.1), the second goodbye renews that, and the cache
    # is pruned once a second: wait that out, but no longer, as with the container's resolver down
    # nothing refreshes their 120s TTL.
    sleep 3
    local cache_now
    cache_now="$(resolvectl show-cache)"
    if comm -13 <(grep -E "$CONTAINER_2\.local IN (A|AAAA) " <<<"$cache_now" | sort -u) \
                <(printf '%s\n' "$addrs") | grep . >&2; then
        echo >&2 "The container's address records above did not survive its service withdrawal"
        resolvectl show-cache >&2 || :
        return 1
    fi

    # The goodbyes go out twice, one second apart, like announcements (RFC 6762 section 8.3). Count
    # the passes in which both of host0's mDNS scopes, IPv4 and IPv6, carried at least as many
    # records as the services' PTR, SRV and TXT records and their types' enumeration PTRs, each
    # logging one emission line: the browser's 'removed' events need the PTRs only. Poll, as the
    # journal can lag behind.
    local goodbyes=0
    for _ in {0..9}; do
        journal="$(publisher_journal "$since")"
        goodbyes="$(awk -v min=$((3 * SERVICE_TYPE_COUNT * SERVICE_COUNT + SERVICE_TYPE_COUNT)) '
            /Sending mDNS goodbye announcements/ { if (full >= 2) passes++; full = 0; in_pass = 1; next }
            in_pass && match($0, /carrying [0-9]+ record\(s\)/) {
                split(substr($0, RSTART), f, " "); if (f[2] + 0 >= min) full++ }
            END { if (full >= 2) passes++; print passes + 0 }' <<<"$journal")"
        if [[ "$goodbyes" -ge 2 ]]; then break; fi
        sleep 1
    done
    if [[ "$goodbyes" -lt 2 ]]; then
        echo >&2 "Expected 2 goodbye transmissions carrying every service record on both scopes, saw $goodbyes"
        publisher_journal "$since" >&2
        return 1
    fi

    # The goodbye for the container's 200 services does not fit into one packet, and the emission
    # line reports how many packets each scope's emission took: one would mean the split is gone.
    # Only full emissions count, as a withdrawal's retransmission can go out in between, in one packet.
    local packets
    packets="$(awk -v recs=$((3 * SERVICE_TYPE_COUNT * SERVICE_COUNT + SERVICE_TYPE_COUNT)) '
        /Sending mDNS goodbye announcements/ { in_pass = 1; next }
        in_pass && match($0, /Emitted [0-9]+ mDNS announcement packet\(s\) carrying [1-9]/) {
            split(substr($0, RSTART), f, " ")
            if (f[7] + 0 >= recs && (!min || f[2] + 0 < min)) min = f[2] + 0 }
        END { print min + 0 }' <<<"$journal")"
    if [[ "$packets" -lt 2 ]]; then
        echo >&2 "A goodbye pass fit into $packets packet(s); the announcement is not being split"
        publisher_journal "$since" >&2
        return 1
    fi

    # And a second apart. Take both timestamps from the journal, one per pass: timing the stop from
    # here would mostly measure its own round trip.
    local gap_msec
    gap_msec="$( publisher_journal "$since" -o short-unix \
                 | awk '/Sending mDNS goodbye announcements/ { if (!first) first = $1; else last = $1 }
                        END { if (first && last) printf "%d\n", (last - first) * 1000; else print -1 }')"
    if [[ "$gap_msec" -lt 900 || "$gap_msec" -gt 3000 ]]; then
        echo >&2 "The two goodbye passes were ${gap_msec}ms apart, not one second"
        publisher_journal "$since" >&2
        return 1
    fi

    echo testcase_end
}

# Start the host's resolved again and check that mDNS is still on for the bridge.
restore_host_resolved() {
    systemctl start systemd-resolved.service || return 1
    if ! [[ "$(resolvectl mdns "vz-$CONTAINER_ZONE")" =~ :\ yes$ ]]; then
        echo >&2 "mDNS is off on the bridge after restarting resolved"
        return 1
    fi
}

testcase_mdns_no_goodbye_without_services() {
    : "A resolved with no published services must stop without goodbyes or the grace second"

    # The host's resolved publishes no DNS-SD services. Starting it again in the trap resets the debug
    # log level; the trap also puts it back itself, for when the stop fails.
    local since ok journal orig_level
    orig_level="$(resolvectl log-level)"

    # Arm the restore before changing anything, so that the host's resolver comes back however this
    # testcase ends.
    # shellcheck disable=SC2064
    trap "restore_host_resolved || exit 1; resolvectl log-level $orig_level || :" EXIT

    resolvectl log-level debug
    since="$(date '+%Y-%m-%d %H:%M:%S')"

    systemctl stop systemd-resolved.service

    # Check the daemon's own log rather than time the stop, which would measure bus round trips and
    # cgroup teardown as much as the daemon: the fast path's line must appear, the goodbye line must
    # not. Wait for the former first, or an incomplete journal would pass the absence check.
    ok=0
    for _ in {0..9}; do
        journalctl --sync || :
        # Capture first: piped into grep, a failing journalctl would make the negative check pass.
        journal="$(journalctl -u systemd-resolved.service --since "$since")"
        if grep "exiting right away" >/dev/null <<<"$journal"; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "Never saw a service-less resolved take its no-goodbye exit path:"
        echo >&2 "$journal"
        return 1
    fi
    if grep "Sending mDNS goodbye announcements" >/dev/null <<<"$journal"; then
        echo >&2 "A service-less resolved sent goodbye announcements on stop:"
        echo >&2 "$journal"
        return 1
    fi

    echo testcase_end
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

    local out_file unit_name service_type added removed
    local dummy="ravc-noflap"

    out_file="$(mktemp)"
    unit_name="varlinkctl-noflap-$SRANDOM.service"
    service_type="_testService5._udp"

    # The flap only manifests when the browser reconciles >=2 same-family mDNS
    # scopes: the pre-fix code diffed the browser's global service list against
    # each scope's partial answer, spuriously removing services absent from that
    # one scope. The host normally has only the container bridge as an mDNS
    # interface, so add a service-less dummy link with mDNS enabled to guarantee a
    # second (empty) scope that the ifindex=0 reconciliation must combine. This
    # must succeed -- without the second scope the testcase asserts nothing.
    # A previously interrupted run may have leaked the fixed-name link: RETURN traps
    # do not fire when set -e aborts a function mid-flight, so clear it first to keep
    # re-runs self-healing instead of tripping over EEXIST here.
    ip link del "$dummy" 2>/dev/null || :
    ip link add "$dummy" type dummy
    # Arm the cleanup before anything else can fail, so neither the fixed-name
    # link nor the output file leaks into later testcases: run_testcases runs
    # each testcase in its own subshell, whose EXIT trap fires however the
    # testcase ends. The browse unit may not exist yet, hence the best-effort
    # stop.
    # shellcheck disable=SC2064
    trap "systemctl stop $unit_name 2>/dev/null || :; ip link del $dummy 2>/dev/null || :; rm -f $out_file" EXIT
    ip link set "$dummy" up multicast on
    ip address add 169.254.171.171/16 dev "$dummy"
    resolvectl mdns "$dummy" yes
    [[ "$(resolvectl mdns "$dummy")" =~ :\ yes$ ]]
    sleep 2  # let resolved create the scope before we start browsing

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
        added="$( { grep -o '"updateFlag":"added"' "$out_file" || :; } | wc -l)"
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

testcase_second_unreachable() {
    : "Test each service type while the second container is unreachable"
    systemd-run -M "$CONTAINER_2" --wait --pipe -- networkctl down host0
    # Earlier testcases make the second container's resolved announce its services again, and packets
    # received before the link went down can still be processed after a single flush. Flush until the
    # cache holds no record of that container.
    local clean=0 cache_dump
    for _ in {0..29}; do
        resolvectl flush-caches
        sleep 1
        # Capture first: in a negated pipeline, a failing resolvectl would pass for a clean cache.
        if cache_dump="$(resolvectl show-cache)" && ! grep "$CONTAINER_2" >/dev/null <<<"$cache_dump"; then
            clean=1
            break
        fi
    done
    if [[ "$clean" -ne 1 ]]; then
        echo >&2 "Cache could not be cleaned of $CONTAINER_2 records after its link went down"
        resolvectl show-cache >&2
        return 1
    fi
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

: "Setup host & containers"
# Note: create the drop-in intentionally under /run/ and copy it manually into the containers
mkdir -p /run/systemd/resolved.conf.d/
cat >/run/systemd/resolved.conf.d/99-mdns-llmnr.conf <<EOF
[Resolve]
MulticastDNS=yes
LLMNR=yes
EOF

# A fixed subnet for the zone bridge, and otherwise the settings of 80-container-vz.network. With its
# Address=0.0.0.0/24, networkd acquires a new address for the bridge when the carrier comes back, as it
# does while the first container joins, but the DHCP server keeps handing out leases in the old subnet:
# the host then cannot reach the containers over IPv4, and testcase_mdns_goodbye_on_stop needs both
# address families.
mkdir -p /run/systemd/network/
cat >/run/systemd/network/10-test-89-zone.network <<EOF
[Match]
Kind=bridge
Name=vz-$CONTAINER_ZONE

[Link]
RequiredForOnline=no

[Network]
Address=192.168.89.1/24
LinkLocalAddressing=yes
DHCPServer=yes
IPMasquerade=both
LLDP=yes
EmitLLDP=customer-bridge
IPv6AcceptRA=no
IPv6SendRA=yes

[DHCPServer]
PersistLeases=runtime
LocalLeaseDomain=_dhcp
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
