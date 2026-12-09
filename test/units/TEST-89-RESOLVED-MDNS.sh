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
# The conformance subtest resolves one of the generated services end to end. The
# prefixes are this file's own building blocks; what the subtest gets is the
# assembled fixture exported below -- one source of truth for both files.
FIXTURE_SERVICE_NAME_PREFIX="Test Service"
FIXTURE_SERVICE_TYPE_PREFIX="_testService"
FIXTURE_SERVICE_PORT=8010
# One assembled instance of the fixture, for subtests that resolve it by name: assembling it there
# from the prefixes would silently go stale the moment the .dnssd generation below is reshaped.
FIXTURE_SERVICE_INSTANCE="$FIXTURE_SERVICE_NAME_PREFIX 0 on $CONTAINER_1"
FIXTURE_SERVICE_TYPE="${FIXTURE_SERVICE_TYPE_PREFIX}0._udp"
# SD_RESOLVED_MDNS_IPV4|SD_RESOLVED_MDNS_IPV6|SD_RESOLVED_NO_ZONE|SD_RESOLVED_NO_STALE: what every
# browse call asks with, here and in the conformance subtest -- exported so there is one value.
BROWSE_SERVICE_FLAGS=16785432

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
Name=$FIXTURE_SERVICE_NAME_PREFIX $svc on %H
Type=$FIXTURE_SERVICE_TYPE_PREFIX$stype._udp
Port=$FIXTURE_SERVICE_PORT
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
            if ! grep "$FIXTURE_SERVICE_NAME_PREFIX $svc on $CONTAINER_1" "$result_file" ||
               ! grep "$FIXTURE_SERVICE_NAME_PREFIX $svc on $CONTAINER_2" "$result_file"; then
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
            if ! grep "$FIXTURE_SERVICE_NAME_PREFIX $svc on $CONTAINER_1" "$result_file"; then
                return 1
            fi
            # This check assumes the second container is unreachable, so this shouldn't happen
            if grep "$FIXTURE_SERVICE_NAME_PREFIX $svc on $CONTAINER_2" "$result_file"; then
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
    service_type="${FIXTURE_SERVICE_TYPE_PREFIX}$service_id._udp"
    parameters="{ \"domain\": null, \"type\": \"$service_type\", \"ifindex\": ${BRIDGE_INDEX:?}, \"flags\": $BROWSE_SERVICE_FLAGS }"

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

# Write a canary .dnssd file into the second container. The port change in
# testcase_mdns_runtime_withdrawal expects Port=8010.
write_dnssd_file() {
    local id="${1:?}" name="${2:?}" service_type="${3:?}" extra="${4:-}"

    systemd-run -M "$CONTAINER_2" --wait --pipe -- tee "/etc/systemd/dnssd/$id.dnssd" <<EOF
[Service]
Name=$name
Type=$service_type
Port=8010
TxtText=DC=Device PN=123456 SN=1234567890
$extra
EOF
}

# Does an mDNS PTR lookup of $1 return a record containing $2 (default: $1)? Match "IN PTR" too, as
# resolvectl's message for a failed lookup also contains the name.
mdns_ptr_answer_has() {
    local name="${1:?}" needle="${2:-$1}" out

    out="$(resolvectl query -p mdns -t PTR "$name" 2>&1 || :)"
    grep -F "IN PTR" <<<"$out" | grep -F "$needle" >/dev/null
}

# Does one PTR lookup of $1 list $2 but not $3? Requiring $2 keeps a failed lookup from passing.
mdns_ptr_answer_has_and_lacks() {
    local name="${1:?}" present="${2:?}" absent="${3:?}" out

    out="$(resolvectl query -p mdns -t PTR "$name" 2>&1 || :)"
    out="$(grep -F "IN PTR" <<<"$out" || :)"
    grep -F "$present" >/dev/null <<<"$out" && ! grep -F "$absent" >/dev/null <<<"$out"
}

# The same lookup in the second container, whose resolved answers it from its own zone: the host's may
# answer from its cache.
publisher_ptr_answer_has_and_lacks() {
    local name="${1:?}" present="${2:?}" absent="${3:?}" out

    out="$(systemd-run -M "$CONTAINER_2" --wait --pipe -- resolvectl query -p mdns -t PTR "$name" 2>&1 || :)"
    out="$(grep -F "IN PTR" <<<"$out" || :)"
    grep -F "$present" >/dev/null <<<"$out" && ! grep -F "$absent" >/dev/null <<<"$out"
}

# The publishing container's resolved journal since $1, further arguments passed to journalctl.
publisher_journal() {
    local since="${1:?}"
    shift

    journalctl -M "$CONTAINER_2" -u systemd-resolved.service --since "$since" "$@" || :
}

# N from the publisher's latest 'Withdrawing N DNS-SD record(s)' line since $1, -1 if none shows
# up in time. N counts the records past the published-record filter, before the per-scope one.
publisher_withdrawn_count() {
    local since="${1:?}" n

    for _ in {0..9}; do
        n="$(publisher_journal "$since" \
             | awk 'match($0, /Withdrawing [0-9]+ DNS-SD record/) { split(substr($0, RSTART), f, " "); n = f[2] }
                    END { print (n == "" ? -1 : n) }')"
        [[ "$n" != -1 ]] && break
        sleep 1
    done
    echo "$n"
}

# What the first transmission of the publisher's latest withdrawal since $1 carried on each of
# host0's two mDNS scopes, as record counts, e.g. "4 4": the emission lines between its 'Withdrawing'
# line and the scheduling of its retransmission. Empty if that does not show up in time.
publisher_withdrawal_carried() {
    local since="${1:?}" carried

    for _ in {0..9}; do
        carried="$(publisher_journal "$since" \
                   | awk '/Withdrawing [0-9]+ DNS-SD record/ { split("", c); n = 0; armed = 1; res = ""; next }
                          armed && match($0, /carrying [0-9]+ record\(s\)/) { split(substr($0, RSTART), f, " "); c[++n] = f[2] }
                          armed && /Scheduling the mDNS withdrawal retransmission/ {
                              for (i = 1; i <= n; i++) res = res (i > 1 ? " " : "") c[i]; armed = 0 }
                          END { print res }')"
        [[ -n "$carried" ]] && break
        sleep 1
    done
    echo "$carried"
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

# Register a DNS-SD service in the second container from a bus client that stays connected, as
# resolved unregisters a service when its client goes (busctl would disconnect right away). The
# client is python3 with libsystemd loaded via ctypes. Under the sanitizers, it gets the ASan runtime
# preloaded, as the interpreter itself is not instrumented.
start_bus_service_client() {
    local unit="${1:?}" id="${2:?}" name="${3:?}" service_type="${4:?}"

    systemd-run -M "$CONTAINER_2" --unit="$unit" --service-type=exec --collect \
        -p EnvironmentFile=-/usr/lib/systemd/systemd-asan-env -- python3 -c '
import ctypes, sys, time
sd = ctypes.CDLL("libsystemd.so.0")
bus = ctypes.c_void_p()
r = sd.sd_bus_open_system(ctypes.byref(bus))
assert r >= 0, r
r = sd.sd_bus_call_method(
        bus, b"org.freedesktop.resolve1", b"/org/freedesktop/resolve1",
        b"org.freedesktop.resolve1.Manager", b"RegisterService", None, None,
        b"sssqqqaa{say}",
        sys.argv[1].encode(), sys.argv[2].encode(), sys.argv[3].encode(),
        ctypes.c_int(8010), ctypes.c_int(0), ctypes.c_int(0), ctypes.c_uint(0))
assert r >= 0, r
time.sleep(3600)
' "$id" "$name" "$service_type"
}

testcase_mdns_bus_client_vanish_withdrawal() {
    : "A bus-registered service must be withdrawn with a goodbye when its client vanishes"

    resolvectl flush-caches

    local out_file error_file unit_name service_type off ok removed
    out_file="$(mktemp)"
    error_file="$(mktemp)"
    unit_name="varlinkctl-vanish-$SRANDOM.service"
    service_type="_vanishBye._udp"

    # shellcheck disable=SC2064
    trap "systemctl stop $unit_name 2>/dev/null || :; \
          systemd-run -M $CONTAINER_2 --wait --pipe -- systemctl stop vanish-client.service 2>/dev/null || :; \
          rm -f $out_file $error_file" EXIT

    # Register a service from a client that keeps its connection open until it is SIGKILLed below.
    # resolved must then withdraw the service with a goodbye.
    start_bus_service_client vanish-client.service vanishbye "Vanish Canary" "$service_type"

    start_browse "$unit_name" "$out_file" "$error_file" "$service_type"

    ok=0
    for _ in {0..14}; do
        if grep "Vanish Canary" "$out_file" >/dev/null; then
            ok=1
            break
        fi
        sleep 2
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "Never discovered the bus-registered canary"
        journalctl -M "$CONTAINER_2" -u vanish-client.service >&2 || :
        cat "$out_file" "$error_file" >&2
        return 1
    fi

    # The registration must also have published its type's enumeration PTR (RFC 6763 section 9).
    ok=0
    for _ in {0..14}; do
        if mdns_ptr_answer_has _services._dns-sd._udp.local "$service_type.local"; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "The type enumeration never offered $service_type"
        resolvectl query -p mdns -t PTR _services._dns-sd._udp.local >&2 || :
        return 1
    fi

    # Checkpoint, then SIGKILL the client, so that it cannot unregister the service itself.
    off="$(wc -c <"$out_file")"
    systemd-run -M "$CONTAINER_2" --wait --pipe -- systemctl kill --signal=SIGKILL vanish-client.service

    removed=0
    for _ in {0..14}; do
        if removed_since "$out_file" "$off" "Vanish Canary"; then
            removed=1
            break
        fi
        sleep 1
    done
    if [[ "$removed" -ne 1 ]]; then
        echo >&2 "The canary was not withdrawn after its registering client vanished"
        cat "$out_file" "$error_file" >&2
        return 1
    fi

    # It was the only instance of its type, so the type must leave the enumeration with it, in the
    # browser's cache and in the publisher's zone. The first test type must still answer, which keeps a
    # failed lookup from passing.
    ok=0
    for _ in {0..14}; do
        if mdns_ptr_answer_has_and_lacks _services._dns-sd._udp.local _testService0._udp.local \
                "$service_type.local" &&
           publisher_ptr_answer_has_and_lacks _services._dns-sd._udp.local _testService0._udp.local \
                "$service_type.local"; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "The type enumeration PTR outlived the only instance of its type"
        resolvectl query -p mdns -t PTR _services._dns-sd._udp.local >&2 || :
        return 1
    fi

    echo testcase_end
}

testcase_mdns_conflict_rename() {
    : "A registered service that loses a conflict must be renamed without probing other records again"

    resolvectl flush-caches

    local out_file error_file unit_name service_type orig_level since ok journal renamed off
    out_file="$(mktemp)"
    error_file="$(mktemp)"
    unit_name="varlinkctl-conflict-$SRANDOM.service"
    service_type="_conflictBye._udp"
    orig_level="$(systemd-run -M "$CONTAINER_2" --wait --pipe -- resolvectl log-level)"

    # shellcheck disable=SC2064
    trap "systemctl stop $unit_name 2>/dev/null || :; \
          systemd-run -M $CONTAINER_2 --wait --pipe -- systemctl stop conflict-client.service 2>/dev/null || :; \
          systemd-run -M $CONTAINER_2 --wait --pipe -- resolvectl log-level $orig_level 2>/dev/null || :; \
          systemd-run -M $CONTAINER_1 --wait --pipe -- rm -f /etc/systemd/dnssd/conflict-canary.dnssd 2>/dev/null || :; \
          systemd-run -M $CONTAINER_1 --wait --pipe -- systemctl reload systemd-resolved.service 2>/dev/null || :; \
          rm -f $out_file $error_file" EXIT

    # The first container publishes the instance before the second one registers it, on a port above
    # the client's 8010: the browser can list the instance while its probes still run, and
    # simultaneous probes go to the greater SRV (RFC 6762 section 8.2), with equal ports the second
    # container's, by host name.
    systemd-run -M "$CONTAINER_1" --wait --pipe -- tee /etc/systemd/dnssd/conflict-canary.dnssd <<EOF
[Service]
Name=Conflict Canary
Type=$service_type
Port=8011
EOF
    systemd-run -M "$CONTAINER_1" --wait --pipe -- systemctl reload systemd-resolved.service

    start_browse "$unit_name" "$out_file" "$error_file" "$service_type"

    ok=0
    for _ in {0..14}; do
        if grep -F '"name":"Conflict Canary"' "$out_file" >/dev/null; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "Never discovered the first container's canary"
        cat "$out_file" "$error_file" >&2
        return 1
    fi

    systemd-run -M "$CONTAINER_2" --wait --pipe -- resolvectl log-level debug
    since="$(systemd-run -M "$CONTAINER_2" --wait --pipe -- date '+%Y-%m-%d %H:%M:%S')"

    # The second container registers the same instance. The first container answers its probe, so
    # the service must take a new name, the old one with a number appended, while nothing else
    # probes. Checkpoint the browser's output first, for the check that it keeps the first container's
    # instance.
    off="$(wc -c <"$out_file")"
    start_bus_service_client conflict-client.service conflictbye "Conflict Canary" "$service_type"

    ok=0
    for _ in {0..14}; do
        if grep -E '"name":"Conflict Canary[0-9]+"' "$out_file" >/dev/null; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "The second container's canary was not renamed after losing the conflict"
        journalctl -M "$CONTAINER_2" -u conflict-client.service >&2 || :
        publisher_journal "$since" >&2
        cat "$out_file" "$error_file" >&2
        return 1
    fi

    # Only the canary may have finished probing, under its new name: neither the registration nor
    # the rename may probe the second container's other records again. Poll for the renamed
    # canary's line first, as the journal can lag behind, and run the checks below on that copy, so
    # that a failed journalctl cannot pass them. resolved prints the space in the name as \032. SRV
    # and TXT lines only, as an address appearing on host0 gets probed too.
    renamed='Record Conflict\\032Canary[0-9]+\.'"$service_type"'\.local IN (SRV|TXT) .* successfully probed'
    ok=0
    for _ in {0..9}; do
        journal="$(publisher_journal "$since")"
        if grep -E "$renamed" >/dev/null <<<"$journal"; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "Never saw the renamed canary finish probing"
        echo >&2 "$journal"
        return 1
    fi
    if grep -E " IN (SRV|TXT) .* successfully probed" <<<"$journal" | grep -v -E "$renamed" >&2; then
        echo >&2 "Registering or renaming the canary probed the records above again"
        return 1
    fi

    # The old name belongs to the first container now, so the rename must send no goodbye for it: one
    # for its PTR would make peers drop that container's instance. Check the publisher's log: the
    # generic withdrawal path logs 'Withdrawing' even when it sends nothing, so its absence shows that
    # the rename took its own path, which leaves a lost name silently. The browser must not have
    # dropped the first container's instance either, though on its own it proves little: it may ask
    # again after a goodbye and get that container's answer.
    if grep -E "Withdrawing [0-9]+ DNS-SD record|Scheduling the mDNS withdrawal retransmission" <<<"$journal" >&2; then
        echo >&2 "Renaming the canary sent a goodbye for the old name, which is the first container's"
        return 1
    fi
    sleep 2
    if removed_since "$out_file" "$off" '"name":"Conflict Canary"'; then
        echo >&2 "The browser dropped the first container's instance when the second container's was renamed"
        tail -c "+$((off + 1))" "$out_file" >&2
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

testcase_mdns_runtime_withdrawal() {
    : "Unregistering a service or dropping its file on reload must withdraw exactly that service"
    resolvectl flush-caches

    local out_file error_file unit_name service_type sub_type selective_name off orig_level
    out_file="$(mktemp)"
    error_file="$(mktemp)"
    unit_name="varlinkctl-withdraw-$SRANDOM.service"
    service_type="_withdrawBye._udp"
    sub_type="_printer"
    selective_name="$sub_type._sub.$service_type.local"
    orig_level="$(systemd-run -M "$CONTAINER_2" --wait --pipe -- resolvectl log-level)"

    # An EXIT trap, as an abort under set -e skips RETURN traps, armed before the testcase changes
    # anything. It also takes back the canaries a failure may have left published, reloading only
    # then: a reload re-probes and re-announces every record, right before testcase_second_unreachable
    # takes the container off the network. And it puts back the publisher's log level, which the
    # checks below raise to debug.
    # shellcheck disable=SC2064
    trap "systemctl stop $unit_name 2>/dev/null || :; rm -f $out_file $error_file; \
          systemd-run -M $CONTAINER_2 --wait --pipe -- bash -c 'if rm -fv /etc/systemd/dnssd/{unregbye,reloadbye,keepbye}.dnssd | grep . >/dev/null; then \
                                                                    systemctl reload systemd-resolved.service; fi' 2>/dev/null || :; \
          systemd-run -M $CONTAINER_2 --wait --pipe -- resolvectl log-level $orig_level 2>/dev/null || :" EXIT

    # Three canary services in the second container, with ids that need no escaping in bus object
    # paths. The first two share a sub-type (RFC 6763 section 7.1), which must go away with them.
    # The third checks that a reload leaves a service with an unchanged .dnssd file alone.
    write_dnssd_file unregbye "Unregister Canary" "$service_type" "SubType=$sub_type"
    write_dnssd_file reloadbye "Reload Canary" "$service_type" "SubType=$sub_type"
    write_dnssd_file keepbye "Keep Canary" "$service_type"
    # Reload to pick up the files: a restart would also send goodbyes for every other service.
    systemd-run -M "$CONTAINER_2" --wait --pipe -- systemctl reload systemd-resolved.service

    start_browse "$unit_name" "$out_file" "$error_file" "$service_type"

    # Wait until all three canaries are discovered.
    local ok=0
    for _ in {0..14}; do
        if grep "Unregister Canary" "$out_file" >/dev/null &&
           grep "Reload Canary" "$out_file" >/dev/null &&
           grep "Keep Canary" "$out_file" >/dev/null; then
            ok=1
            break
        fi
        sleep 2
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "Never discovered all three canary instances"
        cat "$out_file" "$error_file" >&2
        return 1
    fi

    # The sub-type PTR must be published first, or the checks for its removal below prove nothing.
    ok=0
    for _ in {0..14}; do
        if mdns_ptr_answer_has "$selective_name"; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "The canaries' sub-type PTR ($selective_name) was never published"
        resolvectl query -p mdns -t PTR "$selective_name" >&2 || :
        return 1
    fi

    # Checkpoint the output: only events produced after the unregister count.
    off="$(wc -c <"$out_file")"

    # Debug logging in the publisher, for the retransmission checks below.
    local since
    systemd-run -M "$CONTAINER_2" --wait --pipe -- resolvectl log-level debug
    since="$(systemd-run -M "$CONTAINER_2" --wait --pipe -- date '+%Y-%m-%d %H:%M:%S')"

    # Unregister the first canary at runtime. Remove its file first, so a later reload cannot
    # resurrect the unregistered instance.
    systemd-run -M "$CONTAINER_2" --wait --pipe -- rm /etc/systemd/dnssd/unregbye.dnssd
    systemd-run -M "$CONTAINER_2" --wait --pipe -- \
        busctl call org.freedesktop.resolve1 /org/freedesktop/resolve1 org.freedesktop.resolve1.Manager \
        UnregisterService o /org/freedesktop/resolve1/dnssd/unregbye

    # Its goodbye must remove it well before the 120s record TTL...
    local removed=0
    for _ in {0..14}; do
        if removed_since "$out_file" "$off" "Unregister Canary"; then
            removed=1
            break
        fi
        sleep 1
    done
    if [[ "$removed" -ne 1 ]]; then
        echo >&2 "The unregistered canary was not removed by its goodbye"
        cat "$out_file" "$error_file" >&2
        return 1
    fi

    # The withdrawal must also be sent a second time, like an announcement (RFC 6762 section 8.3), on
    # both of host0's scopes, which only the publisher's log shows: the browser dropped the service
    # after the first goodbye.
    local retransmits=0
    for _ in {0..9}; do
        retransmits="$( publisher_journal "$since" \
                        | { grep -c "Retransmitting mDNS withdrawal of 4 record(s)" || :; })"
        if [[ "$retransmits" -ge 2 ]]; then break; fi
        sleep 1
    done
    if [[ "$retransmits" -lt 2 ]]; then
        echo >&2 "The runtime withdrawal was not sent a second time on both scopes"
        publisher_journal "$since" >&2
        return 1
    fi

    # And a second after the first transmission. Take both timestamps from the journal, as polling
    # cannot tell when a line was logged. The first is the emission after the 'Withdrawing' line,
    # since the reload above may still be re-announcing after the switch to debug logging.
    local gap_msec
    gap_msec="$( publisher_journal "$since" -o short-unix \
                 | awk '/Withdrawing [0-9]+ DNS-SD record/ { armed = 1 }
                        armed && /mDNS announcement packet\(s\) carrying [1-9]/ { if (!first) first = $1 }
                        /Retransmitting mDNS withdrawal of/ { last = $1 }
                        END { if (first && last) printf "%d\n", (last - first) * 1000; else print -1 }')"
    if [[ "$gap_msec" -lt 900 || "$gap_msec" -gt 3000 ]]; then
        echo >&2 "The withdrawal's two transmissions were ${gap_msec}ms apart, not one second"
        publisher_journal "$since" >&2
        return 1
    fi

    # ...and only that service: no 'removed' for the sibling once the retransmission window has
    # passed and the sibling still resolves.
    sleep 2
    ok=0
    for _ in {0..14}; do
        if resolvectl service "Reload Canary" "$service_type" local >/dev/null; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "The sibling canary no longer resolves after unregistering its sibling"
        cat "$out_file" "$error_file" >&2
        return 1
    fi
    if removed_since "$out_file" "$off" "Reload Canary"; then
        echo >&2 "Unregistering one service withdrew its still-published sibling:"
        tail -c "+$((off + 1))" "$out_file" >&2
        return 1
    fi

    # The publisher must have withdrawn the canary's PTR, sub-type PTR, SRV and TXT records, but
    # not the type enumeration PTR its siblings still publish.
    ok=0
    for _ in {0..14}; do
        if mdns_ptr_answer_has _services._dns-sd._udp.local "$service_type.local"; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "Unregistering one service withdrew the type enumeration PTR its siblings still publish"
        resolvectl query -p mdns -t PTR _services._dns-sd._udp.local >&2 || :
        return 1
    fi
    local withdrawn carried
    withdrawn="$(publisher_withdrawn_count "$since")"
    if [[ "$withdrawn" != 4 ]]; then
        echo >&2 "The unregistration withdrew $withdrawn record(s) past the published-record filter, not the canary's own four:"
        publisher_journal "$since" | grep -F "Withdrawing" >&2 || :
        return 1
    fi
    # The count above is taken before the per-scope filter: both of host0's scopes must have sent
    # all four.
    carried="$(publisher_withdrawal_carried "$since")"
    if [[ "$carried" != "4 4" ]]; then
        echo >&2 "The unregistration's goodbye carried '$carried' record(s) per scope, not four on both scopes:"
        publisher_journal "$since" | grep -E "Withdrawing|carrying" >&2 || :
        return 1
    fi

    # A record the zone holds again when the retransmission is due must not get a second goodbye,
    # which would withdraw the live record from every peer. Unregister the sibling over the bus, which
    # queues the retransmission at once, then reload: its file is still there, so the reload brings it
    # back. The event loop finishes the reload, which puts the records back, before it runs a timer,
    # and the reload logs 'Config file reloaded' before that: under a second from the scheduling of
    # the retransmission to that line means the restore came first. A miss is retried, and running out
    # of attempts fails.
    local attempt reload_gap_msec
    for attempt in {1..5}; do
        if [[ "$attempt" -gt 1 ]]; then
            sleep 2
            ok=0
            for _ in {0..14}; do
                if resolvectl service "Reload Canary" "$service_type" local >/dev/null; then
                    ok=1
                    break
                fi
                sleep 1
            done
            if [[ "$ok" -ne 1 ]]; then
                echo >&2 "The restored canary did not resolve again before attempt $attempt"
                publisher_journal "$since" >&2
                cat "$out_file" "$error_file" >&2
                return 1
            fi
        fi
        since="$(systemd-run -M "$CONTAINER_2" --wait --pipe -- date '+%Y-%m-%d %H:%M:%S')"
        systemd-run -M "$CONTAINER_2" --wait --pipe -- bash -ec '
            busctl call org.freedesktop.resolve1 /org/freedesktop/resolve1 org.freedesktop.resolve1.Manager \
                UnregisterService o /org/freedesktop/resolve1/dnssd/reloadbye
            systemctl reload systemd-resolved.service'

        # Both lines must show up first, or the gap proves nothing: polled, as the journal can lag.
        reload_gap_msec=-1
        for _ in {0..9}; do
            reload_gap_msec="$( publisher_journal "$since" -o short-unix \
                                | awk '/Scheduling the mDNS withdrawal retransmission/ { if (!armed) armed = $1 }
                                       armed && /Config file reloaded/ { if (!reloaded) reloaded = $1 }
                                       END { if (armed && reloaded) printf "%d\n", (reloaded - armed) * 1000; else print -1 }')"
            if [[ "$reload_gap_msec" -ge 0 ]]; then break; fi
            sleep 1
        done
        if [[ "$reload_gap_msec" -ge 0 && "$reload_gap_msec" -lt 1000 ]]; then
            break
        fi
        if [[ "$reload_gap_msec" -lt 0 ]]; then
            echo "Attempt $attempt scheduled no retransmission (no goodbye went out?), retrying"
        else
            echo "Attempt $attempt missed the retransmission window (reload ${reload_gap_msec}ms after the retransmission was scheduled), retrying"
        fi
    done
    if [[ "$reload_gap_msec" -lt 0 ]]; then
        echo >&2 "The last of $attempt attempts scheduled no retransmission, so no goodbye went out"
        publisher_journal "$since" >&2
        return 1
    fi
    if [[ "$reload_gap_msec" -ge 1000 ]]; then
        echo >&2 "Could not land the restoring reload inside the retransmission window in $attempt attempts (last gap ${reload_gap_msec}ms)"
        publisher_journal "$since" >&2
        return 1
    fi

    # The retransmission must find all its records back in the zone and skip them, on both of host0's
    # scopes. Wait for both scopes' verdicts, then judge them on that one copy of the journal, so that a
    # failed journalctl cannot pass the check for a retransmission.
    local journal
    ok=0
    for _ in {0..9}; do
        journal="$(publisher_journal "$since")"
        if [[ "$(grep -cE "Skipping the retransmission of [1-9][0-9]* withdrawn mDNS record|Retransmitting mDNS withdrawal of" <<<"$journal" || :)" -ge 2 ]]; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "The retransmission due after the drop never reported its verdict on both scopes"
        echo >&2 "$journal"
        return 1
    fi
    if grep "Retransmitting mDNS withdrawal of" <<<"$journal" >&2; then
        echo >&2 "The restored canary's records got a second goodbye although the zone publishes them again"
        return 1
    fi

    # Give the restored canary time to probe and announce again before its file goes for good
    # below: a goodbye skips records still probing.
    sleep 2
    ok=0
    for _ in {0..14}; do
        if resolvectl service "Reload Canary" "$service_type" local >/dev/null; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "The restored canary never resolved again"
        publisher_journal "$since" >&2
        cat "$out_file" "$error_file" >&2
        return 1
    fi

    # Checkpoint again, then drop the second canary's file and reload: the reload must withdraw
    # the vanished service with a goodbye, again well before its record TTL.
    off="$(wc -c <"$out_file")"
    since="$(systemd-run -M "$CONTAINER_2" --wait --pipe -- date '+%Y-%m-%d %H:%M:%S')"
    systemd-run -M "$CONTAINER_2" --wait --pipe -- rm /etc/systemd/dnssd/reloadbye.dnssd
    systemd-run -M "$CONTAINER_2" --wait --pipe -- systemctl reload systemd-resolved.service

    removed=0
    for _ in {0..14}; do
        if removed_since "$out_file" "$off" "Reload Canary"; then
            removed=1
            break
        fi
        sleep 1
    done
    if [[ "$removed" -ne 1 ]]; then
        echo >&2 "The canary whose file was removed was not withdrawn on reload"
        cat "$out_file" "$error_file" >&2
        return 1
    fi

    # Both canaries with the sub-type are gone, so its name must no longer answer, either from the
    # publisher's zone or from our cache. The type still answering guards against a failed lookup.
    ok=0
    for _ in {0..14}; do
        if mdns_ptr_answer_has "$service_type.local" && ! mdns_ptr_answer_has "$selective_name"; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "The sub-type PTR outlived every instance declaring $sub_type"
        resolvectl query -p mdns -t PTR "$selective_name" >&2 || :
        return 1
    fi

    # The reload must leave the untouched canary alone, checked as for the sibling above. The
    # browser's silence is not conclusive after a reload: its re-announcement can refresh a wrongly
    # withdrawn PTR before its removal fires. The record counts pin this.
    sleep 2
    ok=0
    for _ in {0..14}; do
        if resolvectl service "Keep Canary" "$service_type" local >/dev/null; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "The kept canary no longer resolves after the reload"
        cat "$out_file" "$error_file" >&2
        return 1
    fi
    if removed_since "$out_file" "$off" "Keep Canary"; then
        echo >&2 "A reload withdrew a service whose .dnssd file survived unchanged:"
        tail -c "+$((off + 1))" "$out_file" >&2
        return 1
    fi
    withdrawn="$(publisher_withdrawn_count "$since")"
    if [[ "$withdrawn" != 4 ]]; then
        echo >&2 "The reload withdrew $withdrawn record(s) past the published-record filter, not the dropped canary's four:"
        publisher_journal "$since" | grep -F "Withdrawing" >&2 || :
        return 1
    fi
    carried="$(publisher_withdrawal_carried "$since")"
    if [[ "$carried" != "4 4" ]]; then
        echo >&2 "The reload's goodbye carried '$carried' record(s) per scope, not four on both scopes:"
        publisher_journal "$since" | grep -E "Withdrawing|carrying" >&2 || :
        return 1
    fi

    # A reload reconciles per record: when only the port changes, the PTR and TXT stay, so the
    # browser must see no 'removed', and the service must come to resolve with the new port.
    off="$(wc -c <"$out_file")"
    since="$(systemd-run -M "$CONTAINER_2" --wait --pipe -- date '+%Y-%m-%d %H:%M:%S')"
    systemd-run -M "$CONTAINER_2" --wait --pipe -- sed -i 's/^Port=8010$/Port=8011/' /etc/systemd/dnssd/keepbye.dnssd
    systemd-run -M "$CONTAINER_2" --wait --pipe -- systemctl reload systemd-resolved.service

    ok=0
    for _ in {0..14}; do
        if resolvectl service "Keep Canary" "$service_type" local | grep ":8011" >/dev/null; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "The kept canary did not come to resolve with its changed port"
        cat "$out_file" "$error_file" >&2
        return 1
    fi
    if removed_since "$out_file" "$off" "Keep Canary"; then
        echo >&2 "A port-only change withdrew the whole service on reload:"
        tail -c "+$((off + 1))" "$out_file" >&2
        return 1
    fi
    # As above, the browser's silence is not conclusive. The publisher must have sent no goodbye at
    # all: the old SRV leaves without one, as the new SRV's announcement carries the cache-flush bit,
    # which drops it from peer caches (RFC 6762 section 8.4). Judged on a copy of the journal that
    # shows the new SRV verified, which comes after the reload's withdrawal.
    ok=0
    for _ in {0..9}; do
        journal="$(publisher_journal "$since")"
        if grep -E "IN SRV [0-9]+ [0-9]+ 8011 .* successfully probed" >/dev/null <<<"$journal"; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "Never saw the kept canary's new SRV verified"
        echo >&2 "$journal"
        return 1
    fi
    if grep -E "Withdrawing [0-9]+ DNS-SD record|Scheduling the mDNS withdrawal retransmission" <<<"$journal" >&2; then
        echo >&2 "The port-only reload sent a goodbye, where the new SRV's announcement replaces the old one"
        return 1
    fi

    # Removing the type's last canary must also withdraw its type enumeration PTR, or enumerations
    # would keep offering a type nothing serves, in the browser's cache and in the publisher's zone.
    # First make sure the enumeration offers the type at all, or the check below could pass on a PTR
    # that was never published.
    ok=0
    for _ in {0..14}; do
        if mdns_ptr_answer_has _services._dns-sd._udp.local "$service_type.local"; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "The type enumeration never offered $service_type"
        resolvectl query -p mdns -t PTR _services._dns-sd._udp.local >&2 || :
        return 1
    fi
    systemd-run -M "$CONTAINER_2" --wait --pipe -- rm /etc/systemd/dnssd/keepbye.dnssd
    systemd-run -M "$CONTAINER_2" --wait --pipe -- systemctl reload systemd-resolved.service

    ok=0
    for _ in {0..14}; do
        if mdns_ptr_answer_has_and_lacks _services._dns-sd._udp.local _testService0._udp.local \
                "$service_type.local" &&
           publisher_ptr_answer_has_and_lacks _services._dns-sd._udp.local _testService0._udp.local \
                "$service_type.local"; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "The type enumeration PTR outlived the last instance of its type"
        resolvectl query -p mdns -t PTR _services._dns-sd._udp.local >&2 || :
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
    service_type="${FIXTURE_SERVICE_TYPE_PREFIX}$service_id._udp"
    parameters="{ \"domain\": \"$service_type.local\", \"type\": null, \"ifindex\": $ifindex, \"flags\": $BROWSE_SERVICE_FLAGS }"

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
    service_type="${FIXTURE_SERVICE_TYPE_PREFIX}5._udp"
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

# Did the browse output $1 report the instance named $3 removed after byte offset $2?
browse_reported_removal() {
    local file="${1:?}" off="${2:?}" name="${3:?}"

    tail -c "+$((off + 1))" "$file" | grep -E "\"updateFlag\":\"removed\"[^}]*\"name\":\"$name\"" >/dev/null
}

testcase_mdns_cooperating_responders() {
    : "A goodbye from one of two publishers of a record must make the other announce it again"
    resolvectl flush-caches

    local out_file error_file unit_name service_type orig_level off since invocation ok
    local refreshed sent journal
    orig_level="$(systemd-run -M "$CONTAINER_1" --wait --pipe -- resolvectl log-level)"
    out_file="$(mktemp)"
    error_file="$(mktemp)"
    unit_name="varlinkctl-coop-$SRANDOM.service"
    service_type="_coopBye._udp"

    # shellcheck disable=SC2064
    trap "systemctl stop $unit_name 2>/dev/null || :; \
          systemd-run -M $CONTAINER_2 --wait --pipe -- \
              systemctl stop second-publisher.service 2>/dev/null || :; \
          systemd-run -M $CONTAINER_2 --wait --pipe -- rm -f /run/second-publisher.py 2>/dev/null || :; \
          systemd-run -M $CONTAINER_1 --wait --pipe -- resolvectl log-level $orig_level 2>/dev/null || :; \
          systemd-run -M $CONTAINER_1 --wait --pipe -- \
              rm -f /etc/systemd/dnssd/shared-canary.dnssd 2>/dev/null || :; \
          systemd-run -M $CONTAINER_1 --wait --pipe -- \
              systemctl reload systemd-resolved.service 2>/dev/null || :; \
          rm -f $out_file $error_file" EXIT

    # The first publisher is the first container's resolved, serving the instance from a .dnssd
    # file; no %H in the name, so the PTR can be repeated verbatim below.
    systemd-run -M "$CONTAINER_1" --wait --pipe -- \
        tee /etc/systemd/dnssd/shared-canary.dnssd >/dev/null <<EOF
[Service]
Name=Shared Canary
Type=$service_type
Port=8010
EOF
    systemd-run -M "$CONTAINER_1" --wait --pipe -- systemctl reload systemd-resolved.service

    # The second publisher, in the second container, announces the same instance's PTR record,
    # which is what the browser keys on, plus a PTR of its own as the control, and says goodbye
    # for both when stopped. It leaves SRV and TXT to the first container. A second resolved cannot
    # play this part: its SRV would name its own host and so conflict with the first container's
    # (RFC 6762 section 9).
    systemd-run -M "$CONTAINER_2" --wait --pipe -- tee /run/second-publisher.py >/dev/null <<'EOF'
import signal
import socket
import struct
import sys
import time

# Announce the PTR records of the given DNS-SD instances, and send a goodbye (TTL 0) for them on
# SIGTERM.
# Usage: second-publisher.py IFACE TYPE INSTANCE...
iface, service_type, instances = sys.argv[1], sys.argv[2], sys.argv[3:]


def name(s):
    return b"".join(bytes([len(label)]) + label for label in s.encode().split(b".")) + b"\x00"


def packet(ttl):
    rrs = []
    for instance in instances:
        rdata = name(instance + "." + service_type + ".local")
        rrs.append(name(service_type + ".local") + struct.pack("!HHIH", 12, 1, ttl, len(rdata)) + rdata)
    return struct.pack("!HHHHHH", 0, 0x8400, 0, len(rrs), 0, 0) + b"".join(rrs)


sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
# Responses must come from port 5353 (RFC 6762 section 6); the port is shared with resolved.
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("", 5353))
sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                struct.pack("@4s4si", bytes(4), bytes(4), socket.if_nametoindex(iface)))
sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)


def send(ttl):
    sock.sendto(packet(ttl), ("224.0.0.251", 5353))
    print("sent the records with TTL", ttl, flush=True)


def goodbye(*_):
    send(0)
    sys.exit(0)


signal.signal(signal.SIGTERM, goodbye)
# RFC 6762 section 8.3: announce at least twice, a second apart. 120 s is the TTL resolved gives its
# records: less than half of it would make the first container refresh on these announcements too.
send(120)
time.sleep(1)
send(120)
signal.pause()
EOF

    # Browse first, and find the instance published by the first container alone: the second
    # publisher announces the same PTR, which would hide a .dnssd file that never loaded. Names are
    # matched with their closing quote, so that one cannot match as a prefix of another. Only
    # established records are refreshed, and the reload has the first container verify all its
    # records again, which takes about a second while it keeps answering with them: finding the
    # instance does not show that this is over, hence the sleep before each check.
    systemd-run --unit="$unit_name" --service-type=exec -p StandardOutput="file:$out_file" -p StandardError="file:$error_file" \
        varlinkctl call --more --timeout=infinity /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.BrowseServices \
        "{ \"domain\": \"$service_type.local\", \"type\": \"\", \"ifindex\": ${BRIDGE_INDEX:?}, \"flags\": 16785432 }"
    ok=0
    for _ in {0..14}; do
        sleep 2
        if grep -F '"name":"Shared Canary"' "$out_file" >/dev/null; then
            ok=1
            break
        fi
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "Never discovered $CONTAINER_1's Shared Canary"
        cat "$out_file" "$error_file" >&2
        return 1
    fi

    systemd-run -M "$CONTAINER_2" --unit=second-publisher.service --service-type=exec --collect -- \
        python3 /run/second-publisher.py host0 "$service_type" "Shared Canary" "Lone Canary"
    ok=0
    for _ in {0..14}; do
        if grep -F '"name":"Lone Canary"' "$out_file" >/dev/null; then
            ok=1
            break
        fi
        sleep 2
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "Never discovered the second publisher's Lone Canary"
        # --collect unloads a failed unit, so only the journal still has why it failed.
        systemd-run -M "$CONTAINER_2" --wait --pipe -- journalctl -u second-publisher.service >&2 || :
        cat "$out_file" "$error_file" >&2
        return 1
    fi

    # The first container logs the refresh checked below at debug level.
    systemd-run -M "$CONTAINER_1" --wait --pipe -- resolvectl log-level debug

    # Note where the output and the journal stand, then let the second publisher leave: stopping its
    # unit sends it SIGTERM, on which it withdraws everything it announced in one goodbye packet.
    off="$(wc -c <"$out_file")"
    since="@$(date +%s)"
    invocation="$(systemd-run -M "$CONTAINER_1" --wait --pipe -- \
                      systemctl show -P InvocationID systemd-resolved.service)"
    if ! systemd-run -M "$CONTAINER_2" --wait --pipe -- systemctl stop second-publisher.service; then
        echo >&2 "Could not stop the second publisher, which may have exited before its goodbye"
        systemd-run -M "$CONTAINER_2" --wait --pipe -- journalctl -u second-publisher.service >&2 || :
        return 1
    fi

    # The control: the instance nobody else publishes must be removed, which shows that the
    # goodbye took effect.
    ok=0
    for _ in {0..14}; do
        if browse_reported_removal "$out_file" "$off" "Lone Canary"; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "The second publisher's own canary was not removed after its goodbye"
        systemd-run -M "$CONTAINER_2" --wait --pipe -- \
            journalctl -u second-publisher.service --since "$since" >&2 || :
        cat "$out_file" "$error_file" >&2
        return 1
    fi

    # The first container must have announced the shared instance's PTR again, since the goodbye
    # carried less than half its TTL (RFC 6762 section 6.6), and sent it: that one record, on
    # host0. Polled, as the journal can lag behind.
    refreshed="Refreshing 1 mDNS record(s) on scope host0 after a short TTL from another responder."
    sent="Emitted 1 mDNS announcement packet(s) carrying 1 record(s) on scope host0."
    ok=0
    for _ in {0..9}; do
        journal="$(systemd-run -M "$CONTAINER_1" --wait --pipe -- \
                       journalctl -u systemd-resolved.service --since "$since" -o cat || :)"
        # The refresh is sent right after its line, so the next emission line is its own.
        if awk -v refreshed="$refreshed" -v sent="$sent" '
                $0 == refreshed { armed = 1; next }
                armed && /^Emitted / { if ($0 == sent) found = 1; armed = 0 }
                END { exit !found }' <<<"$journal"; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "$CONTAINER_1 did not announce the shared instance again after the goodbye"
        systemd-run -M "$CONTAINER_1" --wait --pipe -- \
            journalctl -u systemd-resolved.service --since "$since" >&2 || :
        return 1
    fi

    # The shared instance must therefore survive, as the refresh reached the browser within the
    # second after the goodbye. Check a little after the control's removal, by which time a
    # spurious removal would have been reported too.
    sleep 3
    if browse_reported_removal "$out_file" "$off" "Shared Canary"; then
        echo >&2 "One publisher's goodbye removed an instance the other still publishes:"
        tail -c "+$((off + 1))" "$out_file" >&2
        return 1
    fi

    # And the first container's resolved must still be the one that sent the refresh.
    if [[ "$(systemd-run -M "$CONTAINER_1" --wait --pipe -- \
                 systemctl show -P InvocationID systemd-resolved.service)" != "$invocation" ]]; then
        echo >&2 "$CONTAINER_1's systemd-resolved restarted during the testcase"
        systemd-run -M "$CONTAINER_1" --wait --pipe -- \
            journalctl -u systemd-resolved.service --since "$since" >&2 || :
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

# ... and the subtests, which browse the same containers over the same bridge
export CONTAINER_ZONE CONTAINER_1 BRIDGE_INDEX BROWSE_SERVICE_FLAGS FIXTURE_SERVICE_PORT FIXTURE_SERVICE_INSTANCE FIXTURE_SERVICE_TYPE
# The conformance scorecard subtest follows the container testcases; TEST_SKIP_SUBTESTS=conformance
# runs the testcases alone, TEST_SKIP_TESTCASES=. the scorecard alone.
run_subtests

touch /testok
