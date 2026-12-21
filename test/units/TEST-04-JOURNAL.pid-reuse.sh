#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

if [[ ! -w /proc/sys/kernel/ns_last_pid ]]; then
    echo "Cannot set ns_last_pid, skipping PID reuse test"
    exit 77
fi

# Put journald and the writers in the same private PID namespace so that forcing PID reuse neither
# affects nor races with unrelated processes. Keep the journal files private to this instance too.
NS="pid-reuse-$(systemd-id128 new)"
UNIT="$NS.service"
systemd-run --unit="$UNIT" --collect --service-type=notify \
            -p PrivatePIDs=yes -p "RuntimeDirectory=systemd/journal.$NS" \
            -p TemporaryFileSystem=/var/log/journal -p TemporaryFileSystem=/run/log/journal \
            /usr/lib/systemd/systemd-journald "$NS"
trap 'systemctl stop "$UNIT"' EXIT

PID="$(systemctl show -P MainPID "$UNIT")"
[[ ! /proc/"$PID"/ns/pid -ef /proc/self/ns/pid ]]
ENTER=(nsenter --target "$PID" --mount --pid)

# Have socat pass both connected datagram sockets to bash. The writer must send the datagrams
# itself, otherwise journald would see socat's PID rather than the reused PID.
DIR="/run/systemd/journal.$NS"
WRITER=(socat "UNIX-CONNECT:$DIR/socket,socktype=2!!UNIX-CONNECT:$DIR/dev-log,socktype=2"
              "EXEC:bash -eu -s $NS,nofork,fdin=3,fdout=4")
"${ENTER[@]}" systemd-cat --namespace="$NS" "${WRITER[@]}" <<'BASH'
socket="UNIX-SENDTO:/run/systemd/journal.$1/socket"
journal=(journalctl --namespace="$1" -q -o cat --output-fields=_PIDFDID _PID=1234)
for name in old-writer new-writer; do
    echo 1233 >/proc/sys/kernel/ns_last_pid
    (
        [[ $BASHPID == 1234 ]]
        printf '%s' "$name" >/proc/self/comm
        id=
        if [[ $name == old-writer ]]; then
            # Pin this writer's context and leave an unfinished line on the shared stream.
            printf 'first\npartial'
        else
            # Both datagrams must get the new writer's metadata while the old context is still pinned.
            # Keep the native entry to a single line: bash can flush at each newline.
            printf 'MESSAGE=native\n' >&3
            printf '<14>pid-reuse: syslog' >&4
            journalctl --namespace="$1" --sync
            printf 'second\n'

            id=$("${journal[@]}" MESSAGE=native)
            if [[ -n $id ]]; then
                # Neither the previous owner's ID nor a malformed ID may select the new owner.
                old=$("${journal[@]}" MESSAGE=first)
                for wrong in "$old" invalid; do
                    socat -u - "$socket" <<EOF
OBJECT_PIDFDID=$wrong
OBJECT_PID=1234
MESSAGE=wrong-object
EOF
                done
            fi
        fi

        # Log about the first writer by PID alone, and the second with its pidfd ID if available.
        socat -u - "$socket" <<EOF
OBJECT_PID=1234
${id:+OBJECT_PIDFDID=$id}
EOF

        # Keep the writer alive until journald has read its comm. Don't let bash exec journalctl.
        journalctl --namespace="$1" --sync
        exit
    )
done
BASH

# Reap a third writer before journald reads either datagram. Before Linux 6.17, SCM_PIDFD cannot
# identify a reaped sender, so use a fresh PID there to test credential delivery without PID reuse.
export QUEUED_PID=1234
if systemd-analyze compare-versions "$(uname -r)" lt 6.17; then
    QUEUED_PID=4321
fi
systemctl freeze "$UNIT"
"${ENTER[@]}" "${WRITER[@]}" <<'BASH'
echo "$((QUEUED_PID - 1))" >/proc/sys/kernel/ns_last_pid
(
    [[ $BASHPID == "$QUEUED_PID" ]]
    printf 'MESSAGE=queued-native\n' >&3
    printf '<14>pid-reuse: queued-syslog' >&4
)
BASH
systemctl thaw "$UNIT"
"${ENTER[@]}" journalctl --namespace="$NS" --sync

# The two datagram sockets can be drained in either order.
ENTRIES=$("${ENTER[@]}" journalctl --namespace="$NS" -q -o json _PID=1234 _PID="$QUEUED_PID" _UID=0 _GID=0 |
          jq -rs 'sort_by(.MESSAGE)[] | [._PID, (._COMM // "-"), ._TRANSPORT, .MESSAGE, (._LINE_BREAK // "-")] | join(" ")')
diff -u - <(printf '%s\n' "$ENTRIES") <<EOF
1234 old-writer stdout first -
1234 new-writer journal native -
1234 old-writer stdout partial pid-change
$QUEUED_PID - journal queued-native -
$QUEUED_PID - syslog queued-syslog -
1234 new-writer stdout second -
1234 new-writer syslog syslog -
EOF

# The service manager sets LISTEN_PIDFDID for a process receiving fds if the kernel supports pidfd IDs.
# shellcheck disable=SC2016
PROBE=$(systemd-run -qP -p OpenFile=/dev/null --expand-environment=no bash -c 'echo "${LISTEN_PIDFDID:-}"')
JOURNAL=("${ENTER[@]}" journalctl --namespace="$NS" -q)
OLD_ID=$("${JOURNAL[@]}" -o cat --output-fields=OBJECT_PIDFDID OBJECT_COMM=old-writer)
NEW_ID=$("${JOURNAL[@]}" -o cat --output-fields=OBJECT_PIDFDID OBJECT_COMM=new-writer)
if [[ -n $PROBE ]]; then
    [[ $OLD_ID =~ ^[1-9][0-9]*$ && $NEW_ID =~ ^[1-9][0-9]*$ && $OLD_ID != "$NEW_ID" ]]
    "${JOURNAL[@]}" -o json _PID=1234 _COMM=old-writer _COMM=new-writer |
        jq -es --arg old "$OLD_ID" --arg new "$NEW_ID" '
            length == 5 and all(.[]; ._PIDFDID == (if ._COMM == "old-writer" then $old else $new end))'
    "${JOURNAL[@]}" -o json MESSAGE=wrong-object |
        jq -es --arg old "$OLD_ID" '
            (map(.OBJECT_PIDFDID) | sort) == [$old, "invalid"] and
            all(.[]; .OBJECT_PID == "1234" and .OBJECT_COMM == null and .OBJECT_UID == null)'
else
    [[ -z $OLD_ID && -z $NEW_ID ]]
    [[ -z $("${JOURNAL[@]}" -o cat --output-fields=_PIDFDID _PID=1234) ]]
fi
