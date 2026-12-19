#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# Unset $PAGER so we don't have to use --no-pager everywhere
export PAGER=

varlinkctl --help
varlinkctl help --no-pager
varlinkctl --version
varlinkctl --json=help

# TODO: abstract namespace sockets (@...)
# Path to a socket
varlinkctl info /run/systemd/journal/io.systemd.journal
varlinkctl info /run/systemd/../systemd/../../run/systemd/journal/io.systemd.journal
varlinkctl info "./$(realpath --relative-to="$PWD" /run/systemd/journal/io.systemd.journal)"
varlinkctl info unix:/run/systemd/journal/io.systemd.journal
varlinkctl info --json=off /run/systemd/journal/io.systemd.journal
varlinkctl info --json=pretty /run/systemd/journal/io.systemd.journal | jq .
varlinkctl info --json=short /run/systemd/journal/io.systemd.journal | jq .
varlinkctl info -j /run/systemd/journal/io.systemd.journal | jq .

varlinkctl list-interfaces /run/systemd/journal/io.systemd.journal
varlinkctl list-interfaces -j /run/systemd/journal/io.systemd.journal | jq .

varlinkctl list-methods /run/systemd/journal/io.systemd.journal
varlinkctl list-methods -j /run/systemd/journal/io.systemd.journal | jq .

varlinkctl list-methods /run/systemd/journal/io.systemd.journal io.systemd.Journal
varlinkctl list-methods -j /run/systemd/journal/io.systemd.journal io.systemd.Journal | jq .

varlinkctl introspect /run/systemd/journal/io.systemd.journal
varlinkctl introspect -j /run/systemd/journal/io.systemd.journal | jq --seq .

varlinkctl introspect /run/systemd/journal/io.systemd.journal io.systemd.Journal
varlinkctl introspect -j /run/systemd/journal/io.systemd.journal io.systemd.Journal | jq .
# The JSON rendering carries the media type and the interface name and keeps methods, not only the raw reply.
varlinkctl introspect -j /run/systemd/journal/io.systemd.journal io.systemd.Journal |
    jq -e '.mediaType == "application/vnd.uapi.20.interface" and .name == "io.systemd.Journal" and any(.symbols[]; .kind == "method")'

varlinkctl list-registry
varlinkctl list-registry -j | jq .
varlinkctl list-registry | grep io.systemd.Manager

# An interface that has several providers is a directory in the registry
mkdir /run/varlink/registry/io.systemd.test.Providers
ln -s /run/systemd/io.systemd.Manager /run/varlink/registry/io.systemd.test.Providers/foo
ln /run/systemd/io.systemd.Manager /run/varlink/registry/io.systemd.test.Providers/bar
touch /run/varlink/registry/io.systemd.test.Providers/no-socket
ln -s /run/systemd/io.systemd.Manager $'/run/varlink/registry/io.systemd.test.Providers/bad\xc2\x9bname'
varlinkctl list-registry -j |
    jq -e '[.[] | select(.interface == "io.systemd.test.Providers") | [.provider, .entrypoint]] ==
           [["bar", "unix:/run/varlink/registry/io.systemd.test.Providers/bar"],
            ["foo", "unix:/run/systemd/io.systemd.Manager"]]'
varlinkctl list-registry -j | jq -e 'any(.[]; .interface == "io.systemd.Manager" and .provider == null)'
varlinkctl info /run/varlink/registry/io.systemd.test.Providers/foo
varlinkctl info /run/varlink/registry/io.systemd.test.Providers/bar
rm -r /run/varlink/registry/io.systemd.test.Providers

if systemctl is-active --quiet systemd-storage-fs.socket; then
    varlinkctl list-registry -j |
        jq -e 'any(.[]; .interface == "io.systemd.StorageProvider" and .provider == "fs")'
    varlinkctl info /run/varlink/registry/io.systemd.StorageProvider/fs
fi

if command -v userdbctl >/dev/null; then
    systemctl start systemd-userdbd
    # The userdb services are linked into the registry, named after the service name to pass in the call.
    # Not every service knows the user, but none may refuse the call with BadService.
    for service in io.systemd.Multiplexer io.systemd.NameServiceSwitch io.systemd.DropIn io.systemd.DynamicUser; do
        varlinkctl list-registry -j |
            jq -e --arg s "$service" 'any(.[]; .interface == "io.systemd.UserDatabase" and .provider == $s)'
        varlinkctl call --graceful=io.systemd.UserDatabase.NoRecordFound \
            "/run/varlink/registry/io.systemd.UserDatabase/$service" \
            io.systemd.UserDatabase.GetUserRecord "{ \"userName\" : \"testuser\", \"service\" : \"$service\" }"
    done
    varlinkctl call /run/varlink/registry/io.systemd.UserDatabase/io.systemd.Multiplexer io.systemd.UserDatabase.GetUserRecord '{ "userName" : "testuser", "service" : "io.systemd.Multiplexer" }'
    varlinkctl call /run/systemd/userdb/io.systemd.Multiplexer io.systemd.UserDatabase.GetUserRecord '{ "userName" : "testuser", "service" : "io.systemd.Multiplexer" }'
    varlinkctl call -q /run/systemd/userdb/io.systemd.Multiplexer io.systemd.UserDatabase.GetUserRecord '{ "userName" : "testuser", "service" : "io.systemd.Multiplexer" }'
    varlinkctl call -j /run/systemd/userdb/io.systemd.Multiplexer io.systemd.UserDatabase.GetUserRecord '{ "userName" : "testuser", "service" : "io.systemd.Multiplexer" }' | jq .
    # We ignore the return value of the following two calls, since if no memberships are defined at all this will return a NotFound error, which is OK
    varlinkctl call --more /run/systemd/userdb/io.systemd.Multiplexer io.systemd.UserDatabase.GetMemberships '{ "service" : "io.systemd.Multiplexer" }' --graceful=io.systemd.UserDatabase.NoRecordFound
    varlinkctl call --quiet --more /run/systemd/userdb/io.systemd.Multiplexer io.systemd.UserDatabase.GetMemberships '{ "service" : "io.systemd.Multiplexer" }' --graceful=io.systemd.UserDatabase.NoRecordFound
    varlinkctl call --more -j /run/systemd/userdb/io.systemd.Multiplexer io.systemd.UserDatabase.GetMemberships '{ "service" : "io.systemd.Multiplexer" }' --graceful=io.systemd.UserDatabase.NoRecordFound | jq --seq .
    varlinkctl call --oneway /run/systemd/userdb/io.systemd.Multiplexer io.systemd.UserDatabase.GetMemberships '{ "service" : "io.systemd.Multiplexer" }'
    (! varlinkctl call --oneway /run/systemd/userdb/io.systemd.Multiplexer io.systemd.UserDatabase.GetMemberships '{ "service" : "io.systemd.Multiplexer" }' | grep .)

    mkdir -p /run/userdb
    membership=/run/userdb/test-74-member:test-74-group.membership
    touch "$membership"
    trap 'rm -f "$membership"' EXIT
    member_reply="$(varlinkctl call -j /run/systemd/userdb/io.systemd.Multiplexer \
        io.systemd.UserDatabase.GetMemberships \
        '{"userName":"test-74-member","groupName":"test-74-group","service":"io.systemd.Multiplexer"}')"
    test "$(jq -r .userName <<<"$member_reply")" = test-74-member
    test "$(jq -r .groupName <<<"$member_reply")" = test-74-group
    nonmember_reply="$(varlinkctl call --graceful=io.systemd.UserDatabase.NoRecordFound -j \
        /run/systemd/userdb/io.systemd.Multiplexer \
        io.systemd.UserDatabase.GetMemberships \
        '{"userName":"test-74-nonmember","groupName":"test-74-group","service":"io.systemd.Multiplexer"}' 2>&1)"
    grep "returned expected error: io.systemd.UserDatabase.NoRecordFound" <<<"$nonmember_reply" >/dev/null
    rm "$membership"

    if command -v openssl >/dev/null && command -v groupadd >/dev/null; then
        group=haldo
        salt=waldo
        getent group "$group" >/dev/null 2>&1 || groupadd "$group"
        HASH="$(openssl passwd -6 -salt "$salt" baldo)"
        groupmod -p "$HASH" "$group"

        (! run0 -u testuser varlinkctl call --json=pretty \
            /run/systemd/userdb/io.systemd.Multiplexer \
            io.systemd.UserDatabase.GetGroupRecord \
            '{"groupName":"haldo","service":"io.systemd.NameServiceSwitch"}' | grep waldo)
    fi
fi

IDL_FILE="$(mktemp)"
varlinkctl introspect /run/systemd/journal/io.systemd.journal io.systemd.Journal | tee "${IDL_FILE:?}"
varlinkctl validate-idl "$IDL_FILE"
cat /bin/sh >"$IDL_FILE"
(! varlinkctl validate-idl "$IDL_FILE")

if [[ -x /usr/lib/systemd/systemd-pcrextend ]]; then
    # Path to an executable
    varlinkctl info /usr/lib/systemd/systemd-pcrextend
    varlinkctl info exec:/usr/lib/systemd/systemd-pcrextend
    varlinkctl list-interfaces /usr/lib/systemd/systemd-pcrextend
    varlinkctl introspect /usr/lib/systemd/systemd-pcrextend io.systemd.PCRExtend
    varlinkctl introspect /usr/lib/systemd/systemd-pcrextend
fi

# Test various varlink socket units to make sure that we can still connect to the varlink sockets even if the
# services are currently stopped (or restarting).
systemctl stop \
    systemd-networkd.service \
    systemd-hostnamed.service \
    systemd-machined.service \
    systemd-udevd.service
varlinkctl introspect /run/systemd/netif/io.systemd.Network
varlinkctl introspect /run/systemd/io.systemd.Hostname
varlinkctl introspect /run/systemd/machine/io.systemd.Machine
if ! systemd-detect-virt -qc; then
    varlinkctl introspect /run/udev/io.systemd.Udev
fi

# SSH transport
SSHBINDIR="$(mktemp -d)"

rm_rf_sshbindir() {
    rm -rf "$SSHBINDIR"
}

trap 'rm -f "${membership:-}"; rm_rf_sshbindir' EXIT

# Create a fake "ssh" binary that validates everything works as expected if invoked for the "ssh-unix:" Varlink transport
cat >"$SSHBINDIR"/ssh <<'EOF'
#!/usr/bin/env bash

set -xe

test "$1" = "-W"
test "$2" = "/run/systemd/journal/io.systemd.journal"
test "$3" = "foobar"

exec socat - UNIX-CONNECT:/run/systemd/journal/io.systemd.journal
EOF
chmod +x "$SSHBINDIR"/ssh

SYSTEMD_SSH="$SSHBINDIR/ssh" varlinkctl info ssh-unix:foobar:/run/systemd/journal/io.systemd.journal

# Now build another fake "ssh" binary that does the same for "ssh-exec:"
cat >"$SSHBINDIR"/ssh <<'EOF'
#!/usr/bin/env bash

set -xe

test "$1" = "-e"
test "$2" = "none"
test "$3" = "-T"
test "$4" = "foobar"
test "$5" = "env"
test "$6" = "SYSTEMD_VARLINK_LISTEN=-"
test "$7" = "systemd-sysext"

SYSTEMD_VARLINK_LISTEN=- exec systemd-sysext
EOF
chmod +x "$SSHBINDIR"/ssh

SYSTEMD_SSH="$SSHBINDIR/ssh" varlinkctl info ssh-exec:foobar:systemd-sysext

# Go through all varlink sockets we can find under /run/systemd/ for some extra coverage
find /run/systemd/ -name "io.systemd*" -type s | while read -r socket; do
    varlinkctl info "$socket"
    varlinkctl info -j "$socket"
    varlinkctl list-interfaces "$socket"
    varlinkctl list-interfaces -j "$socket"
    varlinkctl list-methods "$socket"
    varlinkctl list-methods -j "$socket"
    varlinkctl introspect "$socket"
    varlinkctl introspect -j "$socket"

    varlinkctl list-interfaces "$socket" | while read -r interface; do
        varlinkctl introspect "$socket" "$interface"
    done

done

(! varlinkctl)
(! varlinkctl "")
(! varlinkctl info)
(! varlinkctl info "")
(! varlinkctl info /run/systemd/notify)
(! varlinkctl info /run/systemd/private)
# Relative paths must begin with ./
(! varlinkctl info "$(realpath --relative-to="$PWD" /run/systemd/journal/io.systemd.journal)")
(! varlinkctl info unix:)
(! varlinkctl info unix:"")
(! varlinkctl info exec:)
(! varlinkctl info exec:"")
(! varlinkctl list-interfaces)
(! varlinkctl list-interfaces "")
(! varlinkctl introspect)
(! varlinkctl introspect /run/systemd/journal/io.systemd.journal "")
(! varlinkctl introspect "" "")
(! varlinkctl list-methods /run/systemd/journal/io.systemd.journal "")
(! varlinkctl list-methods -j /run/systemd/journal/io.systemd.journal "")
(! varlinkctl list-methods "")
(! varlinkctl list-methods -j "")
(! varlinkctl call)
(! varlinkctl call "")
(! varlinkctl call "" "")
(! varlinkctl call "" "" "")
(! varlinkctl call /run/systemd/userdb/io.systemd.Multiplexer io.systemd.UserDatabase.GetUserRecord '{ "service" : "io.systemd.ShouldNotExist" }')
(! varlinkctl validate-idl "")
(! varlinkctl validate-idl </dev/null)

varlinkctl info /run/systemd/io.systemd.Hostname
varlinkctl introspect /run/systemd/io.systemd.Hostname io.systemd.Hostname
varlinkctl call /run/systemd/io.systemd.Hostname io.systemd.Hostname.Describe '{}'

# Validate that --exec results in the very same values
varlinkctl call /run/systemd/io.systemd.Hostname io.systemd.Hostname.Describe '{}' | jq >/tmp/describe1.json
varlinkctl --exec call /run/systemd/io.systemd.Hostname io.systemd.Hostname.Describe '{}' -- jq >/tmp/describe2.json
cmp /tmp/describe1.json /tmp/describe2.json
rm /tmp/describe1.json /tmp/describe2.json

# test io.systemd.Manager
varlinkctl info /run/systemd/io.systemd.Manager
varlinkctl introspect /run/systemd/io.systemd.Manager io.systemd.Manager
varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Manager.Describe '{}'
varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Manager.Reload '{}'
# The connection is passed across reexecution, and the reply is sent once the manager is back
varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Manager.Reexecute '{}'

# test io.systemd.Manager in user manager
testuser_uid=$(id -u testuser)
systemd-run --wait --pipe --user --machine testuser@ \
        varlinkctl info "/run/user/$testuser_uid/systemd/io.systemd.Manager"
systemd-run --wait --pipe --user --machine testuser@ \
        varlinkctl introspect "/run/user/$testuser_uid/systemd/io.systemd.Manager"
systemd-run --wait --pipe --user --machine testuser@ \
        varlinkctl call "/run/user/$testuser_uid/systemd/io.systemd.Manager" io.systemd.Manager.Describe '{}'

# Test io.systemd.GetServerCredentials method
LOGIND_PID="$(systemctl show -P MainPID systemd-logind.service)"
RESOLVED_PID="$(systemctl show -P MainPID systemd-resolved.service)"
RESOLVED_UID="$(id -u systemd-resolve)"
RESOLVED_GID="$(id -g systemd-resolve)"
LOGFILE="$(mktemp)"
# systemd-logind runs under root and supports FD passing (SD_VARLINK_SERVER_ALLOW_FD_PASSING_OUTPUT)
varlinkctl call /run/systemd/io.systemd.Login io.systemd.GetServerCredentials '{}' | tee "$LOGFILE" | jq .
jq -e ".uid == 0" "$LOGFILE"
jq -e ".gid == 0" "$LOGFILE"
jq -e ".pid == $LOGIND_PID" "$LOGFILE"
# Test PIDFD passing when supported by kernel
if systemd-analyze compare-versions "$(uname -r)" ge 6.5; then
    jq -e ".pidfdIndex == 0" "$LOGFILE"
    # varlinkctl passes the received FD's into the exec'ed process where the first FD should be at
    # position SD_LISTEN_FDS_START, i.e. 3 ATTOW
    varlinkctl call /run/systemd/io.systemd.Login io.systemd.GetServerCredentials '{}' --exec -- \
        bash -xec 'cat /proc/self/fdinfo/3' | tee "$LOGFILE"
    grep -E "^Pid:\s*$LOGIND_PID$" "$LOGFILE"

else
    jq -e 'has("pidfdIndex") | not' "$LOGFILE"
fi
# systemd-resolved runs under its own user/group and doesn't support FD passing
varlinkctl call /run/systemd/resolve/io.systemd.Resolve io.systemd.GetServerCredentials '{}' | tee "$LOGFILE" | jq .
jq -e ".uid == $RESOLVED_UID" "$LOGFILE"
jq -e ".gid == $RESOLVED_GID" "$LOGFILE"
jq -e ".pid == $RESOLVED_PID" "$LOGFILE"
jq -e 'has("pidfdIndex") | not' "$LOGFILE"
rm -f "$LOGFILE"

# test --upgrade (protocol upgrade)
# The basic --upgrade proxy test is covered by the "varlinkctl serve" tests below (which use
# serve+rev/gunzip as the server). The tests here exercise features that need the Python
# server: file-input (defer fallback), ssh-exec transport (pipe pairs) and --exec mode.
UPGRADE_SOCKET="$(mktemp -d)/upgrade.sock"
UPGRADE_SERVER="$(mktemp)"
cat >"$UPGRADE_SERVER" <<'PYEOF'
#!/usr/bin/env python3
"""Varlink upgrade test server. With a socket path argument, listens on a unix socket.
Without arguments, speaks over stdin/stdout (for ssh-exec: transport testing)."""
import json, os, socket, sys

def sd_notify_ready():
    addr = os.environ.get("NOTIFY_SOCKET")
    if not addr:
        return
    if addr[0] == "@":
        addr = "\0" + addr[1:]
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    s.connect(addr)
    s.sendall(b"READY=1")
    s.close()

if len(sys.argv) > 1:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(sys.argv[1])
    sock.listen(1)
    sd_notify_ready()
    conn, _ = sock.accept()
    inp = conn.makefile("rb")
    out = conn.makefile("wb")
else:
    inp = sys.stdin.buffer
    out = sys.stdout.buffer
    conn = sock = None

# Read the varlink request (NUL-terminated JSON)
data = b""
while True:
    chunk = inp.read(1)
    assert chunk, "Connection closed before receiving full varlink request"
    data += chunk
    if b"\0" in data:
        break

msg = json.loads(data.split(b"\0")[0])
received_parameters = msg.get("parameters", {})
out.write(b'{"parameters": {}}\0')
out.flush()

# Upgraded protocol: send a non-JSON banner first to prove we're truly in raw mode,
# then echo the received parameters, then reverse lines from the client
out.write(b"<<< UPGRADED >>>\n")
out.write((json.dumps(received_parameters) + "\n").encode())
out.flush()
for line in inp:
    text = line.decode().rstrip("\n")
    out.write((text[::-1] + "\n").encode())
    out.flush()

if conn:
    conn.close()
if sock:
    sock.close()
PYEOF
chmod +x "$UPGRADE_SERVER"

# Test --upgrade with stdin redirected from a regular file (epoll can't poll regular files,
# so this exercises the sd_event_add_defer fallback path)
UPGRADE_SOCKET2="$(mktemp -d)/upgrade.sock"
systemd-notify --fork -q -- python3 "$UPGRADE_SERVER" "$UPGRADE_SOCKET2"

echo "file input test" >/tmp/test-upgrade-input
result="$(varlinkctl call --upgrade "unix:$UPGRADE_SOCKET2" io.systemd.test.Reverse '{"foo":"file"}' </tmp/test-upgrade-input)"
echo "$result" | grep "<<< UPGRADED >>>" >/dev/null
echo "$result" | grep '"foo": "file"' >/dev/null
echo "$result" | grep "tset tupni elif" >/dev/null

# Test --upgrade over ssh-exec: transport (pipe pair, not a bidirectional socket).
# This exercises the input_fd != output_fd path in sd_varlink_call_and_upgrade().
# Reuse the same server script without a socket argument - it speaks over stdin/stdout.
cat >"$SSHBINDIR"/ssh <<EOF
#!/usr/bin/env bash
exec python3 "$UPGRADE_SERVER"
EOF
chmod +x "$SSHBINDIR"/ssh

result="$(echo "ssh pipe test" | SYSTEMD_SSH="$SSHBINDIR/ssh" varlinkctl call --upgrade ssh-exec:foobar:test-upgrade io.systemd.test.Reverse '{"foo":"ssh"}')"
echo "$result" | grep "<<< UPGRADED >>>" >/dev/null
echo "$result" | grep '"foo": "ssh"' >/dev/null
echo "$result" | grep "tset epip hss" >/dev/null

# Start another server for --exec test
rm -f "$UPGRADE_SOCKET"
systemd-notify --fork -q -- python3 "$UPGRADE_SERVER" "$UPGRADE_SOCKET"

# Test --exec mode: the upgraded socket becomes stdin/stdout of the child.
# Since stdout goes to the socket (not the terminal), write results to a file for verification.
EXEC_RESULT="$(mktemp)"
varlinkctl call --upgrade --exec "unix:$UPGRADE_SOCKET" io.systemd.test.Reverse '{"foo":"bar"}' -- \
        bash -c "head -2 >'$EXEC_RESULT'; echo 'hello world'; head -1 >>'$EXEC_RESULT'"
grep "<<< UPGRADED >>>" "$EXEC_RESULT" >/dev/null
grep '"foo": "bar"' "$EXEC_RESULT" >/dev/null
grep "dlrow olleh" "$EXEC_RESULT" >/dev/null
rm -f "$EXEC_RESULT"

rm -f "$UPGRADE_SOCKET" "$UPGRADE_SOCKET2" "$UPGRADE_SERVER" /tmp/test-upgrade-input
rm -rf "$(dirname "$UPGRADE_SOCKET")" "$(dirname "$UPGRADE_SOCKET2")"

# Test varlinkctl serve: expose a stdio command via varlink protocol upgrade with socket activation.
# This is the "inetd for varlink" pattern: any stdio tool becomes a varlink service.
SERVE_SOCKET="$(mktemp -d)/serve.sock"

# Test 1: serve rev: proves bidirectional data flow through the upgrade
SERVE_PID=$(systemd-notify --fork -- \
                           systemd-socket-activate -l "$SERVE_SOCKET" -- \
                                   varlinkctl serve io.systemd.test.Reverse rev)

# Verify introspection works on the serve endpoint and shows the upgrade annotation
varlinkctl introspect "unix:$SERVE_SOCKET" io.systemd.test | grep "method Reverse" >/dev/null
varlinkctl introspect "unix:$SERVE_SOCKET" io.systemd.test | grep "Requires 'upgrade' flag" >/dev/null

result="$(echo "hello world" | varlinkctl call --upgrade "unix:$SERVE_SOCKET" io.systemd.test.Reverse '{}')"
echo "$result" | grep "dlrow olleh" >/dev/null
kill "$SERVE_PID" 2>/dev/null || true
wait "$SERVE_PID" 2>/dev/null || true
rm -f "$SERVE_SOCKET"

# Test 2: decompress via serve: the "sandboxed decompressor" use-case (the real thing would be a proper
# unit with real sandboxing).
# Pipe gzip-compressed data through a varlinkctl serve + gunzip endpoint and verify round-trip.
SERVE_PID=$(systemd-notify --fork -- \
                           systemd-socket-activate -l "$SERVE_SOCKET" -- \
                                   varlinkctl serve io.systemd.Compress.Decompress gunzip)

SERVE_TMPDIR="$(mktemp -d)"
echo "untrusted data decompressed safely via varlink serve" | gzip >"$SERVE_TMPDIR/compressed.gz"
result="$(varlinkctl call --upgrade "unix:$SERVE_SOCKET" io.systemd.Compress.Decompress '{}' <"$SERVE_TMPDIR/compressed.gz")"
echo "$result" | grep "untrusted data decompressed safely" >/dev/null

# The shared file offset keeps "trailer" from clobbering our output
{ echo header; varlinkctl call --upgrade "unix:$SERVE_SOCKET" io.systemd.Compress.Decompress '{}' <"$SERVE_TMPDIR/compressed.gz"; echo trailer; } >"$SERVE_TMPDIR/out"
[[ "$(cat "$SERVE_TMPDIR/out")" == "$(printf 'header\nuntrusted data decompressed safely via varlink serve\ntrailer')" ]]
kill "$SERVE_PID" 2>/dev/null || true
wait "$SERVE_PID" 2>/dev/null || true
rm -f "$SERVE_SOCKET"

# Test 3: interactive use with a (blocking) tty as stdin. The reply has to arrive while stdin is still
# open, i.e. forwarding must not get stuck reading from the tty after the first line. Only then is stdin
# closed, which ends the session.
SERVE_PID=$(systemd-notify --fork -- \
                           systemd-socket-activate -l "$SERVE_SOCKET" -- \
                                   varlinkctl serve io.systemd.test.Reverse -- sh -c 'head -n1 | rev')
TTY_INPUT="$(dirname "$SERVE_SOCKET")/tty-input"
TTY_OUTPUT="$(dirname "$SERVE_SOCKET")/tty-output"
mkfifo "$TTY_INPUT"
timeout 30 script -qec "varlinkctl call --upgrade unix:$SERVE_SOCKET io.systemd.test.Reverse {}" /dev/null \
        <"$TTY_INPUT" >"$TTY_OUTPUT" &
CALL_PID=$!
exec 3>"$TTY_INPUT"
echo "via tty" >&3
timeout 30 bash -c "until grep 'ytt aiv' '$TTY_OUTPUT' >/dev/null; do sleep .1; done"
exec 3>&-
wait "$CALL_PID"
kill "$SERVE_PID" 2>/dev/null || true
wait "$SERVE_PID" 2>/dev/null || true
rm -f "$SERVE_SOCKET" "$TTY_INPUT" "$TTY_OUTPUT"

# Test 3: --polkit-action=: root passes without a polkit round trip, an unprivileged user is denied
# because no policy grants the (nonexistent) action.
chmod 755 "$(dirname "$SERVE_SOCKET")"
SERVE_PID=$(systemd-notify --fork -- \
                           systemd-socket-activate -l "$SERVE_SOCKET" -- \
                                   varlinkctl serve --polkit-action=io.systemd.test.serve io.systemd.test.Reverse rev)
chmod 666 "$SERVE_SOCKET"
result="$(echo "hello world" | varlinkctl call --upgrade "unix:$SERVE_SOCKET" io.systemd.test.Reverse '{}')"
echo "$result" | grep "dlrow olleh" >/dev/null
result="$( (! echo "hello world" | run0 -u testuser varlinkctl call --upgrade "unix:$SERVE_SOCKET" io.systemd.test.Reverse '{}' 2>&1) )"
echo "$result" | grep "PermissionDenied" >/dev/null
(! echo "$result" | grep "dlrow olleh" >/dev/null)
# --polkit-action= is rejected for verbs other than serve (introspect would otherwise succeed here)
varlinkctl introspect "unix:$SERVE_SOCKET" io.systemd.test >/dev/null
(! varlinkctl introspect --polkit-action=io.systemd.test.serve "unix:$SERVE_SOCKET" io.systemd.test)
kill "$SERVE_PID" 2>/dev/null || true
wait "$SERVE_PID" 2>/dev/null || true

# Test 4: --polkit-action= with an action that a polkit rule grants to testuser: the unprivileged client
# is authorized asynchronously (polkit reply, re-dispatch) and the connection is upgraded. Polkit only
# evaluates registered action IDs, so borrow one from hostnamed; the rule is scoped to testuser.
# Varlink polkit checks only send a pidfd subject, which needs kernel >= 6.5 and polkit >= 124.
if [[ -f /usr/share/dbus-1/system-services/org.freedesktop.PolicyKit1.service ]] &&
   [[ -f /usr/share/polkit-1/actions/org.freedesktop.hostname1.policy ]] &&
   systemd-analyze compare-versions "$(uname -r)" ge 6.5 &&
   systemd-analyze compare-versions "$(pkcheck --version | awk '{print $3}')" ge 124; then
    POLKIT_TEST_ACTION=org.freedesktop.hostname1.get-hardware-serial
    mkdir -p /etc/polkit-1/rules.d
    cat >/etc/polkit-1/rules.d/varlinkctl-serve-test.rules <<EOF
polkit.addRule(function(action, subject) {
    if (action.id == "$POLKIT_TEST_ACTION" && subject.user == "testuser") {
        return polkit.Result.YES;
    }
});
EOF
    systemctl try-reload-or-restart polkit.service

    SERVE_PID=$(systemd-notify --fork -- \
                               systemd-socket-activate -l "$SERVE_SOCKET" -- \
                                       varlinkctl serve --polkit-action="$POLKIT_TEST_ACTION" io.systemd.test.Reverse rev)
    chmod 666 "$SERVE_SOCKET"
    result="$(echo "hello world" | run0 -u testuser varlinkctl call --upgrade "unix:$SERVE_SOCKET" io.systemd.test.Reverse '{}')"
    echo "$result" | grep "dlrow olleh" >/dev/null
    kill "$SERVE_PID" 2>/dev/null || true
    wait "$SERVE_PID" 2>/dev/null || true

    rm -f /etc/polkit-1/rules.d/varlinkctl-serve-test.rules
    systemctl try-reload-or-restart polkit.service
fi

# Verify consistent handling of omitted/null/empty parameters
check_output_is_empty_object() {
    REPLY="$1"
    # This is a "Varlink server" that reads the incoming call, discards it, and
    # directly sends the contents of $REPLY as the reply. This lets us exercise
    # sd-varlink's client-side parsing of the Varlink call/reply framing
    # shellcheck disable=SC2016
    SERVE_PID=$(systemd-notify --fork -- \
        systemd-socket-activate -l "$SERVE_SOCKET" --inetd -a -- \
            bash -c 'read -r -d "" _; printf "%s\0" "$0"' "$REPLY")
    varlinkctl call "unix:$SERVE_SOCKET" com.example.Test '{}' | grep "^{}$"
    varlinkctl --exec call "unix:$SERVE_SOCKET" com.example.Test '{}' -- grep "^{}$"
    kill "$SERVE_PID" 2>/dev/null || true
    wait "$SERVE_PID" 2>/dev/null || true
}
check_output_is_empty_object '{}'
check_output_is_empty_object '{"parameters": null}'
check_output_is_empty_object '{"parameters": {}}'

rm -f "$SERVE_SOCKET"
rm -rf "$(dirname "$SERVE_SOCKET")" "$SERVE_TMPDIR"
