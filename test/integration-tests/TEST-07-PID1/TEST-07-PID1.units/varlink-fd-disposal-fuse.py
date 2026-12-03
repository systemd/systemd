#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later

import ctypes
import errno
import os
import select
import stat
import struct
import subprocess
import sys
import threading

MNT = sys.argv[1]
UID = int(sys.argv[2])
GID = int(sys.argv[3])
ADDRESS = '/run/systemd/io.systemd.Manager'

FUSE_LOOKUP = 1
FUSE_FORGET = 2
FUSE_GETATTR = 3
FUSE_OPEN = 14
FUSE_RELEASE = 18
FUSE_FLUSH = 25
FUSE_INIT = 26
FUSE_INTERRUPT = 36
FUSE_DESTROY = 38
FUSE_BATCH_FORGET = 42

FUSE_KERNEL_VERSION = 7
FUSE_MINOR_VERSION = 22
MNT_DETACH = 2

IN_HDR = struct.Struct('=IIQQIIIHH')
OUT_HDR = struct.Struct('=IiQ')
INIT_IN = struct.Struct('=IIII')
INIT_OUT = struct.Struct('=IIIIHHI')
ATTR = struct.Struct('=QQQQQQIIIIIIIIII')
ATTR_OUT = struct.Struct('=QII')
ENTRY_OUT = struct.Struct('=QQQQII')
OPEN_OUT = struct.Struct('=QII')

libc = ctypes.CDLL(None, use_errno=True)
libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p]
libc.mount.restype = ctypes.c_int
libc.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]
libc.umount2.restype = ctypes.c_int


def pack_attr(ino: int, mode: int, nlink: int) -> bytes:
    return ATTR.pack(ino, 0, 0, 0, 0, 0, 0, 0, 0, mode, nlink, UID, GID, 0, 4096, 0)


def reply(fuse_fd: int, unique: int, err: int = 0, payload: bytes = b'') -> None:
    try:
        os.write(fuse_fd, OUT_HDR.pack(OUT_HDR.size + len(payload), -err, unique) + payload)
    except OSError as e:
        if e.errno not in (errno.ENOENT, errno.ENODEV):
            raise


def main() -> None:
    fuse_fd = os.open('/dev/fuse', os.O_RDWR | os.O_CLOEXEC)
    opts = f'fd={fuse_fd},rootmode=40000,user_id={UID},group_id={GID}'.encode()
    if libc.mount(b'fuse-varlink-test', os.fsencode(MNT), b'fuse', 0, opts) < 0:
        e = ctypes.get_errno()
        os.close(fuse_fd)
        if e in (errno.EPERM, errno.EACCES, errno.ENODEV):
            print(f'FUSE mount failed ({os.strerror(e)}), skipping', file=sys.stderr)
            sys.exit(77)
        raise OSError(e, 'mount(fuse)')

    ctrl_r, ctrl_w = os.pipe2(os.O_CLOEXEC)
    held_flush_seen = threading.Event()
    flushes_released = threading.Event()
    daemon_error: list[BaseException] = []

    def serve() -> None:
        held_flushes: list[int] = []
        releasing = False
        try:
            while True:
                ready, _, _ = select.select([fuse_fd, ctrl_r], [], [])
                if ctrl_r in ready:
                    cmd = os.read(ctrl_r, 64)
                    if b'r' in cmd:
                        releasing = True
                        for unique in held_flushes:
                            reply(fuse_fd, unique, 0)
                        held_flushes.clear()
                        flushes_released.set()
                    if not cmd or b'q' in cmd:
                        break
                if fuse_fd not in ready:
                    continue

                try:
                    buf = os.read(fuse_fd, 131072)
                except OSError as e:
                    if e.errno == errno.EINTR:
                        continue
                    if e.errno == errno.ENODEV:
                        break
                    raise

                if len(buf) < IN_HDR.size:
                    break

                _, opcode, unique, nodeid, req_uid, _, _, _, _ = IN_HDR.unpack_from(buf, 0)
                body = buf[IN_HDR.size :]

                if opcode in (FUSE_FORGET, FUSE_BATCH_FORGET, FUSE_INTERRUPT):
                    continue
                elif opcode == FUSE_INIT:
                    _, minor, _, _ = INIT_IN.unpack_from(body, 0)
                    reply(
                        fuse_fd,
                        unique,
                        0,
                        INIT_OUT.pack(FUSE_KERNEL_VERSION, min(minor, FUSE_MINOR_VERSION), 0, 0, 0, 0, 4096),
                    )
                elif opcode == FUSE_GETATTR:
                    if nodeid == 1:
                        attr = pack_attr(1, stat.S_IFDIR | 0o755, 2)
                    elif nodeid == 2:
                        attr = pack_attr(2, stat.S_IFREG | 0o644, 1)
                    else:
                        reply(fuse_fd, unique, errno.ENOENT)
                        continue
                    reply(fuse_fd, unique, 0, ATTR_OUT.pack(1, 0, 0) + attr)
                elif opcode == FUSE_LOOKUP:
                    name = body.split(b'\0', 1)[0]
                    if nodeid == 1 and name == b'hang':
                        attr = pack_attr(2, stat.S_IFREG | 0o644, 1)
                        reply(fuse_fd, unique, 0, ENTRY_OUT.pack(2, 1, 1, 1, 0, 0) + attr)
                    else:
                        reply(fuse_fd, unique, errno.ENOENT)
                elif opcode == FUSE_OPEN:
                    if nodeid == 2:
                        reply(fuse_fd, unique, 0, OPEN_OUT.pack(1, 0, 0))
                    else:
                        reply(fuse_fd, unique, errno.ENOENT)
                elif opcode == FUSE_FLUSH:
                    # Let testuser's own close complete, but stall root's (PID 1 / close helper) flush.
                    if req_uid == 0 and not releasing:
                        held_flushes.append(unique)
                        held_flush_seen.set()
                    else:
                        reply(fuse_fd, unique, 0)
                elif opcode == FUSE_RELEASE:
                    reply(fuse_fd, unique, 0)
                elif opcode == FUSE_DESTROY:
                    reply(fuse_fd, unique, 0)
                    break
                else:
                    reply(fuse_fd, unique, errno.ENOSYS)
        except BaseException as exc:
            daemon_error.append(exc)
        finally:
            flushes_released.set()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    try:
        ping = ['varlinkctl', '--timeout=60s', 'call', ADDRESS, 'io.systemd.service.Ping', '{}']
        subprocess.run(
            [
                'varlinkctl',
                '--timeout=60s',
                f'--push-fd={MNT}/hang',
                'call',
                ADDRESS,
                'io.systemd.service.Ping',
                '{}',
            ],
            user=UID,
            group=GID,
            extra_groups=[],
            timeout=60,
            check=True,
        )

        if not held_flush_seen.wait(10):
            sys.exit('Did not observe a root FUSE_FLUSH for the passed file descriptor')

        # PID 1 must remain responsive while the FUSE close is blocked.
        subprocess.run(ping, user=UID, group=GID, extra_groups=[], timeout=60, check=True)
    finally:
        os.write(ctrl_w, b'r')
        flushes_released.wait(5)
        if libc.umount2(os.fsencode(MNT), 0) < 0:
            libc.umount2(os.fsencode(MNT), MNT_DETACH)
        os.write(ctrl_w, b'q')
        thread.join(timeout=5)
        os.close(fuse_fd)
        os.close(ctrl_r)
        os.close(ctrl_w)

    if daemon_error:
        raise daemon_error[0]


if __name__ == '__main__':
    main()
