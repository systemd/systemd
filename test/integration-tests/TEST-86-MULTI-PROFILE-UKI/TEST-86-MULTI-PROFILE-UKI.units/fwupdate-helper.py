#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Build and check the fwupd-efi capsule fixtures used by the firmware update stages of TEST-86."""

import fcntl
import functools
import json
import os
import re
import struct
import subprocess
import sys
import uuid

FWUPDATE = '0abba7dc-e516-4167-bbf5-4d9d1c739416'
# A GUID no firmware (including OVMF) claims, so RT->UpdateCapsule() must reject the capsule and the
# boot manager must carry on with the normal boot.
CAPSULE = uuid.UUID('deadbeef-cafe-4a67-9416-8327f5b40ab2')
# The ESP subdirectory holding the capsule fixture; it must match the FILEPATH node in dp().
DIRNAME = 'fwupd-test'
# efivarfs marks variables not on the firmware's allow list immutable, and the flag must be lifted
# before the variable can be removed (cf. efi_set_variable() in src/basic/efivars.c).
FS_IOC_GETFLAGS = 0x80086601
FS_IOC_SETFLAGS = 0x40086602
FS_IMMUTABLE_FL = 0x10


def var(n):
    return f'/sys/firmware/efi/efivars/{n}-{FWUPDATE}'


def partition(esp_path):
    # The ESP is (vfat) automounted over an autofs placeholder, hence filter to a /dev/ source.
    lines = subprocess.check_output(['findmnt', '-no', 'SOURCE', esp_path]).decode().splitlines()
    src = next((ln.strip() for ln in lines if ln.strip().startswith('/dev/')), None)
    if not src:
        raise SystemExit(f'could not determine the ESP device from: {lines!r}')
    disk, part = re.fullmatch(r'(/dev/.+?)(p?\d+)', src).groups()
    t = json.loads(subprocess.check_output(['sfdisk', '--json', disk]))
    n = int(part.lstrip('p'))
    # sfdisk omits "number" where it can be inferred from the position in the array, hence fall
    # back to the 1-based index and normalize the field for the caller.
    for i, p in enumerate(t['partitiontable']['partitions'], 1):
        if p.get('number', i) == n:
            p = dict(p, number=p.get('number', i))
            break
    else:
        raise SystemExit(f'partition {n} of {disk} not found in sfdisk output')
    with open(disk, 'rb') as f:
        f.seek(512)
        sig = f.read(16)
    if sig[:8] != b'EFI PART':
        raise SystemExit(f'{disk} is not a GPT disk')
    return p


def dp(p):
    # HARDDRIVE node byte-identical to the one OVMF's PartitionDxe builds for this partition
    # (edk2 MdeModulePkg/Universal/Disk/PartitionDxe/Gpt.c): the partition number is the GPT
    # table index + 1, the signature is the partition's unique GUID — p["uuid"] decoded to the
    # same mixed-endian byte order the firmware stores — with MBR type 0x02 (EFI partition
    # table header) and signature type GUID. The boot manager prepends the boot disk's own
    # device path before matching, matching the layout fwupd writes.
    hd = struct.pack(
        '<BBHIQQ16sBB', 4, 1, 42, p['number'], p['start'], p['size'], uuid.UUID(p['uuid']).bytes_le, 2, 2
    )
    # The FILEPATH node is the four-byte device path header followed directly by the
    # NUL-terminated UTF-16 path name; there is no separate length field.
    u16 = ('\\' + DIRNAME + '\\capsule.cap').encode('utf-16-le') + b'\x00\x00'
    return hd + struct.pack('<BBH', 4, 4, 4 + len(u16)) + u16 + b'\x7f\xff\x04\x00'


def write_var(n, status, p):
    # FWUP_UPDATE_INFO: version(4), GUID(16), flags(4), hw_inst(8), time_attempted(16), status(4).
    info = struct.pack('<I16sIQ16sI', 7, CAPSULE.bytes_le, 0, 0, b'\x00' * 16, status)
    with open(var(n), 'wb') as f:
        f.write(struct.pack('<I', 7))  # NV | BOOTSERVICE_ACCESS | RUNTIME_ACCESS
        f.write(info + dp(p))


def setup(esp_path):
    p = partition(esp_path)
    capsule_dir = esp_path + '/' + DIRNAME
    os.makedirs(capsule_dir, exist_ok=True)
    payload = b'\xaa' * 32
    with open(capsule_dir + '/capsule.cap', 'wb') as f:
        # EFI_CAPSULE_HEADER: GUID(16), HeaderSize(4), Flags(4), CapsuleImageSize(4).
        f.write(struct.pack('<16sIII', CAPSULE.bytes_le, 28, 0, 28 + len(payload)) + payload)
    write_var('fwupd-test', 1, p)  # ATTEMPT_UPDATE
    write_var('fwupd-skip', 0, p)  # negative control: no ATTEMPT_UPDATE
    with open('/root/fwupd-skip.orig', 'wb') as f:
        f.write(open(var('fwupd-skip'), 'rb').read())


def assert_attempted():
    d = open(var('fwupd-test'), 'rb').read()
    # In the efivar file the 4 byte attribute header precedes FWUP_UPDATE_INFO, hence
    # time_attempted is at 4+4+16+4+8=36 and status at 4+4+16+4+8+16=52.
    status = struct.unpack_from('<I', d, 52)[0]
    assert status == 2, f'fwupd-test status is {status}, want ATTEMPTED (2)'
    assert d[36:52] != b'\x00' * 16, 'fwupd-test time_attempted is zero'


def snapshot():
    # Freeze the processed fwupd-test variable: on a retry the boot manager rewrites
    # time_attempted while the status stays ATTEMPTED (2), so a byte comparison is the only
    # proof the capsule was not picked up again.
    with open('/root/fwupd-test.orig', 'wb') as f:
        f.write(open(var('fwupd-test'), 'rb').read())


def assert_untouched():
    a = open(var('fwupd-skip'), 'rb').read()
    b = open('/root/fwupd-skip.orig', 'rb').read()
    assert a == b, 'fwupd-skip variable was modified by the boot manager'
    # A retry of the processed capsule keeps status 2 (ATTEMPTED) but rewrites time_attempted,
    # hence compare the whole variable, not just the status.
    a = open(var('fwupd-test'), 'rb').read()
    b = open('/root/fwupd-test.orig', 'rb').read()
    assert a == b, 'fwupd-test variable was rewritten, the capsule was retried'


def remove_var(n):
    p = var(n)
    try:
        fd = os.open(p, os.O_RDONLY)
    except FileNotFoundError:
        return
    with os.fdopen(fd, 'rb') as f:
        flags = struct.unpack('<I', fcntl.ioctl(f.fileno(), FS_IOC_GETFLAGS, b'\x00' * 4))[0]
        if flags & FS_IMMUTABLE_FL:
            fcntl.ioctl(f.fileno(), FS_IOC_SETFLAGS, struct.pack('<I', flags & ~FS_IMMUTABLE_FL))
    try:
        os.unlink(p)
    except FileNotFoundError:
        pass


def cleanup(esp_path):
    for n in ('fwupd-test', 'fwupd-skip'):
        remove_var(n)
    subprocess.run(['rm', '-rf', esp_path + '/' + DIRNAME], check=True)
    os.unlink('/root/fwupd-skip.orig')
    os.unlink('/root/fwupd-test.orig')


if __name__ == '__main__':
    esp_path = sys.argv[2]
    {
        'setup': functools.partial(setup, esp_path),
        'assert-attempted': assert_attempted,
        'snapshot': snapshot,
        'assert-untouched': assert_untouched,
        'cleanup': functools.partial(cleanup, esp_path),
    }[sys.argv[1]]()
