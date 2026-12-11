#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later

# Unit tests for elf2efi.py's ELF→PE machine-type mapping. The values must match
# _IMAGE_FILE_MACHINE_NATIVE in src/fundamental/uki.h; a mismatch makes pe_is_native() reject
# UKIs built from the tree's own stubs as foreign-arch.

import os
import sys

try:
    import pytest
except ImportError as e:
    print(str(e), file=sys.stderr)
    sys.exit(77)

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
try:
    import elf2efi
except ImportError as e:  # pyelftools not installed
    print(str(e), file=sys.stderr)
    sys.exit(77)

# (e_machine, elfclass, expected PE machine type). EM_ARM is the regression guard: it was
# historically the legacy IMAGE_FILE_MACHINE_THUMB 0x01C2 instead of the standard 0x01C0.
CASES = [
    ('EM_386', 32, 0x014C),
    ('EM_386', 64, 0x014C),
    ('EM_ARM', 32, 0x01C0),
    ('EM_AARCH64', 64, 0xAA64),
    ('EM_X86_64', 64, 0x8664),
    ('EM_RISCV', 32, 0x5032),
    ('EM_RISCV', 64, 0x5064),
    ('EM_LOONGARCH', 32, 0x6232),
    ('EM_LOONGARCH', 64, 0x6264),
]


@pytest.mark.parametrize('e_machine,elfclass,expected', CASES)
def test_pe_machine_type(e_machine, elfclass, expected):
    assert elf2efi.pe_machine_type(e_machine, elfclass) == expected


def test_pe_machine_type_unknown_arch():
    assert elf2efi.pe_machine_type('EM_S390', 64) is None


if __name__ == '__main__':
    sys.exit(pytest.main(sys.argv))
