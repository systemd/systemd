#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later

from csv import reader

# pylint: disable=consider-using-with


def read_table(filename):
    table = list(reader(open(filename, newline='')))
    table = table[1:]  # Skip header
    table.sort(key=lambda x: x[1])

    for row in table:
        # Some IDs end with whitespace, while they didn't in the old HTML table, so it's probably
        # a mistake, strip it. '#' starts a comment in hwdb files, escape it so that it is kept in the value.
        name = row[0].strip().replace('#', '\\#')
        # Some IDs were used without being assigned, and are listed only to block them.
        if name.startswith('DO NOT USE'):
            continue
        print(f'\nacpi:{row[1].strip()}*:\n ID_VENDOR_FROM_DATABASE={name}')


print('''\
# This file is part of systemd.
#
# Data imported from:
#     https://uefi.org/uefi-pnp-export
#     https://uefi.org/uefi-acpi-export''')

# The three-letter PNP IDs are matched with a glob, which also matches any four-letter ACPI ID
# with the same prefix (e.g. INT* matches INTC1234). When multiple entries match, the later one
# wins, so the ACPI IDs must come after the PNP IDs.
read_table('pnp_id_registry.csv')
read_table('acpi_id_registry.csv')
