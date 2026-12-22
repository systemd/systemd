#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later

import json
import sys
from pathlib import Path

files = []
moved = json.load(sys.stdin)['moved']
# Packit builds the spec of the fedora pin in tine/tine.lock.json and runs the tests of the commit that
# fmf_ref in .packit.yml names. When fmf_ref names an older commit, Packit runs older tests than the spec.
if 'fedora' in moved:
    previous, new = moved['fedora']['previous'], moved['fedora']['new']
    packit = Path('.packit.yml')
    text = packit.read_text()
    count = text.count(f'\n  fmf_ref: {previous}\n')
    if count != 1:
        sys.exit(f'.packit.yml has {count} fmf_ref lines with the previous fedora commit {previous}')
    packit.write_text(text.replace(f'\n  fmf_ref: {previous}\n', f'\n  fmf_ref: {new}\n'))
    files.append(str(packit))

json.dump({'files': files}, sys.stdout)
