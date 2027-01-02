#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later

"""Test wrapper command for driving integration tests."""

import argparse
import base64
import dataclasses
import datetime
import json
import os
import re
import shlex
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path
from types import FrameType
from typing import NoReturn, Optional

# Journal MESSAGE_ID under which the per-subtest results are logged.
# Keep in sync with test/units/test-control.sh.
SUBTEST_RESULT_MESSAGE_ID = '27479699ef7fb3465eb94a6a2224ac15'

EMERGENCY_EXIT_DROPIN = '''\
[Unit]
Wants=emergency-exit.service
'''


EMERGENCY_EXIT_SERVICE = '''\
[Unit]
DefaultDependencies=no
Conflicts=shutdown.target
Conflicts=rescue.service
Before=shutdown.target
Before=rescue.service
FailureAction=exit

[Service]
ExecStart=false
'''


SMBIOS_TYPE0 = (
    struct.pack(
        '<BBHBBHBBQBBBBBB',
        0,  # Type 0: BIOS Information
        24,  # Length of the formatted section
        0,  # Handle
        0,  # Vendor string
        0,  # BIOS version string
        0xE800,  # BIOS starting address segment
        0,  # BIOS release date string
        0,  # BIOS ROM size
        0x08,  # BIOS characteristics: not supported
        0,  # BIOS characteristics extension byte 1
        0x0C,  # BIOS characteristics extension byte 2: TCD/SVVP and UEFI, but not VM
        0,  # System BIOS major release
        0,  # System BIOS minor release
        0,  # Embedded controller major release
        0,  # Embedded controller minor release
    )
    + b'\0\0'
)


@dataclasses.dataclass(frozen=True)
class Summary:
    distribution: str
    release: str
    architecture: str
    builddir: Path
    buildsubdir: Path
    output_dir: Path
    environment: dict[str, str]

    @classmethod
    def get(cls, args: argparse.Namespace, mkosi_args: list[str]) -> 'Summary':
        j = json.loads(
            subprocess.run(
                [
                    args.mkosi,
                    '--directory', os.fspath(args.mkosi_dir),
                    *mkosi_args,
                    '--json',
                    'summary',
                ],
                stdout=subprocess.PIPE,
                check=True,
                text=True,
            ).stdout
        )  # fmt: skip

        return Summary(
            distribution=j['Images'][-1]['Distribution'],
            release=j['Images'][-1]['Release'],
            architecture=j['Images'][-1]['Architecture'],
            builddir=Path(j['Images'][-1]['BuildDirectory']),
            buildsubdir=Path(j['Images'][-1]['BuildSubdirectory']),
            output_dir=Path(j['Images'][-1]['OutputDirectory']),
            environment=j['Images'][-1]['Environment'],
        )


def process_coredumps(args: argparse.Namespace, journal_file: Path) -> bool:
    # Collect executable paths of all coredumps and filter out the expected ones.

    if args.coredump_exclude_regex:
        exclude_regex = re.compile(args.coredump_exclude_regex)
    else:
        exclude_regex = None

    result = subprocess.run(
        [
            'coredumpctl',
            '--file', journal_file,
            '--json=short',
        ],
        stdout=subprocess.PIPE,
        text=True,
    )  # fmt: skip

    # coredumpctl returns a non-zero exit status if there are no coredumps.
    if result.returncode != 0:
        return False

    coredumps = json.loads(result.stdout)

    coredumps = [
        coredump for coredump in coredumps if not exclude_regex or not exclude_regex.search(coredump['exe'])
    ]

    if not coredumps:
        return False

    subprocess.run(
        [
            'coredumpctl',
            '--file', journal_file,
            '--no-pager',
            'info',
            *(coredump['exe'] for coredump in coredumps),
        ],
        stdout=sys.stderr,
        check=True,
    )  # fmt: skip

    return True


def process_sanitizer_report(args: argparse.Namespace, journal_file: Path) -> bool:
    # Collect sanitizer reports from the journal file.

    if args.sanitizer_exclude_regex:
        exclude_regex = re.compile(args.sanitizer_exclude_regex)
    else:
        exclude_regex = None

    total = 0
    fatal = 0
    asan = 0
    ubsan = 0
    msan = 0

    # Internal errors:
    # ==2554==LeakSanitizer has encountered a fatal error.
    # ==2554==HINT: For debugging, try setting environment variable LSAN_OPTIONS=verbosity=1:log_threads=1
    # ==2554==HINT: LeakSanitizer does not work under ptrace (strace, gdb, etc)
    fatal_begin = re.compile(r'==[0-9]+==.+?\w+Sanitizer has encountered a fatal error')
    fatal_end = re.compile(r'==[0-9]+==HINT:\s+\w+Sanitizer')

    # 'Standard' errors:
    #
    # TODO: there's currently a bug in LLVM 22 due to which certain systemd
    # units can throw the following warning:
    # [ 3366.747202] systemd-oomd[93]: ==93==WARNING: ptrace appears to be blocked (is seccomp enabled?).
    #                LeakSanitizer may hang.
    # [ 3366.747202] systemd-oomd[93]: ==93==Child exited with signal 15.
    #
    # which is then picked up by the following regex and causes the test to
    # fail. Let's, temporarily, exclude this warning from the regex to mitigate
    # this.
    #
    # See: https://github.com/llvm/llvm-project/issues/193714
    standard_begin = re.compile(r'([0-9]+: runtime error|==[0-9]+==(?!WARNING: ptrace).+?\w+Sanitizer)')
    standard_end = re.compile(r'SUMMARY:\s+(\w+)Sanitizer')

    # extract COMM
    find_comm = re.compile(r'^\[[.0-9 ]+?\]\s(.*?:)\s')

    with subprocess.Popen(
        [
            'journalctl',
            '--output', 'short-monotonic',
            '--no-hostname',
            '--quiet',
            '--priority', 'info',
            '--file', journal_file,
        ],
        stdout=subprocess.PIPE,
        text=True,
    ) as p:  # fmt: skip
        assert p.stdout

        is_fatal = False
        is_standard = False
        comm = None

        while True:
            line = p.stdout.readline()
            if not line and p.poll() is not None:
                break

            if not is_standard and fatal_begin.search(line):
                m = find_comm.search(line)
                if m:
                    if exclude_regex and exclude_regex.search(m.group(1)):
                        continue
                    comm = m.group(1)

                sys.stderr.write(line)

                is_fatal = True
                total += 1
                fatal += 1
                continue

            if is_fatal:
                if comm and comm not in line:
                    continue

                sys.stderr.write(line)

                if fatal_end.search(line):
                    print(file=sys.stderr)
                    is_fatal = False
                    comm = None
                continue

            if standard_begin.search(line):
                m = find_comm.search(line)
                if m:
                    if exclude_regex and exclude_regex.search(m.group(1)):
                        continue
                    comm = m.group(1)

                sys.stderr.write(line)

                is_standard = True
                total += 1
                continue

            if is_standard:
                if comm and comm not in line:
                    continue

                sys.stderr.write(line)

                kind = standard_end.search(line)
                if kind:
                    print(file=sys.stderr)
                    is_standard = False
                    comm = None

                    t = kind.group(1)
                    if t == 'Address':
                        asan += 1
                    elif t == 'UndefinedBehavior':
                        ubsan += 1
                    elif t == 'Memory':
                        msan += 1

    if total > 0:
        print(
            f'Found {total} sanitizer issues ({fatal} internal, {asan} asan, {ubsan} ubsan, {msan} msan).',
            file=sys.stderr,
        )
    else:
        print('No sanitizer issues found.', file=sys.stderr)

    return total > 0


def process_coverage(args: argparse.Namespace, summary: Summary, name: str, journal_file: Path) -> None:
    coverage = subprocess.run(
        [
            'journalctl',
            '--file', journal_file,
            '--field=COVERAGE_TAR',
        ],
        stdout=subprocess.PIPE,
        text=True,
        check=True,
    ).stdout  # fmt: skip

    (args.meson_build_dir / 'test/coverage').mkdir(exist_ok=True)

    initial = args.meson_build_dir / 'test/coverage/initial.coverage-info'
    output = args.meson_build_dir / f'test/coverage/{name}.coverage-info'

    for b64 in coverage.splitlines():
        tarball = base64.b64decode(b64)

        with tempfile.TemporaryDirectory(prefix='coverage-') as tmp:
            subprocess.run(
                [
                    'tar',
                    '--extract',
                    '--file', '-',
                    '--directory', tmp,
                    '--keep-directory-symlink',
                    '--no-overwrite-dir',
                    '--zstd',
                ],
                input=tarball,
                stdout=sys.stderr,
                check=True,
            )  # fmt: skip

            for p in Path(tmp).iterdir():
                if not p.name.startswith('#'):
                    continue

                dst = Path(tmp) / p.name.replace('#', '/').lstrip('/')
                dst.parent.mkdir(parents=True, exist_ok=True)
                p.rename(dst)

            subprocess.run(
                [
                    'find',
                    tmp,
                    '-name', '*.gcda',
                    '-size', '0',
                    '-delete',
                ],
                stdout=sys.stderr,
                check=True,
            )  # fmt: skip

            subprocess.run(
                [
                    'rsync',
                    '--archive',
                    '--prune-empty-dirs',
                    '--include=*/',
                    '--include=*.gcno',
                    '--exclude=*',
                    f'{os.fspath(summary.builddir / summary.buildsubdir)}/',
                    os.fspath(Path(tmp) / 'work/build'),
                ],
                stdout=sys.stderr,
                check=True,
            )

            gcov_tool = (
                ['--gcov-tool', 'llvm-cov', '--gcov-tool', 'gcov']
                if summary.environment.get('LLVM', '0') == '1'
                else []
            )

            subprocess.run(
                [
                    'lcov',
                    *gcov_tool,
                    '--directory', tmp,
                    '--base-directory', 'src/',
                    '--capture',
                    '--exclude', '*.gperf',
                    '--output-file', f'{output}.new',
                    '--ignore-errors', 'inconsistent,inconsistent,source,negative',
                    '--substitute', 's#src/src#src#g',
                    '--no-external',
                    '--quiet',
                ],
                stdout=sys.stderr,
                check=True,
                cwd=os.fspath(args.mkosi_dir),
            )  # fmt: skip

            subprocess.run(
                [
                    'lcov',
                    '--ignore-errors', 'inconsistent,inconsistent,format,corrupt,empty',
                    '--add-tracefile', output if output.exists() else initial,
                    '--add-tracefile', f'{output}.new',
                    '--output-file', output,
                    '--quiet',
                ],
                stdout=sys.stderr,
                check=True,
                cwd=os.fspath(args.mkosi_dir),
            )  # fmt: skip

            Path(f'{output}.new').unlink()

            print(f'Wrote coverage report for {name} to {output}', file=sys.stderr)


def in_userns() -> bool:
    # The initial user namespace has a well-known inode number (USER_NS_INIT_INO, linux/nsfs.h).
    # Without kernel support for user namespaces, ours can only be the initial one.
    try:
        return os.stat('/proc/self/ns/user').st_ino != 0xEFFFFFFD
    except OSError:
        return False


def host_is_vm() -> bool:
    # systemd-detect-virt may be missing where the wrapper runs (a tools tree); x86 raises the cpuinfo
    # flag under any hypervisor, elsewhere assume bare metal.
    detect = shutil.which('systemd-detect-virt')
    if detect:
        return subprocess.run([detect, '--vm', '--quiet'], check=False).returncode == 0
    try:
        return 'hypervisor' in Path('/proc/cpuinfo').read_text()
    except OSError:
        return False


def coco_host_type() -> Optional[str]:
    try:
        if Path('/sys/module/kvm_intel/parameters/tdx').read_text().strip() == 'Y':
            return 'tdx'
    except OSError:
        pass
    try:
        if (
            Path('/sys/module/kvm_amd/parameters/sev_snp').read_text().strip() == 'Y'
            and Path('/dev/sev').exists()
        ):
            return 'sev-snp'
    except OSError:
        pass
    return None


def coco_nspawn_args(coco_type: str) -> list[str]:
    # systemd-nspawn args (appended after '--' in boot mode) that expose what a confidential guest needs
    # beyond the KVM and vsock devices that come with --vm-images.
    binds: list[str] = []
    if coco_type == 'sev-snp':
        binds += ['--bind=/dev/sev']
    # TDX guests obtain quotes via the host's Quote Generation Service; forward its socket if present.
    if coco_type == 'tdx' and Path('/run/tdx-qgs/qgs.socket').exists():
        binds += ['--bind=/run/tdx-qgs/qgs.socket']
    return binds


@dataclasses.dataclass(frozen=True)
class SubtestResult:
    name: str
    result: str  # pass, fail or skip


def read_subtest_results(journal_file: Path) -> list[SubtestResult]:
    # The records are best-effort (see test-control.sh): tests without subtests, or environments
    # whose logger can't reach the journal, simply yield none.
    result = subprocess.run(
        [
            'journalctl',
            '--file', journal_file,
            '--output', 'json',
            f'MESSAGE_ID={SUBTEST_RESULT_MESSAGE_ID}',
        ],
        stdout=subprocess.PIPE,
        text=True,
    )  # fmt: skip
    if result.returncode != 0:
        return []

    results = []
    # Not splitlines(): it also splits on U+0085/U+2028/U+2029, which journalctl's JSON output
    # leaves unescaped, and a record torn apart at one of them would fail to parse.
    for line in result.stdout.split('\n'):
        if not line:
            continue
        j = json.loads(line)
        name, res = j.get('SUBTEST'), j.get('SUBTEST_RESULT')
        # An embedded newline in the name would inject lines into the TAP stream, and anything
        # but the known result values would be misreported as a pass.
        if isinstance(name, str) and '\n' not in name and res in ('pass', 'fail', 'skip'):
            results.append(SubtestResult(name=name, result=res))
    return results


def emit_tap(results: list[SubtestResult]) -> None:
    print('TAP version 13')
    print(f'1..{len(results)}')
    for i, r in enumerate(results, start=1):
        # '#' would start a TAP directive mid-description.
        line = f'{"ok" if r.result != "fail" else "not ok"} {i} - {r.name.replace("#", "_")}'
        if r.result == 'skip':
            line += ' # SKIP'
        print(line)


def exit_skip(tap: bool, reason: str) -> NoReturn:
    print(reason, file=sys.stderr)
    if tap:
        print('TAP version 13')
        print(f'1..0 # SKIP {reason.replace("#", "_")}')
        exit(0)
    exit(77)


def statfs(path: Path) -> str:
    return subprocess.run(
        ['stat', '--file-system', os.fspath(path), '--format=%T'],
        stdout=subprocess.PIPE,
        text=True,
        check=True,
    ).stdout.strip()


INTERRUPTED = False


def onsignal(signal: int, frame: Optional[FrameType]) -> None:
    global INTERRUPTED
    if INTERRUPTED:
        return

    INTERRUPTED = True
    raise KeyboardInterrupt()


def main() -> None:
    signal.signal(signal.SIGINT, onsignal)
    signal.signal(signal.SIGTERM, onsignal)
    signal.signal(signal.SIGHUP, onsignal)

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mkosi', default=None)
    parser.add_argument('--meson-source-dir', required=True, type=Path)
    parser.add_argument('--meson-build-dir', required=True, type=Path)
    parser.add_argument('--name', required=True)
    parser.add_argument('--unit', required=True)
    parser.add_argument('--storage', required=True)
    parser.add_argument('--firmware', required=True)
    parser.add_argument('--slow', action=argparse.BooleanOptionalAction)
    parser.add_argument('--vm', action=argparse.BooleanOptionalAction)
    parser.add_argument('--exit-code', required=True, type=int)
    parser.add_argument('--coredump-exclude-regex', required=True)
    parser.add_argument('--sanitizer-exclude-regex', required=True)
    parser.add_argument('--rtc', action=argparse.BooleanOptionalAction)
    parser.add_argument('--tpm', action=argparse.BooleanOptionalAction)
    parser.add_argument('--vm-images', action=argparse.BooleanOptionalAction)
    parser.add_argument('--coco', default=None, choices=('tdx', 'sev-snp', 'any'))
    parser.add_argument('--skip', action=argparse.BooleanOptionalAction)
    parser.add_argument('--suppress-sync', action=argparse.BooleanOptionalAction, default=False)
    parser.add_argument('--tap', action=argparse.BooleanOptionalAction, default=False)
    parser.add_argument('--hide-hypervisor', action=argparse.BooleanOptionalAction, default=False)
    parser.add_argument('mkosi_args', nargs='*')
    args = parser.parse_args()

    if not args.mkosi:
        args.mkosi = shutil.which('mkosi')
        if not args.mkosi:
            print('Could not find mkosi which is required to run the integration tests', file=sys.stderr)
            sys.exit(1)

    # The meson source directory can either be the top-level repository directory or the
    # test/integration-tests/standalone subdirectory in the repository directory. The mkosi configuration
    # will always be a parent directory of one of these directories and at most 4 levels upwards, so don't
    # look further than that.
    dirs = [args.meson_source_dir] + list(args.meson_source_dir.parents)
    for p in dirs[: min(len(dirs), 4)]:
        if (p / 'mkosi/mkosi.conf').exists():
            setattr(args, 'mkosi_dir', p)
            break
    else:
        print(
            f'Directory with mkosi config not found in any parent directories of {args.meson_source_dir}',
            file=sys.stderr,
        )
        exit(1)

    if args.slow and not bool(int(os.getenv('SYSTEMD_SLOW_TESTS', '0'))):
        exit_skip(args.tap, f'SYSTEMD_SLOW_TESTS=1 not found in environment, skipping {args.name}')

    if args.vm and bool(int(os.getenv('TEST_NO_QEMU', '0'))):
        exit_skip(args.tap, f'TEST_NO_QEMU=1, skipping {args.name}')

    if args.skip:
        exit_skip(args.tap, f'meson requirements for test {args.name} were not fulfilled, skipping')

    for s in os.getenv('TEST_SKIP', '').split():
        if s in args.name:
            exit_skip(args.tap, f'Skipping {args.name} due to TEST_SKIP')

    keep_journal = os.getenv('TEST_SAVE_JOURNAL', 'fail')
    shell = bool(int(os.getenv('TEST_SHELL', '0')))
    # Extra mkosi options for this invocation only. Each has to use the '--option=value' syntax.
    test_mkosi_args = shlex.split(os.getenv('TEST_MKOSI_ARGS', ''))
    for arg in test_mkosi_args:
        if not re.fullmatch('--[^=]+=.*', arg):
            sys.exit(f"TEST_MKOSI_ARGS must contain only '--option=value' mkosi options, got: {arg}")

    summary = Summary.get(args, [*args.mkosi_args, *test_mkosi_args])
    # Meson does not know mkosi's output directory when constructing QEMU arguments.
    mkosi_args = [
        arg.replace('@MKOSI_OUTPUT_DIR@', os.fspath(summary.output_dir))
        if arg.startswith('--qemu-args=')
        else arg
        for arg in args.mkosi_args
    ]

    # Whether a human is interactively running this test, e.g. via 'meson test --interactive'.
    # Both stdin and stdout must be connected to a terminal: meson always captures test stdout
    # (e.g. to parse TAP output) unless run interactively, and while meson 1.5 and newer also
    # redirect stdin from /dev/null, older versions, e.g. 1.3.2 as shipped by Ubuntu noble,
    # inherit it from the invoking terminal, e.g. when run via 'mkosi box', which passes its
    # own stdin through to the invoked command.
    interactive = sys.stdin.isatty() and sys.stdout.isatty()

    if shell and not interactive:
        print(
            '--interactive must be passed to meson test to use TEST_SHELL=1',
            file=sys.stderr,
        )
        exit(1)

    name = args.name + (f'-{i}' if (i := os.getenv('MESON_TEST_ITERATION')) else '')

    dropin = textwrap.dedent(
        '''\
        [Service]
        StandardOutput=journal+console
        '''
    )

    if not shell:
        dropin += textwrap.dedent(
            '''
            [Unit]
            SuccessAction=exit
            SuccessActionExitStatus=123
            '''
        )

    if os.getenv('TEST_MATCH_SUBTEST'):
        dropin += textwrap.dedent(
            f'''
            [Service]
            Environment=TEST_MATCH_SUBTEST={os.environ['TEST_MATCH_SUBTEST']}
            '''
        )

    if os.getenv('TEST_MATCH_TESTCASE'):
        dropin += textwrap.dedent(
            f'''
            [Service]
            Environment=TEST_MATCH_TESTCASE={os.environ['TEST_MATCH_TESTCASE']}
            '''
        )

    if os.getenv('TEST_RUN_DFUZZER'):
        dropin += textwrap.dedent(
            f'''
            [Service]
            Environment=TEST_RUN_DFUZZER={os.environ['TEST_RUN_DFUZZER']}
            '''
        )

    if os.getenv('TEST_JOURNAL_USE_TMP', '0') == '1':
        if statfs(Path('/tmp')) != 'tmpfs' and statfs(Path('/dev/shm')) == 'tmpfs':
            tmp = Path('/dev/shm')
        else:
            tmp = Path('/tmp')

        journal_file = tmp / f'systemd-integration-tests/journal/{name}.journal'
    else:
        journal_file = (args.meson_build_dir / f'test/journal/{name}.journal').absolute()

    journal_file.unlink(missing_ok=True)

    if not interactive:
        dropin += textwrap.dedent(
            '''
            [Unit]
            FailureAction=exit
            '''
        )
    elif not shell:
        dropin += textwrap.dedent(
            '''
            [Unit]
            Wants=multi-user.target getty-pre.target
            Before=getty-pre.target

            [Service]
            StandardInput=tty
            StandardOutput=inherit
            StandardError=inherit
            TTYReset=yes
            TTYVHangup=yes
            IgnoreSIGPIPE=no
            # bash ignores SIGTERM
            KillSignal=SIGHUP
            '''
        )

    if interactive:
        dropin += textwrap.dedent(
            '''
            [Service]
            ExecStartPre=/usr/lib/systemd/tests/testdata/integration-test-setup.sh setup
            ExecStopPost=/usr/lib/systemd/tests/testdata/integration-test-setup.sh finalize
            StateDirectory=%N
            '''
        )

    if args.rtc:
        if sys.version_info >= (3, 12):
            now = datetime.datetime.now(datetime.UTC)
        else:
            now = datetime.datetime.utcnow()

        rtc = datetime.datetime.strftime(now, r'%Y-%m-%dT%H:%M:%S')
    else:
        rtc = None

    # Whenever possible, boot without an initrd. This requires the target distribution kernel to have the
    # necessary modules (virtio-blk, ext4) builtin.
    if args.firmware == 'linux-noinitrd' and summary.distribution not in ('fedora', 'arch'):
        firmware = 'linux'
    else:
        firmware = args.firmware

    vm = args.vm or os.getuid() != 0 or os.getenv('TEST_PREFER_QEMU', '0') == '1'

    # Extra host directories to expose to the test, each bound read-only into the boot-mode
    # container at /work/<basename>.
    bind_dirs_args: list[str] = []
    for bind_dir in shlex.split(os.getenv('TEST_BIND_DIRS', '')):
        path = Path(bind_dir)
        if not path.is_absolute() or path.name in ('', '..') or ':' in bind_dir:
            sys.exit(f"TEST_BIND_DIRS entries must be absolute, named and without ':', got: {bind_dir}")
        if not path.is_dir():
            sys.exit(f'TEST_BIND_DIRS entry is not a directory: {bind_dir}')
        bind_dirs_args += [f'--bind-ro={os.fspath(path)}:/work/{path.name}']

    smbios_type0 = None
    qemu_hide_hypervisor_args = None
    if args.hide_hypervisor:
        smbios_type0 = tempfile.NamedTemporaryFile(prefix='systemd-integration-test-smbios-')
        smbios_type0.write(SMBIOS_TYPE0)
        smbios_type0.flush()
        qemu_hide_hypervisor_args = f'-smbios file={smbios_type0.name}'
        if summary.architecture in ('x86', 'x86-64'):
            qemu_hide_hypervisor_args = f'-cpu max,hypervisor=off {qemu_hide_hypervisor_args}'

    # Tests that boot a full guest need the mkosi-built images, which are build outputs rather than
    # installed test artifacts, and KVM for the guest. Make the output directory available at
    # /work/vm-images on request: bound read-only into the boot-mode container together with the host's
    # KVM and vsock device nodes, or shared into the VM as a runtime tree, where the guest runs on nested
    # KVM. One level of nesting works, two don't: on a host that is itself a VM (CI runners), a guest
    # inside the test VM never gets going.
    vm_images_mkosi_args: list[str] = []
    vm_images_nspawn_args: list[str] = []
    if args.vm_images:
        # Nested VMs need the separately built disk images, even when TEST_MKOSI_ARGS selects a
        # directory image for launching this test. mkosi.conf enables History=, so without -f
        # 'mkosi summary' would report the output directory of the last build instead.
        output_dir = Summary.get(args, [*args.mkosi_args, '-f']).output_dir
        if not output_dir.exists():
            print(
                f'--vm-images requested but {output_dir} does not exist (images not built?); '
                f'/work/vm-images will be unavailable and tests depending on it will skip',
                file=sys.stderr,
            )
        elif vm:
            if host_is_vm():
                exit_skip(
                    args.tap,
                    f'{args.name} boots a guest inside the test VM, which needs a bare-metal host, skipping',
                )
            vm_images_mkosi_args = [f'--runtime-tree={os.fspath(output_dir)}:/work/vm-images']
        else:
            if not Path('/dev/kvm').exists():
                exit_skip(args.tap, f'{args.name} needs /dev/kvm on the host to boot a guest, skipping')
            if not Path('/dev/vhost-vsock').exists():
                exit_skip(
                    args.tap,
                    f'{args.name} needs /dev/vhost-vsock (load the vhost_vsock module) for the guest '
                    f'notify channel, skipping',
                )
            vm_images_nspawn_args = [
                f'--bind-ro={os.fspath(output_dir)}:/work/vm-images',
                '--bind=/dev/kvm',
                '--bind=/dev/vhost-vsock',
            ]

    # Coco needs to launch a real (L1) confidential guest, which requires the boot-mode nspawn on
    # a coco-capable bare-metal host. Nested QEMU VM (vm mode) won't work.
    coco_boot_args: list[str] = []
    if args.coco:
        if vm:
            exit_skip(
                args.tap,
                f'{args.name} needs bare-metal boot mode (root, no nesting) for confidential VMs, skipping',
            )
        host = coco_host_type()
        if host is None or (args.coco != 'any' and host != args.coco):
            exit_skip(
                args.tap, f'Host does not provide coco={args.coco} (detected: {host}), skipping {args.name}'
            )
        if not args.vm_images:
            sys.exit(f'{args.name}: --coco needs --vm-images for the guest image and devices')
        coco_boot_args = coco_nspawn_args(host)
        # /sys/module/*/parameters isn't reliably readable inside the nspawn container, so hand the
        # resolved coco type to the test via the environment instead of making it re-detect.
        dropin += textwrap.dedent(
            f'''
            [Service]
            Environment=COCO_TYPE={host}
            '''
        )

    cmd = [
        args.mkosi,
        '--directory', os.fspath(args.mkosi_dir),
        '--machine', name,
        '--ephemeral=yes',
        *(['--forward-journal', journal_file] if journal_file else []),
        *(
            [
                '--credential', f'systemd.extra-unit.emergency-exit.service={shlex.quote(EMERGENCY_EXIT_SERVICE)}',
                '--credential', f'systemd.unit-dropin.emergency.target={shlex.quote(EMERGENCY_EXIT_DROPIN)}',
            ]
            if not interactive
            else []
        ),
        '--credential', f'systemd.unit-dropin.{args.unit}={shlex.quote(dropin)}',
        '--runtime-network=none',
        *([f'--qemu-args=-rtc base={rtc}'] if rtc else []),
        *([f'--qemu-args={qemu_hide_hypervisor_args}'] if qemu_hide_hypervisor_args else []),
        *mkosi_args,
        '--firmware', firmware,
        *(['--kvm', 'no'] if int(os.getenv('TEST_NO_KVM', '0')) else []),
        '--tpm', 'yes' if args.tpm else 'no',
        '--kernel-command-line-extra',
        ' '.join(
            [
                'systemd.hostname=H',
                f'SYSTEMD_UNIT_PATH=/usr/lib/systemd/tests/testdata/{args.name}.units:/usr/lib/systemd/tests/testdata/units:',
                *([f'systemd.unit={args.unit}'] if not shell else []),
                'systemd.mask=systemd-networkd-wait-online.service',
                *(
                    [
                        'systemd.mask=serial-getty@.service',
                        'systemd.show_status=error',
                        'systemd.crash_shell=0',
                        'systemd.crash_action=poweroff',
                        'loglevel=6',
                    ]
                    if not interactive
                    else []
                ),
            ]
        ),
        '--credential', f"journal.storage={'persistent' if interactive else args.storage}",
        *(['--runtime-build-sources=no', '--register=no'] if not interactive else []),
        *test_mkosi_args,
        *vm_images_mkosi_args,
        'vm' if vm else 'boot',
        *(
            [
                '--',
                '--capability=CAP_BPF',
                f'--suppress-sync={"yes" if args.suppress_sync else "no"}',
                # In a non-initial user namespace the kernel only allows mounting a fresh proc or
                # sysfs if the mount namespace already contains a fully visible mount of the same
                # filesystem type (mount_too_revealing()), which nspawn's pivoted root doesn't.
                # Satisfy the check with read-only binds, but only when actually confined, as
                # they expose the outer proc and sysfs to the container. Bind non-recursively:
                # carried-along submounts (e.g. lxcfs overmounts of container runtimes) would
                # spoil full visibility wherever they end up locked, and --bind-ro wouldn't make
                # them read-only either.
                *(
                    ['--bind-ro=/proc:/work/proc:norbind', '--bind-ro=/sys:/work/sys:norbind']
                    if in_userns()
                    else []
                ),
                *bind_dirs_args,
                *vm_images_nspawn_args,
                *coco_boot_args,
            ]
            if not vm
            else []
        ),
    ]  # fmt: skip

    try:
        # All test output goes to stderr: stdout is reserved for machine-readable results.
        result = subprocess.run(cmd, stdout=sys.stderr)

        # On Debian/Ubuntu we get a lot of random QEMU crashes. Retry once, and then skip if it fails again.
        if args.vm and result.returncode == 247 and args.exit_code != 247:
            if journal_file:
                journal_file.unlink(missing_ok=True)
            print(
                f'Test {args.name} failed due to QEMU crash (error 247), retrying...',
                file=sys.stderr,
            )
            result = subprocess.run(cmd, stdout=sys.stderr)
            if args.vm and result.returncode == 247 and args.exit_code != 247:
                exit_skip(args.tap, f'Test {args.name} failed due to QEMU crash (error 247), ignoring')
            print(
                f'Test {args.name} worked on re-run after QEMU crash (error 247)',
                file=sys.stderr,
            )
    except KeyboardInterrupt:
        result = subprocess.CompletedProcess(args=cmd, returncode=-signal.SIGINT)

    coredumps = process_coredumps(args, journal_file)

    sanitizer = False
    if summary.environment.get('SANITIZERS'):
        sanitizer = process_sanitizer_report(args, journal_file)

    if (
        summary.environment.get('COVERAGE', '0') == '1'
        and result.returncode in (args.exit_code, 77)
        and not coredumps
        and not sanitizer
    ):
        process_coverage(args, summary, name, journal_file)

    subtest_results: list[SubtestResult] = []
    if args.tap:
        subtest_results = read_subtest_results(journal_file)

    if keep_journal == '0' or (
        keep_journal == 'fail'
        and result.returncode in (args.exit_code, 77)
        and not coredumps
        and not sanitizer
    ):
        journal_file.unlink(missing_ok=True)
    elif os.getenv('TEST_JOURNAL_USE_TMP', '0') == '1' and journal_file.exists():
        dst = args.meson_build_dir / f'test/journal/{name}.journal'
        dst.parent.mkdir(parents=True, exist_ok=True)
        journal_file = Path(shutil.move(journal_file, dst))

    if shell or (result.returncode in (args.exit_code, 77) and not coredumps and not sanitizer):
        exit_code = 0 if shell or result.returncode == args.exit_code else 77
        exit_str = 'succeeded' if exit_code == 0 else 'skipped'
    else:
        # 0 also means we failed so translate that to a non-zero exit code to mark the test as failed.
        exit_code = result.returncode or 1
        exit_str = 'failed'

    if journal_file.exists():
        ops = []

        if os.getenv('GITHUB_ACTIONS'):
            id = os.environ['GITHUB_RUN_ID']
            wf = os.environ['GITHUB_WORKFLOW']
            iter = os.environ['GITHUB_RUN_ATTEMPT']
            runner = os.environ['TEST_RUNNER']
            artifact = (
                f'ci-{wf}-{id}-{iter}-{summary.distribution}-{summary.release}-{runner}-failed-test-journals'
            )
            ops += [f'gh run download {id} --name {artifact} -D ci/{artifact}']
            journal_file = Path(f'ci/{artifact}/test/journal/{name}.journal')

        ops += [f'journalctl --file {journal_file} --no-hostname -o short-monotonic -u {args.unit} -p info']

        print(
            f'Test {exit_str}, relevant logs can be viewed with: \n\n{(" && ".join(ops))}\n', file=sys.stderr
        )

    if args.tap:
        results = subtest_results
        if not results:
            # No subtest records: a test without subtests, or an environment without journal
            # records. Report the whole test as a single point.
            whole_test = {'succeeded': 'pass', 'skipped': 'skip', 'failed': 'fail'}[exit_str]
            results = [SubtestResult(name=args.name, result=whole_test)]
        elif exit_str == 'failed' and all(r.result != 'fail' for r in results):
            # The failure is not attributable to any subtest: it happened outside of them, or
            # coredumps/sanitizer findings failed the test. Report it as a point of its own.
            results = [*results, SubtestResult(name=args.name, result='fail')]
        emit_tap(results)
        # The TAP stream carries the verdict; a non-zero exit would make meson report ERROR
        # instead of attributing the failure to the failed points.
        exit(0)

    exit(exit_code)


if __name__ == '__main__':
    main()
