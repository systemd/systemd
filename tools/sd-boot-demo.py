#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Record a scripted demonstration of systemd-boot in QEMU.

A scenario file (JSON) describes the contents of the ESP, the keys to press,
and the explanations to show. This script builds the ESP, boots it in QEMU with
UEFI firmware, feeds the keys to the emulated keyboard and records what
happens. Outputs:

  NAME.webm  the screen, grabbed from the emulated display
  NAME.vtt   the explanations and the keys pressed, as WebVTT captions for the video
  NAME.cast  with --cast, the serial console, as an asciicast v2 file
             (https://docs.asciinema.org/manual/asciicast/v2/)

The firmware mirrors the console to the display and the serial port, so the
serial output is also used to synchronize: the scenario says which text to wait
for before continuing, fixed delays are not used, and a run that does not show
the expected text fails.

The scenario is an object with a list of 'boots'. The recording of each boot is
appended to the previous one. Each boot is an object with:

  files     path on the ESP → contents
  payloads  paths on the ESP where a dummy EFI binary is placed (see --payload=)
  smbios11  SMBIOS Type #11 strings to pass to the VM
  hold-key  key to press repeatedly while the firmware starts
  wait      text to wait for before the recording starts
  steps     list of steps, each an object with one of:
              caption  text to show from now until the next caption ('' to show nothing)

              key      key to press: a QEMU key name with modifier (QKeyCode), e.g. 'ctrl-w'
                       'label' is the text shown for it (default: the key),
                       'repeat' a count
              text     text to type
              wait     text to wait for
              sleep    seconds to let the recording run

            'key' and 'text' steps may also have 'wait', and 'pause', the
            seconds to let the recording run afterwards (default: --pause=)
"""

import argparse
import contextlib
import json
import os
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

KEY_LABELS = {
    'up'         : '↑',
    'down'       : '↓',
    'left'       : '←',
    'right'      : '→',
    'ret'        : 'Enter',
    'esc'        : 'Esc',
    'spc'        : 'Space',
    'backspace'  : 'Backspace',
    'delete'     : 'Delete',
    'home'       : 'Home',
    'end'        : 'End',
    'pgup'       : 'PageUp',
    'pgdn'       : 'PageDown',
    'minus'      : '–',  # Note that n-dash is used throughout instead of a minus.
                         # It matches how plus is shown better.
    'shift-equal': '+',
    'shift-slash': '?',
}  # fmt: skip

CHAR_KEYS = {
    ' ': 'spc',
    '-': 'minus',
    '=': 'equal',
    '.': 'dot',
    ',': 'comma',
    '/': 'slash',
    ';': 'semicolon',
    "'": 'apostrophe',
    '_': 'shift-minus',
    '+': 'shift-equal',
    '?': 'shift-slash',
    ':': 'shift-semicolon',
}

# The size of the characters of the EDK II graphics console.
GLYPH_WIDTH = 8
GLYPH_HEIGHT = 19


def char_to_key(c: str) -> str:
    if c in CHAR_KEYS:
        return CHAR_KEYS[c]
    if c.isascii() and (c.islower() or c.isdigit()):
        return c
    if c.isascii() and c.isupper():
        return f'shift-{c.lower()}'
    raise ValueError(f'Do not know which key to press for {c!r}')


class Clock:
    """The time in the recording. It only advances while a boot is being recorded."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.offset = 0.0
        self.started: float | None = None

    def running(self) -> bool:
        return self.started is not None

    def now(self) -> float:
        with self.lock:
            if self.started is None:
                return self.offset
            return self.offset + time.monotonic() - self.started

    def start(self) -> None:
        with self.lock:
            self.started = time.monotonic()

    def stop(self) -> None:
        with self.lock:
            if self.started is not None:
                self.offset += time.monotonic() - self.started
                self.started = None


class QMP:
    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.file = sock.makefile('rw', encoding='utf-8')
        self.read()  # greeting
        self.execute('qmp_capabilities')

    def read(self) -> dict[str, Any]:
        line = self.file.readline()
        if not line:
            raise ValueError('QEMU closed the QMP connection')
        reply = json.loads(line)
        assert isinstance(reply, dict)
        return reply

    def execute(self, command: str, **arguments: Any) -> Any:
        json.dump({'execute': command, 'arguments': arguments}, self.file)
        self.file.write('\n')
        self.file.flush()
        while True:
            reply = self.read()
            if 'error' in reply:
                raise ValueError(f"QMP {command} failed: {reply['error'].get('desc')}")
            if 'return' in reply:
                return reply['return']
            # Anything else is an asynchronous event.


class Serial(threading.Thread):
    """Collects the serial console output, for the cast and for synchronization."""

    def __init__(self, sock: socket.socket, clock: Clock, cast: list[tuple[float, bytes]]) -> None:
        super().__init__(daemon=True)
        self.sock = sock
        self.clock = clock
        self.cast = cast
        self.cond = threading.Condition()
        self.data = bytearray()
        self.mark = 0
        self.recorded = 0
        self.eof = False

    def run(self) -> None:
        while True:
            try:
                chunk = self.sock.recv(65536)
            except OSError:
                chunk = b''
            with self.cond:
                if not chunk:
                    self.eof = True
                else:
                    self.data += chunk
                    if self.clock.running():
                        self.cast.append((self.clock.now(), chunk))
                        self.recorded = len(self.data)
                self.cond.notify_all()
            if not chunk:
                return

    def start_recording(self) -> None:
        # What was printed before the recording started is what is on the screen now, so replay it
        # in one go.
        with self.cond:
            self.clock.start()
            if len(self.data) > self.recorded:
                self.cast.append((self.clock.now(), bytes(self.data[self.recorded :])))
                self.recorded = len(self.data)

    def set_mark(self) -> None:
        with self.cond:
            self.mark = len(self.data)

    def wait_for(self, text: str, timeout: float) -> None:
        needle = text.encode()
        deadline = time.monotonic() + timeout
        with self.cond:
            while needle not in self.data[self.mark :]:
                left = deadline - time.monotonic()
                if self.eof or left <= 0:
                    tail = bytes(self.data[self.mark :])[-4000:].decode(errors='replace')
                    reason = 'QEMU exited' if self.eof else f'Timed out after {timeout:.0f}s'
                    raise ValueError(
                        f'{reason} waiting for {text!r} on the serial console. '
                        f'Output since the last key press:\n{tail!r}'
                    )
                self.cond.wait(left)


class Screen(threading.Thread):
    """Grabs the display at a fixed rate and keeps the frames that differ from the previous one."""

    def __init__(self, qmp: QMP, clock: Clock, directory: Path, fps: float) -> None:
        super().__init__(daemon=True)
        self.qmp = qmp
        self.clock = clock
        self.directory = directory
        self.interval = 1 / fps
        self.frames: list[tuple[float, Path]] = []
        self.last: bytes | None = None
        self.stop_event = threading.Event()
        self.error: Exception | None = None

    def grab(self) -> None:
        t = self.clock.now()
        tmp = self.directory / 'grab.ppm'
        self.qmp.execute('screendump', filename=os.fspath(tmp))
        data = tmp.read_bytes()
        if data == self.last:
            return
        self.last = data
        path = self.directory / f'frame-{len(self.frames):05}.ppm'
        tmp.rename(path)
        self.frames.append((t, path))

    def run(self) -> None:
        try:
            while not self.stop_event.is_set():
                start = time.monotonic()
                self.grab()
                self.stop_event.wait(max(0, self.interval - (time.monotonic() - start)))
        except Exception as e:
            self.error = e

    def stop(self) -> None:
        self.stop_event.set()
        self.join()
        if self.error:
            raise self.error


def ppm_size(path: Path) -> tuple[int, int]:
    with path.open('rb') as f:
        fields = f.read(64).split()
    if fields[0] != b'P6':
        raise ValueError(f'{path} is not a PPM file')
    return int(fields[1]), int(fields[2])


def run(cmd: list[Any], **kwargs: Any) -> None:
    print('+', shlex.join(str(c) for c in cmd), file=sys.stderr)
    subprocess.run(cmd, check=True, **kwargs)


def make_esp(args: argparse.Namespace, boot: dict[str, Any], workdir: Path) -> Path:
    tree = workdir / 'esp'
    if tree.exists():
        shutil.rmtree(tree)

    def place(name: str) -> Path:
        path = tree / name.lstrip('/')
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    shutil.copyfile(args.sd_boot, place(f'EFI/BOOT/BOOT{args.efi_arch.upper()}.EFI'))
    for name, content in boot.get('files', {}).items():
        place(name).write_text(content)
    for name in boot.get('payloads', []):
        shutil.copyfile(args.payload, place(name))

    image = workdir / 'esp.img'
    with image.open('wb') as f:
        f.truncate(64 * 1024 * 1024)
    run(['mformat', '-i', image, '-F', '-v', 'ESP', '::'])
    run(['mcopy', '-i', image, '-s', *sorted(tree.iterdir()), '::'])
    return image


class Recorder:
    def __init__(self, args: argparse.Namespace, workdir: Path) -> None:
        self.args = args
        self.workdir = workdir
        self.clock = Clock()
        self.cast: list[tuple[float, bytes]] = []
        self.frames: list[tuple[float, Path]] = []
        # start, end, text, whether this is a key press
        self.cues: list[tuple[float, float, str, bool]] = []
        self.caption: tuple[float, str] | None = None

    def set_caption(self, text: str) -> None:
        now = self.clock.now()
        if self.caption and now > self.caption[0]:
            self.cues.append((self.caption[0], now, self.caption[1], False))
        self.caption = (now, text) if text else None

    def press(self, qmp: QMP, key: str, label: str | None) -> None:
        keys = [{'type': 'qcode', 'data': k} for k in key.split('-')]
        now = self.clock.now()
        qmp.execute('send-key', keys=keys, **{'hold-time': 60})
        if label is None:
            label = KEY_LABELS.get(key, key)
        if label:
            self.cues.append((now, now + self.args.key_cue, label, True))
        # send-key returns when the keys are down, they are released hold-time later.
        time.sleep(0.1)

    def step(self, qmp: QMP, serial: Serial, step: dict[str, Any]) -> None:
        if 'caption' in step:
            self.set_caption(step['caption'])
        elif 'sleep' in step:
            time.sleep(step['sleep'])
        elif 'key' in step or 'text' in step:
            serial.set_mark()
            if 'key' in step:
                for _ in range(step.get('repeat', 1)):
                    self.press(qmp, step['key'], step.get('label'))
                    time.sleep(step.get('interval', 0.15))
            else:
                for c in step['text']:
                    self.press(qmp, char_to_key(c), c)
            if 'wait' in step:
                serial.wait_for(step['wait'], self.args.timeout)
            time.sleep(step.get('pause', self.args.pause))
        elif 'wait' in step:
            serial.wait_for(step['wait'], self.args.timeout)
        else:
            raise ValueError(f'Unknown step: {step}')

    def record_boot(self, boot: dict[str, Any], index: int, image: Path, nvram: Path) -> None:
        args = self.args
        frames = self.workdir / f'frames-{index}'
        frames.mkdir()

        socks = [socket.socketpair() for _ in range(3)]
        (serial_sock, serial_fd), (qmp_sock, qmp_fd), (grab_sock, grab_fd) = socks
        cmd = [
            args.qemu,
            '-machine', f'{args.machine},accel=kvm:tcg',
            '-m', '512',
            '-nodefaults',
            '-display', 'none',
            '-device', f'{args.display_device},xres={args.width},yres={args.height}',
            '-drive', f'if=pflash,format=raw,readonly=on,file={args.firmware_code}',
            '-drive', f'if=pflash,format=raw,file={nvram}',
            '-drive', f'if=none,id=esp,format=raw,file={image}',
            '-device', 'virtio-blk-pci,drive=esp',
            '-chardev', f'socket,id=serial,fd={serial_fd.fileno()}',
            '-serial', 'chardev:serial',
            '-chardev', f'socket,id=qmp,fd={qmp_fd.fileno()}',
            '-qmp', 'chardev:qmp',
            '-chardev', f'socket,id=grab,fd={grab_fd.fileno()}',
            '-qmp', 'chardev:grab',
        ]  # fmt: skip
        for s in boot.get('smbios11', []):
            cmd += ['-smbios', 'type=11,value=' + s.replace(',', ',,')]

        print('+', shlex.join(cmd), file=sys.stderr)
        fds = [s.fileno() for s in (serial_fd, qmp_fd, grab_fd)]
        with contextlib.ExitStack() as stack:
            qemu = stack.enter_context(subprocess.Popen(cmd, pass_fds=fds, stdin=subprocess.DEVNULL))
            stack.callback(qemu.kill)
            for _, theirs in socks:
                theirs.close()

            serial = Serial(serial_sock, self.clock, self.cast)
            serial.start()
            qmp = QMP(qmp_sock)
            screen = Screen(QMP(grab_sock), self.clock, frames, args.fps)

            if 'hold-key' in boot:
                # The firmware drops what is typed before it is ready, so keep typing.
                deadline = time.monotonic() + args.timeout
                while True:
                    qmp.execute('send-key', keys=[{'type': 'qcode', 'data': boot['hold-key']}])
                    try:
                        serial.wait_for(boot['wait'], 0.2)
                        break
                    except ValueError:
                        if serial.eof or time.monotonic() > deadline:
                            raise
            else:
                serial.wait_for(boot['wait'], args.timeout)

            # Let the menu finish drawing: the text waited for is not necessarily the last thing printed.
            time.sleep(args.pause)
            serial.start_recording()
            screen.start()
            try:
                for step in boot['steps']:
                    self.step(qmp, serial, step)
                self.set_caption('')
            finally:
                screen.stop()
                self.clock.stop()
            self.frames += screen.frames

    def write_cast(self, path: Path) -> None:
        header = {
            'version': 2,
            'width': self.args.width // GLYPH_WIDTH,
            'height': self.args.height // GLYPH_HEIGHT,
            'title': 'systemd-boot',
            'env': {'TERM': 'vt100'},
        }
        with path.open('w', encoding='utf-8') as f:
            f.write(json.dumps(header) + '\n')
            for t, data in self.cast:
                f.write(json.dumps([round(t, 3), 'o', data.decode(errors='replace')]) + '\n')

    def write_vtt(self, path: Path) -> None:
        def stamp(t: float) -> str:
            ms = round(t * 1000)
            return f'{ms // 3600000:02}:{ms // 60000 % 60:02}:{ms // 1000 % 60:02}.{ms % 1000:03}'

        with path.open('w', encoding='utf-8') as f:
            f.write('WEBVTT\n')
            for start, end, text, is_key in sorted(self.cues):
                text = text.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
                # Where to show the keys
                settings = ' line:8% position:95% align:end' if is_key else ''
                f.write(f'\n{stamp(start)} --> {stamp(end)}{settings}\n{text}\n')

    def write_video(self, path: Path) -> None:
        end = self.clock.now()
        sizes = [ppm_size(frame) for _, frame in self.frames]
        # The video has one size, so frames in other resolutions are scaled.
        width = max(w for w, _ in sizes) // 2 * 2
        height = max(h for _, h in sizes) // 2 * 2

        concat = self.workdir / 'frames.txt'
        with concat.open('w') as f:
            f.write('ffconcat version 1.0\n')
            for (t, frame), (next_t, _) in zip(self.frames, self.frames[1:] + [(end, Path())]):
                f.write(f"file '{frame}'\nduration {next_t - t:.3f}\n")
            # The duration of the last entry is ignored, hence repeat it, and cut off what this adds.
            f.write(f"file '{self.frames[-1][1]}'\n")

        run([
            self.args.ffmpeg,
            '-hide_banner', '-loglevel', 'warning', '-y',
            '-f', 'concat', '-safe', '0', '-i', concat,
            '-vf', f'fps={self.args.fps},'
                   f'scale={width}:{height}:force_original_aspect_ratio=decrease:flags=neighbor,'
                   f'pad={width}:{height}:(ow-iw)/2:(oh-ih)/2,format=yuv420p',
            '-c:v', 'libvpx-vp9', '-crf', str(self.args.crf), '-b:v', '0', '-g', '100',
            '-t', f'{end:.3f}', '-an', path,
        ])  # fmt: skip


def parse_args() -> argparse.Namespace:
    # fmt: off
    machine = os.uname().machine
    efi_arch = {'x86_64': 'x64', 'aarch64': 'aa64', 'riscv64': 'riscv64', 'loongarch64': 'loongarch64'}
    arch = efi_arch.get(machine, machine)
    build = Path(__file__).resolve().parent.parent / 'build/src/boot'

    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('scenario', type=Path, help='Scenario file')
    p.add_argument('--output-dir', type=Path, default=Path.cwd(), metavar='DIR',
                   help='Where to write the recording (default: current directory)')
    p.add_argument('--name', default='sd-boot', help='Name of the output files, without suffix')
    p.add_argument('--efi-arch', default=arch, metavar='ARCH', help='EFI architecture (default: %(default)s)')
    p.add_argument('--sd-boot', type=Path, metavar='PATH',
                   help='systemd-boot binary (default: build/src/boot/systemd-boot$ARCH.efi)')
    p.add_argument('--payload', type=Path, metavar='PATH',
                   help='EFI binary to use for "payloads". The default is the addon stub, which '
                        'returns an error when started, so that nothing is booted and the menu is '
                        'shown again (default: build/src/boot/addon$ARCH.efi.stub)')
    p.add_argument('--qemu', default=f'qemu-system-{machine}', help='QEMU binary (default: %(default)s)')
    p.add_argument('--machine', default='q35' if machine == 'x86_64' else 'virt',
                   help='QEMU machine type (default: %(default)s)')
    p.add_argument('--display-device', default='VGA', metavar='DEVICE',
                   help='QEMU display device (default: %(default)s)')
    p.add_argument('--firmware-code', type=Path, default='/usr/share/edk2/ovmf/OVMF_CODE.fd', metavar='PATH',
                   help='UEFI firmware image (default: %(default)s)')
    p.add_argument('--firmware-vars', type=Path, default='/usr/share/edk2/ovmf/OVMF_VARS.fd', metavar='PATH',
                   help='UEFI variable store template (default: %(default)s)')
    p.add_argument('--ffmpeg', default='ffmpeg', help='ffmpeg binary')
    p.add_argument('--fps', type=float, default=10, help='Frames per second to grab (default: %(default)s)')
    p.add_argument('--crf', type=int, default=34, help='VP9 quality, lower is better (default: %(default)s)')
    p.add_argument('--resolution', default='800x600', metavar='WIDTHxHEIGHT',
                   help='Resolution of the display. The size of the text console follows from it: '
                        f'the firmware uses {GLYPH_WIDTH}x{GLYPH_HEIGHT} glyphs (default: %(default)s)')
    p.add_argument('--timeout', type=float, default=120, metavar='SEC',
                   help='How long to wait for expected text (default: %(default)s)')
    p.add_argument('--pause', type=float, default=0.5, metavar='SEC',
                   help='How long to wait after a key press (default: %(default)s)')
    p.add_argument('--key-cue', type=float, default=0.6, metavar='SEC',
                   help='How long to show the caption for a key press (default: %(default)s)')
    p.add_argument('--cast', action='store_true', help='Also record the serial console as an asciicast')
    p.add_argument('--no-video', action='store_true',
                   help='Do not encode the video (implies --keep)')
    p.add_argument('--keep', action='store_true', help='Keep the working directory with the frames')

    args = p.parse_args()
    try:
        args.width, args.height = (int(n) for n in args.resolution.split('x'))
    except ValueError:
        p.error(f'Invalid resolution: {args.resolution}')
    if not args.sd_boot:
        args.sd_boot = build / f'systemd-boot{args.efi_arch}.efi'
    if not args.payload:
        args.payload = build / f'addon{args.efi_arch}.efi.stub'
    return args
    # fmt: on


def main() -> int:
    args = parse_args()
    scenario = json.loads(args.scenario.read_text())

    for tool in [args.qemu, 'mformat', 'mcopy'] + ([] if args.no_video else [args.ffmpeg]):
        if not shutil.which(tool):
            print(f'{tool} not found', file=sys.stderr)
            return 1
    for path in (args.sd_boot, args.payload, args.firmware_code, args.firmware_vars):
        if not path.exists():
            print(f'{path} not found', file=sys.stderr)
            return 1

    keep = args.keep or args.no_video
    workdir = Path(tempfile.mkdtemp(prefix='sd-boot-demo-'))

    image = make_esp(args, scenario['boots'][0], workdir)

    nvram = workdir / 'vars.fd'
    shutil.copyfile(args.firmware_vars, nvram)

    try:
        recorder = Recorder(args, workdir)
        for i, boot in enumerate(scenario['boots']):
            recorder.record_boot(boot, i, image, nvram)

        args.output_dir.mkdir(parents=True, exist_ok=True)
        if args.cast:
            recorder.write_cast(args.output_dir / f'{args.name}.cast')
        recorder.write_vtt(args.output_dir / f'{args.name}.vtt')
        if not args.no_video:
            recorder.write_video(args.output_dir / f'{args.name}.webm')
        print(
            f'Recorded {recorder.clock.now():.1f}s, {len(recorder.frames)} distinct frames, '
            f'{len(recorder.cues)} captions.',
            file=sys.stderr,
        )
    except (ValueError, subprocess.CalledProcessError) as e:
        print(e, file=sys.stderr)
        keep = True
        return 1
    finally:
        if keep:
            print(f'Working directory kept: {workdir}', file=sys.stderr)
        else:
            shutil.rmtree(workdir)
    return 0


if __name__ == '__main__':
    sys.exit(main())
