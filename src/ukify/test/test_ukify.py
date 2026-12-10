#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later

# The tests can be called via pytest:
#   PATH=build/:$PATH pytest -v src/ukify/test/test_ukify.py
# or directly:
#   PATH=build/:$PATH src/ukify/test/test_ukify.py
# or via the meson test machinery output:
#   meson test -C build test-ukify -v
# or without verbose output:
#   meson test -C build test-ukify

# pylint: disable=unused-import,import-outside-toplevel,useless-else-on-loop
# pylint: disable=consider-using-with,wrong-import-position,unspecified-encoding
# pylint: disable=protected-access,redefined-outer-name

import base64
import glob
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import textwrap
import uuid

try:
    import pytest
except ImportError as e:
    print(str(e), file=sys.stderr)
    sys.exit(77)

try:
    import pefile
except ImportError as e:
    print(str(e), file=sys.stderr)
    sys.exit(77)

# We import ukify.py, which is a template file. But only __version__ is
# substituted, which we don't care about here. Having the .py suffix makes it
# easier to import the file.
sys.path.append(os.path.dirname(__file__) + '/..')
import ukify

# Skip if we're running on an architecture that does not use UEFI.
try:
    ukify.guess_efi_arch()
except ValueError as e:
    print(str(e), file=sys.stderr)
    sys.exit(77)

build_root = os.getenv('PROJECT_BUILD_ROOT')
try:
    slow_tests = bool(int(os.getenv('SYSTEMD_SLOW_TESTS', '1')))
except ValueError:
    slow_tests = True

arg_tools = ['--tools', build_root] if build_root else []
if (
        build_root
        and (p := pathlib.Path(f'{build_root}/linux{ukify.guess_efi_arch()}.efi.stub')).exists()
):  # fmt: skip
    arg_tools += ['--stub', p]


def systemd_measure():
    opts = ukify.create_parser().parse_args(arg_tools)
    return ukify.find_tool('systemd-measure', opts=opts)


def test_guess_efi_arch():
    arch = ukify.guess_efi_arch()
    assert arch in ukify.EFI_ARCHES


def test_shell_join():
    assert ukify.shell_join(['a', 'b', ' ']) == "a b ' '"


def test_round_up():
    assert ukify.round_up(0) == 0
    assert ukify.round_up(4095) == 4096
    assert ukify.round_up(4096) == 4096
    assert ukify.round_up(4097) == 8192


@pytest.mark.parametrize('frames', [1, 2, 3])
def test_zstd_frames(tmp_path, frames):
    zstd = pytest.importorskip('compression.zstd')
    payload = b'first half' * 100 + b'second half' * 100
    if frames == 1:
        compressed = zstd.compress(payload)
    else:
        compressed = zstd.compress(payload[:1000])
        if frames == 3:
            compressed += struct.pack('<II', 0x184D2A50, 4) + b'skip'
        compressed += zstd.compress(payload[1000:])

    path = tmp_path / 'kernel.zst'
    path.write_bytes(compressed)
    assert ukify.maybe_decompress(path) == payload


@pytest.mark.parametrize('frames', [1, 2, 3])
def test_zboot_zstd_frames(frames):
    zstd = pytest.importorskip('compression.zstd')
    payload = b'first half' * 100 + b'second half' * 100
    if frames == 1:
        compressed = zstd.compress(payload)
    else:
        compressed = zstd.compress(payload[:1000])
        if frames == 3:
            compressed += struct.pack('<II', 0x184D2A50, 4) + b'skip'
        compressed += zstd.compress(payload[1000:])

    header = bytearray(32)
    struct.pack_into('<II', header, 8, len(header), len(compressed))
    header[0x18:0x1D] = b'zstd\0'
    # The kernel build appends a size word outside the declared compressed payload.
    kernel = io.BytesIO(header + compressed + struct.pack('<I', len(payload)))
    assert ukify.get_zboot_kernel(kernel) == payload


@pytest.mark.parametrize('tail', ['truncated', 'junk'])
def test_zstd_invalid_tail(tmp_path, tail):
    zstd = pytest.importorskip('compression.zstd')
    compressed = zstd.compress(b'first')
    if tail == 'truncated':
        compressed += zstd.compress(b'second')[:-1]
    else:
        compressed += b'junk'
    path = tmp_path / 'kernel.zst'
    path.write_bytes(compressed)
    with pytest.raises(zstd.ZstdError):
        ukify.maybe_decompress(path)


@pytest.mark.parametrize('tail', ['truncated', 'junk'])
def test_zboot_zstd_invalid_tail(tail):
    zstd = pytest.importorskip('compression.zstd')
    compressed = zstd.compress(b'first')
    if tail == 'truncated':
        compressed += zstd.compress(b'second')[:-1]
    else:
        compressed += b'junk'
    header = bytearray(32)
    struct.pack_into('<II', header, 8, len(header), len(compressed))
    header[0x18:0x1D] = b'zstd\0'
    kernel = io.BytesIO(header + compressed)
    with pytest.raises(zstd.ZstdError):
        ukify.get_zboot_kernel(kernel)


def test_namespace_creation():
    ns = ukify.create_parser().parse_args(())
    assert ns.linux is None
    assert ns.initrd is None


def test_config_example():
    ex = ukify.config_example()
    assert '[UKI]' in ex
    assert 'Splash = BMP' in ex


def test_apply_config(tmp_path):
    config = tmp_path / 'config1.conf'
    config.write_text(
        textwrap.dedent(
            f'''
        [UKI]
        Linux = LINUX
        Initrd = initrd1 initrd2
                 initrd3
        Cmdline = 1 2 3 4 5
                  6 7 8
        OSRelease = @some/path1
        DeviceTree = some/path2
        Splash = some/path3
        Uname = 1.2.3
        EFIArch=arm
        Stub = some/path4
        PCRBanks = sha512, sha1,
        SigningEngine = engine1
        SecureBootPrivateKey = some/path5
        SecureBootCertificate = some/path6
        SignKernel = no

        [PCRSignature:NAME]
        PCRPrivateKey = some/path7
        PCRPublicKey = some/path8
        Phases = enter-initrd, {':'.join(ukify.KNOWN_PHASES)},
        '''
        )
    )

    ns = ukify.create_parser().parse_args(['build'])
    ns.linux = None
    ns.initrd = []
    ukify.apply_config(ns, config)

    assert ns.linux == pathlib.Path('LINUX')
    assert ns.initrd == [
        pathlib.Path('initrd1'),
        pathlib.Path('initrd2'),
        pathlib.Path('initrd3'),
    ]
    assert ns.cmdline == '1 2 3 4 5\n6 7 8'
    assert ns.os_release == '@some/path1'
    assert ns.devicetree == pathlib.Path('some/path2')
    assert ns.splash == pathlib.Path('some/path3')
    assert ns.efi_arch == 'arm'
    assert ns.stub == pathlib.Path('some/path4')
    assert ns.pcr_banks == ['sha512', 'sha1']
    assert ns.signing_engine == 'engine1'
    assert ns.sb_key == 'some/path5'
    assert ns.sb_cert == 'some/path6'
    assert ns.sign_kernel is False

    assert ns._pcr_groups == {
        'NAME': ukify.PcrSignatureGroup(
            name='NAME',
            private_key='some/path7',
            public_key='some/path8',
            phases=['enter-initrd', 'enter-initrd:leave-initrd:sysinit:ready:shutdown:final'],
        )
    }

    ukify.finalize_options(ns)

    assert ns.linux == pathlib.Path('LINUX')
    assert ns.initrd == [
        pathlib.Path('initrd1'),
        pathlib.Path('initrd2'),
        pathlib.Path('initrd3'),
    ]
    assert ns.cmdline == '1 2 3 4 5 6 7 8'
    assert ns.os_release == pathlib.Path('some/path1')
    assert ns.devicetree == pathlib.Path('some/path2')
    assert ns.splash == pathlib.Path('some/path3')
    assert ns.efi_arch == 'arm'
    assert ns.stub == pathlib.Path('some/path4')
    assert ns.pcr_banks == ['sha512', 'sha1']
    assert ns.signing_engine == 'engine1'
    assert ns.sb_key == 'some/path5'
    assert ns.sb_cert == pathlib.Path('some/path6')
    assert ns.sign_kernel is False

    assert ns.pcr_groups == [
        ukify.PcrSignatureGroup(
            name='NAME',
            private_key='some/path7',
            public_key='some/path8',
            phases=['enter-initrd', 'enter-initrd:leave-initrd:sysinit:ready:shutdown:final'],
        )
    ]


def test_apply_config_pcr_signature_group_alignment(tmp_path):
    config = tmp_path / 'config.conf'

    def parse_config(contents):
        config.write_text(textwrap.dedent(contents))
        ns = ukify.create_parser().parse_args(['build', '--linux=LINUX'])
        ukify.apply_config(ns, config)
        ukify.finalize_options(ns)
        return ns

    # Optional settings that a section omits must not affect the other sections, no matter in which order the
    # sections appear.
    ns = parse_config(
        '''\
        [PCRSignature:initrd]
        PCRPrivateKey = key-initrd
        PCRPublicKey = pub-initrd
        Phases = enter-initrd

        [PCRSignature:system]
        PCRPrivateKey = key-system
        '''
    )
    assert ns.pcr_groups == [
        ukify.PcrSignatureGroup(
            name='initrd',
            private_key='key-initrd',
            public_key='pub-initrd',
            phases=['enter-initrd'],
        ),
        ukify.PcrSignatureGroup(name='system', private_key='key-system'),
    ]

    # The same config with the sections in the opposite order must result in the same pairings.
    ns = parse_config(
        '''\
        [PCRSignature:system]
        PCRPrivateKey = key-system

        [PCRSignature:initrd]
        PCRPrivateKey = key-initrd
        PCRPublicKey = pub-initrd
        Phases = enter-initrd
        '''
    )
    assert ns.pcr_groups == [
        ukify.PcrSignatureGroup(name='system', private_key='key-system'),
        ukify.PcrSignatureGroup(
            name='initrd',
            private_key='key-initrd',
            public_key='pub-initrd',
            phases=['enter-initrd'],
        ),
    ]


def test_parse_args_pcr_signature_group_cli_config(tmp_path):
    config = tmp_path / 'config.conf'
    config.write_text(
        textwrap.dedent(
            '''\
            [PCRSignature:NAME]
            PCRPrivateKey = some/path7
            PCRPublicKey = some/path8
            Phases = enter-initrd
            '''
        )
    )

    # The command line options are paired up positionally into groups of their own, and the config file
    # sections are appended after them.
    opts = ukify.parse_args(
        [
            'build',
            '--linux=LINUX',
            '--pcr-private-key=PKEY1',
            '--pcr-public-key=PKEY2',
            f'--config={config}',
        ]
    )

    assert opts.pcr_groups == [
        ukify.PcrSignatureGroup(private_key='PKEY1', public_key='PKEY2'),
        ukify.PcrSignatureGroup(
            name='NAME',
            private_key='some/path7',
            public_key='some/path8',
            phases=['enter-initrd'],
        ),
    ]


def test_policy_digest_groups(tmp_path):
    config = tmp_path / 'config.conf'
    config.write_text(
        textwrap.dedent(
            '''\
            [PCRSignature:foo]
            Phases = enter-initrd

            [PCRSignature:bar]
            Phases = enter-initrd:leave-initrd
            PolicyRef = host
            '''
        )
    )

    # One policy for each group that specifies phases or a policy reference; the group that only provides the
    # command line public key does not make a policy of its own.
    opts = ukify.parse_args(
        ['build', '--linux=LINUX', '--policy-digest', '--pcr-public-key=PUB', f'--config={config}']
    )
    assert ukify.policy_digest_groups(opts) == [
        ukify.PolicyDigestGroup(phases=['enter-initrd']),
        ukify.PolicyDigestGroup(phases=['enter-initrd:leave-initrd'], policyref='host'),
    ]

    # With no phases or policy references at all, a single policy for the default phases is produced.
    opts = ukify.parse_args(['build', '--linux=LINUX', '--policy-digest', '--pcr-public-key=PUB'])
    assert ukify.policy_digest_groups(opts) == [ukify.PolicyDigestGroup()]

    # An empty policy reference is the same as an unspecified one, and does not make a policy of its own.
    opts = ukify.parse_args(
        [
            'build',
            '--linux=LINUX',
            '--policy-digest',
            '--pcr-public-key=PUB',
            '--policyref=host',
            '--policyref=',
        ]
    )
    assert ukify.policy_digest_groups(opts) == [ukify.PolicyDigestGroup(policyref='host')]


@pytest.mark.parametrize('setting', ['Phases = enter-initrd', 'PolicyRef = foobar'])
def test_parse_args_pcr_signature_group_missing_private_key(tmp_path, setting):
    config = tmp_path / 'config.conf'
    config.write_text(
        textwrap.dedent(
            f'''\
            [PCRSignature:oops]
            {setting}

            [PCRSignature:good]
            PCRPrivateKey = key
            '''
        )
    )

    with pytest.raises(
        ValueError,
        match=r'\[PCRSignature:oops\] Phases= and PolicyRef= require PCRPrivateKey=',
    ):
        ukify.parse_args(['build', '--linux=LINUX', f'--config={config}'])


def test_parse_args_pcr_signature_group_public_key_only(tmp_path):
    config = tmp_path / 'config.conf'

    # A section that only specifies a public key is only allowed when nothing is signed, hence another
    # section with a private key makes it rejected.
    config.write_text(
        textwrap.dedent(
            '''\
            [PCRSignature:embed]
            PCRPublicKey = pub

            [PCRSignature:sign]
            PCRPrivateKey = key
            Phases = enter-initrd
            '''
        )
    )

    with pytest.raises(
        ValueError,
        match='PCRPublicKey= and PCRCertificate= without PCRPrivateKey=',
    ):
        ukify.parse_args(['build', '--linux=LINUX', f'--config={config}'])

    # The same when the public key is given on the command line and the private key in the config file.
    config.write_text(
        textwrap.dedent(
            '''\
            [PCRSignature:sign]
            PCRPrivateKey = key
            Phases = enter-initrd
            '''
        )
    )

    with pytest.raises(
        ValueError,
        match='PCRPublicKey= and PCRCertificate= without PCRPrivateKey=',
    ):
        ukify.parse_args(['build', '--linux=LINUX', '--pcr-public-key=PUB', f'--config={config}'])

    # Without any signing, the group is not used for signing, and the public key of the section that only
    # specifies one is embedded in the .pcrkey section.
    config.write_text(
        textwrap.dedent(
            '''\
            [PCRSignature:embed]
            PCRPublicKey = pub
            '''
        )
    )

    opts = ukify.parse_args(['build', '--linux=LINUX', f'--config={config}'])

    assert list(ukify.pcr_signature_groups(opts, include_extra=False)) == []
    assert ukify.pcrpkey_group(opts) == ukify.PcrSignatureGroup(name='embed', public_key='pub')


def test_parse_args_pcr_signature_group_empty_private_key(tmp_path):
    # An empty private key is the same as an unspecified one, hence nothing is signed.
    config = tmp_path / 'config.conf'
    config.write_text(
        textwrap.dedent(
            '''\
            [PCRSignature:empty]
            PCRPrivateKey =
            '''
        )
    )

    for args in (['--pcr-private-key='], [f'--config={config}']):
        opts = ukify.parse_args(['build', '--linux=LINUX', *args])
        assert list(ukify.pcr_signature_groups(opts, include_extra=False)) == []

    # Phases and policy references still require a private key.
    with pytest.raises(ValueError, match='--phases= and --policyref= require --pcr-private-key='):
        ukify.parse_args(['build', '--linux=LINUX', '--pcr-private-key=', '--phases=enter-initrd'])


@pytest.mark.parametrize(
    ('option', 'field'),
    [('--pcr-public-key', 'public_key'), ('--pcr-certificate', 'certificate')],
)
def test_parse_args_pcr_signature_group_empty_public_key(option, field):
    # An empty public key or certificate is the same as an unspecified one. On the command line, this allows
    # only some of the private keys to be paired with one.
    opts = ukify.parse_args(
        [
            'build',
            '--linux=LINUX',
            '--pcr-private-key=KEY1',
            f'{option}=PUB1',
            '--pcr-private-key=KEY2',
            f'{option}=',
        ]
    )
    assert opts.pcr_groups == [
        ukify.PcrSignatureGroup(private_key='KEY1', **{field: 'PUB1'}),
        ukify.PcrSignatureGroup(private_key='KEY2'),
    ]


def test_parse_args_signing_engine_requires_public_key():
    with pytest.raises(ValueError, match='--signing-engine='):
        ukify.parse_args(['build', '--linux=LINUX', '--signing-engine=ENGINE', '--pcr-private-key=KEY'])


def test_parse_args_minimal():
    with pytest.raises(ValueError):
        ukify.parse_args([])

    opts = ukify.parse_args('arg1 arg2'.split())
    assert opts.linux == pathlib.Path('arg1')
    assert opts.initrd == [pathlib.Path('arg2')]
    assert opts.os_release in (
        pathlib.Path('/etc/os-release'),
        pathlib.Path('/usr/lib/os-release'),
    )


def test_parse_args_many_deprecated():
    opts = ukify.parse_args(
        [
            '/ARG1',
            '///ARG2',
            '/ARG3 WITH SPACE',
            '--cmdline=a b c',
            '--os-release=K1=V1\nK2=V2',
            '--devicetree=DDDDTTTT',
            '--splash=splash',
            '--pcrpkey=PATH',
            '--uname=1.2.3',
            '--stub=STUBPATH',
            '--pcr-private-key=PKEY1',
            '--pcr-public-key=PKEY2',
            '--pcr-banks=SHA1,SHA256',
            '--signing-engine=ENGINE',
            '--secureboot-private-key=SBKEY',
            '--secureboot-certificate=SBCERT',
            '--sign-kernel',
            '--no-sign-kernel',
            '--tools=TOOLZ///',
            '--output=OUTPUT',
            '--measure',
            '--no-measure',
        ]
    )
    assert opts.linux == pathlib.Path('/ARG1')
    assert opts.initrd == [pathlib.Path('/ARG2'), pathlib.Path('/ARG3 WITH SPACE')]
    assert opts.cmdline == 'a b c'
    assert opts.os_release == 'K1=V1\nK2=V2'
    assert opts.devicetree == pathlib.Path('DDDDTTTT')
    assert opts.splash == pathlib.Path('splash')
    assert opts.pcrpkey == pathlib.Path('PATH')
    assert opts.uname == '1.2.3'
    assert opts.stub == pathlib.Path('STUBPATH')
    assert opts.pcr_private_keys == ['PKEY1']
    assert opts.pcr_public_keys == ['PKEY2']
    assert opts.pcr_banks == ['SHA1', 'SHA256']
    assert opts.signing_engine == 'ENGINE'
    assert opts.sb_key == 'SBKEY'
    assert opts.sb_cert == pathlib.Path('SBCERT')
    assert opts.sign_kernel is False
    assert opts.tools == [pathlib.Path('TOOLZ/')]
    assert opts.output == pathlib.Path('OUTPUT')
    assert opts.measure is False


def test_parse_args_many():
    opts = ukify.parse_args(
        [
            'build',
            '--linux=/ARG1',
            '--initrd=///ARG2',
            '--initrd=/ARG3 WITH SPACE',
            '--cmdline=a b c',
            '--os-release=K1=V1\nK2=V2',
            '--devicetree=DDDDTTTT',
            '--splash=splash',
            '--pcrpkey=PATH',
            '--uname=1.2.3',
            '--stub=STUBPATH',
            '--pcr-private-key=PKEY1',
            '--pcr-public-key=PKEY2',
            '--pcr-banks=SHA1,SHA256',
            '--signing-engine=ENGINE',
            '--secureboot-private-key=SBKEY',
            '--secureboot-certificate=SBCERT',
            '--sign-kernel',
            '--no-sign-kernel',
            '--tools=TOOLZ///',
            '--output=OUTPUT',
            '--measure',
            '--no-measure',
            '--policy-digest',
            '--no-policy-digest',
            '--sign-initrd-pcrs',
            '--no-sign-initrd-pcrs',
        ]
    )
    assert opts.linux == pathlib.Path('/ARG1')
    assert opts.initrd == [pathlib.Path('/ARG2'), pathlib.Path('/ARG3 WITH SPACE')]
    assert opts.cmdline == 'a b c'
    assert opts.os_release == 'K1=V1\nK2=V2'
    assert opts.devicetree == pathlib.Path('DDDDTTTT')
    assert opts.splash == pathlib.Path('splash')
    assert opts.pcrpkey == pathlib.Path('PATH')
    assert opts.uname == '1.2.3'
    assert opts.stub == pathlib.Path('STUBPATH')
    assert opts.pcr_private_keys == ['PKEY1']
    assert opts.pcr_public_keys == ['PKEY2']
    assert opts.pcr_banks == ['SHA1', 'SHA256']
    assert opts.signing_engine == 'ENGINE'
    assert opts.sb_key == 'SBKEY'
    assert opts.sb_cert == pathlib.Path('SBCERT')
    assert opts.sign_kernel is False
    assert opts.tools == [pathlib.Path('TOOLZ/')]
    assert opts.output == pathlib.Path('OUTPUT')
    assert opts.measure is False
    assert opts.policy_digest is False
    assert opts.sign_initrd_pcrs is False


@pytest.mark.parametrize(
    'signing_args',
    (
        ('--pcr-private-key=PKEY',),
        ('--policy-digest', '--pcr-public-key=PKEY'),
    ),
    ids=('private-key', 'policy-digest'),
)
def test_parse_args_sign_initrd_pcrs(signing_args):
    args = ['build', '--linux=LINUX', '--output=OUTPUT', '--sign-initrd-pcrs']
    opts = ukify.parse_args([*args, *signing_args])
    assert opts.sign_initrd_pcrs is True

    with pytest.raises(
        ValueError,
        match='--sign-initrd-pcrs requires --pcr-private-key= or --policy-digest',
    ):
        ukify.parse_args(args)


def test_parse_args_policy_digest_phases_policyref():
    args = ['build', '--linux=LINUX', '--output=OUTPUT', '--policy-digest', '--pcr-public-key=PKEY']

    opts = ukify.parse_args([*args, '--phases=enter-initrd', '--policyref=initrd'])
    assert opts.phase_path_groups == [['enter-initrd']]
    assert opts.policyrefs == ['initrd']

    opts = ukify.parse_args(
        [
            *args,
            '--phases=enter-initrd',
            '--policyref=initrd',
            '--phases=enter-initrd:leave-initrd',
            '--policyref=host',
        ]
    )
    assert opts.phase_path_groups == [['enter-initrd'], ['enter-initrd:leave-initrd']]
    assert opts.policyrefs == ['initrd', 'host']

    opts = ukify.parse_args([*args, '--policyref=a', '--policyref=b'])
    assert opts.phase_path_groups is None
    assert opts.policyrefs == ['a', 'b']

    with pytest.raises(
        ValueError, match='--phases= specifications must match --policyref= with --policy-digest'
    ):
        ukify.parse_args(
            [*args, '--phases=enter-initrd', '--phases=enter-initrd:leave-initrd', '--policyref=a']
        )


def test_parse_sections():
    opts = ukify.parse_args(
        [
            'build',
            '--linux=/ARG1',
            '--initrd=/ARG2',
            '--section=test:TESTTESTTEST',
            '--section=test2:@FILE',
        ]
    )

    assert opts.linux == pathlib.Path('/ARG1')
    assert opts.initrd == [pathlib.Path('/ARG2')]
    assert len(opts.sections) == 2

    assert opts.sections[0].name == 'test'
    assert isinstance(opts.sections[0].content, pathlib.Path)
    assert opts.sections[0].tmpfile
    assert opts.sections[0].measure is False

    assert opts.sections[1].name == 'test2'
    assert opts.sections[1].content == pathlib.Path('FILE')
    assert opts.sections[1].tmpfile is None
    assert opts.sections[1].measure is False


def test_parse_output_sections():
    sec = ukify.Section.parse_output('.cmdline:text')
    assert sec.name == '.cmdline'
    assert sec.output_mode == 'text'
    assert sec.content is None

    sec = ukify.Section.parse_output('.linux:binary@out dir/a:b')
    assert sec.name == '.linux'
    assert sec.output_mode == 'binary'
    assert sec.content == pathlib.Path('out dir/a:b')


@pytest.mark.parametrize(
    'spec', ['.cmdline:textjunk', '.linux:binarybad', '.cmdline:text@', '.cmdline:text\n']
)
def test_parse_output_invalid(spec):
    with pytest.raises(ValueError, match='Cannot parse section spec'):
        ukify.Section.parse_output(spec)


def test_config_priority(tmp_path):
    config = tmp_path / 'config1.conf'
    # config: use pesign and give certdir + certname
    config.write_text(
        textwrap.dedent(
            f'''
        [UKI]
        Linux = LINUX
        Initrd = initrd1 initrd2
                 initrd3
        Cmdline = 1 2 3 4 5
                  6 7 8
        OSRelease = @some/path1
        DeviceTree = some/path2
        Splash = some/path3
        Uname = 1.2.3
        EFIArch = arm
        Stub = some/path4
        PCRBanks = sha512,sha1
        SigningEngine = engine1
        SecureBootSigningTool = pesign
        SecureBootCertificateDir = some/path5
        SecureBootCertificateName = some/name1
        SignKernel = no

        [PCRSignature:NAME]
        PCRPrivateKey = some/path7
        PCRPublicKey = some/path8
        Phases = {':'.join(ukify.KNOWN_PHASES)}
        '''
        )
    )

    # args: use sbsign and give key + cert, should override pesign
    opts = ukify.parse_args(
        [
            'build',
            '--linux=/ARG1',
            '--initrd=///ARG2',
            '--initrd=/ARG3 WITH SPACE',
            '--cmdline= a  b  c ',
            '--os-release=K1=V1\nK2=V2',
            '--devicetree=DDDDTTTT',
            '--splash=splash',
            '--pcrpkey=PATH',
            '--uname=1.2.3',
            '--stub=STUBPATH',
            '--pcr-private-key=PKEY1',
            '--pcr-public-key=PKEY2',
            '--pcr-banks=SHA1,SHA256',
            '--signing-engine=ENGINE',
            '--signtool=sbsign',
            '--secureboot-private-key=SBKEY',
            '--secureboot-certificate=SBCERT',
            '--sign-kernel',
            '--no-sign-kernel',
            '--tools=TOOLZ///',
            '--output=OUTPUT',
            '--measure',
        ]
    )

    ukify.apply_config(opts, config)
    ukify.finalize_options(opts)

    assert opts.linux == pathlib.Path('/ARG1')
    assert opts.initrd == [
        pathlib.Path('initrd1'),
        pathlib.Path('initrd2'),
        pathlib.Path('initrd3'),
        pathlib.Path('/ARG2'),
        pathlib.Path('/ARG3 WITH SPACE'),
    ]
    assert opts.cmdline == 'a b c'
    assert opts.os_release == 'K1=V1\nK2=V2'
    assert opts.devicetree == pathlib.Path('DDDDTTTT')
    assert opts.splash == pathlib.Path('splash')
    assert opts.pcrpkey == pathlib.Path('PATH')
    assert opts.uname == '1.2.3'
    assert opts.stub == pathlib.Path('STUBPATH')
    assert opts.pcr_groups == [
        ukify.PcrSignatureGroup(private_key='PKEY1', public_key='PKEY2'),
        ukify.PcrSignatureGroup(
            name='NAME',
            private_key='some/path7',
            public_key='some/path8',
            phases=['enter-initrd:leave-initrd:sysinit:ready:shutdown:final'],
        ),
    ]
    assert opts.pcr_banks == ['SHA1', 'SHA256']
    assert opts.signing_engine == 'ENGINE'
    assert opts.signtool == 'sbsign'  # from args
    assert opts.sb_key == 'SBKEY'  # from args
    assert opts.sb_cert == pathlib.Path('SBCERT')  # from args
    assert opts.sb_certdir == 'some/path5'  # from config
    assert opts.sb_cert_name == 'some/name1'  # from config
    assert opts.sign_kernel is False
    assert opts.tools == [pathlib.Path('TOOLZ/')]
    assert opts.output == pathlib.Path('OUTPUT')
    assert opts.measure is True


def test_help(capsys):
    with pytest.raises(SystemExit):
        ukify.parse_args(['--help'])
    out = capsys.readouterr()
    assert '--section' in out.out
    assert not out.err


def test_help_display(capsys):
    with pytest.raises(SystemExit):
        ukify.parse_args(['inspect', '--help'])
    out = capsys.readouterr()
    assert '--section' in out.out
    assert not out.err


def test_help_error_deprecated(capsys):
    with pytest.raises(SystemExit):
        ukify.parse_args(['a', 'b', '--no-such-option'])
    out = capsys.readouterr()
    assert not out.out
    assert '--no-such-option' in out.err
    assert len(out.err.splitlines()) == 1


def test_help_error(capsys):
    with pytest.raises(SystemExit):
        ukify.parse_args(['build', '--no-such-option'])
    out = capsys.readouterr()
    assert not out.out
    assert '--no-such-option' in out.err
    assert len(out.err.splitlines()) == 1


@pytest.fixture(scope='session')
def kernel_initrd():
    items = sorted(glob.glob('/lib/modules/*/vmlinuz'))
    if not items:
        items = sorted(glob.glob('/boot/vmlinuz*'))
    # Drop entries we cannot read (e.g. /boot/vmlinuz.old with mode 0600 on
    # GitHub-hosted runners), the test opens the file later and would fail.
    items = [p for p in items if os.access(p, os.R_OK)]
    if not items:
        return None

    # This doesn't necessarily give us the latest version, since we're just
    # using alphanumeric ordering. But this is fine, a predictable result is
    # enough.
    linux = items[-1]

    # We don't look _into_ the initrd. Any file is OK.
    return ['--linux', linux, '--initrd', ukify.__file__]


def test_check_splash():
    try:
        # pyflakes: noqa
        import PIL  # noqa
    except ImportError:
        pytest.skip('PIL not available')

    with pytest.raises(OSError):
        ukify.check_splash(os.devnull)


def test_basic_operation(kernel_initrd, tmp_path):
    if kernel_initrd is None:
        pytest.skip('linux+initrd not found')

    output = f'{tmp_path}/basic.efi'
    opts = ukify.parse_args(
        [
            'build',
            *kernel_initrd,
            f'--output={output}',
        ]
    )
    try:
        ukify.check_inputs(opts)
    except OSError as e:
        pytest.skip(str(e))

    ukify.make_uki(opts)

    # let's check that objdump likes the resulting file
    subprocess.check_output(['objdump', '-h', output])

    shutil.rmtree(tmp_path)


def test_sections(kernel_initrd, tmp_path):
    if kernel_initrd is None:
        pytest.skip('linux+initrd not found')

    output = f'{tmp_path}/basic.efi'
    opts = ukify.parse_args(
        [
            'build',
            *kernel_initrd,
            f'--output={output}',
            '--uname=1.2.3',
            '--cmdline=ARG1 ARG2 ARG3',
            '--os-release=K1=V1\nK2=V2\n',
            '--section=.test:CONTENTZ',
        ]
    )

    try:
        ukify.check_inputs(opts)
    except OSError as e:
        pytest.skip(str(e))

    ukify.make_uki(opts)

    # let's check that objdump likes the resulting file
    dump = subprocess.check_output(['objdump', '-h', output], text=True)

    for sect in 'text osrel cmdline linux initrd uname test'.split():
        assert re.search(rf'^\s*\d+\s+\.{sect}\s+[0-9a-f]+', dump, re.MULTILINE)

    shutil.rmtree(tmp_path)


def test_addon(tmp_path):
    output = f'{tmp_path}/addon.efi'
    args = [
        'build',
        f'--output={output}',
        '--cmdline=ARG1 ARG2 ARG3',
        '''--sbat=sbat,1,foo
foo,1
bar,2
''',
        '--section=.test:CONTENTZ',
        '''--sbat=sbat,1,foo
baz,3
''',
    ]
    if stub := os.getenv('EFI_ADDON'):
        args += [f'--stub={stub}']
        expected_exceptions = ()
    else:
        expected_exceptions = (FileNotFoundError,)

    opts = ukify.parse_args(args)
    try:
        ukify.check_inputs(opts)
    except expected_exceptions as e:
        pytest.skip(str(e))

    ukify.make_uki(opts)

    # let's check that objdump likes the resulting file
    dump = subprocess.check_output(['objdump', '-h', output], text=True)

    for sect in 'text cmdline test sbat'.split():
        assert re.search(rf'^\s*\d+\s+\.{sect}\s+[0-9a-f]+', dump, re.MULTILINE)

    pe = pefile.PE(output, fast_load=True)
    found = False

    for section in pe.sections:
        if section.Name.rstrip(b'\x00').decode() == '.sbat':
            assert found is False
            split = section.get_data().rstrip(b'\x00').decode().splitlines()
            assert split == [
                'sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md',
                'foo,1',
                'bar,2',
                'baz,3',
            ]
            found = True

    assert found is True


def test_db_addon(tmp_path):
    output = f'{tmp_path}/db.addon.efi'

    # A minimal, syntactically-valid EFI_SIGNATURE_LIST would require a GUID header etc.; the
    # section is copied verbatim, so for the purposes of this test any non-empty payload is fine.
    db = tmp_path / 'vendor.esl'
    db_contents = bytes(range(256))
    db.write_bytes(db_contents)

    args = [
        'build',
        f'--output={output}',
        f'--db={db}',
    ]
    if stub := os.getenv('EFI_ADDON'):
        args += [f'--stub={stub}']
        expected_exceptions = ()
    else:
        expected_exceptions = (FileNotFoundError,)

    opts = ukify.parse_args(args)
    try:
        ukify.check_inputs(opts)
    except expected_exceptions as e:
        pytest.skip(str(e))

    ukify.make_uki(opts)

    # let's check that objdump likes the resulting file
    dump = subprocess.check_output(['objdump', '-h', output], text=True)
    assert re.search(r'^\s*\d+\s+\.db\s+[0-9a-f]+', dump, re.MULTILINE)

    pe = pefile.PE(output, fast_load=True)
    found = False
    for section in pe.sections:
        if section.Name.rstrip(b'\x00').decode() == '.db':
            assert found is False
            size = min(section.Misc_VirtualSize, section.SizeOfRawData)
            assert section.get_data(length=size) == db_contents
            found = True

    assert found is True


@pytest.mark.parametrize(
    'extra',
    [
        ['--cmdline=foo'],
        ['--linux=/dev/null'],
        ['--initrd=/dev/null'],
        ['--section=.foo:bar'],
        ['--splash=/dev/null'],
        ['--uname=1.2.3'],
        ['--pcrsig=/dev/null', '--join-pcrsig=/dev/null'],
    ],
)
@pytest.mark.parametrize('db_option', ['--db', '--db-certificate'])
def test_db_addon_mutually_exclusive(tmp_path, db_option, extra):
    db = tmp_path / 'vendor.esl'
    db.write_bytes(b'\0' * 32)

    args = [
        'build',
        f'--output={tmp_path}/db.addon.efi',
        f'{db_option}={db}',
        '--stub=/dev/null',
        *extra,
    ]
    # Both the generic section-options check and the --pcrsig/--join-pcrsig check reject combining a
    # certificate-carrying addon with other sections; match the common part of their messages.
    with pytest.raises(ValueError, match='cannot be'):
        ukify.parse_args(args)


def test_db_addon_mutually_exclusive_config_pcr_group(tmp_path):
    # PCR signing keys from a config-file [PCRSignature:NAME] section only land in opts.pcr_groups, not in
    # opts.pcr_private_keys etc., so the exclusion check must inspect the groups too.
    db = tmp_path / 'vendor.esl'
    db.write_bytes(b'\0' * 32)

    config = tmp_path / 'config.conf'
    config.write_text(
        textwrap.dedent(
            '''\
            [PCRSignature:NAME]
            PCRPrivateKey = some/path
            '''
        )
    )

    args = [
        'build',
        f'--output={tmp_path}/db.addon.efi',
        f'--db={db}',
        '--stub=/dev/null',
        f'--config={config}',
    ]
    with pytest.raises(ValueError, match='cannot be combined with other section options'):
        ukify.parse_args(args)


def parse_signature_database(blob):
    # Walk a serialized EFI signature database and yield (SignatureType, SignatureOwner, SignatureData)
    # for every entry, validating the EFI_SIGNATURE_LIST framing along the way.
    off = 0
    while off < len(blob):
        sigtype = uuid.UUID(bytes_le=blob[off : off + 16])
        list_size, header_size, sig_size = struct.unpack('<III', blob[off + 16 : off + 28])
        assert header_size == 0
        assert list_size <= len(blob) - off
        assert sig_size == list_size - 28
        owner = uuid.UUID(bytes_le=blob[off + 28 : off + 44])
        yield sigtype, owner, blob[off + 44 : off + list_size]
        off += list_size
    assert off == len(blob)


def test_pack_signature_database(tmp_path):
    # DER input is copied verbatim, so any payload that looks like a DER SEQUENCE (leading 0x30 tag byte)
    # is enough to exercise the EFI_SIGNATURE_LIST framing without building a real certificate.
    certs = []
    for i, contents in enumerate((b'\x30\x01\x02\x03', b'\x30' + bytes(range(256)))):
        cert = tmp_path / f'cert{i}.der'
        cert.write_bytes(contents)
        certs.append((cert, contents))

    owner = uuid.UUID('11111111-2222-3333-4444-555555555555')
    blob = ukify.pack_signature_database([c for c, _ in certs], owner)

    entries = list(parse_signature_database(blob))
    assert len(entries) == len(certs)
    for (sigtype, sig_owner, data), (_, contents) in zip(entries, certs):
        assert sigtype == ukify.EFI_CERT_X509_GUID
        assert sig_owner == owner
        assert data == contents


def test_pack_signature_database_empty_cert(tmp_path):
    cert = tmp_path / 'empty.der'
    cert.write_bytes(b'')
    with pytest.raises(ValueError, match='zero byte'):
        ukify.pack_signature_database([cert], uuid.uuid4())


def test_pack_signature_database_pem_cert(tmp_path):
    # shim wants DER inside the EFI_SIGNATURE_LIST, but 'ukify genkey' emits PEM, so a PEM certificate must
    # be converted to DER transparently. The conversion relies on the optional cryptography module.
    pytest.importorskip('cryptography')

    pem = unbase64(pathlib.Path(__file__).parent / 'example.signing.crt.base64')
    pem_path = pathlib.Path(pem.name)
    assert pem_path.read_bytes().startswith(b'-----BEGIN CERTIFICATE-----')

    owner = uuid.UUID('11111111-2222-3333-4444-555555555555')
    blob = ukify.pack_signature_database([pem_path], owner)

    ((sigtype, sig_owner, data),) = parse_signature_database(blob)
    assert sigtype == ukify.EFI_CERT_X509_GUID
    assert sig_owner == owner
    # The embedded certificate is now DER, i.e. an ASN.1 SEQUENCE (leading 0x30 tag byte).
    assert data[0] == 0x30


def test_pack_signature_database_invalid_cert(tmp_path):
    # Non-DER input is routed through the optional cryptography module to try a PEM parse.
    pytest.importorskip('cryptography')

    cert = tmp_path / 'garbage.pem'
    cert.write_bytes(b'this is neither DER nor PEM\n')
    with pytest.raises(ValueError, match='neither a DER- nor a PEM-encoded'):
        ukify.pack_signature_database([cert], uuid.uuid4())


@pytest.mark.parametrize(
    ('args', 'match'),
    [
        (['--db=/dev/null', '--db-certificate=/dev/null'], 'at the same time'),
        (['--db-guid=11111111-2222-3333-4444-555555555555'], '--db-guid= requires'),
        (['--db-certificate=/dev/null', '--db-guid=not-a-guid'], 'Invalid --db-guid='),
    ],
)
def test_db_certificate_invalid(tmp_path, args, match):
    full = ['build', f'--output={tmp_path}/db.addon.efi', '--stub=/dev/null', *args]
    with pytest.raises(ValueError, match=match):
        ukify.parse_args(full)


def test_db_certificate_addon(tmp_path):
    output = f'{tmp_path}/db.addon.efi'

    certs = []
    for i, contents in enumerate((b'\x30certificate-one', b'\x30' + bytes(range(256)))):
        cert = tmp_path / f'cert{i}.der'
        cert.write_bytes(contents)
        certs.append(contents)

    owner = uuid.UUID('11111111-2222-3333-4444-555555555555')
    args = [
        'build',
        f'--output={output}',
        f'--db-certificate={tmp_path}/cert0.der',
        f'--db-certificate={tmp_path}/cert1.der',
        f'--db-guid={owner}',
    ]
    if stub := os.getenv('EFI_ADDON'):
        args += [f'--stub={stub}']
        expected_exceptions = ()
    else:
        expected_exceptions = (FileNotFoundError,)

    opts = ukify.parse_args(args)
    try:
        ukify.check_inputs(opts)
    except expected_exceptions as e:
        pytest.skip(str(e))

    ukify.make_uki(opts)

    pe = pefile.PE(output, fast_load=True)
    found = False
    for section in pe.sections:
        if section.Name.rstrip(b'\x00').decode() == '.db':
            assert found is False
            size = min(section.Misc_VirtualSize, section.SizeOfRawData)
            entries = list(parse_signature_database(section.get_data(length=size)))
            assert [data for _, _, data in entries] == certs
            assert all(o == owner for _, o, _ in entries)
            found = True

    assert found is True


def test_db_certificate_default_guid(tmp_path):
    cert = tmp_path / 'cert.der'
    cert.write_bytes(b'certificate')

    guids = set()
    for _ in range(2):
        opts = ukify.parse_args(
            ['build', f'--output={tmp_path}/db.addon.efi', '--stub=/dev/null', f'--db-certificate={cert}']
        )
        guids.add(opts.db_guid)

    # No explicit --db-guid= was given, so the all-zero owner GUID is used. It must be stable across builds
    # so that identical certificates produce identical .db contents (reproducible builds).
    assert guids == {str(uuid.UUID(int=0))}


def unbase64(filename):
    tmp = tempfile.NamedTemporaryFile()
    base64.decode(filename.open('rb'), tmp)
    tmp.flush()
    return tmp


def test_uname_scraping(kernel_initrd):
    if kernel_initrd is None:
        pytest.skip('linux+initrd not found')

    assert kernel_initrd[0] == '--linux'
    uname = ukify.Uname.scrape(kernel_initrd[1])
    assert re.match(r'\d+\.\d+\.\d+', uname)


@pytest.mark.skipif(not slow_tests, reason='slow')
@pytest.mark.parametrize('days', [365 * 10, None])
def test_efi_signing_sbsign(days, kernel_initrd, tmp_path):
    if kernel_initrd is None:
        pytest.skip('linux+initrd not found')
    if not shutil.which('sbsign'):
        pytest.skip('sbsign not found')

    ourdir = pathlib.Path(__file__).parent
    cert = unbase64(ourdir / 'example.signing.crt.base64')
    key = unbase64(ourdir / 'example.signing.key.base64')

    output = f'{tmp_path}/signed.efi'
    args = [
        'build',
        *kernel_initrd,
        f'--output={output}',
        '--uname=1.2.3',
        '--cmdline=ARG1 ARG2 ARG3',
        f'--secureboot-certificate={cert.name}',
        f'--secureboot-private-key={key.name}',
    ]
    if days is not None:
        args += [f'--secureboot-certificate-validity={days}']

    opts = ukify.parse_args(args)

    try:
        ukify.check_inputs(opts)
    except OSError as e:
        pytest.skip(str(e))

    ukify.make_uki(opts)

    if shutil.which('sbverify'):
        # let's check that sbverify likes the resulting file
        dump = subprocess.check_output(
            [
                'sbverify',
                '--cert', cert.name,
                output,
            ],
            text=True,
        )  # fmt: skip

        assert 'Signature verification OK' in dump

    shutil.rmtree(tmp_path)


@pytest.mark.skipif(not slow_tests, reason='slow')
def test_efi_signing_pesign(kernel_initrd, tmp_path):
    if kernel_initrd is None:
        pytest.skip('linux+initrd not found')
    if not shutil.which('pesign'):
        pytest.skip('pesign not found')

    nss_db = f'{tmp_path}/nss_db'
    name = 'Test_Secureboot'
    author = 'systemd'

    subprocess.check_call(['mkdir', '-p', nss_db])
    cmd = f'certutil -N --empty-password -d {nss_db}'.split(' ')
    subprocess.check_call(cmd)
    cmd = f'efikeygen -d {nss_db} -S -k -c CN={author} -n {name}'.split(' ')
    subprocess.check_call(cmd)

    output = f'{tmp_path}/signed.efi'
    opts = ukify.parse_args(
        [
            'build',
            *kernel_initrd,
            f'--output={output}',
            '--uname=1.2.3',
            '--signtool=pesign',
            '--cmdline=ARG1 ARG2 ARG3',
            f'--secureboot-certificate-name={name}',
            f'--secureboot-certificate-dir={nss_db}',
        ]
    )

    try:
        ukify.check_inputs(opts)
    except OSError as e:
        pytest.skip(str(e))

    ukify.make_uki(opts)

    # let's check that pesign likes the resulting file
    dump = subprocess.check_output(
        [
            'pesign',
            '-S',
            '-i', output,
        ],
        text=True,
    )  # fmt: skip

    assert f"The signer's common name is {author}" in dump

    shutil.rmtree(tmp_path)


def test_inspect(kernel_initrd, tmp_path, capsys, osrel=True):
    if kernel_initrd is None:
        pytest.skip('linux+initrd not found')
    if not shutil.which('sbsign'):
        pytest.skip('sbsign not found')

    ourdir = pathlib.Path(__file__).parent
    cert = unbase64(ourdir / 'example.signing.crt.base64')
    key = unbase64(ourdir / 'example.signing.key.base64')

    output = f'{tmp_path}/signed2.efi'
    uname_arg = '1.2.3'
    osrel_arg = 'Linux' if osrel else ''
    cmdline_arg = 'ARG1 ARG2 ARG3'

    args = [
        'build',
        *kernel_initrd,
        f'--cmdline={cmdline_arg}',
        f'--os-release={osrel_arg}',
        f'--uname={uname_arg}',
        f'--output={output}',
    ] + arg_tools
    if slow_tests:
        args += [
            f'--secureboot-certificate={cert.name}',
            f'--secureboot-private-key={key.name}',
        ]

    opts = ukify.parse_args(args)

    ukify.check_inputs(opts)
    ukify.make_uki(opts)

    opts = ukify.parse_args(['inspect', output])
    ukify.inspect_sections(opts)

    text = capsys.readouterr().out

    if osrel:
        expected_osrel = f'.osrel:\n  size: {len(osrel_arg)}'
        assert expected_osrel in text
    else:
        assert '.osrel:' not in text

    expected_cmdline = f'.cmdline:\n  size: {len(cmdline_arg)}'
    assert expected_cmdline in text
    expected_uname = f'.uname:\n  size: {len(uname_arg)}'
    assert expected_uname in text

    expected_initrd = '.initrd:\n  size:'
    assert expected_initrd in text
    expected_linux = '.linux:\n  size:'
    assert expected_linux in text

    shutil.rmtree(tmp_path)


def test_inspect_no_osrel(kernel_initrd, tmp_path, capsys):
    test_inspect(kernel_initrd, tmp_path, capsys, osrel=False)


def build_inspect_uki(*args):
    # Build a UKI for the inspect-JSON tests. Building needs a stub; CI provides the addon stub via
    # $EFI_ADDON (see test_addon), so build addon-style (no --linux) to need only that one. Skip if
    # the stub is unavailable.
    stub = os.getenv('EFI_ADDON')
    if not stub:
        pytest.skip('EFI_ADDON not set')
    opts = ukify.parse_args(['build', f'--stub={stub}', *args, *arg_tools])
    try:
        ukify.check_inputs(opts)
    except FileNotFoundError as e:
        pytest.skip(str(e))
    ukify.make_uki(opts)


def test_inspect_json_profiles(tmp_path, capsys):
    # Build two standalone profile PE binaries, each carrying its own '.cmdline'.
    profiles = []
    for i in range(2):
        profile = f'{tmp_path}/profile{i}.efi'
        build_inspect_uki(f'--profile=ID=profile{i}', f'--cmdline=PROFILE{i}ARG', f'--output={profile}')
        profiles.append(profile)

    # Build the base UKI joining both profiles. The result has a shared base '.cmdline' plus one
    # '.cmdline' (and one '.profile') per profile, including the implicit base profile.
    output = f'{tmp_path}/base.efi'
    build_inspect_uki(
        '--cmdline=BASEARG',
        '--uname=1.2.3',
        *(f'--join-profile={p}' for p in profiles),
        f'--output={output}',
    )

    opts = ukify.parse_args(['inspect', output, '--json=short'])
    ukify.inspect_sections(opts)
    result = json.loads(capsys.readouterr().out)

    # Shared base sections stay keyed by name at the top level, just as for a profile-less UKI, so
    # the base '.cmdline' is not overwritten by the profile-specific ones.
    assert result['.cmdline']['text'] == 'BASEARG'
    assert result['.uname']['text'] == '1.2.3'

    # Implicit base profile (ID=main) plus the two joined profiles, each keyed by section name and
    # starting with its '.profile' section.
    assert len(result['_profiles']) == 3
    assert [p['.profile']['text'] for p in result['_profiles']] == ['ID=main', 'ID=profile0', 'ID=profile1']

    # Each joined profile's distinct '.cmdline' survives instead of being overwritten.
    profile_cmdlines = [p['.cmdline']['text'] for p in result['_profiles'] if '.cmdline' in p]
    assert profile_cmdlines == ['PROFILE0ARG', 'PROFILE1ARG']

    shutil.rmtree(tmp_path)


def test_parse_efifw_dir(tmp_path):
    fwdir = tmp_path / 'fw0'
    fwdir.mkdir()
    payload = b'EFIFW0'
    (fwdir / 'firmware.bin').write_bytes(payload)

    fwname = fwdir.name.encode() + b'\0'

    comp = (ukify.FWHEADERMAGIC, ukify.EFIFW_HEADER_SIZE, len(fwname), len(payload))
    blob = ukify.parse_efifw_dir(fwdir)
    assert comp == struct.unpack_from('<IIII', blob[: ukify.EFIFW_HEADER_SIZE])
    assert (fwname + payload) == blob[ukify.EFIFW_HEADER_SIZE :]


# The aa64 directory contains several files for one device and strings that several devices share.
@pytest.mark.parametrize('subdir', ['test', 'aa64'])
def test_parse_hwid_dir(subdir):
    # test-chid-match only checks the .hwids data that generate-hwids-section.py generates. If ukify
    # generates different data, systemd-stub can fail to find the device in the .hwids section of a UKI.
    bootdir = pathlib.Path(__file__).parent / '../../boot'
    hwiddir = bootdir / 'hwids' / subdir
    out = subprocess.check_output(
        [sys.executable, bootdir / 'generate-hwids-section.py', hwiddir], text=True
    )
    expected = bytes(int(b, 16) for b in re.findall(r'0x([0-9A-F]{2}),', out))
    assert ukify.parse_hwid_dir(hwiddir) == expected


def test_inspect_json_alternative_set_sections(tmp_path, capsys):
    # '.dtbauto' and '.efifw' are alternative-sets (one entry per hardware variant): every occurrence
    # must be preserved, and they are always reported as a list, even for a single entry. The two are
    # built differently ('.efifw' via --efifw on a directory, measure=False) but flow through the same
    # list path, so both are exercised.
    def inspect(output):
        opts = ukify.parse_args(['inspect', str(output), '--json=short'])
        ukify.inspect_sections(opts)
        return json.loads(capsys.readouterr().out)

    dtbs = []
    for i in range(2):
        dtb = tmp_path / f'dtb{i}'
        dtb.write_bytes(f'DTB{i}'.encode())
        dtbs.append(dtb)

    # --efifw takes a directory containing exactly one firmware file; the fwid is the directory name.
    efifws = []
    for i in range(2):
        fwdir = tmp_path / f'fw{i}'
        fwdir.mkdir()
        (fwdir / 'firmware.bin').write_bytes(f'EFIFW{i}'.encode())
        efifws.append(fwdir)

    output = f'{tmp_path}/alt.efi'
    build_inspect_uki(
        '--cmdline=ARG',
        *(f'--devicetree-auto={d}' for d in dtbs),
        *(f'--efifw={d}' for d in efifws),
        f'--output={output}',
    )
    result = inspect(output)

    # No profiles, so no '_profiles' key and single sections stay plain objects (backwards compatible).
    assert '_profiles' not in result
    assert result['.cmdline']['text'] == 'ARG'

    # Both occurrences of each alternative-set section are preserved as a list, none dropped.
    for name in ('.dtbauto', '.efifw'):
        assert isinstance(result[name], list), name
        assert len(result[name]) == 2, name
        assert all('sha256' in d for d in result[name]), name
        assert result[name][0]['sha256'] != result[name][1]['sha256'], name

    # A single entry is still reported as a (one-element) list, not a bare object.
    single = f'{tmp_path}/single.efi'
    build_inspect_uki(f'--devicetree-auto={dtbs[0]}', f'--efifw={efifws[0]}', f'--output={single}')
    result = inspect(single)
    assert isinstance(result['.dtbauto'], list) and len(result['.dtbauto']) == 1
    assert isinstance(result['.efifw'], list) and len(result['.efifw']) == 1

    shutil.rmtree(tmp_path)


@pytest.mark.skipif(not slow_tests, reason='slow')
def test_pcr_signing(kernel_initrd, tmp_path):
    if kernel_initrd is None:
        pytest.skip('linux+initrd not found')
    try:
        systemd_measure()
    except ValueError:
        pytest.skip('systemd-measure not found')

    ourdir = pathlib.Path(__file__).parent
    pub = unbase64(ourdir / 'example.tpm2-pcr-public.pem.base64')
    priv = unbase64(ourdir / 'example.tpm2-pcr-private.pem.base64')

    output = f'{tmp_path}/signed.efi'
    args = [
        'build',
        *kernel_initrd,
        f'--output={output}',
        '--uname=1.2.3',
        '--cmdline=ARG1 ARG2 ARG3',
        '--os-release=ID=foobar\n',
        '--pcr-banks=sha384',  # sha1 might not be allowed, use something else
        f'--pcr-private-key={priv.name}',
    ] + arg_tools

    # If the public key is not explicitly specified, it is derived
    # automatically. Let's make sure everything works as expected both when the
    # public keys is specified explicitly and when it is derived from the
    # private key.
    for extra in ([f'--pcrpkey={pub.name}', f'--pcr-public-key={pub.name}'], []):
        opts = ukify.parse_args(args + extra)
        try:
            ukify.check_inputs(opts)
        except OSError as e:
            pytest.skip(str(e))

        ukify.make_uki(opts)

        # let's check that objdump likes the resulting file
        dump = subprocess.check_output(['objdump', '-h', output], text=True)

        for sect in 'text osrel cmdline linux initrd uname pcrsig'.split():
            assert re.search(rf'^\s*\d+\s+\.{sect}\s+[0-9a-f]+', dump, re.MULTILINE)

        # objcopy fails when called without an output argument (EPERM).
        # It also fails when called with /dev/null (file truncated).
        # It also fails when called with /dev/zero (because it reads the
        # output file, infinitely in this case.)
        # So let's just call it with a dummy output argument.
        subprocess.check_call(
            [
                'objcopy',
                *(
                    f'--dump-section=.{n}={tmp_path}/out.{n}'
                    for n in ('pcrpkey', 'pcrsig', 'osrel', 'uname', 'cmdline')
                ),
                output,
                tmp_path / 'dummy',
            ],
            text=True,
        )

        assert open(tmp_path / 'out.pcrpkey').read() == open(pub.name).read()
        assert open(tmp_path / 'out.osrel').read() == 'ID=foobar\n'
        assert open(tmp_path / 'out.uname').read() == '1.2.3'
        assert open(tmp_path / 'out.cmdline').read() == 'ARG1 ARG2 ARG3'
        sig = open(tmp_path / 'out.pcrsig').read()
        sig = json.loads(sig)
        assert list(sig.keys()) == ['sha384']
        assert len(sig['sha384']) == 4  # four items for four phases

    shutil.rmtree(tmp_path)


@pytest.mark.skipif(not slow_tests, reason='slow')
def test_pcr_signing2(kernel_initrd, tmp_path):
    if kernel_initrd is None:
        pytest.skip('linux+initrd not found')
    try:
        systemd_measure()
    except ValueError:
        pytest.skip('systemd-measure not found')

    ourdir = pathlib.Path(__file__).parent
    pub = unbase64(ourdir / 'example.tpm2-pcr-public.pem.base64')
    priv = unbase64(ourdir / 'example.tpm2-pcr-private.pem.base64')
    pub2 = unbase64(ourdir / 'example.tpm2-pcr-public2.pem.base64')
    priv2 = unbase64(ourdir / 'example.tpm2-pcr-private2.pem.base64')

    # simulate a microcode file
    with open(f'{tmp_path}/microcode', 'wb') as microcode:
        microcode.write(b'1234567890')

    output = f'{tmp_path}/signed.efi'
    assert kernel_initrd[0] == '--linux'
    opts = ukify.parse_args(
        [
            'build',
            *kernel_initrd[:2],
            f'--initrd={microcode.name}',
            *kernel_initrd[2:],
            f'--output={output}',
            '--uname=1.2.3',
            '--cmdline=ARG1 ARG2 ARG3',
            '--os-release=ID=foobar\n',
            '--pcr-banks=sha384',
            f'--pcrpkey={pub2.name}',
            f'--pcr-public-key={pub.name}',
            f'--pcr-private-key={priv.name}',
            '--phases=enter-initrd enter-initrd:leave-initrd',
            f'--pcr-public-key={pub2.name}',
            f'--pcr-private-key={priv2.name}',
            '--phases=sysinit ready shutdown final',  # yes, those phase paths are not reachable
        ]
        + arg_tools
    )

    try:
        ukify.check_inputs(opts)
    except OSError as e:
        pytest.skip(str(e))

    ukify.make_uki(opts)

    # let's check that objdump likes the resulting file
    dump = subprocess.check_output(['objdump', '-h', output], text=True)

    for sect in 'text osrel cmdline linux initrd uname pcrsig'.split():
        assert re.search(rf'^\s*\d+\s+\.{sect}\s+[0-9a-f]+', dump, re.MULTILINE)

    subprocess.check_call(
        [
            'objcopy',
            *(
                f'--dump-section=.{n}={tmp_path}/out.{n}'
                for n in ('pcrpkey', 'pcrsig', 'osrel', 'uname', 'cmdline', 'initrd')
            ),
            output,
            tmp_path / 'dummy',
        ],
        text=True,
    )

    assert open(tmp_path / 'out.pcrpkey').read() == open(pub2.name).read()
    assert open(tmp_path / 'out.osrel').read() == 'ID=foobar\n'
    assert open(tmp_path / 'out.uname').read() == '1.2.3'
    assert open(tmp_path / 'out.cmdline').read() == 'ARG1 ARG2 ARG3'
    assert open(tmp_path / 'out.initrd', 'rb').read(10) == b'1234567890'

    sig = open(tmp_path / 'out.pcrsig').read()
    sig = json.loads(sig)
    assert list(sig.keys()) == ['sha384']
    assert len(sig['sha384']) == 6  # six items for six phases paths

    shutil.rmtree(tmp_path)


@pytest.mark.skipif(not slow_tests, reason='slow')
def test_pcr_signing3(kernel_initrd, tmp_path):
    if kernel_initrd is None:
        pytest.skip('linux+initrd not found')
    try:
        systemd_measure()
    except ValueError:
        pytest.skip('systemd-measure not found')

    ourdir = pathlib.Path(__file__).parent
    pub = unbase64(ourdir / 'example.tpm2-pcr-public.pem.base64')
    priv = unbase64(ourdir / 'example.tpm2-pcr-private.pem.base64')

    # simulate a microcode file
    with open(f'{tmp_path}/microcode', 'wb') as microcode:
        microcode.write(b'1234567890')

    output = f'{tmp_path}/signed.efi'
    assert kernel_initrd[0] == '--linux'
    opts = ukify.parse_args(
        [
            'build',
            *kernel_initrd[:2],
            f'--initrd={microcode.name}',
            *kernel_initrd[2:],
            f'--output={output}',
            '--uname=1.2.3',
            '--cmdline=ARG1 ARG2 ARG3',
            '--os-release=ID=foobar\n',
            '--pcr-banks=sha384',
            f'--pcrpkey={pub.name}',
            f'--pcr-private-key={priv.name}',
            '--phases=enter-initrd enter-initrd:leave-initrd enter-initrd:leave-initrd:sysinit enter-initrd:leave-initrd:sysinit:ready',
            '--policyref=',
            f'--pcr-private-key={priv.name}',
            '--phases=enter-initrd',
            '--policyref=initrd',
        ]
        + arg_tools
    )

    try:
        ukify.check_inputs(opts)
    except OSError as e:
        pytest.skip(str(e))

    ukify.make_uki(opts)

    # let's check that objdump likes the resulting file
    dump = subprocess.check_output(['objdump', '-h', output], text=True)

    for sect in 'text osrel cmdline linux initrd uname pcrsig'.split():
        assert re.search(rf'^\s*\d+\s+\.{sect}\s+[0-9a-f]+', dump, re.MULTILINE)

    subprocess.check_call(
        [
            'objcopy',
            *(
                f'--dump-section=.{n}={tmp_path}/out.{n}'
                for n in ('pcrpkey', 'pcrsig', 'osrel', 'uname', 'cmdline', 'initrd')
            ),
            output,
            tmp_path / 'dummy',
        ],
        text=True,
    )

    assert open(tmp_path / 'out.pcrpkey').read() == open(pub.name).read()
    assert open(tmp_path / 'out.osrel').read() == 'ID=foobar\n'
    assert open(tmp_path / 'out.uname').read() == '1.2.3'
    assert open(tmp_path / 'out.cmdline').read() == 'ARG1 ARG2 ARG3'
    assert open(tmp_path / 'out.initrd', 'rb').read(10) == b'1234567890'

    sig = open(tmp_path / 'out.pcrsig').read()
    sig = json.loads(sig)
    assert list(sig.keys()) == ['sha384']
    assert len(sig['sha384']) == 5  # five items for five phases paths
    assert 'ref' not in sig['sha384'][0]
    assert 'ref' not in sig['sha384'][1]
    assert 'ref' not in sig['sha384'][2]
    assert 'ref' not in sig['sha384'][3]
    assert 'ref' in sig['sha384'][4]
    assert sig['sha384'][4]['ref'] == 'initrd'

    shutil.rmtree(tmp_path)


@pytest.mark.skipif(not slow_tests, reason='slow')
@pytest.mark.parametrize('policy_digest', (False, True), ids=('sign', 'policy-digest'))
def test_pcr_signing_initrd_pcrs(kernel_initrd, tmp_path, policy_digest):
    if kernel_initrd is None:
        pytest.skip('linux+initrd not found')
    try:
        systemd_measure()
    except ValueError:
        pytest.skip('systemd-measure not found')

    ourdir = pathlib.Path(__file__).parent
    pub = unbase64(ourdir / 'example.tpm2-pcr-public.pem.base64')
    priv = unbase64(ourdir / 'example.tpm2-pcr-private.pem.base64')

    output = f'{tmp_path}/signed.efi'
    args = [
        'build',
        *kernel_initrd,
        f'--output={output}',
        '--uname=1.2.3',
        '--cmdline=ARG1 ARG2 ARG3',
        '--os-release=ID=foobar\n',
        '--pcr-banks=sha384',  # sha1 might not be allowed, use something else
        *(['--policy-digest'] if policy_digest else [f'--pcr-private-key={priv.name}']),
        f'--pcr-public-key={pub.name}',
        '--sign-initrd-pcrs',
    ] + arg_tools

    opts = ukify.parse_args(args)
    try:
        ukify.check_inputs(opts)
    except OSError as e:
        pytest.skip(str(e))

    ukify.make_uki(opts)

    subprocess.check_call(
        ['objcopy', f'--dump-section=.pcrsig={tmp_path}/out.pcrsig', output, tmp_path / 'dummy'],
        text=True,
    )

    sig = json.loads(open(tmp_path / 'out.pcrsig').read())
    assert list(sig.keys()) == ['sha384']
    policies = sig['sha384']
    assert len(policies) == 5  # five items for five phase paths
    assert policies[0]['pol'] == policies[4]['pol']
    assert all('ref' not in policy for policy in policies[:4])
    assert policies[4]['ref'] == 'initrd'
    if policy_digest:
        assert all('pkfp' in policy and 'sig' not in policy for policy in policies)
    else:
        assert all('sig' in policy for policy in policies)

    shutil.rmtree(tmp_path)


@pytest.mark.skipif(not slow_tests, reason='slow')
def test_policy_digest_phases_policyref(kernel_initrd, tmp_path):
    if kernel_initrd is None:
        pytest.skip('linux+initrd not found')
    try:
        systemd_measure()
    except ValueError:
        pytest.skip('systemd-measure not found')

    ourdir = pathlib.Path(__file__).parent
    pub = unbase64(ourdir / 'example.tpm2-pcr-public.pem.base64')

    def build(name, extra):
        output = f'{tmp_path}/{name}.efi'
        args = [
            'build',
            *kernel_initrd,
            f'--output={output}',
            '--uname=1.2.3',
            '--cmdline=ARG1 ARG2 ARG3',
            '--os-release=ID=foobar\n',
            '--pcr-banks=sha384',
            '--policy-digest',
            f'--pcr-public-key={pub.name}',
            *extra,
        ] + arg_tools
        opts = ukify.parse_args(args)
        try:
            ukify.check_inputs(opts)
        except OSError as e:
            pytest.skip(str(e))
        ukify.make_uki(opts)
        subprocess.check_call(
            ['objcopy', f'--dump-section=.pcrsig={tmp_path}/{name}.pcrsig', output, tmp_path / 'dummy'],
            text=True,
        )
        return json.loads(open(tmp_path / f'{name}.pcrsig').read())['sha384']

    # A single phase path, without policy reference: a single policy, the data to sign is the digest
    initrd = build('phases', ['--phases=enter-initrd'])
    assert len(initrd) == 1
    assert 'ref' not in initrd[0]
    assert initrd[0]['tbs'] == initrd[0]['pol']

    # A config file section with Phases= makes the policy, and the group that only provides the command line
    # public key does not make a policy of its own, e.g. one for the default phases
    conf = tmp_path / 'uki.conf'
    conf.write_text('[PCRSignature:foo]\nPhases = enter-initrd\n')
    section = build('section', [f'--config={conf}'])
    assert section == initrd

    # TPM2_PolicyAuthorize signs the policy digest followed by the policy reference (its SHA256)
    with_ref = build('policyref', ['--phases=enter-initrd', '--policyref=initrd'])
    assert len(with_ref) == 1
    assert with_ref[0]['ref'] == 'initrd'
    assert with_ref[0]['pol'] == initrd[0]['pol']
    assert with_ref[0]['tbs'] == initrd[0]['pol'] + hashlib.sha256(b'initrd').hexdigest()

    # One policy for each pair of --phases= and --policyref=
    pairs = build(
        'pairs',
        [
            '--phases=enter-initrd',
            '--policyref=initrd',
            '--phases=enter-initrd:leave-initrd',
            '--policyref=host',
        ],
    )
    assert len(pairs) == 2
    by_ref = {policy['ref']: policy for policy in pairs}
    assert by_ref['initrd'] == with_ref[0]
    assert by_ref['host']['pol'] != initrd[0]['pol']
    assert by_ref['host']['tbs'] == by_ref['host']['pol'] + hashlib.sha256(b'host').hexdigest()

    shutil.rmtree(tmp_path)


@pytest.mark.parametrize(
    'options',
    [
        ['--pcr-private-key=shared', '--pcr-public-key=shared'],
        ['--pcr-private-key=shared', '--pcr-public-key=sub/../shared'],
        ['--secureboot-private-key=shared', '--secureboot-certificate=shared'],
        [
            '--pcr-private-key=shared',
            '--pcr-private-key=shared',
            '--pcr-public-key=first',
            '--pcr-public-key=second',
        ],
        [
            '--pcr-private-key=first',
            '--pcr-private-key=second',
            '--pcr-public-key=shared',
            '--pcr-public-key=shared',
        ],
        [
            '--pcr-private-key=first',
            '--pcr-private-key=shared',
            '--pcr-public-key=shared',
            '--pcr-public-key=second',
        ],
        [
            '--secureboot-private-key=shared',
            '--secureboot-certificate=cert',
            '--pcr-private-key=shared',
            '--pcr-public-key=public',
        ],
        [
            '--secureboot-private-key=private',
            '--secureboot-certificate=shared',
            '--pcr-private-key=pcr',
            '--pcr-public-key=shared',
        ],
        [
            '--secureboot-private-key=private',
            '--secureboot-certificate=public',
            '--pcr-private-key=private',
            '--pcr-public-key=public',
        ],
    ],
)
def test_genkey_conflicting_outputs(tmp_path, monkeypatch, options):
    (tmp_path / 'sub').mkdir()
    args = ['ukify', 'genkey', '--config=/dev/null']
    for option in options:
        key, path = option.split('=')
        args.append(f'{key}={tmp_path / path}')

    monkeypatch.setattr(sys, 'argv', args)
    with pytest.raises(ValueError, match='Conflicting key output path'):
        ukify.main()
    assert list(tmp_path.rglob('*')) == [tmp_path / 'sub']


@pytest.mark.parametrize('alias', ['', 'sub/..'])
def test_genkey_repeated_pair(tmp_path, monkeypatch, alias):
    serialization = pytest.importorskip('cryptography.hazmat.primitives.serialization')
    (tmp_path / 'sub').mkdir()
    private, public = tmp_path / 'private.pem', tmp_path / 'public.pem'
    opts = ukify.parse_args(
        [
            'genkey',
            '--config=/dev/null',
            f'--pcr-private-key={private}',
            f'--pcr-public-key={public}',
            f'--pcr-private-key={tmp_path / alias / "private.pem"}',
            f'--pcr-public-key={tmp_path / alias / "public.pem"}',
            '--sign-initrd-pcrs',
        ]
    )
    ukify.check_cert_and_keys_nonexistent(opts)

    generate = ukify.generate_priv_pub_key_pair
    calls = []

    def generate_once():
        calls.append(True)
        return generate()

    monkeypatch.setattr(ukify, 'generate_priv_pub_key_pair', generate_once)
    ukify.generate_keys(opts)

    assert len(calls) == 1
    priv = serialization.load_pem_private_key(private.read_bytes(), password=None)
    pub = serialization.load_pem_public_key(public.read_bytes())
    assert priv.public_key().public_numbers() == pub.public_numbers()


def test_key_cert_generation(tmp_path):
    opts = ukify.parse_args(
        [
            'genkey',
            f'--pcr-public-key={tmp_path / "pcr1.pub.pem"}',
            f'--pcr-private-key={tmp_path / "pcr1.priv.pem"}',
            '--phases=enter-initrd enter-initrd:leave-initrd',
            f'--pcr-public-key={tmp_path / "pcr2.pub.pem"}',
            f'--pcr-private-key={tmp_path / "pcr2.priv.pem"}',
            '--phases=sysinit ready',
            f'--secureboot-private-key={tmp_path / "sb.priv.pem"}',
            f'--secureboot-certificate={tmp_path / "sb.cert.pem"}',
        ]
    )
    assert opts.verb == 'genkey'
    ukify.check_cert_and_keys_nonexistent(opts)

    pytest.importorskip('cryptography')

    ukify.generate_keys(opts)

    if not shutil.which('openssl'):
        return

    for key in (tmp_path / 'pcr1.priv.pem', tmp_path / 'pcr2.priv.pem', tmp_path / 'sb.priv.pem'):
        out = subprocess.check_output(
            [
                'openssl', 'rsa',
                '-in', key,
                '-text',
                '-noout',
            ],
            text=True,
        )  # fmt: skip
        assert 'Private-Key' in out
        assert '2048 bit' in out

    for pub in (tmp_path / 'pcr1.pub.pem', tmp_path / 'pcr2.pub.pem'):
        out = subprocess.check_output(
            [
                'openssl', 'rsa',
                '-pubin',
                '-in', pub,
                '-text',
                '-noout',
            ],
            text=True,
        )  # fmt: skip
        assert 'Public-Key' in out
        assert '2048 bit' in out

    out = subprocess.check_output(
        [
            'openssl', 'x509',
            '-in', tmp_path / 'sb.cert.pem',
            '-text',
            '-noout',
        ],
        text=True,
    )  # fmt: skip
    assert 'Certificate' in out
    assert re.search(r'Issuer: CN\s?=\s?SecureBoot signing key on host', out)


def test_key_cert_generation_common_name(tmp_path):
    opts = ukify.parse_args(
        [
            'genkey',
            f'--secureboot-private-key={tmp_path / "sb.priv.pem"}',
            f'--secureboot-certificate={tmp_path / "sb.cert.pem"}',
            '--secureboot-certificate-common-name=ukify test key',
        ]
    )
    assert opts.verb == 'genkey'

    pytest.importorskip('cryptography')

    ukify.generate_keys(opts)

    if not shutil.which('openssl'):
        return

    out = subprocess.check_output(
        [
            'openssl', 'x509',
            '-in', tmp_path / 'sb.cert.pem',
            '-text',
            '-noout',
        ],
        text=True,
    )  # fmt: skip
    assert re.search(r'Subject: CN\s?=\s?ukify test key', out)
    assert re.search(r'Issuer: CN\s?=\s?ukify test key', out)


def test_key_cert_generation_empty_common_name(tmp_path):
    opts = ukify.parse_args(
        [
            'genkey',
            f'--secureboot-private-key={tmp_path / "sb.priv.pem"}',
            f'--secureboot-certificate={tmp_path / "sb.cert.pem"}',
            '--secureboot-certificate-common-name=',
        ]
    )

    with pytest.raises(ValueError, match='--secureboot-certificate-common-name= must not be empty'):
        ukify.generate_keys(opts)


def test_key_cert_generation_common_name_too_long(tmp_path):
    opts = ukify.parse_args(
        [
            'genkey',
            f'--secureboot-private-key={tmp_path / "sb.priv.pem"}',
            f'--secureboot-certificate={tmp_path / "sb.cert.pem"}',
            f'--secureboot-certificate-common-name={"x" * 65}',
        ]
    )

    with pytest.raises(ValueError, match='is longer than 64 bytes'):
        ukify.generate_keys(opts)


def test_apply_pcr_signatures() -> None:
    pcrsig = {
        'sha256': [
            {'pol': 'same', 'tbs': 'first'},
            {'pol': 'same', 'tbs': 'second'},
            {'pol': 'legacy', 'ref': 'first'},
            {'pol': 'legacy', 'ref': 'second'},
        ]
    }
    signatures = {
        'sha256': [
            {'pol': 'same', 'tbs': 'second', 'sig': 'second-signature'},
            {'pol': 'same', 'tbs': 'first', 'sig': 'first-signature'},
            {'pol': 'legacy', 'ref': 'second', 'sig': 'legacy-second-signature'},
            {'pol': 'legacy', 'ref': 'first', 'sig': 'legacy-first-signature'},
        ]
    }

    ukify.apply_pcr_signatures(pcrsig, signatures)

    assert [policy['sig'] for policy in pcrsig['sha256']] == [
        'first-signature',
        'second-signature',
        'legacy-first-signature',
        'legacy-second-signature',
    ]


@pytest.mark.skipif(not slow_tests, reason='slow')
def test_join_pcrsig(capsys, kernel_initrd, tmp_path):
    if kernel_initrd is None:
        pytest.skip('linux+initrd not found')
    try:
        systemd_measure()
    except ValueError:
        pytest.skip('systemd-measure not found')

    ourdir = pathlib.Path(__file__).parent
    pub = unbase64(ourdir / 'example.tpm2-pcr-public.pem.base64')

    output = tmp_path / 'basic.efi'
    args = [
        'build',
        *kernel_initrd,
        f'--output={output}',
        f'--pcr-public-key={pub.name}',
        '--json=short',
        '--policy-digest',
        '--sign-initrd-pcrs',
    ] + arg_tools
    opts = ukify.parse_args(args)
    try:
        ukify.check_inputs(opts)
    except OSError as e:
        pytest.skip(str(e))

    ukify.make_uki(opts)
    pcrs = json.loads(capsys.readouterr().out)
    for bank, sigs in pcrs.items():
        for sig in sigs:
            sig['sig'] = ('b' if sig.get('ref') else 'a') * int(bank[3:])

    opts = ukify.parse_args(['inspect', str(output)])
    ukify.inspect_sections(opts)
    text = capsys.readouterr().out
    assert re.search(r'\.pcrpkey', text, re.MULTILINE)
    assert re.search(r'\.pcrsig', text, re.MULTILINE)
    assert not re.search(r'"sig":', text, re.MULTILINE)

    output_sig = tmp_path / 'pcrsig.efi'
    args = [
        'build',
        f'--output={output_sig}',
        f'--join-pcrsig={output}',
        f'--pcrsig={json.dumps(pcrs)}',
        '--json=short',
    ] + arg_tools
    opts = ukify.parse_args(args)
    try:
        ukify.check_inputs(opts)
    except OSError as e:
        pytest.skip(str(e))

    ukify.make_uki(opts)

    pcrsig = tmp_path / 'out.pcrsig'
    subprocess.check_call(
        ['objcopy', f'--dump-section=.pcrsig={pcrsig}', output_sig, tmp_path / 'dummy'],
        text=True,
    )
    attached = json.loads(pcrsig.read_text())
    for bank, sigs in attached.items():
        for sig in sigs:
            assert sig['sig'] == ('b' if sig.get('ref') else 'a') * int(bank[3:])

    opts = ukify.parse_args(['inspect', str(output_sig)])
    ukify.inspect_sections(opts)
    text = capsys.readouterr().out
    assert re.search(r'\.pcrpkey', text, re.MULTILINE)
    assert re.search(r'\.pcrsig', text, re.MULTILINE)
    assert re.search(r'"sig":', text, re.MULTILINE)

    shutil.rmtree(tmp_path)


if __name__ == '__main__':
    sys.exit(pytest.main(sys.argv))
