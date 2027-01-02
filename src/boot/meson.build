# SPDX-License-Identifier: LGPL-2.1-or-later

efi_addon = []

libefitest = static_library(
        'efitest',
        files(
                'bcd.c',
                'chid.c',
                'efi-string.c',
        ),
        build_by_default : false,
        include_directories : [
                include_directories('.'),
                basic_includes,
        ],
        implicit_include_directories : false,
        dependencies : userspace)

efitest_base = {
        'link_with' : [
                libefitest,
                libshared,
        ],
}
efi_test_template = test_template + efitest_base
efi_fuzz_template = fuzz_template + efitest_base

test_hwids_section_c = custom_target(
        input : ['hwids/test/device1.json', 'hwids/test/device2.json', 'hwids/test/device3.json', 'hwids/test/device4.json'],
        output : 'test-hwids-section.c',
        command : [python,
                   files('generate-hwids-section.py'),
                   relative_source_path / 'src/boot/hwids/test'],
        capture : true,
        build_by_default : want_tests != 'false')

generated_sources += test_hwids_section_c

if conf.get('ENABLE_UKIFY') == 1
        install_subdir('hwids',
                       install_dir : libexecdir / 'boot/',
                       exclude_directories : ['test'])
endif

executables += [
        efi_test_template + {
                'sources' : files('test-bcd.c'),
                'dependencies' : libzstd_cflags,
                'conditions' : ['ENABLE_BOOTLOADER', 'HAVE_ZSTD'],
        },
        efi_test_template + {
                'sources' : files('test-efi-string.c'),
                'conditions' : ['ENABLE_BOOTLOADER'],
        },
        efi_test_template + {
                'sources' : files('test-chid-match.c') +
                            test_hwids_section_c,
                'conditions' : ['ENABLE_BOOTLOADER'],
        },
        efi_fuzz_template + {
                'sources' : files('fuzz-bcd.c'),
        },
        efi_fuzz_template + {
                'sources' : files('fuzz-bmp.c'),
        },
        efi_fuzz_template + {
                'sources' : files('fuzz-efi-string.c'),
        },
        efi_fuzz_template + {
                'sources' : files('fuzz-efi-osrel.c'),
        },
        efi_fuzz_template + {
                'sources' : files('fuzz-efi-printf.c'),
        },
]

if conf.get('ENABLE_BOOTLOADER') != 1
        subdir_done()
endif

efi_conf = configuration_data()

# import several configs from userspace
foreach name : ['HAVE_WARNING_ZERO_AS_NULL_POINTER_CONSTANT']
        efi_conf.set(name, conf.get(name))
endforeach

foreach attr : possible_c_attributes
        name = 'HAVE_ATTRIBUTE_' + attr.to_upper()
        efi_conf.set(name, conf.get(name))
endforeach

efi_conf.set10('ENABLE_TPM', get_option('tpm'))

foreach ctype : ['color-normal', 'color-entry', 'color-highlight', 'color-edit']
        c = get_option('efi-' + ctype).split(',')
        efi_conf.set(ctype.underscorify().to_upper(), 'EFI_TEXT_ATTR(@0@, @1@)'.format(
                'EFI_' + c[0].strip().underscorify().to_upper(),
                'EFI_' + c[1].strip().underscorify().to_upper()))
endforeach

efi_conf.set_quoted('PROJECT_VERSION', project_major_version)
efi_conf.set_quoted('VERSION_TAG', version_tag)
efi_conf.set('PROJECT_URL', conf.get('PROJECT_URL'))
efi_conf.set_quoted('RELATIVE_SOURCE_PATH', relative_source_path)

if meson.is_cross_build() and get_option('sbat-distro') == 'auto'
        warning('Auto detection of SBAT information not supported when cross-building, disabling SBAT.')
elif get_option('sbat-distro') != ''
        efi_conf.set_quoted('SBAT_PROJECT', meson.project_name())
        if get_option('sbat-distro-generation') < 1
                error('SBAT Distro Generation must be a positive integer')
        endif
        efi_conf.set('SBAT_DISTRO_GENERATION', get_option('sbat-distro-generation'))
        foreach sbatvar : [['sbat-distro', 'ID'],
                           ['sbat-distro-summary', 'NAME'],
                           ['sbat-distro-url', 'BUG_REPORT_URL']]
                value = get_option(sbatvar[0])
                if (value == '' or value == 'auto') and not meson.is_cross_build()
                        cmd = 'if [ -e /etc/os-release ]; then . /etc/os-release; else . /usr/lib/os-release; fi; echo $@0@'.format(sbatvar[1])
                        value = run_command(sh, '-c', cmd, check: true).stdout().strip()
                endif
                if value == ''
                        error('Required @0@ option not set and autodetection failed'.format(sbatvar[0]))
                endif
                efi_conf.set_quoted(sbatvar[0].underscorify().to_upper(), value)
        endforeach

        pkgname = get_option('sbat-distro-pkgname')
        if pkgname == ''
                pkgname = meson.project_name()
        endif
        efi_conf.set_quoted('SBAT_DISTRO_PKGNAME', pkgname)

        pkgver = get_option('sbat-distro-version')
        if pkgver == ''
                # This is determined during build, not configuration, so we can't display it yet.
                efi_conf.set('SBAT_DISTRO_VERSION', 'GIT_VERSION')
        else
                efi_conf.set_quoted('SBAT_DISTRO_VERSION', pkgver)
        endif
endif

summary({
                'UEFI architectures' : efi_arch + (efi_arch_alt == '' ? '' : ', ' + efi_arch_alt),
                'EFI coverage'       : get_option('efi-coverage') ? 'enabled' : 'disabled',
        },
        section : 'UEFI')

if efi_conf.get('SBAT_DISTRO', '') != ''
        summary({
                        'SBAT distro'            : efi_conf.get('SBAT_DISTRO'),
                        'SBAT distro generation' : efi_conf.get('SBAT_DISTRO_GENERATION'),
                        'SBAT distro version'    : efi_conf.get('SBAT_DISTRO_VERSION'),
                        'SBAT distro summary'    : efi_conf.get('SBAT_DISTRO_SUMMARY'),
                        'SBAT distro URL'        : efi_conf.get('SBAT_DISTRO_URL')
                },
                section : 'UEFI')
endif

configure_file(
        output : 'efi-config.h',
        configuration : efi_conf)

############################################################

efi_includes = [
        include_directories('.'),
        fundamental_include,
        version_include,
]

efi_c_args = [
        '-DSD_BOOT=1',
        '-ffreestanding',
        '-fno-strict-aliasing',
        '-fshort-wchar',
        '-include', 'efi-config.h',
]

efi_c_args += cc.get_supported_arguments(
        '-fwide-exec-charset=UCS2',
        # gcc docs says this is required for ms_abi to work correctly.
        '-maccumulate-outgoing-args',
        '-mstack-protector-guard=global',
)

# Debug information has little value in release builds as no normal human being knows
# how to attach a debugger to EFI binaries running on real hardware. Anyone who does
# certainly has the means to do their own dev build.
if get_option('mode') == 'developer' and get_option('debug')
        efi_c_args += '-DEFI_DEBUG'
endif

if get_option('libc') == 'musl'
        # To make musl not define wchar_t as int, rather than short.
        efi_c_args += '-D__DEFINED_wchar_t'
endif

efi_c_ld_args = [
        '-nostdlib',
        '-static-pie',
        '-Wl,--entry=efi_main',
        '-Wl,--fatal-warnings',

        # These flags should be passed by -static-pie, but for whatever reason the flag translation
        # is not enabled on all architectures. Not passing `-static` would just allow the linker to
        # use dynamic libraries, (which we can't/don't use anyway). But if `-pie` is missing and the
        # gcc build does not default to `-pie` we get a regular (no-pie) binary that will be
        # rightfully rejected by elf2efi. Note that meson also passes `-pie` to the linker driver,
        # but it is overridden by our `-static-pie`. We also need to pass these directly to the
        # linker as `-static`+`-pie` seem to get translated differently.
        '-Wl,-static,-pie,--no-dynamic-linker,-z,text',

        # EFI has 4KiB pages.
        '-z', 'common-page-size=4096',
        '-z', 'max-page-size=4096',

        '-z', 'noexecstack',
        '-z', 'relro',
        '-z', 'separate-code',
]

linker_sanity_code = 'void a(void) {}; void _start(void) { a(); }'
linker_sanity_args = ['-nostdlib', '-Wl,--fatal-warnings', '-fno-stack-protector']

# Check if libgcc is available and then use it. It is needed for gcc builds
# and for ia32 builds with clang.
if cc.links(linker_sanity_code,
            name : 'libgcc is available',
            args : [linker_sanity_args, '-lgcc'])
        efi_c_ld_args += ['-lgcc']
endif

efi_c_ld_args += cc.get_supported_link_arguments(
        # binutils >= 2.38
        '-Wl,-z,nopack-relative-relocs',
)

# efi_c_args is explicitly passed to targets so that they can override distro-provided flags
# that should not be used for EFI binaries.
efi_disabled_c_args = cc.get_supported_arguments(
        '-fcf-protection=none',
        '-fno-asynchronous-unwind-tables',
        '-fno-exceptions',
        '-fno-unwind-tables',
)
efi_override_options = [
        'b_coverage=false',
        'b_pgo=off',
]

if get_option('b_sanitize') == 'undefined'
        efi_disabled_c_args += cc.get_supported_arguments('-fno-sanitize-link-runtime')
else
        efi_disabled_c_args += cc.get_supported_arguments('-fno-sanitize=all')
        efi_override_options += 'b_sanitize=none'
endif

efi_c_args += efi_disabled_c_args
efi_c_ld_args += efi_disabled_c_args

efi_coverage_c_args = []
efi_coverage_ld_args = []
if get_option('efi-coverage')
        if cc.get_id() != 'gcc'
                error('efi-coverage requires the GCC toolchain (the instrumented EFI ' +
                      'binaries link the host libgcov, which clang cannot use); found: ' + cc.get_id())
        endif
        # Instrument the EFI binaries for gcov. The gcda data files are written to the
        # ESP by efi-gcov.c when the boot loader exits. This links the host libgcov,
        # so the EFI compiler must be the same gcc as the one that provides it, and
        # only the native arch is instrumented: a secondary target (e.g. ia32 on an
        # x64 host) would need a matching 32-bit libgcov, which the host does not
        # provide. EFI_COVERAGE is therefore carried in the per-arch c_args below
        # (archspec['arch'] == efi_arch), not in the shared efi config, so the
        # secondary target builds plain with the no-op efi-gcov stubs.
        efi_coverage_c_args = ['-DEFI_COVERAGE=1', '-ftest-coverage', '-fprofile-arcs']
        efi_coverage_ld_args = ['-lgcov']
endif

if cc.get_id() == 'clang'
        # clang is too picky sometimes.
        efi_c_args += '-Wno-unused-command-line-argument'
        efi_c_ld_args += '-Wno-unused-command-line-argument'
endif

efi_arch_c_args = {
        'aarch64'     : ['-mgeneral-regs-only', '-ffixed-x18'],
        'arm'         : ['-mgeneral-regs-only'],
        # Until -mgeneral-regs-only is supported in LoongArch, use the following option instead:
        'loongarch64' : ['-mno-lsx', '-mno-lasx'],
        # Assume F/D is usable on RISC-V because they're difficult to disable
        'riscv32'     : ['-march=rv32imafdc_zicsr_zifencei'],
        'riscv64'     : ['-march=rv64imafdc_zicsr_zifencei'],
        # Pass -m64/32 explicitly to make building on x32 work.
        'x86_64'      : ['-m64', '-march=x86-64', '-mno-red-zone', '-mgeneral-regs-only'],
        'x86'         : ['-m32', '-march=i686', '-mgeneral-regs-only', '-malign-double'],
}
efi_arch_c_ld_args = {
        # libgcc is not compiled with -fshort-wchar, but it does not use it anyways,
        # so it's fine to link against it.
        'arm'    : cc.get_supported_link_arguments('-Wl,--no-wchar-size-warning'),
        'x86_64' : ['-m64'],
        'x86'    : ['-m32'],
}

if not cc.links(linker_sanity_code,
                name : 'linker supports -static-pie',
                args : [linker_sanity_args, '-static-pie'])
        error('Linker does not support -static-pie.')
endif

# https://github.com/llvm/llvm-project/issues/67152
if not cc.links(linker_sanity_code,
                name : 'linker supports LTO with -nostdlib',
                args : [linker_sanity_args, '-flto'])
        efi_c_args += '-fno-lto'
        efi_c_ld_args += '-fno-lto'
endif

# https://github.com/llvm/llvm-project/issues/61101
if efi_cpu_family_alt == 'x86' and not cc.links(linker_sanity_code,
                name : 'linker supports LTO with -nostdlib (x86)',
                args : [linker_sanity_args, '-flto', '-m32'])
        efi_arch_c_args += { 'x86' : efi_arch_c_args['x86'] + '-fno-lto' }
        efi_arch_c_ld_args += { 'x86' : efi_arch_c_ld_args['x86'] + '-fno-lto' }
endif

############################################################

libefi_sources = files(
        'addon-media.c',
        'chid.c',
        'console.c',
        'cpio.c',
        'device-path-util.c',
        'devicetree.c',
        'drivers.c',
        'edid.c',
        'efi-efivars.c',
        'efi-firmware.c',
        'efi-gcov.c',
        'efi-log.c',
        'efi-string.c',
        'efivar-erase.c',
        'export-vars.c',
        'graphics.c',
        'hii.c',
        'initrd.c',
        'measure.c',
        'measure-smbios.c',
        'part-discovery.c',
        'pe.c',
        'random-seed.c',
        'secure-boot.c',
        'shim.c',
        'smbios.c',
        'sysfail.c',
        'ticks.c',
        'url-discovery.c',
        'util.c',
        'vmm.c',
)

systemd_boot_sources = files(
        'boot.c',
        'fwupdate.c',
        'line-edit.c',
        'next-boot.c',
)

stub_sources = files(
        'boot-secret.c',
        'linux.c',
        'splash.c',
        'stub.c',
        'tofu.c',
)

addon_sources = files(
        'addon.c',
)

if get_option('b_sanitize') == 'undefined'
        libefi_sources += files('ubsan.c')
endif

if host_machine.cpu_family() in ['x86', 'x86_64']
        stub_sources += files('linux_x86.c')
endif

# BCD parser only makes sense on arches that Windows supports.
if host_machine.cpu_family() in ['aarch64', 'arm', 'x86_64', 'x86']
        systemd_boot_sources += files('bcd.c')
endif

sources += libefi_sources
sources += systemd_boot_sources
sources += stub_sources
sources += addon_sources

boot_targets = []
efi_elf_binaries = []
efi_archspecs = [
        {
                'arch' : efi_arch,
                'c_args' : [
                        efi_c_args,
                        '-DEFI_MACHINE_TYPE_NAME="' + efi_arch + '"',
                        efi_arch_c_args.get(host_machine.cpu_family(), []),
                ],
                'link_args' : [
                        efi_c_ld_args,
                        efi_arch_c_ld_args.get(host_machine.cpu_family(), []),
                ],
        },
]
if efi_arch_alt != ''
        efi_archspecs += {
                'arch' : efi_arch_alt,
                'c_args' : [
                        efi_c_args,
                        '-DEFI_MACHINE_TYPE_NAME="' + efi_arch_alt + '"',
                        efi_arch_c_args.get(efi_cpu_family_alt, []),
                ],
                'link_args' : [
                        efi_c_ld_args,
                        efi_arch_c_ld_args.get(efi_cpu_family_alt, []),
                ],
        }
endif

foreach archspec : efi_archspecs
        # Only the native arch is instrumented and links the host libgcov
        # (see the efi-coverage block above); the secondary target gets
        # neither the flags nor the EFI_COVERAGE define.
        cov_c_args = archspec['arch'] == efi_arch ? efi_coverage_c_args : []
        cov_ld_args = archspec['arch'] == efi_arch ? efi_coverage_ld_args : []

        libefi = static_library(
                'efi' + archspec['arch'],
                fundamental_sources,
                libefi_sources,
                version_h,
                include_directories : efi_includes,
                implicit_include_directories : false,
                c_args : archspec['c_args'] + cov_c_args,
                gnu_symbol_visibility : 'hidden',
                override_options : efi_override_options,
                pic : true)

        kwargs = {
                'include_directories' : efi_includes,
                'implicit_include_directories' : false,
                'c_args' : archspec['c_args'],
                'link_args' : archspec['link_args'],
                'gnu_symbol_visibility' : 'hidden',
                'override_options' : efi_override_options,
                'pie' : true,
        }

        covered_kwargs = kwargs + {
                'c_args' : kwargs['c_args'] + cov_c_args,
                'link_args' : kwargs['link_args'] + cov_ld_args,
        }

        efi_elf_binaries += executable(
                'systemd-boot' + archspec['arch'],
                sources : [systemd_boot_sources, version_h],
                link_with : libefi,
                name_suffix : 'elf',
                kwargs : covered_kwargs)

        efi_elf_binaries += executable(
                'linux' + archspec['arch'],
                sources : [stub_sources, version_h],
                link_with : libefi,
                name_suffix : 'elf.stub',
                kwargs : covered_kwargs)

        efi_elf_binaries += executable(
                'addon' + archspec['arch'],
                sources : [addon_sources, version_h],
                name_suffix : 'elf.stub',
                kwargs : kwargs)
endforeach

foreach efi_elf_binary : efi_elf_binaries
        name = efi_elf_binary.name()
        name += name.startswith('systemd-boot') ? '.efi' : '.efi.stub'

        # For the addon, given it's empty, we need to explicitly reserve space in the header to account for
        # the sections that ukify will add.
        if name.startswith('linux')
                minimum_sections = get_option('efi-stub-extra-sections')
        elif name.startswith('addon')
                minimum_sections = get_option('efi-addon-extra-sections')
        else
                minimum_sections = 0
        endif

        # Only the native-arch boot manager and stub are gcov-instrumented; elf2efi must accept
        # their .init_array/.fini_array constructor sections, but nowhere else.
        is_covered_elf = get_option('efi-coverage') and not name.startswith('addon') and \
                         name.split('.')[0].endswith(efi_arch)

        exe = custom_target(
                output : name,
                input : efi_elf_binary,
                install : true,
                install_dir : bootlibdir,
                install_tag : 'systemd-boot',
                command : [
                        pyelftools,
                        elf2efi_py,
                        f'--version-major=@project_major_version@',
                        f'--version-minor=@project_minor_version@',
                        '--efi-major=1',
                        '--efi-minor=1',
                        '--subsystem=10',
                        f'--minimum-sections=@minimum_sections@',
                        '--copy-sections=.sbat,.sdmagic,.osrel',
                        is_covered_elf ? ['--efi-coverage'] : [],
                        '@INPUT@',
                        '@OUTPUT@',
                ])
        boot_targets += exe
        if name.startswith('linux')
                boot_stubs += exe
        endif

        # This is supposed to match exactly one time
        if name == f'addon@efi_arch@.efi.stub'
                efi_addon = [exe]
        endif

        test(f'check-alignment-@name@',
             check_efi_alignment_py,
             args : exe,
             suite : 'boot')
endforeach

alias_target('systemd-boot', boot_targets)

# shim reads options.csv from the directory that it is started from, and loads the binary that the file names
# instead of grub<arch>.efi. bootctl copies the files below the "extra" directory to the ESP. shim expects
# UTF-16LE, hence options.csv.in is stored in that encoding.
shim_options = configure_file(
        input : 'options.csv.in',
        output : 'options.csv',
        encoding : 'utf-16-le',
        configuration : { 'EFI_ARCH' : efi_arch })

foreach dir : ['EFI/BOOT', 'EFI/systemd']
        install_data(
                shim_options,
                install_dir : bootlibdir / 'extra' / dir,
                install_tag : 'systemd-boot')
endforeach
