# SPDX-License-Identifier: LGPL-2.1-or-later

test_hashmap_ordered_c = custom_target(
        input : ['test-hashmap-ordered.awk', 'test-hashmap-plain.c'],
        output : 'test-hashmap-ordered.c',
        command : [awk, '-f', '@INPUT0@', '@INPUT1@'],
        capture : true,
        build_by_default : want_tests != 'false')

generated_sources += test_hashmap_ordered_c

path = run_command(sh, '-c', 'echo "$PATH"', check: true).stdout().strip()
test_env = {
        'PATH' : meson.project_build_root() + ':' + path,
        'PROJECT_BUILD_ROOT' : meson.project_build_root(),
        'SYSTEMD_DEFAULT_LOCALE' : get_option('default-locale'),
        'SYSTEMD_SLOW_TESTS' : want_slow_tests ? '1' : '0',
        'PYTHONDONTWRITEBYTECODE' : '1',
        'SYSTEMD_LIBC' : get_option('libc'),
        'SYSTEMD_BUILD_MODE' : get_option('mode'),
}
if conf.get('ENABLE_LOCALED') == 1
        test_env += {'SYSTEMD_LANGUAGE_FALLBACK_MAP' : language_fallback_map}
endif

############################################################

generate_sym_test_py = files('generate-sym-test.py')

test_libsystemd_sym_c = custom_target(
        input : [libsystemd_sym,
                 systemd_headers,
                 libsystemd_sources],
        output : 'test-libsystemd-sym.c',
        command : [python,
                   generate_sym_test_py,
                   '@INPUT0@',
                   relative_source_path / 'src/libsystemd',
                   systemd_headers],
        capture : true,
        build_by_default : want_tests != 'false')

test_libudev_sym_c = custom_target(
        input : [libudev_sym,
                 libudev_h,
                 libudev_sources],
        output : 'test-libudev-sym.c',
        command : [python,
                   generate_sym_test_py,
                   '@INPUT0@',
                   relative_source_path / 'src/libudev',
                   '@INPUT1@'],
        capture : true,
        build_by_default : want_tests != 'false')

generated_sources += [test_libsystemd_sym_c, test_libudev_sym_c]

############################################################

simple_tests += files(
        'test-alloc-util.c',
        'test-ansi-seq.c',
        'test-architecture.c',
        'test-argv-util.c',
        'test-arphrd-util.c',
        'test-ask-password-agent.c',
        'test-async-pool.c',
        'test-audit-util.c',
        'test-barrier.c',
        'test-binfmt-util.c',
        'test-bitfield.c',
        'test-bitmap.c',
        'test-blockdev-util.c',
        'test-bmp.c',
        'test-build-path.c',
        'test-bus-unit-util.c',
        'test-bus-util.c',
        'test-calendarspec.c',
        'test-capability-list.c',
        'test-capability-util.c',
        'test-cgroup-util.c',
        'test-chid.c',
        'test-clean-ipc.c',
        'test-clock.c',
        'test-color-util.c',
        'test-compare-operator.c',
        'test-conf-files.c',
        'test-conf-parser.c',
        'test-copy.c',
        'test-coredump-util.c',
        'test-cpu-set-util.c',
        'test-csi-inband-resize.c',
        'test-daemon.c',
        'test-data-fd-util.c',
        'test-date.c',
        'test-debuginfod-util.c',
        'test-dev-setup.c',
        'test-device-nodes.c',
        'test-devnum-util.c',
        'test-dirent-util.c',
        'test-discover-image.c',
        'test-dm-util.c',
        'test-dns-domain.c',
        'test-dropin.c',
        'test-elf-build-id.c',
        'test-ellipsize.c',
        'test-env-file.c',
        'test-env-util.c',
        'test-errno-util.c',
        'test-escape.c',
        'test-ether-addr-util.c',
        'test-exec-util.c',
        'test-execve.c',
        'test-exit-status.c',
        'test-extension-util.c',
        'test-extract-word.c',
        'test-fanotify-util.c',
        'test-fdset.c',
        'test-fiemap.c',
        'test-fileio.c',
        'test-firewall-util.c',
        'test-firstboot-util.c',
        'test-fork-notify.c',
        'test-format-table.c',
        'test-format-util.c',
        'test-fs-util.c',
        'test-fstab-util.c',
        'test-glob-util.c',
        'test-gpt.c',
        'test-group-record-nss.c',
        'test-gunicode.c',
        'test-hash-funcs.c',
        'test-hexdecoct.c',
        'test-hexdump.c',
        'test-hibernate-util.c',
        'test-hmac.c',
        'test-hostname-setup.c',
        'test-hostname-util.c',
        'test-image-filter.c',
        'test-image-policy.c',
        'test-import-util.c',
        'test-in-addr-prefix-util.c',
        'test-in-addr-util.c',
        'test-initrd-cpio.c',
        'test-install-file.c',
        'test-install-root.c',
        'test-io-uring-filter.c',
        'test-io-uring-util.c',
        'test-io-util.c',
        'test-iovec-util.c',
        'test-iovec-wrapper.c',
        'test-ip-protocol-list.c',
        'test-journal-importer.c',
        'test-kbd-util.c',
        'test-keyring-util.c',
        'test-label.c',
        'test-limits-util.c',
        'test-list.c',
        'test-local-addresses.c',
        'test-locale-util.c',
        'test-lock-util.c',
        'test-log.c',
        'test-logarithm.c',
        'test-login-util.c',
        'test-machine-util.c',
        'test-macro.c',
        'test-main-func-fiber.c',
        'test-main-func.c',
        'test-memfd-util.c',
        'test-memory-util.c',
        'test-mempool.c',
        'test-memstream-util.c',
        'test-mkdir.c',
        'test-modhex.c',
        'test-mountpoint-util.c',
        'test-mstack.c',
        'test-namespace-util.c',
        'test-net-naming-scheme.c',
        'test-notify-recv.c',
        'test-nsresource.c',
        'test-nulstr-util.c',
        'test-object-tags.c',
        'test-open-file.c',
        'test-options.c',
        'test-ordered-set.c',
        'test-os-util.c',
        'test-osc-context.c',
        'test-parse-argument.c',
        'test-parse-helpers.c',
        'test-parse-util.c',
        'test-path-lookup.c',
        'test-path-util.c',
        'test-percent-util.c',
        'test-pidfd-util.c',
        'test-pidref.c',
        'test-plymouth-util.c',
        'test-pretty-print.c',
        'test-printf.c',
        'test-prioq.c',
        'test-proc-cmdline.c',
        'test-process-util.c',
        'test-procfs-util.c',
        'test-progress-bar.c',
        'test-psi-util.c',
        'test-ptyfwd.c',
        'test-qmp-client.c',
        'test-qrcode-util.c',
        'test-ratelimit.c',
        'test-raw-clone.c',
        'test-recovery-key.c',
        'test-recurse-dir.c',
        'test-replace-var.c',
        'test-reread-partition-table.c',
        'test-rlimit-util.c',
        'test-rm-rf.c',
        'test-secure-bits.c',
        'test-serialize.c',
        'test-set.c',
        'test-set-disable-mempool.c',
        'test-sha1.c',
        'test-sha256.c',
        'test-sigbus.c',
        'test-signal-util.c',
        'test-siphash24.c',
        'test-sleep-config.c',
        'test-socket-netlink.c',
        'test-socket-util.c',
        'test-specifier.c',
        'test-stat-util.c',
        'test-static-destruct.c',
        'test-stdio.c',
        'test-strbuf.c',
        'test-string-util.c',
        'test-strip-tab-ansi.c',
        'test-strv.c',
        'test-strxcpyx.c',
        'test-sysctl-util.c',
        'test-terminal-util.c',
        'test-tests.c',
        'test-tmpfile-util.c',
        'test-udev-util.c',
        'test-uid-classification.c',
        'test-uid-range.c',
        'test-umask-util.c',
        'test-unaligned.c',
        'test-unit-file.c',
        'test-user-record.c',
        'test-user-record-nss.c',
        'test-user-util.c',
        'test-utf8.c',
        'test-validatefs-util.c',
        'test-verbs.c',
        'test-vfat-util.c',
        'test-voa-util.c',
        'test-vpick.c',
        'test-web-util.c',
        'test-xattr-match.c',
        'test-xattr-util.c',
        'test-xml.c',
)

############################################################

common_test_dependencies = [
        libmount_cflags,
        libseccomp_cflags,
        libselinux_cflags,
]

executables += [
        test_template + {
                'sources' : files('test-acl-util.c'),
                'conditions' : ['HAVE_ACL'],
                'dependencies' : libacl_cflags,
        },
        test_template + {
                'sources' : files('test-af-list.c') +
                            generated_gperf_headers,
        },
        test_template + {
                'sources' : files('test-ask-password-api.c'),
                'type' : 'manual',
        },
        test_template + {
                'sources' : files('test-async.c'),
                'timeout' : 120,
        },
        test_template + {
                'sources' : files('test-boot-timestamps.c'),
                'conditions' : ['ENABLE_EFI'],
        },
        test_template + {
                'sources' : files('test-btrfs.c'),
                'timeout' : 120,
        },
        test_template + {
                'sources' : files('test-cgroup-setup.c'),
                'timeout' : 120,
        },
        test_template + {
                'sources' : files('test-chase-manual.c'),
                'type' : 'manual',
        },
        test_template + {
                'sources' : files('test-chase.c'),
                'timeout' : 120,
        },
        test_template + {
                'sources' : files('test-cli-c.c'),
                'type' : 'manual',
        },
        test_template + {
                'sources' : files('test-compress-benchmark.c'),
                'link_with' : [libshared],
                'timeout' : 90,
        },
        test_template + {
                'sources' : files('test-compress.c'),
                'link_with' : [libshared],
        },
        test_template + {
                'sources' : files('test-condition.c'),
                'dependencies' : [
                        libapparmor_cflags,
                        libaudit_cflags,
                        libselinux_cflags,
                ],
        },
        test_template + {
                'sources' : files('test-console-stdio.c'),
                'type' : 'unsafe',
                'parallel' : false,
        },
        test_template + {
                'sources' : files('test-coredump-stacktrace.c'),
                'type' : 'manual',
                # This test intentionally crashes with SIGSEGV by dereferencing a NULL pointer
                # to generate a coredump with a predictable stack trace. To prevent sanitizers
                # from catching the error first let's disable them explicitly, and also always
                # build with minimal optimizations to make the stack trace predictable no matter
                # what we build the rest of systemd with
                'override_options' : ['b_sanitize=none', 'strip=false', 'debug=true'],
                'c_args' : ['-fno-sanitize=all', '-fno-optimize-sibling-calls', '-O1'],
        },
        test_template + {
                'sources' : files('test-coredump-thread.c'),
                'type' : 'manual',
        },
        test_template + {
                'sources' : files('test-creds.c'),
                'dependencies' : [
                        libopenssl_cflags,
                        tpm2_cflags,
                ],
        },
        test_template + {
                'sources' : files('test-crypto-util.c'),
                'dependencies' : libopenssl_cflags,
                'conditions' : ['HAVE_OPENSSL'],
        },
        test_template + {
                'sources' : files('test-cryptsetup-fido2.c'),
                'dependencies' : libfido2_cflags,
        },
        test_template + {
                'sources' : files('test-cryptsetup-util.c'),
                'dependencies' : libcryptsetup_cflags,
        },
        test_template + {
                'sources' : files('test-dbus-name-holder.c'),
                'type' : 'manual',
        },
        test_template + {
                'sources' : files('test-display-quota.c'),
                'type' : 'manual',
        },
        test_template + {
                'sources' : files('test-dlopen-so.c'),
                'dependencies' : [
                        libacl_cflags,
                        libapparmor_cflags,
                        libarchive_cflags,
                        libaudit_cflags,
                        libblkid_cflags,
                        libbpf_cflags,
                        libcryptsetup_cflags,
                        libcurl_cflags,
                        libfdisk_cflags,
                        libfido2_cflags,
                        libgnutls_cflags,
                        libidn2_cflags,
                        libkmod_cflags,
                        libmicrohttpd_cflags,
                        libmount_cflags,
                        libopenssl_cflags,
                        libp11kit_cflags,
                        libpam_cflags,
                        libpcre2_cflags,
                        libseccomp_cflags,
                        libselinux_cflags,
                        tpm2_cflags,
                ],
        },
        test_template + {
                # only static linking, to make sure that the module is linked
                # to all libraries that it uses.
                'sources' : files('test-dlopen.c'),
                'link_with' : [
                        libc_wrapper_static,
                        libbasic_static,
                ],
                'install' : 'no',
                'type' : 'manual',
        },
        test_template + {
                'sources' : files('test-errno-list.c') +
                            generated_gperf_headers,
        },
        test_template + {
                'sources' : files('test-fd-util.c'),
                'dependencies' : libseccomp_cflags,
        },
        test_template + {
                'sources' : files('test-fdstore.c'),
                'link_with' : libsystemd,
                'type' : 'manual',
        },
        test_template + {
                'sources' : files('test-fsprg.c'),
                'dependencies' : libopenssl_cflags,
                'conditions' : ['HAVE_OPENSSL'],
        },
        test_template + {
                'sources' : files(
                        'test-hashmap.c',
                        'test-hashmap-plain.c',
                ) + [
                        test_hashmap_ordered_c,
                ],
                'timeout' : 180,
        },
        test_template + {
                'sources' : files('test-hostname-pick-word.c'),
                'type' : 'manual',
        },
        test_template + {
                'sources' : files('test-ipcrm.c'),
                'type' : 'unsafe',
        },
        test_template + {
                'sources' : files('test-kernel-image.c'),
        },
        test_template + {
                'sources' : files('test-kexec.c'),
                'link_with' : [libshared],
        },
        test_template + {
                'sources' : files('test-curl-util.c'),
                'conditions' : ['HAVE_LIBCURL'],
                'dependencies' : libcurl_cflags,
        },
        test_template + {
                'sources' : files('test-libcrypt-util.c'),
                'conditions' : ['HAVE_LIBCRYPT'],
                'timeout' : 120,
        },
        test_template + {
                'sources' : files('test-libmount.c'),
                'conditions' : ['HAVE_LIBMOUNT'],
                'dependencies' : libmount_cflags,
        },
        test_template + {
                'sources' : files('test-loopback.c'),
                'dependencies' : common_test_dependencies,
        },
        test_template + {
                'sources' : files('test-luo.c'),
                'type' : 'manual',
        },
        test_template + {
                'sources' : files('test-manifest-util.c'),
                'dependencies' : libopenssl_cflags,
        },
        test_template + {
                'sources' : files('test-math-util.c'),
                'dependencies' : libm,
        },
        test_template + {
                'sources' : files('test-mount-util.c'),
                'conditions' : ['HAVE_LIBMOUNT'],
                'dependencies' : libmount_cflags,
        },
        test_template + {
                'sources' : files('test-netlink-manual.c'),
                'dependencies' : libkmod_cflags,
                'conditions' : ['HAVE_KMOD'],
                'type' : 'manual',
        },
        test_template + {
                'sources' : files('test-nft-set.c'),
                'type' : 'manual',
        },
        test_template + {
                'sources' : files('test-nss-hosts.c'),
                'export' : files('nss-test-util.c'),
                'dependencies' : libseccomp_cflags,
                'conditions' : ['ENABLE_NSS'],
                'timeout' : 120,
        },
        test_template + {
                'sources' : files('test-nss-users.c'),
                'import' : ['test-nss-hosts'],
                'conditions' : ['ENABLE_NSS'],
        },
        test_template + {
                'sources' : files('test-pcre2-util.c'),
                'conditions' : ['HAVE_PCRE2'],
                'dependencies' : libpcre2_cflags,
        },
        test_template + {
                'sources' : files('test-pe-binary.c'),
                'export' : files('pe-test-util.c'),
                'dependencies' : libopenssl_cflags,
        },
        test_template + {
                'sources' : files('test-pe-writer.c'),
                'import' : ['test-pe-binary'],
                'dependencies' : libopenssl_cflags,
        },
        test_template + {
                'sources' : files('test-bootspec.c'),
                'import' : ['test-pe-binary'],
        },
        test_template + {
                'sources' : files('test-pkcs11-util.c'),
                'dependencies' : libp11kit_cflags,
        },
        test_template + {
                'sources' : files('test-pkcs7-util.c'),
                'dependencies' : libopenssl_cflags,
                'conditions' : ['HAVE_OPENSSL'],
        },
        test_template + {
                'sources' : files('test-pressure.c'),
                'timeout' : 180,
        },
        test_template + {
                'sources' : files('test-shift-uid.c'),
                'type' : 'manual',
        },
        test_template + {
                'sources' : files('test-qmp-client-qemu.c'),
                'import' : ['systemd-vmspawn'],
                'conditions' : ['ENABLE_VMSPAWN'],
        },
        test_template + {
                'sources' : files('test-ssh-util.c'),
                'dependencies' : libopenssl_cflags,
                'conditions' : ['HAVE_OPENSSL'],
        },
        test_template + {
                'sources' : files('test-random-util.c'),
                'timeout' : 120,
        },
        test_template + {
                'sources' : files('test-reread-partition-table-manual.c'),
                'type' : 'manual',
        },
        test_template + {
                'sources' : files('test-sbat.c'),
                'conditions' : ['ENABLE_BOOTLOADER'],
                'c_args' : '-Isrc/boot',
        },
        test_template + {
                'sources' : files('test-seccomp.c'),
                'dependencies' : libseccomp_cflags,
                'conditions' : ['HAVE_SECCOMP'],
        },
        test_template + {
                'sources' : files('test-selinux.c'),
                'dependencies' : libselinux_cflags,
        },
        test_template + {
                'sources' : files('test-sizeof.c'),
                'link_with' : [
                        libc_wrapper_static,
                        libbasic_static,
                ],
        },
        test_template + {
                'sources' : files('test-sleep.c'),
                'type' : 'manual',
        },
        test_template + {
                'sources' : files('test-tar-util.c'),
                'dependencies' : libarchive_cflags,
                'conditions' : ['HAVE_LIBARCHIVE'],
        },
        test_template + {
                'sources' : files('test-time-util.c'),
                'timeout' : 120,
        },
        test_template + {
                'sources' : files('test-tpm2.c'),
                'dependencies' : [
                        libfido2_cflags,
                        libopenssl_cflags,
                        tpm2_cflags,
                ],
                'timeout' : 120,
        },
        test_template + {
                'sources' : files('test-utmp.c'),
                'conditions' : ['ENABLE_UTMP'],
        },
        test_template + {
                'sources' : files('test-varlink-idl-machine.c'),
                'import' : ['systemd-machined'],
                'conditions' : ['ENABLE_MACHINED'],
        },
        test_template + {
                'sources' : files('test-varlink-idl-login.c'),
                'import' : ['systemd-logind'],
                'conditions' : ['ENABLE_LOGIND'],
        },
        test_template + {
                'sources' : files('test-watchdog.c'),
                'type' : 'unsafe',
        },

        # Symbol tests
        test_template + {
                'name' : 'test-libsystemd-sym',
                'sources' : [test_libsystemd_sym_c],
                'link_with' : libsystemd,
                'suite' : 'libsystemd',
        },
        test_template + {
                'name' : 'test-libudev-sym',
                'sources' : [test_libudev_sym_c],
                'include_directories' : libudev_includes,
                'c_args' : ['-Wno-deprecated-declarations'] + test_cflags,
                'link_with' : libudev,
                'suite' : 'libudev',
        },

        # Tests that link to libcore, i.e. tests for pid1 code.
        core_test_template + {
                'sources' : files('test-bpf-devices.c'),
                'dependencies' : common_test_dependencies,
        },
        core_test_template + {
                'sources' : files('test-bpf-firewall.c'),
                'dependencies' : [
                        common_test_dependencies,
                        libbpf_cflags,
                ],
                'bpf_programs' : ['cgroup-trivial'],
        },
        core_test_template + {
                'sources' : files('test-bpf-foreign-programs.c'),
                'dependencies' : libbpf_cflags,
                'bpf_programs' : ['cgroup-trivial'],
        },
        core_test_template + {
                'sources' : files('test-bpf-restrict-fs.c'),
                'dependencies' : [
                        common_test_dependencies,
                        libbpf_cflags,
                ],
        },
        core_test_template + {
                'sources' : files('test-bpf-restrict-fsaccess.c'),
                'dependencies' : [
                        common_test_dependencies,
                        libbpf_cflags,
                ],
                'bpf_programs' : ['restrict-fsaccess'],
                'type' : 'manual',
        },
        core_test_template + {
                'sources' : files('test-bpf-token.c'),
                'dependencies' : common_test_dependencies + libbpf_cflags,
                'conditions' : ['BPF_FRAMEWORK'],
                'type' : 'manual',
        },
        core_test_template + {
                'sources' : files('test-thp.c'),
                'dependencies' : common_test_dependencies,
                'type' : 'manual',
        },
        core_test_template + {
                'sources' : files('test-cgroup-cpu.c'),
        },
        core_test_template + {
                'sources' : files('test-cgroup-mask.c'),
                'dependencies' : common_test_dependencies,
        },
        core_test_template + {
                'sources' : files('test-chown-rec.c'),
        },
        core_test_template + {
                'sources' : files('test-core-unit.c'),
                'dependencies' : common_test_dependencies,
        },
        core_test_template + {
                'sources' : files('test-emergency-action.c'),
        },
        core_test_template + {
                'sources' : files('test-engine.c'),
                'dependencies' : common_test_dependencies,
        },
        core_test_template + {
                'sources' : files('test-exec-directory.c'),
        },
        core_test_template + {
                'sources' : files('test-execute.c'),
                'dependencies' : common_test_dependencies,
                'type' : meson.is_cross_build() ? 'manual' : '',
                'timeout' : 360,
        },
        core_test_template + {
                'sources' : files('test-install.c'),
                'type' : 'manual',
        },
        core_test_template + {
                'sources' : files('test-job-type.c'),
                'dependencies' : common_test_dependencies,
        },
        core_test_template + {
                'sources' : files('test-load-fragment.c'),
                'dependencies' : [
                        common_test_dependencies,
                        libpcre2_cflags,
                ],
        },
        core_test_template + {
                'sources' : files('test-loop-util.c'),
                'parallel' : false,
        },
        core_test_template + {
                'sources' : files('test-taint.c'),
        },
        core_test_template + {
                'sources' : files('test-namespace.c'),
                'dependencies' : libmount_cflags,
        },
        core_test_template + {
                'sources' : files('test-ns.c'),
                'dependencies' : common_test_dependencies,
                'type' : 'manual',
        },
        core_test_template + {
                'sources' : files('test-path.c'),
                'dependencies' : common_test_dependencies,
                'timeout' : 120,
        },
        core_test_template + {
                'sources' : files('test-sched-prio.c'),
                'dependencies' : common_test_dependencies,
        },
        core_test_template + {
                'sources' : files('test-socket-bind.c'),
                'conditions' : ['BPF_FRAMEWORK'],
        },
        core_test_template + {
                'sources' : files('test-tables.c'),
        },
        core_test_template + {
                'sources' : files('test-unit-name.c'),
                'dependencies' : common_test_dependencies,
        },
        core_test_template + {
                'sources' : files('test-unit-serialize.c'),
                'dependencies' : common_test_dependencies,
        },
        core_test_template + {
                'sources' : files('test-varlink-idl-job.c'),
        },
        core_test_template + {
                'sources' : files('test-varlink-idl-manager.c'),
        },
        core_test_template + {
                'sources' : files('test-varlink-idl-unit.c'),
        },
        core_test_template + {
                'sources' : files('test-watch-pid.c'),
                'dependencies' : common_test_dependencies,
        },

        # Tests from other directories that have link_with deps that were not defined earlier
        test_template + {
                'sources' : files('../libsystemd/sd-bus/test-bus-error.c'),
                'link_with' : [
                        libshared_static,
                        libsystemd_static,
                ],
        },
        test_template + {
                'sources' : files('../libsystemd/sd-device/test-sd-device-thread.c'),
                'link_with' : [
                        libc_wrapper_static,
                        libbasic_static,
                        libsystemd,
                ],
        },
        test_template + {
                'sources' : files('../libudev/test-udev-device-thread.c'),
                'link_with' : [
                        libc_wrapper_static,
                        libbasic_static,
                        libudev,
                ],
        },
        test_template + {
                'sources' : files('../libudev/test-libudev.c'),
                'link_with' : [
                        libshared,
                        libudev_basic,
                ],
        },
]

if static_libsystemd != 'false'
        executables += [
                test_template + {
                        'name' : 'test-libsystemd-static-sym',
                        'sources' : [test_libsystemd_sym_c],
                        'link_with' : install_libsystemd_static,
                        'build_by_default' : want_tests != 'false',
                        'install' : install_tests ? 'yes' : 'no',
                        'suite' : 'libsystemd',
                },
        ]
endif

if static_libudev != 'false'
        executables += [
                test_template + {
                        'name' : 'test-libudev-static-sym',
                        'sources' : [test_libudev_sym_c],
                        'include_directories' : libudev_includes,
                        'c_args' : ['-Wno-deprecated-declarations'] + test_cflags,
                        'link_with' : install_libudev_static,
                        'build_by_default' : want_tests != 'false',
                        'install' : install_tests ? 'yes' : 'no',
                        'suite' : 'libudev',
                },
        ]
endif

############################################################

if have_rust
        executables += [
                rust_test_template + {
                        'sources' : files('test-rust-shared.rs'),
                },
                rust_test_template + {
                        'sources' : files('test-cli-rust.rs'),
                        'type' : 'manual',
                },
        ]
endif
