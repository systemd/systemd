# SPDX-License-Identifier: LGPL-2.1-or-later

zshcompletiondir = get_option('zshcompletiondir')
if zshcompletiondir == 'no'
        subdir_done()
elif zshcompletiondir == ''
        zshcompletiondir = datadir / 'zsh/site-functions'
endif

custom_target(
        input : '_systemctl.in',
        output : '_systemctl',
        command : [jinja2_cmdline, '@INPUT@', '@OUTPUT@'],
        install : true,
        install_dir : zshcompletiondir)

if want_ukify
        custom_target(
                'ukify-zsh-completion',
                input : ukify,
                output : '_ukify',
                command : [python, '@INPUT@', 'completion', 'zsh'],
                capture : true,
                install : true,
                install_dir : zshcompletiondir)
endif

foreach item : [
        ['_bootctl',                  ''],
        ['_busctl',                   ''],
        ['_coredumpctl',              'ENABLE_COREDUMP'],
        ['_hostnamectl',              'ENABLE_HOSTNAMED'],
        ['_journalctl',               ''],
        ['_kernel-install',           'ENABLE_KERNEL_INSTALL'],
        ['_localectl',                'ENABLE_LOCALED'],
        ['_loginctl',                 'ENABLE_LOGIND'],
        ['_machinectl',               'ENABLE_MACHINED'],
        ['_networkctl',               'ENABLE_NETWORKD'],
        ['_oomctl',                   'ENABLE_OOMD'],
        ['_ptyctl',                   'ENABLE_PTYBROKER'],
        ['_resolvectl',               'ENABLE_RESOLVE'],
        ['_run0',                     ''],
        ['_sd_bus_address',           ''],
        ['_sd_hosts_or_user_at_host', ''],
        ['_sd_machines',              'ENABLE_MACHINED'],
        ['_sd_outputmodes',           ''],
        ['_sd_unit_files',            ''],
        ['_storagectl',               'ENABLE_STORAGE'],
        ['_systemd',                  ''],
        ['_systemd-analyze',          ''],
        ['_systemd-cryptenroll',      'HAVE_LIBCRYPTSETUP'],
        ['_systemd-delta',            ''],
        ['_systemd-dissect',          'HAVE_BLKID'],
        ['_systemd-hwdb',             'ENABLE_HWDB'],
        ['_systemd-id128',            ''],
        ['_systemd-inhibit',          'ENABLE_LOGIND'],
        ['_systemd-manifest',         ''],
        ['_systemd-nspawn',           ''],
        ['_systemd-path',             ''],
        ['_systemd-pty-forward',      ''],
        ['_systemd-repart',           'ENABLE_REPART'],
        ['_systemd-run',              ''],
        ['_systemd-sysinstall',       'ENABLE_SYSINSTALL'],
        ['_systemd-sysupdate',        'ENABLE_SYSUPDATE'],
        ['_systemd-tmpfiles',         'ENABLE_TMPFILES'],
        ['_systemd-vmspawn',          'ENABLE_VMSPAWN'],
        ['_systemd-vpick',            ''],
        ['_timedatectl',              'ENABLE_TIMEDATED'],
        ['_udevadm',                  ''],
        ['_updatectl',                'ENABLE_SYSUPDATED'],
        ['_userdbctl',                ''],
        ['_varlinkctl',               ''],
]

        if item[1] == '' or conf.get(item[1]) == 1
                install_data(item[0],
                             install_dir : zshcompletiondir)
        endif
endforeach
