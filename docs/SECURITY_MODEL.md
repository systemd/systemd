---
title: Security Model
category: Concepts
layout: default
SPDX-License-Identifier: LGPL-2.1-or-later
---

# Security Model

This document describes which security boundaries systemd enforces, which it does not, and where we
deliberately deviate from what one might expect from a traditional UNIX or Linux system.

It is written for developers working on systemd, for administrators and distributions deploying it, and for
anyone who considers reporting a vulnerability. The reporting process itself is described in
[Reporting of Security Vulnerabilities](/SECURITY).

This is a living document, and it is not complete. If something is not mentioned here, this does not imply
that it is, or is not, a security boundary.

## Terminology

* A **security boundary** separates parties with different privileges. If the less privileged side can do
  something to the more privileged side that it is not supposed to be able to do, this is a vulnerability.
* **Hardening** makes attacks more difficult, or reduces the impact of other bugs. We like hardening, and
  gladly accept patches for it, but a gap in it is an ordinary bug, not a vulnerability.
* **Safety** features protect users from accidents and mistakes, including their own. They are not designed
  to withstand somebody who actively tries to get around them.

Many security features of other projects, and quite a few traditional UNIX ones, are safety features or
hardening by these definitions. We try to be explicit about which is which.

## What We Trust

* **The kernel.** We rely on the kernel to enforce what it promises: process isolation, namespaces, file
  sealing, LSM hooks, robust parsing of partition tables, and so on. If it does not, the bug should be fixed
  in the kernel. We might add a work-around, but consider that hardening.
* **Root.** A process that runs as UID 0 with full capabilities in the initial user namespace is fully
  trusted. There's no boundary between root and PID 1, or between root and any of our services. The
  exceptions are the boundaries that are not enforced by the running system alone: the one between signed and
  unsigned code during boot, as enforced via [SecureBoot](#secureboot), the one between the
  [initrd](#the-initrd) and the host, and the one established by a [factory reset](#factory-reset). For
  example, root can write to the ESP, but if SecureBoot is on this must not be sufficient to get
  unauthenticated code executed in the firmware environment. (Root in a container with [user
  namespacing](#containers) is not root in this sense, and not trusted.)
* **Configuration.** Unit files, udev rules, `tmpfiles.d/`, `sysusers.d/` and similar drop-ins, generators and
  everything else in `/etc/`, `/run/` and `/usr/` that only root can write to is trusted, see
  [below](#trust-in-the-directory-hierarchy). Whoever can install a system unit file can run arbitrary code as
  root, that's what unit files are for. Programs which are invoked from configuration, for example from a udev
  rule, are responsible for processing their input safely.
* **The administrator's decisions.** If the administrator grants an unprivileged user access to a privileged
  resource, then we cannot take this back. For example, unprivileged users should not get
  [access to arbitrary FUSE file systems](/SECURITY#requirements-for-a-valid-report).

Consequently, a problem that can only be triggered by somebody who already has root privileges, or who can
convince the administrator to run an arbitrary command, does not cross a security boundary, unless it affects
one of the boundaries listed above as exceptions.

## Trust in the Directory Hierarchy

How much we trust files depends on where they are placed:

* **`/usr/` and `/etc/` are fully trusted.** They contain the OS, and its local configuration. Only root can
  write to them.
* **`/var/` is trusted**, i.e. system services may rely on the state they keep there. There are exceptions:
  * `/var/lib/machines/`, `/var/lib/portables/` and similar directories contain OS images and trees which
    might come from elsewhere, and have their own UID assignments. Access to the directories is restricted to
    root. Their contents are trusted enough to be mounted, but not to be run on the host without a sandbox,
    see [Images and File System Trees](#images-and-file-system-trees).
  * Directories owned by an unprivileged system user, such as the state, cache and log directories of a service
    using `User=` or `DynamicUser=`, are only as trusted as that user.
  * `/var/tmp/` is world-writable, see below.
* **`/run/` is trusted**, with the same exception for directories owned by unprivileged users, in particular
  `/run/user/$UID/`.
* **The ESP (`/efi/` or `/boot/`) and the XBOOTLDR partition are *not* trusted.** They use a file system
  without access control or authentication, and must be readable by the firmware. They can hence be modified
  offline, or from another OS installed on the same machine, regardless of whether the rest of the system is
  encrypted or authenticated. Anything read from there that is security relevant must be authenticated on
  *every* access, for example via SecureBoot signatures, signed dm-verity, or the authenticated encryption of
  credentials. That a file was validated earlier, or that we wrote it ourselves, is not sufficient. There are
  a few deliberate exceptions, see [UKI and Non-UKI Boots](#uki-and-non-uki-boots),
  [`loader.conf`](#loaderconf-and-the-boot-menu-are-not-trusted), [SecureBoot being
  off](#turning-secureboot-off-only-loosens-checks-and-never-tightens-them), [credentials encrypted with the
  null key](#credentials) and [addons trusted on first use](#addons-may-be-trusted-on-first-use).
* **`/home/` is generally not trusted.** Each home directory is trusted only by the user who owns it. The system
  and other users must not trust its contents: privileged code that accesses it must be prepared for
  symlinks, for files of unexpected types, and for changes made while it is looking.
* **`/tmp/`, `/var/tmp/` and `/dev/shm/` are not trusted**, since everybody can create files there. See
  [below](#tmp-and-vartmp).

This describes trust in a running system, where the kernel enforces access permissions. Whether `/usr/`,
`/etc/` and `/var/` are also protected against offline modification depends on whether they are placed on
authenticated storage.

## Boundaries We Enforce

* **Between unprivileged users and the system.** Unprivileged users shall not be able to acquire
  privileges they have not been granted, to tamper with system services, or to read data that is restricted to
  others, for example via the D-Bus, Varlink and other `AF_UNIX` interfaces our services provide.
* **Between users.** The same applies to users with distinct UIDs.
* **Between the host and containers with user namespacing.** See [below](#containers).
* **Between the host and virtual machines.** See [below](#virtual-machines).
* **Between the network and the system.** Data received from the network shall not result in code execution,
  or otherwise bypass the guarantees the relevant protocol makes.
* **Between services and the system**, to the extent this is configured with the sandboxing settings in
  [systemd.exec(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html).
* **Between signed and unsigned code during boot**, as described in
  [UEFI Components Security Posture](https://github.com/systemd/systemd/blob/main/src/boot/UEFI_SECURITY.md).
* **Between the system and whoever modifies its disks offline**, if set up accordingly. See
  [below](#offline-attacks).
* **Between the initrd and the host**, if configured accordingly. See [below](#the-initrd).
* **Between the time before and after a factory reset.** See [below](#factory-reset).

## Users and Processes

### The UID Is the Boundary, Not the Process or the Session

The primary security boundary between userspace processes on Linux is the UID. Two processes running under the
same UID have countless ways to interfere with each other: they can typically `ptrace()` each other, modify
each other's configuration, or replace programs in `$PATH`. We hence do not consider different sessions,
terminals or services of the same user isolated from each other, unless additional sandboxing is in effect.

This also applies when a user acquires privileges. If a user authenticates to start a privileged shell with
[`run0`](https://www.freedesktop.org/software/systemd/man/latest/run0.html), then other processes of the same
user might be able to interfere with it. Hence, if you run programs you do not trust under your user account,
do not use `run0`, `sudo` or similar tools from that same account: the untrusted programs might be able to
take control of the privileged shell. `run0` gives the privileged program a new *execution context* and a
pseudo TTY of its own, but the latter remains [connected to the terminal of the
caller](#pseudo-tty-connections-imply-mutual-trust-until-disconnected), and nothing protects it from
everything else running under the caller's UID. The pseudo TTY is only allocated if standard input, output and
error are all connected to a terminal, or if requested with `--pty`. Otherwise, for example in a shell
pipeline, the caller's file descriptors are passed directly to the privileged program. In that case there is
no connection that could be terminated, and the program retains access to them for as long as it runs.

### SUID/SGID Binaries Are a Boundary, but a Fragile One

Executing a set-user-ID or set-group-ID binary, or one with file capabilities, crosses a security boundary: the
program runs with privileges its caller does not have. It is a fragile boundary however. With IPC the
privileged side runs in a well-defined, clean execution context, and only has to validate the requests it
receives. A SUID binary on the other hand is invoked *within* an execution context which the unprivileged caller
controls: environment variables, command line, file descriptors, working directory, resource limits,
signal mask and dispositions, `umask`, controlling terminal, cgroup, namespaces, and more. The list grows
whenever the kernel adds another inherited process property. The program, and every library it loads, must
be prepared for all of them to be set maliciously.

**File capabilities ("fcaps") are just as bad as SUID binaries.** They are often suggested as the safer
alternative, since they grant individual capabilities only, instead of full root privileges. But the problem is
not primarily how many privileges are acquired, but that they are acquired within an execution context the
caller controls, and in this regard there's no difference. Moreover, many capabilities are sufficient to
acquire full root privileges anyway. Hence, do not convert SUID binaries to file capabilities; get rid of both.
The recommendations regarding SUID binaries below apply to binaries with file capabilities too.

We support systems that use SUID binaries or file capabilities, but discourage using them:

* systemd itself does not install any. Privileged functionality is provided by services via IPC, with polkit
  for authorization. Please follow the same model in your own programs. As replacement for `sudo` and `su` we
  provide [`run0`](https://www.freedesktop.org/software/systemd/man/latest/run0.html), which requests a new,
  clean execution context from the service manager.
* If SUID binaries are used, we consider them permitted below `/usr/` only, i.e. as part of the OS, installed by
  the OS vendor or package manager. There's no legitimate reason for them to exist in `/etc/`, `/var/`, `/run/`,
  `/home/`, `/tmp/`, the ESP or anywhere else (OS trees below `/var/lib/machines/` have their own `/usr/`, to
  which the same rule applies). This is a rule for how systems should be put together, and is not enforced
  automatically everywhere. We recommend enforcing it by mounting file systems that do not contain `/usr/` with
  the `nosuid` mount option. (Note that this also affects OS trees stored on them: SUID binaries in containers
  running from a directory below `/var/lib/machines/` will not work if `/var/` is mounted that way.)
* To get rid of the concept altogether, we recommend setting `NoNewPrivileges=yes` in
  [systemd-system.conf(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd-system.conf.html)
  **in the initrd already**. The kernel then ignores SUID/SGID bits and file capabilities for PID 1 and all
  its children. This cannot be undone, and remains in effect when PID 1 transitions to the host. Thus, both
  are already disabled before the first program from the root file system is executed, and no configuration
  on the host can turn them on again. Before you enable this, consider what else it affects:
  * General purpose distributions commonly still rely on SUID binaries, and will not function properly in this
    mode. This includes distributions running in containers, since these inherit the setting from the host.
  * polkit's authentication agents (including the one `run0` uses) traditionally invoke a SUID helper binary to
    authenticate users. Make sure polkit's socket-activated replacement `polkit-agent-helper.socket` is
    available and enabled, otherwise interactive authentication will fail.
  * MAC label transitions when executing programs are restricted:
    * With SELinux, domain transitions are only possible if the policy explicitly permits them with
      `nnp_transition`, or if the new domain is bounded by the old one. Otherwise, explicitly requested
      transitions (`SELinuxContext=`) fail. Automatic ones are skipped, and the program is executed in the
      domain of its caller instead, if the policy permits that (`execute_no_trans`), and fails to execute if
      not. Hence, if the policy is not prepared for this, services either run in the service manager's own
      domain, i.e. without their intended confinement, or do not start at all. Look for AVC denials in the
      logs.
    * With AppArmor, processes that are already confined cannot switch to a different profile, not even to a
      more restrictive one: execution fails. They can only stack additional profiles on top of those they were
      confined by when the restriction took effect. Transitions from unconfined processes remain possible.
    * With SMACK, executing a binary whose `SMACK64EXEC` label differs from the label of the caller fails, and
      the policy cannot permit it. Labels configured with `SmackProcessLabel=` can still be applied, since the
      service manager sets them before executing the program.
* If you cannot turn them off for the whole system, do so for individual services with `NoNewPrivileges=` in
  [systemd.exec(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html).
  `RestrictSUIDSGID=` prevents services from creating SUID/SGID files. It does not cover file capabilities. To
  prevent services from adding those to files, remove `CAP_SETFCAP` from their `CapabilityBoundingSet=`.
* Our shared libraries might be loaded into SUID programs, for example via NSS or PAM modules. If a caller
  can acquire privileges through them this is a vulnerability (for environment variables see
  [below](#environment-variables)). Our command line tools on the other hand are not designed to be made
  SUID, or to be invoked from SUID programs that do not sanitize the execution context first.

### Restricting Privileges to Specific Command Lines Is Not a Boundary

`sudo` and similar tools can be configured to permit users to invoke only specific commands with elevated
privileges, for example `systemctl status foo.service`. Note that such an allowlist does not just cover
programs, but whole command lines, i.e. **all arguments that make up the command line, in combination**: the
rule above permits neither `systemctl` in general, nor `systemctl status` with any other unit or any
additional switch. It hence assumes that this precise combination of program and arguments cannot be used to
gain any privileges beyond what it is supposed to do. **We think this model is flawed, and make no guarantees
about it**, regardless how narrowly the command line is specified.

A command line describes what a program is asked to do initially, but not everything it is able to do.
Programs start pagers, editors and other helpers, read configuration files and environment variables,
interact with the terminal, and ask other services to act on their behalf. They are typically written under
the assumption that whoever invokes them may do anything the program may do. New versions gain new
functionality, without considering whether somebody has listed a specific combination of arguments in a
configuration file somewhere. Our tools are no exception: they are written to be invoked by users with the
privileges these users already have, and are not designed to contain them.

We might make an effort to reduce the impact. For example, when we detect that we are invoked with elevated
privileges we run `less` with `$LESSSECURE` set, so that it does not permit running other commands. This is
best effort, and might be incomplete. **If a permitted invocation of one of our tools can be used to acquire
further privileges, this is not a vulnerability in systemd**, and we do not necessarily consider fixing it
worthwhile hardening either.

In other words: consider any user who may run one of our tools as root via `sudo` to be root. If you want to
permit users specific privileged operations only, use a mechanism where the privileged side is a service that
defines the operations and validates the requests, instead of handing out a privileged process:

* Use [polkit](#privileged-operations-and-polkit) rules to permit specific actions of our services. Note that
  some of them, such as managing units, are equivalent to root privileges too.
* Provide the operation as a service, with a fixed command line and execution context, and make it available
  via a socket unit whose access mode determines who may use it.

`sudo` rules that permit *everything*, for users who are supposed to have full privileges, are not affected by
this problem.

### Environment Variables

Our programs and libraries honour many environment variables, see [Known Environment
Variables](/ENVIRONMENT). Usually this is not a security problem, since whoever sets the environment of a
process may control it anyway. This is different if a process is invoked with more privileges than its
caller, i.e. for SUID/SGID binaries and those with file capabilities. Hence:

* **`secure_getenv()` is the default**, which ignores environment variables in this case. This applies to all
  our code, not just to what is expected to end up in SUID programs.
* **Environment variables that only affect presentation are the exception**, for example whether to use
  colors, emojis or hyperlinks in terminal output. They are not security sensitive, and we honour them with
  regular `getenv()`.
* The other exception is state that one component passes to another, rather than a setting, for example
  `$LISTEN_FDS`. See [Coding Style](/CODING_STYLE) for details.

**If our code honours any other environment variable in a SUID context, we consider this a vulnerability.
However, it is automatically one of low severity**, because we consider the SUID concept
[fragile](#suidsgid-binaries-are-a-boundary-but-a-fragile-one), and discourage its use.

Note that `secure_getenv()` only has an effect in the process that is executed with elevated privileges
directly. If that process then invokes other programs, as `sudo` does, these are regular processes, and it's
the responsibility of the invoking program to sanitize the environment it passes on. The same applies to
privileged services: they must not pass environment variables controlled by less privileged clients on to
privileged processes. If one of ours does, this is a regular vulnerability, and the above does not limit its
severity.

### Command Lines and Environment Blocks Are Not Suitable for Secrets

We generally do not consider either of them suitable for passing secrets such as passwords or keys to
processes:

* **The command line** of any process is by default visible to all local users via `/proc/<pid>/cmdline`, and
  hence in tools such as `ps`. It also regularly ends up in logs.
* **The environment block** is slightly less problematic, since `/proc/<pid>/environ` is only accessible to
  processes with the same UID, and to privileged ones. However, environment variables are inherited down the
  process tree by default, including across security boundaries, and hence easily leak to processes that
  should not see them.

Some of our tools accept secrets this way nonetheless, for example via `$PASSWORD` or `$PIN`. This exists
primarily for debugging and testing, and should not be used in production. That secrets passed this way can
be seen by others is not a vulnerability in our tools. Pass secrets via files with a restrictive access mode,
file descriptors, `AF_UNIX` sockets or [credentials](/CREDENTIALS) instead. See also
[below](#configuration-files-are-not-secret).

### Taking Away Access via Group Memberships Is Not Supported

The Linux kernel permits using group memberships and ACL entries not only to grant access, but also to take
it away: if the permission bits of a file grant less access to its group than to everybody else (for example
with an access mode of 0604), then members of the group are refused what all other users may do. The same can
be done with ACL entries for specific users or groups.

**We do not support such "negative" permissions on systems running systemd. Group memberships and ACL entries
may only be used to grant additional access.** Processes can lose their supplementary groups, or switch to
other UIDs and GIDs, for example in a user namespace. The restriction then no longer applies to them, and
they gain access. Our components make no attempt to prevent this, and that such a restriction can be
circumvented with their help is hence not a vulnerability. See [Negative Group and ACL
Permissions](/UIDS-GIDS#negative-group-and-acl-permissions).

### The `adm` and `wheel` Groups

Two traditional system groups give regular users access to privileged resources:

* **`adm` is about *read* access**: its members may look at privileged resources, in particular the [system
  logs](#logs), but not change them. It is intended for users who shall be able to monitor and debug a
  system, but not to administer it.
* **`wheel` also covers the ability to change things**: its members are the administrators of the system.
  **We consider membership in `wheel` effectively equivalent to having root privileges.** Typically, polkit
  and `sudo` are configured to accept members of this group as administrators, so that they can acquire root
  privileges easily, after authenticating with their own password at most. Hence, that a member of `wheel`
  can find another way to become root is generally not a vulnerability.

The separation between the two is somewhat vague. What precisely members of these groups may do is mostly
defined by distributions, administrators and other software, not by systemd: we only create the groups, and
give both of them read access to the logs. (Some distributions use another group in place of `wheel`, for
example `sudo`.) Also, privileged information may be useful to acquire further privileges, in particular if
programs log data they should not. Hence, only add users to `adm` you trust to some degree, and only add
users to `wheel` you'd also give the root password to.

That said, `adm` is *not* equivalent to root: if members of `adm` can change privileged resources or acquire
root privileges because of a bug in one of our components, this is a vulnerability.

### The User Database Is Accessible to Local Users

On UNIX the user database is readable by all *local* users, and we follow that model: the existence of a user,
and most properties of their user record, are not kept secret from other users of the same system. This applies
to records managed by `systemd-homed.service` too. It does not mean that this information is public in a wider
sense: we do not intend to make it available to anyone without local access, for example via the network.

What must be protected are authentication tokens and data closely associated with them. Our
[JSON User Records](/USER_RECORD) place this data in a separate `privileged` section, which is only shown to
root and to the user the record belongs to. At first sight this section looks like an equivalent of
`/etc/shadow`, but the line is drawn differently in two ways:

* Traditionally, `/etc/shadow` contains the hashed password, but *also* the time of the last password change,
  and the minimum and maximum password age, the warning and inactivity periods, and the account expiry. We do
  not consider the latter security sensitive: knowing them does not permit anybody to authenticate. Hence, the
  corresponding fields (`lastPasswordChangeUSec`, `passwordChangeMinUSec`, `passwordChangeMaxUSec`,
  `notAfterUSec`, …) are placed in the `regular` section, and are visible to all local users. The
  `privileged` section contains the hashed passwords, password hints, SSH authorized keys, and data for
  authenticating with security tokens and recovery keys.
* Traditionally, users cannot read their own `/etc/shadow` entry. We permit users to see the `privileged`
  section of their own record.

That we make information accessible to local users which some other tool restricts to root is hence not a
vulnerability in itself. The question is what somebody could *do* with the information.

### Signed User Records Define Who May Log In

The user records of
[`systemd-homed.service`](https://www.freedesktop.org/software/systemd/man/latest/systemd-homed.service.html)
are stored along with the home directory, which might be located on a removable medium, or be copied from
another system. They are hence under the control of whoever controls the medium. To make this safe **they are
cryptographically signed, and only accepted if the signature was made with a key the local system
recognizes.** The local system generates its own key, further ones may be added by the administrator, see
[JSON User Records](/USER_RECORD). If a record without a valid signature is accepted, or if a user can change
fields of their own record they are not permitted to change, this is a vulnerability.

However, note what this means:

* **Recognizing a signing key means trusting its owner fully.** The signature covers most of the record,
  including the group memberships. Whoever has the private key can thus define users that are members of
  `wheel` on all systems which recognize the key, and hence [acquire root
  privileges](#the-adm-and-wheel-groups) there. Only add keys of systems you trust as much as the local one.
* **The signature does not cover the contents of the home directory.** These remain
  [untrusted](#trust-in-the-directory-hierarchy). This includes the file system itself: with the LUKS storage
  mechanism, a user who has raw access to the medium, and knows the password, can place a maliciously
  prepared file system on it, which the kernel then parses. Hence, the signature also expresses that the user
  is trusted to some degree. Only accept records of users for whom this is the case.
* **The signature does not prove that a record is current.** Of the copies found on activation the newest one
  is used, but a system that has not seen a newer version cannot know that it exists. To take access away
  from a user do so on each system, or remove the key.

### Removing a User Does Not Reliably Revoke Access to Its UID

Removing a regular user from the user database prevents further logins, but is not a fully effective way
to take away access to the UID. Linux generally permits users to create SUID binaries owned by themselves. If
such a binary is left behind somewhere, then anybody who can execute it can regain access to the UID, for
example the same person via a different account. The same applies to groups and SGID binaries. Processes that
are still running, and file descriptors passed to other users, have a similar effect.

This matters most if the UID is assigned to somebody else later on, since they would then share it with whoever
kept access. Hence, avoid reusing UIDs of removed regular users. If access shall be taken away it is usually
better to lock the account, and keep the record, so that the UID remains allocated.

We try to reduce the problem:

* We try to limit the places regular users can write to, and mount some of them with `nosuid`.
* `systemd-logind.service` cleans up runtime objects when a user logs out fully: it removes the user's
  `$XDG_RUNTIME_DIR`, and, unless turned off via `RemoveIPC=` in
  [logind.conf(5)](https://www.freedesktop.org/software/systemd/man/latest/logind.conf.html), System V and POSIX
  IPC objects.

This is best effort only, and we do not consider it a security boundary: there might always be a place we do not
know about. That an object owned by a user survives logout or removal of the user is hence not a vulnerability.

This is different for the transient UIDs we recycle ourselves, i.e. those allocated via `DynamicUser=` and by
`systemd-nsresourced.service`. For these we restrict where files can be created (and in case of `DynamicUser=`
prohibit creating SUID/SGID files altogether), precisely because the UIDs are going to be reused. Ways around
these restrictions are vulnerabilities.

### Sessions and Seats Control Access to Devices

`systemd-logind.service` gives users access to the devices of a seat (display, input, audio, cameras, and so
on) while they have a session in the foreground, and takes it away when somebody else's session is switched
to. **We do consider this a security boundary between the users of a seat: a user whose session is in the
background shall not be able to acquire access to the devices.** For example, they must not be able to read
what the user in the foreground types.

How reliable this is for access that was acquired *earlier* depends on how the device is accessed:

* **Devices acquired via `systemd-logind` are revoked.** This is what display servers do, with the
  `TakeDevice()` method call. For input devices the file descriptor becomes unusable when the session goes to
  the background, and for graphics devices the control over the display is taken away. If this does not work,
  this is a vulnerability.
  * **On Linux 6.12 and newer this covers all input devices**, i.e. both `evdev` and `hidraw` devices. There
    are no known gaps.
  * **On older kernels there is a known gap: `hidraw` devices cannot be revoked**, since the kernel lacks the
    `HIDIOCREVOKE` ioctl. `systemd-logind` logs a warning in this case, and a file descriptor acquired
    earlier remains usable in the background. This is a limitation of these kernels, and not a vulnerability
    in systemd. Regular `evdev` input devices are not affected: all kernels we support implement
    `EVIOCREVOKE`.
* **Devices opened directly are not.** For many other devices, for example for audio and cameras, the user in
  the foreground is granted access to the device node via an ACL (i.e. those with the `uaccess` udev tag).
  The ACL is updated when the session changes, but this only affects whether the device can be opened. The
  kernel provides no generic way to revoke file descriptors that are already open. **A program that opened a
  camera or microphone while its session was in the foreground might hence be able to continue using it in
  the background.** This is a known limitation, and not a vulnerability.

Moreover:

* This is a boundary between *users*. As [described
  above](#the-uid-is-the-boundary-not-the-process-or-the-session), multiple sessions of the same user are not
  isolated from each other.
* Locking a session is the job of the desktop environment. `systemd-logind` only passes the requests along,
  and does not take access away from locked sessions. The "locked" state it reports is a hint.
* Users can switch away from their session, but cannot assume that what they see afterwards is a genuine
  login prompt: a program in another session might imitate it.

### Changing Passwords

Asking for the current password before a user changes their own password is a safety feature, not a security
feature. It protects users from accidents, and from passers-by who find a terminal unlocked. It does not
protect from an attacker who can execute code under the user's UID, since they already have access to
everything the user has access to, and can simply wait until the user enters the password the next time.

(For encrypted home directories managed by `systemd-homed.service` the old credentials are needed for a
technical reason too: without them the encryption key cannot be unlocked and re-encrypted with the new ones.)

Changing the password of *another* user on the other hand crosses a boundary, and requires privileges.

## Logs

Access to the journal is controlled via the access modes and ACLs of the journal files, i.e. per file, not
per log message:

* **Members of the `systemd-journal`, `wheel` and `adm` groups may read all system logs**, regardless of
  where they come from: system services, the kernel, the initrd, other users and so on. (See
  [above](#the-adm-and-wheel-groups) for the latter two. Their access can be turned off at build time.) We do
  not hide individual messages from them. That they can see a specific message is not a vulnerability.
* **Regular users may read their own logs**, i.e. the messages generated by processes running under their
  UID. For this purpose `systemd-journald` maintains a separate journal file for each of them, by default.
  This is not available if the journal is only stored in `/run/`, or if turned off with `SplitMode=`. In
  these cases users have no access to their own logs, instead of access to everything.
* **All other access is refused.** If a user can read log messages of the system or of other users without
  being a member of one of these groups, this is a vulnerability.

**The kernel log has different access rules, depending on how it is accessed.** `systemd-journald` reads the
messages of the kernel, and stores them in the system journal. When accessed there, for example with
`journalctl -k`, the rules above apply. `dmesg` on the other hand reads the log buffer of the kernel
directly, and the kernel enforces its own rules: if the `kernel.dmesg_restrict` sysctl is on, `CAP_SYSLOG` is
required, i.e. being a member of `wheel` or `adm` is not sufficient. If it is off, all local users have
access, i.e. also those who may not read the system journal.

This difference is intended: the sysctl controls access to the log buffer, not to copies of the messages.
That members of these groups can read kernel messages in the journal that `dmesg` refuses to show them is
hence not a vulnerability. If you do not want this, do not add users to these groups.

**The `authpriv` syslog facility has no special meaning to us.** Traditionally, syslog implementations write
messages of this facility to a separate file with a stricter access mode (e.g. `/var/log/secure`), as they
might contain sensitive information. We do not do this: the facility is stored as metadata of the message,
and can be used for filtering, but has no effect on who may read it. The same applies to all other
facilities, and to log levels (except that messages of level `emerg` are also shown to all logged in users by
default, see `ForwardToWall=`). That members of the groups above can read `authpriv` messages is hence not a
vulnerability. Programs must not rely on the facility to protect what they log.

**Programs must not log security sensitive data**, such as passwords, keys or access tokens, regardless of
facility and log level. Logs are readable by a potentially large group of people, are kept for a long time,
and are often forwarded to other systems or attached to bug reports. **If a program logs such data anyway,
this is a vulnerability in that program, not in how we process, store or give access to its log messages.**
`systemd-journald` cannot know which messages are sensitive, and makes no attempt to detect or filter them.
This also applies to what services write to standard output and standard error, which is connected to the
journal by default. The same rule applies to our own components: if one of them logs such data, this is a
vulnerability in that component.

### Trusted and Untrusted Journal Fields

All local users can write log messages, hence what clients send is not trustworthy. Whether a [journal
field](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html) can be trusted is
indicated by its name:

* **Fields prefixed with an underscore are trusted**, for example `_UID=`, `_PID=` or `_SYSTEMD_UNIT=`. They
  are added by `systemd-journald` itself, and are ignored if clients try to set them. If an unprivileged
  client can fake them, this is a vulnerability.
* **All other fields are not trusted**, for example `MESSAGE=`, `PRIORITY=`, `SYSLOG_IDENTIFIER=` or `UNIT=`.
  They are supplied by the client, and may contain anything. Programs that make decisions based on them must
  also check trusted fields, to verify who sent the message.

"Trusted" means that the information comes from the kernel or `systemd-journald`, not that the process has no
influence on it. For example, a process may change its own name and command line, as reported in `_COMM=` and
`_CMDLINE=`. Do not use these to identify a program for security purposes. Moreover, sufficiently privileged
processes can send different credentials along with their messages, and for journals received from other
systems the fields are only as trustworthy as the system that sent them.

**Not all trusted fields can be acquired without races.** The kernel attaches only a few properties of the
sender to each message, i.e. PID, UID, GID and the SELinux label. `systemd-journald` has to look up
everything else, such as the command line, the capabilities or the cgroup (and thus the unit), in `/proc/`
when it processes the message, which is slightly later. In the meantime the process might have changed these
properties, or might have exited already. In addition, this information is cached for a short time, since
acquiring it for every message is expensive. The cache also helps to associate messages of processes that
exit right after logging. **These fields might hence not precisely reflect the state at the time the message
was generated**, but be slightly older or newer.

We try to minimize this time window, for example by refreshing cached data regularly, and by using pidfds to
avoid mixing up processes if PIDs are reused. But we can only do this within the bounds of what the Linux
kernel permits. **Inaccuracies within this window are hence a known limitation, not a vulnerability.** If the
window can be extended substantially, or if data is attributed to a wrong process even though the kernel
provides the means to avoid this, we want to know about it.

## Core Dumps

`systemd-coredump` collects the memory of crashed processes. **Core dumps must be considered as sensitive as
the most sensitive data the process had access to**, for example passwords, keys, and the contents of files.

* **Core dumps are accessible to root, and, under strict conditions, to the user the process belonged to.**
  The latter is only the case if the user had full access to the process anyway: the process must not have
  acquired or changed privileges, for example by executing a SUID binary, the kernel must consider it
  dumpable, and the UID must belong to a regular user, i.e. must neither be a system user, nor transiently
  assigned. If any of this cannot be determined, access is refused. **If an unprivileged user can read a core
  dump in any other case, this is a vulnerability.** The same applies to its metadata, except for users who
  may read the system logs, see the next item.
* **The metadata is less protected.** It is written to the journal, and includes the stack trace, but also
  the command line and the environment block of the process. [Everybody who may read the system logs](#logs)
  can hence see it. This is another reason why neither is [suitable for
  secrets](#command-lines-and-environment-blocks-are-not-suitable-for-secrets). (With `Storage=journal` this
  also applies to the core dump itself.)
* **Core dumps are untrusted input.** Their contents are controlled by the crashed process. We hence parse
  them with reduced privileges. If a crafted process or core dump can be used to acquire privileges, or to
  access data of others, this is a vulnerability.
* **Core dumps of containers are preferably processed inside of them**, see `CoredumpReceive=` in
  [systemd.resource-control(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html).
  `EnterNamespace=` in
  [coredump.conf(5)](https://www.freedesktop.org/software/systemd/man/latest/coredump.conf.html) makes the
  host access the files of the container instead, and is off by default for security reasons.

Services that process particularly sensitive data should turn core dumps off, with `LimitCORE=0` or
`PR_SET_DUMPABLE`. To turn off storing them system-wide use `Storage=none`.

## Terminals

Various components of systemd inform the terminal they are connected to about the current execution context, via
the ANSI sequence defined in
[UAPI.15 OSC 3008: Hierarchical Context Signalling](https://uapi-group.org/specifications/specs/osc_context/).
This covers the boot, login sessions, services, containers, virtual machines, privilege changes via `run0`, as
well as shells and the commands invoked from them. The information includes user and host names, the machine and
boot IDs, PIDs, the current working directory, and the names of units, containers and virtual machines.

We do not consider this an information leak. We assume that whoever has access to a terminal connected to the
system is entitled to this context information too. This applies to everything that sits between the system
and the user: terminal emulators, SSH clients, serial consoles and whatever is connected to their other end, and
recordings of terminal sessions. It also applies to the machine ID, which should otherwise not be exposed to
untrusted parties. If you connect a terminal to somebody who shall not see this information, turn the
sequences off, or filter them.

In the other direction, context information is not authenticated: any program that can write to a terminal can
generate the same sequences. Terminals may use it to help the user, but must not base security decisions
on it.

### Pseudo TTY Connections Imply Mutual Trust Until Disconnected

Various tools connect the terminal they are invoked on to a pseudo TTY in a differently privileged scope, for
example [`run0`](https://www.freedesktop.org/software/systemd/man/latest/run0.html), [`machinectl login` and
`machinectl shell`](https://www.freedesktop.org/software/systemd/man/latest/machinectl.html),
[`systemd-nspawn`](https://www.freedesktop.org/software/systemd/man/latest/systemd-nspawn.html) or
[`systemd-vmspawn`](https://www.freedesktop.org/software/systemd/man/latest/systemd-vmspawn.html). The
connection may go either way: to a more privileged scope, or to a less privileged one.

* **While the connection is established, both sides trust each other sufficiently.** We assume that terminal
  sequences may safely be propagated from the subordinate pseudo TTY to the terminal the connection was made
  from. The other side may hence change the title, colors and modes of the terminal, and send it queries,
  whose replies arrive as input. Conversely, the originating terminal controls all input the other side sees.
  None of this is a vulnerability. If you do not trust the other side that far, do not connect your terminal
  to it.
* **Once the connection is terminated, this trust ends.** Both sides must then drop all state about each
  other, and neither may retain any control over the other. Specifically, all queues must be emptied, so that
  no input or output intended for one side is later processed by the other, and all state of the terminal
  must be reset. If one side can still influence the other after the disconnect, this is a vulnerability.
* **The user can force a disconnect at any time**, by pressing Ctrl-] three times within one second (unless
  this has been turned off locally via `$SYSTEMD_PTYFWD_ALLOW_HOTKEYS`). This is processed on the originating
  side, and hence does not require any cooperation of the other side. The exception is
  `systemd-vmspawn --console=native`, which passes all input on to QEMU unmodified, including this key
  sequence.

If such connections are nested, for example if `run0` is invoked inside a container that was itself entered
with `machinectl shell`, the key sequence only has an effect on the first connection of the chain, i.e. the
one closest to the user. As all further connections are made through that one, this cuts the user's terminal
off from all of them. It is not possible to terminate only an inner connection this way.

## Privileged Operations and polkit

Many of our services permit unprivileged clients to request privileged operations, and use polkit to decide
whether to permit this. That a client cannot get around this check is a security boundary. However:

* **Authorization covers the operation, not every detail of it.** The authentication prompt cannot reasonably
  describe all parameters of a request. Whoever authorizes a client to manage system units permits it to
  start arbitrary code as root. Whoever authorizes a client to attach portable service images permits it to
  install the services in them. Where it is useful to distinguish we define separate polkit actions, and pass
  details along, but the latter are primarily informational.
* **Authenticating as administrator is equivalent to being root.** Actions that require `auth_admin` are
  reserved to somebody who has full privileges anyway. Do not authenticate for requests by programs you do not
  trust.
* **Local policy is local policy.** If the administrator or distribution installs polkit rules that are more
  permissive than our defaults, then the consequences are intended. Similarly, members of the `empower` group
  are authorized for all actions, by design.
* **Not everything needs authorization.** Methods that return information all local users may see are
  usually not restricted. A missing check is only a vulnerability if the operation gives the client
  something it should not have. Two interfaces to the same functionality that differ in their checks
  might be a bug, but not necessarily a security one.

## Images and File System Trees

### `/var/lib/machines/` Separates UID Worlds

The numeric UIDs and GIDs that own the files in an OS tree only have a meaning in combination with the user
database of that same OS. Each tree below `/var/lib/machines/` carries its own user database, which is
disconnected from the one of the host: UID 1000 might be assigned to one person on the host, and to an entirely
different one, or to a system service, in the OS tree. The kernel doesn't know about this, it only compares
numbers.

The directory is hence the boundary between different worlds of UID assignments, and its access mode of 0700 is
what enforces it: it cuts off all unprivileged users of the host from the hierarchy below. This is an essential
part of our security model, since otherwise:

* Users of the host could access files of the subordinate systems, just because their UID or GID happens to
  match the owner of the files.
* Users of the host could invoke SUID/SGID binaries contained in the trees. These are possibly outdated
  or malicious, but would acquire privileges on the *host*.
* Conversely, code running in a subordinate system could place such binaries, or device nodes, in its own tree,
  and have a cooperating unprivileged user on the host make use of them.

The same applies to `/var/lib/portables/`, and to any other place where OS trees or images are stored. If you
place them elsewhere, make sure that a parent directory is protected the same way. Do not relax the access
mode of these directories. Problems that only occur if this protection is missing are not vulnerabilities in
systemd.

Shifting the ownership of a tree to a different UID range does not make the access mode redundant. In
particular, if a tree is owned by the foreign UID range then the access mode is essential, because all users
have full access to that range. Such trees must always be placed below a directory with mode 0700 owned by the
only user who shall have access, see [Users, Groups, UIDs and GIDs on systemd Systems](/UIDS-GIDS).

### The Image Policy Decides Which Images Are Trusted

Portable services, system extensions and configuration extensions run code on the host, or change its
configuration. Whether a disk image may be used for this is decided by an image policy, see
[systemd.image-policy(7)](https://www.freedesktop.org/software/systemd/man/latest/systemd.image-policy.html).
The policy defines the protection each partition of the image must have, for example that it must be
protected by dm-verity with a signature by a recognized key. There's always a policy in effect: if none is
configured explicitly, a built-in default applies.

What installing an image means for trust hence depends on the policy:

* **If the policy permits unprotected images, installing an image means trusting it.** Nothing but the decision
  to install the image establishes that it is trustworthy, hence only install images you trust. The default
  policies are generally of this kind. (Extension images the initrd picks up from the ESP are an exception:
  they must be signed by default.)
* **If the policy requires signed images, installing an image does *not* mean trusting it.** Trust is
  established by the signature. An image without a valid one is refused when it is about to be used, even if an
  administrator placed it in the right directory. That an image cannot get around the policy is a
  security boundary.

Note that LUKS encryption makes it harder to tamper with an image, but does not by itself establish that the
image is authentic, see [below](#boot-disk-encryption-and-tpm). Moreover, image policies apply to disk images
only. OS trees in plain directories carry no such protection, hence installing them always means trusting
them.

The security profiles for [Portable Services](/PORTABLE_SERVICES) are independent of this: they limit what a
service can do at runtime, but are not intended to make running a malicious image safe.

### Unprivileged Users May Mount Images, if They Are Trusted

The kernel does not permit unprivileged users to mount disk images, for good reason: **file system
implementations are generally not robust against maliciously prepared file systems.**
`systemd-mountfsd.service` makes it possible nonetheless, but only if there is reason to trust the image:

* It carries a dm-verity signature made with a key the system recognizes, *or*
* the client authenticates as administrator, *or*
* it is located in one of the directories for images, such as `/var/lib/machines/`, **if this has been
  enabled**. This is off by default, and can be turned on by the distribution at build time, with the
  `default-mountfsd-trusted-directories` option.

If an unprivileged user can make `systemd-mountfsd` mount a file system from an image for which none of this
is the case, this is a vulnerability.

**If the last option is enabled, placing an image in one of these directories is a statement of trust, but a
limited one.** The administrator vouches that the image may be parsed by the kernel. This does not mean that
its contents are trusted, too: they should still be run in a container with [user namespacing](#containers),
or a virtual machine. Do not place images there you have reason to believe are malicious.

`systemd-mountfsd` parses the partition table of images before this is established. As mentioned
[above](#what-we-trust), we rely on the kernel to be robust in this regard.

**Directory trees can be mounted this way too, with different rules.** No file system has to be parsed for
this, hence the question is not whether the contents are trusted, but whether the client may access them.
This is the case if the directory is owned by the client, or if it is owned by the foreign UID range and
placed below a directory owned by the client (on the same mount). For all other directories, including those
owned by root, the client must authenticate as administrator. If an unprivileged user can get around this,
this is a vulnerability.

`systemd-nsresourced.service` complements this: it assigns a [transient UID
range](#removing-a-user-does-not-reliably-revoke-access-to-its-uid) to user namespaces of unprivileged users.
Mounts requested for such a user namespace are tied to it, so that SUID binaries in an image acquire
privileges within it at most. The security boundary is that users can neither access UID ranges they have not
been assigned, nor leave files owned by a transient range behind.

### `--root=` and `--image=` Are Not Sandboxes

Several of our tools, for example `systemd-tmpfiles`, `systemd-sysusers`, `systemd-firstboot` and `systemctl`,
support `--root=` and `--image=` switches to operate on an OS tree other than the host's. These are for
provisioning trusted trees. We try to resolve paths, including symlinks, relative to the specified root, since
that's the correct behaviour, but do not guarantee that a maliciously prepared tree cannot affect files
outside of it. To operate on a tree you do not trust, run the tool in a sandbox.

## Containers

* **Only user namespacing makes containers a boundary.** Without it, `systemd-nspawn` containers separate
  things, but do not contain malicious code. If `--private-users=no` or `--private-users=identity` is used the
  payload must be trusted. `systemd-nspawn@.service` turns on user namespacing by default, direct invocations of
  `systemd-nspawn` by root do not.
* **`.nspawn` files next to an image are less trusted** than those in `/etc/systemd/nspawn/`, and settings in
  them that extend privileges or grant access to host resources are ignored. Command line switches and
  settings files in `/etc/` are trusted. If they mount a host directory into a container then the container
  gets access to it, as requested.
* **UID ranges need a single manager.** `systemd-nsresourced.service` assigns transient UID ranges to
  containers. It does not take `/etc/subuid` and `/etc/subgid` into account. Do not configure overlapping
  ranges, see [Users, Groups, UIDs and GIDs on systemd Systems](/UIDS-GIDS).
* **The terminal is an exception to the boundary.** If you connect your terminal to a container, its
  payload may send arbitrary sequences to it, regardless of user namespacing, see
  [below](#pseudo-tty-connections-imply-mutual-trust-until-disconnected). Do not do this with payloads you do
  not trust. `--console=passive` avoids it, see
  [systemd-nspawn(1)](https://www.freedesktop.org/software/systemd/man/latest/systemd-nspawn.html).

## Virtual Machines

**The boundary between a virtual machine and its host is one-sided.** The host controls the virtual machine,
and is trusted by it (except in case of [confidential computing](#confidential-computing)). The virtual
machine on the other hand is not trusted by the host: code running in it, including its kernel, shall not be
able to acquire access to anything on the host it has not been given access to.

* **The isolation itself is provided by the hypervisor**, i.e. typically by KVM and QEMU, not by us. Problems
  in them should be reported to these projects. What we are responsible for is how
  [systemd-vmspawn(1)](https://www.freedesktop.org/software/systemd/man/latest/systemd-vmspawn.html) sets
  them up, and that we process data that comes from the virtual machine safely, such as readiness
  notifications or forwarded journal messages. None of it is trusted.
* **What is passed into the virtual machine is accessible to it.** This applies to directories shared via
  `--bind=`, to drives, and to credentials. Note that `--bind-user=` passes the hashed password of the user
  too.
* **Run virtual machines without privileges.** `systemd-vmspawn` invokes the hypervisor with the privileges
  it is itself called with. If the hypervisor has a vulnerability then this determines what an attacker
  gains. Hence, preferably invoke it as a regular user.
* **`AF_VSOCK` addresses are not authentication.** By default, any local user of the host may connect to the
  `AF_VSOCK` sockets of any virtual machine running on it, and virtual machines may connect to those of the
  host. The CID identifies a virtual machine, but does not say which user or program is talking, and it is
  not a secret. Services listening on `AF_VSOCK` must hence authenticate their clients like on any other
  network.
* **SSH via `AF_VSOCK` is as secure as SSH.** In virtual machines
  [systemd-ssh-generator(8)](https://www.freedesktop.org/software/systemd/man/latest/systemd-ssh-generator.html)
  by default makes the SSH server available via `AF_VSOCK`, if one is installed. This makes it reachable for
  all users of the host, but does not give them access: the regular authentication of SSH applies. It can be
  turned off with `systemd.ssh_auto=no` on the kernel command line. If you can log in this way without valid
  SSH credentials, this is a vulnerability.
* For connecting your terminal to a virtual machine the same applies [as for
  containers](#pseudo-tty-connections-imply-mutual-trust-until-disconnected).

## Control Group Delegation

The cgroup tree is managed by the service manager. Parts of it can be handed over to somebody less privileged,
for example to a container payload or to a per-user service manager. This is called *delegation*, and is
described in detail in [Control Group APIs and Delegation](/CGROUP_DELEGATION). The boundary between the
service manager and the delegatee works like this:

* **Delegation must be enabled explicitly, on a leaf of the service manager's tree.** Delegation is only safe,
  and only a security boundary, if it is requested with `Delegate=` for a service or scope unit. It is not
  available for slice units, since these are inner nodes in which the service manager itself creates cgroups.
  Giving somebody write access to a cgroup in any other way, for example by changing its ownership manually, is
  not supported, and we make no security guarantees if this is done.
* **The delegated cgroup itself remains the property of the service manager.** Almost all attributes of the
  cgroup delegation is enabled on, in particular the resource limits, are controlled by the service manager, and
  the delegatee must not be able to change them. Otherwise, it could lift the limits imposed on it. The only
  exceptions are a few attributes needed to make use of the delegation, such as `cgroup.procs` and
  `cgroup.subtree_control`, or which only affect the delegatee itself, such as `memory.reclaim`.
* **Only the cgroups below are fully owned by the delegatee.** It may create and remove them, move its processes
  between them, and change all their attributes. This is safe because the hierarchy is enforced by the kernel:
  whatever is configured further down, the limits set on the delegated cgroup and its parents
  continue to apply to the sub-tree as a whole. The service manager does not manage these cgroups, and any
  privileged code that looks at them must treat their names, attributes and extended attributes as untrusted.

A delegatee that can change attributes of the delegated cgroup it should not have access to, or that can move
processes into or out of its sub-tree without having the privileges to do so, crosses a security boundary. This
assumes that the delegatee is unprivileged, or confined in user and cgroup namespaces: for code running as root
in the initial user namespace, delegation is merely a convention that keeps multiple managers from getting into
each other's way.

## Configuration Files Are Not Secret

We do not consider our configuration files sensitive. This applies to unit files, `.network` files and all
others, including their drop-ins. They are supposed to be readable by all local users, and we make no attempt
to keep their contents secret. **That local users can acquire the contents of configuration files is hence
not a vulnerability.**

Unit files are a prominent example: making them inaccessible to other users via their access mode is
effectively useless, since the settings they contain, such as the command lines and environment variables of
a service, can usually be queried by any local user via D-Bus or Varlink IPC, without restrictions. The
service manager logs a warning if it encounters such a unit file.

**Key material, passwords and other secrets must always be stored separately from the configuration, with
tighter access controls.** The configuration should only reference them:

* In unit files, do not place secrets in `Environment=`, on command lines, or in `SetCredential=`. Pass them
  to services as [credentials](/CREDENTIALS) instead, via `LoadCredential=` or `LoadCredentialEncrypted=`.
  The only form in which a secret may be embedded in the unit file itself is an encrypted one, via
  `SetCredentialEncrypted=`. See
  [systemd.exec(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html) for details.
* In `.netdev` files, use `PrivateKeyFile=`, `PresharedKeyFile=` and `KeyFile=`, or reference a credential.
  The settings that accept such keys literally, for example `PrivateKey=`, should be avoided. See
  [systemd.netdev(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.netdev.html) for
  details.

The files the secrets are stored in must of course not be accessible to unprivileged users. If one of our
components discloses the secrets it read from there to somebody who should not have access, this is a
vulnerability.

## Credentials

[System and Service Credentials](/CREDENTIALS) are our preferred mechanism for passing secrets, and
parameters in general, to systems and services. There are two distinct protections, one at runtime and one
for storage.

**At runtime, credentials are protected by access control.** The credentials of a service are only accessible
to the user the service runs as, and to root. If any other unprivileged user can read them, this is a
vulnerability. However, as [the UID is the
boundary](#the-uid-is-the-boundary-not-the-process-or-the-session), services that share a user are not
reliably protected from each other. Hence, run services that process secrets under a user of their own, for
example with `DynamicUser=`. System credentials, i.e. those passed to the system as a whole, are accessible
to root only, and are passed on to those services that ask for them.

**In storage, credentials can be protected by encryption**, with
[systemd-creds(1)](https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html). This provides
confidentiality *and* authenticity, which is why encrypted credentials may be placed in locations that are
not trusted, such as the ESP. What this is worth depends on the key:

* **The TPM key** binds a credential to the local TPM. By default no literal PCR values are covered, i.e. any
  OS that is booted on the same machine might be able to decrypt it. (If a public key for signed PCR policies
  is installed, the credential is bound to PCR 11 with it, see
  [below](#pcr-11-is-only-meaningful-together-with-pcr-4) for the limits of this.)
* **The host key** is stored in `/var/lib/systemd/`, and is only as protected as this directory. If the file
  system is not encrypted, whoever can access the disk can decrypt all credentials bound to this key only.
* **The null key** is well-known, and provides neither confidentiality nor authenticity. It exists for
  systems that lack a TPM. By default credentials encrypted with it are accepted if there is no TPM, or if
  [SecureBoot is off](#turning-secureboot-off-only-loosens-checks-and-never-tightens-them). If they are
  accepted on a system with a TPM and with SecureBoot on, without this having been permitted via
  `systemd.credentials_boot_policy=`, this is a vulnerability. There's one exception: the copy of the
  `systemd-pcrlock` policy that is placed in the ESP, so that the root file system can be unlocked with it, is
  always accepted with the null key. It does not need to be authenticated, since it is the TPM that enforces
  the policy, via an NV index: a manipulated copy can make unlocking fail, but not succeed.

**The encryption covers the name of the credential, but not that it is current.** An encrypted credential
cannot be renamed, unless it was generated without a name, i.e. it cannot be passed off as a different one.
If it can, this is a vulnerability. An older version of the *same* credential on the other hand remains
valid. Use `--not-after=` to limit its lifetime, but note that this relies on the system clock.

**Unprivileged users may only encrypt and decrypt credentials scoped to themselves.** A credential encrypted
for one user cannot be decrypted by another one. Both encrypting and decrypting system credentials requires
privileges: whoever can encrypt them can make services believe that the contents are authentic.

## Service Sandboxing

The sandboxing settings for services limit the damage a compromised service can do. **Their goal is to reduce
the attack surface, sometimes drastically, but not to remove it altogether.**

**The focus is always on using these settings in combination, not in separation.** Most of them do not
protect much when used on their own, as they can typically be circumvented somehow: what one setting
prohibits can often be achieved in a different way, which only another setting closes. For example,
`ProtectSystem=` alone is of little use for a service that retains the privileges to change its mounts. That
an individual setting can be circumvented if the others are not used is hence expected, and not a
vulnerability.

Specifically, the following constraints apply:

* Many of them are gracefully turned off if the kernel or the environment doesn't support them.
* Many of them can be undone by a service that runs as root and retains sufficient capabilities. They become
  a robust boundary only in combination with an unprivileged user (`User=`, `DynamicUser=`) and a minimal set
  of capabilities.
* Settings that make the file system read-only or inaccessible do not cover IPC. A service that can connect to
  an `AF_UNIX` socket can ask the other side to act on its behalf.

If a setting does not do what is documented, then this is a bug, and might be a vulnerability if services
relied on it. Otherwise, options that turn out to be less strict than they could be are candidates for
hardening.

## Mandatory Access Control (SELinux, AppArmor, …)

Systems may use a Mandatory Access Control (MAC) system such as SELinux, AppArmor or SMACK in addition. We
support them: for example, we load their policies at boot, label the files we create, run services in the
configured context, and consult the SELinux policy when clients ask the service manager to do something.

However, **we do not consider MACs a requirement for the security of the system.** Many systems do not use
one, or use one in permissive mode, and we do not control the policies, which are typically maintained by
distributions. Hence:

* **All boundaries defined in this document must hold without any MAC.** They have to be implemented with the
  mechanisms described here, i.e. UIDs, access modes, capabilities, namespaces, polkit and so on. "SELinux
  will block that" is never a reason to leave a hole open.
* **That a MAC policy blocks an attack does not make it less of a vulnerability in systemd.** We assess
  issues, including their severity, for systems without MAC.
* **MACs are an additional layer, not a replacement.** They are useful to limit the damage if one of the
  other mechanisms fails, and may enforce boundaries we do not define, for example between services that run
  as root. Those are defined by the policy, not by us. That something is possible which a policy could
  prevent is not a vulnerability in systemd.
* If a component of ours does not do the MAC checks or labelling it is supposed to do, this is a bug. It
  might be a vulnerability for systems whose policy relies on it.

This is about policies, not about the Linux Security Module (LSM) interface of the kernel in general. Some of
our own components use the latter to implement their boundaries, for example `systemd-nsresourced`, which
uses BPF LSM.

## Boot, Disk Encryption and TPM

* **Encryption alone is not full integrity protection, but it helps.** LUKS as commonly used primarily
  provides confidentiality. It does make attacks on integrity considerably harder: without the key, an
  attacker with write access to the disk cannot choose what modified data decrypts to, but in essence only
  turn it into garbage. We do consider this valuable. However, it is not a guarantee: modifications are not
  detected, older versions of individual sectors can be put back, and the whole volume can be replaced with
  another one. LUKS2 can optionally be combined with dm-integrity to provide authenticated encryption (see
  `Integrity=` in [repart.d(5)](https://www.freedesktop.org/software/systemd/man/latest/repart.d.html)),
  which detects modifications, but does not protect against putting back older data either. Where
  authenticity matters, use dm-verity or authenticated encryption, and measurements to detect that a volume
  has been replaced.
* **TPM policies protect against what they are bound to, and nothing else.** A secret that is bound to a
  specific state of the PCRs is available to all code that runs while the PCRs have that state. If it is
  needed only in the initrd, bind it to the initrd boot phase. Signed PCR policies do not provide rollback
  protection: an old signature remains valid until the key is replaced and the secret is enrolled again.
* **Contents of signed images are trusted.** If a component is covered by a signature, such as a boot splash in
  a signed UKI, we do not consider it attacker controlled.

### Offline Attacks

**We do intend to protect systems that are set up for it against offline attacks**, i.e. against somebody who
modifies the contents of the disk or of a disk image while the system is not running, for example by removing
the disk, by booting another OS, or because they control the storage a virtual machine is run from. (This
refers to the storage only. Whoever controls the hypervisor is trusted, except in [confidential virtual
machines](#confidential-computing).) On such systems, **any modification that affects what the system does
must be detected, or at least be measured**:
* *Detected* means that the modified data is refused, because it fails authentication, for example via
  SecureBoot, signed dm-verity or authenticated encryption.
* *Measured* means that the modified data might be used, but is measured to the TPM before it takes effect.
  Secrets bound to the original measurements are then not released, and remote attestation reveals the
  modification.

If one of our components uses data that was modified offline without either being the case, this is a
vulnerability. **The exception is data on file systems that are encrypted, but not authenticated**, i.e. on
plain LUKS volumes. This makes [targeted modifications hard](#boot-disk-encryption-and-tpm), which is good
enough for many use cases, but they are neither detected nor measured. That this is possible is a property of
the chosen setup, and not a vulnerability.

This does not come for free, the system must be set up accordingly. Typically that means: UKIs, with
SecureBoot restricted to [your own keys](#secureboot) or with secrets bound to TPM measurements (see
[below](#pcr-11-is-only-meaningful-together-with-pcr-4) for the PCRs to cover), a `/usr/` file system
protected with signed dm-verity, and encryption bound to the TPM for everything that is writable. For full
protection the encryption must be authenticated. An [image
policy](#the-image-policy-decides-which-images-are-trusted) should ensure that nothing else is accepted. On
systems where parts of this are missing the protection is limited accordingly: for example, modifications are
not detected on unprotected file systems, or if [no UKIs are used](#uki-and-non-uki-boots) and nothing is
bound to the measurements. This is not a vulnerability.

Regardless of the setup, we do not protect against offline attacks that merely destroy data, or make the
system unbootable. Neither can we in general detect that the disk, or individual sectors of a writable
volume, were reset to an older, but valid state.

### SecureBoot

We honour UEFI SecureBoot: if it is enabled, `systemd-boot` and `systemd-stub` will not execute code in the
firmware environment that is not authenticated, and getting around this is a vulnerability. See [UEFI
Components Security Posture](https://github.com/systemd/systemd/blob/main/src/boot/UEFI_SECURITY.md) for
details.

However, in its typical configuration we consider SecureBoot a pretty broad boundary, that does not say much
about what is actually running. The key databases on most systems contain the keys of major vendors, which
are used to sign a large number of boot loaders, option ROMs and – via `shim` – distribution kernels. An
attacker can hence simply boot some other, properly signed OS. In effect, SecureBoot is in this mode not an
allowlist of known good software, but a denylist of known bad software, implemented via `dbx` and SBAT.

Hence, do not rely on SecureBoot with the usual vendor keys alone to ensure that a *specific* OS is running.
Two approaches provide stronger guarantees:

* Enroll your own keys, and remove the vendor keys, if the hardware permits it. This turns SecureBoot into an
  actual allowlist.
* Bind secrets to TPM measurements of the specific OS. Other operating systems then still boot, but do not get
  access to the secrets. Make sure to cover the right PCRs, see
  [below](#pcr-11-is-only-meaningful-together-with-pcr-4).

### Turning SecureBoot Off Only Loosens Checks, and Never Tightens Them

If SecureBoot is off, not only the authentication of the code executed in the firmware environment is off,
but **various secondary security checks are too**. They would be of little value then, as anyone who can
modify the ESP can replace the boot loader, the kernel and the initrd, and thus the code that does the
checks. For example, if SecureBoot is off:

* `systemd-stub` accepts a kernel command line passed to it even if the UKI contains one, and `systemd-boot`
  permits editing it.
* Unsigned UKI addons are loaded, and so are DeviceTree blobs referenced by Boot Loader Specification Type #1
  entries.
* By default, credentials encrypted with the null key, i.e. neither confidential nor authenticated ones, are
  accepted even if the system has a TPM. See [System and Service Credentials](/CREDENTIALS) for how to change
  this via `systemd.credentials_boot_policy=`.

That these checks are off if SecureBoot is off is by design, and not a vulnerability. Checks that do not
depend on the boot chain in this way, for example [image
policies](#the-image-policy-decides-which-images-are-trusted), remain in effect. And whether SecureBoot is on
is measured by the firmware to PCR 7, hence secrets can be bound to it.

**The opposite must never be the case: SecureBoot being off never results in stricter checks, only in looser
ones.** Whatever is accepted with SecureBoot on must also be accepted with it off. Turning SecureBoot off is
a decision to require less, hence it would make no sense if something that is permitted on a locked down
system was refused on an open one. If one of our components behaves differently, this is a bug (but not a
vulnerability).

Note that the Linux kernel currently does not follow this rule: if SecureBoot is off it does not load the
keys enrolled in `shim`'s MOK database into its keyrings. Hence, signatures made with these keys, for example
those of dm-verity images, might be accepted by the kernel if SecureBoot is on, but refused if it is off.

### Addons May Be Trusted on First Use

Usually, with SecureBoot on, `systemd-stub` only accepts UKI addons that carry a valid signature. **There is
one exception, which must be enabled explicitly by whoever builds and signs the UKI**: if the profile that is
booted sets `TOFU=`, then unsigned addons found in the ESP on first use are trusted, and recorded in an
EFI variable that is not accessible to the OS. Later on, only the recorded addons are accepted, in exactly
the same version. See
[systemd-stub(7)](https://www.freedesktop.org/software/systemd/man/latest/systemd-stub.html) for details.

"First use" is the first boot with SecureBoot on for which the record can be written. There's a separate
record for each token specified with `TOFU=`, hence this applies to each token individually. While SecureBoot
is off nothing is recorded. If writing the record fails, no unsigned addon is accepted on that boot, and it is
attempted again on the next.

* **Whatever is in the ESP on first use is trusted.** This is the purpose of the option, and not a
  vulnerability. Only use it if the system remains in a controlled environment until the record has been
  written, and never for UKIs signed with a key that existing systems already trust.
* **A token that was never booted remains open for enrollment.** The running OS can select which profile is
  booted next, and thus make use of this later. Hence, use the same token for all profiles of a UKI. If you
  use different ones, boot a profile for each token while the system is still in the controlled environment.
* **Recorded addons are effectively trusted code.** The PE binary itself is never executed, but an addon may
  carry not only kernel command line parameters and credentials, but also additional initrds, which can add or
  replace programs in the initrd, as well as DeviceTree blobs and CPU microcode. Such addons are measured to
  PCR 12.
* If, with SecureBoot on, an unsigned addon is accepted although the option is not set, or although it is not
  listed in the record, this is a vulnerability. This also applies if an addon is accepted whose signature is
  invalid, or which has been revoked.

### UKI and Non-UKI Boots

How much of the boot process is authenticated depends on how the kernel is booted:

* **With Unified Kernel Images (UKIs)** the kernel, the initrd and the embedded kernel command line are
  covered by a single signature. We hence consider the initrd trusted, and part of the TCB, under the
  conditions described [below](#the-initrd).
* **Without UKIs**, i.e. with Type #1 boot loader entries that reference a kernel and an initrd separately,
  only the kernel is authenticated. **The initrd is not protected whatsoever**, and neither is the kernel
  command line, even if SecureBoot is enabled. Whoever can write to the partition they are stored on,
  including offline, can execute arbitrary code in the initrd, for example to intercept the passphrase for
  disk encryption. The initrd and the command line are measured to the TPM, which makes it possible to detect
  modifications, or to bind secrets to them, but nothing prevents that they are used.

The latter is not specific to systemd: it's how Linux distributions have handled SecureBoot since long before
our boot components existed, and we inherit it for compatibility. That the initrd or command line of such an
entry can be modified is not a vulnerability in systemd. If you want them to be protected, use UKIs.

### `loader.conf` and the Boot Menu Are Not Trusted

`systemd-boot` reads its configuration file `loader.conf` from the ESP, where anybody with access to the disk
can modify it. It is not authenticated. We hence generally do not place security relevant settings in it:

* It is OK if `loader.conf` controls the presentation and selection: which items are shown in the menu, which
  one is booted by default, how long the menu is shown, and so on. That somebody who can write to the ESP can
  change this is not a vulnerability. They could just as well add, remove or replace the boot menu entries
  themselves.
* It must not be possible to use `loader.conf` to weaken the SecureBoot validation of what is executed, or to
  suppress or falsify measurements. If it is, this is a vulnerability. There must never be an option that
  turns either off. (`loader.conf` itself is measured to PCR 5.)

Two options might look like security settings, but **neither of them is a security concept**:

* **`secure-boot-enroll off`** turns off the enrollment of SecureBoot keys from the ESP. It does not protect
  anything: whoever can place keys in the ESP can also change this setting. Moreover, the option has no
  effect at all, regardless of its value, unless the system is booted while the firmware is in setup mode (or
  audit mode). This should be the exception, not the rule, and SecureBoot is not enforced in this mode
  anyway.
* **`editor no`** turns off the kernel command line editor of the boot menu. It is not needed for security if
  SecureBoot is on and UKIs with an embedded command line are used, because the editor is then not available
  for them, regardless of this setting. In all other cases the kernel command line is not protected anyway:
  whoever can modify the ESP can turn the editor on again, or change the command line in the boot menu
  entries directly. Turning the editor off is thus merely a safety feature.

If either can be circumvented, this is not a vulnerability.

Not just `loader.conf`, but everything that is shown in the menu is not trusted. In particular,
**`systemd-boot` parses the metadata of UKIs before they are authenticated**: it reads the `.osrel`,
`.profile` and `.cmdline` sections of all UKIs it finds, and uses them to populate and sort the menu. **A UKI
is authenticated only when it is executed**, by the firmware or `shim`. We consider this OK:

* The metadata is only used to populate the menu, and to choose between its entries. What the UKI actually
  does when booted is determined by the contents that have been authenticated. For example, the `.cmdline`
  section read for the menu is for display only, the one that takes effect is read by `systemd-stub` from the
  authenticated image.
* Authenticating all UKIs just for showing the menu would require reading them in full, which is slow, and
  would not gain much: whatever is authenticated then has to be authenticated again on execution, since the
  file might have changed.

This means that the menu is not proof of anything: an entry might claim to be a different OS or version than
it is, and might refuse to boot when selected because its signature is not valid. This is not a
vulnerability. However, since the parsers process untrusted data in the firmware environment they must be
robust: memory corruption that can be triggered by a crafted `loader.conf`, boot menu entry or UKI, before or
without successful authentication, is a vulnerability.

### PCR 11 Is Only Meaningful Together With PCR 4

`systemd-stub` measures the contents of the UKI it is part of into PCR 11 (`kernel-boot`), and
`systemd-pcrphase.service` and related services measure the boot phases into it. Many of our features build
on this, in particular signed PCR policies as generated by `systemd-measure` and `ukify`.

However, PCR 11 is not written by the firmware, but by the software that is booted. It is zero until
`systemd-stub` runs, and nothing stops any *other* software from measuring into it. An attacker who boots a
different OS can hence extend PCR 11 with exactly the values the genuine UKI would result in: the contents of
the UKI are not secret, and the hashes are easy to calculate. On its own, a PCR 11 value thus only proves
that *somebody* made these measurements, not that the UKI was actually booted.

What closes this gap is PCR 4 (`boot-loader-code`). It contains the hashes of all boot loader and UKI
binaries that are executed, and is measured by the firmware *before* it passes control to them. If PCR 4 has
the expected value then the measurements in PCR 11 were made by the genuine `systemd-stub`, and can be relied
on.

The two PCRs differ in who can know, and hence vouch for, their expected values:

* **Validation of PCR 11 is controlled by the OS vendor.** Its value depends only on the contents of the UKI
  and the boot phase, and is hence identical on every system the UKI is booted on, regardless of hardware and
  firmware. The OS vendor can thus calculate it when building the UKI, and ship a signature for it.
* **Validation of PCR 4 is a local matter.** Its value depends on everything the specific firmware executes
  on the way to the OS, i.e. on the combination of hardware, firmware and installed boot loaders. An OS
  vendor cannot predict it for all systems the OS might be deployed on. The policy must hence be calculated
  on the local system, which is what `systemd-pcrlock` does.

Since the former can only be relied on together with the latter, this also establishes an order: **the policy
of the OS vendor is always subject to the policy of the local system.** A signature by the OS vendor says
which UKIs are genuine, but whether secrets are released to them on a specific system is ultimately a local
decision. The vendor's signature alone should never be sufficient.

Hence, any policy (or remote attestation) that is based on PCR 11 should validate PCR 4 too:

* The recommended way is
  [systemd-pcrlock(8)](https://www.freedesktop.org/software/systemd/man/latest/systemd-pcrlock.html), which
  can predict the measurements of boot loaders and UKIs for both PCRs, and combine them in a single policy
  that is updated along with the OS.
* PCR 7 (`secure-boot-policy`) is a replacement only if exclusively your own keys are enrolled for
  SecureBoot. With the usual vendor keys, an attacker can choose from many signed operating systems, see
  [above](#secureboot).
* A signed policy by the OS vendor for PCR 11 can be combined with a local `systemd-pcrlock` policy, so that
  both must be fulfilled. Note however that `systemd-cryptenroll` then splits the key into two parts, which
  are protected by one policy each, and are unlocked individually. This is weaker than covering both PCRs in
  the pcrlock policy, since it does not prove that both had the expected values at the same time.
* Binding directly to the literal value of PCR 4 works too, but requires enrolling again on each update of the
  boot loader or UKI.

That a signed PCR 11 policy without a check of PCR 4 can be satisfied by other software is a consequence of
how the TPM works, and not a vulnerability.

### Local PCR Policies Are Best Effort

We do our best to make the policies generated by `systemd-pcrlock` as strict as possible by default. However,
whether a specific PCR, including PCR 4, can be covered depends on the quality of the firmware.
Implementations are often flaky: they measure things they do not log, log things they do not measure, or make
measurements nobody can explain or predict. If we enforced a policy regardless, users would be locked out of
their own systems.

Local policies are hence somewhat loose:

* **PCRs are only covered if the event log suggests that this is safe.** By default, `systemd-pcrlock` drops
  a PCR from the policy if its value does not match the event log, if the log contains measurements that no
  known component accounts for, or if a known component is missing from the log. It logs which PCRs are
  covered and which are not.
* **Protections might be relaxed further around firmware updates.** The measurements a new firmware version
  will make generally cannot be predicted. Hence, before an expected update the policy might be relaxed to
  not cover the affected PCRs, for example with `systemd-pcrlock unlock-firmware-code` followed by
  `make-policy`. After booting with the new firmware the policy is locked down again, to the new measurements
  (automatically, if both `systemd-pcrlock-firmware-code.service` and `systemd-pcrlock-make-policy.service`
  are enabled). In the time between the system is protected less, and whatever is measured on the first boot
  after the update is trusted.

It is hence not a vulnerability if a PCR is not covered on a specific system, or during a firmware update. As
a consequence, the guarantees described [above](#pcr-11-is-only-meaningful-together-with-pcr-4) apply only
while PCR 4 is actually part of the policy. If you depend on them, check on your hardware which PCRs are
covered, and select the PCRs you need with `--pcr=` and specify `--strict=yes`, which makes `systemd-pcrlock`
fail instead of dropping PCRs. On the other hand, if a PCR is part of the policy, then getting around the
policy *is* a vulnerability, as is loosening it without the necessary privileges.

### Emergency and Debug Shells

If the disk encryption is unlocked automatically via the TPM, whoever has access to the console of the system
faces an unlocked system, and is only kept out by the login prompt. **Hence, nobody may get a shell without
authenticating, regardless of how the boot process fails.** An attacker at the console can often make it fail
deliberately, for example by removing a disk.

* **The emergency and rescue shells ask for the root password.** If the root account is locked, as is
  typically the case in the initrd, access is refused. (If the root password is empty, there is no
  protection, as for any other login.) If a shell can be acquired without authentication by making the boot
  fail, this is a vulnerability.
* **The debug shell does not ask for anything.** Neither do the shells started via `systemd.break=`, nor the
  emergency and rescue shells if `$SYSTEMD_SULOGIN_FORCE=1` is set and the root account is locked. They must
  be enabled explicitly, by an administrator or on the kernel command line. Never enable them on production
  systems. That they give everybody at the console root access is their purpose, and not a vulnerability.
* **Whoever controls the kernel command line can get a shell**, in these and many other ways. This is not a
  vulnerability. If console access matters, protect the command line by [embedding it in a
  UKI](#uki-and-non-uki-boots), and bind secrets to the measurements.
* Whether the system ended up in emergency mode is currently not measured. If secrets are needed in the
  initrd only, bind them to this boot phase, so that shells on the host cannot unlock them again.

### Hibernation

When the system hibernates, the whole memory is written to disk, **including all encryption keys that are
currently in use.** On the next boot, the initrd passes control to whatever memory image it finds there,
which replaces everything that has been booted so far, including the kernel. We hence rely on the storage it
is placed on:

* **The swap space must be encrypted with a key that is protected at least as well as everything else.**
  Otherwise, whoever acquires the disk also acquires the keys of all other volumes, and whoever can write to
  it can execute arbitrary code in kernel mode. The kernel does not authenticate the image. On systems that
  shall be protected against [offline attacks](#offline-attacks) the encryption should be authenticated, too.
* **We only use swap space that is already active, or explicitly configured.** If a device that merely shows
  up, for example because it was plugged in, is used for hibernation, this is a vulnerability.
* **Measurements do not cover the resumed system.** The TPM is reset when the machine is powered off for
  hibernation. After resuming, the PCRs describe the boot process that loaded the image, but not the system
  that is running now, and we currently do not measure that it was resumed. Hence, neither remote attestation
  nor policies for [boot phases](#the-initrd) are meaningful on a resumed system, and the boundary between
  initrd and host is not maintained.

**Turn hibernation off if you rely on any of this**, with `AllowHibernation=no` in
[systemd-sleep.conf(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd-sleep.conf.html).
Since root on the host can get around this setting, additionally use the lockdown mode of the kernel, which
prohibits hibernation.

When the system is merely suspended the memory remains powered, and the keys remain in it. We do not protect
them from somebody with physical access and [suitable hardware](#hardware).

### `kexec` and Soft Reboot

Both are ways to reboot without going through the firmware. **The PCRs of the TPM are not reset by either**,
they continue to describe the original boot, plus everything measured since:

* **With `kexec`** a new kernel and initrd are started by the old kernel. `systemd-boot` and `systemd-stub`
  are not involved, and hence do not measure them. Remote attestation thus does not reveal what is running.
* **With a soft reboot** only userspace is restarted, possibly from a different root file system. The kernel
  continues to run, and there's no new initrd phase.

For the boundary between [initrd and host](#the-initrd) this means: secrets bound to the initrd boot phase
remain inaccessible, since the later phases have already been measured, and this cannot be undone. This is by
design. However, a kernel started via `kexec` starts with empty keyrings and with all capabilities, and the
initrd is provided by root on the host. **The parts of this boundary that are enforced by the kernel hence do
not withstand `kexec`.** If you rely on them, turn `kexec` off in the initrd already, with the
`kernel.kexec_load_disabled` sysctl, which cannot be undone until the next reboot. The lockdown mode of the
kernel is not sufficient for this: it only ensures that the new kernel is signed, but does not restrict the
initrd.

Neither is a boundary between the system before and after it. If you need that, do a regular reboot, or a
[factory reset](#factory-reset).

## The initrd

The initrd is part of the trusted computing base (TCB) of the system, to a higher degree than the userspace
that runs after it. It is more privileged than even root on the host system can be:

* It may have access to cryptographic keys the host never gets access to. Secrets bound to a TPM policy that
  covers only the `enter-initrd` boot phase can only be unlocked in the initrd, see
  [systemd-pcrphase.service(8)](https://www.freedesktop.org/software/systemd/man/latest/systemd-pcrphase.service.html).
  (Policies are not restricted this way by default, this must be requested when they are generated. Moreover,
  the boot phase is measured to PCR 11, hence PCR 4
  [must be covered too](#pcr-11-is-only-meaningful-together-with-pcr-4).)
* It can populate kernel keyrings that are sealed before the host takes over, such as those with the keys
  used for verifying dm-verity volumes and BPF programs, see
  [systemd-keyring-setup.service(8)](https://www.freedesktop.org/software/systemd/man/latest/systemd-keyring-setup.service.html).
* It may run with capabilities that are dropped for the host, for example via `CapabilityBoundingSet=` in
  [systemd-system.conf(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd-system.conf.html).

If this is set up, then the transition from the initrd to the host is a security boundary: code on the host,
even if it runs as root, shall not be able to acquire these privileges.

However, **this is only the case if the inputs of the initrd are restricted.** An initrd that is
authenticated as part of a signed UKI can still be parameterized with [System and Service
Credentials](/CREDENTIALS), which can be placed in the ESP, or be passed in by the hypervisor. Many of our
components change their behaviour depending on credentials, up to creating arbitrary files or units. By
default, all credentials are imported, since this is what makes generic images useful. To make the initrd a
TCB:

* Authenticate the initrd itself, by making it part of a signed UKI.
* Define an allowlist of the credentials to import, with the `systemd.import_credentials_filter=` kernel
  command line option, and make sure it only lists credentials whose effect is acceptable.
* Turn off the import of credentials from [IMDS](#cloud-instance-metadata-imds) with `systemd.imds=0`, since
  the allowlist does not apply to them.
* Protect the kernel command line, since whoever controls it can also change the allowlist, i.e. embed it in
  the UKI too. Note that outside of confidential virtual machines the hypervisor may extend the command line
  via SMBIOS, see [systemd(1)](https://www.freedesktop.org/software/systemd/man/latest/systemd.html).

Without such restrictions we do not consider it a vulnerability if somebody who can provide credentials to
the system can influence what the initrd does.

### Inputs of the initrd Are Trusted, but Must Be Measured

The initrd takes inputs from many sources: primarily system credentials, but also other parameters. They may
come from the kernel command line, SMBIOS, `fw_cfg`, the ESP, IMDS, and more.

We generally consider all of these trusted, in the sense that we act on them without asking for further
proof: they are provided by whoever controls the boot process or the virtual machine, and it's their purpose
to parameterize the system. (There are stricter rules where the source is explicitly not trusted: data from
the [ESP](#trust-in-the-directory-hierarchy) must be authenticated, and in [confidential virtual
machines](#confidential-computing) the host is not trusted.)

However, **all inputs must be measured to the TPM (or an equivalent facility, on confidential virtual
machines) before they are used.** Trusting inputs is only acceptable because it is possible to find out later
which inputs were used: a TPM policy can refuse to release secrets if the system was parameterized in an
unexpected way, and remote attestation can detect it. An input that is not measured undermines this, since it
permits modifying the behaviour of the system while its measurements still claim that nothing changed.

Hence, **if an input can influence the initrd without being measured, this is a vulnerability**, on systems
where a measurement facility is available. This is the case regardless of who provides the input. (For
confidential virtual machines see the caveats [below](#confidential-computing).) Whether the measurements are
then checked, and against which policy, is up to the deployment. See [TPM2 PCR Measurements Made by
systemd](/TPM2_PCR_MEASUREMENTS) for the list of measurements we make. New sources of input must come with a
measurement from the beginning.

There is a known limitation: **network configuration acquired from the network is currently not measured.**
This covers the details of DHCP leases, i.e. the addresses, routes, DNS and NTP servers, hostname and other
settings acquired from the DHCP server, but also IPv6 router advertisements, and the replies of DNS servers.
We intend to improve this, at least for DHCP, but for now do not consider it a vulnerability. If the network
is configured in the initrd, do not assume that the measurements cover this configuration. As these protocols
are [not authenticated](#network) either, anything that is acquired over a network configured this way must
be authenticated on its own.

This complements the allowlist described above: the allowlist restricts ahead of time what inputs can do,
measurements make visible what they were.

## Confidential Computing

In confidential virtual machines (e.g. AMD SEV-SNP or Intel TDX) the trust model changes substantially.
Everywhere else in this document we assume that the hardware, the firmware, and – in virtual machines – the
hypervisor and whoever operates it are trusted, simply because they control the system anyway. Confidential
computing takes this away: the guest's memory is protected from the host, and **the host is considered an
attacker**.

As a consequence, many of the sources of parameters we usually trust cannot be trusted anymore, because the
host controls them:

* firmware-provided structures, such as SMBIOS and `fw_cfg`,
* [IMDS](#cloud-instance-metadata-imds),
* DHCP and other network configuration, since the host controls the network,
* the contents of disks, unless they are authenticated,
* a TPM that is emulated by the host, instead of within the protected environment.

If we detect a confidential virtual machine we strive to disable the affected inputs automatically. For
example, system credentials from `fw_cfg` are ignored, those from SMBIOS are only accepted if they have been
measured to a register that is covered by the attestation, `systemd-stub` and `systemd-boot` do not extend
the kernel command line from SMBIOS, and IMDS is not used by default.

However, **we make no guarantees that this is comprehensive**. systemd is only one of many components that
process input from the host, and most of the others are outside of our control. In particular, the kernel
does not provide such a guarantee either: it consumes ACPI tables and talks to virtual devices, which are all
provided by the host. The detection of the environment has limits, too.

Hence:

* It is the responsibility of whoever builds an image for confidential computing to review and minimize the
  inputs it accepts from the host, for example by turning off the relevant functionality on the kernel
  command line, by removing components that are not needed, and by using a signed UKI and an authenticated
  root file system.
* Do not provide secrets to a confidential virtual machine before it has been verified via remote
  attestation. Everything that influences its behaviour should be covered by it.
* If an input that we document as disabled or measured in confidential virtual machines can be used by the
  host regardless, this is a vulnerability. That there's another input which we do not restrict yet on the
  other hand is generally not. We consider restricting it hardening, and welcome reports and patches.

## Factory Reset

We consider [factory reset](/FACTORY_RESET) a strong security boundary: between everything that was done with
the system before the reset, and everything that is done with it afterwards. It works in both directions. The
previous owner's data shall not be accessible to the next owner, and nothing the previous owner (or somebody
who compromised the system) left behind shall influence the system after the reset.

Hence, no resource from before the reset may remain in use, unless it can be authenticated. For example, a
`/usr/` partition protected by signed dm-verity, or a signed UKI, may stay. Unauthenticated state,
configuration, credentials, keys or user data may not. In particular, leftovers in the ESP must not be
trusted, as [always](#trust-in-the-directory-hierarchy). If something survives that is neither erased nor
authenticated, and our components make use of it, then we consider this a vulnerability.

**There is a known gap: we currently do not reset the ESP.** Some of the data in it is [used without
authentication](#trust-in-the-directory-hierarchy) by design, and hence remains in effect after the reset if
it was placed there before: `loader.conf`, Type #1 boot menu entries, credentials encrypted with the null key
(where these are accepted), and unsigned addons, if the UKI permits [trusting them on first
use](#addons-may-be-trusted-on-first-use). We intend to close this gap. Until then, wipe and repopulate the
ESP before handing a system to somebody else. Do so *before* requesting the reset, not afterwards: the reset
erases the record of trusted addons, hence the next boot trusts and records whatever unsigned addons are in
the ESP at that time, before the OS gets a chance to clean up. That this data survives is not a vulnerability
for now.

There are limits to this:
* **The OS image must be set up for it.** `systemd-repart` erases the partitions marked with `FactoryReset=`,
  and only those. It is up to whoever builds the image to mark all partitions that carry unauthenticated
  state, and to hook in services that reset any other resources the OS uses. Note that erased data is not
  necessarily overwritten on the storage medium. To ensure it cannot be recovered place it on encrypted
  partitions, so that it is lost along with the keys.
* **Firmware and hardware are mostly outside of our territory.** Resetting them is best effort. We can
  request that the TPM is cleared, but it's up to the firmware to execute this, usually after asking the user
  for confirmation. We only request this if the OS makes use of TPM measurements (see
  `ConditionSecurity=measured-os`), i.e. typically only if a UKI was booted. On other systems the TPM
  must be cleared manually, for example in the firmware setup. We do not reset firmware settings, SecureBoot
  keys, state stored in peripherals, or the firmware itself. If these have been compromised, a factory reset
  does not help.
* **The exceptions are the EFI variable namespaces we own**, i.e. those of the [Boot Loader
  Interface](/BOOT_LOADER_INTERFACE) and of systemd itself. Resetting these is our job: they are erased by
  `systemd-boot`, if requested via `systemd-efivars-clear.service`, and after the user confirmed this on the
  console. EFI variables in other namespaces belong to the firmware or other software, and are left alone.
* **Without `systemd-boot` our EFI variables are currently not erased.** This is another known gap, and
  affects systems where the firmware invokes a UKI directly, for example. In particular, the record of
  addons [trusted on first use](#addons-may-be-trusted-on-first-use) survives the reset then, and the addons
  listed in it remain trusted. As with the ESP, this is not a vulnerability for now.

Note that not every way to request a factory reset covers everything: `factory-reset.target` is the
comprehensive one. Booting with `systemd.factory_reset=1` on the kernel command line resets neither the TPM
nor the EFI variables. Use the former before handing a system to somebody else.

## Hardware

We generally do not defend against attackers with physical access and prepared hardware, since there are
simpler attacks available to them. The exceptions are the boundaries listed in [Boot, Disk Encryption and
TPM](#boot-disk-encryption-and-tpm).

This also applies to data the system processes automatically when a device is plugged in, for example file
system labels or USB descriptors. We want udev and the rules we ship to process such data robustly, even if
it is malicious, but consider this hardening, not a security boundary: whoever can plug in devices can
typically plug in a keyboard too, and on most systems that is sufficient to take control, for example by
editing the kernel command line in the boot menu.

## Network

Many of the protocols used to configure a network were not designed to withstand an attacker on the local
link. DHCP, IPv6 router advertisements, SNTP, LLMNR and Multicast DNS are not authenticated, and neither
is classic DNS. Whoever controls the DHCP server controls routing, DNS and time synchronization of its clients.
This is inherent to these protocols, and hence not a vulnerability in our implementations. Authenticate the
other side at a higher level, for example with TLS.

What we do consider vulnerabilities are ways to do *more* than the protocol permits, for example memory
corruption, or accepting messages that according to the protocol have to be refused.

### Downloaded OS Resources Must Be Authenticated

Whenever our components acquire OS resources from the network, for example disk images, container images,
system extensions or updates, **the downloaded resource itself must be authenticated**. There are three
places where authentication can take place, in order of preference:

* **At use time: our preferred mode, but optional.** The resource carries its own authentication information,
  which is checked on every access, for example via signed dm-verity. This protects not only the download,
  but also against [later modifications](#offline-attacks), and it does not matter how the resource got onto
  the system.
* **At download time: our baseline.** The signature of the resource is verified once, before it is made
  available. From then on, its integrity depends on the protection of the place it is stored in.
* **Via the transport only, for example HTTPS: not sufficient**, and generally not a model we like. It only
  proves which server the data came from, but not that whoever built the resource vouches for it. Resources
  are often distributed via mirrors and content delivery networks, which should not have to be trusted. We
  only rely on this where it is the result of protocol choices made by others.

There are hence two exceptions to the baseline:

* **Verification has been turned off explicitly**, for example with `--verify=no` or `--verify=checksum` in
  [importctl(1)](https://www.freedesktop.org/software/systemd/man/latest/importctl.html), or `Verify=no` in
  [sysupdate.transfer(5)](https://www.freedesktop.org/software/systemd/man/latest/sysupdate.transfer.html).
  The source and the transport must then be trusted. Verification must always be on by default.
* **We implement a protocol that is defined elsewhere, and that relies on transport security only.** For
  example, OCI container images are authenticated only through the HTTPS connection to the registry they are
  downloaded from (`importctl pull-oci`). We then provide the level of security the protocol provides, but
  not more. Only use registries you trust.

If a resource is used even though its verification failed or was skipped, and neither exception applies, this
is a vulnerability.

### Single-Label Hostnames Are Local

Single-label hostnames (i.e. those without a dot, such as `foobar`) and names below `.local` are resolved in
a *local* context, with weaker security guarantees than regular DNS names: via LLMNR and Multicast DNS, via
the configured search domains, and from local sources such as the names of registered containers and virtual
machines. Their meaning depends on the local system and the networks it is connected to. **Any peer on the
local link, and any local program that may register a container or virtual machine, may claim such names.**
This is by design, and not a vulnerability.

Other multi-label names on the other hand are DNS names, and come with the trust model of DNS, including
DNSSEC validation if enabled. If a peer on the local link can use LLMNR or Multicast DNS to claim such a
name, this is a vulnerability. There are a couple of exceptions, for example for reverse lookups and locally
configured names.

See the "Protocols and Routing" section in
[systemd-resolved.service(8)](https://www.freedesktop.org/software/systemd/man/latest/systemd-resolved.service.html)
for the precise rules and all exceptions. Do not base security decisions on single-label names. If the
identity of the other side matters, use fully qualified names, and authenticate it, for example with TLS.

### DNS Protocol Downgrades

`systemd-resolved.service` supports DNSSEC for authenticating DNS data, and DNS-over-TLS for protecting the
connection to the DNS server. Both can be configured in a strict and in a compatible mode, see
[resolved.conf(5)](https://www.freedesktop.org/software/systemd/man/latest/resolved.conf.html):

* **`DNSSEC=allow-downgrade` and `DNSOverTLS=opportunistic` do not protect against active attackers.** They
  use the more secure protocol if the server appears to support it, and fall back to classic DNS otherwise.
  Whoever can modify the traffic can make it look as if the server did not support it. Moreover, in
  opportunistic mode the server is not authenticated. **That a downgrade can be enforced is hence by design,
  and not a vulnerability.** These modes exist because many networks do not support the strict ones. They are
  useful against passive observers, and to detect accidental corruption, but nothing beyond that.
* **`DNSSEC=yes` and `DNSOverTLS=yes` are strict.** If an attacker can make `systemd-resolved` fall back to
  an unprotected protocol, or accept data that does not validate, this is a vulnerability.

By default (unless the distribution changed this) DNSSEC is used in the `allow-downgrade` mode, and
DNS-over-TLS is off. The two protect different things: DNS-over-TLS secures the path to the DNS server, but
the server may still return anything. DNSSEC proves that data is authentic, but does not hide it, and many
domains are not signed.

**Programs which base security decisions on DNS data, for example on `SSHFP` or `TLSA` records, must check
whether it was authenticated**, regardless of the configured mode. The APIs of `systemd-resolved` report this
for each lookup.

### The Hostname Is Visible on the Network, the Machine ID Is Not

The system has two identifiers that are treated differently:

* **The hostname may be made visible to untrusted peers on the network.** Various protocols do this by
  design: for example, it is by default sent to the DHCP server, and announced via LLMNR and Multicast DNS
  where these are enabled. This is not an information leak. Do not choose a hostname that contains
  information others shall not see, or turn off the relevant functionality.
* **If `Anonymize=yes` is set, the hostname must not be sent to the DHCPv4 server.** This setting in
  [systemd.network(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.network.html) files
  changes the security model: the DHCPv4 client then shall not disclose identifying information, as per [RFC
  7844](https://tools.ietf.org/html/rfc7844). If it sends the hostname regardless, this is a vulnerability.
  The setting covers DHCPv4 only: DHCPv6, LLMNR, Multicast DNS and LLDP may still make the hostname visible if
  enabled, and need to be configured separately. The MAC address remains visible too, hence combine it with
  `MACAddressPolicy=random`.
* **The machine ID must not be made visible to untrusted peers on the network.** It uniquely and permanently
  identifies the installation, and would hence permit tracking it. Where a protocol requires a stable
  identifier, an ID derived from the machine ID via a keyed hash function has to be used instead, see
  [machine-id(5)](https://www.freedesktop.org/software/systemd/man/latest/machine-id.html) and
  [sd_id128_get_machine_app_specific(3)](https://www.freedesktop.org/software/systemd/man/latest/sd_id128_get_machine.html).
  For example, this is what we do for DHCP and LLDP. If one of our components exposes the machine ID itself
  to an untrusted network, without having been explicitly configured to do so, this is a vulnerability. (The
  other side of a terminal connection, for example of an SSH login, is not considered untrusted in this
  sense, see [Terminals](#terminals).)

However, **the machine ID is not a secret in the cryptographic sense**. It is more akin to the [user
database](#the-user-database-is-accessible-to-local-users): visible and accessible to all *local* users, but
not to remote ones. `/etc/machine-id` is world-readable, and that local users or programs can acquire the
machine ID is not a vulnerability. Hence, never use it as a key, password or authentication token, and do not
derive any from it: knowing the machine ID must not give anybody access to anything.

## Cloud Instance Metadata (IMDS)

Many clouds provide an Instance Metadata Service (IMDS) to the virtual machines they run, which
`systemd-imdsd` and related components make use of, for example to import credentials at boot.

* **IMDS is generally considered trusted input.** The data is provided by the cloud infrastructure and by
  whoever deployed the instance. Both control the virtual machine anyway: the hypervisor has access to its
  memory, and whoever deploys it picks the disk image. That IMDS data can reconfigure the system, up to
  executing arbitrary code, is hence the purpose of the functionality, not a vulnerability. IMDS is typically
  accessed via unauthenticated HTTP on a link-local address, and we rely on the cloud's network to ensure
  that nobody else can answer in its place.
* **The exceptions are [confidential virtual machines](#confidential-computing)**, where the host is *not*
  trusted. There, we do not use IMDS by default. If you turn it on explicitly with `systemd.imds=1` on the
  kernel command line you declare that you trust it.
* **Protecting IMDS data from local users is hardening, never a security boundary.** IMDS often contains
  secrets, for example access tokens for cloud APIs, but the traditional protocol has no concept of local
  users: everything on the system that can connect to the endpoint gets access. We consider it worthwhile to
  restrict this, and welcome reports and patches, but **we do not consider it a vulnerability if local users
  or programs can acquire IMDS data** in transport, or from the copies of it we keep on disk:
  * *In transport:* with `systemd.imds.network=locked` direct access is blocked by a routing rule, so that
    clients have to go through `systemd-imdsd`, which uses [polkit](#privileged-operations-and-polkit) to
    authorize them. We recommend this, but it is not enabled by default (unless the distribution changed this
    with the `imds-network` build option), depends on the network configuration, does not apply to
    sufficiently privileged processes, and cannot prevent that a service which may access IMDS is tricked
    into doing so on behalf of others. Getting around the routing rule or the access checks of
    `systemd-imdsd` is hence not a vulnerability.
  * *On disk:* `systemd-imdsd` caches the data it acquires, and `systemd-imds --import` keeps a copy of the
    user data below `/run/systemd/imds/`. We restrict access to these files, but if they are accessible to
    others nonetheless this is not a vulnerability either.

  If you do not trust all local code, do not place secrets in IMDS that it must not see.

## Denial of Service

Whether we consider a denial of service a vulnerability depends on who can trigger it, and on what the effect
is:

* If an unprivileged user or a remote peer can crash or permanently block PID 1, or make the system as a whole
  unusable, this is a vulnerability. (If this is only possible via an assertion, then one of low severity, see
  [below](#assertions).)
* If a request makes a service slow, or use more CPU or memory than necessary, this is generally an ordinary
  bug. The exceptions are algorithms that scale badly with the input, see [below](#algorithmic-complexity).
* If a service or worker process crashes and is restarted automatically without any lasting effect, this is a
  vulnerability of low severity if less privileged code can trigger it, and an ordinary bug otherwise. This
  applies regardless of whether the crash is caused by an [assertion](#assertions), or in a different way
  that provably permits nothing else.

### Assertions

Any code path that less privileged code can reach, for example via our D-Bus and Varlink APIs, must report
errors gracefully: invalid or unexpected input shall result in an error being returned to the client, never in a
failing `assert()`. Assertions are for detecting programming errors in our own code, not for validating input,
see [Coding Style](/CODING_STYLE). If less privileged code can trigger one this is hence always a bug that
needs fixing.

However, a vulnerability that permits nothing but triggering an assertion is automatically considered to be of
low severity, regardless of the component. An assertion terminates the program in a controlled way, *before*
it continues in an unexpected state: it does not permit acquiring privileges, corrupting memory or accessing
data. The impact is limited to denial of service.

### Algorithmic Complexity

If input from across a security boundary is processed with an algorithm of quadratic or worse complexity,
then a small amount of input can keep a service busy for a long time. **We consider this a vulnerability, but
one of low severity**: it is limited to denial of service, and ends once the input has been processed.

This applies only if the size of the input is controlled by the less privileged side, and is not limited to a
value where the complexity does not matter in practice. Enforcing such a limit is hence a valid fix, and
often the simplest one. It is not a vulnerability if the processing time is merely proportional to the size
of the input (or close to it, such as for sorting), or if the input comes from a trusted source, for example
from configuration files in `/etc/`.

### `/tmp/` and `/var/tmp/`

These directories are shared by all users and services, which has consequences for what we consider a
vulnerability:

* **Guessable names are a vulnerability, but one of low severity.** If one of our components creates a file or
  directory with a predictable name in them, any local user can create an inode under that name first, and
  thus make the operation fail. This is limited to denial of service. If it has worse effects, for example
  because the component then follows a symlink, or uses contents provided by somebody else, this is a regular
  vulnerability, and is assessed according to its actual impact.
* **That they can be filled up is not a vulnerability.** Any user may write to them, hence any user can use
  up the available space or inodes. This is inherent in the concept of a shared, world-writable directory. We
  make an effort to reduce the problem: if they are placed on `tmpfs` and the kernel supports it, we limit
  the space each regular user may take up via quota. But this is a safety feature, and not a guarantee.

Services should use `PrivateTmp=` to get their own instances of these directories, which avoids the first
problem. (With `PrivateTmp=yes` they are still placed on the same file systems, and hence share the available
space.) See [Using /tmp/ and /var/tmp/ Safely](/TEMPORARY_DIRECTORIES) for how to use these directories
properly.

## Bugs That Are Not Vulnerabilities by Themselves

* Memory safety errors, assertions and similar problems are always bugs, and we want to know about them. To be
  a vulnerability it must be possible to trigger them across a security boundary, in a real setup. The output
  of a sanitizer or fuzzer alone does not show this.
* Components and options marked as experimental in their documentation are not finished, and we generally do not
  handle problems in them as vulnerabilities. Do not rely on them where security matters.
* Problems in third-party programs that use our interfaces incorrectly should be reported to these projects.

If you are not sure whether something is a security issue, please report it privately, see
[Reporting of Security Vulnerabilities](/SECURITY).
