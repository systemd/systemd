---
title: Reporting of Security Vulnerabilities
category: Contributing
layout: default
SPDX-License-Identifier: LGPL-2.1-or-later
---

# Reporting of Security Vulnerabilities

If you discover a security vulnerability, we'd appreciate a non-public disclosure.
systemd developers can be contacted privately on the **[systemd-security@redhat.com](mailto:systemd-security@redhat.com) mailing list**.
The disclosure will be coordinated with distributions.

Please note that [negative group and ACL permissions](/UIDS-GIDS#negative-group-and-acl-permissions) are not a security boundary.

Please note that issues that require an unprivileged user to run a malicious FUSE server are not considered security vulnerabilities. We will still do everything we can to mitigate them, but allowing unprivileged users to access `/dev/fuse` and to mount arbitrary FUSE file systems is an administrator failure.

(The [issue tracker](https://github.com/systemd/systemd/issues) and [systemd-devel mailing list](https://lists.freedesktop.org/mailman/listinfo/systemd-devel) are fully public.)

Subscription to the systemd-security mailing list is open to **regular systemd contributors and people working in the security teams of various distributions**.
Those conditions should be backed by publicly accessible information (ideally, a track of posts and commits from the mail address in question).
If you fall into one of those categories and wish to be subscribed, submit a **[subscription request](https://www.redhat.com/mailman/listinfo/systemd-security)**.
