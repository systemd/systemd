# SPDX-License-Identifier: LGPL-2.1-or-later

load("@tine//distribution:defs.bzl", "distribution")

_REPOSITORIES = distribution.select({
    "DEFAULT": [],
    "fedora.rawhide": ["root//:systemd.repository"],
})

SETTINGS = struct(
    package_manager = struct(
        additional_repositories = _REPOSITORIES,
    ),
    tools_box = struct(
        additional_repositories = _REPOSITORIES,
    ),
)
