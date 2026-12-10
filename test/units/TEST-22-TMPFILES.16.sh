#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# Test for conditionalized execute bit ('X' bit)
set -eux
set -o pipefail

# shellcheck source=test/units/util.sh
. "$(dirname "$0")"/util.sh

rm -f /tmp/acl_exec
touch /tmp/acl_exec

# No ACL set yet
systemd-tmpfiles --dry-run --create - <<EOF
a /tmp/acl_exec - - - - u:root:rwX
EOF
assert_not_in 'user:root:rw-' "$(getfacl -Ec /tmp/acl_exec)"

systemd-tmpfiles --create - <<EOF
a /tmp/acl_exec - - - - u:root:rwX
EOF
assert_in 'user:root:rw-' "$(getfacl -Ec /tmp/acl_exec)"

# Set another ACL and append
setfacl -m g:root:x /tmp/acl_exec

systemd-tmpfiles --create - <<EOF
a+ /tmp/acl_exec - - - - u:root:rwX
EOF
acl="$(getfacl -Ec /tmp/acl_exec)"
assert_in 'user:root:rwx' "$acl"
assert_in 'group:root:--x' "$acl"

# Reset ACL (no append), discarding the executable named group
systemd-tmpfiles --create - <<EOF
a /tmp/acl_exec - - - - u:root:rwX
EOF
assert_in 'user:root:rw-' "$(getfacl -Ec /tmp/acl_exec)"

# An ACL mask without execute suppresses execute from masked ACL entries
setfacl -b -m g:root:x,m::rw- /tmp/acl_exec

systemd-tmpfiles --create - <<EOF
a+ /tmp/acl_exec - - - - u:root:rwX
EOF
acl="$(getfacl -Ec /tmp/acl_exec)"
assert_in 'user:root:rw-' "$acl"
assert_in 'group:root:--x' "$acl"
assert_in 'mask::rw-' "$acl"

# The mask also suppresses execute from the owning group when replacing ACLs
setfacl -b -m g::x,m::rw- /tmp/acl_exec

for _ in 1 2; do
    systemd-tmpfiles --create - <<EOF
a /tmp/acl_exec - - - - u:root:rwX
EOF
    acl="$(getfacl -Ec /tmp/acl_exec)"
    assert_in 'user:root:rw-' "$acl"
    grep -Fx 'group::---' <<<"$acl"
    assert_in 'mask::rw-' "$acl"
done

# ACL_USER_OBJ carries execute; mask does not
chmod 744 /tmp/acl_exec
setfacl -b -m u:root:rw,m::rw- /tmp/acl_exec

acl="$(getfacl -Ec /tmp/acl_exec)"
grep -Fx 'user::rwx' <<<"$acl"
grep -Fx 'mask::rw-' <<<"$acl"
systemd-tmpfiles --create - <<EOF
a+ /tmp/acl_exec - - - - u:root:rwX
EOF
acl="$(getfacl -Ec /tmp/acl_exec)"
grep -Fx 'user:root:rwx' <<<"$acl"
grep -Fx 'mask::rw-' <<<"$acl"

# ACL_OTHER carries execute; mask does not
chmod 645 /tmp/acl_exec
setfacl -b -m u:root:rw,m::rw- /tmp/acl_exec

acl="$(getfacl -Ec /tmp/acl_exec)"
grep -Fx 'other::r-x' <<<"$acl"
grep -Fx 'mask::rw-' <<<"$acl"
systemd-tmpfiles --create - <<EOF
a+ /tmp/acl_exec - - - - u:root:rwX
EOF
acl="$(getfacl -Ec /tmp/acl_exec)"
grep -Fx 'user:root:rwx' <<<"$acl"
grep -Fx 'mask::rw-' <<<"$acl"

# A minimal ACL has no mask, so the owning group's execute bit counts
setfacl -b /tmp/acl_exec
chmod 610 /tmp/acl_exec
systemd-tmpfiles --create - <<EOF
a+ /tmp/acl_exec - - - - u:root:rwX
EOF
assert_in 'user:root:rwx' "$(getfacl -Ec /tmp/acl_exec)"

# An explicit execute permission on the same line also enables X
setfacl -b /tmp/acl_exec
chmod 600 /tmp/acl_exec
systemd-tmpfiles --create - <<EOF
a /tmp/acl_exec - - - - u:root:rwX,g:root:rx
EOF
assert_in 'user:root:rwx' "$(getfacl -Ec /tmp/acl_exec)"

# A masked owning-group execute bit does not enable X in append mode either
setfacl -b /tmp/acl_exec
chmod 600 /tmp/acl_exec
setfacl -m g::--x,m::rw- /tmp/acl_exec
acl="$(getfacl -Ec /tmp/acl_exec)"
grep -Fx 'group::--x' <<<"$acl"
grep -Fx 'mask::rw-' <<<"$acl"

systemd-tmpfiles --create - <<EOF
a+ /tmp/acl_exec - - - - u:root:rwX
EOF
acl="$(getfacl -Ec /tmp/acl_exec)"
grep -Fx 'user:root:rw-' <<<"$acl"
grep -Fx 'mask::rw-' <<<"$acl"

# An explicit mask also suppresses execute on another entry from the same rule
setfacl -b /tmp/acl_exec
chmod 600 /tmp/acl_exec

systemd-tmpfiles --create - <<EOF
a /tmp/acl_exec - - - - u:root:rwx,m::rw-,g:root:rwX
EOF
acl="$(getfacl -Ec /tmp/acl_exec)"
grep -Fx 'user:root:rwx' <<<"$acl"
grep -Fx 'group:root:rw-' <<<"$acl"
grep -Fx 'mask::rw-' <<<"$acl"

# The automatically calculated mask must include the resolved X and remain stable on repeated runs
setfacl -b /tmp/acl_exec
chmod 670 /tmp/acl_exec

for _ in 1 2 3; do
    systemd-tmpfiles --create - <<EOF
a /tmp/acl_exec - - - - u:root:rw-,g::rwX
EOF
    acl="$(getfacl -Ec /tmp/acl_exec)"
    grep -Fx 'user:root:rw-' <<<"$acl"
    grep -Fx 'group::rwx' <<<"$acl"
    grep -Fx 'mask::rwx' <<<"$acl"
done

rm -f /tmp/acl_exec

# Recursive ACL rules should not flip the execute bit on newly created files
rm -rf /tmp/acl_dir
mkdir -p /tmp/acl_dir
systemd-tmpfiles --create - <<EOF
A /tmp/acl_dir - - - - u::rwX,g::rwX,m::rwX,d:m::rwX
EOF
acl="$(getfacl -Ec /tmp/acl_dir)"
grep -Fx 'user::rwx' <<<"$acl"
grep -Fx 'group::rwx' <<<"$acl"
grep -Fx 'mask::rwx' <<<"$acl"
grep -Fx 'default:user::rwx' <<<"$acl"
grep -Fx 'default:group::rwx' <<<"$acl"
grep -Fx 'default:mask::rwx' <<<"$acl"

# A default ACL bypasses umask; the file's creation mode limits the inherited mask
touch /tmp/acl_dir/test_default_acl_file
acl="$(getfacl -Ec /tmp/acl_dir/test_default_acl_file)"
assert_in 'user::rw-' "$acl"
assert_in 'group::rwx' "$acl"
assert_in 'mask::rw-' "$acl"

# The inherited raw group execute permission is masked on the new file.
systemd-tmpfiles --create - <<EOF
A /tmp/acl_dir - - - - u::rwX,g::rwX,m::rwX,d:m::rwX
EOF
acl="$(getfacl -Ec /tmp/acl_dir/test_default_acl_file)"
assert_in 'user::rw-' "$acl"
assert_in 'group::rw-' "$acl"
assert_in 'mask::rw-' "$acl"

systemd-tmpfiles --create - <<EOF
A /tmp/acl_dir - - - - u::rwX,g::rwX,m::rwX,d:m::rwX
EOF
acl="$(getfacl -Ec /tmp/acl_dir/test_default_acl_file)"
assert_in 'user::rw-' "$acl"
assert_in 'group::rw-' "$acl"
assert_in 'mask::rw-' "$acl"

rm -rf /tmp/acl_dir
