/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

#include "manifest-util.h"

/* Populates the specified directory with the inodes listed in a UAPI.16 manifest, acquiring the regular
 * files' contents from the sources the manifest lists for them. The manifest may be specified as local path
 * or as URL. If certificates are specified, the manifest must carry a signature by one of them, and every
 * file must be covered by a SHA256 digest. Only the specified fields are acted on, all others are ignored.
 * Returns 0 on success, and the number of inodes whose metadata could not be applied fully, as the file
 * system, the kernel or our privileges did not permit it, in ret_n_metadata_incomplete. */
int manifest_acquire(
                const char *manifest,
                const char *directory,
                X509 *const *certificates,
                size_t n_certificates,
                ManifestField fields,
                uint64_t *ret_n_metadata_incomplete);
