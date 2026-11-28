/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "compress.h"
#include "import-common.h"

typedef struct RawImport RawImport;

typedef void (*RawImportFinished)(RawImport *i, int error, void *userdata);

int raw_import_new(RawImport **ret, sd_event *event, const char *image_root, RawImportFinished on_finished, void *userdata);
RawImport* raw_import_unref(RawImport *i);

DEFINE_TRIVIAL_CLEANUP_FUNC(RawImport*, raw_import_unref);

int raw_import_start(RawImport *i, int fd, const char *local, uint64_t offset, uint64_t size_max, uint64_t source_offset, uint64_t source_size, Compression compression, const struct iovec *decoded_checksum, ImportFlags flags);
