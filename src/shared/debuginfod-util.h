/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

int debuginfod_make_source_url(const char *build_id, const char *code_file, const char *code_line, char **ret);
