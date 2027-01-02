/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

#include "../basic/label-util.h"      /* IWYU pragma: export */

int mac_init(void);
int mac_init_lazy(void);

int mac_label_context_new(const char *root, LabelContext **ret);
LabelContext* mac_label_context_free(LabelContext *c);
DEFINE_TRIVIAL_CLEANUP_FUNC(LabelContext*, mac_label_context_free);
