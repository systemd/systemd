/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

typedef struct LabelOps {
        int (*pre)(int dir_fd, const char *path, mode_t mode, LabelContext *label_context);
        int (*post)(int dir_fd, const char *path, const char *label_path, bool created, LabelContext *label_context);
} LabelOps;

int label_ops_set(const LabelOps *label_ops);
void label_ops_reset(const LabelOps *ops);

int label_ops_pre(int dir_fd, const char *path, mode_t mode, LabelContext *label_context);
int label_ops_post_full(int dir_fd, const char *path, const char *label_path, bool created, LabelContext *label_context);
static inline int label_ops_post(int dir_fd, const char *path, bool created, LabelContext *label_context) {
        return label_ops_post_full(dir_fd, path, /* label_path= */ NULL, created, label_context);
}
