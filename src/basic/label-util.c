/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "label-util.h"
#include "path-util.h"

static const LabelOps *label_ops = NULL;

int label_ops_set(const LabelOps *ops) {
        assert(ops);

        if (label_ops == ops) /* Already installed? Then this is a NOP. */
                return 0;
        if (label_ops)
                return -EBUSY;

        label_ops = ops;
        return 0;
}

void label_ops_reset(const LabelOps *ops) {
        /* If 'ops' is specified, only uninstalls the label operations if they are the ones currently
         * installed. If NULL, uninstalls whatever is installed. */

        if (ops && label_ops != ops)
                return;

        label_ops = NULL;
}

int label_ops_pre(int dir_fd, const char *path, mode_t mode, LabelContext *label_context) {
        if (!label_ops || !label_ops->pre)
                return 0;

        return label_ops->pre(dir_fd, path, mode, label_context);
}

int label_ops_post_full(
                int dir_fd,
                const char *path,
                const char *label_path, /* absolute path to use as database lookup key, if NULL derived from the inode */
                bool created,
                LabelContext *label_context) {

        assert(!label_path || path_is_absolute(label_path));

        if (!label_ops || !label_ops->post)
                return 0;

        return label_ops->post(dir_fd, path, label_path, created, label_context);
}
