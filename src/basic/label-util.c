/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>

#include "label-util.h"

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

int label_ops_post(int dir_fd, const char *path, bool created, LabelContext *label_context) {
        if (!label_ops || !label_ops->post)
                return 0;

        return label_ops->post(dir_fd, path, created, label_context);
}

int label_ops_fix(
                int atfd,
                const char *inode_path, /* path of inode to apply label to */
                const char *label_path, /* path to use as database lookup key in label database (typically same as inode_path, but not always) */
                LabelFixFlags flags,
                LabelContext *label_context) {

        if (atfd < 0 && atfd != AT_FDCWD)
                return -EBADF;

        if (!inode_path && atfd < 0) /* We need at least one of atfd and an inode path */
                return -EINVAL;

        /* If both atfd and inode_path are specified, we take the specified path relative to atfd which must be an fd to a dir.
         *
         * If only atfd is specified (and inode_path is NULL), we'll operate on the inode the atfd refers to.
         *
         * If atfd is AT_FDCWD then we'll operate on the inode the path refers to.
         */

        if (!label_ops || !label_ops->fix)
                return 0;

        return label_ops->fix(atfd, inode_path, label_path, flags, label_context);
}
