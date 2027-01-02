/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "label-util.h"
#include "path-util.h"
#include "selinux-util.h"
#include "smack-util.h"

int mac_label_context_new(const char *root, LabelContext **ret) {
        assert(ret);

        if (empty_or_root(root)) {
                *ret = NULL;
                return 0;
        }

        return mac_selinux_label_context_new(root, ret);
}

LabelContext* mac_label_context_free(LabelContext *c) {
        return mac_selinux_label_context_free(c);
}

static int init_internal(bool lazy) {
        int r;

        assert(!(mac_selinux_use() && mac_smack_use()));

        if (lazy)
                r = mac_selinux_init_lazy();
        else
                r = mac_selinux_init();
        if (r < 0)
                return r;

        return mac_smack_init();
}

int mac_init_lazy(void) {
        return init_internal(/* lazy= */ true);
}

int mac_init(void) {
        return init_internal(/* lazy= */ false);
}
