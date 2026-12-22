/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <limits.h>
#include <unistd.h>

#include "login-util.h"
#include "string-util.h"

bool session_id_valid(const char *id) {

        if (isempty(id))
                return false;

        return in_charset(id, ALPHANUMERICAL);
}

bool device_access_id_is_valid(const char *id) {

        /* Validates the IDs used for granting sessions access to extra devices. "xaccess-" suffixed with the ID
         * is used as udev tag, hence only accept what results in a valid tag, see is_valid_tag() in
         * sd-device.c. */

        if (isempty(id))
                return false;

        if (strlen(id) > NAME_MAX - STRLEN("xaccess-"))
                return false;

        return in_charset(id, ALPHANUMERICAL "-_");
}

bool logind_running(void) {
        return access("/run/systemd/seats/", F_OK) >= 0;
}
