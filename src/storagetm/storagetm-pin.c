/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "alloc-util.h"
#include "random-util.h"
#include "storagetm-pin.h"
#include "string-util.h"

int access_pin_generate(char **ret) {
        assert(ret);

        /* A short PIN, so that it is easy to read off the screen and type, in the RFC 4648 base32 alphabet,
         * i.e. 40 bits of entropy in 8 characters. That alphabet lacks "0" and "1", hence they cannot be
         * confused with "O" and "I". Note that this provides only limited protection against brute force. */

        assert_cc(STRLEN(ACCESS_PIN_ALPHABET) == 32);
        assert_cc(ACCESS_PIN_CHARS * 5 < 64);

        uint64_t v = random_u64_range(UINT64_C(1) << (ACCESS_PIN_CHARS * 5));

        char *pin = new(char, ACCESS_PIN_CHARS + 1);
        if (!pin)
                return -ENOMEM;

        for (size_t i = 0; i < ACCESS_PIN_CHARS; i++)
                pin[i] = ACCESS_PIN_ALPHABET[(v >> (5 * i)) & 31];
        pin[ACCESS_PIN_CHARS] = 0;

        *ret = pin;
        return 0;
}

bool access_pin_is_valid(const char *pin) {
        if (!pin)
                return false;

        size_t l = strlen(pin);
        if (l < ACCESS_PIN_MIN || l > ACCESS_PIN_MAX)
                return false;

        return in_charset(pin, ALPHANUMERICAL);
}
