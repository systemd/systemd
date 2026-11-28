/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

/* The PIN clients authenticate with, shown on the console of the storage target */

/* What we show instead of the PIN where it must not be revealed */
#define ACCESS_PIN_PLACEHOLDER "<PIN>"

/* The PINs we generate consist of this many characters of the RFC 4648 base32 alphabet, i.e. carry 5 bits of
 * entropy per character, 40 bits in total */
#define ACCESS_PIN_ALPHABET UPPERCASE_LETTERS "234567"
#define ACCESS_PIN_CHARS 8U

/* The minimum and maximum length of a PIN we accept. PINs passed in must not be shorter than the ones we
 * generate. */
#define ACCESS_PIN_MIN ACCESS_PIN_CHARS
#define ACCESS_PIN_MAX 255U

int access_pin_generate(char **ret);

/* Checks whether the specified string is acceptable as PIN, i.e. 8…255 alphanumeric ASCII characters (which
 * avoids any need for quoting in the command lines we show, and in HTTP basic authentication) */
bool access_pin_is_valid(const char *pin) _pure_;
