/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <stdio.h>

#include "replace-var.h"
#include "string-util.h"
#include "tests.h"

static char *lookup(const char *variable, void *userdata) {
        return strjoin("<<<", variable, ">>>");
}

TEST(replace_var) {
        char *r;

        ASSERT_NOT_NULL(r = replace_var("@@@foobar@xyz@HALLO@foobar@test@@testtest@TEST@...@@@", lookup, /* userdata= */ NULL));
        puts(r);
        ASSERT_STREQ(r, "@@@foobar@xyz<<<HALLO>>>foobar@test@@testtest<<<TEST>>>...@@@");
        free(r);
}

static void test_replace_var_list_one(const char *text, const char *expected) {
        _cleanup_free_ char *r = NULL;

        ASSERT_NOT_NULL(r = replace_var(text, lookup, /* userdata= */ NULL));
        ASSERT_STREQ(r, expected);
}

TEST(replace_var_list) {
        /* Lists are passed to the callback as they are */
        test_replace_var_list_one("@A:B@", "<<<A:B>>>");
        test_replace_var_list_one("x@A_A:B_B:C_C@y", "x<<<A_A:B_B:C_C>>>y");
        test_replace_var_list_one("@A@:@B@", "<<<A>>>:<<<B>>>");
        test_replace_var_list_one("@A:B@C:D@", "<<<A:B>>>C:D@");

        /* Malformed lists are not variables */
        test_replace_var_list_one("@:@", "@:@");
        test_replace_var_list_one("@A:@", "@A:@");
        test_replace_var_list_one("@:A@", "@:A@");
        test_replace_var_list_one("@A::B@", "@A::B@");
        test_replace_var_list_one("@A:b@", "@A:b@");
        test_replace_var_list_one("@A: B@", "@A: B@");
        test_replace_var_list_one("@A:B", "@A:B");
        test_replace_var_list_one("@A:", "@A:");

        /* The closing @ of a malformed list may still open a variable */
        test_replace_var_list_one("@A:@B@", "@A:<<<B>>>");
}

TEST(strreplace) {
        char *r;

        ASSERT_NOT_NULL(r = strreplace("XYZFFFFXYZFFFFXYZ", "XYZ", "ABC"));
        puts(r);
        ASSERT_STREQ(r, "ABCFFFFABCFFFFABC");
        free(r);
}

DEFINE_TEST_MAIN(LOG_INFO);
