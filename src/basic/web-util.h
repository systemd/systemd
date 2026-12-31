/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

bool http_url_is_valid(const char *url) _pure_;
bool file_url_is_valid(const char *url) _pure_;
bool documentation_url_is_valid(const char *url) _pure_;

/* Our own "provider:[/path/to/socket]/resource" URL scheme, for acquiring resources from local Varlink services */
int provider_url_parse(const char *url, char **ret_socket, char **ret_resource);
bool provider_url_is_valid(const char *url);
bool http_header_valid(const char *header) _pure_;
bool http_etag_is_valid(const char *etag) _pure_;

bool http_field_name_is_valid(const char *name) _pure_;
bool http_field_value_is_valid(const char *value) _pure_;
bool http_field_name_is_client_owned(const char *name) _pure_;
const char* http_headers_find_client_owned(char * const *headers) _pure_;

int http_url_get_origin(const char *url, char **ret);

/* The maximum number of additional HTTP request header fields we accept from external sources */
#define HTTP_HEADERS_MAX 64U

int http_headers_parse(FILE *f, char ***ret);
int http_headers_format(char * const *headers, char **ret);

/* Client side: parses the "Content-Range:" header of a 206 response */
int parse_content_range(const char *s, uint64_t *ret_start, uint64_t *ret_end, uint64_t *ret_total);
/* Server side: parses the "Range:" header of a request */
int parse_http_range(const char *s, uint64_t size, uint64_t *ret_start, uint64_t *ret_length);

/* Writes the string to the stream, escaped for use in HTML text and in quoted HTML attribute values */
void fputs_html_escaped(const char *s, FILE *f);

typedef enum UrlEscapeFlags {
        URL_ESCAPE_TILDE     = 1 << 0, /* Escape "~" too, even though RFC 3986 lists it as unreserved */
        URL_ESCAPE_LOWERCASE = 1 << 1, /* Use lowercase hex digits instead of the uppercase ones RFC 3986 recommends */
} UrlEscapeFlags;

/* Percent-encodes everything except for the unreserved characters of RFC 3986, i.e. escapes the string for
 * use as a single URL path component or query parameter. NULL is treated like the empty string. */
char* urlescape_full(const char *s, UrlEscapeFlags flags);
static inline char* urlescape(const char *s) {
        return urlescape_full(s, /* flags= */ 0);
}
