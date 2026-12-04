/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "forward.h"

/* Read-only HTTP(S) access to the exposed block devices (and their partitions), with an index.html and a
 * UAPI.16 manifest listing them. In HTTPS mode a self-signed certificate is generated for the lifetime of
 * the server, which clients may pin. */

typedef struct Context Context;
typedef struct ExposedDevice ExposedDevice;

typedef enum HttpMode {
        HTTP_NO,       /* no HTTP at all */
        HTTP_YES,      /* HTTPS, with an ephemeral self-signed certificate */
        HTTP_INSECURE, /* unencrypted HTTP */
        _HTTP_MODE_MAX,
        _HTTP_MODE_INVALID = -EINVAL,
} HttpMode;

/* The TCP ports to listen on by default */
#define STORAGETM_HTTPS_PORT_DEFAULT UINT16_C(443)
#define STORAGETM_HTTP_PORT_DEFAULT UINT16_C(80)

uint16_t http_mode_default_port(HttpMode m) _const_;

/* The user name and realm for HTTP basic authentication. The user name is only informational, the
 * PIN alone authenticates. */
#define STORAGETM_HTTP_USER "storagetm"
#define STORAGETM_HTTP_REALM "systemd-storagetm"

/* Starts the server, as configured in the http_mode and http_port fields of the context. Returns
 * -EOPNOTSUPP if libmicrohttpd (or for HTTPS OpenSSL) is not available. In HTTPS mode access to the devices
 * requires HTTP basic authentication with the context's PIN. */
int http_server_setup(Context *c, sd_event *event);
void http_server_done(Context *c);

/* Exposes the specified block device or regular file. Returns 0 if it is not exposed as its name is not
 * suitable or already taken, > 0 otherwise. The data is read via independent read-only file descriptors
 * opened from the device's. */
int http_server_add_device(Context *c, ExposedDevice *d);
void http_device_done(ExposedDevice *d);

/* Formats the URL of the index page, for the specified local address. Returns -EAFNOSUPPORT if the server
 * cannot be reached via the address' IP protocol, and -EOPNOTSUPP if it is not running. */
int http_server_format_url(Context *c, const struct local_address *a, char **ret);

/* Shows the URLs the server may be reached under */
int http_server_report(Context *c);
/* Shows how to acquire the specified device */
int http_device_report(ExposedDevice *d);
