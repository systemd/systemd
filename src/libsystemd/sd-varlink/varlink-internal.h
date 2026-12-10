/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <sys/socket.h>

#include "sd-varlink.h"

#include "json-stream.h"
#include "list.h"
#include "pidref.h"
#include "forward.h"

typedef enum VarlinkState {
        /* Client side states */
        VARLINK_IDLE_CLIENT,
        VARLINK_AWAITING_REPLY,
        VARLINK_AWAITING_REPLY_MORE,
        VARLINK_AWAITING_REPLY_UPGRADE,
        VARLINK_CALLING,
        VARLINK_CALLED,
        VARLINK_COLLECTING,
        VARLINK_COLLECTING_REPLY,
        VARLINK_PROCESSING_REPLY,

        /* Server side states */
        VARLINK_IDLE_SERVER,
        VARLINK_PROCESSING_METHOD,
        VARLINK_PROCESSING_METHOD_MORE,
        VARLINK_PROCESSING_METHOD_ONEWAY,
        VARLINK_PROCESSING_METHOD_UPGRADE,
        VARLINK_PROCESSED_METHOD,
        VARLINK_PROCESSED_METHOD_UPGRADE,
        VARLINK_PENDING_METHOD,
        VARLINK_PENDING_METHOD_MORE,
        VARLINK_PENDING_METHOD_UPGRADE,
        VARLINK_UPGRADING,

        /* Common states (only during shutdown) */
        VARLINK_PENDING_DISCONNECT,
        VARLINK_PENDING_TIMEOUT,
        VARLINK_PROCESSING_DISCONNECT,
        VARLINK_PROCESSING_TIMEOUT,
        VARLINK_PROCESSING_FAILURE,
        VARLINK_DISCONNECTED,

        _VARLINK_STATE_MAX,
        _VARLINK_STATE_INVALID = -EINVAL,
} VarlinkState;

/* Tests whether we are not yet disconnected. Note that this is true during all states where the connection
 * is still good for something, and false only when it's dead for good. This means: when we are
 * asynchronously connecting to a peer and the connect() is still pending, then this will return 'true', as
 * the connection is still good, and we are likely to be able to properly operate on it soon. */
#define VARLINK_STATE_IS_ALIVE(state)                   \
        IN_SET(state,                                   \
               VARLINK_IDLE_CLIENT,                     \
               VARLINK_AWAITING_REPLY,                  \
               VARLINK_AWAITING_REPLY_MORE,             \
               VARLINK_AWAITING_REPLY_UPGRADE,          \
               VARLINK_CALLING,                         \
               VARLINK_CALLED,                          \
               VARLINK_COLLECTING,                      \
               VARLINK_COLLECTING_REPLY,                \
               VARLINK_PROCESSING_REPLY,                \
               VARLINK_IDLE_SERVER,                     \
               VARLINK_PROCESSING_METHOD,               \
               VARLINK_PROCESSING_METHOD_MORE,          \
               VARLINK_PROCESSING_METHOD_ONEWAY,        \
               VARLINK_PROCESSING_METHOD_UPGRADE,       \
               VARLINK_PROCESSED_METHOD,                \
               VARLINK_PROCESSED_METHOD_UPGRADE,        \
               VARLINK_PENDING_METHOD,                  \
               VARLINK_PENDING_METHOD_MORE,             \
               VARLINK_PENDING_METHOD_UPGRADE,          \
               VARLINK_UPGRADING)

/* Tests whether we are expected to generate a method call reply, i.e. are processing a method call, except
 * one with the ONEWAY flag set. */
#define VARLINK_STATE_WANTS_REPLY(state)                \
        IN_SET(state,                                   \
               VARLINK_PROCESSING_METHOD,               \
               VARLINK_PROCESSING_METHOD_MORE,          \
               VARLINK_PROCESSING_METHOD_UPGRADE)

/* Tests whether a method call still needs a reply after dispatch has returned. */
#define VARLINK_STATE_IS_PENDING_METHOD(state)          \
        IN_SET(state,                                   \
               VARLINK_PENDING_METHOD,                  \
               VARLINK_PENDING_METHOD_MORE,             \
               VARLINK_PENDING_METHOD_UPGRADE)

typedef struct sd_varlink {
        unsigned n_ref;

        VarlinkState state;
        sd_varlink_server *server;

        /* Transport layer: input/output buffers, fd passing, output queue, read/write/parse
         * step functions, sd-event integration (input/output/time event sources, idle
         * timeout, description, peer credentials). The varlink-level state machine and
         * dispatch logic live in sd-varlink.c; everything else about moving bytes is
         * delegated. */
        JsonStream stream;

        /* Number of method calls we issued as client that have not been fully replied to yet. Must be zero
         * in VARLINK_IDLE_CLIENT state, and is reset to zero when the connection is closed. */
        unsigned n_pending;

        sd_varlink_reply_t reply_callback;
        sd_varlink_upgrade_t upgrade_callback;

        sd_json_variant *current;
        sd_json_variant *current_collected;
        sd_varlink_reply_flags_t current_reply_flags;
        sd_varlink_symbol *current_method;

        /* The fiber that runs the method call pending on this (server side) connection. We don't take a
         * reference on the fiber. The fiber clears this field when it is freed. */
        sd_future *fiber;

        int *pushed_fds;
        size_t n_pushed_fds;

        sd_json_variant *previous;
        int *previous_fds;
        size_t n_previous_fds;
        char *sentinel;

        void *userdata;

        sd_event_source *quit_event_source;
        sd_event_source *defer_event_source;

        PidRef exec_pidref;

        /* Kernel-derived identifier of the connection, stable across execve(), see
         * sd_varlink_get_connection_id(). Calculated lazily. */
        char *connection_id;

        /* The method call pending on this (server side) connection shall be kept across serialization. Reset
         * whenever the pending method call is completed. */
        bool serialize_pending;

        /* All connections of a server */
        LIST_FIELDS(sd_varlink, connections);
} sd_varlink;

typedef struct VarlinkServerSocket VarlinkServerSocket;

struct VarlinkServerSocket {
        sd_varlink_server *server;

        int fd;
        char *address;

        sd_event_source *event_source;

        LIST_FIELDS(VarlinkServerSocket, sockets);
};

typedef struct sd_varlink_server {
        unsigned n_ref;
        sd_varlink_server_flags_t flags;

        LIST_HEAD(VarlinkServerSocket, sockets);

        LIST_HEAD(sd_varlink, connections);
        Hashmap *unclaimed;            /* Connection id → sd_varlink*, for deserialized connections with
                                        * pending method calls not claimed yet */
        Hashmap *claimed;              /* Same, for connections already claimed */

        Hashmap *methods;              /* Fully qualified symbol name of a method → sd_varlink_method_t */
        Hashmap *fiber_methods;        /* Fully qualified symbol name of a fiber method → sd_varlink_method_t */
        Hashmap *interfaces;           /* Fully qualified interface name → VarlinkInterface* */
        Hashmap *symbols;              /* Fully qualified symbol name of method/error → VarlinkSymbol* */
        sd_varlink_connect_t connect_callback;
        sd_varlink_disconnect_t disconnect_callback;

        sd_event *event;
        int64_t event_priority;

        Hashmap *by_uid;               /* UID_TO_PTR(uid) → UINT_TO_PTR(n_connections) */
        unsigned n_connections;
        unsigned connections_max;
        unsigned connections_per_uid_max;

        /* Relative timeouts for server connections; USEC_INFINITY = no timeout */
        usec_t idle_timeout;           /* Timeout when nothing is pending, no buffered input/output, etc. */
        usec_t read_timeout;           /* Timeout for a method call to be received completely. */

        bool exit_on_idle;

        void *userdata;

        char *description;
        char *vendor;
        char *product;
        char *version;
        char *url;
} sd_varlink_server;

#define varlink_log_errno(v, error, fmt, ...)                           \
        log_debug_errno(error, "%s: " fmt, varlink_description(v), ##__VA_ARGS__)

#define varlink_log(v, fmt, ...)                                        \
        log_debug("%s: " fmt, varlink_description(v), ##__VA_ARGS__)

#define varlink_server_log_errno(s, error, fmt, ...) \
        log_debug_errno(error, "%s: " fmt, varlink_server_description(s), ##__VA_ARGS__)

#define varlink_server_log(s, fmt, ...) \
        log_debug("%s: " fmt, varlink_server_description(s), ##__VA_ARGS__)

static inline const char* varlink_description(sd_varlink *v) {
        return (v ? json_stream_get_description(&v->stream) : NULL) ?: "varlink";
}

static inline const char* varlink_server_description(sd_varlink_server *s) {
        return (s ? s->description : NULL) ?: "varlink";
}

VarlinkServerSocket* varlink_server_socket_free(VarlinkServerSocket *ss);
DEFINE_TRIVIAL_CLEANUP_FUNC(VarlinkServerSocket *, varlink_server_socket_free);

int varlink_server_add_socket_event_source(sd_varlink_server *s, VarlinkServerSocket *ss);
