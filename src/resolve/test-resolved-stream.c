/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <net/if.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "sd-event.h"

#include "dns-packet.h"
#include "dns-question.h"
#include "dns-rr.h"
#include "errno-util.h"
#include "fd-util.h"
#include "log.h"
#include "path-util.h"
#include "pidref.h"
#include "process-util.h"
#include "random-util.h"
#include "resolve-util.h"
#include "resolved-dns-stream.h"
#include "resolved-dns-stub.h"
#include "resolved-dnstls.h"
#include "resolved-manager.h"
#include "socket-util.h"
#include "sparse-endian.h"
#include "ssl-util.h"
#include "tests.h"
#include "time-util.h"

static union sockaddr_union server_address;

/* Bytes of the questions & answers used in the test, including TCP DNS 2-byte length prefix */
static const uint8_t QUESTION_A[] =  {
        0x00, 0x1D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 'e',
        'x' , 'a' , 'm' , 'p' , 'l' , 'e' , 0x03, 'c' , 'o' , 'm' , 0x00, 0x00, 0x01, 0x00, 0x01
};
static const uint8_t QUESTION_AAAA[] =  {
        0x00, 0x1D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 'e',
        'x' , 'a' , 'm' , 'p' , 'l' , 'e' , 0x03, 'c' , 'o' , 'm' , 0x00, 0x00, 0x1C, 0x00, 0x01
};
static const uint8_t ANSWER_A[] =  {
        0x00, 0x2D, 0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x07, 'e',
        'x' , 'a' , 'm' , 'p' , 'l' , 'e' , 0x03, 'c' , 'o' , 'm' , 0x00, 0x00, 0x01, 0x00, 0x01, 0xC0,
        0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x52, 0x8D, 0x00, 0x04, 0x5D, 0xB8, 0xD8, 0x22,
};
static const uint8_t ANSWER_AAAA[] =  {
        0x00, 0x39, 0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x07, 'e',
        'x' , 'a' , 'm' , 'p' , 'l' , 'e' , 0x03, 'c' , 'o' , 'm' , 0x00, 0x00, 0x1C, 0x00, 0x01, 0xC0,
        0x0C, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x54, 0x4B, 0x00, 0x10, 0x26, 0x06, 0x28, 0x00, 0x02,
        0x20, 0x00, 0x01, 0x02, 0x48, 0x18, 0x93, 0x25, 0xC8, 0x19, 0x46,
};

/**
 * A mock TCP DNS server that asserts certain questions are received
 * and replies with the same answer every time.
 */
static void receive_and_check_question(int fd, const uint8_t *expected_question,
                                       size_t question_size) {
        uint8_t *actual_question;
        size_t n_read = 0;

        actual_question = newa(uint8_t, question_size);
        while (n_read < question_size) {
                ssize_t r = ASSERT_OK_ERRNO(read(fd, actual_question + n_read, question_size - n_read));
                n_read += (size_t)r;
        }
        ASSERT_EQ(n_read, question_size);

        ASSERT_MEMEQ(expected_question, actual_question, question_size);
}

static void send_answer(int fd, const uint8_t *answer, size_t answer_size) {
        ASSERT_OK_EQ_ERRNO(write(fd, answer, answer_size), (ssize_t) answer_size);
}

/* Sends two answers together in a single write operation,
 * so they hopefully end up in a single TCP packet / TLS record */
static void send_answers_together(int fd,
                                  const uint8_t *answer1, size_t answer1_size,
                                  const uint8_t *answer2, size_t answer2_size) {
        uint8_t *answer;
        size_t answer_size = answer1_size + answer2_size;

        answer = newa(uint8_t, answer_size);
        memcpy(answer, answer1, answer1_size);
        memcpy(answer + answer1_size, answer2, answer2_size);
        ASSERT_OK_EQ_ERRNO(write(fd, answer, answer_size), (ssize_t) answer_size);
}

static void server_handle(int fd) {
        receive_and_check_question(fd, QUESTION_A, sizeof(QUESTION_A));
        send_answer(fd, ANSWER_A, sizeof(ANSWER_A));

        receive_and_check_question(fd, QUESTION_AAAA, sizeof(QUESTION_AAAA));
        send_answer(fd, ANSWER_AAAA, sizeof(ANSWER_AAAA));

        receive_and_check_question(fd, QUESTION_A, sizeof(QUESTION_A));
        receive_and_check_question(fd, QUESTION_AAAA, sizeof(QUESTION_AAAA));
        send_answers_together(fd, ANSWER_A, sizeof(ANSWER_A),
                                  ANSWER_AAAA, sizeof(ANSWER_AAAA));
}

static void *tcp_dns_server(void *p) {
        _cleanup_close_ int bindfd = -EBADF, acceptfd = -EBADF;

        bindfd = ASSERT_OK(xsocket(AF_INET, SOCK_STREAM, /* protocol= */ 0));
        ASSERT_OK(setsockopt_int(bindfd, SOL_SOCKET, SO_REUSEADDR, /* value= */ true));
        ASSERT_OK_ERRNO(bind(bindfd, &server_address.sa, sockaddr_len(&server_address)));
        ASSERT_OK_ERRNO(listen(bindfd, 1));
        acceptfd = ASSERT_OK_ERRNO(accept4(bindfd, NULL, NULL, SOCK_CLOEXEC));
        server_handle(acceptfd);
        return NULL;
}

#if ENABLE_DNS_OVER_TLS
/*
 * Spawns a DNS TLS server using the command line "openssl s_server" tool.
 */
static void *tls_dns_server(void *p) {
        int r;
        _cleanup_close_ int fd_server = -EBADF, fd_tls = -EBADF;
        _cleanup_free_ char *cert_path = NULL, *key_path = NULL;
        _cleanup_free_ char *bind_str = NULL;

        ASSERT_OK(get_testdata_dir("test-resolve/selfsigned.cert", &cert_path));
        ASSERT_OK(get_testdata_dir("test-resolve/selfsigned.key", &key_path));

        ASSERT_OK_ERRNO(asprintf(&bind_str, "%s:%d",
                                 IN_ADDR_TO_STRING(server_address.in.sin_family,
                                                   sockaddr_in_addr(&server_address.sa)),
                                 be16toh(server_address.in.sin_port)));

        /* We will hook one of the socketpair ends to OpenSSL's TLS server
         * stdin/stdout, so we will be able to read and write plaintext
         * from the other end's file descriptor like an usual TCP server */
        {
                int fd[2];
                ASSERT_OK(xsocketpair(AF_UNIX, SOCK_STREAM, /* protocol= */ 0, fd));
                fd_server = fd[0];
                fd_tls = fd[1];
        }

        _cleanup_(pidref_done) PidRef openssl_pidref = PIDREF_NULL;
        r = ASSERT_OK(pidref_safe_fork_full(
                        "(test-resolved-stream-tls-openssl)",
                        (int[]) { fd_tls, fd_tls, STDOUT_FILENO },
                        /* except_fds= */ NULL, /* n_except_fds= */ 0,
                        FORK_RESET_SIGNALS|FORK_CLOSE_ALL_FDS|FORK_DEATHSIG_SIGTERM|FORK_REARRANGE_STDIO|FORK_LOG|FORK_REOPEN_LOG,
                        &openssl_pidref));
        if (r == 0) {
                /* Child */
                r = execvp_safe("openssl", STRV_MAKE("openssl", "s_server", "-accept", bind_str,
                                                     "-key", key_path, "-cert", cert_path,
                                                     "-quiet", "-naccept", "3"));
                log_error_errno(r, "Failed to execute openssl: %m");
                log_error("exec failed, is something wrong with the 'openssl' command?");
                _exit(EXIT_FAILURE);
        } else {
                pthread_mutex_t *server_lock = (pthread_mutex_t *)p;

                server_handle(fd_server);

                /* Once the test is done kill the TLS server to release the port */
                ASSERT_EQ(pthread_mutex_lock(server_lock), 0);
                ASSERT_OK(pidref_kill(&openssl_pidref, SIGTERM));
                ASSERT_OK(pidref_wait_for_terminate(&openssl_pidref, /* ret_si= */ NULL));
                ASSERT_EQ(pthread_mutex_unlock(server_lock), 0);
        }

        return NULL;
}
#endif

static const char *TEST_DOMAIN = "example.com";
static const uint64_t EVENT_TIMEOUT_USEC = 5 * 1000 * 1000;

static void send_simple_question(DnsStream *stream, uint16_t type) {
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        _cleanup_(dns_question_unrefp) DnsQuestion *question = NULL;

        ASSERT_OK(dns_packet_new(&p, DNS_PROTOCOL_DNS, /* min_alloc_dsize= */ 0, DNS_PACKET_SIZE_MAX));
        ASSERT_NOT_NULL(question = dns_question_new(1));
        ASSERT_NOT_NULL(key = dns_resource_key_new(DNS_CLASS_IN, type, TEST_DOMAIN));
        ASSERT_OK(dns_question_add(question, key, /* flags= */ 0));
        ASSERT_OK(dns_packet_append_question(p, question));
        DNS_PACKET_HEADER(p)->qdcount = htobe16(dns_question_size(question));
        ASSERT_OK(dns_stream_write_packet(stream, p));
}

static const size_t MAX_RECEIVED_PACKETS = 2;
static DnsPacket *received_packets[2] = {};
static size_t n_received_packets = 0;

static int on_stream_packet(DnsStream *stream, DnsPacket *p) {
        ASSERT_LT(n_received_packets, MAX_RECEIVED_PACKETS);
        ASSERT_NOT_NULL(received_packets[n_received_packets++] = dns_packet_ref(p));
        return 0;
}

static int on_stream_complete_do_nothing(DnsStream *s, int error) {
        return 0;
}

#if ENABLE_DNS_OVER_TLS
static int stream_error = 0;

static int on_stream_complete_save_error(DnsStream *s, int error) {
        stream_error = error;
        return 0;
}
#endif

static int connect_to_server(void) {
        _cleanup_close_ int fd = -EBADF;
        int r = -1;

        fd = ASSERT_OK(xsocket(AF_INET, SOCK_STREAM, /* protocol= */ 0));

        /* Bind to a different loopback address so we can't connect to ourselves if the kernel picks the
         * server's port as our source port before the server starts listening. */
        const union sockaddr_union client_address = {
                .in.sin_family = AF_INET,
                .in.sin_addr.s_addr = htobe32(INADDR_LOCALADDRESS),
        };
        ASSERT_OK_ERRNO(bind(fd, &client_address.sa, sizeof(client_address.in)));

        /* The server may not be up immediately, so try to connect a few times before failing */
        for (int i = 0; i < 100; i++) {
                r = connect(fd, &server_address.sa, sockaddr_len(&server_address));
                if (r >= 0)
                        break;
                usleep_safe(EVENT_TIMEOUT_USEC / 100);
        }
        ASSERT_OK_ERRNO(r);

        /* systemd-resolved uses (and requires) the socket to be in nonblocking mode */
        ASSERT_OK_ERRNO(fcntl(fd, F_SETFL, O_NONBLOCK));

        return TAKE_FD(fd);
}

static void test_dns_stream(bool tls) {
        Manager manager = {};
#if ENABLE_DNS_OVER_TLS
        _cleanup_(dnstls_server_data_done) DnsTlsServerData server_data = {};
#endif
         _cleanup_(dns_stream_unrefp) DnsStream *stream = NULL;
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_close_ int clientfd = -EBADF;

        void *(*server_entrypoint)(void *);
        pthread_t server_thread;
        pthread_mutex_t server_lock;

        log_info("test-resolved-stream: Started %s test", tls ? "TLS" : "TCP");

#if ENABLE_DNS_OVER_TLS
        if (tls)
                /* For TLS mode, use DNS_OVER_TLS_OPPORTUNISTIC instead of DNS_OVER_TLS_YES, just to make
                 * certificate validation more lenient, allowing us to use self-signed certificates.  We
                 * never downgrade, everything we test always goes over TLS */
                manager.dns_over_tls_mode = DNS_OVER_TLS_OPPORTUNISTIC;
#endif

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        /* Set up a mock DNS (over TCP or TLS) server */
        server_entrypoint = tcp_dns_server;
#if ENABLE_DNS_OVER_TLS
        if (tls)
                server_entrypoint = tls_dns_server;
#endif
        ASSERT_EQ(pthread_mutex_init(&server_lock, NULL), 0);
        ASSERT_EQ(pthread_mutex_lock(&server_lock), 0);
        ASSERT_EQ(pthread_create(&server_thread, NULL, server_entrypoint, &server_lock), 0);

        /* Create a socket client and connect to the TCP or TLS server */
        clientfd = connect_to_server();

        /* Initialize DNS stream (disabling the default self-destruction
           behaviour when no complete callback is set). It takes over the fd only on success. */
        ASSERT_OK(dns_stream_new(&manager, &stream, DNS_STREAM_LOOKUP, DNS_PROTOCOL_DNS,
                                 clientfd, /* tfo_address= */ NULL, on_stream_packet, on_stream_complete_do_nothing,
                                 DNS_STREAM_DEFAULT_TIMEOUT_USEC));
        TAKE_FD(clientfd);
#if ENABLE_DNS_OVER_TLS
        if (tls) {
                ASSERT_OK(dnstls_manager_init(&manager));
                ASSERT_OK(dnstls_stream_connect_tls(
                                        stream,
                                        /* server_name= */ NULL,
                                        server_address.sa.sa_family,
                                        sockaddr_in_addr(&server_address.sa),
                                        /* verify= */ manager.dns_over_tls_mode == DNS_OVER_TLS_YES,
                                        &server_data));
        }
#endif

        /* Test: Question of type A and associated answer */
        log_info("test-resolved-stream: A record");
        send_simple_question(stream, DNS_TYPE_A);
        while (n_received_packets != 1)
                ASSERT_OK_POSITIVE(sd_event_run(event, EVENT_TIMEOUT_USEC));
        ASSERT_NOT_NULL(DNS_PACKET_DATA(received_packets[0]));
        ASSERT_MEMEQ(DNS_PACKET_DATA(received_packets[0]),
                     ANSWER_A + 2, sizeof(ANSWER_A) - 2);
        dns_packet_unref(TAKE_PTR(received_packets[0]));
        n_received_packets = 0;

        /* Test: Question of type AAAA and associated answer */
        log_info("test-resolved-stream: AAAA record");
        send_simple_question(stream, DNS_TYPE_AAAA);
        while (n_received_packets != 1)
                ASSERT_OK_POSITIVE(sd_event_run(event, EVENT_TIMEOUT_USEC));
        ASSERT_NOT_NULL(DNS_PACKET_DATA(received_packets[0]));
        ASSERT_MEMEQ(DNS_PACKET_DATA(received_packets[0]),
                     ANSWER_AAAA + 2, sizeof(ANSWER_AAAA) - 2);
        dns_packet_unref(TAKE_PTR(received_packets[0]));
        n_received_packets = 0;

        /* Test: Question of type A and AAAA and associated answers
         * Both answers are sent back in a single packet or TLS record
         * (tests the fix of PR #22132: "Fix DoT timeout on multiple answer records") */
        log_info("test-resolved-stream: A + AAAA record");
        send_simple_question(stream, DNS_TYPE_A);
        send_simple_question(stream, DNS_TYPE_AAAA);

        while (n_received_packets != 2)
                ASSERT_OK_POSITIVE(sd_event_run(event, EVENT_TIMEOUT_USEC));
        ASSERT_NOT_NULL(DNS_PACKET_DATA(received_packets[0]));
        ASSERT_NOT_NULL(DNS_PACKET_DATA(received_packets[1]));
        ASSERT_MEMEQ(DNS_PACKET_DATA(received_packets[0]),
                     ANSWER_A + 2, sizeof(ANSWER_A) - 2);
        ASSERT_MEMEQ(DNS_PACKET_DATA(received_packets[1]),
                     ANSWER_AAAA + 2, sizeof(ANSWER_AAAA) - 2);
        dns_packet_unref(TAKE_PTR(received_packets[0]));
        dns_packet_unref(TAKE_PTR(received_packets[1]));
        n_received_packets = 0;

#if ENABLE_DNS_OVER_TLS
        if (tls) {
                /* Shutting down the stream saves the TLS session for resumption, along with the fact that
                 * the server certificate wasn't verified */
                ASSERT_OK(dnstls_stream_shutdown(stream, /* error= */ 0));
                ASSERT_NOT_NULL(server_data.session);
                ASSERT_FALSE(server_data.session_verified);

                /* Close the connection, so that the server accepts the next one */
                stream = dns_stream_unref(stream);

                /* A session negotiated with verification is kept and offered for resumption when
                 * verification is required. The server's self-signed certificate never verifies, hence
                 * pretend that it was, and only check that the session isn't dropped when connecting. */
                SSL_SESSION *session = server_data.session;
                server_data.session_verified = true;
                clientfd = connect_to_server();
                ASSERT_OK(dns_stream_new(&manager, &stream, DNS_STREAM_LOOKUP, DNS_PROTOCOL_DNS,
                                         clientfd, /* tfo_address= */ NULL, on_stream_packet, on_stream_complete_do_nothing,
                                         DNS_STREAM_DEFAULT_TIMEOUT_USEC));
                TAKE_FD(clientfd);
                ASSERT_OK(dnstls_stream_connect_tls(
                                        stream,
                                        /* server_name= */ NULL,
                                        server_address.sa.sa_family,
                                        sockaddr_in_addr(&server_address.sa),
                                        /* verify= */ true,
                                        &server_data));
                ASSERT_PTR_EQ(server_data.session, session);
                ASSERT_TRUE(server_data.session_verified);
                stream = dns_stream_unref(stream);
                server_data.session_verified = false;

                /* Once verification is required, that session must not be resumed, as resuming a session
                 * skips verifying the certificate. Hence it is forgotten, a full handshake is done, and that
                 * fails, as the server's self-signed certificate doesn't verify. */
                clientfd = connect_to_server();
                ASSERT_OK(dns_stream_new(&manager, &stream, DNS_STREAM_LOOKUP, DNS_PROTOCOL_DNS,
                                         clientfd, /* tfo_address= */ NULL, on_stream_packet, on_stream_complete_save_error,
                                         DNS_STREAM_DEFAULT_TIMEOUT_USEC));
                TAKE_FD(clientfd);
                ASSERT_OK(dnstls_stream_connect_tls(
                                        stream,
                                        /* server_name= */ NULL,
                                        server_address.sa.sa_family,
                                        sockaddr_in_addr(&server_address.sa),
                                        /* verify= */ true,
                                        &server_data));
                ASSERT_NULL(server_data.session);

                while (stream_error == 0)
                        ASSERT_OK_POSITIVE(sd_event_run(event, EVENT_TIMEOUT_USEC));

                /* Make sure the handshake failed because the certificate didn't verify, and not for some
                 * other reason */
                ASSERT_EQ(stream_error, ECONNREFUSED);
                ASSERT_EQ(sym_SSL_get_verify_result(stream->dnstls_data.ssl),
                          (long) X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT);
                ASSERT_EQ(n_received_packets, 0U);

                /* A failed handshake leaves no session to resume */
                ASSERT_NULL(server_data.session);

                stream = dns_stream_unref(stream);
                dnstls_manager_free(&manager);
        }
#endif

        /* Stop the DNS server */
        ASSERT_EQ(pthread_mutex_unlock(&server_lock), 0);
        ASSERT_EQ(pthread_join(server_thread, NULL), 0);
        ASSERT_EQ(pthread_mutex_destroy(&server_lock), 0);

        log_info("test-resolved-stream: Finished %s test", tls ? "TLS" : "TCP");
}

TEST(dns_stream_without_tls) {
        test_dns_stream(/* tls= */ false);
}

TEST(dns_stream_with_tls) {
#if ENABLE_DNS_OVER_TLS
        if (system("openssl version >/dev/null 2>&1") != 0)
                return (void) log_tests_skipped("openssl command does not seem to be available");

        test_dns_stream(/* tls= */ true);
#else
        return (void) log_tests_skipped("DNS over TLS is disabled");
#endif
}

static int connect_to_listener(const union sockaddr_union *sa) {
        _cleanup_close_ int fd = -EBADF;

        fd = ASSERT_OK(xsocket(AF_INET, SOCK_STREAM, /* protocol= */ 0));
        ASSERT_OK_ERRNO(connect(fd, &sa->sa, sockaddr_len(sa)));

        return TAKE_FD(fd);
}

TEST(dns_stream_accept_batch) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_close_ int listen_fd = -EBADF;
        union sockaddr_union sa = {
                .in.sin_family = AF_INET,
                .in.sin_addr.s_addr = htobe32(INADDR_LOOPBACK),
        };
        socklen_t salen = sizeof(sa.in);
        DnsStubListenerExtra extra = {};
        Manager manager = {};
        int dropped_fds[DNS_STREAM_LISTEN_ACCEPT_MAX + 3], client_fds[3];
        char c;

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        listen_fd = ASSERT_OK(xsocket(AF_INET, SOCK_STREAM|SOCK_NONBLOCK, /* protocol= */ 0));
        ASSERT_OK_ERRNO(bind(listen_fd, &sa.sa, salen));
        ASSERT_OK_ERRNO(listen(listen_fd, SOMAXCONN));
        ASSERT_OK_ERRNO(getsockname(listen_fd, &sa.sa, &salen));

        /* Pretend we are way above the limit on concurrent streams: pending connections must be accepted
         * and dropped, at most DNS_STREAM_LISTEN_ACCEPT_MAX per call, and the queue must keep draining. */
        manager.n_dns_streams[DNS_STREAM_STUB] = 1000;

        FOREACH_ELEMENT(fd, dropped_fds) {
                *fd = connect_to_listener(&sa);
                ASSERT_OK_ERRNO(setsockopt(*fd, SOL_SOCKET, SO_RCVTIMEO,
                                           TIMEVAL_STORE(EVENT_TIMEOUT_USEC), sizeof(struct timeval)));
        }

        dns_stream_accept_batch(&manager, listen_fd, DNS_STREAM_STUB, /* stub_listener_extra= */ NULL,
                                on_stream_packet, on_stream_complete_do_nothing,
                                DNS_STREAM_DEFAULT_TIMEOUT_USEC);

        ASSERT_NULL(manager.dns_streams);
        ASSERT_EQ(manager.n_dns_streams[DNS_STREAM_STUB], 1000U);

        /* Connections are accepted in order. Wait for EOF on the first batch, as even on loopback the
         * TCP FIN may still be in flight. The remaining connections should still be queued. */
        for (size_t i = 0; i < ELEMENTSOF(dropped_fds); i++)
                if (i < DNS_STREAM_LISTEN_ACCEPT_MAX)
                        ASSERT_OK_ZERO_ERRNO(recv(dropped_fds[i], &c, sizeof(c), 0));
                else
                        ASSERT_ERROR_ERRNO(recv(dropped_fds[i], &c, sizeof(c), MSG_DONTWAIT), EAGAIN);

        dns_stream_accept_batch(&manager, listen_fd, DNS_STREAM_STUB, /* stub_listener_extra= */ NULL,
                                on_stream_packet, on_stream_complete_do_nothing,
                                DNS_STREAM_DEFAULT_TIMEOUT_USEC);

        ASSERT_NULL(manager.dns_streams);
        ASSERT_ERROR_ERRNO(accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC), EAGAIN);
        FOREACH_ELEMENT(fd, dropped_fds) {
                ASSERT_OK_ZERO_ERRNO(recv(*fd, &c, sizeof(c), 0));
                *fd = safe_close(*fd);
        }

        /* Once we are below the limit again, new connections are accepted again */
        manager.n_dns_streams[DNS_STREAM_STUB] = 0;

        FOREACH_ELEMENT(fd, client_fds)
                *fd = connect_to_listener(&sa);

        dns_stream_accept_batch(&manager, listen_fd, DNS_STREAM_STUB, &extra,
                                on_stream_packet, on_stream_complete_do_nothing,
                                DNS_STREAM_DEFAULT_TIMEOUT_USEC);

        ASSERT_EQ(manager.n_dns_streams[DNS_STREAM_STUB], ELEMENTSOF(client_fds));
        ASSERT_ERROR_ERRNO(accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC), EAGAIN);
        LIST_FOREACH(streams, stream, manager.dns_streams) {
                ASSERT_EQ(stream->type, DNS_STREAM_STUB);
                ASSERT_EQ(stream->protocol, DNS_PROTOCOL_DNS);
                ASSERT_PTR_EQ(stream->stub_listener_extra, &extra);
        }

        /* The accepted streams' references are left dangling for the complete callback, drop them here */
        while (manager.dns_streams)
                dns_stream_unref(manager.dns_streams);
        ASSERT_EQ(manager.n_dns_streams[DNS_STREAM_STUB], 0U);

        close_many(client_fds, ELEMENTSOF(client_fds));

        /* LLMNR streams get the LLMNR protocol, and are never associated with a stub listener */
        FOREACH_ELEMENT(fd, client_fds)
                *fd = connect_to_listener(&sa);

        dns_stream_accept_batch(&manager, listen_fd, DNS_STREAM_LLMNR_RECV, /* stub_listener_extra= */ NULL,
                                on_stream_packet, /* complete= */ NULL,
                                DNS_STREAM_DEFAULT_TIMEOUT_USEC);

        ASSERT_EQ(manager.n_dns_streams[DNS_STREAM_LLMNR_RECV], ELEMENTSOF(client_fds));
        LIST_FOREACH(streams, stream, manager.dns_streams) {
                ASSERT_EQ(stream->type, DNS_STREAM_LLMNR_RECV);
                ASSERT_EQ(stream->protocol, DNS_PROTOCOL_LLMNR);
                ASSERT_NULL(stream->stub_listener_extra);
        }

        while (manager.dns_streams)
                dns_stream_unref(manager.dns_streams);
        ASSERT_EQ(manager.n_dns_streams[DNS_STREAM_LLMNR_RECV], 0U);

        close_many(client_fds, ELEMENTSOF(client_fds));
}

TEST(dns_stream_accept_batch_error) {
        _cleanup_(sd_event_unrefp) sd_event *event = NULL;
        _cleanup_close_ int fd = -EBADF;
        union sockaddr_union sa = {
                .in.sin_family = AF_INET,
                .in.sin_addr.s_addr = htobe32(INADDR_LOOPBACK),
        };
        Manager manager = {};

        ASSERT_OK(sd_event_new(&event));
        manager.event = event;

        /* accept() on a socket that is not listening fails with EINVAL, i.e. with an error that is not
         * transient. It must be logged and ignored, without creating a stream. */
        fd = ASSERT_OK(xsocket(AF_INET, SOCK_STREAM|SOCK_NONBLOCK, /* protocol= */ 0));
        ASSERT_OK_ERRNO(bind(fd, &sa.sa, sizeof(sa.in)));
        ASSERT_ERROR_ERRNO(accept4(fd, NULL, NULL, SOCK_CLOEXEC), EINVAL);

        dns_stream_accept_batch(&manager, fd, DNS_STREAM_STUB, /* stub_listener_extra= */ NULL,
                                on_stream_packet, on_stream_complete_do_nothing,
                                DNS_STREAM_DEFAULT_TIMEOUT_USEC);

        ASSERT_NULL(manager.dns_streams);
        ASSERT_EQ(manager.n_dns_streams[DNS_STREAM_STUB], 0U);
}

static int try_isolate_network(void) {
        _cleanup_close_ int socket_fd = -EBADF;
        int r;

        /* First test if CLONE_NEWUSER/CLONE_NEWNET can actually work for us, i.e. we can open the namespaces
         * and then still access the build dir we are run from. We do that in a child process since it's
         * nasty if we have to go back from the namespace once we entered it and realized it cannot work. */
        r = pidref_safe_fork("(usernstest)", FORK_DEATHSIG_SIGKILL|FORK_LOG|FORK_WAIT, /* ret= */ NULL);
        if (r == 0) { /* child */
                _cleanup_free_ char *rt = NULL, *d = NULL;

                if (unshare(CLONE_NEWUSER | CLONE_NEWNET) < 0) {
                        log_warning_errno(errno, "test-resolved-stream: Can't create user and network ns, running on host: %m");
                        _exit(EXIT_FAILURE);
                }

                ASSERT_OK(get_process_exe(/* pid= */ 0, &rt));
                ASSERT_OK(path_extract_directory(rt, &d));

                if (access(d, F_OK) < 0) {
                        log_warning_errno(errno, "test-resolved-stream: Can't access /proc/self/exe from user/network ns, running on host: %m");
                        _exit(EXIT_FAILURE);
                }

                _exit(EXIT_SUCCESS);
        }
        if (r == -EPROTO) /* EPROTO means nonzero exit code of child, i.e. the tests in the child failed */
                return 0;
        ASSERT_OK_POSITIVE(r);

        /* Now that we know that the unshare() is safe, let's actually do it */
        ASSERT_OK_ERRNO(unshare(CLONE_NEWUSER | CLONE_NEWNET));

        /* Bring up the loopback interface on the newly created network namespace */
        struct ifreq req = { .ifr_ifindex = 1 };
        socket_fd = ASSERT_OK(xsocket(AF_INET, SOCK_STREAM, /* protocol= */ 0));
        ASSERT_OK_ERRNO(ioctl(socket_fd, SIOCGIFNAME, &req));
        ASSERT_OK_ERRNO(ioctl(socket_fd, SIOCGIFFLAGS, &req));
        ASSERT_TRUE(FLAGS_SET(req.ifr_flags, IFF_LOOPBACK));
        req.ifr_flags |= IFF_UP;
        /* Do not assert on this, fails in the Ubuntu 24.04 CI environment */
        r = RET_NERRNO(ioctl(socket_fd, SIOCSIFFLAGS, &req));
        if (r < 0)
                return r;

        return 0;
}

static int intro(void) {
        int r;

        server_address = (union sockaddr_union) {
                .in.sin_family = AF_INET,
                .in.sin_port = htobe16(random_u64_range(UINT16_MAX - 1024) + 1024),
                .in.sin_addr.s_addr = htobe32(INADDR_LOOPBACK)
        };

        r = try_isolate_network();
        if (ERRNO_IS_NEG_PRIVILEGE(r))
                return log_tests_skipped("lacking privileges");
        ASSERT_OK(r);

        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_DEBUG, intro);
