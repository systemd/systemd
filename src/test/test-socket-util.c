/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <fcntl.h>
#include <grp.h>
#include <linux/if_arp.h>
#include <linux/if_ether.h>
#include <linux/if_infiniband.h>
#include <linux/pidfd.h>
#include <linux/pkt_sched.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <poll.h>
#include <pthread.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <unistd.h>

#include "af-list.h"
#include "alloc-util.h"
#include "errno-util.h"
#include "escape.h"
#include "fd-util.h"
#include "fs-util.h"
#include "in-addr-util.h"
#include "io-util.h"
#include "iovec-util.h"
#include "label-util.h"
#include "log.h"
#include "path-util.h"
#include "pidfd-util.h"
#include "pidref.h"
#include "process-util.h"
#include "random-util.h"
#include "rm-rf.h"
#include "socket-util.h"
#include "tests.h"
#include "time-util.h"
#include "tmpfile-util.h"
#include "user-util.h"

assert_cc(SUN_PATH_LEN == 108);

TEST(ifname_valid) {
        ASSERT_TRUE(ifname_valid("foo"));
        ASSERT_TRUE(ifname_valid("eth0"));

        ASSERT_FALSE(ifname_valid("0"));
        ASSERT_FALSE(ifname_valid("99"));
        ASSERT_TRUE(ifname_valid("a99"));
        ASSERT_TRUE(ifname_valid("99a"));

        ASSERT_FALSE(ifname_valid(NULL));
        ASSERT_FALSE(ifname_valid(""));
        ASSERT_FALSE(ifname_valid(" "));
        ASSERT_FALSE(ifname_valid(" foo"));
        ASSERT_FALSE(ifname_valid("bar\n"));
        ASSERT_FALSE(ifname_valid("."));
        ASSERT_FALSE(ifname_valid(".."));
        ASSERT_TRUE(ifname_valid("foo.bar"));
        ASSERT_FALSE(ifname_valid("x:y"));

        ASSERT_TRUE(ifname_valid_full("xxxxxxxxxxxxxxx", /* flags= */ 0));
        ASSERT_FALSE(ifname_valid_full("xxxxxxxxxxxxxxxx", /* flags= */ 0));
        ASSERT_TRUE(ifname_valid_full("xxxxxxxxxxxxxxxx", IFNAME_VALID_ALTERNATIVE));
        ASSERT_TRUE(ifname_valid_full("xxxxxxxxxxxxxxxx", IFNAME_VALID_ALTERNATIVE));
        ASSERT_FALSE(ifname_valid_full("999", IFNAME_VALID_ALTERNATIVE));
        ASSERT_TRUE(ifname_valid_full("999", IFNAME_VALID_ALTERNATIVE | IFNAME_VALID_NUMERIC));
        ASSERT_FALSE(ifname_valid_full("0", IFNAME_VALID_ALTERNATIVE | IFNAME_VALID_NUMERIC));
}

static void test_socket_print_unix_one(const char *in, size_t len_in, const char *expected) {
        _cleanup_free_ char *out = NULL, *c = NULL;

        ASSERT_LE(len_in, SUN_PATH_LEN);
        SocketAddress a = { .sockaddr = { .un = { .sun_family = AF_UNIX } },
                            .size = offsetof(struct sockaddr_un, sun_path) + len_in,
                            .type = SOCK_STREAM,
        };
        memcpy(a.sockaddr.un.sun_path, in, len_in);

        ASSERT_OK(socket_address_print(&a, &out));
        ASSERT_NOT_NULL(c = cescape(in));
        log_info("\"%s\" → \"%s\" (expect \"%s\")", in, out, expected);
        ASSERT_STREQ(out, expected);
}

TEST(socket_print_unix) {
        /* Some additional tests for abstract addresses which we don't parse */

        test_socket_print_unix_one("\0\0\0\0", 4, "@\\000\\000\\000");
        test_socket_print_unix_one("@abs", 5, "@abs");
        test_socket_print_unix_one("\n", 2, "\\n");
        test_socket_print_unix_one("", 1, "<unnamed>");
        test_socket_print_unix_one("\0", 1, "<unnamed>");
        test_socket_print_unix_one("\0_________________________there's 108 characters in this string_____________________________________________", 108,
                                   "@_________________________there\\'s 108 characters in this string_____________________________________________");
        test_socket_print_unix_one("////////////////////////////////////////////////////////////////////////////////////////////////////////////", 108,
                                   "////////////////////////////////////////////////////////////////////////////////////////////////////////////");
        test_socket_print_unix_one("\0\a\b\n\255", 6, "@\\a\\b\\n\\255\\000");
}

TEST(sockaddr_equal) {
        union sockaddr_union a = {
                .in.sin_family = AF_INET,
                .in.sin_port = 0,
                .in.sin_addr.s_addr = htobe32(INADDR_ANY),
        };
        union sockaddr_union b = {
                .in.sin_family = AF_INET,
                .in.sin_port = 0,
                .in.sin_addr.s_addr = htobe32(INADDR_ANY),
        };
        union sockaddr_union c = {
                .in.sin_family = AF_INET,
                .in.sin_port = 0,
                .in.sin_addr.s_addr = htobe32(1234),
        };
        union sockaddr_union d = {
                .in6.sin6_family = AF_INET6,
                .in6.sin6_port = 0,
                .in6.sin6_addr = IN6ADDR_ANY_INIT,
        };
        union sockaddr_union e = {
                .vm.svm_family = AF_VSOCK,
                .vm.svm_port = 0,
                .vm.svm_cid = VMADDR_CID_ANY,
        };

        ASSERT_TRUE(sockaddr_equal(&a, &a));
        ASSERT_TRUE(sockaddr_equal(&a, &b));
        ASSERT_TRUE(sockaddr_equal(&d, &d));
        ASSERT_TRUE(sockaddr_equal(&e, &e));
        ASSERT_FALSE(sockaddr_equal(&a, &c));
        ASSERT_FALSE(sockaddr_equal(&b, &c));
        ASSERT_FALSE(sockaddr_equal(&a, &e));

        /* Ports must match too */
        union sockaddr_union f = a, g = d, h = e;
        f.in.sin_port = htobe16(53);
        g.in6.sin6_port = htobe16(53);
        h.vm.svm_port = 53;

        ASSERT_TRUE(sockaddr_equal(&f, &f));
        ASSERT_TRUE(sockaddr_equal(&g, &g));
        ASSERT_TRUE(sockaddr_equal(&h, &h));
        ASSERT_FALSE(sockaddr_equal(&a, &f));
        ASSERT_FALSE(sockaddr_equal(&d, &g));
        ASSERT_FALSE(sockaddr_equal(&e, &h));
}

TEST(socket_address_equal_unix) {
        ASSERT_OK_POSITIVE(socket_address_equal_unix("/run/foo", "/run/foo"));
        ASSERT_OK_ZERO(socket_address_equal_unix("/run/foo", "/run/bar"));
        ASSERT_OK_ZERO(socket_address_equal_unix("/run/foo", "/run/foobar"));

        ASSERT_OK_POSITIVE(socket_address_equal_unix("@foo", "@foo"));
        ASSERT_OK_ZERO(socket_address_equal_unix("@foo", "@bar"));
        ASSERT_OK_ZERO(socket_address_equal_unix("@foo", "@foobar"));

        /* A path and an abstract name never match, even if the names or the sizes are the same */
        ASSERT_OK_ZERO(socket_address_equal_unix("/foo", "@foo"));
        ASSERT_OK_ZERO(socket_address_equal_unix("@/foo", "/foo"));
        ASSERT_OK_ZERO(socket_address_equal_unix("/foo", "@foox"));

        ASSERT_ERROR(socket_address_equal_unix("foo", "/run/foo"), EPROTO);
        ASSERT_ERROR(socket_address_equal_unix("/run/foo", "vsock:2:1234"), EPROTO);
        ASSERT_ERROR(socket_address_equal_unix("/run/foo", "@"), EINVAL);
}

TEST(sockaddr_un_len) {
        static const struct sockaddr_un fs = {
                .sun_family = AF_UNIX,
                .sun_path = "/foo/bar/waldo",
        };

        static const struct sockaddr_un abstract = {
                .sun_family = AF_UNIX,
                .sun_path = "\0foobar",
        };

        ASSERT_EQ(sockaddr_un_len(&fs), offsetof(struct sockaddr_un, sun_path) + strlen(fs.sun_path) + 1);
        ASSERT_EQ(sockaddr_un_len(&abstract), offsetof(struct sockaddr_un, sun_path) + 1 + strlen(abstract.sun_path + 1));
}

TEST(sockaddr_ll_len) {
        union sockaddr_union sa = {
                .ll.sll_family = AF_PACKET,
        };

        /* Without any hardware type or address length, the plain structure size is used. */
        ASSERT_EQ(sockaddr_ll_len(&sa.ll), sizeof(struct sockaddr_ll));

        /* An Ethernet address fits into sll_addr. */
        sa.ll.sll_hatype = htobe16(ARPHRD_ETHER);
        sa.ll.sll_halen = ETH_ALEN;
        ASSERT_EQ(sockaddr_ll_len(&sa.ll), sizeof(struct sockaddr_ll));

        /* An InfiniBand address runs over sll_addr, and the length must cover it. */
        sa.ll.sll_hatype = htobe16(ARPHRD_INFINIBAND);
        sa.ll.sll_halen = INFINIBAND_ALEN;
        ASSERT_EQ(sockaddr_ll_len(&sa.ll), offsetof(struct sockaddr_ll, sll_addr) + INFINIBAND_ALEN);

        /* The kernel only looks at sll_halen when sending, hence the length must follow it even when
         * the hardware type is not set. */
        sa.ll.sll_hatype = 0;
        ASSERT_EQ(sockaddr_ll_len(&sa.ll), offsetof(struct sockaddr_ll, sll_addr) + INFINIBAND_ALEN);

        /* The largest address the helper accepts must still fit into the buffer reserved for it in
         * sockaddr_union. */
        sa.ll.sll_halen = HW_ADDR_MAX_SIZE;
        ASSERT_LE(sockaddr_ll_len(&sa.ll), sizeof(sa.ll_buffer));
}

TEST(in_addr_is_multicast) {
        union in_addr_union a, b;
        int f;

        ASSERT_OK(in_addr_from_string_auto("192.168.3.11", &f, &a));
        ASSERT_OK_EQ(in_addr_is_multicast(f, &a), 0);

        ASSERT_OK(in_addr_from_string_auto("224.0.0.1", &f, &a));
        ASSERT_OK_EQ(in_addr_is_multicast(f, &a), 1);

        ASSERT_OK(in_addr_from_string_auto("FF01:0:0:0:0:0:0:1", &f, &b));
        ASSERT_OK_EQ(in_addr_is_multicast(f, &b), 1);

        ASSERT_OK(in_addr_from_string_auto("2001:db8::c:69b:aeff:fe53:743e", &f, &b));
        ASSERT_OK_EQ(in_addr_is_multicast(f, &b), 0);
}

TEST(getpeercred_getpeergroups) {
        int r;

        r = ASSERT_OK(pidref_safe_fork("(getpeercred)", FORK_DEATHSIG_SIGTERM|FORK_LOG|FORK_WAIT, /* ret= */ NULL));

        if (r == 0) {
                static const gid_t gids[] = { 3, 4, 5, 6, 7 };
                _cleanup_free_ gid_t *our_gids = NULL;
                const gid_t *test_gids;
                size_t n_test_gids;
                uid_t test_uid;
                gid_t test_gid;
                struct ucred ucred;
                int pair[2] = EBADF_PAIR;

                if (geteuid() == 0 && !userns_has_single_user()) {
                        test_uid = 1;
                        test_gid = 2;
                        test_gids = gids;
                        n_test_gids = ELEMENTSOF(gids);

                        ASSERT_OK(fully_set_uid_gid(test_uid, test_gid, test_gids, n_test_gids));
                } else {
                        test_uid = getuid();
                        test_gid = getgid();

                        r = ASSERT_OK(getgroups_alloc(&our_gids));
                        test_gids = our_gids;
                        n_test_gids = (size_t) r;
                }

                ASSERT_OK(xsocketpair(AF_UNIX, SOCK_STREAM, /* protocol= */ 0, pair));

                ASSERT_OK(getpeercred(pair[0], &ucred));

                ASSERT_EQ(ucred.uid, test_uid);
                ASSERT_EQ(ucred.gid, test_gid);
                ASSERT_EQ(ucred.pid, getpid_cached());

                {
                        _cleanup_free_ gid_t *peer_groups = NULL;

                        r = ASSERT_OK_OR(getpeergroups(pair[0], &peer_groups), -EOPNOTSUPP, -ENOPROTOOPT);

                        if (r >= 0) {
                                ASSERT_MEMEQ_NN(peer_groups, sizeof(gid_t) * (size_t) r, test_gids, sizeof(gid_t) * n_test_gids);
                        }
                }

                safe_close_pair(pair);
                _exit(EXIT_SUCCESS);
        }
}

TEST(passfd_read) {
        static const char file_contents[] = "test contents for passfd";
        _cleanup_close_pair_ int pair[2] = EBADF_PAIR;
        int r;

        ASSERT_OK(xsocketpair_full(AF_UNIX, SOCK_DGRAM, /* protocol= */ 0, XSOCKET_ACCEPT_FD0, pair));

        r = ASSERT_OK(pidref_safe_fork("(passfd_read)", FORK_DEATHSIG_SIGTERM|FORK_LOG|FORK_WAIT, /* ret= */ NULL));

        if (r == 0) {
                /* Child */
                pair[0] = safe_close(pair[0]);

                char tmpfile[] = "/tmp/test-socket-util-passfd-read-XXXXXX";
                ASSERT_OK_ZERO(write_tmpfile(tmpfile, file_contents));

                _cleanup_close_ int tmpfd = ASSERT_OK(xopenat(AT_FDCWD, tmpfile, O_RDONLY));
                ASSERT_OK_ERRNO(unlink(tmpfile));

                ASSERT_OK_ZERO(send_one_fd(pair[1], tmpfd, MSG_DONTWAIT));
                _exit(EXIT_SUCCESS);
        }

        /* Parent */
        char buf[64];
        struct iovec iov = IOVEC_MAKE(buf, sizeof(buf)-1);
        _cleanup_close_ int fd = -EBADF;

        pair[1] = safe_close(pair[1]);

        ASSERT_OK_ZERO(receive_one_fd_iov(pair[0], &iov, 1, MSG_DONTWAIT, &fd));

        ASSERT_OK(fd);
        ssize_t n = ASSERT_OK_ERRNO(read(fd, buf, sizeof(buf)-1));
        buf[n] = 0;
        ASSERT_STREQ(buf, file_contents);

        /* recvmsg_safe() implies MSG_CMSG_CLOEXEC */
        int fl = ASSERT_OK_ERRNO(fcntl(fd, F_GETFD));
        ASSERT_TRUE(FLAGS_SET(fl, FD_CLOEXEC));
}

TEST(recvmsg_safe_packet) {
        /* AF_PACKET refuses MSG_CMSG_CLOEXEC with EINVAL, recvmsg_safe() must only pass it for AF_UNIX */
        _cleanup_close_ int fd = xsocket(AF_PACKET, SOCK_DGRAM|SOCK_NONBLOCK, /* protocol= */ 0);
        if (fd < 0) {
                if (ERRNO_IS_NEG_PRIVILEGE(fd) || ERRNO_IS_NEG_NOT_SUPPORTED(fd))
                        return (void) log_tests_skipped_errno(fd, "Failed to create AF_PACKET socket");
                ASSERT_OK(fd);
        }

        CMSG_BUFFER_TYPE(CMSG_SPACE(sizeof(int))) control = {};
        char buf[1];
        struct msghdr msg = {
                .msg_iov = &IOVEC_MAKE(buf, sizeof(buf)),
                .msg_iovlen = 1,
                .msg_control = &control,
                .msg_controllen = sizeof(control),
        };

        ASSERT_ERROR(recvmsg_safe(fd, &msg, MSG_DONTWAIT), EAGAIN);
}

static int make_loopback_udp_socket_full(int af, union sockaddr_union *ret) {
        assert(IN_SET(af, AF_INET, AF_INET6));
        assert(ret);

        _cleanup_close_ int fd = ASSERT_OK(xsocket(af, SOCK_DGRAM|SOCK_NONBLOCK, /* protocol= */ 0));
        union sockaddr_union sa = {};
        socklen_t salen;

        if (af == AF_INET) {
                sa.in = (struct sockaddr_in) {
                        .sin_family = AF_INET,
                        .sin_addr.s_addr = htobe32(INADDR_LOOPBACK),
                };
                salen = sizeof(sa.in);
        } else {
                sa.in6 = (struct sockaddr_in6) {
                        .sin6_family = AF_INET6,
                        .sin6_addr = in6addr_loopback,
                };
                salen = sizeof(sa.in6);
        }

        /* The loopback interface is down when running in a network namespace without networking, e.g. in
         * package build sandboxes. Depending on the kernel either bind() fails then, or bind() succeeds
         * but routing to the address fails. Check both, the latter via a connect() on a scratch
         * socket. */
        int r = RET_NERRNO(bind(fd, &sa.sa, salen));
        if (r >= 0) {
                ASSERT_OK_ERRNO(getsockname(fd, &sa.sa, &salen));

                _cleanup_close_ int probe_fd = ASSERT_OK(xsocket(af, SOCK_DGRAM, /* protocol= */ 0));
                r = RET_NERRNO(connect(probe_fd, &sa.sa, salen));
        }
        if (IN_SET(r, -EADDRNOTAVAIL, -ENETUNREACH)) {
                log_tests_skipped_errno(r, "Loopback address not available");
                return r;
        }
        ASSERT_OK(r);

        *ret = sa;
        return TAKE_FD(fd);
}

static int make_loopback_udp_socket(union sockaddr_union *ret) {
        return make_loopback_udp_socket_full(AF_INET, ret);
}

TEST(recvmsg_safe_short_name) {
        union sockaddr_union sa;
        _cleanup_close_ int fd = make_loopback_udp_socket(&sa);
        if (fd < 0)
                return;

        _cleanup_close_ int sender_fd = ASSERT_OK(xsocket(AF_INET, SOCK_DGRAM, /* protocol= */ 0));

        /* The kernel reports the full address length in msg_namelen even if the buffer is shorter, and
         * silently truncates the address. Such a truncated address must be refused. */
        socklen_t size;
        FOREACH_ARGUMENT(size, sizeof(sa_family_t) - 1, sizeof(struct sockaddr_in) - 1) {
                union sockaddr_union peer = {};
                char buf[4];
                struct msghdr msg = {
                        .msg_name = &peer,
                        .msg_namelen = size,
                        .msg_iov = &IOVEC_MAKE(buf, sizeof(buf)),
                        .msg_iovlen = 1,
                };

                ASSERT_OK_EQ_ERRNO(sendto(sender_fd, "foo", 4, /* flags= */ 0, &sa.sa, sizeof(sa.in)), (ssize_t) 4);
                ASSERT_OK_POSITIVE(fd_wait_for_event(fd, POLLIN, 5 * USEC_PER_SEC));
                ASSERT_ERROR(recvmsg_safe(fd, &msg, MSG_DONTWAIT), ENOTNAM);
                ASSERT_EQ(msg.msg_namelen, (socklen_t) sizeof(struct sockaddr_in));
        }

        /* The datagrams were consumed */
        ASSERT_OK_ZERO(fd_wait_for_event(fd, POLLIN, /* timeout= */ 0));
}

static void send_udp_from_port_zero(int raw_fd, uint16_t dest_port) {
        struct {
                struct udphdr udp;
                char payload[4];
        } _packed_ packet = {
                .udp.source = 0,
                .udp.dest = htobe16(dest_port),
                .udp.len = htobe16(sizeof(packet)),
                .udp.check = 0, /* no checksum, valid for IPv4 */
                .payload = "foo",
        };
        union sockaddr_union sa = {
                .in.sin_family = AF_INET,
                .in.sin_addr.s_addr = htobe32(INADDR_LOOPBACK),
        };

        ASSERT_OK_EQ_ERRNO(sendto(raw_fd, &packet, sizeof(packet), /* flags= */ 0, &sa.sa, sizeof(sa.in)), (ssize_t) sizeof(packet));
}

TEST(recvmsg_safe_port_zero) {
        _cleanup_close_ int raw_fd = xsocket(AF_INET, SOCK_RAW, IPPROTO_UDP);
        if (raw_fd < 0) {
                if (ERRNO_IS_NEG_PRIVILEGE(raw_fd) || ERRNO_IS_NEG_NOT_SUPPORTED(raw_fd))
                        return (void) log_tests_skipped_errno(raw_fd, "Failed to create raw UDP socket");
                ASSERT_OK(raw_fd);
        }

        union sockaddr_union sa;
        _cleanup_close_ int fd = make_loopback_udp_socket(&sa);
        if (fd < 0)
                return;
        uint16_t port = be16toh(sa.in.sin_port);
        ASSERT_GT(port, 0u);

        union sockaddr_union peer;
        char buf[16];
        struct msghdr msg = {
                .msg_name = &peer,
                .msg_iov = &IOVEC_MAKE(buf, sizeof(buf)),
                .msg_iovlen = 1,
        };

        /* A datagram from port 0 is suppressed, and with MSG_PEEK also dropped from the queue */
        send_udp_from_port_zero(raw_fd, port);
        ASSERT_OK_POSITIVE(fd_wait_for_event(fd, POLLIN, 5 * USEC_PER_SEC));
        msg.msg_namelen = sizeof(peer);
        ASSERT_ERROR(recvmsg_safe(fd, &msg, MSG_PEEK|MSG_DONTWAIT), EAGAIN);
        ASSERT_OK_ZERO(fd_wait_for_event(fd, POLLIN, /* timeout= */ 0));

        /* Same without MSG_PEEK */
        send_udp_from_port_zero(raw_fd, port);
        ASSERT_OK_POSITIVE(fd_wait_for_event(fd, POLLIN, 5 * USEC_PER_SEC));
        msg.msg_namelen = sizeof(peer);
        ASSERT_ERROR(recvmsg_safe(fd, &msg, MSG_DONTWAIT), EAGAIN);
        ASSERT_OK_ZERO(fd_wait_for_event(fd, POLLIN, /* timeout= */ 0));

        /* With RECVMSG_SAFE_ALLOW_PORT_ZERO it is let through */
        send_udp_from_port_zero(raw_fd, port);
        ASSERT_OK_POSITIVE(fd_wait_for_event(fd, POLLIN, 5 * USEC_PER_SEC));
        msg.msg_namelen = sizeof(peer);
        ASSERT_OK_EQ(recvmsg_safe_full(fd, &msg, MSG_DONTWAIT, RECVMSG_SAFE_ALLOW_PORT_ZERO), (ssize_t) 4);
        ASSERT_EQ(peer.sa.sa_family, AF_INET);
        ASSERT_EQ(peer.in.sin_port, 0);

        /* Without a msg_name we cannot know the port, hence the datagram is let through */
        send_udp_from_port_zero(raw_fd, port);
        ASSERT_OK_POSITIVE(fd_wait_for_event(fd, POLLIN, 5 * USEC_PER_SEC));
        msg.msg_name = NULL;
        msg.msg_namelen = 0;
        ASSERT_OK_EQ(recvmsg_safe(fd, &msg, MSG_DONTWAIT), (ssize_t) 4);
        msg.msg_name = &peer;

        /* A datagram from a regular port is let through */
        _cleanup_close_ int sender_fd = ASSERT_OK(xsocket(AF_INET, SOCK_DGRAM, /* protocol= */ 0));
        ASSERT_OK_EQ_ERRNO(sendto(sender_fd, "bar", 4, /* flags= */ 0, &sa.sa, sizeof(sa.in)), (ssize_t) 4);
        ASSERT_OK_POSITIVE(fd_wait_for_event(fd, POLLIN, 5 * USEC_PER_SEC));
        msg.msg_namelen = sizeof(peer);
        ASSERT_OK_EQ(recvmsg_safe(fd, &msg, MSG_DONTWAIT), (ssize_t) 4);
        ASSERT_STREQ(buf, "bar");
        ASSERT_EQ(peer.sa.sa_family, AF_INET);
        ASSERT_NE(peer.in.sin_port, 0);
}

TEST(passfd_contents_read) {
        _cleanup_close_pair_ int pair[2] = EBADF_PAIR;
        static const char file_contents[] = "test contents in the file";
        static const char wire_contents[] = "test contents on the wire";
        int r;

        ASSERT_OK(xsocketpair_full(AF_UNIX, SOCK_DGRAM, /* protocol= */ 0, XSOCKET_ACCEPT_FD0, pair));

        r = ASSERT_OK(pidref_safe_fork("(passfd_contents_read)", FORK_DEATHSIG_SIGTERM|FORK_LOG|FORK_WAIT, /* ret= */ NULL));

        if (r == 0) {
                /* Child */
                struct iovec iov = IOVEC_MAKE_STRING(wire_contents);
                char tmpfile[] = "/tmp/test-socket-util-passfd-contents-read-XXXXXX";

                pair[0] = safe_close(pair[0]);

                ASSERT_OK_ZERO(write_tmpfile(tmpfile, file_contents));

                _cleanup_close_ int tmpfd = ASSERT_OK(xopenat(AT_FDCWD, tmpfile, O_RDONLY));
                ASSERT_OK_ERRNO(unlink(tmpfile));

                ASSERT_OK_POSITIVE(send_one_fd_iov(pair[1], tmpfd, &iov, 1, MSG_DONTWAIT));
                _exit(EXIT_SUCCESS);
        }

        /* Parent */
        char buf[64];
        struct iovec iov = IOVEC_MAKE(buf, sizeof(buf)-1);
        _cleanup_close_ int fd = -EBADF;
        ssize_t k;

        pair[1] = safe_close(pair[1]);

        k = ASSERT_OK_POSITIVE(receive_one_fd_iov(pair[0], &iov, 1, MSG_DONTWAIT, &fd));
        buf[k] = 0;
        ASSERT_STREQ(buf, wire_contents);

        ASSERT_OK(fd);
        r = ASSERT_OK_ERRNO(read(fd, buf, sizeof(buf)-1));
        buf[r] = 0;
        ASSERT_STREQ(buf, file_contents);
}

TEST(receive_nopassfd) {
        _cleanup_close_pair_ int pair[2] = EBADF_PAIR;
        static const char wire_contents[] = "no fd passed here";
        int r;

        ASSERT_OK(xsocketpair(AF_UNIX, SOCK_DGRAM, /* protocol= */ 0, pair));

        r = ASSERT_OK(pidref_safe_fork("(receive_nopassfd)", FORK_DEATHSIG_SIGTERM|FORK_LOG|FORK_WAIT, /* ret= */ NULL));

        if (r == 0) {
                /* Child */
                struct iovec iov = IOVEC_MAKE_STRING(wire_contents);

                pair[0] = safe_close(pair[0]);

                ASSERT_OK_POSITIVE(send_one_fd_iov(pair[1], -1, &iov, 1, MSG_DONTWAIT));
                _exit(EXIT_SUCCESS);
        }

        /* Parent */
        char buf[64];
        struct iovec iov = IOVEC_MAKE(buf, sizeof(buf)-1);
        int fd = -999;
        ssize_t k;

        pair[1] = safe_close(pair[1]);

        k = ASSERT_OK_POSITIVE(receive_one_fd_iov(pair[0], &iov, 1, MSG_DONTWAIT, &fd));
        buf[k] = 0;
        ASSERT_STREQ(buf, wire_contents);

        /* no fd passed here, confirm it was reset */
        ASSERT_EQ(fd, -EBADF);
}

TEST(send_nodata_nofd) {
        _cleanup_close_pair_ int pair[2] = EBADF_PAIR;
        int r;

        ASSERT_OK(xsocketpair(AF_UNIX, SOCK_DGRAM, /* protocol= */ 0, pair));

        r = ASSERT_OK(pidref_safe_fork("(send_nodata_nofd)", FORK_DEATHSIG_SIGTERM|FORK_LOG|FORK_WAIT, /* ret= */ NULL));

        if (r == 0) {
                /* Child */
                pair[0] = safe_close(pair[0]);

                ASSERT_ERROR(send_one_fd_iov(pair[1], -1, NULL, 0, MSG_DONTWAIT), EINVAL);
                _exit(EXIT_SUCCESS);
        }

        /* Parent */
        char buf[64];
        struct iovec iov = IOVEC_MAKE(buf, sizeof(buf)-1);
        int fd = -999;

        pair[1] = safe_close(pair[1]);

        /* recvmsg() will return errno EAGAIN if nothing was sent */
        ASSERT_ERROR(receive_one_fd_iov(pair[0], &iov, 1, MSG_DONTWAIT, &fd), EAGAIN);

        /* receive_one_fd_iov returned error, so confirm &fd wasn't touched */
        ASSERT_EQ(fd, -999);
}

TEST(send_emptydata) {
        _cleanup_close_pair_ int pair[2] = EBADF_PAIR;
        int r;

        ASSERT_OK(xsocketpair(AF_UNIX, SOCK_DGRAM, /* protocol= */ 0, pair));

        r = ASSERT_OK(pidref_safe_fork("(send_emptydata)", FORK_DEATHSIG_SIGTERM|FORK_LOG|FORK_WAIT, /* ret= */ NULL));

        if (r == 0) {
                /* Child */
                pair[0] = safe_close(pair[0]);

                /* This will succeed, since iov is set. */
                ASSERT_OK_ZERO(send_one_fd_iov(pair[1], -1, &iovec_empty, 1, MSG_DONTWAIT));
                _exit(EXIT_SUCCESS);
        }

        /* Parent */
        char buf[64];
        struct iovec iov = IOVEC_MAKE(buf, sizeof(buf)-1);
        int fd = -999;

        pair[1] = safe_close(pair[1]);

        /* receive_one_fd_iov() returns -EIO if an fd is not found and no data was returned. */
        ASSERT_ERROR(receive_one_fd_iov(pair[0], &iov, 1, MSG_DONTWAIT, &fd), EIO);

        /* receive_one_fd_iov returned error, so confirm &fd wasn't touched */
        ASSERT_EQ(fd, -999);
}

TEST(flush_accept) {
        _cleanup_close_ int listen_stream, listen_dgram, listen_seqpacket, connect_stream, connect_dgram, connect_seqpacket;
        static const union sockaddr_union sa = { .un.sun_family = AF_UNIX };
        union sockaddr_union lsa;
        socklen_t l;

        ASSERT_OK(listen_stream = xsocket(AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK, /* protocol= */ 0));
        ASSERT_OK(listen_dgram = xsocket(AF_UNIX, SOCK_DGRAM|SOCK_NONBLOCK, /* protocol= */ 0));
        ASSERT_OK(listen_seqpacket = xsocket(AF_UNIX, SOCK_SEQPACKET|SOCK_NONBLOCK, /* protocol= */ 0));

        ASSERT_FAIL(flush_accept(listen_stream));
        ASSERT_FAIL(flush_accept(listen_dgram));
        ASSERT_FAIL(flush_accept(listen_seqpacket));

        ASSERT_OK_ERRNO(bind(listen_stream, &sa.sa, sizeof(sa_family_t)));
        ASSERT_OK_ERRNO(bind(listen_dgram, &sa.sa, sizeof(sa_family_t)));
        ASSERT_OK_ERRNO(bind(listen_seqpacket, &sa.sa, sizeof(sa_family_t)));

        ASSERT_FAIL(flush_accept(listen_stream));
        ASSERT_FAIL(flush_accept(listen_dgram));
        ASSERT_FAIL(flush_accept(listen_seqpacket));

        ASSERT_OK_ERRNO(listen(listen_stream, SOMAXCONN_DELUXE));
        ASSERT_FAIL(listen(listen_dgram, SOMAXCONN_DELUXE));
        ASSERT_OK_ERRNO(listen(listen_seqpacket, SOMAXCONN_DELUXE));

        ASSERT_OK(flush_accept(listen_stream));
        ASSERT_FAIL(flush_accept(listen_dgram));
        ASSERT_OK(flush_accept(listen_seqpacket));

        ASSERT_OK(connect_stream = xsocket(AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK, /* protocol= */ 0));
        ASSERT_OK(connect_dgram = xsocket(AF_UNIX, SOCK_DGRAM|SOCK_NONBLOCK, /* protocol= */ 0));
        ASSERT_OK(connect_seqpacket = xsocket(AF_UNIX, SOCK_SEQPACKET|SOCK_NONBLOCK, /* protocol= */ 0));

        l = sizeof(lsa);
        ASSERT_OK_ERRNO(getsockname(listen_stream, &lsa.sa, &l));
        ASSERT_OK_ERRNO(connect(connect_stream, &lsa.sa, l));

        l = sizeof(lsa);
        ASSERT_OK_ERRNO(getsockname(listen_dgram, &lsa.sa, &l));
        ASSERT_OK_ERRNO(connect(connect_dgram, &lsa.sa, l));

        l = sizeof(lsa);
        ASSERT_OK_ERRNO(getsockname(listen_seqpacket, &lsa.sa, &l));
        ASSERT_OK_ERRNO(connect(connect_seqpacket, &lsa.sa, l));

        ASSERT_OK(flush_accept(listen_stream));
        ASSERT_FAIL(flush_accept(listen_dgram));
        ASSERT_OK(flush_accept(listen_seqpacket));
}

TEST(next_datagram_size_fd) {
        _cleanup_close_pair_ int dgram[2] = EBADF_PAIR, stream[2] = EBADF_PAIR;
        char buf[16];

        /* Datagram sockets report the size of the next datagram, including zero-length ones */
        ASSERT_OK(xsocketpair(AF_UNIX, SOCK_DGRAM|SOCK_NONBLOCK, /* protocol= */ 0, dgram));
        ASSERT_ERROR(next_datagram_size_fd(dgram[1]), EAGAIN);

        ASSERT_OK_EQ_ERRNO(send(dgram[0], "hello", 5, /* flags= */ 0), (ssize_t) 5);
        ASSERT_OK_ZERO_ERRNO(send(dgram[0], "", 0, /* flags= */ 0));
        ASSERT_OK_EQ_ERRNO(send(dgram[0], "foo", 3, /* flags= */ 0), (ssize_t) 3);

        ASSERT_OK_EQ(next_datagram_size_fd(dgram[1]), (ssize_t) 5);
        ASSERT_OK_EQ(next_datagram_size_fd(dgram[1]), (ssize_t) 5); /* peeking does not dequeue it */
        ASSERT_OK_EQ_ERRNO(recv(dgram[1], buf, sizeof(buf), /* flags= */ 0), (ssize_t) 5);
        ASSERT_OK_ZERO(next_datagram_size_fd(dgram[1]));
        ASSERT_OK_ZERO_ERRNO(recv(dgram[1], buf, sizeof(buf), /* flags= */ 0));
        ASSERT_OK_EQ(next_datagram_size_fd(dgram[1]), (ssize_t) 3);
        ASSERT_OK_EQ_ERRNO(recv(dgram[1], buf, sizeof(buf), /* flags= */ 0), (ssize_t) 3);
        ASSERT_ERROR(next_datagram_size_fd(dgram[1]), EAGAIN);

        /* Stream sockets do not report the real size with MSG_TRUNC, hence FIONREAD is used for them,
         * which reports everything queued */
        ASSERT_OK(xsocketpair(AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK, /* protocol= */ 0, stream));
        ASSERT_ERROR(next_datagram_size_fd(stream[1]), EAGAIN);

        ASSERT_OK_EQ_ERRNO(send(stream[0], "hello", 5, /* flags= */ 0), (ssize_t) 5);
        ASSERT_OK_EQ_ERRNO(send(stream[0], "foo", 3, /* flags= */ 0), (ssize_t) 3);

        ASSERT_OK_EQ(next_datagram_size_fd(stream[1]), (ssize_t) 8);

        /* Stop at the first write boundary: on some kernels FIONREAD counts partially read skbs in full.
         * See https://github.com/torvalds/linux/commit/c1f07a7f2d47aeb9878301e7bb36bc1c2bc2be8e */
        ASSERT_OK_EQ_ERRNO(recv(stream[1], buf, 5, /* flags= */ 0), (ssize_t) 5);
        ASSERT_OK_EQ(next_datagram_size_fd(stream[1]), (ssize_t) 3);
        ASSERT_OK_EQ_ERRNO(recv(stream[1], buf, sizeof(buf), /* flags= */ 0), (ssize_t) 3);
        ASSERT_ERROR(next_datagram_size_fd(stream[1]), EAGAIN);
}

static void test_socket_dequeue_error_one(int af) {
        union sockaddr_union sa;
        int error;

        log_info("/* %s(%s) */", __func__, af_to_name(af));

        if (af == AF_INET6 && !socket_ipv6_is_enabled())
                return (void) log_tests_skipped("IPv6 is not enabled");

        /* Get a loopback port nobody listens on, by binding a socket and closing it again */
        _cleanup_close_ int port_fd = make_loopback_udp_socket_full(af, &sa);
        if (port_fd < 0)
                return;

        socklen_t salen = sockaddr_len(&sa);
        _cleanup_close_ int fd = ASSERT_OK(xsocket(af, SOCK_DGRAM|SOCK_NONBLOCK, /* protocol= */ 0));

        /* Bind to a port of our own while the other one is still taken, so that we don't end up connected
         * to ourselves */
        union sockaddr_union local = sa;
        if (af == AF_INET)
                local.in.sin_port = 0;
        else
                local.in6.sin6_port = 0;
        ASSERT_OK_ERRNO(bind(fd, &local.sa, salen));
        port_fd = safe_close(port_fd);

        ASSERT_OK(socket_set_recverr(fd, af, true));
        /* The kernel adds packet info ahead of the extended error, make sure we have room for that */
        ASSERT_OK(socket_set_recvpktinfo(fd, af, true));
        ASSERT_OK_ERRNO(connect(fd, &sa.sa, salen));

        /* Nothing queued yet */
        error = 1;
        ASSERT_OK_ZERO(socket_dequeue_error(fd, &error));
        ASSERT_EQ(error, 0);

        /* The kernel answers the datagram with an ICMP port unreachable, which ends up in the error queue */
        ASSERT_OK_EQ_ERRNO(send(fd, "foo", 3, /* flags= */ 0), (ssize_t) 3);
        ASSERT_OK_POSITIVE(fd_wait_for_event(fd, POLLERR, 5 * USEC_PER_SEC));

        /* Reading the pending socket error does not dequeue the error queue entry, hence the socket
         * remains in POLLERR state */
        ASSERT_ERROR_ERRNO(recv(fd, NULL, 0, MSG_PEEK|MSG_TRUNC), ECONNREFUSED);
        ASSERT_OK_POSITIVE(fd_wait_for_event(fd, POLLERR, /* timeout= */ 0));

        /* Queue up two more. A send() that finds the socket error of the previous one pending reports
         * (and clears) that instead of sending anything, hence try again then. */
        for (unsigned sent = 0; sent < 2;) {
                ssize_t n = send(fd, "foo", 3, /* flags= */ 0);
                if (n < 0) {
                        ASSERT_EQ(errno, ECONNREFUSED);
                        continue;
                }

                ASSERT_EQ(n, (ssize_t) 3);
                sent++;
        }

        /* Dequeue the entries one by one, they might still be trickling in */
        for (unsigned n = 0; n < 3;) {
                error = 0;
                if (ASSERT_OK(socket_dequeue_error(fd, &error)) == 0) {
                        ASSERT_OK_POSITIVE(fd_wait_for_event(fd, POLLERR, 5 * USEC_PER_SEC));
                        continue;
                }

                ASSERT_EQ(error, -ECONNREFUSED);
                n++;
        }

        /* Now everything is gone */
        ASSERT_OK_ZERO(socket_dequeue_error(fd, /* ret_error= */ NULL));
        ASSERT_OK_ZERO(fd_wait_for_event(fd, POLLERR, /* timeout= */ 0));
        ASSERT_ERROR_ERRNO(recv(fd, NULL, 0, MSG_PEEK|MSG_TRUNC), EAGAIN);
}

TEST(socket_dequeue_error) {
        test_socket_dequeue_error_one(AF_INET);
        test_socket_dequeue_error_one(AF_INET6);
}

TEST(ipv6_enabled) {
        log_info("IPv6 supported: %s", yes_no(socket_ipv6_is_supported()));
        log_info("IPv6 enabled: %s", yes_no(socket_ipv6_is_enabled()));
}

TEST(sockaddr_un_set_path) {
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_(unlink_and_freep) char *sh = NULL;
        _cleanup_free_ char *j = NULL;
        union sockaddr_union sa;
        _cleanup_close_ int fd1, fd2, fd3;

        ASSERT_OK(mkdtemp_malloc("/tmp/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaXXXXXX", &t));
        ASSERT_GT(strlen(t), SUN_PATH_LEN);

        ASSERT_NOT_NULL(j = path_join(t, "sock"));
        ASSERT_ERROR(sockaddr_un_set_path(&sa.un, j), ENAMETOOLONG); /* too long for AF_UNIX socket */

        ASSERT_OK_ERRNO(asprintf(&sh, "/tmp/%" PRIx64, random_u64()));
        ASSERT_OK_ERRNO(symlink(t, sh)); /* create temporary symlink, to access it anyway */

        free(j);
        ASSERT_NOT_NULL(j = path_join(sh, "sock"));
        ASSERT_OK(sockaddr_un_set_path(&sa.un, j));

        ASSERT_OK(fd1 = xsocket(AF_UNIX, SOCK_STREAM, /* protocol= */ 0));
        ASSERT_OK_ERRNO(bind(fd1, &sa.sa, sockaddr_len(&sa)));
        ASSERT_OK_ERRNO(listen(fd1, 1));

        sh = unlink_and_free(sh); /* remove temporary symlink */

        ASSERT_OK(fd2 = xsocket(AF_UNIX, SOCK_STREAM, /* protocol= */ 0));
        ASSERT_ERROR_ERRNO(connect(fd2, &sa.sa, sockaddr_len(&sa)), ENOENT); /* we removed the symlink, must fail */

        free(j);
        ASSERT_NOT_NULL(j = path_join(t, "sock"));

        ASSERT_OK(fd3 = xopenat(AT_FDCWD, j, O_PATH|O_NOFOLLOW));
        ASSERT_OK(sockaddr_un_set_path(&sa.un, FORMAT_PROC_FD_PATH(fd3))); /* connect via O_PATH instead, circumventing 108ch limit */

        ASSERT_OK_ERRNO(connect(fd2, &sa.sa, sockaddr_len(&sa)));
}

TEST(bind_unix_path) {
        /* bind_unix_path() must bind sockets whose path doesn't fit into sun_path. Create a directory whose
         * path is longer than sun_path. Bind a listening socket in it via the absolute path, and a second
         * listening socket relative to a directory fd. connect_unix_path() must connect to each socket.
         * Binding to a filename that doesn't fit into sun_path on its own must fail with ENAMETOOLONG. */

        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_free_ char *j = NULL, *k = NULL;
        _cleanup_close_ int dir_fd = -EBADF, fd1 = -EBADF, fd2 = -EBADF, fd3 = -EBADF, fd4 = -EBADF, fd5 = -EBADF;

        ASSERT_OK(dir_fd = mkdtemp_open("/tmp/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbXXXXXX", O_PATH, &t));
        ASSERT_GT(strlen(t), SUN_PATH_LEN);

        /* Bind via the absolute path. */
        ASSERT_NOT_NULL(j = path_join(t, "sock"));
        ASSERT_OK(fd1 = xsocket(AF_UNIX, SOCK_STREAM, /* protocol= */ 0));
        ASSERT_OK(bind_unix_path(fd1, AT_FDCWD, j));
        ASSERT_OK_ERRNO(listen(fd1, 1));

        ASSERT_OK(fd2 = xsocket(AF_UNIX, SOCK_STREAM, /* protocol= */ 0));
        ASSERT_OK(connect_unix_path(fd2, AT_FDCWD, j));

        /* Bind relative to the directory fd. */
        ASSERT_OK(fd3 = xsocket(AF_UNIX, SOCK_STREAM, /* protocol= */ 0));
        ASSERT_OK(bind_unix_path(fd3, dir_fd, "sock2"));
        ASSERT_OK_ERRNO(listen(fd3, 1));

        ASSERT_OK(fd4 = xsocket(AF_UNIX, SOCK_STREAM, /* protocol= */ 0));
        ASSERT_OK(connect_unix_path(fd4, dir_fd, "sock2"));

        /* Bind to a filename that is too long on its own. */
        ASSERT_NOT_NULL(k = path_join(t, "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"));
        ASSERT_OK(fd5 = xsocket(AF_UNIX, SOCK_STREAM, /* protocol= */ 0));
        ASSERT_ERROR(bind_unix_path(fd5, AT_FDCWD, k), ENAMETOOLONG);
}

static char *label_pre_path = NULL;
static unsigned n_label_post = 0;
static int label_post_result = 0;

static int record_label_pre(int dir_fd, const char *path, mode_t mode, LabelContext *label_context) {
        ASSERT_EQ(mode, (mode_t) S_IFSOCK);
        ASSERT_OK(free_and_strdup(&label_pre_path, path));
        return 0;
}

static int record_label_post(int dir_fd, const char *path, const char *label_path, bool created, LabelContext *label_context) {
        if (!created)
                return 0;

        ASSERT_STREQ(path, label_pre_path);
        ASSERT_OK_ERRNO(faccessat(dir_fd, path, F_OK, AT_SYMLINK_NOFOLLOW));
        n_label_post++;
        return label_post_result;
}

TEST(bind_unix_path_label) {
        static const LabelOps record_label_ops = {
                .pre = record_label_pre,
                .post = record_label_post,
        };
        _cleanup_(rm_rf_physical_and_freep) char *t = NULL;
        _cleanup_free_ char *j = NULL;
        _cleanup_close_ int dir_fd = -EBADF, fd1 = -EBADF, fd2 = -EBADF, fd3 = -EBADF, fd4 = -EBADF;

        /* As above, use a directory whose path doesn't fit into sun_path */
        ASSERT_OK(dir_fd = mkdtemp_open("/tmp/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbXXXXXX", O_PATH, &t));
        ASSERT_GT(strlen(t), SUN_PATH_LEN);
        ASSERT_NOT_NULL(j = path_join(t, "sock"));

        ASSERT_OK(label_ops_set(&record_label_ops));

        /* The label must be looked up for the path we passed in, not for the /proc/self/fd/ one in sun_path */
        ASSERT_OK(fd1 = xsocket(AF_UNIX, SOCK_STREAM, /* protocol= */ 0));
        ASSERT_OK(bind_unix_path_full(fd1, AT_FDCWD, j, BIND_UNIX_PATH_LABEL));
        ASSERT_STREQ(label_pre_path, j);
        ASSERT_EQ(n_label_post, 1u);

        ASSERT_OK(fd2 = xsocket(AF_UNIX, SOCK_STREAM, /* protocol= */ 0));
        ASSERT_OK(bind_unix_path_full(fd2, dir_fd, "sock2", BIND_UNIX_PATH_LABEL));
        ASSERT_STREQ(label_pre_path, "sock2");
        ASSERT_EQ(n_label_post, 2u);

        /* If labelling fails the socket inode is removed again */
        label_post_result = -EPERM;
        ASSERT_OK(fd3 = xsocket(AF_UNIX, SOCK_STREAM, /* protocol= */ 0));
        ASSERT_ERROR(bind_unix_path_full(fd3, dir_fd, "sock3", BIND_UNIX_PATH_LABEL), EPERM);
        ASSERT_ERROR_ERRNO(faccessat(dir_fd, "sock3", F_OK, AT_SYMLINK_NOFOLLOW), ENOENT);
        ASSERT_EQ(n_label_post, 3u);
        label_post_result = 0;

        /* Without the flag nothing is labelled */
        label_pre_path = mfree(label_pre_path);
        ASSERT_OK(fd4 = xsocket(AF_UNIX, SOCK_STREAM, /* protocol= */ 0));
        ASSERT_OK(bind_unix_path(fd4, dir_fd, "sock4"));
        ASSERT_NULL(label_pre_path);
        ASSERT_EQ(n_label_post, 3u);

        label_ops_reset(&record_label_ops);
}

TEST(getpeerpidref) {
        _cleanup_close_pair_ int fd[2] = EBADF_PAIR;

        ASSERT_OK(xsocketpair(AF_UNIX, SOCK_STREAM, /* protocol= */ 0, fd));

        _cleanup_(pidref_done) PidRef pidref0 = PIDREF_NULL, pidref1 = PIDREF_NULL, pidref_self = PIDREF_NULL, pidref_pid1 = PIDREF_NULL;
        ASSERT_OK(getpeerpidref(fd[0], &pidref0));
        ASSERT_OK(getpeerpidref(fd[1], &pidref1));

        ASSERT_OK(pidref_set_self(&pidref_self));
        ASSERT_OK(pidref_set_pid(&pidref_pid1, 1));

        ASSERT_TRUE(pidref_equal(&pidref0, &pidref1));
        ASSERT_TRUE(pidref_equal(&pidref0, &pidref_self));
        ASSERT_TRUE(pidref_equal(&pidref1, &pidref_self));

        ASSERT_TRUE(!pidref_equal(&pidref_self, &pidref_pid1));
        ASSERT_TRUE(!pidref_equal(&pidref1, &pidref_pid1));
        ASSERT_TRUE(!pidref_equal(&pidref0, &pidref_pid1));
}

TEST(getpeerpidref_reaped) {
        _cleanup_close_pair_ int transport[2] = EBADF_PAIR;
        _cleanup_(pidref_done) PidRef child = PIDREF_NULL, peer = PIDREF_NULL;
        int r;

        ASSERT_OK(xsocketpair_full(AF_UNIX, SOCK_DGRAM, /* protocol= */ 0, XSOCKET_ACCEPT_FD0, transport));

        r = ASSERT_OK(pidref_safe_fork("(peer)", FORK_LOG, &child));
        if (r == 0) {
                /* Create the socket pair in the child so that SO_PEERCRED refers to it. */
                int pair[2];
                ASSERT_OK(xsocketpair(AF_UNIX, SOCK_STREAM, /* protocol= */ 0, pair));
                ASSERT_OK_ZERO(send_one_fd(transport[1], pair[0], MSG_DONTWAIT));
                _exit(EXIT_SUCCESS);
        }

        ASSERT_OK_ZERO(pidref_wait_for_terminate_and_check("(peer)", &child, WAIT_LOG));
        _cleanup_close_ int fd = ASSERT_OK(receive_one_fd(transport[0], MSG_DONTWAIT));

        _cleanup_close_ int pidfd = getpeerpidfd(fd);
        if (ERRNO_IS_NEG_NOT_SUPPORTED(pidfd) || IN_SET(pidfd, -EINVAL, -ESRCH))
                return (void) log_tests_skipped_errno(pidfd, "SO_PEERPIDFD for reaped peers not supported");
        ASSERT_OK(pidfd);

        ASSERT_OK(getpeerpidref(fd, &peer));
        ASSERT_OK(peer.fd);
        ASSERT_TRUE(pidref_equal(&peer, &child));
        ASSERT_ERROR(pidref_verify(&peer), ESRCH);
}

typedef struct SocketpairThread {
        int sync_fd;
        int *fd;
        pid_t tid;
} SocketpairThread;

static void* socketpair_thread(void *p) {
        SocketpairThread *t = ASSERT_PTR(p);
        char x;

        t->tid = gettid();
        ASSERT_OK(xsocketpair(AF_UNIX, SOCK_STREAM, /* protocol= */ 0, t->fd));

        /* let main thread know the socket pair exists */
        ASSERT_OK_EQ_ERRNO(write(t->sync_fd, &(const char) { 'x' }, 1), 1);

        /* stay alive until the main thread is done looking at us */
        ASSERT_OK_EQ_ERRNO(read(t->sync_fd, &x, 1), 1);
        return NULL;
}

TEST(getpeerpidfd_thread) {
        _cleanup_close_pair_ int sync_fd[2] = EBADF_PAIR, fd[2] = EBADF_PAIR;
        SocketpairThread t = { .fd = fd };
        pthread_t thread;
        char x;
        int r;

        /* Make some doorbells for chatting with the child thread */
        ASSERT_OK(xsocketpair(AF_UNIX, SOCK_STREAM, /* protocol= */ 0, sync_fd));
        t.sync_fd = sync_fd[0];

        _cleanup_close_ int pidfd = getpeerpidfd(sync_fd[0]);
        if (ERRNO_IS_NEG_NOT_SUPPORTED(pidfd))
                return (void) log_tests_skipped_errno(pidfd, "SO_PEERPIDFD not supported");
        ASSERT_OK(pidfd);

        /* Have the child thread start to fill out its info and create its own socketpair */
        ASSERT_EQ(pthread_create(&thread, NULL, &socketpair_thread, &t), 0);
        ASSERT_OK_EQ_ERRNO(read(sync_fd[1], &x, 1), 1);
        ASSERT_NE(t.tid, getpid_cached());

        /* Make sure SO_PEERPIDFD returns the thread-group leader still on the child's socketpair */
        _cleanup_(pidref_done) PidRef leader = PIDREF_NULL, self = PIDREF_NULL;
        r = ASSERT_OK(getpeerpidfd(fd[0]));
        ASSERT_OK(pidref_set_pidfd_consume(&leader, r));
        ASSERT_OK(pidref_set_self(&self));
        ASSERT_TRUE(pidref_equal(&leader, &self));

        /* Make sure SO_PEERPIDFD_THREAD is returning the thread id on the child's socketpair */
        _cleanup_(pidref_done) PidRef tidref = PIDREF_NULL;
        r = getpeerpidfd_full(fd[0], PIDFD_THREAD);
        if (ERRNO_IS_NEG_NOT_SUPPORTED(r))
                log_tests_skipped_errno(r, "SO_PEERPIDFD_THREAD not supported");
        else {
                ASSERT_OK(r);
                ASSERT_OK(pidref_set_pidfd_consume(&tidref, r));
                ASSERT_EQ(tidref.pid, t.tid);

                /* Confirm that the pidfd still shows us as the tgid field */
                struct pidfd_info info = { .mask = PIDFD_INFO_PID };
                ASSERT_OK(pidfd_get_info(tidref.fd, &info));
                ASSERT_EQ((pid_t) info.tgid, getpid_cached());
        }

        ASSERT_OK_EQ_ERRNO(write(sync_fd[1], &(const char) { 'x' }, 1), 1);
        ASSERT_EQ(pthread_join(thread, NULL), 0);
}

TEST(tos_to_priority) {
        ASSERT_EQ(tos_to_priority(IPTOS_CLASS_CS7), TC_PRIO_CONTROL);
        ASSERT_EQ(tos_to_priority(IPTOS_CLASS_CS6), TC_PRIO_CONTROL);
        ASSERT_EQ(tos_to_priority(IPTOS_CLASS_CS5), TC_PRIO_INTERACTIVE);
        ASSERT_EQ(tos_to_priority(IPTOS_CLASS_CS4), TC_PRIO_INTERACTIVE);
        ASSERT_EQ(tos_to_priority(IPTOS_CLASS_CS3), TC_PRIO_INTERACTIVE_BULK);
        ASSERT_EQ(tos_to_priority(IPTOS_CLASS_CS2), TC_PRIO_INTERACTIVE_BULK);
        ASSERT_EQ(tos_to_priority(IPTOS_CLASS_CS1), TC_PRIO_BULK);
        ASSERT_EQ(tos_to_priority(IPTOS_CLASS_CS0), TC_PRIO_BESTEFFORT);

        /* check if lower bits are correctly filtered. */
        ASSERT_EQ(tos_to_priority(IPTOS_CLASS_CS7 | IPTOS_LOWDELAY), TC_PRIO_CONTROL);
        ASSERT_EQ(tos_to_priority(IPTOS_CLASS_CS1 | IPTOS_LOWCOST), TC_PRIO_BULK);

        ASSERT_EQ(tos_to_priority(0x00), TC_PRIO_BESTEFFORT);
        ASSERT_EQ(tos_to_priority(0xff), TC_PRIO_CONTROL);
}

TEST(socket_xattr_supported) {
        int r;

        r = socket_xattr_supported();
        ASSERT_OK(r);

        log_info("Extended attributes on socket inodes supported: %s", yes_no(r));

        /* A second call must agree with the first. */
        ASSERT_EQ(socket_xattr_supported(), r);
}

TEST(socket_enable_passcred_passpidfd) {
        _cleanup_close_pair_ int fd[2] = EBADF_PAIR;
        int r, v;

        ASSERT_OK(xsocketpair(AF_UNIX, SOCK_DGRAM, /* protocol= */ 0, fd));

        ASSERT_OK(r = socket_enable_passcred_passpidfd(fd[0]));
        log_info("SO_PASSPIDFD supported: %s", yes_no(r > 0));

        ASSERT_OK(getsockopt_int(fd[0], SOL_SOCKET, SO_PASSCRED, &v));
        ASSERT_TRUE(v);

        if (r > 0) {
                ASSERT_OK(getsockopt_int(fd[0], SOL_SOCKET, SO_PASSPIDFD, &v));
                ASSERT_TRUE(v);
        }

        /* The helper must not touch the other end of the socket pair */
        ASSERT_OK(getsockopt_int(fd[1], SOL_SOCKET, SO_PASSCRED, &v));
        ASSERT_FALSE(v);
}

typedef struct CmsgTestMessage {
        char c;
        struct iovec iov;
        struct msghdr mh;
        CMSG_BUFFER_TYPE(CMSG_SPACE(sizeof(struct ucred)) + CMSG_SPACE(sizeof(int))) control;
} CmsgTestMessage;

static void cmsg_test_message_init(CmsgTestMessage *m) {
        *m = (CmsgTestMessage) {};
        m->iov = IOVEC_MAKE(&m->c, sizeof(m->c));
        m->mh = (struct msghdr) {
                .msg_iov = &m->iov,
                .msg_iovlen = 1,
                .msg_control = &m->control,
                .msg_controllen = sizeof(m->control),
        };
}

static void send_and_recv_one_byte(int fd[2], CmsgTestMessage *m) {
        cmsg_test_message_init(m);

        ASSERT_OK_EQ_ERRNO(send(fd[1], "x", 1, 0), 1);
        ASSERT_OK_EQ(recvmsg_safe(fd[0], &m->mh, MSG_DONTWAIT), 1);
}

TEST(cmsg_get_pidref) {
        _cleanup_(pidref_done) PidRef self = PIDREF_NULL;
        _cleanup_close_pair_ int fd[2] = EBADF_PAIR;
        CmsgTestMessage m;
        int r, *p;

        ASSERT_OK(pidref_set_self(&self));
        ASSERT_OK(xsocketpair(AF_UNIX, SOCK_DGRAM, /* protocol= */ 0, fd));

        /* Without SO_PASSCRED there are no credentials attached. Enable SO_PASSPIDFD though (if supported),
         * so that we can check the pidfd is left untouched in the message on failure. */
        bool passpidfd = setsockopt_int(fd[0], SOL_SOCKET, SO_PASSPIDFD, /* value= */ true) >= 0;

        send_and_recv_one_byte(fd, &m);
        {
                _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;
                ASSERT_ERROR(cmsg_get_pidref(&m.mh, /* flags= */ 0, &pidref, /* ret_ucred= */ NULL), ENODATA);
                ASSERT_FALSE(pidref_is_set(&pidref));
        }
        p = CMSG_FIND_DATA(&m.mh, SOL_SOCKET, SCM_PIDFD, int);
        if (passpidfd) {
                /* On failure the pidfd must remain in the message */
                ASSERT_NOT_NULL(p);
                ASSERT_OK(*p);
        } else
                ASSERT_NULL(p);
        cmsg_close_all(&m.mh);

        ASSERT_OK(r = socket_enable_passcred_passpidfd(fd[0]));
        ASSERT_EQ(r > 0, passpidfd);

        /* Request a PidRef */
        send_and_recv_one_byte(fd, &m);
        {
                _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL, again = PIDREF_NULL;
                struct ucred ucred = UCRED_INVALID;
                ASSERT_OK_EQ(cmsg_get_pidref(&m.mh, /* flags= */ 0, &pidref, &ucred), passpidfd);

                ASSERT_EQ(pidref.pid, getpid_cached());
                ASSERT_EQ(ucred.pid, getpid_cached());
                ASSERT_EQ(ucred.uid, getuid());
                ASSERT_EQ(ucred.gid, getgid());
                ASSERT_TRUE(pidref_equal(&pidref, &self));

                if (passpidfd) {
                        ASSERT_OK(pidref.fd);

                        /* The pidfd must have been taken out of the message… */
                        p = CMSG_FIND_DATA(&m.mh, SOL_SOCKET, SCM_PIDFD, int);
                        ASSERT_NOT_NULL(p);
                        ASSERT_EQ(*p, -EBADF);

                        /* … and hence a second call must not find it anymore */
                        ASSERT_OK_ZERO(cmsg_get_pidref(&m.mh, /* flags= */ 0, &again, /* ret_ucred= */ NULL));
                        ASSERT_EQ(again.pid, getpid_cached());
                        ASSERT_LT(again.fd, 0);
                } else
                        ASSERT_LT(pidref.fd, 0);
        }
        cmsg_close_all(&m.mh);

        /* CMSG_PIDREF_ALLOW_PID_ONLY must not make a difference if a valid pidfd is attached */
        send_and_recv_one_byte(fd, &m);
        {
                _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;
                r = cmsg_get_pidref(&m.mh, CMSG_PIDREF_ALLOW_PID_ONLY, &pidref, /* ret_ucred= */ NULL);
                ASSERT_OK_EQ(r, passpidfd);
                ASSERT_TRUE(pidref_equal(&pidref, &self));
                if (passpidfd)
                        ASSERT_OK(pidref.fd);
                else
                        ASSERT_LT(pidref.fd, 0);
        }
        cmsg_close_all(&m.mh);

        /* Don't request a PidRef: the pidfd must be closed and taken out of the message nonetheless */
        send_and_recv_one_byte(fd, &m);
        {
                struct ucred ucred = UCRED_INVALID;
                ASSERT_OK_ZERO(cmsg_get_pidref(&m.mh, /* flags= */ 0, /* ret_pidref= */ NULL, &ucred));
                ASSERT_EQ(ucred.pid, getpid_cached());

                p = CMSG_FIND_DATA(&m.mh, SOL_SOCKET, SCM_PIDFD, int);
                if (passpidfd) {
                        ASSERT_NOT_NULL(p);
                        ASSERT_EQ(*p, -EBADF);
                } else
                        ASSERT_NULL(p);
        }

        /* Turn off SO_PASSPIDFD again, to exercise the PID-only path also on kernels supporting it */
        if (passpidfd) {
                ASSERT_OK(setsockopt_int(fd[0], SOL_SOCKET, SO_PASSPIDFD, /* value= */ false));

                send_and_recv_one_byte(fd, &m);

                _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;
                ASSERT_OK_ZERO(cmsg_get_pidref(&m.mh, /* flags= */ 0, &pidref, /* ret_ucred= */ NULL));
                ASSERT_EQ(pidref.pid, getpid_cached());
                ASSERT_LT(pidref.fd, 0);
                ASSERT_NULL(CMSG_FIND_DATA(&m.mh, SOL_SOCKET, SCM_PIDFD, int));
        }

        /* Finally, synthesize a message where the kernel couldn't allocate a pidfd for the sender, and
         * hence passed an error in SCM_PIDFD instead */
        cmsg_test_message_init(&m);

        struct cmsghdr *cmsg = ASSERT_PTR(CMSG_FIRSTHDR(&m.mh));
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type = SCM_CREDENTIALS;
        cmsg->cmsg_len = CMSG_LEN(sizeof(struct ucred));
        *CMSG_TYPED_DATA(cmsg, struct ucred) = (struct ucred) {
                .pid = getpid_cached(),
                .uid = getuid(),
                .gid = getgid(),
        };

        cmsg = ASSERT_PTR(CMSG_NXTHDR(&m.mh, cmsg));
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type = SCM_PIDFD;
        cmsg->cmsg_len = CMSG_LEN(sizeof(int));
        *CMSG_TYPED_DATA(cmsg, int) = -ESRCH;

        {
                _cleanup_(pidref_done) PidRef pidref = PIDREF_NULL;
                ASSERT_ERROR(cmsg_get_pidref(&m.mh, /* flags= */ 0, &pidref, /* ret_ucred= */ NULL), ESRCH);
                ASSERT_FALSE(pidref_is_set(&pidref));
                ASSERT_EQ(*CMSG_TYPED_DATA(cmsg, int), -ESRCH);

                /* If no PidRef is requested the error doesn't matter */
                struct ucred ucred = UCRED_INVALID;
                ASSERT_OK_ZERO(cmsg_get_pidref(&m.mh, /* flags= */ 0, /* ret_pidref= */ NULL, &ucred));
                ASSERT_EQ(ucred.pid, getpid_cached());
                ASSERT_EQ(*CMSG_TYPED_DATA(cmsg, int), -ESRCH);

                /* Older kernels report a reaped sender as -EINVAL, which must be normalized to -ESRCH */
                *CMSG_TYPED_DATA(cmsg, int) = -EINVAL;
                ASSERT_ERROR(cmsg_get_pidref(&m.mh, /* flags= */ 0, &pidref, /* ret_ucred= */ NULL), ESRCH);
                ASSERT_FALSE(pidref_is_set(&pidref));
                ASSERT_EQ(*CMSG_TYPED_DATA(cmsg, int), -EINVAL);

                /* Other errors are propagated as they are */
                *CMSG_TYPED_DATA(cmsg, int) = -EMFILE;
                ASSERT_ERROR(cmsg_get_pidref(&m.mh, /* flags= */ 0, &pidref, /* ret_ucred= */ NULL), EMFILE);
                ASSERT_FALSE(pidref_is_set(&pidref));

                /* With CMSG_PIDREF_ALLOW_PID_ONLY any pidfd allocation error yields a PID-only PidRef */
                int error;
                FOREACH_ARGUMENT(error, -ESRCH, -EINVAL, -EMFILE) {
                        _cleanup_(pidref_done) PidRef pid_only = PIDREF_NULL;

                        *CMSG_TYPED_DATA(cmsg, int) = error;
                        ASSERT_OK_ZERO(cmsg_get_pidref(
                                        &m.mh,
                                        CMSG_PIDREF_ALLOW_PID_ONLY,
                                        &pid_only,
                                        /* ret_ucred= */ NULL));
                        ASSERT_EQ(pid_only.pid, getpid_cached());
                        ASSERT_LT(pid_only.fd, 0);
                        ASSERT_EQ(*CMSG_TYPED_DATA(cmsg, int), error);
                }
        }

        /* Only a genuinely absent SCM_PIDFD permits opening a pidfd by PID, not a kernel error,
         * an already consumed descriptor, or truncated control data. */
        CmsgPidRefFlags flags = CMSG_PIDREF_ALLOW_PID_ONLY|CMSG_PIDREF_TRY_PIDFD_OPEN;
        _cleanup_(pidref_done) PidRef sender = PIDREF_NULL;
        int error;
        FOREACH_ARGUMENT(error, -ESRCH, -EMFILE, -EBADF) {
                *CMSG_TYPED_DATA(cmsg, int) = error;
                ASSERT_OK_ZERO(cmsg_get_pidref(&m.mh, flags, &sender, /* ret_ucred= */ NULL));
                ASSERT_LT(sender.fd, 0);
        }

        m.mh.msg_controllen = CMSG_SPACE(sizeof(struct ucred));
        m.mh.msg_flags = MSG_CTRUNC;
        ASSERT_OK_ZERO(cmsg_get_pidref(&m.mh, flags, &sender, /* ret_ucred= */ NULL));
        ASSERT_LT(sender.fd, 0);

        m.mh.msg_flags = 0;
        ASSERT_OK_ZERO(cmsg_get_pidref(&m.mh, CMSG_PIDREF_ALLOW_PID_ONLY, &sender, /* ret_ucred= */ NULL));
        ASSERT_LT(sender.fd, 0);
        ASSERT_OK_POSITIVE(cmsg_get_pidref(&m.mh, flags, &sender, /* ret_ucred= */ NULL));
        ASSERT_EQ(sender.pid, getpid_cached());
        ASSERT_OK_POSITIVE(pidref_verify(&sender));
}

static bool passrights_supported(void) {
        _cleanup_close_ int fd = ASSERT_OK(xsocket(AF_UNIX, SOCK_DGRAM, /* protocol= */ 0));
        int v, r;

        r = getsockopt_int(fd, SOL_SOCKET, SO_PASSRIGHTS, &v);
        if (r == -ENOPROTOOPT)
                return false;
        ASSERT_OK(r);
        return true;
}

static void check_passrights(int fd, bool expected) {
        int v;

        ASSERT_OK(getsockopt_int(fd, SOL_SOCKET, SO_PASSRIGHTS, &v));
        ASSERT_EQ(!!v, expected);
}

static void check_send_one_fd(int sender, int receiver, bool expected) {
        _cleanup_close_ int fd = ASSERT_OK_ERRNO(eventfd(0, EFD_CLOEXEC));

        if (!expected) {
                ASSERT_ERROR(send_one_fd(sender, fd, MSG_DONTWAIT), EPERM);
                return;
        }

        ASSERT_OK_ZERO(send_one_fd(sender, fd, MSG_DONTWAIT));
        safe_close(ASSERT_OK(receive_one_fd(receiver, MSG_DONTWAIT)));
}

TEST(xsocket_passrights) {
        _cleanup_close_ int fd = -EBADF;

        if (!passrights_supported())
                return (void) log_tests_skipped("SO_PASSRIGHTS is not supported");

        fd = ASSERT_OK(xsocket(AF_UNIX, SOCK_DGRAM, /* protocol= */ 0));
        check_passrights(fd, /* expected= */ false);
        fd = safe_close(fd);

        fd = ASSERT_OK(xsocket_full(AF_UNIX, SOCK_DGRAM, /* protocol= */ 0, XSOCKET_ACCEPT_FD));
        check_passrights(fd, /* expected= */ true);
}

TEST(xsocketpair_passrights) {
        static const struct {
                XSocketFlags flags;
                bool accept0, accept1;
        } table[] = {
                { 0,                  false, false },
                { XSOCKET_ACCEPT_FD0, true,  false },
                { XSOCKET_ACCEPT_FD1, false, true  },
                { XSOCKET_ACCEPT_FD,  true,  true  },
        };

        if (!passrights_supported())
                return (void) log_tests_skipped("SO_PASSRIGHTS is not supported");

        FOREACH_ELEMENT(t, table) {
                _cleanup_close_pair_ int pair[2] = EBADF_PAIR;

                ASSERT_OK(xsocketpair_full(AF_UNIX, SOCK_DGRAM, /* protocol= */ 0, t->flags, pair));
                check_passrights(pair[0], t->accept0);
                check_passrights(pair[1], t->accept1);

                /* Whether fds can be sent is decided by the receiving end. */
                check_send_one_fd(pair[1], pair[0], t->accept0);
                check_send_one_fd(pair[0], pair[1], t->accept1);
        }
}

DEFINE_TEST_MAIN(LOG_DEBUG);
