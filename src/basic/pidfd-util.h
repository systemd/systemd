/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <sys/pidfd.h>          /* IWYU pragma: export */

#include "forward.h"

int pidfd_get_namespace(int fd, unsigned long ns_type_cmd);

int pidfd_get_info(int fd, struct pidfd_info *info);
int pidfd_info_mask_is_supported(uint64_t mask);

int pidfd_get_pid(int fd, pid_t *ret);
int pidfd_verify_pid(int pidfd, pid_t pid);

int pidfd_get_ppid(int fd, pid_t *ret);
int pidfd_get_uid(int fd, uid_t *ret);
int pidfd_get_cgroupid(int fd, uint64_t *ret);

int pidfd_is_autokill(int fd);
int pidfd_get_exit_siginfo(int fd, siginfo_t *ret);

int pidfd_get_inode_id_impl(int fd, uint64_t *ret);
int pidfd_get_inode_id(int fd, uint64_t *ret);
int pidfd_get_inode_id_self_cached(uint64_t *ret);
void reset_cached_pidfd_id(void);

int pidfd_check_pidfs(int pid_fd);
