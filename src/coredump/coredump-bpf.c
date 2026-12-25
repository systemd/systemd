/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "coredump-bpf.h"

#if ENABLE_COREDUMP_BPF
#include <stdio.h>
#include <sys/stat.h>

#include "alloc-util.h"
#include "bpf-util.h"
#include "coredump-api.bpf.h"
#include "coredump-context.h"
#include "coredump-skel.h"
#include "elf-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "fileio.h"
#include "format-util.h"
#include "fs-util.h"
#include "log.h"
#include "macro.h"
#include "memory-util.h"
#include "process-util.h"
#include "stdio-util.h"
#endif

CoredumpBPF* coredump_bpf_free(CoredumpBPF *bpf) {
#if ENABLE_COREDUMP_BPF
        coredump_bpf__destroy(bpf);
#endif
        return NULL;
}

#if ENABLE_COREDUMP_BPF
DEFINE_TRIVIAL_CLEANUP_FUNC(CoredumpBPF*, coredump_bpf_free);
#endif

int coredump_bpf_load(CoredumpBPF **ret) {
#if ENABLE_COREDUMP_BPF
        int r;

        assert(ret);

        r = dlopen_bpf(LOG_DEBUG);
        if (r < 0)
                return r;

        bool use_kprobe;
        FOREACH_ARGUMENT(use_kprobe, false, true) {
                _cleanup_(coredump_bpf_freep) CoredumpBPF *bpf = coredump_bpf__open();
                if (!bpf)
                        return -errno;

                struct bpf_program *unused_program = use_kprobe ?
                        bpf->progs.capture_coredump : bpf->progs.capture_coredump_kprobe;
                r = sym_bpf_program__set_autoload(unused_program, /* autoload= */ false);
                if (r < 0)
                        return r;

                r = coredump_bpf__load(bpf);
                if (r < 0)
                        return r;

                r = coredump_bpf__attach(bpf);
                // FIXME: This compatibility code path shall be removed once kernel 7.1
                //        becomes the new minimal baseline
                if (r == -ENOENT && !use_kprobe) {
                        log_debug("Kernel coredump tracepoint is unavailable, trying kprobe on do_coredump().");
                        continue;
                }
                if (r < 0)
                        return r;

                *ret = TAKE_PTR(bpf);
                return 0;
        }

        assert_not_reached();
#else
        return -EOPNOTSUPP;
#endif
}

int coredump_bpf_map_fd(const CoredumpBPF *bpf) {
#if ENABLE_COREDUMP_BPF
        if (bpf)
                return sym_bpf_map__fd(bpf->maps.samples);
#endif
        return -EBADF;
}

CoredumpBPFSample* coredump_bpf_take_sample(int map_fd, const CoredumpContext *context) {
#if ENABLE_COREDUMP_BPF
        int r;

        assert(context);

        if (map_fd < 0 || context->tidref.fd < 0)
                return NULL;

        _cleanup_(erase_and_freep) CoredumpBPFSample *sample = new(CoredumpBPFSample, 1);
        if (!sample) {
                log_debug("Failed to allocate BPF coredump sample, ignoring.");
                return NULL;
        }

        r = RET_NERRNO(sym_bpf_map_lookup_elem(map_fd, &context->tidref.fd, sample));
        if (r < 0) {
                if (r != -ENOENT)
                        log_debug_errno(r, "Failed to read BPF coredump sample, ignoring: %m");
                return NULL;
        }

        (void) sym_bpf_map_delete_elem(map_fd, &context->tidref.fd);

        if (sample->tgid != (uint32_t) context->pidref.pid || sample->tid != (uint32_t) context->tidref.pid) {
                log_debug("BPF coredump sample does not match the crashing thread, ignoring.");
                return NULL;
        }

        if (sample->stack_size > sizeof(sample->stack)) {
                log_debug("BPF coredump sample has an invalid stack size, ignoring.");
                return NULL;
        }

        if (sample->n_frames > ELEMENTSOF(sample->frames) ||
            (sample->n_frames > 0 && sample->frames[0] != sample->pc)) {
                log_debug("Ignoring invalid frame pointer chain in BPF coredump sample.");
                sample->n_frames = 0;
        }

        return TAKE_PTR(sample);
#else
        return NULL;
#endif
}

#if ENABLE_COREDUMP_BPF
int coredump_bpf_collect_mappings(pid_t tid, FILE **ret_maps, ElfStackMapping **ret_mappings, size_t *ret_n_mappings) {
        _cleanup_free_ ElfStackMapping *mappings = NULL;
        _cleanup_fclose_ FILE *maps = NULL;
        size_t n_mappings = 0;
        int r;

        assert(tid > 0);
        assert(ret_maps);
        assert(ret_mappings);
        assert(ret_n_mappings);

        r = xfopenat(AT_FDCWD, procfs_file_alloca(tid, "maps"), "re", /* open_flags= */ 0, &maps);
        if (r < 0)
                return r;

        _cleanup_close_ int map_files_fd = xopenat(AT_FDCWD, procfs_file_alloca(tid, "map_files"), O_PATH|O_DIRECTORY);
        if (map_files_fd < 0)
                return map_files_fd;

        /* Stat the mapped files while the worker is privileged. This gets their actual device numbers,
         * including the subvolume device on btrfs. The kernel lists mappings in address order. */
        for (;;) {
                _cleanup_free_ char *line = NULL;
                uint64_t start, end, inode;
                char permissions[5];

                r = read_line(maps, LONG_LINE_MAX, &line);
                if (r < 0)
                        return r;
                if (r == 0)
                        break;

                if (sscanf(line, "%" SCNx64 "-%" SCNx64 " %4s %*s %*s %" SCNu64,
                           &start, &end, permissions, &inode) != 4)
                        continue;

                /* A caller can be in executable memory without a backing file, e.g. JIT code. */
                if (inode == 0 && permissions[2] != 'x')
                        continue;

                if (!GREEDY_REALLOC(mappings, n_mappings + 1))
                        return -ENOMEM;

                ElfStackMapping *mapping = &mappings[n_mappings++];
                *mapping = (ElfStackMapping) {
                        .start = start,
                        .end = end,
                        .executable = permissions[2] == 'x',
                };
                if (inode == 0)
                        continue;

                char name[STRLEN("ffffffffffffffff-ffffffffffffffff") + 1];
                xsprintf(name, "%" PRIx64 "-%" PRIx64, start, end);

                struct stat st;
                if (fstatat(map_files_fd, name, &st, /* flags= */ 0) < 0 || !S_ISREG(st.st_mode))
                        continue;

                mapping->device = st.st_dev;
                mapping->inode = st.st_ino;
        }

        if (fseek(maps, 0, SEEK_SET) != 0)
                return -errno;

        *ret_maps = TAKE_PTR(maps);
        *ret_mappings = TAKE_PTR(mappings);
        *ret_n_mappings = n_mappings;
        return 0;
}

int coredump_bpf_stacktrace(
                const CoredumpContext *context,
                FILE *maps,
                const ElfStackMapping *mappings,
                size_t n_mappings,
                const char *root,
                char **ret_trace,
                bool *ret_incomplete) {

        char *trace;

        assert(context);
        assert(ret_trace);
        assert(ret_incomplete);

        const CoredumpBPFSample *sample = context->bpf_sample;
        if (!sample)
                return -ENODATA;

        if (maps) {
                uint64_t registers[COREDUMP_BPF_N_REGISTERS];
                uint64_t frames[COREDUMP_BPF_FRAMES_MAX];
                memcpy(registers, sample->registers, sizeof(registers));
                memcpy(frames, sample->frames, sizeof(frames));
                const ElfStackSnapshot stack = {
                        .pid = (pid_t) sample->tgid,
                        .tid = (pid_t) sample->tid,
                        .pc = sample->pc,
                        .registers = registers,
                        .n_registers = ELEMENTSOF(registers),
                        .stack_address = registers[COREDUMP_BPF_SP_REGISTER],
                        .stack = sample->stack,
                        .stack_size = sample->stack_size,
                        .frames = frames,
                        .n_frames = sample->n_frames,
                        .maps = maps,
                        .mappings = mappings,
                        .n_mappings = n_mappings,
                };

                int r = parse_elf_stack(root, &stack, ret_trace, ret_incomplete);
                if (r >= 0)
                        return r;
                log_debug_errno(r, "Failed to unwind BPF coredump sample, using the saved PC: %m");
        }

        if (asprintf(&trace, "Stack trace of thread " PID_FMT ":\n#0  0x%016" PRIx64 "\n",
                     (pid_t) sample->tid, (uint64_t) sample->pc) < 0)
                return -ENOMEM;

        *ret_trace = trace;
        *ret_incomplete = true;
        return 1;
}
#endif
