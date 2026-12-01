/*
 * userland/apps/interop_elf_pe/elf_producer.c
 *
 * Freestanding Linux ELF64 producer for DuetOS's PE <-> ELF kernel-pipe
 * interop proof (Direction 1: Linux ELF stdout -> KPipe -> Windows PE stdin).
 *
 * Speaks strictly the Linux x86_64 `syscall` ABI (SYS_write, SYS_close,
 * SYS_exit_group) — zero Win32 or kernel coupling. Writes the framed
 * multi-chunk L2W payload to fd 1 (stdout), explicitly closes fd 1 to signal
 * EOF, and exits 0.
 */
#include "interop_protocol.h"

typedef unsigned long long u64;
typedef long long i64;

#define LINUX_SYS_WRITE 1L
#define LINUX_SYS_CLOSE 3L
#define LINUX_SYS_EXIT_GROUP 231L
#define LINUX_EINTR (-4LL)

#define DUET_USER_TRAP_UNREACHABLE()                                                                                   \
    do                                                                                                                 \
    {                                                                                                                  \
        __asm__ volatile("ud2" ::: "memory");                                                                          \
        __builtin_unreachable();                                                                                       \
    } while (0)

static inline i64 linux_sc1(long nr, u64 a1)
{
    i64 r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a1) : "rcx", "r11", "memory");
    return r;
}

static inline i64 linux_sc3(long nr, u64 a1, u64 a2, u64 a3)
{
    i64 r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
    return r;
}

static int write_all(u64 fd, const unsigned char* buf, unsigned int len)
{
    unsigned int done = 0u;
    while (done < len)
    {
        const i64 n = linux_sc3(LINUX_SYS_WRITE, fd, (u64)(buf + done), (u64)(len - done));
        if (n == LINUX_EINTR)
        {
            continue;
        }
        if (n <= 0)
        {
            return 0;
        }
        done += (unsigned int)n;
    }
    return 1;
}

void _start(void)
{
    static const unsigned int kChunkSchedule[4] = {193u, 256u, 127u, 240u};
    const unsigned long long body_hash = duetos_interop_compute_body_hash(DUETOS_INTEROP_DIR_L2W);
    const unsigned int total = duetos_interop_total_len(DUETOS_INTEROP_DIR_L2W);

    unsigned char chunk[256];
    unsigned int offset = 0u;

    /* Emit the structured header line first in its own write. */
    const unsigned int hdr_n =
        duetos_interop_fill_chunk(DUETOS_INTEROP_DIR_L2W, body_hash, 0u, chunk, DUETOS_INTEROP_L2W_HEADER_LEN);
    if (hdr_n != DUETOS_INTEROP_L2W_HEADER_LEN || !write_all(1u, chunk, hdr_n))
    {
        (void)linux_sc1(LINUX_SYS_CLOSE, 1u);
        (void)linux_sc1(LINUX_SYS_EXIT_GROUP, 1u);
        DUET_USER_TRAP_UNREACHABLE();
    }
    offset += hdr_n;

    /* Stream the remaining multi-chunk payload + 12-byte trailer. */
    unsigned int step = 0u;
    while (offset < total)
    {
        const unsigned int want = kChunkSchedule[step & 3u];
        const unsigned int n = duetos_interop_fill_chunk(DUETOS_INTEROP_DIR_L2W, body_hash, offset, chunk, want);
        if (n == 0u || !write_all(1u, chunk, n))
        {
            (void)linux_sc1(LINUX_SYS_CLOSE, 1u);
            (void)linux_sc1(LINUX_SYS_EXIT_GROUP, 2u);
            DUET_USER_TRAP_UNREACHABLE();
        }
        offset += n;
        ++step;
    }

    if (linux_sc1(LINUX_SYS_CLOSE, 1u) != 0)
    {
        (void)linux_sc1(LINUX_SYS_EXIT_GROUP, 3u);
        DUET_USER_TRAP_UNREACHABLE();
    }

    (void)linux_sc1(LINUX_SYS_EXIT_GROUP, 0u);
    DUET_USER_TRAP_UNREACHABLE();
}
