/*
 * userland/apps/interop_elf_pe/elf_consumer.c
 *
 * Freestanding Linux ELF64 consumer for DuetOS's PE <-> ELF kernel-pipe
 * interop proof (Direction 2: Windows PE stdout -> KPipe -> Linux ELF stdin).
 *
 * Speaks strictly the Linux x86_64 `syscall` ABI (SYS_read, SYS_write,
 * SYS_close, SYS_exit_group) — zero Win32 or kernel coupling. Reads fd 0
 * (stdin) until EOF, verifies exact header + 5120-byte binary payload +
 * FNV-1a checksum + byte count, emits `[pe-elf-interop] win32-to-linux: PASS`
 * on fd 1 (stdout), and exits 0.
 */
#include "interop_protocol.h"

typedef unsigned long long u64;
typedef long long i64;

#define LINUX_SYS_READ 0L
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

static void write_cstr(const char* s)
{
    unsigned int len = 0u;
    while (s[len] != '\0')
    {
        ++len;
    }
    (void)linux_sc3(LINUX_SYS_WRITE, 1u, (u64)s, (u64)len);
}

void _start(void)
{
    DuetosInteropVerifier verifier;
    duetos_interop_verifier_init(&verifier, DUETOS_INTEROP_DIR_W2L);

    unsigned char buf[256];
    for (;;)
    {
        const i64 n = linux_sc3(LINUX_SYS_READ, 0u, (u64)buf, (u64)sizeof(buf));
        if (n == LINUX_EINTR)
        {
            continue;
        }
        if (n < 0)
        {
            (void)linux_sc1(LINUX_SYS_CLOSE, 0u);
            write_cstr("[pe-elf-interop] win32-to-linux: FAIL (read error)\n");
            (void)linux_sc1(LINUX_SYS_EXIT_GROUP, 30u);
            DUET_USER_TRAP_UNREACHABLE();
        }
        if (n == 0)
        {
            break; /* Clean EOF once Windows PE writer closes STD_OUTPUT_HANDLE. */
        }
        duetos_interop_verifier_feed(&verifier, buf, (unsigned int)n);
    }

    (void)linux_sc1(LINUX_SYS_CLOSE, 0u);

    if (!duetos_interop_verifier_finish(&verifier))
    {
        write_cstr("[pe-elf-interop] win32-to-linux: FAIL (payload/checksum mismatch)\n");
        (void)linux_sc1(LINUX_SYS_EXIT_GROUP, 31u);
        DUET_USER_TRAP_UNREACHABLE();
    }

    write_cstr("[pe-elf-interop] win32-to-linux: PASS\n");
    (void)linux_sc1(LINUX_SYS_EXIT_GROUP, 0u);
    DUET_USER_TRAP_UNREACHABLE();
}
