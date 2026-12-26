/*
 * DuetOS -- lat_bench, Linux ABI (`syscall`) twin of lat_bench.c.
 *
 * Freestanding, no libc: speaks only the Linux x86_64 syscall ABI, so the
 * numbers cover the SYSCALL/SYSRET path, futex and mmap as a Linux binary
 * sees them. Same metrics and report format as the native half.
 */

#define LAT_ABI "linux"
#include "lat_bench.h"

#define NR_READ 0L
#define NR_WRITE 1L
#define NR_MMAP 9L
#define NR_MUNMAP 11L
#define NR_PIPE 22L
#define NR_GETPID 39L
#define NR_CLONE 56L
#define NR_FUTEX 202L
#define NR_CLOCK_GETTIME 228L
#define NR_EXIT_GROUP 231L

#define CLONE_THREAD_FLAGS 0x50F00L /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM */
#define FUTEX_WAIT_PRIVATE 128L
#define FUTEX_WAKE_PRIVATE 129L

static inline long sc(long nr, long a0, long a1, long a2, long a3, long a4, long a5)
{
    long rv;
    register long r10 __asm__("r10") = a3;
    register long r8 __asm__("r8") = a4;
    register long r9 __asm__("r9") = a5;
    __asm__ volatile("syscall"
                     : "=a"(rv)
                     : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return rv;
}

static unsigned long now_ns(void)
{
    long ts[2] = {0, 0};
    (void)sc(NR_CLOCK_GETTIME, 1, (long)ts, 0, 0, 0, 0);
    return (unsigned long)ts[0] * 1000000000UL + (unsigned long)ts[1];
}

static void lat_emit(const char* line, unsigned long len)
{
    (void)sc(NR_WRITE, 1, (long)line, (long)len, 0, 0, 0);
}

static __attribute__((noreturn)) void finish(const char* verdict, long code)
{
    lat_verdict(verdict);
    (void)sc(NR_EXIT_GROUP, code, 0, 0, 0, 0, 0);
    __builtin_trap();
}

struct ping
{
    volatile unsigned int turn;
    volatile unsigned int done;
};

static void ping_wait(volatile unsigned int* word, unsigned int unwanted)
{
    while (__atomic_load_n(word, __ATOMIC_ACQUIRE) == unwanted)
        (void)sc(NR_FUTEX, (long)word, FUTEX_WAIT_PRIVATE, (long)unwanted, 0, 0, 0);
}

static void ping_pass(volatile unsigned int* word, unsigned int value)
{
    __atomic_store_n(word, value, __ATOMIC_RELEASE);
    (void)sc(NR_FUTEX, (long)word, FUTEX_WAKE_PRIVATE, 1, 0, 0, 0);
}

__attribute__((used)) void lat_worker(struct ping* p)
{
    for (unsigned long i = 0; i < LAT_PING_ITERS; ++i)
    {
        ping_wait(&p->turn, 0);
        ping_pass(&p->turn, 0);
    }
    __atomic_store_n(&p->done, 1u, __ATOMIC_RELEASE);
}

/* long lat_clone(long flags, void* stack_top, struct ping* p): the parent gets
 * the tid; the child runs lat_worker(p) on its own stack and exits. */
__asm__(".text\n"
        "lat_clone:\n"
        "    movq %rdx, %r12\n" /* start_worker lists r12 as clobbered */
        "    xorl %edx, %edx\n"
        "    xorl %r10d, %r10d\n"
        "    xorl %r8d, %r8d\n"
        "    movl $56, %eax\n"
        "    syscall\n"
        "    testq %rax, %rax\n"
        "    jnz 1f\n"
        "    movq %r12, %rdi\n"
        "    andq $-16, %rsp\n"
        "    callq lat_worker\n"
        "    xorl %edi, %edi\n"
        "    movl $60, %eax\n"
        "    syscall\n"
        "    ud2\n"
        "1:  retq\n");

static long start_worker(void* stack_top, struct ping* p)
{
    long rv;
    long flags = CLONE_THREAD_FLAGS;
    __asm__ volatile("callq lat_clone"
                     : "=a"(rv), "+D"(flags), "+S"(stack_top), "+d"(p)
                     :
                     : "rcx", "r8", "r9", "r10", "r11", "r12", "memory");
    return rv;
}

__attribute__((used, noreturn)) void lat_main(void)
{
    unsigned long t0 = now_ns();
    for (unsigned long i = 0; i < LAT_NULL_ITERS; ++i)
        (void)sc(NR_GETPID, 0, 0, 0, 0, 0, 0);
    lat_report("null_syscall", (now_ns() - t0) / LAT_NULL_ITERS, "ns");

    /* page 0: copy buffer, page 1: ping words, pages 2-5: worker stack */
    char* mem = (char*)sc(NR_MMAP, 0, 6 * LAT_PAGE, 3, 0x22, -1, 0);
    if ((long)mem <= 0)
        finish("FAIL (alloc)", 1);

    int fds[2] = {-1, -1};
    if (sc(NR_PIPE, (long)fds, 0, 0, 0, 0, 0) != 0)
        finish("FAIL (pipe)", 1);
    unsigned long in_ns = 0;
    unsigned long out_ns = 0;
    for (unsigned long i = 0; i < LAT_COPY_ITERS; ++i)
    {
        t0 = now_ns();
        /* write(2) on a pipe may take less than asked for. */
        unsigned long put = 0;
        while (put < LAT_PAGE)
        {
            const long n = sc(NR_WRITE, fds[1], (long)(mem + put), (long)(LAT_PAGE - put), 0, 0, 0);
            if (n <= 0)
                finish("FAIL (pipe write)", 1);
            put += (unsigned long)n;
        }
        const unsigned long t1 = now_ns();
        unsigned long got = 0;
        while (got < LAT_PAGE)
        {
            const long n = sc(NR_READ, fds[0], (long)(mem + got), (long)(LAT_PAGE - got), 0, 0, 0);
            if (n <= 0)
                finish("FAIL (pipe read)", 1);
            got += (unsigned long)n;
        }
        out_ns += now_ns() - t1;
        in_ns += t1 - t0;
    }
    lat_report("copy_in_4k", in_ns / LAT_COPY_ITERS, "ns");
    lat_report("copy_out_4k", out_ns / LAT_COPY_ITERS, "ns");
    const unsigned long total = in_ns + out_ns;
    lat_report("pipe", total != 0 ? (LAT_COPY_ITERS * LAT_PAGE * 1000000UL) / total : 0, "KB/s");

    struct ping* p = (struct ping*)(mem + LAT_PAGE);
    if (start_worker(mem + 6 * LAT_PAGE, p) < 0)
        finish("FAIL (clone)", 1);
    t0 = now_ns();
    for (unsigned long i = 0; i < LAT_PING_ITERS; ++i)
    {
        ping_pass(&p->turn, 1);
        ping_wait(&p->turn, 1);
    }
    lat_report("futex_pingpong", (now_ns() - t0) / LAT_PING_ITERS, "ns");

    t0 = now_ns();
    for (unsigned long i = 0; i < LAT_MAP_ITERS; ++i)
    {
        volatile char* m = (volatile char*)sc(NR_MMAP, 0, LAT_MAP_PAGES * LAT_PAGE, 3, 0x22, -1, 0);
        if ((long)m <= 0)
            finish("FAIL (mmap)", 1);
        for (unsigned long k = 0; k < LAT_MAP_PAGES; ++k)
            m[k * LAT_PAGE] = 1;
        if (sc(NR_MUNMAP, (long)m, LAT_MAP_PAGES * LAT_PAGE, 0, 0, 0, 0) != 0)
            finish("FAIL (munmap)", 1);
    }
    lat_report("map_unmap_256p", (now_ns() - t0) / LAT_MAP_ITERS, "ns");
    finish("done", 0);
}

/* The kernel enters with argc at rsp (16-aligned): realign for the call. */
__asm__(".text\n"
        ".globl _start\n"
        "_start:\n"
        "    andq $-16, %rsp\n"
        "    callq lat_main\n"
        "    ud2\n");
