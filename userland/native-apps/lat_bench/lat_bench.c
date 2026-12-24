/*
 * DuetOS -- lat_bench, native (int 0x80) half of the ring-3 latency benchmark.
 *
 * What a program feels, measured from ring 3: trap entry and exit, the CR3
 * switch and the user copy are all inside the numbers. The kernel shell's
 * `bench syscall` calls the dispatcher from ring 0 and leaves those out.
 *
 *   null_syscall   SYS_GETPID round trip
 *   copy_in_4k     4 KiB user -> kernel (pipe write)
 *   copy_out_4k    4 KiB kernel -> user (pipe read)
 *   pipe           throughput of that write+read pair
 *   futex_pingpong SYS_WAIT_ON_ADDRESS / SYS_WAKE_BY_ADDRESS, two threads
 *   map_unmap_256p map, touch and unmap 256 pages
 *
 * Started by proc/lat_bench.cpp under `lat-bench=1`; read by
 * tools/qemu/lat-bench.sh. The Linux ABI twin is userland/apps/lat_bench_linux.
 * No writable globals: a native image is one R+X segment.
 */

#include "duet/syscall.h"
#include "unistd.h"

#define LAT_ABI "native"
#include "lat_bench.h"

static inline long sc(long nr, long a0, long a1, long a2, long a3)
{
    long rv;
    register long r10 __asm__("r10") = a3;
    __asm__ volatile("int $0x80"
                     : "=a"(rv), "+r"(r10)
                     : "a"(nr), "D"(a0), "S"(a1), "d"(a2)
                     : "rcx", "r11", "r8", "r9", "memory");
    return rv;
}

static inline unsigned long now_ns(void)
{
    return (unsigned long)sc(DUET_SYS_NOW_NS, 0, 0, 0, 0);
}

static void lat_emit(const char* line, unsigned long len)
{
    (void)write(STDOUT_FILENO, line, len);
}

/* Shared between the two ping-pong threads; lives in anonymous memory. */
struct ping
{
    volatile unsigned int turn; /* 0: main may run, 1: worker may run */
    volatile unsigned int done;
};

static void ping_wait(volatile unsigned int* word, unsigned int unwanted)
{
    while (__atomic_load_n(word, __ATOMIC_ACQUIRE) == unwanted)
        (void)sc(DUET_SYS_WAIT_ON_ADDRESS, (long)word, (long)unwanted, 4, 0xFFFFFFFFL);
}

static void ping_pass(volatile unsigned int* word, unsigned int value)
{
    __atomic_store_n(word, value, __ATOMIC_RELEASE);
    (void)sc(DUET_SYS_WAKE_BY_ADDRESS, (long)word, 1, 0, 0);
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

/* SYS_THREAD_CREATE enters with the parameter in RCX and no return address. */
__asm__(".text\n"
        ".globl lat_worker_entry\n"
        "lat_worker_entry:\n"
        "    movq %rcx, %rdi\n"
        "    andq $-16, %rsp\n"
        "    callq lat_worker\n"
        "    xorl %edi, %edi\n"
        "    xorl %eax, %eax\n" /* SYS_EXIT ends this thread */
        "    int $0x80\n"
        "    ud2\n");
extern void lat_worker_entry(void);

static int bench_null(void)
{
    const unsigned long t0 = now_ns();
    for (unsigned long i = 0; i < LAT_NULL_ITERS; ++i)
        (void)sc(DUET_SYS_GETPID, 0, 0, 0, 0);
    lat_report("null_syscall", (now_ns() - t0) / LAT_NULL_ITERS, "ns");
    return 0;
}

static int bench_pipe(char* page)
{
    unsigned long rd = 0;
    unsigned long wr = 0;
    if (duet_pipe_create(&rd, &wr) != 0)
        return -1;
    unsigned long in_ns = 0;
    unsigned long out_ns = 0;
    for (unsigned long i = 0; i < LAT_COPY_ITERS; ++i)
    {
        const unsigned long t0 = now_ns();
        if (duet_handle_write(wr, page, LAT_PAGE) != (long)LAT_PAGE)
            return -1;
        const unsigned long t1 = now_ns();
        unsigned long got = 0;
        while (got < LAT_PAGE)
        {
            const long n = duet_handle_read(rd, page + got, LAT_PAGE - got);
            if (n <= 0)
                return -1;
            got += (unsigned long)n;
        }
        out_ns += now_ns() - t1;
        in_ns += t1 - t0;
    }
    (void)duet_handle_close(rd);
    (void)duet_handle_close(wr);
    lat_report("copy_in_4k", in_ns / LAT_COPY_ITERS, "ns");
    lat_report("copy_out_4k", out_ns / LAT_COPY_ITERS, "ns");
    const unsigned long total = in_ns + out_ns;
    lat_report("pipe", total != 0 ? (LAT_COPY_ITERS * LAT_PAGE * 1000000UL) / total : 0, "KB/s");
    return 0;
}

static int bench_ping(struct ping* p)
{
    p->turn = 0;
    p->done = 0;
    if (sc(DUET_SYS_THREAD_CREATE, (long)&lat_worker_entry, (long)p, 0, 0) < 0)
        return -1;
    const unsigned long t0 = now_ns();
    for (unsigned long i = 0; i < LAT_PING_ITERS; ++i)
    {
        ping_pass(&p->turn, 1);
        ping_wait(&p->turn, 1);
    }
    const unsigned long ns = now_ns() - t0;
    while (__atomic_load_n(&p->done, __ATOMIC_ACQUIRE) == 0)
        duet_sleep_ms(1);
    lat_report("futex_pingpong", ns / LAT_PING_ITERS, "ns");
    return 0;
}

static int bench_map(void)
{
    const unsigned long bytes = LAT_MAP_PAGES * LAT_PAGE;
    const unsigned long t0 = now_ns();
    for (unsigned long i = 0; i < LAT_MAP_ITERS; ++i)
    {
        volatile char* m = (volatile char*)duet_vm_alloc_rw(bytes);
        if (m == 0)
            return -1;
        for (unsigned long p = 0; p < LAT_MAP_PAGES; ++p)
            m[p * LAT_PAGE] = 1;
        if (duet_vm_free((void*)m, bytes) != 0)
            return -1;
    }
    lat_report("map_unmap_256p", (now_ns() - t0) / LAT_MAP_ITERS, "ns");
    return 0;
}

int main(void)
{
    char* mem = (char*)duet_vm_alloc_rw(2 * LAT_PAGE);
    const char* failed = 0;
    if (mem == 0)
        failed = "FAIL (alloc)";
    else if (bench_null() != 0)
        failed = "FAIL (null_syscall)";
    else if (bench_pipe(mem) != 0)
        failed = "FAIL (pipe)";
    else if (bench_ping((struct ping*)(mem + LAT_PAGE)) != 0)
        failed = "FAIL (futex_pingpong)";
    else if (bench_map() != 0)
        failed = "FAIL (map_unmap_256p)";
    lat_verdict(failed != 0 ? failed : "done");
    return failed != 0 ? 1 : 0;
}
