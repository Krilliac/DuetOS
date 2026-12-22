/*
 * DuetOS — userland syscall trampolines, v0.
 *
 * Each function packs its arguments into the int 0x80 ABI and
 * issues the trap. The compiler is free to inline these (they're
 * tiny) but they're declared as plain extern functions so unit
 * testing can link a different impl into a host build later.
 */

#include "duet/syscall.h"
#include "duet/pty.h"
#include "duet/service_control.h"
#include "duet/service_endpoint.h"
#include "string.h"
#include "unistd.h"

#define DUET_USER_TRAP_UNREACHABLE()                                                                                   \
    do                                                                                                                 \
    {                                                                                                                  \
        __asm__ volatile("ud2" ::: "memory");                                                                          \
        __builtin_unreachable();                                                                                       \
    } while (0)

unsigned long duet_get_inherited_std(int idx)
{
    if (idx < 0 || idx > 2)
        return 0;
    long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long)DUET_SYS_GET_INHERITED_STD), "D"((long)idx)
                     : "memory", "rcx", "r11");
    if (rv <= 0 || (unsigned long)rv == ~0UL)
        return 0;
    return (unsigned long)rv;
}

int duet_pipe_create(unsigned long* out_read_handle, unsigned long* out_write_handle)
{
    if (out_read_handle == NULL || out_write_handle == NULL)
        return -1;
    long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long)DUET_SYS_WIN32_CREATE_PIPE), "D"(out_read_handle), "S"(out_write_handle)
                     : "memory", "rcx", "r11");
    return (rv == 0) ? 0 : -1;
}

long duet_handle_read(unsigned long handle, void* buf, size_t len)
{
    long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long)DUET_SYS_FILE_READ), "D"(handle), "S"(buf), "d"((long)len)
                     : "memory", "rcx", "r11");
    return (rv < 0) ? -1 : rv;
}

long duet_handle_write(unsigned long handle, const void* buf, size_t len)
{
    long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long)DUET_SYS_FILE_WRITE), "D"(handle), "S"(buf), "d"((long)len)
                     : "memory", "rcx", "r11");
    return (rv < 0) ? -1 : rv;
}

int duet_handle_close(unsigned long handle)
{
    if (handle == 0)
        return -1;
    long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long)DUET_SYS_FILE_CLOSE), "D"(handle) : "memory", "rcx", "r11");
    return (rv == 0) ? 0 : -1;
}

long duet_spawn_ex(const char* path, unsigned long flags, const duet_spawn_stdio_t* stdio, const char* cmdline,
                   unsigned long* out_proc_handle)
{
    if (path == NULL)
        return -1;
    unsigned long eff_flags = flags & ~DUET_SPAWN_FLAG_OUT_THREAD;
    if (cmdline != NULL && cmdline[0] != '\0')
        eff_flags |= DUET_SPAWN_FLAG_HAS_CMDLINE;
    else
        eff_flags &= ~DUET_SPAWN_FLAG_HAS_CMDLINE;

    if (out_proc_handle != NULL)
    {
        *out_proc_handle = 0;
        eff_flags |= DUET_SPAWN_FLAG_OUT_PROCESS;
    }
    else
    {
        eff_flags &= ~DUET_SPAWN_FLAG_OUT_PROCESS;
    }

    long cwd_zero = 0;
    long rv;
    __asm__ volatile("mov %5, %%r10\n\t"
                     "mov %6, %%r8\n\t"
                     "mov %7, %%r9\n\t"
                     "int $0x80"
                     : "=a"(rv)
                     : "a"((long)DUET_SYS_PROCESS_SPAWN_EX), "D"(path), "S"(eff_flags), "d"(stdio), "r"((long)cmdline),
                       "r"(cwd_zero), "r"((long)out_proc_handle)
                     : "r10", "r8", "r9", "rcx", "r11", "memory");
    return (rv <= 0) ? -1 : rv;
}

#ifdef DUET_LIBC_HOST_TEST
extern long duet_libc_host_process_query_info(unsigned long proc_handle, unsigned long info_class, void* buf,
                                              unsigned long buf_len, unsigned int* out_retlen);
extern void duet_libc_host_sleep_ms(unsigned long ms);
extern long duet_libc_host_wait_handles(unsigned long count, const unsigned long* handles, int wait_all,
                                        unsigned int timeout_ms);
#endif

long duet_wait_handles(unsigned long count, const unsigned long* handles, int wait_all, unsigned int timeout_ms)
{
#ifdef DUET_LIBC_HOST_TEST
    return duet_libc_host_wait_handles(count, handles, wait_all, timeout_ms);
#else
    long rv;
    __asm__ volatile("mov %5, %%r10\n\t"
                     "int $0x80"
                     : "=a"(rv)
                     : "a"((long)DUET_SYS_WAIT_MULTI), "D"(count), "S"(handles), "d"((long)(wait_all != 0)),
                       "r"((unsigned long)timeout_ms)
                     : "r10", "rcx", "r11", "memory");
    return rv;
#endif
}

static long duet_sys_process_query_info(unsigned long proc_handle, unsigned long info_class, void* buf,
                                        unsigned long buf_len, unsigned int* out_retlen)
{
#ifdef DUET_LIBC_HOST_TEST
    return duet_libc_host_process_query_info(proc_handle, info_class, buf, buf_len, out_retlen);
#else
    long status;
    __asm__ volatile("mov %5, %%r10\n\t"
                     "mov %6, %%r8\n\t"
                     "int $0x80"
                     : "=a"(status)
                     : "a"((long)DUET_SYS_PROCESS_QUERY_INFO), "D"(proc_handle), "S"((long)info_class), "d"(buf),
                       "r"((long)buf_len), "r"((long)out_retlen)
                     : "r10", "r8", "rcx", "r11", "memory");
    return status;
#endif
}

int duet_process_wait(unsigned long proc_handle, unsigned int* out_exit_code)
{
    if (proc_handle == 0)
        return -1;

    const unsigned long kProcessBasicInfo = 0UL;
    const unsigned long kProcessTimes = 4UL;

    struct duet_proc_times
    {
        int64_t create_time;
        int64_t exit_time;
        int64_t kernel_time;
        int64_t user_time;
    };

    struct duet_proc_basic_info
    {
        uint64_t exit_status;
        uint64_t peb_base;
        uint64_t affinity_mask;
        uint64_t base_priority;
        uint64_t unique_pid;
        uint64_t inherited_from_pid;
    };

    /* Ask ProcessTimes::exit_time rather than comparing exit_status against
     * STILL_ACTIVE (259u), so a child that legitimately exits with 259 is not
     * taken for a running one. A running child is then waited for in the
     * kernel: no timer wakes this process until the child has ended. */
    struct duet_proc_times times;
    unsigned int times_len = 0;
    __builtin_memset(&times, 0, sizeof(times));
    if (duet_sys_process_query_info(proc_handle, kProcessTimes, &times, (unsigned long)sizeof(times), &times_len) != 0)
        return -1;
    if (times.exit_time == 0 && duet_wait_handles(1, &proc_handle, 0, DUET_WAIT_INFINITE) != DUET_WAIT_OBJECT_0)
        return -1;

    if (out_exit_code != NULL)
    {
        struct duet_proc_basic_info info;
        unsigned int retlen = 0;
        __builtin_memset(&info, 0, sizeof(info));

        const long status =
            duet_sys_process_query_info(proc_handle, kProcessBasicInfo, &info, (unsigned long)sizeof(info), &retlen);
        if (status != 0)
            return -1;
        *out_exit_code = (unsigned int)info.exit_status;
    }
    return 0;
}

unsigned long duet_file_open(const char* path)
{
    if (path == NULL)
        return 0;
    long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long)DUET_SYS_FILE_OPEN), "D"(path), "S"((long)strlen(path))
                     : "memory", "rcx", "r11");
    return (rv <= 0) ? 0UL : (unsigned long)rv;
}

unsigned long duet_file_create(const char* path)
{
    if (path == NULL)
        return 0UL;
    const size_t len = strlen(path);
    if (len == 0)
        return 0UL;
    long rv;
    __asm__ volatile("mov %[init_len], %%r10\n\t"
                     "int $0x80"
                     : "=a"(rv)
                     : "a"((long)DUET_SYS_FILE_CREATE), "D"(path), "S"((long)len), "d"(0L), [init_len] "r"(0L)
                     : "r10", "rcx", "r11", "memory");
    return (rv <= 0) ? 0UL : (unsigned long)rv;
}

int duet_file_unlink(const char* path)
{
    if (path == NULL)
        return -1;
    const size_t len = strlen(path);
    if (len == 0)
        return -1;
    long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long)DUET_SYS_FILE_UNLINK), "D"(path), "S"((long)len)
                     : "rcx", "r11", "memory");
    return rv == 0 ? 0 : -1;
}

int duet_file_rename(const char* src, const char* dst)
{
    if (src == NULL || dst == NULL)
        return -1;
    const size_t src_len = strlen(src);
    const size_t dst_len = strlen(dst);
    if (src_len == 0 || dst_len == 0)
        return -1;
    long rv;
    __asm__ volatile("mov %[dst_len], %%r10\n\t"
                     "int $0x80"
                     : "=a"(rv)
                     : "a"((long)DUET_SYS_FILE_RENAME), "D"(src), "S"((long)src_len),
                       "d"(dst), [dst_len] "r"((long)dst_len)
                     : "r10", "rcx", "r11", "memory");
    return rv == 0 ? 0 : -1;
}

void* duet_vm_alloc_rw(unsigned long bytes)
{
    unsigned long out_base = 0;
    long status;

    __asm__ volatile("mov %[allocation_type], %%r10\n\t"
                     "mov %[protect], %%r8\n\t"
                     "mov %[out_base], %%r9\n\t"
                     "int $0x80"
                     : "=a"(status)
                     : [syscall_number] "a"((long)DUET_SYS_VM_ALLOCATE), [process_handle] "D"(-1L), [base_hint] "S"(0L),
                       [byte_count] "d"((long)bytes), [allocation_type] "r"(0x3000L), [protect] "r"(0x04L),
                       [out_base] "r"((long)(uintptr_t)&out_base)
                     : "r10", "r8", "r9", "rcx", "r11", "memory");
    return (status == 0 && out_base != 0) ? (void*)(uintptr_t)out_base : (void*)0;
}

int duet_vm_free(void* base, unsigned long bytes)
{
    if (base == NULL)
        return -1;
    long status;
    __asm__ volatile("mov %[free_type], %%r10\n\t"
                     "int $0x80"
                     : "=a"(status)
                     : "a"((long)DUET_SYS_VM_FREE), "D"(-1L), "S"((long)(uintptr_t)base),
                       "d"((long)bytes), [free_type] "r"(0x8000L)
                     : "r10", "rcx", "r11", "memory");
    return status == 0 ? 0 : -1;
}

long duet_pty_ioctl(unsigned long handle, unsigned long request, void* arg, size_t arg_len)
{
    long rv;
    __asm__ volatile("mov %5, %%r10\n\t"
                     "int $0x80"
                     : "=a"(rv)
                     : "a"((long)DUET_SYS_PTY_IOCTL), "D"(handle), "S"(request), "d"(arg), "r"((long)arg_len)
                     : "r10", "rcx", "r11", "memory");
    return rv;
}

unsigned duet_pty_poll(unsigned long handle)
{
    uint32_t mask = 0;
    if (duet_pty_ioctl(handle, DUET_PTY_IOC_POLL, &mask, sizeof(mask)) != 0)
        return DUET_PTY_POLLERR | DUET_PTY_POLLHUP;
    return mask;
}

int duet_isatty(unsigned long handle)
{
    uint32_t mask = 0;
    return duet_pty_ioctl(handle, DUET_PTY_IOC_POLL, &mask, sizeof(mask)) == 0;
}

int duet_pty_open_master(unsigned long* out_master, unsigned* out_index)
{
    if (out_master == NULL || out_index == NULL)
        return -1;
    *out_master = 0;
    *out_index = 0;
    unsigned long master = duet_file_open("/dev/ptmx");
    if (master == 0)
        return -1;
    uint32_t unlock = 0;
    uint32_t index = 0;
    if (duet_pty_ioctl(master, DUET_TIOCSPTLCK, &unlock, sizeof(unlock)) != 0 ||
        duet_pty_ioctl(master, DUET_TIOCGPTN, &index, sizeof(index)) != 0)
    {
        (void)duet_handle_close(master);
        return -1;
    }
    *out_master = master;
    *out_index = index;
    return 0;
}

unsigned long duet_pty_open_slave(unsigned index)
{
    char path[24] = "/dev/pts/";
    char digits[12];
    size_t n = 0;
    do
    {
        digits[n++] = (char)('0' + (index % 10U));
        index /= 10U;
    } while (index != 0U);
    size_t pos = 9;
    while (n > 0)
        path[pos++] = digits[--n];
    path[pos] = '\0';
    return duet_file_open(path);
}

/* GAP: PTY handles have no blocking wait in the kernel, so the libc waits by
 * polling readiness once per scheduler tick (SYS_SLEEP_MS rounds 1 ms up to
 * two 10 ms ticks) -- revisit with a wait-queue-backed, cancellable wait on
 * the PTY rings (the "Cooperative cancellation of blocked user waits"
 * roadmap item covers the primitive). */
#define DUET_PTY_WAIT_MS 1UL

/* Wait until `handle` is readable. Returns 1 when readable, 0 at hangup
 * (end of file), -1 when the handle is not a live PTY end. */
static int pty_wait_readable(unsigned long handle)
{
    for (;;)
    {
        uint32_t mask = 0;
        if (duet_pty_ioctl(handle, DUET_PTY_IOC_POLL, &mask, sizeof(mask)) != 0)
            return -1;
        if ((mask & DUET_PTY_POLLIN) != 0)
            return 1;
        if ((mask & (DUET_PTY_POLLHUP | DUET_PTY_POLLERR)) != 0)
            return 0;
        duet_sleep_ms(DUET_PTY_WAIT_MS);
    }
}

/* Wait until `handle` accepts output. Returns 1 when writable, 0 when the
 * handle is not a PTY end or the other side hung up. */
static int pty_wait_writable(unsigned long handle)
{
    for (;;)
    {
        uint32_t mask = 0;
        if (duet_pty_ioctl(handle, DUET_PTY_IOC_POLL, &mask, sizeof(mask)) != 0)
            return 0;
        if ((mask & (DUET_PTY_POLLHUP | DUET_PTY_POLLERR)) != 0)
            return 0;
        if ((mask & DUET_PTY_POLLOUT) != 0)
            return 1;
        duet_sleep_ms(DUET_PTY_WAIT_MS);
    }
}

ssize_t write(int fd, const void* buf, size_t len)
{
    if (fd < 0 || fd > 2)
        return -1;
    unsigned long h = duet_get_inherited_std(fd);
    if (h != 0)
    {
        if (fd == STDIN_FILENO)
            return -1;
        if (len == 0)
            return 0;
        const unsigned char* p = (const unsigned char*)buf;
        size_t done = 0;
        while (done < len)
        {
            size_t chunk = len - done;
            if (chunk > 4096u)
                chunk = 4096u;
            long n = duet_handle_write(h, p + done, chunk);
            /* A pseudo-terminal whose reader is behind reports 0: wait for
             * room instead of dropping the rest. A pipe never does this
             * (it blocks in the kernel; 0 there means no reader is left). */
            if (n == 0 && pty_wait_writable(h))
                continue;
            if (n <= 0)
                return (done > 0) ? (ssize_t)done : -1;
            done += (size_t)n;
        }
        return (ssize_t)done;
    }
    long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"(DUET_SYS_WRITE), "D"((long)fd), "S"(buf), "d"((long)len)
                     : "memory", "rcx", "r11");
    return (ssize_t)rv;
}

ssize_t read(int fd, void* buf, size_t len)
{
    if (fd != STDIN_FILENO)
        return -1;
    unsigned long h = duet_get_inherited_std(STDIN_FILENO);
    if (h != 0)
    {
        if (len == 0)
            return 0;
        long n = duet_handle_read(h, buf, len);
        if (n >= 0)
            return (ssize_t)n;
        /* -1 is a pipe error, or a pseudo-terminal with nothing to read yet
         * (its reads never block in the kernel). Wait on a PTY; a second
         * failure with input pending is a real error. */
        for (int attempt = 0; attempt < 2; ++attempt)
        {
            const int ready = pty_wait_readable(h);
            if (ready <= 0)
                return (ssize_t)ready;
            n = duet_handle_read(h, buf, len);
            if (n >= 0)
                return (ssize_t)n;
        }
        return -1;
    }
    long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"(DUET_SYS_STDIN_READ), "D"(buf), "S"((long)len)
                     : "memory", "rcx", "r11");
    return (ssize_t)rv;
}

int close(int fd)
{
    if (fd < 0 || fd > 2)
        return -1;
    unsigned long h = duet_get_inherited_std(fd);
    if (h != 0)
        return duet_handle_close(h);
    return 0;
}

int getpid(void)
{
    long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"(DUET_SYS_GETPID) : "rcx", "r11");
    return (int)rv;
}

void exit(int code)
{
    __asm__ volatile("int $0x80" ::"a"(DUET_SYS_EXIT), "D"((long)code) : "rcx", "r11");
    DUET_USER_TRAP_UNREACHABLE();
}

void duet_sleep_ms(unsigned long ms)
{
#ifdef DUET_LIBC_HOST_TEST
    duet_libc_host_sleep_ms(ms);
#else
    long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long)DUET_SYS_SLEEP_MS), "D"(ms) : "memory", "rcx", "r11");
    (void)rv;
#endif
}

void duet_park_forever(void)
{
    /* The current-process pseudo-handle is never signaled to its own caller,
     * so an infinite wait on it costs no timer wake-up and still ends when the
     * process is killed. */
    const unsigned long self = ~0UL;
    for (;;)
    {
        /* The wait cannot return for this handle. Should a kernel refuse it,
         * sleep rather than spin. */
        (void)duet_wait_handles(1, &self, 0, DUET_WAIT_INFINITE);
        duet_sleep_ms(1000UL);
    }
}

unsigned long duet_perf_counter(void)
{
    long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long)DUET_SYS_PERF_COUNTER) : "memory", "rcx", "r11");
    return (unsigned long)rv;
}

long duet_socket_op(long op, long a1, long a2, long a3, long a4, long a5)
{
    /* Six-arg int 0x80 ABI: arg3/4/5 land in r10/r8/r9 (Linux-shaped).
     * Mirrors ws2_32.dll's ws2_op trampoline so native binaries and
     * Win32 PEs drive the one kernel socket pool through identical
     * register packing. */
    long rv;
    __asm__ volatile("mov %5, %%r10\n\t"
                     "mov %6, %%r8\n\t"
                     "mov %7, %%r9\n\t"
                     "int $0x80"
                     : "=a"(rv)
                     : "a"((long)DUET_SYS_SOCKET_OP), "D"(op), "S"(a1), "d"(a2), "r"(a3), "r"(a4), "r"(a5)
                     : "r10", "r8", "r9", "rcx", "r11", "memory");
    return rv;
}

long duet_service_endpoint_op(const duet_service_endpoint_request_v1* request, size_t request_bytes,
                              duet_service_endpoint_result_v1* result, size_t result_capacity)
{
    long rv;
    __asm__ volatile("mov %5, %%r10\n\t"
                     "int $0x80"
                     : "=a"(rv)
                     : "a"((long)DUET_SYS_SERVICE_ENDPOINT_OP), "D"(request), "S"((long)request_bytes), "d"(result),
                       "r"((long)result_capacity)
                     : "r10", "rcx", "r11", "memory");
    return rv;
}

long duet_service_control(const duet_service_control_request_v1* request, size_t request_bytes,
                          duet_service_control_result_v1* result, size_t result_capacity)
{
    long rv;
    __asm__ volatile("mov %5, %%r10\n\t"
                     "int $0x80"
                     : "=a"(rv)
                     : "a"((long)DUET_SYS_SERVICE_CONTROL), "D"(request), "S"((long)request_bytes), "d"(result),
                       "r"((long)result_capacity)
                     : "r10", "rcx", "r11", "memory");
    return rv;
}

/* DESCRIBE_SELF then one self-declaration (MARK_READY or MARK_DORMANT) that
 * echoes the kernel-derived identity as stale checks. */
static int duet_service_declare(uint16_t operation, uint32_t readiness_reason)
{
    duet_service_control_request_v1 req;
    duet_service_control_result_v1 res;

    __builtin_memset(&req, 0, sizeof(req));
    req.struct_size = sizeof(req);
    req.version = DUET_SERVICE_CONTROL_ABI_VERSION;
    req.operation = DUET_SERVICE_CONTROL_OP_DESCRIBE_SELF;
    __builtin_memset(&res, 0, sizeof(res));

    long rc = duet_service_control(&req, sizeof(req), &res, sizeof(res));
    if (rc != 0 || res.status != DUET_SERVICE_CONTROL_STATUS_OK)
        return -1;

    __builtin_memset(&req, 0, sizeof(req));
    req.struct_size = sizeof(req);
    req.version = DUET_SERVICE_CONTROL_ABI_VERSION;
    req.operation = operation;
    req.broker_epoch = res.broker_epoch;
    req.service_identity = res.service_identity;
    req.transition_generation = res.transition_generation;
    req.process_identity = res.process_identity;
    req.pid = res.pid;
    req.readiness_reason = readiness_reason;
    __builtin_memset(&res, 0, sizeof(res));

    rc = duet_service_control(&req, sizeof(req), &res, sizeof(res));
    if (rc != 0 || res.status != DUET_SERVICE_CONTROL_STATUS_OK)
        return -1;

    return 0;
}

int duet_service_mark_ready(void)
{
    return duet_service_declare(DUET_SERVICE_CONTROL_OP_MARK_READY, 0U);
}

int duet_service_mark_dormant(uint32_t reason)
{
    return duet_service_declare(DUET_SERVICE_CONTROL_OP_MARK_DORMANT, reason);
}

/* String helpers — implemented in userland/libc/src/string.S
 * (memcpy, memmove, memset, strlen, strcmp). The asm versions use
 * `rep movsb` / `rep stosb` which the silicon optimises into a
 * single microcoded operation on Ivy Bridge and later (the ERMS
 * feature), beating any C byte loop by ~4x on aligned bulk copies
 * and matching it on small ones. */
