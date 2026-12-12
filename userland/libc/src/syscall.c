/*
 * DuetOS — userland syscall trampolines, v0.
 *
 * Each function packs its arguments into the int 0x80 ABI and
 * issues the trap. The compiler is free to inline these (they're
 * tiny) but they're declared as plain extern functions so unit
 * testing can link a different impl into a host build later.
 */

#include "duet/syscall.h"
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

int duet_process_wait(unsigned long proc_handle, unsigned int* out_exit_code)
{
    if (proc_handle == 0)
        return -1;

    struct duet_proc_basic_info
    {
        unsigned long exit_status;
        unsigned long peb_base;
        unsigned long affinity_mask;
        unsigned long base_priority;
        unsigned long unique_pid;
        unsigned long inherited_from_pid;
    };

    for (;;)
    {
        struct duet_proc_basic_info info;
        unsigned int retlen = 0;
        __builtin_memset(&info, 0, sizeof(info));

        long status;
        __asm__ volatile("mov %5, %%r10\n\t"
                         "mov %6, %%r8\n\t"
                         "int $0x80"
                         : "=a"(status)
                         : "a"((long)DUET_SYS_PROCESS_QUERY_INFO), "D"(proc_handle), "S"(0L), "d"(&info),
                           "r"((long)sizeof(info)), "r"((long)&retlen)
                         : "r10", "r8", "rcx", "r11", "memory");
        if (status != 0)
            return -1;
        /* Win32 STILL_ACTIVE == 259u while the process has not yet reached Exited. */
        if ((unsigned int)info.exit_status != 259u)
        {
            if (out_exit_code != NULL)
                *out_exit_code = (unsigned int)info.exit_status;
            return 0;
        }
        duet_sleep_ms(10);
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
        return (ssize_t)duet_handle_read(h, buf, len);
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
    long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long)DUET_SYS_SLEEP_MS), "D"(ms) : "memory", "rcx", "r11");
    (void)rv;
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
