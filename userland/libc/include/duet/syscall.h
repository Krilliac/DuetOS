#pragma once

#include "duet/syscall_numbers_generated.h"
#include <stddef.h>

/*
 * DuetOS — userland-side syscall numbers + raw int 0x80 ABI.
 *
 * Syscall numbers come from the versioned native IDL through
 * `syscall_numbers_generated.h`; this header adds typed wrapper contracts
 * and operation selectors. Every native userland binary consumes the same
 * generated constants as the kernel-side migration checks.
 *
 * Calling convention:
 *   eax = syscall number
 *   rdi, rsi, rdx, r10, r8, r9 = arg0..5
 *   int 0x80
 *   rax = return value (negative on error: -ENOSYS, -EFAULT, ...)
 *
 * Identical shape to the Linux x86_64 syscall ABI for argument
 * registers. Different from Linux's `syscall` instruction (we use
 * `int 0x80` so the kernel side doesn't need MSR_LSTAR / SCE).
 */

/* SYS_STDIN_READ — drain cooked ASCII bytes from the calling
 * process's per-process stdin ring. Backs `read(STDIN_FILENO,
 * buf, len)`. Blocks until at least one byte is available.
 * Distinct from the kernel's path-based SYS_READ (= 5), which
 * takes a NUL-terminated ASCII path pointer in rdi rather than
 * a file descriptor + buffer. */
/* SYS_SLEEP_MS — block the calling task for `ms` milliseconds (rdi).
 * ms == 0 behaves like a yield. Mirrors kernel SYS_SLEEP_MS = 19. */
/* SYS_SOCKET_OP — the kernel's multiplexed BSD-socket entry point
 * (kernel/syscall/syscall.h SYS_SOCKET_OP = 153). Native binaries
 * reach the same kernel socket pool the Win32 ws2_32.dll uses. The
 * op selector goes in arg0 (rdi); the rest are op-specific. Cap-gated
 * on kCapNet. See duet/socket.h for typed wrappers. */
#define DUET_SOCKOP_CREATE 1
#define DUET_SOCKOP_BIND 2
#define DUET_SOCKOP_CONNECT 3
#define DUET_SOCKOP_LISTEN 4
#define DUET_SOCKOP_ACCEPT 5
#define DUET_SOCKOP_SENDTO 6
#define DUET_SOCKOP_RECVFROM 7
#define DUET_SOCKOP_SHUTDOWN 8
#define DUET_SOCKOP_CLOSE 9
/* kernel kSockOpPollEvents: FD_* readiness bitmask (READ 0x01, WRITE 0x02,
 * ACCEPT 0x08, CLOSE 0x20), 0 for a dead/foreign idx. */
#define DUET_SOCKOP_POLL_EVENTS 14
/* kernel kSockOpAcceptFlags: accept with explicit flags in arg4 (r8);
 * DUET_SOCK_ACCEPT_NONBLOCK returns -DUET_EAGAIN when no connection is queued. */
#define DUET_SOCKOP_ACCEPT_FLAGS 21
#define DUET_SOCK_ACCEPT_NONBLOCK 0x1

/* Six-arg raw trampoline for SYS_SOCKET_OP (arg3 -> r10, arg4 -> r8,
 * arg5 -> r9). Implemented in userland/libc/src/syscall.c. Returns
 * the kernel result: >= 0 on success, negative -errno on failure. */
long duet_socket_op(long op, long a1, long a2, long a3, long a4, long a5);

/* Block the calling task for `ms` milliseconds (SYS_SLEEP_MS).
 * Implemented in userland/libc/src/syscall.c. */
void duet_sleep_ms(unsigned long ms);

/* Block this thread until the process is killed, with no timer wake-ups. For a
 * service that serves nothing. Never returns. */
__attribute__((__noreturn__)) void duet_park_forever(void);

/* The kernel's tick counter (SYS_PERF_COUNTER): 100 ticks per second, never
 * goes back. Implemented in userland/libc/src/syscall.c. */
unsigned long duet_perf_counter(void);

/* SYS_PROCESS_SPAWN_EX flags (must match kernel/subsystems/win32/spawn_syscall.h). */
#define DUET_SPAWN_FLAG_HAS_CMDLINE (1UL << 0)
#define DUET_SPAWN_FLAG_SUSPENDED (1UL << 1)
#define DUET_SPAWN_FLAG_HAS_CWD (1UL << 2)
#define DUET_SPAWN_FLAG_OUT_THREAD (1UL << 3)
#define DUET_SPAWN_FLAG_OUT_PROCESS (1UL << 4)
#define DUET_SPAWN_FLAG_LEAST_PRIV (1UL << 5)
#define DUET_SPAWN_FLAG_LINUX_ABI (1UL << 6)

/* Stdio handle bundle passed to `duet_spawn_ex` (matches ProcessSpawnStdio).
 * Zero in any slot leaves that stream unredirected (console/default). */
typedef struct duet_spawn_stdio
{
    unsigned long stdin_handle;
    unsigned long stdout_handle;
    unsigned long stderr_handle;
} duet_spawn_stdio_t;

/* Query an inherited stdio handle (idx: 0=stdin, 1=stdout, 2=stderr) via
 * DUET_SYS_GET_INHERITED_STD (191). Returns 0 when unredirected. */
unsigned long duet_get_inherited_std(int idx);

/* Anonymous kernel pipe + opaque Win32-band handle I/O wrappers for native
 * userland shells and utilities (backed by DUET_SYS_WIN32_CREATE_PIPE,
 * DUET_SYS_FILE_READ, DUET_SYS_FILE_WRITE, DUET_SYS_FILE_CLOSE). */
int duet_pipe_create(unsigned long* out_read_handle, unsigned long* out_write_handle);
long duet_handle_read(unsigned long handle, void* buf, size_t len);
long duet_handle_write(unsigned long handle, const void* buf, size_t len);
int duet_handle_close(unsigned long handle);

/* RW+NX anonymous mapping in the calling process via SYS_VM_ALLOCATE
 * (process handle -1, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE); cap-free for
 * the current process. Native app images are a single R+X PT_LOAD, so any
 * mutable state that does not fit on the small native stack must live in
 * memory from here. Returns NULL on failure. */
void* duet_vm_alloc_rw(unsigned long bytes);

/* Release a mapping obtained from duet_vm_alloc_rw via SYS_VM_FREE
 * (process handle -1, MEM_RELEASE). Returns 0 on success, -1 on failure. */
int duet_vm_free(void* base, unsigned long bytes);

/* Path-based native file helpers (DUET_SYS_FILE_OPEN / _CREATE / _UNLINK /
 * _RENAME). Open and create return an opaque positive handle (> 0) or 0 on
 * failure; unlink and rename return 0 on success or -1 on failure. */
unsigned long duet_file_open(const char* path);
unsigned long duet_file_create(const char* path);
int duet_file_unlink(const char* path);
int duet_file_rename(const char* src, const char* dst);

/* Spawn an ELF64 (Linux or Native) or PE32+/PE32 executable with optional
 * inherited pipe/file stdio handles, command line, least-privilege cap mask,
 * and pre-publication retained process handle (`out_proc_handle`).
 * Returns child PID (> 0) on success, -1 on failure. */
long duet_spawn_ex(const char* path, unsigned long flags, const duet_spawn_stdio_t* stdio, const char* cmdline,
                   unsigned long* out_proc_handle);

/* Block until one (or, with `wait_all`, every one) of `count` waitable handles
 * is signaled, or `timeout_ms` passes (SYS_WAIT_MULTI; needs no capability).
 * Returns DUET_WAIT_OBJECT_0 + index, DUET_WAIT_TIMEOUT, another Win32 wait
 * code, or -1 when a handle is stale or cannot be waited on. */
#define DUET_WAIT_OBJECT_0 0L
#define DUET_WAIT_TIMEOUT 0x102L
#define DUET_WAIT_INFINITE 0xFFFFFFFFu
long duet_wait_handles(unsigned long count, const unsigned long* handles, int wait_all, unsigned int timeout_ms);

/* Block until `proc_handle` reaches ProcessLifecycleState::Exited. Reads
 * ProcessTimes (class 4, ExitTime != 0) once, waits on the handle if the
 * process still runs, then fetches the exact exit code from
 * ProcessBasicInformation (class 0) into `*out_exit_code` when non-NULL (exit
 * code 259 / STILL_ACTIVE is unambiguous). Returns 0 on success, -1 on invalid
 * handle, wait or query error. Caller still owns `proc_handle` and must close
 * it via `duet_handle_close`. */
int duet_process_wait(unsigned long proc_handle, unsigned int* out_exit_code);

/* Native syscall ABI errno values returned as negative rax payloads.
 * Keep these in sync with kernel/syscall/error.h. */
#define DUET_EPERM 1
#define DUET_ENOENT 2
#define DUET_EIO 5
#define DUET_EBADF 9
#define DUET_EAGAIN 11
#define DUET_ENOMEM 12
#define DUET_EACCES 13
#define DUET_EFAULT 14
#define DUET_EBUSY 16
#define DUET_EEXIST 17
#define DUET_ENODEV 19
#define DUET_EINVAL 22
#define DUET_ERANGE 34
#define DUET_ENOSYS 38
#define DUET_EOVERFLOW 75
#define DUET_EOPNOTSUPP 95
#define DUET_ETIMEDOUT 110
