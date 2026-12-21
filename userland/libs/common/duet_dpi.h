/*
 * userland/libs/common/duet_dpi.h -- Win32 process DPI awareness, shared by
 * user32.dll (IsProcessDPIAware, SetProcessDPIAware,
 * SetProcessDpiAwarenessContext) and shcore.dll (Get/SetProcessDpiAwareness).
 *
 * The awareness is kernel-held per process (SYS_WIN32_DPI_AWARENESS, policy
 * kernel/subsystems/win32/dpi_awareness_policy.h): seeded from the
 * RT_MANIFEST at spawn, set at most once, and the same answer for both DLLs.
 * This header maps the kernel's state byte to Win32 answers and carries the
 * x64 `int 0x80` wrappers. Header-only, static inline, no libc, no heap.
 *
 * DUET_DPI_PURE_ONLY: declare duet_dpi_syscall / duet_dpi_set_last_error
 * instead of defining them, so a hosted test can supply fakes and compile the
 * real DLL source unchanged.
 *
 * The constants mirror dpi_awareness_policy.h; tests/host/
 * test_win32_dpi_awareness.cpp static_asserts that they agree, and that the
 * syscall number matches userland/libc/include/duet/syscall_numbers_generated.h.
 */
#ifndef DUETOS_COMMON_DUET_DPI_H
#define DUETOS_COMMON_DUET_DPI_H

#define DUET_SYS_WIN32_DPI_AWARENESS_NR 246
#define DUET_SYS_SETLASTERROR_NR 10
#define DUET_DPI_OP_GET 0ull
#define DUET_DPI_OP_SET 1ull
#define DUET_DPI_LOCKED 0x80u
#define DUET_DPI_VALUE_MASK 0x03u
#define DUET_DPI_ERR_INVALID (-1ll)
#define DUET_DPI_ERR_ALREADY_SET (-2ll)

/* TRUE iff the process has opted into any DPI awareness. */
static inline int duet_dpi_is_aware(long long state)
{
    return state >= 0 && ((unsigned long long)state & DUET_DPI_VALUE_MASK) != 0;
}

/* PROCESS_DPI_AWARENESS for shcore!GetProcessDpiAwareness: per-monitor V2
 * reports as PROCESS_PER_MONITOR_DPI_AWARE (2), as on Windows. */
static inline int duet_dpi_process_awareness(long long state)
{
    if (state < 0)
        return 0;
    const unsigned v = (unsigned)((unsigned long long)state & DUET_DPI_VALUE_MASK);
    return v == 3u ? 2 : (int)v;
}

/* DPI_AWARENESS_CONTEXT pseudo-handle (-1..-5) -> value 0..3; -1 if the
 * handle is not one of the five documented contexts. */
static inline int duet_dpi_value_from_context(long long ctx)
{
    switch (ctx)
    {
    case -1: /* DPI_AWARENESS_CONTEXT_UNAWARE */
    case -5: /* DPI_AWARENESS_CONTEXT_UNAWARE_GDISCALED */
        return 0;
    case -2: /* DPI_AWARENESS_CONTEXT_SYSTEM_AWARE */
        return 1;
    case -3: /* DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE */
        return 2;
    case -4: /* DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 */
        return 3;
    default:
        return -1;
    }
}

#ifdef DUET_DPI_PURE_ONLY
long long duet_dpi_syscall(unsigned long long op, unsigned long long value);
void duet_dpi_set_last_error(unsigned err);
#else
/* rax = state byte (>= 0) or -1 / -2. Only the low 32 bits of op and value
 * are read by the kernel. */
static inline long long duet_dpi_syscall(unsigned long long op, unsigned long long value)
{
    long long r;
    __asm__ volatile("int $0x80"
                     : "=a"(r)
                     : "a"((long long)DUET_SYS_WIN32_DPI_AWARENESS_NR), "D"(op), "S"(value)
                     : "memory");
    return r;
}

/* The Win32 last-error slot is kernel-held (SYS_SETLASTERROR = 10, the same
 * call kernel32!SetLastError makes); these DLLs import nothing. */
static inline void duet_dpi_set_last_error(unsigned err)
{
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)DUET_SYS_SETLASTERROR_NR), "D"((long long)err)
                     : "memory");
}
#endif

#endif /* DUETOS_COMMON_DUET_DPI_H */
