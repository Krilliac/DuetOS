#include "kernel32_internal.h"

/*
 * userland/libs/kernel32/kernel32.c
 *
 * Freestanding DuetOS kernel32.dll — ring-3 code that
 * implements Win32 entry points by issuing native int 0x80
 * syscalls + returning sentinel constants where appropriate.
 * This is the live userland replacement for the matching
 * entries in kernel/subsystems/win32/thunks.cpp.
 *
 * Every function exported here retires the corresponding
 * `{"kernel32.dll", "<name>", kOff<name>}` row in
 * kStubsTable. The flat stub stays compiled as a fallback
 * (the via-DLL path runs first; the stub is only reached
 * if preload fails). A later sweep deletes the dead rows.
 *
 * Build: tools/build/build-kernel32-dll.sh
 *   clang --target=x86_64-pc-windows-msvc + lld-link /dll
 *   /noentry /nodefaultlib /base:0x10020000 + one /export:
 *   line per function. No CRT, no imports.
 *
 * Native syscall ABI (all exports below rely on this):
 *     int 0x80
 *     rax = syscall number, rdi/rsi/rdx/r10/r8/r9 = args
 *     rax = return value on exit
 *
 * The kernel's SYS_* handlers preserve every register except
 * rax, so "int 0x80" in an inline asm with only `"=a"(rv)`
 * output and `"a"(num)` / `"D"(arg)` / ... inputs is safe —
 * the compiler tracks rdi / rsi / rdx as clobbered only when
 * we use them as input operands, and those are the exact
 * registers the syscall reads.
 */

typedef unsigned int DWORD;
typedef unsigned int UINT;
typedef int BOOL;
typedef void* HANDLE;
typedef unsigned long ULONG;
typedef unsigned long long UINT_PTR; /* 64-bit on x64 windows-msvc; DWORD is 32 */

#define WIN32_NORETURN __attribute__((noreturn))
#define DUET_USER_TRAP_UNREACHABLE()                                                                                   \
    do                                                                                                                 \
    {                                                                                                                  \
        __asm__ volatile("ud2" ::: "memory");                                                                          \
        __builtin_unreachable();                                                                                       \
    } while (0)

/* ------------------------------------------------------------------
 * Process / thread identity (syscall-backed)
 * ------------------------------------------------------------------ */

/* SYS_GETPROCID = 8 — kernel returns CurrentProcess()->pid. */
__declspec(dllexport) DWORD GetCurrentProcessId(void)
{
    long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long)8) /* SYS_GETPROCID */ : "memory");
    return (DWORD)rv;
}

/* SYS_GETPID = 1 — kernel returns the scheduler task id.
 * This is "thread id" in the Win32 sense: per-thread, distinct
 * from the process id. Matches what the existing flat stub
 * (kOffGetCurrentThreadId) does. */
__declspec(dllexport) DWORD GetCurrentThreadId(void)
{
    long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long)1) /* SYS_GETPID */ : "memory");
    return (DWORD)rv;
}

/* ------------------------------------------------------------------
 * Pseudo-handles (constant returns)
 * Real Windows also returns these literal values; any receiver
 * checks for the sentinel rather than going through the handle
 * table.
 * ------------------------------------------------------------------ */

__declspec(dllexport) HANDLE GetCurrentProcess(void)
{
    return (HANDLE)(long)-1;
}

__declspec(dllexport) HANDLE GetCurrentThread(void)
{
    return (HANDLE)(long)-2;
}

/* ------------------------------------------------------------------
 * Last-error slot (syscall-backed)
 * Thread-local in kernel Task state until the full TEB surface lands.
 * ------------------------------------------------------------------ */

#ifndef DUETOS_K32_CORE_HOST_TEST
/* SYS_GETLASTERROR = 9 */
__declspec(dllexport) DWORD GetLastError(void)
{
    long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long)9) /* SYS_GETLASTERROR */ : "memory");
    return (DWORD)rv;
}

/* SYS_SETLASTERROR = 10 — rdi = new error code. */
__declspec(dllexport) void SetLastError(DWORD err)
{
    long discard;
    __asm__ volatile("int $0x80" : "=a"(discard) : "a"((long)10) /* SYS_SETLASTERROR */, "D"((long)err) : "memory");
}
#endif /* !DUETOS_K32_CORE_HOST_TEST */

/* ------------------------------------------------------------------
 * Noreturn terminators (SYS_EXIT = 0, rdi = exit code)
 * ------------------------------------------------------------------ */

#ifndef DUETOS_K32_CORE_HOST_TEST
/* SYS_PROCESS_TERMINATE on the current process: ends every thread and makes
 * `code` the process exit code. SYS_EXIT would end only this thread. */
static WIN32_NORETURN void k32_sys_process_exit(unsigned int code)
{
    __asm__ volatile("int $0x80" : : "a"((long long)145), "D"((long long)-1), "S"((long long)code) : "memory");
    DUET_USER_TRAP_UNREACHABLE();
}
#endif /* !DUETOS_K32_CORE_HOST_TEST */

__declspec(dllexport) WIN32_NORETURN void ExitProcess(UINT uExitCode)
{
    k32_sys_process_exit((unsigned int)uExitCode);
}

/* TerminateProcess(hProcess, uExitCode) — routes through
 * SYS_PROCESS_TERMINATE (145), which honours the target handle
 * instead of always killing the caller:
 *   - The GetCurrentProcess() pseudo-handle (-1) self-terminates the
 *     whole task group and never returns (kernel SchedExit).
 *   - A real process handle kills the target (kernel requires the
 *     caller to hold kCapDebug) and returns the count of tasks
 *     signalled; an access-denied / invalid-handle failure comes
 *     back as an NTSTATUS error code (top error bits set), which we
 *     map to FALSE.
 * No longer noreturn: the foreign-process path returns a BOOL. */
__declspec(dllexport) BOOL TerminateProcess(HANDLE hProcess, UINT uExitCode)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)145) /* SYS_PROCESS_TERMINATE */, "D"((long long)hProcess),
                       "S"((long long)uExitCode)
                     : "memory");
    /* Self path never returns. Foreign path: success = task count
     * (>= 0); failure = NTSTATUS with the 0xC0000000 error bits set. */
    return (((unsigned long long)rv & 0xC0000000ULL) == 0xC0000000ULL) ? 0 : 1;
}

/* ------------------------------------------------------------------
 * Per-process app-compat policy cache
 *
 * `SYS_COMPAT_QUERY = 206` returns the packed CompatPolicyBits the
 * PE loader baked in at spawn time (sidecar `<exe>.duetcompat`).
 * The policy never mutates for a process's lifetime, so we read it
 * once on first consultation and serve every subsequent call from
 * cache — see the pattern note in
 * `wiki/reference/Roadmap.md#app-compat--per-win32-api-hooks`.
 *
 * Bit layout MUST match `enum CompatPolicyBits` in
 * kernel/syscall/syscall.h. A breaking change there breaks every
 * shim below.
 * ------------------------------------------------------------------ */
#define DUETOS_COMPAT_BIT_IGNORE_DEBUGGER (1ull << 0)
#define DUETOS_COMPAT_BIT_IGNORE_ETW (1ull << 1)
#define DUETOS_COMPAT_BIT_FAKE_OK_STACK_GUARANTEE (1ull << 2)
#define DUETOS_COMPAT_BIT_APPLIED (1ull << 3)
/* Top bit marks the cache primed. Reserved high so the kernel
 * never sets it on its own. Multiple threads can race the syscall
 * — every call returns the same answer, so the worst case is two
 * trips on first use. */
#define DUETOS_COMPAT_CACHE_PRIMED (1ull << 63)

static unsigned long long g_duet_compat_cache = 0;

unsigned long long duet_compat_query(void)
{
    unsigned long long cached = g_duet_compat_cache;
    if ((cached & DUETOS_COMPAT_CACHE_PRIMED) != 0)
        return cached;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)206) /* SYS_COMPAT_QUERY */
                     : "memory");
    unsigned long long bits = (unsigned long long)rv | DUETOS_COMPAT_CACHE_PRIMED;
    g_duet_compat_cache = bits;
    return bits;
}

/* ------------------------------------------------------------------
 * "Safe-ignore" return-constant shims
 * Semantically equivalent to the flat-stubs kOffReturnZero /
 * kOffReturnOne family for these specific Win32 contracts.
 * ------------------------------------------------------------------ */

__declspec(dllexport) BOOL IsDebuggerPresent(void)
{
    /* DuetOS has no debugger surface in v0 — the production-build
     * answer is FALSE either way. We still consult the compat
     * policy to wire the documented contract: when a future
     * release lights up a real debugger and an `ignore_debugger`
     * sidecar is present, the call returns FALSE without exposing
     * the live attach state. */
    if ((duet_compat_query() & DUETOS_COMPAT_BIT_IGNORE_DEBUGGER) != 0)
        return 0;
    return 0;
}

__declspec(dllexport) BOOL IsProcessorFeaturePresent(DWORD feature)
{
    (void)feature;
    /* Optimistically claim every queried feature is present —
     * x86_64 universally has SSE / SSE2 / CMPXCHG16B / NX, and
     * AES / AVX / RDRAND are all visible in our CPU probe log.
     * Returning 0 forced every caller onto scalar-only fallback
     * paths; returning 1 matches modern hardware. */
    return 1;
}

__declspec(dllexport) BOOL SetConsoleCtrlHandler(void* handler, BOOL add)
{
    (void)handler;
    (void)add;
    /* We have no console Ctrl-C dispatcher yet — pretend we
     * registered. Matches the flat stub's kOffReturnOne
     * behaviour. */
    return 1;
}

/* ------------------------------------------------------------------
 * Stdio handle
 * Win32: HANDLE GetStdHandle(DWORD nStdHandle).
 * The downstream WriteFile path ignores the handle and always
 * uses fd=1 (stdout). Pass-through is faithful enough for every
 * "hello world" caller today.
 * ------------------------------------------------------------------ */

/* Per-process inherited stdio handles. The kernel writes them
 * into Process::std_handles[] at spawn (SYS_PROCESS_SPAWN_EX);
 * SYS_GET_INHERITED_STD reads them back. PEs that weren't started
 * with STARTF_USESTDHANDLES see 0 here and fall through to the
 * legacy pseudo-handle return.
 */
typedef long long ll_;
static HANDLE win32_get_inherited_std_handle(DWORD nStdHandle)
{
    /* STD_INPUT_HANDLE = -10, STD_OUTPUT_HANDLE = -11, STD_ERROR_HANDLE = -12 */
    int idx;
    if (nStdHandle == 0xFFFFFFF6u) /* -10 stdin */
        idx = 0;
    else if (nStdHandle == 0xFFFFFFF5u) /* -11 stdout */
        idx = 1;
    else if (nStdHandle == 0xFFFFFFF4u) /* -12 stderr */
        idx = 2;
    else
        return (HANDLE)0;
    ll_ rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((ll_)191), /* SYS_GET_INHERITED_STD */
                       "D"((ll_)idx)
                     : "memory");
    if (rv <= 0 || rv == (ll_)~0ULL)
        return (HANDLE)0;
    return (HANDLE)(UINT_PTR)rv;
}

static HANDLE g_std_handle_override[3] = {(HANDLE)0, (HANDLE)0, (HANDLE)0};
static int g_std_handle_override_set[3] = {0, 0, 0};

__declspec(dllexport) BOOL SetStdHandle(DWORD nStdHandle, HANDLE hHandle)
{
    int idx = -1;
    if (nStdHandle == 0xFFFFFFF6u)
        idx = 0;
    else if (nStdHandle == 0xFFFFFFF5u)
        idx = 1;
    else if (nStdHandle == 0xFFFFFFF4u)
        idx = 2;
    else
    {
        SetLastError(87 /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    g_std_handle_override[idx] = hHandle;
    g_std_handle_override_set[idx] = 1;
    return 1;
}

__declspec(dllexport) HANDLE GetStdHandle(DWORD nStdHandle)
{
    int idx = -1;
    if (nStdHandle == 0xFFFFFFF6u)
        idx = 0;
    else if (nStdHandle == 0xFFFFFFF5u)
        idx = 1;
    else if (nStdHandle == 0xFFFFFFF4u)
        idx = 2;
    if (idx >= 0 && g_std_handle_override_set[idx])
        return g_std_handle_override[idx];

    /* If the parent supplied an inheritable handle for this
     * stream via CreateProcess(STARTF_USESTDHANDLES), return
     * that real handle so WriteFile / ReadFile route through
     * the kernel handle path (pipe / file). Otherwise fall
     * back to the legacy zero-extended pseudo-handle. */
    HANDLE inherited = win32_get_inherited_std_handle(nStdHandle);
    if (inherited != (HANDLE)0)
        return inherited;

    /* Zero-extend DWORD to HANDLE (pointer-sized on x64).
     * STD_OUTPUT_HANDLE = -11 as DWORD = 0xFFFFFFF5 becomes
     * 0x00000000FFFFFFF5 as a HANDLE — same as the flat stub's
     * `mov eax, ecx; ret`. UINT_PTR is 64-bit so the cast-
     * chain stays warning-clean under MSVC's LLP64 layout. */
    return (HANDLE)(UINT_PTR)nStdHandle;
}

/* SetPriorityClass / GetPriorityClass — store the Win32 priority
 * class on the calling Process. The scheduler is single-band
 * today, so the value is purely advisory; round-trips through
 * SYS_PRIORITY_CLASS for fidelity. Returns the (post-op) class
 * code; 0 = unsupported. */
#ifndef DUETOS_K32_CORE_HOST_TEST
static ll_ k32_sys_priority_class(ll_ op, ll_ val)
{
    ll_ rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((ll_)189), /* SYS_PRIORITY_CLASS */
                       "D"(op), "S"(val)
                     : "memory");
    return rv;
}
#endif /* !DUETOS_K32_CORE_HOST_TEST */

static int k32_is_self_process_handle(HANDLE hProcess)
{
    return (long long)(UINT_PTR)hProcess == -1LL;
}

__declspec(dllexport) BOOL SetPriorityClass(HANDLE hProcess, DWORD dwPriorityClass)
{
    if (!k32_is_self_process_handle(hProcess))
    {
        SetLastError(hProcess == (HANDLE)0 ? 6u /* ERROR_INVALID_HANDLE */ : 5u /* ERROR_ACCESS_DENIED */);
        return 0;
    }
    ll_ rv = k32_sys_priority_class((ll_)1, (ll_)dwPriorityClass);
    return rv != 0;
}

__declspec(dllexport) DWORD GetPriorityClass(HANDLE hProcess)
{
    if (!k32_is_self_process_handle(hProcess))
    {
        SetLastError(hProcess == (HANDLE)0 ? 6u /* ERROR_INVALID_HANDLE */ : 5u /* ERROR_ACCESS_DENIED */);
        return 0u;
    }
    ll_ rv = k32_sys_priority_class((ll_)0, (ll_)0);
    /* Default to NORMAL_PRIORITY_CLASS when the kernel reports 0
     * (process freshly spawned without an explicit Set). */
    if (rv == 0)
        return 0x20u; /* NORMAL_PRIORITY_CLASS */
    return (DWORD)rv;
}

/* ------------------------------------------------------------------
 * Scheduler interaction (Sleep, SwitchToThread, GetTickCount)
 *
 * Sleep(0) specifically yields (SYS_SLEEP_MS with rdi=0 behaves
 * like SYS_YIELD per syscall.h:176-189), so a single trampoline
 * covers both "drop the timeslice" and "sleep N ms" semantics.
 * ------------------------------------------------------------------ */

typedef unsigned long long ULONGLONG;
typedef long LONG;

#ifndef DUETOS_K32_CORE_HOST_TEST
__declspec(dllexport) void Sleep(DWORD ms)
{
    long discard;
    __asm__ volatile("int $0x80" : "=a"(discard) : "a"((long)19) /* SYS_SLEEP_MS */, "D"((long)ms) : "memory");
}

__declspec(dllexport) BOOL SwitchToThread(void)
{
    long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long)3) /* SYS_YIELD */ : "memory");
    /* SYS_YIELD returns 0 on success — match Win32
     * SwitchToThread's "TRUE if yielded" semantic. */
    return 1;
}

/* SYS_PERF_COUNTER (13) returns raw 100 Hz tick count. Scale
 * by 10 to convert to ms. Both GetTickCount (DWORD) and
 * GetTickCount64 (ULONGLONG) share this impl — GetTickCount
 * is just a truncation of GetTickCount64. */
__declspec(dllexport) ULONGLONG GetTickCount64(void)
{
    /* `long` is 32-bit under the x86_64-pc-windows-msvc (LLP64)
     * target, so capturing the 64-bit SYS_PERF_COUNTER result into a
     * `long` truncated it to the low 32 bits — wrapping the tick
     * count after ~248 days of uptime and breaking the non-wrapping
     * contract GetTickCount64 exists to provide. Use `long long`
     * (64-bit on LLP64) to capture all of rax, matching the idiom
     * the rest of this DLL already uses for 64-bit syscall returns. */
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)13) /* SYS_PERF_COUNTER */ : "memory");
    return (ULONGLONG)rv * 10ULL;
}

__declspec(dllexport) DWORD GetTickCount(void)
{
    return (DWORD)GetTickCount64();
}


/* ------------------------------------------------------------------
 * Cross-slice syscall helpers (promoted out of the sync slice so
 * kernel32_sync.c and kernel32_fs.c can both link them).
 * ------------------------------------------------------------------ */

long long syscall_get_tid(void)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)1) /* SYS_GETPID */ : "memory");
    return rv;
}

void syscall_yield(void)
{
    long long discard;
    __asm__ volatile("int $0x80" : "=a"(discard) : "a"((long long)3) /* SYS_YIELD */ : "memory");
}
#endif /* !DUETOS_K32_CORE_HOST_TEST */

/* ------------------------------------------------------------------
 * Threadpool timers — CreateThreadpoolTimer / SetThreadpoolTimer /
 * WaitForThreadpoolTimerCallbacks / CloseThreadpoolTimer.
 *
 * These are backed by a real timer, not a fake handle: a single
 * lazily-spawned service thread polls the table below every 10 ms
 * and invokes each armed timer's callback when its due time has
 * arrived — the same shape (and the same cadence floor) as the
 * waitable-timer service in kernel32_sync.c. A caller that arms a
 * timer and waits gets its callback; a caller that closes one is
 * blocked until any in-flight callback has returned, so the
 * context it owns is safe to free afterwards.
 *
 * The block lives in the common TU rather than beside the
 * waitable timers because kernel32_sync.c is already the largest
 * translation unit in the DLL.
 * ------------------------------------------------------------------ */

/* PTP_TIMER_CALLBACK: void (*)(PTP_CALLBACK_INSTANCE, PVOID, PTP_TIMER). */
typedef void (*DUETOS_TP_TIMER_CALLBACK)(void*, void*, void*);

typedef struct
{
    DUETOS_TP_TIMER_CALLBACK callback;
    void* context;
    unsigned long long due_ms;    /* absolute boot-relative ms */
    unsigned long long period_ms; /* 0 = single-shot */
    volatile int in_use;
    volatile int armed;
    volatile int running; /* callback currently executing */
} DUETOS_TP_TIMER;

#define DUETOS_TP_TIMER_MAX 32
static DUETOS_TP_TIMER g_tp_timers[DUETOS_TP_TIMER_MAX];
static volatile int g_tp_thread_started = 0;
static volatile int g_tp_lock = 0;

static void tp_lock(void)
{
    while (__atomic_exchange_n(&g_tp_lock, 1, __ATOMIC_ACQUIRE) != 0)
        syscall_yield();
}

static void tp_unlock(void)
{
    __atomic_store_n(&g_tp_lock, 0, __ATOMIC_RELEASE);
}

/* Invoke one timer's callback and clear its `running` flag. The callback and
 * context are snapshotted under `g_tp_lock`, and `running = 0` is stored with
 * release semantics after return so CloseThreadpoolTimer may recycle safely. */
static void tp_timer_invoke(DUETOS_TP_TIMER* t)
{
    tp_lock();
    DUETOS_TP_TIMER_CALLBACK cb = t->callback;
    void* ctx = t->context;
    tp_unlock();
    if (cb != (DUETOS_TP_TIMER_CALLBACK)0)
        cb((void*)0, ctx, (void*)t);
    __atomic_store_n(&t->running, 0, __ATOMIC_RELEASE);
}

static DWORD tp_timer_fire_thread(void* arg)
{
    tp_timer_invoke((DUETOS_TP_TIMER*)arg);
    return 0;
}

static DWORD tp_timer_service_thread(void* arg)
{
    (void)arg;
    for (;;)
    {
        const ULONGLONG now = GetTickCount64();
        for (int i = 0; i < DUETOS_TP_TIMER_MAX; ++i)
        {
            DUETOS_TP_TIMER* t = &g_tp_timers[i];
            int should_fire = 0;
            tp_lock();
            if (t->in_use && t->armed && now >= t->due_ms && !__atomic_load_n(&t->running, __ATOMIC_ACQUIRE) &&
                t->callback != (DUETOS_TP_TIMER_CALLBACK)0)
            {
                if (t->period_ms > 0)
                    t->due_ms = now + t->period_ms;
                else
                    t->armed = 0;
                __atomic_store_n(&t->running, 1, __ATOMIC_RELEASE);
                should_fire = 1;
            }
            tp_unlock();

            if (!should_fire)
                continue;

            DWORD ctid = 0;
            HANDLE ch = CreateThread((void*)0, 0, tp_timer_fire_thread, (void*)t, 0, &ctid);
            if (ch == (HANDLE)0)
            {
                tp_timer_invoke(t);
            }
            else
            {
                (void)CloseHandle(ch);
            }
        }
        Sleep(10);
    }
    return 0;
}

static void tp_timer_ensure_service(void)
{
    int expected = 0;
    if (!__atomic_compare_exchange_n(&g_tp_thread_started, &expected, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return;
    DWORD tid = 0;
    HANDLE h = CreateThread((void*)0, 0, tp_timer_service_thread, (void*)0, 0, &tid);
    if (h == (HANDLE)0)
    {
        __atomic_store_n(&g_tp_thread_started, 0, __ATOMIC_RELEASE);
        return;
    }
    (void)CloseHandle(h);
}

// One shared service thread tracks due times (10 ms poll, which is also the
// resolution floor); each due callback runs on its own short-lived thread,
// so a blocking callback delays only its own timer. The pcbe
// (TP_CALLBACK_ENVIRON) argument is accepted but ignored: DuetOS has no
// CreateThreadpool / private-pool objects to assign a timer to, so every
// timer belongs to the process default pool.
__declspec(dllexport) void* CreateThreadpoolTimer(DUETOS_TP_TIMER_CALLBACK pfnti, void* pv, void* pcbe)
{
    (void)pcbe;
    if (pfnti == (DUETOS_TP_TIMER_CALLBACK)0)
    {
        SetLastError(87 /* ERROR_INVALID_PARAMETER */);
        return (void*)0;
    }
    void* result = (void*)0;
    tp_lock();
    for (int i = 0; i < DUETOS_TP_TIMER_MAX; ++i)
    {
        if (g_tp_timers[i].in_use)
            continue;
        g_tp_timers[i].callback = pfnti;
        g_tp_timers[i].context = pv;
        g_tp_timers[i].due_ms = 0;
        g_tp_timers[i].period_ms = 0;
        g_tp_timers[i].armed = 0;
        g_tp_timers[i].running = 0;
        g_tp_timers[i].in_use = 1;
        result = (void*)&g_tp_timers[i];
        break;
    }
    tp_unlock();
    if (result == (void*)0)
        SetLastError(8 /* ERROR_NOT_ENOUGH_MEMORY */);
    return result;
}

/* SetThreadpoolTimer — pftDueTime NULL disarms the timer (and, per
 * the Win32 contract, leaves already-queued callbacks alone).
 * Otherwise it is a FILETIME: negative means relative 100-ns
 * intervals from now, positive means an absolute time.
 *
 * msWindowLength is the coalescing slack the caller will tolerate;
 * a 10 ms poll is already coarser than any window a caller would
 * ask for, so honouring it would not change when we fire. */
__declspec(dllexport) void SetThreadpoolTimer(void* pti, const void* pftDueTime, DWORD msPeriod, DWORD msWindowLength)
{
    (void)msWindowLength;
    if (pti == (void*)0)
        return;
    DUETOS_TP_TIMER* t = (DUETOS_TP_TIMER*)pti;

    if (pftDueTime == (const void*)0)
    {
        tp_lock();
        if (t->in_use)
            t->armed = 0;
        tp_unlock();
        return;
    }

    const long long due = *(const long long*)pftDueTime;
    unsigned long long delay_ms;
    if (due < 0)
    {
        /* Unsigned negation avoids signed overflow UB on INT64_MIN. */
        const unsigned long long rel100ns = 0ULL - (unsigned long long)due;
        delay_ms = rel100ns / 10000ULL;
    }
    else
    {
        /* Absolute FILETIME. The waitable-timer slice made the same
         * call: without a FILETIME-to-boot-ms mapping the honest
         * choice is to fire at the next poll rather than hang. */
        delay_ms = 0;
    }
    const unsigned long long due_ms = GetTickCount64() + delay_ms;
    int armed = 0;
    tp_lock();
    if (t->in_use)
    {
        t->period_ms = (unsigned long long)msPeriod;
        t->due_ms = due_ms;
        t->armed = 1;
        armed = 1;
    }
    tp_unlock();
    if (armed)
        tp_timer_ensure_service();
}

/* WaitForThreadpoolTimerCallbacks — block until no callback for
 * this timer is executing. fCancelPendingCallbacks additionally
 * disarms it so a callback that has not started never will. */
__declspec(dllexport) void WaitForThreadpoolTimerCallbacks(void* pti, BOOL fCancelPendingCallbacks)
{
    if (pti == (void*)0)
        return;
    DUETOS_TP_TIMER* t = (DUETOS_TP_TIMER*)pti;
    if (fCancelPendingCallbacks)
    {
        tp_lock();
        t->armed = 0;
        tp_unlock();
    }
    while (__atomic_load_n(&t->running, __ATOMIC_ACQUIRE))
        Sleep(1);
}

/* CloseThreadpoolTimer — release the slot. Win32 requires the
 * caller to have stopped the timer first, but a caller that did
 * not would otherwise leave the service thread calling into a
 * context it has freed, so disarm and drain here too. */
__declspec(dllexport) void CloseThreadpoolTimer(void* pti)
{
    if (pti == (void*)0)
        return;
    DUETOS_TP_TIMER* t = (DUETOS_TP_TIMER*)pti;
    tp_lock();
    t->armed = 0;
    tp_unlock();
    while (__atomic_load_n(&t->running, __ATOMIC_ACQUIRE))
        Sleep(1);
    tp_lock();
    t->callback = (DUETOS_TP_TIMER_CALLBACK)0;
    t->context = (void*)0;
    t->in_use = 0;
    tp_unlock();
}

/* ------------------------------------------------------------------
 * Direct kernel32 exports needed by kernelbase.dll / API-set
 * forwarders (so api-ms-win-core-libraryloader / errorhandling /
 * synch / util / apiquery forwarders resolve cleanly via-DLL).
 * ------------------------------------------------------------------ */

__declspec(dllexport) void* GetProcAddress(void* hModule, const char* lpProcName)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)57), /* SYS_DLL_PROC_ADDRESS */
                       "D"((long long)(UINT_PTR)hModule), "S"((long long)(UINT_PTR)lpProcName)
                     : "memory");
    return (void*)(UINT_PTR)rv;
}

__declspec(dllexport) void* SetUnhandledExceptionFilter(void* lpTopLevelExceptionFilter)
{
    volatile unsigned long long* slot = (volatile unsigned long long*)0x65000600ULL;
    unsigned long long prev =
        __atomic_exchange_n(slot, (unsigned long long)(UINT_PTR)lpTopLevelExceptionFilter, __ATOMIC_SEQ_CST);
    return (void*)(UINT_PTR)prev;
}

__declspec(dllexport) LONG UnhandledExceptionFilter(void* ExceptionInfo)
{
    volatile unsigned long long* slot = (volatile unsigned long long*)0x65000600ULL;
    unsigned long long fn = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (fn != 0ULL)
        return ((LONG(*)(void*))(UINT_PTR)fn)(ExceptionInfo);
    return 1; /* EXCEPTION_EXECUTE_HANDLER */
}

__declspec(dllexport) void* EncodePointer(void* Ptr)
{
    return Ptr;
}

__declspec(dllexport) void* DecodePointer(void* Ptr)
{
    return Ptr;
}

__declspec(dllexport) DWORD WaitForMultipleObjects(DWORD nCount, const HANDLE* lpHandles, BOOL bWaitAll,
                                                   DWORD dwMilliseconds)
{
    long long rv;
    register long long r10_reg __asm__("r10") = (long long)(unsigned long long)dwMilliseconds;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)48), /* SYS_WAIT_MULTI */
                       "D"((long long)(unsigned long long)nCount), "S"((long long)(UINT_PTR)lpHandles),
                       "d"((long long)(unsigned long long)bWaitAll), "r"(r10_reg)
                     : "memory");
    /* WAIT_FAILED: a bad count, else a handle the kernel cannot wait on (a
     * closed or stale process handle fails the whole wait). */
    if ((DWORD)rv == 0xFFFFFFFFu)
        SetLastError(nCount == 0 || nCount > 64 ? 87u /* ERROR_INVALID_PARAMETER */ : 6u /* ERROR_INVALID_HANDLE */);
    return (DWORD)rv;
}

extern DWORD kernel32_wait_multiple_objects_ex(DWORD nCount, const HANDLE* lpHandles, BOOL bWaitAll,
                                               DWORD dwMilliseconds, BOOL bAlertable);

__declspec(dllexport) DWORD WaitForMultipleObjectsEx(DWORD nCount, const HANDLE* lpHandles, BOOL bWaitAll,
                                                     DWORD dwMilliseconds, BOOL bAlertable)
{
    return kernel32_wait_multiple_objects_ex(nCount, lpHandles, bWaitAll, dwMilliseconds, bAlertable);
}

__declspec(dllexport) LONG ApiSetQueryApiSetPresence(const void* Namespace, unsigned char* Present)
{
    (void)Namespace;
    if (Present != (unsigned char*)0)
        *Present = 1;
    return 0; /* STATUS_SUCCESS */
}

__declspec(dllexport) LONG ApiSetQueryApiSetPresenceEx(const void* Namespace, unsigned char* IsInSchema,
                                                       unsigned char* Present)
{
    (void)Namespace;
    if (IsInSchema != (unsigned char*)0)
        *IsInSchema = 1;
    if (Present != (unsigned char*)0)
        *Present = 1;
    return 0; /* STATUS_SUCCESS */
}
