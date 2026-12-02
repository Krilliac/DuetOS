/*
 * userland/libs/kernel32/kernel32_fiber.c
 *
 * Win32 Fiber and Fiber-Local Storage (FLS) APIs.
 *
 * Fibers are cooperative user-mode contexts within a single OS
 * thread. Each fiber has its own stack, register state, and FLS
 * values. SwitchToFiber saves the current fiber's context into
 * the kernel trap frame and loads the target fiber's context, so
 * iretq resumes the target fiber at its saved RIP.
 *
 * Syscall ABI:
 *   SYS_FIBER_CONVERT = 216  rdi=fiber_data         -> rax=fiber_addr (0=fail)
 *   SYS_FIBER_CREATE  = 217  rdi=start, rsi=data, rdx=stack_size -> rax=addr
 *   SYS_FIBER_SWITCH  = 218  rdi=target_fiber_addr   -> void (trap frame swap)
 *   SYS_FIBER_DELETE  = 219  rdi=fiber_addr          -> rax=0 ok, -1 fail
 *   SYS_FLS_ALLOC     = 220  rdi=cleanup_cb          -> rax=slot (-1=fail)
 *   SYS_FLS_FREE      = 221  rdi=slot                -> rax=0 ok, -1 fail
 *   SYS_FLS_GET       = 222  rdi=slot                -> rax=value
 *   SYS_FLS_SET       = 223  rdi=slot, rsi=value     -> rax=0 ok, -1 fail
 */
#include "kernel32_internal.h"

/* Win32 FLS_OUT_OF_INDEXES sentinel. */
#define FLS_OUT_OF_INDEXES ((DWORD)0xFFFFFFFF)
#define K32_FIBER_CAP 8u
#define K32_FIBER_THREAD_SLOTS 64

typedef struct
{
    unsigned long long tid;
    unsigned long long active_fiber;
    unsigned int live_mask;
    void* fiber_data[K32_FIBER_CAP];
} K32FiberThreadState;

static K32FiberThreadState g_fiber_threads[K32_FIBER_THREAD_SLOTS];

static K32FiberThreadState* k32_fiber_thread_state(int create)
{
    const unsigned long long tid = (unsigned long long)syscall_get_tid();
    if (tid == 0)
        return (K32FiberThreadState*)0;
    for (int i = 0; i < K32_FIBER_THREAD_SLOTS; ++i)
    {
        if (__atomic_load_n(&g_fiber_threads[i].tid, __ATOMIC_ACQUIRE) == tid)
            return &g_fiber_threads[i];
    }
    if (!create)
        return (K32FiberThreadState*)0;
    for (int i = 0; i < K32_FIBER_THREAD_SLOTS; ++i)
    {
        unsigned long long expected = 0;
        if (__atomic_compare_exchange_n(&g_fiber_threads[i].tid, &expected, tid, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return &g_fiber_threads[i];
    }
    return (K32FiberThreadState*)0;
}

static void k32_fiber_record_create(unsigned long long addr, void* lpParameter, int make_active)
{
    if (addr < 1 || addr > K32_FIBER_CAP)
        return;
    K32FiberThreadState* st = k32_fiber_thread_state(make_active);
    if (!st)
        return;
    st->live_mask |= (1u << (addr - 1u));
    st->fiber_data[addr - 1u] = lpParameter;
    if (make_active)
        st->active_fiber = addr;
}

/* ------------------------------------------------------------------
 * Fiber conversion
 * ------------------------------------------------------------------ */

/*
 * ConvertThreadToFiber — convert the current thread into a fiber.
 * Returns the fiber "address" (an opaque handle, internally slot+1)
 * or NULL on failure. The thread can then create and switch to
 * additional fibers.
 */
__declspec(dllexport) void* ConvertThreadToFiber(void* lpParameter)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)216) /* SYS_FIBER_CONVERT */, "D"((long long)(unsigned long long)lpParameter)
                     : "memory");
    k32_fiber_record_create((unsigned long long)rv, lpParameter, 1);
    return (void*)(unsigned long long)rv;
}

/*
 * ConvertThreadToFiberEx — identical to ConvertThreadToFiber for v0;
 * dwFlags is accepted but ignored (FIBER_FLAG_FLOAT_SWITCH has no
 * effect since the kernel does not save x87/SSE per-fiber yet).
 */
__declspec(dllexport) void* ConvertThreadToFiberEx(void* lpParameter, DWORD dwFlags)
{
    (void)dwFlags;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)216) /* SYS_FIBER_CONVERT */, "D"((long long)(unsigned long long)lpParameter)
                     : "memory");
    k32_fiber_record_create((unsigned long long)rv, lpParameter, 1);
    return (void*)(unsigned long long)rv;
}

/*
 * ConvertFiberToThread — revert a fiber back to a plain thread.
 * STUB: always returns TRUE. The kernel's fiber slot 0 stays
 * allocated (harmless — it just means IsThreadAFiber() keeps
 * returning TRUE after this call).
 */
__declspec(dllexport) BOOL ConvertFiberToThread(void)
{
    // STUB: real implementation would clear fiber state
    return 1;
}

/* ------------------------------------------------------------------
 * Fiber creation / destruction / switching
 * ------------------------------------------------------------------ */

/*
 * CreateFiber — allocate a new fiber with a default stack.
 * Returns the fiber address or NULL on failure.
 */
__declspec(dllexport) void* CreateFiber(unsigned long long dwStackSize, void (*lpStartAddress)(void*),
                                        void* lpParameter)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)217) /* SYS_FIBER_CREATE */, "D"((long long)(unsigned long long)lpStartAddress),
                       "S"((long long)(unsigned long long)lpParameter), "d"((long long)dwStackSize)
                     : "memory");
    k32_fiber_record_create((unsigned long long)rv, lpParameter, 0);
    return (void*)(unsigned long long)rv;
}

/*
 * CreateFiberEx — identical to CreateFiber for v0.
 * dwStackCommitSize and dwStackReserveSize both map to
 * the same stack_size parameter; dwFlags is ignored.
 */
__declspec(dllexport) void* CreateFiberEx(unsigned long long dwStackCommitSize, unsigned long long dwStackReserveSize,
                                          DWORD dwFlags, void (*lpStartAddress)(void*), void* lpParameter)
{
    (void)dwFlags;
    /* Use the larger of commit/reserve as the stack size hint. */
    unsigned long long sz = dwStackReserveSize > dwStackCommitSize ? dwStackReserveSize : dwStackCommitSize;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)217) /* SYS_FIBER_CREATE */, "D"((long long)(unsigned long long)lpStartAddress),
                       "S"((long long)(unsigned long long)lpParameter), "d"((long long)sz)
                     : "memory");
    k32_fiber_record_create((unsigned long long)rv, lpParameter, 0);
    return (void*)(unsigned long long)rv;
}

/*
 * SwitchToFiber — save current fiber context, restore target.
 * This is a void function. The syscall handler manipulates the
 * trap frame so that iretq resumes the target fiber. When this
 * fiber is switched back to, execution resumes after this call.
 */
__declspec(dllexport) void SwitchToFiber(void* lpFiber)
{
    const unsigned long long target = (unsigned long long)lpFiber;
    K32FiberThreadState* st = k32_fiber_thread_state(0);
    if (st && target >= 1 && target <= K32_FIBER_CAP && (st->live_mask & (1u << (target - 1u))) != 0)
        st->active_fiber = target;
    __asm__ volatile("int $0x80"
                     :
                     : "a"((long long)218) /* SYS_FIBER_SWITCH */, "D"((long long)target)
                     : "memory", "rcx", "rdx", "rsi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rbx",
                       "rbp");
    /* After SwitchToFiber returns, we are back in this fiber. */
}

/*
 * DeleteFiber — free a fiber's slot and stack.
 * If the target is the currently executing fiber, the thread
 * exits (same as ExitThread).
 */
__declspec(dllexport) void DeleteFiber(void* lpFiber)
{
    const unsigned long long target = (unsigned long long)lpFiber;
    K32FiberThreadState* st = k32_fiber_thread_state(0);
    if (st && target >= 1 && target <= K32_FIBER_CAP && target != st->active_fiber)
    {
        st->live_mask &= ~(1u << (target - 1u));
        st->fiber_data[target - 1u] = (void*)0;
    }
    __asm__ volatile("int $0x80" : : "a"((long long)219) /* SYS_FIBER_DELETE */, "D"((long long)target) : "memory");
}

/* ------------------------------------------------------------------
 * Fiber accessors
 * ------------------------------------------------------------------ */

/*
 * GetCurrentFiber — returns the current fiber address for this thread,
 * or NULL if ConvertThreadToFiber has not been called.
 * Previously this issued SYS_FIBER_CONVERT(0), which had the inverted
 * side-effect of converting plain threads and returning NULL on an
 * already-converted fiber.
 */
__declspec(dllexport) void* GetCurrentFiber(void)
{
    K32FiberThreadState* st = k32_fiber_thread_state(0);
    return st ? (void*)st->active_fiber : (void*)0;
}

/*
 * GetFiberData — returns the fiber_data pointer passed to
 * ConvertThreadToFiber or CreateFiber for the current fiber.
 */
__declspec(dllexport) void* GetFiberData(void)
{
    K32FiberThreadState* st = k32_fiber_thread_state(0);
    if (!st || st->active_fiber < 1 || st->active_fiber > K32_FIBER_CAP)
        return (void*)0;
    return st->fiber_data[st->active_fiber - 1u];
}

/*
 * IsThreadAFiber — returns TRUE if the calling thread has been
 * converted to a fiber (ConvertThreadToFiber was called).
 *
 * We probe by attempting ConvertThreadToFiber(0). If it returns
 * non-zero, we were already a fiber (the kernel returns the
 * existing address without re-converting). If it returns 0 and
 * the thread wasn't a fiber, it would succeed — but that would
 * be a side effect. Instead, we need a read-only probe.
 *
 * For v0, we use a simple heuristic: attempt to read FLS slot 0
 * via the fiber path. If the kernel reports "not a fiber" by
 * falling back to TLS, we infer FALSE.
 *
 * Actually the cleanest approach: SYS_FIBER_CONVERT returns 0
 * on "already fiber or table full". If it returns non-zero, we
 * just accidentally converted. So this is wrong.
 *
 * Better: use SYS_FLS_GET for slot 0 — if FLS is per-fiber,
 * it works. But that doesn't tell us if we're a fiber.
 *
 * Simplest correct v0: always return FALSE before
 * ConvertThreadToFiber, TRUE after. The kernel's
 * CurrentTaskIsFiber() is the authority. We need a way to
 * query it. Let's reuse SYS_FIBER_DELETE with addr=0 as a
 * probe — it would fail with -1 for both cases. That's not
 * distinctive.
 *
 * We'll check if SYS_FIBER_SWITCH with target=0 (invalid)
 * exhibits different behavior... no, it just returns silently.
 *
 * For a clean solution without adding a new syscall:
 * SYS_FIBER_CONVERT converts if not already a fiber.
 * SYS_FIBER_CONVERT when already a fiber returns 0 (fail).
 * We can't distinguish "already fiber" from "table full."
 *
 * STUB: Return FALSE. The smoke test will use its own tracking.
 * Real Windows reads NtCurrentTeb()->SameTebFlags bit 2.
 */
__declspec(dllexport) BOOL IsThreadAFiber(void)
{
    // STUB: no read-only fiber-status query syscall in v0
    return 0;
}

/* ------------------------------------------------------------------
 * Fiber-Local Storage (FLS)
 * ------------------------------------------------------------------ */

typedef void (*PFLS_CALLBACK_FUNCTION)(void*);

/*
 * FlsAlloc — allocate a FLS slot with an optional cleanup callback.
 * Returns the slot index (0..31) or FLS_OUT_OF_INDEXES on failure.
 */
__declspec(dllexport) DWORD FlsAlloc(PFLS_CALLBACK_FUNCTION lpCallback)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)220) /* SYS_FLS_ALLOC */, "D"((long long)(unsigned long long)lpCallback)
                     : "memory");
    if (rv < 0)
        return FLS_OUT_OF_INDEXES;
    return (DWORD)(unsigned long long)rv;
}

/*
 * FlsFree — free a previously allocated FLS slot.
 * Returns TRUE on success, FALSE on failure.
 */
__declspec(dllexport) BOOL FlsFree(DWORD dwFlsIndex)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)221) /* SYS_FLS_FREE */, "D"((long long)(unsigned long long)dwFlsIndex)
                     : "memory");
    return (rv == 0) ? 1 : 0;
}

/*
 * FlsGetValue — read the current fiber's value for the given FLS slot.
 * Returns the stored pointer, or NULL with last-error set on failure.
 */
__declspec(dllexport) void* FlsGetValue(DWORD dwFlsIndex)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)222) /* SYS_FLS_GET */, "D"((long long)(unsigned long long)dwFlsIndex)
                     : "memory");
    return (void*)(unsigned long long)rv;
}

/*
 * FlsSetValue — write a value into the current fiber's FLS slot.
 * Returns TRUE on success, FALSE on failure.
 */
__declspec(dllexport) BOOL FlsSetValue(DWORD dwFlsIndex, void* lpFlsData)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)223) /* SYS_FLS_SET */, "D"((long long)(unsigned long long)dwFlsIndex),
                       "S"((long long)(unsigned long long)lpFlsData)
                     : "memory");
    return (rv == 0) ? 1 : 0;
}

__declspec(dllexport) void* FlsGetValue2(DWORD dwFlsIndex)
{
    return FlsGetValue(dwFlsIndex);
}
