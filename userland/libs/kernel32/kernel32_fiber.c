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
 *                            rdi=~0 (revert sentinel) = ConvertFiberToThread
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

/* The user-mode mirror of the kernel's Task::active_fiber: non-zero
 * (slot+1) exactly while the thread runs as a fiber. ConvertThreadTo-
 * Fiber[Ex] sets it, SwitchToFiber moves it, ConvertFiberToThread
 * clears it; DeleteFiber never touches the running fiber's entry. */
static int k32_thread_is_fiber(const K32FiberThreadState* st)
{
    return st != (const K32FiberThreadState*)0 && st->active_fiber != 0;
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
 *
 * Win32 contract: frees the CURRENT fiber's state (the one
 * ConvertThreadToFiber / SwitchToFiber made active) and leaves the
 * thread running as a plain thread. Other fibers created with
 * CreateFiber stay valid until DeleteFiber. Calling it on a thread
 * that is not a fiber fails with ERROR_ALREADY_THREAD.
 *
 * Kernel side rides SYS_FIBER_DELETE with the all-ones revert
 * sentinel (kFiberRevertSentinel in fiber_syscall.h) — the 1-arg ABI
 * is unchanged and DeleteFiber(NULL) still fails.
 */
#define K32_ERROR_ALREADY_THREAD 1281u
#define K32_FIBER_REVERT_SENTINEL (~0ULL)

#define K32_FLS_DRAIN_FIBER_BASE 0x1000ULL
#define K32_FLS_DRAIN_ACTIVE_FIBER (~1ULL)
#define K32_FLS_DRAIN_CURRENT_THREAD (~0ULL)
#define K32_FLS_MAX_DRAIN_PAIRS 64u

typedef void (*PFLS_CALLBACK_FUNCTION)(void*);

typedef struct
{
    unsigned long long callback_va;
    unsigned long long value;
} K32FlsCallbackPair;

/* Drain (callback_va, value) pairs from the kernel via SYS_FLS_FREE (221) and
 * invoke each non-null callback in ring 3 with its non-null lpFlsData.
 * Loops for BOTH drain-only selectors (fiber/thread teardown) AND FlsFree(slot)
 * while the kernel returns a full batch (`rv == K32_FLS_MAX_DRAIN_PAIRS`),
 * because `DoFlsFree` keeps the FLS slot live until all tasks/fibers have been
 * drained and frees it only on the final partial/zero batch (`rv < cap`).
 * Bounded at 64 rounds (4096 callbacks) for safety. Returns total drained count
 * (>= 0 on success, < 0 on failure). */
static long long k32_fls_drain_and_invoke(unsigned long long selector)
{
    K32FlsCallbackPair pairs[K32_FLS_MAX_DRAIN_PAIRS];
    long long total = 0;

    for (unsigned int round = 0; round < 64u; ++round)
    {
        long long rv;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)221) /* SYS_FLS_FREE */, "D"((long long)selector),
                           "S"((long long)(UINT_PTR)pairs), "d"((long long)K32_FLS_MAX_DRAIN_PAIRS)
                         : "memory");
        if (rv < 0)
            return (round == 0u) ? rv : total;
        if (rv == 0)
            return total;
        unsigned long long count = (unsigned long long)rv;
        if (count > K32_FLS_MAX_DRAIN_PAIRS)
            count = K32_FLS_MAX_DRAIN_PAIRS;
        for (unsigned long long i = 0; i < count; ++i)
        {
            if (pairs[i].callback_va != 0 && pairs[i].value != 0)
            {
                PFLS_CALLBACK_FUNCTION cb = (PFLS_CALLBACK_FUNCTION)(UINT_PTR)pairs[i].callback_va;
                cb((void*)(UINT_PTR)pairs[i].value);
            }
        }
        total += (long long)count;
        if (rv < (long long)K32_FLS_MAX_DRAIN_PAIRS)
            break;
    }
    return total;
}

/* Internal cross-TU hook called by kernel32_sync.c::ExitThread before issuing
 * SYS_EXIT so plain-thread and fiber FLS callbacks execute on thread exit. */
void kernel32_fls_drain_current_thread(void)
{
    (void)k32_fls_drain_and_invoke(K32_FLS_DRAIN_CURRENT_THREAD);
    K32FiberThreadState* st = k32_fiber_thread_state(0);
    if (st != (K32FiberThreadState*)0)
    {
        st->active_fiber = 0;
        st->live_mask = 0;
        for (unsigned int i = 0; i < K32_FIBER_CAP; ++i)
            st->fiber_data[i] = (void*)0;
        __atomic_store_n(&st->tid, 0ULL, __ATOMIC_RELEASE);
    }
}

__declspec(dllexport) BOOL ConvertFiberToThread(void)
{
    K32FiberThreadState* st = k32_fiber_thread_state(0);
    if (!k32_thread_is_fiber(st))
    {
        SetLastError(K32_ERROR_ALREADY_THREAD);
        return 0;
    }
    /* Run FLS cleanup callbacks for the active fiber before reverting it. */
    (void)k32_fls_drain_and_invoke(K32_FLS_DRAIN_ACTIVE_FIBER);
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)219) /* SYS_FIBER_DELETE */, "D"((long long)K32_FIBER_REVERT_SENTINEL)
                     : "memory");
    /* Clear live_mask / fiber_data ONLY when the kernel actually reverted
     * the running fiber (rv == 0); on rv != 0 the kernel rejected the revert
     * (thread was not a fiber), so drop only the stale active_fiber bit
     * without erasing any surviving fiber slot. */
    if (rv == 0)
    {
        const unsigned long long active = st->active_fiber;
        if (active >= 1 && active <= K32_FIBER_CAP)
        {
            st->live_mask &= ~(1u << (active - 1u));
            st->fiber_data[active - 1u] = (void*)0;
        }
    }
    st->active_fiber = 0;
    if (st->live_mask == 0)
        __atomic_store_n(&st->tid, 0ULL, __ATOMIC_RELEASE); /* release the per-thread slot */
    if (rv != 0)
    {
        SetLastError(K32_ERROR_ALREADY_THREAD);
        return 0;
    }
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
    if (k32_thread_is_fiber(st) && target >= 1 && target <= K32_FIBER_CAP &&
        (st->live_mask & (1u << (target - 1u))) != 0)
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
    /* Never forward the ConvertFiberToThread revert sentinel from
     * DeleteFiber (e.g. INVALID_HANDLE_VALUE / (void*)-1), or the kernel
     * would silently revert a live fiber and desync the mirror. */
    if (target == K32_FIBER_REVERT_SENTINEL)
        return;
    /* Invoke FLS cleanup callbacks before kernel teardown:
     * - Deleting the currently active fiber exits the thread (same as
     *   ExitThread), so drain K32_FLS_DRAIN_CURRENT_THREAD to fire callbacks
     *   for both the active fiber AND all dormant fibers on the exiting thread
     *   and release the per-thread fiber-state slot.
     * - Deleting a non-active fiber drains only that fiber slot. */
    K32FiberThreadState* st = k32_fiber_thread_state(0);
    if (st != (K32FiberThreadState*)0 && target >= 1 && target <= K32_FIBER_CAP && target == st->active_fiber)
    {
        kernel32_fls_drain_current_thread();
    }
    else
    {
        if (target >= 1 && target <= K32_FIBER_CAP)
            (void)k32_fls_drain_and_invoke(K32_FLS_DRAIN_FIBER_BASE + (target - 1u));
        if (st && target >= 1 && target <= K32_FIBER_CAP)
        {
            st->live_mask &= ~(1u << (target - 1u));
            st->fiber_data[target - 1u] = (void*)0;
            if (st->active_fiber == 0 && st->live_mask == 0)
                __atomic_store_n(&st->tid, 0ULL, __ATOMIC_RELEASE);
        }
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
 * IsThreadAFiber — TRUE iff the calling thread is currently running
 * as a fiber (ConvertThreadToFiber succeeded and ConvertFiberToThread
 * has not reverted it since).
 *
 * Real Windows reads NtCurrentTeb()->SameTebFlags bit 2. DuetOS reads
 * the per-thread user-mode mirror kept in lock-step with the kernel's
 * Task::active_fiber by every fiber entry point in this file, so the
 * query is read-only — no syscall, no conversion side effect.
 */
__declspec(dllexport) BOOL IsThreadAFiber(void)
{
    return k32_thread_is_fiber(k32_fiber_thread_state(0)) ? 1 : 0;
}

/* ------------------------------------------------------------------
 * Fiber-Local Storage (FLS)
 * ------------------------------------------------------------------ */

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
 * FlsFree — free a previously allocated FLS slot and invoke its
 * PFLS_CALLBACK_FUNCTION for every non-null value drained across the
 * process's fibers and threads. Returns TRUE on success, FALSE on failure.
 */
__declspec(dllexport) BOOL FlsFree(DWORD dwFlsIndex)
{
    const long long rv = k32_fls_drain_and_invoke((unsigned long long)dwFlsIndex);
    return (rv >= 0) ? 1 : 0;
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
