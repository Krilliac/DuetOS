/*
 * userland/libs/msvcp140/msvcp140.c
 *
 * Freestanding DuetOS msvcp140.dll — the C++ std:: runtime DLL.
 *
 * Covers:
 *   - std:: throw helpers (_Xbad_alloc, _Xlength_error, _Xout_of_range,
 *     _Xbad_function_call, _Xinvalid_argument, _Xoverflow_error, _Xruntime_error)
 *   - std::basic_ostream / std::basic_streambuf / std::_Lockit helpers
 *   - Real MSVC concurrency primitives (_Mtx_*, _Cnd_*, _Thrd_*) backed by
 *     SYS_WAIT_ON_ADDRESS (208), SYS_WAKE_BY_ADDRESS (209),
 *     SYS_THREAD_CREATE (45), SYS_SLEEP_MS (19), SYS_YIELD (3),
 *     SYS_PERF_COUNTER (13), and KUSER_SHARED_DATA.
 *
 * Build: tools/build/build-msvcp140-dll.sh at /base:0x10080000.
 */

typedef int BOOL;
typedef unsigned int UINT;
typedef unsigned long DWORD;
typedef unsigned long long size_t;

#define NORETURN __attribute__((noreturn))
#define DUET_USER_TRAP_UNREACHABLE()                                                                                   \
    do                                                                                                                 \
    {                                                                                                                  \
        __asm__ volatile("ud2" ::: "memory");                                                                          \
        __builtin_unreachable();                                                                                       \
    } while (0)

#include "../common/duet_process_exit.h"
#include "msvcp140_internal.h"

/* ------------------------------------------------------------------
 * Native syscall wrappers
 * ------------------------------------------------------------------ */

void* msvcp_alloc(size_t bytes)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)11) /* SYS_HEAP_ALLOC */, "D"((long long)bytes)
                     : "memory");
    return (void*)rv;
}

void msvcp_free(void* p)
{
    if (!p)
    {
        return;
    }
    long long dc;
    __asm__ volatile("int $0x80" : "=a"(dc) : "a"((long long)12) /* SYS_HEAP_FREE */, "D"((long long)p) : "memory");
    (void)dc;
}

/* The wait / wake / sleep / yield / clock / thread-id primitives. A host test that defines
 * DUETOS_MSVCP140_HOST_FUTEX supplies its own (a scripted strict single-wake futex and a
 * test-driven clock), so the _Mtx_* / _Cnd_* state machines run unchanged on the host. */
#ifdef DUETOS_MSVCP140_HOST_FUTEX
static long long msvcp_wait_addr(volatile void* addr, const void* cmp, unsigned long long sz, unsigned long long ms);
static void msvcp_wake_addr(volatile void* addr, int wake_all);
static void msvcp_sleep_ms(unsigned long long ms);
static unsigned long long msvcp_perf_counter(void);
static unsigned int msvcp_current_tid(void);
#else
/* SYS_WAIT_ON_ADDRESS takes the expected value BY VALUE (rsi), not a pointer to it; `cmp`
 * points at the caller's copy and is loaded here. Passing the pointer itself made every
 * wait return at once (the word never equals a stack address), turning the mutex and
 * condvar waits into spin loops and every timed wait into a no-op. */
static long long msvcp_wait_addr(volatile void* addr, const void* cmp, unsigned long long sz, unsigned long long ms)
{
    long long rv;
    unsigned long long expected = 0;
    if (sz == 8)
    {
        expected = *(const unsigned long long*)cmp;
    }
    else if (sz == 2)
    {
        expected = *(const unsigned short*)cmp;
    }
    else if (sz == 1)
    {
        expected = *(const unsigned char*)cmp;
    }
    else
    {
        expected = *(const unsigned int*)cmp;
    }
    register long long r10 __asm__("r10") = (long long)ms;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)208) /* SYS_WAIT_ON_ADDRESS */, "D"((long long)addr), "S"((long long)expected),
                       "d"((long long)sz), "r"(r10)
                     : "memory");
    return rv;
}

static void msvcp_wake_addr(volatile void* addr, int wake_all)
{
    long long dc;
    __asm__ volatile("int $0x80"
                     : "=a"(dc)
                     : "a"((long long)209) /* SYS_WAKE_BY_ADDRESS */, "D"((long long)addr),
                       "S"((long long)(wake_all ? 1 : 0))
                     : "memory");
    (void)dc;
}

static void msvcp_sleep_ms(unsigned long long ms)
{
    long long dc;
    __asm__ volatile("int $0x80" : "=a"(dc) : "a"((long long)19) /* SYS_SLEEP_MS */, "D"((long long)ms) : "memory");
    (void)dc;
}

void msvcp_yield(void)
{
    long long dc;
    __asm__ volatile("int $0x80" : "=a"(dc) : "a"((long long)3) /* SYS_YIELD */ : "memory");
    (void)dc;
}

static unsigned long long msvcp_perf_counter(void)
{
    long long ns = 0;
    __asm__ volatile("int $0x80" : "=a"(ns) : "a"((long long)18) /* SYS_NOW_NS */ : "memory");
    return (unsigned long long)(ns > 0 ? ns : 0) / 100ULL;
}

static unsigned int msvcp_current_tid(void)
{
    /* Read Win32 ClientId.UniqueThread from TEB at gs:[0x48] (fallback to SYS_GETPID=1). */
    unsigned long long tid = 0;
    __asm__ volatile("mov %%gs:0x48, %0" : "=r"(tid));
    if (tid == 0)
    {
        long long pid = 1;
        __asm__ volatile("int $0x80" : "=a"(pid) : "a"((long long)1) /* SYS_GETPID */ : "memory");
        tid = (unsigned long long)(pid > 0 ? pid : 1);
    }
    return (unsigned int)(tid & 0xFFFFFFFFu);
}
#endif /* DUETOS_MSVCP140_HOST_FUTEX */

/* ------------------------------------------------------------------
 * Throw helpers + ostream / locale shims
 * ------------------------------------------------------------------ */

__declspec(dllexport) NORETURN void msvcp_terminate(void)
{
    duet_process_fatal_exit(3);
}

__declspec(dllexport) long long msvcp_return_zero(void)
{
    return 0;
}

__declspec(dllexport) void* msvcp_return_this(void* self)
{
    return self;
}

__declspec(dllexport) void msvcp_void_nop(void) {}

__declspec(dllexport) char msvcp_widen(void* self, char c)
{
    (void)self;
    return c;
}

__declspec(dllexport) long long msvcp_sputn(void* self, const void* ptr, long long count)
{
    (void)self;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)2), /* SYS_WRITE */
                       "D"((long long)1), /* fd = stdout */
                       "S"((long long)ptr), "d"((long long)count)
                     : "memory");
    return rv >= 0 ? rv : 0;
}

/* ------------------------------------------------------------------
 * MSVC C++11/17/20 threading & sync primitives (_Mtx_*, _Cnd_*, _Thrd_*)
 *
 * _Thrd_result codes (MSVC <xthreads.h>):
 *   0 = _Thrd_success
 *   1 = _Thrd_nomem
 *   2 = _Thrd_timedout
 *   3 = _Thrd_busy
 *   4 = _Thrd_error
 * ------------------------------------------------------------------ */

#define THRD_SUCCESS 0
#define THRD_NOMEM 1
#define THRD_TIMEDOUT 2
#define THRD_BUSY 3
#define THRD_ERROR 4

#define MTX_RECURSIVE 0x100

/* Matches MSVC's 80-byte _Mtx_internal_imp_t x64 ABI layout:
 * constexpr std::mutex / std::recursive_mutex writes `type` at offset 0
 * (e.g. 2 or 0x102) and zero-initializes bytes [4..80) without calling
 * _Mtx_init_in_situ. Placing `state` inside cs[] at offset 8 and
 * `owner_tid`/`count` at offsets 64/68 makes both constexpr-constructed
 * and _Mtx_init_in_situ mutexes start cleanly unlocked (state == 0). */
typedef struct DuetMtxImp
{
    int type;                    /* offset 0 */
    int _pad0;                   /* offset 4 */
    volatile unsigned int state; /* offset 8: 0 = unlocked, 1 = locked, 2 = contended */
    unsigned char _cs_pad[52];   /* offsets 12..63 */
    unsigned int owner_tid;      /* offset 64 (matches MSVC thread_id) */
    int count;                   /* offset 68 (matches MSVC count) */
    unsigned long long _pad1;    /* offsets 72..79 */
} DuetMtxImp;

_Static_assert(__builtin_offsetof(DuetMtxImp, type) == 0, "DuetMtxImp.type must be at offset 0");
_Static_assert(__builtin_offsetof(DuetMtxImp, state) == 8, "DuetMtxImp.state must be at offset 8");
_Static_assert(__builtin_offsetof(DuetMtxImp, owner_tid) == 64, "DuetMtxImp.owner_tid must be at offset 64");
_Static_assert(__builtin_offsetof(DuetMtxImp, count) == 68, "DuetMtxImp.count must be at offset 68");
_Static_assert(sizeof(DuetMtxImp) == 80, "DuetMtxImp must match MSVC 80-byte _Mtx_internal_imp_t");

/* Must fit inside MSVC's 72-byte _Cnd_internal_imp_t in-situ storage. */
typedef struct DuetCndImp
{
    volatile unsigned int seq;
    volatile unsigned int waiters;
    unsigned long long reserved[7];
} DuetCndImp;

_Static_assert(sizeof(DuetCndImp) <= 72, "DuetCndImp must fit MSVC 72-byte _Cnd_internal_imp_t");

typedef struct DuetXtime
{
    long long sec;
    long nsec;
} DuetXtime;

typedef struct DuetThrdT
{
    void* hnd;
    unsigned int id;
} DuetThrdT;

static long long msvcp_now_100ns(void)
{
    /* Unix epoch 2024-01-01 + monotonic uptime in exact 100ns ticks (SYS_NOW_NS / 100). */
    return (1704067200LL * 10000000LL) + (long long)msvcp_perf_counter();
}

__declspec(dllexport) long long _Query_perf_counter(void)
{
    return (long long)msvcp_perf_counter();
}

__declspec(dllexport) long long _Query_perf_frequency(void)
{
    return 10000000LL; /* 10 MHz (100ns ticks) */
}

__declspec(dllexport) long long _Xtime_get_ticks(void)
{
    return msvcp_now_100ns();
}

__declspec(dllexport) int xtime_get(DuetXtime* xt, int type)
{
    if (!xt || type != 1)
    {
        return 0;
    }
    long long ticks = msvcp_now_100ns();
    xt->sec = ticks / 10000000LL;
    xt->nsec = (long)((ticks % 10000000LL) * 100LL);
    return type;
}

__declspec(dllexport) long _Xtime_diff_to_millis2(const DuetXtime* xt1, const DuetXtime* xt2)
{
    if (!xt1 || !xt2)
    {
        return 0;
    }
    long long ds = xt1->sec - xt2->sec;
    long long dn = (long long)xt1->nsec - (long long)xt2->nsec;
    long long ms = ds * 1000LL + dn / 1000000LL;
    if (ms < 0)
    {
        return 0;
    }
    if (ms > 0x7FFFFFFFLL)
    {
        return 0x7FFFFFFFL;
    }
    return (long)ms;
}

__declspec(dllexport) long _Xtime_diff_to_millis(const DuetXtime* xt)
{
    DuetXtime now;
    xtime_get(&now, 1);
    return _Xtime_diff_to_millis2(xt, &now);
}

__declspec(dllexport) void _Mtx_init_in_situ(DuetMtxImp* mtx, int type)
{
    if (!mtx)
    {
        return;
    }
    mtx->state = 0;
    mtx->type = type;
    mtx->owner_tid = 0;
    mtx->count = 0;
}

__declspec(dllexport) int _Mtx_init(DuetMtxImp** mtx, int type)
{
    if (!mtx)
    {
        return THRD_ERROR;
    }
    DuetMtxImp* m = (DuetMtxImp*)msvcp_alloc(sizeof(DuetMtxImp));
    if (!m)
    {
        return THRD_NOMEM;
    }
    _Mtx_init_in_situ(m, type);
    *mtx = m;
    return THRD_SUCCESS;
}

__declspec(dllexport) void _Mtx_destroy_in_situ(DuetMtxImp* mtx)
{
    if (!mtx)
    {
        return;
    }
    mtx->state = 0;
    mtx->owner_tid = 0;
    mtx->count = 0;
}

__declspec(dllexport) void _Mtx_destroy(DuetMtxImp* mtx)
{
    if (!mtx)
    {
        return;
    }
    _Mtx_destroy_in_situ(mtx);
    msvcp_free(mtx);
}

__declspec(dllexport) int _Mtx_current_owns(DuetMtxImp* mtx)
{
    if (!mtx)
    {
        return 0;
    }
    return (mtx->count > 0 && mtx->owner_tid == msvcp_current_tid()) ? 1 : 0;
}

__declspec(dllexport) int _Mtx_trylock(DuetMtxImp* mtx)
{
    if (!mtx)
    {
        return THRD_ERROR;
    }
    const unsigned int tid = msvcp_current_tid();
    if ((mtx->type & MTX_RECURSIVE) && mtx->count > 0 && mtx->owner_tid == tid)
    {
        ++mtx->count;
        return THRD_SUCCESS;
    }
    unsigned int expected = 0;
    if (__atomic_compare_exchange_n(&mtx->state, &expected, 1u, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
    {
        mtx->owner_tid = tid;
        mtx->count = 1;
        return THRD_SUCCESS;
    }
    return THRD_BUSY;
}

__declspec(dllexport) int _Mtx_lock(DuetMtxImp* mtx)
{
    if (!mtx)
    {
        return THRD_ERROR;
    }
    const unsigned int tid = msvcp_current_tid();
    if ((mtx->type & MTX_RECURSIVE) && mtx->count > 0 && mtx->owner_tid == tid)
    {
        ++mtx->count;
        return THRD_SUCCESS;
    }
    unsigned int expected = 0;
    if (__atomic_compare_exchange_n(&mtx->state, &expected, 1u, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
    {
        mtx->owner_tid = tid;
        mtx->count = 1;
        return THRD_SUCCESS;
    }
    for (;;)
    {
        unsigned int cur = __atomic_load_n(&mtx->state, __ATOMIC_RELAXED);
        if (cur == 0)
        {
            if (__atomic_compare_exchange_n(&mtx->state, &cur, 2u, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            {
                mtx->owner_tid = tid;
                mtx->count = 1;
                return THRD_SUCCESS;
            }
            continue;
        }
        if (cur == 1)
        {
            (void)__atomic_compare_exchange_n(&mtx->state, &cur, 2u, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
        }
        unsigned int wait_val = 2u;
        (void)msvcp_wait_addr(&mtx->state, &wait_val, 4, 0xFFFFFFFFULL);
    }
}

__declspec(dllexport) int _Mtx_timedlock(DuetMtxImp* mtx, const DuetXtime* xt)
{
    if (!mtx)
    {
        return THRD_ERROR;
    }
    if (_Mtx_trylock(mtx) == THRD_SUCCESS)
    {
        return THRD_SUCCESS;
    }
    const long ms = xt ? _Xtime_diff_to_millis(xt) : 0;
    if (ms <= 0)
    {
        return THRD_TIMEDOUT;
    }
    const unsigned int tid = msvcp_current_tid();
    const unsigned long long deadline = msvcp_perf_counter() + (unsigned long long)ms * 10000ULL; /* 100 ns units */
    for (;;)
    {
        unsigned int cur = __atomic_load_n(&mtx->state, __ATOMIC_RELAXED);
        if (cur == 0)
        {
            /* Acquire as contended (2) like _Mtx_lock: other waiters may exist, so unlock must wake. */
            if (__atomic_compare_exchange_n(&mtx->state, &cur, 2u, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            {
                mtx->owner_tid = tid;
                mtx->count = 1;
                return THRD_SUCCESS;
            }
            continue;
        }
        /* Mark contended BEFORE the deadline test. A waiter that consumed a wake and leaves without
         * acquiring must hand on the contended mark: otherwise a thread that took the fast path
         * (0 -> 1) in between would unlock without waking the other sleepers (lost wakeup). */
        if (cur == 1)
        {
            if (!__atomic_compare_exchange_n(&mtx->state, &cur, 2u, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
            {
                continue;
            }
        }
        const unsigned long long now = msvcp_perf_counter();
        if (now >= deadline)
        {
            return THRD_TIMEDOUT;
        }
        unsigned long long wait_ms = (deadline - now + 9999ULL) / 10000ULL;
        if (wait_ms == 0)
        {
            wait_ms = 1;
        }
        unsigned int wait_val = 2u;
        (void)msvcp_wait_addr(&mtx->state, &wait_val, 4, wait_ms);
    }
}

__declspec(dllexport) int _Mtx_unlock(DuetMtxImp* mtx)
{
    if (!mtx)
    {
        return THRD_ERROR;
    }
    if (mtx->count > 1)
    {
        --mtx->count;
        return THRD_SUCCESS;
    }
    mtx->count = 0;
    mtx->owner_tid = 0;
    unsigned int prev = __atomic_exchange_n(&mtx->state, 0u, __ATOMIC_RELEASE);
    if (prev == 2u)
    {
        msvcp_wake_addr(&mtx->state, 0);
    }
    return THRD_SUCCESS;
}

__declspec(dllexport) void* _Mtx_getconcrtcs(DuetMtxImp* mtx)
{
    return (void*)mtx;
}

__declspec(dllexport) void _Mtx_clear_owner(DuetMtxImp* mtx)
{
    if (!mtx)
    {
        return;
    }
    mtx->owner_tid = 0;
    mtx->count = 0;
}

__declspec(dllexport) void _Mtx_reset_owner(DuetMtxImp* mtx)
{
    if (!mtx)
    {
        return;
    }
    mtx->owner_tid = msvcp_current_tid();
    mtx->count = 1;
}

__declspec(dllexport) void _Cnd_init_in_situ(DuetCndImp* cond)
{
    if (!cond)
    {
        return;
    }
    cond->seq = 0;
    cond->waiters = 0;
}

__declspec(dllexport) int _Cnd_init(DuetCndImp** cond)
{
    if (!cond)
    {
        return THRD_ERROR;
    }
    DuetCndImp* c = (DuetCndImp*)msvcp_alloc(sizeof(DuetCndImp));
    if (!c)
    {
        return THRD_NOMEM;
    }
    _Cnd_init_in_situ(c);
    *cond = c;
    return THRD_SUCCESS;
}

__declspec(dllexport) void _Cnd_destroy_in_situ(DuetCndImp* cond)
{
    if (!cond)
    {
        return;
    }
    cond->seq = 0;
    cond->waiters = 0;
}

__declspec(dllexport) void _Cnd_destroy(DuetCndImp* cond)
{
    if (!cond)
    {
        return;
    }
    _Cnd_destroy_in_situ(cond);
    msvcp_free(cond);
}

__declspec(dllexport) int _Cnd_wait(DuetCndImp* cond, DuetMtxImp* mtx)
{
    if (!cond || !mtx)
    {
        return THRD_ERROR;
    }
    unsigned int snap = __atomic_load_n(&cond->seq, __ATOMIC_ACQUIRE);
    __atomic_fetch_add(&cond->waiters, 1u, __ATOMIC_RELAXED);
    _Mtx_unlock(mtx);
    (void)msvcp_wait_addr(&cond->seq, &snap, 4, 0xFFFFFFFFULL);
    __atomic_fetch_sub(&cond->waiters, 1u, __ATOMIC_RELAXED);
    _Mtx_lock(mtx);
    return THRD_SUCCESS;
}

__declspec(dllexport) int _Cnd_timedwait(DuetCndImp* cond, DuetMtxImp* mtx, const DuetXtime* xt)
{
    if (!cond || !mtx)
    {
        return THRD_ERROR;
    }
    unsigned int snap = __atomic_load_n(&cond->seq, __ATOMIC_ACQUIRE);
    const long ms = xt ? _Xtime_diff_to_millis(xt) : 0;
    const unsigned long long deadline = msvcp_perf_counter() + (ms > 0 ? (unsigned long long)ms * 10000ULL : 0ULL);
    __atomic_fetch_add(&cond->waiters, 1u, __ATOMIC_RELAXED);
    _Mtx_unlock(mtx);
    /* The kernel may wake a waiter spuriously (SYS_WAIT_ON_ADDRESS), so re-wait until seq moves or the deadline. */
    while (ms > 0 && __atomic_load_n(&cond->seq, __ATOMIC_ACQUIRE) == snap)
    {
        const unsigned long long now = msvcp_perf_counter();
        if (now >= deadline)
        {
            break;
        }
        unsigned long long wait_ms = (deadline - now + 9999ULL) / 10000ULL;
        if (wait_ms == 0)
        {
            wait_ms = 1;
        }
        (void)msvcp_wait_addr(&cond->seq, &snap, 4, wait_ms);
    }
    __atomic_fetch_sub(&cond->waiters, 1u, __ATOMIC_RELAXED);
    _Mtx_lock(mtx);
    unsigned int after = __atomic_load_n(&cond->seq, __ATOMIC_ACQUIRE);
    return (after != snap) ? THRD_SUCCESS : THRD_TIMEDOUT;
}

__declspec(dllexport) int _Cnd_signal(DuetCndImp* cond)
{
    if (!cond)
    {
        return THRD_ERROR;
    }
    __atomic_fetch_add(&cond->seq, 1u, __ATOMIC_RELEASE);
    if (__atomic_load_n(&cond->waiters, __ATOMIC_RELAXED) > 0)
    {
        msvcp_wake_addr(&cond->seq, 0);
    }
    return THRD_SUCCESS;
}

__declspec(dllexport) int _Cnd_broadcast(DuetCndImp* cond)
{
    if (!cond)
    {
        return THRD_ERROR;
    }
    __atomic_fetch_add(&cond->seq, 1u, __ATOMIC_RELEASE);
    if (__atomic_load_n(&cond->waiters, __ATOMIC_RELAXED) > 0)
    {
        msvcp_wake_addr(&cond->seq, 1);
    }
    return THRD_SUCCESS;
}

/* std::notify_all_at_thread_exit / promise::set_value_at_thread_exit registry.
 * The STL hands over a LOCKED mutex (unique_lock::release) plus a condvar and an
 * optional ready flag; when the registering thread finishes, every entry it owns
 * is fired: *res = 1, unlock the mutex, broadcast the condvar. Firing happens in
 * _Cnd_do_broadcast_at_thread_exit, which MSVC's std::thread _Invoke thunk calls
 * after the callable returns and msvcp_thrd_trampoline calls for _Thrd_start
 * threads. The table is keyed by msvcp_current_tid() (the kernel task id, the
 * same value _Thrd_id returns). Process-wide, fixed size, no heap. */
#define MSVCP_AT_EXIT_SLOTS 64

typedef struct MsvcpAtExitEntry
{
    unsigned int tid; /* registering thread (msvcp_current_tid) */
    DuetMtxImp* mtx;  /* NULL marks a free slot */
    DuetCndImp* cnd;
    int* res; /* optional ready flag, set before the unlock */
} MsvcpAtExitEntry;

static MsvcpAtExitEntry g_msvcp_at_exit[MSVCP_AT_EXIT_SLOTS];
static volatile unsigned int g_msvcp_at_exit_lock;

/* Bounded spin, then yield: the holder may have been descheduled. */
static void msvcp_at_exit_lock(void)
{
    unsigned int spins = 0;
    while (__atomic_exchange_n(&g_msvcp_at_exit_lock, 1u, __ATOMIC_ACQUIRE) != 0u)
    {
        while (__atomic_load_n(&g_msvcp_at_exit_lock, __ATOMIC_RELAXED) != 0u)
        {
            if (++spins < 128u)
            {
                __builtin_ia32_pause();
                continue;
            }
            spins = 0;
            msvcp_yield();
        }
    }
}

static void msvcp_at_exit_unlock(void)
{
    __atomic_store_n(&g_msvcp_at_exit_lock, 0u, __ATOMIC_RELEASE);
}

__declspec(dllexport) void _Cnd_register_at_thread_exit(DuetCndImp* cond, DuetMtxImp* mtx, int* p)
{
    if (!cond || !mtx)
    {
        return;
    }
    const unsigned int tid = msvcp_current_tid();
    msvcp_at_exit_lock();
    // GAP: (memory safety) a thread that leaves through ExitThread / _endthreadex before the STL _Invoke epilogue
    // skips the broadcast, as on Windows, and the entry stored below stays keyed by its TID: a later thread that
    // reuses the TID unlocks a possibly freed mutex / signals a possibly freed condvar and writes through the stale
    // result pointer (same process only) - revisit with a msvcp140 DLL_THREAD_DETACH entry that purges by TID.
    for (int i = 0; i < MSVCP_AT_EXIT_SLOTS; ++i)
    {
        MsvcpAtExitEntry* e = &g_msvcp_at_exit[i];
        if (e->mtx == (DuetMtxImp*)0)
        {
            e->tid = tid;
            e->cnd = cond;
            e->res = p;
            e->mtx = mtx;
            msvcp_at_exit_unlock();
            return;
        }
    }
    msvcp_at_exit_unlock();
    // GAP: fixed 64-entry table; a 65th pending registration terminates (dropping it would leave the
    // caller's mutex locked forever) - revisit if a workload holds more pending at-thread-exit notifies.
    msvcp_terminate();
}

__declspec(dllexport) void _Cnd_unregister_at_thread_exit(DuetMtxImp* mtx)
{
    if (!mtx)
    {
        return;
    }
    msvcp_at_exit_lock();
    for (int i = 0; i < MSVCP_AT_EXIT_SLOTS; ++i)
    {
        if (g_msvcp_at_exit[i].mtx == mtx)
        {
            g_msvcp_at_exit[i].mtx = (DuetMtxImp*)0;
        }
    }
    msvcp_at_exit_unlock();
}

__declspec(dllexport) void _Cnd_do_broadcast_at_thread_exit(void)
{
    const unsigned int tid = msvcp_current_tid();
    for (int i = 0; i < MSVCP_AT_EXIT_SLOTS; ++i)
    {
        MsvcpAtExitEntry entry;
        /* Take the entry out under the lock, fire it outside: _Mtx_unlock and
         * _Cnd_broadcast must not run with the table locked. */
        msvcp_at_exit_lock();
        entry = g_msvcp_at_exit[i];
        if (entry.mtx == (DuetMtxImp*)0 || entry.tid != tid)
        {
            msvcp_at_exit_unlock();
            continue;
        }
        g_msvcp_at_exit[i].mtx = (DuetMtxImp*)0; /* fired once; a repeat call is a no-op */
        msvcp_at_exit_unlock();
        if (entry.res)
        {
            *entry.res = 1;
        }
        _Mtx_unlock(entry.mtx);
        _Cnd_broadcast(entry.cnd);
    }
}

typedef int (*DuetThrdStart_t)(void*);

typedef struct DuetThrdState
{
    DuetThrdStart_t fn;
    void* arg;
    volatile unsigned int done;
    int result;
    volatile unsigned int detached;
} DuetThrdState;

#define MSVCP_THRD_PTR_CAP 64
static void* g_msvcp_thrd_ptrs[MSVCP_THRD_PTR_CAP];

static void msvcp_thrd_ptr_register(void* p)
{
    for (int i = 0; i < MSVCP_THRD_PTR_CAP; ++i)
    {
        void* expect = (void*)0;
        if (__atomic_compare_exchange_n(&g_msvcp_thrd_ptrs[i], &expect, p, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        {
            return;
        }
    }
}

static int msvcp_thrd_ptr_contains(void* p)
{
    for (int i = 0; i < MSVCP_THRD_PTR_CAP; ++i)
    {
        if (__atomic_load_n(&g_msvcp_thrd_ptrs[i], __ATOMIC_ACQUIRE) == p)
        {
            return 1;
        }
    }
    return 0;
}

static int msvcp_thrd_ptr_unregister(void* p)
{
    for (int i = 0; i < MSVCP_THRD_PTR_CAP; ++i)
    {
        if (__atomic_load_n(&g_msvcp_thrd_ptrs[i], __ATOMIC_ACQUIRE) == p)
        {
            void* expect = p;
            if (__atomic_compare_exchange_n(&g_msvcp_thrd_ptrs[i], &expect, (void*)0, 0, __ATOMIC_ACQ_REL,
                                            __ATOMIC_RELAXED))
            {
                return 1;
            }
        }
    }
    return 0;
}

static int msvcp_is_kernel_thread_handle(unsigned long long raw)
{
    const unsigned long long tag = raw & 0xFFFULL;
    return raw <= 0x7FFFFFFFULL && tag >= 0x400ULL && tag < 0x500ULL;
}

static unsigned int msvcp_thrd_trampoline(void* raw)
{
    DuetThrdState* st = (DuetThrdState*)raw;
    int rc = st->fn ? st->fn(st->arg) : 0;
    /* _Thrd_start threads end here rather than in the STL's std::thread _Invoke
     * thunk, so fire their notify_all_at_thread_exit registrations here, before
     * `done` is published: a joiner then sees the unlock and the broadcast. */
    _Cnd_do_broadcast_at_thread_exit();
    st->result = rc;
    __atomic_store_n(&st->done, 1u, __ATOMIC_RELEASE);
    msvcp_wake_addr(&st->done, 1);
    if (__atomic_load_n(&st->detached, __ATOMIC_ACQUIRE))
    {
        (void)msvcp_thrd_ptr_unregister(st);
        msvcp_free(st);
    }
    return (unsigned int)rc;
}

/* The identifier that _Thrd_id returns inside the thread behind `handle`. */
static unsigned int msvcp_thread_id(long long handle)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)240) /* SYS_WIN32_EXT_OP */, "D"((long long)22 /* kWin32ExtThreadIdOfHandle */),
                       "S"(handle)
                     : "memory");
    return (unsigned int)rv;
}

__declspec(dllexport) int _Thrd_start(DuetThrdT* thr, DuetThrdStart_t func, void* arg)
{
    if (!thr || !func)
    {
        return THRD_ERROR;
    }
    DuetThrdState* st = (DuetThrdState*)msvcp_alloc(sizeof(DuetThrdState));
    if (!st)
    {
        return THRD_NOMEM;
    }
    st->fn = func;
    st->arg = arg;
    st->done = 0;
    st->result = 0;
    st->detached = 0;
    msvcp_thrd_ptr_register(st);
    long long h = -1;
    __asm__ volatile("int $0x80"
                     : "=a"(h)
                     : "a"((long long)45) /* SYS_THREAD_CREATE */, "D"((long long)msvcp_thrd_trampoline),
                       "S"((long long)st), "d"((long long)0)
                     : "memory");
    if (h < 0)
    {
        (void)msvcp_thrd_ptr_unregister(st);
        msvcp_free(st);
        return THRD_ERROR;
    }
    thr->hnd = (void*)st;
    thr->id = msvcp_thread_id(h);
    return THRD_SUCCESS;
}

__declspec(dllexport) int _Thrd_join(DuetThrdT thr, int* res)
{
    if (!thr.hnd)
    {
        return THRD_ERROR;
    }
    const unsigned long long raw = (unsigned long long)thr.hnd;
    if (!msvcp_thrd_ptr_unregister(thr.hnd) && (raw < 0x10000ULL || msvcp_is_kernel_thread_handle(raw)))
    {
        /* MSVC std::thread creates threads via ucrtbase!_beginthreadex, which
         * stores a kernel Win32 thread handle (0x400..0x4FF) directly in
         * thr.hnd instead of a DuetThrdState*. Wait + query exit code via
         * kernel syscalls and never dereference or free the handle. */
        long long wait_rv = 0;
        __asm__ volatile("int $0x80"
                         : "=a"(wait_rv)
                         : "a"((long long)54) /* SYS_THREAD_WAIT */, "D"((long long)raw), "S"((long long)0xFFFFFFFFu)
                         : "memory");
        (void)wait_rv;
        if (res)
        {
            long long ec = 0;
            __asm__ volatile("int $0x80"
                             : "=a"(ec)
                             : "a"((long long)55) /* SYS_THREAD_EXIT_CODE */, "D"((long long)raw)
                             : "memory");
            *res = (ec >= 0) ? (int)(ec & 0xFFFFFFFFLL) : 0;
        }
        long long close_rv = 0;
        __asm__ volatile("int $0x80"
                         : "=a"(close_rv)
                         : "a"((long long)22) /* SYS_FILE_CLOSE */, "D"((long long)raw)
                         : "memory");
        (void)close_rv;
        return THRD_SUCCESS;
    }
    DuetThrdState* st = (DuetThrdState*)thr.hnd;
    while (__atomic_load_n(&st->done, __ATOMIC_ACQUIRE) == 0u)
    {
        unsigned int zero = 0u;
        (void)msvcp_wait_addr(&st->done, &zero, 4, 0xFFFFFFFFULL);
    }
    if (res)
    {
        *res = st->result;
    }
    msvcp_free(st);
    return THRD_SUCCESS;
}

__declspec(dllexport) int _Thrd_detach(DuetThrdT thr)
{
    if (!thr.hnd)
    {
        return THRD_ERROR;
    }
    const unsigned long long raw = (unsigned long long)thr.hnd;
    if (raw < 0x10000ULL || (msvcp_is_kernel_thread_handle(raw) && !msvcp_thrd_ptr_contains(thr.hnd)))
    {
        return THRD_SUCCESS;
    }
    DuetThrdState* st = (DuetThrdState*)thr.hnd;
    __atomic_store_n(&st->detached, 1u, __ATOMIC_RELEASE);
    if (__atomic_load_n(&st->done, __ATOMIC_ACQUIRE) != 0u)
    {
        (void)msvcp_thrd_ptr_unregister(st);
        msvcp_free(st);
    }
    return THRD_SUCCESS;
}

__declspec(dllexport) unsigned int _Thrd_id(void)
{
    return msvcp_current_tid();
}

__declspec(dllexport) DuetThrdT _Thrd_current(void)
{
    DuetThrdT t;
    t.hnd = (void*)0;
    t.id = msvcp_current_tid();
    return t;
}

__declspec(dllexport) int _Thrd_equal(DuetThrdT a, DuetThrdT b)
{
    return a.id == b.id ? 1 : 0;
}

__declspec(dllexport) void _Thrd_sleep(const DuetXtime* xt)
{
    long ms = xt ? _Xtime_diff_to_millis(xt) : 0;
    if (ms > 0)
    {
        msvcp_sleep_ms((unsigned long long)ms);
    }
    else
    {
        msvcp_yield();
    }
}

__declspec(dllexport) void _Thrd_yield(void)
{
    msvcp_yield();
}

__declspec(dllexport) unsigned int _Thrd_hardware_concurrency(void)
{
    // Consistent with GetSystemInfo (dwNumberOfProcessors = 1) and ntdll SystemBasicInformation:
    // the Win32 facade reports one processor today, so thread pools sized from this stay at 1.
    return 1u;
}

/* ------------------------------------------------------------------
 * Real MSVC x64 std::basic_streambuf / std::ios_base / std::basic_ios
 * / std::basic_ostream / std::basic_istream / std::locale / iomanip
 * / _Fiopen / exception_ptr runtime (SparkEngine + WorldForge)
 * ------------------------------------------------------------------ */

__attribute__((used)) int _fltused = 0;

/* MSVC x64 std::basic_streambuf<char> (104 bytes, ABI v140..v143). */
typedef struct MsvcStreambufA
{
    void* const* vtbl; /* +0x00 */
    char* gfirst;      /* +0x08 */
    char* pfirst;      /* +0x10 */
    char** igfirst;    /* +0x18 */
    char** ipfirst;    /* +0x20 */
    char* gnext;       /* +0x28 */
    char* pnext;       /* +0x30 */
    char** ignext;     /* +0x38 */
    char** ipnext;     /* +0x40 */
    int gcount;        /* +0x48 */
    int pcount;        /* +0x4C */
    int* igcount;      /* +0x50 */
    int* ipcount;      /* +0x58 */
    void* plocale;     /* +0x60 */
} MsvcStreambufA;

_Static_assert(sizeof(MsvcStreambufA) == 104, "MsvcStreambufA ABI size mismatch");

/* MSVC x64 std::basic_streambuf<wchar_t> (104 bytes, ABI v140..v143). */
typedef struct MsvcStreambufW
{
    void* const* vtbl;      /* +0x00 */
    unsigned short* gfirst; /* +0x08 */
    unsigned short* pfirst; /* +0x10 */
    unsigned short** igfirst;
    unsigned short** ipfirst;
    unsigned short* gnext;
    unsigned short* pnext;
    unsigned short** ignext;
    unsigned short** ipnext;
    int gcount;
    int pcount;
    int* igcount;
    int* ipcount;
    void* plocale;
} MsvcStreambufW;

_Static_assert(sizeof(MsvcStreambufW) == 104, "MsvcStreambufW ABI size mismatch");

/* MSVC x64 std::ios_base (72 bytes) + std::basic_ios (+24 bytes = 96 bytes). */
typedef struct MsvcBasicIos
{
    void* const* vtbl;     /* +0x00 */
    size_t stdstr;         /* +0x08 */
    int mystate;           /* +0x10: good=0, eof=1, fail=2, bad=4 */
    int except_mask;       /* +0x14 */
    int fmtfl;             /* +0x18 */
    int pad;               /* +0x1C */
    long long prec;        /* +0x20 */
    long long wide;        /* +0x28 */
    void* arr;             /* +0x30 */
    void* calls;           /* +0x38 */
    void* ploc;            /* +0x40 */
    void* mystrbuf;        /* +0x48 */
    void* tiestr;          /* +0x50 */
    unsigned short fillch; /* +0x58 */
    unsigned short pad2[3];
} MsvcBasicIos;

_Static_assert(sizeof(MsvcBasicIos) == 96, "MsvcBasicIos ABI size mismatch");

/* Global locale + facet singletons (never freed on _Decref).
 * MSVC x64 std::locale is 16 bytes with _Locimp* _Ptr at +0x08;
 * _Locimp inherits locale::facet (vtbl@0, refs@8) and places
 * _Facetvec@+0x10, _Facetcount@+0x18, _Catmask@+0x20, _Xparent@+0x24. */
typedef struct MsvcFacetObj
{
    void* const* vtbl;
    unsigned long long refs;
} MsvcFacetObj;

typedef struct MsvcLocimp
{
    void* const* vtbl;       /* +0x00 */
    unsigned long long refs; /* +0x08 */
    void** facetvec;         /* +0x10 */
    size_t facetcount;       /* +0x18 */
    int catmask;             /* +0x20 */
    unsigned char xparent;   /* +0x24 */
    unsigned char pad[3];    /* +0x25..+0x27 */
    void* name_ptr;          /* +0x28 */
    char name_nul;           /* +0x30 */
    char pad2[7];            /* +0x31..+0x37 */
} MsvcLocimp;

_Static_assert(__builtin_offsetof(MsvcLocimp, facetvec) == 0x10, "MsvcLocimp.facetvec offset");
_Static_assert(__builtin_offsetof(MsvcLocimp, facetcount) == 0x18, "MsvcLocimp.facetcount offset");
_Static_assert(__builtin_offsetof(MsvcLocimp, xparent) == 0x24, "MsvcLocimp.xparent offset");

typedef struct MsvcLocaleObj
{
    void* pad0;      /* +0x00 */
    MsvcLocimp* ptr; /* +0x08 */
} MsvcLocaleObj;

_Static_assert(sizeof(MsvcLocaleObj) == 16, "MSVC x64 std::locale must be 16 bytes");
_Static_assert(__builtin_offsetof(MsvcLocaleObj, ptr) == 8, "MSVC x64 std::locale::_Ptr at +0x08");

static void* const g_msvcp_facet_vtbl[8] = {
    (void*)msvcp_void_nop,    (void*)msvcp_void_nop,    (void*)msvcp_return_zero, (void*)msvcp_return_zero,
    (void*)msvcp_return_zero, (void*)msvcp_return_zero, (void*)msvcp_return_zero, (void*)msvcp_return_zero};
static MsvcFacetObj g_msvcp_static_facet = {g_msvcp_facet_vtbl, 1};
static MsvcLocimp g_msvcp_locimp = {g_msvcp_facet_vtbl, 1, (void**)0, 0, 0, 0, {0, 0, 0}, (void*)0, 0, {0}};
static MsvcLocaleObj g_msvcp_static_locale = {(void*)0, &g_msvcp_locimp};
static void* g_msvcp_global_locimp = (void*)&g_msvcp_locimp;

/* Exported DATA symbols (referenced via __imp_ by MSVC PEs). */
__declspec(dllexport) int g_msvcp_id_cnt = 64;
__declspec(dllexport) size_t g_msvcp_id_codecvt_a = 1;
__declspec(dllexport) size_t g_msvcp_id_codecvt_w = 2;
__declspec(dllexport) size_t g_msvcp_id_collate_a = 3;
__declspec(dllexport) size_t g_msvcp_id_ctype_a = 4;
__declspec(dllexport) size_t g_msvcp_id_ctype_w = 5;
__declspec(dllexport) size_t g_msvcp_id_numpunct_a = 6;

/* Std stream DATA objects (cout/cerr/clog/cin/wcout/wcerr): vbptr + ios subobject. */
static const int g_msvcp_ostream_vbtable[2] = {0, 16};
typedef struct MsvcStdStreamObj
{
    const int* vbptr;
    void* pad;
    MsvcBasicIos ios;
    unsigned char extra[64];
} MsvcStdStreamObj;

static MsvcStreambufA g_msvcp_stdout_sb;
static void* const g_msvcp_sb_vtbl[16];

/* std::fpos<_Mbstatet> (24 bytes on x64). */
typedef struct MsvcFpos
{
    long long myoff;
    long long fpos;
    long long state;
} MsvcFpos;

/* basic_streambuf<char>'s base virtuals for the slots the DLL itself calls through typed
 * pointers (overflow / pbackfail / underflow / uflow / xsgetn / xsputn / seekoff / seekpos).
 * Each has the slot's exact signature: calling a generic `(void)` stub through a typed pointer
 * is undefined behaviour (UBSan -fsanitize=function flags it in the host tests), and a `return 0`
 * stub answered '\0' where the base class answers eof. */
static int msvcp_sb_a_base_overflow(MsvcStreambufA* sb, int ch)
{
    (void)sb;
    (void)ch;
    return -1;
}

static int msvcp_sb_a_base_pbackfail(MsvcStreambufA* sb, int ch)
{
    (void)sb;
    (void)ch;
    return -1;
}

/* underflow and uflow share the signature and, with no get area, both answer eof. */
static int msvcp_sb_a_base_underflow(MsvcStreambufA* sb)
{
    (void)sb;
    return -1;
}

static long long msvcp_sb_a_base_xsgetn(MsvcStreambufA* sb, char* dst, long long count)
{
    (void)sb;
    (void)dst;
    (void)count;
    return 0;
}

static long long msvcp_sb_a_base_xsputn(MsvcStreambufA* sb, const char* ptr, long long count)
{
    (void)sb;
    (void)ptr;
    (void)count;
    return 0;
}

/* The base seekoff / seekpos return pos_type(off_type(-1)) through the hidden return pointer,
 * which the caller reads back from rax. */
static MsvcFpos* msvcp_sb_a_base_seekoff(MsvcStreambufA* sb, MsvcFpos* ret, long long off, int way, int which)
{
    (void)sb;
    (void)off;
    (void)way;
    (void)which;
    ret->myoff = -1;
    ret->fpos = 0;
    ret->state = 0;
    return ret;
}

static MsvcFpos* msvcp_sb_a_base_seekpos(MsvcStreambufA* sb, MsvcFpos* ret, MsvcFpos pos, int which)
{
    (void)sb;
    (void)pos;
    (void)which;
    ret->myoff = -1;
    ret->fpos = 0;
    ret->state = 0;
    return ret;
}

static int msvcp_stdout_overflow(MsvcStreambufA* sb, int ch)
{
    (void)sb;
    if (ch == -1)
    {
        return 0;
    }
    char c = (char)(ch & 0xFF);
    (void)msvcp_sputn(sb, &c, 1);
    return ch & 0xFF;
}

static long long msvcp_stdout_xsputn(MsvcStreambufA* sb, const char* ptr, long long count)
{
    return msvcp_sputn(sb, ptr, count);
}

static void* const g_msvcp_stdout_sb_vtbl[16] = {
    (void*)msvcp_void_nop,            /* [0] dtor */
    (void*)msvcp_void_nop,            /* [1] _Lock */
    (void*)msvcp_void_nop,            /* [2] _Unlock */
    (void*)msvcp_stdout_overflow,     /* [3] overflow */
    (void*)msvcp_sb_a_base_pbackfail, /* [4] pbackfail */
    (void*)msvcp_return_zero,         /* [5] showmanyc */
    (void*)msvcp_sb_a_base_underflow, /* [6] underflow */
    (void*)msvcp_sb_a_base_underflow, /* [7] uflow */
    (void*)msvcp_sb_a_base_xsgetn,    /* [8] xsgetn */
    (void*)msvcp_stdout_xsputn,       /* [9] xsputn */
    (void*)msvcp_sb_a_base_seekoff,   /* [10] seekoff */
    (void*)msvcp_sb_a_base_seekpos,   /* [11] seekpos */
    (void*)msvcp_return_this,         /* [12] setbuf */
    (void*)msvcp_return_zero,         /* [13] sync */
    (void*)msvcp_void_nop,            /* [14] imbue */
    (void*)msvcp_void_nop,
};

static MsvcStreambufA g_msvcp_stdout_sb = {
    g_msvcp_stdout_sb_vtbl,
    (char*)0,
    (char*)0,
    &g_msvcp_stdout_sb.gfirst,
    &g_msvcp_stdout_sb.pfirst,
    (char*)0,
    (char*)0,
    &g_msvcp_stdout_sb.gnext,
    &g_msvcp_stdout_sb.pnext,
    0,
    0,
    &g_msvcp_stdout_sb.gcount,
    &g_msvcp_stdout_sb.pcount,
    (void*)&g_msvcp_static_locale,
};

__declspec(dllexport) MsvcStdStreamObj g_msvcp_cerr = {g_msvcp_ostream_vbtable,
                                                       (void*)0,
                                                       {(void* const*)0,
                                                        0,
                                                        0,
                                                        0,
                                                        0,
                                                        0,
                                                        6,
                                                        0,
                                                        (void*)0,
                                                        (void*)0,
                                                        &g_msvcp_static_locale,
                                                        &g_msvcp_stdout_sb,
                                                        (void*)0,
                                                        ' ',
                                                        {0, 0, 0}},
                                                       {0}};

__declspec(dllexport) MsvcStdStreamObj g_msvcp_cout = {g_msvcp_ostream_vbtable,
                                                       (void*)0,
                                                       {(void* const*)0,
                                                        0,
                                                        0,
                                                        0,
                                                        0,
                                                        0,
                                                        6,
                                                        0,
                                                        (void*)0,
                                                        (void*)0,
                                                        &g_msvcp_static_locale,
                                                        &g_msvcp_stdout_sb,
                                                        (void*)0,
                                                        ' ',
                                                        {0, 0, 0}},
                                                       {0}};

/* Resolve virtual-base std::basic_ios* from a basic_ostream / basic_istream / basic_iostream `this`. */
static MsvcBasicIos* msvcp_ios_from_stream(void* stream_this)
{
    if (!stream_this)
    {
        return (MsvcBasicIos*)0;
    }
    const int* vb = *(const int* const*)stream_this;
    if (!vb)
    {
        return (MsvcBasicIos*)0;
    }
    int off = vb[1];
    if (off < 0 || off > 4096)
    {
        return (MsvcBasicIos*)0;
    }
    return (MsvcBasicIos*)((char*)stream_this + off);
}

/* --- C++ allocator & misc helpers --- */

__declspec(dllexport) void* msvcp_crt_new(size_t sz)
{
    return msvcp_alloc(sz ? sz : 1);
}

__declspec(dllexport) void msvcp_crt_delete(void* p)
{
    msvcp_free(p);
}

#ifndef DUETOS_MSVCP140_HOST_TEST
/* SYS_RANDOM_BYTES (212): returns the byte count written from the kernel
 * CSPRNG. Host tests (DUETOS_MSVCP140_HOST_TEST) supply their own. */
static long long msvcp_random_bytes(void* buf, unsigned long long len)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)212), "D"((long long)(unsigned long long)buf), "S"((long long)len)
                     : "memory");
    return rv;
}

/* std::random_device failure: MSVC's STL throws std::runtime_error via
 * _Xruntime_error; so does this DLL (msvcp140_throw.c), as a real C++ exception. */
NORETURN void msvcp_xruntime_error(const char* message);
static NORETURN void msvcp_random_device_failed(void)
{
    msvcp_xruntime_error("random_device failed");
}
#endif

/* ?_Random_device@std@@YAIXZ -- std::random_device::operator(). Every
 * value comes from the kernel CSPRNG; if it cannot supply 4 bytes the
 * call fails like the STL's throw instead of returning a predictable
 * value. */
__declspec(dllexport) unsigned int msvcp_random_device(void)
{
    unsigned char b[4];
    if (msvcp_random_bytes(b, sizeof(b)) != (long long)sizeof(b))
    {
        msvcp_random_device_failed();
    }
    return (unsigned int)b[0] | ((unsigned int)b[1] << 8) | ((unsigned int)b[2] << 16) | ((unsigned int)b[3] << 24);
}

__declspec(dllexport) long long msvcp_return_one(void)
{
    return 1;
}

__declspec(dllexport) int msvcp_return_eof(void)
{
    return -1;
}

__declspec(dllexport) unsigned short msvcp_return_weof(void)
{
    return 0xFFFFu;
}

/* --- std::basic_streambuf<char> real implementation --- */

static void msvcp_sb_a_ensure_ptrs(MsvcStreambufA* sb)
{
    if (!sb->igfirst)
    {
        sb->igfirst = &sb->gfirst;
    }
    if (!sb->ipfirst)
    {
        sb->ipfirst = &sb->pfirst;
    }
    if (!sb->ignext)
    {
        sb->ignext = &sb->gnext;
    }
    if (!sb->ipnext)
    {
        sb->ipnext = &sb->pnext;
    }
    if (!sb->igcount)
    {
        sb->igcount = &sb->gcount;
    }
    if (!sb->ipcount)
    {
        sb->ipcount = &sb->pcount;
    }
}

__declspec(dllexport) void msvcp_sb_a_init0(MsvcStreambufA* sb)
{
    if (!sb)
    {
        return;
    }
    sb->gfirst = (char*)0;
    sb->pfirst = (char*)0;
    sb->gnext = (char*)0;
    sb->pnext = (char*)0;
    sb->gcount = 0;
    sb->pcount = 0;
    sb->igfirst = &sb->gfirst;
    sb->ipfirst = &sb->pfirst;
    sb->ignext = &sb->gnext;
    sb->ipnext = &sb->pnext;
    sb->igcount = &sb->gcount;
    sb->ipcount = &sb->pcount;
    sb->plocale = &g_msvcp_static_locale;
}

__declspec(dllexport) void msvcp_sb_a_init6(MsvcStreambufA* sb, char** gf, char** gn, int* gc, char** pf, char** pn,
                                            int* pc)
{
    if (!sb)
    {
        return;
    }
    sb->igfirst = gf ? gf : &sb->gfirst;
    sb->ignext = gn ? gn : &sb->gnext;
    sb->igcount = gc ? gc : &sb->gcount;
    sb->ipfirst = pf ? pf : &sb->pfirst;
    sb->ipnext = pn ? pn : &sb->pnext;
    sb->ipcount = pc ? pc : &sb->pcount;
    sb->plocale = &g_msvcp_static_locale;
}

__declspec(dllexport) MsvcStreambufA* msvcp_sb_a_ctor(MsvcStreambufA* sb)
{
    if (!sb)
    {
        return (MsvcStreambufA*)0;
    }
    sb->vtbl = g_msvcp_sb_vtbl;
    msvcp_sb_a_init0(sb);
    return sb;
}

__declspec(dllexport) char* msvcp_sb_a_eback(MsvcStreambufA* sb)
{
    if (!sb)
    {
        return (char*)0;
    }
    msvcp_sb_a_ensure_ptrs(sb);
    return *sb->igfirst;
}
__declspec(dllexport) char* msvcp_sb_a_gptr(MsvcStreambufA* sb)
{
    if (!sb)
    {
        return (char*)0;
    }
    msvcp_sb_a_ensure_ptrs(sb);
    return *sb->ignext;
}
__declspec(dllexport) char* msvcp_sb_a_egptr(MsvcStreambufA* sb)
{
    if (!sb)
    {
        return (char*)0;
    }
    msvcp_sb_a_ensure_ptrs(sb);
    return *sb->ignext ? (*sb->ignext + *sb->igcount) : (char*)0;
}
__declspec(dllexport) char* msvcp_sb_a_pbase(MsvcStreambufA* sb)
{
    if (!sb)
    {
        return (char*)0;
    }
    msvcp_sb_a_ensure_ptrs(sb);
    return *sb->ipfirst;
}
__declspec(dllexport) char* msvcp_sb_a_pptr(MsvcStreambufA* sb)
{
    if (!sb)
    {
        return (char*)0;
    }
    msvcp_sb_a_ensure_ptrs(sb);
    return *sb->ipnext;
}
__declspec(dllexport) char* msvcp_sb_a_epptr(MsvcStreambufA* sb)
{
    if (!sb)
    {
        return (char*)0;
    }
    msvcp_sb_a_ensure_ptrs(sb);
    return *sb->ipnext ? (*sb->ipnext + *sb->ipcount) : (char*)0;
}
__declspec(dllexport) long long msvcp_sb_a_gnavail(MsvcStreambufA* sb)
{
    if (!sb)
    {
        return 0;
    }
    msvcp_sb_a_ensure_ptrs(sb);
    return *sb->ignext ? (long long)*sb->igcount : 0;
}
__declspec(dllexport) long long msvcp_sb_a_pnavail(MsvcStreambufA* sb)
{
    if (!sb)
    {
        return 0;
    }
    msvcp_sb_a_ensure_ptrs(sb);
    return *sb->ipnext ? (long long)*sb->ipcount : 0;
}
__declspec(dllexport) void msvcp_sb_a_gbump(MsvcStreambufA* sb, int off)
{
    if (!sb)
    {
        return;
    }
    msvcp_sb_a_ensure_ptrs(sb);
    *sb->igcount -= off;
    *sb->ignext += off;
}
__declspec(dllexport) void msvcp_sb_a_pbump(MsvcStreambufA* sb, int off)
{
    if (!sb)
    {
        return;
    }
    msvcp_sb_a_ensure_ptrs(sb);
    *sb->ipcount -= off;
    *sb->ipnext += off;
}
__declspec(dllexport) char* msvcp_sb_a_gninc(MsvcStreambufA* sb)
{
    if (!sb)
    {
        return (char*)0;
    }
    msvcp_sb_a_ensure_ptrs(sb);
    --(*sb->igcount);
    return (*sb->ignext)++;
}
__declspec(dllexport) char* msvcp_sb_a_gndec(MsvcStreambufA* sb)
{
    if (!sb)
    {
        return (char*)0;
    }
    msvcp_sb_a_ensure_ptrs(sb);
    ++(*sb->igcount);
    return --(*sb->ignext);
}
__declspec(dllexport) char* msvcp_sb_a_pninc(MsvcStreambufA* sb)
{
    if (!sb)
    {
        return (char*)0;
    }
    msvcp_sb_a_ensure_ptrs(sb);
    --(*sb->ipcount);
    return (*sb->ipnext)++;
}
__declspec(dllexport) void msvcp_sb_a_setg(MsvcStreambufA* sb, char* first, char* next, char* last)
{
    if (!sb)
    {
        return;
    }
    msvcp_sb_a_ensure_ptrs(sb);
    *sb->igfirst = first;
    *sb->ignext = next;
    *sb->igcount = (int)(last - next);
}
__declspec(dllexport) void msvcp_sb_a_setp2(MsvcStreambufA* sb, char* first, char* last)
{
    if (!sb)
    {
        return;
    }
    msvcp_sb_a_ensure_ptrs(sb);
    *sb->ipfirst = first;
    *sb->ipnext = first;
    *sb->ipcount = (int)(last - first);
}
__declspec(dllexport) void msvcp_sb_a_setp3(MsvcStreambufA* sb, char* first, char* next, char* last)
{
    if (!sb)
    {
        return;
    }
    msvcp_sb_a_ensure_ptrs(sb);
    *sb->ipfirst = first;
    *sb->ipnext = next;
    *sb->ipcount = (int)(last - next);
}

typedef int (*MsvcSbOverflowFn)(MsvcStreambufA*, int);
typedef int (*MsvcSbUnderflowFn)(MsvcStreambufA*);
typedef long long (*MsvcSbXsputnFn)(MsvcStreambufA*, const char*, long long);
typedef long long (*MsvcSbXsgetnFn)(MsvcStreambufA*, char*, long long);

__declspec(dllexport) int msvcp_sb_a_sputc(MsvcStreambufA* sb, char ch)
{
    if (!sb)
    {
        return -1;
    }
    msvcp_sb_a_ensure_ptrs(sb);
    if (*sb->ipnext && *sb->ipcount > 0)
    {
        --(*sb->ipcount);
        *(*sb->ipnext)++ = ch;
        return (int)(unsigned char)ch;
    }
    if (sb->vtbl && sb->vtbl[3])
    {
        return ((MsvcSbOverflowFn)sb->vtbl[3])(sb, (int)(unsigned char)ch);
    }
    return -1;
}

__declspec(dllexport) long long msvcp_sb_a_xsputn(MsvcStreambufA* sb, const char* ptr, long long count)
{
    if (!sb || !ptr || count <= 0)
    {
        return 0;
    }
    msvcp_sb_a_ensure_ptrs(sb);
    long long written = 0;
    while (written < count)
    {
        if (*sb->ipnext && *sb->ipcount > 0)
        {
            long long avail = (long long)*sb->ipcount;
            long long chunk = (count - written < avail) ? (count - written) : avail;
            char* dst = *sb->ipnext;
            for (long long i = 0; i < chunk; ++i)
            {
                dst[i] = ptr[written + i];
            }
            *sb->ipnext += chunk;
            *sb->ipcount -= (int)chunk;
            written += chunk;
        }
        else if (sb->vtbl && sb->vtbl[3])
        {
            if (((MsvcSbOverflowFn)sb->vtbl[3])(sb, (int)(unsigned char)ptr[written]) == -1)
            {
                break;
            }
            ++written;
        }
        else
        {
            break;
        }
    }
    return written;
}

__declspec(dllexport) long long msvcp_sb_a_sputn(MsvcStreambufA* sb, const char* ptr, long long count)
{
    if (!sb || !ptr || count <= 0)
    {
        return 0;
    }
    if (sb->vtbl && sb->vtbl[9] && sb->vtbl[9] != (void*)msvcp_sb_a_xsputn)
    {
        return ((MsvcSbXsputnFn)sb->vtbl[9])(sb, ptr, count);
    }
    return msvcp_sb_a_xsputn(sb, ptr, count);
}

__declspec(dllexport) int msvcp_sb_a_sgetc(MsvcStreambufA* sb)
{
    if (!sb)
    {
        return -1;
    }
    msvcp_sb_a_ensure_ptrs(sb);
    if (*sb->ignext && *sb->igcount > 0)
    {
        return (int)(unsigned char)(*(*sb->ignext));
    }
    if (sb->vtbl && sb->vtbl[6])
    {
        return ((MsvcSbUnderflowFn)sb->vtbl[6])(sb);
    }
    return -1;
}

__declspec(dllexport) int msvcp_sb_a_uflow(MsvcStreambufA* sb)
{
    if (!sb)
    {
        return -1;
    }
    int c = msvcp_sb_a_sgetc(sb);
    if (c == -1)
    {
        return -1;
    }
    if (*sb->ignext && *sb->igcount > 0)
    {
        --(*sb->igcount);
        ++(*sb->ignext);
    }
    return c;
}

__declspec(dllexport) int msvcp_sb_a_sbumpc(MsvcStreambufA* sb)
{
    if (!sb)
    {
        return -1;
    }
    msvcp_sb_a_ensure_ptrs(sb);
    if (*sb->ignext && *sb->igcount > 0)
    {
        --(*sb->igcount);
        return (int)(unsigned char)(*(*sb->ignext)++);
    }
    if (sb->vtbl && sb->vtbl[7])
    {
        return ((MsvcSbUnderflowFn)sb->vtbl[7])(sb);
    }
    return -1;
}

__declspec(dllexport) int msvcp_sb_a_snextc(MsvcStreambufA* sb)
{
    if (msvcp_sb_a_sbumpc(sb) == -1)
    {
        return -1;
    }
    return msvcp_sb_a_sgetc(sb);
}

__declspec(dllexport) long long msvcp_sb_a_xsgetn(MsvcStreambufA* sb, char* dst, long long count)
{
    if (!sb || !dst || count <= 0)
    {
        return 0;
    }
    msvcp_sb_a_ensure_ptrs(sb);
    long long got = 0;
    while (got < count)
    {
        if (*sb->ignext && *sb->igcount > 0)
        {
            long long avail = (long long)*sb->igcount;
            long long chunk = (count - got < avail) ? (count - got) : avail;
            const char* src = *sb->ignext;
            for (long long i = 0; i < chunk; ++i)
            {
                dst[got + i] = src[i];
            }
            *sb->ignext += chunk;
            *sb->igcount -= (int)chunk;
            got += chunk;
        }
        else
        {
            int c = msvcp_sb_a_sbumpc(sb);
            if (c == -1)
            {
                break;
            }
            dst[got++] = (char)c;
        }
    }
    return got;
}

static long long msvcp_sb_a_sgetn_virt(MsvcStreambufA* sb, char* dst, long long count)
{
    if (!sb || !dst || count <= 0)
    {
        return 0;
    }
    if (sb->vtbl && sb->vtbl[8] && sb->vtbl[8] != (void*)msvcp_sb_a_xsgetn)
    {
        return ((MsvcSbXsgetnFn)sb->vtbl[8])(sb, dst, count);
    }
    return msvcp_sb_a_xsgetn(sb, dst, count);
}

/* --- std::cin / std::clog -------------------------------------------------
 * cin reads the process's kernel stdin ring (SYS_STDIN_READ, the same source
 * kernel32's ReadFile/ReadConsole drain) through a 256-byte get area; the
 * extractors above consume it via streambuf::underflow (vtable slot 6). No echo
 * handling: the kernel's line discipline owns echo. std::getline(istream&, string&)
 * is an inline template in MSVC's headers that this DLL does not need to export. */
// GAP: narrow cin only (no wcin) - add the wide streams with the locale work.
static char g_msvcp_stdin_buf[256];

static int msvcp_stdin_underflow(MsvcStreambufA* sb)
{
    if (sb->gnext && sb->gcount > 0)
    {
        return (int)(unsigned char)*sb->gnext;
    }
    long long n;
    __asm__ volatile("int $0x80"
                     : "=a"(n)
                     : "a"((long long)171) /* SYS_STDIN_READ */, "D"((long long)g_msvcp_stdin_buf),
                       "S"((long long)sizeof(g_msvcp_stdin_buf))
                     : "memory");
    if (n <= 0)
    {
        return -1;
    }
    sb->gfirst = g_msvcp_stdin_buf;
    sb->gnext = g_msvcp_stdin_buf;
    sb->gcount = (int)n;
    return (int)(unsigned char)g_msvcp_stdin_buf[0];
}

static void* const g_msvcp_stdin_sb_vtbl[16] = {
    (void*)msvcp_void_nop,            /* [0] dtor */
    (void*)msvcp_void_nop,            /* [1] _Lock */
    (void*)msvcp_void_nop,            /* [2] _Unlock */
    (void*)msvcp_sb_a_base_overflow,  /* [3] overflow */
    (void*)msvcp_sb_a_base_pbackfail, /* [4] pbackfail */
    (void*)msvcp_return_zero,         /* [5] showmanyc */
    (void*)msvcp_stdin_underflow,     /* [6] underflow */
    (void*)msvcp_sb_a_uflow,          /* [7] uflow */
    (void*)msvcp_sb_a_xsgetn,         /* [8] xsgetn */
    (void*)msvcp_sb_a_base_xsputn,    /* [9] xsputn */
    (void*)msvcp_sb_a_base_seekoff,   /* [10] seekoff */
    (void*)msvcp_sb_a_base_seekpos,   /* [11] seekpos */
    (void*)msvcp_return_this,         /* [12] setbuf */
    (void*)msvcp_return_zero,         /* [13] sync */
    (void*)msvcp_void_nop,            /* [14] imbue */
    (void*)msvcp_void_nop,
};

static MsvcStreambufA g_msvcp_stdin_sb = {
    g_msvcp_stdin_sb_vtbl,
    (char*)0,
    (char*)0,
    &g_msvcp_stdin_sb.gfirst,
    &g_msvcp_stdin_sb.pfirst,
    (char*)0,
    (char*)0,
    &g_msvcp_stdin_sb.gnext,
    &g_msvcp_stdin_sb.pnext,
    0,
    0,
    &g_msvcp_stdin_sb.gcount,
    &g_msvcp_stdin_sb.pcount,
    (void*)&g_msvcp_static_locale,
};

__declspec(dllexport) MsvcStdStreamObj g_msvcp_cin = {g_msvcp_ostream_vbtable,
                                                      (void*)0,
                                                      {(void* const*)0,
                                                       0,
                                                       0,
                                                       0,
                                                       0x201, /* skipws | dec */
                                                       0,
                                                       6,
                                                       0,
                                                       (void*)0,
                                                       (void*)0,
                                                       &g_msvcp_static_locale,
                                                       &g_msvcp_stdin_sb,
                                                       &g_msvcp_cout, /* cin.tie() == &cout */
                                                       ' ',
                                                       {0, 0, 0}},
                                                      {0}};

__declspec(dllexport) MsvcStdStreamObj g_msvcp_clog = {g_msvcp_ostream_vbtable,
                                                       (void*)0,
                                                       {(void* const*)0,
                                                        0,
                                                        0,
                                                        0,
                                                        0,
                                                        0,
                                                        6,
                                                        0,
                                                        (void*)0,
                                                        (void*)0,
                                                        &g_msvcp_static_locale,
                                                        &g_msvcp_stdout_sb,
                                                        (void*)0,
                                                        ' ',
                                                        {0, 0, 0}},
                                                       {0}};

static void* const g_msvcp_sb_vtbl[16] = {
    (void*)msvcp_void_nop,            /* [0] dtor */
    (void*)msvcp_void_nop,            /* [1] _Lock */
    (void*)msvcp_void_nop,            /* [2] _Unlock */
    (void*)msvcp_sb_a_base_overflow,  /* [3] overflow */
    (void*)msvcp_sb_a_base_pbackfail, /* [4] pbackfail */
    (void*)msvcp_return_zero,         /* [5] showmanyc */
    (void*)msvcp_sb_a_base_underflow, /* [6] underflow */
    (void*)msvcp_sb_a_uflow,          /* [7] uflow */
    (void*)msvcp_sb_a_xsgetn,         /* [8] xsgetn */
    (void*)msvcp_sb_a_xsputn,         /* [9] xsputn */
    (void*)msvcp_sb_a_base_seekoff,   /* [10] seekoff */
    (void*)msvcp_sb_a_base_seekpos,   /* [11] seekpos */
    (void*)msvcp_return_this,         /* [12] setbuf */
    (void*)msvcp_return_zero,         /* [13] sync */
    (void*)msvcp_void_nop,            /* [14] imbue */
    (void*)msvcp_void_nop,
};

/* Wide streambuf<wchar_t> helpers */
__declspec(dllexport) void msvcp_sb_w_init0(MsvcStreambufW* sb)
{
    if (!sb)
    {
        return;
    }
    sb->gfirst = (unsigned short*)0;
    sb->pfirst = (unsigned short*)0;
    sb->gnext = (unsigned short*)0;
    sb->pnext = (unsigned short*)0;
    sb->gcount = 0;
    sb->pcount = 0;
    sb->igfirst = &sb->gfirst;
    sb->ipfirst = &sb->pfirst;
    sb->ignext = &sb->gnext;
    sb->ipnext = &sb->pnext;
    sb->igcount = &sb->gcount;
    sb->ipcount = &sb->pcount;
    sb->plocale = &g_msvcp_static_locale;
}

__declspec(dllexport) MsvcStreambufW* msvcp_sb_w_ctor(MsvcStreambufW* sb)
{
    if (!sb)
    {
        return (MsvcStreambufW*)0;
    }
    sb->vtbl = g_msvcp_sb_vtbl;
    msvcp_sb_w_init0(sb);
    return sb;
}

typedef unsigned short (*MsvcSbWOverflowFn)(MsvcStreambufW*, unsigned short);
typedef long long (*MsvcSbWXsputnFn)(MsvcStreambufW*, const unsigned short*, long long);

__declspec(dllexport) unsigned short msvcp_sb_w_sputc(MsvcStreambufW* sb, unsigned short ch)
{
    if (!sb)
    {
        return 0xFFFFu;
    }
    if (!sb->ipnext)
    {
        msvcp_sb_w_init0(sb);
    }
    if (*sb->ipnext && *sb->ipcount > 0)
    {
        --(*sb->ipcount);
        *(*sb->ipnext)++ = ch;
        return ch;
    }
    if (sb->vtbl && sb->vtbl[3])
    {
        return ((MsvcSbWOverflowFn)sb->vtbl[3])(sb, ch);
    }
    return 0xFFFFu;
}

__declspec(dllexport) long long msvcp_sb_w_xsputn(MsvcStreambufW* sb, const unsigned short* ptr, long long count)
{
    if (!sb || !ptr || count <= 0)
    {
        return 0;
    }
    long long written = 0;
    for (long long i = 0; i < count; ++i)
    {
        if (msvcp_sb_w_sputc(sb, ptr[i]) == 0xFFFFu)
        {
            break;
        }
        ++written;
    }
    return written;
}

__declspec(dllexport) long long msvcp_sb_w_sputn(MsvcStreambufW* sb, const unsigned short* ptr, long long count)
{
    if (!sb || !ptr || count <= 0)
    {
        return 0;
    }
    if (sb->vtbl && sb->vtbl[9] && sb->vtbl[9] != (void*)msvcp_sb_w_xsputn)
    {
        return ((MsvcSbWXsputnFn)sb->vtbl[9])(sb, ptr, count);
    }
    return msvcp_sb_w_xsputn(sb, ptr, count);
}

/* --- ios_base / basic_ios / basic_ostream / basic_istream / basic_iostream --- */

__declspec(dllexport) MsvcBasicIos* msvcp_ios_ctor(MsvcBasicIos* ios)
{
    if (!ios)
    {
        return (MsvcBasicIos*)0;
    }
    ios->stdstr = 0;
    ios->mystate = 0;
    ios->except_mask = 0;
    ios->fmtfl = 0x201; /* skipws | dec */
    ios->prec = 6;
    ios->wide = 0;
    ios->arr = (void*)0;
    ios->calls = (void*)0;
    ios->ploc = &g_msvcp_static_locale;
    ios->mystrbuf = (void*)0;
    ios->tiestr = (void*)0;
    ios->fillch = ' ';
    return ios;
}

static void msvcp_is_set_chcount(void* self, long long count)
{
    if (!self)
    {
        return;
    }
    const int* vb = *(const int* const*)self;
    if (vb && vb[1] >= 16 && vb[1] <= 4096)
    {
        *(long long*)((char*)self + 8) = count;
    }
}

__declspec(dllexport) void* msvcp_stream_ctor_sb(void* self, void* sb)
{
    msvcp_is_set_chcount(self, 0);
    MsvcBasicIos* ios = msvcp_ios_from_stream(self);
    if (ios)
    {
        msvcp_ios_ctor(ios);
        ios->mystrbuf = sb;
        ios->mystate = sb ? 0 : 4;
    }
    return self;
}

__declspec(dllexport) void* msvcp_ios_rdbuf(MsvcBasicIos* ios)
{
    return ios ? ios->mystrbuf : (void*)0;
}
__declspec(dllexport) void* msvcp_ios_tie(MsvcBasicIos* ios)
{
    return ios ? ios->tiestr : (void*)0;
}
__declspec(dllexport) char msvcp_ios_fill(MsvcBasicIos* ios)
{
    return ios ? (char)ios->fillch : ' ';
}
__declspec(dllexport) int msvcp_ios_flags(MsvcBasicIos* ios)
{
    return ios ? ios->fmtfl : 0;
}
__declspec(dllexport) int msvcp_ios_flags_set(MsvcBasicIos* ios, int nf)
{
    if (!ios)
    {
        return 0;
    }
    int old = ios->fmtfl;
    ios->fmtfl = nf & 0xFFFF;
    return old;
}
__declspec(dllexport) int msvcp_ios_setf1(MsvcBasicIos* ios, int nf)
{
    if (!ios)
    {
        return 0;
    }
    int old = ios->fmtfl;
    ios->fmtfl |= (nf & 0xFFFF);
    return old;
}
__declspec(dllexport) int msvcp_ios_setf2(MsvcBasicIos* ios, int nf, int mask)
{
    if (!ios)
    {
        return 0;
    }
    int old = ios->fmtfl;
    ios->fmtfl = (old & ~mask) | (nf & mask & 0xFFFF);
    return old;
}
__declspec(dllexport) void msvcp_ios_unsetf(MsvcBasicIos* ios, int mask)
{
    if (ios)
    {
        ios->fmtfl &= ~mask;
    }
}
__declspec(dllexport) long long msvcp_ios_width_get(MsvcBasicIos* ios)
{
    return ios ? ios->wide : 0;
}
__declspec(dllexport) long long msvcp_ios_width_set(MsvcBasicIos* ios, long long nw)
{
    if (!ios)
    {
        return 0;
    }
    long long old = ios->wide;
    ios->wide = nw;
    return old;
}
__declspec(dllexport) long long msvcp_ios_prec_set(MsvcBasicIos* ios, long long np)
{
    if (!ios)
    {
        return 6;
    }
    long long old = ios->prec;
    ios->prec = np;
    return old;
}
__declspec(dllexport) void msvcp_ios_clear(MsvcBasicIos* ios, int state, unsigned char reraise)
{
    (void)reraise;
    if (!ios)
    {
        return;
    }
    ios->mystate = state | (ios->mystrbuf ? 0 : 4);
}
__declspec(dllexport) void msvcp_ios_setstate(MsvcBasicIos* ios, int state, unsigned char reraise)
{
    (void)reraise;
    if (!ios)
    {
        return;
    }
    ios->mystate |= state;
}
__declspec(dllexport) unsigned char msvcp_ios_good(MsvcBasicIos* ios)
{
    return (ios && ios->mystate == 0) ? 1 : 0;
}
__declspec(dllexport) unsigned char msvcp_ios_eof(MsvcBasicIos* ios)
{
    return (ios && (ios->mystate & 1) != 0) ? 1 : 0;
}
__declspec(dllexport) unsigned char msvcp_ios_fail(MsvcBasicIos* ios)
{
    return (!ios || (ios->mystate & 6) != 0) ? 1 : 0;
}
__declspec(dllexport) unsigned char msvcp_ios_bool(MsvcBasicIos* ios)
{
    return msvcp_ios_fail(ios) ? 0 : 1;
}

static void msvcp_os_emit_str(void* os_this, const char* s, long long n)
{
    MsvcBasicIos* ios = msvcp_ios_from_stream(os_this);
    if (!ios || !ios->mystrbuf)
    {
        return;
    }
    MsvcStreambufA* sb = (MsvcStreambufA*)ios->mystrbuf;
    long long w = ios->wide;
    ios->wide = 0;
    char fill = (char)(ios->fillch ? ios->fillch : ' ');
    while (w > n)
    {
        msvcp_sb_a_sputc(sb, fill);
        --w;
    }
    if (n > 0)
    {
        msvcp_sb_a_sputn(sb, s, n);
    }
}

static void msvcp_os_emit_u64(void* os_this, unsigned long long v, int neg)
{
    char tmp[32];
    int n = 0;
    if (v == 0)
    {
        tmp[n++] = '0';
    }
    else
    {
        while (v)
        {
            tmp[n++] = (char)('0' + (v % 10ULL));
            v /= 10ULL;
        }
    }
    char out[32];
    int k = 0;
    if (neg)
    {
        out[k++] = '-';
    }
    for (int i = n - 1; i >= 0; --i)
    {
        out[k++] = tmp[i];
    }
    msvcp_os_emit_str(os_this, out, k);
}

__declspec(dllexport) void* msvcp_os_write(void* self, const char* s, long long n)
{
    msvcp_os_emit_str(self, s, n);
    return self;
}
__declspec(dllexport) void* msvcp_os_put(void* self, char c)
{
    msvcp_os_emit_str(self, &c, 1);
    return self;
}
__declspec(dllexport) void* msvcp_os_ins_u16(void* self, unsigned short v)
{
    msvcp_os_emit_u64(self, v, 0);
    return self;
}
__declspec(dllexport) void* msvcp_os_ins_i32(void* self, int v)
{
    if (v < 0)
    {
        msvcp_os_emit_u64(self, (unsigned long long)(-(long long)v), 1);
    }
    else
    {
        msvcp_os_emit_u64(self, (unsigned long long)v, 0);
    }
    return self;
}
__declspec(dllexport) void* msvcp_os_ins_u32(void* self, unsigned int v)
{
    msvcp_os_emit_u64(self, v, 0);
    return self;
}
__declspec(dllexport) void* msvcp_os_ins_i64(void* self, long long v)
{
    if (v < 0)
    {
        msvcp_os_emit_u64(self, (unsigned long long)(0ULL - (unsigned long long)v), 1);
    }
    else
    {
        msvcp_os_emit_u64(self, (unsigned long long)v, 0);
    }
    return self;
}
__declspec(dllexport) void* msvcp_os_ins_u64(void* self, unsigned long long v)
{
    msvcp_os_emit_u64(self, v, 0);
    return self;
}
// GAP: fixed-point with up to 4 decimals (trailing zeros trimmed), not the default 6-significant-digit %g;
// setprecision is stored but ignored; no scientific format. NaN prints "nan"; inf and any finite |v| >= 2^64
// print "inf" / "-inf" (the integer conversion below is undefined beyond that range); a negative value that rounds
// to zero, including -0.0, prints "-0" as printf does - revisit with a real formatter.
__declspec(dllexport) void* msvcp_os_ins_f64(void* self, double v)
{
    if (v != v)
    {
        msvcp_os_emit_str(self, "nan", 3);
        return self;
    }
    if (v >= 18446744073709551616.0 || v <= -18446744073709551616.0)
    {
        if (v < 0.0)
        {
            msvcp_os_emit_str(self, "-inf", 4);
        }
        else
        {
            msvcp_os_emit_str(self, "inf", 3);
        }
        return self;
    }
    int neg = 0;
    if (__builtin_signbit(v)) /* catches -0.0, which compares equal to 0.0 */
    {
        neg = 1;
        v = -v;
    }
    unsigned long long whole = (unsigned long long)v;
    double frac = v - (double)whole;
    unsigned long long f4 = (unsigned long long)(frac * 10000.0 + 0.5);
    if (f4 >= 10000ULL)
    {
        ++whole;
        f4 -= 10000ULL;
    }
    char out[48];
    int k = 0;
    if (neg)
    {
        out[k++] = '-';
    }
    char tmp[24];
    int n = 0;
    if (whole == 0)
    {
        tmp[n++] = '0';
    }
    else
    {
        while (whole)
        {
            tmp[n++] = (char)('0' + (whole % 10ULL));
            whole /= 10ULL;
        }
    }
    for (int i = n - 1; i >= 0; --i)
    {
        out[k++] = tmp[i];
    }
    if (f4 > 0)
    {
        out[k++] = '.';
        out[k++] = (char)('0' + ((f4 / 1000ULL) % 10ULL));
        out[k++] = (char)('0' + ((f4 / 100ULL) % 10ULL));
        out[k++] = (char)('0' + ((f4 / 10ULL) % 10ULL));
        out[k++] = (char)('0' + (f4 % 10ULL));
        while (k > 0 && out[k - 1] == '0')
        {
            --k;
        }
    }
    msvcp_os_emit_str(self, out, k);
    return self;
}
__declspec(dllexport) void* msvcp_os_ins_f32(void* self, float v)
{
    return msvcp_os_ins_f64(self, (double)v);
}
__declspec(dllexport) void* msvcp_os_ins_manip_os(void* self, void* (*fn)(void*))
{
    return fn ? fn(self) : self;
}
__declspec(dllexport) void* msvcp_os_ins_manip_ios(void* self, void* (*fn)(void*))
{
    MsvcBasicIos* ios = msvcp_ios_from_stream(self);
    if (fn && ios)
    {
        (void)fn(ios);
    }
    return self;
}
__declspec(dllexport) void* msvcp_os_ins_sb(void* self, MsvcStreambufA* src)
{
    MsvcBasicIos* ios = msvcp_ios_from_stream(self);
    if (!ios || !ios->mystrbuf || !src)
    {
        return self;
    }
    MsvcStreambufA* dst = (MsvcStreambufA*)ios->mystrbuf;
    for (;;)
    {
        int c = msvcp_sb_a_sbumpc(src);
        if (c == -1)
        {
            break;
        }
        if (msvcp_sb_a_sputc(dst, (char)c) == -1)
        {
            break;
        }
    }
    return self;
}

/* Wide ostream inserters */
static void msvcp_wos_emit_u64(void* self, unsigned long long v)
{
    MsvcBasicIos* ios = msvcp_ios_from_stream(self);
    if (!ios || !ios->mystrbuf)
    {
        return;
    }
    MsvcStreambufW* sb = (MsvcStreambufW*)ios->mystrbuf;
    unsigned short tmp[24];
    int n = 0;
    if (v == 0)
    {
        tmp[n++] = '0';
    }
    else
    {
        while (v)
        {
            tmp[n++] = (unsigned short)('0' + (v % 10ULL));
            v /= 10ULL;
        }
    }
    for (int i = n - 1; i >= 0; --i)
    {
        msvcp_sb_w_sputc(sb, tmp[i]);
    }
}
__declspec(dllexport) void* msvcp_wos_ins_u32(void* self, unsigned int v)
{
    msvcp_wos_emit_u64(self, v);
    return self;
}
__declspec(dllexport) void* msvcp_wos_ins_u64(void* self, unsigned long long v)
{
    msvcp_wos_emit_u64(self, v);
    return self;
}

/* basic_istream real helpers (so while (iss >> x) & std::getline terminate cleanly!) */
static int msvcp_is_space(int c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

__declspec(dllexport) unsigned char msvcp_is_ipfx(void* self, unsigned char noskip)
{
    MsvcBasicIos* ios = msvcp_ios_from_stream(self);
    if (!ios || ios->mystate != 0 || !ios->mystrbuf)
    {
        return 0;
    }
    if (!noskip && (ios->fmtfl & 0x1 /* skipws */))
    {
        MsvcStreambufA* sb = (MsvcStreambufA*)ios->mystrbuf;
        for (;;)
        {
            int c = msvcp_sb_a_sgetc(sb);
            if (c == -1)
            {
                ios->mystate |= 1; /* eofbit */
                break;
            }
            if (!msvcp_is_space(c))
            {
                break;
            }
            (void)msvcp_sb_a_sbumpc(sb);
        }
    }
    return (ios->mystate == 0) ? 1 : 0;
}

__declspec(dllexport) int msvcp_is_peek(void* self)
{
    msvcp_is_set_chcount(self, 0);
    MsvcBasicIos* ios = msvcp_ios_from_stream(self);
    if (!ios || !ios->mystrbuf || (ios->mystate & 6))
    {
        return -1;
    }
    int c = msvcp_sb_a_sgetc((MsvcStreambufA*)ios->mystrbuf);
    if (c == -1)
    {
        ios->mystate |= 1;
    }
    return c;
}

__declspec(dllexport) void* msvcp_is_read(void* self, char* dst, long long n)
{
    msvcp_is_set_chcount(self, 0);
    MsvcBasicIos* ios = msvcp_ios_from_stream(self);
    if (!ios || !ios->mystrbuf)
    {
        if (ios)
        {
            ios->mystate |= 2; /* failbit */
        }
        return self;
    }
    if (ios->mystate != 0)
    {
        ios->mystate |= 2; /* failbit */
        return self;
    }
    if (n <= 0)
    {
        return self;
    }
    long long got = msvcp_sb_a_sgetn_virt((MsvcStreambufA*)ios->mystrbuf, dst, n);
    msvcp_is_set_chcount(self, got);
    if (got < n)
    {
        ios->mystate |= 3; /* eofbit | failbit */
    }
    return self;
}

/* Shared numeric scanners behind operator>>(int&/unsigned&/long long&/
 * unsigned long long&/float&/double&). Scanner result: -1 the sentry failed (destination untouched), 0 no digit
 * was read or syntax failed (failbit set, destination becomes 0 as MSVC's num_get stores), 1 digits read.
 * Integer scanner honours ios_base::basefield (dec=0x200, oct=0x400, hex=0x800, 0=auto 0x/0/dec) and clamps
 * overflow to the type limit with failbit. Floating-point scanner supports decimal mantissa, fraction, and
 * e/E exponent with correctly rounded IEEE-754 binary64/binary32 conversion (Clinger fast exact path + exact
 * BigInt fallback, zero double-rounding on float), +/-HUGE_VAL on overflow and +/-0.0 on underflow (both
 * setting failbit). eofbit is set when input ends right after the number. */
// GAP: locale digit grouping (numpunct thousands separators) is not parsed in integer or floating-point extraction.
static int msvcp_digit_val(int c, int base)
{
    int d = -1;
    if (c >= '0' && c <= '9')
    {
        d = c - '0';
    }
    else if (c >= 'a' && c <= 'f')
    {
        d = 10 + (c - 'a');
    }
    else if (c >= 'A' && c <= 'F')
    {
        d = 10 + (c - 'A');
    }
    return (d >= 0 && d < base) ? d : -1;
}

static int msvcp_is_scan_integer(void* self, int* neg_out, unsigned long long* mag_out, int* ovf_out)
{
    MsvcBasicIos* ios = msvcp_ios_from_stream(self);
    if (!msvcp_is_ipfx(self, 0))
    {
        if (ios)
        {
            ios->mystate |= 2;
        }
        return -1;
    }
    MsvcStreambufA* sb = (MsvcStreambufA*)ios->mystrbuf;
    int c = msvcp_sb_a_sgetc(sb);
    int neg = 0;
    if (c == '-' || c == '+')
    {
        neg = (c == '-');
        (void)msvcp_sb_a_sbumpc(sb);
        c = msvcp_sb_a_sgetc(sb);
    }
    const int basefield = ios->fmtfl & 0x0E00;
    int base = 10;
    if (basefield == 0x0400)
    {
        base = 8;
    }
    else if (basefield == 0x0800)
    {
        base = 16;
    }
    else if (basefield == 0)
    {
        base = 0; /* auto-detect: 0x/0X -> 16, leading 0 -> 8, else 10 */
    }
    int any = 0;
    int ovf = 0;
    unsigned long long v = 0;
    if ((base == 16 || base == 0) && c == '0')
    {
        (void)msvcp_sb_a_sbumpc(sb);
        c = msvcp_sb_a_sgetc(sb);
        if (c == 'x' || c == 'X')
        {
            (void)msvcp_sb_a_sbumpc(sb);
            c = msvcp_sb_a_sgetc(sb);
            base = 16;
        }
        else
        {
            any = 1;
            if (base == 0)
            {
                base = 8;
            }
        }
    }
    else if (base == 0)
    {
        base = 10;
    }
    for (;;)
    {
        const int d = msvcp_digit_val(c, base);
        if (d < 0)
        {
            break;
        }
        const unsigned long long digit = (unsigned long long)d;
        const unsigned long long b = (unsigned long long)base;
        if (v > (0xFFFFFFFFFFFFFFFFULL - digit) / b)
        {
            ovf = 1;
        }
        else
        {
            v = v * b + digit;
        }
        any = 1;
        (void)msvcp_sb_a_sbumpc(sb);
        c = msvcp_sb_a_sgetc(sb);
    }
    if (c == -1)
    {
        ios->mystate |= 1;
    }
    if (!any)
    {
        ios->mystate |= 2;
        return 0;
    }
    *neg_out = neg;
    *mag_out = v;
    *ovf_out = ovf;
    return 1;
}

/* Correctly rounded IEEE-754 decimal-to-binary converter (binary64 & binary32).
 *
 * Fast path (Clinger's theorem): <= 15 significant digits and |dec_exp| <= 22
 * for double (<= 7 digits, |dec_exp| <= 10 for float) uses one exact IEEE-754
 * multiply or divide.
 *
 * Exact fallback: arbitrary-precision unsigned BigInt (144 x 32-bit limbs =
 * 4608 bits, covering all representable binary64 values with up to 800 stored
 * significant digits + 1 sticky '5' digit) computes the exact quotient and
 * remainder for round-to-nearest-even without double-rounding. */

#define MSVCP_FP_MAX_DIGITS 800
#define MSVCP_BIGINT_LIMBS 144
/* Worst-case BigInt bit-length across all clamped inputs (<= 800 stored digits
 * + 1 sticky '5', leading_exp10 in [-325, 310]): num <= 801*log2(10) (~2661 b),
 * den <= 1125*log2(5) + 51 (~2664 b), shifted <= den << 53 (~2717 b), well
 * below 144 * 32 = 4608 bits so msvcp_bi_mul_add_u32 can never overflow limbs. */
_Static_assert(MSVCP_BIGINT_LIMBS * 32 >= 2800, "MSVCP_BIGINT_LIMBS must exceed worst-case ~2717-bit decimal bound");

typedef struct
{
    unsigned int limbs[MSVCP_BIGINT_LIMBS];
    int len;
} MsvcpBigInt;

static void msvcp_bi_zero(MsvcpBigInt* a)
{
    a->len = 0;
}

static void msvcp_bi_copy(MsvcpBigInt* dst, const MsvcpBigInt* src)
{
    const int n = src->len;
    dst->len = n;
    for (int i = 0; i < n; ++i)
    {
        dst->limbs[i] = src->limbs[i];
        /* Prevent the optimizer from lowering this copy into a libc memcpy call
         * in the freestanding PE DLL build. */
        __asm__ volatile("" ::: "memory");
    }
}

static void msvcp_bi_from_u32(MsvcpBigInt* a, unsigned int v)
{
    if (v == 0u)
    {
        a->len = 0;
    }
    else
    {
        a->limbs[0] = v;
        a->len = 1;
    }
}

static void msvcp_bi_mul_add_u32(MsvcpBigInt* a, unsigned int mul, unsigned int add)
{
    unsigned long long carry = add;
    for (int i = 0; i < a->len; ++i)
    {
        unsigned long long prod = (unsigned long long)a->limbs[i] * (unsigned long long)mul + carry;
        a->limbs[i] = (unsigned int)(prod & 0xFFFFFFFFULL);
        carry = prod >> 32;
    }
    /* Bounded by _Static_assert above (~2,717 worst-case bits vs 4,608-bit
     * capacity), so carry can never exceed MSVCP_BIGINT_LIMBS. */
    if (carry != 0ULL && a->len < MSVCP_BIGINT_LIMBS)
    {
        a->limbs[a->len++] = (unsigned int)carry;
    }
}

static void msvcp_bi_mul_pow5(MsvcpBigInt* a, int exp5)
{
    static const unsigned int kPow5[14] = {
        1u, 5u, 25u, 125u, 625u, 3125u, 15625u, 78125u, 390625u, 1953125u, 9765625u, 48828125u, 244140625u, 1220703125u,
    };
    while (exp5 >= 13)
    {
        msvcp_bi_mul_add_u32(a, kPow5[13], 0u);
        exp5 -= 13;
    }
    if (exp5 > 0)
    {
        msvcp_bi_mul_add_u32(a, kPow5[exp5], 0u);
    }
}

static void msvcp_bi_shl(MsvcpBigInt* a, int shift)
{
    if (a->len == 0 || shift <= 0)
    {
        return;
    }
    const int word_shift = shift >> 5;
    const int bit_shift = shift & 31;
    if (word_shift >= MSVCP_BIGINT_LIMBS)
    {
        a->len = 0;
        return;
    }
    if (bit_shift == 0)
    {
        int new_len = a->len + word_shift;
        if (new_len > MSVCP_BIGINT_LIMBS)
        {
            new_len = MSVCP_BIGINT_LIMBS;
        }
        for (int i = new_len - 1; i >= word_shift; --i)
        {
            a->limbs[i] = a->limbs[i - word_shift];
        }
        for (int i = 0; i < word_shift; ++i)
        {
            a->limbs[i] = 0u;
        }
        a->len = new_len;
        return;
    }
    unsigned int carry = 0u;
    int old_len = a->len;
    int new_len = old_len + word_shift;
    if (new_len < MSVCP_BIGINT_LIMBS)
    {
        const unsigned int top = a->limbs[old_len - 1] >> (32 - bit_shift);
        if (top != 0u)
        {
            a->limbs[new_len] = top;
            ++new_len;
        }
    }
    else
    {
        new_len = MSVCP_BIGINT_LIMBS;
    }
    for (int i = old_len - 1; i >= 0; --i)
    {
        const int dst = i + word_shift;
        const unsigned int lo = a->limbs[i] << bit_shift;
        const unsigned int hi = (i > 0) ? (a->limbs[i - 1] >> (32 - bit_shift)) : 0u;
        if (dst < MSVCP_BIGINT_LIMBS)
        {
            a->limbs[dst] = lo | hi;
        }
    }
    (void)carry;
    for (int i = 0; i < word_shift; ++i)
    {
        a->limbs[i] = 0u;
    }
    a->len = new_len;
    while (a->len > 0 && a->limbs[a->len - 1] == 0u)
    {
        --a->len;
    }
}

static void msvcp_bi_shr1(MsvcpBigInt* a)
{
    unsigned int carry = 0u;
    for (int i = a->len - 1; i >= 0; --i)
    {
        const unsigned int cur = a->limbs[i];
        a->limbs[i] = (cur >> 1) | (carry << 31);
        carry = cur & 1u;
    }
    while (a->len > 0 && a->limbs[a->len - 1] == 0u)
    {
        --a->len;
    }
}

static int msvcp_bi_bitlen(const MsvcpBigInt* a)
{
    if (a->len == 0)
    {
        return 0;
    }
    unsigned int top = a->limbs[a->len - 1];
    int bits = (a->len - 1) * 32;
    while (top != 0u)
    {
        top >>= 1;
        ++bits;
    }
    return bits;
}

static int msvcp_bi_cmp(const MsvcpBigInt* a, const MsvcpBigInt* b)
{
    if (a->len != b->len)
    {
        return (a->len < b->len) ? -1 : 1;
    }
    for (int i = a->len - 1; i >= 0; --i)
    {
        if (a->limbs[i] != b->limbs[i])
        {
            return (a->limbs[i] < b->limbs[i]) ? -1 : 1;
        }
    }
    return 0;
}

static void msvcp_bi_sub(MsvcpBigInt* a, const MsvcpBigInt* b)
{
    unsigned long long borrow = 0ULL;
    for (int i = 0; i < a->len; ++i)
    {
        const unsigned long long av = a->limbs[i];
        const unsigned long long bv = (i < b->len) ? (unsigned long long)b->limbs[i] : 0ULL;
        const unsigned long long sub = bv + borrow;
        if (av >= sub)
        {
            a->limbs[i] = (unsigned int)(av - sub);
            borrow = 0ULL;
        }
        else
        {
            a->limbs[i] = (unsigned int)((1ULL << 32) + av - sub);
            borrow = 1ULL;
        }
    }
    while (a->len > 0 && a->limbs[a->len - 1] == 0u)
    {
        --a->len;
    }
}

/* Exact decimal -> IEEE-754 binary (P=53 for double, P=24 for float).
 * Returns packed raw bits in *bits_out; sets *range_err = 1 on overflow or
 * underflow-to-zero (subnormals with non-zero mantissa do NOT set range_err). */
static __attribute__((noinline)) void msvcp_dec_to_ieee_exact(const unsigned char* digits, int ndigits, int dec_exp,
                                                              int truncated_nonzero, int neg, int prec_bits, int e2_min,
                                                              int e2_max, int exp_bias, unsigned long long* bits_out,
                                                              int* range_err)
{
    *range_err = 0;
    MsvcpBigInt num;
    MsvcpBigInt den;
    MsvcpBigInt shifted;
    msvcp_bi_zero(&num);
    msvcp_bi_from_u32(&den, 1u);

    int pos = 0;
    while (pos < ndigits)
    {
        int chunk = ndigits - pos;
        if (chunk > 9)
        {
            chunk = 9;
        }
        unsigned int mult = 1u;
        unsigned int val = 0u;
        for (int k = 0; k < chunk; ++k)
        {
            mult *= 10u;
            val = val * 10u + (unsigned int)digits[pos + k];
        }
        msvcp_bi_mul_add_u32(&num, mult, val);
        pos += chunk;
    }
    if (truncated_nonzero)
    {
        /* Appending a single '5' strictly separates any truncated tail past 800
         * digits from every exact binary64/binary32 midpoint (max midpoint <= 768 digits). */
        msvcp_bi_mul_add_u32(&num, 10u, 5u);
        --dec_exp;
    }

    const int shift2 = dec_exp;
    if (dec_exp > 0)
    {
        msvcp_bi_mul_pow5(&num, dec_exp);
    }
    else if (dec_exp < 0)
    {
        msvcp_bi_mul_pow5(&den, -dec_exp);
    }

    const int bl_num = msvcp_bi_bitlen(&num);
    const int bl_den = msvcp_bi_bitlen(&den);
    int e2 = shift2 + (bl_num - bl_den) - prec_bits;
    if (e2 < e2_min)
    {
        e2 = e2_min;
    }

    const int net2 = shift2 - e2;
    if (net2 > 0)
    {
        msvcp_bi_shl(&num, net2);
    }
    else if (net2 < 0)
    {
        msvcp_bi_shl(&den, -net2);
    }

    /* Ensure num / den < 2^prec_bits (0 or 1 step for normal; also promotes
     * borderline subnormal values >= 2^prec_bits * 2^e2_min to normal). */
    for (;;)
    {
        msvcp_bi_copy(&shifted, &den);
        msvcp_bi_shl(&shifted, prec_bits);
        if (msvcp_bi_cmp(&num, &shifted) < 0)
        {
            break;
        }
        msvcp_bi_shl(&den, 1);
        ++e2;
    }

    /* Binary long division for the exact prec_bits-bit quotient q and remainder num. */
    msvcp_bi_copy(&shifted, &den);
    msvcp_bi_shl(&shifted, prec_bits - 1);
    unsigned long long q = 0ULL;
    for (int bit = prec_bits - 1; bit >= 0; --bit)
    {
        if (msvcp_bi_cmp(&num, &shifted) >= 0)
        {
            msvcp_bi_sub(&num, &shifted);
            q |= (1ULL << bit);
        }
        msvcp_bi_shr1(&shifted);
    }

    /* Round-to-nearest-even: compare 2 * remainder with den. */
    msvcp_bi_shl(&num, 1);
    const int cmp = msvcp_bi_cmp(&num, &den);
    if (cmp > 0 || (cmp == 0 && (q & 1ULL) != 0ULL))
    {
        ++q;
        if (q == (1ULL << prec_bits))
        {
            q >>= 1;
            ++e2;
        }
    }

    const unsigned long long sign_bit = (prec_bits == 53) ? (neg ? (1ULL << 63) : 0ULL) : (neg ? (1ULL << 31) : 0ULL);
    const int frac_bits = prec_bits - 1;
    if (e2 > e2_max)
    {
        *range_err = 1;
        *bits_out = sign_bit | ((prec_bits == 53) ? 0x7FF0000000000000ULL : 0x7F800000ULL);
        return;
    }
    if (q == 0ULL)
    {
        *range_err = 1;
        *bits_out = sign_bit;
        return;
    }
    if (e2 == e2_min && q < (1ULL << frac_bits))
    {
        /* Subnormal (biased_exp == 0, non-zero mantissa -> no ERANGE / failbit). */
        *bits_out = sign_bit | q;
        return;
    }
    const unsigned long long biased = (unsigned long long)(e2 + frac_bits + exp_bias);
    const unsigned long long mant = q & ((1ULL << frac_bits) - 1ULL);
    *bits_out = sign_bit | (biased << frac_bits) | mant;
}

typedef struct
{
    unsigned char digits[MSVCP_FP_MAX_DIGITS];
    int ndigits;
    int dec_exp;
    int truncated_nonzero;
    int neg;
} MsvcpDecFloat;

static int msvcp_is_scan_dec_float(void* self, MsvcpDecFloat* df)
{
    MsvcBasicIos* ios = msvcp_ios_from_stream(self);
    if (!msvcp_is_ipfx(self, 0))
    {
        if (ios)
        {
            ios->mystate |= 2;
        }
        return -1;
    }
    MsvcStreambufA* sb = (MsvcStreambufA*)ios->mystrbuf;
    int c = msvcp_sb_a_sgetc(sb);
    df->neg = 0;
    df->ndigits = 0;
    df->dec_exp = 0;
    df->truncated_nonzero = 0;
    if (c == '-' || c == '+')
    {
        df->neg = (c == '-');
        (void)msvcp_sb_a_sbumpc(sb);
        c = msvcp_sb_a_sgetc(sb);
    }
    int any = 0;
    while (c >= '0' && c <= '9')
    {
        const int d = c - '0';
        if (df->ndigits == 0 && d == 0)
        {
            /* Leading zero: valid digit, does not enter significant digits. */
        }
        else if (df->ndigits < MSVCP_FP_MAX_DIGITS)
        {
            df->digits[df->ndigits++] = (unsigned char)d;
        }
        else
        {
            if (df->dec_exp < 1000000)
            {
                ++df->dec_exp;
            }
            if (d != 0)
            {
                df->truncated_nonzero = 1;
            }
        }
        any = 1;
        (void)msvcp_sb_a_sbumpc(sb);
        c = msvcp_sb_a_sgetc(sb);
    }
    if (c == '.')
    {
        (void)msvcp_sb_a_sbumpc(sb);
        c = msvcp_sb_a_sgetc(sb);
        while (c >= '0' && c <= '9')
        {
            const int d = c - '0';
            if (df->ndigits == 0 && d == 0)
            {
                if (df->dec_exp > -1000000)
                {
                    --df->dec_exp;
                }
            }
            else if (df->ndigits < MSVCP_FP_MAX_DIGITS)
            {
                df->digits[df->ndigits++] = (unsigned char)d;
                if (df->dec_exp > -1000000)
                {
                    --df->dec_exp;
                }
            }
            else if (d != 0)
            {
                df->truncated_nonzero = 1;
            }
            any = 1;
            (void)msvcp_sb_a_sbumpc(sb);
            c = msvcp_sb_a_sgetc(sb);
        }
    }
    if (any && (c == 'e' || c == 'E'))
    {
        (void)msvcp_sb_a_sbumpc(sb);
        c = msvcp_sb_a_sgetc(sb);
        int exp_neg = 0;
        if (c == '-' || c == '+')
        {
            exp_neg = (c == '-');
            (void)msvcp_sb_a_sbumpc(sb);
            c = msvcp_sb_a_sgetc(sb);
        }
        int exp_any = 0;
        int exp_val = 0;
        while (c >= '0' && c <= '9')
        {
            if (exp_val < 1000000)
            {
                exp_val = exp_val * 10 + (c - '0');
            }
            exp_any = 1;
            (void)msvcp_sb_a_sbumpc(sb);
            c = msvcp_sb_a_sgetc(sb);
        }
        if (!exp_any)
        {
            if (c == -1)
            {
                ios->mystate |= 1;
            }
            ios->mystate |= 2;
            return 0;
        }
        df->dec_exp += exp_neg ? -exp_val : exp_val;
    }
    if (c == -1)
    {
        ios->mystate |= 1;
    }
    if (!any)
    {
        ios->mystate |= 2;
        return 0;
    }
    /* Strip trailing zeros when exact so inputs like 1.0000000000000000e5 take the fast path. */
    if (!df->truncated_nonzero)
    {
        while (df->ndigits > 0 && df->digits[df->ndigits - 1] == 0u)
        {
            --df->ndigits;
            ++df->dec_exp;
        }
    }
    return 1;
}

static void msvcp_is_fail(void* self)
{
    MsvcBasicIos* ios = msvcp_ios_from_stream(self);
    if (ios)
    {
        ios->mystate |= 2; /* failbit */
    }
}

static int msvcp_is_scan_double(void* self, double* out)
{
    MsvcpDecFloat df;
    const int r = msvcp_is_scan_dec_float(self, &df);
    if (r <= 0)
    {
        if (r == 0)
        {
            *out = 0.0;
        }
        return r;
    }
    if (df.ndigits == 0)
    {
        *out = df.neg ? -0.0 : 0.0;
        return 1;
    }
    const int sci_exp = df.dec_exp + df.ndigits - 1;
    if (sci_exp > 308)
    {
        *out = df.neg ? -__builtin_huge_val() : __builtin_huge_val();
        msvcp_is_fail(self);
        return 1;
    }
    if (sci_exp < -324)
    {
        *out = df.neg ? -0.0 : 0.0;
        msvcp_is_fail(self);
        return 1;
    }
    /* Clinger fast exact path: <= 15 digits and |dec_exp| <= 22. */
    if (!df.truncated_nonzero && df.ndigits <= 15 && df.dec_exp >= -22 && df.dec_exp <= 22)
    {
        static const double kExactPow10[23] = {
            1e0,  1e1,  1e2,  1e3,  1e4,  1e5,  1e6,  1e7,  1e8,  1e9,  1e10, 1e11,
            1e12, 1e13, 1e14, 1e15, 1e16, 1e17, 1e18, 1e19, 1e20, 1e21, 1e22,
        };
        unsigned long long sig = 0ULL;
        for (int i = 0; i < df.ndigits; ++i)
        {
            sig = sig * 10ULL + (unsigned long long)df.digits[i];
        }
        double val =
            (df.dec_exp >= 0) ? ((double)sig * kExactPow10[df.dec_exp]) : ((double)sig / kExactPow10[-df.dec_exp]);
        *out = df.neg ? -val : val;
        return 1;
    }
    unsigned long long bits = 0ULL;
    int range_err = 0;
    msvcp_dec_to_ieee_exact(df.digits, df.ndigits, df.dec_exp, df.truncated_nonzero, df.neg, 53, -1074, 971, 1023,
                            &bits, &range_err);
    union
    {
        unsigned long long u;
        double d;
    } pun;
    pun.u = bits;
    *out = pun.d;
    if (range_err)
    {
        msvcp_is_fail(self);
    }
    return 1;
}

static int msvcp_is_scan_float(void* self, float* out)
{
    MsvcpDecFloat df;
    const int r = msvcp_is_scan_dec_float(self, &df);
    if (r <= 0)
    {
        if (r == 0)
        {
            *out = 0.0f;
        }
        return r;
    }
    if (df.ndigits == 0)
    {
        *out = df.neg ? -0.0f : 0.0f;
        return 1;
    }
    const int sci_exp = df.dec_exp + df.ndigits - 1;
    if (sci_exp > 38)
    {
        *out = df.neg ? -__builtin_huge_valf() : __builtin_huge_valf();
        msvcp_is_fail(self);
        return 1;
    }
    if (sci_exp < -46)
    {
        *out = df.neg ? -0.0f : 0.0f;
        msvcp_is_fail(self);
        return 1;
    }
    /* Clinger fast exact path for binary32: <= 7 digits and |dec_exp| <= 10. */
    if (!df.truncated_nonzero && df.ndigits <= 7 && df.dec_exp >= -10 && df.dec_exp <= 10)
    {
        static const float kExactPow10F[11] = {
            1e0f, 1e1f, 1e2f, 1e3f, 1e4f, 1e5f, 1e6f, 1e7f, 1e8f, 1e9f, 1e10f,
        };
        unsigned int sig = 0u;
        for (int i = 0; i < df.ndigits; ++i)
        {
            sig = sig * 10u + (unsigned int)df.digits[i];
        }
        float val =
            (df.dec_exp >= 0) ? ((float)sig * kExactPow10F[df.dec_exp]) : ((float)sig / kExactPow10F[-df.dec_exp]);
        *out = df.neg ? -val : val;
        return 1;
    }
    unsigned long long bits = 0ULL;
    int range_err = 0;
    msvcp_dec_to_ieee_exact(df.digits, df.ndigits, df.dec_exp, df.truncated_nonzero, df.neg, 24, -149, 104, 127, &bits,
                            &range_err);
    union
    {
        unsigned int u;
        float f;
    } pun;
    pun.u = (unsigned int)bits;
    *out = pun.f;
    if (range_err)
    {
        msvcp_is_fail(self);
    }
    return 1;
}

/* Scan one integer field and narrow it to [lo, hi] (signed) with MSVC semantics. */
static void msvcp_is_ext_signed(void* self, long long* out, long long lo, long long hi)
{
    int neg = 0;
    int ovf = 0;
    unsigned long long mag = 0;
    const int r = msvcp_is_scan_integer(self, &neg, &mag, &ovf);
    if (r < 0)
    {
        return;
    }
    long long v = 0;
    if (r == 1)
    {
        const unsigned long long limit = neg ? (0ULL - (unsigned long long)lo) : (unsigned long long)hi;
        if (ovf || mag > limit)
        {
            v = neg ? lo : hi;
            msvcp_is_fail(self);
        }
        else
        {
            v = neg ? (long long)(0ULL - mag) : (long long)mag;
        }
    }
    *out = v;
}

/* Unsigned: strtoul semantics, a leading '-' negates modulo the type width. */
static void msvcp_is_ext_unsigned(void* self, unsigned long long* out, unsigned long long hi)
{
    int neg = 0;
    int ovf = 0;
    unsigned long long mag = 0;
    const int r = msvcp_is_scan_integer(self, &neg, &mag, &ovf);
    if (r < 0)
    {
        return;
    }
    unsigned long long v = 0;
    if (r == 1)
    {
        if (ovf || mag > hi)
        {
            v = hi;
            msvcp_is_fail(self);
        }
        else
        {
            v = neg ? ((0ULL - mag) & hi) : mag;
        }
    }
    *out = v;
}

__declspec(dllexport) void* msvcp_is_ext_i32(void* self, int* out)
{
    if (!out)
    {
        msvcp_is_fail(self);
        return self;
    }
    long long v = *out;
    msvcp_is_ext_signed(self, &v, -2147483647LL - 1LL, 2147483647LL);
    *out = (int)v;
    return self;
}

__declspec(dllexport) void* msvcp_is_ext_u32(void* self, unsigned int* out)
{
    if (!out)
    {
        msvcp_is_fail(self);
        return self;
    }
    unsigned long long v = *out;
    msvcp_is_ext_unsigned(self, &v, 0xFFFFFFFFULL);
    *out = (unsigned int)v;
    return self;
}

__declspec(dllexport) void* msvcp_is_ext_i64(void* self, long long* out)
{
    if (!out)
    {
        msvcp_is_fail(self);
        return self;
    }
    msvcp_is_ext_signed(self, out, -9223372036854775807LL - 1LL, 9223372036854775807LL);
    return self;
}

__declspec(dllexport) void* msvcp_is_ext_u64(void* self, unsigned long long* out)
{
    if (!out)
    {
        msvcp_is_fail(self);
        return self;
    }
    msvcp_is_ext_unsigned(self, out, 0xFFFFFFFFFFFFFFFFULL);
    return self;
}

__declspec(dllexport) void* msvcp_is_ext_f32(void* self, float* out)
{
    if (!out)
    {
        msvcp_is_fail(self);
        return self;
    }
    float v = 0.0f;
    const int r = msvcp_is_scan_float(self, &v);
    if (r >= 0)
    {
        *out = v;
    }
    return self;
}

__declspec(dllexport) void* msvcp_is_ext_f64(void* self, double* out)
{
    if (!out)
    {
        msvcp_is_fail(self);
        return self;
    }
    double v = 0.0;
    const int r = msvcp_is_scan_double(self, &v);
    if (r >= 0)
    {
        *out = v;
    }
    return self;
}

__declspec(dllexport) void* msvcp_is_ext_manip_ios(void* self, void* (*fn)(void*))
{
    MsvcBasicIos* ios = msvcp_ios_from_stream(self);
    if (fn && ios)
    {
        (void)fn(ios);
    }
    return self;
}

__declspec(dllexport) MsvcFpos* msvcp_is_tellg(void* self, MsvcFpos* ret)
{
    if (ret)
    {
        ret->myoff = 0;
        ret->fpos = 0;
        ret->state = 0;
    }
    MsvcBasicIos* ios = msvcp_ios_from_stream(self);
    if (ret && ios && ios->mystrbuf)
    {
        MsvcStreambufA* sb = (MsvcStreambufA*)ios->mystrbuf;
        if (sb->vtbl && sb->vtbl[10])
        {
            typedef MsvcFpos* (*SeekOffFn)(MsvcStreambufA*, MsvcFpos*, long long, int, int);
            (void)((SeekOffFn)sb->vtbl[10])(sb, ret, 0, 1 /* cur */, 1 /* in */);
        }
    }
    return ret;
}

__declspec(dllexport) void* msvcp_is_seekg_off(void* self, long long off, int way)
{
    MsvcBasicIos* ios = msvcp_ios_from_stream(self);
    if (ios && ios->mystrbuf)
    {
        MsvcStreambufA* sb = (MsvcStreambufA*)ios->mystrbuf;
        if (sb->vtbl && sb->vtbl[10])
        {
            MsvcFpos tmp = {0, 0, 0};
            typedef MsvcFpos* (*SeekOffFn)(MsvcStreambufA*, MsvcFpos*, long long, int, int);
            (void)((SeekOffFn)sb->vtbl[10])(sb, &tmp, off, way, 1 /* in */);
            ios->mystate &= ~1;
        }
    }
    return self;
}

__declspec(dllexport) void* msvcp_is_seekg_pos(void* self, MsvcFpos pos)
{
    MsvcBasicIos* ios = msvcp_ios_from_stream(self);
    if (ios && ios->mystrbuf)
    {
        MsvcStreambufA* sb = (MsvcStreambufA*)ios->mystrbuf;
        if (sb->vtbl && sb->vtbl[11])
        {
            MsvcFpos tmp = {0, 0, 0};
            typedef MsvcFpos* (*SeekPosFn)(MsvcStreambufA*, MsvcFpos*, MsvcFpos, int);
            (void)((SeekPosFn)sb->vtbl[11])(sb, &tmp, pos, 1 /* in */);
            ios->mystate &= ~1;
        }
    }
    return self;
}

/* --- iomanip setw / setprecision (_Smanip<streamsize>) --- */
typedef struct MsvcSmanip
{
    void (*pfun)(MsvcBasicIos*, long long);
    long long arg;
} MsvcSmanip;

static void msvcp_smanip_set_width(MsvcBasicIos* ios, long long w)
{
    if (ios)
    {
        ios->wide = w;
    }
}
static void msvcp_smanip_set_prec(MsvcBasicIos* ios, long long p)
{
    if (ios)
    {
        ios->prec = p;
    }
}

__declspec(dllexport) MsvcSmanip* msvcp_setw(MsvcSmanip* ret, long long w)
{
    if (ret)
    {
        ret->pfun = msvcp_smanip_set_width;
        ret->arg = w;
    }
    return ret;
}

__declspec(dllexport) MsvcSmanip* msvcp_setprecision(MsvcSmanip* ret, long long p)
{
    if (ret)
    {
        ret->pfun = msvcp_smanip_set_prec;
        ret->arg = p;
    }
    return ret;
}

/* --- _Fiopen (bridges std::ifstream/std::ofstream to ucrtbase!fopen / _wfopen) --- */
static unsigned short msvcp_rd16(const unsigned char* p)
{
    return (unsigned short)((unsigned short)p[0] | ((unsigned short)p[1] << 8));
}
static unsigned int msvcp_rd32(const unsigned char* p)
{
    return (unsigned int)p[0] | ((unsigned int)p[1] << 8) | ((unsigned int)p[2] << 16) | ((unsigned int)p[3] << 24);
}
static int msvcp_streq(const char* a, const char* b)
{
    while (*a && *b)
    {
        if (*a != *b)
        {
            return 0;
        }
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}
static void* msvcp_find_ucrt_export(const char* name)
{
    static const unsigned char* s_ucrt_base = (const unsigned char*)0;
    if (!s_ucrt_base)
    {
        static const char kDll[] = "ucrtbase.dll";
        long long rv = 0;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)172) /* SYS_DLL_BASE_BY_NAME */, "D"((long long)kDll), "S"((long long)12)
                         : "memory");
        s_ucrt_base = (const unsigned char*)(size_t)rv;
    }
    if (!s_ucrt_base || s_ucrt_base[0] != 'M' || s_ucrt_base[1] != 'Z')
    {
        return (void*)0;
    }
    unsigned int lfa = msvcp_rd32(s_ucrt_base + 0x3Cu);
    const unsigned char* opt = s_ucrt_base + lfa + 24u;
    unsigned int exp_rva = msvcp_rd32(opt + 112u);
    if (!exp_rva)
    {
        return (void*)0;
    }
    const unsigned char* exp = s_ucrt_base + exp_rva;
    unsigned int num = msvcp_rd32(exp + 24u);
    unsigned int fns = msvcp_rd32(exp + 28u);
    unsigned int nms = msvcp_rd32(exp + 32u);
    unsigned int ord = msvcp_rd32(exp + 36u);
    for (unsigned int i = 0; i < num && i < 4096u; ++i)
    {
        unsigned int nr = msvcp_rd32(s_ucrt_base + nms + i * 4u);
        if (nr && msvcp_streq((const char*)(s_ucrt_base + nr), name))
        {
            unsigned int oi = msvcp_rd16(s_ucrt_base + ord + i * 2u);
            unsigned int fr = msvcp_rd32(s_ucrt_base + fns + oi * 4u);
            if (fr)
            {
                return (void*)(s_ucrt_base + fr);
            }
        }
    }
    return (void*)0;
}

static const char* msvcp_openmode_str(int mode)
{
    int bin = (mode & 0x20) != 0;
    int m = mode & ~0x24; /* ignore binary & ate */
    if (m == 1)
    {
        return bin ? "rb" : "r";
    }
    if (m == 2 || m == 0x12)
    {
        return bin ? "wb" : "w";
    }
    if (m & 8)
    {
        return bin ? "ab" : "a";
    }
    if (m == 3)
    {
        return bin ? "r+b" : "r+";
    }
    if (m == 0x13)
    {
        return bin ? "w+b" : "w+";
    }
    return bin ? "rb" : "r";
}

__declspec(dllexport) void* msvcp_fiopen_a(const char* filename, int mode, int prot)
{
    (void)prot;
    typedef void* (*FopenFn)(const char*, const char*);
    FopenFn fn = (FopenFn)msvcp_find_ucrt_export("fopen");
    return fn ? fn(filename, msvcp_openmode_str(mode)) : (void*)0;
}

__declspec(dllexport) void* msvcp_fiopen_w(const unsigned short* filename, int mode, int prot)
{
    (void)prot;
    typedef void* (*WfopenFn)(const unsigned short*, const unsigned short*);
    WfopenFn fn = (WfopenFn)msvcp_find_ucrt_export("_wfopen");
    if (!fn)
    {
        return (void*)0;
    }
    const char* ms = msvcp_openmode_str(mode);
    unsigned short wm[8];
    int i = 0;
    while (ms[i] && i < 7)
    {
        wm[i] = (unsigned short)(unsigned char)ms[i];
        ++i;
    }
    wm[i] = 0;
    return fn(filename, wm);
}

/* --- locale / facet / ctype / codecvt / _Locinfo / _Strcoll / _Strxfrm --- */

__declspec(dllexport) void* msvcp_locale_init(unsigned char do_global)
{
    // STUB: no real std::locale machinery; the classic-locale singleton below stands in for every locale.
    (void)do_global;
    return g_msvcp_global_locimp;
}
__declspec(dllexport) void* msvcp_locale_getglobal(void)
{
    return g_msvcp_global_locimp;
}
__declspec(dllexport) void** msvcp_getloc_sret(void* self, void** ret)
{
    (void)self;
    if (ret)
    {
        ret[0] = (void*)0;
        ret[1] = g_msvcp_global_locimp;
    }
    return ret;
}
__declspec(dllexport) size_t msvcp_facet_getcat(const void** pf, const void* loc)
{
    // STUB: facet _Getcat registers nothing; use_facet on a non-classic facet finds no object.
    (void)loc;
    if (pf)
    {
        *pf = &g_msvcp_static_facet;
    }
    return 2;
}
typedef struct MsvcCollvec
{
    unsigned int page;
    unsigned int pad;
    void* locale_name;
} MsvcCollvec;
_Static_assert(sizeof(MsvcCollvec) == 16, "MSVC x64 _Collvec must be 16 bytes");

typedef struct MsvcCvtvec
{
    unsigned int page;
    unsigned int mbcurmax;
    int isclocale;
    unsigned char isleadbyte[32];
} MsvcCvtvec;
_Static_assert(sizeof(MsvcCvtvec) == 44, "MSVC x64 _Cvtvec must be 44 bytes");

typedef struct MsvcCtypevec
{
    unsigned int page;
    unsigned int pad0;
    const short* table;
    int delfl;
    int pad1;
    void* locale_name;
} MsvcCtypevec;
_Static_assert(sizeof(MsvcCtypevec) == 32, "MSVC x64 _Ctypevec must be 32 bytes");

static short g_msvcp_ctype_table[256];
static int g_msvcp_ctype_table_init = 0;

static const short* msvcp_get_ctype_table(void)
{
    if (!g_msvcp_ctype_table_init)
    {
        for (int c = 0; c < 256; ++c)
        {
            short m = 0;
            if (c >= 'A' && c <= 'Z')
            {
                m |= (short)(0x0001 | 0x0100);
            }
            if (c >= 'a' && c <= 'z')
            {
                m |= (short)(0x0002 | 0x0100);
            }
            if (c >= '0' && c <= '9')
            {
                m |= (short)(0x0004 | 0x0080);
            }
            if ((c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f'))
            {
                m |= (short)0x0080;
            }
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f')
            {
                m |= (short)0x0008;
            }
            if (c == ' ' || c == '\t')
            {
                m |= (short)0x0040;
            }
            if (c < 0x20 || c == 0x7F)
            {
                m |= (short)0x0020;
            }
            if ((c >= 0x21 && c <= 0x2F) || (c >= 0x3A && c <= 0x40) || (c >= 0x5B && c <= 0x60) ||
                (c >= 0x7B && c <= 0x7E))
            {
                m |= (short)0x0010;
            }
            g_msvcp_ctype_table[c] = m;
        }
        g_msvcp_ctype_table_init = 1;
    }
    return g_msvcp_ctype_table;
}

__declspec(dllexport) MsvcCollvec* msvcp_loc_getcoll(void* self, MsvcCollvec* ret)
{
    (void)self;
    if (ret)
    {
        ret->page = 0;
        ret->pad = 0;
        ret->locale_name = (void*)0;
    }
    return ret;
}

__declspec(dllexport) MsvcCvtvec* msvcp_loc_getcvt(void* self, MsvcCvtvec* ret)
{
    (void)self;
    if (ret)
    {
        ret->page = 0;
        ret->mbcurmax = 1;
        ret->isclocale = 1;
        for (int i = 0; i < 32; ++i)
        {
            ret->isleadbyte[i] = 0;
        }
    }
    return ret;
}

__declspec(dllexport) MsvcCtypevec* msvcp_loc_getctype(void* self, MsvcCtypevec* ret)
{
    (void)self;
    if (ret)
    {
        ret->page = 0;
        ret->pad0 = 0;
        ret->table = msvcp_get_ctype_table();
        ret->delfl = 0;
        ret->pad1 = 0;
        ret->locale_name = (void*)0;
    }
    return ret;
}
__declspec(dllexport) const char* msvcp_loc_getfalse(void* self)
{
    (void)self;
    return "false";
}
__declspec(dllexport) const char* msvcp_loc_gettrue(void* self)
{
    (void)self;
    return "true";
}
__declspec(dllexport) const char* msvcp_yarn_cstr(void* self)
{
    (void)self;
    return "";
}
__declspec(dllexport) const unsigned short* msvcp_loc_w_getdays(void* self)
{
    (void)self;
    static const unsigned short kDays[] = {':', 'S', 'u', 'n', ':', 'M', 'o', 'n', 0};
    return kDays;
}
__declspec(dllexport) const unsigned short* msvcp_loc_w_getmonths(void* self)
{
    (void)self;
    static const unsigned short kMonths[] = {':', 'J', 'a', 'n', ':', 'F', 'e', 'b', 0};
    return kMonths;
}
__declspec(dllexport) const void* msvcp_loc_getlconv(void* self)
{
    (void)self;
    static char kDot[] = ".";
    static char kEmpty[] = "";
    static struct
    {
        char* decimal_point;
        char* thousands_sep;
        char* grouping;
        char* int_curr_symbol;
        char* currency_symbol;
        char* mon_decimal_point;
        char* mon_thousands_sep;
        char* mon_grouping;
        char* positive_sign;
        char* negative_sign;
        char pad[64];
    } g_lconv = {kDot, kEmpty, kEmpty, kEmpty, kEmpty, kEmpty, kEmpty, kEmpty, kEmpty, kEmpty, {0}};
    return &g_lconv;
}

__declspec(dllexport) unsigned char msvcp_ctype_is(void* self, short mask, char ch)
{
    (void)self;
    unsigned char c = (unsigned char)ch;
    unsigned short flags = 0;
    if (c >= 'A' && c <= 'Z')
    {
        flags |= 0x01 | 0x100;
    }
    if (c >= 'a' && c <= 'z')
    {
        flags |= 0x02 | 0x100;
    }
    if (c >= '0' && c <= '9')
    {
        flags |= 0x04 | 0x80;
    }
    if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v')
    {
        flags |= 0x08;
    }
    if ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))
    {
        flags |= 0x80;
    }
    if (c < 0x20 || c == 0x7F)
    {
        flags |= 0x20;
    }
    else if (c > 0x20 && c < 0x7F && !(flags & (0x01 | 0x02 | 0x04)))
    {
        flags |= 0x10;
    }
    return (flags & (unsigned short)mask) ? 1 : 0;
}

__declspec(dllexport) char msvcp_ctype_tolower_ch(void* self, char c)
{
    (void)self;
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

__declspec(dllexport) const char* msvcp_ctype_tolower_range(void* self, char* first, const char* last)
{
    (void)self;
    while (first < last)
    {
        if (*first >= 'A' && *first <= 'Z')
        {
            *first = (char)(*first + 32);
        }
        ++first;
    }
    return last;
}

__declspec(dllexport) unsigned short msvcp_ctype_w_widen(void* self, char c)
{
    (void)self;
    return (unsigned short)(unsigned char)c;
}

__declspec(dllexport) int msvcp_codecvt_a_conv(void* self, void* st, const char* f1, const char* f2, const char** fnext,
                                               char* t1, char* t2, char** tnext)
{
    (void)self;
    (void)st;
    while (f1 < f2 && t1 < t2)
    {
        *t1++ = *f1++;
    }
    if (fnext)
    {
        *fnext = f1;
    }
    if (tnext)
    {
        *tnext = t1;
    }
    return 0; /* ok */
}

__declspec(dllexport) int msvcp_codecvt_w_in(void* self, void* st, const char* f1, const char* f2, const char** fnext,
                                             unsigned short* t1, unsigned short* t2, unsigned short** tnext)
{
    (void)self;
    (void)st;
    while (f1 < f2 && t1 < t2)
    {
        *t1++ = (unsigned short)(unsigned char)(*f1++);
    }
    if (fnext)
    {
        *fnext = f1;
    }
    if (tnext)
    {
        *tnext = t1;
    }
    return 0;
}

__declspec(dllexport) int msvcp_codecvt_w_out(void* self, void* st, const unsigned short* f1, const unsigned short* f2,
                                              const unsigned short** fnext, char* t1, char* t2, char** tnext)
{
    (void)self;
    (void)st;
    while (f1 < f2 && t1 < t2)
    {
        unsigned short w = *f1++;
        *t1++ = (w < 0x100u) ? (char)(unsigned char)w : '?';
    }
    if (fnext)
    {
        *fnext = f1;
    }
    if (tnext)
    {
        *tnext = t1;
    }
    return 0;
}

__declspec(dllexport) int msvcp_codecvt_unshift(void* self, void* st, char* t1, char* t2, char** tnext)
{
    (void)self;
    (void)st;
    (void)t2;
    if (tnext)
    {
        *tnext = t1;
    }
    return 3; /* noconv */
}

/* --- _Strcoll / _Strxfrm --- */
__declspec(dllexport) int _Strcoll(const char* a1, const char* a2, const char* b1, const char* b2, const void* ploc)
{
    // GAP: classic "C" locale only (byte-wise compare is exact there) - no other-locale collation tables.
    (void)ploc;
    while (a1 < a2 && b1 < b2)
    {
        if (*a1 != *b1)
        {
            return (int)(unsigned char)*a1 - (int)(unsigned char)*b1;
        }
        ++a1;
        ++b1;
    }
    if (a1 < a2)
    {
        return 1;
    }
    if (b1 < b2)
    {
        return -1;
    }
    return 0;
}

__declspec(dllexport) size_t _Strxfrm(char* dst, char* dst_end, const char* src, const char* src_end, const void* ploc)
{
    // GAP: classic "C" locale only (identity transform is exact there) - no other-locale collation tables.
    (void)ploc;
    size_t len = (src && src_end > src) ? (size_t)(src_end - src) : 0;
    if (dst && dst_end > dst)
    {
        size_t cap = (size_t)(dst_end - dst);
        size_t n = len < cap ? len : cap;
        for (size_t i = 0; i < n; ++i)
        {
            dst[i] = src[i];
        }
    }
    return len;
}
