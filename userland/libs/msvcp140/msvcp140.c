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

/* ------------------------------------------------------------------
 * Native syscall wrappers
 * ------------------------------------------------------------------ */

static void* msvcp_alloc(size_t bytes)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)11) /* SYS_HEAP_ALLOC */, "D"((long long)bytes)
                     : "memory");
    return (void*)rv;
}

static void msvcp_free(void* p)
{
    if (!p)
        return;
    long long dc;
    __asm__ volatile("int $0x80" : "=a"(dc) : "a"((long long)12) /* SYS_HEAP_FREE */, "D"((long long)p) : "memory");
    (void)dc;
}

static long long msvcp_wait_addr(volatile void* addr, const void* cmp, unsigned long long sz, unsigned long long ms)
{
    long long rv;
    register long long r10 __asm__("r10") = (long long)ms;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)208) /* SYS_WAIT_ON_ADDRESS */, "D"((long long)addr), "S"((long long)cmp),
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

static void msvcp_yield(void)
{
    long long dc;
    __asm__ volatile("int $0x80" : "=a"(dc) : "a"((long long)3) /* SYS_YIELD */ : "memory");
    (void)dc;
}

static unsigned long long msvcp_perf_counter(void)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)13) /* SYS_PERF_COUNTER */ : "memory");
    return (unsigned long long)rv;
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

/* ------------------------------------------------------------------
 * Throw helpers + ostream / locale shims
 * ------------------------------------------------------------------ */

__declspec(dllexport) NORETURN void msvcp_terminate(void)
{
    __asm__ volatile("int $0x80" : : "a"((long long)0) /* SYS_EXIT */, "D"((long long)3));
    DUET_USER_TRAP_UNREACHABLE();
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

/* Must fit inside MSVC's 80-byte _Mtx_internal_imp_t in-situ storage. */
typedef struct DuetMtxImp
{
    volatile unsigned int state; /* 0 = unlocked, 1 = locked (uncontended), 2 = locked (contended) */
    int type;
    unsigned int owner_tid;
    int count;
    unsigned long long reserved[7];
} DuetMtxImp;

_Static_assert(sizeof(DuetMtxImp) <= 80, "DuetMtxImp must fit MSVC 80-byte _Mtx_internal_imp_t");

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
    const unsigned long long ms = *(const volatile unsigned long long*)(size_t)0x7FFE0320ULL;
    /* Unix epoch 2024-01-01 + monotonic uptime ms, in 100ns ticks. */
    return (1704067200LL * 10000000LL) + (long long)(ms * 10000ULL);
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
        return 0;
    long long ticks = msvcp_now_100ns();
    xt->sec = ticks / 10000000LL;
    xt->nsec = (long)((ticks % 10000000LL) * 100LL);
    return type;
}

__declspec(dllexport) long _Xtime_diff_to_millis2(const DuetXtime* xt1, const DuetXtime* xt2)
{
    if (!xt1 || !xt2)
        return 0;
    long long ds = xt1->sec - xt2->sec;
    long long dn = (long long)xt1->nsec - (long long)xt2->nsec;
    long long ms = ds * 1000LL + dn / 1000000LL;
    if (ms < 0)
        return 0;
    if (ms > 0x7FFFFFFFLL)
        return 0x7FFFFFFFL;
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
        return;
    mtx->state = 0;
    mtx->type = type;
    mtx->owner_tid = 0;
    mtx->count = 0;
}

__declspec(dllexport) int _Mtx_init(DuetMtxImp** mtx, int type)
{
    if (!mtx)
        return THRD_ERROR;
    DuetMtxImp* m = (DuetMtxImp*)msvcp_alloc(sizeof(DuetMtxImp));
    if (!m)
        return THRD_NOMEM;
    _Mtx_init_in_situ(m, type);
    *mtx = m;
    return THRD_SUCCESS;
}

__declspec(dllexport) void _Mtx_destroy_in_situ(DuetMtxImp* mtx)
{
    if (!mtx)
        return;
    mtx->state = 0;
    mtx->owner_tid = 0;
    mtx->count = 0;
}

__declspec(dllexport) void _Mtx_destroy(DuetMtxImp* mtx)
{
    if (!mtx)
        return;
    _Mtx_destroy_in_situ(mtx);
    msvcp_free(mtx);
}

__declspec(dllexport) int _Mtx_current_owns(DuetMtxImp* mtx)
{
    if (!mtx)
        return 0;
    return (mtx->count > 0 && mtx->owner_tid == msvcp_current_tid()) ? 1 : 0;
}

__declspec(dllexport) int _Mtx_trylock(DuetMtxImp* mtx)
{
    if (!mtx)
        return THRD_ERROR;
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
        return THRD_ERROR;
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
            (void)__atomic_compare_exchange_n(&mtx->state, &cur, 2u, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
        unsigned int wait_val = 2u;
        (void)msvcp_wait_addr(&mtx->state, &wait_val, 4, 0xFFFFFFFFULL);
    }
}

__declspec(dllexport) int _Mtx_timedlock(DuetMtxImp* mtx, const DuetXtime* xt)
{
    if (!mtx)
        return THRD_ERROR;
    if (_Mtx_trylock(mtx) == THRD_SUCCESS)
        return THRD_SUCCESS;
    long ms = xt ? _Xtime_diff_to_millis(xt) : 0;
    if (ms <= 0)
        return THRD_TIMEDOUT;
    unsigned int wait_val = __atomic_load_n(&mtx->state, __ATOMIC_RELAXED);
    if (wait_val != 0)
        (void)msvcp_wait_addr(&mtx->state, &wait_val, 4, (unsigned long long)ms);
    return (_Mtx_trylock(mtx) == THRD_SUCCESS) ? THRD_SUCCESS : THRD_TIMEDOUT;
}

__declspec(dllexport) int _Mtx_unlock(DuetMtxImp* mtx)
{
    if (!mtx)
        return THRD_ERROR;
    if (mtx->count > 1)
    {
        --mtx->count;
        return THRD_SUCCESS;
    }
    mtx->count = 0;
    mtx->owner_tid = 0;
    unsigned int prev = __atomic_exchange_n(&mtx->state, 0u, __ATOMIC_RELEASE);
    if (prev == 2u)
        msvcp_wake_addr(&mtx->state, 0);
    return THRD_SUCCESS;
}

__declspec(dllexport) void* _Mtx_getconcrtcs(DuetMtxImp* mtx)
{
    return (void*)mtx;
}

__declspec(dllexport) void _Mtx_clear_owner(DuetMtxImp* mtx)
{
    if (!mtx)
        return;
    mtx->owner_tid = 0;
    mtx->count = 0;
}

__declspec(dllexport) void _Mtx_reset_owner(DuetMtxImp* mtx)
{
    if (!mtx)
        return;
    mtx->owner_tid = msvcp_current_tid();
    mtx->count = 1;
}

__declspec(dllexport) void _Cnd_init_in_situ(DuetCndImp* cond)
{
    if (!cond)
        return;
    cond->seq = 0;
    cond->waiters = 0;
}

__declspec(dllexport) int _Cnd_init(DuetCndImp** cond)
{
    if (!cond)
        return THRD_ERROR;
    DuetCndImp* c = (DuetCndImp*)msvcp_alloc(sizeof(DuetCndImp));
    if (!c)
        return THRD_NOMEM;
    _Cnd_init_in_situ(c);
    *cond = c;
    return THRD_SUCCESS;
}

__declspec(dllexport) void _Cnd_destroy_in_situ(DuetCndImp* cond)
{
    if (!cond)
        return;
    cond->seq = 0;
    cond->waiters = 0;
}

__declspec(dllexport) void _Cnd_destroy(DuetCndImp* cond)
{
    if (!cond)
        return;
    _Cnd_destroy_in_situ(cond);
    msvcp_free(cond);
}

__declspec(dllexport) int _Cnd_wait(DuetCndImp* cond, DuetMtxImp* mtx)
{
    if (!cond || !mtx)
        return THRD_ERROR;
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
        return THRD_ERROR;
    unsigned int snap = __atomic_load_n(&cond->seq, __ATOMIC_ACQUIRE);
    long ms = xt ? _Xtime_diff_to_millis(xt) : 0;
    __atomic_fetch_add(&cond->waiters, 1u, __ATOMIC_RELAXED);
    _Mtx_unlock(mtx);
    if (ms > 0)
        (void)msvcp_wait_addr(&cond->seq, &snap, 4, (unsigned long long)ms);
    __atomic_fetch_sub(&cond->waiters, 1u, __ATOMIC_RELAXED);
    _Mtx_lock(mtx);
    unsigned int after = __atomic_load_n(&cond->seq, __ATOMIC_ACQUIRE);
    return (after != snap) ? THRD_SUCCESS : THRD_TIMEDOUT;
}

__declspec(dllexport) int _Cnd_signal(DuetCndImp* cond)
{
    if (!cond)
        return THRD_ERROR;
    __atomic_fetch_add(&cond->seq, 1u, __ATOMIC_RELEASE);
    if (__atomic_load_n(&cond->waiters, __ATOMIC_RELAXED) > 0)
        msvcp_wake_addr(&cond->seq, 0);
    return THRD_SUCCESS;
}

__declspec(dllexport) int _Cnd_broadcast(DuetCndImp* cond)
{
    if (!cond)
        return THRD_ERROR;
    __atomic_fetch_add(&cond->seq, 1u, __ATOMIC_RELEASE);
    if (__atomic_load_n(&cond->waiters, __ATOMIC_RELAXED) > 0)
        msvcp_wake_addr(&cond->seq, 1);
    return THRD_SUCCESS;
}

__declspec(dllexport) void _Cnd_register_at_thread_exit(DuetCndImp* cond, DuetMtxImp* mtx, int* p)
{
    (void)cond;
    (void)mtx;
    (void)p;
}

__declspec(dllexport) void _Cnd_unregister_at_thread_exit(DuetMtxImp* mtx)
{
    (void)mtx;
}

__declspec(dllexport) void _Cnd_do_broadcast_at_thread_exit(void) {}

typedef int (*DuetThrdStart_t)(void*);

typedef struct DuetThrdState
{
    DuetThrdStart_t fn;
    void* arg;
    volatile unsigned int done;
    int result;
    volatile unsigned int detached;
} DuetThrdState;

static unsigned int msvcp_thrd_trampoline(void* raw)
{
    DuetThrdState* st = (DuetThrdState*)raw;
    int rc = st->fn ? st->fn(st->arg) : 0;
    st->result = rc;
    __atomic_store_n(&st->done, 1u, __ATOMIC_RELEASE);
    msvcp_wake_addr(&st->done, 1);
    if (__atomic_load_n(&st->detached, __ATOMIC_ACQUIRE))
        msvcp_free(st);
    return (unsigned int)rc;
}

__declspec(dllexport) int _Thrd_start(DuetThrdT* thr, DuetThrdStart_t func, void* arg)
{
    if (!thr || !func)
        return THRD_ERROR;
    DuetThrdState* st = (DuetThrdState*)msvcp_alloc(sizeof(DuetThrdState));
    if (!st)
        return THRD_NOMEM;
    st->fn = func;
    st->arg = arg;
    st->done = 0;
    st->result = 0;
    st->detached = 0;
    long long h = -1;
    __asm__ volatile("int $0x80"
                     : "=a"(h)
                     : "a"((long long)45) /* SYS_THREAD_CREATE */, "D"((long long)msvcp_thrd_trampoline),
                       "S"((long long)st)
                     : "memory");
    if (h < 0)
    {
        msvcp_free(st);
        return THRD_ERROR;
    }
    thr->hnd = (void*)st;
    thr->id = (unsigned int)(h & 0xFFFFFFFFu);
    return THRD_SUCCESS;
}

__declspec(dllexport) int _Thrd_join(DuetThrdT thr, int* res)
{
    DuetThrdState* st = (DuetThrdState*)thr.hnd;
    if (!st)
        return THRD_ERROR;
    while (__atomic_load_n(&st->done, __ATOMIC_ACQUIRE) == 0u)
    {
        unsigned int zero = 0u;
        (void)msvcp_wait_addr(&st->done, &zero, 4, 0xFFFFFFFFULL);
    }
    if (res)
        *res = st->result;
    msvcp_free(st);
    return THRD_SUCCESS;
}

__declspec(dllexport) int _Thrd_detach(DuetThrdT thr)
{
    DuetThrdState* st = (DuetThrdState*)thr.hnd;
    if (!st)
        return THRD_ERROR;
    __atomic_store_n(&st->detached, 1u, __ATOMIC_RELEASE);
    if (__atomic_load_n(&st->done, __ATOMIC_ACQUIRE) != 0u)
        msvcp_free(st);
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
        msvcp_sleep_ms((unsigned long long)ms);
    else
        msvcp_yield();
}

__declspec(dllexport) void _Thrd_yield(void)
{
    msvcp_yield();
}

__declspec(dllexport) unsigned int _Thrd_hardware_concurrency(void)
{
    return 4u;
}
