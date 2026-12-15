/* b1m: _Mtx_timedlock lost-wakeup regression. Includes the shipping msvcp140.c with
 * DUETOS_MSVCP140_HOST_FUTEX, so its futex / clock / thread-id primitives come from this
 * file: a strict single-wake FIFO futex and a clock only the test advances.
 *
 * Why a host test: WakeByAddressSingle's contract wakes AT LEAST one waiter, and the
 * DuetOS kernel's SYS_WAKE_BY_ADDRESS (DoWakeByAddress) wakes the whole bucket. On
 * DuetOS every waiter is therefore woken on each contended unlock, which hides a mutex
 * that relies on its own hand-off. This model wakes exactly one waiter (the minimum the
 * contract allows), so a lost wakeup strands a thread here.
 *
 * Scenario (deterministic; real threads, scripted interleaving):
 *   main holds the mutex; A sleeps in _Mtx_timedlock (30 ms) and B in _Mtx_lock, in that
 *   queue order. main unlocks: the single wake goes to A and A is held before it returns.
 *   main moves the clock past A's deadline and retakes the mutex on the fast path (0 -> 1),
 *   then lets A run. A must time out AND leave the word contended (2), because it consumed
 *   the wake meant for "a waiter": main's next unlock must still wake B.
 * The old ordering tested the deadline before re-marking 1 -> 2, so A returned with the
 * word at 1, main's unlock saw prev == 1 and skipped the wake, and B slept forever.
 *
 * Properties asserted: A returns THRD_TIMEDOUT; the word is 2 after A leaves; B acquires
 * after main's unlock (bounded real-time wait); the word ends 0. */
#define _POSIX_C_SOURCE 200809L /* nanosleep / clock_gettime under the host's strict -std */
#include <setjmp.h>

#define DUETOS_MSVCP140_HOST_TEST 1
#define DUETOS_MSVCP140_HOST_FUTEX 1
#define size_t msvcp_size_t
#pragma push_macro("__declspec")
#undef __declspec
#define __declspec(x)
static long long msvcp_random_bytes(void* buf, unsigned long long len);
static void msvcp_random_device_failed(void) __attribute__((noreturn));
#include "../../userland/libs/msvcp140/msvcp140.c"
#pragma pop_macro("__declspec")
#undef size_t

#include "w2a_c_check.h"

#include <pthread.h>
#include <sched.h>
#include <time.h>

static long long msvcp_random_bytes(void* buf, unsigned long long len)
{
    return w2a_mock_random_bytes(buf, len);
}

static void msvcp_random_device_failed(void)
{
    for (;;)
    {
    }
}

enum
{
    kRoleMain = 0,
    kRoleA = 1,
    kRoleB = 2,
    kRoleCount = 3
};

/* ---- scripted futex + clock ------------------------------------------------------
 * g_fx guards every field below. The compare-and-enqueue in msvcp_wait_addr runs under
 * g_fx and so does msvcp_wake_addr, so a waiter that saw the old value is queued before
 * any wake issued after the store it raced with: real futex semantics. */
typedef struct FxWaiter
{
    volatile void* addr;
    int role;
    int woken;
    struct FxWaiter* next;
} FxWaiter;

static pthread_mutex_t g_fx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_fx_cv = PTHREAD_COND_INITIALIZER;
static FxWaiter* g_fx_head;
static int g_sleeping[kRoleCount]; /* waiters of each role currently queued */
static int g_hold_role = -1;       /* this role, once woken, parks until g_release */
static int g_held;
static int g_release;
static unsigned long long g_clock = 1000000ULL; /* 100 ns units; only the test moves it */

static _Thread_local int t_role = kRoleMain;
static _Thread_local unsigned int t_tid = 1;

static long long msvcp_wait_addr(volatile void* addr, const void* cmp, unsigned long long sz, unsigned long long ms)
{
    /* The scripted clock drives deadlines; a real timeout return is only ever a spurious
     * wake, so ignoring `ms` keeps the model inside the contract. */
    (void)ms;
    if (sz != 4)
    {
        return 1;
    }
    pthread_mutex_lock(&g_fx);
    if (__atomic_load_n((volatile unsigned int*)addr, __ATOMIC_SEQ_CST) != *(const unsigned int*)cmp)
    {
        pthread_mutex_unlock(&g_fx);
        return 1;
    }
    FxWaiter self = {addr, t_role, 0, (FxWaiter*)0};
    FxWaiter** tail = &g_fx_head;
    while (*tail)
    {
        tail = &(*tail)->next;
    }
    *tail = &self;
    ++g_sleeping[t_role];
    pthread_cond_broadcast(&g_fx_cv);
    while (!self.woken)
    {
        pthread_cond_wait(&g_fx_cv, &g_fx);
    }
    --g_sleeping[t_role];
    if (t_role == g_hold_role)
    {
        g_held = 1;
        pthread_cond_broadcast(&g_fx_cv);
        while (!g_release)
        {
            pthread_cond_wait(&g_fx_cv, &g_fx);
        }
        g_held = 0;
        g_hold_role = -1;
    }
    pthread_mutex_unlock(&g_fx);
    return 1;
}

/* Strict: wake_all == 0 wakes exactly the oldest waiter on `addr`. */
static void msvcp_wake_addr(volatile void* addr, int wake_all)
{
    pthread_mutex_lock(&g_fx);
    FxWaiter** link = &g_fx_head;
    while (*link)
    {
        FxWaiter* w = *link;
        if (w->addr != addr)
        {
            link = &w->next;
            continue;
        }
        *link = w->next;
        w->woken = 1;
        if (!wake_all)
        {
            break;
        }
    }
    pthread_cond_broadcast(&g_fx_cv);
    pthread_mutex_unlock(&g_fx);
}

static void msvcp_sleep_ms(unsigned long long ms)
{
    struct timespec ts = {(time_t)(ms / 1000ULL), (long)((ms % 1000ULL) * 1000000ULL)};
    nanosleep(&ts, (struct timespec*)0);
}

void msvcp_yield(void)
{
    sched_yield();
}

static unsigned long long msvcp_perf_counter(void)
{
    return __atomic_load_n(&g_clock, __ATOMIC_SEQ_CST);
}

static unsigned int msvcp_current_tid(void)
{
    return t_tid;
}

/* ---- test ---------------------------------------------------------------------- */

static DuetMtxImp g_mtx;
static int g_a_rc = -1;
static int g_b_rc = -1;
static int g_b_done;

static unsigned int mtx_word(void)
{
    return __atomic_load_n(&g_mtx.state, __ATOMIC_SEQ_CST);
}

/* Block (real time, bounded) until pred() holds under g_fx. Returns 1 on success. */
static int wait_for(int (*pred)(void), int timeout_ms)
{
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += timeout_ms / 1000;
    deadline.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L)
    {
        ++deadline.tv_sec;
        deadline.tv_nsec -= 1000000000L;
    }
    pthread_mutex_lock(&g_fx);
    int ok = pred();
    while (!ok)
    {
        if (pthread_cond_timedwait(&g_fx_cv, &g_fx, &deadline) != 0)
        {
            ok = pred();
            break;
        }
        ok = pred();
    }
    pthread_mutex_unlock(&g_fx);
    return ok;
}

static int a_sleeping(void)
{
    return g_sleeping[kRoleA] == 1;
}

static int b_sleeping(void)
{
    return g_sleeping[kRoleB] == 1;
}

static int a_held(void)
{
    return g_held;
}

static int b_done(void)
{
    return g_b_done;
}

static void* thread_a(void* arg)
{
    (void)arg;
    t_role = kRoleA;
    t_tid = 2;
    DuetXtime xt;
    xtime_get(&xt, 1);
    xt.nsec += 30L * 1000000L; /* 30 ms on the scripted clock */
    if (xt.nsec >= 1000000000L)
    {
        ++xt.sec;
        xt.nsec -= 1000000000L;
    }
    g_a_rc = _Mtx_timedlock(&g_mtx, &xt);
    if (g_a_rc == THRD_SUCCESS)
    {
        _Mtx_unlock(&g_mtx);
    }
    return (void*)0;
}

static void* thread_b(void* arg)
{
    (void)arg;
    t_role = kRoleB;
    t_tid = 3;
    g_b_rc = _Mtx_lock(&g_mtx);
    _Mtx_unlock(&g_mtx);
    pthread_mutex_lock(&g_fx);
    g_b_done = 1;
    pthread_cond_broadcast(&g_fx_cv);
    pthread_mutex_unlock(&g_fx);
    return (void*)0;
}

/* A stranded B is left blocked; process exit reaps it. */
static void test_timeout_hands_on_contended_mark(void)
{
    _Mtx_init_in_situ(&g_mtx, 1 /* _Mtx_plain */);
    W2A_EXPECT(_Mtx_lock(&g_mtx) == THRD_SUCCESS);
    W2A_EXPECT(mtx_word() == 1);

    pthread_mutex_lock(&g_fx);
    g_hold_role = kRoleA;
    pthread_mutex_unlock(&g_fx);

    pthread_t ta;
    pthread_t tb;
    W2A_EXPECT(pthread_create(&ta, (const pthread_attr_t*)0, thread_a, (void*)0) == 0);
    W2A_EXPECT(wait_for(a_sleeping, 5000));
    W2A_EXPECT(mtx_word() == 2); /* A marked it contended before sleeping */
    W2A_EXPECT(pthread_create(&tb, (const pthread_attr_t*)0, thread_b, (void*)0) == 0);
    W2A_EXPECT(wait_for(b_sleeping, 5000));

    _Mtx_unlock(&g_mtx); /* 2 -> 0, wakes exactly A (queue head); A parks */
    W2A_EXPECT(wait_for(a_held, 5000));
    pthread_mutex_lock(&g_fx);
    W2A_EXPECT(g_sleeping[kRoleB] == 1); /* the single wake left B asleep */
    pthread_mutex_unlock(&g_fx);

    __atomic_add_fetch(&g_clock, 40ULL * 10000ULL, __ATOMIC_SEQ_CST); /* past A's 30 ms deadline */
    W2A_EXPECT(_Mtx_trylock(&g_mtx) == THRD_SUCCESS);                 /* fast path: 0 -> 1 */
    W2A_EXPECT(mtx_word() == 1);

    pthread_mutex_lock(&g_fx);
    g_release = 1;
    pthread_cond_broadcast(&g_fx_cv);
    pthread_mutex_unlock(&g_fx);
    W2A_EXPECT(pthread_join(ta, (void**)0) == 0);
    W2A_EXPECT(g_a_rc == THRD_TIMEDOUT);
    W2A_EXPECT(mtx_word() == 2); /* the regression: the old ordering left 1 here */

    _Mtx_unlock(&g_mtx); /* must wake B */
    const int finished = wait_for(b_done, 2000);
    W2A_EXPECT(finished); /* old ordering: B stranded forever */
    if (!finished)
    {
        return;
    }
    W2A_EXPECT(pthread_join(tb, (void**)0) == 0);
    W2A_EXPECT(g_b_rc == THRD_SUCCESS);
    W2A_EXPECT(mtx_word() == 0);
}

int main(void)
{
    test_timeout_hands_on_contended_mark();
    return w2a_finish("b1m_msvcp140_mtx_timedlock");
}
