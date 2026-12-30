/* Waitable timers, timer-queue timers and registered waits of the 64-bit
 * kernel32 (kernel32_timer.c), with real threads.
 *
 * The mock kernel below has 63 event rows like the real one. A handle carries
 * the generation of its row, so a call on a closed handle is seen. */
#define _DEFAULT_SOURCE 1
#include "w2a_c_check.h"

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdlib.h>
#include <time.h>

#define __declspec(x)
#define __stdcall
#define asm __asm__
#include "../../userland/libs/kernel32/kernel32_timer.c"
#undef asm
#undef __stdcall
#undef __declspec

/* ---- mock kernel ------------------------------------------------- */
#define ROWS 64
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cv = PTHREAD_COND_INITIALIZER;
static struct
{
    unsigned gen;
    int open, manual, signaled;
} g_ev[ROWS];
static int g_bad_handle_calls = 0;
static int g_events_open = 0;
static int g_fail_events = 0;
static int g_fail_threads = 0;
static int g_thread_calls = 0;
static long long g_next_tid = 100;
static unsigned char g_alive[65536];
static _Thread_local long long g_tid = 0;
static _Thread_local unsigned g_last_error = 0;

/* The TU under test tells CloseHandle about its timers through this. */
void kernel32_timer_closed(HANDLE h) __attribute__((weak));

static long long new_tid_locked(void)
{
    const long long tid = g_next_tid++;
    g_alive[tid] = 1;
    return tid;
}
long long syscall_get_tid(void)
{
    if (g_tid == 0)
    {
        pthread_mutex_lock(&g_mu);
        g_tid = new_tid_locked();
        pthread_mutex_unlock(&g_mu);
    }
    return g_tid;
}
void syscall_yield(void)
{
    sched_yield();
}
void Sleep(DWORD ms)
{
    struct timespec ts = {ms / 1000, (long)(ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
}
ULONGLONG GetTickCount64(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (ULONGLONG)ts.tv_sec * 1000ULL + (ULONGLONG)ts.tv_nsec / 1000000ULL;
}
void GetSystemTimeAsFileTime(long long* ft)
{
    *ft = 132000000000000000LL;
}
void SetLastError(DWORD e)
{
    g_last_error = e;
}
static int row_of_locked(HANDLE h)
{
    const unsigned long long v = (unsigned long long)h;
    const unsigned row = (unsigned)(v & 0x3Fu);
    if ((v & 0xFC0u) != 0x300u || row == 0 || !g_ev[row].open || g_ev[row].gen != (v >> 12))
    {
        ++g_bad_handle_calls;
        return -1;
    }
    return (int)row;
}
HANDLE CreateEventW(void* sec, BOOL manual, BOOL initial, const WCHAR_t* name)
{
    (void)sec;
    (void)name;
    HANDLE h = (HANDLE)0;
    pthread_mutex_lock(&g_mu);
    for (int i = 1; i < ROWS && !g_fail_events; ++i)
    {
        if (g_ev[i].open)
            continue;
        g_ev[i].open = 1;
        g_ev[i].manual = manual;
        g_ev[i].signaled = initial;
        ++g_ev[i].gen;
        ++g_events_open;
        h = (HANDLE)(((unsigned long long)g_ev[i].gen << 12) | 0x300u | (unsigned)i);
        break;
    }
    pthread_mutex_unlock(&g_mu);
    if (h == (HANDLE)0)
        SetLastError(8u);
    return h;
}
/* A thread is terminated inside the next kernel call of the chosen kind. */
static long long g_kill_in_wait = 0;
static long long g_kill_in_set_event = 0;
static void die_here_locked(long long* victim)
{
    if (*victim == 0 || *victim != g_tid)
        return;
    *victim = 0;
    g_alive[g_tid] = 0;
    pthread_mutex_unlock(&g_mu);
    pthread_exit(NULL);
}
static BOOL set_event_state(HANDLE h, int signaled)
{
    (void)syscall_get_tid();
    pthread_mutex_lock(&g_mu);
    if (signaled)
        die_here_locked(&g_kill_in_set_event);
    const int row = row_of_locked(h);
    if (row > 0)
        g_ev[row].signaled = signaled;
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mu);
    return row > 0;
}
BOOL SetEvent(HANDLE h)
{
    return set_event_state(h, 1);
}
BOOL ResetEvent(HANDLE h)
{
    return set_event_state(h, 0);
}
BOOL CloseHandle(HANDLE h)
{
    const unsigned long long v = (unsigned long long)h;
    if (v >= 0x400u && v < 0x418u)
        return 1; /* a thread */
    if (kernel32_timer_closed)
        kernel32_timer_closed(h);
    pthread_mutex_lock(&g_mu);
    const int row = row_of_locked(h);
    if (row > 0)
    {
        g_ev[row].open = 0;
        --g_events_open;
    }
    pthread_mutex_unlock(&g_mu);
    return row > 0;
}
DWORD kernel32_wait_multiple_objects_ex(DWORD n, const HANDLE* hs, BOOL all, DWORD ms, BOOL alertable)
{
    (void)all;
    (void)alertable;
    struct timespec end;
    clock_gettime(CLOCK_REALTIME, &end);
    const unsigned long long ns = (unsigned long long)end.tv_nsec + (unsigned long long)(ms % 1000u) * 1000000ULL;
    end.tv_sec += (time_t)(ms / 1000u + ns / 1000000000ULL);
    end.tv_nsec = (long)(ns % 1000000000ULL);
    DWORD rv = 0xFFFFFFFFu;
    pthread_mutex_lock(&g_mu);
    if (n == 0 || n > 64)
        goto out;
    for (DWORD i = 0; i < n; ++i)
        if (row_of_locked(hs[i]) < 0)
        {
            --g_bad_handle_calls; /* refused, as the real call does */
            goto out;
        }
    for (;;)
    {
        die_here_locked(&g_kill_in_wait);
        for (DWORD i = 0; i < n; ++i)
        {
            const unsigned row = (unsigned)((unsigned long long)hs[i] & 0x3Fu);
            /* A handle closed during the wait stays an object nobody signals. */
            if (!g_ev[row].open || g_ev[row].gen != ((unsigned long long)hs[i] >> 12) || !g_ev[row].signaled)
                continue;
            if (!g_ev[row].manual)
                g_ev[row].signaled = 0;
            rv = i;
            goto out;
        }
        if (ms == 0)
        {
            rv = 0x102u;
            goto out;
        }
        if (ms == 0xFFFFFFFFu)
            pthread_cond_wait(&g_cv, &g_mu);
        else if (pthread_cond_timedwait(&g_cv, &g_mu, &end) == ETIMEDOUT)
            ms = 0;
    }
out:
    pthread_mutex_unlock(&g_mu);
    return rv;
}
long long kernel32_pipe_ext_op(unsigned long long op, unsigned long long a, unsigned long long b)
{
    (void)b;
    if (op != 9u /* kWin32ExtThreadAlive */)
        abort();
    pthread_mutex_lock(&g_mu);
    const int alive = a < sizeof(g_alive) && g_alive[a];
    pthread_mutex_unlock(&g_mu);
    return alive;
}
struct start
{
    ThreadStartFn fn;
    void* arg;
    long long tid;
};
static void* thread_main(void* raw)
{
    struct start s = *(struct start*)raw;
    free(raw);
    g_tid = s.tid;
    (void)s.fn(s.arg);
    pthread_mutex_lock(&g_mu);
    g_alive[s.tid] = 0;
    pthread_mutex_unlock(&g_mu);
    return NULL;
}
HANDLE CreateThread(void* sa, SIZE_T stack, ThreadStartFn fn, void* arg, DWORD flags, DWORD* tid)
{
    (void)sa;
    (void)stack;
    (void)flags;
    struct start* s = malloc(sizeof(*s));
    s->fn = fn;
    s->arg = arg;
    pthread_mutex_lock(&g_mu);
    s->tid = new_tid_locked();
    const int fail = g_fail_threads;
    ++g_thread_calls;
    pthread_mutex_unlock(&g_mu);
    if (tid)
        *tid = fail ? 0u : (DWORD)s->tid;
    pthread_t t;
    if (fail || pthread_create(&t, NULL, thread_main, s) != 0)
    {
        free(s);
        return (HANDLE)0;
    }
    pthread_detach(t);
    return (HANDLE)0x401;
}
static int g_apcs = 0;
DWORD QueueUserAPC(PAPCFUNC fn, HANDLE thread, unsigned long long data)
{
    (void)fn;
    (void)thread;
    (void)data;
    __atomic_add_fetch(&g_apcs, 1, __ATOMIC_SEQ_CST);
    return 1;
}

/* ---- helpers ------------------------------------------------------ */
static DWORD wait_ms(HANDLE h, DWORD ms)
{
    return kernel32_wait_multiple_objects_ex(1u, &h, 0, ms, 0);
}
static int g_fired = 0;
static int g_last_reason = -1;
static HANDLE g_cb_event;
static int g_block_callback = 0;
static void on_fire(void* arg, unsigned char timed_out)
{
    __atomic_store_n(&g_last_reason, (int)timed_out, __ATOMIC_SEQ_CST);
    __atomic_add_fetch((int*)arg, 1, __ATOMIC_SEQ_CST);
    SetEvent(g_cb_event);
    while (__atomic_load_n(&g_block_callback, __ATOMIC_SEQ_CST))
        Sleep(1);
}
static int fired(void)
{
    return __atomic_load_n(&g_fired, __ATOMIC_SEQ_CST);
}
static int bad_calls(void)
{
    pthread_mutex_lock(&g_mu);
    const int n = g_bad_handle_calls;
    pthread_mutex_unlock(&g_mu);
    return n;
}
static void set_flag(int* flag, int value)
{
    pthread_mutex_lock(&g_mu);
    *flag = value;
    pthread_mutex_unlock(&g_mu);
}
/* At least `want` callbacks within two seconds. */
static int wait_fired(int want)
{
    for (int i = 0; i < 400 && fired() < want; ++i)
        Sleep(5);
    return fired() >= want;
}
static void fresh(void)
{
    __atomic_store_n(&g_fired, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_last_reason, -1, __ATOMIC_SEQ_CST);
    ResetEvent(g_cb_event);
}

/* ---- waitable timers ---------------------------------------------- */
static void test_create_close_rounds(void)
{
    int ok = 1;
    for (int i = 0; i < 200 && ok; ++i)
    {
        HANDLE t = CreateWaitableTimerW((void*)0, i & 1, (const WCHAR_t*)0);
        ok = t != (HANDLE)0 && CloseHandle(t);
    }
    W2A_EXPECT(ok);

    /* Every row at once, then one more: NULL, and nothing is lost by it. */
    HANDLE all[ROWS] = {0};
    int n = 0;
    while (n < ROWS && (all[n] = CreateWaitableTimerW((void*)0, 1, (const WCHAR_t*)0)) != (HANDLE)0)
        ++n;
    W2A_EXPECT(n >= 60);
    for (int i = 0; i < n; ++i)
        CloseHandle(all[i]);

    set_flag(&g_fail_events, 1);
    W2A_EXPECT(CreateWaitableTimerW((void*)0, 1, (const WCHAR_t*)0) == (HANDLE)0);
    set_flag(&g_fail_events, 0);
}

static void apc_routine(void* arg, unsigned lo, unsigned hi)
{
    (void)arg;
    (void)lo;
    (void)hi;
}

static void test_waitable_fires_and_close_stops_it(void)
{
    HANDLE t = CreateWaitableTimerW((void*)0, 0, (const WCHAR_t*)0);
    long long due = -200000LL; /* 20 ms */
    W2A_EXPECT(SetWaitableTimer(t, &due, 20, apc_routine, (void*)0, 0));
    W2A_EXPECT(wait_ms(t, 2000u) == 0u && wait_ms(t, 2000u) == 0u); /* periodic */
    W2A_EXPECT(__atomic_load_n(&g_apcs, __ATOMIC_SEQ_CST) >= 1);
    CloseHandle(t);
    W2A_EXPECT(!SetWaitableTimer(t, &due, 0, (void*)0, (void*)0, 0) && g_last_error == 6u);
    const int bad = bad_calls();
    /* The row goes to somebody else's event; the old timer must not set it. */
    HANDLE other = CreateEventW((void*)0, 1, 0, (const WCHAR_t*)0);
    Sleep(100);
    W2A_EXPECT(bad_calls() == bad);
    W2A_EXPECT(wait_ms(other, 0u) == 0x102u);
    CloseHandle(other);

    /* The extremes of a relative due time: now, and never in our lifetime. */
    t = CreateWaitableTimerW((void*)0, 1, (const WCHAR_t*)0);
    due = -1;
    W2A_EXPECT(SetWaitableTimer(t, &due, 0, (void*)0, (void*)0, 0) && wait_ms(t, 2000u) == 0u);
    due = -9223372036854775807LL - 1;
    W2A_EXPECT(SetWaitableTimer(t, &due, 0, (void*)0, (void*)0, 0) && wait_ms(t, 60u) == 0x102u);
    W2A_EXPECT(CancelWaitableTimer(t) && !CancelWaitableTimer((HANDLE)0));
    CloseHandle(t);
}

/* ---- timer queues ------------------------------------------------- */
static void test_queue_timer(void)
{
    HANDLE t = (HANDLE)0;
    fresh();
    W2A_EXPECT(CreateTimerQueueTimer(&t, (HANDLE)0, (void*)on_fire, &g_fired, 50u, 0u, 0u));
    W2A_EXPECT(wait_fired(1) && __atomic_load_n(&g_last_reason, __ATOMIC_SEQ_CST) == 1);
    Sleep(60);
    W2A_EXPECT(fired() == 1);
    W2A_EXPECT(DeleteTimerQueueTimer((HANDLE)0, t, (HANDLE)-1LL));
    W2A_EXPECT(!DeleteTimerQueueTimer((HANDLE)0, t, (HANDLE)-1LL) && g_last_error == 6u);
}

static void test_registered_wait(void)
{
    HANDLE ev = CreateEventW((void*)0, 0, 0, (const WCHAR_t*)0);
    HANDLE w = (HANDLE)0;
    fresh();
    W2A_EXPECT(RegisterWaitForSingleObject(&w, ev, (void*)on_fire, &g_fired, 0xFFFFFFFFu, 0u));
    Sleep(30);
    W2A_EXPECT(fired() == 0);
    SetEvent(ev);
    W2A_EXPECT(wait_fired(1) && __atomic_load_n(&g_last_reason, __ATOMIC_SEQ_CST) == 0);
    W2A_EXPECT(UnregisterWaitEx(w, (HANDLE)-1LL));
    CloseHandle(ev);
}

/* Periodic, changed, and gone with its queue. */
static void test_queue_periodic(void)
{
    HANDLE q = CreateTimerQueue();
    HANDLE q2 = CreateTimerQueue();
    HANDLE t = (HANDLE)0;
    W2A_EXPECT(q != (HANDLE)0 && q != q2);
    fresh();
    W2A_EXPECT(CreateTimerQueueTimer(&t, q, (void*)on_fire, &g_fired, 0u, 10u, 0u));
    W2A_EXPECT(wait_fired(3));
    W2A_EXPECT(DeleteTimerQueue(q2)); /* not this timer's queue */
    const int before = fired();
    W2A_EXPECT(wait_fired(before + 1));
    W2A_EXPECT(ChangeTimerQueueTimer(q, t, 0xFFFFFFFFu, 0u));
    Sleep(30);
    const int stopped = fired();
    Sleep(50);
    W2A_EXPECT(fired() == stopped);
    W2A_EXPECT(ChangeTimerQueueTimer(q, t, 1u, 0u) && wait_fired(stopped + 1));
    W2A_EXPECT(DeleteTimerQueue(q) || g_last_error == 997u);
    Sleep(20);
    W2A_EXPECT(!ChangeTimerQueueTimer(q, t, 1u, 0u) && g_last_error == 6u);

    /* Once only, whatever the period says; no callback is an error. */
    fresh();
    W2A_EXPECT(CreateTimerQueueTimer(&t, (HANDLE)0, (void*)on_fire, &g_fired, 0u, 5u, 8u /* WT_EXECUTEONLYONCE */));
    W2A_EXPECT(wait_fired(1));
    Sleep(50);
    W2A_EXPECT(fired() == 1 && DeleteTimerQueueTimer((HANDLE)0, t, (HANDLE)-1LL));
    W2A_EXPECT(!CreateTimerQueueTimer(&t, (HANDLE)0, (void*)0, &g_fired, 0u, 0u, 0u) && g_last_error == 87u);
}

static HANDLE g_self_timer;
static int g_self_result = -1;
static void on_fire_delete_self(void* arg, unsigned char timed_out)
{
    (void)timed_out;
    const int r = DeleteTimerQueueTimer((HANDLE)0, g_self_timer, (HANDLE)-1LL) ? 1 : (int)g_last_error;
    __atomic_store_n(&g_self_result, r, __ATOMIC_SEQ_CST);
    SetEvent((HANDLE)arg);
}

/* The three ways to delete a timer whose callback runs. */
static void test_delete_while_running(void)
{
    HANDLE t = (HANDLE)0;
    HANDLE done = CreateEventW((void*)0, 1, 0, (const WCHAR_t*)0);
    __atomic_store_n(&g_block_callback, 1, __ATOMIC_SEQ_CST);
    fresh();
    W2A_EXPECT(CreateTimerQueueTimer(&t, (HANDLE)0, (void*)on_fire, &g_fired, 0u, 0u, 0u) && wait_fired(1));
    W2A_EXPECT(!DeleteTimerQueueTimer((HANDLE)0, t, done) && g_last_error == 997u /* ERROR_IO_PENDING */);
    W2A_EXPECT(wait_ms(done, 30u) == 0x102u);
    __atomic_store_n(&g_block_callback, 0, __ATOMIC_SEQ_CST);
    W2A_EXPECT(wait_ms(done, 2000u) == 0u);

    /* Not running: the event is set at once. */
    ResetEvent(done);
    W2A_EXPECT(CreateTimerQueueTimer(&t, (HANDLE)0, (void*)on_fire, &g_fired, 0xFFFFFFFFu, 0u, 0u));
    W2A_EXPECT(DeleteTimerQueueTimer((HANDLE)0, t, done) && wait_ms(done, 0u) == 0u);

    /* From its own callback, which cannot wait for itself. */
    ResetEvent(done);
    W2A_EXPECT(CreateTimerQueueTimer(&g_self_timer, (HANDLE)0, (void*)on_fire_delete_self, done, 0u, 5u, 0u));
    W2A_EXPECT(wait_ms(done, 2000u) == 0u && __atomic_load_n(&g_self_result, __ATOMIC_SEQ_CST) == 997);
    CloseHandle(done);
}

static void test_registered_wait_forms(void)
{
    HANDLE ev = CreateEventW((void*)0, 0, 0, (const WCHAR_t*)0);
    HANDLE w = (HANDLE)0;

    /* No signal: the timeout calls back, again and again unless once. */
    fresh();
    W2A_EXPECT(RegisterWaitForSingleObject(&w, ev, (void*)on_fire, &g_fired, 10u, 0u));
    W2A_EXPECT(wait_fired(3) && __atomic_load_n(&g_last_reason, __ATOMIC_SEQ_CST) == 1);
    W2A_EXPECT(UnregisterWaitEx(w, (HANDLE)-1LL));
    fresh();
    W2A_EXPECT(RegisterWaitForSingleObject(&w, ev, (void*)on_fire, &g_fired, 10u, 8u));
    W2A_EXPECT(wait_fired(1));
    Sleep(60);
    W2A_EXPECT(fired() == 1 && UnregisterWaitEx(w, (HANDLE)-1LL));

    /* A timeout of 0 asks for the state now. */
    fresh();
    SetEvent(ev);
    W2A_EXPECT(RegisterWaitForSingleObject(&w, ev, (void*)on_fire, &g_fired, 0u, 8u));
    W2A_EXPECT(wait_fired(1) && __atomic_load_n(&g_last_reason, __ATOMIC_SEQ_CST) == 0);
    W2A_EXPECT(UnregisterWaitEx(w, (HANDLE)-1LL));

    /* After UnregisterWait the next signal belongs to the program. */
    int ok = 1;
    for (int i = 0; i < 100 && ok; ++i)
    {
        fresh();
        ok = RegisterWaitForSingleObject(&w, ev, (void*)on_fire, &g_fired, 0xFFFFFFFFu, 0u);
        if (i & 1)
            Sleep(1);
        ok = ok && UnregisterWait(w);
        SetEvent(ev);
        ok = ok && wait_ms(ev, 1000u) == 0u && fired() == 0;
    }
    W2A_EXPECT(ok);

    /* The object is closed while it is waited for: the others go on. */
    HANDLE gone = CreateEventW((void*)0, 0, 0, (const WCHAR_t*)0);
    HANDLE w2 = (HANDLE)0;
    fresh();
    W2A_EXPECT(RegisterWaitForSingleObject(&w2, gone, (void*)on_fire, &g_fired, 0xFFFFFFFFu, 0u));
    CloseHandle(gone);
    W2A_EXPECT(RegisterWaitForSingleObject(&w, ev, (void*)on_fire, &g_fired, 0xFFFFFFFFu, 0u));
    SetEvent(ev);
    W2A_EXPECT(wait_fired(1));
    W2A_EXPECT(UnregisterWaitEx(w, (HANDLE)-1LL) && UnregisterWaitEx(w2, (HANDLE)-1LL));

    W2A_EXPECT(!RegisterWaitForSingleObject(&w, (HANDLE)0, (void*)on_fire, &g_fired, 1u, 0u) && g_last_error == 6u);
    W2A_EXPECT(!UnregisterWait(w) && g_last_error == 6u);
    CloseHandle(ev);
}

/* No thread for the timers: the call fails, and works again later. */
static void test_no_service_thread(void)
{
    HANDLE t = (HANDLE)0;
    set_flag(&g_fail_threads, 1);
    W2A_EXPECT(!CreateTimerQueueTimer(&t, (HANDLE)0, (void*)on_fire, &g_fired, 0u, 0u, 0u) && g_last_error == 8u);
    HANDLE wt = CreateWaitableTimerW((void*)0, 1, (const WCHAR_t*)0);
    long long due = -1;
    W2A_EXPECT(!SetWaitableTimer(wt, &due, 0, (void*)0, (void*)0, 0) && g_last_error == 8u);
    set_flag(&g_fail_threads, 0);
    W2A_EXPECT(SetWaitableTimer(wt, &due, 0, (void*)0, (void*)0, 0) && wait_ms(wt, 2000u) == 0u);
    CloseHandle(wt);
}

static void kill_in(long long* where, long long tid)
{
    pthread_mutex_lock(&g_mu);
    *where = tid;
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mu);
}

static void on_fire_never_returns(void* arg, unsigned char timed_out)
{
    on_fire(arg, timed_out);
    for (;;)
        Sleep(1000);
}

/* What threads leave behind that are terminated, or suspended for good, at the
 * worst moment. None of it may stop a call on another timer, and a terminated
 * thread stops nothing at all. */
static void test_killed_and_suspended_threads(void)
{
    HANDLE a = CreateWaitableTimerW((void*)0, 1, (const WCHAR_t*)0);
    HANDLE b = CreateWaitableTimerW((void*)0, 1, (const WCHAR_t*)0);
    HANDLE q = (HANDLE)0;
    long long due = -1;
    W2A_EXPECT(SetWaitableTimer(a, &due, 0, (void*)0, (void*)0, 0) && wait_ms(a, 2000u) == 0u);

    /* The service thread, while it waits. */
    kill_in(&g_kill_in_wait, (long long)__atomic_load_n(&g_service_owner, __ATOMIC_SEQ_CST));
    Sleep(20);
    W2A_EXPECT(SetWaitableTimer(a, &due, 0, (void*)0, (void*)0, 0) && wait_ms(a, 2000u) == 0u);

    /* The service thread, inside the lock of `a`. */
    due = -500000LL; /* 50 ms */
    W2A_EXPECT(SetWaitableTimer(a, &due, 0, (void*)0, (void*)0, 0));
    kill_in(&g_kill_in_set_event, (long long)__atomic_load_n(&g_service_owner, __ATOMIC_SEQ_CST));
    W2A_EXPECT(wait_ms(a, 150u) == 0x102u); /* it did die there */
    due = -1;
    W2A_EXPECT(SetWaitableTimer(b, &due, 0, (void*)0, (void*)0, 0) && wait_ms(b, 2000u) == 0u);
    W2A_EXPECT(SetWaitableTimer(a, &due, 0, (void*)0, (void*)0, 0) && wait_ms(a, 2000u) == 0u);

    /* A live thread that never leaves the lock of `a`: only `a` is affected. */
    WaitableTimer* row = waitable_lock(a);
    const long long self = syscall_get_tid();
    pthread_mutex_lock(&g_mu);
    const long long suspended = new_tid_locked();
    pthread_mutex_unlock(&g_mu);
    __atomic_store_n(&row->lock, (unsigned long long)suspended, __ATOMIC_SEQ_CST);
    W2A_EXPECT(self != suspended);
    W2A_EXPECT(SetWaitableTimer(b, &due, 0, (void*)0, (void*)0, 0) && wait_ms(b, 2000u) == 0u);
    HANDLE c = CreateWaitableTimerW((void*)0, 1, (const WCHAR_t*)0);
    W2A_EXPECT(c != (HANDLE)0 && CloseHandle(c) && CloseHandle(b));
    fresh();
    W2A_EXPECT(CreateTimerQueueTimer(&q, (HANDLE)0, (void*)on_fire, &g_fired, 0u, 0u, 0u) && wait_fired(1));
    W2A_EXPECT(DeleteTimerQueueTimer((HANDLE)0, q, (HANDLE)-1LL));
    /* It is terminated then: the next caller has the lock. */
    pthread_mutex_lock(&g_mu);
    g_alive[suspended] = 0;
    pthread_mutex_unlock(&g_mu);
    W2A_EXPECT(CloseHandle(a));

    /* A callback's thread is terminated: the delete that waits for it ends. */
    fresh();
    W2A_EXPECT(CreateTimerQueueTimer(&q, (HANDLE)0, (void*)on_fire_never_returns, &g_fired, 0u, 0u, 0u));
    W2A_EXPECT(wait_fired(1));
    CallbackRow* cb = callback_lock(q, 0);
    const unsigned long long runner = cb->runner;
    timer_unlock(&cb->lock);
    pthread_mutex_lock(&g_mu);
    g_alive[runner] = 0;
    pthread_mutex_unlock(&g_mu);
    W2A_EXPECT(DeleteTimerQueueTimer((HANDLE)0, q, (HANDLE)-1LL));
}

/* More objects than one kernel wait takes, and more rows than there are. */
static void test_many_waits(void)
{
    HANDLE ev = CreateEventW((void*)0, 0, 0, (const WCHAR_t*)0);
    HANDLE quiet = CreateEventW((void*)0, 0, 0, (const WCHAR_t*)0);
    HANDLE w[CALLBACK_ROWS + 1];
    int n = 0;
    fresh();
    while (n < 100 && RegisterWaitForSingleObject(&w[n], quiet, (void*)on_fire, &g_fired, 0xFFFFFFFFu, 0u))
        ++n;
    W2A_EXPECT(n == 100);
    W2A_EXPECT(RegisterWaitForSingleObject(&w[n], ev, (void*)on_fire, &g_fired, 0xFFFFFFFFu, 0u));
    ++n;
    for (int i = 1; i <= 3; ++i)
    {
        SetEvent(ev);
        W2A_EXPECT(wait_fired(i));
    }
    while (n <= CALLBACK_ROWS && CreateTimerQueueTimer(&w[n], (HANDLE)0, (void*)on_fire, &g_fired, 0xFFFFFFFFu, 0u, 0u))
        ++n;
    W2A_EXPECT(n == CALLBACK_ROWS && g_last_error == 8u);
    int ok = 1;
    for (int i = 0; i < n; ++i)
        ok = (i <= 100 ? UnregisterWaitEx(w[i], (HANDLE)-1LL) : DeleteTimerQueueTimer((HANDLE)0, w[i], (HANDLE)-1LL)) &&
             ok;
    W2A_EXPECT(ok);
    CloseHandle(ev);
    CloseHandle(quiet);
}

static int g_nested_state = -1;
static long long g_nested_tid = 0;
static void on_fire_waits_for_timer(void* arg, unsigned char timed_out)
{
    (void)timed_out;
    long long due = -100000LL; /* 10 ms */
    HANDLE t = CreateWaitableTimerW((void*)0, 1, (const WCHAR_t*)0);
    const int set = SetWaitableTimer(t, &due, 0, (void*)0, (void*)0, 0);
    __atomic_store_n(&g_nested_state, set ? (int)wait_ms(t, 1500u) : -2, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_nested_tid, syscall_get_tid(), __ATOMIC_SEQ_CST);
    CloseHandle(t);
    __atomic_add_fetch((int*)arg, 1, __ATOMIC_SEQ_CST);
}

/* A callback may wait for another timer, whatever thread its flags ask for. */
static void test_callback_waits_for_timer(void)
{
    static const ULONG flags[] = {0u, 0x4u, 0x20u, 0x80u};
    long long shared = 0;
    for (int i = 0; i < 4; ++i)
    {
        HANDLE q = (HANDLE)0;
        fresh();
        W2A_EXPECT(CreateTimerQueueTimer(&q, (HANDLE)0, (void*)on_fire_waits_for_timer, &g_fired, 0u, 0u, flags[i]));
        W2A_EXPECT(wait_fired(1) && __atomic_load_n(&g_nested_state, __ATOMIC_SEQ_CST) == 0);
        const long long tid = __atomic_load_n(&g_nested_tid, __ATOMIC_SEQ_CST);
        W2A_EXPECT(i < 2 || tid == shared); /* one thread that stays, for all of them */
        shared = tid;
        W2A_EXPECT(DeleteTimerQueueTimer((HANDLE)0, q, (HANDLE)-1LL));
    }
    /* It is terminated while it waits: the next callback gets a new one. */
    kill_in(&g_kill_in_wait, shared);
    Sleep(20);
    HANDLE q = (HANDLE)0;
    fresh();
    W2A_EXPECT(CreateTimerQueueTimer(&q, (HANDLE)0, (void*)on_fire, &g_fired, 0u, 0u, 0x20u) && wait_fired(1));
    W2A_EXPECT(DeleteTimerQueueTimer((HANDLE)0, q, (HANDLE)-1LL));

    /* A callback in the way: one behind it can still be deleted, and never runs. */
    HANDLE behind = (HANDLE)0;
    int never = 0;
    fresh();
    __atomic_store_n(&g_block_callback, 1, __ATOMIC_SEQ_CST);
    W2A_EXPECT(CreateTimerQueueTimer(&q, (HANDLE)0, (void*)on_fire, &g_fired, 0u, 0u, 0x20u) && wait_fired(1));
    W2A_EXPECT(CreateTimerQueueTimer(&behind, (HANDLE)0, (void*)on_fire, &never, 0u, 0u, 0x20u));
    Sleep(30);
    W2A_EXPECT(DeleteTimerQueueTimer((HANDLE)0, behind, (HANDLE)-1LL));
    __atomic_store_n(&g_block_callback, 0, __ATOMIC_SEQ_CST);
    W2A_EXPECT(DeleteTimerQueueTimer((HANDLE)0, q, (HANDLE)-1LL));
    Sleep(30);
    W2A_EXPECT(__atomic_load_n(&never, __ATOMIC_SEQ_CST) == 0);
}

/* No thread for a callback: it comes later, nothing else waits and nothing spins. */
static void test_no_callback_thread(void)
{
    HANDLE ev = CreateEventW((void*)0, 0, 0, (const WCHAR_t*)0);
    HANDLE t = CreateWaitableTimerW((void*)0, 0, (const WCHAR_t*)0);
    HANDLE q = (HANDLE)0;
    HANDLE w = (HANDLE)0;
    int waits = 0;
    long long due = -1;
    fresh();
    W2A_EXPECT(RegisterWaitForSingleObject(&w, ev, (void*)on_fire, &waits, 0xFFFFFFFFu, 0u));
    pthread_mutex_lock(&g_mu);
    g_fail_threads = 1;
    const int before = g_thread_calls;
    pthread_mutex_unlock(&g_mu);
    W2A_EXPECT(CreateTimerQueueTimer(&q, (HANDLE)0, (void*)on_fire, &g_fired, 0u, 0u, 0u));
    SetEvent(ev);
    Sleep(100);
    W2A_EXPECT(SetWaitableTimer(t, &due, 0, (void*)0, (void*)0, 0) && wait_ms(t, 1500u) == 0u);
    Sleep(100);
    pthread_mutex_lock(&g_mu);
    const int tries = g_thread_calls - before;
    g_fail_threads = 0;
    pthread_mutex_unlock(&g_mu);
    W2A_EXPECT(fired() == 0 && __atomic_load_n(&waits, __ATOMIC_SEQ_CST) == 0);
    W2A_EXPECT(tries >= 2 && tries <= 100);
    W2A_EXPECT(wait_fired(1));
    for (int i = 0; i < 400 && __atomic_load_n(&waits, __ATOMIC_SEQ_CST) == 0; ++i)
        Sleep(5);
    Sleep(30);
    W2A_EXPECT(fired() == 1 && __atomic_load_n(&waits, __ATOMIC_SEQ_CST) == 1); /* one signal, one call */
    W2A_EXPECT(DeleteTimerQueueTimer((HANDLE)0, q, (HANDLE)-1LL) && UnregisterWaitEx(w, (HANDLE)-1LL));
    CloseHandle(t);
    CloseHandle(ev);
}

static int g_stop = 0;
static int g_thread_errors = 0;
static void* churn(void* raw)
{
    (void)raw;
    int calls = 0;
    int bad = 0;
    while (!__atomic_load_n(&g_stop, __ATOMIC_SEQ_CST))
    {
        HANDLE t = CreateWaitableTimerW((void*)0, 1, (const WCHAR_t*)0);
        long long due = -10000LL;
        HANDLE q = (HANDLE)0;
        if (t == (HANDLE)0 || !SetWaitableTimer(t, &due, 1, (void*)0, (void*)0, 0) || wait_ms(t, 5000u) != 0u)
            ++bad;
        CloseHandle(t);
        if (!CreateTimerQueueTimer(&q, (HANDLE)0, (void*)on_fire, &calls, 0u, 1u, 0u))
            ++bad;
        Sleep(2);
        if (!DeleteTimerQueueTimer((HANDLE)0, q, (HANDLE)-1LL))
            ++bad;
        /* `calls` is on this stack: nothing may touch it after the delete. */
        const int now = __atomic_load_n(&calls, __ATOMIC_SEQ_CST);
        Sleep(3);
        if (__atomic_load_n(&calls, __ATOMIC_SEQ_CST) != now)
            ++bad;
    }
    __atomic_add_fetch(&g_thread_errors, bad, __ATOMIC_SEQ_CST);
    return NULL;
}

static void test_threads(void)
{
    const int bad = bad_calls();
    pthread_t t[4];
    for (int i = 0; i < 4; ++i)
        pthread_create(&t[i], NULL, churn, NULL);
    Sleep(400);
    __atomic_store_n(&g_stop, 1, __ATOMIC_SEQ_CST);
    for (int i = 0; i < 4; ++i)
        pthread_join(t[i], NULL);
    W2A_EXPECT(__atomic_load_n(&g_thread_errors, __ATOMIC_SEQ_CST) == 0);
    W2A_EXPECT(bad_calls() == bad); /* no call on a closed timer */
}

int main(void)
{
    g_cb_event = CreateEventW((void*)0, 1, 0, (const WCHAR_t*)0);
    test_no_service_thread();
    test_create_close_rounds();
    test_waitable_fires_and_close_stops_it();
    test_queue_timer();
    test_registered_wait();
    test_queue_periodic();
    test_delete_while_running();
    test_registered_wait_forms();
    test_many_waits();
    test_killed_and_suspended_threads();
    test_callback_waits_for_timer();
    test_no_callback_thread();
    test_threads();
    return w2a_finish("kernel32_timer");
}
