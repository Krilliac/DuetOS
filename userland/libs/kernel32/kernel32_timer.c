#include "kernel32_internal.h"
#include "wtimer_apc.h"

/* ------------------------------------------------------------------
 * Waitable timers, timer-queue timers and registered waits.
 *
 * One service thread, started by the first call that needs it, does the
 * timing for all three. It sleeps in one kernel wait on its wake-up event and
 * on the objects of the registered waits, until the earliest due time; with
 * nothing armed it does not wake at all. The kernel tick (10 ms) is the
 * resolution.
 *
 * Callbacks of timer queues and registered waits each run on a short-lived
 * thread, so a slow one delays only itself. Those whose flags ask for a timer,
 * wait or persistent thread share a second long-lived thread, the callback
 * thread, and run there one after the other. When no thread can be had, a
 * callback is tried again later. Completion routines of waitable timers are
 * user APCs of the thread that armed the timer (wtimer_apc.h).
 *
 * The service thread itself runs no program code and never waits for a row's
 * lock, so nothing a program does in a callback stops the timers.
 *
 * Locks: every row has its own, and no code waits for one while it holds
 * another. No program code runs under a lock. The lock word is the owner's
 * thread id: a waiter takes the lock from an owner that has ended, and a row is
 * inactive while it is being changed, so what a killed thread leaves is a
 * stopped timer. A thread that is suspended inside a lock holds up calls on
 * that one timer only.
 * ------------------------------------------------------------------ */

#define TIMER_NEVER 0xFFFFFFFFFFFFFFFFULL
#define TIMER_RETRY_MS 10u /* until a row whose lock was taken is looked at again */
#define TIMER_INFINITE 0xFFFFFFFFu
#define TIMER_WAIT_TIMEOUT 0x102u
#define TIMER_WAIT_ABANDONED 0x80u
#define TIMER_WAIT_MAX 64u /* objects of one kernel wait */
#define TIMER_INVALID_HANDLE ((HANDLE)(long long)-1)

typedef unsigned long long TimerLock; /* owner's thread id, 0 = free */

static int timer_thread_ended(unsigned long long tid)
{
    return kernel32_pipe_ext_op(9 /* kWin32ExtThreadAlive */, tid, 0) == 0;
}

static int timer_lock_free(TimerLock* lock, unsigned long long self)
{
    unsigned long long owner = 0;
    return __atomic_compare_exchange_n(lock, &owner, self, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
}

/* Take the lock if it is free or its owner has ended. Does not wait. */
static int timer_try_lock(TimerLock* lock)
{
    const unsigned long long self = (unsigned long long)syscall_get_tid();
    if (timer_lock_free(lock, self))
        return 1;
    unsigned long long owner = __atomic_load_n(lock, __ATOMIC_RELAXED);
    return owner != 0 && timer_thread_ended(owner) &&
           __atomic_compare_exchange_n(lock, &owner, self, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
}

static void timer_lock(TimerLock* lock)
{
    const unsigned long long self = (unsigned long long)syscall_get_tid();
    for (unsigned spins = 1; !timer_lock_free(lock, self); ++spins)
    {
        if (spins % 32u == 0u)
        {
            if (timer_try_lock(lock))
                return;
            Sleep(1);
        }
        syscall_yield();
    }
}

static void timer_unlock(TimerLock* lock)
{
    __atomic_store_n(lock, 0ULL, __ATOMIC_RELEASE);
}

/* ---- the service thread ------------------------------------------ */

static HANDLE g_service_event;             /* auto-reset: something was armed */
static unsigned long long g_service_owner; /* the service thread, or the thread that starts it */
/* Odd while the service thread collects objects and waits for them. */
static unsigned g_service_waits;

static DWORD timer_service_thread(void* arg);

static void timer_service_wake(void)
{
    const HANDLE event = __atomic_load_n(&g_service_event, __ATOMIC_ACQUIRE);
    if (event != (HANDLE)0)
        (void)SetEvent(event);
}

/* Start a long-lived thread unless it runs. `owner` is the thread, or the one
 * that starts it. 0 with the last error set when that is not possible. */
static int timer_thread_ensure(HANDLE* event, unsigned long long* thread_owner, ThreadStartFn entry)
{
    unsigned long long owner = __atomic_load_n(thread_owner, __ATOMIC_ACQUIRE);
    if (owner != 0 && !timer_thread_ended(owner))
        return 1;
    const unsigned long long self = (unsigned long long)syscall_get_tid();
    if (!__atomic_compare_exchange_n(thread_owner, &owner, self, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        return 1; /* another thread is starting it */
    if (__atomic_load_n(event, __ATOMIC_ACQUIRE) == (HANDLE)0)
        __atomic_store_n(event, CreateEventW((void*)0, 0, 0, (const WCHAR_t*)0), __ATOMIC_RELEASE);
    HANDLE thread = (HANDLE)0;
    if (__atomic_load_n(event, __ATOMIC_ACQUIRE) != (HANDLE)0)
        thread = CreateThread((void*)0, 0, entry, (void*)self, 0, (DWORD*)0);
    if (thread == (HANDLE)0)
    {
        /* A thread that armed something meanwhile relies on the next call. */
        __atomic_store_n(thread_owner, 0ULL, __ATOMIC_RELEASE);
        SetLastError(8u /* ERROR_NOT_ENOUGH_MEMORY */);
        return 0;
    }
    (void)CloseHandle(thread);
    return 1;
}

/* The new thread takes over from its starter. 0: whoever found the starter
 * ended has started another thread, and this one has to go. */
static int timer_thread_enter(unsigned long long* thread_owner, void* starter_arg)
{
    unsigned long long starter = (unsigned long long)starter_arg;
    return __atomic_compare_exchange_n(thread_owner, &starter, (unsigned long long)syscall_get_tid(), 0,
                                       __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
}

static int timer_service_ensure(void)
{
    return timer_thread_ensure(&g_service_event, &g_service_owner, timer_service_thread);
}

/* ---- waitable timers --------------------------------------------- */

/* A waitable timer is an event of the kernel plus a row here. The process can
 * have 63 events, so the table is never the limit. */
typedef struct
{
    TimerLock lock;
    HANDLE event; /* the timer's handle, 0 = free row; read without the lock */
    unsigned long long due_ms;
    unsigned long long period_ms; /* 0 = single-shot */
    int active;
    DuetTimerApc apc; /* pfnCompletionRoutine state; see wtimer_apc.h */
} WaitableTimer;

#define WAITABLE_TIMERS 64
_Static_assert(WAITABLE_TIMERS <= 256, "wtimer APC data packs the row in 8 bits");
static WaitableTimer g_waitable[WAITABLE_TIMERS];

/* The locked row of a timer handle, or 0. */
static WaitableTimer* waitable_lock(HANDLE h)
{
    for (int i = 0; h != (HANDLE)0 && i < WAITABLE_TIMERS; ++i)
    {
        WaitableTimer* t = &g_waitable[i];
        if (__atomic_load_n(&t->event, __ATOMIC_ACQUIRE) != h)
            continue;
        timer_lock(&t->lock);
        if (__atomic_load_n(&t->event, __ATOMIC_RELAXED) == h)
            return t;
        timer_unlock(&t->lock);
    }
    return (WaitableTimer*)0;
}

/* CloseHandle is about to close `h`: if it is a timer, stop it and free its
 * row. An APC that is queued already finds a newer generation and does nothing. */
void kernel32_timer_closed(HANDLE h)
{
    WaitableTimer* t = waitable_lock(h);
    if (t == (WaitableTimer*)0)
        return;
    t->active = 0;
    duet_tapc_cancel(&t->apc);
    __atomic_store_n(&t->event, (HANDLE)0, __ATOMIC_RELEASE);
    timer_unlock(&t->lock);
}

/* Runs on the SetWaitableTimer caller's thread from the alertable APC drain.
 * data = gen << 8 | row. A stale gen (re-armed, cancelled, closed) is a no-op. */
static void __stdcall waitable_apc(unsigned long long data)
{
    const unsigned int row = (unsigned int)(data & 0xFFu);
    const unsigned int gen = (unsigned int)(data >> 8);
    if (row >= WAITABLE_TIMERS)
        return;
    DuetTimerApcRoutine routine = (DuetTimerApcRoutine)0;
    void* arg = (void*)0;
    unsigned long long ft = 0;
    timer_lock(&g_waitable[row].lock);
    const int ok = duet_tapc_take(&g_waitable[row].apc, gen, &routine, &arg, &ft);
    timer_unlock(&g_waitable[row].lock);
    if (ok) /* outside the lock: the routine may re-arm this timer */
        routine(arg, (unsigned int)(ft & 0xFFFFFFFFu), (unsigned int)(ft >> 32));
}

/* Service thread: signal the timer when it is due. Returns when to look at the
 * row again. */
static unsigned long long waitable_service(int row, unsigned long long now)
{
    WaitableTimer* t = &g_waitable[row];
    const HANDLE event = __atomic_load_n(&t->event, __ATOMIC_ACQUIRE);
    if (event == (HANDLE)0)
        return TIMER_NEVER;
    if (!timer_try_lock(&t->lock))
        return now + TIMER_RETRY_MS;
    int queue_apc = 0;
    unsigned int gen = 0;
    unsigned long long owner = 0;
    if (__atomic_load_n(&t->event, __ATOMIC_RELAXED) != event)
    {
        timer_unlock(&t->lock); /* closed, and the row in use again: look again at once */
        return now;
    }
    if (t->active && now >= t->due_ms)
    {
        (void)SetEvent(event);
        if (t->apc.routine != (DuetTimerApcRoutine)0)
        {
            long long ft = 0;
            GetSystemTimeAsFileTime(&ft);
            queue_apc = duet_tapc_fire(&t->apc, (unsigned long long)ft, &gen);
            owner = t->apc.owner_tid;
        }
        /* From now, not from the missed time: a late pass fires once. */
        t->due_ms = now + t->period_ms;
        t->active = t->period_ms != 0;
    }
    const unsigned long long next = t->active ? t->due_ms : TIMER_NEVER;
    timer_unlock(&t->lock);
    /* Outside the lock. A re-arm in between raises gen and drops this APC. */
    if (queue_apc && QueueUserAPC(waitable_apc, (HANDLE)(UINT_PTR)owner,
                                  ((unsigned long long)gen << 8) | (unsigned long long)row) == 0)
    {
        if (timer_try_lock(&t->lock))
        {
            duet_tapc_abort(&t->apc, gen);
            timer_unlock(&t->lock);
        }
    }
    return next;
}

__declspec(dllexport) HANDLE CreateWaitableTimerW(void* sa, BOOL manualReset, const WCHAR_t* name)
{
    (void)sa;
    // GAP: the name is ignored, two programs cannot share a timer - revisit with a kernel timer object.
    (void)name;
    HANDLE h = CreateEventW((void*)0, manualReset ? 1 : 0, 0, (const WCHAR_t*)0);
    if (h == (HANDLE)0)
        return (HANDLE)0;
    for (int i = 0; i < WAITABLE_TIMERS; ++i)
    {
        /* A free row is inactive already. */
        HANDLE unused = (HANDLE)0;
        if (__atomic_compare_exchange_n(&g_waitable[i].event, &unused, h, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            return h;
    }
    (void)CloseHandle(h);
    SetLastError(1450u /* ERROR_NO_SYSTEM_RESOURCES */);
    return (HANDLE)0;
}

__declspec(dllexport) HANDLE CreateWaitableTimerA(void* sa, BOOL manualReset, const char* name)
{
    (void)name;
    return CreateWaitableTimerW(sa, manualReset, (const WCHAR_t*)0);
}

__declspec(dllexport) HANDLE CreateWaitableTimerExW(void* lpTimerAttributes, const WCHAR_t* lpTimerName, DWORD dwFlags,
                                                    DWORD dwDesiredAccess)
{
    (void)dwDesiredAccess;
    return CreateWaitableTimerW(lpTimerAttributes, (dwFlags & 1u) ? 1 : 0, lpTimerName);
}

__declspec(dllexport) BOOL SetWaitableTimer(HANDLE h, void* due, long period, void* completion, void* arg, BOOL resume)
{
    if (h != (HANDLE)0 && due == (void*)0)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    /* due is a LARGE_INTEGER*: negative => relative 100-ns intervals from
     * now, positive => absolute UTC FILETIME (100-ns units since 1601). */
    const long long lq = h != (HANDLE)0 ? *(long long*)due : 0;
    unsigned long long delay_ms;
    if (lq < 0)
    {
        delay_ms = (0ULL - (unsigned long long)lq) / 10000ULL;
    }
    else
    {
        long long now_ft = 0;
        GetSystemTimeAsFileTime(&now_ft);
        // GAP: an absolute due time is converted once at arm; a later wall-clock change does not move it - revisit with a clock-change notification.
        delay_ms = (lq > now_ft) ? (unsigned long long)(lq - now_ft) / 10000ULL : 0ULL;
    }
    const unsigned long long owner = (unsigned long long)syscall_get_tid();
    // GAP: a completion routine cannot be armed from a thread whose scheduler TID is in the kernel's thread-handle band (0x400..0x417): QueueUserAPC would resolve it as a handle - revisit with an owner-handle or raw-TID flag on SYS_QUEUE_USER_APC.
    if (completion != (void*)0 && !duet_tapc_owner_targetable(owner))
    {
        SetLastError(50u /* ERROR_NOT_SUPPORTED */);
        return 0;
    }
    WaitableTimer* t = waitable_lock(h);
    if (t == (WaitableTimer*)0)
    {
        SetLastError(6u /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    /* Re-arming cancels any APC the old arm queued. */
    t->active = 0;
    if (completion != (void*)0)
        (void)duet_tapc_arm(&t->apc, (DuetTimerApcRoutine)completion, arg, owner);
    else
        duet_tapc_cancel(&t->apc);
    (void)ResetEvent(h);
    if (!timer_service_ensure())
    {
        timer_unlock(&t->lock);
        return 0;
    }
    t->due_ms = GetTickCount64() + delay_ms;
    t->period_ms = (period > 0) ? (unsigned long long)period : 0;
    t->active = 1;
    timer_unlock(&t->lock);
    timer_service_wake();
    if (resume)
    {
        // GAP: no ACPI S3 wake source, fResume never wakes a suspended system - revisit with S3 resume.
        SetLastError(50u /* ERROR_NOT_SUPPORTED: documented 'succeeds, but no restore' answer */);
    }
    return 1;
}

__declspec(dllexport) BOOL CancelWaitableTimer(HANDLE h)
{
    WaitableTimer* t = waitable_lock(h);
    if (t == (WaitableTimer*)0)
    {
        SetLastError(6u /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    t->active = 0;
    duet_tapc_cancel(&t->apc); /* also cancels outstanding APCs */
    timer_unlock(&t->lock);
    return 1;
}

/* ---- callbacks: timer queues and registered waits ----------------- */

/* WAITORTIMERCALLBACK. The flag is TRUE for a timer and for a wait that timed
 * out, FALSE when the object was signaled. */
typedef void(__stdcall* CallbackFn)(void*, unsigned char);

#define CALLBACK_ON_SHARED_THREAD 0xA4u /* WT_EXECUTEINWAITTHREAD | INTIMERTHREAD | INPERSISTENTTHREAD */
#define CALLBACK_ONLY_ONCE 0x8u         /* WT_EXECUTEONLYONCE */

typedef struct
{
    TimerLock lock;
    /* The program's handle: 1 << 40 | generation << 8 | row. 0 = free,
     * CALLBACK_CLAIMED while a create fills the row. Read without the lock. */
    unsigned long long id;
    unsigned generation;
    int active;  /* to be called again */
    int running; /* one callback is on its way or runs; there is never a second */
    int retired; /* deleted meanwhile: the end of the callback frees the row */
    int timed_out;
    int assigned; /* running, but the callback thread has yet to take it; set and cleared under the lock */
    unsigned long long retry_ms; /* no thread could be had: not before this time */
    unsigned long long runner;   /* the thread that runs it, once it does */
    unsigned long long signaled; /* id when the object's signal was taken; service thread only */
    HANDLE queue;
    HANDLE object; /* 0 for a timer */
    CallbackFn callback;
    void* context;
    unsigned long long due_ms;
    unsigned long long period_ms; /* the timeout of a registered wait */
    ULONG flags;
    HANDLE done_event; /* to set when a retired row is free */
} CallbackRow;

#define CALLBACK_ROWS 128
#define CALLBACK_CLAIMED 1ULL
_Static_assert(CALLBACK_ROWS <= 256, "a callback handle holds the row in 8 bits");
static CallbackRow g_callbacks[CALLBACK_ROWS];
static unsigned g_timer_queues;
static HANDLE g_shared_event;             /* auto-reset: a row was assigned */
static unsigned long long g_shared_owner; /* the callback thread, or the thread that starts it */
#define CALLBACK_CHECK_MS 1000u           /* while a row is assigned: does the callback thread still live? */

/* `ms` from now; INFINITE is never. */
static unsigned long long timer_due(unsigned long long now, unsigned long long ms)
{
    return ms == TIMER_INFINITE ? TIMER_NEVER : now + ms;
}

/* The locked row of a handle, or 0. */
static CallbackRow* callback_lock(HANDLE h, int is_wait)
{
    const unsigned long long id = (unsigned long long)h;
    CallbackRow* c = &g_callbacks[(id & 0xFFu) % CALLBACK_ROWS];
    if ((id >> 40) != 1u || __atomic_load_n(&c->id, __ATOMIC_ACQUIRE) != id)
        return (CallbackRow*)0;
    timer_lock(&c->lock);
    if (__atomic_load_n(&c->id, __ATOMIC_RELAXED) == id && (c->object != (HANDLE)0) == is_wait)
        return c;
    timer_unlock(&c->lock);
    return (CallbackRow*)0;
}

/* Free a locked row and unlock it. */
static void callback_free(CallbackRow* c)
{
    const HANDLE done = c->done_event;
    c->active = 0;
    c->running = 0;
    __atomic_store_n(&c->assigned, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&c->id, 0ULL, __ATOMIC_RELEASE);
    timer_unlock(&c->lock);
    if (done != (HANDLE)0)
        (void)SetEvent(done);
}

static void callback_run(CallbackRow* c)
{
    timer_lock(&c->lock);
    c->runner = (unsigned long long)syscall_get_tid();
    const CallbackFn callback = c->callback;
    void* const context = c->context;
    const int timed_out = c->timed_out;
    timer_unlock(&c->lock);

    callback(context, (unsigned char)timed_out);

    timer_lock(&c->lock);
    if (c->retired)
    {
        callback_free(c);
        return;
    }
    c->running = 0;
    c->runner = 0;
    if (c->object != (HANDLE)0) /* the next wait starts now */
        c->due_ms = timer_due(GetTickCount64(), c->period_ms);
    const int again = c->active;
    timer_unlock(&c->lock);
    if (again)
        timer_service_wake();
}

static DWORD callback_thread(void* arg)
{
    callback_run((CallbackRow*)arg);
    return 0;
}

/* Runs the callbacks that must not each have a thread of their own. */
static DWORD callback_shared_thread(void* arg)
{
    if (!timer_thread_enter(&g_shared_owner, arg))
        return 0;
    const HANDLE event = __atomic_load_n(&g_shared_event, __ATOMIC_ACQUIRE);
    for (;;)
    {
        DWORD wait_ms = TIMER_INFINITE;
        for (int i = 0; i < CALLBACK_ROWS; ++i)
        {
            CallbackRow* c = &g_callbacks[i];
            if (!__atomic_load_n(&c->assigned, __ATOMIC_RELAXED))
                continue;
            if (!timer_try_lock(&c->lock))
            {
                wait_ms = TIMER_RETRY_MS;
                continue;
            }
            const int mine = __atomic_load_n(&c->assigned, __ATOMIC_RELAXED);
            __atomic_store_n(&c->assigned, 0, __ATOMIC_RELAXED);
            if (mine)
                c->runner = (unsigned long long)syscall_get_tid();
            timer_unlock(&c->lock);
            if (mine)
                callback_run(c);
        }
        if (kernel32_wait_multiple_objects_ex(1u, &event, 0, wait_ms, 0) == 0xFFFFFFFFu)
            Sleep(TIMER_RETRY_MS);
    }
}

/* Service thread, with the row locked and marked as running: find a thread for
 * the callback. A new thread waits for the lock first. */
static int callback_dispatch(CallbackRow* c)
{
    if ((c->flags & CALLBACK_ON_SHARED_THREAD) != 0)
    {
        if (!timer_thread_ensure(&g_shared_event, &g_shared_owner, callback_shared_thread))
            return 0;
        __atomic_store_n(&c->assigned, 1, __ATOMIC_RELAXED);
        (void)SetEvent(__atomic_load_n(&g_shared_event, __ATOMIC_ACQUIRE));
        return 1;
    }
    const HANDLE thread = CreateThread((void*)0, 0, callback_thread, c, 0, (DWORD*)0);
    if (thread == (HANDLE)0)
        return 0;
    (void)CloseHandle(thread);
    return 1;
}

/* Service thread: start the callback of a row that is due or signaled. */
static void callback_service(CallbackRow* c, unsigned long long now)
{
    const unsigned long long id = __atomic_load_n(&c->id, __ATOMIC_ACQUIRE);
    if (id <= CALLBACK_CLAIMED || !timer_try_lock(&c->lock))
        return;
    int fire = 0;
    if (__atomic_load_n(&c->id, __ATOMIC_RELAXED) != id)
    {
        timer_unlock(&c->lock);
        return;
    }
    if (__atomic_load_n(&c->assigned, __ATOMIC_RELAXED))
    {
        (void)callback_dispatch(c); /* a new callback thread, if the old one was killed */
    }
    else if (c->active && !c->running && now >= c->retry_ms)
    {
        c->timed_out = 1;
        fire = now >= c->due_ms;
        if (c->signaled == id)
        {
            fire = 1;
            c->timed_out = 0;
        }
        else if (fire && c->object != (HANDLE)0)
        {
            /* The time is over; a signal that is there still wins. */
            const DWORD state = kernel32_wait_multiple_objects_ex(1u, &c->object, 0, 0u, 0);
            c->timed_out = state == TIMER_WAIT_TIMEOUT;
            if (state != 0u && state != TIMER_WAIT_ABANDONED && state != TIMER_WAIT_TIMEOUT)
                fire = c->active = 0; /* the object is closed */
        }
    }
    if (fire)
    {
        c->running = 1;
        c->runner = 0;
        if (callback_dispatch(c))
        {
            c->signaled = 0;
            if ((c->flags & CALLBACK_ONLY_ONCE) != 0 || (c->object == (HANDLE)0 && c->period_ms == 0))
                c->active = 0;
            else
                c->due_ms = now + c->period_ms;
        }
        else
        {
            /* Still due. A signal that was taken is kept for the next try. */
            c->running = 0;
            c->signaled = c->timed_out ? 0 : id;
            c->retry_ms = now + TIMER_RETRY_MS;
        }
    }
    timer_unlock(&c->lock);
}

/* Service thread: when to look at the row again, and the object to wait for
 * until then (0 = none). */
static unsigned long long callback_next(CallbackRow* c, unsigned long long now, HANDLE* object, unsigned long long* id)
{
    *object = (HANDLE)0;
    *id = __atomic_load_n(&c->id, __ATOMIC_ACQUIRE);
    if (*id <= CALLBACK_CLAIMED)
        return TIMER_NEVER;
    if (!timer_try_lock(&c->lock))
        return now + TIMER_RETRY_MS;
    unsigned long long next = TIMER_NEVER;
    if (__atomic_load_n(&c->id, __ATOMIC_RELAXED) == *id)
    {
        if (__atomic_load_n(&c->assigned, __ATOMIC_RELAXED))
        {
            next = now + CALLBACK_CHECK_MS;
        }
        else if (c->active && !c->running)
        {
            /* A signal that was taken is served before the next one is. */
            const int pending = c->signaled == *id;
            next = pending ? now : c->due_ms;
            if (next < c->retry_ms)
                next = c->retry_ms;
            if (!pending && c->due_ms > now)
                *object = c->object;
        }
    }
    timer_unlock(&c->lock);
    return next;
}

/* Service thread, after a refused wait: stop the row if its object is the
 * reason. A signal that this takes counts. */
static void timer_test_object(CallbackRow* c, unsigned long long id)
{
    if (!timer_try_lock(&c->lock))
        return;
    if (__atomic_load_n(&c->id, __ATOMIC_RELAXED) == id)
    {
        const DWORD state = kernel32_wait_multiple_objects_ex(1u, &c->object, 0, 0u, 0);
        if (state == 0u || state == TIMER_WAIT_ABANDONED)
            c->signaled = id;
        else if (state != TIMER_WAIT_TIMEOUT)
            c->active = 0;
    }
    timer_unlock(&c->lock);
}

static DWORD timer_service_thread(void* arg)
{
    if (!timer_thread_enter(&g_service_owner, arg))
        return 0;
    __atomic_store_n(&g_service_waits, (__atomic_load_n(&g_service_waits, __ATOMIC_SEQ_CST) | 1u) + 1u,
                     __ATOMIC_SEQ_CST); /* a killed one may have left it odd */

    HANDLE objects[TIMER_WAIT_MAX];
    CallbackRow* rows[TIMER_WAIT_MAX];
    unsigned long long ids[TIMER_WAIT_MAX];
    objects[0] = __atomic_load_n(&g_service_event, __ATOMIC_ACQUIRE);
    int first = 0; /* moves on when there are more objects than one wait takes */
    for (;;)
    {
        unsigned long long now = GetTickCount64();
        unsigned long long next = TIMER_NEVER;
        for (int i = 0; i < CALLBACK_ROWS; ++i)
            callback_service(&g_callbacks[i], now);
        for (int i = 0; i < WAITABLE_TIMERS; ++i)
        {
            const unsigned long long due = waitable_service(i, now);
            next = due < next ? due : next;
        }

        (void)__atomic_add_fetch(&g_service_waits, 1u, __ATOMIC_SEQ_CST);
        DWORD count = 1;
        for (int k = 0; k < CALLBACK_ROWS; ++k)
        {
            const int i = (first + k) % CALLBACK_ROWS;
            HANDLE object;
            unsigned long long id;
            const unsigned long long due = callback_next(&g_callbacks[i], now, &object, &id);
            next = due < next ? due : next;
            if (object == (HANDLE)0)
                continue;
            if (count == TIMER_WAIT_MAX) /* the others get the next turn */
            {
                next = now + TIMER_RETRY_MS < next ? now + TIMER_RETRY_MS : next;
                first = i;
                break;
            }
            rows[count] = &g_callbacks[i];
            ids[count] = id;
            objects[count++] = object;
        }
        now = GetTickCount64();
        const DWORD ms = next == TIMER_NEVER            ? TIMER_INFINITE
                         : next <= now                  ? 0u
                         : next - now >= TIMER_INFINITE ? TIMER_INFINITE - 1u
                                                        : (DWORD)(next - now);
        DWORD hit = kernel32_wait_multiple_objects_ex(count, objects, 0, ms, 0);
        if (hit >= TIMER_WAIT_ABANDONED && hit < TIMER_WAIT_ABANDONED + count)
            hit -= TIMER_WAIT_ABANDONED;
        if (hit != 0u && hit < count)
            rows[hit]->signaled = ids[hit];
        else if (hit == 0xFFFFFFFFu) /* WAIT_FAILED: a program closed an object it registered */
        {
            for (DWORD i = 1; i < count; ++i)
                timer_test_object(rows[i], ids[i]);
            Sleep(TIMER_RETRY_MS);
        }
        (void)__atomic_add_fetch(&g_service_waits, 1u, __ATOMIC_SEQ_CST);
    }
}

/* Create a timer or a wait. The program may use *out in the callback, so it is
 * written before the service thread can see the row. */
static BOOL callback_create(HANDLE* out, HANDLE queue, HANDLE object, void* callback, void* context, DWORD due_ms,
                            DWORD period_ms, ULONG flags)
{
    if (out == (HANDLE*)0 || callback == (void*)0)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    *out = (HANDLE)0;
    if (!timer_service_ensure())
        return 0;
    for (int i = 0; i < CALLBACK_ROWS; ++i)
    {
        CallbackRow* c = &g_callbacks[i];
        unsigned long long unused = 0;
        if (!__atomic_compare_exchange_n(&c->id, &unused, CALLBACK_CLAIMED, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            continue;
        const unsigned long long id = (1ULL << 40) | ((unsigned long long)++c->generation << 8) | (unsigned)i;
        c->active = 1;
        c->running = 0;
        c->retired = 0;
        c->runner = 0;
        c->retry_ms = 0;
        c->queue = queue;
        c->object = object;
        c->callback = (CallbackFn)callback;
        c->context = context;
        c->due_ms = timer_due(GetTickCount64(), due_ms);
        c->period_ms = period_ms;
        c->flags = flags;
        c->done_event = (HANDLE)0;
        *out = (HANDLE)id;
        __atomic_store_n(&c->id, id, __ATOMIC_RELEASE);
        timer_service_wake();
        return 1;
    }
    SetLastError(8u /* ERROR_NOT_ENOUGH_MEMORY */);
    return 0;
}

/* After a wait has been retired: until the service thread has left the kernel
 * wait that may still hold the object. Otherwise it could take a signal that
 * the program is entitled to after UnregisterWait. */
static void timer_service_let_go(void)
{
    const unsigned turn = __atomic_load_n(&g_service_waits, __ATOMIC_SEQ_CST);
    const unsigned long long self = (unsigned long long)syscall_get_tid();
    if ((turn & 1u) == 0u || __atomic_load_n(&g_service_owner, __ATOMIC_ACQUIRE) == self)
        return;
    timer_service_wake();
    /* Bounded: a service thread that was killed or suspended never leaves. */
    for (int i = 0; i < 200 && __atomic_load_n(&g_service_waits, __ATOMIC_SEQ_CST) == turn; ++i)
    {
        if (i < 100)
            syscall_yield();
        else
            Sleep(TIMER_RETRY_MS);
    }
}

/* End a locked row and unlock it. `event` is what DeleteTimerQueueTimer and
 * UnregisterWaitEx take: 0, an event to set when no callback runs any more, or
 * INVALID_HANDLE_VALUE to wait for that here. */
static BOOL callback_retire(CallbackRow* c, HANDLE event)
{
    const unsigned long long id = __atomic_load_n(&c->id, __ATOMIC_RELAXED);
    const int is_wait = c->object != (HANDLE)0;
    const int own = c->running && c->runner == (unsigned long long)syscall_get_tid();
    /* What the callback thread has not taken yet never runs. */
    int over = !c->running || __atomic_load_n(&c->assigned, __ATOMIC_RELAXED) ||
               (c->runner != 0 && !own && timer_thread_ended(c->runner));
    c->active = 0;
    c->retired = 1;
    if (event != TIMER_INVALID_HANDLE)
        c->done_event = event;
    if (over)
        callback_free(c);
    else
        timer_unlock(&c->lock);
    if (is_wait)
        timer_service_let_go();
    /* A callback that ends its own timer cannot wait for itself. */
    while (!over && !own && event == TIMER_INVALID_HANDLE)
    {
        Sleep(1);
        if (__atomic_load_n(&c->id, __ATOMIC_ACQUIRE) != id)
            return 1;
        timer_lock(&c->lock);
        over = __atomic_load_n(&c->id, __ATOMIC_RELAXED) != id;
        if (!over && c->runner != 0 && timer_thread_ended(c->runner))
        {
            callback_free(c); /* the callback's thread was killed */
            return 1;
        }
        timer_unlock(&c->lock);
    }
    if (!over)
        SetLastError(997u /* ERROR_IO_PENDING */);
    return over;
}

static BOOL callback_delete(HANDLE h, int is_wait, HANDLE event)
{
    CallbackRow* c = callback_lock(h, is_wait);
    if (c != (CallbackRow*)0 && c->retired)
    {
        timer_unlock(&c->lock);
        c = (CallbackRow*)0;
    }
    if (c == (CallbackRow*)0)
    {
        SetLastError(6u /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    return callback_retire(c, event);
}

/* A queue is a number that its timers carry; there is nothing to run out of. */
__declspec(dllexport) HANDLE CreateTimerQueue(void)
{
    return (HANDLE)((2ULL << 40) | __atomic_add_fetch(&g_timer_queues, 1u, __ATOMIC_RELAXED));
}

__declspec(dllexport) BOOL DeleteTimerQueue(HANDLE q)
{
    BOOL over = 1;
    if ((unsigned long long)q >> 40 != 2u)
    {
        SetLastError(6u /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    for (int i = 0; i < CALLBACK_ROWS; ++i)
    {
        CallbackRow* c = callback_lock((HANDLE)__atomic_load_n(&g_callbacks[i].id, __ATOMIC_ACQUIRE), 0);
        if (c == (CallbackRow*)0)
            continue;
        if (c->queue == q && !c->retired)
            over = callback_retire(c, (HANDLE)0) && over;
        else
            timer_unlock(&c->lock);
    }
    return over;
}

// GAP: a period that ends while the callback still runs is skipped, Windows starts a second callback - revisit with a thread pool.
__declspec(dllexport) BOOL CreateTimerQueueTimer(HANDLE* phNewTimer, HANDLE TimerQueue, void* Callback, void* Parameter,
                                                 DWORD DueTime, DWORD Period, ULONG Flags)
{
    return callback_create(phNewTimer, TimerQueue, (HANDLE)0, Callback, Parameter, DueTime, Period, Flags);
}

__declspec(dllexport) BOOL ChangeTimerQueueTimer(HANDLE TimerQueue, HANDLE Timer, ULONG DueTime, ULONG Period)
{
    (void)TimerQueue;
    CallbackRow* c = callback_lock(Timer, 0);
    if (c == (CallbackRow*)0 || c->retired)
    {
        if (c != (CallbackRow*)0)
            timer_unlock(&c->lock);
        SetLastError(6u /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    /* A single-shot timer that has fired stays as it is, as documented. */
    if (c->active)
    {
        c->due_ms = timer_due(GetTickCount64(), DueTime);
        c->period_ms = Period;
    }
    timer_unlock(&c->lock);
    timer_service_wake();
    return 1;
}

__declspec(dllexport) BOOL DeleteTimerQueueTimer(HANDLE TimerQueue, HANDLE Timer, HANDLE CompletionEvent)
{
    (void)TimerQueue;
    return callback_delete(Timer, 0, CompletionEvent);
}

__declspec(dllexport) BOOL RegisterWaitForSingleObject(HANDLE* phNewWaitObject, HANDLE hObject, void* Callback,
                                                       void* Context, ULONG dwMilliseconds, ULONG dwFlags)
{
    /* Kernel handles are positive 31-bit values; pseudo-handles are not taken. */
    if ((unsigned long long)hObject - 1u >= 0x7FFFFFFFu)
    {
        SetLastError(6u /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    return callback_create(phNewWaitObject, (HANDLE)0, hObject, Callback, Context, dwMilliseconds, dwMilliseconds,
                           dwFlags);
}

__declspec(dllexport) BOOL UnregisterWait(HANDLE WaitHandle)
{
    return callback_delete(WaitHandle, 1, (HANDLE)0);
}

__declspec(dllexport) BOOL UnregisterWaitEx(HANDLE WaitHandle, HANDLE CompletionEvent)
{
    return callback_delete(WaitHandle, 1, CompletionEvent);
}
