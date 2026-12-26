/*
 * userland/libs/kernel32/wtimer_apc.h -- completion-routine (APC) state for
 * kernel32 waitable timers. Win32 queues a timer's pfnCompletionRoutine as a
 * user APC to the thread that called SetWaitableTimer; it runs in that
 * thread's next alertable wait. One APC per timer may be outstanding
 * (later expiries coalesce, reporting the latest expiry time); re-arming or
 * CancelWaitableTimer invalidates any APC already queued.
 *
 * Syscall-free and libc-free so a host test can include it. Every function
 * must be called with the kernel32 waitable-timer lock held (see
 * kernel32_timer.c): arm/cancel on the SetWaitableTimer / CancelWaitableTimer
 * caller, fire on the timer service thread, take on the owner thread inside
 * the alertable APC drain. `gen` (bumped by arm and cancel) is the authority:
 * a queued APC carries the gen it was fired for and take() refuses a stale one.
 */
#ifndef DUETOS_KERNEL32_WTIMER_APC_H
#define DUETOS_KERNEL32_WTIMER_APC_H

typedef void (*DuetTimerApcRoutine)(void* arg, unsigned int ft_lo, unsigned int ft_hi);

typedef struct DuetTimerApc
{
    DuetTimerApcRoutine routine; /* NULL: timer armed without a completion routine */
    void* arg;
    unsigned long long owner_tid; /* thread that armed the timer; APC target */
    unsigned int gen;             /* bumped by arm/cancel */
    unsigned int pending;         /* 1 while one APC for `gen` sits in the owner's queue */
    unsigned long long fire_ft;   /* UTC FILETIME of the latest expiry */
} DuetTimerApc;

/* Arm with a routine (may be NULL). Returns the new generation. */
static inline unsigned int duet_tapc_arm(DuetTimerApc* t, DuetTimerApcRoutine routine, void* arg,
                                         unsigned long long owner_tid)
{
    t->routine = routine;
    t->arg = arg;
    t->owner_tid = owner_tid;
    t->pending = 0u;
    return ++t->gen;
}

/* CancelWaitableTimer / re-arm without routine: drop outstanding APCs. */
static inline void duet_tapc_cancel(DuetTimerApc* t)
{
    t->routine = (DuetTimerApcRoutine)0;
    t->pending = 0u;
    ++t->gen;
}

/* Service thread, on expiry. Returns 1 iff the caller must enqueue exactly
 * one APC carrying *out_gen; 0 when there is no routine or one is already
 * queued (coalesced: the queued one will report this later expiry time). */
static inline int duet_tapc_fire(DuetTimerApc* t, unsigned long long ft, unsigned int* out_gen)
{
    if (t->routine == (DuetTimerApcRoutine)0)
        return 0;
    t->fire_ft = ft;
    if (t->pending != 0u)
        return 0;
    t->pending = 1u;
    *out_gen = t->gen;
    return 1;
}

/* Enqueue failed after fire() returned 1: let the next expiry try again. */
static inline void duet_tapc_abort(DuetTimerApc* t, unsigned int gen)
{
    if (t->gen == gen)
        t->pending = 0u;
}

/* Owner thread, inside the alertable drain. Returns 1 with the routine to
 * call, or 0 when the APC is stale (timer re-armed / cancelled since). */
static inline int duet_tapc_take(DuetTimerApc* t, unsigned int gen, DuetTimerApcRoutine* routine, void** arg,
                                 unsigned long long* ft)
{
    if (t->gen != gen)
        return 0;
    *routine = t->routine;
    *arg = t->arg;
    *ft = t->fire_ft;
    t->pending = 0u;
    return *routine != (DuetTimerApcRoutine)0;
}

/* The kernel's QueueUserAPC target resolution reads any value in the
 * CreateThread-handle band (0x400..0x417, Process::kWin32ThreadBase +
 * kWin32ThreadCap) as a thread handle before trying it as a raw scheduler TID.
 * The service thread only knows the owner's raw TID, so an owner TID inside
 * that band could run the completion routine on a different thread. Returns 0
 * for such a TID: SetWaitableTimer must refuse to arm a completion routine
 * for it instead of delivering to the wrong thread. */
static inline int duet_tapc_owner_targetable(unsigned long long owner_tid)
{
    return !(owner_tid >= 0x400ULL && owner_tid < 0x418ULL);
}

#endif /* DUETOS_KERNEL32_WTIMER_APC_H */
