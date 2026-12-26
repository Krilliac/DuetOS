#pragma once

/*
 * DuetOS -- Linux ABI: exit-to-user-mode work and timer-driven wakeups.
 *
 * Mirrors Linux exit_to_user_mode_loop(): before an IRQ / exception returns
 * to ring 3, the current task's pending work is checked and the same delivery
 * the syscall-return path uses (LinuxAlarmCheckAndRaise, then
 * LinuxSignalCheckAndDeliver) runs. Before this, interval timers and POSIX
 * timers were evaluated only on syscall return, so a CPU-bound loop never saw
 * SIGPROF / SIGVTALRM / SIGALRM and pause() slept forever.
 *
 * Pieces:
 *   - Process timer SUMMARY (Process::linux_timer_next_*): the earliest
 *     deadline per axis, published with relaxed atomic stores under
 *     syscall_timer.cpp's g_linux_timer_lock whenever a deadline changes,
 *     read lock-free by the tick and the return path. A stale value only
 *     causes an extra check or a check one tick later; expiry itself always
 *     re-runs under the lock (LinuxAlarmCheckAndRaise).
 *   - Tick side (sched OnTimerTick / OnApTimerTick, IRQ context): after the
 *     tick is charged as user or system time, LinuxTimerTickDue() compares
 *     the process CPU clocks (and the monotonic clock) with the summary and
 *     sets the task's kTaskUserWorkTimers bit. THREAD_CPUTIME timers are
 *     mirrored per thread (tid + deadline) so only the owning thread, once
 *     its own clock is due, is flagged. Each CPU's own tick handles the
 *     thread running there.
 *   - Signal publication (process.cpp WakeLinuxSignalReaders) sends a
 *     reschedule IPI to every other CPU running a thread of the target
 *     process, so a CPU-bound thread there reaches its IRQ return path (and
 *     LinuxExitToUserMode) at once instead of on its next tick.
 *   - Return side (traps.cpp, IRQ / exception -> CPL3, task context after
 *     EOI and the IRQ-tail reschedule): LinuxExitToUserMode().
 *   - Blocking waits (pause, rt_sigsuspend, nanosleep, poll / select):
 *     LinuxWaitInterrupted() raises due timers and reports a deliverable
 *     signal; LinuxWaitClampTicks() bounds each block by the next real-time
 *     deadline so ITIMER_REAL / POSIX real timers fire while asleep. Signal
 *     publication already wakes Process::linux_signal_wq.
 *
 * Locking: the tick path takes no lock (relaxed loads only). The return and
 * wait paths take g_linux_timer_lock and g_signal_deliver_lock (spinlocks,
 * never nested with each other, never held across user copies).
 *
 * Everything above the "kernel entry points" line is pure and host-tested
 * (tests/host/test_linux_exit_work_wave26.cpp).
 */

#include "subsystems/linux/signal_source_rules.h"
#include "util/types.h"

namespace duetos::core
{
struct Process;
}

namespace duetos::arch
{
struct TrapFrame;
}

namespace duetos::sched
{
struct WaitQueue;
}

namespace duetos::subsystems::linux::internal
{

/// Earliest armed deadline per axis (0 = nothing armed on that axis).
struct LinuxTimerSummary
{
    u64 next_real_ns;     // MonotonicNs axis: ITIMER_REAL + POSIX REALTIME/MONOTONIC timers
    u64 next_virt_ns;     // process user-CPU axis: ITIMER_VIRTUAL + POSIX process VIRT timers
    u64 next_prof_ns;     // process user+system axis: ITIMER_PROF + POSIX process PROF/SCHED timers
    u32 thread_cpu_armed; // armed POSIX THREAD_CPUTIME timers (gate for the per-thread table)
};

/// One armed POSIX THREAD_CPUTIME timer as the tick sees it (mirrored from
/// Process::linux_posix_timers into Process::linux_timer_thread_cpu_*):
/// `tid` is the thread whose CPU time drives it, `deadline_ns` the expiry on
/// that thread's clock axis (0 = slot unused), `which` a kLinuxCpuClock*.
struct LinuxThreadCpuDeadline
{
    u64 tid;
    u64 deadline_ns;
    u8 which;
};

/// Tick-side decision for THREAD_CPUTIME timers: due only for the thread
/// that owns an armed one, and only once that thread's own CPU clock has
/// reached its deadline. Every other thread (and the owner before expiry)
/// gets no exit work, so its IRQ returns take no g_linux_timer_lock.
/// `utime_ticks` / `stime_ticks` are the THREAD's totals after this tick.
inline bool LinuxThreadCpuWorkDue(const LinuxThreadCpuDeadline* slots, u32 count, u64 tid, u64 utime_ticks,
                                  u64 stime_ticks, u64 tick_ns)
{
    for (u32 i = 0; i < count; ++i)
    {
        const LinuxThreadCpuDeadline& d = slots[i];
        if (d.deadline_ns == 0 || d.tid != tid)
            continue;
        if (LinuxCpuClockValueNs(d.which, utime_ticks, stime_ticks, tick_ns) >= d.deadline_ns)
            return true;
    }
    return false;
}

/// Fold one deadline into an axis minimum (0 = disarmed on both sides).
constexpr u64 LinuxMinDeadline(u64 cur, u64 candidate)
{
    if (candidate == 0)
        return cur;
    if (cur == 0)
        return candidate;
    return candidate < cur ? candidate : cur;
}

/// Interval-timer expiry on one axis: re-arm periodic, disarm one-shot.
/// Returns true when the timer fired (one signal, however many periods
/// elapsed -- setitimer has no overrun count).
constexpr bool LinuxItimerExpire(u64& deadline, u64 interval, u64 axis_now)
{
    if (deadline == 0 || axis_now < deadline)
        return false;
    if (interval > 0)
    {
        const u64 missed = (axis_now - deadline) / interval + 1;
        const u64 max = ~u64{0};
        const u64 step = missed > max / interval ? max : missed * interval;
        deadline = step > max - deadline ? max : deadline + step;
    }
    else
    {
        deadline = 0;
    }
    return true;
}

/// Tick-side decision for the task the tick interrupted: is any process-wide
/// timer of its process due now? `utime_ticks` / `stime_ticks` are the
/// PROCESS totals after this tick was charged; `mono_now_ns` is only
/// consulted when a real deadline is armed. THREAD_CPUTIME timers are
/// decided per thread by LinuxThreadCpuWorkDue.
constexpr bool LinuxTimerWorkDue(const LinuxTimerSummary& s, u64 utime_ticks, u64 stime_ticks, u64 tick_ns,
                                 u64 mono_now_ns)
{
    if (s.next_virt_ns != 0 &&
        LinuxCpuClockValueNs(kLinuxCpuClockVirt, utime_ticks, stime_ticks, tick_ns) >= s.next_virt_ns)
        return true;
    if (s.next_prof_ns != 0 &&
        LinuxCpuClockValueNs(kLinuxCpuClockProf, utime_ticks, stime_ticks, tick_ns) >= s.next_prof_ns)
        return true;
    return s.next_real_ns != 0 && mono_now_ns >= s.next_real_ns;
}

/// Exit-to-user work bits.
inline constexpr u32 kLinuxExitWorkTimers = 1u << 0;  // run LinuxAlarmCheckAndRaise
inline constexpr u32 kLinuxExitWorkSignals = 1u << 1; // run LinuxSignalCheckAndDeliver

/// Return-path decision. Nothing for a kernel-mode return or a non-Linux
/// process. Timer work implies a delivery attempt (the expiry may have just
/// raised a signal); otherwise deliver only when an unblocked signal is
/// pending (process-wide or thread-private, already OR-ed into `pending`).
constexpr u32 LinuxExitToUserWork(bool returning_to_user, bool linux_abi, bool task_timer_work, bool real_timer_due,
                                  u64 pending, u64 blocked)
{
    if (!returning_to_user || !linux_abi)
        return 0;
    u32 work = 0;
    if (task_timer_work || real_timer_due)
        work |= kLinuxExitWorkTimers | kLinuxExitWorkSignals;
    if ((pending & ~blocked) != 0)
        work |= kLinuxExitWorkSignals;
    return work;
}

/// What the return to user mode does with pending signal `sig` that the
/// thread does not block. `handler_va` is its disposition (0 = SIG_DFL,
/// 1 = SIG_IGN, otherwise a user handler); `fatal_default` says whether its
/// default action terminates the process. The send path applies a fatal
/// default at once unless the signal is blocked (Linux leaves a blocked
/// signal pending, as sigwait / signalfd rely on), so Terminate covers a
/// signal unblocked later.
/// Keep: SIG_IGN, a non-fatal default (ignore / stop / continue are not
/// modelled) -- the bit stays pending with no action -- and SIGKILL (9) /
/// SIGSTOP (19), which the send path applies and which never reach a user
/// handler (a SIGKILL ends the target's waits through task cancellation).
/// The one rule for both the return path (PickEligible) and the
/// interruptible waits (LinuxWaitInterrupted), so a wait ends exactly when
/// the return path will act.
enum class LinuxUnblockedSignalAction : u8
{
    Keep,
    RunHandler,
    Terminate,
};

constexpr LinuxUnblockedSignalAction LinuxClassifyUnblockedSignal(u32 sig, u64 handler_va, bool fatal_default)
{
    if (sig == 9 || sig == 19 || handler_va == 1)
        return LinuxUnblockedSignalAction::Keep;
    if (handler_va == 0)
        return fatal_default ? LinuxUnblockedSignalAction::Terminate : LinuxUnblockedSignalAction::Keep;
    return LinuxUnblockedSignalAction::RunHandler;
}

/// Ticks to block in one step of an interruptible wait: no further than the
/// wait's own deadline (`deadline_tick`, ~0 = none) or `max_step` ticks, and
/// no further than the next real-time timer deadline (rounded UP to whole
/// ticks so the wake lands at or after it). Never 0 unless the wait's own
/// deadline has passed.
constexpr u64 LinuxWaitChunkTicks(u64 now_tick, u64 deadline_tick, u64 max_step, u64 next_real_ns, u64 mono_now_ns,
                                  u64 tick_ns)
{
    u64 step = max_step;
    if (deadline_tick != ~u64{0})
    {
        if (now_tick >= deadline_tick)
            return 0;
        const u64 rem = deadline_tick - now_tick;
        step = rem < step ? rem : step;
    }
    if (next_real_ns != 0 && tick_ns != 0)
    {
        const u64 until = next_real_ns > mono_now_ns ? next_real_ns - mono_now_ns : 0;
        u64 t = until / tick_ns + ((until % tick_ns) != 0 ? 1u : 0u);
        if (t == 0)
            t = 1; // already due: the caller's check raises it; re-check after one tick at most
        step = t < step ? t : step;
    }
    return step == 0 ? 1 : step;
}

// ---- kernel entry points (not host-compiled) ----

/// Tick side: true when the interrupted task (`tid`, whose own CPU ticks
/// after this tick are `task_utime` / `task_stime`) has timer work due: a
/// process-wide timer of `p`, or a THREAD_CPUTIME timer driven by `tid`.
/// IRQ context, lock-free (relaxed loads only). False for null / non-Linux
/// processes.
bool LinuxTimerTickDue(const ::duetos::core::Process* p, u64 tid, u64 task_utime, u64 task_stime);

/// IRQ / exception return to ring 3 (task context, after EOI). Consumes the
/// current task's timer work bit, raises due timers and delivers one signal
/// by rewriting `frame`, exactly like the syscall-return path. No-op for
/// kernel-mode frames and non-Linux processes.
void LinuxExitToUserMode(::duetos::arch::TrapFrame* frame);

/// Interruptible-wait step: raise any due timer of `p`, then report whether a
/// pending, unblocked signal the return path acts on (a user handler, or a
/// fatal default: LinuxClassifyUnblockedSignal) should end the wait with
/// -EINTR. Process context.
bool LinuxWaitInterrupted(::duetos::core::Process* p);

/// Outcome of LinuxInterruptibleWait.
enum class LinuxWaitResult : u8
{
    Interrupted, // a handled signal is pending: the syscall returns -EINTR
    Ready,       // `ready` passed (LinuxInterruptibleWaitUntil); look again (LinuxWaitOnObject)
    Deadline,    // `deadline_tick` reached
    Cancelled,   // task cancellation (kill): unwind with -EINTR
};

/// Block the calling thread of `p` until a handled signal is pending, the
/// absolute scheduler tick `deadline_tick` passes (~0 = never) or the task
/// is cancelled. Sleeps on Process::linux_signal_wq (every signal
/// publication wakes it) in steps clamped to the next real-time timer
/// deadline, raising due timers before each block. Process context.
LinuxWaitResult LinuxInterruptibleWait(::duetos::core::Process* p, u64 deadline_tick);

/// LinuxInterruptibleWait with a readiness check: `ready(ctx)` runs first on
/// every step, after the signal-event sequence is sampled (so a publication
/// racing the check wakes the block at once), and true ends the wait with
/// Ready. `ready` may consume state (rt_sigtimedwait claims a signal there);
/// it runs in process context with no spinlock held. nullptr = no check.
LinuxWaitResult LinuxInterruptibleWaitUntil(::duetos::core::Process* p, u64 deadline_tick, bool (*ready)(void*),
                                            void* ctx);

/// One sleep of a wait4, futex or IPC loop that a signal may end. The caller
/// reads `observed` from `*sequence`, finds its object not ready, drops its lock
/// and calls this with the queue that the object's producers wake after they
/// moved `*sequence`. Ready: look at the object again. Interrupted is returned
/// only when the object has not changed since `observed` was read, so an event
/// published before its signal (a child's exit before SIGCHLD) wins. A step ends
/// after `max_step` ticks at the latest. `wq` and `sequence` must stay valid for
/// the call. Process context, no spinlock held.
LinuxWaitResult LinuxWaitOnObject(::duetos::core::Process* p, ::duetos::sched::WaitQueue* wq, u64* sequence,
                                  u64 observed, u64 deadline_tick, u64 max_step = 100);

/// Clamp a wait step to the next real-time deadline of `p` (see
/// LinuxWaitChunkTicks). `deadline_tick` is the wait's own absolute tick
/// deadline (~0 = none).
u64 LinuxWaitClampTicks(const ::duetos::core::Process* p, u64 deadline_tick, u64 max_step);

/// True when `p` has a real-time (monotonic-axis) timer deadline at or
/// before now. Lock-free summary read; process or IRQ context.
bool LinuxRealTimerDue(const ::duetos::core::Process* p);

/// rt_sigsuspend: install `temp_mask` for `tid`, remembering this thread's
/// original mask on its own `Task`. The next handler frame delivered to `tid`
/// records the ORIGINAL mask (sigreturn restores it);
/// LinuxSigsuspendRestoreIfPending puts it back at syscall exit when nothing
/// was delivered. Sibling threads have independent per-thread saved slots;
/// a nested call preserves the original saved mask and returns true, returning
/// false only when `p` or the current task is invalid.
bool LinuxSigsuspendBegin(::duetos::core::Process* p, u64 tid, u64 temp_mask);
void LinuxSigsuspendRestoreIfPending(::duetos::core::Process* p, u64 tid);

} // namespace duetos::subsystems::linux::internal
