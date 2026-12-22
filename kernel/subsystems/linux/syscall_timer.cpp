/*
 * DuetOS -- Linux ABI: alarm + interval timers + POSIX timers.
 *
 * Real implementation backed by per-process state:
 *   linux_alarm_deadline_ns -- absolute MonotonicNs deadline for
 *       the ITIMER_REAL slot. SIGALRM (signum 14) is raised
 *       when the deadline is reached.
 *   linux_alarm_interval_ns -- auto-rearm interval (0 = one-shot).
 *   linux_itimer_virt_* / linux_itimer_prof_* -- ITIMER_VIRTUAL
 *       (SIGVTALRM, user CPU time) and ITIMER_PROF (SIGPROF, user +
 *       system CPU time) deadlines on the process CPU-time axis.
 *
 * Delivery model (linux_exit_work.h): every change to a deadline
 * republishes the process timer summary (PublishTimerSummary). The
 * scheduler tick compares it with the process CPU clocks and the monotonic
 * clock and flags the interrupted task (LinuxTimerTickDue); the next return
 * to ring 3 -- the IRQ's own return for a CPU-bound loop, or a syscall
 * return -- runs LinuxAlarmCheckAndRaise and delivers. Interruptible waits
 * (pause, rt_sigsuspend, nanosleep, poll, select) bound each block by the
 * next real-time deadline and raise due timers before re-blocking, so
 * SIGALRM wakes them. Latency is one scheduler tick (10 ms).
 *
 * CPU time comes from the scheduler tick (sched::kSchedTickNs = 10 ms
 * granularity): each tick is charged to the running task and its
 * Process as user or system time (see sched::ScopedSyscallServiceAccounting).
 *
 * POSIX timers (timer_create / timer_settime etc.) are real,
 * backed by the per-process Process::linux_posix_timers[]
 * table (kLinuxTimerCap slots). Each timer keeps its clock kind,
 * sigev_value, SIGEV_THREAD_ID target and overrun state in dedicated
 * fields. On expiry LinuxAlarmCheckAndRaise queues ONE siginfo
 * instance (si_code SI_TIMER, si_timerid, si_value); while that
 * instance is pending further expiries only count overruns, and the
 * dequeue (signal delivery or signalfd) reports si_overrun through
 * LinuxTimerSignalDequeued and latches it for timer_getoverrun.
 *
 * Clock IDs: timer_create accepts CLOCK_REALTIME, CLOCK_MONOTONIC,
 * CLOCK_BOOTTIME and the CPU-time clocks (CLOCK_PROCESS_CPUTIME_ID,
 * CLOCK_THREAD_CPUTIME_ID and the dynamic per-pid / per-thread ids of the
 * caller's own process). Wall/monotonic/boottime deadlines live on the
 * MonotonicNs axis; a TIMER_ABSTIME value is a time of the clock that
 * clock_gettime reports (LinuxClockAxisNowNs) and is moved onto that axis
 * from one paired sample. GAP: the drift between the two while the timer
 * runs is not followed (parts per million of the wait) -- revisit when a
 * program needs an exact hour-long timer. A CLOCK_REALTIME timer's wall
 * deadline is kept so clock_settime / settimeofday re-map it
 * (LinuxTimerClockWasSet), as Linux does. A TIMER_ABSTIME value on a
 * CLOCK_BOOTTIME timer has the S3 sleep total subtracted
 * (LinuxTimerAbsBoottimeToMono); a BOOTTIME timer pending across a sleep is
 * not pulled earlier (GAP in signal_source_rules.h). A thread-CPU timer only advances while its thread runs,
 * so it is checked when that thread returns to user mode: from a
 * syscall, or from an IRQ once the tick path flags it (LinuxThreadCpuWorkDue).
 *
 * Notification: sigev_notify is validated like Linux good_sigevent().
 * SIGEV_NONE arms a timer that never raises a signal. SIGEV_THREAD is
 * handled exactly as Linux handles it in the kernel -- as SIGEV_SIGNAL;
 * the notification thread is a libc construct. SIGEV_THREAD_ID requires
 * the tid to belong to the caller and queues on that thread's private
 * pending set.
 */

#include "subsystems/linux/syscall_internal.h"

#include "subsystems/linux/linux_exit_work.h"

#include "mm/kheap.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/linux/linux_time_rules.h"
#include "subsystems/linux/signal_deliver.h"
#include "subsystems/linux/signal_source_rules.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"

namespace duetos::subsystems::linux::internal
{

namespace
{

using ::duetos::core::Process;

constexpr u64 kNsPerSec = 1000000000ULL;
constexpr u64 kSigAlrm = 14;   // POSIX SIGALRM number.
constexpr u64 kSigVtalrm = 26; // ITIMER_VIRTUAL expiry.
constexpr u64 kSigProf = 27;   // ITIMER_PROF expiry.
constexpr u64 kMaxU64 = ~static_cast<u64>(0);
constexpr i64 kMaxI64 = 0x7fff'ffff'ffff'ffffLL;

// Linux's struct itimerval: two timeval pairs (it_interval,
// it_value), each {sec, usec}. 32 bytes total on 64-bit.
struct UserItimerval
{
    i64 it_interval_sec;
    i64 it_interval_usec;
    i64 it_value_sec;
    i64 it_value_usec;
};

// Linux's struct timespec: {sec, nsec}.
struct UserTimespec
{
    i64 sec;
    i64 nsec;
};

u64 SaturatingAdd(u64 lhs, u64 rhs)
{
    return rhs > kMaxU64 - lhs ? kMaxU64 : lhs + rhs;
}

u64 SaturatingMul(u64 lhs, u64 rhs)
{
    return lhs != 0 && rhs > kMaxU64 / lhs ? kMaxU64 : lhs * rhs;
}

u64 NsFromTimevalParts(i64 sec, i64 usec)
{
    if (sec < 0)
        sec = 0;
    if (usec < 0)
        usec = 0;
    const u64 seconds_ns = SaturatingMul(static_cast<u64>(sec), kNsPerSec);
    const u64 micros_ns = SaturatingMul(static_cast<u64>(usec), 1000ULL);
    return SaturatingAdd(seconds_ns, micros_ns);
}

bool NsFromTimespecParts(i64 sec, i64 nsec, u64& out)
{
    if (sec < 0 || nsec < 0 || nsec >= static_cast<i64>(kNsPerSec))
        return false;
    out = SaturatingAdd(SaturatingMul(static_cast<u64>(sec), kNsPerSec), static_cast<u64>(nsec));
    return true;
}

void NsToTimevalParts(u64 ns, i64& sec, i64& usec)
{
    const u64 sec_u = ns / kNsPerSec;
    sec = sec_u > static_cast<u64>(kMaxI64) ? kMaxI64 : static_cast<i64>(sec_u);
    usec = static_cast<i64>((ns % kNsPerSec) / 1000ULL);
}

void NsToTimespecParts(u64 ns, i64& sec, i64& nsec)
{
    const u64 sec_u = ns / kNsPerSec;
    sec = sec_u > static_cast<u64>(kMaxI64) ? kMaxI64 : static_cast<i64>(sec_u);
    nsec = static_cast<i64>(ns % kNsPerSec);
}

constexpr u64 kItimerReal = 0;
constexpr u64 kItimerVirtual = 1;
constexpr u64 kItimerProf = 2;

// Guards per-process ITIMER_* and linux_posix_timers[] state across
// concurrent CLONE_THREAD syscalls and LinuxAlarmCheckAndRaise. Never held
// across CopyFromUser/CopyToUser, signal publication (which wakes
// waitqueues under g_sched_lock), or any scheduler lookup: every CPU-time
// sample is taken before the lock.
constinit sync::SpinLock g_linux_timer_lock = {
    .next_ticket = 0,
    .now_serving = 0,
    .owner_cpu = 0xFFFFFFFFu,
    .class_id = sync::kLockClassUnclassified,
};

// Process CPU time on the ns axis for CPU clock flavour `which`.
u64 ProcessCpuNowNs(const Process* p, u8 which)
{
    ::duetos::core::LinuxCpuTimes t{};
    ::duetos::core::ProcessLinuxCpuTimes(p, &t);
    return LinuxCpuClockValueNs(which, t.utime_ticks, t.stime_ticks, ::duetos::sched::kSchedTickNs);
}

// Thread CPU time; false when `tid` is not a live process-backed task.
// Takes g_sched_lock for a non-current tid: never call under
// g_linux_timer_lock.
bool ThreadCpuNowNs(u64 tid, u8 which, u64* out)
{
    u64 utime = 0;
    u64 stime = 0;
    if (tid == ::duetos::sched::CurrentTaskId())
        ::duetos::sched::SchedCurrentTaskCpuTicks(&utime, &stime);
    else if (!::duetos::sched::SchedTaskCpuTicksById(tid, &utime, &stime))
        return false;
    *out = LinuxCpuClockValueNs(which, utime, stime, ::duetos::sched::kSchedTickNs);
    return true;
}

// Snapshot of the immutable-after-create clock identity of one timer, read
// under the lock and resolved to a "now" outside it.
struct TimerClock
{
    u8 kind;
    u8 which;
    u64 cpu_tid;
};

// "Now" on the axis of a timer clock. Wall/monotonic/boottime timers share
// the monotonic axis.
bool TimerAxisNow(const Process* p, const TimerClock& c, u64 mono_now, u64* out)
{
    switch (c.kind)
    {
    case Process::kLinuxTimerClockProcessCpu:
        *out = ProcessCpuNowNs(p, c.which);
        return true;
    case Process::kLinuxTimerClockThreadCpu:
        return ThreadCpuNowNs(c.cpu_tid, c.which, out);
    default:
        *out = mono_now;
        return true;
    }
}

// Monotonic-axis deadline of a TIMER_ABSTIME arm of `value_ns` on a timer
// whose stored clock is `kind`: CLOCK_REALTIME converts through the paired
// wall sample, CLOCK_BOOTTIME subtracts the S3 sleep total `boot_offset_ns`,
// and both it and MONOTONIC convert through `vdso_mono_now`, the reading of
// CLOCK_MONOTONIC that programs get. CPU clocks are their own axis. Pure; the
// caller samples every input.
u64 TimerAbsDeadlineToMono(u8 kind, u64 value_ns, u64 realtime_now, u64 boot_offset_ns, u64 vdso_mono_now, u64 mono_now)
{
    if (kind == Process::kLinuxTimerClockRealtime)
        return LinuxTimerAbsRealtimeToMono(value_ns, realtime_now, mono_now);
    if (kind == Process::kLinuxTimerClockBoottime)
        return LinuxTimerAbsBoottimeToMono(value_ns, boot_offset_ns, vdso_mono_now, mono_now);
    if (kind == Process::kLinuxTimerClockMonotonic)
        return LinuxTimerAbsMonotonicToMono(value_ns, vdso_mono_now, mono_now);
    return value_ns;
}

// One expired POSIX timer whose signal is queued after the lock drops.
struct FiredTimer
{
    u32 timer_id;
    u32 signo;
    u64 sigval;
    u64 target_tid;
};

void ClearTimerSlot(Process::LinuxPosixTimer& t)
{
    t = Process::LinuxPosixTimer{};
}

// Recompute and publish the lock-free timer summary of `p` (see
// linux_exit_work.h). Caller holds g_linux_timer_lock.
void PublishTimerSummary(Process* p)
{
    LinuxTimerSummary s{};
    s.next_real_ns = p->linux_alarm_deadline_ns;
    s.next_virt_ns = p->linux_itimer_virt_deadline_ns;
    s.next_prof_ns = p->linux_itimer_prof_deadline_ns;
    for (u32 i = 0; i < Process::kLinuxTimerCap; ++i)
    {
        const auto& t = p->linux_posix_timers[i];
        const bool thread_cpu = t.in_use && t.deadline_ns != 0 && t.clock_kind == Process::kLinuxTimerClockThreadCpu;
        __atomic_store_n(&p->linux_timer_thread_cpu_tid[i], thread_cpu ? t.cpu_tid : 0, __ATOMIC_RELAXED);
        __atomic_store_n(&p->linux_timer_thread_cpu_which[i], thread_cpu ? t.cpu_which : static_cast<u8>(0),
                         __ATOMIC_RELAXED);
        __atomic_store_n(&p->linux_timer_thread_cpu_deadline_ns[i], thread_cpu ? t.deadline_ns : 0, __ATOMIC_RELAXED);
        if (!t.in_use || t.deadline_ns == 0)
            continue;
        switch (t.clock_kind)
        {
        case Process::kLinuxTimerClockProcessCpu:
            if (t.cpu_which == kLinuxCpuClockVirt)
                s.next_virt_ns = LinuxMinDeadline(s.next_virt_ns, t.deadline_ns);
            else
                s.next_prof_ns = LinuxMinDeadline(s.next_prof_ns, t.deadline_ns);
            break;
        case Process::kLinuxTimerClockThreadCpu:
            ++s.thread_cpu_armed;
            break;
        default:
            s.next_real_ns = LinuxMinDeadline(s.next_real_ns, t.deadline_ns);
            break;
        }
    }
    __atomic_store_n(&p->linux_timer_next_real_ns, s.next_real_ns, __ATOMIC_RELAXED);
    __atomic_store_n(&p->linux_timer_next_virt_ns, s.next_virt_ns, __ATOMIC_RELAXED);
    __atomic_store_n(&p->linux_timer_next_prof_ns, s.next_prof_ns, __ATOMIC_RELAXED);
    __atomic_store_n(&p->linux_timer_thread_cpu_armed, s.thread_cpu_armed, __ATOMIC_RELAXED);
}

// Lock-free snapshot of the published summary.
LinuxTimerSummary LoadTimerSummary(const Process* p)
{
    LinuxTimerSummary s{};
    s.next_real_ns = __atomic_load_n(&p->linux_timer_next_real_ns, __ATOMIC_RELAXED);
    s.next_virt_ns = __atomic_load_n(&p->linux_timer_next_virt_ns, __ATOMIC_RELAXED);
    s.next_prof_ns = __atomic_load_n(&p->linux_timer_next_prof_ns, __ATOMIC_RELAXED);
    s.thread_cpu_armed = __atomic_load_n(&p->linux_timer_thread_cpu_armed, __ATOMIC_RELAXED);
    return s;
}

} // namespace

// Called by the dispatcher after each syscall returns and before
// LinuxSignalCheckAndDeliver. Raises SIGALRM / SIGVTALRM / SIGPROF for
// elapsed interval timers (re-arming periodic ones) and queues one
// SI_TIMER instance per elapsed POSIX timer.
void LinuxAlarmCheckAndRaise(::duetos::core::Process* p)
{
    if (p == nullptr)
        return;
    const u64 now = ::duetos::time::MonotonicNs();
    // CPU-time samples, taken before the lock (atomics / current task only).
    const u64 cpu_virt_now = ProcessCpuNowNs(p, kLinuxCpuClockVirt);
    const u64 cpu_prof_now = ProcessCpuNowNs(p, kLinuxCpuClockProf);
    const u64 self_tid = ::duetos::sched::CurrentTaskId();
    u64 self_utime = 0;
    u64 self_stime = 0;
    ::duetos::sched::SchedCurrentTaskCpuTicks(&self_utime, &self_stime);

    bool alarm_fired = false;
    bool virt_fired = false;
    bool prof_fired = false;
    FiredTimer fired[Process::kLinuxTimerCap] = {};
    u32 fired_count = 0;

    {
        sync::SpinLockGuard guard(g_linux_timer_lock);

        // ITIMER_REAL (monotonic) and ITIMER_VIRTUAL / ITIMER_PROF (CPU time).
        alarm_fired = LinuxItimerExpire(p->linux_alarm_deadline_ns, p->linux_alarm_interval_ns, now);
        virt_fired =
            LinuxItimerExpire(p->linux_itimer_virt_deadline_ns, p->linux_itimer_virt_interval_ns, cpu_virt_now);
        prof_fired =
            LinuxItimerExpire(p->linux_itimer_prof_deadline_ns, p->linux_itimer_prof_interval_ns, cpu_prof_now);

        // POSIX per-process timer table.
        for (u32 i = 0; i < Process::kLinuxTimerCap; ++i)
        {
            auto& t = p->linux_posix_timers[i];
            if (!t.in_use || t.deadline_ns == 0)
                continue;
            u64 axis_now = now;
            if (t.clock_kind == Process::kLinuxTimerClockProcessCpu)
            {
                axis_now = t.cpu_which == kLinuxCpuClockVirt ? cpu_virt_now : cpu_prof_now;
            }
            else if (t.clock_kind == Process::kLinuxTimerClockThreadCpu)
            {
                // A thread clock only advances while that thread runs; it is
                // evaluated on that thread's own syscall return.
                if (t.cpu_tid != self_tid)
                    continue;
                axis_now = LinuxCpuClockValueNs(t.cpu_which, self_utime, self_stime, ::duetos::sched::kSchedTickNs);
            }
            if (axis_now < t.deadline_ns)
                continue;
            const u64 old_deadline = t.deadline_ns;
            const LinuxTimerExpiry e = LinuxTimerExpire(t.deadline_ns, t.interval_ns, axis_now, t.overrun,
                                                        t.signal_pending != 0, t.notify_none != 0);
            t.deadline_ns = e.next_deadline;
            t.overrun = e.overrun;
            // An absolute CLOCK_REALTIME timer stays wall-anchored across its
            // periods: shift the wall deadline by the same forward step.
            if (e.next_deadline == 0)
                t.abs_realtime_ns = 0;
            else if (t.abs_realtime_ns != 0)
                t.abs_realtime_ns = SaturatingAdd(t.abs_realtime_ns, e.next_deadline - old_deadline);
            if (e.raise_signal && t.signo >= 1 && t.signo < Process::kLinuxSignalCount)
            {
                t.signal_pending = 1;
                fired[fired_count++] = FiredTimer{i, t.signo, t.sigval, t.target_tid};
            }
        }
        PublishTimerSummary(p);
    }

    // Interval timers are SEND_SIG_PRIV in Linux: si_code SI_KERNEL, which
    // is exactly what a bare bitmap publication reports at delivery.
    if (alarm_fired)
        (void)::duetos::core::ProcessLinuxSignalRaisePending(p, static_cast<u32>(kSigAlrm));
    if (virt_fired)
        (void)::duetos::core::ProcessLinuxSignalRaisePending(p, static_cast<u32>(kSigVtalrm));
    if (prof_fired)
        (void)::duetos::core::ProcessLinuxSignalRaisePending(p, static_cast<u32>(kSigProf));
    for (u32 i = 0; i < fired_count; ++i)
    {
        const FiredTimer& f = fired[i];
        ::duetos::core::LinuxSigInfo info{};
        info.signo = f.signo;
        info.code = ::duetos::core::kLinuxSiTimerCode;
        info.pid = static_cast<i32>(f.timer_id); // si_timerid
        info.uid = 0;                            // si_overrun, resolved at dequeue
        info.value = f.sigval;
        bool queued = false;
        // Linux preallocates the timer's sigqueue, so a timer signal is never
        // refused for RLIMIT_SIGPENDING: override the rlimit.
        (void)LinuxSignalDeliverInfo(p, info, f.target_tid, true, &queued);
        if (!queued)
        {
            // Ignored, coalesced into an already-pending standard signal, or
            // the queue was full: no instance will ever be dequeued for this
            // expiry, so the timer must not stay latched.
            sync::SpinLockGuard guard(g_linux_timer_lock);
            auto& t = p->linux_posix_timers[f.timer_id];
            if (t.in_use)
                t.signal_pending = 0;
        }
    }
}

u32 LinuxTimerSignalDequeued(::duetos::core::Process* p, i32 timer_id)
{
    if (p == nullptr || timer_id < 0 || static_cast<u32>(timer_id) >= Process::kLinuxTimerCap)
        return 0;
    sync::SpinLockGuard guard(g_linux_timer_lock);
    auto& t = p->linux_posix_timers[static_cast<u32>(timer_id)];
    if (!t.in_use)
        return 0;
    t.signal_pending = 0;
    t.overrun_last = t.overrun;
    t.overrun = 0;
    return t.overrun_last;
}

void LinuxTimerOnThreadExit(::duetos::core::Process* p, u64 tid)
{
    if (p == nullptr || tid == 0)
        return;
    sync::SpinLockGuard guard(g_linux_timer_lock);
    for (u32 i = 0; i < Process::kLinuxTimerCap; ++i)
    {
        auto& t = p->linux_posix_timers[i];
        if (!t.in_use)
            continue;
        // The exiting thread's private pending set (and so this timer's
        // queued instance) is discarded with it: unlatch so the timer is not
        // silenced forever. A thread-CPU timer on that thread stops.
        if (t.target_tid == tid)
            t.signal_pending = 0;
        if (t.clock_kind == Process::kLinuxTimerClockThreadCpu && t.cpu_tid == tid)
            t.deadline_ns = 0;
    }
    PublishTimerSummary(p);
}

// alarm(seconds) -- schedule SIGALRM after `seconds`. Returns
// the seconds remaining on the prior alarm (0 if none). 0
// cancels any pending alarm.
i64 DoAlarm(u64 seconds)
{
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr)
        return 0;
    const u64 now = ::duetos::time::MonotonicNs();

    // Compute remaining seconds on the prior alarm and update atomically.
    u64 prior_remaining_sec = 0;
    {
        sync::SpinLockGuard guard(g_linux_timer_lock);
        if (p->linux_alarm_deadline_ns > now)
            prior_remaining_sec = (p->linux_alarm_deadline_ns - now + kNsPerSec - 1) / kNsPerSec;

        if (seconds == 0)
        {
            p->linux_alarm_deadline_ns = 0;
            p->linux_alarm_interval_ns = 0;
        }
        else
        {
            p->linux_alarm_deadline_ns = SaturatingAdd(now, SaturatingMul(seconds, kNsPerSec));
            p->linux_alarm_interval_ns = 0; // alarm(2) is one-shot
        }
        PublishTimerSummary(p);
    }
    return prior_remaining_sec > static_cast<u64>(kMaxI64) ? kMaxI64 : static_cast<i64>(prior_remaining_sec);
}

namespace
{

// Per-`which` view of the three interval timers: deadline/interval fields
// and the axis they run on. Caller holds g_linux_timer_lock while it
// dereferences the field pointers.
struct ItimerSlot
{
    u64* deadline;
    u64* interval;
    u64 now;
};

ItimerSlot ItimerFor(Process* p, u64 which, u64 mono_now, u64 cpu_virt_now, u64 cpu_prof_now)
{
    switch (which)
    {
    case kItimerVirtual:
        return ItimerSlot{&p->linux_itimer_virt_deadline_ns, &p->linux_itimer_virt_interval_ns, cpu_virt_now};
    case kItimerProf:
        return ItimerSlot{&p->linux_itimer_prof_deadline_ns, &p->linux_itimer_prof_interval_ns, cpu_prof_now};
    case kItimerReal:
    default:
        return ItimerSlot{&p->linux_alarm_deadline_ns, &p->linux_alarm_interval_ns, mono_now};
    }
}

} // namespace

// getitimer(which, value) -- read the current interval timer. ITIMER_REAL
// runs on the monotonic axis, ITIMER_VIRTUAL on user CPU time and
// ITIMER_PROF on user+system CPU time.
i64 DoGetitimer(u64 which, u64 user_value)
{
    if (which > kItimerProf)
        return kEINVAL;
    auto* p = ::duetos::core::CurrentProcess();
    UserItimerval out = {};
    if (p != nullptr)
    {
        const u64 now = ::duetos::time::MonotonicNs();
        const u64 cpu_virt_now = ProcessCpuNowNs(p, kLinuxCpuClockVirt);
        const u64 cpu_prof_now = ProcessCpuNowNs(p, kLinuxCpuClockProf);
        u64 deadline = 0;
        u64 interval = 0;
        u64 axis_now = 0;
        {
            sync::SpinLockGuard guard(g_linux_timer_lock);
            const ItimerSlot slot = ItimerFor(p, which, now, cpu_virt_now, cpu_prof_now);
            deadline = *slot.deadline;
            interval = *slot.interval;
            axis_now = slot.now;
        }
        u64 remaining = 0;
        if (deadline > axis_now)
            remaining = deadline - axis_now;
        NsToTimevalParts(remaining, out.it_value_sec, out.it_value_usec);
        NsToTimevalParts(interval, out.it_interval_sec, out.it_interval_usec);
    }
    if (user_value != 0)
    {
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_value), &out, sizeof(out)))
            return kEFAULT;
    }
    return 0;
}

// setitimer(which, new_value, old_value) -- install a new interval timer.
// ITIMER_REAL raises SIGALRM, ITIMER_VIRTUAL SIGVTALRM and ITIMER_PROF
// SIGPROF, each via the dispatcher hook above.
i64 DoSetitimer(u64 which, u64 user_new, u64 user_old)
{
    if (which > kItimerProf)
        return kEINVAL;
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr)
        return kEINVAL;

    UserItimerval new_val = {};
    if (user_new != 0)
    {
        if (!mm::CopyFromUser(&new_val, reinterpret_cast<const void*>(user_new), sizeof(new_val)))
            return kEFAULT;
    }

    // Capture the prior state for old_value and apply atomically under lock.
    UserItimerval old_val = {};
    const u64 now = ::duetos::time::MonotonicNs();
    const u64 cpu_virt_now = ProcessCpuNowNs(p, kLinuxCpuClockVirt);
    const u64 cpu_prof_now = ProcessCpuNowNs(p, kLinuxCpuClockProf);
    const u64 new_value_ns = NsFromTimevalParts(new_val.it_value_sec, new_val.it_value_usec);
    const u64 new_interval_ns = NsFromTimevalParts(new_val.it_interval_sec, new_val.it_interval_usec);
    u64 prev_deadline = 0;
    u64 prev_interval = 0;
    u64 axis_now = 0;
    {
        sync::SpinLockGuard guard(g_linux_timer_lock);
        const ItimerSlot slot = ItimerFor(p, which, now, cpu_virt_now, cpu_prof_now);
        axis_now = slot.now;
        prev_deadline = *slot.deadline;
        prev_interval = *slot.interval;
        if (user_new != 0)
        {
            if (new_value_ns == 0)
            {
                *slot.deadline = 0;
                *slot.interval = 0;
            }
            else
            {
                *slot.deadline = SaturatingAdd(axis_now, new_value_ns);
                *slot.interval = new_interval_ns;
            }
        }
        PublishTimerSummary(p);
    }
    u64 remaining = 0;
    if (prev_deadline > axis_now)
        remaining = prev_deadline - axis_now;
    NsToTimevalParts(remaining, old_val.it_value_sec, old_val.it_value_usec);
    NsToTimevalParts(prev_interval, old_val.it_interval_sec, old_val.it_interval_usec);

    if (user_old != 0)
    {
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_old), &old_val, sizeof(old_val)))
        {
            if (user_new != 0)
            {
                sync::SpinLockGuard guard(g_linux_timer_lock);
                const ItimerSlot slot = ItimerFor(p, which, now, cpu_virt_now, cpu_prof_now);
                *slot.deadline = prev_deadline;
                *slot.interval = prev_interval;
                PublishTimerSummary(p);
            }
            return kEFAULT;
        }
    }
    return 0;
}

// =============================================================
// POSIX timers (timer_create / timer_settime / ...). Real
// implementation backed by Process::linux_posix_timers[8].
// =============================================================

namespace
{

// struct sigevent -- 64 bytes on x86_64: union sigval sigev_value
// (8 bytes) first, then int sigev_signo, int sigev_notify, then the
// union whose first int is the SIGEV_THREAD_ID target tid. The
// SIGEV_THREAD function/attribute pointers are libc-only and unused.
struct UserSigevent
{
    u64 sigev_value;
    i32 sigev_signo;
    u32 sigev_notify;
    i32 sigev_tid;
    u32 _pad0;
    u64 _pad[5];
};
static_assert(sizeof(UserSigevent) == kLinuxSigeventBytes, "sigevent size");
static_assert(__builtin_offsetof(UserSigevent, sigev_signo) == kLinuxSigeventSignoOffset, "sigev_signo offset");
static_assert(__builtin_offsetof(UserSigevent, sigev_notify) == kLinuxSigeventNotifyOffset, "sigev_notify offset");
static_assert(__builtin_offsetof(UserSigevent, sigev_tid) == kLinuxSigeventTidOffset, "sigev_tid offset");

struct UserItimerspec
{
    UserTimespec it_interval;
    UserTimespec it_value;
};

i32 AllocTimerSlot(Process* p)
{
    for (u32 i = 0; i < Process::kLinuxTimerCap; ++i)
    {
        if (!p->linux_posix_timers[i].in_use)
            return static_cast<i32>(i);
    }
    return -1;
}

bool ValidTimerId(Process* p, u64 timerid)
{
    return timerid < Process::kLinuxTimerCap && p->linux_posix_timers[timerid].in_use;
}

// Snapshot a live timer's clock identity (immutable until timer_delete).
bool SnapshotTimerClock(Process* p, u64 timerid, TimerClock* out)
{
    sync::SpinLockGuard guard(g_linux_timer_lock);
    if (!ValidTimerId(p, timerid))
        return false;
    const auto& t = p->linux_posix_timers[timerid];
    *out = TimerClock{t.clock_kind, t.cpu_which, t.cpu_tid};
    return true;
}

bool SameClock(const Process::LinuxPosixTimer& t, const TimerClock& c)
{
    return t.clock_kind == c.kind && t.cpu_which == c.which && t.cpu_tid == c.cpu_tid;
}

// Resolve a decoded timer clock to the stored timer clock identity. CPU
// clocks are limited to the caller's own process and threads.
i64 ResolveTimerClock(Process* p, const LinuxCpuClockId& clock, TimerClock* out)
{
    switch (clock.kind)
    {
    case LinuxClockKind::Realtime:
        *out = TimerClock{Process::kLinuxTimerClockRealtime, 0, 0};
        return 0;
    case LinuxClockKind::Monotonic:
        *out = TimerClock{Process::kLinuxTimerClockMonotonic, 0, 0};
        return 0;
    case LinuxClockKind::Boottime:
        *out = TimerClock{Process::kLinuxTimerClockBoottime, 0, 0};
        return 0;
    case LinuxClockKind::ProcessCpu:
        if (clock.id != 0 && clock.id != p->pid)
            return kEINVAL;
        *out = TimerClock{Process::kLinuxTimerClockProcessCpu, clock.which, 0};
        return 0;
    case LinuxClockKind::ThreadCpu:
    {
        u64 tid = clock.id;
        if (tid == 0)
        {
            tid = ::duetos::sched::CurrentTaskId();
        }
        else
        {
            ::duetos::core::ScopedProcessRef owner(::duetos::sched::SchedFindProcessByTidRetained(tid));
            if (owner.Get() != p)
                return kEINVAL;
        }
        *out = TimerClock{Process::kLinuxTimerClockThreadCpu, clock.which, tid};
        return 0;
    }
    default:
        return kEINVAL;
    }
}

} // namespace

// timer_create(clockid, sevp, &timer_id) -- validate the clock and the
// sigevent (Linux good_sigevent rules), allocate a slot, store the clock,
// signal, sigev_value and notify target (default SIGEV_SIGNAL + SIGALRM
// with si_value = timer id if sevp is NULL, as Linux does), hand back the
// slot index as the timer_id. The timer is disarmed until timer_settime.
i64 DoTimerCreate(u64 clockid, u64 sevp, u64 user_timerid)
{
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;

    LinuxCpuClockId decoded{};
    if (LinuxTimerClassifyClock(clockid, &decoded) != 0)
        return kEINVAL;
    TimerClock clock{};
    if (const i64 rc = ResolveTimerClock(p, decoded, &clock); rc != 0)
        return rc;

    u32 signo = static_cast<u32>(kSigAlrm);
    bool no_signal = false;
    bool default_value = true;
    u64 sigval = 0;
    u64 target_tid = 0;
    if (sevp != 0)
    {
        UserSigevent sev = {};
        if (!mm::CopyFromUser(&sev, reinterpret_cast<const void*>(sevp), sizeof(sev)))
            return kEFAULT;
        if (LinuxTimerValidateNotify(sev.sigev_notify, sev.sigev_signo) != 0)
            return kEINVAL;
        if (sev.sigev_notify == kLinuxSigevThreadId)
        {
            // Linux: the target must be a thread of the calling process.
            if (sev.sigev_tid <= 0)
                return kEINVAL;
            ::duetos::core::ScopedProcessRef owner(
                ::duetos::sched::SchedFindProcessByTidRetained(static_cast<u64>(sev.sigev_tid)));
            if (owner.Get() != p)
                return kEINVAL;
            target_tid = static_cast<u64>(sev.sigev_tid);
        }
        if (sev.sigev_notify == kLinuxSigevNone)
            no_signal = true;
        else
            signo = static_cast<u32>(sev.sigev_signo);
        sigval = sev.sigev_value;
        default_value = false;
    }

    i32 slot = -1;
    {
        sync::SpinLockGuard guard(g_linux_timer_lock);
        slot = AllocTimerSlot(p);
        if (slot < 0)
            return kEAGAIN;
        auto& t = p->linux_posix_timers[slot];
        ClearTimerSlot(t);
        t.signo = signo;
        t.notify_none = no_signal ? 1 : 0;
        // Linux: a NULL sevp means SIGEV_SIGNAL, SIGALRM, si_value = timer id.
        t.sigval = default_value ? static_cast<u64>(slot) : sigval;
        t.target_tid = target_tid;
        t.clock_kind = clock.kind;
        t.cpu_which = clock.which;
        t.cpu_tid = clock.cpu_tid;
        t.in_use = 1;
    }

    if (user_timerid != 0)
    {
        // timer_t is a C int in the Linux x86_64 kernel ABI.
        const i32 id = slot;
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_timerid), &id, sizeof(id)))
        {
            sync::SpinLockGuard guard(g_linux_timer_lock);
            ClearTimerSlot(p->linux_posix_timers[slot]);
            return kEFAULT;
        }
    }
    return 0;
}

// timer_settime(timerid, flags, new_value, old_value) -- arm /
// disarm. flags: 0 = relative new_value.it_value, TIMER_ABSTIME
// (1) = absolute on the timer's clock. old_value (if non-NULL) reports
// prior remaining + interval.
i64 DoTimerSettime(u64 timerid, u64 flags, u64 user_new, u64 user_old)
{
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr || timerid >= Process::kLinuxTimerCap)
        return kEINVAL;

    UserItimerspec new_val = {};
    if (user_new == 0)
        return kEFAULT;
    if (!mm::CopyFromUser(&new_val, reinterpret_cast<const void*>(user_new), sizeof(new_val)))
        return kEFAULT;

    u64 new_value_ns = 0;
    u64 new_interval_ns = 0;
    if (!NsFromTimespecParts(new_val.it_value.sec, new_val.it_value.nsec, new_value_ns) ||
        !NsFromTimespecParts(new_val.it_interval.sec, new_val.it_interval.nsec, new_interval_ns))
        return kEINVAL;

    TimerClock clock{};
    if (!SnapshotTimerClock(p, timerid, &clock))
        return kEINVAL;
    constexpr u64 kTimerAbstime = 1;
    const bool absolute = (flags & kTimerAbstime) != 0;
    // The clock the program read, sampled before the lock (without a TSC it
    // reads the RTC) and before `mono_now`, so a delay in between makes the
    // timer late, not early.
    const bool wall = absolute && clock.kind == Process::kLinuxTimerClockRealtime;
    const bool mono_or_boot = absolute && (clock.kind == Process::kLinuxTimerClockMonotonic ||
                                           clock.kind == Process::kLinuxTimerClockBoottime);
    const u64 realtime_now = wall ? LinuxRealtimeVdsoNowNs() : 0;
    const u64 vdso_mono_now = mono_or_boot ? LinuxClockAxisNowNs(LinuxClockAxis::Monotonic) : 0;
    const u64 boot_offset = ::duetos::time::BoottimeOffsetNs();
    const u64 mono_now = ::duetos::time::MonotonicNs();
    u64 axis_now = mono_now;
    if (!TimerAxisNow(p, clock, mono_now, &axis_now))
        return kEINVAL; // the thread behind a thread-CPU clock is gone
    UserItimerspec old_val = {};
    Process::LinuxPosixTimer prev{};
    {
        sync::SpinLockGuard guard(g_linux_timer_lock);
        if (!ValidTimerId(p, timerid) || !SameClock(p->linux_posix_timers[timerid], clock))
            return kEINVAL;
        auto& t = p->linux_posix_timers[timerid];
        prev = t;
        u64 remaining = 0;
        if (t.deadline_ns > axis_now)
            remaining = t.deadline_ns - axis_now;
        NsToTimespecParts(remaining, old_val.it_value.sec, old_val.it_value.nsec);
        NsToTimespecParts(t.interval_ns, old_val.it_interval.sec, old_val.it_interval.nsec);

        // Linux common_timer_set: re-arming resets the overrun state.
        t.overrun = 0;
        t.overrun_last = 0;
        t.abs_realtime_ns = 0;
        if (new_value_ns == 0)
        {
            t.deadline_ns = 0;
            t.interval_ns = 0;
        }
        else
        {
            if (absolute)
            {
                // Absolute: moved from the clock the program reads onto the
                // timer's axis; the wall value is kept so a clock_settime can
                // re-map it. A value in the past fires at the next check (0 is
                // reserved for "disarmed").
                t.deadline_ns = TimerAbsDeadlineToMono(t.clock_kind, new_value_ns, realtime_now, boot_offset,
                                                       vdso_mono_now, mono_now);
                if (t.clock_kind == Process::kLinuxTimerClockRealtime)
                    t.abs_realtime_ns = new_value_ns;
            }
            else
            {
                t.deadline_ns = SaturatingAdd(axis_now, new_value_ns);
            }
            t.interval_ns = new_interval_ns;
        }
        PublishTimerSummary(p);
    }

    if (user_old != 0)
    {
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_old), &old_val, sizeof(old_val)))
        {
            sync::SpinLockGuard guard(g_linux_timer_lock);
            if (ValidTimerId(p, timerid) && SameClock(p->linux_posix_timers[timerid], clock))
            {
                auto& t = p->linux_posix_timers[timerid];
                t.deadline_ns = prev.deadline_ns;
                t.interval_ns = prev.interval_ns;
                t.abs_realtime_ns = prev.abs_realtime_ns;
                t.overrun = prev.overrun;
                t.overrun_last = prev.overrun_last;
                PublishTimerSummary(p);
            }
            return kEFAULT;
        }
    }
    return 0;
}

// timer_gettime(timerid, curr_value) -- read remaining + interval on the
// timer's own clock axis. REALTIME / BOOTTIME deadlines were moved onto the
// monotonic axis at arm time, so deadline - MonotonicNs is already the
// remaining time on their own clock.
i64 DoTimerGettime(u64 timerid, u64 user_curr)
{
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr || timerid >= Process::kLinuxTimerCap)
        return kEINVAL;
    if (user_curr == 0)
        return kEFAULT;

    TimerClock clock{};
    if (!SnapshotTimerClock(p, timerid, &clock))
        return kEINVAL;
    const u64 mono_now = ::duetos::time::MonotonicNs();
    u64 axis_now = mono_now;
    const bool clock_live = TimerAxisNow(p, clock, mono_now, &axis_now);
    u64 deadline = 0;
    u64 interval = 0;
    {
        sync::SpinLockGuard guard(g_linux_timer_lock);
        if (!ValidTimerId(p, timerid))
            return kEINVAL;
        deadline = p->linux_posix_timers[timerid].deadline_ns;
        interval = p->linux_posix_timers[timerid].interval_ns;
    }
    u64 remaining = 0;
    if (clock_live && deadline > axis_now)
        remaining = deadline - axis_now;
    UserItimerspec out = {};
    NsToTimespecParts(remaining, out.it_value.sec, out.it_value.nsec);
    NsToTimespecParts(interval, out.it_interval.sec, out.it_interval.nsec);
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_curr), &out, sizeof(out)))
        return kEFAULT;
    return 0;
}

// timer_getoverrun(timerid) -- overrun count of the last delivered expiry
// (latched when its signal was dequeued; Linux it_overrun_last). Not
// destructive: repeated calls report the same value until the next
// delivery.
i64 DoTimerGetoverrun(u64 timerid)
{
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr || timerid >= Process::kLinuxTimerCap)
        return kEINVAL;
    sync::SpinLockGuard guard(g_linux_timer_lock);
    if (!ValidTimerId(p, timerid))
        return kEINVAL;
    return static_cast<i64>(p->linux_posix_timers[timerid].overrun_last);
}

// timer_delete(timerid) -- release the slot.
i64 DoTimerDelete(u64 timerid)
{
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr || timerid >= Process::kLinuxTimerCap)
        return kEINVAL;
    sync::SpinLockGuard guard(g_linux_timer_lock);
    if (!ValidTimerId(p, timerid))
        return kEINVAL;
    ClearTimerSlot(p->linux_posix_timers[timerid]);
    PublishTimerSummary(p);
    return 0;
}

// =============================================================
// clock_settime / settimeofday / adjtimex(ADJ_SETOFFSET) hook.
// =============================================================

namespace
{

constexpr u32 kClockWasSetPidCap = 256;

struct PidCollector
{
    u64 pids[kClockWasSetPidCap];
    u32 count;
};

// SchedEnumerate callback (runs with the task lists pinned): records each
// distinct Linux-ABI owner pid, bounded by kClockWasSetPidCap.
void CollectLinuxPid(const ::duetos::sched::SchedTaskInfo& info, void* cookie)
{
    auto* c = static_cast<PidCollector*>(cookie);
    if (!info.has_process || info.abi != ::duetos::sched::kTaskAbiLinux || info.owner_pid == 0)
        return;
    for (u32 i = 0; i < c->count; ++i)
    {
        if (c->pids[i] == info.owner_pid)
            return;
    }
    if (c->count < kClockWasSetPidCap)
        c->pids[c->count++] = info.owner_pid;
}

} // namespace

// Linux clock_was_set(): every armed TIMER_ABSTIME CLOCK_REALTIME POSIX
// timer of every Linux process keeps its wall deadline, so its monotonic
// deadline is recomputed from the new wall clock. Relative and monotonic
// timers are untouched. Called after the realtime offset changed, with no
// lock held. Bounded to kClockWasSetPidCap processes per call; the pid
// scratch lives on the heap (2 KiB) rather than the kernel stack.
void LinuxTimerClockWasSet()
{
    LinuxTimerfdClockWasSet();
    auto* collector = static_cast<PidCollector*>(mm::KMalloc(sizeof(PidCollector)));
    if (collector == nullptr)
        return;
    collector->count = 0;
    ::duetos::sched::SchedEnumerate(&CollectLinuxPid, collector);
    for (u32 i = 0; i < collector->count; ++i)
    {
        ::duetos::core::ScopedProcessRef proc(::duetos::sched::SchedFindProcessByPidRetained(collector->pids[i]));
        if (!proc)
            continue;
        const u64 realtime_now = LinuxRealtimeVdsoNowNs();
        const u64 mono_now = ::duetos::time::MonotonicNs();
        sync::SpinLockGuard guard(g_linux_timer_lock);
        for (u32 j = 0; j < Process::kLinuxTimerCap; ++j)
        {
            auto& t = proc->linux_posix_timers[j];
            if (!t.in_use || t.deadline_ns == 0 || t.abs_realtime_ns == 0 ||
                t.clock_kind != Process::kLinuxTimerClockRealtime)
                continue;
            t.deadline_ns = LinuxTimerRealtimeRearm(t.abs_realtime_ns, realtime_now, mono_now);
        }
        PublishTimerSummary(proc.Get());
    }
    mm::KFree(collector);
}

// =============================================================
// Tick / exit-to-user / interruptible-wait hooks (linux_exit_work.h).
// =============================================================

bool LinuxTimerTickDue(const ::duetos::core::Process* p, u64 tid, u64 task_utime, u64 task_stime)
{
    if (p == nullptr || p->abi_flavor != ::duetos::core::kAbiLinux)
        return false;
    const LinuxTimerSummary s = LoadTimerSummary(p);
    if (s.next_real_ns == 0 && s.next_virt_ns == 0 && s.next_prof_ns == 0 && s.thread_cpu_armed == 0)
        return false;
    if (s.thread_cpu_armed != 0)
    {
        // Only the thread that drives an armed THREAD_CPUTIME timer, and only
        // once its own clock is due (K6: no lock on every IRQ return).
        LinuxThreadCpuDeadline slots[Process::kLinuxTimerCap] = {};
        for (u32 i = 0; i < Process::kLinuxTimerCap; ++i)
        {
            slots[i].tid = __atomic_load_n(&p->linux_timer_thread_cpu_tid[i], __ATOMIC_RELAXED);
            slots[i].deadline_ns = __atomic_load_n(&p->linux_timer_thread_cpu_deadline_ns[i], __ATOMIC_RELAXED);
            slots[i].which = __atomic_load_n(&p->linux_timer_thread_cpu_which[i], __ATOMIC_RELAXED);
        }
        if (LinuxThreadCpuWorkDue(slots, Process::kLinuxTimerCap, tid, task_utime, task_stime,
                                  ::duetos::sched::kSchedTickNs))
            return true;
    }
    const u64 utime = __atomic_load_n(&p->linux_cpu_utime_ticks, __ATOMIC_RELAXED);
    const u64 stime = __atomic_load_n(&p->linux_cpu_stime_ticks, __ATOMIC_RELAXED);
    const u64 mono_now = s.next_real_ns != 0 ? ::duetos::time::MonotonicNs() : 0;
    return LinuxTimerWorkDue(s, utime, stime, ::duetos::sched::kSchedTickNs, mono_now);
}

bool LinuxRealTimerDue(const ::duetos::core::Process* p)
{
    if (p == nullptr)
        return false;
    const u64 next = __atomic_load_n(&p->linux_timer_next_real_ns, __ATOMIC_RELAXED);
    return next != 0 && ::duetos::time::MonotonicNs() >= next;
}

u64 LinuxWaitClampTicks(const ::duetos::core::Process* p, u64 deadline_tick, u64 max_step)
{
    const u64 next_real = p != nullptr ? __atomic_load_n(&p->linux_timer_next_real_ns, __ATOMIC_RELAXED) : 0;
    const u64 mono_now = next_real != 0 ? ::duetos::time::MonotonicNs() : 0;
    return LinuxWaitChunkTicks(::duetos::sched::SchedNowTicks(), deadline_tick, max_step, next_real, mono_now,
                               ::duetos::sched::kSchedTickNs);
}

} // namespace duetos::subsystems::linux::internal
