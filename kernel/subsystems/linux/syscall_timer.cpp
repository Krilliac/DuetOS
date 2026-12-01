/*
 * DuetOS — Linux ABI: alarm + interval timers + POSIX timers.
 *
 * Real implementation backed by per-process state:
 *   linux_alarm_deadline_ns — absolute MonotonicNs deadline for
 *       the ITIMER_REAL slot. SIGALRM (signum 14) is raised
 *       when the deadline is reached.
 *   linux_alarm_interval_ns — auto-rearm interval (0 = one-shot).
 *
 * Delivery model: v0 has no per-tick callback hook in the
 * scheduler, so the deadline is checked at every syscall
 * return inside LinuxSyscallDispatch (see CheckAlarmDeadline
 * in this file, called from the dispatcher). When the deadline
 * has passed, SIGALRM is OR'd into linux_pending_signals and
 * the next LinuxSignalCheckAndDeliver run picks it up. The
 * latency is "next syscall the process makes" rather than
 * "exactly at deadline" — fine for the SIGALRM common case
 * where callers issue read/poll/sleep in a loop.
 *
 * ITIMER_VIRTUAL / ITIMER_PROF are accepted but never fire —
 * we don't track per-process user/system CPU time at the
 * granularity needed for them. That's a documented sub-GAP.
 *
 * POSIX timers (timer_create / timer_settime etc.) are real,
 * backed by the per-process Process::linux_posix_timers[]
 * table (kLinuxTimerCap slots). timer_create allocates a slot
 * and stashes the configured signo; timer_settime arms a
 * deadline + interval; LinuxAlarmCheckAndRaise (this file)
 * walks the table on every syscall return and OR's the
 * configured signal into linux_pending_signals when a timer
 * elapses, ticking the overrun counter for missed intervals.
 *
 * GAP: clockid is ignored — every timer is treated as
 *      CLOCK_MONOTONIC for the deadline check; CLOCK_REALTIME
 *      vs CLOCK_MONOTONIC distinction is not modelled.
 * GAP: SIGEV_THREAD notification is not honoured — we never
 *      fork a notification thread; only signal delivery
 *      (SIGEV_SIGNAL, the default) fires.
 */

#include "subsystems/linux/syscall_internal.h"

#include "mm/paging.h"
#include "proc/process.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"

namespace duetos::subsystems::linux::internal
{

namespace
{

constexpr u64 kNsPerSec = 1000000000ULL;
constexpr u64 kSigAlrm = 14; // POSIX SIGALRM number.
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
constexpr u64 kItimerProf = 2;

// Guards per-process ITIMER_REAL and linux_posix_timers[] state across
// concurrent CLONE_THREAD syscalls and LinuxAlarmCheckAndRaise. Never held
// across CopyFromUser/CopyToUser or ProcessLinuxSignalRaisePending (which
// wakes waitqueues under g_sched_lock).
constinit sync::SpinLock g_linux_timer_lock = {
    .next_ticket = 0,
    .now_serving = 0,
    .owner_cpu = 0xFFFFFFFFu,
    .class_id = sync::kLockClassUnclassified,
};

} // namespace

// Called by the dispatcher after each syscall returns and
// before LinuxSignalCheckAndDeliver. If the alarm deadline
// has been reached, raise SIGALRM (and re-arm if interval
// timer). Also walks the per-process POSIX timer table and
// fires each elapsed timer's configured signal.
void LinuxAlarmCheckAndRaise(::duetos::core::Process* p)
{
    if (p == nullptr)
        return;
    const u64 now = ::duetos::time::MonotonicNs();
    bool alarm_fired = false;
    u32 fired_signos[::duetos::core::Process::kLinuxTimerCap] = {};
    u32 fired_count = 0;

    {
        sync::SpinLockGuard guard(g_linux_timer_lock);

        // ITIMER_REAL slot.
        if (p->linux_alarm_deadline_ns != 0 && now >= p->linux_alarm_deadline_ns)
        {
            alarm_fired = true;
            if (p->linux_alarm_interval_ns > 0)
            {
                u64 missed = (now - p->linux_alarm_deadline_ns) / p->linux_alarm_interval_ns + 1;
                p->linux_alarm_deadline_ns =
                    SaturatingAdd(p->linux_alarm_deadline_ns, SaturatingMul(missed, p->linux_alarm_interval_ns));
            }
            else
            {
                p->linux_alarm_deadline_ns = 0;
            }
        }

        // POSIX per-process timer table.
        for (u32 i = 0; i < ::duetos::core::Process::kLinuxTimerCap; ++i)
        {
            auto& t = p->linux_posix_timers[i];
            if (!t.in_use || t.deadline_ns == 0 || now < t.deadline_ns)
                continue;
            // Fire — record signal to raise after lock release and tick the
            // overrun counter for every missed interval.
            const u32 signo = (t.signo == 0) ? static_cast<u32>(kSigAlrm) : t.signo;
            if (signo >= 1 && signo < ::duetos::core::Process::kLinuxSignalCount &&
                fired_count < ::duetos::core::Process::kLinuxTimerCap)
                fired_signos[fired_count++] = signo;
            if (t.interval_ns > 0)
            {
                const u64 missed = (now - t.deadline_ns) / t.interval_ns + 1;
                const u32 missed_u32 = static_cast<u32>(missed > 0xFFFFFFFFu ? 0xFFFFFFFFu : missed);
                t.overrun = missed_u32 > 0xFFFFFFFFu - t.overrun ? 0xFFFFFFFFu : t.overrun + missed_u32;
                t.deadline_ns = SaturatingAdd(t.deadline_ns, SaturatingMul(missed, t.interval_ns));
            }
            else
            {
                t.deadline_ns = 0;
            }
        }
    }

    if (alarm_fired)
        (void)::duetos::core::ProcessLinuxSignalRaisePending(p, static_cast<u32>(kSigAlrm));
    for (u32 i = 0; i < fired_count; ++i)
        (void)::duetos::core::ProcessLinuxSignalRaisePending(p, fired_signos[i]);
}

// alarm(seconds) — schedule SIGALRM after `seconds`. Returns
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
    }
    return prior_remaining_sec > static_cast<u64>(kMaxI64) ? kMaxI64 : static_cast<i64>(prior_remaining_sec);
}

// getitimer(which, value) — read the current interval timer.
// Only ITIMER_REAL has real state; the other two report a
// zeroed itimerval.
i64 DoGetitimer(u64 which, u64 user_value)
{
    if (which > kItimerProf)
        return kEINVAL;
    auto* p = ::duetos::core::CurrentProcess();
    UserItimerval out = {};
    if (which == kItimerReal && p != nullptr)
    {
        const u64 now = ::duetos::time::MonotonicNs();
        u64 deadline = 0;
        u64 interval = 0;
        {
            sync::SpinLockGuard guard(g_linux_timer_lock);
            deadline = p->linux_alarm_deadline_ns;
            interval = p->linux_alarm_interval_ns;
        }
        u64 remaining = 0;
        if (deadline > now)
            remaining = deadline - now;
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

// setitimer(which, new_value, old_value) — install a new
// interval timer. ITIMER_REAL fires SIGALRM via the
// dispatcher hook; the other two are accepted but never
// fire (sub-GAP).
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
    u64 prev_deadline = 0;
    u64 prev_interval = 0;
    if (which == kItimerReal)
    {
        const u64 new_value_ns = NsFromTimevalParts(new_val.it_value_sec, new_val.it_value_usec);
        const u64 new_interval_ns = NsFromTimevalParts(new_val.it_interval_sec, new_val.it_interval_usec);
        {
            sync::SpinLockGuard guard(g_linux_timer_lock);
            prev_deadline = p->linux_alarm_deadline_ns;
            prev_interval = p->linux_alarm_interval_ns;
            if (new_value_ns == 0)
            {
                p->linux_alarm_deadline_ns = 0;
                p->linux_alarm_interval_ns = 0;
            }
            else
            {
                p->linux_alarm_deadline_ns = SaturatingAdd(now, new_value_ns);
                p->linux_alarm_interval_ns = new_interval_ns;
            }
        }
        u64 remaining = 0;
        if (prev_deadline > now)
            remaining = prev_deadline - now;
        NsToTimevalParts(remaining, old_val.it_value_sec, old_val.it_value_usec);
        NsToTimevalParts(prev_interval, old_val.it_interval_sec, old_val.it_interval_usec);
    }
    // ITIMER_VIRTUAL / ITIMER_PROF: accept silently, no state.

    if (user_old != 0)
    {
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_old), &old_val, sizeof(old_val)))
        {
            if (which == kItimerReal)
            {
                sync::SpinLockGuard guard(g_linux_timer_lock);
                p->linux_alarm_deadline_ns = prev_deadline;
                p->linux_alarm_interval_ns = prev_interval;
            }
            return kEFAULT;
        }
    }
    return 0;
}

// =============================================================
// POSIX timers (timer_create / timer_settime / ...). Real
// implementation backed by Process::linux_posix_timers[8].
// Each timer carries a deadline + interval + signo; the
// LinuxAlarmCheckAndRaise hook above walks the table on
// every syscall return and fires elapsed timers.
// =============================================================

namespace
{

// struct sigevent layout — 64 bytes on 64-bit. We only read
// sigev_signo (offset 0) and sigev_notify (offset 4); the
// notify_function / notify_attributes / notify_thread_id
// fields are advisory (we don't fork a notification thread
// in v0).
struct UserSigevent
{
    u32 sigev_signo;
    u32 sigev_notify;
    u64 sigev_value;
    u64 _pad[6];
};

struct UserItimerspec
{
    UserTimespec it_interval;
    UserTimespec it_value;
};

i32 AllocTimerSlot(::duetos::core::Process* p)
{
    for (u32 i = 0; i < ::duetos::core::Process::kLinuxTimerCap; ++i)
    {
        if (!p->linux_posix_timers[i].in_use)
            return static_cast<i32>(i);
    }
    return -1;
}

bool ValidTimerId(::duetos::core::Process* p, u64 timerid)
{
    return timerid < ::duetos::core::Process::kLinuxTimerCap && p->linux_posix_timers[timerid].in_use;
}

} // namespace

// timer_create(clockid, sevp, &timer_id) — allocate a slot,
// stash the configured signo (default SIGALRM if sevp NULL),
// hand back the slot index as the timer_id. The timer is
// disarmed (deadline_ns=0) until timer_settime arms it.
i64 DoTimerCreate(u64 clockid, u64 sevp, u64 user_timerid)
{
    (void)clockid; // We treat all clockids as CLOCK_MONOTONIC for the deadline check.
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;

    u32 signo = static_cast<u32>(kSigAlrm);
    if (sevp != 0)
    {
        UserSigevent sev = {};
        if (!mm::CopyFromUser(&sev, reinterpret_cast<const void*>(sevp), sizeof(sev)))
            return kEFAULT;
        if (sev.sigev_signo > 0 && sev.sigev_signo < ::duetos::core::Process::kLinuxSignalCount)
            signo = sev.sigev_signo;
    }

    i32 slot = -1;
    {
        sync::SpinLockGuard guard(g_linux_timer_lock);
        slot = AllocTimerSlot(p);
        if (slot < 0)
            return kEAGAIN;
        auto& t = p->linux_posix_timers[slot];
        t.deadline_ns = 0;
        t.interval_ns = 0;
        t.signo = signo;
        t.overrun = 0;
        t.in_use = 1;
    }

    if (user_timerid != 0)
    {
        const u64 id = static_cast<u64>(slot);
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_timerid), &id, sizeof(id)))
        {
            sync::SpinLockGuard guard(g_linux_timer_lock);
            auto& t = p->linux_posix_timers[slot];
            t.in_use = 0;
            t.deadline_ns = 0;
            t.interval_ns = 0;
            t.overrun = 0;
            return kEFAULT;
        }
    }
    return 0;
}

// timer_settime(timerid, flags, new_value, old_value) — arm /
// disarm. flags: 0 = relative new_value.it_value, TIMER_ABSTIME
// (1) = absolute. old_value (if non-NULL) reports prior remaining
// + interval.
i64 DoTimerSettime(u64 timerid, u64 flags, u64 user_new, u64 user_old)
{
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr || timerid >= ::duetos::core::Process::kLinuxTimerCap)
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

    const u64 now = ::duetos::time::MonotonicNs();
    UserItimerspec old_val = {};
    u64 prev_deadline = 0;
    u64 prev_interval = 0;
    u32 prev_overrun = 0;
    {
        sync::SpinLockGuard guard(g_linux_timer_lock);
        if (!ValidTimerId(p, timerid))
            return kEINVAL;
        auto& t = p->linux_posix_timers[timerid];
        prev_deadline = t.deadline_ns;
        prev_interval = t.interval_ns;
        prev_overrun = t.overrun;
        u64 remaining = 0;
        if (prev_deadline > now)
            remaining = prev_deadline - now;
        NsToTimespecParts(remaining, old_val.it_value.sec, old_val.it_value.nsec);
        NsToTimespecParts(prev_interval, old_val.it_interval.sec, old_val.it_interval.nsec);

        if (new_value_ns == 0)
        {
            t.deadline_ns = 0;
            t.interval_ns = 0;
        }
        else
        {
            constexpr u64 kTimerAbstime = 1;
            if ((flags & kTimerAbstime) != 0)
                t.deadline_ns = new_value_ns; // absolute monotonic time
            else
                t.deadline_ns = SaturatingAdd(now, new_value_ns);
            t.interval_ns = new_interval_ns;
            t.overrun = 0;
        }
    }

    if (user_old != 0)
    {
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_old), &old_val, sizeof(old_val)))
        {
            sync::SpinLockGuard guard(g_linux_timer_lock);
            if (ValidTimerId(p, timerid))
            {
                auto& t = p->linux_posix_timers[timerid];
                t.deadline_ns = prev_deadline;
                t.interval_ns = prev_interval;
                t.overrun = prev_overrun;
            }
            return kEFAULT;
        }
    }
    return 0;
}

// timer_gettime(timerid, curr_value) — read remaining + interval.
i64 DoTimerGettime(u64 timerid, u64 user_curr)
{
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr || timerid >= ::duetos::core::Process::kLinuxTimerCap)
        return kEINVAL;
    if (user_curr == 0)
        return kEFAULT;

    const u64 now = ::duetos::time::MonotonicNs();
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
    if (deadline > now)
        remaining = deadline - now;
    UserItimerspec out = {};
    NsToTimespecParts(remaining, out.it_value.sec, out.it_value.nsec);
    NsToTimespecParts(interval, out.it_interval.sec, out.it_interval.nsec);
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_curr), &out, sizeof(out)))
        return kEFAULT;
    return 0;
}

// timer_getoverrun(timerid) — drain the missed-fires count for
// the most recent expiration. Linux returns the count and resets
// the per-timer counter to zero.
i64 DoTimerGetoverrun(u64 timerid)
{
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr || timerid >= ::duetos::core::Process::kLinuxTimerCap)
        return kEINVAL;
    sync::SpinLockGuard guard(g_linux_timer_lock);
    if (!ValidTimerId(p, timerid))
        return kEINVAL;
    const u32 n = p->linux_posix_timers[timerid].overrun;
    p->linux_posix_timers[timerid].overrun = 0;
    return static_cast<i64>(n);
}

// timer_delete(timerid) — release the slot.
i64 DoTimerDelete(u64 timerid)
{
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr || timerid >= ::duetos::core::Process::kLinuxTimerCap)
        return kEINVAL;
    sync::SpinLockGuard guard(g_linux_timer_lock);
    if (!ValidTimerId(p, timerid))
        return kEINVAL;
    p->linux_posix_timers[timerid].in_use = 0;
    p->linux_posix_timers[timerid].deadline_ns = 0;
    p->linux_posix_timers[timerid].interval_ns = 0;
    p->linux_posix_timers[timerid].overrun = 0;
    return 0;
}

} // namespace duetos::subsystems::linux::internal
