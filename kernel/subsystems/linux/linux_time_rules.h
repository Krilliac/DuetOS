#pragma once

/*
 * DuetOS -- Linux ABI: pure clock / sleep rules.
 *
 * Header-only pure helpers for syscall_time.cpp (clock_gettime,
 * clock_getres, nanosleep, clock_nanosleep) and syscall_sig.cpp
 * (rt_sigtimedwait timeouts). No kernel state is touched here, so tests/host
 * exercises every rule directly (tests/host/test_linux_time_sig_w3ubh.cpp).
 *
 * Clock ids follow include/uapi/linux/time.h. The posix_clocks[] table of
 * Linux has entries for 0..9 and 11; 10 (the removed CLOCK_SGI_CYCLE) and
 * every id from 12 up are -EINVAL. Negative ids are the dynamic CPU-time
 * clocks (decoded by LinuxDecodeCpuClock) or clock fds (-EINVAL).
 *
 * Thread affinity: none; every function is a pure value transform.
 */

#include "subsystems/linux/signal_source_rules.h"
#include "subsystems/linux/syscall_internal.h"
#include "util/types.h"

namespace duetos::subsystems::linux::internal
{

inline constexpr u64 kLinuxTimerAbstime = 1; // clock_nanosleep / timer_settime flag
inline constexpr u64 kLinuxNsPerSec = 1'000'000'000ULL;

// Axis a clock id reads.
enum class LinuxClockAxis : u8
{
    Wall,       // REALTIME (0), REALTIME_COARSE (5): wall clock with the settimeofday offset
    Tai,        // TAI (11): wall clock + the adjtimex TAI offset
    Monotonic,  // MONOTONIC (1), MONOTONIC_RAW (4), MONOTONIC_COARSE (6)
    Boottime,   // BOOTTIME (7): MONOTONIC plus the time asleep in S3 (time::BoottimeOffsetNs)
    Alarm,      // REALTIME_ALARM (8), BOOTTIME_ALARM (9): need an RTC wake alarm
    ProcessCpu, // PROCESS_CPUTIME_ID (2) and the dynamic per-pid forms
    ThreadCpu,  // THREAD_CPUTIME_ID (3) and the dynamic per-thread forms
    Invalid,
};

struct LinuxPosixClock
{
    LinuxClockAxis axis;
    LinuxCpuClockId cpu; // decoded id for the CPU-time axes
    i64 read_rc;         // clock_gettime / clock_getres verdict: 0 or -errno
    i64 nanosleep_rc;    // clock_nanosleep verdict before the request is read
    bool dynamic_cpu;    // a dynamic (negative-id) CPU-time clock: LinuxCpuClockNanosleepRc decides after the read
};

// Classify a clockid_t (a C int: only the low 32 bits count).
//
// clock_gettime / clock_getres: the alarm clocks are -EINVAL, as on a Linux
// box without an alarm-capable RTC (alarm_clock_get_timespec), which keeps
// them consistent with timer_create rejecting them.
//
// clock_nanosleep follows the Linux syscall (kernel/time/posix-timers.c): no
// k_clock -> -EINVAL, a k_clock without an nsleep op -> -EOPNOTSUPP, both
// before the request is read. MONOTONIC_RAW, the COARSE clocks,
// THREAD_CPUTIME_ID (clock_thread has no nsleep) and clock fds
// (clock_posix_dynamic has no nsleep) have no nsleep op; the alarm clocks
// report -EOPNOTSUPP without an RTC wake device. PROCESS_CPUTIME_ID
// (process_cpu_nsleep) sleeps on the caller's process CPU clock; the dynamic
// CPU-time clocks reach posix_cpu_nsleep after the request is read
// (LinuxCpuClockNanosleepRc). Both sleep until the clock reaches the
// deadline (LinuxCpuSleepLoop).
// (glibc's clock_nanosleep wrapper itself answers EINVAL for
// CLOCK_THREAD_CPUTIME_ID; the raw syscall is -EOPNOTSUPP.)
inline LinuxPosixClock LinuxClassifyPosixClock(u64 raw_clockid)
{
    const i64 clockid = static_cast<i64>(static_cast<i32>(static_cast<u32>(raw_clockid)));
    const LinuxCpuClockId none{LinuxClockKind::Invalid, 0, 0};
    switch (clockid)
    {
    case 0:
        return LinuxPosixClock{LinuxClockAxis::Wall, none, 0, 0, false};
    case 5:
        return LinuxPosixClock{LinuxClockAxis::Wall, none, 0, kEOPNOTSUPP, false};
    case 11:
        return LinuxPosixClock{LinuxClockAxis::Tai, none, 0, 0, false};
    case 1:
        return LinuxPosixClock{LinuxClockAxis::Monotonic, none, 0, 0, false};
    case 7:
        return LinuxPosixClock{LinuxClockAxis::Boottime, none, 0, 0, false};
    case 4:
    case 6:
        return LinuxPosixClock{LinuxClockAxis::Monotonic, none, 0, kEOPNOTSUPP, false};
    case 8:
    case 9:
        return LinuxPosixClock{LinuxClockAxis::Alarm, none, kEINVAL, kEOPNOTSUPP, false};
    default:
        break;
    }
    const LinuxCpuClockId cpu = LinuxDecodeCpuClock(raw_clockid);
    if (cpu.kind == LinuxClockKind::ProcessCpu)
        return LinuxPosixClock{LinuxClockAxis::ProcessCpu, cpu, 0, 0, clockid < 0};
    if (cpu.kind == LinuxClockKind::ThreadCpu)
        return LinuxPosixClock{LinuxClockAxis::ThreadCpu, cpu, 0, clockid >= 0 ? kEOPNOTSUPP : 0, clockid < 0};
    // Negative ids that decode to no CPU clock are clock fds (low bits 3).
    const bool clock_fd = clockid < 0 && (clockid & 3) == 3;
    return LinuxPosixClock{LinuxClockAxis::Invalid, none, kEINVAL, clock_fd ? kEOPNOTSUPP : kEINVAL, false};
}

// clock_nanosleep on a dynamic CPU-time clock (Linux posix_cpu_nsleep), once
// the request has been read. A per-thread clock naming pid 0 or the caller's
// own tid is -EINVAL first (it cannot advance while its thread sleeps); then
// a clock naming no live target the caller may use (`target_ok` false) is
// -EINVAL. Otherwise 0: the caller sleeps until that clock reaches the
// deadline.
inline i64 LinuxCpuClockNanosleepRc(const LinuxCpuClockId& cpu, u64 caller_tid, bool target_ok)
{
    if (cpu.kind == LinuxClockKind::ThreadCpu && (cpu.id == 0 || cpu.id == caller_tid))
        return kEINVAL;
    if (!target_ok)
        return kEINVAL;
    return 0;
}

// struct timespec -> ns, saturating at ~0. Precondition: the caller already
// rejected tv_sec < 0 and tv_nsec outside [0, 1e9) with -EINVAL. The plain
// `sec * 1e9 + nsec` wraps in u64 (2^64 ns computes 0 and a "forever" sleep
// returned at once).
inline u64 LinuxTimespecToNs(i64 tv_sec, i64 tv_nsec)
{
    const u64 sec = static_cast<u64>(tv_sec);
    const u64 nsec = static_cast<u64>(tv_nsec);
    constexpr u64 kMax = ~static_cast<u64>(0);
    if (sec > (kMax - nsec) / kLinuxNsPerSec)
        return kMax;
    return sec * kLinuxNsPerSec + nsec;
}

// ns -> whole scheduler ticks, rounded up (a sub-tick sleep is one tick), with
// no intermediate overflow. tick_ns must be non-zero.
inline u64 LinuxNsToTicksCeil(u64 ns, u64 tick_ns)
{
    return ns / tick_ns + ((ns % tick_ns) != 0 ? 1 : 0);
}

// TIMER_ABSTIME: time left until `abs_ns` on a clock that reads `now_ns`.
// 0 = the deadline already passed (the sleep returns 0 at once).
inline u64 LinuxAbsSleepRemainingNs(u64 abs_ns, u64 now_ns)
{
    return abs_ns > now_ns ? abs_ns - now_ns : 0;
}

// Clocks timerfd_create takes: REALTIME, MONOTONIC and BOOTTIME. The alarm
// clocks need an RTC wake alarm; without one they are refused, like
// timer_create does. Every other id is -EINVAL on Linux too.
inline bool LinuxTimerfdClockAxis(u64 raw_clockid, LinuxClockAxis* out)
{
    const u32 id = static_cast<u32>(raw_clockid);
    if (id != 0 && id != 1 && id != 7)
        return false;
    *out = LinuxClassifyPosixClock(raw_clockid).axis;
    return true;
}

// What an absolute timer has to do at `now_tick`, when its clock reads
// `now_ns`: the periods that have already passed, and the tick of the next
// expiry (0 = none left). Periods keep the phase of `abs_ns`. Part of
// `now_tick` has already passed, so `next_tick` can come up to one tick before
// the clock gets there: ask the clock again then.
struct LinuxTimerfdSchedule
{
    u64 expirations;
    u64 next_tick;
};

inline LinuxTimerfdSchedule LinuxTimerfdScheduleAbs(u64 abs_ns, u64 now_ns, u64 interval_ticks, u64 now_tick,
                                                    u64 tick_ns)
{
    constexpr u64 kMax = ~static_cast<u64>(0);
    if (abs_ns > now_ns)
    {
        const u64 wait = LinuxNsToTicksCeil(abs_ns - now_ns, tick_ns);
        return {0, wait > kMax - now_tick ? kMax : now_tick + wait};
    }
    if (interval_ticks == 0)
        return {1, 0};
    const u64 late = (now_ns - abs_ns) / tick_ns;
    const u64 wait = interval_ticks - late % interval_ticks;
    return {late / interval_ticks + 1, wait > kMax - now_tick ? kMax : now_tick + wait};
}

// The wall time of an absolute timer after `periods` more periods (saturating).
inline u64 LinuxTimerfdAdvanceAbsNs(u64 abs_ns, u64 periods, u64 interval_ticks, u64 tick_ns)
{
    u64 step = 0;
    u64 next = 0;
    if (__builtin_mul_overflow(periods, interval_ticks, &step) || __builtin_mul_overflow(step, tick_ns, &step) ||
        __builtin_add_overflow(abs_ns, step, &next))
        return ~static_cast<u64>(0);
    return next;
}

// CPU-clock sleep deadline on the clock's own axis: TIMER_ABSTIME takes the
// request as is; a relative request starts at the reading `now_ns`
// (saturating, so a huge request sleeps until a signal instead of wrapping).
inline u64 LinuxCpuSleepDeadlineNs(u64 req_ns, u64 now_ns, bool abstime)
{
    if (abstime)
        return req_ns;
    constexpr u64 kMax = ~static_cast<u64>(0);
    return req_ns > kMax - now_ns ? kMax : now_ns + req_ns;
}

// Wall ns a CPU-clock sleep blocks before re-reading the clock. A clock that
// advances at most `max_rate` CPU ns per wall ns cannot pass the deadline
// during (deadline - now) / max_rate wall ns. At least one tick (CPU time is
// charged per tick); 0 = deadline reached; max_rate 0 counts as 1.
inline u64 LinuxCpuSleepStepNs(u64 deadline_ns, u64 now_ns, u64 max_rate, u64 tick_ns)
{
    if (now_ns >= deadline_ns)
        return 0;
    const u64 rate = max_rate == 0 ? 1 : max_rate;
    const u64 step = (deadline_ns - now_ns) / rate;
    return step < tick_ns ? tick_ns : step;
}

enum class LinuxCpuClockSample : u8
{
    Alive = 0,  // target is live; *out holds current CPU ns
    Exited = 1, // target exited; *out holds final terminal CPU ns
    Gone = 2,   // target vanished with no terminal sample available
};

// Coherent terminal sampling for a process CPU clock: read counters, then
// acquire-load lifecycle; if Exited is observed, re-read counters AFTER that
// acquire load so final ticks accumulated before Exited publication are never
// missed and mislabeled terminal.
template <typename ReadClockNs, typename IsExited>
LinuxCpuClockSample LinuxSampleProcessCpuClock(ReadClockNs read_ns, IsExited is_exited, u64* out_v)
{
    u64 v = read_ns();
    if (is_exited())
    {
        v = read_ns();
        *out_v = v;
        return LinuxCpuClockSample::Exited;
    }
    *out_v = v;
    return LinuxCpuClockSample::Alive;
}

struct LinuxCpuSleepOutcome
{
    i64 rc;     // 0 = clock reached the deadline; kEINTR = signal / cancellation first
    u64 rem_ns; // CPU ns still to sleep when rc == kEINTR
};

// Linux do_cpu_nanosleep loop. sleep_wall(ns) blocks ~ns of wall time and
// returns true when a signal / cancellation ended it early; read_clock(&v)
// returns Alive with current reading, Exited with the target's final terminal
// reading (so a target that crossed the deadline and exited before the next
// poll still completes with 0, and one that exited early reports an exact
// remainder instead of a stale pre-exit value), or Gone if no terminal sample
// exists. A signal after the clock crossed the deadline still reports 0.
template <typename ReadClock, typename SleepWall, typename WaitSignal>
LinuxCpuSleepOutcome LinuxCpuSleepLoop(u64 now, u64 deadline, u64 max_rate, u64 tick_ns, ReadClock read_clock,
                                       SleepWall sleep_wall, WaitSignal wait_signal)
{
    for (;;)
    {
        const u64 step = LinuxCpuSleepStepNs(deadline, now, max_rate, tick_ns);
        if (step == 0)
            return LinuxCpuSleepOutcome{0, 0};
        bool interrupted = sleep_wall(step);
        u64 after = 0;
        const LinuxCpuClockSample sample = read_clock(&after);
        if (sample == LinuxCpuClockSample::Alive || sample == LinuxCpuClockSample::Exited)
        {
            if (after > now)
                now = after;
        }
        if (now >= deadline)
            return LinuxCpuSleepOutcome{0, 0};
        if (sample != LinuxCpuClockSample::Alive)
        {
            if (!interrupted)
            {
                wait_signal();
                interrupted = true;
            }
            return LinuxCpuSleepOutcome{kEINTR, deadline - now};
        }
        if (interrupted)
            return LinuxCpuSleepOutcome{kEINTR, deadline - now};
    }
}

} // namespace duetos::subsystems::linux::internal
