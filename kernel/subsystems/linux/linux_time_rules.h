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
// report -EOPNOTSUPP without an RTC wake device. The dynamic CPU-time clocks
// reach posix_cpu_nsleep after the request is read (LinuxCpuClockNanosleepRc).
// (glibc's clock_nanosleep wrapper itself answers EINVAL for
// CLOCK_THREAD_CPUTIME_ID; the raw syscall is -EOPNOTSUPP.)
// GAP: sleeping on PROCESS_CPUTIME_ID reports -EOPNOTSUPP (Linux
// process_cpu_nsleep arms a CPU timer) — revisit when a caller needs CPU-time
// sleeps; timer_create already covers that clock axis.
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
        return LinuxPosixClock{LinuxClockAxis::ProcessCpu, cpu, 0, clockid >= 0 ? kEOPNOTSUPP : 0, clockid < 0};
    if (cpu.kind == LinuxClockKind::ThreadCpu)
        return LinuxPosixClock{LinuxClockAxis::ThreadCpu, cpu, 0, clockid >= 0 ? kEOPNOTSUPP : 0, clockid < 0};
    // Negative ids that decode to no CPU clock are clock fds (low bits 3).
    const bool clock_fd = clockid < 0 && (clockid & 3) == 3;
    return LinuxPosixClock{LinuxClockAxis::Invalid, none, kEINVAL, clock_fd ? kEOPNOTSUPP : kEINVAL, false};
}

// clock_nanosleep on a dynamic CPU-time clock (Linux posix_cpu_nsleep), once
// the request has been read. A per-thread clock naming pid 0 or the caller's
// own tid is -EINVAL first; then a clock naming no live target the caller may
// use (`target_ok` false: a missing pid / tid, or a thread outside the
// caller's thread group) is -EINVAL.
// GAP: a valid process or sibling-thread CPU clock reports -EOPNOTSUPP
// (Linux arms a CPU timer and sleeps) — revisit with CPU-time sleeps.
inline i64 LinuxCpuClockNanosleepRc(const LinuxCpuClockId& cpu, u64 caller_tid, bool target_ok)
{
    if (cpu.kind == LinuxClockKind::ThreadCpu && (cpu.id == 0 || cpu.id == caller_tid))
        return kEINVAL;
    if (!target_ok)
        return kEINVAL;
    return kEOPNOTSUPP;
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

} // namespace duetos::subsystems::linux::internal
