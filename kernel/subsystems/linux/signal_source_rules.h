#pragma once

/*
 * DuetOS -- Linux ABI: pure validation rules for signal sources.
 *
 * Header-only, freestanding helpers shared by syscall_timer.cpp
 * (POSIX timer clock / sigevent validation, per-timer state
 * encoding, CLOCK_REALTIME / CLOCK_BOOTTIME absolute-deadline conversion) and
 * syscall_proc.cpp (kill(2) pid-form classification). No kernel
 * state is touched here, so tests/host can exercise every rule
 * directly (DUETOS_HOST_TEST).
 *
 * Thread affinity: none; every function is a pure value transform.
 */

#include "util/types.h"

namespace duetos::subsystems::linux::internal
{

// ---------------------------------------------------------------
// POSIX timers
// ---------------------------------------------------------------

inline constexpr i64 kLinuxClockRealtime = 0;
inline constexpr i64 kLinuxClockMonotonic = 1;
inline constexpr i64 kLinuxClockBoottime = 7;

// sigev_notify values (asm-generic/siginfo.h).
inline constexpr u32 kLinuxSigevSignal = 0;
inline constexpr u32 kLinuxSigevNone = 1;
inline constexpr u32 kLinuxSigevThread = 2;
inline constexpr u32 kLinuxSigevThreadId = 4;

// struct sigevent (64 bytes on x86_64): sigev_value (union sigval,
// 8 bytes) at 0, sigev_signo at 8, sigev_notify at 12, then the
// union whose first int (_tid, SIGEV_THREAD_ID) sits at 16.
inline constexpr u64 kLinuxSigeventBytes = 64;
inline constexpr u64 kLinuxSigeventSignoOffset = 8;
inline constexpr u64 kLinuxSigeventNotifyOffset = 12;
inline constexpr u64 kLinuxSigeventTidOffset = 16;

inline constexpr u32 kLinuxSigRtMax = 64;
inline constexpr u32 kLinuxTimerDefaultSigno = 14; // SIGALRM

inline constexpr i64 kLinuxClockProcessCputime = 2;
inline constexpr i64 kLinuxClockThreadCputime = 3;

// Decoded clockid. Linux encodes per-pid / per-thread CPU clocks as
// negative ids: clockid = (~id << 3) | (perthread ? 4 : 0) | which, where
// which is CPUCLOCK_PROF (0, user+system), CPUCLOCK_VIRT (1, user only)
// or CPUCLOCK_SCHED (2, runtime); which == 3 is a clock fd (invalid).
enum class LinuxClockKind : u8
{
    Realtime,
    Monotonic,
    Boottime, // MONOTONIC plus the S3 sleep total (time::BoottimeOffsetNs)
    ProcessCpu,
    ThreadCpu,
    Invalid,
};

inline constexpr u8 kLinuxCpuClockProf = 0;
inline constexpr u8 kLinuxCpuClockVirt = 1;
inline constexpr u8 kLinuxCpuClockSched = 2;

struct LinuxCpuClockId
{
    LinuxClockKind kind;
    u8 which; // kLinuxCpuClock* for CPU clocks
    u64 id;   // pid / tid for the dynamic forms; 0 = the caller itself
};

// Decode a CPU-time clockid (the static ids 2/3 and the negative dynamic
// forms). Any other id decodes as Invalid. clockid_t is a C int: only the
// low 32 bits count.
inline LinuxCpuClockId LinuxDecodeCpuClock(u64 raw_clockid)
{
    const i64 clockid = static_cast<i64>(static_cast<i32>(static_cast<u32>(raw_clockid)));
    if (clockid == kLinuxClockProcessCputime)
        return LinuxCpuClockId{LinuxClockKind::ProcessCpu, kLinuxCpuClockSched, 0};
    if (clockid == kLinuxClockThreadCputime)
        return LinuxCpuClockId{LinuxClockKind::ThreadCpu, kLinuxCpuClockSched, 0};
    if (clockid >= 0)
        return LinuxCpuClockId{LinuxClockKind::Invalid, 0, 0};
    const u8 which = static_cast<u8>(clockid & 3);
    if (which == 3)
        return LinuxCpuClockId{LinuxClockKind::Invalid, 0, 0};
    const bool perthread = (clockid & 4) != 0;
    // ~(clockid >> 3) recovers the id (arithmetic shift on a negative value).
    const i64 id = ~(clockid >> 3);
    if (id < 0)
        return LinuxCpuClockId{LinuxClockKind::Invalid, 0, 0};
    return LinuxCpuClockId{perthread ? LinuxClockKind::ThreadCpu : LinuxClockKind::ProcessCpu, which,
                           static_cast<u64>(id)};
}

// Encode the dynamic CPU clockid for `id` (Linux MAKE_PROCESS_CPUCLOCK /
// MAKE_THREAD_CPUCLOCK); used by tests and clock_getcpuclockid-style callers.
inline i32 LinuxMakeCpuClockId(u64 id, bool perthread, u8 which)
{
    const i64 v = (~static_cast<i64>(id) * 8) | (perthread ? 4 : 0) | static_cast<i64>(which & 3U);
    return static_cast<i32>(v);
}

// CPU-time value (ns) of a decoded clock given user / system tick totals.
inline u64 LinuxCpuClockValueNs(u8 which, u64 utime_ticks, u64 stime_ticks, u64 tick_ns)
{
    const u64 ticks = which == kLinuxCpuClockVirt ? utime_ticks : utime_ticks + stime_ticks;
    return ticks > (~static_cast<u64>(0)) / tick_ns ? ~static_cast<u64>(0) : ticks * tick_ns;
}

// Classify a timer_create clockid. Returns 0 and sets *out for the
// supported clocks, -EINVAL (-22) otherwise. Supported: REALTIME,
// MONOTONIC, BOOTTIME and the CPU-time clocks (static 2/3 and the
// dynamic per-pid / per-thread forms; the caller resolves and validates
// the id). Rejected: the *_ALARM clocks (8, 9; no RTC wake alarm),
// MONOTONIC_RAW and the COARSE clocks (4, 5, 6; Linux rejects them for
// timers) and clock fds.
// BOOTTIME timers keep their own kind: their deadlines live on the
// monotonic axis, and a TIMER_ABSTIME value (read from clock_gettime(7),
// which includes the S3 sleep total) is moved onto it with
// LinuxTimerAbsBoottimeToMono.
// GAP: a BOOTTIME timer armed before an S3 sleep and still pending after it fires late by that sleep (relative arms, and absolute arms converted before the sleep) -- revisit by pulling Boottime-kind deadlines earlier by the sleep delta on resume.
inline i64 LinuxTimerClassifyClock(u64 raw_clockid, LinuxCpuClockId* out)
{
    const i64 clockid = static_cast<i64>(static_cast<i32>(static_cast<u32>(raw_clockid)));
    if (clockid == kLinuxClockRealtime)
    {
        *out = LinuxCpuClockId{LinuxClockKind::Realtime, 0, 0};
        return 0;
    }
    if (clockid == kLinuxClockMonotonic)
    {
        *out = LinuxCpuClockId{LinuxClockKind::Monotonic, 0, 0};
        return 0;
    }
    if (clockid == kLinuxClockBoottime)
    {
        *out = LinuxCpuClockId{LinuxClockKind::Boottime, 0, 0};
        return 0;
    }
    const LinuxCpuClockId cpu = LinuxDecodeCpuClock(raw_clockid);
    if (cpu.kind == LinuxClockKind::Invalid)
        return -22;
    *out = cpu;
    return 0;
}

// clock_settime(CLOCK_REALTIME) re-arm rule (Linux hrtimer clock_was_set /
// timerfd_clock_was_set): an armed TIMER_ABSTIME CLOCK_REALTIME timer keeps
// its WALL deadline, so its position on the monotonic axis is recomputed
// from the new (realtime, monotonic) pairing. Relative arms are unaffected
// (abs_realtime_ns == 0). Returns the new monotonic deadline (never 0).
inline u64 LinuxTimerRealtimeRearm(u64 abs_realtime_ns, u64 new_realtime_now_ns, u64 mono_now_ns);

// Validate the notify/signo pair the way Linux good_sigevent() does.
// SIGEV_THREAD is accepted and treated as SIGEV_SIGNAL: in Linux the
// notification thread is a libc construct (glibc rewrites it to
// SIGEV_THREAD_ID with an internal signal and runs the helper thread
// itself), so the kernel only ever raises the signal. Returns 0 or
// -EINVAL (-22). The SIGEV_THREAD_ID tid-membership check needs the
// scheduler and is done by the caller.
inline i64 LinuxTimerValidateNotify(u32 notify, i32 signo)
{
    switch (notify)
    {
    case kLinuxSigevNone:
        return 0;
    case kLinuxSigevSignal:
    case kLinuxSigevThread:
    case kLinuxSigevThreadId:
        if (signo <= 0 || static_cast<u32>(signo) > kLinuxSigRtMax)
            return -22;
        return 0;
    default:
        return -22;
    }
}

// Expiry bookkeeping for one POSIX timer firing at `now` (Linux
// posix_timer_fn + the overrun forwarding of hrtimer_forward). One-shot
// timers disarm. Periodic timers advance past `now`, and every missed
// period counts as an overrun. Linux queues at most one signal per timer:
// if the previous expiry's signal is still pending (`signal_pending`), this
// expiry only adds to the overrun count. Saturating; pure.
struct LinuxTimerExpiry
{
    u64 next_deadline; // 0 = disarmed
    u32 overrun;       // accumulated overrun after this expiry
    bool raise_signal; // queue a new signal instance
};

inline LinuxTimerExpiry LinuxTimerExpire(u64 deadline, u64 interval, u64 now, u32 overrun, bool signal_pending,
                                         bool notify_none)
{
    LinuxTimerExpiry r{0, overrun, false};
    u64 missed = 0; // expiries beyond the first
    if (interval != 0 && now >= deadline)
    {
        const u64 periods = (now - deadline) / interval + 1; // expiries covered up to now
        missed = periods - 1;
        const u64 step = periods > (~static_cast<u64>(0)) / interval ? ~static_cast<u64>(0) : periods * interval;
        r.next_deadline = step > (~static_cast<u64>(0)) - deadline ? ~static_cast<u64>(0) : deadline + step;
    }
    // SIGEV_NONE never queues a signal, so there is nothing for an
    // overrun to be reported against: Linux leaves it at 0.
    u64 add = notify_none ? 0 : missed;
    if (signal_pending && !notify_none)
        add += 1; // this expiry folds into the pending signal
    const u64 total = static_cast<u64>(overrun) + add;
    r.overrun = total > 0x7FFFFFFFULL ? 0x7FFFFFFFU : static_cast<u32>(total); // Linux caps at INT_MAX
    r.raise_signal = !notify_none && !signal_pending;
    return r;
}

// Map an absolute CLOCK_REALTIME deadline onto the monotonic axis the
// timer table runs on, using one paired (realtime, monotonic) sample.
// A deadline already in the past expires at the next check. Never
// returns 0 (0 means "disarmed" in the timer table).
inline u64 LinuxTimerAbsRealtimeToMono(u64 abs_realtime_ns, u64 realtime_now_ns, u64 mono_now_ns)
{
    if (abs_realtime_ns <= realtime_now_ns)
        return mono_now_ns == 0 ? 1 : mono_now_ns;
    const u64 delta = abs_realtime_ns - realtime_now_ns;
    const u64 max = ~static_cast<u64>(0);
    return delta > max - mono_now_ns ? max : mono_now_ns + delta;
}

// Map an absolute CLOCK_MONOTONIC deadline onto the axis of the timer table.
// Programs read the vDSO page (`vdso_now_ns`), the table runs on
// time::MonotonicNs (`mono_now_ns`), and the two drift apart. A deadline in the
// past keeps its distance, so a periodic timer counts the periods it missed.
// Never returns 0 (0 means "disarmed" in the timer table).
inline u64 LinuxTimerAbsMonotonicToMono(u64 abs_ns, u64 vdso_now_ns, u64 mono_now_ns)
{
    if (vdso_now_ns > mono_now_ns)
    {
        const u64 ahead = vdso_now_ns - mono_now_ns;
        return abs_ns > ahead ? abs_ns - ahead : 1;
    }
    const u64 behind = mono_now_ns - vdso_now_ns;
    const u64 max = ~static_cast<u64>(0);
    const u64 mono = abs_ns > max - behind ? max : abs_ns + behind;
    return mono == 0 ? 1 : mono;
}

// Map an absolute CLOCK_BOOTTIME deadline onto the axis of the timer table.
// CLOCK_BOOTTIME reads CLOCK_MONOTONIC + `boottime_offset_ns` (the S3 sleep
// total, time::BoottimeOffsetNs), so the value minus that offset (saturating at
// 0) is a CLOCK_MONOTONIC time. One that has passed fires at the next check.
// Never returns 0 (0 means "disarmed" in the timer table).
inline u64 LinuxTimerAbsBoottimeToMono(u64 abs_boottime_ns, u64 boottime_offset_ns, u64 vdso_now_ns, u64 mono_now_ns)
{
    const u64 monotonic = abs_boottime_ns > boottime_offset_ns ? abs_boottime_ns - boottime_offset_ns : 0;
    if (monotonic <= vdso_now_ns)
        return mono_now_ns == 0 ? 1 : mono_now_ns;
    return LinuxTimerAbsMonotonicToMono(monotonic, vdso_now_ns, mono_now_ns);
}

inline u64 LinuxTimerRealtimeRearm(u64 abs_realtime_ns, u64 new_realtime_now_ns, u64 mono_now_ns)
{
    return LinuxTimerAbsRealtimeToMono(abs_realtime_ns, new_realtime_now_ns, mono_now_ns);
}

// ---------------------------------------------------------------
// kill(2) pid forms
// ---------------------------------------------------------------

enum class LinuxKillForm : u8
{
    Single,    // *out_id is the one target pid
    Group,     // *out_id is the process group id (pid == 0 or pid < -1)
    Broadcast, // pid == -1: every process the caller may signal
    Invalid,   // unrepresentable group id
};

// Resolve kill(pid, ...): pid > 0 names one process, pid == 0 the
// caller's own process group (`self_pgid`), pid < -1 the group -pid and
// pid == -1 every permitted process except the caller and init.
inline LinuxKillForm LinuxKillResolveTarget(i64 spid, u64 self_pgid, u64* out_id)
{
    if (spid > 0)
    {
        *out_id = static_cast<u64>(spid);
        return LinuxKillForm::Single;
    }
    if (spid == 0)
    {
        *out_id = self_pgid;
        return LinuxKillForm::Group;
    }
    if (spid == -1)
        return LinuxKillForm::Broadcast;
    if (spid == static_cast<i64>(static_cast<u64>(1) << 63))
        return LinuxKillForm::Invalid;
    *out_id = static_cast<u64>(-spid);
    return LinuxKillForm::Group;
}

// kill(-1) membership (Linux kill_something_info): every process except
// pid 1 (init) and the caller's own thread group. DuetOS additionally
// limits the broadcast to Linux-ABI processes: native / Win32 processes
// have no Linux signal dispositions to honour.
inline bool LinuxKillBroadcastIncludes(u64 candidate_pid, u64 self_pid, bool candidate_is_linux)
{
    return candidate_is_linux && candidate_pid > 1 && candidate_pid != self_pid;
}

// Result fold for a multi-target kill (group or broadcast), Linux
// __kill_pgrp_info / kill_something_info: success if any target accepted
// the signal; otherwise the last per-target error; -ESRCH when no target
// existed at all.
struct LinuxKillFold
{
    u32 attempted = 0;
    bool any_ok = false;
    i64 last_error = -3; // -ESRCH

    void Add(i64 rc)
    {
        ++attempted;
        if (rc == 0)
            any_ok = true;
        else
            last_error = rc;
    }
    i64 Result() const
    {
        if (attempted == 0)
            return -3;
        return any_ok ? 0 : last_error;
    }
};

// ---------------------------------------------------------------
// Process groups and sessions (setpgid / setsid)
// ---------------------------------------------------------------

// Snapshot of the setpgid target the caller resolved under a retained
// reference.
struct LinuxPgrpTarget
{
    u64 pid;
    u64 parent_pid; // Linux parent's pid (0 = none)
    u64 sid;        // effective session id
    bool did_exec;  // has execve'd since fork
};

// Linux setpgid(2) rules (kernel/sys.c). `pgid` is already defaulted
// (0 -> target pid) and the target already defaulted (0 -> caller).
// `group_in_session` is whether some process in the caller's session
// already has process group `pgid` (only consulted when pgid != target).
// Returns 0 or -EPERM (-1) / -ESRCH (-3) / -EACCES (-13) / -EINVAL (-22).
inline i64 LinuxSetpgidCheck(u64 caller_pid, u64 caller_sid, const LinuxPgrpTarget& target, i64 pgid,
                             bool group_in_session)
{
    if (pgid < 0)
        return -22;
    if (target.pid != caller_pid)
    {
        if (target.parent_pid != caller_pid)
            return -3; // neither self nor a child
        if (target.sid != caller_sid)
            return -1;
        if (target.did_exec)
            return -13;
    }
    if (target.sid == target.pid)
        return -1; // a session leader cannot change group
    if (static_cast<u64>(pgid) != target.pid && !group_in_session)
        return -1;
    return 0;
}

// setsid(2): fails with -EPERM when the caller already leads a process
// group (some process -- including the caller -- has pgid == caller pid).
inline i64 LinuxSetsidCheck(bool group_with_caller_pid_exists)
{
    return group_with_caller_pid_exists ? -1 : 0;
}

} // namespace duetos::subsystems::linux::internal
