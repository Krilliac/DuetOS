/*
 * DuetOS — Linux ABI: time / clock handlers.
 *
 * Sibling TU of syscall.cpp. Houses NowNs (time::MonotonicNs, the
 * S3-rebased kernel monotonic clock every Linux clock and timer
 * deadline bottoms out in; CLOCK_BOOTTIME adds time::BoottimeOffsetNs)
 * plus clock_gettime / gettimeofday / time /
 * nanosleep / times / clock_getres / clock_nanosleep.
 *
 * CLOCK_REALTIME derives from the canonical time::RealtimeFiletime()
 * (RTC-backed) plus the settimeofday offset. Sleeps round up to whole
 * 10 ms scheduler ticks and end early with -EINTR when a handled signal
 * is pending; clock_nanosleep on a CPU-time clock polls that clock in
 * rate-bounded wall steps (LinuxCpuSleepLoop). Clock-id classification,
 * the timespec conversion and the sleep arithmetic are pure rules in
 * linux_time_rules.h.
 */

#include "subsystems/linux/syscall_internal.h"
#include "subsystems/linux/linux_exit_work.h"

#include "arch/x86_64/timer.h"
#include "time/tick.h"
#include "time/timekeeper.h"
#include "proc/process.h"
#include "mm/address_space.h"
#include "mm/vdso_vvar.h"
#include "sched/sched.h"
#include "subsystems/linux/linux_time_rules.h"
#include "subsystems/linux/signal_source_rules.h"

namespace duetos::subsystems::linux::internal
{

namespace
{

// Value of a decoded CPU-time clock in ns. id 0 = the caller's own
// process / thread; other ids must name a live process (ProcessCpu) or a
// live thread of the caller's own thread group (ThreadCpu: Linux
// lookup_task() refuses a thread outside the group). Linux reports -EINVAL
// for a clock whose target does not exist or may not be used, so a foreign
// tid -- including a Win32 or native thread -- reads exactly like a missing
// one and the clock is no thread-existence oracle.
i64 LinuxCpuClockNowNs(const LinuxCpuClockId& clock, u64* out)
{
    if (clock.kind == LinuxClockKind::ThreadCpu)
    {
        u64 utime = 0;
        u64 stime = 0;
        if (clock.id == 0 || clock.id == sched::CurrentTaskId())
        {
            sched::SchedCurrentTaskCpuTicks(&utime, &stime);
        }
        else
        {
            // Route through SchedTaskCpuTicksForOwner so sibling ownership,
            // live status (atomic acquire on cpu_clock_exited), and ticks are
            // sampled under one g_sched_lock hold without touching Task::state.
            const core::Process* self = core::CurrentProcess();
            bool alive = false;
            if (self == nullptr || !sched::SchedTaskCpuTicksForOwner(clock.id, self, &utime, &stime, &alive, nullptr) ||
                !alive)
                return kEINVAL;
        }
        *out = LinuxCpuClockValueNs(clock.which, utime, stime, sched::kSchedTickNs);
        return 0;
    }
    core::Process* self = core::CurrentProcess();
    core::ScopedProcessRef other;
    const core::Process* target = self;
    if (clock.id != 0 && (self == nullptr || clock.id != self->pid))
    {
        other.Reset(sched::SchedFindProcessByPidRetained(clock.id));
        target = other.Get();
    }
    if (target == nullptr)
        return kEINVAL;
    core::LinuxCpuTimes t{};
    core::ProcessLinuxCpuTimes(target, &t);
    *out = LinuxCpuClockValueNs(clock.which, t.utime_ticks, t.stime_ticks, sched::kSchedTickNs);
    return 0;
}

// Read the CPU timestamp counter. Forwards to the canonical
// `arch::TscRead()` so the entropy seeding paths here, in
// `kernel/util/random.cpp`, and in `kernel/diag/boot_progress.cpp`
// all read TSC the same way.
[[maybe_unused]] u64 ReadTsc()
{
    return ::duetos::arch::TscRead();
}

// Wall-clock adjustment for CLOCK_REALTIME readers. Signed because
// settimeofday can shift the wall clock backwards. Steady-state v0
// has no adjustments — the offset stays 0 and `RealtimeNs()` derives
// every read from the canonical `time::RealtimeFiletime()` so the
// Linux and Win32 (SYS_GETTIME_FT) wall-clock surfaces always agree.
// Aligned i64 writes are atomic on x86_64; no spinlock needed.
i64 g_realtime_offset_ns = 0;

// adjtimex(ADJ_TAI) offset in seconds: CLOCK_TAI = CLOCK_REALTIME + this.
// 0 until an NTP daemon sets it, as on Linux. Aligned i32; no lock.
i32 g_ntp_tai = 0;

constexpr u64 kClockRealtime = 0;
constexpr u64 kClockMonotonic = 1;
constexpr u64 kClockProcessCputime = 2;
constexpr u64 kClockThreadCputime = 3;
constexpr u64 kClockMonotonicRaw = 4;
constexpr u64 kClockRealtimeCoarse = 5;
constexpr u64 kClockMonotonicCoarse = 6;
constexpr u64 kClockBoottime = 7;

// True iff `clk_id` advances with wall-clock time (settable).
// CLOCK_REALTIME and CLOCK_REALTIME_COARSE follow the offset;
// every other clock is monotonic / boot-relative and reads NowNs()
// directly.
bool ClockHonorsOffset(u64 clk_id)
{
    return clk_id == kClockRealtime || clk_id == kClockRealtimeCoarse;
}

// Canonical wall-clock ns derived from the kernel's
// `time::RealtimeFiletime()`. Returns 0 if RTC is unreadable so
// callers can distinguish the failure from a legitimate Epoch-equal
// reading.
//
// FILETIME = 100-ns ticks since 1601-01-01 UTC. Unix epoch starts
// 11644473600 seconds later.
u64 CanonicalRealtimeUnixNs()
{
    constexpr u64 kFiletimeUnixDeltaSec = 11644473600ULL;
    constexpr u64 kFiletimePerSec = 10000000ULL;
    const u64 ft = ::duetos::time::RealtimeFiletime();
    if (ft == 0)
        return 0;
    const u64 unix_sec = (ft / kFiletimePerSec) - kFiletimeUnixDeltaSec;
    return unix_sec * 1'000'000'000ULL + (ft % kFiletimePerSec) * 100ULL;
}

// Compose the wall-clock reading from the canonical
// `time::RealtimeFiletime()` plus the settimeofday adjustment.
// Single source of truth shared with the Win32 SYS_GETTIME_FT path
// — both observe the same RTC sample without a per-subsystem cache
// that could drift.
u64 RealtimeNs()
{
    const u64 unix_ns = CanonicalRealtimeUnixNs();
    if (unix_ns == 0)
    {
        // RTC unreadable — fall back to the monotonic counter so
        // callers don't observe time-since-1601 chaos.
        return NowNs();
    }
    const i64 off = g_realtime_offset_ns;
    if (off >= 0)
        return unix_ns + static_cast<u64>(off);
    const u64 neg = static_cast<u64>(-off);
    return (unix_ns > neg) ? (unix_ns - neg) : 0;
}

// Clock read shared with the vDSO fast path (kernel/mm/vdso_vvar.h). Once
// the TSC page is live, the syscall uses the same conversion so a process
// mixing vDSO and syscall reads never sees its clock step backwards. The
// first read enables the page (invariant TSC + known frequency only).
u64 VdsoCoherentNs(bool realtime)
{
    u64 ns = 0;
    if (mm::VvarReadNs(realtime, &ns))
        return ns;
    (void)mm::VvarEnableOnce(NowNs(), RealtimeNs());
    if (mm::VvarReadNs(realtime, &ns))
        return ns;
    return realtime ? RealtimeNs() : NowNs();
}

// Re-anchor the vDSO wall clock after any CLOCK_REALTIME step.
void PublishRealtimeStepToVdso()
{
    mm::VvarSetRealtimeNow(RealtimeNs());
}

// CAP_SYS_TIME analog. v0 has no dedicated kCapTimeSet — kCapDebug
// is the closest admin-flavored cap (trusted profiles already hold
// it; sandboxed profiles do not). Untrusted callers see -EPERM,
// matching the pre-slice behaviour. Returns 0 on allow, kEPERM on
// deny (and records a sandbox denial so the audit log stays
// truthful).
i64 CheckTimeSetCap()
{
    const core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    // debug-access: not-required (system clock privilege; no foreign process involved)
    if (!core::ProcessHasCap(p, core::kCapDebug))
    {
        core::RecordSandboxDenial(core::kCapDebug);
        return kEPERM;
    }
    return 0;
}

// Current reading of a wall / TAI / monotonic clock, through the same
// vDSO-coherent source clock_gettime uses so an absolute deadline computed
// from a user-space read is compared on the axis it came from.
u64 ClockAxisNowNs(LinuxClockAxis axis)
{
    if (axis == LinuxClockAxis::Monotonic)
        return VdsoCoherentNs(/*realtime=*/false);
    if (axis == LinuxClockAxis::Boottime)
    {
        // CLOCK_BOOTTIME = the coherent MONOTONIC reading + the S3 sleep
        // total, so a process mixing a vDSO MONOTONIC read with a syscall
        // BOOTTIME read never sees BOOTTIME < MONOTONIC.
        const u64 mono = VdsoCoherentNs(/*realtime=*/false);
        const u64 off = ::duetos::time::BoottimeOffsetNs();
        return off > ~u64{0} - mono ? ~u64{0} : mono + off;
    }
    const u64 wall = VdsoCoherentNs(/*realtime=*/true);
    if (axis != LinuxClockAxis::Tai)
        return wall;
    const i64 tai_ns = static_cast<i64>(g_ntp_tai) * static_cast<i64>(kLinuxNsPerSec);
    if (tai_ns >= 0)
        return wall + static_cast<u64>(tai_ns);
    const u64 back = static_cast<u64>(-tai_ns);
    return wall > back ? wall - back : 0;
}

// Relative sleep of `ns`, rounded up to whole scheduler ticks (a sub-tick
// sleep still yields one tick). A handled signal (including one raised by an
// interval / POSIX timer expiring during the sleep) or task cancellation ends
// it early: kEINTR, with the unslept part in *left_ns (never more than `ns`).
// A complete sleep returns 0 with *left_ns = 0. Process context.
i64 SleepRelativeNs(u64 ns, u64* left_ns)
{
    *left_ns = 0;
    const u64 ticks = LinuxNsToTicksCeil(ns, sched::kSchedTickNs);
    if (ticks == 0)
        return 0;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
    {
        sched::SchedSleepTicks(ticks);
        return 0;
    }
    const u64 start = sched::SchedNowTicks();
    const u64 deadline = (ticks > ~u64{0} - start) ? ~u64{0} - 1 : start + ticks;
    if (LinuxInterruptibleWait(p, deadline) == LinuxWaitResult::Deadline)
        return 0;
    const u64 now = sched::SchedNowTicks();
    const u64 left_ticks = now < deadline ? deadline - now : 0;
    u64 left = left_ticks > (~u64{0} / sched::kSchedTickNs) ? ~u64{0} : left_ticks * sched::kSchedTickNs;
    if (left > ns)
        left = ns;
    *left_ns = left;
    return kEINTR;
}

// Copy in and validate a struct timespec sleep request (EFAULT / EINVAL),
// then convert it to ns without wrapping.
i64 ReadSleepRequestNs(u64 user_req, u64* out_ns)
{
    struct
    {
        i64 tv_sec;
        i64 tv_nsec;
    } req;
    if (!mm::CopyFromUser(&req, reinterpret_cast<const void*>(user_req), sizeof(req)))
        return kEFAULT;
    if (req.tv_sec < 0 || req.tv_nsec < 0 || req.tv_nsec >= static_cast<i64>(kLinuxNsPerSec))
        return kEINVAL;
    *out_ns = LinuxTimespecToNs(req.tv_sec, req.tv_nsec);
    return 0;
}

// Store `left_ns` as a struct timespec at `user_rem` (0 = nothing to do).
bool CopyRemOut(u64 user_rem, u64 left_ns)
{
    if (user_rem == 0)
        return true;
    struct
    {
        i64 tv_sec;
        i64 tv_nsec;
    } rem{static_cast<i64>(left_ns / kLinuxNsPerSec), static_cast<i64>(left_ns % kLinuxNsPerSec)};
    return mm::CopyToUser(reinterpret_cast<void*>(user_rem), &rem, sizeof(rem));
}

// Relative sleep + `rem` copy-out shared by nanosleep and relative
// clock_nanosleep. A complete sleep zeroes `rem`; an interrupted one stores
// the unslept time.
i64 SleepRelativeWithRem(u64 ns, u64 user_rem)
{
    u64 left_ns = 0;
    const i64 rv = SleepRelativeNs(ns, &left_ns);
    if (!CopyRemOut(user_rem, left_ns))
        return kEFAULT;
    return rv;
}

// Fastest a CPU clock can advance, in CPU ns per wall ns. A thread runs on
// one CPU at a time. A process may run on every CPU at once; with no
// verified online-CPU accessor its bound is unknown, so ~0 makes every block
// one tick (bounded wakeups, never past the deadline by more than a tick).
u64 CpuClockMaxRate(const LinuxCpuClockId& clock)
{
    return clock.kind == LinuxClockKind::ThreadCpu ? 1 : ~u64{0};
}

// clock_nanosleep on a CPU-time clock (Linux do_cpu_nanosleep): see
// LinuxCpuSleepLoop. Retains a foreign target Process and reads terminal
// thread ticks via SchedTaskCpuTicksForOwner so a target that crosses its
// deadline and exits before the next poll still returns 0 (never hangs), and
// one that exits early yields an exact remainder. `rem` is written only for
// an interrupted relative sleep.
i64 SleepCpuClock(const LinuxCpuClockId& clock, u64 req_ns, bool abstime, u64 user_rem)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    core::ScopedProcessRef target_proc;
    const core::Process* proc_target = p;
    if (clock.kind == LinuxClockKind::ProcessCpu && clock.id != 0 && clock.id != p->pid)
    {
        target_proc.Reset(sched::SchedFindProcessByPidRetained(clock.id));
        if (!target_proc)
            return kEINVAL;
        proc_target = target_proc.Get();
    }
    struct ScopedCpuClockWaiter
    {
        sched::ExitedTaskCpuWaiter node{};
        bool active = false;
        ~ScopedCpuClockWaiter()
        {
            if (active)
                sched::SchedCpuClockWaiterUnregister(&node);
        }
    } waiter{};
    if (clock.kind == LinuxClockKind::ThreadCpu && clock.id != 0 && clock.id != sched::CurrentTaskId())
    {
        sched::SchedCpuClockWaiterRegister(&waiter.node, clock.id, p);
        waiter.active = true;
    }

    u64 now = 0;
    if (clock.kind == LinuxClockKind::ThreadCpu)
    {
        if (const i64 rc = LinuxCpuClockNowNs(clock, &now); rc != 0)
            return rc;
    }
    else
    {
        if (proc_target != p && core::ProcessLifecycleLoad(proc_target) == core::ProcessLifecycleState::Exited)
            return kEINVAL;
        core::LinuxCpuTimes t{};
        core::ProcessLinuxCpuTimes(proc_target, &t);
        now = LinuxCpuClockValueNs(clock.which, t.utime_ticks, t.stime_ticks, sched::kSchedTickNs);
    }
    const sched::ExitedTaskCpuWaiter* const waiter_ptr = waiter.active ? &waiter.node : nullptr;
    const u64 deadline = LinuxCpuSleepDeadlineNs(req_ns, now, abstime);
    const LinuxCpuSleepOutcome out = LinuxCpuSleepLoop(
        now, deadline, CpuClockMaxRate(clock), sched::kSchedTickNs,
        [&clock, p, proc_target, waiter_ptr](u64* v) -> LinuxCpuClockSample
        {
            if (clock.kind == LinuxClockKind::ThreadCpu)
            {
                u64 utime = 0;
                u64 stime = 0;
                if (clock.id == 0 || clock.id == sched::CurrentTaskId())
                {
                    sched::SchedCurrentTaskCpuTicks(&utime, &stime);
                    *v = LinuxCpuClockValueNs(clock.which, utime, stime, sched::kSchedTickNs);
                    return LinuxCpuClockSample::Alive;
                }
                bool alive = false;
                if (!sched::SchedTaskCpuTicksForOwner(clock.id, p, &utime, &stime, &alive, waiter_ptr))
                    return LinuxCpuClockSample::Gone;
                *v = LinuxCpuClockValueNs(clock.which, utime, stime, sched::kSchedTickNs);
                return alive ? LinuxCpuClockSample::Alive : LinuxCpuClockSample::Exited;
            }
            return LinuxSampleProcessCpuClock(
                [&clock, proc_target]() -> u64
                {
                    core::LinuxCpuTimes t{};
                    core::ProcessLinuxCpuTimes(proc_target, &t);
                    return LinuxCpuClockValueNs(clock.which, t.utime_ticks, t.stime_ticks, sched::kSchedTickNs);
                },
                [proc_target]() -> bool
                { return core::ProcessLifecycleLoad(proc_target) == core::ProcessLifecycleState::Exited; }, v);
        },
        [](u64 ns)
        {
            u64 unslept = 0;
            return SleepRelativeNs(ns, &unslept) != 0;
        },
        [p]() { (void)LinuxInterruptibleWait(p, ~u64{0}); });
    if (out.rc == 0 || abstime)
        return out.rc;
    return CopyRemOut(user_rem, out.rem_ns) ? kEINTR : kEFAULT;
}

} // namespace

i64 LinuxRealtimeOffsetNs()
{
    return g_realtime_offset_ns;
}

// CLOCK_REALTIME as clock_gettime / the vDSO report it: file timestamps stamped
// from this never read later than a following clock_gettime (make's
// "modification time in the future" check).
u64 LinuxRealtimeVdsoNowNs()
{
    return VdsoCoherentNs(/*realtime=*/true);
}

u64 LinuxClockAxisNowNs(LinuxClockAxis axis)
{
    return ClockAxisNowNs(axis);
}

// Current monotonic nanoseconds: the kernel clocksource (TSC or HPET),
// rebased across S3 by TimekeeperResume, i.e. the axis the Linux timer
// deadlines use. The raw HPET counter this used to read restarts at 0 on
// S3 resume (CLOCK_MONOTONIC stepped backwards) and reads 0 with no HPET.
// Returns 0 when no clocksource is registered.
u64 NowNs()
{
    return ::duetos::time::MonotonicNs();
}

// CLOCK_BOOTTIME in ns: the MONOTONIC reading plus the S3 sleep total
// (saturating). sysinfo(2).uptime and /proc/uptime are defined by Linux as
// CLOCK_BOOTTIME, so they read this instead of NowNs().
u64 BoottimeNowNs()
{
    const u64 mono = NowNs();
    const u64 off = ::duetos::time::BoottimeOffsetNs();
    return off > ~u64{0} - mono ? ~u64{0} : mono + off;
}

// Linux: clock_gettime(clk_id, ts). Fills struct timespec
// {tv_sec (i64), tv_nsec (i64)} with current time. CLOCK_REALTIME and
// CLOCK_REALTIME_COARSE route through `RealtimeNs()`, which derives
// from the canonical `time::RealtimeFiletime()` so this surface and
// the Win32 SYS_GETTIME_FT surface always observe the same RTC.
// CLOCK_TAI adds the adjtimex TAI offset; the monotonic / boot clocks read
// the monotonic counter; the CPU-time clocks read tick totals. Ids Linux has
// no k_clock for (10, 12+, clock fds) and the alarm clocks are -EINVAL.
i64 DoClockGetTime(u64 clk_id, u64 user_ts)
{
    u64 ns = 0;
    const LinuxPosixClock clock = LinuxClassifyPosixClock(clk_id);
    if (clock.read_rc != 0)
        return clock.read_rc; // unknown id, clock fd, or an alarm clock (no RTC wake alarm)
    if (clock.axis == LinuxClockAxis::ProcessCpu || clock.axis == LinuxClockAxis::ThreadCpu)
    {
        // CLOCK_PROCESS_CPUTIME_ID / CLOCK_THREAD_CPUTIME_ID and the
        // dynamic per-pid / per-thread CPU clocks (tick granularity).
        if (const i64 rc = LinuxCpuClockNowNs(clock.cpu, &ns); rc != 0)
            return rc;
    }
    else
    {
        ns = ClockAxisNowNs(clock.axis);
    }
    struct
    {
        i64 tv_sec;
        i64 tv_nsec;
    } ts;
    ts.tv_sec = static_cast<i64>(ns / 1'000'000'000ull);
    ts.tv_nsec = static_cast<i64>(ns % 1'000'000'000ull);
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_ts), &ts, sizeof(ts)))
        return kEFAULT;
    return 0;
}

// Linux: gettimeofday(tv, tz). tz is obsolete and ignored by modern
// kernels; we follow that contract and only fill timeval if non-null.
// Always reports CLOCK_REALTIME (offset-adjusted) — that's the
// gettimeofday contract.
i64 DoGettimeofday(u64 user_tv, u64 user_tz)
{
    (void)user_tz;
    if (user_tv == 0)
        return 0;
    const u64 ns = VdsoCoherentNs(/*realtime=*/true);
    struct
    {
        i64 tv_sec;
        i64 tv_usec;
    } tv;
    tv.tv_sec = static_cast<i64>(ns / 1'000'000'000ull);
    tv.tv_usec = static_cast<i64>((ns / 1000ull) % 1'000'000ull);
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_tv), &tv, sizeof(tv)))
        return kEFAULT;
    return 0;
}

// Linux: time(tloc). Returns seconds-since-epoch; if tloc is
// non-null, writes the value there too. Honors the realtime
// offset (CLOCK_REALTIME contract).
i64 DoTime(u64 user_tloc)
{
    const u64 secs = VdsoCoherentNs(/*realtime=*/true) / 1'000'000'000ull;
    if (user_tloc != 0)
    {
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_tloc), &secs, sizeof(secs)))
            return kEFAULT;
    }
    return static_cast<i64>(secs);
}

// Linux: nanosleep(req, rem). Rounds the request up to whole scheduler
// ticks (10 ms each at 100 Hz). A handled signal (including one raised by an
// interval / POSIX timer expiring during the sleep) ends it early with
// -EINTR and the unslept time in `rem`; a complete sleep zeroes `rem`.
// The request saturates instead of wrapping (B53: 2^64 ns used to compute 0).
i64 DoNanosleep(u64 user_req, u64 user_rem)
{
    u64 ns = 0;
    if (const i64 rc = ReadSleepRequestNs(user_req, &ns); rc != 0)
        return rc;
    return SleepRelativeWithRem(ns, user_rem);
}

// Linux: times(buf). Returns the kernel's tick counter and fills struct
// tms with the caller's user / system CPU ticks and its reaped children's
// totals (cutime / cstime). USER_HZ is 100 on x86_64 Linux and the
// scheduler tick is 100 Hz, so scheduler ticks are clock_t ticks 1:1.
i64 DoTimes(u64 user_buf)
{
    const u64 t = ::duetos::time::TickCount();
    if (user_buf != 0)
    {
        core::LinuxCpuTimes cpu{};
        core::ProcessLinuxCpuTimes(core::CurrentProcess(), &cpu);
        struct
        {
            u64 utime;
            u64 stime;
            u64 cutime;
            u64 cstime;
        } tms = {cpu.utime_ticks, cpu.stime_ticks, cpu.cutime_ticks, cpu.cstime_ticks};
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), &tms, sizeof(tms)))
            return kEFAULT;
    }
    return static_cast<i64>(t);
}

// clock_getres(clk_id, res): clock resolution. Scheduler tick is
// 10 ms; HPET-backed clocks are ~70 ns (see DoClockGetTime comment).
// Use the coarser scheduler grain as the reported resolution. The id is
// validated exactly like clock_gettime (unknown ids, clock fds, alarm clocks
// and a CPU clock naming no live task, or a thread outside the caller's
// thread group, are -EINVAL), even when `res` is NULL.
i64 DoClockGetres(u64 clk_id, u64 user_res)
{
    const LinuxPosixClock clock = LinuxClassifyPosixClock(clk_id);
    if (clock.read_rc != 0)
        return clock.read_rc;
    if (clock.axis == LinuxClockAxis::ProcessCpu || clock.axis == LinuxClockAxis::ThreadCpu)
    {
        u64 unused = 0;
        if (const i64 rc = LinuxCpuClockNowNs(clock.cpu, &unused); rc != 0)
            return rc;
    }
    if (user_res == 0)
        return 0;
    struct
    {
        i64 tv_sec;
        i64 tv_nsec;
    } ts = {0, static_cast<i64>(sched::kSchedTickNs)};
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_res), &ts, sizeof(ts)))
        return kEFAULT;
    return 0;
}

// clock_nanosleep(clk_id, flags, req, rem). The clock is checked first
// (LinuxClassifyPosixClock: -EINVAL / -EOPNOTSUPP), then the request
// (-EFAULT / -EINVAL), then a dynamic CPU-time clock's target
// (LinuxCpuClockNanosleepRc). Flag bits other than TIMER_ABSTIME are ignored,
// as on Linux. CPU-time clocks sleep until that clock reaches the deadline
// (SleepCpuClock). Wall / monotonic relative: nanosleep on the tick axis.
// TIMER_ABSTIME: sleep until the clock reads `req`; a deadline already passed
// returns 0 at once and `rem` is never written. Each wake re-reads the clock,
// so a CLOCK_REALTIME step backwards extends the sleep.
// GAP: a CLOCK_REALTIME step forwards during an absolute sleep is seen only
// when the current tick-axis step ends (Linux re-arms at once through
// clock_was_set) — revisit if a caller needs prompt wakes on clock steps.
i64 DoClockNanosleep(u64 clk_id, u64 flags, u64 user_req, u64 user_rem)
{
    const LinuxPosixClock clock = LinuxClassifyPosixClock(clk_id);
    if (clock.nanosleep_rc != 0)
        return clock.nanosleep_rc;
    u64 req_ns = 0;
    if (const i64 rc = ReadSleepRequestNs(user_req, &req_ns); rc != 0)
        return rc;
    const bool abstime = (flags & kLinuxTimerAbstime) != 0;
    if (clock.axis == LinuxClockAxis::ProcessCpu || clock.axis == LinuxClockAxis::ThreadCpu)
    {
        if (clock.dynamic_cpu)
        {
            u64 unused = 0;
            const bool target_ok = LinuxCpuClockNowNs(clock.cpu, &unused) == 0;
            if (const i64 rc = LinuxCpuClockNanosleepRc(clock.cpu, sched::CurrentTaskId(), target_ok); rc != 0)
                return rc;
        }
        return SleepCpuClock(clock.cpu, req_ns, abstime, user_rem);
    }
    if (!abstime)
        return SleepRelativeWithRem(req_ns, user_rem);
    for (;;)
    {
        const u64 left = LinuxAbsSleepRemainingNs(req_ns, ClockAxisNowNs(clock.axis));
        if (left == 0)
            return 0;
        u64 unslept = 0;
        if (SleepRelativeNs(left, &unslept) != 0)
            return kEINTR;
    }
}

// Linux: clock_settime(clk_id, ts). Sets the wall-clock reading
// for CLOCK_REALTIME by stashing a signed offset between the
// requested wall-clock value and the current monotonic counter.
// CLOCK_MONOTONIC and boot-relative clocks return -EINVAL — they
// are not settable on Linux either.
i64 DoClockSettime(u64 clk_id, u64 user_ts)
{
    if (const i64 perm = CheckTimeSetCap(); perm != 0)
        return perm;
    if (clk_id == kClockMonotonic || clk_id == kClockMonotonicRaw || clk_id == kClockMonotonicCoarse ||
        clk_id == kClockBoottime || clk_id == kClockProcessCputime || clk_id == kClockThreadCputime)
        return kEINVAL;
    if (!ClockHonorsOffset(clk_id))
        return kEINVAL;
    struct
    {
        i64 tv_sec;
        i64 tv_nsec;
    } ts;
    if (!mm::CopyFromUser(&ts, reinterpret_cast<const void*>(user_ts), sizeof(ts)))
        return kEFAULT;
    if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1'000'000'000)
        return kEINVAL;
    const u64 want_ns = static_cast<u64>(ts.tv_sec) * 1'000'000'000ull + static_cast<u64>(ts.tv_nsec);
    const u64 canon = CanonicalRealtimeUnixNs();
    const u64 base = (canon != 0) ? canon : NowNs();
    g_realtime_offset_ns = static_cast<i64>(want_ns) - static_cast<i64>(base);
    PublishRealtimeStepToVdso();
    // Linux clock_was_set(): absolute CLOCK_REALTIME timers follow the step.
    LinuxTimerClockWasSet();
    return 0;
}

// Linux: settimeofday(tv, tz). tz is obsolete; we accept-and-ignore
// per the kernel's modern contract. tv is converted to a timespec
// and routed through clock_settime(CLOCK_REALTIME).
i64 DoSettimeofday(u64 user_tv, u64 user_tz)
{
    (void)user_tz;
    if (const i64 perm = CheckTimeSetCap(); perm != 0)
        return perm;
    if (user_tv == 0)
        return 0;
    struct
    {
        i64 tv_sec;
        i64 tv_usec;
    } tv;
    if (!mm::CopyFromUser(&tv, reinterpret_cast<const void*>(user_tv), sizeof(tv)))
        return kEFAULT;
    if (tv.tv_sec < 0 || tv.tv_usec < 0 || tv.tv_usec >= 1'000'000)
        return kEINVAL;
    const u64 want_ns = static_cast<u64>(tv.tv_sec) * 1'000'000'000ull + static_cast<u64>(tv.tv_usec) * 1000ull;
    const u64 canon = CanonicalRealtimeUnixNs();
    const u64 base = (canon != 0) ? canon : NowNs();
    g_realtime_offset_ns = static_cast<i64>(want_ns) - static_cast<i64>(base);
    PublishRealtimeStepToVdso();
    LinuxTimerClockWasSet();
    return 0;
}

// Linux struct timex layout (x86_64, 64-bit long). 200 bytes.
// We only act on a handful of fields; the rest are accept-and-store
// (status / constant / tick) or accept-and-ignore (NTP-discipline
// state we have no machinery for: freq / PLL counters).
struct LinuxTimex
{
    u32 modes;
    u32 _pad0;
    i64 offset;
    i64 freq;
    i64 maxerror;
    i64 esterror;
    i32 status;
    u32 _pad1;
    i64 constant;
    i64 precision;
    i64 tolerance;
    i64 time_tv_sec;
    i64 time_tv_usec;
    i64 tick;
    i64 ppsfreq;
    i64 jitter;
    i32 shift;
    u32 _pad2;
    i64 stabil;
    i64 jitcnt;
    i64 calcnt;
    i64 errcnt;
    i64 stbcnt;
    i32 tai;
    u32 _pad3;
    u8 reserved[32];
};
static_assert(sizeof(LinuxTimex) == 200, "struct timex must be 200 bytes on x86_64");

// adjtimex / clock_adjtime mode bits (subset we recognise).
constexpr u32 kAdjOffset = 0x0001;
constexpr u32 kAdjFrequency = 0x0002;
constexpr u32 kAdjMaxerror = 0x0004;
constexpr u32 kAdjEsterror = 0x0008;
constexpr u32 kAdjStatus = 0x0010;
constexpr u32 kAdjTimeconst = 0x0020;
constexpr u32 kAdjTai = 0x0080;
constexpr u32 kAdjSetoffset = 0x0100;
constexpr u32 kAdjMicro = 0x1000;
constexpr u32 kAdjNano = 0x2000;
constexpr u32 kAdjTick = 0x4000;

// Linux time-state return value from adjtimex(2). We always return
// TIME_ERROR (5) — the clock is unsynchronised because we have no
// NTP discipline. TIME_OK (0) is the value we'd return once a
// real discipline source lands.
constexpr i64 kTimeError = 5;

// Status-flag subset. STA_UNSYNC is the live signal: we have no NTP
// discipline, so callers that respect this flag (chrony, ntpd) will
// know not to trust the wall clock.
constexpr i32 kStaUnsync = 0x0040;

// Persisted NTP-shadow state. Real Linux derives `time` from the
// running clock and `offset/freq/...` from the kernel's PLL; we
// just remember whatever the caller wrote so a follow-up read sees
// it (matches Linux semantics for fields the kernel doesn't reject).
i32 g_ntp_status = kStaUnsync;
i64 g_ntp_constant = 2;
i64 g_ntp_tick = 10000; // 10 ms — matches our scheduler tick (100 Hz)

i64 DoClockAdjtime(u64 clk_id, u64 user_buf)
{
    // Only CLOCK_REALTIME accepts adjustments. Other clocks read OK
    // but mode-set bits return EINVAL — matches Linux contract.
    const bool clock_settable = (clk_id == kClockRealtime);

    if (user_buf == 0)
        return kEFAULT;

    LinuxTimex tx;
    if (!mm::CopyFromUser(&tx, reinterpret_cast<const void*>(user_buf), sizeof(tx)))
        return kEFAULT;

    const u32 modes = tx.modes;

    // Any mode bit that tries to mutate state needs the cap. A
    // pure-read query (modes == 0) is allowed for everyone — that
    // matches Linux, which lets unprivileged readers observe
    // STA_UNSYNC / current time without CAP_SYS_TIME.
    constexpr u32 kAnyMutate = kAdjOffset | kAdjFrequency | kAdjMaxerror | kAdjEsterror | kAdjStatus | kAdjTimeconst |
                               kAdjTick | kAdjTai | kAdjSetoffset;
    if (modes & kAnyMutate)
    {
        if (const i64 perm = CheckTimeSetCap(); perm != 0)
            return perm;
        if (!clock_settable)
            return kEINVAL;
    }

    // ADJ_SETOFFSET: time field carries an addend to apply to the
    // wall-clock offset. ADJ_NANO selects ns; default is us.
    if (modes & kAdjSetoffset)
    {
        const i64 sec = tx.time_tv_sec;
        const i64 frac = tx.time_tv_usec;
        const i64 frac_ns = (modes & kAdjNano) ? frac : frac * 1000;
        if (frac_ns < 0 || frac_ns >= 1'000'000'000)
            return kEINVAL;
        const i64 add_ns = sec * 1'000'000'000ll + frac_ns;
        g_realtime_offset_ns += add_ns;
    }

    // ADJ_OFFSET: a one-shot phase nudge. Real Linux feeds it into
    // the PLL; we have no PLL, so we just apply it directly to the
    // realtime offset (best behaviour we can offer without slewing).
    if (modes & kAdjOffset)
    {
        const i64 raw = tx.offset;
        const i64 add_ns = (modes & kAdjNano) ? raw : raw * 1000;
        g_realtime_offset_ns += add_ns;
    }

    // Both wall-clock steps above are clock_was_set events in Linux.
    if (modes & (kAdjSetoffset | kAdjOffset))
    {
        PublishRealtimeStepToVdso();
        LinuxTimerClockWasSet();
    }

    // Bookkeeping fields — accept-and-store so a follow-up read sees
    // the same value back. Frequency / PLL fields are accept-and-
    // ignore (we have no discipline machinery).
    if (modes & kAdjStatus)
        g_ntp_status = (tx.status & ~kStaUnsync) | kStaUnsync; // can't clear UNSYNC
    if (modes & kAdjTimeconst)
        g_ntp_constant = tx.constant;
    if (modes & kAdjTick)
        g_ntp_tick = tx.tick;
    if (modes & kAdjTai)
        g_ntp_tai = tx.tai;

    // Fill read-back fields. `time` reports current wall clock at
    // the moment of the call; the rest reflect persisted state.
    const u64 now_real_ns = RealtimeNs();
    LinuxTimex out{};
    out.modes = modes;
    out.offset = 0; // we don't accumulate a phase residual
    out.freq = 0;
    out.maxerror = 0;
    out.esterror = 0;
    out.status = g_ntp_status;
    out.constant = g_ntp_constant;
    out.precision = 1;
    out.tolerance = 0;
    out.time_tv_sec = static_cast<i64>(now_real_ns / 1'000'000'000ull);
    out.time_tv_usec = static_cast<i64>((now_real_ns / 1000ull) % 1'000'000ull);
    if (modes & kAdjMicro)
        out.time_tv_usec = static_cast<i64>((now_real_ns / 1000ull) % 1'000'000ull);
    if (modes & kAdjNano)
        out.time_tv_usec = static_cast<i64>(now_real_ns % 1'000'000'000ull);
    out.tick = g_ntp_tick;
    out.tai = g_ntp_tai;

    if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), &out, sizeof(out)))
        return kEFAULT;

    // Always TIME_ERROR while unsynced — chrony / ntpd treat this as
    // "I am the discipline source, please don't slew off me."
    return kTimeError;
}

i64 DoAdjtimex(u64 user_buf)
{
    return DoClockAdjtime(kClockRealtime, user_buf);
}

} // namespace duetos::subsystems::linux::internal
