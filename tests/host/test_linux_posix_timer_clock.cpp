// timer_settime(TIMER_ABSTIME): the time is one of the clock that
// clock_gettime reports. The whole kernel/subsystems/linux/syscall_timer.cpp is
// included; the clocks are plain variables.
//
// The value was taken for a time of time::MonotonicNs, which drifts away from
// the vDSO page that answers clock_gettime, and CLOCK_REALTIME values were
// compared with the RTC, which has whole seconds.

// The target defines DUETOS_HOST_TEST; the kernel headers hide their
// kernel-only declarations behind it, and this file needs those.
#undef DUETOS_HOST_TEST

#include "host_test_helper.h"

#include "subsystems/linux/syscall_timer.cpp"

#include "subsystems/linux/linux_time_rules.h"

#include <cstdlib>
#include <cstring>
#include <initializer_list>

namespace
{
using namespace duetos;

constexpr u64 kSec = 1'000'000'000;
constexpr u64 kMs = 1'000'000;

core::Process g_proc{};
u64 g_mono_ns = 0;       // time::MonotonicNs, the axis of the timer table
i64 g_vdso_ahead_ns = 0; // clock_gettime(CLOCK_MONOTONIC) minus g_mono_ns
u64 g_wall_ns = 0;
u64 g_boot_offset_ns = 0;
u32 g_clock_reads_under_lock = 0;

u64 TakeReading(u64 now)
{
    const sync::SpinLock& lock = subsystems::linux::internal::g_linux_timer_lock;
    if (lock.next_ticket != lock.now_serving)
        ++g_clock_reads_under_lock;
    return now;
}
} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock& lock)
{
    if (lock.next_ticket != lock.now_serving)
    {
        std::fprintf(stderr, "spinlock taken twice\n");
        std::abort();
    }
    lock.next_ticket = lock.next_ticket + 1;
    return IrqFlags{};
}
void SpinLockRelease(SpinLock& lock, IrqFlags)
{
    lock.now_serving = lock.now_serving + 1;
}
} // namespace duetos::sync

namespace duetos::time
{
u64 MonotonicNs()
{
    return g_mono_ns;
}
u64 BoottimeOffsetNs()
{
    return g_boot_offset_ns;
}
} // namespace duetos::time

namespace duetos::mm
{
bool CopyFromUser(void* dst, const void* src, u64 len)
{
    std::memcpy(dst, src, len);
    return true;
}
bool CopyToUser(void* dst, const void* src, u64 len)
{
    std::memcpy(dst, src, len);
    return true;
}
void* KMalloc(u64 bytes)
{
    return std::malloc(bytes);
}
void KFree(void* ptr)
{
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::sched
{
u64 SchedNowTicks()
{
    return 1000;
}
u64 CurrentTaskId()
{
    return 1;
}
void SchedCurrentTaskCpuTicks(u64* utime_out, u64* stime_out)
{
    *utime_out = *stime_out = 0;
}
bool SchedTaskCpuTicksById(u64, u64*, u64*)
{
    return false;
}
core::Process* SchedFindProcessByPidRetained(u64)
{
    return &g_proc;
}
core::Process* SchedFindProcessByTidRetained(u64)
{
    return nullptr;
}
void SchedEnumerate(SchedEnumCb cb, void* cookie)
{
    SchedTaskInfo info{};
    info.has_process = true;
    info.abi = kTaskAbiLinux;
    info.owner_pid = g_proc.pid;
    cb(info, cookie);
}
} // namespace duetos::sched

namespace duetos::core
{
Process* CurrentProcess()
{
    return &g_proc;
}
void ProcessRelease(Process*) {}
void ProcessLinuxCpuTimes(const Process*, LinuxCpuTimes* out)
{
    *out = LinuxCpuTimes{};
}
bool ProcessLinuxSignalRaisePending(Process*, u32)
{
    return true;
}
} // namespace duetos::core

namespace duetos::subsystems::linux::internal
{
i64 LinuxSignalDeliverInfo(core::Process*, const core::LinuxSigInfo&, u64, bool, bool* queued_out)
{
    *queued_out = true;
    return 0;
}
void LinuxTimerfdClockWasSet() {}
// The RTC: whole seconds.
u64 LinuxRealtimeNowNs()
{
    return TakeReading(g_wall_ns - g_wall_ns % kSec);
}
// What clock_gettime reports.
u64 LinuxRealtimeVdsoNowNs()
{
    return TakeReading(g_wall_ns);
}
u64 LinuxClockAxisNowNs(LinuxClockAxis axis);
u64 LinuxClockAxisNowNs(LinuxClockAxis axis)
{
    if (axis == LinuxClockAxis::Wall)
        return LinuxRealtimeVdsoNowNs();
    const u64 mono = g_mono_ns + static_cast<u64>(g_vdso_ahead_ns);
    return TakeReading(axis == LinuxClockAxis::Boottime ? mono + g_boot_offset_ns : mono);
}
} // namespace duetos::subsystems::linux::internal

namespace
{
namespace li = subsystems::linux::internal;

constexpr u64 kRealtime = 0;
constexpr u64 kMonotonic = 1;
constexpr u64 kBoottime = 7;
constexpr u64 kAbstime = 1;

void Reset()
{
    for (auto& t : g_proc.linux_posix_timers)
        t = {};
    g_proc.pid = 7;
    g_proc.abi_flavor = core::kAbiLinux;
    g_mono_ns = 5000 * kSec;
    g_vdso_ahead_ns = 0;
    g_wall_ns = 1'800'000'000 * kSec + 600 * kMs;
    g_boot_offset_ns = 100 * kSec;
    g_clock_reads_under_lock = 0;
}

template <typename T> u64 User(T* pointer)
{
    return reinterpret_cast<u64>(pointer);
}

u64 Now(u64 clock)
{
    return li::LinuxClockAxisNowNs(li::LinuxClassifyPosixClock(clock).axis);
}

u64 Create(u64 clock)
{
    i32 id = -1;
    EXPECT_EQ(li::DoTimerCreate(clock, 0, User(&id)), 0);
    return static_cast<u64>(id);
}

void ArmAt(u64 id, u64 abs_ns, u64 interval_ns = 0)
{
    li::UserItimerspec spec{};
    li::NsToTimespecParts(abs_ns, spec.it_value.sec, spec.it_value.nsec);
    li::NsToTimespecParts(interval_ns, spec.it_interval.sec, spec.it_interval.nsec);
    EXPECT_EQ(li::DoTimerSettime(id, kAbstime, User(&spec), 0), 0);
}

// Wait from now until the timer is due.
u64 Left(u64 id)
{
    return g_proc.linux_posix_timers[id].deadline_ns - g_mono_ns;
}

void TestTimesAreOnTheClockProgramsRead()
{
    for (const i64 ahead : {i64{0}, i64{3'000'000'000}, i64{-3'000'000'000}})
    {
        for (const u64 clock : {kRealtime, kMonotonic, kBoottime})
        {
            Reset();
            g_vdso_ahead_ns = ahead;
            const u64 id = Create(clock);
            ArmAt(id, Now(clock) + 20 * kMs);
            EXPECT_EQ(Left(id), 20 * kMs);
            EXPECT_TRUE(!li::LinuxRealTimerDue(&g_proc));
            ArmAt(id, Now(clock) - 20 * kMs);
            EXPECT_TRUE(li::LinuxRealTimerDue(&g_proc));
            ArmAt(id, 1); // long ago: due, and not 0, which means "disarmed"
            EXPECT_TRUE(li::LinuxRealTimerDue(&g_proc));
            EXPECT_EQ(g_clock_reads_under_lock, 0u);
        }
    }
}

// A periodic CLOCK_MONOTONIC timer armed 50 ms late has missed two periods.
void TestMissedPeriodsStillCount()
{
    Reset();
    g_vdso_ahead_ns = 3'000'000'000;
    const u64 id = Create(kMonotonic);
    ArmAt(id, Now(kMonotonic) - 50 * kMs, 20 * kMs);
    li::LinuxAlarmCheckAndRaise(&g_proc);
    EXPECT_EQ(g_proc.linux_posix_timers[id].overrun, 2u);
    EXPECT_EQ(Left(id), 10 * kMs);
}

// Setting the clock uses the same reading.
void TestClockSet()
{
    Reset();
    const u64 id = Create(kRealtime);
    ArmAt(id, g_wall_ns + 60 * kSec);
    g_wall_ns += 50 * kSec;
    li::LinuxTimerClockWasSet();
    EXPECT_EQ(Left(id), 10 * kSec);
}
} // namespace

int main()
{
    TestTimesAreOnTheClockProgramsRead();
    TestMissedPeriodsStillCount();
    TestClockSet();
    return duetos_host_test::finish_main("linux_posix_timer_clock");
}
