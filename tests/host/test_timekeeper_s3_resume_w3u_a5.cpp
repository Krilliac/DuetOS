// Hosted test (w3u-a5, deep-pass U15): S3 restarts the HPET main counter
// (arch::HpetResume re-zeroes it) and the TSC. Without a rebase,
// MonotonicNs() stepped back by the whole uptime on an HPET clocksource and
// jumped ~584 years forward on a TSC one (`ReadTsc() - g_tsc_boot`
// underflow). time::TimekeeperResume() must continue the clock just above
// every value handed out before the sleep, at the right rate, and keep the
// runtime HPET watchdog from demoting a healthy HPET afterwards.
//
// Compiles the real timekeeper.cpp + clocksource.cpp against a fake HPET and
// a fake TSC, both driven by the host steady clock (100 MHz HPET, 1 GHz TSC)
// minus a "reset" offset the test moves to simulate the power transition.
// Built twice: test_timekeeper_s3_resume_tsc_w3u_a5.cpp defines
// W3U_A5_TSC_SCENARIO (invariant TSC, so the TSC is the clocksource) and
// includes this file -- one TimekeeperInit per process.

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "arch/x86_64/cpu_info.h"
#include "arch/x86_64/hpet.h"
#include "arch/x86_64/rtc.h"
#include "arch/x86_64/timer.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "log/klog.h"
#include "sync/seqlock.h"
#include "sync/spinlock.h"
#include "time/clock_watchdog.h"
#include "time/clocksource.h"
#include "time/cyclic.h"
#include "time/tick.h"
#include "time/timekeeper.h"
#include "time/tsc_calibrate.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>

using namespace duetos;

namespace
{
using Clock = std::chrono::steady_clock;
const Clock::time_point g_t0 = Clock::now();
u64 g_reset_ns = 0; // steady-clock ns at the simulated S3 wake (counters restart)
u64 g_ticks = 1000;
time::CyclicFn g_cyclic_fn = nullptr;
u32 g_probe_fires = 0;
arch::CpuInfo g_cpu_info{};

constexpr u32 kPeriodFs = 10'000'000; // 100 MHz HPET: one count = 10 ns

u64 SteadyNs()
{
    return static_cast<u64>(std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - g_t0).count());
}
} // namespace

namespace duetos::arch
{
u64 HpetReadCounter()
{
    return (SteadyNs() - g_reset_ns) / 10;
}
u32 HpetPeriodFemtoseconds()
{
    return kPeriodFs;
}
void HpetDisable() {}
const CpuInfo& CpuInfoGet()
{
    return g_cpu_info;
}
bool CpuHasInvariantTsc()
{
#if defined(W3U_A5_TSC_SCENARIO)
    return true; // the TSC outranks the HPET
#else
    return false; // the timekeeper stays on the HPET
#endif
}
u64 TimerTscFrequencyHz()
{
    return 0;
}
void RtcRead(RtcTime* out)
{
    std::memset(out, 0, sizeof(*out));
}
void SerialWrite(const char*) {}
// Fake TSC: 1 GHz, restarted by the simulated S3 like the real one.
u64 W3uA5FakeTscRead()
{
    return SteadyNs() - g_reset_ns;
}
} // namespace duetos::arch

namespace duetos::acpi
{
u32 PmTimerPort()
{
    return 0;
}
bool PmTimerIs32Bit()
{
    return false;
}
} // namespace duetos::acpi

namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "PANIC %s: %s\n", sub, msg);
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64)
{
    std::fprintf(stderr, "PANIC %s: %s\n", sub, msg);
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::debug
{
void ProbeFire(ProbeId id, u64, u64)
{
    if (id == ProbeId::kTscCalibrationFailed)
        ++g_probe_fires;
}
} // namespace duetos::debug

namespace duetos::sync
{
// Single-threaded test: the registry lock only has to exist.
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
IrqFlags SeqLockBeginWrite(SeqLock& lock)
{
    lock.sequence = lock.sequence + 1;
    return IrqFlags{0};
}
void SeqLockEndWrite(SeqLock& lock, IrqFlags)
{
    lock.sequence = lock.sequence + 1;
}
u32 SeqLockBeginRead(const SeqLock& lock)
{
    return lock.sequence;
}
bool SeqLockEndRead(const SeqLock& lock, u32 snapshot)
{
    return lock.sequence == snapshot;
}
} // namespace duetos::sync

namespace duetos::time
{
u64 TickCount()
{
    return g_ticks;
}
CyclicId CyclicRegister(CyclicLevel, u64, CyclicFn fn, void*, const char*)
{
    g_cyclic_fn = fn;
    return 1;
}
} // namespace duetos::time

// The timekeeper and the clocksource registry under test, verbatim, with
// the TSC read routed to the fake (timer.h is already included above, so
// its real inline TscRead is untouched).
#define TscRead W3uA5FakeTscRead
#include "../../kernel/time/clocksource.cpp"
#include "../../kernel/time/timekeeper.cpp"
#undef TscRead

namespace
{

#if defined(W3U_A5_TSC_SCENARIO)
constexpr const char* kExpectedSource = "tsc";
#else
constexpr const char* kExpectedSource = "hpet";
#endif

bool CurrentIs(const char* name)
{
    const time::Clocksource* cs = time::ClocksourceCurrent();
    return cs != nullptr && std::strcmp(cs->name, name) == 0;
}

// One watchdog period: 100 ticks and 0.3 s of real time.
void RunWatchdogPeriod()
{
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    g_ticks += 100;
    if (g_cyclic_fn != nullptr)
        g_cyclic_fn(nullptr);
}

void SimulateS3Resume()
{
    // The machine slept; on wake the HPET counter (re-zeroed by
    // HpetResume) and the TSC restart at 0.
    g_reset_ns = SteadyNs();
#if defined(DUETOS_TIMEKEEPER_S3_RESUME)
    time::TimekeeperResume();
#endif
}

void TestMonotonicContinuesAcrossS3()
{
    time::TimekeeperInit();
    EXPECT_TRUE(CurrentIs(kExpectedSource));
    time::TimekeeperWatchdogInstall();
    EXPECT_TRUE(g_cyclic_fn != nullptr);
    for (u32 i = 0; i < 2; ++i)
        RunWatchdogPeriod();
    EXPECT_TRUE(CurrentIs(kExpectedSource));

    // Uptime well above the post-resume counter values.
    u64 seen = 0;
    for (u32 i = 0; i < 4; ++i)
    {
        const u64 now = time::MonotonicNs();
        EXPECT_TRUE(now >= seen);
        seen = now;
    }
    EXPECT_TRUE(seen > 500'000'000ULL);

    SimulateS3Resume();

    const u64 after = time::MonotonicNs();
    EXPECT_TRUE(after > seen);                 // never steps back (old HPET path: ~0)
    EXPECT_TRUE(after - seen < 1'000'000'000); // no jump (old TSC path: ~2^64 ns)
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    const u64 later = time::MonotonicNs();
    EXPECT_TRUE(later > after);
    EXPECT_TRUE(later - after >= 19'000'000ULL); // keeps counting at the real rate
    EXPECT_TRUE(later - after < 1'000'000'000ULL);

    // A second resume with no counter reset (idempotence) never steps back.
#if defined(DUETOS_TIMEKEEPER_S3_RESUME)
    time::TimekeeperResume();
#endif
    const u64 again = time::MonotonicNs();
    EXPECT_TRUE(again >= later);
    EXPECT_TRUE(again - later < 1'000'000'000ULL);

    // The runtime watchdog keeps the healthy, restarted HPET.
    for (u32 i = 0; i < 3; ++i)
        RunWatchdogPeriod();
    EXPECT_TRUE(CurrentIs(kExpectedSource));
    EXPECT_EQ(g_probe_fires, 0u);
    const u64 end = time::MonotonicNs();
    EXPECT_TRUE(end > again);
    EXPECT_TRUE(end - again >= 800'000'000ULL);
}

} // namespace

int main()
{
    TestMonotonicContinuesAcrossS3();
#if defined(W3U_A5_TSC_SCENARIO)
    return duetos_host_test::finish_main("timekeeper_s3_resume_tsc_w3u_a5");
#else
    return duetos_host_test::finish_main("timekeeper_s3_resume_w3u_a5");
#endif
}
