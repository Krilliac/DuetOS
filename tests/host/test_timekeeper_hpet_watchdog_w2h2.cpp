// Hosted test (w2h2): the HPET is no longer judged only at boot. A runtime
// watchdog (time/clock_watchdog.h verdict, sampled once a second from a
// Lock-level cyclic, kernel/time/timekeeper.cpp) demotes an HPET that stops
// counting, so MonotonicNs() keeps advancing instead of freezing every
// deadline in the kernel.
//
// Part 1 pins the verdict function. Part 2 compiles the real timekeeper.cpp
// and clocksource.cpp against a fake HPET (driven by the host's steady
// clock, frozen on demand), a fake scheduler tick and a captured cyclic
// registration; the TSC is the host's real one, so the test sleeps between
// samples (the verdict needs >= 0.25 s of reference time per window).
//
// w2h2 fix cycle: the replacement is the tick clocksource (this TSC is not
// invariant, so it never takes over), and it starts above every value
// MonotonicNs() returned -- also on the Backwards path, where readers saw
// up to a second more than the watchdog's last sample. Built twice:
// test_timekeeper_hpet_backwards_w2h2.cpp defines W2H2_HPET_BACKWARDS and
// includes this file (the demotion is one-way per process), and so does
// test_timekeeper_hpet_glitch_w2h2.cpp (W2H2_HPET_GLITCH: one forward
// glitch of the counter must not freeze MonotonicNs()).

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
bool g_hpet_frozen = false;
u64 g_hpet_frozen_count = 0;
u64 g_hpet_rewind = 0;       // counts subtracted from the HPET (Backwards scenario)
u32 g_hpet_glitch_reads = 0; // next N reads run 300 s ahead (Glitch scenario)
// Backwards scenario: the next counter read runs the watchdog cyclic first,
// so the HPET is demoted while a MonotonicNs() reader is mid-read of it.
bool g_hpet_demote_during_read = false;
u64 g_ticks = 1000;
time::CyclicFn g_cyclic_fn = nullptr;
time::CyclicLevel g_cyclic_level = time::CyclicLevel::Low;
u64 g_cyclic_interval = 0;
u32 g_probe_fires = 0;
u64 g_probe_value = 0;
arch::CpuInfo g_cpu_info{};

constexpr u32 kPeriodFs = 10'000'000; // 100 MHz HPET: one count = 10 ns

u64 RealHpetCount()
{
    return static_cast<u64>(std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - g_t0).count()) / 10;
}
} // namespace

namespace duetos::arch
{
u64 HpetReadCounter()
{
    if (g_hpet_demote_during_read)
    {
        g_hpet_demote_during_read = false;
        g_ticks += 100;
        if (g_cyclic_fn != nullptr)
            g_cyclic_fn(nullptr);
    }
    if (g_hpet_glitch_reads != 0)
    {
        --g_hpet_glitch_reads;
        return RealHpetCount() + 30'000'000'000ULL; // +300 s at 10 ns per count
    }
    return g_hpet_frozen ? g_hpet_frozen_count : RealHpetCount() - g_hpet_rewind;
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
    return false; // older silicon: the timekeeper stays on the HPET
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
void ProbeFire(ProbeId id, u64, u64 value)
{
    if (id == ProbeId::kTscCalibrationFailed)
    {
        ++g_probe_fires;
        g_probe_value = value;
    }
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
CyclicId CyclicRegister(CyclicLevel level, u64 interval_ticks, CyclicFn fn, void*, const char*)
{
    g_cyclic_fn = fn;
    g_cyclic_level = level;
    g_cyclic_interval = interval_ticks;
    return 1;
}
} // namespace duetos::time

// The timekeeper and the clocksource registry under test, verbatim.
#include "../../kernel/time/clocksource.cpp"
#include "../../kernel/time/timekeeper.cpp"
#include "../../kernel/time/realtime.cpp"

namespace
{

using time::ClockWatchdog;
using time::ClockWatchdogSample;
using time::ClockWatchdogVerdict;

constexpr u64 kTickNs = 10'000'000ULL;   // 100 Hz
constexpr u64 kTscHz = 1'000'000'000ULL; // 1 GHz: one cycle = 1 ns

bool Is(ClockWatchdogVerdict a, ClockWatchdogVerdict b)
{
    return a == b;
}

void TestVerdictHealthyClock()
{
    ClockWatchdog w{};
    EXPECT_TRUE(Is(ClockWatchdogSample(w, 1000, 0, kTscHz, 0, kTickNs), ClockWatchdogVerdict::Priming));
    for (u64 s = 1; s <= 5; ++s)
    {
        const u64 ns = s * 1'000'000'000ULL;
        EXPECT_TRUE(Is(ClockWatchdogSample(w, 1000 + ns, ns, kTscHz, s * 100, kTickNs), ClockWatchdogVerdict::Ok));
    }
}

void TestVerdictFrozenClock()
{
    ClockWatchdog w{};
    (void)ClockWatchdogSample(w, 5000, 0, kTscHz, 0, kTickNs);
    EXPECT_TRUE(
        Is(ClockWatchdogSample(w, 5000, 1'000'000'000ULL, kTscHz, 100, kTickNs), ClockWatchdogVerdict::Suspect));
    EXPECT_TRUE(
        Is(ClockWatchdogSample(w, 5000, 2'000'000'000ULL, kTscHz, 200, kTickNs), ClockWatchdogVerdict::Stalled));
}

void TestVerdictSlowWindowThenRecovery()
{
    ClockWatchdog w{};
    (void)ClockWatchdogSample(w, 0, 0, kTscHz, 0, kTickNs);
    EXPECT_TRUE(Is(ClockWatchdogSample(w, 1, 1'000'000'000ULL, kTscHz, 100, kTickNs), ClockWatchdogVerdict::Suspect));
    EXPECT_TRUE(
        Is(ClockWatchdogSample(w, 1'000'000'001ULL, 2'000'000'000ULL, kTscHz, 200, kTickNs), ClockWatchdogVerdict::Ok));
    // The bad-sample count restarted: one more slow window is only Suspect.
    EXPECT_TRUE(Is(ClockWatchdogSample(w, 1'000'000'002ULL, 3'000'000'000ULL, kTscHz, 300, kTickNs),
                   ClockWatchdogVerdict::Suspect));
}

void TestVerdictBackwards()
{
    ClockWatchdog w{};
    (void)ClockWatchdogSample(w, 9'000'000'000ULL, 0, kTscHz, 0, kTickNs);
    EXPECT_TRUE(Is(ClockWatchdogSample(w, 5, 1'000'000'000ULL, kTscHz, 100, kTickNs), ClockWatchdogVerdict::Backwards));
}

void TestVerdictShortWindowsAccumulate()
{
    ClockWatchdog w{};
    (void)ClockWatchdogSample(w, 0, 0, kTscHz, 0, kTickNs);
    // 0.1 s windows are not judged; the baseline stays, so they add up.
    EXPECT_TRUE(Is(ClockWatchdogSample(w, 0, 100'000'000ULL, kTscHz, 10, kTickNs), ClockWatchdogVerdict::Priming));
    EXPECT_TRUE(Is(ClockWatchdogSample(w, 0, 200'000'000ULL, kTscHz, 20, kTickNs), ClockWatchdogVerdict::Priming));
    EXPECT_TRUE(Is(ClockWatchdogSample(w, 0, 300'000'000ULL, kTscHz, 30, kTickNs), ClockWatchdogVerdict::Suspect));
}

void TestVerdictFastReferenceNeverFlagsHealthyClock()
{
    // A non-invariant TSC at turbo runs 2x its calibrated rate: the tick
    // reference (the smaller) keeps a healthy clock Ok.
    ClockWatchdog w{};
    (void)ClockWatchdogSample(w, 0, 0, kTscHz, 0, kTickNs);
    for (u64 s = 1; s <= 4; ++s)
    {
        EXPECT_TRUE(Is(ClockWatchdogSample(w, s * 1'000'000'000ULL, s * 2'000'000'000ULL, kTscHz, s * 100, kTickNs),
                       ClockWatchdogVerdict::Ok));
    }
    // Ticks lost to a long IRQ-off stretch only shrink the reference.
    EXPECT_TRUE(Is(ClockWatchdogSample(w, 5'000'000'000ULL, 10'000'000'000ULL, kTscHz, 430, kTickNs),
                   ClockWatchdogVerdict::Ok));
}

void TestVerdictTicksOnly()
{
    ClockWatchdog w{};
    (void)ClockWatchdogSample(w, 7, 0, 0, 0, kTickNs);
    EXPECT_TRUE(Is(ClockWatchdogSample(w, 7, 123, 0, 100, kTickNs), ClockWatchdogVerdict::Suspect));
    EXPECT_TRUE(Is(ClockWatchdogSample(w, 7, 456, 0, 200, kTickNs), ClockWatchdogVerdict::Stalled));
}

// One watchdog period: 100 ticks and (at least) 0.3 s of real TSC time.
void RunWatchdogPeriod()
{
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    g_ticks += 100;
    if (g_cyclic_fn != nullptr)
        g_cyclic_fn(nullptr);
}

// Boot the timekeeper on the fake HPET and let it pass three healthy
// watchdog periods.
void BootOnHealthyHpet()
{
    time::TimekeeperInit();
    // The boot self-test runs after TimekeeperInit (Phase::Time initcall).
    // Its synthetic rating-1000 provider must not survive it, or the
    // demotion below would pick the fake as the new clock.
    time::ClocksourceSelfTest();
    EXPECT_TRUE(time::ClocksourceFind("selftest-mono") == nullptr);
    const time::Clocksource* cs = time::ClocksourceCurrent();
    EXPECT_TRUE(cs != nullptr && std::strcmp(cs->name, "hpet") == 0);
#if defined(DUETOS_TIMEKEEPER_WATCHDOG)
    time::TimekeeperWatchdogInstall();
    EXPECT_TRUE(g_cyclic_fn != nullptr);
    EXPECT_TRUE(g_cyclic_level == time::CyclicLevel::Lock);
    EXPECT_EQ(g_cyclic_interval, 100u);
#endif

    // A healthy HPET is left alone.
    for (u32 i = 0; i < 3; ++i)
        RunWatchdogPeriod();
    cs = time::ClocksourceCurrent();
    EXPECT_TRUE(cs != nullptr && std::strcmp(cs->name, "hpet") == 0);
    EXPECT_EQ(g_probe_fires, 0u);
}

#if !defined(W2H2_HPET_GLITCH)
// After the demotion: the tick clock keeps time, deadlines expire, and
// later periods change nothing (one-way, one probe).
void ExpectTickClockTakesOver(u64 seen_ns, time::TscCalibrationStatus status)
{
    const time::Clocksource* cs = time::ClocksourceCurrent();
    EXPECT_TRUE(cs != nullptr && std::strcmp(cs->name, "tick") == 0); // never the non-invariant TSC
    const u64 t1 = time::MonotonicNs();
    EXPECT_TRUE(t1 > seen_ns); // never at or below a value a reader already saw
    g_ticks += 2;
    const u64 t2 = time::MonotonicNs();
    EXPECT_TRUE(t2 > t1);
    EXPECT_TRUE(t2 - seen_ns < 10'000'000'000ULL); // no jump
    EXPECT_EQ(g_probe_fires, 1u);
    EXPECT_EQ(g_probe_value, (3ULL << 8) | static_cast<u64>(status));
    const time::SpinDeadline d = time::SpinDeadlineAfterNs(1'000'000ULL);
    u64 spins = 0;
    while (!time::SpinDeadlineExpired(d) && spins < 100'000'000ULL)
        ++spins;
    EXPECT_TRUE(time::SpinDeadlineExpired(d));
    RunWatchdogPeriod();
    EXPECT_EQ(g_probe_fires, 1u);
}

#endif

#if defined(W2H2_HPET_GLITCH)
// One bad read 300 s ahead (a torn counter read, say) is one bad value,
// not a clock frozen at it until the counter catches up.
void TestForwardGlitchDoesNotFreezeTime()
{
    BootOnHealthyHpet();
    const u64 before = time::MonotonicNs();
    g_hpet_glitch_reads = 1;
    const u64 glitched = time::MonotonicNs();
    EXPECT_TRUE(glitched > before + 299'000'000'000ULL);
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
    const u64 a = time::MonotonicNs();
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
    const u64 b = time::MonotonicNs();
    EXPECT_TRUE(b > a);                          // still advancing
    EXPECT_TRUE(a < before + 10'000'000'000ULL); // back on the real counter
    // The healthy HPET is left alone (the watchdog samples the raw counter).
    RunWatchdogPeriod();
    const time::Clocksource* cs = time::ClocksourceCurrent();
    EXPECT_TRUE(cs != nullptr && std::strcmp(cs->name, "hpet") == 0);
    EXPECT_EQ(g_probe_fires, 0u);
}
#elif !defined(W2H2_HPET_BACKWARDS)
void TestRuntimeHpetStallDemotes()
{
    BootOnHealthyHpet();

    // The HPET stops counting.
    g_hpet_frozen_count = RealHpetCount();
    g_hpet_frozen = true;
    const u64 frozen_ns = time::MonotonicNs();
    for (u32 i = 0; i < 3; ++i)
        RunWatchdogPeriod();

    ExpectTickClockTakesOver(frozen_ns, time::TscCalibrationStatus::ReferenceStalled);
}

#else
// Backwards: readers saw time well past the watchdog's last sample (it
// samples once a second); the HPET then jumps back. The replacement must
// start above what the readers saw, not at the sample.
void TestRuntimeHpetBackwardsNeverStepsBack()
{
    BootOnHealthyHpet();
    std::this_thread::sleep_for(std::chrono::milliseconds(400));
    const u64 seen_ns = time::MonotonicNs(); // ~0.4 s past the last sample
    g_hpet_rewind = RealHpetCount() - 1;     // the counter jumps back to ~0
    // A reader that loaded the HPET pointer and is mid-read when the
    // watchdog demotes it gets the floor, never the rewound counter.
    g_hpet_demote_during_read = true;
    const u64 racing = time::MonotonicNs();
    EXPECT_FALSE(g_hpet_demote_during_read);
    EXPECT_TRUE(racing > seen_ns);
    ExpectTickClockTakesOver(seen_ns, time::TscCalibrationStatus::ReferenceBackwards);
}
#endif

} // namespace

int main()
{
    TestVerdictHealthyClock();
    TestVerdictFrozenClock();
    TestVerdictSlowWindowThenRecovery();
    TestVerdictBackwards();
    TestVerdictShortWindowsAccumulate();
    TestVerdictFastReferenceNeverFlagsHealthyClock();
    TestVerdictTicksOnly();
#if defined(W2H2_HPET_GLITCH)
    TestForwardGlitchDoesNotFreezeTime();
    return duetos_host_test::finish_main("timekeeper_hpet_glitch_w2h2");
#elif defined(W2H2_HPET_BACKWARDS)
    TestRuntimeHpetBackwardsNeverStepsBack();
    return duetos_host_test::finish_main("timekeeper_hpet_backwards_w2h2");
#else
    TestRuntimeHpetStallDemotes();
    return duetos_host_test::finish_main("timekeeper_hpet_watchdog_w2h2");
#endif
}
