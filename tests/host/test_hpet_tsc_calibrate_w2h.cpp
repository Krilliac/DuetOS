// Hosted test for deep-pass U7 (boot hang in TSC calibration with a disabled
// or dead HPET). Two halves:
//   1. kernel/arch/x86_64/hpet.cpp compiled against a fake MMIO window: every
//      "disable HPET" path (32-bit counter, out-of-spec period, self-test
//      counter that never advances) must zero the period TOGETHER with the
//      MMIO pointer. A period left set over a null window reads as a counter
//      frozen at 0, which hung CalibrateTscFreqHz (timekeeper.cpp) and every
//      other "wait N HPET ticks" loop gated on HpetPeriodFemtoseconds().
//   2. kernel/time/tsc_calibrate.h, the bounded calibration loop the
//      timekeeper now uses: a reference that never counts, counts backwards
//      or jumps, and a frozen TSC all end the loop with a failure status
//      within the documented bounds; a healthy pair yields the right rate.

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "arch/x86_64/hpet.h"
#include "core/panic.h"
#include "log/klog.h"
#include "mm/paging.h"
#include "time/hpet_scale.h"
#include "time/timekeeper.h"
#include "time/tsc_calibrate.h"

#include <array>
#include <cstdlib>

namespace duetos::arch
{
void HpetResetForHostTest();
} // namespace duetos::arch

// hpet.cpp's HpetResume calls into the timekeeper (not linked here).
namespace duetos::time
{
void TimekeeperResume() {}
} // namespace duetos::time

namespace
{

constexpr duetos::u64 kHpetPhys = 0xFED00000ULL;
constexpr duetos::u64 kCap64Bit = 1ULL << 13;
constexpr duetos::u64 kQemuPeriodFs = 10'000'000ULL; // 100 MHz

struct FakeHpet
{
    std::array<duetos::u64, 0x400 / 8> regs{};
    bool present = true;
} g_hpet;

void ResetHpet(duetos::u64 cap)
{
    g_hpet = FakeHpet{};
    g_hpet.regs[0] = cap;
    duetos::arch::HpetResetForHostTest();
}

} // namespace

namespace duetos::mm
{
void* MapMmio(PhysAddr phys, u64 bytes)
{
    if (g_hpet.present && phys == kHpetPhys && bytes == 0x400)
        return g_hpet.regs.data();
    return nullptr;
}
} // namespace duetos::mm

namespace duetos::acpi
{
u64 HpetAddress()
{
    return g_hpet.present ? kHpetPhys : 0;
}
u8 HpetTimerCount()
{
    return 3;
}
} // namespace duetos::acpi

namespace duetos::core
{
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
[[noreturn]] void PanicWithValue(const char*, const char*, u64)
{
    std::abort();
}
void DebugPanicOrWarn(const char*, const char*) {}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
TraceScope::TraceScope(const char*, const char*) : m_subsystem(nullptr), m_name(nullptr), m_enter_us(0), m_slot(-1) {}
TraceScope::~TraceScope() {}
} // namespace duetos::core

namespace
{

using namespace duetos;
using namespace duetos::time;

// Mirrors timekeeper.cpp HpetClocksourceReadNs (anonymous namespace there).
u64 HpetReadNs()
{
    const u64 period_fs = arch::HpetPeriodFemtoseconds();
    if (period_fs == 0)
        return 0;
    return HpetTicksToNs(arch::HpetReadCounter(), period_fs);
}

// Fake TSC: advances `step` cycles per read.
struct FakeTsc
{
    u64 now = 1'000'000;
    u64 step = 1000;
    u64 operator()()
    {
        now += step;
        return now;
    }
};

void Relax() {}

// --- hpet.cpp disable paths ------------------------------------------------

void TestSelfTestDeadCounterZeroesPeriod()
{
    ResetHpet((kQemuPeriodFs << 32) | kCap64Bit);
    arch::HpetInit();
    EXPECT_EQ(arch::HpetPeriodFemtoseconds(), static_cast<u32>(kQemuPeriodFs));
    // The fake counter never advances: the self-test disables HPET...
    arch::HpetSelfTest();
    // ...and the period must drop with the window, or every consumer gated
    // on period != 0 waits forever on a counter that reads 0.
    EXPECT_EQ(arch::HpetReadCounter(), 0u);
    EXPECT_EQ(arch::HpetPeriodFemtoseconds(), 0u);
}

void TestThirtyTwoBitCounterZeroesPeriod()
{
    ResetHpet(kQemuPeriodFs << 32); // COUNT_SIZE_CAP = 0
    arch::HpetInit();
    EXPECT_EQ(arch::HpetReadCounter(), 0u);
    EXPECT_EQ(arch::HpetPeriodFemtoseconds(), 0u);
}

void TestOutOfSpecPeriodDisables()
{
    ResetHpet((0xFFFFFFFFULL << 32) | kCap64Bit); // > 100 ns per tick
    arch::HpetInit();
    EXPECT_EQ(arch::HpetPeriodFemtoseconds(), 0u);
    EXPECT_EQ(arch::HpetReadCounter(), 0u);

    ResetHpet(kCap64Bit); // period 0
    arch::HpetInit();
    EXPECT_EQ(arch::HpetPeriodFemtoseconds(), 0u);
}

void TestHealthyInitKeepsPeriod()
{
    ResetHpet((69841279ULL << 32) | kCap64Bit); // 14.318 MHz
    arch::HpetInit();
    EXPECT_EQ(arch::HpetPeriodFemtoseconds(), 69841279u);
    g_hpet.regs[0xF0 / 8] = 1234;
    EXPECT_EQ(arch::HpetReadCounter(), 1234u);
}

// --- bounded calibration loop ---------------------------------------------

void TestCalibrationAgainstFrozenHpetIsBounded()
{
    // Release-build shape: no boot self-test ran, the HPET is mapped with
    // a period but its counter never counts. The real HPET read path is the
    // reference.
    ResetHpet((kQemuPeriodFs << 32) | kCap64Bit);
    arch::HpetInit();
    EXPECT_TRUE(arch::HpetPeriodFemtoseconds() != 0);
    FakeTsc tsc;
    const TscCalibrationResult r = TscCalibrateAgainstReference(&HpetReadNs, tsc, &Relax);
    EXPECT_TRUE(r.status == TscCalibrationStatus::ReferenceStalled);
    EXPECT_EQ(r.freq_hz, 0u);
    // Stall bound: kTscCalibrationStallCycles / step reads (+ a couple).
    EXPECT_TRUE(r.iterations <= kTscCalibrationStallCycles / tsc.step + 2);
}

void TestCalibrationNeverCountingReference()
{
    // Period set, MMIO gone: the pre-fix U7 state the timekeeper saw. The
    // reference reads a constant.
    FakeTsc tsc;
    const TscCalibrationResult r = TscCalibrateAgainstReference([]() { return u64{0}; }, tsc, &Relax);
    EXPECT_TRUE(r.status == TscCalibrationStatus::ReferenceStalled);
    EXPECT_EQ(r.freq_hz, 0u);
    EXPECT_TRUE(r.iterations <= kTscCalibrationStallCycles / tsc.step + 2);
}

void TestCalibrationFrozenTscAndReference()
{
    // Neither clock moves: only the iteration cap can end the loop.
    const TscCalibrationResult r =
        TscCalibrateAgainstReference([]() { return u64{5}; }, []() { return u64{7}; }, &Relax);
    EXPECT_TRUE(r.status == TscCalibrationStatus::TscStalled);
    EXPECT_EQ(r.freq_hz, 0u);
    EXPECT_EQ(r.iterations, kTscCalibrationMaxIterations);
}

void TestCalibrationBackwardsReference()
{
    u64 ref = 1'000'000;
    u32 reads = 0;
    FakeTsc tsc;
    const TscCalibrationResult r = TscCalibrateAgainstReference(
        [&]()
        {
            ++reads;
            ref = (reads == 10) ? ref - 500 : ref + 100;
            return ref;
        },
        tsc, &Relax);
    EXPECT_TRUE(r.status == TscCalibrationStatus::ReferenceBackwards);
    EXPECT_EQ(r.freq_hz, 0u);
}

void TestCalibrationJumpingReference()
{
    u64 ref = 0;
    u32 reads = 0;
    FakeTsc tsc;
    const TscCalibrationResult r = TscCalibrateAgainstReference(
        [&]()
        {
            ++reads;
            ref += (reads == 3) ? 3'600'000'000'000ULL : 100; // one-hour leap
            return ref;
        },
        tsc, &Relax);
    EXPECT_TRUE(r.status == TscCalibrationStatus::ReferenceJumped);
    EXPECT_EQ(r.freq_hz, 0u);
}

void TestCalibrationHealthy()
{
    // Reference advances 1 us per read, TSC 3000 cycles per read: 3 GHz.
    u64 ref = 0;
    FakeTsc tsc;
    tsc.step = 3000;
    const TscCalibrationResult r = TscCalibrateAgainstReference(
        [&]()
        {
            ref += 1000;
            return ref;
        },
        tsc, &Relax);
    EXPECT_TRUE(r.status == TscCalibrationStatus::Ok);
    EXPECT_EQ(r.freq_hz, 3'000'000'000ULL);
    EXPECT_EQ(r.iterations, kTscCalibrationWindowNs / 1000);
}

void TestCalibrationSlowReferenceStillOk()
{
    // A reference that ticks coarsely (every 1000 reads, 1 ms per tick)
    // is not a stall as long as it ticks within the stall budget.
    u64 reads = 0;
    FakeTsc tsc;
    tsc.step = 2000; // 2 GHz at 1 ns per read
    const TscCalibrationResult r = TscCalibrateAgainstReference(
        [&]()
        {
            ++reads;
            return (reads / 1000) * 1'000'000ULL;
        },
        tsc, &Relax);
    EXPECT_TRUE(r.status == TscCalibrationStatus::Ok);
    EXPECT_TRUE(r.freq_hz != 0);
}

void TestCalibrationBadWindow()
{
    FakeTsc tsc;
    const TscCalibrationResult r = TscCalibrateAgainstReference([]() { return u64{0}; }, tsc, &Relax, 0);
    EXPECT_TRUE(r.status == TscCalibrationStatus::BadWindow);
    EXPECT_EQ(r.iterations, 0u);
}

// --- SpinDeadline budget (no-clocksource busy-wait bound) -------------------

void TestSpinDeadlineBudget()
{
    // Known rate, no clock: exactly the requested time in cycles.
    EXPECT_EQ(SpinDeadlineBudgetCycles(1'000'000, 3'000'000'000ULL, false), 3'000'000u);
    EXPECT_EQ(SpinDeadlineBudgetCycles(2'500'000'000ULL, 2'000'000'000ULL, false), 5'000'000'000ULL);
    // Unknown rate, no clock: priced at the assumed maximum so the wait is
    // never shorter than requested on a slower CPU.
    EXPECT_EQ(SpinDeadlineBudgetCycles(1'000'000, 0, false), 1'000'000 * (kSpinAssumedMaxTscHz / 1'000'000'000ULL));
    // Live clock: the TSC budget is only a backstop for a frozen clock.
    EXPECT_EQ(SpinDeadlineBudgetCycles(1'000'000, 3'000'000'000ULL, true), 3'000'000u * kSpinBackstopFactor);
    // Never zero for a nonzero wait, never overflows.
    EXPECT_TRUE(SpinDeadlineBudgetCycles(1, 0, false) != 0);
    EXPECT_EQ(SpinDeadlineBudgetCycles(~u64{0}, 0, true), ~u64{0});
    EXPECT_EQ(SpinDeadlineBudgetCycles(0, 3'000'000'000ULL, false), 0u);
}

} // namespace

int main()
{
    TestSelfTestDeadCounterZeroesPeriod();
    TestThirtyTwoBitCounterZeroesPeriod();
    TestOutOfSpecPeriodDisables();
    TestHealthyInitKeepsPeriod();
    TestCalibrationAgainstFrozenHpetIsBounded();
    TestCalibrationNeverCountingReference();
    TestCalibrationFrozenTscAndReference();
    TestCalibrationBackwardsReference();
    TestCalibrationJumpingReference();
    TestCalibrationHealthy();
    TestCalibrationSlowReferenceStillOk();
    TestCalibrationBadWindow();
    TestSpinDeadlineBudget();
    return duetos_host_test::finish_main("hpet_tsc_calibrate_w2h");
}
