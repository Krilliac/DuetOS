// Hosted test (L21a, arch-x86-platform:no-clocksource-no-hpet-pm): a box with
// no HPET, no ACPI PM timer, no CPUID TSC rate and no hypervisor leaf leaves
// TimekeeperInit with no clocksource, so MonotonicNs() reads 0 for the whole
// boot. time::TimekeeperAdoptLateTscRate() registers the TSC clocksource with
// the rate the timer bring-up measured (PIT ch2), once, only when measured
// and plausible. Compiles the real timekeeper.cpp + clocksource.cpp +
// realtime.cpp against scripted fakes (tests/host/l21a_time_fakes.h).
// TimekeeperInit is not called: its CPUID probes would reach the host CPU.

#include "l21a_time_fakes.h"

#define TscRead L21aFakeTscRead
#include "../../kernel/time/clocksource.cpp"
#include "../../kernel/time/timekeeper.cpp"
#include "../../kernel/time/realtime.cpp"
#undef TscRead

using namespace duetos;

namespace
{

constexpr u64 kRate = 2'400'000'000ULL;

bool CurrentIsTsc()
{
    const time::Clocksource* cs = time::ClocksourceCurrent();
    return cs != nullptr && std::strcmp(cs->name, "tsc") == 0;
}

void TestLateAdoption()
{
    // Nothing registered yet: the "no clocksource" starting state.
    EXPECT_TRUE(time::ClocksourceCurrent() == nullptr);
    EXPECT_EQ(time::MonotonicNs(), 0ULL);

    // Refused: no rate, implausibly slow, implausibly fast, and a plausible
    // rate that was not measured (CPUID-derived or synthetic fallback).
    EXPECT_FALSE(time::TimekeeperAdoptLateTscRate(0, true));
    EXPECT_FALSE(time::TimekeeperAdoptLateTscRate(50'000'000ULL, true));
    EXPECT_FALSE(time::TimekeeperAdoptLateTscRate(30'000'000'000ULL, true));
    EXPECT_FALSE(time::TimekeeperAdoptLateTscRate(kRate, false));
    EXPECT_TRUE(time::ClocksourceCurrent() == nullptr);
    EXPECT_EQ(time::MonotonicNs(), 0ULL);
    EXPECT_FALSE(time::TscCalibrated());

    // Measured and plausible: the TSC becomes the clocksource.
    l21a::g_fake_tsc = 1'000'000'000ULL;
    EXPECT_TRUE(time::TimekeeperAdoptLateTscRate(kRate, true));
    EXPECT_TRUE(CurrentIsTsc());
    EXPECT_TRUE(time::TscCalibrated());
    EXPECT_EQ(time::MonotonicNs(), 0ULL + 0ULL); // starts at the registration instant

    // 2.4e9 TSC cycles at 2.4 GHz is exactly 1 s.
    l21a::g_fake_tsc += kRate;
    EXPECT_EQ(time::MonotonicNs(), 1'000'000'000ULL);

    // A second call is a no-op: a clocksource already exists.
    EXPECT_FALSE(time::TimekeeperAdoptLateTscRate(kRate, true));
    EXPECT_EQ(time::MonotonicNs(), 1'000'000'000ULL);
}

void TestLaggingTscDoesNotJump()
{
    // A CPU whose TSC lags the registration sample reads the base, not a
    // u64-wrapped forward jump.
    const u64 saved = l21a::g_fake_tsc;
    l21a::g_fake_tsc = 5; // far below g_tsc_boot (1e9)
    const u64 lag = time::MonotonicNs();
    EXPECT_TRUE(lag < 1'000'000'000ULL); // base 0, not ~2^64 ns
    l21a::g_fake_tsc = saved;
}

void TestResumeRebasesLateTsc()
{
    const u64 before = time::MonotonicNs();
    EXPECT_EQ(before, 1'000'000'000ULL);
    l21a::g_fake_tsc = 100; // the TSC restarted across S3
    time::TimekeeperResume();
    const u64 after = time::MonotonicNs();
    EXPECT_TRUE(after >= before);                   // never steps back
    EXPECT_TRUE(after - before < 1'000'000'000ULL); // no jump
    l21a::g_fake_tsc += kRate;                      // keeps counting at the rate
    EXPECT_EQ(time::MonotonicNs() - after, 1'000'000'000ULL);
}

} // namespace

int main()
{
    TestLateAdoption();
    TestLaggingTscDoesNotJump();
    TestResumeRebasesLateTsc();
    return duetos_host_test::finish_main("timekeeper_late_tsc_l21a");
}
