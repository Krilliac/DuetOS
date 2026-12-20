// Hosted test (L21a, arch-x86-platform:boottime-alias): CLOCK_BOOTTIME is
// MonotonicNs() plus the time the machine spent in S3, measured on the CMOS
// RTC (the only clock that runs through S3). BoottimeNs() used to be an alias
// of MonotonicNs(), so the sleep was lost.
//
// Compiles the real timekeeper.cpp + clocksource.cpp + realtime.cpp against
// the scripted fakes in l21a_time_fakes.h: a TSC clocksource adopted late
// (so boottime is also proven with a late-adopted source current), a scripted
// RTC and a TSC the test restarts across the simulated S3.

#include "l21a_time_fakes.h"

#define TscRead L21aFakeTscRead
#include "../../kernel/time/clocksource.cpp"
#include "../../kernel/time/timekeeper.cpp"
#include "../../kernel/time/realtime.cpp"
#undef TscRead

using namespace duetos;

namespace
{

constexpr u64 kRate = 2'000'000'000ULL;
constexpr u64 kNsPerSec = 1'000'000'000ULL;

// One simulated S3 cycle: sample the RTC, sleep, the TSC restarts at 0.
void SleepFor(u8 hour, u8 minute, u8 second)
{
    time::TimekeeperSuspend();
    l21a::SetRtc(hour, minute, second);
    l21a::g_fake_tsc = 0; // the platform restarted the TSC
    time::TimekeeperResume();
}

void TestPureDelta()
{
    constexpr u64 kFt = 10'000'000ULL; // one second in FILETIME ticks
    constexpr u64 kBase = 133'000'000'000'000'000ULL;
    EXPECT_EQ(time::BoottimeSleepDeltaNs(kBase, kBase + 330 * kFt), 330 * kNsPerSec);
    EXPECT_EQ(time::BoottimeSleepDeltaNs(0, kBase), 0ULL);           // no pre-sleep sample
    EXPECT_EQ(time::BoottimeSleepDeltaNs(kBase, kBase), 0ULL);       // RTC did not advance
    EXPECT_EQ(time::BoottimeSleepDeltaNs(kBase, kBase - kFt), 0ULL); // RTC set backwards
    EXPECT_EQ(time::BoottimeSleepDeltaNs(1, ~u64{0}), ~u64{0});      // saturates
    EXPECT_EQ(time::BoottimeSleepDeltaNs(1, 1 + ~u64{0} / 100 + 1), ~u64{0});
}

void TestBoottimeCountsS3Sleep()
{
    // No clocksource yet: BoottimeNs is "not available" like MonotonicNs.
    EXPECT_EQ(time::BoottimeNs(), 0ULL);
    EXPECT_EQ(time::BoottimeOffsetNs(), 0ULL);

    l21a::g_fake_tsc = 1'000;
    EXPECT_TRUE(time::TimekeeperAdoptLateTscRate(kRate, true));
    l21a::g_fake_tsc += 5 * kRate; // 5 s of uptime
    const u64 mono_before = time::MonotonicNs();
    EXPECT_EQ(mono_before, 5 * kNsPerSec);
    EXPECT_EQ(time::BoottimeNs(), mono_before); // nothing slept yet

    // Cycle 1: 12:00:00 -> 12:05:30 = 330 s.
    l21a::SetRtc(12, 0, 0);
    SleepFor(12, 5, 30);
    const u64 m0 = time::MonotonicNs();
    const u64 boot = time::BoottimeNs();
    const u64 m1 = time::MonotonicNs();
    EXPECT_TRUE(m0 >= mono_before); // MonotonicNs never steps back
    EXPECT_EQ(time::BoottimeOffsetNs(), 330 * kNsPerSec);
    EXPECT_EQ(time::BoottimeLastSleepNs(), 330 * kNsPerSec);
    EXPECT_TRUE(boot >= m0 + 330 * kNsPerSec && boot <= m1 + 330 * kNsPerSec);

    // Cycle 2 accumulates: +60 s.
    SleepFor(12, 6, 30);
    EXPECT_EQ(time::BoottimeOffsetNs(), 390 * kNsPerSec);
    EXPECT_EQ(time::BoottimeLastSleepNs(), 60 * kNsPerSec);
    EXPECT_TRUE(time::BoottimeNs() >= time::MonotonicNs() + 390 * kNsPerSec - 1);

    // The RTC set backwards while asleep adds nothing and never subtracts.
    SleepFor(11, 0, 0);
    EXPECT_EQ(time::BoottimeOffsetNs(), 390 * kNsPerSec);
    EXPECT_EQ(time::BoottimeLastSleepNs(), 0ULL);

    // A declined cycle (Suspend, Suspend, Resume) counts once, from the
    // second sample: 11:00:00 -> 11:00:10 -> 11:01:10 is 60 s, not 70 s.
    l21a::SetRtc(11, 0, 0);
    time::TimekeeperSuspend(); // declined
    l21a::SetRtc(11, 0, 10);
    SleepFor(11, 1, 10);
    EXPECT_EQ(time::BoottimeOffsetNs(), 450 * kNsPerSec);

    // A resume with no armed sample (the sample is consumed) credits nothing.
    time::TimekeeperResume();
    EXPECT_EQ(time::BoottimeOffsetNs(), 450 * kNsPerSec);
    EXPECT_EQ(time::BoottimeLastSleepNs(), 0ULL);

    // BOOTTIME is never behind MONOTONIC.
    EXPECT_TRUE(time::BoottimeNs() >= time::MonotonicNs());
}

} // namespace

int main()
{
    TestPureDelta();
    TestBoottimeCountsS3Sleep();
    return duetos_host_test::finish_main("timekeeper_boottime_l21a");
}
