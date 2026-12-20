// test_realtime_floor.cpp -- the wall-clock plausibility floor for trust
// decisions (kernel/time/realtime_floor.h): x509 / revocation never run
// against a clock below the release floor, SNTP seconds are era-pivoted on
// the floor (2036 rollover, forged rollback becomes far-future), and an
// SNTP time reaches the RTC only through NtpStepAllowed.

#include "time/realtime_floor.h"

#include <cstdio>

namespace duetos::time
{
namespace
{
int g_failures = 0;
#define CHECK(cond)                                                                                                    \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                                       \
            ++g_failures;                                                                                              \
        }                                                                                                              \
    } while (0)

constexpr u64 kY2000 = 946'684'800ULL;
constexpr u64 kY2020 = 1'577'836'800ULL;
constexpr u64 kDay = 86'400ULL;

void RunTests()
{
    static_assert(kRealtimeFloorUnix == 1'788'220'800ULL, "floor moved: bump deliberately, never backwards");

    // Trust clock never below the floor.
    CHECK(ClampToRealtimeFloor(0) == kRealtimeFloorUnix);
    CHECK(ClampToRealtimeFloor(kY2000) == kRealtimeFloorUnix);
    CHECK(ClampToRealtimeFloor(kRealtimeFloorUnix + 5) == kRealtimeFloorUnix + 5);

    // FILETIME conversion.
    CHECK(FiletimeToUnixSeconds(0) == 0);
    CHECK(FiletimeToUnixSeconds((kFiletimeToUnixOffsetSecs + kRealtimeFloorUnix) * kFiletimeTicksPerSecond) ==
          kRealtimeFloorUnix);

    // NTP era pivot.
    CHECK(NtpSecondsToUnix(static_cast<u32>(kNtpToUnixOffsetSecs + kRealtimeFloorUnix)) == kRealtimeFloorUnix);
    CHECK(NtpSecondsToUnix(100u) == kNtpEraSecs - kNtpToUnixOffsetSecs + 100u); // era 1, 2036+
    const u64 rollback = NtpSecondsToUnix(static_cast<u32>(kNtpToUnixOffsetSecs + kY2020));
    CHECK(rollback == kY2020 + kNtpEraSecs); // never surfaces as 2020
    CHECK(rollback >= kRealtimeFloorUnix);

    // Apply policy.
    const u64 rtc = kRealtimeFloorUnix + 10 * kDay;
    CHECK(!NtpStepAllowed(kY2000, rtc));
    CHECK(!NtpStepAllowed(kY2020, rtc));
    CHECK(!NtpStepAllowed(rollback, rtc));
    CHECK(!NtpStepAllowed(rtc - 3 * kDay, rtc));
    CHECK(!NtpStepAllowed(rtc + 3 * kDay, rtc));
    CHECK(NtpStepAllowed(rtc + 3600, rtc));
    CHECK(NtpStepAllowed(rtc - 14 * 3600, rtc));
    CHECK(NtpStepAllowed(kRealtimeFloorUnix + 400 * kDay, kY2000)); // dead CMOS: the floor is the anchor
    CHECK(!NtpStepAllowed(kRealtimeFloorUnix - 1, 0));
}
} // namespace
} // namespace duetos::time

int main()
{
    duetos::time::RunTests();
    if (duetos::time::g_failures == 0)
        std::printf("test_realtime_floor: PASS\n");
    return duetos::time::g_failures == 0 ? 0 : 1;
}
