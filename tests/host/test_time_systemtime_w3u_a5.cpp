// Hosted test (w3u-a5, deep-pass B29 + B35): SYS_ST_TO_FT's date math.
// DoStToFt admits SYSTEMTIME years 1601-9999, but RtcToFileTime clamped
// every year before 1970 to 1970 (B29), and the validator checked only
// day <= 31, so 2025-02-31 converted to 2025-03-03 (B35).
//
// Exercises the real RtcToFileTime body, extracted from
// kernel/syscall/time_syscall.cpp by host_kernel_function and linked with
// the real kernel/util/datetime.cpp.

#include "host_test_helper.h"

#include "arch/x86_64/rtc.h"
#include "syscall/time_syscall.h"
#include "util/datetime.h"

#include <cstdio>
#include <cstdlib>

namespace duetos::core
{
#include "w3u_a5_rtc_to_filetime.inc"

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
} // namespace duetos::core

namespace
{

using duetos::u16;
using duetos::u64;
using duetos::u8;

constexpr u64 kInvalid = ~0ULL;
constexpr u64 kTicksPerDay = 86400ULL * 10'000'000ULL;

u64 Ft(u16 year, u8 month, u8 day, u8 hour = 0, u8 minute = 0, u8 second = 0)
{
    duetos::arch::RtcTime t{};
    t.year = year;
    t.month = month;
    t.day = day;
    t.hour = hour;
    t.minute = minute;
    t.second = second;
    return duetos::core::RtcToFileTime(t);
}

// B29: the FILETIME epoch and the years before the Unix epoch.
void TestPre1970Years()
{
    EXPECT_EQ(Ft(1601, 1, 1), 0ULL);
    EXPECT_EQ(Ft(1601, 1, 2), kTicksPerDay);
    EXPECT_EQ(Ft(1601, 1, 1, 0, 0, 1), 10'000'000ULL);
    EXPECT_EQ(Ft(1602, 1, 1), 365ULL * kTicksPerDay);
    // 1900 is not a leap year; 1969-12-31 is one day before the Unix epoch.
    EXPECT_EQ(Ft(1970, 1, 1), 116444736000000000ULL); // the well-known Unix-epoch FILETIME
    EXPECT_EQ(Ft(1969, 12, 31), 116444736000000000ULL - kTicksPerDay);
    EXPECT_EQ(Ft(1900, 3, 1) - Ft(1900, 2, 28), kTicksPerDay);
    // Before the FILETIME epoch: not representable.
    EXPECT_EQ(Ft(1600, 12, 31), kInvalid);
}

// B35: month lengths and the Gregorian leap rule.
void TestMonthLengths()
{
    EXPECT_EQ(Ft(2025, 2, 31), kInvalid);
    EXPECT_EQ(Ft(2025, 2, 29), kInvalid);
    EXPECT_EQ(Ft(2025, 4, 31), kInvalid);
    EXPECT_EQ(Ft(1900, 2, 29), kInvalid); // century, not divisible by 400
    EXPECT_TRUE(Ft(2000, 2, 29) != kInvalid);
    EXPECT_TRUE(Ft(2024, 2, 29) != kInvalid);
    EXPECT_EQ(Ft(2024, 3, 1) - Ft(2024, 2, 29), kTicksPerDay);
    EXPECT_TRUE(Ft(2025, 12, 31) != kInvalid);
    EXPECT_EQ(Ft(2025, 1, 31) + kTicksPerDay, Ft(2025, 2, 1));
    EXPECT_EQ(Ft(2025, 0, 1), kInvalid);
    EXPECT_EQ(Ft(2025, 13, 1), kInvalid);
    EXPECT_EQ(Ft(2025, 1, 0), kInvalid);
}

// Range ends and time-of-day fields.
void TestRangeAndTimeFields()
{
    EXPECT_EQ(Ft(2026, 12, 13, 23, 59, 59) + 10'000'000ULL, Ft(2026, 12, 14));
    EXPECT_EQ(Ft(2026, 12, 13, 24, 0, 0), kInvalid);
    EXPECT_EQ(Ft(2026, 12, 13, 0, 60, 0), kInvalid);
    EXPECT_EQ(Ft(2026, 12, 13, 0, 0, 60), kInvalid);
    EXPECT_TRUE(Ft(9999, 12, 31, 23, 59, 59) != kInvalid);
    // W4-6: full MSDN SYSTEMTIME range 1601-30827 (years 10000..30827 supported).
    EXPECT_EQ(Ft(9999, 12, 31, 23, 59, 59) + 10'000'000ULL, Ft(10000, 1, 1));
    EXPECT_TRUE(Ft(20000, 2, 29) != kInvalid); // 20000 is divisible by 400
    EXPECT_EQ(Ft(21000, 2, 29), kInvalid);     // 21000 is divisible by 100, not 400
    EXPECT_TRUE(Ft(30827, 12, 31, 23, 59, 59) != kInvalid);
    EXPECT_EQ(Ft(30828, 1, 1), kInvalid);
}

} // namespace

int main()
{
    TestPre1970Years();
    TestMonthLengths();
    TestRangeAndTimeFields();
    return duetos_host_test::finish_main("time_systemtime_w3u_a5");
}
