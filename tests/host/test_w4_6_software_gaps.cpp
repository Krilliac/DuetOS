// Hosted tests for Wave 4 lane W4-6 software GAP sweep:
//   - GAP #1 (kernel/syscall/time_syscall.cpp): full MSDN SYSTEMTIME 1601..30827
//     range in RtcToFileTime, DoStToFt, and DoFtToSt (round-trip and O(1)
//     JDN decode, rejecting year > 30827 and huge/overflow FILETIME values).
//   - GAP #3 (kernel/proc/spawn.cpp -> kernel/proc/linux_interp_fallback.h):
//     kGlibcLdFallbacks / kMuslLdFallbacks and LinuxInterpFallbacksFor pinned
//     by a host test.

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include "arch/x86_64/rtc.h"
#include "arch/x86_64/traps.h"
#include "log/klog.h"
#include "mm/paging.h"
#include "proc/linux_interp_fallback.h"
#include "syscall/time_syscall.h"
#include "util/datetime.h"

#include <cstdlib>
#include <cstring>

namespace duetos::core
{

void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
[[noreturn]] void PanicWithValue(const char*, const char*, u64)
{
    std::abort();
}

} // namespace duetos::core

namespace duetos::mm
{

bool CopyToUser(void* user_dst, const void* kernel_src, u64 len)
{
    if (user_dst == nullptr || kernel_src == nullptr)
        return false;
    std::memcpy(user_dst, kernel_src, static_cast<std::size_t>(len));
    return true;
}

bool CopyFromUser(void* kernel_dst, const void* user_src, u64 len)
{
    if (kernel_dst == nullptr || user_src == nullptr)
        return false;
    std::memcpy(kernel_dst, user_src, static_cast<std::size_t>(len));
    return true;
}

} // namespace duetos::mm

namespace duetos::core
{

struct alignas(2) SystemTime
{
    u16 year;
    u16 month;
    u16 day_of_week;
    u16 day;
    u16 hour;
    u16 minute;
    u16 second;
    u16 milliseconds;
};

#include "w4_6_rtc_to_filetime.inc"
#include "w4_6_do_st_to_ft.inc"
#include "w4_6_do_ft_to_st.inc"

} // namespace duetos::core

namespace
{

using duetos::u16;
using duetos::u64;
using duetos::core::SystemTime;

bool CallStToFt(const SystemTime& st, u64* ft_out)
{
    duetos::arch::TrapFrame f{};
    f.rdi = reinterpret_cast<u64>(&st);
    f.rsi = reinterpret_cast<u64>(ft_out);
    duetos::core::DoStToFt(&f);
    return f.rax == 0;
}

bool CallFtToSt(u64 ft, SystemTime* st_out)
{
    duetos::arch::TrapFrame f{};
    f.rdi = reinterpret_cast<u64>(&ft);
    f.rsi = reinterpret_cast<u64>(st_out);
    duetos::core::DoFtToSt(&f);
    return f.rax == 0;
}

void TestSystemTimeExtendedYears()
{
    struct Case
    {
        u16 year, month, day, hour, minute, second, ms;
        u16 want_dow; // 0=Sun..6=Sat
    };
    static const Case kCases[] = {
        {1601, 1, 1, 0, 0, 0, 0, 1},         // Monday epoch
        {9999, 12, 31, 23, 59, 59, 999, 5},  // Friday
        {10000, 1, 1, 0, 0, 0, 0, 6},        // Saturday (first year past old 9999 cap)
        {20000, 2, 29, 12, 34, 56, 789, 2},  // leap century divisible by 400
        {30827, 12, 31, 23, 59, 59, 999, 5}, // MSDN SYSTEMTIME documented maximum
    };

    for (const Case& c : kCases)
    {
        SystemTime in{};
        in.year = c.year;
        in.month = c.month;
        in.day = c.day;
        in.hour = c.hour;
        in.minute = c.minute;
        in.second = c.second;
        in.milliseconds = c.ms;

        u64 ft = 0xDEADBEEFULL;
        EXPECT_TRUE(CallStToFt(in, &ft));

        SystemTime back{};
        EXPECT_TRUE(CallFtToSt(ft, &back));
        EXPECT_EQ(back.year, c.year);
        EXPECT_EQ(back.month, c.month);
        EXPECT_EQ(back.day, c.day);
        EXPECT_EQ(back.day_of_week, c.want_dow);
        EXPECT_EQ(back.hour, c.hour);
        EXPECT_EQ(back.minute, c.minute);
        EXPECT_EQ(back.second, c.second);
        EXPECT_EQ(back.milliseconds, c.ms);
    }

    // Continuity across 9999-12-31 23:59:59.999 -> 10000-01-01 00:00:00.000 (+1 ms = 10,000 ticks).
    SystemTime end9999{9999, 12, 31, 0, 31, 23, 59, 999};
    end9999.day_of_week = 0;
    end9999.day = 31;
    end9999.hour = 23;
    end9999.minute = 59;
    end9999.second = 59;
    end9999.milliseconds = 999;
    SystemTime start10000{10000, 1, 0, 1, 0, 0, 0, 0};
    u64 ft_9999 = 0, ft_10000 = 0;
    EXPECT_TRUE(CallStToFt(end9999, &ft_9999));
    EXPECT_TRUE(CallStToFt(start10000, &ft_10000));
    EXPECT_EQ(ft_9999 + 10'000ULL, ft_10000);

    // Year 30828 and one tick past 30827-12-31 23:59:59.9999999 must fail cleanly.
    SystemTime too_late{30828, 1, 0, 1, 0, 0, 0, 0};
    u64 ft_bad = 0;
    EXPECT_FALSE(CallStToFt(too_late, &ft_bad));

    SystemTime max_st{30827, 12, 0, 31, 23, 59, 59, 999};
    u64 ft_max = 0;
    EXPECT_TRUE(CallStToFt(max_st, &ft_max));
    SystemTime out{};
    EXPECT_FALSE(CallFtToSt(ft_max + 10'000ULL, &out)); // 30828-01-01 00:00:00.000
    EXPECT_FALSE(CallFtToSt(~0ULL, &out));              // UINT64_MAX overflow guard
}

void TestLinuxInterpFallbacks()
{
    using namespace duetos::core;

    const char* const* list = nullptr;
    u64 count = 0;
    EXPECT_TRUE(LinuxInterpFallbacksFor("/lib64/ld-linux-x86-64.so.2", &list, &count));
    EXPECT_EQ(count, 4u);
    EXPECT_TRUE(list == kGlibcLdFallbacks);
    EXPECT_TRUE(std::strcmp(list[0], "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2") == 0);
    EXPECT_TRUE(std::strcmp(list[1], "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2") == 0);
    EXPECT_TRUE(std::strcmp(list[2], "/lib/ld-linux-x86-64.so.2") == 0);
    EXPECT_TRUE(std::strcmp(list[3], "/usr/lib64/ld-linux-x86-64.so.2") == 0);

    list = nullptr;
    count = 0;
    EXPECT_TRUE(LinuxInterpFallbacksFor("/lib/ld-musl-x86_64.so.1", &list, &count));
    EXPECT_EQ(count, 2u);
    EXPECT_TRUE(list == kMuslLdFallbacks);
    EXPECT_TRUE(std::strcmp(list[0], "/lib64/ld-musl-x86_64.so.1") == 0);
    EXPECT_TRUE(std::strcmp(list[1], "/usr/lib/ld-musl-x86_64.so.1") == 0);

    // Non-matching / missing slash / null inputs return false and zero out params.
    EXPECT_FALSE(LinuxInterpFallbacksFor("/lib/ld-unknown.so", &list, &count));
    EXPECT_TRUE(list == nullptr && count == 0u);
    EXPECT_FALSE(LinuxInterpFallbacksFor("xld-linux-x86-64.so.2", &list, &count));
    EXPECT_FALSE(LinuxInterpFallbacksFor("ld-musl-x86_64.so.1", &list, &count));
    EXPECT_FALSE(LinuxInterpFallbacksFor(nullptr, &list, &count));
}

} // namespace

int main()
{
    TestSystemTimeExtendedYears();
    TestLinuxInterpFallbacks();
    return duetos_host_test::finish_main("w4_6_software_gaps");
}
