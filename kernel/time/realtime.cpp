/*
 * DuetOS — wall-clock (RTC) conversions.
 *
 * Split out of timekeeper.cpp (the clocksource / calibration / S3 half) so
 * each file stays under the size guideline. RealtimeFiletime,
 * RealtimeUnixFloored and RealtimeBrokenDown sample the CMOS RTC through
 * arch::RtcRead and need no clocksource; the declarations live in
 * time/timekeeper.h.
 */

#include "time/timekeeper.h"

#include "arch/x86_64/rtc.h"
#include "log/klog.h"
#include "time/realtime_floor.h"
#include "util/types.h"

namespace duetos::time
{

u64 RealtimeFiletime()
{
    // Sample CMOS RTC, convert to Windows FILETIME (100-ns ticks
    // since 1601-01-01 UTC). The RTC only reports 2000-2099, so the
    // count from 1970 is exact here; syscall/time_syscall.cpp's
    // RtcToFileTime serves SYSTEMTIME's full 1601-9999 range (DoStToFt)
    // through util::JulianDayFromYmd.
    arch::RtcTime t = {};
    arch::RtcRead(&t);

    auto is_leap = [](u32 y) { return (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0); };
    constexpr u32 kDaysBeforeMonth[12] = {0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334};

    u64 days = 0;
    for (u32 y = 1970; y < t.year; ++y)
        days += is_leap(y) ? 366u : 365u;
    const u32 m = (t.month >= 1 && t.month <= 12) ? (t.month - 1) : 0;
    days += kDaysBeforeMonth[m];
    if (m >= 2 && is_leap(t.year))
        days += 1;
    days += (t.day >= 1) ? (t.day - 1) : 0;

    constexpr u64 k1970To1601Days = 134774;
    const u64 total_days = days + k1970To1601Days;

    const u64 seconds = total_days * 86400ULL + u64(t.hour) * 3600 + u64(t.minute) * 60 + u64(t.second);
    return seconds * 10'000'000ULL;
}

u64 RealtimeUnixFloored()
{
    const u64 raw = FiletimeToUnixSeconds(RealtimeFiletime());
    if (raw < kRealtimeFloorUnix)
    {
        KLOG_ONCE_WARN("time", "RTC reads before the release floor; trust decisions use the floor (set the clock)");
    }
    return ClampToRealtimeFloor(raw);
}

namespace
{

// Zeller's congruence, normal form: dow 0=Sun..6=Sat. Same formula
// the taskbar date widget + AML calendar popup use; previously
// lived in syscall/time_syscall.cpp.
u16 ComputeDayOfWeek(u16 year, u8 month, u8 day)
{
    if (month < 1 || month > 12)
        return 0;
    u32 wy = year;
    u32 wm = month;
    if (wm < 3)
    {
        wm += 12;
        --wy;
    }
    const u32 K = wy % 100;
    const u32 J = wy / 100;
    const u32 h = (u32(day) + (13 * (wm + 1)) / 5 + K + K / 4 + J / 4 + 5 * J) % 7;
    return u16((h + 6) % 7);
}

} // namespace

void RealtimeBrokenDown(BrokenDownTime* out)
{
    if (out == nullptr)
    {
        return;
    }
    arch::RtcTime t = {};
    arch::RtcRead(&t);
    out->year = t.year;
    out->month = t.month;
    out->day = t.day;
    out->hour = t.hour;
    out->minute = t.minute;
    out->second = t.second;
    out->milliseconds = 0;
    out->day_of_week = ComputeDayOfWeek(t.year, t.month, t.day);
}

} // namespace duetos::time
