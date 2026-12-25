#include "syscall/time_syscall.h"

#include "arch/x86_64/rtc.h"
#include "arch/x86_64/traps.h"
#include "log/klog.h"
#include "mm/paging.h"
#include "syscall/syscall.h"
#include "time/tick.h"
#include "time/timekeeper.h"
#include "util/datetime.h"

namespace duetos::core
{

// Convert an RtcTime (Gregorian date + UTC time-of-day) to a
// Windows FILETIME — 100-nanosecond ticks since 1601-01-01
// 00:00:00 UTC. Pure arithmetic; no MSR / HPET reads.
//
// Days since the FILETIME epoch come from the Julian day number
// (util::JulianDayFromYmd, Fliegel & Van Flandern), which also
// rejects a day past its month's length. Any date in MSDN SYSTEMTIME's
// documented 1601-30827 range converts exactly; anything else is
// kFileTimeInvalid, never a clamped "nearest" date (deep-pass B29:
// 1601-1969 used to map to 1970; B35: Feb 31 used to be Mar 3).
u64 RtcToFileTime(const arch::RtcTime& t)
{
    constexpr u64 kJulianDay1601 = 2305814; // JDN of 1601-01-01, the FILETIME epoch
    constexpr u16 kMaxSystemTimeYear = 30827;
    if (t.year < 1601 || t.year > kMaxSystemTimeYear || t.hour > 23 || t.minute > 59 || t.second > 59)
        return kFileTimeInvalid;
    const u64 jdn = util::JulianDayFromYmd(static_cast<i32>(t.year), t.month, t.day);
    if (jdn == util::kJulianDayInvalid || jdn < kJulianDay1601)
        return kFileTimeInvalid;
    const u64 days = jdn - kJulianDay1601;
    const u64 seconds = days * 86400ULL + u64(t.hour) * 3600 + u64(t.minute) * 60 + u64(t.second);
    return seconds * 10'000'000ULL;
}

void DoPerfCounter(arch::TrapFrame* frame)
{
    // No args. Return the kernel tick counter (100 Hz) plus the S3 sleep
    // total in ticks, saturating. Windows counts time asleep in both
    // GetTickCount* and QueryPerformanceCounter (Microsoft Learn, "Acquiring
    // high-resolution time stamps": QPC includes standby / hibernate time),
    // and this one handler serves GetTickCount*, the 32-bit QPC and
    // NtQueryPerformanceCounter, so all of them include the sleep.
    // GAP: sleep is added at 1 s RTC grain (BoottimeOffsetNs) -- revisit with a finer clock that runs in S3. See wiki/kernel/Time.md "Known Limits".
    if (frame == nullptr)
    {
        KLOG_ONCE_WARN("syscall/time", "DoPerfCounter: null trap frame");
        return;
    }
    KLOG_TRACE("syscall/time", "DoPerfCounter: read kernel tick counter");
    const u64 ticks = ::duetos::time::TickCount();
    const u64 sleep_ticks = ::duetos::time::NsToTicks(::duetos::time::BoottimeOffsetNs());
    frame->rax = (sleep_ticks > ~u64{0} - ticks) ? ~u64{0} : ticks + sleep_ticks;
}

void DoNowNs(arch::TrapFrame* frame)
{
    // No args. Return monotonic ns since boot from the active
    // clocksource (HPET in v0; TSC will register at a higher rating
    // once its calibration lands). The conversion math used to live
    // here as `counter * period_fs / 1e6`; now it's owned by
    // `time::BoottimeNs()`: MonotonicNs plus the S3 sleep total.
    // Windows counts sleep in QueryPerformanceCounter, and the 32-bit
    // one extends the low word of this value with SYS_PERF_COUNTER,
    // which counts sleep too.
    if (frame == nullptr)
    {
        KLOG_ONCE_WARN("syscall/time", "DoNowNs: null trap frame");
        return;
    }
    KLOG_TRACE("syscall/time", "DoNowNs: sample BoottimeNs");
    frame->rax = ::duetos::time::BoottimeNs();
}

void DoGetTimeFt(arch::TrapFrame* frame)
{
    // No args. Returns wall-clock FILETIME in rax. Sourced from
    // `time::RealtimeFiletime()` so any future migration to a more
    // accurate wall-clock path (NTP-disciplined RTC, TSC + RTC
    // delta sampling, …) takes effect here automatically.
    if (frame == nullptr)
    {
        KLOG_ONCE_WARN("syscall/time", "DoGetTimeFt: null trap frame");
        return;
    }
    KLOG_TRACE("syscall/time", "DoGetTimeFt: sample wall-clock FILETIME");
    frame->rax = ::duetos::time::RealtimeFiletime();
}

namespace
{

// Shared SYSTEMTIME layout — 8 WORDs (year/month/dow/day/hour/
// minute/second/ms). Not exposed in the header because it's an
// implementation detail of the ST conversions; callers use the
// Win32 SYSTEMTIME* they already have.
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
static_assert(sizeof(SystemTime) == 16, "SYSTEMTIME ABI is 16 bytes");

// Zeller's-congruence helper used to live here as a fallback for
// the ST↔FT conversion paths, but those don't actually need it
// (DoFtToSt walks days-since-1601 directly + DoStToFt computes
// seconds-since-1601 from a SYSTEMTIME's date fields, neither
// touching day-of-week). The DoGetTimeSt path that did need it
// migrated to `time::RealtimeBrokenDown` in an earlier
// A2-followup. Kept the comment as a breadcrumb so a future
// reader knows where to find the canonical implementation
// (kernel/time/timekeeper.cpp).

} // namespace

void DoGetTimeSt(arch::TrapFrame* frame)
{
    // rdi = user SYSTEMTIME* out. The Win32 SYSTEMTIME ABI shape
    // (16 bytes, 8 packed u16s) is layout-compatible with
    // `time::BrokenDownTime`; sample directly into the user's slot
    // via a kernel-side staging copy. The Zeller's-congruence DOW
    // computation moved into time/timekeeper.cpp with this slice.
    if (frame == nullptr)
    {
        KLOG_ONCE_WARN("syscall/time", "DoGetTimeSt: null trap frame");
        return;
    }
    KLOG_TRACE_V("syscall/time", "DoGetTimeSt: user SYSTEMTIME* out", frame->rdi);
    ::duetos::time::BrokenDownTime bdt = {};
    ::duetos::time::RealtimeBrokenDown(&bdt);
    static_assert(sizeof(bdt) == 16, "BrokenDownTime must match Win32 SYSTEMTIME's 16-byte ABI");
    if (!mm::CopyToUser(reinterpret_cast<void*>(frame->rdi), &bdt, sizeof(bdt)))
    {
        KLOG_WARN_V("syscall/time", "DoGetTimeSt: CopyToUser failed for SYSTEMTIME out", frame->rdi);
        frame->rax = static_cast<u64>(-1);
        return;
    }
    frame->rax = 0;
}

void DoStToFt(arch::TrapFrame* frame)
{
    // rdi = user SYSTEMTIME* in, rsi = user FILETIME* out.
    if (frame == nullptr)
    {
        KLOG_ONCE_WARN("syscall/time", "DoStToFt: null trap frame");
        return;
    }
    KLOG_TRACE_V("syscall/time", "DoStToFt: SYSTEMTIME -> FILETIME conversion", frame->rdi);
    SystemTime st = {};
    if (!mm::CopyFromUser(&st, reinterpret_cast<const void*>(frame->rdi), sizeof(st)))
    {
        KLOG_WARN_V("syscall/time", "DoStToFt: CopyFromUser failed for SYSTEMTIME in", frame->rdi);
        frame->rax = static_cast<u64>(-1);
        return;
    }
    // Per MSDN SYSTEMTIME: year [1601, 30827], month [1,12], day [1,31],
    // hour [0,23], minute/second [0,59], milliseconds [0,999]. These u16
    // range checks guard the u8 narrowing below; RtcToFileTime then
    // rejects a day past its month's length.
    if (st.year < 1601 || st.year > 30827 || st.month == 0 || st.month > 12 || st.day == 0 || st.day > 31 ||
        st.hour > 23 || st.minute > 59 || st.second > 59 || st.milliseconds > 999)
    {
        // A malformed SYSTEMTIME is a normal API failure (FALSE to the caller),
        // not a kernel fault: DEBUG, so a probing app cannot flood the log.
        KLOG_DEBUG_V("syscall/time", "DoStToFt: SYSTEMTIME out of range, year", st.year);
        frame->rax = static_cast<u64>(-1);
        return;
    }
    arch::RtcTime t = {};
    t.year = st.year;
    t.month = u8(st.month);
    t.day = u8(st.day);
    t.hour = u8(st.hour);
    t.minute = u8(st.minute);
    t.second = u8(st.second);
    const u64 date_ft = RtcToFileTime(t);
    if (date_ft == kFileTimeInvalid)
    {
        KLOG_DEBUG_V("syscall/time", "DoStToFt: SYSTEMTIME day past its month's length, day", st.day);
        frame->rax = static_cast<u64>(-1);
        return;
    }
    const u64 ft = date_ft + u64(st.milliseconds) * 10'000ULL;
    if (!mm::CopyToUser(reinterpret_cast<void*>(frame->rsi), &ft, sizeof(ft)))
    {
        KLOG_WARN_V("syscall/time", "DoStToFt: CopyToUser failed for FILETIME out", frame->rsi);
        frame->rax = static_cast<u64>(-1);
        return;
    }
    KLOG_TRACE_V("syscall/time", "DoStToFt: produced FILETIME ticks", ft);
    frame->rax = 0;
}

void DoFtToSt(arch::TrapFrame* frame)
{
    // rdi = user FILETIME* in, rsi = user SYSTEMTIME* out.
    if (frame == nullptr)
    {
        KLOG_ONCE_WARN("syscall/time", "DoFtToSt: null trap frame");
        return;
    }
    KLOG_TRACE_V("syscall/time", "DoFtToSt: FILETIME -> SYSTEMTIME conversion", frame->rdi);
    u64 ft = 0;
    if (!mm::CopyFromUser(&ft, reinterpret_cast<const void*>(frame->rdi), sizeof(ft)))
    {
        KLOG_WARN_V("syscall/time", "DoFtToSt: CopyFromUser failed for FILETIME in", frame->rdi);
        frame->rax = static_cast<u64>(-1);
        return;
    }
    const u64 ticks_per_sec = 10'000'000ULL;
    const u16 ms = u16((ft % ticks_per_sec) / 10'000ULL);
    const u64 seconds_total = ft / ticks_per_sec;
    const u64 days_from_1601 = seconds_total / 86400ULL;
    const u64 tod = seconds_total % 86400ULL;
    const u16 hour = u16(tod / 3600);
    const u16 minute = u16((tod % 3600) / 60);
    const u16 second = u16(tod % 60);

    constexpr u64 kJulianDay1601 = 2305814; // JDN of 1601-01-01
    constexpr i32 kMaxSystemTimeYear = 30827;
    const u64 max_jdn = util::JulianDayFromYmd(kMaxSystemTimeYear, 12, 31);
    const u64 max_days = max_jdn - kJulianDay1601;
    if (days_from_1601 > max_days)
    {
        // Past MSDN SYSTEMTIME's 1601-30827 range: fail instead of wrapping or
        // returning an unrepresented year.
        KLOG_DEBUG_V("syscall/time", "DoFtToSt: FILETIME past year 30827, ticks", ft);
        frame->rax = static_cast<u64>(-1);
        return;
    }
    i32 year = 0;
    u8 month = 0;
    u8 day = 0;
    util::YmdFromJulianDay(kJulianDay1601 + days_from_1601, year, month, day);
    // 1601-01-01 was a Monday (dow=1 in Sun=0 convention).
    const u16 dow = u16((days_from_1601 + 1) % 7);

    SystemTime st = {};
    st.year = u16(year);
    st.month = u16(month);
    st.day_of_week = dow;
    st.day = u16(day);
    st.hour = hour;
    st.minute = minute;
    st.second = second;
    st.milliseconds = ms;
    if (!mm::CopyToUser(reinterpret_cast<void*>(frame->rsi), &st, sizeof(st)))
    {
        KLOG_WARN_V("syscall/time", "DoFtToSt: CopyToUser failed for SYSTEMTIME out", frame->rsi);
        frame->rax = static_cast<u64>(-1);
        return;
    }
    KLOG_TRACE_V("syscall/time", "DoFtToSt: produced SYSTEMTIME year", st.year);
    frame->rax = 0;
}

} // namespace duetos::core
