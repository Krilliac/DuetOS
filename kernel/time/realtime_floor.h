#pragma once

#include "util/types.h"

/*
 * DuetOS - wall-clock plausibility floor for trust decisions.
 *
 * The CMOS RTC is writable by an admin (Settings S / N) and, through the
 * N toggle, from an unauthenticated SNTP reply. Certificate validity and
 * revocation freshness must never run against a clock rolled back below
 * the date this kernel was cut: nothing it talks to is legitimately older.
 *
 * kRealtimeFloorUnix is a RELEASE constant, not a build timestamp (builds
 * stay reproducible). Bump it when cutting a release; never move it back.
 * Pure constexpr so tests/host/test_realtime_floor.cpp pins the policy.
 */

namespace duetos::time
{

// 2026-09-01T00:00:00Z. RULE: <= release cut date minus ~90 days, never
// later than the earliest date this build can legitimately run; bump at
// release, never backwards (tests/host/test_realtime_floor.cpp pins it).
inline constexpr u64 kRealtimeFloorUnix = 1'788'220'800ULL;

inline constexpr u64 kFiletimeTicksPerSecond = 10'000'000ULL;
inline constexpr u64 kFiletimeToUnixOffsetSecs = 11'644'473'600ULL; // 1601 -> 1970
inline constexpr u64 kNtpToUnixOffsetSecs = 2'208'988'800ULL;       // 1900 -> 1970
inline constexpr u64 kNtpEraSecs = 1ULL << 32;

// Largest SNTP correction applied to a plausible RTC without the admin
// setting the clock by hand: covers RTC drift and an RTC another OS keeps
// in local time (UTC-12 .. UTC+14).
inline constexpr u64 kNtpMaxStepSecs = 2ULL * 24 * 60 * 60;

// Windows FILETIME (100 ns since 1601) -> Unix seconds; 0 for 0 / pre-1970.
constexpr u64 FiletimeToUnixSeconds(u64 filetime)
{
    const u64 secs1601 = filetime / kFiletimeTicksPerSecond;
    return (secs1601 <= kFiletimeToUnixOffsetSecs) ? 0 : secs1601 - kFiletimeToUnixOffsetSecs;
}

// The time trust decisions use: never earlier than the release floor.
constexpr u64 ClampToRealtimeFloor(u64 unix_secs)
{
    return (unix_secs < kRealtimeFloorUnix) ? kRealtimeFloorUnix : unix_secs;
}

// NTP 32-bit seconds -> Unix seconds, using the floor as the RFC 5905 era
// pivot: the result is always in [floor, floor + 2^32). Handles the 2036
// era-0 -> era-1 rollover, and maps a reply that claims a time before the
// floor to a far-future value (which NtpStepAllowed / RtcWrite refuse)
// instead of a rollback.
constexpr u64 NtpSecondsToUnix(u32 ntp_secs)
{
    const u64 s = ntp_secs;
    u64 unix_secs = (s >= kNtpToUnixOffsetSecs) ? s - kNtpToUnixOffsetSecs : s + kNtpEraSecs - kNtpToUnixOffsetSecs;
    if (unix_secs < kRealtimeFloorUnix)
    {
        unix_secs += kNtpEraSecs;
    }
    return unix_secs;
}

// May an (unauthenticated) SNTP time be written to the RTC?
//  - never below the floor;
//  - RTC below the floor is known wrong (dead CMOS battery, earlier
//    rollback): it anchors nothing, any time >= floor is accepted;
//  - otherwise only a step of at most kNtpMaxStepSecs either way.
constexpr bool NtpStepAllowed(u64 ntp_unix, u64 rtc_unix)
{
    if (ntp_unix < kRealtimeFloorUnix)
    {
        return false;
    }
    if (rtc_unix < kRealtimeFloorUnix)
    {
        return true;
    }
    const u64 step = (ntp_unix > rtc_unix) ? ntp_unix - rtc_unix : rtc_unix - ntp_unix;
    return step <= kNtpMaxStepSecs;
}

} // namespace duetos::time
