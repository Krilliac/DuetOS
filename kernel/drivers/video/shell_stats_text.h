#pragma once

#include "util/types.h"

/*
 * Text for the small system readouts the shell chrome shows: the dock's
 * stats pill and the desktop Kernel gadget.
 *
 * These replaced a frames-per-second figure. The compositor repaints on
 * change, so an idle desktop legitimately presents 0.4 to 7 frames a
 * second; shown next to "CPU" that read as a failing machine. Memory in
 * use and uptime are true at any repaint rate.
 *
 * Pure so tests/host/test_shell_chrome_layout.cpp pins the formats.
 */

namespace duetos::drivers::video
{

/// Share of memory in use, 0..100, rounded to nearest. 0 when the total is
/// unknown (0); clamped to 100 when the counters disagree.
[[nodiscard]] constexpr u32 MemoryUsedPercent(u64 used_bytes, u64 total_bytes) noexcept
{
    if (total_bytes == 0u)
    {
        return 0u;
    }
    if (used_bytes >= total_bytes)
    {
        return 100u;
    }
    // Scale both down first so the multiply cannot overflow on huge totals.
    const u64 used_kb = used_bytes >> 10;
    const u64 total_kb = total_bytes >> 10;
    if (total_kb == 0u)
    {
        return 0u;
    }
    return static_cast<u32>((used_kb * 100u + total_kb / 2u) / total_kb);
}

/// Write `pct` as "7%" / "42%" / "100%" (clamped to 100). Returns the
/// length written, not counting the NUL. `cap` >= 5 holds every value.
constexpr u32 FormatPercent(char* dst, u32 cap, u32 pct) noexcept
{
    if (dst == nullptr || cap == 0u)
    {
        return 0u;
    }
    if (pct > 100u)
    {
        pct = 100u;
    }
    char tmp[4] = {};
    u32 n = 0u;
    do
    {
        tmp[n++] = static_cast<char>('0' + (pct % 10u));
        pct /= 10u;
    } while (pct != 0u);
    u32 at = 0u;
    while (n > 0u && at + 1u < cap)
    {
        dst[at++] = tmp[--n];
    }
    if (at + 1u < cap)
    {
        dst[at++] = '%';
    }
    dst[at] = '\0';
    return at;
}

/// Write an uptime of `seconds`: "42s" in the first minute, then "7m",
/// "3h 12m", "2d 04h". Seconds stop after the first minute on purpose: the
/// desktop repaints about once a second when idle, and a seconds digit that
/// skips reads as stutter. Returns the length written. `cap` >= 12 holds
/// every value below 1000 days.
constexpr u32 FormatUptime(char* dst, u32 cap, u64 seconds) noexcept
{
    if (dst == nullptr || cap == 0u)
    {
        return 0u;
    }
    u32 at = 0u;
    auto put = [&](u64 v, bool pad2, char unit)
    {
        char tmp[20] = {};
        u32 n = 0u;
        do
        {
            tmp[n++] = static_cast<char>('0' + (v % 10u));
            v /= 10u;
        } while (v != 0u && n < sizeof(tmp));
        if (pad2 && n == 1u)
        {
            tmp[n++] = '0';
        }
        while (n > 0u && at + 1u < cap)
        {
            dst[at++] = tmp[--n];
        }
        if (at + 1u < cap)
        {
            dst[at++] = unit;
        }
    };
    auto space = [&]()
    {
        if (at + 1u < cap)
        {
            dst[at++] = ' ';
        }
    };
    const u64 days = seconds / 86400u;
    const u64 hours = (seconds / 3600u) % 24u;
    const u64 minutes = (seconds / 60u) % 60u;
    if (days != 0u)
    {
        put(days, false, 'd');
        space();
        put(hours, true, 'h');
    }
    else if (hours != 0u)
    {
        put(hours, false, 'h');
        space();
        put(minutes, true, 'm');
    }
    else if (minutes != 0u)
    {
        put(minutes, false, 'm');
    }
    else
    {
        put(seconds, false, 's');
    }
    dst[at] = '\0';
    return at;
}

} // namespace duetos::drivers::video
