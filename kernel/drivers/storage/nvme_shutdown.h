#pragma once

#include "util/types.h"

/*
 * DuetOS -- NVMe normal-shutdown bit helpers (pure, freestanding,
 * host-testable).
 *
 * NVMe Base Specification: Controller Configuration CC.SHN (bits 15:14)
 * and Controller Status CSTS.SHST (bits 3:2). The host writes CC.SHN = 01b ("normal shutdown notification") and
 * polls CSTS.SHST until it reads 10b ("shutdown processing complete");
 * only then has the controller committed its volatile write cache and
 * FTL state. A bare CC.EN = 0 is a controller reset, not a shutdown.
 */

namespace duetos::drivers::storage
{

inline constexpr u32 kNvmeCcShnMask = 3u << 14;
inline constexpr u32 kNvmeCcShnNormal = 1u << 14;
inline constexpr u32 kNvmeCstsShstMask = 3u << 2;
inline constexpr u32 kNvmeShstComplete = 2u; // CSTS.SHST value (after the shift)

// Floor when RTD3E (Identify Controller bytes 91:88) is 0 or not cached,
// and a hard cap so a wedged controller cannot hang reboot for ever.
inline constexpr u64 kNvmeShutdownFloorMs = 5000;
inline constexpr u64 kNvmeShutdownCapMs = 60000;

/// `cc` with SHN replaced by 01b; every other CC field kept.
constexpr u32 NvmeCcWithNormalShutdown(u32 cc)
{
    return (cc & ~kNvmeCcShnMask) | kNvmeCcShnNormal;
}

/// CSTS.SHST as 0..3.
constexpr u32 NvmeCstsShutdownState(u32 csts)
{
    return (csts & kNvmeCstsShstMask) >> 2;
}

/// True iff the controller reports shutdown complete. An all-ones read
/// (device gone / surprise removal) is never "complete".
constexpr bool NvmeCstsShutdownDone(u32 csts)
{
    return csts != 0xFFFFFFFFu && NvmeCstsShutdownState(csts) == kNvmeShstComplete;
}

/// Poll budget in ms for a controller advertising RTD3E = `rtd3e_us`
/// microseconds: max(floor, RTD3E) capped at the hard cap.
constexpr u64 NvmeShutdownBudgetMs(u32 rtd3e_us)
{
    const u64 ms = (static_cast<u64>(rtd3e_us) + 999u) / 1000u;
    if (ms < kNvmeShutdownFloorMs)
        return kNvmeShutdownFloorMs;
    return ms > kNvmeShutdownCapMs ? kNvmeShutdownCapMs : ms;
}

} // namespace duetos::drivers::storage
