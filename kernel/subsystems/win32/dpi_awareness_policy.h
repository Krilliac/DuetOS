#pragma once

#include "util/types.h"

/*
 * Win32 process DPI-awareness policy (pure, header-only, host-testable).
 *
 * Windows fixes a process's DPI awareness exactly once: either the
 * RT_MANIFEST declares it, or the first successful SetProcessDPIAware /
 * SetProcessDpiAwareness / SetProcessDpiAwarenessContext call does. Every
 * later attempt fails (E_ACCESSDENIED / ERROR_ACCESS_DENIED).
 *
 * The state is one byte on core::Process (`win32_dpi_state`): the low two
 * bits are the value, bit 7 means locked. Values match
 * core::ManifestInfo::DpiAwareness and PROCESS_DPI_AWARENESS, with
 * 3 = per-monitor V2.
 *
 * Users: SpawnPeCommon (seed from the manifest), dpi_syscall.cpp
 * (SYS_WIN32_DPI_AWARENESS), userland/libs/common/duet_dpi.h (mirrors the
 * constants; tests/host/test_win32_dpi_awareness.cpp pins them).
 *
 * Context: any. constexpr, no state. Not an authority decision: DPI
 * awareness only shapes what the process is told about scaling.
 */

namespace duetos::subsystems::win32
{

inline constexpr u8 kDpiStateValueMask = 0x03;
inline constexpr u8 kDpiStateLocked = 0x80;
inline constexpr u32 kDpiValueMax = 3; // per-monitor V2

inline constexpr u32 kDpiOpGet = 0;
inline constexpr u32 kDpiOpSet = 1;
inline constexpr i64 kDpiErrInvalid = -1;
inline constexpr i64 kDpiErrAlreadySet = -2;

enum class DpiSetResult : u8
{
    Applied,
    AlreadySet,
    Invalid
};

// Initial state from the parsed manifest value (ManifestInfo::DpiAwareness
// cast to u8). An Unaware manifest, or no manifest, leaves the state
// unlocked so the process may still opt in through the Set* APIs.
constexpr u8 DpiStateFromManifest(u8 manifest_value)
{
    const u8 v = static_cast<u8>(manifest_value & kDpiStateValueMask);
    return v == 0 ? u8{0} : static_cast<u8>(kDpiStateLocked | v);
}

// Successor of `current` for a SET of `requested`. On Applied, `next` is
// written; otherwise it is left untouched.
constexpr DpiSetResult DpiAwarenessNextState(u8 current, u32 requested, u8& next)
{
    if (requested > kDpiValueMax)
        return DpiSetResult::Invalid;
    if ((current & kDpiStateLocked) != 0)
        return DpiSetResult::AlreadySet;
    next = static_cast<u8>(kDpiStateLocked | static_cast<u8>(requested));
    return DpiSetResult::Applied;
}

} // namespace duetos::subsystems::win32
