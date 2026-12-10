#pragma once

/*
 * DuetOS — pure registry change-notification path/subtree/filter matcher.
 *
 * Freestanding, zero-kernel-dependency header shared between
 * kernel/subsystems/win32/registry.cpp and tests/host/test_win32_wave6.cpp
 * so host unit tests exercise the exact kernel matching logic.
 */

#include "util/types.h"

namespace duetos::subsystems::win32::registry
{

/// Win32 REG_NOTIFY_CHANGE_* filter bits (match advapi32 / Windows SDK).
inline constexpr u32 kRegNotifyChangeName = 0x1u;
inline constexpr u32 kRegNotifyChangeAttributes = 0x2u;
inline constexpr u32 kRegNotifyChangeLastSet = 0x4u;
inline constexpr u32 kRegNotifyChangeSecurity = 0x8u;
inline constexpr u32 kRegNotifyValidMask =
    kRegNotifyChangeName | kRegNotifyChangeAttributes | kRegNotifyChangeLastSet | kRegNotifyChangeSecurity;

/// Flags packed into SYS_REGISTRY kOpNotifyChangeKey's rdx argument.
inline constexpr u64 kRegNotifyFlagWatchSubtree = 1ULL << 0;
inline constexpr u64 kRegNotifyFlagAsync = 1ULL << 1;
inline constexpr u64 kRegNotifyValidFlags = kRegNotifyFlagWatchSubtree | kRegNotifyFlagAsync;

constexpr bool RegistryNotifyFilterValid(u32 notify_filter)
{
    return notify_filter != 0u && (notify_filter & ~kRegNotifyValidMask) == 0u;
}

constexpr bool RegistryNotifyFlagsValid(u64 flags)
{
    return (flags & ~kRegNotifyValidFlags) == 0u;
}

namespace detail
{

constexpr char WatchAsciiLower(char c)
{
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

struct WatchPathSpan
{
    const char* ptr;
    u64 len;
};

constexpr WatchPathSpan NormalizeWatchPath(const char* path)
{
    if (path == nullptr)
        return {"", 0u};
    u64 start = 0u;
    while (path[start] == '\\')
        ++start;
    u64 end = start;
    while (path[end] != '\0')
        ++end;
    while (end > start && path[end - 1u] == '\\')
        --end;
    return {path + start, end - start};
}

} // namespace detail

/// True iff a registry mutation `(event_root, event_path, event_mask)` matches
/// a registered watch `(watch_root, watch_path, watch_subtree, watch_filter)`.
///
/// Rules:
///   - `watch_root` must equal `event_root` and `(watch_filter & event_mask)`
///     must be non-zero.
///   - Leading and trailing backslashes on either path are ignored; comparison
///     is ASCII case-insensitive.
///   - When `!watch_subtree`, `watch_path` and `event_path` must match exactly.
///   - When `watch_subtree`:
///       * an empty `watch_path` (predefined hive root) matches any key in
///         that hive;
///       * otherwise `event_path` must equal `watch_path` OR begin with
///         `watch_path` followed immediately by `'\\'` (so `"Software"` never
///         matches `"Software2"`).
constexpr bool RegistryWatchMatches(u64 watch_root, const char* watch_path, bool watch_subtree, u32 watch_filter,
                                    u64 event_root, const char* event_path, u32 event_mask)
{
    if (watch_root != event_root)
        return false;
    if ((watch_filter & event_mask) == 0u)
        return false;

    const detail::WatchPathSpan w = detail::NormalizeWatchPath(watch_path);
    const detail::WatchPathSpan e = detail::NormalizeWatchPath(event_path);

    if (!watch_subtree)
    {
        if (w.len != e.len)
            return false;
        for (u64 i = 0u; i < w.len; ++i)
        {
            if (detail::WatchAsciiLower(w.ptr[i]) != detail::WatchAsciiLower(e.ptr[i]))
                return false;
        }
        return true;
    }

    if (w.len == 0u)
        return true;
    if (e.len < w.len)
        return false;
    for (u64 i = 0u; i < w.len; ++i)
    {
        if (detail::WatchAsciiLower(w.ptr[i]) != detail::WatchAsciiLower(e.ptr[i]))
            return false;
    }
    if (e.len == w.len)
        return true;
    return e.ptr[w.len] == '\\';
}

} // namespace duetos::subsystems::win32::registry
