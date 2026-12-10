#pragma once

#include "util/types.h"

/*
 * DuetOS VFS — canonical path and component length bounds.
 *
 * Pure, freestanding, zero-allocation helpers shared by the kernel VFS
 * (`kernel/fs/vfs.cpp`, `kernel/fs/mount.cpp`, `kernel/fs/vfs.h`) and
 * host-side ASan+UBSan tests.
 *
 * Design constraints:
 *   - `kVfsMaxComponentLen = 255u`: matches POSIX `NAME_MAX`, NTFS,
 *     ext4, and exFAT (lifted from the legacy 127-byte cap).
 *   - `kVfsMaxPathLen = 1024u`: bounded total path length so callers
 *     can iterate components in-place or with a single 256-byte scratch
 *     buffer while keeping every kernel stack frame well under 2 KiB.
 *   - All helpers fail closed without silent truncation on overlong
 *     components, overlong paths, undersized buffers, or null pointers.
 */

namespace duetos::fs
{

/// Maximum length in bytes of a single VFS path component (excluding NUL),
/// matching POSIX `NAME_MAX`, NTFS, ext4, and exFAT.
inline constexpr u32 kVfsMaxComponentLen = 255u;

/// Maximum length in bytes of a full VFS path (excluding NUL).
inline constexpr u32 kVfsMaxPathLen = 1024u;

/// Maximum number of non-empty path components permitted in one VFS path.
inline constexpr u32 kVfsMaxPathDepth = 64u;

/// Result status returned by `SplitNextComponentBounded`.
enum class PathSplitStatus : u8
{
    Component = 0,        ///< Extracted a valid component (`1..kVfsMaxComponentLen` bytes)
    End = 1,              ///< Reached NUL or `path_max` with no more components
    ComponentTooLong = 2, ///< Component length exceeded `kVfsMaxComponentLen` (or caller buffer)
    PathTooLong = 3,      ///< Path exceeded `kVfsMaxPathLen` bytes without terminating
    InvalidArg = 4,       ///< Null pointer, zero `path_max`, bad cursor, or tiny buffer
};

/// Zero-copy slice describing one component within a caller-owned path buffer.
struct PathComponentSpan
{
    u64 offset = 0u;
    u32 length = 0u;
    bool valid = false;
};

/// True iff `component_len` is a valid non-empty VFS component length
/// (`1 <= component_len <= kVfsMaxComponentLen`).
[[nodiscard]] constexpr bool ValidateComponentLength(u64 component_len) noexcept
{
    return component_len > 0u && component_len <= static_cast<u64>(kVfsMaxComponentLen);
}

/// True iff `path[start .. start + len)` is the single-dot component `"."`.
[[nodiscard]] constexpr bool IsDotComponent(const char* path, u64 start, u32 len) noexcept
{
    return path != nullptr && len == 1u && path[start] == '.';
}

/// True iff `path[start .. start + len)` is the parent traversal component `".."`.
[[nodiscard]] constexpr bool IsDotDotComponent(const char* path, u64 start, u32 len) noexcept
{
    return path != nullptr && len == 2u && path[start] == '.' && path[start + 1u] == '.';
}

/// Zero-copy bounded component splitter.
///
/// Advances `*cursor` over redundant `'/'` separators in `path[0 .. path_max)`
/// and reports the next component span via `*out_span` without allocating any
/// stack buffer.
///
/// Boundedness rules:
///   - When `path_max <= kVfsMaxPathLen`, reaching `path_max` acts as an
///     explicit caller-requested scan cap (returning `End` once consumed).
///   - When `path_max > kVfsMaxPathLen`, the scan still enforces
///     `kVfsMaxPathLen` as a hard ceiling and returns `PathTooLong` if `path`
///     has not reached `'\0'` at index `kVfsMaxPathLen`.
///   - Any component with length `> kVfsMaxComponentLen` (255) fails closed
///     with `ComponentTooLong`.
[[nodiscard]] constexpr PathSplitStatus SplitNextComponentBounded(const char* path, u64 path_max, u64* cursor,
                                                                  PathComponentSpan* out_span) noexcept
{
    if (out_span != nullptr)
    {
        *out_span = PathComponentSpan{};
    }
    if (path == nullptr || path_max == 0u || cursor == nullptr || out_span == nullptr)
    {
        return PathSplitStatus::InvalidArg;
    }

    const bool enforce_path_cap = (path_max > static_cast<u64>(kVfsMaxPathLen));
    const u64 limit = enforce_path_cap ? static_cast<u64>(kVfsMaxPathLen) : path_max;

    if (*cursor > limit)
    {
        return enforce_path_cap ? PathSplitStatus::PathTooLong : PathSplitStatus::InvalidArg;
    }

    u64 i = *cursor;
    while (i < limit && path[i] == '/')
    {
        ++i;
    }
    if (i >= limit)
    {
        if (enforce_path_cap && path[limit] != '\0')
        {
            return PathSplitStatus::PathTooLong;
        }
        *cursor = i;
        return PathSplitStatus::End;
    }
    if (path[i] == '\0')
    {
        *cursor = i;
        return PathSplitStatus::End;
    }

    const u64 start = i;
    while (i < limit && path[i] != '\0' && path[i] != '/')
    {
        ++i;
    }

    const u64 comp_len = i - start;
    if (!ValidateComponentLength(comp_len))
    {
        return PathSplitStatus::ComponentTooLong;
    }

    // If the scan stopped right at `kVfsMaxPathLen` under a larger `path_max`,
    // check whether the underlying string continues past `kVfsMaxPathLen`.
    if (enforce_path_cap && i == limit && path[limit] != '\0')
    {
        if (path[limit] != '/' && comp_len == static_cast<u64>(kVfsMaxComponentLen))
        {
            return PathSplitStatus::ComponentTooLong;
        }
        return PathSplitStatus::PathTooLong;
    }

    out_span->offset = start;
    out_span->length = static_cast<u32>(comp_len);
    out_span->valid = true;
    *cursor = i;
    return PathSplitStatus::Component;
}

/// Copying overload of `SplitNextComponentBounded` for callers whose backend
/// API requires a NUL-terminated component string (e.g. `char comp[kVfsMaxComponentLen + 1]`).
/// Always NUL-terminates `out_buf` when `out_buf != nullptr && out_cap > 0`,
/// and never silently truncates a component that does not fit in `out_cap`.
[[nodiscard]] constexpr PathSplitStatus SplitNextComponentBounded(const char* path, u64 path_max, u64* cursor,
                                                                  char* out_buf, u32 out_cap, u32* out_len) noexcept
{
    if (out_len != nullptr)
    {
        *out_len = 0u;
    }
    if (out_buf != nullptr && out_cap > 0u)
    {
        out_buf[0] = '\0';
    }
    if (out_buf == nullptr || out_cap < 2u || out_len == nullptr)
    {
        return PathSplitStatus::InvalidArg;
    }

    u64 next_cursor = (cursor != nullptr) ? *cursor : 0u;
    PathComponentSpan span{};
    const PathSplitStatus st = SplitNextComponentBounded(path, path_max, &next_cursor, &span);
    if (st != PathSplitStatus::Component)
    {
        if (st == PathSplitStatus::End && cursor != nullptr)
        {
            *cursor = next_cursor;
        }
        return st;
    }

    if (span.length >= out_cap)
    {
        return PathSplitStatus::ComponentTooLong;
    }

    for (u32 k = 0u; k < span.length; ++k)
    {
        out_buf[k] = path[span.offset + static_cast<u64>(k)];
    }
    out_buf[span.length] = '\0';
    *out_len = span.length;
    *cursor = next_cursor;
    return PathSplitStatus::Component;
}

/// Validate an entire VFS path in one zero-allocation pass:
///   - `path != nullptr` and `path_max > 0`
///   - Total path length `<= kVfsMaxPathLen` (when `path_max > kVfsMaxPathLen`)
///   - Every component length in `1..kVfsMaxComponentLen` (1..255)
///   - Total component depth `<= kVfsMaxPathDepth` (64)
///   - Optionally rejects `".."` traversal components when `reject_dotdot == true`
[[nodiscard]] constexpr bool ValidatePathComponentsBounded(const char* path, u64 path_max,
                                                           bool reject_dotdot = false) noexcept
{
    if (path == nullptr || path_max == 0u)
    {
        return false;
    }
    u64 cursor = 0u;
    u32 depth = 0u;
    for (;;)
    {
        PathComponentSpan span{};
        const PathSplitStatus st = SplitNextComponentBounded(path, path_max, &cursor, &span);
        if (st == PathSplitStatus::End)
        {
            return true;
        }
        if (st != PathSplitStatus::Component)
        {
            return false;
        }
        if (reject_dotdot && IsDotDotComponent(path, span.offset, span.length))
        {
            return false;
        }
        ++depth;
        if (depth > kVfsMaxPathDepth)
        {
            return false;
        }
    }
}

} // namespace duetos::fs
