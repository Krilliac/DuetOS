#pragma once

#include "util/types.h"

/*
 * Classify an attempt to read the sealed account store from the default
 * backend (RamVol file, ramfs seed node, in-memory fallback blob).
 *
 * Only a definite "not there" is NotFound: AuthInit then seeds and saves
 * defaults. Anything that exists but cannot be read whole (empty, a
 * directory, larger than the envelope cap, a short read) is Unreadable:
 * AuthInit keeps it untouched and blocks persistence for the boot, so a
 * truncated or torn auth.duet is never silently replaced by defaults.
 *
 * Pure, freestanding: header-only so the hosted tests pin the same table
 * the kernel uses.
 */

namespace duetos::core
{

enum class AuthStoreRead : u8
{
    NotFound,
    Ok,
    Unreadable,
};

/// Before reading: an existing node of `size` bytes, `is_dir` when it is a
/// directory (or any non-file node), against an envelope buffer of `cap`.
[[nodiscard]] constexpr AuthStoreRead AuthStoreClassifyNode(bool exists, bool is_dir, u64 size, u32 cap) noexcept
{
    if (!exists)
    {
        return AuthStoreRead::NotFound;
    }
    if (is_dir || size == 0 || size > cap)
    {
        return AuthStoreRead::Unreadable;
    }
    return AuthStoreRead::Ok;
}

/// After reading: `got` bytes came back for a node of `size` bytes. Anything
/// but the whole file (short read, error < 0, overlong) is Unreadable.
[[nodiscard]] constexpr AuthStoreRead AuthStoreClassifyRead(u64 size, i64 got) noexcept
{
    return (got >= 0 && static_cast<u64>(got) == size) ? AuthStoreRead::Ok : AuthStoreRead::Unreadable;
}

} // namespace duetos::core
