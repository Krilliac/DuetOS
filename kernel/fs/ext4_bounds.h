#pragma once

#include "util/types.h"

/*
 * DuetOS — freestanding ext4 geometry and bounds predicates.
 *
 * Pure arithmetic/validation helpers shared verbatim between
 * `kernel/fs/ext4.cpp` and `tests/host/test_fs_ext4_ntfs_session_hardening.cpp`.
 */

namespace duetos::fs::ext4
{

inline constexpr u32 kMaxRootDirBlocks = 64u;

[[nodiscard]] constexpr bool IsPowerOfTwoU32(u32 v)
{
    return v != 0u && (v & (v - 1u)) == 0u;
}

/// Validate a block device's native sector size before reading the
/// 2048-byte superblock probe window into `scratch_bytes`.
/// Requires power-of-two sector_size that divides `scratch_bytes` so
/// `sector_count * sector_size` can never overrun the probe buffer.
[[nodiscard]] constexpr bool ValidateExt4ProbeSectorSize(u32 sector_size, u32 scratch_bytes, u32* out_sector_count)
{
    if (out_sector_count == nullptr || scratch_bytes == 0u)
        return false;
    if (!IsPowerOfTwoU32(sector_size) || sector_size < 512u || sector_size > scratch_bytes)
        return false;
    if ((scratch_bytes % sector_size) != 0u)
        return false;
    *out_sector_count = scratch_bytes / sector_size;
    return true;
}

/// Validate probed ext4 block and inode geometry against the device's
/// native sector size and the driver's block scratch capacity.
[[nodiscard]] constexpr bool ValidateExt4BlockGeometry(u32 block_size, u32 sector_size, u16 inode_size,
                                                       u32 block_scratch_bytes)
{
    if (!IsPowerOfTwoU32(block_size) || block_size < 1024u || block_size > block_scratch_bytes)
        return false;
    if (!IsPowerOfTwoU32(sector_size) || sector_size == 0u || block_size < sector_size ||
        (block_size % sector_size) != 0u)
        return false;
    if (inode_size < 128u || static_cast<u32>(inode_size) > block_size)
        return false;
    return true;
}

/// True when an on-disk ext4 directory entry name can be matched without
/// truncation or embedded NUL / slash smuggling.
[[nodiscard]] constexpr bool Ext4DirentNameMatchable(const u8* name_bytes, u8 name_len, u32 max_name_cap)
{
    if (name_bytes == nullptr || name_len == 0u || max_name_cap == 0u)
        return false;
    if (static_cast<u32>(name_len) >= max_name_cap)
        return false;
    for (u8 i = 0; i < name_len; ++i)
    {
        if (name_bytes[i] == 0u || name_bytes[i] == '/')
            return false;
    }
    return true;
}

} // namespace duetos::fs::ext4
