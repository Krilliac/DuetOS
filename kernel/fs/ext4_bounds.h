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

// Feature bits and superblock state flags governing ownership-gated ext4 writes.
inline constexpr u32 kFeatureCompatHasJournal = 0x0004u;
inline constexpr u32 kFeatureIncompatFiletype = 0x0002u;
inline constexpr u32 kFeatureIncompatExtents = 0x0040u;
inline constexpr u32 kFeatureIncompat64Bit = 0x0080u;
inline constexpr u32 kFeatureRoCompatSparseSuper = 0x0001u;
inline constexpr u32 kFeatureRoCompatLargeFile = 0x0002u;

inline constexpr u32 kSupportedWriteIncompatMask = kFeatureIncompatFiletype | kFeatureIncompatExtents;
inline constexpr u32 kSupportedWriteRoCompatMask = kFeatureRoCompatSparseSuper | kFeatureRoCompatLargeFile;

inline constexpr u16 kSuperblockStateValid = 0x0001u;  // EXT4_VALID_FS (clean unmount)
inline constexpr u16 kSuperblockStateError = 0x0002u;  // EXT4_ERROR_FS
inline constexpr u16 kSuperblockStateOrphan = 0x0004u; // EXT4_ORPHAN_FS

// Deterministic 8-byte DuetOS ownership prefix in superblock `s_uuid[0..8]`
// ("DUETOSE4"). Foreign ext4 partitions lack this marker and remain strictly
// read-only.
inline constexpr u8 kDuetosExt4UuidPrefix[8] = {0x44u, 0x55u, 0x45u, 0x54u, 0x4Fu, 0x53u, 0x45u, 0x34u};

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

// Fewest blocks a group may have (as mke2fs). One block of bitmap covers
// 8 * block_size blocks or inodes, which is the most.
inline constexpr u32 kMinBlocksPerGroup = 256u;

/// True when the superblock's group layout is one a writer may walk: an
/// allocation visits every group with the volume locked, so the number of
/// groups has to be bounded by what the device holds (`device_blocks`, in
/// filesystem blocks), never by the superblock alone.
[[nodiscard]] constexpr bool ValidateExt4GroupGeometry(u32 block_size, u32 blocks_per_group, u32 inodes_per_group,
                                                       u64 first_data_block, u64 block_count, u64 device_blocks)
{
    const u64 bitmap_bits = static_cast<u64>(block_size) * 8u;
    if (blocks_per_group < kMinBlocksPerGroup || blocks_per_group > bitmap_bits)
        return false;
    if (inodes_per_group == 0u || inodes_per_group > bitmap_bits)
        return false;
    return block_count > first_data_block + 1u && block_count <= device_blocks;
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

/// True when an ext4 superblock carries a DuetOS ownership marker: either the
/// deterministic 8-byte `kDuetosExt4UuidPrefix` in `s_uuid[0..8]` OR a volume
/// label prefixed with `"DUET"` or `"EXT4RW"`.
[[nodiscard]] constexpr bool Ext4OwnershipMarkerMatches(const u8 uuid[16], const char label[17])
{
    if (uuid != nullptr)
    {
        bool uuid_match = true;
        for (u32 i = 0; i < 8u; ++i)
        {
            if (uuid[i] != kDuetosExt4UuidPrefix[i])
            {
                uuid_match = false;
                break;
            }
        }
        if (uuid_match)
            return true;
    }
    if (label != nullptr)
    {
        if (label[0] == 'D' && label[1] == 'U' && label[2] == 'E' && label[3] == 'T')
            return true;
        if (label[0] == 'E' && label[1] == 'X' && label[2] == 'T' && label[3] == '4' && label[4] == 'R' &&
            label[5] == 'W')
            return true;
    }
    return false;
}

/// True when an ext4 volume's feature flags, mount state, and descriptor size
/// have no unsupported write hazards (no journal, no 64-bit GDT, no unsupported
/// INCOMPAT or RO_COMPAT bits, cleanly unmounted state == EXT4_VALID_FS).
[[nodiscard]] constexpr bool Ext4WriteFeaturesAllowed(u32 feature_compat, u32 feature_incompat, u32 feature_ro_compat,
                                                      u16 state, u16 desc_size)
{
    if ((feature_compat & kFeatureCompatHasJournal) != 0u)
        return false;
    if ((feature_incompat & kFeatureIncompatExtents) == 0u)
        return false;
    if ((feature_incompat & ~kSupportedWriteIncompatMask) != 0u)
        return false;
    if ((feature_ro_compat & ~kSupportedWriteRoCompatMask) != 0u)
        return false;
    if (state != kSuperblockStateValid)
        return false;
    if (desc_size != 32u)
        return false;
    return true;
}

/// Validate a filename for `Ext4CreateFile` / `Ext4Mkdir`:
/// 1..(max_name_cap - 1) bytes (1..127 for `Ext4DirEntry::name`), no `/`,
/// no `.` or `..`.
[[nodiscard]] constexpr bool Ext4ValidNewEntryName(const char* name, u32 max_name_cap, u32* out_len)
{
    if (name == nullptr || out_len == nullptr || max_name_cap <= 1u)
        return false;
    u32 len = 0u;
    while (name[len] != '\0')
    {
        if (name[len] == '/')
            return false;
        ++len;
        if (len >= max_name_cap)
            return false;
    }
    if (len == 0u)
        return false;
    if (name[0] == '.' && (len == 1u || (len == 2u && name[1] == '.')))
        return false;
    *out_len = len;
    return true;
}

} // namespace duetos::fs::ext4
