#pragma once

#include "util/types.h"

/*
 * DuetOS — freestanding NTFS geometry and streaming-read bounds helpers.
 *
 * Pure arithmetic/validation helpers shared verbatim between
 * `kernel/fs/ntfs.cpp` and `tests/host/test_fs_ext4_ntfs_session_hardening.cpp`.
 */

namespace duetos::fs::ntfs
{

[[nodiscard]] constexpr bool IsNtfsPowerOfTwo(u32 v)
{
    return v != 0u && (v & (v - 1u)) == 0u;
}

/// Validate that the NTFS VBR's declared `vbr_bytes_per_sector` matches the
/// underlying block device's native `device_sector_size` and fits inside the
/// driver's scratch window. Prevents 4Kn-device vs 512B-VBR read overflows
/// and 512B-device vs 4096B-VBR stale-scratch reads.
[[nodiscard]] constexpr bool ValidateNtfsSectorGeometry(u32 vbr_bytes_per_sector, u32 device_sector_size,
                                                        u32 sectors_per_cluster, u32 scratch_bytes)
{
    if (!IsNtfsPowerOfTwo(device_sector_size) || device_sector_size < 256u || device_sector_size > scratch_bytes)
        return false;
    if (vbr_bytes_per_sector != device_sector_size)
        return false;
    if (!IsNtfsPowerOfTwo(sectors_per_cluster) || sectors_per_cluster == 0u || sectors_per_cluster > 128u)
        return false;
    return true;
}

/// Overflow-safe sector-count calculation for `ReadRunStreamBytes`.
/// Clamps `left` against `max_window_sectors * bps - in_sector` BEFORE
/// adding `in_sector` or `bps - 1`, eliminating 64-bit wraparound when
/// `left` approaches `UINT64_MAX`.
[[nodiscard]] constexpr bool ComputeRunReadChunkSectors(u32 in_sector, u64 left, u32 bps, u32 max_window_sectors,
                                                        u64* out_need_sectors)
{
    if (out_need_sectors == nullptr || bps == 0u || max_window_sectors == 0u || in_sector >= bps || left == 0u)
        return false;
    const u64 max_window_bytes = static_cast<u64>(max_window_sectors) * static_cast<u64>(bps);
    const u64 max_copy_bytes = max_window_bytes - static_cast<u64>(in_sector);
    const u64 bounded_left = (left < max_copy_bytes) ? left : max_copy_bytes;
    const u64 need_bytes = static_cast<u64>(in_sector) + bounded_left;
    const u64 need_sectors = (need_bytes + static_cast<u64>(bps - 1u)) / static_cast<u64>(bps);
    if (need_sectors == 0u || need_sectors > static_cast<u64>(max_window_sectors))
        return false;
    *out_need_sectors = need_sectors;
    return true;
}

} // namespace duetos::fs::ntfs
