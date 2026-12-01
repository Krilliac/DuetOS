#pragma once

#include "util/types.h"

namespace duetos::fs::fat32::internal
{

inline constexpr u64 kFat32MaxFileSize = 0xFFFFFFFFull;
inline constexpr u32 kFat32AllocScanHardCap = 1000000u;

// Compute offset + len without ever evaluating an overflowing addition.
// `limit` is inclusive: an end exactly at the FAT32 32-bit size ceiling is
// valid. The caller may safely use `*out_end` only after a true result.
[[nodiscard]] constexpr bool CheckedWriteEnd(u64 offset, u64 len, u64 limit, u64* out_end)
{
    if (out_end == nullptr || offset > limit || len > limit - offset)
        return false;
    *out_end = offset + len;
    return true;
}

// Compute the number of addressable data clusters on a validated FAT32 volume.
[[nodiscard]] constexpr u32 VolumeDataClusterCount(u32 total_sectors, u32 data_start_sector, u32 sectors_per_cluster)
{
    if (sectors_per_cluster == 0u || total_sectors <= data_start_sector)
        return 0u;
    return (total_sectors - data_start_sector) / sectors_per_cluster;
}

// Validate a cluster index and compute its FAT sector offset and byte offset
// within that sector. Rejects reserved clusters (< 2), clusters whose FAT
// entry falls outside `fat_size_sectors`, and clusters beyond the volume's
// data region (when `data_clusters > 0`).
[[nodiscard]] constexpr bool CheckedFatEntryLocation(u32 cluster, u32 bytes_per_sector, u32 fat_size_sectors,
                                                     u32 data_clusters, u64* out_sec_off, u32* out_byte_in_sec)
{
    if (out_sec_off == nullptr || out_byte_in_sec == nullptr)
        return false;
    if (cluster < 2u || bytes_per_sector < 512u || (bytes_per_sector & 3u) != 0u || fat_size_sectors == 0u)
        return false;
    if (data_clusters != 0u && static_cast<u64>(cluster - 2u) >= static_cast<u64>(data_clusters))
        return false;
    const u64 byte_off = static_cast<u64>(cluster) * 4ull;
    const u64 sec_off = byte_off / static_cast<u64>(bytes_per_sector);
    if (sec_off >= static_cast<u64>(fat_size_sectors))
        return false;
    *out_sec_off = sec_off;
    *out_byte_in_sec = static_cast<u32>(byte_off % static_cast<u64>(bytes_per_sector));
    return true;
}

// Compute the exclusive upper cluster bound for `AllocateFreeCluster`:
// never exceeds the FAT table capacity, the volume's addressable data
// clusters (+2), or `kFat32AllocScanHardCap`.
[[nodiscard]] constexpr u32 CheckedAllocClusterCap(u32 bytes_per_sector, u32 fat_size_sectors, u32 total_sectors,
                                                   u32 data_start_sector, u32 sectors_per_cluster)
{
    if (bytes_per_sector < 512u || (bytes_per_sector & 3u) != 0u || fat_size_sectors == 0u || sectors_per_cluster == 0u)
        return 0u;
    const u64 entries_per_sector = static_cast<u64>(bytes_per_sector / 4u);
    const u64 max_fat_entries = static_cast<u64>(fat_size_sectors) * entries_per_sector;
    const u64 data_clusters = VolumeDataClusterCount(total_sectors, data_start_sector, sectors_per_cluster);
    if (data_clusters == 0u)
        return 0u;
    const u64 max_data_entry = data_clusters + 2ull;
    u64 cap = (max_fat_entries < max_data_entry) ? max_fat_entries : max_data_entry;
    if (cap > static_cast<u64>(kFat32AllocScanHardCap))
        cap = static_cast<u64>(kFat32AllocScanHardCap);
    return (cap <= 2ull) ? 0u : static_cast<u32>(cap);
}

// Overflow-safe check that a contiguous run of `count` 32-byte directory
// entries starting at byte offset `off` fits inside one `bytes_per_sector`
// sector.
[[nodiscard]] constexpr bool DirRunFitsInSector(u32 off, u32 count, u32 bytes_per_sector)
{
    if (count == 0u || bytes_per_sector < 32u || off > bytes_per_sector)
        return false;
    const u32 max_slots = (bytes_per_sector - off) / 32u;
    return count <= max_slots;
}

} // namespace duetos::fs::fat32::internal
