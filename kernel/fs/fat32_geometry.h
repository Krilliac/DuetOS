#pragma once

#include "util/types.h"

/*
 * DuetOS — freestanding FAT32 BPB geometry validator.
 *
 * Single source of truth for the arithmetic preconditions every FAT32
 * reader, walker, and writer relies on:
 *   - bytes_per_sector is a power of two >= 512
 *   - sectors_per_cluster is a nonzero power of two
 *   - bytes_per_sector * sectors_per_cluster fits inside scratch_bytes
 *     without 32-bit wraparound
 *   - reserved_sectors >= 1, num_fats >= 1, fat_size_sectors >= 1
 *   - root_cluster >= 2
 *   - reserved_sectors + num_fats * fat_size_sectors fits in u32 and
 *     equals data_start_sector
 *   - total_sectors >= data_start_sector
 *
 * Keeping this header freestanding (types.h only) lets both the kernel
 * FAT32 driver (every Volume-building and I/O path) and host unit tests
 * compile the exact same checks without pulling in block/sched headers.
 */

namespace duetos::fs::fat32
{

inline constexpr u32 kMinSectorBytes = 512u;
inline constexpr u32 kDefaultScratchBytes = 4096u;
// FAT32 cluster numbers are 28-bit; the top nibble of a FAT entry or a
// dirent's first cluster is reserved and ignored (Microsoft FAT spec).
inline constexpr u32 kClusterNumberMask = 0x0FFFFFFFu;
// Most data clusters a FAT32 volume can have (cluster numbers 2..0x0FFFFFF6;
// 0x0FFFFFF7 is the bad-cluster mark). Larger counts are not FAT32.
inline constexpr u64 kMaxDataClusters = 0x0FFFFFF5u;

enum class GeometryStatus : u8
{
    Ok = 0,
    InvalidBytesPerSector,
    InvalidSectorsPerCluster,
    ClusterExceedsScratch,
    ZeroReservedSectors,
    ZeroNumFats,
    ZeroFatSize,
    InvalidRootCluster,
    DataStartOverflow,
    DataStartMismatch,
    TotalSectorsTooSmall,
    TooManyClusters,
};

struct Geometry
{
    u32 bytes_per_sector;
    u32 sectors_per_cluster;
    u32 reserved_sectors;
    u32 num_fats;
    u32 fat_size_sectors;
    u32 total_sectors;
    u32 root_cluster;
    u32 data_start_sector;
};

/// FAT32 sectors-per-FAT for a volume formatted from scratch, straight from
/// Microsoft fatgen103 ("FAT Volume Initialization"):
///
///   TmpVal1 = DskSize - (ReservedSectors + RootDirSectors)
///   TmpVal2 = (256 * SecPerClus) + NumFATs
///   TmpVal2 = TmpVal2 / 2                // FAT32 only: 4-byte FAT entries
///   FATSz   = (TmpVal1 + (TmpVal2 - 1)) / TmpVal2
///
/// FAT32 has no fixed root region (RootDirSectors = 0). Without the halving
/// step the FAT comes out half the size the cluster count needs and mtools /
/// Windows reject the volume ("Too few sectors in FAT"). The FAT12/FAT16
/// formatter formula (no halving) is not implemented in the kernel; this
/// helper is FAT32-only. Returns 0 on invalid input (zero cluster size or
/// FAT count, or a disk smaller than the reserved area).
[[nodiscard]] constexpr u32 ComputeFat32SizeSectors(u64 disk_sectors, u32 reserved_sectors, u32 sectors_per_cluster,
                                                    u32 num_fats)
{
    if (sectors_per_cluster == 0u || num_fats == 0u || disk_sectors <= reserved_sectors)
        return 0u;
    const u64 tmp_val_1 = disk_sectors - reserved_sectors; // RootDirSectors = 0
    const u64 tmp_val_2 = ((256ull * sectors_per_cluster) + num_fats) / 2ull;
    const u64 fat_size = (tmp_val_1 + (tmp_val_2 - 1ull)) / tmp_val_2;
    return fat_size > 0xFFFFFFFFull ? 0u : static_cast<u32>(fat_size);
}

[[nodiscard]] constexpr bool IsPowerOfTwo(u32 v)
{
    return v != 0u && (v & (v - 1u)) == 0u;
}

/// Overflow-safe computation of `reserved_sectors + num_fats * fat_size_sectors`.
/// Returns false if `out_data_start` is null or the 64-bit result exceeds u32 max.
[[nodiscard]] constexpr bool ComputeDataStartSector(u32 reserved_sectors, u32 num_fats, u32 fat_size_sectors,
                                                    u32* out_data_start)
{
    if (out_data_start == nullptr)
        return false;
    const u64 fat_extent = static_cast<u64>(num_fats) * static_cast<u64>(fat_size_sectors);
    if (fat_extent > 0xFFFFFFFFULL)
        return false;
    if (static_cast<u64>(reserved_sectors) > 0xFFFFFFFFULL - fat_extent)
        return false;
    *out_data_start = static_cast<u32>(static_cast<u64>(reserved_sectors) + fat_extent);
    return true;
}

[[nodiscard]] constexpr GeometryStatus CheckGeometry(const Geometry& g, u32 scratch_bytes = kDefaultScratchBytes)
{
    if (g.bytes_per_sector < kMinSectorBytes || !IsPowerOfTwo(g.bytes_per_sector))
        return GeometryStatus::InvalidBytesPerSector;
    if (!IsPowerOfTwo(g.sectors_per_cluster))
        return GeometryStatus::InvalidSectorsPerCluster;

    const u64 cluster_bytes = static_cast<u64>(g.bytes_per_sector) * static_cast<u64>(g.sectors_per_cluster);
    if (cluster_bytes == 0u || cluster_bytes > static_cast<u64>(scratch_bytes))
        return GeometryStatus::ClusterExceedsScratch;

    if (g.reserved_sectors == 0u)
        return GeometryStatus::ZeroReservedSectors;
    if (g.num_fats == 0u)
        return GeometryStatus::ZeroNumFats;
    if (g.fat_size_sectors == 0u)
        return GeometryStatus::ZeroFatSize;
    if (g.root_cluster < 2u)
        return GeometryStatus::InvalidRootCluster;

    u32 expected_data_start = 0u;
    if (!ComputeDataStartSector(g.reserved_sectors, g.num_fats, g.fat_size_sectors, &expected_data_start))
        return GeometryStatus::DataStartOverflow;
    if (g.data_start_sector != expected_data_start)
        return GeometryStatus::DataStartMismatch;
    if (g.total_sectors < g.data_start_sector)
        return GeometryStatus::TotalSectorsTooSmall;
    // Every cluster number must fit in 28 bits; per-volume tables (e.g. the
    // mount scan's windows) are sized from this bound.
    if ((static_cast<u64>(g.total_sectors) - g.data_start_sector) / g.sectors_per_cluster > kMaxDataClusters)
        return GeometryStatus::TooManyClusters;

    return GeometryStatus::Ok;
}

[[nodiscard]] constexpr bool ValidateGeometry(const Geometry& g, u32 scratch_bytes = kDefaultScratchBytes)
{
    return CheckGeometry(g, scratch_bytes) == GeometryStatus::Ok;
}

template <typename Vol>
    requires requires(const Vol& v) {
        static_cast<u32>(v.bytes_per_sector);
        static_cast<u32>(v.sectors_per_cluster);
        static_cast<u32>(v.reserved_sectors);
        static_cast<u32>(v.num_fats);
        static_cast<u32>(v.fat_size_sectors);
        static_cast<u32>(v.total_sectors);
        static_cast<u32>(v.root_cluster);
        static_cast<u32>(v.data_start_sector);
    }
[[nodiscard]] constexpr GeometryStatus CheckGeometry(const Vol& v, u32 scratch_bytes = kDefaultScratchBytes)
{
    const Geometry g{
        v.bytes_per_sector, v.sectors_per_cluster, v.reserved_sectors, v.num_fats,
        v.fat_size_sectors, v.total_sectors,       v.root_cluster,     v.data_start_sector,
    };
    return CheckGeometry(g, scratch_bytes);
}

template <typename Vol>
    requires requires(const Vol& v) {
        static_cast<u32>(v.bytes_per_sector);
        static_cast<u32>(v.sectors_per_cluster);
        static_cast<u32>(v.reserved_sectors);
        static_cast<u32>(v.num_fats);
        static_cast<u32>(v.fat_size_sectors);
        static_cast<u32>(v.total_sectors);
        static_cast<u32>(v.root_cluster);
        static_cast<u32>(v.data_start_sector);
    }
[[nodiscard]] constexpr bool ValidateGeometry(const Vol& v, u32 scratch_bytes = kDefaultScratchBytes)
{
    return CheckGeometry(v, scratch_bytes) == GeometryStatus::Ok;
}

[[nodiscard]] constexpr const char* GeometryStatusName(GeometryStatus s)
{
    switch (s)
    {
    case GeometryStatus::Ok:
        return "Ok";
    case GeometryStatus::InvalidBytesPerSector:
        return "InvalidBytesPerSector";
    case GeometryStatus::InvalidSectorsPerCluster:
        return "InvalidSectorsPerCluster";
    case GeometryStatus::ClusterExceedsScratch:
        return "ClusterExceedsScratch";
    case GeometryStatus::ZeroReservedSectors:
        return "ZeroReservedSectors";
    case GeometryStatus::ZeroNumFats:
        return "ZeroNumFats";
    case GeometryStatus::ZeroFatSize:
        return "ZeroFatSize";
    case GeometryStatus::InvalidRootCluster:
        return "InvalidRootCluster";
    case GeometryStatus::DataStartOverflow:
        return "DataStartOverflow";
    case GeometryStatus::DataStartMismatch:
        return "DataStartMismatch";
    case GeometryStatus::TotalSectorsTooSmall:
        return "TotalSectorsTooSmall";
    case GeometryStatus::TooManyClusters:
        return "TooManyClusters";
    }
    return "Unknown";
}

} // namespace duetos::fs::fat32
