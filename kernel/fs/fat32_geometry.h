#pragma once

#include "util/types.h"

/*
 * DuetOS — freestanding FAT32 BPB geometry validator.
 *
 * Single source of truth for the arithmetic preconditions every FAT32
 * reader, walker, and writer relies on:
 *   - bytes_per_sector is a power of two in [512, kMaxSectorBytes]
 *   - sectors_per_cluster is a nonzero power of two
 *   - bytes_per_sector * sectors_per_cluster is at most max_cluster_bytes
 *     (kMaxClusterBytes unless the caller asks for less), computed without
 *     32-bit wraparound. A cluster may be larger than the driver's staging
 *     buffer: cluster contents are only ever moved in the pieces
 *     NextClusterPiece hands out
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
// Largest logical sector the driver handles. One sector always fits the
// staging buffer (fat32_internal.h pins kScratchBytes against this).
inline constexpr u32 kMaxSectorBytes = 4096u;
// Largest cluster the format allows (128 sectors of 512 bytes). Windows and
// mkfs.fat use 8 to 32 KiB above 8 GiB, and 64 KiB on request.
inline constexpr u32 kMaxClusterBytes = 65536u;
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
    ClusterTooLarge,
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

[[nodiscard]] constexpr GeometryStatus CheckGeometry(const Geometry& g, u32 max_cluster_bytes = kMaxClusterBytes)
{
    if (g.bytes_per_sector < kMinSectorBytes || g.bytes_per_sector > kMaxSectorBytes ||
        !IsPowerOfTwo(g.bytes_per_sector))
        return GeometryStatus::InvalidBytesPerSector;
    if (!IsPowerOfTwo(g.sectors_per_cluster))
        return GeometryStatus::InvalidSectorsPerCluster;

    const u64 cluster_bytes = static_cast<u64>(g.bytes_per_sector) * static_cast<u64>(g.sectors_per_cluster);
    if (cluster_bytes == 0u || cluster_bytes > static_cast<u64>(max_cluster_bytes))
        return GeometryStatus::ClusterTooLarge;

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

[[nodiscard]] constexpr bool ValidateGeometry(const Geometry& g, u32 max_cluster_bytes = kMaxClusterBytes)
{
    return CheckGeometry(g, max_cluster_bytes) == GeometryStatus::Ok;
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
[[nodiscard]] constexpr GeometryStatus CheckGeometry(const Vol& v, u32 max_cluster_bytes = kMaxClusterBytes)
{
    const Geometry g{
        v.bytes_per_sector, v.sectors_per_cluster, v.reserved_sectors, v.num_fats,
        v.fat_size_sectors, v.total_sectors,       v.root_cluster,     v.data_start_sector,
    };
    return CheckGeometry(g, max_cluster_bytes);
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
[[nodiscard]] constexpr bool ValidateGeometry(const Vol& v, u32 max_cluster_bytes = kMaxClusterBytes)
{
    return CheckGeometry(v, max_cluster_bytes) == GeometryStatus::Ok;
}

/// One block transfer inside a data cluster (NextClusterPiece).
struct ClusterPiece
{
    u64 lba;     ///< first sector to transfer
    u32 sectors; ///< sector count, at least 1; always fits the staging buffer
    u32 skip;    ///< offset in the staging buffer of the first wanted byte
    u32 bytes;   ///< wanted bytes in this piece, at least 1
    bool whole;  ///< the wanted bytes fill every sector: a write needs no read first
};

/// The piece of a cluster that starts at byte `offset` and covers up to
/// `want` bytes. Pieces never cross a `staging_bytes` boundary of the cluster,
/// which is what bounds them: skip <= offset % staging_bytes, so
/// skip + bytes <= staging_bytes, and staging_bytes is a whole number of
/// sectors. Every path that moves cluster contents must use this; one that
/// transfers a whole cluster at once overruns the staging buffer as soon as a
/// volume has clusters larger than it. Callers loop, advancing by out->bytes.
/// False on a null `out`, an offset at or past the end of the cluster,
/// `want` == 0, or sizes that are not multiples of each other.
[[nodiscard]] constexpr bool NextClusterPiece(u64 cluster_lba, u32 bytes_per_sector, u32 cluster_bytes, u64 offset,
                                              u64 want, u32 staging_bytes, ClusterPiece* out)
{
    if (out == nullptr || !IsPowerOfTwo(bytes_per_sector) || !IsPowerOfTwo(staging_bytes) ||
        staging_bytes < bytes_per_sector || cluster_bytes % bytes_per_sector != 0u || offset >= cluster_bytes ||
        want == 0u)
        return false;
    const u32 off = static_cast<u32>(offset);
    const u32 left_in_cluster = cluster_bytes - off;
    const u32 left_in_window = staging_bytes - off % staging_bytes;
    u32 n = (left_in_cluster < left_in_window) ? left_in_cluster : left_in_window;
    if (want < n)
        n = static_cast<u32>(want);
    const u32 skip = off % bytes_per_sector;
    out->lba = cluster_lba + off / bytes_per_sector;
    out->sectors = (skip + n + bytes_per_sector - 1u) / bytes_per_sector;
    out->skip = skip;
    out->bytes = n;
    out->whole = skip == 0u && n % bytes_per_sector == 0u;
    return true;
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
    case GeometryStatus::ClusterTooLarge:
        return "ClusterTooLarge";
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
