#pragma once

#include "util/types.h"

/*
 * DuetOS — NVMe Multi-Namespace Pure Freestanding Parsers.
 *
 * Host-testable, zero-dependency helpers decoding NVMe Base Spec 1.4
 * Identify payloads:
 *   - CNS 0x02 (Active Namespace ID List, §5.15.2.2 / §5.17.2.2):
 *     1024 little-endian u32 NSIDs terminated at the first 0 entry.
 *   - CNS 0x00 (Identify Namespace Data Structure, §5.15.2.1):
 *     NSZE, NCAP, FLBAS, LBAF[flbas & 0xF].LBADS / MS, NGUID, EUI64.
 *
 * Pure freestanding C++23: depends only on `util/types.h` so both the
 * bare-metal kernel NVMe driver and host unit tests compile the exact
 * same parsing logic.
 */

namespace duetos::drivers::storage
{

inline constexpr u32 kNvmeMaxNamespaces = 8u;
inline constexpr u8 kNvmeCnsIdentifyNs = 0x00u;
inline constexpr u8 kNvmeCnsIdentifyCtrl = 0x01u;
inline constexpr u8 kNvmeCnsActiveNsList = 0x02u;
inline constexpr u32 kNvmeIdentifyPageBytes = 4096u;
inline constexpr u32 kNvmeActiveNsListMaxEntries = 1024u;
inline constexpr u32 kNvmeBroadcastNsid = 0xFFFFFFFFu;

inline constexpr u32 kNvmeMinLbads = 9u;  // 512 bytes
inline constexpr u32 kNvmeMaxLbads = 12u; // 4096 bytes

struct NvmeNamespaceDesc
{
    u32 nsid;
    u64 sector_count;
    u64 capacity_sectors;
    u32 sector_size;
    u8 flbas;
    u16 metadata_bytes;
    u8 nguid[16];
    u8 eui64[8];
    bool active;
};

namespace detail
{

inline constexpr u16 NvmeReadLe16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8u));
}

inline constexpr u32 NvmeReadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

inline constexpr u64 NvmeReadLe64(const u8* p)
{
    return static_cast<u64>(p[0]) | (static_cast<u64>(p[1]) << 8u) | (static_cast<u64>(p[2]) << 16u) |
           (static_cast<u64>(p[3]) << 24u) | (static_cast<u64>(p[4]) << 32u) | (static_cast<u64>(p[5]) << 40u) |
           (static_cast<u64>(p[6]) << 48u) | (static_cast<u64>(p[7]) << 56u);
}

} // namespace detail

/// Decode an NVMe Identify CNS=0x02 (Active Namespace ID List) 4 KiB page.
/// Reads up to 1024 little-endian u32 NSIDs, stopping immediately at the first
/// 0 entry per NVMe Base Spec §5.17.2.2, skipping broadcast (0xFFFFFFFF) and
/// duplicate NSIDs, and capping output cleanly at `cap`.
/// Returns the number of unique active NSIDs written to `out_nsids`.
inline u32 NvmeParseActiveNamespaceList(const u8 page[kNvmeIdentifyPageBytes], u32* out_nsids, u32 cap)
{
    if (page == nullptr || out_nsids == nullptr || cap == 0u)
    {
        return 0u;
    }

    u32 count = 0u;
    for (u32 i = 0u; i < kNvmeActiveNsListMaxEntries; ++i)
    {
        const u32 nsid = detail::NvmeReadLe32(page + static_cast<usize>(i) * 4u);
        if (nsid == 0u)
        {
            break;
        }
        if (nsid == kNvmeBroadcastNsid)
        {
            continue;
        }
        bool duplicate = false;
        for (u32 j = 0u; j < count; ++j)
        {
            if (out_nsids[j] == nsid)
            {
                duplicate = true;
                break;
            }
        }
        if (duplicate)
        {
            continue;
        }
        if (count >= cap)
        {
            break;
        }
        out_nsids[count] = nsid;
        ++count;
    }
    return count;
}

/// Decode an NVMe Identify CNS=0x00 (Identify Namespace) 4 KiB page for `nsid`.
/// Extracts NSZE (0..7), NCAP (8..15), FLBAS (26), NGUID (104..119),
/// EUI64 (120..127), and LBAF[flbas & 0x0F] (128 + idx*4): MS (0..1) and
/// LBADS (byte +2). Validates LBADS in [9..12] (512..4096 B sectors);
/// rejects unsupported LBADS, nsid == 0, broadcast nsid, or NSZE == 0 cleanly
/// with `out->active = false` and returns false.
inline bool NvmeParseIdentifyNamespace(u32 nsid, const u8 page[kNvmeIdentifyPageBytes], NvmeNamespaceDesc* out)
{
    if (out != nullptr)
    {
        *out = NvmeNamespaceDesc{};
    }
    if (nsid == 0u || nsid == kNvmeBroadcastNsid || page == nullptr || out == nullptr)
    {
        return false;
    }

    const u64 nsze = detail::NvmeReadLe64(page + 0u);
    const u64 ncap = detail::NvmeReadLe64(page + 8u);
    if (nsze == 0u)
    {
        return false;
    }

    const u8 nlbaf = page[25u];
    const u8 flbas = page[26u];
    u32 lbaf_idx = static_cast<u32>(flbas & 0x0Fu);
    if (nlbaf >= 16u && nlbaf < 64u)
    {
        // NVMe 2.0 §4.1.5.1: when NLBAF >= 16, FLBAS bits 6:5 supply
        // the upper two bits of the 6-bit LBA format index (0..63).
        lbaf_idx |= (static_cast<u32>((flbas >> 5u) & 0x03u) << 4u);
    }
    const u32 lbaf_off = 128u + lbaf_idx * 4u;
    const u16 ms = detail::NvmeReadLe16(page + lbaf_off);
    const u8 lbads = page[lbaf_off + 2u];
    if (lbads < kNvmeMinLbads || lbads > kNvmeMaxLbads)
    {
        return false;
    }

    out->nsid = nsid;
    out->sector_count = nsze;
    out->capacity_sectors = ncap;
    out->sector_size = 1u << lbads;
    out->flbas = flbas;
    out->metadata_bytes = ms;
    for (u32 i = 0u; i < 16u; ++i)
    {
        out->nguid[i] = page[104u + i];
    }
    for (u32 i = 0u; i < 8u; ++i)
    {
        out->eui64[i] = page[120u + i];
    }
    out->active = true;
    return true;
}

} // namespace duetos::drivers::storage
