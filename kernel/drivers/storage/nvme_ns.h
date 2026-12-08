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

// NVM I/O Dataset Management / TRIM constants (NVMe Base Spec §6.9 / NVM Cmd Set §3.2.2).
inline constexpr u8 kNvmeIoOpDatasetManagement = 0x09u;
inline constexpr u32 kNvmeDsmAttrIdr = 1u << 0u;        // Integral Dataset for Read
inline constexpr u32 kNvmeDsmAttrIdw = 1u << 1u;        // Integral Dataset for Write
inline constexpr u32 kNvmeDsmAttrDeallocate = 1u << 2u; // AD: Deallocate (TRIM)
inline constexpr u32 kNvmeDsmAttrValidMask = kNvmeDsmAttrIdr | kNvmeDsmAttrIdw | kNvmeDsmAttrDeallocate;
inline constexpr u32 kNvmeDsmMaxRanges = 256u;     // 256 * 16 B = 4096 B (single page)
inline constexpr u32 kNvmeDsmRangeWireBytes = 16u; // 16-byte range definition

struct NvmeDsmRange
{
    u32 context_attrs; // Access frequency / latency hints (0 for standard TRIM)
    u32 length_in_lbs; // Number of logical blocks in this range (must be > 0)
    u64 starting_lba;  // Starting 64-bit LBA of the range
};
static_assert(sizeof(NvmeDsmRange) == kNvmeDsmRangeWireBytes, "NVMe DSM range descriptor must be 16 bytes");

struct NvmeDsmCommand
{
    u32 cdw0;        // Opcode 0x09 in bits [7:0]
    u32 nsid;        // Target namespace ID (1..0xFFFFFFFE)
    u64 prp1;        // Physical address of 16-byte DSM range descriptor buffer
    u64 prp2;        // 0 when range list fits within one 4 KiB page
    u32 cdw10;       // NR (bits 7:0): 0-based Number of Ranges (range_count - 1)
    u32 cdw11;       // Attribute flags (bit 2 = AD Deallocate)
    u32 range_count; // 1..256
    bool valid;
};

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

inline constexpr void NvmeWriteLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

inline constexpr void NvmeWriteLe64(u8* p, u64 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
    p[4] = static_cast<u8>((v >> 32u) & 0xFFu);
    p[5] = static_cast<u8>((v >> 40u) & 0xFFu);
    p[6] = static_cast<u8>((v >> 48u) & 0xFFu);
    p[7] = static_cast<u8>((v >> 56u) & 0xFFu);
}

} // namespace detail

/// Decode an NVMe Identify CNS=0x02 (Active Namespace ID List) buffer of
/// arbitrary byte length (up to 4096 bytes / 1024 entries). Stops at the first
/// 0 NSID entry per NVMe Base Spec §5.17.2.2, skips broadcast (0xFFFFFFFF) and
/// duplicate NSIDs, and writes up to `cap` unique active NSIDs to `out_nsids`.
/// When `out_total_seen` is non-null, writes the total number of unique valid
/// NSIDs encountered before the terminator (useful to detect truncation).
inline u32 NvmeParseActiveNsList(const u8* page, usize page_len, u32* out_nsids, u32 cap, u32* out_total_seen = nullptr)
{
    if (out_total_seen != nullptr)
    {
        *out_total_seen = 0u;
    }
    if (page == nullptr || page_len < 4u || out_nsids == nullptr || cap == 0u)
    {
        return 0u;
    }

    const usize raw_entries = page_len / 4u;
    const u32 max_entries = (raw_entries < static_cast<usize>(kNvmeActiveNsListMaxEntries))
                                ? static_cast<u32>(raw_entries)
                                : kNvmeActiveNsListMaxEntries;
    u32 count = 0u;
    u32 total_seen = 0u;
    for (u32 i = 0u; i < max_entries; ++i)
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
        ++total_seen;
        if (count < cap)
        {
            out_nsids[count] = nsid;
            ++count;
        }
        else if (out_total_seen == nullptr)
        {
            break;
        }
    }
    if (out_total_seen != nullptr)
    {
        *out_total_seen = total_seen;
    }
    return count;
}

/// Convenience overload for a full 4 KiB Identify CNS=0x02 page.
inline u32 NvmeParseActiveNsList(const u8 page[kNvmeIdentifyPageBytes], u32* out_nsids, u32 cap)
{
    return NvmeParseActiveNsList(page, kNvmeIdentifyPageBytes, out_nsids, cap, nullptr);
}

/// Backward-compatible alias for `NvmeParseActiveNsList`.
inline u32 NvmeParseActiveNamespaceList(const u8 page[kNvmeIdentifyPageBytes], u32* out_nsids, u32 cap)
{
    return NvmeParseActiveNsList(page, kNvmeIdentifyPageBytes, out_nsids, cap, nullptr);
}

/// Validate a list of NVMe Dataset Management (TRIM) ranges against namespace
/// capacity (`ns_sector_count`). Rejects null/empty/oversized lists, zero-length
/// ranges, 64-bit LBA wraparound, and any range extending past `ns_sector_count`.
inline bool NvmeValidateDsmRanges(const NvmeDsmRange* ranges, u32 range_count, u64 ns_sector_count)
{
    if (ranges == nullptr || range_count == 0u || range_count > kNvmeDsmMaxRanges || ns_sector_count == 0u)
    {
        return false;
    }
    for (u32 i = 0u; i < range_count; ++i)
    {
        const NvmeDsmRange& r = ranges[i];
        if (r.length_in_lbs == 0u)
        {
            return false;
        }
        if (r.starting_lba >= ns_sector_count)
        {
            return false;
        }
        if (static_cast<u64>(r.length_in_lbs) > (ns_sector_count - r.starting_lba))
        {
            return false;
        }
    }
    return true;
}

/// Format `range_count` NVMe Dataset Management / TRIM range descriptors into
/// little-endian 16-byte wire entries in `out_buf`. Strictly refuses (returns
/// false, writes 0 bytes) when `no_disk_write` or `read_only` is active, or
/// when any range has zero length or overflows `ns_sector_count`.
inline bool NvmeFormatDsmRanges(const NvmeDsmRange* ranges, u32 range_count, u64 ns_sector_count, bool no_disk_write,
                                bool read_only, u8* out_buf, usize out_cap, usize* out_bytes = nullptr)
{
    if (out_bytes != nullptr)
    {
        *out_bytes = 0u;
    }
    if (no_disk_write || read_only || out_buf == nullptr)
    {
        return false;
    }
    if (!NvmeValidateDsmRanges(ranges, range_count, ns_sector_count))
    {
        return false;
    }
    const usize required_bytes = static_cast<usize>(range_count) * static_cast<usize>(kNvmeDsmRangeWireBytes);
    if (out_cap < required_bytes)
    {
        return false;
    }

    for (u32 i = 0u; i < range_count; ++i)
    {
        u8* dst = out_buf + static_cast<usize>(i) * static_cast<usize>(kNvmeDsmRangeWireBytes);
        detail::NvmeWriteLe32(dst + 0u, ranges[i].context_attrs);
        detail::NvmeWriteLe32(dst + 4u, ranges[i].length_in_lbs);
        detail::NvmeWriteLe64(dst + 8u, ranges[i].starting_lba);
    }

    if (out_bytes != nullptr)
    {
        *out_bytes = required_bytes;
    }
    return true;
}

/// Build an NVMe Dataset Management / TRIM SQ command (Opcode 0x09,
/// CDW10 = NR - 1, CDW11 = AD (1<<2) | extra_attrs). Strictly refuses
/// (returns false, `out_cmd->valid = false`) when `no_disk_write` or
/// `read_only` is active, when `nsid` or `range_buf_phys` is invalid,
/// when `extra_attrs` contains reserved bits, or when any LBA range
/// overflows `ns_sector_count`.
inline bool NvmeBuildDsmTrimCommand(u32 nsid, u64 ns_sector_count, const NvmeDsmRange* ranges, u32 range_count,
                                    u64 range_buf_phys, bool no_disk_write, bool read_only, NvmeDsmCommand* out_cmd,
                                    u32 extra_attrs = 0u)
{
    if (out_cmd != nullptr)
    {
        *out_cmd = NvmeDsmCommand{};
    }
    if (out_cmd == nullptr || no_disk_write || read_only)
    {
        return false;
    }
    if (nsid == 0u || nsid == kNvmeBroadcastNsid || range_buf_phys == 0u)
    {
        return false;
    }
    if ((extra_attrs & ~kNvmeDsmAttrValidMask) != 0u)
    {
        return false;
    }
    if (!NvmeValidateDsmRanges(ranges, range_count, ns_sector_count))
    {
        return false;
    }

    out_cmd->cdw0 = static_cast<u32>(kNvmeIoOpDatasetManagement);
    out_cmd->nsid = nsid;
    out_cmd->prp1 = range_buf_phys;
    out_cmd->prp2 = 0u;
    out_cmd->cdw10 = (range_count - 1u) & 0xFFu;
    out_cmd->cdw11 = kNvmeDsmAttrDeallocate | (extra_attrs & kNvmeDsmAttrValidMask);
    out_cmd->range_count = range_count;
    out_cmd->valid = true;
    return true;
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
