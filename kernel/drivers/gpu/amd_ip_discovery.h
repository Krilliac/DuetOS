#pragma once

#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — Freestanding AMD IP Discovery binary table parser.
 *
 * Clean-room parser for the AMD TMR/VRAM IP Discovery blob located at
 * (VRAM_TOP - 64 KiB) on Vega20 / RDNA1 / RDNA2 / RDNA3 / RDNA4 GPUs.
 *
 * Wire layout (little-endian):
 *   binary_header (12 bytes + table_list[]):
 *     +0   u32  binary_signature   (0x52495044 primary / 0x28211407 silicon)
 *     +4   u16  version_major
 *     +6   u16  version_minor
 *     +8   u16  binary_checksum    (16-bit byte sum of [10, binary_size))
 *     +10  u16  binary_size        (total bytes <= 4096)
 *     +12  table_info[0]           (IP_DISCOVERY: offset, checksum, size, pad)
 *
 *   ip_discovery_header (at table_list[0].offset):
 *     +0   u32  signature          (0x53445049 "IPDS" / 0x52495044)
 *     +4   u16  version
 *     +6   u16  size
 *     +8   u32  id                 (ASIC / chip ID)
 *     +12  u16  num_dies           (1..16)
 *     +14  die_info[num_dies]      (u16 die_id, u16 die_offset from binary start)
 *     +78  u16  flags              (bit 0 = base_addr_64_bit, when header >= 80B)
 *
 *   die_header (at binary + die_info[d].die_offset):
 *     +0   u16  die_id             (must match die_info[d].die_id)
 *     +2   u16  num_ips
 *
 *   ip_v4 (variable-length sequence following die_header):
 *     +0   u16  hw_id              (GC=11, SDMA0=42, SDMA1=43, DMU/DCN=271, MP0/PSP=255)
 *     +2   u8   instance_number
 *     +3   u8   num_base_address
 *     +4   u8   major
 *     +5   u8   minor
 *     +6   u8   revision
 *     +7   u8   sub_rev[3:0] | variant[7:4]
 *     +8   u32/u64 base_address[num_base_address]
 *
 * Constraints:
 *   - 100% freestanding: zero heap, zero C++ stdlib, zero kernel-only deps.
 *   - Explicit byte-by-byte LE reads (no unaligned pointer casts).
 *   - Fail-closed bounds & 16-bit checksum verification on both the outer
 *     binary_header and the IP_DISCOVERY sub-table.
 */

namespace duetos::drivers::gpu::amd
{

// VRAM placement & table size limits.
inline constexpr u64 kAmdIpDiscoveryVramOffsetFromTop = 64ULL * 1024ULL;
inline constexpr u32 kAmdIpDiscoveryMaxBytes = 4096u;

// Signatures.
inline constexpr u32 kAmdIpDiscoveryBinarySignature = 0x52495044u;   // "DPIR" / "RIPD"
inline constexpr u32 kAmdIpDiscoveryBinarySignatureHw = 0x28211407u; // AMD silicon BINARY_SIGNATURE
inline constexpr u32 kAmdIpDiscoveryTableSignature = 0x53445049u;    // "IPDS" DISCOVERY_TABLE_SIGNATURE

// Wire structure sizes.
inline constexpr u32 kAmdIpDiscoveryBinaryHeaderMinBytes = 20u; // 12B prefix + 8B table_list[0]
inline constexpr u32 kAmdIpDiscoveryChecksumStartOffset = 10u;  // starts at binary_size field
inline constexpr u32 kAmdIpDiscoveryHeaderMinBytes = 14u;       // through num_dies
inline constexpr u32 kAmdIpDiscoveryHeaderFullBytes = 80u;      // 14 + 16*4 die_info + 2B flags
inline constexpr u32 kAmdIpDiscoveryDieInfoBytes = 4u;
inline constexpr u32 kAmdIpDiscoveryDieHeaderBytes = 4u;
inline constexpr u32 kAmdIpDiscoveryIpV4HeaderBytes = 8u;

// Parser capacities (fixed-size, zero heap).
inline constexpr u32 kAmdIpMaxDies = 16u;
inline constexpr u32 kAmdIpMaxEntries = 64u;
inline constexpr u32 kAmdIpMaxPerDie = 64u;
inline constexpr u32 kAmdIpMaxBaseAddresses = 8u;
inline constexpr u32 kAmdIpMaxResolvedSegments = 5u; // base_addr[0..4] per IP block
inline constexpr u32 kAmdIpMaxSdmaInstances = 4u;    // SDMA0..SDMA3
inline constexpr u16 kAmdIpNotPresent = 0xFFFFu;

// AMD SOC15 / IP Discovery Hardware IDs (public soc15_hw_ip.h numbering).
inline constexpr u16 kAmdHwIdMp1 = 1u;    // SMU / MP1
inline constexpr u16 kAmdHwIdGc = 11u;    // Graphics & Compute (GC)
inline constexpr u16 kAmdHwIdVcn = 12u;   // Video Core Next (VCN / UVD)
inline constexpr u16 kAmdHwIdSdma0 = 42u; // System DMA engine 0 (also unified SDMA HWID on GFX11/12)
inline constexpr u16 kAmdHwIdSdma1 = 43u; // System DMA engine 1
inline constexpr u16 kAmdHwIdSdma2 = 68u; // System DMA engine 2
inline constexpr u16 kAmdHwIdSdma3 = 69u; // System DMA engine 3
inline constexpr u16 kAmdHwIdNbif = 108u; // NBIO / NBIF
inline constexpr u16 kAmdHwIdNbio = kAmdHwIdNbif;
inline constexpr u16 kAmdHwIdSmuio = 110u; // SMUIO (power/clock register aperture)
inline constexpr u16 kAmdHwIdMp0 = 255u;   // Platform Security Processor (PSP / MP0)
inline constexpr u16 kAmdHwIdPsp = kAmdHwIdMp0;
inline constexpr u16 kAmdHwIdDmu = 271u; // Display Management Unit (DCN / DMU)
inline constexpr u16 kAmdHwIdDcn = kAmdHwIdDmu;

// Reject-reason diagnostic codes (non-zero on parse failure).
inline constexpr u32 kAmdIpRejectNone = 0u;
inline constexpr u32 kAmdIpRejectNullOrShort = 1u << 0u;
inline constexpr u32 kAmdIpRejectBadBinarySig = 1u << 1u;
inline constexpr u32 kAmdIpRejectBadBinarySize = 1u << 2u;
inline constexpr u32 kAmdIpRejectBinaryChecksum = 1u << 3u;
inline constexpr u32 kAmdIpRejectTableBounds = 1u << 4u;
inline constexpr u32 kAmdIpRejectTableChecksum = 1u << 5u;
inline constexpr u32 kAmdIpRejectBadTableSig = 1u << 6u;
inline constexpr u32 kAmdIpRejectBadDieCount = 1u << 7u;
inline constexpr u32 kAmdIpRejectDieBounds = 1u << 8u;
inline constexpr u32 kAmdIpRejectDieIdMismatch = 1u << 9u;
inline constexpr u32 kAmdIpRejectIpBounds = 1u << 10u;
inline constexpr u32 kAmdIpRejectTooManyBaseAddrs = 1u << 11u;
inline constexpr u32 kAmdIpRejectTooManyIps = 1u << 12u;

/// One parsed IP block entry (`ip_v4`).
struct AmdIpBlockEntry
{
    u16 die_id;
    u16 hw_id;
    u8 instance_number;
    u8 num_base_address;
    u8 major;
    u8 minor;
    u8 revision;
    u8 sub_revision; // bits [3:0]
    u8 variant;      // bits [7:4]
    u8 _pad;
    u64 base_address[kAmdIpMaxBaseAddresses];
};

/// Parsed IP Discovery table (fixed-size, trivially copyable, zero heap).
struct AmdIpDiscoveryTable
{
    bool valid;
    bool base_addr_64_bit;
    u16 binary_version_major;
    u16 binary_version_minor;
    u16 binary_size;
    u16 table_version;
    u32 chip_id;
    u16 num_dies;
    u32 ip_count;
    AmdIpBlockEntry ips[kAmdIpMaxEntries];

    // Quick-access indices into `ips[]`, or `kAmdIpNotPresent` (0xFFFFu) if absent.
    u16 gc_index;
    u16 sdma_index;
    u16 dcn_index;
    u16 psp_index;

    u32 reject_reason;
};

namespace detail
{

constexpr u16 IpDiscReadLe16(const u8* p)
{
    return static_cast<u16>(static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u));
}

constexpr u32 IpDiscReadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

constexpr u64 IpDiscReadLe64(const u8* p)
{
    return static_cast<u64>(IpDiscReadLe32(p)) | (static_cast<u64>(IpDiscReadLe32(p + 4u)) << 32u);
}

constexpr bool IsValidBinarySignature(u32 sig)
{
    return sig == kAmdIpDiscoveryBinarySignature || sig == kAmdIpDiscoveryBinarySignatureHw;
}

constexpr bool IsValidTableSignature(u32 sig)
{
    return sig == kAmdIpDiscoveryTableSignature || sig == kAmdIpDiscoveryBinarySignature;
}

} // namespace detail

/// Compute the 16-bit additive byte checksum used by AMD IP Discovery headers.
constexpr u16 ComputeIpDiscoveryChecksum16(const u8* data, u32 len)
{
    if (data == nullptr)
        return 0u;
    u32 sum = 0u;
    for (u32 i = 0u; i < len; ++i)
        sum += static_cast<u32>(data[i]);
    return static_cast<u16>(sum & 0xFFFFu);
}

/// Short human-readable label for common AMD IP Discovery HWIDs.
constexpr const char* AmdHwIdName(u16 hw_id)
{
    switch (hw_id)
    {
    case kAmdHwIdMp1:
        return "SMU/MP1";
    case kAmdHwIdGc:
        return "GC";
    case kAmdHwIdVcn:
        return "VCN";
    case kAmdHwIdSdma0:
        return "SDMA0";
    case kAmdHwIdSdma1:
        return "SDMA1";
    case kAmdHwIdSdma2:
        return "SDMA2";
    case kAmdHwIdSdma3:
        return "SDMA3";
    case kAmdHwIdNbif:
        return "NBIF";
    case kAmdHwIdSmuio:
        return "SMUIO";
    case kAmdHwIdMp0:
        return "PSP/MP0";
    case kAmdHwIdDmu:
        return "DCN/DMU";
    default:
        return "OTHER";
    }
}

/// Look up a parsed IP block by `hw_id` and `instance_number`.
/// Returns nullptr if not present or if `table.valid` is false.
inline const AmdIpBlockEntry* FindIpBlock(const AmdIpDiscoveryTable& table, u16 hw_id, u8 instance_number = 0u)
{
    if (!table.valid)
        return nullptr;
    const u32 count = (table.ip_count <= kAmdIpMaxEntries) ? table.ip_count : kAmdIpMaxEntries;
    for (u32 i = 0u; i < count; ++i)
    {
        if (table.ips[i].hw_id == hw_id && table.ips[i].instance_number == instance_number)
            return &table.ips[i];
    }
    return nullptr;
}

/// Look up the first parsed IP block matching `hw_id` (any instance).
inline const AmdIpBlockEntry* FindFirstIpBlock(const AmdIpDiscoveryTable& table, u16 hw_id)
{
    if (!table.valid)
        return nullptr;
    const u32 count = (table.ip_count <= kAmdIpMaxEntries) ? table.ip_count : kAmdIpMaxEntries;
    for (u32 i = 0u; i < count; ++i)
    {
        if (table.ips[i].hw_id == hw_id)
            return &table.ips[i];
    }
    return nullptr;
}

/// Parse and validate an AMD IP Discovery binary blob into `*out`.
///
/// Zeroes `*out` unconditionally on entry (and again on failure) so callers
/// never observe partial or stale records after an error.
///
/// Returns:
///   - Ok on full header + checksum + bounds + die + ip_v4 validation.
///   - Err{InvalidArgument} when `out == nullptr`, `blob == nullptr`, or
///     `blob_size < kAmdIpDiscoveryBinaryHeaderMinBytes`.
///   - Err{Corrupt} on any signature, size, checksum, or bounds failure
///     (with `out->reject_reason` populated).
inline ::duetos::core::Result<void> ParseIpDiscovery(const u8* blob, u32 blob_size, AmdIpDiscoveryTable* out)
{
    if (out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    *out = {};
    out->gc_index = kAmdIpNotPresent;
    out->sdma_index = kAmdIpNotPresent;
    out->dcn_index = kAmdIpNotPresent;
    out->psp_index = kAmdIpNotPresent;

    auto fail = [out](::duetos::core::ErrorCode code, u32 reason) -> ::duetos::core::Result<void>
    {
        *out = {};
        out->gc_index = kAmdIpNotPresent;
        out->sdma_index = kAmdIpNotPresent;
        out->dcn_index = kAmdIpNotPresent;
        out->psp_index = kAmdIpNotPresent;
        out->reject_reason = reason;
        return ::duetos::core::Err{code};
    };

    if (blob == nullptr || blob_size < kAmdIpDiscoveryBinaryHeaderMinBytes)
        return fail(::duetos::core::ErrorCode::InvalidArgument, kAmdIpRejectNullOrShort);

    // 1. Validate binary_header signature, size, and 16-bit checksum.
    const u32 bin_sig = detail::IpDiscReadLe32(blob + 0u);
    if (!detail::IsValidBinarySignature(bin_sig))
        return fail(::duetos::core::ErrorCode::Corrupt, kAmdIpRejectBadBinarySig);

    const u16 ver_major = detail::IpDiscReadLe16(blob + 4u);
    const u16 ver_minor = detail::IpDiscReadLe16(blob + 6u);
    const u16 bin_checksum = detail::IpDiscReadLe16(blob + 8u);
    const u16 bin_size = detail::IpDiscReadLe16(blob + 10u);

    if (bin_size < kAmdIpDiscoveryBinaryHeaderMinBytes || bin_size > blob_size || bin_size > kAmdIpDiscoveryMaxBytes)
        return fail(::duetos::core::ErrorCode::Corrupt, kAmdIpRejectBadBinarySize);

    const u32 cksum_len = static_cast<u32>(bin_size) - kAmdIpDiscoveryChecksumStartOffset;
    if (ComputeIpDiscoveryChecksum16(blob + kAmdIpDiscoveryChecksumStartOffset, cksum_len) != bin_checksum)
        return fail(::duetos::core::ErrorCode::Corrupt, kAmdIpRejectBinaryChecksum);

    // 2. Validate table_list[0] (IP_DISCOVERY sub-table) bounds & checksum.
    const u16 tbl_offset = detail::IpDiscReadLe16(blob + 12u);
    const u16 tbl_checksum = detail::IpDiscReadLe16(blob + 14u);
    const u16 tbl_size = detail::IpDiscReadLe16(blob + 16u);

    if (tbl_offset < kAmdIpDiscoveryBinaryHeaderMinBytes || tbl_size < kAmdIpDiscoveryHeaderMinBytes)
        return fail(::duetos::core::ErrorCode::Corrupt, kAmdIpRejectTableBounds);

    const u32 tbl_end = static_cast<u32>(tbl_offset) + static_cast<u32>(tbl_size);
    if (tbl_end > static_cast<u32>(bin_size))
        return fail(::duetos::core::ErrorCode::Corrupt, kAmdIpRejectTableBounds);

    if (ComputeIpDiscoveryChecksum16(blob + tbl_offset, static_cast<u32>(tbl_size)) != tbl_checksum)
        return fail(::duetos::core::ErrorCode::Corrupt, kAmdIpRejectTableChecksum);

    // 3. Validate ip_discovery_header.
    const u8* hdr = blob + tbl_offset;
    const u32 tbl_sig = detail::IpDiscReadLe32(hdr + 0u);
    if (!detail::IsValidTableSignature(tbl_sig))
        return fail(::duetos::core::ErrorCode::Corrupt, kAmdIpRejectBadTableSig);

    const u16 tbl_version = detail::IpDiscReadLe16(hdr + 4u);
    const u16 hdr_size = detail::IpDiscReadLe16(hdr + 6u);
    const u32 chip_id = detail::IpDiscReadLe32(hdr + 8u);
    const u16 num_dies = detail::IpDiscReadLe16(hdr + 12u);

    if (hdr_size < kAmdIpDiscoveryHeaderMinBytes || hdr_size > tbl_size)
        return fail(::duetos::core::ErrorCode::Corrupt, kAmdIpRejectTableBounds);

    if (num_dies == 0u || num_dies > kAmdIpMaxDies)
        return fail(::duetos::core::ErrorCode::Corrupt, kAmdIpRejectBadDieCount);

    const u32 die_info_end_rel =
        kAmdIpDiscoveryHeaderMinBytes + static_cast<u32>(num_dies) * kAmdIpDiscoveryDieInfoBytes;
    if (die_info_end_rel > static_cast<u32>(tbl_size))
        return fail(::duetos::core::ErrorCode::Corrupt, kAmdIpRejectDieBounds);

    bool base_addr_64_bit = false;
    if (hdr_size >= kAmdIpDiscoveryHeaderFullBytes && static_cast<u32>(tbl_size) >= kAmdIpDiscoveryHeaderFullBytes)
        base_addr_64_bit = (hdr[78u] & 0x01u) != 0u;

    const u32 addr_bytes = base_addr_64_bit ? 8u : 4u;
    const u32 min_die_offset = static_cast<u32>(tbl_offset) + die_info_end_rel;

    out->binary_version_major = ver_major;
    out->binary_version_minor = ver_minor;
    out->binary_size = bin_size;
    out->table_version = tbl_version;
    out->chip_id = chip_id;
    out->num_dies = num_dies;
    out->base_addr_64_bit = base_addr_64_bit;

    // 4. Walk each die_header and its ip_v4 entries strictly within [min_die_offset, tbl_end).
    for (u16 d = 0u; d < num_dies; ++d)
    {
        const u32 di_off = kAmdIpDiscoveryHeaderMinBytes + static_cast<u32>(d) * kAmdIpDiscoveryDieInfoBytes;
        const u16 expected_die_id = detail::IpDiscReadLe16(hdr + di_off + 0u);
        const u16 die_offset = detail::IpDiscReadLe16(hdr + di_off + 2u);

        if (static_cast<u32>(die_offset) < min_die_offset || static_cast<u32>(die_offset) > tbl_end ||
            (tbl_end - static_cast<u32>(die_offset)) < kAmdIpDiscoveryDieHeaderBytes)
        {
            return fail(::duetos::core::ErrorCode::Corrupt, kAmdIpRejectDieBounds);
        }

        const u16 die_id = detail::IpDiscReadLe16(blob + die_offset + 0u);
        const u16 num_ips = detail::IpDiscReadLe16(blob + die_offset + 2u);
        if (die_id != expected_die_id)
            return fail(::duetos::core::ErrorCode::Corrupt, kAmdIpRejectDieIdMismatch);

        if (num_ips > kAmdIpMaxPerDie)
            return fail(::duetos::core::ErrorCode::Corrupt, kAmdIpRejectTooManyIps);

        u32 cursor = static_cast<u32>(die_offset) + kAmdIpDiscoveryDieHeaderBytes;
        for (u16 i = 0u; i < num_ips; ++i)
        {
            if ((tbl_end - cursor) < kAmdIpDiscoveryIpV4HeaderBytes)
                return fail(::duetos::core::ErrorCode::Corrupt, kAmdIpRejectIpBounds);

            const u8* ip = blob + cursor;
            const u16 hw_id = detail::IpDiscReadLe16(ip + 0u);
            const u8 instance = ip[2u];
            const u8 num_base = ip[3u];
            const u8 major = ip[4u];
            const u8 minor = ip[5u];
            const u8 revision = ip[6u];
            const u8 sub_var = ip[7u];

            if (num_base > kAmdIpMaxBaseAddresses)
                return fail(::duetos::core::ErrorCode::Corrupt, kAmdIpRejectTooManyBaseAddrs);

            const u32 ip_total_bytes = kAmdIpDiscoveryIpV4HeaderBytes + static_cast<u32>(num_base) * addr_bytes;
            if (ip_total_bytes > (tbl_end - cursor))
                return fail(::duetos::core::ErrorCode::Corrupt, kAmdIpRejectIpBounds);

            if (out->ip_count >= kAmdIpMaxEntries)
                return fail(::duetos::core::ErrorCode::Corrupt, kAmdIpRejectTooManyIps);

            AmdIpBlockEntry& entry = out->ips[out->ip_count];
            entry = {};
            entry.die_id = die_id;
            entry.hw_id = hw_id;
            entry.instance_number = instance;
            entry.num_base_address = num_base;
            entry.major = major;
            entry.minor = minor;
            entry.revision = revision;
            entry.sub_revision = static_cast<u8>(sub_var & 0x0Fu);
            entry.variant = static_cast<u8>((sub_var >> 4u) & 0x0Fu);

            for (u8 b = 0u; b < num_base; ++b)
            {
                const u8* ap = ip + kAmdIpDiscoveryIpV4HeaderBytes + static_cast<u32>(b) * addr_bytes;
                entry.base_address[b] =
                    base_addr_64_bit ? detail::IpDiscReadLe64(ap) : static_cast<u64>(detail::IpDiscReadLe32(ap));
            }

            const u16 idx = static_cast<u16>(out->ip_count);
            if (hw_id == kAmdHwIdGc && out->gc_index == kAmdIpNotPresent)
                out->gc_index = idx;
            else if ((hw_id == kAmdHwIdSdma0 || hw_id == kAmdHwIdSdma1 || hw_id == kAmdHwIdSdma2 ||
                      hw_id == kAmdHwIdSdma3) &&
                     out->sdma_index == kAmdIpNotPresent)
            {
                out->sdma_index = idx;
            }
            else if (hw_id == kAmdHwIdDmu && out->dcn_index == kAmdIpNotPresent)
                out->dcn_index = idx;
            else if (hw_id == kAmdHwIdMp0 && out->psp_index == kAmdIpNotPresent)
                out->psp_index = idx;

            ++out->ip_count;
            cursor += ip_total_bytes;
        }
    }

    out->valid = true;
    return {};
}

// =========================================================================
// Dynamic IP Discovery Register Base & Offset Resolution (GFX9..GFX12)
// =========================================================================

/// GFX IP generation classified directly from IP Discovery GC `major.minor`.
enum class AmdIpGfxGen : u8
{
    Unknown = 0,
    Gfx9,
    Gfx10,
    Gfx10_3,
    Gfx11,
    Gfx12,
};

/// Classify GC `major.minor` from IP Discovery into `AmdIpGfxGen`.
constexpr AmdIpGfxGen ClassifyIpGfxGen(u8 gc_major, u8 gc_minor)
{
    if (gc_major == 9u)
        return AmdIpGfxGen::Gfx9;
    if (gc_major == 10u)
        return (gc_minor >= 3u) ? AmdIpGfxGen::Gfx10_3 : AmdIpGfxGen::Gfx10;
    if (gc_major == 11u)
        return AmdIpGfxGen::Gfx11;
    if (gc_major == 12u)
        return AmdIpGfxGen::Gfx12;
    return AmdIpGfxGen::Unknown;
}

/// Stable human-readable label for `AmdIpGfxGen`.
constexpr const char* AmdIpGfxGenName(AmdIpGfxGen gen)
{
    switch (gen)
    {
    case AmdIpGfxGen::Gfx9:
        return "gfx9";
    case AmdIpGfxGen::Gfx10:
        return "gfx10";
    case AmdIpGfxGen::Gfx10_3:
        return "gfx10.3";
    case AmdIpGfxGen::Gfx11:
        return "gfx11";
    case AmdIpGfxGen::Gfx12:
        return "gfx12";
    case AmdIpGfxGen::Unknown:
    default:
        return "unknown";
    }
}

/// Resolved metadata + per-segment dword base offsets (`base_addr[0..4]`) for one IP block.
struct AmdIpResolvedBlock
{
    bool present;
    u16 hw_id;
    u16 die_id;
    u8 instance_number;
    u8 major;
    u8 minor;
    u8 rev;
    u8 sub_revision;
    u8 variant;
    u8 num_segments;
    u64 base_addr[kAmdIpMaxResolvedSegments];
};

/// Resolved core IP block bases across GFX9 / GFX10 / GFX10.3 / GFX11 / GFX12.
struct AmdIpResolvedBases
{
    bool valid;
    u32 chip_id;
    u64 mmio_size;
    AmdIpGfxGen gfx_gen;
    AmdIpResolvedBlock gc;
    AmdIpResolvedBlock sdma[kAmdIpMaxSdmaInstances]; // SDMA0..SDMA3
    u8 sdma_count;
    AmdIpResolvedBlock dcn;
    AmdIpResolvedBlock psp;
    AmdIpResolvedBlock nbio;
    AmdIpResolvedBlock smuio;
};

namespace detail
{

inline ::duetos::core::Result<void> ResolveSegmentByteOffset(u64 seg_base_dword, u32 reg_dword_offset, u64 mmio_size,
                                                             u64* out_byte_offset)
{
    if (out_byte_offset == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    *out_byte_offset = 0u;

    const u64 reg_dw = static_cast<u64>(reg_dword_offset);
    if (reg_dw > (~0ULL - seg_base_dword))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};

    const u64 total_dwords = seg_base_dword + reg_dw;
    // Guard against 32-bit SOC15 dword wraparound when the segment base is a 32-bit dword offset.
    if (seg_base_dword <= 0xFFFFFFFFULL && total_dwords > 0xFFFFFFFFULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};

    // Guard against 64-bit multiplication by 4 and `[byte_off, byte_off + 4)` addition overflow.
    if (total_dwords > ((~0ULL - 4ULL) / 4ULL))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};

    const u64 byte_off = total_dwords * 4ULL;
    if (mmio_size < 4u || byte_off > (mmio_size - 4u))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};

    *out_byte_offset = byte_off;
    return {};
}

inline ::duetos::core::Result<void> PopulateResolvedBlock(const AmdIpBlockEntry& entry, u64 mmio_size,
                                                          AmdIpResolvedBlock* dst)
{
    if (dst == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    *dst = {};
    const u8 raw_segs = entry.num_base_address;
    if (raw_segs > kAmdIpMaxBaseAddresses)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    const u8 max_segs = static_cast<u8>(kAmdIpMaxResolvedSegments);
    const u8 seg_count = (raw_segs <= max_segs) ? raw_segs : max_segs;

    AmdIpResolvedBlock tmp{};
    tmp.present = true;
    tmp.hw_id = entry.hw_id;
    tmp.die_id = entry.die_id;
    tmp.instance_number = entry.instance_number;
    tmp.major = entry.major;
    tmp.minor = entry.minor;
    tmp.rev = entry.revision;
    tmp.sub_revision = entry.sub_revision;
    tmp.variant = entry.variant;
    tmp.num_segments = seg_count;

    for (u8 s = 0u; s < seg_count; ++s)
    {
        u64 verified_byte_off = 0u;
        const auto chk = ResolveSegmentByteOffset(entry.base_address[s], 0u, mmio_size, &verified_byte_off);
        if (!chk.has_value())
            return ::duetos::core::Err{chk.error()};
        tmp.base_addr[s] = entry.base_address[s];
    }

    *dst = tmp;
    return {};
}

} // namespace detail

/// Resolve a dynamic BAR5 register byte offset from a parsed IP block entry:
///   `byte_off = (block.base_address[segment] + reg_dword_offset) * 4`
///
/// Strictly validates:
///   - `out_byte_offset != nullptr`
///   - `segment < block.num_base_address` and `block.num_base_address <= kAmdIpMaxBaseAddresses`
///   - No 32-bit or 64-bit dword addition / `* 4` / `+ 4` overflow
///   - `[byte_off, byte_off + 4)` fits inside `mmio_size`
inline ::duetos::core::Result<void> ResolveIpRegisterByteOffset(const AmdIpBlockEntry& block, u8 segment,
                                                                u32 reg_dword_offset, u64 mmio_size,
                                                                u64* out_byte_offset)
{
    if (out_byte_offset == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    *out_byte_offset = 0u;
    if (block.num_base_address == 0u || block.num_base_address > kAmdIpMaxBaseAddresses ||
        segment >= block.num_base_address)
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    return detail::ResolveSegmentByteOffset(block.base_address[segment], reg_dword_offset, mmio_size, out_byte_offset);
}

/// Convenience overload resolving a dynamic BAR5 register byte offset from an
/// already-resolved `AmdIpResolvedBlock`.
inline ::duetos::core::Result<void> ResolveIpRegisterByteOffset(const AmdIpResolvedBlock& block, u8 segment,
                                                                u32 reg_dword_offset, u64 mmio_size,
                                                                u64* out_byte_offset)
{
    if (out_byte_offset == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    *out_byte_offset = 0u;
    if (!block.present || block.num_segments == 0u || block.num_segments > kAmdIpMaxResolvedSegments ||
        segment >= block.num_segments)
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    return detail::ResolveSegmentByteOffset(block.base_addr[segment], reg_dword_offset, mmio_size, out_byte_offset);
}

/// Resolve GC, SDMA0..SDMA3, DCN, PSP, NBIO, and SMUIO IP versions and
/// per-segment dword base offsets from a validated `AmdIpDiscoveryTable`.
///
/// Supports both legacy per-engine SDMA HWIDs (`SDMA0..3` = 42, 43, 68, 69)
/// and GFX11/GFX12 unified SDMA HWID (`SDMA0` = 42 with `instance_number` 0..3).
/// Fail-closed: zeroes `*out` on entry and on any bounds/overflow failure.
inline ::duetos::core::Result<void> ResolveAmdIpBases(const AmdIpDiscoveryTable& table, u64 mmio_size,
                                                      AmdIpResolvedBases* out)
{
    if (out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    *out = {};
    if (!table.valid || mmio_size < 4u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    auto fail = [out](::duetos::core::ErrorCode code) -> ::duetos::core::Result<void>
    {
        *out = {};
        return ::duetos::core::Err{code};
    };

    const u32 count = (table.ip_count <= kAmdIpMaxEntries) ? table.ip_count : kAmdIpMaxEntries;
    u32 matched_blocks = 0u;

    for (u32 i = 0u; i < count; ++i)
    {
        const AmdIpBlockEntry& e = table.ips[i];
        AmdIpResolvedBlock* target = nullptr;
        bool is_sdma = false;

        if (e.hw_id == kAmdHwIdGc)
        {
            if (!out->gc.present)
                target = &out->gc;
        }
        else if (e.hw_id == kAmdHwIdSdma0)
        {
            if (e.instance_number < kAmdIpMaxSdmaInstances && !out->sdma[e.instance_number].present)
            {
                target = &out->sdma[e.instance_number];
                is_sdma = true;
            }
        }
        else if (e.hw_id == kAmdHwIdSdma1)
        {
            if (!out->sdma[1u].present)
            {
                target = &out->sdma[1u];
                is_sdma = true;
            }
        }
        else if (e.hw_id == kAmdHwIdSdma2)
        {
            if (!out->sdma[2u].present)
            {
                target = &out->sdma[2u];
                is_sdma = true;
            }
        }
        else if (e.hw_id == kAmdHwIdSdma3)
        {
            if (!out->sdma[3u].present)
            {
                target = &out->sdma[3u];
                is_sdma = true;
            }
        }
        else if (e.hw_id == kAmdHwIdDcn)
        {
            if (!out->dcn.present)
                target = &out->dcn;
        }
        else if (e.hw_id == kAmdHwIdPsp)
        {
            if (!out->psp.present)
                target = &out->psp;
        }
        else if (e.hw_id == kAmdHwIdNbio)
        {
            if (!out->nbio.present)
                target = &out->nbio;
        }
        else if (e.hw_id == kAmdHwIdSmuio)
        {
            if (!out->smuio.present)
                target = &out->smuio;
        }

        if (target == nullptr)
            continue;

        const auto pop = detail::PopulateResolvedBlock(e, mmio_size, target);
        if (!pop.has_value())
            return fail(pop.error());

        ++matched_blocks;
        if (is_sdma)
            ++out->sdma_count;
    }

    if (matched_blocks == 0u)
        return fail(::duetos::core::ErrorCode::NotFound);

    out->chip_id = table.chip_id;
    out->mmio_size = mmio_size;
    out->gfx_gen = out->gc.present ? ClassifyIpGfxGen(out->gc.major, out->gc.minor) : AmdIpGfxGen::Unknown;
    out->valid = true;
    return {};
}

} // namespace duetos::drivers::gpu::amd
