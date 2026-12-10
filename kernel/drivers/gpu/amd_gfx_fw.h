#pragma once

#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — AMD GFX9–GFX12 microcode, PSP TOC / firmware header,
 * DMCUB, and SDMA v4–v7 binary header parsers.
 *
 * AMD's per-engine microcode files share a 32-byte little-endian
 * `common_firmware_header` documented in Linux `amdgpu_ucode.h`:
 *
 *   common_firmware_header  (32 bytes)
 *     size_bytes                u32  total header + image
 *     header_size_bytes         u32  header size only
 *     header_version_major      u16
 *     header_version_minor      u16
 *     ip_version_major          u16
 *     ip_version_minor          u16
 *     ucode_version             u32
 *     ucode_size_bytes          u32
 *     ucode_array_offset_bytes  u32
 *     crc32                     u32
 *
 * Specialized headers built on `common_firmware_header` (plus the
 * standalone clean-room `psp_toc` v1/v2 table):
 *   - `gfx_firmware_header_v1_0`  (44 B): GFX9 / GFX10 legacy CP
 *   - `gfx_firmware_header_v2_0`  (60 B): GFX11 / GFX12 RS64 CP
 *   - `psp_firmware_header_v1_0`..`v1_3` (44..92 B) & `v2_0` (36+16N B)
 *   - `psp_toc` v1 / v2 (`$TOC`, 16 B header + 16 B / 24 B entries)
 *   - `dmcub_firmware_header_v1_0` (40+ B, standard 56 B): DCN DMCUB
 *   - `sdma_firmware_header_v1_0` (48 B), `v2_0` (64 B), `v3_0` (44 B):
 *     SDMA v4–v7 spanning GFX10, GFX11, and GFX12 (RDNA 4).
 *
 * All parsers are freestanding, zero-heap, clean-room, and perform
 * checked 64-bit bounds/overflow validation. Returned pointers alias
 * back into the caller's blob.
 *
 * Threading: pure functions. No global state.
 */

namespace duetos::drivers::gpu::amd
{

inline constexpr u32 kAmdCommonFwHeaderBytes = 32u;
inline constexpr u32 kAmdGfxFwHeaderV1Bytes = 44u;
inline constexpr u32 kAmdGfxFwHeaderV2Bytes = 60u;
inline constexpr u32 kAmdMaxFwSizeBytes = 4u * 1024u * 1024u; // 4 MiB sanity cap

// PSP Table of Contents (`psp_toc` v1/v2) constants.
inline constexpr u32 kAmdPspTocMagic = 0x434F5424u; // "$TOC" LE
inline constexpr u32 kAmdPspTocHeaderBytes = 16u;
inline constexpr u32 kAmdPspTocEntryV1Bytes = 16u;
inline constexpr u32 kAmdPspTocEntryV2Bytes = 24u;
inline constexpr u32 kAmdPspTocMaxEntries = 64u;

// PSP Firmware Header (`psp_firmware_header_v1_0`..`v2_0`) constants.
inline constexpr u32 kAmdPspFwHeaderV1Bytes = 44u;    // 32 common + 12 legacy SOS desc
inline constexpr u32 kAmdPspFwHeaderV1_1Bytes = 68u;  // + TOC + KDB legacy descs
inline constexpr u32 kAmdPspFwHeaderV1_3Bytes = 92u;  // + SPL + RL legacy descs
inline constexpr u32 kAmdPspFwHeaderV2MinBytes = 36u; // 32 common + u32 bin_count
inline constexpr u32 kAmdPspFwBinDescBytes = 16u;
inline constexpr u32 kAmdPspMaxBinDescs = 32u;

// DMCUB and SDMA v4-v7 header size floors.
inline constexpr u32 kAmdDmcubFwHeaderV1MinBytes = 40u; // 32 common + inst_const + bss_data (std 56)
inline constexpr u32 kAmdSdmaFwHeaderV1Bytes = 48u;     // SDMA v4 / v5
inline constexpr u32 kAmdSdmaFwHeaderV2Bytes = 64u;     // SDMA v5.2 / v6.0 (ctx + ctl)
inline constexpr u32 kAmdSdmaFwHeaderV3Bytes = 44u;     // SDMA v6.x / v7.0 (GFX11.5 / GFX12)

// Well-known AMD `psp_fw_type` identifiers (amdgpu_ucode.h).
inline constexpr u32 kAmdPspFwTypeSos = 1u;
inline constexpr u32 kAmdPspFwTypeToc = 2u;
inline constexpr u32 kAmdPspFwTypeKdb = 3u;
inline constexpr u32 kAmdPspFwTypeSpl = 13u;
inline constexpr u32 kAmdPspFwTypeRl = 14u;

/// Per-image parsed view for `gfx_firmware_header_v1_0` / common header.
struct AmdGfxFwParsed
{
    bool valid;
    bool is_v1_gfx_header;

    u32 size_bytes;
    u32 header_size_bytes;
    u16 header_version_major;
    u16 header_version_minor;
    u16 ip_version_major;
    u16 ip_version_minor;
    u32 ucode_version;
    u32 ucode_size_bytes;
    u32 ucode_array_offset;
    u32 crc32;

    u32 ucode_feature_version;
    u32 jt_offset_dwords;
    u32 jt_size_dwords;

    const u32* ucode;
    u32 ucode_dword_count;

    u32 reject_reason;
};

// reject_reason codes — bit per failing check so multiple
// independent failures can be reported without losing detail.
inline constexpr u32 kAmdFwRejectBlobTooShort = 1u << 0;
inline constexpr u32 kAmdFwRejectHeaderShort = 1u << 1;
inline constexpr u32 kAmdFwRejectHeaderInconsistent = 1u << 2; // size_bytes < header_size_bytes etc.
inline constexpr u32 kAmdFwRejectUcodeOverflow = 1u << 3;      // ucode_offset + size > blob
inline constexpr u32 kAmdFwRejectJtOverflow = 1u << 4;         // jt_offset + jt_size > ucode payload dwords
inline constexpr u32 kAmdFwRejectOversize = 1u << 5;           // size_bytes > kAmdMaxFwSizeBytes
inline constexpr u32 kAmdFwRejectBadMagic = 1u << 6;           // e.g. missing "$TOC"
inline constexpr u32 kAmdFwRejectBadVersion = 1u << 7;         // unsupported header/TOC version
inline constexpr u32 kAmdFwRejectBadEntryCount = 1u << 8;      // 0 or > max entries
inline constexpr u32 kAmdFwRejectEntryBounds = 1u << 9;        // sub-binary / TOC entry OOB

/// One parsed entry from a PSP Table of Contents (`psp_toc` v1/v2).
struct AmdPspTocEntry
{
    u32 fw_type;
    u32 fw_version;
    u32 offset_bytes;
    u32 size_bytes;
    u32 flags;  // v2 only (0 on v1)
    u32 sub_id; // v2 only (0 on v1)
    const u8* data;
};

/// Parsed view of a clean-room `psp_toc` v1/v2 container.
struct AmdPspTocParsed
{
    bool valid;
    u32 version; // 1 or 2
    u32 entry_count;
    u32 total_bytes;
    AmdPspTocEntry entries[kAmdPspTocMaxEntries];
    u32 reject_reason;
};

/// One sub-binary descriptor from `psp_firmware_header_v1_*` / `v2_0`.
struct AmdPspBinDesc
{
    u32 fw_type;
    u32 fw_version;
    u32 offset_bytes; // relative to ucode_array_offset
    u32 size_bytes;
    const u8* data; // blob + ucode_array_offset + offset_bytes
};

/// Parsed view of `psp_firmware_header_v1_0`..`v1_3` or `v2_0`.
struct AmdPspFwParsed
{
    bool valid;
    u16 header_version_major;
    u16 header_version_minor;
    u16 ip_version_major;
    u16 ip_version_minor;
    u32 ucode_version;
    u32 ucode_array_offset;
    u32 desc_count;
    AmdPspBinDesc descs[kAmdPspMaxBinDescs];
    u32 reject_reason;
};

/// Parsed view of `dmcub_firmware_header_v1_0` (DCN display controller).
struct AmdDmcubFwParsed
{
    bool valid;
    u16 header_version_major;
    u16 header_version_minor;
    u16 ip_version_major;
    u16 ip_version_minor;
    u32 ucode_version;
    u32 inst_const_bytes;
    u32 bss_data_bytes;
    u32 ucode_array_offset;
    u32 ucode_size_bytes;
    const u8* inst_const_data;
    const u8* bss_data; // nullptr when bss_data_bytes == 0
    u32 reject_reason;
};

/// Parsed view of `sdma_firmware_header_v1_0` / `v2_0` / `v3_0`
/// covering SDMA v4, v5, v6, and v7 (GFX10..GFX12).
struct AmdSdmaFwParsed
{
    bool valid;
    u16 header_version_major; // 1, 2, or 3
    u16 header_version_minor;
    u16 ip_version_major;
    u16 ip_version_minor;
    u32 ucode_version;
    u32 ucode_feature_version;
    u32 ucode_change_version; // v1 only

    const u8* ctx_ucode; // primary (v1/v3) or context (v2) ucode stream
    u32 ctx_ucode_bytes;
    u32 ctx_jt_offset_dwords;
    u32 ctx_jt_size_dwords;

    const u8* ctl_ucode; // control ucode stream (v2 only; nullptr on v1/v3)
    u32 ctl_ucode_bytes;
    u32 ctl_jt_offset_dwords;
    u32 ctl_jt_size_dwords;

    u32 reject_reason;
};

/// Parsed view of `gfx_firmware_header_v2_0` (GFX11 / GFX12 RS64 CP).
struct AmdGfxFwV2Parsed
{
    bool valid;
    u16 header_version_major;
    u16 header_version_minor;
    u16 ip_version_major;
    u16 ip_version_minor;
    u32 ucode_version;
    u32 ucode_feature_version;
    u32 ucode_offset_bytes;
    u32 ucode_size_bytes;
    u32 data_offset_bytes;
    u32 data_size_bytes;
    u64 ucode_start_addr;
    const u8* ucode_data;
    const u8* data_section; // nullptr when data_size_bytes == 0
    u32 reject_reason;
};

/// Parse an AMD GFX microcode image (`common_firmware_header` + optional
/// `gfx_firmware_header_v1_0`). Existing caller contract unchanged.
::duetos::core::Result<void> AmdGfxFwParse(const u8* blob, u32 blob_size, AmdGfxFwParsed* parsed);

/// Parse a clean-room AMD PSP Table of Contents (`psp_toc` v1/v2).
::duetos::core::Result<void> AmdPspTocParse(const u8* blob, u32 blob_size, AmdPspTocParsed* parsed);

/// Parse an AMD `psp_firmware_header_v1_0`..`v1_3` or `v2_0` container.
::duetos::core::Result<void> AmdPspFwHeaderParse(const u8* blob, u32 blob_size, AmdPspFwParsed* parsed);

/// Parse an AMD `dmcub_firmware_header_v1_0` DCN DMCUB firmware image.
::duetos::core::Result<void> AmdDmcubFwParse(const u8* blob, u32 blob_size, AmdDmcubFwParsed* parsed);

/// Parse an AMD `sdma_firmware_header_v1_0`, `v2_0`, or `v3_0` image
/// (covering SDMA v4–v7 across GFX10, GFX11, and GFX12).
::duetos::core::Result<void> AmdSdmaFwParse(const u8* blob, u32 blob_size, AmdSdmaFwParsed* parsed);

/// Parse an AMD `gfx_firmware_header_v2_0` RS64 CP image (GFX11/GFX12).
::duetos::core::Result<void> AmdGfxFwV2Parse(const u8* blob, u32 blob_size, AmdGfxFwV2Parsed* parsed);

/// Pretty-print a 1-line summary to the kernel serial log.
void AmdGfxFwLog(const char* basename, const AmdGfxFwParsed& parsed);

/// Boot-time self-test covering legacy GFX v1 + PSP TOC + PSP header +
/// DMCUB + SDMA v4–v7 + GFX12 RS64 v2 parsers and reject paths.
void AmdGfxFwSelfTest();

} // namespace duetos::drivers::gpu::amd
