#pragma once

#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — NVIDIA GSP firmware-image (nvfw_bin_hdr, nvfw_hs_header_v2,
 * and inner ELF64 RISC-V section span) parser.
 *
 * NVIDIA Turing+ GPUs ship the GSP (GPU System Processor) firmware
 * as a single per-asic file (`gsp_tu10x.bin`, `gsp_ga10x.bin`,
 * `gsp_ad10x.bin`, `gsp_gb20x.bin`, ...) wrapped in NVIDIA's binary
 * container format (`nvfw_bin_hdr`), or as an inner ELF64 RISC-V image
 * carrying `.fwimage` and `.fwsignature_*` sections, along with high-
 * security booter headers (`nvfw_hs_header_v2`). The layouts are
 * published in `open-gpu-kernel-modules` and consumed by both the
 * open-kernel-modules driver and the in-tree Linux `nouveau` GSP path.
 *
 * Outer container layout (little-endian throughout):
 *
 *   nvfw_bin_hdr   (24 bytes)
 *     bin_magic        u32   0x10de (NVIDIA vendor ID)
 *     bin_ver          u32   1
 *     bin_size         u32   total size padded to 256-byte alignment
 *     header_offset    u32   offset of the inner descriptor — = 24
 *                             for v0 outer headers, since the inner
 *                             descriptor sits immediately after.
 *     data_offset      u32   offset of the GSP payload (post-
 *                             descriptor / post-HS header). The
 *                             payload itself is ELF64 RISC-V.
 *     data_size        u32   GSP payload size in bytes.
 *
 *   nvfw_hs_header_v2  (36 bytes = 9 dwords, little-endian)
 *     sig_dbg_offset   u32   debug signature offset inside blob
 *     sig_dbg_size     u32   debug signature byte size
 *     sig_prod_offset  u32   production signature offset inside blob
 *     sig_prod_size    u32   production signature byte size
 *     patch_loc        u32   byte offset to u32[num_sig] patch locations
 *     patch_sig        u32   byte offset to u32[num_sig] signature patch table
 *     meta_data_offset u32   metadata offset inside blob
 *     meta_data_size   u32   metadata byte size
 *     num_sig          u32   number of signature / patch entries
 *
 * For Turing TU10x / Ampere GA100 the inner descriptor is 76 bytes.
 * For Ampere GA102+ / Ada / Hopper / Blackwell it is 84 bytes. The
 * difference comes from a wider per-arch field at the tail; the
 * parser uses `data_offset - header_offset` to detect which.
 *
 * Threading: pure functions. No global state, zero heap allocation.
 * Safe from any context where the caller holds `blob` valid for the
 * lifetime of the parsed output view.
 *
 * Subsystem isolation: freestanding kernel-only parser. Invoked by the
 * NVIDIA GPU probe and boot self-tests; no guest subsystem reaches it
 * directly (the FwLoad cap-gate mediates on-disk firmware access).
 */

namespace duetos::drivers::gpu::nvidia
{

inline constexpr u32 kNvidiaBinHdrMagic = 0x10deu; // NVIDIA vendor ID
inline constexpr u32 kNvidiaBinHdrVerExpected = 1u;
inline constexpr u32 kNvidiaBinHdrBytes = 24u;
inline constexpr u32 kNvidiaDescBytesTuringGa100 = 76u;             // TU10x / GA100
inline constexpr u32 kNvidiaDescBytesGa102Plus = 84u;               // GA102+ / Ada / Hopper / Blackwell
inline constexpr u32 kNvidiaMaxGspImageBytes = 64u * 1024u * 1024u; // 64 MiB sanity cap

// High-Security (HS) header v2 constants (9 dwords = 36 bytes).
inline constexpr u32 kNvidiaHsHeaderV2Bytes = 36u;
inline constexpr u32 kNvidiaHsMaxSignatures = 64u;

// Inner ELF64 RISC-V GSP section-header walker constants.
inline constexpr u16 kNvidiaElfMachineRiscv = 243u; // EM_RISCV (0xF3)
inline constexpr u32 kNvidiaElf64EhdrBytes = 64u;
inline constexpr u32 kNvidiaElf64ShdrBytes = 64u;
inline constexpr u32 kNvidiaGspElfMaxSections = 256u;
inline constexpr u32 kNvidiaGspElfMaxSignatures = 16u;
inline constexpr u32 kNvidiaGspElfSecNameMax = 48u;

enum class NvidiaGspArchClass : u8
{
    Unknown = 0,       // descriptor size doesn't match a known layout
    TuringOrGa100 = 1, // 76-byte descriptor
    Ga102OrNewer = 2,  // 84-byte descriptor
};

/// Per-image parsed view. Pointers reference back into the caller's
/// blob — no allocation, no copy. `valid == false` means the image
/// failed validation; `reject_reason` indicates which check(s)
/// tripped.
struct NvidiaGspFwParsed
{
    bool valid;

    // Container-header fields.
    u32 bin_magic;
    u32 bin_ver;
    u32 bin_size;      // declared total file size (256-byte aligned)
    u32 header_offset; // inner-descriptor offset (== 24 in v0)
    u32 data_offset;   // GSP payload offset
    u32 data_size;     // GSP payload size

    // Derived: descriptor span (between header_offset and data_offset).
    u32 descriptor_offset;
    u32 descriptor_size;
    NvidiaGspArchClass arch_class;

    // Convenience: payload pointer + size. nullptr / 0 when invalid.
    const u8* payload;
    u32 payload_size;

    // True iff the first four bytes of `payload` are the ELF magic
    // `\x7fELF`. Advisory: callers inspecting inner ELF64 sections pass
    // `(payload, payload_size)` into `NvidiaGspElfParse`.
    bool payload_looks_elf;

    // Bookkeeping for diagnostic logs / triage.
    u32 reject_reason; // bit per failing check
};

// reject_reason codes for NvidiaGspFwParse — bit per failing check so
// multiple independent failures can be reported without losing detail.
inline constexpr u32 kNvFwRejectBlobTooShort = 1u << 0;
inline constexpr u32 kNvFwRejectBadMagic = 1u << 1;
inline constexpr u32 kNvFwRejectBadVersion = 1u << 2;
inline constexpr u32 kNvFwRejectHeaderOffset = 1u << 3; // header_offset != 24
inline constexpr u32 kNvFwRejectDataBounds = 1u << 4;   // data_offset + data_size > blob
inline constexpr u32 kNvFwRejectDescTooSmall = 1u << 5; // data_offset - header_offset < 76
inline constexpr u32 kNvFwRejectOversize = 1u << 6;     // data_size > kNvidiaMaxGspImageBytes

/// Parsed view of an `nvfw_hs_header_v2` (9 dwords) inside a caller-
/// owned firmware blob. Zero heap; pointers alias into `blob`.
struct NvidiaHsHeaderV2Parsed
{
    bool valid;

    u32 sig_dbg_offset;
    u32 sig_dbg_size;
    u32 sig_prod_offset;
    u32 sig_prod_size;
    u32 patch_loc;
    u32 patch_sig;
    u32 meta_data_offset;
    u32 meta_data_size;
    u32 num_sig;

    const u8* sig_dbg;   // nullptr when sig_dbg_size == 0 or invalid
    const u8* sig_prod;  // nullptr when sig_prod_size == 0 or invalid
    const u8* meta_data; // nullptr when meta_data_size == 0 or invalid

    u32 reject_reason;
};

// reject_reason codes for NvidiaHsHeaderV2Parse.
inline constexpr u32 kNvHsRejectTooShort = 1u << 0;
inline constexpr u32 kNvHsRejectSigDbgBounds = 1u << 1;
inline constexpr u32 kNvHsRejectSigProdBounds = 1u << 2;
inline constexpr u32 kNvHsRejectPatchBounds = 1u << 3;
inline constexpr u32 kNvHsRejectMetaBounds = 1u << 4;
inline constexpr u32 kNvHsRejectNumSigInvalid = 1u << 5;
inline constexpr u32 kNvHsRejectNoSignature = 1u << 6;

/// One located section span inside the inner ELF64 RISC-V GSP image.
struct NvidiaGspElfSectionSpan
{
    bool present;
    char name[kNvidiaGspElfSecNameMax];
    const u8* data;
    u64 offset;
    u64 size;
};

/// Parsed section spans from an inner ELF64 RISC-V GSP image.
/// Zero heap; pointers alias into the caller's ELF buffer.
struct NvidiaGspElfParsed
{
    bool valid;
    u16 elf_machine;   // expected EM_RISCV (243)
    u16 section_count; // e_shnum
    u16 shstrndx;      // e_shstrndx
    NvidiaGspElfSectionSpan fwimage;
    u32 signature_count;
    NvidiaGspElfSectionSpan signatures[kNvidiaGspElfMaxSignatures];
    u32 reject_reason;
};

// reject_reason codes for NvidiaGspElfParse.
inline constexpr u32 kNvElfRejectTooShort = 1u << 0;
inline constexpr u32 kNvElfRejectBadHeader = 1u << 1;
inline constexpr u32 kNvElfRejectBadMachine = 1u << 2;
inline constexpr u32 kNvElfRejectBadSectionTable = 1u << 3;
inline constexpr u32 kNvElfRejectBadStrtab = 1u << 4;
inline constexpr u32 kNvElfRejectSectionBounds = 1u << 5;
inline constexpr u32 kNvElfRejectMissingFwImage = 1u << 6;
inline constexpr u32 kNvElfRejectTooManySigs = 1u << 7;

/// Parse an NVIDIA GSP firmware container. `parsed` is populated
/// with views into `blob`, so `blob` MUST remain valid for the
/// lifetime of `parsed`.
///
/// Returns:
///   - Ok on a structurally valid image.
///   - Err{InvalidArgument} for null/short input.
///   - Err{Corrupt} when a structural check fails (reject_reason
///     populated in the output struct for diagnosis).
::duetos::core::Result<void> NvidiaGspFwParse(const u8* blob, u32 blob_size, NvidiaGspFwParsed* parsed);

/// Parse an `nvfw_hs_header_v2` (9 dwords) located at `hs_offset`
/// inside `blob` (`blob_size` bytes), strictly bounds-checking every
/// signature, patch-table, and metadata span against `blob_size`.
::duetos::core::Result<void> NvidiaHsHeaderV2Parse(const u8* blob, u32 blob_size, u32 hs_offset,
                                                   NvidiaHsHeaderV2Parsed* parsed);

/// Parse an inner ELF64 RISC-V GSP firmware image (`EM_RISCV`),
/// locating `.fwimage` and all `.fwsignature_*` section spans with
/// strict bounds and overflow checks.
::duetos::core::Result<void> NvidiaGspElfParse(const u8* elf, u32 elf_size, NvidiaGspElfParsed* parsed);

/// Look up a signature span by chip suffix (e.g. "gb20x", "ad10x",
/// "ga10x") or full section name (".fwsignature_gb20x"). Returns
/// nullptr if not present or `parsed.valid == false`.
const NvidiaGspElfSectionSpan* NvidiaGspElfFindSignature(const NvidiaGspElfParsed& parsed, const char* chip_suffix);

/// Pretty-print a 1-line summary to the kernel serial log. Used by
/// `nvidia::Probe` to record which GSP firmware an operator has
/// installed. No-op when `parsed.valid == false` (the caller logged
/// the reject_reason via the Result path).
void NvidiaGspFwLog(const char* basename, const NvidiaGspFwParsed& parsed);

/// Map a descriptor size to an arch-class enum. Stable; lives here so
/// a future shell command can render the class cleanly.
NvidiaGspArchClass NvidiaGspClassifyDescriptor(u32 descriptor_size);

/// Boot-time self-test. Constructs synthetic images in a static
/// buffer and asserts the parser pulls the expected fields out.
/// Tests the happy paths for TU10x-class and GA102+-class images,
/// reject paths for each failure mode, `nvfw_hs_header_v2`, and
/// inner ELF64 RISC-V `.fwimage` / `.fwsignature_*` section spans.
void NvidiaGspFwSelfTest();

} // namespace duetos::drivers::gpu::nvidia
