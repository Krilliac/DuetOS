#pragma once

#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — Intel GPU GSC firmware-image (`$FPT` + `$CPD` + `$MN2`
 * manifest metadata) parser.
 *
 * Intel discrete graphics (DG2 / Arc Alchemist / Battlemage Xe2) and
 * modern integrated GPUs (Meteor Lake / Arrow Lake / Lunar Lake) carry
 * the Graphics System Controller (GSC). GSC firmware ships either as
 * a Flash Partition Table (`$FPT`) containing `FTPR` / `RBEP` / `OPRO`
 * / `OPRC` partitions, or as a standalone Code Partition Directory
 * (`$CPD`) whose `.man` entry carries an `$MN2` module manifest header
 * (`intel_gsc_manifest_header` in Linux i915/xe and `intel/igsc`).
 *
 * This parser is freestanding (zero heap, no kernel-only deps beyond
 * `util/types.h`) and clean-room. It validates:
 *   - `$FPT` header (at byte 0 or after a 16-byte ROM-bypass prelude)
 *     and every partition span.
 *   - `$CPD` directory header (`$CPD` marker, version, entry table)
 *     and per-entry masked offsets (bits [24:0], bit 25 = Huffman).
 *   - `$MN2` partition manifest header (`vendor == 0x8086`, header
 *     version, BCD release date, security version, firmware version
 *     and compatibility version tuples).
 *
 * Threading: pure functions. No global state. Safe from any context
 * where the caller holds `blob` valid for the lifetime of the view.
 *
 * Subsystem isolation: kernel-only parser; guest processes cannot
 * invoke it directly (FwLoad cap-gate mediates firmware access).
 */

namespace duetos::drivers::gpu::intel
{

inline constexpr u32 kIntelGscFptMarker = 0x54504624u; // "$FPT" LE
inline constexpr u32 kIntelGscRomBypassBytes = 16u;
inline constexpr u32 kIntelGscFptHeaderBytes = 32u;
inline constexpr u32 kIntelGscFptEntryBytes = 32u;
inline constexpr u32 kIntelGscPartitionNameBytes = 4u;
inline constexpr u32 kIntelGscMaxEntries = 32u;

// Code Partition Directory ($CPD) & Manifest ($MN2) constants
// (Meteor Lake / Arrow Lake / Lunar Lake / Alchemist / Battlemage).
inline constexpr u32 kIntelGscCpdMarker = 0x44504324u; // "$CPD" LE
inline constexpr u32 kIntelGscCpdHeaderBytes = 20u;
inline constexpr u32 kIntelGscCpdEntryBytes = 24u;
inline constexpr u32 kIntelGscCpdEntryNameBytes = 12u;
inline constexpr u32 kIntelGscCpdMaxEntries = 32u;
inline constexpr u32 kIntelGscCpdEntryOffsetMask = 0x01FFFFFFu;
inline constexpr u32 kIntelGscCpdEntryHuffmanFlag = 1u << 25u;

inline constexpr u32 kIntelGscManifestMagic = 0x324E4D24u; // "$MN2" LE
inline constexpr u32 kIntelGscManifestMinBytes = 0x68u;    // 104 B floor (standard 128 B)
inline constexpr u32 kIntelGscVendorIntel = 0x8086u;

enum class IntelGscPartitionKind : u8
{
    Unknown = 0,
    Ftpr,   // Code partition — operational firmware. (igsc "fw")
    Oprom,  // OPROM data partition. (igsc "oprom-data")
    OpromC, // OPROM code partition. (igsc "oprom-code")
    IaFw,   // Intel Audio Firmware partition.
    Mdmv,   // Manufacturing diagnostic / vendor info partition.
    Glut,   // Global lookup table.
    Mftp,   // Manufacturing test partition. Not present in production
            // images; flag it loudly when seen.
    Dlmp,   // Debug-logger manufacturing partition.
    Fpfs,   // Field-programmable fuse store.
    Pmcp,   // Power-management controller partition.
    Rbep,   // ROM-bypass extension partition (MTL/ARL/LNL/BMG).
    Nftp,   // Normal/Full firmware partition.
};

struct IntelGscFwSection
{
    // Pointer back into the firmware blob (not owned). Null if the
    // section was not present in the image.
    const u8* data;
    u32 size;
    // Byte offset inside the FPT image. Useful for diagnostic logs.
    u32 image_offset;
};

struct IntelGscFwEntry
{
    char name[kIntelGscPartitionNameBytes + 1];
    IntelGscPartitionKind kind;
    u32 offset;
    u32 length;
    u32 partition_flags;
};

/// 4-component version tuple carried in `$MN2` manifests.
struct IntelGscVersion
{
    u16 major;
    u16 minor;
    u16 hotfix;
    u16 build;
};

/// Extracted `$MN2` manifest metadata from a `$CPD` `.man` entry.
struct IntelGscManifestMeta
{
    bool valid;
    u32 cpd_relative_offset; // byte offset from `$CPD` header start
    u32 image_offset;        // byte offset from outer image start
    u32 length;              // manifest entry byte length
    u32 header_type;
    u32 header_length_dwords;
    u32 header_version;
    u32 vendor;
    u32 date_bcd; // YYYYMMDD BCD
    u32 size_dwords;
    u32 security_version;
    IntelGscVersion fw_version;
    IntelGscVersion compat_version;
};

/// One entry inside an Intel `$CPD` directory.
struct IntelGscCpdEntry
{
    char name[kIntelGscCpdEntryNameBytes + 1];
    u32 offset; // masked offset (bits [24:0]), relative to `$CPD`
    u32 length;
    bool huffman_compressed;
    bool is_manifest;
    const u8* data; // nullptr if length == 0 or invalid
};

/// Parsed view of an Intel `$CPD` Code Partition Directory.
struct IntelGscCpdParsed
{
    bool valid;
    u32 num_entries_declared;
    u32 num_entries_walked;
    u32 invalid_entries;
    u8 header_version;
    u8 entry_version;
    u8 header_length;
    u8 flags;
    char partition_name[kIntelGscPartitionNameBytes + 1];
    u32 crc32;
    IntelGscCpdEntry entries[kIntelGscCpdMaxEntries];
    IntelGscManifestMeta manifest;
    u32 walked_bytes;
};

struct IntelGscFwParsed
{
    // True iff the FPT header validated and at least one entry
    // walked cleanly.
    bool valid;

    // True iff the image started with a 16-byte ROM-bypass prelude
    // (older ME-style image). Modern GSC images set this false.
    bool rom_bypass_present;

    // Header dwords pulled out for diagnostics.
    u32 num_entries_declared;
    u32 num_entries_walked;
    u32 fitc_version_packed; // major | minor<<8 | hotfix<<16 | build<<24
    u8 header_version;
    u8 entry_version;
    u8 header_length;
    u8 header_checksum;

    // Recognised partitions. Set if the image carries them.
    IntelGscFwSection ftpr;
    IntelGscFwSection oprom;
    IntelGscFwSection oprom_code;
    IntelGscFwSection ia_fw;

    // Per-entry roll-up (bounded). Lets a caller list partitions
    // without re-walking.
    IntelGscFwEntry entries[kIntelGscMaxEntries];

    // Bookkeeping.
    u32 unknown_entries;     // entries whose name we don't recognise
    u32 invalid_entries;     // entries whose offset+length leaves the blob
    u32 manufacturing_flags; // bit per "test-only" partition seen (MFTP / DLMP)
    u32 walked_bytes;        // bytes consumed (header + entries actually walked)

    // Wave 23: MTL/ARL/LNL/Battlemage RBEP + embedded `$CPD` / `$MN2`
    // manifest metadata extracted from FTPR or RBEP when present.
    IntelGscFwSection rbep;
    bool cpd_present;
    u8 cpd_header_version;
    u32 cpd_entry_count;
    u32 cpd_image_offset;
    IntelGscManifestMeta manifest;
};

/// Parse an Intel GSC `$FPT` firmware image. The output `parsed` is
/// populated with views into `blob`, so `blob` MUST remain valid
/// for the lifetime of `parsed`. If FTPR or RBEP carries an embedded
/// `$CPD`, its version and `$MN2` manifest metadata are extracted.
::duetos::core::Result<void> IntelGscFwParse(const u8* blob, u32 blob_size, IntelGscFwParsed* parsed);

/// Parse an Intel `$MN2` manifest header (`intel_gsc_manifest_header`)
/// at `(data, size)` and record its CPD-relative and outer image
/// offsets cleanly.
::duetos::core::Result<void> IntelGscManifestParse(const u8* data, u32 size, u32 cpd_rel_offset, u32 image_offset,
                                                   IntelGscManifestMeta* out);

/// Parse a standalone (or partition-extracted) Intel `$CPD` Code
/// Partition Directory and extract its `.man` `$MN2` manifest metadata
/// when present.
::duetos::core::Result<void> IntelGscCpdParse(const u8* blob, u32 blob_size, IntelGscCpdParsed* parsed);

/// Map a 4-byte ASCII partition name to a kind enum.
IntelGscPartitionKind IntelGscClassifyName(const char* four_bytes);

/// Pretty-print a 1-line summary to the kernel serial log for use
/// during driver bring-up. Idempotent / no allocation.
void IntelGscFwLog(const IntelGscFwParsed& parsed);

/// Boot-time self-test covering `$FPT`, `$CPD`, and `$MN2` manifest
/// metadata extraction.
void IntelGscFwSelfTest();

} // namespace duetos::drivers::gpu::intel
