#pragma once

#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — exFAT driver: probe, multi-cluster directory walk,
 * subdirectory recursion, and path-based read/write/mkdir.
 *
 * exFAT boot sector (sector 0) signature is "EXFAT   " (EXFAT +
 * 3 spaces) at offset 3. Unlike FAT32 and NTFS, exFAT uses a
 * much simpler boot record layout but still shares the 0x55AA
 * boot signature at offset 510.
 *
 * Directories (root and subdirectories) are cluster streams of 32-byte
 * directory entries starting at `first_cluster_of_root` (for root,
 * always FAT-chained) or a subdirectory's `first_cluster` (either
 * FAT-chained or contiguous `NoFatChain=1` per Microsoft exFAT spec
 * §7.6.1). Each logical file or subdirectory is made of a primary entry
 * (type 0x85 File Directory Entry), followed by a stream-extension
 * entry (type 0xC0, carries size + first-cluster + name length +
 * allocation flags), followed by 1..17 file-name entries (type 0xC1,
 * each carries 15 UTF-16 chars, up to 255 code units = 19 slots = 608
 * bytes). We walk full directory cluster streams (root and arbitrary
 * subdirectories up to kMaxSubdirDepth), assembling dirent sets across
 * sector and cluster boundaries into `DirEntry` records.
 *
 * Scope:
 *   - Signature probe + boot-sector record.
 *   - Multi-cluster directory walk (root and subdirectories, both
 *     FAT-chained and contiguous NoFatChain=1) with cross-sector and
 *     cross-cluster dirent-set assembly (up to 255-character names).
 *   - Up to kMaxDirEntries entries captured per volume root snapshot
 *     (on-disk lookups and directory listings walk full streams beyond
 *     that cap).
 *   - Path-based resolution (`ExfatFindByPath`) and directory listing
 *     (`ExfatListDir`), bounded by `kMaxSubdirDepth` and `kMaxDirClusters`
 *     with cycle detection.
 *   - Root-directory and path-based file/subdirectory mutation:
 *     write-in-place, append/grow, create, mkdir, truncate. Mirrors the
 *     proven FAT32 write path (kernel/fs/fat32_write.cpp +
 *     fat32_create.cpp): allocate free clusters, chain them through the
 *     FAT (4-byte LE entries, EOC == 0xFFFFFFFF), flip the allocation-
 *     bitmap bits, update parent Stream-Extension DataLength /
 *     ValidDataLength + SetChecksum when a subdirectory grows (converting
 *     NoFatChain=1 subdirectories to FAT-chained on growth), and plant /
 *     patch the File (0x85) + Stream-Extension (0xC0) + FileName (0xC1)
 *     dirent set across arbitrary sector and cluster boundaries with
 *     exact SetChecksum and NameHash.
 *   - Offset-aware file read (`ExfatReadAt`), mirroring
 *     `fat32::Fat32ReadAt`. The VFS mount tier (`VfsBackend::Exfat`,
 *     fs/vfs.h) reads through its pinned twin `ExfatReadAtPinned`. Both
 *     DuetOS-owned volumes (adopted via `ExfatProbe`) and explicit
 *     opt-in foreign read-only volumes (`ExfatMountForeignReadOnly` /
 *     `VfsMountForeignExfatReadOnly`, marked `read_only = true` with
 *     all mutating APIs rejected fail-closed and no `BlockOwnedRegionAdd`)
 *     are supported.
 *   - On-disk Up-case Table (dirent type `0x82`) parsing, checksum
 *     validation, and sparse BMP storage (supporting both uncompressed
 *     and `0xFFFF` run-length compressed tables per exFAT spec §7.2),
 *     consulted for Unicode case-insensitive lookup and `ExfatComputeNameHash`
 *     with clean ASCII-folding fallback when absent or corrupt.
 *
 * Not in scope (precise GAPs annotated at the call sites):
 *   - Defragmentation / contiguous (NoFatChain) creation — every new
 *     file or subdirectory we create is FAT-chained (pre-existing
 *     NoFatChain=1 streams are read natively and materialized into the
 *     FAT when grown).
 *   - TexFAT (the transactional safe-FAT second FAT) — volumes
 *     with NumberOfFats == 2 get only FAT #1 maintained.
 *
 * Context: kernel, polling synchronous.
 */

namespace duetos::fs::exfat
{

inline constexpr u32 kMaxVolumes = 8;
inline constexpr u32 kMaxDirEntries = 32;
inline constexpr u64 kBootSectorLba = 0;

/// Maximum UTF-16 code units in an exFAT filename (exFAT spec §7.4.1.1).
inline constexpr u32 kMaxNameUnits = 255;

/// Maximum 32-byte directory entry slots in a single exFAT File dirent set.
/// Standard File (0x85) + StreamExt (0xC0) + 17 FileName (0xC1) = 19 slots
/// (608 bytes); capped at 32 slots (1024 bytes) to tolerate extra benign
/// secondary entries while bounding scratch storage.
inline constexpr u32 kMaxDirentSetSlots = 32;

/// Hard bound on clusters traversed in any directory cluster stream
/// (guards against hostile or cyclic FAT tables; strictly <= kMaxChainClusters).
inline constexpr u32 kMaxDirClusters = 1024;
/// The format's limit for one directory in bytes (exFAT specification). A
/// cluster may be 32 MiB, so the cluster limit alone would allow 32 GiB.
inline constexpr u64 kMaxDirBytes = 256ull << 20;
/// Backwards-compatible alias for root-directory cluster traversal cap.
inline constexpr u32 kMaxRootDirClusters = kMaxDirClusters;

/// Maximum path component nesting depth accepted by path-based exFAT APIs.
inline constexpr u32 kMaxSubdirDepth = 32;

/// FAT-style directory attribute bit in File Directory Entry (0x85).
inline constexpr u8 kAttrDirectory = 0x10;

/// Logical-to-physical coordinates for a 32-byte directory slot inside a
/// cluster-chained directory stream.
struct ExfatSlotCoords
{
    u64 cluster_index;     // 0-based ordinal in the directory's FAT chain
    u32 sector_in_cluster; // 0 .. sectors_per_cluster - 1
    u32 offset_in_sector;  // byte offset within sector (multiple of 32)
};

/// Number of 32-byte dirent slots needed for a filename of `name_units`
/// UTF-16 code units (File + StreamExt + ceil(name_units / 15) FileName).
/// Returns 0 if `name_units` is 0 or exceeds `kMaxNameUnits`.
inline constexpr u32 ExfatDirentSetSlotCount(u32 name_units)
{
    if (name_units == 0 || name_units > kMaxNameUnits)
    {
        return 0;
    }
    return 2u + ((name_units + 14u) / 15u);
}

/// Resolve a 0-based logical 32-byte directory slot index into its
/// (cluster ordinal, sector-within-cluster, byte-offset-within-sector)
/// tuple. Rejects invalid geometry and null output pointers.
inline constexpr bool ExfatResolveSlotCoords(u64 logical_slot, u32 bytes_per_sector, u32 sectors_per_cluster,
                                             ExfatSlotCoords* out)
{
    if (out == nullptr || bytes_per_sector < 512u || (bytes_per_sector % 32u) != 0 || sectors_per_cluster == 0)
    {
        return false;
    }
    const u64 slots_per_sector = static_cast<u64>(bytes_per_sector / 32u);
    if (static_cast<u64>(sectors_per_cluster) > (~u64(0)) / slots_per_sector)
    {
        return false;
    }
    const u64 slots_per_cluster = static_cast<u64>(sectors_per_cluster) * slots_per_sector;
    const u64 in_cluster = logical_slot % slots_per_cluster;
    out->cluster_index = logical_slot / slots_per_cluster;
    out->sector_in_cluster = static_cast<u32>(in_cluster / slots_per_sector);
    out->offset_in_sector = static_cast<u32>((in_cluster % slots_per_sector) * 32u);
    return true;
}

/// Number of distinct logical sectors touched by a contiguous run of
/// `slot_count` 32-byte dirent slots starting at `start_slot`. Returns 0
/// on invalid parameters or 64-bit overflow.
inline constexpr u64 ExfatSpanSectorCount(u64 start_slot, u32 slot_count, u32 bytes_per_sector)
{
    if (slot_count == 0 || bytes_per_sector < 512u || (bytes_per_sector % 32u) != 0)
    {
        return 0;
    }
    const u64 span = static_cast<u64>(slot_count - 1u);
    if (span > (~u64(0)) - start_slot)
    {
        return 0;
    }
    const u64 slots_per_sector = static_cast<u64>(bytes_per_sector / 32u);
    const u64 first_sec = start_slot / slots_per_sector;
    const u64 last_sec = (start_slot + span) / slots_per_sector;
    return (last_sec - first_sec) + 1u;
}

/// Sparse non-identity entry in a parsed exFAT Up-case Table (code point `from`
/// folds to `to`; code points absent from the table map to themselves).
struct ExfatUpcaseEntry
{
    u16 from;
    u16 to;
};

/// Maximum non-identity BMP mappings retained from an on-disk Up-case Table.
/// Microsoft's full BMP Up-case Table has ~1032 non-identity entries; 2048
/// holds it completely in ~8 KiB of static storage with generous headroom.
inline constexpr u32 kExfatMaxUpcaseEntries = 2048;

/// Compact, sorted representation of an on-disk exFAT Up-case Table (spec §7.2).
/// Entries are strictly sorted by `from` for O(log N) lookup.
struct ExfatUpcaseTable
{
    bool valid;
    u32 checksum;
    u32 entry_count;
    ExfatUpcaseEntry entries[kExfatMaxUpcaseEntries];
};

/// Fold one UTF-16 code unit using `tbl` when valid, or fall back to ASCII
/// `a..z` -> `A..Z` when `tbl == nullptr || !tbl->valid`.
inline u16 ExfatUpcaseCodeUnit(const ExfatUpcaseTable* tbl, u16 cp)
{
    if (tbl == nullptr || !tbl->valid)
    {
        if (cp >= static_cast<u16>('a') && cp <= static_cast<u16>('z'))
        {
            return static_cast<u16>(cp - 32u);
        }
        return cp;
    }
    u32 lo = 0;
    u32 hi = tbl->entry_count;
    while (lo < hi)
    {
        const u32 mid = lo + ((hi - lo) / 2u);
        const u16 key = tbl->entries[mid].from;
        if (key == cp)
        {
            return tbl->entries[mid].to;
        }
        if (key < cp)
        {
            lo = mid + 1u;
        }
        else
        {
            hi = mid;
        }
    }
    return cp;
}

/// Case-insensitive comparison of two UTF-16LE code-unit sequences using
/// `tbl` (falling back to ASCII folding when `tbl` is absent/invalid).
inline bool ExfatUtf16EqualWithUpcase(const ExfatUpcaseTable* tbl, const u16* a, u32 a_len, const u16* b, u32 b_len)
{
    if (a_len != b_len)
    {
        return false;
    }
    if (a_len == 0)
    {
        return true;
    }
    if (a == nullptr || b == nullptr)
    {
        return false;
    }
    for (u32 i = 0; i < a_len; ++i)
    {
        if (ExfatUpcaseCodeUnit(tbl, a[i]) != ExfatUpcaseCodeUnit(tbl, b[i]))
        {
            return false;
        }
    }
    return true;
}

/// Incremental state for streaming an on-disk exFAT Up-case Table (spec §7.2),
/// supporting both uncompressed 16-bit entries and `0xFFFF` + run-length
/// compressed identity spans across arbitrary sector/cluster chunks.
struct ExfatUpcaseDecoder
{
    u32 next_cp;
    u32 checksum;
    bool pending_run;
    bool overflow;
    bool bad_format;
};

inline void ExfatUpcaseDecoderInit(ExfatUpcaseDecoder* dec, ExfatUpcaseTable* out)
{
    if (dec != nullptr)
    {
        dec->next_cp = 0;
        dec->checksum = 0;
        dec->pending_run = false;
        dec->overflow = false;
        dec->bad_format = false;
    }
    if (out != nullptr)
    {
        out->valid = false;
        out->checksum = 0;
        out->entry_count = 0;
    }
}

/// Feed an even-length byte chunk `buf[0..len)` of an on-disk Up-case Table
/// into `dec` and populate `out`. Returns false on malformed compression or
/// table overflow (> 65536 BMP code points or > `kExfatMaxUpcaseEntries`
/// non-identity mappings).
inline bool ExfatUpcaseDecoderFeed(ExfatUpcaseDecoder* dec, ExfatUpcaseTable* out, const u8* buf, usize len)
{
    if (dec == nullptr || out == nullptr || (len & 1u) != 0 || (len > 0 && buf == nullptr))
    {
        return false;
    }
    if (dec->overflow || dec->bad_format)
    {
        return false;
    }
    for (usize i = 0; i < len; i += 2u)
    {
        const u8 b0 = buf[i];
        const u8 b1 = buf[i + 1u];
        dec->checksum = (((dec->checksum & 1u) ? 0x80000000u : 0u) | (dec->checksum >> 1)) + static_cast<u32>(b0);
        dec->checksum = (((dec->checksum & 1u) ? 0x80000000u : 0u) | (dec->checksum >> 1)) + static_cast<u32>(b1);
        const u16 word = static_cast<u16>(static_cast<u16>(b0) | (static_cast<u16>(b1) << 8));
        if (dec->pending_run)
        {
            dec->pending_run = false;
            if (word == 0 || dec->next_cp + static_cast<u32>(word) > 0x10000u)
            {
                dec->bad_format = true;
                return false;
            }
            dec->next_cp += static_cast<u32>(word);
            continue;
        }
        if (word == 0xFFFFu)
        {
            dec->pending_run = true;
            continue;
        }
        if (dec->next_cp >= 0x10000u)
        {
            dec->bad_format = true;
            return false;
        }
        const u16 cp = static_cast<u16>(dec->next_cp);
        ++dec->next_cp;
        if (word != cp)
        {
            if (out->entry_count >= kExfatMaxUpcaseEntries)
            {
                dec->overflow = true;
                return false;
            }
            out->entries[out->entry_count].from = cp;
            out->entries[out->entry_count].to = word;
            ++out->entry_count;
        }
    }
    return true;
}

/// Finalise a streamed Up-case Table decode against `expected_checksum`.
/// Marks `out->valid = true` iff no errors occurred, no truncated `0xFFFF`
/// escape remains, and the 32-bit table checksum matches. An uncompressed
/// 128 KiB table (65536 entries) ends with literal `0xFFFF` at `U+FFFF`,
/// which is accepted as the final identity entry.
inline bool ExfatUpcaseDecoderFinish(const ExfatUpcaseDecoder* dec, ExfatUpcaseTable* out, u32 expected_checksum)
{
    if (dec == nullptr || out == nullptr)
    {
        return false;
    }
    const bool literal_final_ffff = dec->pending_run && dec->next_cp == 0xFFFFu;
    if (dec->overflow || dec->bad_format || (dec->pending_run && !literal_final_ffff) ||
        (dec->next_cp == 0 && !literal_final_ffff))
    {
        out->valid = false;
        out->entry_count = 0;
        return false;
    }
    if (dec->checksum != expected_checksum)
    {
        out->valid = false;
        out->entry_count = 0;
        return false;
    }
    out->checksum = dec->checksum;
    out->valid = true;
    return true;
}

/// exFAT NameHash over `count` UTF-16 code units using `tbl` (falling back
/// to ASCII a-z up-casing when `tbl` is null/invalid), byte-wise 16-bit
/// rotate-right-and-add over LE bytes, per spec §7.4.1.
inline u16 ExfatComputeNameHash(const u16* units, u32 count, const ExfatUpcaseTable* tbl = nullptr)
{
    if (units == nullptr)
    {
        return 0;
    }
    u16 hash = 0;
    for (u32 i = 0; i < count; ++i)
    {
        const u16 up = ExfatUpcaseCodeUnit(tbl, units[i]);
        const u32 lo = static_cast<u32>(up & 0xFFu);
        const u32 hi = static_cast<u32>((up >> 8) & 0xFFu);
        const u32 r1 = ((static_cast<u32>(hash) << 15) | (static_cast<u32>(hash) >> 1)) & 0xFFFFu;
        hash = static_cast<u16>((r1 + lo) & 0xFFFFu);
        const u32 r2 = ((static_cast<u32>(hash) << 15) | (static_cast<u32>(hash) >> 1)) & 0xFFFFu;
        hash = static_cast<u16>((r2 + hi) & 0xFFFFu);
    }
    return hash;
}

/// exFAT SetChecksum over a contiguous dirent set of `entry_count` 32-byte
/// entries starting at `entries`, skipping bytes 2 and 3 of the primary
/// File entry (the checksum field itself), per exFAT spec §6.3.3.
inline u16 ExfatComputeSetChecksum(const u8* entries, u32 entry_count)
{
    if (entries == nullptr || entry_count == 0 || entry_count > kMaxDirentSetSlots)
    {
        return 0;
    }
    u16 checksum = 0;
    const u32 total = entry_count * 32u;
    for (u32 i = 0; i < total; ++i)
    {
        if (i == 2u || i == 3u)
        {
            continue;
        }
        const u32 rot = ((static_cast<u32>(checksum) << 15) | (static_cast<u32>(checksum) >> 1)) & 0xFFFFu;
        checksum = static_cast<u16>((rot + static_cast<u32>(entries[i])) & 0xFFFFu);
    }
    return checksum;
}

/// True iff `ch` is a safe-ASCII printable exFAT path-component character:
/// printable ASCII `[0x20, 0x7E]` excluding illegal FAT/exFAT filename
/// characters `"`, `*`, `/`, `:`, `<`, `>`, `?`, `\`, `|`.
inline constexpr bool ExfatIsValidPathChar(u8 ch)
{
    if (ch < 0x20u || ch >= 0x7Fu)
    {
        return false;
    }
    switch (static_cast<char>(ch))
    {
    case '"':
    case '*':
    case '/':
    case ':':
    case '<':
    case '>':
    case '?':
    case '\\':
    case '|':
        return false;
    default:
        return true;
    }
}

/// Overflow-safe in-place write span check: true iff `[offset, offset+len)`
/// stays inside `size_bytes` without `u64` wraparound.
inline bool ExfatCheckedInPlaceSpan(u64 offset, u64 len, u64 size_bytes)
{
    return offset <= size_bytes && len <= size_bytes - offset;
}

/// Overflow-safe cluster-growth arithmetic for exFAT append/create/truncate.
/// Rejects `old_size + add_len` wraparound, zero `cluster_bytes`, and any
/// cluster delta exceeding `max_clusters` BEFORE narrowing to `u32`.
inline bool ExfatCheckedGrowthClusters(u64 old_size, u64 add_len, u64 cluster_bytes, u32 max_clusters,
                                       u64* out_new_size, u32* out_add_clusters)
{
    if (cluster_bytes == 0 || out_new_size == nullptr || out_add_clusters == nullptr)
    {
        return false;
    }
    if (add_len > (~u64(0)) - old_size)
    {
        return false;
    }
    const u64 new_size = old_size + add_len;
    const u64 old_clusters = (old_size == 0) ? 0ULL : (((old_size - 1ULL) / cluster_bytes) + 1ULL);
    const u64 new_clusters = (new_size == 0) ? 0ULL : (((new_size - 1ULL) / cluster_bytes) + 1ULL);
    const u64 delta = new_clusters - old_clusters;
    if (delta > static_cast<u64>(max_clusters))
    {
        return false;
    }
    *out_new_size = new_size;
    *out_add_clusters = static_cast<u32>(delta);
    return true;
}

/// Probe-time cross-check between the exFAT boot sector's declared
/// BytesPerSector, the underlying block device's native sector size, and the
/// driver's sector scratch buffer capacity.
inline bool ExfatValidateProbeSectorSize(u32 fs_bps, u32 dev_sector_size, u32 scratch_bytes)
{
    if (fs_bps < 512 || fs_bps > scratch_bytes || dev_sector_size == 0)
    {
        return false;
    }
    return fs_bps == dev_sector_size;
}

/// DuetOS-ownership marker for an exFAT volume: the VolumeSerialNumber
/// field (VBR offset 0x64) stamped to this exact value by the DuetOS
/// exFAT formatter. It is the exFAT analogue of fat32::kDuetOsVolumeId
/// (same value, same intent) — the single signal `ExfatProbe` uses to
/// tell a volume DuetOS formatted from a foreign one (a Windows / macOS
/// SD card, a USB stick). exFAT carries its volume label in a root-dir
/// entry (type 0x83), not the boot sector, so — unlike FAT32, which
/// requires BOTH a serial and a label — the serial alone is the marker
/// here; a 1-in-2^32 accidental collision is acceptable under this
/// threat model. (Not a security boundary: a disk that deliberately
/// forges the serial can still be adopted — the threat model is
/// accidental corruption of the user's own Windows/macOS data, not a
/// hostile disk. Mirrors the FAT32 adoption gate landed in 7bb94062.)
inline constexpr u32 kDuetOsVolumeSerial = 0xCAFEBABE;

// exFAT directory-entry type bytes. The high bit distinguishes
// "in-use" (1) from "deleted" (0). Primary entry types share the
// 0x80..0xBF range; secondary (follow-up) entries use 0xC0..0xFF.
inline constexpr u8 kDirEntryEndOfDir = 0x00;
inline constexpr u8 kDirEntryUpcaseTable = 0x82;
inline constexpr u8 kDirEntryFile = 0x85;
inline constexpr u8 kDirEntryStreamExt = 0xC0;
inline constexpr u8 kDirEntryFileName = 0xC1;

struct DirEntry
{
    char name[kMaxNameUnits + 1]; // UTF-16 decoded to ASCII (up to 255 code units + NUL); non-ASCII -> '?'
    u8 attributes;                // FAT-style attribute byte (0x10 = DIR, 0x20 = ARCH)
    bool no_fat_chain;            // Stream-Extension GeneralSecondaryFlags bit 1 (contiguous stream, spec §7.6.1)
    u32 first_cluster;            // first cluster of the file/directory data
    u64 valid_data_len;           // "valid" length (always <= size_bytes)
    u64 size_bytes;               // file/directory size
};

struct Volume
{
    u32 block_handle;
    u32 block_generation; // BlockDeviceGeneration at mount; every transfer checks it
    u64 partition_offset_bytes;
    u64 volume_length_sectors;
    u32 fat_offset_sectors;
    u32 fat_length_sectors;
    u32 cluster_heap_offset_sectors;
    u32 cluster_count;
    u32 first_cluster_of_root;
    u32 volume_serial;            // VBR VolumeSerialNumber (offset 0x64)
    u8 bytes_per_sector_shift;    // log2
    u8 sectors_per_cluster_shift; // log2
    u8 number_of_fats;
    bool read_only;                       // true for opt-in foreign interop mounts (all writes refused)
    const ExfatUpcaseTable* upcase_table; // loaded on-disk Up-case Table (nullptr -> ASCII fallback)
    u32 root_entry_count;                 // count of parsed root entries
    DirEntry root_entries[kMaxDirEntries];
};

/// True iff `v` carries the DuetOS-ownership marker (VolumeSerialNumber
/// == kDuetOsVolumeSerial). Used by `ExfatProbe` to decide whether to
/// adopt the volume into the registry. A foreign exFAT volume returns
/// false and is never registered at boot, so its (root-dir) write paths
/// can never reach a partition DuetOS does not own. Safe to call with
/// v == nullptr (returns false).
bool ExfatVolumeIsDuetOsOwned(const Volume* v);

/// True iff `v` is null or was mounted strictly read-only (e.g. via
/// `ExfatMountForeignReadOnly`). Every mutating exFAT entry point
/// refuses volumes where this is true.
bool ExfatVolumeIsReadOnly(const Volume* v);

/// Probe the block device at `handle`. On success returns the
/// registry slot index; errors as for Ext4Probe. A volume that parses
/// as exFAT but lacks the DuetOS-ownership marker is recognised and
/// logged but NOT registered (returns ErrorCode::NotFound) — inert by
/// default, mirroring the FAT32 adoption gate (commit 7bb94062).
::duetos::core::Result<u32> ExfatProbe(u32 block_handle);

/// Explicit, opt-in, strictly READ-ONLY mount for a foreign exFAT
/// volume (Windows/macOS SD cards, USB media) for interop reading.
/// Bypasses the DuetOS ownership-marker gate while preserving full
/// VBR + geometry validation:
///   - Always registers at a volume slot >= 1 (NEVER slot 0), mirroring
///     `fat32::Fat32MountForeignReadOnly`.
///   - Marks `Volume::read_only = true` so every mutating exFAT API
///     fails closed.
///   - Loads and checksum-verifies the on-disk Up-case Table (type 0x82).
///   - NEVER calls `BlockOwnedRegionAdd`, keeping the block-layer
///     owned-write chokepoint closed on the foreign partition.
/// A volume that is already mounted read-only is adopted, not mounted twice.
/// Returns true and writes `*out_index` (>= 1) and, if given, the volume's
/// `ExfatVolumeEpoch` to `*out_epoch` on success. Every success is one claim
/// on the volume: undo it with `ExfatReleaseForeignVolume`.
bool ExfatMountForeignReadOnly(u32 block_handle, u32* out_index = nullptr, u64* out_epoch = nullptr);

/// Drop a single volume whose `block_handle` matches from the in-memory
/// registry (and release its up-case table slot). On-disk content is
/// untouched. Returns true if a matching volume was found and removed.
bool ExfatForgetVolume(u32 block_handle);

/// Give back one claim that `ExfatMountForeignReadOnly` took on the volume at
/// registry slot `index`; the last one forgets the volume. `epoch` is the one
/// the mount reported. Returns false, changing nothing, for slot 0, a slot that
/// is not `read_only` or holds another volume by now, and when there is no
/// claim (see `fat32::Fat32ReleaseForeignVolume`).
bool ExfatReleaseForeignVolume(u32 index, u64 epoch);
u32 ExfatVolumeCount();
const Volume* ExfatVolumeByIndex(u32 index);

/// What a caller outside the driver may know of a mounted volume.
struct VolumeInfo
{
    u64 epoch; // ExfatVolumeEpoch of this mount, never 0
    u32 block_handle;
    u32 block_generation;
    u32 first_cluster_of_root;
    bool read_only;
};

/// Copy the facts of the volume in slot `index` under one ExfatGuard hold.
/// `expected_epoch` 0 takes whatever is mounted there now. False when the slot
/// is empty or holds another mount. Use this and the *Pinned calls instead of
/// the pointer from ExfatVolumeByIndex, which an unmount clears at any time.
bool ExfatVolumeInfo(u32 index, u64 expected_epoch, VolumeInfo* out);

/// Mount epoch of registry slot `index` (page-cache / fd identity), or 0 if
/// the slot is empty. A kernel-wide unique value drawn at every mount
/// (fs/object_generation.h), so an identity taken under one mount never
/// matches a later volume in the same slot. exFAT identities are
/// path-addressed: the driver has no delete / rename, so within one mount a
/// path names one file for good. Lock-free (relaxed atomic load).
u64 ExfatVolumeEpoch(u32 index);
void ExfatScanAll();

#if defined(DUETOS_HOST_TEST)
/// Clear the probed volume registry (used by host tests so repeated
/// probes do not saturate `kMaxVolumes`).
void ExfatResetRegistry();
#endif

/// Re-walk the root directory for the registry volume at `index`,
/// refreshing ITS cached `root_entries` from disk. No-op if `index` is
/// out of range. The mutation API (below) takes a non-const `Volume*`
/// and refreshes whatever Volume instance the caller passed in — but
/// `ExfatVolumeByIndex` only ever hands out a `const Volume*`, so a
/// caller that mutates through its own working copy (e.g. a stack copy
/// of a probed volume) leaves the REGISTRY's own snapshot stale. Call
/// this after such a mutation, before any reader goes through the
/// registry (`ExfatVolumeByIndex` / the VFS `VfsBackend::Exfat` path),
/// so it observes the change. See `ExfatSelfTest`, which mutates a
/// stack copy and then exercises the real VFS resolve path.
void ExfatRefreshVolume(u32 index);

// ---------------------------------------------------------------
// Lookup, directory listing, and write path (root + subdirectories).
// Mutating calls take a non-const Volume* so root-level changes
// refresh the cached root snapshot (root_entries / root_entry_count)
// and a follow-up read sees the new state without a re-probe. All
// mutations enforce DuetOS ownership (`ExfatVolumeIsDuetOsOwned`) and
// `BlockDeviceIsWritable`, failing with -1 / false on a foreign volume,
// read-only device, full disk, invalid path, or I/O error.
// ---------------------------------------------------------------

/// Look up `name` (case-insensitive 8.3-or-long, as decoded into
/// DirEntry.name) in the cached root snapshot. Returns nullptr on
/// miss. Pointer is into the volume's snapshot — stable until the
/// next mutating call refreshes it.
const DirEntry* ExfatFindInRoot(const Volume* v, const char* name);

/// Atomically copies a root-directory entry out of the registered volume at
/// `index`.  Use this at VFS boundaries instead of retaining the pointer from
/// ExfatFindInRoot: a successful mutation may refresh the registry snapshot
/// concurrently.
bool ExfatLookupRootEntry(u32 index, const char* name, DirEntry* out);

/// Resolve a normalized volume-relative path (e.g. `"SUB1/SUB2/FILE.TXT"`,
/// optional single leading `'/'`) on disk from the root directory. Rejects
/// empty paths/components, `"."`, `".."`, NUL/control chars, component
/// lengths > `kMaxNameUnits` (255), nesting depth > `kMaxSubdirDepth` (32),
/// non-directory interior components, and corrupt/cyclic directory streams.
/// Writes the resolved file or directory `DirEntry` to `*out_entry`.
bool ExfatFindByPath(const Volume* v, const char* rel_path, DirEntry* out_entry);

/// Enumerate entries in the directory named by `rel_path` (`""` or `"/"`
/// lists the root directory). Writes up to `max_entries` entries into
/// `out_entries` and returns the number of entries written (`0..max_entries`),
/// or `-1` on an invalid path, missing or non-directory target, I/O error,
/// or corrupt/cyclic directory stream.
i32 ExfatListDir(const Volume* v, const char* rel_path, DirEntry* out_entries, u32 max_entries);

/// Epoch-pinned `ExfatListDir`: -1 also for a retired slot or a stale epoch.
i32 ExfatListDirPinned(u32 index, u64 expected_epoch, const char* rel_path, DirEntry* out_entries, u32 max_entries);

/// Epoch-pinned lookup by registry slot index under a single `ExfatGuard`
/// hold. Validates `index < kMaxVolumes && g_volume_used[index] &&
/// expected_epoch != 0 && g_volume_epoch[index] == expected_epoch` before
/// resolving `rel_path`. Returns false on invalid args, retired slot, stale
/// epoch, or miss.
bool ExfatFindByPathPinned(u32 index, u64 expected_epoch, const char* rel_path, DirEntry* out_entry);

/// Epoch-pinned read of a previously resolved `DirEntry` under `ExfatGuard`.
/// Validates `index < kMaxVolumes && g_volume_used[index] &&
/// expected_epoch != 0 && g_volume_epoch[index] == expected_epoch` while
/// holding `ExfatGuard` across the entire read.
i64 ExfatReadAtPinned(u32 index, u64 expected_epoch, const DirEntry* e, u64 offset, void* out, u64 len);

/// Epoch-pinned lookup + read under a single `ExfatGuard` hold, eliminating
/// slot-reuse / TOCTOU races between `ExfatVolumeByIndex`, `ExfatVolumeEpoch`,
/// `ExfatFindByPath`, and `ExfatReadAt`. Returns bytes read, 0 at genuine EOF,
/// or -1 on invalid args, retired slot, stale epoch, corrupt metadata, or I/O
/// error.
i64 ExfatReadPathPinned(u32 index, u64 expected_epoch, const char* rel_path, u64 offset, void* out, u64 len);

/// Offset-aware read-only access, mirroring `fat32::Fat32ReadAt`. Reads
/// up to `len` bytes starting at byte `offset` in `e`'s data into `out`.
/// Walks the FAT chain to skip past `offset`, then reads sector-by-
/// sector, clamped to `e->size_bytes`. Returns the number of bytes
/// copied, 0 only at a genuine EOF (`offset >= e->size_bytes`), or -1
/// on a bad argument, I/O error, OR corrupt/truncated metadata —
/// `e->size_bytes` is nonzero but `e->first_cluster` has no valid data
/// cluster, or the FAT chain ends (EOC / bad cluster) before as many
/// bytes as `size_bytes` promises for the requested span have been
/// delivered. Both are fail-closed by design: neither is allowed to
/// return 0 or a partial byte count, which would read to a caller
/// exactly like a legitimate EOF or short read instead of the
/// inconsistent on-disk state it actually is. Read-only — does not
/// require `BlockDeviceIsWritable` and never mutates the volume. `v` must
/// stay mounted across the call: a reader of a VFS node uses
/// `ExfatReadAtPinned` instead.
i64 ExfatReadAt(const Volume* v, const DirEntry* e, u64 offset, void* out, u64 len);

/// Overwrite `len` bytes at byte offset `offset` inside `e`. NO
/// size change, NO allocation — `offset + len` MUST be <=
/// `e->valid_data_len` (bytes past it were never written and read as zeros;
/// only an append moves that length). Full clusters inside the span are written
/// directly; head/tail partial clusters are read-modify-written.
/// Returns bytes written (== len on success) or -1.
i64 ExfatWriteInPlace(const Volume* v, const DirEntry* e, u64 offset, const void* buf, u64 len);

/// Append `len` bytes to the end of a root-dir file, allocating and
/// chaining clusters as needed, flipping the allocation-bitmap
/// bits, and patching the on-disk Stream-Extension entry's
/// valid_data_len + data_length fields. Returns bytes appended
/// (== len) or -1.
i64 ExfatAppendInRoot(Volume* v, const char* name, const void* buf, u64 len);

/// Create a new file in the root directory with `name` and initial
/// content. Allocates content clusters, grows the root directory cluster
/// chain if needed, and plants the File + Stream-Extension + FileName
/// dirent set (attr = 0x20 ARCHIVE, spanning sector and cluster boundaries
/// as needed for names up to 255 UTF-16 code units) with a valid
/// SetChecksum + NameHash. Returns the new size on success, -1 on a full
/// volume or root-directory cluster cap, duplicate name, empty/overlong
/// name (>255 units), or I/O error.
i64 ExfatCreateInRoot(Volume* v, const char* name, const void* buf, u64 len);

/// Truncate a root-dir file to `new_size`. Grows (zero-fill) via
/// the append path, shrinks by trimming the cluster chain + freeing
/// the bitmap bits, or no-ops when equal. Returns the new size or -1.
i64 ExfatTruncateInRoot(Volume* v, const char* name, u64 new_size);

/// Create a new subdirectory at `rel_path` (all parent directories must
/// already exist). Allocates and zeros 1 directory cluster, grows the
/// parent directory if needed (updating parent Stream-Extension
/// DataLength/ValidDataLength + SetChecksum, and materializing a
/// NoFatChain=1 parent's FAT chain), plants the File (0x85, attr 0x10) +
/// Stream-Extension (0xC0) + FileName (0xC1)* dirent set secondary-before-
/// primary, and rolls back on failure. Gated on `ExfatVolumeIsDuetOsOwned`
/// and `BlockDeviceIsWritable`.
bool ExfatMkdir(Volume* v, const char* rel_path);

/// Create a new regular file at `rel_path` (parent directories must exist)
/// with initial content `[buf, buf+len)`. Grows the parent directory as
/// needed, writes payload clusters before committing the dirent set, and
/// rolls back allocated clusters on failure. Returns `len` on success or -1.
i64 ExfatCreateAtPath(Volume* v, const char* rel_path, const void* buf, u64 len);

/// Append `len` bytes to the regular file at `rel_path`, allocating and
/// chaining clusters as needed (materializing a NoFatChain=1 file first)
/// and updating Stream-Extension sizes + SetChecksum. Returns `len` or -1.
i64 ExfatAppendAtPath(Volume* v, const char* rel_path, const void* buf, u64 len);

/// Truncate the regular file at `rel_path` to `new_size` (zero-filling on
/// growth, freeing tail clusters on shrink). Returns `new_size` or -1.
i64 ExfatTruncateAtPath(Volume* v, const char* rel_path, u64 new_size);

/// Boot self-test: builds a synthetic exFAT volume in a RAM block
/// device and drives the write path (create -> find -> write-in-place
/// -> append -> truncate) with read-back verification. Emits a single
/// `[exfat-selftest] PASS (...)` line on success; a FAIL line + a
/// kBootSelftestFail probe on any failed assertion. Registered on the
/// boot self-test list (see kernel/core/boot_bringup.cpp).
void ExfatSelfTest();

} // namespace duetos::fs::exfat
