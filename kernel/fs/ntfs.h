#pragma once

#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — NTFS driver, v0 probe + $MFT system-record walk.
 *
 * Reads LBA 0 (the boot sector) of a block device and validates
 * the NTFS signature: "NTFS    " at offset 3 plus 0x55AA at offset
 * 510. Records bytes-per-sector, sectors-per-cluster, the MFT LCN,
 * and `clusters_per_mft_record` (signed byte at offset 0x40 of the
 * BPB — if positive, clusters per record; if negative, log2 of
 * byte-size per record).
 *
 * After probe, we walk the first kMaxMftRecords entries of the MFT
 * itself (records 0..15 are "$MFT", "$MFTMirr", "$LogFile",
 * "$Volume", "$AttrDef", "$" (root dir), "$Bitmap", "$Boot",
 * "$BadClus", "$Secure", "$UpCase", "$Extend", ...). For each
 * record we validate the "FILE" signature, find the first
 * $FILE_NAME attribute (type 0x30), and decode its UTF-16 name to
 * ASCII for logging.
 *
 * Scope:
 *   - Signature probe + handful of boot-sector fields.
 *   - System-record name enumeration ($MFT, $MFTMirr, ..., root).
 *   - MFT-record-by-index read with USA (update-sequence-array)
 *     fixup applied (NtfsReadMftRecord).
 *   - $DATA resolution and streaming reads for regular files:
 *     resident values and multi-run (plus sparse) non-resident
 *     streams of arbitrary size via the Rust runlist decoder
 *     (NtfsResolveData / NtfsReadFile).
 *   - Directory enumeration and lookup via the resident $INDEX_ROOT
 *     ($I30) entries plus non-resident $INDEX_ALLOCATION INDX blocks
 *     (B-tree VCN descent on NtfsFindInDir, run-straddling INDX
 *     reads, USA fixup, resident and non-resident $BITMAP gating).
 *
 * Out of scope (read-only interop tier):
 *   - Compressed / encrypted $DATA streams (rejected fail-closed).
 *   - Alternate data streams (named $DATA), reparse points /
 *     symlinks, $LogFile / $UsnJrnl replay, writes.
 *   - Full NTFS $UpCase table collation (ASCII case-folding is used
 *     for B-tree key ordering; names decode via util::Utf16CpToSafeAscii).
 *
 * Context: kernel, polling-synchronous block reads only.
 */

namespace duetos::fs::ntfs
{

inline constexpr u32 kMaxVolumes = 8;
inline constexpr u32 kMaxMftRecords = 16;
inline constexpr u64 kBootSectorLba = 0;

// File record "FILE" signature, little-endian u32.
inline constexpr u32 kFileRecordMagic = 0x454C4946; // 'FILE'

// NTFS attribute type codes the read path cares about.
inline constexpr u32 kAttrTypeFileName = 0x30;   // $FILE_NAME
inline constexpr u32 kAttrTypeData = 0x80;       // $DATA
inline constexpr u32 kAttrTypeIndexRoot = 0x90;  // $INDEX_ROOT
inline constexpr u32 kAttrTypeIndexAlloc = 0xA0; // $INDEX_ALLOCATION
inline constexpr u32 kAttrTypeBitmap = 0xB0;     // $BITMAP
inline constexpr u32 kAttrTypeEnd = 0xFFFFFFFF;  // attribute-list terminator

// INDX block "INDX" signature, little-endian u32.
inline constexpr u32 kIndxRecordMagic = 0x58444E49; // 'INDX'

// Largest MFT record we will read into scratch (covers the common
// 1024-byte record plus the 4096-byte modern variant).
inline constexpr u32 kMaxMftRecordSize = 4096;

// Largest $INDEX_ALLOCATION index block we read into scratch (4096
// is the format default on common cluster sizes; 8192 covers larger
// cluster/index formats while keeping static scratch bounded).
inline constexpr u32 kMaxIndexBlockSize = 8192;
// Most data runs we decode from one $INDEX_ALLOCATION runlist.
inline constexpr u32 kMaxIndexRuns = 64;
// Maximum B-tree descent depth per $I30 lookup (bounds corrupt/cyclic
// VCN sub-node pointers).
inline constexpr u32 kMaxIndexBTreeDepth = 16;
// Cap on non-resident $BITMAP bytes loaded into scratch (512 B = 4096 blocks).
inline constexpr u32 kMaxIndexBitmapBytes = 512;
// Sanity cap on INDX blocks visited during linear enumeration.
inline constexpr u32 kMaxIndexBlocks = 256;

// Default caller-side cap for one NtfsEnumerateDir listing (the walk
// itself visits every entry; enumeration output truncates at `cap`).
inline constexpr u32 kMaxDirEntries = 32;
// Streaming window size for non-resident $DATA reads (files larger
// than this window stream cluster-by-cluster across any run count).
inline constexpr u32 kMaxFileReadBytes = 4096;
// Most data runs stored in one resolved $DATA DataLocation.
inline constexpr u32 kMaxDataRuns = 32;
// Sentinel LCN value representing a sparse (zero-filled) data run.
inline constexpr u64 kSparseLcn = ~0ull;

struct DataRun
{
    u64 lcn; // physical LCN, or kSparseLcn for a sparse run
    u64 clusters;
};

struct MftEntry
{
    u32 record_num;
    bool in_use;
    bool is_directory;
    char name[128]; // UTF-16 decoded to ASCII; non-ASCII -> '?'
};

// One enumerated $I30 directory entry (from the resident $INDEX_ROOT
// slice or an $INDEX_ALLOCATION INDX block).
struct DirEntry
{
    u64 mft_reference; // target MFT record number (low 48 bits)
    bool is_directory;
    char name[128]; // UTF-16 decoded to ASCII; non-ASCII -> '?'
};

// Resolved $DATA location for a regular file. `resident` data lives
// inline in the MFT record (small files); otherwise `runs[0..run_count)`
// describes the decoded non-resident runlist (`first_lcn` / `run_clusters`
// mirror `runs[0]` for caller compatibility) and `size_bytes` is the
// logical stream length (bytes past `initialized_size` read as zero).
struct DataLocation
{
    bool valid;
    bool resident;
    u64 size_bytes;
    u64 initialized_size;
    // Resident-only: byte offset of the value within the MFT record.
    u32 resident_offset;
    // Non-resident: first run summary + full decoded runlist.
    u64 first_lcn;
    u64 run_clusters;
    u32 run_count;
    DataRun runs[kMaxDataRuns];
};

struct Volume
{
    u32 block_handle;
    u16 bytes_per_sector;
    u8 sectors_per_cluster;
    i8 clusters_per_mft_record; // raw signed byte from BPB @ 0x40
    u32 mft_record_size;        // decoded byte size (typically 1024)
    u64 total_sectors;
    u64 mft_lcn; // logical cluster number of $MFT
    u32 system_record_count;
    MftEntry system_records[kMaxMftRecords];
};

/// Probe the block device at `handle`. On success returns the
/// registry slot index; errors as for Ext4Probe.
::duetos::core::Result<u32> NtfsProbe(u32 block_handle);
u32 NtfsVolumeCount();
const Volume* NtfsVolumeByIndex(u32 index);

/// Find the probed volume backed by `block_handle`, or nullptr if no
/// NTFS volume on that handle has been registered. Mirrors
/// `ext4::Ext4VolumeByHandle` — the VFS backend lookup keys by handle.
const Volume* NtfsVolumeByHandle(u32 block_handle);
void NtfsScanAll();

/// Clear the probed volume registry (used by fuzz harnesses and host
/// tests so repeated probes do not saturate `kMaxVolumes`).
void NtfsResetRegistry();

/// Read MFT record number `record_num` from volume `v` into `out`
/// (which must hold at least `v.mft_record_size` bytes) and apply the
/// update-sequence-array (USA) fixup. Returns InvalidArgument on bad
/// geometry, IoError on a block read failure, Corrupt on a bad "FILE"
/// signature or an inconsistent fixup.
::duetos::core::Result<void> NtfsReadMftRecord(const Volume& v, u64 record_num, u8* out);

/// Resolve the unnamed $DATA attribute of a (already fixed-up) MFT
/// record. Fills `*out` with either a resident value offset or the
/// decoded non-resident runlist (up to `kMaxDataRuns` runs, including
/// sparse runs). Returns NotFound if the record has no unnamed $DATA,
/// Corrupt on a malformed, compressed, or encrypted stream.
::duetos::core::Result<void> NtfsResolveData(const Volume& v, const u8* rec, DataLocation* out);

/// Enumerate the directory whose MFT record is `dir_record_num` on
/// volume `v`: the resident $INDEX_ROOT ($I30) entries first, then —
/// for large directories — every allocated INDX block of the
/// non-resident $INDEX_ALLOCATION attribute (resident or non-resident
/// $BITMAP-gated, USA fixup applied per block, run-straddling reads
/// supported). Writes up to `cap` entries into `out_entries[]` and
/// reports the count via `*out_count` (bounded by `kMaxIndexBlocks`).
///   NOTE: non-reentrant — decodes through module-static scratch
///   buffers, so each level's DirEntry results (value copies) must be
///   consumed before the next NtfsEnumerateDir / NtfsFindInDir call.
::duetos::core::Result<void> NtfsEnumerateDir(const Volume& v, u64 dir_record_num, DirEntry* out_entries, u32 cap,
                                              u32* out_count);

/// Enumerate the root directory ($Root, MFT record 5) of volume `v`.
/// Thin wrapper over NtfsEnumerateDir(v, 5, ...).
::duetos::core::Result<void> NtfsEnumerateRoot(const Volume& v, DirEntry* out_entries, u32 cap, u32* out_count);

/// Find a child named `name` directly under the directory whose MFT
/// record is `dir_record_num` on `v`, filling `*out` with its directory
/// entry. Returns NotFound if absent. Searches $INDEX_ROOT and descends
/// $INDEX_ALLOCATION INDX blocks via B-tree VCN sub-node pointers
/// (capped at `kMaxIndexBTreeDepth`, `$BITMAP`-gated, self-VCN checked),
/// with bounded fallback for flat synthetic directories without root keys.
::duetos::core::Result<void> NtfsFindInDir(const Volume& v, u64 dir_record_num, const char* name, DirEntry* out);

/// Find a child named `name` directly under the root directory of
/// `v`, filling `*out` with its directory entry. Returns NotFound if
/// absent. Thin wrapper over NtfsFindInDir(v, 5, ...).
::duetos::core::Result<void> NtfsFindInRoot(const Volume& v, const char* name, DirEntry* out);

/// Read up to `len` bytes of regular-file data starting at byte
/// `offset` from `data` (a resolved $DATA location) on volume `v`.
/// `rec` is the fixed-up MFT record that backs a resident value.
/// Streams multi-run and sparse non-resident files of arbitrary size
/// across the internal scratch window and reports the byte count read
/// via `*out_read` (clamped to `data.size_bytes`).
::duetos::core::Result<void> NtfsReadFile(const Volume& v, const u8* rec, const DataLocation& data, u64 offset,
                                          void* buf, u64 len, u64* out_read);

/// Boot self-test: builds a minimal synthetic NTFS volume in a RAM
/// block device and drives probe → root enumerate → read-file-back →
/// large-directory ($INDEX_ALLOCATION INDX-block) lookups with
/// assertions. Emits `[ntfs-selftest] PASS (...)` on success;
/// `[ntfs-selftest] FAIL (<phase>)` + a kBootSelftestFail probe on
/// failure. Lives in kernel/fs/ntfs_selftest.cpp.
void NtfsSelfTest();

} // namespace duetos::fs::ntfs
