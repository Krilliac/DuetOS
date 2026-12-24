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
 *   - Ownership-gated scoped write path (T7-04, implemented in
 *     ntfs_write.cpp) strictly for DuetOS-owned writable volumes
 *     (`volume_serial == kDuetOsVolumeSerial` and writable block
 *     device): create, write (resident & multi-run non-resident),
 *     truncate, delete, rename, `$BITMAP` / `$I30` (including INDX
 *     spill) / bounded `$LogFile` metadata journal updates. Foreign
 *     NTFS partitions remain strictly read-only.
 *
 * Out of scope:
 *   - Writes to foreign NTFS partitions (strictly read-only;
 *     mutating APIs return ErrorCode::PermissionDenied).
 *   - Compressed / encrypted $DATA streams (rejected fail-closed).
 *   - Alternate data streams (named $DATA), reparse points /
 *     symlinks, $LogFile / $UsnJrnl replay.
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

// DuetOS-owned NTFS volume serial marker stored at BPB offset 0x48.
// Foreign Windows NTFS partitions carry different serials and are
// kept strictly read-only; mutating operations require this serial
// AND a writable underlying block device.
inline constexpr u64 kDuetOsVolumeSerial = 0xCAFEBABECAFEBABEULL;

// Well-known MFT record numbers and attribute type codes.
inline constexpr u64 kMftRecordMft = 0;
inline constexpr u64 kMftRecordMftMirr = 1;
inline constexpr u64 kMftRecordLogFile = 2;
inline constexpr u64 kMftRecordVolume = 3;
inline constexpr u64 kMftRecordAttrDef = 4;
inline constexpr u64 kMftRecordRoot = 5;
inline constexpr u64 kMftRecordBitmap = 6;
inline constexpr u64 kMftRecordBoot = 7;
inline constexpr u64 kMftRecordBadClus = 8;
inline constexpr u64 kMftRecordSecure = 9;
inline constexpr u64 kMftRecordUpCase = 10;
inline constexpr u64 kMftRecordExtend = 11;
inline constexpr u64 kFirstUserMftRecord = 24;

// File record "FILE" signature, little-endian u32.
inline constexpr u32 kFileRecordMagic = 0x454C4946; // 'FILE'

// NTFS attribute type codes.
inline constexpr u32 kAttrTypeStdInfo = 0x10;    // $STANDARD_INFORMATION
inline constexpr u32 kAttrTypeFileName = 0x30;   // $FILE_NAME
inline constexpr u32 kAttrTypeVolumeName = 0x60; // $VOLUME_NAME
inline constexpr u32 kAttrTypeVolumeInfo = 0x70; // $VOLUME_INFORMATION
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

// `expected_sequence` of a call that names a record by number only. Outside
// every u16, so a sequence of 0 read from a volume is never taken for it.
// Record numbers are reused: only the driver itself, a formatter or a test may
// use this. A handle or a directory entry passes the sequence it holds.
inline constexpr u32 kAnySequence = 0x10000u;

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
    u16 sequence;      // sequence number of the reference (high 16 bits): the
                       // record's incarnation; 0 for the synthesized root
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
    u32 block_generation; // BlockDeviceGeneration at probe; every transfer checks it
    u16 bytes_per_sector;
    u8 sectors_per_cluster;
    i8 clusters_per_mft_record; // raw signed byte from BPB @ 0x40
    u32 mft_record_size;        // decoded byte size (typically 1024)
    u64 total_sectors;
    u64 mft_lcn; // logical cluster number of $MFT
    u32 system_record_count;
    MftEntry system_records[kMaxMftRecords];
    // Extended metadata for ownership-gated T7-04 write support:
    i8 clusters_per_index_block; // raw signed byte from BPB @ 0x44
    u32 index_block_size;        // decoded INDX block size (bytes)
    u64 volume_serial;           // BPB volume serial @ 0x48
    u64 mft_mirror_lcn;          // BPB $MFTMirr LCN @ 0x38
    bool read_only;              // !BlockDeviceIsWritable || !NtfsVolumeIsDuetOsOwned
    u64 journal_lsn;             // monotonic metadata commit LSN
    DataLocation mft_data;       // resolved $MFT record 0 $DATA runs (when valid)
};

/// Returns true iff `v` carries the DuetOS ownership volume serial.
bool NtfsVolumeIsDuetOsOwned(const Volume* v);

/// Returns true iff `v` is DuetOS-owned AND its underlying block device
/// permits writes. Foreign NTFS partitions ALWAYS return false.
bool NtfsVolumeIsWritable(const Volume* v);

/// Mutable volume registry lookup for ownership-gated callers (e.g.
/// `file_route.cpp` or self-tests). Returns nullptr if not probed.
Volume* NtfsVolumeByHandleMutable(u32 block_handle);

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
/// signature or an inconsistent fixup. Raw access: it neither checks that the
/// record is in use nor which file it holds; to read a file use
/// NtfsReadByReference.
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
///   `expected_sequence` as for NtfsReadByReference: NotFound when the record
///   is no longer the directory the caller looked up.
::duetos::core::Result<void> NtfsEnumerateDir(const Volume& v, u64 dir_record_num, DirEntry* out_entries, u32 cap,
                                              u32* out_count, u32 expected_sequence = kAnySequence);

/// Enumerate the root directory ($Root, MFT record 5) of volume `v`.
/// Thin wrapper over NtfsEnumerateDir(v, 5, ...).
::duetos::core::Result<void> NtfsEnumerateRoot(const Volume& v, DirEntry* out_entries, u32 cap, u32* out_count);

/// Find a child named `name` directly under the directory whose MFT
/// record is `dir_record_num` on `v`, filling `*out` with its directory
/// entry. Returns NotFound if absent. Searches $INDEX_ROOT and descends
/// $INDEX_ALLOCATION INDX blocks via B-tree VCN sub-node pointers
/// (capped at `kMaxIndexBTreeDepth`, `$BITMAP`-gated, self-VCN checked),
/// with bounded fallback for flat synthetic directories without root keys.
/// `expected_sequence` as for NtfsEnumerateDir.
::duetos::core::Result<void> NtfsFindInDir(const Volume& v, u64 dir_record_num, const char* name, DirEntry* out,
                                           u32 expected_sequence = kAnySequence);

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

/// Read up to `len` bytes at `offset` of the file that record `record_num`
/// with sequence `expected_sequence` holds. The record read, the check that it
/// is in use and still that file, the $DATA resolve and the data read are one
/// hold of the driver lock, so a concurrent truncate, delete or create can
/// never make this return another file's clusters. NotFound when the file is
/// gone. `*out_read` is 0 at or past the end; `*out_size`, if wanted, receives
/// the live size. With `len` 0 it only checks the reference and reports the
/// size; `buf` and `out_read` may then be null.
/// A sequence of 0 ("not set" in NTFS) is accepted only on a read-only volume,
/// where no record is ever reused.
::duetos::core::Result<void> NtfsReadByReference(const Volume& v, u64 record_num, u32 expected_sequence, u64 offset,
                                                 void* buf, u64 len, u64* out_read, u64* out_size = nullptr);

/// Resolve a slash-delimited absolute or root-relative path ("/" or
/// "/dir/file.txt" or "dir/file.txt") starting at root directory
/// record 5. Rejects empty paths, "." / ".." traversal, and
/// components exceeding the DirEntry name buffer.
::duetos::core::Result<void> NtfsLookupPath(const Volume& v, const char* path, DirEntry* out);

// ---------------------------------------------------------------------------
// Scoped write APIs (T7-04, implemented in fs/ntfs_write.cpp).
// Every mutating function strictly enforces NtfsVolumeIsWritable(&v) and
// returns ErrorCode::PermissionDenied for foreign or read-only volumes.
// ---------------------------------------------------------------------------

/// Stamp the USA header/tails with an incremented USN and write one MFT
/// record `record_num` onto a writable DuetOS-owned volume.
::duetos::core::Result<void> NtfsWriteMftRecord(Volume& v, u64 record_num, const u8* rec);

/// Create a new empty regular file or subdirectory at `path`. Writes the
/// allocated child MFT record number to `out_mft_ref` if non-null.
/// Fails with AlreadyExists if an entry with that name already exists,
/// NotFound if an intermediate parent is missing or not a directory, or
/// PermissionDenied if the volume is foreign / read-only. `out_sequence`, if
/// non-null, receives the new record's sequence number: with it the caller can
/// name this file, and not a later one in the same record, in its next call.
::duetos::core::Result<void> NtfsCreateFile(Volume& v, const char* path, bool is_dir, u64* out_mft_ref,
                                            u16* out_sequence = nullptr);

/// Write `len` bytes from `buf` into file `mft_ref` at `offset`,
/// extending EOF and zero-filling any gap past the prior initialized size.
/// Automatically promotes resident `$DATA` to non-resident runlists via
/// cluster `$Bitmap` allocation when payload outgrows the MFT record.
/// When `out_size_before` is non-null it receives the `$DATA` size read under
/// the driver lock before the write changed anything (left untouched when the
/// call fails before that read), so a caller can tell whether this write
/// extended the file without trusting a size it read before the call.
/// `expected_sequence` is compared with the record under the same lock hold;
/// NotFound, with nothing written, when the record holds another file by now.
::duetos::core::Result<void> NtfsWriteFile(Volume& v, u64 mft_ref, u64 offset, const void* buf, u64 len,
                                           u64* out_written, u64* out_size_before = nullptr,
                                           u32 expected_sequence = kAnySequence);

/// Like `NtfsWriteFile`, but enforces `offset <= old_data.size_bytes` under
/// the NTFS driver lock (`NtfsGuard`) and returns `ErrorCode::InvalidArgument`
/// without modifying the file if `offset` lies past live EOF (no zero-filled
/// hole and no check-then-write race against a concurrent `NtfsTruncateFile`).
::duetos::core::Result<void> NtfsWriteFileNoHole(Volume& v, u64 mft_ref, u64 offset, const void* buf, u64 len,
                                                 u64* out_written, u32 expected_sequence = kAnySequence);

/// Resize regular file `mft_ref` to `new_size` bytes. Shrinking frees tail
/// clusters back to `$Bitmap` (and demotes back to resident `$DATA` when
/// `new_size` fits cleanly inside the MFT record); growing zero-fills
/// newly exposed bytes (promoting to non-resident when needed).
/// `expected_sequence` as for NtfsWriteFile.
::duetos::core::Result<void> NtfsTruncateFile(Volume& v, u64 mft_ref, u64 new_size,
                                              u32 expected_sequence = kAnySequence);

/// Delete an empty regular file or empty directory at `path`. Refuses to
/// delete `/`, system records `< 24`, or non-empty directories. Frees all
/// allocated data/index clusters and MFT bitmap slot cleanly. The record gets
/// a new sequence number, so every open handle to the file stops working.
/// Everything that can be refused is refused before the first write: Corrupt
/// when the directory entry names an older file of the record or the volume's
/// bitmaps are damaged.
/// `only_record` != 0: delete only if `path` still names that record with
/// `only_sequence` (NotFound otherwise), for undoing the caller's own create.
// GAP: no link counting. A file with more than one name (hard link, or the
// extra 8.3 name Windows writes) is refused with Unsupported by delete, by
// rename and as the target of a rename - revisit when foreign-written volumes
// can be mounted writable.
::duetos::core::Result<void> NtfsDeleteFile(Volume& v, const char* path, u64 only_record = 0, u16 only_sequence = 0);

/// Rename or move `old_path` to `new_path` within `v`. Updates child
/// `$FILE_NAME` and parent `$I30` index entries atomically with rollback.
/// Rejects moving a directory into itself or any descendant. If both
/// paths resolve to regular files and `new_path` already exists, `new_path`
/// is replaced cleanly; cross-kind collisions fail with AlreadyExists. Two
/// names of one file: nothing changes. Stale entries and files with more than
/// one name are refused as by NtfsDeleteFile.
::duetos::core::Result<void> NtfsRename(Volume& v, const char* old_path, const char* new_path);

/// Format block device `block_handle` as a minimal valid DuetOS-owned
/// writable NTFS volume (`kDuetOsVolumeSerial`, system records 0..11,
/// root `$I30`, `$Bitmap`, `$LogFile`). Caller must probe via `NtfsProbe`.
::duetos::core::Result<void> NtfsFormatOwnedForTest(u32 block_handle, u64 total_sectors, u16 bytes_per_sector = 512,
                                                    u8 sectors_per_cluster = 1, u32 mft_record_size = 1024,
                                                    u32 index_block_size = 1024);

/// Convenience test helper: create a RAM block device (`RamBlockDeviceCreate`),
/// format it with `NtfsFormatOwnedForTest`, and probe it with `NtfsProbe`.
/// On success returns the block device handle (look up via `NtfsVolumeByHandle`
/// or `NtfsVolumeByHandleMutable`).
::duetos::core::Result<u32> NtfsCreateOwnedVolumeInRam(const char* name, u64 total_sectors, u16 bytes_per_sector = 512,
                                                       u8 sectors_per_cluster = 1, u32 mft_record_size = 1024,
                                                       u32 index_block_size = 1024);

/// Boot self-test: builds a minimal synthetic NTFS volume in a RAM
/// block device and drives probe → root enumerate → read-file-back →
/// large-directory ($INDEX_ALLOCATION INDX-block) lookups with
/// assertions. Emits `[ntfs-selftest] PASS (...)` on success;
/// `[ntfs-selftest] FAIL (<phase>)` + a kBootSelftestFail probe on
/// failure. Lives in kernel/fs/ntfs_selftest.cpp.
void NtfsSelfTest();

} // namespace duetos::fs::ntfs
