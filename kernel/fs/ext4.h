#pragma once

#include "fs/ext4_bounds.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — ext4 filesystem driver (read-only foreign interop + ownership-gated
 * scoped write for DuetOS-owned volumes).
 *
 * Reads LBA 2 (the 1024-byte superblock offset) of a block handle,
 * validates the ext4 magic (0xEF53 at offset 0x38 of the superblock),
 * parses 32-bit and 64-bit multi-block group descriptors, reads
 * inodes (including block-straddling records), walks both extent
 * trees (depth 0..kMaxExtentDepth, unwritten-extent zero-fill) and
 * classic ext2/3 direct+indirect block maps, resolves linear and
 * htree (`EXT4_INDEX_FL` `dx_root`/`dx_node` + collision chains)
 * directories, and reads regular files and symlink targets.
 *
 * Ownership-gated scoped write path (CVE Class K / interop safety):
 *   - Foreign ext4 volumes (lacking DuetOS ownership proof, on a read-only
 *     device, with a journal, 64-bit GDT, unsupported INCOMPAT/RO_COMPAT
 *     features, or dirty/error superblock state) remain STRICTLY read-only:
 *     every write primitive returns `ErrorCode::PermissionDenied` with zero
 *     block writes.
 *   - DuetOS-owned, journal-free, clean extent volumes on writable block
 *     devices (`Ext4IsWritable(v) == true`) support `Ext4CreateFile`,
 *     `Ext4Mkdir`, `Ext4WriteFile`, and `Ext4TruncateFile` with bitmap
 *     allocation/reclamation, rollback on I/O error, and `BlockDeviceFlush`.
 *
 * Context: kernel. Safe from task context (BlockDeviceRead/Write are
 * polling synchronous; all scratch buffers are protected by Ext4Guard).
 */

namespace duetos::fs::ext4
{

inline constexpr u32 kMaxVolumes = 8;

// Magic value at superblock offset 0x38 (56). Stored
// little-endian. Any ext2/3/4 volume has the same magic — the
// `feature_incompat` flags distinguish them.
inline constexpr u16 kSuperblockMagic = 0xEF53;
inline constexpr u64 kSuperblockLba = 2; // 1024 bytes = 2 × 512-byte sectors

// Group descriptor (32-byte classic or 64-byte `64bit` feature
// variant). Block pointers are combined to 64 bits.
struct GroupDesc
{
    u64 block_bitmap_block;
    u64 inode_bitmap_block;
    u64 inode_table_block;
    u16 free_blocks_count;
    u16 free_inodes_count;
    u16 used_dirs_count;
};

// Subset of an ext4 inode. We pull mode + size + link count + a
// tag indicating whether the data area is an extent tree (ext4)
// or the legacy block-pointer array (ext2/3). The full 60-byte
// `i_block` area is retained so a directory / small-file walk
// can interpret it without re-reading the inode.
struct InodeInfo
{
    u16 mode; // file type in high 4 bits + perms
    u16 uid;
    u64 size_bytes; // i_size (low 32 + upper 32 when 64-bit)
    u32 atime;
    u32 ctime;
    u32 mtime;
    u16 gid;
    u16 links_count;
    u32 blocks_lo; // in 512-byte units
    u32 flags;
    bool uses_extents; // EXT4_EXTENTS_FL (0x80000) set
    u16 block0_magic;  // if uses_extents: low u16 of i_block[0] = 0xF30A
    u8 i_block[60];    // raw i_block area: extent tree or block ptrs
    // i_generation (inode offset 0x64): the inode's incarnation. A reused
    // inode number with a different generation is a different file (page
    // cache / fd identity). Ext4CreateFile gives every fresh inode the
    // previous on-disk value + 1; the in-place inode rewrites leave it alone.
    u32 generation;
};

// Parsed ext4 directory entry.
struct Ext4DirEntry
{
    u32 inode;
    u8 file_type;   // 0=unknown, 1=reg, 2=dir, 3=chr, 4=blk, 5=fifo, 6=sock, 7=lnk
    char name[128]; // NUL-terminated; truncated for entries >127
};

inline constexpr u32 kMaxRootDirEntries = 32;
inline constexpr u32 kInodeFlagIndex = 0x1000;
inline constexpr u32 kInodeFlagExtents = 0x80000;
inline constexpr u16 kInodeModeMask = 0xF000;
inline constexpr u16 kInodeModeDir = 0x4000;
inline constexpr u16 kInodeModeReg = 0x8000;
inline constexpr u16 kInodeModeSymlink = 0xA000;
inline constexpr u8 kFileTypeUnknown = 0;
inline constexpr u8 kFileTypeReg = 1;
inline constexpr u8 kFileTypeDir = 2;
inline constexpr u8 kFileTypeSymlink = 7;

struct Volume
{
    u32 block_handle;
    u32 block_generation; // BlockDeviceGeneration at probe; every transfer checks it
    u32 block_size;       // 1024 << s_log_block_size
    u16 inode_size;       // s_inode_size; 128 for ext2, 256 for ext3/4
    u16 desc_size;        // 32 for classic GDT; 64..1024 when INCOMPAT_64BIT is set
    u64 inode_count;
    u64 block_count;
    u32 blocks_per_group;
    u32 inodes_per_group;
    u32 first_data_block; // 0 for 4KiB blocks, 1 for 1KiB
    u32 feature_compat;
    u32 feature_incompat;
    u32 feature_ro_compat;
    u32 rev_level; // 0 = "good old", 1 = "dynamic"
    u16 state;     // s_state (EXT4_VALID_FS = 1 when cleanly unmounted)
    u32 free_blocks_count;
    u32 free_inodes_count;
    u32 hash_seed[4]; // s_hash_seed for htree directories
    u8 uuid[16];      // s_uuid (offset 0x68..0x78)
    char label[17];   // s_volume_name + NUL
    bool read_only;   // true whenever !Ext4IsWritable(*this) at probe time

    bool group0_valid;
    GroupDesc group0;

    bool root_inode_valid;
    InodeInfo root_inode;

    u32 root_dir_entry_count;
    Ext4DirEntry root_dir_entries[kMaxRootDirEntries];
};

/// Probe the block device at `handle`. On success, allocates a
/// registry slot, fills its Volume record, logs it, and returns
/// the slot index. Errors:
///   IoError    — BlockDeviceRead failed.
///   NotFound   — magic mismatch (not an ext2/3/4 volume).
///   BadState   — volume registry full.
::duetos::core::Result<u32> Ext4Probe(u32 block_handle);

u32 Ext4VolumeCount();
const Volume* Ext4VolumeByIndex(u32 index);
Volume* Ext4VolumeByIndexMutable(u32 index);

/// Find the probed volume backed by `block_handle`, or nullptr if
/// no ext4 volume on that handle has been registered. Mirrors
/// `fat32::Fat32Volume` — the VFS backend lookup keys by handle.
const Volume* Ext4VolumeByHandle(u32 block_handle);
Volume* Ext4VolumeByHandleMutable(u32 block_handle);

/// True iff `v` carries a DuetOS ownership marker (`kDuetosExt4UuidPrefix`
/// in `s_uuid[0..8]` or volume label prefix `"DUET"` / `"EXT4RW"`).
bool Ext4HasDuetosOwnership(const Volume& v);

/// True iff `v` passes the full ownership + write-safety gate: writable block
/// device, DuetOS ownership proof, no journal, no 64-bit GDT, no unsupported
/// INCOMPAT / RO_COMPAT feature flags, and clean superblock state.
bool Ext4IsWritable(const Volume& v);

/// Stamp the deterministic DuetOS ownership UUID prefix (`kDuetosExt4UuidPrefix`)
/// and optional label into an in-memory 1024-byte ext4 superblock buffer during
/// image creation / mkfs. Returns false if `sb_1024 == nullptr`, `len < 1024`,
/// or the buffer does not carry `kSuperblockMagic` at offset 0x38.
bool Ext4MarkVolumeDuetosOwned(u8* sb_1024, u32 len, const char* label = nullptr);

/// Read inode number `ino_num` (1-based, as on disk) from volume
/// `v` into `*out`. Walks the single- or multi-block group descriptor
/// table (supporting both 32-byte classic and 64-byte `64bit`
/// descriptors), then reads the inode record (including records that
/// straddle a block boundary). Returns NotFound on a zero / out-of-range
/// inode number, IoError on a block-layer failure.
::duetos::core::Result<void> Ext4ReadInode(const Volume& v, u32 ino_num, InodeInfo* out);

/// Find a child named `name` directly under the root directory of
/// `v`, filling `*out` with its directory entry (inode number +
/// type + name). Searches the cached `root_dir_entries[]` snapshot
/// first, then falls back to `Ext4FindInDir` over `v.root_inode`
/// (supporting >32 entries and htree root directories).
::duetos::core::Result<void> Ext4FindInRoot(const Volume& v, const char* name, Ext4DirEntry* out);

/// Find a child named `name` directly under the directory inode `dir`
/// (any directory, not just root), filling `*out` with its directory
/// entry. Supports both extent-mapped and classic indirect-mapped
/// directories, and descends htree (`EXT4_INDEX_FL`) `dx_root`/`dx_node`
/// hash trees (Legacy, Half-MD4, TEA) with bounded linear fallback.
/// Names longer than `Ext4DirEntry::name` (127 chars) cannot be matched.
::duetos::core::Result<void> Ext4FindInDir(const Volume& v, const InodeInfo& dir, const char* name, Ext4DirEntry* out);

/// Enumerate the live entries of directory inode `dir` (any mapping
/// layout, htree or linear), skipping "." and "..". Writes up to `cap`
/// entries into `out_entries` and reports the count via `*out_count`; a
/// count equal to `cap` may mean more entries follow. IoError when a
/// directory block or its block map cannot be read, Overflow past the
/// 4096-block walk bound - never a silently short listing.
// GAP: names of 128+ bytes are skipped (Ext4DirEntry::name holds 127) — revisit
// when the directory snapshot entry carries full-length names.
::duetos::core::Result<void> Ext4ListDir(const Volume& v, const InodeInfo& dir, Ext4DirEntry* out_entries, u32 cap,
                                         u32* out_count);

/// Read up to `len` bytes of regular-file data starting at byte
/// `offset` from `inode` on volume `v`. Supports both extent trees
/// (depth 0..kMaxExtentDepth, strictly decreasing depth, unwritten
/// extents zero-filled) and classic ext2/3 direct + single/double/triple
/// indirect block maps. Writes into `buf` and reports the byte count
/// read via `*out_read` (clamped to `inode.size_bytes`). Holes read as
/// zeroes; a block map that cannot be read (device error, corrupt extent
/// node or indirect block) fails the read with IoError instead.
::duetos::core::Result<void> Ext4ReadFile(const Volume& v, const InodeInfo& inode, u64 offset, void* buf, u64 len,
                                          u64* out_read);

/// Read the NUL-terminated target string of a symlink inode
/// (`(inode.mode & kInodeModeMask) == kInodeModeSymlink`), supporting
/// both inline fast symlinks (<= 60 bytes in `i_block`) and
/// block-backed slow symlinks. Strictly read-only.
::duetos::core::Result<void> Ext4ReadSymlink(const Volume& v, const InodeInfo& inode, char* out, u64 cap, u64* out_len);

/// Ownership-gated write to regular-file inode `ino_num` at byte `offset`.
/// Overwrites mapped blocks and allocates new blocks via the group block
/// bitmap + inline depth-0 extent tree (merging contiguous runs and growing
/// up to `eh_max = 4` inline extents). Updates `i_size`, `i_blocks`, group
/// `bg_free_blocks_count`, superblock `s_free_blocks_count_lo`, flushes via
/// `BlockDeviceFlush`, and rolls back newly allocated blocks on I/O error.
/// Foreign / non-writable volumes return `ErrorCode::PermissionDenied` with
/// zero block writes.
::duetos::core::Result<void> Ext4WriteFile(Volume& v, u32 ino_num, u64 offset, const void* buf, u64 len,
                                           u64* out_written);

/// Ownership-gated regular file creation in directory `parent_dir_ino`.
/// Validates `name` (1..127 chars, no `/`, NUL, `.`, `..`, no duplicate),
/// allocates a free inode from the group inode bitmap, writes an empty
/// extent-backed regular inode, inserts a `linux_dirent` record into the
/// parent directory (splitting slack space or appending a new dir block),
/// flushes, and refreshes `v.root_dir_entries` when `parent_dir_ino == 2`.
::duetos::core::Result<void> Ext4CreateFile(Volume& v, u32 parent_dir_ino, const char* name, u16 mode, u32* out_ino);

/// Ownership-gated subdirectory creation in directory `parent_dir_ino`.
/// Allocates an inode and directory data block containing `.` and `..`,
/// updates `used_dirs_count`, parent `links_count`, `free_inodes_count`,
/// inserts the dirent into `parent_dir_ino`, flushes, and refreshes the root
/// snapshot when `parent_dir_ino == 2`.
::duetos::core::Result<void> Ext4Mkdir(Volume& v, u32 parent_dir_ino, const char* name, u32* out_ino);

/// Ownership-gated truncate (shrink or zero-extend) of regular-file inode
/// `ino_num` to `new_size` bytes. Shrinking frees tail blocks back to the
/// group block bitmap (updating inode before bitmap free for crash safety)
/// and zeroes any partial tail block; growing zeroes the old partial tail
/// block and updates `i_size`. Flushes via `BlockDeviceFlush`.
::duetos::core::Result<void> Ext4TruncateFile(Volume& v, u32 ino_num, u64 new_size);

/// Clear the probed volume registry (used by fuzz harnesses and host
/// tests so repeated probes do not saturate `kMaxVolumes`).
void Ext4ResetRegistry();

/// Boot-time sweep: probe every discovered block device. Logs
/// the outcome for each.
void Ext4ScanAll();

/// Boot self-test: builds a minimal synthetic ext4 volume in a RAM
/// block device and drives probe → group-desc → root-inode →
/// root-dir enumerate → find file → extent file read with
/// assertions. Emits `[ext4-selftest] PASS (...)` on success;
/// `[ext4-selftest] FAIL (<phase>)` + a kBootSelftestFail probe on
/// failure. Lives in kernel/fs/ext4_selftest.cpp.
void Ext4SelfTest();

} // namespace duetos::fs::ext4
