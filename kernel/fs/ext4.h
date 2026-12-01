#pragma once

#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — ext4 read-only filesystem driver.
 *
 * Reads LBA 2 (the 1024-byte superblock offset) of a block handle,
 * validates the ext4 magic (0xEF53 at offset 0x38 of the superblock),
 * parses 32-bit and 64-bit multi-block group descriptors, reads
 * inodes (including block-straddling records), walks both extent
 * trees (depth 0..kMaxExtentDepth, unwritten-extent zero-fill) and
 * classic ext2/3 direct+indirect block maps, resolves linear and
 * htree (`EXT4_INDEX_FL`) directories, and reads regular files and
 * symlink targets strictly read-only.
 *
 * Out of scope (read-only interop tier):
 *   - Writes and journal replay.
 *
 * Context: kernel. Safe from task context (BlockDeviceRead is
 * polling synchronous).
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
inline constexpr u16 kInodeModeMask = 0xF000;
inline constexpr u16 kInodeModeSymlink = 0xA000;

struct Volume
{
    u32 block_handle;
    u32 block_size; // 1024 << s_log_block_size
    u16 inode_size; // s_inode_size; 128 for ext2, 256 for ext3/4
    u16 desc_size;  // 32 for classic GDT; 64..1024 when INCOMPAT_64BIT is set
    u64 inode_count;
    u64 block_count;
    u32 blocks_per_group;
    u32 inodes_per_group;
    u32 first_data_block; // 0 for 4KiB blocks, 1 for 1KiB
    u32 feature_compat;
    u32 feature_incompat;
    u32 feature_ro_compat;
    u32 rev_level;    // 0 = "good old", 1 = "dynamic"
    u32 hash_seed[4]; // s_hash_seed for htree directories
    char label[17];   // s_volume_name + NUL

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

/// Find the probed volume backed by `block_handle`, or nullptr if
/// no ext4 volume on that handle has been registered. Mirrors
/// `fat32::Fat32Volume` — the VFS backend lookup keys by handle.
const Volume* Ext4VolumeByHandle(u32 block_handle);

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

/// Read up to `len` bytes of regular-file data starting at byte
/// `offset` from `inode` on volume `v`. Supports both extent trees
/// (depth 0..kMaxExtentDepth, strictly decreasing depth, unwritten
/// extents zero-filled) and classic ext2/3 direct + single/double/triple
/// indirect block maps. Writes into `buf` and reports the byte count
/// read via `*out_read` (clamped to `inode.size_bytes`).
::duetos::core::Result<void> Ext4ReadFile(const Volume& v, const InodeInfo& inode, u64 offset, void* buf, u64 len,
                                          u64* out_read);

/// Read the NUL-terminated target string of a symlink inode
/// (`(inode.mode & kInodeModeMask) == kInodeModeSymlink`), supporting
/// both inline fast symlinks (<= 60 bytes in `i_block`) and
/// block-backed slow symlinks. Strictly read-only.
::duetos::core::Result<void> Ext4ReadSymlink(const Volume& v, const InodeInfo& inode, char* out, u64 cap, u64* out_len);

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
