// ext4_selftest.cpp — Ext4SelfTest: builds a minimal synthetic ext4
// volume in a fresh RAM block device and drives the read path end to
// end: probe → block-group-descriptor parse → root-inode read →
// root-dir enumerate → find a regular file → read its data back and
// compare. This is the boot wire-in proving the ext4 read code is
// live, not just compiled.
//
// The synthetic image is deliberately minimal — the smallest feature
// set the Rust parsers + the C++ extent walker accept:
//   - 1 KiB blocks (s_log_block_size = 0), single block group.
//   - rev1 inodes, 128-byte inode records (8 per 1 KiB block).
//   - extents feature on (s_feature_incompat bit 0x40); both the root
//     dir inode and the file inode use a depth-0 inline extent tree
//     (the 0xF30A header + one leaf in the 60-byte i_block area).
//   - no journal (read needs no replay), no htree, no 64bit, no
//     xattrs — see the GAP markers in fs/ext4.{h,cpp}.
//
// Layout (1 KiB blocks; first_data_block = 1):
//   block 0   boot (unused)
//   block 1   superblock (on-disk byte offset 1024)
//   block 2   group descriptor table (one 32-byte classic descriptor)
//   block 3   block bitmap (content irrelevant to read)
//   block 4   inode bitmap (content irrelevant to read)
//   block 5   inode table (inode 2 = root dir, inode 11 = the file)
//   block 6   root directory data (linux_dirent records)
//   block 7   file data ("hello from ext4\n" + padding)
//
// The RAM device uses 512-byte sectors, so one 1 KiB block == 2 LBAs.

#include "fs/ext4.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/storage/block.h"
#include "fs/dir_snapshot.h"
#include "fs/mount.h"
#include "fs/ramfs.h"
#include "fs/vfs.h"
#include "log/klog.h"

namespace duetos::fs::ext4
{

namespace
{

constexpr u32 kSectorSize = 512;
constexpr u32 kBlockSize = 1024; // 1 KiB blocks (log_block_size = 0)
constexpr u32 kSectorsPerBlock = kBlockSize / kSectorSize;
constexpr u32 kInodeSize = 128; // rev1 minimum
constexpr u32 kInodesPerGroup = 16;
constexpr u32 kBlocksPerGroup = 8192;
constexpr u32 kBlockCount = 16; // total FS blocks (tiny)
constexpr u64 kSectorCount = u64(kBlockCount) * kSectorsPerBlock;

constexpr u32 kRootIno = 2;
// Inode 3 keeps the file's inode record inside the FIRST inode-table
// block (offset (3-1)*128 = 256 < 1024). Picking a high number like
// 11 would push the record into the second inode-table block (FS
// block 6), which this layout reuses for the root-dir data — a
// lost-slot collision. 16 inodes/group * 128 B = 2 blocks, so only
// inodes 1..8 live in block 5; the file must be one of those.
constexpr u32 kFileIno = 3;
// Subdirectory "sub" (inode 4) and the file it holds, "deep.txt"
// (inode 5). Both records live in the first inode-table block (offsets
// 384 and 512, < 1024) alongside inodes 1..3 — no lost-slot collision.
constexpr u32 kSubDirIno = 4;
constexpr u32 kDeepFileIno = 5;
// Depth-1 extent file "big.bin" (inode 6). Its record sits at offset
// (6-1)*128 = 640 < 1024, so it stays in the first inode-table block
// (FS block 5) alongside inodes 1..5 — no lost-slot collision. Its
// inode's i_block holds a depth-1 extent header pointing at a single
// interior/leaf node block (kBigLeafNodeBlock) whose one leaf extent
// maps logical 0..1 → physical kBigData0..kBigData1. This proves the
// read path actually follows the depth>0 index node.
constexpr u32 kBigFileIno = 6;

// Block numbers (FS-relative, 1 KiB units).
constexpr u32 kGdtBlock = 2;
constexpr u32 kBlockBitmapBlock = 3;
constexpr u32 kInodeBitmapBlock = 4;
constexpr u32 kInodeTableBlock = 5;
constexpr u32 kRootDirBlock = 6;
constexpr u32 kFileDataBlock = 7;
constexpr u32 kSubDirBlock = 8;   // "sub" directory data
constexpr u32 kDeepDataBlock = 9; // "deep.txt" file data
// Depth-1 "big.bin" blocks: an interior/leaf extent node block, then
// the two data blocks its single leaf extent maps.
constexpr u32 kBigLeafNodeBlock = 10; // depth-1 child node (full block)
constexpr u32 kBigData0 = 11;         // big.bin logical block 0
constexpr u32 kBigData1 = 12;         // big.bin logical block 1

constexpr u16 kExtentHeaderMagic = 0xF30A;

// File body the test plants and reads back.
constexpr char kFileBody[] = "hello from ext4\n";
constexpr u32 kFileBodyLen = 16; // strlen, excludes the NUL
// Body of the nested file "/sub/deep.txt" (multi-component walk test).
constexpr char kDeepBody[] = "deep ext4 file\n";
constexpr u32 kDeepBodyLen = 15; // strlen, excludes the NUL
// "big.bin" body: 1100 bytes of a deterministic pattern, spanning two
// 1 KiB data blocks (1024 + 76). Generated rather than stored — the
// byte at logical offset i is BigByte(i); the read-back asserts the
// same. >1024 forces the second extent/data block to be reached.
constexpr u32 kBigBodyLen = 1100;

inline u8 BigByte(u32 i)
{
    return u8((i * 31u + 7u) & 0xFF);
}

inline void StoreLe16(u8* p, u16 v)
{
    p[0] = u8(v & 0xFF);
    p[1] = u8((v >> 8) & 0xFF);
}

inline void StoreLe32(u8* p, u32 v)
{
    p[0] = u8(v & 0xFF);
    p[1] = u8((v >> 8) & 0xFF);
    p[2] = u8((v >> 16) & 0xFF);
    p[3] = u8((v >> 24) & 0xFF);
}

inline void Zero(void* p, u64 n)
{
    auto* b = static_cast<volatile u8*>(p);
    for (u64 i = 0; i < n; ++i)
        b[i] = 0;
}

// Write one 1 KiB FS block at FS-block index `block`.
bool PutBlock(u32 handle, u32 block, const u8* buf)
{
    const u64 lba = u64(block) * kSectorsPerBlock;
    return drivers::storage::BlockDeviceWrite(handle, lba, kSectorsPerBlock, buf) == 0;
}

// Fill `i_block` (60 bytes) with a depth-0 inline extent tree that
// maps logical block 0 → physical block `phys_block`, length 1.
void FillInlineExtent(u8* i_block, u32 phys_block)
{
    Zero(i_block, 60);
    // Extent header (12 bytes).
    StoreLe16(i_block + 0, kExtentHeaderMagic); // eh_magic
    StoreLe16(i_block + 2, 1);                  // eh_entries
    StoreLe16(i_block + 4, 4);                  // eh_max (4 fit inline)
    StoreLe16(i_block + 6, 0);                  // eh_depth = 0 (leaf)
    StoreLe32(i_block + 8, 0);                  // eh_generation
    // One leaf extent record (12 bytes) at offset 12.
    StoreLe32(i_block + 12, 0);          // ee_block (logical)
    StoreLe16(i_block + 16, 1);          // ee_len (blocks)
    StoreLe16(i_block + 18, 0);          // ee_start_hi
    StoreLe32(i_block + 20, phys_block); // ee_start_lo (physical)
}

// Write inode `ino` (1-based) into the inode-table block. mode/size
// per args; extent-mapped to `data_block`.
void PutInode(u8* table, u32 ino, u16 mode, u32 size_bytes, u16 links, u32 data_block)
{
    const u32 off = (ino - 1) * kInodeSize;
    u8* p = table + off;
    Zero(p, kInodeSize);
    StoreLe16(p + 0x00, mode);              // i_mode
    StoreLe32(p + 0x04, size_bytes);        // i_size_lo
    StoreLe16(p + 0x1A, links);             // i_links_count
    StoreLe32(p + 0x20, kInodeFlagExtents); // i_flags (EXT4_EXTENTS_FL)
    FillInlineExtent(p + 0x28, data_block); // i_block (extent tree)
}

// Fill `i_block` (60 bytes) with a depth-1 extent header plus a single
// 12-byte index record pointing at `leaf_node_block` (the interior/leaf
// node that actually holds the leaf extents). This is the shape that
// forces the read path to descend a depth>0 index node.
void FillIndexExtent(u8* i_block, u32 leaf_node_block)
{
    Zero(i_block, 60);
    // Extent header (12 bytes), depth = 1.
    StoreLe16(i_block + 0, kExtentHeaderMagic); // eh_magic
    StoreLe16(i_block + 2, 1);                  // eh_entries
    StoreLe16(i_block + 4, 4);                  // eh_max (4 fit inline)
    StoreLe16(i_block + 6, 1);                  // eh_depth = 1 (index)
    StoreLe32(i_block + 8, 0);                  // eh_generation
    // One index record (12 bytes) at offset 12.
    StoreLe32(i_block + 12, 0);               // ei_block (logical key)
    StoreLe32(i_block + 16, leaf_node_block); // ei_leaf_lo (child block)
    StoreLe16(i_block + 20, 0);               // ei_leaf_hi
    StoreLe16(i_block + 22, 0);               // ei_unused
}

// Fill a full block with a standalone extent node header (depth 0) and
// one leaf extent mapping logical 0..len-1 → physical phys_start.. .
// This is the child node a depth-1 index record points at.
void FillLeafNode(u8* block, u32 phys_start, u16 len)
{
    Zero(block, kBlockSize);
    // Extent header (12 bytes), depth = 0 (leaf node).
    StoreLe16(block + 0, kExtentHeaderMagic);          // eh_magic
    StoreLe16(block + 2, 1);                           // eh_entries
    StoreLe16(block + 4, u16((kBlockSize - 12) / 12)); // eh_max
    StoreLe16(block + 6, 0);                           // eh_depth = 0 (leaf)
    StoreLe32(block + 8, 0);                           // eh_generation
    // One leaf extent record (12 bytes) at offset 12.
    StoreLe32(block + 12, 0);          // ee_block (logical)
    StoreLe16(block + 16, len);        // ee_len (blocks)
    StoreLe16(block + 18, 0);          // ee_start_hi
    StoreLe32(block + 20, phys_start); // ee_start_lo (physical)
}

// Write inode `ino` (1-based) as a depth-1 extent file: i_block holds
// an index header pointing at `leaf_node_block`. mode is regular file.
void PutBigFileInode(u8* table, u32 ino, u32 size_bytes, u32 leaf_node_block)
{
    const u32 off = (ino - 1) * kInodeSize;
    u8* p = table + off;
    Zero(p, kInodeSize);
    StoreLe16(p + 0x00, 0x81A4);                // i_mode (reg|0644)
    StoreLe32(p + 0x04, size_bytes);            // i_size_lo
    StoreLe16(p + 0x1A, 1);                     // i_links_count
    StoreLe32(p + 0x20, kInodeFlagExtents);     // i_flags (EXT4_EXTENTS_FL)
    FillIndexExtent(p + 0x28, leaf_node_block); // i_block (depth-1 tree)
}

// Append one linux_dirent record to `block` at `*off`. rec_len is
// 4-byte aligned. file_type: 1=reg, 2=dir.
void PutDirent(u8* block, u32& off, u32 ino, const char* name, u32 name_len, u8 file_type, u16 rec_len)
{
    u8* p = block + off;
    StoreLe32(p + 0, ino);
    StoreLe16(p + 4, rec_len);
    p[6] = u8(name_len);
    p[7] = file_type;
    for (u32 i = 0; i < name_len; ++i)
        p[8 + i] = u8(name[i]);
    off += rec_len;
}

// Lay out the whole minimal ext4 image. Returns false on any block
// write failure.
bool BuildSyntheticVolume(u32 handle)
{
    u8 block[kBlockSize];

    // ---- Superblock (FS block 1 = on-disk byte 1024). The Rust
    // parser reads fields relative to byte 1024, so we place them at
    // the start of block 1.
    Zero(block, sizeof(block));
    StoreLe32(block + 0x00, 32);                      // s_inodes_count (>= kFileIno)
    StoreLe32(block + 0x04, kBlockCount);             // s_blocks_count_lo
    StoreLe32(block + 0x14, 1);                       // s_first_data_block (1 for 1 KiB)
    StoreLe32(block + 0x18, 0);                       // s_log_block_size (0 → 1 KiB)
    StoreLe32(block + 0x20, kBlocksPerGroup);         // s_blocks_per_group
    StoreLe32(block + 0x28, kInodesPerGroup);         // s_inodes_per_group
    StoreLe16(block + 0x38, ext4::kSuperblockMagic);  // s_magic (0xEF53)
    StoreLe16(block + 0x3A, 1);                       // s_state (clean)
    StoreLe32(block + 0x4C, 1);                       // s_rev_level (rev1)
    StoreLe16(block + 0x58, u16(kInodeSize));         // s_inode_size
    StoreLe32(block + 0x60, kFeatureIncompatExtents); // s_feature_incompat
    const char* label = "EXT4SELF";
    for (u32 i = 0; label[i] != '\0'; ++i)
        block[0x78 + i] = u8(label[i]); // s_volume_name
    if (!PutBlock(handle, 1, block))
        return false;

    // ---- Group descriptor table (FS block 2). One 32-byte classic
    // descriptor: block/inode bitmaps + the inode-table block.
    Zero(block, sizeof(block));
    StoreLe32(block + 0x00, kBlockBitmapBlock); // bg_block_bitmap
    StoreLe32(block + 0x04, kInodeBitmapBlock); // bg_inode_bitmap
    StoreLe32(block + 0x08, kInodeTableBlock);  // bg_inode_table
    StoreLe16(block + 0x0C, 100);               // bg_free_blocks_count
    StoreLe16(block + 0x0E, 10);                // bg_free_inodes_count
    StoreLe16(block + 0x10, 1);                 // bg_used_dirs_count
    if (!PutBlock(handle, kGdtBlock, block))
        return false;

    // ---- Block / inode bitmaps (content irrelevant to read-only
    // enumeration). Zero them so the device is deterministic.
    Zero(block, sizeof(block));
    if (!PutBlock(handle, kBlockBitmapBlock, block))
        return false;
    if (!PutBlock(handle, kInodeBitmapBlock, block))
        return false;

    // ---- Inode table (FS block 5). Inode 2 = root dir (extent →
    // root-dir block); inode 11 = the regular file (extent → data
    // block). 0x41ED = dir|0755; 0x81A4 = reg|0644.
    Zero(block, sizeof(block));
    PutInode(block, kRootIno, 0x41ED, kBlockSize, 2, kRootDirBlock);
    PutInode(block, kFileIno, 0x81A4, kFileBodyLen, 1, kFileDataBlock);
    // "sub" directory (one block of dir data) and the nested file.
    PutInode(block, kSubDirIno, 0x41ED, kBlockSize, 2, kSubDirBlock);
    PutInode(block, kDeepFileIno, 0x81A4, kDeepBodyLen, 1, kDeepDataBlock);
    // "big.bin" (inode 6): depth-1 extent tree → kBigLeafNodeBlock.
    PutBigFileInode(block, kBigFileIno, kBigBodyLen, kBigLeafNodeBlock);
    if (!PutBlock(handle, kInodeTableBlock, block))
        return false;

    // ---- Root directory data (FS block 6). Records: ".", "..",
    // "hello.txt" → inode 3, "big.bin" → inode 6, "sub" → inode 4.
    // rec_lens are 4-byte aligned; the last record stretches to the
    // block end. Offsets: "."→12, ".."→24, "hello.txt"(20)→44,
    // "big.bin"(16)→60, "sub"(stretch = 1024-60 = 964)→1024.
    Zero(block, sizeof(block));
    u32 off = 0;
    PutDirent(block, off, kRootIno, ".", 1, 2, 12);
    PutDirent(block, off, kRootIno, "..", 2, 2, 12);
    // "hello.txt" = 9 chars → 8 + 9 = 17 → round to 20.
    PutDirent(block, off, kFileIno, "hello.txt", 9, 1, 20);
    // "big.bin" = 7 chars → 8 + 7 = 15 → round to 16 (file_type 1 = reg).
    PutDirent(block, off, kBigFileIno, "big.bin", 7, 1, 16);
    // "sub" (file_type 2 = dir) is last → stretch to the block end.
    PutDirent(block, off, kSubDirIno, "sub", 3, 2, u16(kBlockSize - off));
    if (!PutBlock(handle, kRootDirBlock, block))
        return false;

    // ---- File data (FS block 7). The body, zero-padded.
    Zero(block, sizeof(block));
    for (u32 i = 0; i < kFileBodyLen; ++i)
        block[i] = u8(kFileBody[i]);
    if (!PutBlock(handle, kFileDataBlock, block))
        return false;

    // ---- "sub" directory data (FS block 8). Records: ".", "..",
    // "deep.txt" → inode 5 (last record stretches to the block end).
    Zero(block, sizeof(block));
    off = 0;
    PutDirent(block, off, kSubDirIno, ".", 1, 2, 12);
    PutDirent(block, off, kRootIno, "..", 2, 2, 12);
    PutDirent(block, off, kDeepFileIno, "deep.txt", 8, 1, u16(kBlockSize - off));
    if (!PutBlock(handle, kSubDirBlock, block))
        return false;

    // ---- Nested file data (FS block 9).
    Zero(block, sizeof(block));
    for (u32 i = 0; i < kDeepBodyLen; ++i)
        block[i] = u8(kDeepBody[i]);
    if (!PutBlock(handle, kDeepDataBlock, block))
        return false;

    // ---- "big.bin" depth-1 child node (FS block 10): a standalone
    // extent node whose single leaf maps logical 0..1 → physical
    // kBigData0..kBigData1 (length 2). This is the node the inode's
    // depth-1 index record points at; the read path must descend it.
    Zero(block, sizeof(block));
    FillLeafNode(block, kBigData0, 2);
    if (!PutBlock(handle, kBigLeafNodeBlock, block))
        return false;

    // ---- "big.bin" data block 0 (FS block 11): first 1024 body bytes.
    Zero(block, sizeof(block));
    for (u32 i = 0; i < kBlockSize; ++i)
        block[i] = BigByte(i);
    if (!PutBlock(handle, kBigData0, block))
        return false;

    // ---- "big.bin" data block 1 (FS block 12): remaining 76 body
    // bytes (1100 - 1024), rest zero-padded.
    Zero(block, sizeof(block));
    for (u32 i = kBlockSize; i < kBigBodyLen; ++i)
        block[i - kBlockSize] = BigByte(i);
    if (!PutBlock(handle, kBigData1, block))
        return false;

    return true;
}

u32 SelftestLegacyHash(const char* name)
{
    u32 h0 = 0x12A3FE2Du;
    u32 h1 = 0x37ABE8F9u;
    for (u32 i = 0; name[i] != '\0'; ++i)
    {
        const u32 c = static_cast<u32>(static_cast<i32>(static_cast<i8>(name[i])));
        u32 h = h1 + (h0 ^ (c * 7152373u));
        if ((h & 0x80000000u) != 0u)
            h -= 0x7FFFFFFFu;
        h1 = h0;
        h0 = h;
    }
    return (h0 << 1u) & ~1u;
}

void FillInlineExtentRange(u8* i_block, u32 logical_start, u16 len, u32 phys_start)
{
    Zero(i_block, 60);
    StoreLe16(i_block + 0, kExtentHeaderMagic);
    StoreLe16(i_block + 2, 1);
    StoreLe16(i_block + 4, 4);
    StoreLe16(i_block + 6, 0);
    StoreLe32(i_block + 8, 0);
    StoreLe32(i_block + 12, logical_start);
    StoreLe16(i_block + 16, len);
    StoreLe16(i_block + 18, 0);
    StoreLe32(i_block + 20, phys_start);
}

// Build a synthetic 24-block ext4 image whose root directory (inode 2) is a
// depth-1 HTree (dx_root -> dx_node -> 3 leaves including a hash-collision
// continuation leaf with bit 0 set) and whose subdirectory "htsub" (inode 4)
// is a depth-0 HTree (dx_root -> leaf).
bool BuildSyntheticHtreeVolume(u32 handle)
{
    constexpr u32 kHtBlocks = 24;
    u8 block[kBlockSize];

    // Superblock @ block 1 (foreign label "EXT4HTRE").
    Zero(block, sizeof(block));
    StoreLe32(block + 0x00, 16);
    StoreLe32(block + 0x04, kHtBlocks);
    StoreLe32(block + 0x14, 1);
    StoreLe32(block + 0x18, 0);
    StoreLe32(block + 0x20, kBlocksPerGroup);
    StoreLe32(block + 0x28, 16);
    StoreLe16(block + 0x38, ext4::kSuperblockMagic);
    StoreLe16(block + 0x3A, kSuperblockStateValid);
    StoreLe32(block + 0x4C, 1);
    StoreLe16(block + 0x58, u16(kInodeSize));
    StoreLe32(block + 0x60, kFeatureIncompatExtents | kFeatureIncompatFiletype);
    const char* label = "EXT4HTRE";
    for (u32 i = 0; label[i] != '\0'; ++i)
        block[0x78 + i] = static_cast<u8>(label[i]);
    if (!PutBlock(handle, 1, block))
        return false;

    // GDT @ block 2.
    Zero(block, sizeof(block));
    StoreLe32(block + 0x00, 3); // block bitmap
    StoreLe32(block + 0x04, 4); // inode bitmap
    StoreLe32(block + 0x08, 5); // inode table (blocks 5..6)
    StoreLe16(block + 0x0C, 4);
    StoreLe16(block + 0x0E, 10);
    StoreLe16(block + 0x10, 2);
    if (!PutBlock(handle, 2, block))
        return false;

    Zero(block, sizeof(block));
    if (!PutBlock(handle, 3, block) || !PutBlock(handle, 4, block) || !PutBlock(handle, 6, block))
        return false;

    // Root dir HTree logical blocks 0..4 -> physical blocks 8..12:
    //   logical 0 (phys 8):  dx_root (Legacy, indirect_levels=1) -> dx_node logical 1
    //   logical 1 (phys 9):  dx_node:
    //     entry 0 -> leaf logical 2 (holds lo_name)
    //     entry 1 (hash = h_mid) -> leaf logical 3 (holds mid_name)
    //     entry 2 (hash = h_mid | 1, continuation!) -> leaf logical 4 (holds col_name, also tested for collision!)
    // Choose three names and sort by Legacy hash so entry 1 covers the middle hash
    // and entry 2 uses continuation bit (h_mid | 1) to force collision-chain probing.
    const u32 h_alpha = SelftestLegacyHash("alpha.txt");
    const u32 h_beta = SelftestLegacyHash("beta.txt");
    const u32 h_htsub = SelftestLegacyHash("htsub");
    const u32 lo_thresh = h_beta;

    // Logical 0 (phys 8): root dx_root
    Zero(block, sizeof(block));
    u32 off = 0;
    PutDirent(block, off, kRootIno, ".", 1, kFileTypeDir, 12);
    PutDirent(block, off, kRootIno, "..", 2, kFileTypeDir, static_cast<u16>(kBlockSize - 12));
    StoreLe32(block + 0x18, 0);
    block[0x1C] = 0; // DX_HASH_LEGACY
    block[0x1D] = 8; // info_length
    block[0x1E] = 1; // indirect_levels = 1
    StoreLe16(block + 0x20, 120);
    StoreLe16(block + 0x22, 1); // count = 1 dx_node
    StoreLe32(block + 0x24, 1); // entry 0 -> logical block 1
    if (!PutBlock(handle, 8, block))
        return false;

    // Logical 1 (phys 9): dx_node with 3 leaves:
    //   entry 0 -> logical 2 (hashes < h_beta)
    //   entry 1 (hash = h_beta) -> logical 3 (first leaf of h_beta chain)
    //   entry 2 (hash = h_beta | 1, continuation!) -> logical 4 (beta.txt + hashes > h_beta)
    // Lookup of "beta.txt" lands on entry 1, misses leaf 1, sees bit 0 set on
    // entry 2, and MUST follow the collision continuation to leaf 2.
    Zero(block, sizeof(block));
    StoreLe32(block + 0, 0);
    StoreLe16(block + 4, static_cast<u16>(kBlockSize));
    StoreLe16(block + 8, 120);
    StoreLe16(block + 10, 3);
    StoreLe32(block + 12, 2);              // entry 0 -> logical 2
    StoreLe32(block + 16, lo_thresh);      // entry 1 hash (h_beta)
    StoreLe32(block + 20, 3);              // entry 1 -> logical 3
    StoreLe32(block + 24, lo_thresh | 1u); // entry 2 hash (h_beta | 1 continuation!)
    StoreLe32(block + 28, 4);              // entry 2 -> logical 4
    if (!PutBlock(handle, 9, block))
        return false;

    // Place each entry in the leaf matching its exact HTree bucket.
    u8 leaf0[kBlockSize];
    u8 leaf1[kBlockSize];
    u8 leaf2[kBlockSize];
    Zero(leaf0, sizeof(leaf0));
    Zero(leaf1, sizeof(leaf1));
    Zero(leaf2, sizeof(leaf2));
    u32 o0 = 0, o1 = 0, o2 = 0;

    auto add_to_leaf = [&](u8* lf, u32& loff, u32 ino, const char* nm, u32 nlen, u8 ft)
    {
        const u16 rlen = static_cast<u16>((8u + nlen + 3u) & ~3u);
        PutDirent(lf, loff, ino, nm, nlen, ft, rlen);
    };
    auto finish_leaf = [&](u8* lf, u32 loff)
    {
        if (loff == 0)
        {
            StoreLe32(lf + 0, 0);
            StoreLe16(lf + 4, static_cast<u16>(kBlockSize));
            return;
        }
        // Stretch last dirent to block end by walking to it.
        u32 cur = 0;
        while (cur < loff)
        {
            const u16 rl = static_cast<u16>(static_cast<u16>(lf[cur + 4]) | (static_cast<u16>(lf[cur + 5]) << 8));
            if (cur + rl >= loff)
            {
                StoreLe16(lf + cur + 4, static_cast<u16>(kBlockSize - cur));
                break;
            }
            cur += rl;
        }
    };

    if (h_alpha < lo_thresh)
        add_to_leaf(leaf0, o0, 3, "alpha.txt", 9, kFileTypeReg);
    else if (h_alpha == lo_thresh)
        add_to_leaf(leaf1, o1, 3, "alpha.txt", 9, kFileTypeReg);
    else
        add_to_leaf(leaf2, o2, 3, "alpha.txt", 9, kFileTypeReg);

    if (h_htsub < lo_thresh)
        add_to_leaf(leaf0, o0, 4, "htsub", 5, kFileTypeDir);
    else if (h_htsub == lo_thresh)
        add_to_leaf(leaf1, o1, 4, "htsub", 5, kFileTypeDir);
    else
        add_to_leaf(leaf2, o2, 4, "htsub", 5, kFileTypeDir);

    // "beta.txt" always lives in continuation leaf 2 (hash == h_beta).
    add_to_leaf(leaf2, o2, 5, "beta.txt", 8, kFileTypeReg);

    finish_leaf(leaf0, o0);
    finish_leaf(leaf1, o1);
    finish_leaf(leaf2, o2);
    if (!PutBlock(handle, 10, leaf0) || !PutBlock(handle, 11, leaf1) || !PutBlock(handle, 12, leaf2))
        return false;

    // Subdirectory "htsub" (inode 4): depth-0 HTree in phys blocks 13..14
    //   logical 0 (phys 13): dx_root (Legacy, indirect_levels=0) -> leaf logical 1
    //   logical 1 (phys 14): leaf holding "nested.txt" -> inode 6
    Zero(block, sizeof(block));
    off = 0;
    PutDirent(block, off, 4, ".", 1, kFileTypeDir, 12);
    PutDirent(block, off, kRootIno, "..", 2, kFileTypeDir, static_cast<u16>(kBlockSize - 12));
    StoreLe32(block + 0x18, 0);
    block[0x1C] = 0; // DX_HASH_LEGACY
    block[0x1D] = 8;
    block[0x1E] = 0; // indirect_levels = 0
    StoreLe16(block + 0x20, 120);
    StoreLe16(block + 0x22, 1);
    StoreLe32(block + 0x24, 1); // leaf logical block 1
    if (!PutBlock(handle, 13, block))
        return false;

    Zero(block, sizeof(block));
    off = 0;
    PutDirent(block, off, 6, "nested.txt", 10, kFileTypeReg, static_cast<u16>(kBlockSize));
    if (!PutBlock(handle, 14, block))
        return false;

    // File data blocks: phys 15 ("alpha.txt"), phys 16 ("beta.txt"), phys 17 ("nested.txt")
    const char kAlphaBody[] = "htree-alpha\n";
    const char kBetaBody[] = "htree-beta\n";
    const char kNestedBody[] = "htree-nested\n";
    Zero(block, sizeof(block));
    for (u32 i = 0; i < 12; ++i)
        block[i] = static_cast<u8>(kAlphaBody[i]);
    if (!PutBlock(handle, 15, block))
        return false;

    Zero(block, sizeof(block));
    for (u32 i = 0; i < 11; ++i)
        block[i] = static_cast<u8>(kBetaBody[i]);
    if (!PutBlock(handle, 16, block))
        return false;

    Zero(block, sizeof(block));
    for (u32 i = 0; i < 13; ++i)
        block[i] = static_cast<u8>(kNestedBody[i]);
    if (!PutBlock(handle, 17, block))
        return false;

    // Inode table @ block 5: inodes 2..6.
    Zero(block, sizeof(block));
    {
        u8* p = block + (2 - 1) * kInodeSize;
        StoreLe16(p + 0x00, 0x41EDu);
        StoreLe32(p + 0x04, 5u * kBlockSize);
        StoreLe16(p + 0x1A, 3);
        StoreLe32(p + 0x20, kInodeFlagExtents | kInodeFlagIndex);
        FillInlineExtentRange(p + 0x28, 0, 5, 8);
    }
    PutInode(block, 3, 0x81A4u, 12, 1, 15);
    {
        u8* p = block + (4 - 1) * kInodeSize;
        StoreLe16(p + 0x00, 0x41EDu);
        StoreLe32(p + 0x04, 2u * kBlockSize);
        StoreLe16(p + 0x1A, 2);
        StoreLe32(p + 0x20, kInodeFlagExtents | kInodeFlagIndex);
        FillInlineExtentRange(p + 0x28, 0, 2, 13);
    }
    PutInode(block, 5, 0x81A4u, 11, 1, 16);
    PutInode(block, 6, 0x81A4u, 13, 1, 17);
    return PutBlock(handle, 5, block);
}

// Build a clean, journal-free, DuetOS-owned 48-block writable ext4 image.
// Layout (1 KiB blocks, first_data_block=1):
//   block 1:    superblock (DuetOS UUID + label "DUETEXT4")
//   block 2:    GDT
//   block 3:    block bitmap (blocks 1..7 marked used = bits 0..6)
//   block 4:    inode bitmap (inodes 1..2 marked used = bits 0..1)
//   blocks 5..6: inode table (16 inodes * 128 B = 2 KiB)
//   block 7:    root directory data (".", "..")
//   blocks 8..47: 40 free data blocks
bool BuildSyntheticWritableVolume(u32 handle)
{
    constexpr u32 kRwBlocks = 48;
    u8 block[kBlockSize];

    Zero(block, sizeof(block));
    StoreLe32(block + 0x00, 16); // s_inodes_count
    StoreLe32(block + 0x04, kRwBlocks);
    StoreLe32(block + 0x0C, kRwBlocks - 8u); // s_free_blocks_count_lo = 40
    StoreLe32(block + 0x10, 14);             // s_free_inodes_count = 14
    StoreLe32(block + 0x14, 1);              // s_first_data_block
    StoreLe32(block + 0x18, 0);              // 1 KiB blocks
    StoreLe32(block + 0x20, kBlocksPerGroup);
    StoreLe32(block + 0x28, 16);
    StoreLe16(block + 0x38, ext4::kSuperblockMagic);
    StoreLe16(block + 0x3A, kSuperblockStateValid);
    StoreLe32(block + 0x4C, 1);
    StoreLe16(block + 0x58, u16(kInodeSize));
    StoreLe32(block + 0x60, kFeatureIncompatExtents | kFeatureIncompatFiletype);
    if (!Ext4MarkVolumeDuetosOwned(block, sizeof(block), "DUETEXT4"))
        return false;
    if (!PutBlock(handle, 1, block))
        return false;

    // GDT @ block 2
    Zero(block, sizeof(block));
    StoreLe32(block + 0x00, 3);
    StoreLe32(block + 0x04, 4);
    StoreLe32(block + 0x08, 5);
    StoreLe16(block + 0x0C, static_cast<u16>(kRwBlocks - 8u));
    StoreLe16(block + 0x0E, 14);
    StoreLe16(block + 0x10, 1);
    if (!PutBlock(handle, 2, block))
        return false;

    // Block bitmap @ block 3: blocks 1..7 (bits 0..6 relative to first_data_block=1) used.
    Zero(block, sizeof(block));
    block[0] = 0x7Fu;
    if (!PutBlock(handle, 3, block))
        return false;

    // Inode bitmap @ block 4: inodes 1..2 (bits 0..1) used.
    Zero(block, sizeof(block));
    block[0] = 0x03u;
    if (!PutBlock(handle, 4, block))
        return false;

    // Inode table @ blocks 5..6: inode 2 = root dir (block 7).
    Zero(block, sizeof(block));
    PutInode(block, kRootIno, 0x41EDu, kBlockSize, 2, 7);
    if (!PutBlock(handle, 5, block))
        return false;
    Zero(block, sizeof(block));
    if (!PutBlock(handle, 6, block))
        return false;

    // Root dir @ block 7: "." and "..".
    Zero(block, sizeof(block));
    u32 off = 0;
    PutDirent(block, off, kRootIno, ".", 1, kFileTypeDir, 12);
    PutDirent(block, off, kRootIno, "..", 2, kFileTypeDir, static_cast<u16>(kBlockSize - 12));
    return PutBlock(handle, 7, block);
}

void Fail(const char* phase)
{
    using arch::SerialWrite;
    SerialWrite("[ext4-selftest] FAIL (");
    SerialWrite(phase);
    SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xE47Au);
}

} // namespace

// Boot self-test: build a synthetic ext4 volume in RAM and drive the
// read path. Emits a single [ext4-selftest] PASS line on success so
// CI can grep it; a FAIL line + kBootSelftestFail probe on any failed
// assertion. Registered after ExfatSelfTest in boot_bringup.cpp.
void Ext4SelfTest()
{
    KLOG_TRACE_SCOPE("fs/ext4", "Ext4SelfTest");
    using arch::SerialWrite;

    const u32 handle = drivers::storage::RamBlockDeviceCreate("ramext4", kSectorSize, kSectorCount);
    if (handle == drivers::storage::kBlockHandleInvalid)
    {
        Fail("ramdisk-create");
        return;
    }
    if (!BuildSyntheticVolume(handle))
    {
        Fail("build-volume");
        return;
    }

    // ---- Phase 1: probe. Ext4Probe parses the superblock, the group
    // descriptor, the root inode, and enumerates the root dir.
    auto probed = Ext4Probe(handle);
    if (!probed)
    {
        Fail("probe");
        return;
    }
    const Volume* v = Ext4VolumeByIndex(probed.value());
    if (v == nullptr || !v->group0_valid || !v->root_inode_valid)
    {
        Fail("probe-state");
        return;
    }
    if (v->block_size != kBlockSize || v->inode_size != kInodeSize)
    {
        Fail("geometry");
        return;
    }
    if ((v->feature_incompat & kFeatureIncompatExtents) == 0 || !v->root_inode.uses_extents)
    {
        Fail("extents-flag");
        return;
    }

    // ---- Phase 2: root-dir enumeration found "hello.txt".
    Ext4DirEntry hello{};
    if (!Ext4FindInRoot(*v, "hello.txt", &hello))
    {
        Fail("find-in-root");
        return;
    }
    if (hello.inode != kFileIno || hello.file_type != 1 /*reg*/)
    {
        Fail("dirent-fields");
        return;
    }

    // ---- Phase 3: read the file inode by number, then its data, and
    // compare against the planted body.
    InodeInfo fino{};
    if (!Ext4ReadInode(*v, hello.inode, &fino))
    {
        Fail("read-inode");
        return;
    }
    if (fino.size_bytes != kFileBodyLen || !fino.uses_extents)
    {
        Fail("inode-fields");
        return;
    }

    u8 buf[64];
    u64 nread = 0;
    if (!Ext4ReadFile(*v, fino, 0, buf, sizeof(buf), &nread))
    {
        Fail("read-file");
        return;
    }
    if (nread != kFileBodyLen)
    {
        Fail("read-len");
        return;
    }
    for (u32 i = 0; i < kFileBodyLen; ++i)
    {
        if (buf[i] != u8(kFileBody[i]))
        {
            Fail("content");
            return;
        }
    }

    // ---- Phase 4: a mid-file read (offset 6, len 5) returns "from ".
    u64 nread2 = 0;
    if (!Ext4ReadFile(*v, fino, 6, buf, 5, &nread2) || nread2 != 5)
    {
        Fail("partial-read");
        return;
    }
    const char* expect = "from ";
    for (u32 i = 0; i < 5; ++i)
    {
        if (buf[i] != u8(expect[i]))
        {
            Fail("partial-content");
            return;
        }
    }

    // ---- Phase 5: VFS integration. Mount the synthetic volume and
    // prove VfsResolve surfaces an ext4-tagged node the predicates +
    // read path agree on. This is the wire-in that makes a path under
    // an ext4 mount (`cat /mnt/.../hello.txt`) reach this backend
    // rather than reporting a phantom miss.
    const MountId mid = VfsMount("/mnt/ext4-selftest", FsType::Ext4, handle);
    if (mid == kInvalidMountId)
    {
        Fail("vfs-mount");
        return;
    }
    const char kVfsPath[] = "/mnt/ext4-selftest/hello.txt";
    const VfsNode node = VfsResolve(RamfsTrustedRoot(), kVfsPath, 256);
    if (node.backend != VfsBackend::Ext4 || !VfsNodeIsFile(node) || VfsNodeIsDir(node))
    {
        Fail("vfs-resolve");
        return;
    }
    if (VfsNodeSize(node) != kFileBodyLen || node.ext4_inode != kFileIno)
    {
        Fail("vfs-node-fields");
        return;
    }
    // Read through the node exactly as the shell read path does
    // (Ext4VolumeByHandle → Ext4ReadInode → Ext4ReadFile) and compare.
    const Volume* vvol = Ext4VolumeByHandle(node.ext4_block_handle);
    InodeInfo vinfo{};
    u8 vbuf[64];
    u64 vread = 0;
    if (vvol == nullptr || !Ext4ReadInode(*vvol, node.ext4_inode, &vinfo) ||
        !Ext4ReadFile(*vvol, vinfo, 0, vbuf, sizeof(vbuf), &vread) || vread != kFileBodyLen)
    {
        Fail("vfs-read");
        return;
    }
    for (u32 i = 0; i < kFileBodyLen; ++i)
    {
        if (vbuf[i] != u8(kFileBody[i]))
        {
            Fail("vfs-content");
            return;
        }
    }
    // A path that obviously doesn't exist under the mount must miss
    // (proves the lookup runs the ext4 backend, not a papered-over hit).
    const char kMissPath[] = "/mnt/ext4-selftest/_NOPE_.X";
    const VfsNode miss = VfsResolve(RamfsTrustedRoot(), kMissPath, 256);
    if (VfsNodeIsValid(miss) || miss.backend != VfsBackend::Invalid)
    {
        Fail("vfs-miss");
        return;
    }

    // ---- Phase 6: multi-component resolve. "/sub/deep.txt" walks
    // root → "sub" (a directory) → "deep.txt", exercising the
    // descend-into-subdirectory path (Ext4FindInDir + Ext4ReadInode).
    // First the subdirectory itself must resolve as a directory.
    const char kSubPath[] = "/mnt/ext4-selftest/sub";
    const VfsNode subnode = VfsResolve(RamfsTrustedRoot(), kSubPath, 256);
    if (subnode.backend != VfsBackend::Ext4 || !VfsNodeIsDir(subnode) || VfsNodeIsFile(subnode))
    {
        Fail("vfs-subdir");
        return;
    }
    const char kDeepPath[] = "/mnt/ext4-selftest/sub/deep.txt";
    const VfsNode dnode = VfsResolve(RamfsTrustedRoot(), kDeepPath, 256);
    if (dnode.backend != VfsBackend::Ext4 || !VfsNodeIsFile(dnode))
    {
        Fail("vfs-deep-resolve");
        return;
    }
    if (VfsNodeSize(dnode) != kDeepBodyLen || dnode.ext4_inode != kDeepFileIno)
    {
        Fail("vfs-deep-fields");
        return;
    }
    const Volume* dvol = Ext4VolumeByHandle(dnode.ext4_block_handle);
    InodeInfo dinfo{};
    u8 dbuf[64];
    u64 dread = 0;
    if (dvol == nullptr || !Ext4ReadInode(*dvol, dnode.ext4_inode, &dinfo) ||
        !Ext4ReadFile(*dvol, dinfo, 0, dbuf, sizeof(dbuf), &dread) || dread != kDeepBodyLen)
    {
        Fail("vfs-deep-read");
        return;
    }
    for (u32 i = 0; i < kDeepBodyLen; ++i)
    {
        if (dbuf[i] != u8(kDeepBody[i]))
        {
            Fail("vfs-deep-content");
            return;
        }
    }

    // ---- Phase 6b: directory snapshot (opendir / FindFirstFile). The
    // snapshot service must list an ext4 directory through Ext4ListDir:
    // "sub" holds just deep.txt, and the mount root holds hello.txt,
    // big.bin and the subdirectory sub ("." / ".." skipped). Type and
    // size come from each child's inode.
    {
        auto name_is = [](const char* a, const char* b)
        {
            u32 i = 0;
            while (a[i] != '\0' && a[i] == b[i])
                ++i;
            return a[i] == b[i];
        };
        fat32::DirEntry* snap = nullptr;
        u32 snap_count = 0;
        bool snap_ok = DirSnapshotCollectNode(subnode, snap, snap_count) == kDirSnapshotOk && snap_count == 1 &&
                       name_is(snap[0].name, "deep.txt") && (snap[0].attributes & 0x10u) == 0 &&
                       snap[0].size_bytes == kDeepBodyLen && snap[0].first_cluster == kDeepFileIno;
        DirSnapshotFreeEntries(snap);
        snap = nullptr;
        const VfsNode rootnode = VfsResolve(RamfsTrustedRoot(), "/mnt/ext4-selftest", 256);
        if (snap_ok && DirSnapshotCollectNode(rootnode, snap, snap_count) == kDirSnapshotOk && snap_count == 3)
        {
            u32 dirs = 0;
            for (u32 i = 0; i < snap_count; ++i)
            {
                if ((snap[i].attributes & 0x10u) != 0 && name_is(snap[i].name, "sub"))
                    ++dirs;
                if (name_is(snap[i].name, ".") || name_is(snap[i].name, ".."))
                    snap_ok = false;
            }
            snap_ok = snap_ok && dirs == 1;
        }
        else
        {
            snap_ok = false;
        }
        DirSnapshotFreeEntries(snap);
        if (!snap_ok)
        {
            Fail("vfs-dir-snapshot");
            return;
        }
    }

    // ---- Phase 7: depth-1 extent read. "big.bin" (inode 6) is mapped
    // by a depth-1 extent tree: the inode's i_block holds an index
    // record pointing at kBigLeafNodeBlock, whose single leaf maps
    // logical 0..1 → physical kBigData0..kBigData1. Reading it proves
    // MapLogicalBlock actually descends the interior index node rather
    // than bailing on depth != 0. The 1100-byte body spans two data
    // blocks, so a full read + a cross-block partial read at the 1024
    // boundary together prove BOTH data blocks behind the leaf extent
    // are reached.
    Ext4DirEntry big{};
    if (!Ext4FindInRoot(*v, "big.bin", &big))
    {
        Fail("depth1-find");
        return;
    }
    if (big.inode != kBigFileIno || big.file_type != 1 /*reg*/)
    {
        Fail("depth1-dirent");
        return;
    }
    InodeInfo bino{};
    if (!Ext4ReadInode(*v, big.inode, &bino))
    {
        Fail("depth1-read-inode");
        return;
    }
    if (bino.size_bytes != kBigBodyLen || !bino.uses_extents)
    {
        Fail("depth1-inode-fields");
        return;
    }

    // Full read of all 1100 bytes — both data blocks behind the depth-1
    // leaf must be returned, byte-for-byte matching the planted pattern.
    u8 bigbuf[kBigBodyLen];
    u64 bread = 0;
    if (!Ext4ReadFile(*v, bino, 0, bigbuf, sizeof(bigbuf), &bread))
    {
        Fail("depth1-read-file");
        return;
    }
    if (bread != kBigBodyLen)
    {
        Fail("depth1-read-len");
        return;
    }
    for (u32 i = 0; i < kBigBodyLen; ++i)
    {
        if (bigbuf[i] != BigByte(i))
        {
            Fail("depth1-content");
            return;
        }
    }

    // Cross-block partial read straddling the 1024 boundary (offset
    // 1020, len 8 → bytes 1020..1027). Bytes 1020..1023 live in the
    // first data block, 1024..1027 in the SECOND — so a correct result
    // proves the leaf's coverage of logical block 1 (the second data
    // block) is honoured, not just block 0.
    u8 spanbuf[8];
    u64 spanread = 0;
    if (!Ext4ReadFile(*v, bino, 1020, spanbuf, sizeof(spanbuf), &spanread) || spanread != 8)
    {
        Fail("depth1-span-read");
        return;
    }
    for (u32 i = 0; i < 8; ++i)
    {
        if (spanbuf[i] != BigByte(1020 + i))
        {
            Fail("depth1-span-content");
            return;
        }
    }

    // ---- Phase 8: Foreign ext4 write refusal (CVE Class K safety gate).
    // The synthetic "EXT4SELF" image has no DuetOS ownership marker, so even
    // though its RAM block device is writable, every write primitive MUST fail
    // with PermissionDenied and leave disk state untouched.
    Volume* v_foreign = Ext4VolumeByIndexMutable(probed.value());
    if (v_foreign == nullptr || Ext4IsWritable(*v_foreign) || !v_foreign->read_only)
    {
        Fail("foreign-ro-gate");
        return;
    }
    {
        u32 dummy_ino = 0;
        u64 dummy_written = 0;
        const char kMut[] = "MUTATED";
        auto r1 = Ext4CreateFile(*v_foreign, kRootIno, "evil.txt", 0x01A4u, &dummy_ino);
        auto r2 = Ext4Mkdir(*v_foreign, kRootIno, "evildir", &dummy_ino);
        auto r3 = Ext4WriteFile(*v_foreign, kFileIno, 0, kMut, 7, &dummy_written);
        auto r4 = Ext4TruncateFile(*v_foreign, kFileIno, 4);
        if (r1 || r1.error() != ::duetos::core::ErrorCode::PermissionDenied || r2 ||
            r2.error() != ::duetos::core::ErrorCode::PermissionDenied || r3 ||
            r3.error() != ::duetos::core::ErrorCode::PermissionDenied || r4 ||
            r4.error() != ::duetos::core::ErrorCode::PermissionDenied)
        {
            Fail("foreign-write-refusal");
            return;
        }
        // Verify zero mutation: hello.txt content is unchanged.
        u8 verify_buf[32] = {};
        u64 vgot = 0;
        InodeInfo check_ino{};
        if (!Ext4ReadInode(*v_foreign, kFileIno, &check_ino) || check_ino.size_bytes != kFileBodyLen ||
            !Ext4ReadFile(*v_foreign, check_ino, 0, verify_buf, sizeof(verify_buf), &vgot) || vgot != kFileBodyLen)
        {
            Fail("foreign-intact-read");
            return;
        }
        for (u32 i = 0; i < kFileBodyLen; ++i)
        {
            if (verify_buf[i] != u8(kFileBody[i]))
            {
                Fail("foreign-intact-content");
                return;
            }
        }
    }

    // ---- Phase 9: HTree (DX_ROOT + dx_node + collision continuation) + VFS
    // multi-component lookup through Ext4Lookup -> Ext4FindInDir -> FindInHtreeDir.
    {
        const u32 ht_handle = drivers::storage::RamBlockDeviceCreate("ramext4ht", kSectorSize, 24u * kSectorsPerBlock);
        if (ht_handle == drivers::storage::kBlockHandleInvalid || !BuildSyntheticHtreeVolume(ht_handle))
        {
            Fail("htree-build");
            return;
        }
        auto ht_probed = Ext4Probe(ht_handle);
        if (!ht_probed)
        {
            Fail("htree-probe");
            return;
        }
        const MountId ht_mid = VfsMount("/mnt/ext4-htree-selftest", FsType::Ext4, ht_handle);
        if (ht_mid == kInvalidMountId)
        {
            Fail("htree-mount");
            return;
        }
        const VfsNode n_alpha = VfsResolve(RamfsTrustedRoot(), "/mnt/ext4-htree-selftest/alpha.txt", 256);
        const VfsNode n_beta = VfsResolve(RamfsTrustedRoot(), "/mnt/ext4-htree-selftest/beta.txt", 256);
        const VfsNode n_nested = VfsResolve(RamfsTrustedRoot(), "/mnt/ext4-htree-selftest/htsub/nested.txt", 256);
        const VfsNode n_miss = VfsResolve(RamfsTrustedRoot(), "/mnt/ext4-htree-selftest/htsub/nope.txt", 256);
        if (n_alpha.backend != VfsBackend::Ext4 || n_alpha.ext4_inode != 3 || n_alpha.ext4_size_bytes != 12 ||
            n_beta.backend != VfsBackend::Ext4 || n_beta.ext4_inode != 5 || n_beta.ext4_size_bytes != 11 ||
            n_nested.backend != VfsBackend::Ext4 || n_nested.ext4_inode != 6 || n_nested.ext4_size_bytes != 13 ||
            VfsNodeIsValid(n_miss))
        {
            (void)VfsUmount(ht_mid);
            Fail("htree-vfs-resolve");
            return;
        }
        const Volume* htv = Ext4VolumeByHandle(ht_handle);
        InodeInfo nested_ino{};
        u8 nbuf[32] = {};
        u64 ngot = 0;
        const char kExpectNested[] = "htree-nested\n";
        if (htv == nullptr || !Ext4ReadInode(*htv, 6, &nested_ino) ||
            !Ext4ReadFile(*htv, nested_ino, 0, nbuf, sizeof(nbuf), &ngot) || ngot != 13)
        {
            (void)VfsUmount(ht_mid);
            Fail("htree-vfs-read");
            return;
        }
        for (u32 i = 0; i < 13; ++i)
        {
            if (nbuf[i] != u8(kExpectNested[i]))
            {
                (void)VfsUmount(ht_mid);
                Fail("htree-vfs-content");
                return;
            }
        }
        (void)VfsUmount(ht_mid);
    }

    // ---- Phase 10: Ownership-gated DuetOS-owned ext4 write path:
    // create + write + readback + multi-block append + mkdir + nested create +
    // truncate (shrink freeing tail block + zero-extend) + VFS resolve.
    {
        const u32 rw_handle = drivers::storage::RamBlockDeviceCreate("ramext4rw", kSectorSize, 48u * kSectorsPerBlock);
        if (rw_handle == drivers::storage::kBlockHandleInvalid || !BuildSyntheticWritableVolume(rw_handle))
        {
            Fail("rw-build");
            return;
        }
        auto rw_probed = Ext4Probe(rw_handle);
        if (!rw_probed)
        {
            Fail("rw-probe");
            return;
        }
        Volume* rw = Ext4VolumeByIndexMutable(rw_probed.value());
        if (rw == nullptr || !Ext4IsWritable(*rw) || rw->read_only)
        {
            Fail("rw-writable-gate");
            return;
        }
        const MountId rw_mid = VfsMount("/mnt/ext4-rw-selftest", FsType::Ext4, rw_handle);
        const MountEntry* rw_me = VfsMountFind("/mnt/ext4-rw-selftest");
        if (rw_mid == kInvalidMountId || rw_me == nullptr || rw_me->read_only)
        {
            Fail("rw-mount");
            return;
        }

        u32 created_ino = 0;
        if (!Ext4CreateFile(*rw, kRootIno, "created.txt", 0x01A4u, &created_ino) || created_ino <= kRootIno)
        {
            (void)VfsUmount(rw_mid);
            Fail("rw-create");
            return;
        }
        Ext4DirEntry root_hit{};
        if (!Ext4FindInRoot(*rw, "created.txt", &root_hit) || root_hit.inode != created_ino)
        {
            (void)VfsUmount(rw_mid);
            Fail("rw-root-refresh");
            return;
        }

        const char kPayload[] = "duetos-ext4-rw!";
        u64 wr = 0;
        if (!Ext4WriteFile(*rw, created_ino, 0, kPayload, 15, &wr) || wr != 15)
        {
            (void)VfsUmount(rw_mid);
            Fail("rw-write");
            return;
        }

        // Append across the 1 KiB block boundary (offset 1020, len 20 -> size 1040).
        const char kTail[] = "0123456789abcdefghij";
        if (!Ext4WriteFile(*rw, created_ino, 1020, kTail, 20, &wr) || wr != 20)
        {
            (void)VfsUmount(rw_mid);
            Fail("rw-append");
            return;
        }
        const u32 free_after_append = rw->free_blocks_count;

        InodeInfo cinfo{};
        u8 check[32] = {};
        u64 rgot = 0;
        if (!Ext4ReadInode(*rw, created_ino, &cinfo) || cinfo.size_bytes != 1040 ||
            !Ext4ReadFile(*rw, cinfo, 0, check, 15, &rgot) || rgot != 15)
        {
            (void)VfsUmount(rw_mid);
            Fail("rw-readback-head");
            return;
        }
        for (u32 i = 0; i < 15; ++i)
        {
            if (check[i] != u8(kPayload[i]))
            {
                (void)VfsUmount(rw_mid);
                Fail("rw-head-content");
                return;
            }
        }
        if (!Ext4ReadFile(*rw, cinfo, 1020, check, 20, &rgot) || rgot != 20)
        {
            (void)VfsUmount(rw_mid);
            Fail("rw-readback-tail");
            return;
        }
        for (u32 i = 0; i < 20; ++i)
        {
            if (check[i] != u8(kTail[i]))
            {
                (void)VfsUmount(rw_mid);
                Fail("rw-tail-content");
                return;
            }
        }

        // Mkdir + nested create + write + VFS resolve.
        u32 docs_ino = 0;
        u32 note_ino = 0;
        const char kNote[] = "nested-rw\n";
        if (!Ext4Mkdir(*rw, kRootIno, "docs", &docs_ino) ||
            !Ext4CreateFile(*rw, docs_ino, "note.txt", 0x01A4u, &note_ino) ||
            !Ext4WriteFile(*rw, note_ino, 0, kNote, 10, &wr) || wr != 10)
        {
            (void)VfsUmount(rw_mid);
            Fail("rw-mkdir-nested");
            return;
        }
        const VfsNode vnote = VfsResolve(RamfsTrustedRoot(), "/mnt/ext4-rw-selftest/docs/note.txt", 256);
        if (vnote.backend != VfsBackend::Ext4 || !VfsNodeIsFile(vnote) || vnote.ext4_inode != note_ino ||
            vnote.ext4_size_bytes != 10)
        {
            (void)VfsUmount(rw_mid);
            Fail("rw-vfs-resolve");
            return;
        }

        // Truncate shrink (1040 -> 15 frees block 1 back to bitmap) + zero-extend (15 -> 32).
        if (!Ext4TruncateFile(*rw, created_ino, 15))
        {
            (void)VfsUmount(rw_mid);
            Fail("rw-truncate-shrink");
            return;
        }
        if (!Ext4ReadInode(*rw, created_ino, &cinfo) || cinfo.size_bytes != 15 ||
            rw->free_blocks_count != free_after_append - 2u + 1u)
        {
            // Expect free_blocks_count to reflect: docs dir block (-1), note.txt block (-1),
            // and created.txt logical block 1 freed (+1).
            (void)VfsUmount(rw_mid);
            Fail("rw-truncate-free-count");
            return;
        }
        if (!Ext4TruncateFile(*rw, created_ino, 32) || !Ext4ReadInode(*rw, created_ino, &cinfo) ||
            cinfo.size_bytes != 32 || !Ext4ReadFile(*rw, cinfo, 15, check, 17, &rgot) || rgot != 17)
        {
            (void)VfsUmount(rw_mid);
            Fail("rw-truncate-extend");
            return;
        }
        for (u32 i = 0; i < 17; ++i)
        {
            if (check[i] != 0u)
            {
                (void)VfsUmount(rw_mid);
                Fail("rw-truncate-zero");
                return;
            }
        }
        (void)VfsUmount(rw_mid);
    }

    SerialWrite("[ext4-selftest] PASS (synthetic volume: probe+gdt+inode+root-dir+extent file read "
                "(depth-0 + depth-1 index node) + VFS resolve (linear + HTree DX_ROOT/dx_node) + "
                "foreign RO refusal + DuetOS-owned create/write/append/mkdir/truncate verified)\n");
}

} // namespace duetos::fs::ext4
