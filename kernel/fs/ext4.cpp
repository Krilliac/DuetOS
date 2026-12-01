/*
 * DuetOS — ext4 read-only filesystem driver: implementation.
 *
 * Byte parsing for the superblock, group descriptor, inode record,
 * extent header / leaf / index, and linux_dirent records lives in
 * Rust (`kernel/fs/ext4_rust`). This C++ TU owns block I/O,
 * scratch buffers, the per-volume registry, the depth>0 extent
 * tree DFS (because it needs to dispatch real block reads against
 * scratch), and logging.
 */

#include "fs/ext4.h"

#include "arch/x86_64/serial.h"
#include "diag/log_names.h"
#include "drivers/storage/block.h"
#include "fs/ext4_bounds.h"
#include "fs/ext4_rust/include/ext4_rust.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "sync/lockdep.h"

namespace duetos::fs::ext4
{

namespace
{

using duetos::fs::ext4_rust::DuetosExt4DirEntry;
using duetos::fs::ext4_rust::DuetosExt4Extent;
using duetos::fs::ext4_rust::DuetosExt4ExtentHeader;
using duetos::fs::ext4_rust::DuetosExt4ExtentIndex;
using duetos::fs::ext4_rust::DuetosExt4GroupDesc;
using duetos::fs::ext4_rust::DuetosExt4Inode;
using duetos::fs::ext4_rust::DuetosExt4Superblock;

constinit Volume g_volumes[kMaxVolumes] = {};
u32 g_volume_count = 0;

alignas(16) constinit u8 g_scratch[2048] = {};
alignas(16) constinit u8 g_block_scratch[4096] = {};
alignas(16) constinit u8 g_extent_node_scratch[4096] = {};
alignas(16) constinit u8 g_inode_scratch[4096] = {};
alignas(16) constinit u8 g_dir_scratch[4096] = {};
alignas(16) constinit u8 g_dx_scratch[4096] = {};

// Driver-wide recursive mutex protecting all module-global scratch buffers
// (g_scratch, g_block_scratch, g_extent_node_scratch, g_inode_scratch,
// g_dir_scratch, g_dx_scratch) and the volume registry under SMP.
// Mirrors ExfatGuard (sleep-capable mutex, recursive re-entry for nested
// calls such as FindInHtreeDir -> Ext4ReadFile, and pre-scheduler bypass).
constinit sched::Mutex g_ext4_mutex = {
    .owner = nullptr, .waiters = {}, .class_id = duetos::sync::kLockClassUnclassified};

class Ext4Guard
{
  public:
    Ext4Guard()
    {
        sched::Task* me = sched::CurrentTask();
        if (me == nullptr || g_ext4_mutex.owner == me)
        {
            owns_ = false;
            return;
        }
        sched::MutexLock(&g_ext4_mutex);
        owns_ = true;
    }
    ~Ext4Guard()
    {
        if (owns_)
            sched::MutexUnlock(&g_ext4_mutex);
    }
    Ext4Guard(const Ext4Guard&) = delete;
    Ext4Guard& operator=(const Ext4Guard&) = delete;

  private:
    bool owns_ = false;
};

constexpr u32 kRootInodeNumber = 2;
constexpr u32 kFeatureIncompatExtents = 0x40;
constexpr u32 kFeatureCompatHasJournal = 0x04;
constexpr u16 kExtentMaxInitializedLen = 32768;

inline u16 LoadLe16(const u8* p)
{
    return u16(u16(p[0]) | (u16(p[1]) << 8));
}

inline u32 LoadLe32(const u8* p)
{
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}

inline bool AddOverflowU64(u64 a, u64 b, u64* out)
{
    if (a > (~0ull) - b)
        return true;
    *out = a + b;
    return false;
}

inline bool MulOverflowU64(u64 a, u64 b, u64* out)
{
    if (a != 0 && b > (~0ull) / a)
        return true;
    *out = a * b;
    return false;
}

inline bool BlockToLba(const Volume& v, u64 phys_block, u32 sector_size, u64* out_lba)
{
    if (sector_size == 0 || v.block_size == 0 || v.block_size > sizeof(g_block_scratch) ||
        (v.block_size % sector_size) != 0)
        return false;
    if (v.block_count != 0 && phys_block >= v.block_count)
        return false;
    u64 byte_off = 0;
    if (MulOverflowU64(phys_block, v.block_size, &byte_off))
        return false;
    *out_lba = byte_off / sector_size;
    return true;
}

bool ReadGroupDesc(const Volume& v, u32 sector_size, u32 group, GroupDesc* out)
{
    const u32 desc_size = (v.desc_size >= 32) ? u32(v.desc_size) : 32u;
    if (v.block_size == 0 || v.block_size > sizeof(g_block_scratch) || desc_size > v.block_size ||
        (v.block_size % desc_size) != 0)
        return false;
    u64 desc_byte_off = 0;
    if (MulOverflowU64(u64(group), u64(desc_size), &desc_byte_off))
        return false;
    const u64 gdt_block_rel = desc_byte_off / v.block_size;
    const u32 desc_in_block = u32(desc_byte_off % v.block_size);
    if (u64(desc_in_block) + desc_size > v.block_size)
        return false;

    u64 gdt_base = 0;
    u64 gdt_block = 0;
    if (AddOverflowU64(u64(v.first_data_block), 1, &gdt_base) || AddOverflowU64(gdt_base, gdt_block_rel, &gdt_block))
        return false;
    u64 gdt_lba = 0;
    if (!BlockToLba(v, gdt_block, sector_size, &gdt_lba))
        return false;
    const u32 count = u32(v.block_size / sector_size);
    if (count == 0 || drivers::storage::BlockDeviceRead(v.block_handle, gdt_lba, count, g_block_scratch) < 0)
        return false;

    DuetosExt4GroupDesc gd{};
    // Pass exact `desc_size` so 32-byte descriptors never misread group+1
    // bytes as high 32-bit fields, while 64-byte descriptors decode both halves.
    if (!duetos::fs::ext4_rust::duetos_ext4_parse_group_desc0(g_block_scratch + desc_in_block, desc_size, &gd))
        return false;
    out->block_bitmap_block = (u64(gd.block_bitmap_block_hi) << 32) | u64(gd.block_bitmap_block);
    out->inode_bitmap_block = (u64(gd.inode_bitmap_block_hi) << 32) | u64(gd.inode_bitmap_block);
    out->inode_table_block = (u64(gd.inode_table_block_hi) << 32) | u64(gd.inode_table_block);
    out->free_blocks_count = gd.free_blocks_count;
    out->free_inodes_count = gd.free_inodes_count;
    out->used_dirs_count = gd.used_dirs_count;
    return true;
}

const char* ClassifyExt(u32 feature_incompat, u32 feature_compat)
{
    if (feature_incompat & kFeatureIncompatExtents)
        return "ext4";
    if (feature_compat & kFeatureCompatHasJournal)
        return "ext3";
    return "ext2";
}

void ByteZero(void* dst, u64 n)
{
    auto* d = static_cast<volatile u8*>(dst);
    for (u64 i = 0; i < n; ++i)
        d[i] = 0;
}

bool ReadIntoBlockScratch(u32 block_handle, u64 lba, u32 sector_size, u64 bytes)
{
    if (sector_size == 0 || bytes == 0 || bytes > sizeof(g_block_scratch))
        return false;
    const u32 count = u32(bytes / sector_size);
    if (count == 0 || (bytes % sector_size) != 0)
        return false;
    return drivers::storage::BlockDeviceRead(block_handle, lba, count, g_block_scratch) >= 0;
}

const char* InodeModeType(u16 mode)
{
    const u16 type = mode & 0xF000;
    switch (type)
    {
    case 0x4000:
        return "dir";
    case 0x8000:
        return "reg";
    case 0xA000:
        return "lnk";
    case 0x2000:
        return "chr";
    case 0x6000:
        return "blk";
    case 0x1000:
        return "fifo";
    case 0xC000:
        return "sock";
    default:
        return "?";
    }
}

const char* Ext4FileTypeName(u8 ft)
{
    switch (ft)
    {
    case 1:
        return "reg";
    case 2:
        return "dir";
    case 3:
        return "chr";
    case 4:
        return "blk";
    case 5:
        return "fifo";
    case 6:
        return "sock";
    case 7:
        return "lnk";
    default:
        return "?";
    }
}

// Walk one directory block's linux_dirent records via the Rust
// FFI. Appends entries to `out_entries[]` past `already`.
u32 ParseDirBlock(const u8* block, u32 block_size, Ext4DirEntry* out_entries, u32 cap, u32 already)
{
    u32 produced = already;
    u32 off = 0;
    while (off + 8 <= block_size && produced < cap)
    {
        DuetosExt4DirEntry rec{};
        const u32 consumed = duetos::fs::ext4_rust::duetos_ext4_parse_dirent(block, block_size, off, &rec);
        if (consumed == 0)
            break;
        if (rec.ok != 0)
        {
            Ext4DirEntry& e = out_entries[produced++];
            e.inode = rec.inode;
            e.file_type = rec.file_type;
            const u32 copy = (rec.name_len < sizeof(e.name) - 1) ? u32(rec.name_len) : u32(sizeof(e.name) - 1);
            for (u32 i = 0; i < copy; ++i)
                e.name[i] = char(block[rec.name_offset + i]);
            e.name[copy] = '\0';
        }
        off += consumed;
    }
    return produced;
}

void ProcessLeafExtents(Volume& v, u32 sector_size, const u8* hdr_buf, u32 hdr_buf_len, u16 entries, u32& produced,
                        u32& blocks_visited, bool& any_failed)
{
    for (u16 ei = 0; ei < entries && produced < kMaxRootDirEntries && blocks_visited < kMaxRootDirBlocks; ++ei)
    {
        DuetosExt4Extent ext{};
        if (!duetos::fs::ext4_rust::duetos_ext4_parse_extent_leaf(hdr_buf, hdr_buf_len, ei, &ext))
        {
            any_failed = true;
            break;
        }
        // Skip empty, zero-addressed, or unwritten (> 32768) preallocated extents.
        if (ext.length_blocks == 0 || ext.length_blocks > kExtentMaxInitializedLen || ext.physical_block == 0)
            continue;
        for (u16 bi = 0; bi < ext.length_blocks && produced < kMaxRootDirEntries && blocks_visited < kMaxRootDirBlocks;
             ++bi)
        {
            ++blocks_visited;
            u64 block_phys = 0;
            u64 lba = 0;
            if (AddOverflowU64(ext.physical_block, bi, &block_phys) || !BlockToLba(v, block_phys, sector_size, &lba))
            {
                any_failed = true;
                break;
            }
            if (!ReadIntoBlockScratch(v.block_handle, lba, sector_size, v.block_size))
            {
                // Block-layer read of a root-dir data block failed —
                // klog captures the (extent, block-within-extent)
                // pair so a post-mortem can correlate against the
                // storage stack's own diagnostic.
                KLOG_ERROR_2V("fs/ext4", "root-dir data block read failed", "extent", static_cast<u64>(ei), "block",
                              static_cast<u64>(bi));
                any_failed = true;
                break;
            }
            produced = ParseDirBlock(g_block_scratch, v.block_size, v.root_dir_entries, kMaxRootDirEntries, produced);
        }
    }
}

void WalkExtentIndexTree(Volume& v, u32 sector_size, const u8* root_buf, u32 root_buf_len, u16 root_count,
                         u16 root_depth, u32& produced, u32& leaves_visited, u32& blocks_visited, bool& any_failed)
{
    if (v.block_size < 12 || v.block_size > sizeof(g_extent_node_scratch) || sector_size == 0 ||
        (v.block_size % sector_size) != 0)
    {
        any_failed = true;
        return;
    }

    struct ExtentFrame
    {
        u64 phys;
        u16 parent_depth;
    };
    constexpr u32 kMaxExtentNodeVisits = 64;
    ExtentFrame stack[kMaxExtentNodeVisits];
    u32 sp = 0;

    auto push = [&](u64 phys, u16 parent_depth) -> bool
    {
        if (phys == 0)
            return true;
        if (sp >= kMaxExtentNodeVisits)
        {
            arch::SerialWrite("[ext4]   extent stack overflow — walk truncated\n");
            any_failed = true;
            return false;
        }
        stack[sp++] = ExtentFrame{phys, parent_depth};
        return true;
    };

    for (u16 ei = 0; ei < root_count; ++ei)
    {
        DuetosExt4ExtentIndex idx{};
        if (!duetos::fs::ext4_rust::duetos_ext4_parse_extent_index(root_buf, root_buf_len, ei, &idx))
        {
            any_failed = true;
            break;
        }
        if (!push(idx.leaf_block, root_depth))
            break;
    }

    const u32 count_per_block = u32(v.block_size / sector_size);
    if (count_per_block == 0)
    {
        any_failed = true;
        return;
    }
    const u16 max_records_per_node = u16((v.block_size - 12) / 12);

    u32 visits = 0;
    while (sp > 0 && produced < kMaxRootDirEntries && blocks_visited < kMaxRootDirBlocks)
    {
        if (visits >= kMaxExtentNodeVisits)
        {
            arch::SerialWrite("[ext4]   extent walk hit visit cap — truncated\n");
            any_failed = true;
            break;
        }
        const ExtentFrame frame = stack[--sp];
        ++visits;
        u64 lba = 0;
        if (!BlockToLba(v, frame.phys, sector_size, &lba))
        {
            any_failed = true;
            break;
        }
        if (drivers::storage::BlockDeviceRead(v.block_handle, lba, count_per_block, g_extent_node_scratch) < 0)
        {
            arch::SerialWrite("[ext4]   extent node read failed (block=");
            arch::SerialWriteHex(frame.phys);
            arch::SerialWrite(")\n");
            any_failed = true;
            continue;
        }
        DuetosExt4ExtentHeader hdr{};
        // Bound parse strictly to v.block_size (never stale tail bytes in 4 KiB scratch).
        if (!duetos::fs::ext4_rust::duetos_ext4_parse_extent_header(g_extent_node_scratch, v.block_size, &hdr) ||
            hdr.depth >= frame.parent_depth)
        {
            arch::SerialWrite("[ext4]   extent node header invalid (block=");
            arch::SerialWriteHex(frame.phys);
            arch::SerialWrite(")\n");
            any_failed = true;
            continue;
        }
        const u16 cap_entries = hdr.entries < max_records_per_node ? hdr.entries : max_records_per_node;

        if (hdr.depth == 0)
        {
            ProcessLeafExtents(v, sector_size, g_extent_node_scratch, v.block_size, cap_entries, produced,
                               blocks_visited, any_failed);
            ++leaves_visited;
        }
        else
        {
            for (u16 ei = 0; ei < cap_entries; ++ei)
            {
                DuetosExt4ExtentIndex idx{};
                if (!duetos::fs::ext4_rust::duetos_ext4_parse_extent_index(g_extent_node_scratch, v.block_size, ei,
                                                                           &idx))
                {
                    any_failed = true;
                    break;
                }
                if (!push(idx.leaf_block, hdr.depth))
                    break;
            }
        }
    }
}

void WalkRootDir(Volume& v)
{
    if (!v.root_inode_valid)
        return;
    const u32 sector_size = drivers::storage::BlockDeviceSectorSize(v.block_handle);
    if (sector_size == 0 || v.block_size == 0 || v.block_size > sizeof(g_block_scratch) ||
        (v.block_size % sector_size) != 0)
        return;

    v.root_dir_entry_count = 0;
    u32 produced = 0;
    u32 leaves_visited = 0;
    bool any_block_failed = false;

    if (!v.root_inode.uses_extents)
    {
        // Classic ext2/3 direct/indirect root directory.
        constexpr u32 kMaxClassicRootBlocks = 32;
        u64 off = 0;
        for (u32 blk = 0; blk < kMaxClassicRootBlocks && off < v.root_inode.size_bytes && produced < kMaxRootDirEntries;
             ++blk)
        {
            u64 got = 0;
            if (!Ext4ReadFile(v, v.root_inode, off, g_dir_scratch, v.block_size, &got) || got == 0)
            {
                any_block_failed = true;
                break;
            }
            produced = ParseDirBlock(g_dir_scratch, u32(got), v.root_dir_entries, kMaxRootDirEntries, produced);
            ++leaves_visited;
            off += v.block_size;
        }
        v.root_dir_entry_count = produced;
        return;
    }

    const u8* ib = v.root_inode.i_block;
    DuetosExt4ExtentHeader hdr{};
    if (!duetos::fs::ext4_rust::duetos_ext4_parse_extent_header(ib, 60, &hdr))
    {
        arch::SerialWrite("[ext4]   root-dir extent header magic mismatch\n");
        return;
    }
    if (hdr.entries == 0 || hdr.max == 0)
        return;

    constexpr u16 kInlineMaxRecords = 4;
    const u16 root_count = hdr.entries < kInlineMaxRecords ? hdr.entries : kInlineMaxRecords;

    u32 blocks_visited = 0;
    if (hdr.depth == 0)
    {
        ProcessLeafExtents(v, sector_size, ib, 60, root_count, produced, blocks_visited, any_block_failed);
        leaves_visited = root_count;
    }
    else
    {
        WalkExtentIndexTree(v, sector_size, ib, 60, root_count, hdr.depth, produced, leaves_visited, blocks_visited,
                            any_block_failed);
    }

    v.root_dir_entry_count = produced;

    arch::SerialWrite("[ext4]   root-dir entries: ");
    arch::SerialWriteHex(v.root_dir_entry_count);
    arch::SerialWrite(hdr.depth == 0 ? " (extents=" : " (depth=");
    if (hdr.depth == 0)
        arch::SerialWriteHex(leaves_visited);
    else
    {
        arch::SerialWriteHex(hdr.depth);
        arch::SerialWrite(" leaves=");
        arch::SerialWriteHex(leaves_visited);
    }
    if (any_block_failed)
        arch::SerialWrite(" partial");
    arch::SerialWrite(")\n");
    for (u32 i = 0; i < v.root_dir_entry_count; ++i)
    {
        const Ext4DirEntry& e = v.root_dir_entries[i];
        arch::SerialWrite("[ext4]     ");
        arch::SerialWrite(e.name);
        arch::SerialWrite("  inode=");
        arch::SerialWriteHex(e.inode);
        arch::SerialWrite(" type=");
        arch::SerialWrite(Ext4FileTypeName(e.file_type));
        arch::SerialWrite("\n");
    }
}

void ReadGroup0AndRootInode(Volume& v)
{
    const u32 sector_size = drivers::storage::BlockDeviceSectorSize(v.block_handle);
    if (sector_size == 0 || v.block_size == 0 || v.block_size > sizeof(g_block_scratch))
        return;

    if (!ReadGroupDesc(v, sector_size, 0, &v.group0))
    {
        arch::SerialWrite("[ext4]   gdt read failed\n");
        return;
    }
    v.group0_valid = true;

    arch::SerialWrite("[ext4]   gdt0 block_bitmap=");
    arch::SerialWriteHex(v.group0.block_bitmap_block);
    arch::SerialWrite(" inode_bitmap=");
    arch::SerialWriteHex(v.group0.inode_bitmap_block);
    arch::SerialWrite(" inode_table=");
    arch::SerialWriteHex(v.group0.inode_table_block);
    arch::SerialWrite(" free_blks=");
    arch::SerialWriteHex(v.group0.free_blocks_count);
    arch::SerialWrite(" free_inodes=");
    arch::SerialWriteHex(v.group0.free_inodes_count);
    arch::SerialWrite(" dirs=");
    arch::SerialWriteHex(v.group0.used_dirs_count);
    arch::SerialWrite("\n");

    if (v.inode_size == 0 || v.inodes_per_group == 0)
        return;
    if (!Ext4ReadInode(v, kRootInodeNumber, &v.root_inode))
        return;
    v.root_inode_valid = true;

    arch::SerialWrite("[ext4]   root_inode mode=");
    arch::SerialWriteHex(v.root_inode.mode);
    ::duetos::core::SerialWriteInodeMode(v.root_inode.mode);
    arch::SerialWrite(" type=");
    arch::SerialWrite(InodeModeType(v.root_inode.mode));
    arch::SerialWrite(" size=");
    arch::SerialWriteHex(v.root_inode.size_bytes);
    arch::SerialWrite(" links=");
    arch::SerialWriteHex(v.root_inode.links_count);
    arch::SerialWrite(" blocks_lo=");
    arch::SerialWriteHex(v.root_inode.blocks_lo);
    arch::SerialWrite(" flags=");
    arch::SerialWriteHex(v.root_inode.flags);
    arch::SerialWrite(v.root_inode.uses_extents ? " EXTENTS" : " LEGACY-BLKS");
    if (v.root_inode.uses_extents)
    {
        arch::SerialWrite(" i_block[0]_magic=");
        arch::SerialWriteHex(v.root_inode.block0_magic);
        arch::SerialWrite(v.root_inode.block0_magic == 0xF30A ? " (valid)" : " (unexpected)");
    }
    arch::SerialWrite("\n");

    WalkRootDir(v);
}

} // namespace

::duetos::core::Result<u32> Ext4Probe(u32 block_handle)
{
    Ext4Guard guard;
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (g_volume_count >= kMaxVolumes)
        return Err{ErrorCode::BadState};
    if (block_handle >= drivers::storage::BlockDeviceCount())
        return Err{ErrorCode::InvalidArgument};
    // Read enough to cover offset 1024 + the 1024-byte superblock = 2048
    // bytes, which is exactly our scratch. Require sector_size to be a
    // power of two that evenly divides sizeof(g_scratch) so sector_count *
    // sector_size never overruns g_scratch.
    const u32 sector_size = drivers::storage::BlockDeviceSectorSize(block_handle);
    u32 sector_count = 0;
    if (!ValidateExt4ProbeSectorSize(sector_size, static_cast<u32>(sizeof(g_scratch)), &sector_count))
        return Err{ErrorCode::NotFound};
    const i32 rc = drivers::storage::BlockDeviceRead(block_handle, 0, sector_count, g_scratch);
    if (rc < 0)
        return Err{ErrorCode::IoError};

    DuetosExt4Superblock sb{};
    if (!duetos::fs::ext4_rust::duetos_ext4_parse_superblock(g_scratch, sizeof(g_scratch), &sb))
        return Err{ErrorCode::NotFound};
    if (sb.ok == 0)
        return Err{ErrorCode::NotFound};

    const u32 block_size = u32(1024) << sb.log_block_size;
    if (!ValidateExt4BlockGeometry(block_size, sector_size, sb.inode_size, static_cast<u32>(sizeof(g_block_scratch))))
        return Err{ErrorCode::Corrupt};

    Volume& v = g_volumes[g_volume_count];
    ByteZero(&v, sizeof(v));
    v.block_handle = block_handle;
    v.block_size = block_size;
    v.block_count = (u64(sb.blocks_count_hi) << 32) | u64(sb.blocks_count_lo);
    v.inode_count = sb.inodes_count;
    v.first_data_block = sb.first_data_block;
    v.blocks_per_group = sb.blocks_per_group;
    v.inodes_per_group = sb.inodes_per_group;
    v.rev_level = sb.rev_level;
    v.feature_compat = sb.feature_compat;
    v.feature_incompat = sb.feature_incompat;
    v.feature_ro_compat = sb.feature_ro_compat;
    v.inode_size = sb.inode_size;
    v.desc_size = sb.desc_size;
    for (u32 i = 0; i < 4; ++i)
        v.hash_seed[i] = sb.hash_seed[i];
    for (u32 i = 0; i < 16; ++i)
        v.label[i] = char(sb.volume_name[i]);
    v.label[16] = '\0';

    const u32 idx = g_volume_count++;

    const char* variant = ClassifyExt(v.feature_incompat, v.feature_compat);
    arch::SerialWrite("[ext4] probe OK handle=");
    arch::SerialWriteHex(block_handle);
    arch::SerialWrite(" variant=");
    arch::SerialWrite(variant);
    arch::SerialWrite(" block_size=");
    arch::SerialWriteHex(v.block_size);
    arch::SerialWrite(" label=\"");
    arch::SerialWrite(v.label);
    arch::SerialWrite("\"\n");
    arch::SerialWrite("[ext4]   blocks=");
    arch::SerialWriteHex(v.block_count);
    arch::SerialWrite(" inodes=");
    arch::SerialWriteHex(v.inode_count);
    arch::SerialWrite(" blocks/grp=");
    arch::SerialWriteHex(v.blocks_per_group);
    arch::SerialWrite(" inodes/grp=");
    arch::SerialWriteHex(v.inodes_per_group);
    arch::SerialWrite(" first_data=");
    arch::SerialWriteHex(v.first_data_block);
    arch::SerialWrite(" rev=");
    arch::SerialWriteHex(v.rev_level);
    arch::SerialWrite("\n");
    arch::SerialWrite("[ext4]   feat_compat=");
    arch::SerialWriteHex(v.feature_compat);
    arch::SerialWrite(" feat_incompat=");
    arch::SerialWriteHex(v.feature_incompat);
    arch::SerialWrite(" feat_ro_compat=");
    arch::SerialWriteHex(v.feature_ro_compat);
    arch::SerialWrite(" inode_size=");
    arch::SerialWriteHex(v.inode_size);
    arch::SerialWrite("\n");

    ReadGroup0AndRootInode(v);
    return idx;
}

u32 Ext4VolumeCount()
{
    return g_volume_count;
}

const Volume* Ext4VolumeByIndex(u32 index)
{
    if (index >= g_volume_count)
        return nullptr;
    return &g_volumes[index];
}

const Volume* Ext4VolumeByHandle(u32 block_handle)
{
    for (u32 i = 0; i < g_volume_count; ++i)
    {
        if (g_volumes[i].block_handle == block_handle)
            return &g_volumes[i];
    }
    return nullptr;
}

namespace
{

// Compare a NUL-terminated `a` against `b` (also NUL-terminated).
bool StrEq(const char* a, const char* b)
{
    u32 i = 0;
    while (a[i] != '\0' && b[i] != '\0')
    {
        if (a[i] != b[i])
            return false;
        ++i;
    }
    return a[i] == b[i];
}

// Copy a parsed Rust inode record into our InodeInfo POD.
void CopyInode(const DuetosExt4Inode& ino, InodeInfo& out)
{
    out.mode = ino.mode;
    out.uid = ino.uid;
    out.size_bytes = ino.size_bytes;
    out.atime = ino.atime;
    out.ctime = ino.ctime;
    out.mtime = ino.mtime;
    out.gid = ino.gid;
    out.links_count = ino.links_count;
    out.blocks_lo = ino.blocks_lo;
    out.flags = ino.flags;
    out.uses_extents = ino.uses_extents != 0;
    out.block0_magic = ino.block0_magic;
    for (u32 i = 0; i < 60; ++i)
        out.i_block[i] = ino.i_block[i];
}

// Scan a single extent-tree node's leaf records (`buf`/`buf_len`,
// `entries` records) for the one covering `logical`. Sets `phys` and
// returns true on a hit; false for a hole, unwritten preallocated
// extent (> 32768 blocks), or parse failure. Shared by the depth-0
// and depth>0 paths of MapLogicalBlockExtent.
bool ScanLeafForLogical(const u8* buf, u32 buf_len, u16 entries, u32 logical, u64& phys)
{
    for (u16 ei = 0; ei < entries; ++ei)
    {
        DuetosExt4Extent ext{};
        if (!duetos::fs::ext4_rust::duetos_ext4_parse_extent_leaf(buf, buf_len, ei, &ext))
            return false;
        if (ext.length_blocks == 0)
            continue;
        // ext4 encodes unwritten (preallocated) extents as ee_len > 32768
        // with actual length (ee_len - 32768); reads must return zeroes.
        const bool unwritten = ext.length_blocks > kExtentMaxInitializedLen;
        const u32 real_len = unwritten ? u32(ext.length_blocks - kExtentMaxInitializedLen) : u32(ext.length_blocks);
        if (real_len == 0)
            continue;
        const u64 ext_start = u64(ext.logical_block);
        const u64 ext_end = ext_start + u64(real_len);
        if (u64(logical) >= ext_start && u64(logical) < ext_end)
        {
            if (unwritten)
                return false; // unwritten extent reads as zeroes
            u64 target = 0;
            if (AddOverflowU64(ext.physical_block, u64(logical) - ext_start, &target))
                return false;
            phys = target;
            return true;
        }
    }
    return false;
}

// Cap on extent-tree depth descended per lookup. ext4 trees are at
// most 5 levels deep in practice; 16 is a generous bound that defends
// against a corrupt tree spinning the descend loop.
constexpr u32 kMaxExtentDepth = 16;

// Translate a file-logical block index to its physical FS block by
// descending the inode's extent tree (depth 0 inline, or depth>0 via
// interior index nodes read into g_extent_node_scratch). Enforces
// strictly decreasing depth per level to defeat cycles.
bool MapLogicalBlockExtent(const Volume& v, const InodeInfo& inode, u32 logical, u32 sector_size, u64& phys)
{
    using namespace duetos::fs::ext4_rust;
    DuetosExt4ExtentHeader hdr{};
    if (!duetos_ext4_parse_extent_header(inode.i_block, 60, &hdr))
        return false;

    constexpr u16 kInlineMaxRecords = 4;
    if (hdr.depth == 0)
    {
        const u16 count = hdr.entries < kInlineMaxRecords ? hdr.entries : kInlineMaxRecords;
        return ScanLeafForLogical(inode.i_block, 60, count, logical, phys);
    }

    if (sector_size == 0 || v.block_size < 12 || v.block_size > sizeof(g_extent_node_scratch) ||
        (v.block_size % sector_size) != 0)
        return false;
    const u32 count_per_block = v.block_size / sector_size;
    if (count_per_block == 0)
        return false;
    const u16 max_records_per_node = u16((v.block_size - 12) / 12);

    const u8* cur_buf = inode.i_block;
    u32 cur_len = 60;
    u16 cur_entries = hdr.entries < kInlineMaxRecords ? hdr.entries : kInlineMaxRecords;
    u16 cur_depth = hdr.depth;

    for (u32 level = 0; level < kMaxExtentDepth && cur_depth > 0; ++level)
    {
        bool have_child = false;
        u64 child_block = 0;
        u32 best_key = 0;
        for (u16 ei = 0; ei < cur_entries; ++ei)
        {
            DuetosExt4ExtentIndex idx{};
            if (!duetos_ext4_parse_extent_index(cur_buf, cur_len, ei, &idx))
                return false;
            if (idx.logical_block <= logical && (!have_child || idx.logical_block >= best_key))
            {
                have_child = true;
                best_key = idx.logical_block;
                child_block = idx.leaf_block;
            }
        }
        if (!have_child)
            return false; // hole — logical is below the first index key.

        u64 lba = 0;
        if (!BlockToLba(v, child_block, sector_size, &lba))
            return false;
        if (drivers::storage::BlockDeviceRead(v.block_handle, lba, count_per_block, g_extent_node_scratch) < 0)
            return false;

        DuetosExt4ExtentHeader nhdr{};
        // Bound header decode strictly to v.block_size and require strictly decreasing depth.
        if (!duetos_ext4_parse_extent_header(g_extent_node_scratch, v.block_size, &nhdr) || nhdr.depth >= cur_depth)
            return false;
        cur_buf = g_extent_node_scratch;
        cur_len = v.block_size;
        cur_entries = nhdr.entries < max_records_per_node ? nhdr.entries : max_records_per_node;
        cur_depth = nhdr.depth;
    }

    if (cur_depth != 0)
        return false; // exceeded kMaxExtentDepth without reaching a leaf.
    return ScanLeafForLogical(cur_buf, cur_len, cur_entries, logical, phys);
}

// Read one 32-bit indirect block pointer at `index` inside indirect
// block `ind_block`, using `g_extent_node_scratch`. Returns false on
// hole (0), out-of-range block, or I/O failure.
bool ReadIndirectPointer(const Volume& v, u32 sector_size, u64 ind_block, u64 index, u64* out_block)
{
    if (ind_block == 0 || v.block_size < 4 || v.block_size > sizeof(g_extent_node_scratch) || sector_size == 0 ||
        (v.block_size % sector_size) != 0)
        return false;
    const u32 ptrs = v.block_size / 4;
    if (index >= ptrs)
        return false;
    u64 lba = 0;
    if (!BlockToLba(v, ind_block, sector_size, &lba))
        return false;
    const u32 count_per_block = v.block_size / sector_size;
    if (drivers::storage::BlockDeviceRead(v.block_handle, lba, count_per_block, g_extent_node_scratch) < 0)
        return false;
    const u32 next = LoadLe32(g_extent_node_scratch + u32(index) * 4u);
    if (next == 0)
        return false;
    *out_block = u64(next);
    return true;
}

// Translate a file-logical block index to its physical FS block using
// classic ext2/ext3 direct (0..11) + single/double/triple indirect
// block pointers in `inode.i_block[0..60]`.
bool MapLogicalBlockClassic(const Volume& v, const InodeInfo& inode, u32 logical, u32 sector_size, u64& phys)
{
    if (v.block_size < 4 || v.block_size > sizeof(g_extent_node_scratch))
        return false;
    const u64 p = u64(v.block_size / 4);
    const u64 p2 = p * p;

    if (logical < 12)
    {
        const u32 blk = LoadLe32(inode.i_block + logical * 4u);
        if (blk == 0)
            return false;
        phys = u64(blk);
        return true;
    }

    u64 idx = u64(logical) - 12;
    if (idx < p)
    {
        const u64 single = u64(LoadLe32(inode.i_block + 12u * 4u));
        return ReadIndirectPointer(v, sector_size, single, idx, &phys);
    }

    idx -= p;
    if (idx < p2)
    {
        const u64 dbl = u64(LoadLe32(inode.i_block + 13u * 4u));
        u64 l1 = 0;
        if (!ReadIndirectPointer(v, sector_size, dbl, idx / p, &l1))
            return false;
        return ReadIndirectPointer(v, sector_size, l1, idx % p, &phys);
    }

    idx -= p2;
    u64 p3 = 0;
    if (MulOverflowU64(p2, p, &p3) || idx >= p3)
        return false;
    const u64 tri = u64(LoadLe32(inode.i_block + 14u * 4u));
    u64 l1 = 0;
    u64 l2 = 0;
    if (!ReadIndirectPointer(v, sector_size, tri, idx / p2, &l1))
        return false;
    const u64 rem = idx % p2;
    if (!ReadIndirectPointer(v, sector_size, l1, rem / p, &l2))
        return false;
    return ReadIndirectPointer(v, sector_size, l2, rem % p, &phys);
}

bool MapLogicalBlock(const Volume& v, const InodeInfo& inode, u32 logical, u32 sector_size, u64& phys)
{
    if (inode.uses_extents)
        return MapLogicalBlockExtent(v, inode, logical, sector_size, phys);
    return MapLogicalBlockClassic(v, inode, logical, sector_size, phys);
}

// ---------------------------------------------------------------------------
// ext4 htree (`EXT4_INDEX_FL`) directory hash functions (Legacy, Half-MD4,
// TEA — signed and unsigned char variants, matching Linux `fs/ext4/hash.c`).
// ---------------------------------------------------------------------------

inline u32 Rotl32(u32 x, u32 n)
{
    return (x << n) | (x >> (32u - n));
}

void StrToHashBuf(const char* name, u32 len, u32* buf, u32 num, bool signed_chars)
{
    const u32 pad = len | (len << 8) | (len << 16) | (len << 24);
    u32 val = pad;
    u32 max_bytes = num * 4u;
    if (len > max_bytes)
        len = max_bytes;
    u32 out_i = 0;
    for (u32 i = 0; i < len; ++i)
    {
        const u32 c = signed_chars ? u32(i32(static_cast<i8>(name[i]))) : u32(static_cast<u8>(name[i]));
        val = c + (val << 8);
        if ((i % 4u) == 3u)
        {
            buf[out_i++] = val;
            val = pad;
        }
    }
    if (out_i < num)
        buf[out_i++] = val;
    while (out_i < num)
        buf[out_i++] = pad;
}

u32 DxHashLegacy(const char* name, u32 len, bool signed_chars)
{
    u32 h0 = 0x12A3FE2Du;
    u32 h1 = 0x37ABE8F9u;
    for (u32 i = 0; i < len; ++i)
    {
        const u32 c = signed_chars ? u32(i32(static_cast<i8>(name[i]))) : u32(static_cast<u8>(name[i]));
        u32 h = h1 + (h0 ^ (c * 7152373u));
        if ((h & 0x80000000u) != 0)
            h -= 0x7FFFFFFFu;
        h1 = h0;
        h0 = h;
    }
    return (h0 << 1) & ~1u;
}

void HalfMd4Transform(u32 buf[4], const u32 in[8])
{
    u32 a = buf[0];
    u32 b = buf[1];
    u32 c = buf[2];
    u32 d = buf[3];

    auto f = [](u32 x, u32 y, u32 z) -> u32 { return z ^ (x & (y ^ z)); };
    auto g = [](u32 x, u32 y, u32 z) -> u32 { return (x & y) + ((x ^ y) & z); };
    auto h = [](u32 x, u32 y, u32 z) -> u32 { return x ^ y ^ z; };
    auto r1 = [&](u32& w, u32 x, u32 y, u32 z, u32 k, u32 s) { w = Rotl32(w + f(x, y, z) + k, s); };
    auto r2 = [&](u32& w, u32 x, u32 y, u32 z, u32 k, u32 s) { w = Rotl32(w + g(x, y, z) + k + 0x5A827999u, s); };
    auto r3 = [&](u32& w, u32 x, u32 y, u32 z, u32 k, u32 s) { w = Rotl32(w + h(x, y, z) + k + 0x6ED9EBA1u, s); };

    // Round 1
    r1(a, b, c, d, in[0], 3);
    r1(d, a, b, c, in[1], 7);
    r1(c, d, a, b, in[2], 11);
    r1(b, c, d, a, in[3], 19);
    r1(a, b, c, d, in[4], 3);
    r1(d, a, b, c, in[5], 7);
    r1(c, d, a, b, in[6], 11);
    r1(b, c, d, a, in[7], 19);

    // Round 2
    r2(a, b, c, d, in[1], 3);
    r2(d, a, b, c, in[3], 5);
    r2(c, d, a, b, in[5], 9);
    r2(b, c, d, a, in[7], 13);
    r2(a, b, c, d, in[0], 3);
    r2(d, a, b, c, in[2], 5);
    r2(c, d, a, b, in[4], 9);
    r2(b, c, d, a, in[6], 13);

    // Round 3
    r3(a, b, c, d, in[3], 3);
    r3(d, a, b, c, in[7], 9);
    r3(c, d, a, b, in[2], 11);
    r3(b, c, d, a, in[6], 15);
    r3(a, b, c, d, in[1], 3);
    r3(d, a, b, c, in[5], 9);
    r3(c, d, a, b, in[0], 11);
    r3(b, c, d, a, in[4], 15);

    buf[0] += a;
    buf[1] += b;
    buf[2] += c;
    buf[3] += d;
}

void TeaTransform(u32 buf[4], const u32 in[4])
{
    u32 b0 = buf[0];
    u32 b1 = buf[1];
    const u32 a = in[0];
    const u32 b = in[1];
    const u32 c = in[2];
    const u32 d = in[3];
    constexpr u32 kDelta = 0x9E3779B9u;
    u32 sum = 0;
    for (u32 i = 0; i < 16; ++i)
    {
        sum += kDelta;
        b0 += ((b1 << 4) + a) ^ (b1 + sum) ^ ((b1 >> 5) + b);
        b1 += ((b0 << 4) + c) ^ (b0 + sum) ^ ((b0 >> 5) + d);
    }
    buf[0] += b0;
    buf[1] += b1;
}

bool ComputeExt4DxHash(u8 version, const u32 seed[4], const char* name, u32* out_hash)
{
    u32 len = 0;
    while (name[len] != '\0')
        ++len;
    const bool signed_chars = (version < 3);
    const u8 alg = (version >= 3) ? u8(version - 3) : version;
    if (alg == 0)
    {
        *out_hash = DxHashLegacy(name, len, signed_chars);
        return true;
    }

    u32 buf[4] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u};
    if (seed[0] != 0 || seed[1] != 0 || seed[2] != 0 || seed[3] != 0)
    {
        for (u32 i = 0; i < 4; ++i)
            buf[i] = seed[i];
    }

    if (alg == 1) // DX_HASH_HALF_MD4
    {
        const char* p = name;
        u32 rem = len;
        while (rem > 0)
        {
            u32 in[8] = {};
            StrToHashBuf(p, rem, in, 8, signed_chars);
            HalfMd4Transform(buf, in);
            if (rem <= 32)
                break;
            p += 32;
            rem -= 32;
        }
        *out_hash = buf[1] & ~1u;
        return true;
    }
    if (alg == 2) // DX_HASH_TEA
    {
        const char* p = name;
        u32 rem = len;
        while (rem > 0)
        {
            u32 in[4] = {};
            StrToHashBuf(p, rem, in, 4, signed_chars);
            TeaTransform(buf, in);
            if (rem <= 16)
                break;
            p += 16;
            rem -= 16;
        }
        *out_hash = buf[0] & ~1u;
        return true;
    }
    return false;
}

} // namespace

::duetos::core::Result<void> Ext4ReadInode(const Volume& v, u32 ino_num, InodeInfo* out)
{
    Ext4Guard guard;
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (out == nullptr || ino_num == 0 || ino_num > v.inode_count)
        return Err{ErrorCode::NotFound};
    if (v.inode_size == 0 || v.inode_size > sizeof(g_inode_scratch) || v.inodes_per_group == 0 || v.block_size == 0 ||
        v.block_size > sizeof(g_block_scratch))
        return Err{ErrorCode::InvalidArgument};

    const u32 sector_size = drivers::storage::BlockDeviceSectorSize(v.block_handle);
    if (sector_size == 0 || (v.block_size % sector_size) != 0)
        return Err{ErrorCode::InvalidArgument};

    const u32 group = (ino_num - 1) / v.inodes_per_group;
    const u32 index_in_group = (ino_num - 1) % v.inodes_per_group;

    // Locate the group's inode-table block. Group 0 is cached; any
    // other group reads its 32-byte or 64-byte descriptor from the
    // single- or multi-block GDT via ReadGroupDesc.
    u64 inode_table_block = 0;
    if (group == 0)
    {
        if (!v.group0_valid)
            return Err{ErrorCode::BadState};
        inode_table_block = v.group0.inode_table_block;
    }
    else
    {
        GroupDesc gd{};
        if (!ReadGroupDesc(v, sector_size, group, &gd))
            return Err{ErrorCode::IoError};
        inode_table_block = gd.inode_table_block;
    }

    u64 byte_offset_in_table = 0;
    if (MulOverflowU64(u64(index_in_group), u64(v.inode_size), &byte_offset_in_table))
        return Err{ErrorCode::InvalidArgument};
    const u64 block_within_table = byte_offset_in_table / v.block_size;
    const u32 offset_in_block = u32(byte_offset_in_table % v.block_size);

    u64 table_block_phys = 0;
    u64 lba = 0;
    if (AddOverflowU64(inode_table_block, block_within_table, &table_block_phys) ||
        !BlockToLba(v, table_block_phys, sector_size, &lba))
        return Err{ErrorCode::InvalidArgument};
    if (!ReadIntoBlockScratch(v.block_handle, lba, sector_size, v.block_size))
        return Err{ErrorCode::IoError};

    const u8* ino_ptr = nullptr;
    u32 ino_avail = 0;
    if (u64(offset_in_block) + v.inode_size <= v.block_size)
    {
        ino_ptr = g_block_scratch + offset_in_block;
        ino_avail = v.block_size - offset_in_block;
    }
    else
    {
        // Inode record straddles a block boundary: stitch the tail of
        // `table_block_phys` with the head of `table_block_phys + 1`.
        const u32 first_part = v.block_size - offset_in_block;
        const u32 second_part = v.inode_size - first_part;
        for (u32 i = 0; i < first_part; ++i)
            g_inode_scratch[i] = g_block_scratch[offset_in_block + i];
        u64 next_block = 0;
        u64 next_lba = 0;
        if (AddOverflowU64(table_block_phys, 1, &next_block) || !BlockToLba(v, next_block, sector_size, &next_lba))
            return Err{ErrorCode::InvalidArgument};
        if (!ReadIntoBlockScratch(v.block_handle, next_lba, sector_size, v.block_size))
            return Err{ErrorCode::IoError};
        for (u32 i = 0; i < second_part; ++i)
            g_inode_scratch[first_part + i] = g_block_scratch[i];
        ino_ptr = g_inode_scratch;
        ino_avail = v.inode_size;
    }

    DuetosExt4Inode ino{};
    if (!duetos::fs::ext4_rust::duetos_ext4_parse_inode(ino_ptr, ino_avail, v.inode_size, v.feature_ro_compat, &ino))
        return Err{ErrorCode::BadState};
    CopyInode(ino, *out);
    return {};
}

::duetos::core::Result<void> Ext4FindInRoot(const Volume& v, const char* name, Ext4DirEntry* out)
{
    Ext4Guard guard;
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (name == nullptr || out == nullptr)
        return Err{ErrorCode::InvalidArgument};
    for (u32 i = 0; i < v.root_dir_entry_count; ++i)
    {
        const Ext4DirEntry& e = v.root_dir_entries[i];
        if (StrEq(e.name, name))
        {
            *out = e;
            return {};
        }
    }
    if (v.root_inode_valid)
        return Ext4FindInDir(v, v.root_inode, name, out);
    return Err{ErrorCode::NotFound};
}

// Find `name` among the linux_dirent records in one directory data
// block. Returns true + fills *out (inode + file_type + NUL-terminated
// name) on the first match. Mirrors ParseDirBlock's record walk but
// matches a single name rather than collecting the whole block, so it
// needs no caller-side entry array on the stack.
static bool FindDirentInBlock(const u8* block, u32 block_size, const char* name, Ext4DirEntry* out)
{
    u32 off = 0;
    while (off + 8 <= block_size)
    {
        DuetosExt4DirEntry rec{};
        const u32 consumed = duetos::fs::ext4_rust::duetos_ext4_parse_dirent(block, block_size, off, &rec);
        if (consumed == 0)
            break;
        if (rec.ok != 0 && rec.inode != 0 &&
            Ext4DirentNameMatchable(block + rec.name_offset, rec.name_len, static_cast<u32>(sizeof(out->name))))
        {
            char nm[sizeof(out->name)];
            const u32 copy = u32(rec.name_len);
            for (u32 i = 0; i < copy; ++i)
                nm[i] = char(block[rec.name_offset + i]);
            nm[copy] = '\0';
            if (StrEq(nm, name))
            {
                out->inode = rec.inode;
                out->file_type = rec.file_type;
                for (u32 i = 0; i <= copy; ++i)
                    out->name[i] = nm[i];
                return true;
            }
        }
        off += consumed;
    }
    return false;
}

// Attempt an htree (`EXT4_INDEX_FL`) `dx_root` / `dx_node` B-tree lookup
// in directory `dir`. Returns:
//   1 = found (`*out` populated)
//   0 = valid htree confirmed `name` is absent (no linear scan needed)
//  -1 = malformed / unsupported htree (caller falls back to linear scan)
static i32 FindInHtreeDir(const Volume& v, const InodeInfo& dir, const char* name, Ext4DirEntry* out)
{
    const u32 bs = v.block_size;
    if (bs < 64 || bs > sizeof(g_dx_scratch) || dir.size_bytes < bs)
        return -1;

    // Logical block 0 carries `.` (12 bytes), `..` (rec_len = bs - 12),
    // and `dx_root_info` at offset 0x18 inside `..`'s slack space.
    u64 got = 0;
    if (!Ext4ReadFile(v, dir, 0, g_dx_scratch, bs, &got) || got < bs)
        return -1;

    // Handle "." and ".." directly from block 0.
    if (StrEq(name, ".") || StrEq(name, ".."))
        return FindDirentInBlock(g_dx_scratch, bs, name, out) ? 1 : 0;

    // Validate `.` (offset 0, rec_len 12) and `..` (offset 12, rec_len bs - 12).
    if (LoadLe16(g_dx_scratch + 4) != 12u || LoadLe16(g_dx_scratch + 16) != u16(bs - 12u))
        return -1;

    // dx_root_info @ +0x18 (8 bytes):
    //   +0x18 reserved_zero (u32 == 0)
    //   +0x1C hash_version (u8)
    //   +0x1D info_length (u8 == 8)
    //   +0x1E indirect_levels (u8 <= 2)
    //   +0x1F unused_flags (u8)
    if (LoadLe32(g_dx_scratch + 0x18) != 0)
        return -1;
    const u8 hash_ver = g_dx_scratch[0x1C];
    const u8 info_len = g_dx_scratch[0x1D];
    const u8 indirect_levels = g_dx_scratch[0x1E];
    if (info_len != 8 || indirect_levels > 2)
        return -1;

    u32 target_hash = 0;
    if (!ComputeExt4DxHash(hash_ver, v.hash_seed, name, &target_hash))
        return -1;

    // dx_countlimit + entries start at 0x18 + info_len (0x20 for root,
    // 0x08 for interior dx_node blocks). Entry 0 holds {limit(u16),
    // count(u16), block(u32)}; entries 1..count-1 hold {hash(u32), block(u32)}.
    u32 entries_off = 0x18u + u32(info_len);
    for (u8 level = 0; level <= indirect_levels; ++level)
    {
        if (entries_off + 8u > bs)
            return -1;
        const u16 limit = LoadLe16(g_dx_scratch + entries_off + 0);
        const u16 count = LoadLe16(g_dx_scratch + entries_off + 2);
        const u32 max_entries = (bs - entries_off) / 8u;
        if (count == 0 || count > limit || u32(limit) > max_entries)
            return -1;

        // Pick the last entry i in [0, count) whose hash <= target_hash
        // (entry 0 implicitly covers hash 0).
        u32 chosen = 0;
        for (u32 i = 1; i < count; ++i)
        {
            const u32 h = LoadLe32(g_dx_scratch + entries_off + i * 8u);
            if ((h & ~1u) <= target_hash)
                chosen = i;
            else
                break;
        }

        if (level < indirect_levels)
        {
            const u32 child_blk = LoadLe32(g_dx_scratch + entries_off + chosen * 8u + 4u) & 0x00FFFFFFu;
            const u64 child_off = u64(child_blk) * u64(bs);
            if (child_blk == 0 || child_off >= dir.size_bytes)
                return -1;
            got = 0;
            if (!Ext4ReadFile(v, dir, child_off, g_dx_scratch, bs, &got) || got < bs)
                return -1;
            // Interior dx_node starts with fake dirent {inode=0, rec_len=bs}.
            if (LoadLe32(g_dx_scratch + 0) != 0 || LoadLe16(g_dx_scratch + 4) != u16(bs))
                return -1;
            entries_off = 8u;
            continue;
        }

        // Leaf level: scan chosen leaf block and any hash-collision
        // continuation leaves (where the next dx_entry has hash bit 0 set).
        constexpr u32 kMaxHtreeLeafProbes = 32;
        for (u32 probe = 0; probe < kMaxHtreeLeafProbes && chosen + probe < count; ++probe)
        {
            if (probe > 0)
            {
                const u32 next_h = LoadLe32(g_dx_scratch + entries_off + (chosen + probe) * 8u);
                if ((next_h & 1u) == 0)
                    break;
            }
            const u32 leaf_blk = LoadLe32(g_dx_scratch + entries_off + (chosen + probe) * 8u + 4u) & 0x00FFFFFFu;
            const u64 leaf_off = u64(leaf_blk) * u64(bs);
            if (leaf_blk == 0 || leaf_off >= dir.size_bytes)
                return -1;
            u64 leaf_got = 0;
            if (!Ext4ReadFile(v, dir, leaf_off, g_dir_scratch, bs, &leaf_got) || leaf_got == 0)
                return -1;
            if (FindDirentInBlock(g_dir_scratch, u32(leaf_got), name, out))
                return 1;
        }
        return 0;
    }
    return -1;
}

::duetos::core::Result<void> Ext4FindInDir(const Volume& v, const InodeInfo& dir, const char* name, Ext4DirEntry* out)
{
    Ext4Guard guard;
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (name == nullptr || out == nullptr)
        return Err{ErrorCode::InvalidArgument};
    if (v.block_size == 0 || v.block_size > sizeof(g_block_scratch))
        return Err{ErrorCode::InvalidArgument};

    if ((dir.flags & kInodeFlagIndex) != 0)
    {
        const i32 htree_rc = FindInHtreeDir(v, dir, name, out);
        if (htree_rc > 0)
            return {};
        if (htree_rc == 0)
            return Err{ErrorCode::NotFound};
        // Unsupported hash version or malformed dx_root: fall through to linear scan.
    }

    // Stream the directory's data a block at a time through Ext4ReadFile
    // (supports both extent-mapped and classic indirect directories).
    // ext4 dir records never straddle a block boundary, and interior
    // dx_node blocks carry a fake inode=0 placeholder that is skipped.
    const u32 bs = v.block_size;
    constexpr u32 kMaxDirBlocks = 4096; // 4096 * up-to-4 KiB = 16 MiB dir
    u64 off = 0;
    for (u32 blk = 0; blk < kMaxDirBlocks && off < dir.size_bytes; ++blk)
    {
        u64 got = 0;
        if (!Ext4ReadFile(v, dir, off, g_dir_scratch, bs, &got) || got == 0)
            break;
        if (FindDirentInBlock(g_dir_scratch, u32(got), name, out))
            return {};
        off += bs;
    }
    return Err{ErrorCode::NotFound};
}

::duetos::core::Result<void> Ext4ReadFile(const Volume& v, const InodeInfo& inode, u64 offset, void* buf, u64 len,
                                          u64* out_read)
{
    Ext4Guard guard;
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (buf == nullptr || out_read == nullptr)
        return Err{ErrorCode::InvalidArgument};
    *out_read = 0;
    if (v.block_size == 0 || v.block_size > sizeof(g_block_scratch))
        return Err{ErrorCode::InvalidArgument};

    const u32 sector_size = drivers::storage::BlockDeviceSectorSize(v.block_handle);
    if (sector_size == 0 || (v.block_size % sector_size) != 0)
        return Err{ErrorCode::InvalidArgument};
    const u32 count_per_block = v.block_size / sector_size;

    if (offset >= inode.size_bytes || len == 0)
        return {}; // EOF or zero-length read.
    u64 remaining = inode.size_bytes - offset;
    if (len < remaining)
        remaining = len;

    auto* dst = static_cast<u8*>(buf);
    u64 produced = 0;
    while (produced < remaining)
    {
        const u64 file_pos = offset + produced;
        const u64 logical64 = file_pos / v.block_size;
        if (logical64 > 0xFFFFFFFFull)
            return Err{ErrorCode::InvalidArgument};
        const u32 logical = u32(logical64);
        const u32 in_block = u32(file_pos % v.block_size);

        u64 phys = 0;
        if (!MapLogicalBlock(v, inode, logical, sector_size, phys))
        {
            // Hole, unwritten extent, or unmapped logical block: ext4 reads as zeroes.
            const u32 chunk_max = v.block_size - in_block;
            u64 chunk = remaining - produced;
            if (chunk > chunk_max)
                chunk = chunk_max;
            for (u64 i = 0; i < chunk; ++i)
                dst[produced + i] = 0;
            produced += chunk;
            continue;
        }
        u64 lba = 0;
        if (!BlockToLba(v, phys, sector_size, &lba))
            return Err{ErrorCode::IoError};
        if (drivers::storage::BlockDeviceRead(v.block_handle, lba, count_per_block, g_block_scratch) < 0)
            return Err{ErrorCode::IoError};

        const u32 chunk_max = v.block_size - in_block;
        u64 chunk = remaining - produced;
        if (chunk > chunk_max)
            chunk = chunk_max;
        for (u64 i = 0; i < chunk; ++i)
            dst[produced + i] = g_block_scratch[in_block + i];
        produced += chunk;
    }
    *out_read = produced;
    return {};
}

::duetos::core::Result<void> Ext4ReadSymlink(const Volume& v, const InodeInfo& inode, char* out, u64 cap, u64* out_len)
{
    Ext4Guard guard;
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (out == nullptr || out_len == nullptr || cap == 0)
        return Err{ErrorCode::InvalidArgument};
    *out_len = 0;
    out[0] = '\0';
    if ((inode.mode & kInodeModeMask) != kInodeModeSymlink)
        return Err{ErrorCode::InvalidArgument};
    if (inode.size_bytes == 0 || inode.size_bytes >= cap)
        return Err{ErrorCode::InvalidArgument};

    // Fast symlink: stored inline in the 60-byte i_block area when no
    // external data blocks are allocated.
    if (inode.blocks_lo == 0 && inode.size_bytes <= sizeof(inode.i_block))
    {
        for (u64 i = 0; i < inode.size_bytes; ++i)
        {
            if (inode.i_block[i] == 0)
            {
                out[0] = '\0';
                return Err{ErrorCode::Corrupt};
            }
            out[i] = char(inode.i_block[i]);
        }
        out[inode.size_bytes] = '\0';
        *out_len = inode.size_bytes;
        return {};
    }

    u64 got = 0;
    RESULT_TRY(Ext4ReadFile(v, inode, 0, out, inode.size_bytes, &got));
    if (got != inode.size_bytes)
    {
        out[0] = '\0';
        return Err{ErrorCode::Corrupt};
    }
    for (u64 i = 0; i < got; ++i)
    {
        if (out[i] == '\0')
        {
            out[0] = '\0';
            return Err{ErrorCode::Corrupt};
        }
    }
    out[got] = '\0';
    *out_len = got;
    return {};
}

void Ext4ResetRegistry()
{
    Ext4Guard guard;
    g_volume_count = 0;
    ByteZero(g_volumes, sizeof(g_volumes));
}

void Ext4ScanAll()
{
    KLOG_TRACE_SCOPE("fs/ext4", "Ext4ScanAll");
    const u32 n = drivers::storage::BlockDeviceCount();
    for (u32 i = 0; i < n; ++i)
    {
        auto r = Ext4Probe(i);
        if (!r && r.error() != ::duetos::core::ErrorCode::NotFound)
        {
            arch::SerialWrite("[ext4] handle=");
            arch::SerialWriteHex(i);
            arch::SerialWrite(" probe error=");
            arch::SerialWrite(::duetos::core::ErrorCodeName(r.error()));
            arch::SerialWrite("\n");
        }
    }
    core::LogWithValue(core::LogLevel::Info, "fs/ext4", "ext4 volumes found", g_volume_count);
}

} // namespace duetos::fs::ext4
