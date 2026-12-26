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
#include "util/compiler.h"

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

// Every transfer of a volume names the device generation it was probed on: a
// block handle is a slot number, and after a hot swap it names another disk.
i32 VolRead(const Volume& v, u64 lba, u32 count, void* buf)
{
    return drivers::storage::BlockDeviceReadForGeneration(v.block_handle, v.block_generation, lba, count, buf);
}

i32 VolWrite(const Volume& v, u64 lba, u32 count, const void* buf)
{
    return drivers::storage::BlockDeviceWriteForGeneration(v.block_handle, v.block_generation, lba, count, buf);
}

i32 VolFlush(const Volume& v)
{
    return drivers::storage::BlockDeviceFlushForGeneration(v.block_handle, v.block_generation);
}

using duetos::fs::ext4_rust::DuetosExt4DirEntry;
using duetos::fs::ext4_rust::DuetosExt4DxEntry;
using duetos::fs::ext4_rust::DuetosExt4DxNode;
using duetos::fs::ext4_rust::DuetosExt4DxRoot;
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

// Dedicated write-path `.bss` DMA staging buffers (protected by Ext4Guard).
// Hardware DMA backends require direct-map/static buffers, never stack buffers.
alignas(16) constinit u8 g_w_block_scratch[4096] = {};
alignas(16) constinit u8 g_w_dir_undo_scratch[4096] = {};
alignas(16) constinit u8 g_w_bitmap_scratch[4096] = {};
alignas(16) constinit u8 g_w_gdt_scratch[4096] = {};
alignas(16) constinit u8 g_w_inode_scratch[4096] = {};
alignas(16) constinit u8 g_w_sb_scratch[4096] = {};
alignas(16) constinit u8 g_w_zero_block[4096] = {};
constexpr u32 kMaxAllocRollbackBlocks = 256u;
constinit u64 g_w_alloc_rollback[kMaxAllocRollbackBlocks] = {};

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
constexpr u16 kExtentHeaderMagic = 0xF30Au;
constexpr u16 kExtentMaxInitializedLen = 32768;

inline u16 LoadLe16(const u8* p)
{
    return u16(u16(p[0]) | (u16(p[1]) << 8));
}

inline u32 LoadLe32(const u8* p)
{
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}

inline void StoreLe16(u8* p, u16 val)
{
    p[0] = static_cast<u8>(val & 0xFFu);
    p[1] = static_cast<u8>((val >> 8) & 0xFFu);
}

inline void StoreLe32(u8* p, u32 val)
{
    p[0] = static_cast<u8>(val & 0xFFu);
    p[1] = static_cast<u8>((val >> 8) & 0xFFu);
    p[2] = static_cast<u8>((val >> 16) & 0xFFu);
    p[3] = static_cast<u8>((val >> 24) & 0xFFu);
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
    if (count == 0 || VolRead(v, gdt_lba, count, g_block_scratch) < 0)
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

bool ReadIntoBlockScratch(const Volume& v, u64 lba, u32 sector_size, u64 bytes)
{
    if (sector_size == 0 || bytes == 0 || bytes > sizeof(g_block_scratch))
        return false;
    const u32 count = u32(bytes / sector_size);
    if (count == 0 || (bytes % sector_size) != 0)
        return false;
    return VolRead(v, lba, count, g_block_scratch) >= 0;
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
        if (rec.ok != 0 && rec.inode != 0 &&
            Ext4DirentNameMatchable(block + rec.name_offset, rec.name_len,
                                    static_cast<u32>(sizeof(out_entries[0].name))))
        {
            Ext4DirEntry& e = out_entries[produced++];
            e.inode = rec.inode;
            e.file_type = rec.file_type;
            const u32 copy = u32(rec.name_len);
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
            if (!ReadIntoBlockScratch(v, lba, sector_size, v.block_size))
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
        if (VolRead(v, lba, count_per_block, g_extent_node_scratch) < 0)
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
        arch::SerialWriteUntrusted(e.name); // whoever wrote the disk chose it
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
    // Sampled first: if the device is swapped before a read below, it fails.
    const u32 generation = drivers::storage::BlockDeviceGeneration(block_handle);
    if (generation == 0u)
        return Err{ErrorCode::NotFound};
    const u32 sector_size = drivers::storage::BlockDeviceSectorSize(block_handle);
    u32 sector_count = 0;
    if (!ValidateExt4ProbeSectorSize(sector_size, static_cast<u32>(sizeof(g_scratch)), &sector_count))
        return Err{ErrorCode::NotFound};
    const i32 rc = drivers::storage::BlockDeviceReadForGeneration(block_handle, generation, 0, sector_count, g_scratch);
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
    v.block_generation = generation;
    v.block_size = block_size;
    v.block_count = (u64(sb.blocks_count_hi) << 32) | u64(sb.blocks_count_lo);
    v.inode_count = sb.inodes_count;
    v.first_data_block = sb.first_data_block;
    v.blocks_per_group = sb.blocks_per_group;
    v.inodes_per_group = sb.inodes_per_group;
    v.rev_level = sb.rev_level;
    v.state = sb.state;
    v.free_blocks_count = sb.free_blocks_count_lo;
    v.free_inodes_count = sb.free_inodes_count;
    v.feature_compat = sb.feature_compat;
    v.feature_incompat = sb.feature_incompat;
    v.feature_ro_compat = sb.feature_ro_compat;
    v.inode_size = sb.inode_size;
    v.desc_size = sb.desc_size;
    for (u32 i = 0; i < 4; ++i)
        v.hash_seed[i] = sb.hash_seed[i];
    for (u32 i = 0; i < 16; ++i)
        v.uuid[i] = sb.uuid[i];
    for (u32 i = 0; i < 16; ++i)
        v.label[i] = char(sb.volume_name[i]);
    v.label[16] = '\0';
    v.read_only = true;

    const u32 idx = g_volume_count++;

    const char* variant = ClassifyExt(v.feature_incompat, v.feature_compat);
    arch::SerialWrite("[ext4] probe OK handle=");
    arch::SerialWriteHex(block_handle);
    arch::SerialWrite(" variant=");
    arch::SerialWrite(variant);
    arch::SerialWrite(" block_size=");
    arch::SerialWriteHex(v.block_size);
    arch::SerialWrite(" label=\"");
    arch::SerialWriteUntrusted(v.label);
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
    v.read_only = !Ext4IsWritable(v);
    if (!v.read_only)
    {
        const u64 total_sectors = drivers::storage::BlockDeviceSectorCount(v.block_handle);
        if (total_sectors != 0)
            (void)drivers::storage::BlockOwnedRegionAddForGeneration(v.block_handle, v.block_generation, 0,
                                                                     total_sectors, "ext4-owned");
    }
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

Volume* Ext4VolumeByIndexMutable(u32 index)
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

Volume* Ext4VolumeByHandleMutable(u32 block_handle)
{
    for (u32 i = 0; i < g_volume_count; ++i)
    {
        if (g_volumes[i].block_handle == block_handle)
            return &g_volumes[i];
    }
    return nullptr;
}

bool Ext4HasDuetosOwnership(const Volume& v)
{
    return Ext4OwnershipMarkerMatches(v.uuid, v.label);
}

bool Ext4IsWritable(const Volume& v)
{
    if (!v.group0_valid || !v.root_inode_valid)
        return false;
    if (!drivers::storage::BlockDeviceIsWritable(v.block_handle))
        return false;
    if (!Ext4HasDuetosOwnership(v))
        return false;
    if (!Ext4WriteFeaturesAllowed(v.feature_compat, v.feature_incompat, v.feature_ro_compat, v.state, v.desc_size))
        return false;
    const u32 sector_size = drivers::storage::BlockDeviceSectorSize(v.block_handle);
    if (!ValidateExt4BlockGeometry(v.block_size, sector_size, v.inode_size, static_cast<u32>(sizeof(g_block_scratch))))
        return false;
    const u64 device_blocks =
        drivers::storage::BlockDeviceSectorCount(v.block_handle) / static_cast<u64>(v.block_size / sector_size);
    return ValidateExt4GroupGeometry(v.block_size, v.blocks_per_group, v.inodes_per_group, v.first_data_block,
                                     v.block_count, device_blocks);
}

bool Ext4MarkVolumeDuetosOwned(u8* sb_1024, u32 len, const char* label)
{
    if (sb_1024 == nullptr || len < 1024u)
        return false;
    if (LoadLe16(sb_1024 + 0x38) != kSuperblockMagic)
        return false;
    for (u32 i = 0; i < 8u; ++i)
        sb_1024[0x68u + i] = kDuetosExt4UuidPrefix[i];
    if (label != nullptr)
    {
        for (u32 i = 0; i < 16u; ++i)
            sb_1024[0x78u + i] = 0u;
        for (u32 i = 0; i < 16u && label[i] != '\0'; ++i)
            sb_1024[0x78u + i] = static_cast<u8>(label[i]);
    }
    return true;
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

// Outcome of translating a file-logical block to a physical block. A hole
// (no extent / pointer covers the block, or an unwritten extent) reads as
// zeroes; an Error (device read failure, corrupt tree, out-of-range block)
// must surface as an error - reading it as a hole would hand the caller
// zero-filled "data" for a block whose real contents were never read.
enum class MapResult : u8
{
    Mapped,
    Hole,
    Error,
};

// Scan a single extent-tree node's leaf records (`buf`/`buf_len`,
// `entries` records) for the one covering `logical`. Sets `phys` on
// Mapped; Hole for no covering extent or an unwritten preallocated
// extent (> 32768 blocks); Error for a record that fails to parse or a
// physical block that overflows. Shared by the depth-0 and depth>0
// paths of MapLogicalBlockExtent.
MapResult ScanLeafForLogical(const u8* buf, u32 buf_len, u16 entries, u32 logical, u64& phys)
{
    for (u16 ei = 0; ei < entries; ++ei)
    {
        DuetosExt4Extent ext{};
        if (!duetos::fs::ext4_rust::duetos_ext4_parse_extent_leaf(buf, buf_len, ei, &ext))
            return MapResult::Error;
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
                return MapResult::Hole; // unwritten extent reads as zeroes
            u64 target = 0;
            if (AddOverflowU64(ext.physical_block, u64(logical) - ext_start, &target))
                return MapResult::Error;
            phys = target;
            return MapResult::Mapped;
        }
    }
    return MapResult::Hole;
}

// Cap on extent-tree depth descended per lookup. ext4 trees are at
// most 5 levels deep in practice; 16 is a generous bound that defends
// against a corrupt tree spinning the descend loop.
constexpr u32 kMaxExtentDepth = 16;
// Directory blocks a lookup, a listing or an insert reads: 16 MiB at 4 KiB.
constexpr u32 kMaxDirBlocks = 4096;

// Translate a file-logical block index to its physical FS block by
// descending the inode's extent tree (depth 0 inline, or depth>0 via
// interior index nodes read into g_extent_node_scratch). Enforces
// strictly decreasing depth per level to defeat cycles. A failed node
// read or a malformed node is an Error, never a Hole.
MapResult MapLogicalBlockExtent(const Volume& v, const InodeInfo& inode, u32 logical, u32 sector_size, u64& phys)
{
    using namespace duetos::fs::ext4_rust;
    DuetosExt4ExtentHeader hdr{};
    if (!duetos_ext4_parse_extent_header(inode.i_block, 60, &hdr))
        return MapResult::Error;

    constexpr u16 kInlineMaxRecords = 4;
    if (hdr.depth == 0)
    {
        const u16 count = hdr.entries < kInlineMaxRecords ? hdr.entries : kInlineMaxRecords;
        return ScanLeafForLogical(inode.i_block, 60, count, logical, phys);
    }

    if (sector_size == 0 || v.block_size < 12 || v.block_size > sizeof(g_extent_node_scratch) ||
        (v.block_size % sector_size) != 0)
        return MapResult::Error;
    const u32 count_per_block = v.block_size / sector_size;
    if (count_per_block == 0)
        return MapResult::Error;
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
                return MapResult::Error;
            if (idx.logical_block <= logical && (!have_child || idx.logical_block >= best_key))
            {
                have_child = true;
                best_key = idx.logical_block;
                child_block = idx.leaf_block;
            }
        }
        if (!have_child)
            return MapResult::Hole; // logical is below the first index key.

        u64 lba = 0;
        if (!BlockToLba(v, child_block, sector_size, &lba))
            return MapResult::Error;
        if (VolRead(v, lba, count_per_block, g_extent_node_scratch) < 0)
        {
            KLOG_DEBUG_V("fs/ext4", "extent node read failed at block", child_block);
            return MapResult::Error;
        }

        DuetosExt4ExtentHeader nhdr{};
        // Bound header decode strictly to v.block_size and require strictly decreasing depth.
        if (!duetos_ext4_parse_extent_header(g_extent_node_scratch, v.block_size, &nhdr) || nhdr.depth >= cur_depth)
            return MapResult::Error;
        cur_buf = g_extent_node_scratch;
        cur_len = v.block_size;
        cur_entries = nhdr.entries < max_records_per_node ? nhdr.entries : max_records_per_node;
        cur_depth = nhdr.depth;
    }

    if (cur_depth != 0)
        return MapResult::Error; // exceeded kMaxExtentDepth without reaching a leaf.
    return ScanLeafForLogical(cur_buf, cur_len, cur_entries, logical, phys);
}

// Read one 32-bit indirect block pointer at `index` inside indirect
// block `ind_block`, using `g_extent_node_scratch`. Hole for an absent
// indirect block (0) or a zero pointer; Error for bad geometry, an
// out-of-range block, or an I/O failure.
MapResult ReadIndirectPointer(const Volume& v, u32 sector_size, u64 ind_block, u64 index, u64* out_block)
{
    if (ind_block == 0)
        return MapResult::Hole;
    if (v.block_size < 4 || v.block_size > sizeof(g_extent_node_scratch) || sector_size == 0 ||
        (v.block_size % sector_size) != 0)
        return MapResult::Error;
    const u32 ptrs = v.block_size / 4;
    if (index >= ptrs)
        return MapResult::Error;
    u64 lba = 0;
    if (!BlockToLba(v, ind_block, sector_size, &lba))
        return MapResult::Error;
    const u32 count_per_block = v.block_size / sector_size;
    if (VolRead(v, lba, count_per_block, g_extent_node_scratch) < 0)
    {
        KLOG_DEBUG_V("fs/ext4", "indirect block read failed at block", ind_block);
        return MapResult::Error;
    }
    const u32 next = LoadLe32(g_extent_node_scratch + u32(index) * 4u);
    if (next == 0)
        return MapResult::Hole;
    *out_block = u64(next);
    return MapResult::Mapped;
}

// Translate a file-logical block index to its physical FS block using
// classic ext2/ext3 direct (0..11) + single/double/triple indirect
// block pointers in `inode.i_block[0..60]`.
MapResult MapLogicalBlockClassic(const Volume& v, const InodeInfo& inode, u32 logical, u32 sector_size, u64& phys)
{
    if (v.block_size < 4 || v.block_size > sizeof(g_extent_node_scratch))
        return MapResult::Error;
    const u64 p = u64(v.block_size / 4);
    const u64 p2 = p * p;

    if (logical < 12)
    {
        const u32 blk = LoadLe32(inode.i_block + logical * 4u);
        if (blk == 0)
            return MapResult::Hole;
        phys = u64(blk);
        return MapResult::Mapped;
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
        const MapResult r1 = ReadIndirectPointer(v, sector_size, dbl, idx / p, &l1);
        if (r1 != MapResult::Mapped)
            return r1;
        return ReadIndirectPointer(v, sector_size, l1, idx % p, &phys);
    }

    idx -= p2;
    u64 p3 = 0;
    if (MulOverflowU64(p2, p, &p3) || idx >= p3)
        return MapResult::Error; // beyond the triple-indirect range: no ext2/3 file reaches it.
    const u64 tri = u64(LoadLe32(inode.i_block + 14u * 4u));
    u64 l1 = 0;
    u64 l2 = 0;
    const MapResult r1 = ReadIndirectPointer(v, sector_size, tri, idx / p2, &l1);
    if (r1 != MapResult::Mapped)
        return r1;
    const u64 rem = idx % p2;
    const MapResult r2 = ReadIndirectPointer(v, sector_size, l1, rem / p, &l2);
    if (r2 != MapResult::Mapped)
        return r2;
    return ReadIndirectPointer(v, sector_size, l2, rem % p, &phys);
}

MapResult MapLogicalBlock(const Volume& v, const InodeInfo& inode, u32 logical, u32 sector_size, u64& phys)
{
    if (inode.uses_extents)
        return MapLogicalBlockExtent(v, inode, logical, sector_size, phys);
    return MapLogicalBlockClassic(v, inode, logical, sector_size, phys);
}

// ---------------------------------------------------------------------------
// ext4 htree (`EXT4_INDEX_FL`) directory hash functions (Legacy, Half-MD4,
// TEA — signed and unsigned char variants, matching Linux `fs/ext4/hash.c`).
// ---------------------------------------------------------------------------

DUETOS_NO_SANITIZE_WRAP inline u32 Rotl32(u32 x, u32 n)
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

DUETOS_NO_SANITIZE_WRAP void TeaTransform(u32 buf[4], const u32 in[4])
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
    if (!ReadIntoBlockScratch(v, lba, sector_size, v.block_size))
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
        if (!ReadIntoBlockScratch(v, next_lba, sector_size, v.block_size))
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
    // i_generation is not part of the parsed subset; read it directly (every
    // inode record is >= 128 bytes, so 0x64..0x67 is always present).
    out->generation = (ino_avail >= 0x68u && v.inode_size >= 0x68u) ? LoadLe32(ino_ptr + 0x64u) : 0u;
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
// in directory `dir`. Supports depth 0 (`dx_root`) and depth 1/2 (`dx_node`),
// Legacy / Half-MD4 / TEA (signed & unsigned) hashes, and collision
// continuation chains (`hash & 1`) across both leaf blocks and interior
// `dx_node` sibling boundaries.
// Returns:
//   1 = found (`*out` populated)
//   0 = valid htree confirmed `name` is absent (no linear scan needed)
//  -1 = malformed / unsupported / capped htree (caller falls back to linear scan)
static i32 FindInHtreeDir(const Volume& v, const InodeInfo& dir, const char* name, Ext4DirEntry* out)
{
    using namespace duetos::fs::ext4_rust;
    const u32 bs = v.block_size;
    if (bs < 64u || bs > sizeof(g_dx_scratch) || dir.size_bytes < bs)
        return -1;

    // Logical block 0 carries `.` (12 bytes), `..` (rec_len = bs - 12),
    // and `dx_root_info` at offset 0x18 inside `..`'s slack space.
    u64 got = 0;
    if (!Ext4ReadFile(v, dir, 0, g_dx_scratch, bs, &got) || got < bs)
        return -1;

    // Handle "." and ".." directly from block 0.
    if (StrEq(name, ".") || StrEq(name, ".."))
        return FindDirentInBlock(g_dx_scratch, bs, name, out) ? 1 : 0;

    DuetosExt4DxRoot dx_root{};
    if (!duetos_ext4_parse_dx_root(g_dx_scratch, bs, bs, &dx_root))
        return -1;

    u32 target_hash = 0;
    if (!ComputeExt4DxHash(dx_root.hash_version, v.hash_seed, name, &target_hash))
        return -1;

    struct DxFrame
    {
        u32 logical_block;
        u32 entries_off;
        u16 count;
        u16 chosen;
    };
    DxFrame frames[3] = {};
    const u8 indirect_levels = dx_root.indirect_levels; // <= 2 validated by Rust parser
    frames[0] = DxFrame{0u, dx_root.entries_offset, dx_root.count, 0u};

    auto pick_entry = [&](u32 entries_off, u16 count, u16* out_chosen) -> bool
    {
        u16 chosen = 0u;
        for (u16 i = 1u; i < count; ++i)
        {
            DuetosExt4DxEntry ent{};
            if (!duetos_ext4_parse_dx_entry(g_dx_scratch, bs, entries_off, i, &ent))
                return false;
            // Compare raw 32-bit `ent.hash <= target_hash` (WITHOUT masking bit 0).
            // Because `target_hash` always has bit 0 == 0, any collision-continuation
            // entry with `ent.hash == (target_hash | 1)` is strictly greater than
            // `target_hash`, so `chosen` always lands on the FIRST block of a
            // collision chain and never skips it.
            if (ent.hash <= target_hash)
                chosen = i;
            else
                break;
        }
        *out_chosen = chosen;
        return true;
    };

    // Descend from dx_root (level 0) through interior dx_nodes to leaf parent.
    u32 loaded_dx_blk = 0u;
    for (u8 level = 0u; level <= indirect_levels; ++level)
    {
        u16 chosen = 0u;
        if (!pick_entry(frames[level].entries_off, frames[level].count, &chosen))
            return -1;
        frames[level].chosen = chosen;

        if (level < indirect_levels)
        {
            DuetosExt4DxEntry child_ent{};
            if (!duetos_ext4_parse_dx_entry(g_dx_scratch, bs, frames[level].entries_off, chosen, &child_ent))
                return -1;
            const u32 child_blk = child_ent.block;
            const u64 child_off = static_cast<u64>(child_blk) * static_cast<u64>(bs);
            if (child_blk == 0u || child_off >= dir.size_bytes)
                return -1;
            got = 0;
            if (!Ext4ReadFile(v, dir, child_off, g_dx_scratch, bs, &got) || got < bs)
                return -1;
            loaded_dx_blk = child_blk;
            DuetosExt4DxNode dx_node{};
            if (!duetos_ext4_parse_dx_node(g_dx_scratch, bs, bs, &dx_node))
                return -1;
            frames[level + 1u] = DxFrame{child_blk, dx_node.entries_offset, dx_node.count, 0u};
        }
    }

    // Probe the chosen leaf and any hash-collision continuation leaves
    // (`(next_hash & 1u) != 0`), stepping across interior dx_node boundaries
    // when a collision spans multiple index nodes.
    constexpr u32 kMaxHtreeLeafProbes = 32u;
    for (u32 probe = 0u; probe < kMaxHtreeLeafProbes; ++probe)
    {
        const DxFrame& leaf_frame = frames[indirect_levels];
        if (loaded_dx_blk != leaf_frame.logical_block)
        {
            const u64 frame_off = static_cast<u64>(leaf_frame.logical_block) * static_cast<u64>(bs);
            got = 0;
            if (!Ext4ReadFile(v, dir, frame_off, g_dx_scratch, bs, &got) || got < bs)
                return -1;
            loaded_dx_blk = leaf_frame.logical_block;
        }
        DuetosExt4DxEntry leaf_ent{};
        if (!duetos_ext4_parse_dx_entry(g_dx_scratch, bs, leaf_frame.entries_off, leaf_frame.chosen, &leaf_ent))
            return -1;
        const u32 leaf_blk = leaf_ent.block;
        const u64 leaf_off = static_cast<u64>(leaf_blk) * static_cast<u64>(bs);
        if (leaf_blk == 0u || leaf_off >= dir.size_bytes)
            return -1;
        u64 leaf_got = 0;
        if (!Ext4ReadFile(v, dir, leaf_off, g_dir_scratch, bs, &leaf_got) || leaf_got == 0u)
            return -1;
        if (FindDirentInBlock(g_dir_scratch, static_cast<u32>(leaf_got), name, out))
            return 1;

        // Advance to next collision-continuation entry, walking up the frame
        // stack if the current node is exhausted.
        bool advanced = false;
        for (i32 lvl = static_cast<i32>(indirect_levels); lvl >= 0; --lvl)
        {
            DxFrame& fr = frames[static_cast<u32>(lvl)];
            if (loaded_dx_blk != fr.logical_block)
            {
                const u64 fr_off = static_cast<u64>(fr.logical_block) * static_cast<u64>(bs);
                got = 0;
                if (!Ext4ReadFile(v, dir, fr_off, g_dx_scratch, bs, &got) || got < bs)
                    return -1;
                loaded_dx_blk = fr.logical_block;
            }
            if (static_cast<u32>(fr.chosen) + 1u < static_cast<u32>(fr.count))
            {
                const u16 next_idx = static_cast<u16>(fr.chosen + 1u);
                DuetosExt4DxEntry next_ent{};
                if (!duetos_ext4_parse_dx_entry(g_dx_scratch, bs, fr.entries_off, next_idx, &next_ent))
                    return -1;
                if ((next_ent.hash & 1u) == 0u)
                    return 0; // No continuation bit: valid htree confirms absence.
                fr.chosen = next_idx;
                // Descend to entry 0 of each child dx_node below `lvl`.
                u32 child_blk = next_ent.block;
                for (u32 d = static_cast<u32>(lvl); d < static_cast<u32>(indirect_levels); ++d)
                {
                    const u64 child_off = static_cast<u64>(child_blk) * static_cast<u64>(bs);
                    if (child_blk == 0u || child_off >= dir.size_bytes)
                        return -1;
                    got = 0;
                    if (!Ext4ReadFile(v, dir, child_off, g_dx_scratch, bs, &got) || got < bs)
                        return -1;
                    loaded_dx_blk = child_blk;
                    DuetosExt4DxNode dx_node{};
                    if (!duetos_ext4_parse_dx_node(g_dx_scratch, bs, bs, &dx_node))
                        return -1;
                    frames[d + 1u] = DxFrame{child_blk, dx_node.entries_offset, dx_node.count, 0u};
                    if (d + 1u < static_cast<u32>(indirect_levels))
                    {
                        DuetosExt4DxEntry sub_ent{};
                        if (!duetos_ext4_parse_dx_entry(g_dx_scratch, bs, dx_node.entries_offset, 0u, &sub_ent))
                            return -1;
                        child_blk = sub_ent.block;
                    }
                }
                advanced = true;
                break;
            }
        }
        if (!advanced)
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
    u64 off = 0;
    for (u32 blk = 0; blk < kMaxDirBlocks && off < dir.size_bytes; ++blk)
    {
        u64 got = 0;
        // A directory block that cannot be read is an I/O error, not a miss.
        RESULT_TRY(Ext4ReadFile(v, dir, off, g_dir_scratch, bs, &got));
        if (got == 0)
            break;
        if (FindDirentInBlock(g_dir_scratch, u32(got), name, out))
            return {};
        off += bs;
    }
    return Err{ErrorCode::NotFound};
}

::duetos::core::Result<void> Ext4ListDir(const Volume& v, const InodeInfo& dir, Ext4DirEntry* out_entries, u32 cap,
                                         u32* out_count)
{
    Ext4Guard guard;
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (out_entries == nullptr || out_count == nullptr)
        return Err{ErrorCode::InvalidArgument};
    *out_count = 0;
    if (v.block_size == 0 || v.block_size > sizeof(g_dir_scratch))
        return Err{ErrorCode::InvalidArgument};
    if ((dir.mode & kInodeModeMask) != kInodeModeDir)
        return Err{ErrorCode::InvalidArgument};

    // Linear walk of every data block. An htree directory lists the same
    // way: its dx_root block starts with real "." / ".." records whose
    // rec_len covers the index data, and each dx_node block is one fake
    // inode=0 record spanning the block, so both parse as skipped records.
    const u32 bs = v.block_size;
    u32 produced = 0;
    u64 off = 0;
    u32 blk = 0;
    for (; blk < kMaxDirBlocks && off < dir.size_bytes && produced < cap; ++blk)
    {
        u64 got = 0;
        RESULT_TRY(Ext4ReadFile(v, dir, off, g_dir_scratch, bs, &got));
        if (got == 0)
            break;
        u32 rec_off = 0;
        while (rec_off + 8u <= u32(got) && produced < cap)
        {
            DuetosExt4DirEntry rec{};
            const u32 consumed =
                duetos::fs::ext4_rust::duetos_ext4_parse_dirent(g_dir_scratch, u32(got), rec_off, &rec);
            if (consumed == 0)
                break;
            rec_off += consumed;
            if (rec.ok == 0 || rec.inode == 0 ||
                !Ext4DirentNameMatchable(g_dir_scratch + rec.name_offset, rec.name_len,
                                         static_cast<u32>(sizeof(out_entries[0].name))))
                continue;
            const u8* nm = g_dir_scratch + rec.name_offset;
            const bool dot = rec.name_len == 1 && nm[0] == '.';
            const bool dotdot = rec.name_len == 2 && nm[0] == '.' && nm[1] == '.';
            if (dot || dotdot)
                continue;
            Ext4DirEntry& e = out_entries[produced++];
            e.inode = rec.inode;
            e.file_type = rec.file_type;
            for (u32 i = 0; i < u32(rec.name_len); ++i)
                e.name[i] = char(nm[i]);
            e.name[rec.name_len] = '\0';
        }
        off += bs;
    }
    // Stopping on the block bound with data left would end the listing
    // early without saying so; report it instead.
    if (produced < cap && blk == kMaxDirBlocks && off < dir.size_bytes)
        return Err{ErrorCode::Overflow};
    *out_count = produced;
    return {};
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
        const MapResult map = MapLogicalBlock(v, inode, logical, sector_size, phys);
        if (map == MapResult::Error)
        {
            KLOG_WARN("fs/ext4", "read: block map failed (I/O or corrupt tree)");
            return Err{ErrorCode::IoError};
        }
        if (map == MapResult::Hole)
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
        if (VolRead(v, lba, count_per_block, g_block_scratch) < 0)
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

// ============================================================================
// Ownership-gated scoped ext4 write engine (DuetOS-owned volumes only).
// ============================================================================

namespace
{

bool ReadBlockInto(const Volume& v, u64 phys_block, u32 sector_size, u8* dst)
{
    u64 lba = 0;
    if (!BlockToLba(v, phys_block, sector_size, &lba))
        return false;
    const u32 count = v.block_size / sector_size;
    if (count == 0u)
        return false;
    return VolRead(v, lba, count, dst) >= 0;
}

bool WriteBlockFrom(const Volume& v, u64 phys_block, u32 sector_size, const u8* src)
{
    u64 lba = 0;
    if (!BlockToLba(v, phys_block, sector_size, &lba))
        return false;
    const u32 count = v.block_size / sector_size;
    if (count == 0u)
        return false;
    return VolWrite(v, lba, count, src) >= 0;
}

u32 NumBlockGroups(const Volume& v)
{
    if (v.blocks_per_group == 0u || v.block_count <= v.first_data_block)
        return 0u;
    const u64 usable = v.block_count - v.first_data_block;
    const u64 groups64 = (usable + static_cast<u64>(v.blocks_per_group) - 1u) / static_cast<u64>(v.blocks_per_group);
    if (groups64 > 0xFFFFFFFFull)
        return 0xFFFFFFFFu;
    return static_cast<u32>(groups64);
}

bool ReadGroupDescForWrite(const Volume& v, u32 sector_size, u32 group, GroupDesc* out, u64* out_gdt_block,
                           u32* out_desc_off)
{
    const u32 desc_size = 32u;
    if (v.block_size < desc_size || v.block_size > sizeof(g_w_gdt_scratch) || (v.block_size % desc_size) != 0u)
        return false;
    u64 desc_byte_off = 0;
    if (MulOverflowU64(static_cast<u64>(group), static_cast<u64>(desc_size), &desc_byte_off))
        return false;
    const u64 gdt_block_rel = desc_byte_off / v.block_size;
    const u32 desc_in_block = static_cast<u32>(desc_byte_off % v.block_size);
    u64 gdt_base = 0;
    u64 gdt_block = 0;
    if (AddOverflowU64(static_cast<u64>(v.first_data_block), 1u, &gdt_base) ||
        AddOverflowU64(gdt_base, gdt_block_rel, &gdt_block))
        return false;
    if (!ReadBlockInto(v, gdt_block, sector_size, g_w_gdt_scratch))
        return false;
    DuetosExt4GroupDesc gd{};
    if (!duetos::fs::ext4_rust::duetos_ext4_parse_group_desc0(g_w_gdt_scratch + desc_in_block, desc_size, &gd))
        return false;
    out->block_bitmap_block = static_cast<u64>(gd.block_bitmap_block);
    out->inode_bitmap_block = static_cast<u64>(gd.inode_bitmap_block);
    out->inode_table_block = static_cast<u64>(gd.inode_table_block);
    out->free_blocks_count = gd.free_blocks_count;
    out->free_inodes_count = gd.free_inodes_count;
    out->used_dirs_count = gd.used_dirs_count;
    if (out_gdt_block != nullptr)
        *out_gdt_block = gdt_block;
    if (out_desc_off != nullptr)
        *out_desc_off = desc_in_block;
    return true;
}

bool WriteGroupDescCounters(Volume& v, u32 sector_size, u32 group, u16 free_blocks, u16 free_inodes, u16 used_dirs)
{
    GroupDesc gd{};
    u64 gdt_block = 0;
    u32 desc_off = 0;
    if (!ReadGroupDescForWrite(v, sector_size, group, &gd, &gdt_block, &desc_off))
        return false;
    StoreLe16(g_w_gdt_scratch + desc_off + 0x0Cu, free_blocks);
    StoreLe16(g_w_gdt_scratch + desc_off + 0x0Eu, free_inodes);
    StoreLe16(g_w_gdt_scratch + desc_off + 0x10u, used_dirs);
    if (!WriteBlockFrom(v, gdt_block, sector_size, g_w_gdt_scratch))
        return false;
    if (group == 0u)
    {
        v.group0.free_blocks_count = free_blocks;
        v.group0.free_inodes_count = free_inodes;
        v.group0.used_dirs_count = used_dirs;
    }
    return true;
}

bool UpdateSuperblockFreeCounters(Volume& v, u32 sector_size, i64 block_delta, i64 inode_delta)
{
    // Only read/write the sectors covering the superblock (bytes 1024..2048),
    // never touching LBA 0/1 (MBR/GPT) on 512-byte sector disks.
    if (sector_size == 0u || sector_size > sizeof(g_w_sb_scratch) || (sizeof(g_w_sb_scratch) % sector_size) != 0u)
        return false;
    const u64 sb_lba = 1024u / sector_size;
    const u32 sb_off_in_buf = static_cast<u32>(1024u % sector_size);
    const u32 sb_bytes = sb_off_in_buf + 1024u;
    const u32 sb_sectors = (sb_bytes + sector_size - 1u) / sector_size;
    const u32 io_bytes = sb_sectors * sector_size;
    if (sb_sectors == 0u || io_bytes > sizeof(g_w_sb_scratch))
        return false;
    if (VolRead(v, sb_lba, sb_sectors, g_w_sb_scratch) < 0)
        return false;

    u8* sb = g_w_sb_scratch + sb_off_in_buf;
    if (LoadLe16(sb + 0x38u) != kSuperblockMagic)
        return false;

    const i64 cur_blocks = static_cast<i64>(LoadLe32(sb + 0x0Cu));
    const i64 cur_inodes = static_cast<i64>(LoadLe32(sb + 0x10u));
    i64 next_blocks = cur_blocks + block_delta;
    if (next_blocks < 0)
        next_blocks = 0;
    if (static_cast<u64>(next_blocks) > v.block_count)
        next_blocks = static_cast<i64>(v.block_count);

    i64 next_inodes = cur_inodes + inode_delta;
    if (next_inodes < 0)
        next_inodes = 0;
    if (static_cast<u64>(next_inodes) > v.inode_count)
        next_inodes = static_cast<i64>(v.inode_count);

    StoreLe32(sb + 0x0Cu, static_cast<u32>(next_blocks));
    StoreLe32(sb + 0x10u, static_cast<u32>(next_inodes));

    if (VolWrite(v, sb_lba, sb_sectors, g_w_sb_scratch) < 0)
        return false;

    v.free_blocks_count = static_cast<u32>(next_blocks);
    v.free_inodes_count = static_cast<u32>(next_inodes);
    return true;
}

bool BlockOverlapsMetadata(const Volume& v, const GroupDesc& gd, u32 num_groups, u64 phys)
{
    if (phys <= v.first_data_block)
        return true;
    const u64 gdt_bytes = static_cast<u64>(num_groups) * 32u;
    const u64 gdt_blocks = (gdt_bytes + v.block_size - 1u) / v.block_size;
    if (phys >= static_cast<u64>(v.first_data_block) + 1u &&
        phys < static_cast<u64>(v.first_data_block) + 1u + gdt_blocks)
        return true;
    if (phys == gd.block_bitmap_block || phys == gd.inode_bitmap_block)
        return true;
    u64 itable_bytes = 0;
    if (MulOverflowU64(static_cast<u64>(v.inodes_per_group), static_cast<u64>(v.inode_size), &itable_bytes))
        return true;
    const u64 itable_blocks = (itable_bytes + v.block_size - 1u) / v.block_size;
    if (phys >= gd.inode_table_block && phys < gd.inode_table_block + itable_blocks)
        return true;
    return false;
}

::duetos::core::Result<void> FreeBlock(Volume& v, u32 sector_size, u64 phys_block)
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (phys_block < v.first_data_block || phys_block >= v.block_count)
        return Err{ErrorCode::InvalidArgument};
    const u64 rel = phys_block - v.first_data_block;
    const u32 group = static_cast<u32>(rel / v.blocks_per_group);
    const u32 bit = static_cast<u32>(rel % v.blocks_per_group);
    if (bit >= v.block_size * 8u)
        return Err{ErrorCode::InvalidArgument};

    GroupDesc gd{};
    if (!ReadGroupDescForWrite(v, sector_size, group, &gd, nullptr, nullptr))
        return Err{ErrorCode::IoError};
    if (gd.block_bitmap_block == 0u || !ReadBlockInto(v, gd.block_bitmap_block, sector_size, g_w_bitmap_scratch))
        return Err{ErrorCode::IoError};

    const u8 mask = static_cast<u8>(1u << (bit & 7u));
    if ((g_w_bitmap_scratch[bit >> 3u] & mask) == 0u)
        return {}; // Already free; idempotent no-op.
    g_w_bitmap_scratch[bit >> 3u] = static_cast<u8>(g_w_bitmap_scratch[bit >> 3u] & static_cast<u8>(~mask));
    if (!WriteBlockFrom(v, gd.block_bitmap_block, sector_size, g_w_bitmap_scratch))
        return Err{ErrorCode::IoError};

    const u16 next_free = (gd.free_blocks_count < 0xFFFFu) ? static_cast<u16>(gd.free_blocks_count + 1u) : 0xFFFFu;
    if (!WriteGroupDescCounters(v, sector_size, group, next_free, gd.free_inodes_count, gd.used_dirs_count))
        return Err{ErrorCode::IoError};
    if (!UpdateSuperblockFreeCounters(v, sector_size, 1, 0))
        return Err{ErrorCode::IoError};
    return {};
}

::duetos::core::Result<void> AllocBlock(Volume& v, u32 sector_size, u64* out_phys)
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    const u32 groups = NumBlockGroups(v);
    for (u32 g = 0u; g < groups; ++g)
    {
        GroupDesc gd{};
        if (!ReadGroupDescForWrite(v, sector_size, g, &gd, nullptr, nullptr))
            return Err{ErrorCode::IoError};
        if (gd.block_bitmap_block == 0u)
            continue;
        if (!ReadBlockInto(v, gd.block_bitmap_block, sector_size, g_w_bitmap_scratch))
            return Err{ErrorCode::IoError};

        const u64 grp_start = static_cast<u64>(v.first_data_block) + static_cast<u64>(g) * v.blocks_per_group;
        if (grp_start >= v.block_count)
            break;
        u64 grp_blocks = v.block_count - grp_start;
        if (grp_blocks > v.blocks_per_group)
            grp_blocks = v.blocks_per_group;
        const u64 max_bits = static_cast<u64>(v.block_size) * 8u;
        if (grp_blocks > max_bits)
            grp_blocks = max_bits;

        for (u32 bit = 0u; bit < static_cast<u32>(grp_blocks); ++bit)
        {
            const u8 mask = static_cast<u8>(1u << (bit & 7u));
            if ((g_w_bitmap_scratch[bit >> 3u] & mask) != 0u)
                continue;
            const u64 phys = grp_start + bit;
            if (BlockOverlapsMetadata(v, gd, groups, phys))
                continue;

            // Mark bit allocated in group block bitmap.
            g_w_bitmap_scratch[bit >> 3u] = static_cast<u8>(g_w_bitmap_scratch[bit >> 3u] | mask);
            if (!WriteBlockFrom(v, gd.block_bitmap_block, sector_size, g_w_bitmap_scratch))
                return Err{ErrorCode::IoError};

            // Update GDT free_blocks_count; roll back bitmap on I/O failure.
            const u16 next_free = (gd.free_blocks_count > 0u) ? static_cast<u16>(gd.free_blocks_count - 1u) : 0u;
            if (!WriteGroupDescCounters(v, sector_size, g, next_free, gd.free_inodes_count, gd.used_dirs_count))
            {
                g_w_bitmap_scratch[bit >> 3u] = static_cast<u8>(g_w_bitmap_scratch[bit >> 3u] & static_cast<u8>(~mask));
                (void)WriteBlockFrom(v, gd.block_bitmap_block, sector_size, g_w_bitmap_scratch);
                return Err{ErrorCode::IoError};
            }

            // Update superblock free_blocks_count_lo; roll back GDT + bitmap on failure.
            if (!UpdateSuperblockFreeCounters(v, sector_size, -1, 0))
            {
                (void)WriteGroupDescCounters(v, sector_size, g, gd.free_blocks_count, gd.free_inodes_count,
                                             gd.used_dirs_count);
                g_w_bitmap_scratch[bit >> 3u] = static_cast<u8>(g_w_bitmap_scratch[bit >> 3u] & static_cast<u8>(~mask));
                (void)WriteBlockFrom(v, gd.block_bitmap_block, sector_size, g_w_bitmap_scratch);
                return Err{ErrorCode::IoError};
            }

            // Zero-initialize the newly allocated data block; roll back all metadata on failure.
            if (!WriteBlockFrom(v, phys, sector_size, g_w_zero_block))
            {
                (void)UpdateSuperblockFreeCounters(v, sector_size, 1, 0);
                (void)WriteGroupDescCounters(v, sector_size, g, gd.free_blocks_count, gd.free_inodes_count,
                                             gd.used_dirs_count);
                g_w_bitmap_scratch[bit >> 3u] = static_cast<u8>(g_w_bitmap_scratch[bit >> 3u] & static_cast<u8>(~mask));
                (void)WriteBlockFrom(v, gd.block_bitmap_block, sector_size, g_w_bitmap_scratch);
                return Err{ErrorCode::IoError};
            }

            *out_phys = phys;
            return {};
        }
    }
    return Err{ErrorCode::OutOfMemory};
}

::duetos::core::Result<void> FreeInode(Volume& v, u32 sector_size, u32 ino_num, bool was_dir)
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (ino_num <= kRootInodeNumber || ino_num > v.inode_count)
        return Err{ErrorCode::InvalidArgument};
    const u32 group = (ino_num - 1u) / v.inodes_per_group;
    const u32 idx = (ino_num - 1u) % v.inodes_per_group;
    if (idx >= v.block_size * 8u)
        return Err{ErrorCode::InvalidArgument};

    GroupDesc gd{};
    if (!ReadGroupDescForWrite(v, sector_size, group, &gd, nullptr, nullptr))
        return Err{ErrorCode::IoError};
    if (gd.inode_bitmap_block == 0u || !ReadBlockInto(v, gd.inode_bitmap_block, sector_size, g_w_bitmap_scratch))
        return Err{ErrorCode::IoError};

    const u8 mask = static_cast<u8>(1u << (idx & 7u));
    if ((g_w_bitmap_scratch[idx >> 3u] & mask) == 0u)
        return {};
    g_w_bitmap_scratch[idx >> 3u] = static_cast<u8>(g_w_bitmap_scratch[idx >> 3u] & static_cast<u8>(~mask));
    if (!WriteBlockFrom(v, gd.inode_bitmap_block, sector_size, g_w_bitmap_scratch))
        return Err{ErrorCode::IoError};

    const u16 next_free = (gd.free_inodes_count < 0xFFFFu) ? static_cast<u16>(gd.free_inodes_count + 1u) : 0xFFFFu;
    const u16 next_dirs =
        (was_dir && gd.used_dirs_count > 0u) ? static_cast<u16>(gd.used_dirs_count - 1u) : gd.used_dirs_count;
    if (!WriteGroupDescCounters(v, sector_size, group, gd.free_blocks_count, next_free, next_dirs))
        return Err{ErrorCode::IoError};
    if (!UpdateSuperblockFreeCounters(v, sector_size, 0, 1))
        return Err{ErrorCode::IoError};
    return {};
}

::duetos::core::Result<void> AllocInode(Volume& v, u32 sector_size, bool is_dir, u32* out_ino)
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    const u32 groups = NumBlockGroups(v);
    for (u32 g = 0u; g < groups; ++g)
    {
        GroupDesc gd{};
        if (!ReadGroupDescForWrite(v, sector_size, g, &gd, nullptr, nullptr))
            return Err{ErrorCode::IoError};
        if (gd.inode_bitmap_block == 0u)
            continue;
        if (!ReadBlockInto(v, gd.inode_bitmap_block, sector_size, g_w_bitmap_scratch))
            return Err{ErrorCode::IoError};

        const u32 max_bits = v.block_size * 8u;
        const u32 limit = (v.inodes_per_group < max_bits) ? v.inodes_per_group : max_bits;
        for (u32 idx = 0u; idx < limit; ++idx)
        {
            const u64 ino64 = static_cast<u64>(g) * v.inodes_per_group + idx + 1u;
            if (ino64 <= kRootInodeNumber)
                continue;
            if (ino64 > v.inode_count || ino64 > 0xFFFFFFFFull)
                break;

            const u8 mask = static_cast<u8>(1u << (idx & 7u));
            if ((g_w_bitmap_scratch[idx >> 3u] & mask) != 0u)
                continue;

            // Ensure this inode's table block(s) fit within the volume.
            u64 byte_off = 0;
            if (MulOverflowU64(static_cast<u64>(idx), static_cast<u64>(v.inode_size), &byte_off))
                continue;
            const u64 tbl_blk = gd.inode_table_block + (byte_off / v.block_size);
            const u32 off_in_blk = static_cast<u32>(byte_off % v.block_size);
            const u64 last_blk =
                (static_cast<u64>(off_in_blk) + v.inode_size <= v.block_size) ? tbl_blk : (tbl_blk + 1u);
            if (last_blk >= v.block_count)
                continue;

            g_w_bitmap_scratch[idx >> 3u] = static_cast<u8>(g_w_bitmap_scratch[idx >> 3u] | mask);
            if (!WriteBlockFrom(v, gd.inode_bitmap_block, sector_size, g_w_bitmap_scratch))
                return Err{ErrorCode::IoError};

            const u16 next_free = (gd.free_inodes_count > 0u) ? static_cast<u16>(gd.free_inodes_count - 1u) : 0u;
            const u16 next_dirs = (is_dir && gd.used_dirs_count < 0xFFFFu) ? static_cast<u16>(gd.used_dirs_count + 1u)
                                                                           : gd.used_dirs_count;
            if (!WriteGroupDescCounters(v, sector_size, g, gd.free_blocks_count, next_free, next_dirs))
            {
                g_w_bitmap_scratch[idx >> 3u] = static_cast<u8>(g_w_bitmap_scratch[idx >> 3u] & static_cast<u8>(~mask));
                (void)WriteBlockFrom(v, gd.inode_bitmap_block, sector_size, g_w_bitmap_scratch);
                return Err{ErrorCode::IoError};
            }
            if (!UpdateSuperblockFreeCounters(v, sector_size, 0, -1))
            {
                (void)WriteGroupDescCounters(v, sector_size, g, gd.free_blocks_count, gd.free_inodes_count,
                                             gd.used_dirs_count);
                g_w_bitmap_scratch[idx >> 3u] = static_cast<u8>(g_w_bitmap_scratch[idx >> 3u] & static_cast<u8>(~mask));
                (void)WriteBlockFrom(v, gd.inode_bitmap_block, sector_size, g_w_bitmap_scratch);
                return Err{ErrorCode::IoError};
            }

            *out_ino = static_cast<u32>(ino64);
            return {};
        }
    }
    return Err{ErrorCode::OutOfMemory};
}

void EncodeInodeFields(const Volume& v, const InodeInfo& info, u8* dst)
{
    StoreLe16(dst + 0x00u, info.mode);
    StoreLe16(dst + 0x02u, info.uid);
    StoreLe32(dst + 0x04u, static_cast<u32>(info.size_bytes & 0xFFFFFFFFull));
    StoreLe32(dst + 0x08u, info.atime);
    StoreLe32(dst + 0x0Cu, info.ctime);
    StoreLe32(dst + 0x10u, info.mtime);
    StoreLe16(dst + 0x18u, info.gid);
    StoreLe16(dst + 0x1Au, info.links_count);
    StoreLe32(dst + 0x1Cu, info.blocks_lo);
    StoreLe32(dst + 0x20u, info.flags);
    for (u32 i = 0u; i < 60u; ++i)
        dst[0x28u + i] = info.i_block[i];
    if ((v.feature_ro_compat & kFeatureRoCompatLargeFile) != 0u && (info.mode & kInodeModeMask) == kInodeModeReg &&
        v.inode_size >= 0x70u)
    {
        StoreLe32(dst + 0x6Cu, static_cast<u32>(info.size_bytes >> 32u));
    }
}

// i_generation for a freshly allocated inode: one past the value the
// previous occupant left on disk (never 0), so an identity (inode,
// generation) cached for the old file can never match the new one.
u32 NextInodeGeneration(u32 old_generation)
{
    const u32 next = old_generation + 1u;
    return (next == 0u) ? 1u : next;
}

// `zero_record` = a fresh inode (Ext4CreateFile): the record is cleared and
// gets a new i_generation; otherwise the record is rewritten in place and
// i_generation is preserved.
::duetos::core::Result<void> WriteInode(const Volume& v, u32 sector_size, u32 ino_num, const InodeInfo& info,
                                        bool zero_record)
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (ino_num == 0u || ino_num > v.inode_count)
        return Err{ErrorCode::NotFound};
    const u32 group = (ino_num - 1u) / v.inodes_per_group;
    const u32 index_in_group = (ino_num - 1u) % v.inodes_per_group;

    GroupDesc gd{};
    if (!ReadGroupDescForWrite(v, sector_size, group, &gd, nullptr, nullptr))
        return Err{ErrorCode::IoError};

    u64 byte_offset_in_table = 0;
    if (MulOverflowU64(static_cast<u64>(index_in_group), static_cast<u64>(v.inode_size), &byte_offset_in_table))
        return Err{ErrorCode::InvalidArgument};
    const u64 block_within_table = byte_offset_in_table / v.block_size;
    const u32 offset_in_block = static_cast<u32>(byte_offset_in_table % v.block_size);
    u64 table_block_phys = 0;
    if (AddOverflowU64(gd.inode_table_block, block_within_table, &table_block_phys))
        return Err{ErrorCode::InvalidArgument};

    if (!ReadBlockInto(v, table_block_phys, sector_size, g_w_inode_scratch))
        return Err{ErrorCode::IoError};

    if (static_cast<u64>(offset_in_block) + v.inode_size <= v.block_size)
    {
        u8* p = g_w_inode_scratch + offset_in_block;
        const u32 old_generation = LoadLe32(p + 0x64u);
        if (zero_record)
            ByteZero(p, v.inode_size);
        EncodeInodeFields(v, info, p);
        if (zero_record)
            StoreLe32(p + 0x64u, NextInodeGeneration(old_generation));
        if (!WriteBlockFrom(v, table_block_phys, sector_size, g_w_inode_scratch))
            return Err{ErrorCode::IoError};
        return {};
    }

    // Block-straddling inode record: read second block into g_w_block_scratch,
    // stitch into g_inode_scratch, update, and write both halves back.
    u64 next_block = 0;
    if (AddOverflowU64(table_block_phys, 1u, &next_block))
        return Err{ErrorCode::InvalidArgument};
    if (!ReadBlockInto(v, next_block, sector_size, g_w_block_scratch))
        return Err{ErrorCode::IoError};

    const u32 first_part = v.block_size - offset_in_block;
    const u32 second_part = v.inode_size - first_part;
    u8 old_gen_bytes[4];
    for (u32 i = 0u; i < 4u; ++i)
    {
        const u32 at = 0x64u + i;
        old_gen_bytes[i] =
            (at < first_part) ? g_w_inode_scratch[offset_in_block + at] : g_w_block_scratch[at - first_part];
    }
    if (zero_record)
    {
        ByteZero(g_inode_scratch, v.inode_size);
    }
    else
    {
        for (u32 i = 0u; i < first_part; ++i)
            g_inode_scratch[i] = g_w_inode_scratch[offset_in_block + i];
        for (u32 i = 0u; i < second_part; ++i)
            g_inode_scratch[first_part + i] = g_w_block_scratch[i];
    }
    EncodeInodeFields(v, info, g_inode_scratch);
    if (zero_record)
        StoreLe32(g_inode_scratch + 0x64u, NextInodeGeneration(LoadLe32(old_gen_bytes)));
    for (u32 i = 0u; i < first_part; ++i)
        g_w_inode_scratch[offset_in_block + i] = g_inode_scratch[i];
    for (u32 i = 0u; i < second_part; ++i)
        g_w_block_scratch[i] = g_inode_scratch[first_part + i];

    if (!WriteBlockFrom(v, table_block_phys, sector_size, g_w_inode_scratch))
        return Err{ErrorCode::IoError};
    if (!WriteBlockFrom(v, next_block, sector_size, g_w_block_scratch))
        return Err{ErrorCode::IoError};
    return {};
}

struct InlineExtentRec
{
    u32 logical;
    u16 raw_len;
    u64 phys;
};

void InitEmptyInlineExtentHeader(u8 i_block[60])
{
    ByteZero(i_block, 60u);
    StoreLe16(i_block + 0u, kExtentHeaderMagic);
    StoreLe16(i_block + 2u, 0u); // eh_entries
    StoreLe16(i_block + 4u, 4u); // eh_max
    StoreLe16(i_block + 6u, 0u); // eh_depth = 0
    StoreLe32(i_block + 8u, 0u); // eh_generation
}

void WriteInlineExtents(u8 i_block[60], u16 max_entries, u32 generation, const InlineExtentRec* recs, u16 count)
{
    ByteZero(i_block, 60u);
    StoreLe16(i_block + 0u, kExtentHeaderMagic);
    StoreLe16(i_block + 2u, count);
    StoreLe16(i_block + 4u, max_entries);
    StoreLe16(i_block + 6u, 0u); // depth = 0
    StoreLe32(i_block + 8u, generation);
    for (u16 i = 0u; i < count; ++i)
    {
        u8* p = i_block + 12u + static_cast<u32>(i) * 12u;
        StoreLe32(p + 0u, recs[i].logical);
        StoreLe16(p + 4u, recs[i].raw_len);
        StoreLe16(p + 6u, static_cast<u16>((recs[i].phys >> 32u) & 0xFFFFu));
        StoreLe32(p + 8u, static_cast<u32>(recs[i].phys & 0xFFFFFFFFull));
    }
}

bool LogicalHitsUnwrittenInline(const InodeInfo& inode, u32 logical)
{
    DuetosExt4ExtentHeader hdr{};
    if (!duetos::fs::ext4_rust::duetos_ext4_parse_extent_header(inode.i_block, 60u, &hdr) || hdr.depth != 0u)
        return false;
    const u16 count = (hdr.entries < 4u) ? hdr.entries : 4u;
    for (u16 i = 0u; i < count; ++i)
    {
        DuetosExt4Extent ext{};
        if (!duetos::fs::ext4_rust::duetos_ext4_parse_extent_leaf(inode.i_block, 60u, i, &ext))
            return false;
        if (ext.length_blocks > kExtentMaxInitializedLen)
        {
            const u32 real_len = static_cast<u32>(ext.length_blocks - kExtentMaxInitializedLen);
            const u64 start = static_cast<u64>(ext.logical_block);
            if (static_cast<u64>(logical) >= start && static_cast<u64>(logical) < start + real_len)
                return true;
        }
    }
    return false;
}

// Insert one newly allocated initialized block `(logical -> phys)` into an
// inline depth-0 extent tree (`eh_max <= 4`), merging contiguous extents
// left/right before consuming a new inline slot.
bool InsertInlineExtentBlock(InodeInfo& inode, u32 logical, u64 phys)
{
    DuetosExt4ExtentHeader hdr{};
    if (!duetos::fs::ext4_rust::duetos_ext4_parse_extent_header(inode.i_block, 60u, &hdr))
        return false;
    if (hdr.depth != 0u || hdr.max == 0u || hdr.max > 4u || hdr.entries > hdr.max)
        return false;

    InlineExtentRec recs[4] = {};
    u16 count = hdr.entries;
    for (u16 i = 0u; i < count; ++i)
    {
        DuetosExt4Extent ext{};
        if (!duetos::fs::ext4_rust::duetos_ext4_parse_extent_leaf(inode.i_block, 60u, i, &ext))
            return false;
        const bool unwritten = ext.length_blocks > kExtentMaxInitializedLen;
        const u32 real_len = unwritten ? static_cast<u32>(ext.length_blocks - kExtentMaxInitializedLen)
                                       : static_cast<u32>(ext.length_blocks);
        const u64 start = static_cast<u64>(ext.logical_block);
        if (static_cast<u64>(logical) >= start && static_cast<u64>(logical) < start + real_len)
            return false; // Already covered (including unwritten extent).
        recs[i] = InlineExtentRec{ext.logical_block, ext.length_blocks, ext.physical_block};
    }

    // Find sorted insertion index.
    u16 pos = 0u;
    while (pos < count && recs[pos].logical < logical)
        ++pos;

    // Try merging with left neighbor.
    if (pos > 0u)
    {
        InlineExtentRec& left = recs[pos - 1u];
        if (left.raw_len > 0u && left.raw_len < kExtentMaxInitializedLen &&
            static_cast<u64>(left.logical) + left.raw_len == logical && left.phys + left.raw_len == phys)
        {
            ++left.raw_len;
            // Coalesce with right neighbor if now contiguous too.
            if (pos < count)
            {
                const InlineExtentRec& right = recs[pos];
                if (right.raw_len > 0u && right.raw_len <= kExtentMaxInitializedLen &&
                    static_cast<u64>(left.logical) + left.raw_len == right.logical &&
                    left.phys + left.raw_len == right.phys &&
                    static_cast<u32>(left.raw_len) + right.raw_len <= kExtentMaxInitializedLen)
                {
                    left.raw_len = static_cast<u16>(left.raw_len + right.raw_len);
                    for (u16 k = pos; k + 1u < count; ++k)
                        recs[k] = recs[k + 1u];
                    --count;
                }
            }
            WriteInlineExtents(inode.i_block, hdr.max, hdr.generation, recs, count);
            return true;
        }
    }

    // Try merging with right neighbor.
    if (pos < count)
    {
        InlineExtentRec& right = recs[pos];
        if (right.raw_len > 0u && right.raw_len < kExtentMaxInitializedLen &&
            static_cast<u64>(logical) + 1u == right.logical && phys + 1u == right.phys)
        {
            right.logical = logical;
            right.phys = phys;
            ++right.raw_len;
            WriteInlineExtents(inode.i_block, hdr.max, hdr.generation, recs, count);
            return true;
        }
    }

    if (count >= hdr.max)
        return false; // All inline extent slots full.

    for (u16 k = count; k > pos; --k)
        recs[k] = recs[k - 1u];
    recs[pos] = InlineExtentRec{logical, 1u, phys};
    ++count;
    WriteInlineExtents(inode.i_block, hdr.max, hdr.generation, recs, count);
    return true;
}

bool ZeroBlockTail(const Volume& v, u32 sector_size, u64 phys, u32 start_off, u32 end_off)
{
    if (start_off >= end_off || end_off > v.block_size)
        return true;
    if (!ReadBlockInto(v, phys, sector_size, g_w_block_scratch))
        return false;
    for (u32 i = start_off; i < end_off; ++i)
        g_w_block_scratch[i] = 0u;
    return WriteBlockFrom(v, phys, sector_size, g_w_block_scratch);
}

void RollbackAllocatedBlocks(Volume& v, u32 sector_size, u32 count)
{
    for (u32 i = count; i > 0u; --i)
        (void)FreeBlock(v, sector_size, g_w_alloc_rollback[i - 1u]);
}

void PutDirentRaw(u8* dst, u32 ino, u16 rec_len, const char* name, u32 name_len, u8 file_type)
{
    StoreLe32(dst + 0u, ino);
    StoreLe16(dst + 4u, rec_len);
    dst[6u] = static_cast<u8>(name_len);
    dst[7u] = file_type;
    for (u32 i = 0u; i < name_len; ++i)
        dst[8u + i] = static_cast<u8>(name[i]);
}

::duetos::core::Result<void> CreateEntryCommon(Volume& v, u32 parent_dir_ino, const char* name, u16 mode, bool is_dir,
                                               u32* out_ino)
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (!Ext4IsWritable(v))
        return Err{ErrorCode::PermissionDenied};

    u32 name_len = 0u;
    if (!Ext4ValidNewEntryName(name, static_cast<u32>(sizeof(Ext4DirEntry::name)), &name_len))
        return Err{ErrorCode::InvalidArgument};

    const u32 sector_size = drivers::storage::BlockDeviceSectorSize(v.block_handle);
    const u32 bs = v.block_size;
    if (sector_size == 0u || (bs % sector_size) != 0u)
        return Err{ErrorCode::InvalidArgument};

    InodeInfo parent_ino{};
    RESULT_TRY(Ext4ReadInode(v, parent_dir_ino, &parent_ino));
    if ((parent_ino.mode & kInodeModeMask) != kInodeModeDir)
        return Err{ErrorCode::InvalidArgument};
    if (!parent_ino.uses_extents || (parent_ino.flags & kInodeFlagIndex) != 0u)
        return Err{ErrorCode::Unsupported};
    if (is_dir && parent_ino.links_count == 0xFFFFu)
        return Err{ErrorCode::Overflow};

    // The lookups read kMaxDirBlocks blocks of a directory. One that claims more
    // is damaged (or beyond this driver): the insert below would walk every
    // block of the claimed size and add the name where no lookup sees it.
    if (parent_ino.size_bytes / bs > kMaxDirBlocks)
        return Err{ErrorCode::Overflow};

    // Duplicate name check.
    Ext4DirEntry existing{};
    auto dup = Ext4FindInDir(v, parent_ino, name, &existing);
    if (dup)
        return Err{ErrorCode::AlreadyExists};
    if (dup.error() != ErrorCode::NotFound)
        return Err{dup.error()};

    // Allocate free inode from group inode bitmap.
    u32 new_ino = 0u;
    RESULT_TRY(AllocInode(v, sector_size, is_dir, &new_ino));

    // For Mkdir, allocate & initialize the new directory's data block with `.` and `..`.
    u64 child_dir_blk = 0u;
    InodeInfo child{};
    ByteZero(&child, sizeof(child));
    child.flags = kInodeFlagExtents;
    child.uses_extents = true;
    child.block0_magic = kExtentHeaderMagic;
    InitEmptyInlineExtentHeader(child.i_block);

    if (is_dir)
    {
        auto blk_res = AllocBlock(v, sector_size, &child_dir_blk);
        if (!blk_res)
        {
            (void)FreeInode(v, sector_size, new_ino, true);
            return Err{blk_res.error()};
        }
        ByteZero(g_w_block_scratch, bs);
        PutDirentRaw(g_w_block_scratch + 0u, new_ino, 12u, ".", 1u, kFileTypeDir);
        PutDirentRaw(g_w_block_scratch + 12u, parent_dir_ino, static_cast<u16>(bs - 12u), "..", 2u, kFileTypeDir);
        if (!WriteBlockFrom(v, child_dir_blk, sector_size, g_w_block_scratch))
        {
            (void)FreeBlock(v, sector_size, child_dir_blk);
            (void)FreeInode(v, sector_size, new_ino, true);
            return Err{ErrorCode::IoError};
        }
        const u16 perms = (mode & 0x0FFFu) != 0u ? static_cast<u16>(mode & 0x0FFFu) : static_cast<u16>(0x01EDu);
        child.mode = static_cast<u16>(kInodeModeDir | perms);
        child.size_bytes = bs;
        child.links_count = 2u;
        child.blocks_lo = bs / 512u;
        if (!InsertInlineExtentBlock(child, 0u, child_dir_blk))
        {
            (void)FreeBlock(v, sector_size, child_dir_blk);
            (void)FreeInode(v, sector_size, new_ino, true);
            return Err{ErrorCode::BadState};
        }
    }
    else
    {
        const u16 perms = (mode & 0x0FFFu) != 0u ? static_cast<u16>(mode & 0x0FFFu) : static_cast<u16>(0x01A4u);
        child.mode = static_cast<u16>(kInodeModeReg | perms);
        child.size_bytes = 0u;
        child.links_count = 1u;
        child.blocks_lo = 0u;
    }

    auto child_wr = WriteInode(v, sector_size, new_ino, child, true);
    if (!child_wr)
    {
        if (is_dir)
            (void)FreeBlock(v, sector_size, child_dir_blk);
        (void)FreeInode(v, sector_size, new_ino, is_dir);
        return Err{child_wr.error()};
    }

    // Insert linux_dirent record into parent directory (reuse placeholder slot,
    // split trailing slack space on an existing record, or append a new dir block).
    const u32 need_len = (8u + name_len + 3u) & ~3u;
    const u8 child_ft = is_dir ? kFileTypeDir : kFileTypeReg;
    const u64 parent_blocks = parent_ino.size_bytes / bs;
    bool inserted = false;
    bool parent_inode_dirty = false;
    u64 appended_dir_blk = 0u;
    u64 modified_dir_phys = 0u;

    for (u64 b = 0u; b < parent_blocks && !inserted; ++b)
    {
        u64 phys = 0u;
        const MapResult map = MapLogicalBlockExtent(v, parent_ino, static_cast<u32>(b), sector_size, phys);
        if (map == MapResult::Hole)
            continue;
        if (map == MapResult::Error || !ReadBlockInto(v, phys, sector_size, g_w_block_scratch))
        {
            if (is_dir)
                (void)FreeBlock(v, sector_size, child_dir_blk);
            (void)FreeInode(v, sector_size, new_ino, is_dir);
            return Err{ErrorCode::IoError};
        }

        u32 off = 0u;
        while (off + 8u <= bs)
        {
            DuetosExt4DirEntry rec{};
            const u32 consumed = duetos::fs::ext4_rust::duetos_ext4_parse_dirent(g_w_block_scratch, bs, off, &rec);
            if (consumed == 0u)
                break;

            if (rec.inode == 0u && consumed >= need_len)
            {
                for (u32 k = 0u; k < bs; ++k)
                    g_w_dir_undo_scratch[k] = g_w_block_scratch[k];
                PutDirentRaw(g_w_block_scratch + off, new_ino, static_cast<u16>(consumed), name, name_len, child_ft);
                if (!WriteBlockFrom(v, phys, sector_size, g_w_block_scratch))
                {
                    if (is_dir)
                        (void)FreeBlock(v, sector_size, child_dir_blk);
                    (void)FreeInode(v, sector_size, new_ino, is_dir);
                    return Err{ErrorCode::IoError};
                }
                modified_dir_phys = phys;
                inserted = true;
                break;
            }
            if (rec.inode != 0u)
            {
                const u32 actual_len = (8u + static_cast<u32>(rec.name_len) + 3u) & ~3u;
                if (consumed >= actual_len + need_len)
                {
                    for (u32 k = 0u; k < bs; ++k)
                        g_w_dir_undo_scratch[k] = g_w_block_scratch[k];
                    const u32 slack = consumed - actual_len;
                    StoreLe16(g_w_block_scratch + off + 4u, static_cast<u16>(actual_len));
                    PutDirentRaw(g_w_block_scratch + off + actual_len, new_ino, static_cast<u16>(slack), name, name_len,
                                 child_ft);
                    if (!WriteBlockFrom(v, phys, sector_size, g_w_block_scratch))
                    {
                        if (is_dir)
                            (void)FreeBlock(v, sector_size, child_dir_blk);
                        (void)FreeInode(v, sector_size, new_ino, is_dir);
                        return Err{ErrorCode::IoError};
                    }
                    modified_dir_phys = phys;
                    inserted = true;
                    break;
                }
            }
            off += consumed;
        }
    }

    if (!inserted)
    {
        if (parent_blocks >= kMaxDirBlocks)
        {
            if (is_dir)
                (void)FreeBlock(v, sector_size, child_dir_blk);
            (void)FreeInode(v, sector_size, new_ino, is_dir);
            return Err{ErrorCode::Overflow};
        }
        auto nb_res = AllocBlock(v, sector_size, &appended_dir_blk);
        if (!nb_res)
        {
            if (is_dir)
                (void)FreeBlock(v, sector_size, child_dir_blk);
            (void)FreeInode(v, sector_size, new_ino, is_dir);
            return Err{nb_res.error()};
        }
        if (!InsertInlineExtentBlock(parent_ino, static_cast<u32>(parent_blocks), appended_dir_blk))
        {
            (void)FreeBlock(v, sector_size, appended_dir_blk);
            if (is_dir)
                (void)FreeBlock(v, sector_size, child_dir_blk);
            (void)FreeInode(v, sector_size, new_ino, is_dir);
            return Err{ErrorCode::Unsupported};
        }
        ByteZero(g_w_block_scratch, bs);
        PutDirentRaw(g_w_block_scratch, new_ino, static_cast<u16>(bs), name, name_len, child_ft);
        if (!WriteBlockFrom(v, appended_dir_blk, sector_size, g_w_block_scratch))
        {
            (void)FreeBlock(v, sector_size, appended_dir_blk);
            if (is_dir)
                (void)FreeBlock(v, sector_size, child_dir_blk);
            (void)FreeInode(v, sector_size, new_ino, is_dir);
            return Err{ErrorCode::IoError};
        }
        parent_ino.size_bytes = (parent_blocks + 1u) * bs;
        parent_ino.blocks_lo += bs / 512u;
        parent_inode_dirty = true;
    }

    if (is_dir)
    {
        ++parent_ino.links_count;
        parent_inode_dirty = true;
    }

    if (parent_inode_dirty)
    {
        auto pwr = WriteInode(v, sector_size, parent_dir_ino, parent_ino, false);
        if (!pwr)
        {
            if (appended_dir_blk != 0u)
                (void)FreeBlock(v, sector_size, appended_dir_blk);
            bool dir_reverted = true;
            if (modified_dir_phys != 0u)
                dir_reverted = WriteBlockFrom(v, modified_dir_phys, sector_size, g_w_dir_undo_scratch);
            if (dir_reverted)
            {
                if (is_dir)
                    (void)FreeBlock(v, sector_size, child_dir_blk);
                (void)FreeInode(v, sector_size, new_ino, is_dir);
            }
            return Err{pwr.error()};
        }
    }

    if (VolFlush(v) < 0)
        return Err{ErrorCode::IoError};

    if (parent_dir_ino == kRootInodeNumber)
    {
        if (Ext4ReadInode(v, kRootInodeNumber, &v.root_inode))
        {
            v.root_inode_valid = true;
            WalkRootDir(v);
        }
    }

    if (out_ino != nullptr)
        *out_ino = new_ino;
    return {};
}

} // namespace

::duetos::core::Result<void> Ext4WriteFile(Volume& v, u32 ino_num, u64 offset, const void* buf, u64 len,
                                           u64* out_written)
{
    Ext4Guard guard;
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (out_written != nullptr)
        *out_written = 0u;
    if (!Ext4IsWritable(v))
        return Err{ErrorCode::PermissionDenied};
    if (len > 0u && buf == nullptr)
        return Err{ErrorCode::InvalidArgument};

    u64 end_pos = 0u;
    if (AddOverflowU64(offset, len, &end_pos))
        return Err{ErrorCode::Overflow};
    if ((v.feature_ro_compat & kFeatureRoCompatLargeFile) == 0u && end_pos > 0xFFFFFFFFull)
        return Err{ErrorCode::Overflow};

    const u32 sector_size = drivers::storage::BlockDeviceSectorSize(v.block_handle);
    const u32 bs = v.block_size;
    if (sector_size == 0u || (bs % sector_size) != 0u)
        return Err{ErrorCode::InvalidArgument};

    InodeInfo ino{};
    RESULT_TRY(Ext4ReadInode(v, ino_num, &ino));
    if ((ino.mode & kInodeModeMask) != kInodeModeReg)
        return Err{ErrorCode::InvalidArgument};
    if (!ino.uses_extents)
        return Err{ErrorCode::Unsupported};
    if (len == 0u)
        return {};

    // If writing strictly past EOF and the previous EOF fell mid-block inside
    // a mapped block, zero the stale tail bytes up to either end-of-block or `offset`.
    if (offset > ino.size_bytes && (ino.size_bytes % bs) != 0u)
    {
        const u64 old_tail_logical = ino.size_bytes / bs;
        if (old_tail_logical <= 0xFFFFFFFFull)
        {
            u64 tail_phys = 0u;
            const MapResult tail_map =
                MapLogicalBlockExtent(v, ino, static_cast<u32>(old_tail_logical), sector_size, tail_phys);
            if (tail_map == MapResult::Error)
                return Err{ErrorCode::IoError};
            if (tail_map == MapResult::Mapped)
            {
                const u32 z_start = static_cast<u32>(ino.size_bytes % bs);
                const u32 z_end = (offset / bs == old_tail_logical) ? static_cast<u32>(offset % bs) : bs;
                if (!ZeroBlockTail(v, sector_size, tail_phys, z_start, z_end))
                    return Err{ErrorCode::IoError};
            }
        }
    }

    const auto* src = static_cast<const u8*>(buf);
    u64 written = 0u;
    u32 alloc_count = 0u;

    while (written < len)
    {
        const u64 file_pos = offset + written;
        const u64 logical64 = file_pos / bs;
        if (logical64 > 0xFFFFFFFFull)
        {
            RollbackAllocatedBlocks(v, sector_size, alloc_count);
            return Err{ErrorCode::Overflow};
        }
        const u32 logical = static_cast<u32>(logical64);
        const u32 in_block = static_cast<u32>(file_pos % bs);
        const u32 avail = bs - in_block;
        const u64 rem = len - written;
        const u32 chunk = (rem < avail) ? static_cast<u32>(rem) : avail;

        u64 phys = 0u;
        const MapResult map = MapLogicalBlockExtent(v, ino, logical, sector_size, phys);
        if (map == MapResult::Error)
        {
            // A block whose mapping cannot be read must not be treated as a
            // hole: allocating over it would graft a second extent onto a
            // logical block that may already be mapped.
            RollbackAllocatedBlocks(v, sector_size, alloc_count);
            return Err{ErrorCode::IoError};
        }
        const bool mapped = map == MapResult::Mapped;
        if (!mapped)
        {
            if (LogicalHitsUnwrittenInline(ino, logical))
            {
                RollbackAllocatedBlocks(v, sector_size, alloc_count);
                return Err{ErrorCode::Unsupported};
            }
            if (alloc_count >= kMaxAllocRollbackBlocks)
            {
                // Persist current progress before starting the next rollback batch.
                auto mid_wr = WriteInode(v, sector_size, ino_num, ino, false);
                if (!mid_wr)
                {
                    RollbackAllocatedBlocks(v, sector_size, alloc_count);
                    return Err{mid_wr.error()};
                }
                alloc_count = 0u;
            }
            auto alloc_res = AllocBlock(v, sector_size, &phys);
            if (!alloc_res)
            {
                RollbackAllocatedBlocks(v, sector_size, alloc_count);
                return Err{alloc_res.error()};
            }
            if (!InsertInlineExtentBlock(ino, logical, phys))
            {
                (void)FreeBlock(v, sector_size, phys);
                RollbackAllocatedBlocks(v, sector_size, alloc_count);
                return Err{ErrorCode::Unsupported};
            }
            g_w_alloc_rollback[alloc_count++] = phys;
            ino.blocks_lo += bs / 512u;

            ByteZero(g_w_block_scratch, bs);
            for (u32 i = 0u; i < chunk; ++i)
                g_w_block_scratch[in_block + i] = src[written + i];
            if (!WriteBlockFrom(v, phys, sector_size, g_w_block_scratch))
            {
                RollbackAllocatedBlocks(v, sector_size, alloc_count);
                return Err{ErrorCode::IoError};
            }
        }
        else
        {
            if (in_block == 0u && chunk == bs)
            {
                for (u32 i = 0u; i < bs; ++i)
                    g_w_block_scratch[i] = src[written + i];
            }
            else
            {
                if (!ReadBlockInto(v, phys, sector_size, g_w_block_scratch))
                {
                    RollbackAllocatedBlocks(v, sector_size, alloc_count);
                    return Err{ErrorCode::IoError};
                }
                for (u32 i = 0u; i < chunk; ++i)
                    g_w_block_scratch[in_block + i] = src[written + i];
            }
            if (!WriteBlockFrom(v, phys, sector_size, g_w_block_scratch))
            {
                RollbackAllocatedBlocks(v, sector_size, alloc_count);
                return Err{ErrorCode::IoError};
            }
        }
        written += chunk;
    }

    if (end_pos > ino.size_bytes)
        ino.size_bytes = end_pos;

    auto wr_ino = WriteInode(v, sector_size, ino_num, ino, false);
    if (!wr_ino)
    {
        RollbackAllocatedBlocks(v, sector_size, alloc_count);
        return Err{wr_ino.error()};
    }
    if (VolFlush(v) < 0)
        return Err{ErrorCode::IoError};

    if (out_written != nullptr)
        *out_written = written;
    return {};
}

::duetos::core::Result<void> Ext4CreateFile(Volume& v, u32 parent_dir_ino, const char* name, u16 mode, u32* out_ino)
{
    Ext4Guard guard;
    return CreateEntryCommon(v, parent_dir_ino, name, mode, false, out_ino);
}

::duetos::core::Result<void> Ext4Mkdir(Volume& v, u32 parent_dir_ino, const char* name, u32* out_ino)
{
    Ext4Guard guard;
    return CreateEntryCommon(v, parent_dir_ino, name, static_cast<u16>(0x01EDu), true, out_ino);
}

::duetos::core::Result<void> Ext4TruncateFile(Volume& v, u32 ino_num, u64 new_size)
{
    Ext4Guard guard;
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (!Ext4IsWritable(v))
        return Err{ErrorCode::PermissionDenied};
    if ((v.feature_ro_compat & kFeatureRoCompatLargeFile) == 0u && new_size > 0xFFFFFFFFull)
        return Err{ErrorCode::Overflow};

    const u32 sector_size = drivers::storage::BlockDeviceSectorSize(v.block_handle);
    const u32 bs = v.block_size;
    if (sector_size == 0u || (bs % sector_size) != 0u)
        return Err{ErrorCode::InvalidArgument};

    InodeInfo ino{};
    RESULT_TRY(Ext4ReadInode(v, ino_num, &ino));
    if ((ino.mode & kInodeModeMask) != kInodeModeReg)
        return Err{ErrorCode::InvalidArgument};
    if (!ino.uses_extents)
        return Err{ErrorCode::Unsupported};
    if (new_size == ino.size_bytes)
        return {};

    if (new_size > ino.size_bytes)
    {
        // Zero-extend: zero the stale tail of the old last block if mapped.
        if ((ino.size_bytes % bs) != 0u)
        {
            const u64 tail_logical = ino.size_bytes / bs;
            if (tail_logical <= 0xFFFFFFFFull)
            {
                u64 tail_phys = 0u;
                const MapResult tail_map =
                    MapLogicalBlockExtent(v, ino, static_cast<u32>(tail_logical), sector_size, tail_phys);
                if (tail_map == MapResult::Error)
                    return Err{ErrorCode::IoError};
                if (tail_map == MapResult::Mapped)
                {
                    if (!ZeroBlockTail(v, sector_size, tail_phys, static_cast<u32>(ino.size_bytes % bs), bs))
                        return Err{ErrorCode::IoError};
                }
            }
        }
        ino.size_bytes = new_size;
        RESULT_TRY(WriteInode(v, sector_size, ino_num, ino, false));
        if (VolFlush(v) < 0)
            return Err{ErrorCode::IoError};
        return {};
    }

    // Shrink: require depth-0 inline extent tree so tail blocks are freed cleanly.
    DuetosExt4ExtentHeader hdr{};
    if (!duetos::fs::ext4_rust::duetos_ext4_parse_extent_header(ino.i_block, 60u, &hdr) || hdr.depth != 0u ||
        hdr.max > 4u || hdr.entries > hdr.max)
        return Err{ErrorCode::Unsupported};

    const u64 keep_blocks = (new_size == 0u) ? 0u : ((new_size - 1u) / bs + 1u);

    // Zero tail of the new last block if `new_size` is not block-aligned.
    if ((new_size % bs) != 0u && keep_blocks > 0u && (keep_blocks - 1u) <= 0xFFFFFFFFull)
    {
        u64 tail_phys = 0u;
        const MapResult tail_map =
            MapLogicalBlockExtent(v, ino, static_cast<u32>(keep_blocks - 1u), sector_size, tail_phys);
        if (tail_map == MapResult::Error)
            return Err{ErrorCode::IoError};
        if (tail_map == MapResult::Mapped)
        {
            if (!ZeroBlockTail(v, sector_size, tail_phys, static_cast<u32>(new_size % bs), bs))
                return Err{ErrorCode::IoError};
        }
    }

    struct FreeRange
    {
        u64 start_phys;
        u32 count;
    };
    FreeRange to_free[4] = {};
    u32 free_range_count = 0u;

    InlineExtentRec kept[4] = {};
    u16 kept_count = 0u;
    u64 remaining_blocks = 0u;

    for (u16 i = 0u; i < hdr.entries; ++i)
    {
        DuetosExt4Extent ext{};
        if (!duetos::fs::ext4_rust::duetos_ext4_parse_extent_leaf(ino.i_block, 60u, i, &ext))
            return Err{ErrorCode::Corrupt};
        const bool unwritten = ext.length_blocks > kExtentMaxInitializedLen;
        const u32 real_len = unwritten ? static_cast<u32>(ext.length_blocks - kExtentMaxInitializedLen)
                                       : static_cast<u32>(ext.length_blocks);
        if (real_len == 0u)
            continue;
        const u64 ext_start = static_cast<u64>(ext.logical_block);
        const u64 ext_end = ext_start + real_len;
        if (ext_end <= keep_blocks)
        {
            kept[kept_count++] = InlineExtentRec{ext.logical_block, ext.length_blocks, ext.physical_block};
            remaining_blocks += real_len;
        }
        else if (ext_start >= keep_blocks)
        {
            to_free[free_range_count++] = FreeRange{ext.physical_block, real_len};
        }
        else
        {
            const u32 keep_len = static_cast<u32>(keep_blocks - ext_start);
            const u32 drop_len = real_len - keep_len;
            const u16 new_raw =
                unwritten ? static_cast<u16>(kExtentMaxInitializedLen + keep_len) : static_cast<u16>(keep_len);
            kept[kept_count++] = InlineExtentRec{ext.logical_block, new_raw, ext.physical_block};
            remaining_blocks += keep_len;
            to_free[free_range_count++] = FreeRange{ext.physical_block + keep_len, drop_len};
        }
    }

    WriteInlineExtents(ino.i_block, hdr.max, hdr.generation, kept, kept_count);
    ino.size_bytes = new_size;
    ino.blocks_lo = static_cast<u32>(remaining_blocks * (bs / 512u));

    // Crash-safe ordering: commit the truncated inode FIRST before returning
    // tail blocks to the block bitmap.
    RESULT_TRY(WriteInode(v, sector_size, ino_num, ino, false));

    for (u32 r = 0u; r < free_range_count; ++r)
    {
        for (u32 k = 0u; k < to_free[r].count; ++k)
            RESULT_TRY(FreeBlock(v, sector_size, to_free[r].start_phys + k));
    }

    if (VolFlush(v) < 0)
        return Err{ErrorCode::IoError};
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
