// Hosted end-to-end tests for kernel/fs/fat32_{dir,lookup,read,write,create}.cpp.
//
// Exercises the production FAT32 LFN mkdir / create / lookup / read / write /
// append / truncate / delete / rmdir paths directly against in-memory FAT32
// RAM disks (both 512 B single-sector clusters and 4 KiB 8-sector clusters):
//   1. Godot 4 `user://logs/godot.log` creation sequence (`/material_maker_2`,
//      `/material_maker_2/logs`, `/material_maker_2/logs/godot.log`) with raw
//      on-disk VFAT LFN checksum and `.` / `..` cluster pointer verification.
//   2. Duplicate-SFN collision regression: 15 sibling LFN directories and 12
//      sibling LFN files sharing a 6-char prefix must ALL receive distinct
//      raw 11-byte SFNs (`MATERI~1`..`MATERI~9`, `MATER~10`..`MATER~15`), and
//      a pure-SFN file colliding with an existing LFN alias is rejected.
//   3. Special LFN names (dotfiles `/.godot`, `/.CFG`, uppercase spaces/symbols
//      `/MY DIR/A+B [1].TXT`, trailing dot `/FOO.`), illegal FAT name
//      rejection, >64-char basenames (80 chars), and >128-char nested paths.
//   4. Deleted `0xE5` interior slot reuse without clobbering live trailing
//      entries, plus directory cluster-chain growth for both LFN and 1-slot
//      pure-SFN entries.
//   5. Root directory lookup (`"/"`, `""`) and mutator fail-closed behavior.
//   6. Multi-threaded TSan stress: 3 concurrent lock-free seqlock readers vs
//      1 mutating writer running mkdir/create/append/delete/rmdir.

#include "drivers/storage/block.h"
#include "fs/fat32.h"
#include "fs/fat32_internal.h"
#include "fs/fat32_write_internal.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "mm/kheap.h"

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace
{

constexpr duetos::u32 kSectorBytes = 512;

struct RamDisk
{
    std::vector<duetos::u8> bytes;
    duetos::u32 sector_count = 0;
    duetos::u32 flush_count = 0;
    bool inject_read_error = false;
    bool inject_write_error = false;
};

RamDisk g_disks[2];
std::recursive_mutex g_fat32_test_mutex;
std::atomic<bool> g_dma_buf_outside_scratch{false};

void StoreLe32(duetos::u8* p, duetos::u32 v)
{
    p[0] = static_cast<duetos::u8>(v & 0xFFu);
    p[1] = static_cast<duetos::u8>((v >> 8) & 0xFFu);
    p[2] = static_cast<duetos::u8>((v >> 16) & 0xFFu);
    p[3] = static_cast<duetos::u8>((v >> 24) & 0xFFu);
}

duetos::u16 LoadLe16(const duetos::u8* p)
{
    return static_cast<duetos::u16>(p[0] | (static_cast<duetos::u16>(p[1]) << 8));
}

duetos::u32 LoadLe32(const duetos::u8* p)
{
    return static_cast<duetos::u32>(p[0]) | (static_cast<duetos::u32>(p[1]) << 8) |
           (static_cast<duetos::u32>(p[2]) << 16) | (static_cast<duetos::u32>(p[3]) << 24);
}

// Build a clean, valid FAT32 volume in g_disks[handle] with the requested
// sectors_per_cluster (1 = 512 B clusters, 8 = 4 KiB clusters) and cluster
// count. Returns the populated Volume descriptor ready for Fat32* APIs.
duetos::fs::fat32::Volume MakeTestVolume(duetos::u32 handle, duetos::u32 sectors_per_cluster, duetos::u32 data_clusters)
{
    using namespace duetos;
    constexpr u32 kReserved = 32;
    constexpr u32 kNumFats = 2;
    constexpr u32 kRootCluster = 2;
    const u32 total_fat_entries = data_clusters + 2;
    const u32 entries_per_sector = kSectorBytes / 4;
    const u32 fat_size_sectors = (total_fat_entries + entries_per_sector - 1) / entries_per_sector;
    const u32 data_start = kReserved + kNumFats * fat_size_sectors;
    const u32 total_sectors = data_start + data_clusters * sectors_per_cluster;

    RamDisk& d = g_disks[handle];
    d.bytes.assign(static_cast<std::size_t>(total_sectors) * kSectorBytes, 0);
    d.sector_count = total_sectors;
    d.flush_count = 0;
    d.inject_read_error = false;
    d.inject_write_error = false;

    // Seed FAT[0], FAT[1], and FAT[root_cluster]=EOC in both FAT copies.
    for (u32 copy = 0; copy < kNumFats; ++copy)
    {
        const std::size_t fat_off = static_cast<std::size_t>(kReserved + copy * fat_size_sectors) * kSectorBytes;
        StoreLe32(&d.bytes[fat_off + 0], 0x0FFFFFF8u);
        StoreLe32(&d.bytes[fat_off + 4], 0x0FFFFFFFu);
        StoreLe32(&d.bytes[fat_off + kRootCluster * 4], 0x0FFFFFFFu);
    }

    fs::fat32::Volume v{};
    v.block_handle = handle;
    v.bytes_per_sector = kSectorBytes;
    v.sectors_per_cluster = sectors_per_cluster;
    v.reserved_sectors = kReserved;
    v.num_fats = kNumFats;
    v.fat_size_sectors = fat_size_sectors;
    v.total_sectors = total_sectors;
    v.root_cluster = kRootCluster;
    v.data_start_sector = data_start;
    v.volume_id = fs::fat32::kDuetOsVolumeId;
    std::memcpy(v.volume_label, "DUETOS     ", 12);
    v.read_only = false;
    v.root_entry_count = 0;

    fs::fat32::internal::Fat32InvalidateFatCache();
    fs::fat32::internal::Fat32InvalidatePathCache();
    return v;
}

duetos::u32 ReadFatDirect(const duetos::fs::fat32::Volume& v, duetos::u32 cluster)
{
    const std::size_t off =
        static_cast<std::size_t>(v.reserved_sectors) * v.bytes_per_sector + static_cast<std::size_t>(cluster) * 4;
    return LoadLe32(&g_disks[v.block_handle].bytes[off]) & 0x0FFFFFFFu;
}

duetos::u32 CountChainClusters(const duetos::fs::fat32::Volume& v, duetos::u32 first_cluster)
{
    duetos::u32 count = 0;
    duetos::u32 cur = first_cluster;
    while (cur >= 2 && cur < 0x0FFFFFF8u && count < 128)
    {
        ++count;
        cur = ReadFatDirect(v, cur);
    }
    return count;
}

const duetos::u8* ClusterBytes(const duetos::fs::fat32::Volume& v, duetos::u32 cluster)
{
    const std::size_t lba =
        static_cast<std::size_t>(v.data_start_sector) + static_cast<std::size_t>(cluster - 2) * v.sectors_per_cluster;
    return &g_disks[v.block_handle].bytes[lba * v.bytes_per_sector];
}

// Independently walk a directory's raw on-disk records, validating every LFN
// sequence (ordinal order, 0x40 last marker, checksum against trailing SFN)
// and collecting raw 11-byte SFNs + dot-entry cluster numbers.
struct RawDirAudit
{
    bool valid = true;
    duetos::u32 dot_cluster = 0xFFFFFFFFu;
    duetos::u32 dotdot_cluster = 0xFFFFFFFFu;
    std::vector<std::string> raw_sfns;
    std::vector<std::string> visible_names;
};

RawDirAudit AuditRawDirOnDisk(const duetos::fs::fat32::Volume& v, duetos::u32 first_cluster)
{
    using namespace duetos;
    RawDirAudit audit{};
    const u32 cluster_bytes = v.sectors_per_cluster * v.bytes_per_sector;
    u32 cluster = first_cluster;

    bool in_lfn = false;
    u8 expected_ord = 0;
    u8 expected_chk = 0;
    char lfn_buf[261] = {};

    for (u32 step = 0; step < 64 && cluster >= 2 && cluster < 0x0FFFFFF8u; ++step)
    {
        const u8* base = ClusterBytes(v, cluster);
        for (u32 off = 0; off + 32 <= cluster_bytes; off += 32)
        {
            const u8* rec = base + off;
            if (rec[0] == 0x00)
                return audit;
            if (rec[0] == 0xE5)
            {
                if (in_lfn)
                    audit.valid = false; // dangling LFN before deleted slot
                in_lfn = false;
                continue;
            }
            if ((rec[11] & 0x0F) == 0x0F)
            {
                const u8 ord = static_cast<u8>(rec[0] & 0x3F);
                const bool is_last = (rec[0] & 0x40) != 0;
                if (is_last)
                {
                    if (in_lfn || ord == 0 || ord > 20)
                        audit.valid = false;
                    std::memset(lfn_buf, 0, sizeof(lfn_buf));
                    in_lfn = true;
                    expected_ord = ord;
                    expected_chk = rec[13];
                }
                else
                {
                    if (!in_lfn || ord != expected_ord || rec[13] != expected_chk)
                        audit.valid = false;
                }
                static constexpr u32 kOffs[13] = {1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30};
                for (u32 i = 0; i < 13; ++i)
                {
                    const u16 wc = LoadLe16(rec + kOffs[i]);
                    if (wc == 0x0000 || wc == 0xFFFF)
                        break;
                    lfn_buf[static_cast<u32>(ord - 1) * 13u + i] = static_cast<char>(wc & 0x7Fu);
                }
                if (expected_ord > 0)
                    --expected_ord;
                continue;
            }
            if ((rec[11] & 0x08) != 0)
            {
                in_lfn = false;
                continue;
            }

            const std::string sfn11(reinterpret_cast<const char*>(rec), 11);
            const u32 cl = (static_cast<u32>(LoadLe16(rec + 20)) << 16) | static_cast<u32>(LoadLe16(rec + 26));
            if (sfn11 == ".          ")
            {
                audit.dot_cluster = cl;
                in_lfn = false;
                continue;
            }
            if (sfn11 == "..         ")
            {
                audit.dotdot_cluster = cl;
                in_lfn = false;
                continue;
            }

            audit.raw_sfns.push_back(sfn11);
            if (in_lfn)
            {
                const u8 actual_chk = fs::fat32::internal::ComputeLfnChecksum(rec);
                if (expected_ord != 0 || actual_chk != expected_chk)
                    audit.valid = false;
                audit.visible_names.emplace_back(lfn_buf);
                in_lfn = false;
            }
            else
            {
                char short_str[13] = {};
                fs::fat32::internal::FormatShortName(rec, short_str);
                audit.visible_names.emplace_back(short_str);
            }
        }
        cluster = ReadFatDirect(v, cluster);
    }
    return audit;
}

} // namespace

// =========================================================================
// Minimal hosted shims backing kernel/fs/fat32_{dir,lookup,read,write,create}.cpp
// =========================================================================

namespace duetos
{
namespace
{
// Live KMalloc blocks (address -> bytes).
std::map<const u8*, u64> g_heap_blocks;
std::mutex g_heap_lock;

// The kernel direct-map DMA contract: every FAT32 transfer uses `g_scratch` or
// a KMalloc block (never a caller / stack buffer outside the direct map).
bool DmaBufferAllowed(const void* buf, std::size_t bytes)
{
    const auto* b = static_cast<const u8*>(buf);
    const u8* lo = fs::fat32::internal::g_scratch;
    const u8* hi = lo + sizeof(fs::fat32::internal::g_scratch);
    if (b >= lo && b <= hi && bytes <= static_cast<std::size_t>(hi - b))
        return true;
    const std::lock_guard<std::mutex> lock(g_heap_lock);
    auto it = g_heap_blocks.upper_bound(b);
    if (it == g_heap_blocks.begin())
        return false;
    --it;
    const u64 at = static_cast<u64>(b - it->first);
    return at < it->second && bytes <= it->second - at;
}
} // namespace
} // namespace duetos

namespace duetos::drivers::storage
{

i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    if (handle >= 2 || buf == nullptr)
        return -1;
    const std::size_t bytes = static_cast<std::size_t>(count) * kSectorBytes;
    if (!DmaBufferAllowed(buf, bytes))
        g_dma_buf_outside_scratch.store(true, std::memory_order_relaxed);
    const RamDisk& d = g_disks[handle];
    if (d.inject_read_error || lba > d.sector_count || count > d.sector_count - lba)
        return -1;
    std::memcpy(buf, &d.bytes[static_cast<std::size_t>(lba) * kSectorBytes], bytes);
    return 0;
}

i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    if (handle >= 2 || buf == nullptr)
        return -1;
    const std::size_t bytes = static_cast<std::size_t>(count) * kSectorBytes;
    if (!DmaBufferAllowed(buf, bytes))
        g_dma_buf_outside_scratch.store(true, std::memory_order_relaxed);
    RamDisk& d = g_disks[handle];
    if (d.inject_write_error || lba > d.sector_count || count > d.sector_count - lba)
        return -1;
    std::memcpy(&d.bytes[static_cast<std::size_t>(lba) * kSectorBytes], buf, bytes);
    return 0;
}

i32 BlockDeviceFlush(u32 handle)
{
    if (handle >= 2)
        return -1;
    ++g_disks[handle].flush_count;
    return 0;
}

bool BlockDeviceSupportsDiscard(u32 /*handle*/)
{
    return false;
}

i32 BlockDeviceDiscard(u32 /*handle*/, u64 /*lba*/, u32 /*count*/)
{
    return 0;
}

} // namespace duetos::drivers::storage

namespace duetos::mm
{

void* KMalloc(u64 bytes)
{
    void* const p = std::malloc(static_cast<std::size_t>(bytes == 0 ? 1 : bytes));
    const std::lock_guard<std::mutex> lock(g_heap_lock);
    g_heap_blocks[static_cast<const u8*>(p)] = bytes;
    return p;
}

void KFree(void* ptr)
{
    {
        const std::lock_guard<std::mutex> lock(g_heap_lock);
        g_heap_blocks.erase(static_cast<const u8*>(ptr));
    }
    std::free(ptr);
}

} // namespace duetos::mm

namespace duetos::core
{

void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogA(LogLevel, LogArea, const char*, const char*, const char*, u32) {}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
void LogAWithString(LogLevel, LogArea, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogAWith2Values(LogLevel, LogArea, const char*, const char*, const char*, u64, const char*, u64, const char*, u32)
{
}

} // namespace duetos::core

namespace duetos::fs::fat32::internal
{

u8 g_scratch[4096] = {};

Fat32Guard::Fat32Guard() : owns_(true)
{
    g_fat32_test_mutex.lock();
}

Fat32Guard::~Fat32Guard()
{
    if (owns_)
        g_fat32_test_mutex.unlock();
}

void VZero(void* p, u64 n)
{
    std::memset(p, 0, static_cast<std::size_t>(n));
}

void CopyEntry(DirEntry& dst, const DirEntry& src)
{
    std::memcpy(&dst, &src, sizeof(DirEntry));
}

u16 LeU16(const u8* p)
{
    return LoadLe16(p);
}

u32 LeU32(const u8* p)
{
    return LoadLe32(p);
}

bool ReadSector(u32 handle, u64 lba)
{
    return drivers::storage::BlockDeviceRead(handle, lba, 1, g_scratch) == 0;
}

void Fat32InvalidateFatCache()
{
    Fat32InvalidateClusterCursorCache();
}

u32 ReadFatEntry(const Volume& v, u32 cluster)
{
    const u64 byte_off = static_cast<u64>(cluster) * 4;
    const u64 sec_off = byte_off / v.bytes_per_sector;
    const u32 byte_in_sec = static_cast<u32>(byte_off % v.bytes_per_sector);
    const u64 lba = static_cast<u64>(v.reserved_sectors) + sec_off;
    if (!ReadSector(v.block_handle, lba))
        return 0x0FFFFFFFu;
    return LeU32(g_scratch + byte_in_sec) & 0x0FFFFFFFu;
}

// Stub of fat32.cpp's ReadFatLink over this file's FAT reader: the same
// classification (End / Next / Error for a failed read, free, reserved, bad
// or out-of-range link).
FatLink ReadFatLink(const Volume& v, u32 cluster, u32* out_next)
{
    const u64 cluster_end = (static_cast<u64>(v.total_sectors) - v.data_start_sector) / v.sectors_per_cluster + 2u;
    if (cluster < 2 || cluster >= cluster_end)
        return FatLink::Error;
    const u64 byte_off = static_cast<u64>(cluster) * 4;
    const u64 lba = static_cast<u64>(v.reserved_sectors) + byte_off / v.bytes_per_sector;
    if (!ReadSector(v.block_handle, lba))
        return FatLink::Error;
    const u32 entry = LeU32(g_scratch + byte_off % v.bytes_per_sector) & 0x0FFFFFFFu;
    if (entry >= 0x0FFFFFF8u)
        return FatLink::End;
    if (entry < 2 || entry >= cluster_end)
        return FatLink::Error;
    *out_next = entry;
    return FatLink::Next;
}

} // namespace duetos::fs::fat32::internal

// =========================================================================
// Test cases
// =========================================================================

namespace
{

void TestGodotUserLogsSequence()
{
    using namespace duetos;
    using namespace duetos::fs::fat32;

    Volume v = MakeTestVolume(/*handle=*/0, /*sectors_per_cluster=*/8, /*data_clusters=*/128);

    // Prime negative path cache exactly as Godot's dir_exists + CreateDirectoryW do.
    DirEntry entry{};
    EXPECT_FALSE(Fat32LookupPath(&v, "/material_maker_2", &entry));
    EXPECT_FALSE(Fat32LookupPath(&v, "/material_maker_2/logs", &entry));
    EXPECT_FALSE(Fat32LookupPath(&v, "/material_maker_2/logs/godot.log", &entry));

    // Create `/material_maker_2` then `/material_maker_2/logs` then `godot.log`.
    EXPECT_TRUE(Fat32MkdirAtPath(&v, "/material_maker_2"));
    EXPECT_TRUE(Fat32LookupPath(&v, "/material_maker_2", &entry));
    EXPECT_EQ(std::string(entry.name), std::string("material_maker_2"));
    EXPECT_TRUE((entry.attributes & 0x10u) != 0);
    const u32 mm_cluster = entry.first_cluster;
    EXPECT_TRUE(mm_cluster >= 2);

    // Verify `.` and `..` on disk for root child (`..` MUST be 0 per FAT32 spec).
    const RawDirAudit mm_audit = AuditRawDirOnDisk(v, mm_cluster);
    EXPECT_TRUE(mm_audit.valid);
    EXPECT_EQ(mm_audit.dot_cluster, mm_cluster);
    EXPECT_EQ(mm_audit.dotdot_cluster, 0u);

    EXPECT_TRUE(Fat32MkdirAtPath(&v, "/material_maker_2/logs"));
    EXPECT_TRUE(Fat32LookupPath(&v, "/material_maker_2/logs", &entry));
    EXPECT_EQ(std::string(entry.name), std::string("logs"));
    EXPECT_TRUE((entry.attributes & 0x10u) != 0);
    const u32 logs_cluster = entry.first_cluster;
    EXPECT_TRUE(logs_cluster >= 2 && logs_cluster != mm_cluster);

    // Verify `.` and `..` on disk for nested child (`..` MUST point to parent).
    const RawDirAudit logs_audit = AuditRawDirOnDisk(v, logs_cluster);
    EXPECT_TRUE(logs_audit.valid);
    EXPECT_EQ(logs_audit.dot_cluster, logs_cluster);
    EXPECT_EQ(logs_audit.dotdot_cluster, mm_cluster);

    // Create + append + read back `/material_maker_2/logs/godot.log`.
    const char kLine1[] = "Godot Engine v4.3.stable\n";
    const char kLine2[] = "Vulkan/GL viewport ready\n";
    EXPECT_EQ(Fat32CreateAtPath(&v, "/material_maker_2/logs/godot.log", kLine1, sizeof(kLine1) - 1),
              static_cast<i64>(sizeof(kLine1) - 1));
    EXPECT_EQ(Fat32AppendAtPath(&v, "/material_maker_2/logs/godot.log", kLine2, sizeof(kLine2) - 1),
              static_cast<i64>(sizeof(kLine2) - 1));

    EXPECT_TRUE(Fat32LookupPath(&v, "/material_maker_2/logs/godot.log", &entry));
    EXPECT_EQ(std::string(entry.name), std::string("godot.log"));
    EXPECT_EQ(entry.size_bytes, static_cast<u32>((sizeof(kLine1) - 1) + (sizeof(kLine2) - 1)));

    char readback[128] = {};
    EXPECT_EQ(Fat32ReadFile(&v, &entry, readback, sizeof(readback)), static_cast<i64>(entry.size_bytes));
    EXPECT_EQ(std::string(readback), std::string(kLine1) + std::string(kLine2));

    // Audit LFN checksums and SFNs in root, `/material_maker_2`, and `/material_maker_2/logs`.
    const RawDirAudit root_audit = AuditRawDirOnDisk(v, v.root_cluster);
    EXPECT_TRUE(root_audit.valid);
    EXPECT_EQ(root_audit.visible_names.size(), 1u);
    EXPECT_EQ(root_audit.visible_names[0], std::string("material_maker_2"));
    EXPECT_EQ(root_audit.raw_sfns[0], std::string("MATERI~1   "));

    const RawDirAudit logs_after = AuditRawDirOnDisk(v, logs_cluster);
    EXPECT_TRUE(logs_after.valid);
    EXPECT_EQ(logs_after.visible_names.size(), 1u);
    EXPECT_EQ(logs_after.visible_names[0], std::string("godot.log"));
    EXPECT_EQ(logs_after.raw_sfns[0], std::string("GODOT~1 LOG"));
}

void TestSfnCollisionAvoidanceAndTails()
{
    using namespace duetos;
    using namespace duetos::fs::fat32;

    Volume v = MakeTestVolume(/*handle=*/0, /*sectors_per_cluster=*/8, /*data_clusters=*/256);

    // 15 sibling LFN directories sharing the same 6-char prefix ("material_maker_1".."15").
    // Before the fix, GenerateUniqueSfn collided on "MATERI~1" for all siblings and
    // capped tails at 9.
    for (int i = 1; i <= 15; ++i)
    {
        const std::string path = "/material_maker_" + std::to_string(i);
        EXPECT_TRUE(Fat32MkdirAtPath(&v, path.c_str()));
    }

    // 12 sibling LFN files sharing prefix + extension ("shader_cache_entry_01.bin".."12.bin").
    for (int i = 1; i <= 12; ++i)
    {
        const std::string path = "/shader_cache_entry_" + std::to_string(i) + ".bin";
        const std::string payload = "shader#" + std::to_string(i);
        EXPECT_EQ(Fat32CreateAtPath(&v, path.c_str(), payload.data(), payload.size()),
                  static_cast<i64>(payload.size()));
    }

    // Audit every raw 11-byte SFN in root: ALL 27 must be strictly unique!
    const RawDirAudit root_audit = AuditRawDirOnDisk(v, v.root_cluster);
    EXPECT_TRUE(root_audit.valid);
    EXPECT_EQ(root_audit.raw_sfns.size(), 27u);
    const std::set<std::string> unique_sfns(root_audit.raw_sfns.begin(), root_audit.raw_sfns.end());
    EXPECT_EQ(unique_sfns.size(), 27u);
    EXPECT_TRUE(unique_sfns.count("MATERI~1   ") == 1);
    EXPECT_TRUE(unique_sfns.count("MATERI~9   ") == 1);
    EXPECT_TRUE(unique_sfns.count("MATER~10   ") == 1);
    EXPECT_TRUE(unique_sfns.count("MATER~15   ") == 1);
    EXPECT_TRUE(unique_sfns.count("SHADER~1BIN") == 1);
    EXPECT_TRUE(unique_sfns.count("SHADE~12BIN") == 1);

    // Creating a pure-SFN file colliding with an existing LFN's short alias must fail.
    EXPECT_EQ(Fat32CreateAtPath(&v, "/MATERI~1", "x", 1), -1);
    // Case-insensitive duplicate visible names must fail.
    EXPECT_FALSE(Fat32MkdirAtPath(&v, "/MATERIAL_MAKER_2"));
    EXPECT_EQ(Fat32CreateAtPath(&v, "/SHADER_CACHE_ENTRY_1.BIN", "x", 1), -1);

    // Every single one of the 15 dirs and 12 files resolves cleanly by LFN.
    for (int i = 1; i <= 15; ++i)
    {
        DirEntry e{};
        const std::string path = "/material_maker_" + std::to_string(i);
        EXPECT_TRUE(Fat32LookupPath(&v, path.c_str(), &e));
        EXPECT_EQ(std::string(e.name), std::string("material_maker_") + std::to_string(i));
    }
    for (int i = 1; i <= 12; ++i)
    {
        DirEntry e{};
        const std::string path = "/shader_cache_entry_" + std::to_string(i) + ".bin";
        EXPECT_TRUE(Fat32LookupPath(&v, path.c_str(), &e));
        char buf[32] = {};
        EXPECT_EQ(Fat32ReadFile(&v, &e, buf, sizeof(buf)), static_cast<i64>(e.size_bytes));
        EXPECT_EQ(std::string(buf), std::string("shader#") + std::to_string(i));
    }
}

void TestSpecialNamesLongBasenamesAndDeepPaths()
{
    using namespace duetos;
    using namespace duetos::fs::fat32;

    Volume v = MakeTestVolume(/*handle=*/0, /*sectors_per_cluster=*/8, /*data_clusters=*/256);

    // Dotfiles / dot-directories (Godot's `.godot` cache dir + uppercase `.CFG`).
    EXPECT_TRUE(Fat32MkdirAtPath(&v, "/.godot"));
    EXPECT_EQ(Fat32CreateAtPath(&v, "/.godot/.CFG", "k=v", 3), 3);
    DirEntry e{};
    EXPECT_TRUE(Fat32LookupPath(&v, "/.godot/.CFG", &e));
    EXPECT_EQ(std::string(e.name), std::string(".CFG"));

    // Uppercase names with spaces, symbols (`+`, `[`, `]`), and trailing dot (`FOO.`).
    EXPECT_TRUE(Fat32MkdirAtPath(&v, "/MY DIR"));
    EXPECT_EQ(Fat32CreateAtPath(&v, "/MY DIR/A+B [1].TXT", "ok", 2), 2);
    EXPECT_TRUE(Fat32LookupPath(&v, "/MY DIR/A+B [1].TXT", &e));
    EXPECT_EQ(std::string(e.name), std::string("A+B [1].TXT"));

    EXPECT_EQ(Fat32CreateAtPath(&v, "/FOO.", "dot", 3), 3);
    EXPECT_TRUE(Fat32LookupPath(&v, "/FOO.", &e));
    EXPECT_EQ(std::string(e.name), std::string("FOO."));

    // Valid LFN composed purely of non-SFN characters ("+++") gets `_~1` SFN fallback.
    EXPECT_EQ(Fat32CreateAtPath(&v, "/+++", "p", 1), 1);
    EXPECT_TRUE(Fat32LookupPath(&v, "/+++", &e));
    EXPECT_EQ(std::string(e.name), std::string("+++"));

    // Illegal FAT names must fail closed.
    EXPECT_FALSE(Fat32MkdirAtPath(&v, "/bad:name"));
    EXPECT_FALSE(Fat32MkdirAtPath(&v, "/bad*name"));
    EXPECT_FALSE(Fat32MkdirAtPath(&v, "/bad?name"));
    EXPECT_FALSE(Fat32MkdirAtPath(&v, "/bad<name>"));
    EXPECT_FALSE(Fat32MkdirAtPath(&v, "/."));
    EXPECT_FALSE(Fat32MkdirAtPath(&v, "/.."));
    EXPECT_FALSE(Fat32MkdirAtPath(&v, "/   "));
    EXPECT_FALSE(Fat32MkdirAtPath(&v, "/..."));
    EXPECT_EQ(Fat32CreateAtPath(&v, "/bad|file", "x", 1), -1);

    // Basename > 64 chars (80 chars) — previously rejected by char basename[64].
    const std::string long_dir = "/long_directory_name_exceeding_sixty_four_bytes_for_real_world_game_engine_cache";
    EXPECT_TRUE(long_dir.size() - 1 > 64);
    EXPECT_TRUE(Fat32MkdirAtPath(&v, long_dir.c_str()));
    EXPECT_TRUE(Fat32LookupPath(&v, long_dir.c_str(), &e));
    EXPECT_EQ(std::string(e.name), long_dir.substr(1));

    const std::string long_file =
        long_dir + "/long_filename_exceeding_sixty_four_bytes_material_maker_shader_pipeline_v1.bin";
    EXPECT_EQ(Fat32CreateAtPath(&v, long_file.c_str(), "hello", 5), 5);
    EXPECT_EQ(Fat32AppendAtPath(&v, long_file.c_str(), "_world", 6), 6);
    EXPECT_EQ(Fat32WriteAtPath(&v, long_file.c_str(), 5, "!", 1), 1);
    EXPECT_EQ(Fat32TruncateAtPath(&v, long_file.c_str(), 6), 6);
    EXPECT_TRUE(Fat32LookupPath(&v, long_file.c_str(), &e));
    EXPECT_EQ(e.size_bytes, 6u);
    char buf[16] = {};
    EXPECT_EQ(Fat32ReadFile(&v, &e, buf, sizeof(buf)), 6);
    EXPECT_EQ(std::string(buf), std::string("hello!"));
    EXPECT_TRUE(Fat32DeleteAtPath(&v, long_file.c_str()));
    EXPECT_TRUE(Fat32RmdirAtPath(&v, long_dir.c_str()));

    // Deep nested parent path > 128 chars — previously rejected by parent_path[128].
    const std::string d1 = "/nested_level_one_godot_engine_userdata";
    const std::string d2 = d1 + "/nested_level_two_material_maker_cache";
    const std::string d3 = d2 + "/nested_level_three_shader_pipelines_v4";
    const std::string d4 = d3 + "/nested_level_four_compiled_artifacts";
    EXPECT_TRUE(d4.size() > 140);
    EXPECT_TRUE(Fat32MkdirAtPath(&v, d1.c_str()));
    EXPECT_TRUE(Fat32MkdirAtPath(&v, d2.c_str()));
    EXPECT_TRUE(Fat32MkdirAtPath(&v, d3.c_str()));
    EXPECT_TRUE(Fat32MkdirAtPath(&v, d4.c_str()));
    const std::string deep_file = d4 + "/deep.log";
    EXPECT_EQ(Fat32CreateAtPath(&v, deep_file.c_str(), "deep-ok", 7), 7);
    EXPECT_TRUE(Fat32LookupPath(&v, deep_file.c_str(), &e));
    EXPECT_EQ(e.size_bytes, 7u);
    EXPECT_TRUE(Fat32DeleteAtPath(&v, deep_file.c_str()));

    // Root directory lookup & mutator fail-closed checks.
    DirEntry root_e{};
    EXPECT_TRUE(Fat32LookupPath(&v, "/", &root_e));
    EXPECT_TRUE((root_e.attributes & 0x10u) != 0);
    EXPECT_EQ(root_e.first_cluster, v.root_cluster);
    EXPECT_TRUE(Fat32LookupPath(&v, "", &root_e));
    EXPECT_EQ(root_e.first_cluster, v.root_cluster);
    EXPECT_FALSE(Fat32MkdirAtPath(&v, "/"));
    EXPECT_EQ(Fat32CreateAtPath(&v, "/", "x", 1), -1);
    EXPECT_FALSE(Fat32DeleteAtPath(&v, "/"));
    EXPECT_FALSE(Fat32RmdirAtPath(&v, "/"));
}

// Unlink is for files. Removing a folder's record this way would leave whatever
// it holds in clusters no record reaches (seen live: a lost cluster per
// DeleteFile on a folder with one file in it).
void TestUnlinkRefusesDirectories()
{
    using namespace duetos;
    using namespace duetos::fs::fat32;

    Volume v = MakeTestVolume(/*handle=*/0, /*sectors_per_cluster=*/1, /*data_clusters=*/128);
    EXPECT_TRUE(Fat32MkdirAtPath(&v, "/EMPTY"));
    EXPECT_TRUE(Fat32MkdirAtPath(&v, "/Full Folder"));
    EXPECT_EQ(Fat32CreateAtPath(&v, "/Full Folder/inner.txt", "inner-file", 10), 10);
    EXPECT_TRUE(Fat32MkdirAtPath(&v, "/Full Folder/sub"));
    const std::vector<u8> before = g_disks[0].bytes;

    const auto allow_all = [](const Volume*, const DirEntry&, void*) { return true; };
    for (const char* dir : {"/EMPTY", "/Full Folder", "/Full Folder/sub"})
    {
        EXPECT_FALSE(Fat32DeleteAtPath(&v, dir));
        EXPECT_TRUE(Fat32DeleteAtPathIf(&v, dir, allow_all, nullptr) == Fat32GuardedStatus::Failed);
        EXPECT_TRUE(Fat32DeleteAtPathIf(&v, dir, nullptr, nullptr) == Fat32GuardedStatus::Failed);
        DirEntry e{};
        EXPECT_TRUE(Fat32LookupPath(&v, dir, &e));
    }
    EXPECT_FALSE(Fat32DeleteInRoot(&v, "EMPTY"));
    EXPECT_FALSE(Fat32DeleteInRoot(&v, "Full Folder"));
    EXPECT_TRUE(g_disks[0].bytes == before); // not one record or FAT entry changed

    // The ordinary order still gives every cluster back.
    EXPECT_TRUE(Fat32DeleteAtPath(&v, "/Full Folder/inner.txt"));
    EXPECT_TRUE(Fat32RmdirAtPath(&v, "/Full Folder/sub"));
    EXPECT_TRUE(Fat32RmdirAtPath(&v, "/Full Folder"));
    EXPECT_TRUE(Fat32RmdirAtPath(&v, "/EMPTY"));
    for (u32 cluster = 3; cluster < 130; ++cluster)
        EXPECT_EQ(ReadFatDirect(v, cluster), 0u);
}

void TestDeletedSlotReuseAndDirGrowth()
{
    using namespace duetos;
    using namespace duetos::fs::fat32;

    // 1 sector/cluster (512 B = 16 directory slots per cluster) forces tight
    // interior 0xE5 reuse AND multi-cluster directory growth immediately.
    Volume v = MakeTestVolume(/*handle=*/1, /*sectors_per_cluster=*/1, /*data_clusters=*/128);

    EXPECT_TRUE(Fat32MkdirAtPath(&v, "/rot"));
    DirEntry rot{};
    EXPECT_TRUE(Fat32LookupPath(&v, "/rot", &rot));
    EXPECT_EQ(CountChainClusters(v, rot.first_cluster), 1u);

    // Create 4 LFN files (each takes 3 slots: 2 LFN + 1 SFN). With `.` and `..`
    // that uses 2 + 12 = 14 of the 16 slots in cluster 1.
    EXPECT_EQ(Fat32CreateAtPath(&v, "/rot/log_entry_alpha_01.txt", "a", 1), 1);
    EXPECT_EQ(Fat32CreateAtPath(&v, "/rot/log_entry_bravo_02.txt", "b", 1), 1);
    EXPECT_EQ(Fat32CreateAtPath(&v, "/rot/log_entry_charl_03.txt", "c", 1), 1);
    EXPECT_EQ(Fat32CreateAtPath(&v, "/rot/log_entry_delta_04.txt", "d", 1), 1);
    EXPECT_EQ(CountChainClusters(v, rot.first_cluster), 1u);

    // Delete #2 (interior 3-slot 0xE5 hole while #3 and #4 remain live after it).
    EXPECT_TRUE(Fat32DeleteAtPath(&v, "/rot/log_entry_bravo_02.txt"));
    EXPECT_FALSE(Fat32LookupPath(&v, "/rot/log_entry_bravo_02.txt", &rot));

    // Create a replacement 3-slot LFN file: must reuse the interior 0xE5 hole
    // without growing the directory cluster chain and without clobbering #3/#4.
    EXPECT_EQ(Fat32CreateAtPath(&v, "/rot/log_entry_reuse_05.txt", "r", 1), 1);
    EXPECT_TRUE(Fat32LookupPath(&v, "/rot", &rot));
    EXPECT_EQ(CountChainClusters(v, rot.first_cluster), 1u);

    DirEntry e{};
    EXPECT_TRUE(Fat32LookupPath(&v, "/rot/log_entry_alpha_01.txt", &e));
    EXPECT_TRUE(Fat32LookupPath(&v, "/rot/log_entry_reuse_05.txt", &e));
    EXPECT_TRUE(Fat32LookupPath(&v, "/rot/log_entry_charl_03.txt", &e));
    EXPECT_TRUE(Fat32LookupPath(&v, "/rot/log_entry_delta_04.txt", &e));

    // Now force directory growth into cluster 2 via a new LFN entry AND a
    // 1-slot pure-SFN entry (after filling slots 14..15 with 2 pure SFNs).
    EXPECT_EQ(Fat32CreateAtPath(&v, "/rot/S1.TXT", "1", 1), 1);
    EXPECT_EQ(Fat32CreateAtPath(&v, "/rot/S2.TXT", "2", 1), 1);
    EXPECT_EQ(CountChainClusters(v, rot.first_cluster), 1u);
    // Cluster 1 is now 100% full (16/16 live slots). Next 1-slot pure-SFN
    // create MUST grow the directory chain instead of failing!
    EXPECT_EQ(Fat32CreateAtPath(&v, "/rot/S3.TXT", "3", 1), 1);
    EXPECT_EQ(CountChainClusters(v, rot.first_cluster), 2u);
    EXPECT_TRUE(Fat32LookupPath(&v, "/rot/S3.TXT", &e));

    // Non-empty rmdir must fail; deleting all entries then rmdir must succeed.
    EXPECT_FALSE(Fat32RmdirAtPath(&v, "/rot"));
    EXPECT_TRUE(Fat32DeleteAtPath(&v, "/rot/log_entry_alpha_01.txt"));
    EXPECT_TRUE(Fat32DeleteAtPath(&v, "/rot/log_entry_reuse_05.txt"));
    EXPECT_TRUE(Fat32DeleteAtPath(&v, "/rot/log_entry_charl_03.txt"));
    EXPECT_TRUE(Fat32DeleteAtPath(&v, "/rot/log_entry_delta_04.txt"));
    EXPECT_TRUE(Fat32DeleteAtPath(&v, "/rot/S1.TXT"));
    EXPECT_TRUE(Fat32DeleteAtPath(&v, "/rot/S2.TXT"));
    EXPECT_TRUE(Fat32DeleteAtPath(&v, "/rot/S3.TXT"));
    EXPECT_TRUE(Fat32RmdirAtPath(&v, "/rot"));
    EXPECT_FALSE(Fat32LookupPath(&v, "/rot", &e));

    const RawDirAudit root_audit = AuditRawDirOnDisk(v, v.root_cluster);
    EXPECT_TRUE(root_audit.valid);
    EXPECT_EQ(root_audit.visible_names.size(), 0u);
}

void TestConcurrentLookupAndMkdirTsan()
{
    using namespace duetos;
    using namespace duetos::fs::fat32;

    Volume v = MakeTestVolume(/*handle=*/0, /*sectors_per_cluster=*/8, /*data_clusters=*/256);
    EXPECT_TRUE(Fat32MkdirAtPath(&v, "/material_maker_2"));
    EXPECT_TRUE(Fat32MkdirAtPath(&v, "/material_maker_2/logs"));

    std::atomic<bool> stop{false};
    std::vector<std::thread> readers;
    for (int t = 0; t < 3; ++t)
    {
        readers.emplace_back(
            [&v, &stop, t]()
            {
                const char* probes[4] = {
                    "/material_maker_2",
                    "/material_maker_2/logs",
                    "/material_maker_2/logs/godot.log",
                    "/material_maker_2/transient_dir",
                };
                DirEntry e{};
                int iter = 0;
                while (!stop.load(std::memory_order_acquire))
                {
                    (void)Fat32LookupPath(&v, probes[(iter + t) & 3], &e);
                    ++iter;
                }
            });
    }

    for (int round = 0; round < 25; ++round)
    {
        EXPECT_TRUE(Fat32MkdirAtPath(&v, "/material_maker_2/transient_dir"));
        EXPECT_EQ(Fat32CreateAtPath(&v, "/material_maker_2/logs/godot.log", "tick", 4), 4);
        EXPECT_EQ(Fat32AppendAtPath(&v, "/material_maker_2/logs/godot.log", "!", 1), 1);
        EXPECT_TRUE(Fat32DeleteAtPath(&v, "/material_maker_2/logs/godot.log"));
        EXPECT_TRUE(Fat32RmdirAtPath(&v, "/material_maker_2/transient_dir"));
    }

    stop.store(true, std::memory_order_release);
    for (auto& th : readers)
        th.join();

    // Post-barrier state must reflect the exact final mutations with zero stale cache hits.
    DirEntry e{};
    EXPECT_TRUE(Fat32LookupPath(&v, "/material_maker_2/logs", &e));
    EXPECT_FALSE(Fat32LookupPath(&v, "/material_maker_2/logs/godot.log", &e));
    EXPECT_FALSE(Fat32LookupPath(&v, "/material_maker_2/transient_dir", &e));
}

void TestFullClusterReadsBounceThroughDirectMapScratch()
{
    using namespace duetos;
    using namespace duetos::fs::fat32;

    // Exercise both 512 B (1 sec/cluster, e.g. 48 MiB volume) and 4 KiB
    // (8 sec/cluster) geometries with full-cluster 4 KiB stack-buffer reads
    // via both Fat32ReadAt and Fat32ReadFile. Previously both functions passed
    // `dst + written` directly into BlockDeviceRead on full-cluster chunks,
    // panicking VirtToPhys when `dst` lived on a kernel task stack.
    constexpr u32 kFileLen = 7770; // matches SparkEngine settings.ini size
    std::vector<u8> payload(kFileLen);
    for (u32 i = 0; i < kFileLen; ++i)
        payload[i] = static_cast<u8>((i * 37u + 11u) & 0xFFu);

    const u32 spcs[2] = {1u, 8u};
    for (u32 idx = 0; idx < 2; ++idx)
    {
        Volume v = MakeTestVolume(/*handle=*/idx, /*sectors_per_cluster=*/spcs[idx], /*data_clusters=*/128);
        EXPECT_EQ(Fat32CreateAtPath(&v, "/settings.ini", payload.data(), payload.size()),
                  static_cast<i64>(payload.size()));
        DirEntry e{};
        EXPECT_TRUE(Fat32LookupPath(&v, "/settings.ini", &e));
        EXPECT_EQ(e.size_bytes, kFileLen);

        // Read in 4 KiB chunks into a stack buffer via Fat32ReadAt (exact
        // `ReadToUserForProcess` `u8 stage[4096]` pattern).
        u8 stack_stage[4096];
        u32 off = 0;
        while (off < kFileLen)
        {
            const i64 got = Fat32ReadAt(&v, &e, off, stack_stage, sizeof(stack_stage));
            EXPECT_TRUE(got > 0);
            for (i64 k = 0; k < got; ++k)
                EXPECT_EQ(stack_stage[k], payload[off + static_cast<u32>(k)]);
            off += static_cast<u32>(got);
        }
        EXPECT_EQ(off, kFileLen);

        // Also read the full multi-cluster file into a stack buffer via Fat32ReadFile.
        u8 stack_full[8192];
        EXPECT_EQ(Fat32ReadFile(&v, &e, stack_full, sizeof(stack_full)), static_cast<i64>(kFileLen));
        EXPECT_EQ(std::memcmp(stack_full, payload.data(), kFileLen), 0);
    }
    EXPECT_FALSE(g_dma_buf_outside_scratch.load(std::memory_order_relaxed));
}

} // namespace

int main()
{
    TestGodotUserLogsSequence();
    TestSfnCollisionAvoidanceAndTails();
    TestSpecialNamesLongBasenamesAndDeepPaths();
    TestUnlinkRefusesDirectories();
    TestDeletedSlotReuseAndDirGrowth();
    TestFullClusterReadsBounceThroughDirectMapScratch();
    TestConcurrentLookupAndMkdirTsan();
    EXPECT_FALSE(g_dma_buf_outside_scratch.load(std::memory_order_relaxed));
    return duetos_host_test::finish_main("fat32_lfn_mkdir");
}
