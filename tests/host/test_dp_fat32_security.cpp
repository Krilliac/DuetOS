/*
 * Hosted security & correctness regression tests for FIX-dp-fat32-ntfs-route
 * (FAT32 surface):
 *   - db:s23:00: FAT32 file I/O cannot escape the BPB-declared volume and
 *     ProbeImpl constrains BlockOwnedRegionAdd to v.total_sectors.
 *   - gm:s23:04: Fat32RenameAtPathOverwrite never destroys the existing
 *     destination when a write/flush fails before commit, and preserves
 *     POSIX open-handle orphan + forward tracking on successful overwrite.
 *   - gm:s23:05: Fat32OwnedRegistry handles colliding block handles without
 *     eviction, Fat32Format registers formatted handles, forged markers on
 *     unregistered handles are refused under enforcement, and kernel boot
 *     wires SetGenerationSource + SetEnforced(true) while excluding USB MSC.
 *   - gm:s23:11: Fat32ReplaceAtPathPreservingOld rejects non-canonical path
 *     aliases (./, //, trailing /) without deleting the live file.
 *   - gm:s23:22: Fat32Trim skips v->root_cluster even if FAT[root_cluster] == 0.
 *   - The file operations (delete, truncate, append, write) refuse a directory;
 *     only Fat32RmdirAtPath removes one, and only when it is empty.
 */

#include "drivers/storage/block.h"
#include "fs/fat32.h"
#include "fs/fat32_internal.h"
#include "fs/fat32_write_internal.h"
#include "fs/mount.h"
#include "fs/system_reserved.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "mm/kheap.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::fs::fat32;

constexpr u32 kSectorBytes = 512u;
constexpr u32 kMaxDisks = 64u;
constexpr u64 kBpbSectors = 70000ull;
constexpr u64 kBackingSectors = 90000ull;

struct MockDisk
{
    std::map<u64, std::vector<u8>> sectors;
    u64 sector_count = kBackingSectors;
    u32 generation = 1u;
    bool alive = false;
    bool writable = true;
    bool ram_backed = false;
    bool supports_discard = false;
    const char* name = "ahci0";
    u64 max_read_lba = 0;
    u64 max_write_lba = 0;
    u64 oob_read_hits = 0;
    u64 oob_write_hits = 0;
    u64 oob_threshold_lba = ~u64{0};
    u32 write_calls = 0;
    u32 fail_write_at_call = 0xFFFFFFFFu;
    u64 fail_write_lba = ~u64{0};
    u32 flush_calls = 0;
    u32 fail_flush_at_call = 0xFFFFFFFFu;
    std::vector<std::pair<u64, u32>> discards;
};

struct OwnedRegionRec
{
    u32 handle;
    u64 first_lba;
    u64 count;
    std::string tag;
};

MockDisk g_disks[kMaxDisks];
u32 g_disk_count = 0;
std::vector<OwnedRegionRec> g_owned_regions;

u64 g_tracked_pos_a = 0;
u64 g_tracked_gen_a = 0;
u64 g_tracked_pos_b = 0;
u64 g_tracked_gen_b = 0;

bool MockIdentityProbe(u64 pos, u64 gen)
{
    if (g_tracked_pos_a != 0 && pos == g_tracked_pos_a && gen == g_tracked_gen_a)
        return true;
    if (g_tracked_pos_b != 0 && pos == g_tracked_pos_b && gen == g_tracked_gen_b)
        return true;
    return false;
}

u8* SectorForWrite(u32 h, u64 lba)
{
    std::vector<u8>& s = g_disks[h].sectors[lba];
    if (s.empty())
        s.assign(kSectorBytes, 0u);
    return s.data();
}

void ResetAll()
{
    Fat32OwnedRegistrySetEnforced(false);
    for (u32 i = 0; i < kMaxDisks; ++i)
        Fat32OwnedRegistryRemove(i);
    (void)Fat32Shutdown();
    for (u32 i = 0; i < kMaxDisks; ++i)
        g_disks[i] = MockDisk{};
    g_disk_count = 0;
    g_owned_regions.clear();
    g_tracked_pos_a = 0;
    g_tracked_gen_a = 0;
    g_tracked_pos_b = 0;
    g_tracked_gen_b = 0;
}

u32 MakeDisk(u32 handle, u64 sectors, const char* name = "ahci0")
{
    if (handle >= g_disk_count)
        g_disk_count = handle + 1u;
    g_disks[handle] = MockDisk{};
    g_disks[handle].sector_count = sectors;
    g_disks[handle].alive = true;
    g_disks[handle].writable = true;
    g_disks[handle].generation = 1u;
    g_disks[handle].name = name;
    return handle;
}

void PutLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
}

void PutLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24) & 0xFFu);
}

std::string ReadRepoFile(const char* rel)
{
    const std::string full = std::string(DUETOS_SOURCE_DIR) + "/" + rel;
    std::ifstream in(full, std::ios::binary);
    if (!in)
        return {};
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

} // namespace

namespace
{
// The disk on a handle is replaced right after this many answers of
// BlockDeviceGeneration from now (0: never).
u32 g_swap_at_generation_read = 0;
} // namespace

namespace duetos::drivers::storage
{

u32 BlockDeviceCount()
{
    return g_disk_count;
}
const char* BlockDeviceName(u32 handle)
{
    if (handle >= kMaxDisks || !g_disks[handle].alive)
        return nullptr;
    return g_disks[handle].name;
}
u32 BlockDeviceSectorSize(u32 handle)
{
    return (handle < kMaxDisks && g_disks[handle].alive) ? kSectorBytes : 0u;
}
u64 BlockDeviceSectorCount(u32 handle)
{
    return (handle < kMaxDisks && g_disks[handle].alive) ? g_disks[handle].sector_count : 0u;
}
u32 BlockDeviceGeneration(u32 handle)
{
    const u32 now = (handle < kMaxDisks && g_disks[handle].alive) ? g_disks[handle].generation : 0u;
    if (g_swap_at_generation_read != 0 && handle < kMaxDisks && --g_swap_at_generation_read == 0)
        g_disks[handle].generation += 2u; // detach, reattach
    return now;
}
bool BlockDeviceIsAlive(u32 handle)
{
    return handle < kMaxDisks && g_disks[handle].alive;
}
bool BlockDeviceIsRamBacked(u32 handle)
{
    return handle < kMaxDisks && g_disks[handle].ram_backed;
}
bool BlockDeviceIsWritable(u32 handle)
{
    return handle < kMaxDisks && g_disks[handle].alive && g_disks[handle].writable;
}
bool BlockDeviceIsPartition(u32)
{
    return false;
}
bool BlockDevicePartitionOf(u32, u32*, u64*)
{
    return false;
}
void BlockOwnedRegionAdd(u32 handle, u64 first_lba, u64 count, const char* tag)
{
    g_owned_regions.push_back(OwnedRegionRec{handle, first_lba, count, tag != nullptr ? tag : ""});
}
i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    if (handle >= kMaxDisks || !g_disks[handle].alive || buf == nullptr)
        return -1;
    MockDisk& d = g_disks[handle];
    if (count == 0 || lba > d.sector_count || count > d.sector_count - lba)
        return -1;
    if (lba + count - 1 > d.max_read_lba)
        d.max_read_lba = lba + count - 1;
    if (lba + count > d.oob_threshold_lba)
        ++d.oob_read_hits;
    for (u32 i = 0; i < count; ++i)
    {
        u8* dst = static_cast<u8*>(buf) + static_cast<std::size_t>(i) * kSectorBytes;
        const auto it = d.sectors.find(lba + i);
        if (it == d.sectors.end())
            std::memset(dst, 0, kSectorBytes);
        else
            std::memcpy(dst, it->second.data(), kSectorBytes);
    }
    return 0;
}
i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    if (handle >= kMaxDisks || !g_disks[handle].alive || !g_disks[handle].writable || buf == nullptr)
        return -1;
    MockDisk& d = g_disks[handle];
    if (count == 0 || lba > d.sector_count || count > d.sector_count - lba)
        return -1;
    if (d.fail_write_lba != ~u64{0} && d.fail_write_lba >= lba && d.fail_write_lba - lba < count)
        return -1;
    if (d.write_calls == d.fail_write_at_call)
    {
        ++d.write_calls;
        return -1;
    }
    ++d.write_calls;
    if (lba + count - 1 > d.max_write_lba)
        d.max_write_lba = lba + count - 1;
    if (lba + count > d.oob_threshold_lba)
        ++d.oob_write_hits;
    for (u32 i = 0; i < count; ++i)
    {
        std::memcpy(SectorForWrite(handle, lba + i),
                    static_cast<const u8*>(buf) + static_cast<std::size_t>(i) * kSectorBytes, kSectorBytes);
    }
    return 0;
}
i32 BlockDeviceFlush(u32 handle)
{
    if (handle >= kMaxDisks || !g_disks[handle].alive)
        return -1;
    MockDisk& d = g_disks[handle];
    if (d.flush_calls == d.fail_flush_at_call)
    {
        ++d.flush_calls;
        return -1;
    }
    ++d.flush_calls;
    return 0;
}
bool BlockDeviceSupportsDiscard(u32 handle)
{
    return handle < kMaxDisks && g_disks[handle].alive && g_disks[handle].supports_discard;
}
i32 BlockDeviceDiscard(u32 handle, u64 lba, u32 count)
{
    if (handle >= kMaxDisks || !g_disks[handle].alive || !g_disks[handle].supports_discard)
        return -1;
    g_disks[handle].discards.emplace_back(lba, count);
    return 0;
}

} // namespace duetos::drivers::storage

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::malloc(static_cast<std::size_t>(bytes == 0 ? 1 : bytes));
}
void KFree(void* ptr)
{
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

// VfsMountForeignFat32ReadOnly from kernel/fs/mount.cpp, with a mount table that is
// full: every backend mount has to be rolled back.
namespace duetos::fs
{
namespace
{
bool ValidMountPoint(const char* p)
{
    return p != nullptr && p[0] == '/';
}
u64 g_mount_asked_for = 0; // incarnation the last mount was tied to
// What another CPU does while the mount table is asked, once.
void (*g_meanwhile)() = nullptr;
MountId g_mount_answer = kInvalidMountId;
MountId MountPinnedImpl(const char*, FsType, u32, u32, u64 expected_mount_incarnation, bool)
{
    g_mount_asked_for = expected_mount_incarnation;
    const MountId answer = g_mount_answer;
    if (void (*other)() = std::exchange(g_meanwhile, nullptr); other != nullptr)
        other();
    return answer;
}
} // namespace
const MountEntry* VfsMountFind(const char*)
{
    return nullptr;
}
#include "dp_fat32_mount_foreign.inc"
} // namespace duetos::fs

namespace
{

// ---------------------------------------------------------------------------
// 1. db:s23:00 -- FAT32 file data cannot escape the BPB-declared volume
// ---------------------------------------------------------------------------
void TestBpbVolumeEscapeBlocked()
{
    ResetAll();
    const u32 h = MakeDisk(0u, kBackingSectors);
    EXPECT_TRUE(Fat32Format(h, kBpbSectors));

    // Plant secret bytes immediately past BPB total_sectors, inside backing device.
    for (u64 lba = kBpbSectors; lba < kBpbSectors + 32; ++lba)
    {
        u8* sec = SectorForWrite(h, lba);
        std::memset(sec, 0xA5, kSectorBytes);
    }

    u32 vol_idx = 99u;
    EXPECT_TRUE(Fat32Probe(h, &vol_idx));
    const Volume* v = Fat32Volume(vol_idx);
    EXPECT_TRUE(v != nullptr);
    if (v == nullptr)
        return;

    // Owned-write region MUST be constrained to BPB total_sectors, not backing device size.
    bool saw_region = false;
    for (const auto& r : g_owned_regions)
    {
        if (r.handle == h && r.tag == "fat32-system")
        {
            saw_region = true;
            EXPECT_EQ(r.first_lba, 0ull);
            EXPECT_EQ(r.count, static_cast<u64>(v->total_sectors));
        }
    }
    EXPECT_TRUE(saw_region);

    // Create a valid file, then tamper its on-disk dirent first_cluster to point
    // past the BPB data cluster end (into lba >= kBpbSectors).
    const u8 payload[16] = {'O', 'K', '!', 0};
    EXPECT_EQ(Fat32CreateAtPath(v, "/ESCAPE.BIN", payload, sizeof(payload)), static_cast<i64>(sizeof(payload)));

    DirEntry orig{};
    EXPECT_TRUE(Fat32LookupPath(v, "/ESCAPE.BIN", &orig));
    EXPECT_TRUE(orig.slot_pos != 0);

    const u32 data_clusters = (v->total_sectors - v->data_start_sector) / v->sectors_per_cluster;
    const u32 oob_cluster = data_clusters + 4u; // strictly >= data_clusters + 2
    const u64 oob_lba = u64(v->data_start_sector) + u64(oob_cluster - 2u) * u64(v->sectors_per_cluster);
    EXPECT_TRUE(oob_lba >= v->total_sectors);
    EXPECT_TRUE(oob_lba + v->sectors_per_cluster <= kBackingSectors);
    std::memset(SectorForWrite(h, oob_lba), 0x5E, kSectorBytes);

    // Patch dirent on disk directly.
    const u64 dir_lba = orig.slot_pos / v->bytes_per_sector;
    const u32 dir_off = static_cast<u32>(orig.slot_pos % v->bytes_per_sector);
    u8* raw = SectorForWrite(h, dir_lba) + dir_off;
    PutLe16(raw + 26, static_cast<u16>(oob_cluster & 0xFFFFu));
    PutLe16(raw + 20, static_cast<u16>((oob_cluster >> 16) & 0xFFFFu));

    // Re-lookup through fresh mount so caches hold the tampered dirent.
    EXPECT_TRUE(Fat32ForgetVolume(h));
    EXPECT_TRUE(Fat32Probe(h, &vol_idx));
    v = Fat32Volume(vol_idx);
    EXPECT_TRUE(v != nullptr);
    if (v == nullptr)
        return;

    DirEntry bad{};
    EXPECT_TRUE(Fat32LookupPath(v, "/ESCAPE.BIN", &bad));
    EXPECT_EQ(bad.first_cluster, oob_cluster);

    g_disks[h].oob_threshold_lba = v->total_sectors;
    g_disks[h].oob_read_hits = 0;
    g_disks[h].oob_write_hits = 0;

    u8 out[64] = {};
    EXPECT_EQ(Fat32ReadFile(v, &bad, out, sizeof(out)), -1);
    EXPECT_EQ(Fat32ReadAt(v, &bad, 0, out, sizeof(out)), -1);

    bool stream_got_bytes = false;
    const bool stream_ok = Fat32ReadFileStream(
        v, &bad,
        [](const u8*, u64 len, void* cx) -> bool
        {
            if (len > 0)
                *static_cast<bool*>(cx) = true;
            return true;
        },
        &stream_got_bytes);
    EXPECT_FALSE(stream_ok);
    EXPECT_FALSE(stream_got_bytes);

    const u8 poison[16] = {0x99, 0x88, 0x77, 0x66};
    EXPECT_EQ(Fat32WriteInPlace(v, &bad, 0, poison, sizeof(poison)), -1);
    EXPECT_EQ(Fat32WriteAtPath(v, "/ESCAPE.BIN", 0, poison, sizeof(poison)), -1);

    EXPECT_EQ(g_disks[h].oob_read_hits, 0ull);
    EXPECT_EQ(g_disks[h].oob_write_hits, 0ull);
    EXPECT_EQ(SectorForWrite(h, oob_lba)[0], 0x5Eu);
}

// ---------------------------------------------------------------------------
// 2. gm:s23:04 -- Fat32RenameAtPathOverwrite preserves dst on any failure
// ---------------------------------------------------------------------------
void TestRenameOverwritePreservesDstOnFailure()
{
    ResetAll();
    (void)Fat32RegisterIdentityProbe(&MockIdentityProbe);
    const u32 h = MakeDisk(0u, kBpbSectors);
    EXPECT_TRUE(Fat32Format(h, kBpbSectors));
    u32 vol_idx = 0;
    EXPECT_TRUE(Fat32Probe(h, &vol_idx));
    const Volume* v = Fat32Volume(vol_idx);
    EXPECT_TRUE(v != nullptr);
    if (v == nullptr)
        return;

    const char kSrcData[] = "NEW_SOURCE_DATA";
    const char kDstData[] = "OLD_PRECIOUS_DST";
    EXPECT_TRUE(Fat32MkdirAtPath(v, "/SDIR"));
    EXPECT_TRUE(Fat32MkdirAtPath(v, "/DDIR"));
    EXPECT_EQ(Fat32CreateAtPath(v, "/SDIR/SRC.BIN", kSrcData, sizeof(kSrcData) - 1),
              static_cast<i64>(sizeof(kSrcData) - 1));
    EXPECT_EQ(Fat32CreateAtPath(v, "/DDIR/DST.BIN", kDstData, sizeof(kDstData) - 1),
              static_cast<i64>(sizeof(kDstData) - 1));

    DirEntry src_e{};
    DirEntry dst_e{};
    EXPECT_TRUE(Fat32LookupPath(v, "/SDIR/SRC.BIN", &src_e));
    EXPECT_TRUE(Fat32LookupPath(v, "/DDIR/DST.BIN", &dst_e));
    const u64 src_lba = src_e.slot_pos / v->bytes_per_sector;
    const u64 dst_lba = dst_e.slot_pos / v->bytes_per_sector;
    EXPECT_TRUE(src_lba != dst_lba);

    // Case 2a: Fail the write on `src_lba` (when DeleteInDir retires src) OR fail
    // the second write in the old delete-then-plant path: dst MUST remain intact!
    g_disks[h].fail_write_lba = src_lba;
    EXPECT_FALSE(Fat32RenameAtPathOverwrite(v, "/SDIR/SRC.BIN", "/DDIR/DST.BIN"));
    g_disks[h].fail_write_lba = ~u64{0};

    DirEntry dst_after{};
    DirEntry src_after{};
    EXPECT_TRUE(Fat32LookupPath(v, "/DDIR/DST.BIN", &dst_after));
    EXPECT_TRUE(Fat32LookupPath(v, "/SDIR/SRC.BIN", &src_after));
    char buf[64] = {};
    EXPECT_EQ(Fat32ReadAt(v, &dst_after, 0, buf, sizeof(buf)), static_cast<i64>(sizeof(kDstData) - 1));
    EXPECT_EQ(std::memcmp(buf, kDstData, sizeof(kDstData) - 1), 0);
    std::memset(buf, 0, sizeof(buf));
    EXPECT_EQ(Fat32ReadAt(v, &src_after, 0, buf, sizeof(buf)), static_cast<i64>(sizeof(kSrcData) - 1));
    EXPECT_EQ(std::memcmp(buf, kSrcData, sizeof(kSrcData) - 1), 0);

    // Case 2b: Fail flush between dst update and src delete -> rollback preserves dst!
    g_disks[h].flush_calls = 0;
    g_disks[h].fail_flush_at_call = 0;
    EXPECT_FALSE(Fat32RenameAtPathOverwrite(v, "/SDIR/SRC.BIN", "/DDIR/DST.BIN"));
    g_disks[h].fail_flush_at_call = 0xFFFFFFFFu;

    EXPECT_TRUE(Fat32LookupPath(v, "/DDIR/DST.BIN", &dst_after));
    EXPECT_TRUE(Fat32LookupPath(v, "/SDIR/SRC.BIN", &src_after));
    std::memset(buf, 0, sizeof(buf));
    EXPECT_EQ(Fat32ReadAt(v, &dst_after, 0, buf, sizeof(buf)), static_cast<i64>(sizeof(kDstData) - 1));
    EXPECT_EQ(std::memcmp(buf, kDstData, sizeof(kDstData) - 1), 0);

    // Case 2c: Happy-path overwrite WITH open handles on both src and old dst!
    g_tracked_pos_a = src_after.slot_pos;
    g_tracked_gen_a = src_after.slot_gen;
    g_tracked_pos_b = dst_after.slot_pos;
    g_tracked_gen_b = dst_after.slot_gen;

    EXPECT_TRUE(Fat32RenameAtPathOverwrite(v, "/SDIR/SRC.BIN", "/DDIR/DST.BIN"));
    DirEntry missing{};
    EXPECT_FALSE(Fat32LookupPath(v, "/SDIR/SRC.BIN", &missing));

    DirEntry dst_new{};
    EXPECT_TRUE(Fat32LookupPath(v, "/DDIR/DST.BIN", &dst_new));
    std::memset(buf, 0, sizeof(buf));
    EXPECT_EQ(Fat32ReadAt(v, &dst_new, 0, buf, sizeof(buf)), static_cast<i64>(sizeof(kSrcData) - 1));
    EXPECT_EQ(std::memcmp(buf, kSrcData, sizeof(kSrcData) - 1), 0);

    // Open handle on old src follows the forward to dst_new!
    DirEntry resolved_src{};
    EXPECT_TRUE(Fat32EntryAtSlot(v, src_after.slot_pos, src_after.slot_gen, &resolved_src));
    std::memset(buf, 0, sizeof(buf));
    EXPECT_EQ(Fat32ReadFile(v, &src_after, buf, sizeof(buf)), static_cast<i64>(sizeof(kSrcData) - 1));
    EXPECT_EQ(std::memcmp(buf, kSrcData, sizeof(kSrcData) - 1), 0);

    // Open handle on overwritten old dst keeps reading OLD_PRECIOUS_DST as an orphan!
    DirEntry resolved_old_dst{};
    EXPECT_TRUE(Fat32EntryAtSlot(v, dst_after.slot_pos, dst_after.slot_gen, &resolved_old_dst));
    std::memset(buf, 0, sizeof(buf));
    EXPECT_EQ(Fat32ReadFile(v, &dst_after, buf, sizeof(buf)), static_cast<i64>(sizeof(kDstData) - 1));
    EXPECT_EQ(std::memcmp(buf, kDstData, sizeof(kDstData) - 1), 0);

    // Release holds and reap.
    g_tracked_pos_a = 0;
    g_tracked_pos_b = 0;
    Fat32ReapUnreferenced(v);
}

// ---------------------------------------------------------------------------
// 3. gm:s23:05 -- Fat32OwnedRegistry collision-free + wired + enforced
// ---------------------------------------------------------------------------
void TestOwnedRegistryCollisionFreeAndEnforced()
{
    ResetAll();
    // Create 4 handles that all share handle % kMaxVolumes (0, 16, 32, 48).
    MakeDisk(0u, kBpbSectors, "ahci0");
    MakeDisk(16u, kBpbSectors, "nvme0n1");
    MakeDisk(32u, kBpbSectors, "vda");
    MakeDisk(48u, kBpbSectors, "sdhci0");

    Fat32OwnedRegistrySetGenerationSource(&drivers::storage::BlockDeviceGeneration);
    Fat32OwnedRegistrySetEnforced(true);

    EXPECT_TRUE(Fat32OwnedRegistryAdd(0u));
    EXPECT_TRUE(Fat32OwnedRegistryAdd(16u));
    EXPECT_TRUE(Fat32OwnedRegistryAdd(32u));
    EXPECT_TRUE(Fat32OwnedRegistryAdd(48u));

    // None of the colliding handles may evict another!
    EXPECT_TRUE(Fat32OwnedRegistryContains(0u));
    EXPECT_TRUE(Fat32OwnedRegistryContains(16u));
    EXPECT_TRUE(Fat32OwnedRegistryContains(32u));
    EXPECT_TRUE(Fat32OwnedRegistryContains(48u));

    // Removing handle 16 must leave 0, 32, 48 intact.
    Fat32OwnedRegistryRemove(16u);
    EXPECT_TRUE(Fat32OwnedRegistryContains(0u));
    EXPECT_FALSE(Fat32OwnedRegistryContains(16u));
    EXPECT_TRUE(Fat32OwnedRegistryContains(32u));
    EXPECT_TRUE(Fat32OwnedRegistryContains(48u));

    // Fat32Format registers the formatted handle, while a forged disk copying
    // its BPB markers to an unregistered handle is REJECTED by Fat32Probe.
    const u32 h_fmt = MakeDisk(1u, kBpbSectors, "ramfat32");
    const u32 h_forged = MakeDisk(2u, kBpbSectors, "usbmsc0");
    EXPECT_TRUE(Fat32Format(h_fmt, kBpbSectors));
    // Clone formatted sectors to h_forged (simulating forged 0xCAFEBABE + "DUETOS").
    g_disks[h_forged].sectors = g_disks[h_fmt].sectors;

    u32 idx_fmt = 99u;
    EXPECT_TRUE(Fat32Probe(h_fmt, &idx_fmt));
    u32 idx_forged = 99u;
    EXPECT_FALSE(Fat32Probe(h_forged, &idx_forged));

    // Source contract: kernel boot wires SetGenerationSource + SetEnforced(true)
    // and excludes USB MSC devices from initial boot seeding.
    const std::string fat32_src = ReadRepoFile("kernel/fs/fat32.cpp");
    const std::string res_src = ReadRepoFile("kernel/fs/fat32_reserved.cpp");
    EXPECT_TRUE(fat32_src.find("Fat32OwnedRegistrySetGenerationSource") != std::string::npos);
    EXPECT_TRUE(fat32_src.find("Fat32OwnedRegistrySetEnforced(true)") != std::string::npos);
    EXPECT_TRUE(res_src.find("triage-B S14 OPEN") == std::string::npos);
}

// ---------------------------------------------------------------------------
// 4. gm:s23:11 -- Fat32ReplaceAtPathPreservingOld rejects non-canonical aliases
// ---------------------------------------------------------------------------
void TestReplaceRejectsAliasPaths()
{
    ResetAll();
    const u32 h = MakeDisk(0u, kBpbSectors);
    EXPECT_TRUE(Fat32Format(h, kBpbSectors));
    u32 vol_idx = 0;
    EXPECT_TRUE(Fat32Probe(h, &vol_idx));
    const Volume* v = Fat32Volume(vol_idx);
    EXPECT_TRUE(v != nullptr);
    if (v == nullptr)
        return;

    const char kData[] = "CRITICAL_STATE";
    EXPECT_TRUE(Fat32MkdirAtPath(v, "/DATA"));
    EXPECT_EQ(Fat32CreateAtPath(v, "/DATA/STATE.BIN", kData, sizeof(kData) - 1), static_cast<i64>(sizeof(kData) - 1));

    const char* aliases[] = {
        "/DATA/./STATE.BIN",
        "/DATA//STATE.BIN",
        "/DATA/STATE.BIN/",
        "/./data//state.bin/",
    };
    for (const char* alias : aliases)
    {
        // Even if payload matches (which previously set staging_ready = true and
        // deleted final_path!), alias paths MUST be rejected as Invalid without
        // touching the file.
        const Fat32ReplaceStatus st =
            Fat32ReplaceAtPathPreservingOld(v, "/DATA/STATE.BIN", alias, kData, sizeof(kData) - 1);
        EXPECT_EQ(static_cast<int>(st), static_cast<int>(Fat32ReplaceStatus::Invalid));

        DirEntry check{};
        EXPECT_TRUE(Fat32LookupPath(v, "/DATA/STATE.BIN", &check));
        char buf[32] = {};
        EXPECT_EQ(Fat32ReadAt(v, &check, 0, buf, sizeof(buf)), static_cast<i64>(sizeof(kData) - 1));
        EXPECT_EQ(std::memcmp(buf, kData, sizeof(kData) - 1), 0);
    }
}

// ---------------------------------------------------------------------------
// 5. gm:s23:22 -- Fat32Trim never discards v->root_cluster when FAT[root] == 0
// ---------------------------------------------------------------------------
void TestTrimSkipsZeroedRootCluster()
{
    ResetAll();
    const u32 h = MakeDisk(0u, kBpbSectors);
    g_disks[h].supports_discard = true;
    EXPECT_TRUE(Fat32Format(h, kBpbSectors));
    u32 vol_idx = 0;
    EXPECT_TRUE(Fat32Probe(h, &vol_idx));
    const Volume* v = Fat32Volume(vol_idx);
    EXPECT_TRUE(v != nullptr);
    if (v == nullptr)
        return;

    // Clear FAT[root_cluster] to 0 in both FAT copies on disk and remount so FAT
    // cache sees 0.
    const u32 root_c = v->root_cluster;
    const u64 fat_byte_off = u64(root_c) * 4u;
    const u64 fat_sec_off = fat_byte_off / v->bytes_per_sector;
    const u32 fat_in_sec = static_cast<u32>(fat_byte_off % v->bytes_per_sector);
    for (u32 copy = 0; copy < v->num_fats; ++copy)
    {
        const u64 lba = u64(v->reserved_sectors) + u64(copy) * u64(v->fat_size_sectors) + fat_sec_off;
        PutLe32(SectorForWrite(h, lba) + fat_in_sec, 0u);
    }
    EXPECT_TRUE(Fat32ForgetVolume(h));
    EXPECT_TRUE(Fat32Probe(h, &vol_idx));
    v = Fat32Volume(vol_idx);
    EXPECT_TRUE(v != nullptr);
    if (v == nullptr)
        return;

    g_disks[h].discards.clear();
    const i64 trimmed = Fat32Trim(v);
    EXPECT_TRUE(trimmed > 0);

    const u64 root_lba_start = u64(v->data_start_sector) + u64(root_c - 2u) * u64(v->sectors_per_cluster);
    const u64 root_lba_end = root_lba_start + u64(v->sectors_per_cluster);
    bool discarded_root = false;
    for (const auto& d : g_disks[h].discards)
    {
        const u64 d_start = d.first;
        const u64 d_end = d.first + d.second;
        if (d_start < root_lba_end && d_end > root_lba_start)
            discarded_root = true;
    }
    EXPECT_FALSE(discarded_root);
}

// ---------------------------------------------------------------------------
// 6. db:s36:00 -- /AUDIT.LOG is system-reserved on DuetOS-owned FAT32 volumes
// ---------------------------------------------------------------------------
void TestAuditLogSystemReserved()
{
    ResetAll();
    EXPECT_TRUE(fs::PathIsSystemReservedShape("/AUDIT.LOG"));
    EXPECT_TRUE(fs::PathIsSystemReservedShape("/audit.log"));
    EXPECT_TRUE(fs::PathIsSystemReservedShape("/AUDIT.LOG.tmp"));
    EXPECT_TRUE(fs::PathIsSystemReservedShape("/AUDIT.LOG~"));
    EXPECT_FALSE(fs::PathIsSystemReservedShape("/AUDIT.LOGS"));

    const u32 h = MakeDisk(0u, kBpbSectors);
    EXPECT_TRUE(Fat32Format(h, kBpbSectors));
    u32 vol_idx = 0;
    EXPECT_TRUE(Fat32Probe(h, &vol_idx));
    const Volume* v = Fat32Volume(vol_idx);
    EXPECT_TRUE(v != nullptr);
    if (v == nullptr)
        return;

    const char kLine[] = "{\"ok\":true}\n";
    // Ordinary unprivileged callers cannot create /AUDIT.LOG.
    EXPECT_EQ(Fat32CreateAtPath(v, "/AUDIT.LOG", kLine, sizeof(kLine) - 1), -1);
    EXPECT_EQ(Fat32CreateAtPath(v, "/audit.log.tmp", kLine, sizeof(kLine) - 1), -1);

    // Kernel writer holding SystemFileWriteScope succeeds.
    {
        fs::SystemFileWriteScope scope(v);
        EXPECT_EQ(Fat32CreateAtPath(v, "/AUDIT.LOG", kLine, sizeof(kLine) - 1), static_cast<i64>(sizeof(kLine) - 1));
    }

    // Outside scope, unprivileged delete/overwrite/truncate/rename are refused.
    EXPECT_FALSE(Fat32DeleteAtPath(v, "/AUDIT.LOG"));
    EXPECT_EQ(Fat32WriteAtPath(v, "/AUDIT.LOG", 0, "X", 1), -1);
    EXPECT_EQ(Fat32TruncateAtPath(v, "/AUDIT.LOG", 0), -1);
    EXPECT_FALSE(Fat32RenameAtPathOverwrite(v, "/AUDIT.LOG", "/STOLEN.LOG"));
}

u32 RawFatEntry(const Volume* v, u32 cluster)
{
    const u64 lba = v->reserved_sectors + static_cast<u64>(cluster) * 4u / kSectorBytes;
    const u8* p = SectorForWrite(v->block_handle, lba) + (cluster * 4u) % kSectorBytes;
    return p[0] | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           ((static_cast<u32>(p[3]) & 0x0Fu) << 24);
}

// ---------------------------------------------------------------------------
// 7. A file operation on a directory is refused and changes nothing
// ---------------------------------------------------------------------------
void TestFileOperationsRefuseDirectory()
{
    enum class Op
    {
        DeleteAtPath,
        DeleteAtPathIf,
        DeleteInRoot,
        TruncateAtPath,
        TruncateInRoot,
        AppendAtPath,
        AppendInRoot,
        WriteAtPath,
    };
    for (const Op op : {Op::DeleteAtPath, Op::DeleteAtPathIf, Op::DeleteInRoot, Op::TruncateAtPath, Op::TruncateInRoot,
                        Op::AppendAtPath, Op::AppendInRoot, Op::WriteAtPath})
    {
        ResetAll();
        const u32 h = MakeDisk(0u, kBpbSectors);
        EXPECT_TRUE(Fat32Format(h, kBpbSectors));
        u32 vol_idx = 0;
        EXPECT_TRUE(Fat32Probe(h, &vol_idx));
        const Volume* v = Fat32Volume(vol_idx);
        EXPECT_TRUE(v != nullptr);
        if (v == nullptr)
            return;
        const char kData[] = "payload";
        EXPECT_TRUE(Fat32MkdirAtPath(v, "/D"));
        EXPECT_EQ(Fat32CreateAtPath(v, "/D/F.TXT", kData, 7), static_cast<i64>(7));
        DirEntry dir{};
        EXPECT_TRUE(Fat32LookupPath(v, "/D", &dir));
        EXPECT_TRUE(dir.first_cluster >= 2u && RawFatEntry(v, dir.first_cluster) != 0u);

        const auto allow_all = [](const Volume*, const DirEntry&, void*) -> bool { return true; };
        bool applied = true;
        switch (op)
        {
        case Op::DeleteAtPath:
            applied = Fat32DeleteAtPath(v, "/D");
            break;
        case Op::DeleteAtPathIf:
            applied = Fat32DeleteAtPathIf(v, "/D", allow_all, nullptr) == Fat32GuardedStatus::Ok;
            break;
        case Op::DeleteInRoot:
            applied = Fat32DeleteInRoot(v, "D");
            break;
        case Op::TruncateAtPath:
            applied = Fat32TruncateAtPath(v, "/D", 0) >= 0;
            break;
        case Op::TruncateInRoot:
            applied = Fat32TruncateInRoot(v, "D", 0) >= 0;
            break;
        case Op::AppendAtPath:
            applied = Fat32AppendAtPath(v, "/D", kData, 7) >= 0;
            break;
        case Op::AppendInRoot:
            applied = Fat32AppendInRoot(v, "D", kData, 7) >= 0;
            break;
        case Op::WriteAtPath:
            applied = Fat32WriteAtPath(v, "/D", 0, kData, 7) >= 0;
            break;
        }
        if (applied)
            std::fprintf(stderr, "file operation %d accepted a directory\n", static_cast<int>(op));
        EXPECT_FALSE(applied);
        DirEntry after{};
        DirEntry file{};
        EXPECT_TRUE(Fat32LookupPath(v, "/D", &after));
        EXPECT_EQ(after.first_cluster, dir.first_cluster);
        EXPECT_EQ(after.size_bytes, dir.size_bytes);
        EXPECT_TRUE(RawFatEntry(v, dir.first_cluster) != 0u);
        EXPECT_TRUE(Fat32LookupPath(v, "/D/F.TXT", &file));

        // Rmdir still refuses it while it holds a file, and removes it after.
        EXPECT_FALSE(Fat32RmdirAtPath(v, "/D"));
        EXPECT_TRUE(Fat32DeleteAtPath(v, "/D/F.TXT"));
        EXPECT_TRUE(Fat32RmdirAtPath(v, "/D"));
        EXPECT_FALSE(Fat32LookupPath(v, "/D", &after));
        EXPECT_EQ(RawFatEntry(v, dir.first_cluster), 0u);
    }
}

// ---------------------------------------------------------------------------
// 8. A foreign mount that fails gives back the volume slot it took
// ---------------------------------------------------------------------------
void TestFailedForeignMountFreesItsSlot()
{
    ResetAll();
    const u32 h = MakeDisk(0u, kBpbSectors);
    EXPECT_TRUE(Fat32Format(h, kBpbSectors));
    u32 idx = 0;
    EXPECT_TRUE(Fat32MountForeignReadOnly(h, &idx));
    EXPECT_EQ(duetos::fs::VfsMountForeignFat32ReadOnly("/mnt/x", h), duetos::fs::kInvalidMountId);
    EXPECT_TRUE(Fat32Volume(idx) != nullptr); // same disk: the volume was not this call's
    EXPECT_TRUE(duetos::fs::g_mount_asked_for != 0u);
    EXPECT_EQ(duetos::fs::g_mount_asked_for, Fat32VolumeMountIncarnation(Fat32Volume(idx)));

    // Another disk on the same handle. Its volume belongs to the failed call.
    g_disks[h].generation += 2u;
    EXPECT_EQ(duetos::fs::VfsMountForeignFat32ReadOnly("/mnt/x", h), duetos::fs::kInvalidMountId);
    for (u32 i = 0; i < kMaxVolumes; ++i)
        EXPECT_TRUE(Fat32Volume(i) == nullptr);
}

// A writable volume that was stopped later (a failed folder move latches it
// read-only) is not the read-only volume a foreign mount shares. The backend
// takes a new slot beside it, which a failed mount has to give back.
void TestFailedForeignMountBesideALatchedVolumeFreesItsSlot()
{
    ResetAll();
    const u32 h0 = MakeDisk(0u, kBpbSectors);
    const u32 h = MakeDisk(1u, kBpbSectors);
    u32 first = 0;
    u32 writable = 0;
    EXPECT_TRUE(Fat32Format(h0, kBpbSectors));
    EXPECT_TRUE(Fat32Format(h, kBpbSectors));
    EXPECT_TRUE(Fat32Probe(h0, &first));
    EXPECT_TRUE(Fat32Probe(h, &writable));
    EXPECT_TRUE(writable >= 1u);
    if (writable == 0u || writable >= kMaxVolumes)
        return;
    internal_write::Fat32LatchShared(*Fat32Volume(writable), Fat32Volume(writable)->root_cluster, "test");
    EXPECT_TRUE(Fat32VolumeIsReadOnly(Fat32Volume(writable)));

    EXPECT_EQ(duetos::fs::VfsMountForeignFat32ReadOnly("/mnt/x", h), duetos::fs::kInvalidMountId);
    u32 slots = 0;
    for (u32 i = 0; i < kMaxVolumes; ++i)
        slots += Fat32Volume(i) != nullptr && Fat32Volume(i)->block_handle == h ? 1u : 0u;
    EXPECT_EQ(slots, 1u);
    EXPECT_TRUE(Fat32Volume(writable) != nullptr);
}

// storage-3: whether the volume was there before is the backend's answer,
// given under its own guard. The disk is swapped at every point where the
// mount looks at the handle: a volume of the new disk can only be this call's,
// and the failed mount gives it back.
void TestFailedForeignMountAfterASwapFreesItsSlot()
{
    u32 swaps = 0;
    for (u32 at = 1; at <= 32; ++at)
    {
        ResetAll();
        const u32 h = MakeDisk(0u, kBpbSectors);
        EXPECT_TRUE(Fat32Format(h, kBpbSectors));
        u32 idx = 0;
        EXPECT_TRUE(Fat32MountForeignReadOnly(h, &idx));
        const u32 new_generation = g_disks[h].generation + 2u;
        g_swap_at_generation_read = at;
        EXPECT_EQ(duetos::fs::VfsMountForeignFat32ReadOnly("/mnt/x", h), duetos::fs::kInvalidMountId);
        const bool swapped = g_swap_at_generation_read == 0;
        g_swap_at_generation_read = 0;
        if (!swapped)
            break; // the mount looks at the handle fewer times than that
        ++swaps;
        for (u32 i = 0; i < kMaxVolumes; ++i)
            EXPECT_TRUE(Fat32Volume(i) == nullptr || Fat32Volume(i)->block_generation != new_generation);
    }
    EXPECT_TRUE(swaps >= 1u);
}

// A second mount of the handle, on another CPU, adopts the volume while the
// first one is still at the mount table. The first then fails: the volume is
// the second one's now and stays.
u32 g_second_slot = 0;
duetos::fs::MountId g_second_mount = duetos::fs::kInvalidMountId;
void MountTheSameDiskAgain()
{
    duetos::fs::g_mount_answer = 5u;
    g_second_mount = duetos::fs::VfsMountForeignFat32ReadOnly("/mnt/y", 0u, &g_second_slot);
    duetos::fs::g_mount_answer = duetos::fs::kInvalidMountId;
}
void TestFailedForeignMountKeepsAnAdoptedVolume()
{
    ResetAll();
    const u32 h = MakeDisk(0u, kBpbSectors);
    EXPECT_EQ(h, 0u);
    EXPECT_TRUE(Fat32Format(h, kBpbSectors));
    g_second_slot = 0;
    duetos::fs::g_meanwhile = &MountTheSameDiskAgain;
    EXPECT_EQ(duetos::fs::VfsMountForeignFat32ReadOnly("/mnt/x", h), duetos::fs::kInvalidMountId);
    EXPECT_EQ(g_second_mount, 5u);
    EXPECT_TRUE(g_second_slot >= 1u);
    EXPECT_TRUE(Fat32Volume(g_second_slot) != nullptr);

    // The second one's unmount is the last claim. Another incarnation has none.
    const u64 incarnation = Fat32VolumeMountIncarnation(Fat32Volume(g_second_slot));
    EXPECT_FALSE(Fat32ReleaseForeignVolume(g_second_slot, incarnation + 1u));
    EXPECT_TRUE(Fat32Volume(g_second_slot) != nullptr);
    EXPECT_TRUE(Fat32ReleaseForeignVolume(g_second_slot, incarnation));
    EXPECT_TRUE(Fat32Volume(g_second_slot) == nullptr);
    EXPECT_FALSE(Fat32ReleaseForeignVolume(g_second_slot, incarnation));
}

// Three mounts share one volume: it goes with the last of them. One that the
// probe handed out (a write-protected DuetOS disk, beside the system volume)
// outlives every foreign mount of it, in whichever order the two came.
void TestSharedForeignVolumeGoesWithTheLastMount()
{
    ResetAll();
    const u32 h0 = MakeDisk(0u, kBpbSectors);
    const u32 h = MakeDisk(1u, kBpbSectors);
    EXPECT_TRUE(Fat32Format(h0, kBpbSectors));
    EXPECT_TRUE(Fat32Format(h, kBpbSectors));
    u32 first = 99u;
    EXPECT_TRUE(Fat32Probe(h0, &first));
    EXPECT_EQ(first, 0u);

    u32 slot = 0;
    u64 incarnation = 0;
    for (u32 i = 0; i < 3u; ++i)
    {
        u32 again = 0;
        u64 inc = 0;
        EXPECT_TRUE(Fat32MountForeignReadOnly(h, &again, &inc));
        EXPECT_TRUE(i == 0u || (again == slot && inc == incarnation));
        slot = again;
        incarnation = inc;
    }
    EXPECT_TRUE(incarnation != 0u);
    for (u32 i = 0; i < 3u; ++i)
    {
        EXPECT_TRUE(Fat32Volume(slot) != nullptr);
        EXPECT_TRUE(Fat32ReleaseForeignVolume(slot, incarnation));
    }
    EXPECT_TRUE(Fat32Volume(slot) == nullptr);

    g_disks[h].writable = false;
    for (const bool probe_first : {true, false})
    {
        u32 probed = 99u;
        if (probe_first)
            EXPECT_TRUE(Fat32Probe(h, &probed));
        EXPECT_TRUE(Fat32MountForeignReadOnly(h, &slot, &incarnation));
        if (!probe_first)
            EXPECT_TRUE(Fat32Probe(h, &probed));
        EXPECT_EQ(probed, slot);
        EXPECT_TRUE(Fat32ReleaseForeignVolume(slot, incarnation));
        EXPECT_TRUE(Fat32Volume(slot) != nullptr);
        EXPECT_FALSE(Fat32ReleaseForeignVolume(slot, incarnation));
        EXPECT_TRUE(Fat32ForgetVolume(h));
    }
}

} // namespace

int main(int argc, char** argv)
{
    const char* only = (argc > 1) ? argv[1] : nullptr;
    auto want = [&](const char* name) -> bool { return only == nullptr || std::strcmp(only, name) == 0; };

    if (want("bpb_escape"))
        TestBpbVolumeEscapeBlocked();
    if (want("rename_overwrite_preserve"))
        TestRenameOverwritePreservesDstOnFailure();
    if (want("owned_registry"))
        TestOwnedRegistryCollisionFreeAndEnforced();
    if (want("replace_alias"))
        TestReplaceRejectsAliasPaths();
    if (want("trim_root_cluster"))
        TestTrimSkipsZeroedRootCluster();
    if (want("audit_log_reserved"))
        TestAuditLogSystemReserved();
    if (want("file_op_on_directory"))
        TestFileOperationsRefuseDirectory();
    if (want("failed_foreign_mount"))
        TestFailedForeignMountFreesItsSlot();
    if (want("failed_foreign_mount_latched"))
        TestFailedForeignMountBesideALatchedVolumeFreesItsSlot();
    if (want("failed_foreign_mount_swap"))
        TestFailedForeignMountAfterASwapFreesItsSlot();
    if (want("foreign_adopted"))
        TestFailedForeignMountKeepsAnAdoptedVolume();
    if (want("foreign_shared"))
        TestSharedForeignVolumeGoesWithTheLastMount();

    return duetos_host_test::finish_main("dp_fat32_security");
}
