// FAT32 directory walk bound (lane L26 item 1/2).
//
// WalkDirChain used to stop after 64 clusters and report success: a name in
// the 66th directory cluster was "not found" (and negative-cached), listings
// silently dropped their tail, and a cyclic chain read as a complete walk.
// The bound is now the FAT 2 MiB directory limit and hitting it is an error.
// Fat32ListDirByClusterChecked also reports a failed read instead of handing
// back a partial listing as if it were complete.
//
// The disk is a real Fat32Format'ed sparse RAM disk with directories planted
// raw; a fault plan fails reads of one chosen sector.

#include "drivers/storage/block.h"
#include "fs/fat32.h"
#include "fs/fat32_internal.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "mm/kheap.h"

#include <cstdlib>
#include <cstring>
#include <map>
#include <vector>

namespace
{

constexpr duetos::u32 kSectorBytes = 512u;
constexpr duetos::u64 kVolumeSectors = 1'100'000ull;

std::map<duetos::u64, std::vector<duetos::u8>> g_sectors;
duetos::u64 g_fail_lba = ~duetos::u64{0};
duetos::u32 g_failed_reads = 0;

duetos::u8* SectorForWrite(duetos::u64 lba)
{
    std::vector<duetos::u8>& s = g_sectors[lba];
    if (s.empty())
        s.assign(kSectorBytes, 0u);
    return s.data();
}

} // namespace

namespace duetos::drivers::storage
{
u32 BlockDeviceCount()
{
    return 1u;
}
u32 BlockDeviceSectorSize(u32 handle)
{
    return handle == 0u ? kSectorBytes : 0u;
}
u64 BlockDeviceSectorCount(u32 handle)
{
    return handle == 0u ? kVolumeSectors : 0u;
}
u32 BlockDeviceGeneration(u32)
{
    return 1u;
}
bool BlockDeviceIsAlive(u32)
{
    return true;
}
bool BlockDeviceIsRamBacked(u32)
{
    return false;
}
bool BlockDeviceIsWritable(u32 handle)
{
    return handle == 0u;
}
void BlockOwnedRegionAdd(u32, u64, u64, const char*) {}
i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    if (handle != 0u || buf == nullptr || lba > kVolumeSectors || count > kVolumeSectors - lba)
        return -1;
    if (g_fail_lba >= lba && g_fail_lba - lba < count)
    {
        ++g_failed_reads;
        return -1;
    }
    for (u32 i = 0; i < count; ++i)
    {
        u8* dst = static_cast<u8*>(buf) + static_cast<std::size_t>(i) * kSectorBytes;
        const auto it = g_sectors.find(lba + i);
        if (it == g_sectors.end())
            std::memset(dst, 0, kSectorBytes);
        else
            std::memcpy(dst, it->second.data(), kSectorBytes);
    }
    return 0;
}
i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    if (handle != 0u || buf == nullptr || lba > kVolumeSectors || count > kVolumeSectors - lba)
        return -1;
    for (u32 i = 0; i < count; ++i)
        std::memcpy(SectorForWrite(lba + i), static_cast<const u8*>(buf) + static_cast<std::size_t>(i) * kSectorBytes,
                    kSectorBytes);
    return 0;
}
i32 BlockDeviceFlush(u32 handle)
{
    return handle == 0u ? 0 : -1;
}
bool BlockDeviceSupportsDiscard(u32)
{
    return false;
}
i32 BlockDeviceDiscard(u32, u64, u32)
{
    return -1;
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

namespace
{

using namespace duetos;
using namespace duetos::fs::fat32;

#define REQUIRE(cond)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            EXPECT_TRUE(cond);                                                                                         \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

struct Geo
{
    u32 reserved;
    u32 num_fats;
    u32 fat_size;
    u32 spc;
    u32 root_cluster;
    u64 data_start;
    u32 clusters;
    u32 cluster_bytes;
};

Geo g_geo{};
u32 g_root_slot = 0;

constexpr u32 kBigDir = 7000; // 70-cluster directory
constexpr u32 kBigClusters = 70;
constexpr u32 kCycDir = 9000; // 9000 -> 9001 -> 9000
constexpr u32 kFixtureTop = 9100;
constexpr u32 kTailData = 500;

u32 Le(const u8* p, u32 n)
{
    u32 v = 0;
    for (u32 i = 0; i < n; ++i)
        v |= static_cast<u32>(p[i]) << (8u * i);
    return v;
}

Geo ReadGeo()
{
    u8 bpb[kSectorBytes];
    (void)drivers::storage::BlockDeviceRead(0u, 0u, 1u, bpb);
    Geo g{};
    g.spc = bpb[13];
    g.reserved = Le(bpb + 14, 2);
    g.num_fats = bpb[16];
    g.fat_size = Le(bpb + 36, 4);
    g.root_cluster = Le(bpb + 44, 4);
    g.data_start = u64(g.reserved) + u64(g.num_fats) * g.fat_size;
    g.clusters = static_cast<u32>((kVolumeSectors - g.data_start) / g.spc);
    g.cluster_bytes = g.spc * kSectorBytes;
    return g;
}

u64 ClusterLba(u32 c)
{
    return g_geo.data_start + u64(c - 2u) * g_geo.spc;
}

void SetFat(u32 c, u32 value)
{
    for (u32 copy = 0; copy < g_geo.num_fats; ++copy)
    {
        u8* sec = SectorForWrite(g_geo.reserved + u64(copy) * g_geo.fat_size + (u64(c) * 4u) / kSectorBytes);
        u8* e = sec + (c * 4u) % kSectorBytes;
        const u32 v = (Le(e, 4) & 0xF0000000u) | (value & 0x0FFFFFFFu);
        for (u32 i = 0; i < 4; ++i)
            e[i] = static_cast<u8>(v >> (8u * i));
    }
}

void SetCleanBit()
{
    for (u32 copy = 0; copy < g_geo.num_fats; ++copy)
    {
        u8* sec = SectorForWrite(g_geo.reserved + u64(copy) * g_geo.fat_size);
        const u32 v = Le(sec + 4, 4) | 0x08000000u;
        for (u32 i = 0; i < 4; ++i)
            sec[4 + i] = static_cast<u8>(v >> (8u * i));
    }
}

void PlantRecord(u32 dir_first, u32 slot, const char* sfn11, u8 attr, u32 first, u32 size)
{
    const u32 per_sector = kSectorBytes / 32u;
    const u64 lba = ClusterLba(dir_first) + slot / per_sector;
    u8* e = SectorForWrite(lba) + (slot % per_sector) * 32u;
    std::memset(e, 0, 32);
    std::memcpy(e, sfn11, 11);
    e[11] = attr;
    e[20] = static_cast<u8>(first >> 16);
    e[21] = static_cast<u8>(first >> 24);
    e[26] = static_cast<u8>(first);
    e[27] = static_cast<u8>(first >> 8);
    for (u32 i = 0; i < 4; ++i)
        e[28 + i] = static_cast<u8>(size >> (8u * i));
}

void PlantRootRecord(const char* sfn11, u8 attr, u32 first, u32 size)
{
    PlantRecord(g_geo.root_cluster, g_root_slot++, sfn11, attr, first, size);
}

// Every slot of the cluster is a deleted record (0xE5): the walk continues.
void FillDeleted(u32 cluster)
{
    for (u32 s = 0; s < g_geo.spc; ++s)
    {
        u8* sec = SectorForWrite(ClusterLba(cluster) + s);
        for (u32 off = 0; off < kSectorBytes; off += 32)
        {
            std::memset(sec + off, 0, 32);
            sec[off] = 0xE5;
        }
    }
}

void PlantChain(u32 first, u32 n, bool cyclic)
{
    for (u32 i = 0; i < n; ++i)
        SetFat(first + i, i + 1 < n ? first + i + 1 : (cyclic ? first : 0x0FFFFFFFu));
}

u32 FirstFreeRootSlot()
{
    const u32 per_sector = kSectorBytes / 32u;
    const u32 slots = g_geo.cluster_bytes / 32u;
    for (u32 slot = 0; slot < slots; ++slot)
    {
        const auto it = g_sectors.find(ClusterLba(g_geo.root_cluster) + slot / per_sector);
        if (it == g_sectors.end() || it->second[(slot % per_sector) * 32u] == 0x00)
            return slot;
    }
    return slots;
}

// BIGDIR: 70 clusters; three live files in cluster 0, FILE65 as the first
// record of the 66th cluster, TAIL as the first record of the last cluster.
// CYC: a two-cluster cycle of deleted records.
const Volume* BuildAndMount()
{
    (void)Fat32Shutdown();
    g_sectors.clear();
    g_fail_lba = ~u64{0};
    g_failed_reads = 0;
    if (!Fat32Format(0u, kVolumeSectors))
        return nullptr;
    g_geo = ReadGeo();
    if (g_geo.cluster_bytes == 0 || g_geo.clusters < kFixtureTop)
        return nullptr;
    g_root_slot = FirstFreeRootSlot();

    PlantChain(kBigDir, kBigClusters, false);
    for (u32 i = 0; i < kBigClusters; ++i)
        FillDeleted(kBigDir + i);
    PlantRootRecord("BIGDIR     ", 0x10, kBigDir, 0);
    PlantRecord(kBigDir, 0, "HEAD0   TXT", 0x20, 0, 0);
    PlantRecord(kBigDir, 1, "HEAD1   TXT", 0x20, 0, 0);
    PlantRecord(kBigDir, 2, "HEAD2   TXT", 0x20, 0, 0);
    PlantRecord(kBigDir + 65, 0, "FILE65  TXT", 0x20, kTailData, 0);
    PlantRecord(kBigDir + kBigClusters - 1, 0, "TAIL    TXT", 0x20, kTailData + 1, 0);

    PlantChain(kCycDir, 2, true);
    FillDeleted(kCycDir);
    FillDeleted(kCycDir + 1);
    PlantRootRecord("CYC        ", 0x10, kCycDir, 0);

    SetCleanBit();
    u32 idx = 99u;
    if (!Fat32Probe(0u, &idx))
        return nullptr;
    return Fat32Volume(idx);
}

struct CountCtx
{
    u32 n;
};

bool CountVisitor(const DirEntry&, void* cx)
{
    ++static_cast<CountCtx*>(cx)->n;
    return true;
}

void TestNameBeyondSixtyFourClusters()
{
    const Volume* v = BuildAndMount();
    REQUIRE(v != nullptr);
    DirEntry e{};
    EXPECT_TRUE(Fat32LookupPath(v, "/BIGDIR/FILE65.TXT", &e));
    EXPECT_EQ(e.first_cluster, kTailData);
    EXPECT_TRUE(Fat32LookupPath(v, "/BIGDIR/TAIL.TXT", &e));
    EXPECT_EQ(e.first_cluster, kTailData + 1);
    EXPECT_TRUE(Fat32FindInDirByCluster(v, kBigDir, "tail.txt", &e));
    EXPECT_EQ(e.first_cluster, kTailData + 1);
    EXPECT_FALSE(Fat32FindInDirByCluster(v, kBigDir, "NOPE.TXT", &e));

    std::vector<DirEntry> out(16);
    u32 n = 99;
    EXPECT_TRUE(Fat32ListDirByClusterChecked(v, kBigDir, out.data(), 16, &n));
    EXPECT_EQ(n, 5u);
    EXPECT_EQ(Fat32ListDirByCluster(v, kBigDir, out.data(), 16), 5u);
}

void TestCyclicChainIsAnError()
{
    const Volume* v = BuildAndMount();
    REQUIRE(v != nullptr);
    CountCtx c{0};
    EXPECT_FALSE(internal::WalkDirChain(*v, kCycDir, &CountVisitor, &c));
    std::vector<DirEntry> out(8);
    u32 n = 99;
    EXPECT_FALSE(Fat32ListDirByClusterChecked(v, kCycDir, out.data(), 8, &n));
    EXPECT_EQ(n, 0u);
    DirEntry e{};
    EXPECT_FALSE(Fat32FindInDirByCluster(v, kCycDir, "X.TXT", &e));
}

void TestListIoErrorIsReported()
{
    const Volume* v = BuildAndMount();
    REQUIRE(v != nullptr);
    g_fail_lba = ClusterLba(kBigDir + 1);
    std::vector<DirEntry> out(16);
    u32 n = 99;
    EXPECT_FALSE(Fat32ListDirByClusterChecked(v, kBigDir, out.data(), 16, &n));
    EXPECT_EQ(n, 3u);
    EXPECT_TRUE(g_failed_reads > 0);
    // The legacy count-only call keeps its documented partial result.
    EXPECT_EQ(Fat32ListDirByCluster(v, kBigDir, out.data(), 16), 3u);
    g_fail_lba = ~u64{0};
    EXPECT_TRUE(Fat32ListDirByClusterChecked(v, kBigDir, out.data(), 16, &n));
    EXPECT_EQ(n, 5u);
    // A cap-limited listing is a success, not a failure.
    EXPECT_TRUE(Fat32ListDirByClusterChecked(v, kBigDir, out.data(), 2, &n));
    EXPECT_EQ(n, 2u);
}


// ---- Fat32ListDirWindow: resumable windows over a 5000-record directory ----

constexpr u32 kWinDir = 30000;
constexpr u32 kWinFiles = 5000;

void FileName11(u32 i, char* out)
{
    // "F" + 7 digits + "TXT" = 11 chars.
    out[0] = 'F';
    for (int d = 7; d >= 1; --d)
    {
        out[d] = static_cast<char>('0' + i % 10);
        i /= 10;
    }
    out[8] = 'T';
    out[9] = 'X';
    out[10] = 'T';
}

const Volume* BuildWindowVolume()
{
    const Volume* v = BuildAndMount();
    if (v == nullptr)
        return nullptr;
    const u32 per_cluster = g_geo.cluster_bytes / 32u;
    const u32 clusters = (kWinFiles + per_cluster - 1) / per_cluster;
    if (kWinDir + clusters + 1 >= g_geo.clusters)
        return nullptr;
    PlantChain(kWinDir, clusters, false);
    for (u32 i = 0; i < kWinFiles; ++i)
    {
        char name[12] = {};
        FileName11(i, name);
        PlantRecord(kWinDir + i / per_cluster, i % per_cluster, name, 0x20, 0, i);
    }
    return v;
}

// Pages the whole directory with `cap` entries per call; `between` runs after
// the first window. Returns the list of size_bytes values (the entry index).
std::vector<u32> PageAll(const Volume* v, u32 cap, bool* ended, void (*between)())
{
    std::vector<u32> seen;
    std::vector<DirEntry> buf(cap);
    u64 next = 0;
    bool end = false;
    *ended = false;
    for (u32 guard = 0; guard < 100000 && !end; ++guard)
    {
        const i64 n = Fat32ListDirWindow(v, kWinDir, next, buf.data(), cap, &next, &end);
        if (n < 0)
            return seen;
        for (i64 i = 0; i < n; ++i)
            seen.push_back(buf[static_cast<std::size_t>(i)].size_bytes);
        if (guard == 0 && between != nullptr)
            between();
    }
    *ended = end;
    return seen;
}

void TestWindowsListEveryNameOnce()
{
    const Volume* v = BuildWindowVolume();
    REQUIRE(v != nullptr);
    bool ended = false;
    const std::vector<u32> seen = PageAll(v, 256, &ended, nullptr);
    EXPECT_TRUE(ended);
    REQUIRE(seen.size() == kWinFiles);
    bool ordered = true;
    for (u32 i = 0; i < kWinFiles; ++i)
        ordered = ordered && seen[i] == i;
    EXPECT_TRUE(ordered);
    // A cap that does not divide the directory, and cap 1.
    const std::vector<u32> odd = PageAll(v, 77, &ended, nullptr);
    EXPECT_TRUE(ended);
    EXPECT_EQ(odd.size(), static_cast<std::size_t>(kWinFiles));
    // Past the end: empty, at end.
    std::vector<DirEntry> buf(8);
    u64 next = 0;
    bool end = false;
    EXPECT_EQ(Fat32ListDirWindow(v, kWinDir, 1u << 20, buf.data(), 8, &next, &end), 0);
    EXPECT_TRUE(end);
    EXPECT_EQ(Fat32ListDirWindow(v, kWinDir, 0, buf.data(), 0, &next, &end), -1);
}

void DeleteEarlyRecord()
{
    // Mark record 5 deleted (0xE5), as an unlink between two pages would.
    const u32 per_cluster = g_geo.cluster_bytes / 32u;
    (void)per_cluster;
    const u32 per_sector = kSectorBytes / 32u;
    u8* e = SectorForWrite(ClusterLba(kWinDir) + 5 / per_sector) + (5 % per_sector) * 32u;
    e[0] = 0xE5;
}

void TestWindowCookieStableAcrossDelete()
{
    const Volume* v = BuildWindowVolume();
    REQUIRE(v != nullptr);
    bool ended = false;
    const std::vector<u32> seen = PageAll(v, 256, &ended, &DeleteEarlyRecord);
    EXPECT_TRUE(ended);
    // The deleted record sat in the already-listed first window: nothing is
    // duplicated or skipped afterwards.
    REQUIRE(seen.size() == kWinFiles);
    bool ordered = true;
    for (u32 i = 0; i < kWinFiles; ++i)
        ordered = ordered && seen[i] == i;
    EXPECT_TRUE(ordered);
    // A fresh listing no longer shows it.
    const std::vector<u32> again = PageAll(v, 256, &ended, nullptr);
    EXPECT_EQ(again.size(), static_cast<std::size_t>(kWinFiles - 1));
}

void TestWindowIoErrorAndCyclicChain()
{
    const Volume* v = BuildWindowVolume();
    REQUIRE(v != nullptr);
    std::vector<DirEntry> buf(256);
    u64 next = 0;
    bool end = false;
    REQUIRE(Fat32ListDirWindow(v, kWinDir, 0, buf.data(), 256, &next, &end) == 256);
    // Fail the cluster the next window starts in.
    g_fail_lba = ClusterLba(kWinDir + static_cast<u32>(next / (g_geo.cluster_bytes / 32u)));
    u64 n2 = 0;
    EXPECT_EQ(Fat32ListDirWindow(v, kWinDir, next, buf.data(), 256, &n2, &end), -1);
    g_fail_lba = ~u64{0};
    EXPECT_EQ(Fat32ListDirWindow(v, kCycDir, 0, buf.data(), 8, &n2, &end), -1);
}

// ---- Fat32ListDirWindowAtSlot: identity checked in the walk's own hold ----
//
// A windowed snapshot stores the directory's identity and re-proves it on
// every refill. The check and the walk run under one volume-lock hold, so a
// stale identity (directory removed, slot reused by a new directory, a file,
// another volume's root) is refused by the same call that would list it.
void TestWindowAtSlotRefusesStaleIdentity()
{
    const Volume* v = BuildAndMount();
    REQUIRE(v != nullptr);
    REQUIRE(Fat32MkdirAtPath(v, "/WDIR"));
    DirEntry dir{};
    REQUIRE(Fat32LookupPath(v, "/WDIR", &dir));
    REQUIRE(dir.slot_pos != 0 && (dir.attributes & 0x10u) != 0 && dir.first_cluster >= 2);
    const u8 one = 'x';
    REQUIRE(Fat32CreateAtPath(v, "/WDIR/A.TXT", &one, 1) == 1);
    DirEntry file{};
    REQUIRE(Fat32LookupPath(v, "/WDIR/A.TXT", &file));
    REQUIRE(file.slot_pos != 0 && file.first_cluster >= 2);

    std::vector<DirEntry> buf(8);
    u64 next = 0;
    bool end = false;
    // Live identity: lists the directory exactly like the unchecked call.
    EXPECT_EQ(Fat32ListDirWindowAtSlot(v, dir.first_cluster, dir.slot_pos, dir.slot_gen, 0, buf.data(), 8, &next, &end),
              1);
    EXPECT_TRUE(end);
    EXPECT_EQ(buf[0].first_cluster, file.first_cluster);
    // Another incarnation of the slot, another chain, or a regular file.
    EXPECT_EQ(Fat32ListDirWindowAtSlot(v, dir.first_cluster, dir.slot_pos, dir.slot_gen + 1000, 0, buf.data(), 8, &next,
                                       &end),
              -1);
    EXPECT_EQ(next, 0u);
    EXPECT_FALSE(end);
    EXPECT_EQ(Fat32ListDirWindowAtSlot(v, kBigDir, dir.slot_pos, dir.slot_gen, 0, buf.data(), 8, &next, &end), -1);
    EXPECT_EQ(
        Fat32ListDirWindowAtSlot(v, file.first_cluster, file.slot_pos, file.slot_gen, 0, buf.data(), 8, &next, &end),
        -1);
    // The root carries the volume's strictly monotonic mount_incarnation: a
    // different incarnation (including same-handle remount) is refused.
    DirEntry root{};
    REQUIRE(Fat32LookupPath(v, "/", &root));
    REQUIRE(root.mount_incarnation != 0u);
    EXPECT_TRUE(
        Fat32ListDirWindowAtSlot(v, v->root_cluster, 0, root.mount_incarnation, 0, buf.data(), 8, &next, &end) >= 2);
    EXPECT_EQ(
        Fat32ListDirWindowAtSlot(v, v->root_cluster, 0, root.mount_incarnation + 1, 0, buf.data(), 8, &next, &end), -1);

    // rmdir, then a new directory under the same name: the old identity is
    // gone even if the new directory reuses the slot or the chain.
    REQUIRE(Fat32DeleteAtPath(v, "/WDIR/A.TXT"));
    REQUIRE(Fat32RmdirAtPath(v, "/WDIR"));
    EXPECT_EQ(Fat32ListDirWindowAtSlot(v, dir.first_cluster, dir.slot_pos, dir.slot_gen, 0, buf.data(), 8, &next, &end),
              -1);
    REQUIRE(Fat32MkdirAtPath(v, "/WDIR"));
    DirEntry again{};
    REQUIRE(Fat32LookupPath(v, "/WDIR", &again));
    EXPECT_EQ(
        Fat32ListDirWindowAtSlot(v, again.first_cluster, again.slot_pos, again.slot_gen, 0, buf.data(), 8, &next, &end),
        0);
    EXPECT_TRUE(end);
    EXPECT_EQ(
        Fat32ListDirWindowAtSlot(v, again.first_cluster, dir.slot_pos, dir.slot_gen, 0, buf.data(), 8, &next, &end),
        -1);
    // Bad arguments.
    EXPECT_EQ(
        Fat32ListDirWindowAtSlot(v, again.first_cluster, again.slot_pos, again.slot_gen, 0, buf.data(), 0, &next, &end),
        -1);
    EXPECT_EQ(Fat32ListDirWindowAtSlot(nullptr, again.first_cluster, again.slot_pos, again.slot_gen, 0, buf.data(), 8,
                                       &next, &end),
              -1);
}
} // namespace

int main()
{
    TestNameBeyondSixtyFourClusters();
    TestCyclicChainIsAnError();
    TestListIoErrorIsReported();
    TestWindowsListEveryNameOnce();
    TestWindowCookieStableAcrossDelete();
    TestWindowIoErrorAndCyclicChain();
    TestWindowAtSlotRefusesStaleIdentity();
    (void)Fat32Shutdown();
    return duetos_host_test::finish_main("fat32_dir_chain_bound");
}
