// w2f2: the FAT32 mount-time shared-chain scan (Fat32ReconcileSharedChains,
// kernel/fs/fat32_write.cpp) must be exact on volumes past 1 Mi clusters.
//
// Before the fix pass 1 hashed first clusters into a 2^20-bit set, so on a
// larger volume two files whose first clusters differ by 2^20 collided. About
// 12k files overflowed the 64-candidate cap: the scan reported itself
// incomplete, inhibited every free for the mount AND refused the clean bit at
// unmount, so every later mount rescanned, overflowed and leaked again. Real
// torn-rename twins beyond the cap were never repaired either.
//
// The image is a real Fat32Format'ed 5 GiB volume (1.3 Mi clusters of 4 KiB)
// on a sparse RAM disk; directories and 12,000 one-cluster files are planted
// raw (their first clusters chosen so 6,000 pairs alias modulo 2^20), the
// clean-shutdown bit is cleared, and the volume is mounted.

#include "drivers/storage/block.h"
#include "fs/fat32.h"
#include "fs/fat32_internal.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "mm/kheap.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace
{

constexpr duetos::u32 kSectorBytes = 512u;
constexpr duetos::u64 kVolumeSectors = 10'500'000ull; // 5 GiB: Fat32Format picks 8 sectors (4 KiB) per cluster

// Sparse disk: absent sectors read as zeros.
std::map<duetos::u64, std::vector<duetos::u8>> g_sectors;
std::vector<std::string> g_warns;
duetos::u64 g_fail_read_lba = ~duetos::u64{0}; // reads covering this LBA fail (an I/O error)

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
// fat32.cpp keys the system-volume selection on the device generation.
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
    if (g_fail_read_lba >= lba && g_fail_read_lba - lba < count)
        return -1;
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
namespace
{
void NoteWarn(LogLevel level, const char* msg)
{
    if (level == LogLevel::Warn && msg != nullptr)
        g_warns.emplace_back(msg);
}
} // namespace
void Log(LogLevel level, const char*, const char* msg, const char*, u32)
{
    NoteWarn(level, msg);
}
void LogWithValue(LogLevel level, const char*, const char* msg, u64, const char*, u32)
{
    NoteWarn(level, msg);
}
void LogWithString(LogLevel level, const char*, const char* msg, const char*, const char*, const char*, u32)
{
    NoteWarn(level, msg);
}
void LogWith2Values(LogLevel level, const char*, const char* msg, const char*, u64, const char*, u64, const char*, u32)
{
    NoteWarn(level, msg);
}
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

// Stop the current test on a failed precondition (counted as a failure).
#define REQUIRE(cond)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            EXPECT_TRUE(cond);                                                                                         \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

// Geometry read back from the formatted BPB.
struct Geo
{
    u32 reserved;
    u32 num_fats;
    u32 fat_size;
    u32 spc;
    u32 root_cluster;
    u64 data_start;
    u32 clusters;
};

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
    return g;
}

u32 GetFat(const Geo& g, u32 c)
{
    u8 sec[kSectorBytes];
    (void)drivers::storage::BlockDeviceRead(0u, g.reserved + (u64(c) * 4u) / kSectorBytes, 1u, sec);
    return Le(sec + (c * 4u) % kSectorBytes, 4) & 0x0FFFFFFFu;
}

void SetFat(const Geo& g, u32 c, u32 value)
{
    for (u32 copy = 0; copy < g.num_fats; ++copy)
    {
        u8* sec = SectorForWrite(g.reserved + u64(copy) * g.fat_size + (u64(c) * 4u) / kSectorBytes);
        u8* e = sec + (c * 4u) % kSectorBytes;
        const u32 keep = Le(e, 4) & 0xF0000000u;
        const u32 v = keep | (value & 0x0FFFFFFFu);
        for (u32 i = 0; i < 4; ++i)
            e[i] = static_cast<u8>(v >> (8u * i));
    }
}

bool CleanBit(const Geo& g)
{
    u8 sec[kSectorBytes];
    (void)drivers::storage::BlockDeviceRead(0u, g.reserved, 1u, sec);
    return (Le(sec + 4, 4) & 0x08000000u) != 0;
}

void SetCleanBit(const Geo& g, bool clean)
{
    for (u32 copy = 0; copy < g.num_fats; ++copy)
    {
        u8* sec = SectorForWrite(g.reserved + u64(copy) * g.fat_size);
        u32 v = Le(sec + 4, 4);
        v = clean ? (v | 0x08000000u) : (v & ~0x08000000u);
        for (u32 i = 0; i < 4; ++i)
            sec[4 + i] = static_cast<u8>(v >> (8u * i));
    }
}

// 32-byte SFN record at slot `slot` of the directory whose clusters are
// `dir_first`, `dir_first + 1`, ... (planted contiguously).
void PlantRecord(const Geo& g, u32 dir_first, u32 slot, const char* sfn11, u8 attr, u32 first, u32 size)
{
    const u32 per_sector = kSectorBytes / 32u;
    const u64 lba = g.data_start + u64(dir_first - 2u) * g.spc + slot / per_sector;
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

constexpr u32 kDirs = 12;
constexpr u32 kFilesPerDir = 1000;
constexpr u32 kDirClusters = 8;    // 1000 records * 32 B = 31.25 KiB < 8 * 4 KiB
constexpr u32 kDirBase = 100;      // directory k: clusters kDirBase + k*kDirClusters ...
constexpr u32 kLowFileBase = 2000; // first clusters of the low half
constexpr u32 kAlias = 1u << 20;   // the old hash's modulus

std::string FileName(u32 i)
{
    char buf[16];
    std::snprintf(buf, sizeof(buf), "F%07u", i);
    return std::string(buf);
}

std::string FilePath(u32 i)
{
    char buf[40];
    std::snprintf(buf, sizeof(buf), "/D%02u/F%07u.BIN", i / kFilesPerDir, i);
    return std::string(buf);
}

u32 CountWarns(const char* needle)
{
    u32 n = 0;
    for (const std::string& w : g_warns)
        n += w.find(needle) != std::string::npos ? 1u : 0u;
    return n;
}

// Fat32Format the sparse disk, then plant the tree raw: kDirs directories of
// kFilesPerDir one-cluster files (file i's first cluster = first_of(i); files
// that share one share its chain), and clear the clean-shutdown bit so the
// next mount runs the shared-chain scan.
Geo BuildImage(u32 (*first_of)(u32))
{
    (void)Fat32Shutdown();
    g_sectors.clear();
    g_warns.clear();
    g_fail_read_lba = ~u64{0};
    EXPECT_TRUE(Fat32Format(0u, kVolumeSectors));
    const Geo g = ReadGeo();
    EXPECT_EQ(g.spc, 8u);
    EXPECT_TRUE(g.clusters > kAlias + 16384u);
    for (u32 k = 0; k < kDirs; ++k)
    {
        const u32 dir_first = kDirBase + k * kDirClusters;
        for (u32 c = 0; c < kDirClusters; ++c)
            SetFat(g, dir_first + c, c + 1 < kDirClusters ? dir_first + c + 1 : 0x0FFFFFFFu);
        char dname[12];
        std::snprintf(dname, sizeof(dname), "D%02u        ", k);
        PlantRecord(g, g.root_cluster, k, dname, 0x10, dir_first, 0);
        PlantRecord(g, dir_first, 0, ".          ", 0x10, dir_first, 0);
        PlantRecord(g, dir_first, 1, "..         ", 0x10, 0, 0);
        for (u32 j = 0; j < kFilesPerDir; ++j)
        {
            const u32 i = k * kFilesPerDir + j;
            const u32 c = first_of(i);
            SetFat(g, c, 0x0FFFFFFFu);
            PlantRecord(g, dir_first, 2 + j, (FileName(i) + "BIN").c_str(), 0x20, c, 100);
        }
    }
    SetCleanBit(g, false);
    return g;
}

const Volume* Remount()
{
    (void)Fat32Shutdown();
    u32 idx = 99u;
    if (!Fat32Probe(0u, &idx))
        return nullptr;
    return Fat32Volume(idx);
}

// Half the files sit exactly 2^20 clusters above the other half.
u32 AliasFirst(u32 i)
{
    constexpr u32 kHalf = kDirs * kFilesPerDir / 2;
    return i < kHalf ? kLowFileBase + i : kLowFileBase + (i - kHalf) + kAlias;
}

void TestAliasedFirstClustersAreNotShared()
{
    const Geo g = BuildImage(&AliasFirst);
    const Volume* v = Remount();
    REQUIRE(v != nullptr);
    EXPECT_EQ(CountWarns("scan incomplete"), 0u);
    EXPECT_EQ(CountWarns("needs fsck"), 0u);
    // Frees are live: the deleted file's cluster returns to the pool, its
    // 2^20-away partner is untouched.
    const u32 victim = 7;
    const u32 partner = victim + kDirs * kFilesPerDir / 2;
    EXPECT_TRUE(Fat32DeleteAtPath(v, FilePath(victim).c_str()));
    EXPECT_EQ(GetFat(g, AliasFirst(victim)), 0u);
    EXPECT_EQ(GetFat(g, AliasFirst(partner)), 0x0FFFFFFFu);
    DirEntry e{};
    EXPECT_TRUE(Fat32LookupPath(v, FilePath(partner).c_str(), &e));
    EXPECT_EQ(e.first_cluster, AliasFirst(partner));
    // The scan repairs torn renames only; it never certifies a volume found
    // dirty, so the bit stays clear until an fsck clears it.
    (void)Fat32Shutdown();
    EXPECT_FALSE(CleanBit(g));
    std::fprintf(stderr, "aliased first clusters: %u files, %u warns\n", kDirs * kFilesPerDir,
                 static_cast<u32>(g_warns.size()));
}

// Files 0..199 are 100 exact twin pairs (torn renames) far past 2^20; the rest
// alias as above. More twins than one scan batch holds.
constexpr u32 kTwinPairs = 100;
u32 TwinFirst(u32 i)
{
    if (i < 2 * kTwinPairs)
        return kLowFileBase + kAlias + 9000 + i / 2;
    return AliasFirst(i);
}

void TestTwinsBeyondOneBatchAreAllRetired()
{
    const Geo g = BuildImage(&TwinFirst);
    const Volume* v = Remount();
    REQUIRE(v != nullptr);
    EXPECT_EQ(CountWarns("scan incomplete"), 0u);
    EXPECT_EQ(CountWarns("twin record retired"), kTwinPairs);
    u32 both = 0;
    u32 neither = 0;
    for (u32 p = 0; p < kTwinPairs; ++p)
    {
        DirEntry e{};
        const bool a = Fat32LookupPath(v, FilePath(2 * p).c_str(), &e);
        const bool b = Fat32LookupPath(v, FilePath(2 * p + 1).c_str(), &e);
        both += (a && b) ? 1u : 0u;
        neither += (!a && !b) ? 1u : 0u;
        EXPECT_EQ(GetFat(g, TwinFirst(2 * p)), 0x0FFFFFFFu); // chain kept
    }
    EXPECT_EQ(both, 0u);
    EXPECT_EQ(neither, 0u);
    // Frees are live after the repair.
    EXPECT_TRUE(Fat32DeleteAtPath(v, FilePath(500).c_str()));
    EXPECT_EQ(GetFat(g, TwinFirst(500)), 0u);
    // The bit stays clear (found dirty); the rescan finds nothing to repair.
    (void)Fat32Shutdown();
    EXPECT_FALSE(CleanBit(g));
    g_warns.clear();
    v = Remount();
    REQUIRE(v != nullptr);
    EXPECT_EQ(CountWarns("twin record retired"), 0u);
    EXPECT_EQ(CountWarns("scan incomplete"), 0u);
    (void)Fat32Shutdown();
    EXPECT_FALSE(CleanBit(g));
}

// An I/O error during the scan inhibits frees for THAT mount only and keeps
// the volume dirty; the next mount scans again and, complete, clears it all.
void TestIncompleteScanIsNotPermanent()
{
    const Geo g = BuildImage(&AliasFirst);
    g_fail_read_lba = g.data_start + u64(kDirBase + 5u * kDirClusters - 2u) * g.spc + 3u; // inside D05
    const Volume* v = Remount();
    REQUIRE(v != nullptr);
    g_fail_read_lba = ~u64{0};
    EXPECT_EQ(CountWarns("scan incomplete"), 1u);
    EXPECT_TRUE(Fat32DeleteAtPath(v, FilePath(9).c_str()));
    EXPECT_EQ(GetFat(g, AliasFirst(9)), 0x0FFFFFFFu); // leaked, not freed
    (void)Fat32Shutdown();
    EXPECT_FALSE(CleanBit(g));
    g_warns.clear();
    v = Remount();
    REQUIRE(v != nullptr);
    EXPECT_EQ(CountWarns("scan incomplete"), 0u);
    EXPECT_TRUE(Fat32DeleteAtPath(v, FilePath(10).c_str()));
    EXPECT_EQ(GetFat(g, AliasFirst(10)), 0u);
    (void)Fat32Shutdown();
    EXPECT_FALSE(CleanBit(g));
}

// A directory reached through two records (a torn directory rename) is walked
// twice: its files are the SAME records seen twice, never twins - none of
// them may be retired. A record naming a cluster past the volume is flagged.
void TestDirectoryReachedTwiceKeepsItsFiles()
{
    const Geo g = BuildImage(&AliasFirst);
    PlantRecord(g, g.root_cluster, kDirs, "DUP        ", 0x10, kDirBase, 0); // second name for D00
    PlantRecord(g, g.root_cluster, kDirs + 1, "BAD     BIN", 0x20, g.clusters + 100u, 100);
    const Volume* v = Remount();
    REQUIRE(v != nullptr);
    EXPECT_EQ(CountWarns("twin record retired"), 0u);
    EXPECT_EQ(CountWarns("outside the volume"), 1u);
    u32 missing = 0;
    for (u32 i = 0; i < kFilesPerDir; ++i)
    {
        DirEntry e{};
        missing += Fat32LookupPath(v, FilePath(i).c_str(), &e) ? 0u : 1u;
    }
    EXPECT_EQ(missing, 0u);
    (void)Fat32Shutdown();
}

// Crafted media: a directory DAG 40 deep whose every level names the next
// twice (2^40 paths, no cycle). The scan must stop on its I/O budget as an
// incomplete scan (frees inhibited for the mount, volume dirty), not walk
// for ever under the mount guard.
void TestCrossLinkedDirectoryDagHitsTheBudget()
{
    const Geo g = BuildImage(&AliasFirst);
    constexpr u32 kDagBase = 50000;
    constexpr u32 kDagDepth = 40;
    PlantRecord(g, g.root_cluster, kDirs, "DAG        ", 0x10, kDagBase, 0);
    for (u32 i = 0; i < kDagDepth; ++i)
    {
        const u32 dir = kDagBase + i;
        SetFat(g, dir, 0x0FFFFFFFu);
        PlantRecord(g, dir, 0, ".          ", 0x10, dir, 0);
        PlantRecord(g, dir, 1, "..         ", 0x10, 0, 0);
        if (i + 1 < kDagDepth)
        {
            PlantRecord(g, dir, 2, "A          ", 0x10, dir + 1, 0);
            PlantRecord(g, dir, 3, "B          ", 0x10, dir + 1, 0);
        }
    }
    const Volume* v = Remount();
    REQUIRE(v != nullptr);
    EXPECT_EQ(CountWarns("scan incomplete"), 1u);
    EXPECT_TRUE(Fat32DeleteAtPath(v, FilePath(11).c_str()));
    EXPECT_EQ(GetFat(g, AliasFirst(11)), 0x0FFFFFFFu); // frees inhibited this mount
    (void)Fat32Shutdown();
    EXPECT_FALSE(CleanBit(g));
}

// FAT32 cluster numbers are 28-bit: the top nibble of a record's first
// cluster is reserved and ignored. A record naming 0xF0000000 | c owns c,
// so beside file 0's record over c (a different size: not a torn-rename
// twin) it is a shared chain, not "outside the volume".
void TestReservedClusterBitsAreMasked()
{
    const Geo g = BuildImage(&AliasFirst);
    PlantRecord(g, g.root_cluster, kDirs, "HIGH    BIN", 0x20, 0xF0000000u | AliasFirst(0), 200);
    const Volume* v = Remount();
    REQUIRE(v != nullptr);
    EXPECT_EQ(CountWarns("outside the volume"), 0u);
    EXPECT_EQ(CountWarns("owned by several records"), 1u);
    EXPECT_TRUE(Fat32DeleteAtPath(v, "/HIGH.BIN"));
    EXPECT_EQ(GetFat(g, AliasFirst(0)), 0x0FFFFFFFu); // shared: never freed
    (void)Fat32Shutdown();
}

// Crafted media: a directory record names a cluster past the BPB's volume
// end but still on the device, holding an exact twin of file 0. The walk
// must refuse the out-of-volume directory (scan incomplete) instead of
// retiring the twin there - a write outside the declared volume.
void TestDirectoryClusterOutsideVolumeIsNotWalked()
{
    const Geo g = BuildImage(&AliasFirst);
    u8* bs = SectorForWrite(0);
    const u32 total = Le(bs + 32, 4) - 8u * 1000u; // the volume ends 1000 clusters before the device
    for (u32 i = 0; i < 4; ++i)
        bs[32 + i] = static_cast<u8>(total >> (8u * i));
    const u32 cluster_end = static_cast<u32>((total - g.data_start) / g.spc) + 2u;
    const u32 outside = cluster_end + 10u;
    SetFat(g, outside, 0x0FFFFFFFu);
    PlantRecord(g, g.root_cluster, kDirs, "OUT        ", 0x10, outside, 0);
    PlantRecord(g, outside, 0, "VICTIM  BIN", 0x20, AliasFirst(0), 100);
    const Volume* v = Remount();
    REQUIRE(v != nullptr);
    EXPECT_EQ(CountWarns("scan incomplete"), 1u);
    EXPECT_EQ(CountWarns("twin record retired"), 0u);
    EXPECT_EQ(SectorForWrite(g.data_start + u64(outside - 2u) * g.spc)[0], static_cast<u8>('V'));
    DirEntry e{};
    EXPECT_TRUE(Fat32LookupPath(v, FilePath(0).c_str(), &e));
    EXPECT_FALSE(Fat32LookupPath(v, "/OUT/VICTIM.BIN", &e)); // lookups never read outside the volume either
    (void)Fat32Shutdown();
}

// A chain link past the FAT's last sector must read as end-of-chain, never
// as whatever data sector lies at that offset from the FAT's start.
void TestFatEntryPastTheFatReadsAsEnd()
{
    const Geo g = BuildImage(&AliasFirst);
    const u32 past = (g.num_fats * g.fat_size + 100u) * (kSectorBytes / 4u); // FAT offset = data_start + 100
    u8* data = SectorForWrite(g.data_start + 100u);
    data[0] = 0x78;
    data[1] = 0x56;
    data[2] = 0x34;
    data[3] = 0x02;
    const Volume* v = Remount();
    REQUIRE(v != nullptr);
    EXPECT_EQ(internal::ReadFatEntry(*v, past), 0x0FFFFFFFu);
    (void)Fat32Shutdown();
}

// Crafted geometry: spc 1 and total_sectors near 2^32 claim ~2^32 clusters,
// past FAT32's 28-bit range, and a record names cluster 2 + 256 * 2^20 (the
// first cluster past the scan's 256 counting windows). The probe must refuse
// the volume; before the fix it mounted and the counting walk wrote past
// window_records (ASan: global-buffer-overflow). Last: aborts under ASan
// on the unfixed scan.
void TestOversizedGeometryIsRefused()
{
    const Geo g = BuildImage(&AliasFirst);
    PlantRecord(g, g.root_cluster, kDirs, "HIGH    BIN", 0x20, 0x10000002u, 100);
    u8* bs = SectorForWrite(0);
    bs[13] = 1; // sectors per cluster
    const u32 total = 0xFFFFFFF0u;
    for (u32 i = 0; i < 4; ++i)
        bs[32 + i] = static_cast<u8>(total >> (8u * i));
    EXPECT_TRUE(Remount() == nullptr);
    (void)Fat32Shutdown();
}

} // namespace

int main()
{
    TestAliasedFirstClustersAreNotShared();
    TestTwinsBeyondOneBatchAreAllRetired();
    TestIncompleteScanIsNotPermanent();
    TestDirectoryReachedTwiceKeepsItsFiles();
    TestCrossLinkedDirectoryDagHitsTheBudget();
    TestReservedClusterBitsAreMasked();
    TestDirectoryClusterOutsideVolumeIsNotWalked();
    TestFatEntryPastTheFatReadsAsEnd();
    TestOversizedGeometryIsRefused(); // last: overflows a static array on the unfixed scan
    (void)Fat32Shutdown();
    return duetos_host_test::finish_main("fat32_mount_scan_w2f2");
}
