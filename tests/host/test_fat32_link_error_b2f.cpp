// b2f: a FAT32 chain link that cannot be read (or is invalid) is an I/O
// error, never the end of the chain (kernel/fs/fat32.cpp ReadFatLink).
//
// Before the fix ReadFatEntry returned 0x0FFFFFFF (end-of-chain) on a failed
// FAT sector read, and every write path folded that into "this is the tail":
//   - create in a full directory: the name probes saw a short directory and
//     ReserveRunInDir linked the fresh cluster after the FIRST cluster whose
//     link read failed. When the FAT sector read then succeeded inside
//     WriteFatEntry, the mid-chain link was overwritten and every entry
//     behind it was orphaned;
//   - append: the data landed in a mid-chain cluster and the chain was cut;
//   - rmdir: a directory whose live entries sit behind the failed link read
//     as empty, so it was deleted and its chain freed;
//   - truncate: the size was stored though the cut point's link was unknown;
//   - a free (0), reserved (1), bad (0x0FFFFFF7) or out-of-range link was
//     taken as the tail too.
//
// The disk is a real Fat32Format'ed sparse RAM disk with directories and
// files planted raw. The fault device fails reads of chosen FAT sectors;
// "fail-then-succeed" mode disarms on the first write into the FAT region
// (the fresh-cluster EOC mark), so the link write that follows reads the
// sector fine - exactly the orphaning sequence.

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
constexpr duetos::u64 kVolumeSectors = 1'100'000ull;

// Sparse disk: absent sectors read as zeros.
std::map<duetos::u64, std::vector<duetos::u8>> g_sectors;

// Fault plan: while armed, a read covering g_fail_lba fails. With
// g_disarm_on_fat_write, the first write touching [g_fat_lo, g_fat_hi)
// disarms the fault (fail-then-succeed).
bool g_fail_armed = false;
duetos::u64 g_fail_lba = ~duetos::u64{0};
bool g_disarm_on_fat_write = false;
duetos::u64 g_fat_lo = 0;
duetos::u64 g_fat_hi = 0;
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
    if (g_fail_armed && g_fail_lba >= lba && g_fail_lba - lba < count)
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
    if (g_disarm_on_fat_write && lba < g_fat_hi && lba + count > g_fat_lo)
        g_fail_armed = false;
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
    u32 cluster_bytes;
};

Geo g_geo{};
u32 g_root_slot = 0;

// Planted objects. Each chain head sits in its own FAT sector (128 entries
// per 512-byte FAT sector), so one fault never covers two of them.
constexpr u32 kDirD = 5000;   // full directory, 3 clusters
constexpr u32 kFileG = 6000;  // 3-cluster file (append)
constexpr u32 kDirE = 7000;   // dots + deleted slots, then a live entry in cluster 2
constexpr u32 kFileF = 8200;  // 2-cluster file (read)
constexpr u32 kFileT = 9599;  // 3-cluster file; FAT[9599] / FAT[9600] in sectors 74 / 75
constexpr u32 kFileI = 10000; // 1-cluster file whose link is overwritten (invalid links)
constexpr u32 kDirJ = 11000;  // full 1-cluster directory whose link is overwritten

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

u64 FatSector(u32 c)
{
    return g_geo.reserved + (u64(c) * 4u) / kSectorBytes;
}

u64 ClusterLba(u32 c)
{
    return g_geo.data_start + u64(c - 2u) * g_geo.spc;
}

u32 GetFat(u32 c)
{
    const auto it = g_sectors.find(FatSector(c));
    if (it == g_sectors.end())
        return 0;
    return Le(it->second.data() + (c * 4u) % kSectorBytes, 4) & 0x0FFFFFFFu;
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

void SetCleanBit(bool clean)
{
    for (u32 copy = 0; copy < g_geo.num_fats; ++copy)
    {
        u8* sec = SectorForWrite(g_geo.reserved + u64(copy) * g_geo.fat_size);
        u32 v = Le(sec + 4, 4);
        v = clean ? (v | 0x08000000u) : (v & ~0x08000000u);
        for (u32 i = 0; i < 4; ++i)
            sec[4 + i] = static_cast<u8>(v >> (8u * i));
    }
}

// 32-byte SFN record at slot `slot` of the directory starting at contiguous
// cluster `dir_first`.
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

// Contiguous chain first .. first + n - 1, EOC-terminated.
void PlantChain(u32 first, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        SetFat(first + i, i + 1 < n ? first + i + 1 : 0x0FFFFFFFu);
}

u32 SlotsPerCluster()
{
    return g_geo.cluster_bytes / 32u;
}

std::string FileName11(u32 i)
{
    char buf[16];
    std::snprintf(buf, sizeof(buf), "F%07uBIN", i);
    return std::string(buf);
}

std::string FilePathInD(u32 i)
{
    char buf[32];
    std::snprintf(buf, sizeof(buf), "/D/F%07u.BIN", i);
    return std::string(buf);
}

// Number of files planted in D (every slot of 3 clusters but the dot pair).
u32 FilesInD()
{
    return 3u * SlotsPerCluster() - 2u;
}

void FillFileClusters(u32 first, u32 n, u8 pattern)
{
    for (u32 c = 0; c < n; ++c)
    {
        for (u32 s = 0; s < g_geo.spc; ++s)
            std::memset(SectorForWrite(ClusterLba(first + c) + s), static_cast<int>(pattern + c), kSectorBytes);
    }
}

// First 0x00 slot of the root cluster (Fat32Format may have planted records).
u32 FirstFreeRootSlot()
{
    const u32 per_sector = kSectorBytes / 32u;
    for (u32 slot = 0; slot < SlotsPerCluster(); ++slot)
    {
        const auto it = g_sectors.find(ClusterLba(g_geo.root_cluster) + slot / per_sector);
        if (it == g_sectors.end() || it->second[(slot % per_sector) * 32u] == 0x00)
            return slot;
    }
    return SlotsPerCluster();
}

void ResetFaults()
{
    g_fail_armed = false;
    g_fail_lba = ~u64{0};
    g_disarm_on_fat_write = false;
    g_failed_reads = 0;
}

// Fail reads covering `lba` until disarmed; `then_succeed` = disarm on the
// first write into the FAT region.
void Arm(u64 lba, bool then_succeed)
{
    g_fail_lba = lba;
    g_disarm_on_fat_write = then_succeed;
    g_failed_reads = 0;
    g_fail_armed = true;
}

void Disarm()
{
    g_fail_armed = false;
    g_disarm_on_fat_write = false;
}

// Format, plant every fixture object raw, mark the volume clean (no mount
// scan: it would warm the FAT sector cache), mount, and dirty it once with
// a root create so the operation under test starts with the dirty mark done.
const Volume* BuildAndMount(u32 bad_link_i = 0, bool set_bad_i = false, u32 bad_link_j = 0, bool set_bad_j = false)
{
    (void)Fat32Shutdown();
    g_sectors.clear();
    ResetFaults();
    if (!Fat32Format(0u, kVolumeSectors))
        return nullptr;
    g_geo = ReadGeo();
    g_fat_lo = g_geo.reserved;
    g_fat_hi = g_geo.data_start;
    if (g_geo.cluster_bytes == 0 || g_geo.clusters < kDirJ + 16u)
        return nullptr;
    g_root_slot = FirstFreeRootSlot();

    // D: 3 clusters, every slot live.
    PlantChain(kDirD, 3);
    PlantRootRecord("D          ", 0x10, kDirD, 0);
    PlantRecord(kDirD, 0, ".          ", 0x10, kDirD, 0);
    PlantRecord(kDirD, 1, "..         ", 0x10, 0, 0);
    for (u32 i = 0; i < FilesInD(); ++i)
        PlantRecord(kDirD, 2 + i, FileName11(i).c_str(), 0x20, 0, 0);

    // G: 3 full clusters.
    PlantChain(kFileG, 3);
    FillFileClusters(kFileG, 3, 0x40);
    PlantRootRecord("G       BIN", 0x20, kFileG, 3u * g_geo.cluster_bytes);

    // E: cluster 1 = dots + deleted slots, cluster 2 = one live file.
    PlantChain(kDirE, 2);
    PlantRootRecord("E          ", 0x10, kDirE, 0);
    PlantRecord(kDirE, 0, ".          ", 0x10, kDirE, 0);
    PlantRecord(kDirE, 1, "..         ", 0x10, 0, 0);
    for (u32 s = 2; s < SlotsPerCluster(); ++s)
        PlantRecord(kDirE, s,
                    "\xE5"
                    "ONE    BIN",
                    0x20, 0, 0);
    PlantRecord(kDirE + 1, 0, "KEEP    BIN", 0x20, 0, 0);

    // F: 2 full clusters.
    PlantChain(kFileF, 2);
    FillFileClusters(kFileF, 2, 0x50);
    PlantRootRecord("F       BIN", 0x20, kFileF, 2u * g_geo.cluster_bytes);

    // T: 3 full clusters.
    PlantChain(kFileT, 3);
    FillFileClusters(kFileT, 3, 0x60);
    PlantRootRecord("T       BIN", 0x20, kFileT, 3u * g_geo.cluster_bytes);

    // I: 1 full cluster; J: full 1-cluster directory.
    PlantChain(kFileI, 1);
    FillFileClusters(kFileI, 1, 0x70);
    PlantRootRecord("I       BIN", 0x20, kFileI, g_geo.cluster_bytes);
    PlantChain(kDirJ, 1);
    PlantRootRecord("J          ", 0x10, kDirJ, 0);
    PlantRecord(kDirJ, 0, ".          ", 0x10, kDirJ, 0);
    PlantRecord(kDirJ, 1, "..         ", 0x10, 0, 0);
    for (u32 s = 2; s < SlotsPerCluster(); ++s)
        PlantRecord(kDirJ, s, FileName11(s).c_str(), 0x20, 0, 0);
    if (set_bad_i)
        SetFat(kFileI, bad_link_i);
    if (set_bad_j)
        SetFat(kDirJ, bad_link_j);

    SetCleanBit(true);
    u32 idx = 99u;
    if (!Fat32Probe(0u, &idx))
        return nullptr;
    const Volume* v = Fat32Volume(idx);
    if (v == nullptr || Fat32CreateAtPath(v, "/PRIME.TXT", "p", 1) != 1)
        return nullptr;
    return v;
}

bool ChainIntact(u32 first, u32 n)
{
    for (u32 i = 0; i < n; ++i)
    {
        if (GetFat(first + i) != (i + 1 < n ? first + i + 1 : 0x0FFFFFFFu))
            return false;
    }
    return true;
}

// The reported scenario: the FAT sector holding a full directory's links
// fails during the name probes, FindFreeRunInDir and the tail walk, then
// succeeds inside WriteFatEntry. The mid-chain link must never be rewritten.
void TestCreateInFullDirNeverLinksAfterAFailedRead()
{
    const Volume* v = BuildAndMount();
    REQUIRE(v != nullptr);
    Arm(FatSector(kDirD), /*then_succeed=*/true);
    const i64 rc = Fat32CreateAtPath(v, "/D/NEW.TXT", "y", 1);
    Disarm();
    EXPECT_TRUE(g_failed_reads > 0);
    EXPECT_TRUE(rc < 0);
    EXPECT_TRUE(ChainIntact(kDirD, 3));
    DirEntry e{};
    EXPECT_TRUE(Fat32LookupPath(v, FilePathInD(FilesInD() - 1).c_str(), &e));
    EXPECT_FALSE(Fat32LookupPath(v, "/D/NEW.TXT", &e));

    // Healthy device: the directory grows after its real tail.
    EXPECT_EQ(Fat32CreateAtPath(v, "/D/NEW.TXT", "y", 1), 1);
    EXPECT_EQ(GetFat(kDirD), kDirD + 1);
    EXPECT_EQ(GetFat(kDirD + 1), kDirD + 2);
    const u32 grown = GetFat(kDirD + 2);
    EXPECT_TRUE(grown >= 2 && grown < 0x0FFFFFF8u);
    EXPECT_TRUE(Fat32LookupPath(v, "/D/NEW.TXT", &e));
    EXPECT_TRUE(Fat32LookupPath(v, FilePathInD(FilesInD() - 1).c_str(), &e));
}

// Append must not take a failed link read for the tail of the file.
void TestAppendNeverExtendsAfterAFailedRead()
{
    const Volume* v = BuildAndMount();
    REQUIRE(v != nullptr);
    const u8 data[10] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
    Arm(FatSector(kFileG), /*then_succeed=*/true);
    const i64 rc = Fat32AppendAtPath(v, "/G.BIN", data, sizeof(data));
    Disarm();
    EXPECT_TRUE(g_failed_reads > 0);
    EXPECT_TRUE(rc < 0);
    EXPECT_TRUE(ChainIntact(kFileG, 3));
    DirEntry e{};
    EXPECT_TRUE(Fat32LookupPath(v, "/G.BIN", &e));
    EXPECT_EQ(e.size_bytes, 3u * g_geo.cluster_bytes);
    EXPECT_EQ(g_sectors[ClusterLba(kFileG)][0], 0x40u);

    // Healthy device: the append lands after the real tail.
    EXPECT_EQ(Fat32AppendAtPath(v, "/G.BIN", data, sizeof(data)), static_cast<i64>(sizeof(data)));
    EXPECT_EQ(GetFat(kFileG + 1), kFileG + 2);
    const u32 grown = GetFat(kFileG + 2);
    EXPECT_TRUE(grown >= 2 && grown < 0x0FFFFFF8u);
}

// rmdir must not conclude "empty" from a walk cut short by a failed link.
void TestRmdirNeverSeesEmptyAfterAFailedRead()
{
    const Volume* v = BuildAndMount();
    REQUIRE(v != nullptr);
    Arm(FatSector(kDirE), /*then_succeed=*/true);
    const bool removed = Fat32RmdirAtPath(v, "/E");
    Disarm();
    EXPECT_TRUE(g_failed_reads > 0);
    EXPECT_FALSE(removed);
    EXPECT_TRUE(ChainIntact(kDirE, 2));
    DirEntry e{};
    EXPECT_TRUE(Fat32LookupPath(v, "/E/KEEP.BIN", &e));
    // Healthy device: still not empty.
    EXPECT_FALSE(Fat32RmdirAtPath(v, "/E"));
    EXPECT_TRUE(Fat32LookupPath(v, "/E/KEEP.BIN", &e));
}

// A read across a failed link is an error, never a short (truncated) file.
void TestReadFailsInsteadOfTruncating()
{
    const Volume* v = BuildAndMount();
    REQUIRE(v != nullptr);
    DirEntry e{};
    REQUIRE(Fat32LookupPath(v, "/F.BIN", &e));
    std::vector<u8> buf(2u * g_geo.cluster_bytes);
    Arm(FatSector(kFileF), /*then_succeed=*/false);
    const i64 whole = Fat32ReadFile(v, &e, buf.data(), buf.size());
    const i64 at = Fat32ReadAt(v, &e, g_geo.cluster_bytes - 4u, buf.data(), 8u);
    Disarm();
    EXPECT_TRUE(g_failed_reads > 0);
    EXPECT_TRUE(whole < 0);
    EXPECT_TRUE(at < 0);
    EXPECT_EQ(Fat32ReadFile(v, &e, buf.data(), buf.size()), static_cast<i64>(buf.size()));
    EXPECT_EQ(buf[g_geo.cluster_bytes], 0x51u);
}

// Truncate reads the cut point's link before writing anything.
void TestTruncateWritesNothingAfterAFailedRead()
{
    const Volume* v = BuildAndMount();
    REQUIRE(v != nullptr);
    const u64 new_size = g_geo.cluster_bytes + g_geo.cluster_bytes / 2u; // keep 2 clusters
    Arm(FatSector(kFileT + 1), /*then_succeed=*/false);                  // FAT[9600]: sector 75, FAT[9599]: 74
    const i64 rc = Fat32TruncateAtPath(v, "/T.BIN", new_size);
    Disarm();
    EXPECT_TRUE(g_failed_reads > 0);
    EXPECT_TRUE(rc < 0);
    EXPECT_TRUE(ChainIntact(kFileT, 3));
    DirEntry e{};
    EXPECT_TRUE(Fat32LookupPath(v, "/T.BIN", &e));
    EXPECT_EQ(e.size_bytes, 3u * g_geo.cluster_bytes);
    // Healthy device: the cut happens.
    EXPECT_EQ(Fat32TruncateAtPath(v, "/T.BIN", new_size), static_cast<i64>(new_size));
    EXPECT_EQ(GetFat(kFileT + 1), 0x0FFFFFFFu);
    EXPECT_EQ(GetFat(kFileT + 2), 0u);
}

// Free (0), reserved (1), bad (0x0FFFFFF7) and past-the-volume links are
// corruption: no write path extends a chain from them.
void TestInvalidLinksAreErrorsNotTails()
{
    const u32 bad_links[] = {0u, 1u, 0x0FFFFFF7u, 0u /* past the volume, set below */};
    for (u32 k = 0; k < 4; ++k)
    {
        u32 bad = bad_links[k];
        if (k == 3)
        {
            // Needs the geometry: format once to learn the cluster count.
            REQUIRE(BuildAndMount() != nullptr);
            bad = g_geo.clusters + 7u;
        }
        const Volume* v = BuildAndMount(bad, true, bad, true);
        REQUIRE(v != nullptr);
        const u8 data[4] = {9, 9, 9, 9};
        EXPECT_TRUE(Fat32AppendAtPath(v, "/I.BIN", data, sizeof(data)) < 0);
        EXPECT_EQ(GetFat(kFileI), bad);
        DirEntry e{};
        EXPECT_TRUE(Fat32LookupPath(v, "/I.BIN", &e));
        EXPECT_EQ(e.size_bytes, g_geo.cluster_bytes);
        EXPECT_TRUE(Fat32CreateAtPath(v, "/J/NEW.TXT", "z", 1) < 0);
        EXPECT_EQ(GetFat(kDirJ), bad);
        EXPECT_TRUE(Fat32WriteAtPath(v, "/I.BIN", g_geo.cluster_bytes - 2u, data, sizeof(data)) < 0);
        EXPECT_EQ(GetFat(kFileI), bad);
        std::fprintf(stderr, "invalid link 0x%08x: checked\n", bad);
    }
}

} // namespace

int main()
{
    TestCreateInFullDirNeverLinksAfterAFailedRead();
    TestAppendNeverExtendsAfterAFailedRead();
    TestRmdirNeverSeesEmptyAfterAFailedRead();
    TestReadFailsInsteadOfTruncating();
    TestTruncateWritesNothingAfterAFailedRead();
    TestInvalidLinksAreErrorsNotTails();
    (void)Fat32Shutdown();
    return duetos_host_test::finish_main("fat32_link_error_b2f");
}
