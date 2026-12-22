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
//
// rg: the same device drives the system-reserved gate (fat32_reserved.cpp):
// a reserved directory record past the 64th cluster of /BOOT or of the root
// must still be found (the gate walks with WalkDirOnDisk; WalkDirChain then
// stopped after 64 clusters), and an unreadable or cyclic reserved chain fails
// closed.
// Plus fault coverage for Fat32ReleaseChain / FreeClusterChain (leak, never
// free past an unreadable link), RecordInRootDir ("maybe" refills the root
// snapshot), Fat32WriteInPlace and Fat32ReadFileStream.

#include "drivers/storage/block.h"
#include "fs/fat32.h"
#include "fs/fat32_internal.h"
#include "fs/fat32_write_internal.h"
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
// Disarm after the first failed read of the sector alone (a transient error).
// The driver reads a FAT window first and falls back to the one sector it needs.
bool g_fail_once = false;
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
        if (g_fail_once && count == 1u)
            g_fail_armed = false;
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

// rg: reserved-gate and fault-coverage fixtures, planted only by the tests
// that use them (BuildAndMountWith). FAT sector of cluster c = c / 128.
constexpr u32 kLongDirClusters = 66; // past WalkDirChain's old 64-cluster cap
constexpr u32 kBoot = 12000;         // /BOOT (FAT sector 93; 66 clusters in the deep-tree fixture)
constexpr u32 kGrub = 12288;         // /BOOT/GRUB2, its record in /BOOT's 66th cluster
constexpr u32 kGrubCfg = 12416;      // /BOOT/GRUB2/GRUB.CFG data
constexpr u32 kPub = 12544;          // /PUB (non-reserved directory)
constexpr u32 kPubData = 12672;      // /PUB/DATA.BIN data
constexpr u32 kRootExt = 13000;      // root grown to 66 clusters: 13000 .. 13064
constexpr u32 kBootB = 13312;        // /BOOT whose record is in the root's 66th cluster
constexpr u32 kBootBCfg = 13440;     // its GRUB.CFG data
constexpr u32 kFreeB = 13568;        // FREE.BIN data (root's 66th cluster)
constexpr u32 kGuardB = 13696;       // GUARD.DAT data (root's 66th cluster)
constexpr u32 kRollback = 15359;     // unpublished 3-cluster chain; FAT[15359] sector 119, FAT[15360] sector 120
constexpr u32 kRootR2 = 16000;       // the root's second cluster (RecordInRootDir fixture)
constexpr u32 kFileR = 16512;        // R.BIN data, its record in the root's second cluster
constexpr u32 kFixtureTop = 16600;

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
    g_fail_once = false;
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

// Fail the next read covering `lba` only: a transient error, so a later
// read-modify-write of the same sector succeeds and any code that went on
// past the failed link would visibly change the FAT.
void ArmOnce(u64 lba)
{
    Arm(lba, /*then_succeed=*/false);
    g_fail_once = true;
}

void Disarm()
{
    g_fail_armed = false;
    g_disarm_on_fat_write = false;
    g_fail_once = false;
}

// Format, plant every fixture object raw (plus `extra`'s objects), mark the
// volume clean (no mount scan: it would warm the FAT sector cache), mount, and
// dirty it once with a root create so the operation under test starts with the
// dirty mark done.
const Volume* BuildAndMountCore(u32 bad_link_i, bool set_bad_i, u32 bad_link_j, bool set_bad_j, void (*extra)())
{
    (void)Fat32Shutdown();
    g_sectors.clear();
    ResetFaults();
    if (!Fat32Format(0u, kVolumeSectors))
        return nullptr;
    g_geo = ReadGeo();
    g_fat_lo = g_geo.reserved;
    g_fat_hi = g_geo.data_start;
    if (g_geo.cluster_bytes == 0 || g_geo.clusters < kFixtureTop)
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
    if (extra != nullptr)
        extra();

    SetCleanBit(true);
    u32 idx = 99u;
    if (!Fat32Probe(0u, &idx))
        return nullptr;
    const Volume* v = Fat32Volume(idx);
    if (v == nullptr || Fat32CreateAtPath(v, "/PRIME.TXT", "p", 1) != 1)
        return nullptr;
    return v;
}

const Volume* BuildAndMount(u32 bad_link_i = 0, bool set_bad_i = false, u32 bad_link_j = 0, bool set_bad_j = false)
{
    return BuildAndMountCore(bad_link_i, set_bad_i, bad_link_j, set_bad_j, nullptr);
}

const Volume* BuildAndMountWith(void (*extra)())
{
    return BuildAndMountCore(0, false, 0, false, extra);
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

// ---- rg: system-reserved gate past the old WalkDirChain cap + fault coverage ----

u8 ByteAt(u64 lba, u32 index = 0)
{
    const auto it = g_sectors.find(lba);
    return it == g_sectors.end() ? u8{0} : it->second[index];
}

bool CleanBitSet()
{
    const auto it = g_sectors.find(g_geo.reserved);
    return it != g_sectors.end() && (Le(it->second.data() + 4, 4) & 0x08000000u) != 0;
}

// Every slot of directory cluster `cluster` from `from_slot` on is a deleted
// record: the walkers step over it without stopping (0x00 would end them).
void FillDeleted(u32 cluster, u32 from_slot)
{
    for (u32 s = from_slot; s < SlotsPerCluster(); ++s)
        PlantRecord(cluster, s,
                    "\xE5"
                    "DEL    BIN",
                    0x20, 0, 0);
}

void PlantDirHead(u32 dir, u32 parent)
{
    PlantChain(dir, 1);
    PlantRecord(dir, 0, ".          ", 0x10, dir, 0);
    PlantRecord(dir, 1, "..         ", 0x10, parent, 0);
}

void PlantOneClusterFile(u32 first, u8 pattern)
{
    PlantChain(first, 1);
    FillFileClusters(first, 1, pattern);
}

// Grow the root by `n` clusters (ext .. ext + n - 1). Every slot before the
// last of them is a deleted record, so a walk meets the last cluster's
// records only after crossing every earlier cluster. Returns that cluster.
u32 ExtendRoot(u32 ext, u32 n)
{
    FillDeleted(g_geo.root_cluster, g_root_slot);
    SetFat(g_geo.root_cluster, ext);
    PlantChain(ext, n);
    for (u32 i = 0; i + 1 < n; ++i)
        FillDeleted(ext + i, 0);
    return ext + n - 1;
}

// /BOOT is 66 clusters long and its subdirectory GRUB2 is recorded in the
// 66th; /ALIAS is a cross-linked record over GRUB2's cluster, so GRUB.CFG is
// reachable (and identified) without naming a reserved path.
void PlantDeepReservedTree()
{
    PlantRootRecord("BOOT       ", 0x10, kBoot, 0);
    PlantRootRecord("ALIAS      ", 0x10, kGrub, 0);
    PlantChain(kBoot, kLongDirClusters);
    PlantRecord(kBoot, 0, ".          ", 0x10, kBoot, 0);
    PlantRecord(kBoot, 1, "..         ", 0x10, 0, 0);
    FillDeleted(kBoot, 2);
    for (u32 i = 1; i + 1 < kLongDirClusters; ++i)
        FillDeleted(kBoot + i, 0);
    PlantRecord(kBoot + kLongDirClusters - 1, 0, "GRUB2      ", 0x10, kGrub, 0);
    PlantDirHead(kGrub, kBoot);
    PlantRecord(kGrub, 2, "GRUB    CFG", 0x20, kGrubCfg, 16);
    PlantOneClusterFile(kGrubCfg, 0x30);
}

// The root is 66 clusters long and /BOOT, FREE.BIN and GUARD.DAT are
// recorded in its 66th. /ALIAS2 is a cross-link over /BOOT's cluster and
// /ALIASR over the root's 66th cluster.
void PlantReservedPastRootCap()
{
    const u32 tail_cluster = kRootExt + kLongDirClusters - 2;
    PlantRootRecord("ALIAS2     ", 0x10, kBootB, 0);
    PlantRootRecord("ALIASR     ", 0x10, tail_cluster, 0);
    const u32 tail = ExtendRoot(kRootExt, kLongDirClusters - 1);
    PlantRecord(tail, 0, "BOOT       ", 0x10, kBootB, 0);
    PlantRecord(tail, 1, "FREE    BIN", 0x20, kFreeB, 16);
    PlantRecord(tail, 2, "GUARD   DAT", 0x20, kGuardB, 16);
    PlantDirHead(kBootB, 0);
    PlantRecord(kBootB, 2, "GRUB    CFG", 0x20, kBootBCfg, 16);
    PlantOneClusterFile(kBootBCfg, 0x31);
    PlantOneClusterFile(kFreeB, 0x32);
    PlantOneClusterFile(kGuardB, 0x33);
}

// /BOOT (one cluster, empty) and /PUB/DATA.BIN, a file outside every reserved
// tree.
void PlantBootAndPublicDir()
{
    PlantRootRecord("BOOT       ", 0x10, kBoot, 0);
    PlantDirHead(kBoot, 0);
    PlantRootRecord("PUB        ", 0x10, kPub, 0);
    PlantDirHead(kPub, 0);
    PlantRecord(kPub, 2, "DATA    BIN", 0x20, kPubData, 16);
    PlantOneClusterFile(kPubData, 0x34);
}

// The same, with /BOOT's chain a one-cluster cycle.
void PlantCyclicBoot()
{
    PlantBootAndPublicDir();
    SetFat(kBoot, kBoot);
}

void PlantRollbackChain()
{
    PlantChain(kRollback, 3);
}

// A two-cluster root with R.BIN recorded in the second cluster.
void PlantSecondRootClusterFile()
{
    const u32 tail = ExtendRoot(kRootR2, 1);
    PlantRecord(tail, 0, "R       BIN", 0x20, kFileR, 100);
    PlantOneClusterFile(kFileR, 0x35);
}

// A reserved subdirectory recorded past the 64th cluster of /BOOT is still
// part of the reserved tree: a write by identity into it is refused. Before
// the gate walked with WalkDirOnDisk, WalkDirChain stopped at cluster 64,
// reported the walk complete, never queued GRUB2, and the write landed.
void TestReservedGateSeesSubdirPastWalkCap()
{
    const Volume* v = BuildAndMountWith(&PlantDeepReservedTree);
    REQUIRE(v != nullptr);
    DirEntry e{};
    REQUIRE(Fat32LookupPath(v, "/ALIAS/GRUB.CFG", &e));
    REQUIRE(e.slot_pos != 0);
    const u8 x = 0xEE;
    EXPECT_EQ(Fat32WriteInPlace(v, &e, 0, &x, 1), -1);
    EXPECT_EQ(ByteAt(ClusterLba(kGrubCfg)), 0x30u);
}

// The root pass, the same way: /BOOT recorded in the root's 66th cluster
// still roots a reserved tree, GUARD.DAT there is still a reserved root file,
// and FREE.BIN there is an ordinary file (when WalkDirChain stopped at 64
// clusters it never found its name, so the identity write failed closed as
// Unknown).
void TestReservedGateSeesRootRecordsPastWalkCap()
{
    const Volume* v = BuildAndMountWith(&PlantReservedPastRootCap);
    REQUIRE(v != nullptr);
    const u8 x = 0xEE;
    DirEntry cfg{};
    REQUIRE(Fat32LookupPath(v, "/ALIAS2/GRUB.CFG", &cfg));
    EXPECT_EQ(Fat32WriteInPlace(v, &cfg, 0, &x, 1), -1);
    EXPECT_EQ(ByteAt(ClusterLba(kBootBCfg)), 0x31u);
    DirEntry guard{};
    REQUIRE(Fat32LookupPath(v, "/ALIASR/GUARD.DAT", &guard));
    EXPECT_EQ(Fat32WriteInPlace(v, &guard, 0, &x, 1), -1);
    EXPECT_EQ(ByteAt(ClusterLba(kGuardB)), 0x33u);
    DirEntry free_file{};
    REQUIRE(Fat32LookupPath(v, "/ALIASR/FREE.BIN", &free_file));
    EXPECT_EQ(Fat32WriteInPlace(v, &free_file, 0, &x, 1), 1);
    EXPECT_EQ(ByteAt(ClusterLba(kFreeB)), 0xEEu);
}

// ChainHolds answers Unknown when a reserved directory's link cannot be read
// (or its chain is a cycle): a write to a file OUTSIDE every reserved tree is
// refused rather than allowed from a truncated membership test.
void TestReservedGateFailsClosedOnUnknownChain()
{
    const u8 x = 0xEE;
    {
        const Volume* v = BuildAndMountWith(&PlantBootAndPublicDir);
        REQUIRE(v != nullptr);
        DirEntry e{};
        REQUIRE(Fat32LookupPath(v, "/PUB/DATA.BIN", &e));
        Arm(FatSector(kBoot), /*then_succeed=*/false);
        const i64 rc = Fat32WriteInPlace(v, &e, 0, &x, 1);
        Disarm();
        EXPECT_TRUE(g_failed_reads > 0);
        EXPECT_EQ(rc, -1);
        EXPECT_EQ(ByteAt(ClusterLba(kPubData)), 0x34u);
        // Healthy device: the file is outside the tree and the write lands
        // (the Unknown verdict was not cached).
        EXPECT_EQ(Fat32WriteInPlace(v, &e, 0, &x, 1), 1);
        EXPECT_EQ(ByteAt(ClusterLba(kPubData)), 0xEEu);
    }
    {
        const Volume* v = BuildAndMountWith(&PlantCyclicBoot);
        REQUIRE(v != nullptr);
        DirEntry e{};
        REQUIRE(Fat32LookupPath(v, "/PUB/DATA.BIN", &e));
        EXPECT_EQ(Fat32WriteInPlace(v, &e, 0, &x, 1), -1);
        EXPECT_EQ(ByteAt(ClusterLba(kPubData)), 0x34u);
    }
}

// Fat32ReleaseChain (delete): a link that cannot be read stops the release;
// the clusters behind it leak (stay allocated) and the volume stays dirty.
void TestReleaseChainLeaksPastAFailedLink()
{
    // Control: a clean unmount sets the clean bit, so its absence below is
    // the leak keeping the volume dirty.
    REQUIRE(BuildAndMount() != nullptr);
    (void)Fat32Shutdown();
    EXPECT_TRUE(CleanBitSet());

    const Volume* v = BuildAndMount();
    REQUIRE(v != nullptr);
    ArmOnce(FatSector(kFileT + 1)); // FAT[9600]; FAT[9599] (sector 74) reads fine
    const bool deleted = Fat32DeleteAtPath(v, "/T.BIN");
    EXPECT_FALSE(g_fail_armed); // the fault hit
    Disarm();
    EXPECT_TRUE(deleted);
    EXPECT_EQ(GetFat(kFileT), 0u);
    EXPECT_EQ(GetFat(kFileT + 1), kFileT + 2);
    EXPECT_EQ(GetFat(kFileT + 2), 0x0FFFFFFFu);
    DirEntry e{};
    EXPECT_FALSE(Fat32LookupPath(v, "/T.BIN", &e));
    (void)Fat32Shutdown();
    EXPECT_FALSE(CleanBitSet());
}

// FreeClusterChain (rollback free): the same - leak from the unreadable link
// on, report failure, keep the volume dirty.
void TestRollbackFreeLeaksPastAFailedLink()
{
    const Volume* v = BuildAndMountWith(&PlantRollbackChain);
    REQUIRE(v != nullptr);
    ArmOnce(FatSector(kRollback + 1));
    bool freed = true;
    {
        internal::Fat32VolumeGuard guard(v);
        freed = internal_write::FreeClusterChain(*v, kRollback);
    }
    EXPECT_FALSE(g_fail_armed); // the fault hit
    Disarm();
    EXPECT_FALSE(freed);
    EXPECT_EQ(GetFat(kRollback), 0u);
    EXPECT_EQ(GetFat(kRollback + 1), kRollback + 2);
    EXPECT_EQ(GetFat(kRollback + 2), 0x0FFFFFFFu);
    (void)Fat32Shutdown();
    EXPECT_FALSE(CleanBitSet());
}

// Fat32AppendAtSlot inside a system-write scope, emulated exactly as
// fs::SystemFileWriteScope does it (lock the volume, mark its slot), so the
// reserved gate - which reads the root's link before RecordInRootDir does -
// stands aside. Every mounted volume carries the ownership marker (Fat32Probe
// does not adopt a foreign one), so the gate always applies otherwise.
i64 AppendAtSlotInScope(const Volume* v, const DirEntry& e, const void* buf, u64 len)
{
    bool owns = false;
    const u32 slot = internal::Fat32ScopeLockVolume(v, &owns);
    internal::Fat32SystemWriteEnter(slot);
    const i64 rc = Fat32AppendAtSlot(v, e.slot_pos, e.slot_gen, buf, len);
    internal::Fat32SystemWriteLeave(slot);
    if (owns)
        internal::Fat32ScopeUnlockVolume(slot);
    return rc;
}

// RecordInRootDir: when the root's link cannot be read it answers "maybe"
// (true), so the root snapshot is refilled instead of keeping a stale size.
void TestRecordInRootDirUnknownRefillsSnapshot()
{
    const Volume* v = BuildAndMountWith(&PlantSecondRootClusterFile);
    REQUIRE(v != nullptr);
    const DirEntry* snap = Fat32FindInRoot(v, "R.BIN");
    REQUIRE(snap != nullptr);
    EXPECT_EQ(snap->size_bytes, 100u);
    DirEntry e{};
    REQUIRE(Fat32LookupPath(v, "/R.BIN", &e));
    const u8 data[4] = {1, 2, 3, 4};
    Arm(FatSector(g_geo.root_cluster), /*then_succeed=*/false);
    const i64 rc = AppendAtSlotInScope(v, e, data, sizeof(data));
    Disarm();
    EXPECT_TRUE(g_failed_reads > 0);
    EXPECT_EQ(rc, static_cast<i64>(sizeof(data)));
    // The refill was cut short by the same fault: R.BIN is absent from the
    // snapshot, never present with the stale size 100.
    const DirEntry* after = Fat32FindInRoot(v, "R.BIN");
    EXPECT_TRUE(after == nullptr || after->size_bytes == 104u);
    // Healthy device: the next append refills it completely.
    EXPECT_EQ(AppendAtSlotInScope(v, e, data, sizeof(data)), static_cast<i64>(sizeof(data)));
    after = Fat32FindInRoot(v, "R.BIN");
    EXPECT_TRUE(after != nullptr && after->size_bytes == 108u);
}

// Fat32WriteInPlace: a link on the way to the target cluster that cannot be
// read fails the write before anything is written.
void TestWriteInPlaceFailsOnAFailedLink()
{
    const Volume* v = BuildAndMount();
    REQUIRE(v != nullptr);
    DirEntry e{};
    REQUIRE(Fat32LookupPath(v, "/T.BIN", &e));
    const u64 offset = 2u * g_geo.cluster_bytes + 5u; // third cluster: needs FAT[9599] and FAT[9600]
    const u8 x = 0xEE;
    Arm(FatSector(kFileT + 1), /*then_succeed=*/false);
    const i64 rc = Fat32WriteInPlace(v, &e, offset, &x, 1);
    Disarm();
    EXPECT_TRUE(g_failed_reads > 0);
    EXPECT_EQ(rc, -1);
    EXPECT_EQ(ByteAt(ClusterLba(kFileT + 2), 5), 0x62u);
    EXPECT_EQ(Fat32WriteInPlace(v, &e, offset, &x, 1), 1);
    EXPECT_EQ(ByteAt(ClusterLba(kFileT + 2), 5), 0xEEu);
}

struct StreamCount
{
    u64 bytes;
    u32 chunks;
};

bool CountChunk(const u8*, u64 len, void* ctx)
{
    auto* c = static_cast<StreamCount*>(ctx);
    c->bytes += len;
    ++c->chunks;
    return true;
}

// Fat32ReadFileStream: a failed link or a failed data read is an error, never
// a clean (short) end of the stream.
void TestReadFileStreamFailsInsteadOfTruncating()
{
    const Volume* v = BuildAndMount();
    REQUIRE(v != nullptr);
    DirEntry e{};
    REQUIRE(Fat32LookupPath(v, "/F.BIN", &e));
    StreamCount c{};
    Arm(FatSector(kFileF), /*then_succeed=*/false);
    bool ok = Fat32ReadFileStream(v, &e, &CountChunk, &c);
    Disarm();
    EXPECT_TRUE(g_failed_reads > 0);
    EXPECT_FALSE(ok);
    EXPECT_EQ(c.chunks, 1u); // the first cluster was delivered before its link
    c = StreamCount{};
    Arm(ClusterLba(kFileF + 1), /*then_succeed=*/false);
    ok = Fat32ReadFileStream(v, &e, &CountChunk, &c);
    Disarm();
    EXPECT_TRUE(g_failed_reads > 0);
    EXPECT_FALSE(ok);
    c = StreamCount{};
    EXPECT_TRUE(Fat32ReadFileStream(v, &e, &CountChunk, &c));
    EXPECT_EQ(c.bytes, 2u * g_geo.cluster_bytes);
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
    TestReservedGateSeesSubdirPastWalkCap();
    TestReservedGateSeesRootRecordsPastWalkCap();
    TestReservedGateFailsClosedOnUnknownChain();
    TestReleaseChainLeaksPastAFailedLink();
    TestRollbackFreeLeaksPastAFailedLink();
    TestRecordInRootDirUnknownRefillsSnapshot();
    TestWriteInPlaceFailsOnAFailedLink();
    TestReadFileStreamFailsInsteadOfTruncating();
    (void)Fat32Shutdown();
    return duetos_host_test::finish_main("fat32_link_error_b2f");
}
