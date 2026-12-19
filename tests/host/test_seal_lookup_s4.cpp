// test_seal_lookup_s4.cpp - hosted test for the tri-state root-file lookup
// the sealing glue reads SEALKEY.DAT / AUTH.DUE / AUTH.DUE.tmp through
// (sealing lane, slice 4, Mythos review fix 1).
//
// Covers kernel TU: kernel/fs/system_volume.cpp (SystemVolumeLookupRootFile),
// over the real FAT32 driver on an in-memory disk with read-failure
// injection.
//
// Problem it pins: security/seal_boot.cpp mapped every false return of
// Fat32LookupPath to SealFileRead::Absent. Fat32LookupPath also returns false
// when the directory walk itself fails (an I/O error), so a transient read
// error on the root directory read as "no key file": SealBootAttach then
// provisioned a fresh IRK over the real SEALKEY.DAT, or migrated the seeded
// default accounts over an unbound AUTH.DUE. The tri-state lookup keeps the
// three outcomes apart, and the glue maps only Absent to Absent:
//   1. Present regular files are Found with their size; missing ones Absent.
//   2. With every device read failing, all three seal names are Error -
//      while Fat32LookupPath returns the same `false` it returns for a real
//      miss (the conflation the old mapping turned into Absent).
//   3. A directory of that name, a nested path and an empty name are Error.
//   4. Reads restored: the same answers as in 1 (no cached failure).
//   5. A root directory over several clusters with only the FAT-sector reads
//      failing: every seal name past the first cluster is Error (the walker
//      before the FAT32 read-error fix read the failed link as end-of-chain).
//   6. A root chain past the 64-cluster cap with the entries beyond it is
//      Error; the entries in the 64th cluster are Found; a free (0) link
//      mid-chain is Error.

#include "drivers/storage/block.h"
#include "fs/fat32.h"
#include "fs/fat32_internal.h"
#include "fs/gpt.h"
#include "fs/system_reserved.h"
#include "fs/system_volume.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "security/seal_key.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace
{

constexpr duetos::u32 kSectorBytes = 512u;
constexpr duetos::u64 kFormatSectors = 70000ull;

std::vector<duetos::u8> g_disk;
std::atomic<bool> g_fail_reads{false};
// Fail only reads that touch [g_fail_lo, g_fail_hi) (the FAT region).
std::atomic<duetos::u64> g_fail_lo{0};
std::atomic<duetos::u64> g_fail_hi{0};

} // namespace

namespace duetos::drivers::storage
{

u32 BlockDeviceCount()
{
    return 1u;
}
u32 BlockDeviceSectorSize(u32 handle)
{
    return handle == 0 ? kSectorBytes : 0u;
}
u64 BlockDeviceSectorCount(u32 handle)
{
    return handle == 0 ? g_disk.size() / kSectorBytes : 0u;
}
bool BlockDeviceIsWritable(u32 handle)
{
    return handle == 0 && !g_disk.empty();
}
u32 BlockDeviceGeneration(u32)
{
    return 1u;
}
bool BlockDeviceIsRamBacked(u32)
{
    return false;
}
bool BlockDeviceIsAlive(u32 handle)
{
    return handle == 0;
}
bool BlockDeviceIsPartition(u32)
{
    return false;
}
bool BlockDevicePartitionOf(u32, u32*, u64*)
{
    return false;
}
void BlockOwnedRegionAdd(u32, u64, u64, const char*) {}
i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    const u64 sectors = BlockDeviceSectorCount(handle);
    if (g_fail_reads.load() || handle != 0 || buf == nullptr || lba > sectors || count > sectors - lba)
        return -1;
    if (lba < g_fail_hi.load() && lba + count > g_fail_lo.load())
        return -1;
    std::memcpy(buf, &g_disk[static_cast<std::size_t>(lba) * kSectorBytes], std::size_t(count) * kSectorBytes);
    return 0;
}
i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    const u64 sectors = BlockDeviceSectorCount(handle);
    if (handle != 0 || buf == nullptr || lba > sectors || count > sectors - lba)
        return -1;
    std::memcpy(&g_disk[static_cast<std::size_t>(lba) * kSectorBytes], buf, std::size_t(count) * kSectorBytes);
    return 0;
}
i32 BlockDeviceFlush(u32)
{
    return 0;
}
bool BlockDeviceSupportsDiscard(u32)
{
    return false;
}
i32 BlockDeviceDiscard(u32, u64, u32)
{
    return 0;
}

} // namespace duetos::drivers::storage

namespace duetos::fs::gpt
{
u32 GptDiskCount()
{
    return 0u;
}
bool GptProbe(u32, u32*)
{
    return false;
}
void GptProbeAllBlockDevices() {}
const Disk* GptDisk(u32)
{
    return nullptr;
}
} // namespace duetos::fs::gpt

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

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::core
{
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC %s: %s\n", subsystem, message);
    std::abort();
}
void RandomFillBytes(void* buf, u64 len)
{
    static u8 counter = 0x40;
    auto* p = static_cast<u8*>(buf);
    for (u64 i = 0; i < len; ++i)
        p[i] = ++counter;
}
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

using namespace duetos_host_test;

namespace
{

using namespace duetos;
using duetos::fs::SystemFileLookup;
using duetos::fs::SystemVolumeLookupRootFile;
namespace fat32 = duetos::fs::fat32;
namespace seal = duetos::security::seal;

const char kKeyBytes[] = "sealed key bytes";
const char kStoreBytes[] = "auth store bytes, a little longer";

SystemFileLookup Lookup(const fat32::Volume* v, const char* path, fat32::DirEntry* e)
{
    *e = fat32::DirEntry{};
    return SystemVolumeLookupRootFile(v, path, e);
}

void ExpectHealthyAnswers(const fat32::Volume* v)
{
    fat32::DirEntry e{};
    EXPECT_TRUE(Lookup(v, seal::kSealKeyPath, &e) == SystemFileLookup::Found);
    EXPECT_EQ(e.size_bytes, static_cast<u32>(sizeof(kKeyBytes)));
    EXPECT_TRUE(Lookup(v, seal::kStorePath, &e) == SystemFileLookup::Found);
    EXPECT_EQ(e.size_bytes, static_cast<u32>(sizeof(kStoreBytes)));
    EXPECT_TRUE(Lookup(v, "auth.due", &e) == SystemFileLookup::Found); // FAT names are case-insensitive
    EXPECT_TRUE(Lookup(v, seal::kStoreStaging, &e) == SystemFileLookup::Absent);
    EXPECT_TRUE(Lookup(v, seal::kSealKeyStaging, &e) == SystemFileLookup::Absent);
}

// A freshly formatted 34 MiB volume (1 sector per cluster: 16 directory
// slots per root cluster, the system-volume floor layout).
const fat32::Volume* FreshVolume()
{
    static_cast<void>(fat32::Fat32ForgetVolume(0));
    g_disk.assign(static_cast<std::size_t>(kFormatSectors) * kSectorBytes, 0u);
    u32 idx = 99u;
    if (!fat32::Fat32Format(0, kFormatSectors) || !fat32::Fat32Probe(0, &idx))
    {
        EXPECT_TRUE(false);
        return nullptr;
    }
    const fat32::Volume* v = fat32::Fat32Volume(idx);
    EXPECT_TRUE(v != nullptr);
    if (v != nullptr)
        EXPECT_EQ(v->sectors_per_cluster, 1u);
    return v;
}

void TestTriStateLookup()
{
    const fat32::Volume* v = FreshVolume();
    if (v == nullptr)
        return;
    {
        fs::SystemFileWriteScope scope(v); // reserved names, as the seal glue writes them
        EXPECT_EQ(fat32::Fat32CreateAtPath(v, seal::kSealKeyPath, kKeyBytes, sizeof(kKeyBytes)),
                  static_cast<i64>(sizeof(kKeyBytes)));
        EXPECT_EQ(fat32::Fat32CreateAtPath(v, seal::kStorePath, kStoreBytes, sizeof(kStoreBytes)),
                  static_cast<i64>(sizeof(kStoreBytes)));
    }
    EXPECT_TRUE(fat32::Fat32MkdirAtPath(v, "/SUBDIR"));

    // 1. Healthy volume.
    ExpectHealthyAnswers(v);

    // 3. Shapes that are never a seal file.
    fat32::DirEntry e{};
    EXPECT_TRUE(Lookup(v, "/SUBDIR", &e) == SystemFileLookup::Error);
    EXPECT_TRUE(Lookup(v, "/SUBDIR/AUTH.DUE", &e) == SystemFileLookup::Error);
    EXPECT_TRUE(Lookup(v, "/", &e) == SystemFileLookup::Error);
    EXPECT_TRUE(Lookup(v, "", &e) == SystemFileLookup::Error);
    EXPECT_TRUE(SystemVolumeLookupRootFile(nullptr, seal::kStorePath, &e) == SystemFileLookup::Error);
    EXPECT_TRUE(SystemVolumeLookupRootFile(v, seal::kStorePath, nullptr) == SystemFileLookup::Error);

    // 2. Every device read fails (a USB system volume dropping out).
    g_fail_reads.store(true);
    const char* const names[] = {seal::kSealKeyPath, seal::kStorePath, seal::kStoreStaging};
    for (const char* name : names)
        EXPECT_TRUE(Lookup(v, name, &e) == SystemFileLookup::Error);
    // The old glue's source of truth cannot tell this from a real miss: a
    // file that is there reads as `false` too.
    fat32::DirEntry legacy{};
    EXPECT_FALSE(fat32::Fat32LookupPath(v, seal::kStorePath, &legacy));
    g_fail_reads.store(false);
    EXPECT_TRUE(fat32::Fat32LookupPath(v, seal::kStorePath, &legacy));

    // 4. Reads back: the failure left nothing behind.
    ExpectHealthyAnswers(v);
}

u8* ClusterBytes(const fat32::Volume* v, u32 cluster)
{
    const u64 lba = u64(v->data_start_sector) + u64(cluster - 2u) * v->sectors_per_cluster;
    return &g_disk[static_cast<std::size_t>(lba) * kSectorBytes];
}

u32 ClusterSize(const fat32::Volume* v)
{
    return v->sectors_per_cluster * v->bytes_per_sector;
}

u32 FatLink(const fat32::Volume* v, u32 cluster)
{
    const u8* p = &g_disk[static_cast<std::size_t>(v->reserved_sectors) * kSectorBytes + std::size_t(cluster) * 4u];
    return (u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24)) & 0x0FFFFFFFu;
}

// Write a FAT link into every FAT copy, behind the driver's back.
void SetFatLink(const fat32::Volume* v, u32 cluster, u32 value)
{
    for (u32 copy = 0; copy < v->num_fats; ++copy)
    {
        const std::size_t fat_lba = std::size_t(v->reserved_sectors) + std::size_t(copy) * v->fat_size_sectors;
        const std::size_t off = fat_lba * kSectorBytes + std::size_t(cluster) * 4u;
        for (u32 i = 0; i < 4; ++i)
            g_disk[off + i] = static_cast<u8>(value >> (8u * i));
    }
}

// Fill a whole cluster with deleted (0xE5) slots: no entry, no end marker.
void FillDeleted(const fat32::Volume* v, u32 cluster)
{
    u8* c = ClusterBytes(v, cluster);
    std::memset(c, 0, ClusterSize(v));
    for (u32 off = 0; off < ClusterSize(v); off += 32)
        c[off] = 0xE5;
}

bool IsLink(u32 link)
{
    return link >= 2u && link < 0x0FFFFFF8u;
}

// 5. The root directory spans several clusters and only the FAT-sector
//    read fails. The walker before the FAT32 read-error fix turned the
//    failed link read into end-of-chain and reports every name past the
//    first cluster as absent; the strict walk must say Error.
void TestMultiClusterFatReadFailure()
{
    const fat32::Volume* v = FreshVolume();
    if (v == nullptr)
        return;
    {
        fs::SystemFileWriteScope scope(v);
        char name[16] = "/FILL00.DAT";
        for (u32 i = 0; i < 40; ++i)
        {
            name[5] = static_cast<char>('0' + i / 10);
            name[6] = static_cast<char>('0' + i % 10);
            EXPECT_EQ(fat32::Fat32CreateAtPath(v, name, "x", 1), static_cast<i64>(1));
        }
        EXPECT_EQ(fat32::Fat32CreateAtPath(v, seal::kSealKeyPath, kKeyBytes, sizeof(kKeyBytes)),
                  static_cast<i64>(sizeof(kKeyBytes)));
        EXPECT_EQ(fat32::Fat32CreateAtPath(v, seal::kStorePath, kStoreBytes, sizeof(kStoreBytes)),
                  static_cast<i64>(sizeof(kStoreBytes)));
        EXPECT_EQ(fat32::Fat32CreateAtPath(v, seal::kStoreStaging, kStoreBytes, sizeof(kStoreBytes)),
                  static_cast<i64>(sizeof(kStoreBytes)));
    }
    // 40 fillers + 3 seal files (one with long-name slots) need 3+ clusters.
    const u32 second = FatLink(v, v->root_cluster);
    EXPECT_TRUE(IsLink(second));
    if (IsLink(second))
        EXPECT_TRUE(IsLink(FatLink(v, second)));

    fat32::DirEntry e{};
    const char* const seal_names[] = {seal::kSealKeyPath, seal::kStorePath, seal::kStoreStaging};
    for (const char* n : seal_names)
        EXPECT_TRUE(Lookup(v, n, &e) == SystemFileLookup::Found);
    EXPECT_EQ(e.size_bytes, static_cast<u32>(sizeof(kStoreBytes))); // AUTH.DUE.tmp: a long name past cluster 1
    EXPECT_TRUE(Lookup(v, seal::kSealKeyStaging, &e) == SystemFileLookup::Absent);

    // Fail only the FAT region; data clusters (the root's first one) still read.
    g_fail_lo.store(v->reserved_sectors);
    g_fail_hi.store(u64(v->reserved_sectors) + u64(v->num_fats) * v->fat_size_sectors);
    fat32::internal::Fat32InvalidateFatCache(v); // no cached FAT sector hides the failure
    for (const char* n : seal_names)
        EXPECT_TRUE(Lookup(v, n, &e) == SystemFileLookup::Error);
    EXPECT_TRUE(Lookup(v, seal::kSealKeyStaging, &e) == SystemFileLookup::Error);
    EXPECT_TRUE(Lookup(v, "/FILL00.DAT", &e) == SystemFileLookup::Found); // first cluster: no link read needed
    g_fail_lo.store(0);
    g_fail_hi.store(0);

    for (const char* n : seal_names)
        EXPECT_TRUE(Lookup(v, n, &e) == SystemFileLookup::Found);
}

// 6. A root chain longer than the seal walk cap (kRootChainMaxClusters, 64
//    clusters, tighter than WalkDirChain's 2 MiB bound) with the seal
//    entries past it is Error, not Absent; the same entries in the 64th
//    cluster are Found. A free (0) link mid-chain is Error too.
void TestRootChainCapAndBrokenLink()
{
    const fat32::Volume* v = FreshVolume();
    if (v == nullptr)
        return;
    {
        fs::SystemFileWriteScope scope(v);
        EXPECT_EQ(fat32::Fat32CreateAtPath(v, seal::kSealKeyPath, kKeyBytes, sizeof(kKeyBytes)),
                  static_cast<i64>(sizeof(kKeyBytes)));
        EXPECT_EQ(fat32::Fat32CreateAtPath(v, seal::kStorePath, kStoreBytes, sizeof(kStoreBytes)),
                  static_cast<i64>(sizeof(kStoreBytes)));
    }
    const u32 root = v->root_cluster;
    EXPECT_FALSE(IsLink(FatLink(v, root))); // two entries: one root cluster

    // Chain root -> kBase -> ... -> kBase+63 (65 clusters). The root's live
    // entries move to kBase+63, past the cap; every cluster before it holds
    // only deleted slots.
    constexpr u32 kBase = 2000u;
    std::vector<u8> entries(ClusterBytes(v, root), ClusterBytes(v, root) + ClusterSize(v));
    SetFatLink(v, root, kBase);
    for (u32 i = 0; i < 64; ++i)
    {
        FillDeleted(v, kBase + i);
        SetFatLink(v, kBase + i, i == 63 ? 0x0FFFFFFFu : kBase + i + 1u);
    }
    FillDeleted(v, root);
    std::memcpy(ClusterBytes(v, kBase + 63u), entries.data(), entries.size());
    fat32::internal::Fat32InvalidateFatCache(v);

    fat32::DirEntry e{};
    const char* const seal_names[] = {seal::kSealKeyPath, seal::kStorePath, seal::kStoreStaging};
    for (const char* n : seal_names)
        EXPECT_TRUE(Lookup(v, n, &e) == SystemFileLookup::Error);

    // The same entries as the 64th cluster (root + kBase..kBase+62).
    std::memcpy(ClusterBytes(v, kBase + 62u), entries.data(), entries.size());
    SetFatLink(v, kBase + 62u, 0x0FFFFFFFu);
    fat32::internal::Fat32InvalidateFatCache(v);
    EXPECT_TRUE(Lookup(v, seal::kSealKeyPath, &e) == SystemFileLookup::Found);
    EXPECT_EQ(e.size_bytes, static_cast<u32>(sizeof(kKeyBytes)));
    EXPECT_TRUE(Lookup(v, seal::kStorePath, &e) == SystemFileLookup::Found);
    // The copied entries end in a 0x00 slot: a real end of directory.
    EXPECT_TRUE(Lookup(v, seal::kStoreStaging, &e) == SystemFileLookup::Absent);

    // A free (0) link in the middle of the chain is a broken chain.
    FillDeleted(v, kBase + 62u);
    SetFatLink(v, kBase + 10u, 0u);
    fat32::internal::Fat32InvalidateFatCache(v);
    for (const char* n : seal_names)
        EXPECT_TRUE(Lookup(v, n, &e) == SystemFileLookup::Error);
}

} // namespace

int main()
{
    TestTriStateLookup();
    TestMultiClusterFatReadFailure();
    TestRootChainCapAndBrokenLink();
    return finish_main("seal_lookup_s4");
}
