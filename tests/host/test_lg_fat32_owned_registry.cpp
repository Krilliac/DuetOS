// LG-fat32-trust-boundary S14: Fat32VolumeIsDuetOsOwned trusted two fields the
// media itself carries (BPB serial and label), so any disk that copies them was
// adopted as a DuetOS-owned volume. The predicate now has an out-of-band second
// factor: with enforcement on, the volume's block device must also be in the
// kernel's RAM-only registry (Fat32OwnedRegistry*), keyed by device generation.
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
// Reads of sector g_count_lba are counted; the g_fail_read_n-th one (1-based,
// 0 = never) fails. Used to fail exactly the last directory-record read of a
// call, measured on an identical fault-free run first.
duetos::u64 g_count_lba = ~duetos::u64{0};
duetos::u32 g_count_reads = 0;
duetos::u32 g_fail_read_n = 0;
duetos::u32 g_generation = 1u;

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
u32 BlockDeviceGeneration(u32 handle)
{
    return handle == 0u ? g_generation : 0u;
}
bool BlockDeviceIsAlive(u32 handle)
{
    return handle == 0u;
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
    if (g_count_lba >= lba && g_count_lba - lba < count && ++g_count_reads == g_fail_read_n)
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

constexpr u32 kFixtureTop = 100;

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

[[maybe_unused]] const Volume* BuildAndMount()
{
    (void)Fat32Shutdown();
    g_sectors.clear();
    g_fail_lba = ~u64{0};
    g_failed_reads = 0;
    g_count_lba = ~u64{0};
    g_count_reads = 0;
    g_fail_read_n = 0;
    if (!Fat32Format(0u, kVolumeSectors))
        return nullptr;
    g_geo = ReadGeo();
    if (g_geo.cluster_bytes == 0 || g_geo.clusters < kFixtureTop)
        return nullptr;
    SetCleanBit();
    u32 idx = 99u;
    if (!Fat32Probe(0u, &idx))
        return nullptr;
    return Fat32Volume(idx);
}

Volume MarkedVolume(u32 handle)
{
    Volume m{};
    m.block_handle = handle;
    m.volume_id = kDuetOsVolumeId;
    const char lbl[11] = {'D', 'U', 'E', 'T', 'O', 'S', ' ', ' ', ' ', ' ', ' '};
    for (u32 i = 0; i < 11; ++i)
        m.volume_label[i] = lbl[i];
    m.volume_label[11] = '\0';
    return m;
}

u32 MockGeneration(u32 handle)
{
    return handle == 0u ? g_generation : 0u;
}

void TestForgedMarkersNeedRegistry()
{
    Fat32OwnedRegistrySetEnforced(false);
    const Volume forged = MarkedVolume(0u);
    // No generation source wired yet: the registry fails closed.
    EXPECT_FALSE(Fat32OwnedRegistryAdd(0u));
    EXPECT_FALSE(Fat32OwnedRegistryContains(0u));
    Fat32OwnedRegistrySetGenerationSource(&MockGeneration);
    // Enforcement off: markers alone decide (current boot behaviour).
    EXPECT_TRUE(Fat32VolumeIsDuetOsOwned(&forged));

    Fat32OwnedRegistrySetEnforced(true);
    EXPECT_TRUE(Fat32OwnedRegistryEnforced());
    // A forged image: right markers, device not in the out-of-band registry.
    EXPECT_FALSE(Fat32OwnedRegistryContains(0u));
    EXPECT_FALSE(Fat32VolumeIsDuetOsOwned(&forged));

    // Registered device + markers = owned.
    EXPECT_TRUE(Fat32OwnedRegistryAdd(0u));
    EXPECT_TRUE(Fat32OwnedRegistryContains(0u));
    EXPECT_TRUE(Fat32VolumeIsDuetOsOwned(&forged));

    // Registered device but foreign markers is still foreign.
    Volume stripped = forged;
    stripped.volume_id = 0x12345678u;
    EXPECT_FALSE(Fat32VolumeIsDuetOsOwned(&stripped));

    // Removal revokes.
    Fat32OwnedRegistryRemove(0u);
    EXPECT_FALSE(Fat32OwnedRegistryContains(0u));
    EXPECT_FALSE(Fat32VolumeIsDuetOsOwned(&forged));

    // A dead device cannot be registered.
    EXPECT_FALSE(Fat32OwnedRegistryAdd(7u));

    Fat32OwnedRegistrySetEnforced(false);
    EXPECT_TRUE(Fat32VolumeIsDuetOsOwned(&forged));
}

void TestStaleGenerationNotInherited()
{
    Fat32OwnedRegistrySetEnforced(true);
    EXPECT_TRUE(Fat32OwnedRegistryAdd(0u));
    const Volume m = MarkedVolume(0u);
    EXPECT_TRUE(Fat32VolumeIsDuetOsOwned(&m));
    // The handle is reused by another device (generation changes).
    g_generation = 2u;
    EXPECT_FALSE(Fat32OwnedRegistryContains(0u));
    EXPECT_FALSE(Fat32VolumeIsDuetOsOwned(&m));
    g_generation = 1u;
    Fat32OwnedRegistryRemove(0u);
    Fat32OwnedRegistrySetEnforced(false);
}

} // namespace

int main()
{
    TestForgedMarkersNeedRegistry();
    TestStaleGenerationNotInherited();
    return duetos_host_test::finish_main("lg_fat32_owned_registry");
}
