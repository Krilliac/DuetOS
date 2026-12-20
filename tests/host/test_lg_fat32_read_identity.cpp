// LG-fat32-trust-boundary S10: Fat32ReadFile used the caller's DirEntry
// snapshot (first_cluster / size_bytes) without re-resolving the file
// incarnation (slot_pos, slot_gen) under its own volume-guard hold. A delete
// plus a create between the lookup and the read hands the snapshot's clusters
// to another file, and the stale read returned that file's bytes. An
// identified entry must now be resolved again: a gone incarnation fails with
// -1, and a live one is read from its LIVE chain and size.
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

const Volume* BuildAndMount()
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

constexpr u32 kFileBytes = 8192;

void Fill(std::vector<u8>& d, u8 base)
{
    for (u32 i = 0; i < d.size(); ++i)
        d[i] = static_cast<u8>(base + (i & 0x3F));
}

void TestStaleEntryAfterDeleteAndReuse()
{
    const Volume* v = BuildAndMount();
    REQUIRE(v != nullptr);
    std::vector<u8> a(kFileBytes);
    Fill(a, 0x11);
    REQUIRE(Fat32CreateAtPath(v, "/A.TXT", a.data(), kFileBytes) == static_cast<i64>(kFileBytes));
    DirEntry stale{};
    REQUIRE(Fat32LookupPath(v, "/A.TXT", &stale) && stale.slot_pos != 0);

    // A fresh lookup entry reads back its own bytes.
    std::vector<u8> out(kFileBytes + 1, 0xCC);
    EXPECT_EQ(Fat32ReadFile(v, &stale, out.data(), kFileBytes), static_cast<i64>(kFileBytes));
    EXPECT_EQ(std::memcmp(out.data(), a.data(), kFileBytes), 0);

    // Delete A, then create B: B takes A's clusters.
    REQUIRE(Fat32DeleteAtPath(v, "/A.TXT"));
    std::vector<u8> b(kFileBytes);
    Fill(b, 0x80);
    REQUIRE(Fat32CreateAtPath(v, "/B.TXT", b.data(), kFileBytes) == static_cast<i64>(kFileBytes));
    DirEntry be{};
    REQUIRE(Fat32LookupPath(v, "/B.TXT", &be));
    // (Whether B reuses A's clusters depends on the allocator rover; the stale
    // read must fail either way, and must never return B's bytes.)

    // The stale snapshot of A must NOT read B's bytes.
    std::fill(out.begin(), out.end(), 0xCC);
    EXPECT_EQ(Fat32ReadFile(v, &stale, out.data(), kFileBytes), -1);
    EXPECT_EQ(out[0], 0xCC); // nothing was copied out

    // B itself still reads fine.
    EXPECT_EQ(Fat32ReadFile(v, &be, out.data(), kFileBytes), static_cast<i64>(kFileBytes));
    EXPECT_EQ(std::memcmp(out.data(), b.data(), kFileBytes), 0);
}

void TestLiveSizeUsedAfterTruncate()
{
    const Volume* v = BuildAndMount();
    REQUIRE(v != nullptr);
    std::vector<u8> a(kFileBytes);
    Fill(a, 0x21);
    REQUIRE(Fat32CreateAtPath(v, "/T.TXT", a.data(), kFileBytes) == static_cast<i64>(kFileBytes));
    DirEntry snap{};
    REQUIRE(Fat32LookupPath(v, "/T.TXT", &snap) && snap.slot_pos != 0);
    REQUIRE(Fat32TruncateAtSlot(v, snap.slot_pos, snap.slot_gen, 100) >= 0);
    // The snapshot still says 8192; the incarnation is alive with 100 bytes.
    std::vector<u8> out(kFileBytes, 0xCC);
    EXPECT_EQ(Fat32ReadFile(v, &snap, out.data(), kFileBytes), 100);
    EXPECT_EQ(std::memcmp(out.data(), a.data(), 100), 0);
    EXPECT_EQ(out[100], 0xCC);
}

void TestUnidentifiedEntryTrusted()
{
    const Volume* v = BuildAndMount();
    REQUIRE(v != nullptr);
    std::vector<u8> a(kFileBytes);
    Fill(a, 0x31);
    REQUIRE(Fat32CreateAtPath(v, "/U.TXT", a.data(), kFileBytes) == static_cast<i64>(kFileBytes));
    DirEntry e{};
    REQUIRE(Fat32LookupPath(v, "/U.TXT", &e));
    e.slot_pos = 0; // an entry without identity is trusted as given
    std::vector<u8> out(kFileBytes, 0);
    EXPECT_EQ(Fat32ReadFile(v, &e, out.data(), kFileBytes), static_cast<i64>(kFileBytes));
    EXPECT_EQ(std::memcmp(out.data(), a.data(), kFileBytes), 0);
}

} // namespace

int main()
{
    TestStaleEntryAfterDeleteAndReuse();
    TestLiveSizeUsedAfterTruncate();
    TestUnidentifiedEntryTrusted();
    (void)Fat32Shutdown();
    return duetos_host_test::finish_main("lg_fat32_read_identity");
}
