// Fat32WriteAtSlot (lane L26 item 5, ledger FL-61): an identity-addressed
// write that resolves the LIVE size and extends under one volume-lock hold.
// A write through a stale size snapshot (Fat32WriteInPlace after another
// holder truncated the file) fails with -1; Fat32WriteAtSlot extends with the
// POSIX semantics instead (ExtendWithHole), refuses a hole (ExtendNoHole) or
// clips (InPlaceClip).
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

u8 Pattern(u32 i)
{
    return static_cast<u8>((i * 7u + 3u) | 1u); // never zero
}

// Create /RTTRUNC.TXT with kFileBytes of non-zero pattern, return its identity.
bool MakeFile(const Volume* v, DirEntry* id)
{
    std::vector<u8> data(kFileBytes);
    for (u32 i = 0; i < kFileBytes; ++i)
        data[i] = Pattern(i);
    if (Fat32CreateAtPath(v, "/RTTRUNC.TXT", data.data(), kFileBytes) != static_cast<i64>(kFileBytes))
        return false;
    return Fat32LookupPath(v, "/RTTRUNC.TXT", id) && id->slot_pos != 0;
}

std::vector<u8> ReadAll(const Volume* v, const DirEntry& id, u64* size_out)
{
    DirEntry live{};
    std::vector<u8> out;
    if (!Fat32EntryAtSlot(v, id.slot_pos, id.slot_gen, &live))
        return out;
    *size_out = live.size_bytes;
    out.assign(static_cast<std::size_t>(live.size_bytes) + 1, 0xCC);
    if (live.size_bytes != 0 &&
        Fat32ReadFile(v, &live, out.data(), live.size_bytes) != static_cast<i64>(live.size_bytes))
        out.clear();
    return out;
}

void TestExtendWithHoleAfterTruncate()
{
    const Volume* v = BuildAndMount();
    REQUIRE(v != nullptr);
    DirEntry id{};
    REQUIRE(MakeFile(v, &id));
    // The caller's snapshot says 8192; another holder truncates to 100.
    REQUIRE(Fat32TruncateAtSlot(v, id.slot_pos, id.slot_gen, 100) >= 0);
    // Documented pre-fix behaviour: the stale in-place writer fails.
    DirEntry stale = id;
    stale.size_bytes = kFileBytes;
    const u8 payload[10] = {9, 8, 7, 6, 5, 4, 3, 2, 1, 9};
    EXPECT_EQ(Fat32WriteInPlace(v, &stale, 4000, payload, sizeof(payload)), -1);

    u64 before = 0;
    DirEntry after{};
    EXPECT_EQ(Fat32WriteAtSlot(v, id.slot_pos, id.slot_gen, 4000, payload, sizeof(payload),
                               Fat32SlotWriteMode::ExtendWithHole, &before, &after),
              10);
    EXPECT_EQ(before, 100u);
    EXPECT_EQ(after.size_bytes, 4010u);
    u64 size = 0;
    const std::vector<u8> all = ReadAll(v, id, &size);
    REQUIRE(size == 4010u && all.size() == 4011u);
    for (u32 i = 0; i < 100; ++i)
        EXPECT_EQ(all[i], Pattern(i));
    bool zeros = true;
    for (u32 i = 100; i < 4000; ++i)
        zeros = zeros && all[i] == 0;
    EXPECT_TRUE(zeros);
    EXPECT_EQ(std::memcmp(&all[4000], payload, sizeof(payload)), 0);
}

void TestNoHoleRefusesPastEof()
{
    const Volume* v = BuildAndMount();
    REQUIRE(v != nullptr);
    DirEntry id{};
    REQUIRE(MakeFile(v, &id));
    REQUIRE(Fat32TruncateAtSlot(v, id.slot_pos, id.slot_gen, 100) >= 0);
    const u8 payload[10] = {1, 1, 1, 1, 1, 1, 1, 1, 1, 1};
    EXPECT_EQ(Fat32WriteAtSlot(v, id.slot_pos, id.slot_gen, 4000, payload, sizeof(payload),
                               Fat32SlotWriteMode::ExtendNoHole, nullptr, nullptr),
              -1);
    u64 size = 0;
    (void)ReadAll(v, id, &size);
    EXPECT_EQ(size, 100u);
    // At EOF the same mode appends; straddling EOF overwrites then appends.
    EXPECT_EQ(Fat32WriteAtSlot(v, id.slot_pos, id.slot_gen, 95, payload, sizeof(payload),
                               Fat32SlotWriteMode::ExtendNoHole, nullptr, nullptr),
              10);
    (void)ReadAll(v, id, &size);
    EXPECT_EQ(size, 105u);
}

void TestInPlaceClipNeverExtends()
{
    const Volume* v = BuildAndMount();
    REQUIRE(v != nullptr);
    DirEntry id{};
    REQUIRE(MakeFile(v, &id));
    REQUIRE(Fat32TruncateAtSlot(v, id.slot_pos, id.slot_gen, 100) >= 0);
    u8 payload[20];
    std::memset(payload, 0x5A, sizeof(payload));
    EXPECT_EQ(Fat32WriteAtSlot(v, id.slot_pos, id.slot_gen, 90, payload, sizeof(payload),
                               Fat32SlotWriteMode::InPlaceClip, nullptr, nullptr),
              10);
    EXPECT_EQ(Fat32WriteAtSlot(v, id.slot_pos, id.slot_gen, 100, payload, sizeof(payload),
                               Fat32SlotWriteMode::InPlaceClip, nullptr, nullptr),
              0);
    EXPECT_EQ(Fat32WriteAtSlot(v, id.slot_pos, id.slot_gen, 4000, payload, sizeof(payload),
                               Fat32SlotWriteMode::InPlaceClip, nullptr, nullptr),
              0);
    u64 size = 0;
    const std::vector<u8> all = ReadAll(v, id, &size);
    REQUIRE(size == 100u && all.size() == 101u);
    EXPECT_EQ(all[89], Pattern(89));
    EXPECT_EQ(all[90], 0x5A);
    EXPECT_EQ(all[99], 0x5A);
}

void TestGoneAndDirectoryFail()
{
    const Volume* v = BuildAndMount();
    REQUIRE(v != nullptr);
    DirEntry id{};
    REQUIRE(MakeFile(v, &id));
    const u8 b = 1;
    EXPECT_EQ(Fat32WriteAtSlot(v, id.slot_pos, id.slot_gen + 1000, 0, &b, 1, Fat32SlotWriteMode::ExtendWithHole,
                               nullptr, nullptr),
              -1);
    EXPECT_EQ(Fat32WriteAtSlot(v, 0, 0, 0, &b, 1, Fat32SlotWriteMode::ExtendWithHole, nullptr, nullptr), -1);
    // A directory is never written as file data, in any mode.
    REQUIRE(Fat32MkdirAtPath(v, "/WDIR"));
    DirEntry dir{};
    REQUIRE(Fat32LookupPath(v, "/WDIR", &dir));
    REQUIRE(dir.slot_pos != 0 && (dir.attributes & 0x10u) != 0 && dir.first_cluster >= 2);
    const Fat32SlotWriteMode modes[] = {Fat32SlotWriteMode::InPlaceClip, Fat32SlotWriteMode::ExtendNoHole,
                                        Fat32SlotWriteMode::ExtendWithHole};
    for (const Fat32SlotWriteMode mode : modes)
        EXPECT_EQ(Fat32WriteAtSlot(v, dir.slot_pos, dir.slot_gen, 0, &b, 1, mode, nullptr, nullptr), -1);
    DirEntry still{};
    REQUIRE(Fat32LookupPath(v, "/WDIR", &still));
    EXPECT_EQ(still.first_cluster, dir.first_cluster);
    EXPECT_EQ(still.size_bytes, 0u);
}

// The data is on disk but the trailing re-read of the directory record fails:
// the write still reports its byte count, and `*out_after` is never an entry
// with a size but no chain (a file that was empty got its first cluster from
// this very write, which the fallback cannot know).
struct SlotWriteRun
{
    const Volume* v = nullptr;
    i64 rc = -2;
    DirEntry id{};
    DirEntry after{};
    u64 before = 99;
    u32 record_reads = 0;
};

const u8 kRunPayload[10] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};

// Fresh volume with /F.TXT of `initial` bytes, then one ExtendNoHole write of
// kRunPayload at `offset`. `fail_read_n` != 0 fails that read of the file's
// directory-record sector during the write.
SlotWriteRun RunSlotWrite(u32 initial, u64 offset, u32 fail_read_n)
{
    SlotWriteRun r{};
    r.v = BuildAndMount();
    if (r.v == nullptr)
        return r;
    const std::vector<u8> init(initial + 1u, 0x42);
    if (Fat32CreateAtPath(r.v, "/F.TXT", init.data(), initial) != static_cast<i64>(initial) ||
        !Fat32LookupPath(r.v, "/F.TXT", &r.id) || r.id.slot_pos == 0)
        return r;
    g_count_lba = r.id.slot_pos / kSectorBytes;
    g_count_reads = 0;
    g_fail_read_n = fail_read_n;
    r.after.size_bytes = 0xDEADu;
    r.rc = Fat32WriteAtSlot(r.v, r.id.slot_pos, r.id.slot_gen, offset, kRunPayload, sizeof(kRunPayload),
                            Fat32SlotWriteMode::ExtendNoHole, &r.before, &r.after);
    r.record_reads = g_count_reads;
    g_count_lba = ~u64{0};
    g_fail_read_n = 0;
    return r;
}

void TestTrailingReloadFailureKeepsEntryConsistent()
{
    // Empty file: no chain before the write.
    const SlotWriteRun clean = RunSlotWrite(0, 0, 0);
    REQUIRE(clean.rc == 10 && clean.id.first_cluster == 0 && clean.record_reads >= 2);
    EXPECT_TRUE(clean.after.first_cluster >= 2);
    EXPECT_EQ(clean.after.size_bytes, 10u);
    // Same run, the last record read (the trailing reload) fails.
    const SlotWriteRun failed = RunSlotWrite(0, 0, clean.record_reads);
    EXPECT_EQ(failed.rc, 10);
    EXPECT_TRUE(g_failed_reads > 0);
    EXPECT_EQ(failed.before, 0u);
    EXPECT_EQ(failed.after.slot_pos, failed.id.slot_pos);
    EXPECT_EQ(failed.after.first_cluster, 0u);
    EXPECT_EQ(failed.after.size_bytes, 0u); // never 10 with first_cluster 0
    u64 size = 0;
    const std::vector<u8> all = ReadAll(failed.v, failed.id, &size);
    REQUIRE(size == 10u && all.size() == 11u);
    EXPECT_EQ(std::memcmp(all.data(), kRunPayload, sizeof(kRunPayload)), 0);

    // Non-empty file: an append keeps the chain head, so the size is clamped
    // up to the write's end.
    const SlotWriteRun clean2 = RunSlotWrite(100, 100, 0);
    REQUIRE(clean2.rc == 10 && clean2.id.first_cluster >= 2 && clean2.record_reads >= 2);
    const SlotWriteRun failed2 = RunSlotWrite(100, 100, clean2.record_reads);
    EXPECT_EQ(failed2.rc, 10);
    EXPECT_TRUE(g_failed_reads > 0);
    EXPECT_EQ(failed2.after.first_cluster, failed2.id.first_cluster);
    EXPECT_EQ(failed2.after.size_bytes, 110u);
}

} // namespace

int main()
{
    TestExtendWithHoleAfterTruncate();
    TestNoHoleRefusesPastEof();
    TestInPlaceClipNeverExtends();
    TestGoneAndDirectoryFail();
    TestTrailingReloadFailureKeepsEntryConsistent();
    (void)Fat32Shutdown();
    return duetos_host_test::finish_main("fat32_write_at_slot");
}
