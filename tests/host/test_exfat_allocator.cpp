// Hosted tests for the exFAT cluster allocator (kernel/fs/exfat.cpp):
// what an allocation costs in device commands on a part-full volume, and that
// it never hands out a cluster the bitmap calls used. Links the real driver
// and the real duetos_exfat Rust parser against an in-memory disk.
//
//   1. 10,000 clusters in use: allocating 8 stays under 50 reads and marks
//      the bitmap with one write per run.
//   2. A volume larger than the old scan cap (65536 * 16 clusters) finds the
//      free space past it.
//   3. Fragmented free space, a full volume, the last partial bitmap byte
//      (bits past cluster_count are never handed out), a short bitmap file.
//   4. Freed clusters are found again, whatever was allocated since.
//   5. A failed bitmap or FAT write allocates nothing.
//   6. Random create / append / truncate against a model: no cluster is ever
//      owned twice and the bitmap always covers every chain.

#include "arch/x86_64/serial.h"
#include "drivers/storage/block.h"
#include "fs/exfat.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "sched/sched.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

extern "C" void rust_eh_personality() {}

namespace
{

using duetos::i32;
using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;

constexpr u32 kSector = 512;

std::vector<u8> g_disk;
u64 g_reads = 0;
u64 g_writes = 0;
// Bitmap sectors of the current volume, so a test can count bitmap writes.
u64 g_bitmap_lba = 0;
u64 g_bitmap_sectors = 0;
u64 g_bitmap_writes = 0;
u64 g_fail_write_lba = ~0ull;

} // namespace

namespace duetos::drivers::storage
{
u32 BlockDeviceCount()
{
    return 1;
}
const char* BlockDeviceName(u32)
{
    return "exfat-alloc-host";
}
u32 BlockDeviceSectorSize(u32)
{
    return kSector;
}
u64 BlockDeviceSectorCount(u32)
{
    return g_disk.size() / kSector;
}
bool BlockDeviceIsWritable(u32)
{
    return true;
}
i32 BlockDeviceRead(u32, u64 lba, u32 count, void* buf)
{
    if (count == 0 || lba + count > g_disk.size() / kSector)
        return -1;
    ++g_reads;
    std::memcpy(buf, g_disk.data() + lba * kSector, static_cast<std::size_t>(count) * kSector);
    return 0;
}
i32 BlockDeviceWrite(u32, u64 lba, u32 count, const void* buf)
{
    if (count == 0 || lba + count > g_disk.size() / kSector)
        return -1;
    if (g_fail_write_lba >= lba && g_fail_write_lba - lba < count)
        return -1;
    ++g_writes;
    if (lba >= g_bitmap_lba && lba < g_bitmap_lba + g_bitmap_sectors)
        ++g_bitmap_writes;
    std::memcpy(g_disk.data() + lba * kSector, buf, static_cast<std::size_t>(count) * kSector);
    return 0;
}
i32 BlockDeviceFlush(u32)
{
    return 0;
}
void BlockOwnedRegionAdd(u32, u64, u64, const char*) {}
u32 BlockDeviceGeneration(u32)
{
    return 1;
}
i32 BlockDeviceReadForGeneration(u32 handle, u32, u64 lba, u32 count, void* buf)
{
    return BlockDeviceRead(handle, lba, count, buf);
}
i32 BlockDeviceWriteForGeneration(u32 handle, u32, u64 lba, u32 count, const void* buf)
{
    return BlockDeviceWrite(handle, lba, count, buf);
}
i32 BlockDeviceFlushForGeneration(u32 handle, u32)
{
    return BlockDeviceFlush(handle);
}
bool BlockOwnedRegionAddForGeneration(u32 handle, u32, u64 first, u64 count, const char* tag)
{
    BlockOwnedRegionAdd(handle, first, count, tag);
    return true;
}

} // namespace duetos::drivers::storage

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
const char* ErrorCodeName(ErrorCode)
{
    return "err";
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::sched
{
Task* CurrentTask()
{
    return nullptr;
}
void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}
} // namespace duetos::sched

namespace duetos::util
{
char Utf16CpToSafeAscii(u32 cp)
{
    if (cp == 0)
        return '\0';
    return (cp >= 0x20u && cp <= 0x7Eu) ? static_cast<char>(cp) : '?';
}
} // namespace duetos::util

#define REQUIRE(cond)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            EXPECT_TRUE(cond);                                                                                         \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

namespace
{

using namespace duetos::fs::exfat;

void Store32(u8* p, u32 v)
{
    for (u32 i = 0; i < 4u; ++i)
        p[i] = static_cast<u8>(v >> (8u * i));
}
void Store64(u8* p, u64 v)
{
    for (u32 i = 0; i < 8u; ++i)
        p[i] = static_cast<u8>(v >> (8u * i));
}
u32 Load32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

struct Layout
{
    u32 clusters = 0;
    u32 fat_lba = 24;
    u32 heap_lba = 0;
    u32 bitmap_clusters = 0; // clusters 2 .. 2 + bitmap_clusters - 1
    u32 root = 0;            // the cluster after the bitmap
    u32 first_free = 0;
};

// 512-byte sectors, one sector per cluster. The bitmap spans as many
// chained clusters as `clusters` needs; `bitmap_bytes` can shorten the file.
Layout Build(u32 clusters, u64 bitmap_bytes = 0)
{
    Layout l{};
    l.clusters = clusters;
    const u32 fat_len = ((clusters + 2u) * 4u + kSector - 1u) / kSector;
    l.heap_lba = l.fat_lba + fat_len;
    const u64 full = (static_cast<u64>(clusters) + 7u) / 8u;
    if (bitmap_bytes == 0)
        bitmap_bytes = full;
    l.bitmap_clusters = static_cast<u32>((full + kSector - 1u) / kSector);
    l.root = 2u + l.bitmap_clusters;
    l.first_free = l.root + 1u;
    const u64 total = static_cast<u64>(l.heap_lba) + clusters;
    g_disk.assign(static_cast<std::size_t>(total) * kSector, 0);

    u8* vbr = g_disk.data();
    std::memcpy(vbr + 3, "EXFAT   ", 8);
    Store64(vbr + 0x48, total);
    Store32(vbr + 0x50, l.fat_lba);
    Store32(vbr + 0x54, fat_len);
    Store32(vbr + 0x58, l.heap_lba);
    Store32(vbr + 0x5C, clusters);
    Store32(vbr + 0x60, l.root);
    Store32(vbr + 0x64, kDuetOsVolumeSerial);
    vbr[0x6C] = 9;
    vbr[0x6D] = 0;
    vbr[0x6E] = 1;
    vbr[510] = 0x55;
    vbr[511] = 0xAA;
    u32 sum = 0;
    for (u32 i = 0; i < 11u * kSector; ++i)
    {
        if (i == 106u || i == 107u || i == 112u)
            continue;
        sum = ((sum & 1u) ? 0x80000000u : 0u) + (sum >> 1) + g_disk[i];
    }
    for (u32 off = 0; off < kSector; off += 4u)
        Store32(g_disk.data() + 11u * kSector + off, sum);

    u8* fat = g_disk.data() + static_cast<std::size_t>(l.fat_lba) * kSector;
    Store32(fat, 0xFFFFFFF8u);
    Store32(fat + 4, 0xFFFFFFFFu);
    for (u32 c = 2u; c < l.root; ++c)
        Store32(fat + c * 4u, c + 1u < l.root ? c + 1u : 0xFFFFFFFFu);
    Store32(fat + l.root * 4u, 0xFFFFFFFFu);

    u8* root = g_disk.data() + (static_cast<std::size_t>(l.heap_lba) + l.root - 2u) * kSector;
    root[0] = 0x81;
    Store32(root + 0x14, 2u);
    Store64(root + 0x18, bitmap_bytes);

    g_bitmap_lba = l.heap_lba;
    g_bitmap_sectors = l.bitmap_clusters;
    g_fail_write_lba = ~0ull;
    return l;
}

bool Used(const Layout& l, u32 c)
{
    return (g_disk[static_cast<std::size_t>(l.heap_lba) * kSector + (c - 2u) / 8u] >> ((c - 2u) % 8u)) & 1u;
}
void SetUsed(const Layout& l, u32 c, bool used)
{
    u8& b = g_disk[static_cast<std::size_t>(l.heap_lba) * kSector + (c - 2u) / 8u];
    const u8 mask = static_cast<u8>(1u << ((c - 2u) % 8u));
    b = used ? static_cast<u8>(b | mask) : static_cast<u8>(b & ~mask);
}
// Mark clusters [2, end) used.
void FillTo(const Layout& l, u32 end)
{
    for (u32 c = 2u; c < end; ++c)
        SetUsed(l, c, true);
}
u32 Fat(const Layout& l, u32 c)
{
    return Load32(g_disk.data() + static_cast<std::size_t>(l.fat_lba) * kSector + static_cast<std::size_t>(c) * 4u);
}
std::vector<u32> Chain(const Layout& l, u32 first)
{
    std::vector<u32> out;
    for (u32 c = first; c >= 2u && c < l.clusters + 2u && out.size() <= l.clusters; c = Fat(l, c))
        out.push_back(c);
    return out;
}
bool Mount(Volume* vol)
{
    ExfatResetRegistry();
    auto r = ExfatProbe(0);
    if (!r)
        return false;
    *vol = *ExfatVolumeByIndex(r.value());
    return true;
}
std::vector<u32> FileChain(const Layout& l, const Volume& vol, const char* name)
{
    DirEntry e{};
    if (!ExfatFindByPath(&vol, name, &e) || e.first_cluster < 2u)
        return {};
    return Chain(l, e.first_cluster);
}

void TestPartFullVolumeCost()
{
    const Layout l = Build(20000);
    FillTo(l, 2u + 10000u);
    Volume vol{};
    REQUIRE(Mount(&vol));
    const std::vector<u8> data(8u * kSector, 0x5A);
    const u64 r0 = g_reads;
    const u64 b0 = g_bitmap_writes;
    EXPECT_EQ(ExfatCreateInRoot(&vol, "A.BIN", data.data(), data.size()), static_cast<i64>(data.size()));
    const u64 reads = g_reads - r0;
    const u64 bitmap_writes = g_bitmap_writes - b0;
    std::printf("exfat-alloc: 10000 used, allocate 8: %llu reads, %llu bitmap writes\n",
                static_cast<unsigned long long>(reads), static_cast<unsigned long long>(bitmap_writes));
    EXPECT_TRUE(reads < 50u);
    EXPECT_EQ(bitmap_writes, 1u);
    const std::vector<u32> chain = FileChain(l, vol, "A.BIN");
    EXPECT_EQ(chain.size(), 8u);
    for (std::size_t i = 0; i < chain.size(); ++i)
    {
        EXPECT_EQ(chain[i], 2u + 10000u + static_cast<u32>(i));
        EXPECT_TRUE(Used(l, chain[i]));
    }
    // The next allocation starts where this one stopped.
    const u64 r1 = g_reads;
    EXPECT_EQ(ExfatCreateInRoot(&vol, "B.BIN", data.data(), data.size()), static_cast<i64>(data.size()));
    EXPECT_TRUE(g_reads - r1 < 50u);
    EXPECT_EQ(FileChain(l, vol, "B.BIN").front(), chain.back() + 1u);
}

void TestSpacePastTheOldScanCap()
{
    // The old scan stopped after 65536 * 16 clusters; the only free space
    // here lies past that.
    constexpr u32 kOldCap = 65536u * 16u;
    const Layout l = Build(kOldCap + 5000u);
    FillTo(l, 2u + kOldCap + 100u);
    Volume vol{};
    REQUIRE(Mount(&vol));
    const std::vector<u8> data(3u * kSector, 0x11);
    EXPECT_EQ(ExfatCreateInRoot(&vol, "FAR.BIN", data.data(), data.size()), static_cast<i64>(data.size()));
    const std::vector<u32> chain = FileChain(l, vol, "FAR.BIN");
    REQUIRE(chain.size() == 3u);
    EXPECT_EQ(chain[0], 2u + kOldCap + 100u);
}

void TestFragmentsFullVolumeAndLastByte()
{
    // 203 clusters: the last bitmap byte holds 3 valid bits.
    const Layout l = Build(203);
    const u32 end = l.clusters + 2u;
    FillTo(l, end);
    for (u32 c : {40u, 41u, 64u, 66u, 67u, 129u, 130u, end - 1u})
        SetUsed(l, c, false);
    Volume vol{};
    REQUIRE(Mount(&vol));
    const std::vector<u8> data(8u * kSector, 0x77);
    // Nine clusters do not fit: nothing may stay allocated.
    const std::vector<u8> before = g_disk;
    const std::vector<u8> nine(9u * kSector, 0x66);
    EXPECT_EQ(ExfatCreateInRoot(&vol, "NINE.BIN", nine.data(), nine.size()), -1);
    EXPECT_FALSE(Used(l, 40u));
    EXPECT_FALSE(Used(l, end - 1u));
    EXPECT_TRUE(std::memcmp(before.data() + g_bitmap_lba * kSector, g_disk.data() + g_bitmap_lba * kSector,
                            static_cast<std::size_t>(g_bitmap_sectors) * kSector) == 0);

    EXPECT_EQ(ExfatCreateInRoot(&vol, "EIGHT.BIN", data.data(), data.size()), static_cast<i64>(data.size()));
    const std::vector<u32> want = {40u, 41u, 64u, 66u, 67u, 129u, 130u, end - 1u};
    EXPECT_TRUE(FileChain(l, vol, "EIGHT.BIN") == want);
    // Full: refused, and no bit past cluster_count was ever set.
    EXPECT_EQ(ExfatCreateInRoot(&vol, "MORE.BIN", data.data(), kSector), -1);
    const u8 last = g_disk[static_cast<std::size_t>(g_bitmap_lba) * kSector + (l.clusters - 1u) / 8u];
    EXPECT_EQ(last, 0x07u);

    // Space freed behind the last allocation is found again.
    EXPECT_EQ(ExfatTruncateInRoot(&vol, "EIGHT.BIN", 2u * kSector), static_cast<i64>(2u * kSector));
    EXPECT_FALSE(Used(l, 64u));
    EXPECT_EQ(ExfatCreateInRoot(&vol, "AGAIN.BIN", data.data(), 6u * kSector), static_cast<i64>(6u * kSector));
    const std::vector<u32> again = {64u, 66u, 67u, 129u, 130u, end - 1u};
    EXPECT_TRUE(FileChain(l, vol, "AGAIN.BIN") == again);
}

void TestShortBitmapFile()
{
    // A bitmap file shorter than the volume needs: clusters it does not
    // describe have no known state and are never handed out.
    const Layout l = Build(400, 10); // covers clusters 2..81
    FillTo(l, 80u);
    Volume vol{};
    REQUIRE(Mount(&vol));
    const std::vector<u8> data(3u * kSector, 0x42);
    EXPECT_EQ(ExfatCreateInRoot(&vol, "THREE.BIN", data.data(), data.size()), -1);
    EXPECT_FALSE(Used(l, 80u));
    EXPECT_EQ(ExfatCreateInRoot(&vol, "TWO.BIN", data.data(), 2u * kSector), static_cast<i64>(2u * kSector));
    const std::vector<u32> want = {80u, 81u};
    EXPECT_TRUE(FileChain(l, vol, "TWO.BIN") == want);
}

void TestReservedClustersAreNeverHandedOut()
{
    // A corrupt bitmap that calls the bitmap and the root directory free.
    const Layout l = Build(203);
    Volume vol{};
    REQUIRE(Mount(&vol)); // every bit clear
    const std::vector<u8> data(4u * kSector, 0x42);
    EXPECT_EQ(ExfatCreateInRoot(&vol, "F.BIN", data.data(), data.size()), static_cast<i64>(data.size()));
    const std::vector<u32> chain = FileChain(l, vol, "F.BIN");
    EXPECT_EQ(chain.size(), 4u);
    for (u32 c : chain)
        EXPECT_TRUE(c != 2u && c != l.root);
}

void TestFailedMetadataWrite()
{
    const Layout l = Build(4000);
    FillTo(l, l.first_free);
    Volume vol{};
    const std::vector<u8> data(200u * kSector, 0x42);
    // The FAT sector holding the first new entries, then the bitmap sector.
    const u64 fat_lba = l.fat_lba + (l.first_free + 130u) * 4u / kSector;
    for (const u64 bad : {fat_lba, g_bitmap_lba})
    {
        REQUIRE(Mount(&vol));
        g_fail_write_lba = bad;
        EXPECT_EQ(ExfatCreateInRoot(&vol, "X.BIN", data.data(), data.size()), -1);
        g_fail_write_lba = ~0ull;
        EXPECT_EQ(ExfatFindInRoot(&vol, "X.BIN"), nullptr);
        for (u32 c = l.first_free; c < l.first_free + 200u; ++c)
            REQUIRE(!Used(l, c));
    }
    EXPECT_EQ(ExfatCreateInRoot(&vol, "X.BIN", data.data(), data.size()), static_cast<i64>(data.size()));
    EXPECT_EQ(FileChain(l, vol, "X.BIN").size(), 200u);
}

void TestRandomOperationsNeverShareClusters()
{
    const Layout l = Build(700);
    FillTo(l, l.first_free);
    Volume vol{};
    REQUIRE(Mount(&vol));
    struct File
    {
        std::string name;
        std::vector<u8> data;
    };
    std::vector<File> files;
    u64 rng = 0x1234567887654321ull;
    auto next = [&rng](u64 bound)
    {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        return rng % bound;
    };
    u32 full = 0;
    for (u32 iter = 0; iter < 1500u; ++iter)
    {
        std::vector<u8> chunk(1u + next(40u * kSector));
        for (u8& b : chunk)
            b = static_cast<u8>(next(256));
        if (files.size() < 12u)
        {
            const std::string name = "F" + std::to_string(files.size()) + ".BIN";
            if (ExfatCreateInRoot(&vol, name.c_str(), chunk.data(), chunk.size()) > 0)
                files.push_back({name, chunk});
            else
                ++full;
        }
        else
        {
            File& f = files[next(files.size())];
            if (next(2) == 0)
            {
                if (ExfatAppendInRoot(&vol, f.name.c_str(), chunk.data(), chunk.size()) > 0)
                    f.data.insert(f.data.end(), chunk.begin(), chunk.end());
                else
                    ++full;
            }
            else
            {
                const u64 size = next(f.data.size() + 1u);
                REQUIRE(ExfatTruncateInRoot(&vol, f.name.c_str(), size) == static_cast<i64>(size));
                f.data.resize(static_cast<std::size_t>(size));
            }
        }
        if (iter % 50u != 0u)
            continue;
        std::vector<u8> owned(l.clusters + 2u, 0);
        for (u32 c = 2u; c < l.root; ++c)
            owned[c] = 1;
        for (u32 c : Chain(l, l.root))
            owned[c] = 1;
        for (const File& f : files)
        {
            const std::vector<u32> chain = FileChain(l, vol, f.name.c_str());
            REQUIRE(chain.size() == (f.data.size() + kSector - 1u) / kSector);
            for (u32 c : chain)
            {
                REQUIRE(owned[c] == 0);
                owned[c] = 1;
            }
            DirEntry e{};
            REQUIRE(ExfatFindByPath(&vol, f.name.c_str(), &e));
            std::vector<u8> got(f.data.size());
            if (!got.empty())
                REQUIRE(ExfatReadAt(&vol, &e, 0, got.data(), got.size()) == static_cast<i64>(got.size()));
            REQUIRE(got == f.data);
        }
        for (u32 c = 2u; c < l.clusters + 2u; ++c)
            REQUIRE(Used(l, c) == (owned[c] != 0));
    }
    std::printf("exfat-alloc: random mix done, %u refused for space\n", full);
    EXPECT_TRUE(full > 0u); // the mix did hit a full volume
}

} // namespace

int main()
{
    TestPartFullVolumeCost();
    TestSpacePastTheOldScanCap();
    TestFragmentsFullVolumeAndLastByte();
    TestShortBitmapFile();
    TestReservedClustersAreNeverHandedOut();
    TestFailedMetadataWrite();
    TestRandomOperationsNeverShareClusters();
    return ::duetos_host_test::finish_main("exfat_allocator");
}
