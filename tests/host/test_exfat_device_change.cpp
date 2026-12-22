// Hosted test for what the exFAT driver (kernel/fs/exfat.cpp) remembers of the
// FAT when the disk behind a mounted volume changes: a disk pulled and put back
// on the same port has the same block handle and a new generation, and may have
// been written elsewhere in between. Links the real driver and the real
// duetos_exfat Rust parser against an in-memory disk.
//
//   1. A file whose chain changed reads its new clusters, never clusters that
//      now belong to another file: whole, and from an offset that the
//      remembered chain position would serve.
//   2. A directory that grew by a cluster shows the entries in it.
//   3. A FAT write does not put back the entries from before the change.
//   4. Without a change the FAT is still read once, not per call.
//   5. The volume of the old mount reads nothing and writes nothing; mounting
//      again shows the disk as it is now.

#include "arch/x86_64/serial.h"
#include "drivers/storage/block.h"
#include "fs/exfat.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "sched/sched.h"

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
u32 g_generation = 1;
u64 g_fat_lba = 0;
u64 g_fat_sectors = 0;
u64 g_fat_reads = 0;
u64 g_refused_fat_reads = 0; // asked for by a volume of an earlier mount

} // namespace

namespace duetos::drivers::storage
{
u32 BlockDeviceCount()
{
    return 1;
}
const char* BlockDeviceName(u32)
{
    return "exfat-replug-host";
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
u32 BlockDeviceGeneration(u32)
{
    return g_generation;
}
i32 BlockDeviceRead(u32, u64 lba, u32 count, void* buf)
{
    if (count == 0 || lba + count > g_disk.size() / kSector)
        return -1;
    if (lba >= g_fat_lba && lba < g_fat_lba + g_fat_sectors)
        ++g_fat_reads;
    std::memcpy(buf, g_disk.data() + lba * kSector, static_cast<std::size_t>(count) * kSector);
    return 0;
}
i32 BlockDeviceWrite(u32, u64 lba, u32 count, const void* buf)
{
    if (count == 0 || lba + count > g_disk.size() / kSector)
        return -1;
    std::memcpy(g_disk.data() + lba * kSector, buf, static_cast<std::size_t>(count) * kSector);
    return 0;
}
i32 BlockDeviceFlush(u32)
{
    return 0;
}
i32 BlockDeviceReadForGeneration(u32 handle, u32 expected, u64 lba, u32 count, void* buf)
{
    if (expected == g_generation)
        return BlockDeviceRead(handle, lba, count, buf);
    if (lba >= g_fat_lba && lba < g_fat_lba + g_fat_sectors)
        ++g_refused_fat_reads;
    return -1;
}
i32 BlockDeviceWriteForGeneration(u32 handle, u32 expected, u64 lba, u32 count, const void* buf)
{
    return expected == g_generation ? BlockDeviceWrite(handle, lba, count, buf) : -1;
}
i32 BlockDeviceFlushForGeneration(u32 handle, u32 expected)
{
    return expected == g_generation ? BlockDeviceFlush(handle) : -1;
}
void BlockOwnedRegionAdd(u32, u64, u64, const char*) {}
bool BlockOwnedRegionAddForGeneration(u32, u32 expected, u64, u64, const char*)
{
    return expected == g_generation;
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
// chained clusters as `clusters` needs.
Layout Build(u32 clusters)
{
    Layout l{};
    l.clusters = clusters;
    const u32 fat_len = ((clusters + 2u) * 4u + kSector - 1u) / kSector;
    l.heap_lba = l.fat_lba + fat_len;
    const u64 full = (static_cast<u64>(clusters) + 7u) / 8u;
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
    Store64(root + 0x18, full);

    g_fat_lba = l.fat_lba;
    g_fat_sectors = fat_len;
    g_fat_reads = 0;
    return l;
}

u8* Cluster(const Layout& l, u32 c)
{
    return g_disk.data() + (static_cast<std::size_t>(l.heap_lba) + c - 2u) * kSector;
}
u8* FatEntry(const Layout& l, u32 c)
{
    return g_disk.data() + static_cast<std::size_t>(l.fat_lba) * kSector + static_cast<std::size_t>(c) * 4u;
}
u32 Fat(const Layout& l, u32 c)
{
    return Load32(FatEntry(l, c));
}
void Fill(const Layout& l, u32 c, char value)
{
    std::memset(Cluster(l, c), value, kSector);
}
void SetUsed(const Layout& l, u32 c)
{
    Cluster(l, 2u)[(c - 2u) / 8u] |= static_cast<u8>(1u << ((c - 2u) % 8u));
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

struct Fixture
{
    Layout l{};
    Volume vol{};
    DirEntry file{};
    u32 c[3] = {}; // the file's clusters
};

// The disk was unplugged and came back: AHCI and NVMe give it its old handle,
// and the slot's generation moved once for the detach and once for the attach.
void Unplug()
{
    g_generation += 2u;
}

// The same, and the volume belongs to the new generation. A real mount would
// also drop the caches; without that, only the generation they were stored under
// keeps the old FAT entries out, which is what the cases below look at.
void Replug(Fixture* f)
{
    Unplug();
    f->vol.block_generation = g_generation;
}

// A.TXT: three clusters holding '0', '1', '2'.
bool SetUp(Fixture* f)
{
    f->l = Build(100);
    for (u32 c = 2u; c <= f->l.root; ++c)
        SetUsed(f->l, c);
    if (!Mount(&f->vol))
        return false;
    std::vector<u8> data(3u * kSector);
    for (std::size_t i = 0; i < data.size(); ++i)
        data[i] = static_cast<u8>('0' + i / kSector);
    if (ExfatCreateInRoot(&f->vol, "A.TXT", data.data(), data.size()) != static_cast<i64>(data.size()) ||
        !ExfatFindByPath(&f->vol, "A.TXT", &f->file) || f->file.no_fat_chain)
        return false;
    f->c[0] = f->file.first_cluster;
    f->c[1] = Fat(f->l, f->c[0]);
    f->c[2] = Fat(f->l, f->c[1]);
    return f->c[1] >= 2u && f->c[2] >= 2u && f->c[2] < 100u;
}

// Another computer gave the old second and third cluster to a private file and
// moved A.TXT's data to clusters 60 and 61.
void MoveTheTail(const Fixture& f)
{
    Store32(FatEntry(f.l, f.c[0]), 60u);
    Store32(FatEntry(f.l, 60u), 61u);
    Store32(FatEntry(f.l, 61u), 0xFFFFFFFFu);
    SetUsed(f.l, 60u);
    SetUsed(f.l, 61u);
    Fill(f.l, 60u, 'n');
    Fill(f.l, 61u, 'm');
    Fill(f.l, f.c[1], 'P');
    Fill(f.l, f.c[2], 'P');
}

// First byte of each of the `count` clusters read from cluster `skip` on.
std::string ReadHeads(const Fixture& f, u32 skip, u32 count)
{
    std::vector<u8> buf(static_cast<std::size_t>(count) * kSector);
    if (ExfatReadAt(&f.vol, &f.file, static_cast<u64>(skip) * kSector, buf.data(), buf.size()) !=
        static_cast<i64>(buf.size()))
        return "<failed>";
    std::string out;
    for (u32 i = 0; i < count; ++i)
        out.push_back(static_cast<char>(buf[static_cast<std::size_t>(i) * kSector]));
    return out;
}

void TestChainChangedWhileUnplugged()
{
    Fixture f;
    REQUIRE(SetUp(&f));
    EXPECT_TRUE(ReadHeads(f, 0, 3) == "012");
    MoveTheTail(f);
    Replug(&f);
    EXPECT_TRUE(ReadHeads(f, 0, 3) == "0nm");
}

void TestChainPositionIsForgottenToo()
{
    // The last transfer ended in the third cluster; a read at its offset
    // starts from there when the position is still good.
    Fixture f;
    REQUIRE(SetUp(&f));
    EXPECT_TRUE(ReadHeads(f, 0, 3) == "012");
    MoveTheTail(f);
    Replug(&f);
    EXPECT_TRUE(ReadHeads(f, 2, 1) == "m");
}

void TestDirectoryGrewWhileUnplugged()
{
    Fixture f;
    REQUIRE(SetUp(&f));
    // Fill the root's only cluster, so a lookup asks the FAT for the next one.
    u8* root = Cluster(f.l, f.l.root);
    for (u32 slot = 0; slot < kSector / 32u; ++slot)
    {
        if (root[slot * 32u] == 0)
            root[slot * 32u] = 0x05; // a deleted entry
    }
    DirEntry e{};
    EXPECT_FALSE(ExfatFindByPath(&f.vol, "B.TXT", &e));
    EXPECT_TRUE(ExfatFindByPath(&f.vol, "A.TXT", &e));
    EXPECT_FALSE(ExfatFindByPath(&f.vol, "B.TXT", &e)); // the root's FAT sector is remembered now

    // The other computer moved A.TXT's entries to a second root cluster.
    u32 first = 0;
    while (first < kSector / 32u && root[first * 32u] != 0x85)
        ++first;
    REQUIRE(first + 3u <= kSector / 32u);
    std::memcpy(Cluster(f.l, 70u), root + first * 32u, 3u * 32u);
    for (u32 slot = first; slot < first + 3u; ++slot)
        root[slot * 32u] = static_cast<u8>(root[slot * 32u] & 0x7Fu);
    Store32(FatEntry(f.l, f.l.root), 70u);
    Store32(FatEntry(f.l, 70u), 0xFFFFFFFFu);
    SetUsed(f.l, 70u);
    Replug(&f);
    EXPECT_TRUE(ExfatFindByPath(&f.vol, "A.TXT", &e));
}

void TestFatWriteKeepsTheNewEntries()
{
    Fixture f;
    REQUIRE(SetUp(&f));
    EXPECT_TRUE(ReadHeads(f, 0, 3) == "012");
    MoveTheTail(f);
    Replug(&f);
    const std::vector<u8> data(2u * kSector, 'c');
    EXPECT_EQ(ExfatCreateInRoot(&f.vol, "C.TXT", data.data(), data.size()), static_cast<i64>(data.size()));
    EXPECT_EQ(Fat(f.l, f.c[0]), 60u);
    EXPECT_EQ(Fat(f.l, 60u), 61u);
    EXPECT_EQ(Fat(f.l, 61u), 0xFFFFFFFFu);
    EXPECT_TRUE(ReadHeads(f, 0, 3) == "0nm");
}

void TestUnchangedDiskReadsTheFatOnce()
{
    Fixture f;
    REQUIRE(SetUp(&f));
    Replug(&f);
    EXPECT_TRUE(ReadHeads(f, 0, 3) == "012");
    const u64 before = g_fat_reads;
    for (u32 i = 0; i < 10u; ++i)
        EXPECT_TRUE(ReadHeads(f, 0, 3) == "012");
    EXPECT_EQ(g_fat_reads, before);
}

void TestOldVolumeIsRefused()
{
    Fixture f;
    REQUIRE(SetUp(&f));
    EXPECT_TRUE(ReadHeads(f, 0, 3) == "012");
    MoveTheTail(f);
    Unplug();
    const std::vector<u8> before = g_disk;
    EXPECT_TRUE(ReadHeads(f, 0, 3) == "<failed>");
    // From memory (the FAT sector, the chain position) it gets nothing either:
    // the way to the third cluster starts with a read that is refused.
    g_refused_fat_reads = 0;
    EXPECT_TRUE(ReadHeads(f, 2, 1) == "<failed>");
    EXPECT_TRUE(g_refused_fat_reads > 0);
    DirEntry e{};
    EXPECT_FALSE(ExfatFindByPath(&f.vol, "A.TXT", &e));
    const std::vector<u8> data(2u * kSector, 'c');
    EXPECT_TRUE(ExfatCreateInRoot(&f.vol, "C.TXT", data.data(), data.size()) < 0);
    EXPECT_TRUE(ExfatWriteInPlace(&f.vol, &f.file, 0, data.data(), data.size()) < 0);
    EXPECT_TRUE(g_disk == before);

    REQUIRE(Mount(&f.vol));
    REQUIRE(ExfatFindByPath(&f.vol, "A.TXT", &f.file));
    EXPECT_TRUE(ReadHeads(f, 0, 3) == "0nm");
}

} // namespace

int main()
{
    TestChainChangedWhileUnplugged();
    TestChainPositionIsForgottenToo();
    TestDirectoryGrewWhileUnplugged();
    TestFatWriteKeepsTheNewEntries();
    TestUnchangedDiskReadsTheFatOnce();
    TestOldVolumeIsRefused();
    return ::duetos_host_test::finish_main("exfat_device_change");
}
