// b1-install (fr-07): formatting a large disk must not take one block write per
// 512-byte FAT sector, and must report often enough for the installing task to
// print a line and rest. A 500 GB system partition has 119,000 sectors in each
// FAT; written one by one they kept the installer busy for a minute without a
// line, and the health checks reported a soft lockup and an interrupt storm.
//
// The disk starts full of garbage and records what was written, so a FAT sector
// left out by a batching mistake shows up.

#include "drivers/storage/block.h"
#include "fs/fat32.h"
#include "fs/fat32_internal.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "mm/kheap.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <vector>

namespace
{
using duetos::u32;
using duetos::u64;
using duetos::u8;

constexpr u32 kSectorBytes = 512;
constexpr u8 kGarbage = 0xE5;

struct Disk
{
    u64 sectors = 0;
    std::map<u64, std::vector<u8>> data; // written sectors that are not all zero
    std::map<u64, u64> written;          // first -> end of the written ranges, merged
    u64 writes = 0;
    u32 max_count = ~0u;          // longest write the device takes
    u64 fail_write_lba = ~u64{0}; // writes covering this sector fail
    duetos::i32 flush_result = 0;
    u32 flushes = 0;
    // A volatile write cache that writes this sector back last: what the sector
    // held before a write that no flush followed.
    u64 lazy_lba = ~u64{0};
    std::vector<u8> lazy_old;
};
Disk g_disk;
bool g_no_heap = false;

bool Written(u64 lba)
{
    auto it = g_disk.written.upper_bound(lba);
    return it != g_disk.written.begin() && std::prev(it)->second > lba;
}

void NoteWritten(u64 first, u64 end)
{
    auto it = g_disk.written.upper_bound(first);
    if (it != g_disk.written.begin() && std::prev(it)->second >= first)
    {
        --it;
        first = it->first;
        end = it->second > end ? it->second : end;
        it = g_disk.written.erase(it);
    }
    while (it != g_disk.written.end() && it->first <= end)
    {
        end = it->second > end ? it->second : end;
        it = g_disk.written.erase(it);
    }
    g_disk.written[first] = end;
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
    return handle == 0u ? g_disk.sectors : 0u;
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
    if (handle != 0u || buf == nullptr || lba > g_disk.sectors || count > g_disk.sectors - lba)
        return -1;
    for (u32 i = 0; i < count; ++i)
    {
        u8* dst = static_cast<u8*>(buf) + static_cast<std::size_t>(i) * kSectorBytes;
        const auto it = g_disk.data.find(lba + i);
        if (it != g_disk.data.end())
            std::memcpy(dst, it->second.data(), kSectorBytes);
        else
            std::memset(dst, Written(lba + i) ? 0 : kGarbage, kSectorBytes);
    }
    return 0;
}
i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    if (handle != 0u || buf == nullptr || lba > g_disk.sectors || count > g_disk.sectors - lba)
        return -1;
    ++g_disk.writes;
    if (count > g_disk.max_count || (g_disk.fail_write_lba >= lba && g_disk.fail_write_lba - lba < count))
        return -1;
    static const u8 zero[kSectorBytes] = {};
    if (g_disk.lazy_lba >= lba && g_disk.lazy_lba - lba < count && g_disk.lazy_old.empty() &&
        g_disk.data.count(g_disk.lazy_lba) != 0)
        g_disk.lazy_old = g_disk.data[g_disk.lazy_lba];
    for (u32 i = 0; i < count; ++i)
    {
        const u8* src = static_cast<const u8*>(buf) + static_cast<std::size_t>(i) * kSectorBytes;
        if (std::memcmp(src, zero, kSectorBytes) == 0)
            g_disk.data.erase(lba + i);
        else
            g_disk.data[lba + i].assign(src, src + kSectorBytes);
    }
    NoteWritten(lba, lba + count);
    return 0;
}
i32 BlockDeviceFlush(u32 handle)
{
    if (handle != 0u)
        return -1;
    ++g_disk.flushes;
    if (g_disk.flush_result == 0)
        g_disk.lazy_old.clear();
    return g_disk.flush_result;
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
    return g_no_heap ? nullptr : std::malloc(static_cast<std::size_t>(bytes == 0 ? 1 : bytes));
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
using namespace duetos::fs::fat32;

// What the installer leaves for the system partition of a 500 GB disk.
constexpr u64 kLargePartition = 976773168ull - 34 - 1048576 - 8192 - 34;

u32 Le32(const std::vector<u8>& s, u32 at)
{
    return u32(s[at]) | u32(s[at + 1]) << 8 | u32(s[at + 2]) << 16 | u32(s[at + 3]) << 24;
}

void NewDisk(u64 sectors)
{
    g_disk = Disk{};
    g_disk.sectors = sectors;
}

// Both FATs and the root cluster are written without a hole and nothing after
// them is; `mount`: the volume mounts and its root is empty.
void ExpectWholeLayout(bool mount = true)
{
    const std::vector<u8> bpb = g_disk.data.at(0);
    const u32 spc = bpb[13];
    const u32 reserved = u32(bpb[14]) | u32(bpb[15]) << 8;
    const u32 fat = Le32(bpb, 36);
    const u64 end = u64(reserved) + 2 * u64(fat) + spc;
    const auto it = g_disk.written.find(reserved);
    EXPECT_TRUE(it != g_disk.written.end() && it->second == end);
    EXPECT_TRUE(g_disk.written.rbegin()->first == reserved);
    // Boot sector, its copy, FSInfo and the first sector of each FAT.
    EXPECT_EQ(g_disk.data.size(), 5u);
    for (const u64 lba : {u64(reserved), u64(reserved) + fat})
        EXPECT_TRUE(g_disk.data.count(lba) != 0 && Le32(g_disk.data.at(lba), 0) == 0x0FFFFFF8u &&
                    Le32(g_disk.data.at(lba), 8) == 0x0FFFFFFFu);
    if (!mount)
        return;
    u32 vol = 0;
    EXPECT_TRUE(Fat32Probe(0u, &vol));
    const Volume* v = Fat32Volume(vol);
    EXPECT_TRUE(v != nullptr && v->root_entry_count == 0);
    EXPECT_TRUE(Fat32ForgetVolume(0u));
}

// What a progress call sees; the longest stretches without one.
struct Seen
{
    u64 calls = 0;
    u64 done = 0;
    u64 total = 0;
    u64 writes = 0;
    u64 most_writes = 0;
    u64 most_bytes = 0;
};

void NoteProgress(void* ctx, u64 done, u64 total)
{
    auto* s = static_cast<Seen*>(ctx);
    EXPECT_TRUE(done > s->done && done <= total && (s->calls == 0 || total == s->total));
    s->most_writes = std::max(s->most_writes, g_disk.writes - s->writes);
    s->most_bytes = std::max(s->most_bytes, done - s->done);
    s->writes = g_disk.writes;
    s->done = done;
    s->total = total;
    ++s->calls;
}

void TestLargeDiskTakesFewWritesAndReports()
{
    NewDisk(kLargePartition);
    Seen seen;
    EXPECT_TRUE(Fat32FormatForGeneration(0u, 1u, kLargePartition, &NoteProgress, &seen));
    EXPECT_TRUE(seen.calls > 1000 && seen.done == seen.total);
    // Four writes (boot sector, its copy, FSInfo, root cluster) come before the
    // first batch and its call, two after the last one.
    EXPECT_TRUE(seen.most_writes <= 5 && g_disk.writes - seen.writes <= 2);
    EXPECT_TRUE(seen.most_bytes <= 64 * 1024);
    std::printf("500 GB: %llu block writes\n", static_cast<unsigned long long>(g_disk.writes));
    EXPECT_TRUE(g_disk.writes < 4000u);
    ExpectWholeLayout(/*mount=*/false); // which cluster sizes mount is the reader's business
}

void TestSmallPartitions()
{
    // 34 MiB: one sector per cluster. 512 MiB: the ESP. FAT sizes that are no
    // multiple of a batch.
    for (const u64 sectors : {u64(69632), u64(1048576), u64(524287)})
    {
        NewDisk(sectors);
        EXPECT_TRUE(Fat32FormatForGeneration(0u, 1u, sectors));
        EXPECT_TRUE(g_disk.writes < 200u);
        ExpectWholeLayout();
    }
}

// No 64 KiB of heap, or a device that takes only short writes: slower, same disk.
void TestShortWritesStillFormat()
{
    NewDisk(1048576);
    g_no_heap = true;
    EXPECT_TRUE(Fat32FormatForGeneration(0u, 1u, 1048576));
    g_no_heap = false;
    EXPECT_TRUE(g_disk.writes < 400u);
    ExpectWholeLayout();
    for (const u32 max_count : {16u, 1u})
    {
        NewDisk(1048576);
        g_disk.max_count = max_count;
        EXPECT_TRUE(Fat32FormatForGeneration(0u, 1u, 1048576));
        ExpectWholeLayout();
    }
}

void TestBadSectorFails()
{
    for (const u64 bad : {u64(32), u64(500), u64(32 + 1023 + 7), u64(32 + 2 * 1023 + 7)})
    {
        NewDisk(1048576);
        g_disk.fail_write_lba = bad;
        EXPECT_FALSE(Fat32FormatForGeneration(0u, 1u, 1048576));
    }
}

// A format over an older volume of the same layout that dies in the middle of
// the FATs: no file of the old volume may still be found, because its clusters
// are not linked any more (an installer writes over an older install, whose slot
// record would then name a kernel that cannot be read).
void TestFormatCutOffLeavesNoOldFiles()
{
    constexpr u64 kSectors = 1048576;
    const std::vector<u8> old_kernel(20000, 0x7F);
    for (const u64 bad : {u64(32 + 500), u64(32 + 1023 + 7)}) // first FAT, second FAT
    {
        NewDisk(kSectors);
        EXPECT_TRUE(Fat32FormatForGeneration(0u, 1u, kSectors));
        u32 vol = 0;
        EXPECT_TRUE(Fat32Probe(0u, &vol));
        EXPECT_EQ(Fat32CreateAtPath(Fat32Volume(vol), "/KERNEL.ELF", old_kernel.data(), old_kernel.size()),
                  static_cast<duetos::i64>(old_kernel.size()));
        DirEntry e{};
        EXPECT_TRUE(Fat32LookupPath(Fat32Volume(vol), "/KERNEL.ELF", &e));
        EXPECT_TRUE(Fat32ForgetVolume(0u));

        g_disk.fail_write_lba = bad;
        EXPECT_FALSE(Fat32FormatForGeneration(0u, 1u, kSectors));
        if (Fat32Probe(0u, &vol))
        {
            EXPECT_FALSE(Fat32LookupPath(Fat32Volume(vol), "/KERNEL.ELF", &e));
            EXPECT_TRUE(Fat32ForgetVolume(0u));
        }
    }
}

// The same with a volatile write cache and a power cut: the drive has put the
// zeroed FATs on the disk and still holds the root sector. A format on a drive
// without a flush command works, one whose flush fails does not.
void TestPowerCutKeepsTheRootWriteFirst()
{
    constexpr u64 kSectors = 1048576;
    NewDisk(kSectors);
    EXPECT_TRUE(Fat32FormatForGeneration(0u, 1u, kSectors));
    const std::vector<u8> bpb = g_disk.data.at(0);
    const u64 root = u64(bpb[14]) + 2 * u64(Le32(bpb, 36));
    u32 vol = 0;
    EXPECT_TRUE(Fat32Probe(0u, &vol));
    EXPECT_EQ(Fat32CreateAtPath(Fat32Volume(vol), "/KERNEL.ELF", "old", 3), static_cast<duetos::i64>(3));
    EXPECT_TRUE(Fat32ForgetVolume(0u));
    EXPECT_TRUE(g_disk.data.count(root) == 1);

    g_disk.lazy_lba = root;
    g_disk.fail_write_lba = 32 + 1023 + 7; // the power goes in the second FAT
    EXPECT_FALSE(Fat32FormatForGeneration(0u, 1u, kSectors));
    if (!g_disk.lazy_old.empty())
        g_disk.data[root] = g_disk.lazy_old;
    g_disk.lazy_lba = ~u64{0};
    if (Fat32Probe(0u, &vol))
    {
        DirEntry e{};
        EXPECT_FALSE(Fat32LookupPath(Fat32Volume(vol), "/KERNEL.ELF", &e));
        EXPECT_TRUE(Fat32ForgetVolume(0u));
    }

    NewDisk(kSectors);
    g_disk.flush_result = duetos::drivers::storage::kBlockFlushUnsupported;
    EXPECT_TRUE(Fat32FormatForGeneration(0u, 1u, kSectors));
    EXPECT_TRUE(g_disk.flushes != 0u);
    ExpectWholeLayout();
    NewDisk(kSectors);
    g_disk.flush_result = -1;
    EXPECT_FALSE(Fat32FormatForGeneration(0u, 1u, kSectors));
}
} // namespace

int main()
{
    TestLargeDiskTakesFewWritesAndReports();
    TestSmallPartitions();
    TestShortWritesStillFormat();
    TestBadSectorFails();
    TestFormatCutOffLeavesNoOldFiles();
    TestPowerCutKeepsTheRootWriteFirst();
    return ::duetos_host_test::finish_main("fat32_format_large");
}
