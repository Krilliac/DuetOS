// Hosted TSan + ASan regression test for Deep Pass dual:s22:10+1:
// exFAT volume-slot reuse must never race an open file read or leak data
// across a remounted slot.
//
// Also exercises ExfatFindByPathPinned / ExfatReadAtPinned / ExfatReadPathPinned
// and verifies db:s22:07 + gm:s22:00 VBR geometry + boot checksum + FAT bounds
// and dual:s22:8+10 SetChecksum validation end-to-end through real exfat.cpp.

#include "arch/x86_64/serial.h"
#include "drivers/storage/block.h"
#include "fs/exfat.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "sched/sched.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>
#include <thread>
#include <vector>

extern "C" void rust_eh_personality() {}

namespace
{

struct RamDisk
{
    std::vector<duetos::u8> bytes;
    duetos::u32 sector_size = 512;
    duetos::u64 sector_count = 0;
    bool writable = true;
};

constexpr duetos::u32 kMaxTestDisks = 4;
RamDisk g_disks[kMaxTestDisks];
std::atomic<duetos::u32> g_disk_count{0};
std::mutex g_lock_table_mu;
std::map<const void*, std::mutex> g_lock_table;

std::mutex& MutexOf(const void* key)
{
    std::lock_guard<std::mutex> g(g_lock_table_mu);
    return g_lock_table[key];
}

void ResetDisks()
{
    for (duetos::u32 i = 0; i < kMaxTestDisks; ++i)
    {
        g_disks[i].bytes.clear();
        g_disks[i].sector_size = 512;
        g_disks[i].sector_count = 0;
        g_disks[i].writable = true;
    }
    g_disk_count.store(0, std::memory_order_release);
    duetos::fs::exfat::ExfatResetRegistry();
}

duetos::u32 CreateRamDisk(duetos::u32 sector_size, duetos::u64 sector_count, bool writable = true)
{
    const duetos::u32 handle = g_disk_count.fetch_add(1, std::memory_order_acq_rel);
    RamDisk& d = g_disks[handle];
    d.sector_size = sector_size;
    d.sector_count = sector_count;
    d.writable = writable;
    d.bytes.assign(static_cast<std::size_t>(sector_count * sector_size), 0);
    return handle;
}

} // namespace

namespace duetos::drivers::storage
{

u32 BlockDeviceCount()
{
    return g_disk_count.load(std::memory_order_acquire);
}
const char* BlockDeviceName(u32)
{
    return "ramexfat-tsan";
}
u32 BlockDeviceSectorSize(u32 handle)
{
    return (handle < BlockDeviceCount()) ? g_disks[handle].sector_size : 0u;
}
u64 BlockDeviceSectorCount(u32 handle)
{
    return (handle < BlockDeviceCount()) ? g_disks[handle].sector_count : 0u;
}
bool BlockDeviceIsWritable(u32 handle)
{
    return (handle < BlockDeviceCount()) && g_disks[handle].writable;
}
i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    if (handle >= BlockDeviceCount() || buf == nullptr || count == 0)
        return -1;
    const RamDisk& d = g_disks[handle];
    if (lba > d.sector_count || count > d.sector_count - lba)
        return -1;
    std::memcpy(buf, d.bytes.data() + static_cast<std::size_t>(lba * d.sector_size),
                static_cast<std::size_t>(static_cast<u64>(count) * d.sector_size));
    return 0;
}
i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    if (handle >= BlockDeviceCount() || buf == nullptr || count == 0)
        return -1;
    RamDisk& d = g_disks[handle];
    if (!d.writable || lba > d.sector_count || count > d.sector_count - lba)
        return -1;
    std::memcpy(d.bytes.data() + static_cast<std::size_t>(lba * d.sector_size), buf,
                static_cast<std::size_t>(static_cast<u64>(count) * d.sector_size));
    return 0;
}
i32 BlockDeviceFlush(u32 handle)
{
    return (handle < BlockDeviceCount()) ? 0 : -1;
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
    thread_local int task_token = 0;
    return reinterpret_cast<Task*>(&task_token);
}
void MutexLock(Mutex* m)
{
    MutexOf(m).lock();
    __atomic_store_n(&m->owner, CurrentTask(), __ATOMIC_RELEASE);
}
void MutexUnlock(Mutex* m)
{
    __atomic_store_n(&m->owner, nullptr, __ATOMIC_RELEASE);
    MutexOf(m).unlock();
}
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

namespace
{

using namespace duetos;
using namespace duetos::fs::exfat;

void StoreLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
}

void StoreLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24) & 0xFFu);
}

void StoreLe64(u8* p, u64 v)
{
    for (u32 i = 0; i < 8u; ++i)
        p[i] = static_cast<u8>((v >> (i * 8u)) & 0xFFu);
}

void StampBootChecksum(RamDisk& d)
{
    u32 sum = 0;
    const u32 bps = d.sector_size;
    for (u32 sec = 0; sec < 11u; ++sec)
    {
        const u8* p = d.bytes.data() + static_cast<std::size_t>(sec) * bps;
        for (u32 i = 0; i < bps; ++i)
        {
            if (sec == 0u && (i == 106u || i == 107u || i == 112u))
                continue;
            sum = ((sum & 1u) ? 0x80000000u : 0u) | (sum >> 1);
            sum += static_cast<u32>(p[i]);
        }
    }
    u8* dst = d.bytes.data() + static_cast<std::size_t>(11u) * bps;
    for (u32 i = 0; i < bps; i += 4u)
        StoreLe32(dst + i, sum);
}

u32 BuildForeignVolumeWithFile(u32 serial, const char* content, u32 fat_offset = 24u, u32 fat_len = 1u,
                               bool corrupt_set_checksum = false, bool corrupt_boot_checksum = false)
{
    constexpr u32 kBps = 512u;
    constexpr u32 kClusters = 32u;
    const u32 heap_lba = fat_offset + fat_len;
    const u64 total_sectors = static_cast<u64>(heap_lba) + kClusters;
    const u32 handle = CreateRamDisk(kBps, total_sectors, true);
    RamDisk& d = g_disks[handle];

    u8* vbr = d.bytes.data();
    std::memcpy(vbr + 3, "EXFAT   ", 8);
    StoreLe64(vbr + 0x40, 0);
    StoreLe64(vbr + 0x48, total_sectors);
    StoreLe32(vbr + 0x50, fat_offset);
    StoreLe32(vbr + 0x54, fat_len);
    StoreLe32(vbr + 0x58, heap_lba);
    StoreLe32(vbr + 0x5C, kClusters);
    StoreLe32(vbr + 0x60, 3u); // root cluster
    StoreLe32(vbr + 0x64, serial);
    vbr[0x6C] = 9; // 512 B sectors
    vbr[0x6D] = 0; // 1 sector/cluster
    vbr[0x6E] = 1;
    vbr[510] = 0x55;
    vbr[511] = 0xAA;

    // FAT entries for bitmap(2), root(3), file(4)
    u8* fat = d.bytes.data() + static_cast<std::size_t>(fat_offset) * kBps;
    StoreLe32(fat + 0 * 4, 0xFFFFFFF8u);
    StoreLe32(fat + 1 * 4, 0xFFFFFFFFu);
    StoreLe32(fat + 2 * 4, 0xFFFFFFFFu);
    StoreLe32(fat + 3 * 4, 0xFFFFFFFFu);
    StoreLe32(fat + 4 * 4, 0xFFFFFFFFu);

    // Bitmap (cluster 2)
    d.bytes[static_cast<std::size_t>(heap_lba) * kBps] = 0x07u;

    // File payload (cluster 4)
    const std::size_t content_len = std::strlen(content);
    std::memcpy(d.bytes.data() + static_cast<std::size_t>(heap_lba + 2u) * kBps, content, content_len);

    // Root directory (cluster 3): bitmap entry + SECRET.TXT (3-slot set)
    u8* root = d.bytes.data() + static_cast<std::size_t>(heap_lba + 1u) * kBps;
    root[0] = 0x81u;
    StoreLe32(root + 0x14, 2u);
    StoreLe64(root + 0x18, (kClusters + 7u) / 8u);

    u8* set = root + 32u;
    set[0] = kDirEntryFile;
    set[1] = 2u;
    set[4] = 0x20u;
    u8* stream = set + 32u;
    stream[0] = kDirEntryStreamExt;
    stream[1] = 0x01u;
    stream[3] = 10u; // "SECRET.TXT"
    StoreLe64(stream + 0x08, content_len);
    StoreLe32(stream + 0x14, 4u);
    StoreLe64(stream + 0x18, content_len);
    u8* fn = set + 64u;
    fn[0] = kDirEntryFileName;
    const char* name = "SECRET.TXT";
    for (u32 i = 0; i < 10u; ++i)
        StoreLe16(fn + 2u + i * 2u, static_cast<u16>(name[i]));
    u16 csum = ExfatComputeSetChecksum(set, 3u);
    if (corrupt_set_checksum)
        csum ^= 0x00FFu;
    StoreLe16(set + 0x02, csum);

    StampBootChecksum(d);
    if (corrupt_boot_checksum)
        d.bytes[static_cast<std::size_t>(11u) * kBps] ^= 0x01u;
    return handle;
}

void TestVbrAndSetChecksumValidation()
{
    ResetDisks();
    // 1. Valid foreign volume mounts cleanly.
    const u32 good = BuildForeignVolumeWithFile(0x11223344u, "GOOD-DATA-123456");
    u32 idx = 0;
    EXPECT_TRUE(ExfatMountForeignReadOnly(good, &idx));
    EXPECT_TRUE(ExfatReleaseForeignVolume(idx, ExfatVolumeEpoch(idx)));

    // 2. Corrupt boot checksum sector 11 must be rejected.
    const u32 bad_csum = BuildForeignVolumeWithFile(0x22334455u, "BAD-BOOT-CSUM-00", 24u, 1u, false, true);
    EXPECT_FALSE(ExfatMountForeignReadOnly(bad_csum, &idx));

    // 3. fat_offset < 24 must be rejected even with valid boot checksum.
    const u32 bad_fat_off = BuildForeignVolumeWithFile(0x33445566u, "BAD-FAT-OFFSET-0", 12u, 1u, false, false);
    EXPECT_FALSE(ExfatMountForeignReadOnly(bad_fat_off, &idx));

    // 4. Corrupted SetChecksum on SECRET.TXT must hide/reject the entry.
    const u32 bad_dirent = BuildForeignVolumeWithFile(0x44556677u, "BAD-SET-CSUM-000", 24u, 1u, true, false);
    EXPECT_TRUE(ExfatMountForeignReadOnly(bad_dirent, &idx));
    const u64 ep = ExfatVolumeEpoch(idx);
    EXPECT_TRUE(ep != 0u);
    DirEntry ent{};
    EXPECT_FALSE(ExfatFindByPathPinned(idx, ep, "/SECRET.TXT", &ent));
    EXPECT_TRUE(ExfatReleaseForeignVolume(idx, ExfatVolumeEpoch(idx)));
}

void TestPinnedReadAndSlotReuseUnderTsan()
{
    ResetDisks();
    const char* tag_a = "AAAA-ORIGINAL-DATA";
    const char* tag_b = "BBBB-REPLACED-DATA";
    const u32 disk_a = BuildForeignVolumeWithFile(0xA0A0A0A0u, tag_a);
    const u32 disk_b = BuildForeignVolumeWithFile(0xB0B0B0B0u, tag_b);

    u32 idx_a = 0;
    EXPECT_TRUE(ExfatMountForeignReadOnly(disk_a, &idx_a));
    const u64 epoch_a = ExfatVolumeEpoch(idx_a);
    EXPECT_TRUE(epoch_a != 0u);

    // Zero epoch must fail closed.
    char buf[32] = {};
    EXPECT_EQ(ExfatReadPathPinned(idx_a, 0u, "/SECRET.TXT", 0u, buf, 18u), -1);
    EXPECT_EQ(ExfatReadPathPinned(idx_a, epoch_a, "/SECRET.TXT", 0u, buf, 18u), 18);
    EXPECT_TRUE(std::memcmp(buf, tag_a, 18u) == 0);

    // Forget A and mount B into the same slot: stale epoch_a must fail closed.
    EXPECT_TRUE(ExfatReleaseForeignVolume(idx_a, ExfatVolumeEpoch(idx_a)));
    u32 idx_b = 0;
    EXPECT_TRUE(ExfatMountForeignReadOnly(disk_b, &idx_b));
    EXPECT_EQ(idx_b, idx_a);
    EXPECT_EQ(ExfatReadPathPinned(idx_a, epoch_a, "/SECRET.TXT", 0u, buf, 18u), -1);
    EXPECT_TRUE(ExfatReleaseForeignVolume(idx_b, ExfatVolumeEpoch(idx_b)));

    // Concurrent mount/forget churn on slot 1 alongside pinned readers +
    // ExfatVolumeByIndex / ExfatVolumeCount probes under TSan.
    std::atomic<bool> stop{false};
    std::atomic<u64> ok_reads{0};
    std::atomic<u64> cross_volume_leaks{0};
    std::atomic<u64> cur_epoch_a{0};
    std::atomic<u32> cur_slot_a{0};

    std::thread churner(
        [&]
        {
            for (int iter = 0; iter < 400; ++iter)
            {
                u32 slot = 0;
                if (ExfatMountForeignReadOnly(disk_a, &slot))
                {
                    cur_slot_a.store(slot, std::memory_order_release);
                    cur_epoch_a.store(ExfatVolumeEpoch(slot), std::memory_order_release);
                    if (ok_reads.load(std::memory_order_relaxed) == 0ULL && iter < 50)
                        std::this_thread::sleep_for(std::chrono::milliseconds(1));
                    else
                        std::this_thread::yield();
                    (void)ExfatReleaseForeignVolume(slot, ExfatVolumeEpoch(slot));
                }
                if (ExfatMountForeignReadOnly(disk_b, &slot))
                {
                    std::this_thread::yield();
                    (void)ExfatReleaseForeignVolume(slot, ExfatVolumeEpoch(slot));
                }
            }
            stop.store(true, std::memory_order_release);
        });

    auto reader_fn = [&]
    {
        char local[32] = {};
        while (!stop.load(std::memory_order_acquire))
        {
            const u32 slot = cur_slot_a.load(std::memory_order_acquire);
            const u64 ep = cur_epoch_a.load(std::memory_order_acquire);
            if (ep != 0u)
            {
                const i64 n = ExfatReadPathPinned(slot, ep, "/SECRET.TXT", 0u, local, 18u);
                if (n > 0)
                {
                    if (n != 18 || std::memcmp(local, tag_a, 18u) != 0)
                        cross_volume_leaks.fetch_add(1, std::memory_order_relaxed);
                    else
                        ok_reads.fetch_add(1, std::memory_order_relaxed);
                }
            }
            (void)ExfatVolumeByIndex(1u);
            (void)ExfatVolumeCount();
        }
    };

    std::thread r1(reader_fn);
    std::thread r2(reader_fn);
    churner.join();
    r1.join();
    r2.join();

    EXPECT_EQ(cross_volume_leaks.load(), 0ULL);
    EXPECT_TRUE(ok_reads.load() > 0ULL);
}

} // namespace

int main()
{
    TestVbrAndSetChecksumValidation();
    TestPinnedReadAndSlotReuseUnderTsan();
    return duetos_host_test::finish_main("exfat_slot_reuse_tsan");
}
