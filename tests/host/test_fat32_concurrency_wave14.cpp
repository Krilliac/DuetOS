// Hosted multi-threaded concurrency tests for Wave 14 per-volume FAT32 locking:
//   kernel/fs/fat32.cpp
//   kernel/fs/fat32_dir.cpp
//   kernel/fs/fat32_lookup.cpp
//   kernel/fs/fat32_read.cpp
//   kernel/fs/fat32_write.cpp
//   kernel/fs/fat32_create.cpp
//   kernel/fs/fat32_format.cpp
//
// Verifies:
//   1. True per-volume lock & scratch isolation: Volume 0 hard-blocked inside a
//      simulated slow BlockDeviceRead MUST NOT stall concurrent lookups, reads,
//      writes, creates, appends, mkdir, or unlink on Volume 1; DMA staging
//      buffers for Vol 0 and Vol 1 are strictly disjoint; Fat32DriverLockOwner
//      accurately reports held/free state via tear-free seqlock.
//   2. Per-volume Fat32BeginBestEffortForVolume isolation & same-volume
//      recursive Fat32VolumeGuard re-entry.
//   3. Per-volume path-cache isolation: mutating Volume 0 does NOT invalidate
//      Volume 1's lock-free PathCacheGetSeqlock fast-path hits.
//   4. 6-thread concurrent stress (2 writers + 4 readers) across 2 mounted
//      in-memory FAT32 volumes exercising reads, writes, mkdir, unlink,
//      truncate, and PathCacheGetSeqlock hits with zero data corruption, zero
//      UAF, and zero races (clean under Clang-18 ASan+UBSan, TSan, and MSVC /W4 /WX).

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/storage/block.h"
#include "fs/fat32.h"
#include "fs/fat32_geometry.h"
#include "fs/fat32_internal.h"
#include "fs/quota.h"
#include "fs/quota_bridge.h"
#include "fs/quota_hooks.h"
#include "fs/quota_policy.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "proc/credentials.h"
#include "proc/process.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace
{

constexpr duetos::u32 kSectorBytes = 512u;
constexpr duetos::u64 kFormatSectors = 70000ull; // >= 65525 data clusters (~34.2 MiB, matches fat32_selftest.cpp)
constexpr duetos::u32 kNumDisks = 2u;

struct SlowIoGate
{
    std::mutex mu;
    std::condition_variable cv;
    bool armed = false;
    duetos::u64 trigger_min_lba = 0;
    bool entered = false;
    bool released = false;
};

struct RamDisk
{
    std::vector<duetos::u8> bytes;
    duetos::u64 sector_count = 0;
    std::atomic<duetos::u64> read_count{0};
    std::atomic<duetos::u64> write_count{0};
    std::atomic<duetos::u64> flush_count{0};
    std::atomic<std::uintptr_t> last_dma_addr{0};
    SlowIoGate slow_read;
};

RamDisk g_disks[kNumDisks];

void ResetDisk(duetos::u32 handle, duetos::u64 sectors)
{
    RamDisk& d = g_disks[handle];
    d.bytes.assign(static_cast<std::size_t>(sectors) * kSectorBytes, 0u);
    d.sector_count = sectors;
    d.read_count.store(0u, std::memory_order_relaxed);
    d.write_count.store(0u, std::memory_order_relaxed);
    d.flush_count.store(0u, std::memory_order_relaxed);
    d.last_dma_addr.store(0u, std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> lk(d.slow_read.mu);
        d.slow_read.armed = false;
        d.slow_read.trigger_min_lba = 0;
        d.slow_read.entered = false;
        d.slow_read.released = false;
    }
}

std::vector<duetos::u8> MakePattern(std::size_t len, duetos::u8 seed)
{
    std::vector<duetos::u8> out(len);
    for (std::size_t i = 0; i < len; ++i)
        out[i] = static_cast<duetos::u8>((i * 31u + static_cast<std::size_t>(seed) * 17u + 7u) & 0xFFu);
    return out;
}

} // namespace

// =========================================================================
// Hosted shims for kernel/drivers/storage/block.h, mm/kheap.h, log/klog.h
// =========================================================================

namespace duetos::drivers::storage
{

u32 BlockDeviceCount()
{
    return kNumDisks;
}

u32 BlockDeviceSectorSize(u32 handle)
{
    return (handle < kNumDisks) ? kSectorBytes : 0u;
}

u64 BlockDeviceSectorCount(u32 handle)
{
    return (handle < kNumDisks) ? g_disks[handle].sector_count : 0u;
}

// fat32.cpp keys the system-volume selection on the device generation.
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
    return handle < kNumDisks && g_disks[handle].sector_count > 0;
}

void BlockOwnedRegionAdd(u32, u64, u64, const char*) {}

i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    if (handle >= kNumDisks || buf == nullptr)
        return -1;
    RamDisk& d = g_disks[handle];
    if (lba > d.sector_count || count > d.sector_count - lba)
        return -1;

    d.last_dma_addr.store(reinterpret_cast<std::uintptr_t>(buf), std::memory_order_relaxed);
    d.read_count.fetch_add(1u, std::memory_order_relaxed);

    {
        std::unique_lock<std::mutex> lk(d.slow_read.mu);
        if (d.slow_read.armed && lba >= d.slow_read.trigger_min_lba)
        {
            d.slow_read.armed = false;
            d.slow_read.entered = true;
            d.slow_read.cv.notify_all();
            d.slow_read.cv.wait(lk, [&d]() { return d.slow_read.released; });
        }
    }

    const std::size_t bytes = static_cast<std::size_t>(count) * kSectorBytes;
    std::memcpy(buf, &d.bytes[static_cast<std::size_t>(lba) * kSectorBytes], bytes);
    return 0;
}

i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    if (handle >= kNumDisks || buf == nullptr)
        return -1;
    RamDisk& d = g_disks[handle];
    if (lba > d.sector_count || count > d.sector_count - lba)
        return -1;
    d.last_dma_addr.store(reinterpret_cast<std::uintptr_t>(buf), std::memory_order_relaxed);
    d.write_count.fetch_add(1u, std::memory_order_relaxed);
    const std::size_t bytes = static_cast<std::size_t>(count) * kSectorBytes;
    std::memcpy(&d.bytes[static_cast<std::size_t>(lba) * kSectorBytes], buf, bytes);
    return 0;
}

i32 BlockDeviceFlush(u32 handle)
{
    if (handle >= kNumDisks)
        return -1;
    g_disks[handle].flush_count.fetch_add(1u, std::memory_order_relaxed);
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

// The quota engine and bridge report to the serial log and the probe table.
namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

// The disk quota policy's kernel services: the clock is a stub, the rest is
// sliced from fs/quota_policy_kernel.cpp. g_quota_caller stands for the running
// task's Process (nullptr = a kernel task).
namespace
{
duetos::core::Process* g_quota_caller = nullptr;
}

namespace duetos::core
{
Process* CurrentProcess()
{
    return g_quota_caller;
}
bool CredentialInspectExact(CredentialKey, CredentialSnapshot* out)
{
    *out = CredentialSnapshot{};
    out->security.fs_uid = 0u; // a trusted-root program
    return true;
}
} // namespace duetos::core

namespace duetos::fs::quota
{
#include "cq_caller_uid.inc"

u64 QuotaPolicyNow()
{
    return 100u;
}
u64 QuotaPolicyWallSeconds()
{
    return 1800000000u;
}
#include "cq_fat32_index.inc"
#include "cq_system_write.inc"
#include "cq_orphan_blocks.inc"
} // namespace duetos::fs::quota

// =========================================================================
// Test cases
// =========================================================================

namespace
{

using namespace duetos;
using namespace duetos::fs::fat32;

void MountTwoVolumes(u32* idx0_out, u32* idx1_out, const Volume** v0_out, const Volume** v1_out)
{
    (void)Fat32Shutdown();
    ResetDisk(0u, kFormatSectors);
    ResetDisk(1u, kFormatSectors);

    EXPECT_TRUE(Fat32Format(0u, kFormatSectors));
    EXPECT_TRUE(Fat32Format(1u, kFormatSectors));

    u32 idx0 = 99u;
    u32 idx1 = 99u;
    EXPECT_TRUE(Fat32Probe(0u, &idx0));
    EXPECT_TRUE(Fat32Probe(1u, &idx1));
    EXPECT_NE(idx0, idx1);
    EXPECT_EQ(Fat32VolumeCount(), 2u);

    const Volume* v0 = Fat32Volume(idx0);
    const Volume* v1 = Fat32Volume(idx1);
    EXPECT_TRUE(v0 != nullptr);
    EXPECT_TRUE(v1 != nullptr);
    EXPECT_NE(v0, v1);
    EXPECT_NE(internal::VolumeSlotIndex(v0), internal::VolumeSlotIndex(v1));

    const std::uintptr_t s0 = reinterpret_cast<std::uintptr_t>(internal::VolumeScratch(v0));
    const std::uintptr_t s1 = reinterpret_cast<std::uintptr_t>(internal::VolumeScratch(v1));
    const bool disjoint = (s0 + internal::kScratchBytes <= s1) || (s1 + internal::kScratchBytes <= s0);
    EXPECT_TRUE(disjoint);

    *idx0_out = idx0;
    *idx1_out = idx1;
    *v0_out = v0;
    *v1_out = v1;
}

// Test 1: Hard-blocking Volume 0 inside BlockDeviceRead MUST NOT block
// concurrent lookups, reads, writes, creates, appends, mkdir, or unlink on
// Volume 1. If any global mutex remained, this test would deadlock.
void TestPerVolumeNonBlockingIsolationAndLockOwner()
{
    u32 idx0 = 0;
    u32 idx1 = 0;
    const Volume* v0 = nullptr;
    const Volume* v1 = nullptr;
    MountTwoVolumes(&idx0, &idx1, &v0, &v1);

    // Seed a multi-sector file on Volume 0.
    const std::vector<u8> slow_payload = MakePattern(2048u, 0x3Au);
    EXPECT_EQ(Fat32CreateAtPath(v0, "/slow_vol0.bin", slow_payload.data(), slow_payload.size()),
              static_cast<i64>(slow_payload.size()));
    DirEntry slow_entry{};
    EXPECT_TRUE(Fat32LookupPath(v0, "/slow_vol0.bin", &slow_entry));

    // Confirm lock owner is free before starting.
    u64 owner_tid = 0;
    u64 owner_rip = 1;
    Fat32DriverLockOwner(&owner_tid, &owner_rip);
    EXPECT_EQ(owner_tid, ~u64{0});
    EXPECT_EQ(owner_rip, 0u);

    // Arm slow-read gate on disk 0 data region so Thread A parks while holding
    // Volume 0's per-volume mutex.
    {
        std::lock_guard<std::mutex> lk(g_disks[0].slow_read.mu);
        g_disks[0].slow_read.armed = true;
        g_disks[0].slow_read.trigger_min_lba = v0->data_start_sector;
        g_disks[0].slow_read.entered = false;
        g_disks[0].slow_read.released = false;
    }

    std::vector<u8> slow_readback(slow_payload.size(), 0u);
    std::atomic<i64> slow_rc{-999};
    std::thread vol0_thread(
        [v0, &slow_entry, &slow_readback, &slow_rc]()
        {
            slow_rc.store(Fat32ReadFile(v0, &slow_entry, slow_readback.data(), slow_readback.size()),
                          std::memory_order_release);
        });

    // Wait until Thread A is definitely blocked inside BlockDeviceRead(0, ...).
    {
        std::unique_lock<std::mutex> lk(g_disks[0].slow_read.mu);
        g_disks[0].slow_read.cv.wait(lk, []() { return g_disks[0].slow_read.entered; });
    }

    // While Volume 0 is blocked:
    //   a) Fat32DriverLockOwner must report Thread A as an active holder.
    Fat32DriverLockOwner(&owner_tid, &owner_rip);
    EXPECT_NE(owner_tid, ~u64{0});
    EXPECT_NE(owner_rip, 0u);

    //   b) Best-effort on Volume 0 must immediately report busy (false), while
    //      best-effort on Volume 1 must succeed immediately AND allow recursive
    //      calls on Volume 1 without blocking!
    EXPECT_FALSE(Fat32BeginBestEffortForVolume(v0, 0u));
    EXPECT_TRUE(Fat32BeginBestEffortForVolume(v1, 0u));
    EXPECT_FALSE(Fat32BeginBestEffortForVolume(v1, 0u)); // already held by this thread
    EXPECT_TRUE(Fat32MkdirAtPath(v1, "/best_effort_dir"));
    EXPECT_TRUE(Fat32RmdirAtPath(v1, "/best_effort_dir"));
    Fat32EndBestEffortForVolume(v1);

    //   c) Full CRUD + lookup + seqlock fast-path + read + stream + listdir on
    //      Volume 1 MUST complete immediately while Volume 0 is still blocked!
    const std::vector<u8> v1_part1 = MakePattern(1500u, 0x71u);
    const std::vector<u8> v1_part2 = MakePattern(900u, 0x92u);
    EXPECT_TRUE(Fat32MkdirAtPath(v1, "/ParallelDir"));
    EXPECT_EQ(Fat32CreateAtPath(v1, "/ParallelDir/LiveFile.dat", v1_part1.data(), v1_part1.size()),
              static_cast<i64>(v1_part1.size()));
    EXPECT_EQ(Fat32AppendAtPath(v1, "/ParallelDir/LiveFile.dat", v1_part2.data(), v1_part2.size()),
              static_cast<i64>(v1_part2.size()));

    DirEntry v1_entry{};
    EXPECT_TRUE(Fat32LookupPath(v1, "/ParallelDir/LiveFile.dat", &v1_entry));
    EXPECT_EQ(v1_entry.size_bytes, static_cast<u32>(v1_part1.size() + v1_part2.size()));

    // Second lookup must hit PathCacheGetSeqlock with ZERO extra disk 1 reads.
    const u64 reads_before_hit = g_disks[1].read_count.load(std::memory_order_relaxed);
    DirEntry v1_cached{};
    EXPECT_TRUE(Fat32LookupPath(v1, "/ParallelDir/LiveFile.dat", &v1_cached));
    EXPECT_EQ(g_disks[1].read_count.load(std::memory_order_relaxed), reads_before_hit);
    EXPECT_EQ(v1_cached.size_bytes, v1_entry.size_bytes);

    std::vector<u8> v1_buf(v1_entry.size_bytes, 0u);
    EXPECT_EQ(Fat32ReadFile(v1, &v1_entry, v1_buf.data(), v1_buf.size()), static_cast<i64>(v1_buf.size()));
    EXPECT_EQ(std::memcmp(v1_buf.data(), v1_part1.data(), v1_part1.size()), 0);
    EXPECT_EQ(std::memcmp(v1_buf.data() + v1_part1.size(), v1_part2.data(), v1_part2.size()), 0);

    // Fat32ReadAt + Fat32ReadFileStream + Fat32ListDirByCluster on Volume 1.
    u8 tail_check[128] = {};
    EXPECT_EQ(Fat32ReadAt(v1, &v1_entry, v1_part1.size(), tail_check, sizeof(tail_check)),
              static_cast<i64>(sizeof(tail_check)));
    EXPECT_EQ(std::memcmp(tail_check, v1_part2.data(), sizeof(tail_check)), 0);

    struct StreamAcc
    {
        u64 total = 0;
    };
    StreamAcc sacc{};
    EXPECT_TRUE(Fat32ReadFileStream(
        v1, &v1_entry,
        [](const u8*, u64 len, void* ctx) -> bool
        {
            static_cast<StreamAcc*>(ctx)->total += len;
            return true;
        },
        &sacc));
    EXPECT_EQ(sacc.total, static_cast<u64>(v1_entry.size_bytes));

    DirEntry dir_ent{};
    EXPECT_TRUE(Fat32LookupPath(v1, "/ParallelDir", &dir_ent));
    DirEntry listed[4] = {};
    EXPECT_EQ(Fat32ListDirByCluster(v1, dir_ent.first_cluster, listed, 4u), 1u);
    EXPECT_STREQ(listed[0].name, "LiveFile.dat");

    EXPECT_TRUE(Fat32DeleteAtPath(v1, "/ParallelDir/LiveFile.dat"));
    EXPECT_TRUE(Fat32RmdirAtPath(v1, "/ParallelDir"));

    // Verify Volume 0 and Volume 1 used completely disjoint DMA scratch buffers
    // and never touched the legacy global g_scratch.
    const std::uintptr_t dma0 = g_disks[0].last_dma_addr.load(std::memory_order_relaxed);
    const std::uintptr_t dma1 = g_disks[1].last_dma_addr.load(std::memory_order_relaxed);
    const std::uintptr_t legacy = reinterpret_cast<std::uintptr_t>(internal::g_scratch);
    EXPECT_NE(dma0, 0u);
    EXPECT_NE(dma1, 0u);
    EXPECT_TRUE((dma0 + internal::kScratchBytes <= dma1) || (dma1 + internal::kScratchBytes <= dma0));
    EXPECT_NE(dma0, legacy);
    EXPECT_NE(dma1, legacy);

    // Release Volume 0 and verify Thread A finishes cleanly with intact data.
    {
        std::lock_guard<std::mutex> lk(g_disks[0].slow_read.mu);
        g_disks[0].slow_read.released = true;
        g_disks[0].slow_read.cv.notify_all();
    }
    vol0_thread.join();

    EXPECT_EQ(slow_rc.load(std::memory_order_acquire), static_cast<i64>(slow_payload.size()));
    EXPECT_EQ(std::memcmp(slow_readback.data(), slow_payload.data(), slow_payload.size()), 0);

    // Lock owner must be back to free once both threads are idle.
    Fat32DriverLockOwner(&owner_tid, &owner_rip);
    EXPECT_EQ(owner_tid, ~u64{0});
    EXPECT_EQ(owner_rip, 0u);
}

// Test 2: Per-volume path cache & FAT cache invalidation isolation.
void TestPerVolumeCacheIsolation()
{
    u32 idx0 = 0;
    u32 idx1 = 0;
    const Volume* v0 = nullptr;
    const Volume* v1 = nullptr;
    MountTwoVolumes(&idx0, &idx1, &v0, &v1);

    const char kSeed[] = "pinned-v1";
    EXPECT_EQ(Fat32CreateAtPath(v1, "/pinned.txt", kSeed, sizeof(kSeed) - 1), static_cast<i64>(sizeof(kSeed) - 1));

    // Prime Volume 1's per-volume path cache.
    DirEntry e1{};
    EXPECT_TRUE(Fat32LookupPath(v1, "/pinned.txt", &e1));
    EXPECT_EQ(e1.size_bytes, static_cast<u32>(sizeof(kSeed) - 1));

    const u64 v1_reads_before = g_disks[1].read_count.load(std::memory_order_relaxed);

    // Mutate Volume 0 heavily (create / append / delete).
    EXPECT_EQ(Fat32CreateAtPath(v0, "/churn_v0.txt", "abc", 3), 3);
    EXPECT_EQ(Fat32AppendAtPath(v0, "/churn_v0.txt", "def", 3), 3);
    EXPECT_TRUE(Fat32DeleteAtPath(v0, "/churn_v0.txt"));

    // Volume 1's cached lookup MUST still hit PathCacheGetSeqlock with 0 reads!
    DirEntry e1_hit{};
    EXPECT_TRUE(Fat32LookupPath(v1, "/pinned.txt", &e1_hit));
    EXPECT_EQ(g_disks[1].read_count.load(std::memory_order_relaxed), v1_reads_before);
    EXPECT_EQ(e1_hit.size_bytes, static_cast<u32>(sizeof(kSeed) - 1));

    // Mutating Volume 1 itself MUST invalidate Volume 1's path cache so the
    // updated size is observed immediately.
    EXPECT_EQ(Fat32AppendAtPath(v1, "/pinned.txt", "-more", 5), 5);
    DirEntry e1_updated{};
    EXPECT_TRUE(Fat32LookupPath(v1, "/pinned.txt", &e1_updated));
    EXPECT_EQ(e1_updated.size_bytes, static_cast<u32>((sizeof(kSeed) - 1) + 5));
}

// Test 3: 6-thread concurrent stress across 2 mounted volumes (2 writers +
// 4 lock-free seqlock + data readers) exercising reads, writes, mkdir, unlink,
// truncate, and PathCacheGetSeqlock hits simultaneously.
void TestMultiThreadedDualVolumeStress()
{
    u32 idx0 = 0;
    u32 idx1 = 0;
    const Volume* v0 = nullptr;
    const Volume* v1 = nullptr;
    MountTwoVolumes(&idx0, &idx1, &v0, &v1);

    constexpr std::size_t kStaticSize = 6144u; // 12 sectors (multi-cluster at 512 B/cluster)
    const std::vector<u8> static_pat0 = MakePattern(kStaticSize, 0x11u);
    const std::vector<u8> static_pat1 = MakePattern(kStaticSize, 0x55u);

    EXPECT_EQ(Fat32CreateAtPath(v0, "/static_vol0.bin", static_pat0.data(), static_pat0.size()),
              static_cast<i64>(static_pat0.size()));
    EXPECT_EQ(Fat32CreateAtPath(v1, "/static_vol1.bin", static_pat1.data(), static_pat1.size()),
              static_cast<i64>(static_pat1.size()));
    EXPECT_TRUE(Fat32MkdirAtPath(v0, "/work0"));
    EXPECT_TRUE(Fat32MkdirAtPath(v1, "/work1"));

    std::atomic<bool> stop{false};
    std::atomic<u64> errors{0};
    std::atomic<u64> reader_checks{0};

    auto reader_fn = [&](const Volume* vol, const char* static_path, const char* transient_path,
                         const std::vector<u8>& expected, u32 reader_id)
    {
        std::vector<u8> buf(expected.size(), 0u);
        u32 iter = 0;
        while (!stop.load(std::memory_order_acquire))
        {
            DirEntry e{};
            if (!Fat32LookupPath(vol, static_path, &e) || e.size_bytes != expected.size())
            {
                errors.fetch_add(1u, std::memory_order_relaxed);
                break;
            }
            if ((iter & 1u) == 0u)
            {
                const i64 n = Fat32ReadFile(vol, &e, buf.data(), buf.size());
                if (n != static_cast<i64>(expected.size()) ||
                    std::memcmp(buf.data(), expected.data(), expected.size()) != 0)
                {
                    errors.fetch_add(1u, std::memory_order_relaxed);
                    break;
                }
            }
            else
            {
                const u64 off = static_cast<u64>((iter * 257u + reader_id * 113u) % (expected.size() - 512u));
                u8 slice[512] = {};
                const i64 n = Fat32ReadAt(vol, &e, off, slice, sizeof(slice));
                if (n != static_cast<i64>(sizeof(slice)) ||
                    std::memcmp(slice, expected.data() + off, sizeof(slice)) != 0)
                {
                    errors.fetch_add(1u, std::memory_order_relaxed);
                    break;
                }
            }

            // Probe transient writer path to stress seqlock positive/negative flips.
            DirEntry transient{};
            (void)Fat32LookupPath(vol, transient_path, &transient);

            // Sample Fat32DriverLockOwner concurrently (must never crash/race).
            u64 tid = 0;
            u64 rip = 0;
            Fat32DriverLockOwner(&tid, &rip);

            reader_checks.fetch_add(1u, std::memory_order_relaxed);
            ++iter;
        }
    };

    auto writer_fn = [&](const Volume* vol, const char* work_dir, u8 seed_base)
    {
        constexpr int kRounds = 30;
        for (int r = 0; r < kRounds; ++r)
        {
            const std::string sub = std::string(work_dir) + "/SubDir_" + std::to_string(r);
            const std::string file = sub + "/LongDataFile_" + std::to_string(r) + ".bin";
            const std::vector<u8> p1 = MakePattern(1200u, static_cast<u8>(seed_base + static_cast<u8>(r)));
            const std::vector<u8> p2 = MakePattern(700u, static_cast<u8>(seed_base + static_cast<u8>(r) + 3u));

            if (!Fat32MkdirAtPath(vol, sub.c_str()))
            {
                errors.fetch_add(1u, std::memory_order_relaxed);
                return;
            }
            if (Fat32CreateAtPath(vol, file.c_str(), p1.data(), p1.size()) != static_cast<i64>(p1.size()))
            {
                errors.fetch_add(1u, std::memory_order_relaxed);
                return;
            }
            if (Fat32AppendAtPath(vol, file.c_str(), p2.data(), p2.size()) != static_cast<i64>(p2.size()))
            {
                errors.fetch_add(1u, std::memory_order_relaxed);
                return;
            }

            DirEntry e{};
            if (!Fat32LookupPath(vol, file.c_str(), &e) || e.size_bytes != static_cast<u32>(p1.size() + p2.size()))
            {
                errors.fetch_add(1u, std::memory_order_relaxed);
                return;
            }

            std::vector<u8> got(e.size_bytes, 0u);
            if (Fat32ReadFile(vol, &e, got.data(), got.size()) != static_cast<i64>(got.size()) ||
                std::memcmp(got.data(), p1.data(), p1.size()) != 0 ||
                std::memcmp(got.data() + p1.size(), p2.data(), p2.size()) != 0)
            {
                errors.fetch_add(1u, std::memory_order_relaxed);
                return;
            }

            // Overwrite slice via Fat32WriteAtPath and truncate down.
            const u8 patch[16] = {0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
            if (Fat32WriteAtPath(vol, file.c_str(), 100u, patch, sizeof(patch)) != static_cast<i64>(sizeof(patch)))
            {
                errors.fetch_add(1u, std::memory_order_relaxed);
                return;
            }
            if (Fat32TruncateAtPath(vol, file.c_str(), 256u) != 256)
            {
                errors.fetch_add(1u, std::memory_order_relaxed);
                return;
            }

            if (!Fat32LookupPath(vol, file.c_str(), &e) || e.size_bytes != 256u)
            {
                errors.fetch_add(1u, std::memory_order_relaxed);
                return;
            }
            u8 head[256] = {};
            if (Fat32ReadFile(vol, &e, head, sizeof(head)) != 256 ||
                std::memcmp(head + 100u, patch, sizeof(patch)) != 0)
            {
                errors.fetch_add(1u, std::memory_order_relaxed);
                return;
            }

            if (!Fat32DeleteAtPath(vol, file.c_str()) || !Fat32RmdirAtPath(vol, sub.c_str()))
            {
                errors.fetch_add(1u, std::memory_order_relaxed);
                return;
            }
        }
    };

    std::vector<std::thread> readers;
    readers.emplace_back(reader_fn, v0, "/static_vol0.bin", "/work0/SubDir_15/LongDataFile_15.bin",
                         std::cref(static_pat0), 0u);
    readers.emplace_back(reader_fn, v0, "/static_vol0.bin", "/work0/SubDir_20/LongDataFile_20.bin",
                         std::cref(static_pat0), 1u);
    readers.emplace_back(reader_fn, v1, "/static_vol1.bin", "/work1/SubDir_15/LongDataFile_15.bin",
                         std::cref(static_pat1), 2u);
    readers.emplace_back(reader_fn, v1, "/static_vol1.bin", "/work1/SubDir_20/LongDataFile_20.bin",
                         std::cref(static_pat1), 3u);

    std::thread w0(writer_fn, v0, "/work0", static_cast<u8>(0x20u));
    std::thread w1(writer_fn, v1, "/work1", static_cast<u8>(0x80u));

    w0.join();
    w1.join();
    stop.store(true, std::memory_order_release);
    for (auto& th : readers)
        th.join();

    EXPECT_EQ(errors.load(std::memory_order_relaxed), 0u);
    EXPECT_TRUE(reader_checks.load(std::memory_order_relaxed) > 0u);

    // Post-stress: both static files and work dirs remain intact and clean.
    DirEntry e0{};
    DirEntry e1{};
    EXPECT_TRUE(Fat32LookupPath(v0, "/static_vol0.bin", &e0));
    EXPECT_TRUE(Fat32LookupPath(v1, "/static_vol1.bin", &e1));
    EXPECT_EQ(e0.size_bytes, static_cast<u32>(static_pat0.size()));
    EXPECT_EQ(e1.size_bytes, static_cast<u32>(static_pat1.size()));
    EXPECT_TRUE(Fat32RmdirAtPath(v0, "/work0"));
    EXPECT_TRUE(Fat32RmdirAtPath(v1, "/work1"));
}

// Test 4: Retracting Volume 0 via Fat32ForgetVolume leaves Volume 1 intact,
// and Fat32Shutdown leaves the registry empty and locks free.
void TestUnmountAndShutdown()
{
    u32 idx0 = 0;
    u32 idx1 = 0;
    const Volume* v0 = nullptr;
    const Volume* v1 = nullptr;
    MountTwoVolumes(&idx0, &idx1, &v0, &v1);

    EXPECT_EQ(Fat32CreateAtPath(v1, "/survives.txt", "ok", 2), 2);
    EXPECT_TRUE(Fat32ForgetVolume(0u));
    EXPECT_TRUE(Fat32Volume(idx0) == nullptr);
    EXPECT_TRUE(Fat32Volume(idx1) == v1);

    DirEntry e{};
    EXPECT_TRUE(Fat32LookupPath(v1, "/survives.txt", &e));
    EXPECT_EQ(e.size_bytes, 2u);

    (void)Fat32Shutdown();
    EXPECT_EQ(Fat32VolumeCount(), 0u);
    EXPECT_TRUE(Fat32Volume(idx1) == nullptr);

    u64 tid = 0;
    u64 rip = 1;
    Fat32DriverLockOwner(&tid, &rip);
    EXPECT_EQ(tid, ~u64{0});
    EXPECT_EQ(rip, 0u);
}

// Test 5: Deterministic drain proof — Fat32ForgetVolume and Fat32Shutdown MUST
// wait for any active Fat32VolumeGuard holder on slot i before zeroing
// g_volumes[i] or resetting alloc_rover, while immediately unpublishing
// Fat32Volume(i) so new lookups see nullptr.
void TestForgetAndShutdownDrainActiveVolumeGuard()
{
    u32 idx0 = 0;
    u32 idx1 = 0;
    const Volume* v0 = nullptr;
    const Volume* v1 = nullptr;
    MountTwoVolumes(&idx0, &idx1, &v0, &v1);

    const std::vector<u8> payload = MakePattern(1536u, 0x4Du);
    EXPECT_EQ(Fat32CreateAtPath(v0, "/drain.bin", payload.data(), payload.size()), static_cast<i64>(payload.size()));
    DirEntry entry{};
    EXPECT_TRUE(Fat32LookupPath(v0, "/drain.bin", &entry));

    for (int mode = 0; mode < 2; ++mode)
    {
        if (mode == 1)
        {
            u32 reprobe_idx = 99u;
            EXPECT_TRUE(Fat32Probe(0u, &reprobe_idx));
            EXPECT_EQ(reprobe_idx, idx0);
            v0 = Fat32Volume(idx0);
            EXPECT_TRUE(v0 != nullptr);
            EXPECT_TRUE(Fat32LookupPath(v0, "/drain.bin", &entry));
        }

        {
            std::lock_guard<std::mutex> lk(g_disks[0].slow_read.mu);
            g_disks[0].slow_read.armed = true;
            g_disks[0].slow_read.trigger_min_lba = v0->data_start_sector;
            g_disks[0].slow_read.entered = false;
            g_disks[0].slow_read.released = false;
        }

        std::vector<u8> readback(payload.size(), 0u);
        std::atomic<i64> read_rc{-999};
        std::atomic<bool> geometry_ok_after_read{false};
        std::thread reader(
            [v0, &entry, &readback, &read_rc, &geometry_ok_after_read]()
            {
                internal::Fat32VolumeGuard guard(v0);
                const i64 rc = Fat32ReadFile(v0, &entry, readback.data(), readback.size());
                // Geometry MUST still be valid while we hold Fat32VolumeGuard!
                const bool ok =
                    (v0->bytes_per_sector == kSectorBytes && v0->sectors_per_cluster >= 1u && v0->root_cluster == 2u);
                geometry_ok_after_read.store(ok, std::memory_order_release);
                read_rc.store(rc, std::memory_order_release);
            });

        {
            std::unique_lock<std::mutex> lk(g_disks[0].slow_read.mu);
            g_disks[0].slow_read.cv.wait(lk, []() { return g_disks[0].slow_read.entered; });
        }

        std::atomic<bool> retract_done{false};
        std::atomic<bool> retract_ok{false};
        std::thread retractor(
            [mode, &retract_done, &retract_ok]()
            {
                if (mode == 0)
                {
                    retract_ok.store(Fat32ForgetVolume(0u), std::memory_order_release);
                }
                else
                {
                    (void)Fat32Shutdown();
                    retract_ok.store(true, std::memory_order_release);
                }
                retract_done.store(true, std::memory_order_release);
            });

        // Wait until the retractor has unpublished slot 0 (Fat32Volume(idx0) == nullptr).
        for (int spin = 0; spin < 500 && Fat32Volume(idx0) != nullptr; ++spin)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        EXPECT_TRUE(Fat32Volume(idx0) == nullptr);

        // Give the retractor time to proceed if it failed to drain VolumeSlotGuard.
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        EXPECT_FALSE(retract_done.load(std::memory_order_acquire));

        // Release the blocked reader; retractor must now drain and complete.
        {
            std::lock_guard<std::mutex> lk(g_disks[0].slow_read.mu);
            g_disks[0].slow_read.released = true;
            g_disks[0].slow_read.cv.notify_all();
        }
        reader.join();
        retractor.join();

        EXPECT_TRUE(geometry_ok_after_read.load(std::memory_order_acquire));
        EXPECT_EQ(read_rc.load(std::memory_order_acquire), static_cast<i64>(payload.size()));
        EXPECT_EQ(std::memcmp(readback.data(), payload.data(), payload.size()), 0);
        EXPECT_TRUE(retract_done.load(std::memory_order_acquire));
        EXPECT_TRUE(retract_ok.load(std::memory_order_acquire));
    }

    u64 tid = 0;
    u64 rip = 1;
    Fat32DriverLockOwner(&tid, &rip);
    EXPECT_EQ(tid, ~u64{0});
    EXPECT_EQ(rip, 0u);
}

// Test 6: Multi-thread stress hammering Fat32VolumeGuard readers/writers on
// slot 0 concurrently with Fat32ForgetVolume / Fat32Shutdown / Fat32Probe.
// Proves zero data races and zero torn/zeroed geometry while holding a volume
// guard across unmount/shutdown/re-probe churn.
void TestConcurrentVolumeGuardVsForgetShutdownStress()
{
    u32 idx0 = 0;
    u32 idx1 = 0;
    const Volume* v0 = nullptr;
    const Volume* v1 = nullptr;
    MountTwoVolumes(&idx0, &idx1, &v0, &v1);

    const std::vector<u8> seed = MakePattern(1024u, 0x6Bu);
    EXPECT_EQ(Fat32CreateAtPath(v0, "/seed.bin", seed.data(), seed.size()), static_cast<i64>(seed.size()));

    const Volume* const slot0_ptr = v0;
    std::atomic<bool> stop{false};
    std::atomic<u64> errors{0};
    std::atomic<u64> guarded_ops{0};
    std::atomic<u64> reader_ops{0};
    std::atomic<u64> writer_ops{0};

    auto reader_worker = [&](u32 wid)
    {
        std::vector<u8> buf(seed.size(), 0u);
        while (!stop.load(std::memory_order_acquire))
        {
            const Volume* v = Fat32Volume(idx0);
            if (v == nullptr)
            {
                // Also exercise acquiring Fat32VolumeGuard on slot0_ptr even
                // while unpublished — must observe either valid or cleanly
                // zeroed geometry, never torn mid-VZero!
                internal::Fat32VolumeGuard guard(slot0_ptr);
                const bool all_zero = (slot0_ptr->bytes_per_sector == 0u && slot0_ptr->sectors_per_cluster == 0u &&
                                       slot0_ptr->root_cluster == 0u);
                const bool valid = ValidateGeometry(*slot0_ptr, internal::kScratchBytes);
                if (!all_zero && !valid)
                {
                    errors.fetch_add(1u, std::memory_order_relaxed);
                    return;
                }
                continue;
            }
            internal::Fat32VolumeGuard guard(v);
            if (!ValidateGeometry(*v, internal::kScratchBytes))
            {
                // Slot was retracted after Fat32Volume(idx0) returned; verify
                // it is cleanly zeroed (not torn).
                if (v->bytes_per_sector != 0u || v->sectors_per_cluster != 0u || v->root_cluster != 0u)
                {
                    errors.fetch_add(1u, std::memory_order_relaxed);
                    return;
                }
                continue;
            }
            DirEntry e{};
            if (!Fat32LookupPath(v, "/seed.bin", &e) || e.size_bytes != static_cast<u32>(seed.size()))
            {
                errors.fetch_add(1u, std::memory_order_relaxed);
                return;
            }
            const i64 got = Fat32ReadFile(v, &e, buf.data(), buf.size());
            if (got != static_cast<i64>(seed.size()) || std::memcmp(buf.data(), seed.data(), seed.size()) != 0)
            {
                errors.fetch_add(1u, std::memory_order_relaxed);
                return;
            }
            // Geometry MUST still be valid before releasing guard!
            if (v->bytes_per_sector != kSectorBytes || v->sectors_per_cluster == 0u || v->root_cluster != 2u)
            {
                errors.fetch_add(1u, std::memory_order_relaxed);
                return;
            }
            (void)wid;
            reader_ops.fetch_add(1u, std::memory_order_relaxed);
            guarded_ops.fetch_add(1u, std::memory_order_relaxed);
        }
    };

    auto writer_worker = [&](u32 wid)
    {
        const std::string path = "/w_" + std::to_string(wid) + ".tmp";
        u32 iter = 0;
        while (!stop.load(std::memory_order_acquire))
        {
            const Volume* v = Fat32Volume(idx0);
            if (v == nullptr)
            {
                std::this_thread::yield();
                continue;
            }
            internal::Fat32VolumeGuard guard(v);
            if (!ValidateGeometry(*v, internal::kScratchBytes))
            {
                if (v->bytes_per_sector != 0u || v->sectors_per_cluster != 0u)
                {
                    errors.fetch_add(1u, std::memory_order_relaxed);
                    return;
                }
                continue;
            }
            const u8 payload[32] = {static_cast<u8>(wid), static_cast<u8>(iter & 0xFFu), 0xA5u, 0x5Au};
            if (Fat32CreateAtPath(v, path.c_str(), payload, sizeof(payload)) != static_cast<i64>(sizeof(payload)) ||
                !Fat32DeleteAtPath(v, path.c_str()))
            {
                errors.fetch_add(1u, std::memory_order_relaxed);
                return;
            }
            if (v->bytes_per_sector != kSectorBytes || v->sectors_per_cluster == 0u)
            {
                errors.fetch_add(1u, std::memory_order_relaxed);
                return;
            }
            ++iter;
            writer_ops.fetch_add(1u, std::memory_order_relaxed);
            guarded_ops.fetch_add(1u, std::memory_order_relaxed);
        }
    };

    std::vector<std::thread> workers;
    workers.emplace_back(reader_worker, 0u);
    workers.emplace_back(reader_worker, 1u);
    workers.emplace_back(writer_worker, 0u);
    workers.emplace_back(writer_worker, 1u);

    // Keep the forget/shutdown/probe churn running until BOTH the minimum
    // round count is done AND the workers have each completed guarded ops
    // DURING that churn. A fixed round count alone assumes the workers get
    // scheduled before the main thread finishes (false on a loaded CI box).
    // The steady_clock deadline bounds the loop so a genuine starvation
    // fails the progress EXPECTs below instead of hanging.
    constexpr int kMinRounds = 30;
    constexpr u64 kMinGuardedOps = 8u;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    for (int round = 0;; ++round)
    {
        if (round >= kMinRounds && guarded_ops.load(std::memory_order_relaxed) >= kMinGuardedOps &&
            reader_ops.load(std::memory_order_relaxed) > 0u && writer_ops.load(std::memory_order_relaxed) > 0u)
        {
            break;
        }
        if (std::chrono::steady_clock::now() >= deadline)
            break;
        if ((round & 1) == 0)
        {
            EXPECT_TRUE(Fat32ForgetVolume(0u));
        }
        else
        {
            (void)Fat32Shutdown();
        }
        u32 new_idx = 99u;
        EXPECT_TRUE(Fat32Probe(0u, &new_idx));
        EXPECT_EQ(new_idx, idx0);
        std::this_thread::yield();
    }

    stop.store(true, std::memory_order_release);
    for (auto& th : workers)
        th.join();

    EXPECT_EQ(errors.load(std::memory_order_relaxed), 0u);
    EXPECT_TRUE(guarded_ops.load(std::memory_order_relaxed) > 0u);
    EXPECT_TRUE(reader_ops.load(std::memory_order_relaxed) > 0u);
    EXPECT_TRUE(writer_ops.load(std::memory_order_relaxed) > 0u);

    (void)Fat32Shutdown();
    u64 tid = 0;
    u64 rip = 1;
    Fat32DriverLockOwner(&tid, &rip);
    EXPECT_EQ(tid, ~u64{0});
    EXPECT_EQ(rip, 0u);
}

// LG-13: the backend mutators report creates and deletes to the quota hooks.
struct QuotaTally
{
    long long files = 0;
    long long freed_bytes = 0;
    long long asked = 0;
    bool refuse = false;
};
QuotaTally g_tally;

bool TallyActive(const duetos::fs::quota::QuotaHookTarget&)
{
    return true;
}
bool TallyCharge(const duetos::fs::quota::QuotaHookTarget&, duetos::u32 inodes, duetos::u64, duetos::u64, duetos::u32*)
{
    ++g_tally.asked;
    if (g_tally.refuse)
        return false;
    g_tally.files += inodes;
    return true;
}
void TallyRelease(const duetos::fs::quota::QuotaHookTarget&, duetos::u32, duetos::u32 inodes, duetos::u64 old_bytes,
                  duetos::u64 new_bytes)
{
    g_tally.files -= inodes;
    g_tally.freed_bytes += static_cast<long long>(old_bytes - new_bytes);
}
constexpr duetos::fs::quota::QuotaHookTable kTallyTable = {&TallyActive, &TallyCharge, &TallyRelease};

void TestQuotaHooks()
{
    u32 idx0 = 0u;
    u32 idx1 = 0u;
    const Volume* v0 = nullptr;
    const Volume* v1 = nullptr;
    MountTwoVolumes(&idx0, &idx1, &v0, &v1);
    g_tally = QuotaTally{};
    duetos::fs::quota::g_quota_hooks = &kTallyTable;
    const char body[100] = {};

    EXPECT_EQ(Fat32CreateAtPath(v0, "A.TXT", body, 100u), 100);
    EXPECT_EQ(Fat32CreateAtPath(v0, "B.TXT", body, 40u), 40);
    EXPECT_TRUE(Fat32MkdirAtPath(v0, "D"));
    EXPECT_EQ(g_tally.files, 3);
    // A create that fails (name taken) charges nothing.
    EXPECT_TRUE(Fat32CreateAtPath(v0, "A.TXT", body, 1u) < 0);
    EXPECT_EQ(g_tally.files, 3);
    // A move keeps the file; a move over another file frees that one.
    EXPECT_TRUE(Fat32RenameAtPath(v0, "B.TXT", "C.TXT"));
    EXPECT_EQ(g_tally.files, 3);
    EXPECT_EQ(g_tally.freed_bytes, 0);
    EXPECT_TRUE(Fat32RenameAtPathOverwrite(v0, "C.TXT", "A.TXT"));
    EXPECT_EQ(g_tally.files, 2);
    EXPECT_EQ(g_tally.freed_bytes, 100);
    EXPECT_TRUE(Fat32DeleteAtPath(v0, "A.TXT"));
    EXPECT_TRUE(Fat32RmdirAtPath(v0, "D"));
    EXPECT_EQ(g_tally.files, 0);
    EXPECT_EQ(g_tally.freed_bytes, 140);
    // open(O_CREAT) charges the file it creates, and nothing when the name is
    // taken.
    DirEntry made{};
    EXPECT_TRUE(Fat32CreateEmptyAtPath(v0, "G.TXT", &made) == Fat32CreateStatus::Created);
    EXPECT_EQ(g_tally.files, 1);
    EXPECT_TRUE(Fat32CreateEmptyAtPath(v0, "G.TXT", &made) == Fat32CreateStatus::Exists);
    EXPECT_EQ(g_tally.files, 1);
    EXPECT_TRUE(Fat32DeleteAtPath(v0, "G.TXT"));
    EXPECT_EQ(g_tally.files, 0);
    // Over quota: nothing is created.
    g_tally.refuse = true;
    EXPECT_TRUE(Fat32CreateAtPath(v0, "E.TXT", body, 1u) < 0);
    EXPECT_FALSE(Fat32MkdirAtPath(v0, "F"));
    EXPECT_TRUE(Fat32CreateEmptyAtPath(v0, "E.TXT", &made) == Fat32CreateStatus::OverQuota);
    DirEntry entry{};
    EXPECT_FALSE(Fat32LookupPath(v0, "E.TXT", &entry));
    EXPECT_FALSE(Fat32LookupPath(v0, "F", &entry));
    // A write that needs no new space asks nobody, so with no quota set it
    // costs no credential lookup.
    g_tally.asked = 0;
    {
        const duetos::fs::quota::QuotaHookReservation none({duetos::fs::quota::QuotaHookBackend::Fat32, idx0, nullptr},
                                                           0u, 4096u, 4096u);
        EXPECT_TRUE(none.Ok());
    }
    EXPECT_EQ(g_tally.asked, 0);

    duetos::fs::quota::g_quota_hooks = nullptr;
    (void)Fat32Shutdown();
}

// The real policy: a kernel task (desktop apps, the log writer) is neither
// charged, refused nor refunded, so its files cannot wear down a user's limit
// and a user at the limit cannot stop it.
void TestQuotaKernelCallers()
{
    namespace q = duetos::fs::quota;
    u32 idx0 = 0u;
    u32 idx1 = 0u;
    const Volume* v0 = nullptr;
    const Volume* v1 = nullptr;
    MountTwoVolumes(&idx0, &idx1, &v0, &v1);
    q::QuotaPolicyResetAll();
    q::QuotaBridgeResetAll();
    q::QuotaResetAll();
    EXPECT_EQ(q::QuotaPolicyEnable("/disk/0"), q::QuotaPolicyStatus::Ok);
    q::QuotaPolicyOnMount("/disk/0", duetos::fs::FsType::Fat32, idx0, 1u);
    // uid 0: two blocks, files to spare for now.
    EXPECT_EQ(q::QuotaPolicySetLimit("/disk/0", 0u, 0u, 8192u, 0u, 10u), q::QuotaPolicyStatus::Ok);

    static duetos::core::Process program{};
    static char body[8192] = {};
    const q::QuotaHookTarget vol{q::QuotaHookBackend::Fat32, idx0, nullptr};
    const auto used = [](bool files) -> u64
    {
        q::QuotaPolicyMount m{};
        EXPECT_TRUE(q::QuotaPolicyGet(0u, &m));
        return files ? m.users[0].inodes_used : m.users[0].blocks_used;
    };

    // A program fills its two blocks, the way the Win32 routes charge them.
    g_quota_caller = &program;
    EXPECT_TRUE(q::QuotaHookCharge(vol, 0u, 0u, 8192u));
    EXPECT_EQ(Fat32CreateAtPath(v0, "DATA1.BIN", body, 8192u), 8192);
    EXPECT_EQ(Fat32CreateAtPath(v0, "EMPTY.BIN", body, 0u), 0);

    // The kernel creating, replacing and deleting its own files leaves the
    // program's usage alone.
    g_quota_caller = nullptr;
    EXPECT_EQ(Fat32CreateAtPath(v0, "KERN.BIN", body, 8192u), 8192);
    EXPECT_TRUE(Fat32DeleteAtPath(v0, "KERN.BIN"));
    EXPECT_EQ(Fat32CreateAtPath(v0, "NEW.TMP", body, 8192u), 8192);
    EXPECT_EQ(Fat32CreateAtPath(v0, "OLD.BIN", body, 8192u), 8192);
    EXPECT_TRUE(Fat32RenameAtPathOverwrite(v0, "NEW.TMP", "OLD.BIN"));
    EXPECT_EQ(used(false), 2u);
    EXPECT_EQ(used(true), 2u);

    // With uid 0 at both limits, the kernel is still not held to them.
    EXPECT_EQ(q::QuotaPolicySetLimit("/disk/0", 0u, 0u, 8192u, 0u, 2u), q::QuotaPolicyStatus::Ok);
    EXPECT_EQ(Fat32CreateAtPath(v0, "LOG.BIN", body, 8192u), 8192);
    EXPECT_TRUE(Fat32MkdirAtPath(v0, "KDIR"));
    EXPECT_TRUE(q::QuotaHookCharge(vol, 0u, 0u, 65536u));

    // The program still is.
    g_quota_caller = &program;
    EXPECT_FALSE(q::QuotaHookCharge(vol, 0u, 0u, 1u));
    EXPECT_TRUE(Fat32CreateAtPath(v0, "DATA2.BIN", body, 1u) < 0);

    q::QuotaPolicyResetAll();
    q::g_quota_hooks = nullptr;
    g_quota_caller = nullptr;
    (void)Fat32Shutdown();
}

// ----- quota of a file that is unlinked while still open ---------------------

std::vector<std::pair<u64, u64>> g_held; // file identities an open handle names

bool HeldProbe(u64 pos, u64 gen)
{
    return std::find(g_held.begin(), g_held.end(), std::make_pair(pos, gen)) != g_held.end();
}

// One FAT32 volume with a quota on uid 0, used by a uid 0 program.
struct QuotaVolume
{
    u32 idx = 0u;
    const Volume* v = nullptr;
    duetos::fs::quota::QuotaHookTarget vol{duetos::fs::quota::QuotaHookBackend::Fat32, 0u, nullptr};
    duetos::core::Process program{};
    std::vector<char> body = std::vector<char>(8192u, 'q');

    explicit QuotaVolume(u64 hard_bytes)
    {
        namespace q = duetos::fs::quota;
        u32 other_idx = 0u;
        const Volume* other = nullptr;
        MountTwoVolumes(&idx, &other_idx, &v, &other);
        vol.handle = idx;
        g_held.clear();
        EXPECT_TRUE(Fat32RegisterIdentityProbe(&HeldProbe));
        q::QuotaPolicyResetAll();
        q::QuotaBridgeResetAll();
        q::QuotaResetAll();
        EXPECT_EQ(q::QuotaPolicyEnable("/disk/0"), q::QuotaPolicyStatus::Ok);
        q::QuotaPolicyOnMount("/disk/0", duetos::fs::FsType::Fat32, idx, 1u);
        EXPECT_EQ(q::QuotaPolicySetLimit("/disk/0", 0u, 0u, hard_bytes, 0u, 100u), q::QuotaPolicyStatus::Ok);
        g_quota_caller = &program;
    }
    ~QuotaVolume()
    {
        g_held.clear();
        duetos::fs::quota::QuotaPolicyResetAll();
        duetos::fs::quota::g_quota_hooks = nullptr;
        g_quota_caller = nullptr;
        (void)Fat32Shutdown();
    }
    QuotaVolume(const QuotaVolume&) = delete;
    QuotaVolume& operator=(const QuotaVolume&) = delete;

    // Charge and create, as the write routes do; the file is then held open.
    DirEntry CreateHeld(const char* path, u64 bytes)
    {
        EXPECT_TRUE(duetos::fs::quota::QuotaHookCharge(vol, 0u, 0u, bytes));
        EXPECT_EQ(Fat32CreateAtPath(v, path, body.data(), bytes), static_cast<i64>(bytes));
        DirEntry e{};
        EXPECT_TRUE(Fat32LookupPath(v, path, &e));
        g_held.emplace_back(e.slot_pos, e.slot_gen);
        return e;
    }
    // The last handles close; the next FAT32 operation of any task reaps.
    void CloseAllAndReap()
    {
        g_held.clear();
        duetos::core::Process* const caller = g_quota_caller;
        g_quota_caller = nullptr;
        Fat32ReapUnreferenced(v);
        g_quota_caller = caller;
    }
    u64 Used(bool files) const
    {
        duetos::fs::quota::QuotaPolicyMount m{};
        EXPECT_TRUE(duetos::fs::quota::QuotaPolicyGet(0u, &m));
        return files ? m.users[0].inodes_used : m.users[0].blocks_used;
    }
};

// The temp-file idiom: create, unlink, write, shrink, close.
void TestQuotaTempFile()
{
    namespace q = duetos::fs::quota;
    QuotaVolume w(8192u);
    const DirEntry e = w.CreateHeld("TMP.BIN", 0u);
    EXPECT_TRUE(Fat32DeleteAtPath(w.v, "TMP.BIN"));
    EXPECT_EQ(w.Used(true), 0u);
    EXPECT_TRUE(q::QuotaHookCharge(w.vol, 0u, 0u, 8192u));
    EXPECT_EQ(Fat32AppendAtSlot(w.v, e.slot_pos, e.slot_gen, w.body.data(), 8192u), 8192);
    // Open, it takes disk space and counts.
    EXPECT_EQ(w.Used(false), 2u);
    EXPECT_FALSE(q::QuotaHookCharge(w.vol, 0u, 0u, 1u));
    // ftruncate: the freed block comes back once, not again at the close.
    EXPECT_EQ(Fat32TruncateAtSlot(w.v, e.slot_pos, e.slot_gen, 4096u), 4096);
    q::QuotaHookRelease(w.vol, q::kQuotaCallerUid, 0u, 8192u, 4096u);
    EXPECT_EQ(w.Used(false), 1u);

    w.CloseAllAndReap();
    DirEntry gone{};
    EXPECT_FALSE(Fat32EntryAtSlot(w.v, e.slot_pos, e.slot_gen, &gone));
    EXPECT_EQ(w.Used(false), 0u);
    EXPECT_TRUE(q::QuotaHookCharge(w.vol, 0u, 0u, 8192u));
}

// Data written before the unlink stays counted until its clusters are freed,
// also when the task that frees them is inside a system-file write.
void TestQuotaUnlinkHeldFile()
{
    QuotaVolume w(1u << 20);
    (void)w.CreateHeld("HELD.BIN", 8192u);
    EXPECT_TRUE(Fat32DeleteAtPath(w.v, "HELD.BIN"));
    EXPECT_EQ(w.Used(true), 0u);
    EXPECT_EQ(w.Used(false), 2u);

    bool owns = false;
    const u32 slot = internal::Fat32ScopeLockVolume(w.v, &owns);
    internal::Fat32SystemWriteEnter(slot);
    w.CloseAllAndReap();
    internal::Fat32SystemWriteLeave(slot);
    if (owns)
        internal::Fat32ScopeUnlockVolume(slot);
    EXPECT_EQ(w.Used(false), 0u);
}

// A rename over a file that is still open.
void TestQuotaOverwriteHeldFile()
{
    QuotaVolume w(1u << 20);
    (void)w.CreateHeld("NEW.BIN", 4096u);
    g_held.clear();
    (void)w.CreateHeld("OLD.BIN", 8192u);
    EXPECT_TRUE(Fat32RenameAtPathOverwrite(w.v, "NEW.BIN", "OLD.BIN"));
    EXPECT_EQ(w.Used(true), 1u);
    EXPECT_EQ(w.Used(false), 3u);
    w.CloseAllAndReap();
    EXPECT_EQ(w.Used(false), 1u);
}

// More open files unlinked than the orphan table holds: the one without a row
// is freed, and refunded, at once.
void TestQuotaOrphanTableFull()
{
    constexpr u32 kFiles = 17u; // kTrackOrphanCap (fat32_write.cpp) + 1
    QuotaVolume w(1u << 20);
    char name[] = "FA.BIN";
    for (u32 i = 0; i < kFiles; ++i)
    {
        name[1] = static_cast<char>('A' + i);
        (void)w.CreateHeld(name, 4096u);
    }
    for (u32 i = 0; i < kFiles; ++i)
    {
        name[1] = static_cast<char>('A' + i);
        EXPECT_TRUE(Fat32DeleteAtPath(w.v, name));
    }
    EXPECT_EQ(w.Used(true), 0u);
    EXPECT_EQ(w.Used(false), 16u);
    w.CloseAllAndReap();
    EXPECT_EQ(w.Used(false), 0u);
}

// Dropping the volume ends every unlinked file on it, open or not.
void TestQuotaForgetVolumeWithOrphans()
{
    QuotaVolume w(1u << 20);
    (void)w.CreateHeld("ONE.BIN", 4096u);
    (void)w.CreateHeld("TWO.BIN", 8192u);
    EXPECT_TRUE(Fat32DeleteAtPath(w.v, "ONE.BIN"));
    EXPECT_TRUE(Fat32DeleteAtPath(w.v, "TWO.BIN"));
    EXPECT_EQ(w.Used(false), 3u);
    g_held.erase(g_held.begin()); // ONE is closed, TWO is still open
    EXPECT_TRUE(Fat32ForgetVolume(0u));
    EXPECT_EQ(w.Used(false), 0u);
}

// The shutdown freeze frees an unlinked file that is still open. Volumes freeze
// one after another, so a save in between must not count it for ever.
void TestQuotaFreezeWithHeldOrphan()
{
    QuotaVolume w(1u << 20);
    (void)w.CreateHeld("KEEP.BIN", 4096u);
    (void)w.CreateHeld("TMP.BIN", 8192u);
    EXPECT_TRUE(Fat32DeleteAtPath(w.v, "TMP.BIN"));
    EXPECT_EQ(w.Used(false), 3u);
    EXPECT_EQ(Fat32FreezeForShutdown().busy, 0u);
    EXPECT_EQ(w.Used(false), 1u);
}

// `quota off` or an unmount between the volume lookup and the charge: no quota
// limits the write any more, so it must go through.
void TestQuotaVolumeGoneBeforeCharge()
{
    namespace q = duetos::fs::quota;
    QuotaVolume w(8192u);
    q::QuotaPolicyMount m{};
    EXPECT_TRUE(q::QuotaPolicyGet(0u, &m));
    EXPECT_FALSE(q::QuotaHookCharge(w.vol, 0u, 0u, 1u << 20));
    EXPECT_EQ(q::QuotaRemoveVolume(m.volume_id), q::QuotaStatus::Ok);
    EXPECT_TRUE(q::QuotaHookCharge(w.vol, 0u, 0u, 1u << 20));
}

// An unlinked file does not outlive the boot, so the saved usage leaves it out
// however the machine stops; a mount that finds it still open counts it again.
void TestQuotaSavedUsageLeavesOutOrphans()
{
    namespace q = duetos::fs::quota;
    QuotaVolume w(1u << 20);
    (void)w.CreateHeld("KEEP.BIN", 4096u);
    (void)w.CreateHeld("TMP.BIN", 8192u);
    EXPECT_TRUE(Fat32DeleteAtPath(w.v, "TMP.BIN"));
    EXPECT_EQ(w.Used(false), 3u);
    static char text[q::kQuotaPolicyTextCap];
    const u32 len = q::QuotaPolicySerialize(text, sizeof(text));
    const std::string saved(text, len);
    EXPECT_STREQ(saved.c_str(), "DQ1\nv /disk/0\nu 0 0 256 0 100 1 1 0 0\n");

    q::QuotaPolicyOnUmount("/disk/0", 1u);
    EXPECT_EQ(w.Used(false), 1u);
    q::QuotaPolicyOnMount("/disk/0", duetos::fs::FsType::Fat32, w.idx, 2u);
    EXPECT_EQ(w.Used(false), 3u);
    w.CloseAllAndReap();
    EXPECT_EQ(w.Used(false), 1u);
}

} // namespace

int main()
{
    TestPerVolumeNonBlockingIsolationAndLockOwner();
    TestPerVolumeCacheIsolation();
    TestMultiThreadedDualVolumeStress();
    TestUnmountAndShutdown();
    TestForgetAndShutdownDrainActiveVolumeGuard();
    TestConcurrentVolumeGuardVsForgetShutdownStress();
    TestQuotaHooks();
    TestQuotaKernelCallers();
    TestQuotaTempFile();
    TestQuotaUnlinkHeldFile();
    TestQuotaOverwriteHeldFile();
    TestQuotaOrphanTableFull();
    TestQuotaForgetVolumeWithOrphans();
    TestQuotaFreezeWithHeldOrphan();
    TestQuotaVolumeGoneBeforeCharge();
    TestQuotaSavedUsageLeavesOutOrphans();
    return ::duetos_host_test::finish_main("fat32_concurrency_wave14");
}
