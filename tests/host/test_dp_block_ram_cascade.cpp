// SPDX-License-Identifier: MIT
//
// Hosted regression tests for FIX-dp-storage-virtio block-layer findings:
//   - dual:s16:6+4 (RAM half): RamBlockDeviceCreate + BlockDeviceUnregister must
//     reclaim the RamBlock cookie and backing byte buffer once in-flight I/O
//     drains, with zero heap leak and zero UAF/data-race under concurrent I/O.
//   - gm:s16:03 (cascade half): BlockDeviceUnregister must transitively detach
//     nested (grandchild+) partition views regardless of slot-index order so
//     descendant views never outlive their root disk or alias reused slots.
//   - gm:s16:00 (regression): BlockDeviceWrite / Discard / SupportsDiscard stay
//     consistent with BootNoDiskWrite under single-lock snapshots.

#include "host_test_helper.h"

#include "core/boot_safety_policy.h"
#include "core/panic.h"
#include "drivers/storage/block.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "sync/spinlock.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

namespace
{
std::atomic<long> g_live_allocs{0};
std::atomic<long> g_total_allocs{0};
std::atomic<long> g_total_frees{0};
std::mutex g_spin_mutex;
} // namespace

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    if (bytes == 0)
        return nullptr;
    void* p = std::malloc(static_cast<std::size_t>(bytes));
    if (p != nullptr)
    {
        g_live_allocs.fetch_add(1, std::memory_order_relaxed);
        g_total_allocs.fetch_add(1, std::memory_order_relaxed);
    }
    return p;
}
void KFree(void* ptr)
{
    if (ptr != nullptr)
    {
        g_live_allocs.fetch_sub(1, std::memory_order_relaxed);
        g_total_frees.fetch_add(1, std::memory_order_relaxed);
    }
    std::free(ptr);
}
bool TryVirtToPhys(uptr, PhysAddr*)
{
    return false;
}
bool DmaDeviceIsolated(const DmaDevice&)
{
    return false;
}
bool DmaRangeIsMapped(const DmaDevice&, PhysAddr, u64)
{
    return true;
}
core::Result<DmaBuffer> AllocDmaCoherent(DmaDevice&, u64, Zone)
{
    return core::Err{core::ErrorCode::OutOfMemory};
}
void FreeDmaCoherent(const DmaBuffer&) {}
} // namespace duetos::mm

namespace duetos::util
{
void SatLogClamp(const char*, u64, u64, void*) {}
} // namespace duetos::util

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::sched
{
u64 CurrentTaskId()
{
    return 1;
}
} // namespace duetos::sched

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    g_spin_mutex.lock();
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_spin_mutex.unlock();
}
} // namespace duetos::sync

namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "Panic(%s): %s\n", sub ? sub : "", msg ? msg : "");
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64)
{
    std::fprintf(stderr, "PanicWithValue(%s): %s\n", sub ? sub : "", msg ? msg : "");
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace
{
using namespace duetos;
using namespace duetos::drivers::storage;

constexpr u32 kSs = 512u;

struct FakeDisk
{
    std::vector<u8> media;
    u64 read_calls = 0;
    u64 write_calls = 0;
    u64 discard_calls = 0;
};

i32 FakeRead(void* cookie, u64 lba, u32 count, void* buf)
{
    auto* d = static_cast<FakeDisk*>(cookie);
    ++d->read_calls;
    std::memcpy(buf, d->media.data() + lba * kSs, static_cast<std::size_t>(count) * kSs);
    return 0;
}

i32 FakeWrite(void* cookie, u64 lba, u32 count, const void* buf)
{
    auto* d = static_cast<FakeDisk*>(cookie);
    ++d->write_calls;
    std::memcpy(d->media.data() + lba * kSs, buf, static_cast<std::size_t>(count) * kSs);
    return 0;
}

i32 FakeDiscard(void* cookie, u64, u32)
{
    auto* d = static_cast<FakeDisk*>(cookie);
    ++d->discard_calls;
    return 0;
}

const BlockOps kFakeOps = {
    &FakeRead,
    &FakeWrite,
    nullptr,
    &FakeDiscard,
};

// dual:s16:6+4: RamBlockDeviceCreate + BlockDeviceUnregister must free both
// RamBlock and its backing bytes buffer (zero live allocations remaining).
void TestRamBlockUnregisterReclaimsMemory()
{
    const long before = g_live_allocs.load(std::memory_order_relaxed);
    for (u32 iter = 0u; iter < 8u; ++iter)
    {
        const u32 h = RamBlockDeviceCreate("ramleaktest", kSs, 32u);
        EXPECT_NE(h, kBlockHandleInvalid);
        EXPECT_EQ(g_live_allocs.load(std::memory_order_relaxed), before + 2);

        u8 wr[kSs];
        u8 rd[kSs];
        std::memset(wr, static_cast<int>(0x30u + iter), sizeof(wr));
        std::memset(rd, 0, sizeof(rd));
        EXPECT_EQ(BlockDeviceWrite(h, 4u, 1u, wr), 0);
        EXPECT_EQ(BlockDeviceRead(h, 4u, 1u, rd), 0);
        EXPECT_EQ(std::memcmp(wr, rd, sizeof(wr)), 0);
        EXPECT_EQ(BlockDeviceDiscard(h, 4u, 1u), 0);
        EXPECT_EQ(BlockDeviceRead(h, 4u, 1u, rd), 0);
        EXPECT_EQ(rd[0], 0u);

        EXPECT_TRUE(BlockDeviceUnregister(h));
        EXPECT_EQ(g_live_allocs.load(std::memory_order_relaxed), before);
        EXPECT_EQ(BlockDeviceRead(h, 4u, 1u, rd), -1);
    }
}

// dual:s16:6+4 concurrency (ASan + TSan): concurrent readers/writers/discarders
// racing BlockDeviceUnregister on a RAM block device must neither UAF nor leak.
void TestRamBlockConcurrentIoAndUnregister()
{
    const long before = g_live_allocs.load(std::memory_order_relaxed);
    for (u32 round = 0u; round < 32u; ++round)
    {
        const u32 h = RamBlockDeviceCreate("ramrace", kSs, 16u);
        EXPECT_NE(h, kBlockHandleInvalid);

        std::atomic<bool> go{false};
        std::atomic<bool> done{false};

        std::thread reader(
            [&]()
            {
                u8 buf[kSs] = {};
                while (!go.load(std::memory_order_acquire))
                {
                }
                for (u32 i = 0u; i < 64u && !done.load(std::memory_order_relaxed); ++i)
                    (void)BlockDeviceRead(h, i % 16u, 1u, buf);
            });
        std::thread writer(
            [&]()
            {
                u8 buf[kSs];
                std::memset(buf, 0xA5, sizeof(buf));
                while (!go.load(std::memory_order_acquire))
                {
                }
                for (u32 i = 0u; i < 64u && !done.load(std::memory_order_relaxed); ++i)
                {
                    if ((i & 1u) == 0u)
                        (void)BlockDeviceWrite(h, i % 16u, 1u, buf);
                    else
                        (void)BlockDeviceDiscard(h, i % 16u, 1u);
                }
            });

        go.store(true, std::memory_order_release);
        EXPECT_TRUE(BlockDeviceUnregister(h));
        done.store(true, std::memory_order_release);
        reader.join();
        writer.join();

        EXPECT_EQ(g_live_allocs.load(std::memory_order_relaxed), before);
    }
}

// gm:s16:03: unregistering a root disk must transitively detach grandchild and
// great-grandchild partition views, including when a descendant occupies a
// lower slot index than its parent partition after slot reuse.
void TestNestedPartitionCascadeUnregister()
{
    FakeDisk root_disk;
    root_disk.media.assign(256u * kSs, 0x11u);
    FakeDisk alien_disk;
    alien_disk.media.assign(256u * kSs, 0xEEu);

    BlockDesc root_desc{};
    root_desc.name = "rootd";
    root_desc.ops = &kFakeOps;
    root_desc.cookie = &root_disk;
    root_desc.sector_size = kSs;
    root_desc.sector_count = 256u;
    root_desc.is_ram_backed = false;

    const u32 root_h = BlockDeviceRegister(root_desc);
    EXPECT_NE(root_h, kBlockHandleInvalid);

    // Create child -> grandchild -> great-grandchild partition chain.
    const u32 p1 = PartitionBlockDeviceCreate("rootdp1", root_h, 16u, 143u);
    EXPECT_NE(p1, kBlockHandleInvalid);
    const u32 p2 = PartitionBlockDeviceCreate("rootdp1p1", p1, 8u, 71u);
    EXPECT_NE(p2, kBlockHandleInvalid);
    const u32 p3 = PartitionBlockDeviceCreate("rootdp1p1p1", p2, 4u, 35u);
    EXPECT_NE(p3, kBlockHandleInvalid);

    u8 buf[kSs] = {};
    EXPECT_EQ(BlockDeviceRead(p3, 0u, 1u, buf), 0);
    EXPECT_EQ(buf[0], 0x11u);

    // Unregister root_h: p1, p2, and p3 must ALL be detached atomically.
    EXPECT_TRUE(BlockDeviceUnregister(root_h));
    EXPECT_FALSE(BlockDeviceIsAlive(root_h));
    EXPECT_FALSE(BlockDeviceIsAlive(p1));
    EXPECT_FALSE(BlockDeviceIsAlive(p2));
    EXPECT_FALSE(BlockDeviceIsAlive(p3));
    EXPECT_EQ(BlockDeviceRead(p2, 0u, 1u, buf), -1);
    EXPECT_EQ(BlockDeviceRead(p3, 0u, 1u, buf), -1);

    // Even if another disk reattaches into p1's former slot, p2/p3 must remain
    // dead and cannot alias alien_disk.
    BlockDesc alien_desc = root_desc;
    alien_desc.name = "alien";
    alien_desc.cookie = &alien_disk;
    const u32 reused = BlockDeviceReattach(p1, alien_desc);
    EXPECT_EQ(reused, p1);
    EXPECT_FALSE(BlockDeviceIsAlive(p2));
    EXPECT_FALSE(BlockDeviceIsAlive(p3));
    EXPECT_EQ(BlockDeviceRead(p2, 0u, 1u, buf), -1);
    EXPECT_EQ(alien_disk.read_calls, 0u);
    EXPECT_TRUE(BlockDeviceUnregister(reused));

    // Reverse slot order: force grandchild into a LOWER slot index than child
    // by reclaiming a detached low slot after creating the child.
    const u32 r2 = BlockDeviceRegister(root_desc);
    EXPECT_NE(r2, kBlockHandleInvalid);
    const u32 low_placeholder = BlockDeviceRegister(alien_desc);
    EXPECT_NE(low_placeholder, kBlockHandleInvalid);
    const u32 child_hi = PartitionBlockDeviceCreate("r2p1", r2, 16u, 143u);
    EXPECT_NE(child_hi, kBlockHandleInvalid);
    EXPECT_TRUE(BlockDeviceUnregister(low_placeholder));
    // Fill remaining high-water slots briefly or verify regardless of index:
    // even if grandchild lands at any index, fixed-point cascade catches it.
    const u32 grandchild = PartitionBlockDeviceCreate("r2p1p1", child_hi, 8u, 71u);
    EXPECT_NE(grandchild, kBlockHandleInvalid);
    EXPECT_TRUE(BlockDeviceUnregister(r2));
    EXPECT_FALSE(BlockDeviceIsAlive(child_hi));
    EXPECT_FALSE(BlockDeviceIsAlive(grandchild));
}

// gm:s16:00 regression: BootNoDiskWrite blocks non-RAM writes/discards and
// reports SupportsDiscard == false, while RAM-backed devices remain usable.
void TestNoDiskWritePolicyAndSupportsDiscard()
{
    FakeDisk disk;
    disk.media.assign(32u * kSs, 0u);
    BlockDesc d{};
    d.name = "phys0";
    d.ops = &kFakeOps;
    d.cookie = &disk;
    d.sector_size = kSs;
    d.sector_count = 32u;
    d.is_ram_backed = false;

    const u32 phys = BlockDeviceRegister(d);
    const u32 ram = RamBlockDeviceCreate("ram0", kSs, 16u);
    EXPECT_NE(phys, kBlockHandleInvalid);
    EXPECT_NE(ram, kBlockHandleInvalid);

    duetos::core::BootSafetyPolicyInit("");
    EXPECT_TRUE(BlockDeviceSupportsDiscard(phys));
    EXPECT_TRUE(BlockDeviceSupportsDiscard(ram));

    duetos::core::BootSafetyPolicyInit("no-disk-write=1");
    u8 sector[kSs] = {};
    EXPECT_FALSE(BlockDeviceSupportsDiscard(phys));
    EXPECT_EQ(BlockDeviceWrite(phys, 0u, 1u, sector), -1);
    EXPECT_EQ(BlockDeviceDiscard(phys, 0u, 1u), -1);
    EXPECT_EQ(disk.write_calls, 0u);
    EXPECT_EQ(disk.discard_calls, 0u);

    EXPECT_TRUE(BlockDeviceSupportsDiscard(ram));
    EXPECT_EQ(BlockDeviceWrite(ram, 0u, 1u, sector), 0);
    EXPECT_EQ(BlockDeviceDiscard(ram, 0u, 1u), 0);

    duetos::core::BootSafetyPolicyInit("");
    EXPECT_TRUE(BlockDeviceUnregister(phys));
    EXPECT_TRUE(BlockDeviceUnregister(ram));
}

} // namespace

int main()
{
    TestRamBlockUnregisterReclaimsMemory();
    TestRamBlockConcurrentIoAndUnregister();
    TestNestedPartitionCascadeUnregister();
    TestNoDiskWritePolicyAndSupportsDiscard();
    return ::duetos_host_test::finish_main("dp_block_ram_cascade");
}
