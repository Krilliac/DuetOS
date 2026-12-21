// SPDX-License-Identifier: MIT
//
// Hosted regression test for gap-error-path-resource-leaks:block-cookie-leak
// (lane L15). PartitionBlockDeviceCreate used to KMalloc a PartitionBlock
// cookie and return BlockDeviceRegister(desc) directly: a full registry
// leaked the struct, and BlockDeviceUnregister (of the view or its parent)
// never freed it either. The cookie is now a value-encoded
// (parent handle, parent generation, first_lba) triple, so no path
// allocates and nothing can leak; a view whose parent re-attached refuses
// I/O instead of addressing the new disk.
//
// Real kernel/drivers/storage/block.cpp with a counting KMalloc/KFree shim,
// plus the PartitionCookieEncode/Decode contract.

#include "host_test_helper.h"

#include "core/panic.h"
#include "drivers/storage/block.h"
#include "fs/installer.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "sync/spinlock.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace
{
long g_live_allocs = 0; // KMalloc minus KFree
} // namespace

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    if (bytes == 0)
        return nullptr;
    void* p = std::malloc(static_cast<std::size_t>(bytes));
    if (p != nullptr)
        ++g_live_allocs;
    return p;
}
void KFree(void* ptr)
{
    if (ptr != nullptr)
        --g_live_allocs;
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
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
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

namespace duetos::fs::installer
{
namespace storage = drivers::storage;
#include "l15_installer_plan_layout.inc"
} // namespace duetos::fs::installer

namespace
{
using namespace duetos;
using namespace duetos::drivers::storage;

constexpr u32 kSs = 512u;
constexpr u64 kDiskSectors = 256u;

struct FakeDisk
{
    std::vector<u8> media;
    u64 read_calls = 0;
    u64 write_calls = 0;
    u64 flush_calls = 0;
    u64 discard_calls = 0;
};

i32 FakeRead(void* c, u64 lba, u32 count, void* buf)
{
    auto* d = static_cast<FakeDisk*>(c);
    ++d->read_calls;
    std::memcpy(buf, d->media.data() + lba * kSs, static_cast<std::size_t>(count) * kSs);
    return 0;
}
i32 FakeWrite(void* c, u64 lba, u32 count, const void* buf)
{
    auto* d = static_cast<FakeDisk*>(c);
    ++d->write_calls;
    std::memcpy(d->media.data() + lba * kSs, buf, static_cast<std::size_t>(count) * kSs);
    return 0;
}
i32 FakeFlush(void* c)
{
    auto* d = static_cast<FakeDisk*>(c);
    ++d->flush_calls;
    return 0;
}
i32 FakeDiscard(void* c, u64, u32)
{
    auto* d = static_cast<FakeDisk*>(c);
    ++d->discard_calls;
    return 0;
}
const BlockOps kFakeOps = {&FakeRead, &FakeWrite, &FakeFlush, &FakeDiscard};

FakeDisk g_disk;

BlockDesc MakeDescFor(const char* name, FakeDisk* disk)
{
    BlockDesc d{};
    d.name = name;
    d.ops = &kFakeOps;
    d.cookie = disk;
    d.sector_size = kSs;
    d.sector_count = kDiskSectors;
    d.is_ram_backed = true; // host buffers are not in the direct map: no bounce
    return d;
}

BlockDesc MakeDesc(const char* name)
{
    return MakeDescFor(name, &g_disk);
}

// A full registry must not leak the partition cookie.
void TestFullRegistryLeaksNothing(u32 parent)
{
    std::vector<u32> fillers;
    for (;;)
    {
        const u32 h = BlockDeviceRegister(MakeDesc("filler"));
        if (h == kBlockHandleInvalid)
            break;
        fillers.push_back(h);
    }
    EXPECT_EQ(BlockDeviceAliveCount(), static_cast<u32>(kBlockMaxDevices));

    const long before = g_live_allocs;
    EXPECT_EQ(PartitionBlockDeviceCreate("leakp1", parent, 8, 15), kBlockHandleInvalid);
    EXPECT_EQ(g_live_allocs, before);

    for (const u32 h : fillers)
        EXPECT_TRUE(BlockDeviceUnregister(h));
}

// Create a view, unregister it (and, separately, the parent of another
// view): the allocation balance returns to where it started.
void TestUnregisterLeaksNothing(u32 parent)
{
    const long before = g_live_allocs;
    const u32 v = PartitionBlockDeviceCreate("leakp2", parent, 16, 31);
    EXPECT_NE(v, kBlockHandleInvalid);
    EXPECT_TRUE(BlockDeviceUnregister(v));
    EXPECT_EQ(g_live_allocs, before);
}

// LBA translation and bounds through the view still work.
void TestViewRoutesToParent(u32 parent)
{
    const u32 v = PartitionBlockDeviceCreate("routep", parent, 8, 15);
    EXPECT_NE(v, kBlockHandleInvalid);
    u32 p = kBlockHandleInvalid;
    u64 first = 0;
    EXPECT_TRUE(BlockDevicePartitionOf(v, &p, &first));
    EXPECT_EQ(p, parent);
    EXPECT_EQ(first, 8u);

    std::vector<u8> out(kSs, 0x5Au);
    std::vector<u8> in(kSs, 0u);
    EXPECT_EQ(BlockDeviceWrite(v, 0, 1, out.data()), 0);
    EXPECT_EQ(BlockDeviceRead(parent, 8, 1, in.data()), 0);
    EXPECT_TRUE(std::memcmp(in.data(), out.data(), kSs) == 0);
    EXPECT_EQ(BlockDeviceWrite(v, 8, 1, out.data()), -1); // past the view's end
    EXPECT_TRUE(BlockDeviceUnregister(v));
}

constexpr bool CompileTimeRoundTrip()
{
    u64 token = 0;
    if (!PartitionCookieEncode(5u, 0x12345u, 123456u, &token))
        return false;
    const PartitionCookieFields f = PartitionCookieDecode(token);
    return f.parent_handle == 5u && f.parent_gen16 == 0x2345u && f.first_lba == 123456u && (token & 1u) == 1u;
}
static_assert(CompileTimeRoundTrip(), "partition cookie must round-trip at compile time");

void TestCookieEncoding()
{
    u64 token = 0;
    EXPECT_TRUE(PartitionCookieEncode(3u, 7u, 2048u, &token));
    EXPECT_EQ(token & 1u, 1u);
    const PartitionCookieFields f = PartitionCookieDecode(token);
    EXPECT_EQ(f.parent_handle, 3u);
    EXPECT_EQ(f.parent_gen16, 7u);
    EXPECT_EQ(f.first_lba, 2048u);
    EXPECT_TRUE(PartitionCookieGenMatches(f, 7u));
    EXPECT_TRUE(PartitionCookieGenMatches(f, 0x10007u)); // only the low 16 bits compare
    EXPECT_FALSE(PartitionCookieGenMatches(f, 8u));

    u64 zero_token = 0;
    EXPECT_TRUE(PartitionCookieEncode(0u, 0u, 0u, &zero_token));
    EXPECT_NE(zero_token, 0u);

    const u32 max_handle = static_cast<u32>(kBlockMaxDevices) - 1u;
    EXPECT_TRUE(PartitionCookieEncode(max_handle, 0xFFFFu, kPartitionCookieMaxFirstLba, &token));
    const PartitionCookieFields g = PartitionCookieDecode(token);
    EXPECT_EQ(g.parent_handle, max_handle);
    EXPECT_EQ(g.parent_gen16, 0xFFFFu);
    EXPECT_EQ(g.first_lba, kPartitionCookieMaxFirstLba);

    u64 untouched = 0xABCDu;
    EXPECT_FALSE(PartitionCookieEncode(static_cast<u32>(kBlockMaxDevices), 0u, 0u, &untouched));
    EXPECT_FALSE(PartitionCookieEncode(0u, 0u, kPartitionCookieMaxFirstLba + 1u, &untouched));
    EXPECT_EQ(untouched, 0xABCDu);
    EXPECT_FALSE(PartitionCookieEncode(0u, 0u, 0u, nullptr));
}

// A view whose parent re-attached on the same slot (generation moved) is
// dropped by the unregister cascade, and dispatching the real partition ops with
// a stale cookie (simulating an in-flight I/O past the view's snapshot) refuses
// I/O atomically under g_slots_lock with zero I/O reaching the replacement disk.
// Generation-checked block APIs also fail closed on stale/zero generations.
void TestStaleViewRefusesIo()
{
    FakeDisk disk1;
    FakeDisk disk2;
    disk1.media.assign(static_cast<std::size_t>(kDiskSectors * kSs), 0x11u);
    disk2.media.assign(static_cast<std::size_t>(kDiskSectors * kSs), 0x22u);

    const BlockDesc pd1 = MakeDescFor("parent3", &disk1);
    const BlockDesc pd2 = MakeDescFor("parent3_rep", &disk2);
    const u32 parent = BlockDeviceRegister(pd1);
    EXPECT_NE(parent, kBlockHandleInvalid);
    const u32 gen1 = BlockDeviceGeneration(parent);
    EXPECT_NE(gen1, 0u);

    // Zero or mismatched expected generation must fail closed and zero out_child_generation.
    u32 child_gen = 0xDEADBEEFu;
    EXPECT_EQ(PartitionBlockDeviceCreateForGeneration("bad0", parent, 0u, 8, 15, &child_gen), kBlockHandleInvalid);
    EXPECT_EQ(child_gen, 0u);
    child_gen = 0xDEADBEEFu;
    EXPECT_EQ(PartitionBlockDeviceCreateForGeneration("bad1", parent, gen1 + 1u, 8, 15, &child_gen),
              kBlockHandleInvalid);
    EXPECT_EQ(child_gen, 0u);
    std::vector<u8> buf(kSs, 0xAAu);
    EXPECT_EQ(BlockDeviceReadForGeneration(parent, 0u, 0, 1, buf.data()), -1);
    EXPECT_EQ(BlockDeviceWriteForGeneration(parent, 0u, 0, 1, buf.data()), -1);
    EXPECT_EQ(BlockDeviceFlushForGeneration(parent, 0u), -1);
    EXPECT_EQ(BlockDeviceDiscardForGeneration(parent, 0u, 0, 1), -1);
    EXPECT_FALSE(BlockOwnedRegionAddForGeneration(parent, 0u, 0, 8, "bad0"));
    EXPECT_FALSE(BlockOwnedRegionAddForGeneration(parent, gen1 + 1u, 0, 8, "bad1"));

    const u32 v = PartitionBlockDeviceCreateForGeneration("stalep", parent, gen1, 8, 15, &child_gen);
    EXPECT_NE(v, kBlockHandleInvalid);
    EXPECT_NE(child_gen, 0u);
    EXPECT_EQ(child_gen, BlockDeviceGeneration(v));
    EXPECT_FALSE(BlockDeviceUnregisterForGeneration(v, 0u));
    EXPECT_FALSE(BlockDeviceUnregisterForGeneration(v, child_gen + 1u));
    EXPECT_TRUE(BlockDeviceIsAlive(v));
    u32 p = 0;
    u64 first = 0;
    EXPECT_TRUE(BlockDevicePartitionOf(v, &p, &first));
    EXPECT_EQ(p, parent);
    EXPECT_EQ(first, 8u);

    u64 stale_token = 0;
    EXPECT_TRUE(PartitionCookieEncode(parent, gen1, first, &stale_token));
    void* stale_cookie = reinterpret_cast<void*>(static_cast<uptr>(stale_token));
    const BlockOps* pops = BlockTestPartitionOps();
    EXPECT_TRUE(pops != nullptr && pops->read != nullptr && pops->write != nullptr && pops->flush != nullptr &&
                pops->discard != nullptr);

    // Sanity: while gen1 is live, the encoded cookie and *ForGeneration APIs reach disk1.
    EXPECT_EQ(pops->read(stale_cookie, 0, 1, buf.data()), 0);
    EXPECT_EQ(buf[0], 0x11u);
    EXPECT_EQ(disk1.read_calls, 1u);
    EXPECT_EQ(BlockDeviceWriteForGeneration(parent, gen1, 0, 1, buf.data()), 0);
    EXPECT_EQ(disk1.write_calls, 1u);
    EXPECT_EQ(BlockDeviceFlushForGeneration(parent, gen1), 0);
    EXPECT_EQ(disk1.flush_calls, 1u);
    EXPECT_EQ(BlockDeviceDiscardForGeneration(parent, gen1, 0, 1), 0);
    EXPECT_EQ(disk1.discard_calls, 1u);
    // Overflow in parent LBA translation (`first_lba + lba`) must fail closed with 0 I/O.
    const u64 reads_before_ovf = disk1.read_calls;
    EXPECT_EQ(pops->read(stale_cookie, ~0ULL, 1, buf.data()), -1);
    EXPECT_EQ(pops->write(stale_cookie, ~0ULL, 1, buf.data()), -1);
    EXPECT_EQ(pops->discard(stale_cookie, ~0ULL, 1), -1);
    EXPECT_EQ(disk1.read_calls, reads_before_ovf);

    // Unplug disk1 and reattach disk2 behind the same parent handle.
    EXPECT_TRUE(BlockDeviceUnregister(parent));
    EXPECT_EQ(BlockDeviceReattach(parent, pd2), parent);
    EXPECT_FALSE(BlockDeviceIsAlive(v));
    EXPECT_NE(BlockDeviceGeneration(parent), gen1);
    EXPECT_FALSE(PartitionCookieGenMatches(PartitionCookieDecode(stale_token), BlockDeviceGeneration(parent)));

    // Direct dispatch through the real partition ops with the stale cookie AND
    // every generation-pinned API at gen1 must fail closed with ZERO I/O on disk2.
    EXPECT_EQ(pops->read(stale_cookie, 0, 1, buf.data()), -1);
    EXPECT_EQ(pops->write(stale_cookie, 0, 1, buf.data()), -1);
    EXPECT_EQ(pops->flush(stale_cookie), -1);
    EXPECT_EQ(pops->discard(stale_cookie, 0, 1), -1);
    EXPECT_EQ(BlockDeviceReadForGeneration(parent, gen1, 0, 1, buf.data()), -1);
    EXPECT_EQ(BlockDeviceWriteForGeneration(parent, gen1, 0, 1, buf.data()), -1);
    EXPECT_EQ(BlockDeviceFlushForGeneration(parent, gen1), -1);
    EXPECT_EQ(BlockDeviceDiscardForGeneration(parent, gen1, 0, 1), -1);
    EXPECT_EQ(PartitionBlockDeviceCreateForGeneration("stale2", parent, gen1, 0, 7), kBlockHandleInvalid);
    EXPECT_FALSE(BlockOwnedRegionAddForGeneration(parent, gen1, 0, 8, "stale-own"));
    EXPECT_EQ(disk2.read_calls, 0u);
    EXPECT_EQ(disk2.write_calls, 0u);
    EXPECT_EQ(disk2.flush_calls, 0u);
    EXPECT_EQ(disk2.discard_calls, 0u);
    EXPECT_FALSE(DiskRegionIsOwned(parent, 0, 8));

    EXPECT_TRUE(BlockDeviceUnregister(parent));
}

// L15 r3 (B6): BlockDeviceUnregisterForGeneration must never unregister a
// recycled slot whose generation has moved past the caller's captured child
// generation.
void TestUnregisterForGenerationRejectsRecycledChild()
{
    FakeDisk disk_a;
    FakeDisk disk_b;
    disk_a.media.assign(static_cast<std::size_t>(kDiskSectors * kSs), 0x33u);
    disk_b.media.assign(static_cast<std::size_t>(kDiskSectors * kSs), 0x44u);

    const u32 parent = BlockDeviceRegister(MakeDescFor("gen_parent", &disk_a));
    EXPECT_NE(parent, kBlockHandleInvalid);
    const u32 parent_gen = BlockDeviceGeneration(parent);

    u32 child_gen1 = 0u;
    const u32 child = PartitionBlockDeviceCreateForGeneration("gen_child", parent, parent_gen, 8, 15, &child_gen1);
    EXPECT_NE(child, kBlockHandleInvalid);
    EXPECT_NE(child_gen1, 0u);
    EXPECT_EQ(child_gen1, BlockDeviceGeneration(child));

    // Unregister the child cleanly at its captured generation, then recycle
    // that exact handle via BlockDeviceReattach with an unrelated disk.
    EXPECT_TRUE(BlockDeviceUnregisterForGeneration(child, child_gen1));
    EXPECT_FALSE(BlockDeviceIsAlive(child));
    EXPECT_EQ(BlockDeviceReattach(child, MakeDescFor("recycled_disk", &disk_b)), child);
    const u32 child_gen2 = BlockDeviceGeneration(child);
    EXPECT_NE(child_gen2, child_gen1);

    // Late rollback using the stale generation must NOT unregister the
    // replacement disk; using the live generation succeeds.
    EXPECT_FALSE(BlockDeviceUnregisterForGeneration(child, child_gen1));
    EXPECT_TRUE(BlockDeviceIsAlive(child));
    EXPECT_TRUE(BlockDeviceUnregisterForGeneration(child, child_gen2));
    EXPECT_FALSE(BlockDeviceIsAlive(child));
    EXPECT_TRUE(BlockDeviceUnregisterForGeneration(parent, parent_gen));
}

// Unregistering the parent kills its views (existing cascade), and the
// partition view never leaks across the parent detach.
void TestParentDetachLeaksNothing()
{
    const BlockDesc pd = MakeDesc("parent2");
    const u32 parent = BlockDeviceRegister(pd);
    EXPECT_NE(parent, kBlockHandleInvalid);
    const long before = g_live_allocs;
    const u32 v = PartitionBlockDeviceCreate("leakp3", parent, 0, 7);
    EXPECT_NE(v, kBlockHandleInvalid);
    EXPECT_TRUE(BlockDeviceUnregister(parent));
    EXPECT_FALSE(BlockDeviceIsAlive(v));
    EXPECT_EQ(g_live_allocs, before);
}

// L15 (#33 IMPORTANT #4): installer::PlanLayout must reject any oversized disk
// whose crash-dump partition first_lba exceeds kPartitionCookieMaxFirstLba
// BEFORE any disk write can begin.
void TestInstallerPlanLayoutCookieCeiling()
{
    using namespace duetos::fs::installer;
    Report r{};
    const u64 max_ok_sectors = kPartitionCookieMaxFirstLba + kCrashDumpSectors + 33ULL;
    EXPECT_TRUE(PlanLayout(max_ok_sectors, &r) == Status::Ok);
    EXPECT_EQ(r.crashdump_first_lba, kPartitionCookieMaxFirstLba);
    EXPECT_TRUE(PlanLayout(max_ok_sectors + 1ULL, &r) == Status::PartitionRegisterFailed);
}
} // namespace

int main()
{
    g_disk.media.assign(static_cast<std::size_t>(kDiskSectors * kSs), 0u);
    BlockLayerInit();
    const u32 parent = BlockDeviceRegister(MakeDesc("parent0"));
    EXPECT_NE(parent, kBlockHandleInvalid);

    TestFullRegistryLeaksNothing(parent);
    TestUnregisterLeaksNothing(parent);
    TestViewRoutesToParent(parent);
    TestParentDetachLeaksNothing();
    TestCookieEncoding();
    TestStaleViewRefusesIo();
    TestUnregisterForGenerationRejectsRecycledChild();
    TestInstallerPlanLayoutCookieCeiling();
    return ::duetos_host_test::finish_main("block_partition_cookie");
}
