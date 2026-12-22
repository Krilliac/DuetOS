// SPDX-License-Identifier: MIT
//
// io_uring ring mappings when the address space refuses the unmap. The whole
// production kernel/fs/io_uring.cpp runs over a small model of borrowed page
// tables: a page a kernel write lease covers cannot be unmapped, exactly as
// mm::AddressSpaceUnmapBorrowedRangeExpected behaves. The rule under test: a
// ring frame goes back to the allocator only once no page table names it.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "core/panic.h"
#include "fs/io_uring.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

#include <cstdio>
#include <cstdlib>
#include <map>
#include <memory>
#include <set>
#include <vector>

namespace
{
using namespace duetos;

constexpr u64 kPage = 4096;
constexpr u64 kRingVa = 0x10000000ULL;
constexpr u64 kSqesVa = 0x20000000ULL;

struct World
{
    std::map<u64, std::unique_ptr<u8[]>> live_frames; // phys -> bytes
    std::map<u64, u64> ptes;                          // user page -> phys
    std::set<u64> leased;                             // user pages under a write lease
    u64 next_frame = 0x100000;
    u32 frees = 0;
    u32 frees_while_mapped = 0;
    u32 refused_unmaps = 0;
    int retains = 0;
    int releases = 0;
    u32 ring_slot = 0;
    int exec_cleared_with_ptes = -1; // borrowed pages left when exec dropped the owned ones
    bool exec_killed = false;
    u32 lock_holds = 0;
    core::ProcessLifecycleState lifecycle = core::ProcessLifecycleState::Published;
};
World g_w;

alignas(core::Process) unsigned char g_process_bytes[sizeof(core::Process)]{};
alignas(mm::AddressSpace) unsigned char g_as_bytes[sizeof(mm::AddressSpace)]{};

core::Process* Proc()
{
    return reinterpret_cast<core::Process*>(g_process_bytes);
}
mm::AddressSpace* As()
{
    return reinterpret_cast<mm::AddressSpace*>(g_as_bytes);
}

bool AnyLeased(u64 va, u64 count)
{
    for (u64 i = 0; i < count; ++i)
    {
        if (g_w.leased.count(va + i * kPage) != 0)
        {
            return true;
        }
    }
    return false;
}

bool UnmapModel(u64 va, const mm::PhysAddr* expected, u64 count)
{
    if (AnyLeased(va, count))
    {
        ++g_w.refused_unmaps;
        return false;
    }
    for (u64 i = 0; i < count; ++i)
    {
        const auto it = g_w.ptes.find(va + i * kPage);
        if (it == g_w.ptes.end() || (expected != nullptr && it->second != expected[i]))
        {
            return false;
        }
    }
    for (u64 i = 0; i < count; ++i)
    {
        g_w.ptes.erase(va + i * kPage);
    }
    return true;
}
} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC %s: %s\n", subsystem, message);
    std::abort();
}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
Process* CurrentProcess()
{
    return Proc();
}
void ProcessRetain(Process*)
{
    ++g_w.retains;
}
void ProcessRelease(Process*)
{
    ++g_w.releases;
}
ProcessLifecycleState ProcessLifecycleLoad(const Process*)
{
    return g_w.lifecycle;
}
bool ProcessReserveMmapRange(Process*, u64, u64*)
{
    return false;
}
bool LinuxFdAcquire(Process*, u32, u8, LinuxFdAcquired* out)
{
    out->snapshot.first_cluster = g_w.ring_slot;
    return true;
}
void LinuxFdAcquiredRelease(LinuxFdAcquired*) {}
} // namespace duetos::core

namespace duetos::mm
{
core::Result<PhysAddr> AllocateFrame()
{
    const u64 phys = g_w.next_frame;
    g_w.next_frame += kPage;
    g_w.live_frames[phys] = std::make_unique<u8[]>(kPage);
    return phys;
}
void KFree(void*) {}
void FreeFrame(PhysAddr frame)
{
    ++g_w.frees;
    for (const auto& pte : g_w.ptes)
    {
        if (pte.second == frame)
        {
            ++g_w.frees_while_mapped;
        }
    }
    EXPECT_EQ(g_w.live_frames.erase(frame), std::size_t{1}); // never twice
}
void* PhysToVirt(PhysAddr phys)
{
    return g_w.live_frames.at(phys).get();
}
u64 AddressSpaceProbePteRaw(const AddressSpace*, u64 virt)
{
    const auto it = g_w.ptes.find(virt);
    return it == g_w.ptes.end() ? 0 : (it->second | kPagePresent);
}
bool AddressSpaceMapBorrowedRange(AddressSpace*, u64 virt, const PhysAddr* frames, u64 count, u64)
{
    for (u64 i = 0; i < count; ++i)
    {
        g_w.ptes[virt + i * kPage] = frames[i];
    }
    return true;
}
bool AddressSpaceUnmapBorrowedRangeExpected(AddressSpace*, u64 virt, const PhysAddr* expected_frames, u64 count)
{
    return UnmapModel(virt, expected_frames, count);
}
bool AddressSpaceUnmapBorrowedPage(AddressSpace*, u64 virt)
{
    return UnmapModel(virt, nullptr, 1);
}
void AddressSpaceClearUserMappings(AddressSpace*)
{
    g_w.exec_cleared_with_ptes = static_cast<int>(g_w.ptes.size());
}
bool CopyFromUser(void*, const void*, u64)
{
    return false;
}
bool CopyToUser(void*, const void*, u64)
{
    return false;
}
} // namespace duetos::mm

namespace duetos::sched
{
u64 SchedNowTicks()
{
    return 0;
}
void SchedYield() {}
void SchedRequestCurrentExit(KillReason, u32)
{
    g_w.exec_killed = true;
}
u64 WaitQueueWakeAll(WaitQueue*)
{
    return 0;
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64*, u64, u64)
{
    return WaitQueueBlockResult{};
}
} // namespace duetos::sched

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    ++g_w.lock_holds;
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace
{
using fs::kIoUringErrBusy;

struct Ring
{
    u32 ring_pages = 0;
    u32 sqe_pages = 0;
};

// One ring, both of its areas mapped, the descriptor still open.
Ring MapRing()
{
    g_w = World{};
    Proc()->pid = 42;
    Proc()->as = As();
    fs::IoUringParams params{};
    EXPECT_EQ(fs::IoUringCreateRing(Proc(), 64, &params, &g_w.ring_slot), 0);
    Ring r{};
    r.ring_pages = fs::IoUringRingPageCount(params.cq_entries);
    r.sqe_pages = fs::IoUringSqePageCount(params.sq_entries);
    constexpr u64 kSharedFixed = 0x11;
    constexpr u64 kReadWrite = 0x3;
    EXPECT_EQ(
        fs::IoUringTryMmap(Proc(), kRingVa, r.ring_pages * kPage, kReadWrite, kSharedFixed, 3, fs::kIoUringOffSqRing),
        static_cast<i64>(kRingVa));
    EXPECT_EQ(
        fs::IoUringTryMmap(Proc(), kSqesVa, r.sqe_pages * kPage, kReadWrite, kSharedFixed, 3, fs::kIoUringOffSqes),
        static_cast<i64>(kSqesVa));
    EXPECT_EQ(g_w.ptes.size(), std::size_t{r.ring_pages + r.sqe_pages});
    return r;
}

// Leaves the pool and the map table empty for the next scenario.
void ExpectAllGone(const Ring& r)
{
    EXPECT_EQ(g_w.ptes.size(), std::size_t{0});
    EXPECT_EQ(g_w.live_frames.size(), std::size_t{0});
    EXPECT_EQ(g_w.frees, r.ring_pages + r.sqe_pages);
    EXPECT_EQ(g_w.frees_while_mapped, 0u);
    EXPECT_EQ(g_w.retains, g_w.releases);
}

void TestPlainUnmap()
{
    const Ring r = MapRing();
    fs::IoUringCloseFd(g_w.ring_slot);
    EXPECT_EQ(g_w.frees, 0u);
    EXPECT_EQ(static_cast<i64>(fs::IoUringUnmapRange(Proc(), kSqesVa, r.sqe_pages * kPage)), i64{r.sqe_pages});
    EXPECT_EQ(g_w.frees, 0u); // the ring area still pins every frame
    EXPECT_EQ(static_cast<i64>(fs::IoUringUnmapRange(Proc(), kRingVa, r.ring_pages * kPage)), i64{r.ring_pages});
    ExpectAllGone(r);
}

void TestRefusedUnmapKeepsTheMapping(bool close_first)
{
    const Ring r = MapRing();
    if (close_first)
    {
        fs::IoUringCloseFd(g_w.ring_slot);
    }
    EXPECT_EQ(static_cast<i64>(fs::IoUringUnmapRange(Proc(), kSqesVa, r.sqe_pages * kPage)), i64{r.sqe_pages});

    g_w.leased.insert(kRingVa);
    const std::size_t mapped = g_w.ptes.size();
    EXPECT_EQ(static_cast<i64>(fs::IoUringUnmapRange(Proc(), kRingVa, r.ring_pages * kPage)), i64{kIoUringErrBusy});
    if (!close_first)
    {
        fs::IoUringCloseFd(g_w.ring_slot);
    }
    EXPECT_TRUE(g_w.refused_unmaps > 0);
    EXPECT_EQ(g_w.frees, 0u);
    EXPECT_EQ(g_w.frees_while_mapped, 0u);
    EXPECT_EQ(g_w.ptes.size(), mapped); // all or nothing: no page of the area is gone
    EXPECT_EQ(g_w.releases, g_w.retains - 1);

    // The lease ends; the same munmap now works and frees every frame once.
    g_w.leased.clear();
    EXPECT_EQ(static_cast<i64>(fs::IoUringUnmapRange(Proc(), kRingVa, r.ring_pages * kPage)), i64{r.ring_pages});
    ExpectAllGone(r);
}

void TestRefusedDetachWaitsForTheAddressSpace()
{
    const Ring r = MapRing();
    fs::IoUringCloseFd(g_w.ring_slot);
    g_w.leased.insert(kSqesVa);
    fs::IoUringDetachProcess(Proc()->pid);
    EXPECT_EQ(g_w.frees, 0u);
    EXPECT_EQ(g_w.frees_while_mapped, 0u);

    // The page tables go away with the process; the next ring call reaps.
    g_w.leased.clear();
    g_w.ptes.clear();
    g_w.lifecycle = core::ProcessLifecycleState::Exited;
    EXPECT_EQ(static_cast<i64>(fs::IoUringUnmapRange(Proc(), kSqesVa, kPage)), i64{0});
    ExpectAllGone(r);
}

// The part of execve that takes the old image apart, compiled from
// DoLinuxExecve. It starts after the point of no return, descriptors closed.
bool MemfdTeardownProcessMappings(core::Process*)
{
    return true;
}
struct FakeVmTransaction
{
    void Unlock() {}
};
i64 ExecDropsOldImage(core::Process* caller, bool* committed_out)
{
    FakeVmTransaction vm_transaction;
    u8* interp_buf = nullptr;
    u8* img_buf = nullptr;
#include "iru_exec_drop_old_image.inc"
    (void)old_exec_pages; // only the memory accounting that follows needs it
    return 0;
}

void TestExecDropsRingMappings()
{
    const Ring r = MapRing();
    fs::IoUringCloseFd(g_w.ring_slot); // ring descriptors are always close-on-exec
    bool committed = false;
    EXPECT_EQ(ExecDropsOldImage(Proc(), &committed), 0);
    EXPECT_FALSE(g_w.exec_killed);
    EXPECT_EQ(g_w.exec_cleared_with_ptes, 0); // the new image starts without the ring
    ExpectAllGone(r);
}

void TestExecEndsTheProcessWhenARingStays()
{
    const Ring r = MapRing();
    fs::IoUringCloseFd(g_w.ring_slot);
    g_w.leased.insert(kRingVa);
    bool committed = false;
    EXPECT_EQ(ExecDropsOldImage(Proc(), &committed), 0);
    EXPECT_TRUE(g_w.exec_killed);
    EXPECT_TRUE(committed);
    EXPECT_EQ(g_w.exec_cleared_with_ptes, -1);
    EXPECT_EQ(g_w.frees_while_mapped, 0u);
    g_w.leased.clear();
    fs::IoUringDetachProcess(Proc()->pid);
    ExpectAllGone(r);
}

// The same part of the native SYS_EXECVE, which any ABI can call.
void NativeExecDropsOldImage(core::Process* caller, arch::TrapFrame* frame)
{
    [[maybe_unused]] FakeVmTransaction vm_transaction;
    [[maybe_unused]] u8* buf = nullptr;
    frame->rax = 0;
#include "iru_native_exec_drop_old_image.inc"
}

void TestNativeExecDropsRingMappings()
{
    const Ring r = MapRing();
    fs::IoUringCloseFd(g_w.ring_slot);
    arch::TrapFrame frame{};
    NativeExecDropsOldImage(Proc(), &frame);
    EXPECT_FALSE(g_w.exec_killed);
    EXPECT_EQ(g_w.exec_cleared_with_ptes, 0);
    ExpectAllGone(r);
    fs::IoUringDetachProcess(Proc()->pid); // leaves nothing for the next scenario either way
}

void TestNativeExecEndsTheProcessWhenARingStays()
{
    const Ring r = MapRing();
    fs::IoUringCloseFd(g_w.ring_slot);
    g_w.leased.insert(kRingVa);
    arch::TrapFrame frame{};
    NativeExecDropsOldImage(Proc(), &frame);
    EXPECT_TRUE(g_w.exec_killed);
    EXPECT_EQ(g_w.exec_cleared_with_ptes, -1);
    EXPECT_EQ(g_w.frees_while_mapped, 0u);
    g_w.leased.clear();
    fs::IoUringDetachProcess(Proc()->pid);
    ExpectAllGone(r);
}

// Every munmap and every exit pass here, most of them without any ring.
void TestNoRingCostsOneScan()
{
    g_w = World{};
    EXPECT_EQ(static_cast<i64>(fs::IoUringUnmapRange(Proc(), kRingVa, kPage)), i64{0});
    EXPECT_TRUE(g_w.lock_holds <= 2); // exited owners, then the caller's rows
    g_w.lock_holds = 0;
    fs::IoUringDetachProcess(Proc()->pid);
    EXPECT_TRUE(g_w.lock_holds <= 2); // the maps, then the rings
}
} // namespace

int main()
{
    TestPlainUnmap();
    TestRefusedUnmapKeepsTheMapping(/*close_first=*/true);
    TestRefusedUnmapKeepsTheMapping(/*close_first=*/false);
    TestRefusedDetachWaitsForTheAddressSpace();
    TestExecDropsRingMappings();
    TestExecEndsTheProcessWhenARingStays();
    TestNativeExecDropsRingMappings();
    TestNativeExecEndsTheProcessWhenARingStays();
    TestNoRingCostsOneScan();
    return duetos_host_test::finish_main("test_iouring_refused_unmap");
}
