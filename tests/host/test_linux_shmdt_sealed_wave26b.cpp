// SPDX-License-Identifier: MIT
//
// Hosted regression test for failure-ledger row FL-21 (wave 26b):
// shmdt(2) unmaps the attachment, so a range sealed with mseal(2) must refuse
// it (-EPERM) exactly as munmap does, and the refusal must leave the attach
// ledger row, the segment reference and the page tables untouched.
//
// kernel/subsystems/linux/sysv_ipc.cpp is #included into this TU (DoShmdt and
// its file-local ledger/segment state are production code). Define
// FL21_SYSV_SRC to point the include at a different copy of the file (used to
// prove the test fails against a mutated copy). The seal query is backed by
// the production LinuxMsealTable / LinuxMsealRecordRange / LinuxMsealRangeOverlaps;
// the address-space unmap, scheduler wait queues and frame allocator are
// recording fakes.

#include "host_test_helper.h"

#include "arch/x86_64/cpu.h"
#include "debug/probes.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/linux/signal_deliver.h"
#include "subsystems/linux/syscall_internal.h"
#include "sync/spinlock.h"

#include <cstdlib>
#include <cstring>

namespace
{
duetos::core::Process g_proc_storage;
duetos::mm::AddressSpace g_as_storage;
duetos::core::Process* g_current = nullptr;
int g_unmap_calls = 0;
duetos::u64 g_unmap_base = 0;
duetos::u64 g_unmap_count = 0;
bool g_unmap_result = true;
int g_free_frame_calls = 0;
} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::core
{
void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC %s: %s\n", subsystem, message);
    std::abort();
}
} // namespace duetos::core

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

// sysv_ipc.cpp's scope self-test reports failures through KBP_PROBE_V.
namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::sched
{
void SchedYield() {}
u64 SchedNowTicks()
{
    return 0;
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedCancellable(WaitQueue*, const u64*, u64)
{
    return WaitQueueBlockResult::Woken;
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64*, u64, u64)
{
    return WaitQueueBlockResult::Woken;
}
u64 WaitQueueWakeAll(WaitQueue*)
{
    return 0;
}
} // namespace duetos::sched

namespace duetos::subsystems::linux::internal
{
u64 NowNs()
{
    return 5ULL * 1'000'000'000ULL;
}
} // namespace duetos::subsystems::linux::internal

namespace duetos::core
{
Process* CurrentProcess()
{
    return g_current;
}
bool ProcessHasCap(const Process*, Cap)
{
    return true;
}
// sysv_ipc.cpp counts Hidden cross-scope probes (LinuxIpcNoteHidden).
u64 RecordSandboxDenial(Cap)
{
    return 0;
}
ScopedProcessVmTransaction::ScopedProcessVmTransaction(Process*) {}
ScopedProcessVmTransaction::~ScopedProcessVmTransaction() {}
} // namespace duetos::core

namespace duetos::mm
{
bool AddressSpaceUnmapBorrowedRangeExpected(AddressSpace*, u64 virt, const PhysAddr*, u64 count)
{
    ++g_unmap_calls;
    g_unmap_base = virt;
    g_unmap_count = count;
    return g_unmap_result;
}
bool AddressSpaceMapBorrowedRange(AddressSpace*, u64, const PhysAddr*, u64, u64)
{
    return false;
}
core::Result<PhysAddr> AllocateFrame()
{
    return core::Err{core::ErrorCode::OutOfMemory};
}
core::Result<PhysAddr> AllocateUserFrame()
{
    return AllocateFrame();
}
void* PhysToVirt(PhysAddr)
{
    return nullptr;
}
void* KMalloc(u64 n)
{
    return std::malloc(n);
}
bool CopyFromUser(void*, const void*, u64)
{
    return false;
}
bool CopyToUser(void*, const void*, u64)
{
    return false;
}
void FreeFrame(PhysAddr)
{
    ++g_free_frame_calls;
}
void KFree(void* p)
{
    std::free(p);
}
} // namespace duetos::mm

#ifndef FL21_SYSV_SRC
#define FL21_SYSV_SRC "subsystems/linux/sysv_ipc.cpp"
#endif

// Seal table + query used by the included file. The production
// LinuxIsRangeSealed lives in extra_syscalls.cpp (not linked here).
namespace duetos::subsystems::linux::internal
{
namespace
{
LinuxMsealTable g_test_seals{};
} // namespace
bool LinuxIsRangeSealed(u64 pid, u64 addr, u64 len)
{
    if (pid == 0 || len == 0)
        return false;
    return LinuxMsealRangeOverlaps(&g_test_seals, pid, addr, len);
}
} // namespace duetos::subsystems::linux::internal

#include FL21_SYSV_SRC

namespace duetos::subsystems::linux::internal
{
// Test hooks into the file-local SHM pool / seal table.
constexpr u64 kTestPid = 42;
constexpr u64 kTestBase = 0x7000'0000'0000ULL;
constexpr u32 kTestPages = 4;
constexpr u64 kTestGeneration = 1;

u32 TestPublishAttachment(u32 slot, u32* out_shmid)
{
    ShmSegment& seg = g_shm_pool[slot];
    seg = {};
    seg.in_use = true;
    seg.refcount = 2; // allocation reference + this attach
    seg.incarnation = kTestGeneration;
    seg.page_count = kTestPages;
    seg.size_bytes = static_cast<u64>(kTestPages) * kPage;
    seg.frames = static_cast<mm::PhysAddr*>(std::calloc(kTestPages, sizeof(mm::PhysAddr)));
    const u32 shmid = SysvIpcEncodeId(SysvIpcIdFamily::SharedMemory, slot, kTestGeneration);
    ShmAttachReservation res{};
    if (!ShmAttachReserve(&g_proc_storage, &res) ||
        !ShmAttachPublish(&g_proc_storage, res, shmid, kTestBase, kTestPages))
        std::abort();
    *out_shmid = shmid;
    return res.slot;
}
u32 TestRefcount(u32 slot)
{
    return g_shm_pool[slot].refcount;
}
core::Process::LinuxShmAttach TestAttachRow(u32 ledger_slot)
{
    return g_proc_storage.linux_shm_attaches[ledger_slot];
}
void TestSealRange(u64 pid, u64 start, u64 len)
{
    if (LinuxMsealRecordRange(&g_test_seals, pid, start, len) != 0)
        std::abort();
}
void TestReset()
{
    std::memset(&g_test_seals, 0, sizeof(g_test_seals));
    for (u32 i = 0; i < kShmPoolCap; ++i)
    {
        std::free(g_shm_pool[i].frames);
        g_shm_pool[i] = {};
    }
    std::memset(static_cast<void*>(&g_proc_storage), 0, sizeof(g_proc_storage));
    g_proc_storage.pid = kTestPid;
    g_proc_storage.as = &g_as_storage;
    g_current = &g_proc_storage;
    g_unmap_calls = 0;
    g_unmap_base = 0;
    g_unmap_count = 0;
    g_unmap_result = true;
    g_free_frame_calls = 0;
}
} // namespace duetos::subsystems::linux::internal

namespace
{
using namespace duetos;
using namespace duetos::subsystems::linux::internal;

void TestSealedShmdtRefused()
{
    TestReset();
    u32 shmid = 0;
    const u32 ledger = TestPublishAttachment(0, &shmid);
    TestSealRange(kTestPid, kTestBase, static_cast<u64>(kTestPages) * kPage);

    EXPECT_EQ(DoShmdt(kTestBase), -1); // -EPERM
    // Nothing was unmapped and the attachment is intact and still detachable.
    EXPECT_EQ(g_unmap_calls, 0);
    const auto row = TestAttachRow(ledger);
    EXPECT_TRUE(row.in_use);
    EXPECT_EQ(row.shmid, shmid);
    EXPECT_EQ(row.base_va, kTestBase);
    EXPECT_EQ(row.page_count, kTestPages);
    EXPECT_EQ(TestRefcount(0), 2u);
    EXPECT_EQ(g_free_frame_calls, 0);

    // Refusal is repeatable (the claim/restore round trip is lossless).
    EXPECT_EQ(DoShmdt(kTestBase), -1);
    EXPECT_EQ(TestAttachRow(ledger).shmid, shmid);
    EXPECT_EQ(TestRefcount(0), 2u);
}

void TestUnsealedShmdtSucceeds()
{
    TestReset();
    u32 shmid = 0;
    const u32 ledger = TestPublishAttachment(0, &shmid);
    EXPECT_EQ(DoShmdt(kTestBase), 0);
    EXPECT_EQ(g_unmap_calls, 1);
    EXPECT_EQ(g_unmap_base, kTestBase);
    EXPECT_EQ(g_unmap_count, static_cast<u64>(kTestPages));
    EXPECT_FALSE(TestAttachRow(ledger).in_use);
    EXPECT_EQ(TestRefcount(0), 1u); // only the allocation reference remains
    // A second detach of the same address finds no attachment.
    EXPECT_EQ(DoShmdt(kTestBase), -22);
}

void TestSealBoundariesAndOwnership()
{
    // One sealed page inside the attachment (the last one) still refuses.
    TestReset();
    u32 shmid = 0;
    u32 ledger = TestPublishAttachment(0, &shmid);
    TestSealRange(kTestPid, kTestBase + static_cast<u64>(kTestPages - 1) * kPage, kPage);
    EXPECT_EQ(DoShmdt(kTestBase), -1);
    EXPECT_EQ(g_unmap_calls, 0);
    EXPECT_TRUE(TestAttachRow(ledger).in_use);
    EXPECT_EQ(TestRefcount(0), 2u);

    // A seal immediately below / above the attachment does not block it.
    TestReset();
    ledger = TestPublishAttachment(0, &shmid);
    TestSealRange(kTestPid, kTestBase - kPage, kPage);
    TestSealRange(kTestPid, kTestBase + static_cast<u64>(kTestPages) * kPage, kPage);
    EXPECT_EQ(DoShmdt(kTestBase), 0);
    EXPECT_EQ(g_unmap_calls, 1);
    EXPECT_FALSE(TestAttachRow(ledger).in_use);

    // Seals belong to a process: another pid's seal over the same VA is irrelevant.
    TestReset();
    ledger = TestPublishAttachment(0, &shmid);
    TestSealRange(kTestPid + 1, kTestBase, static_cast<u64>(kTestPages) * kPage);
    EXPECT_EQ(DoShmdt(kTestBase), 0);
    EXPECT_EQ(g_unmap_calls, 1);
}

void TestShmdtBadArguments()
{
    TestReset();
    u32 shmid = 0;
    (void)TestPublishAttachment(0, &shmid);
    TestSealRange(kTestPid, kTestBase, kPage);
    // Unknown address: -EINVAL, and the seal check is never reached.
    EXPECT_EQ(DoShmdt(kTestBase + kPage), -22);
    EXPECT_EQ(DoShmdt(0), -22);
    EXPECT_EQ(g_unmap_calls, 0);
    // No current process.
    g_current = nullptr;
    EXPECT_EQ(DoShmdt(kTestBase), -22);
}

} // namespace

int main()
{
    TestSealedShmdtRefused();
    TestUnsealedShmdtSucceeds();
    TestSealBoundariesAndOwnership();
    TestShmdtBadArguments();
    return ::duetos_host_test::finish_main("linux_shmdt_sealed_wave26b");
}
