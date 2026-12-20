// SPDX-License-Identifier: MIT
//
// Hosted regression test for failure-ledger row FL-19 (wave 26b):
// mseal(2) seals must be inherited across fork, and a fork whose seal copy
// fails must fail with -ENOMEM instead of handing the child an unsealed copy
// of its parent's sealed mappings.
//
// Compiled verbatim from the production sources via host_kernel_function:
//   - LinuxMsealInheritForFork  (kernel/subsystems/linux/extra_syscalls.cpp)
//   - DoFork                    (kernel/subsystems/linux/syscall_clone.cpp)
// The seal table is the production LinuxMsealTable and the copy is the
// production LinuxMsealCopyProcess (signal_deliver.h). The scheduler, the
// address space, Process creation and the fd/cgroup layers are replaced by
// recording fakes so DoFork's seal step and its error path can be driven
// deterministically.

#include "host_test_helper.h"

#include "arch/x86_64/traps.h"
#include "arch/x86_64/usermode.h"
#include "mm/address_space.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/signal_deliver.h"
#include "subsystems/linux/syscall_internal.h"
#include "sync/spinlock.h"

#include <cstdlib>
#include <cstring>
#include <new>

namespace duetos::subsystems::linux::internal
{
bool LinuxIsRangeSealed(u64 pid, u64 addr, u64 len);
void LinuxMsealReleaseProcess(u64 pid);
} // namespace duetos::subsystems::linux::internal

namespace
{
int g_spin_depth = 0;

duetos::core::Process* g_current = nullptr;
duetos::core::Process g_parent_storage;
duetos::core::Process g_child_storage;
duetos::mm::AddressSpace g_parent_as_storage;
duetos::mm::AddressSpace g_child_as_storage;
duetos::arch::TrapFrame g_parent_tf;

bool g_signal_inherit_result = true;
bool g_fd_inherit_result = true;
int g_fd_inherit_calls = 0;
int g_sched_create_calls = 0;
int g_child_release_calls = 0;
int g_as_release_calls = 0;
int g_desc_live = 0;
duetos::u64 g_child_pid = 0;
} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    ++g_spin_depth;
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    --g_spin_depth;
}
} // namespace duetos::sync

namespace duetos::sched
{
void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}
Task* CurrentTask()
{
    return nullptr;
}
arch::TrapFrame* SchedFindUserTrapFrame(Task*)
{
    return &g_parent_tf;
}
ForkQuiesceStatus SchedQuiesceForkSiblings(const core::Process*, ForkSiblingQuiesceSet*)
{
    return ForkQuiesceStatus::Ok;
}
void SchedResumeForkSiblings(ForkSiblingQuiesceSet*) {}
TaskCreateResult SchedCreateUser(TaskEntry, void* arg, const char*, core::Process*)
{
    ++g_sched_create_calls;
    // The real scheduler hands `arg` to the new task, which frees it.
    duetos::mm::KFree(arg);
    TaskCreateResult r{};
    r.created = true;
    r.tid = 1;
    return r;
}
} // namespace duetos::sched

namespace duetos::mm
{
void* KMalloc(u64 n)
{
    ++g_desc_live;
    return std::malloc(n);
}
void KFree(void* p)
{
    if (p != nullptr)
        --g_desc_live;
    std::free(p);
}
bool CopyToUser(void*, const void*, u64)
{
    return true;
}
bool AddressSpaceWriteUserMemory(AddressSpace*, u64, const void*, u64)
{
    return true;
}
core::Result<AddressSpace*> AddressSpaceForkMutationLocked(const AddressSpace*)
{
    return &g_child_as_storage;
}
void AddressSpaceRelease(AddressSpace*)
{
    ++g_as_release_calls;
}
} // namespace duetos::mm

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
Process* CurrentProcess()
{
    return g_current;
}
bool ProcessCaptureSpawnAuthority(const Process*, u64, CapSet* caps, CapSet* ceiling, CapSet* authority)
{
    *caps = CapSetEmpty();
    *ceiling = CapSetEmpty();
    *authority = CapSetEmpty();
    return true;
}
u64 RecordSandboxDenial(Cap)
{
    return 0;
}
u64 ProcessTickBudgetSnapshot(const Process*)
{
    return 1000;
}
// DoFork derives the child's budgets from the parent (proc/spawn_budget.h);
// this fixture tests the mseal copy, so the derivation always succeeds.
bool ProcessDeriveSpawnBudgets(Process*, u64 requested_frames, u64* frames_out, u64* ticks_out)
{
    *frames_out = requested_frames;
    *ticks_out = 1000;
    return true;
}
ScopedProcessRuntimeAccess::ScopedProcessRuntimeAccess(Process* p) : m_process(p) {}
ScopedProcessRuntimeAccess::~ScopedProcessRuntimeAccess() {}
Process* ProcessCreate(const char*, mm::AddressSpace*, CapSet, const fs::RamfsNode*, u64, u64, u64, CapSet)
{
    std::memset(static_cast<void*>(&g_child_storage), 0, sizeof(g_child_storage));
    g_child_storage.pid = g_child_pid;
    return &g_child_storage;
}
bool ProcessSnapshotLinuxCwd(const Process*, LinuxCwdSnapshot*)
{
    return false;
}
bool ProcessReplaceLinuxCwd(Process*, const char*, u64)
{
    return true;
}
void ProcessInheritLinuxSecurityState(const Process*, Process*) {}
u64 ProcessMmapCursorSnapshot(const Process*)
{
    return 0;
}
bool LinuxFdInheritFromParent(Process*, Process*)
{
    ++g_fd_inherit_calls;
    return g_fd_inherit_result;
}
void ProcessRelease(Process* p)
{
    if (p == nullptr)
        return;
    ++g_child_release_calls;
    // The production ProcessRelease path ends in LinuxMsealReleaseProcess
    // (rows of an unpublished child must not leak); mirror that contract.
    subsystems::linux::internal::LinuxMsealReleaseProcess(p->pid);
}
bool ProcessRegisterLinuxChildRelation(Process*, Process*, u64)
{
    return true;
}
} // namespace duetos::core

namespace duetos::subsystems::linux
{
bool LinuxCgroupCheckForkAllowed(u32)
{
    return true;
}
bool LinuxCgroupAttachChildOnFork(u32, u32)
{
    return true;
}
void LinuxCgroupOnProcessExit(u32) {}
} // namespace duetos::subsystems::linux

namespace duetos::subsystems::linux::internal
{
bool LinuxSignalInheritForFork(const core::Process*, core::Process*)
{
    return g_signal_inherit_result;
}
void LinuxRegisterClearChildTid(u64, core::Process*, u64) {}
} // namespace duetos::subsystems::linux::internal

namespace duetos::subsystems::linux::internal
{

namespace
{
constexpr u64 kCloneChildSettid = 0x01000000;
constexpr u64 kCloneChildCleartid = 0x00200000;
constexpr u64 kCloneParentSettid = 0x00100000;
constexpr u64 kCloneSettls = 0x00080000;
constexpr u64 kUserHalfMaxExclusive = 0x0000800000000000ULL;

LinuxMsealTable g_mseal_table{};
constinit sync::SpinLock g_mseal_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};

u64 ReadMsrFsBase()
{
    return 0;
}

arch::ForkUserFrame CaptureForkFrame(const arch::TrapFrame*, u64 child_rsp, u64 fs_base, u64 gs_base)
{
    arch::ForkUserFrame f{};
    f.rsp = child_rsp;
    f.fs_base = fs_base;
    f.gs_base = gs_base;
    return f;
}

bool WriteU32ToAddressSpace(mm::AddressSpace*, u64, u32)
{
    return true;
}

struct LinuxCloneDesc
{
    arch::ForkUserFrame frame;
    u64 clear_child_tid_va;
    u64 child_settid_va;
};

[[noreturn]] void LinuxCloneEntry(void*)
{
    std::abort();
}
} // namespace

#include "lmf_mseal_inherit.inc"
#include "lmf_do_fork.inc"

// Test-visible accessors for the production-shaped table above.
LinuxMsealTable* TestSealTable()
{
    return &g_mseal_table;
}
bool TestIsSealed(u64 pid, u64 addr, u64 len)
{
    return LinuxMsealRangeOverlaps(&g_mseal_table, pid, addr, len);
}
void TestResetSeals()
{
    std::memset(&g_mseal_table, 0, sizeof(g_mseal_table));
}
} // namespace duetos::subsystems::linux::internal

namespace duetos::subsystems::linux::internal
{
bool LinuxIsRangeSealed(u64 pid, u64 addr, u64 len)
{
    return TestIsSealed(pid, addr, len);
}
void LinuxMsealReleaseProcess(u64 pid)
{
    if (pid == 0)
        return;
    LinuxMsealClearProcess(&g_mseal_table, pid);
}
} // namespace duetos::subsystems::linux::internal

namespace
{
using namespace duetos;
using namespace duetos::subsystems::linux;
using namespace duetos::subsystems::linux::internal;

constexpr u64 kParentPid = 10;
constexpr u64 kChildPid = 20;
constexpr u64 kSealA = 0x100000ULL;
constexpr u64 kSealB = 0x400000ULL;

void ResetWorld()
{
    TestResetSeals();
    std::memset(static_cast<void*>(&g_parent_storage), 0, sizeof(g_parent_storage));
    std::memset(&g_parent_tf, 0, sizeof(g_parent_tf));
    g_parent_storage.pid = kParentPid;
    g_parent_storage.as = &g_parent_as_storage;
    g_parent_tf.rip = 0x401000;
    g_parent_tf.rsp = 0x7FFF0000;
    g_parent_storage.linux_rlimit_nproc_cur = 0xFFFFFFFFFFFFFFFFull;
    g_current = &g_parent_storage;
    g_child_pid = kChildPid;
    g_signal_inherit_result = true;
    g_fd_inherit_result = true;
    g_fd_inherit_calls = 0;
    g_sched_create_calls = 0;
    g_child_release_calls = 0;
    g_as_release_calls = 0;
    g_desc_live = 0;
    g_spin_depth = 0;
}

void SealParent()
{
    EXPECT_EQ(LinuxMsealRecordRange(TestSealTable(), kParentPid, kSealA, 8192ULL), 0);
    EXPECT_EQ(LinuxMsealRecordRange(TestSealTable(), kParentPid, kSealB, 4096ULL), 0);
}

// Fill the table so that fewer free rows remain than the parent has seals.
void ExhaustTable()
{
    u64 pid = 500;
    u32 in_pid = 0;
    u64 base = 0x10000000ULL;
    for (u32 i = 0; i < kLinuxMsealTableCap; ++i)
    {
        if (TestSealTable()->entries[i].in_use)
            continue;
        if (LinuxMsealRecordRange(TestSealTable(), pid, base, 4096ULL) != 0)
            break;
        base += 0x4000ULL;
        if (++in_pid == kLinuxMsealPerPidCap)
        {
            in_pid = 0;
            ++pid;
        }
    }
}

void TestInheritWrapperCopiesAndRejectsBadPids()
{
    ResetWorld();
    SealParent();
    EXPECT_FALSE(TestIsSealed(kChildPid, kSealA, 4096ULL));
    EXPECT_TRUE(LinuxMsealInheritForFork(kParentPid, kChildPid));
    EXPECT_TRUE(TestIsSealed(kChildPid, kSealA, 8192ULL));
    EXPECT_TRUE(TestIsSealed(kChildPid, kSealB, 4096ULL));
    EXPECT_FALSE(TestIsSealed(kChildPid, 0x200000ULL, 4096ULL)); // unsealed gap stays unsealed
    EXPECT_TRUE(TestIsSealed(kParentPid, kSealA, 4096ULL));      // parent keeps its rows
    EXPECT_EQ(g_spin_depth, 0);                                  // lock released

    // pid 0 on either side is refused without touching the table.
    EXPECT_FALSE(LinuxMsealInheritForFork(0, kChildPid));
    EXPECT_FALSE(LinuxMsealInheritForFork(kParentPid, 0));
    // A parent with no seals inherits nothing and succeeds.
    EXPECT_TRUE(LinuxMsealInheritForFork(77, 78));
    EXPECT_FALSE(TestIsSealed(78, kSealA, 4096ULL));

    // Full table: returns false (ENOMEM upstream), all-or-nothing.
    ExhaustTable();
    EXPECT_FALSE(LinuxMsealInheritForFork(kParentPid, 99));
    EXPECT_FALSE(TestIsSealed(99, kSealA, 4096ULL));
    EXPECT_FALSE(TestIsSealed(99, kSealB, 4096ULL));
    EXPECT_TRUE(TestIsSealed(kParentPid, kSealB, 4096ULL));
    EXPECT_EQ(g_spin_depth, 0);
}

void TestForkChildInheritsSeals()
{
    ResetWorld();
    SealParent();
    const i64 rc = DoFork(0, 0, 0, 0, 0);
    EXPECT_EQ(rc, static_cast<i64>(kChildPid));
    EXPECT_EQ(g_sched_create_calls, 1);
    EXPECT_EQ(g_child_release_calls, 0);
    // The child must not be able to munmap/mprotect what its parent sealed.
    EXPECT_TRUE(TestIsSealed(kChildPid, kSealA, 4096ULL));
    EXPECT_TRUE(TestIsSealed(kChildPid, kSealA + 4096ULL, 4096ULL));
    EXPECT_TRUE(TestIsSealed(kChildPid, kSealB, 4096ULL));
    EXPECT_FALSE(TestIsSealed(kChildPid, 0x200000ULL, 4096ULL));
    EXPECT_TRUE(TestIsSealed(kParentPid, kSealA, 4096ULL));
    EXPECT_EQ(g_fd_inherit_calls, 1);
    EXPECT_EQ(g_desc_live, 0);
}

void TestForkWithoutSealsSucceedsAndChildUnsealed()
{
    ResetWorld();
    EXPECT_EQ(DoFork(0, 0, 0, 0, 0), static_cast<i64>(kChildPid));
    EXPECT_FALSE(TestIsSealed(kChildPid, kSealA, 4096ULL));
    EXPECT_EQ(g_sched_create_calls, 1);
}

void TestForkFailsEnomemWhenSealCopyFails()
{
    ResetWorld();
    SealParent();
    ExhaustTable();
    const i64 rc = DoFork(0, 0, 0, 0, 0);
    EXPECT_EQ(rc, kENOMEM);
    // The unpublished child is released exactly once and never scheduled.
    EXPECT_EQ(g_child_release_calls, 1);
    EXPECT_EQ(g_sched_create_calls, 0);
    // The copy is all-or-nothing: no child row survives, parent untouched.
    EXPECT_FALSE(TestIsSealed(kChildPid, kSealA, 4096ULL));
    EXPECT_FALSE(TestIsSealed(kChildPid, kSealB, 4096ULL));
    EXPECT_TRUE(TestIsSealed(kParentPid, kSealA, 4096ULL));
    EXPECT_TRUE(TestIsSealed(kParentPid, kSealB, 4096ULL));
    // fd inheritance is skipped once the fork is already failing.
    EXPECT_EQ(g_fd_inherit_calls, 0);
    EXPECT_EQ(g_desc_live, 0);
}

void TestForkFailsEnomemWhenSignalInheritFailsBeforeSeals()
{
    ResetWorld();
    SealParent();
    g_signal_inherit_result = false;
    EXPECT_EQ(DoFork(0, 0, 0, 0, 0), kENOMEM);
    EXPECT_EQ(g_child_release_calls, 1);
    EXPECT_EQ(g_sched_create_calls, 0);
    EXPECT_FALSE(TestIsSealed(kChildPid, kSealA, 4096ULL));
}

void TestForkStillSealsWhenFdInheritFails()
{
    ResetWorld();
    SealParent();
    g_fd_inherit_result = false;
    EXPECT_EQ(DoFork(0, 0, 0, 0, 0), kENOMEM);
    EXPECT_EQ(g_child_release_calls, 1);
    // Release drops the child's copied rows (no leak into a recycled pid).
    EXPECT_FALSE(TestIsSealed(kChildPid, kSealA, 4096ULL));
}

} // namespace

int main()
{
    TestInheritWrapperCopiesAndRejectsBadPids();
    TestForkChildInheritsSeals();
    TestForkWithoutSealsSucceedsAndChildUnsealed();
    TestForkFailsEnomemWhenSealCopyFails();
    TestForkFailsEnomemWhenSignalInheritFailsBeforeSeals();
    TestForkStillSealsWhenFdInheritFails();
    return ::duetos_host_test::finish_main("linux_mseal_fork_wave26b");
}
