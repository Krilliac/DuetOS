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

#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "arch/x86_64/usermode.h"
#include "core/panic.h"
#include "core/sys_checkpoint_livepatch.h"
#include "debug/breakpoints.h"
#include "debug/probes.h"
#include "diag/leak_detector.h"
#include "drivers/video/cursor.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "fs/file_route.h"
#include "fs/io_uring.h"
#include "ipc/handle_table.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "net/socket.h"
#include "proc/job.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/audio/audio_backend.h"
#include "subsystems/graphics/d2d_syscall.h"
#include "subsystems/graphics/graphics.h"
#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/signal_deliver.h"
#include "subsystems/linux/syscall_internal.h"
#include "subsystems/win32/controls_dispatch.h"
#include "subsystems/win32/custom.h"
#include "subsystems/win32/file_iocp.h"
#include "subsystems/win32/gdi_objects.h"
#include "subsystems/win32/registry.h"
#include "subsystems/win32/section.h"
#include "subsystems/win32/sock_iocp.h"
#include "subsystems/win32/window_syscall.h"
#include "sync/spinlock.h"
#include "syscall/service_endpoint_ingress.h"

#include <csetjmp>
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
bool g_cgroup_attach_result = true;
bool g_child_register_result = true;
bool g_sched_create_result = true;
bool g_fail_next_kmalloc = false;
int g_fd_inherit_calls = 0;
int g_sched_create_calls = 0;
int g_child_refs = 0;
int g_child_release_calls = 0;
int g_as_release_calls = 0;
int g_desc_live = 0;
int g_memfd_inherit_calls = 0;
int g_memfd_teardown_calls = 0;
int g_memfd_drop_after_as_calls = 0;
int g_memfd_child_claims = 0;
bool g_memfd_teardown_result = true;
bool g_memfd_inherit_partial_fail = false;
duetos::u64 g_child_as_initial_refs = 1;
duetos::u64 g_child_pid = 0;
std::jmp_buf g_panic_jmp{};
bool g_panic_trap_armed = false;
int g_panic_calls = 0;
int g_teardown_completed_calls = 0;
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
u64 SchedLinuxSigBlocked(const Task*)
{
    return 0;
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
TaskCreateResult SchedCreateUser(TaskEntry, void* arg, const char*, core::Process* proc)
{
    ++g_sched_create_calls;
    TaskCreateResult r{};
    if (!g_sched_create_result)
    {
        // Production SchedCreateUser consumes the creator's Process ref on failure.
        core::ProcessRelease(proc);
        r.created = false;
        r.tid = 0;
        return r;
    }
    // The real scheduler hands `arg` to the new task, which frees it.
    duetos::mm::KFree(arg);
    r.created = true;
    r.tid = 1;
    return r;
}
TaskCreateResult SchedCreateUserPrepared(TaskEntry entry, void* arg, const char* name, core::Process* proc,
                                         TaskPrepareFn prepare, void* context)
{
    if (g_sched_create_result && prepare != nullptr)
        prepare(nullptr, context);
    return SchedCreateUser(entry, arg, name, proc);
}
} // namespace duetos::sched

namespace duetos::mm
{
void* KMalloc(u64 n)
{
    if (g_fail_next_kmalloc)
    {
        g_fail_next_kmalloc = false;
        return nullptr;
    }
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
void AddressSpaceReleaseAsLastOwner(AddressSpace*)
{
    ++g_as_release_calls;
}
} // namespace duetos::mm

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
SerialLineGuard::SerialLineGuard() : m_flags(0), m_owned(false) {}
SerialLineGuard::~SerialLineGuard() {}
} // namespace duetos::arch

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
u32 BpRemoveAllForOwner(u64)
{
    return 0;
}
} // namespace duetos::debug

namespace duetos::drivers::video
{
void CompositorLock() {}
void CompositorUnlock() {}
u32 WindowReapByOwner(u64)
{
    return 0;
}
u32 CursorReapByOwner(u64)
{
    return 0;
}
const Theme& ThemeCurrent()
{
    static const Theme s_theme{};
    return s_theme;
}
void DesktopCompose(u32, const char*) {}
} // namespace duetos::drivers::video

namespace duetos::diag
{
void LeakDetectorReportProcessExit(const ::duetos::core::Process&) {}
} // namespace duetos::diag

namespace duetos::fs
{
void IoUringDetachProcess(u64) {}
void DirSnapshotCloseAll(::duetos::core::Process*) {}
namespace routing
{
u64 CloseForProcess(::duetos::core::Process*, u64)
{
    return 0;
}
} // namespace routing
} // namespace duetos::fs

namespace duetos::ipc
{
void HandleTableDrain(HandleTable&) {}
} // namespace duetos::ipc

namespace duetos::net
{
void SocketReleaseByOwner(u64) {}
} // namespace duetos::net

namespace duetos::subsystems::audio
{
u32 ReleaseProducersForOwner(u64)
{
    return 0;
}
} // namespace duetos::subsystems::audio

namespace duetos::subsystems::graphics
{
u32 VkReapByOwner(u64)
{
    return 0;
}
namespace d2d
{
void D2dReapByOwner(u64) noexcept {}
} // namespace d2d
} // namespace duetos::subsystems::graphics

namespace duetos::subsystems::win32
{
void TrackPopupCancelByOwner(u64) {}
u32 GdiReapByOwner(u64)
{
    return 0;
}
void SockIocpDetachProcess(u64) {}
void FileIocpDetachProcess(u64) {}
namespace controls
{
u32 ControlsCleanupProcess(u64, ControlsCleanupSummary*) noexcept
{
    return 0;
}
} // namespace controls
namespace custom
{
void DumpExitDiagnostics(core::Process*) {}
void CleanupProcess(core::Process*) {}
} // namespace custom
namespace registry
{
void ReleaseWatchesForProcess(u64) {}
} // namespace registry
namespace section
{
bool SectionUnmapAndReleaseView(SectionKey, mm::AddressSpace*, u64)
{
    return true;
}
void SectionRelease(SectionKey) {}
} // namespace section
} // namespace duetos::subsystems::win32

namespace duetos::subsystems::linux::internal
{
void LinuxShmDrainProcess(::duetos::core::Process*) {}
void LinuxKeyringReleaseProcess(u64) {}
void PosixMqClearNotifyForProcess(u64) {}
} // namespace duetos::subsystems::linux::internal

namespace duetos::core
{
[[noreturn]] void Panic(const char*, const char*)
{
    ++g_panic_calls;
    if (g_panic_trap_armed)
        std::longjmp(g_panic_jmp, 1);
    std::abort();
}
[[noreturn]] void PanicWithValue(const char*, const char*, u64)
{
    ++g_panic_calls;
    if (g_panic_trap_armed)
        std::longjmp(g_panic_jmp, 1);
    std::abort();
}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void CheckpointReapByOwner(u64) {}
void JobDrainOwned(ProcessKey) {}
void ServiceEndpointIngressCancelProcessKernel(ProcessKey) {}
void ProcessDropOwnedProcessHandles(Process*) {}
void LinuxFdClose(Process*, u32) {}
ProcessLifecycleState ProcessLifecycleLoad(const Process* process)
{
    ProcessLifecycleState observed = ProcessLifecycleState::Private;
    __atomic_load(&process->lifecycle_state, &observed, __ATOMIC_ACQUIRE);
    return observed;
}
ProcessKey ProcessKeySnapshot(const Process* process)
{
    return ProcessKey{process->pid, process->pid};
}
u64 EncodeWin32FileHandle(const Process::Win32FileHandleIdentity&)
{
    return 0;
}
int g_dll_release_calls = 0;
void ProcessReleaseDllImages(Process* p)
{
    EXPECT_TRUE(p->as == nullptr); // the mapped images go first
    ++g_dll_release_calls;
}

namespace
{
struct Win32SectionDrainSnapshot
{
    subsystems::win32::section::SectionKey handle_keys[Process::kWin32SectionCap];
    Process::Win32SectionViewClaim views[Process::kWin32SectionCap];
    u32 handle_count;
    u32 view_count;
};
void DetachAllWin32SectionRows(Process*, Win32SectionDrainSnapshot* snapshot)
{
    if (snapshot != nullptr)
        *snapshot = {};
}
void RollbackLinuxParentRelation(Process*) {}
void TransferAcceptedServiceEndpointOwners(ProcessKey) {}
void StdinFocusClearIf(Process*) {}
void ReleaseProcessSecurityOwners(Process*, const char*) {}
void ReleaseProcessResourceDomainOwner(Process*, const char*)
{
    ++g_teardown_completed_calls;
}
void TraceRelease(const char*) {}
#include "lmf_teardown_runtime_resources.inc"
} // namespace

void RunTeardownRuntimeResourcesChecked(Process* p, bool observable_exit)
{
    g_panic_trap_armed = true;
    if (setjmp(g_panic_jmp) == 0)
    {
        TeardownProcessRuntimeResources(p, observable_exit);
    }
    g_panic_trap_armed = false;
}
} // namespace duetos::core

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
Process* ProcessCreate(const char*, mm::AddressSpace* as, CapSet, const fs::RamfsNode*, u64, u64, u64, CapSet)
{
    std::memset(static_cast<void*>(&g_child_storage), 0, sizeof(g_child_storage));
    g_child_storage.pid = g_child_pid;
    g_child_storage.lifecycle_state = ProcessLifecycleState::Private;
    g_child_storage.as = as;
    if (as != nullptr)
        as->refcount.value = g_child_as_initial_refs;
    g_child_refs = 1;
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
void ProcessRetain(Process* p)
{
    if (p == &g_child_storage)
        ++g_child_refs;
}
void ProcessRelease(Process* p)
{
    if (p == nullptr)
        return;
    if (p == &g_child_storage)
    {
        --g_child_refs;
        if (g_child_refs > 0)
            return;
    }
    ++g_child_release_calls;
    // Mirror production ProcessRelease for a Private process: run the verbatim
    // TeardownProcessRuntimeResources(p, false) and clear mseal rows (compiled
    // out under DUETOS_HOST_TEST in TeardownProcessRuntimeResources).
    RunTeardownRuntimeResourcesChecked(p, false);
    subsystems::linux::internal::LinuxMsealReleaseProcess(p->pid);
}
bool ProcessRegisterLinuxChildRelation(Process*, Process*, u64)
{
    return g_child_register_result;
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
    return g_cgroup_attach_result;
}
void LinuxCgroupOnProcessExit(u32) {}
} // namespace duetos::subsystems::linux

namespace duetos::subsystems::linux::internal
{
bool LinuxSignalInheritForFork(const core::Process*, core::Process*)
{
    return g_signal_inherit_result;
}
bool MemfdInheritClaimsForFork(core::Process*, core::Process* child)
{
    ++g_memfd_inherit_calls;
    ++g_memfd_child_claims;
    core::ProcessRetain(child);
    return !g_memfd_inherit_partial_fail;
}
bool MemfdTeardownProcessMappings(core::Process* child)
{
    ++g_memfd_teardown_calls;
    if (!g_memfd_teardown_result)
        return false;
    while (g_memfd_child_claims > 0)
    {
        --g_memfd_child_claims;
        core::ProcessRelease(child);
    }
    return true;
}
void MemfdDropProcessClaimsAfterAsDestroy(core::Process* child)
{
    ++g_memfd_drop_after_as_calls;
    while (g_memfd_child_claims > 0)
    {
        --g_memfd_child_claims;
        core::ProcessRelease(child);
    }
}
} // namespace duetos::subsystems::linux::internal

namespace duetos::subsystems::linux::internal
{

namespace
{
constexpr u64 kCloneVfork = 0x00004000;
constexpr u64 kCloneChildSettid = 0x01000000;
constexpr u64 kCloneChildCleartid = 0x00200000;
constexpr u64 kCloneParentSettid = 0x00100000;
constexpr u64 kCloneSettls = 0x00080000;
constexpr u64 kUserHalfMaxExclusive = 0x0000800000000000ULL;

struct ScopedVforkSlot
{
    i32 slot = -1;
    ScopedVforkSlot() = default;
    ~ScopedVforkSlot() = default;
    ScopedVforkSlot(const ScopedVforkSlot&) = delete;
    ScopedVforkSlot& operator=(const ScopedVforkSlot&) = delete;
};

i32 VforkReserve(u64)
{
    return 0;
}

void VforkWaitForChild(core::Process*, u32, u64) {}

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

void InitForkChildSignalState(sched::Task*, void*) {}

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
    g_cgroup_attach_result = true;
    g_child_register_result = true;
    g_sched_create_result = true;
    g_fail_next_kmalloc = false;
    g_fd_inherit_calls = 0;
    g_sched_create_calls = 0;
    g_child_refs = 0;
    g_child_release_calls = 0;
    g_as_release_calls = 0;
    g_desc_live = 0;
    g_memfd_inherit_calls = 0;
    g_memfd_teardown_calls = 0;
    g_memfd_drop_after_as_calls = 0;
    g_memfd_child_claims = 0;
    g_memfd_teardown_result = true;
    g_memfd_inherit_partial_fail = false;
    g_child_as_initial_refs = 1;
    g_panic_trap_armed = false;
    g_panic_calls = 0;
    g_teardown_completed_calls = 0;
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

// Every failure path AFTER MemfdInheritClaimsForFork must tear down inherited
// memfd claims so claim-held ProcessRetain(child) references do not leak the
// private Process or pin memfd seals.
void TestForkFailureRollsBackInheritedMemfdClaims()
{
    // 1. desc KMalloc failure
    ResetWorld();
    g_fail_next_kmalloc = true;
    EXPECT_EQ(DoFork(0, 0, 0, 0, 0), kENOMEM);
    EXPECT_EQ(g_memfd_inherit_calls, 1);
    EXPECT_EQ(g_memfd_teardown_calls, 1);
    EXPECT_EQ(g_memfd_child_claims, 0);
    EXPECT_EQ(g_child_refs, 0);
    EXPECT_EQ(g_child_release_calls, 1);

    // 2. cgroup attach failure
    ResetWorld();
    g_cgroup_attach_result = false;
    EXPECT_EQ(DoFork(0, 0, 0, 0, 0), kEAGAIN);
    EXPECT_EQ(g_memfd_teardown_calls, 1);
    EXPECT_EQ(g_memfd_child_claims, 0);
    EXPECT_EQ(g_child_refs, 0);
    EXPECT_EQ(g_child_release_calls, 1);
    EXPECT_EQ(g_desc_live, 0);

    // 3. child relation registration failure
    ResetWorld();
    g_child_register_result = false;
    EXPECT_EQ(DoFork(0, 0, 0, 0, 0), kEAGAIN);
    EXPECT_EQ(g_memfd_teardown_calls, 1);
    EXPECT_EQ(g_memfd_child_claims, 0);
    EXPECT_EQ(g_child_refs, 0);
    EXPECT_EQ(g_child_release_calls, 1);
    EXPECT_EQ(g_desc_live, 0);

    // 4. SchedCreateUser failure (consumes creator ref; temporary guard keeps
    //    child alive for MemfdTeardownProcessMappings, then destroys cleanly).
    ResetWorld();
    g_sched_create_result = false;
    EXPECT_EQ(DoFork(0, 0, 0, 0, 0), kENOMEM);
    EXPECT_EQ(g_sched_create_calls, 1);
    EXPECT_EQ(g_memfd_teardown_calls, 1);
    EXPECT_EQ(g_memfd_child_claims, 0);
    EXPECT_EQ(g_child_refs, 0);
    EXPECT_EQ(g_child_release_calls, 1);
    EXPECT_EQ(g_desc_live, 0);

    // 5. L10 r4 B3: snapshot_error path after partial memfd claim inheritance
    //    must invoke rollback_fork_child_memfd before ProcessRelease(child).
    ResetWorld();
    g_memfd_inherit_partial_fail = true;
    EXPECT_EQ(DoFork(0, 0, 0, 0, 0), kENOMEM);
    EXPECT_EQ(g_memfd_teardown_calls, 1);
    EXPECT_EQ(g_memfd_child_claims, 0);
    EXPECT_EQ(g_child_refs, 0);
    EXPECT_EQ(g_child_release_calls, 1);

    // 6. L10 r4 B3 + r5 B1: if MemfdTeardownProcessMappings fails on a private
    //    child abort with sole-owned AddressSpace (refcount == 1), DoFork
    //    releases child->as inline, calls MemfdDropProcessClaimsAfterAsDestroy,
    //    and final ProcessRelease runs production TeardownProcessRuntimeResources(child, false)
    //    with child->as == nullptr without panicking in KASSERT!
    ResetWorld();
    g_fail_next_kmalloc = true;
    g_memfd_teardown_result = false;
    EXPECT_EQ(DoFork(0, 0, 0, 0, 0), kENOMEM);
    EXPECT_EQ(g_memfd_teardown_calls, 1);
    EXPECT_EQ(g_as_release_calls, 1);
    EXPECT_TRUE(g_child_storage.as == nullptr);
    EXPECT_EQ(g_memfd_drop_after_as_calls, 1);
    EXPECT_EQ(g_memfd_child_claims, 0);
    EXPECT_EQ(g_child_refs, 0);
    EXPECT_EQ(g_child_release_calls, 1);
    EXPECT_EQ(g_panic_calls, 0);
    EXPECT_EQ(g_teardown_completed_calls, 1);

    // 7. L10 r4 B3 fail-safe: if child->as is unexpectedly shared (refcount > 1)
    //    when teardown fails, keep claims pinned rather than freeing frames
    //    below surviving PTEs.
    ResetWorld();
    g_fail_next_kmalloc = true;
    g_memfd_teardown_result = false;
    g_child_as_initial_refs = 2;
    EXPECT_EQ(DoFork(0, 0, 0, 0, 0), kENOMEM);
    EXPECT_EQ(g_memfd_teardown_calls, 1);
    EXPECT_EQ(g_as_release_calls, 0);
    EXPECT_EQ(g_memfd_drop_after_as_calls, 0);
    EXPECT_EQ(g_memfd_child_claims, 1);
    EXPECT_EQ(g_child_refs, 1);
    EXPECT_EQ(g_child_release_calls, 0);
}

// L10 r5 B1: production TeardownProcessRuntimeResources allows p->as == nullptr
// specifically for a Private creator-abort teardown (observable_exit == false)
// after DoFork's inline AS release, while still panicking for observable_exit
// (Exiting) teardown after AS release.
void TestPrivateVsExitingTeardownNullAs()
{
    // 1. Private + observable_exit == false + p->as == nullptr: completes cleanly.
    ResetWorld();
    duetos::core::Process proc{};
    proc.pid = 77;
    proc.lifecycle_state = duetos::core::ProcessLifecycleState::Private;
    proc.as = nullptr;
    duetos::core::g_dll_release_calls = 0;
    duetos::core::RunTeardownRuntimeResourcesChecked(&proc, false);
    EXPECT_EQ(g_panic_calls, 0);
    EXPECT_EQ(g_teardown_completed_calls, 1);
    EXPECT_EQ(g_as_release_calls, 0);
    EXPECT_EQ(duetos::core::g_dll_release_calls, 1);

    // 2. Exiting + observable_exit == true + p->as == nullptr: MUST still trip KASSERT.
    ResetWorld();
    proc.lifecycle_state = duetos::core::ProcessLifecycleState::Exiting;
    proc.as = nullptr;
    duetos::core::RunTeardownRuntimeResourcesChecked(&proc, true);
    EXPECT_EQ(g_panic_calls, 1);
    EXPECT_EQ(g_teardown_completed_calls, 0);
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
    TestForkFailureRollsBackInheritedMemfdClaims();
    TestPrivateVsExitingTeardownNullAs();
    return ::duetos_host_test::finish_main("linux_mseal_fork_wave26b");
}
