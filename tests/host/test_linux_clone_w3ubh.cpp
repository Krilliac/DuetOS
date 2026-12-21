/*
 * Hosted test, deep-pass wave 3 held patch w3u-bh (syscall_clone.cpp B36/B37):
 *   - B36: CLONE_VM without CLONE_VFORK (and without CLONE_THREAD) returns
 *     -EINVAL instead of silently falling back to a private COW fork;
 *     CLONE_THREAD without CLONE_VM returns -EINVAL; CLONE_VM | CLONE_VFORK
 *     routes to DoFork.
 *   - B37: CLONE_CHILD_SETTID is written only by the child (LinuxCloneEntry),
 *     never by the parent after SchedCreateUserPrepared — so a fast child that
 *     exits and zeroes *ctid via CLONE_CHILD_CLEARTID never has its zero
 *     overwritten by a late parent store.
 */

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "arch/x86_64/usermode.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "mm/uaccess_bounds.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/syscall_internal.h"

#include <cstdlib>
#include <cstring>

using namespace duetos;

namespace
{

core::Process g_proc{};
arch::TrapFrame g_parent_tf{};
int g_fork_calls = 0;
u64 g_last_fork_flags = 0;
u64 g_created_tid = 77;
u32* g_fast_exit_ctid = nullptr;
u64 g_last_desc_child_settid_va = 0;
u64 g_last_desc_clear_child_tid_va = 0;

void Reset()
{
    g_proc = core::Process{};
    g_proc.pid = 42;
    g_proc.linux_rlimit_nproc_cur = 64;
    g_parent_tf = arch::TrapFrame{};
    g_parent_tf.rip = 0x401000;
    g_fork_calls = 0;
    g_last_fork_flags = 0;
    g_created_tid = 77;
    g_fast_exit_ctid = nullptr;
    g_last_desc_child_settid_va = 0;
    g_last_desc_clear_child_tid_va = 0;
}

} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::mm
{
void* KMalloc(usize bytes)
{
    return std::malloc(bytes);
}
void KFree(void* p)
{
    std::free(p);
}
bool CopyToUser(void* user_dst, const void* kernel_src, usize len)
{
    if (user_dst == nullptr || kernel_src == nullptr)
        return false;
    std::memcpy(user_dst, kernel_src, len);
    return true;
}
} // namespace duetos::mm

namespace duetos::core
{
Process* CurrentProcess()
{
    return &g_proc;
}
bool ProcessHasCap(const Process*, Cap)
{
    return true;
}
u64 RecordSandboxDenial(Cap)
{
    return 0;
}
void ProcessRetain(Process*) {}
} // namespace duetos::core

namespace duetos::sched
{
Task* CurrentTask()
{
    return reinterpret_cast<Task*>(0x1000);
}
arch::TrapFrame* SchedFindUserTrapFrame(Task*)
{
    return &g_parent_tf;
}
u64 SchedLinuxSigBlocked(const Task*)
{
    return 0;
}
} // namespace duetos::sched

namespace duetos::subsystems::linux::internal
{

namespace
{

constexpr u64 kCloneVm = 0x00000100;
constexpr u64 kCloneFs = 0x00000200;
constexpr u64 kCloneFiles = 0x00000400;
constexpr u64 kCloneSighand = 0x00000800;
constexpr u64 kCloneVfork = 0x00004000;
constexpr u64 kCloneThread = 0x00010000;
constexpr u64 kCloneSettls = 0x00080000;
constexpr u64 kCloneParentSettid = 0x00100000;
constexpr u64 kCloneChildCleartid = 0x00200000;
constexpr u64 kCloneChildSettid = 0x01000000;

constexpr u64 kUserHalfMaxExclusive = ::duetos::mm::kUserCanonicalTopExclusive;

struct LinuxCloneDesc
{
    arch::ForkUserFrame frame;
    u64 clear_child_tid_va;
    u64 child_settid_va;
};

u64 ReadMsrFsBase()
{
    return 0x2000;
}

arch::ForkUserFrame CaptureForkFrame(const arch::TrapFrame*, u64, u64, u64)
{
    return arch::ForkUserFrame{};
}

struct CloneThreadInitContext
{
    u32 cgroup_slot;
    u64 creator_blocked;
};

void BindCloneThreadInit(sched::Task*, void*) {}

[[noreturn]] void LinuxCloneEntry(void*)
{
    std::abort();
}

} // namespace

i64 LinuxCgroupReserveThreadCharge(u32, u32* slot_out)
{
    if (slot_out != nullptr)
        *slot_out = kLinuxCgroupNoThreadCharge;
    return 0;
}
void LinuxCgroupCancelThreadCharge(u32) {}

bool LinuxValidateCloneStack(u64 stack)
{
    return stack != 0 && stack < kUserHalfMaxExclusive;
}

bool LinuxIsCanonicalUserVa(u64 va)
{
    return va != 0 && va < kUserHalfMaxExclusive;
}

i64 DoFork(u64 clone_flags, u64, u64, u64, u64)
{
    ++g_fork_calls;
    g_last_fork_flags = clone_flags;
    return 101;
}

} // namespace duetos::subsystems::linux::internal

namespace duetos::sched
{
TaskCreateResult SchedCreateUserPrepared(void (*)(void*), void* arg, const char*, core::Process*,
                                         void (*)(Task*, void*), void*)
{
    using duetos::subsystems::linux::internal::LinuxCloneDesc;
    auto* desc = static_cast<LinuxCloneDesc*>(arg);
    if (desc != nullptr)
    {
        g_last_desc_child_settid_va = desc->child_settid_va;
        g_last_desc_clear_child_tid_va = desc->clear_child_tid_va;
        std::free(desc);
    }
    // Simulate a fast child thread on another CPU: LinuxCloneEntry stores
    // *ctid = g_created_tid, enters ring 3, immediately exits, and
    // CLONE_CHILD_CLEARTID zeroes *ctid before the parent returns from
    // SchedCreateUserPrepared.
    if (g_fast_exit_ctid != nullptr)
        *g_fast_exit_ctid = 0;
    TaskCreateResult r{};
    r.created = true;
    r.tid = g_created_tid;
    return r;
}
} // namespace duetos::sched

namespace duetos::subsystems::linux::internal
{
#include "bh_do_clone.inc"
} // namespace duetos::subsystems::linux::internal

namespace
{

void TestCloneFlagsB36()
{
    using namespace duetos::subsystems::linux::internal;

    // CLONE_VM alone (without CLONE_VFORK or CLONE_THREAD) -> -EINVAL.
    Reset();
    EXPECT_EQ(DoClone(kCloneVm, 0x80000, 0, 0, 0), kEINVAL);
    EXPECT_EQ(g_fork_calls, 0);

    // CLONE_THREAD without CLONE_VM -> -EINVAL.
    Reset();
    EXPECT_EQ(DoClone(kCloneThread, 0x80000, 0, 0, 0), kEINVAL);
    EXPECT_EQ(g_fork_calls, 0);

    // CLONE_VM | CLONE_VFORK -> accepted and routed to DoFork.
    Reset();
    EXPECT_EQ(DoClone(kCloneVm | kCloneVfork | 17u, 0, 0, 0, 0), 101);
    EXPECT_EQ(g_fork_calls, 1);
    EXPECT_EQ(g_last_fork_flags, kCloneVm | kCloneVfork | 17u);

    // Plain fork (SIGCHLD) -> routed to DoFork.
    Reset();
    EXPECT_EQ(DoClone(17u, 0, 0, 0, 0), 101);
    EXPECT_EQ(g_fork_calls, 1);
}

void TestCloneFastExitCleartidB37()
{
    using namespace duetos::subsystems::linux::internal;

    Reset();
    u32 ptid = 0;
    u32 ctid = 1u;
    g_fast_exit_ctid = &ctid;

    const u64 flags = kCloneVm | kCloneFs | kCloneFiles | kCloneSighand | kCloneThread | kCloneParentSettid |
                      kCloneChildCleartid | kCloneChildSettid;
    const u64 ptid_va = reinterpret_cast<u64>(&ptid);
    const u64 ctid_va = reinterpret_cast<u64>(&ctid);

    EXPECT_EQ(DoClone(flags, 0x7FFF0000ull, ptid_va, ctid_va, 0), static_cast<i64>(g_created_tid));
    // Parent writes *ptid.
    EXPECT_EQ(ptid, static_cast<u32>(g_created_tid));
    // Child descriptor received both child_settid_va and clear_child_tid_va.
    EXPECT_EQ(g_last_desc_child_settid_va, ctid_va);
    EXPECT_EQ(g_last_desc_clear_child_tid_va, ctid_va);
    // Parent MUST NOT overwrite *ctid after the fast child already zeroed it.
    EXPECT_EQ(ctid, 0u);
}

} // namespace

int main()
{
    TestCloneFlagsB36();
    TestCloneFastExitCleartidB37();
    return duetos_host_test::finish_main("linux_clone_w3ubh");
}
