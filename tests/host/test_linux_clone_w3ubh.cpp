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
 *   - cve-reaudit clone-namespace-flags-accepted-and-ignored: a flag this
 *     kernel does not implement is refused, not dropped: every CLONE_NEW*,
 *     CLONE_PIDFD, and in clone3 also CLONE_INTO_CGROUP, CLONE_CLEAR_SIGHAND,
 *     unknown bits, set_tid, and non-zero bytes past the known struct.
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
#include "subsystems/linux/signal_deliver.h"
#include "subsystems/linux/syscall_internal.h"

#include <initializer_list>
#include <cstdlib>
#include <cstring>

using namespace duetos;

namespace
{

core::Process g_proc{};
arch::TrapFrame g_parent_tf{};
int g_fork_calls = 0;
int g_thread_creations = 0;
const void* g_fault_user_src = nullptr;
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
    g_thread_creations = 0;
    g_fault_user_src = nullptr;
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
bool CopyFromUser(void* kernel_dst, const void* user_src, u64 len)
{
    if (kernel_dst == nullptr || user_src == nullptr || user_src == g_fault_user_src)
        return false;
    std::memcpy(kernel_dst, user_src, len);
    return true;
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
    ++g_thread_creations;
    TaskCreateResult r{};
    r.created = true;
    r.tid = g_created_tid;
    return r;
}
} // namespace duetos::sched

namespace duetos::subsystems::linux::internal
{
#include "bh_do_clone.inc"
#include "bh_do_clone3.inc"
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

constexpr u64 kThreadShape = 0x00010F00ull; // CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
constexpr u64 kNamespaceFlags[] = {
    0x00020000ull, // CLONE_NEWNS
    0x02000000ull, // CLONE_NEWCGROUP
    0x04000000ull, // CLONE_NEWUTS
    0x08000000ull, // CLONE_NEWIPC
    0x10000000ull, // CLONE_NEWUSER
    0x20000000ull, // CLONE_NEWPID
    0x40000000ull, // CLONE_NEWNET
};
constexpr u64 kClonePidfd = 0x00001000ull;
constexpr i64 kE2Big = -7;

// A caller that asks for a new namespace or a pidfd must not get an ordinary
// child and a success code.
void TestCloneRefusesFlagsItDoesNotImplement()
{
    using namespace duetos::subsystems::linux::internal;

    u64 all = 0;
    for (const u64 flag : kNamespaceFlags)
    {
        all |= flag;
        Reset();
        EXPECT_EQ(DoClone(flag | 17u, 0, 0, 0, 0), kEINVAL);
        EXPECT_EQ(DoClone(flag, 0, 0, 0, 0), kEINVAL);
        EXPECT_EQ(DoClone(flag | kCloneVm | kCloneVfork | 17u, 0, 0, 0, 0), kEINVAL);
        EXPECT_EQ(DoClone(flag | kThreadShape, 0x7FFF0000ull, 0, 0, 0), kEINVAL);
        EXPECT_EQ(g_fork_calls, 0);
        EXPECT_EQ(g_thread_creations, 0);
    }
    Reset();
    EXPECT_EQ(DoClone(all | 17u, 0, 0, 0, 0), kEINVAL);
    EXPECT_EQ(DoClone(0x10000000ull | 0x40000000ull | 0x00020000ull | 17u, 0, 0, 0, 0), kEINVAL);
    EXPECT_EQ(DoClone(kClonePidfd | 17u, 0, 0, 0, 0), kEINVAL);
    EXPECT_EQ(DoClone(kClonePidfd | kThreadShape, 0x7FFF0000ull, 0, 0, 0), kEINVAL);
    EXPECT_EQ(g_fork_calls, 0);
    EXPECT_EQ(g_thread_creations, 0);

    // In clone(2) the low byte is the exit signal, so 0x80 there is part of
    // a signal number and not CLONE_NEWTIME.
    Reset();
    EXPECT_EQ(DoClone(0x80u | 17u, 0, 0, 0, 0), 101);
    EXPECT_EQ(DoClone(0xFFu, 0, 0, 0, 0), 101);
    EXPECT_EQ(g_fork_calls, 2);

    // CLONE_PARENT makes a sibling, whose exit the caller's parent waits for;
    // CLONE_PTRACE hands the child to the caller's tracer. An ordinary child
    // is neither.
    for (const u64 flag : {u64(0x00008000), u64(0x00002000)})
    {
        Reset();
        EXPECT_EQ(DoClone(flag | 17u, 0, 0, 0, 0), kEINVAL);
        EXPECT_EQ(DoClone(flag | kCloneVm | kCloneVfork | 17u, 0, 0, 0, 0), kEINVAL);
        EXPECT_EQ(DoClone(flag | kThreadShape, 0x7FFF0000ull, 0, 0, 0), kEINVAL);
        EXPECT_EQ(g_fork_calls, 0);
        EXPECT_EQ(g_thread_creations, 0);
    }
    // CLONE_UNTRACED and CLONE_DETACHED ask for what is so anyway, CLONE_IO
    // for an I/O scheduler hint: nothing the caller can miss.
    Reset();
    EXPECT_EQ(DoClone(0x00800000ull | 0x00400000ull | 0x80000000ull | 17u, 0, 0, 0, 0), 101);
    EXPECT_EQ(g_fork_calls, 1);

    // Every neighbour bit of the refused ones still works.
    Reset();
    EXPECT_EQ(DoClone(kCloneSettls | kCloneParentSettid | kCloneChildCleartid | kCloneChildSettid | 17u, 0, 0, 0, 0),
              101);
    EXPECT_EQ(g_fork_calls, 1);
    EXPECT_EQ(DoClone(kThreadShape | kCloneSettls, 0x7FFF0000ull, 0, 0, 0), static_cast<i64>(g_created_tid));
    EXPECT_EQ(g_thread_creations, 1);
}

struct Clone3Args
{
    u64 flags;
    u64 pidfd;
    u64 child_tid;
    u64 parent_tid;
    u64 exit_signal;
    u64 stack;
    u64 stack_size;
    u64 tls;
    u64 set_tid;
    u64 set_tid_size;
    u64 cgroup;
    u64 later[2]; // what a newer libc might append
};
static_assert(sizeof(Clone3Args) == 104);

i64 Clone3(const Clone3Args& args, u64 size)
{
    return duetos::subsystems::linux::internal::DoClone3(reinterpret_cast<u64>(&args), size);
}

void TestClone3RefusesWhatItDoesNotImplement()
{
    using namespace duetos::subsystems::linux::internal;

    // The three published sizes of struct clone_args fork as before.
    Reset();
    Clone3Args args{};
    args.exit_signal = 17;
    EXPECT_EQ(Clone3(args, 64), 101);
    EXPECT_EQ(Clone3(args, 80), 101);
    EXPECT_EQ(Clone3(args, 88), 101);
    EXPECT_EQ(g_fork_calls, 3);

    // A larger struct is fine while the part we do not know is zero ...
    EXPECT_EQ(Clone3(args, sizeof(args)), 101);
    EXPECT_EQ(g_fork_calls, 4);
    // ... and E2BIG when it carries something, in its first or its last byte.
    args.later[0] = 1;
    EXPECT_EQ(Clone3(args, sizeof(args)), kE2Big);
    EXPECT_EQ(Clone3(args, 88), 101); // not covered by the size the caller gave
    args.later[0] = 0;
    args.later[1] = 1ull << 56;
    EXPECT_EQ(Clone3(args, sizeof(args)), kE2Big);
    EXPECT_EQ(Clone3(args, 96), 101);
    args.later[1] = 0;
    EXPECT_EQ(g_fork_calls, 6);

    // Sizes: below the first version, and above a page.
    Reset();
    EXPECT_EQ(Clone3(args, 0), kEINVAL);
    EXPECT_EQ(Clone3(args, 63), kEINVAL);
    EXPECT_EQ(Clone3(args, 4097), kE2Big);
    EXPECT_EQ(Clone3(args, ~0ull), kE2Big);
    EXPECT_EQ(duetos::subsystems::linux::internal::DoClone3(0, 64), kEINVAL);
    g_fault_user_src = &args;
    EXPECT_EQ(Clone3(args, 64), kEFAULT);
    g_fault_user_src = nullptr;
    EXPECT_EQ(g_fork_calls, 0);

    // Flags.
    u64 refused[] = {
        0x200000000ull, // CLONE_INTO_CGROUP
        0x100000000ull, // CLONE_CLEAR_SIGHAND
        0x80ull,        // CLONE_NEWTIME
        17ull,          // an exit signal belongs in exit_signal
        kClonePidfd,
        1ull << 34, // first bit Linux does not define
        1ull << 63,
    };
    for (const u64 flag : refused)
    {
        Reset();
        Clone3Args bad{};
        bad.flags = flag;
        bad.exit_signal = 17;
        EXPECT_EQ(Clone3(bad, 88), kEINVAL);
        EXPECT_EQ(Clone3(bad, 64), kEINVAL);
        EXPECT_EQ(g_fork_calls, 0);
    }
    for (const u64 flag : kNamespaceFlags)
    {
        Reset();
        Clone3Args bad{};
        bad.flags = flag;
        EXPECT_EQ(Clone3(bad, 64), kEINVAL);
        EXPECT_EQ(g_fork_calls, 0);
    }

    // CLONE_DETACHED: ignored by clone, refused by clone3 (clone3_args_valid).
    Reset();
    Clone3Args detached{};
    detached.exit_signal = 17;
    detached.flags = 0x00400000ull;
    EXPECT_EQ(Clone3(detached, 64), kEINVAL);
    EXPECT_EQ(Clone3(detached, 88), kEINVAL);
    EXPECT_EQ(g_fork_calls, 0);
    detached.flags = 0x00800000ull | 0x80000000ull; // CLONE_UNTRACED, CLONE_IO
    EXPECT_EQ(Clone3(detached, 88), 101);
    EXPECT_EQ(g_fork_calls, 1);

    // exit_signal: a signal number, and none for a thread (Linux
    // copy_clone_args_from_user, clone3_args_valid).
    for (const u64 signal : {u64(65), u64(0xFF), u64(0x100), u64(17) | (1ull << 32), ~u64(0)})
    {
        Reset();
        Clone3Args bad{};
        bad.exit_signal = signal;
        EXPECT_EQ(Clone3(bad, 88), kEINVAL);
        EXPECT_EQ(g_fork_calls, 0);
    }
    for (const u64 signal : {u64(0), u64(1), u64(17), u64(64)})
    {
        Reset();
        Clone3Args good{};
        good.exit_signal = signal;
        EXPECT_EQ(Clone3(good, 88), 101);
        EXPECT_EQ(g_fork_calls, 1);
    }

    // set_tid: choosing the child's pid is not implemented.
    Reset();
    Clone3Args tid{};
    u32 wanted_pid = 7;
    tid.set_tid = reinterpret_cast<u64>(&wanted_pid);
    tid.set_tid_size = 1;
    EXPECT_EQ(Clone3(tid, 80), kEINVAL);
    EXPECT_EQ(Clone3(tid, 88), kEINVAL);
    tid.set_tid = 0;
    EXPECT_EQ(Clone3(tid, 80), kEINVAL); // a size without an array
    tid.set_tid_size = ~0ull;
    EXPECT_EQ(Clone3(tid, 80), kEINVAL);
    tid.set_tid_size = 0;
    tid.set_tid = reinterpret_cast<u64>(&wanted_pid);
    EXPECT_EQ(Clone3(tid, 80), kEINVAL); // an array without a size
    EXPECT_EQ(g_fork_calls, 0);
    EXPECT_EQ(Clone3(tid, 72), kEINVAL); // the size covers the array pointer only
    EXPECT_EQ(g_fork_calls, 0);
    // The caller's size says a field is not there: not read.
    tid.set_tid_size = 1;
    EXPECT_EQ(Clone3(tid, 64), 101);
    tid.set_tid = 0;
    EXPECT_EQ(Clone3(tid, 72), 101);
    EXPECT_EQ(g_fork_calls, 2);

    // A cgroup fd without CLONE_INTO_CGROUP is ignored, as Linux ignores it.
    Reset();
    Clone3Args cg{};
    cg.cgroup = 5;
    EXPECT_EQ(Clone3(cg, 88), 101);
    EXPECT_EQ(g_fork_calls, 1);

    // A thread through clone3 still works, and is refused with a namespace flag.
    Reset();
    alignas(16) static unsigned char stack[4096];
    Clone3Args thr{};
    thr.flags = kThreadShape;
    thr.stack = reinterpret_cast<u64>(stack);
    thr.stack_size = sizeof(stack);
    EXPECT_EQ(Clone3(thr, 88), static_cast<i64>(g_created_tid));
    EXPECT_EQ(g_thread_creations, 1);
    thr.exit_signal = 17; // a thread's end is no signal to anybody
    EXPECT_EQ(Clone3(thr, 88), kEINVAL);
    EXPECT_EQ(g_thread_creations, 1);
    thr.exit_signal = 0;
    thr.flags = kThreadShape | 0x40000000ull;
    EXPECT_EQ(Clone3(thr, 88), kEINVAL);
    EXPECT_EQ(g_thread_creations, 1);
}

} // namespace

int main()
{
    TestCloneFlagsB36();
    TestCloneFastExitCleartidB37();
    TestCloneRefusesFlagsItDoesNotImplement();
    TestClone3RefusesWhatItDoesNotImplement();
    return duetos_host_test::finish_main("linux_clone_w3ubh");
}
