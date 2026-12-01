/*
 * Linux clone(2) — v0.
 *
 * Scope: CLONE_THREAD same-AS thread create only. The flag set
 * libc/pthread emits for pthread_create is:
 *
 *   CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
 *   CLONE_THREAD | CLONE_SYSVSEM | CLONE_SETTLS |
 *   CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID
 *
 * We require CLONE_THREAD + CLONE_VM (the two that actually
 * change the kernel-side semantics — same task-group, same AS).
 * Everything else is accepted-but-treated-as-default — the
 * subsystem v0 doesn't yet have the machinery (file-descriptor
 * tables shared by reference, signal-handler arrays shared,
 * SysV-semaphore undo lists, futex wake-on-exit) to honour the
 * remaining flags as anything other than the no-op default that
 * a single-AS / single-fd-table model already implements.
 *
 * fork() uses a separate address space with an eager page copy (COW remains
 * a bounded follow-up). execve() performs an in-place transactional image
 * replacement through the shared loader path.
 *
 * Threading model: the new Task shares the calling Process —
 * same caps, same PID (in the Linux task-group sense), same AS,
 * same handles. It gets a fresh kernel stack via SchedCreateUser
 * + a caller-supplied user stack (the `child_stack` arg). On
 * iretq the child sees rax = 0 (matching Linux's "child gets 0
 * from clone"); the parent sees the new task's TID in rax.
 */

#include "subsystems/linux/syscall_internal.h"
#include "subsystems/linux/fanotify.h"
#include "subsystems/linux/inotify.h"
#include "subsystems/linux/signal_deliver.h"
#include "subsystems/linux/syscall_async_io.h"
#include "subsystems/linux/syscall_pipe.h"
#include "subsystems/linux/syscall_socket.h"

#include "arch/x86_64/gdt.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "arch/x86_64/usermode.h"
#include "core/panic.h"
#include "cpu/percpu.h"
#include "mm/address_space.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "util/string.h"
#include "sched/sched.h"

namespace duetos::subsystems::linux::internal
{

namespace
{

// Hot subset of the Linux clone flag bits we discriminate on.
// CLONE_VM (0x100) + CLONE_THREAD (0x10000) are required;
// CLONE_PARENT_SETTID (0x100000) toggles the *ptid write-back.
constexpr u64 kCloneVm = 0x00000100;
constexpr u64 kCloneFs = 0x00000200;
constexpr u64 kCloneFiles = 0x00000400;
constexpr u64 kCloneSighand = 0x00000800;
constexpr u64 kCloneThread = 0x00010000;
constexpr u64 kCloneParentSettid = 0x00100000;

// Heap-allocated descriptor handed from DoClone to the kernel-
// side entry function. The entry function reads it, frees it,
// and iretq's into ring 3 — there is no kernel-side return path
// to free it on, so the entry function MUST free before iretq
// (matching Ring3ThreadEntry's contract).
struct LinuxCloneDesc
{
    u64 user_rip; // parent's saved rip (instruction after int 0x80)
    u64 user_rsp; // caller-supplied child_stack
    u64 user_gs_base;
};

[[noreturn]] void LinuxCloneEntry(void* arg)
{
    // Mirror Ring3ThreadEntry's preamble: pin the new task's
    // kernel stack into the TSS (so subsequent syscalls from
    // this ring-3 thread land on the right kernel stack)
    // before iretq.
    const u64 kstack_top = sched::SchedCurrentKernelStackTop();
    if (kstack_top == 0)
    {
        // See win32 Ring3ThreadEntry for the rationale: debug
        // hard-panics; release frees the descriptor and routes
        // this single task to SchedExit, leaving the rest of the
        // kernel running.
        ::duetos::core::DebugPanicOrWarn("linux/clone", "SchedCurrentKernelStackTop returned 0");
        if (arg != nullptr)
        {
            mm::KFree(arg);
        }
        sched::SchedExit();
    }
    arch::TssSetRsp0(kstack_top);
    cpu::CurrentCpu()->kernel_rsp = kstack_top;

    if (arg == nullptr)
    {
        ::duetos::core::DebugPanicOrWarn("linux/clone", "LinuxCloneEntry called with null desc");
        sched::SchedExit();
    }

    LinuxCloneDesc d = *static_cast<LinuxCloneDesc*>(arg);
    mm::KFree(arg);

    arch::SerialWrite("[linux/clone] task tid=");
    arch::SerialWriteHex(sched::CurrentTaskId());
    arch::SerialWrite(" entering ring 3 rip=");
    arch::SerialWriteHex(d.user_rip);
    arch::SerialWrite(" rsp=");
    arch::SerialWriteHex(d.user_rsp);
    arch::SerialWrite("\n");

    // EnterUserModeThread zeroes every GPR before iretq except
    // rcx (which it loads from the 4th arg). For Linux clone
    // the child must see rax = 0; EnterUserModeThread's
    // xor eax,eax already gives us that. We pass 0 for the
    // rcx arg — Linux syscall ABI doesn't preserve registers
    // across a syscall boundary, so the child sees a clean
    // register file (matches glibc's clone wrapper, which
    // restores any state it needs from the user stack).
    arch::EnterUserModeThread(d.user_rip, d.user_rsp, d.user_gs_base, /*user_rcx=*/0);
}

} // namespace

i64 DoFork()
{
    using ::duetos::core::Process;
    Process* parent = core::CurrentProcess();
    if (parent == nullptr)
        return kEPERM;
    core::CapSet child_caps = core::CapSetEmpty();
    core::CapSet child_ceiling = core::CapSetEmpty();
    core::CapSet spawn_authority = core::CapSetEmpty();
    if (!core::ProcessCaptureSpawnAuthority(parent, 1ULL << core::kCapSpawnThread, &child_caps, &child_ceiling,
                                            &spawn_authority))
    {
        core::RecordSandboxDenial(core::kCapSpawnThread);
        return kEPERM;
    }
    const u64 child_tick_budget = core::ProcessTickBudgetSnapshot(parent);
    if (child_tick_budget == 0)
        return kEPERM;
    // RLIMIT_NPROC and the fixed relation table are one atomic admission
    // decision at registration time. A sentinel soft limit means only the
    // kernel's bounded relation capacity applies. This early zero check avoids
    // cloning an address space when admission can never succeed; concurrent
    // forks are serialized by the parent relation lock below.
    const u64 configured_child_limit = __atomic_load_n(&parent->linux_rlimit_nproc_cur, __ATOMIC_ACQUIRE);
    const u64 child_limit =
        configured_child_limit == 0xFFFFFFFFFFFFFFFFull ? Process::kLinuxChildRelationCap : configured_child_limit;
    if (child_limit == 0)
        return kEAGAIN;
    sched::Task* current = sched::CurrentTask();
    arch::TrapFrame* parent_tf = sched::SchedFindUserTrapFrame(current);
    if (parent_tf == nullptr || !LinuxIsCanonicalUserVa(parent_tf->rip) || !LinuxIsCanonicalUserVa(parent_tf->rsp))
        return kEINVAL;

    // Allocate child AS as a deep copy of the parent. Pages are
    // duplicated frame-by-frame with parent PTE flags preserved
    // (W^X stays intact). No COW yet — sub-GAP.
    auto child_as_r = mm::AddressSpaceFork(parent->as);
    mm::AddressSpace* child_as = child_as_r.has_value() ? child_as_r.value() : nullptr;
    if (child_as == nullptr)
        return kENOMEM;

    // Build the child Process. Inherit caps, root, code_va,
    // stack_va, tick_budget. fd table + win32 handle tables
    // start fresh — fd inheritance + CLOEXEC handling deferred.
    Process* child = core::ProcessCreate(parent->name, child_as, child_caps, parent->root, parent->user_code_va,
                                         parent->user_stack_va, child_tick_budget, child_ceiling);
    if (child == nullptr)
    {
        mm::AddressSpaceRelease(child_as);
        return kENOMEM;
    }
    child->abi_flavor = parent->abi_flavor;
    child->user_gs_base = parent->user_gs_base;
    child->linux_brk_base = parent->linux_brk_base;
    child->linux_brk_current = parent->linux_brk_current;
    // The parent may have sibling tasks claiming automatic VM/Section ranges.
    // Snapshot atomically; the child is still unpublished and may be assigned
    // directly.
    child->linux_mmap_cursor = ::duetos::core::ProcessMmapCursorSnapshot(parent);
    // POSIX fork(2): the child inherits the parent's signal mask
    // and sigaction table; the pending-signal set is cleared. Snapshot under
    // g_signal_deliver_lock so concurrent CLONE_THREAD sigaction/sigprocmask
    // calls cannot produce a torn disposition in the child.
    LinuxSignalInheritForFork(parent, child);
    // Pending signals MUST start empty per POSIX.
    child->linux_pending_signals = 0;
    // fd inheritance is one failure-atomic export/import transaction. Every
    // transferable descriptor shares its retained KFile/OFD identity with the
    // child, including the FD_CLOEXEC bit. Process-owned directory snapshots
    // (state 11) are filtered while still represented as private transfer
    // receipts, before any child slot is published; they can therefore never
    // expose a parent win32_dirs[] index through the child table.
    if (!core::LinuxFdInheritFromParent(parent, child))
    {
        core::ProcessRelease(child);
        return kENOMEM;
    }
    // Hand a LinuxCloneDesc to the existing LinuxCloneEntry —
    // it iretq's into ring-3 with rax = 0 (EnterUserModeThread's
    // built-in scrub), exactly the contract Linux fork wants for
    // the child.
    auto* desc = static_cast<LinuxCloneDesc*>(mm::KMalloc(sizeof(LinuxCloneDesc)));
    if (desc == nullptr)
    {
        // Process is mid-flight; release it. ProcessRelease does
        // the AS release transitively.
        core::ProcessRelease(child);
        return kENOMEM;
    }
    // Zero-init: KMalloc returns 0xDE-poisoned bytes; any field
    // not assigned below would carry the poison. Same pattern as
    // ProcessCreate / SchedCreateInternal / AddressSpaceCreate.
    // See wiki/tooling/Coding-Standards.md (kmalloc zero-init).
    memset(desc, 0, sizeof(LinuxCloneDesc));
    desc->user_rip = parent_tf->rip;
    desc->user_rsp = parent_tf->rsp;
    desc->user_gs_base = parent->user_gs_base;

    // Reserve the durable parent-owned row before SchedCreateUser can publish
    // the child on another CPU. Capacity and RLIMIT_NPROC are fail-closed. If
    // scheduler allocation/publication later fails, SchedCreateUser consumes
    // the child's reference and Process Private teardown atomically removes
    // this Live row, advances the event sequence, wakes waiters, and releases
    // the child's strong parent identity edge.
    if (!core::ProcessRegisterLinuxChildRelation(parent, child, child_limit))
    {
        mm::KFree(desc);
        core::ProcessRelease(child);
        return kEAGAIN;
    }

    static char s_name[16] = {'l', 'x', '-', 'f', 'o', 'r', 'k', 0};
    const u64 child_pid = child->pid;
    const sched::TaskCreateResult result = sched::SchedCreateUser(&LinuxCloneEntry, desc, s_name, child);
    if (!result.created)
    {
        mm::KFree(desc);
        return kENOMEM;
    }

    arch::SerialWrite("[linux/fork] parent pid=");
    arch::SerialWriteHex(parent->pid);
    arch::SerialWrite(" -> child pid=");
    arch::SerialWriteHex(child_pid);
    arch::SerialWrite("\n");
    return static_cast<i64>(child_pid);
}

i64 DoClone(u64 flags, u64 child_stack, u64 ptid_user, u64 ctid_user, u64 tls)
{
    using ::duetos::core::Process;
    (void)ctid_user; // CLONE_CHILD_CLEARTID + futex wake-on-exit not wired in v0
    (void)tls;       // CLONE_SETTLS not wired in v0 (no per-task fs_base ledger)

    Process* proc = core::CurrentProcess();
    if (proc == nullptr)
        return kEPERM;
    if (!core::ProcessHasCap(proc, core::kCapSpawnThread))
    {
        core::RecordSandboxDenial(core::kCapSpawnThread);
        return kEPERM;
    }

    // POSIX/Linux invariants on flag combinations. Real Linux returns
    // -EINVAL when any of these "must-pair" flags appears without
    // CLONE_VM (because they only make sense for an in-process
    // thread). Without this gate a caller could pass
    // `CLONE_SIGHAND` alone, hit the fork-style path, and end up with
    // a child that the caller believed was a thread — confusing
    // semantics that a future SMP scheduler refactor could turn into
    // an exploitable inconsistency.
    if ((flags & kCloneVm) == 0)
    {
        constexpr u64 kRequiresVm = kCloneSighand | kCloneThread | kCloneFs | kCloneFiles;
        if ((flags & kRequiresVm) != 0)
            return kEINVAL;
    }

    // CLONE_THREAD-not-set is the fork-style call: new AS, new
    // process. DoFork already does that — route there. We
    // discard ptid_user / child_stack / tls in the fork path
    // (DoFork inherits the parent's values); a future slice can
    // honour CLONE_PARENT_SETTID and the child_stack remap.
    if ((flags & (kCloneThread | kCloneVm)) != (kCloneThread | kCloneVm))
    {
        (void)ptid_user;
        (void)child_stack;
        return DoFork();
    }
    if (!LinuxValidateCloneStack(child_stack))
        return kEINVAL; // must be non-zero, 16-byte aligned, and canonical user VA
    // Honour zero RLIMIT_NPROC upfront; CreateUserTask also enforces the hard
    // per-process live-task ceiling atomically under g_sched_lock.
    if (__atomic_load_n(&proc->linux_rlimit_nproc_cur, __ATOMIC_ACQUIRE) == 0)
        return kEAGAIN;

    // Parent's saved rip lives on the syscall trap frame.
    // SchedFindUserTrapFrame returns the outermost user→kernel
    // frame for the current task — same helper §11.7 thread-
    // hijack uses to read another task's saved rip / rsp.
    sched::Task* current = sched::CurrentTask();
    arch::TrapFrame* parent_tf = sched::SchedFindUserTrapFrame(current);
    if (parent_tf == nullptr || !LinuxIsCanonicalUserVa(parent_tf->rip))
        return kEINVAL;

    auto* desc = static_cast<LinuxCloneDesc*>(mm::KMalloc(sizeof(LinuxCloneDesc)));
    if (desc == nullptr)
        return kENOMEM;
    // Zero-init — KMalloc returns poisoned bytes (see
    // wiki/tooling/Coding-Standards.md).
    memset(desc, 0, sizeof(LinuxCloneDesc));
    desc->user_rip = parent_tf->rip;
    desc->user_rsp = child_stack;
    desc->user_gs_base = proc->user_gs_base;

    // Retain the process — the new Task shares the AS + caps +
    // handles. The scheduler's reaper drops the refcount when
    // the task hits Dead.
    core::ProcessRetain(proc);

    static char s_name[16] = {'l', 'x', '-', 'c', 'l', 'o', 'n', 'e', 0, 0, 0, 0, 0, 0, 0, 0};
    const sched::TaskCreateResult result = sched::SchedCreateUser(&LinuxCloneEntry, desc, s_name, proc);
    if (!result.created)
    {
        mm::KFree(desc);
        // ProcessRetain consumed by SchedCreateUser's denial
        // branch (ProcessRelease there) on failure. Return -EAGAIN
        // per clone(2) when per-process task limits or OOM reject creation.
        return kEAGAIN;
    }

    const u64 child_tid = result.tid;

    // CLONE_PARENT_SETTID — write the new TID through to the
    // caller's *ptid before the parent's syscall returns. If
    // the user pointer is bad we still proceed; the child has
    // been created by the time we'd hit this write, and EFAULT
    // here would leak a thread.
    if ((flags & kCloneParentSettid) != 0 && ptid_user != 0)
    {
        u32 tid_u32 = static_cast<u32>(child_tid);
        // ptid writeback failure is intentionally dropped — see the
        // comment immediately above. A return-with-error here would
        // leak the just-created child thread; the caller can still
        // discover the tid through the syscall's positive return
        // value (clone() returns the child tid to the parent).
        (void)mm::CopyToUser(reinterpret_cast<void*>(ptid_user), &tid_u32, sizeof(tid_u32));
    }

    arch::SerialWrite("[linux/clone] parent pid=");
    arch::SerialWriteHex(proc->pid);
    arch::SerialWrite(" -> child tid=");
    arch::SerialWriteHex(child_tid);
    arch::SerialWrite(" stack=");
    arch::SerialWriteHex(child_stack);
    arch::SerialWrite(" flags=");
    arch::SerialWriteHex(flags);
    arch::SerialWrite("\n");

    return static_cast<i64>(child_tid);
}

// =============================================================
// clone3 — extended clone with the args bundled in a struct
// `clone_args`. Translate the new shape into the classic
// 5-arg clone() and let DoClone do the work.
//
// struct clone_args (Linux 5.3+, first 8 fields = 64 bytes):
//   u64 flags
//   u64 pidfd               (out, ignored in v0)
//   u64 child_tid           (CLONE_CHILD_SETTID)
//   u64 parent_tid          (CLONE_PARENT_SETTID)
//   u64 exit_signal
//   u64 stack
//   u64 stack_size
//   u64 tls
//
// Newer fields (set_tid, set_tid_size, cgroup) are advisory
// extensions ignored here.
// =============================================================

i64 DoClone3(u64 user_args, u64 size)
{
    constexpr u64 kMinSize = 64;
    if (user_args == 0 || size < kMinSize)
        return kEINVAL;

    struct CloneArgs
    {
        u64 flags;
        u64 pidfd;
        u64 child_tid;
        u64 parent_tid;
        u64 exit_signal;
        u64 stack;
        u64 stack_size;
        u64 tls;
    } args = {};

    const u64 to_copy = size < sizeof(args) ? size : sizeof(args);
    if (!mm::CopyFromUser(&args, reinterpret_cast<const void*>(user_args), to_copy))
        return kEFAULT;

    // Classic clone wants child_stack as the TOP of the new
    // stack region. clone3 gives stack base + stack_size; compute
    // the top with overflow and canonical lower-half validation so
    // stack + stack_size can never wrap or enter non-canonical space.
    u64 child_stack = 0;
    if (!LinuxComputeClone3StackTop(args.stack, args.stack_size, &child_stack))
        return kEINVAL;
    return DoClone(args.flags, child_stack, args.parent_tid, args.child_tid, args.tls);
}

} // namespace duetos::subsystems::linux::internal
