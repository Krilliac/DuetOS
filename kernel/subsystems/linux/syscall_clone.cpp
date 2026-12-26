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
 * fork() uses a separate copy-on-write address space (mm/cow.h). vfork and
 * CLONE_VFORK take the same COW fork, and the calling thread sleeps until the
 * child execs or exits (VforkWaitForChild). CLONE_VM alone, or CLONE_THREAD
 * without CLONE_VM, is -EINVAL. execve() performs an in-place transactional
 * image replacement through the shared loader path.
 *
 * Threading model: the new Task shares the calling Process —
 * same caps, same PID (in the Linux task-group sense), same AS,
 * same handles. It gets a fresh kernel stack via SchedCreateUser
 * + a caller-supplied user stack (the `child_stack` arg). On
 * iretq the child sees rax = 0 (matching Linux's "child gets 0
 * from clone"); the parent sees the new task's TID in rax.
 */

#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/syscall_internal.h"
#include "subsystems/linux/fanotify.h"
#include "subsystems/linux/inotify.h"
#include "subsystems/linux/linux_exit_work.h"
#include "subsystems/linux/signal_deliver.h"
#include "subsystems/linux/syscall_async_io.h"
#include "subsystems/linux/syscall_pipe.h"
#include "subsystems/linux/syscall_socket.h"

#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "arch/x86_64/usermode.h"
#include "core/panic.h"
#include "mm/address_space.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "mm/uaccess_bounds.h"
#include "proc/process.h"
#include "util/string.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

namespace duetos::subsystems::linux::internal
{

namespace
{

// Hot subset of the Linux clone flag bits we discriminate on.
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

u64 ReadMsrFsBase()
{
    constexpr u32 kMsrFsBase = 0xC0000100;
    u32 lo = 0;
    u32 hi = 0;
    asm volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(kMsrFsBase));
    return (static_cast<u64>(hi) << 32) | static_cast<u64>(lo);
}

arch::ForkUserFrame CaptureForkFrame(const arch::TrapFrame* parent_tf, u64 child_rsp, u64 fs_base, u64 gs_base)
{
    arch::ForkUserFrame f{};
    f.rax = 0; // fork()/clone() returns 0 in child
    f.rbx = parent_tf->rbx;
    f.rcx = parent_tf->rcx;
    f.rdx = parent_tf->rdx;
    f.rsi = parent_tf->rsi;
    f.rdi = parent_tf->rdi;
    f.rbp = parent_tf->rbp;
    f.r8 = parent_tf->r8;
    f.r9 = parent_tf->r9;
    f.r10 = parent_tf->r10;
    f.r11 = parent_tf->r11;
    f.r12 = parent_tf->r12;
    f.r13 = parent_tf->r13;
    f.r14 = parent_tf->r14;
    f.r15 = parent_tf->r15;
    f.rip = parent_tf->rip;
    f.rsp = child_rsp;
    f.rflags = parent_tf->rflags;
    f.fs_base = fs_base;
    f.gs_base = gs_base;
    return f;
}

bool WriteU32ToAddressSpace(mm::AddressSpace* as, u64 user_va, u32 value)
{
    if (as == nullptr || user_va == 0 || user_va >= kUserHalfMaxExclusive - sizeof(value))
        return false;
    u8 bytes[4];
    bytes[0] = static_cast<u8>(value & 0xFFu);
    bytes[1] = static_cast<u8>((value >> 8) & 0xFFu);
    bytes[2] = static_cast<u8>((value >> 16) & 0xFFu);
    bytes[3] = static_cast<u8>((value >> 24) & 0xFFu);
    u64 off = 0;
    while (off < sizeof(bytes))
    {
        const u64 cur_va = user_va + off;
        const u64 page_rem = mm::kPageSize - (cur_va & (mm::kPageSize - 1));
        const u64 chunk = (sizeof(bytes) - off < page_rem) ? (sizeof(bytes) - off) : page_rem;
        if (!mm::AddressSpaceWriteUserMemory(as, cur_va, bytes + off, chunk))
            return false;
        off += chunk;
    }
    return true;
}

// Heap-allocated descriptor handed from DoFork / DoClone to the
// kernel-side entry function. The entry function copies it onto its
// kernel stack, frees it, and iretq's into ring 3 — there is no
// kernel-side return path to free it on, so the entry function MUST
// free before iretq (matching Ring3ThreadEntry's contract).
struct LinuxCloneDesc
{
    arch::ForkUserFrame frame;
    u64 clear_child_tid_va; // non-zero iff CLONE_CHILD_CLEARTID
    u64 child_settid_va;    // non-zero iff CLONE_CHILD_SETTID (thread clone)
};

// SchedCreateUserPrepared initializer for CLONE_THREAD: runs while the new
// Task is still private (before it can run or exit), so the cgroup ledger row
// carries the tid the exit hook will look up and the new thread inherits the
// creator's exact blocked-signal set before any signal can target it.
struct CloneThreadInitContext
{
    u32 cgroup_slot;
    u64 creator_blocked;
};

void BindCloneThreadInit(sched::Task* task, void* context)
{
    const auto* ctx = static_cast<const CloneThreadInitContext*>(context);
    LinuxCgroupBindThreadCharge(ctx->cgroup_slot, sched::TaskId(task));
    LinuxCloneInitThreadSignalState(task, ctx->creator_blocked);
}

// SchedCreateUserPrepared initializer for fork: seeds the child's initial Task
// with the forking thread's blocked-signal set while still private.
void InitForkChildSignalState(sched::Task* task, void* context)
{
    LinuxCloneInitThreadSignalState(task, *static_cast<const u64*>(context));
}

[[noreturn]] void LinuxCloneEntry(void* arg)
{
    // Mirror Ring3ThreadEntry's preamble: pin the new task's
    // kernel stack into the TSS (so subsequent syscalls from
    // this ring-3 thread land on the right kernel stack)
    // before iretq. IRQs are masked across the read and both stores
    // inside the helper (this runs with IF=1).
    const u64 kstack_top = sched::SchedPublishCurrentKernelStackTop();
    if (kstack_top == 0)
    {
        // See win32 Ring3ThreadEntry for the rationale: debug
        // hard-panics; release frees the descriptor and routes
        // this single task to SchedExit, leaving the rest of the
        // kernel running.
        ::duetos::core::DebugPanicOrWarn("linux/clone", "SchedPublishCurrentKernelStackTop returned 0");
        if (arg != nullptr)
        {
            mm::KFree(arg);
        }
        sched::SchedExit();
    }

    if (arg == nullptr)
    {
        ::duetos::core::DebugPanicOrWarn("linux/clone", "LinuxCloneEntry called with null desc");
        sched::SchedExit();
    }

    LinuxCloneDesc d = *static_cast<LinuxCloneDesc*>(arg);
    mm::KFree(arg);

    const u64 my_tid = sched::CurrentTaskId();
    if (d.child_settid_va != 0)
    {
        const u32 tid_u32 = static_cast<u32>(my_tid);
        (void)mm::CopyToUser(reinterpret_cast<void*>(d.child_settid_va), &tid_u32, sizeof(tid_u32));
    }
    sched::SchedLinuxClearChildTidStore(sched::CurrentTask(), d.clear_child_tid_va);

    arch::SerialWrite("[linux/clone] task tid=");
    arch::SerialWriteHex(my_tid);
    arch::SerialWrite(" entering ring 3 rip=");
    arch::SerialWriteHex(d.frame.rip);
    arch::SerialWrite(" rsp=");
    arch::SerialWriteHex(d.frame.rsp);
    arch::SerialWrite("\n");

    // Restore full user register snapshot (all 15 GPRs with rax=0,
    // sanitized RFLAGS, MSR_FS_BASE, MSR_GS_BASE) so both fork()
    // children and clone() threads preserve callee-saved GPRs and TLS.
    arch::EnterUserModeForkFrame(&d.frame);
}

// ---- CLONE_VFORK completion (Linux vfork_done) ----
// One row per in-flight vfork: child pid and whether the child has exec'd or
// exited (LinuxVforkRelease). Reserved before SchedCreateUserPrepared can run
// and freed on every exit path by ScopedVforkSlot. Leaf lock only.
constexpr u32 kVforkSlotCap = 64;

struct VforkSlot
{
    u64 child_pid;
    bool in_use;
    bool released;
};

constinit VforkSlot g_vfork_slots[kVforkSlotCap] = {};

constinit sync::SpinLock g_vfork_lock = {
    .next_ticket = 0,
    .now_serving = 0,
    .owner_cpu = 0xFFFFFFFFu,
    .class_id = sync::kLockClassLinuxVfork,
};

i32 VforkReserve(u64 child_pid)
{
    sync::SpinLockGuard guard(g_vfork_lock);
    for (u32 i = 0; i < kVforkSlotCap; ++i)
    {
        if (g_vfork_slots[i].in_use)
            continue;
        g_vfork_slots[i] = VforkSlot{child_pid, true, false};
        return static_cast<i32>(i);
    }
    return -1;
}

bool VforkReleased(u32 slot)
{
    sync::SpinLockGuard guard(g_vfork_lock);
    return g_vfork_slots[slot].released;
}

void VforkFree(u32 slot)
{
    sync::SpinLockGuard guard(g_vfork_lock);
    g_vfork_slots[slot] = VforkSlot{};
}

struct ScopedVforkSlot
{
    i32 slot = -1;
    ScopedVforkSlot() = default;
    ~ScopedVforkSlot()
    {
        if (slot >= 0)
            VforkFree(static_cast<u32>(slot));
    }
    ScopedVforkSlot(const ScopedVforkSlot&) = delete;
    ScopedVforkSlot& operator=(const ScopedVforkSlot&) = delete;
};

// Linux wait_for_vfork_done(): sleep until the child execs or exits
// (authoritative LinuxVforkRelease, with SchedFindProcessByPidRetained as
// secondary fallback). Killable, not signal-interruptible: a handled signal
// stays pending until the vfork syscall returns.
void VforkWaitForChild(core::Process* parent, u32 slot, u64 child_pid)
{
    for (;;)
    {
        if (VforkReleased(slot))
            return;
        {
            core::ScopedProcessRef child(sched::SchedFindProcessByPidRetained(child_pid));
            if (!child)
                return;
        }
        // GAP: parent re-checks once per scheduler tick (no completion
        // waitqueue), so release latency is up to 10 ms -- revisit with a
        // per-child completion waitqueue.
        const LinuxWaitResult r = LinuxInterruptibleWait(parent, sched::SchedNowTicks() + 1);
        if (r == LinuxWaitResult::Cancelled)
            return;
        if (r == LinuxWaitResult::Interrupted)
            sched::SchedSleepTicks(1); // avoid spinning when a handled signal is pending
    }
}

} // namespace

i64 DoFork(u64 clone_flags, u64 child_stack, u64 ptid_user, u64 ctid_user, u64 tls)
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
    // The child's AS copies the parent's frame budget (AddressSpaceForkMutationLocked);
    // its tick budget is the parent's REMAINING ticks so fork-then-exit cannot
    // renew a CPU cap. Fails closed when nothing remains.
    u64 child_frame_budget_unused = 0;
    u64 child_tick_budget = 0;
    if (!core::ProcessDeriveSpawnBudgets(parent, mm::kFrameBudgetTrusted, &child_frame_budget_unused,
                                         &child_tick_budget))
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
    if (!LinuxCgroupCheckForkAllowed(static_cast<u32>(parent->pid)))
        return kEAGAIN;
    sched::Task* current = sched::CurrentTask();
    arch::TrapFrame* parent_tf = sched::SchedFindUserTrapFrame(current);
    if (parent_tf == nullptr || !LinuxIsCanonicalUserVa(parent_tf->rip) || !LinuxIsCanonicalUserVa(parent_tf->rsp))
        return kEINVAL;

    u64 effective_rsp = parent_tf->rsp;
    if (child_stack != 0)
    {
        if (!LinuxValidateCloneStack(child_stack))
            return kEINVAL;
        effective_rsp = child_stack;
    }

    u64 child_fs_base = ReadMsrFsBase();
    if ((clone_flags & kCloneSettls) != 0)
    {
        if (tls >= kUserHalfMaxExclusive)
            return kEINVAL;
        child_fs_base = tls;
    }

    // Coherent multi-threaded fork() snapshot phase.
    //
    // Lock order: parent->vm_transaction_lock -> parent->as->mutation_lock -> g_sched_lock.
    //   1. `ScopedProcessRuntimeAccess` holds `parent->vm_transaction_lock` and
    //      verifies `Published` + live `as`, excluding concurrent execve,
    //      mmap/munmap/mprotect/brk, Win32 sections, and `SchedCreateUser` (no
    //      new CLONE_THREAD siblings can appear while held).
    //   2. `ScopedParentAsMutationGuard` acquires `parent->as->mutation_lock`
    //      BEFORE suspending siblings so no suspended sibling can remain parked
    //      while holding `mutation_lock` across `AddressSpaceForkMutationLocked`.
    //   3. `ScopedForkSiblingQuiesce` suspends all live siblings and waits
    //      (bounded) for them to park off-CPU, guaranteeing a coherent
    //      point-in-time snapshot of user RAM, brk, vDSO, CWD, security state,
    //      mmap cursor, signals, and fds. On quiescence timeout/refusal it
    //      resumes every sibling and fails closed with `kEAGAIN`.
    //   4. All three guards unwind BEFORE `ProcessRegisterLinuxChildRelation`
    //      (which re-acquires `parent->vm_transaction_lock`) and child release/publish.
    struct ScopedParentAsMutationGuard
    {
        sched::Mutex* lock = nullptr;
        explicit ScopedParentAsMutationGuard(mm::AddressSpace* as)
        {
            if (as != nullptr)
            {
                lock = &as->mutation_lock;
                sched::MutexLock(lock);
            }
        }
        ~ScopedParentAsMutationGuard()
        {
            if (lock != nullptr)
            {
                sched::MutexUnlock(lock);
            }
        }
        ScopedParentAsMutationGuard(const ScopedParentAsMutationGuard&) = delete;
        ScopedParentAsMutationGuard& operator=(const ScopedParentAsMutationGuard&) = delete;
    };

    struct ScopedForkSiblingQuiesce
    {
        sched::ForkSiblingQuiesceSet set{};
        sched::ForkQuiesceStatus status{sched::ForkQuiesceStatus::InvalidArgument};
        explicit ScopedForkSiblingQuiesce(const Process* proc) { status = sched::SchedQuiesceForkSiblings(proc, &set); }
        ~ScopedForkSiblingQuiesce() { sched::SchedResumeForkSiblings(&set); }
        ScopedForkSiblingQuiesce(const ScopedForkSiblingQuiesce&) = delete;
        ScopedForkSiblingQuiesce& operator=(const ScopedForkSiblingQuiesce&) = delete;
    };

    Process* child = nullptr;
    mm::AddressSpace* child_as = nullptr;
    u64 parent_gs_base_snapshot = 0;
    i64 snapshot_error = 0;
    {
        core::ScopedProcessRuntimeAccess parent_runtime(parent);
        if (!parent_runtime)
        {
            return kEAGAIN;
        }
        ScopedParentAsMutationGuard parent_as_mutation(parent->as);
        ScopedForkSiblingQuiesce sibling_quiesce(parent);
        if (sibling_quiesce.status != sched::ForkQuiesceStatus::Ok)
        {
            return kEAGAIN;
        }

        // Allocate the child AS as a copy-on-write fork of the quiesced
        // parent: private pages are shared read-only + kPageUserCow and
        // copied on first write; MAP_SHARED stays shared; JIT and
        // write-leased pages are deep-copied (W^X intact, kPageUserJit stripped).
        auto child_as_r = mm::AddressSpaceForkMutationLocked(parent->as);
        child_as = child_as_r.has_value() ? child_as_r.value() : nullptr;
        if (child_as == nullptr)
        {
            return kENOMEM;
        }

        // Build the child Process while parent siblings remain quiesced so
        // brk, vDSO, CWD, task name, security state, mmap cursor, signals, and
        // fds all reflect one consistent point-in-time snapshot.
        child = core::ProcessCreate(parent->name, child_as, child_caps, parent->root, parent->user_code_va,
                                    parent->user_stack_va, child_tick_budget, child_ceiling);
        if (child == nullptr)
        {
            snapshot_error = kENOMEM;
        }
        else
        {
            parent_gs_base_snapshot = parent->user_gs_base;
            child->abi_flavor = parent->abi_flavor;
            child->user_gs_base = parent_gs_base_snapshot;
            child->linux_brk_base = parent->linux_brk_base;
            child->linux_brk_current = parent->linux_brk_current;
            // Preserve Linux vDSO metadata — AddressSpaceForkMutationLocked
            // already duplicated the vDSO page at the identical VA in child_as.
            child->linux_vdso_base = parent->linux_vdso_base;
            child->linux_vdso_rt_sigreturn_va = parent->linux_vdso_rt_sigreturn_va;
            child->linux_vdso_clock_gettime_va = parent->linux_vdso_clock_gettime_va;
            child->linux_vdso_gettimeofday_va = parent->linux_vdso_gettimeofday_va;
            child->linux_vdso_time_va = parent->linux_vdso_time_va;
            child->linux_vdso_getcpu_va = parent->linux_vdso_getcpu_va;
            // Preserve parent's Linux CWD coherently through the leaf-lock helpers.
            core::LinuxCwdSnapshot cwd_snap{};
            if (core::ProcessSnapshotLinuxCwd(parent, &cwd_snap) && cwd_snap.length > 0)
            {
                (void)core::ProcessReplaceLinuxCwd(child, cwd_snap.path, cwd_snap.length);
            }
            for (u64 i = 0; i < Process::kLinuxTaskNameCap; ++i)
                child->linux_task_name[i] = parent->linux_task_name[i];
            // fork(2): the child's fs state (umask, like the CWD) is a copy.
            LinuxUmaskInheritForFork(parent, child);
            // Preserve monotonic no_new_privs and Linux prctl capability/securebits
            // state across fork/clone, bounded by the child's DuetOS cap_ceiling.
            core::ProcessInheritLinuxSecurityState(parent, child);
            // Snapshot automatic VM cursor while parent VM & siblings are quiesced.
            child->linux_mmap_cursor = ::duetos::core::ProcessMmapCursorSnapshot(parent);
            // membarrier registration follows the copied mm (matching Linux
            // dup_mm); exec clears it in syscall.cpp exec_committed.
            __atomic_store_n(&child->linux_membarrier_registered,
                             __atomic_load_n(&parent->linux_membarrier_registered, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
            // POSIX fork(2): the child inherits the parent's signal mask and
            // sigaction table; the pending-signal set is cleared.
            // The child's sigaltstack is inherited too; a full altstack table
            // fails the fork rather than silently dropping it.
            const bool signals_inherited = LinuxSignalInheritForFork(parent, child);
            child->linux_pending_signals = 0;
            // mseal(2) seals belong to the VMAs the child's address space just
            // copied, so they must follow them: without this a child could
            // munmap/mprotect/mremap ranges its parent sealed. Copied while
            // siblings are quiesced (no concurrent parent mseal). A full seal
            // table fails the fork; ProcessRelease on the error path drops any
            // child rows via LinuxMsealReleaseProcess.
            if (!signals_inherited || !LinuxMsealInheritForFork(parent->pid, child->pid))
            {
                snapshot_error = kENOMEM;
            }
            // fd inheritance is one failure-atomic export/import transaction.
            else if (!core::LinuxFdInheritFromParent(parent, child))
            {
                snapshot_error = kENOMEM;
            }
            // MAP_SHARED memfd mappings stay shared in child_as: their claims
            // (and F_SEAL_WRITE's maywrite accounting) must follow them.
            else if (!MemfdInheritClaimsForFork(parent, child))
            {
                snapshot_error = kENOMEM;
            }
        }
    }

    auto rollback_fork_child_memfd = [](core::Process* c)
    {
        if (!MemfdTeardownProcessMappings(c))
        {
            // `c` is an unpublished private fork child whose AddressSpace has
            // never been exposed to any task. If partial unmap failed, release
            // its sole-owned AddressSpace inline so every borrowed PTE is gone
            // before dropping the remaining memfd claims and Process refs.
            if (c->as != nullptr && __atomic_load_n(&c->as->refcount.value, __ATOMIC_ACQUIRE) == 1)
            {
                mm::AddressSpaceRelease(c->as);
                c->as = nullptr;
                MemfdDropProcessClaimsAfterAsDestroy(c);
            }
            else
            {
                // Fail safe if AS is unexpectedly shared: keep claims and refs
                // alive so backing frames are never freed below surviving PTEs.
                arch::SerialWrite("[linux/fork] memfd teardown failed on fork abort; pinning child pid=");
                arch::SerialWriteHex(c->pid);
                arch::SerialWrite("\n");
            }
        }
    };

    if (snapshot_error != 0)
    {
        if (child != nullptr)
        {
            rollback_fork_child_memfd(child);
            core::ProcessRelease(child);
        }
        else if (child_as != nullptr)
        {
            mm::AddressSpaceRelease(child_as);
        }
        return snapshot_error;
    }

    // CLONE_VFORK: reserve the completion row before the child can run (it may
    // exec or exit on another CPU before SchedCreateUserPrepared returns).
    // ScopedVforkSlot frees the row on every exit path below, success included.
    ScopedVforkSlot vfork_slot;
    if ((clone_flags & kCloneVfork) != 0)
    {
        vfork_slot.slot = VforkReserve(child->pid);
        if (vfork_slot.slot < 0)
        {
            rollback_fork_child_memfd(child);
            core::ProcessRelease(child);
            return kEAGAIN;
        }
    }

    // Honor CLONE_CHILD_SETTID into child_as before publication so glibc's
    // fork() wrapper observes its updated child TID on first instruction.
    if ((clone_flags & kCloneChildSettid) != 0 && ctid_user != 0 && LinuxIsCanonicalUserVa(ctid_user))
    {
        (void)WriteU32ToAddressSpace(child_as, ctid_user, static_cast<u32>(child->pid));
    }

    // Hand a full ForkUserFrame snapshot to LinuxCloneEntry so the child
    // resumes with all callee-saved GPRs, RFLAGS, and MSR_FS_BASE intact and
    // rax = 0.
    auto* desc = static_cast<LinuxCloneDesc*>(mm::KMalloc(sizeof(LinuxCloneDesc)));
    if (desc == nullptr)
    {
        // Roll back inherited memfd claims before releasing the child so
        // claim-held ProcessRetain(child) refs do not pin the private Process.
        rollback_fork_child_memfd(child);
        core::ProcessRelease(child);
        return kENOMEM;
    }
    // Zero-init: KMalloc returns 0xDE-poisoned bytes; any field
    // not assigned below would carry the poison. Same pattern as
    // ProcessCreate / SchedCreateInternal / AddressSpaceCreate.
    // See wiki/tooling/Coding-Standards.md (kmalloc zero-init).
    memset(desc, 0, sizeof(LinuxCloneDesc));
    desc->frame = CaptureForkFrame(parent_tf, effective_rsp, child_fs_base, parent_gs_base_snapshot);
    if ((clone_flags & kCloneChildCleartid) != 0 && ctid_user != 0 && LinuxIsCanonicalUserVa(ctid_user))
    {
        desc->clear_child_tid_va = ctid_user;
    }

    // Reserve the durable parent-owned row before SchedCreateUser can publish
    // the child on another CPU. Capacity and RLIMIT_NPROC are fail-closed. If
    // scheduler allocation/publication later fails, SchedCreateUser consumes
    // the child's reference and Process Private teardown atomically removes
    // this Live row, advances the event sequence, wakes waiters, and releases
    // the child's strong parent identity edge.
    if (!LinuxCgroupAttachChildOnFork(static_cast<u32>(parent->pid), static_cast<u32>(child->pid)))
    {
        mm::KFree(desc);
        rollback_fork_child_memfd(child);
        core::ProcessRelease(child);
        return kEAGAIN;
    }

    if (!core::ProcessRegisterLinuxChildRelation(parent, child, child_limit))
    {
        LinuxCgroupOnProcessExit(static_cast<u32>(child->pid));
        mm::KFree(desc);
        rollback_fork_child_memfd(child);
        core::ProcessRelease(child);
        return kEAGAIN;
    }

    static char s_name[16] = {'l', 'x', '-', 'f', 'o', 'r', 'k', 0};
    const u64 child_pid = child->pid;
    // Retain a local guard reference across SchedCreateUser so if creation
    // fails (which consumes the creator's reference), `child` stays valid
    // while we roll back any inherited memfd claims, then tears down cleanly
    // when this guard releases.
    core::ProcessRetain(child);
    u64 fork_creator_blocked = sched::SchedLinuxSigBlocked(sched::CurrentTask());
    const sched::TaskCreateResult result = sched::SchedCreateUserPrepared(
        &LinuxCloneEntry, desc, s_name, child, &InitForkChildSignalState, &fork_creator_blocked);
    if (!result.created)
    {
        LinuxCgroupOnProcessExit(static_cast<u32>(child_pid));
        mm::KFree(desc);
        rollback_fork_child_memfd(child);
        core::ProcessRelease(child);
        return kENOMEM;
    }
    core::ProcessRelease(child);

    if ((clone_flags & kCloneParentSettid) != 0 && ptid_user != 0)
    {
        const u32 pid_u32 = static_cast<u32>(child_pid);
        (void)mm::CopyToUser(reinterpret_cast<void*>(ptid_user), &pid_u32, sizeof(pid_u32));
    }

    arch::SerialWrite("[linux/fork] parent pid=");
    arch::SerialWriteHex(parent->pid);
    arch::SerialWrite(" -> child pid=");
    arch::SerialWriteHex(child_pid);
    arch::SerialWrite("\n");
    if (vfork_slot.slot >= 0)
        VforkWaitForChild(parent, static_cast<u32>(vfork_slot.slot), child_pid);
    return static_cast<i64>(child_pid);
}

i64 DoFork()
{
    return DoFork(0, 0, 0, 0, 0);
}

// vfork(2) == clone(CLONE_VM | CLONE_VFORK | SIGCHLD, 0, ...): COW child
// (see DoClone's GAP) whose parent thread sleeps until it execs or exits.
i64 DoVfork()
{
    constexpr u64 kSigchld = 17;
    return DoFork(kCloneVm | kCloneVfork | kSigchld, 0, 0, 0, 0);
}

// Ends the wait of a vfork parent whose child `pid` has exec'd or exited
// (Linux exec_mm_release / exit_mm -> complete_vfork_done). Idempotent.
void LinuxVforkRelease(u64 pid)
{
    sync::SpinLockGuard guard(g_vfork_lock);
    for (u32 i = 0; i < kVforkSlotCap; ++i)
    {
        if (g_vfork_slots[i].in_use && g_vfork_slots[i].child_pid == pid)
            g_vfork_slots[i].released = true;
    }
}

i64 DoClone(u64 flags, u64 child_stack, u64 ptid_user, u64 ctid_user, u64 tls)
{
    using ::duetos::core::Process;

    Process* proc = core::CurrentProcess();
    if (proc == nullptr)
        return kEPERM;
    if (!core::ProcessHasCap(proc, core::kCapSpawnThread))
    {
        core::RecordSandboxDenial(core::kCapSpawnThread);
        return kEPERM;
    }

    // A flag that changes what the caller gets and that this kernel does not
    // implement is refused, never dropped. The caller of CLONE_NEWUSER |
    // CLONE_NEWNET sandboxes a helper with it and would get an ordinary child
    // in its own network and file view plus a success code; the caller of
    // CLONE_PIDFD would read a pidfd nobody wrote. CLONE_PARENT makes a sibling
    // that the caller's parent waits for, CLONE_PTRACE a child that the
    // caller's tracer controls; the child here is always the caller's own.
    // unshare() and setns() answer -EINVAL for the same reason. Accepted
    // without effect, because nothing is lost: CLONE_IO (an I/O scheduler
    // hint), CLONE_UNTRACED (no child is ever traced by itself) and
    // CLONE_DETACHED (Linux ignores it as well; DoClone3 refuses it).
    // CLONE_NEWTIME (0x80) is clone3-only: here the low byte is the exit
    // signal, so DoClone3 tests it.
    // GAP: a child's end always raises SIGCHLD; another exit signal in the low
    // byte, or none, is not kept -- revisit with a per-child exit signal in
    // Process::LinuxChildRelation.
    constexpr u64 kCloneNotImplemented = 0x00001000ull    // CLONE_PIDFD
                                         | 0x00002000ull  // CLONE_PTRACE
                                         | 0x00008000ull  // CLONE_PARENT
                                         | 0x00020000ull  // CLONE_NEWNS
                                         | 0x02000000ull  // CLONE_NEWCGROUP
                                         | 0x04000000ull  // CLONE_NEWUTS
                                         | 0x08000000ull  // CLONE_NEWIPC
                                         | 0x10000000ull  // CLONE_NEWUSER
                                         | 0x20000000ull  // CLONE_NEWPID
                                         | 0x40000000ull; // CLONE_NEWNET
    if ((flags & kCloneNotImplemented) != 0)
        return kEINVAL;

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

    // CLONE_THREAD-not-set is the fork-style call (including glibc's
    // fork() which passes SIGCHLD|CLONE_CHILD_SETTID|CLONE_CHILD_CLEARTID):
    // new AS, new process. Route through DoFork honoring ptid/ctid/tls/stack.
    if ((flags & (kCloneThread | kCloneVm)) != (kCloneThread | kCloneVm))
    {
        // CLONE_THREAD needs CLONE_SIGHAND, which needs CLONE_VM (Linux
        // copy_process): CLONE_THREAD without CLONE_VM is -EINVAL.
        if ((flags & kCloneThread) != 0)
            return kEINVAL;
        // CLONE_VM without CLONE_THREAD asks for a separate process sharing
        // the caller's address space. Only the vfork shape (CLONE_VM |
        // CLONE_VFORK: posix_spawn, Go forkExec) is emulated, as a COW fork;
        // anything else would silently get a private copy (triage B36).
        // DoFork suspends the parent until the child execs or exits.
        // GAP: the vfork child gets a COW copy, not the parent's memory (glibc
        // posix_spawn's exec-errno handoff reads 0) -- revisit with a
        // shared-address-space process.
        if ((flags & kCloneVm) != 0 && (flags & kCloneVfork) == 0)
            return kEINVAL;
        return DoFork(flags, child_stack, ptid_user, ctid_user, tls);
    }
    if (!LinuxValidateCloneStack(child_stack))
        return kEINVAL; // must be non-zero and a canonical user VA (no alignment demand: musl passes 8 mod 16)
    // Honour zero RLIMIT_NPROC upfront; CreateUserTask also enforces the hard
    // per-process live-task ceiling atomically under g_sched_lock.
    if (__atomic_load_n(&proc->linux_rlimit_nproc_cur, __ATOMIC_ACQUIRE) == 0)
        return kEAGAIN;

    // Validate CLONE_SETTLS canonical user VA before creating any task.
    u64 child_fs_base = ReadMsrFsBase();
    if ((flags & kCloneSettls) != 0)
    {
        if (tls >= kUserHalfMaxExclusive)
            return kEINVAL;
        child_fs_base = tls;
    }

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
    desc->frame = CaptureForkFrame(parent_tf, child_stack, child_fs_base, proc->user_gs_base);
    if ((flags & kCloneChildCleartid) != 0 && ctid_user != 0 && LinuxIsCanonicalUserVa(ctid_user))
    {
        desc->clear_child_tid_va = ctid_user;
    }
    if ((flags & kCloneChildSettid) != 0 && ctid_user != 0 && LinuxIsCanonicalUserVa(ctid_user))
    {
        desc->child_settid_va = ctid_user;
    }

    // cgroup v2 pids.max counts tasks, not processes: a thread is admitted
    // exactly like a fork child. Reserve before the Task exists, bind the tid
    // while it is still private (so its exit always releases the charge), and
    // roll back if creation fails.
    u32 cgroup_thread_slot = kLinuxCgroupNoThreadCharge;
    if (LinuxCgroupReserveThreadCharge(static_cast<u32>(proc->pid), &cgroup_thread_slot) != 0)
    {
        mm::KFree(desc);
        return kEAGAIN;
    }

    // Retain the process — the new Task shares the AS + caps +
    // handles. The scheduler's reaper drops the refcount when
    // the task hits Dead.
    core::ProcessRetain(proc);

    static char s_name[16] = {'l', 'x', '-', 'c', 'l', 'o', 'n', 'e', 0, 0, 0, 0, 0, 0, 0, 0};
    CloneThreadInitContext init_ctx{cgroup_thread_slot, sched::SchedLinuxSigBlocked(current)};
    const sched::TaskCreateResult result =
        sched::SchedCreateUserPrepared(&LinuxCloneEntry, desc, s_name, proc, &BindCloneThreadInit, &init_ctx);
    if (!result.created)
    {
        LinuxCgroupCancelThreadCharge(cgroup_thread_slot);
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
        (void)mm::CopyToUser(reinterpret_cast<void*>(ptid_user), &tid_u32, sizeof(tid_u32));
    }
    // CLONE_CHILD_SETTID is stored by the child itself (LinuxCloneEntry)
    // before it can run user code or exit, as Linux does in schedule_tail.
    // A parent-side store could land after a fast child exited and
    // CLONE_CHILD_CLEARTID zeroed the word, so pthread_join would wait
    // forever (triage B37).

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
// struct clone_args: 64 bytes in Linux 5.3, 80 with set_tid / set_tid_size
// (5.5), 88 with cgroup (5.7):
//   u64 flags
//   u64 pidfd               (CLONE_PIDFD: refused by DoClone)
//   u64 child_tid           (CLONE_CHILD_SETTID)
//   u64 parent_tid          (CLONE_PARENT_SETTID)
//   u64 exit_signal         (checked; the child raises SIGCHLD: GAP in DoClone)
//   u64 stack
//   u64 stack_size
//   u64 tls
//   u64 set_tid             (refused: the child's pid cannot be chosen)
//   u64 set_tid_size
//   u64 cgroup              (CLONE_INTO_CGROUP: refused)
//
// What is asked for and not implemented is an error, with the exceptions
// that DoClone names.
// =============================================================

i64 DoClone3(u64 user_args, u64 size)
{
    constexpr u64 kMinSize = 64;
    constexpr u64 kMaxSize = 4096; // PAGE_SIZE: Linux answers E2BIG above it
    constexpr i64 kE2Big = -7;
    if (user_args == 0 || size < kMinSize)
        return kEINVAL;
    if (size > kMaxSize)
        return kE2Big;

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
        u64 set_tid;
        u64 set_tid_size;
        u64 cgroup;
    } args = {};

    const u64 to_copy = size < sizeof(args) ? size : sizeof(args);
    if (!mm::CopyFromUser(&args, reinterpret_cast<const void*>(user_args), to_copy))
        return kEFAULT;

    // A newer struct is accepted while the part this kernel does not know
    // is zero (copy_struct_from_user): a field set there is a request.
    for (u64 offset = sizeof(args); offset < size;)
    {
        u8 tail[64];
        const u64 chunk = size - offset < sizeof(tail) ? size - offset : sizeof(tail);
        if (!mm::CopyFromUser(tail, reinterpret_cast<const void*>(user_args + offset), chunk))
            return kEFAULT;
        for (u64 i = 0; i < chunk; ++i)
        {
            if (tail[i] != 0)
                return kE2Big;
        }
        offset += chunk;
    }

    // clone3 carries the exit signal in its own field, so the low byte of
    // flags holds only CLONE_NEWTIME; above the legacy 32 bits Linux defines
    // CLONE_CLEAR_SIGHAND and CLONE_INTO_CGROUP. None of them is implemented.
    constexpr u64 kClone3LegacyFlags = 0xFFFFFF00ull;
    if ((args.flags & ~kClone3LegacyFlags) != 0)
        return kEINVAL;
    // clone3 has no CLONE_DETACHED: Linux keeps the bit free for a new meaning.
    constexpr u64 kCloneDetached = 0x00400000ull;
    if ((args.flags & kCloneDetached) != 0)
        return kEINVAL;
    if (args.set_tid != 0 || args.set_tid_size != 0)
        return kEINVAL;
    // A signal number, and none for a thread, whose end signals nobody.
    constexpr u64 kMaxSignal = 64;
    if (args.exit_signal > kMaxSignal || ((args.flags & kCloneThread) != 0 && args.exit_signal != 0))
        return kEINVAL;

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
