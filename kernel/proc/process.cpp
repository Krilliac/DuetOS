#include "proc/process.h"
#include "proc/debug_access_policy.h"
#include "proc/desktop_turn.h"
#include "proc/linux_ofd_pool.h"
#include "proc/spawn_budget.h"
#include "subsystems/win32/foreground_policy.h"

#include "core/service_exit_observer.h"
#include "core/service_runtime.h"
#include "core/sys_checkpoint_livepatch.h"
#include "ipc/kfile.h"
#include "ipc/kobject.h"
#include "ipc/kwait_list.h"
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "diag/fix_journal.h"
#include "diag/hexdump.h"
#include "diag/leak_detector.h"
#include "diag/log_names.h"
#include "diag/runtime_checker.h"
#include "debug/breakpoints.h"
#include "debug/probes.h"
#include "drivers/video/cursor.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "fs/dir_snapshot.h"
#include "fs/file_route.h"
#include "fs/io_uring.h"
#include "fs/locks.h"
#include "fs/ramfs.h"
#include "fs/win32_fat32_holds.h"
#include "mm/address_space.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "mm/uaccess_bounds.h"
#include "net/socket.h"
#include "proc/job.h"
#include "security/grace.h"
#include "util/string.h"
#include "subsystems/audio/audio_backend.h"
#include "subsystems/graphics/d2d_syscall.h"
#include "subsystems/graphics/graphics.h"
#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/devpts_linux.h"
#include "subsystems/linux/fs_modify_notify.h"
#include "subsystems/linux/signal_deliver.h"
#include "subsystems/linux/syscall_async_io.h"
#include "subsystems/linux/syscall_internal.h"
#include "subsystems/linux/syscall_socket.h"
#include "subsystems/win32/custom.h"
#include "subsystems/win32/registry.h"
#include "subsystems/win32/section.h"
#include "subsystems/win32/file_iocp.h"
#include "subsystems/win32/sock_iocp.h"
#include "subsystems/win32/gdi_objects.h"
#include "subsystems/win32/window_syscall.h"
#include "subsystems/win32/controls_dispatch.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "syscall/service_endpoint_ingress.h"
#include "log/klog.h"
#include "core/panic.h"
#include "loader/apiset_static.h"
#include "loader/builtin_image.h"
#include "loader/pe_loader.h"
#include "loader/sxs_dll.h"
#include "security/event_ring.h"
#include "security/ir_runbook.h"
#include "time/tick.h"
#include "time/timekeeper.h"
#include "util/nospec.h"

namespace duetos::core
{

namespace
{

// Per-exit teardown breadcrumbs, printed only with the serial trace on.
void TraceRelease(const char* line)
{
    if (SerialTraceEnabled())
    {
        arch::SerialWrite(line);
    }
}

// Monotonic PID generator. Never reuses — matches the Task id
// discipline in the scheduler. PID 0 is reserved for "no process"
// (the kernel's implicit, never-allocated init-context), so the
// counter starts at 1.
constinit u64 g_next_pid = 1;
constinit u64 g_live_processes = 0;

u64 MintProcessKey()
{
    u64 observed = __atomic_load_n(&g_next_pid, __ATOMIC_RELAXED);
    for (;;)
    {
        // PID/identity zero is invalid and UINT64_MAX is the terminal
        // exhaustion sentinel. Refuse a new Process rather than wrapping the
        // namespace onto an earlier live or externally-retained identity.
        if (observed == ~u64{0})
            return 0;
        const u64 next = observed + 1;
        if (__atomic_compare_exchange_n(&g_next_pid, &observed, next, /*weak=*/false, __ATOMIC_RELAXED,
                                        __ATOMIC_RELAXED))
        {
            return observed;
        }
    }
}

void StdinFocusClearIf(Process* process);

void ReleaseProcessSecurityOwners(Process* process, const char* reason)
{
    // Broker grace rows name this Process by pointer (security/grace.h): drop
    // them before the header can be reclaimed, so a later session sweep never
    // touches a freed Process. Runs with no Process cap lock held; the grace
    // lock is only ever taken before it.
    ::duetos::security::GraceCacheForgetProcess(process);
    if (AuthorizationContextKeyIsValid(process->authorization) && !AuthorizationRelease(&process->authorization))
    {
        PanicWithValue("core/process", reason, process->authorization.generation);
    }
    if (CredentialKeyIsValid(process->credentials) && !CredentialRelease(&process->credentials))
    {
        PanicWithValue("core/process", reason, process->credentials.generation);
    }
}

void ReleaseProcessResourceDomainOwner(Process* process, const char* reason)
{
    const ResourceDomainKey doomed = process->resource_domain;
    process->resource_domain = kInvalidResourceDomainKey;
    if (ResourceDomainKeyIsValid(doomed) && !ResourceDomainRelease(doomed))
    {
        PanicWithValue("core/process", reason, doomed.generation);
    }
}

// Event sequences bridge an external predicate lock to g_sched_lock. Never
// wrap one back onto an earlier observation: at UINT64_MAX the wait side uses
// a bounded cancellable fallback and rescans instead.
bool AdvanceStableEventSequenceLocked(u64* sequence)
{
    KASSERT(sequence != nullptr, "core/process", "null stable event sequence");
    const u64 previous = __atomic_load_n(sequence, __ATOMIC_RELAXED);
    if (previous == ~u64{0})
        return false;
    __atomic_store_n(sequence, previous + 1, __ATOMIC_RELEASE);
    return true;
}

void AdvanceStableEventSequenceAtomic(u64* sequence)
{
    KASSERT(sequence != nullptr, "core/process", "null atomic stable event sequence");
    u64 observed = __atomic_load_n(sequence, __ATOMIC_RELAXED);
    while (observed != ~u64{0})
    {
        const u64 desired = observed + 1;
        if (__atomic_compare_exchange_n(sequence, &observed, desired, /*weak=*/false, __ATOMIC_RELEASE,
                                        __ATOMIC_RELAXED))
        {
            return;
        }
    }
}

} // namespace

CapSet ProcessCapsSnapshot(const Process* process)
{
    if (process == nullptr)
        return CapSetEmpty();
    AuthorizationContextSnapshot snapshot{};
    return AuthorizationSnapshotWithClock(process->authorization, &duetos::time::MonotonicNs, &snapshot) &&
                   snapshot.state == AuthorizationContextState::Live
               ? CapSet{snapshot.effective_bits}
               : CapSetEmpty();
}

CredentialKey ProcessCredentialKeySnapshot(const Process* process)
{
    return process != nullptr ? process->credentials : kInvalidCredentialKey;
}

AuthorizationContextKey ProcessAuthorizationKeySnapshot(const Process* process)
{
    return process != nullptr ? process->authorization : kInvalidAuthorizationContextKey;
}

bool ProcessInspectCredentials(const Process* process, CredentialSnapshot* snapshot_out)
{
    if (snapshot_out == nullptr)
        return false;
    *snapshot_out = {};
    return process != nullptr && CredentialInspectExact(process->credentials, snapshot_out) &&
           snapshot_out->state == CredentialState::Live;
}

bool ProcessInspectAuthorization(const Process* process, AuthorizationContextSnapshot* snapshot_out)
{
    if (snapshot_out == nullptr)
        return false;
    *snapshot_out = {};
    return process != nullptr &&
           AuthorizationSnapshotWithClock(process->authorization, &duetos::time::MonotonicNs, snapshot_out) &&
           snapshot_out->state == AuthorizationContextState::Live;
}

AuthorizationActionResult ProcessChargeExecutionTicks(Process* process, u64 ticks)
{
    if (process == nullptr)
    {
        return AuthorizationActionResult{false, false, false, AuthorizationAction::None, kAuthorizationNoFsWriteWindow,
                                         0};
    }
    return AuthorizationChargeTick(process->authorization, ticks);
}

u64 ProcessTickBudgetSnapshot(const Process* process)
{
    AuthorizationContextSnapshot snapshot{};
    return ProcessInspectAuthorization(process, &snapshot) ? snapshot.tick_budget : 0;
}

u64 ProcessTicksUsedSnapshot(const Process* process)
{
    AuthorizationContextSnapshot snapshot{};
    return ProcessInspectAuthorization(process, &snapshot) ? snapshot.ticks_used : 0;
}

u64 ProcessSandboxDenialCountSnapshot(const Process* process)
{
    AuthorizationContextSnapshot snapshot{};
    return ProcessInspectAuthorization(process, &snapshot) ? snapshot.denial_count : 0;
}

bool ProcessCapsTrySnapshotNoExpire(const Process* process, CapSet* snapshot_out)
{
    if (snapshot_out == nullptr)
        return false;
    *snapshot_out = CapSetEmpty();
    if (process == nullptr)
        return false;

    // Stop-loop diagnostics must not run lease expiry: it reads the live
    // clock and mutates authority while another stopped CPU may own the lock.
    AuthorizationContextSnapshot snapshot{};
    if (!AuthorizationTrySnapshotNoExpire(process->authorization, &snapshot))
        return false;
    *snapshot_out = CapSet{snapshot.effective_bits};
    return true;
}

u32 ProcessWin32ThreadHandleCount(const Process* process)
{
    if (process == nullptr)
        return 0;
    Process* mutable_process = const_cast<Process*>(process);
    const sync::IrqFlags flags = sync::SpinLockAcquire(mutable_process->win32_thread_lock);
    u32 count = 0;
    for (u32 i = 0; i < Process::kWin32ThreadCap; ++i)
    {
        if (mutable_process->win32_threads[i].in_use && mutable_process->win32_threads[i].handle_open)
            ++count;
    }
    for (u32 i = 0; i < Process::kWin32ForeignThreadCap; ++i)
    {
        if (mutable_process->win32_foreign_threads[i].in_use)
            ++count;
    }
    sync::SpinLockRelease(mutable_process->win32_thread_lock, flags);
    return count;
}

void ProcessPublishWin32ThreadExit(Process* process, u64 tid, u32 exit_code)
{
    if (process == nullptr || tid == 0)
        return;
    sched::WaitQueue* waiters_to_wake = nullptr;
    const sync::IrqFlags flags = sync::SpinLockAcquire(process->win32_thread_lock);
    for (u32 i = 0; i < Process::kWin32ThreadCap; ++i)
    {
        auto& row = process->win32_threads[i];
        if (row.in_use && row.tid == tid)
        {
            if (!row.exited)
            {
                row.exit_code = exit_code;
                row.exited = true;
                if (row.stack_slot_lo != 0)
                {
                    (void)process->thread_stack_arena.MarkReclaimable(row.stack_slot_lo);
                    row.stack_slot_lo = 0;
                }
                (void)AdvanceStableEventSequenceLocked(&row.event_sequence);
                waiters_to_wake = &row.waiters;
            }
            // CloseHandle on a running thread hides the public
            // handle but cannot recycle its TEB/TLS resource slot.
            // Actual task death is the point where that closed row
            // becomes reusable.
            if (!row.handle_open && !row.creating)
            {
                row.in_use = false;
                row.exited = false;
                row.exit_code = 0x103;
                row.tid = 0;
                row.user_stack_va = 0;
                row.stack_slot_lo = 0;
            }
            break;
        }
    }
    sync::SpinLockRelease(process->win32_thread_lock, flags);
    if (waiters_to_wake != nullptr)
        sched::WaitQueueWakeAll(waiters_to_wake);
    ipc::KWaitListSignal(&process->exit_waiters);
}

bool ProcessHasCap(const Process* process, Cap cap)
{
    return CapSetHas(ProcessCapsSnapshot(process), cap);
}

bool ProcessCapsGrant(Process* process, Cap cap)
{
    return process != nullptr && AuthorizationGrantDurable(process->authorization, cap);
}

bool ProcessCapsGrantLease(Process* process, Cap cap, u64 deadline_ns, u64 generation)
{
    if (process == nullptr || ProcessGetNoNewPrivs(process))
        return false;
    return AuthorizationGrantLeaseWithClock(process->authorization, cap, &duetos::time::MonotonicNs, deadline_ns,
                                            generation);
}

bool ProcessCapsRevokeLease(Process* process, Cap cap, u64 expected_generation)
{
    return process != nullptr && AuthorizationRevokeLease(process->authorization, cap, expected_generation);
}

CapSet ProcessCapCeilingSnapshot(const Process* process)
{
    if (process == nullptr)
        return CapSetEmpty();
    AuthorizationContextSnapshot snapshot{};
    return ProcessInspectAuthorization(process, &snapshot) ? CapSet{snapshot.ceiling_bits} : CapSetEmpty();
}

CapSet ProcessCapsDisableMask(Process* process, u64 disable_mask)
{
    u64 before = 0;
    return process != nullptr && AuthorizationDisableMaskWithClock(process->authorization, &duetos::time::MonotonicNs,
                                                                   disable_mask, &before)
               ? CapSet{before}
               : CapSetEmpty();
}

CapSet ProcessCapsDropMask(Process* process, u64 drop_mask)
{
    u64 before = 0;
    return process != nullptr && AuthorizationDropIrreversiblyWithPreviousWithClock(
                                     process->authorization, &duetos::time::MonotonicNs, drop_mask, &before)
               ? CapSet{before}
               : CapSetEmpty();
}

void ProcessSetNoNewPrivs(Process* process)
{
    if (process == nullptr)
        return;

    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(process->security_state_lock);
        process->no_new_privs = true;
        sync::SpinLockRelease(process->security_state_lock, flags);
    }

    // Permanently lower `cap_ceiling` to the process's current durable caps
    // so no future broker lease or elevation can exceed durable authority.
    AuthorizationContextSnapshot snap{};
    if (ProcessInspectAuthorization(process, &snap))
    {
        const u64 drop_above_durable = snap.ceiling_bits & ~snap.durable_bits;
        if (drop_above_durable != 0)
        {
            (void)ProcessCapsDropMask(process, drop_above_durable);
        }
    }
}

bool ProcessGetNoNewPrivs(const Process* process)
{
    if (process == nullptr)
        return false;
    Process* mutable_process = const_cast<Process*>(process);
    const sync::IrqFlags flags = sync::SpinLockAcquire(mutable_process->security_state_lock);
    const bool latched = mutable_process->no_new_privs;
    sync::SpinLockRelease(mutable_process->security_state_lock, flags);
    return latched;
}

void ProcessInheritLinuxSecurityState(const Process* parent, Process* child)
{
    if (parent == nullptr || child == nullptr)
        return;

    const u64 child_ceiling = ProcessCapCeilingSnapshot(child).bits;

    bool parent_nnp = false;
    subsystems::linux::LinuxCapState parent_caps{};
    {
        Process* mutable_parent = const_cast<Process*>(parent);
        const sync::IrqFlags flags = sync::SpinLockAcquire(mutable_parent->security_state_lock);
        parent_nnp = mutable_parent->no_new_privs;
        parent_caps = mutable_parent->linux_caps;
        sync::SpinLockRelease(mutable_parent->security_state_lock, flags);
    }

    const subsystems::linux::LinuxCapState child_caps =
        subsystems::linux::LinuxCapStateInheritForFork(parent_caps, child_ceiling);
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(child->security_state_lock);
        // Monotonic: if either parent or child already latched no_new_privs,
        // it stays latched and can never be cleared.
        child->no_new_privs = child->no_new_privs || parent_nnp;
        child->linux_caps = child_caps;
        sync::SpinLockRelease(child->security_state_lock, flags);
    }
}

i64 ProcessLinuxPrctlCapBsetRead(const Process* process, u64 cap_num)
{
    if (process == nullptr)
        return subsystems::linux::kLinuxCapEinval;
    const u64 duet_ceiling = ProcessCapCeilingSnapshot(process).bits;
    Process* mutable_process = const_cast<Process*>(process);
    const sync::IrqFlags flags = sync::SpinLockAcquire(mutable_process->security_state_lock);
    const i64 rv = subsystems::linux::PrctlCapBsetRead(mutable_process->linux_caps, cap_num, duet_ceiling);
    sync::SpinLockRelease(mutable_process->security_state_lock, flags);
    return rv;
}

i64 ProcessLinuxPrctlCapBsetDrop(Process* process, u64 cap_num)
{
    if (process == nullptr)
        return subsystems::linux::kLinuxCapEinval;
    u64 duet_drop_mask = 0;
    i64 rv = 0;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(process->security_state_lock);
        rv = subsystems::linux::PrctlCapBsetDrop(process->linux_caps, cap_num, &duet_drop_mask);
        sync::SpinLockRelease(process->security_state_lock, flags);
    }
    if (rv == 0 && duet_drop_mask != 0)
    {
        (void)ProcessCapsDropMask(process, duet_drop_mask);
    }
    return rv;
}

u32 ProcessLinuxPrctlGetSecurebits(const Process* process)
{
    if (process == nullptr)
        return 0;
    Process* mutable_process = const_cast<Process*>(process);
    const sync::IrqFlags flags = sync::SpinLockAcquire(mutable_process->security_state_lock);
    const u32 bits = subsystems::linux::PrctlGetSecurebits(mutable_process->linux_caps);
    sync::SpinLockRelease(mutable_process->security_state_lock, flags);
    return bits;
}

i64 ProcessLinuxPrctlSetSecurebits(Process* process, u64 val)
{
    if (process == nullptr)
        return subsystems::linux::kLinuxCapEinval;
    const sync::IrqFlags flags = sync::SpinLockAcquire(process->security_state_lock);
    const i64 rv = subsystems::linux::PrctlSetSecurebits(process->linux_caps, val);
    sync::SpinLockRelease(process->security_state_lock, flags);
    return rv;
}

i64 ProcessLinuxPrctlCapAmbient(Process* process, u64 op, u64 cap_num, u64 arg4, u64 arg5)
{
    if (process == nullptr)
        return subsystems::linux::kLinuxCapEinval;
    // Sample DuetOS cap_ceiling outside security_state_lock to preserve strict
    // leaf-lock ordering (never nest with AuthorizationContext's lock), then
    // sync linux_caps so PR_CAP_AMBIENT_RAISE cannot raise a Linux cap whose
    // mapped DuetOS cap was already dropped via SYS_DROPCAPS / no_new_privs /
    // Win32 token remove.
    const u64 duet_ceiling = ProcessCapCeilingSnapshot(process).bits;
    const sync::IrqFlags flags = sync::SpinLockAcquire(process->security_state_lock);
    subsystems::linux::LinuxCapStateRestrictToDuetCeiling(process->linux_caps, duet_ceiling);
    const i64 rv = subsystems::linux::PrctlCapAmbient(process->linux_caps, op, cap_num, arg4, arg5);
    sync::SpinLockRelease(process->security_state_lock, flags);
    return rv;
}

bool ProcessCaptureSpawnAuthority(const Process* process, u64 required_mask, CapSet* child_caps_out,
                                  CapSet* ceiling_out, CapSet* authority_out)
{
    if (process == nullptr || child_caps_out == nullptr || ceiling_out == nullptr || authority_out == nullptr)
        return false;

    AuthorizationContextSnapshot snapshot{};
    if (!ProcessInspectAuthorization(process, &snapshot))
        return false;
    const CapSet ceiling{snapshot.ceiling_bits};
    const CapSet authority{snapshot.effective_bits & snapshot.ceiling_bits};
    const CapSet child_caps{snapshot.durable_bits & snapshot.ceiling_bits};
    *child_caps_out = child_caps;
    *ceiling_out = ceiling;
    *authority_out = authority;

    const u64 defined_mask = CapSetTrusted().bits;
    return required_mask != 0 && (required_mask & ~defined_mask) == 0 &&
           (authority.bits & required_mask) == required_mask;
}

bool ProcessDeriveSpawnBudgets(Process* parent, u64 requested_frames, u64* frames_out, u64* ticks_out)
{
    if (parent == nullptr || frames_out == nullptr || ticks_out == nullptr)
        return false;
    *frames_out = 0;
    *ticks_out = 0;
    u64 parent_frames = 0;
    {
        // Brief: covers only the AS pointer/budget read against a concurrent exec.
        ScopedProcessRuntimeAccess runtime(parent);
        if (!runtime || parent->as == nullptr)
            return false;
        parent_frames = parent->as->frame_budget;
    }
    // GAP: budgets are per process, so N concurrently running children hold N
    // times the parent's remaining budget in aggregate. Charging frames/ticks to
    // the spawn-tree ResourceDomain bounds the tree - Roadmap "ResourceDomain
    // frame + tick charging".
    const SpawnChildBudgets budgets = DeriveSpawnChildBudgets(
        requested_frames, parent_frames, ProcessTickBudgetSnapshot(parent), ProcessTicksUsedSnapshot(parent));
    if (!budgets.ok)
    {
        KLOG_DEBUG_AV(LogArea::Process, "core/process", "spawn budget derivation refused, parent pid", parent->pid);
        return false;
    }
    *frames_out = budgets.frames;
    *ticks_out = budgets.ticks;
    return true;
}

Process* ProcessCreate(const char* name, mm::AddressSpace* as, CapSet caps, const fs::RamfsNode* root, u64 user_code_va,
                       u64 user_stack_va, u64 tick_budget, CapSet cap_ceiling)
{
    KLOG_TRACE_SCOPE("core/process", "ProcessCreate");
    KASSERT(name != nullptr, "core/process", "ProcessCreate null name");
    KASSERT(as != nullptr, "core/process", "ProcessCreate null as");
    KASSERT(root != nullptr, "core/process", "ProcessCreate null root");
    KASSERT(tick_budget > 0, "core/process", "ProcessCreate zero tick_budget");

    auto* p = static_cast<Process*>(mm::KMalloc(sizeof(Process)));
    if (p == nullptr)
    {
        KLOG_CRITICAL_AS(LogArea::Process, "core/process", "ProcessCreate: KMalloc(Process) returned null", "name",
                         name);
        return nullptr;
    }
    // Zero the entire Process struct. KMalloc returns memory still
    // carrying whatever was last in it — including the freed-payload
    // poison (0xDE) from the C2 frame-allocator patch. Several
    // embedded sub-structures (HandleTable kobj_handles, the
    // win32_dirs[] table, linux_child_relations[]) hold a SpinLock or
    // depend on zero-initialised state. Without this memset the
    // `HandleTableDrain` call in Process runtime teardown would lock-acquire
    // a garbage SpinLock and spin forever — confirmed locally as
    // the cause of the qemu-smoke pe-* / ring3 / linux profiles
    // hanging at exactly the post-CleanupProcess marker, while the
    // smoke task slept waiting for a sentinel that never came.
    memset(p, 0, sizeof(Process));

    // Establish resource-domain ownership before assigning a PID or exposing
    // any partially initialized Process state. User-originated spawns inherit
    // their parent's exact immutable domain; kernel roots receive an ordinary
    // trusted or sandbox domain based on the filesystem-root trust boundary.
    // Authenticated services replace this default only from their manifest-
    // authenticated prepublication callback.
    ResourceDomainKey resource_domain = kInvalidResourceDomainKey;
    Process* spawn_parent = CurrentProcess();
    bool have_resource_domain = false;
    if (spawn_parent != nullptr)
    {
        have_resource_domain = ResourceDomainKeyIsValid(spawn_parent->resource_domain) &&
                               ResourceDomainRetain(spawn_parent->resource_domain);
        if (have_resource_domain)
            resource_domain = spawn_parent->resource_domain;
    }
    else if (root == fs::RamfsSandboxRoot())
    {
        have_resource_domain = ResourceDomainCreateSandbox(as->frame_budget, &resource_domain);
    }
    else
    {
        have_resource_domain = ResourceDomainCreateTrusted(&resource_domain);
    }
    if (!have_resource_domain)
    {
        KLOG_ERROR("core/process", "ProcessCreate: resource-domain acquisition failed");
        mm::KFree(p);
        return nullptr;
    }
    p->resource_domain = resource_domain;
    // A kernel launcher task or a creator holding kCapInput passes the user's
    // intent on; a child of an unprivileged process starts in the background.
    // GAP: child of a foreground untrusted parent gets no initial foreground grant - revisit when spawn carries a launch-context token
    // GAP: the grant is also minted for spawns that are not user actions (a kernel task restarting a
    // service or starting a helper, any child of a kCapInput holder); such a process created while the
    // user is idle can take the foreground once, before the next key or mouse press. The same
    // launch-context token would limit minting to user-action launches.
    p->foreground_grant = (spawn_parent == nullptr || ProcessHasCap(spawn_parent, kCapInput)) ? 1u : 0u;
    p->foreground_grant_epoch = ProcessUserInputEpoch();

    // Credentials are immutable ABI identity, never a translation of DuetOS
    // caps. A normal child retains its parent's exact identity. Crossing from
    // a trusted root into the sandbox root mints the fixed nobody identity;
    // sandbox-to-trusted elevation is rejected independently by authorization
    // provenance below. No user buffer, path spelling, PID, or manifest claim
    // participates in either authority-bearing constructor.
    p->credentials = kInvalidCredentialKey;
    const bool sandbox_launch = root == fs::RamfsSandboxRoot();
    bool have_credentials = false;
    if (spawn_parent != nullptr && root == spawn_parent->root)
    {
        have_credentials =
            CredentialKeyIsValid(spawn_parent->credentials) && CredentialRetain(spawn_parent->credentials);
        if (have_credentials)
            p->credentials = spawn_parent->credentials;
    }
    else if (sandbox_launch)
    {
        have_credentials = CredentialAuthorityCreateNobodySandbox(&p->credentials);
    }
    else
    {
        have_credentials = CredentialAuthorityCreateTrustedRoot(&p->credentials);
    }
    if (!have_credentials)
    {
        ReleaseProcessResourceDomainOwner(p, "credential failure resource-domain release failed");
        KLOG_ERROR("core/process", "ProcessCreate: credential acquisition failed");
        mm::KFree(p);
        return nullptr;
    }

    // Authorization is an independent per-Process row. Children derive only
    // durable bits and a subset ceiling from the parent's exact context;
    // leases can authorize the outer spawn syscall but are never inherited.
    // Kernel roots use one explicit trusted/sandbox constructor. This makes
    // every Process creation failure-atomic without a mutable authority mirror.
    p->authorization = kInvalidAuthorizationContextKey;
    const CapSet bounded_caps{caps.bits & cap_ceiling.bits};
    const AuthorizationLaunchProfile launch_profile =
        sandbox_launch ? AuthorizationLaunchProfile::Sandbox : AuthorizationLaunchProfile::Trusted;
    bool have_authorization = false;
    if (spawn_parent != nullptr)
    {
        have_authorization = AuthorizationContextKeyIsValid(spawn_parent->authorization) &&
                             AuthorizationDeriveForSpawnWithClock(
                                 spawn_parent->authorization, &duetos::time::MonotonicNs, 0, bounded_caps, cap_ceiling,
                                 tick_budget, launch_profile, &p->authorization);
    }
    else if (sandbox_launch)
    {
        have_authorization = AuthorizationCreateSandbox(bounded_caps, cap_ceiling, tick_budget, &p->authorization);
    }
    else
    {
        have_authorization = AuthorizationCreateTrusted(bounded_caps, cap_ceiling, tick_budget, &p->authorization);
    }
    if (!have_authorization)
    {
        ReleaseProcessSecurityOwners(p, "authorization failure credential release failed");
        ReleaseProcessResourceDomainOwner(p, "authorization failure resource-domain release failed");
        KLOG_ERROR("core/process", "ProcessCreate: authorization acquisition failed");
        mm::KFree(p);
        return nullptr;
    }

    // ProcessCreate can run concurrently on multiple CPUs. Mint one exact
    // non-wrapping incarnation and use its current PID component for legacy
    // scheduler lookup. Long-lived authorities carry the full ProcessKey.
    const u64 process_identity = MintProcessKey();
    if (process_identity == 0)
    {
        ReleaseProcessSecurityOwners(p, "PID exhaustion security-owner release failed");
        ReleaseProcessResourceDomainOwner(p, "PID exhaustion resource-domain release failed");
        KLOG_ERROR("core/process", "ProcessCreate: ProcessKey namespace exhausted");
        mm::KFree(p);
        return nullptr;
    }
    p->pid = process_identity;
    p->process_identity = process_identity;
    p->lifecycle_state = ProcessLifecycleState::Private;
    p->termination_state = ProcessTerminationState::Open;
    p->win32_exit_status = 0;
    p->win32_exit_time_100ns = 0;
    p->job_inheritance_parent = spawn_parent != nullptr ? ProcessKeySnapshot(spawn_parent) : kInvalidProcessKey;
    u64 name_len = 0;
    while (name[name_len] != '\0' && name_len + 1 < Process::kNameCap)
    {
        p->name_storage[name_len] = name[name_len];
        ++name_len;
    }
    p->name_storage[name_len] = '\0';
    p->name = p->name_storage;
    p->as = as;
    p->root = root;
    p->vfs_root_lock = {};
    p->root_node = fs::VfsNode{};
    p->has_custom_vfs_root = false;
    if (spawn_parent != nullptr && root == spawn_parent->root && ProcessHasCustomVfsRoot(spawn_parent))
    {
        (void)ProcessInheritRoot(p, spawn_parent);
    }
    // A child in its parent's namespace reaches the parent's granted folders
    // and no others (p was zeroed above, so everyone else has none).
    if (spawn_parent != nullptr && root == spawn_parent->root)
        p->path_grants = spawn_parent->path_grants;
    // Whatever root it gets: it ends with the program that started it.
    if (spawn_parent != nullptr)
        p->desktop_turn = spawn_parent->desktop_turn;
    p->user_code_va = user_code_va;
    p->user_stack_va = user_stack_va;
    p->user_rsp_init = 0; // loader overrides if it wants a custom rsp
    p->user_gs_base = 0;  // PE loader sets this to the TEB VA
    // No growable stack until a loader publishes a reservation
    // (SpawnPeFile does; ELF / native smoke payloads do not).
    p->stack = UserStackRange{};
    p->win32_iat_miss_count = 0;
    // DLL image table — every slot starts empty. `has_exports`
    // = false marks a free slot (matches DllLoad's post-state
    // on failure), and `ProcessRegisterDllImage` always writes
    // an image with has_exports = true. Walk condition in
    // `ProcessResolveDllExport` stops at `dll_image_count`,
    // so the intervening bytes only need to be zero-ish.
    for (u32 i = 0; i < Process::kDllImageCap; ++i)
    {
        p->dll_images[i] = DllImage{};
        p->dll_images[i].tls_slot = -1;
    }
    p->dll_image_count = 0;
    for (u64 i = 0; i < Process::kDllDepEdgeCap; ++i)
    {
        p->dll_dep_edges[i] = Process::DllDepEdge{};
    }
    p->dll_dep_edge_count = 0;
    for (u64 i = 0; i < Process::kDllActiveBatchCap; ++i)
    {
        p->dll_active_batches[i] = Process::DllActiveBatch{};
    }
    p->dll_active_batch_count = 0;
    p->dll_next_module_id = 1;
    p->dll_next_batch_id = 1;
    p->dll_image_lock = {};
    p->dll_load_lock.owner = nullptr;
    p->dll_load_lock.waiters.head = nullptr;
    p->dll_load_lock.waiters.tail = nullptr;
    p->dll_load_lock.class_id = sync::kLockClassProcDllLoad;
    p->dll_load_lock.ownership_class = sched::Mutex::OwnershipClass::Internal;
    p->win32_heap_lock.owner = nullptr;
    p->win32_heap_lock.waiters.head = nullptr;
    p->win32_heap_lock.waiters.tail = nullptr;
    p->win32_heap_lock.class_id = sync::kLockClassProcWin32Heap;
    p->win32_heap_lock.ownership_class = sched::Mutex::OwnershipClass::Internal;
    p->heap_base = 0;  // PeLoad fills these when the PE has
    p->heap_pages = 0; // imports — see subsystems/win32/heap.cpp
    p->heap_free_head = 0;
    for (u32 slot = 0; slot < Process::kWin32ExtraHeapCap; ++slot)
    {
        p->extra_heaps[slot].in_use = false;
        for (u32 pad = 0; pad < sizeof(p->extra_heaps[slot]._pad); ++pad)
            p->extra_heaps[slot]._pad[pad] = 0;
        p->extra_heaps[slot].generation = 0;
        p->extra_heaps[slot].base_va = 0;
        p->extra_heaps[slot].pages = 0;
        p->extra_heaps[slot].free_head = 0;
    }
    p->linux_fd_reserved = 0;
    // Linux fd table: reserve stdin/stdout/stderr, mark rest unused.
    for (u32 i = 0; i < 16; ++i)
    {
        p->linux_fds[i].state = (i < 3) ? 1 /* reserved-tty */ : 0;
        p->linux_fds[i].flags = 0;
        p->linux_fds[i].first_cluster = 0;
        p->linux_fds[i].size = 0;
        p->linux_fds[i].kf_handle = ::duetos::ipc::kHandleInvalid;
        p->linux_fds[i].offset = 0;
        p->linux_fds[i].ofd = 0; // no shared open-file description yet
        p->linux_fds[i].generation = 1;
        for (u32 j = 0; j < sizeof(p->linux_fds[i].path); ++j)
            p->linux_fds[i].path[j] = 0;
    }
    p->linux_brk_base = 0; // loader fills when abi_flavor = kAbiLinux
    p->linux_brk_current = 0;
    p->linux_mmap_cursor = Process::kCompatAutoVmBase;
    p->linux_vdso_base = 0;
    p->linux_vdso_rt_sigreturn_va = 0;
    p->linux_vdso_clock_gettime_va = 0;
    p->linux_vdso_gettimeofday_va = 0;
    p->linux_vdso_time_va = 0;
    p->linux_vdso_getcpu_va = 0;
    p->abi_flavor = kAbiNative; // loaders flip to kAbiLinux if appropriate
    for (u32 i = 0; i < sizeof(p->_abi_pad); ++i)
        p->_abi_pad[i] = 0;
    // Win32 file-handle table — every slot starts unused. The
    // `kind == None` sentinel distinguishes free slots; the
    // ramfs / fat32 fields are valid only when kind matches.
    for (u32 i = 0; i < Process::kWin32HandleCap; ++i)
    {
        p->win32_handles[i].generation = 0;
        p->win32_handles[i].kind = Process::FsBackingKind::None;
        p->win32_handles[i].ramfs_node = nullptr;
        p->win32_handles[i].fat32_volume_idx = 0;
        p->win32_handles[i].cursor = 0;
        p->win32_handles[i].named_pipe_registry_slot = -1;
        p->win32_handles[i].named_pipe_registry_gen = 0;
    }
    // Win32 VirtualAlloc arena — coalescing free-list + bump fallback.
    // Starts at Process::kWin32VmapBase with 0 pages consumed.
    p->vmap_base = Process::kWin32VmapBase;
    p->vmap_pages_used = 0;
    p->vmap_high_pages_used = 0;
    p->vmap_free_count = 0;
    // Win32 mutex / event / semaphore storage now lives in
    // `p->kobj_handles` — SYS_MUTEX_* / SYS_EVENT_* / SYS_SEM_*
    // allocate KMutex / KEvent / KSemaphore objects through that
    // path. Nothing to init here for those surfaces.
    // Win32 thread table — every slot starts free with exit_code
    // = STILL_ACTIVE (matches Win32 GetExitCodeThread semantics on
    // a running thread). `memset` above zero-initialized the
    // accompanying win32_thread_lock.
    for (u32 i = 0; i < Process::kWin32ThreadCap; ++i)
    {
        p->win32_threads[i].in_use = false;
        p->win32_threads[i].creating = false;
        p->win32_threads[i].handle_open = false;
        p->win32_threads[i].exited = false;
        p->win32_threads[i].exit_code = 0x103; // STILL_ACTIVE
        p->win32_threads[i].generation = 0;
        __atomic_store_n(&p->win32_threads[i].event_sequence, 0, __ATOMIC_RELAXED);
        p->win32_threads[i].waiters.head = nullptr;
        p->win32_threads[i].waiters.tail = nullptr;
        p->win32_threads[i].tid = 0;
        p->win32_threads[i].user_stack_va = 0;
        p->win32_threads[i].stack_slot_lo = 0;
    }
    // Process-handle publication advances zero-initialized rows to generation
    // one. Terminal generations retire permanently instead of wrapping.
    for (u32 i = 0; i < Process::kWin32ProcessCap; ++i)
    {
        p->win32_proc_handles[i].generation = 0;
        p->win32_proc_handles[i].state = Process::Win32ProcessHandleState::Free;
        p->win32_proc_handles[i].creator = false;
        for (u32 j = 0; j < sizeof(p->win32_proc_handles[i]._pad); ++j)
            p->win32_proc_handles[i]._pad[j] = 0;
        p->win32_proc_handles[i].target = nullptr;
    }
    // Win32 foreign-thread table — every slot starts free.
    // Populated by NtOpenThread (SYS_THREAD_OPEN), drained by
    // NtClose's by-range dispatch.
    for (u32 i = 0; i < Process::kWin32ForeignThreadCap; ++i)
    {
        p->win32_foreign_threads[i].in_use = false;
        p->win32_foreign_threads[i].spawned_child = false;
        for (u32 j = 0; j < sizeof(p->win32_foreign_threads[i]._pad); ++j)
            p->win32_foreign_threads[i]._pad[j] = 0;
        p->win32_foreign_threads[i].tid = 0;
    }
    // Win32 section handle table — every slot starts free.
    // Populated by NtCreateSection (SYS_SECTION_CREATE), drained
    // by NtClose's by-range dispatch.
    for (u32 i = 0; i < Process::kWin32SectionCap; ++i)
    {
        p->win32_section_handles[i].generation = 0;
        p->win32_section_handles[i].state = Process::Win32SectionHandleState::Free;
        for (u32 j = 0; j < sizeof(p->win32_section_handles[i]._pad); ++j)
            p->win32_section_handles[i]._pad[j] = 0;
        p->win32_section_handles[i].key = subsystems::win32::section::kInvalidSectionKey;
    }
    // Win32 section VIEW records — every slot free. Populated by
    // NtMapViewOfSection, cleared by NtUnmapViewOfSection, drained
    // by Process runtime teardown before the address space is torn down.
    for (u32 i = 0; i < Process::kWin32SectionCap; ++i)
    {
        p->win32_section_views[i].generation = 0;
        p->win32_section_views[i].state = Process::Win32SectionViewState::Free;
        for (u32 j = 0; j < sizeof(p->win32_section_views[i]._pad); ++j)
            p->win32_section_views[i]._pad[j] = 0;
        p->win32_section_views[i].key = subsystems::win32::section::kInvalidSectionKey;
        p->win32_section_views[i]._pad2 = 0;
        p->win32_section_views[i].base_va = 0;
    }
    // Win32 directory handles — every slot empty; entries pointer
    // null until SYS_DIR_OPEN allocates a snapshot.
    for (u64 i = 0; i < Process::kWin32DirCap; ++i)
    {
        p->win32_dirs[i].in_use = false;
        for (u32 j = 0; j < sizeof(p->win32_dirs[i]._pad); ++j)
            p->win32_dirs[i]._pad[j] = 0;
        p->win32_dirs[i].entry_count = 0;
        p->win32_dirs[i].next_index = 0;
        p->win32_dirs[i]._pad2 = 0;
        p->win32_dirs[i].entries = nullptr;
        for (u32 j = 0; j < sizeof(p->win32_dirs[i].path); ++j)
            p->win32_dirs[i].path[j] = 0;
        p->win32_dirs[i].cursor_more = false;
        for (u32 j = 0; j < sizeof(p->win32_dirs[i]._cpad); ++j)
            p->win32_dirs[i]._cpad[j] = 0;
        p->win32_dirs[i].cursor_volume = 0;
        p->win32_dirs[i].cursor_dir = 0;
        p->win32_dirs[i]._cpad2 = 0;
        p->win32_dirs[i].cursor_next = 0;
        p->win32_dirs[i].window_start = 0;
        p->win32_dirs[i].cursor_slot_pos = 0;
        p->win32_dirs[i].cursor_slot_gen = 0;
        p->win32_dirs[i].epoch = 0;
    }
    p->thread_stack_arena.Init();
    // Win32 TLS — no slots allocated, all generations zero.
    p->tls_slot_in_use = 0;
    for (u32 i = 0; i < Process::kWin32TlsCap; ++i)
        p->tls_slot_generation[i] = 0;
    // Linux signal-handler table — every signal starts at SIG_DFL
    // (handler_va == 0), no flags, no mask.
    for (u32 i = 0; i < Process::kLinuxSignalCount; ++i)
    {
        p->linux_sigactions[i].handler_va = 0;
        p->linux_sigactions[i].flags = 0;
        p->linux_sigactions[i].restorer_va = 0;
        p->linux_sigactions[i].mask = 0;
    }
    __atomic_store_n(&p->linux_pending_signals, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&p->linux_signal_event_sequence, 0, __ATOMIC_RELAXED);
    p->linux_signal_wq.head = nullptr;
    p->linux_signal_wq.tail = nullptr;
    p->linux_signal_waits_lock = sync::SpinLock{};
    p->linux_signal_waits = nullptr;
    // Siginfo queue + per-thread pending sets start empty (memset above);
    // the leaf lock gets the same explicit unlocked state as the CWD lock.
    p->linux_sigqueue_lock.next_ticket = 0;
    p->linux_sigqueue_lock.now_serving = 0;
    p->linux_sigqueue_lock.owner_cpu = 0xFFFFFFFFu;
    p->linux_sigqueue_lock.class_id = sync::kLockClassProcLinuxSigqueue;
    __atomic_store_n(&p->linux_rlimit_sigpending_cur, 0xFFFFFFFFFFFFFFFFull, __ATOMIC_RELEASE);
    // Rlimit soft caps default to "no cap below kernel hard
    // ceiling"; setrlimit/prlimit64 lower these and fd-alloc /
    // clone honour them.
    p->linux_rlimit_nofile_cur = 0xFFFFFFFFFFFFFFFFull;
    __atomic_store_n(&p->linux_rlimit_nproc_cur, 0xFFFFFFFFFFFFFFFFull, __ATOMIC_RELEASE);
    // Linux parent / wait state. fork() / clone() registers the child in a
    // parent-owned relation row before scheduler publication; bare
    // ProcessCreate has no parent (init-spawned).
    p->linux_parent = nullptr;
    p->linux_parent_pid = 0;
    __atomic_store_n(&p->linux_group_exit, 0u, __ATOMIC_RELAXED);
    p->linux_thread_exit_code = 0;
    p->linux_child_relation_count = 0;
    for (u64 i = 0; i < Process::kLinuxChildRelationCap; ++i)
    {
        p->linux_child_relations[i] = Process::LinuxChildRelation{};
    }
    __atomic_store_n(&p->linux_child_event_sequence, 0, __ATOMIC_RELAXED);
    p->linux_child_claim_next_token = 0;
    p->linux_wait_wq.head = nullptr;
    p->linux_wait_wq.tail = nullptr;
    // Win32 custom-diagnostics state lazy-allocates on first opt-in.
    p->win32_custom_state = nullptr;
    // The CWD lock is process-owned and is initialized before this private
    // Process can be published. It needs no teardown; zero-ticket state is
    // unlocked, and the explicit diagnostic owner makes that state clear.
    p->linux_cwd_lock.next_ticket = 0;
    p->linux_cwd_lock.now_serving = 0;
    p->linux_cwd_lock.owner_cpu = 0xFFFFFFFFu;
    p->linux_cwd_lock.class_id = sync::kLockClassProcLinuxCwd;
    p->security_state_lock.next_ticket = 0;
    p->security_state_lock.now_serving = 0;
    p->security_state_lock.owner_cpu = 0xFFFFFFFFu;
    p->security_state_lock.class_id = sync::kLockClassProcSecurityState;
    // Shared per-type class: lockdep validates handle-table vs every other
    // class; two tables are never held together (handle_table.h contract).
    p->kobj_handles.lock.class_id = sync::kLockClassHandleTable;
    if (spawn_parent != nullptr)
    {
        ProcessInheritLinuxSecurityState(spawn_parent, p);
    }
    else
    {
        p->no_new_privs = false;
        p->linux_caps = subsystems::linux::LinuxCapStateForDuetCeiling(cap_ceiling.bits);
    }
    // Default cwd is "/" — matches the value DoGetcwd hard-coded before this
    // field existed. Publication happens only after initialization completes.
    for (u32 i = 0; i < Process::kLinuxCwdCap; ++i)
        p->linux_cwd[i] = 0;
    p->linux_cwd[0] = '/';
    for (u32 i = 0; i < Process::kLinuxTaskNameCap; ++i)
        p->linux_task_name[i] = 0;
    for (u64 i = 0; i < Process::kLinuxShmAttachCap; ++i)
    {
        p->linux_shm_attaches[i].in_use = false;
        for (u32 j = 0; j < sizeof(p->linux_shm_attaches[i]._pad); ++j)
            p->linux_shm_attaches[i]._pad[j] = 0;
        p->linux_shm_attaches[i].shmid = 0;
        p->linux_shm_attaches[i].base_va = 0;
        p->linux_shm_attaches[i].page_count = 0;
        p->linux_shm_attaches[i]._pad2 = 0;
    }
    p->linux_shm_cursor = Process::kLinuxShmArenaBase;
    p->refcount = 1;

    __atomic_add_fetch(&g_live_processes, 1, __ATOMIC_RELAXED);

    {
        arch::SerialLineGuard guard;
        arch::SerialWrite("[proc] create pid=");
        arch::SerialWriteHex(p->pid);
        arch::SerialWrite(" name=\"");
        arch::SerialWriteUntrusted(name);
        arch::SerialWrite("\" caps=");
        arch::SerialWriteHex(caps.bits);
        arch::SerialWrite("(");
        SerialWriteCapBits(caps.bits);
        arch::SerialWrite(") code_va=");
        arch::SerialWriteHex(user_code_va);
        arch::SerialWrite(" stack_va=");
        arch::SerialWriteHex(user_stack_va);
        arch::SerialWrite("\n");
    }

    KASSERT(p->kobj_handles.lock.class_id == sync::kLockClassHandleTable, "core/process",
            "kobj_handles lock lost its lockdep class during ProcessCreate");
    KBP_PROBE_V(::duetos::debug::ProbeId::kProcessCreate, p->pid);
    return p;
}

bool ProcessReplaceResourceDomainBeforePublish(Process* process, ResourceDomainKey replacement)
{
    if (process == nullptr || !ResourceDomainKeyIsValid(replacement) ||
        __atomic_load_n(&process->refcount, __ATOMIC_ACQUIRE) != 1 ||
        ProcessLifecycleLoad(process) != ProcessLifecycleState::Private)
    {
        return false;
    }
    if (!ResourceDomainRetain(replacement))
        return false;

    const ResourceDomainKey previous = process->resource_domain;
    if (!ResourceDomainRelease(previous))
    {
        const bool rolled_back = ResourceDomainRelease(replacement);
        if (!rolled_back)
            PanicWithValue("core/process", "resource-domain replacement rollback failed", replacement.generation);
        return false;
    }
    process->resource_domain = replacement;
    return true;
}

bool ProcessInstallPublicationGateBeforePublish(Process* process, ProcessPublicationGate gate, void* context)
{
    if (process == nullptr || gate == nullptr || __atomic_load_n(&process->refcount, __ATOMIC_ACQUIRE) != 1 ||
        ProcessLifecycleLoad(process) != ProcessLifecycleState::Private || process->publication_gate != nullptr ||
        process->publication_gate_context != nullptr)
    {
        return false;
    }

    process->publication_gate = gate;
    process->publication_gate_context = context;
    return true;
}

bool ProcessSetVfsRoot(Process* proc, const fs::VfsNode& node)
{
    if (proc == nullptr)
    {
        return false;
    }
    // Validate BEFORE taking proc->vfs_root_lock because VfsNodeIsDir on
    // RamVol calls RamVolStat (which takes RamVol's own lock).
    if (!fs::VfsNodeIsValid(node) || !fs::VfsNodeIsDir(node))
    {
        return false;
    }
    if (node.backend == fs::VfsBackend::Ramfs && node.ramfs == nullptr)
    {
        return false;
    }
    if (node.backend == fs::VfsBackend::RamVol && node.ramvol_path[0] != '/')
    {
        return false;
    }

    const fs::RamfsNode* fallback_ramfs = (node.backend == fs::VfsBackend::Ramfs) ? node.ramfs : fs::RamfsSandboxRoot();
    const sync::IrqFlags flags = sync::SpinLockAcquire(proc->vfs_root_lock);
    proc->root_node = node;
    proc->has_custom_vfs_root = true;
    proc->root = fallback_ramfs;
    sync::SpinLockRelease(proc->vfs_root_lock, flags);
    return true;
}

bool ProcessSetPathGrantsBeforePublish(Process* process, const PathGrantTable& grants)
{
    if (process == nullptr || grants.count == 0 || grants.count > kPathGrantMax || process->path_grants.count != 0 ||
        __atomic_load_n(&process->refcount, __ATOMIC_ACQUIRE) != 1 ||
        ProcessLifecycleLoad(process) != ProcessLifecycleState::Private || process->root != fs::RamfsSandboxRoot() ||
        ProcessHasCustomVfsRoot(process) || ProcessHasCap(process, kCapFsWrite))
    {
        return false;
    }
    process->path_grants = grants;
    return true;
}

bool ProcessHasCustomVfsRoot(const Process* proc)
{
    if (proc == nullptr)
    {
        return false;
    }
    const sync::IrqFlags flags = sync::SpinLockAcquire(proc->vfs_root_lock);
    const bool custom = proc->has_custom_vfs_root && fs::VfsNodeIsValid(proc->root_node);
    sync::SpinLockRelease(proc->vfs_root_lock, flags);
    return custom;
}

bool ProcessSnapshotVfsRoot(const Process* proc, fs::VfsNode* out_node, bool* out_has_custom,
                            const fs::RamfsNode** out_ramfs)
{
    if (out_has_custom != nullptr)
    {
        *out_has_custom = false;
    }
    if (out_ramfs != nullptr)
    {
        *out_ramfs = nullptr;
    }
    if (out_node != nullptr)
    {
        *out_node = fs::VfsNode{};
    }
    if (proc == nullptr)
    {
        return false;
    }

    const sync::IrqFlags flags = sync::SpinLockAcquire(proc->vfs_root_lock);
    const bool has_custom = proc->has_custom_vfs_root && fs::VfsNodeIsValid(proc->root_node);
    const fs::VfsNode node_snap = proc->root_node;
    const fs::RamfsNode* ramfs_snap = proc->root;
    sync::SpinLockRelease(proc->vfs_root_lock, flags);

    if (has_custom)
    {
        if (out_has_custom != nullptr)
        {
            *out_has_custom = true;
        }
        if (out_node != nullptr)
        {
            *out_node = node_snap;
        }
        if (out_ramfs != nullptr)
        {
            *out_ramfs = (node_snap.backend == fs::VfsBackend::Ramfs) ? node_snap.ramfs : nullptr;
        }
        return true;
    }
    if (ramfs_snap == nullptr)
    {
        return false;
    }
    if (out_node != nullptr)
    {
        *out_node = fs::VfsNodeFromRamfs(ramfs_snap);
    }
    if (out_ramfs != nullptr)
    {
        *out_ramfs = ramfs_snap;
    }
    return true;
}

bool ProcessInheritRoot(Process* dst, const Process* src)
{
    if (dst == nullptr || src == nullptr)
    {
        return false;
    }
    if (dst == src)
    {
        return true;
    }

    // Snapshot src first, then publish into dst — never nest two Process locks.
    const sync::IrqFlags src_flags = sync::SpinLockAcquire(src->vfs_root_lock);
    const bool has_custom = src->has_custom_vfs_root && fs::VfsNodeIsValid(src->root_node);
    const fs::VfsNode node_snap = src->root_node;
    const fs::RamfsNode* ramfs_snap = src->root;
    sync::SpinLockRelease(src->vfs_root_lock, src_flags);

    if (!has_custom && ramfs_snap == nullptr)
    {
        return false;
    }

    const sync::IrqFlags dst_flags = sync::SpinLockAcquire(dst->vfs_root_lock);
    dst->root = ramfs_snap != nullptr ? ramfs_snap : fs::RamfsSandboxRoot();
    if (has_custom)
    {
        dst->root_node = node_snap;
        dst->has_custom_vfs_root = true;
    }
    else
    {
        dst->root_node = fs::VfsNode{};
        dst->has_custom_vfs_root = false;
    }
    sync::SpinLockRelease(dst->vfs_root_lock, dst_flags);
    return true;
}

void ProcessRetain(Process* p)
{
    if (p == nullptr)
    {
        return;
    }
    // CAS-loop retain: load → check non-zero → CAS(+1). Plain
    // `++p->refcount` was a cross-CPU race that surfaced as the
    // SMP=8 saturation UAF (RIP=0xdedede freed-poison): two CPUs
    // each holding a stale handle could both read refcount=1,
    // both `--` to 0, both enter the destruction path → double-
    // free → garbage poisoned bytes ending up as a return-address
    // slot on a recycled kstack. Atomic compare-exchange with
    // ACQUIRE on the witness load + RELEASE on the increment
    // means a peer's concurrent retain/release is observed
    // before this CPU's increment, and only one CPU at a time
    // gets to commit a witnessed transition.
    //
    // The refcount==0 panic stays as-is: a witnessed 0 means the
    // structure was already reaped; incrementing from 0 (instead
    // of panicking) would silently rejoin a corpse to the live
    // set. Pre-CAS-loop check is racy by itself, but the
    // CAS-from-0 fails and forces a retry that catches the same
    // condition deterministically.
    while (true)
    {
        u64 cur = __atomic_load_n(&p->refcount, __ATOMIC_ACQUIRE);
        if (cur == 0)
        {
            PanicWithValue("core/process", "ProcessRetain on refcount==0 (use-after-free?)", reinterpret_cast<u64>(p));
        }
        if (cur == ~0ULL)
        {
            PanicWithValue("core/process", "ProcessRetain would wrap saturated refcount", reinterpret_cast<u64>(p));
        }
        const u64 next = cur + 1;
        if (__atomic_compare_exchange_n(&p->refcount, &cur, next, /*weak=*/false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        {
            return;
        }
        // CAS lost the race; cur has the fresh value. Loop and retry.
    }
}

ProcessLifecycleState ProcessLifecycleLoad(const Process* process)
{
    KASSERT(process != nullptr, "core/process", "ProcessLifecycleLoad null process");
    static_assert(sizeof(ProcessLifecycleState) == sizeof(u32));
    ProcessLifecycleState observed = ProcessLifecycleState::Private;
    // Use the generic builtin on the enum object itself. Reinterpreting the
    // storage as u32 gives the compiler an aliasing story the C++ type system
    // does not permit, even though the representation sizes match.
    __atomic_load(&process->lifecycle_state, &observed, __ATOMIC_ACQUIRE);
    return observed;
}

bool ProcessLifecycleTransition(Process* process, ProcessLifecycleState expected, ProcessLifecycleState desired)
{
    KASSERT(process != nullptr, "core/process", "ProcessLifecycleTransition null process");
    const bool valid = (expected == ProcessLifecycleState::Private && desired == ProcessLifecycleState::Published) ||
                       (expected == ProcessLifecycleState::Published && desired == ProcessLifecycleState::Exiting) ||
                       (expected == ProcessLifecycleState::Exiting && desired == ProcessLifecycleState::Exited);
    KASSERT(valid, "core/process", "invalid Process lifecycle transition");
    ProcessLifecycleState observed = expected;
    ProcessLifecycleState replacement = desired;
    return __atomic_compare_exchange(&process->lifecycle_state, &observed, &replacement, /*weak=*/false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

ProcessTerminationState ProcessTerminationLoad(const Process* process)
{
    KASSERT(process != nullptr, "core/process", "ProcessTerminationLoad null process");
    static_assert(sizeof(ProcessTerminationState) == sizeof(u32));
    ProcessTerminationState observed = ProcessTerminationState::Open;
    __atomic_load(&process->termination_state, &observed, __ATOMIC_ACQUIRE);
    return observed;
}

namespace
{
constexpr u64 kWin32ExitStatusPublished = 1ULL << 32;
constexpr u32 kWin32StillActive = 0x103;

u64 EncodeWin32ProcessExitStatus(u32 exit_code)
{
    return kWin32ExitStatusPublished | static_cast<u64>(exit_code);
}
} // namespace

bool ProcessTerminationClose(Process* process, u32 exit_code)
{
    KASSERT(process != nullptr, "core/process", "ProcessTerminationClose null process");
    ProcessTerminationState observed = ProcessTerminationState::Open;
    ProcessTerminationState replacement = ProcessTerminationState::Closed;
    if (__atomic_compare_exchange(&process->termination_state, &observed, &replacement, /*weak=*/false,
                                  __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
    {
        u64 empty = 0;
        const u64 published = EncodeWin32ProcessExitStatus(exit_code);
        KASSERT(__atomic_compare_exchange_n(&process->win32_exit_status, &empty, published, false, __ATOMIC_RELEASE,
                                            __ATOMIC_RELAXED),
                "core/process", "first Process close lost exit-status publication");
        return true;
    }
    KASSERT(observed == ProcessTerminationState::Closed, "core/process", "invalid Process termination state");
    return false;
}

void ProcessPublishLastTaskExitCodeIfUnset(Process* process, u32 exit_code)
{
    KASSERT(process != nullptr, "core/process", "last-Task exit-status publication on null process");
    u64 empty = 0;
    const u64 published = EncodeWin32ProcessExitStatus(exit_code);
    (void)__atomic_compare_exchange_n(&process->win32_exit_status, &empty, published, false, __ATOMIC_RELEASE,
                                      __ATOMIC_RELAXED);
}

u32 ProcessWin32ExitCodeSnapshot(const Process* process)
{
    KASSERT(process != nullptr, "core/process", "ProcessWin32ExitCodeSnapshot null process");
    if (ProcessLifecycleLoad(process) != ProcessLifecycleState::Exited)
        return kWin32StillActive;

    const u64 published = __atomic_load_n(&process->win32_exit_status, __ATOMIC_ACQUIRE);
    KASSERT((published & kWin32ExitStatusPublished) != 0, "core/process",
            "Exited Process has no durable Win32 exit status");
    return static_cast<u32>(published);
}

i64 ProcessExitTimeSnapshot(const Process* process)
{
    KASSERT(process != nullptr, "core/process", "ProcessExitTimeSnapshot null process");
    if (ProcessLifecycleLoad(process) != ProcessLifecycleState::Exited)
        return 0;

    const i64 recorded = __atomic_load_n(&process->win32_exit_time_100ns, __ATOMIC_ACQUIRE);
    return (recorded > 0) ? recorded : 1;
}

ProcessKey ProcessKeySnapshot(const Process* process)
{
    KASSERT(process != nullptr, "core/process", "ProcessKeySnapshot null process");
    const ProcessKey key{process->process_identity, process->pid};
    KASSERT(ProcessKeyIsValid(key), "core/process", "Process owns invalid immutable identity");
    return key;
}

bool ProcessRunPublicationGateAtSchedulerPublication(Process* process)
{
    KASSERT(process != nullptr, "core/process", "Process publication gate on null process");
    KASSERT(ProcessLifecycleLoad(process) == ProcessLifecycleState::Private, "core/process",
            "Process publication gate requires Private lifecycle");

    const ProcessKey key = ProcessKeySnapshot(process);
    ProcessPublicationGate gate = process->publication_gate;
    void* context = process->publication_gate_context;
    process->publication_gate = nullptr;
    process->publication_gate_context = nullptr;
    // Its user left while it was being loaded: it does not start. Under
    // g_sched_lock, so the user-switch worker, which reads the scheduler's list
    // after the turn moved, misses none that got through.
    if (DesktopTurnStale(process->desktop_turn))
        return false;
    if (gate == nullptr)
    {
        KASSERT(context == nullptr, "core/process", "Process publication gate has orphan context");
        return true;
    }
    return gate(key, context);
}

u64 EncodeWin32FileHandle(const Process::Win32FileHandleIdentity& identity)
{
    static_assert((Process::kWin32HandleBase & ~Process::kWin32FileHandleTagMask) == 0,
                  "Win32 file-handle base must fit in the low tag");
    static_assert(Process::kWin32HandleBase + Process::kWin32HandleCap - 1 <= Process::kWin32FileHandleTagMask,
                  "Win32 file-handle tag band must fit in the low tag");
    static_assert(Process::kWin32FileHandleMaxGeneration == 0x7FFFF,
                  "Win32 file-handle generation must fit PE32 bits 12..30");

    if (identity.slot >= Process::kWin32HandleCap || identity.generation == 0 ||
        identity.generation > Process::kWin32FileHandleMaxGeneration)
    {
        return 0;
    }

    const u64 tag = Process::kWin32HandleBase + identity.slot;
    return (identity.generation << Process::kWin32FileHandleGenerationShift) | tag;
}

bool DecodeWin32FileHandle(u64 handle, Process::Win32FileHandleIdentity* identity_out)
{
    if (identity_out == nullptr || handle > Process::kWin32FileHandleMaxValue)
        return false;

    const u64 generation = handle >> Process::kWin32FileHandleGenerationShift;
    const u64 tag = handle & Process::kWin32FileHandleTagMask;
    if (generation == 0 || generation > Process::kWin32FileHandleMaxGeneration || tag < Process::kWin32HandleBase ||
        tag >= Process::kWin32HandleBase + Process::kWin32HandleCap)
    {
        return false;
    }

    Process::Win32FileHandleIdentity identity{};
    identity.slot = static_cast<u32>(util::MaskedIndex(tag - Process::kWin32HandleBase, Process::kWin32HandleCap));
    identity.generation = generation;
    *identity_out = identity;
    return true;
}

bool IsWin32FileHandle(u64 handle)
{
    Process::Win32FileHandleIdentity identity{};
    return DecodeWin32FileHandle(handle, &identity);
}

bool ProcessReserveWin32FileHandle(Process* owner, Process::Win32FileReservation* reservation_out)
{
    if (owner == nullptr || reservation_out == nullptr)
        return false;

    bool reserved = false;
    Process::Win32FileReservation reservation{};
    const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_file_lock);
    for (u32 i = 0; i < Process::kWin32HandleCap; ++i)
    {
        Process::Win32FileHandle& row = owner->win32_handles[i];
        if (row.kind != Process::FsBackingKind::None || row.generation >= Process::kWin32FileHandleMaxGeneration)
            continue;

        const u64 generation = row.generation + 1;
        Process::Win32FileHandle claimed{};
        claimed.generation = generation;
        claimed.kind = Process::FsBackingKind::Reserved;
        claimed.named_pipe_registry_slot = -1;
        row = claimed;
        reservation.slot = i;
        reservation.generation = generation;
        reserved = true;
        break;
    }
    sync::SpinLockRelease(owner->win32_file_lock, flags);

    if (reserved)
        *reservation_out = reservation;
    return reserved;
}

bool ProcessPublishWin32FileHandle(Process* owner, const Process::Win32FileReservation& reservation,
                                   const Process::Win32FileHandle& candidate, u64* handle_out)
{
    if (owner == nullptr || handle_out == nullptr || reservation.slot >= Process::kWin32HandleCap ||
        reservation.generation == 0 || candidate.kind == Process::FsBackingKind::None ||
        candidate.kind == Process::FsBackingKind::Reserved)
    {
        return false;
    }

    const Process::Win32FileHandleIdentity identity{reservation.slot, 0, reservation.generation};
    const u64 encoded_handle = EncodeWin32FileHandle(identity);
    if (encoded_handle == 0)
        return false;

    // A FAT32 row is a holder of its file incarnation (fs/win32_fat32_holds.h):
    // registered before the row becomes visible so a concurrent DeleteFile /
    // MoveFile / unlink sees it, withdrawn again if publication fails. A full
    // registry refuses the open (fail closed) rather than leave a handle the
    // FAT32 forward/orphan tracking cannot see.
    const bool fat32_row = candidate.kind == Process::FsBackingKind::Fat32;
    if (fat32_row && !fs::Win32Fat32HoldAcquire(candidate.fat32_entry.slot_pos, candidate.fat32_entry.slot_gen,
                                                candidate.share_mode))
    {
        return false;
    }

    bool published = false;
    const u32 slot = static_cast<u32>(util::MaskedIndex(reservation.slot, Process::kWin32HandleCap));
    const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_file_lock);
    Process::Win32FileHandle& row = owner->win32_handles[slot];
    if (row.kind == Process::FsBackingKind::Reserved && row.generation == reservation.generation)
    {
        row = candidate;
        row.generation = reservation.generation;
        published = true;
    }
    sync::SpinLockRelease(owner->win32_file_lock, flags);

    if (published)
        *handle_out = encoded_handle;
    else if (fat32_row)
        fs::Win32Fat32HoldRelease(candidate.fat32_entry.slot_pos, candidate.fat32_entry.slot_gen, candidate.share_mode);
    return published;
}

void ProcessAbortWin32FileHandle(Process* owner, const Process::Win32FileReservation& reservation)
{
    if (owner == nullptr || reservation.slot >= Process::kWin32HandleCap || reservation.generation == 0 ||
        reservation.generation > Process::kWin32FileHandleMaxGeneration)
        return;

    const u32 slot = static_cast<u32>(util::MaskedIndex(reservation.slot, Process::kWin32HandleCap));
    const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_file_lock);
    Process::Win32FileHandle& row = owner->win32_handles[slot];
    if (row.kind == Process::FsBackingKind::Reserved && row.generation == reservation.generation)
    {
        Process::Win32FileHandle empty{};
        empty.generation = reservation.generation;
        empty.kind = Process::FsBackingKind::None;
        empty.named_pipe_registry_slot = -1;
        row = empty;
    }
    sync::SpinLockRelease(owner->win32_file_lock, flags);
}

bool ProcessDetachWin32FileHandle(Process* owner, u64 handle, Process::Win32FileHandle* detached_out)
{
    Process::Win32FileHandleIdentity identity{};
    if (owner == nullptr || detached_out == nullptr || !DecodeWin32FileHandle(handle, &identity))
        return false;

    bool detached = false;
    const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_file_lock);
    Process::Win32FileHandle& row = owner->win32_handles[identity.slot];
    if (row.generation == identity.generation && row.kind != Process::FsBackingKind::None &&
        row.kind != Process::FsBackingKind::Reserved)
    {
        *detached_out = row;
        Process::Win32FileHandle empty{};
        empty.generation = row.generation;
        empty.kind = Process::FsBackingKind::None;
        empty.named_pipe_registry_slot = -1;
        row = empty;
        detached = true;
    }
    sync::SpinLockRelease(owner->win32_file_lock, flags);
    // The row is gone: it no longer holds its FAT32 file. Callers that free
    // an orphaned chain afterwards (fs::routing::CloseForProcess) reap.
    if (detached && detached_out->kind == Process::FsBackingKind::Fat32)
        fs::Win32Fat32HoldRelease(detached_out->fat32_entry.slot_pos, detached_out->fat32_entry.slot_gen,
                                  detached_out->share_mode);
    return detached;
}

u32 ProcessWin32FileHandleCount(const Process* owner)
{
    if (owner == nullptr)
        return 0;

    u32 count = 0;
    const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_file_lock);
    for (u32 slot = 0; slot < Process::kWin32HandleCap; ++slot)
    {
        const Process::Win32FileHandle& row = owner->win32_handles[slot];
        if (row.kind != Process::FsBackingKind::None && row.kind != Process::FsBackingKind::Reserved &&
            row.generation != 0 && row.generation <= Process::kWin32FileHandleMaxGeneration)
        {
            ++count;
        }
    }
    sync::SpinLockRelease(owner->win32_file_lock, flags);
    return count;
}

u64 EncodeWin32SectionHandle(const Process::Win32SectionHandleIdentity& identity)
{
    static_assert((Process::kWin32SectionBase & ~Process::kWin32SectionHandleTagMask) == 0,
                  "Win32 Section base must fit in the low tag");
    static_assert(Process::kWin32SectionBase + Process::kWin32SectionCap - 1 <= Process::kWin32SectionHandleTagMask,
                  "Win32 Section tag band must fit in the low tag");
    static_assert(Process::kWin32SectionHandleMaxGeneration == 0x7FFFF,
                  "Win32 Section generation must fit PE32 bits 12..30");
    static_assert(Process::kWin32SectionHandleMaxGeneration == subsystems::win32::section::kSectionMaxGeneration,
                  "public Section rows and pool keys must share the PE32 generation ceiling");

    if (identity.slot >= Process::kWin32SectionCap || identity.generation == 0 ||
        identity.generation > Process::kWin32SectionHandleMaxGeneration)
    {
        return 0;
    }

    const u64 tag = Process::kWin32SectionBase + identity.slot;
    return (static_cast<u64>(identity.generation) << Process::kWin32SectionHandleGenerationShift) | tag;
}

bool DecodeWin32SectionHandle(u64 handle, Process::Win32SectionHandleIdentity* identity_out)
{
    if (identity_out == nullptr || handle > Process::kWin32SectionHandleMaxValue)
        return false;

    const u64 generation = handle >> Process::kWin32SectionHandleGenerationShift;
    const u64 tag = handle & Process::kWin32SectionHandleTagMask;
    if (generation == 0 || generation > Process::kWin32SectionHandleMaxGeneration || tag < Process::kWin32SectionBase ||
        tag >= Process::kWin32SectionBase + Process::kWin32SectionCap)
    {
        return false;
    }

    Process::Win32SectionHandleIdentity identity{};
    identity.slot = static_cast<u32>(util::MaskedIndex(tag - Process::kWin32SectionBase, Process::kWin32SectionCap));
    identity.generation = static_cast<u32>(generation);
    *identity_out = identity;
    return true;
}

bool IsWin32SectionHandle(u64 handle)
{
    Process::Win32SectionHandleIdentity identity{};
    return DecodeWin32SectionHandle(handle, &identity);
}

bool ProcessReserveWin32SectionHandle(Process* owner, Process::Win32SectionHandleReservation* reservation_out)
{
    if (owner == nullptr || reservation_out == nullptr)
        return false;
    const ProcessLifecycleState lifecycle = ProcessLifecycleLoad(owner);
    if (lifecycle != ProcessLifecycleState::Private && lifecycle != ProcessLifecycleState::Published)
        return false;

    bool reserved = false;
    Process::Win32SectionHandleReservation reservation{};
    const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_section_lock);
    for (u32 slot = 0; slot < Process::kWin32SectionCap; ++slot)
    {
        Process::Win32SectionHandle& row = owner->win32_section_handles[slot];
        if (row.state != Process::Win32SectionHandleState::Free ||
            row.generation >= Process::kWin32SectionHandleMaxGeneration)
        {
            continue;
        }

        ++row.generation;
        row.state = Process::Win32SectionHandleState::Reserved;
        row.key = subsystems::win32::section::kInvalidSectionKey;
        reservation.slot = slot;
        reservation.generation = row.generation;
        reserved = true;
        break;
    }
    sync::SpinLockRelease(owner->win32_section_lock, flags);

    if (reserved)
        *reservation_out = reservation;
    return reserved;
}

bool ProcessPublishWin32SectionHandle(Process* owner, const Process::Win32SectionHandleReservation& reservation,
                                      subsystems::win32::section::SectionKey key, u64* handle_out)
{
    if (owner == nullptr || handle_out == nullptr || reservation.slot >= Process::kWin32SectionCap ||
        reservation.generation == 0 || reservation.generation > Process::kWin32SectionHandleMaxGeneration ||
        !subsystems::win32::section::SectionKeyIsValid(key))
    {
        return false;
    }
    const ProcessLifecycleState lifecycle = ProcessLifecycleLoad(owner);
    if (lifecycle != ProcessLifecycleState::Private && lifecycle != ProcessLifecycleState::Published)
        return false;

    const Process::Win32SectionHandleIdentity identity{reservation.slot, reservation.generation};
    const u64 handle = EncodeWin32SectionHandle(identity);
    if (handle == 0)
        return false;

    bool published = false;
    const u32 slot = static_cast<u32>(util::MaskedIndex(reservation.slot, Process::kWin32SectionCap));
    const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_section_lock);
    Process::Win32SectionHandle& row = owner->win32_section_handles[slot];
    if (row.state == Process::Win32SectionHandleState::Reserved && row.generation == reservation.generation)
    {
        row.key = key;
        row.state = Process::Win32SectionHandleState::Live;
        published = true;
    }
    sync::SpinLockRelease(owner->win32_section_lock, flags);

    if (published)
        *handle_out = handle;
    return published;
}

void ProcessAbortWin32SectionHandle(Process* owner, const Process::Win32SectionHandleReservation& reservation)
{
    if (owner == nullptr || reservation.slot >= Process::kWin32SectionCap || reservation.generation == 0 ||
        reservation.generation > Process::kWin32SectionHandleMaxGeneration)
    {
        return;
    }

    const u32 slot = static_cast<u32>(util::MaskedIndex(reservation.slot, Process::kWin32SectionCap));
    const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_section_lock);
    Process::Win32SectionHandle& row = owner->win32_section_handles[slot];
    if (row.state == Process::Win32SectionHandleState::Reserved && row.generation == reservation.generation)
    {
        row.state = Process::Win32SectionHandleState::Free;
        row.key = subsystems::win32::section::kInvalidSectionKey;
    }
    sync::SpinLockRelease(owner->win32_section_lock, flags);
}

bool ProcessAcquireWin32SectionHandle(Process* owner, u64 handle, subsystems::win32::section::SectionKey* key_out)
{
    Process::Win32SectionHandleIdentity identity{};
    if (owner == nullptr || key_out == nullptr || !DecodeWin32SectionHandle(handle, &identity))
        return false;
    const ProcessLifecycleState lifecycle = ProcessLifecycleLoad(owner);
    if (lifecycle != ProcessLifecycleState::Private && lifecycle != ProcessLifecycleState::Published)
        return false;

    subsystems::win32::section::SectionKey key = subsystems::win32::section::kInvalidSectionKey;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_section_lock);
        const Process::Win32SectionHandle& row = owner->win32_section_handles[identity.slot];
        if (row.state == Process::Win32SectionHandleState::Live && row.generation == identity.generation &&
            subsystems::win32::section::SectionKeyIsValid(row.key))
        {
            key = row.key;
        }
        sync::SpinLockRelease(owner->win32_section_lock, flags);
    }

    // The Section pool is a separate lifetime domain. Pin it without holding
    // the per-Process table lock, then revalidate the exact public row before
    // publishing the operation reference. This avoids a Process->Section
    // nested-lock edge while making a concurrent close/recycle a clean miss.
    if (!subsystems::win32::section::SectionKeyIsValid(key) || !subsystems::win32::section::SectionRetain(key))
    {
        return false;
    }

    bool acquired = false;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_section_lock);
        const Process::Win32SectionHandle& row = owner->win32_section_handles[identity.slot];
        acquired = row.state == Process::Win32SectionHandleState::Live && row.generation == identity.generation &&
                   row.key == key;
        sync::SpinLockRelease(owner->win32_section_lock, flags);
    }

    if (!acquired)
    {
        subsystems::win32::section::SectionRelease(key);
        return false;
    }

    if (key_out != nullptr)
        *key_out = key;
    return true;
}

bool ProcessDetachWin32SectionHandle(Process* owner, u64 handle, subsystems::win32::section::SectionKey* key_out)
{
    Process::Win32SectionHandleIdentity identity{};
    if (owner == nullptr || key_out == nullptr || !DecodeWin32SectionHandle(handle, &identity))
        return false;
    const ProcessLifecycleState lifecycle = ProcessLifecycleLoad(owner);
    if (lifecycle != ProcessLifecycleState::Private && lifecycle != ProcessLifecycleState::Published)
        return false;

    bool detached = false;
    subsystems::win32::section::SectionKey key = subsystems::win32::section::kInvalidSectionKey;
    const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_section_lock);
    Process::Win32SectionHandle& row = owner->win32_section_handles[identity.slot];
    if (row.state == Process::Win32SectionHandleState::Live && row.generation == identity.generation &&
        subsystems::win32::section::SectionKeyIsValid(row.key))
    {
        key = row.key;
        row.state = Process::Win32SectionHandleState::Free;
        row.key = subsystems::win32::section::kInvalidSectionKey;
        detached = true;
    }
    sync::SpinLockRelease(owner->win32_section_lock, flags);

    if (detached)
        *key_out = key;
    return detached;
}

u32 ProcessWin32SectionHandleCount(const Process* owner)
{
    if (owner == nullptr)
        return 0;

    u32 count = 0;
    const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_section_lock);
    for (u32 slot = 0; slot < Process::kWin32SectionCap; ++slot)
    {
        const Process::Win32SectionHandle& row = owner->win32_section_handles[slot];
        if (row.state == Process::Win32SectionHandleState::Live && row.generation != 0 &&
            row.generation <= Process::kWin32SectionHandleMaxGeneration &&
            subsystems::win32::section::SectionKeyIsValid(row.key))
        {
            ++count;
        }
    }
    sync::SpinLockRelease(owner->win32_section_lock, flags);
    return count;
}

bool ProcessReserveWin32SectionView(Process* owner, Process::Win32SectionViewReservation* reservation_out)
{
    if (owner == nullptr || reservation_out == nullptr)
        return false;
    const ProcessLifecycleState lifecycle = ProcessLifecycleLoad(owner);
    if (lifecycle != ProcessLifecycleState::Private && lifecycle != ProcessLifecycleState::Published)
        return false;

    bool reserved = false;
    Process::Win32SectionViewReservation reservation{};
    const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_section_lock);
    for (u32 slot = 0; slot < Process::kWin32SectionCap; ++slot)
    {
        Process::Win32SectionView& row = owner->win32_section_views[slot];
        if (row.state != Process::Win32SectionViewState::Free || row.generation == ~0ULL)
            continue;

        ++row.generation;
        row.state = Process::Win32SectionViewState::Reserved;
        row.key = subsystems::win32::section::kInvalidSectionKey;
        row.base_va = 0;
        reservation.slot = slot;
        reservation.generation = row.generation;
        reserved = true;
        break;
    }
    sync::SpinLockRelease(owner->win32_section_lock, flags);

    if (reserved)
        *reservation_out = reservation;
    return reserved;
}

bool ProcessPublishWin32SectionView(Process* owner, const Process::Win32SectionViewReservation& reservation,
                                    subsystems::win32::section::SectionKey key, u64 base_va)
{
    if (owner == nullptr || reservation.slot >= Process::kWin32SectionCap || reservation.generation == 0 ||
        !subsystems::win32::section::SectionKeyIsValid(key) || base_va == 0 || (base_va & (mm::kPageSize - 1)) != 0)
    {
        return false;
    }
    const ProcessLifecycleState lifecycle = ProcessLifecycleLoad(owner);
    if (lifecycle != ProcessLifecycleState::Private && lifecycle != ProcessLifecycleState::Published)
        return false;

    bool published = false;
    const u32 slot = static_cast<u32>(util::MaskedIndex(reservation.slot, Process::kWin32SectionCap));
    const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_section_lock);
    bool duplicate_base = false;
    for (u32 i = 0; i < Process::kWin32SectionCap; ++i)
    {
        if (i == slot)
            continue;
        const Process::Win32SectionView& other = owner->win32_section_views[i];
        if ((other.state == Process::Win32SectionViewState::Live ||
             other.state == Process::Win32SectionViewState::Claimed) &&
            other.base_va == base_va)
        {
            duplicate_base = true;
            break;
        }
    }
    Process::Win32SectionView& row = owner->win32_section_views[slot];
    if (!duplicate_base && row.state == Process::Win32SectionViewState::Reserved &&
        row.generation == reservation.generation)
    {
        row.key = key;
        row.base_va = base_va;
        row.state = Process::Win32SectionViewState::Live;
        published = true;
    }
    sync::SpinLockRelease(owner->win32_section_lock, flags);
    return published;
}

void ProcessAbortWin32SectionView(Process* owner, const Process::Win32SectionViewReservation& reservation)
{
    if (owner == nullptr || reservation.slot >= Process::kWin32SectionCap || reservation.generation == 0)
        return;

    const u32 slot = static_cast<u32>(util::MaskedIndex(reservation.slot, Process::kWin32SectionCap));
    const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_section_lock);
    Process::Win32SectionView& row = owner->win32_section_views[slot];
    if (row.state == Process::Win32SectionViewState::Reserved && row.generation == reservation.generation)
    {
        row.state = Process::Win32SectionViewState::Free;
        row.key = subsystems::win32::section::kInvalidSectionKey;
        row.base_va = 0;
    }
    sync::SpinLockRelease(owner->win32_section_lock, flags);
}

bool ProcessClaimWin32SectionView(Process* owner, u64 base_va, Process::Win32SectionViewClaim* claim_out)
{
    if (owner == nullptr || claim_out == nullptr || base_va == 0 || (base_va & (mm::kPageSize - 1)) != 0)
        return false;

    bool claimed = false;
    Process::Win32SectionViewClaim claim{};
    const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_section_lock);
    for (u32 slot = 0; slot < Process::kWin32SectionCap; ++slot)
    {
        Process::Win32SectionView& row = owner->win32_section_views[slot];
        if (row.state != Process::Win32SectionViewState::Live || row.base_va != base_va ||
            !subsystems::win32::section::SectionKeyIsValid(row.key))
        {
            continue;
        }

        row.state = Process::Win32SectionViewState::Claimed;
        claim.slot = slot;
        claim.generation = row.generation;
        claim.key = row.key;
        claim.base_va = row.base_va;
        claimed = true;
        break;
    }
    sync::SpinLockRelease(owner->win32_section_lock, flags);

    if (claimed)
        *claim_out = claim;
    return claimed;
}

bool ProcessClaimWin32SectionViewExact(Process* owner, const Process::Win32SectionViewReservation& reservation,
                                       subsystems::win32::section::SectionKey key, u64 base_va,
                                       Process::Win32SectionViewClaim* claim_out)
{
    if (owner == nullptr || claim_out == nullptr || reservation.slot >= Process::kWin32SectionCap ||
        reservation.generation == 0 || !subsystems::win32::section::SectionKeyIsValid(key) || base_va == 0 ||
        (base_va & (mm::kPageSize - 1)) != 0)
    {
        return false;
    }

    bool claimed = false;
    Process::Win32SectionViewClaim claim{};
    const u32 slot = static_cast<u32>(util::MaskedIndex(reservation.slot, Process::kWin32SectionCap));
    const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_section_lock);
    Process::Win32SectionView& row = owner->win32_section_views[slot];
    if (row.state == Process::Win32SectionViewState::Live && row.generation == reservation.generation &&
        row.key == key && row.base_va == base_va)
    {
        row.state = Process::Win32SectionViewState::Claimed;
        claim.slot = slot;
        claim.generation = row.generation;
        claim.key = row.key;
        claim.base_va = row.base_va;
        claimed = true;
    }
    sync::SpinLockRelease(owner->win32_section_lock, flags);

    if (claimed)
        *claim_out = claim;
    return claimed;
}

bool ProcessRestoreWin32SectionView(Process* owner, const Process::Win32SectionViewClaim& claim)
{
    if (owner == nullptr || claim.slot >= Process::kWin32SectionCap || claim.generation == 0 ||
        !subsystems::win32::section::SectionKeyIsValid(claim.key) || claim.base_va == 0 ||
        (claim.base_va & (mm::kPageSize - 1)) != 0)
    {
        return false;
    }

    bool restored = false;
    const u32 slot = static_cast<u32>(util::MaskedIndex(claim.slot, Process::kWin32SectionCap));
    const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_section_lock);
    Process::Win32SectionView& row = owner->win32_section_views[slot];
    if (row.state == Process::Win32SectionViewState::Claimed && row.generation == claim.generation &&
        row.key == claim.key && row.base_va == claim.base_va)
    {
        row.state = Process::Win32SectionViewState::Live;
        restored = true;
    }
    sync::SpinLockRelease(owner->win32_section_lock, flags);
    return restored;
}

bool ProcessFinishWin32SectionView(Process* owner, const Process::Win32SectionViewClaim& claim)
{
    if (owner == nullptr || claim.slot >= Process::kWin32SectionCap || claim.generation == 0 ||
        !subsystems::win32::section::SectionKeyIsValid(claim.key) || claim.base_va == 0 ||
        (claim.base_va & (mm::kPageSize - 1)) != 0)
    {
        return false;
    }

    bool finished = false;
    const u32 slot = static_cast<u32>(util::MaskedIndex(claim.slot, Process::kWin32SectionCap));
    const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_section_lock);
    Process::Win32SectionView& row = owner->win32_section_views[slot];
    if (row.state == Process::Win32SectionViewState::Claimed && row.generation == claim.generation &&
        row.key == claim.key && row.base_va == claim.base_va)
    {
        row.state = Process::Win32SectionViewState::Free;
        row.key = subsystems::win32::section::kInvalidSectionKey;
        row.base_va = 0;
        finished = true;
    }
    sync::SpinLockRelease(owner->win32_section_lock, flags);
    return finished;
}

u32 ProcessWin32SectionViewCount(const Process* owner)
{
    if (owner == nullptr)
        return 0;

    u32 count = 0;
    const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_section_lock);
    for (u32 slot = 0; slot < Process::kWin32SectionCap; ++slot)
    {
        const Process::Win32SectionView& row = owner->win32_section_views[slot];
        if ((row.state == Process::Win32SectionViewState::Live ||
             row.state == Process::Win32SectionViewState::Claimed) &&
            subsystems::win32::section::SectionKeyIsValid(row.key) && row.base_va != 0)
        {
            ++count;
        }
    }
    sync::SpinLockRelease(owner->win32_section_lock, flags);
    return count;
}

bool ProcessHasNonMemfdBorrowedUserMappings(const Process* owner)
{
    if (owner == nullptr)
        return false;

    // Reserved and Claimed rows are included deliberately. Production map
    // and unmap paths hold vm_transaction_lock across those transient states,
    // so exec cannot normally observe one; treating one as busy is the safe
    // response to a future caller that violates that outer contract.
    const sync::IrqFlags section_flags = sync::SpinLockAcquire(owner->win32_section_lock);
    for (u32 slot = 0; slot < Process::kWin32SectionCap; ++slot)
    {
        if (owner->win32_section_views[slot].state != Process::Win32SectionViewState::Free)
        {
            sync::SpinLockRelease(owner->win32_section_lock, section_flags);
            return true;
        }
    }
    sync::SpinLockRelease(owner->win32_section_lock, section_flags);

    for (u32 slot = 0; slot < Process::kLinuxShmAttachCap; ++slot)
    {
        if (owner->linux_shm_attaches[slot].in_use)
            return true;
    }
    if (duetos::subsystems::graphics::VkHasBorrowedUserMappings(owner))
        return true;
    return false;
}

bool ProcessHasBorrowedUserMappings(const Process* owner)
{
    if (ProcessHasNonMemfdBorrowedUserMappings(owner))
        return true;
    if (duetos::subsystems::linux::internal::MemfdHasBorrowedUserMappings(owner))
        return true;
    return false;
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

void DetachAllWin32SectionRows(Process* owner, Win32SectionDrainSnapshot* snapshot)
{
    if (owner == nullptr || snapshot == nullptr)
        return;

    u32 leaked_reserved_handles = 0;
    u32 leaked_reserved_views = 0;
    const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_section_lock);
    for (u32 slot = 0; slot < Process::kWin32SectionCap; ++slot)
    {
        Process::Win32SectionHandle& handle = owner->win32_section_handles[slot];
        if (handle.state == Process::Win32SectionHandleState::Reserved)
        {
            ++leaked_reserved_handles;
        }
        else if (handle.state == Process::Win32SectionHandleState::Live &&
                 subsystems::win32::section::SectionKeyIsValid(handle.key))
        {
            snapshot->handle_keys[snapshot->handle_count++] = handle.key;
        }
        handle.state = Process::Win32SectionHandleState::Free;
        handle.key = subsystems::win32::section::kInvalidSectionKey;

        Process::Win32SectionView& view = owner->win32_section_views[slot];
        if (view.state == Process::Win32SectionViewState::Reserved)
        {
            ++leaked_reserved_views;
        }
        else if ((view.state == Process::Win32SectionViewState::Live ||
                  view.state == Process::Win32SectionViewState::Claimed) &&
                 subsystems::win32::section::SectionKeyIsValid(view.key) && view.base_va != 0)
        {
            Process::Win32SectionViewClaim& detached = snapshot->views[snapshot->view_count++];
            detached.slot = slot;
            detached.generation = view.generation;
            detached.key = view.key;
            detached.base_va = view.base_va;
        }
        view.state = Process::Win32SectionViewState::Free;
        view.key = subsystems::win32::section::kInvalidSectionKey;
        view.base_va = 0;
    }
    sync::SpinLockRelease(owner->win32_section_lock, flags);
    if (leaked_reserved_handles != 0 || leaked_reserved_views != 0)
    {
        KLOG_WARN_2V("core/process", "DetachAllWin32SectionRows observed Reserved rows at teardown", "reserved_handles",
                     leaked_reserved_handles, "reserved_views", leaked_reserved_views);
    }
}

} // namespace

u64 EncodeWin32ProcessHandle(const Process::Win32ProcessHandleIdentity& identity)
{
    static_assert((Process::kWin32ProcessBase & ~Process::kWin32ProcessHandleTagMask) == 0,
                  "Win32 Process base must fit in the low tag");
    static_assert(Process::kWin32ProcessBase + Process::kWin32ProcessCap - 1 <= Process::kWin32ProcessHandleTagMask,
                  "Win32 Process tag band must fit in the low tag");
    static_assert(Process::kWin32ProcessHandleMaxGeneration == 0x7FFFF,
                  "Win32 Process generation must fit PE32 bits 12..30");

    if (identity.slot >= Process::kWin32ProcessCap || identity.generation == 0 ||
        identity.generation > Process::kWin32ProcessHandleMaxGeneration)
    {
        return 0;
    }

    const u64 tag = Process::kWin32ProcessBase + identity.slot;
    return (static_cast<u64>(identity.generation) << Process::kWin32ProcessHandleGenerationShift) | tag;
}

bool DecodeWin32ProcessHandle(u64 handle, Process::Win32ProcessHandleIdentity* identity_out)
{
    if (identity_out == nullptr || handle > Process::kWin32ProcessHandleMaxValue)
        return false;

    const u64 generation = handle >> Process::kWin32ProcessHandleGenerationShift;
    const u64 tag = handle & Process::kWin32ProcessHandleTagMask;
    if (generation == 0 || generation > Process::kWin32ProcessHandleMaxGeneration || tag < Process::kWin32ProcessBase ||
        tag >= Process::kWin32ProcessBase + Process::kWin32ProcessCap)
    {
        return false;
    }

    Process::Win32ProcessHandleIdentity identity{};
    identity.slot = static_cast<u32>(util::MaskedIndex(tag - Process::kWin32ProcessBase, Process::kWin32ProcessCap));
    identity.generation = static_cast<u32>(generation);
    *identity_out = identity;
    return true;
}

bool IsWin32ProcessHandle(u64 handle)
{
    Process::Win32ProcessHandleIdentity identity{};
    return DecodeWin32ProcessHandle(handle, &identity);
}

u64 ProcessInstallWin32ProcessHandle(Process* owner, Process* target, bool creator)
{
    if (owner == nullptr || target == nullptr)
    {
        return 0;
    }

    u64 encoded_handle = 0;
    const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_handle_lock);
    for (u32 i = 0; i < Process::kWin32ProcessCap; ++i)
    {
        Process::Win32ProcessHandle& row = owner->win32_proc_handles[i];
        if (row.state != Process::Win32ProcessHandleState::Free)
            continue;
        if (row.generation >= Process::kWin32ProcessHandleMaxGeneration)
        {
            row.state = Process::Win32ProcessHandleState::Retired;
            continue;
        }

        ++row.generation;
        row.creator = creator;
        row.target = target;
        row.state = Process::Win32ProcessHandleState::Live;
        encoded_handle = EncodeWin32ProcessHandle(Process::Win32ProcessHandleIdentity{i, row.generation});
        KASSERT(encoded_handle != 0, "core/process", "live Win32 Process row did not encode");
        break;
    }
    sync::SpinLockRelease(owner->win32_handle_lock, flags);
    return encoded_handle;
}

Process* ProcessLookupWin32ProcessHandleRetained(Process* owner, u64 handle, bool* creator_out)
{
    if (creator_out != nullptr)
        *creator_out = false;
    Process::Win32ProcessHandleIdentity identity{};
    if (owner == nullptr || !DecodeWin32ProcessHandle(handle, &identity))
        return nullptr;

    Process* target = nullptr;
    const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_handle_lock);
    const Process::Win32ProcessHandle& row = owner->win32_proc_handles[identity.slot];
    if (row.state == Process::Win32ProcessHandleState::Live && row.generation == identity.generation &&
        row.target != nullptr)
    {
        target = row.target;
        ProcessRetain(target);
        if (creator_out != nullptr)
            *creator_out = row.creator;
    }
    sync::SpinLockRelease(owner->win32_handle_lock, flags);
    return target;
}

bool ProcessCloseWin32ProcessHandle(Process* owner, u64 handle)
{
    Process::Win32ProcessHandleIdentity identity{};
    if (owner == nullptr || !DecodeWin32ProcessHandle(handle, &identity))
        return false;

    Process* target = nullptr;
    bool removed = false;
    const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_handle_lock);
    Process::Win32ProcessHandle& row = owner->win32_proc_handles[identity.slot];
    if (row.state == Process::Win32ProcessHandleState::Live && row.generation == identity.generation &&
        row.target != nullptr)
    {
        removed = true;
        target = row.target;
        row.target = nullptr;
        row.creator = false;
        row.state = (row.generation == Process::kWin32ProcessHandleMaxGeneration)
                        ? Process::Win32ProcessHandleState::Retired
                        : Process::Win32ProcessHandleState::Free;
    }
    sync::SpinLockRelease(owner->win32_handle_lock, flags);

    if (target != nullptr)
    {
        ProcessRelease(target);
    }
    return removed;
}

u32 ProcessWin32ProcessHandleCount(const Process* owner)
{
    if (owner == nullptr)
    {
        return 0;
    }
    u32 count = 0;
    const sync::IrqFlags flags = sync::SpinLockAcquire(owner->win32_handle_lock);
    for (u64 i = 0; i < Process::kWin32ProcessCap; ++i)
    {
        if (owner->win32_proc_handles[i].state == Process::Win32ProcessHandleState::Live)
        {
            ++count;
        }
    }
    sync::SpinLockRelease(owner->win32_handle_lock, flags);
    return count;
}

void ProcessDropOwnedProcessHandles(Process* p)
{
    if (p == nullptr)
    {
        return;
    }
    Process* targets[Process::kWin32ProcessCap]{};
    u32 target_count = 0;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(p->win32_handle_lock);
        for (u64 i = 0; i < Process::kWin32ProcessCap; ++i)
        {
            Process::Win32ProcessHandle& h = p->win32_proc_handles[i];
            if (h.state != Process::Win32ProcessHandleState::Live)
            {
                continue;
            }
            targets[target_count++] = h.target;
            h.target = nullptr;
            h.creator = false;
            h.state = (h.generation == Process::kWin32ProcessHandleMaxGeneration)
                          ? Process::Win32ProcessHandleState::Retired
                          : Process::Win32ProcessHandleState::Free;
        }
        sync::SpinLockRelease(p->win32_handle_lock, flags);
    }

    // Drop refs after the entire table is detached and the slot lock is
    // released. A target may be `p` itself, or two targets may form an
    // A<->B cycle; no destructor can re-enter a half-cleared table.
    for (u32 i = 0; i < target_count; ++i)
    {
        if (targets[i] == p && __atomic_load_n(&p->refcount, __ATOMIC_ACQUIRE) == 0)
        {
            PanicWithValue("core/process", "zero-reference Process contained an impossible self-handle", p->pid);
        }
        ProcessRelease(targets[i]);
    }
}

namespace
{
constinit u64 g_user_input_epoch = 0;
}

void ProcessNoteUserInput()
{
    __atomic_add_fetch(&g_user_input_epoch, 1u, __ATOMIC_ACQ_REL);
}

u64 ProcessUserInputEpoch()
{
    return __atomic_load_n(&g_user_input_epoch, __ATOMIC_ACQUIRE);
}

bool ProcessConsumeForegroundGrant(Process* process)
{
    if (process == nullptr || __atomic_exchange_n(&process->foreground_grant, 0u, __ATOMIC_ACQ_REL) == 0)
        return false;
    return subsystems::win32::ForegroundGrantFresh(process->foreground_grant_epoch, ProcessUserInputEpoch());
}

namespace
{
// Shared body of ProcessMayDebug and ProcessMayControlChild; `need_debug_cap`
// is what separates them.
bool ProcessAuthorityCovers(const Process* caller, const Process* target, bool need_debug_cap)
{
    if (caller == nullptr || target == nullptr)
        return false;
    if (caller == target)
        return true;
    // One snapshot per process, each under that process's own authorization
    // lock: no nesting, so no new lock-order edge. A stale or released context
    // fails ProcessInspectAuthorization; refuse instead of reading it as a
    // zero (hence "weaker") target.
    AuthorizationContextSnapshot caller_auth{};
    AuthorizationContextSnapshot target_auth{};
    if (!ProcessInspectAuthorization(caller, &caller_auth))
        return false;
    // The caller's own kCapDebug is checked before anything about the target,
    // so the exited-target allowance below can never admit a caller without it
    // (call sites gate the cap first; the predicate must not depend on that).
    const u64 debug_bit = 1ULL << static_cast<u32>(kCapDebug);
    if (need_debug_cap && (caller_auth.effective_bits & caller_auth.ceiling_bits & debug_bit) == 0)
        return false;
    if (!ProcessInspectAuthorization(target, &target_auth))
    {
        // Runtime teardown retires the security owners while the lifecycle is
        // Exiting, before Exited is published, so an Exiting/Exited target has
        // no authority left to escalate into. Treating it as refused would
        // break a parent reading its own child's exit status after the child
        // died (duet_process_wait reads SYS_PROCESS_QUERY_INFO). Any other
        // failed snapshot is unknown authority and stays refused.
        const ProcessLifecycleState lifecycle = ProcessLifecycleLoad(target);
        return lifecycle == ProcessLifecycleState::Exiting || lifecycle == ProcessLifecycleState::Exited;
    }
    const u64 caller_effective = caller_auth.effective_bits & caller_auth.ceiling_bits;
    const u64 target_effective = target_auth.effective_bits & target_auth.ceiling_bits;
    const bool allowed = need_debug_cap ? DebugAccessAllowed(caller_effective, caller_auth.ceiling_bits,
                                                             target_effective, target_auth.ceiling_bits, debug_bit)
                                        : AuthorityWithin(caller_effective, caller_auth.ceiling_bits, target_effective,
                                                          target_auth.ceiling_bits);
    if (!allowed)
        KLOG_DEBUG_AV(LogArea::Process, "core/process", "debug access refused: target authority exceeds caller",
                      target->pid);
    return allowed;
}
} // namespace

bool ProcessMayDebug(const Process* caller, const Process* target)
{
    return ProcessAuthorityCovers(caller, target, true);
}

bool ProcessMayControlChild(const Process* caller, const Process* target)
{
    return ProcessAuthorityCovers(caller, target, false);
}

void ProcessMayDebugSelfTest()
{
    const auto make = [](Process& p, CapSet caps, CapSet ceiling)
    {
        if (AuthorizationContextKeyIsValid(p.authorization) && !AuthorizationRelease(&p.authorization))
            Panic("core/process", "may-debug self-test: authorization reset failed");
        if (!AuthorizationCreateTrusted(caps, ceiling, kTickBudgetTrusted, &p.authorization))
            Panic("core/process", "may-debug self-test: authorization create failed");
    };
    const auto drop = [](Process& p)
    {
        if (!AuthorizationRelease(&p.authorization))
            Panic("core/process", "may-debug self-test: authorization release failed");
    };

    CapSet dev_caps = CapSetEmpty();
    CapSetAdd(dev_caps, kCapFsRead);
    CapSetAdd(dev_caps, kCapSpawnThread);
    CapSetAdd(dev_caps, kCapDebug);
    CapSet peer_caps = CapSetEmpty();
    CapSetAdd(peer_caps, kCapFsRead);

    static Process dev{};     // developer-role style debugger
    static Process trusted{}; // CapSetTrusted target (the escalation victim)
    static Process peer{};    // strictly weaker target
    static Process latent{};  // weak now, trusted ceiling (lease headroom)
    static Process stale{};   // authorization released: unknown, must be refused
    static Process exited{};  // torn down: authority retired, nothing to escalate into
    make(dev, dev_caps, dev_caps);
    make(trusted, CapSetTrusted(), CapSetTrusted());
    make(peer, peer_caps, peer_caps);
    make(latent, peer_caps, CapSetTrusted());
    make(stale, peer_caps, peer_caps);
    drop(stale);
    make(exited, peer_caps, peer_caps);
    drop(exited);
    if (!ProcessLifecycleTransition(&exited, ProcessLifecycleState::Private, ProcessLifecycleState::Published) ||
        !ProcessLifecycleTransition(&exited, ProcessLifecycleState::Published, ProcessLifecycleState::Exiting) ||
        !ProcessLifecycleTransition(&exited, ProcessLifecycleState::Exiting, ProcessLifecycleState::Exited))
        Panic("core/process", "may-debug self-test: lifecycle transition failed");

    u32 fail = 0;
    if (ProcessMayDebug(&dev, &trusted))
        fail |= 0x01; // the reported escalation
    if (!ProcessMayDebug(&dev, &peer))
        fail |= 0x02;
    if (!ProcessMayDebug(&trusted, &dev))
        fail |= 0x04;
    if (!ProcessMayDebug(&peer, &peer))
        fail |= 0x08; // self access never needs Debug
    if (ProcessMayDebug(&peer, &dev))
        fail |= 0x10; // no Debug in caller
    if (ProcessMayDebug(&dev, &latent))
        fail |= 0x20; // ceiling clause
    if (ProcessMayDebug(&dev, &stale))
        fail |= 0x40; // stale target authorization fails closed
    if (!ProcessMayDebug(&dev, &exited))
        fail |= 0x1000; // an exited child's status stays readable by its debugger
    if (ProcessMayDebug(&peer, &exited))
        fail |= 0x2000; // the exited allowance still needs the caller's Debug
    if (ProcessMayDebug(nullptr, &peer) || ProcessMayDebug(&dev, nullptr))
        fail |= 0x80;
    drop(dev);
    drop(trusted);
    drop(peer);
    drop(latent);

    if (fail != 0)
    {
        arch::SerialWrite("[proc-maydebug-selftest] FAIL mask=");
        arch::SerialWriteHex(fail);
        arch::SerialWrite("\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2210u);
        return;
    }
    arch::SerialWrite("[proc-maydebug-selftest] PASS (subset+ceiling+self+no-debug+stale+exited+exited-no-debug)\n");
}

void ProcessMayDebugLeaseSelfTest()
{
    // Runs from a late initcall: MonotonicNs() is still 0 when the boot-time
    // ProcessMayDebugSelfTest runs, and a lease needs a live clock.
    if (duetos::time::MonotonicNs() == 0)
    {
        arch::SerialWrite("[proc-maydebug-selftest] lease leg SKIP (clock not up)\n");
        return;
    }
    const auto make = [](Process& p, CapSet caps, CapSet ceiling)
    {
        if (AuthorizationContextKeyIsValid(p.authorization) && !AuthorizationRelease(&p.authorization))
            Panic("core/process", "may-debug lease self-test: authorization reset failed");
        if (!AuthorizationCreateTrusted(caps, ceiling, kTickBudgetTrusted, &p.authorization))
            Panic("core/process", "may-debug lease self-test: authorization create failed");
    };
    CapSet dev_caps = CapSetEmpty();
    CapSetAdd(dev_caps, kCapFsRead);
    CapSetAdd(dev_caps, kCapSpawnThread);
    CapSetAdd(dev_caps, kCapDebug);
    CapSet peer_caps = CapSetEmpty();
    CapSetAdd(peer_caps, kCapFsRead);
    u32 fail = 0;
    // Use-time re-check: a lease that lifts the target above the caller's
    // effective set flips an allowed pair to refused, and revoking restores it.
    {
        CapSet headroom = dev_caps;
        CapSetAdd(headroom, kCapDiag);
        static Process dbg{};
        static Process tgt{};
        make(dbg, dev_caps, headroom);
        make(tgt, peer_caps, headroom);
        const u64 deadline = duetos::time::MonotonicNs() + 1000000000ull;
        constexpr u64 kGeneration = 0xDB60u;
        if (!ProcessMayDebug(&dbg, &tgt))
            fail |= 0x100; // weaker now, equal ceiling: allowed
        if (ProcessCapsGrantLease(&tgt, kCapDiag, deadline, kGeneration))
        {
            if (ProcessMayDebug(&dbg, &tgt))
                fail |= 0x200; // lease above the caller must be refused
            (void)ProcessCapsRevokeLease(&tgt, kCapDiag, kGeneration);
            if (!ProcessMayDebug(&dbg, &tgt))
                fail |= 0x400; // revoked: allowed again
        }
        else
        {
            fail |= 0x800; // the lease must fit inside the ceiling
        }
        if (!AuthorizationRelease(&dbg.authorization) || !AuthorizationRelease(&tgt.authorization))
            Panic("core/process", "may-debug lease self-test: authorization release failed");
    }

    if (fail != 0)
    {
        arch::SerialWrite("[proc-maydebug-selftest] FAIL lease mask=");
        arch::SerialWriteHex(fail);
        arch::SerialWrite("\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2211u);
        return;
    }
    arch::SerialWrite("[proc-maydebug-selftest] PASS (lease)\n");
}

namespace
{
void AdvanceLinuxChildEventLocked(Process* parent)
{
    (void)AdvanceStableEventSequenceLocked(&parent->linux_child_event_sequence);
}

void ClearLinuxChildRelationLocked(Process* parent, Process::LinuxChildRelation& relation)
{
    KASSERT(parent->linux_child_relation_count != 0, "core/process", "Linux child relation count underflow");
    relation = Process::LinuxChildRelation{};
    --parent->linux_child_relation_count;
    AdvanceLinuxChildEventLocked(parent);
}

void RollbackLinuxParentRelation(Process* child)
{
    Process* parent = child->linux_parent;
    if (parent == nullptr)
    {
        return;
    }

    ScopedProcessRuntimeAccess parent_runtime(parent);
    if (!parent_runtime)
    {
        // The parent has no live task that can observe this failed fork. Keep
        // its Exiting/Exited header inert and simply drop the child's strong
        // identity edge.
        child->linux_parent = nullptr;
        child->linux_parent_pid = 0;
        ProcessRelease(parent);
        return;
    }

    bool removed = false;
    {
        sync::SpinLockGuard child_guard(parent->linux_child_exit_lock);
        for (u64 i = 0; i < Process::kLinuxChildRelationCap; ++i)
        {
            Process::LinuxChildRelation& relation = parent->linux_child_relations[i];
            if (relation.state != Process::LinuxChildRelationState::Live || relation.exit.pid != child->pid)
            {
                continue;
            }
            ClearLinuxChildRelationLocked(parent, relation);
            removed = true;
            break;
        }
    }

    KASSERT(removed, "core/process", "Private child lost its registered parent relation");
    child->linux_parent = nullptr;
    child->linux_parent_pid = 0;
    parent_runtime.Unlock();

    // A sibling parent task may already be waiting on this Live row. Wake it
    // after the rollback is visible so it can rescan and return ECHILD.
    sched::WaitQueueWakeAll(&parent->linux_wait_wq);
    ProcessRelease(parent);
}

// Final reap: publish the fallback group status (the last thread-only
// exit(2), else 0) unless exit_group or a fatal signal already did.
void LinuxFinalizeGroupExit(Process* child)
{
    (void)ProcessLinuxPublishGroupExit(child, false, 0,
                                       __atomic_load_n(&child->linux_thread_exit_code, __ATOMIC_ACQUIRE));
}

Process* QueueLinuxParentExit(Process* child)
{
    Process* parent = child->linux_parent;
    if (parent == nullptr)
    {
        return nullptr;
    }

    // A parent that has already entered Exiting has no task that can consume
    // status. Runtime admission shares the parent's VM transaction with the
    // reaper's Published -> Exiting transition, so success also proves the
    // relation row cannot become inert halfway through this update.
    ScopedProcessRuntimeAccess parent_runtime(parent);
    if (!parent_runtime)
    {
        child->linux_parent = nullptr;
        child->linux_parent_pid = 0;
        // No parent task can consume this row. It is header-local metadata and
        // contains no child pointer/reference, so leaving it untouched keeps
        // the Exiting/Exited parent inert; dropping the child's strong edge
        // below allows that header to be reclaimed normally.
        ProcessRelease(parent);
        return nullptr;
    }

    // A parent that ignores SIGCHLD, or set SA_NOCLDWAIT, will not wait: the
    // child leaves no zombie (Linux do_notify_parent). Read before the relation
    // lock is taken, because the signal lock must not nest inside it.
    constexpr u32 kSigChld = 17;
    constexpr u64 kSigIgn = 1;
    constexpr u64 kSaNoCldWait = 0x2;
    Process::LinuxSigAction action{};
    ::duetos::subsystems::linux::internal::LinuxSignalExchangeAction(parent, kSigChld, nullptr, &action);
    const bool autoreap = action.handler_va == kSigIgn || (action.flags & kSaNoCldWait) != 0;

    bool published = false;
    {
        sync::SpinLockGuard child_guard(parent->linux_child_exit_lock);
        for (u64 i = 0; i < Process::kLinuxChildRelationCap; ++i)
        {
            Process::LinuxChildRelation& relation = parent->linux_child_relations[i];
            if (relation.state != Process::LinuxChildRelationState::Live || relation.exit.pid != child->pid)
            {
                continue;
            }
            // Every thread is gone: a group status nobody published comes
            // from the last thread-only exit(2) (0 if none).
            LinuxFinalizeGroupExit(child);
            if (autoreap)
            {
                // Its CPU time is not added to the parent's children totals:
                // nobody waited for it.
                ClearLinuxChildRelationLocked(parent, relation);
                published = true;
                break;
            }
            const LinuxGroupExitStatus status = ProcessLinuxGroupExitStatus(child);
            relation.exit.exit_code = status.exit_code;
            relation.exit.was_signaled = status.was_signaled;
            relation.exit.exit_signal = status.exit_signal;
            // Linux cutime/cstime: the child's own CPU time plus the totals
            // of the children it reaped, credited to this parent at reap.
            relation.exit.utime_ticks = __atomic_load_n(&child->linux_cpu_utime_ticks, __ATOMIC_RELAXED) +
                                        __atomic_load_n(&child->linux_cpu_children_utime_ticks, __ATOMIC_RELAXED);
            relation.exit.stime_ticks = __atomic_load_n(&child->linux_cpu_stime_ticks, __ATOMIC_RELAXED) +
                                        __atomic_load_n(&child->linux_cpu_children_stime_ticks, __ATOMIC_RELAXED);
            relation.state = Process::LinuxChildRelationState::Exited;
            AdvanceLinuxChildEventLocked(parent);
            published = true;
            break;
        }
    }

    KASSERT(published, "core/process", "Exited child lost its registered parent relation");
    child->linux_parent = nullptr;
    return parent;
}

// SIGCHLD for a Linux child whose last task was just reaped. Raised here,
// from the kernel's final reap and after the parent's wait row is Exited,
// so it fires exactly once per child, only after every thread of the group
// is gone, and a SIGCHLD handler's waitpid(WNOHANG) always finds the child.
// Kernel-originated: it bypasses the user-signal kCapDebug gate in
// LinuxSignalDeliverInfo (that gate is about one process signalling
// another, not the kernel reporting a child's exit). SIG_IGN drops it.
void RaiseLinuxSigchld(Process* parent, const Process* child)
{
    constexpr u32 kSigChld = 17;
    constexpr u64 kSigIgn = 1;
    ScopedProcessRuntimeAccess parent_runtime(parent);
    if (!parent_runtime)
        return; // the parent is itself exiting; nobody can take the signal
    if (::duetos::subsystems::linux::internal::LinuxSignalGetHandlerVa(parent, kSigChld) == kSigIgn)
        return;
    LinuxSigInfo info{};
    info.signo = kSigChld;
    info.pid = static_cast<i32>(child->pid);
    info.uid = 0;
    const LinuxGroupExitStatus status = ProcessLinuxGroupExitStatus(child);
    if (status.was_signaled)
    {
        info.code = kLinuxCldKilledCode;
        info.status = static_cast<i32>(status.exit_signal);
    }
    else
    {
        info.code = kLinuxCldExitedCode;
        info.status = static_cast<i32>(status.exit_code);
    }
    (void)ProcessLinuxSignalSend(parent, info, 0, /*override_rlimit=*/true);
}

void TransferAcceptedServiceEndpointOwners(ProcessKey process)
{
    KASSERT(ProcessKeyIsValid(process), "core/process", "invalid ProcessKey during service endpoint teardown");

    // Transfer every exact accepted row in place before the generic handle
    // table can release a server endpoint KObject. The row's outer owner keeps
    // the boot-global endpoint slot and ChannelCore alive even if a peer is
    // NT-suspended while retaining an operation pin. This operation allocates
    // no second queue and has no Busy path: maintenance later retries the
    // exact generation-bearing rows from the scheduler reaper.
    const ServiceRuntimeDeferAcceptedProcessResultV1 deferred = ServiceRuntimeDeferAcceptedProcessKernelV1(process);
    if (deferred.runtime_status == ServiceRuntimeStatusV1::NotInitialized)
        return;
    if (deferred.runtime_status != ServiceRuntimeStatusV1::Ok)
    {
        PanicWithValue("core/process", "service runtime rejected Process endpoint ownership transfer",
                       static_cast<u64>(deferred.runtime_status));
    }
    if (deferred.directory_status != ServiceDirectoryStatus::Ok)
    {
        PanicWithValue("core/process", "service endpoint ownership transfer failed closed",
                       static_cast<u64>(deferred.directory_status));
    }
}

void TeardownProcessRuntimeResources(Process* p, bool observable_exit)
{
    KASSERT(p != nullptr, "core/process", "null Process runtime teardown");
    const ProcessLifecycleState lifecycle = ProcessLifecycleLoad(p);
    KASSERT((observable_exit && lifecycle == ProcessLifecycleState::Exiting) ||
                (!observable_exit && lifecycle == ProcessLifecycleState::Private),
            "core/process", "runtime teardown mode does not match lifecycle");
    KASSERT(p->as != nullptr || (!observable_exit && lifecycle == ProcessLifecycleState::Private), "core/process",
            "Process runtime teardown repeated after AS release");
    if (observable_exit)
        KBP_PROBE_V(::duetos::debug::ProbeId::kProcessDestroy, p->pid);

    // SchedCreateUser consumes the creator's Process reference even when task
    // allocation/publication fails. A pre-publication fork therefore reaches
    // this Private teardown path with a registered Live relation. Remove it,
    // advance the parent's event sequence, wake waiters, and release the
    // child's strong parent edge before reclaiming any other runtime state.
    if (!observable_exit)
        RollbackLinuxParentRelation(p);

    // Job member removal is scheduler-linearized with the exact last-Task
    // unlink before this unlocked teardown begins. Preserve the remaining
    // ordering: strong process-handle cycle breaking, then owner-Job
    // retirement, before GUI callbacks and address-space destruction.
    const ProcessKey process_key = ProcessKeySnapshot(p);

    // Completion receipts and accepted endpoint rows are both exact ProcessKey
    // authority. Retire ingress first, then transfer every accepted owner into
    // durable in-directory deferred state before any generic KObject handle can
    // release its raw ServiceEndpoint reference. The scheduler reaper drives
    // those strong owner rows outside this one-shot Process teardown, so a peer
    // suspended while holding an operation pin cannot wedge all Process exits.
    ServiceEndpointIngressCancelProcessKernel(process_key);
    TransferAcceptedServiceEndpointOwners(process_key);

    ProcessDropOwnedProcessHandles(p);
    if (observable_exit)
        JobDrainOwned(process_key);

    // A Private creator abort has never executed user code, so it cannot own
    // GUI, socket, or stdin-focus state. Avoid touching those potentially
    // uninitialized subsystems on early loader failure.
    if (observable_exit)
    {
        // Reap any windows this process registered but never DestroyWindow'd.
        // Walks the compositor registry under the compositor lock so it
        // serialises cleanly with input and UI workers.
        {
            duetos::drivers::video::CompositorLock();
            const u32 reaped = duetos::drivers::video::WindowReapByOwner(p->pid);
            (void)duetos::drivers::video::CursorReapByOwner(p->pid);
            if (reaped > 0)
            {
                const duetos::drivers::video::Theme& theme = duetos::drivers::video::ThemeCurrent();
                duetos::drivers::video::DesktopCompose(theme.desktop_bg, nullptr);
                arch::SerialLineGuard guard;
                arch::SerialWrite("[proc] reap-windows pid=");
                arch::SerialWriteHex(p->pid);
                arch::SerialWrite(" count=");
                arch::SerialWriteHex(reaped);
                arch::SerialWrite("\n");
            }
            duetos::drivers::video::CompositorUnlock();
        }

        // These helpers run outside the compositor lock. TrackPopup takes its
        // own locks in tp_lock -> compositor order; GDI and Vulkan each own
        // separate pools. Reaping Vulkan before AddressSpaceRelease unmaps any
        // borrowed user memory cleanly while p->as is still live.
        duetos::subsystems::win32::TrackPopupCancelByOwner(p->pid);
        (void)duetos::subsystems::win32::controls::ControlsCleanupProcess(p->pid);
        duetos::subsystems::win32::GdiReapByOwner(p->pid);
        (void)duetos::subsystems::graphics::VkReapByOwner(p->pid);
        duetos::subsystems::graphics::d2d::D2dReapByOwner(p->pid);
        duetos::core::CheckpointReapByOwner(p->pid);
        ::duetos::subsystems::linux::LinuxCgroupOnProcessExit(static_cast<u32>(p->pid));

        arch::SerialLineGuard guard;
        arch::SerialWrite("[proc] destroy pid=");
        arch::SerialWriteHex(p->pid);
        arch::SerialWrite(" name=\"");
        arch::SerialWriteUntrusted(p->name);
        arch::SerialWrite("\"\n");
    }

    // Release any SysV SHM attachments still held. DoShmat takes a refcount
    // that only shmdt(2) dropped, so a process exiting while attached used to
    // strand the segment and its pool slot for the rest of the boot. Runs
    // before the AS goes away for ordering clarity, though the drain itself
    // does not touch p->as (SHM pages are borrowed, not AS-owned).
    ::duetos::subsystems::linux::internal::LinuxShmDrainProcess(p);

    // Scrub and free any per-process Linux keyring slot owned by this PID so
    // the 32-slot side-table does not exhaust across process lifetimes and
    // residual key material cannot outlive the owning process.
    ::duetos::subsystems::linux::internal::LinuxKeyringReleaseProcess(p->pid);

    // Detach any io_uring instances and borrowed shared ring mmaps owned by
    // this PID so backing frames reclaim cleanly once ops/mmaps drain.
    ::duetos::fs::IoUringDetachProcess(p->pid);

    // Cancel and release any pending Win32 registry change-notification
    // watches owned by this PID so their KEvent refs do not leak.
    ::duetos::subsystems::win32::registry::ReleaseWatchesForProcess(p->pid);

    // Release any audio mixer producer cursors claimed by this PID.
    ::duetos::subsystems::audio::ReleaseProducersForOwner(p->pid);

    // Free every hardware breakpoint this PID armed through SYS_BP_INSTALL.
    // There are only four debug-register slots; without this a debug-cap
    // process that exits with watches installed strands them for the rest
    // of the boot, and a later process reusing the PID could remove them.
    (void)::duetos::debug::BpRemoveAllForOwner(p->pid);

    // Atomically detach every Section handle and view row before touching the
    // global pool or this address space. The Published -> Exiting transition
    // was serialized by vm_transaction_lock, so admitted foreign Section
    // operations are finished and new operations fail before row access.
    Win32SectionDrainSnapshot section_drain{};
    DetachAllWin32SectionRows(p, &section_drain);

    // Exact view unmap must precede any release that could free its frames.
    // A mismatch leaves the view reference intact. Keep those exact keys in a
    // deferred list until the sole AS reference is released and its page
    // tables are destroyed, so a surviving PTE can never name freed frames.
    subsystems::win32::section::SectionKey deferred_view_releases[Process::kWin32SectionCap]{};
    u32 deferred_view_release_count = 0;
    for (u32 i = 0; i < section_drain.view_count; ++i)
    {
        const Process::Win32SectionViewClaim& view = section_drain.views[i];
        if (p->as == nullptr || !subsystems::win32::section::SectionUnmapAndReleaseView(view.key, p->as, view.base_va))
        {
            deferred_view_releases[deferred_view_release_count++] = view.key;
        }
    }
    for (u32 i = 0; i < section_drain.handle_count; ++i)
    {
        subsystems::win32::section::SectionRelease(section_drain.handle_keys[i]);
    }
#if !defined(DUETOS_HOST_TEST)
    // Unmap borrowed MAP_SHARED memfd PTEs and release claim slots + Process
    // refs before destroying the AddressSpace so sequential fork/exit never
    // exhausts g_memfd_maps or pins exited Process allocations.
    const bool memfd_torn_down =
        observable_exit ? ::duetos::subsystems::linux::internal::MemfdTeardownProcessMappings(p) : true;
#endif

    // Drop the AS reference we took at create. Tasks retain Process rather
    // than its AddressSpace, so Process remains the sole owner even when it
    // has multiple tasks. Others hold a reference only for a moment (a truncate
    // of a mapped file, a debugger read). The reaper comes here only once they
    // are gone (ProcessDeferExitFromReaper); a creator abort waits for them. The
    // AS is destroyed when this returns: user-half tables freed, backing frames
    // returned, PML4 frame returned.
    // An aborted private fork child may already have released its sole-owned
    // AddressSpace inline during memfd rollback, leaving `p->as == nullptr`.
    if (p->as != nullptr)
    {
        mm::AddressSpaceReleaseAsLastOwner(p->as);
        p->as = nullptr;
    }

    // No PTE is left, so the references whose exact unmap failed can go.
    for (u32 i = 0; i < deferred_view_release_count; ++i)
    {
        subsystems::win32::section::SectionRelease(deferred_view_releases[i]);
    }
#if !defined(DUETOS_HOST_TEST)
    if (observable_exit && !memfd_torn_down)
    {
        ::duetos::subsystems::linux::internal::MemfdDropProcessClaimsAfterAsDestroy(p);
    }
#endif
    if (observable_exit)
        TraceRelease("[proc] release: post-AS\n");

    // Emit the recorded diagnostic data to serial before the
    // state is freed. No-op when the process has no custom state
    // (non-Win32 native + Linux processes). For Win32 PEs the
    // observability tier is auto-on, so this fires for every Win32
    // PE exit and gives a post-mortem record without anyone having
    // to know the dump syscall exists.
    if (observable_exit)
    {
        subsystems::win32::custom::DumpExitDiagnostics(p);
        TraceRelease("[proc] release: post-exit-diagnostics\n");
    }

    // Free the Win32 custom-diagnostics state if any was allocated.
    // No-op when the process never opted into any custom-Win32
    // feature (the common path).
    subsystems::win32::custom::CleanupProcess(p);
    if (observable_exit)
        TraceRelease("[proc] release: post-CleanupProcess\n");

    // Close every Linux fd slot BEFORE the KObject drain below.
    //
    // The drain alone is not enough: it reclaims each fd's KFile
    // sidecar (pipe / eventfd / dirfd pool refs), but an fd slot
    // ALSO holds a reference on its shared open-file description
    // (`LinuxFd::ofd`), and nothing but `LinuxFdClose` drops that.
    // The OFD pool is kernel-wide and 64 slots deep, so an
    // unreleased reference is a machine-wide leak, not a per-
    // process one: every fork() retains one OFD ref per inherited
    // fd and every dup() retains one more, so a Linux guest that
    // forks with a few files open and exits permanently burns
    // those slots. Once all 64 are gone `OfdAllocLocked` returns 0
    // for the rest of the boot — dup() fails outright and fork()
    // silently degrades to unshared offsets.
    //
    // Running this BEFORE `HandleTableDrain` keeps KFile teardown
    // on its normal path (LinuxFdClose → HandleTableRemove →
    // KFileDestroy → per-pool release); the drain below then finds
    // those slots already empty and stays the belt-and-braces
    // sweep for handles that were never attached to an fd.
    for (u32 fd = 0; fd < 16; ++fd)
    {
        LinuxFdClose(p, fd);
    }
    ::duetos::subsystems::linux::internal::PosixMqClearNotifyForProcess(p->pid);
#if !defined(DUETOS_HOST_TEST)
    ::duetos::subsystems::linux::internal::LinuxSignalReleaseProcess(p->pid);
    ::duetos::subsystems::linux::internal::LinuxMsealReleaseProcess(p->pid);
#endif

    // Drain the unified KObject handle table (plan A3). Calls
    // KObjectRelease on every live slot so any object whose final
    // reference was held by this process gets destroyed cleanly,
    // even on abnormal exit. No-op when the process never inserted
    // anything (the common case while the existing per-type Win32
    // tables remain authoritative).
    //
    // Runs BEFORE the `win32_dirs[]` sweep below so dirfd KFiles
    // (state 11, owner-aware release) can call `SysDirClose(p, ...)`
    // through the live `p->win32_dirs[]` table — the sweep below
    // handles only Win32-only dir slots that had no KFile sidecar
    // (raw FindFirstFile callers without an attached Linux fd).
    ::duetos::ipc::HandleTableDrain(p->kobj_handles);
    if (observable_exit)
        TraceRelease("[proc] release: post-HandleTableDrain\n");

    // Drop the native (SYS_SOCKET_OP) socket handles this process left
    // open. Without this, a networked process that exits (or crashes)
    // leaks its pool slot and leaves its listener port bound — which
    // would make a restart=Always service (e.g. netd) fail to re-bind on
    // respawn with EADDRINUSE. Only this process's own handle reference
    // is dropped: Linux sockets are released through their KFiles by the
    // LinuxFdClose loop above (a fork-inherited child still holding the
    // KFile keeps the socket alive), and kernel-owned sockets (DRSH)
    // have no native owner and are not touched.
    if (observable_exit)
    {
        ::duetos::subsystems::win32::SockIocpDetachProcess(p->pid);
        ::duetos::subsystems::win32::FileIocpDetachProcess(p->pid);
        ::duetos::net::SocketReleaseByOwner(p->pid);
    }

    // Close every Win32 file handle the process left open. Ramfs /
    // Fat32 / DuetFs / RamVol slots own nothing (a borrowed node or
    // an open-time snapshot), so this is only load-bearing for
    // FsBackingKind::Pipe and FsBackingKind::DevPts slots — those hold
    // a pipe-pool or pseudo-terminal endpoint reference, and
    // `CloseForProcess` is the only code path that releases it
    // (plus NamedPipeOnServerClose for a server end). Without the
    // sweep, a Win32 PE that calls CreatePipe / CreateNamedPipe and
    // exits without CloseHandle permanently burns one of the 16
    // g_pipe_pool slots plus its 4 KiB buffer, and, for a server
    // end, a named-pipe registry slot.
    //
    // CloseForProcess is idempotent, clears the slot itself, takes
    // no reference on `p`, and wakes pipe waiters — all fine here:
    // Runtime teardown runs in reaper or creator-abort task context with
    // interrupts on, not in an IRQ handler.
    for (u32 slot = 0; slot < Process::kWin32HandleCap; ++slot)
    {
        u64 handle = 0;
        const sync::IrqFlags flags = sync::SpinLockAcquire(p->win32_file_lock);
        const Process::Win32FileHandle& row = p->win32_handles[slot];
        if (row.kind != Process::FsBackingKind::None && row.kind != Process::FsBackingKind::Reserved)
        {
            const Process::Win32FileHandleIdentity identity{slot, 0, row.generation};
            handle = EncodeWin32FileHandle(identity);
        }
        sync::SpinLockRelease(p->win32_file_lock, flags);

        // Close re-decodes and generation-checks the snapshot. If an impossible
        // late recycler raced this terminal drain, the old identity cannot
        // detach the new row.
        if (handle != 0)
            (void)fs::routing::CloseForProcess(p, handle);
    }

    // Side-by-side DLLs: let go of the cached file copies the images borrow.
    // The mappings went with the address space.
    ProcessReleaseDllImages(p);

    // L08: the main image's GuardCF target table (published by PeLoad, owned by the Process).
    if (p->eg_cfg_rvas != nullptr)
    {
        mm::KFree(p->eg_cfg_rvas);
        p->eg_cfg_rvas = nullptr;
        p->eg_cfg_count = 0;
        p->eg_cfg_enforce = false;
    }

    // Free any directory-iteration snapshots the process leaked
    // by exiting without CloseHandle on its FindFirstFile pairs.
    // Idempotent — slots already freed by a dirfd KFile destroy
    // (above) are skipped.
    fs::DirSnapshotCloseAll(p);

    if (observable_exit)
        TraceRelease("[proc] release: post-win32_dirs\n");

    // Drop the stdin focus if this process held it. Without this,
    // kbd-reader would keep pushing into the freed ring's head
    // cursor and walking off the heap. No-op for processes that
    // never called SYS_STDIN_READ.
    if (observable_exit)
        StdinFocusClearIf(p);

    // Surface anything still attributable to this PID only after every normal
    // runtime drain above has completed. This callback may release diagnostic
    // GPU residue; it runs without any Process table or scheduler lock held.
    if (observable_exit)
        ::duetos::diag::LeakDetectorReportProcessExit(*p);

    // Every operation that could consult credentials or enforcement state has
    // now drained, including diagnostics and KObject/backend destruction.
    // Retire the exact security owners before the final resource-domain edge;
    // no Process header survives with live mutable authority after Exited.
    ReleaseProcessSecurityOwners(p, "security-owner final release failed");
    ReleaseProcessResourceDomainOwner(p, "resource-domain final release failed");

    if (observable_exit)
        TraceRelease("[proc] release: done\n");
}
} // namespace

bool ProcessRegisterLinuxChildRelation(Process* parent, Process* child, u64 child_limit)
{
    if (parent == nullptr || child == nullptr || parent == child || child_limit == 0 ||
        ProcessLifecycleLoad(child) != ProcessLifecycleState::Private || child->linux_parent != nullptr)
    {
        return false;
    }

    // Retain before publishing the pointer into the Private child. Failure
    // drops this speculative edge only after the parent relation lock is free.
    ProcessRetain(parent);
    ScopedProcessRuntimeAccess parent_runtime(parent);
    if (!parent_runtime)
    {
        ProcessRelease(parent);
        return false;
    }
    bool registered = false;
    {
        sync::SpinLockGuard child_guard(parent->linux_child_exit_lock);
        // Revalidate the soft limit inside the same relation transaction that
        // serializes sibling fork admissions. A concurrent release-store from
        // setrlimit either linearizes before this acquire-load (and is honored)
        // or after this fork admission; lowering a limit never retroactively
        // invalidates an already-admitted child.
        const u64 latest_soft_limit = __atomic_load_n(&parent->linux_rlimit_nproc_cur, __ATOMIC_ACQUIRE);
        const u64 configured_limit = latest_soft_limit == ~u64(0) ? Process::kLinuxChildRelationCap : latest_soft_limit;
        const u64 snapshot_limit =
            child_limit < Process::kLinuxChildRelationCap ? child_limit : Process::kLinuxChildRelationCap;
        const u64 admission_limit = configured_limit < snapshot_limit ? configured_limit : snapshot_limit;
        if (parent->linux_child_relation_count < admission_limit)
        {
            for (u64 i = 0; i < Process::kLinuxChildRelationCap; ++i)
            {
                Process::LinuxChildRelation& relation = parent->linux_child_relations[i];
                if (relation.state != Process::LinuxChildRelationState::Free)
                {
                    KASSERT(relation.exit.pid != child->pid, "core/process", "duplicate Linux child relation PID");
                    continue;
                }

                relation.exit.pid = child->pid;
                relation.exit.exit_code = 0;
                relation.exit.exit_signal = 0;
                relation.exit.was_signaled = false;
                relation.exit.utime_ticks = 0;
                relation.exit.stime_ticks = 0;
                relation.claim_token = 0;
                relation.state = Process::LinuxChildRelationState::Live;
                ++parent->linux_child_relation_count;
                child->linux_parent = parent;
                child->linux_parent_pid = parent->pid;
                // fork(2): the child joins the parent's process group and
                // session. The child is still Private, so plain stores are
                // published by the scheduler publication that follows.
                __atomic_store_n(&child->linux_pgid, ProcessLinuxPgid(parent), __ATOMIC_RELEASE);
                __atomic_store_n(&child->linux_sid, ProcessLinuxSid(parent), __ATOMIC_RELEASE);
                AdvanceLinuxChildEventLocked(parent);
                registered = true;
                break;
            }
        }
    }
    parent_runtime.Unlock();

    if (!registered)
    {
        ProcessRelease(parent);
        return false;
    }

    // Registration changes exact-pid ECHILD answers for sibling waiters. The
    // wait queue is selector-shared, so wake all rather than risking that a
    // waiter for another PID consumes the sole wake.
    sched::WaitQueueWakeAll(&parent->linux_wait_wq);
    return true;
}

LinuxChildWaitResult ProcessPollLinuxChild(Process* parent, i64 target_pid, Process::LinuxChildExit* exit_out,
                                           u64* observed_sequence_out)
{
    KASSERT(parent != nullptr, "core/process", "ProcessPollLinuxChild null parent");
    KASSERT(exit_out != nullptr, "core/process", "ProcessPollLinuxChild null exit output");
    KASSERT(observed_sequence_out != nullptr, "core/process", "ProcessPollLinuxChild null sequence output");

    *exit_out = Process::LinuxChildExit{};
    *observed_sequence_out = 0;
    bool consumed = false;
    bool matching_relation = false;
    {
        sync::SpinLockGuard child_guard(parent->linux_child_exit_lock);
        for (u64 i = 0; i < Process::kLinuxChildRelationCap; ++i)
        {
            Process::LinuxChildRelation& relation = parent->linux_child_relations[i];
            if (relation.state == Process::LinuxChildRelationState::Free ||
                (target_pid > 0 && static_cast<i64>(relation.exit.pid) != target_pid))
            {
                continue;
            }

            matching_relation = true;
            if (relation.state != Process::LinuxChildRelationState::Exited)
            {
                continue;
            }

            *exit_out = relation.exit;
            ClearLinuxChildRelationLocked(parent, relation);
            consumed = true;
            break;
        }

        *observed_sequence_out = __atomic_load_n(&parent->linux_child_event_sequence, __ATOMIC_ACQUIRE);
    }

    if (consumed)
    {
        // Consumption can turn another waiter's answer into ECHILD. Publish
        // that relation-set change to every selector sharing this queue.
        sched::WaitQueueWakeAll(&parent->linux_wait_wq);
        return LinuxChildWaitResult::Exited;
    }
    return matching_relation ? LinuxChildWaitResult::Pending : LinuxChildWaitResult::NoMatchingChild;
}

LinuxChildWaitResult ProcessClaimLinuxChild(Process* parent, i64 target_pid, Process::LinuxChildExit* exit_out,
                                            u64* claim_token_out, u64* observed_sequence_out)
{
    KASSERT(parent != nullptr, "core/process", "ProcessClaimLinuxChild null parent");
    KASSERT(exit_out != nullptr, "core/process", "ProcessClaimLinuxChild null exit output");
    KASSERT(claim_token_out != nullptr, "core/process", "ProcessClaimLinuxChild null token output");
    KASSERT(observed_sequence_out != nullptr, "core/process", "ProcessClaimLinuxChild null sequence output");

    *exit_out = Process::LinuxChildExit{};
    *claim_token_out = 0;
    *observed_sequence_out = 0;
    bool claimed = false;
    bool matching_relation = false;
    {
        sync::SpinLockGuard child_guard(parent->linux_child_exit_lock);
        for (u64 i = 0; i < Process::kLinuxChildRelationCap; ++i)
        {
            Process::LinuxChildRelation& relation = parent->linux_child_relations[i];
            if (relation.state == Process::LinuxChildRelationState::Free ||
                (target_pid > 0 && static_cast<i64>(relation.exit.pid) != target_pid))
            {
                continue;
            }

            // Live and Reaping rows both keep matching_relation true so a
            // sibling waiter blocks/retries rather than observing a spurious
            // ECHILD if the in-flight Reaping caller later aborts on EFAULT or
            // WNOWAIT.
            matching_relation = true;
            if (relation.state != Process::LinuxChildRelationState::Exited)
            {
                continue;
            }

            u64 token = ++parent->linux_child_claim_next_token;
            if (token == 0)
            {
                token = ++parent->linux_child_claim_next_token;
            }
            relation.state = Process::LinuxChildRelationState::Reaping;
            relation.claim_token = token;
            *exit_out = relation.exit;
            *claim_token_out = token;
            claimed = true;
            break;
        }

        *observed_sequence_out = __atomic_load_n(&parent->linux_child_event_sequence, __ATOMIC_ACQUIRE);
    }

    if (claimed)
        return LinuxChildWaitResult::Exited;
    return matching_relation ? LinuxChildWaitResult::Pending : LinuxChildWaitResult::NoMatchingChild;
}

bool ProcessCommitLinuxChildClaim(Process* parent, u64 claim_token)
{
    if (parent == nullptr || claim_token == 0)
        return false;
    bool committed = false;
    {
        sync::SpinLockGuard child_guard(parent->linux_child_exit_lock);
        for (u64 i = 0; i < Process::kLinuxChildRelationCap; ++i)
        {
            Process::LinuxChildRelation& relation = parent->linux_child_relations[i];
            if (relation.state != Process::LinuxChildRelationState::Reaping || relation.claim_token != claim_token)
            {
                continue;
            }
            // Reap commits the child's CPU time into the parent's
            // children totals (Linux: wait_task_zombie -> cutime/cstime).
            __atomic_fetch_add(&parent->linux_cpu_children_utime_ticks, relation.exit.utime_ticks, __ATOMIC_RELAXED);
            __atomic_fetch_add(&parent->linux_cpu_children_stime_ticks, relation.exit.stime_ticks, __ATOMIC_RELAXED);
            ClearLinuxChildRelationLocked(parent, relation);
            committed = true;
            break;
        }
    }
    if (committed)
        sched::WaitQueueWakeAll(&parent->linux_wait_wq);
    return committed;
}

bool ProcessAbortLinuxChildClaim(Process* parent, u64 claim_token)
{
    if (parent == nullptr || claim_token == 0)
        return false;
    bool aborted = false;
    {
        sync::SpinLockGuard child_guard(parent->linux_child_exit_lock);
        for (u64 i = 0; i < Process::kLinuxChildRelationCap; ++i)
        {
            Process::LinuxChildRelation& relation = parent->linux_child_relations[i];
            if (relation.state != Process::LinuxChildRelationState::Reaping || relation.claim_token != claim_token)
            {
                continue;
            }
            relation.state = Process::LinuxChildRelationState::Exited;
            relation.claim_token = 0;
            AdvanceLinuxChildEventLocked(parent);
            aborted = true;
            break;
        }
    }
    if (aborted)
        sched::WaitQueueWakeAll(&parent->linux_wait_wq);
    return aborted;
}

void ProcessCompleteExitFromReaper(Process* process)
{
    KASSERT(process != nullptr, "core/process", "null Process exit completion");
    KASSERT(ProcessLifecycleLoad(process) == ProcessLifecycleState::Exiting, "core/process",
            "Process exit completion requires Exiting lifecycle");

    // These callbacks may release Process references, so the reaper's strong
    // pin is a precondition. No scheduler, runtime-admission, or table lock is
    // held across any callback or resource destructor.
    TeardownProcessRuntimeResources(process, true);

    // Publish a strictly positive 100-ns exit timestamp before Exited so
    // SYS_PROCESS_QUERY_INFO(ProcessTimes).ExitTime is non-zero as soon as
    // termination becomes observable (even if the exit code is 259 / STILL_ACTIVE).
    constexpr u64 kHundredNsPerTick = 100'000ULL;
    constexpr u64 kMaxTicks = 0x7FFF'FFFF'FFFF'FFFFULL / kHundredNsPerTick;
    const u64 exit_ticks = sched::SchedNowTicks();
    const u64 clamped_ticks = (exit_ticks == 0) ? 1ULL : ((exit_ticks > kMaxTicks) ? kMaxTicks : exit_ticks);
    __atomic_store_n(&process->win32_exit_time_100ns, static_cast<i64>(clamped_ticks * kHundredNsPerTick),
                     __ATOMIC_RELEASE);

    // Publish the terminal lifecycle before making child status visible. A
    // parent already polling its queue must never observe a ready wait row
    // while the child's mutable runtime is still only Exiting.
    KASSERT(ProcessLifecycleTransition(process, ProcessLifecycleState::Exiting, ProcessLifecycleState::Exited),
            "core/process", "Process runtime teardown failed to publish Exited");
    __atomic_sub_fetch(&g_live_processes, 1, __ATOMIC_RELAXED);

    // The observer keeps only the immutable ProcessKey and durable scalar exit
    // result. Runtime teardown is complete, Exited is release-published, and
    // no scheduler or VM lock is held while its lower-ranked fixed-table lock
    // is acquired. Ordinary non-service Processes have no row and are benign.
    const ProcessKey exited_process = ProcessKeySnapshot(process);
    const u32 exit_code = ProcessWin32ExitCodeSnapshot(process);
    const ServiceExitObserverStatus exit_observer_status =
        ServiceExitObserverPublishKernelProcessExit(exited_process, exit_code);
    KASSERT(exit_observer_status == ServiceExitObserverStatus::Ok ||
                exit_observer_status == ServiceExitObserverStatus::NotFound ||
                exit_observer_status == ServiceExitObserverStatus::NotInitialized ||
                exit_observer_status == ServiceExitObserverStatus::Closed,
            "core/process", "Process exit observer rejected exact terminal publication");

    // The child retained this exact parent identity when its fixed relation
    // row was registered before scheduler publication. Transition that row in
    // place; there is no exit-time allocation or capacity failure.
    Process* parent_to_wake = QueueLinuxParentExit(process);

    if (parent_to_wake != nullptr)
    {
        RaiseLinuxSigchld(parent_to_wake, process);
        // Waiters share one queue but can select different PIDs. WakeAll is
        // required: WakeOne could wake the wrong selector and strand the
        // waiter whose child actually exited.
        sched::WaitQueueWakeAll(&parent_to_wake->linux_wait_wq);
        ProcessRelease(parent_to_wake);
    }
    // Release POSIX fcntl record locks now rather than waiting for wait4: a
    // zombie stays findable by SchedFindProcessByPidRetained, so lazy reaping
    // alone would let exited children block live callers.
    ::duetos::fs::locks::ReleasePosixOwner(process->pid);
    ::duetos::subsystems::linux::internal::LinuxVforkRelease(process->pid);
    ::duetos::subsystems::linux::internal::LinuxPidfdExitWake();
}

namespace
{
// Exits held up by an address-space reference. Only the reaper touches the
// list, so it has no lock.
Process* g_deferred_exits = nullptr;
} // namespace

bool ProcessDeferExitFromReaper(Process* process)
{
    if (mm::AddressSpaceBeginLastRelease(process->as))
        return false;
    ProcessRetain(process);
    process->exit_deferred_report_tick = sched::SchedNowTicks() + mm::kAddressSpaceRefStallTicks;
    process->exit_deferred_next = g_deferred_exits;
    g_deferred_exits = process;
    return true;
}

bool ProcessRetryDeferredExitsFromReaper()
{
    Process** link = &g_deferred_exits;
    while (*link != nullptr)
    {
        Process* process = *link;
        if (mm::AddressSpaceBeginLastRelease(process->as))
        {
            *link = process->exit_deferred_next;
            process->exit_deferred_next = nullptr;
            ProcessCompleteExitFromReaper(process);
            ipc::KWaitListSignal(&process->exit_waiters);
            ProcessRelease(process);
            continue;
        }
        const u64 now = sched::SchedNowTicks();
        if (now >= process->exit_deferred_report_tick)
        {
            const u64 refs = __atomic_load_n(&process->as->refcount.value, __ATOMIC_RELAXED);
            KLOG_WARN_2V("core/process", "exit waits for an address-space reference that stays", "pid", process->pid,
                         "refcount", refs);
            KBP_PROBE_V(::duetos::debug::ProbeId::kAsReleaseStalled, refs);
            process->exit_deferred_report_tick = now + mm::kAddressSpaceRefStallRepeatTicks;
        }
        link = &process->exit_deferred_next;
    }
    return g_deferred_exits != nullptr;
}

void ProcessRelease(Process* p)
{
    if (p == nullptr)
        return;

    // Checked CAS decrement. A load-then-atomic-sub sequence still permits two
    // buggy releasers to both witness 1: one reaches zero while the other
    // underflows to UINT64_MAX on freed storage. Refuse zero inside the
    // transition loop so only an exact witnessed value can be decremented.
    // ACQ_REL publishes the decrement and makes the sole zero-transition owner
    // observe every field write released by prior holders before reclamation.
    u64 current = __atomic_load_n(&p->refcount, __ATOMIC_ACQUIRE);
    u64 new_count = 0;
    for (;;)
    {
        if (current == 0)
            PanicWithValue("core/process", "ProcessRelease on refcount==0", reinterpret_cast<u64>(p));
        new_count = current - 1;
        if (__atomic_compare_exchange_n(&p->refcount, &current, new_count, /*weak=*/false, __ATOMIC_ACQ_REL,
                                        __ATOMIC_ACQUIRE))
        {
            break;
        }
    }
    if (new_count != 0)
        return;

    const ProcessLifecycleState lifecycle = ProcessLifecycleLoad(p);
    if (lifecycle == ProcessLifecycleState::Private)
    {
        // A creator abort was never scheduler-visible: reclaim resources but
        // emit no Job, parent, pidfd, exit-diagnostic, or lifecycle event.
        TeardownProcessRuntimeResources(p, false);
        __atomic_sub_fetch(&g_live_processes, 1, __ATOMIC_RELAXED);
    }
    else if (lifecycle == ProcessLifecycleState::Exited)
    {
        // Runtime ownership ended at last-Task exit. Strong external handles
        // keep only stable identity metadata alive until this final release.
        KASSERT(p->as == nullptr, "core/process", "Exited Process retained a live address space");
        KASSERT(!ResourceDomainKeyIsValid(p->resource_domain), "core/process",
                "Exited Process retained a resource domain");
        KASSERT(!CredentialKeyIsValid(p->credentials), "core/process", "Exited Process retained credentials");
        KASSERT(!AuthorizationContextKeyIsValid(p->authorization), "core/process",
                "Exited Process retained authorization");
        KASSERT(p->linux_parent == nullptr, "core/process", "Exited Process retained a Linux parent reference");
    }
    else
    {
        PanicWithValue("core/process", "ProcessRelease reached zero outside a terminal lifecycle state",
                       static_cast<u64>(lifecycle));
    }

    mm::KFree(p);
}

Process* CurrentProcess()
{
    sched::Task* t = sched::CurrentTask();
    if (t == nullptr)
    {
        return nullptr;
    }
    return sched::TaskProcess(t);
}

u64 ProcessLinuxSignalPendingSnapshot(const Process* process)
{
    if (process == nullptr)
        return 0;
    return __atomic_load_n(&process->linux_pending_signals, __ATOMIC_ACQUIRE);
}

namespace
{

void WakeLinuxSignalWaits(Process* process)
{
    // The sequence of a wait belongs to a queue that others share. Moving it is
    // a wake without an event: they look again and go back to sleep.
    const sync::IrqFlags flags = sync::SpinLockAcquire(process->linux_signal_waits_lock);
    for (Process::LinuxSignalWait* wait = process->linux_signal_waits; wait != nullptr; wait = wait->next)
    {
        AdvanceStableEventSequenceAtomic(wait->sequence);
        sched::WaitQueueWakeAll(wait->wq);
    }
    sync::SpinLockRelease(process->linux_signal_waits_lock, flags);
}

void WakeLinuxSignalReaders(Process* process)
{
    WakeLinuxSignalWaits(process);
    // WaitQueueWakeAll requires interrupts disabled, but callers include both
    // ordinary syscall context and trap-return paths. Preserve the incoming
    // IF state instead of unconditionally enabling interrupts on return.
    constexpr u64 kRflagsInterruptEnable = 1ULL << 9;
    const bool interrupts_were_enabled = (arch::ReadRflags() & kRflagsInterruptEnable) != 0;
    arch::Cli();
    sched::WaitQueueWakeAll(&process->linux_signal_wq);
    if (interrupts_were_enabled)
        arch::Sti();
    // A thread of this process running on another CPU in ring 3 would only
    // notice the new signal on its next tick: kick it so its IRQ return path
    // delivers now (linux_exit_work.h).
    sched::SchedKickCpusRunningProcess(process);
}

} // namespace

bool ProcessLinuxSignalRaisePending(Process* process, u32 signum)
{
    const u64 bit = ProcessLinuxSignalBit(signum);
    if (process == nullptr || bit == 0)
        return false;
    __atomic_fetch_or(&process->linux_pending_signals, bit, __ATOMIC_RELEASE);
    AdvanceStableEventSequenceAtomic(&process->linux_signal_event_sequence);
    WakeLinuxSignalReaders(process);
    return true;
}

bool ProcessLinuxSignalClaimPending(Process* process, u32 signum)
{
    const u64 bit = ProcessLinuxSignalBit(signum);
    if (process == nullptr || bit == 0)
        return false;

    u64 observed = __atomic_load_n(&process->linux_pending_signals, __ATOMIC_ACQUIRE);
    while ((observed & bit) != 0)
    {
        const u64 desired = observed & ~bit;
        if (__atomic_compare_exchange_n(&process->linux_pending_signals, &observed, desired, false, __ATOMIC_ACQ_REL,
                                        __ATOMIC_ACQUIRE))
        {
            return true;
        }
    }
    return false;
}

void ProcessLinuxSignalRestorePending(Process* process, u64 signal_mask)
{
    if (process == nullptr || signal_mask == 0)
        return;
    __atomic_fetch_or(&process->linux_pending_signals, signal_mask, __ATOMIC_RELEASE);
    AdvanceStableEventSequenceAtomic(&process->linux_signal_event_sequence);
    WakeLinuxSignalReaders(process);
}

void ProcessLinuxSignalWaitRegister(Process* process, Process::LinuxSignalWait* wait)
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(process->linux_signal_waits_lock);
    wait->next = process->linux_signal_waits;
    process->linux_signal_waits = wait;
    sync::SpinLockRelease(process->linux_signal_waits_lock, flags);
}

void ProcessLinuxSignalWaitUnregister(Process* process, Process::LinuxSignalWait* wait)
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(process->linux_signal_waits_lock);
    Process::LinuxSignalWait** link = &process->linux_signal_waits;
    while (*link != nullptr && *link != wait)
        link = &(*link)->next;
    if (*link == wait)
        *link = wait->next;
    sync::SpinLockRelease(process->linux_signal_waits_lock, flags);
}

u64 ProcessLinuxSignalEventSequenceSnapshot(const Process* process)
{
    if (process == nullptr)
        return 0;
    return __atomic_load_n(&process->linux_signal_event_sequence, __ATOMIC_ACQUIRE);
}

void ProcessLinuxSignalNotifyWaiters(Process* process)
{
    if (process == nullptr)
        return;
    AdvanceStableEventSequenceAtomic(&process->linux_signal_event_sequence);
    WakeLinuxSignalReaders(process);
}

sched::WaitQueueBlockResult ProcessWaitForLinuxSignalEvent(Process* process, u64 observed_sequence)
{
    KASSERT(process != nullptr, "core/process", "ProcessWaitForLinuxSignalEvent null process");
    if (observed_sequence == ~u64{0})
        return sched::WaitQueueBlockTimeoutCancellable(&process->linux_signal_wq, 1);
    return sched::WaitQueueBlockIfSequenceUnchangedCancellable(
        &process->linux_signal_wq, &process->linux_signal_event_sequence, observed_sequence);
}

// ---------------------------------------------------------------------------
// Linux per-signal siginfo queue + per-thread pending sets.
//
// Lock order: callers may hold g_signal_deliver_lock or g_async_lock when
// they take `linux_sigqueue_lock` (a leaf). Every wake (RaisePending /
// RestorePending / NotifyWaiters) runs after the leaf is dropped.
// ---------------------------------------------------------------------------

u64 ProcessLinuxRlimitSigpendingEffective(const Process* process)
{
    if (process == nullptr)
        return kLinuxSigQueueCap;
    const u64 cap = __atomic_load_n(&process->linux_rlimit_sigpending_cur, __ATOMIC_ACQUIRE);
    return cap > kLinuxSigQueueCap ? kLinuxSigQueueCap : cap;
}

bool ProcessLinuxPublishGroupExit(Process* process, bool was_signaled, u8 exit_signal, u32 exit_code)
{
    if (process == nullptr)
        return false;
    // Status and published bit go in with one CAS: a sender preempted after
    // winning can never leave a latched-but-unwritten status behind.
    const u32 word =
        kLinuxGroupExitPublished |
        (was_signaled ? (kLinuxGroupExitSignaled | (static_cast<u32>(exit_signal & 0x7F) << 8)) : (exit_code & 0xFFu));
    u32 expected = 0;
    return __atomic_compare_exchange_n(&process->linux_group_exit, &expected, word, false, __ATOMIC_ACQ_REL,
                                       __ATOMIC_ACQUIRE);
}

LinuxGroupExitStatus ProcessLinuxGroupExitStatus(const Process* process)
{
    LinuxGroupExitStatus status{};
    if (process == nullptr)
        return status;
    const u32 word = __atomic_load_n(&process->linux_group_exit, __ATOMIC_ACQUIRE);
    status.published = (word & kLinuxGroupExitPublished) != 0;
    status.was_signaled = (word & kLinuxGroupExitSignaled) != 0;
    status.exit_signal = status.was_signaled ? static_cast<u8>((word >> 8) & 0x7Fu) : u8{0};
    status.exit_code = status.was_signaled ? 0u : (word & 0xFFu);
    return status;
}

void ProcessLinuxRecordThreadExit(Process* process, u32 exit_code)
{
    if (process != nullptr)
        __atomic_store_n(&process->linux_thread_exit_code, exit_code & 0xFFu, __ATOMIC_RELEASE);
}

i64 ProcessLinuxSignalSend(Process* target, const LinuxSigInfo& info, u64 target_tid, bool override_rlimit,
                           bool* queued_out, bool* thread_directed_out)
{
    constexpr i64 kEagain = -11;
    constexpr i64 kEinval = -22;
    if (queued_out != nullptr)
        *queued_out = false;
    if (thread_directed_out != nullptr)
        *thread_directed_out = false;
    const u64 bit = ProcessLinuxSignalBit(info.signo);
    if (target == nullptr || bit == 0)
        return kEinval;
    const u64 rlimit = ProcessLinuxRlimitSigpendingEffective(target);
    bool thread_directed = false;
    {
        // Admission and publication are one step under the leaf lock: a
        // concurrent sender of the same standard signal must observe the
        // bit (or the thread-set bit) this send sets, or it would queue a
        // second siginfo instance and the signal would be delivered twice.
        sync::SpinLockGuard guard(target->linux_sigqueue_lock);
        bool already = false;
        if (target_tid != 0)
        {
            already =
                (LinuxThreadSigPendingGet(target->linux_thread_sigpending, kLinuxThreadSigPendingCap, target_tid) &
                 bit) != 0;
        }
        else
        {
            already = (__atomic_load_n(&target->linux_pending_signals, __ATOMIC_ACQUIRE) & bit) != 0;
        }
        const LinuxSigAdmit admit =
            LinuxSigQueueAdmit(target->linux_sigqueue, info.signo, already, rlimit, override_rlimit);
        if (admit == LinuxSigAdmit::Again)
            return kEagain;
        if (target_tid != 0)
        {
            thread_directed =
                LinuxThreadSigPendingSet(target->linux_thread_sigpending, kLinuxThreadSigPendingCap, target_tid, bit);
        }
        if (admit == LinuxSigAdmit::Queue)
        {
            LinuxSigQueueEntry entry{};
            entry.info = info;
            entry.target_tid = thread_directed ? target_tid : 0;
            const bool pushed = LinuxSigQueuePush(&target->linux_sigqueue, entry);
            if (queued_out != nullptr)
                *queued_out = pushed;
        }
        // Per-thread table full (or process-directed): publish process-wide
        // while still holding the leaf (an atomic OR; consumers clear it
        // with their own CAS and take the siginfo under this lock).
        if (!thread_directed)
            __atomic_fetch_or(&target->linux_pending_signals, bit, __ATOMIC_RELEASE);
    }
    if (thread_directed_out != nullptr)
        *thread_directed_out = thread_directed;
    // Wakes (signalfd / epoll / sigwait readers) run with no spinlock held.
    // The thread set is not part of the process bitmap; its waiters still
    // need the publication sequence to advance, exactly like a bit raise.
    ProcessLinuxSignalNotifyWaiters(target);
    return 0;
}

bool ProcessLinuxSignalTakeInfo(Process* process, u32 signum, LinuxSigInfo* info_out, bool* rearm_out)
{
    if (rearm_out != nullptr)
        *rearm_out = false;
    if (process == nullptr || ProcessLinuxSignalBit(signum) == 0)
        return false;
    LinuxSigTakeResult r{};
    {
        sync::SpinLockGuard guard(process->linux_sigqueue_lock);
        r = LinuxSigQueueTake(&process->linux_sigqueue, signum, 0, info_out);
    }
    if (rearm_out != nullptr)
        *rearm_out = r.more;
    return r.found;
}

u64 ProcessLinuxThreadSignalPendingSnapshot(const Process* process, u64 tid)
{
    if (process == nullptr || tid == 0)
        return 0;
    sync::SpinLockGuard guard(process->linux_sigqueue_lock);
    return LinuxThreadSigPendingGet(process->linux_thread_sigpending, kLinuxThreadSigPendingCap, tid);
}

bool ProcessLinuxThreadSignalClaim(Process* process, u64 tid, u32 signum, LinuxSigInfo* info_out, bool* has_info_out)
{
    if (has_info_out != nullptr)
        *has_info_out = false;
    const u64 bit = ProcessLinuxSignalBit(signum);
    if (process == nullptr || tid == 0 || bit == 0)
        return false;
    sync::SpinLockGuard guard(process->linux_sigqueue_lock);
    if ((LinuxThreadSigPendingGet(process->linux_thread_sigpending, kLinuxThreadSigPendingCap, tid) & bit) == 0)
        return false;
    const LinuxSigTakeResult r = LinuxSigQueueTake(&process->linux_sigqueue, signum, tid, info_out);
    // Bit and info move together under the leaf lock: the bit stays set
    // while another queued instance for this thread remains.
    if (!r.more)
        (void)LinuxThreadSigPendingClear(process->linux_thread_sigpending, kLinuxThreadSigPendingCap, tid, bit);
    if (has_info_out != nullptr)
        *has_info_out = r.found;
    return true;
}

void ProcessLinuxSignalUnclaim(Process* process, u64 tid, u32 signum, const LinuxSigInfo* info)
{
    const u64 bit = ProcessLinuxSignalBit(signum);
    if (process == nullptr || bit == 0)
        return;
    bool thread_restored = false;
    {
        sync::SpinLockGuard guard(process->linux_sigqueue_lock);
        if (tid != 0)
        {
            thread_restored =
                LinuxThreadSigPendingSet(process->linux_thread_sigpending, kLinuxThreadSigPendingCap, tid, bit);
        }
        if (info != nullptr)
        {
            LinuxSigQueueEntry entry{};
            entry.info = *info;
            entry.target_tid = thread_restored ? tid : 0;
            // A standard signal coalesces: if a sender queued a fresh
            // instance after the claim, that one stays the single pending
            // instance. Otherwise re-insert at the head; refused when
            // concurrent senders filled the queue -- never evict their
            // siginfo, the bit below still re-publishes this instance.
            const bool coalesced = !LinuxSigIsRealtime(signum) &&
                                   LinuxSigQueueCountFor(process->linux_sigqueue, signum, entry.target_tid) != 0;
            if (!coalesced)
                (void)LinuxSigQueuePushFront(&process->linux_sigqueue, entry);
        }
        // Publish under the leaf, like ProcessLinuxSignalSend, so a
        // concurrent standard-signal sender coalesces with this instance.
        if (!thread_restored)
            __atomic_fetch_or(&process->linux_pending_signals, bit, __ATOMIC_RELEASE);
    }
    ProcessLinuxSignalNotifyWaiters(process);
}

void ProcessLinuxSignalReleaseThread(Process* process, u64 tid)
{
    if (process == nullptr || tid == 0)
        return;
    sync::SpinLockGuard guard(process->linux_sigqueue_lock);
    (void)LinuxSigQueueDropThread(&process->linux_sigqueue, tid);
    LinuxThreadSigPendingRelease(process->linux_thread_sigpending, kLinuxThreadSigPendingCap, tid);
}

void ProcessLinuxSignalDiscard(Process* process, u32 signum)
{
    const u64 bit = ProcessLinuxSignalBit(signum);
    if (process == nullptr || bit == 0)
        return;
    {
        sync::SpinLockGuard guard(process->linux_sigqueue_lock);
        (void)LinuxSigQueueDropSigno(&process->linux_sigqueue, signum);
        for (u32 i = 0; i < kLinuxThreadSigPendingCap; ++i)
        {
            const u64 tid = process->linux_thread_sigpending[i].tid;
            if (tid != 0)
                (void)LinuxThreadSigPendingClear(process->linux_thread_sigpending, kLinuxThreadSigPendingCap, tid, bit);
        }
    }
    (void)ProcessLinuxSignalClaimPending(process, signum);
}

u64 ProcessLinuxPgid(const Process* process)
{
    if (process == nullptr)
        return 0;
    const u64 pgid = __atomic_load_n(&process->linux_pgid, __ATOMIC_ACQUIRE);
    return pgid != 0 ? pgid : process->pid;
}

u64 ProcessLinuxSid(const Process* process)
{
    if (process == nullptr)
        return 0;
    const u64 sid = __atomic_load_n(&process->linux_sid, __ATOMIC_ACQUIRE);
    return sid != 0 ? sid : process->pid;
}

void ProcessLinuxSetPgid(Process* process, u64 pgid)
{
    if (process != nullptr && pgid != 0)
        __atomic_store_n(&process->linux_pgid, pgid, __ATOMIC_RELEASE);
}

void ProcessLinuxSetSession(Process* process, u64 sid)
{
    if (process == nullptr || sid == 0)
        return;
    __atomic_store_n(&process->linux_sid, sid, __ATOMIC_RELEASE);
    __atomic_store_n(&process->linux_pgid, sid, __ATOMIC_RELEASE);
}

void ProcessLinuxCpuTimes(const Process* process, LinuxCpuTimes* out)
{
    if (out == nullptr)
        return;
    *out = LinuxCpuTimes{};
    if (process == nullptr)
        return;
    out->utime_ticks = __atomic_load_n(&process->linux_cpu_utime_ticks, __ATOMIC_RELAXED);
    out->stime_ticks = __atomic_load_n(&process->linux_cpu_stime_ticks, __ATOMIC_RELAXED);
    out->cutime_ticks = __atomic_load_n(&process->linux_cpu_children_utime_ticks, __ATOMIC_RELAXED);
    out->cstime_ticks = __atomic_load_n(&process->linux_cpu_children_stime_ticks, __ATOMIC_RELAXED);
}

bool ProcessReserveMmapRange(Process* process, u64 size_bytes, u64* base_out)
{
    constexpr u64 kUserMaxExclusive = ::duetos::mm::kUserVaTopExclusive;
    if (process == nullptr || base_out == nullptr || size_bytes == 0 || (size_bytes & (mm::kPageSize - 1)) != 0)
    {
        return false;
    }
    *base_out = 0;
    const u64 limit = process->abi_flavor == kAbiLinux ? kUserMaxExclusive : Process::kCompatAutoVmLimit;
    u64 cursor = __atomic_load_n(&process->linux_mmap_cursor, __ATOMIC_ACQUIRE);
    for (;;)
    {
        if (cursor == 0 || (cursor & (mm::kPageSize - 1)) != 0 || cursor >= limit || size_bytes > (limit - cursor))
        {
            return false;
        }
        const u64 next = cursor + size_bytes;
        if (__atomic_compare_exchange_n(&process->linux_mmap_cursor, &cursor, next, /*weak=*/false, __ATOMIC_ACQ_REL,
                                        __ATOMIC_ACQUIRE))
        {
            *base_out = cursor;
            return true;
        }
    }
}

UserAbiWordStatus ProcessCopyUserAbiWordFrom(const Process* process, const void* user_src, u64* value_out)
{
    if (process == nullptr || user_src == nullptr || value_out == nullptr)
    {
        return UserAbiWordStatus::InvalidArgument;
    }
    *value_out = 0;
    if (process->user_is_pe32)
    {
        u32 value32 = 0;
        if (!mm::CopyFromUser(&value32, user_src, sizeof(value32)))
        {
            return UserAbiWordStatus::Fault;
        }
        *value_out = value32;
        return UserAbiWordStatus::Ok;
    }
    return mm::CopyFromUser(value_out, user_src, sizeof(*value_out)) ? UserAbiWordStatus::Ok : UserAbiWordStatus::Fault;
}

UserAbiWordStatus ProcessCopyUserAbiWordTo(const Process* process, void* user_dst, u64 value)
{
    if (process == nullptr || user_dst == nullptr)
    {
        return UserAbiWordStatus::InvalidArgument;
    }
    if (process->user_is_pe32)
    {
        if (value > static_cast<u64>(~0U))
        {
            return UserAbiWordStatus::ValueTooWide;
        }
        const u32 value32 = static_cast<u32>(value);
        return mm::CopyToUser(user_dst, &value32, sizeof(value32)) ? UserAbiWordStatus::Ok : UserAbiWordStatus::Fault;
    }
    return mm::CopyToUser(user_dst, &value, sizeof(value)) ? UserAbiWordStatus::Ok : UserAbiWordStatus::Fault;
}

u64 ProcessMmapCursorSnapshot(const Process* process)
{
    return process == nullptr ? 0 : __atomic_load_n(&process->linux_mmap_cursor, __ATOMIC_ACQUIRE);
}

ScopedProcessVmTransaction::ScopedProcessVmTransaction(Process* process) : m_process(process)
{
    KASSERT(m_process != nullptr, "core/process", "null Process VM transaction");
    sched::MutexLock(&m_process->vm_transaction_lock);
}

ScopedProcessVmTransaction::~ScopedProcessVmTransaction()
{
    Unlock();
}

void ScopedProcessVmTransaction::Unlock()
{
    if (m_process == nullptr)
        return;
    sched::MutexUnlock(&m_process->vm_transaction_lock);
    m_process = nullptr;
}

ScopedProcessRuntimeAccess::ScopedProcessRuntimeAccess(Process* process) : m_process(process)
{
    KASSERT(m_process != nullptr, "core/process", "null Process runtime admission");
    sched::MutexLock(&m_process->vm_transaction_lock);
    if (ProcessLifecycleLoad(m_process) != ProcessLifecycleState::Published || m_process->as == nullptr)
    {
        sched::MutexUnlock(&m_process->vm_transaction_lock);
        m_process = nullptr;
    }
}

ScopedProcessRuntimeAccess::~ScopedProcessRuntimeAccess()
{
    Unlock();
}

void ScopedProcessRuntimeAccess::Unlock()
{
    if (m_process == nullptr)
        return;
    sched::MutexUnlock(&m_process->vm_transaction_lock);
    m_process = nullptr;
}

u64 RecordSandboxDenial(Cap cap)
{
    sched::Task* t = sched::CurrentTask();
    if (t == nullptr)
    {
        return 0;
    }
    // Defence-in-depth against early-boot pre-PerCpuInit calls and
    // any future regression where CurrentTask() returns garbage:
    // a non-null but non-canonical / non-kernel-VA pointer would
    // pass the null-check above and #GP on the next dereference.
    // The original failure mode was SyscallGateSelfTest running
    // before PerCpuInitBsp under SeaBIOS — see main.cpp at the
    // SyscallGateSelfTest call site for the full rationale. The
    // ordering bug is fixed there; this guard ensures any future
    // pre-init caller fails closed instead of triple-faulting.
    if (!PlausibleKernelAddress(reinterpret_cast<u64>(t)))
    {
        return 0;
    }
    Process* p = sched::TaskProcess(t);
    if (p == nullptr)
    {
        // Invariant: kernel-only tasks never traverse the user-syscall
        // cap-gate path. Reaching this with a null Process means a
        // kernel TU mis-routed into the sandbox-denial recorder, or a
        // user task lost its Process pointer mid-flight — both indicate
        // memory corruption or a gating-table bug. Log once so the
        // first occurrence is visible without paniccing the live system.
        KLOG_ONCE_WARN("proc", "RecordSandboxDenial: kernel-only task hit cap denial (gating bug?)");
        return 0;
    }
    // AuthorizationContext serializes the cross-CPU increment and returns the
    // exact post-increment value plus the one-shot threshold action. Use that
    // single result for logging, journaling, and termination.
    const AuthorizationActionResult denial = AuthorizationRecordDenial(p->authorization);
    if (!denial.resolved)
    {
        KLOG_ONCE_WARN("proc", "RecordSandboxDenial: stale authorization owner; terminating fail-closed");
        sched::FlagCurrentForKill(sched::KillReason::SandboxDenialThreshold);
        return ~u64{0};
    }
    const u64 denials = denial.value;

    // Fire the sandbox-denial probe at the same rate-limit the
    // existing denial logger uses (first hit + every 32nd). Same
    // motivation: a ring-3 hostile task can otherwise flood the
    // probe log with thousands of identical lines per boot.
    if (ShouldLogDenial(denials))
    {
        KBP_PROBE_V(::duetos::debug::ProbeId::kSandboxDenialCap, static_cast<u64>(cap));
        // Journal the denial. Pin = `cap/<CapName>` so dedup groups
        // every denial of a particular capability under a single
        // record (one record per cap, regardless of how many pids
        // hit it). ctx_a = the offending pid; ctx_b = the
        // post-increment denial count for that pid. The off-line
        // tooling renders this as a SoftFaultRecov record under the
        // unrecognised-producer branch today; a follow-up could
        // teach the template to recognise the `cap/` pin prefix
        // and emit a denial-specific brief (which capability is
        // the most-denied? which pid is hitting it?).
        char pin[40];
        constexpr char prefix[] = "cap/";
        constexpr u64 kPrefixLen = sizeof(prefix) - 1;
        u64 pp = 0;
        while (pp < kPrefixLen && prefix[pp] != '\0')
        {
            pin[pp] = prefix[pp];
            ++pp;
        }
        const char* cn = CapName(cap);
        u64 ci = 0;
        while (pp < 39 && cn[ci] != '\0')
        {
            pin[pp++] = cn[ci++];
        }
        pin[pp] = '\0';
        (void)::duetos::diag::FixJournalRecordSev(
            ::duetos::diag::FixDetector::SoftFaultRecov, pin,
            "sandbox: cap-gated syscall denied; review whether the cap should be granted or the call rejected", p->pid,
            denials, /*severity=*/1);
    }

    // AuthorizationContext latches this action under its registry lock, so
    // exactly one CPU performs the threshold side effects.
    if (denial.action == AuthorizationAction::DenialThresholdExceeded)
    {
        arch::SerialWrite("[sandbox] pid=");
        arch::SerialWriteHex(p->pid);
        arch::SerialWrite(" hit ");
        arch::SerialWriteHex(kSandboxDenialKillThreshold);
        arch::SerialWrite(" denials (last cap=");
        arch::SerialWrite(CapName(cap));
        arch::SerialWrite(") — terminating as malicious\n");
        const u32 pid = static_cast<u32>(p->pid);
        ::duetos::security::EventRingPublishKind(::duetos::security::EventKind::SandboxDenialKill, pid,
                                                 static_cast<u64>(cap), denials, CapName(cap));
        ::duetos::security::IrRunbookEmit(::duetos::security::EventKind::SandboxDenialKill, pid);
        sched::FlagCurrentForKill(sched::KillReason::SandboxDenialThreshold);
    }
    return denials;
}

u64 ProcessLiveCount()
{
    return __atomic_load_n(&g_live_processes, __ATOMIC_RELAXED);
}

bool ShouldLogDenial(u64 denial_index)
{
    // Rate-limit per-process denial log output. Always log the
    // first denial (so a bug in legitimate code surfaces
    // immediately), then log once every 32 thereafter. A burst
    // of 100 denials produces 1 + 3 = 4 log lines instead of
    // 100. The counter itself advances on every denial — only
    // the log is rate-limited — so the threshold-kill still
    // fires at the exact 100th attempt.
    //
    // 32 chosen because log2 is convenient and it produces ~4
    // lines at the threshold; tune if future workloads spam
    // the log at a different rate.
    return denial_index == 1 || (denial_index & 31) == 0;
}

i32 RecordFsChangeCheckLevel(Process* p, FsChange kind, u64 amount)
{
    if (p == nullptr || amount == 0)
        return -1;
    const AuthorizationActionResult result =
        AuthorizationRecordFsWriteWithClock(p->authorization, &::duetos::time::TickCount, amount, kind);
    if (!result.resolved)
    {
        KLOG_ONCE_WARN("proc", "RecordFsChange: stale authorization owner; terminating fail-closed");
        return 0;
    }
    if (result.fs_write_window != kAuthorizationNoFsWriteWindow)
        return static_cast<i32>(result.fs_write_window);
    // Overflow and a regressing accounting clock are fail-closed even when no
    // ordinary rate window is the direct cause.
    return result.action == AuthorizationAction::FsWriteRateExceeded ? 0 : -1;
}

void RecordFsChange(Process* p, FsChange kind, u64 amount)
{
    const i32 lvl = RecordFsChangeCheckLevel(p, kind, amount);
    if (lvl < 0)
        return;
    AuthorizationContextSnapshot authorization{};
    const bool have_snapshot = ProcessInspectAuthorization(p, &authorization);
    const bool have_window = have_snapshot && static_cast<u32>(lvl) < kAuthorizationFsWriteWindowCount;
    // Both kinds of bytes: the crossing may have been on their sum.
    const u64 window_bytes = have_window ? authorization.fs_write_window_bytes[static_cast<u32>(lvl)] +
                                               authorization.fs_write_window_new_bytes[static_cast<u32>(lvl)]
                                         : ~u64{0};
    const u64 window_files = have_window ? authorization.fs_write_window_files[static_cast<u32>(lvl)] : ~u64{0};
    // Threshold crossed. Log every over-cap call so the operator
    // sees how badly the rogue process pushed past the limit;
    // FlagCurrentForKill is itself idempotent so repeated calls
    // before the scheduler reaps cost nothing beyond the log.
    arch::SerialWrite("[fsguard] pid=");
    arch::SerialWriteHex(p->pid);
    arch::SerialWrite(" name=\"");
    arch::SerialWriteUntrusted(p->name != nullptr ? p->name : "<null>");
    arch::SerialWrite("\" tripped ");
    arch::SerialWrite(kFsWriteWindowLabels[lvl]);
    arch::SerialWrite(" cap (window_bytes=");
    arch::SerialWriteHex(window_bytes);
    arch::SerialWrite(" existing_files=");
    arch::SerialWriteHex(window_files);
    arch::SerialWrite(") — terminating (suspected ransomware)\n");
    RuntimeCheckerNoteFsWriteRateExceeded(static_cast<u32>(lvl));
    {
        const u32 pid = static_cast<u32>(p->pid);
        ::duetos::security::EventKind event;
        switch (lvl)
        {
        case 0:
            event = ::duetos::security::EventKind::FsWriteRateBurst;
            break;
        case 1:
            event = ::duetos::security::EventKind::FsWriteRateSustained;
            break;
        default:
            event = ::duetos::security::EventKind::FsWriteRateLong;
            break;
        }
        ::duetos::security::EventRingPublishKind(event, pid, window_bytes, static_cast<u64>(lvl),
                                                 p->name != nullptr ? p->name : "?");
        ::duetos::security::IrRunbookEmit(event, pid);
    }
    sched::FlagCurrentForKill(sched::KillReason::FsWriteRateExceeded);
}

const char* CapName(Cap c)
{
    switch (c)
    {
    case kCapNone:
        return "<none>";
    case kCapSerialConsole:
        return "SerialConsole";
    case kCapFsRead:
        return "FsRead";
    case kCapDebug:
        return "Debug";
    case kCapFsWrite:
        return "FsWrite";
    case kCapSpawnThread:
        return "SpawnThread";
    case kCapNet:
        return "Net";
    case kCapInput:
        return "Input";
    case kCapNetAdmin:
        return "NetAdmin";
    case kCapDiag:
        return "Diag";
    case kCapSchedPriority:
        return "SchedPriority";
    case kCapPowerTune:
        return "PowerTune";
    case kCapServiceControl:
        return "ServiceControl";
    case kCapJitCode:
        return "JitCode";
    case kCapAudioCapture:
        return "AudioCapture";
    case kCapCount:
        return "<sentinel>";
    default:
        return "<unknown>";
    }
}

namespace
{

// ASCII to-lower. Kernel has no stdlib; this keeps DLL name
// matching case-insensitive without pulling in <cctype>.
inline char AsciiToLower(char c)
{
    if (c >= 'A' && c <= 'Z')
        return static_cast<char>(c + ('a' - 'A'));
    return c;
}

// Case-insensitive strcmp for DLL names. Matches Win32
// convention — lld-link emits "CUSTOMDLL.dll" or
// "customdll.dll" inconsistently across toolchains.
bool DllNameEq(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
        return a == b;
    while (*a && *b)
    {
        if (AsciiToLower(*a) != AsciiToLower(*b))
            return false;
        ++a;
        ++b;
    }
    return *a == *b;
}

bool TidMatchesOwner(u64 owner_tid, u64 caller_tid)
{
    return caller_tid == 0 || caller_tid == ~0ULL || owner_tid == caller_tid;
}

bool IsDllVisibleToTid(const DllImage& img, u64 caller_tid, bool allow_unloading)
{
    if (img.state == DllLifecycleState::Attached)
        return true;
    if (img.state == DllLifecycleState::PendingAttach)
        return TidMatchesOwner(img.owner_tid, caller_tid);
    if (img.state == DllLifecycleState::Unloading)
        return allow_unloading && TidMatchesOwner(img.owner_tid, caller_tid);
    return false;
}

u32 AssignNextModuleIdLocked(Process* proc)
{
    u32 id = proc->dll_next_module_id == 0 ? 1u : proc->dll_next_module_id;
    u32 next = id + 1u;
    if (next == 0)
        next = 1u;
    proc->dll_next_module_id = next;
    return id;
}

u64 AssignNextBatchIdLocked(Process* proc)
{
    u64 id = proc->dll_next_batch_id == 0 ? 1ULL : proc->dll_next_batch_id;
    u64 next = id + 1ULL;
    if (next == 0)
        next = 1ULL;
    proc->dll_next_batch_id = next;
    return id;
}

u64 FindImageIndexByBaseLocked(const Process* proc, u64 base_va)
{
    for (u64 i = 0; i < proc->dll_image_count; ++i)
    {
        if (proc->dll_images[i].base_va == base_va)
            return i;
    }
    return proc->dll_image_count;
}

u64 FindImageIndexByIdLocked(const Process* proc, u32 module_id)
{
    if (module_id == 0)
        return proc->dll_image_count;
    for (u64 i = 0; i < proc->dll_image_count; ++i)
    {
        if (proc->dll_images[i].module_id == module_id)
            return i;
    }
    return proc->dll_image_count;
}

// Count `parent_id`'s import of `child`: one table row and one reference per
// pair. A pinned child never unloads, so it needs neither. A child that the
// full table has no row for is pinned: staying mapped too long is harmless,
// being unmapped under an importer is not.
void AddDependencyLocked(Process* proc, u32 parent_id, DllImage& child)
{
    if (parent_id == 0 || child.module_id == 0 || parent_id == child.module_id || child.pinned)
        return;
    for (u64 i = 0; i < proc->dll_dep_edge_count; ++i)
    {
        const auto& e = proc->dll_dep_edges[i];
        if (e.parent_id == parent_id && e.child_id == child.module_id)
            return;
    }
    if (proc->dll_dep_edge_count >= Process::kDllDepEdgeCap)
    {
        child.pinned = true;
        return;
    }
    proc->dll_dep_edges[proc->dll_dep_edge_count++] = Process::DllDepEdge{parent_id, child.module_id};
    ++child.ref_count;
}

void RemoveEdgesForModuleLocked(Process* proc, u32 module_id)
{
    if (module_id == 0)
        return;
    u64 dst = 0;
    for (u64 src = 0; src < proc->dll_dep_edge_count; ++src)
    {
        const auto& e = proc->dll_dep_edges[src];
        if (e.parent_id == module_id || e.child_id == module_id)
            continue;
        proc->dll_dep_edges[dst++] = e;
    }
    proc->dll_dep_edge_count = dst;
}

void RemoveImageByIndexLocked(Process* proc, u64 idx)
{
    if (idx >= proc->dll_image_count)
        return;
    const u32 mod_id = proc->dll_images[idx].module_id;
    RemoveEdgesForModuleLocked(proc, mod_id);
    for (u64 k = idx; k + 1 < proc->dll_image_count; ++k)
    {
        proc->dll_images[k] = proc->dll_images[k + 1];
    }
    --proc->dll_image_count;
    proc->dll_images[proc->dll_image_count] = DllImage{};
    proc->dll_images[proc->dll_image_count].tls_slot = -1;
}

// Lock order: dll_load_lock -> dll_image_lock -> static_tls_lock (leaf).
DllLifecycleEntry BuildLifecycleEntryLocked(const Process* proc, const DllImage& img, u64 batch_token)
{
    DllLifecycleEntry e{};
    e.base_va = img.base_va;
    e.entry_va = (img.entry_rva != 0) ? (img.base_va + static_cast<u64>(img.entry_rva)) : 0;
    e.batch_id = batch_token;
    if (img.attached_notified)
        e.flags |= kDllEntryFlagAttachCalled;
    if (img.pinned)
        e.flags |= kDllEntryFlagPinned;
    if (img.has_static_tls)
        e.flags |= kDllEntryFlagHasStaticTls;
    if (!img.disable_thread_calls)
        e.flags |= kDllEntryFlagHasThreadCalls;
    if (img.has_static_tls && img.tls_slot >= 0)
    {
        sync::SpinLockGuard tls_guard(const_cast<Process*>(proc)->static_tls_lock);
        const u32 slot = static_cast<u32>(img.tls_slot);
        if (slot < Process::kTlsMaxModules && proc->tls_modules[slot].active != 0 &&
            proc->tls_modules[slot].module_base == img.base_va)
        {
            const u32 cbs = proc->tls_modules[slot].cb_count;
            e.tls_cb_count = cbs < Process::kTlsMaxCallbacks ? cbs : static_cast<u32>(Process::kTlsMaxCallbacks);
            if (e.tls_cb_count != 0)
                e.flags |= kDllEntryFlagHasTlsCallbacks;
        }
    }
    return e;
}

u64 FindMatchingDllIndexByNameLocked(const Process* proc, const char* dll_name, u64 caller_tid)
{
    if (proc == nullptr || dll_name == nullptr || dll_name[0] == '\0')
        return proc != nullptr ? proc->dll_image_count : 0;

    auto find_exact = [&](const char* needle) -> u64
    {
        for (u64 j = 0; j < proc->dll_image_count; ++j)
        {
            const DllImage& img = proc->dll_images[j];
            if (!img.has_exports || !IsDllVisibleToTid(img, caller_tid, /*allow_unloading=*/false))
                continue;
            if (detail::PeDllStemEqCi(PeExportsDllName(img.exports), needle))
                return j;
        }
        return proc->dll_image_count;
    };

    const u64 exact = find_exact(dll_name);
    if (exact < proc->dll_image_count)
        return exact;
    const char* canon = CanonicalizeDllAlias(dll_name);
    if (canon != nullptr && canon != dll_name)
        return find_exact(canon);
    return proc->dll_image_count;
}

bool RetireActiveBatchLocked(Process* proc, u64 batch_id, u64 caller_tid)
{
    for (u64 i = proc->dll_active_batch_count; i != 0; --i)
    {
        const u64 idx = i - 1;
        if (proc->dll_active_batches[idx].batch_id == batch_id &&
            TidMatchesOwner(proc->dll_active_batches[idx].owner_tid, caller_tid))
        {
            for (u64 k = idx; k + 1 < proc->dll_active_batch_count; ++k)
                proc->dll_active_batches[k] = proc->dll_active_batches[k + 1];
            --proc->dll_active_batch_count;
            proc->dll_active_batches[proc->dll_active_batch_count] = Process::DllActiveBatch{};
            return true;
        }
    }
    return false;
}

} // namespace

u64 ProcessFindDllBaseByNameForTid(const Process* proc, const char* dll_name, u64 caller_tid)
{
    if (proc == nullptr)
    {
        KLOG_DEBUG_A(LogArea::Loader, "core/process", "ProcessFindDllBaseByName: null proc");
        return 0;
    }
    /* NULL or empty name -> return the EXE image base (Win32
     * GetModuleHandleW(NULL) semantics). pe_image_base is zero
     * for non-PE processes; the caller surfaces that as a NULL
     * HMODULE which matches the documented "no main module
     * available" behaviour. */
    if (dll_name == nullptr || dll_name[0] == '\0')
    {
        KLOG_DEBUG_AV(LogArea::Loader, "core/process", "ProcessFindDllBaseByName: empty name -> EXE pe_image_base",
                      proc->pe_image_base);
        return proc->pe_image_base;
    }
    sync::SpinLockGuard guard(proc->dll_image_lock);
    const u64 idx = FindMatchingDllIndexByNameLocked(proc, dll_name, caller_tid);
    return (idx < proc->dll_image_count) ? proc->dll_images[idx].base_va : 0;
}

u64 ProcessFindDllBaseByName(const Process* proc, const char* dll_name)
{
    return ProcessFindDllBaseByNameForTid(proc, dll_name, sched::CurrentTaskId());
}

u64 ProcessFindBuiltinDllBaseByName(const Process* proc, const char* dll_name)
{
    if (proc == nullptr)
        return 0;
    sync::SpinLockGuard guard(proc->dll_image_lock);
    const u64 idx = FindMatchingDllIndexByNameLocked(proc, dll_name, sched::CurrentTaskId());
    if (idx >= proc->dll_image_count || !IsBuiltinImage(proc->dll_images[idx].file, proc->dll_images[idx].file_len))
        return 0;
    return proc->dll_images[idx].base_va;
}

u64 ProcessFindModuleBaseByVa(const Process* proc, u64 va)
{
    if (proc == nullptr || va == 0)
    {
        return 0;
    }
    const u64 caller_tid = sched::CurrentTaskId();
    // Preloaded and live runtime DLLs first — they carry an exact mapped extent.
    {
        sync::SpinLockGuard guard(proc->dll_image_lock);
        for (u64 j = 0; j < proc->dll_image_count; ++j)
        {
            const DllImage& img = proc->dll_images[j];
            if (img.base_va == 0 || img.size == 0)
            {
                continue;
            }
            if (!IsDllVisibleToTid(img, caller_tid, /*allow_unloading=*/true))
            {
                continue;
            }
            if (va >= img.base_va && va < img.base_va + img.size)
            {
                return img.base_va;
            }
        }
    }
    // EXE fallback: no SizeOfImage is recorded for the main image,
    // so any VA at/above its base that matched no DLL is attributed
    // to the EXE. The ntdll caller re-checks the MZ/PE header at the
    // returned base before reading .pdata, so an over-broad guess
    // degrades to "no RUNTIME_FUNCTION" rather than a wild read.
    if (proc->pe_image_base != 0 && va >= proc->pe_image_base)
    {
        return proc->pe_image_base;
    }
    return 0;
}

bool ProcessTrySnapshotDllImagesForPanic(const Process* proc, DllImage* out_images, DllImageName* out_names,
                                         u64 capacity, u64* out_count)
{
    if (out_count != nullptr)
    {
        *out_count = 0;
    }
    if (proc == nullptr || out_count == nullptr || (capacity != 0 && out_images == nullptr))
    {
        return false;
    }

    // Panic/crash-dump paths must never spin-wait on dll_image_lock: this CPU
    // or an unacknowledged peer may already own it. Fail fast rather than
    // deadlocking or reading partially-published DllImage rows.
    sync::SpinLockTryGuard guard(proc->dll_image_lock);
    if (!guard)
    {
        return false;
    }

    const u64 count = proc->dll_image_count;
    if (count > Process::kDllImageCap)
    {
        return false;
    }

    const u64 copy_count = (count < capacity) ? count : capacity;
    for (u64 i = 0; i < copy_count; ++i)
    {
        out_images[i] = proc->dll_images[i];
        if (out_names != nullptr)
        {
            out_names[i] = DllImageNameCopy(proc->dll_images[i]);
        }
    }
    *out_count = copy_count;
    return true;
}

DllImageName DllImageNameCopy(const DllImage& image)
{
    DllImageName out{};
    const char* name = image.has_exports ? PeExportsDllName(image.exports) : nullptr;
    for (u64 i = 0; name != nullptr && name[i] != '\0' && i + 1 < sizeof(out.text); ++i)
    {
        out.text[i] = name[i];
    }
    return out;
}

void ProcessReleaseDllImages(Process* proc)
{
    if (proc == nullptr)
        return;
    for (;;)
    {
        const u8* file = nullptr;
        {
            // Row first, bytes second: a reader under the lock never sees an
            // image whose file bytes may be gone.
            sync::SpinLockGuard guard(proc->dll_image_lock);
            if (proc->dll_image_count == 0)
                return;
            DllImage& last = proc->dll_images[--proc->dll_image_count];
            file = last.file;
            last = DllImage{};
            last.tls_slot = -1;
        }
        loader::SxsCacheRelease(file);
    }
}

bool ProcessRegisterDllImage(Process* proc, const DllImage& image)
{
    if (proc == nullptr)
        return false;
    bool full = false;
    {
        sync::SpinLockGuard guard(proc->dll_image_lock);
        if (proc->dll_image_count >= Process::kDllImageCap)
        {
            full = true;
        }
        else
        {
            DllImage& slot = proc->dll_images[proc->dll_image_count];
            slot = image;
            if (!slot.runtime_loaded)
            {
                slot.state = DllLifecycleState::Attached;
                slot.pinned = true;
                slot.ref_count = 1;
                slot.load_batch_id = 0;
                slot.owner_tid = 0;
                if (!slot.has_static_tls)
                    slot.tls_slot = -1;
            }
            else if (slot.has_static_tls)
            {
                slot.pinned = true;
            }
            slot.module_id = AssignNextModuleIdLocked(proc);
            ++proc->dll_image_count;
        }
    }
    if (full)
    {
        arch::SerialLineGuard guard;
        arch::SerialWrite("[proc] dll-table FULL pid=");
        arch::SerialWriteHex(proc->pid);
        arch::SerialWrite(" cap=");
        arch::SerialWriteHex(Process::kDllImageCap);
        arch::SerialWrite("\n");
        return false;
    }
    return true;
}

u64 ProcessResolveDllExport(const Process* proc, const char* dll_name, const char* func_name)
{
    if (proc == nullptr || func_name == nullptr)
        return 0;
    const u64 caller_tid = sched::CurrentTaskId();
    sync::SpinLockGuard guard(proc->dll_image_lock);
    for (u64 i = 0; i < proc->dll_image_count; ++i)
    {
        const DllImage& img = proc->dll_images[i];
        if (!img.has_exports || !IsDllVisibleToTid(img, caller_tid, /*allow_unloading=*/false))
            continue;
        if (dll_name != nullptr)
        {
            const char* name = PeExportsDllName(img.exports);
            if (!DllNameEq(name, dll_name))
                continue;
        }
        PeExport e{};
        if (!PeExportLookupName(img.exports, func_name, e))
            continue;
        if (e.is_forwarder)
        {
            // Chase the forwarder through the rest of the process's
            // DLL table. The shared resolver handles both name- and
            // ordinal-form forwarders and bounds against cycles.
            const char* fwd_dll = PeExportsDllName(img.exports);
            u64 va = 0;
            if (PeResolveViaDlls(fwd_dll, func_name, proc->dll_images, proc->dll_image_count, &va))
                return va;
            return 0;
        }
        return img.base_va + static_cast<u64>(e.rva);
    }
    return 0;
}

u64 ProcessResolveDllExportByBase(const Process* proc, u64 base_va, const char* func_name)
{
    if (proc == nullptr || func_name == nullptr)
        return 0;
    const u64 caller_tid = sched::CurrentTaskId();
    sync::SpinLockGuard guard(proc->dll_image_lock);
    for (u64 i = 0; i < proc->dll_image_count; ++i)
    {
        const DllImage& img = proc->dll_images[i];
        if (!img.has_exports || !IsDllVisibleToTid(img, caller_tid, /*allow_unloading=*/true))
            continue;
        if (base_va != 0 && img.base_va != base_va)
            continue;
        PeExport e{};
        if (!PeExportLookupName(img.exports, func_name, e))
            continue;
        if (e.is_forwarder)
        {
            const char* fwd_dll = PeExportsDllName(img.exports);
            u64 va = 0;
            if (PeResolveViaDlls(fwd_dll, func_name, proc->dll_images, proc->dll_image_count, &va))
                return va;
            return 0;
        }
        return img.base_va + static_cast<u64>(e.rva);
    }
    return 0;
}

u64 ProcessCurrentLoadBatchId(const Process* proc, u64 caller_tid)
{
    if (proc == nullptr)
        return 0;
    sync::SpinLockGuard guard(proc->dll_image_lock);
    for (u64 i = proc->dll_active_batch_count; i != 0; --i)
    {
        const auto& b = proc->dll_active_batches[i - 1];
        if (TidMatchesOwner(b.owner_tid, caller_tid))
            return b.batch_id;
    }
    return 0;
}

u64 ProcessBeginDllLoadBatch(Process* proc, u64 caller_tid)
{
    if (proc == nullptr)
        return 0;
    sync::SpinLockGuard guard(proc->dll_image_lock);
    if (proc->dll_active_batch_count >= Process::kDllActiveBatchCap)
        return 0;
    const u64 id = AssignNextBatchIdLocked(proc);
    proc->dll_active_batches[proc->dll_active_batch_count++] = Process::DllActiveBatch{id, caller_tid};
    return id;
}

namespace
{

// A DLL that passes exports on to another one ("dll.name") keeps that other
// one mapped: whoever imports through it calls the target directly. Targets
// not loaded yet are found when the next importer of `exp` is recorded.
// Caller holds dll_load_lock, so the DLL's file bytes stay.
void RecordForwarderTargets(Process* proc, u32 module_id, u64 owner_tid, const PeExports& exp)
{
    char last[Process::kDllForwarderNameMax]{};
    for (u32 i = 0; i < PeExportsCount(exp); ++i)
    {
        PeExport e{};
        if (!PeExportLookupOrdinal(exp, exp.base_ordinal + i, e) || !e.is_forwarder || e.forwarder == nullptr)
            continue;
        // The DLL's name ends at the last dot; it may hold others itself.
        u64 len = 0;
        for (u64 k = 0; k < Process::kDllForwarderNameMax && e.forwarder[k] != '\0'; ++k)
        {
            if (e.forwarder[k] == '.')
                len = k;
        }
        if (len == 0)
            continue;
        bool same = last[len] == '\0';
        for (u64 k = 0; k < len && same; ++k)
            same = last[k] == e.forwarder[k];
        if (same)
            continue;
        for (u64 k = 0; k < len; ++k)
            last[k] = e.forwarder[k];
        last[len] = '\0';

        const char* host = nullptr;
        (void)::duetos::loader::ApiSetResolveStatic(last, &host);
        sync::SpinLockGuard guard(proc->dll_image_lock);
        u64 idx = FindMatchingDllIndexByNameLocked(proc, last, owner_tid);
        if (idx >= proc->dll_image_count && host != nullptr)
            idx = FindMatchingDllIndexByNameLocked(proc, host, owner_tid);
        if (idx < proc->dll_image_count)
            AddDependencyLocked(proc, module_id, proc->dll_images[idx]);
    }
}

} // namespace

bool ProcessRecordDllDependencies(Process* proc, u64 parent_base_va)
{
    if (proc == nullptr || parent_base_va == 0)
        return false;
    const u8* file = nullptr;
    u64 file_len = 0;
    u32 parent_id = 0;
    u64 owner_tid = 0;
    {
        sync::SpinLockGuard guard(proc->dll_image_lock);
        const u64 idx = FindImageIndexByBaseLocked(proc, parent_base_va);
        if (idx >= proc->dll_image_count)
            return false;
        const DllImage& parent = proc->dll_images[idx];
        file = parent.file;
        file_len = parent.file_len;
        parent_id = parent.module_id;
        owner_tid = parent.owner_tid;
    }
    if (file == nullptr || file_len == 0 || parent_id == 0)
        return true;

    struct DepWalkCtx
    {
        Process* proc;
        u32 parent_id;
        u64 owner_tid;
        bool walked[Process::kDllImageCap]; // by image index, which dll_load_lock keeps
    } ctx{proc, parent_id, owner_tid, {}};

    (void)PeEnumImportDlls(
        file, file_len,
        [](const char* dep_name, void* raw_ctx) -> bool
        {
            auto* c = static_cast<DepWalkCtx*>(raw_ctx);
            // An API-set name binds to its host DLL, so that is the one to keep.
            const char* host = nullptr;
            (void)::duetos::loader::ApiSetResolveStatic(dep_name, &host);
            u32 child_id = 0;
            PeExports child_exports{};
            {
                sync::SpinLockGuard guard(c->proc->dll_image_lock);
                u64 child_idx = FindMatchingDllIndexByNameLocked(c->proc, dep_name, c->owner_tid);
                if (child_idx >= c->proc->dll_image_count && host != nullptr)
                    child_idx = FindMatchingDllIndexByNameLocked(c->proc, host, c->owner_tid);
                if (child_idx < c->proc->dll_image_count)
                {
                    DllImage& child = c->proc->dll_images[child_idx];
                    AddDependencyLocked(c->proc, c->parent_id, child);
                    if (child.has_exports && !c->walked[child_idx])
                    {
                        c->walked[child_idx] = true;
                        child_id = child.module_id;
                        child_exports = child.exports;
                    }
                }
            }
            if (child_id != 0)
                RecordForwarderTargets(c->proc, child_id, c->owner_tid, child_exports);
            return true;
        },
        &ctx);
    return true;
}

void ProcessFinalizeBatchDependencyRefcounts(Process* proc, u64 batch_id, u64 root_base_va)
{
    if (proc == nullptr)
        return;
    sync::SpinLockGuard guard(proc->dll_image_lock);
    for (u64 i = 0; i < proc->dll_image_count; ++i)
    {
        DllImage& img = proc->dll_images[i];
        if (!img.runtime_loaded || img.load_batch_id != batch_id)
            continue;
        if (img.base_va == root_base_va)
        {
            ++img.ref_count;
        }
        else if (!img.pinned && img.ref_count == 0)
        {
            img.ref_count = 1;
        }
    }
}

u64 ProcessQueryPendingDllBatch(const Process* proc, u64 batch_id, u64 caller_tid, DllLifecycleEntry* out_entries,
                                u64 max_entries)
{
    if (proc == nullptr || batch_id == 0 || out_entries == nullptr || max_entries == 0)
        return 0;
    sync::SpinLockGuard guard(proc->dll_image_lock);
    u64 written = 0;
    for (u64 i = 0; i < proc->dll_image_count && written < max_entries; ++i)
    {
        const DllImage& img = proc->dll_images[i];
        if (img.state != DllLifecycleState::PendingAttach || img.load_batch_id != batch_id ||
            !TidMatchesOwner(img.owner_tid, caller_tid))
        {
            continue;
        }
        out_entries[written++] = BuildLifecycleEntryLocked(proc, img, batch_id);
    }
    return written;
}

u64 ProcessQueryDllTlsCallbacks(const Process* proc, u64 base_va, u64* out_callbacks, u64 max_callbacks)
{
    if (proc == nullptr || base_va == 0 || out_callbacks == nullptr || max_callbacks == 0)
        return 0;
    i16 tls_slot = -1;
    {
        sync::SpinLockGuard guard(proc->dll_image_lock);
        const u64 idx = FindImageIndexByBaseLocked(proc, base_va);
        if (idx >= proc->dll_image_count || !proc->dll_images[idx].has_static_tls)
            return 0;
        tls_slot = proc->dll_images[idx].tls_slot;
    }
    if (tls_slot < 0 || static_cast<u32>(tls_slot) >= Process::kTlsMaxModules)
        return 0;

    sync::SpinLockGuard tls_guard(const_cast<Process*>(proc)->static_tls_lock);
    const TlsModuleDesc& desc = proc->tls_modules[static_cast<u32>(tls_slot)];
    if (desc.active == 0 || desc.module_base != base_va)
        return 0;
    const u64 n = (desc.cb_count < max_callbacks ? desc.cb_count : max_callbacks);
    for (u64 i = 0; i < n && i < Process::kTlsMaxCallbacks; ++i)
    {
        out_callbacks[i] = desc.callbacks[i];
    }
    return n < Process::kTlsMaxCallbacks ? n : Process::kTlsMaxCallbacks;
}

bool ProcessCommitDllBatch(Process* proc, u64 batch_id, u64 caller_tid)
{
    if (proc == nullptr || batch_id == 0)
        return false;
    sync::SpinLockGuard guard(proc->dll_image_lock);
    for (u64 i = 0; i < proc->dll_image_count; ++i)
    {
        DllImage& img = proc->dll_images[i];
        if (img.state == DllLifecycleState::PendingAttach && img.load_batch_id == batch_id &&
            TidMatchesOwner(img.owner_tid, caller_tid))
        {
            img.state = DllLifecycleState::Attached;
            img.load_batch_id = 0;
            img.owner_tid = 0;
            if (img.entry_rva != 0)
                img.attached_notified = true;
            if (!img.pinned && img.ref_count == 0)
                img.ref_count = 1;
        }
    }
    return RetireActiveBatchLocked(proc, batch_id, caller_tid);
}

bool ProcessRollbackDllBatch(Process* proc, u64 batch_id, u64 failed_base_va, u64 caller_tid)
{
    (void)failed_base_va;
    if (proc == nullptr || batch_id == 0)
        return false;

    u32 batch_mod_ids[Process::kDllImageCap]{};
    u64 batch_mod_count = 0;
    bool retired = false;
    {
        sync::SpinLockGuard guard(proc->dll_image_lock);
        for (u64 i = 0; i < proc->dll_image_count; ++i)
        {
            const DllImage& img = proc->dll_images[i];
            if (img.state == DllLifecycleState::PendingAttach && img.load_batch_id == batch_id &&
                TidMatchesOwner(img.owner_tid, caller_tid) && img.module_id != 0 &&
                batch_mod_count < Process::kDllImageCap)
            {
                batch_mod_ids[batch_mod_count++] = img.module_id;
            }
        }
        auto in_batch = [&](u32 id) -> bool
        {
            for (u64 k = 0; k < batch_mod_count; ++k)
            {
                if (batch_mod_ids[k] == id)
                    return true;
            }
            return false;
        };
        for (u64 e = 0; e < proc->dll_dep_edge_count; ++e)
        {
            const auto& edge = proc->dll_dep_edges[e];
            if (!in_batch(edge.parent_id) || in_batch(edge.child_id))
                continue;
            const u64 child_idx = FindImageIndexByIdLocked(proc, edge.child_id);
            if (child_idx < proc->dll_image_count)
            {
                DllImage& child = proc->dll_images[child_idx];
                if (!child.pinned && child.ref_count > 1)
                    --child.ref_count;
            }
        }
        retired = RetireActiveBatchLocked(proc, batch_id, caller_tid);
    }

    for (;;)
    {
        DllImage target{};
        bool found = false;
        {
            sync::SpinLockGuard guard(proc->dll_image_lock);
            for (u64 i = proc->dll_image_count; i != 0; --i)
            {
                const u64 idx = i - 1;
                const DllImage& img = proc->dll_images[idx];
                if (img.state == DllLifecycleState::PendingAttach && img.load_batch_id == batch_id &&
                    TidMatchesOwner(img.owner_tid, caller_tid))
                {
                    target = img;
                    RemoveImageByIndexLocked(proc, idx);
                    found = true;
                    break;
                }
            }
        }
        if (!found)
            break;
        if (target.has_static_tls)
            PeRollbackRuntimeDllTls(proc, target);
        (void)DllUnload(proc->as, target);
    }
    return retired;
}

u64 ProcessAddRefOrPinDll(Process* proc, u64 addr_or_base, u32 win32_flags, u64 caller_tid)
{
    if (proc == nullptr || addr_or_base == 0)
        return 0;
    constexpr u32 kFlagPin = 0x1u;
    constexpr u32 kFlagUnchanged = 0x2u;
    constexpr u32 kFlagFromAddress = 0x4u;
    if ((win32_flags & kFlagPin) != 0 && (win32_flags & kFlagUnchanged) != 0)
        return 0;

    const u64 target_base =
        ((win32_flags & kFlagFromAddress) != 0) ? ProcessFindModuleBaseByVa(proc, addr_or_base) : addr_or_base;
    if (target_base == 0)
        return 0;
    if (proc->pe_image_base != 0 && target_base == proc->pe_image_base)
        return target_base;

    sync::SpinLockGuard guard(proc->dll_image_lock);
    const u64 idx = FindImageIndexByBaseLocked(proc, target_base);
    if (idx >= proc->dll_image_count)
        return 0;
    DllImage& img = proc->dll_images[idx];
    if (!IsDllVisibleToTid(img, caller_tid, /*allow_unloading=*/false))
        return 0;
    if ((win32_flags & kFlagPin) != 0)
    {
        img.pinned = true;
    }
    else if ((win32_flags & kFlagUnchanged) == 0 && !img.pinned)
    {
        ++img.ref_count;
    }
    return img.base_va;
}

bool ProcessDisableDllThreadCalls(Process* proc, u64 base_va, u64 caller_tid)
{
    if (proc == nullptr || base_va == 0)
        return false;
    if (proc->pe_image_base != 0 && base_va == proc->pe_image_base)
        return true;
    sync::SpinLockGuard guard(proc->dll_image_lock);
    const u64 idx = FindImageIndexByBaseLocked(proc, base_va);
    if (idx >= proc->dll_image_count)
        return false;
    DllImage& img = proc->dll_images[idx];
    if (!IsDllVisibleToTid(img, caller_tid, /*allow_unloading=*/false))
        return false;
    if (img.has_static_tls)
        return false;
    img.disable_thread_calls = true;
    return true;
}

bool ProcessBeginDllUnload(Process* proc, u64 base_va, u64 caller_tid, DllLifecycleEntry* out_entries, u64 max_entries,
                           u64* out_count)
{
    if (proc == nullptr || base_va == 0 || out_entries == nullptr || max_entries == 0 || out_count == nullptr)
        return false;
    *out_count = 0;

    sync::SpinLockGuard guard(proc->dll_image_lock);
    const u64 root_idx = FindImageIndexByBaseLocked(proc, base_va);
    if (root_idx >= proc->dll_image_count)
        return false;
    DllImage& root = proc->dll_images[root_idx];
    if (root.state != DllLifecycleState::Attached)
        return false;
    if (root.pinned)
    {
        if (root.ref_count > 1)
            --root.ref_count;
        return true;
    }
    if (root.ref_count > 1)
    {
        --root.ref_count;
        return true;
    }

    root.ref_count = 0;
    const u64 unload_tag = AssignNextBatchIdLocked(proc);
    root.state = DllLifecycleState::Unloading;
    root.owner_tid = caller_tid;
    root.load_batch_id = unload_tag;

    u64 queue[Process::kDllImageCap]{};
    u64 qhead = 0;
    u64 qtail = 0;
    queue[qtail++] = root_idx;

    while (qhead < qtail)
    {
        const u64 cur_idx = queue[qhead++];
        const u32 cur_id = proc->dll_images[cur_idx].module_id;
        for (u64 e = 0; e < proc->dll_dep_edge_count; ++e)
        {
            if (proc->dll_dep_edges[e].parent_id != cur_id)
                continue;
            const u64 child_idx = FindImageIndexByIdLocked(proc, proc->dll_dep_edges[e].child_id);
            if (child_idx >= proc->dll_image_count)
                continue;
            DllImage& child = proc->dll_images[child_idx];
            if (child.state != DllLifecycleState::Attached || child.pinned)
                continue;
            if (child.ref_count > 0)
                --child.ref_count;
            if (child.ref_count == 0 && qtail < Process::kDllImageCap)
            {
                child.state = DllLifecycleState::Unloading;
                child.owner_tid = caller_tid;
                child.load_batch_id = unload_tag;
                queue[qtail++] = child_idx;
            }
        }
    }

    const u64 count = qtail < max_entries ? qtail : max_entries;
    for (u64 i = 0; i < count; ++i)
    {
        out_entries[i] = BuildLifecycleEntryLocked(proc, proc->dll_images[queue[i]], unload_tag);
    }
    if (count > 0)
        out_entries[0].batch_id = count;
    *out_count = count;
    return true;
}

bool ProcessCompleteDllUnload(Process* proc, u64 base_va, u64 caller_tid)
{
    if (proc == nullptr || base_va == 0)
        return false;

    u64 unload_tag = 0;
    {
        sync::SpinLockGuard guard(proc->dll_image_lock);
        const u64 root_idx = FindImageIndexByBaseLocked(proc, base_va);
        if (root_idx >= proc->dll_image_count)
            return false;
        const DllImage& root = proc->dll_images[root_idx];
        if (root.state != DllLifecycleState::Unloading || !TidMatchesOwner(root.owner_tid, caller_tid))
            return false;
        unload_tag = root.load_batch_id;
    }

    for (;;)
    {
        DllImage target{};
        bool found = false;
        {
            sync::SpinLockGuard guard(proc->dll_image_lock);
            for (u64 i = proc->dll_image_count; i != 0; --i)
            {
                const u64 idx = i - 1;
                const DllImage& img = proc->dll_images[idx];
                if (img.state == DllLifecycleState::Unloading && img.load_batch_id == unload_tag &&
                    TidMatchesOwner(img.owner_tid, caller_tid))
                {
                    target = img;
                    RemoveImageByIndexLocked(proc, idx);
                    found = true;
                    break;
                }
            }
        }
        if (!found)
            break;
        if (target.has_static_tls)
            PeRollbackRuntimeDllTls(proc, target);
        (void)DllUnload(proc->as, target);
    }
    return true;
}

namespace
{

void Expect(bool cond, const char* what)
{
    if (cond)
    {
        return;
    }
    arch::SerialWrite("[process-selftest] FAIL ");
    arch::SerialWrite(what);
    arch::SerialWrite("\n");
    Panic("core/process", "ProcessSelfTest assertion failed");
}

} // namespace

void ProcessSelfTest()
{
    KLOG_TRACE_SCOPE("core/process", "ProcessSelfTest");

    // ----- CapSet bitmap basics -----
    {
        constexpr CapSet empty = CapSetEmpty();
        Expect(empty.bits == 0, "CapSetEmpty.bits == 0");
        Expect(!CapSetHas(empty, kCapSerialConsole), "empty has no SerialConsole");
        Expect(!CapSetHas(empty, kCapFsRead), "empty has no FsRead");
        Expect(!CapSetHas(empty, kCapFsWrite), "empty has no FsWrite");
        Expect(!CapSetHas(empty, kCapDebug), "empty has no Debug");
        Expect(!CapSetHas(empty, kCapSpawnThread), "empty has no SpawnThread");
        Expect(!CapSetHas(empty, kCapNet), "empty has no Net");
        Expect(!CapSetHas(empty, kCapInput), "empty has no Input");
        Expect(!CapSetHas(empty, kCapNetAdmin), "empty has no NetAdmin");
        Expect(!CapSetHas(empty, kCapDiag), "empty has no Diag");
    }
    {
        constexpr CapSet trusted = CapSetTrusted();
        Expect(trusted.bits != 0, "CapSetTrusted not empty");
        Expect(CapSetHas(trusted, kCapSerialConsole), "trusted has SerialConsole");
        Expect(CapSetHas(trusted, kCapFsRead), "trusted has FsRead");
        Expect(CapSetHas(trusted, kCapFsWrite), "trusted has FsWrite");
        Expect(CapSetHas(trusted, kCapDebug), "trusted has Debug");
        Expect(CapSetHas(trusted, kCapSpawnThread), "trusted has SpawnThread");
        Expect(CapSetHas(trusted, kCapNet), "trusted has Net");
        Expect(CapSetHas(trusted, kCapInput), "trusted has Input");
        Expect(CapSetHas(trusted, kCapNetAdmin), "trusted has NetAdmin");
        Expect(CapSetHas(trusted, kCapDiag), "trusted has Diag");
    }

    // ----- Boundary cases on the cap enum -----
    {
        CapSet s = CapSetEmpty();
        // kCapNone never enters the bitmap — it's the "no cap" sentinel.
        CapSetAdd(s, kCapNone);
        Expect(s.bits == 0, "CapSetAdd(kCapNone) is a no-op");
        Expect(!CapSetHas(s, kCapNone), "CapSetHas(kCapNone) is false");

        // kCapCount is the boundary marker, never live.
        CapSetAdd(s, kCapCount);
        Expect(s.bits == 0, "CapSetAdd(kCapCount) is a no-op");
        Expect(!CapSetHas(s, kCapCount), "CapSetHas(kCapCount) is false");
    }

    // ----- CapSetAdd accumulates without disturbing other bits -----
    {
        CapSet s = CapSetEmpty();
        CapSetAdd(s, kCapSerialConsole);
        Expect(CapSetHas(s, kCapSerialConsole), "after Add SerialConsole, set");
        Expect(!CapSetHas(s, kCapFsRead), "after Add SerialConsole, FsRead unset");
        CapSetAdd(s, kCapFsRead);
        Expect(CapSetHas(s, kCapSerialConsole), "after second Add, SerialConsole still set");
        Expect(CapSetHas(s, kCapFsRead), "after Add FsRead, set");
        // Adding the same cap twice is a no-op.
        const u64 before = s.bits;
        CapSetAdd(s, kCapSerialConsole);
        Expect(s.bits == before, "double-Add is idempotent");
    }

    // ----- CapName: every defined cap returns a real string -----
    Expect(StrEqual(CapName(kCapNone), "<none>"), "CapName(kCapNone) == <none>");
    Expect(StrEqual(CapName(kCapSerialConsole), "SerialConsole"), "CapName(SerialConsole)");
    Expect(StrEqual(CapName(kCapFsRead), "FsRead"), "CapName(FsRead)");
    Expect(StrEqual(CapName(kCapDebug), "Debug"), "CapName(Debug)");
    Expect(StrEqual(CapName(kCapFsWrite), "FsWrite"), "CapName(FsWrite)");
    Expect(StrEqual(CapName(kCapSpawnThread), "SpawnThread"), "CapName(SpawnThread)");
    Expect(StrEqual(CapName(kCapNet), "Net"), "CapName(Net)");
    Expect(StrEqual(CapName(kCapInput), "Input"), "CapName(Input)");
    Expect(StrEqual(CapName(kCapNetAdmin), "NetAdmin"), "CapName(NetAdmin)");
    Expect(StrEqual(CapName(kCapDiag), "Diag"), "CapName(Diag)");
    Expect(StrEqual(CapName(kCapSchedPriority), "SchedPriority"), "CapName(SchedPriority)");
    Expect(StrEqual(CapName(kCapPowerTune), "PowerTune"), "CapName(PowerTune)");
    Expect(StrEqual(CapName(kCapServiceControl), "ServiceControl"), "CapName(ServiceControl)");
    Expect(StrEqual(CapName(kCapJitCode), "JitCode"), "CapName(JitCode)");
    Expect(StrEqual(CapName(kCapAudioCapture), "AudioCapture"), "CapName(AudioCapture)");
    Expect(StrEqual(CapName(kCapCount), "<sentinel>"), "CapName(kCapCount) == <sentinel>");

    // Catches "added an enum value, forgot the switch arm" — every
    // entry from 1 to kCapCount must produce a non-fallback name.
    for (u32 c = 1; c < static_cast<u32>(kCapCount); ++c)
    {
        const char* name = CapName(static_cast<Cap>(c));
        Expect(name != nullptr, "CapName non-null");
        Expect(!StrEqual(name, "<unknown>"), "CapName covers every enumerator");
    }

    // ----- ShouldLogDenial rate-limit (1st, then every 32nd) -----
    Expect(ShouldLogDenial(1), "denial #1 logs");
    Expect(!ShouldLogDenial(2), "denial #2 silent");
    Expect(!ShouldLogDenial(31), "denial #31 silent");
    Expect(ShouldLogDenial(32), "denial #32 logs");
    Expect(!ShouldLogDenial(33), "denial #33 silent");
    Expect(ShouldLogDenial(64), "denial #64 logs");
    Expect(ShouldLogDenial(96), "denial #96 logs");
    Expect(ShouldLogDenial(kSandboxDenialKillThreshold - 4), "denial near threshold logs (96)");

    arch::SerialWrite("[process-selftest] PASS (CapSet + CapName + ShouldLogDenial)\n");
}

void ProcessHandleLifetimeSelfTest()
{
    // This fixture needs KMalloc and therefore runs in the Heap initcall
    // phase, unlike the pure-helper ProcessSelfTest above. The target begins
    // with one base reference plus exactly one caller-owned reference for
    // every handle transferred into the table. Closing a slot and releasing
    // a retained lookup must return precisely to the base reference.
    auto* owner = static_cast<Process*>(mm::KMalloc(sizeof(Process)));
    auto* target = static_cast<Process*>(mm::KMalloc(sizeof(Process)));
    Expect(owner != nullptr && target != nullptr, "process-handle fixtures allocated");
    memset(owner, 0, sizeof(Process));
    memset(target, 0, sizeof(Process));
    target->refcount = Process::kWin32ProcessCap + 2;

    constexpr u64 kMmapFixtureBase = 0x0000700000000000ULL;
    owner->abi_flavor = kAbiLinux;
    owner->linux_mmap_cursor = kMmapFixtureBase; // fixture is not published
    u64 first_mmap_base = 0;
    u64 second_mmap_base = 0;
    Expect(ProcessMmapCursorSnapshot(owner) == kMmapFixtureBase, "mmap cursor snapshot is exact");
    Expect(ProcessReserveMmapRange(owner, mm::kPageSize, &first_mmap_base) && first_mmap_base == kMmapFixtureBase,
           "first mmap range reservation starts at cursor");
    Expect(ProcessReserveMmapRange(owner, 2 * mm::kPageSize, &second_mmap_base) &&
               second_mmap_base == kMmapFixtureBase + mm::kPageSize,
           "second mmap range reservation is disjoint");
    Expect(!ProcessReserveMmapRange(owner, 0, &second_mmap_base), "zero-length mmap reservation rejected");
    Expect(!ProcessReserveMmapRange(owner, mm::kPageSize + 1, &second_mmap_base),
           "unaligned mmap reservation rejected");
    __atomic_store_n(&owner->linux_mmap_cursor, ::duetos::mm::kUserVaLastPage, __ATOMIC_RELEASE);
    Expect(ProcessReserveMmapRange(owner, mm::kPageSize, &second_mmap_base),
           "terminal user page can be reserved exactly once");
    Expect(!ProcessReserveMmapRange(owner, mm::kPageSize, &second_mmap_base),
           "mmap cursor cannot reach the reserved top user page");

    owner->abi_flavor = kAbiNative;
    __atomic_store_n(&owner->linux_mmap_cursor, 0, __ATOMIC_RELEASE);
    Expect(!ProcessReserveMmapRange(owner, mm::kPageSize, &second_mmap_base),
           "automatic VM reservation never returns page zero");
    __atomic_store_n(&owner->linux_mmap_cursor, Process::kCompatAutoVmBase, __ATOMIC_RELEASE);
    Expect(ProcessReserveMmapRange(owner, mm::kPageSize, &second_mmap_base) &&
               second_mmap_base == Process::kCompatAutoVmBase,
           "native automatic VM reservation starts in the PE32-safe arena");
    __atomic_store_n(&owner->linux_mmap_cursor, Process::kCompatAutoVmLimit - mm::kPageSize, __ATOMIC_RELEASE);
    Expect(ProcessReserveMmapRange(owner, mm::kPageSize, &second_mmap_base) &&
               second_mmap_base == Process::kCompatAutoVmLimit - mm::kPageSize,
           "terminal PE32-safe automatic VM page can be reserved once");
    Expect(!ProcessReserveMmapRange(owner, mm::kPageSize, &second_mmap_base),
           "native automatic VM cursor cannot cross the PE32-safe arena");

    // Process handles retain the 0x700..0x71F low-tag dispatch band while
    // carrying a non-zero generation in bits 12..30. Legacy slot-only and
    // PE32-negative values are malformed before any table access.
    Process::Win32ProcessHandleIdentity decoded_process{};
    Expect(!IsWin32ProcessHandle(Process::kWin32ProcessBase), "legacy slot-only Process handle rejected");
    Expect(!DecodeWin32ProcessHandle(Process::kWin32ProcessBase, &decoded_process),
           "legacy Process handle cannot be decoded");
    Expect(!IsWin32ProcessHandle((1ULL << 63) | (1ULL << Process::kWin32ProcessHandleGenerationShift) |
                                 Process::kWin32ProcessBase),
           "negative Process handle rejected");
    Expect(!IsWin32ProcessHandle((1ULL << 31) | (1ULL << Process::kWin32ProcessHandleGenerationShift) |
                                 Process::kWin32ProcessBase),
           "PE32-negative Process handle rejected");
    Expect(EncodeWin32ProcessHandle(Process::Win32ProcessHandleIdentity{0, 0}) == 0,
           "zero Process generation cannot encode");
    Expect(EncodeWin32ProcessHandle(
               Process::Win32ProcessHandleIdentity{static_cast<u32>(Process::kWin32ProcessCap), 1}) == 0,
           "out-of-range Process slot cannot encode");
    Expect(EncodeWin32ProcessHandle(Process::Win32ProcessHandleIdentity{
               0, static_cast<u32>(Process::kWin32ProcessHandleMaxGeneration + 1)}) == 0,
           "overflow Process generation cannot encode");
    const u64 terminal_process_encoding = EncodeWin32ProcessHandle(
        Process::Win32ProcessHandleIdentity{0, static_cast<u32>(Process::kWin32ProcessHandleMaxGeneration)});
    Expect(terminal_process_encoding != 0 && terminal_process_encoding <= Process::kWin32ProcessHandleMaxValue,
           "terminal Process generation remains PE32-positive");
    Expect(DecodeWin32ProcessHandle(terminal_process_encoding, &decoded_process) && decoded_process.slot == 0 &&
               decoded_process.generation == Process::kWin32ProcessHandleMaxGeneration,
           "terminal Process identity round-trips exactly");

    u64 handles[Process::kWin32ProcessCap]{};
    for (u32 i = 0; i < Process::kWin32ProcessCap; ++i)
    {
        handles[i] = ProcessInstallWin32ProcessHandle(owner, target);
        Expect(DecodeWin32ProcessHandle(handles[i], &decoded_process) && decoded_process.slot == i &&
                   decoded_process.generation == 1,
               "process-handle slot publication carries generation one");
    }
    Expect(ProcessWin32ProcessHandleCount(owner) == Process::kWin32ProcessCap, "process-handle count at capacity");
    Expect(ProcessInstallWin32ProcessHandle(owner, target) == 0, "process-handle saturation refused");
    Expect(__atomic_load_n(&target->refcount, __ATOMIC_ACQUIRE) == Process::kWin32ProcessCap + 2,
           "failed process-handle install preserves caller ownership");
    ProcessRelease(target); // drop the unadopted saturation-attempt ref

    const u64 first_process_handle = handles[0];
    Process* pinned = ProcessLookupWin32ProcessHandleRetained(owner, first_process_handle);
    Expect(pinned == target, "process-handle retained lookup");
    Expect(__atomic_load_n(&target->refcount, __ATOMIC_ACQUIRE) == Process::kWin32ProcessCap + 2,
           "process-handle lookup increments refcount");
    Expect(ProcessCloseWin32ProcessHandle(owner, first_process_handle), "process-handle close succeeds once");

    ProcessRetain(target); // next successful install transfers this exact ref
    const u64 second_process_handle = ProcessInstallWin32ProcessHandle(owner, target);
    Expect(second_process_handle != first_process_handle, "same-slot reuse advances the public Process identity");
    Expect(DecodeWin32ProcessHandle(second_process_handle, &decoded_process) && decoded_process.slot == 0 &&
               decoded_process.generation == 2,
           "same-slot Process reuse advances the row generation");
    Expect(ProcessLookupWin32ProcessHandleRetained(owner, first_process_handle) == nullptr,
           "stale Process handle cannot resolve a recycled row");
    Expect(!ProcessCloseWin32ProcessHandle(owner, first_process_handle),
           "stale Process close cannot detach a recycled row");
    ProcessRelease(pinned);

    // The creator bit belongs to one row: only the install that asked for it
    // reports it, and a plain install into the same slot does not inherit it.
    bool creator_bit = true;
    Process* probe = ProcessLookupWin32ProcessHandleRetained(owner, second_process_handle, &creator_bit);
    Expect(probe == target && !creator_bit, "opened Process handle carries no creator right");
    ProcessRelease(probe);
    Expect(ProcessCloseWin32ProcessHandle(owner, second_process_handle), "creator-bit probe slot closes");
    ProcessRetain(target);
    const u64 creator_handle = ProcessInstallWin32ProcessHandle(owner, target, true);
    probe = ProcessLookupWin32ProcessHandleRetained(owner, creator_handle, &creator_bit);
    Expect(probe == target && creator_bit, "spawn-installed Process handle carries the creator right");
    ProcessRelease(probe);

    ProcessDropOwnedProcessHandles(owner);
    ProcessDropOwnedProcessHandles(owner);
    Expect(ProcessWin32ProcessHandleCount(owner) == 0, "process-handle drain is idempotent");
    Expect(ProcessLookupWin32ProcessHandleRetained(owner, creator_handle) == nullptr,
           "drained Process handle cannot be looked up");
    Expect(__atomic_load_n(&target->refcount, __ATOMIC_ACQUIRE) == 1, "process-handle references balance after drain");

    // Force one row to its final publishable generation and every other row
    // retired so allocation cannot choose a different slot.
    const sync::IrqFlags process_flags = sync::SpinLockAcquire(owner->win32_handle_lock);
    for (u32 slot = 0; slot < Process::kWin32ProcessCap; ++slot)
    {
        owner->win32_proc_handles[slot].generation = Process::kWin32ProcessHandleMaxGeneration;
        owner->win32_proc_handles[slot].state = Process::Win32ProcessHandleState::Retired;
        owner->win32_proc_handles[slot].target = nullptr;
    }
    owner->win32_proc_handles[0].generation = Process::kWin32ProcessHandleMaxGeneration - 1;
    owner->win32_proc_handles[0].state = Process::Win32ProcessHandleState::Free;
    sync::SpinLockRelease(owner->win32_handle_lock, process_flags);

    ProcessRetain(target);
    const u64 final_process_handle = ProcessInstallWin32ProcessHandle(owner, target);
    Expect(DecodeWin32ProcessHandle(final_process_handle, &decoded_process) && decoded_process.slot == 0 &&
               decoded_process.generation == Process::kWin32ProcessHandleMaxGeneration,
           "terminal Process row publishes exactly once");
    Expect(ProcessCloseWin32ProcessHandle(owner, final_process_handle), "terminal Process row closes once");
    const sync::IrqFlags retired_flags = sync::SpinLockAcquire(owner->win32_handle_lock);
    const Process::Win32ProcessHandleState retired_state = owner->win32_proc_handles[0].state;
    sync::SpinLockRelease(owner->win32_handle_lock, retired_flags);
    Expect(retired_state == Process::Win32ProcessHandleState::Retired,
           "terminal Process generation retires instead of wrapping");
    Expect(ProcessInstallWin32ProcessHandle(owner, target) == 0, "retired Process rows cannot be reused");

    // File handles retain their low 0x100..0x10F tag for dispatch, but the
    // public value must carry a non-zero generation in bits 12..30. The old
    // slot-only ABI and every negative pseudo-handle are therefore malformed.
    Process::Win32FileHandleIdentity decoded{};
    Expect(!IsWin32FileHandle(Process::kWin32HandleBase), "legacy slot-only file handle rejected");
    Expect(!DecodeWin32FileHandle(Process::kWin32HandleBase, &decoded), "legacy file handle cannot be decoded");
    Expect(!IsWin32FileHandle((1ULL << 63) | (1ULL << Process::kWin32FileHandleGenerationShift) |
                              Process::kWin32HandleBase),
           "negative file handle rejected");
    Expect(!IsWin32FileHandle((1ULL << 31) | (1ULL << Process::kWin32FileHandleGenerationShift) |
                              Process::kWin32HandleBase),
           "PE32-negative file handle rejected");
    Expect(EncodeWin32FileHandle(Process::Win32FileHandleIdentity{0, 0, 0}) == 0, "zero file generation cannot encode");
    Expect(EncodeWin32FileHandle(Process::Win32FileHandleIdentity{static_cast<u32>(Process::kWin32HandleCap), 0, 1}) ==
               0,
           "out-of-range file slot cannot encode");
    Expect(EncodeWin32FileHandle(Process::Win32FileHandleIdentity{0, 0, Process::kWin32FileHandleMaxGeneration + 1}) ==
               0,
           "overflow file generation cannot encode");
    const u64 terminal_file_handle =
        EncodeWin32FileHandle(Process::Win32FileHandleIdentity{0, 0, Process::kWin32FileHandleMaxGeneration});
    Expect(terminal_file_handle != 0 && terminal_file_handle <= Process::kWin32FileHandleMaxValue,
           "terminal file generation remains PE32-positive");
    Expect(DecodeWin32FileHandle(terminal_file_handle, &decoded) &&
               decoded.generation == Process::kWin32FileHandleMaxGeneration,
           "terminal file generation round-trips exactly");

    Process::Win32FileReservation first_reservation{};
    Expect(ProcessReserveWin32FileHandle(owner, &first_reservation), "first file row reserved");
    Process::Win32FileHandle candidate{};
    candidate.kind = Process::FsBackingKind::Ramfs;
    candidate.named_pipe_registry_slot = -1;
    u64 first_file_handle = 0;
    Expect(ProcessPublishWin32FileHandle(owner, first_reservation, candidate, &first_file_handle),
           "first file row published");
    Expect(IsWin32FileHandle(first_file_handle), "published file handle has valid opaque encoding");
    Expect((first_file_handle & (1ULL << 63)) == 0, "published file handle remains positive");
    Expect(DecodeWin32FileHandle(first_file_handle, &decoded), "published file handle decodes");
    Expect(decoded.slot == first_reservation.slot && decoded.generation == first_reservation.generation,
           "decoded file identity matches reservation");
    Expect((first_file_handle & Process::kWin32FileHandleTagMask) == Process::kWin32HandleBase + first_reservation.slot,
           "published file handle preserves low tag band");
    Expect(ProcessWin32FileHandleCount(owner) == 1, "published file handle counted once");

    Process::Win32FileHandle detached{};
    Expect(!ProcessDetachWin32FileHandle(owner, Process::kWin32HandleBase, &detached),
           "legacy file handle cannot detach a live row");
    Expect(ProcessDetachWin32FileHandle(owner, first_file_handle, &detached), "exact first file identity detaches");
    Expect(detached.generation == first_reservation.generation, "detached first file identity preserved");
    Expect(ProcessWin32FileHandleCount(owner) == 0, "detached file row no longer counted");

    Process::Win32FileReservation second_reservation{};
    Expect(ProcessReserveWin32FileHandle(owner, &second_reservation), "recycled file row reserved");
    Expect(second_reservation.slot == first_reservation.slot &&
               second_reservation.generation == first_reservation.generation + 1,
           "recycled file row advances generation");
    u64 second_file_handle = 0;
    Expect(ProcessPublishWin32FileHandle(owner, second_reservation, candidate, &second_file_handle),
           "recycled file row published");
    Expect(second_file_handle != first_file_handle, "recycled file handle has distinct identity");
    Expect((second_file_handle & Process::kWin32FileHandleTagMask) ==
               (first_file_handle & Process::kWin32FileHandleTagMask),
           "recycled file handle retains its slot tag");
    Expect(!ProcessDetachWin32FileHandle(owner, first_file_handle, &detached),
           "stale file handle cannot detach recycled row");
    Expect(ProcessWin32FileHandleCount(owner) == 1, "stale close leaves recycled row live");
    Expect(ProcessDetachWin32FileHandle(owner, second_file_handle, &detached), "exact recycled file identity detaches");

    const sync::IrqFlags file_flags = sync::SpinLockAcquire(owner->win32_file_lock);
    for (u32 slot = 0; slot < Process::kWin32HandleCap; ++slot)
    {
        Process::Win32FileHandle saturated{};
        saturated.generation = Process::kWin32FileHandleMaxGeneration;
        saturated.kind = Process::FsBackingKind::None;
        saturated.named_pipe_registry_slot = -1;
        owner->win32_handles[slot] = saturated;
    }
    sync::SpinLockRelease(owner->win32_file_lock, file_flags);
    Process::Win32FileReservation saturated_reservation{};
    Expect(!ProcessReserveWin32FileHandle(owner, &saturated_reservation),
           "saturated file generations are never reused");

    // Section handles use the same positive PE32-safe shape, with the
    // 0x900..0x907 low tag and an independent process-row generation.
    Process::Win32SectionHandleIdentity decoded_section{};
    Expect(!IsWin32SectionHandle(Process::kWin32SectionBase), "legacy slot-only Section handle rejected");
    Expect(!DecodeWin32SectionHandle(Process::kWin32SectionBase, &decoded_section),
           "legacy Section handle cannot be decoded");
    Expect(!IsWin32SectionHandle((1ULL << 63) | (1ULL << Process::kWin32SectionHandleGenerationShift) |
                                 Process::kWin32SectionBase),
           "negative Section handle rejected");
    Expect(!IsWin32SectionHandle((1ULL << 31) | (1ULL << Process::kWin32SectionHandleGenerationShift) |
                                 Process::kWin32SectionBase),
           "PE32-negative Section handle rejected");
    Expect(EncodeWin32SectionHandle(Process::Win32SectionHandleIdentity{0, 0}) == 0,
           "zero Section generation cannot encode");
    Expect(EncodeWin32SectionHandle(
               Process::Win32SectionHandleIdentity{static_cast<u32>(Process::kWin32SectionCap), 1}) == 0,
           "out-of-range Section slot cannot encode");
    Expect(EncodeWin32SectionHandle(
               Process::Win32SectionHandleIdentity{0, Process::kWin32SectionHandleMaxGeneration + 1}) == 0,
           "overflow Section generation cannot encode");
    const u64 terminal_section_handle =
        EncodeWin32SectionHandle(Process::Win32SectionHandleIdentity{0, Process::kWin32SectionHandleMaxGeneration});
    Expect(terminal_section_handle != 0 && terminal_section_handle <= Process::kWin32SectionHandleMaxValue,
           "terminal Section generation remains PE32-positive");
    Expect(DecodeWin32SectionHandle(terminal_section_handle, &decoded_section) &&
               decoded_section.generation == Process::kWin32SectionHandleMaxGeneration,
           "terminal Section generation round-trips exactly");

    ResourceDomainKey section_test_domain = kInvalidResourceDomainKey;
    Expect(ResourceDomainCreateTrusted(&section_test_domain), "Section selftest resource domain created");

    Process::Win32SectionHandleReservation first_section_reservation{};
    Expect(ProcessReserveWin32SectionHandle(owner, &first_section_reservation), "first Section row reserved");
    subsystems::win32::section::SectionKey first_section_key{};
    Expect(subsystems::win32::section::SectionCreate(section_test_domain, mm::kPageSize, 0x04, &first_section_key),
           "first Section pool identity created");
    u64 first_section_handle = 0;
    Expect(ProcessPublishWin32SectionHandle(owner, first_section_reservation, first_section_key, &first_section_handle),
           "first Section row published");
    Expect(IsWin32SectionHandle(first_section_handle), "published Section handle has opaque encoding");
    Expect(DecodeWin32SectionHandle(first_section_handle, &decoded_section) &&
               decoded_section.slot == first_section_reservation.slot &&
               decoded_section.generation == first_section_reservation.generation,
           "published Section handle decodes to exact row identity");
    Expect(ProcessWin32SectionHandleCount(owner) == 1, "published Section handle counted once");

    subsystems::win32::section::SectionKey first_operation_key{};
    Expect(ProcessAcquireWin32SectionHandle(owner, first_section_handle, &first_operation_key) &&
               first_operation_key == first_section_key,
           "Section handle acquire pins exact pool generation");
    subsystems::win32::section::SectionKey detached_section_key{};
    Expect(!ProcessDetachWin32SectionHandle(owner, Process::kWin32SectionBase, &detached_section_key),
           "legacy Section handle cannot detach live row");
    Expect(ProcessDetachWin32SectionHandle(owner, first_section_handle, &detached_section_key) &&
               detached_section_key == first_section_key,
           "exact first Section identity detaches");
    subsystems::win32::section::SectionRelease(detached_section_key);
    Expect(subsystems::win32::section::SectionViewSize(first_operation_key) == mm::kPageSize,
           "operation pin keeps detached Section generation alive");
    subsystems::win32::section::SectionRelease(first_operation_key);
    Expect(subsystems::win32::section::SectionViewSize(first_section_key) == 0,
           "Section handle and operation references balance after close");

    Process::Win32SectionHandleReservation second_section_reservation{};
    Expect(ProcessReserveWin32SectionHandle(owner, &second_section_reservation), "recycled Section row reserved");
    Expect(second_section_reservation.slot == first_section_reservation.slot &&
               second_section_reservation.generation == first_section_reservation.generation + 1,
           "recycled Section row advances generation");
    subsystems::win32::section::SectionKey second_section_key{};
    Expect(subsystems::win32::section::SectionCreate(section_test_domain, mm::kPageSize, 0x04, &second_section_key),
           "recycled Section pool identity created");
    u64 second_section_handle = 0;
    Expect(
        ProcessPublishWin32SectionHandle(owner, second_section_reservation, second_section_key, &second_section_handle),
        "recycled Section row published");
    Expect(second_section_handle != first_section_handle, "same-slot Section reuse publishes a distinct generation");
    Expect(!ProcessAcquireWin32SectionHandle(owner, first_section_handle, &first_operation_key),
           "stale Section handle cannot pin recycled row");
    Expect(!ProcessDetachWin32SectionHandle(owner, first_section_handle, &detached_section_key),
           "stale Section close cannot detach recycled row");

    const u32 foreign_generation = second_section_reservation.generation + 1;
    const u64 foreign_section_handle = EncodeWin32SectionHandle(
        Process::Win32SectionHandleIdentity{second_section_reservation.slot, foreign_generation});
    Expect(foreign_section_handle != 0 && IsWin32SectionHandle(foreign_section_handle),
           "foreign-generation Section handle is structurally valid");
    Expect(!ProcessAcquireWin32SectionHandle(owner, foreign_section_handle, &first_operation_key),
           "foreign-generation Section handle cannot pin live row");
    Expect(!ProcessDetachWin32SectionHandle(owner, foreign_section_handle, &detached_section_key),
           "foreign-generation Section close cannot detach live row");
    subsystems::win32::section::SectionRelease(first_section_key);
    Expect(subsystems::win32::section::SectionViewSize(second_section_key) == mm::kPageSize,
           "stale pool-key release cannot damage recycled Section");

    // Exercise the view-row token machine with one explicit simulated view
    // reference. Claim is exclusive, Restore returns ownership to the row,
    // and Finish follows consumption of exactly that one reference.
    Expect(!ProcessHasBorrowedUserMappings(owner), "fresh process has no borrowed user mappings");
    Expect(subsystems::win32::section::SectionRetain(second_section_key), "simulated Section view reference retained");
    Process::Win32SectionViewReservation view_reservation{};
    Expect(ProcessReserveWin32SectionView(owner, &view_reservation), "Section view row reserved");
    Expect(ProcessHasBorrowedUserMappings(owner), "reserved Section view fails exec admission closed");
    constexpr u64 kTestSectionViewBase = 0x0000000054000000ULL;
    Expect(ProcessPublishWin32SectionView(owner, view_reservation, second_section_key, kTestSectionViewBase),
           "Section view row published");
    Expect(ProcessWin32SectionViewCount(owner) == 1, "published Section view counted once");
    Process::Win32SectionViewClaim view_claim{};
    Expect(ProcessClaimWin32SectionViewExact(owner, view_reservation, second_section_key, kTestSectionViewBase,
                                             &view_claim),
           "Section view claimed by exact publication identity");
    Process::Win32SectionViewClaim duplicate_view_claim{};
    Expect(!ProcessClaimWin32SectionViewExact(owner, view_reservation, second_section_key, kTestSectionViewBase,
                                              &duplicate_view_claim),
           "claimed Section view cannot be double-claimed");
    Expect(ProcessRestoreWin32SectionView(owner, view_claim), "failed-unmap token restores Section view");
    Expect(ProcessClaimWin32SectionView(owner, kTestSectionViewBase, &view_claim),
           "restored Section view can be claimed by normal unmap");
    subsystems::win32::section::SectionRelease(second_section_key); // simulated successful exact unmap
    Expect(ProcessFinishWin32SectionView(owner, view_claim), "successful-unmap token finishes Section view");
    Expect(!ProcessRestoreWin32SectionView(owner, view_claim), "finished Section view token cannot restore");
    Expect(ProcessWin32SectionViewCount(owner) == 0, "finished Section view no longer counted");
    Expect(!ProcessHasBorrowedUserMappings(owner), "finished Section view reopens exec admission");

    // Reuse the same row and VA, then prove a delayed rollback carrying the
    // first publication token cannot claim or unmap the newer view.
    Expect(subsystems::win32::section::SectionRetain(second_section_key),
           "recycled simulated Section view reference retained");
    Process::Win32SectionViewReservation recycled_view_reservation{};
    Expect(ProcessReserveWin32SectionView(owner, &recycled_view_reservation), "recycled Section view row reserved");
    Expect(recycled_view_reservation.slot == view_reservation.slot &&
               recycled_view_reservation.generation == view_reservation.generation + 1,
           "recycled Section view row advances generation");
    Expect(ProcessPublishWin32SectionView(owner, recycled_view_reservation, second_section_key, kTestSectionViewBase),
           "same-base recycled Section view published");
    Expect(!ProcessClaimWin32SectionViewExact(owner, view_reservation, second_section_key, kTestSectionViewBase,
                                              &duplicate_view_claim),
           "stale exact rollback token cannot claim same-base recycled view");
    Expect(ProcessWin32SectionViewCount(owner) == 1, "stale exact rollback leaves recycled view live");
    Expect(ProcessClaimWin32SectionViewExact(owner, recycled_view_reservation, second_section_key, kTestSectionViewBase,
                                             &view_claim),
           "recycled Section view accepts exact current token");
    subsystems::win32::section::SectionRelease(second_section_key); // simulated successful exact unmap
    Expect(ProcessFinishWin32SectionView(owner, view_claim), "recycled Section view finishes once");
    Expect(ProcessWin32SectionViewCount(owner) == 0, "recycled Section view no longer counted");
    Expect(!ProcessHasBorrowedUserMappings(owner), "recycled Section teardown clears borrowed-map gate");

    owner->linux_shm_attaches[0].in_use = true;
    owner->linux_shm_attaches[0].shmid = 1;
    owner->linux_shm_attaches[0].base_va = Process::kLinuxShmArenaBase;
    owner->linux_shm_attaches[0].page_count = 1;
    Expect(ProcessHasBorrowedUserMappings(owner), "live SysV SHM attachment blocks exec admission");
    owner->linux_shm_attaches[0] = Process::LinuxShmAttach{};
    Expect(!ProcessHasBorrowedUserMappings(owner), "SysV SHM detach reopens exec admission");

    Expect(ProcessDetachWin32SectionHandle(owner, second_section_handle, &detached_section_key) &&
               detached_section_key == second_section_key,
           "exact recycled Section identity detaches");
    subsystems::win32::section::SectionRelease(detached_section_key);
    Expect(subsystems::win32::section::SectionViewSize(second_section_key) == 0,
           "recycled Section references balance after close");

    const sync::IrqFlags section_flags = sync::SpinLockAcquire(owner->win32_section_lock);
    for (u32 slot = 0; slot < Process::kWin32SectionCap; ++slot)
    {
        owner->win32_section_handles[slot].generation = Process::kWin32SectionHandleMaxGeneration;
        owner->win32_section_handles[slot].state = Process::Win32SectionHandleState::Free;
        owner->win32_section_handles[slot].key = subsystems::win32::section::kInvalidSectionKey;
    }
    sync::SpinLockRelease(owner->win32_section_lock, section_flags);
    Process::Win32SectionHandleReservation saturated_section_reservation{};
    Expect(!ProcessReserveWin32SectionHandle(owner, &saturated_section_reservation),
           "saturated Section row generations are never reused");

    Expect(ResourceDomainRelease(section_test_domain), "Section selftest resource domain released");

    // Panic-safe DLL ledger snapshot: unlocked copy, capacity clamp, fail-fast
    // on held dll_image_lock, and fail-fast on out-of-range dll_image_count.
    {
        DllImage snap[2]{};
        u64 snap_count = 99;
        Expect(!ProcessTrySnapshotDllImagesForPanic(nullptr, snap, nullptr, 2, &snap_count) && snap_count == 0,
               "panic DLL snapshot rejects null proc");
        Expect(!ProcessTrySnapshotDllImagesForPanic(owner, nullptr, nullptr, 1, &snap_count) && snap_count == 0,
               "panic DLL snapshot rejects null buffer with non-zero cap");

        DllImage img0{};
        img0.base_va = 0x10000000ULL;
        img0.size = 0x4000ULL;
        DllImage img1{};
        img1.base_va = 0x20000000ULL;
        img1.size = 0x8000ULL;
        Expect(ProcessRegisterDllImage(owner, img0) && ProcessRegisterDllImage(owner, img1),
               "panic DLL snapshot fixture images registered");

        Expect(ProcessTrySnapshotDllImagesForPanic(owner, snap, nullptr, 2, &snap_count) && snap_count == 2 &&
                   snap[0].base_va == 0x10000000ULL && snap[1].base_va == 0x20000000ULL,
               "panic DLL snapshot copies published rows");

        snap_count = 99;
        Expect(ProcessTrySnapshotDllImagesForPanic(owner, snap, nullptr, 1, &snap_count) && snap_count == 1 &&
                   snap[0].base_va == 0x10000000ULL,
               "panic DLL snapshot respects caller capacity");

        bool held_result = true;
        u64 held_count = 99;
        {
            sync::SpinLockGuard hold_dll(owner->dll_image_lock);
            held_result = ProcessTrySnapshotDllImagesForPanic(owner, snap, nullptr, 2, &held_count);
        }
        Expect(!held_result && held_count == 0, "panic DLL snapshot fails fast when dll_image_lock is held");

        owner->dll_image_count = Process::kDllImageCap + 1;
        snap_count = 99;
        Expect(!ProcessTrySnapshotDllImagesForPanic(owner, snap, nullptr, 2, &snap_count) && snap_count == 0,
               "panic DLL snapshot fails fast on corrupt dll_image_count");
        owner->dll_image_count = 0;
    }

    mm::KFree(target);
    mm::KFree(owner);
    arch::SerialWrite("[process-handle-selftest] PASS (process + opaque file + Section lifetime)\n");
}

// ---------------------------------------------------------------
// Stdin ring buffer — per-process keyboard input pipe.
//
// Producer: kbd-reader thread in core/main.cpp. Consumers are ring-3 tasks in
// SYS_STDIN_READ. A per-ring spinlock protects the bytes and both cursors; an
// atomic event sequence closes the otherwise racy empty-check/waiter-enqueue
// window without nesting the scheduler lock under the ring lock.
//
// Overflow policy: when full, drop exactly the oldest byte before inserting
// the new byte. This preserves the newest kCap bytes and avoids back-pressure
// from a wedged reader into the keyboard input path.
// ---------------------------------------------------------------

namespace
{

// Single-process stdin focus. The pointer is protected by this lock and owns
// exactly one Process reference while non-null. Published runtime teardown
// breaks the otherwise self-pinning edge before the last Task pin is dropped.
constinit sync::SpinLock g_stdin_focus_lock{};
constinit Process* g_stdin_focus = nullptr;

void StdinAdvanceEventLocked(Process::StdinRing& ring)
{
    const u64 previous = __atomic_load_n(&ring.event_sequence, __ATOMIC_RELAXED);
    KASSERT(previous != ~u64{0}, "core/process", "stdin event sequence saturated");
    __atomic_store_n(&ring.event_sequence, previous + 1, __ATOMIC_RELEASE);
}

void StdinFocusClaimIfEmpty(Process* process)
{
    if (process == nullptr)
        return;

    ProcessRetain(process);
    ScopedProcessRef candidate(process);
    ScopedProcessRuntimeAccess runtime_access(process);
    if (!runtime_access)
        return;

    sync::SpinLockGuard focus_guard(g_stdin_focus_lock);
    if (g_stdin_focus == nullptr)
        g_stdin_focus = candidate.Detach();
}

void StdinFocusClearIf(Process* process)
{
    Process* detached = nullptr;
    {
        sync::SpinLockGuard focus_guard(g_stdin_focus_lock);
        if (g_stdin_focus == process)
        {
            detached = g_stdin_focus;
            g_stdin_focus = nullptr;
        }
    }
    // ProcessRelease may run teardown or panic, so never call it under the
    // focus spinlock. The reaper still owns the dying Task's pin here.
    ProcessRelease(detached);
}

} // namespace

void ProcessClaimStdinFocus(Process* process)
{
    StdinFocusClaimIfEmpty(process);
}

bool ProcessStdinHasInput(Process* process)
{
    if (process == nullptr)
        return false;
    sync::SpinLockGuard ring_guard(process->stdin_ring.lock);
    return process->stdin_ring.head != process->stdin_ring.tail;
}

i64 ProcessReadStdinBlocking(Process* proc, void* dst_user, u64 cap)
{
    if (proc == nullptr || dst_user == nullptr || cap == 0)
        return -1;
    // Claim the focus without holding runtime admission across the blocking
    // wait below. The focus itself owns the durable Process reference.
    StdinFocusClaimIfEmpty(proc);

    Process::StdinRing& r = proc->stdin_ring;
    u8 scratch[Process::StdinRing::kCap];
    u32 to_copy_u32 = 0;

    for (;;)
    {
        u64 observed_sequence = 0;
        {
            sync::SpinLockGuard ring_guard(r.lock);
            const u32 available = static_cast<u32>(r.head - r.tail);
            if (available != 0)
            {
                to_copy_u32 = (cap < available) ? static_cast<u32>(cap) : available;
                for (u32 i = 0; i < to_copy_u32; ++i)
                    scratch[i] = r.buf[(r.tail + i) & (Process::StdinRing::kCap - 1)];
                r.tail += to_copy_u32;
            }
            observed_sequence = __atomic_load_n(&r.event_sequence, __ATOMIC_ACQUIRE);
        }

        if (to_copy_u32 != 0)
            break;

        // If a producer published after the empty snapshot, the scheduler
        // declines to block. Otherwise it enqueues us and hands off under one
        // continuous scheduler-lock critical section, closing the lost wake.
        // A killed reader leaves here: no key has to come first, and nothing
        // was taken from the ring.
        if (sched::WaitQueueBlockIfSequenceUnchangedCancellable(&r.waiters, &r.event_sequence, observed_sequence) ==
            sched::WaitQueueBlockResult::Cancelled)
            return kStdinReadInterrupted;
    }

    // User access may fault or block and therefore occurs after dropping the
    // ring spinlock. As before, a failed copy consumes the drained bytes.
    if (!mm::CopyToUser(dst_user, scratch, to_copy_u32))
        return -1;
    return static_cast<i64>(to_copy_u32);
}

i64 ProcessPeekStdin(Process* proc, void* dst_user, u64 cap)
{
    if (proc == nullptr)
        return -1;

    // Same focus-claim as the blocking read: a consumer that polls
    // before ever blocking (kbhit-style loops driving
    // GetNumberOfConsoleInputEvents) must still register as the
    // kbd-reader's destination, or the ring it polls stays empty
    // forever.
    StdinFocusClaimIfEmpty(proc);

    Process::StdinRing& r = proc->stdin_ring;
    u8 scratch[Process::StdinRing::kCap];
    u32 available = 0;
    u32 to_copy = 0;

    {
        sync::SpinLockGuard ring_guard(r.lock);
        available = static_cast<u32>(r.head - r.tail);
        if (dst_user != nullptr && cap != 0 && available != 0)
        {
            to_copy = (cap < available) ? static_cast<u32>(cap) : available;
            for (u32 i = 0; i < to_copy; ++i)
                scratch[i] = r.buf[(r.tail + i) & (Process::StdinRing::kCap - 1)];
            // Tail deliberately NOT advanced — peek never consumes.
        }
    }

    // User access may fault and therefore occurs after dropping the
    // ring spinlock. A failed copy consumed nothing, so plain -1 is
    // a complete rollback.
    if (to_copy != 0 && !mm::CopyToUser(dst_user, scratch, to_copy))
        return -1;
    return static_cast<i64>(available);
}

bool ProcessStdinFocusActive()
{
    Process* process = nullptr;
    {
        sync::SpinLockGuard focus_guard(g_stdin_focus_lock);
        if (g_stdin_focus != nullptr)
        {
            ProcessRetain(g_stdin_focus);
            process = g_stdin_focus;
        }
    }
    ScopedProcessRef focus_pin(process);
    if (!focus_pin)
        return false;

    ScopedProcessRuntimeAccess runtime_access(process);
    return static_cast<bool>(runtime_access);
}

bool ProcessFeedStdinFocusChar(char c)
{
    Process* process = nullptr;
    {
        sync::SpinLockGuard focus_guard(g_stdin_focus_lock);
        if (g_stdin_focus != nullptr)
        {
            ProcessRetain(g_stdin_focus);
            process = g_stdin_focus;
        }
    }
    ScopedProcessRef focus_pin(process);
    if (!focus_pin)
        return false;

    ScopedProcessRuntimeAccess runtime_access(process);
    if (!runtime_access)
        return false;

    Process::StdinRing& r = process->stdin_ring;
    {
        sync::SpinLockGuard ring_guard(r.lock);
        if (r.head - r.tail >= Process::StdinRing::kCap)
            ++r.tail;
        r.buf[r.head & (Process::StdinRing::kCap - 1)] = static_cast<u8>(c);
        ++r.head;
        StdinAdvanceEventLocked(r);
    }

    // Wake after publishing and after dropping the ring lock: waiter enqueue
    // and this wake serialize on the scheduler lock without a lock inversion.
    sched::WaitQueueWakeOne(&r.waiters);
    ipc::KWaitListSignal(&r.wait_list);
    return true;
}

bool ProcessSnapshotLinuxCwd(const Process* process, LinuxCwdSnapshot* snapshot_out)
{
    if (snapshot_out == nullptr)
        return false;
    *snapshot_out = LinuxCwdSnapshot{};
    if (process == nullptr)
        return false;

    LinuxCwdSnapshot candidate{};
    {
        // Leaf critical section: fixed storage copy only. Validation and
        // result publication happen after IRQ state and the lock are restored.
        sync::SpinLockGuard cwd_guard(process->linux_cwd_lock);
        for (u64 i = 0; i < Process::kLinuxCwdCap; ++i)
            candidate.path[i] = process->linux_cwd[i];
    }

    while (candidate.length < Process::kLinuxCwdCap && candidate.path[candidate.length] != 0)
        ++candidate.length;
    if (candidate.length == Process::kLinuxCwdCap)
        return false;

    *snapshot_out = candidate;
    return true;
}

bool ProcessReplaceLinuxCwd(Process* process, const char* path, u64 length)
{
    if (process == nullptr || path == nullptr || length == 0 || length >= Process::kLinuxCwdCap)
        return false;

    // Copy and validate before taking the spinlock. Besides keeping the
    // critical section bounded, this prevents an invalid source read from
    // occurring with IRQs disabled. Callers must supply a trusted kernel
    // buffer; user pointers are copied before entering this API.
    char candidate[Process::kLinuxCwdCap]{};
    for (u64 i = 0; i < length; ++i)
    {
        if (path[i] == 0)
            return false;
        candidate[i] = path[i];
    }

    {
        // Leaf critical section: never nest with fd/OFD/handle/VM locks and
        // never allocate, copy user memory, invoke VFS, log, or schedule here.
        sync::SpinLockGuard cwd_guard(process->linux_cwd_lock);
        for (u64 i = 0; i < Process::kLinuxCwdCap; ++i)
            process->linux_cwd[i] = candidate[i];
    }
    return true;
}

// =========================================================================
// Linux fd-table helpers — see process.h for contract details.
// =========================================================================

namespace
{

// Mirrors duetos::subsystems::linux::internal::LinuxFdEffectiveMax,
// inlined here so the helper layer doesn't have to pull in the
// Linux subsystem's private header. Both definitions read the
// same `linux_rlimit_nofile_cur` field; keeping them in sync is
// a one-line change if the cap ever moves.
constexpr u32 kLinuxFdHardCap = 16;

u32 LinuxFdEffectiveMaxLocal(const Process* p)
{
    if (p == nullptr)
        return kLinuxFdHardCap;
    const u64 cap = p->linux_rlimit_nofile_cur;
    if (cap == 0xFFFFFFFFFFFFFFFFull || cap > kLinuxFdHardCap)
        return kLinuxFdHardCap;
    return static_cast<u32>(cap);
}

// KFileKind ↔ legacy LinuxFd::state mapping. Tags are wire-
// compatible (numeric values match) — see kfile.h's enum class
// KFileKind. Cast keeps process.cpp from having to reach into
// the ipc:: namespace at every helper site.
inline ::duetos::ipc::KFileKind KindOf(u8 state)
{
    return static_cast<::duetos::ipc::KFileKind>(state);
}

// ----------------------------------------------------------------
// Open-file-description (OFD) pool.
//
// POSIX models an open() as creating a kernel "open file
// description" that carries the file offset and the O_* status
// flags. A file descriptor is a per-process handle that points
// AT a description. dup()/dup2()/dup3() and fork() create new
// descriptors that point at the SAME description — so a seek or
// an F_SETFL through one fd is observed through its dup. close()
// drops the descriptor's reference; the description is freed when
// the last referencing fd closes.
//
// `Process::LinuxFd::ofd` is a 1-based index into this pool
// (0 = "no description"). The pool is kernel-wide because
// fork-inherited descriptions are shared ACROSS processes — the
// description is not owned by any single fd table. A ticket
// spinlock serialises alloc / retain / release; the per-field
// offset/flags reads and writes also take it so a concurrent
// seek from a sibling fd (another thread sharing the table, or a
// forked peer) can't tear a 64-bit offset.
//
// Sizing: 64 live descriptions kernel-wide is comfortable for the
// smoke / static-musl workloads (≤16 fds per process, a handful
// of processes). The pool is fixed so the path stays allocation-
// free and lock-bounded; exhaustion surfaces as a false return
// from `LinuxFdOpenDescription` which the caller maps to -ENFILE.
constexpr u32 kOfdPoolCap = 64;

// Record and pool primitives live in proc/linux_ofd_pool.h (shared with the
// hosted tests); the pool storage and its lock live here.
using linux_ofd::OpenFileDescription;

constinit OpenFileDescription g_ofd_pool[kOfdPoolCap] = {};
sync::SpinLock g_ofd_lock{};
u64 g_ofd_next_lock_gen = 1;

// Allocate a fresh description with refcount 1. Returns the
// 1-based pool index, or 0 if the pool is exhausted. Caller holds
// g_ofd_lock. `fat32_volume_tag`: linux_ofd::Fat32VolumeTag of the payload.
u16 OfdAllocLocked(u64 offset, u32 status_flags, u32 first_cluster, u32 size, u64 vfs_object, u64 vfs_generation,
                   u32 fat32_volume_tag)
{
    const u16 idx = linux_ofd::OfdAllocLocked(g_ofd_pool, kOfdPoolCap, offset, status_flags, first_cluster, size,
                                              vfs_object, vfs_generation, fat32_volume_tag, g_ofd_next_lock_gen);
    if (idx != 0)
    {
        ++g_ofd_next_lock_gen;
        if (g_ofd_next_lock_gen == 0)
            g_ofd_next_lock_gen = 1;
    }
    return idx;
}

// Checked retain for an existing description. Caller holds g_ofd_lock.
bool OfdRetainLocked(u16 ofd)
{
    return linux_ofd::OfdRetainLocked(g_ofd_pool, kOfdPoolCap, ofd);
}

constexpr u64 kLinuxFdKFileRights =
    ::duetos::ipc::kHandleRightDuplicate | ::duetos::ipc::kHandleRightTransfer | ::duetos::ipc::kHandleRightDestroy;
// Owner-bound KFiles (e.g. DirSnapshot whose destroy callback works on
// `owner->win32_dirs[]`) MUST NEVER carry kHandleRightTransfer: no other
// process can use them through ServiceEndpointIngress / ObjectTransferExport.
constexpr u64 kLinuxFdOwnerBoundKFileRights = ::duetos::ipc::kHandleRightDuplicate | ::duetos::ipc::kHandleRightDestroy;

u64 LinuxFdRightsForKFile(const ::duetos::ipc::KObject* obj)
{
    return ::duetos::ipc::KFileIsOwnerBound(obj) ? kLinuxFdOwnerBoundKFileRights : kLinuxFdKFileRights;
}

bool LinuxFdKFileAllowedInProcess(const ::duetos::ipc::KObject* obj, const Process* destination)
{
    if (obj == nullptr || obj->type != ::duetos::ipc::KObjectType::File)
        return true;
    const auto* kf = reinterpret_cast<const ::duetos::ipc::KFile*>(obj);
    if (kf->owner != nullptr && kf->owner != destination)
        return false;
    if (kf->kind == ::duetos::ipc::KFileKind::DirSnapshot && kf->owner != destination)
        return false;
    return true;
}

bool LinuxFdNextGeneration(u32 generation, u32* next_out)
{
    if (next_out == nullptr)
        return false;
    *next_out = 0;
    if (generation == Process::kLinuxFdGenerationExhausted)
        return false;
    const u32 next = generation + 1;
    KASSERT(next != 0, "proc/linux-fd", "fd generation wrapped despite saturation guard");
    *next_out = next;
    return true;
}

void LinuxFdClearSnapshot(Process::LinuxFd* snapshot)
{
    if (snapshot == nullptr)
        return;
    memset(snapshot, 0, sizeof(*snapshot));
    snapshot->kf_handle = ::duetos::ipc::kHandleInvalid;
}

void LinuxFdClearSlotLocked(Process::LinuxFd& slot)
{
    // LinuxFdNextGeneration zeroes *next_out before it decides whether the
    // epoch can advance, so a saturated slot comes back as 0 with a false
    // return. Seeding `generation` with the exhausted marker and discarding
    // that return therefore published 0 — which both violates "zero is never
    // published" and un-retires a slot the header promises is permanently
    // retired, letting a stale receipt become current again. Honour the
    // return value instead.
    u32 next = 0;
    const bool advanced = LinuxFdNextGeneration(slot.generation, &next);
    LinuxFdClearSnapshot(&slot);
    slot.generation = advanced ? next : Process::kLinuxFdGenerationExhausted;
}

// Reservations are for the slots an open can get; 0..2 are never promised.
constexpr u32 kLinuxFdFirstOpen = 3;

bool LinuxFdSlotFreeLocked(const Process* p, u32 fd)
{
    return p->linux_fds[fd].state == 0 && p->linux_fds[fd].generation != Process::kLinuxFdGenerationExhausted;
}

// May the free slot `fd` below `fd_max` be taken, or would that use one that
// LinuxFdReserve promised? `excluded` is a free slot the caller takes as well
// (-1: none).
bool LinuxFdSlotUnpromisedLocked(const Process* p, u32 fd, u32 fd_max, i32 excluded = -1)
{
    if (fd < kLinuxFdFirstOpen || p->linux_fd_reserved == 0)
        return true;
    u32 free_slots = 0;
    for (u32 i = kLinuxFdFirstOpen; i < fd_max; ++i)
        free_slots += (static_cast<i32>(i) != excluded && LinuxFdSlotFreeLocked(p, i)) ? 1u : 0u;
    return free_slots > p->linux_fd_reserved;
}

i32 LinuxFdFindLowestLocked(Process* p, u32 lo, u32 fd_max, i32 excluded = -1)
{
    sync::SpinLockAssertHeld(p->linux_fd_lock);
    for (u32 fd = lo; fd < fd_max; ++fd)
    {
        if (static_cast<i32>(fd) != excluded && LinuxFdSlotFreeLocked(p, fd))
            return LinuxFdSlotUnpromisedLocked(p, fd, fd_max, excluded) ? static_cast<i32>(fd) : -1;
    }
    return -1;
}

} // namespace

bool LinuxOfdReferencesIdentity(u64 object, u64 generation)
{
    if (object == 0)
        return false;
    sync::SpinLockGuard guard(g_ofd_lock);
    return linux_ofd::OfdReferencesFat32IdentityLocked(g_ofd_pool, kOfdPoolCap, object, generation);
}

namespace
{

// Every fd / receipt / transfer release ends here. No spinlock may be held:
// the last release of a FAT32 description reaps its volume (see
// linux_ofd::OfdReleaseAndReap).
//
// `file` is the descriptor or receipt that ends: if it was the last and the
// file was open for writing, watchers hear of it (IN_CLOSE_WRITE). `owner` is
// the process whose names `file->path` uses, by default the current one.
void LinuxFdReleaseOfd(u16 ofd, const Process::LinuxFd* file = nullptr, const Process* owner = nullptr)
{
    u32 status_flags = 0;
    const bool last =
        linux_ofd::OfdReleaseAndReap(g_ofd_pool, kOfdPoolCap, g_ofd_lock, ofd, &::duetos::fs::locks::ReleaseFlockOwner,
                                     &::duetos::subsystems::linux::internal::EpollForgetDescription, &status_flags);
    if (last && file != nullptr)
        ::duetos::subsystems::linux::internal::PublishLinuxFileClosed(owner != nullptr ? owner : CurrentProcess(),
                                                                      *file, status_flags);
}

void LinuxFdOverlayOfdSnapshotLocked(const OpenFileDescription& description, Process::LinuxFd* snapshot)
{
    snapshot->offset = description.offset;
    if (snapshot->state != 2)
        return;
    snapshot->first_cluster = description.first_cluster;
    snapshot->size = description.size;
    snapshot->vfs_object = description.vfs_object;
    snapshot->vfs_generation = description.vfs_generation;
}

OpenFileDescription* LinuxFdGuardDescriptionLocked(const LinuxFdIoGuard* guard)
{
    if (guard == nullptr || !guard->held || guard->ofd == 0 || guard->ofd > kOfdPoolCap)
        return nullptr;
    OpenFileDescription& description = g_ofd_pool[guard->ofd - 1];
    if (description.refcount == 0 || guard->position_lock != &description.position_lock)
        return nullptr;
    return &description;
}

bool LinuxFdReceiptValid(const Process::LinuxFd& snapshot, ::duetos::ipc::KObject* kfile_ref, bool owns_ofd_ref,
                         bool owns_devpts_ref)
{
    if (snapshot.state == 0 || snapshot.kf_handle != ::duetos::ipc::kHandleInvalid)
        return false;
    if ((snapshot.ofd != 0) != owns_ofd_ref)
        return false;
    if (::duetos::subsystems::linux::LinuxDevPtsIsFd(snapshot) != owns_devpts_ref)
        return false;
    return kfile_ref == nullptr || kfile_ref->type == ::duetos::ipc::KObjectType::File;
}

bool LinuxFdAcquiredShapeValid(const LinuxFdAcquired* acquired)
{
    return acquired != nullptr && acquired->snapshot.state != 0 && acquired->snapshot.generation != 0 &&
           acquired->snapshot.kf_handle == ::duetos::ipc::kHandleInvalid &&
           (acquired->snapshot.ofd != 0) == acquired->owns_ofd_ref &&
           ::duetos::subsystems::linux::LinuxDevPtsIsFd(acquired->snapshot) == acquired->owns_devpts_ref &&
           (acquired->kfile_ref == nullptr || acquired->kfile_ref->type == ::duetos::ipc::KObjectType::File);
}

bool LinuxFdGuardMatchesAcquired(const LinuxFdAcquired* acquired, const LinuxFdIoGuard* guard)
{
    return LinuxFdAcquiredShapeValid(acquired) && guard != nullptr && guard->held && guard->position_lock != nullptr &&
           guard->ofd == acquired->snapshot.ofd;
}

bool LinuxFdMatchesAcquiredLocked(Process* p, u32 fd, const LinuxFdAcquired* acquired)
{
    sync::SpinLockAssertHeld(p->linux_fd_lock);
    if (!LinuxFdAcquiredShapeValid(acquired) || fd >= kLinuxFdHardCap)
        return false;
    const Process::LinuxFd& slot = p->linux_fds[fd];
    return slot.state == acquired->snapshot.state && slot.generation == acquired->snapshot.generation &&
           slot.ofd == acquired->snapshot.ofd &&
           (slot.kf_handle != ::duetos::ipc::kHandleInvalid) == (acquired->kfile_ref != nullptr);
}

bool LinuxFdRetainPreparedIdentity(const LinuxFdPrepared* prepared, LinuxFdAcquired* acquired)
{
    *acquired = {};
    LinuxFdClearSnapshot(&acquired->snapshot);
    if (prepared == nullptr || !LinuxFdReceiptValid(prepared->snapshot, prepared->kfile_ref, prepared->owns_ofd_ref,
                                                    ::duetos::subsystems::linux::LinuxDevPtsIsFd(prepared->snapshot)))
        return false;

    LinuxFdAcquired candidate{};
    candidate.snapshot = prepared->snapshot;
    candidate.snapshot.kf_handle = ::duetos::ipc::kHandleInvalid;
    candidate.owns_ofd_ref = prepared->owns_ofd_ref;
    if (candidate.owns_ofd_ref)
    {
        sync::SpinLockGuard guard(g_ofd_lock);
        if (!OfdRetainLocked(candidate.snapshot.ofd))
            return false;
    }
    if (prepared->kfile_ref != nullptr && !::duetos::ipc::KObjectAcquire(prepared->kfile_ref))
    {
        LinuxFdReleaseOfd(candidate.owns_ofd_ref ? candidate.snapshot.ofd : 0);
        return false;
    }
    candidate.kfile_ref = prepared->kfile_ref;
    if (::duetos::subsystems::linux::LinuxDevPtsIsFd(candidate.snapshot))
    {
        if (!::duetos::subsystems::linux::LinuxDevPtsOnFdDup(candidate.snapshot))
        {
            ::duetos::ipc::KObjectRelease(candidate.kfile_ref);
            LinuxFdReleaseOfd(candidate.owns_ofd_ref ? candidate.snapshot.ofd : 0);
            return false;
        }
        candidate.owns_devpts_ref = true;
    }
    *acquired = candidate;
    return true;
}

bool LinuxFdRetainSlotLocked(Process* p, u32 fd, u8 expected_state, LinuxFdAcquired* acquired)
{
    sync::SpinLockAssertHeld(p->linux_fd_lock);
    Process::LinuxFd& slot = p->linux_fds[fd];
    if (slot.state == 0 || (expected_state != 0 && slot.state != expected_state))
        return false;
    if (slot.generation == 0)
        slot.generation = 1;

    LinuxFdAcquired candidate{};
    candidate.snapshot = slot;
    candidate.snapshot.kf_handle = ::duetos::ipc::kHandleInvalid;

    if (slot.kf_handle != ::duetos::ipc::kHandleInvalid)
    {
        candidate.kfile_ref =
            ::duetos::ipc::HandleTableLookupRef(p->kobj_handles, slot.kf_handle, ::duetos::ipc::KObjectType::File);
        if (candidate.kfile_ref == nullptr)
        {
            *acquired = candidate;
            return false;
        }
    }

    if (slot.state != 1)
    {
        sync::SpinLockGuard ofd_guard(g_ofd_lock);
        if (slot.ofd == 0)
        {
            u32 next_generation = 0;
            if (!LinuxFdNextGeneration(slot.generation, &next_generation))
            {
                *acquired = candidate;
                return false;
            }
            const u16 ofd = OfdAllocLocked(slot.offset, /*status_flags=*/0, slot.first_cluster, slot.size,
                                           slot.vfs_object, slot.vfs_generation, linux_ofd::Fat32VolumeTag(slot));
            if (ofd != 0)
            {
                slot.ofd = ofd;
                slot.generation = next_generation;
            }
        }
        if (slot.ofd == 0 || !OfdRetainLocked(slot.ofd))
        {
            *acquired = candidate;
            return false;
        }
        candidate.snapshot.ofd = slot.ofd;
        candidate.snapshot.generation = slot.generation;
        LinuxFdOverlayOfdSnapshotLocked(g_ofd_pool[slot.ofd - 1], &candidate.snapshot);
        candidate.owns_ofd_ref = true;
    }
    else
    {
        candidate.snapshot.ofd = 0;
    }

    if (::duetos::subsystems::linux::LinuxDevPtsIsFd(candidate.snapshot))
    {
        // Leaf spinlock (g_devpts_lock) pin inside linux_fd_lock closes the
        // concurrent close-vs-acquire/export/SCM_RIGHTS race completely.
        if (!::duetos::subsystems::linux::LinuxDevPtsOnFdDup(candidate.snapshot))
        {
            *acquired = candidate;
            return false;
        }
        candidate.owns_devpts_ref = true;
    }

    *acquired = candidate;
    return true;
}

bool LinuxFdDetachSlotLocked(Process* p, u32 fd, LinuxFdDetached* detached)
{
    sync::SpinLockAssertHeld(p->linux_fd_lock);
    Process::LinuxFd& slot = p->linux_fds[fd];
    if (slot.state == 0)
        return false;

    LinuxFdDetached candidate{};
    candidate.source_fd = fd;
    candidate.owner_pid = p->pid;
    candidate.snapshot = slot;
    candidate.snapshot.kf_handle = ::duetos::ipc::kHandleInvalid;
    candidate.owns_ofd_ref = slot.ofd != 0;

    if (slot.kf_handle != ::duetos::ipc::kHandleInvalid)
    {
        auto object =
            ::duetos::ipc::HandleTableDetach(p->kobj_handles, slot.kf_handle, ::duetos::ipc::KObjectType::File);
        if (!object.has_value())
            return false;
        candidate.kfile_ref = object.value();
    }

    LinuxFdClearSlotLocked(slot);
    *detached = candidate;
    return true;
}

void LinuxFdConsumePrepared(LinuxFdPrepared* prepared)
{
    LinuxFdClearSnapshot(&prepared->snapshot);
    prepared->kfile_ref = nullptr;
    prepared->owns_ofd_ref = false;
    prepared->reserved_in = nullptr;
}

// Give back the slot a LinuxFdReserve receipt holds, if it holds one.
void LinuxFdUnreserveLocked(LinuxFdPrepared* prepared)
{
    Process* const p = prepared->reserved_in;
    if (p == nullptr)
        return;
    sync::SpinLockAssertHeld(p->linux_fd_lock);
    KASSERT(p->linux_fd_reserved != 0, "proc/linux-fd", "fd reservation released twice");
    --p->linux_fd_reserved;
    prepared->reserved_in = nullptr;
}

void LinuxFdConsumeTransfer(LinuxFdTransfer* transfer)
{
    transfer->source_fd = 0;
    LinuxFdClearSnapshot(&transfer->snapshot);
    transfer->kfile_ref = nullptr;
    transfer->owns_ofd_ref = false;
    transfer->owns_devpts_ref = false;
}

bool LinuxFdPublishLocked(Process::LinuxFd& destination, const Process::LinuxFd& source,
                          ::duetos::ipc::Handle kfile_handle, bool cloexec)
{
    u32 generation = 0;
    if (!LinuxFdNextGeneration(destination.generation, &generation))
        return false;
    destination = source;
    destination.generation = generation;
    destination.kf_handle = kfile_handle;
    if (cloexec)
        destination.flags = static_cast<u8>(destination.flags | Process::kLinuxFdFlagCloexec);
    else
        destination.flags = static_cast<u8>(destination.flags & ~Process::kLinuxFdFlagCloexec);
    return true;
}

} // namespace

bool LinuxFdPrepare(LinuxFdPrepared* prepared, const Process::LinuxFd& payload, ::duetos::ipc::KObject* owned_kfile,
                    u32 status_flags)
{
    if (prepared == nullptr)
        return false;
    *prepared = {};
    LinuxFdClearSnapshot(&prepared->snapshot);
    if (payload.state == 0 || payload.ofd != 0 || payload.kf_handle != ::duetos::ipc::kHandleInvalid ||
        (owned_kfile != nullptr &&
         (owned_kfile->type != ::duetos::ipc::KObjectType::File || ::duetos::ipc::KObjectRefcount(owned_kfile) == 0)))
        return false;

    // An open /tmp file outlives its name: the description holds the node.
    const u64 ram_node = linux_ofd::RamNodeToHold(payload);
    if (ram_node != 0 && !fs::RamVolNodeAcquireById(ram_node))
        return false;
    u16 ofd = 0;
    if (payload.state != 1)
    {
        {
            sync::SpinLockGuard guard(g_ofd_lock);
            ofd = OfdAllocLocked(payload.offset, status_flags, payload.first_cluster, payload.size, payload.vfs_object,
                                 payload.vfs_generation, linux_ofd::Fat32VolumeTag(payload));
            if (ofd != 0)
                g_ofd_pool[ofd - 1].ram_node_ref = ram_node;
        }
        if (ofd == 0)
        {
            if (ram_node != 0)
                fs::RamVolNodeRelease(ram_node);
            return false;
        }
    }

    prepared->snapshot = payload;
    prepared->snapshot.ofd = ofd;
    prepared->snapshot.kf_handle = ::duetos::ipc::kHandleInvalid;
    prepared->snapshot.generation = 0;
    prepared->kfile_ref = owned_kfile;
    prepared->owns_ofd_ref = ofd != 0;
    return true;
}

void LinuxFdPreparedRelease(LinuxFdPrepared* prepared)
{
    if (prepared == nullptr)
        return;
    if (Process* const reserved_in = prepared->reserved_in; reserved_in != nullptr)
    {
        sync::SpinLockGuard guard(reserved_in->linux_fd_lock);
        LinuxFdUnreserveLocked(prepared);
    }
    ::duetos::ipc::KObject* object = prepared->kfile_ref;
    const u16 ofd = prepared->owns_ofd_ref ? prepared->snapshot.ofd : 0;
    LinuxFdConsumePrepared(prepared);
    ::duetos::ipc::KObjectRelease(object);
    LinuxFdReleaseOfd(ofd);
}

LinuxFdReserveStatus LinuxFdReserve(Process* p, LinuxFdPrepared* prepared, u8 backing, u32 volume, u32 status_flags)
{
    *prepared = {};
    {
        sync::SpinLockGuard guard(p->linux_fd_lock);
        if (LinuxFdFindLowestLocked(p, kLinuxFdFirstOpen, LinuxFdEffectiveMaxLocal(p)) < 0)
            return LinuxFdReserveStatus::NoSlot;
        ++p->linux_fd_reserved;
    }
    // No file yet: object 0 matches no identity probe and holds no RamVol node.
    Process::LinuxFd payload{};
    payload.state = 2;
    payload.vfs_backing = backing;
    payload.vfs_volume = volume;
    const bool described = LinuxFdPrepare(prepared, payload, nullptr, status_flags);
    prepared->reserved_in = p;
    if (described)
        return LinuxFdReserveStatus::Ok;
    LinuxFdPreparedRelease(prepared);
    return LinuxFdReserveStatus::NoDescription;
}

bool LinuxFdReservedSetFile(LinuxFdPrepared* prepared, const Process::LinuxFd& payload)
{
    const Process::LinuxFd& claimed = prepared->snapshot;
    if (prepared->reserved_in == nullptr || !prepared->owns_ofd_ref || claimed.vfs_object != 0 || payload.state != 2 ||
        payload.ofd != 0 || payload.kf_handle != ::duetos::ipc::kHandleInvalid ||
        payload.vfs_backing != claimed.vfs_backing || payload.vfs_volume != claimed.vfs_volume)
        return false;
    const u64 ram_node = linux_ofd::RamNodeToHold(payload);
    if (ram_node != 0 && !fs::RamVolNodeAcquireById(ram_node))
        return false;
    const u16 ofd = claimed.ofd;
    {
        sync::SpinLockGuard guard(g_ofd_lock);
        OpenFileDescription& description = g_ofd_pool[ofd - 1];
        description.offset = payload.offset;
        description.first_cluster = payload.first_cluster;
        description.size = payload.size;
        description.vfs_object = payload.vfs_object;
        description.vfs_generation = payload.vfs_generation;
        description.ram_node_ref = ram_node;
    }
    prepared->snapshot = payload;
    prepared->snapshot.ofd = ofd;
    prepared->snapshot.generation = 0;
    return true;
}

i32 LinuxFdBindLowest(Process* p, u32 lo, LinuxFdPrepared* prepared, bool cloexec, LinuxFdAcquired* acquired_out)
{
    if (acquired_out != nullptr)
    {
        *acquired_out = {};
        LinuxFdClearSnapshot(&acquired_out->snapshot);
    }
    if (p == nullptr || prepared == nullptr ||
        !LinuxFdReceiptValid(prepared->snapshot, prepared->kfile_ref, prepared->owns_ofd_ref,
                             ::duetos::subsystems::linux::LinuxDevPtsIsFd(prepared->snapshot)))
        return -1;

    LinuxFdAcquired retained{};
    LinuxFdClearSnapshot(&retained.snapshot);
    if (acquired_out != nullptr && !LinuxFdRetainPreparedIdentity(prepared, &retained))
        return -1;

    i32 result = -1;
    {
        sync::SpinLockGuard guard(p->linux_fd_lock);
        // A reserved receipt takes its own promised slot, in this lock hold,
        // also when RLIMIT_NOFILE was lowered since the promise.
        const bool reserved = prepared->reserved_in == p;
        if (reserved)
            LinuxFdUnreserveLocked(prepared);
        const i32 fd = LinuxFdFindLowestLocked(p, lo, reserved ? kLinuxFdHardCap : LinuxFdEffectiveMaxLocal(p));
        if (fd >= 0)
        {
            ::duetos::ipc::Handle handle = ::duetos::ipc::kHandleInvalid;
            bool can_publish = true;
            if (prepared->kfile_ref != nullptr)
            {
                if (!LinuxFdKFileAllowedInProcess(prepared->kfile_ref, p))
                {
                    can_publish = false;
                }
                else
                {
                    auto inserted = ::duetos::ipc::HandleTableInsert(p->kobj_handles, prepared->kfile_ref,
                                                                     LinuxFdRightsForKFile(prepared->kfile_ref));
                    if (!inserted.has_value())
                        can_publish = false;
                    else
                        handle = inserted.value();
                }
            }
            if (can_publish)
            {
                Process::LinuxFd& slot = p->linux_fds[static_cast<u32>(fd)];
                if (!LinuxFdPublishLocked(slot, prepared->snapshot, handle, cloexec))
                {
                    if (handle != ::duetos::ipc::kHandleInvalid)
                    {
                        auto detached =
                            ::duetos::ipc::HandleTableDetach(p->kobj_handles, handle, ::duetos::ipc::KObjectType::File);
                        KASSERT(detached.has_value() && detached.value() == prepared->kfile_ref, "proc/linux-fd",
                                "bind generation rollback lost KFile ownership");
                    }
                }
                else
                {
                    if (acquired_out != nullptr)
                    {
                        retained.snapshot = slot;
                        retained.snapshot.kf_handle = ::duetos::ipc::kHandleInvalid;
                    }
                    LinuxFdConsumePrepared(prepared);
                    result = fd;
                }
            }
        }
    }

    if (result < 0)
        LinuxFdAcquiredRelease(&retained);
    else if (acquired_out != nullptr)
        *acquired_out = retained;
    return result;
}

bool LinuxFdBindPairLowest(Process* p, u32 lo, LinuxFdPrepared* first, LinuxFdPrepared* second, u32* first_fd,
                           u32* second_fd, LinuxFdAcquired* first_acquired_out, LinuxFdAcquired* second_acquired_out)
{
    if (first_fd != nullptr)
        *first_fd = static_cast<u32>(-1);
    if (second_fd != nullptr)
        *second_fd = static_cast<u32>(-1);
    if (first_acquired_out != nullptr)
    {
        *first_acquired_out = {};
        LinuxFdClearSnapshot(&first_acquired_out->snapshot);
    }
    if (second_acquired_out != nullptr)
    {
        *second_acquired_out = {};
        LinuxFdClearSnapshot(&second_acquired_out->snapshot);
    }
    if (p == nullptr || first == nullptr || second == nullptr || first == second || first_fd == nullptr ||
        second_fd == nullptr || (first_acquired_out != nullptr && first_acquired_out == second_acquired_out) ||
        !LinuxFdReceiptValid(first->snapshot, first->kfile_ref, first->owns_ofd_ref,
                             ::duetos::subsystems::linux::LinuxDevPtsIsFd(first->snapshot)) ||
        !LinuxFdReceiptValid(second->snapshot, second->kfile_ref, second->owns_ofd_ref,
                             ::duetos::subsystems::linux::LinuxDevPtsIsFd(second->snapshot)))
        return false;

    LinuxFdAcquired retained[2]{};
    LinuxFdClearSnapshot(&retained[0].snapshot);
    LinuxFdClearSnapshot(&retained[1].snapshot);
    if (first_acquired_out != nullptr && !LinuxFdRetainPreparedIdentity(first, &retained[0]))
        return false;
    if (second_acquired_out != nullptr && !LinuxFdRetainPreparedIdentity(second, &retained[1]))
    {
        LinuxFdAcquiredRelease(&retained[0]);
        return false;
    }

    bool success = false;
    {
        sync::SpinLockGuard guard(p->linux_fd_lock);
        const u32 fd_max = LinuxFdEffectiveMaxLocal(p);
        const i32 fd0 = LinuxFdFindLowestLocked(p, lo, fd_max);
        const i32 fd1 = fd0 < 0 ? -1 : LinuxFdFindLowestLocked(p, lo, fd_max, fd0);
        if (fd0 >= 0 && fd1 >= 0)
        {
            ::duetos::ipc::Handle handles[2]{::duetos::ipc::kHandleInvalid, ::duetos::ipc::kHandleInvalid};
            LinuxFdPrepared* receipts[2]{first, second};
            bool handles_ready = true;
            u32 inserted_count = 0;
            for (u32 i = 0; i < 2; ++i)
            {
                if (receipts[i]->kfile_ref == nullptr)
                    continue;
                if (!LinuxFdKFileAllowedInProcess(receipts[i]->kfile_ref, p))
                {
                    handles_ready = false;
                    break;
                }
                auto inserted = ::duetos::ipc::HandleTableInsert(p->kobj_handles, receipts[i]->kfile_ref,
                                                                 LinuxFdRightsForKFile(receipts[i]->kfile_ref));
                if (!inserted.has_value())
                {
                    handles_ready = false;
                    break;
                }
                handles[i] = inserted.value();
                inserted_count = i + 1;
            }
            if (!handles_ready)
            {
                for (u32 rollback = 0; rollback < inserted_count; ++rollback)
                {
                    if (handles[rollback] == ::duetos::ipc::kHandleInvalid)
                        continue;
                    auto detached = ::duetos::ipc::HandleTableDetach(p->kobj_handles, handles[rollback],
                                                                     ::duetos::ipc::KObjectType::File);
                    KASSERT(detached.has_value() && detached.value() == receipts[rollback]->kfile_ref, "proc/linux-fd",
                            "pair-bind handle rollback lost ownership");
                }
            }
            else
            {
                const bool first_cloexec = (first->snapshot.flags & Process::kLinuxFdFlagCloexec) != 0;
                const bool second_cloexec = (second->snapshot.flags & Process::kLinuxFdFlagCloexec) != 0;
                Process::LinuxFd& first_slot = p->linux_fds[static_cast<u32>(fd0)];
                Process::LinuxFd& second_slot = p->linux_fds[static_cast<u32>(fd1)];
                KASSERT(LinuxFdPublishLocked(first_slot, first->snapshot, handles[0], first_cloexec), "proc/linux-fd",
                        "lowest-pair finder returned an exhausted first slot");
                KASSERT(LinuxFdPublishLocked(second_slot, second->snapshot, handles[1], second_cloexec),
                        "proc/linux-fd", "lowest-pair finder returned an exhausted second slot");
                if (first_acquired_out != nullptr)
                {
                    retained[0].snapshot = first_slot;
                    retained[0].snapshot.kf_handle = ::duetos::ipc::kHandleInvalid;
                }
                if (second_acquired_out != nullptr)
                {
                    retained[1].snapshot = second_slot;
                    retained[1].snapshot.kf_handle = ::duetos::ipc::kHandleInvalid;
                }
                LinuxFdConsumePrepared(first);
                LinuxFdConsumePrepared(second);
                *first_fd = static_cast<u32>(fd0);
                *second_fd = static_cast<u32>(fd1);
                success = true;
            }
        }
    }

    if (!success)
    {
        LinuxFdAcquiredRelease(&retained[0]);
        LinuxFdAcquiredRelease(&retained[1]);
        return false;
    }
    if (first_acquired_out != nullptr)
        *first_acquired_out = retained[0];
    if (second_acquired_out != nullptr)
        *second_acquired_out = retained[1];
    return true;
}

bool LinuxFdAcquire(Process* p, u32 fd, u8 expected_state, LinuxFdAcquired* acquired)
{
    if (acquired == nullptr)
        return false;
    *acquired = {};
    LinuxFdClearSnapshot(&acquired->snapshot);
    if (p == nullptr || fd >= kLinuxFdHardCap)
        return false;

    LinuxFdAcquired candidate{};
    LinuxFdClearSnapshot(&candidate.snapshot);
    bool retained = false;
    {
        sync::SpinLockGuard guard(p->linux_fd_lock);
        retained = LinuxFdRetainSlotLocked(p, fd, expected_state, &candidate);
    }
    if (!retained)
    {
        LinuxFdAcquiredRelease(&candidate);
        return false;
    }
    *acquired = candidate;
    return true;
}

bool LinuxFdAcquiredClone(const LinuxFdAcquired* source, LinuxFdAcquired* clone_out)
{
    if (clone_out == nullptr)
        return false;
    *clone_out = {};
    LinuxFdClearSnapshot(&clone_out->snapshot);
    if (source == nullptr || source->snapshot.state == 0 || source->snapshot.generation == 0 ||
        (source->snapshot.ofd != 0) != source->owns_ofd_ref ||
        (source->kfile_ref != nullptr && source->kfile_ref->type != ::duetos::ipc::KObjectType::File))
        return false;

    LinuxFdAcquired candidate = *source;
    candidate.snapshot.kf_handle = ::duetos::ipc::kHandleInvalid;
    // The description comes last: epoll_wait clones under g_async_lock, and
    // giving a description reference back may need that lock. The other two
    // are never the last reference here, because the source holds one.
    if (source->kfile_ref != nullptr && !::duetos::ipc::KObjectAcquire(source->kfile_ref))
        return false;
    if (source->owns_devpts_ref && !::duetos::subsystems::linux::LinuxDevPtsOnFdDup(candidate.snapshot))
    {
        ::duetos::ipc::KObjectRelease(source->kfile_ref);
        return false;
    }
    if (source->owns_ofd_ref)
    {
        bool retained = false;
        {
            sync::SpinLockGuard guard(g_ofd_lock);
            retained = OfdRetainLocked(source->snapshot.ofd);
        }
        if (!retained)
        {
            if (source->owns_devpts_ref)
                ::duetos::subsystems::linux::LinuxDevPtsOnFdClose(candidate.snapshot);
            ::duetos::ipc::KObjectRelease(source->kfile_ref);
            return false;
        }
    }
    *clone_out = candidate;
    return true;
}

void LinuxFdAcquiredRelease(LinuxFdAcquired* acquired)
{
    if (acquired == nullptr)
        return;
    ::duetos::ipc::KObject* object = acquired->kfile_ref;
    const u16 ofd = acquired->owns_ofd_ref ? acquired->snapshot.ofd : 0;
    const bool release_devpts = acquired->owns_devpts_ref;
    const Process::LinuxFd snap = acquired->snapshot;
    *acquired = {};
    LinuxFdClearSnapshot(&acquired->snapshot);
    ::duetos::ipc::KObjectRelease(object);
    LinuxFdReleaseOfd(ofd, &snap);
    if (snap.state == 6)
        ::duetos::subsystems::linux::internal::SocketFdHolderDropped(snap.first_cluster);
    if (release_devpts)
        ::duetos::subsystems::linux::LinuxDevPtsOnFdClose(snap);
}

bool LinuxFdWatchAcquire(const LinuxFdAcquired* source, LinuxFdAcquired* watch, u64* description_out)
{
    if (description_out == nullptr || !LinuxFdAcquiredClone(source, watch))
        return false;
    *description_out = 0;
    if (watch->owns_ofd_ref)
    {
        sync::SpinLockGuard guard(g_ofd_lock);
        OpenFileDescription& description = g_ofd_pool[watch->snapshot.ofd - 1];
        ++description.watch_refs;
        *description_out = description.lock_gen;
    }
    return true;
}

void LinuxFdWatchRelease(LinuxFdAcquired* watch)
{
    if (watch == nullptr)
        return;
    if (watch->owns_ofd_ref)
    {
        // Both counts fall in one step, so a watch never looks like the last
        // ordinary reference: the release funnel would call
        // EpollForgetDescription, which called us, once more for every watch
        // that is left, and up to 128 levels do not fit the kernel stack. The
        // ordinary release that left only watches has started that search.
        sync::SpinLockGuard guard(g_ofd_lock);
        OpenFileDescription& description = g_ofd_pool[watch->snapshot.ofd - 1];
        KASSERT(description.watch_refs != 0, "proc/linux-fd", "epoll watch released twice");
        --description.watch_refs;
        if (description.refcount > 1)
        {
            --description.refcount;
            watch->owns_ofd_ref = false;
        }
        // Else it is the last reference of all, and the funnel below ends the description.
    }
    LinuxFdAcquiredRelease(watch);
}

u64 LinuxFdOfdLockKey(const LinuxFdAcquired* acquired)
{
    if (acquired == nullptr || !acquired->owns_ofd_ref || acquired->snapshot.ofd == 0)
        return 0;
    sync::SpinLockGuard guard(g_ofd_lock);
    const u16 ofd = acquired->snapshot.ofd;
    if (ofd == 0 || ofd > kOfdPoolCap || g_ofd_pool[ofd - 1].refcount == 0)
        return 0;
    return g_ofd_pool[ofd - 1].lock_gen;
}

bool LinuxFdIoGuardEnter(const LinuxFdAcquired* acquired, LinuxFdIoGuard* guard)
{
    if (guard == nullptr || guard->position_lock != nullptr || guard->ofd != 0 || guard->held ||
        !LinuxFdAcquiredShapeValid(acquired) || !acquired->owns_ofd_ref)
        return false;

    sched::Mutex* position_lock = nullptr;
    {
        sync::SpinLockGuard ofd_guard(g_ofd_lock);
        const u16 ofd = acquired->snapshot.ofd;
        if (ofd == 0 || ofd > kOfdPoolCap || g_ofd_pool[ofd - 1].refcount == 0)
            return false;
        position_lock = &g_ofd_pool[ofd - 1].position_lock;
    }

    // The retained receipt pins this OFD, so the pool slot and mutex cannot
    // be recycled while this potentially sleeping acquisition is in flight.
    sched::MutexLock(position_lock);
    guard->position_lock = position_lock;
    guard->ofd = acquired->snapshot.ofd;
    guard->held = true;
    return true;
}

void LinuxFdIoGuardExit(LinuxFdIoGuard* guard)
{
    if (guard == nullptr || !guard->held || guard->position_lock == nullptr)
        return;
    sched::Mutex* position_lock = guard->position_lock;
    guard->position_lock = nullptr;
    guard->ofd = 0;
    guard->held = false;
    sched::MutexUnlock(position_lock);
}

bool LinuxFdIoGuardGetOffset(const LinuxFdIoGuard* guard, u64* offset_out)
{
    if (offset_out == nullptr)
        return false;
    *offset_out = 0;
    sync::SpinLockGuard ofd_guard(g_ofd_lock);
    OpenFileDescription* description = LinuxFdGuardDescriptionLocked(guard);
    if (description == nullptr)
        return false;
    *offset_out = description->offset;
    return true;
}

bool LinuxFdIoGuardSetOffset(LinuxFdIoGuard* guard, u64 offset)
{
    sync::SpinLockGuard ofd_guard(g_ofd_lock);
    OpenFileDescription* description = LinuxFdGuardDescriptionLocked(guard);
    if (description == nullptr)
        return false;
    description->offset = offset;
    return true;
}

bool LinuxFdIoGuardAdvanceOffset(LinuxFdIoGuard* guard, u64 delta, u64* previous_out, u64* current_out)
{
    if (previous_out != nullptr)
        *previous_out = 0;
    if (current_out != nullptr)
        *current_out = 0;
    sync::SpinLockGuard ofd_guard(g_ofd_lock);
    OpenFileDescription* description = LinuxFdGuardDescriptionLocked(guard);
    if (description == nullptr || delta > static_cast<u64>(-1) - description->offset)
        return false;
    const u64 previous = description->offset;
    description->offset += delta;
    if (previous_out != nullptr)
        *previous_out = previous;
    if (current_out != nullptr)
        *current_out = description->offset;
    return true;
}

bool LinuxFdIoGuardGetStatusFlags(const LinuxFdIoGuard* guard, u32* flags_out)
{
    if (flags_out == nullptr)
        return false;
    *flags_out = 0;
    sync::SpinLockGuard ofd_guard(g_ofd_lock);
    OpenFileDescription* description = LinuxFdGuardDescriptionLocked(guard);
    if (description == nullptr)
        return false;
    *flags_out = description->status_flags;
    return true;
}

bool LinuxFdIoGuardSetStatusFlags(LinuxFdIoGuard* guard, u32 flags)
{
    sync::SpinLockGuard ofd_guard(g_ofd_lock);
    OpenFileDescription* description = LinuxFdGuardDescriptionLocked(guard);
    if (description == nullptr)
        return false;
    description->status_flags = flags;
    return true;
}

bool LinuxFdRefreshAcquired(Process* p, u32 fd, const LinuxFdAcquired* acquired, const LinuxFdIoGuard* guard,
                            Process::LinuxFd* snapshot_out)
{
    if (snapshot_out == nullptr)
        return false;
    LinuxFdClearSnapshot(snapshot_out);
    if (p == nullptr || fd >= kLinuxFdHardCap || !LinuxFdGuardMatchesAcquired(acquired, guard))
        return false;

    sync::SpinLockGuard fd_guard(p->linux_fd_lock);
    if (!LinuxFdMatchesAcquiredLocked(p, fd, acquired))
        return false;
    Process::LinuxFd candidate = p->linux_fds[fd];
    candidate.kf_handle = ::duetos::ipc::kHandleInvalid;
    {
        sync::SpinLockGuard ofd_guard(g_ofd_lock);
        OpenFileDescription* description = LinuxFdGuardDescriptionLocked(guard);
        if (description == nullptr || candidate.ofd != guard->ofd)
            return false;
        LinuxFdOverlayOfdSnapshotLocked(*description, &candidate);
    }
    *snapshot_out = candidate;
    return true;
}

bool LinuxFdRefreshRetainedRegular(const LinuxFdAcquired* acquired, const LinuxFdIoGuard* guard,
                                   Process::LinuxFd* snapshot_out)
{
    if (snapshot_out == nullptr)
        return false;
    LinuxFdClearSnapshot(snapshot_out);
    if (!LinuxFdAcquiredShapeValid(acquired) || acquired->snapshot.state != 2)
        return false;

    const bool guard_matches = LinuxFdGuardMatchesAcquired(acquired, guard);
    KASSERT(guard_matches, "proc/linux-fd", "retained regular refresh requires matching OFD guard");
    if (!guard_matches)
        return false;
    const bool guard_owned = guard->position_lock->owner == sched::CurrentTask();
    KASSERT(guard_owned, "proc/linux-fd", "retained regular refresh requires held OFD guard");
    if (!guard_owned)
        return false;

    Process::LinuxFd candidate = acquired->snapshot;
    {
        sync::SpinLockGuard ofd_guard(g_ofd_lock);
        OpenFileDescription* description = LinuxFdGuardDescriptionLocked(guard);
        if (description == nullptr || candidate.ofd != guard->ofd)
            return false;
        candidate.first_cluster = description->first_cluster;
        candidate.size = description->size;
        candidate.vfs_object = description->vfs_object;
        candidate.vfs_generation = description->vfs_generation;
    }
    *snapshot_out = candidate;
    return true;
}

bool LinuxFdUnbind(Process* p, u32 fd, LinuxFdDetached* detached)
{
    if (detached == nullptr)
        return false;
    *detached = {};
    LinuxFdClearSnapshot(&detached->snapshot);
    if (p == nullptr || fd >= kLinuxFdHardCap)
        return false;
    sync::SpinLockGuard guard(p->linux_fd_lock);
    return LinuxFdDetachSlotLocked(p, fd, detached);
}

bool LinuxFdUnbindAcquired(Process* p, u32 fd, const LinuxFdAcquired* acquired, LinuxFdDetached* detached)
{
    if (detached == nullptr)
        return false;
    *detached = {};
    LinuxFdClearSnapshot(&detached->snapshot);
    if (p == nullptr || fd >= kLinuxFdHardCap)
        return false;
    sync::SpinLockGuard guard(p->linux_fd_lock);
    if (!LinuxFdMatchesAcquiredLocked(p, fd, acquired))
        return false;
    return LinuxFdDetachSlotLocked(p, fd, detached);
}

bool LinuxFdSetCloexecAcquired(Process* p, u32 fd, const LinuxFdAcquired* acquired, bool on)
{
    if (p == nullptr || fd >= kLinuxFdHardCap)
        return false;
    sync::SpinLockGuard guard(p->linux_fd_lock);
    if (!LinuxFdMatchesAcquiredLocked(p, fd, acquired))
        return false;
    Process::LinuxFd& slot = p->linux_fds[fd];
    if (on)
        slot.flags = static_cast<u8>(slot.flags | Process::kLinuxFdFlagCloexec);
    else
        slot.flags = static_cast<u8>(slot.flags & ~Process::kLinuxFdFlagCloexec);
    return true;
}

bool LinuxFdCommitRegularMetadataAcquired(Process* p, u32 fd, const LinuxFdAcquired* acquired,
                                          const LinuxFdIoGuard* guard, const LinuxFdRegularMetadataCommit* commit)
{
    if (commit == nullptr || !LinuxFdGuardMatchesAcquired(acquired, guard) || acquired->snapshot.state != 2)
        return false;

    u32 first_cluster = 0;
    u32 size = 0;
    u64 vfs_object = 0;
    u64 vfs_generation = 0;
    {
        sync::SpinLockGuard ofd_guard(g_ofd_lock);
        OpenFileDescription* description = LinuxFdGuardDescriptionLocked(guard);
        if (description == nullptr)
            return false;
        if (commit->update_first_cluster)
            description->first_cluster = commit->first_cluster;
        if (commit->update_size)
            description->size = commit->size;
        if (commit->update_identity)
        {
            description->vfs_object = commit->vfs_object;
            description->vfs_generation = commit->vfs_generation;
        }
        first_cluster = description->first_cluster;
        size = description->size;
        vfs_object = description->vfs_object;
        vfs_generation = description->vfs_generation;
    }

    // close(2) removes the descriptor, not an operation already holding the
    // open-file description. The shared update above therefore always wins.
    // Mirror only into the original slot identity; close+reuse must never let
    // the old operation overwrite the replacement descriptor.
    if (p != nullptr && fd < kLinuxFdHardCap)
    {
        sync::SpinLockGuard fd_guard(p->linux_fd_lock);
        if (LinuxFdMatchesAcquiredLocked(p, fd, acquired))
        {
            Process::LinuxFd& slot = p->linux_fds[fd];
            slot.first_cluster = first_cluster;
            slot.size = size;
            slot.vfs_object = vfs_object;
            slot.vfs_generation = vfs_generation;
        }
    }
    return true;
}

namespace
{
u32 LinuxFdDetachMatching(Process* p, LinuxFdDetached* detached, u32 capacity, bool cloexec_only)
{
    if (p == nullptr || detached == nullptr || capacity == 0)
        return 0;
    if (capacity > kLinuxFdHardCap)
        capacity = kLinuxFdHardCap;

    u32 count = 0;
    bool detach_failed = false;
    u32 failed_fd = 0;
    {
        sync::SpinLockGuard guard(p->linux_fd_lock);
        for (u32 fd = 0; fd < kLinuxFdHardCap && count < capacity; ++fd)
        {
            const Process::LinuxFd& slot = p->linux_fds[fd];
            if (slot.state == 0 || (cloexec_only && (slot.flags & Process::kLinuxFdFlagCloexec) == 0))
                continue;
            detached[count] = {};
            LinuxFdClearSnapshot(&detached[count].snapshot);
            if (LinuxFdDetachSlotLocked(p, fd, &detached[count]))
            {
                ++count;
            }
            else if (!detach_failed)
            {
                detach_failed = true;
                failed_fd = fd;
            }
        }
    }
    if (detach_failed)
        KLOG_ONCE_WARN_V("proc/linux-fd", "batch detach failed for live fd", failed_fd);
    return count;
}
} // namespace

u32 LinuxFdDetachAll(Process* p, LinuxFdDetached* detached, u32 capacity)
{
    return LinuxFdDetachMatching(p, detached, capacity, false);
}

u32 LinuxFdDetachCloexec(Process* p, LinuxFdDetached* detached, u32 capacity)
{
    return LinuxFdDetachMatching(p, detached, capacity, true);
}

void LinuxFdDetachedRelease(LinuxFdDetached* detached, const Process* owner)
{
    if (detached == nullptr)
        return;
    const u32 source_fd = detached->source_fd;
    const u64 owner_pid = detached->owner_pid;
    const Process::LinuxFd snap = detached->snapshot;
    const u8 state = snap.state;
    const u32 pool_idx = snap.first_cluster;
    ::duetos::ipc::KObject* object = detached->kfile_ref;
    const u16 ofd = detached->owns_ofd_ref ? snap.ofd : 0;
    *detached = {};
    LinuxFdClearSnapshot(&detached->snapshot);
    if (state == 13 && owner_pid != 0)
        ::duetos::subsystems::linux::internal::PosixMqClearNotifyForFd(owner_pid, source_fd, pool_idx);
    ::duetos::ipc::KObjectRelease(object);
    LinuxFdReleaseOfd(ofd, &snap, owner);
    if (state == 6)
        ::duetos::subsystems::linux::internal::SocketFdHolderDropped(pool_idx);
    if (::duetos::subsystems::linux::LinuxDevPtsIsFd(snap))
        ::duetos::subsystems::linux::LinuxDevPtsOnFdClose(snap);
}

bool LinuxFdExport(Process* source, u32 source_fd, LinuxFdTransfer* transfer)
{
    if (transfer == nullptr)
        return false;
    *transfer = {};
    LinuxFdClearSnapshot(&transfer->snapshot);
    LinuxFdAcquired acquired{};
    if (!LinuxFdAcquire(source, source_fd, 0, &acquired))
        return false;
    transfer->source_fd = source_fd;
    transfer->snapshot = acquired.snapshot;
    transfer->kfile_ref = acquired.kfile_ref;
    transfer->owns_ofd_ref = acquired.owns_ofd_ref;
    transfer->owns_devpts_ref = acquired.owns_devpts_ref;
    acquired.kfile_ref = nullptr;
    acquired.owns_ofd_ref = false;
    acquired.owns_devpts_ref = false;
    return true;
}

void LinuxFdTransferRelease(LinuxFdTransfer* transfer)
{
    if (transfer == nullptr)
        return;
    ::duetos::ipc::KObject* object = transfer->kfile_ref;
    const u16 ofd = transfer->owns_ofd_ref ? transfer->snapshot.ofd : 0;
    const bool release_devpts = transfer->owns_devpts_ref;
    const Process::LinuxFd snap = transfer->snapshot;
    LinuxFdConsumeTransfer(transfer);
    ::duetos::ipc::KObjectRelease(object);
    LinuxFdReleaseOfd(ofd, &snap);
    if (snap.state == 6)
        ::duetos::subsystems::linux::internal::SocketFdHolderDropped(snap.first_cluster);
    if (release_devpts)
        ::duetos::subsystems::linux::LinuxDevPtsOnFdClose(snap);
}

i32 LinuxFdImportLowest(Process* destination, u32 lo, LinuxFdTransfer* transfer, bool cloexec)
{
    if (destination == nullptr || transfer == nullptr ||
        !LinuxFdReceiptValid(transfer->snapshot, transfer->kfile_ref, transfer->owns_ofd_ref,
                             transfer->owns_devpts_ref) ||
        !LinuxFdKFileAllowedInProcess(transfer->kfile_ref, destination))
        return -1;

    i32 fd = -1;
    {
        sync::SpinLockGuard guard(destination->linux_fd_lock);
        fd = LinuxFdFindLowestLocked(destination, lo, LinuxFdEffectiveMaxLocal(destination));
        if (fd < 0)
        {
            fd = -1;
        }
        else
        {
            ::duetos::ipc::Handle handle = ::duetos::ipc::kHandleInvalid;
            bool ok = true;
            if (transfer->kfile_ref != nullptr)
            {
                auto inserted = ::duetos::ipc::HandleTableInsert(destination->kobj_handles, transfer->kfile_ref,
                                                                 LinuxFdRightsForKFile(transfer->kfile_ref));
                if (!inserted.has_value())
                    ok = false;
                else
                    handle = inserted.value();
            }
            if (!ok || !LinuxFdPublishLocked(destination->linux_fds[static_cast<u32>(fd)], transfer->snapshot, handle,
                                             cloexec))
            {
                if (handle != ::duetos::ipc::kHandleInvalid)
                {
                    auto detached = ::duetos::ipc::HandleTableDetach(destination->kobj_handles, handle,
                                                                     ::duetos::ipc::KObjectType::File);
                    KASSERT(detached.has_value() && detached.value() == transfer->kfile_ref, "proc/linux-fd",
                            "import generation rollback lost KFile ownership");
                }
                fd = -1;
            }
            else
            {
                // Ownership of kfile_ref, OFD ref, and DevPts ref moves into the published slot.
                LinuxFdConsumeTransfer(transfer);
            }
        }
    }

    return fd;
}

bool LinuxFdImportExact(Process* destination, u32 destination_fd, LinuxFdTransfer* transfer, bool cloexec)
{
    if (destination == nullptr || transfer == nullptr || destination_fd >= kLinuxFdHardCap ||
        destination_fd >= LinuxFdEffectiveMaxLocal(destination) ||
        !LinuxFdReceiptValid(transfer->snapshot, transfer->kfile_ref, transfer->owns_ofd_ref,
                             transfer->owns_devpts_ref) ||
        !LinuxFdKFileAllowedInProcess(transfer->kfile_ref, destination))
        return false;

    ::duetos::ipc::KObject* displaced_object = nullptr;
    u16 displaced_ofd = 0;
    Process::LinuxFd displaced_snap{};
    LinuxFdClearSnapshot(&displaced_snap);
    bool success = false;
    {
        sync::SpinLockGuard guard(destination->linux_fd_lock);
        Process::LinuxFd& slot = destination->linux_fds[destination_fd];
        u32 next_generation = 0;
        if (!LinuxFdNextGeneration(slot.generation, &next_generation) ||
            (slot.state == 0 &&
             !LinuxFdSlotUnpromisedLocked(destination, destination_fd, LinuxFdEffectiveMaxLocal(destination))))
            success = false;
        else
        {
            ::duetos::ipc::Handle replacement_handle = ::duetos::ipc::kHandleInvalid;
            bool handle_ok = true;

            if (slot.kf_handle != ::duetos::ipc::kHandleInvalid && transfer->kfile_ref != nullptr)
            {
                auto replaced = ::duetos::ipc::HandleTableAdoptReplace(
                    destination->kobj_handles, slot.kf_handle, transfer->kfile_ref,
                    LinuxFdRightsForKFile(transfer->kfile_ref), ::duetos::ipc::KObjectType::File);
                if (!replaced.has_value())
                    handle_ok = false;
                else
                {
                    replacement_handle = replaced.value().handle;
                    displaced_object = replaced.value().displaced;
                }
            }
            else if (slot.kf_handle != ::duetos::ipc::kHandleInvalid)
            {
                auto detached = ::duetos::ipc::HandleTableDetach(destination->kobj_handles, slot.kf_handle,
                                                                 ::duetos::ipc::KObjectType::File);
                if (!detached.has_value())
                    handle_ok = false;
                else
                    displaced_object = detached.value();
            }
            else if (transfer->kfile_ref != nullptr)
            {
                auto inserted = ::duetos::ipc::HandleTableInsert(destination->kobj_handles, transfer->kfile_ref,
                                                                 LinuxFdRightsForKFile(transfer->kfile_ref));
                if (!inserted.has_value())
                    handle_ok = false;
                else
                    replacement_handle = inserted.value();
            }

            if (handle_ok)
            {
                displaced_ofd = slot.ofd;
                displaced_snap = slot;
                KASSERT(LinuxFdPublishLocked(slot, transfer->snapshot, replacement_handle, cloexec), "proc/linux-fd",
                        "validated exact-import slot became exhausted under lock");
                LinuxFdConsumeTransfer(transfer);
                success = true;
            }
        }
    }

    if (!success)
        return false;

    // These may run pool callbacks/destructors, so they are deliberately after
    // both linux_fd_lock and HandleTable's internal lock have been released.
    if (displaced_snap.state == 13 && destination->pid != 0)
        ::duetos::subsystems::linux::internal::PosixMqClearNotifyForFd(destination->pid, destination_fd,
                                                                       displaced_snap.first_cluster);
    ::duetos::ipc::KObjectRelease(displaced_object);
    LinuxFdReleaseOfd(displaced_ofd, &displaced_snap, destination);
    if (displaced_snap.state == 6)
        ::duetos::subsystems::linux::internal::SocketFdHolderDropped(displaced_snap.first_cluster);
    if (::duetos::subsystems::linux::LinuxDevPtsIsFd(displaced_snap))
        ::duetos::subsystems::linux::LinuxDevPtsOnFdClose(displaced_snap);
    return true;
}

bool LinuxFdExportTable(Process* source, LinuxFdTransfer* transfers, u32 capacity, u32* count_out)
{
    if (count_out == nullptr)
        return false;
    *count_out = 0;
    if (source == nullptr || transfers == nullptr || capacity == 0)
        return false;
    if (capacity > kLinuxFdHardCap)
        capacity = kLinuxFdHardCap;

    u32 count = 0;
    bool failed = false;
    {
        sync::SpinLockGuard guard(source->linux_fd_lock);
        u32 live = 0;
        for (u32 fd = 0; fd < kLinuxFdHardCap; ++fd)
            if (source->linux_fds[fd].state != 0)
                ++live;
        if (live > capacity)
            failed = true;

        for (u32 fd = 0; !failed && fd < kLinuxFdHardCap; ++fd)
        {
            if (source->linux_fds[fd].state == 0)
                continue;
            LinuxFdAcquired acquired{};
            LinuxFdClearSnapshot(&acquired.snapshot);
            if (!LinuxFdRetainSlotLocked(source, fd, 0, &acquired))
            {
                // Preserve any partial ownership so cleanup happens after the
                // source fd lock rather than inside this failure leg.
                transfers[count] = {};
                transfers[count].source_fd = fd;
                transfers[count].snapshot = acquired.snapshot;
                transfers[count].kfile_ref = acquired.kfile_ref;
                transfers[count].owns_ofd_ref = acquired.owns_ofd_ref;
                transfers[count].owns_devpts_ref = acquired.owns_devpts_ref;
                ++count;
                failed = true;
                break;
            }
            transfers[count] = {};
            transfers[count].source_fd = fd;
            transfers[count].snapshot = acquired.snapshot;
            transfers[count].kfile_ref = acquired.kfile_ref;
            transfers[count].owns_ofd_ref = acquired.owns_ofd_ref;
            transfers[count].owns_devpts_ref = acquired.owns_devpts_ref;
            ++count;
        }
    }

    if (!failed)
    {
        *count_out = count;
        return true;
    }
    for (u32 i = 0; i < count; ++i)
        LinuxFdTransferRelease(&transfers[i]);
    return false;
}

bool LinuxFdImportTable(Process* destination, LinuxFdTransfer* transfers, u32 count)
{
    if (destination == nullptr || (count != 0 && transfers == nullptr) || count > kLinuxFdHardCap)
        return false;

    ::duetos::ipc::Handle handles[kLinuxFdHardCap]{};
    bool present[kLinuxFdHardCap]{};
    for (u32 i = 0; i < kLinuxFdHardCap; ++i)
        handles[i] = ::duetos::ipc::kHandleInvalid;

    bool imported = false;
    {
        sync::SpinLockGuard guard(destination->linux_fd_lock);
        // Fork imports into a private ProcessCreate table. Validate every row, not
        // only rows present in the source snapshot, so a closed parent descriptor
        // clears the child's default TTY row instead of silently resurrecting it.
        bool valid = true;
        for (u32 fd = 0; fd < kLinuxFdHardCap; ++fd)
        {
            const Process::LinuxFd& slot = destination->linux_fds[fd];
            if (slot.kf_handle != ::duetos::ipc::kHandleInvalid || slot.ofd != 0 ||
                (slot.state != 0 && slot.state != 1))
            {
                valid = false;
                break;
            }
        }
        for (u32 i = 0; valid && i < count; ++i)
        {
            const u32 fd = transfers[i].source_fd;
            if (fd >= kLinuxFdHardCap || fd >= LinuxFdEffectiveMaxLocal(destination) ||
                !LinuxFdReceiptValid(transfers[i].snapshot, transfers[i].kfile_ref, transfers[i].owns_ofd_ref,
                                     transfers[i].owns_devpts_ref) ||
                !LinuxFdKFileAllowedInProcess(transfers[i].kfile_ref, destination))
            {
                valid = false;
                break;
            }
            u32 next_generation = 0;
            if (!LinuxFdNextGeneration(destination->linux_fds[fd].generation, &next_generation))
            {
                valid = false;
                break;
            }
            for (u32 prior = 0; prior < i; ++prior)
            {
                if (transfers[prior].source_fd == fd)
                {
                    valid = false;
                    break;
                }
            }
            if (!valid)
                break;
            present[fd] = true;
        }

        if (valid)
        {
            u32 inserted_count = 0;
            for (; inserted_count < count; ++inserted_count)
            {
                if (transfers[inserted_count].kfile_ref == nullptr)
                    continue;
                auto inserted =
                    ::duetos::ipc::HandleTableInsert(destination->kobj_handles, transfers[inserted_count].kfile_ref,
                                                     LinuxFdRightsForKFile(transfers[inserted_count].kfile_ref));
                if (!inserted.has_value())
                    break;
                handles[inserted_count] = inserted.value();
            }

            if (inserted_count != count)
            {
                for (u32 i = 0; i < inserted_count; ++i)
                {
                    if (handles[i] == ::duetos::ipc::kHandleInvalid)
                        continue;
                    auto detached = ::duetos::ipc::HandleTableDetach(destination->kobj_handles, handles[i],
                                                                     ::duetos::ipc::KObjectType::File);
                    KASSERT(detached.has_value() && detached.value() == transfers[i].kfile_ref, "proc/linux-fd",
                            "table-import rollback lost KFile ownership");
                }
            }
            else
            {
                // Handle publication can no longer fail. First remove default child rows
                // absent from the source snapshot, then publish every imported identity
                // (adopting each transfer's KFile, OFD, and DevPts refs).
                for (u32 fd = 0; fd < kLinuxFdHardCap; ++fd)
                    if (!present[fd] && destination->linux_fds[fd].state != 0)
                        LinuxFdClearSlotLocked(destination->linux_fds[fd]);
                for (u32 i = 0; i < count; ++i)
                {
                    const u32 fd = transfers[i].source_fd;
                    const bool cloexec = (transfers[i].snapshot.flags & Process::kLinuxFdFlagCloexec) != 0;
                    KASSERT(
                        LinuxFdPublishLocked(destination->linux_fds[fd], transfers[i].snapshot, handles[i], cloexec),
                        "proc/linux-fd", "validated table-import slot became exhausted under lock");
                    LinuxFdConsumeTransfer(&transfers[i]);
                }
                imported = true;
            }
        }
    }

    return imported;
}

i32 LinuxFdDuplicateLowest(Process* p, u32 oldfd, u32 lo, bool cloexec)
{
    LinuxFdTransfer transfer{};
    if (!LinuxFdExport(p, oldfd, &transfer))
        return -1;
    const i32 fd = LinuxFdImportLowest(p, lo, &transfer, cloexec);
    LinuxFdTransferRelease(&transfer);
    return fd;
}

bool LinuxFdDuplicateExact(Process* p, u32 oldfd, u32 newfd, bool cloexec)
{
    if (p == nullptr || oldfd >= kLinuxFdHardCap || newfd >= kLinuxFdHardCap)
        return false;
    if (oldfd == newfd)
    {
        sync::SpinLockGuard guard(p->linux_fd_lock);
        return p->linux_fds[oldfd].state != 0;
    }

    LinuxFdTransfer transfer{};
    if (!LinuxFdExport(p, oldfd, &transfer))
        return false;
    const bool imported = LinuxFdImportExact(p, newfd, &transfer, cloexec);
    LinuxFdTransferRelease(&transfer);
    return imported;
}

i32 LinuxFdAllocLowest(Process* p, u32 lo)
{
    if (p == nullptr)
        return -1;
    sync::SpinLockGuard guard(p->linux_fd_lock);
    return LinuxFdFindLowestLocked(p, lo, LinuxFdEffectiveMaxLocal(p));
}

bool LinuxFdAttachKFile(Process* p, u32 fd, u8 kind, u32 pool_index, void (*release)(u32), bool* out_pool_released)
{
    if (out_pool_released != nullptr)
        *out_pool_released = false;
    if (p == nullptr || fd >= 16)
        return false;
    auto kf_r = ::duetos::ipc::KFileCreate(KindOf(kind), pool_index, release, /*vnode=*/nullptr,
                                           /*flags=*/0);
    if (!kf_r.has_value())
    {
        // KFile pool exhausted — the caller already grabbed a
        // pool_index slot but the kfile bookkeeping struct couldn't
        // be allocated. Surface so a real pool-saturation event
        // appears in dmesg + the panic dump; the syscall layer
        // returns -ENFILE upward unchanged.
        KLOG_ONCE_WARN_V("proc/linux-fd", "KFileCreate failed (pool exhausted) on attach (kind)", kind);
        return false;
    }
    bool installed = false;
    {
        sync::SpinLockGuard guard(p->linux_fd_lock);
        Process::LinuxFd& slot = p->linux_fds[fd];
        if (slot.state != 0 && slot.kf_handle == ::duetos::ipc::kHandleInvalid)
        {
            u32 next_generation = 0;
            if (LinuxFdNextGeneration(slot.generation, &next_generation))
            {
                auto inserted = ::duetos::ipc::HandleTableInsert(p->kobj_handles, &kf_r.value()->base,
                                                                 LinuxFdRightsForKFile(&kf_r.value()->base));
                if (inserted.has_value())
                {
                    slot.generation = next_generation;
                    slot.kf_handle = inserted.value();
                    installed = true;
                }
            }
        }
    }
    if (!installed)
    {
        // Insert failed (table full). Drop the fresh KFile ref so
        // its destroy callback runs and releases the pool slot —
        // the caller had already allocated `pool_index` and is
        // counting on cleanup if attach fails.
        KLOG_ONCE_WARN("proc/linux-fd", "HandleTableInsert failed (table full) on attach");
        ::duetos::ipc::KObjectRelease(&kf_r.value()->base);
        if (out_pool_released != nullptr)
            *out_pool_released = true;
        return false;
    }
    return true;
}

bool LinuxFdAttachKFileOwned(Process* p, u32 fd, u8 kind, u32 pool_index, void (*release)(Process*, u32))
{
    if (p == nullptr || fd >= 16)
        return false;
    auto kf_r = ::duetos::ipc::KFileCreateWithOwner(KindOf(kind), pool_index, release, p,
                                                    /*vnode=*/nullptr, /*flags=*/0);
    if (!kf_r.has_value())
    {
        KLOG_ONCE_WARN_V("proc/linux-fd", "KFileCreateWithOwner failed on attach (kind)", kind);
        return false;
    }
    bool installed = false;
    {
        sync::SpinLockGuard guard(p->linux_fd_lock);
        Process::LinuxFd& slot = p->linux_fds[fd];
        if (slot.state != 0 && slot.kf_handle == ::duetos::ipc::kHandleInvalid)
        {
            u32 next_generation = 0;
            if (LinuxFdNextGeneration(slot.generation, &next_generation))
            {
                auto inserted = ::duetos::ipc::HandleTableInsert(p->kobj_handles, &kf_r.value()->base,
                                                                 LinuxFdRightsForKFile(&kf_r.value()->base));
                if (inserted.has_value())
                {
                    slot.generation = next_generation;
                    slot.kf_handle = inserted.value();
                    installed = true;
                }
            }
        }
    }
    if (!installed)
    {
        // Same rollback shape as `LinuxFdAttachKFile` — KObjectRelease
        // fires the owner-aware destroy callback, which frees the
        // pool slot the caller had already allocated.
        KLOG_ONCE_WARN("proc/linux-fd", "HandleTableInsert failed (table full) on attach-owned");
        ::duetos::ipc::KObjectRelease(&kf_r.value()->base);
        return false;
    }
    return true;
}

void LinuxFdClose(Process* p, u32 fd)
{
    LinuxFdDetached detached{};
    if (LinuxFdUnbind(p, fd, &detached))
        LinuxFdDetachedRelease(&detached, p);
}

bool LinuxFdDup(Process* p, u32 oldfd, u32 newfd)
{
    return LinuxFdDuplicateExact(p, oldfd, newfd, false);
}

void LinuxFdSetCloexec(Process* p, u32 fd, bool on)
{
    if (p == nullptr || fd >= 16)
        return;
    sync::SpinLockGuard guard(p->linux_fd_lock);
    Process::LinuxFd& lf = p->linux_fds[fd];
    if (lf.state == 0)
        return;
    if (on)
        lf.flags = static_cast<u8>(lf.flags | Process::kLinuxFdFlagCloexec);
    else
        lf.flags = static_cast<u8>(lf.flags & ~Process::kLinuxFdFlagCloexec);
}

bool LinuxFdGetCloexec(const Process* p, u32 fd)
{
    if (p == nullptr || fd >= 16)
        return false;
    sync::SpinLockGuard guard(const_cast<Process*>(p)->linux_fd_lock);
    const Process::LinuxFd& lf = p->linux_fds[fd];
    if (lf.state == 0)
        return false;
    return (lf.flags & Process::kLinuxFdFlagCloexec) != 0;
}

bool LinuxFdOpenDescription(Process* p, u32 fd, u64 initial_offset, u32 status_flags)
{
    if (p == nullptr || fd >= 16)
        return false;
    bool ofd_exhausted = false;
    bool opened = false;
    {
        sync::SpinLockGuard fd_guard(p->linux_fd_lock);
        Process::LinuxFd& lf = p->linux_fds[fd];
        if (lf.state == 0)
            return false;
        if (lf.ofd != 0)
        {
            // Already has a description — refresh the inline offset
            // mirror and leave the shared object alone. (Re-opening a
            // description over a live one would silently orphan dup
            // siblings.)
            sync::SpinLockGuard ofd_guard(g_ofd_lock);
            if (lf.ofd > kOfdPoolCap || g_ofd_pool[lf.ofd - 1].refcount == 0)
                return false;
            LinuxFdOverlayOfdSnapshotLocked(g_ofd_pool[lf.ofd - 1], &lf);
            return true;
        }
        sync::SpinLockGuard g(g_ofd_lock);
        u32 next_generation = 0;
        if (!LinuxFdNextGeneration(lf.generation, &next_generation))
            return false;
        const u16 ofd = OfdAllocLocked(initial_offset, status_flags, lf.first_cluster, lf.size, lf.vfs_object,
                                       lf.vfs_generation, linux_ofd::Fat32VolumeTag(lf));
        if (ofd == 0)
        {
            ofd_exhausted = true;
        }
        else
        {
            lf.ofd = ofd;
            lf.generation = next_generation;
            lf.offset = initial_offset; // keep the inline mirror in step
            opened = true;
        }
    }
    if (ofd_exhausted)
        KLOG_ONCE_WARN("proc/linux-fd", "OFD pool exhausted on open");
    return opened;
}

u64 LinuxFdGetOffset(const Process* p, u32 fd)
{
    if (p == nullptr || fd >= 16)
        return 0;
    sync::SpinLockGuard fd_guard(const_cast<Process*>(p)->linux_fd_lock);
    const Process::LinuxFd& lf = p->linux_fds[fd];
    if (lf.ofd == 0)
        return lf.offset; // no shared description — inline is authoritative
    sync::SpinLockGuard g(g_ofd_lock);
    if (lf.ofd > kOfdPoolCap || g_ofd_pool[lf.ofd - 1].refcount == 0)
        return lf.offset;
    return g_ofd_pool[lf.ofd - 1].offset;
}

void LinuxFdSetOffset(Process* p, u32 fd, u64 offset)
{
    if (p == nullptr || fd >= 16)
        return;
    sync::SpinLockGuard fd_guard(p->linux_fd_lock);
    Process::LinuxFd& lf = p->linux_fds[fd];
    if (lf.ofd == 0)
    {
        lf.offset = offset; // no shared description — inline only
        return;
    }
    {
        sync::SpinLockGuard g(g_ofd_lock);
        if (lf.ofd > kOfdPoolCap || g_ofd_pool[lf.ofd - 1].refcount == 0)
            return;
        g_ofd_pool[lf.ofd - 1].offset = offset;
    }
    // Keep the inline per-fd cache mirrored under `linux_fd_lock`. All Linux
    // syscall TUs funnel offset reads/writes/advances through `LinuxFdIoGuard*`
    // or `ProcessLinuxFdOffset*`, so the shared OFD is the single source of truth.
    lf.offset = offset;
}

bool LinuxFdAdvanceOffset(Process* p, u32 fd, u64 delta, u64* previous_out, u64* current_out)
{
    if (previous_out != nullptr)
        *previous_out = 0;
    if (current_out != nullptr)
        *current_out = 0;
    if (p == nullptr || fd >= 16)
        return false;
    sync::SpinLockGuard fd_guard(p->linux_fd_lock);
    Process::LinuxFd& lf = p->linux_fds[fd];
    if (lf.state == 0)
        return false;
    if (lf.ofd == 0)
    {
        if (delta > (~u64(0)) - lf.offset)
            return false;
        const u64 prev = lf.offset;
        lf.offset += delta;
        if (previous_out != nullptr)
            *previous_out = prev;
        if (current_out != nullptr)
            *current_out = lf.offset;
        return true;
    }
    u64 prev = 0;
    u64 updated = 0;
    {
        sync::SpinLockGuard g(g_ofd_lock);
        if (lf.ofd > kOfdPoolCap || g_ofd_pool[lf.ofd - 1].refcount == 0)
            return false;
        OpenFileDescription& desc = g_ofd_pool[lf.ofd - 1];
        if (delta > (~u64(0)) - desc.offset)
            return false;
        prev = desc.offset;
        desc.offset += delta;
        updated = desc.offset;
    }
    lf.offset = updated;
    if (previous_out != nullptr)
        *previous_out = prev;
    if (current_out != nullptr)
        *current_out = updated;
    return true;
}

u64 ProcessLinuxFdOffsetGet(const Process* p, u32 fd)
{
    return LinuxFdGetOffset(p, fd);
}

void ProcessLinuxFdOffsetSet(Process* p, u32 fd, u64 offset)
{
    LinuxFdSetOffset(p, fd, offset);
}

bool ProcessLinuxFdOffsetAdvance(Process* p, u32 fd, u64 delta, u64* previous_out, u64* current_out)
{
    return LinuxFdAdvanceOffset(p, fd, delta, previous_out, current_out);
}

u32 LinuxFdGetStatusFlags(const Process* p, u32 fd)
{
    if (p == nullptr || fd >= 16)
        return 0;
    sync::SpinLockGuard fd_guard(const_cast<Process*>(p)->linux_fd_lock);
    const Process::LinuxFd& lf = p->linux_fds[fd];
    if (lf.ofd == 0)
        return 0;
    sync::SpinLockGuard g(g_ofd_lock);
    if (lf.ofd > kOfdPoolCap || g_ofd_pool[lf.ofd - 1].refcount == 0)
        return 0;
    return g_ofd_pool[lf.ofd - 1].status_flags;
}

void LinuxFdSetStatusFlags(Process* p, u32 fd, u32 status_flags)
{
    if (p == nullptr || fd >= 16)
        return;
    sync::SpinLockGuard fd_guard(p->linux_fd_lock);
    Process::LinuxFd& lf = p->linux_fds[fd];
    if (lf.ofd == 0)
        return;
    sync::SpinLockGuard g(g_ofd_lock);
    if (lf.ofd > kOfdPoolCap || g_ofd_pool[lf.ofd - 1].refcount == 0)
        return;
    g_ofd_pool[lf.ofd - 1].status_flags = status_flags;
}

bool LinuxFdCopyAcrossProcesses(Process* dst, u32 dst_fd, Process* src, u32 src_fd)
{
    LinuxFdTransfer transfer{};
    if (!LinuxFdExport(src, src_fd, &transfer))
        return false;
    // Owner-bound KFiles (DirSnapshot) cannot cross into another Process.
    constexpr u8 kDirSnapshotState = static_cast<u8>(::duetos::ipc::KFileKind::DirSnapshot);
    if (dst != src &&
        (transfer.snapshot.state == kDirSnapshotState || !LinuxFdKFileAllowedInProcess(transfer.kfile_ref, dst)))
    {
        LinuxFdTransferRelease(&transfer);
        return false;
    }
    const bool cloexec = (transfer.snapshot.flags & Process::kLinuxFdFlagCloexec) != 0;
    const bool imported = LinuxFdImportExact(dst, dst_fd, &transfer, cloexec);
    LinuxFdTransferRelease(&transfer);
    return imported;
}

bool LinuxFdInheritFromParent(Process* parent, Process* child)
{
    if (parent == nullptr || child == nullptr || parent == child)
        return false;

    LinuxFdTransfer transfers[kLinuxFdHardCap]{};
    u32 count = 0;
    if (!LinuxFdExportTable(parent, transfers, kLinuxFdHardCap, &count))
        return false;

    // Directory-snapshot KFiles close a Process::win32_dirs slot through an
    // owner-aware callback and therefore cannot cross into another Process.
    // Drop their retained export references before the child table is ever
    // published, compacting the remaining ownership receipts in place.
    constexpr u8 kDirSnapshotState = static_cast<u8>(::duetos::ipc::KFileKind::DirSnapshot);
    u32 inheritable_count = 0;
    for (u32 i = 0; i < count; ++i)
    {
        if (transfers[i].snapshot.state == kDirSnapshotState)
        {
            LinuxFdTransferRelease(&transfers[i]);
            continue;
        }
        if (inheritable_count != i)
        {
            transfers[inheritable_count] = transfers[i];
            LinuxFdConsumeTransfer(&transfers[i]);
        }
        ++inheritable_count;
    }

    const bool imported = LinuxFdImportTable(child, transfers, inheritable_count);
    for (u32 i = 0; i < count; ++i)
        LinuxFdTransferRelease(&transfers[i]);
    return imported;
}

void LinuxFdCloseOnExec(Process* p)
{
    LinuxFdDetached detached[kLinuxFdHardCap]{};
    const u32 count = LinuxFdDetachCloexec(p, detached, kLinuxFdHardCap);
    for (u32 i = 0; i < count; ++i)
        LinuxFdDetachedRelease(&detached[i], p);
}

// Side-channel for the self-test's synthetic per-pool release
// callback. File-scope so the lambda's `+` decay can use it
// without capturing.
namespace
{
u32 g_lfd_selftest_release_calls = 0;
u32 g_lfd_selftest_release_idx = 0;

void LinuxFdSelfTestRelease(u32 idx)
{
    ++g_lfd_selftest_release_calls;
    g_lfd_selftest_release_idx = idx;
}
} // namespace

void LinuxFdSelfTest()
{
    arch::SerialWrite("[proc] linux-fd-table self-test\n");

    // The helpers only touch `linux_fds[]`, `kobj_handles`, and
    // `linux_rlimit_nofile_cur`. Allocate a stand-in Process on
    // the heap, zero-init the whole thing, and exercise just
    // those fields — avoids the full ProcessCreate dependency
    // chain (AS / scheduler / serial banner) which isn't needed
    // for a unit test of the helper plumbing.
    auto* p = static_cast<Process*>(mm::KMalloc(sizeof(Process)));
    if (p == nullptr)
    {
        arch::SerialWrite("[proc] linux-fd-table self-test: skipped (no kheap)\n");
        return;
    }
    memset(p, 0, sizeof(Process));
    p->linux_rlimit_nofile_cur = 0xFFFFFFFFFFFFFFFFull; // unlimited
    for (u32 i = 0; i < 16; ++i)
    {
        p->linux_fds[i].state = (i < 3) ? 1 : 0;
        p->linux_fds[i].kf_handle = ::duetos::ipc::kHandleInvalid;
        p->linux_fds[i].generation = 1;
    }

    // 1) AllocLowest: should hand out fd 3 first (0/1/2 reserved).
    const i32 fd3 = LinuxFdAllocLowest(p, 3);
    if (fd3 != 3)
        core::Panic("proc/linux-fd", "self-test: AllocLowest(3) != 3");
    // Helper does NOT mark slot in_use — caller stamps state.
    p->linux_fds[3].state = 5; // synthetic eventfd-like
    p->linux_fds[3].first_cluster = 0xAAAA;

    // 2) AttachKFile: synthetic release callback that records.
    g_lfd_selftest_release_calls = 0;
    g_lfd_selftest_release_idx = 0;
    if (!LinuxFdAttachKFile(p, 3, /*kind=*/5, /*pool_index=*/0xAAAA, &LinuxFdSelfTestRelease))
        core::Panic("proc/linux-fd", "self-test: AttachKFile failed");
    if (p->linux_fds[3].kf_handle == ::duetos::ipc::kHandleInvalid)
        core::Panic("proc/linux-fd", "self-test: kf_handle invalid post-attach");

    // 3) Dup: fd 4 should share the KFile ref with fd 3.
    if (!LinuxFdDup(p, 3, 4))
        core::Panic("proc/linux-fd", "self-test: Dup(3, 4) failed");
    if (p->linux_fds[4].state != 5)
        core::Panic("proc/linux-fd", "self-test: Dup did not copy state");
    if (p->linux_fds[4].kf_handle == ::duetos::ipc::kHandleInvalid)
        core::Panic("proc/linux-fd", "self-test: Dup did not set kf_handle on dst");
    if (p->linux_fds[4].kf_handle == p->linux_fds[3].kf_handle)
        core::Panic("proc/linux-fd", "self-test: Dup gave dst the SAME handle");

    // 3b) Shared open-file description: dup MUST make fd 3 and fd 4
    // point at ONE description (same OFD index), so a seek through
    // one fd is observed through the other. This is the POSIX
    // semantic the OFD pool exists to provide.
    if (p->linux_fds[3].ofd == 0)
        core::Panic("proc/linux-fd", "self-test: Dup did not materialise an OFD on src");
    if (p->linux_fds[4].ofd != p->linux_fds[3].ofd)
        core::Panic("proc/linux-fd", "self-test: dup did not SHARE the open-file description");
    ProcessLinuxFdOffsetSet(p, 3, 0x1234);
    if (ProcessLinuxFdOffsetGet(p, 4) != 0x1234)
        core::Panic("proc/linux-fd", "self-test: seek on fd 3 not visible through dup fd 4");
    u64 adv_prev = 0;
    u64 adv_cur = 0;
    if (!ProcessLinuxFdOffsetAdvance(p, 3, 0x100, &adv_prev, &adv_cur) || adv_prev != 0x1234 || adv_cur != 0x1334 ||
        ProcessLinuxFdOffsetGet(p, 4) != 0x1334)
        core::Panic("proc/linux-fd", "self-test: atomic advance on fd 3 not visible through dup fd 4");
    if (ProcessLinuxFdOffsetAdvance(p, 3, ~u64(0), &adv_prev, &adv_cur) || ProcessLinuxFdOffsetGet(p, 4) != 0x1334)
        core::Panic("proc/linux-fd", "self-test: offset advance overflow was not rejected");
    ProcessLinuxFdOffsetSet(p, 4, 0x5678);
    if (ProcessLinuxFdOffsetGet(p, 3) != 0x5678)
        core::Panic("proc/linux-fd", "self-test: seek on fd 4 not visible through fd 3");
    // Status flags share too.
    LinuxFdSetStatusFlags(p, 3, 0x0800 /*synthetic O_NONBLOCK-ish*/);
    if (LinuxFdGetStatusFlags(p, 4) != 0x0800)
        core::Panic("proc/linux-fd", "self-test: status flags not shared across dup");

    // 4) CLOEXEC: stamp on fd 3, leave fd 4 clear.
    LinuxFdSetCloexec(p, 3, true);
    if (!LinuxFdGetCloexec(p, 3))
        core::Panic("proc/linux-fd", "self-test: SetCloexec(3,true) didn't take");
    if (LinuxFdGetCloexec(p, 4))
        core::Panic("proc/linux-fd", "self-test: cloexec leaked across dup");

    // Remember the shared OFD index so we can prove it's freed only
    // on the LAST close (refcount-balance check).
    const u16 shared_ofd = p->linux_fds[3].ofd;

    // 5) CloseOnExec: fd 3 (cloexec) should close, fd 4 should survive.
    LinuxFdCloseOnExec(p);
    if (p->linux_fds[3].state != 0)
        core::Panic("proc/linux-fd", "self-test: CloseOnExec didn't close cloexec slot");
    if (p->linux_fds[4].state != 5)
        core::Panic("proc/linux-fd", "self-test: CloseOnExec dropped non-cloexec slot");
    if (g_lfd_selftest_release_calls != 0)
        core::Panic("proc/linux-fd", "self-test: pool release fired prematurely");
    // The shared description must SURVIVE fd 3's close — fd 4 still
    // references it (refcount 2 → 1, not 0).
    if (shared_ofd == 0 || g_ofd_pool[shared_ofd - 1].refcount != 1)
        core::Panic("proc/linux-fd", "self-test: OFD freed too early (closed one dup, both should keep it)");
    // fd 4 still reads the last offset written through the now-closed fd 3.
    if (LinuxFdGetOffset(p, 4) != 0x5678)
        core::Panic("proc/linux-fd", "self-test: surviving dup lost the shared offset");

    // 6) Final close on fd 4 — fires the per-pool release callback
    // AND drops the last OFD reference, freeing the description.
    LinuxFdClose(p, 4);
    if (g_lfd_selftest_release_calls != 1)
        core::Panic("proc/linux-fd", "self-test: pool release didn't fire on last close");
    if (g_lfd_selftest_release_idx != 0xAAAA)
        core::Panic("proc/linux-fd", "self-test: pool release got wrong index");
    if (g_ofd_pool[shared_ofd - 1].refcount != 0)
        core::Panic("proc/linux-fd", "self-test: OFD not freed on last close (refcount asymmetry)");

    // 7) Exit drain. Process runtime teardown closes the whole fd table on
    // the way out precisely so an fd the guest never close()d does
    // not strand its open-file description in the kernel-wide OFD
    // pool. Exercise that same whole-table loop here: two fds
    // sharing one description, neither closed, must leave the pool
    // slot free once the loop has run — and the loop must be a
    // no-op on the empty slots it walks past.
    p->linux_fds[5].state = 5;
    p->linux_fds[5].first_cluster = 0xBBBB;
    ProcessLinuxFdOffsetSet(p, 5, 0x99);
    if (!LinuxFdDup(p, 5, 6))
        core::Panic("proc/linux-fd", "self-test: Dup(5, 6) failed");
    const u16 leaked_ofd = p->linux_fds[5].ofd;
    if (leaked_ofd == 0 || g_ofd_pool[leaked_ofd - 1].refcount != 2)
        core::Panic("proc/linux-fd", "self-test: dup(5,6) did not take two OFD refs");
    for (u32 fd = 0; fd < 16; ++fd)
    {
        LinuxFdClose(p, fd);
    }
    if (g_ofd_pool[leaked_ofd - 1].refcount != 0)
        core::Panic("proc/linux-fd", "self-test: exit drain leaked an open-file description");


    // 8) Cross-process copy (the shape fork inheritance and
    // pidfd_getfd share). `kf_handle` is a dense index into the
    // SOURCE's own handle table with no owner tag, so a verbatim
    // struct copy would name whatever object sits at that index in
    // the DESTINATION's table — typically one of the destination's
    // own live fds, which its next close would then destroy.
    auto* q = static_cast<Process*>(mm::KMalloc(sizeof(Process)));
    if (q == nullptr)
    {
        mm::KFree(p);
        arch::SerialWrite("[proc] linux-fd-table self-test: cross-process leg skipped (no kheap)\n");
        return;
    }
    memset(q, 0, sizeof(Process));
    q->linux_rlimit_nofile_cur = 0xFFFFFFFFFFFFFFFFull;
    for (u32 i = 0; i < 16; ++i)
    {
        q->linux_fds[i].state = (i < 3) ? 1 : 0;
        q->linux_fds[i].kf_handle = ::duetos::ipc::kHandleInvalid;
        q->linux_fds[i].generation = 1;
    }

    // Source fd in `p`, and a DIFFERENT object already parked at
    // the destination's low handle — the value a verbatim copy
    // would have aliased.
    p->linux_fds[5].state = 5;
    p->linux_fds[5].first_cluster = 0xBEEF;
    if (!LinuxFdAttachKFile(p, 5, /*kind=*/5, /*pool_index=*/0xBEEF, &LinuxFdSelfTestRelease))
        core::Panic("proc/linux-fd", "self-test: AttachKFile(src) failed");
    q->linux_fds[3].state = 5;
    q->linux_fds[3].first_cluster = 0xC0DE;
    if (!LinuxFdAttachKFile(q, 3, /*kind=*/5, /*pool_index=*/0xC0DE, &LinuxFdSelfTestRelease))
        core::Panic("proc/linux-fd", "self-test: AttachKFile(dst-occupant) failed");
    const ::duetos::ipc::Handle collide = q->linux_fds[3].kf_handle;

    g_lfd_selftest_release_calls = 0;
    g_lfd_selftest_release_idx = 0;
    if (!LinuxFdCopyAcrossProcesses(q, 4, p, 5))
        core::Panic("proc/linux-fd", "self-test: cross-process copy failed");
    if (q->linux_fds[4].kf_handle == collide)
        core::Panic("proc/linux-fd", "self-test: cross-process copy aliased the destination's own handle");
    if (q->linux_fds[4].ofd == 0 || q->linux_fds[4].ofd != p->linux_fds[5].ofd)
        core::Panic("proc/linux-fd", "self-test: cross-process copy did not SHARE the open-file description");
    const u16 x_ofd = q->linux_fds[4].ofd;
    if (g_ofd_pool[x_ofd - 1].refcount != 2)
        core::Panic("proc/linux-fd", "self-test: cross-process copy did not retain the shared OFD");

    // Closing the copy must not release the source's pool ref, must
    // not disturb the destination's pre-existing fd, and must give
    // back exactly the OFD ref it took.
    LinuxFdClose(q, 4);
    if (g_lfd_selftest_release_calls != 0)
        core::Panic("proc/linux-fd", "self-test: closing a cross-process copy fired the pool release early");
    if (q->linux_fds[3].state != 5)
        core::Panic("proc/linux-fd", "self-test: closing a cross-process copy clobbered an unrelated fd");
    if (g_ofd_pool[x_ofd - 1].refcount != 1)
        core::Panic("proc/linux-fd", "self-test: cross-process copy did not balance its OFD ref");

    // Each owner's close releases its OWN pool index, once.
    LinuxFdClose(p, 5);
    if (g_lfd_selftest_release_calls != 1 || g_lfd_selftest_release_idx != 0xBEEF)
        core::Panic("proc/linux-fd", "self-test: source close did not release the source pool index");
    LinuxFdClose(q, 3);
    if (g_lfd_selftest_release_calls != 2 || g_lfd_selftest_release_idx != 0xC0DE)
        core::Panic("proc/linux-fd", "self-test: destination close did not release its own pool index");

    // 9) Strong acquired identity survives numeric-slot detach/reuse. The
    // detached table ref and two acquired refs must release independently;
    // only the last explicit receipt cleanup may fire the pool callback.
    g_lfd_selftest_release_calls = 0;
    g_lfd_selftest_release_idx = 0;
    auto acquired_kfile =
        ::duetos::ipc::KFileCreate(::duetos::ipc::KFileKind::Eventfd, 0xD00D, &LinuxFdSelfTestRelease, nullptr, 0);
    if (!acquired_kfile.has_value())
        core::Panic("proc/linux-fd", "self-test: acquired-identity KFileCreate failed");
    Process::LinuxFd acquired_payload{};
    acquired_payload.state = 5;
    acquired_payload.first_cluster = 0xD00D;
    acquired_payload.offset = 0x4242;
    acquired_payload.kf_handle = ::duetos::ipc::kHandleInvalid;
    LinuxFdPrepared acquired_prepared{};
    if (!LinuxFdPrepare(&acquired_prepared, acquired_payload, &acquired_kfile.value()->base, 0x800))
        core::Panic("proc/linux-fd", "self-test: LinuxFdPrepare failed");
    const i32 acquired_fd = LinuxFdBindLowest(p, 3, &acquired_prepared, false);
    if (acquired_fd < 0)
        core::Panic("proc/linux-fd", "self-test: LinuxFdBindLowest failed");
    const u32 acquired_generation = p->linux_fds[static_cast<u32>(acquired_fd)].generation;
    const u16 acquired_ofd = p->linux_fds[static_cast<u32>(acquired_fd)].ofd;

    LinuxFdAcquired acquired{};
    LinuxFdAcquired acquired_clone{};
    if (!LinuxFdAcquire(p, static_cast<u32>(acquired_fd), 5, &acquired) ||
        !LinuxFdAcquiredClone(&acquired, &acquired_clone))
        core::Panic("proc/linux-fd", "self-test: acquired identity retain/clone failed");
    LinuxFdDetached acquired_detached{};
    if (!LinuxFdUnbind(p, static_cast<u32>(acquired_fd), &acquired_detached))
        core::Panic("proc/linux-fd", "self-test: acquired identity unbind failed");
    if (acquired_detached.snapshot.generation != acquired_generation ||
        p->linux_fds[static_cast<u32>(acquired_fd)].generation == acquired_generation)
        core::Panic("proc/linux-fd", "self-test: fd generation did not advance across unbind");
    LinuxFdDetachedRelease(&acquired_detached);
    LinuxFdAcquiredRelease(&acquired);
    if (g_lfd_selftest_release_calls != 0)
        core::Panic("proc/linux-fd", "self-test: acquired identity released backing too early");
    LinuxFdAcquiredRelease(&acquired_clone);
    if (g_lfd_selftest_release_calls != 1 || g_lfd_selftest_release_idx != 0xD00D)
        core::Panic("proc/linux-fd", "self-test: acquired identity final release imbalance");
    if (acquired_ofd == 0 || g_ofd_pool[acquired_ofd - 1].refcount != 0)
        core::Panic("proc/linux-fd", "self-test: acquired identity leaked its OFD");

    // 10) Pair publication is atomic and exact duplicate replacement adopts
    // the new KFile before returning the displaced object for deferred cleanup.
    auto pair_a_kfile =
        ::duetos::ipc::KFileCreate(::duetos::ipc::KFileKind::Eventfd, 0xE001, &LinuxFdSelfTestRelease, nullptr, 0);
    auto pair_b_kfile =
        ::duetos::ipc::KFileCreate(::duetos::ipc::KFileKind::Eventfd, 0xE002, &LinuxFdSelfTestRelease, nullptr, 0);
    if (!pair_a_kfile.has_value() || !pair_b_kfile.has_value())
        core::Panic("proc/linux-fd", "self-test: pair KFileCreate failed");
    Process::LinuxFd pair_a_payload{};
    pair_a_payload.state = 5;
    pair_a_payload.first_cluster = 0xE001;
    pair_a_payload.kf_handle = ::duetos::ipc::kHandleInvalid;
    Process::LinuxFd pair_b_payload{};
    pair_b_payload.state = 5;
    pair_b_payload.first_cluster = 0xE002;
    pair_b_payload.kf_handle = ::duetos::ipc::kHandleInvalid;
    LinuxFdPrepared pair_a{};
    LinuxFdPrepared pair_b{};
    if (!LinuxFdPrepare(&pair_a, pair_a_payload, &pair_a_kfile.value()->base, 0) ||
        !LinuxFdPrepare(&pair_b, pair_b_payload, &pair_b_kfile.value()->base, 0))
        core::Panic("proc/linux-fd", "self-test: pair prepare failed");
    u32 pair_a_fd = 0;
    u32 pair_b_fd = 0;
    if (!LinuxFdBindPairLowest(p, 3, &pair_a, &pair_b, &pair_a_fd, &pair_b_fd) || pair_a_fd == pair_b_fd)
        core::Panic("proc/linux-fd", "self-test: atomic pair bind failed");
    g_lfd_selftest_release_calls = 0;
    g_lfd_selftest_release_idx = 0;
    if (!LinuxFdDuplicateExact(p, pair_a_fd, pair_b_fd, false))
        core::Panic("proc/linux-fd", "self-test: exact duplicate replacement failed");
    if (g_lfd_selftest_release_calls != 1 || g_lfd_selftest_release_idx != 0xE002)
        core::Panic("proc/linux-fd", "self-test: displaced exact-dup backing was not released once");
    LinuxFdClose(p, pair_a_fd);
    if (g_lfd_selftest_release_calls != 1)
        core::Panic("proc/linux-fd", "self-test: exact-dup shared backing released too early");
    LinuxFdClose(p, pair_b_fd);
    if (g_lfd_selftest_release_calls != 2 || g_lfd_selftest_release_idx != 0xE001)
        core::Panic("proc/linux-fd", "self-test: exact-dup final backing release imbalance");

    // 11) Generation exhaustion is terminal for a numeric slot. Closing a
    // live max-generation identity must preserve the saturated epoch and the
    // lowest-free search must skip that otherwise-empty row forever.
    Process::LinuxFd& exhausted_slot = p->linux_fds[15];
    exhausted_slot.state = 5;
    exhausted_slot.generation = Process::kLinuxFdGenerationExhausted;
    exhausted_slot.kf_handle = ::duetos::ipc::kHandleInvalid;
    exhausted_slot.ofd = 0;
    LinuxFdDetached exhausted_detached{};
    if (!LinuxFdUnbind(p, 15, &exhausted_detached))
        core::Panic("proc/linux-fd", "self-test: saturated fd detach failed");
    LinuxFdDetachedRelease(&exhausted_detached);
    u32 forbidden_next = 7;
    if (exhausted_slot.state != 0 || exhausted_slot.generation != Process::kLinuxFdGenerationExhausted ||
        LinuxFdAllocLowest(p, 15) >= 0 ||
        LinuxFdNextGeneration(Process::kLinuxFdGenerationExhausted, &forbidden_next) || forbidden_next != 0)
    {
        core::Panic("proc/linux-fd", "self-test: saturated fd slot became reusable");
    }

    // A slot promised to an open in progress is nobody else's: with fds 3 and
    // 4 to give, 3 open and one promised, neither dup nor dup2 onto 4 gets it.
    LinuxFdClose(p, 3);
    LinuxFdClose(p, 4);
    p->linux_rlimit_nofile_cur = 5;
    Process::LinuxFd promise_payload{};
    promise_payload.state = 2;
    promise_payload.vfs_backing = Process::kLinuxFdBackingRamfs;
    LinuxFdPrepared promise_open{};
    LinuxFdPrepared promised{};
    if (!LinuxFdPrepare(&promise_open, promise_payload, nullptr, 0) ||
        LinuxFdBindLowest(p, 3, &promise_open, false) != 3 ||
        LinuxFdReserve(p, &promised, Process::kLinuxFdBackingRamfs, 0, 0) != LinuxFdReserveStatus::Ok)
        core::Panic("proc/linux-fd", "self-test: fd reservation setup failed");
    if (LinuxFdDuplicateLowest(p, 3, 3, false) >= 0 || LinuxFdDuplicateExact(p, 3, 4, false))
        core::Panic("proc/linux-fd", "self-test: a promised fd slot was taken");
    LinuxFdPreparedRelease(&promised);
    if (p->linux_fd_reserved != 0 || !LinuxFdDuplicateExact(p, 3, 4, false))
        core::Panic("proc/linux-fd", "self-test: a released fd promise stayed");
    LinuxFdClose(p, 3);
    LinuxFdClose(p, 4);

    mm::KFree(q);
    mm::KFree(p);
    arch::SerialWrite("[proc] linux-fd-table self-test OK\n");
}

namespace
{

void VmapShrinkTailLocked(Process* proc, u64 arena_base, u64* bump_pages)
{
    sync::SpinLockAssertHeld(proc->vmap_lock);
    for (;;)
    {
        if (*bump_pages == 0 || proc->vmap_free_count == 0)
            return;
        const u64 bump_end = arena_base + (*bump_pages) * mm::kPageSize;
        bool shrunk = false;
        for (u32 i = proc->vmap_free_count; i > 0; --i)
        {
            const u32 idx = i - 1;
            const Process::VmapFreeRange& r = proc->vmap_free_ranges[idx];
            if (r.base_va < arena_base || r.base_va >= bump_end)
                continue;
            const u64 r_end = r.base_va + r.pages * mm::kPageSize;
            if (r_end == bump_end)
            {
                *bump_pages -= r.pages;
                for (u32 j = idx; j + 1 < proc->vmap_free_count; ++j)
                    proc->vmap_free_ranges[j] = proc->vmap_free_ranges[j + 1];
                --proc->vmap_free_count;
                proc->vmap_free_ranges[proc->vmap_free_count] = Process::VmapFreeRange{};
                shrunk = true;
                break;
            }
            break;
        }
        if (!shrunk)
            return;
    }
}

void VmapFreePagesLocked(Process* proc, u64 base_va, u64 pages)
{
    sync::SpinLockAssertHeld(proc->vmap_lock);
    if (pages == 0 || (base_va & (mm::kPageSize - 1)) != 0 || pages > (~u64(0)) / mm::kPageSize)
        return;
    const u64 bytes = pages * mm::kPageSize;
    if (base_va > (~u64(0)) - bytes)
        return;
    const u64 end_va = base_va + bytes;

    const u64 low_base = (proc->vmap_base != 0) ? proc->vmap_base : Process::kWin32VmapBase;
    const u64 low_end = low_base + proc->vmap_pages_used * mm::kPageSize;
    const u64 high_base = Process::kWin32VmapHighVa;
    const u64 high_end = high_base + proc->vmap_high_pages_used * mm::kPageSize;

    u64 arena_base = 0;
    u64* bump_pages = nullptr;
    if (base_va >= low_base && end_va <= low_end)
    {
        arena_base = low_base;
        bump_pages = &proc->vmap_pages_used;
    }
    else if (base_va >= high_base && end_va <= high_end)
    {
        arena_base = high_base;
        bump_pages = &proc->vmap_high_pages_used;
    }
    else
    {
        return;
    }

    u32 pos = 0;
    while (pos < proc->vmap_free_count && proc->vmap_free_ranges[pos].base_va < base_va)
        ++pos;

    if (pos > 0)
    {
        const auto& prev = proc->vmap_free_ranges[pos - 1];
        if (prev.base_va + prev.pages * mm::kPageSize > base_va)
            return; // overlapping / double-free
    }
    if (pos < proc->vmap_free_count)
    {
        if (end_va > proc->vmap_free_ranges[pos].base_va)
            return; // overlapping / double-free
    }

    const u64 bump_end = arena_base + (*bump_pages) * mm::kPageSize;
    if (end_va == bump_end)
    {
        *bump_pages -= pages;
        VmapShrinkTailLocked(proc, arena_base, bump_pages);
        return;
    }

    const bool merge_prev =
        (pos > 0) &&
        (proc->vmap_free_ranges[pos - 1].base_va + proc->vmap_free_ranges[pos - 1].pages * mm::kPageSize == base_va);
    const bool merge_next = (pos < proc->vmap_free_count) && (end_va == proc->vmap_free_ranges[pos].base_va);

    if (merge_prev && merge_next)
    {
        proc->vmap_free_ranges[pos - 1].pages += pages + proc->vmap_free_ranges[pos].pages;
        for (u32 j = pos; j + 1 < proc->vmap_free_count; ++j)
            proc->vmap_free_ranges[j] = proc->vmap_free_ranges[j + 1];
        --proc->vmap_free_count;
        proc->vmap_free_ranges[proc->vmap_free_count] = Process::VmapFreeRange{};
    }
    else if (merge_prev)
    {
        proc->vmap_free_ranges[pos - 1].pages += pages;
    }
    else if (merge_next)
    {
        proc->vmap_free_ranges[pos].base_va = base_va;
        proc->vmap_free_ranges[pos].pages += pages;
    }
    else
    {
        if (proc->vmap_free_count >= Process::kWin32VmapFreeCap)
            return;
        for (u32 j = proc->vmap_free_count; j > pos; --j)
            proc->vmap_free_ranges[j] = proc->vmap_free_ranges[j - 1];
        proc->vmap_free_ranges[pos] = Process::VmapFreeRange{base_va, pages};
        ++proc->vmap_free_count;
    }

    VmapShrinkTailLocked(proc, arena_base, bump_pages);
}

} // namespace

u64 VmapAllocPages(Process* proc, u64 pages, u64 alignment_pages, bool high_va)
{
    if (proc == nullptr || pages == 0)
        return 0;
    const u64 align_pages = (alignment_pages == 0) ? 1ULL : alignment_pages;
    if ((align_pages & (align_pages - 1)) != 0 || align_pages > (~u64(0)) / mm::kPageSize)
        return 0;
    const u64 align_bytes = align_pages * mm::kPageSize;

    sync::SpinLockGuard guard(proc->vmap_lock);
    if (high_va && proc->user_is_pe32)
        return 0;

    const u64 arena_base =
        high_va ? Process::kWin32VmapHighVa : ((proc->vmap_base != 0) ? proc->vmap_base : Process::kWin32VmapBase);
    const u64 arena_cap = high_va ? Process::kWin32VmapHighCapPages : Process::kWin32VmapCapPages;
    u64* const bump_pages = high_va ? &proc->vmap_high_pages_used : &proc->vmap_pages_used;
    const u64 arena_end = arena_base + arena_cap * mm::kPageSize;
    if (pages > arena_cap)
        return 0;

    // First-fit search through sorted coalesced free ranges in this arena.
    for (u32 i = 0; i < proc->vmap_free_count; ++i)
    {
        Process::VmapFreeRange& r = proc->vmap_free_ranges[i];
        if (r.base_va < arena_base || r.base_va >= arena_end)
            continue;
        if (r.base_va > (~u64(0)) - (align_bytes - 1))
            continue;
        const u64 aligned_va = (r.base_va + (align_bytes - 1)) & ~(align_bytes - 1);
        const u64 prefix_pages = (aligned_va - r.base_va) / mm::kPageSize;
        if (prefix_pages > r.pages || (r.pages - prefix_pages) < pages)
            continue;
        const u64 suffix_pages = r.pages - prefix_pages - pages;
        if (prefix_pages > 0 && suffix_pages > 0 && proc->vmap_free_count >= Process::kWin32VmapFreeCap)
            continue; // avoid dropping a split fragment when the table is full

        if (prefix_pages == 0 && suffix_pages == 0)
        {
            for (u32 j = i; j + 1 < proc->vmap_free_count; ++j)
                proc->vmap_free_ranges[j] = proc->vmap_free_ranges[j + 1];
            --proc->vmap_free_count;
            proc->vmap_free_ranges[proc->vmap_free_count] = Process::VmapFreeRange{};
        }
        else if (prefix_pages == 0)
        {
            r.base_va = aligned_va + pages * mm::kPageSize;
            r.pages = suffix_pages;
        }
        else if (suffix_pages == 0)
        {
            r.pages = prefix_pages;
        }
        else
        {
            for (u32 j = proc->vmap_free_count; j > i + 1; --j)
                proc->vmap_free_ranges[j] = proc->vmap_free_ranges[j - 1];
            ++proc->vmap_free_count;
            proc->vmap_free_ranges[i].pages = prefix_pages;
            proc->vmap_free_ranges[i + 1] = Process::VmapFreeRange{aligned_va + pages * mm::kPageSize, suffix_pages};
        }
        return aligned_va;
    }

    // Bump-cursor fallback.
    const u64 used = *bump_pages;
    if (used > arena_cap)
        return 0;
    const u64 align_rem = align_pages - 1;
    if (used > (~u64(0)) - align_rem)
        return 0;
    const u64 aligned_used = (used + align_rem) & ~align_rem;
    if (aligned_used > arena_cap || pages > arena_cap - aligned_used)
        return 0;

    *bump_pages = aligned_used + pages;
    if (aligned_used > used)
        VmapFreePagesLocked(proc, arena_base + used * mm::kPageSize, aligned_used - used);
    return arena_base + aligned_used * mm::kPageSize;
}

void VmapFreePages(Process* proc, u64 base_va, u64 pages)
{
    if (proc == nullptr)
        return;
    sync::SpinLockGuard guard(proc->vmap_lock);
    VmapFreePagesLocked(proc, base_va, pages);
}

} // namespace duetos::core
