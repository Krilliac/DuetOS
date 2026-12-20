/*
 * SYS_IOCP_* dispatch — backs ntdll's NtCreateIoCompletion /
 * NtSetIoCompletion / NtRemoveIoCompletion(Ex) family and the
 * Win32-shaped PostQueuedCompletionStatus.
 *
 * Routes through the unified `Process::kobj_handles` table + the
 * KObject-shaped `ipc::IocpPort` (kernel/ipc/iocp.{h,cpp}),
 * alongside KMutex / KEvent / KSemaphore. The legacy 8-port
 * global pool in `iocp_job.cpp` was retired by this migration:
 *   - per-process storage (a port no longer survives its owning
 *     process — kobj_handles drain reclaims it at teardown),
 *   - capacity 8 ports / 16 packets → 64 handles / 32 packets,
 *   - finite NtRemoveIoCompletion timeouts are now honoured
 *     (best-effort tick granularity) instead of "block forever".
 * Handles are positive PE32-safe opaque values whose low 12-bit
 * band identifies IOCP and whose high bits preserve generation;
 * return values keep the legacy 1 / 0 / -1 shape.
 *
 * Field mapping between the syscall ABI and `ipc::IocpCompletion`:
 *   completion_key  ↔ completion_key
 *   apc_context     ↔ overlapped_user_va (Win32 OVERLAPPED*)
 *   status          ↔ ntstatus (NTSTATUS is 32-bit; high bits drop)
 *   information     ↔ bytes_transferred
 *
 * Ring capacity / full queue: SYS_IOCP_CREATE makes the default
 * 32-packet ring and SYS_IOCP_SET / SYS_IOCP_POST keep their bare -1 on a
 * full ring (published ABI). The SYS_WIN32_EXT_OP ops IocpCreateEx (11,
 * configurable capacity up to ipc::IocpPort::kMaxCapacity) and IocpPostEx
 * (12) return STATUS_INSUFFICIENT_RESOURCES (kIocpPostQueueFull) for a full
 * ring, distinct from a bad handle.
 */

#include "subsystems/win32/iocp_syscall.h"

#include "ipc/handle_table.h"
#include "ipc/iocp.h"
#include "ipc/kobject.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/win32/apc_syscall.h"
#include "util/wrap_arith.h"

namespace duetos::subsystems::win32
{

static_assert(kIocpTimeoutInfiniteTicks == ipc::kIocpTimeoutInfinite);

namespace
{

// Validate and decode the generation-preserving Win32 type tag.
ipc::Handle Win32HandleToIpc(u64 handle)
{
    ipc::Handle decoded = ipc::kHandleInvalid;
    return ipc::HandleDecodeTagged(handle, static_cast<u32>(core::Process::kWin32IocpBase), &decoded)
               ? decoded
               : ipc::kHandleInvalid;
}

// Resolve + type-check + take a lookup reference, after verifying
// the per-handle rights floor. Returns nullptr on any failure
// (bad range, missing right, closed slot, type mismatch). Caller
// MUST pair a non-null return with `ipc::KObjectRelease(&port->base)`.
ipc::IocpPort* LookupPortRef(core::Process* proc, u64 handle, u64 required_rights, const char* who)
{
    const ipc::Handle ipc_h = Win32HandleToIpc(handle);
    if (ipc_h == ipc::kHandleInvalid)
    {
        // First user-mode IOCP-handle escape lands in the boot log
        // so a regression in the Win32 thunk's handle-mint path is
        // visible; subsequent fires are dropped (the caller already
        // gets STATUS_INVALID_HANDLE via the -1 return).
        KLOG_ONCE_WARN_V("subsystems/win32/iocp", who, handle);
        return nullptr;
    }
    ipc::KObject* obj = ipc::HandleTableLookupRef(proc->kobj_handles, ipc_h, ipc::KObjectType::Iocp, required_rights);
    if (obj == nullptr)
    {
        return nullptr;
    }
    // KObject is the first member of IocpPort — standard
    // handle-table round-trip cast (see kobject.h).
    return reinterpret_cast<ipc::IocpPort*>(obj);
}

// Extended-ring packets (ipc::IocpRingChargeFor) of every IOCP reachable
// from `proc`'s handle table. A port duplicated into several of the
// process's slots counts once per slot (conservative). Each port is pinned
// only while its immutable `capacity` is read.
u64 ProcessIocpRingEntries(core::Process* proc)
{
    ipc::HandleSnapshotEntry snap[ipc::kHandleTableCapacity];
    const u32 live = ipc::HandleTableSnapshot(proc->kobj_handles, snap, ipc::kHandleTableCapacity);
    const u32 n = (live < ipc::kHandleTableCapacity) ? live : ipc::kHandleTableCapacity;
    u64 total = 0;
    for (u32 i = 0; i < n; ++i)
    {
        if (snap[i].type != ipc::KObjectType::Iocp)
            continue;
        ipc::KObject* obj = ipc::HandleTableLookupRef(proc->kobj_handles, snap[i].handle, ipc::KObjectType::Iocp, 0);
        if (obj == nullptr)
            continue; // closed since the snapshot
        total += ipc::IocpRingChargeFor(ipc::IocpEffectiveCapacity(reinterpret_cast<ipc::IocpPort*>(obj)));
        ipc::KObjectRelease(obj);
    }
    return total;
}

} // namespace

i64 SysIocpCreate()
{
    return IocpCreateForProcess(core::CurrentProcess(), 0);
}

namespace
{

// Body of IocpCreateForProcess once the caller holds `proc->iocp_ring_lock`
// (extended rings). `charge` = ipc::IocpRingChargeFor(capacity).
i64 IocpCreateForProcessLocked(core::Process* proc, u32 capacity, u32 charge)
{
    // S6 per-process ring budget: extended rings this process already holds
    // plus the new one. Atomic with the charge: the port becomes visible in
    // the handle table (which is what ProcessIocpRingEntries counts) before
    // the caller drops the lock, and every failure path below releases the
    // port first -- the reservation is rolled back before any other creator
    // can sample the table.
    if (charge != 0 && !ipc::IocpProcessRingAllowed(ProcessIocpRingEntries(proc), charge, ipc::kIocpProcessRingBudget))
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Win32, "win32/iocp", "create: per-process ring budget exhausted in pid",
                     proc->pid);
        return -1;
    }
    auto create_r = ipc::IocpCreateWithCapacity(capacity);
    if (!create_r.has_value())
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Win32, "win32/iocp", "create failed (OOM / capacity) in pid", proc->pid);
        return -1;
    }
    ipc::IocpPort* port = create_r.value();
    const u64 rights = ipc::HandleRightsForProcess(ipc::KObjectType::Iocp, core::ProcessCapsSnapshot(proc));
    auto insert_r = ipc::HandleTableInsert(proc->kobj_handles, &port->base, rights);
    if (!insert_r.has_value())
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Win32, "win32/iocp", "create: kobj_handles full in pid", proc->pid);
        // Drop the create-time reference; IocpDestroy frees the port.
        ipc::KObjectRelease(&port->base);
        return -1;
    }
    u64 handle = 0;
    if (!ipc::HandleEncodeTagged(insert_r.value(), static_cast<u32>(core::Process::kWin32IocpBase), &handle))
    {
        (void)ipc::HandleTableRemove(proc->kobj_handles, insert_r.value());
        return -1;
    }
    KLOG_INFO_AV(::duetos::core::LogArea::Win32, "win32/iocp", "NtCreateIoCompletion OK; handle", handle);
    return static_cast<i64>(handle);
}

} // namespace

i64 IocpCreateForProcess(core::Process* proc, u32 capacity)
{
    using ::duetos::core::kCapSpawnThread;
    if (proc == nullptr)
    {
        return -1;
    }
    // Same cap gate the legacy pool enforced: a completion port is
    // a cross-thread hand-off primitive, so creating one is tied to
    // the thread-spawning capability.
    if (!core::ProcessHasCap(proc, kCapSpawnThread))
    {
        core::RecordSandboxDenial(kCapSpawnThread);
        return -1;
    }
    // Extended rings are charged against the per-process budget: check +
    // create + publish under the process's IOCP mutex so concurrent creators
    // in one process cannot both pass the check. Inline rings are not
    // charged and skip the serialization.
    const u32 charge = ipc::IocpRingChargeFor(capacity);
    if (charge == 0)
        return IocpCreateForProcessLocked(proc, capacity, 0);
    sched::MutexLock(&proc->iocp_ring_lock);
    const i64 result = IocpCreateForProcessLocked(proc, capacity, charge);
    sched::MutexUnlock(&proc->iocp_ring_lock);
    return result;
}

i64 SysIocpSet(u64 handle, u64 completion_key, u64 apc_context, u64 status, u64 information)
{
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        return -1;
    }
    ipc::IocpPort* port = LookupPortRef(proc, handle, ipc::kHandleRightWrite, "SysIocpSet handle out of range");
    if (port == nullptr)
    {
        return -1;
    }
    ipc::IocpCompletion c = {};
    c.overlapped_user_va = apc_context;
    c.completion_key = completion_key;
    c.bytes_transferred = information;
    c.ntstatus = static_cast<u32>(status);
    const bool posted = ipc::IocpTryPost(port, c);
    ipc::KObjectRelease(&port->base);
    return posted ? 0 : -1;
}

// Returns: 1 packet dequeued, 0 timeout / empty probe, 2 pending user APC
// (alertable only), 3 thread alerted (alertable only), -2 port closed
// (ERROR_ABANDONED_WAIT_0), -1 bad handle / probe or copy fault / cancelled.
// Writes into the three out-pointers (completion_key, apc_context,
// io_status_block[2]). All can be null.
i64 SysIocpRemove(u64 handle, u64 user_key, u64 user_apc, u64 user_iosb, u64 timeout_ms)
{
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        return kIocpRemoveInvalid;
    }
    ipc::IocpPort* port = LookupPortRef(proc, handle, ipc::kHandleRightRead, "SysIocpRemove handle out of range");
    if (port == nullptr)
    {
        return kIocpRemoveInvalid;
    }
    // Reject stable-invalid destinations before a destructive dequeue. These
    // probes are deliberately not held across the possibly-INFINITE wait: they
    // are fail-fast snapshots, not page pins, so every later CopyToUser still
    // handles a concurrent unmap through its recoverable fault path.
    if ((user_key != 0 && !mm::ProbeUserWriteRange(reinterpret_cast<const void*>(user_key), sizeof(u64))) ||
        (user_apc != 0 && !mm::ProbeUserWriteRange(reinterpret_cast<const void*>(user_apc), sizeof(u64))) ||
        (user_iosb != 0 && !mm::ProbeUserWriteRange(reinterpret_cast<const void*>(user_iosb), 2 * sizeof(u64))))
    {
        ipc::KObjectRelease(&port->base);
        return kIocpRemoveInvalid;
    }
    // Timeout & alertable decoding:
    //   - `timeout_ms` low 32 bits = Win32 millisecond budget (`0` = probe,
    //     `0xFFFFFFFF` or legacy `~u64{0}` = INFINITE, `1..9` rounds up to 1 tick).
    //   - `kIocpRemoveFlagAlertable` (bit 62, never set on legacy 32-bit values
    //     or `~u64{0}`) enables alertable APC / thread-alert interruption.
    const bool alertable = IocpTimeoutArgIsAlertable(timeout_ms);
    const u64 timeout_ticks = IocpTimeoutMsToTicks(IocpTimeoutArgMs(timeout_ms));

    ipc::IocpCompletion c = {};
    ipc::IocpWaitResult wait_result = ipc::IocpWaitResult::TimedOut;
    if (!alertable || timeout_ticks == 0)
    {
        wait_result = ipc::IocpWait(port, &c, timeout_ticks);
        if (alertable && wait_result == ipc::IocpWaitResult::TimedOut)
        {
            if (HasPendingUserApcForCurrentTask())
            {
                ipc::KObjectRelease(&port->base);
                return kIocpRemoveUserApc;
            }
            if (sched::SchedTaskTestAndClearAlert())
            {
                ipc::KObjectRelease(&port->base);
                return kIocpRemoveAlerted;
            }
        }
    }
    else
    {
        // Alertable blocking wait: first try a non-blocking pop (a ready
        // completion wins without parking), then check pending APC/alert state
        // before parking in 1-tick (10 ms) slices so cross-thread QueueUserAPC
        // or NtAlertThread breaks long/INFINITE waits promptly.
        wait_result = ipc::IocpWait(port, &c, 0);
        if (wait_result == ipc::IocpWaitResult::TimedOut)
        {
            if (HasPendingUserApcForCurrentTask())
            {
                ipc::KObjectRelease(&port->base);
                return kIocpRemoveUserApc;
            }
            if (sched::SchedTaskTestAndClearAlert())
            {
                ipc::KObjectRelease(&port->base);
                return kIocpRemoveAlerted;
            }
            u64 remaining_ticks = timeout_ticks;
            for (;;)
            {
                const u64 slice = (timeout_ticks == ipc::kIocpTimeoutInfinite)
                                      ? u64{1}
                                      : ((remaining_ticks > 1) ? u64{1} : remaining_ticks);
                wait_result = ipc::IocpWait(port, &c, slice);
                if (wait_result != ipc::IocpWaitResult::TimedOut)
                {
                    break;
                }
                if (HasPendingUserApcForCurrentTask())
                {
                    ipc::KObjectRelease(&port->base);
                    return kIocpRemoveUserApc;
                }
                if (sched::SchedTaskTestAndClearAlert())
                {
                    ipc::KObjectRelease(&port->base);
                    return kIocpRemoveAlerted;
                }
                if (timeout_ticks != ipc::kIocpTimeoutInfinite)
                {
                    if (remaining_ticks <= slice)
                    {
                        break;
                    }
                    remaining_ticks -= slice;
                }
            }
        }
    }
    ipc::KObjectRelease(&port->base);
    // The lookup reference is gone before any result mapping. Cancelled is
    // only an internal unwind sentinel: the syscall dispatcher's outer
    // cancellation guard finalizes the task before ring 3 can observe -1.
    switch (wait_result)
    {
    case ipc::IocpWaitResult::TimedOut:
        return kIocpRemoveTimedOut;
    case ipc::IocpWaitResult::Closed:
        return kIocpRemoveAbandoned;
    case ipc::IocpWaitResult::Cancelled:
    case ipc::IocpWaitResult::Failed:
        return kIocpRemoveInvalid;
    case ipc::IocpWaitResult::Dequeued:
        break;
    }
    if (user_key != 0)
    {
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_key), &c.completion_key, sizeof(c.completion_key)))
        {
            return kIocpRemoveInvalid;
        }
    }
    if (user_apc != 0)
    {
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_apc), &c.overlapped_user_va, sizeof(c.overlapped_user_va)))
        {
            return kIocpRemoveInvalid;
        }
    }
    if (user_iosb != 0)
    {
        const u64 iosb[2] = {static_cast<u64>(c.ntstatus), c.bytes_transferred};
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_iosb), iosb, sizeof(iosb)))
        {
            return kIocpRemoveInvalid;
        }
    }
    return kIocpRemoveDequeued;
}

bool CloseIocpHandleForProcess(core::Process* proc, u64 handle)
{
    if (proc == nullptr)
    {
        return false;
    }
    const ipc::Handle ipc_h = Win32HandleToIpc(handle);
    if (ipc_h == ipc::kHandleInvalid)
    {
        KLOG_ONCE_WARN_V("subsystems/win32/iocp", "CloseIocpHandleForProcess handle out of range", handle);
        return false;
    }
    auto detached = ipc::HandleTableDetach(proc->kobj_handles, ipc_h, ipc::KObjectType::Iocp, ipc::kHandleRightDestroy);
    if (!detached.has_value())
    {
        return false;
    }
    ipc::KObject* obj = detached.value();
    if (obj == nullptr)
    {
        return false;
    }
    auto* port = reinterpret_cast<ipc::IocpPort*>(obj);
    // Flip `closed` + broadcast ONLY when the last live handle-table reference
    // has been detached (`handle_count == 0`): duplicated handles keep the port
    // open until every alias closes, while a consumer parked inside `IocpWait`
    // only holds a transient `LookupPortRef` pin (`refcount > 1`, `handle_count`
    // unchanged) so closing the last handle still wakes it before destroy runs.
    if (ipc::KObjectHandleCount(obj) == 0)
    {
        ipc::IocpClose(port);
    }
    ipc::KObjectRelease(obj); // drop the detached table-owned ref
    return true;
}

i64 DuplicateIocpHandleForProcess(core::Process* src_proc, core::Process* dst_proc, u64 handle, u64 requested_rights)
{
    if (src_proc == nullptr || dst_proc == nullptr)
    {
        return -1;
    }
    const ipc::Handle ipc_h = Win32HandleToIpc(handle);
    if (ipc_h == ipc::kHandleInvalid)
    {
        KLOG_ONCE_WARN_V("subsystems/win32/iocp", "DuplicateIocpHandleForProcess handle out of range", handle);
        return -1;
    }
    // Pin and verify `KObjectType::Iocp` + `kHandleRightDuplicate` BEFORE
    // delegating to `HandleTableDuplicate*`, which accepts `KObjectType::Invalid`
    // (any type) on raw handles. Holding this pin also keeps the port alive
    // across source/destination table operations.
    ipc::IocpPort* port =
        LookupPortRef(src_proc, handle, ipc::kHandleRightDuplicate, "DuplicateIocpHandleForProcess lookup failed");
    if (port == nullptr)
    {
        return -1;
    }
    auto dup_r =
        (requested_rights == 0)
            ? ipc::HandleTableDuplicate(src_proc->kobj_handles, dst_proc->kobj_handles, ipc_h)
            : ipc::HandleTableDuplicateRights(src_proc->kobj_handles, dst_proc->kobj_handles, ipc_h, requested_rights);
    ipc::KObjectRelease(&port->base);
    if (!dup_r.has_value())
    {
        return -1;
    }
    u64 dup_handle = 0;
    if (!ipc::HandleEncodeTagged(dup_r.value(), static_cast<u32>(core::Process::kWin32IocpBase), &dup_handle))
    {
        auto rollback = ipc::HandleTableDetach(dst_proc->kobj_handles, dup_r.value(), ipc::KObjectType::Iocp, 0);
        if (rollback.has_value() && rollback.value() != nullptr)
        {
            if (ipc::KObjectHandleCount(rollback.value()) == 0)
            {
                ipc::IocpClose(reinterpret_cast<ipc::IocpPort*>(rollback.value()));
            }
            ipc::KObjectRelease(rollback.value());
        }
        return -1;
    }
    return static_cast<i64>(dup_handle);
}

i64 IocpGetCountForProcess(core::Process* proc, u64 handle)
{
    if (proc == nullptr)
    {
        return -1;
    }
    ipc::IocpPort* port =
        LookupPortRef(proc, handle, ipc::kHandleRightRead, "IocpGetCountForProcess handle out of range");
    if (port == nullptr)
    {
        return -1;
    }
    sched::MutexLock(&port->inner);
    const bool closed = port->closed;
    const u32 count = port->count;
    sched::MutexUnlock(&port->inner);
    ipc::KObjectRelease(&port->base);
    return closed ? -1 : static_cast<i64>(count);
}

i64 SysIocpGetCount(u64 handle)
{
    return IocpGetCountForProcess(core::CurrentProcess(), handle);
}

u32 IocpDrainBoundedForProcess(core::Process* proc, u64 handle, ipc::IocpCompletion* out, u32 max_count)
{
    if (proc == nullptr || out == nullptr || max_count == 0)
    {
        return 0;
    }
    ipc::IocpPort* port =
        LookupPortRef(proc, handle, ipc::kHandleRightRead, "IocpDrainBoundedForProcess handle out of range");
    if (port == nullptr)
    {
        return 0;
    }
    const u32 cap = (max_count > ipc::IocpPort::kCapacity) ? ipc::IocpPort::kCapacity : max_count;
    const u32 drained = ipc::IocpTryDequeueBatch(port, out, cap);
    ipc::KObjectRelease(&port->base);
    return drained;
}

ipc::IocpPort* RetainIocpPortForProcess(core::Process* proc, u64 handle, u64 required_rights)
{
    if (proc == nullptr)
    {
        return nullptr;
    }
    return LookupPortRef(proc, handle, required_rights, "RetainIocpPortForProcess handle out of range");
}

void IocpAdjustAssociationCount(ipc::IocpPort* port, i32 delta)
{
    if (port == nullptr || delta == 0)
    {
        return;
    }
    sched::MutexLock(&port->inner);
    if (delta > 0)
    {
        const u32 add = static_cast<u32>(delta);
        if (port->association_count <= (~u32(0)) - add)
        {
            port->association_count += add;
        }
    }
    else
    {
        const u32 sub = util::NegatedMagnitude32(delta);
        port->association_count = (port->association_count > sub) ? (port->association_count - sub) : 0;
    }
    sched::MutexUnlock(&port->inner);
}

i64 SysIocpClose(u64 handle)
{
    return CloseIocpHandleForProcess(core::CurrentProcess(), handle) ? 0 : -1;
}

// SYS_IOCP_POST — Win32-shaped PostQueuedCompletionStatus: a
// caller-fabricated completion with STATUS_SUCCESS. Thin wrapper
// over IocpTryPost. Returns 0 on success, -1 on bad handle /
// missing Write right / full or closed port.
u64 IocpPostExForProcess(core::Process* proc, u64 handle, u64 bytes_transferred, u64 completion_key, u64 overlapped)
{
    if (proc == nullptr)
        return ~u64{0};
    ipc::IocpPort* port = LookupPortRef(proc, handle, ipc::kHandleRightWrite, "IocpPostEx handle out of range");
    if (port == nullptr)
        return ~u64{0};
    ipc::IocpCompletion c = {};
    c.overlapped_user_va = overlapped;
    c.completion_key = completion_key;
    c.bytes_transferred = bytes_transferred;
    c.ntstatus = 0;
    const ipc::IocpPostResult r = ipc::IocpPost(port, c);
    ipc::KObjectRelease(&port->base);
    if (r == ipc::IocpPostResult::Posted)
        return 0;
    if (r == ipc::IocpPostResult::Full)
        return kIocpPostQueueFull;
    return ~u64{0};
}

i64 SysIocpPost(u64 handle, u64 bytes_transferred, u64 completion_key, u64 overlapped)
{
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        return -1;
    }
    ipc::IocpPort* port = LookupPortRef(proc, handle, ipc::kHandleRightWrite, "SysIocpPost handle out of range");
    if (port == nullptr)
    {
        return -1;
    }
    ipc::IocpCompletion c = {};
    c.overlapped_user_va = overlapped;
    c.completion_key = completion_key;
    c.bytes_transferred = bytes_transferred;
    c.ntstatus = 0; // STATUS_SUCCESS — posted completions carry no error
    const bool posted = ipc::IocpTryPost(port, c);
    ipc::KObjectRelease(&port->base);
    return posted ? 0 : -1;
}

void IocpSyscallSelfTest()
{
    auto* raw_proc = static_cast<u8*>(mm::KMalloc(sizeof(core::Process)));
    if (raw_proc == nullptr)
    {
        KLOG_WARN("win32/iocp", "iocp-syscall-selftest SKIP (OOM)");
        return;
    }
    for (u64 i = 0; i < sizeof(core::Process); ++i)
    {
        raw_proc[i] = 0;
    }
    auto* proc = reinterpret_cast<core::Process*>(raw_proc);

    bool ok = true;
    auto create_r = ipc::IocpCreate();
    if (!create_r.has_value())
    {
        KLOG_WARN("win32/iocp", "iocp-syscall-selftest FAIL (IocpCreate)");
        mm::KFree(raw_proc);
        return;
    }
    ipc::IocpPort* port = create_r.value();
    const u64 full_rights = ipc::kHandleRightRead | ipc::kHandleRightWrite | ipc::kHandleRightWait |
                            ipc::kHandleRightDuplicate | ipc::kHandleRightDestroy;
    auto ins_r = ipc::HandleTableInsert(proc->kobj_handles, &port->base, full_rights);
    u64 h1 = 0;
    if (!ins_r.has_value() ||
        !ipc::HandleEncodeTagged(ins_r.value(), static_cast<u32>(core::Process::kWin32IocpBase), &h1))
    {
        if (ins_r.has_value())
        {
            (void)ipc::HandleTableRemove(proc->kobj_handles, ins_r.value());
        }
        else
        {
            ipc::KObjectRelease(&port->base);
        }
        ipc::HandleTableDrain(proc->kobj_handles);
        mm::KFree(raw_proc);
        KLOG_WARN("win32/iocp", "iocp-syscall-selftest FAIL (insert/encode)");
        return;
    }

    const i64 h2_s = DuplicateIocpHandleForProcess(proc, proc, h1, 0);
    const i64 h3_s = DuplicateIocpHandleForProcess(proc, proc, h1, ipc::kHandleRightRead | ipc::kHandleRightDestroy);
    if (h2_s <= 0 || h3_s <= 0)
    {
        ipc::HandleTableDrain(proc->kobj_handles);
        mm::KFree(raw_proc);
        KLOG_WARN("win32/iocp", "iocp-syscall-selftest FAIL (duplicate)");
        return;
    }
    const u64 h2 = static_cast<u64>(h2_s);
    const u64 h3 = static_cast<u64>(h3_s);

    // Narrowed h3 lacks kHandleRightDuplicate, and invalid handle 0 fails SysIocpGetCount.
    if (DuplicateIocpHandleForProcess(proc, proc, h3, 0) != -1)
    {
        ok = false;
    }
    if (SysIocpGetCount(0) != -1)
    {
        ok = false;
    }

    // Post 3 packets, close alias h1, confirm completions & count survive on h2/h3.
    for (u64 k = 0; k < 3; ++k)
    {
        ipc::IocpCompletion pkt{};
        pkt.completion_key = 0x500ULL + k;
        pkt.bytes_transferred = 32ULL + k;
        if (!ipc::IocpTryPost(port, pkt))
        {
            ok = false;
        }
    }
    if (!CloseIocpHandleForProcess(proc, h1))
    {
        ok = false;
    }
    if (IocpGetCountForProcess(proc, h2) != 3 || IocpGetCountForProcess(proc, h3) != 3)
    {
        ok = false;
    }

    // Bounded FIFO drain in two chunks (2 + 1).
    ipc::IocpCompletion batch[4]{};
    const u32 n1 = IocpDrainBoundedForProcess(proc, h2, batch, 2);
    if (n1 != 2 || batch[0].completion_key != 0x500ULL || batch[1].completion_key != 0x501ULL)
    {
        ok = false;
    }
    const u32 n2 = IocpDrainBoundedForProcess(proc, h3, batch, 4);
    if (n2 != 1 || batch[0].completion_key != 0x502ULL || IocpGetCountForProcess(proc, h2) != 0)
    {
        ok = false;
    }

    // INT32_MIN association delta clamps cleanly to 0 without signed-overflow UB.
    IocpAdjustAssociationCount(port, 5);
    IocpAdjustAssociationCount(port, static_cast<i32>(0x80000000u));
    if (port->association_count != 0)
    {
        ok = false;
    }

    if (h2 != 0 && !CloseIocpHandleForProcess(proc, h2))
    {
        ok = false;
    }
    if (h3 != 0 && !CloseIocpHandleForProcess(proc, h3))
    {
        ok = false;
    }
    ipc::HandleTableDrain(proc->kobj_handles);
    mm::KFree(raw_proc);

    if (ok)
    {
        KLOG_INFO("win32/iocp", "iocp-syscall-selftest PASS");
    }
    else
    {
        KLOG_WARN("win32/iocp", "iocp-syscall-selftest FAIL");
    }
}

} // namespace duetos::subsystems::win32
