#pragma once

/*
 * Win32 IOCP syscall surface — SYS_IOCP_CREATE / SET / REMOVE /
 * CLOSE / POST.
 *
 * Routes through the KObject-shaped `ipc::IocpPort`
 * (kernel/ipc/iocp.{h,cpp}) + the unified `Process::kobj_handles`
 * table, alongside KMutex / KEvent / KSemaphore. The legacy
 * fixed 8-port global pool (`iocp_job.cpp`) was retired by this
 * migration. Handles are positive PE32-safe opaque tokens: their
 * low 12-bit band identifies IOCP and their high bits preserve the
 * generation used by the unified handle table.
 */

#include "util/types.h"

namespace duetos::core
{
struct Process;
}

namespace duetos::ipc
{
struct IocpCompletion;
struct IocpPort;
} // namespace duetos::ipc

namespace duetos::subsystems::win32
{

/// Detach a Win32 IOCP handle from `proc->kobj_handles`, close the underlying
/// `ipc::IocpPort` (waking parked `IocpWait` consumers) ONLY when the last live
/// handle-table reference has been detached (`KObjectHandleCount == 0`), and
/// drop the detached table reference. Shared by `SysIocpClose` and
/// `DoFileClose` so both close paths honour duplicated-handle ref-counting.
bool CloseIocpHandleForProcess(core::Process* proc, u64 handle);

/// Type-safe duplication of a Win32 IOCP handle (`kWin32IocpBase` band) from
/// `src_proc` to `dst_proc`. Enforces `KObjectType::Iocp` +
/// `kHandleRightDuplicate` before delegating to `HandleTableDuplicate*`, and
/// preserves or explicitly narrows rights (`requested_rights == 0` preserves).
/// Returns the new tagged handle (> 0) on success, or -1 on error.
i64 DuplicateIocpHandleForProcess(core::Process* src_proc, core::Process* dst_proc, u64 handle,
                                  u64 requested_rights = 0);

/// Return the number of pending completions on `handle` in `proc`, or -1 if
/// the handle is invalid, lacks `kHandleRightRead`, or the port is closed.
i64 IocpGetCountForProcess(core::Process* proc, u64 handle);

/// Syscall-shaped wrapper around `IocpGetCountForProcess(CurrentProcess(), handle)`.
i64 SysIocpGetCount(u64 handle);

/// Bounded non-blocking FIFO drain of up to `min(max_count, IocpPort::kCapacity)`
/// completions from `handle` in `proc` under a single lookup pin.
u32 IocpDrainBoundedForProcess(core::Process* proc, u64 handle, ipc::IocpCompletion* out, u32 max_count);

/// Resolve, type-check, and retain a reference to an `ipc::IocpPort` owned by
/// `proc`'s handle table. Caller MUST pair a non-null return with
/// `ipc::KObjectRelease(&port->base)`. Used by socket->IOCP association.
ipc::IocpPort* RetainIocpPortForProcess(core::Process* proc, u64 handle, u64 required_rights);

/// Adjust `port->association_count` under `port->inner` (clamped at 0 on
/// decrement; safe for all `i32` values including `INT32_MIN`). Safe to call
/// from task context while holding a ref on `port`.
void IocpAdjustAssociationCount(ipc::IocpPort* port, i32 delta);

i64 SysIocpCreate();
i64 SysIocpSet(u64 handle, u64 completion_key, u64 apc_context, u64 status, u64 information);
i64 SysIocpRemove(u64 handle, u64 user_key, u64 user_apc, u64 user_iosb, u64 timeout_ms);
i64 SysIocpClose(u64 handle);
i64 SysIocpPost(u64 handle, u64 bytes_transferred, u64 completion_key, u64 overlapped);

/// Boot self-test exercising `DuplicateIocpHandleForProcess`,
/// `IocpGetCountForProcess`, `SysIocpGetCount`, `IocpDrainBoundedForProcess`,
/// `IocpAdjustAssociationCount` (incl. `INT32_MIN`), and
/// `CloseIocpHandleForProcess` duplicated-handle ref-counting.
void IocpSyscallSelfTest();

} // namespace duetos::subsystems::win32
