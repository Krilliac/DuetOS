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
struct IocpPort;
}

namespace duetos::subsystems::win32
{

/// Detach a Win32 IOCP handle from `proc->kobj_handles`, close the underlying
/// `ipc::IocpPort` (waking parked `IocpWait` consumers) ONLY when the last live
/// handle-table reference has been detached (`KObjectHandleCount == 0`), and
/// drop the detached table reference. Shared by `SysIocpClose` and
/// `DoFileClose` so both close paths honour duplicated-handle ref-counting.
bool CloseIocpHandleForProcess(core::Process* proc, u64 handle);

/// Resolve, type-check, and retain a reference to an `ipc::IocpPort` owned by
/// `proc`'s handle table. Caller MUST pair a non-null return with
/// `ipc::KObjectRelease(&port->base)`. Used by socket->IOCP association.
ipc::IocpPort* RetainIocpPortForProcess(core::Process* proc, u64 handle, u64 required_rights);

/// Adjust `port->association_count` under `port->inner` (clamped at 0 on
/// decrement). Safe to call from task context while holding a ref on `port`.
void IocpAdjustAssociationCount(ipc::IocpPort* port, i32 delta);

i64 SysIocpCreate();
i64 SysIocpSet(u64 handle, u64 completion_key, u64 apc_context, u64 status, u64 information);
i64 SysIocpRemove(u64 handle, u64 user_key, u64 user_apc, u64 user_iosb, u64 timeout_ms);
i64 SysIocpClose(u64 handle);
i64 SysIocpPost(u64 handle, u64 bytes_transferred, u64 completion_key, u64 overlapped);

} // namespace duetos::subsystems::win32
