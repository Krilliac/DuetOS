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

/// Scheduler timer period in milliseconds (100 Hz).
inline constexpr u64 kIocpMsPerTick = 10;

/// Win32 INFINITE timeout sentinel (`0xFFFFFFFF`).
inline constexpr u64 kIocpInfiniteMs = 0xFFFFFFFFu;

/// Sentinel infinite tick count (matches `ipc::kIocpTimeoutInfinite`).
inline constexpr u64 kIocpTimeoutInfiniteTicks = ~u64{0};

/// Reserved flag bit in `SysIocpRemove`'s `timeout_ms` parameter requesting
/// alertable wait awareness for 64-bit callers (`low 32 bits` = Win32 timeout
/// `0..0xFFFFFFFF`). Legacy 32-bit `DWORD` values and legacy `(u64)-1`
/// (`~u64{0}`) remain strictly non-alertable for full ABI compatibility.
inline constexpr u64 kIocpRemoveFlagAlertable = (u64{1} << 62);

/// Return codes for `SysIocpRemove` (backward-compatible with legacy 1/0/-1):
///   `1`  — packet dequeued and copied to user buffers
///   `0`  — timeout elapsed / empty non-blocking probe
///   `2`  — alertable wait interrupted by pending user APC (only when alertable)
///   `3`  — alertable wait interrupted by kernel thread alert (only when alertable)
///   `-1` — invalid handle, probe/copy fault, or task cancellation
///   `-2` — port closed while waiting (`ERROR_ABANDONED_WAIT_0`)
inline constexpr i64 kIocpRemoveDequeued = 1;
inline constexpr i64 kIocpRemoveTimedOut = 0;
inline constexpr i64 kIocpRemoveUserApc = 2;
inline constexpr i64 kIocpRemoveAlerted = 3;
inline constexpr i64 kIocpRemoveInvalid = -1;
inline constexpr i64 kIocpRemoveAbandoned = -2;

/// Return true iff `raw_timeout_arg` requests alertable IOCP wait semantics.
/// Legacy `(u64)-1` (`~u64{0}`) is never treated as alertable.
inline constexpr bool IocpTimeoutArgIsAlertable(u64 raw_timeout_arg)
{
    return raw_timeout_arg != ~u64{0} && (raw_timeout_arg & kIocpRemoveFlagAlertable) != 0;
}

/// Extract the Win32 millisecond timeout from `raw_timeout_arg`, stripping any
/// high reserved flag bits while preserving `~u64{0}` as `kIocpInfiniteMs`.
inline constexpr u64 IocpTimeoutArgMs(u64 raw_timeout_arg)
{
    return (raw_timeout_arg == ~u64{0}) ? kIocpInfiniteMs : (raw_timeout_arg & 0xFFFFFFFFu);
}

/// Convert a Win32 millisecond timeout to 100 Hz scheduler ticks:
///   - `0`                  -> `0` (non-blocking probe)
///   - `>= kIocpInfiniteMs` -> `kIocpTimeoutInfiniteTicks`
///   - `1..9`               -> `1` (ceil rounding; never truncates to 0)
///   - general `ms`         -> `(ms + 9) / 10`
inline constexpr u64 IocpTimeoutMsToTicks(u64 timeout_ms)
{
    if (timeout_ms == 0)
    {
        return 0;
    }
    if (timeout_ms >= kIocpInfiniteMs)
    {
        return kIocpTimeoutInfiniteTicks;
    }
    return (timeout_ms + (kIocpMsPerTick - 1)) / kIocpMsPerTick;
}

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

/// Create an IOCP for `proc` with `capacity` packets (0 = default
/// ipc::IocpPort::kCapacity, max ipc::IocpPort::kMaxCapacity) and return
/// its handle, or -1 (no kCapSpawnThread / bad capacity / OOM / table full).
i64 IocpCreateForProcess(core::Process* proc, u32 capacity);

/// NTSTATUS STATUS_INSUFFICIENT_RESOURCES: the port's ring is full.
inline constexpr u64 kIocpPostQueueFull = 0xC000009Aull;

/// PostQueuedCompletionStatus with a distinct full-queue result: 0 posted,
/// kIocpPostQueueFull when the ring is full, u64(-1) for a bad / closed
/// handle.
u64 IocpPostExForProcess(core::Process* proc, u64 handle, u64 bytes_transferred, u64 completion_key, u64 overlapped);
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
