#pragma once

/*
 * DuetOS — Win32 socket event-signaling, socket->IOCP association, and
 * cross-process futex key derivation helpers.
 *
 * Sub-ops multiplexed inside `SYS_SOCKET_OP` (op >= 15) without altering
 * `kernel/syscall/syscall.h` or `abi/native_syscalls.json`:
 *   kSockOpBindEvent    (15): bind/unbind a Win32 KEvent handle + FD_* mask
 *                             to a kernel socket pool index.
 *   kSockOpWaitEvents   (16): event-driven wait over 1..64 Win32 KEvent
 *                             handles (socket-bound or plain), waking
 *                             immediately on socket activity without a
 *                             10 ms polling sleep.
 *   kSockOpBindIocp     (17): associate a kernel socket with a Win32
 *                             `ipc::IocpPort` handle + opaque completion key.
 *   kSockOpCompleteIocp (18): post an `ipc::IocpCompletion` packet to the
 *                             socket's bound IocpPort and signal an optional
 *                             `OVERLAPPED::hEvent` KEvent.
 *
 * Coordinator hook in `kernel/syscall/syscall.cpp` (`case SYS_SOCKET_OP:`):
 *   default:
 *       (void)::duetos::subsystems::win32::SockIocpTryDispatch(caller, frame, &rv);
 *       break;
 */

#include "util/compiler.h"
#include "util/types.h"

namespace duetos::arch
{
struct TrapFrame;
}

namespace duetos::core
{
struct Process;
}

namespace duetos::subsystems::win32
{

inline constexpr u64 kSockOpBindEvent = 15;
inline constexpr u64 kSockOpWaitEvents = 16;
inline constexpr u64 kSockOpBindIocp = 17;
inline constexpr u64 kSockOpCompleteIocp = 18;

inline constexpr u32 kSockEventWaitMaxHandles = 64;
inline constexpr u64 kSockEventWaitTimeout = 0x102ULL;

// ---------------------------------------------------------------------------
// Cross-process WaitOnAddress / WakeByAddress key derivation.
//
// Shared/borrowed pages (e.g. Win32 section views mapped at distinct virtual
// addresses in two processes) key by the underlying physical address
// `(phys_frame & ~0xFFFULL) | (user_va & 0xFFFULL)` with `shared = true` so
// two processes wake each other deterministically regardless of view VA.
//
// Private / AS-owned (and CoW) pages key by `(as_id, user_va)` with
// `shared = false` so unrelated processes mapping the same VA never collide
// and CoW frame replacement within one process never strands a waiter.
// ---------------------------------------------------------------------------

inline constexpr u32 kWaitAddrBuckets = 256;

struct WaitAddrKey
{
    bool shared;
    u64 space_id;
    u64 addr_or_phys;
};

constexpr bool operator==(const WaitAddrKey& lhs, const WaitAddrKey& rhs)
{
    return lhs.shared == rhs.shared && lhs.space_id == rhs.space_id && lhs.addr_or_phys == rhs.addr_or_phys;
}

constexpr bool operator!=(const WaitAddrKey& lhs, const WaitAddrKey& rhs)
{
    return !(lhs == rhs);
}

constexpr WaitAddrKey DeriveWaitAddrKey(bool present, bool is_borrowed, u64 phys_frame, u64 as_id, u64 user_va)
{
    if (present && is_borrowed && phys_frame != 0)
    {
        const u64 phys_addr = (phys_frame & ~0xFFFULL) | (user_va & 0xFFFULL);
        return WaitAddrKey{true, 0, phys_addr};
    }
    return WaitAddrKey{false, as_id, user_va};
}

DUETOS_NO_SANITIZE_WRAP constexpr u32 WaitAddrBucketOf(const WaitAddrKey& key)
{
    u64 h = key.addr_or_phys ^ (key.space_id * 0x9E3779B97F4A7C15ULL) ^ (key.shared ? 0x517CC1B727220A95ULL : 0ULL);
    h ^= (h >> 30);
    h *= 0xBF58476D1CE4E5B9ULL;
    h ^= (h >> 27);
    h *= 0x94D049BB133111EBULL;
    h ^= (h >> 31);
    return static_cast<u32>(h & (kWaitAddrBuckets - 1));
}

/// Register the socket close teardown hook once (idempotent). Called lazily by
/// every bind/dispatch entry so closing or sweeping a socket always detaches
/// its IOCP and KEvent references cleanly.
void SockIocpEnsureHooksRegistered();

/// Bind (or unbind when `event_mask == 0` or `event_handle == 0`) a Win32
/// KEvent handle to `sock_idx` with Winsock `FD_*` readiness mask.
/// Returns 0 on success or negative Linux errno on failure.
i64 SockIocpBindEvent(core::Process* proc, u32 sock_idx, u64 event_handle, u64 event_mask);

/// Event-driven wait on `count` (1..64) Win32 KEvent handles stored at
/// `user_handles_va`. Socket-bound events wake immediately on socket activity
/// without a 10 ms polling sleep. Returns `0..count-1` (`WSA_WAIT_EVENT_0 + i`),
/// `0x102` (`WSA_WAIT_TIMEOUT`), or negative errno on failure / cancellation.
i64 SockIocpWaitEvents(core::Process* proc, u64 user_handles_va, u64 count, bool wait_all, u64 timeout_ms);

/// Associate `sock_idx` with a Win32 `IocpPort` handle (`iocp_handle == 0`
/// detaches any existing association) and opaque `completion_key`. Retains a
/// KObject reference on the port until rebind, socket close, or process exit.
/// Returns 0 on success or negative Linux errno on failure.
i64 SockIocpBindIocp(core::Process* proc, u32 sock_idx, u64 iocp_handle, u64 completion_key);

/// Post a real `ipc::IocpCompletion` packet to the `IocpPort` associated with
/// `sock_idx` (honouring the Win32 low-bit suppression flag on `hevent_handle`)
/// and signal `hevent_handle` via `KEventSet` when non-zero.
/// Returns 0 on success or negative Linux errno on failure.
i64 SockIocpCompleteIocp(core::Process* proc, u32 sock_idx, u64 bytes_transferred, u64 overlapped_va, u32 ntstatus,
                         u64 hevent_handle);

/// Detach any IOCP port and KEvent bindings held by `sock_idx` and release
/// their retained KObject references. Invoked automatically via
/// `net::SocketRegisterCloseHook` outside `g_sock_lock`.
void SockIocpOnSocketClose(u32 sock_idx, u64 generation);

/// Sweep all remaining socket IOCP / KEvent bindings owned by `pid` on process
/// teardown. Idempotent alongside `SockIocpOnSocketClose`.
void SockIocpDetachProcess(u64 pid);

/// Dispatcher hook for `case SYS_SOCKET_OP:` `default:` in
/// `kernel/syscall/syscall.cpp`. Returns true and populates `*out_rv` when
/// `frame->rdi` is one of `kSockOpBindEvent..kSockOpCompleteIocp`.
bool SockIocpTryDispatch(core::Process* proc, const arch::TrapFrame* frame, i64* out_rv);

} // namespace duetos::subsystems::win32
