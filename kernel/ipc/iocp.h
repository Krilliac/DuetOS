#pragma once

#include "ipc/kobject.h"
#include "sched/sched.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — I/O completion port (IOCP) scaffold.
 *
 * Win32's `CreateIoCompletionPort` returns a HANDLE that other
 * I/O handles can be associated with; on each completion the
 * kernel posts an `OVERLAPPED*` + `completion_key` + bytes-
 * transferred to the port. `GetQueuedCompletionStatus` blocks
 * until one arrives. The whole point is decoupling the
 * issuing-thread from the I/O-completing-thread — modern Win32
 * server code (winsock, ReadFile, ConnectNamedPipe, …) leans
 * on this hard.
 *
 * The kernel primitive is a typed fixed-capacity completion ring
 * guarded by a scheduler Mutex + Condvar. The `SYS_IOCP_*` surface
 * maps NtCreate/Set/RemoveIoCompletion onto this object through the
 * unified HandleTable; kernel32 facade consolidation remains a
 * separate compatibility slice.
 *
 * Why scaffold instead of a full implementation:
 * - The kernel-side queue is reusable: any subsystem that wants
 *   a completion-style event sink can hang off it without
 *   reinventing the FIFO.
 * - Wiring it into the existing file/socket syscall surface is
 *   per-call work; the scaffold gives those slices a stable
 *   target to integrate against.
 * - `OVERLAPPED` lifetime is user-controlled; the Win32-side
 *   ABI needs careful design (the OVERLAPPED struct lives in
 *   the issuing process's address space, the kernel can't
 *   touch it directly — needs user copy on completion delivery).
 *   That design lands with the syscall surface, not here.
 *
 * Context: kernel. Queue storage is inline in the IocpPort, so the
 * post path is allocation-free and object lifetime is governed by
 * a KObject reference (or by the stack-local boot-self-test owner).
 */

namespace duetos::ipc
{

struct IocpCompletion
{
    // Win32 OVERLAPPED* in the issuing process's address space.
    // Kept as an opaque u64 here — the kernel does not deref it;
    // the user-mode IOCP consumer does.
    u64 overlapped_user_va;

    // Win32 ULONG_PTR completion_key — caller-defined, opaque to
    // the kernel.
    u64 completion_key;

    // Bytes transferred. For non-I/O completions
    // (PostQueuedCompletionStatus from user mode), the caller
    // picks whatever it wants.
    u64 bytes_transferred;

    // Status code. 0 == STATUS_SUCCESS. Non-zero values map to
    // NTSTATUS shapes (e.g. STATUS_END_OF_FILE 0xC0000011 for an
    // EOF-on-read completion).
    u32 ntstatus;

    u8 _pad[4];
};

struct IocpPort
{
    /// MUST be the first member — `KObject*` ↔ `IocpPort*` cast
    /// shape for `HandleTable` round-trips. Empty when the port
    /// is exercised through the legacy `IocpInit` path (boot
    /// self-test); populated via `IocpCreate` for handle-table
    /// callers.
    KObject base;

    /// Producer / consumer serialisation. Every ring mutation
    /// (post, pop, close) acquires this mutex; the condvar pairs
    /// with it for blocking-wait — drops the mutex, parks on
    /// `not_empty`, re-acquires on wake. Zero-init is the empty
    /// state; no explicit init needed.
    sched::Mutex inner;
    sched::Condvar not_empty;

    // Ring storage. The default ring is the inline `slots` array
    // (kCapacity packets); `IocpCreateWithCapacity` can give a port a
    // larger heap-allocated ring (`ext_slots`, owned, freed by the
    // KObject destroy callback) of up to kMaxCapacity packets. A full
    // ring refuses the post (`IocpPost` -> Full) and counts it in
    // `full_rejects`; the Win32 layer surfaces that as
    // STATUS_INSUFFICIENT_RESOURCES instead of a generic failure.
    static constexpr u32 kCapacity = 32;
    static constexpr u32 kMaxCapacity = 4096;
    IocpCompletion slots[kCapacity];
    IocpCompletion* ext_slots; // nullptr unless capacity > kCapacity
    u32 capacity;              // effective ring size; 0 (zero-init) == kCapacity
    u64 full_rejects;          // posts refused because the ring was full
    u32 head;                  // Next post slot.
    u32 tail;                  // Next pop slot.
    u32 count;                 // 0..kCapacity.
    u32 association_count;     // # of file handles associated, for diag.
    /// True after `IocpClose` ran. `IocpWait` wakes blocked
    /// consumers when this flips and returns `Closed` from then on.
    /// The current Win32 ABI keeps its legacy no-packet mapping;
    /// the object API does not conflate close with timeout.
    bool closed;
    u8 _pad[7];
};

/// Sentinel `timeout_ticks` argument for `IocpWait`: "block
/// indefinitely until a completion arrives or the port is
/// closed". Matches Win32 `INFINITE` for GetQueuedCompletionStatus.
inline constexpr u64 kIocpTimeoutInfinite = ~u64{0};

/// Result-bearing blocking dequeue. Only `Dequeued` commits a ring
/// mutation or writes the caller's completion output.
enum class IocpWaitResult : u8
{
    Dequeued,
    TimedOut,
    Closed,
    Cancelled,
    Failed,
};

/// Effective ring size of `port`: `capacity` when it is backed by
/// storage (inline up to kCapacity, `ext_slots` above), else kCapacity.
/// Never exceeds the storage actually present.
inline u32 IocpEffectiveCapacity(const IocpPort* port)
{
    const u32 cap = port->capacity;
    if (cap == 0 || cap > IocpPort::kMaxCapacity)
        return IocpPort::kCapacity;
    if (cap > IocpPort::kCapacity && port->ext_slots == nullptr)
        return IocpPort::kCapacity;
    return cap;
}

/// Ring-memory budget for heap-backed (extended) rings. Only rings above
/// IocpPort::kCapacity allocate a separate `ext_slots` array, so only those
/// are charged, by their packet count:
///   - globally, across every live port, at most kIocpGlobalRingBudget
///     packets (x sizeof(IocpCompletion) = 32 B -> 4 MiB);
///   - per process, the extended rings reachable from that process's handle
///     table plus the new one may not exceed kIocpProcessRingBudget packets
///     (512 KiB), checked by IocpCreateForProcess.
/// The default inline port is not charged: its size is fixed and the number
/// of ports a process can hold is bounded by its handle table.
inline constexpr u64 kIocpGlobalRingBudget = 131072;
inline constexpr u64 kIocpProcessRingBudget = 16384;

/// Packets of `capacity` that count against the ring budgets (0 for an
/// inline ring).
constexpr u32 IocpRingChargeFor(u32 capacity)
{
    return (capacity > IocpPort::kCapacity) ? capacity : 0u;
}

/// Global ledger of charged extended-ring packets. Not thread-safe on its
/// own: the kernel guards the instance in iocp.cpp with a leaf spinlock.
struct IocpRingLedger
{
    u64 charged;

    /// Charge `entries` if the total stays within `limit`. Zero always fits.
    constexpr bool TryCharge(u32 entries, u64 limit)
    {
        if (entries == 0)
            return true;
        if (charged > limit || entries > limit - charged)
            return false;
        charged += entries;
        return true;
    }

    constexpr void Uncharge(u32 entries) { charged = (entries > charged) ? 0 : charged - entries; }
};

/// Per-process admission: `existing` packets already charged to rings the
/// process holds, plus `requested`, must stay within `limit`.
constexpr bool IocpProcessRingAllowed(u64 existing, u32 requested, u64 limit)
{
    return requested == 0 || (existing <= limit && requested <= limit - existing);
}

/// Packets currently charged to the global ledger (diagnostics / tests).
u64 IocpRingChargedTotal();

/// Outcome of `IocpPost`: only Posted mutates the ring.
enum class IocpPostResult : u8
{
    Posted,
    Full,    // ring at capacity; `full_rejects` incremented
    Closed,  // port closed
    Invalid, // null port
};

/// Initialise the fixed ring and its scheduler synchronization fields.
/// A quiescent port may be re-used after `Close` by initializing it again.
void IocpInit(IocpPort* port);

/// Post a completion. Non-blocking; returns false if the queue
/// is full (caller decides whether to drop, retry, or surface
/// the failure to user mode as STATUS_TOO_MANY_OPENED_FILES /
/// similar). Memory-safe from any kernel context.
bool IocpTryPost(IocpPort* port, const IocpCompletion& c);

/// `IocpTryPost` with the refusal reason, so a caller can tell a full
/// queue (back-pressure: STATUS_INSUFFICIENT_RESOURCES) from a dead port.
IocpPostResult IocpPost(IocpPort* port, const IocpCompletion& c);

/// Drain one completion from the queue (FIFO). Returns false if
/// no completion is available. Non-blocking; pairs with
/// `IocpWait` for the blocking variant a `GetQueuedCompletionStatus`
/// thunk consumes.
bool IocpTryPop(IocpPort* port, IocpCompletion* out);

/// Non-blocking FIFO batch dequeue under a single mutex acquisition.
/// Drains up to `min(max_count, port->count)` completions into `out`
/// and returns the count actually dequeued (0 if `port` or `out` is
/// null, `max_count == 0`, the port is closed, or the ring is empty).
u32 IocpTryDequeueBatch(IocpPort* port, IocpCompletion* out, u32 max_count);

/// Block until a completion arrives, then drain one (FIFO).
/// `timeout_ticks`:
///   - `0`            — behaves exactly like `IocpTryPop` (probe
///                      and return).
///   - `kIocpTimeoutInfinite` — wait indefinitely.
///   - any other      — wait at most `timeout_ticks` scheduler
///                      timer ticks (one tick = 10 ms at 100 Hz).
/// Returns `Dequeued` iff a completion was popped into `*out`; every
/// other result leaves `*out` unchanged. Cooperative cancellation is
/// distinct from timeout/close and returns only after the companion
/// mutex has been reacquired and unlocked. The caller must keep the
/// port alive for the full call: this API also supports stack-local
/// ports initialized by `IocpInit`, so it cannot take a KObject pin.
IocpWaitResult IocpWait(IocpPort* port, IocpCompletion* out, u64 timeout_ticks);

/// Tear down a port — drains the queue, zeroes the association
/// count. Safe to call on an already-clean port. Does NOT free
/// the port's storage — use `IocpRelease` for the heap-allocated
/// path that came out of `IocpCreate`.
void IocpClose(IocpPort* port);

/// Allocate a fresh IocpPort on the kernel heap, wired up as a
/// `KObjectType::Iocp`. Returns the new object with refcount = 1;
/// the caller hands it to `HandleTableInsert` which takes that
/// reference. The destroy callback frees the storage on last
/// release. Returns `Err{ErrorCode::OutOfMemory}` on heap
/// exhaustion. Safe from any kernel context once kheap is online.
::duetos::core::Result<IocpPort*> IocpCreate();

/// `IocpCreate` with a configurable ring size. `capacity == 0` selects
/// the default (kCapacity, inline); values up to kMaxCapacity are
/// accepted (above kCapacity the ring is a separate kernel-heap array);
/// larger values fail with InvalidArgument. OutOfMemory on heap
/// exhaustion or when an extended ring would exceed kIocpGlobalRingBudget
/// (the charge is returned by the destroy callback).
::duetos::core::Result<IocpPort*> IocpCreateWithCapacity(u32 capacity);

/// Boot-time self-test. Posts a small batch of completions,
/// drains them, asserts FIFO order + no leaks. Panics on any
/// invariant violation.
void IocpSelfTest();

} // namespace duetos::ipc
