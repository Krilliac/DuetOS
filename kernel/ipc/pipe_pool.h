#pragma once

/*
 * DuetOS — kernel-owned pipe pool (IPC).
 *
 * Shared fixed-capacity byte-stream ring pool backing:
 *   - Linux pipe(2) / pipe2(2) / splice(2) / tee(2) / vmsplice(2)
 *   - Win32 CreatePipe / CreateNamedPipe / CreateFile(\\.\pipe\...)
 *   - Kernel VFS file-route pipe handles (kernel/fs/file_route.cpp)
 *   - Kernel named-pipe registry (kernel/ipc/named_pipes.cpp)
 *   - Kernel loopback stream sockets (kernel/net/socket.cpp)
 *
 * Subsystem isolation (Rules 5 & 6):
 *   Win32 and Linux ABI front-ends translate their handle / fd shapes into
 *   pool slot indices and call this kernel-owned surface. Neither subsystem
 *   reaches into the other.
 *
 * Locking:
 *   Owned lock: `g_pipe_lock` (IRQ-save `sync::SpinLock`, lockdep class
 *   `sync::kLockClassPipePool`).
 *   Canonical lock order:
 *     - `ipc/named_pipes.cpp::g_table_lock` -> `kLockClassPipePool`
 *       (`NamedPipeConnectClient` retains an opposite end while holding
 *       the registry lock).
 *     - `kLockClassPipePool` -> `kLockClassSched` (`WaitQueueWake*` runs
 *       while `g_pipe_lock` is held).
 *   Never held across heap allocation/free (`KMalloc`/`KFree`), user copies
 *   (`CopyToUser`/`CopyFromUser`), or blocking waits.
 *
 * Refcounting & pinning:
 *   - `PipeAlloc` initialises `read_refs = 1` and `write_refs = 1`.
 *   - Each active blocking or copy operation holds an internal `PipePin`
 *     so pool teardown is deferred until all in-flight operations unwind.
 *   - Dropping `read_refs` to 0 publishes `write_sequence` and wakes all
 *     blocked writers (broken pipe -> `kPipeErrBrokenPipe`).
 *   - Dropping `write_refs` to 0 publishes `read_sequence` and wakes all
 *     blocked readers (EOF -> 0).
 *   - When `read_refs == 0 && write_refs == 0 && pins == 0`, the ring buffer
 *     is freed outside the lock and the slot returns to the pool.
 */

#include "util/types.h"

namespace duetos::ipc
{

inline constexpr u32 kPipeBufBytes = 4096;
inline constexpr u32 kPipePoolCap = 16;
// Per-process ceiling and kernel reserve so no single untrusted process can
// exhaust all 16 pipe-pool slots (which also back loopback stream sockets).
inline constexpr u32 kPipePoolPerOwnerCap = 8;
inline constexpr u32 kPipePoolKernelReserve = 2;

// Canonical negative error codes returned by pipe pool I/O operations.
// These match the POSIX/Linux negative-errno encoding consumed directly
// by Linux syscalls and translated by kernel VFS / Win32 / socket callers.
inline constexpr i64 kPipeErrInterrupted = -4; // -EINTR (cancellable wait interrupted)
inline constexpr i64 kPipeErrFault = -14;      // -EFAULT (user copy fault)
inline constexpr i64 kPipeErrInvalid = -22;    // -EINVAL (e.g. splice/tee self-pipe)
inline constexpr i64 kPipeErrBrokenPipe = -32; // -EPIPE (every reader closed)

/// Claim a fresh pipe pool slot. Initialises both refcounts to 1 (one for
/// the read end, one for the write end) so callers can hand each end off
/// without further refcount bumps. Returns the pool index (>= 0) on success,
/// -1 on pool exhaustion, per-owner quota exhaustion, or OOM.
///
/// In kernel builds, `PipeAlloc()` attributes the slot to `CurrentProcess()`
/// (0 for kernel tasks); `PipeAllocForOwner(owner_id)` allows explicit owner
/// attribution (owner_id == 0 is kernel/unscoped and may use reserved slots).
i32 PipeAlloc();
i32 PipeAllocForOwner(u64 owner_id);

/// User-buffer read / write. Pin live pool entries across cancellable waits
/// and user copies; pool teardown is deferred until pins drain.
/// Returns bytes transferred (> 0), 0 on EOF / zero-length / invalid slot,
/// or a negative `kPipeErr*` code.
i64 PipeRead(u32 idx, u64 user_dst, u64 len);
i64 PipeWrite(u32 idx, u64 user_src, u64 len);

/// Kernel-buffer variants of PipeRead / PipeWrite: copy to/from a kernel
/// pointer directly instead of CopyToUser / CopyFromUser. Used by kernel VFS
/// file routing and loopback stream sockets. Same blocking, cancellation,
/// EOF, and broken-pipe semantics as the user-pointer variants.
i64 PipeReadKernel(u32 idx, u8* dst, u64 len);
i64 PipeWriteKernel(u32 idx, const u8* src, u64 len);

/// Release one read-end or write-end reference. Wakes opposite-end waiters
/// when an end count reaches 0, and frees the ring + slot once both end
/// counts and all in-flight pins drop to 0.
void PipeReleaseRead(u32 idx);
void PipeReleaseWrite(u32 idx);

/// Atomically retain an additional read-end or write-end reference on a live,
/// non-closing pipe slot. Returns false if the slot is out of range, free,
/// closing, or refcount-saturated.
[[nodiscard]] bool PipeRetainRead(u32 idx);
[[nodiscard]] bool PipeRetainWrite(u32 idx);

/// Non-blocking readiness probes.
///   PipeReadReady: true iff the slot is live and either has buffered bytes
///                  or every writer has closed (read returns EOF without blocking).
///   PipeWriteReady: true iff the slot is live and either has free ring space
///                   or every reader has closed (write fails immediately with EPIPE).
bool PipeReadReady(u32 idx);
bool PipeWriteReady(u32 idx);

/// Pipe-to-pipe byte movement inside kernel ring buffers (no user copy).
///   PipeSpliceFromPipe: single-iteration consume (moves <= min(len, src_avail, dst_free)).
///   PipeTeeFromPipe:    single-iteration peek (copies without advancing src tail/count).
/// Blocks on `src` if empty while writers remain; returns 0 on src EOF,
/// `kPipeErrBrokenPipe` if `dst` has no readers, `kPipeErrInvalid` if
/// `dst_idx == src_idx`, or `kPipeErrInterrupted` if cancelled while waiting.
i64 PipeSpliceFromPipe(u32 dst_idx, u32 src_idx, u64 len);
i64 PipeTeeFromPipe(u32 dst_idx, u32 src_idx, u64 len);

#if defined(DUETOS_HOST_TEST)
/// Host-test helpers for resetting global pool state and exercising
/// cancellation, fault injection, and leak checks without exposing internals.
void PipePoolHostReset();
void PipePoolHostCancelWaiters();
void PipePoolHostClearCancel();
void PipePoolHostSetUserCopyFault(bool fail_from_user, bool fail_to_user);
void PipePoolHostSetAllocFail(bool fail_alloc);
u32 PipePoolHostLiveCount();
#endif

} // namespace duetos::ipc
