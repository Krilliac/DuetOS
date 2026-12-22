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
 *   - A named pipe also has a listener hold (`PipeListen`), owned by the name
 *     registry. It keeps the slot but is no reader and no writer. Until the
 *     first client connects, the server's end behaves as if the other side
 *     were there; after the client has gone it sees end of file or a broken
 *     pipe, until `PipeDisconnect`.
 *   - A named pipe has one client at a time. `PipeConnect` gives the client a
 *     token for its session instead of the bare slot number. `PipeDisconnect`
 *     ends the session: the references move to `stale_refs`, which keep the
 *     slot but are no reader and no writer, and every call with the old token
 *     sees end of file or a broken pipe. So a client that keeps its handle can
 *     neither wait for ever nor touch the next session. The same holds for a
 *     call that is in progress on the server's end, which has no token: it
 *     belongs to the session in which it started (`PipePin::start`). A caller
 *     that may wait before it gets here, for a lock of its own or for a user
 *     copy, takes a `PipeMark` first and passes it on.
 *
 * Wakeups:
 *   Every transfer wakes one waiter per direction whose predicate the ring now
 *   satisfies: one reader while bytes remain, one writer while space remains.
 *   That cascade is what lets N parked readers (or writers) all drain a single
 *   larger write (or read); a bare wake-one stranded all but the first.
 *   A peek, and a tee on its source, take nothing: they hand their wake to the
 *   next reader and publish no epoch.
 *
 * Non-blocking I/O:
 *   `PipeTry*` decide "would block" under `g_pipe_lock` at the point the
 *   blocking twin would park and return `kPipeErrWouldBlock` there. O_NONBLOCK
 *   callers must use them; `PipeReadReady`/`PipeWriteReady` followed by a
 *   blocking call is a TOCTOU (a competitor can drain or fill the ring in the
 *   gap and park the caller).
 */

#include "util/types.h"

namespace duetos::ipc
{

inline constexpr u32 kPipeBufBytes = 4096;
inline constexpr u32 kPipePoolCap = 256;
// The token of a named-pipe client: this bit | session << 8 | slot. Every call
// below that takes an `idx` takes a slot number or such a token.
inline constexpr u32 kPipeClientBit = 0x80000000u;
inline constexpr u32 kPipeSessionMax = 0x7FFFFFu;
static_assert((kPipeClientBit | (kPipeSessionMax * kPipePoolCap) | (kPipePoolCap - 1)) == ~0U);

/// The pool slot behind a slot number or a client token.
constexpr u32 PipeSlotOf(u32 idx)
{
    return (idx & kPipeClientBit) != 0 ? idx % kPipePoolCap : idx;
}
// Ceilings per process and per spawn tree (resource domain), so that neither a
// program nor a program with its children can use up the slots, which also back
// the loopback stream sockets (two per connection). The ring of a live pipe is
// heap memory: at most 256 KiB for one tree.
inline constexpr u32 kPipePoolPerOwnerCap = 32;
inline constexpr u32 kPipePoolPerDomainCap = 64;
inline constexpr u32 kPipePoolKernelReserve = 8;
static_assert(kPipePoolPerOwnerCap <= kPipePoolPerDomainCap &&
              kPipePoolPerDomainCap * 2 <= kPipePoolCap - kPipePoolKernelReserve);

// Canonical negative error codes returned by pipe pool I/O operations.
// These match the POSIX/Linux negative-errno encoding consumed directly
// by Linux syscalls and translated by kernel VFS / Win32 / socket callers.
inline constexpr i64 kPipeErrInterrupted = -4; // -EINTR (cancellable wait interrupted)
inline constexpr i64 kPipeErrWouldBlock = -11; // -EAGAIN (PipeTry*: would park; PipeReadKernelTimeout: timed out)
inline constexpr i64 kPipeErrFault = -14;      // -EFAULT (user copy fault)
inline constexpr i64 kPipeErrInvalid = -22;    // -EINVAL (e.g. splice/tee self-pipe)
inline constexpr i64 kPipeErrBrokenPipe = -32; // -EPIPE (every reader closed)

/// Who a pipe is charged to: the process and its resource domain (spawn tree).
/// process == 0 is the kernel; domain_generation == 0 means no domain.
struct PipeOwner
{
    u64 process = 0;
    u32 domain_slot = 0;
    u64 domain_generation = 0;
};

/// Claim a fresh pipe pool slot. Initialises both refcounts to 1 (one for
/// the read end, one for the write end) so callers can hand each end off
/// without further refcount bumps. Returns the pool index (>= 0) on success,
/// -1 on pool exhaustion, a full process or spawn-tree quota, or OOM.
///
/// In kernel builds, `PipeAlloc()` charges `CurrentProcess()` and its resource
/// domain (nobody for kernel tasks, which may use the reserved slots);
/// `PipeAllocForOwner` names the owner.
i32 PipeAlloc();
i32 PipeAllocForOwner(const PipeOwner& owner);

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

/// Where a pipe stands: how often its server has disconnected, and how many
/// bytes will have been read in all once the ring's present ones are.
struct PipeMark
{
    u64 drops = 0;
    u64 end = 0;
};

/// The mark of this moment; an empty one for an index that names no pipe.
PipeMark PipeMarkNow(u32 idx);

/// The same calls for a caller that had to wait before it came here: they belong
/// to the session at `since`. If the server has disconnected after that, the
/// read returns 0 and the write `kPipeErrBrokenPipe`. The mark must be of this
/// same pipe: the caller proves that the pipe was not freed in between.
i64 PipeReadKernel(u32 idx, u8* dst, u64 len, const PipeMark& since);
i64 PipeWriteKernel(u32 idx, const u8* src, u64 len, const PipeMark& since);

/// Non-blocking twins of the four calls at the top. Identical results, except that
/// where the blocking call would park (read: ring empty with writers left;
/// write: ring full with readers left) they return `kPipeErrWouldBlock`. EOF
/// (0) and broken pipe (`kPipeErrBrokenPipe`) still win over would-block.
i64 PipeTryRead(u32 idx, u64 user_dst, u64 len);
i64 PipeTryWrite(u32 idx, u64 user_src, u64 len);
i64 PipeTryReadKernel(u32 idx, u8* dst, u64 len);
i64 PipeTryWriteKernel(u32 idx, const u8* src, u64 len);

/// PipeReadKernel that waits at most about `ticks` scheduler ticks for the
/// first byte and returns `kPipeErrWouldBlock` when none came. For a reader
/// that has something else to check now and then. Data, EOF and cancellation
/// end the wait at once.
i64 PipeReadKernelTimeout(u32 idx, u8* dst, u64 len, u64 ticks);

/// Copy bytes to a kernel pointer without consuming them, starting `skip`
/// bytes past the ring head (MSG_PEEK on a loopback stream socket). With no
/// byte past `skip` it returns 0 at EOF and `kPipeErrWouldBlock` otherwise.
i64 PipeTryPeekKernel(u32 idx, u64 skip, u8* dst, u64 len);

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

/// Named pipes. `PipeListen` turns the client-side reference that PipeAlloc made
/// into the listener hold; `PipeUnlisten` gives the hold back. `PipeConnect`
/// starts a session with one reference for the client, held by the token in
/// `*client_idx`; it is Busy from then until `PipeDisconnect`, also when the
/// client has gone, because the ring still belongs to it. `PipeDisconnect` ends
/// the session, throws away what is in the ring and waits for a client again.
/// Calls that are in progress on either end finish with end of file or
/// `kPipeErrBrokenPipe`; those that start later belong to the next session.
/// These calls are the server's and take the slot number, no client token.
enum class PipeConnectResult : u8
{
    Connected,
    Busy,
    NoServer,
};
void PipeListen(u32 idx, bool server_is_writer);
void PipeUnlisten(u32 idx);
[[nodiscard]] PipeConnectResult PipeConnect(u32 idx, u32* client_idx);
[[nodiscard]] bool PipeHasClient(u32 idx);
void PipeDisconnect(u32 idx);

/// Wait until everything that is in the ring now has been read. Returns 0,
/// `kPipeErrBrokenPipe` when the readers left some of it, a disconnect threw
/// some of it away or the client's session has ended, or `kPipeErrInterrupted`.
/// A named pipe without a client yet waits for one. With `since`, a disconnect
/// after that mark counts too, for the bytes that were in the ring at the mark.
i64 PipeFlush(u32 idx);
i64 PipeFlush(u32 idx, const PipeMark& since);

/// What one end of a pipe sees at this moment.
struct PipeEndState
{
    u32 available;   // bytes in the ring
    u32 copied;      // bytes put into the caller's buffer
    bool other_gone; // no writer (seen from the read end) or no reader is left
};

/// Look at a pipe without taking anything out: up to `cap` bytes from the front
/// of the ring go to the kernel buffer `dst` (null with cap 0). Never waits.
[[nodiscard]] bool PipePeek(u32 idx, bool write_end, u8* dst, u32 cap, PipeEndState* out);

/// Non-blocking readiness probes: an advisory snapshot for poll/select/epoll.
/// Never gate a blocking transfer on them; use the `PipeTry*` calls instead.
///   PipeReadReady: true iff the slot is live and either has buffered bytes
///                  or every writer has closed (read returns EOF without blocking).
///   PipeWriteReady: true iff the slot is live and either has free ring space
///                   or every reader has closed (write fails immediately with EPIPE).
bool PipeReadReady(u32 idx);
bool PipeWriteReady(u32 idx);

/// Change tokens for edge-triggered polling. `*readable` differs from an
/// earlier sample if since then bytes arrived, a read left bytes behind or the
/// last writer closed; `*writable` if a transfer left free space or the last
/// reader closed. Both change when a named pipe's server disconnects or goes
/// away. Looking at the bytes (a peek, or the source of a tee) changes neither.
/// 0 for an invalid index.
void PipePollTokens(u32 idx, u64* readable, u64* writable);

/// True once every write end is closed (a read returns EOF after the queued
/// bytes), for a named-pipe client whose session has ended, and for a slot
/// that is not live. False on a named pipe that no client has opened yet.
bool PipeWritersGone(u32 idx);

/// Bytes queued in the ring now (FIONREAD); 0 for a slot that is not live.
/// An advisory snapshot like the probes above.
u64 PipeBytesReady(u32 idx);

/// Pipe-to-pipe byte movement inside kernel ring buffers (no user copy).
///   PipeSpliceFromPipe: single-iteration consume (moves <= min(len, src_avail, dst_free)).
///   PipeTeeFromPipe:    single-iteration peek (copies without advancing src tail/count).
/// Blocks on `src` while it is empty and writers remain, and on `dst` while it
/// is full and readers remain; returns 0 on src EOF, `kPipeErrBrokenPipe` if
/// `dst` has no readers, `kPipeErrInvalid` if `dst_idx == src_idx`, or
/// `kPipeErrInterrupted` if cancelled while waiting. The `PipeTry*` twins
/// return `kPipeErrWouldBlock` where these would park.
i64 PipeSpliceFromPipe(u32 dst_idx, u32 src_idx, u64 len);
i64 PipeTeeFromPipe(u32 dst_idx, u32 src_idx, u64 len);
i64 PipeTrySpliceFromPipe(u32 dst_idx, u32 src_idx, u64 len);
i64 PipeTryTeeFromPipe(u32 dst_idx, u32 src_idx, u64 len);

#if defined(DUETOS_HOST_TEST)
/// Host-test helpers for resetting global pool state and exercising
/// cancellation, fault injection, and leak checks without exposing internals.
void PipePoolHostReset();
void PipePoolHostCancelWaiters();
void PipePoolHostClearCancel();
void PipePoolHostSetUserCopyFault(bool fail_from_user, bool fail_to_user);
/// Called once per user write, before its bytes are copied in; null for none.
void PipePoolHostSetUserCopyHook(void (*hook)());
void PipePoolHostSetAllocFail(bool fail_alloc);
u32 PipePoolHostLiveCount();
/// Tasks currently parked on slot `idx`'s read (readers == true) or write queue.
u32 PipePoolHostWaiterCount(u32 idx, bool readers);
u32 PipePoolHostFlushWaiterCount(u32 idx);
/// The next wake of one reader of slot `idx` reaches nobody, as if it had gone
/// to a task that takes nothing out of the ring.
void PipePoolHostLoseNextReadWake(u32 idx);
/// Pretend that `session` clients have been here, to reach the counter's end.
void PipePoolHostSetSession(u32 idx, u32 session);
#endif

} // namespace duetos::ipc
