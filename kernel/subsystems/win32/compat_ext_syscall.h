#pragma once

#include "arch/x86_64/traps.h"
#include "util/types.h"

/*
 * DuetOS -- SYS_WIN32_EXT_OP (240): versioned Win32 compatibility ops.
 *
 * One register-multiplexed syscall carrying the small kernel queries and
 * mutations the Win32 DLLs (PE32 and PE32+) need but no earlier syscall
 * expresses. Shape (both ABIs; the i386 `int $0x80` remap moves
 * ebx/ecx/edx/esi/edi/ebp -> rdi/rsi/rdx/r10/r8/r9, zero-extended):
 *
 *   rdi = op (kWin32Ext* below; stable -- a published value never changes
 *         meaning, new behaviour gets a new op)
 *   rsi, rdx, r10, r8 = op-specific (documented per op)
 *   rax = op-specific result; every op fails closed with u64(-1) (or 0
 *         where the op documents 0 as its failure value) on a bad
 *         argument, a faulting user pointer, or a denied capability.
 *
 * Every user pointer is validated by mm::CopyFromUser / CopyToUser; no
 * op dereferences user memory directly. Every op that holds a lock
 * performs its user copy after dropping it.
 *
 * Authorization is per op (IDL mode "dynamic", owner this file):
 *   - file ops act only on the caller's own file handles; SetTimes also
 *     requires kCapFsWrite. RemoveDirectory takes a path and requires it, or
 *     a write grant that covers the path, as SYS_FILE_UNLINK does.
 *   - window ops answer for the caller's own windows; a foreign window
 *     is answered only when the caller holds kCapDebug or the owning
 *     process shares the caller's ResourceDomain (spawn tree). Anything
 *     else reads as "no such window".
 *   - thread-timer / thread-alive ops are scoped to the caller's process.
 *   - SignalAndWait acts only on the caller's own kobject handles with
 *     the same per-handle rights as SetEvent / ReleaseMutex /
 *     ReleaseSemaphore and WaitForSingleObject.
 */

namespace duetos::subsystems::win32
{

/// rsi = file handle, rdx = i64* in/out (in: signed distance, out: new
/// absolute position), r10 = whence (0 begin / 1 current / 2 end).
/// rax = 0 or u64(-1). Full 64-bit offsets from both ABIs: the
/// distance travels through memory, not a zero-extended register.
inline constexpr u64 kWin32ExtFileSeek64 = 1;
/// rsi = file handle, rdx = u64[3] out {creation, last_access,
/// last_write} FILETIMEs. rax = 0 or u64(-1).
inline constexpr u64 kWin32ExtFileGetTimes = 2;
/// rsi = file handle, rdx = u64[3] in (0 or ~0 = leave unchanged).
/// Requires kCapFsWrite. rax = 0 or u64(-1).
inline constexpr u64 kWin32ExtFileSetTimes = 3;
/// rsi = HWND, rdx = u64[2] out {owner pid, owner tid}.
/// rax = 0 or u64(-1) (dead / unknown / not visible to the caller).
inline constexpr u64 kWin32ExtWinOwner = 4;
/// rsi = HWND, rdx = char* out, r10 = byte capacity (>= 1).
/// Copies the kernel-held title, NUL-terminated and truncated to fit.
/// rax = full title length (excl. NUL) or u64(-1).
inline constexpr u64 kWin32ExtWinGetText = 5;
/// rsi = requested id (0 = allocate), rdx = interval ms (> 0).
/// Thread timer for the calling task (SetTimer(NULL, ...)).
/// rax = timer id or 0.
inline constexpr u64 kWin32ExtThreadTimerSet = 6;
/// rsi = timer id. rax = 1 killed / 0 unknown.
inline constexpr u64 kWin32ExtThreadTimerKill = 7;
/// rsi = layout selector (kWin32ExtKbdLayoutActive or a KeyboardLayout
/// id), rdx = Win32ExtKbdLayout* out, r10 = byte capacity (must be >=
/// sizeof(Win32ExtKbdLayout)). rax = layout id or u64(-1).
inline constexpr u64 kWin32ExtKbdLayout = 8;
/// rsi = tid. rax = 1 when a live task with that tid belongs to the
/// CALLER'S process, else 0. Ungated: it reveals nothing about other
/// processes.
inline constexpr u64 kWin32ExtThreadAlive = 9;
/// rsi = handle to signal (mutex / event / semaphore), rdx = handle
/// to wait on (mutex / event / semaphore), r10 = timeout ms
/// (0xFFFFFFFF = INFINITE). Both handles are validated before
/// anything is signalled. A manual-reset event wait snapshots the
/// event's set epoch BEFORE signalling, so a pulse that lands between
/// the signal and the block still releases the waiter.
/// rax = 0 (WAIT_OBJECT_0), 0x80 (WAIT_ABANDONED), 0x102
/// (WAIT_TIMEOUT), 0x12A (signal failed: not owner / too many posts;
/// nothing waited), or u64(-1).
inline constexpr u64 kWin32ExtSignalAndWait = 10;
/// rsi = ring capacity in packets (0 = default 32, max 4096). Creates an
/// I/O completion port (same kCapSpawnThread gate as SYS_IOCP_CREATE).
/// rax = IOCP handle or u64(-1).
inline constexpr u64 kWin32ExtIocpCreateEx = 11;
/// rsi = IOCP handle, rdx = bytes transferred, r10 = completion key,
/// r8 = OVERLAPPED* (opaque). PostQueuedCompletionStatus with a distinct
/// full-queue result. rax = 0 posted, 0xC000009A
/// (STATUS_INSUFFICIENT_RESOURCES) ring full, u64(-1) bad/closed handle.
inline constexpr u64 kWin32ExtIocpPostEx = 12;
/// rsi = file handle (caller's own, live), rdx = IOCP handle (0 =
/// unbind), r10 = completion key. CreateIoCompletionPort(hFile, ...).
/// rax = 0, 0xC000009A association table full, u64(-1) bad handle.
inline constexpr u64 kWin32ExtFileIocpAssociate = 13;
/// rsi = file handle, rdx = OVERLAPPED* (opaque), r10 = bytes
/// transferred, r8 = NTSTATUS (low 32 bits). Queues the completion packet
/// of an overlapped transfer that finished on the handle.
/// rax = 0 posted, 1 handle not associated (or its port closed),
/// 0xC000009A ring full, u64(-1) dead / foreign file handle.
inline constexpr u64 kWin32ExtFileIocpComplete = 14;
/// rsi = file handle, rdx = u32[4] out {FILE_TYPE_* (1 disk, 2 terminal, 3
/// pipe), kWin32ExtPipe* flags, bytes in the pipe, bytes copied}, r10 = buffer
/// or 0, r8 = its size. Copies the front of a pipe's data to a read end and
/// leaves it in the pipe. Never waits, also not for a transfer in flight. rax = 0 or u64(-1).
inline constexpr u64 kWin32ExtPipeState = 15;
inline constexpr u32 kWin32ExtPipeWriteEnd = 1;  // the handle is the write end
inline constexpr u32 kWin32ExtPipeOtherGone = 2; // nobody is on the other side
/// rsi = server handle of a named pipe. Ends the client's session, drops unread
/// data and waits for a new client again. rax = 0 or u64(-1).
inline constexpr u64 kWin32ExtNamedPipeDisconnect = 16;
/// rsi = pipe name without the "\\.\pipe\" part, rdx = its length. rax = 0 when a
/// client can connect, 1 when the server is busy with another client, u64(-1)
/// when nobody has the name open. This does not count as a client.
inline constexpr u64 kWin32ExtNamedPipeListed = 17;
/// rsi = file handle. On the write end of a pipe this waits, until the other
/// side has read all that is in the pipe now. rax = 0 (also for a handle with
/// nothing to wait for), 1 when the readers left some of it, u64(-1) for a dead
/// handle.
inline constexpr u64 kWin32ExtPipeFlush = 18;
/// rsi = user path, rdx = path length (excluding NUL). RemoveDirectory: an
/// empty directory only. Needs kCapFsWrite or a write grant (checked and
/// recorded by the operation; SYS_WIN32_EXT_OP has no central gate). rax = 0
/// removed, 0xC0000022 neither of them, u64(-1) anything else.
inline constexpr u64 kWin32ExtRemoveDirectory = 19;
/// (Op 20 was never published: op 15 tells a stream from a file.)
/// rsi = file handle (caller's own, live). A second handle of the caller to
/// the same file: same access and share mode, its own file position, which
/// starts where the source's is. It takes a row of the caller's file table
/// and outlives the source.
/// rax = the new handle, u64(-1) dead / foreign handle or table full.
inline constexpr u64 kWin32ExtFileDuplicate = 21;
/// rsi = thread handle of the caller: a local one (SYS_THREAD_CREATE) or one
/// to a thread of another process that the caller was given or opened. Works
/// until the handle is closed, also after the thread has ended.
/// rax = the thread's id (what GetCurrentThreadId returns in it) or 0.
inline constexpr u64 kWin32ExtThreadIdOfHandle = 22;

inline constexpr u64 kWin32ExtKbdLayoutActive = 0xFFFFFFFFu;

/// Out record for kWin32ExtKbdLayout. Same layout on i386 and x86_64
/// (only u32 / u8 members).
struct Win32ExtKbdLayout
{
    u32 layout_id; // drivers::input::KeyboardLayout value
    u32 klid;      // Win32 keyboard layout id (low word = LANGID)
    u8 lower[128]; // PS/2 set-1 scancode -> ASCII, unshifted
    u8 upper[128]; // PS/2 set-1 scancode -> ASCII, shifted
};
static_assert(sizeof(Win32ExtKbdLayout) == 264, "Win32ExtKbdLayout ABI size");

/// SYS_WIN32_EXT_OP entry point. [syscall context, current process]
void DoWin32ExtOp(arch::TrapFrame* frame);

} // namespace duetos::subsystems::win32
