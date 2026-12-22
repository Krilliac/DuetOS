#pragma once

#include "util/types.h"

/*
 * DuetOS — Win32-handle file routing facade, v0.
 *
 * One layer between the Win32 file syscalls and the concrete FS
 * backends (ramfs + fat32). Owns:
 *
 *   - Mount-aware routing. Paths first consult the VFS mount
 *     registry through the caller's Process::root visibility policy;
 *     visible FAT32 / DuetFS mounts dispatch to their backend, and
 *     everything else lands on the per-process ramfs root. The legacy
 *     "/disk/<idx>/<rest>" parser remains as a compatibility fallback
 *     for early boot / fault-domain recovery before auto-mount records
 *     are restored.
 *
 *   - Handle allocation against `Process::win32_handles`. Every backing
 *     uses the same 0x100..0x10F low-tag band plus a non-wrapping row
 *     generation, so stale handles cannot alias a recycled slot.
 *
 *   - The unified Read / Seek / Fstat / Close ops that
 *     dispatch by `Win32FileHandle::kind`. The syscall layer
 *     wraps these with cap checks + CopyFromUser/CopyToUser; a
 *     boot self-test calls them directly with kernel-space
 *     buffers to verify the routing without paying the trap-
 *     frame tax.
 *
 * Context: kernel. Per-process state — caller hands in the
 * `Process*` so the same helpers work for the current trap's
 * process AND for self-tests that synthesise their own.
 */

namespace duetos::core
{
struct Process;
}

namespace duetos::fs::file_times
{
struct FileTimesKey;
struct FileTimes;
} // namespace duetos::fs::file_times

namespace duetos::ipc
{
struct PipeMark;
} // namespace duetos::ipc

namespace duetos::fs::routing
{

/// True when `path` targets a kernel-private RamVol file (currently
/// `/run/guard-allowed`) that userland processes must never open or
/// mutate directly through file syscalls. Normalises repeated slashes
/// and matches case-insensitively so spelling tricks cannot bypass it.
inline bool IsKernelPrivateRamVolPath(const char* path)
{
    if (path == nullptr)
    {
        return false;
    }
    auto lower = [](char c) -> char { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c; };
    auto match_comp = [&](const char*& p, const char* want) -> bool
    {
        while (*p == '/')
        {
            ++p;
        }
        const char* q = p;
        while (*want != '\0')
        {
            if (lower(*q) != *want)
            {
                return false;
            }
            ++q;
            ++want;
        }
        if (*q != '\0' && *q != '/')
        {
            return false;
        }
        p = q;
        return true;
    };
    const char* p = path;
    if (!match_comp(p, "run"))
    {
        return false;
    }
    return match_comp(p, "guard-allowed");
}

/// Resolve `path` and allocate a Win32FileHandle slot on `proc`.
/// Returns an opaque positive generation-tagged handle on success,
/// or u64(-1) on miss / out-of-handles / bad input.
/// Performs NO capability check — caller (syscall layer or self-
/// test) is responsible for that gate. `granted_access` (see
/// fs/win32_file_access.h) is stamped into the row before it is
/// published; every later transfer on the handle is checked against it.
/// `share_mode` (fs/win32_file_access.h, 0 = legacy: shares everything) is
/// stamped the same way; a FAT32 handle without FILE_SHARE_DELETE makes
/// DeleteFile / MoveFile of its file fail with a sharing violation.
u64 OpenForProcess(::duetos::core::Process* proc, const char* path, u32 granted_access, u32 share_mode = 0);

/// Read up to `len` bytes from the handle into the kernel-space
/// buffer `dst`. Serialized with cursor operations and close for
/// this process/slot; mutable row state is committed through a
/// generation check after backing I/O. Advances the cursor by the
/// number of bytes copied. Returns the byte count (0 at EOF) or
/// u64(-1) on bad handle / I/O failure.
u64 ReadForProcess(::duetos::core::Process* proc, u64 handle, void* dst, u64 len);

/// Transactional user-delivery variant for Win32 ReadFile. Regular-file
/// cursor state commits only after CopyToUser succeeds while the per-slot
/// operation guard is still held, so a failed delivery cannot rewind across
/// a concurrent read. Pipe reads pre-probe the destination but remain
/// destructive streams if an SMP unmap races the final copy. `len` is capped
/// at one 4 KiB staging chunk.
u64 ReadToUserForProcess(::duetos::core::Process* proc, u64 handle, void* user_dst, u64 len);

/// Positional ReadToUserForProcess (SYS_FILE_READ_AT): reads at `position`
/// instead of the cursor and never moves the cursor, so concurrent
/// positional transfers on one handle need no user-side seek lock. Still
/// serialized with the handle's other operations by the per-slot guard.
/// A position at or past EOF reads 0 bytes; pipes fail (u64(-1)).
u64 ReadToUserAtForProcess(::duetos::core::Process* proc, u64 handle, void* user_dst, u64 len, u64 position);

/// Write up to `len` bytes from the kernel-space buffer `src` to
/// the handle's backing store at the current cursor. Serialized
/// with cursor operations and close for this process/slot. Advances
/// the cursor by the bytes-written count. Returns bytes written
/// (0..len) or u64(-1) on bad handle / read-only backing / I/O
/// failure. Writable backends may grow past EOF. Performs
/// NO capability check — caller (syscall layer) is responsible.
u64 WriteForProcess(::duetos::core::Process* proc, u64 handle, const void* src, u64 len);

/// Syscall entry variant of `WriteForProcess`: enforces `kCapFsWrite`
/// dynamically (recording a sandbox denial when withheld) for every filesystem
/// backing, while allowing writes to already-held `Pipe` and `DevPts` stream
/// handles without `kCapFsWrite` so least-privilege children
/// (`CapSetUserLaunch`) can write to inherited pipes and pseudo-terminals.
/// `start` is PipeCallStart from before the copy-in of the program's bytes.
u64 WriteForProcessSyscall(::duetos::core::Process* proc, u64 handle, const void* src, u64 len,
                           const ::duetos::ipc::PipeMark& start);

/// Where the pipe behind `handle` stands now; an empty mark for any other
/// handle. A call on a pipe belongs to the named-pipe session in which the
/// program made it, so this comes before everything that can wait: the handle's
/// operation mutex, a user copy. The row is not held. Only an operation on the
/// same handle may use the mark: if that finds the row live, its generation says
/// that it was the same row, which holds its pipe, all the time.
::duetos::ipc::PipeMark PipeCallStart(::duetos::core::Process* proc, u64 handle);

/// Positional WriteForProcess (SYS_FILE_WRITE_AT): writes at `position`
/// (which may equal, but not exceed, the current live file size: no holes)
/// and never moves the cursor; may still grow the file past its end. Pipes
/// and a position past live EOF fail (u64(-1)). NO capability check, like
/// WriteForProcess.
u64 WriteAtForProcess(::duetos::core::Process* proc, u64 handle, const void* src, u64 len, u64 position);

/// Resolve `path` and create a new file with `init_len` bytes of
/// initial content (`init_bytes` may be nullptr iff init_len==0).
/// On success allocates a handle slot pointing at the freshly-
/// created file and returns its id; on failure returns u64(-1).
/// Create-new: an existing name fails and is left untouched (kernel32
/// CreateFile unlinks first for CREATE_ALWAYS / TRUNCATE_EXISTING).
/// Ramfs paths always fail (read-only). Fat32 paths route through
/// `Fat32CreateAtPath` then `Fat32LookupPath` to obtain the new
/// `DirEntry` snapshot. Performs NO capability check.
u64 CreateForProcess(::duetos::core::Process* proc, const char* path, const void* init_bytes, u64 init_len);

/// Move the cursor. `whence`: 0 = SET (offset is absolute),
/// 1 = CUR (offset is signed delta from current), 2 = END
/// (offset is signed delta from the live end-of-file). A result
/// past EOF is legal (SetFilePointerEx); a result below 0 or above
/// INT64_MAX fails and leaves the cursor unchanged. Returns the new
/// cursor value or u64(-1) on bad handle / bad whence / bad result.
u64 SeekForProcess(::duetos::core::Process* proc, u64 handle, i64 offset, u32 whence);

/// Write the current file size of the handle's backing object
/// to `*out_size`. Returns 0 on success, u64(-1) on bad handle.
u64 FstatForProcess(::duetos::core::Process* proc, u64 handle, u64* out_size);

/// Resize an open writable file handle. When `new_size < 0`, truncates
/// or extends to the handle's current cursor (Win32 SetEndOfFile); when
/// `new_size >= 0`, resizes to `static_cast<u64>(new_size)` (UCRT
/// _chsize/_chsize_s). Returns 0 on success, u64(-1) on failure.
u64 TruncateForProcess(::duetos::core::Process* proc, u64 handle, i64 new_size);

/// Resolve an open file handle to its timestamp-overlay identity
/// (fs/file_times.h) and its effective times: the overlay row when one
/// exists, else the backend's own write time (FAT32 dir entry), else 0
/// for backends that store none. Serialized with close for the slot.
/// Returns false for a bad handle, a pipe, or an unkeyable row.
/// Performs NO capability check.
/// `need_access` (fs/win32_file_access.h kWin32FileNeed*, or 0 for none)
/// is checked against the row's granted-access mask: SetFileTime passes
/// kWin32FileNeedSetTimes.
bool FileTimesForProcess(::duetos::core::Process* proc, u64 handle, file_times::FileTimesKey* key_out,
                         file_times::FileTimes* effective_out, u32 need_access);

/// Release the handle's slot. Idempotent — closing an already-
/// free slot is a no-op. It waits for an in-flight operation on the
/// same process/slot, atomically detaches the row, then releases the
/// backing without either row lock held. Always returns 0.
u64 CloseForProcess(::duetos::core::Process* proc, u64 handle);

/// SYS_PTY_IOCTL on a pseudo-terminal handle (kind DevPts, opened from
/// `/dev/ptmx` or `/dev/pts/<N>`). `arg` is a kernel buffer of `arg_len`
/// bytes holding the request's argument (see
/// drivers/tty/devpts_native.h DevPtsNativeIoctlArgSize). Serialized with
/// close for the slot. Returns 0 or a negative errno: -EBADF for a dead
/// handle, -ENOTTY for a handle that is not a pseudo-terminal or a request
/// the endpoint does not take, -EINVAL for a bad argument.
i64 DevPtsIoctlForProcess(::duetos::core::Process* proc, u64 handle, u32 request, void* arg, u64 arg_len);

/// What a handle is and, for a pipe, what it holds right now.
struct HandleStreamState
{
    enum class Kind : u8
    {
        File,
        Pipe,
        Terminal,
    };
    Kind kind;
    bool pipe_write_end;
    bool pipe_other_gone; // nobody is left on the other side of the pipe
    u32 pipe_available;
    u32 pipe_copied; // bytes of the ring put into `peek`; they stay in the ring
};

/// Fill `out` for a live handle. `peek` is a kernel buffer of `peek_cap` bytes
/// (null with 0) for the front of a pipe's ring; only the read end gets data.
/// Never waits, neither for data nor for a transfer in flight on the handle:
/// the DLLs ask this before their own transfer. The positional calls, SeekForProcess
/// and FstatForProcess answer for a pipe or terminal without waiting as well.
/// False for a dead handle.
[[nodiscard]] bool StreamStateForProcess(::duetos::core::Process* proc, u64 handle, u8* peek, u32 peek_cap,
                                         HandleStreamState* out);

/// DisconnectNamedPipe: only the handle that CreateNamedPipe made may do it.
[[nodiscard]] bool NamedPipeDisconnectForProcess(::duetos::core::Process* proc, u64 handle);

/// FlushFileBuffers on the write end of a pipe: waits, cancellably, until the
/// other side has read what is in the pipe now. 0 (also for any other handle),
/// `ipc::kPipeErrBrokenPipe` when the readers left some of it, or another
/// negative value for a dead handle or a killed caller.
[[nodiscard]] i64 PipeFlushForProcess(::duetos::core::Process* proc, u64 handle);

/// Duplicate one inheritable Win32 file handle into an unpublished child, or
/// into the running process itself (`child == parent`).
/// Parent row validation, snapshot, and pipe-end retain are atomic with
/// respect to CloseForProcess; child publication uses the generation-checked
/// reserve/publish protocol. Returns 0 on failure, otherwise the child handle.
u64 DuplicateForChild(::duetos::core::Process* parent, u64 parent_handle, ::duetos::core::Process* child);

/// Look up a path's metadata without opening a handle. Used by
/// NtQueryAttributesFile / NtQueryFullAttributesFile and the
/// Linux stat() family. Fills `out_size` (file size in bytes)
/// and `out_is_dir` (true when the entry is a directory). Mounted
/// backends are gated by the caller's namespace root before backend
/// dispatch. Returns false if the path doesn't exist or the volume
/// isn't mounted / visible. `out_read_only` (optional) is true for a
/// DuetFS regular file whose stored mode lacks owner-write (0200), the
/// one backend whose permission bits a Win32 FILE_ATTRIBUTE_READONLY can
/// mirror (owner decision 2026-12-13); false everywhere else.
bool StatPathForProcess(::duetos::core::Process* proc, const char* path, u64* out_size, bool* out_is_dir,
                        bool* out_read_only = nullptr);

/// Remove a file at `path`. v0 honours visible FAT32 and DuetFS
/// mounts; everything else returns false (ramfs is read-only,
/// tmpfs has its own shell-only surface). `proc->root` gates mount
/// visibility before a backend mutates storage. Returns true on
/// success. On a FAT32 file held by a Win32 handle opened without
/// FILE_SHARE_DELETE it fails and sets `*out_sharing_violation` (optional);
/// otherwise open handles keep the unlinked file until they close.
bool UnlinkForProcess(::duetos::core::Process* proc, const char* path, bool* out_sharing_violation = nullptr);

/// Rename a file from `src` to `dst`. Both paths must be visible
/// from `proc->root` and live on the same fat32 volume (cross-volume
/// rename returns false in v0 — needs a streaming copy).
/// Implementation is copy-then-delete: non-atomic with respect to
/// power loss. An existing
/// `dst` file is replaced. Returns true on
/// success. FAT32: a source (or replaced destination) held by a Win32 handle
/// without FILE_SHARE_DELETE fails with `*out_sharing_violation` set
/// (optional); open handles on the source follow the rename.
bool RenameForProcess(::duetos::core::Process* proc, const char* src, const char* dst,
                      bool* out_sharing_violation = nullptr);

/// Create a directory at `path`. Routes visible DuetFS, RamVol (/run, /tmp),
/// and FAT32 mounts. Returns true on success.
bool MkdirForProcess(::duetos::core::Process* proc, const char* path);

/// Remove an empty directory at `path`. Routes visible RamVol (/run, /tmp),
/// FAT32, and DuetFS mounts. Returns true on success.
bool RmdirForProcess(::duetos::core::Process* proc, const char* path);

/// Truncate/extend a regular file at `path` to `new_size` bytes. Routes
/// visible RamVol (/run, /tmp) and FAT32 mounts. Returns true on success.
bool TruncateForProcess(::duetos::core::Process* proc, const char* path, u64 new_size);

/// Outcome of UpdateModeBitsForProcess.
enum class ModeUpdateStatus : u8
{
    Ok,           ///< stored
    NotFound,     ///< path does not exist (or is not visible)
    NotSupported, ///< the path's backend stores no mode (everything but DuetFS)
    Denied,       ///< read-only volume, or a canary / persistence wall
    Invalid,      ///< a mask names bits outside 0777, or the masks overlap
    IoError,      ///< the backend failed
};

/// Masked permission-bit update (SYS_FILE_SET_MODE): the stored mode of the
/// file at `path` becomes `(mode & ~clear_bits) | set_bits`. DuetFS only: it
/// applies the change in one locked read-modify-write (duetfs_update_mode_path),
/// following symlinks, and publishes IN_ATTRIB. Every other backend returns
/// NotSupported (NotFound when the path does not exist). Metadata only: the bits
/// are not enforced. Context: process, may sleep on the DuetFS metadata lock.
ModeUpdateStatus UpdateModeBitsForProcess(::duetos::core::Process* proc, const char* path, u32 clear_bits,
                                          u32 set_bits);

/// Create a symbolic link at `path` pointing at `target`. DuetFS-
/// only in v0 — other backends return false. The target is stored
/// verbatim; readlink hands the same bytes back. Path resolution
/// THROUGH the symlink is the caller's job.
bool SymlinkForProcess(::duetos::core::Process* proc, const char* path, const char* target);

/// Create a hard link at `new_path` to the inode at
/// `existing_path`. Both paths must live on the same DuetFS
/// volume; cross-volume / non-DuetFS calls return false. v3
/// caveat: the new dirent shares the target's existing name —
/// `new_path`'s last component must equal the target's name.
bool LinkForProcess(::duetos::core::Process* proc, const char* existing_path, const char* new_path);

/// Read a symlink's target into `dst` (NUL-terminated; truncated
/// to `dst_max - 1` if longer). Returns the byte count copied
/// (excluding NUL) on success, u64(-1) on bad path / not-a-symlink
/// / non-DuetFS. The DuetFS implementation caps targets at
/// kSymlinkTargetMax (1024).
u64 ReadlinkForProcess(::duetos::core::Process* proc, const char* path, char* dst, u64 dst_max);

/// Boot self-test. Routes /disk/0/HELLO.TXT (the FAT32 image
/// builder seeds this file with known content) through
/// OpenForProcess + ReadForProcess + CloseForProcess, verifies
/// the bytes match, and panics on mismatch. Skipped silently
/// when no fat32 volume is registered (e.g. a kernel image that
/// boots without a disk).
void SelfTest();

/// End-to-end fd-layer self-test for the RamVol (/run) backing:
/// create -> OpenForProcess -> WriteForProcess -> reopen ->
/// ReadForProcess round-trip -> Fstat size -> Close -> unlink.
/// Pure RAM (no disk / no hypervisor gate) so it runs under QEMU
/// in every config. Emits one `[fs/route-ramvol-selftest]
/// PASS|FAIL` line; never panics (a FAIL is surfaced via the
/// boot-log analyzer instead of halting the box).
void RamVolFdSelfTest();

/// End-to-end fd-layer self-test for NTFS (/mnt/ntfs-selftest foreign RO
/// and /mnt/ntfs-rw-selftest DuetOS-owned RW): verifies foreign write refusal
/// through the routing layer plus owned create/write/read/truncate/rename/
/// mkdir/rmdir/unlink/stat round-trips. Emits `[fs/route-ntfs-selftest] PASS`.
void NtfsFdSelfTest();

} // namespace duetos::fs::routing
