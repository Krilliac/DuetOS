#pragma once

/*
 * DuetOS — kernel-owned directory snapshot service.
 *
 * Extracted from Win32 `dir_syscall.cpp` so both the Win32 directory
 * syscalls (`SYS_DIR_OPEN` / `NEXT` / `REWIND` / `CLOSE`) and the Linux
 * `open(..., O_DIRECTORY)` dirfd path share one neutral kernel VFS
 * helper without cross-subsystem coupling (Rule 5).
 *
 * Snapshot semantics: directory entries are copied into `proc->win32_dirs[slot]`
 * at open time and remain stable across the lifetime of the slot.
 */

#include "fs/dir_snapshot_core.h"
#include "util/types.h"

namespace duetos::core
{
struct Process;
}

namespace duetos::fs
{

struct VfsNode;

/// Snapshot every entry of the resolved directory `dir` (any VfsBackend)
/// into a KMalloc'd `fat32::DirEntry` array grown through
/// `DirSnapshotCollect`. Returns `kDirSnapshotOk` (caller owns
/// `out_entries`, freed via `DirSnapshotFreeEntries`), `kDirSnapshotFailed`
/// (not a directory, backend error, OOM), or `kDirSnapshotOverflow` (more
/// than `kDirSnapshotEntryMax` entries). Process context; takes no
/// snapshot-table lock. Also the hook backend self-tests drive.
i64 DirSnapshotCollectNode(const VfsNode& dir, fat32::DirEntry*& out_entries, u32& out_count);

/// Open a directory snapshot for `proc` at `path` ("/disk/<idx>/..." for
/// FAT32, otherwise any VFS backend resolved from `proc->root`).
/// Returns slot index `[0, Process::kWin32DirCap)` on success, or `-1`
/// on miss, invalid argument, pool saturation, OOM, backend I/O error, or
/// a directory over `kDirSnapshotEntryMax` entries.
i32 DirSnapshotOpen(core::Process* proc, const char* path);

/// Like `DirSnapshotOpen` but never windowed: the whole directory is collected
/// (up to `kDirSnapshotEntryMax`) so a consumer that reads
/// `proc->win32_dirs[slot].entries` directly (Linux getdents/getdents64) sees
/// every entry with stable indices. A larger directory is refused (-1).
i32 DirSnapshotOpenFull(core::Process* proc, const char* path);

/// `DirSnapshotOpenFull` for a directory the caller has already resolved: it
/// lists `dir` itself, tied to the mount `dir` came from, instead of looking a
/// path up again. Refused (-1) once that volume is gone.
i32 DirSnapshotOpenFullNode(core::Process* proc, const VfsNode& dir);

/// Peek the next entry from `slot` without holding `win32_file_lock`
/// across a subsequent `CopyToUser`. Returns `1` if an entry was copied
/// into `*out_entry`, `0` at end-of-iteration, or `-1` on invalid slot.
i32 DirSnapshotPeek(core::Process* proc, u32 slot, DirSnapshotEntry* out_entry, u32* out_expected_index,
                    void** out_entries_token);

/// Commit advancing `next_index` after `DirSnapshotPeek` iff the slot is
/// still open at the exact snapshot cursor and buffer pointer.
bool DirSnapshotCommitAdvance(core::Process* proc, u32 slot, u32 expected_index, void* expected_entries_token);

/// Advance the iterator by one entry under `proc->win32_file_lock`.
/// Returns `1` on entry, `0` at end-of-iteration, or `-1` on invalid slot.
i32 DirSnapshotNext(core::Process* proc, u32 slot, DirSnapshotEntry* out_entry);

/// Reset `slot`'s cursor to index 0. Returns `0` on success, `-1` if bad.
i32 DirSnapshotRewind(core::Process* proc, u32 slot);

/// Detach and clear `slot` while the caller ALREADY holds
/// `proc->win32_file_lock`. Returns the detached `entries` pointer, which
/// the caller must free after unlocking via `DirSnapshotFreeEntries`.
void* DirSnapshotDetachLocked(core::Process* proc, u32 slot);

/// Free a detached `entries` array returned by `DirSnapshotDetachLocked`.
void DirSnapshotFreeEntries(void* entries);

/// Acquire `proc->win32_file_lock`, detach `slot`, unlock, and free the
/// snapshot entries array. Safe on already-closed slots.
void DirSnapshotClose(core::Process* proc, u32 slot);

/// Close every snapshot `proc` still has. Runs when the process exits.
void DirSnapshotCloseAll(core::Process* proc);

} // namespace duetos::fs
