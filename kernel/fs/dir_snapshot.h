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

/// Open a directory snapshot for `proc` at `path` ("/disk/<idx>/..." for
/// FAT32, otherwise Ramfs relative to `proc->root`).
/// Returns slot index `[0, Process::kWin32DirCap)` on success, or `-1`
/// on miss, invalid argument, pool saturation, or OOM.
i32 DirSnapshotOpen(core::Process* proc, const char* path);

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

} // namespace duetos::fs
