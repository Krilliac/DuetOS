#pragma once

#include "util/types.h"

/*
 * DuetOS — Win32 handles as FAT32 file holders.
 *
 * The FAT32 driver keeps a file usable by its holders across rename (forward
 * table) and unlink (orphan table), discovering holders through registered
 * identity probes (fat32::Fat32RegisterIdentityProbe). Linux open file
 * descriptions and page-cache mappings had probes; Win32 handles did not, so
 * a file held only by Win32 handles was moved / deleted outright and those
 * handles then failed closed.
 *
 * This registry counts, per FAT32 file incarnation (`slot_pos`, `slot_gen`,
 * kernel-wide unique), the published Win32 handles that reference it and how
 * many of them were opened WITHOUT FILE_SHARE_DELETE. It is maintained at the
 * single publication / removal choke points of the per-process Win32 file
 * table (core::ProcessPublishWin32FileHandle / ProcessDetachWin32FileHandle),
 * so duplication into a child and process teardown are covered too.
 *
 * Windows semantics built on it:
 *   - DeleteFile / MoveFile (and MoveFile's replaced destination) on a file
 *     with an open handle lacking FILE_SHARE_DELETE fails with
 *     STATUS_SHARING_VIOLATION (ERROR_SHARING_VIOLATION).
 *   - With FILE_SHARE_DELETE the operation proceeds; the handles keep working
 *     on the same file: an unlinked file becomes an orphan (chain kept until
 *     the last handle closes, then freed by the reaper), a renamed file is
 *     followed through the forward table (Windows' POSIX delete semantics).
 *
 * OWNERSHIP / THREADING: one kernel-wide table, serialized by a leaf spinlock
 * that is never held across anything else. Acquire / Release run in task
 * context; HeldByHandle runs under a FAT32 volume guard (the probe contract
 * allows a short spinlock-protected scan). No allocation.
 *
 * ATOMICITY: DeleteFile / MoveFile look the file up, check the share modes
 * and unlink / move it under ONE hold of the volume guard
 * (fat32::Fat32DeleteAtPathIf / Fat32RenameAtPathOverwriteIf), so no open,
 * rename or unlink that goes through the volume lock can slip between the
 * check and the mutation.
 *
 * Residual race (documented, fail-safe): CreateFile resolves its path under
 * the volume guard but publishes its hold after releasing it. A CreateFile
 * that resolved the file before a concurrent DeleteFile and publishes after
 * that DeleteFile's check is not seen by the check, so the delete goes
 * through even if the new handle lacks FILE_SHARE_DELETE. That handle then
 * holds an orphan (hold registered before the unlink's holder probe) or
 * fails closed on I/O (the slot identity is retired), never touching
 * recycled clusters.
 */

namespace duetos::fs::fat32
{
struct Volume;
}

namespace duetos::fs
{

/// Distinct FAT32 files that Win32 handles may hold at once, system-wide.
/// 16 handles per process; a full table refuses the open (fail closed).
inline constexpr u32 kWin32Fat32HoldCap = 256;

/// Register one published handle on (`slot_pos`, `slot_gen`) with stored share
/// mode `share_mode`. Returns true on success and for `slot_pos == 0` (no
/// identity, nothing to track); false only when the table is full, in which
/// case the caller must not publish the handle.
bool Win32Fat32HoldAcquire(u64 slot_pos, u64 slot_gen, u32 share_mode);

/// Drop one handle registered with the same arguments. Unknown identities are
/// ignored (idempotent for slot_pos == 0).
void Win32Fat32HoldRelease(u64 slot_pos, u64 slot_gen, u32 share_mode);

/// FAT32 identity probe: does any published Win32 handle hold the file?
bool Win32Fat32HeldByHandle(u64 slot_pos, u64 slot_gen);

/// True unless a Win32 handle without FILE_SHARE_DELETE holds the file.
bool Win32Fat32DeleteShared(u64 slot_pos, u64 slot_gen);

/// Number of identities currently registered (diagnostics / tests).
u32 Win32Fat32HoldCount();

enum class Win32Fat32MutateResult : u8
{
    Ok,
    Failed,           // missing path, directory, I/O error (unchanged errors)
    SharingViolation, // a holder lacks FILE_SHARE_DELETE; nothing changed
};

/// DeleteFile on a FAT32 volume with Win32 sharing semantics. A file held
/// with FILE_SHARE_DELETE by every handle is unlinked; the handles keep it as
/// an orphan until the last one closes.
Win32Fat32MutateResult Win32Fat32DeleteChecked(const fat32::Volume* v, const char* path);

/// MoveFile(Ex REPLACE_EXISTING) on one FAT32 volume. Both the source and a
/// replaced destination must be delete-shared by all their handles. Open
/// handles on the source follow the rename.
Win32Fat32MutateResult Win32Fat32RenameChecked(const fat32::Volume* v, const char* src, const char* dst);

} // namespace duetos::fs
