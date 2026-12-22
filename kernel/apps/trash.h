#pragma once

#include "fs/fat32.h"
#include "util/types.h"

/*
 * DuetOS Trash — v0.
 *
 * A "Recycle Bin" / "Trash" tier for the Files app's disk view.
 * Without this, deleting a file in the disk view was final and a
 * mis-aimed Y-press meant a permanent loss. With it, deletes
 * become a non-destructive move into `/TRASH/`; users can
 * restore an item, drop it permanently, or empty the bin.
 *
 * Storage layout:
 *   - `/TRASH/` is a regular FAT32 subdirectory of the root
 *     volume. Created lazily by `TrashEnsureDir` on first use.
 *   - Each trashed item lives at `/TRASH/<original-name>`. v0
 *     refuses a soft-delete that would collide with an existing
 *     trash item — the user must restore or empty first. Real
 *     filesystems would suffix a timestamp; v0 is intentionally
 *     simple so collisions are visible rather than silent.
 *   - Items may be trashed from any directory (TrashMove takes the
 *     full volume-relative path; the trash name is its leaf). The
 *     original path is recorded in TRASH/META/<8 hex>.ORG
 *     (trash_origin.h); TrashRestore returns the item there while the
 *     record is valid and its folder still exists, else to the root.
 *
 * Rename or copy:
 *   Files up to 64 KiB move by `Fat32RenameAtPath`: the directory
 *   record moves, no data is copied. Larger ones, and any file whose
 *   rename is refused, are streamed (Fat32ReadFileStream +
 *   Fat32AppendAtPath). That limit is this module's own; the rename
 *   itself has no size cap.
 *
 * Safety:
 *   - The streamed copy goes through a private bounce buffer (the
 *     stream's own scratch is reused by the FAT32 writes) and is
 *     verified (identity, size, FNV-1a digest of the destination
 *     re-read) BEFORE the source is deleted. Any failure keeps the
 *     source; cleanup deletes only a destination this operation
 *     created (identity-checked under the volume guard), never a
 *     file that merely has the destination name.
 *   - Move is non-atomic: a power loss between create+append
 *     and delete leaves both copies live. v0 has no journaling;
 *     this matches the existing `// GAP:` discipline elsewhere.
 *   - Empty walks every regular file in /TRASH and tries each
 *     delete; one failure does not stop the rest.
 *
 * Folders:
 *   Folders never go to /TRASH. DirCopy walks a folder tree with the same
 *   verified file copy, DirRemoveTree deletes one, DirMove renames in place
 *   (see their comments for the bounds and what a failure leaves behind).
 *
 * Context: kernel, any task. TrashMove / TrashRestore / FileCopy /
 * FileMove / DirRemoveIfEmpty / DirCopy / DirMove / DirRemoveTree take
 * the FAT32 volume guard themselves (bounded, 10 s); Files calls them
 * from its worker task with no compositor lock held.
 */

namespace duetos::apps::trash
{

/// Path of the trash subdirectory on the FAT32 root volume.
inline constexpr const char kTrashDir[] = "TRASH";

/// Ensure `/TRASH` exists on the volume. Returns true if the
/// directory exists at exit (either pre-existing or freshly
/// created), false on any I/O failure. Called lazily — every
/// `TrashMove` invokes this first, and the cost is one
/// directory lookup when the dir already exists.
bool TrashEnsureDir(const fs::fat32::Volume* v);

/// Move the regular file at volume-relative `src_path` (e.g.
/// "A.TXT" or "SUB/A.TXT") into the trash as `TRASH/<leaf>`,
/// then delete the source once the copy verified. Returns
/// `Ok` on success. On collision (a trash entry with the same
/// leaf name already exists) returns `Collision`. Other failures
/// (I/O, allocation, no FAT32, source missing, path too long)
/// collapse to `Failed`, and the source is left in place.
///
/// `expect` (optional): the directory entry the caller listed. When
/// given (with a slot identity), the file `src_path` resolves to must
/// be that same incarnation (`slot_pos` / `slot_gen`), otherwise the
/// move is refused with `Failed` and nothing is touched; this stops a
/// stale or wrongly built path from trashing a different file.
enum class MoveResult : u8
{
    Ok = 0,
    Collision = 1,
    Failed = 2,
    NotEmpty = 3,   // DirRemoveIfEmpty only: the folder has entries
    Blocked = 4,    // folder verbs: the screen callback refused an entry, or the folder is /TRASH
    TooBig = 5,     // folder verbs: past the bounds given at kTreeMaxDepth / DirMove
    IntoItself = 6, // DirCopy / DirMove: the destination is the source folder or inside it
    // DirRemoveTree stopped part-way: some entries may be gone. DirMove: the
    // device failed and the (complete) folder shows under both names.
    // The only folder-verb failure that changed the disk: list again.
    Partial = 7,
    PathTooLong = 8, // a path the verb needs does not fit; nothing changed
};
MoveResult TrashMove(const fs::fat32::Volume* v, const char* src_path, const fs::fat32::DirEntry* expect = nullptr);

/// Restore `TRASH/<name>` to the path it was trashed from (its origin
/// record), or to `<root>/<name>` when it has no usable record or that
/// folder is gone. Same streaming pattern as TrashMove. Refuses if a
/// file already exists at the target (no implicit overwrite; the item
/// and its record stay). Returns true on success; false on collision /
/// I/O / missing source.
bool TrashRestore(const fs::fat32::Volume* v, const char* name);

/// Per-entry veto for the folder verbs (and for a restore's target, see
/// TrashRestoreScreened). Called once for the folder itself
/// and once for every file / folder inside it, BEFORE anything is changed,
/// with the entry's volume path and the path it would get (`dst_path` is
/// nullptr for DirRemoveTree). Return true to refuse the whole operation
/// (MoveResult::Blocked). DirRemoveTree asks once more for each entry right
/// before removing it (the check pass can miss an entry on a read error);
/// a refusal then stops the delete with MoveResult::Partial (Blocked when
/// nothing had been removed yet). Runs under the
/// FAT32 volume hold: it must not log or call into FAT32.
using TreeScreenFn = bool (*)(const char* src_path, const char* dst_path, void* ctx);

/// TrashMove with a veto on (`src_path`, `TRASH/<leaf>`) evaluated under the
/// same FAT32 volume hold as the identity check and copy/move. Return true from
/// `screen` to refuse with MoveResult::Blocked before touching /TRASH.
MoveResult TrashMoveScreened(const fs::fat32::Volume* v, const char* src_path, const fs::fat32::DirEntry* expect,
                             TreeScreenFn screen, void* screen_ctx = nullptr);

/// TrashRestore with a veto on where the item would land. The target comes
/// from the item's origin record, not from the caller, so `screen` is asked
/// with (`TRASH/<name>`, target) under the same hold that then moves the
/// item. Both paths are volume-relative with no leading '/' ("SUB/A.TXT",
/// or the bare name for the root fallback), so `screen` must not rely on
/// one; a refusal is MoveResult::Blocked and the item and its record stay
/// in the trash. Other outcomes as TrashRestore (Ok / Collision / Failed).
MoveResult TrashRestoreScreened(const fs::fat32::Volume* v, const char* name, TreeScreenFn screen,
                                void* screen_ctx = nullptr);

/// Permanently delete one item from the trash (no streaming —
/// the file simply goes away). Returns true on success; false
/// if the item isn't in the trash or the FAT32 delete fails.
bool TrashPermDelete(const fs::fat32::Volume* v, const char* name);

/// Identity-checked variant of TrashPermDelete: deletes `TRASH/<name>` only if
/// it is still the same `(slot_pos, slot_gen)` incarnation as `*expect` under
/// one FAT32 volume-guard hold. Fails closed when `expect` is null or has
/// `slot_pos == 0`.
bool TrashPermDeleteIf(const fs::fat32::Volume* v, const char* name, const fs::fat32::DirEntry* expect);

/// Drop every regular file inside /TRASH. Returns the number of
/// files actually deleted (so a caller can notify the user
/// "emptied N items"). One failure does not stop the rest —
/// the count reflects what landed.
u32 TrashEmpty(const fs::fat32::Volume* v);

/// Snapshot of trash contents. Caller-owned storage; the API
/// is one-shot (no live cursor). Returns the number of regular
/// files (directory / volume-label entries excluded) written
/// into `out[0..cap-1]`.
u32 TrashList(const fs::fat32::Volume* v, fs::fat32::DirEntry* out, u32 cap);

/// Copy the regular file `src_path` to `dst_path` (which must not exist)
/// with the trash's verified stream copy. `expect` as for TrashMove. The
/// source is never touched. Used by Files paste of a copied file.
MoveResult FileCopy(const fs::fat32::Volume* v, const char* src_path, const fs::fat32::DirEntry* expect,
                    const char* dst_path);

/// Move the regular file `src_path` to `dst_path` (must not exist): rename
/// up to 64 KiB, else verified copy then identity-checked source delete.
/// Used by Files paste of a cut file.
MoveResult FileMove(const fs::fat32::Volume* v, const char* src_path, const fs::fat32::DirEntry* expect,
                    const char* dst_path);

/// Remove folder `path` iff it holds no entries (NotEmpty otherwise).
/// `expect` as for TrashMove. Folders never go to the trash. Files uses
/// DirRemoveTree; this stays for callers that must not delete contents.
MoveResult DirRemoveIfEmpty(const fs::fat32::Volume* v, const char* path, const fs::fat32::DirEntry* expect);

/// Deepest folder nesting DirCopy / DirRemoveTree walk (the
/// folder itself is level 1), and the most entries one folder may hold
/// (a listing that fills the buffer may be cut, so it is refused).
inline constexpr u32 kTreeMaxDepth = 16;
inline constexpr u32 kTreeListCap = 128;

/// Copy folder `src_path` and everything in it to `dst_path` (which must
/// not exist; its parent must). Every file goes through the verified
/// stream copy. The whole tree is checked first (screen, depth, entry
/// count, path length), so a refusal changes nothing; a failure part-way
/// removes the partial copy. The source is never touched. Timestamps and
/// attribute bits are not carried over (same as FileCopy).
MoveResult DirCopy(const fs::fat32::Volume* v, const char* src_path, const fs::fat32::DirEntry* expect,
                   const char* dst_path, TreeScreenFn screen = nullptr, void* screen_ctx = nullptr);

/// Move (or, within one parent, rename) folder `src_path` to `dst_path` in
/// place (fat32.h Fat32RenameDirAtPath): nothing inside is copied, clusters,
/// times and attributes stay, and a power cut leaves the old or the new name.
/// `dst_path` may be the same name in another letter case. The whole tree is
/// checked first: `screen`, up to 128 levels and 2^20 entries (TooBig beyond),
/// and no entry under a folder path past fat32.h kParentPathCap (PathTooLong), since
/// it could not be changed or deleted there. A failure leaves the old name;
/// only when the device fails the way back as well do both show
/// (MoveResult::Partial, and the volume is read-only until it is mounted
/// again). /TRASH is refused.
MoveResult DirMove(const fs::fat32::Volume* v, const char* src_path, const fs::fat32::DirEntry* expect,
                   const char* dst_path, TreeScreenFn screen = nullptr, void* screen_ctx = nullptr);

/// Delete folder `path` and everything in it, for good (folders never go
/// to the trash). Checked first like DirCopy; a failure part-way
/// (MoveResult::Partial) leaves whatever was not yet removed. A stop
/// before the first removal was started changed nothing and is reported
/// with its own reason (Blocked, Failed), never Partial. /TRASH itself is
/// refused (Blocked).
MoveResult DirRemoveTree(const fs::fat32::Volume* v, const char* path, const fs::fat32::DirEntry* expect,
                         TreeScreenFn screen = nullptr, void* screen_ctx = nullptr);

/// Boot self-test. Plants a synthetic file in the FAT32 root,
/// trashes it, verifies it's gone from the root and present in
/// /TRASH, restores it, verifies the round-trip, then deletes
/// it. SKIPped silently if FAT32 isn't mounted. Pure I/O —
/// runs after the FAT32 probe so the on-disk path is real.
void TrashSelfTest();

} // namespace duetos::apps::trash
