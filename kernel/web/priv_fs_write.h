#pragma once

#include "fs/fat32.h"
#include "security/privilege/scope.h"
#include "util/types.h"

/*
 * DuetOS - privileged `duetos.fs.write` executor (D-S14).
 *
 * The JS binding (web/priv_binding.cpp) validates and audits a privileged
 * write, then calls PrivFsWriteReplace with the canonical, root-contained
 * target. This file is the FAT32 half, split out of the binding so it has no
 * JS-engine dependency and can be host-tested against a RAM-disk volume.
 *
 * Replace, never delete-first: the new bytes are written and verified at a
 * staging name in the same directory (`<canon>` + kPrivFsStagingSuffix)
 * before the old file is touched (Fat32ReplaceAtPathPreservingOld). A failed
 * create (disk full, I/O error, out of memory) therefore leaves the original
 * intact (`OldPreserved`); a failure after the old name was removed keeps the
 * verified new bytes at the staging name (`RecoveryStaged`).
 *
 * Races: the whole lookup / cleanup / stage / delete / create sequence runs
 * under the volume's FAT32 lock (Fat32BeginBestEffortForVolume, bounded by
 * kPrivFsWriteLockTicks), so no other FAT32 caller on that volume can
 * interleave a create or delete between the steps. FAT32 has no symlinks,
 * hard links or reparse points, so the canonical path strings ARE the objects
 * written; the staging path is itself re-contained within `roots`, so the
 * executor never creates or deletes anything outside the armed scope.
 *
 * Thread affinity: any kernel task that does not already hold the volume's
 * FAT32 lock (a caller that does gets `Busy`). No allocation of its own; the
 * FAT32 driver's own buffers apply. Not re-entrant per volume by design.
 */

namespace duetos::web::priv
{

/// Suffix appended to the canonical target to form the staging name.
inline constexpr char kPrivFsStagingSuffix[] = ".~pwtmp";

/// Bound on waiting for the volume lock (scheduler ticks; 2 s at 100 Hz).
inline constexpr duetos::u64 kPrivFsWriteLockTicks = 200;

enum class PrivFsWriteStatus : duetos::u8
{
    Ok,             // new contents committed at `canon`
    NoVolume,       // null volume
    Busy,           // volume lock not acquired within kPrivFsWriteLockTicks
    BadPath,        // staging name too long, or not contained within `roots`
    NotFile,        // `canon` names a directory
    OldPreserved,   // failed before the old file was touched; it is intact
    RecoveryStaged, // old name removed; verified new bytes kept at the staging name
    Failed,         // any other failure (invalid input, unresolvable staging state)
};

/// Form `canon` + kPrivFsStagingSuffix into out[cap]. False on null input,
/// an empty / root / trailing-slash `canon`, or truncation.
bool PrivFsStagingPath(const char* canon, char* out, duetos::u32 cap);

/// Replace the regular file at `canon` (already canonical and contained in
/// `roots`) with `len` bytes of `data`, creating it if absent. See the file
/// comment for the guarantees per status.
PrivFsWriteStatus PrivFsWriteReplace(const duetos::fs::fat32::Volume* v, const char* canon,
                                     const duetos::security::privilege::Roots& roots, const void* data,
                                     duetos::u32 len);

/// The `{ ok:false, error }` string for a status; nullptr for Ok.
const char* PrivFsWriteError(PrivFsWriteStatus st);

} // namespace duetos::web::priv
