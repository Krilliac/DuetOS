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
 * Write protocol (every step under the volume's FAT32 lock):
 *   0. Recover any interrupted earlier write of the same target (below).
 *   1. Create the staging file `<canon>` + kPrivFsStagingSuffix holding a
 *      kPrivFsStagingHeaderBytes header (magic, payload length, FNV-1a-64 of
 *      the payload, FNV-1a-64 of the header) followed by the payload; read it
 *      back byte for byte; flush.
 *   2. Delete the old target (if any).
 *   3. Create the target from the payload; read it back; flush.
 *   4. Delete the staging file.
 * A failure in step 1 leaves the target untouched (`OldPreserved`). A failure
 * in steps 2-3 leaves the verified staging copy (`RecoveryStaged`), which the
 * next write of that target promotes. A failure in step 4 still commits.
 *
 * Crash recovery (step 0, PrivFsRecover). A staging file VERIFIES when its
 * size, header and payload hash all check out. The FAT32 driver's write
 * orders (fat32_create.cpp) decide what a crash can leave behind:
 *   - CreateInDir writes the data clusters and FAT chain first and the
 *     directory entry (with the final size) last, in one sector: a crash
 *     mid-create leaves no entry (plus leaked clusters), never a visible
 *     partial file.
 *   - DeleteInDir frees the cluster chain FIRST and marks the entry deleted
 *     after: a crash mid-delete leaves an entry whose chain is gone, i.e. a
 *     present but unreadable / wrong-content file.
 * The staging file is fully verified and flushed before the target is
 * touched, and is only removed after the new target verified. So:
 *   - staging verifies, target missing or differs -> promote (steps 2-4);
 *     the target is either the complete old file or a torn delete, and in
 *     both cases rolling forward to the verified new bytes ends old-or-new.
 *   - staging verifies, target equals its payload -> remove staging (logged).
 *   - staging does not verify, target present -> the staging copy never got
 *     past step 1 (or is a torn step-4 delete after the target verified), so
 *     it is not a verified copy of anything: remove it (logged).
 *   - staging does not verify, target missing -> never deleted: renamed to
 *     the first free `<canon>` + kPrivFsQuarantineSuffix[0-9] (logged), so a
 *     human can inspect it and later writes are not blocked.
 * GAP: the chain DeleteInDir frees before a crash is reclaimable by any FAT32
 * writer that runs before this recovery; re-deleting the torn entry then
 * frees that cluster again. This is the driver's delete order, not
 * fixable here - revisit if DeleteInDir learns to mark the entry first.
 *
 * Scope: target and staging / quarantine names are re-contained within
 * `roots` (FAT32 has no symlinks or hard links, so the canonical strings ARE
 * the objects touched), and a write whose target itself ends in the staging
 * suffix or carries the quarantine marker is refused, so a page cannot forge
 * or overwrite recovery copies through fs.write.
 *
 * Thread affinity: any kernel task that does not already hold the volume's
 * FAT32 lock (a caller that does gets `Busy`). Allocates one KMalloc buffer of
 * header + payload per write / promotion, freed before return.
 */

namespace duetos::web::priv
{

/// Suffix appended to the canonical target to form the staging name.
inline constexpr char kPrivFsStagingSuffix[] = ".~pwtmp";
/// Marker (plus one digit) for quarantined unverifiable staging copies.
inline constexpr char kPrivFsQuarantineSuffix[] = ".~pwbad";

/// Staging header: "DPWSTG01", u32 payload length, u32 zero, u64 FNV-1a-64
/// of the payload, u64 FNV-1a-64 of the preceding 24 header bytes (all LE).
inline constexpr duetos::u32 kPrivFsStagingHeaderBytes = 32;
/// Largest payload accepted (matches the privilege broker's write cap).
inline constexpr duetos::u32 kPrivFsMaxPayloadBytes = 16u * 1024u * 1024u;

/// Bound on waiting for the volume lock (scheduler ticks; 2 s at 100 Hz).
inline constexpr duetos::u64 kPrivFsWriteLockTicks = 200;

enum class PrivFsWriteStatus : duetos::u8
{
    Ok,              // new contents committed at `canon`
    NoVolume,        // null volume
    Busy,            // volume lock not acquired within kPrivFsWriteLockTicks
    BadPath,         // reserved name, staging name too long, or outside `roots`
    NotFile,         // `canon` names a directory
    OldPreserved,    // failed before the old file was touched; it is intact
    RecoveryStaged,  // target not committed; verified new bytes kept at the staging name
    RecoveryPending, // an interrupted earlier write could not be settled (step 0); nothing written
    Failed,          // any other failure (invalid input, oversize, no quarantine slot)
};

enum class PrivFsRecoverStatus : duetos::u8
{
    Clean,        // no staging file (or a non-file staging name): nothing to do
    Promoted,     // a verified staging copy was committed to the target
    StaleRemoved, // a redundant or never-verified staging copy was removed
    Quarantined,  // an unverifiable staging copy with no target was renamed aside
    NoVolume,
    Busy,
    BadPath,
    Failed, // recovery could not complete; nothing verified was deleted
};

/// Form `canon` + kPrivFsStagingSuffix into out[cap]. False on null input,
/// an empty / root / trailing-slash `canon`, or truncation.
bool PrivFsStagingPath(const char* canon, char* out, duetos::u32 cap);

/// Write the staging header for `len` bytes of `data` into out[32].
/// False if `len` exceeds kPrivFsMaxPayloadBytes or data is null with len > 0.
bool PrivFsEncodeStagingHeader(const void* data, duetos::u32 len, duetos::u8* out);

/// Replace the regular file at `canon` (already canonical and contained in
/// `roots`) with `len` bytes of `data`, creating it if absent. See the file
/// comment for the guarantees per status.
PrivFsWriteStatus PrivFsWriteReplace(const duetos::fs::fat32::Volume* v, const char* canon,
                                     const duetos::security::privilege::Roots& roots, const void* data,
                                     duetos::u32 len);

/// Run step 0 alone for `canon`: settle any interrupted write (see the file
/// comment). Takes the volume lock itself.
PrivFsRecoverStatus PrivFsRecover(const duetos::fs::fat32::Volume* v, const char* canon,
                                  const duetos::security::privilege::Roots& roots);

/// The `{ ok:false, error }` string for a status; nullptr for Ok.
const char* PrivFsWriteError(PrivFsWriteStatus st);

} // namespace duetos::web::priv
