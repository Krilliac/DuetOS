#pragma once

#include "util/types.h"

/*
 * DuetOS -- per-file timestamp overlay (Win32 SetFileTime / GetFileTime).
 *
 * WHAT
 *   A bounded, kernel-global table that remembers the three Win32
 *   FILETIMEs (creation / last-access / last-write, 100 ns ticks since
 *   1601-01-01 UTC) a caller set on a file, keyed by the file's backing
 *   identity rather than by handle, so every later handle -- in any
 *   process -- observes the stored values.
 *
 * WHY AN OVERLAY
 *   None of the writable backends exposes a timestamp setter today
 *   (FAT32 dir-entry patching only covers size; RamVol / DuetFS / NTFS
 *   handles carry no time fields). The overlay gives SetFileTime /
 *   NtSetInformationFile(FileBasicInformation) a real, observable
 *   effect without inventing per-backend on-disk writes. It is
 *   boot-session scoped: values are not persisted to media. A FAT32
 *   file with no overlay row reports its on-disk write time.
 *
 * IDENTITY
 *   FileTimesKey names a backing object: {kind, volume, id} plus, for
 *   path-addressed kinds (FAT32, RamVol), the in-volume path. Keys are
 *   produced only by fs::routing::FileTimesForProcess from a live
 *   handle snapshot (Win32), or by the Linux ABI from a path it already
 *   canonicalised inside the caller's root (kKindLinuxPath), so userland
 *   can never forge one.
 *
 * CAPACITY / FAILURE
 *   kFileTimesCap rows. When full, the least recently written row is
 *   evicted (its file falls back to the backend / default time) --
 *   a set never fails for lack of space. A path longer than
 *   kFileTimesPathCap - 1 cannot be keyed and the set fails closed.
 *
 * THREADING
 *   One spinlock guards the table; every operation is O(cap) with no
 *   allocation, no blocking, no user copy under the lock.
 *   [any task context]
 */

namespace duetos::fs::file_times
{

inline constexpr u32 kFileTimesCap = 256;
inline constexpr u32 kFileTimesPathCap = 256;

/// Key kind for rows the Linux ABI stores (utimensat, writes, creates).
/// Distinct from every Process::FsBackingKind value. A Linux row is keyed by
/// {kind, root identity (`volume`), canonical root-jailed Linux path}; unlike
/// the Win32 kinds its path compares case-sensitively. `creation` holds the
/// Linux change time (ctime) for these rows.
/// GAP: Win32 rows (backend identity) and Linux rows (path) are separate, so
/// a Linux write is invisible to Win32 GetFileTime and the reverse -- revisit
/// when fs::routing can build one backend key from a canonical Linux path.
inline constexpr u32 kKindLinuxPath = 0x4C50u;

/// Sentinel accepted by Set for "leave this timestamp unchanged".
/// Win32 SetFileTime treats a NULL pointer that way; FILE_BASIC_
/// INFORMATION uses 0 (and -1 for "stop updating", which we also
/// treat as "unchanged" since there is no automatic update to stop).
inline constexpr u64 kKeep = 0;
inline constexpr u64 kKeepAlt = ~0ULL;

struct FileTimesKey
{
    u32 kind;                     // Process::FsBackingKind value
    u32 volume;                   // backend volume / block handle
    u64 id;                       // inode / MFT ref / ramfs node address; 0 for path-keyed kinds
    char path[kFileTimesPathCap]; // in-volume path for path-keyed kinds, else ""
};

struct FileTimes
{
    u64 creation;
    u64 last_access;
    u64 last_write;
};

/// Merge the non-sentinel fields of `in` into the row for `key`,
/// creating the row when absent. A newly created row starts with
/// every field set to `base` (the file's current effective times) so
/// a partial set never reports zeros for the untouched fields.
/// Returns false only for a malformed key.
bool Set(const FileTimesKey& key, const FileTimes& in, const FileTimes& base);

/// Atomically create or replace the row for `key` with `all` under one lock
/// hold (no Forget/Set gap for concurrent readers). Returns false only for a
/// malformed key.
bool Replace(const FileTimesKey& key, const FileTimes& all);

/// Atomically move (`exchange == false`) or swap (`exchange == true`) rows
/// between `from` and `to` under one lock hold, stamping `ctime_now` (when
/// non-zero) as the moved object's `creation` (ctime).
void Rename(const FileTimesKey& from, const FileTimesKey& to, bool exchange, u64 ctime_now);

/// Copy the stored times for `key` into `*out`. Returns false (and
/// leaves `*out` untouched) when no row exists.
bool Get(const FileTimesKey& key, FileTimes* out);

/// Drop the row for `key`, if any (e.g. file deleted). Idempotent.
void Forget(const FileTimesKey& key);

/// Convert a FAT write date/time pair (DirEntry::mtime_date /
/// mtime_time, local time treated as UTC) to a FILETIME. Returns 0
/// for a zero / invalid date.
u64 FatDateTimeToFiletime(u16 fat_date, u16 fat_time);

/// Boot self-test: set/get/merge/evict/forget round trips.
void SelfTest();

} // namespace duetos::fs::file_times
