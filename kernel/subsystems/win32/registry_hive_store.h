#pragma once

#include "subsystems/win32/registry.h"
#include "util/types.h"

/*
 * Registry hive store seam (registry_hive.cpp).
 *
 * The hive lives on FAT32 volume 0 when it is mounted (existing installs
 * keep their REGISTRY.HIV there). Otherwise it lives on the DuetFS system
 * volume (owner decision OD-15), reached through a HiveFileOps table the
 * kernel registers at boot (registry_hive_sysvol.cpp). Host tests register
 * an in-memory table.
 *
 * Header-only and freestanding: it includes nothing beyond registry.h and
 * util/types.h, so a host test can drive HiveReplaceViaFileOps directly.
 *
 * Thread affinity: every HiveFileOps call is made by registry_hive.cpp
 * with its hive mutex held, from task context. The ops may sleep.
 */

namespace duetos::subsystems::win32::registry
{

/// Result of reading one whole file through HiveFileOps::read.
enum class HiveFileRead : u8
{
    Missing,    // no regular file at the path
    Read,       // `buf[0..*out_len)` holds the whole file
    TooLarge,   // the file is larger than `cap`; nothing useful read
    Unreadable, // lookup or read I/O error: contents unknown
};

/// Result of HiveFileOps::probe.
enum class HiveFileProbe : u8
{
    Absent, // no regular file at the path
    File,   // a regular file exists
    Error,  // could not tell (treat as "may exist")
};

/// Result of HiveFileOps::unlink.
enum class HiveUnlink : u8
{
    Removed,
    Absent,
    Failed,
};

/// Result of one verified replace (same meaning as fat::Fat32ReplaceStatus).
enum class HiveReplace : u8
{
    Committed,                // final path holds the new bytes
    CommittedStagingRetained, // committed; the staging copy could not be dropped
    OldPreserved,             // nothing changed on disk except a dropped staging copy this call created
    RecoveryStaged,           // the staging copy holds the new bytes; the final path may be missing
    Rejected,                 // refused before touching anything (staging differs, oversized, I/O error)
};

/// Primitive whole-file operations for a store that has no FAT-style
/// preserving replace. Paths are single root components ("REGISTRY.HIV");
/// the backend decides how they map onto its volume. `ctx` is opaque to
/// registry_hive.cpp and owned by whoever filled the table.
struct HiveFileOps
{
    void* ctx = nullptr;
    HiveFileRead (*read)(void* ctx, const char* path, char* buf, u64 cap, u64* out_len) = nullptr;
    HiveFileProbe (*probe)(void* ctx, const char* path) = nullptr;
    // Create or truncate `path`, write `len` bytes and make them durable.
    // False on any failure (the file may then be truncated or partial).
    bool (*write_whole)(void* ctx, const char* path, const char* bytes, u64 len) = nullptr;
    HiveUnlink (*unlink)(void* ctx, const char* path) = nullptr;
    // Move `from` to `to`; `to` must not exist. False when nothing moved.
    bool (*rename)(void* ctx, const char* from, const char* to) = nullptr;
    // Make every completed operation durable (device cache flush).
    bool (*sync)(void* ctx) = nullptr;
};

/// Fills `*out` with the system-volume store as it is now. False when no
/// system volume is available at this moment. Called once per hive load or
/// save, under the hive mutex; the table must stay valid until the next call.
using HiveSystemStoreResolver = bool (*)(HiveFileOps* out);

/// Register (or clear, with nullptr) the system-volume store. The kernel
/// calls this once at boot before RegistryHiveLoad; host tests call it to
/// install a fake. Takes the hive mutex.
void RegistryHiveSetSystemStore(HiveSystemStoreResolver resolve);

/// Kernel resolver for the DuetFS system volume (registry_hive_sysvol.cpp):
/// the single mounted on-disk DuetFS volume that carries the installer
/// sentinel /etc/installed. Not linked into host tests.
bool RegistryHiveResolveDuetFsSystemStore(HiveFileOps* out);

/// NtFlushKey reports success only for a durable save. NoVolume (the
/// registry is volatile this boot) is a failure (owner decision OD-15).
constexpr bool HiveFlushReportsSuccess(HiveSaveResult r)
{
    return r == HiveSaveResult::Saved || r == HiveSaveResult::Unchanged;
}

namespace hive_store_detail
{
constexpr bool BytesEqual(const char* a, const char* b, u64 n)
{
    for (u64 i = 0; i < n; ++i)
    {
        if (a[i] != b[i])
            return false;
    }
    return true;
}
} // namespace hive_store_detail

/// Verified replace over primitive file ops, with the same contract as
/// fat::Fat32ReplaceAtPathPreservingOld:
///   - a staging file whose bytes differ from `bytes` is never truncated or
///     removed (it may be the only durable copy): Rejected;
///   - a staging file already equal to `bytes` is promoted without a rewrite;
///   - a staging file this call created is removed again if it cannot be
///     written and verified (OldPreserved);
///   - the final file is removed only once the staging copy is verified, so
///     a crash between that unlink and the rename leaves "final missing,
///     staging verifies", which load recovers from.
/// `verify` is caller scratch of `verify_cap` bytes and must not alias
/// `bytes`.
inline HiveReplace HiveReplaceViaFileOps(const HiveFileOps& ops, const char* final_path, const char* staging_path,
                                         const char* bytes, u64 len, char* verify, u64 verify_cap)
{
    if (len > verify_cap)
        return HiveReplace::Rejected;
    u64 got = 0;
    const HiveFileRead existing = ops.read(ops.ctx, staging_path, verify, verify_cap, &got);
    if (existing == HiveFileRead::Unreadable)
        return HiveReplace::Rejected;
    const bool staged_same =
        existing == HiveFileRead::Read && got == len && hive_store_detail::BytesEqual(verify, bytes, len);
    if (existing != HiveFileRead::Missing && !staged_same)
        return HiveReplace::Rejected;
    if (!staged_same)
    {
        // The staging file did not exist, so this call owns it.
        if (!ops.write_whole(ops.ctx, staging_path, bytes, len))
        {
            (void)ops.unlink(ops.ctx, staging_path);
            return HiveReplace::OldPreserved;
        }
        got = 0;
        if (ops.read(ops.ctx, staging_path, verify, verify_cap, &got) != HiveFileRead::Read || got != len ||
            !hive_store_detail::BytesEqual(verify, bytes, len))
        {
            (void)ops.unlink(ops.ctx, staging_path);
            return HiveReplace::OldPreserved;
        }
    }
    // The staging copy is verified and durable from here on.
    if (ops.unlink(ops.ctx, final_path) == HiveUnlink::Failed)
        return HiveReplace::RecoveryStaged;
    if (!ops.rename(ops.ctx, staging_path, final_path))
        return HiveReplace::RecoveryStaged;
    if (!ops.sync(ops.ctx))
        return HiveReplace::RecoveryStaged;
    return HiveReplace::Committed;
}

} // namespace duetos::subsystems::win32::registry
