#pragma once

#include "fs/pkg_index.h"
#include "security/session_switch.h"
#include "util/types.h"

/*
 * DuetOS — Transactional `duet-pkg` Package Manager.
 *
 * Manages up to `kMaxPkgEntries` (32) installed packages with strict
 * capability enforcement (`kCapPkgInstall`), atomic staging & rollback,
 * and dependency-safe removal:
 *   - Every mutating operation requires an unlocked `Active` session holding
 *     `duetos::security::session::kCapPkgInstall` within its `priv_ceiling`.
 *   - `InstallFromPlan` and `UpgradePackage` verify EVERY package's SHA-256
 *     payload digest (`VerifyPkgPayloadDigest`) BEFORE staging/committing;
 *     any digest mismatch or `PkgStoreOps` stage/commit failure triggers clean
 *     rollback with zero half-installed state.
 *   - `RemovePackage` refuses removal if the target is pinned or if any other
 *     installed package depends on it (`HasActiveDependents`), unless
 *     `force_cascade == true`, in which case the full reverse-dependency
 *     closure is validated (no pinned dependents) and removed in deterministic
 *     reverse topological order (dependents before dependencies).
 */

namespace duetos::fs::pkg
{

enum class PkgMgrStatus : u8
{
    Ok = 0u,
    InvalidArgs = 1u,
    CapDenied = 2u,
    IndexNotVerified = 3u,
    DatabaseFull = 4u,
    NotFound = 5u,
    AlreadyInstalled = 6u,
    PayloadFetchFailed = 7u,
    DigestMismatch = 8u,
    StoreStageFailed = 9u,
    StoreCommitFailed = 10u,
    HasDependents = 11u,
    Pinned = 12u,
    PlanFailed = 13u,
    ConflictInstalled = 14u,
    DowngradeRejected = 15u,
    LabOnly = 16u, // demo-seed self-signs: honoured only by lab builds (DUETOS_LAB_BUILD)
};

struct InstalledPkg
{
    char name[kMaxPkgNameLen];
    SemVer version;
    u32 dep_count;
    PkgDep deps[kMaxDepsPerPkg];
    u32 conflict_count;
    PkgDep conflicts[kMaxConflictsPerPkg];
    u8 sha256[crypto::kSha256DigestBytes];
    u32 payload_size;
    u32 refcount;
    bool pinned;
    bool installed;
};

struct PkgDatabase
{
    InstalledPkg entries[kMaxPkgEntries];
    u32 count;
    u64 tx_generation;
};

/// Callback supplying a read-only view of the raw payload bytes for `entry`.
using PkgPayloadProvider = bool (*)(const PkgEntry& entry, const u8** out_data, u32* out_len, void* ctx);

/// Transactional backing-store callbacks used by `InstallFromPlan`,
/// `UpgradePackage`, and `RemovePackage`. Any callback pointer may be null.
struct PkgStoreOps
{
    bool (*stage_write)(const PkgEntry& entry, const u8* payload, u32 payload_len, void* ctx);
    bool (*commit)(void* ctx);
    void (*rollback)(void* ctx);
    bool (*erase)(const char* pkg_name, void* ctx);
    void* ctx;
};

/// Reset a `PkgDatabase` instance to empty.
void InitPkgDatabase(PkgDatabase& db);

/// Count currently installed packages.
u32 CountInstalledPkgs(const PkgDatabase& db);

/// Locate an installed package record by exact name, or nullptr if not installed.
const InstalledPkg* FindInstalledPkg(const PkgDatabase& db, const char* pkg_name);

/// Return true iff at least one OTHER installed package lists `pkg_name` in its `deps`.
/// If `out_dependent_count != nullptr`, writes the number of direct dependents.
bool HasActiveDependents(const PkgDatabase& db, const char* pkg_name, u32* out_dependent_count = nullptr);

/// Pin or unpin an installed package (requires `kCapPkgInstall`). Pinned packages
/// cannot be removed directly or via cascade.
PkgMgrStatus SetPkgPinned(PkgDatabase& db, const security::session::SessionManager& session_mgr, const char* pkg_name,
                          bool pinned);

/// Transactionally install (or upgrade) every package in `plan` from verified `index`.
/// Enforces `kCapPkgInstall`, verifies EVERY payload's SHA-256 digest before staging
/// or committing, stages via `store->stage_write`, commits via `store->commit`, and
/// invokes `store->rollback` with zero DB mutation on any digest mismatch or store error.
PkgMgrStatus InstallFromPlan(PkgDatabase& db, const security::session::SessionManager& session_mgr,
                             const PkgIndex& index, const PkgInstallPlan& plan, PkgPayloadProvider provider,
                             void* provider_ctx, const PkgStoreOps* store = nullptr);

/// Plan and transactionally upgrade an already-installed package `pkg_name` to a
/// strictly newer version in verified `index`. Rejects downgrades, same-version
/// no-ops, incompatible dependents, digest mismatches, and store failures atomically.
PkgMgrStatus UpgradePackage(PkgDatabase& db, const security::session::SessionManager& session_mgr,
                            const PkgIndex& index, const char* pkg_name, PkgPayloadProvider provider,
                            void* provider_ctx, const PkgStoreOps* store = nullptr, PkgInstallPlan* out_plan = nullptr);

/// Remove `pkg_name` from `db` (requires `kCapPkgInstall`).
/// Refuses removal with `HasDependents` if any other installed package depends on it,
/// unless `force_cascade == true`, in which case the entire reverse-dependency closure
/// is checked for pins and removed in deterministic reverse topological order.
PkgMgrStatus RemovePackage(PkgDatabase& db, const security::session::SessionManager& session_mgr, const char* pkg_name,
                           bool force_cascade, const PkgStoreOps* store = nullptr, u32* out_removed_count = nullptr);

/// Wave 21 Track 16 boot self-test covering authenticated RDP server handshake,
/// lock-screen streaming suspension, dirty-tile diff/RLE pixel parity, Fast-Path
/// input replay, and transactional `duet-pkg` install/rollback/cascade removal.
void MultiuserPkgRdpSrvSelfTest();

} // namespace duetos::fs::pkg
