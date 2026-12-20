#pragma once

#include "proc/process.h"
#include "security/auth.h"
#include "util/types.h"

/*
 * DuetOS — Role-Based Access Control, v0.
 *
 * Roles are named bundles of `kCap*` bits with optional per-cap grace
 * duration overrides. They sit alongside `AuthRole` (`auth.h`, three
 * fixed levels: Guest / User / Admin) — `AuthRole` decides who can
 * log in and what baseline shell commands they can run; `Role`
 * decides which `kCap*` bits the elevation broker can grant to an
 * account, and for how long the grant stays cached.
 *
 * An account may be a member of multiple roles. The broker, when
 * asked to elevate to cap X, considers every role the account holds,
 * picks the FIRST one whose mask contains X, and uses that role's
 * grace override (or the default 5 min) for the cache entry.
 *
 * See wiki/security/RBAC-and-Elevation.md for the design.
 *
 * Context: kernel. All public role/membership queries, mutations, and
 * table commits are serialized by an internal SMP-safe IRQ-save
 * spinlock (`g_rbac_lock`). Allocation, Argon2id/AEAD sealing, VFS/backend
 * I/O, and logging always run outside `g_rbac_lock`.
 */

namespace duetos::security
{

constexpr u32 kRbacMaxRoles = 16;
constexpr u32 kRbacRoleNameMax = 24;

/// Default grace duration in seconds when a role does not override
/// for a specific cap. 300 = 5 minutes.
constexpr u32 kRbacDefaultGraceSeconds = 300;

/// Short bounded window for destructive capabilities whose built-in
/// policy should minimize ambient lifetime without making the
/// operator race a one-second deadline between shell commands.
constexpr u32 kRbacSensitiveGraceSeconds = 30;

/// Sentinel grace value meaning "no ambient lease." A capability
/// cannot be granted for zero time, so the broker fails closed.
constexpr u32 kRbacNoGrace = 0;

/// Maximum per-cap grace override (1 hour). Forever-allow is what a
/// role's cap-mask grants by default; it is intentionally NOT a per-
/// app knob (see CLAUDE.md design discussion).
constexpr u32 kRbacMaxGraceSeconds = 3600;

/// Stable handle into the role table. 0..kRbacMaxRoles-1 are the
/// live slots; kRbacRoleInvalid (== UINT32_MAX) is the "no match"
/// sentinel returned by lookups.
using RoleId = u32;
constexpr RoleId kRbacRoleInvalid = ~0u;

struct RolePolicy
{
    /// Cap bits this role can elevate to. A u64 bitmap, same shape
    /// as `CapSet::bits`. Bit `n` set means a member of this role
    /// can elevate to cap `n` (i.e. `kCap*` enumerator value `n`).
    u64 cap_mask;

    /// Per-cap grace override. `grace_seconds[c]` is the cache
    /// lifetime for cap `c` once elevated under this role. A value
    /// of `0xFFFF` (the sentinel) means "use kRbacDefaultGraceSeconds";
    /// `kRbacNoGrace` (== 0) means "deny ambient elevation"; any other value
    /// is the literal cache lifetime in seconds (clamped to
    /// kRbacMaxGraceSeconds).
    static constexpr u16 kUseDefault = 0xFFFF;
    u16 grace_seconds[duetos::core::kCapCount];
};

struct Role
{
    char name[kRbacRoleNameMax];
    RolePolicy policy;
    bool in_use;
};

/// Account-to-role membership. Each account row carries a bitmap
/// indicating which roles it belongs to. We store this here (rather
/// than on `AuthAccount` in `auth.cpp`) so the RBAC slice can grow
/// independently of the auth table layout — they are joined by
/// account name, lazily, in the broker.
struct AccountMembership
{
    char username[duetos::core::kAuthNameMax];
    u32 role_mask; // bit i set => member of role with RoleId == i
    bool in_use;
};

/// Seed the built-in role table:
///   root       — every defined kCap*; 30-second kCapNetAdmin lease.
///   developer  — FsRead, FsWrite, SpawnThread, Debug, SerialConsole, Input
///                (kCapFsWrite override: 30 min)
///   netop      — Net, NetAdmin, FsRead (30-second kCapNetAdmin lease)
///   auditor    — FsRead, SerialConsole, Input
///   sandbox    — empty mask (explicit deny role)
///
/// Idempotent — re-seeding wipes any runtime-added roles. Also seeds
/// default memberships: `admin` → root; `guest` → sandbox. Memberships
/// follow accounts: RbacAddMembership refuses names that are not current
/// accounts, and AuthAddUser / AuthDeleteUser drop every row for the name.
///
/// Caller: kernel/core/boot_bringup.cpp, after AuthInit() so the default
/// memberships have account rows to bind to.
void RbacInit();

/// Look up a role by name. Returns kRbacRoleInvalid on miss.
RoleId RbacFindRole(const char* name);

/// Read-only view of a role. Returns false on invalid id.
bool RbacGetRole(RoleId id, Role* out);

/// Register a new role (persists to the sealed store once initialized).
/// Returns the assigned RoleId, or kRbacRoleInvalid if the table is full,
/// the name duplicates an existing entry, or the name is empty / over-long.
/// Caller-side admin gating is enforced by the shell command, not here.
RoleId RbacRegisterRole(const char* name, const RolePolicy& policy);

/// Alias for RbacRegisterRole.
RoleId RbacAddRole(const char* name, const RolePolicy& policy);

/// Add a user to a role. Returns false if the user has no account, the
/// role doesn't exist, the membership table is full, or the account changed
/// while the grant was made: the account's identity
/// (duetos::core::AuthAccountIdentity) is read before the add and again after
/// it, and a grant that a `userdel` + `useradd` of the name raced onto a new
/// account is undone. Until that second read the bit is pending: invisible to
/// elevation, membership queries and every save, so the undo never needs a
/// save. Returns true with the grant live for this boot only (nothing saved)
/// while duetos::core::AuthAccountTableBlocked().
bool RbacAddMembership(const char* username, RoleId role);

/// Outcome of RbacRemoveAllMemberships.
enum class RbacPurgeResult : u8
{
    NoRows,        ///< nothing to remove and no earlier purge outstanding
    Purged,        ///< rows removed (if any) and the store holds the result
    PersistFailed, ///< live table is clean but the store could not be rewritten
};

/// Drop every role membership held by `username` (AuthAddUser and
/// AuthDeleteUser call this outside g_auth_lock). Persists when a row was
/// removed and RBAC is initialised. When a persist fails the name is marked
/// "purge pending": the next call for it (and any later successful save)
/// retries, and AuthAddUser refuses to create the account until the store is
/// clean, so the old row cannot be inherited after a reboot. While the durable
/// RBAC.DUE store is attached but blocked this boot, every call returns
/// PersistFailed even with no live row: the store's rows were never loaded, so
/// no name can be shown clean, and AuthAddUser refuses every new account.
/// While duetos::core::AuthAccountTableBlocked() no save is made, so a purge
/// that removed a row (or retried a pending one) returns PersistFailed and
/// marks the name: the store still holds the durable account's rows, and the
/// mark makes the first create of the name after the auth store is replaced
/// rewrite RBAC.DUE first.
RbacPurgeResult RbacRemoveAllMemberships(const char* username);

/// Drop every membership whose username has no account (AuthAccountExists)
/// and persist the result. Returns the number of names dropped. Call after
/// the account table is final: RbacInit (AuthInit runs first) and after the
/// durable RBAC store is restored, only when the durable auth store was
/// restored too, otherwise auth's seeded defaults would delete real rows.
u32 RbacPruneOrphanMemberships();

/// True while `username` has a membership change that is live but not yet in
/// the store (a purge or a role removal whose save failed). The next purge for
/// the name retries the save; a successful save clears every mark set before
/// it exported the live table (a mark set while it ran is kept).
bool RbacPurgePending(const char* username);

/// Outcome of RbacRemoveMembership.
enum class RbacRemoveResult : u8
{
    NotMember,     ///< the account did not hold the role: nothing changed
    Removed,       ///< role cleared; the store holds the result (or RBAC is not initialised yet)
    PersistFailed, ///< role cleared in the live table, but the store still holds it (purge pending)
};

/// Remove a user from a role. Idempotent on a clean state — removing the
/// last role leaves the user with an empty role_mask; the broker will deny
/// every elevation request. The live table changes even when the save fails
/// (PersistFailed): the role is gone for this boot and the name is marked
/// purge pending, because the store would restore the role at the next boot.
RbacRemoveResult RbacRemoveMembership(const char* username, RoleId role);

/// True iff the named account belongs to the role.
bool RbacIsMember(const char* username, RoleId role);

/// Lookup: which roles does this account hold? Returns the
/// role_mask; 0 means "no roles" (broker denies every request).
u32 RbacAccountRoleMask(const char* username);

/// Broker query: can this account elevate to `cap` via ANY of its
/// roles? `*out_role` receives the role that grants it (the FIRST
/// matching role in id order), and `*out_grace_seconds` receives
/// the cache lifetime that role assigns to this cap (defaulting to
/// kRbacDefaultGraceSeconds when the role doesn't override). On
/// "no role grants this cap", returns false and leaves the outputs
/// untouched.
bool RbacResolveElevation(const char* username, duetos::core::Cap cap, RoleId* out_role, u32* out_grace_seconds);

/// Total live role count.
u32 RbacRoleCount();

/// Total live account-membership count.
u32 RbacMembershipCount();

/// Iteration support for the `roles` shell command.
bool RbacRoleAt(u32 idx, Role* out);

/// Boot self-test — verifies the built-in roles seed correctly,
/// memberships round-trip, and the resolve path returns the
/// expected role/grace pair for representative cap requests on
/// known accounts. Panics on mismatch (cap policy is load-bearing).
void RbacSelfTest();

/// Self-test only: clear `role` from `username`'s mask under g_rbac_lock WITHOUT
/// persisting and WITHOUT revoking leases or grace rows. Lets a boot self-test
/// model "the role is gone but no revoke has run yet" (the window the broker's
/// role gate must close on its own). Returns true when a bit was cleared.
bool RbacSelfTestDropRoleNoRevoke(const char* username, RoleId role);

// ---------------------------------------------------------------------
// Persistence bridge — see wiki/security/Persistence.md.
//
// Mirrors the AuthExportSnapshot / AuthImportSnapshot shape: an RBAC
// snapshot encodes the current role table + the membership table
// into a single Argon2id-KEK + ChaCha20-Poly1305 envelope. The boot
// path's "writable-FS slice" will land both auth + RBAC snapshots in
// /system/secrets/.
//
// Account-name strings inside memberships are byte-preserved so a
// future cross-snapshot import order (RBAC before Auth) doesn't
// dangle — the memberships still bind by name, the auth slice just
// hasn't filled the matching account rows yet.
// ---------------------------------------------------------------------

struct RbacSnapshotParams
{
    u32 memory_kib;
    u32 time_cost;
    u32 parallelism;
};

/// Maximum encoded envelope size for the current role + membership
/// table. Returns 0 when both are empty. Use to size the buffer
/// passed to RbacExportSnapshot.
u32 RbacSnapshotEncodedSize();

/// Encode the live role + membership tables into `out`. The buffer
/// must be at least RbacSnapshotEncodedSize() bytes. Returns false
/// on parameter validation failure or KEK-derivation failure.
bool RbacExportSnapshot(const char* password, const RbacSnapshotParams& params, u8* out, u32 out_capacity,
                        u32* out_len);

/// Decode an envelope and atomically replace the live role +
/// membership tables. Returns false on malformed header, MAC
/// mismatch, version mismatch, or wrong password.
bool RbacImportSnapshot(const char* password, const u8* in, u32 in_len);

/// Boot self-test for the RBAC snapshot round-trip: exports the
/// seeded role table + memberships, mutates one row, imports back,
/// verifies the mutation was reverted, and verifies sealed persistence
/// survives a simulated reboot (`RbacInit` reload). Panics on regression.
void RbacSnapshotSelfTest();

// ---------------------------------------------------------------------
// Sealed persistence stores:
//   - Installed system volume: /RBAC.DUE next to /AUTH.DUE (sealed under
//     K_rbac = HKDF-SHA256(install_id, IRK, "duetos/seal/v1/rbac") with
//     TPM NV rollback counter kNvIndexRbacRollbackCounter).
//   - No installed system volume: RAM-only /system/secrets/rbac.duet
//     sealed under a per-boot CSPRNG random key (never a constant key).
// ---------------------------------------------------------------------

inline constexpr const char* kRbacPersistedPath = "/system/secrets/rbac.duet";

struct RbacPersistenceBackend
{
    bool (*read)(const char* path, u8* out, u32 cap, u32* out_len, void* ctx);
    bool (*write)(const char* path, const u8* data, u32 len, void* ctx);
    const char* (*seal_key)(void* ctx);
    void* ctx;
};

/// Install (or reset with nullptr) a custom persistence backend for the
/// RAM-only RBAC snapshot store (ignored once a durable sealed store is
/// attached or marked unavailable).
void RbacSetPersistenceBackend(const RbacPersistenceBackend* backend);

/// Seal and write the live role + membership tables to the active store.
/// Returns true on success. Refuses (false, nothing written) while
/// duetos::core::AuthAccountTableBlocked(): the account table is then RAM-only
/// seeded defaults, and a row written for a seeded name would apply to the
/// durable account of that name at the next good boot. Every RBAC change in
/// that state is RAM-only until an admin replaces the auth store.
bool RbacSavePersisted();

/// RbacSavePersisted that, on success, also retires the purge-pending marks
/// the write covers (RbacPurgePending). AuthReplaceUnreadableStore calls it to
/// write the changes held in RAM while the auth table was blocked.
bool RbacSyncPersisted();

/// Read, authenticate, and atomically import the persisted sealed RBAC
/// snapshot. Returns false (leaving live tables untouched) if absent,
/// tampered, or malformed.
bool RbacLoadPersisted();

/// True when RBAC persistence is blocked this boot (unreadable/rolled-back
/// RBAC.DUE, or SEALKEY.DAT could not be unlocked). Store stays RAM-only.
bool RbacPersistenceBlocked();

/// What the durable sealed RBAC store's load found.
enum class RbacSealedLoad : u8
{
    NoStore,      // nothing committed yet: seal the live table into RBAC.DUE
    Ok,           // authenticated plaintext payload returned
    Unreadable,   // RBAC.DUE exists and does not authenticate
    RolledBack,   // RBAC.DUE epoch != TPM counter (or deleted after counter moved)
    CounterError, // counter-bound store and TPM counter failed
    IoError,      // volume I/O error
};

/// Durable sealed store callbacks installed by security/seal_boot.cpp.
/// Callbacks run under g_rbac_persist_mutex, never under g_rbac_lock.
struct RbacSealedStore
{
    RbacSealedLoad (*load)(void* ctx, u8* plain, u32 cap, u32* out_len);
    bool (*save)(void* ctx, const u8* plain, u32 len);
    void* ctx;
};

enum class RbacSealedAttach : u8
{
    Restored,        // RBAC.DUE was authenticated and adopted
    Migrated,        // no RBAC.DUE yet: sealed the live table into RBAC.DUE
    Blocked,         // RBAC.DUE exists but cannot be used: RAM-only, kept
    MigrationFailed, // first RBAC.DUE write failed: RAM-only (deferred re-seal may retry)
};

/// Attach the durable RBAC.DUE store (boot, once SEALKEY.DAT is unlocked).
/// Once attached, RBAC.DUE is the sole save/load target; the RAM-only store
/// and its per-boot key are wiped and never used again this boot. On NoStore,
/// seals the live role + membership table only (there was never a durable
/// constant-key store to migrate).
RbacSealedAttach RbacAttachSealedStore(const RbacSealedStore& store);

/// A durable sealed store exists (or system volume/key failed to unlock):
/// lock RBAC to RAM-only, wipe any RAM-only key/blob, refuse every save and
/// load, and never fall back to a constant key or RamVol.
void RbacSealedStoreUnavailable();

#if defined(DUETOS_HOST_TEST)
/// Host tests only: reset durable sealed attach state (simulated power cycle).
void RbacSealedResetForTest();
/// Host tests only: wipe and rotate the per-boot RAM-only random seal key.
void RbacResetBootKeyForTest();
/// Host tests only: true iff the per-boot RAM-only seal key is currently live.
bool RbacBootKeyReadyForTest();
/// Host tests only: add a membership row WITHOUT the account-exists check,
/// the way an older sealed store or a purge lost to a crash leaves one.
bool RbacInjectStaleMembershipForTest(const char* username, RoleId role);
/// Host tests only: run `hook` (nullptr = none) inside every tracked save, after
/// the store write and before its pending purge marks are retired, so a test
/// can land a concurrent failed purge in that window.
void RbacSetAfterTrackedSaveHookForTest(void (*hook)());
/// Host tests only: run `hook` (nullptr = none) inside every RbacAddMembership,
/// outside g_rbac_lock: stage 0 right after the account identity is captured,
/// stage 1 right after the (still pending) add, before the identity re-check.
void RbacSetGrantRaceHookForTest(void (*hook)(u32 stage));
#endif

/// Clear the built-in persisted sealed store (test helper for simulating a
/// clean first boot).
void RbacClearPersistedForTest();

} // namespace duetos::security
