#pragma once

#include "proc/process.h"
#include "security/auth.h"
#include "util/types.h"

/*
 * DuetOS elevation grace cache.
 *
 * Positive-duration broker grants are generation-tagged Process
 * leases. This fixed table caches only the metadata needed to reuse
 * a live lease without prompting again. The Process deadline is the
 * authority boundary for a lease that simply runs out: a row past its
 * deadline is dropped without touching the Process, which expires its
 * own lease lazily under its cap lock.
 *
 * Every row records the session generation, the account and the Process
 * that was approved. A row is reused only for that same triple, and
 * every way a row can leave the table while its lease may still be live
 * (session change, role removal, eviction, init, explicit expiry)
 * revokes the lease with it, so a broker lease never outlives its row.
 * Cache capacity therefore bounds the number of concurrently live
 * broker leases: evicting the earliest-deadline row revokes its lease.
 *
 * Every cache operation is serialized by one spinlock. When both
 * locks are needed, the order is grace lock -> AuthorizationContext lock;
 * Process capability helpers never call back into this cache.
 * Task context only; never IRQ context.
 */

namespace duetos::security
{

constexpr u32 kGraceCacheCapacity = 64;

struct GraceEntry
{
    u64 pid;
    duetos::core::Cap cap;
    u64 deadline_ns;
    u64 generation; // lease generation installed on the Process
    bool in_use;
    u64 session_generation;                // AuthSessionSnapshot::generation that approved it
    duetos::core::Process* process;        // non-owning; cleared by GraceCacheForgetProcess at teardown
    char user[duetos::core::kAuthNameMax]; // account that passed the role + password gate
};

void GraceCacheInit();
bool GraceCacheLookup(u64 pid, duetos::core::Cap cap);

/// Re-publish a live lease row for `process`/`cap` only if it was granted under
/// `session_generation` to `user`. A row from any other session or user is revoked.
bool GraceCacheTryGrant(duetos::core::Process* process, duetos::core::Cap cap, u64 session_generation,
                        const char* user);

/// Install a positive-duration Process lease and its row, owned by
/// (`session_generation`, `user`). Refused for a session older than the last
/// GraceCacheRevokeSession, and refused when `revoke_epoch` is no longer the
/// current GraceCacheRevokeEpoch (a user/all revoke ran since the caller took it).
bool GraceCacheGrantLease(duetos::core::Process* process, duetos::core::Cap cap, u32 lifetime_seconds,
                          u64 session_generation, const char* user, u64 revoke_epoch);

/// Snapshot taken BEFORE the role gate and passed to GraceCacheGrantLease.
u64 GraceCacheRevokeEpoch();

/// Drop the row and revoke its Process lease. Must not be called with the
/// Process cap lock held (order: grace lock -> cap lock).
void GraceCacheExpire(u64 pid, duetos::core::Cap cap);
void GraceCacheExpirePid(u64 pid);

/// Session-change hook (auth.h AuthSetSessionChangeHook): revoke every lease and
/// row granted under a session generation below `current_session_generation`,
/// and refuse any later install for such a generation.
void GraceCacheRevokeSession(u64 current_session_generation);

/// Revoke every lease and row granted to `user` (RBAC membership removed). Over-
/// revokes when another role still grants the cap: the user is prompted again.
void GraceCacheRevokeUser(const char* user);

/// Revoke every broker lease and row without raising the session floor (RBAC
/// table replaced wholesale).
void GraceCacheRevokeAll();

/// Drop every row naming `process` without touching its leases. Process runtime
/// teardown and self-tests call it before the Process can be reclaimed / reused.
void GraceCacheForgetProcess(const duetos::core::Process* process);
u32 GraceCacheReap();
u32 GraceCacheLiveCount();
bool GraceCacheEntryAt(u32 idx, GraceEntry* out);
void GraceCacheSelfTest();

} // namespace duetos::security
