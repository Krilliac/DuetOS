/*
 * DuetOS — Role-Based Access Control, v0.
 *
 * See rbac.h for the public contract and the design rationale.
 */

#include "security/rbac.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "crypto/wipe.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "security/persistence.h"
#if !defined(DUETOS_HOST_TEST)
#include "security/grace.h"
#endif
#include "security/rbac_internal.h"
#include "sync/lockdep.h"
#include "sync/spinlock.h"
#include "util/random.h"
#include "util/string.h"
#include "util/types.h"

namespace duetos::security
{

using duetos::core::Cap;
using duetos::core::kCapCount;
using duetos::core::kCapNone;
using duetos::core::Panic;
using duetos::core::StrEqual;
using duetos::core::StrLen;

namespace
{

constexpr u32 kRbacMaxMemberships = duetos::core::kAuthMaxAccounts;

// Two simple in-memory tables. The role table is small enough that
// every lookup is a linear scan; same for memberships. v0 is fixed
// size, never grows past these bounds.
//
// All accesses to `g_roles`, `g_memberships`, `g_initialized`, and
// `g_persist_suspended` are serialized by `g_rbac_lock`.
//
// LOCKING CONTRACT: NEVER log (`KLOG_*`, `SerialWrite`), NEVER call
// `KMalloc`/`KFree`, NEVER invoke `Panic`/`KASSERT`, and NEVER perform
// Argon2id/crypto or VFS/backend I/O while holding `g_rbac_lock`.
constinit sync::SpinLock g_rbac_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};

Role g_roles[kRbacMaxRoles];
AccountMembership g_memberships[kRbacMaxMemberships];
bool g_initialized = false;
bool g_persist_suspended = false;

void StrCopy(char* dst, const char* src, u32 cap)
{
    u32 i = 0;
    for (; i + 1 < cap && src[i] != '\0'; ++i)
        dst[i] = src[i];
    dst[i] = '\0';
}

void PolicyInitDefaults(RolePolicy& p, u64 mask)
{
    p.cap_mask = mask;
    for (u32 c = 0; c < kCapCount; ++c)
        p.grace_seconds[c] = RolePolicy::kUseDefault;
}

RoleId FindRoleLocked(const char* name)
{
    if (name == nullptr)
        return kRbacRoleInvalid;
    for (u32 i = 0; i < kRbacMaxRoles; ++i)
    {
        if (g_roles[i].in_use && StrEqual(g_roles[i].name, name))
            return i;
    }
    return kRbacRoleInvalid;
}

RoleId AllocRoleSlotLocked()
{
    for (u32 i = 0; i < kRbacMaxRoles; ++i)
    {
        if (!g_roles[i].in_use)
            return i;
    }
    return kRbacRoleInvalid;
}

u32 AllocMembershipSlotLocked()
{
    for (u32 i = 0; i < kRbacMaxMemberships; ++i)
    {
        if (!g_memberships[i].in_use)
            return i;
    }
    return ~0u;
}

u32 FindMembershipLocked(const char* username)
{
    if (username == nullptr)
        return ~0u;
    for (u32 i = 0; i < kRbacMaxMemberships; ++i)
    {
        if (g_memberships[i].in_use && StrEqual(g_memberships[i].username, username))
            return i;
    }
    return ~0u;
}

// Role bits RbacAddMembership has set in the live table but not yet tied to the
// account it checked: the account-identity re-check runs after the add, outside
// g_rbac_lock (lock order). A pending bit is invisible: no export (so no save,
// by any caller, can write it), no elevation, no membership query. Undoing one
// therefore changes RAM only: a failed undo save cannot leave a grant meant for
// a deleted account in the store for a recreated one. A purge, a role removal or
// a table import cancels the entries it overrides (the owner then leaves the
// table alone and fails).
//
// A call that confirms its grant (the name is still the account it captured)
// marks every other entry for the same name and bit keep_bit: the bit now
// belongs to the current account, so a stale call (one that captured an earlier
// account of the name and lost the race to a userdel + useradd) must not undo
// it. A keep_bit entry no longer hides the bit, so the confirming call's save
// writes it, and a later call sees the bit as already granted. Guarded by
// g_rbac_lock.
struct PendingGrant
{
    char username[duetos::core::kAuthNameMax];
    u32 role_bit;
    u64 ticket; // identifies the owning call; a cancelled entry is !in_use
    bool in_use;
    bool keep_bit; // another call confirmed the bit for the current account
};
constexpr u32 kRbacMaxPendingGrants = 8;
PendingGrant g_pending_grants[kRbacMaxPendingGrants];
u64 g_pending_grant_ticket = 0;

// Bits still hidden for `username`: pending entries no call has confirmed yet.
u32 PendingGrantMaskLocked(const char* username)
{
    u32 mask = 0;
    for (u32 i = 0; i < kRbacMaxPendingGrants; ++i)
    {
        const PendingGrant& g = g_pending_grants[i];
        if (g.in_use && !g.keep_bit && StrEqual(g.username, username))
            mask |= g.role_bit;
    }
    return mask;
}

// A call confirmed `bit` for the account that now holds `username`: the other
// entries for that bit stop hiding it and their owners never clear it.
void KeepPendingGrantsLocked(const char* username, u32 bit)
{
    for (u32 i = 0; i < kRbacMaxPendingGrants; ++i)
    {
        PendingGrant& g = g_pending_grants[i];
        if (g.in_use && (g.role_bit & bit) != 0 && StrEqual(g.username, username))
            g.keep_bit = true;
    }
}

// The roles a row grants: its mask without bits still pending.
u32 VisibleMaskLocked(const AccountMembership& m)
{
    return m.role_mask & ~PendingGrantMaskLocked(m.username);
}

// Drop the pending entries for `username` (every name when nullptr) whose bit is
// in `bits`: the live bits they stand for were just overridden.
void CancelPendingGrantsLocked(const char* username, u32 bits)
{
    for (u32 i = 0; i < kRbacMaxPendingGrants; ++i)
    {
        PendingGrant& g = g_pending_grants[i];
        if (g.in_use && (g.role_bit & bits) != 0 && (username == nullptr || StrEqual(g.username, username)))
            g = PendingGrant{};
    }
}

RoleId RegisterRoleLocked(const char* name, const RolePolicy& policy, bool* out_should_persist)
{
    if (out_should_persist != nullptr)
        *out_should_persist = false;
    if (name == nullptr || name[0] == '\0')
        return kRbacRoleInvalid;
    if (StrLen(name) >= kRbacRoleNameMax)
        return kRbacRoleInvalid;
    if (FindRoleLocked(name) != kRbacRoleInvalid)
        return kRbacRoleInvalid;
    const RoleId slot = AllocRoleSlotLocked();
    if (slot == kRbacRoleInvalid)
        return kRbacRoleInvalid;
    Role& r = g_roles[slot];
    StrCopy(r.name, name, kRbacRoleNameMax);
    r.policy = policy;
    r.in_use = true;
    if (out_should_persist != nullptr)
        *out_should_persist = g_initialized && !g_persist_suspended;
    return slot;
}

bool AddMembershipLocked(const char* username, RoleId role, bool* out_should_persist)
{
    if (out_should_persist != nullptr)
        *out_should_persist = false;
    if (username == nullptr || username[0] == '\0')
        return false;
    if (role >= kRbacMaxRoles || role >= 32u || !g_roles[role].in_use)
        return false;
    u32 idx = FindMembershipLocked(username);
    if (idx == ~0u)
    {
        idx = AllocMembershipSlotLocked();
        if (idx == ~0u)
            return false;
        AccountMembership& m = g_memberships[idx];
        StrCopy(m.username, username, duetos::core::kAuthNameMax);
        m.role_mask = 0;
        m.in_use = true;
    }
    g_memberships[idx].role_mask |= (1u << role);
    if (out_should_persist != nullptr)
        *out_should_persist = g_initialized && !g_persist_suspended;
    return true;
}

bool RemoveAllMembershipsLocked(const char* username, bool* out_should_persist)
{
    if (out_should_persist != nullptr)
        *out_should_persist = false;
    const u32 idx = FindMembershipLocked(username);
    if (idx == ~0u)
        return false;
    CancelPendingGrantsLocked(username, ~0u);
    g_memberships[idx] = AccountMembership{};
    if (out_should_persist != nullptr)
        *out_should_persist = g_initialized && !g_persist_suspended;
    return true;
}

// Names whose membership purge could not be written to the store. The live
// table is already purged, so any later successful save repairs the store;
// until one succeeds, an account of that name must not be created (it would
// inherit the old row after a reboot). A full list sets the overflow flag,
// which treats every name as pending. Each mark carries the mark sequence
// number current when it was (last) set, so a save retires only marks older
// than its export (SaveTracked). Guarded by g_rbac_lock.
char g_purge_pending[kRbacMaxMemberships][duetos::core::kAuthNameMax];
u64 g_purge_pending_seq[kRbacMaxMemberships];
u32 g_purge_pending_count = 0;
bool g_purge_pending_overflow = false;
u64 g_purge_overflow_seq = 0;
u64 g_purge_mark_seq = 0;

#if defined(DUETOS_HOST_TEST)
void (*g_after_tracked_save_hook)() = nullptr;
void (*g_grant_race_hook)(u32 stage) = nullptr;
#endif

bool PurgePendingLocked(const char* username)
{
    if (g_purge_pending_overflow)
        return true;
    for (u32 i = 0; i < g_purge_pending_count; ++i)
    {
        if (StrEqual(g_purge_pending[i], username))
            return true;
    }
    return false;
}

void PurgePendingAddLocked(const char* username)
{
    const u64 seq = ++g_purge_mark_seq;
    for (u32 i = 0; i < g_purge_pending_count; ++i)
    {
        if (StrEqual(g_purge_pending[i], username))
        {
            g_purge_pending_seq[i] = seq; // re-marked after a newer removal
            return;
        }
    }
    if (g_purge_pending_count >= kRbacMaxMemberships)
    {
        g_purge_pending_overflow = true;
        g_purge_overflow_seq = seq;
        return;
    }
    StrCopy(g_purge_pending[g_purge_pending_count], username, duetos::core::kAuthNameMax);
    g_purge_pending_seq[g_purge_pending_count] = seq;
    ++g_purge_pending_count;
}

// RbacSavePersisted that retires pending purges on success. A mark is set only
// after the live-table change it records, so a mark no newer than `cutoff`
// (read before the save exports the live table) is in the store just written.
// A mark set while the save ran (a concurrent purge whose own save failed) may
// record a change the export missed: it is kept for the next save.
bool SaveTracked()
{
    u64 cutoff = 0;
    {
        sync::SpinLockGuard guard(g_rbac_lock);
        cutoff = g_purge_mark_seq;
    }
    const bool ok = RbacSavePersisted();
#if defined(DUETOS_HOST_TEST)
    if (g_after_tracked_save_hook != nullptr)
        g_after_tracked_save_hook();
#endif
    if (!ok && duetos::core::AuthAccountTableBlocked())
    {
        // Not a store failure: RbacSavePersisted refuses every write while the
        // auth table is blocked. The caller's marks stay set for the RBAC sync
        // that AuthReplaceUnreadableStore runs.
        KLOG_WARN("security", "rbac: change kept for this boot only: the auth store is unusable, RBAC.DUE not written");
    }
    if (ok)
    {
        sync::SpinLockGuard guard(g_rbac_lock);
        u32 kept = 0;
        for (u32 i = 0; i < g_purge_pending_count; ++i)
        {
            if (g_purge_pending_seq[i] <= cutoff)
                continue;
            if (kept != i)
            {
                StrCopy(g_purge_pending[kept], g_purge_pending[i], duetos::core::kAuthNameMax);
                g_purge_pending_seq[kept] = g_purge_pending_seq[i];
            }
            ++kept;
        }
        g_purge_pending_count = kept;
        if (g_purge_pending_overflow && g_purge_overflow_seq <= cutoff)
            g_purge_pending_overflow = false;
    }
    return ok;
}

RoleId SeedRootLocked()
{
    RolePolicy p{};
    u64 mask = 0;
    for (u32 c = 1; c < kCapCount; ++c)
        mask |= (1ULL << c);
    PolicyInitDefaults(p, mask);
    // Destructive firewall changes get a deliberately short window.
    // Zero would deny ambient elevation entirely, so it is reserved
    // for custom roles that intend that fail-closed policy.
    p.grace_seconds[duetos::core::kCapNetAdmin] = kRbacSensitiveGraceSeconds;
    // Writing a P-state MSR is a physical-state change, so it gets the
    // same deliberately-short ambient window as a destructive firewall
    // change rather than the default one.
    p.grace_seconds[duetos::core::kCapPowerTune] = kRbacSensitiveGraceSeconds;
    return RegisterRoleLocked("root", p, nullptr);
}

RoleId SeedDeveloperLocked()
{
    RolePolicy p{};
    const u64 mask = (1ULL << duetos::core::kCapFsRead) | (1ULL << duetos::core::kCapFsWrite) |
                     (1ULL << duetos::core::kCapSpawnThread) | (1ULL << duetos::core::kCapDebug) |
                     (1ULL << duetos::core::kCapSerialConsole) | (1ULL << duetos::core::kCapInput);
    PolicyInitDefaults(p, mask);
    // Long-running builds: 30 min grace on file writes.
    p.grace_seconds[duetos::core::kCapFsWrite] = 1800;
    return RegisterRoleLocked("developer", p, nullptr);
}

RoleId SeedNetopLocked()
{
    RolePolicy p{};
    const u64 mask =
        (1ULL << duetos::core::kCapNet) | (1ULL << duetos::core::kCapNetAdmin) | (1ULL << duetos::core::kCapFsRead);
    PolicyInitDefaults(p, mask);
    p.grace_seconds[duetos::core::kCapNetAdmin] = kRbacSensitiveGraceSeconds;
    return RegisterRoleLocked("netop", p, nullptr);
}

RoleId SeedAuditorLocked()
{
    RolePolicy p{};
    const u64 mask = (1ULL << duetos::core::kCapFsRead) | (1ULL << duetos::core::kCapSerialConsole) |
                     (1ULL << duetos::core::kCapInput);
    PolicyInitDefaults(p, mask);
    return RegisterRoleLocked("auditor", p, nullptr);
}

RoleId SeedSandboxLocked()
{
    RolePolicy p{};
    PolicyInitDefaults(p, 0);
    return RegisterRoleLocked("sandbox", p, nullptr);
}

} // namespace

RoleId RbacFindRole(const char* name)
{
    if (name == nullptr)
        return kRbacRoleInvalid;
    sync::SpinLockGuard guard(g_rbac_lock);
    return FindRoleLocked(name);
}

bool RbacGetRole(RoleId id, Role* out)
{
    if (id >= kRbacMaxRoles || out == nullptr)
        return false;
    sync::SpinLockGuard guard(g_rbac_lock);
    if (!g_roles[id].in_use)
        return false;
    *out = g_roles[id];
    return true;
}

RoleId RbacRegisterRole(const char* name, const RolePolicy& policy)
{
    if (name == nullptr || name[0] == '\0')
        return kRbacRoleInvalid;
    if (StrLen(name) >= kRbacRoleNameMax)
        return kRbacRoleInvalid;

    RoleId slot = kRbacRoleInvalid;
    bool should_persist = false;
    {
        sync::SpinLockGuard guard(g_rbac_lock);
        slot = RegisterRoleLocked(name, policy, &should_persist);
    }
    if (slot != kRbacRoleInvalid && should_persist)
        (void)SaveTracked();
    return slot;
}

RoleId RbacAddRole(const char* name, const RolePolicy& policy)
{
    return RbacRegisterRole(name, policy);
}

bool RbacAddMembership(const char* username, RoleId role)
{
    if (username == nullptr || username[0] == '\0')
        return false;
    if (role >= kRbacMaxRoles)
        return false;
    // Shift-bound invariant checked before acquiring g_rbac_lock so KASSERT
    // never fires under the spinlock.
    KASSERT_WITH_VALUE(role < 32, "security/rbac", "role shift width overflow", static_cast<u64>(role));
    // Roles are granted to accounts, not to names: a row for a name with no
    // account would pass to whoever later creates it. Capture which account
    // the name is now; the add below must land on that same account.
    u64 account_id = 0;
    if (!duetos::core::AuthAccountIdentity(username, &account_id))
        return false;
#if defined(DUETOS_HOST_TEST)
    if (g_grant_race_hook != nullptr)
        g_grant_race_hook(0);
#endif

    const u32 bit = 1u << role;
    bool ok = false;
    bool should_persist = false;
    u32 slot = ~0u;
    u64 ticket = 0;
    {
        sync::SpinLockGuard guard(g_rbac_lock);
        const u32 idx = FindMembershipLocked(username);
        const bool already = idx != ~0u && (VisibleMaskLocked(g_memberships[idx]) & bit) != 0;
        if (!already)
        {
            for (u32 i = 0; i < kRbacMaxPendingGrants && slot == ~0u; ++i)
            {
                if (!g_pending_grants[i].in_use)
                    slot = i;
            }
        }
        if (already || slot != ~0u)
            ok = AddMembershipLocked(username, role, &should_persist);
        if (ok && slot != ~0u)
        {
            PendingGrant& g = g_pending_grants[slot];
            StrCopy(g.username, username, duetos::core::kAuthNameMax);
            g.role_bit = bit;
            g.ticket = ++g_pending_grant_ticket;
            g.in_use = true;
            g.keep_bit = false;
            ticket = g.ticket;
        }
    }
    if (!ok)
        return false;
#if defined(DUETOS_HOST_TEST)
    if (g_grant_race_hook != nullptr)
        g_grant_race_hook(1);
#endif

    // userdel + useradd of the same name may both have finished between the
    // capture and the add: the name is then another account, which must not
    // get this grant. A pending bit was never visible or exported, so undoing
    // it is a RAM-only change.
    u64 now_id = 0;
    const bool same_account = duetos::core::AuthAccountIdentity(username, &now_id) && now_id == account_id;
    bool landed = same_account;
    if (slot != ~0u)
    {
        sync::SpinLockGuard guard(g_rbac_lock);
        PendingGrant& g = g_pending_grants[slot];
        if (!g.in_use || g.ticket != ticket)
        {
            // A purge, role removal or import overrode the bit: leave the
            // table as that change left it.
            landed = false;
        }
        else
        {
            const bool kept = g.keep_bit;
            g = PendingGrant{};
            const u32 idx = FindMembershipLocked(username);
            if (same_account)
            {
                // The bit is now this account's grant: a stale call still
                // pending on it must not clear it when its own re-check fails.
                KeepPendingGrantsLocked(username, bit);
            }
            else if (!kept && idx != ~0u && (PendingGrantMaskLocked(username) & bit) == 0)
            {
                // Clear the bit unless another call's pending grant still
                // claims it, or another call confirmed it (kept): that call
                // already saved it for the account that holds the name now.
                g_memberships[idx].role_mask &= ~bit;
                if (g_memberships[idx].role_mask == 0)
                    g_memberships[idx] = AccountMembership{};
            }
        }
    }
    if (!landed)
        return false;
    if (should_persist)
        (void)SaveTracked();
    return true;
}

#if defined(DUETOS_HOST_TEST)
bool RbacInjectStaleMembershipForTest(const char* username, RoleId role)
{
    sync::SpinLockGuard guard(g_rbac_lock);
    return AddMembershipLocked(username, role, nullptr);
}

void RbacSetAfterTrackedSaveHookForTest(void (*hook)())
{
    g_after_tracked_save_hook = hook;
}

void RbacSetGrantRaceHookForTest(void (*hook)(u32 stage))
{
    g_grant_race_hook = hook;
}
#endif

RbacPurgeResult RbacRemoveAllMemberships(const char* username)
{
    if (username == nullptr || username[0] == '\0')
        return RbacPurgeResult::NoRows;
    bool removed = false;
    bool should_persist = false;
    bool pending = false;
    {
        sync::SpinLockGuard guard(g_rbac_lock);
        removed = RemoveAllMembershipsLocked(username, &should_persist);
        pending = PurgePendingLocked(username);
    }
#if !defined(DUETOS_HOST_TEST)
    // Revoke before the slow sealed-store write so a live lease does not
    // outlive the role for the duration of the persist.
    if (removed)
        GraceCacheRevokeUser(username);
#endif
    // RBAC.DUE attached but unusable this boot: the live table never held its
    // rows, so an empty live row proves nothing about the store, and no save can
    // rewrite it. Report the purge as not persisted even when nothing was
    // removed, or a recreated account would get the stored row at the next boot
    // that reads RBAC.DUE again.
    const bool store_blocked = rbac_internal::DurableStoreBlocked();
    // A purge that failed to persist earlier is retried here even when this
    // call removed nothing: the live table is clean but the store is not.
    if (store_blocked || (removed && should_persist) || pending)
    {
        if (store_blocked || !SaveTracked())
        {
            {
                sync::SpinLockGuard guard(g_rbac_lock);
                PurgePendingAddLocked(username);
            }
            return RbacPurgeResult::PersistFailed;
        }
    }
    return removed ? RbacPurgeResult::Purged : RbacPurgeResult::NoRows;
}

u32 RbacPruneOrphanMemberships()
{
    char names[kRbacMaxMemberships][duetos::core::kAuthNameMax] = {};
    u32 count = 0;
    {
        sync::SpinLockGuard guard(g_rbac_lock);
        for (u32 i = 0; i < kRbacMaxMemberships; ++i)
        {
            if (g_memberships[i].in_use)
                StrCopy(names[count++], g_memberships[i].username, duetos::core::kAuthNameMax);
        }
    }
    // Account lookups take the auth lock: never nested inside g_rbac_lock.
    u32 pruned = 0;
    for (u32 i = 0; i < count; ++i)
    {
        if (duetos::core::AuthAccountExists(names[i]))
        {
            names[i][0] = '\0';
            continue;
        }
        bool removed = false;
        {
            sync::SpinLockGuard guard(g_rbac_lock);
            removed = RemoveAllMembershipsLocked(names[i], nullptr);
        }
#if !defined(DUETOS_HOST_TEST)
        if (removed)
            GraceCacheRevokeUser(names[i]);
#endif
        if (removed)
            ++pruned;
        else
            names[i][0] = '\0';
    }
    if (pruned != 0)
    {
        bool initialized = false;
        {
            sync::SpinLockGuard guard(g_rbac_lock);
            initialized = g_initialized && !g_persist_suspended;
        }
        if (initialized && !SaveTracked())
        {
            // The store still holds these rows: an account created under one of
            // the names before the next boot must not inherit them.
            {
                sync::SpinLockGuard guard(g_rbac_lock);
                for (u32 i = 0; i < count; ++i)
                {
                    if (names[i][0] != '\0')
                        PurgePendingAddLocked(names[i]);
                }
            }
            KLOG_WARN("security", "rbac: pruned orphan memberships but the store could not be rewritten");
        }
    }
    return pruned;
}

bool RbacSyncPersisted()
{
    return SaveTracked();
}

bool RbacPurgePending(const char* username)
{
    if (username == nullptr || username[0] == '\0')
        return false;
    sync::SpinLockGuard guard(g_rbac_lock);
    return PurgePendingLocked(username);
}

RbacRemoveResult RbacRemoveMembership(const char* username, RoleId role)
{
    if (username == nullptr || username[0] == '\0')
        return RbacRemoveResult::NotMember;
    if (role >= kRbacMaxRoles)
        return RbacRemoveResult::NotMember;
    KASSERT_WITH_VALUE(role < 32, "security/rbac", "role shift width overflow", static_cast<u64>(role));

    bool changed = false;
    bool should_persist = false;
    {
        sync::SpinLockGuard guard(g_rbac_lock);
        const u32 idx = FindMembershipLocked(username);
        if (idx == ~0u)
            return RbacRemoveResult::NotMember;
        const u32 before = g_memberships[idx].role_mask;
        CancelPendingGrantsLocked(username, 1u << role);
        g_memberships[idx].role_mask &= ~(1u << role);
        if (g_memberships[idx].role_mask == 0)
        {
            // No remaining roles — free the slot so the table doesn't
            // accumulate dead rows after lots of remove/re-add cycles.
            g_memberships[idx].in_use = false;
        }
        changed = (before != g_memberships[idx].role_mask);
        should_persist = changed && g_initialized && !g_persist_suspended;
    }
#if !defined(DUETOS_HOST_TEST)
    // A lease must not outlive the role that approved it. After g_rbac_lock is
    // dropped (order: never g_rbac_lock -> g_grace_lock) and before the slow
    // sealed-store write. Over-revokes when another role still grants the cap:
    // the user is simply prompted again.
    if (changed)
        GraceCacheRevokeUser(username);
#endif
    if (!changed)
        return RbacRemoveResult::NotMember;
    // The role stays gone from the live table either way (fail toward less
    // authority). A store that still holds it would hand it back at the next
    // boot: mark the name like a failed purge so the next change for it, or any
    // later successful save, rewrites the store.
    if (should_persist && !SaveTracked())
    {
        {
            sync::SpinLockGuard guard(g_rbac_lock);
            PurgePendingAddLocked(username);
        }
        KLOG_WARN("security", "rbac: role removed for this boot but the store could not be rewritten");
        return RbacRemoveResult::PersistFailed;
    }
    return RbacRemoveResult::Removed;
}

bool RbacSelfTestDropRoleNoRevoke(const char* username, RoleId role)
{
    if (username == nullptr || username[0] == '\0' || role >= kRbacMaxRoles)
        return false;
    sync::SpinLockGuard guard(g_rbac_lock);
    const u32 idx = FindMembershipLocked(username);
    if (idx == ~0u)
        return false;
    const u32 before = g_memberships[idx].role_mask;
    CancelPendingGrantsLocked(username, 1u << role);
    g_memberships[idx].role_mask &= ~(1u << role);
    if (g_memberships[idx].role_mask == 0)
        g_memberships[idx].in_use = false;
    return before != g_memberships[idx].role_mask;
}

bool RbacIsMember(const char* username, RoleId role)
{
    if (username == nullptr || role >= kRbacMaxRoles)
        return false;
    sync::SpinLockGuard guard(g_rbac_lock);
    const u32 idx = FindMembershipLocked(username);
    if (idx == ~0u)
        return false;
    return (VisibleMaskLocked(g_memberships[idx]) & (1u << role)) != 0;
}

u32 RbacAccountRoleMask(const char* username)
{
    if (username == nullptr)
        return 0u;
    sync::SpinLockGuard guard(g_rbac_lock);
    const u32 idx = FindMembershipLocked(username);
    return (idx == ~0u) ? 0u : VisibleMaskLocked(g_memberships[idx]);
}

bool RbacResolveElevation(const char* username, Cap cap, RoleId* out_role, u32* out_grace_seconds)
{
    if (username == nullptr || cap == kCapNone || cap >= kCapCount)
        return false;
    sync::SpinLockGuard guard(g_rbac_lock);
    const u32 idx = FindMembershipLocked(username);
    if (idx == ~0u)
        return false;
    const u32 mask = VisibleMaskLocked(g_memberships[idx]);
    if (mask == 0)
        return false;
    const u64 cap_bit = 1ULL << static_cast<u32>(cap);
    for (u32 i = 0; i < kRbacMaxRoles; ++i)
    {
        if ((mask & (1u << i)) == 0)
            continue;
        if (!g_roles[i].in_use)
            continue;
        if ((g_roles[i].policy.cap_mask & cap_bit) == 0)
            continue;
        if (out_role != nullptr)
            *out_role = i;
        if (out_grace_seconds != nullptr)
        {
            const u16 raw = g_roles[i].policy.grace_seconds[static_cast<u32>(cap)];
            u32 grace = (raw == RolePolicy::kUseDefault) ? kRbacDefaultGraceSeconds : raw;
            if (grace > kRbacMaxGraceSeconds)
                grace = kRbacMaxGraceSeconds;
            *out_grace_seconds = grace;
        }
        return true;
    }
    return false;
}

u32 RbacRoleCount()
{
    sync::SpinLockGuard guard(g_rbac_lock);
    u32 n = 0;
    for (u32 i = 0; i < kRbacMaxRoles; ++i)
    {
        if (g_roles[i].in_use)
            ++n;
    }
    return n;
}

u32 RbacMembershipCount()
{
    sync::SpinLockGuard guard(g_rbac_lock);
    u32 n = 0;
    for (u32 i = 0; i < kRbacMaxMemberships; ++i)
    {
        if (g_memberships[i].in_use)
            ++n;
    }
    return n;
}

bool RbacRoleAt(u32 idx, Role* out)
{
    sync::SpinLockGuard guard(g_rbac_lock);
    u32 seen = 0;
    for (u32 i = 0; i < kRbacMaxRoles; ++i)
    {
        if (!g_roles[i].in_use)
            continue;
        if (seen == idx)
        {
            if (out != nullptr)
                *out = g_roles[i];
            return true;
        }
        ++seen;
    }
    return false;
}

namespace
{

constexpr u8 kRbacMagic[4] = {'D', 'R', 'B', 'C'};
// v2 (2026-07-29): kCapPowerTune took kCapCount from 11 to 12; record widened
// to 64 bytes (headroom to kCapCount == 15).
// v3 (2026-12-21): kCapCount grew from 14 to 15, shifting `in_use` by +2 bytes.
// Export always writes v3; import accepts v2 (14 grace slots, missing slot 14
// defaults to RolePolicy::kUseDefault) and v3 (15 grace slots) without
// silently widening any role's cap_mask.
constexpr u32 kRbacSnapshotFormatVersionV2 = 2;
constexpr u32 kRbacSnapshotV2GraceSlots = 14;
constexpr u32 kRbacSnapshotFormatVersion = 3;
constexpr u32 kRoleRecordBytes = rbac_internal::kRoleRecordBytes;
constexpr u32 kMembershipRecordBytes = rbac_internal::kMembershipRecordBytes;
constexpr u32 kSubHeaderBytes = rbac_internal::kSubHeaderBytes;
constexpr u32 kRbacMaxPayloadBytes = rbac_internal::kRbacMaxPayloadBytes;
static_assert(24 + 8 + duetos::core::kCapCount * 2 + 1 <= kRoleRecordBytes,
              "kRoleRecordBytes too small for current Role layout");
static_assert(32 + 4 + 1 <= kMembershipRecordBytes, "kMembershipRecordBytes too small for current Membership layout");
static_assert(duetos::core::kAuthNameMax == 32, "RBAC snapshot assumes account name=32");

void StoreU16LE(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v);
    p[1] = static_cast<u8>(v >> 8);
}

void StoreU32LE(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v);
    p[1] = static_cast<u8>(v >> 8);
    p[2] = static_cast<u8>(v >> 16);
    p[3] = static_cast<u8>(v >> 24);
}

void StoreU64LE(u8* p, u64 v)
{
    for (u32 i = 0; i < 8; ++i)
        p[i] = static_cast<u8>(v >> (8u * i));
}

u16 LoadU16LE(const u8* p)
{
    return static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8);
}

u32 LoadU32LE(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

u64 LoadU64LE(const u8* p)
{
    u64 v = 0;
    for (u32 i = 0; i < 8; ++i)
        v |= static_cast<u64>(p[i]) << (8u * i);
    return v;
}

u32 ActiveRoleCountLocked()
{
    u32 n = 0;
    for (u32 i = 0; i < kRbacMaxRoles; ++i)
        if (g_roles[i].in_use)
            ++n;
    return n;
}

// A row is exported with its visible mask only (pending grants are not written);
// a row that holds nothing but pending bits is not exported at all.
bool ExportableMembershipLocked(const AccountMembership& m, u32* out_mask)
{
    if (!m.in_use)
        return false;
    const u32 visible = VisibleMaskLocked(m);
    if (visible == 0 && m.role_mask != 0)
        return false;
    if (out_mask != nullptr)
        *out_mask = visible;
    return true;
}

u32 ActiveMembershipCountLocked()
{
    u32 n = 0;
    for (u32 i = 0; i < kRbacMaxMemberships; ++i)
        if (ExportableMembershipLocked(g_memberships[i], nullptr))
            ++n;
    return n;
}

void EncodeRole(const Role& r, u8 out[kRoleRecordBytes])
{
    for (u32 i = 0; i < kRoleRecordBytes; ++i)
        out[i] = 0;
    for (u32 i = 0; i < kRbacRoleNameMax; ++i)
        out[i] = static_cast<u8>(r.name[i]);
    StoreU64LE(out + kRbacRoleNameMax, r.policy.cap_mask);
    for (u32 c = 0; c < duetos::core::kCapCount; ++c)
        StoreU16LE(out + kRbacRoleNameMax + 8 + c * 2, r.policy.grace_seconds[c]);
    out[kRbacRoleNameMax + 8 + duetos::core::kCapCount * 2] = r.in_use ? 1u : 0u;
}

bool DecodeRole(const u8 in[kRoleRecordBytes], u32 grace_slots, Role& r)
{
    if (grace_slots != duetos::core::kCapCount && grace_slots != kRbacSnapshotV2GraceSlots)
        return false;
    r = Role{};
    for (u32 i = 0; i < kRbacRoleNameMax; ++i)
        r.name[i] = static_cast<char>(in[i]);
    r.name[kRbacRoleNameMax - 1] = '\0';
    PolicyInitDefaults(r.policy, LoadU64LE(in + kRbacRoleNameMax));
    for (u32 c = 0; c < grace_slots; ++c)
        r.policy.grace_seconds[c] = LoadU16LE(in + kRbacRoleNameMax + 8 + c * 2);
    r.in_use = in[kRbacRoleNameMax + 8 + grace_slots * 2] != 0;
    return !r.in_use || r.name[0] != '\0';
}

void EncodeMembership(const AccountMembership& m, u8 out[kMembershipRecordBytes])
{
    for (u32 i = 0; i < kMembershipRecordBytes; ++i)
        out[i] = 0;
    for (u32 i = 0; i < duetos::core::kAuthNameMax; ++i)
        out[i] = static_cast<u8>(m.username[i]);
    StoreU32LE(out + duetos::core::kAuthNameMax, m.role_mask);
    out[duetos::core::kAuthNameMax + 4] = m.in_use ? 1u : 0u;
}

bool DecodeMembership(const u8 in[kMembershipRecordBytes], AccountMembership& m)
{
    m = AccountMembership{};
    for (u32 i = 0; i < duetos::core::kAuthNameMax; ++i)
        m.username[i] = static_cast<char>(in[i]);
    m.username[duetos::core::kAuthNameMax - 1] = '\0';
    m.role_mask = LoadU32LE(in + duetos::core::kAuthNameMax);
    m.in_use = in[duetos::core::kAuthNameMax + 4] != 0;
    return !m.in_use || m.username[0] != '\0';
}

u32 ComputePayloadBytes(u32 role_count, u32 membership_count)
{
    return kSubHeaderBytes + role_count * kRoleRecordBytes + membership_count * kMembershipRecordBytes;
}

bool ExportPlainPayload(u8* payload, u32 cap, u32* out_len)
{
    if (payload == nullptr || out_len == nullptr || cap < kRbacMaxPayloadBytes)
        return false;
    u32 rc = 0;
    u32 mc = 0;
    u32 payload_bytes = 0;
    u32 off = 0;
    {
        sync::SpinLockGuard guard(g_rbac_lock);
        rc = ActiveRoleCountLocked();
        mc = ActiveMembershipCountLocked();
        if (rc == 0 && mc == 0)
            return false;

        payload_bytes = ComputePayloadBytes(rc, mc);
        if (payload_bytes > cap || payload_bytes > 0xFFFFu)
            return false;

        for (u32 i = 0; i < 4; ++i)
            payload[off++] = kRbacMagic[i];
        StoreU32LE(payload + off, kRbacSnapshotFormatVersion);
        off += 4;
        StoreU32LE(payload + off, rc);
        off += 4;
        StoreU32LE(payload + off, kRoleRecordBytes);
        off += 4;
        StoreU32LE(payload + off, mc);
        off += 4;
        StoreU32LE(payload + off, kMembershipRecordBytes);
        off += 4;
        StoreU32LE(payload + off, 0); // reserved
        off += 4;
        StoreU32LE(payload + off, 0);
        off += 4;

        for (u32 i = 0; i < kRbacMaxRoles; ++i)
        {
            if (!g_roles[i].in_use)
                continue;
            EncodeRole(g_roles[i], payload + off);
            off += kRoleRecordBytes;
        }
        for (u32 i = 0; i < kRbacMaxMemberships; ++i)
        {
            u32 visible = 0;
            if (!ExportableMembershipLocked(g_memberships[i], &visible))
                continue;
            AccountMembership row = g_memberships[i];
            row.role_mask = visible;
            EncodeMembership(row, payload + off);
            off += kMembershipRecordBytes;
        }
    }
    KASSERT(off == payload_bytes, "rbac/persist", "payload size drift");
    *out_len = payload_bytes;
    return true;
}

bool ImportPlainPayload(const u8* payload, u32 payload_len)
{
    if (payload == nullptr || payload_len < kSubHeaderBytes || payload_len > kRbacMaxPayloadBytes)
        return false;
    for (u32 i = 0; i < 4; ++i)
        if (payload[i] != kRbacMagic[i])
            return false;
    const u32 ver = LoadU32LE(payload + 4);
    u32 stored_grace_slots = 0;
    if (ver == kRbacSnapshotFormatVersion)
        stored_grace_slots = duetos::core::kCapCount;
    else if (ver == kRbacSnapshotFormatVersionV2)
        stored_grace_slots = kRbacSnapshotV2GraceSlots;
    else
        return false;
    const u32 rc = LoadU32LE(payload + 8);
    const u32 rs = LoadU32LE(payload + 12);
    const u32 mc = LoadU32LE(payload + 16);
    const u32 ms = LoadU32LE(payload + 20);

    if (rc > kRbacMaxRoles || mc > kRbacMaxMemberships)
        return false;
    if (rs != kRoleRecordBytes || ms != kMembershipRecordBytes)
        return false;
    if (ComputePayloadBytes(rc, mc) != payload_len)
        return false;

    Role scratch_roles[kRbacMaxRoles] = {};
    AccountMembership scratch_memberships[kRbacMaxMemberships] = {};
    u32 off = kSubHeaderBytes;
    for (u32 i = 0; i < rc; ++i)
    {
        if (!DecodeRole(payload + off, stored_grace_slots, scratch_roles[i]))
            return false;
        off += kRoleRecordBytes;
    }
    for (u32 i = 0; i < mc; ++i)
    {
        if (!DecodeMembership(payload + off, scratch_memberships[i]))
            return false;
        off += kMembershipRecordBytes;
    }
    {
        sync::SpinLockGuard guard(g_rbac_lock);
        for (u32 i = 0; i < kRbacMaxRoles; ++i)
            g_roles[i] = scratch_roles[i];
        for (u32 i = 0; i < kRbacMaxMemberships; ++i)
            g_memberships[i] = scratch_memberships[i];
        CancelPendingGrantsLocked(nullptr, ~0u);
    }
#if !defined(DUETOS_HOST_TEST)
    // The role table was replaced wholesale: every lease granted under the old
    // one is suspect. No-op at boot (no rows yet).
    GraceCacheRevokeAll();
#endif
    return true;
}

} // namespace

namespace rbac_internal
{

bool ExportPlainPayload(u8* payload, u32 cap, u32* out_len)
{
    return ::duetos::security::ExportPlainPayload(payload, cap, out_len);
}

bool ImportPlainPayload(const u8* payload, u32 payload_len)
{
    return ::duetos::security::ImportPlainPayload(payload, payload_len);
}

void MarkInitialized()
{
    sync::SpinLockGuard guard(g_rbac_lock);
    g_initialized = true;
}

} // namespace rbac_internal

void RbacInit()
{
    // Load and authenticate any persisted sealed RBAC snapshot first (from the
    // durable /RBAC.DUE store once attached, or the RAM-only store / custom test
    // backend before attach). Fail closed to clean built-in defaults if absent,
    // malformed, or tampered.
    if (RbacLoadPersisted())
    {
        {
            sync::SpinLockGuard guard(g_rbac_lock);
            g_initialized = true;
        }
        KLOG_INFO("security", "rbac: restored persisted sealed role + membership snapshot");
        // A restored store can hold rows for accounts that no longer exist (a purge
        // that was never persisted, an older store). AuthInit has already run.
        if (RbacPruneOrphanMemberships() != 0)
            KLOG_WARN("security", "rbac: dropped memberships of accounts that no longer exist");
        return;
    }

    RoleId root_id = kRbacRoleInvalid;
    RoleId sandbox_id = kRbacRoleInvalid;
    {
        sync::SpinLockGuard guard(g_rbac_lock);
        for (u32 i = 0; i < kRbacMaxRoles; ++i)
            g_roles[i].in_use = false;
        for (u32 i = 0; i < kRbacMaxMemberships; ++i)
            g_memberships[i].in_use = false;
        CancelPendingGrantsLocked(nullptr, ~0u);

        g_persist_suspended = true;
        root_id = SeedRootLocked();
        SeedDeveloperLocked();
        SeedNetopLocked();
        SeedAuditorLocked();
        sandbox_id = SeedSandboxLocked();

        if (root_id != kRbacRoleInvalid && sandbox_id != kRbacRoleInvalid)
        {
            // Default memberships bind only the two built-in accounts AuthInit
            // seeds: admin joins root, guest joins sandbox. No row is seeded
            // for a name that is not an account; a new account always starts
            // with no roles (AuthAddUser purges its name).
            (void)AddMembershipLocked("admin", root_id, nullptr);
            (void)AddMembershipLocked("guest", sandbox_id, nullptr);
            g_initialized = true;
        }
        g_persist_suspended = false;
    }

    if (root_id == kRbacRoleInvalid || sandbox_id == kRbacRoleInvalid)
    {
        Panic("rbac", "built-in role registration failed");
    }

    (void)SaveTracked();
}

void RbacSelfTest()
{
    arch::SerialWrite("[rbac] self-test: seeded roles + membership round-trip\n");

    if (RbacFindRole("root") == kRbacRoleInvalid)
        Panic("rbac", "self-test: root role missing");
    if (RbacFindRole("sandbox") == kRbacRoleInvalid)
        Panic("rbac", "self-test: sandbox role missing");

    // admin → root means admin can elevate to kCapFsWrite.
    RoleId resolved = kRbacRoleInvalid;
    u32 grace = 0;
    if (!RbacResolveElevation("admin", duetos::core::kCapFsWrite, &resolved, &grace))
        Panic("rbac", "self-test: admin/root cannot elevate to kCapFsWrite");
    if (resolved != RbacFindRole("root"))
        Panic("rbac", "self-test: admin elevation didn't pick the root role");
    if (grace != kRbacDefaultGraceSeconds)
        Panic("rbac", "self-test: root default grace mismatch");

    // root's short sensitive-cap override on kCapNetAdmin.
    if (!RbacResolveElevation("admin", duetos::core::kCapNetAdmin, &resolved, &grace))
        Panic("rbac", "self-test: admin/root cannot elevate to kCapNetAdmin");
    if (grace != kRbacSensitiveGraceSeconds)
        Panic("rbac", "self-test: root kCapNetAdmin sensitive grace mismatch");

    // netop independently pins the same short sensitive-cap window.
    Role netop{};
    const RoleId netop_id = RbacFindRole("netop");
    if (netop_id == kRbacRoleInvalid || !RbacGetRole(netop_id, &netop) ||
        (netop.policy.cap_mask & (1ULL << static_cast<u32>(duetos::core::kCapNetAdmin))) == 0 ||
        netop.policy.grace_seconds[static_cast<u32>(duetos::core::kCapNetAdmin)] != kRbacSensitiveGraceSeconds)
        Panic("rbac", "self-test: netop kCapNetAdmin sensitive policy mismatch");

    // guest → sandbox means guest cannot elevate to anything.
    if (RbacResolveElevation("guest", duetos::core::kCapFsWrite, nullptr, nullptr))
        Panic("rbac", "self-test: sandbox role granted FsWrite");

    // Unknown user has no role mask.
    if (RbacAccountRoleMask("nobody") != 0)
        Panic("rbac", "self-test: unknown user reported non-zero role mask");

#if !defined(DUETOS_HOST_TEST)
    // Memberships follow accounts, not names (opus-sec-authz:4).
    if (!duetos::core::AuthAccountExists("user") && RbacAccountRoleMask("user") != 0)
        Panic("rbac", "self-test: membership held by a name with no account");
    const RoleId sandbox_id = RbacFindRole("sandbox");
    if (RbacAddMembership("rbac-st-ghost", sandbox_id))
        Panic("rbac", "self-test: membership granted to a name with no account");
    if (duetos::core::AuthAccountTableBlocked())
    {
        arch::SerialWrite("[rbac] self-test: account-create leg SKIP (auth store unusable: no account can be "
                          "created)\n");
    }
    else
    {
        // A stale row, as an older sealed store or a lost purge would leave it.
        {
            sync::SpinLockGuard guard(g_rbac_lock);
            (void)AddMembershipLocked("rbac-st-tmp", sandbox_id, nullptr);
        }
        u8 raw[12] = {};
        duetos::core::RandomFillBytes(raw, sizeof(raw));
        char pw[2 * sizeof(raw) + 1] = {};
        constexpr char kHex[] = "0123456789abcdef";
        for (u32 i = 0; i < sizeof(raw); ++i)
        {
            pw[2 * i] = kHex[raw[i] >> 4];
            pw[2 * i + 1] = kHex[raw[i] & 0xF];
        }
        // Purging the stale row has to be saved. The RAM-only store is sealed
        // under a per-boot random key, which cannot be made before hardware
        // entropy seeds the pool (qemu64 has no RDRAND; TPM / virtio-rng credit
        // comes later in boot). Seeded is monotonic, so a seeded pool here means
        // the save can succeed; an unseeded one means AuthAddUser must fail
        // closed instead.
        const bool can_seal = duetos::core::RandomIsSeeded();
        const bool added = duetos::core::AuthAddUser("rbac-st-tmp", pw, duetos::core::AuthRole::Guest);
        duetos::crypto::VolatileZero(pw, sizeof(pw));
        duetos::crypto::VolatileZero(raw, sizeof(raw));
        if (!added)
        {
            if (can_seal)
                Panic("rbac", "self-test: temp account create failed");
            if (duetos::core::AuthAccountExists("rbac-st-tmp"))
                Panic("rbac", "self-test: account kept although its stale membership purge was not saved");
            if (RbacAccountRoleMask("rbac-st-tmp") != 0)
                Panic("rbac", "self-test: stale membership left in the live table");
            if (!RbacPurgePending("rbac-st-tmp"))
                Panic("rbac", "self-test: unsaved purge not marked pending");
            arch::SerialWrite("[rbac] self-test: account-create leg failed closed (entropy pool not seeded, "
                              "RBAC store cannot be sealed); remaining account legs skipped\n");
        }
        else
        {
            if (RbacAccountRoleMask("rbac-st-tmp") != 0)
                Panic("rbac", "self-test: new account inherited a stale membership");
            if (!RbacAddMembership("rbac-st-tmp", sandbox_id))
                Panic("rbac", "self-test: membership refused for a live account");
            if (!duetos::core::AuthDeleteUser("rbac-st-tmp"))
                Panic("rbac", "self-test: temp account delete failed");
            if (RbacAccountRoleMask("rbac-st-tmp") != 0)
                Panic("rbac", "self-test: membership survived account deletion");
        }
    }
#endif

    arch::SerialWrite("[rbac] self-test: PASS\n");
}

// ---------------------------------------------------------------------
// Persistence bridge — see rbac.h header comments and
// wiki/security/Persistence.md.
//
// Layout (encoded as one record inside the persistence envelope so
// the cipher-text length carries the whole role + membership table
// atomically):
//
//   struct RbacSnapshotPayload {
//     u8  magic[4];                 // 'D','R','B','C'
//     u32 format_version;           // = kRbacSnapshotFormatVersion (3; imports v2)
//     u32 role_count;
//     u32 role_record_size;         // = kRoleRecordBytes (64)
//     u32 membership_count;
//     u32 membership_record_size;   // = kMembershipRecordBytes (40)
//     u32 reserved[2];              // zero
//
//     RoleRecord roles[role_count];
//     MembershipRecord memberships[membership_count];
//   }
//
//   struct RoleRecord {            // 64 bytes
//     u8  name[kRbacRoleNameMax];  // 24
//     u64 cap_mask;                //  8
//     u16 grace_seconds[kCapCount];// kCapCount*2
//     u8  in_use;                  //  1
//     u8  pad[...];                // to 64
//   };
//
//   struct MembershipRecord {      // 40 bytes
//     u8  username[kAuthNameMax];  // 32
//     u32 role_mask;               //  4
//     u8  in_use;                  //  1
//     u8  pad[3];                  //  3
//   };
// ---------------------------------------------------------------------

u32 RbacSnapshotEncodedSize()
{
    u32 rc = 0;
    u32 mc = 0;
    {
        sync::SpinLockGuard guard(g_rbac_lock);
        rc = ActiveRoleCountLocked();
        mc = ActiveMembershipCountLocked();
    }
    if (rc == 0 && mc == 0)
        return 0;
    const u32 payload = ComputePayloadBytes(rc, mc);
    return PersistenceEncodedSize(1, payload);
}

bool RbacExportSnapshot(const char* password, const RbacSnapshotParams& params, u8* out, u32 out_capacity, u32* out_len)
{
    if (password == nullptr || out == nullptr)
        return false;

    u8 payload[kRbacMaxPayloadBytes];
    u32 payload_bytes = 0;
    if (!ExportPlainPayload(payload, sizeof(payload), &payload_bytes))
        return false;

    PersistenceParams pp{};
    pp.memory_kib = params.memory_kib;
    pp.time_cost = params.time_cost;
    pp.parallelism = params.parallelism;
    u32 pw_len = 0;
    while (password[pw_len] != '\0')
        ++pw_len;
    const bool ok = PersistenceEncode(payload, 1, payload_bytes, password, pw_len, pp, out, out_capacity, out_len);
    crypto::VolatileZero(payload, sizeof(payload));
    return ok;
}

bool RbacImportSnapshot(const char* password, const u8* in, u32 in_len)
{
    if (password == nullptr || in == nullptr)
        return false;
    u32 pw_len = 0;
    while (password[pw_len] != '\0')
        ++pw_len;
    if (pw_len == 0)
        return false;

    u8 payload[kRbacMaxPayloadBytes];
    u32 record_count = 0;
    u32 record_size = 0;
    const bool ok =
        PersistenceDecode(in, in_len, password, pw_len, payload, sizeof(payload), &record_count, &record_size) &&
        record_count == 1 && ImportPlainPayload(payload, record_size);
    crypto::VolatileZero(payload, sizeof(payload));
    return ok;
}

void RbacSnapshotSelfTest()
{
    arch::SerialWrite("[rbac-snapshot] self-test: role + membership round-trip\n");
    // Sealing fails closed on an unseeded entropy pool (persistence.cpp).
    if (!::duetos::core::RandomIsSeeded())
    {
        arch::SerialWrite("[rbac-snapshot] self-test: SKIP (entropy pool not seeded; sealing fails closed)\n");
        return;
    }

    // Add a probe membership we can revert later. Pick a known
    // account ("guest") and the developer role (already seeded).
    const RoleId dev = RbacFindRole("developer");
    KASSERT(dev != kRbacRoleInvalid, "rbac/snapshot", "self-test: developer role missing pre-export");
    const bool was_member = RbacIsMember("guest", dev);
    if (!was_member)
        KASSERT(RbacAddMembership("guest", dev), "rbac/snapshot", "self-test: add probe membership failed");

    RbacSnapshotParams params{};
    params.memory_kib = 32;
    params.time_cost = 2;
    params.parallelism = 1;
    // Heap-allocated, not a 4 KiB stack array: this self-test
    // drives Rbac{Import,Export}Snapshot -> Argon2idDerive, a deep
    // (~7 KiB) Block-scratch chain. A stack envelope (+ the `bad`
    // twin) under it intermittently overflowed the 64 KiB kernel
    // task stack. Mirrors the AuthSnapshotSelfTest fix.
    constexpr u32 kEnvelopeBytes = 4096;
    u8* envelope = static_cast<u8*>(duetos::mm::KMalloc(kEnvelopeBytes));
    KASSERT(envelope != nullptr, "rbac/snapshot", "self-test: envelope alloc failed");
    u32 written = 0;
    KASSERT(RbacExportSnapshot("rbac-snap-pw", params, envelope, kEnvelopeBytes, &written), "rbac/snapshot",
            "self-test: export failed");
    KASSERT(written > 0 && written <= kEnvelopeBytes, "rbac/snapshot", "self-test: export wrote bogus length");

    // Mutate live tables: remove the probe membership.
    KASSERT(RbacRemoveMembership("guest", dev) != RbacRemoveResult::NotMember, "rbac/snapshot",
            "self-test: remove probe membership failed");
    KASSERT(!RbacIsMember("guest", dev), "rbac/snapshot", "self-test: probe membership should be gone pre-import");

    // Import — restores the pre-mutation state.
    KASSERT(RbacImportSnapshot("rbac-snap-pw", envelope, written), "rbac/snapshot",
            "self-test: import rejected its own envelope");
    KASSERT(RbacIsMember("guest", dev), "rbac/snapshot", "self-test: probe membership missing post-import");

    // Roles round-trip too: the developer role's cap_mask is
    // preserved.
    Role got{};
    KASSERT(RbacGetRole(dev, &got), "rbac/snapshot", "self-test: developer role disappeared");
    KASSERT(got.policy.cap_mask != 0, "rbac/snapshot", "self-test: developer cap_mask zeroed post-import");

    // Wrong password rejects.
    KASSERT(!RbacImportSnapshot("wrong-password", envelope, written), "rbac/snapshot",
            "self-test: wrong password accepted on import");
    // Tampered envelope rejects.
    {
        u8* bad = static_cast<u8*>(duetos::mm::KMalloc(kEnvelopeBytes));
        KASSERT(bad != nullptr, "rbac/snapshot", "self-test: bad-buf alloc failed");
        for (u32 i = 0; i < written; ++i)
            bad[i] = envelope[i];
        bad[written - 1] ^= 0x01;
        KASSERT(!RbacImportSnapshot("rbac-snap-pw", bad, written), "rbac/snapshot",
                "self-test: tampered envelope accepted on import");
        duetos::mm::KFree(bad);
    }

    // Simulated reboot persistence test: add probe membership (auto-persisted
    // to sealed store), wipe live tables, call RbacInit(), and verify the
    // persisted sealed snapshot reloads intact. While the auth table is blocked
    // RbacSavePersisted refuses every write, so the store does not hold the live
    // table: the sync cannot succeed, and the wipe would drop the RBAC changes
    // held in RAM for AuthReplaceUnreadableStore. Skip the leg then.
    if (duetos::core::AuthAccountTableBlocked())
    {
        arch::SerialWrite("[rbac-snapshot] self-test: reboot leg SKIP (auth store unusable: RBAC writes held in "
                          "RAM)\n");
    }
    else
    {
        KASSERT(RbacSyncPersisted(), "rbac/snapshot", "self-test: persisted sync failed");
        {
            sync::SpinLockGuard guard(g_rbac_lock);
            for (u32 i = 0; i < kRbacMaxRoles; ++i)
                g_roles[i].in_use = false;
            for (u32 i = 0; i < kRbacMaxMemberships; ++i)
                g_memberships[i].in_use = false;
        }
        RbacInit();
        KASSERT(RbacIsMember("guest", dev), "rbac/snapshot",
                "self-test: persisted membership lost across simulated reboot");
    }

    // Cleanup: if the probe membership wasn't there pre-export,
    // tear it down post-test so the canonical seeded state (and persisted
    // snapshot) is unchanged after the self-test runs.
    if (!was_member)
        KASSERT(RbacRemoveMembership("guest", dev) != RbacRemoveResult::NotMember, "rbac/snapshot",
                "self-test: cleanup remove failed");

    duetos::mm::KFree(envelope);
    arch::SerialWrite("[rbac-snapshot] self-test: PASS\n");
}

} // namespace duetos::security
