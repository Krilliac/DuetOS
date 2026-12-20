/*
 * DuetOS elevation grace cache.
 *
 * Cache rows are prompt-suppression metadata bound to the session, the
 * account and the Process that was approved. A Process owns the
 * authoritative lease deadline and lazily expires it before any
 * capability snapshot can authorize an operation; a row that leaves the
 * table early (session change, role removal, eviction) revokes its lease.
 * Lock order: g_grace_lock -> Process cap lock.
 */

#include "security/grace.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "security/auth.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"
#include "util/string.h"
#include "util/types.h"

namespace duetos::security
{

using duetos::core::Cap;
using duetos::core::kCapCount;
using duetos::core::kCapNone;
using duetos::core::Panic;

namespace
{

GraceEntry g_rows[kGraceCacheCapacity];
sync::SpinLock g_grace_lock{};
u64 g_next_generation = 1;
// Session floor (GraceCacheRevokeSession): no lease is installed for, and no row
// survives from, a session generation below it. Monotonic; never reset (not even
// by GraceCacheInit). Guarded by g_grace_lock.
u64 g_session_floor = 0;
// Revoke epoch: bumped by every user/all revoke. A grant carries the epoch it
// snapshotted before its role gate and is refused if it moved, so a revoke that
// found no row yet cannot be followed by a lease for the revoked user. Guarded
// by g_grace_lock.
u64 g_revoke_epoch = 0;

bool IsValidCap(Cap cap)
{
    return cap != kCapNone && cap < kCapCount;
}

bool IsLive(const GraceEntry& entry, u64 now_ns)
{
    return entry.in_use && now_ns < entry.deadline_ns;
}

void ClearLocked(u32 index)
{
    sync::SpinLockAssertHeld(g_grace_lock);
    g_rows[index] = GraceEntry{};
}

// Every row that leaves the table while its lease may be live goes through
// here, so a broker lease never outlives its row: the session sweep can only
// revoke what the table still names. Lock order g_grace_lock -> Process
// cap_lock, as ProcessCapsGrantLease below. The revoke is generation-checked,
// so it is a no-op when the lease was already replaced or revoked.
void RevokeAndClearLocked(u32 index)
{
    sync::SpinLockAssertHeld(g_grace_lock);
    const GraceEntry& row = g_rows[index];
    if (row.in_use && row.process != nullptr)
        (void)core::ProcessCapsRevokeLease(row.process, row.cap, row.generation);
    ClearLocked(index);
}

u32 ReapLocked(u64 now_ns)
{
    sync::SpinLockAssertHeld(g_grace_lock);
    u32 reaped = 0;
    for (u32 i = 0; i < kGraceCacheCapacity; ++i)
    {
        if (!g_rows[i].in_use)
            continue;
        if (now_ns == 0)
        {
            RevokeAndClearLocked(i); // forced flush: the lease may still be live
            ++reaped;
        }
        else if (g_rows[i].deadline_ns <= now_ns)
        {
            ClearLocked(i); // lease already past its deadline; the Process expires it lazily
            ++reaped;
        }
    }
    return reaped;
}

u32 FindLiveRowLocked(u64 pid, Cap cap, u64 now_ns)
{
    sync::SpinLockAssertHeld(g_grace_lock);
    for (u32 i = 0; i < kGraceCacheCapacity; ++i)
    {
        if (IsLive(g_rows[i], now_ns) && g_rows[i].pid == pid && g_rows[i].cap == cap)
            return i;
    }
    return kGraceCacheCapacity;
}

u32 AllocSlotLocked()
{
    sync::SpinLockAssertHeld(g_grace_lock);
    for (u32 i = 0; i < kGraceCacheCapacity; ++i)
    {
        if (!g_rows[i].in_use)
            return i;
    }

    u32 victim = 0;
    u64 earliest = g_rows[0].deadline_ns;
    for (u32 i = 1; i < kGraceCacheCapacity; ++i)
    {
        if (g_rows[i].deadline_ns < earliest)
        {
            earliest = g_rows[i].deadline_ns;
            victim = i;
        }
    }
    return victim;
}

u64 NextGenerationLocked()
{
    sync::SpinLockAssertHeld(g_grace_lock);
    u64 generation = g_next_generation++;
    if (generation == 0)
        generation = g_next_generation++;
    return generation;
}

u32 FindProcessRowLocked(const core::Process* process, Cap cap)
{
    sync::SpinLockAssertHeld(g_grace_lock);
    for (u32 i = 0; i < kGraceCacheCapacity; ++i)
    {
        if (g_rows[i].in_use && g_rows[i].process == process && g_rows[i].cap == cap)
            return i;
    }
    return kGraceCacheCapacity;
}

bool RowOwnedBy(const GraceEntry& row, u64 session_generation, const char* user)
{
    return row.session_generation == session_generation && duetos::core::StrEqual(row.user, user);
}

void CopyUser(char* dst, const char* src)
{
    u32 i = 0;
    for (; i + 1 < core::kAuthNameMax && src[i] != '\0'; ++i)
        dst[i] = src[i];
    dst[i] = '\0';
}

bool InsertMetadataForSelfTest(u64 pid, Cap cap, u32 lifetime_seconds)
{
    if (!IsValidCap(cap) || lifetime_seconds == 0)
        return false;

    const u64 now = duetos::time::MonotonicNs();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_grace_lock);
    ReapLocked(now);
    u32 slot = FindLiveRowLocked(pid, cap, now);
    if (slot == kGraceCacheCapacity)
        slot = AllocSlotLocked();
    if (g_rows[slot].in_use && (g_rows[slot].pid != pid || g_rows[slot].cap != cap))
        RevokeAndClearLocked(slot); // evicted row: its lease goes with it
    GraceEntry row{};
    row.pid = pid;
    row.cap = cap;
    row.deadline_ns = now + static_cast<u64>(lifetime_seconds) * 1000000000ull;
    row.generation = NextGenerationLocked();
    row.in_use = true;
    g_rows[slot] = row;
    sync::SpinLockRelease(g_grace_lock, flags);
    return true;
}

} // namespace

void GraceCacheInit()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_grace_lock);
    for (u32 i = 0; i < kGraceCacheCapacity; ++i)
        RevokeAndClearLocked(i);
    sync::SpinLockRelease(g_grace_lock, flags);
    // A session write revokes every lease granted under an earlier session.
    core::AuthSetSessionChangeHook(&GraceCacheRevokeSession);
}

bool GraceCacheLookup(u64 pid, Cap cap)
{
    if (!IsValidCap(cap))
        return false;

    const u64 now = duetos::time::MonotonicNs();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_grace_lock);
    ReapLocked(now);
    const bool found = FindLiveRowLocked(pid, cap, now) != kGraceCacheCapacity;
    sync::SpinLockRelease(g_grace_lock, flags);
    return found;
}

bool GraceCacheTryGrant(core::Process* process, Cap cap, u64 session_generation, const char* user)
{
    if (process == nullptr || !IsValidCap(cap) || user == nullptr || user[0] == '\0')
        return false;

    const u64 now = duetos::time::MonotonicNs();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_grace_lock);
    ReapLocked(now);
    bool granted = false;
    const u32 slot = FindProcessRowLocked(process, cap);
    if (slot != kGraceCacheCapacity)
    {
        if (session_generation < g_session_floor || !RowOwnedBy(g_rows[slot], session_generation, user))
        {
            // Granted under another session or to another user: never reused.
            RevokeAndClearLocked(slot);
        }
        else
        {
            const GraceEntry row = g_rows[slot];
            granted = core::ProcessCapsGrantLease(process, cap, row.deadline_ns, row.generation);
            if (!granted)
                ClearLocked(slot);
        }
    }
    sync::SpinLockRelease(g_grace_lock, flags);
    return granted;
}

u64 GraceCacheRevokeEpoch()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_grace_lock);
    const u64 epoch = g_revoke_epoch;
    sync::SpinLockRelease(g_grace_lock, flags);
    return epoch;
}

bool GraceCacheGrantLease(core::Process* process, Cap cap, u32 lifetime_seconds, u64 session_generation,
                          const char* user, u64 revoke_epoch)
{
    if (process == nullptr || !IsValidCap(cap) || lifetime_seconds == 0 || user == nullptr || user[0] == '\0')
        return false;

    const u64 now = duetos::time::MonotonicNs();
    if (now == 0)
        return false;
    const u64 duration_ns = static_cast<u64>(lifetime_seconds) * 1000000000ull;
    const u64 deadline_ns = now + duration_ns;
    if (deadline_ns <= now)
        return false;

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_grace_lock);
    ReapLocked(now);
    bool granted = false;
    // A superseded session never gets a lease: GraceCacheRevokeSession and this
    // install are serialized by g_grace_lock, so either the sweep sees the row or
    // the floor refuses the grant.
    if (session_generation >= g_session_floor && revoke_epoch == g_revoke_epoch)
    {
        u32 slot = FindProcessRowLocked(process, cap);
        if (slot == kGraceCacheCapacity)
            slot = AllocSlotLocked();
        const u64 generation = NextGenerationLocked();

        // Install authority first. A cache row must never claim a grant
        // that the Process ceiling rejected.
        granted = core::ProcessCapsGrantLease(process, cap, deadline_ns, generation);
        if (granted)
        {
            if (g_rows[slot].in_use && (g_rows[slot].process != process || g_rows[slot].cap != cap))
                RevokeAndClearLocked(slot); // evicted row: its lease goes with it
            GraceEntry row{};
            row.pid = process->pid;
            row.cap = cap;
            row.deadline_ns = deadline_ns;
            row.generation = generation;
            row.in_use = true;
            row.session_generation = session_generation;
            row.process = process;
            CopyUser(row.user, user);
            g_rows[slot] = row;
        }
    }
    sync::SpinLockRelease(g_grace_lock, flags);
    return granted;
}

void GraceCacheRevokeSession(u64 current_session_generation)
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_grace_lock);
    if (current_session_generation > g_session_floor)
        g_session_floor = current_session_generation;
    for (u32 i = 0; i < kGraceCacheCapacity; ++i)
    {
        if (g_rows[i].in_use && g_rows[i].session_generation < g_session_floor)
            RevokeAndClearLocked(i);
    }
    sync::SpinLockRelease(g_grace_lock, flags);
}

void GraceCacheRevokeUser(const char* user)
{
    if (user == nullptr || user[0] == '\0')
        return;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_grace_lock);
    ++g_revoke_epoch;
    for (u32 i = 0; i < kGraceCacheCapacity; ++i)
    {
        if (g_rows[i].in_use && duetos::core::StrEqual(g_rows[i].user, user))
            RevokeAndClearLocked(i);
    }
    sync::SpinLockRelease(g_grace_lock, flags);
}

void GraceCacheRevokeAll()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_grace_lock);
    ++g_revoke_epoch;
    for (u32 i = 0; i < kGraceCacheCapacity; ++i)
    {
        if (g_rows[i].in_use)
            RevokeAndClearLocked(i);
    }
    sync::SpinLockRelease(g_grace_lock, flags);
}

void GraceCacheForgetProcess(const core::Process* process)
{
    if (process == nullptr)
        return;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_grace_lock);
    for (u32 i = 0; i < kGraceCacheCapacity; ++i)
    {
        if (g_rows[i].in_use && g_rows[i].process == process)
            ClearLocked(i);
    }
    sync::SpinLockRelease(g_grace_lock, flags);
}

void GraceCacheExpire(u64 pid, Cap cap)
{
    if (!IsValidCap(cap))
        return;

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_grace_lock);
    for (u32 i = 0; i < kGraceCacheCapacity; ++i)
    {
        if (g_rows[i].in_use && g_rows[i].pid == pid && g_rows[i].cap == cap)
            RevokeAndClearLocked(i);
    }
    sync::SpinLockRelease(g_grace_lock, flags);
}

void GraceCacheExpirePid(u64 pid)
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_grace_lock);
    for (u32 i = 0; i < kGraceCacheCapacity; ++i)
    {
        if (g_rows[i].in_use && g_rows[i].pid == pid)
            RevokeAndClearLocked(i);
    }
    sync::SpinLockRelease(g_grace_lock, flags);
}

u32 GraceCacheReap()
{
    const u64 now = duetos::time::MonotonicNs();
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_grace_lock);
    const u32 reaped = ReapLocked(now);
    sync::SpinLockRelease(g_grace_lock, flags);
    return reaped;
}

u32 GraceCacheLiveCount()
{
    const u64 now = duetos::time::MonotonicNs();
    u32 count = 0;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_grace_lock);
    ReapLocked(now);
    for (u32 i = 0; i < kGraceCacheCapacity; ++i)
    {
        if (IsLive(g_rows[i], now))
            ++count;
    }
    sync::SpinLockRelease(g_grace_lock, flags);
    return count;
}

bool GraceCacheEntryAt(u32 idx, GraceEntry* out)
{
    const u64 now = duetos::time::MonotonicNs();
    u32 seen = 0;
    bool found = false;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_grace_lock);
    ReapLocked(now);
    for (u32 i = 0; i < kGraceCacheCapacity; ++i)
    {
        if (!IsLive(g_rows[i], now))
            continue;
        if (seen++ != idx)
            continue;
        if (out != nullptr)
            *out = g_rows[i];
        found = true;
        break;
    }
    sync::SpinLockRelease(g_grace_lock, flags);
    return found;
}

void GraceCacheSelfTest()
{
    arch::SerialWrite("[grace] self-test: lock/lazy-lease/eviction\n");
    GraceCacheInit();

    constexpr u64 kFakePid = 0x4DC0DE;
    const Cap kTestCap = core::kCapFsWrite;
    static core::Process process{};
    process.pid = kFakePid;
    if (core::AuthorizationContextKeyIsValid(process.authorization) &&
        !core::AuthorizationRelease(&process.authorization))
        Panic("grace", "synthetic authorization reset failed");
    if (!core::AuthorizationCreateTrusted(core::CapSetEmpty(), core::CapSetTrusted(), core::kTickBudgetTrusted,
                                          &process.authorization))
        Panic("grace", "synthetic authorization create failed");

    const u64 st_gen = core::AuthCurrentSession().generation;
    constexpr const char* kStUser = "grace-selftest";

    if (GraceCacheLookup(kFakePid, kTestCap))
        Panic("grace", "empty cache returned a hit");
    if (GraceCacheGrantLease(&process, kTestCap, 0, st_gen, kStUser, GraceCacheRevokeEpoch()) ||
        GraceCacheLookup(kFakePid, kTestCap))
        Panic("grace", "zero-lifetime lease was not fail-closed");

    if (duetos::time::MonotonicNs() == 0)
    {
        if (GraceCacheGrantLease(&process, kTestCap, 60, st_gen, kStUser, GraceCacheRevokeEpoch()))
            Panic("grace", "clockless lease grant did not fail closed");
    }
    else
    {
        if (GraceCacheGrantLease(&process, kTestCap, 60, st_gen, kStUser, GraceCacheRevokeEpoch()) == false ||
            !GraceCacheLookup(kFakePid, kTestCap) || !core::ProcessHasCap(&process, kTestCap))
            Panic("grace", "positive lease was not published");

        // A row owned by another user or session is never re-published.
        core::ProcessCapsDisableMask(&process, 1ULL << static_cast<u32>(kTestCap));
        if (GraceCacheTryGrant(&process, kTestCap, st_gen, "grace-other") || core::ProcessHasCap(&process, kTestCap) ||
            GraceCacheLookup(kFakePid, kTestCap))
            Panic("grace", "row reused by a different user");
        // A fresh grant mints a new generation and publishes. Re-publishing a
        // row's own generation (TryGrant) is refused by the strict replay
        // watermark, so it is deliberately not asserted: a cached row must
        // never re-enable a cap the process disabled.
        if (!GraceCacheGrantLease(&process, kTestCap, 60, st_gen, kStUser, GraceCacheRevokeEpoch()) ||
            !GraceCacheLookup(kFakePid, kTestCap) || !core::ProcessHasCap(&process, kTestCap))
            Panic("grace", "fresh grant after disable was not published");

        // Expiry drops the row and revokes its lease: no lease without a row.
        GraceCacheExpirePid(kFakePid);
        if (GraceCacheLookup(kFakePid, kTestCap) || core::ProcessHasCap(&process, kTestCap))
            Panic("grace", "expiry left a live lease without a row");

        // A per-user revoke (RBAC membership removed) kills a live lease.
        if (!GraceCacheGrantLease(&process, kTestCap, 60, st_gen, kStUser, GraceCacheRevokeEpoch()))
            Panic("grace", "lease re-grant failed");
        GraceCacheRevokeUser("grace-other");
        if (!core::ProcessHasCap(&process, kTestCap))
            Panic("grace", "revoke-user hit another user's lease");
        GraceCacheRevokeUser(kStUser);
        if (core::ProcessHasCap(&process, kTestCap) || GraceCacheLookup(kFakePid, kTestCap))
            Panic("grace", "revoke-user left a live lease");

        // Process teardown forgets its rows.
        if (!GraceCacheGrantLease(&process, kTestCap, 60, st_gen, kStUser, GraceCacheRevokeEpoch()))
            Panic("grace", "lease re-grant failed");
        GraceCacheForgetProcess(&process);
        if (GraceCacheLookup(kFakePid, kTestCap))
            Panic("grace", "forget left a row for a torn-down process");
        core::ProcessCapsDisableMask(&process, 1ULL << static_cast<u32>(kTestCap));

        GraceCacheInit();
        for (u32 i = 0; i < kGraceCacheCapacity; ++i)
        {
            if (!InsertMetadataForSelfTest(0x10000 + i, kTestCap, 600 + i))
                Panic("grace", "capacity setup insert failed");
        }
        if (!InsertMetadataForSelfTest(0x20000, kTestCap, 1200) || GraceCacheLiveCount() != kGraceCacheCapacity ||
            GraceCacheLookup(0x10000, kTestCap) || !GraceCacheLookup(0x20000, kTestCap))
            Panic("grace", "earliest metadata eviction failed");
    }

    GraceCacheInit();
    GraceCacheForgetProcess(&process);
    if (!core::AuthorizationRelease(&process.authorization))
        Panic("grace", "synthetic authorization release failed");
    arch::SerialWrite("[grace] self-test: PASS\n");
}

} // namespace duetos::security
