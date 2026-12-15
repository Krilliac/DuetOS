/*
 * DuetOS — Role-Based Access Control, v0.
 *
 * See rbac.h for the public contract and the design rationale.
 */

#include "security/rbac.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "crypto/wipe.h"
#if !defined(DUETOS_HOST_TEST)
#include "fs/page_cache_identity.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "sync/adaptive_mutex.h"
#else
#include <mutex>
#endif
#include "log/klog.h"
#include "mm/kheap.h"
#include "security/persistence.h"
#include "security/seal_key.h"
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
// All accesses to `g_roles`, `g_memberships`, `g_initialized`,
// `g_persist_suspended`, `g_custom_backend`, `g_has_custom_backend`,
// and `g_fallback_sealed_*` are serialized by `g_rbac_lock`.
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
bool g_persist_blocked = false;
bool g_legacy_migration_ran = false;

// Serializes snapshot-capture + crypto + storage I/O strictly OUTSIDE
// g_rbac_lock. Lock ordering: g_rbac_persist_mutex -> g_rbac_lock.
#if !defined(DUETOS_HOST_TEST)
duetos::sync::AdaptiveMutex g_rbac_persist_mutex = {};

struct RbacPersistMutexGuard
{
    RbacPersistMutexGuard() { duetos::sync::AdaptiveMutexLock(g_rbac_persist_mutex); }
    ~RbacPersistMutexGuard() { duetos::sync::AdaptiveMutexUnlock(g_rbac_persist_mutex); }

    RbacPersistMutexGuard(const RbacPersistMutexGuard&) = delete;
    RbacPersistMutexGuard& operator=(const RbacPersistMutexGuard&) = delete;
};
#else
std::mutex g_rbac_persist_mutex;

struct RbacPersistMutexGuard
{
    RbacPersistMutexGuard() { g_rbac_persist_mutex.lock(); }
    ~RbacPersistMutexGuard() { g_rbac_persist_mutex.unlock(); }

    RbacPersistMutexGuard(const RbacPersistMutexGuard&) = delete;
    RbacPersistMutexGuard& operator=(const RbacPersistMutexGuard&) = delete;
};
#endif

constexpr u32 kRbacPersistedEnvelopeCap = 4096;
constexpr u32 kRbacBootKeyRawBytes = 32;
constexpr u32 kRbacBootKeyHexChars = kRbacBootKeyRawBytes * 2; // 64 hex chars

// Per-boot CSPRNG key for the RAM-only store when no installed system volume
// is attached (never a constant key). Guarded by g_rbac_lock.
char g_boot_ram_seal_key[kRbacBootKeyHexChars + 1] = {};
bool g_boot_ram_seal_key_ready = false;

// Durable sealed store (RbacAttachSealedStore). Attached: RBAC.DUE is the sole
// save/load target. Unavailable: SEALKEY.DAT or system volume failed to unlock
// (or was revoked), so RBAC stays strictly RAM-only with every save/load
// refused. Guarded by g_rbac_lock.
enum class SealedMode : u8
{
    None,
    Attached,
    Unavailable,
};
SealedMode g_sealed_mode = SealedMode::None;
RbacSealedStore g_sealed_store{};

RbacPersistenceBackend g_custom_backend{};
bool g_has_custom_backend = false;

// In-kernel sealed snapshot fallback store (used when RamVol is unavailable
// or in host tests without a custom backend, only while SealedMode::None).
u8 g_fallback_sealed_blob[kRbacPersistedEnvelopeCap] = {};
u32 g_fallback_sealed_len = 0;

void SnapshotBackend(bool* out_has_custom, RbacPersistenceBackend* out_backend)
{
    sync::SpinLockGuard guard(g_rbac_lock);
    *out_has_custom = g_has_custom_backend;
    *out_backend = g_custom_backend;
}

bool EnsureBootRamSealKey(char out_key[kRbacBootKeyHexChars + 1])
{
    {
        sync::SpinLockGuard guard(g_rbac_lock);
        if (g_boot_ram_seal_key_ready)
        {
            for (u32 i = 0; i <= kRbacBootKeyHexChars; ++i)
                out_key[i] = g_boot_ram_seal_key[i];
            return true;
        }
    }
    // Fail closed if hardware entropy has not seeded the kernel RNG yet.
    if (!duetos::core::RandomIsSeeded())
    {
        PersistenceArmDeferredSeal();
        if (!duetos::core::RandomIsSeeded())
            return false;
    }
    u8 raw[kRbacBootKeyRawBytes];
    duetos::core::RandomFillBytes(raw, sizeof(raw));
    static constexpr char kHex[] = "0123456789abcdef";
    char hex[kRbacBootKeyHexChars + 1];
    for (u32 i = 0; i < kRbacBootKeyRawBytes; ++i)
    {
        hex[i * 2] = kHex[(raw[i] >> 4) & 0x0Fu];
        hex[i * 2 + 1] = kHex[raw[i] & 0x0Fu];
    }
    hex[kRbacBootKeyHexChars] = '\0';
    crypto::VolatileZero(raw, sizeof(raw));

    {
        sync::SpinLockGuard guard(g_rbac_lock);
        if (!g_boot_ram_seal_key_ready)
        {
            for (u32 i = 0; i <= kRbacBootKeyHexChars; ++i)
                g_boot_ram_seal_key[i] = hex[i];
            g_boot_ram_seal_key_ready = true;
        }
        for (u32 i = 0; i <= kRbacBootKeyHexChars; ++i)
            out_key[i] = g_boot_ram_seal_key[i];
    }
    crypto::VolatileZero(hex, sizeof(hex));
    return true;
}

// Resolve the RAM-only seal key: custom test backend key if supplied, else the
// per-boot CSPRNG random key. Returns false when unseeded (fail closed).
bool ResolveRamSealKey(bool has_custom, const RbacPersistenceBackend& backend, char out_key[kRbacBootKeyHexChars + 1],
                       const char** out_ptr)
{
    if (has_custom && backend.seal_key != nullptr)
    {
        const char* k = backend.seal_key(backend.ctx);
        if (k != nullptr && k[0] != '\0')
        {
            *out_ptr = k;
            return true;
        }
    }
    if (!EnsureBootRamSealKey(out_key))
    {
        *out_ptr = nullptr;
        return false;
    }
    *out_ptr = out_key;
    return true;
}

void WipeFallbackAndRamVol()
{
    {
        sync::SpinLockGuard guard(g_rbac_lock);
        g_fallback_sealed_len = 0;
        crypto::VolatileZero(g_fallback_sealed_blob, sizeof(g_fallback_sealed_blob));
    }
#if !defined(DUETOS_HOST_TEST)
    (void)duetos::fs::RamVolUnlink(kRbacPersistedPath);
#endif
}

bool DefaultBackendRead(const char* path, u8* out, u32 cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || cap == 0)
        return false;
#if !defined(DUETOS_HOST_TEST)
    if (path != nullptr)
    {
        u64 sz = 0;
        bool is_dir = false;
        if (duetos::fs::RamVolStat(path, &sz, &is_dir, nullptr))
        {
            // Persisted file exists on RamVol: fail closed on empty, directory,
            // oversized, or unreadable state — never fall back to an older mirror.
            if (is_dir || sz == 0 || sz > cap)
                return false;
            const i64 got = duetos::fs::RamVolRead(path, 0, out, sz);
            if (got != static_cast<i64>(sz))
                return false;
            *out_len = static_cast<u32>(sz);
            return true;
        }
        const duetos::fs::RamfsNode* node = duetos::fs::VfsLookup(duetos::fs::RamfsTrustedRoot(), path, 64);
        if (node != nullptr)
        {
            if (node->type != duetos::fs::RamfsNodeType::kFile)
                return false;
            const u64 fsz = duetos::fs::RamfsFileSize(node);
            if (fsz == 0 || fsz > cap)
                return false;
            const u64 copied = duetos::fs::RamfsCopyFileBytes(node, 0, out, fsz);
            if (copied != fsz)
                return false;
            *out_len = static_cast<u32>(fsz);
            return true;
        }
    }
#else
    (void)path;
#endif
    sync::SpinLockGuard guard(g_rbac_lock);
    if (g_fallback_sealed_len == 0 || g_fallback_sealed_len > cap)
        return false;
    for (u32 i = 0; i < g_fallback_sealed_len; ++i)
        out[i] = g_fallback_sealed_blob[i];
    *out_len = g_fallback_sealed_len;
    return true;
}

bool DefaultBackendWrite(const char* path, const u8* data, u32 len)
{
    if (data == nullptr || len == 0 || len > kRbacPersistedEnvelopeCap)
        return false;
    // Always keep the in-kernel sealed mirror in sync as a fallback.
    {
        sync::SpinLockGuard guard(g_rbac_lock);
        for (u32 i = 0; i < len; ++i)
            g_fallback_sealed_blob[i] = data[i];
        g_fallback_sealed_len = len;
    }
#if !defined(DUETOS_HOST_TEST)
    if (path != nullptr)
    {
        // Ensure /system and /system/secrets exist on writable RamVol.
        (void)duetos::fs::RamVolMkdir("/system");
        (void)duetos::fs::RamVolMkdir("/system/secrets");
        (void)duetos::fs::RamVolCreate(path);
        // Keep any mapping of the file coherent: note by the node each
        // operation reached (never by re-resolving the path).
        u64 ram_node = 0;
        const i64 wrote = duetos::fs::RamVolWrite(path, 0, data, len, &ram_node);
        if (wrote > 0)
            duetos::fs::PageCacheNoteBackingWrite(
                duetos::fs::BackingIdentityOf(duetos::core::Process::kLinuxFdBackingRamVol, 0, ram_node, 0), path, 0,
                data, static_cast<u64>(wrote));
        if (wrote == static_cast<i64>(len) && duetos::fs::RamVolTruncate(path, len, &ram_node))
            duetos::fs::PageCacheNoteBackingTruncate(
                duetos::fs::BackingIdentityOf(duetos::core::Process::kLinuxFdBackingRamVol, 0, ram_node, 0), path, len);
    }
#else
    (void)path;
#endif
    return true;
}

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
        (void)RbacSavePersisted();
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

    bool ok = false;
    bool should_persist = false;
    {
        sync::SpinLockGuard guard(g_rbac_lock);
        ok = AddMembershipLocked(username, role, &should_persist);
    }
    if (ok && should_persist)
        (void)RbacSavePersisted();
    return ok;
}

bool RbacRemoveMembership(const char* username, RoleId role)
{
    if (username == nullptr || username[0] == '\0')
        return false;
    if (role >= kRbacMaxRoles)
        return false;
    KASSERT_WITH_VALUE(role < 32, "security/rbac", "role shift width overflow", static_cast<u64>(role));

    bool changed = false;
    bool should_persist = false;
    {
        sync::SpinLockGuard guard(g_rbac_lock);
        const u32 idx = FindMembershipLocked(username);
        if (idx == ~0u)
            return false;
        const u32 before = g_memberships[idx].role_mask;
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
    if (should_persist)
        (void)RbacSavePersisted();
    return changed;
}

bool RbacIsMember(const char* username, RoleId role)
{
    if (username == nullptr || role >= kRbacMaxRoles)
        return false;
    sync::SpinLockGuard guard(g_rbac_lock);
    const u32 idx = FindMembershipLocked(username);
    if (idx == ~0u)
        return false;
    return (g_memberships[idx].role_mask & (1u << role)) != 0;
}

u32 RbacAccountRoleMask(const char* username)
{
    if (username == nullptr)
        return 0u;
    sync::SpinLockGuard guard(g_rbac_lock);
    const u32 idx = FindMembershipLocked(username);
    return (idx == ~0u) ? 0u : g_memberships[idx].role_mask;
}

bool RbacResolveElevation(const char* username, Cap cap, RoleId* out_role, u32* out_grace_seconds)
{
    if (username == nullptr || cap == kCapNone || cap >= kCapCount)
        return false;
    sync::SpinLockGuard guard(g_rbac_lock);
    const u32 idx = FindMembershipLocked(username);
    if (idx == ~0u)
        return false;
    const u32 mask = g_memberships[idx].role_mask;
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
// v2 (2026-07-29): kCapPowerTune took kCapCount from 11 to 12, which
// pushed the role record from 55 to 57 bytes and past the old 56-byte
// envelope. The record widened to 64 (headroom to kCapCount == 15) and
// the version bumped with it, so a v1 snapshot is REFUSED by
// RbacImportSnapshot rather than silently mis-parsed with every
// grace_seconds entry shifted. Re-export after upgrading.
constexpr u32 kRbacSnapshotFormatVersion = 2;
constexpr u32 kRoleRecordBytes = 64;
constexpr u32 kMembershipRecordBytes = 40;
constexpr u32 kSubHeaderBytes = 32; // magic(4)+ver(4)+rc(4)+rs(4)+mc(4)+ms(4)+resv(8)
constexpr u32 kRbacMaxPayloadBytes =
    kSubHeaderBytes + kRbacMaxRoles * kRoleRecordBytes + kRbacMaxMemberships * kMembershipRecordBytes;
static_assert(24 + 8 + duetos::core::kCapCount * 2 + 1 <= kRoleRecordBytes,
              "kRoleRecordBytes too small for current Role layout");
static_assert(32 + 4 + 1 <= kMembershipRecordBytes, "kMembershipRecordBytes too small for current Membership layout");
static_assert(duetos::core::kAuthNameMax == 32, "RBAC snapshot assumes account name=32");
static_assert(kRbacMaxPayloadBytes <= seal::kStoreMaxPayloadBytes, "RBAC table outgrows the sealed RBAC.DUE payload");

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

u32 ActiveMembershipCountLocked()
{
    u32 n = 0;
    for (u32 i = 0; i < kRbacMaxMemberships; ++i)
        if (g_memberships[i].in_use)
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

bool DecodeRole(const u8 in[kRoleRecordBytes], Role& r)
{
    r = Role{};
    for (u32 i = 0; i < kRbacRoleNameMax; ++i)
        r.name[i] = static_cast<char>(in[i]);
    r.name[kRbacRoleNameMax - 1] = '\0';
    r.policy.cap_mask = LoadU64LE(in + kRbacRoleNameMax);
    for (u32 c = 0; c < duetos::core::kCapCount; ++c)
        r.policy.grace_seconds[c] = LoadU16LE(in + kRbacRoleNameMax + 8 + c * 2);
    r.in_use = in[kRbacRoleNameMax + 8 + duetos::core::kCapCount * 2] != 0;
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
            if (!g_memberships[i].in_use)
                continue;
            EncodeMembership(g_memberships[i], payload + off);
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
    if (ver != kRbacSnapshotFormatVersion)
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
        if (!DecodeRole(payload + off, scratch_roles[i]))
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
    }
    return true;
}

// One-time read-only decoder for migrating a pre-W4-2 constant-key rbac.duet
// into RBAC.DUE. Never used for sealing, never called from Save/Load/Init.
bool MigrateLegacyConstantKeyOnce(const u8* in, u32 in_len)
{
    if (in == nullptr || in_len == 0 || in_len > kRbacPersistedEnvelopeCap)
        return false;
    // Legacy v2 key bytes used solely to authenticate a pre-W4-2 rbac.duet
    // during one-shot upgrade to RBAC.DUE; wiped immediately after decode.
    static constexpr u8 kLegacyKeyBytes[] = {
        'd', 'u', 'e', 't', 'o', 's', '-', 'r', 'b', 'a', 'c', '-',
        'b', 'o', 'o', 't', '-', 's', 'e', 'a', 'l', '-', 'v', '2',
    };
    char legacy_pw[sizeof(kLegacyKeyBytes) + 1];
    for (u32 i = 0; i < sizeof(kLegacyKeyBytes); ++i)
        legacy_pw[i] = static_cast<char>(kLegacyKeyBytes[i]);
    legacy_pw[sizeof(kLegacyKeyBytes)] = '\0';

    u8* payload = static_cast<u8*>(duetos::mm::KMalloc(kRbacMaxPayloadBytes));
    if (payload == nullptr)
    {
        crypto::VolatileZero(legacy_pw, sizeof(legacy_pw));
        return false;
    }
    u32 record_count = 0;
    u32 record_size = 0;
    bool ok = PersistenceDecode(in, in_len, legacy_pw, static_cast<u32>(sizeof(kLegacyKeyBytes)), payload,
                                kRbacMaxPayloadBytes, &record_count, &record_size) &&
              record_count == 1 && ImportPlainPayload(payload, record_size);
    crypto::VolatileZero(legacy_pw, sizeof(legacy_pw));
    crypto::VolatileZero(payload, kRbacMaxPayloadBytes);
    duetos::mm::KFree(payload);
    return ok;
}

bool SavePersistedHeld()
{
    SealedMode sealed_mode = SealedMode::None;
    RbacSealedStore sealed_store{};
    bool persist_blocked = false;
    bool has_custom = false;
    RbacPersistenceBackend backend{};
    {
        sync::SpinLockGuard guard(g_rbac_lock);
        sealed_mode = g_sealed_mode;
        sealed_store = g_sealed_store;
        persist_blocked = g_persist_blocked;
        has_custom = g_has_custom_backend;
        backend = g_custom_backend;
    }
    if (sealed_mode == SealedMode::Unavailable)
        return false;
    if (sealed_mode == SealedMode::Attached)
    {
        if (persist_blocked || sealed_store.save == nullptr)
            return false;
        u8* plain = static_cast<u8*>(duetos::mm::KMalloc(kRbacMaxPayloadBytes));
        if (plain == nullptr)
            return false;
        u32 plain_len = 0;
        const bool ok = ExportPlainPayload(plain, kRbacMaxPayloadBytes, &plain_len) &&
                        sealed_store.save(sealed_store.ctx, plain, plain_len);
        crypto::VolatileZero(plain, kRbacMaxPayloadBytes);
        duetos::mm::KFree(plain);
        return ok;
    }

    const u32 needed = RbacSnapshotEncodedSize();
    if (needed == 0 || needed > kRbacPersistedEnvelopeCap)
        return false;

    char ram_key_buf[kRbacBootKeyHexChars + 1] = {};
    const char* seal_key = nullptr;
    if (!ResolveRamSealKey(has_custom, backend, ram_key_buf, &seal_key))
    {
        crypto::VolatileZero(ram_key_buf, sizeof(ram_key_buf));
        return false;
    }

    // Heap-allocate the envelope buffer outside g_rbac_lock so Argon2id's
    // deep scratch chain never crowds the kernel task stack.
    u8* envelope = static_cast<u8*>(duetos::mm::KMalloc(kRbacPersistedEnvelopeCap));
    if (envelope == nullptr)
    {
        crypto::VolatileZero(ram_key_buf, sizeof(ram_key_buf));
        return false;
    }
    RbacSnapshotParams params{};
    params.memory_kib = 16;
    params.time_cost = 1;
    params.parallelism = 1;
    u32 written = 0;
    bool ok = RbacExportSnapshot(seal_key, params, envelope, kRbacPersistedEnvelopeCap, &written);
    crypto::VolatileZero(ram_key_buf, sizeof(ram_key_buf));
    if (ok && written > 0 && written <= kRbacPersistedEnvelopeCap)
    {
        if (has_custom)
        {
            ok = (backend.write != nullptr) && backend.write(kRbacPersistedPath, envelope, written, backend.ctx);
        }
        else
        {
            ok = DefaultBackendWrite(kRbacPersistedPath, envelope, written);
        }
    }
    else
    {
        ok = false;
    }
    crypto::VolatileZero(envelope, kRbacPersistedEnvelopeCap);
    duetos::mm::KFree(envelope);
    return ok;
}

bool LoadPersistedHeld()
{
    SealedMode sealed_mode = SealedMode::None;
    RbacSealedStore sealed_store{};
    bool has_custom = false;
    RbacPersistenceBackend backend{};
    {
        sync::SpinLockGuard guard(g_rbac_lock);
        sealed_mode = g_sealed_mode;
        sealed_store = g_sealed_store;
        has_custom = g_has_custom_backend;
        backend = g_custom_backend;
    }
    if (sealed_mode == SealedMode::Unavailable)
        return false;
    if (sealed_mode == SealedMode::Attached)
    {
        if (sealed_store.load == nullptr)
            return false;
        u8* plain = static_cast<u8*>(duetos::mm::KMalloc(kRbacMaxPayloadBytes));
        if (plain == nullptr)
            return false;
        u32 plain_len = 0;
        const bool ok =
            (sealed_store.load(sealed_store.ctx, plain, kRbacMaxPayloadBytes, &plain_len) == RbacSealedLoad::Ok) &&
            ImportPlainPayload(plain, plain_len);
        crypto::VolatileZero(plain, kRbacMaxPayloadBytes);
        duetos::mm::KFree(plain);
        return ok;
    }

    char ram_key_buf[kRbacBootKeyHexChars + 1] = {};
    const char* seal_key = nullptr;
    if (!ResolveRamSealKey(has_custom, backend, ram_key_buf, &seal_key))
    {
        crypto::VolatileZero(ram_key_buf, sizeof(ram_key_buf));
        return false;
    }

    u8* envelope = static_cast<u8*>(duetos::mm::KMalloc(kRbacPersistedEnvelopeCap));
    if (envelope == nullptr)
    {
        crypto::VolatileZero(ram_key_buf, sizeof(ram_key_buf));
        return false;
    }
    u32 read_len = 0;
    bool got = false;
    if (has_custom)
    {
        got = (backend.read != nullptr) &&
              backend.read(kRbacPersistedPath, envelope, kRbacPersistedEnvelopeCap, &read_len, backend.ctx);
    }
    else
    {
        got = DefaultBackendRead(kRbacPersistedPath, envelope, kRbacPersistedEnvelopeCap, &read_len);
    }
    bool ok = false;
    if (got && read_len > 0 && read_len <= kRbacPersistedEnvelopeCap)
    {
        ok = RbacImportSnapshot(seal_key, envelope, read_len);
    }
    crypto::VolatileZero(ram_key_buf, sizeof(ram_key_buf));
    crypto::VolatileZero(envelope, kRbacPersistedEnvelopeCap);
    duetos::mm::KFree(envelope);
    return ok;
}

} // namespace

void RbacSetPersistenceBackend(const RbacPersistenceBackend* backend)
{
    sync::SpinLockGuard guard(g_rbac_lock);
    if (backend == nullptr)
    {
        g_has_custom_backend = false;
        g_custom_backend = RbacPersistenceBackend{};
        return;
    }
    g_custom_backend = *backend;
    g_has_custom_backend = true;
}

bool RbacSavePersisted()
{
    RbacPersistMutexGuard persist_guard;
    return SavePersistedHeld();
}

bool RbacSyncPersisted()
{
    return RbacSavePersisted();
}

bool RbacLoadPersisted()
{
    RbacPersistMutexGuard persist_guard;
    return LoadPersistedHeld();
}

bool RbacPersistenceBlocked()
{
    sync::SpinLockGuard guard(g_rbac_lock);
    return g_persist_blocked;
}

bool RbacLegacyMigrationRan()
{
    sync::SpinLockGuard guard(g_rbac_lock);
    return g_legacy_migration_ran;
}

RbacSealedAttach RbacAttachSealedStore(const RbacSealedStore& store)
{
    RbacSealedAttach result = RbacSealedAttach::Blocked;
    bool migrated_legacy = false;
    {
        RbacPersistMutexGuard persist_guard;
        u8* plain = static_cast<u8*>(duetos::mm::KMalloc(kRbacMaxPayloadBytes));
        u32 len = 0;
        RbacSealedLoad load = RbacSealedLoad::IoError;
        if (plain != nullptr && store.load != nullptr && store.save != nullptr)
        {
            load = store.load(store.ctx, plain, kRbacMaxPayloadBytes, &len);
        }
        {
            sync::SpinLockGuard guard(g_rbac_lock);
            g_sealed_store = store;
            g_sealed_mode = SealedMode::Attached;
            g_legacy_migration_ran = false;
        }
        if (load == RbacSealedLoad::Ok && plain != nullptr && ImportPlainPayload(plain, len))
        {
            {
                sync::SpinLockGuard guard(g_rbac_lock);
                g_persist_blocked = false;
                g_initialized = true;
            }
            WipeFallbackAndRamVol();
            result = RbacSealedAttach::Restored;
        }
        else if (load == RbacSealedLoad::NoStore)
        {
            // One-time migration of any existing constant-key rbac.duet before
            // committing RBAC.DUE under K_rbac.
            u8* legacy_buf = static_cast<u8*>(duetos::mm::KMalloc(kRbacPersistedEnvelopeCap));
            bool legacy_from_store = false;
            if (legacy_buf != nullptr)
            {
                u32 legacy_len = 0;
                bool got_legacy = false;
                if (store.read_legacy != nullptr &&
                    store.read_legacy(store.ctx, legacy_buf, kRbacPersistedEnvelopeCap, &legacy_len) &&
                    legacy_len > 0 && legacy_len <= kRbacPersistedEnvelopeCap)
                {
                    got_legacy = true;
                    legacy_from_store = true;
                }
                else
                {
                    bool has_custom = false;
                    RbacPersistenceBackend backend{};
                    SnapshotBackend(&has_custom, &backend);
                    if (has_custom && backend.read != nullptr)
                    {
                        got_legacy = backend.read(kRbacPersistedPath, legacy_buf, kRbacPersistedEnvelopeCap,
                                                  &legacy_len, backend.ctx) &&
                                     legacy_len > 0 && legacy_len <= kRbacPersistedEnvelopeCap;
                    }
                    else
                    {
                        got_legacy = DefaultBackendRead(kRbacPersistedPath, legacy_buf, kRbacPersistedEnvelopeCap,
                                                        &legacy_len) &&
                                     legacy_len > 0 && legacy_len <= kRbacPersistedEnvelopeCap;
                    }
                }
                if (got_legacy && MigrateLegacyConstantKeyOnce(legacy_buf, legacy_len))
                {
                    migrated_legacy = true;
                }
                crypto::VolatileZero(legacy_buf, kRbacPersistedEnvelopeCap);
                duetos::mm::KFree(legacy_buf);
            }
            {
                sync::SpinLockGuard guard(g_rbac_lock);
                g_persist_blocked = false;
            }
            if (SavePersistedHeld())
            {
                if (migrated_legacy)
                {
                    if (legacy_from_store && store.remove_legacy != nullptr)
                        (void)store.remove_legacy(store.ctx);
                    sync::SpinLockGuard guard(g_rbac_lock);
                    g_legacy_migration_ran = true;
                }
                WipeFallbackAndRamVol();
                result = RbacSealedAttach::Migrated;
            }
            else
            {
                result = RbacSealedAttach::MigrationFailed;
            }
        }
        if (result != RbacSealedAttach::Restored && result != RbacSealedAttach::Migrated)
        {
            {
                sync::SpinLockGuard guard(g_rbac_lock);
                g_persist_blocked = true;
            }
            WipeFallbackAndRamVol();
        }
        if (plain != nullptr)
        {
            crypto::VolatileZero(plain, kRbacMaxPayloadBytes);
            duetos::mm::KFree(plain);
        }
    }
    if (migrated_legacy && result == RbacSealedAttach::Migrated)
    {
        KLOG_WARN("security", "rbac: migrated legacy constant-key rbac.duet into RBAC.DUE and removed legacy copy");
    }
    return result;
}

void RbacSealedStoreUnavailable()
{
    RbacPersistMutexGuard persist_guard;
    {
        sync::SpinLockGuard guard(g_rbac_lock);
        g_sealed_mode = SealedMode::Unavailable;
        g_sealed_store = RbacSealedStore{};
        g_persist_blocked = true;
        g_legacy_migration_ran = false;
    }
    WipeFallbackAndRamVol();
}

#if defined(DUETOS_HOST_TEST)
void RbacSealedResetForTest()
{
    RbacPersistMutexGuard persist_guard;
    sync::SpinLockGuard guard(g_rbac_lock);
    g_sealed_mode = SealedMode::None;
    g_sealed_store = RbacSealedStore{};
    g_persist_blocked = false;
    g_legacy_migration_ran = false;
}

void RbacResetBootKeyForTest()
{
    RbacPersistMutexGuard persist_guard;
    sync::SpinLockGuard guard(g_rbac_lock);
    crypto::VolatileZero(g_boot_ram_seal_key, sizeof(g_boot_ram_seal_key));
    g_boot_ram_seal_key_ready = false;
}
#endif

void RbacClearPersistedForTest()
{
    RbacPersistMutexGuard persist_guard;
    WipeFallbackAndRamVol();
}

void RbacInit()
{
    // Load and authenticate any persisted sealed RBAC snapshot first (across
    // boots via /system/secrets/rbac.duet or an installed persistence backend).
    // Fail closed to clean built-in defaults if absent, malformed, or tampered.
    if (RbacLoadPersisted())
    {
        {
            sync::SpinLockGuard guard(g_rbac_lock);
            g_initialized = true;
        }
        KLOG_INFO("security", "rbac: restored persisted sealed role + membership snapshot");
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

        g_persist_suspended = true;
        root_id = SeedRootLocked();
        SeedDeveloperLocked();
        SeedNetopLocked();
        SeedAuditorLocked();
        sandbox_id = SeedSandboxLocked();

        if (root_id != kRbacRoleInvalid && sandbox_id != kRbacRoleInvalid)
        {
            // Default memberships. The built-in admin account joins root;
            // the guest account joins sandbox; if a non-admin "user" account
            // exists (it doesn't in the v0 seed but might in test fixtures),
            // bind it to developer.
            (void)AddMembershipLocked("admin", root_id, nullptr);
            (void)AddMembershipLocked("guest", sandbox_id, nullptr);
            const RoleId dev_id = FindRoleLocked("developer");
            if (dev_id != kRbacRoleInvalid)
                (void)AddMembershipLocked("user", dev_id, nullptr);
            g_initialized = true;
        }
        g_persist_suspended = false;
    }

    if (root_id == kRbacRoleInvalid || sandbox_id == kRbacRoleInvalid)
    {
        Panic("rbac", "built-in role registration failed");
    }

    (void)RbacSavePersisted();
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
//     u32 format_version;           // = 1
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
    KASSERT(RbacRemoveMembership("guest", dev), "rbac/snapshot", "self-test: remove probe membership failed");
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
    // persisted sealed snapshot reloads intact.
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

    // Cleanup: if the probe membership wasn't there pre-export,
    // tear it down post-test so the canonical seeded state (and persisted
    // snapshot) is unchanged after the self-test runs.
    if (!was_member)
        KASSERT(RbacRemoveMembership("guest", dev), "rbac/snapshot", "self-test: cleanup remove failed");

    duetos::mm::KFree(envelope);
    arch::SerialWrite("[rbac-snapshot] self-test: PASS\n");
}

} // namespace duetos::security
