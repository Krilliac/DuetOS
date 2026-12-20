/*
 * DuetOS — RBAC sealed-store persistence & RAM-only fallback (W4-2 / W4-2b).
 *
 * Durable store (installed system volume): /RBAC.DUE sealed under K_rbac via
 * security/seal_boot.cpp (`RbacAttachSealedStore`). Once attached, /RBAC.DUE is
 * the sole save/load target; the RAM-only store and its per-boot key are wiped
 * and never consulted again this boot.
 *
 * RAM-only store (no installed system volume): /system/secrets/rbac.duet on
 * RamVol (or an injected test backend), sealed under a per-boot CSPRNG random
 * key (never a constant key; fails closed when hardware entropy is unseeded).
 *
 * Lock ordering: g_rbac_persist_mutex -> g_persist_lock; ExportPlainPayload /
 * ImportPlainPayload take rbac.cpp's g_rbac_lock strictly outside g_persist_lock.
 */

#include "security/rbac.h"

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
#include "mm/kheap.h"
#include "security/persistence.h"
#include "security/rbac_internal.h"
#include "sync/lockdep.h"
#include "sync/spinlock.h"
#include "util/random.h"
#include "util/types.h"

namespace duetos::security
{

namespace
{

constexpr u32 kRbacPersistedEnvelopeCap = 4096;
constexpr u32 kRbacBootKeyRawBytes = 32;
constexpr u32 kRbacBootKeyHexChars = kRbacBootKeyRawBytes * 2; // 64 hex chars

constinit sync::SpinLock g_persist_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};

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

// Per-boot CSPRNG key for the RAM-only store when no installed system volume
// is attached (never a constant key). Guarded by g_persist_lock.
char g_boot_ram_seal_key[kRbacBootKeyHexChars + 1] = {};
bool g_boot_ram_seal_key_ready = false;

enum class SealedMode : u8
{
    None,
    Attached,
    Unavailable,
};

SealedMode g_sealed_mode = SealedMode::None;
RbacSealedStore g_sealed_store{};
bool g_persist_blocked = false;

RbacPersistenceBackend g_custom_backend{};
bool g_has_custom_backend = false;

// In-kernel sealed snapshot fallback store (used when RamVol is unavailable
// or in host tests without a custom backend, only while SealedMode::None).
u8 g_fallback_sealed_blob[kRbacPersistedEnvelopeCap] = {};
u32 g_fallback_sealed_len = 0;

bool EnsureBootRamSealKey(char out_key[kRbacBootKeyHexChars + 1])
{
    {
        sync::SpinLockGuard guard(g_persist_lock);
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
        sync::SpinLockGuard guard(g_persist_lock);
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

// Wipe the RAM-only blob, the per-boot RAM seal key, and any RamVol copy.
void WipeFallbackAndRamVol()
{
    {
        sync::SpinLockGuard guard(g_persist_lock);
        g_fallback_sealed_len = 0;
        crypto::VolatileZero(g_fallback_sealed_blob, sizeof(g_fallback_sealed_blob));
        crypto::VolatileZero(g_boot_ram_seal_key, sizeof(g_boot_ram_seal_key));
        g_boot_ram_seal_key_ready = false;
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
    sync::SpinLockGuard guard(g_persist_lock);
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
    {
        sync::SpinLockGuard guard(g_persist_lock);
        for (u32 i = 0; i < len; ++i)
            g_fallback_sealed_blob[i] = data[i];
        g_fallback_sealed_len = len;
    }
#if !defined(DUETOS_HOST_TEST)
    if (path != nullptr)
    {
        (void)duetos::fs::RamVolMkdir("/system");
        (void)duetos::fs::RamVolMkdir("/system/secrets");
        (void)duetos::fs::RamVolCreate(path);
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

bool SavePersistedHeld()
{
    // While the attached AUTH.DUE is unusable this boot, the account table is
    // RAM-only seeded defaults, but RBAC.DUE rows are keyed by name: a grant or
    // purge made for the seeded `guest` here would land on the durable `guest`
    // at the next good boot. RBAC changes then stay in RAM; nothing is written
    // (attach migration included) until an admin replaces the auth store
    // (AuthReplaceUnreadableStore), whose RBAC sync then writes the live table.
    // Takes g_auth_lock under g_rbac_persist_mutex: auth never takes this mutex
    // and never calls RBAC with g_auth_lock held.
    if (duetos::core::AuthAccountTableBlocked())
        return false;

    SealedMode sealed_mode = SealedMode::None;
    RbacSealedStore sealed_store{};
    bool persist_blocked = false;
    bool has_custom = false;
    RbacPersistenceBackend backend{};
    {
        sync::SpinLockGuard guard(g_persist_lock);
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
        u8* plain = static_cast<u8*>(duetos::mm::KMalloc(rbac_internal::kRbacMaxPayloadBytes));
        if (plain == nullptr)
            return false;
        u32 plain_len = 0;
        const bool ok = rbac_internal::ExportPlainPayload(plain, rbac_internal::kRbacMaxPayloadBytes, &plain_len) &&
                        sealed_store.save(sealed_store.ctx, plain, plain_len);
        crypto::VolatileZero(plain, rbac_internal::kRbacMaxPayloadBytes);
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
        sync::SpinLockGuard guard(g_persist_lock);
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
        u8* plain = static_cast<u8*>(duetos::mm::KMalloc(rbac_internal::kRbacMaxPayloadBytes));
        if (plain == nullptr)
            return false;
        u32 plain_len = 0;
        const bool ok = (sealed_store.load(sealed_store.ctx, plain, rbac_internal::kRbacMaxPayloadBytes, &plain_len) ==
                         RbacSealedLoad::Ok) &&
                        rbac_internal::ImportPlainPayload(plain, plain_len);
        crypto::VolatileZero(plain, rbac_internal::kRbacMaxPayloadBytes);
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
    sync::SpinLockGuard guard(g_persist_lock);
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

bool RbacLoadPersisted()
{
    RbacPersistMutexGuard persist_guard;
    return LoadPersistedHeld();
}

bool RbacPersistenceBlocked()
{
    sync::SpinLockGuard guard(g_persist_lock);
    return g_persist_blocked;
}

namespace rbac_internal
{
bool DurableStoreBlocked()
{
    sync::SpinLockGuard guard(g_persist_lock);
    return g_sealed_mode == SealedMode::Attached && g_persist_blocked;
}
} // namespace rbac_internal

RbacSealedAttach RbacAttachSealedStore(const RbacSealedStore& store)
{
    RbacSealedAttach result = RbacSealedAttach::Blocked;
    RbacPersistMutexGuard persist_guard;
    u8* plain = static_cast<u8*>(duetos::mm::KMalloc(rbac_internal::kRbacMaxPayloadBytes));
    u32 len = 0;
    RbacSealedLoad load = RbacSealedLoad::IoError;
    if (plain != nullptr && store.load != nullptr && store.save != nullptr)
    {
        load = store.load(store.ctx, plain, rbac_internal::kRbacMaxPayloadBytes, &len);
    }
    {
        sync::SpinLockGuard guard(g_persist_lock);
        g_sealed_store = store;
        g_sealed_mode = SealedMode::Attached;
    }
    if (load == RbacSealedLoad::Ok && plain != nullptr && rbac_internal::ImportPlainPayload(plain, len))
    {
        {
            sync::SpinLockGuard guard(g_persist_lock);
            g_persist_blocked = false;
        }
        rbac_internal::MarkInitialized();
        WipeFallbackAndRamVol();
        result = RbacSealedAttach::Restored;
    }
    else if (load == RbacSealedLoad::NoStore)
    {
        // Seal the live role + membership table directly into RBAC.DUE (mirroring
        // AuthAttachSealedStore). Leave g_persist_blocked clear on MigrationFailed
        // so the deferred re-seal path (boot_bringup.cpp) can retry once entropy
        // arrives.
        {
            sync::SpinLockGuard guard(g_persist_lock);
            g_persist_blocked = false;
        }
        WipeFallbackAndRamVol();
        result = SavePersistedHeld() ? RbacSealedAttach::Migrated : RbacSealedAttach::MigrationFailed;
    }
    else
    {
        {
            sync::SpinLockGuard guard(g_persist_lock);
            g_persist_blocked = true;
        }
        WipeFallbackAndRamVol();
        result = RbacSealedAttach::Blocked;
    }
    if (plain != nullptr)
    {
        crypto::VolatileZero(plain, rbac_internal::kRbacMaxPayloadBytes);
        duetos::mm::KFree(plain);
    }
    return result;
}

void RbacSealedStoreUnavailable()
{
    RbacPersistMutexGuard persist_guard;
    {
        sync::SpinLockGuard guard(g_persist_lock);
        g_sealed_mode = SealedMode::Unavailable;
        g_sealed_store = RbacSealedStore{};
        g_persist_blocked = true;
    }
    WipeFallbackAndRamVol();
}

#if defined(DUETOS_HOST_TEST)
void RbacSealedResetForTest()
{
    RbacPersistMutexGuard persist_guard;
    sync::SpinLockGuard guard(g_persist_lock);
    g_sealed_mode = SealedMode::None;
    g_sealed_store = RbacSealedStore{};
    g_persist_blocked = false;
}

void RbacResetBootKeyForTest()
{
    RbacPersistMutexGuard persist_guard;
    sync::SpinLockGuard guard(g_persist_lock);
    crypto::VolatileZero(g_boot_ram_seal_key, sizeof(g_boot_ram_seal_key));
    g_boot_ram_seal_key_ready = false;
}

bool RbacBootKeyReadyForTest()
{
    sync::SpinLockGuard guard(g_persist_lock);
    return g_boot_ram_seal_key_ready;
}
#endif

void RbacClearPersistedForTest()
{
    RbacPersistMutexGuard persist_guard;
    WipeFallbackAndRamVol();
}

} // namespace duetos::security
