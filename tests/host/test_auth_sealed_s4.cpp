// test_auth_sealed_s4.cpp - hosted test of auth.cpp's durable sealed store
// bridge (sealing lane, slice 4) driven through the REAL seal core
// (seal_key.cpp / seal_store.cpp) over the fake volume + TPM of
// seal_fake_s4.h: migration of a public-key store into the sealed format
// (admins flagged must-change), restore across a reboot, the counter epoch
// advancing with every save, a replayed store blocking persistence until an
// admin replaces it, a locked store refusing every write (never the
// public-key fallback), and the auth lock contract.
//
// Covers kernel TUs: kernel/security/auth.cpp (AuthAttachSealedStore,
// AuthSealedStoreUnavailable, the sealed save / load routing),
// kernel/security/seal_key.cpp, kernel/security/seal_store.cpp.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "security/auth.h"
#include "security/event_ring.h"
#include "security/password_hash.h"
#include "security/persistence.h"
#include "security/seal_key.h"
#include "seal_fake_s4.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"
#include "util/random.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#define REQUIRE(cond)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            EXPECT_TRUE(cond);                                                                                         \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

namespace
{

std::mutex g_prng_mu;
duetos::u64 g_prng_state = 0x9E3779B97F4A7C15ULL;
std::atomic<duetos::u64> g_mono_ns{10'000'000'000ULL};
thread_local int g_spinlock_depth = 0;
std::mutex g_host_lock_mu;
std::atomic<duetos::u64> g_lock_contract_violations{0};

using KMallocHookFn = void (*)(void*);
KMallocHookFn g_kmalloc_hook = nullptr;
void* g_kmalloc_hook_ctx = nullptr;

duetos::u64 NextRand64()
{
    std::lock_guard<std::mutex> lock(g_prng_mu);
    g_prng_state += 0x9E3779B97F4A7C15ULL;
    duetos::u64 z = g_prng_state;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

} // namespace

namespace duetos::arch
{
bool IsEmulator()
{
    return true;
}
} // namespace duetos::arch

namespace duetos::core
{

// Entropy tier the auth code sees (first-boot password strength flag).
EntropyTier g_host_entropy_tier = EntropyTier::Rdrand;
EntropyTier RandomCurrentTier()
{
    return g_host_entropy_tier;
}

// Persistence seal gate (kernel/security/persistence.cpp): these suites
// model a seeded pool; test_entropy_seed_w3s_a7 covers the unseeded leg.
bool RandomIsSeeded()
{
    return true;
}

void RandomFillBytes(void* buf, u64 len)
{
    if (buf == nullptr)
    {
        return;
    }
    auto* p = static_cast<u8*>(buf);
    for (u64 i = 0; i < len; ++i)
    {
        p[i] = static_cast<u8>(NextRand64() >> 8);
    }
}

void Log(LogLevel, const char*, const char*, const char*, u32)
{
    if (g_spinlock_depth != 0)
    {
        g_lock_contract_violations.fetch_add(1u, std::memory_order_relaxed);
    }
}

void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32)
{
    if (g_spinlock_depth != 0)
    {
        g_lock_contract_violations.fetch_add(1u, std::memory_order_relaxed);
    }
}

} // namespace duetos::core

namespace duetos::sync
{

IrqFlags SpinLockAcquire(SpinLock& lock)
{
    if (g_spinlock_depth != 0)
    {
        g_lock_contract_violations.fetch_add(1u, std::memory_order_relaxed);
    }
    g_host_lock_mu.lock();
    const u32 cur = lock.next_ticket;
    lock.next_ticket = cur + 1u;
    lock.owner_cpu = 0u;
    ++g_spinlock_depth;
    return IrqFlags{0x200u};
}

void SpinLockRelease(SpinLock& lock, IrqFlags)
{
    --g_spinlock_depth;
    lock.owner_cpu = 0xFFFFFFFFu;
    const u32 cur = lock.now_serving;
    lock.now_serving = cur + 1u;
    g_host_lock_mu.unlock();
}

} // namespace duetos::sync

namespace duetos::mm
{

void* KMalloc(u64 bytes)
{
    if (g_spinlock_depth != 0)
    {
        g_lock_contract_violations.fetch_add(1u, std::memory_order_relaxed);
    }
    if (g_kmalloc_hook != nullptr)
    {
        KMallocHookFn fn = g_kmalloc_hook;
        void* ctx = g_kmalloc_hook_ctx;
        g_kmalloc_hook = nullptr;
        g_kmalloc_hook_ctx = nullptr;
        fn(ctx);
    }
    if (bytes == 0u)
    {
        return nullptr;
    }
    return std::malloc(static_cast<std::size_t>(bytes));
}

void KFree(void* ptr)
{
    if (g_spinlock_depth != 0)
    {
        g_lock_contract_violations.fetch_add(1u, std::memory_order_relaxed);
    }
    std::free(ptr);
}

} // namespace duetos::mm

namespace duetos::time
{

u64 MonotonicNs()
{
    return g_mono_ns.fetch_add(1000ULL, std::memory_order_relaxed) + 1000ULL;
}

} // namespace duetos::time

namespace duetos::sched
{

void SchedYield() {}

} // namespace duetos::sched

namespace duetos::security
{

void EventRingPublishKind(EventKind, u32, u64, u64, const char*)
{
    if (g_spinlock_depth != 0)
    {
        g_lock_contract_violations.fetch_add(1u, std::memory_order_relaxed);
    }
}

} // namespace duetos::security

namespace
{

using namespace duetos::core;

// The public-key store as AuthInit's backend: no seal key of its own, so
// auth seals it under the public constant (the pre-slice-4 situation).
struct LegacyStore
{
    std::vector<u8> blob;
    u32 writes = 0;
};

bool LegacyRead(const char*, u8* out, u32 cap, u32* out_len, void* ctx)
{
    auto* st = static_cast<LegacyStore*>(ctx);
    if (st->blob.empty() || st->blob.size() > cap)
        return false;
    std::memcpy(out, st->blob.data(), st->blob.size());
    *out_len = static_cast<u32>(st->blob.size());
    return true;
}

bool LegacyWrite(const char*, const u8* data, u32 len, void* ctx)
{
    auto* st = static_cast<LegacyStore*>(ctx);
    ++st->writes;
    st->blob.assign(data, data + len);
    return true;
}

LegacyStore g_legacy;

// The pre-slice-4 store was sealed under the compiled-in public literal; model it with a backend that
// still supplies that literal (the kernel's own default no longer does).
const char* LegacyPublicKey(void*)
{
    return "duetos-auth-boot-seal-v1";
}
Fake g_disk;
seal::SealUnlocked g_key{};
seal::SealScratch* g_scratch = new seal::SealScratch{};

AuthSealedLoad SealedLoad(void*, u8* plain, u32 cap, u32* out_len)
{
    switch (seal::SealStoreLoad(Platform(), &g_key, g_scratch, plain, cap, out_len))
    {
    case seal::SealStoreLoadResult::Ok:
        return AuthSealedLoad::Ok;
    case seal::SealStoreLoadResult::NoStore:
        return AuthSealedLoad::NoStore;
    case seal::SealStoreLoadResult::Unreadable:
        return AuthSealedLoad::Unreadable;
    case seal::SealStoreLoadResult::RolledBack:
        return AuthSealedLoad::RolledBack;
    case seal::SealStoreLoadResult::CounterError:
        return AuthSealedLoad::CounterError;
    case seal::SealStoreLoadResult::IoError:
        break;
    }
    return AuthSealedLoad::IoError;
}

bool SealedSave(void*, const u8* plain, u32 len)
{
    if (g_spinlock_depth != 0)
        g_lock_contract_violations.fetch_add(1u, std::memory_order_relaxed);
    return seal::SealStoreSave(Platform(), &g_key, g_scratch, plain, len) == seal::SealStoreSaveResult::Saved;
}

AuthSealedStore Store()
{
    AuthSealedStore st{};
    st.load = SealedLoad;
    st.save = SealedSave;
    st.ctx = nullptr;
    return st;
}

const seal::SealBinding kBinding = Binding(20);

// First boot of a fresh machine with the public-key store behind AuthInit.
void FreshMachine()
{
    g_disk = Fake{};
    g_fake = &g_disk;
    g_legacy = LegacyStore{};
    AuthSealedResetForTest();
    AuthPersistenceBackend backend{LegacyRead, LegacyWrite, LegacyPublicKey, &g_legacy};
    AuthSetPersistenceBackend(&backend);
    AuthClearPersistedForTest();
    AuthInit();
}

void ProvisionAndAttach(AuthSealedAttach expect)
{
    EXPECT_EQ(seal::SealKeyProvision(Platform(), seal::SealMode::Tpm, nullptr, 0, kBinding, &g_key),
              seal::SealProvisionResult::Provisioned);
    EXPECT_EQ(AuthAttachSealedStore(Store()), expect);
}

// Reboot: auth starts over (the sealed attach of the last boot is gone),
// then the boot unlocks the key again and attaches.
AuthSealedAttach Reboot()
{
    AuthSealedResetForTest(); // nothing survives a reboot but the disk
    AuthInit();               // the public-key store first, as at boot
    seal::SealUnlockedWipe(&g_key);
    if (seal::SealKeyUnlock(Platform(), kBinding, nullptr, nullptr, &g_key, nullptr) !=
        seal::SealUnlockResult::Unlocked)
    {
        AuthSealedStoreUnavailable();
        return AuthSealedAttach::Blocked;
    }
    return AuthAttachSealedStore(Store());
}

std::string AdminOtp()
{
    char buf[32] = {};
    if (!AuthFirstBootAdminPassword(buf, sizeof(buf)))
        return std::string();
    return std::string(buf);
}

bool VerifyAdmin(const std::string& pw)
{
    return AuthPasswordChangeRequired("admin") ? AuthVerifyOneTimePassword("admin", pw.c_str())
                                               : AuthVerify("admin", pw.c_str());
}

void TestMigrateRestoreAndEpoch()
{
    FreshMachine();
    const std::string otp = AdminOtp();
    REQUIRE(!otp.empty());
    REQUIRE(AuthChangePassword("admin", otp.c_str(), "Operator-Pass-1"));
    AuthInit(); // pre-slice-4 reboot: restored from the public-key store
    EXPECT_FALSE(AuthPasswordChangeRequired("admin"));
    EXPECT_TRUE(VerifyAdmin("Operator-Pass-1"));
    const u32 legacy_writes = g_legacy.writes;

    // Slice-4 boot: provision, migrate. The forgeable source flags admin.
    ProvisionAndAttach(AuthSealedAttach::Migrated);
    EXPECT_TRUE(AuthPasswordChangeRequired("admin"));
    EXPECT_TRUE(VerifyAdmin("Operator-Pass-1")); // via the one-time path only
    EXPECT_FALSE(AuthVerify("admin", "Operator-Pass-1"));
    EXPECT_EQ(g_disk.files.count(seal::kStorePath), 1u);
    EXPECT_EQ(g_disk.counter, 42u);
    EXPECT_TRUE(AuthAddUser("alice", "alice-pass-123", AuthRole::User));
    EXPECT_EQ(g_disk.counter, 43u);            // every save advances the epoch
    EXPECT_EQ(g_legacy.writes, legacy_writes); // the public-key store is never written again

    // Next boot restores from AUTH.DUE; the unchanged one-time admin
    // password is re-issued (and that is saved too).
    EXPECT_EQ(Reboot(), AuthSealedAttach::Restored);
    AccountView view{};
    EXPECT_TRUE(AuthAccountByName("alice", &view));
    EXPECT_TRUE(AuthVerify("alice", "alice-pass-123"));
    const std::string fresh = AdminOtp();
    EXPECT_FALSE(fresh.empty());
    EXPECT_TRUE(VerifyAdmin(fresh));
    EXPECT_FALSE(VerifyAdmin("Operator-Pass-1"));
    EXPECT_EQ(g_disk.counter, 44u);
    EXPECT_FALSE(AuthPersistenceBlocked());
    EXPECT_EQ(g_legacy.writes, legacy_writes);
}

void TestReplayBlocksThenAdminReplaces()
{
    FreshMachine();
    ProvisionAndAttach(AuthSealedAttach::Migrated);
    EXPECT_FALSE(AuthPasswordChangeRequired("guest")); // nothing flagged: no public-key restore
    EXPECT_TRUE(AuthAddUser("bob", "bob-pass-12345", AuthRole::User));
    const std::vector<u8> old_store = g_disk.files[seal::kStorePath];
    EXPECT_TRUE(AuthAddUser("carol", "carol-pass-1234", AuthRole::User));
    const u64 counter = g_disk.counter;

    g_disk.files[seal::kStorePath] = old_store; // offline replay of an older copy
    EXPECT_EQ(Reboot(), AuthSealedAttach::Blocked);
    EXPECT_TRUE(AuthPersistenceBlocked());
    AccountView view{};
    EXPECT_FALSE(AuthAccountByName("bob", &view)); // RAM-only defaults, not the replayed table
    EXPECT_TRUE(AuthAccountTableBlocked());
    // No account is created on the RAM-only table: RBAC.DUE rows are keyed by
    // name and may belong to a durable account of the same name.
    EXPECT_FALSE(AuthAddUser("dave", "dave-pass-12345", AuthRole::User));
    EXPECT_FALSE(AuthAccountByName("dave", &view));
    EXPECT_FALSE(AuthSavePersisted());
    EXPECT_TRUE(g_disk.files[seal::kStorePath] == old_store); // kept
    EXPECT_EQ(g_disk.counter, counter);

    // Admin recovery (console-bound, password re-entry) writes a new epoch.
    const std::string otp = AdminOtp();
    REQUIRE(AuthChangePassword("admin", otp.c_str(), "Recover-Pass-9"));
    REQUIRE(AuthLoginOn("admin", "Recover-Pass-9", AuthChannel::Local));
    // This fixture runs no RBAC store (no RbacInit, no RBAC backend), so the RBAC
    // resync after the replace cannot write, and the replace says so.
    EXPECT_EQ(AuthReplaceUnreadableStore(AuthChannel::Local, "Recover-Pass-9"), AuthReplaceResult::ReplacedRbacUnsaved);
    EXPECT_FALSE(AuthPersistenceBlocked());
    EXPECT_EQ(g_disk.counter, counter + 1);
    AuthLogout();
    // The replaced store is the durable table: creates work again.
    EXPECT_TRUE(AuthAddUser("dave", "dave-pass-12345", AuthRole::User));
    EXPECT_EQ(Reboot(), AuthSealedAttach::Restored);
    EXPECT_TRUE(AuthAccountByName("dave", &view));
    EXPECT_TRUE(AuthVerify("admin", "Recover-Pass-9"));
}

void TestLockedStoreRefusesEveryWrite()
{
    FreshMachine();
    ProvisionAndAttach(AuthSealedAttach::Migrated);
    const std::vector<u8> sealed = g_disk.files[seal::kStorePath];
    EXPECT_FALSE(g_legacy.blob.empty()); // AuthInit wrote the public-key store before slice 4 attached

    // PCRs changed: the key does not unseal, the boot locks the store.
    g_disk.pcr_state = 7;
    EXPECT_EQ(Reboot(), AuthSealedAttach::Blocked);
    EXPECT_TRUE(AuthPersistenceBlocked());
    EXPECT_FALSE(AuthAccountTableBlocked()); // locked (Unavailable), RBAC with it: creates allowed
    const u32 legacy_writes = g_legacy.writes;
    const std::string otp = AdminOtp();
    REQUIRE(AuthChangePassword("admin", otp.c_str(), "Locked-Pass-77"));
    EXPECT_TRUE(AuthAddUser("erin", "erin-pass-12345", AuthRole::User));
    EXPECT_FALSE(AuthSavePersisted());
    EXPECT_FALSE(AuthLoadPersisted()); // never reads the public-key store instead
    EXPECT_EQ(g_legacy.writes, legacy_writes);
    EXPECT_TRUE(g_disk.files[seal::kStorePath] == sealed);
    REQUIRE(AuthLoginOn("admin", "Locked-Pass-77", AuthChannel::Local));
    EXPECT_EQ(AuthReplaceUnreadableStore(AuthChannel::Local, "Locked-Pass-77"), AuthReplaceResult::SaveFailed);
    EXPECT_TRUE(g_disk.files[seal::kStorePath] == sealed);
    EXPECT_EQ(g_legacy.writes, legacy_writes);
    AuthLogout();
    g_disk.pcr_state = 1;
    EXPECT_EQ(Reboot(), AuthSealedAttach::Restored); // nothing was lost
}

void TestCounterErrorAtAttach()
{
    FreshMachine();
    ProvisionAndAttach(AuthSealedAttach::Migrated);
    g_disk.read_error_code = TpmNvError::NotDefined; // the Index vanished (TPM cleared)
    EXPECT_EQ(Reboot(), AuthSealedAttach::Blocked);
    EXPECT_TRUE(AuthPersistenceBlocked());
    EXPECT_FALSE(AuthSavePersisted());
    g_disk.read_error_code = TpmNvError::None;
}

void TestRestoreLiftsLegacyBlock()
{
    // The public-key store is unreadable at AuthInit (blocked), then the
    // sealed store restores: the block belonged to the superseded store.
    FreshMachine();
    ProvisionAndAttach(AuthSealedAttach::Migrated);
    EXPECT_TRUE(AuthAddUser("frank", "frank-pass-1234", AuthRole::User));
    REQUIRE(g_legacy.blob.size() > 80);
    g_legacy.blob[80] ^= 0x01;
    EXPECT_EQ(Reboot(), AuthSealedAttach::Restored);
    EXPECT_FALSE(AuthPersistenceBlocked());
    const u64 before = g_disk.counter;
    EXPECT_TRUE(AuthAddUser("gina", "gina-pass-12345", AuthRole::User));
    EXPECT_EQ(g_disk.counter, before + 1);
}

void TestMigrationWriteFailure()
{
    FreshMachine();
    g_disk.fail_write_path = 1;
    ProvisionAndAttach(AuthSealedAttach::MigrationFailed);
    EXPECT_TRUE(AuthPersistenceBlocked());
    EXPECT_EQ(g_disk.files.count(seal::kStorePath), 0u);
    // No AUTH.DUE exists, so no durable account shares a name with a RAM one:
    // creates are not refused (only an existing, unusable store refuses them).
    EXPECT_FALSE(AuthAccountTableBlocked());
    EXPECT_TRUE(AuthAddUser("hal", "hal-pass-123456", AuthRole::User));
}

} // namespace

namespace duetos::security
{
void SetHostTestArgon2idProfile(u32 memory_kib, u32 time_cost); // password_hash.cpp, DUETOS_HOST_TEST only
}

int main()
{
    // Exercises sealed store bridge/epoch/replay logic, not Argon2id cost policy.
    duetos::security::SetHostTestArgon2idProfile(16u, 1u);
    TestMigrateRestoreAndEpoch();
    TestReplayBlocksThenAdminReplaces();
    TestLockedStoreRefusesEveryWrite();
    TestCounterErrorAtAttach();
    TestRestoreLiftsLegacyBlock();
    TestMigrationWriteFailure();
    AuthSealedStoreUnavailable();
    AuthSetPersistenceBackend(nullptr);
    EXPECT_EQ(g_lock_contract_violations.load(std::memory_order_relaxed), 0ULL);
    return ::duetos_host_test::finish_main("auth_sealed_s4");
}
