// test_auth_persist_wave22.cpp — Hosted ASan+UBSan + MSVC /W4 /WX unit tests
// for Wave 22 sealed account-table persistence (`/system/secrets/auth.duet`,
// Argon2id KEK + ChaCha20-Poly1305 AEAD, "DAUT" v1 payload).
//
// Covers kernel TU: kernel/security/auth.cpp (+ persistence.cpp, password_hash.cpp).

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "security/auth.h"
#include "security/event_ring.h"
#include "security/password_hash.h"
#include "security/persistence.h"
#include "security/rbac.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"
#include "util/random.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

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
// model a seeded pool except where a test flips g_host_seeded off;
// test_entropy_seed_w3s_a7 covers the real random.cpp seeding contract.
bool g_host_seeded = true;
// One-shot hook run inside the next RandomIsSeeded call, after the value
// that call returns has been read: models the pool seeding (and other work)
// landing between an encoder's seeded check and the rest of its encode.
void (*g_host_seeded_hook)() = nullptr;
bool RandomIsSeeded()
{
    const bool seeded = g_host_seeded;
    if (g_host_seeded_hook != nullptr)
    {
        void (*hook)() = g_host_seeded_hook;
        g_host_seeded_hook = nullptr;
        hook();
    }
    return seeded;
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

// Every event the auth code published since the last clear.
struct RecordedEvent
{
    EventKind kind;
    u64 aux1;
    std::string tag;
};
std::mutex g_events_mu;
std::vector<RecordedEvent> g_events;

void EventRingPublishKind(EventKind kind, u32, u64 aux1, u64, const char* tag)
{
    {
        std::lock_guard<std::mutex> lock(g_events_mu);
        g_events.push_back({kind, aux1, tag != nullptr ? tag : ""});
    }
    if (g_spinlock_depth != 0)
    {
        g_lock_contract_violations.fetch_add(1u, std::memory_order_relaxed);
    }
}

} // namespace duetos::security

namespace
{

using duetos::u32;
using duetos::u64;
using duetos::u8;

constexpr u32 kSubHdrBytes = 24u;
constexpr u32 kAccountRecBytes = 148u;

u32 LoadLE32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

void StoreLE32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v);
    p[1] = static_cast<u8>(v >> 8);
    p[2] = static_cast<u8>(v >> 16);
    p[3] = static_cast<u8>(v >> 24);
}

struct MockAuthStore
{
    std::vector<u8> blob;
    std::string last_read_path;
    std::string last_write_path;
    u32 read_calls = 0u;
    u32 write_calls = 0u;
    bool fail_writes = false;
    std::atomic<u32> in_flight_writes{0u};
    std::atomic<u32> max_concurrent_writes{0u};
    const char* key = "wave22-auth-seal-key-v1";
};

bool MockAuthRead(const char* path, u8* out, u32 cap, u32* out_len, void* ctx)
{
    if (g_spinlock_depth != 0)
    {
        g_lock_contract_violations.fetch_add(1u, std::memory_order_relaxed);
    }
    auto* store = static_cast<MockAuthStore*>(ctx);
    ++store->read_calls;
    if (path != nullptr)
    {
        store->last_read_path = path;
    }
    if (store->blob.empty() || store->blob.size() > cap)
    {
        return false;
    }
    std::memcpy(out, store->blob.data(), store->blob.size());
    *out_len = static_cast<u32>(store->blob.size());
    return true;
}

bool MockAuthWrite(const char* path, const u8* data, u32 len, void* ctx)
{
    if (g_spinlock_depth != 0)
    {
        g_lock_contract_violations.fetch_add(1u, std::memory_order_relaxed);
    }
    auto* store = static_cast<MockAuthStore*>(ctx);
    const u32 active = store->in_flight_writes.fetch_add(1u, std::memory_order_acq_rel) + 1u;
    u32 prev_max = store->max_concurrent_writes.load(std::memory_order_relaxed);
    while (active > prev_max &&
           !store->max_concurrent_writes.compare_exchange_weak(prev_max, active, std::memory_order_relaxed))
    {
    }
    ++store->write_calls;
    if (path != nullptr)
    {
        store->last_write_path = path;
    }
    if (store->fail_writes)
    {
        store->in_flight_writes.fetch_sub(1u, std::memory_order_acq_rel);
        return false;
    }
    store->blob.assign(data, data + len);
    store->in_flight_writes.fetch_sub(1u, std::memory_order_acq_rel);
    return true;
}

const char* MockAuthSealKey(void* ctx)
{
    if (g_spinlock_depth != 0)
    {
        g_lock_contract_violations.fetch_add(1u, std::memory_order_relaxed);
    }
    return static_cast<MockAuthStore*>(ctx)->key;
}

void ResetCleanAuth()
{
    duetos::core::AuthSetPersistenceBackend(nullptr);
    duetos::core::AuthClearPersistedForTest();
    duetos::core::AuthInit();
}

// A-S3: AuthInit seeds admin with a random one-time password (no
// well-known default). The local login UI reads it back; so do the tests.
std::string AdminOtp()
{
    char buf[32] = {};
    EXPECT_TRUE(duetos::core::AuthFirstBootAdminPassword(buf, sizeof(buf)));
    return std::string(buf);
}

// A one-time admin password verifies only through AuthVerifyOneTimePassword.
bool VerifyAdmin(const std::string& pw)
{
    using namespace duetos::core;
    return AuthPasswordChangeRequired("admin") ? AuthVerifyOneTimePassword("admin", pw.c_str())
                                               : AuthVerify("admin", pw.c_str());
}

constexpr const char* kLegacyPublicSealKey = "duetos-auth-boot-seal-v1";

// LG-auth-store-seal B2: the default (no custom backend) RAM store is sealed under a per-boot random key,
// never the compiled-in literal, and still reloads within the boot.
void TestRamStoreNotSealedUnderPublicKey()
{
    using namespace duetos::core;
    ResetCleanAuth();
    EXPECT_TRUE(AuthAddUser("lgseal", "lgseal-pw-1", AuthRole::User));
    EXPECT_TRUE(AuthSavePersisted());
    u8 blob[8192];
    const u32 len = AuthRamStoreCopyForTest(blob, sizeof(blob));
    EXPECT_TRUE(len > 0u);
    // Anyone who reads the source can derive the literal: it must not open the store.
    EXPECT_FALSE(AuthImportSnapshot(kLegacyPublicSealKey, blob, len));
    // Same boot: the store still reloads (the per-boot key is kept for this boot).
    EXPECT_TRUE(AuthLoadPersisted());
    AccountView v{};
    EXPECT_TRUE(AuthAccountByName("lgseal", &v));
    // A forged store sealed under the public literal is not what a later save leaves behind.
    AuthClearPersistedForTest();
    EXPECT_EQ(AuthRamStoreCopyForTest(blob, sizeof(blob)), 0u);
    ResetCleanAuth();
}

// A store from an earlier boot can only carry the legacy public key: it is still adopted (so an upgrade does
// not lock accounts out), and the next save no longer uses the literal.
void TestLegacyPublicKeyStoreAdopted()
{
    using namespace duetos::core;
    ResetCleanAuth();
    EXPECT_TRUE(AuthAddUser("legacyadm", "legacyadm-pw-1", AuthRole::Admin));
    AuthSnapshotParams params{};
    params.memory_kib = 16;
    params.time_cost = 1;
    params.parallelism = 1;
    u8 env[8192];
    u32 env_len = 0;
    EXPECT_TRUE(AuthExportSnapshot(kLegacyPublicSealKey, params, env, sizeof(env), &env_len));
    EXPECT_TRUE(env_len > 0u);
    // Fresh boot (no per-boot key yet) holding that older store.
    AuthClearPersistedForTest();
    EXPECT_TRUE(AuthRamStoreSetForTest(env, env_len));
    AuthInit();
    AccountView v{};
    EXPECT_TRUE(AuthAccountByName("legacyadm", &v));
    // The next save re-seals under the per-boot key, never the literal.
    EXPECT_TRUE(AuthSavePersisted());
    u8 blob[8192];
    const u32 len = AuthRamStoreCopyForTest(blob, sizeof(blob));
    EXPECT_TRUE(len > 0u);
    EXPECT_FALSE(AuthImportSnapshot(kLegacyPublicSealKey, blob, len));
    EXPECT_TRUE(AuthLoadPersisted());
    AuthClearPersistedForTest();
    ResetCleanAuth();
}

int g_wipe_hook_calls = 0;
void RecordSessionWipe()
{
    ++g_wipe_hook_calls;
}

// LG-auth-store-seal w3s-e2: deleting the logged-in account ends its session without a logout, so the wipe
// hook (shell history + console output) must run; deleting anyone else must not.
void TestDeletingSessionUserFiresWipeHook()
{
    using namespace duetos::core;
    ResetCleanAuth();
    g_wipe_hook_calls = 0;
    AuthSetSessionWipeHook(&RecordSessionWipe);
    EXPECT_TRUE(AuthAddUser("wipeme", "wipeme-pw-1", AuthRole::User));
    EXPECT_TRUE(AuthAddUser("bystander", "bystander-pw-1", AuthRole::User));
    EXPECT_TRUE(AuthLogin("wipeme", "wipeme-pw-1"));
    EXPECT_TRUE(AuthDeleteUser("bystander"));
    EXPECT_EQ(g_wipe_hook_calls, 0);
    EXPECT_TRUE(AuthDeleteUser("wipeme"));
    EXPECT_FALSE(AuthCurrentSession().active);
    EXPECT_EQ(g_wipe_hook_calls, 1);
    AuthSetSessionWipeHook(nullptr);
    ResetCleanAuth();
}

// LG-auth-store-seal U3: a failed save is recorded and surfaced, and cleared by the next success.
void TestSaveFailureIsRecorded()
{
    using namespace duetos::core;
    MockAuthStore store{};
    AuthPersistenceBackend backend{&MockAuthRead, &MockAuthWrite, &MockAuthSealKey, &store};
    AuthSetPersistenceBackend(&backend);
    AuthInit();
    EXPECT_FALSE(AuthLastSaveFailed());
    const u32 before = AuthSaveFailureCount();
    store.fail_writes = true;
    EXPECT_TRUE(AuthAddUser("unsaved", "unsaved-pw-1", AuthRole::User)); // RAM change stands
    EXPECT_TRUE(AuthLastSaveFailed());
    EXPECT_TRUE(AuthSaveFailureCount() > before);
    store.fail_writes = false;
    EXPECT_TRUE(AuthSetRole("unsaved", AuthRole::Guest));
    EXPECT_FALSE(AuthLastSaveFailed());
    AuthSetPersistenceBackend(nullptr);
    AuthClearPersistedForTest();
    ResetCleanAuth();
}

void TestSnapshotExportImportAndTamper()
{
    using namespace duetos::core;

    ResetCleanAuth();
    const std::string admin_pw = AdminOtp();
    EXPECT_EQ(AuthAccountCount(), 2u);
    EXPECT_TRUE(AuthAddUser("alice", "alice-pw-42", AuthRole::User));
    EXPECT_TRUE(AuthVerify("alice", "alice-pw-42"));

    AccountView pre_alice{};
    EXPECT_TRUE(AuthAccountByName("alice", &pre_alice));
    EXPECT_EQ(pre_alice.total_logins, 1u);
    EXPECT_TRUE(pre_alice.created_ns > 0u);
    EXPECT_TRUE(pre_alice.last_login_ns > 0u);

    const u32 enc_size = AuthSnapshotEncodedSize();
    EXPECT_TRUE(enc_size > duetos::security::kPersistenceHeaderBytes + duetos::security::kPersistenceMacBytes);

    std::vector<u8> env(enc_size, 0u);
    u32 written = 0u;
    AuthSnapshotParams params{16u, 1u, 1u};
    EXPECT_TRUE(AuthExportSnapshot("seal-pass-1", params, env.data(), static_cast<u32>(env.size()), &written));
    EXPECT_EQ(written, enc_size);
    EXPECT_EQ(env[0], static_cast<u8>('D'));
    EXPECT_EQ(env[1], static_cast<u8>('S'));
    EXPECT_EQ(env[2], static_cast<u8>('E'));
    EXPECT_EQ(env[3], static_cast<u8>('C'));

    // Mutate live table + establish an active session.
    EXPECT_TRUE(AuthDeleteUser("alice"));
    EXPECT_TRUE(AuthAddUser("bob", "bob-pw", AuthRole::User));
    EXPECT_TRUE(AuthLogin("bob", "bob-pw"));
    EXPECT_TRUE(AuthIsAuthenticated());

    AccountView v{};
    EXPECT_FALSE(AuthAccountByName("alice", &v));
    EXPECT_TRUE(AuthAccountByName("bob", &v));

    // Wrong password rejects without mutating live table.
    EXPECT_FALSE(AuthImportSnapshot("wrong-pass", env.data(), written));
    EXPECT_TRUE(AuthAccountByName("bob", &v));
    EXPECT_TRUE(AuthIsAuthenticated());

    // Tampered MAC rejects.
    {
        std::vector<u8> bad = env;
        bad[written - 1u] ^= 0x01u;
        EXPECT_FALSE(AuthImportSnapshot("seal-pass-1", bad.data(), written));
        EXPECT_TRUE(AuthAccountByName("bob", &v));
    }

    // Tampered ciphertext rejects.
    {
        std::vector<u8> bad = env;
        bad[duetos::security::kPersistenceHeaderBytes + 8u] ^= 0x40u;
        EXPECT_FALSE(AuthImportSnapshot("seal-pass-1", bad.data(), written));
        EXPECT_TRUE(AuthAccountByName("bob", &v));
    }

    // Tampered cleartext header (covered by AEAD AD) rejects.
    {
        std::vector<u8> bad = env;
        bad[44u] ^= 0x01u;
        EXPECT_FALSE(AuthImportSnapshot("seal-pass-1", bad.data(), written));
        EXPECT_TRUE(AuthAccountByName("bob", &v));
    }

    // Truncated envelope rejects.
    EXPECT_FALSE(AuthImportSnapshot("seal-pass-1", env.data(), written - 1u));
    EXPECT_FALSE(AuthImportSnapshot("seal-pass-1", env.data(), 16u));

    // Valid import restores alice + metadata, reverts bob, and clears live session.
    EXPECT_TRUE(AuthImportSnapshot("seal-pass-1", env.data(), written));
    EXPECT_FALSE(AuthIsAuthenticated());
    EXPECT_FALSE(AuthAccountByName("bob", &v));
    EXPECT_TRUE(AuthAccountByName("alice", &v));
    EXPECT_EQ(v.role, AuthRole::User);
    EXPECT_TRUE(v.has_password);
    EXPECT_EQ(v.created_ns, pre_alice.created_ns);
    EXPECT_EQ(v.last_login_ns, pre_alice.last_login_ns);
    EXPECT_EQ(v.total_logins, pre_alice.total_logins);
    EXPECT_TRUE(AuthVerify("alice", "alice-pw-42"));
    EXPECT_FALSE(AuthVerify("alice", "wrong"));
    EXPECT_TRUE(VerifyAdmin(admin_pw));
    EXPECT_FALSE(AuthVerify("guest", ""));
}

void WriteValidAccountRow(u8* dst, const char* name, duetos::core::AuthRole role, bool has_pw)
{
    std::memset(dst, 0, kAccountRecBytes);
    std::memcpy(dst, name, std::strlen(name));
    dst[duetos::core::kAuthNameMax + 0u] = static_cast<u8>(role);
    dst[duetos::core::kAuthNameMax + 1u] = has_pw ? 1u : 0u;
    if (has_pw)
    {
        u32 off = duetos::core::kAuthNameMax + 4u;
        StoreLE32(dst + off, duetos::security::kPasswordRecordV2Version);
        StoreLE32(dst + off + 4u, static_cast<u32>(duetos::security::PasswordAlgorithm::Argon2id));
    }
}

bool SealAndImportRawPayload(const std::vector<u8>& payload)
{
    using namespace duetos::security;
    const u32 env_cap = PersistenceEncodedSize(1u, static_cast<u32>(payload.size()));
    std::vector<u8> env(env_cap, 0u);
    u32 written = 0u;
    PersistenceParams pp{16u, 1u, 1u};
    const bool encoded = PersistenceEncode(payload.data(), 1u, static_cast<u32>(payload.size()), "craft-pw", 8u, pp,
                                           env.data(), env_cap, &written);
    EXPECT_TRUE(encoded);
    return duetos::core::AuthImportSnapshot("craft-pw", env.data(), written);
}

void TestCraftedDautPayloadRejection()
{
    using namespace duetos::core;

    ResetCleanAuth();
    const std::string admin_pw = AdminOtp();
    auto make_header = [](std::vector<u8>& buf, const char* magic, u32 ver, u32 count, u32 rec_size)
    {
        buf[0] = static_cast<u8>(magic[0]);
        buf[1] = static_cast<u8>(magic[1]);
        buf[2] = static_cast<u8>(magic[2]);
        buf[3] = static_cast<u8>(magic[3]);
        StoreLE32(buf.data() + 4u, ver);
        StoreLE32(buf.data() + 8u, count);
        StoreLE32(buf.data() + 12u, rec_size);
    };

    // 1. Bad magic.
    {
        std::vector<u8> p(kSubHdrBytes + kAccountRecBytes, 0u);
        make_header(p, "NOPE", 1u, 1u, kAccountRecBytes);
        WriteValidAccountRow(p.data() + kSubHdrBytes, "admin", AuthRole::Admin, false);
        EXPECT_FALSE(SealAndImportRawPayload(p));
    }

    // 2. Bad format version (3 is newer than this build: a downgrade).
    {
        std::vector<u8> p(kSubHdrBytes + kAccountRecBytes, 0u);
        make_header(p, "DAUT", 3u, 1u, kAccountRecBytes);
        WriteValidAccountRow(p.data() + kSubHdrBytes, "admin", AuthRole::Admin, false);
        EXPECT_FALSE(SealAndImportRawPayload(p));
    }

    // 3. Zero accounts.
    {
        std::vector<u8> p(kSubHdrBytes, 0u);
        make_header(p, "DAUT", 1u, 0u, kAccountRecBytes);
        EXPECT_FALSE(SealAndImportRawPayload(p));
    }

    // 4. Exceeds kAuthMaxAccounts (17 > 16).
    {
        std::vector<u8> p(kSubHdrBytes + kAccountRecBytes, 0u);
        make_header(p, "DAUT", 1u, kAuthMaxAccounts + 1u, kAccountRecBytes);
        WriteValidAccountRow(p.data() + kSubHdrBytes, "admin", AuthRole::Admin, false);
        EXPECT_FALSE(SealAndImportRawPayload(p));
    }

    // 5. Wrong record size.
    {
        std::vector<u8> p(kSubHdrBytes + kAccountRecBytes, 0u);
        make_header(p, "DAUT", 1u, 1u, kAccountRecBytes - 4u);
        WriteValidAccountRow(p.data() + kSubHdrBytes, "admin", AuthRole::Admin, false);
        EXPECT_FALSE(SealAndImportRawPayload(p));
    }

    // 6. Invalid role enum value.
    {
        std::vector<u8> p(kSubHdrBytes + kAccountRecBytes, 0u);
        make_header(p, "DAUT", 1u, 1u, kAccountRecBytes);
        WriteValidAccountRow(p.data() + kSubHdrBytes, "admin", AuthRole::Admin, false);
        p[kSubHdrBytes + kAuthNameMax] = 99u;
        EXPECT_FALSE(SealAndImportRawPayload(p));
    }

    // 7. Invalid username (contains space).
    {
        std::vector<u8> p(kSubHdrBytes + kAccountRecBytes, 0u);
        make_header(p, "DAUT", 1u, 1u, kAccountRecBytes);
        WriteValidAccountRow(p.data() + kSubHdrBytes, "bad name", AuthRole::Admin, false);
        EXPECT_FALSE(SealAndImportRawPayload(p));
    }

    // 8. Duplicate usernames.
    {
        std::vector<u8> p(kSubHdrBytes + 2u * kAccountRecBytes, 0u);
        make_header(p, "DAUT", 1u, 2u, kAccountRecBytes);
        WriteValidAccountRow(p.data() + kSubHdrBytes, "admin", AuthRole::Admin, false);
        WriteValidAccountRow(p.data() + kSubHdrBytes + kAccountRecBytes, "admin", AuthRole::Admin, false);
        EXPECT_FALSE(SealAndImportRawPayload(p));
    }

    // 9. Zero admin accounts (only Guest/User).
    {
        std::vector<u8> p(kSubHdrBytes + kAccountRecBytes, 0u);
        make_header(p, "DAUT", 1u, 1u, kAccountRecBytes);
        WriteValidAccountRow(p.data() + kSubHdrBytes, "guest", AuthRole::Guest, false);
        EXPECT_FALSE(SealAndImportRawPayload(p));
    }

    // 10. has_password=1 with invalid password algorithm tag.
    {
        std::vector<u8> p(kSubHdrBytes + kAccountRecBytes, 0u);
        make_header(p, "DAUT", 1u, 1u, kAccountRecBytes);
        WriteValidAccountRow(p.data() + kSubHdrBytes, "admin", AuthRole::Admin, true);
        StoreLE32(p.data() + kSubHdrBytes + kAuthNameMax + 8u, 99u);
        EXPECT_FALSE(SealAndImportRawPayload(p));
    }

    // Live defaults must remain completely untouched after every rejection.
    EXPECT_EQ(AuthAccountCount(), 2u);
    EXPECT_TRUE(VerifyAdmin(admin_pw));
}

void TestPersistRoundTripAcrossReboot()
{
    using namespace duetos::core;

    MockAuthStore store{};
    AuthPersistenceBackend backend{&MockAuthRead, &MockAuthWrite, &MockAuthSealKey, &store};
    AuthSetPersistenceBackend(&backend);

    // 1. Clean first boot on empty backend -> seeds defaults and persists to /system/secrets/auth.duet.
    AuthInit();
    const std::string admin_pw_boot1 = AdminOtp();
    EXPECT_EQ(AuthAccountCount(), 2u);
    EXPECT_TRUE(store.write_calls >= 1u);
    EXPECT_FALSE(store.blob.empty());
    EXPECT_STREQ(store.last_write_path.c_str(), kAuthPersistedPath);

    // 2. Runtime mutations: add user, promote role, rotate password -> auto-persisted outside lock.
    const u32 writes_after_init = store.write_calls;
    EXPECT_TRUE(AuthAddUser("carol", "carol-init-pw", AuthRole::User));
    EXPECT_EQ(store.write_calls, writes_after_init + 1u);

    EXPECT_TRUE(AuthSetRole("carol", AuthRole::Admin));
    EXPECT_EQ(store.write_calls, writes_after_init + 2u);

    EXPECT_TRUE(AuthChangePassword("carol", "carol-init-pw", "carol-new-pw"));
    EXPECT_EQ(store.write_calls, writes_after_init + 3u);

    const std::vector<u8> saved_blob = store.blob;
    EXPECT_TRUE(saved_blob.size() > 100u);

    // 3. Wipe live state via clean default boot to prove in-memory table is truly cleared.
    AuthSetPersistenceBackend(nullptr);
    AuthClearPersistedForTest();
    AuthInit();
    AccountView v{};
    EXPECT_FALSE(AuthAccountByName("carol", &v));
    EXPECT_EQ(AuthAccountCount(), 2u);

    // 4. Simulated reboot with persisted backend attached -> AuthInit() adopts sealed snapshot.
    store.blob = saved_blob;
    AuthSetPersistenceBackend(&backend);
    AuthInit();
    EXPECT_STREQ(store.last_read_path.c_str(), kAuthPersistedPath);
    EXPECT_EQ(AuthAccountCount(), 3u);
    EXPECT_TRUE(AuthAccountByName("carol", &v));
    EXPECT_EQ(v.role, AuthRole::Admin);
    EXPECT_TRUE(v.has_password);
    EXPECT_FALSE(AuthVerify("carol", "carol-init-pw"));
    EXPECT_TRUE(AuthVerify("carol", "carol-new-pw"));
    // Boot 1's one-time password was sealed with the must-change flag and
    // never changed: the adopted store does not keep it as a permanent admin
    // credential. AuthInit issues (announces, displays) a fresh one-time
    // password and the forced change still applies.
    EXPECT_FALSE(AuthVerify("admin", admin_pw_boot1.c_str()));
    EXPECT_FALSE(AuthVerifyOneTimePassword("admin", admin_pw_boot1.c_str()));
    (void)AuthUnlockUser("admin");
    EXPECT_TRUE(AuthPasswordChangeRequired("admin"));
    const std::string admin_pw_boot2 = AdminOtp();
    EXPECT_TRUE(admin_pw_boot2 != admin_pw_boot1);
    EXPECT_FALSE(AuthLogin("admin", admin_pw_boot2.c_str()));
    EXPECT_TRUE(AuthVerifyOneTimePassword("admin", admin_pw_boot2.c_str()));
    EXPECT_FALSE(AuthVerify("guest", ""));

    // 5. Wrong seal key -> AuthLoadPersisted() fails closed without touching live state.
    store.key = "wrong-seal-key";
    EXPECT_FALSE(AuthLoadPersisted());
    EXPECT_TRUE(AuthAccountByName("carol", &v));

    // 6. Tampered ciphertext -> AuthLoadPersisted() rejects, and AuthInit() fails closed to defaults.
    store.key = "wave22-auth-seal-key-v1";
    store.blob = saved_blob;
    store.blob[store.blob.size() - 24u] ^= 0x80u;
    EXPECT_FALSE(AuthLoadPersisted());
    EXPECT_TRUE(AuthAccountByName("carol", &v));

    AuthInit();
    EXPECT_EQ(AuthAccountCount(), 2u);
    EXPECT_FALSE(AuthAccountByName("carol", &v));
    const std::string admin_pw_fresh = AdminOtp();
    EXPECT_TRUE(admin_pw_fresh != admin_pw_boot1);
    EXPECT_TRUE(VerifyAdmin(admin_pw_fresh));
    EXPECT_FALSE(AuthVerify("guest", ""));

    // 7. Deletion persists across simulated reboot.
    store.blob = saved_blob;
    AuthInit();
    EXPECT_TRUE(AuthAccountByName("carol", &v));
    EXPECT_TRUE(AuthDeleteUser("carol"));
    EXPECT_FALSE(AuthAccountByName("carol", &v));
    AuthInit();
    EXPECT_FALSE(AuthAccountByName("carol", &v));
    EXPECT_EQ(AuthAccountCount(), 2u);

    AuthSetPersistenceBackend(nullptr);
    AuthClearPersistedForTest();
}

void TestAccountLimitsAndBadInputBounds()
{
    using namespace duetos::core;

    ResetCleanAuth();

    // Bad username/password/role validation.
    EXPECT_FALSE(AuthAddUser(nullptr, "pw", AuthRole::User));
    EXPECT_FALSE(AuthAddUser("", "pw", AuthRole::User));
    EXPECT_FALSE(AuthAddUser("bad user", "pw", AuthRole::User));
    EXPECT_FALSE(AuthAddUser("bad\tuser", "pw", AuthRole::User));
    EXPECT_FALSE(AuthAddUser("01234567890123456789012345678901", "pw", AuthRole::User)); // 32 chars >= kAuthNameMax
    EXPECT_FALSE(AuthAddUser("okuser", nullptr, AuthRole::User));
    EXPECT_FALSE(AuthAddUser("okuser", "bad pw", AuthRole::User));
    std::string pw64(64u, 'x');
    EXPECT_FALSE(AuthAddUser("okuser", pw64.c_str(), AuthRole::User));
    EXPECT_FALSE(AuthAddUser("admin", "dup", AuthRole::User));
    EXPECT_FALSE(AuthAddUser("badrole", "pw", static_cast<AuthRole>(99u)));
    EXPECT_FALSE(AuthSetRole("admin", static_cast<AuthRole>(99u)));
    EXPECT_FALSE(AuthSetRole("nonexistent", AuthRole::User));
    EXPECT_FALSE(AuthSetRole(nullptr, AuthRole::User));

    // Last-admin guard on both AuthDeleteUser and AuthSetRole.
    EXPECT_FALSE(AuthDeleteUser("admin"));
    EXPECT_FALSE(AuthSetRole("admin", AuthRole::User));
    EXPECT_FALSE(AuthSetRole("admin", AuthRole::Guest));

    // Fill to exact kAuthMaxAccounts (2 seeded + 14 added = 16).
    for (u32 i = 0u; i < kAuthMaxAccounts - 2u; ++i)
    {
        char uname[16] = {};
        std::snprintf(uname, sizeof(uname), "user%02u", i);
        EXPECT_TRUE(AuthAddUser(uname, "slot-pw", AuthRole::User));
    }
    EXPECT_EQ(AuthAccountCount(), kAuthMaxAccounts);
    EXPECT_FALSE(AuthAddUser("overflow", "slot-pw", AuthRole::User));

    // Full 16-account table seals and reloads cleanly across simulated reboot.
    EXPECT_TRUE(AuthSyncPersisted());
    AuthInit();
    EXPECT_EQ(AuthAccountCount(), kAuthMaxAccounts);
    EXPECT_TRUE(AuthVerify("user13", "slot-pw"));
    EXPECT_FALSE(AuthVerify("user13", "wrong-pw"));

    // Snapshot API bad-input bounds.
    u8 tiny[16] = {};
    u32 out_len = 0u;
    AuthSnapshotParams ok_p{16u, 1u, 1u};
    AuthSnapshotParams bad_p{2048u, 1u, 1u};
    EXPECT_FALSE(AuthExportSnapshot(nullptr, ok_p, tiny, sizeof(tiny), &out_len));
    EXPECT_FALSE(AuthExportSnapshot("", ok_p, tiny, sizeof(tiny), &out_len));
    EXPECT_FALSE(AuthExportSnapshot("pw", ok_p, nullptr, 4096u, &out_len));
    EXPECT_FALSE(AuthExportSnapshot("pw", ok_p, tiny, sizeof(tiny), &out_len));
    std::vector<u8> big(4096u, 0u);
    EXPECT_FALSE(AuthExportSnapshot("pw", bad_p, big.data(), static_cast<u32>(big.size()), &out_len));
    EXPECT_FALSE(AuthImportSnapshot(nullptr, big.data(), 128u));
    EXPECT_FALSE(AuthImportSnapshot("", big.data(), 128u));
    EXPECT_FALSE(AuthImportSnapshot("pw", nullptr, 128u));
    EXPECT_FALSE(AuthImportSnapshot("pw", big.data(), 0u));
}

void TestLazyMigrationDoesNotRevertConcurrentPasswordRotation()
{
    using namespace duetos::core;
    namespace sec = duetos::security;

    ResetCleanAuth();

    // Build a valid DAUT v1 snapshot with admin + a legacy PBKDF2 account ("raceuser").
    const char* old_pw = "old-legacy-pw";
    const char* new_pw = "new-rotated-pw";
    const u32 old_pw_len = static_cast<u32>(std::strlen(old_pw));
    const u32 iters = sec::PasswordDefaultIterations();
    u8 salt[sec::kPasswordSaltBytes] = {};
    for (u32 i = 0u; i < sec::kPasswordSaltBytes; ++i)
    {
        salt[i] = static_cast<u8>(0xA5u ^ i);
    }
    sec::PasswordHashRecord v1{};
    sec::PasswordHashCreateExplicit(old_pw, old_pw_len, salt, iters, &v1);

    std::vector<u8> payload(kSubHdrBytes + 2u * kAccountRecBytes, 0u);
    payload[0] = static_cast<u8>('D');
    payload[1] = static_cast<u8>('A');
    payload[2] = static_cast<u8>('U');
    payload[3] = static_cast<u8>('T');
    StoreLE32(payload.data() + 4u, 1u);
    StoreLE32(payload.data() + 8u, 2u);
    StoreLE32(payload.data() + 12u, kAccountRecBytes);

    WriteValidAccountRow(payload.data() + kSubHdrBytes, "admin", AuthRole::Admin, false);

    u8* row = payload.data() + kSubHdrBytes + kAccountRecBytes;
    WriteValidAccountRow(row, "raceuser", AuthRole::User, true);
    u32 off = kAuthNameMax + 4u;
    StoreLE32(row + off, sec::kPasswordRecordV2Version);
    StoreLE32(row + off + 4u, static_cast<u32>(sec::PasswordAlgorithm::Pbkdf2HmacSha256));
    std::memcpy(row + off + 8u, v1.salt, sec::kPasswordSaltBytes);
    std::memcpy(row + off + 8u + sec::kPasswordSaltBytes, v1.hash, sec::kPasswordHashBytes);
    StoreLE32(row + off + 8u + sec::kPasswordSaltBytes + sec::kPasswordHashBytes, iters);

    EXPECT_TRUE(SealAndImportRawPayload(payload));

    // Arm a one-shot KMalloc hook that runs right when AuthVerify's unlocked
    // Argon2id lazy-migration allocates scratch blocks. The hook rotates
    // raceuser's password via AuthChangePassword (bumping password_gen).
    struct RaceHookCtx
    {
        bool fired = false;
        bool rotation_ok = false;
        const char* rotated_pw = nullptr;
    } hook_ctx{};
    hook_ctx.rotated_pw = new_pw;

    g_kmalloc_hook_ctx = &hook_ctx;
    g_kmalloc_hook = [](void* raw_ctx)
    {
        auto* ctx = static_cast<RaceHookCtx*>(raw_ctx);
        ctx->fired = true;
        ctx->rotation_ok = duetos::core::AuthChangePassword("raceuser", nullptr, ctx->rotated_pw);
    };

    // AuthVerify succeeds on the pre-rotation PBKDF2 record, triggers the
    // unlocked Argon2id upgrade + concurrent password rotation, and MUST detect
    // the password_gen mismatch so it skips overwriting the newly rotated hash.
    EXPECT_TRUE(AuthVerify("raceuser", old_pw));
    g_kmalloc_hook = nullptr;
    g_kmalloc_hook_ctx = nullptr;

    EXPECT_TRUE(hook_ctx.fired);
    EXPECT_TRUE(hook_ctx.rotation_ok);

    // Rotated password MUST remain active; old password MUST be rejected.
    EXPECT_TRUE(AuthVerify("raceuser", new_pw));
    EXPECT_FALSE(AuthVerify("raceuser", old_pw));
}

void TestWriteFailurePropagationAndConcurrentSaveSerialization()
{
    using namespace duetos::core;

    MockAuthStore store{};
    AuthPersistenceBackend backend{&MockAuthRead, &MockAuthWrite, &MockAuthSealKey, &store};
    AuthSetPersistenceBackend(&backend);
    AuthInit();
    EXPECT_TRUE(AuthAddUser("dave", "dave-pw", AuthRole::User));
    const std::vector<u8> baseline_blob = store.blob;
    EXPECT_FALSE(baseline_blob.empty());

    // 1. Backend write failure MUST propagate false from AuthSavePersisted / AuthSyncPersisted
    //    without corrupting the previously persisted sealed blob.
    store.fail_writes = true;
    EXPECT_FALSE(AuthSavePersisted());
    EXPECT_FALSE(AuthSyncPersisted());
    EXPECT_EQ(store.blob.size(), baseline_blob.size());
    EXPECT_EQ(std::memcmp(store.blob.data(), baseline_blob.data(), baseline_blob.size()), 0);

    // 2. Null write callback MUST also return false cleanly.
    AuthPersistenceBackend ro_backend{&MockAuthRead, nullptr, &MockAuthSealKey, &store};
    AuthSetPersistenceBackend(&ro_backend);
    EXPECT_FALSE(AuthSavePersisted());
    EXPECT_FALSE(AuthSyncPersisted());

    // 3. Concurrent AuthSavePersisted calls MUST be strictly serialized by
    //    g_auth_persist_mutex (max_concurrent_writes == 1).
    store.fail_writes = false;
    store.max_concurrent_writes.store(0u, std::memory_order_relaxed);
    AuthSetPersistenceBackend(&backend);
    std::atomic<bool> all_ok{true};
    auto worker = [&]()
    {
        for (u32 i = 0u; i < 4u; ++i)
        {
            if (!AuthSavePersisted())
            {
                all_ok.store(false, std::memory_order_relaxed);
            }
        }
    };
    std::thread t1(worker);
    std::thread t2(worker);
    t1.join();
    t2.join();

    EXPECT_TRUE(all_ok.load(std::memory_order_relaxed));
    EXPECT_EQ(store.max_concurrent_writes.load(std::memory_order_relaxed), 1u);
    EXPECT_TRUE(AuthLoadPersisted());
    EXPECT_TRUE(AuthVerify("dave", "dave-pw"));

    AuthSetPersistenceBackend(nullptr);
    AuthClearPersistedForTest();
}

// Deep-pass A-S3 (lane w2g): no well-known default credential. AuthInit used
// to seed admin/"admin" and a passwordless guest, and both login screens
// printed them.
// Decrypt a sealed store, let `edit` change the plaintext payload, reseal.
template <typename Edit> std::vector<u8> ResealStore(const std::vector<u8>& env, const char* key, Edit edit)
{
    using namespace duetos::security;
    const u32 key_len = static_cast<u32>(std::strlen(key));
    std::vector<u8> plain(64u * 1024u, 0u);
    u32 count = 0u;
    u32 size = 0u;
    EXPECT_TRUE(PersistenceDecode(env.data(), static_cast<u32>(env.size()), key, key_len, plain.data(),
                                  static_cast<u32>(plain.size()), &count, &size));
    plain.resize(size);
    edit(plain);
    const u32 cap = PersistenceEncodedSize(1u, size);
    std::vector<u8> out(cap, 0u);
    u32 written = 0u;
    PersistenceParams pp{16u, 1u, 1u};
    EXPECT_TRUE(PersistenceEncode(plain.data(), 1u, size, key, key_len, pp, out.data(), cap, &written));
    out.resize(written);
    return out;
}

// Final pass (Mythos review 4, 5, 9): v1 stores migrate to a forced change,
// an unreadable store is kept (never reset), AuthChangePassword enforces its
// own rules.
void TestStoreMigrationUnreadableAndChangeRules()
{
    using namespace duetos::core;

    MockAuthStore store{};
    AuthPersistenceBackend backend{&MockAuthRead, &MockAuthWrite, &MockAuthSealKey, &store};
    AuthSetPersistenceBackend(&backend);
    AuthInit();
    const std::string otp = AdminOtp();
    EXPECT_TRUE(AuthChangePassword("admin", otp.c_str(), "w2g-admin-chosen"));
    EXPECT_TRUE(AuthAddUser("carol", "carol-own-pw", AuthRole::Admin));
    EXPECT_TRUE(AuthAddUser("bob", "bob-own-pw", AuthRole::User));
    const std::vector<u8> v2_blob = store.blob;

    // --- 9. AuthChangePassword: new == old refused; wrong old counts. ---
    EXPECT_FALSE(AuthChangePassword("bob", "bob-own-pw", "bob-own-pw"));
    for (u32 i = 0; i < kAuthLockoutThreshold; ++i)
    {
        EXPECT_FALSE(AuthChangePassword("bob", "not-bobs-pw", "bob-next-pw"));
    }
    {
        AccountView bv{};
        EXPECT_TRUE(AuthAccountByName("bob", &bv));
        EXPECT_TRUE(bv.locked);
    }
    EXPECT_FALSE(AuthChangePassword("bob", "bob-own-pw", "bob-next-pw")); // locked: even the right one
    EXPECT_TRUE(AuthUnlockUser("bob"));
    EXPECT_TRUE(AuthVerify("bob", "bob-own-pw"));

    // --- 4. A v1 store (byte +34 reserved) migrates: every admin must change. ---
    store.blob = ResealStore(v2_blob, store.key,
                             [](std::vector<u8>& p)
                             {
                                 StoreLE32(p.data() + 4u, 1u);
                                 const u32 n = LoadLE32(p.data() + 8u);
                                 for (u32 i = 0; i < n; ++i)
                                     p[kSubHdrBytes + i * kAccountRecBytes + kAuthNameMax + 2u] = 0u;
                             });
    AuthInit();
    EXPECT_FALSE(AuthPersistenceBlocked());
    EXPECT_EQ(AuthAccountCount(), 4u);
    // admin may hold an older build's one-time password: it is replaced.
    EXPECT_TRUE(AuthPasswordChangeRequired("admin"));
    EXPECT_FALSE(AuthVerify("admin", "w2g-admin-chosen"));
    EXPECT_FALSE(AuthVerifyOneTimePassword("admin", "w2g-admin-chosen"));
    (void)AuthUnlockUser("admin");
    EXPECT_TRUE(AuthVerifyOneTimePassword("admin", AdminOtp().c_str()));
    // Other admins keep their password but must change it once.
    EXPECT_TRUE(AuthPasswordChangeRequired("carol"));
    EXPECT_FALSE(AuthLogin("carol", "carol-own-pw"));
    EXPECT_TRUE(AuthVerifyOneTimePassword("carol", "carol-own-pw"));
    EXPECT_TRUE(AuthChangePassword("carol", "carol-own-pw", "carol-new-pw"));
    EXPECT_FALSE(AuthPasswordChangeRequired("carol"));
    EXPECT_TRUE(AuthLogin("carol", "carol-new-pw"));
    AuthLogout();
    // Non-admins are not flagged.
    EXPECT_FALSE(AuthPasswordChangeRequired("bob"));
    EXPECT_TRUE(AuthVerify("bob", "bob-own-pw"));
    // The migrated store is now sealed as v2 with the flags kept.
    AuthInit();
    EXPECT_FALSE(AuthPasswordChangeRequired("carol"));
    EXPECT_TRUE(AuthVerify("carol", "carol-new-pw"));
    EXPECT_TRUE(AuthPasswordChangeRequired("admin"));
    // A v1 store with a non-zero reserved byte is not a v1 store.
    store.blob = ResealStore(v2_blob, store.key,
                             [](std::vector<u8>& p)
                             {
                                 StoreLE32(p.data() + 4u, 1u);
                                 p[kSubHdrBytes + kAuthNameMax + 2u] = 0x01u;
                             });
    AuthInit();
    EXPECT_TRUE(AuthPersistenceBlocked());

    // --- 5. An unreadable store is kept, never reset, and nothing is saved. ---
    struct BadStore
    {
        const char* what;
        std::vector<u8> blob;
    };
    std::vector<u8> tampered = v2_blob;
    tampered[tampered.size() - 20u] ^= 0x40u;
    const BadStore bad[] = {
        {"tampered", tampered},
        {"unknown flag bit",
         ResealStore(v2_blob, store.key, [](std::vector<u8>& p) { p[kSubHdrBytes + kAuthNameMax + 2u] = 0x80u; })},
        {"newer format", ResealStore(v2_blob, store.key, [](std::vector<u8>& p) { StoreLE32(p.data() + 4u, 3u); })},
    };
    for (const BadStore& b : bad)
    {
        std::fprintf(stderr, "[w2g] unreadable store case: %s\n", b.what);
        store.blob = b.blob;
        const u32 writes_before = store.write_calls;
        AuthInit();
        EXPECT_TRUE(AuthPersistenceBlocked());
        EXPECT_TRUE(store.blob == b.blob);                // kept byte for byte
        EXPECT_EQ(store.write_calls, writes_before);      // AuthInit wrote nothing
        EXPECT_EQ(AuthAccountCount(), 2u);                // RAM-only defaults
        EXPECT_TRUE(AuthPasswordChangeRequired("admin")); // with a fresh one-time password
        EXPECT_TRUE(AuthAddUser("tmpuser", "tmp-user-pw", AuthRole::User));
        EXPECT_FALSE(AuthSavePersisted());
        EXPECT_EQ(store.write_calls, writes_before); // runtime changes are not saved either
        EXPECT_TRUE(store.blob == b.blob);
    }
    // Admin recovery: only an admin session can replace the store.
    constexpr const char* kRecoveredPw = "w2g-recovered-admin";
    constexpr AuthChannel kL = AuthChannel::Local;
    constexpr AuthChannel kS = AuthChannel::Serial;
    constexpr AuthChannel kR = AuthChannel::Remote;
    EXPECT_TRUE(AuthReplaceUnreadableStore(kL, kRecoveredPw) == AuthReplaceResult::NotAdmin);
    const std::string otp2 = AdminOtp();
    EXPECT_TRUE(AuthChangePassword("admin", otp2.c_str(), kRecoveredPw));
    // w2r slices 2-3: the request must come from the console that owns the
    // session (exact channel match), never from or for a Remote (drsh)
    // session, and the admin must re-enter the password. Every refusal
    // leaves the kept store untouched.
    const u32 writes_gate = store.write_calls;
    const std::vector<u8> kept = store.blob;
    EXPECT_TRUE(AuthLogin("admin", kRecoveredPw)); // AuthLogin = a Local session
    EXPECT_TRUE(AuthCurrentSession().channel == kL);
    EXPECT_TRUE(AuthReplaceUnreadableStore(kS, kRecoveredPw) == AuthReplaceResult::WrongChannel);
    EXPECT_TRUE(AuthReplaceUnreadableStore(kR, kRecoveredPw) == AuthReplaceResult::RemoteRefused);
    EXPECT_TRUE(AuthReplaceUnreadableStore(kL, "not-the-password") == AuthReplaceResult::BadPassword);
    EXPECT_TRUE(AuthReplaceUnreadableStore(kL, nullptr) == AuthReplaceResult::BadPassword);
    EXPECT_TRUE(AuthReplaceUnreadableStore(kL, "") == AuthReplaceResult::BadPassword);
    // A Serial session (shell login typed on COM1, or the COM1 gate's mark).
    EXPECT_TRUE(AuthLoginOn("admin", kRecoveredPw, kS));
    EXPECT_TRUE(AuthCurrentSession().channel == kS);
    EXPECT_TRUE(AuthReplaceUnreadableStore(kL, kRecoveredPw) == AuthReplaceResult::WrongChannel);
    EXPECT_TRUE(AuthReplaceUnreadableStore(kR, kRecoveredPw) == AuthReplaceResult::RemoteRefused);
    EXPECT_TRUE(AuthLogin("admin", kRecoveredPw));
    AuthMarkSessionSerialConsole();
    EXPECT_TRUE(AuthCurrentSession().channel == kS);
    EXPECT_TRUE(AuthReplaceUnreadableStore(kL, kRecoveredPw) == AuthReplaceResult::WrongChannel);
    // A Remote (drsh) session: refused from every channel, its own included.
    EXPECT_TRUE(AuthLoginOn("admin", kRecoveredPw, kR));
    EXPECT_TRUE(AuthCurrentSession().channel == kR);
    EXPECT_TRUE(AuthReplaceUnreadableStore(kL, kRecoveredPw) == AuthReplaceResult::RemoteRefused);
    EXPECT_TRUE(AuthReplaceUnreadableStore(kS, kRecoveredPw) == AuthReplaceResult::RemoteRefused);
    EXPECT_TRUE(AuthReplaceUnreadableStore(kR, kRecoveredPw) == AuthReplaceResult::RemoteRefused);
    EXPECT_TRUE(AuthPersistenceBlocked());
    EXPECT_EQ(store.write_calls, writes_gate);
    EXPECT_TRUE(store.blob == kept);
    // Per-task input channels (drsh binds Remote around each line).
    EXPECT_TRUE(AuthTaskChannelOr(77u, kL) == kL);
    EXPECT_TRUE(AuthTaskChannelBind(77u, kR));
    EXPECT_TRUE(AuthTaskChannelOr(77u, kL) == kR);
    EXPECT_TRUE(AuthTaskChannelOr(78u, kS) == kS);
    AuthTaskChannelUnbind(77u);
    AuthTaskChannelUnbind(77u); // idempotent
    EXPECT_TRUE(AuthTaskChannelOr(77u, kL) == kL);
    u32 bound = 0;
    while (bound < 64u && AuthTaskChannelBind(1000u + bound, kR))
        ++bound;
    EXPECT_TRUE(bound > 0u && bound < 64u); // a full table refuses (the caller must not run the line)
    for (u32 i = 0; i < bound; ++i)
        AuthTaskChannelUnbind(1000u + i);
    EXPECT_TRUE(AuthTaskChannelBind(2000u, kR));
    AuthTaskChannelUnbind(2000u);
    // A failed replacement leaves persistence blocked and the store intact
    // (Serial session, Serial request: the channel check passes).
    EXPECT_TRUE(AuthLoginOn("admin", kRecoveredPw, kS));
    store.fail_writes = true;
    EXPECT_TRUE(AuthReplaceUnreadableStore(kS, kRecoveredPw) == AuthReplaceResult::SaveFailed);
    EXPECT_TRUE(AuthPersistenceBlocked());
    EXPECT_FALSE(AuthSavePersisted());
    store.fail_writes = false;
    EXPECT_TRUE(AuthLogin("admin", kRecoveredPw));
    const u32 writes_before = store.write_calls;
    EXPECT_TRUE(AuthReplaceUnreadableStore(kL, kRecoveredPw) == AuthReplaceResult::Replaced);
    EXPECT_FALSE(AuthPersistenceBlocked());
    EXPECT_TRUE(store.write_calls > writes_before);
    // nothing left to replace
    EXPECT_TRUE(AuthReplaceUnreadableStore(kL, kRecoveredPw) == AuthReplaceResult::NotBlocked);
    AuthInit(); // the replacement is readable
    EXPECT_FALSE(AuthPersistenceBlocked());
    EXPECT_TRUE(AuthVerify("admin", "w2g-recovered-admin"));
    {
        AccountView tv{};
        EXPECT_TRUE(AuthAccountByName("tmpuser", &tv));
    }

    AuthSetPersistenceBackend(nullptr);
    AuthClearPersistedForTest();
}

// Take/refuse interleaving (w3s-a7): an encoder reads "unseeded", then the
// pool seeds and boot's one PersistenceTakeDeferredSeal call runs before the
// encoder finishes. That encoder must not refuse afterwards: nothing would
// ever re-seal its dropped data. Arming before the deciding re-check makes
// it seal instead (and leaves one redundant re-seal pending).
int g_interleave_take = -1;

void InterleaveSeedThenTake()
{
    duetos::core::g_host_seeded = true; // TPM / virtio-rng credit lands
    g_interleave_take = duetos::security::PersistenceTakeDeferredSeal() ? 1 : 0;
}

void TestDeferredSealTakeBetweenCheckAndArm()
{
    using duetos::core::g_host_seeded;
    using duetos::core::g_host_seeded_hook;

    g_host_seeded = true;
    (void)duetos::security::PersistenceTakeDeferredSeal(); // start with nothing pending
    g_host_seeded = false;

    constexpr u32 kRecBytes = 16;
    u8 records[kRecBytes] = {};
    for (u32 i = 0; i < kRecBytes; ++i)
        records[i] = static_cast<u8>(0xA0u + i);
    duetos::security::PersistenceParams params{};
    params.memory_kib = 16;
    params.time_cost = 1;
    params.parallelism = 1;
    const u32 cap = duetos::security::PersistenceEncodedSize(1, kRecBytes);
    std::vector<u8> envelope(cap);
    u32 written = 0;

    g_interleave_take = -1;
    g_host_seeded_hook = InterleaveSeedThenTake;
    const bool sealed = duetos::security::PersistenceEncode(records, 1, kRecBytes, "interleave-pw", 13, params,
                                                            envelope.data(), cap, &written);
    EXPECT_TRUE(g_host_seeded_hook == nullptr);
    EXPECT_TRUE(g_interleave_take == 0); // nothing refused yet when the boot Take ran
    EXPECT_TRUE(sealed);                 // no refusal after the only Take
    EXPECT_TRUE(written == cap);
    // The early arming is conservative: one redundant re-seal, then clear.
    EXPECT_TRUE(duetos::security::PersistenceTakeDeferredSeal());
    EXPECT_FALSE(duetos::security::PersistenceTakeDeferredSeal());
    g_host_seeded_hook = nullptr;
    g_host_seeded = true;
}

int g_deferred_flush_calls = 0;
bool g_deferred_flush_force_fail = false;

bool DeferredFlushAuthAndRbac()
{
    ++g_deferred_flush_calls;
    if (g_deferred_flush_force_fail)
        return false;
    const bool auth_ok = duetos::core::AuthSyncPersisted();
    const bool rbac_ok = duetos::security::RbacSyncPersisted();
    return auth_ok && rbac_ok;
}

// Late seeding via a post-boot VirtioInit (drivers/virtio fault-domain
// restart): if the boot-time flush runs while the pool is still unseeded,
// it must leave the deferred-seal marker pending so a later flush after
// seeding invokes the registered handler and re-seals the store. If the
// handler reports failure, the marker is re-armed for retry.
void TestDeferredSealFlushLateSeeding(const std::vector<u8>& store_blob)
{
    using namespace duetos::core;

    g_host_seeded = true;
    duetos::security::RbacInit();
    (void)duetos::security::PersistenceTakeDeferredSeal(); // start clean
    g_deferred_flush_calls = 0;
    g_deferred_flush_force_fail = false;
    duetos::security::PersistenceSetDeferredSealHandler(&DeferredFlushAuthAndRbac);

    EXPECT_TRUE(AuthChangePassword("admin", nullptr, kAuthBootSelfTestPassword));
    const std::vector<u8> sealed_before = store_blob;
    g_host_seeded = false;
    AuthInit(); // rotates OTP admin; seal refused while unseeded
    EXPECT_TRUE(store_blob == sealed_before);

    // Boot-time VirtioInit failed/timed out -> pool still unseeded -> no-op.
    EXPECT_FALSE(duetos::security::PersistenceFlushDeferredSeals());
    EXPECT_EQ(g_deferred_flush_calls, 0);
    EXPECT_TRUE(store_blob == sealed_before);

    // Later drivers/virtio fault-domain restart seeds the pool. If the handler
    // fails once, the marker must be re-armed so a retry completes the re-seal.
    g_host_seeded = true;
    g_deferred_flush_force_fail = true;
    EXPECT_FALSE(duetos::security::PersistenceFlushDeferredSeals());
    EXPECT_EQ(g_deferred_flush_calls, 1);
    EXPECT_TRUE(store_blob == sealed_before);

    g_deferred_flush_force_fail = false;
    EXPECT_TRUE(duetos::security::PersistenceFlushDeferredSeals());
    EXPECT_EQ(g_deferred_flush_calls, 2);
    EXPECT_TRUE(store_blob != sealed_before);

    // Subsequent restarts / flushes are no-ops.
    EXPECT_FALSE(duetos::security::PersistenceFlushDeferredSeals());
    EXPECT_EQ(g_deferred_flush_calls, 2);

    duetos::security::PersistenceSetDeferredSealHandler(nullptr);
    AuthInit(); // restore clean seeded state
}

void TestNoWellKnownDefaultCredential()
{
    using namespace duetos::core;

    g_crypto_serial.clear();
    ResetCleanAuth();
    EXPECT_FALSE(AuthVerify("admin", "admin"));
    EXPECT_FALSE(AuthLogin("admin", "admin"));
    EXPECT_FALSE(AuthIsAuthenticated());
    EXPECT_FALSE(AuthVerify("guest", ""));
    EXPECT_FALSE(AuthLogin("guest", ""));
    EXPECT_FALSE(AuthIsAuthenticated());
    (void)AuthUnlockUser("admin");
    (void)AuthUnlockUser("guest");

    AccountView v{};
    EXPECT_TRUE(AuthAccountByName("guest", &v));
    EXPECT_TRUE(v.has_password); // disabled, not passwordless
    EXPECT_EQ(v.role, AuthRole::Guest);

    // The one-time password: 16 symbols from the 32-symbol alphabet, written
    // to the local console (COM1 shim here).
    const std::string otp = AdminOtp();
    EXPECT_EQ(otp.size(), size_t{16});
    for (char c : otp)
        EXPECT_TRUE((c >= 'a' && c <= 'z' && c != 'l') || (c >= '2' && c <= '9' && c != '8'));
    EXPECT_NE(g_crypto_serial.find(std::string("first-boot admin one-time password: ") + otp), std::string::npos);

    // Ending the boot self-test window is a no-op without boot self-tests.
    AuthEndBootSelfTestWindow();
    EXPECT_FALSE(AuthVerify("admin", "admin"));
    (void)AuthUnlockUser("admin");
    EXPECT_TRUE(otp == AdminOtp());

    // In-kernel probes (pentest=gui, guifuzz, brute-force probe, broker
    // self-test) get the admin password through the self-test credential
    // path, never a literal: outside a self-test window that is the OTP.
    {
        char buf[32] = {};
        EXPECT_TRUE(AuthSelfTestAdminPassword(buf, sizeof(buf)));
        EXPECT_TRUE(otp == buf);
        EXPECT_TRUE(AuthVerifyOneTimePassword("admin", buf));
        char tiny[4] = {'x', 'x', 'x', 'x'};
        EXPECT_FALSE(AuthSelfTestAdminPassword(tiny, sizeof(tiny)));
        EXPECT_EQ(tiny[0], '\0');
    }

    // Forced change at first login: the one-time password verifies but can
    // never open a session; a change retires it and the new one logs in.
    EXPECT_TRUE(AuthPasswordChangeRequired("admin"));
    EXPECT_FALSE(AuthPasswordChangeRequired("guest"));
    EXPECT_FALSE(AuthLogin("admin", otp.c_str()));
    EXPECT_FALSE(AuthIsAuthenticated());
    EXPECT_FALSE(AuthVerify("admin", otp.c_str())); // broker / login path refuse it
    EXPECT_TRUE(AuthVerifyOneTimePassword("admin", otp.c_str()));
    EXPECT_FALSE(AuthVerifyOneTimePassword("admin", "not-the-otp"));
    (void)AuthUnlockUser("admin");
    EXPECT_FALSE(AuthFirstBootPasswordWeak());
    EXPECT_TRUE(AuthChangePassword("admin", otp.c_str(), "w2g-first-change"));
    EXPECT_FALSE(AuthPasswordChangeRequired("admin"));
    EXPECT_TRUE(AuthLogin("admin", "w2g-first-change"));
    EXPECT_TRUE(AuthIsAdmin());
    {
        char buf[32] = {'x'};
        EXPECT_FALSE(AuthFirstBootAdminPassword(buf, sizeof(buf)));
        EXPECT_EQ(buf[0], '\0');
        char st[32] = {'x'};
        EXPECT_FALSE(AuthSelfTestAdminPassword(st, sizeof(st)));
        EXPECT_EQ(st[0], '\0');
    }
    AuthLogout();

    // The weak flag follows the seeded pool (RandomIsSeeded), not the CPU
    // tier: a CPU RNG that answers the probe but fails while seeding
    // leaves an unseeded DRBG -> weak ...
    g_host_entropy_tier = EntropyTier::Rdrand;
    g_host_seeded = false;
    ResetCleanAuth();
    EXPECT_TRUE(AuthFirstBootPasswordWeak());
    // ... and a Splitmix-tier CPU whose pool was seeded by TPM /
    // virtio-rng credit draws a strong one.
    g_host_entropy_tier = EntropyTier::Splitmix;
    g_host_seeded = true;
    ResetCleanAuth();
    EXPECT_FALSE(AuthFirstBootPasswordWeak());
    g_host_entropy_tier = EntropyTier::Rdrand;
    ResetCleanAuth();
    EXPECT_FALSE(AuthFirstBootPasswordWeak());

    // Every boot draws a fresh password; a password change retires the hint.
    ResetCleanAuth();
    const std::string otp2 = AdminOtp();
    EXPECT_TRUE(otp2 != otp);
    EXPECT_FALSE(AuthVerify("admin", otp.c_str()));
    (void)AuthUnlockUser("admin");
    EXPECT_TRUE(AuthChangePassword("admin", otp2.c_str(), "w2g-new-admin-pw"));
    {
        char buf[32] = {};
        EXPECT_FALSE(AuthFirstBootAdminPassword(buf, sizeof(buf)));
    }

    // A restored store whose admin still holds the self-test credential is
    // rotated on adoption (outside a boot self-test window).
    MockAuthStore store{};
    AuthPersistenceBackend backend{&MockAuthRead, &MockAuthWrite, &MockAuthSealKey, &store};
    AuthSetPersistenceBackend(&backend);
    AuthInit();
    const std::string otp3 = AdminOtp();
    EXPECT_TRUE(AuthChangePassword("admin", otp3.c_str(), kAuthBootSelfTestPassword));
    AuthInit(); // adopts the store above
    EXPECT_FALSE(AuthVerify("admin", kAuthBootSelfTestPassword));
    (void)AuthUnlockUser("admin");
    const std::string otp4 = AdminOtp();
    EXPECT_TRUE(VerifyAdmin(otp4));

    // A changed admin password survives a reboot as an ordinary password: no
    // regeneration, no forced change.
    EXPECT_TRUE(AuthChangePassword("admin", otp4.c_str(), "w2g-operator-pw"));
    AuthInit();
    EXPECT_FALSE(AuthPasswordChangeRequired("admin"));
    EXPECT_TRUE(AuthVerify("admin", "w2g-operator-pw"));
    {
        char none[32] = {};
        EXPECT_FALSE(AuthFirstBootAdminPassword(none, sizeof(none)));
    }
    // The weak-entropy flag is sealed with the one-time password, and a
    // restored unchanged one-time password is re-issued with a fresh flag.
    // A weak password is only ever drawn on an unseeded pool, where the
    // seal is refused; the deferred re-seal (PersistenceTakeDeferredSeal,
    // run by boot once TPM / virtio-rng credit seeds the pool) is what
    // writes it out.
    EXPECT_TRUE(AuthChangePassword("admin", nullptr, kAuthBootSelfTestPassword));
    (void)duetos::security::PersistenceTakeDeferredSeal(); // drop any earlier refusal
    const std::vector<u8> sealed_before = store.blob;
    g_host_seeded = false;
    AuthInit(); // rotates the self-test credential; drawn from an unseeded pool
    EXPECT_TRUE(AuthFirstBootPasswordWeak());
    EXPECT_TRUE(store.blob == sealed_before);                      // seal refused: store untouched
    EXPECT_FALSE(duetos::security::PersistenceTakeDeferredSeal()); // still unseeded: keep pending
    g_host_seeded = true;                                          // TPM / virtio-rng credit arrives
    EXPECT_TRUE(duetos::security::PersistenceTakeDeferredSeal());
    EXPECT_FALSE(duetos::security::PersistenceTakeDeferredSeal()); // one-shot
    EXPECT_TRUE(AuthSyncPersisted());                              // the deferred re-seal
    EXPECT_TRUE(store.blob != sealed_before);                      // weak-flagged OTP admin now sealed
    AuthInit(); // restored flagged admin -> fresh one-time password, seeded pool
    EXPECT_TRUE(AuthPasswordChangeRequired("admin"));
    EXPECT_FALSE(AuthFirstBootPasswordWeak());
    TestDeferredSealTakeBetweenCheckAndArm();
    TestDeferredSealFlushLateSeeding(store.blob);

    // A restored store with a passwordless guest (older builds) is adopted
    // with the guest disabled.
    EXPECT_TRUE(AuthChangePassword("guest", nullptr, ""));
    {
        AccountView gv{};
        EXPECT_TRUE(AuthAccountByName("guest", &gv));
        EXPECT_FALSE(gv.has_password);
    }
    AuthInit(); // adopts the store with the passwordless guest
    EXPECT_FALSE(AuthVerify("guest", ""));
    EXPECT_FALSE(AuthLogin("guest", ""));
    {
        AccountView gv{};
        EXPECT_TRUE(AuthAccountByName("guest", &gv));
        EXPECT_TRUE(gv.has_password);
    }
    (void)AuthUnlockUser("guest");
    AuthSetPersistenceBackend(nullptr);
    AuthClearPersistedForTest();
}

// opus-sec-authz:4: RBAC memberships follow accounts, not names.
void TestRbacMembershipsFollowAccounts()
{
    using namespace duetos::core;
    using namespace duetos::security;

    ResetCleanAuth();
    RbacInit();
    const RoleId dev = RbacFindRole("developer");
    EXPECT_NE(dev, kRbacRoleInvalid);

    // The legacy `user` -> developer seed is gone.
    EXPECT_EQ(RbacAccountRoleMask("user"), 0u);

    // A name with no account cannot be granted a role.
    EXPECT_FALSE(AuthAccountExists("ghost"));
    EXPECT_FALSE(RbacAddMembership("ghost", dev));
    EXPECT_EQ(RbacAccountRoleMask("ghost"), 0u);

    // A live account can; deleting it drops the rows.
    EXPECT_TRUE(AuthAddUser("rbacdel", "rbacdel-pw-1", AuthRole::User));
    EXPECT_TRUE(AuthAccountExists("rbacdel"));
    EXPECT_TRUE(RbacAddMembership("rbacdel", dev));
    EXPECT_NE(RbacAccountRoleMask("rbacdel"), 0u);
    EXPECT_TRUE(AuthDeleteUser("rbacdel"));
    EXPECT_EQ(RbacAccountRoleMask("rbacdel"), 0u);

    // A stale row (older sealed store / lost purge) is not inherited by a
    // newly created account of the same name.
    EXPECT_TRUE(RbacInjectStaleMembershipForTest("stale", dev));
    EXPECT_NE(RbacAccountRoleMask("stale"), 0u);
    EXPECT_TRUE(AuthAddUser("stale", "stale-pw-1", AuthRole::User));
    EXPECT_EQ(RbacAccountRoleMask("stale"), 0u);

    // Built-in accounts keep their seeded roles.
    EXPECT_NE(RbacAccountRoleMask("admin"), 0u);
    EXPECT_NE(RbacAccountRoleMask("guest"), 0u);
}

// RBAC rows are keyed by account name. A purge the sealed store did not take
// must fail closed: the old row would otherwise be restored at the next boot
// and granted to whoever holds the same name by then.
struct SwitchableRbacStore
{
    std::vector<u8> blob;
    bool refuse_writes = false;
    const char* key = "lsec-rbac-seal-key-v1";
};

bool SwitchableRbacRead(const char*, u8* out, u32 cap, u32* out_len, void* ctx)
{
    auto* store = static_cast<SwitchableRbacStore*>(ctx);
    if (store->blob.empty() || store->blob.size() > cap)
        return false;
    std::memcpy(out, store->blob.data(), store->blob.size());
    *out_len = static_cast<u32>(store->blob.size());
    return true;
}

bool SwitchableRbacWrite(const char*, const u8* data, u32 len, void* ctx)
{
    auto* store = static_cast<SwitchableRbacStore*>(ctx);
    if (store->refuse_writes)
        return false;
    store->blob.assign(data, data + len);
    return true;
}

const char* SwitchableRbacSealKey(void* ctx)
{
    return static_cast<SwitchableRbacStore*>(ctx)->key;
}

void TestRbacDeleteRecreateWithUnpersistablePurgeKeepsNoRole()
{
    using namespace duetos::core;
    using namespace duetos::security;

    ResetCleanAuth();
    SwitchableRbacStore store{};
    RbacPersistenceBackend backend{&SwitchableRbacRead, &SwitchableRbacWrite, &SwitchableRbacSealKey, &store};
    RbacSetPersistenceBackend(&backend);
    RbacInit();
    const RoleId root = RbacFindRole("root");
    EXPECT_NE(root, kRbacRoleInvalid);

    EXPECT_TRUE(AuthAddUser("bob", "bob-pw-1234", AuthRole::User));
    EXPECT_TRUE(RbacAddMembership("bob", root));
    EXPECT_NE(RbacAccountRoleMask("bob"), 0u);

    // Delete bob while the store refuses writes: the purge is not persisted.
    store.refuse_writes = true;
    EXPECT_TRUE(AuthDeleteUser("bob"));
    EXPECT_FALSE(AuthAccountExists("bob"));
    // Recreating bob is refused: its name still has a row in the store.
    EXPECT_FALSE(AuthAddUser("bob", "bob-pw-5678", AuthRole::User));
    EXPECT_FALSE(AuthAccountExists("bob"));
    // Other names are not affected.
    EXPECT_TRUE(AuthAddUser("carol", "carol-pw-1234", AuthRole::User));
    EXPECT_EQ(RbacAccountRoleMask("carol"), 0u);

    // Once the store takes writes again, the pending purge is retried.
    store.refuse_writes = false;
    EXPECT_TRUE(AuthAddUser("bob", "bob-pw-5678", AuthRole::User));
    EXPECT_EQ(RbacAccountRoleMask("bob"), 0u);
    RbacInit(); // reboot: the store no longer holds bob's old row
    EXPECT_TRUE(AuthAccountExists("bob"));
    EXPECT_EQ(RbacAccountRoleMask("bob"), 0u);
    EXPECT_FALSE(RbacIsMember("bob", root));

    // Delete again with writes refused, then reboot with writes restored while
    // no account holds the name: the init prune removes the stored row.
    EXPECT_TRUE(RbacAddMembership("bob", root));
    store.refuse_writes = true;
    EXPECT_TRUE(AuthDeleteUser("bob"));
    store.refuse_writes = false;
    RbacInit();
    EXPECT_TRUE(AuthAddUser("bob", "bob-pw-9999", AuthRole::User));
    EXPECT_EQ(RbacAccountRoleMask("bob"), 0u);
    RbacInit();
    EXPECT_EQ(RbacAccountRoleMask("bob"), 0u);

    RbacSetPersistenceBackend(nullptr);
    RbacClearPersistedForTest();
}

void TestRbacInitDropsStoredRowsOfMissingAccounts()
{
    using namespace duetos::core;
    using namespace duetos::security;

    ResetCleanAuth();
    SwitchableRbacStore store{};
    RbacPersistenceBackend backend{&SwitchableRbacRead, &SwitchableRbacWrite, &SwitchableRbacSealKey, &store};
    RbacSetPersistenceBackend(&backend);
    RbacInit();
    const RoleId dev = RbacFindRole("developer");
    EXPECT_NE(dev, kRbacRoleInvalid);

    // A store written by an older build holds a row for a name with no account.
    EXPECT_TRUE(RbacInjectStaleMembershipForTest("ghost", dev));
    EXPECT_TRUE(RbacSavePersisted());

    RbacInit(); // restores the store, then prunes
    EXPECT_EQ(RbacAccountRoleMask("ghost"), 0u);
    EXPECT_NE(RbacAccountRoleMask("admin"), 0u);
    EXPECT_NE(RbacAccountRoleMask("guest"), 0u);

    // The prune was written back: restoring again does not bring the row back.
    RbacInit();
    EXPECT_EQ(RbacAccountRoleMask("ghost"), 0u);

    RbacSetPersistenceBackend(nullptr);
    RbacClearPersistedForTest();
}

// The durable RBAC.DUE store is attached but unusable this boot (it does not
// authenticate, is rolled back, or the volume errors): the live table holds
// only the seeded rows, and whatever RBAC.DUE holds was never loaded. A name
// with no live row may still have one in the store, and the next boot that
// reads RBAC.DUE would hand it to a recreated account. So no account may be
// created this boot, and a delete reports its purge as not persisted.
duetos::security::RbacSealedLoad UnreadableRbacLoad(void*, duetos::u8*, duetos::u32, duetos::u32*)
{
    return duetos::security::RbacSealedLoad::Unreadable;
}

bool RefusingRbacSave(void*, const duetos::u8*, duetos::u32)
{
    return false;
}

void TestRbacBlockedStoreRefusesNewAccounts()
{
    using namespace duetos::core;
    using namespace duetos::security;

    ResetCleanAuth();
    RbacSetPersistenceBackend(nullptr);
    RbacSealedResetForTest();
    RbacInit();
    EXPECT_TRUE(AuthAddUser("dave", "dave-pw-1234", AuthRole::User)); // before the store attaches

    const RbacSealedStore blocked{&UnreadableRbacLoad, &RefusingRbacSave, nullptr};
    EXPECT_TRUE(RbacAttachSealedStore(blocked) == RbacSealedAttach::Blocked);
    EXPECT_TRUE(RbacPersistenceBlocked());

    // alice has no live row, but the store's rows are unknown: not clean.
    EXPECT_EQ(RbacAccountRoleMask("alice"), 0u);
    EXPECT_TRUE(RbacRemoveAllMemberships("alice") == RbacPurgeResult::PersistFailed);
    EXPECT_FALSE(AuthAddUser("alice", "alice-pw-1234", AuthRole::User));
    EXPECT_FALSE(AuthAccountExists("alice"));
    EXPECT_TRUE(RbacPurgePending("alice"));

    // A delete still goes through (with a warning); its name stays pending and
    // cannot be recreated this boot.
    EXPECT_TRUE(AuthDeleteUser("dave"));
    EXPECT_FALSE(AuthAccountExists("dave"));
    EXPECT_TRUE(RbacPurgePending("dave"));
    EXPECT_FALSE(AuthAddUser("dave", "dave-pw-5678", AuthRole::User));
    EXPECT_FALSE(AuthAccountExists("dave"));

    // Existing accounts keep working: a login is not an RBAC write.
    EXPECT_TRUE(AuthAccountExists("guest"));

    // A store that is merely unavailable (locked: auth is RAM-only too) does not
    // block account creation: nothing durable is written this boot.
    RbacSealedResetForTest();
    RbacInit();
    RbacSealedStoreUnavailable();
    EXPECT_TRUE(AuthAddUser("erin", "erin-pw-1234", AuthRole::User));
    EXPECT_TRUE(AuthAccountExists("erin"));

    RbacSealedResetForTest();
    RbacInit();
}

// The sealed AUTH.DUE is attached but blocked this boot (it does not
// authenticate): the account table is the RAM-only seeded one, while RBAC.DUE
// was restored and holds rows of durable accounts, keyed by name. A RAM-only
// account named like a durable one would purge that account's stored rows, and
// roles granted to it would be saved and apply to the durable account at the
// next boot. So no account is created until an admin replaces the auth store.
struct PlainSealedBlob
{
    std::vector<u8> blob;
    u32 saves = 0;
    bool refuse = false; // models a write error on the system volume
};

duetos::security::RbacSealedLoad PlainRbacLoad(void* ctx, u8* plain, u32 cap, u32* out_len)
{
    auto* s = static_cast<PlainSealedBlob*>(ctx);
    if (s->blob.empty())
        return duetos::security::RbacSealedLoad::NoStore;
    if (s->blob.size() > cap)
        return duetos::security::RbacSealedLoad::IoError;
    std::memcpy(plain, s->blob.data(), s->blob.size());
    *out_len = static_cast<u32>(s->blob.size());
    return duetos::security::RbacSealedLoad::Ok;
}

bool PlainSealedSave(void* ctx, const u8* plain, u32 len)
{
    auto* s = static_cast<PlainSealedBlob*>(ctx);
    if (s->refuse)
        return false;
    ++s->saves;
    s->blob.assign(plain, plain + len);
    return true;
}

duetos::core::AuthSealedLoad UnreadableAuthLoad(void*, u8*, u32, u32*)
{
    return duetos::core::AuthSealedLoad::Unreadable;
}

void TestBlockedAuthStoreRefusesNewAccounts()
{
    using namespace duetos::core;
    using namespace duetos::security;

    // Boot 1: carl is a durable account with a role sealed in RBAC.DUE.
    ResetCleanAuth();
    AuthSealedResetForTest();
    RbacSetPersistenceBackend(nullptr);
    RbacSealedResetForTest();
    RbacInit();
    const RoleId dev = RbacFindRole("developer");
    EXPECT_NE(dev, kRbacRoleInvalid);
    EXPECT_TRUE(AuthAddUser("carl", "carl-pw-1234", AuthRole::User));
    PlainSealedBlob rbac_due{};
    const RbacSealedStore rbac_store{&PlainRbacLoad, &PlainSealedSave, &rbac_due};
    EXPECT_TRUE(RbacAttachSealedStore(rbac_store) == RbacSealedAttach::Migrated);
    EXPECT_TRUE(RbacAddMembership("carl", dev));
    const std::vector<u8> stored = rbac_due.blob;

    // Boot 2: AUTH.DUE is blocked (seeded RAM table), RBAC.DUE restores.
    ResetCleanAuth();
    PlainSealedBlob auth_due{};
    const AuthSealedStore auth_store{&UnreadableAuthLoad, &PlainSealedSave, &auth_due};
    EXPECT_TRUE(AuthAttachSealedStore(auth_store) == AuthSealedAttach::Blocked);
    EXPECT_TRUE(AuthPersistenceBlocked());
    EXPECT_TRUE(AuthAccountTableBlocked());
    RbacSealedResetForTest();
    RbacInit();
    EXPECT_TRUE(RbacAttachSealedStore(rbac_store) == RbacSealedAttach::Restored);
    EXPECT_FALSE(AuthAccountExists("carl"));
    EXPECT_TRUE(RbacIsMember("carl", dev)); // the durable carl's row

    const u32 rbac_saves = rbac_due.saves;
    EXPECT_FALSE(AuthAddUser("carl", "carl-tmp-pw-1", AuthRole::User));
    EXPECT_FALSE(AuthAddUser("zed", "zed-tmp-pw-12", AuthRole::User));
    EXPECT_FALSE(AuthAccountExists("carl"));
    EXPECT_FALSE(AuthAccountExists("zed"));
    EXPECT_TRUE(RbacIsMember("carl", dev));
    EXPECT_EQ(rbac_due.saves, rbac_saves);
    EXPECT_TRUE(rbac_due.blob == stored); // the durable carl's row is untouched

    // An admin replaces the blocked store: the RAM table is now the durable one,
    // creates work again and a new carl does not inherit the old row.
    const std::string otp = AdminOtp();
    EXPECT_TRUE(AuthChangePassword("admin", otp.c_str(), "blocked-admin-pw"));
    EXPECT_TRUE(AuthLogin("admin", "blocked-admin-pw"));
    EXPECT_TRUE(AuthReplaceUnreadableStore(AuthChannel::Local, "blocked-admin-pw") == AuthReplaceResult::Replaced);
    AuthLogout();
    EXPECT_FALSE(AuthPersistenceBlocked());
    EXPECT_FALSE(AuthAccountTableBlocked());
    EXPECT_TRUE(AuthAddUser("carl", "carl-new-pw-1", AuthRole::User));
    EXPECT_FALSE(RbacIsMember("carl", dev));
    EXPECT_TRUE(rbac_due.saves > rbac_saves);

    AuthSealedResetForTest();
    RbacSealedResetForTest();
    RbacInit();
    AuthSetPersistenceBackend(nullptr);
    AuthClearPersistedForTest();
}

// A role removal whose save fails is reported, not swallowed: the role is gone
// for this boot, the store still holds it, and the name is marked pending so the
// next change rewrites the store.
void TestRbacRoleRemovalThatCannotPersistIsReported()
{
    using namespace duetos::core;
    using namespace duetos::security;

    ResetCleanAuth();
    RbacSealedResetForTest();
    SwitchableRbacStore store{};
    RbacPersistenceBackend backend{&SwitchableRbacRead, &SwitchableRbacWrite, &SwitchableRbacSealKey, &store};
    RbacSetPersistenceBackend(&backend);
    RbacInit();
    const RoleId dev = RbacFindRole("developer");
    EXPECT_NE(dev, kRbacRoleInvalid);

    EXPECT_TRUE(AuthAddUser("gina", "gina-pw-1234", AuthRole::User));
    EXPECT_TRUE(RbacAddMembership("gina", dev));
    EXPECT_TRUE(RbacRemoveMembership("gina", dev) == RbacRemoveResult::Removed);
    EXPECT_TRUE(RbacRemoveMembership("gina", dev) == RbacRemoveResult::NotMember);
    EXPECT_FALSE(RbacPurgePending("gina"));

    EXPECT_TRUE(RbacAddMembership("gina", dev));
    store.refuse_writes = true;
    EXPECT_TRUE(RbacRemoveMembership("gina", dev) == RbacRemoveResult::PersistFailed);
    EXPECT_FALSE(RbacIsMember("gina", dev)); // gone for this boot
    EXPECT_TRUE(RbacPurgePending("gina"));

    // The next change for the name retries the save and clears the mark; a
    // reboot then does not bring the role back.
    store.refuse_writes = false;
    EXPECT_TRUE(AuthDeleteUser("gina"));
    EXPECT_FALSE(RbacPurgePending("gina"));
    RbacInit();
    EXPECT_FALSE(RbacIsMember("gina", dev));

    RbacSetPersistenceBackend(nullptr);
    RbacClearPersistedForTest();
}

// A purge whose own save fails while another save is finishing keeps its mark.
// The other save exported the live table before the row went, so the store it
// wrote still holds the row: retiring every mark on its success would let the
// name be recreated without a retry and inherit the row after a reboot.
SwitchableRbacStore* g_hook_store = nullptr;
bool g_hook_delete_ok = false;

void DeleteNinaWithRefusedSave()
{
    // One shot: the nested purge below runs a tracked save of its own.
    duetos::security::RbacSetAfterTrackedSaveHookForTest(nullptr);
    g_hook_store->refuse_writes = true;
    g_hook_delete_ok = duetos::core::AuthDeleteUser("nina");
    g_hook_store->refuse_writes = false;
}

void TestConcurrentFailedPurgeMarkSurvivesSave()
{
    using namespace duetos::core;
    using namespace duetos::security;

    ResetCleanAuth();
    RbacSealedResetForTest();
    SwitchableRbacStore store{};
    RbacPersistenceBackend backend{&SwitchableRbacRead, &SwitchableRbacWrite, &SwitchableRbacSealKey, &store};
    RbacSetPersistenceBackend(&backend);
    RbacInit();
    const RoleId dev = RbacFindRole("developer");
    EXPECT_NE(dev, kRbacRoleInvalid);
    EXPECT_TRUE(AuthAddUser("nina", "nina-pw-1234", AuthRole::User));
    EXPECT_TRUE(AuthAddUser("omar", "omar-pw-1234", AuthRole::User));
    EXPECT_TRUE(RbacAddMembership("nina", dev)); // the store holds nina's row

    // omar's grant saves; right after its write, nina is deleted and that
    // purge's save is refused, marking nina.
    g_hook_store = &store;
    g_hook_delete_ok = false;
    RbacSetAfterTrackedSaveHookForTest(&DeleteNinaWithRefusedSave);
    EXPECT_TRUE(RbacAddMembership("omar", dev));
    RbacSetAfterTrackedSaveHookForTest(nullptr);
    EXPECT_TRUE(g_hook_delete_ok);
    EXPECT_FALSE(AuthAccountExists("nina"));
    EXPECT_TRUE(RbacPurgePending("nina"));

    // Recreating nina retries the save first; after a reboot she has no role.
    EXPECT_TRUE(AuthAddUser("nina", "nina-pw-5678", AuthRole::User));
    EXPECT_FALSE(RbacPurgePending("nina"));
    RbacInit();
    EXPECT_FALSE(RbacIsMember("nina", dev));
    EXPECT_TRUE(RbacIsMember("omar", dev));

    g_hook_store = nullptr;
    RbacSetPersistenceBackend(nullptr);
    RbacClearPersistedForTest();
    RbacInit();
}

// AuthAddUser purges the name's RBAC rows before the account exists. Probes run
// inside that window (the RBAC store write of the purge): the account must not
// be visible, open a session, be created a second time, or be carried to disk
// by an unrelated auth save (another admin's passwd / userdel, a hash-upgrade
// login). A refused purge then leaves no account after a reboot; an accepted
// one publishes the account only afterwards.
struct PurgeWindowProbe
{
    bool refuse = false;
    bool ran = false;
    bool visible = false;
    bool login_ok = false;
    bool second_create_ok = false;
    bool auth_save_ok = false;
};
PurgeWindowProbe g_window_probe;

bool ProbePurgeWindowRbacWrite(const char* path, const duetos::u8* data, duetos::u32 len, void* ctx)
{
    using namespace duetos::core;
    PurgeWindowProbe& p = g_window_probe;
    if (!p.ran)
    {
        p.ran = true;
        p.visible = AuthAccountExists("hank");
        p.login_ok = AuthLogin("hank", "hank-pw-1234");
        p.second_create_ok = AuthAddUser("hank", "hank-pw-other", AuthRole::Admin);
        p.auth_save_ok = AuthSavePersisted();
    }
    if (p.refuse)
        return false;
    return SwitchableRbacWrite(path, data, len, ctx);
}

void TestAuthAddUserPurgeWindowHidesAccount()
{
    using namespace duetos::core;
    using namespace duetos::security;

    MockAuthStore auth_store{};
    AuthPersistenceBackend auth_backend{&MockAuthRead, &MockAuthWrite, &MockAuthSealKey, &auth_store};
    AuthSetPersistenceBackend(&auth_backend);
    AuthInit();
    RbacSealedResetForTest();
    SwitchableRbacStore store{};
    RbacPersistenceBackend backend{&SwitchableRbacRead, &SwitchableRbacWrite, &SwitchableRbacSealKey, &store};
    RbacSetPersistenceBackend(&backend);
    RbacInit();
    const RoleId dev = RbacFindRole("developer");
    EXPECT_NE(dev, kRbacRoleInvalid);
    RbacPersistenceBackend probe_backend{&SwitchableRbacRead, &ProbePurgeWindowRbacWrite, &SwitchableRbacSealKey,
                                         &store};

    // 1. The purge cannot be persisted: no account, now or after a reboot,
    //    although an auth save ran inside the window.
    EXPECT_TRUE(RbacInjectStaleMembershipForTest("hank", dev)); // forces a purge save
    RbacSetPersistenceBackend(&probe_backend);
    g_window_probe = PurgeWindowProbe{};
    g_window_probe.refuse = true;
    EXPECT_FALSE(AuthAddUser("hank", "hank-pw-1234", AuthRole::User));
    EXPECT_TRUE(g_window_probe.ran);
    EXPECT_FALSE(g_window_probe.visible);
    EXPECT_FALSE(g_window_probe.login_ok);
    EXPECT_FALSE(g_window_probe.second_create_ok);
    EXPECT_TRUE(g_window_probe.auth_save_ok);
    EXPECT_FALSE(AuthAccountExists("hank"));
    EXPECT_FALSE(AuthCurrentSession().active);
    AuthInit(); // reboot: the auth store never held hank
    EXPECT_FALSE(AuthAccountExists("hank"));

    // 2. The purge persists: the account appears only after it, and is saved.
    EXPECT_TRUE(RbacInjectStaleMembershipForTest("hank", dev));
    g_window_probe = PurgeWindowProbe{};
    EXPECT_TRUE(AuthAddUser("hank", "hank-pw-1234", AuthRole::User));
    EXPECT_TRUE(g_window_probe.ran);
    EXPECT_FALSE(g_window_probe.visible);
    EXPECT_FALSE(g_window_probe.login_ok);
    EXPECT_FALSE(g_window_probe.second_create_ok);
    EXPECT_TRUE(g_window_probe.auth_save_ok);
    EXPECT_TRUE(AuthAccountExists("hank"));
    EXPECT_EQ(RbacAccountRoleMask("hank"), 0u);
    EXPECT_TRUE(AuthLogin("hank", "hank-pw-1234"));
    AuthLogout();
    AuthInit();
    EXPECT_TRUE(AuthAccountExists("hank"));

    RbacSetPersistenceBackend(nullptr);
    RbacClearPersistedForTest();
    RbacInit();
    AuthSetPersistenceBackend(nullptr);
    AuthClearPersistedForTest();
}

// LSEC-authz-gaps 1: while AUTH.DUE is attached but blocked, the account table
// is the RAM-only seeded one, and RBAC.DUE rows are keyed by name. An offline
// byte flip in AUTH.DUE plus the seeded admin's one-time password must not let
// `roleadd guest root`, `roledel` or `userdel guest` reach RBAC.DUE, where they
// would apply to the durable guest at the next good boot. The changes stay in
// RAM; once an admin replaces the auth store they are written.
void TestBlockedAuthStoreHoldsRbacWritesInRam()
{
    using namespace duetos::core;
    using namespace duetos::security;

    // Boot 1: the durable carl holds developer, the durable guest sandbox.
    ResetCleanAuth();
    AuthSealedResetForTest();
    RbacSetPersistenceBackend(nullptr);
    RbacSealedResetForTest();
    RbacInit();
    const RoleId dev = RbacFindRole("developer");
    const RoleId root = RbacFindRole("root");
    const RoleId sandbox = RbacFindRole("sandbox");
    EXPECT_NE(dev, kRbacRoleInvalid);
    EXPECT_NE(root, kRbacRoleInvalid);
    EXPECT_NE(sandbox, kRbacRoleInvalid);
    EXPECT_TRUE(AuthAddUser("carl", "carl-pw-1234", AuthRole::User));
    PlainSealedBlob rbac_due{};
    const RbacSealedStore rbac_store{&PlainRbacLoad, &PlainSealedSave, &rbac_due};
    EXPECT_TRUE(RbacAttachSealedStore(rbac_store) == RbacSealedAttach::Migrated);
    EXPECT_TRUE(RbacAddMembership("carl", dev));
    const std::vector<u8> stored = rbac_due.blob;

    // Boot 2: AUTH.DUE is blocked (seeded RAM table), RBAC.DUE restores.
    ResetCleanAuth();
    PlainSealedBlob auth_due{};
    const AuthSealedStore auth_store{&UnreadableAuthLoad, &PlainSealedSave, &auth_due};
    EXPECT_TRUE(AuthAttachSealedStore(auth_store) == AuthSealedAttach::Blocked);
    EXPECT_TRUE(AuthAccountTableBlocked());
    RbacSealedResetForTest();
    RbacInit();
    EXPECT_TRUE(RbacAttachSealedStore(rbac_store) == RbacSealedAttach::Restored);
    const u32 saves = rbac_due.saves;

    // roleadd guest root: live for this boot only.
    EXPECT_TRUE(RbacAddMembership("guest", root));
    EXPECT_TRUE(RbacIsMember("guest", root));
    // roledel: removed for this boot, reported unsaved, name marked.
    EXPECT_TRUE(RbacRemoveMembership("guest", sandbox) == RbacRemoveResult::PersistFailed);
    EXPECT_TRUE(RbacPurgePending("guest"));
    // A new role and explicit saves are held as well.
    RolePolicy policy{};
    for (u32 c = 0; c < kCapCount; ++c)
        policy.grace_seconds[c] = RolePolicy::kUseDefault;
    EXPECT_NE(RbacRegisterRole("held-role", policy), kRbacRoleInvalid);
    EXPECT_FALSE(RbacSavePersisted());
    EXPECT_FALSE(RbacSyncPersisted());
    // The RBAC snapshot boot self-test neither panics on the refused sync nor
    // wipes the held changes with its simulated-reboot leg.
    g_crypto_serial.clear();
    RbacSnapshotSelfTest();
    EXPECT_NE(g_crypto_serial.find("[rbac-snapshot] self-test: reboot leg SKIP ("), std::string::npos);
    EXPECT_NE(g_crypto_serial.find("[rbac-snapshot] self-test: PASS"), std::string::npos);
    EXPECT_TRUE(RbacIsMember("guest", root));
    EXPECT_FALSE(RbacIsMember("guest", dev));
    EXPECT_NE(RbacFindRole("held-role"), kRbacRoleInvalid);
    // userdel guest: the account is gone for this boot, the durable guest's
    // stored rows stay, and the name stays marked.
    EXPECT_TRUE(AuthDeleteUser("guest"));
    EXPECT_TRUE(RbacPurgePending("guest"));
    // Nothing reached RBAC.DUE: the next good boot restores boot 1's table.
    EXPECT_EQ(rbac_due.saves, saves);
    EXPECT_TRUE(rbac_due.blob == stored);

    // An admin replaces the blocked store: saves resume, the held changes are
    // written and the marks they cover retire.
    const std::string otp = AdminOtp();
    EXPECT_TRUE(AuthChangePassword("admin", otp.c_str(), "held-admin-pw-1"));
    EXPECT_TRUE(AuthLogin("admin", "held-admin-pw-1"));
    EXPECT_TRUE(AuthReplaceUnreadableStore(AuthChannel::Local, "held-admin-pw-1") == AuthReplaceResult::Replaced);
    AuthLogout();
    EXPECT_FALSE(AuthAccountTableBlocked());
    EXPECT_TRUE(rbac_due.saves > saves);
    EXPECT_FALSE(RbacPurgePending("guest"));
    RbacSealedResetForTest();
    RbacInit();
    EXPECT_TRUE(RbacAttachSealedStore(rbac_store) == RbacSealedAttach::Restored);
    EXPECT_NE(RbacFindRole("held-role"), kRbacRoleInvalid);
    EXPECT_EQ(RbacAccountRoleMask("guest"), 0u);
    EXPECT_TRUE(RbacIsMember("carl", dev));

    AuthSealedResetForTest();
    RbacSealedResetForTest();
    RbacClearPersistedForTest();
    RbacInit();
    AuthSetPersistenceBackend(nullptr);
    AuthClearPersistedForTest();
}

// AuthReplaceUnreadableStore writes the RBAC changes held in RAM while the
// account table was blocked. When that write fails, the replace has still
// resumed account persistence, but it must not report plain Replaced (the shell
// would print "CHANGES ARE SAVED AGAIN"): RBAC.DUE still holds the pre-block
// roles. Leg 1: an RBAC.DUE write error, retried by the next role change.
// Leg 2: RBAC.DUE itself is unusable this boot.
void TestReplaceReportsUnsavedRbacStore()
{
    using namespace duetos::core;
    using namespace duetos::security;

    // Boot 1: RBAC.DUE holds the seeded table (guest: sandbox).
    ResetCleanAuth();
    AuthSealedResetForTest();
    RbacSetPersistenceBackend(nullptr);
    RbacSealedResetForTest();
    RbacInit();
    const RoleId root = RbacFindRole("root");
    const RoleId sandbox = RbacFindRole("sandbox");
    const RoleId dev = RbacFindRole("developer");
    EXPECT_NE(root, kRbacRoleInvalid);
    EXPECT_NE(sandbox, kRbacRoleInvalid);
    EXPECT_NE(dev, kRbacRoleInvalid);
    PlainSealedBlob rbac_due{};
    const RbacSealedStore rbac_store{&PlainRbacLoad, &PlainSealedSave, &rbac_due};
    EXPECT_TRUE(RbacAttachSealedStore(rbac_store) == RbacSealedAttach::Migrated);
    const std::vector<u8> stored = rbac_due.blob;

    // Leg 1, boot 2: AUTH.DUE is blocked, RBAC.DUE restores; role changes are
    // held in RAM.
    ResetCleanAuth();
    PlainSealedBlob auth_due{};
    const AuthSealedStore auth_store{&UnreadableAuthLoad, &PlainSealedSave, &auth_due};
    EXPECT_TRUE(AuthAttachSealedStore(auth_store) == AuthSealedAttach::Blocked);
    RbacSealedResetForTest();
    RbacInit();
    EXPECT_TRUE(RbacAttachSealedStore(rbac_store) == RbacSealedAttach::Restored);
    EXPECT_TRUE(RbacAddMembership("guest", root));
    EXPECT_TRUE(RbacRemoveMembership("guest", sandbox) == RbacRemoveResult::PersistFailed);
    EXPECT_TRUE(RbacPurgePending("guest"));
    // The admin replaces the auth store while RBAC.DUE writes fail.
    rbac_due.refuse = true;
    {
        const std::string otp = AdminOtp();
        EXPECT_TRUE(AuthChangePassword("admin", otp.c_str(), "unsaved-admin-pw-1"));
        EXPECT_TRUE(AuthLogin("admin", "unsaved-admin-pw-1"));
        EXPECT_TRUE(AuthReplaceUnreadableStore(AuthChannel::Local, "unsaved-admin-pw-1") ==
                    AuthReplaceResult::ReplacedRbacUnsaved);
        AuthLogout();
    }
    EXPECT_FALSE(AuthPersistenceBlocked()); // the accounts are saved again
    EXPECT_FALSE(AuthAccountTableBlocked());
    EXPECT_FALSE(RbacPersistenceBlocked()); // a write error, not an unusable store
    EXPECT_TRUE(RbacPurgePending("guest")); // the mark stays for the retry
    EXPECT_TRUE(rbac_due.blob == stored);
    // The next role change retries the save and retires the mark.
    rbac_due.refuse = false;
    EXPECT_TRUE(RbacAddMembership("guest", root)); // already granted: saves the table
    EXPECT_FALSE(RbacPurgePending("guest"));
    EXPECT_FALSE(rbac_due.blob == stored);

    // Leg 2, boot 3: AUTH.DUE is blocked and RBAC.DUE does not authenticate.
    const u32 saves = rbac_due.saves;
    AuthSealedResetForTest();
    ResetCleanAuth();
    EXPECT_TRUE(AuthAttachSealedStore(auth_store) == AuthSealedAttach::Blocked);
    RbacSealedResetForTest();
    RbacInit();
    const RbacSealedStore unreadable_rbac{&UnreadableRbacLoad, &PlainSealedSave, &rbac_due};
    EXPECT_TRUE(RbacAttachSealedStore(unreadable_rbac) == RbacSealedAttach::Blocked);
    EXPECT_TRUE(RbacAddMembership("guest", dev));
    {
        const std::string otp = AdminOtp();
        EXPECT_TRUE(AuthChangePassword("admin", otp.c_str(), "unsaved-admin-pw-2"));
        EXPECT_TRUE(AuthLogin("admin", "unsaved-admin-pw-2"));
        EXPECT_TRUE(AuthReplaceUnreadableStore(AuthChannel::Local, "unsaved-admin-pw-2") ==
                    AuthReplaceResult::ReplacedRbacUnsaved);
        AuthLogout();
    }
    EXPECT_FALSE(AuthPersistenceBlocked());
    EXPECT_TRUE(RbacPersistenceBlocked()); // the shell says: redo after the next boot
    EXPECT_EQ(rbac_due.saves, saves);

    AuthSealedResetForTest();
    RbacSealedResetForTest();
    RbacClearPersistedForTest();
    RbacInit();
    AuthSetPersistenceBackend(nullptr);
    AuthClearPersistedForTest();
}

// LSEC-authz-gaps 2: a grant lands on the account the caller saw, not on a name.
// RbacAddMembership captures the account's identity, adds the role as a pending
// (invisible, unexported) bit, re-reads the identity and undoes the add if the
// name is now another account. Leg 1: userdel + useradd of bob finish between
// the capture and the add. Leg 2: the same, plus an unrelated save that exports
// the table while the bit is pending, after which every save fails: an undo
// that needed its own save would leave the grant in the store for the new bob.
struct GrantRace
{
    bool recreate = false;
    SwitchableRbacStore* save_in_window = nullptr;
    duetos::security::RoleId role = duetos::security::kRbacRoleInvalid;
    bool ran_capture = false;
    bool ran_window = false;
    bool visible_in_window = false;
    bool window_save_ok = false;
};
GrantRace g_grant_race;

void GrantRaceHook(u32 stage)
{
    using namespace duetos::core;
    using namespace duetos::security;
    GrantRace& r = g_grant_race;
    if (stage == 0 && r.recreate)
    {
        r.ran_capture = true;
        EXPECT_TRUE(AuthDeleteUser("bob"));
        EXPECT_TRUE(AuthAddUser("bob", "bob-new-pw-1234", AuthRole::User));
    }
    if (stage == 1 && r.save_in_window != nullptr)
    {
        r.ran_window = true;
        r.visible_in_window = RbacIsMember("bob", r.role) || RbacAccountRoleMask("bob") != 0 ||
                              RbacResolveElevation("bob", kCapFsWrite, nullptr, nullptr);
        r.window_save_ok = RbacSyncPersisted(); // another admin's change saves now
        r.save_in_window->refuse_writes = true; // and every later save fails
    }
}

void TestGrantBoundToAccountIdentity()
{
    using namespace duetos::core;
    using namespace duetos::security;

    ResetCleanAuth();
    RbacSealedResetForTest();
    SwitchableRbacStore store{};
    RbacPersistenceBackend backend{&SwitchableRbacRead, &SwitchableRbacWrite, &SwitchableRbacSealKey, &store};
    RbacSetPersistenceBackend(&backend);
    RbacInit();
    const RoleId root = RbacFindRole("root");
    EXPECT_NE(root, kRbacRoleInvalid);
    EXPECT_TRUE(AuthAddUser("bob", "bob-old-pw-1234", AuthRole::User));

    // Leg 1: the grant meant for the old bob does not reach the new one.
    g_grant_race = GrantRace{};
    g_grant_race.recreate = true;
    g_grant_race.role = root;
    RbacSetGrantRaceHookForTest(&GrantRaceHook);
    EXPECT_FALSE(RbacAddMembership("bob", root));
    RbacSetGrantRaceHookForTest(nullptr);
    EXPECT_TRUE(g_grant_race.ran_capture);
    EXPECT_TRUE(AuthAccountExists("bob"));
    EXPECT_FALSE(RbacIsMember("bob", root));
    EXPECT_EQ(RbacAccountRoleMask("bob"), 0u);
    RbacInit(); // reboot
    EXPECT_FALSE(RbacIsMember("bob", root));

    // An undisturbed grant still lands, and is saved.
    EXPECT_TRUE(RbacAddMembership("bob", root));
    RbacInit();
    EXPECT_TRUE(RbacIsMember("bob", root));
    EXPECT_TRUE(RbacRemoveMembership("bob", root) == RbacRemoveResult::Removed);

    // Leg 2: a save exports the table while the grant is pending; the store
    // then refuses writes until after the reboot.
    g_grant_race = GrantRace{};
    g_grant_race.recreate = true;
    g_grant_race.save_in_window = &store;
    g_grant_race.role = root;
    RbacSetGrantRaceHookForTest(&GrantRaceHook);
    EXPECT_FALSE(RbacAddMembership("bob", root));
    RbacSetGrantRaceHookForTest(nullptr);
    EXPECT_TRUE(g_grant_race.ran_window);
    EXPECT_TRUE(g_grant_race.window_save_ok);
    EXPECT_FALSE(g_grant_race.visible_in_window); // pending: no elevation, no query
    EXPECT_FALSE(RbacIsMember("bob", root));
    RbacInit(); // reboot before any later save could succeed
    EXPECT_TRUE(AuthAccountExists("bob"));
    EXPECT_FALSE(RbacIsMember("bob", root));
    EXPECT_EQ(RbacAccountRoleMask("bob"), 0u);

    store.refuse_writes = false;
    g_grant_race = GrantRace{};
    RbacSetPersistenceBackend(nullptr);
    RbacClearPersistedForTest();
    RbacInit();
}

// A grant confirmed for the current account survives a stale grant of the same
// role to the same name. Call A captures bob (account X); userdel + useradd make
// bob account Y; A adds its pending bit; call B (for Y) adds while A's bit hides
// the role, confirms and saves; then A's re-check fails. Order 1 (B resolves
// first, nested through the race hook): A's undo must not clear the bit B
// confirmed, and B's save must have written it. Order 2 (threads, A resolves
// first): A leaves the bit to B's pending grant, and B's save writes it.
struct ConfirmRace
{
    u32 depth = 0; // only the outermost call (depth 1) acts in the hook
    duetos::security::RoleId role = duetos::security::kRbacRoleInvalid;
    bool ran = false;
    bool recreated = false;
    bool inner_ok = false;
};
ConfirmRace g_confirm_race;

void RecreateBob(bool* ok)
{
    using namespace duetos::core;
    *ok = AuthDeleteUser("bob") && AuthAddUser("bob", "bob-next-pw-1234", AuthRole::User);
}

void ConfirmRaceHook(u32 stage)
{
    ConfirmRace& r = g_confirm_race;
    if (r.depth != 1)
        return;
    if (stage == 0)
        RecreateBob(&r.recreated);
    if (stage == 1)
    {
        r.ran = true;
        ++r.depth;
        r.inner_ok = duetos::security::RbacAddMembership("bob", r.role);
        --r.depth;
    }
}

struct ConfirmOrder2
{
    std::mutex mu;
    std::condition_variable cv;
    u32 step = 0; // 1: A added, 2: B added, 3: A resolved
    bool timed_out = false;
    bool recreated = false;
};
ConfirmOrder2* g_order2 = nullptr;
thread_local char g_order2_who = 0;

void Order2Set(u32 step)
{
    {
        std::lock_guard<std::mutex> lock(g_order2->mu);
        g_order2->step = step;
    }
    g_order2->cv.notify_all();
}

void Order2Wait(u32 step)
{
    std::unique_lock<std::mutex> lock(g_order2->mu);
    if (!g_order2->cv.wait_for(lock, std::chrono::seconds(120), [step] { return g_order2->step >= step; }))
        g_order2->timed_out = true;
}

void ConfirmOrder2Hook(u32 stage)
{
    if (g_order2_who == 'A')
    {
        if (stage == 0)
            RecreateBob(&g_order2->recreated);
        if (stage == 1)
        {
            Order2Set(1);
            Order2Wait(2);
        }
    }
    else if (g_order2_who == 'B' && stage == 1)
    {
        Order2Set(2);
        Order2Wait(3);
    }
}

void TestConfirmedGrantSurvivesStaleGrant()
{
    using namespace duetos::core;
    using namespace duetos::security;

    ResetCleanAuth();
    RbacSealedResetForTest();
    SwitchableRbacStore store{};
    RbacPersistenceBackend backend{&SwitchableRbacRead, &SwitchableRbacWrite, &SwitchableRbacSealKey, &store};
    RbacSetPersistenceBackend(&backend);
    RbacInit();
    const RoleId root = RbacFindRole("root");
    EXPECT_NE(root, kRbacRoleInvalid);
    EXPECT_TRUE(AuthAddUser("bob", "bob-old-pw-1234", AuthRole::User));

    // Order 1: B confirms and saves while A is pending; A then fails its re-check.
    g_confirm_race = ConfirmRace{};
    g_confirm_race.role = root;
    g_confirm_race.depth = 1;
    RbacSetGrantRaceHookForTest(&ConfirmRaceHook);
    EXPECT_FALSE(RbacAddMembership("bob", root)); // A: meant for the deleted bob
    RbacSetGrantRaceHookForTest(nullptr);
    g_confirm_race.depth = 0;
    EXPECT_TRUE(g_confirm_race.recreated);
    EXPECT_TRUE(g_confirm_race.ran);
    EXPECT_TRUE(g_confirm_race.inner_ok); // B: roleadd reported success for the new bob
    EXPECT_TRUE(RbacIsMember("bob", root));
    RbacInit(); // reboot: B's grant was saved
    EXPECT_TRUE(RbacIsMember("bob", root));
    EXPECT_TRUE(RbacRemoveMembership("bob", root) == RbacRemoveResult::Removed);

    // Order 2: A and B both pending; A resolves first, then B confirms.
    ConfirmOrder2 order2{};
    g_order2 = &order2;
    RbacSetGrantRaceHookForTest(&ConfirmOrder2Hook);
    bool a_ok = true;
    std::thread a(
        [&a_ok, root]
        {
            g_order2_who = 'A';
            a_ok = RbacAddMembership("bob", root);
            g_order2_who = 0;
            Order2Set(3);
        });
    Order2Wait(1); // A captured the old bob, recreated it and added its bit
    g_order2_who = 'B';
    const bool b_ok = RbacAddMembership("bob", root);
    g_order2_who = 0;
    a.join();
    RbacSetGrantRaceHookForTest(nullptr);
    g_order2 = nullptr;
    EXPECT_FALSE(order2.timed_out);
    EXPECT_TRUE(order2.recreated);
    EXPECT_FALSE(a_ok);
    EXPECT_TRUE(b_ok);
    EXPECT_TRUE(RbacIsMember("bob", root));
    RbacInit(); // reboot
    EXPECT_TRUE(RbacIsMember("bob", root));

    RbacSetPersistenceBackend(nullptr);
    RbacClearPersistedForTest();
    RbacInit();
}

// opus-sec-authz:3: every write to the session slot is delivered to the
// session-change hook, outside the auth lock, with the current generation.
std::vector<u64> g_hook_generations;
u32 g_hook_lock_probe_failures = 0;

void RecordSessionChange(u64 generation)
{
    // The hook runs with no auth lock held: taking it here must not deadlock.
    if (duetos::core::AuthCurrentSession().generation < generation)
        ++g_hook_lock_probe_failures;
    g_hook_generations.push_back(generation);
}

void TestSessionChangeHook()
{
    using namespace duetos::core;

    ResetCleanAuth();
    g_hook_generations.clear();
    g_hook_lock_probe_failures = 0;
    AuthSetSessionChangeHook(&RecordSessionChange);
    EXPECT_TRUE(AuthAddUser("hookuser", "hookuser-pw-1", AuthRole::User));
    EXPECT_TRUE(AuthAddUser("hookuser2", "hookuser2-pw-1", AuthRole::User));
    EXPECT_TRUE(g_hook_generations.empty()); // no session write yet

    EXPECT_TRUE(AuthLogin("hookuser", "hookuser-pw-1"));
    EXPECT_EQ(g_hook_generations.size(), 1u);
    EXPECT_EQ(g_hook_generations.back(), AuthCurrentSession().generation);

    // A second login over a live session (no logout in between) still fires.
    EXPECT_TRUE(AuthLogin("hookuser2", "hookuser2-pw-1"));
    EXPECT_EQ(g_hook_generations.size(), 2u);
    EXPECT_TRUE(g_hook_generations[1] > g_hook_generations[0]);

    // A role change of the session user, the serial-console mark, logout and
    // deleting the session user each fire.
    EXPECT_TRUE(AuthSetRole("hookuser2", AuthRole::Guest));
    EXPECT_EQ(g_hook_generations.size(), 3u);
    AuthMarkSessionSerialConsole();
    EXPECT_EQ(g_hook_generations.size(), 4u);
    AuthLogout();
    EXPECT_EQ(g_hook_generations.size(), 5u);
    EXPECT_TRUE(AuthLogin("hookuser", "hookuser-pw-1"));
    EXPECT_EQ(g_hook_generations.size(), 6u);
    EXPECT_TRUE(AuthDeleteUser("hookuser"));
    EXPECT_EQ(g_hook_generations.size(), 7u);
    EXPECT_FALSE(AuthCurrentSession().active);

    // Logout with no session open writes nothing, so nothing is delivered.
    AuthLogout();
    EXPECT_EQ(g_hook_generations.size(), 7u);

    // Generations only grow.
    for (size_t i = 1; i < g_hook_generations.size(); ++i)
        EXPECT_TRUE(g_hook_generations[i] > g_hook_generations[i - 1]);
    EXPECT_EQ(g_hook_lock_probe_failures, 0u);

    // The name copy and the generation come from one lock hold.
    EXPECT_TRUE(AuthLogin("hookuser2", "hookuser2-pw-1"));
    char who[kAuthNameMax] = {};
    const AuthSessionSnapshot snap = AuthCurrentSessionUser(who, sizeof(who));
    EXPECT_TRUE(snap.active);
    EXPECT_EQ(std::string(who), std::string("hookuser2"));
    EXPECT_EQ(snap.generation, AuthCurrentSession().generation);
    AuthLogout();
    const AuthSessionSnapshot none = AuthCurrentSessionUser(who, sizeof(who));
    EXPECT_FALSE(none.active);
    EXPECT_EQ(std::string(who), std::string(""));

    // Clearing the hook stops delivery.
    const size_t delivered = g_hook_generations.size();
    AuthSetSessionChangeHook(nullptr);
    EXPECT_TRUE(AuthLogin("hookuser2", "hookuser2-pw-1"));
    AuthLogout();
    EXPECT_EQ(g_hook_generations.size(), delivered);
}

void FailLogin(const char* user, u32 times)
{
    for (u32 i = 0; i < times; ++i)
        EXPECT_FALSE(duetos::core::AuthVerify(user, "wrong-password"));
}

// locked_until_ns is a time on the since-boot clock. Carried over a reboot as
// it is, it refuses the right password for as long as the last boot had run.
void TestLockoutDoesNotOutliveAReboot()
{
    using namespace duetos::core;
    constexpr u64 kSecond = 1'000'000'000ULL;
    constexpr u64 kTenDays = 10ULL * 24 * 3600 * kSecond;
    const u64 clock_before = g_mono_ns.load();

    MockAuthStore store{};
    AuthPersistenceBackend backend{&MockAuthRead, &MockAuthWrite, &MockAuthSealKey, &store};
    AuthSetPersistenceBackend(&backend);
    AuthClearPersistedForTest();
    AuthInit();
    EXPECT_TRUE(AuthAddUser("bob", "bob-right-pw", AuthRole::User));

    // Up for ten days, bob is locked, and another change saves the store.
    g_mono_ns.store(kTenDays);
    FailLogin("bob", kAuthLockoutThreshold);
    EXPECT_TRUE(AuthIsLocked("bob"));
    EXPECT_TRUE(AuthAddUser("dora", "dora-pw-1", AuthRole::User));

    g_mono_ns.store(kSecond); // reboot
    AuthInit();
    AccountView v{};
    EXPECT_TRUE(AuthAccountByName("bob", &v));
    // The reboot does not cut the lock short either.
    EXPECT_TRUE(AuthIsLocked("bob"));
    EXPECT_FALSE(AuthVerify("bob", "bob-right-pw"));
    g_mono_ns.fetch_add(kAuthLockoutDurationNs + kSecond);
    EXPECT_FALSE(AuthIsLocked("bob"));
    EXPECT_TRUE(AuthVerify("bob", "bob-right-pw"));

    // A lock that was over when the store was saved does not come back.
    g_mono_ns.store(kTenDays);
    FailLogin("bob", kAuthLockoutThreshold);
    g_mono_ns.fetch_add(kAuthLockoutDurationNs + kSecond);
    EXPECT_TRUE(AuthAddUser("emil", "emil-pw-1", AuthRole::User));
    g_mono_ns.store(kSecond);
    AuthInit();
    EXPECT_TRUE(AuthAccountByName("bob", &v));
    EXPECT_FALSE(v.locked);
    EXPECT_EQ(v.failed_attempts, 0u);
    EXPECT_TRUE(AuthVerify("bob", "bob-right-pw"));

    AuthSetPersistenceBackend(nullptr);
    AuthClearPersistedForTest();
    g_mono_ns.store(clock_before + kSecond);
}

// `passwd <guess> <new>`: every fifth wrong old password locks the account,
// not only the first five.
void TestChangePasswordLocksAgain()
{
    using namespace duetos::core;
    ResetCleanAuth();
    EXPECT_TRUE(AuthAddUser("bob", "bob-right-pw", AuthRole::User));
    for (u32 round = 0; round < 3; ++round)
    {
        for (u32 i = 0; i < kAuthLockoutThreshold; ++i)
        {
            AccountView v{};
            EXPECT_TRUE(AuthAccountByName("bob", &v));
            EXPECT_FALSE(v.locked);
            EXPECT_FALSE(AuthChangePassword("bob", "a-wrong-guess", "new-password-1"));
        }
        AccountView v{};
        EXPECT_TRUE(AuthAccountByName("bob", &v));
        EXPECT_TRUE(v.locked);
        // The right old password is refused while the lock lasts.
        EXPECT_FALSE(AuthChangePassword("bob", "bob-right-pw", "new-password-1"));
        g_mono_ns.fetch_add(kAuthLockoutDurationNs + 1'000'000'000ULL);
    }
    // After the lock one wrong guess counts as one, and the right one works.
    EXPECT_FALSE(AuthChangePassword("bob", "a-wrong-guess", "new-password-1"));
    AccountView v{};
    EXPECT_TRUE(AuthAccountByName("bob", &v));
    EXPECT_EQ(v.failed_attempts, 1u);
    EXPECT_TRUE(AuthChangePassword("bob", "bob-right-pw", "new-password-1"));
    ResetCleanAuth();
}

// The sign-in form starts in the user-name field, so a password typed there
// arrives as a user name. It must not be kept in the security event list.
void TestUnknownUserNameIsNotRecorded()
{
    using namespace duetos::core;
    using duetos::security::EventKind;
    ResetCleanAuth();
    duetos::security::g_events.clear();
    EXPECT_FALSE(AuthVerify("hunter2-secret", ""));
    EXPECT_FALSE(AuthLogin("hunter2-secret", "x"));
    EXPECT_FALSE(AuthVerifyOneTimePassword("hunter2-secret", "x"));
    u32 failures = 0;
    for (const auto& ev : duetos::security::g_events)
    {
        EXPECT_TRUE(ev.tag.find("hunter2") == std::string::npos);
        if (ev.kind == EventKind::AuthLoginFailure)
        {
            ++failures;
            EXPECT_FALSE(ev.tag.empty());
            EXPECT_TRUE(ev.aux1 != 0 && ev.aux1 != 1); // told apart from "wrong password" and "locked"
        }
    }
    EXPECT_EQ(failures, 3u);

    // An existing account is still named.
    EXPECT_TRUE(AuthAddUser("bob", "bob-right-pw", AuthRole::User));
    duetos::security::g_events.clear();
    EXPECT_FALSE(AuthVerify("bob", "nope"));
    EXPECT_EQ(duetos::security::g_events.size(), std::size_t{1});
    EXPECT_EQ(duetos::security::g_events.back().tag, std::string("bob"));
    ResetCleanAuth();
}

void TestSelfTestsAndLockContract()
{
    using namespace duetos::core;

    ResetCleanAuth();
    g_crypto_serial.clear();

    AuthPersistSelfTest();
    EXPECT_NE(g_crypto_serial.find("[auth-persist-selftest] PASS ("), std::string::npos);
    EXPECT_EQ(g_crypto_serial.find("[auth-persist-selftest] FAIL"), std::string::npos);

    // Existing auth self-tests must continue passing cleanly after persistence wiring.
    // The persist self-test ends on a restored store, whose admin password the
    // self-tests cannot know outside a boot self-test window: reseed first.
    ResetCleanAuth();
    AuthSelfTest();
    AuthSnapshotSelfTest();
    AuthLazyMigrationSelfTest();

    // Unseeded entropy pool (no CPU RNG, no TPM / virtio-rng credit): sealing
    // fails closed, so the seal-dependent boot self-tests must SKIP instead
    // of panicking (KASSERT on export) or reporting FAIL (reload legs).
    g_host_seeded = false;
    ResetCleanAuth();
    {
        std::vector<u8> env(64u * 1024u);
        u32 written = 0;
        AuthSnapshotParams sp{16u, 1u, 1u};
        EXPECT_FALSE(AuthExportSnapshot("seal-pass-1", sp, env.data(), static_cast<u32>(env.size()), &written));
    }
    g_crypto_serial.clear();
    AuthPersistSelfTest();
    AuthSnapshotSelfTest();
    duetos::security::RbacSnapshotSelfTest();
    EXPECT_NE(g_crypto_serial.find("[auth-persist-selftest] SKIP ("), std::string::npos);
    EXPECT_NE(g_crypto_serial.find("[auth-snapshot-selftest] SKIP ("), std::string::npos);
    EXPECT_NE(g_crypto_serial.find("[rbac-snapshot] self-test: SKIP ("), std::string::npos);
    EXPECT_EQ(g_crypto_serial.find("FAIL"), std::string::npos);
    g_host_seeded = true;

    // Verify ZERO lock-contract violations (no alloc/IO/log/event/re-entry under g_auth_lock).
    EXPECT_EQ(g_lock_contract_violations.load(std::memory_order_relaxed), 0ULL);
}

} // namespace

#if !defined(DUETOS_W2G_AUTH_WINDOW_TEST)
namespace duetos::security
{
void SetHostTestArgon2idProfile(u32 memory_kib, u32 time_cost); // password_hash.cpp, DUETOS_HOST_TEST only
}

int main()
{
    // This suite exercises persistence, RBAC purge races, and lock contracts,
    // not Argon2id cost policy (covered un-overridden by password_kdf_profile,
    // auth_argon2_v2, auth_decoy, seal_key_s4, and w2g_auth_window).
    duetos::security::SetHostTestArgon2idProfile(16u, 1u);
    TestRamStoreNotSealedUnderPublicKey();
    TestLegacyPublicKeyStoreAdopted();
    TestDeletingSessionUserFiresWipeHook();
    TestSaveFailureIsRecorded();
    TestSnapshotExportImportAndTamper();
    TestCraftedDautPayloadRejection();
    TestPersistRoundTripAcrossReboot();
    TestAccountLimitsAndBadInputBounds();
    TestLazyMigrationDoesNotRevertConcurrentPasswordRotation();
    TestWriteFailurePropagationAndConcurrentSaveSerialization();
    TestNoWellKnownDefaultCredential();
    TestStoreMigrationUnreadableAndChangeRules();
    TestRbacMembershipsFollowAccounts();
    TestRbacDeleteRecreateWithUnpersistablePurgeKeepsNoRole();
    TestRbacInitDropsStoredRowsOfMissingAccounts();
    TestRbacBlockedStoreRefusesNewAccounts();
    TestBlockedAuthStoreRefusesNewAccounts();
    TestBlockedAuthStoreHoldsRbacWritesInRam();
    TestReplaceReportsUnsavedRbacStore();
    TestRbacRoleRemovalThatCannotPersistIsReported();
    TestConcurrentFailedPurgeMarkSurvivesSave();
    TestAuthAddUserPurgeWindowHidesAccount();
    TestGrantBoundToAccountIdentity();
    TestConfirmedGrantSurvivesStaleGrant();
    TestSessionChangeHook();
    TestLockoutDoesNotOutliveAReboot();
    TestChangePasswordLocksAgain();
    TestUnknownUserNameIsNotRecorded();
    TestSelfTestsAndLockContract();
    return ::duetos_host_test::finish_main("tests/host/test_auth_persist_wave22.cpp");
}
#endif
