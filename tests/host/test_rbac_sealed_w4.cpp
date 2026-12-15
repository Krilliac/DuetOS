// test_rbac_sealed_w4.cpp - hosted tests for W4-2 (RBAC store off the constant
// key: /RBAC.DUE under K_rbac = HKDF(IRK, "duetos/seal/v1/rbac"), TPM NV
// rollback counter, fail-closed RAM-only mode, per-boot random RAM key without
// an installed system volume, and one-time legacy constant-key rbac.duet
// migration + removal).

#include "crypto_host_shims.h"
#include "host_test_helper.h"

#include "log/klog.h"
#include "mm/kheap.h"
#include "security/persistence.h"
#include "security/rbac.h"
#include "security/seal_key.h"
#include "seal_fake_s4.h"
#include "sync/spinlock.h"
#include "util/random.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::security;
using namespace duetos::security::seal;
using namespace duetos_host_test;

bool g_host_seeded = true;
u64 g_host_rng_state = 0x51A7F00D12345678ULL;

struct RbacCounterFake
{
    bool defined = false;
    u64 value = 0;
    u64 next_after_define = 100;
    TpmNvError ensure_err = TpmNvError::None;
    TpmNvError read_err = TpmNvError::None;
    int inc_mode = 0;
};

RbacCounterFake g_rbac_ctr{};

TpmNvError RbacFakeEnsure(void*, u64* out)
{
    if (!g_fake->tpm_present)
        return TpmNvError::NoDevice;
    if (g_rbac_ctr.ensure_err != TpmNvError::None)
        return g_rbac_ctr.ensure_err;
    if (!g_rbac_ctr.defined)
    {
        g_rbac_ctr.defined = true;
        g_rbac_ctr.value = g_rbac_ctr.next_after_define;
    }
    *out = g_rbac_ctr.value;
    return TpmNvError::None;
}

TpmNvError RbacFakeRead(void*, u64* out)
{
    if (!g_fake->tpm_present)
        return TpmNvError::NoDevice;
    if (g_rbac_ctr.read_err != TpmNvError::None)
        return g_rbac_ctr.read_err;
    if (!g_rbac_ctr.defined)
        return TpmNvError::NotDefined;
    *out = g_rbac_ctr.value;
    return TpmNvError::None;
}

TpmNvError RbacFakeIncrement(void*, u64* out)
{
    if (!g_fake->tpm_present)
        return TpmNvError::NoDevice;
    if (g_rbac_ctr.inc_mode == 1)
        return TpmNvError::Transport;
    if (!g_rbac_ctr.defined)
        return TpmNvError::NotDefined;
    ++g_rbac_ctr.value;
    if (g_rbac_ctr.inc_mode == 2)
        return TpmNvError::Transport;
    *out = g_rbac_ctr.value;
    return TpmNvError::None;
}

SealPlatform MakeRbacFakePlatform()
{
    SealPlatform p = Platform();
    p.counter_ensure = RbacFakeEnsure;
    p.counter_read = RbacFakeRead;
    p.counter_increment = RbacFakeIncrement;
    return p;
}

struct RbacBridgeCtx
{
    SealUnlocked* unlocked;
    SealRbacStoreState* state;
    SealScratch* scratch;
    bool legacy_present;
    std::vector<u8> legacy_bytes;
    u32 remove_legacy_calls;
};

RbacSealedLoad BridgeLoad(void* ctx, u8* plain, u32 cap, u32* out_len)
{
    auto* c = static_cast<RbacBridgeCtx*>(ctx);
    switch (SealRbacStoreLoad(MakeRbacFakePlatform(), *c->unlocked, c->state, c->scratch, plain, cap, out_len))
    {
    case SealStoreLoadResult::Ok:
        return RbacSealedLoad::Ok;
    case SealStoreLoadResult::NoStore:
        return RbacSealedLoad::NoStore;
    case SealStoreLoadResult::Unreadable:
        return RbacSealedLoad::Unreadable;
    case SealStoreLoadResult::RolledBack:
        return RbacSealedLoad::RolledBack;
    case SealStoreLoadResult::CounterError:
        return RbacSealedLoad::CounterError;
    case SealStoreLoadResult::IoError:
        return RbacSealedLoad::IoError;
    }
    return RbacSealedLoad::IoError;
}

bool BridgeSave(void* ctx, const u8* plain, u32 len)
{
    auto* c = static_cast<RbacBridgeCtx*>(ctx);
    return SealRbacStoreSave(MakeRbacFakePlatform(), *c->unlocked, c->state, c->scratch, plain, len) ==
           SealStoreSaveResult::Saved;
}

bool BridgeReadLegacy(void* ctx, u8* out, u32 cap, u32* out_len)
{
    auto* c = static_cast<RbacBridgeCtx*>(ctx);
    if (!c->legacy_present || c->legacy_bytes.empty() || c->legacy_bytes.size() > cap)
        return false;
    std::memcpy(out, c->legacy_bytes.data(), c->legacy_bytes.size());
    *out_len = static_cast<u32>(c->legacy_bytes.size());
    return true;
}

bool BridgeRemoveLegacy(void* ctx)
{
    auto* c = static_cast<RbacBridgeCtx*>(ctx);
    ++c->remove_legacy_calls;
    c->legacy_present = false;
    c->legacy_bytes.clear();
    return true;
}

RbacSealedStore MakeBridge(RbacBridgeCtx* ctx)
{
    RbacSealedStore s{};
    s.load = BridgeLoad;
    s.save = BridgeSave;
    s.read_legacy = BridgeReadLegacy;
    s.remove_legacy = BridgeRemoveLegacy;
    s.ctx = ctx;
    return s;
}

void ResetRbacClean()
{
    RbacSetPersistenceBackend(nullptr);
    RbacSealedResetForTest();
    RbacResetBootKeyForTest();
    RbacClearPersistedForTest();
}

} // namespace

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
bool RandomIsSeeded()
{
    return g_host_seeded;
}
void RandomFillBytes(void* buf, u64 len)
{
    auto* p = static_cast<u8*>(buf);
    for (u64 i = 0; i < len; ++i)
    {
        g_host_rng_state = g_host_rng_state * 6364136223846793005ULL + 1442695040888963407ULL;
        p[i] = static_cast<u8>(g_host_rng_state >> 56);
    }
}
} // namespace duetos::core

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::malloc(static_cast<std::size_t>(bytes));
}
void KFree(void* ptr)
{
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace
{

// 1. Constant key is gone from the binary path; RAM-only store uses a per-boot
//    random key (reload works within a boot, rejected across a fresh boot, and
//    old constant-key envelopes are refused by RbacInit / RbacLoadPersisted).
void TestConstantKeyGoneAndPerBootRandomKey()
{
    std::fprintf(stderr, "  case: constant key gone + per-boot random RAM key\n");
    g_host_seeded = true;
    ResetRbacClean();

    // Seed clean defaults and create an envelope encrypted under the retired
    // constant key, then inject it into a memory-backed default-key backend.
    RbacInit();
    RolePolicy p{};
    p.cap_mask = (1ULL << static_cast<u32>(duetos::core::kCapFsRead));
    for (u32 c = 0; c < duetos::core::kCapCount; ++c)
        p.grace_seconds[c] = RolePolicy::kUseDefault;
    const RoleId custom_id = RbacRegisterRole("constkeyrole", p);
    EXPECT_NE(custom_id, kRbacRoleInvalid);

    std::vector<u8> const_key_blob(4096, 0);
    u32 written = 0;
    RbacSnapshotParams sp{16, 1, 1};
    EXPECT_TRUE(RbacExportSnapshot("duetos-rbac-boot-seal-v2", sp, const_key_blob.data(), 4096, &written));
    const_key_blob.resize(written);

    // A backend with no custom seal_key (normal binary path) must refuse the
    // constant-key envelope on both RbacLoadPersisted() and RbacInit().
    struct MemStore
    {
        std::vector<u8> data;
    } mem{const_key_blob};
    RbacPersistenceBackend b{};
    b.read = [](const char*, u8* out, u32 cap, u32* out_len, void* ctx) -> bool
    {
        auto* m = static_cast<MemStore*>(ctx);
        if (m->data.empty() || m->data.size() > cap)
            return false;
        std::memcpy(out, m->data.data(), m->data.size());
        *out_len = static_cast<u32>(m->data.size());
        return true;
    };
    b.write = [](const char*, const u8* data, u32 len, void* ctx) -> bool
    {
        auto* m = static_cast<MemStore*>(ctx);
        m->data.assign(data, data + len);
        return true;
    };
    b.seal_key = nullptr;
    b.ctx = &mem;

    ResetRbacClean();
    RbacSetPersistenceBackend(&b);
    EXPECT_FALSE(RbacLoadPersisted());
    RbacInit();
    // Constant-key role must NOT have been loaded!
    EXPECT_EQ(RbacFindRole("constkeyrole"), kRbacRoleInvalid);

    // Same boot: adding a role persists under this boot's random key and
    // reloads on RbacLoadPersisted().
    const RoleId same_boot_id = RbacRegisterRole("samebootrole", p);
    EXPECT_NE(same_boot_id, kRbacRoleInvalid);
    EXPECT_TRUE(RbacLoadPersisted());
    EXPECT_NE(RbacFindRole("samebootrole"), kRbacRoleInvalid);

    // Simulated new boot with a new per-boot random key: old RAM-only blob
    // cannot be opened on the next boot.
    RbacResetBootKeyForTest();
    EXPECT_FALSE(RbacLoadPersisted());
    RbacInit();
    EXPECT_EQ(RbacFindRole("samebootrole"), kRbacRoleInvalid);

    // Unseeded entropy pool refuses to synthesize a boot RAM key (fail closed).
    ResetRbacClean();
    g_host_seeded = false;
    RbacInit();
    EXPECT_FALSE(RbacSavePersisted());
    g_host_seeded = true;
}

// 2. KDF separation & cross-install isolation: RBAC.DUE sealed by install A
//    cannot open on install B, and AUTH.DUE cannot be swapped into RBAC.DUE.
void TestCrossInstallIsolationAndKdfSeparation()
{
    std::fprintf(stderr, "  case: KDF label separation + cross-install isolation\n");
    g_host_seeded = true;
    ResetRbacClean();

    u8 irk[kIrkBytes];
    for (u32 i = 0; i < kIrkBytes; ++i)
        irk[i] = static_cast<u8>(0x30u + i);
    const SealBinding bind_a = Binding(0x11);
    const SealBinding bind_b = Binding(0x77);

    u8 k_meta[kKeyBytes], k_auth[kKeyBytes], k_rbac[kKeyBytes], k_rbac_b[kKeyBytes];
    SealDeriveKey(irk, bind_a.install_id, SealKeyPurpose::Meta, k_meta);
    SealDeriveKey(irk, bind_a.install_id, SealKeyPurpose::AuthStore, k_auth);
    SealDeriveKey(irk, bind_a.install_id, SealKeyPurpose::RbacStore, k_rbac);
    SealDeriveKey(irk, bind_b.install_id, SealKeyPurpose::RbacStore, k_rbac_b);
    EXPECT_NE(std::memcmp(k_meta, k_rbac, kKeyBytes), 0);
    EXPECT_NE(std::memcmp(k_auth, k_rbac, kKeyBytes), 0);
    EXPECT_NE(std::memcmp(k_rbac, k_rbac_b, kKeyBytes), 0);

    // Provision install A (TPM mode) and save a custom role to RBAC.DUE.
    Fake fake_a{};
    g_fake = &fake_a;
    g_rbac_ctr = RbacCounterFake{};
    SealUnlocked unlocked_a{};
    EXPECT_TRUE(SealKeyProvision(Platform(), SealMode::Tpm, nullptr, 0, bind_a, &unlocked_a) ==
                SealProvisionResult::Provisioned);

    RbacInit();
    SealRbacStoreState state_a{};
    SealScratch scratch{};
    RbacBridgeCtx ctx_a{&unlocked_a, &state_a, &scratch, false, {}, 0};
    EXPECT_TRUE(RbacAttachSealedStore(MakeBridge(&ctx_a)) == RbacSealedAttach::Migrated);

    RolePolicy p{};
    p.cap_mask = (1ULL << static_cast<u32>(duetos::core::kCapDebug));
    for (u32 c = 0; c < duetos::core::kCapCount; ++c)
        p.grace_seconds[c] = RolePolicy::kUseDefault;
    EXPECT_NE(RbacRegisterRole("install_a_role", p), kRbacRoleInvalid);
    EXPECT_TRUE(fake_a.files.count(kRbacStorePath) == 1);
    const Bytes rbac_file_from_a = fake_a.files[kRbacStorePath];

    // Provision install B (different IRK + install_id) and copy install A's
    // RBAC.DUE onto install B's disk. Install B MUST refuse it (Blocked, RAM-only).
    Fake fake_b{};
    fake_b.rng = 0x99887766ULL;
    g_fake = &fake_b;
    g_rbac_ctr = RbacCounterFake{};
    SealUnlocked unlocked_b{};
    EXPECT_TRUE(SealKeyProvision(Platform(), SealMode::Tpm, nullptr, 0, bind_b, &unlocked_b) ==
                SealProvisionResult::Provisioned);
    fake_b.files[kRbacStorePath] = rbac_file_from_a;

    ResetRbacClean();
    RbacInit();
    SealRbacStoreState state_b{};
    RbacBridgeCtx ctx_b{&unlocked_b, &state_b, &scratch, false, {}, 0};
    EXPECT_TRUE(RbacAttachSealedStore(MakeBridge(&ctx_b)) == RbacSealedAttach::Blocked);
    EXPECT_TRUE(RbacPersistenceBlocked());
    EXPECT_EQ(RbacFindRole("install_a_role"), kRbacRoleInvalid);
    // File kept untouched and saves refused while blocked.
    EXPECT_FALSE(RbacSavePersisted());
    EXPECT_TRUE(fake_b.files[kRbacStorePath] == rbac_file_from_a);

    // AUTH.DUE from the SAME install copied onto RBAC.DUE MUST also be refused
    // (different KDF label + different magic).
    g_fake = &fake_a;
    u8 auth_plain[16] = {'A', 'U', 'T', 'H', 'P', 'A', 'Y', 'L', 'O', 'A', 'D', '!', 0, 0, 0, 0};
    u32 auth_len = 0;
    EXPECT_TRUE(SealStoreLoad(Platform(), &unlocked_a, &scratch, auth_plain, sizeof(auth_plain), &auth_len) ==
                SealStoreLoadResult::NoStore);
    EXPECT_TRUE(SealStoreSave(Platform(), &unlocked_a, &scratch, auth_plain, sizeof(auth_plain)) ==
                SealStoreSaveResult::Saved);
    u8 decoded[64] = {};
    u64 ep = 0;
    u32 dlen = 0;
    EXPECT_FALSE(SealRbacStoreDecode(unlocked_a.k_rbac, fake_a.files[kStorePath].data(),
                                     static_cast<u32>(fake_a.files[kStorePath].size()), &ep, decoded, sizeof(decoded),
                                     &dlen));
    SealUnlockedWipe(&unlocked_a);
    SealUnlockedWipe(&unlocked_b);
}

// 3. Rollback protection (replay, deletion, torn-save recovery, AUTH/RBAC
//    counter independence).
void TestRollbackRefusedAndTornSaveRecovery()
{
    std::fprintf(stderr, "  case: rollback refused + deletion detected + torn save recovery\n");
    g_host_seeded = true;
    ResetRbacClean();

    Fake fake{};
    g_fake = &fake;
    g_rbac_ctr = RbacCounterFake{};
    const SealBinding bind = Binding(0x22);
    SealUnlocked unlocked{};
    EXPECT_TRUE(SealKeyProvision(Platform(), SealMode::Tpm, nullptr, 0, bind, &unlocked) ==
                SealProvisionResult::Provisioned);

    RbacInit();
    SealRbacStoreState state{};
    SealScratch scratch{};
    RbacBridgeCtx ctx{&unlocked, &state, &scratch, false, {}, 0};
    EXPECT_TRUE(RbacAttachSealedStore(MakeBridge(&ctx)) == RbacSealedAttach::Migrated);
    EXPECT_TRUE(g_rbac_ctr.defined);
    const u64 epoch1 = g_rbac_ctr.value;
    const Bytes rbac_v1 = fake.files[kRbacStorePath];

    // Save v2 by adding a role.
    RolePolicy p{};
    p.cap_mask = (1ULL << static_cast<u32>(duetos::core::kCapNet));
    for (u32 c = 0; c < duetos::core::kCapCount; ++c)
        p.grace_seconds[c] = RolePolicy::kUseDefault;
    EXPECT_NE(RbacRegisterRole("v2_role", p), kRbacRoleInvalid);
    EXPECT_EQ(g_rbac_ctr.value, epoch1 + 1);
    const Bytes rbac_v2 = fake.files[kRbacStorePath];

    // Independent AUTH.DUE saves advance fake.counter without breaking RBAC.DUE.
    u8 auth_dummy[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    u32 alen = 0;
    EXPECT_TRUE(SealStoreLoad(Platform(), &unlocked, &scratch, auth_dummy, sizeof(auth_dummy), &alen) ==
                SealStoreLoadResult::NoStore);
    EXPECT_TRUE(SealStoreSave(Platform(), &unlocked, &scratch, auth_dummy, sizeof(auth_dummy)) ==
                SealStoreSaveResult::Saved);
    EXPECT_TRUE(SealStoreSave(Platform(), &unlocked, &scratch, auth_dummy, sizeof(auth_dummy)) ==
                SealStoreSaveResult::Saved);

    // Reboot with current RBAC v2 -> Restored cleanly despite AUTH counter moves.
    ResetRbacClean();
    RbacInit();
    state = SealRbacStoreState{};
    EXPECT_TRUE(RbacAttachSealedStore(MakeBridge(&ctx)) == RbacSealedAttach::Restored);
    EXPECT_NE(RbacFindRole("v2_role"), kRbacRoleInvalid);

    // Replay attack: copy v1 back over RBAC.DUE -> MUST be refused (Blocked).
    fake.files[kRbacStorePath] = rbac_v1;
    ResetRbacClean();
    RbacInit();
    state = SealRbacStoreState{};
    EXPECT_TRUE(RbacAttachSealedStore(MakeBridge(&ctx)) == RbacSealedAttach::Blocked);
    EXPECT_TRUE(RbacPersistenceBlocked());
    EXPECT_FALSE(RbacSavePersisted());
    EXPECT_TRUE(fake.files[kRbacStorePath] == rbac_v1); // kept untouched

    // Deletion attack: delete RBAC.DUE while TPM RBAC counter is defined ->
    // MUST be refused (RolledBack -> Blocked), never treated as fresh NoStore.
    fake.files.erase(kRbacStorePath);
    ResetRbacClean();
    RbacInit();
    state = SealRbacStoreState{};
    EXPECT_TRUE(RbacAttachSealedStore(MakeBridge(&ctx)) == RbacSealedAttach::Blocked);
    EXPECT_TRUE(RbacPersistenceBlocked());

    // Torn save: restore v2, then crash right after NV_Increment before rename.
    fake.files[kRbacStorePath] = rbac_v2;
    ResetRbacClean();
    RbacInit();
    state = SealRbacStoreState{};
    EXPECT_TRUE(RbacAttachSealedStore(MakeBridge(&ctx)) == RbacSealedAttach::Restored);
    fake.fail_rename = 1;
    EXPECT_NE(RbacRegisterRole("v3_torn_role", p), kRbacRoleInvalid);
    // Save failed at rename after counter increment -> RBAC.DUE.tmp holds epoch3.
    EXPECT_TRUE(fake.files.count(kRbacStoreStaging) == 1);
    EXPECT_FALSE(RbacSavePersisted()); // further saves refused this boot

    // Next boot commits RBAC.DUE.tmp -> restores v3_torn_role cleanly!
    ResetRbacClean();
    RbacInit();
    state = SealRbacStoreState{};
    EXPECT_TRUE(RbacAttachSealedStore(MakeBridge(&ctx)) == RbacSealedAttach::Restored);
    EXPECT_NE(RbacFindRole("v3_torn_role"), kRbacRoleInvalid);
    EXPECT_TRUE(fake.files.count(kRbacStoreStaging) == 0);

    SealUnlockedWipe(&unlocked);
}

// 4. No-TPM passphrase path + unseal failure stays RAM-only without constant-key
//    fallback.
void TestPassphraseModeAndUnsealFailureRamOnly()
{
    std::fprintf(stderr, "  case: passphrase mode (no TPM) + unseal failure stays RAM-only\n");
    g_host_seeded = true;
    ResetRbacClean();

    Fake fake{};
    fake.tpm_present = false;
    g_fake = &fake;
    g_rbac_ctr = RbacCounterFake{};
    const SealBinding bind = Binding(0x33);
    const char* pass = "correct-horse-battery";
    SealUnlocked unlocked{};
    EXPECT_TRUE(SealKeyProvision(Platform(), SealMode::Passphrase, pass, static_cast<u32>(std::strlen(pass)), bind,
                                 &unlocked) == SealProvisionResult::Provisioned);
    EXPECT_FALSE(unlocked.meta.counter_bound);

    RbacInit();
    SealRbacStoreState state{};
    SealScratch scratch{};
    RbacBridgeCtx ctx{&unlocked, &state, &scratch, false, {}, 0};
    EXPECT_TRUE(RbacAttachSealedStore(MakeBridge(&ctx)) == RbacSealedAttach::Migrated);

    RolePolicy p{};
    p.cap_mask = (1ULL << static_cast<u32>(duetos::core::kCapFsWrite));
    for (u32 c = 0; c < duetos::core::kCapCount; ++c)
        p.grace_seconds[c] = RolePolicy::kUseDefault;
    EXPECT_NE(RbacRegisterRole("pass_role", p), kRbacRoleInvalid);
    const Bytes saved_file = fake.files[kRbacStorePath];

    // Wrong passphrase -> unlock fails -> RbacSealedStoreUnavailable -> RAM-only.
    SealUnlocked bad{};
    u32 attempts = 0;
    const char* wrong = "wrong-passphrase-123";
    auto bad_prompt = [](void* pctx, u32 attempt, char* out, u32 cap, u32* out_len) -> bool
    {
        if (attempt > 1)
            return false;
        const char* s = static_cast<const char*>(pctx);
        const u32 n = static_cast<u32>(std::strlen(s));
        if (n + 1 > cap)
            return false;
        std::memcpy(out, s, n + 1);
        *out_len = n;
        return true;
    };
    EXPECT_TRUE(SealKeyUnlock(Platform(), bind, bad_prompt, const_cast<char*>(wrong), &bad, &attempts) ==
                SealUnlockResult::WrongPassphrase);
    ResetRbacClean();
    RbacInit();
    RbacSealedStoreUnavailable();
    EXPECT_TRUE(RbacPersistenceBlocked());
    EXPECT_FALSE(RbacSavePersisted());
    EXPECT_FALSE(RbacLoadPersisted());
    EXPECT_EQ(RbacFindRole("pass_role"), kRbacRoleInvalid);
    EXPECT_TRUE(fake.files[kRbacStorePath] == saved_file);

    // Right passphrase -> unlocks and restores pass_role.
    SealUnlocked good{};
    EXPECT_TRUE(SealKeyUnlock(Platform(), bind, bad_prompt, const_cast<char*>(pass), &good, &attempts) ==
                SealUnlockResult::Unlocked);
    ResetRbacClean();
    RbacInit();
    state = SealRbacStoreState{};
    RbacBridgeCtx ctx2{&good, &state, &scratch, false, {}, 0};
    EXPECT_TRUE(RbacAttachSealedStore(MakeBridge(&ctx2)) == RbacSealedAttach::Restored);
    EXPECT_NE(RbacFindRole("pass_role"), kRbacRoleInvalid);

    SealUnlockedWipe(&unlocked);
    SealUnlockedWipe(&bad);
    SealUnlockedWipe(&good);
}

// 5. One-time migration of an existing constant-key rbac.duet: migrates once,
//    removes the legacy file, and never runs again on later boots (nor if a
//    rogue legacy file reappears after RBAC.DUE exists or is deleted).
void TestLegacyConstantKeyMigrationRunsOnce()
{
    std::fprintf(stderr, "  case: legacy constant-key rbac.duet migrates once and is removed\n");
    g_host_seeded = true;
    ResetRbacClean();

    // Build a genuine legacy constant-key rbac.duet with a custom role + member.
    RbacInit();
    RolePolicy p{};
    p.cap_mask = (1ULL << static_cast<u32>(duetos::core::kCapDebug));
    for (u32 c = 0; c < duetos::core::kCapCount; ++c)
        p.grace_seconds[c] = RolePolicy::kUseDefault;
    const RoleId legacy_rid = RbacRegisterRole("legacy_op", p);
    EXPECT_NE(legacy_rid, kRbacRoleInvalid);
    EXPECT_TRUE(RbacAddMembership("alice", legacy_rid));

    std::vector<u8> legacy_blob(4096, 0);
    u32 written = 0;
    RbacSnapshotParams sp{16, 1, 1};
    EXPECT_TRUE(RbacExportSnapshot("duetos-rbac-boot-seal-v2", sp, legacy_blob.data(), 4096, &written));
    legacy_blob.resize(written);

    // Also craft a rogue legacy blob for later replay checks.
    const RoleId rogue_rid = RbacRegisterRole("rogue_role", p);
    EXPECT_NE(rogue_rid, kRbacRoleInvalid);
    std::vector<u8> rogue_blob(4096, 0);
    u32 rogue_written = 0;
    EXPECT_TRUE(RbacExportSnapshot("duetos-rbac-boot-seal-v2", sp, rogue_blob.data(), 4096, &rogue_written));
    rogue_blob.resize(rogue_written);

    // Boot 1 on fresh install: RBAC.DUE absent, legacy rbac.duet present.
    Fake fake{};
    g_fake = &fake;
    g_rbac_ctr = RbacCounterFake{};
    const SealBinding bind = Binding(0x55);
    SealUnlocked unlocked{};
    EXPECT_TRUE(SealKeyProvision(Platform(), SealMode::Tpm, nullptr, 0, bind, &unlocked) ==
                SealProvisionResult::Provisioned);

    ResetRbacClean();
    RbacInit();
    EXPECT_EQ(RbacFindRole("legacy_op"), kRbacRoleInvalid); // NOT loaded by RbacInit!

    SealRbacStoreState state{};
    SealScratch scratch{};
    RbacBridgeCtx ctx{&unlocked, &state, &scratch, true, legacy_blob, 0};
    EXPECT_TRUE(RbacAttachSealedStore(MakeBridge(&ctx)) == RbacSealedAttach::Migrated);
    EXPECT_TRUE(RbacLegacyMigrationRan());
    EXPECT_EQ(ctx.remove_legacy_calls, 1u);
    EXPECT_FALSE(ctx.legacy_present); // legacy file removed!
    EXPECT_TRUE(fake.files.count(kRbacStorePath) == 1);
    const RoleId migrated_rid = RbacFindRole("legacy_op");
    EXPECT_NE(migrated_rid, kRbacRoleInvalid);
    EXPECT_TRUE(RbacIsMember("alice", migrated_rid));

    // Boot 2: even if an attacker plants a rogue constant-key rbac.duet back on
    // disk beside RBAC.DUE, RBAC.DUE wins and migration does NOT run.
    ctx.legacy_present = true;
    ctx.legacy_bytes = rogue_blob;
    ctx.remove_legacy_calls = 0;
    ResetRbacClean();
    RbacInit();
    state = SealRbacStoreState{};
    EXPECT_TRUE(RbacAttachSealedStore(MakeBridge(&ctx)) == RbacSealedAttach::Restored);
    EXPECT_FALSE(RbacLegacyMigrationRan());
    EXPECT_EQ(ctx.remove_legacy_calls, 0u);
    EXPECT_NE(RbacFindRole("legacy_op"), kRbacRoleInvalid);
    EXPECT_EQ(RbacFindRole("rogue_role"), kRbacRoleInvalid);

    // Boot 3: attacker deletes RBAC.DUE and plants rogue constant-key rbac.duet.
    // TPM RBAC counter is already defined -> RolledBack (Blocked), rogue ignored!
    fake.files.erase(kRbacStorePath);
    ResetRbacClean();
    RbacInit();
    state = SealRbacStoreState{};
    EXPECT_TRUE(RbacAttachSealedStore(MakeBridge(&ctx)) == RbacSealedAttach::Blocked);
    EXPECT_FALSE(RbacLegacyMigrationRan());
    EXPECT_EQ(RbacFindRole("rogue_role"), kRbacRoleInvalid);

    SealUnlockedWipe(&unlocked);
}

} // namespace

int main()
{
    TestConstantKeyGoneAndPerBootRandomKey();
    TestCrossInstallIsolationAndKdfSeparation();
    TestRollbackRefusedAndTornSaveRecovery();
    TestPassphraseModeAndUnsealFailureRamOnly();
    TestLegacyConstantKeyMigrationRunsOnce();
    return finish_main("rbac_sealed_w4");
}
