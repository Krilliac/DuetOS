// test_rbac_sealed_w4.cpp - hosted tests for W4-2 / W4-2b:
//   - /RBAC.DUE sealed under K_rbac = HKDF(IRK, "duetos/seal/v1/rbac")
//   - Separate TPM NV rollback counter whose base is persisted in authenticated
//     SEALKEY.DAT metadata (kFlagRbacCounterBound)
//   - Shared parameterised load/save semantics with AUTH.DUE (ensure + staging
//     write failure + reboot -> NOT Blocked; reprovision + failed first save +
//     reboot -> NOT Blocked; deleting a committed RBAC.DUE -> RolledBack/Blocked)
//   - No legacy constant-key migration (planted /RBAC.DUET encrypted under the
//     old public key is NEVER imported on first boot, unbound store, or after
//     reprovision)
//   - Deferred re-seal after NoEntropy MigrationFailed succeeds once entropy
//     arrives (g_persist_blocked stays clear)
//   - Per-boot CSPRNG RAM key wiped on RbacAttachSealedStore and
//     RbacSealedStoreUnavailable; unseeded RAM-only fails closed
//   - Cross-install and AUTH<->RBAC cross-store swaps fail closed

#include "crypto_host_shims.h"
#include "host_test_helper.h"

#include "log/klog.h"
#include "mm/kheap.h"
#include "seal_fake_s4.h"
#include "security/persistence.h"
#include "security/rbac.h"
#include "security/seal_key.h"
#include "sync/spinlock.h"
#include "util/random.h"

#include <cstdio>
#include <cstdlib>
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
bool g_fail_rbac_staging_write = false;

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

bool RbacFakeWrite(void* ctx, const char* path, const u8* data, u32 len)
{
    if (g_fail_rbac_staging_write && std::strcmp(path, kRbacStoreStaging) == 0)
    {
        g_fail_rbac_staging_write = false;
        return false;
    }
    return FakeWrite(ctx, path, data, len);
}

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

SealPlatform MakeMainFakePlatform()
{
    SealPlatform p = Platform();
    p.write_file = RbacFakeWrite;
    p.rbac_counter_ensure = RbacFakeEnsure;
    p.rbac_counter_read = RbacFakeRead;
    return p;
}

SealPlatform MakeRbacFakePlatform()
{
    SealPlatform p = MakeMainFakePlatform();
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

RbacSealedStore MakeBridge(RbacBridgeCtx* ctx)
{
    RbacSealedStore s{};
    s.load = BridgeLoad;
    s.save = BridgeSave;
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

// Build an attacker-planted /RBAC.DUET envelope sealed under the old public
// constant key ("duetos-rbac-boot-seal-v2") containing a rogue admin role.
std::vector<u8> MakePlantedOldKeyEnvelope()
{
    ResetRbacClean();
    g_host_seeded = true;
    RbacInit();
    RolePolicy rogue{};
    rogue.cap_mask =
        (1ULL << static_cast<u32>(duetos::core::kCapFsWrite)) | (1ULL << static_cast<u32>(duetos::core::kCapNetAdmin));
    for (u32 c = 0; c < duetos::core::kCapCount; ++c)
        rogue.grace_seconds[c] = RolePolicy::kUseDefault;
    const RoleId rid = RbacRegisterRole("rogue_injected", rogue);
    EXPECT_NE(rid, kRbacRoleInvalid);
    EXPECT_TRUE(RbacAddMembership("guest", rid));

    RbacSnapshotParams params{16, 1, 1};
    std::vector<u8> out(4096, 0);
    u32 out_len = 0;
    EXPECT_TRUE(
        RbacExportSnapshot("duetos-rbac-boot-seal-v2", params, out.data(), static_cast<u32>(out.size()), &out_len));
    out.resize(out_len);
    return out;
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
// rbac.cpp asks auth for account existence; this fixture links no auth.cpp, so
// every non-empty name counts as a live account.
bool AuthAccountExists(const char* username)
{
    return username != nullptr && username[0] != '\0';
}
// ...and each such account keeps one identity for the whole test.
bool AuthAccountIdentity(const char* username, u64* out_id)
{
    if (!AuthAccountExists(username) || out_id == nullptr)
        return false;
    *out_id = 1;
    return true;
}
// No durable auth table in this fixture, so it is never blocked.
bool AuthAccountTableBlocked()
{
    return false;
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
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace
{

// 1. RAM-only mode (no system volume): per-boot CSPRNG random key, fails closed
//    when unseeded, key rotates across boots, and key is wiped when a sealed
//    store attaches or is marked unavailable.
void TestRamOnlyKeyRotationAndWipe()
{
    ResetRbacClean();
    g_host_seeded = false;
    RbacInit();
    EXPECT_FALSE(RbacSavePersisted());
    EXPECT_FALSE(RbacBootKeyReadyForTest());

    g_host_seeded = true;
    EXPECT_TRUE(RbacSavePersisted());
    EXPECT_TRUE(RbacBootKeyReadyForTest());

    // Rotating the per-boot key invalidates the previous boot's RAM blob.
    RbacResetBootKeyForTest();
    EXPECT_FALSE(RbacBootKeyReadyForTest());
    EXPECT_FALSE(RbacLoadPersisted());

    // Re-save under the new boot key, then mark Unavailable -> key wiped.
    EXPECT_TRUE(RbacSavePersisted());
    EXPECT_TRUE(RbacBootKeyReadyForTest());
    RbacSealedStoreUnavailable();
    EXPECT_FALSE(RbacBootKeyReadyForTest());
    EXPECT_TRUE(RbacPersistenceBlocked());
    EXPECT_FALSE(RbacSavePersisted());
    EXPECT_FALSE(RbacLoadPersisted());
}

// 2. Planted /RBAC.DUET encrypted under the old public constant key is NEVER
//    imported — on first boot (counter-bound), on an unbound Passphrase store
//    after RBAC.DUE deletion, and after operator Reprovision.
void TestPlantedLegacyFileNeverImported()
{
    const std::vector<u8> planted = MakePlantedOldKeyEnvelope();

    // (a) Counter-bound first boot with planted /RBAC.DUET on disk.
    {
        Fake fake{};
        g_fake = &fake;
        g_rbac_ctr = RbacCounterFake{};
        g_fail_rbac_staging_write = false;
        fake.files["/RBAC.DUET"] = planted;

        SealUnlocked u{};
        EXPECT_EQ(SealKeyProvision(MakeMainFakePlatform(), SealMode::Tpm, nullptr, 0, Binding(1), &u),
                  SealProvisionResult::Provisioned);
        EXPECT_TRUE(u.meta.rbac_counter_bound);
        EXPECT_EQ(u.meta.rbac_counter_base, 100u);

        ResetRbacClean();
        RbacInit();
        EXPECT_TRUE(RbacBootKeyReadyForTest());

        SealRbacStoreState st{};
        SealScratch scratch{};
        RbacBridgeCtx ctx{&u, &st, &scratch};
        EXPECT_EQ(RbacAttachSealedStore(MakeBridge(&ctx)), RbacSealedAttach::Migrated);
        EXPECT_FALSE(RbacBootKeyReadyForTest()); // wiped on attach
        EXPECT_EQ(RbacFindRole("rogue_injected"), kRbacRoleInvalid);
        EXPECT_FALSE(RbacPersistenceBlocked());
    }

    // (b) Unbound (Passphrase) store with RBAC.DUE deleted and planted /RBAC.DUET.
    {
        Fake fake{};
        g_fake = &fake;
        fake.tpm_present = false;
        g_rbac_ctr = RbacCounterFake{};
        fake.files["/RBAC.DUET"] = planted;

        SealUnlocked u{};
        const char* pw = "test-passphrase-1234";
        EXPECT_EQ(SealKeyProvision(MakeMainFakePlatform(), SealMode::Passphrase, pw, static_cast<u32>(std::strlen(pw)),
                                   Binding(2), &u),
                  SealProvisionResult::Provisioned);
        EXPECT_FALSE(u.meta.rbac_counter_bound);

        ResetRbacClean();
        RbacInit();
        SealRbacStoreState st{};
        SealScratch scratch{};
        RbacBridgeCtx ctx{&u, &st, &scratch};
        EXPECT_EQ(RbacAttachSealedStore(MakeBridge(&ctx)), RbacSealedAttach::Migrated);
        EXPECT_EQ(RbacFindRole("rogue_injected"), kRbacRoleInvalid);

        // Delete RBAC.DUE on unbound store and reboot -> NoStore again, STILL never imports /RBAC.DUET.
        fake.files.erase(kRbacStorePath);
        ResetRbacClean();
        RbacInit();
        st = SealRbacStoreState{};
        EXPECT_EQ(RbacAttachSealedStore(MakeBridge(&ctx)), RbacSealedAttach::Migrated);
        EXPECT_EQ(RbacFindRole("rogue_injected"), kRbacRoleInvalid);
    }

    // (c) Operator reprovision with planted /RBAC.DUET left on disk.
    {
        Fake fake{};
        g_fake = &fake;
        g_rbac_ctr = RbacCounterFake{};
        SealUnlocked u{};
        EXPECT_EQ(SealKeyProvision(MakeMainFakePlatform(), SealMode::Tpm, nullptr, 0, Binding(3), &u),
                  SealProvisionResult::Provisioned);
        ResetRbacClean();
        RbacInit();
        SealRbacStoreState st{};
        SealScratch scratch{};
        RbacBridgeCtx ctx{&u, &st, &scratch};
        EXPECT_EQ(RbacAttachSealedStore(MakeBridge(&ctx)), RbacSealedAttach::Migrated);

        // Reprovision: remove SEALKEY.DAT + AUTH.DUE + RBAC.DUE, leave /RBAC.DUET planted.
        fake.files.erase(kSealKeyPath);
        fake.files.erase(kRbacStorePath);
        fake.files["/RBAC.DUET"] = planted;
        SealUnlocked u2{};
        EXPECT_EQ(SealKeyProvision(MakeMainFakePlatform(), SealMode::Tpm, nullptr, 0, Binding(3), &u2, true),
                  SealProvisionResult::Provisioned);
        EXPECT_TRUE(u2.meta.rbac_counter_bound);
        EXPECT_EQ(u2.meta.rbac_counter_base, g_rbac_ctr.value);

        ResetRbacClean();
        RbacInit();
        st = SealRbacStoreState{};
        ctx.unlocked = &u2;
        EXPECT_EQ(RbacAttachSealedStore(MakeBridge(&ctx)), RbacSealedAttach::Migrated);
        EXPECT_EQ(RbacFindRole("rogue_injected"), kRbacRoleInvalid);
    }
}

// 3. Durable rbac_counter_base in SEALKEY.DAT:
//    (a) Provision (ensure) -> staging write failure on first save -> reboot ->
//        NOT Blocked (NoStore), subsequent save succeeds.
//    (b) Operator reprovision -> failed first save -> reboot -> NOT Blocked,
//        subsequent save succeeds.
//    (c) Deleting a committed RBAC.DUE -> reboot -> RolledBack -> Blocked.
void TestCounterBaseSurvivalAndDeletionDetection()
{
    Fake fake{};
    g_fake = &fake;
    g_rbac_ctr = RbacCounterFake{};
    g_fail_rbac_staging_write = false;

    // (a) Provision ensures RBAC counter at 100 and records rbac_counter_base=100 in SEALKEY.DAT.
    SealUnlocked u{};
    EXPECT_EQ(SealKeyProvision(MakeMainFakePlatform(), SealMode::Tpm, nullptr, 0, Binding(4), &u),
              SealProvisionResult::Provisioned);
    EXPECT_TRUE(u.meta.rbac_counter_bound);
    EXPECT_EQ(u.meta.rbac_counter_base, 100u);
    EXPECT_TRUE(g_rbac_ctr.defined);
    EXPECT_EQ(g_rbac_ctr.value, 100u);

    // First save fails on staging write (/RBAC.DUE.tmp) before counter increment.
    ResetRbacClean();
    RbacInit();
    g_fail_rbac_staging_write = true;
    SealRbacStoreState st{};
    SealScratch scratch{};
    RbacBridgeCtx ctx{&u, &st, &scratch};
    EXPECT_EQ(RbacAttachSealedStore(MakeBridge(&ctx)), RbacSealedAttach::MigrationFailed);
    EXPECT_EQ(g_rbac_ctr.value, 100u); // counter untouched!

    // Reboot: unlock SEALKEY.DAT fresh, attach RBAC -> MUST NOT be Blocked!
    SealUnlocked u_boot2{};
    u32 attempts = 0;
    EXPECT_EQ(SealKeyUnlock(MakeMainFakePlatform(), Binding(4), nullptr, nullptr, &u_boot2, &attempts),
              SealUnlockResult::Unlocked);
    EXPECT_TRUE(u_boot2.meta.rbac_counter_bound);
    EXPECT_EQ(u_boot2.meta.rbac_counter_base, 100u);

    ResetRbacClean();
    RbacInit();
    st = SealRbacStoreState{};
    ctx.unlocked = &u_boot2;
    EXPECT_EQ(RbacAttachSealedStore(MakeBridge(&ctx)), RbacSealedAttach::Migrated);
    EXPECT_FALSE(RbacPersistenceBlocked());
    EXPECT_EQ(g_rbac_ctr.value, 101u); // committed!

    // (c) Delete the committed RBAC.DUE -> reboot -> RolledBack -> Blocked!
    fake.files.erase(kRbacStorePath);
    ResetRbacClean();
    RbacInit();
    st = SealRbacStoreState{};
    EXPECT_EQ(RbacAttachSealedStore(MakeBridge(&ctx)), RbacSealedAttach::Blocked);
    EXPECT_TRUE(RbacPersistenceBlocked());
    EXPECT_FALSE(RbacSavePersisted());

    // (b) Operator reprovision -> records new rbac_counter_base=101 in SEALKEY.DAT ->
    //     fail first save -> reboot -> MUST NOT be Blocked, next save succeeds!
    fake.files.erase(kSealKeyPath);
    fake.files.erase(kRbacStorePath);
    fake.files.erase(kRbacStoreStaging);
    SealUnlocked u_reprov{};
    EXPECT_EQ(SealKeyProvision(MakeMainFakePlatform(), SealMode::Tpm, nullptr, 0, Binding(4), &u_reprov, true),
              SealProvisionResult::Provisioned);
    EXPECT_TRUE(u_reprov.meta.rbac_counter_bound);
    EXPECT_EQ(u_reprov.meta.rbac_counter_base, 101u);

    ResetRbacClean();
    RbacInit();
    g_fail_rbac_staging_write = true;
    st = SealRbacStoreState{};
    ctx.unlocked = &u_reprov;
    EXPECT_EQ(RbacAttachSealedStore(MakeBridge(&ctx)), RbacSealedAttach::MigrationFailed);
    EXPECT_EQ(g_rbac_ctr.value, 101u);

    // Reboot after failed reprovision first save.
    SealUnlocked u_reprov_boot2{};
    EXPECT_EQ(SealKeyUnlock(MakeMainFakePlatform(), Binding(4), nullptr, nullptr, &u_reprov_boot2, &attempts),
              SealUnlockResult::Unlocked);
    EXPECT_EQ(u_reprov_boot2.meta.rbac_counter_base, 101u);
    ResetRbacClean();
    RbacInit();
    st = SealRbacStoreState{};
    ctx.unlocked = &u_reprov_boot2;
    EXPECT_EQ(RbacAttachSealedStore(MakeBridge(&ctx)), RbacSealedAttach::Migrated);
    EXPECT_FALSE(RbacPersistenceBlocked());
    EXPECT_EQ(g_rbac_ctr.value, 102u);
}

// 4. Deferred re-seal after NoEntropy MigrationFailed: g_persist_blocked stays
//    clear so boot_bringup's deferred RbacSyncPersisted() succeeds once entropy
//    arrives.
void TestNoEntropyDeferredResealSucceeds()
{
    Fake fake{};
    g_fake = &fake;
    g_rbac_ctr = RbacCounterFake{};
    g_host_seeded = true;

    SealUnlocked u{};
    EXPECT_EQ(SealKeyProvision(MakeMainFakePlatform(), SealMode::Tpm, nullptr, 0, Binding(5), &u),
              SealProvisionResult::Provisioned);

    ResetRbacClean();
    RbacInit();
    // Simulate entropy pool unseeded at the moment RBAC.DUE's first save draws its nonce.
    fake.random_draws_left = 0;
    SealRbacStoreState st{};
    SealScratch scratch{};
    RbacBridgeCtx ctx{&u, &st, &scratch};
    EXPECT_EQ(RbacAttachSealedStore(MakeBridge(&ctx)), RbacSealedAttach::MigrationFailed);
    EXPECT_FALSE(RbacPersistenceBlocked()); // NOT permanently blocked!
    EXPECT_EQ(fake.files.count(kRbacStorePath), 0u);

    // Entropy arrives (e.g. virtio-rng / TPM RNG): deferred RbacSyncPersisted() commits RBAC.DUE.
    fake.random_draws_left = -1;
    EXPECT_TRUE(RbacSyncPersisted());
    EXPECT_EQ(fake.files.count(kRbacStorePath), 1u);

    // Reboot verifies the deferred commit restores cleanly.
    ResetRbacClean();
    RbacInit();
    st = SealRbacStoreState{};
    EXPECT_EQ(RbacAttachSealedStore(MakeBridge(&ctx)), RbacSealedAttach::Restored);
    EXPECT_FALSE(RbacPersistenceBlocked());
}

// 5. Cross-install isolation, AUTH<->RBAC cross-store swap, and tamper rejection.
void TestCrossInstallSwapAndTamper()
{
    Fake fake_a{};
    g_fake = &fake_a;
    g_rbac_ctr = RbacCounterFake{};
    g_host_seeded = true;

    SealUnlocked ua{};
    EXPECT_EQ(SealKeyProvision(MakeMainFakePlatform(), SealMode::Tpm, nullptr, 0, Binding(6), &ua),
              SealProvisionResult::Provisioned);

    ResetRbacClean();
    RbacInit();
    RolePolicy p{};
    p.cap_mask = 1ULL << static_cast<u32>(duetos::core::kCapFsRead);
    for (u32 c = 0; c < duetos::core::kCapCount; ++c)
        p.grace_seconds[c] = RolePolicy::kUseDefault;
    const RoleId custom = RbacRegisterRole("ops_team", p);
    EXPECT_NE(custom, kRbacRoleInvalid);

    SealRbacStoreState st_a{};
    SealScratch scratch{};
    RbacBridgeCtx ctx_a{&ua, &st_a, &scratch};
    EXPECT_EQ(RbacAttachSealedStore(MakeBridge(&ctx_a)), RbacSealedAttach::Migrated);
    const Bytes rbac_bytes_a = fake_a.files[kRbacStorePath];
    EXPECT_FALSE(rbac_bytes_a.empty());

    // (a) Install B cannot open Install A's RBAC.DUE.
    Fake fake_b{};
    g_fake = &fake_b;
    g_rbac_ctr = RbacCounterFake{};
    SealUnlocked ub{};
    EXPECT_EQ(SealKeyProvision(MakeMainFakePlatform(), SealMode::Tpm, nullptr, 0, Binding(7), &ub),
              SealProvisionResult::Provisioned);
    fake_b.files[kRbacStorePath] = rbac_bytes_a;
    ResetRbacClean();
    RbacInit();
    SealRbacStoreState st_b{};
    RbacBridgeCtx ctx_b{&ub, &st_b, &scratch};
    EXPECT_EQ(RbacAttachSealedStore(MakeBridge(&ctx_b)), RbacSealedAttach::Blocked);
    EXPECT_TRUE(RbacPersistenceBlocked());
    EXPECT_EQ(RbacFindRole("ops_team"), kRbacRoleInvalid);

    // (b) AUTH.DUE copied over RBAC.DUE fails on both key (K_auth != K_rbac) and magic.
    g_fake = &fake_a;
    u8 auth_plain[16] = {1, 2, 3, 4};
    u8 auth_file[256] = {};
    u32 auth_len = 0;
    u8 nonce[12] = {7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7};
    EXPECT_TRUE(SealStoreEncode(ua.k_auth, 101u, nonce, auth_plain, sizeof(auth_plain), auth_file, sizeof(auth_file),
                                &auth_len));
    u64 decoded_epoch = 0;
    u8 out_plain[64] = {};
    u32 out_len = 0;
    EXPECT_FALSE(
        SealRbacStoreDecode(ua.k_rbac, auth_file, auth_len, &decoded_epoch, out_plain, sizeof(out_plain), &out_len));
    // Even under the SAME key, magic DUETAUTH != DUETRBAC fails!
    EXPECT_FALSE(
        SealRbacStoreDecode(ua.k_auth, auth_file, auth_len, &decoded_epoch, out_plain, sizeof(out_plain), &out_len));

    // (c) Bit-flipped RBAC.DUE is rejected (Unreadable -> Blocked) and kept on disk.
    Bytes tampered = rbac_bytes_a;
    tampered.back() ^= 0xFFu;
    fake_a.files[kRbacStorePath] = tampered;
    g_rbac_ctr.defined = true;
    g_rbac_ctr.value = 101u;
    ResetRbacClean();
    RbacInit();
    st_a = SealRbacStoreState{};
    EXPECT_EQ(RbacAttachSealedStore(MakeBridge(&ctx_a)), RbacSealedAttach::Blocked);
    EXPECT_TRUE(RbacPersistenceBlocked());
    EXPECT_EQ(fake_a.files[kRbacStorePath], tampered); // file kept untouched!

    // (d) Restoring valid RBAC.DUE restores custom role across reboot.
    fake_a.files[kRbacStorePath] = rbac_bytes_a;
    ResetRbacClean();
    RbacInit();
    st_a = SealRbacStoreState{};
    EXPECT_EQ(RbacAttachSealedStore(MakeBridge(&ctx_a)), RbacSealedAttach::Restored);
    EXPECT_NE(RbacFindRole("ops_team"), kRbacRoleInvalid);

    // (e) Replay of an older epoch after another save is rejected (RolledBack).
    EXPECT_TRUE(RbacAddMembership("guest", RbacFindRole("ops_team")));
    EXPECT_EQ(g_rbac_ctr.value, 102u);
    fake_a.files[kRbacStorePath] = rbac_bytes_a; // replay epoch 101 while counter is 102
    ResetRbacClean();
    RbacInit();
    st_a = SealRbacStoreState{};
    EXPECT_EQ(RbacAttachSealedStore(MakeBridge(&ctx_a)), RbacSealedAttach::Blocked);
    EXPECT_TRUE(RbacPersistenceBlocked());
}

// 6. W4-2c probes promoted to unit tests:
//    - old-format SEALKEY.DAT (flags=1, no RBAC counter flag) unlocks with AUTH
//      intact and saves RBAC.DUE unbound without defining the RBAC counter;
//    - missing RBAC flag when RBAC NV counter exists returns Downgraded;
//    - tampered rbac_counter_base (bytes 64..72) returns Tampered;
//    - torn RBAC saves around NV increment (staging fail, increment fail with
//      leftover .tmp, increment landed without rename) all recover cleanly;
//    - old-key blob placed in the RAM-only backend is NOT loadable when unseeded.
void TestW42cProbesAndTornSaves()
{
    // (a) Old-format SEALKEY.DAT (no rbac_counter_ensure at provision) unlocks
    //     with AUTH intact and RBAC unbound.
    {
        Fake fake{};
        g_fake = &fake;
        g_rbac_ctr = RbacCounterFake{};
        g_host_seeded = true;

        SealPlatform old_p = Platform(); // rbac_counter_ensure == nullptr
        SealUnlocked old_u{};
        EXPECT_EQ(SealKeyProvision(old_p, SealMode::Tpm, nullptr, 0, Binding(20), &old_u),
                  SealProvisionResult::Provisioned);
        EXPECT_TRUE(old_u.meta.counter_bound);
        EXPECT_FALSE(old_u.meta.rbac_counter_bound);
        EXPECT_FALSE(g_rbac_ctr.defined);

        SealUnlocked unlocked{};
        u32 attempts = 0;
        EXPECT_EQ(SealKeyUnlock(MakeMainFakePlatform(), Binding(20), nullptr, nullptr, &unlocked, &attempts),
                  SealUnlockResult::Unlocked);
        EXPECT_TRUE(unlocked.meta.counter_bound);
        EXPECT_FALSE(unlocked.meta.rbac_counter_bound);

        // RBAC saves and restores unbound without touching the TPM RBAC counter.
        ResetRbacClean();
        RbacInit();
        SealRbacStoreState st{};
        SealScratch scratch{};
        RbacBridgeCtx ctx{&unlocked, &st, &scratch};
        EXPECT_EQ(RbacAttachSealedStore(MakeBridge(&ctx)), RbacSealedAttach::Migrated);
        EXPECT_FALSE(g_rbac_ctr.defined);
        EXPECT_TRUE(fake.files.count(kRbacStorePath) == 1u);

        // (b) If the RBAC NV counter now exists on the TPM, unlocking that
        //     missing-flag SEALKEY.DAT returns Downgraded!
        g_rbac_ctr.defined = true;
        g_rbac_ctr.value = 100u;
        SealUnlocked downgraded_out{};
        EXPECT_EQ(SealKeyUnlock(MakeMainFakePlatform(), Binding(20), nullptr, nullptr, &downgraded_out, &attempts),
                  SealUnlockResult::Downgraded);
    }

    // (c) Tampered rbac_counter_base (offset 64 in SEALKEY.DAT) returns Tampered.
    {
        Fake fake{};
        g_fake = &fake;
        g_rbac_ctr = RbacCounterFake{};
        g_host_seeded = true;
        SealUnlocked u{};
        EXPECT_EQ(SealKeyProvision(MakeMainFakePlatform(), SealMode::Tpm, nullptr, 0, Binding(21), &u),
                  SealProvisionResult::Provisioned);
        fake.files[kSealKeyPath][64] ^= 0x01u;
        SealUnlocked bad{};
        u32 attempts = 0;
        EXPECT_EQ(SealKeyUnlock(MakeMainFakePlatform(), Binding(21), nullptr, nullptr, &bad, &attempts),
                  SealUnlockResult::Tampered);
    }

    // (d) Torn RBAC saves around the NV increment:
    //     (i) increment fails before bumping (inc_mode=1) leaving .tmp -> reboot -> Migrated (drops stale .tmp)
    //     (ii) increment lands without rename (fail_rename=1) -> reboot -> Restored (commits .tmp)
    {
        Fake fake{};
        g_fake = &fake;
        g_rbac_ctr = RbacCounterFake{};
        g_host_seeded = true;
        SealUnlocked u{};
        EXPECT_EQ(SealKeyProvision(MakeMainFakePlatform(), SealMode::Tpm, nullptr, 0, Binding(22), &u),
                  SealProvisionResult::Provisioned);

        // (i) Increment fails without bumping counter, leaving RBAC.DUE.tmp on disk.
        ResetRbacClean();
        RbacInit();
        g_rbac_ctr.inc_mode = 1;
        SealRbacStoreState st{};
        SealScratch scratch{};
        RbacBridgeCtx ctx{&u, &st, &scratch};
        EXPECT_EQ(RbacAttachSealedStore(MakeBridge(&ctx)), RbacSealedAttach::MigrationFailed);
        EXPECT_EQ(fake.files.count(kRbacStoreStaging), 1u);
        EXPECT_EQ(fake.files.count(kRbacStorePath), 0u);
        EXPECT_EQ(g_rbac_ctr.value, 100u);

        // Reboot: drops stale .tmp, seals live table -> Migrated!
        g_rbac_ctr.inc_mode = 0;
        ResetRbacClean();
        RbacInit();
        st = SealRbacStoreState{};
        EXPECT_EQ(RbacAttachSealedStore(MakeBridge(&ctx)), RbacSealedAttach::Migrated);
        EXPECT_EQ(g_rbac_ctr.value, 101u);
        EXPECT_EQ(fake.files.count(kRbacStoreStaging), 0u);
        EXPECT_EQ(fake.files.count(kRbacStorePath), 1u);

        // (ii) Next save increments counter to 102, then rename fails -> RBAC.DUE.tmp holds epoch 102.
        fake.fail_rename = 1;
        RolePolicy rp{};
        rp.cap_mask = 1ULL << static_cast<u32>(duetos::core::kCapFsRead);
        for (u32 c = 0; c < duetos::core::kCapCount; ++c)
            rp.grace_seconds[c] = RolePolicy::kUseDefault;
        EXPECT_NE(RbacRegisterRole("torn_survivor", rp), kRbacRoleInvalid);
        EXPECT_EQ(g_rbac_ctr.value, 102u);
        EXPECT_EQ(fake.files.count(kRbacStoreStaging), 1u);

        // Reboot commits RBAC.DUE.tmp (epoch 102) over RBAC.DUE -> Restored with "torn_survivor"!
        ResetRbacClean();
        RbacInit();
        st = SealRbacStoreState{};
        EXPECT_EQ(RbacAttachSealedStore(MakeBridge(&ctx)), RbacSealedAttach::Restored);
        EXPECT_NE(RbacFindRole("torn_survivor"), kRbacRoleInvalid);
        EXPECT_EQ(fake.files.count(kRbacStoreStaging), 0u);
    }

    // (e) Old-key blob placed in the RAM-only backend is NOT loadable when unseeded.
    {
        const std::vector<u8> old_blob = MakePlantedOldKeyEnvelope();
        struct MemBackend
        {
            const std::vector<u8>* blob;
        } mb{&old_blob};
        RbacPersistenceBackend be{};
        be.read = [](const char*, u8* out, u32 cap, u32* out_len, void* ctx) -> bool
        {
            const auto* m = static_cast<const MemBackend*>(ctx);
            if (m->blob->size() > cap)
                return false;
            std::memcpy(out, m->blob->data(), m->blob->size());
            *out_len = static_cast<u32>(m->blob->size());
            return true;
        };
        be.write = [](const char*, const u8*, u32, void*) -> bool { return false; };
        be.seal_key = nullptr;
        be.ctx = &mb;

        ResetRbacClean();
        g_host_seeded = false;
        RbacSetPersistenceBackend(&be);
        RbacInit();
        EXPECT_FALSE(RbacLoadPersisted());
        EXPECT_EQ(RbacFindRole("rogue_injected"), kRbacRoleInvalid);
        RbacSetPersistenceBackend(nullptr);
        g_host_seeded = true;
    }
}

void TestLegacyV2SnapshotImportCompatibility()
{
    // Build a v2 DRBC snapshot (14 grace slots, in_use at offset 24+8+14*2=60)
    // and prove RbacImportSnapshot still decodes it with slot 14 defaulted.
    constexpr u32 kSubHdr = 32;
    constexpr u32 kRoleRec = 64;
    constexpr u32 kV2Slots = 14;
    std::vector<u8> payload(kSubHdr + kRoleRec, 0);
    payload[0] = 'D';
    payload[1] = 'R';
    payload[2] = 'B';
    payload[3] = 'C';
    payload[4] = 2; // v2
    payload[8] = 1; // role_count = 1
    payload[12] = kRoleRec;
    payload[20] = 40; // membership_record_size
    const char* name = "legacy_role";
    std::memcpy(payload.data() + kSubHdr, name, std::strlen(name));
    // cap_mask = kCapFsRead (bit 2)
    payload[kSubHdr + 24] = 1u << static_cast<u32>(duetos::core::kCapFsRead);
    // grace_seconds[kCapFsRead] = 120
    const u32 g_off = kSubHdr + 24 + 8 + static_cast<u32>(duetos::core::kCapFsRead) * 2;
    payload[g_off] = 120;
    payload[g_off + 1] = 0;
    // in_use at v2 offset 24 + 8 + 14*2 = 60
    payload[kSubHdr + 24 + 8 + kV2Slots * 2] = 1;

    std::vector<u8> env(256, 0);
    u32 written = 0;
    PersistenceParams pp{32, 2, 1};
    EXPECT_TRUE(PersistenceEncode(payload.data(), 1, static_cast<u32>(payload.size()), "rbac-v2", 7, pp, env.data(),
                                  static_cast<u32>(env.size()), &written));
    ResetRbacClean();
    RbacInit();
    EXPECT_TRUE(RbacImportSnapshot("rbac-v2", env.data(), written));
    const RoleId id = RbacFindRole("legacy_role");
    EXPECT_NE(id, kRbacRoleInvalid);
    Role out{};
    EXPECT_TRUE(RbacGetRole(id, &out));
    EXPECT_EQ(out.policy.cap_mask, 1ULL << static_cast<u32>(duetos::core::kCapFsRead));
    EXPECT_EQ(out.policy.grace_seconds[duetos::core::kCapFsRead], 120u);
    EXPECT_EQ(out.policy.grace_seconds[duetos::core::kCapAudioCapture], RolePolicy::kUseDefault);
    EXPECT_EQ(out.policy.cap_mask & (1ULL << static_cast<u32>(duetos::core::kCapAudioCapture)), 0ULL);
}

} // namespace

int main()
{
    TestRamOnlyKeyRotationAndWipe();
    TestPlantedLegacyFileNeverImported();
    TestCounterBaseSurvivalAndDeletionDetection();
    TestNoEntropyDeferredResealSucceeds();
    TestCrossInstallSwapAndTamper();
    TestW42cProbesAndTornSaves();
    TestLegacyV2SnapshotImportCompatibility();
    return finish_main("rbac_sealed_w4");
}
