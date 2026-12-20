// test_seal_boot_s4.cpp - hosted test of the boot-time sealing glue
// (kernel/security/seal_boot.cpp, sealing slice 4), executing the
// destructive operator re-provision path instead of matching its source.
//
// Covers kernel TU: kernel/security/seal_boot.cpp (SealBootAttach,
// OperatorReprovision, RemoveIfPresent, Reprovision, Provision with the
// `anchored` latch, the Downgraded discard), over the real seal core
// (seal_key.cpp / seal_store.cpp), the fake TPM of seal_fake_s4.h and a fake
// FAT32 system volume (a name -> bytes map behind the fs::fat32 /
// fs::SystemVolume* entry points seal_boot.cpp calls, with per-name delete
// and lookup failure injection). The console prompts and auth's store bridge
// are scripted fakes: the console reports which channel the REPROVISION line
// came from; the auth fake loads the store and, on NoStore, saves a new one
// (the migration auth.cpp performs) so "the same boot creates a new store"
// is observable on the volume.
//
//   1. A confirmed (Local) re-provision after a deleted SEALKEY.DAT removes
//      AUTH.DUE.tmp then AUTH.DUE, provisions a key bound to the live TPM
//      counter, and this boot creates a new AUTH.DUE; the next boot restores.
//   2. Unconfirmed, wrong-word, Serial- or Remote-confirmed requests delete
//      nothing and end RAM-only (AuthSealedStoreUnavailable), as does a boot
//      without sealkey=reprovision (the console is never asked).
//   3. A failure midway (a delete fails, a lookup errors, the flush fails, the
//      new key cannot be sealed or written) ends RAM-only, never the public
//      store, and never starts a store next to an old one.
//   4. A Downgraded key file (unbound while the TPM holds the counter) is
//      locked without the gate, kept on a Serial confirmation, and discarded
//      with AUTH.DUE.tmp / AUTH.DUE / SEALKEY.DAT on a Local one.
//   5. An entropy pool no hardware RNG has seeded (core::RandomIsSeeded
//      false) never makes a root key (TPM or passphrase mode), a passphrase
//      salt / wrap nonce or an AUTH.DUE nonce: nothing is written, the TPM
//      counter is not defined, a confirmed re-provision deletes nothing, and
//      the first seeded boot provisions / saves normally.
//   6. The orphan RBAC prune runs once, only when AUTH.DUE was Restored or
//      Migrated AND RBAC.DUE was Restored; never for any Blocked or
//      MigrationFailed outcome (all 16 auth x rbac pairs).

#include "crypto_host_shims.h"
#include "host_test_helper.h"

#include "core/boot_cmdline.h"
#include "core/boot_safety_policy.h"
#include "drivers/tpm/tpm.h"
#include "fs/fat32.h"
#include "fs/system_reserved.h"
#include "fs/system_volume.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "security/auth.h"
#include "security/persistence.h"
#include "security/rbac.h"
#include "security/seal_boot.h"
#include "security/seal_console.h"
#include "security/seal_key.h"
#include "seal_fake_s4.h"
#include "util/random.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace
{

// --- fake system volume state (the files live in g_fake->files) -------------

duetos::fs::fat32::Volume g_volume_object{};
const duetos::fs::fat32::Volume* g_system_volume = &g_volume_object;
std::set<std::string> g_fail_delete; // Fat32DeleteAtPath fails for these
std::set<std::string> g_fail_lookup; // lookup reports Error for these
std::set<std::string> g_fail_create; // Fat32CreateAtPath fails for these
duetos::fs::fat32::Fat32SyncResult g_sync = duetos::fs::fat32::Fat32SyncResult::Durable;
std::vector<std::string> g_deleted; // successful deletes, in order
int g_scope_depth = 0;
duetos::u32 g_unscoped_writes = 0; // a mutation outside SystemFileWriteScope
bool g_seal_refused = false;       // TPM2_Seal fails

// --- fake console + cmdline + auth ------------------------------------------

std::string g_cmdline;
bool g_confirm_answer = false; // the operator typed REPROVISION
duetos::core::AuthChannel g_confirm_channel = duetos::core::AuthChannel::Local;
duetos::u32 g_confirm_calls = 0;
duetos::u32 g_unlock_prompts = 0;
std::string g_unlock_answer;    // empty: the prompt times out
std::string g_new_passphrase;   // empty: the sealpass=set prompt is abandoned
int g_seeded_checks_left = -1;  // core::RandomIsSeeded: -1 always true, else true this many more times
int g_unseeded_checks_left = 0; // if > 0, return false this many times before consulting g_seeded_checks_left

duetos::u32 g_unavailable_calls = 0;
duetos::u32 g_attach_calls = 0;
duetos::u32 g_rbac_unavailable_calls = 0;
duetos::u32 g_floor_register_calls = 0;
duetos::u32 g_rbac_attach_calls = 0;
duetos::u32 g_rbac_prune_calls = 0;
// What the RBAC attach fake reports (the real one decides from RBAC.DUE).
duetos::security::RbacSealedAttach g_rbac_attach_result = duetos::security::RbacSealedAttach::Restored;
// When set, the auth attach fake reports g_forced_auth_result instead of
// deciding from AUTH.DUE (covers outcomes the fake volume cannot produce).
bool g_force_auth_result = false;
duetos::core::AuthSealedAttach g_forced_auth_result = duetos::core::AuthSealedAttach::Restored;
duetos::core::AuthSealedAttach g_attach_result = duetos::core::AuthSealedAttach::Blocked;
duetos::core::AuthSealedStore g_attached_store{};
bool g_has_attached_store = false;
const char kAccounts[] = "accounts-v1: root admin user";
const char kAccountsV2[] = "accounts-v2: root admin user rotated";
duetos::u32 g_deferred_flush_calls = 0;

std::vector<std::string> g_warns;

bool Warned(const char* needle)
{
    for (const std::string& w : g_warns)
    {
        if (w.find(needle) != std::string::npos)
            return true;
    }
    return false;
}

} // namespace

namespace duetos::core
{
void Log(LogLevel level, const char*, const char* msg, const char*, u32)
{
    if (level == LogLevel::Warn)
        g_warns.emplace_back(msg);
}
void LogWithValue(LogLevel level, const char*, const char* msg, u64, const char*, u32)
{
    if (level == LogLevel::Warn)
        g_warns.emplace_back(msg);
}
void LogWithString(LogLevel level, const char*, const char* msg, const char*, const char* s, const char*, u32)
{
    if (level == LogLevel::Warn)
        g_warns.emplace_back(std::string(msg) + " | " + (s != nullptr ? s : ""));
}
const char* FindBootCmdline(uptr)
{
    return g_cmdline.c_str();
}
// Whitespace-separated `key=want` token (the shape boot_cmdline.cpp matches).
bool CmdlineMatches(const char* cmdline, const char* key, const char* want)
{
    const std::string token = std::string(key) + "=" + want;
    const std::string line = cmdline != nullptr ? cmdline : "";
    for (std::size_t pos = line.find(token); pos != std::string::npos; pos = line.find(token, pos + 1))
    {
        const bool start_ok = pos == 0 || line[pos - 1] == ' ';
        const std::size_t end = pos + token.size();
        if (start_ok && (end == line.size() || line[end] == ' '))
            return true;
    }
    return false;
}
bool RandomIsSeeded()
{
    if (g_unseeded_checks_left > 0)
    {
        --g_unseeded_checks_left;
        return false;
    }
    if (g_seeded_checks_left < 0)
        return true;
    if (g_seeded_checks_left == 0)
        return false;
    --g_seeded_checks_left;
    return true;
}
void RandomFillBytes(void* buf, u64 len)
{
    static_cast<void>(FakeRandom(nullptr, static_cast<u8*>(buf), static_cast<u32>(len)));
}
void AuthSealedStoreUnavailable()
{
    ++g_unavailable_calls;
}
// auth.cpp's bridge, reduced to what decides the outcome: load; on NoStore
// migrate the current accounts by saving them (a new AUTH.DUE this boot).
AuthSealedAttach AuthAttachSealedStore(const AuthSealedStore& store)
{
    ++g_attach_calls;
    g_attached_store = store;
    g_has_attached_store = true;
    if (g_force_auth_result)
    {
        g_attach_result = g_forced_auth_result;
        return g_attach_result;
    }
    u8 plain[256] = {};
    u32 len = 0;
    switch (store.load(store.ctx, plain, sizeof(plain), &len))
    {
    case AuthSealedLoad::Ok:
        g_attach_result = (len == sizeof(kAccounts) && std::memcmp(plain, kAccounts, len) == 0)
                              ? AuthSealedAttach::Restored
                              : AuthSealedAttach::Blocked;
        break;
    case AuthSealedLoad::NoStore:
        g_attach_result = store.save(store.ctx, reinterpret_cast<const u8*>(kAccounts), sizeof(kAccounts))
                              ? AuthSealedAttach::Migrated
                              : AuthSealedAttach::MigrationFailed;
        break;
    default:
        g_attach_result = AuthSealedAttach::Blocked;
        break;
    }
    return g_attach_result;
}
} // namespace duetos::core

namespace duetos::security
{
// L19 fix 1: the update anti-rollback floor must be registered on EVERY SealBootAttach path
// (no-disk-write, locked, downgraded, no volume, unlocked); Boot() asserts exactly one call.
void SealUpdateFloorRegister()
{
    ++g_floor_register_calls;
}
void RbacSealedStoreUnavailable()
{
    ++g_rbac_unavailable_calls;
}
u32 RbacPruneOrphanMemberships()
{
    // Counts the calls; reports one dropped name so the serial line shows too.
    ++g_rbac_prune_calls;
    return 1;
}
RbacSealedAttach RbacAttachSealedStore(const RbacSealedStore& store)
{
    ++g_rbac_attach_calls;
    (void)store;
    return g_rbac_attach_result;
}
} // namespace duetos::security

namespace duetos::fs
{
SystemFileWriteScope::SystemFileWriteScope(const fat32::Volume* volume) : m_volume(volume), m_slot(0), m_ownsLock(true)
{
    ++g_scope_depth;
}
SystemFileWriteScope::~SystemFileWriteScope()
{
    if (m_ownsLock && m_slot == 0 && m_volume != nullptr)
        --g_scope_depth;
}
SystemVolumeIdentity SystemVolumeIdentityOf(const fat32::Volume*)
{
    SystemVolumeIdentity id{};
    id.kind = SystemVolumeIdKind::GptPartition;
    for (u32 i = 0; i < 16; ++i)
        id.id[i] = static_cast<u8>(0x10 + i);
    return id;
}
bool SystemVolumeReadOwnRecord(const fat32::Volume* v, SystemVolumeRecord* out)
{
    if (v != g_system_volume)
        return false;
    out->roles = 1;
    out->identity = SystemVolumeIdentityOf(v);
    for (u32 i = 0; i < 16; ++i)
        out->install_id[i] = static_cast<u8>(0xA0 + i);
    return true;
}
bool SystemVolumeUnavailable()
{
    return false;
}
SystemFileLookup SystemVolumeLookupRootFile(const fat32::Volume* v, const char* name, fat32::DirEntry* out)
{
    if (v != g_system_volume || g_fake->read_error || g_fail_lookup.count(name) != 0)
        return SystemFileLookup::Error;
    const auto it = g_fake->files.find(name);
    if (it == g_fake->files.end())
        return SystemFileLookup::Absent;
    *out = fat32::DirEntry{};
    for (u32 i = 0; i + 1 < sizeof(out->name) && name[i] != '\0'; ++i) // no strncpy: MSVC C4996 under /WX
        out->name[i] = name[i];
    out->attributes = 0x20;
    out->size_bytes = static_cast<u32>(it->second.size());
    return SystemFileLookup::Found;
}
} // namespace duetos::fs

namespace duetos::fs::fat32
{
const Volume* Fat32SystemVolume()
{
    return g_system_volume;
}
i64 Fat32ReadAt(const Volume* v, const DirEntry* e, u64 offset, void* out, u64 len)
{
    if (v != g_system_volume || g_fake->read_error)
        return -1;
    const auto it = g_fake->files.find(e->name);
    if (it == g_fake->files.end() || offset + len > it->second.size())
        return -1;
    std::memcpy(out, it->second.data() + offset, static_cast<std::size_t>(len));
    return static_cast<i64>(len);
}
i64 Fat32CreateAtPath(const Volume* v, const char* path, const void* buf, u64 len)
{
    if (g_scope_depth == 0)
        ++g_unscoped_writes;
    if (v != g_system_volume || g_fail_create.count(path) != 0 || g_fake->files.count(path) != 0)
        return -1;
    const auto* b = static_cast<const u8*>(buf);
    g_fake->files[path] = Bytes(b, b + len);
    return static_cast<i64>(len);
}
bool Fat32DeleteAtPath(const Volume* v, const char* path)
{
    if (g_scope_depth == 0)
        ++g_unscoped_writes;
    if (v != g_system_volume || g_fail_delete.count(path) != 0 || g_fake->files.erase(path) != 1)
        return false;
    g_deleted.emplace_back(path);
    return true;
}
bool Fat32RenameAtPathOverwrite(const Volume* v, const char* src_path, const char* dst_path)
{
    if (g_scope_depth == 0)
        ++g_unscoped_writes;
    const auto it = g_fake->files.find(src_path);
    if (v != g_system_volume || it == g_fake->files.end())
        return false;
    Bytes moved = it->second;
    g_fake->files.erase(it);
    g_fake->files[dst_path] = moved;
    return true;
}
Fat32SyncResult Fat32SyncStatus(const Volume* v)
{
    return v == g_system_volume ? g_sync : Fat32SyncResult::Failed;
}
} // namespace duetos::fs::fat32

namespace duetos::drivers::tpm
{
bool TpmPresent()
{
    return g_fake->tpm_present;
}
::duetos::core::Result<void> TpmSeal(u32 pcr_mask, const u8* secret, u16 secret_len, SealedBlob* out_blob)
{
    if (!g_fake->tpm_present || g_seal_refused)
        return ::duetos::core::Err{::duetos::core::ErrorCode::IoError};
    FakeSeal(nullptr, pcr_mask, secret, secret_len, out_blob);
    return {};
}
::duetos::core::Result<void> TpmUnseal(const SealedBlob& blob, u8* out_secret, u32 out_capacity, u16* out_length)
{
    switch (FakeUnseal(nullptr, blob, out_secret, out_capacity, out_length))
    {
    case seal::SealTpmUnseal::Ok:
        return {};
    case seal::SealTpmUnseal::PolicyMismatch:
        return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};
    default:
        return ::duetos::core::Err{::duetos::core::ErrorCode::IoError};
    }
}
namespace
{
::duetos::core::Result<u64, TpmNvError> NvResult(TpmNvError e, u64 v)
{
    if (e != TpmNvError::None)
        return ::duetos::core::Err{e};
    return v;
}
} // namespace
::duetos::core::Result<u64, TpmNvError> TpmNvCounterEnsure(u32 nv_index)
{
    if (nv_index == nv::kNvIndexRbacRollbackCounter)
    {
        if (g_fake->rbac_ensure_error != TpmNvError::None)
            return NvResult(g_fake->rbac_ensure_error, 0);
        if (g_fake->ensure_error != TpmNvError::None)
            return NvResult(g_fake->ensure_error, 0);
        if (!g_fake->rbac_counter_defined)
        {
            if (g_fake->define_refused)
                return NvResult(TpmNvError::AuthFailed, 0);
            g_fake->rbac_counter_defined = true;
            g_fake->rbac_counter = g_fake->next_counter_after_define;
        }
        return NvResult(TpmNvError::None, g_fake->rbac_counter);
    }
    if (g_fake->auth_only_ensure_error != TpmNvError::None)
        return NvResult(g_fake->auth_only_ensure_error, 0);
    u64 v = 0;
    const TpmNvError e = FakeEnsure(nullptr, &v);
    return NvResult(e, v);
}
::duetos::core::Result<u64, TpmNvError> TpmNvCounterRead(u32 nv_index)
{
    if (nv_index == nv::kNvIndexRbacRollbackCounter)
    {
        if (g_fake->read_error_code != TpmNvError::None)
            return NvResult(g_fake->read_error_code, 0);
        if (!g_fake->rbac_counter_defined)
            return NvResult(TpmNvError::NotDefined, 0);
        return NvResult(TpmNvError::None, g_fake->rbac_counter);
    }
    u64 v = 0;
    const TpmNvError e = FakeCounterRead(nullptr, &v);
    return NvResult(e, v);
}
::duetos::core::Result<u64, TpmNvError> TpmNvCounterIncrement(u32 nv_index)
{
    if (nv_index == nv::kNvIndexRbacRollbackCounter)
    {
        if (!g_fake->rbac_counter_defined)
            return NvResult(TpmNvError::NotDefined, 0);
        ++g_fake->rbac_counter;
        return NvResult(TpmNvError::None, g_fake->rbac_counter);
    }
    u64 v = 0;
    const TpmNvError e = FakeIncrement(nullptr, &v);
    return NvResult(e, v);
}
} // namespace duetos::drivers::tpm

namespace duetos::security
{
bool SealPromptUnlock(void*, u32, char* out, u32 cap, u32* out_len)
{
    ++g_unlock_prompts;
    if (g_unlock_answer.empty() || g_unlock_answer.size() + 1 > cap)
        return false;
    std::memcpy(out, g_unlock_answer.c_str(), g_unlock_answer.size() + 1);
    *out_len = static_cast<u32>(g_unlock_answer.size());
    return true;
}
bool SealPromptNewPassphrase(char* out, u32 cap, u32* out_len)
{
    if (g_new_passphrase.empty() || g_new_passphrase.size() + 1 > cap)
        return false;
    std::memcpy(out, g_new_passphrase.c_str(), g_new_passphrase.size() + 1);
    *out_len = static_cast<u32>(g_new_passphrase.size());
    return true;
}
bool SealConfirmReprovision(core::AuthChannel* channel)
{
    ++g_confirm_calls;
    *channel = g_confirm_channel;
    return g_confirm_answer;
}
} // namespace duetos::security

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return bytes == 0 ? nullptr : std::malloc(static_cast<std::size_t>(bytes));
}
void KFree(void* ptr)
{
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::sched
{
void SchedYield() {}
} // namespace duetos::sched

using namespace duetos_host_test;

namespace
{

using duetos::core::AuthChannel;
using duetos::core::AuthSealedAttach;
using Files = std::map<std::string, Bytes>;

const std::vector<std::string> kNoDeletes{};

Fake* FreshFake()
{
    static Fake fake;
    fake = Fake{};
    return &fake;
}

// A new machine: TPM present, no counter, empty system volume, no injection.
void Reset()
{
    g_fake = FreshFake();
    g_system_volume = &g_volume_object;
    g_fail_delete.clear();
    g_fail_lookup.clear();
    g_fail_create.clear();
    g_sync = duetos::fs::fat32::Fat32SyncResult::Durable;
    g_seal_refused = false;
    g_cmdline.clear();
    g_confirm_answer = false;
    g_confirm_channel = AuthChannel::Local;
    g_unlock_answer.clear();
    g_new_passphrase.clear();
    g_seeded_checks_left = -1;
    g_rbac_attach_result = duetos::security::RbacSealedAttach::Restored;
    g_force_auth_result = false;
    duetos::core::detail::g_boot_safety_policy = {};
}

// One boot of the sealing hook; clears the per-boot observations first.
void Boot()
{
    g_deleted.clear();
    g_warns.clear();
    g_crypto_serial.clear();
    g_unscoped_writes = 0;
    g_confirm_calls = 0;
    g_unlock_prompts = 0;
    g_unavailable_calls = 0;
    g_attach_calls = 0;
    g_rbac_unavailable_calls = 0;
    g_floor_register_calls = 0;
    g_rbac_attach_calls = 0;
    g_rbac_prune_calls = 0;
    g_attach_result = AuthSealedAttach::Blocked;
    g_attached_store = {};
    g_has_attached_store = false;
    duetos::security::SealBootAttach();
    EXPECT_EQ(g_floor_register_calls, 1u); // registered whatever path SealBootAttach took
    EXPECT_EQ(g_unscoped_writes, 0u);      // every mutation ran under SystemFileWriteScope
    EXPECT_EQ(g_rbac_unavailable_calls, g_unavailable_calls);
    EXPECT_EQ(g_rbac_attach_calls, g_attach_calls);
}

bool Has(const char* path)
{
    return g_fake->files.count(path) != 0;
}

// The RAM-only outcome: auth told the sealed store is unavailable (so it
// never falls back to the public-key store), nothing attached.
void ExpectRamOnly()
{
    EXPECT_EQ(g_unavailable_calls, 1u);
    EXPECT_EQ(g_attach_calls, 0u);
}

// First boot of a TPM machine: a counter-bound key and a migrated store.
void ProvisionedInstall()
{
    Reset();
    Boot();
    EXPECT_TRUE(g_attach_result == AuthSealedAttach::Migrated);
    EXPECT_TRUE(Has(seal::kSealKeyPath));
    EXPECT_TRUE(Has(seal::kStorePath));
    EXPECT_TRUE(g_fake->counter_defined);
    EXPECT_EQ(g_unavailable_calls, 0u);
}

// The CounterExists state: SEALKEY.DAT deleted, the old store and a stale
// staging file still on the volume.
void LoseKeyFile()
{
    g_fake->files.erase(seal::kSealKeyPath);
    g_fake->files[seal::kStoreStaging] = Bytes{0xDE, 0xAD, 0xBE, 0xEF};
}

void RequestReprovision(bool typed, AuthChannel channel)
{
    g_cmdline = "console=ttyS0 sealkey=reprovision quiet";
    g_confirm_answer = typed;
    g_confirm_channel = channel;
}

// 1. Confirmed on the local keyboard: the old store goes, a new key and a new
//    store are made this boot, the next boot restores it.
void TestConfirmedReprovisionAfterLostKey()
{
    ProvisionedInstall();
    const Bytes old_key = g_fake->files[seal::kSealKeyPath];
    const Bytes old_store = g_fake->files[seal::kStorePath];
    LoseKeyFile();
    RequestReprovision(true, AuthChannel::Local);
    Boot();
    EXPECT_EQ(g_confirm_calls, 1u);
    const std::vector<std::string> want{seal::kStoreStaging, seal::kStorePath};
    EXPECT_TRUE(g_deleted == want); // staging first, then the store; no key file to remove
    EXPECT_FALSE(Has(seal::kStoreStaging));
    EXPECT_TRUE(Has(seal::kSealKeyPath));
    EXPECT_TRUE(Has(seal::kStorePath));
    EXPECT_TRUE(g_fake->files[seal::kSealKeyPath] != old_key);
    EXPECT_TRUE(g_fake->files[seal::kStorePath] != old_store);
    EXPECT_EQ(g_attach_calls, 1u);
    EXPECT_TRUE(g_attach_result == AuthSealedAttach::Migrated);
    EXPECT_EQ(g_unavailable_calls, 0u);
    EXPECT_TRUE(Warned("operator re-provisioned"));
    EXPECT_TRUE(g_crypto_serial.find("auth store created from the current accounts") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("NO rollback protection") == std::string::npos); // counter-bound

    g_cmdline.clear();
    Boot();
    EXPECT_EQ(g_confirm_calls, 0u);
    EXPECT_TRUE(g_deleted == kNoDeletes);
    EXPECT_TRUE(g_attach_result == AuthSealedAttach::Restored);
    EXPECT_EQ(g_unavailable_calls, 0u);
}

// 2. Anything short of REPROVISION typed on the local keyboard deletes
//    nothing and stays RAM-only.
void TestUnconfirmedRequestsDeleteNothing()
{
    struct Case
    {
        const char* name;
        bool cmdline;
        bool typed;
        AuthChannel channel;
        duetos::u32 confirms;
        const char* warn;
    };
    const Case cases[] = {
        {"no sealkey=reprovision", false, true, AuthChannel::Local, 0u, "SEALKEY.DAT is missing"},
        {"not typed", true, false, AuthChannel::Local, 1u, "not confirmed"},
        {"typed on COM1", true, true, AuthChannel::Serial, 1u, "refused"},
        {"typed remotely", true, true, AuthChannel::Remote, 1u, "refused"},
    };
    for (const Case& c : cases)
    {
        std::fprintf(stderr, "  case: %s\n", c.name);
        ProvisionedInstall();
        LoseKeyFile();
        if (c.cmdline)
            RequestReprovision(c.typed, c.channel);
        else
            g_confirm_answer = c.typed;
        const Files before = g_fake->files;
        Boot();
        EXPECT_EQ(g_confirm_calls, c.confirms);
        EXPECT_TRUE(g_deleted == kNoDeletes);
        EXPECT_TRUE(g_fake->files == before);
        EXPECT_TRUE(Warned(c.warn));
        ExpectRamOnly();
        EXPECT_TRUE(g_crypto_serial.find("auth store locked") != std::string::npos);
    }
}

// 3. A confirmed re-provision that fails midway is RAM-only: auth is told the
//    store is unavailable (never the public-key fallback) and no new store
//    is started next to the old one.
void TestFailureMidwayIsRamOnly()
{
    struct Case
    {
        const char* name;
        void (*inject)();
        std::vector<std::string> deleted;
        bool store_kept;
    };
    const Case cases[] = {
        {"AUTH.DUE delete fails", [] { g_fail_delete.insert(seal::kStorePath); }, {seal::kStoreStaging}, true},
        {"AUTH.DUE.tmp lookup errors", [] { g_fail_lookup.insert(seal::kStoreStaging); }, {}, true},
        {"AUTH.DUE lookup errors", [] { g_fail_lookup.insert(seal::kStorePath); }, {seal::kStoreStaging}, true},
        {"flush fails", [] { g_sync = duetos::fs::fat32::Fat32SyncResult::Failed; }, {seal::kStoreStaging}, true},
        {"TPM refuses to seal", [] { g_seal_refused = true; }, {seal::kStoreStaging, seal::kStorePath}, false},
        {"key file write fails",
         []
         {
             g_fail_create.insert(seal::kSealKeyPath);
             g_fail_create.insert(seal::kSealKeyStaging);
         },
         {seal::kStoreStaging, seal::kStorePath},
         false},
    };
    for (const Case& c : cases)
    {
        std::fprintf(stderr, "  case: %s\n", c.name);
        ProvisionedInstall();
        LoseKeyFile();
        const Bytes old_store = g_fake->files[seal::kStorePath];
        RequestReprovision(true, AuthChannel::Local);
        c.inject();
        Boot();
        EXPECT_EQ(g_confirm_calls, 1u);
        EXPECT_TRUE(g_deleted == c.deleted);
        EXPECT_FALSE(Has(seal::kSealKeyPath));
        EXPECT_EQ(Has(seal::kStorePath), c.store_kept);
        if (c.store_kept)
            EXPECT_TRUE(g_fake->files[seal::kStorePath] == old_store);
        ExpectRamOnly();
    }
}

// A device without a flush command counts as flushed (owner decision), with
// the once-per-boot WARN: the re-provision completes.
void TestNoBarrierCountsAsFlushed()
{
    ProvisionedInstall();
    LoseKeyFile();
    RequestReprovision(true, AuthChannel::Local);
    g_sync = duetos::fs::fat32::Fat32SyncResult::NoBarrier;
    Boot();
    const std::vector<std::string> want{seal::kStoreStaging, seal::kStorePath};
    EXPECT_TRUE(g_deleted == want);
    EXPECT_TRUE(g_attach_result == AuthSealedAttach::Migrated);
    EXPECT_EQ(g_unavailable_calls, 0u);
    EXPECT_TRUE(Warned("no flush barrier"));
}

// An unbound key file while the TPM holds the counter: provisioned while the
// TPM refused NV_DefineSpace, after which the counter appeared.
void DowngradedInstall()
{
    Reset();
    g_fake->define_refused = true;
    Boot();
    EXPECT_TRUE(g_attach_result == AuthSealedAttach::Migrated);
    EXPECT_TRUE(g_crypto_serial.find("NO rollback protection") != std::string::npos);
    g_fake->define_refused = false;
    g_fake->counter_defined = true;
    g_fake->counter = 100;
    g_fake->files[seal::kStoreStaging] = Bytes{0x01, 0x02};
}

// 4. The Downgraded discard: locked without the gate or on a COM1 answer;
//    discarded (staging, store, key file) on a local one.
void TestDowngradedDiscard()
{
    const AuthChannel refused[] = {AuthChannel::Serial, AuthChannel::Remote};
    for (int with_gate = 0; with_gate < 3; ++with_gate)
    {
        DowngradedInstall();
        if (with_gate != 0)
            RequestReprovision(true, refused[with_gate - 1]);
        const Files before = g_fake->files;
        Boot();
        EXPECT_EQ(g_confirm_calls, with_gate != 0 ? 1u : 0u);
        EXPECT_TRUE(g_deleted == kNoDeletes);
        EXPECT_TRUE(g_fake->files == before);
        EXPECT_TRUE(Warned("to discard this key file"));
        EXPECT_TRUE(with_gate == 0 || Warned("refused"));
        ExpectRamOnly();
    }

    DowngradedInstall();
    const Bytes old_key = g_fake->files[seal::kSealKeyPath];
    RequestReprovision(true, AuthChannel::Local);
    Boot();
    const std::vector<std::string> want{seal::kStoreStaging, seal::kStorePath, seal::kSealKeyPath};
    EXPECT_TRUE(g_deleted == want);
    EXPECT_TRUE(Has(seal::kSealKeyPath));
    EXPECT_TRUE(g_fake->files[seal::kSealKeyPath] != old_key);
    EXPECT_FALSE(Has(seal::kStoreStaging));
    EXPECT_TRUE(g_attach_result == AuthSealedAttach::Migrated);
    EXPECT_EQ(g_unavailable_calls, 0u);
    EXPECT_TRUE(g_crypto_serial.find("NO rollback protection") == std::string::npos); // now counter-bound

    // The same discard failing on the key file: RAM-only, key file kept.
    DowngradedInstall();
    RequestReprovision(true, AuthChannel::Local);
    g_fail_delete.insert(seal::kSealKeyPath);
    Boot();
    const std::vector<std::string> partial{seal::kStoreStaging, seal::kStorePath};
    EXPECT_TRUE(g_deleted == partial);
    EXPECT_TRUE(Has(seal::kSealKeyPath));
    ExpectRamOnly();
}

// A key file of another volume (copied) is never a re-provision target, even
// with the gate requested: kept, RAM-only, the console never asked.
void TestForeignKeyFileNeverDiscarded()
{
    Reset();
    seal::SealUnlocked u{};
    EXPECT_TRUE(seal::SealKeyProvision(Platform(), seal::SealMode::Tpm, nullptr, 0, Binding(7), &u) ==
                seal::SealProvisionResult::Provisioned);
    seal::SealUnlockedWipe(&u);
    RequestReprovision(true, AuthChannel::Local);
    const Files before = g_fake->files;
    Boot();
    EXPECT_EQ(g_confirm_calls, 0u);
    EXPECT_TRUE(g_deleted == kNoDeletes);
    EXPECT_TRUE(g_fake->files == before);
    ExpectRamOnly();
}

// 5. No seeded entropy: never a root key, salt or nonce from the TSC-seeded
//    DRBG. Each refusal writes nothing and stays RAM-only; the first seeded
//    boot then provisions or saves as usual (the refusal is not sticky).
constexpr char kNewPassphrase[] = "correct horse battery staple";

void ExpectNothingProvisioned()
{
    EXPECT_FALSE(Has(seal::kSealKeyPath));
    EXPECT_FALSE(Has(seal::kSealKeyStaging));
    EXPECT_FALSE(Has(seal::kStorePath));
    EXPECT_FALSE(Has(seal::kStoreStaging));
    EXPECT_EQ(g_attach_calls, 0u);
    EXPECT_TRUE(Warned("not seeded from a hardware RNG"));
    EXPECT_TRUE(g_crypto_serial.find("no hardware RNG seeded the entropy pool") != std::string::npos);
}

void TestUnseededPoolNeverMakesKeyMaterial()
{
    std::fprintf(stderr, "  case: TPM root key while unseeded\n");
    Reset();
    g_seeded_checks_left = 0;
    Boot();
    ExpectNothingProvisioned();
    EXPECT_FALSE(g_fake->counter_defined); // the TPM is untouched: a retry is no CounterExists
    EXPECT_EQ(g_unavailable_calls, 0u);    // nothing anchored: an ordinary no-store boot
    g_seeded_checks_left = -1;
    Boot();
    EXPECT_TRUE(Has(seal::kSealKeyPath));
    EXPECT_TRUE(g_attach_result == AuthSealedAttach::Migrated);

    std::fprintf(stderr, "  case: passphrase root key + salt while unseeded\n");
    Reset();
    g_fake->tpm_present = false;
    g_cmdline = "sealpass=set";
    g_new_passphrase = kNewPassphrase;
    g_seeded_checks_left = 0;
    Boot();
    ExpectNothingProvisioned();
    g_seeded_checks_left = 1; // the root key draw succeeds, the salt draw finds the pool unseeded
    Boot();
    ExpectNothingProvisioned();
    g_seeded_checks_left = -1;
    Boot();
    EXPECT_TRUE(Has(seal::kSealKeyPath));
    EXPECT_TRUE(g_attach_result == AuthSealedAttach::Migrated);

    std::fprintf(stderr, "  case: AUTH.DUE nonce while unseeded\n");
    Reset();
    g_seeded_checks_left = 1; // the root key draw succeeds, the store nonce does not
    Boot();
    EXPECT_TRUE(Has(seal::kSealKeyPath));
    EXPECT_FALSE(Has(seal::kStorePath));
    EXPECT_FALSE(Has(seal::kStoreStaging));
    EXPECT_EQ(g_fake->counter, g_fake->next_counter_after_define); // never incremented
    EXPECT_TRUE(g_attach_result == AuthSealedAttach::MigrationFailed);
    EXPECT_TRUE(Warned("auth store save refused: kernel entropy pool not seeded"));
    g_seeded_checks_left = -1;
    Boot();
    EXPECT_TRUE(g_attach_result == AuthSealedAttach::Migrated);
    EXPECT_TRUE(Has(seal::kStorePath));

    std::fprintf(stderr, "  case: confirmed re-provision while unseeded\n");
    ProvisionedInstall();
    LoseKeyFile();
    RequestReprovision(true, AuthChannel::Local);
    const Files before = g_fake->files;
    g_seeded_checks_left = 0;
    Boot();
    EXPECT_EQ(g_confirm_calls, 1u);
    EXPECT_TRUE(g_deleted == kNoDeletes); // the old store is not discarded for a key that cannot be made
    EXPECT_TRUE(g_fake->files == before);
    EXPECT_TRUE(Warned("not seeded from a hardware RNG"));
    ExpectRamOnly();
}

bool DeferredFlushHandler()
{
    ++g_deferred_flush_calls;
    return g_has_attached_store && g_attached_store.save != nullptr &&
           g_attached_store.save(g_attached_store.ctx, reinterpret_cast<const duetos::u8*>(kAccountsV2),
                                 static_cast<duetos::u32>(sizeof(kAccountsV2)));
}

// 6. An attached sealed store hitting StoreSave NoEntropy while unseeded arms
//    the persistence deferred-seal marker: PersistenceTakeDeferredSeal() stays
//    false while unseeded, and once the pool becomes seeded
//    PersistenceFlushDeferredSeals() invokes the handler (which re-runs the
//    sealed save and writes AUTH.DUE) and clears the marker.
void TestDeferredSealFlushAfterNoEntropy()
{
    std::fprintf(stderr, "  case: deferred-seal flush re-saves attached AUTH.DUE after late seeding\n");
    ProvisionedInstall();
    // Reboot once while seeded so the store attaches as Restored (ordinary
    // attached store, not the initial NoStore migration path).
    Boot();
    EXPECT_TRUE(g_attach_result == AuthSealedAttach::Restored);
    EXPECT_TRUE(g_has_attached_store);

    // Drain any deferred-seal marker left over from earlier unseeded tests.
    duetos::security::PersistenceSetDeferredSealHandler(nullptr);
    (void)duetos::security::PersistenceTakeDeferredSeal();
    EXPECT_FALSE(duetos::security::PersistenceTakeDeferredSeal());

    const Bytes before_store = g_fake->files[seal::kStorePath];
    const duetos::u64 before_counter = g_fake->counter;

    // Pool is unseeded: an attached save hits StoreSave NoEntropy, leaves
    // AUTH.DUE and the counter untouched, and arms the deferred-seal marker.
    g_warns.clear();
    g_seeded_checks_left = 0;
    EXPECT_FALSE(g_attached_store.save(g_attached_store.ctx, reinterpret_cast<const duetos::u8*>(kAccountsV2),
                                       static_cast<duetos::u32>(sizeof(kAccountsV2))));
    EXPECT_TRUE(g_fake->files[seal::kStorePath] == before_store);
    EXPECT_FALSE(Has(seal::kStoreStaging));
    EXPECT_EQ(g_fake->counter, before_counter);
    EXPECT_TRUE(Warned("auth store save refused: kernel entropy pool not seeded"));

    // While still unseeded, Take and Flush stay false without consuming the
    // marker or invoking the handler.
    g_deferred_flush_calls = 0;
    duetos::security::PersistenceSetDeferredSealHandler(DeferredFlushHandler);
    EXPECT_FALSE(duetos::security::PersistenceTakeDeferredSeal());
    EXPECT_FALSE(duetos::security::PersistenceFlushDeferredSeals());
    EXPECT_EQ(g_deferred_flush_calls, 0u);

    // Late hardware RNG seeds the pool: Flush invokes the handler once, writes
    // the updated AUTH.DUE, increments the counter, and clears the marker.
    g_seeded_checks_left = -1;
    EXPECT_TRUE(duetos::security::PersistenceFlushDeferredSeals());
    EXPECT_EQ(g_deferred_flush_calls, 1u);
    EXPECT_TRUE(Has(seal::kStorePath));
    EXPECT_FALSE(Has(seal::kStoreStaging));
    EXPECT_TRUE(g_fake->files[seal::kStorePath] != before_store);
    EXPECT_EQ(g_fake->counter, before_counter + 1ULL);

    duetos::u8 plain[256] = {};
    duetos::u32 plain_len = 0;
    EXPECT_TRUE(g_attached_store.load(g_attached_store.ctx, plain, sizeof(plain), &plain_len) ==
                duetos::core::AuthSealedLoad::Ok);
    EXPECT_EQ(plain_len, static_cast<duetos::u32>(sizeof(kAccountsV2)));
    EXPECT_EQ(std::memcmp(plain, kAccountsV2, sizeof(kAccountsV2)), 0);

    // Marker is cleared: subsequent Take and Flush are no-ops.
    EXPECT_FALSE(duetos::security::PersistenceTakeDeferredSeal());
    EXPECT_FALSE(duetos::security::PersistenceFlushDeferredSeals());
    EXPECT_EQ(g_deferred_flush_calls, 1u);

    // Pin the race-correct Random() arm independently of StoreSave's NoEntropy
    // arm: first RandomIsSeeded() in Random() returns false -> Random() arms
    // PersistenceArmDeferredSeal() -> second RandomIsSeeded() returns true
    // (pool seeded mid-check), so StoreSave returns true (never hitting case
    // SealStoreSaveResult::NoEntropy). The marker MUST still be armed.
    g_unseeded_checks_left = 1;
    g_seeded_checks_left = -1;
    EXPECT_TRUE(g_attached_store.save(g_attached_store.ctx, reinterpret_cast<const duetos::u8*>(kAccountsV2),
                                      static_cast<duetos::u32>(sizeof(kAccountsV2))));
    EXPECT_EQ(g_unseeded_checks_left, 0);
    EXPECT_TRUE(duetos::security::PersistenceTakeDeferredSeal());
    EXPECT_FALSE(duetos::security::PersistenceTakeDeferredSeal());
    duetos::security::PersistenceSetDeferredSealHandler(nullptr);
}

// W4-2c: Reprovision aborts BEFORE deleting SEALKEY.DAT / AUTH.DUE when the
// TPM refuses to define the RBAC NV index (does not strand the machine).
void TestReprovisionAbortsBeforeDeleteIfRbacNvRefused()
{
    Reset();
    Fake& f = *g_fake;
    seal::SealBinding live_binding{};
    live_binding.volume_kind = static_cast<u32>(duetos::fs::SystemVolumeIdKind::GptPartition);
    for (u32 i = 0; i < seal::kVolumeIdBytes; ++i)
        live_binding.volume_id[i] = static_cast<u8>(0x10 + i);
    for (u32 i = 0; i < seal::kInstallIdBytes; ++i)
        live_binding.install_id[i] = static_cast<u8>(0xA0 + i);

    // Start with an old-format SEALKEY.DAT (AUTH counter defined, RBAC counter absent).
    seal::SealUnlocked old_u{};
    EXPECT_EQ(seal::SealKeyProvision(Platform(), seal::SealMode::Tpm, nullptr, 0, live_binding, &old_u),
              seal::SealProvisionResult::Provisioned);
    EXPECT_TRUE(old_u.meta.counter_bound);
    EXPECT_FALSE(old_u.meta.rbac_counter_bound);
    EXPECT_FALSE(f.rbac_counter_defined);

    // Boot once: old-format SEALKEY.DAT unlocks with AUTH intact and logs RBAC WARN.
    Boot();
    EXPECT_EQ(g_attach_calls, 1u);
    EXPECT_TRUE(Warned("RBAC.DUE has no TPM NV rollback counter bound in SEALKEY.DAT"));
    const Bytes kept_key = f.files[seal::kSealKeyPath];
    const Bytes kept_auth = f.files[seal::kStorePath];

    // Now simulate a Downgraded key file + confirmed reprovision while the TPM
    // refuses to define the RBAC NV index (NvSpaceExhausted): existing files must stay!
    f.rbac_ensure_error = TpmNvError::NvSpaceExhausted;
    Fake pass_f;
    pass_f.tpm_present = false;
    g_fake = &pass_f;
    seal::SealUnlocked pu{};
    EXPECT_EQ(seal::SealKeyProvision(Platform(), seal::SealMode::Passphrase, "test-pass-1234", 14, live_binding, &pu),
              seal::SealProvisionResult::Provisioned);
    g_fake = &f;
    const Bytes downgraded_key = pass_f.files[seal::kSealKeyPath];
    f.files[seal::kSealKeyPath] = downgraded_key;
    (void)kept_key;

    g_cmdline = "sealkey=reprovision";
    g_confirm_answer = true;
    g_confirm_channel = AuthChannel::Local;
    Boot();
    ExpectRamOnly();
    EXPECT_TRUE(Warned("re-provision aborted: TPM refused or failed the RBAC rollback counter"));
    EXPECT_TRUE(Has(seal::kSealKeyPath));
    EXPECT_TRUE(Has(seal::kStorePath));
    EXPECT_TRUE(f.files[seal::kSealKeyPath] == downgraded_key);
    EXPECT_TRUE(f.files[seal::kStorePath] == kept_auth);
    EXPECT_TRUE(g_deleted.empty());

    // W4-2e: verify Downgraded operator text names the exact tpm_nv.h counter
    // indices (0x018D0E00 auth, 0x018D0E03 RBAC) rather than a drifted constant.
    {
        char auth_hex[16];
        char rbac_hex[16];
        std::snprintf(auth_hex, sizeof(auth_hex), "0x%08X", duetos::drivers::tpm::nv::kNvIndexRollbackCounter);
        std::snprintf(rbac_hex, sizeof(rbac_hex), "0x%08X", duetos::drivers::tpm::nv::kNvIndexRbacRollbackCounter);
        g_cmdline.clear();
        g_confirm_answer = false;
        g_warns.clear();
        Boot();
        EXPECT_TRUE(Warned(auth_hex));
        EXPECT_TRUE(Warned(rbac_hex));
        EXPECT_TRUE(Warned("REPROVISION"));
    }

    // W4-2d/W4-2e: Reprovision also probes/ensures the AUTH NV counter BEFORE
    // deleting anything so an auth-counter-only failure (RBAC counter OK)
    // cannot delete SEALKEY.DAT / AUTH.DUE and strand the machine.
    f.rbac_ensure_error = TpmNvError::None;
    f.auth_only_ensure_error = TpmNvError::AuthFailed;
    g_cmdline = "sealkey=reprovision";
    g_confirm_answer = true;
    g_confirm_channel = AuthChannel::Local;
    g_warns.clear();
    g_deleted.clear();
    Boot();
    f.auth_only_ensure_error = TpmNvError::None;
    ExpectRamOnly();
    EXPECT_TRUE(Warned("re-provision aborted: TPM refused or failed the auth rollback counter"));
    EXPECT_TRUE(Has(seal::kSealKeyPath));
    EXPECT_TRUE(Has(seal::kStorePath));
    EXPECT_TRUE(f.files[seal::kSealKeyPath] == downgraded_key);
    EXPECT_TRUE(f.files[seal::kStorePath] == kept_auth);
    EXPECT_TRUE(g_deleted.empty());

    // W4-2e: Lost-key path (NoKeyFile + CounterExists) with an auth-only ensure
    // failure: re-provision aborts with nothing deleted and counters unchanged.
    ProvisionedInstall();
    LoseKeyFile();
    RequestReprovision(true, AuthChannel::Local);
    const Files before_lost = g_fake->files;
    const u64 auth_cnt_before = g_fake->counter;
    const u64 rbac_cnt_before = g_fake->rbac_counter;
    g_fake->auth_only_ensure_error = TpmNvError::AuthFailed;
    g_warns.clear();
    g_deleted.clear();
    Boot();
    g_fake->auth_only_ensure_error = TpmNvError::None;
    ExpectRamOnly();
    EXPECT_EQ(g_confirm_calls, 1u);
    EXPECT_TRUE(Warned("re-provision aborted: TPM refused or failed the auth rollback counter"));
    EXPECT_TRUE(g_deleted.empty());
    EXPECT_TRUE(g_fake->files == before_lost);
    EXPECT_EQ(g_fake->counter, auth_cnt_before);
    EXPECT_EQ(g_fake->rbac_counter, rbac_cnt_before);
}

// 6. Orphan RBAC rows are pruned only against an account table that came from
//    the durable auth store (Restored / Migrated) and only after RBAC.DUE was
//    restored. Against seeded defaults (auth Blocked / MigrationFailed) the
//    prune would delete real rows; with RBAC not restored there is nothing
//    durable to prune.
void TestOrphanPruneOnlyAfterDurableRestores()
{
    using duetos::security::RbacSealedAttach;
    const AuthSealedAttach auth_outcomes[] = {AuthSealedAttach::Restored, AuthSealedAttach::Migrated,
                                              AuthSealedAttach::Blocked, AuthSealedAttach::MigrationFailed};
    const RbacSealedAttach rbac_outcomes[] = {RbacSealedAttach::Restored, RbacSealedAttach::Migrated,
                                              RbacSealedAttach::Blocked, RbacSealedAttach::MigrationFailed};
    for (const AuthSealedAttach auth : auth_outcomes)
    {
        for (const RbacSealedAttach rbac : rbac_outcomes)
        {
            std::fprintf(stderr, "  case: auth=%u rbac=%u\n", static_cast<unsigned>(auth), static_cast<unsigned>(rbac));
            ProvisionedInstall();
            g_force_auth_result = true;
            g_forced_auth_result = auth;
            g_rbac_attach_result = rbac;
            Boot();
            EXPECT_EQ(g_attach_calls, 1u);
            EXPECT_EQ(g_rbac_attach_calls, 1u);
            EXPECT_EQ(g_unavailable_calls, 0u);
            const bool auth_durable = auth == AuthSealedAttach::Restored || auth == AuthSealedAttach::Migrated;
            const bool want = auth_durable && rbac == RbacSealedAttach::Restored;
            EXPECT_EQ(g_rbac_prune_calls, want ? 1u : 0u);
            EXPECT_TRUE((g_crypto_serial.find("rbac: dropped memberships") != std::string::npos) == want);
        }
    }

    // The same through the fake volume, unforced: the first boot migrates
    // AUTH.DUE, the second restores it.
    ProvisionedInstall(); // auth Migrated, RBAC Restored
    EXPECT_EQ(g_rbac_prune_calls, 1u);
    Boot(); // auth Restored
    EXPECT_TRUE(g_attach_result == AuthSealedAttach::Restored);
    EXPECT_EQ(g_rbac_prune_calls, 1u);
    g_rbac_attach_result = RbacSealedAttach::Blocked;
    Boot();
    EXPECT_EQ(g_rbac_prune_calls, 0u);
}

} // namespace

int main()
{
    TestConfirmedReprovisionAfterLostKey();
    TestUnconfirmedRequestsDeleteNothing();
    TestFailureMidwayIsRamOnly();
    TestNoBarrierCountsAsFlushed();
    TestDowngradedDiscard();
    TestForeignKeyFileNeverDiscarded();
    TestUnseededPoolNeverMakesKeyMaterial();
    TestDeferredSealFlushAfterNoEntropy();
    TestReprovisionAbortsBeforeDeleteIfRbacNvRefused();
    TestOrphanPruneOnlyAfterDurableRestores();
    return finish_main("seal_boot_s4");
}
