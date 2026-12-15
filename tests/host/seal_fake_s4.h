#pragma once
// seal_fake_s4.h - fake system volume + TPM (PCR policy, NV counter) for the
// sealing slice-4 host tests (test_seal_key_s4.cpp, test_auth_sealed_s4.cpp).
// Include from exactly one TU per test executable.

#include "drivers/tpm/tpm_nv.h"
#include "drivers/tpm/tpm_seal.h"
#include "security/seal_key.h"

#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace
{

namespace seal = duetos::security::seal;
namespace tpm = duetos::drivers::tpm;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using tpm::TpmNvError;

using Bytes = std::vector<u8>;

// A fake system volume + TPM. The TPM "seals" by storing the secret with
// the PCR state it was sealed under; unseal compares the live state.
struct Fake
{
    std::map<std::string, Bytes> files;
    bool read_error = false; // every read fails (volume gone)
    int fail_write_path = 0; // 1: next write of AUTH.DUE.tmp fails
    int fail_rename = 0;     // >0: next rename fails (2: after deleting the target)
    bool tpm_present = true;
    u32 pcr_state = 1;           // the live PCR values, as one number
    bool define_refused = false; // NV_DefineSpace -> AuthFailed
    TpmNvError ensure_error = TpmNvError::None;
    TpmNvError auth_only_ensure_error = TpmNvError::None;
    bool counter_defined = false;
    u64 counter = 0;
    u64 next_counter_after_define = 41; // a used TPM: counters start high
    bool rbac_counter_defined = false;
    u64 rbac_counter = 0;
    TpmNvError rbac_ensure_error = TpmNvError::None;
    TpmNvError read_error_code = TpmNvError::None;
    int increment_mode = 0; // 1: fail without incrementing; 2: increment, then report failure
    u64 rng = 0x1234;
    int random_draws_left = -1; // >= 0: draws that still succeed, then the pool reads as unseeded
    int fail_random_at = -1;    // >= 0: fail ONLY this 0-based draw attempt (other draws still succeed)
    u32 random_attempts = 0;    // total FakeRandom attempts (succeeded + failed)
    u32 random_draws = 0;       // successful draws
    u32 writes = 0;
    u32 renames = 0;
};

Fake* g_fake = nullptr;

seal::SealFileRead FakeRead(void*, const char* path, u8* out, u32 cap, u32* out_len)
{
    if (g_fake->read_error)
        return seal::SealFileRead::Error;
    auto it = g_fake->files.find(path);
    if (it == g_fake->files.end())
        return seal::SealFileRead::Absent;
    if (it->second.size() > cap)
        return seal::SealFileRead::Error;
    std::memcpy(out, it->second.data(), it->second.size());
    *out_len = static_cast<u32>(it->second.size());
    return seal::SealFileRead::Ok;
}

bool FakeWrite(void*, const char* path, const u8* data, u32 len)
{
    ++g_fake->writes;
    if (g_fake->fail_write_path == 1 && std::strcmp(path, seal::kStoreStaging) == 0)
    {
        g_fake->fail_write_path = 0;
        return false;
    }
    g_fake->files[path] = Bytes(data, data + len);
    return true;
}

bool FakeRename(void*, const char* from, const char* to)
{
    ++g_fake->renames;
    if (g_fake->fail_rename > 0)
    {
        if (g_fake->fail_rename == 2)
            g_fake->files.erase(to); // torn: target unlinked, source kept
        g_fake->fail_rename = 0;
        return false;
    }
    auto it = g_fake->files.find(from);
    if (it == g_fake->files.end())
        return false;
    g_fake->files[to] = it->second;
    g_fake->files.erase(from);
    return true;
}

bool FakeRemove(void*, const char* path)
{
    return g_fake->files.erase(path) == 1;
}

bool FakeTpmPresent(void*)
{
    return g_fake->tpm_present;
}

bool FakeSeal(void*, u32 mask, const u8* secret, u16 len, tpm::SealedBlob* out)
{
    std::memset(out, 0, sizeof(*out));
    out->pcr_mask = mask;
    out->private_len = static_cast<u16>(len + 4);
    std::memcpy(out->private_blob, &g_fake->pcr_state, 4);
    std::memcpy(out->private_blob + 4, secret, len);
    out->public_len = 8;
    std::memset(out->public_blob, 0x5A, 8);
    return true;
}

seal::SealTpmUnseal FakeUnseal(void*, const tpm::SealedBlob& blob, u8* out, u32 cap, u16* out_len)
{
    u32 sealed_state = 0;
    std::memcpy(&sealed_state, blob.private_blob, 4);
    if (blob.public_len != 8 || blob.public_blob[0] != 0x5A || blob.private_len < 4)
        return seal::SealTpmUnseal::Error; // a blob this TPM did not make
    if (sealed_state != g_fake->pcr_state)
        return seal::SealTpmUnseal::PolicyMismatch;
    const u16 n = static_cast<u16>(blob.private_len - 4);
    if (n > cap)
        return seal::SealTpmUnseal::Error;
    std::memcpy(out, blob.private_blob + 4, n);
    *out_len = n;
    return seal::SealTpmUnseal::Ok;
}

TpmNvError FakeEnsure(void*, u64* out)
{
    if (g_fake->ensure_error != TpmNvError::None)
        return g_fake->ensure_error;
    if (!g_fake->counter_defined)
    {
        if (g_fake->define_refused)
            return TpmNvError::AuthFailed;
        g_fake->counter_defined = true;
        g_fake->counter = g_fake->next_counter_after_define;
    }
    *out = g_fake->counter;
    return TpmNvError::None;
}

TpmNvError FakeCounterRead(void*, u64* out)
{
    if (g_fake->read_error_code != TpmNvError::None)
        return g_fake->read_error_code;
    if (!g_fake->counter_defined)
        return TpmNvError::NotDefined;
    *out = g_fake->counter;
    return TpmNvError::None;
}

TpmNvError FakeIncrement(void*, u64* out)
{
    if (!g_fake->counter_defined)
        return TpmNvError::NotDefined;
    if (g_fake->increment_mode == 1)
    {
        g_fake->increment_mode = 0;
        return TpmNvError::Transport;
    }
    ++g_fake->counter;
    if (g_fake->increment_mode == 2)
    {
        g_fake->increment_mode = 0;
        return TpmNvError::Transport; // landed, reply lost
    }
    *out = g_fake->counter;
    return TpmNvError::None;
}

bool FakeRandom(void*, u8* out, u32 len)
{
    const u32 attempt = g_fake->random_attempts++;
    if (g_fake->fail_random_at >= 0 && attempt == static_cast<u32>(g_fake->fail_random_at))
        return false; // single-draw fault injection: other draws still succeed
    if (g_fake->random_draws_left == 0)
        return false; // unseeded: the seal core must refuse, `out` untouched
    if (g_fake->random_draws_left > 0)
        --g_fake->random_draws_left;
    ++g_fake->random_draws;
    for (u32 i = 0; i < len; ++i)
    {
        g_fake->rng = g_fake->rng * 6364136223846793005ULL + 1442695040888963407ULL;
        out[i] = static_cast<u8>(g_fake->rng >> 56);
    }
    return true;
}

seal::SealPlatform Platform()
{
    seal::SealPlatform p{};
    p.ctx = nullptr;
    p.read_file = FakeRead;
    p.write_file = FakeWrite;
    p.rename_over = FakeRename;
    p.remove_file = FakeRemove;
    p.tpm_present = FakeTpmPresent;
    p.tpm_seal = FakeSeal;
    p.tpm_unseal = FakeUnseal;
    p.counter_ensure = FakeEnsure;
    p.counter_read = FakeCounterRead;
    p.counter_increment = FakeIncrement;
    p.random = FakeRandom;
    return p;
}

seal::SealBinding Binding(u8 seed)
{
    seal::SealBinding b{};
    b.volume_kind = 1; // GPT partition
    for (u32 i = 0; i < seal::kVolumeIdBytes; ++i)
        b.volume_id[i] = static_cast<u8>(seed + i);
    for (u32 i = 0; i < seal::kInstallIdBytes; ++i)
        b.install_id[i] = static_cast<u8>(0xC0 + seed + i);
    return b;
}

} // namespace
