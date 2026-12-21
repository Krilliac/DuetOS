#include "security/seal_key.h"

#include "crypto/hkdf.h"
#include "crypto/hmac.h"
#include "crypto/wipe.h"
#include "security/argon2id.h"
#include "security/chacha20_poly1305.h"
#include "security/seal_internal.h"

/*
 * Sealed install root key + durable auth store (see seal_key.h).
 *
 * Context: any task context; no locks, no logging, no kernel globals.
 * Every buffer holding the IRK, the KEK, a subkey or a plaintext is wiped
 * before the function that filled it returns.
 */

namespace duetos::security::seal
{

using namespace seal_internal;

namespace
{

using drivers::tpm::SealedBlob;
using drivers::tpm::TpmNvError;

namespace wire = drivers::tpm::wire;

constexpr u8 kKeyMagic[8] = {'D', 'U', 'E', 'T', 'S', 'E', 'A', 'L'};
constexpr u32 kFlagCounterBound = 1u << 0;
constexpr u32 kFlagRbacCounterBound = 1u << 1;

// SEALKEY.DAT offsets (little-endian). The passphrase AEAD's associated
// data is [0, kOffWrapped): everything before the wrapped key. The MAC
// covers [0, kOffMac). In Tpm mode [kOffKdfMemory, kOffPcrMask) is unused by
// passphrase fields; bytes [kOffRbacCounterBase, kOffRbacCounterBase + 8)
// carry the authenticated RBAC NV counter base when kFlagRbacCounterBound is set.
constexpr u32 kOffVersion = 8;
constexpr u32 kOffMode = 12;
constexpr u32 kOffFlags = 16;
constexpr u32 kOffVolumeKind = 20;
constexpr u32 kOffVolumeId = 24;
constexpr u32 kOffInstallId = 40;
constexpr u32 kOffCounterBase = 56;
constexpr u32 kOffRbacCounterBase = 64; // Tpm mode only (overlaps unused KDF area)
constexpr u32 kOffKdfMemory = 64;
constexpr u32 kOffKdfTime = 68;
constexpr u32 kOffKdfLanes = 72;
constexpr u32 kOffReserved0 = 76;
constexpr u32 kOffSalt = 80;
constexpr u32 kOffNonce = 96;
constexpr u32 kOffReserved1 = 108;
constexpr u32 kOffWrapped = 112;
constexpr u32 kOffWrapTag = 144;
constexpr u32 kOffPcrMask = 160;
constexpr u32 kOffPrivLen = 164;
constexpr u32 kOffPubLen = 166;
constexpr u32 kOffPriv = 168;
constexpr u32 kOffPub = kOffPriv + wire::kMaxPrivateBlobBytes;
constexpr u32 kOffMac = kOffPub + wire::kMaxPublicBlobBytes;
static_assert(kOffMac + 32 == kSealKeyFileBytes, "SEALKEY.DAT layout drift");

bool AllZero(const u8* p, u32 n)
{
    u8 acc = 0;
    for (u32 i = 0; i < n; ++i)
        acc = static_cast<u8>(acc | p[i]);
    return acc == 0;
}

bool BindingEqual(const SealBinding& a, const SealBinding& b)
{
    // Not secret: identity and install id sit in clear in SYSVOL.DAT.
    if (a.volume_kind != b.volume_kind)
        return false;
    for (u32 i = 0; i < kVolumeIdBytes; ++i)
    {
        if (a.volume_id[i] != b.volume_id[i])
            return false;
    }
    for (u32 i = 0; i < kInstallIdBytes; ++i)
    {
        if (a.install_id[i] != b.install_id[i])
            return false;
    }
    return true;
}

// Write the metadata fields shared by both modes into a zeroed image.
void EncodeMeta(const SealKeyMeta& meta, u8 file[kSealKeyFileBytes])
{
    Zero(file, kSealKeyFileBytes);
    Copy(file, kKeyMagic, sizeof(kKeyMagic));
    PutU32(file + kOffVersion, kSealKeyVersion);
    PutU32(file + kOffMode, static_cast<u32>(meta.mode));
    const u32 flags =
        (meta.counter_bound ? kFlagCounterBound : 0u) | (meta.rbac_counter_bound ? kFlagRbacCounterBound : 0u);
    PutU32(file + kOffFlags, flags);
    PutU32(file + kOffVolumeKind, meta.binding.volume_kind);
    Copy(file + kOffVolumeId, meta.binding.volume_id, kVolumeIdBytes);
    Copy(file + kOffInstallId, meta.binding.install_id, kInstallIdBytes);
    PutU64(file + kOffCounterBase, meta.counter_base);
    if (meta.mode == SealMode::Tpm && meta.rbac_counter_bound)
        PutU64(file + kOffRbacCounterBase, meta.rbac_counter_base);
}

void DecodeMeta(const u8 file[kSealKeyFileBytes], SealKeyMeta* meta)
{
    const u32 flags = GetU32(file + kOffFlags);
    meta->mode = static_cast<SealMode>(GetU32(file + kOffMode));
    meta->counter_bound = (flags & kFlagCounterBound) != 0;
    meta->counter_base = GetU64(file + kOffCounterBase);
    meta->rbac_counter_bound = (flags & kFlagRbacCounterBound) != 0;
    meta->rbac_counter_base =
        (meta->mode == SealMode::Tpm && meta->rbac_counter_bound) ? GetU64(file + kOffRbacCounterBase) : 0;
    meta->binding.volume_kind = GetU32(file + kOffVolumeKind);
    Copy(meta->binding.volume_id, file + kOffVolumeId, kVolumeIdBytes);
    Copy(meta->binding.install_id, file + kOffInstallId, kInstallIdBytes);
}

void ComputeMac(const u8 irk[kIrkBytes], const u8 file[kSealKeyFileBytes], u8 out[32])
{
    u8 k_meta[kKeyBytes];
    SealDeriveKey(irk, file + kOffInstallId, SealKeyPurpose::Meta, k_meta);
    crypto::HmacSha256(k_meta, kKeyBytes, file, kOffMac, out);
    crypto::VolatileZero(k_meta, sizeof(k_meta));
}

bool DeriveKek(const char* passphrase, u32 len, const u8* salt, u32 mem, u32 time, u32 lanes, u8 out[kKeyBytes])
{
    Argon2idParamsRuntime params{};
    params.memory_kib = mem;
    params.time_cost = time;
    params.parallelism = lanes;
    params.tag_len = kKeyBytes;
    return Argon2idDerive(reinterpret_cast<const u8*>(passphrase), len, salt, kPassSaltBytes, nullptr, 0, nullptr, 0,
                          params, out);
}

// OD #7: 64 MiB default; platform callback may lower to the 16 MiB floor
// under boot-self-test hypervisors or low free RAM, never lower.
u32 PassphraseTargetMemoryKib(const SealPlatform& p)
{
    if (p.pass_kdf_target_memory_kib == nullptr)
        return kPassKdfMemoryKib;
    const u32 target = p.pass_kdf_target_memory_kib(p.ctx);
    if (target < kPassKdfFloorMemoryKib)
        return kPassKdfFloorMemoryKib;
    if (target > kArgon2idMaxMemKib)
        return kArgon2idMaxMemKib;
    return target;
}

// Best-effort re-wrap of an unlocked legacy passphrase SEALKEY.DAT onto the
// current target KDF parameters using fresh salt and nonce. Failure leaves the
// on-disk file intact and does not fail the already-authenticated unlock.
void MaybeRewrapPassphraseKeyFile(const SealPlatform& p, const u8 old_file[kSealKeyFileBytes], const u8 irk[kIrkBytes],
                                  const char* passphrase, u32 passphrase_len)
{
    const u32 target_mem = PassphraseTargetMemoryKib(p);
    const u32 stored_mem = GetU32(old_file + kOffKdfMemory);
    const u32 stored_time = GetU32(old_file + kOffKdfTime);
    if (stored_mem > target_mem || (stored_mem == target_mem && stored_time >= kPassKdfTimeCost))
        return;

    u8 salt[kPassSaltBytes];
    u8 nonce[kNonceBytes];
    u8 kek[kKeyBytes];
    u8 rewrapped[kSealKeyFileBytes];
    crypto::ScopeWipe wipe_salt{salt, sizeof(salt)};
    crypto::ScopeWipe wipe_nonce{nonce, sizeof(nonce)};
    crypto::ScopeWipe wipe_kek{kek, sizeof(kek)};
    crypto::ScopeWipe wipe_file{rewrapped, sizeof(rewrapped)};
    if (p.random == nullptr || p.write_file == nullptr || p.rename_over == nullptr)
        return;
    if (!p.random(p.ctx, salt, sizeof(salt)) || !p.random(p.ctx, nonce, sizeof(nonce)))
        return;
    Copy(rewrapped, old_file, kSealKeyFileBytes);
    PutU32(rewrapped + kOffKdfMemory, target_mem);
    PutU32(rewrapped + kOffKdfTime, kPassKdfTimeCost);
    PutU32(rewrapped + kOffKdfLanes, kPassKdfParallelism);
    Copy(rewrapped + kOffSalt, salt, kPassSaltBytes);
    Copy(rewrapped + kOffNonce, nonce, kNonceBytes);
    if (!DeriveKek(passphrase, passphrase_len, rewrapped + kOffSalt, target_mem, kPassKdfTimeCost, kPassKdfParallelism,
                   kek))
        return;
    if (!ChaCha20Poly1305Encrypt(kek, rewrapped + kOffNonce, rewrapped, kOffWrapped, irk, kIrkBytes,
                                 rewrapped + kOffWrapped, rewrapped + kOffWrapTag))
        return;
    ComputeMac(irk, rewrapped, rewrapped + kOffMac);
    (void)(p.write_file(p.ctx, kSealKeyStaging, rewrapped, kSealKeyFileBytes) &&
           p.rename_over(p.ctx, kSealKeyStaging, kSealKeyPath));
}

bool PassphraseLengthOk(const char* passphrase, u32 len)
{
    return passphrase != nullptr && len >= kPassphraseMinChars && len <= kPassphraseMaxChars;
}

// Structural checks of a version-1 key file (no secrets involved).
bool KeyFileWellFormed(const u8* file, u32 len)
{
    if (file == nullptr || len != kSealKeyFileBytes)
        return false;
    for (u32 i = 0; i < sizeof(kKeyMagic); ++i)
    {
        if (file[i] != kKeyMagic[i])
            return false;
    }
    if (GetU32(file + kOffVersion) != kSealKeyVersion)
        return false;
    const u32 flags = GetU32(file + kOffFlags);
    if ((flags & ~(kFlagCounterBound | kFlagRbacCounterBound)) != 0)
        return false;
    if (GetU32(file + kOffReserved0) != 0 || GetU32(file + kOffReserved1) != 0)
        return false;
    const u32 mode = GetU32(file + kOffMode);
    const bool bound = (flags & kFlagCounterBound) != 0;
    const bool rbac_bound = (flags & kFlagRbacCounterBound) != 0;
    if (mode == static_cast<u32>(SealMode::Passphrase))
    {
        // No TPM: never counter-bound, no TPM blob.
        if (bound || rbac_bound || GetU64(file + kOffCounterBase) != 0 ||
            !AllZero(file + kOffPcrMask, kOffMac - kOffPcrMask))
            return false;
        const u32 mem = GetU32(file + kOffKdfMemory);
        const u32 time = GetU32(file + kOffKdfTime);
        const u32 lanes = GetU32(file + kOffKdfLanes);
        return mem >= kPassKdfMinMemoryKib && mem <= kArgon2idMaxMemKib && time >= kPassKdfMinTimeCost &&
               time <= kPassKdfMaxTimeCost && lanes == kPassKdfParallelism;
    }
    if (mode == static_cast<u32>(SealMode::Tpm))
    {
        if (rbac_bound && !bound)
            return false;
        if (rbac_bound)
        {
            if (!AllZero(file + kOffRbacCounterBase + 8, kOffPcrMask - (kOffRbacCounterBase + 8)))
                return false;
        }
        else
        {
            if (!AllZero(file + kOffKdfMemory, kOffPcrMask - kOffKdfMemory))
                return false;
        }
        if (!bound && GetU64(file + kOffCounterBase) != 0)
            return false;
        const u16 priv = GetU16(file + kOffPrivLen);
        const u16 pub = GetU16(file + kOffPubLen);
        if (GetU32(file + kOffPcrMask) != kSealPcrMask || priv == 0 || priv > wire::kMaxPrivateBlobBytes || pub == 0 ||
            pub > wire::kMaxPublicBlobBytes)
            return false;
        // Bytes past the recorded blob lengths stay zero (one encoding per blob).
        return AllZero(file + kOffPriv + priv, wire::kMaxPrivateBlobBytes - priv) &&
               AllZero(file + kOffPub + pub, wire::kMaxPublicBlobBytes - pub);
    }
    return false;
}

enum class CounterAnchor : u8
{
    Absent,  // no TPM, or the TPM holds no DuetOS rollback counter
    Present, // the counter is defined (a counter-bound install has run here)
    Unknown, // the TPM could not say
};

// The one piece of state a disk writer cannot forge (seal_key.h "TPM
// anchor"): whether this TPM holds the DuetOS rollback counter.
CounterAnchor ReadCounterAnchor(const SealPlatform& p)
{
    if (!p.tpm_present(p.ctx))
        return CounterAnchor::Absent;
    u64 value = 0;
    const TpmNvError e = p.counter_read(p.ctx, &value);
    if (e == TpmNvError::NotDefined)
        return CounterAnchor::Absent;
    if (e == TpmNvError::None || e == TpmNvError::Uninitialized)
        return CounterAnchor::Present;
    return CounterAnchor::Unknown;
}

CounterAnchor ReadRbacCounterAnchor(const SealPlatform& p)
{
    if (!p.tpm_present(p.ctx) || p.rbac_counter_read == nullptr)
        return CounterAnchor::Absent;
    u64 value = 0;
    const TpmNvError e = p.rbac_counter_read(p.ctx, &value);
    if (e == TpmNvError::NotDefined)
        return CounterAnchor::Absent;
    if (e == TpmNvError::None || e == TpmNvError::Uninitialized)
        return CounterAnchor::Present;
    return CounterAnchor::Unknown;
}

// A well-formed key file passes the anchor when every TPM counter that exists
// on this machine is bound by the key file's flags (an unbound key file never
// unlocks while the TPM holds a rollback counter).
SealUnlockResult CheckAnchor(const SealPlatform& p, const u8 file[kSealKeyFileBytes])
{
    const u32 flags = GetU32(file + kOffFlags);
    if ((flags & kFlagCounterBound) == 0)
    {
        const CounterAnchor anchor = ReadCounterAnchor(p);
        if (anchor == CounterAnchor::Present)
            return SealUnlockResult::Downgraded;
        if (anchor == CounterAnchor::Unknown)
            return SealUnlockResult::AnchorUnknown;
    }
    if ((flags & kFlagRbacCounterBound) == 0)
    {
        const CounterAnchor rbac_anchor = ReadRbacCounterAnchor(p);
        if (rbac_anchor == CounterAnchor::Present)
            return SealUnlockResult::Downgraded;
        if (rbac_anchor == CounterAnchor::Unknown)
            return SealUnlockResult::AnchorUnknown;
    }
    return SealUnlockResult::Unlocked;
}

// Recover the IRK from a well-formed key file.
SealUnlockResult RecoverIrk(const SealPlatform& p, const u8 file[kSealKeyFileBytes], const char* passphrase,
                            u32 passphrase_len, u8 irk[kIrkBytes])
{
    const auto mode = static_cast<SealMode>(GetU32(file + kOffMode));
    if (mode == SealMode::Tpm)
    {
        if (!p.tpm_present(p.ctx))
            return SealUnlockResult::NoTpm;
        SealedBlob blob{};
        blob.pcr_mask = GetU32(file + kOffPcrMask);
        blob.private_len = GetU16(file + kOffPrivLen);
        blob.public_len = GetU16(file + kOffPubLen);
        Copy(blob.private_blob, file + kOffPriv, blob.private_len);
        Copy(blob.public_blob, file + kOffPub, blob.public_len);
        u16 got = 0;
        const SealTpmUnseal r = p.tpm_unseal(p.ctx, blob, irk, kIrkBytes, &got);
        if (r == SealTpmUnseal::Ok && got == kIrkBytes)
            return SealUnlockResult::Unlocked;
        crypto::VolatileZero(irk, kIrkBytes);
        return (r == SealTpmUnseal::PolicyMismatch) ? SealUnlockResult::PolicyMismatch : SealUnlockResult::TpmError;
    }
    if (passphrase == nullptr)
        return SealUnlockResult::NeedPassphrase;
    if (!PassphraseLengthOk(passphrase, passphrase_len))
        return SealUnlockResult::WrongPassphrase;
    u8 kek[kKeyBytes];
    if (!DeriveKek(passphrase, passphrase_len, file + kOffSalt, GetU32(file + kOffKdfMemory),
                   GetU32(file + kOffKdfTime), GetU32(file + kOffKdfLanes), kek))
    {
        crypto::VolatileZero(kek, sizeof(kek));
        return SealUnlockResult::WrongPassphrase;
    }
    const bool ok = ChaCha20Poly1305Decrypt(kek, file + kOffNonce, file, kOffWrapped, file + kOffWrapped, kIrkBytes,
                                            file + kOffWrapTag, irk);
    crypto::VolatileZero(kek, sizeof(kek));
    if (!ok)
    {
        crypto::VolatileZero(irk, kIrkBytes);
        return SealUnlockResult::WrongPassphrase;
    }
    return SealUnlockResult::Unlocked;
}

// Unlock a well-formed key file that passed CheckAnchor. Writes `out` only
// on Unlocked; the IRK is wiped on every path.
SealUnlockResult UnlockChecked(const SealPlatform& p, const u8 file[kSealKeyFileBytes], const char* passphrase,
                               u32 passphrase_len, const SealBinding& binding, SealUnlocked* out,
                               u8 out_irk[kIrkBytes] = nullptr)
{
    u8 irk[kIrkBytes];
    const SealUnlockResult r = RecoverIrk(p, file, passphrase, passphrase_len, irk);
    if (r != SealUnlockResult::Unlocked)
        return r;

    u8 mac[32];
    ComputeMac(irk, file, mac);
    const bool mac_ok = crypto::ConstTimeEqual(mac, file + kOffMac, sizeof(mac));
    crypto::VolatileZero(mac, sizeof(mac));
    if (!mac_ok)
    {
        crypto::VolatileZero(irk, sizeof(irk));
        return SealUnlockResult::Tampered;
    }
    SealKeyMeta meta{};
    DecodeMeta(file, &meta);
    if (!BindingEqual(meta.binding, binding))
    {
        crypto::VolatileZero(irk, sizeof(irk));
        return SealUnlockResult::WrongVolume;
    }
    out->meta = meta;
    SealDeriveKey(irk, meta.binding.install_id, SealKeyPurpose::AuthStore, out->k_auth);
    SealDeriveKey(irk, meta.binding.install_id, SealKeyPurpose::RbacStore, out->k_rbac);
    out->epoch = 0;
    out->epoch_known = false;
    if (out_irk != nullptr)
        Copy(out_irk, irk, kIrkBytes);
    crypto::VolatileZero(irk, sizeof(irk));
    return SealUnlockResult::Unlocked;
}

} // namespace

void SealUnlockedWipe(SealUnlocked* s)
{
    if (s != nullptr)
        crypto::VolatileZero(s, sizeof(*s));
}

void SealDeriveKey(const u8 irk[kIrkBytes], const u8 install_id[kInstallIdBytes], SealKeyPurpose purpose,
                   u8 out[kKeyBytes])
{
    static constexpr char kInfoMeta[] = "duetos/seal/v1/meta";
    static constexpr char kInfoAuth[] = "duetos/seal/v1/auth";
    static constexpr char kInfoRbac[] = "duetos/seal/v1/rbac";
    const char* info = kInfoAuth;
    u32 info_len = sizeof(kInfoAuth) - 1;
    if (purpose == SealKeyPurpose::Meta)
    {
        info = kInfoMeta;
        info_len = sizeof(kInfoMeta) - 1;
    }
    else if (purpose == SealKeyPurpose::RbacStore)
    {
        info = kInfoRbac;
        info_len = sizeof(kInfoRbac) - 1;
    }
    (void)crypto::HkdfSha256(install_id, kInstallIdBytes, irk, kIrkBytes, reinterpret_cast<const u8*>(info), info_len,
                             out, kKeyBytes);
}

bool SealPassphraseEqual(const char* a, u32 a_len, const char* b, u32 b_len)
{
    if (a == nullptr || b == nullptr || a_len > kPassphraseMaxChars || b_len > kPassphraseMaxChars)
        return false;
    // Fixed-length scan: the time depends on neither content nor where the
    // entries first differ.
    u8 diff = static_cast<u8>(a_len != b_len);
    for (u32 i = 0; i < kPassphraseMaxChars; ++i)
    {
        const u8 ca = (i < a_len) ? static_cast<u8>(a[i]) : 0u;
        const u8 cb = (i < b_len) ? static_cast<u8>(b[i]) : 0u;
        diff = crypto::ConstTimeBarrierU8(static_cast<u8>(diff | (ca ^ cb)));
    }
    return diff == 0;
}

bool SealKeyFileMode(const u8* file, u32 len, SealMode* out_mode)
{
    if (!KeyFileWellFormed(file, len) || out_mode == nullptr)
        return false;
    *out_mode = static_cast<SealMode>(GetU32(file + kOffMode));
    return true;
}

SealProvisionResult SealKeyProvision(const SealPlatform& p, SealMode mode, const char* passphrase, u32 passphrase_len,
                                     const SealBinding& binding, SealUnlocked* out, bool reprovision)
{
    if (out == nullptr)
        return SealProvisionResult::SealFailed;
    SealUnlockedWipe(out);
    {
        u8 probe[1];
        u32 probe_len = 0;
        if (p.read_file(p.ctx, kSealKeyPath, probe, sizeof(probe), &probe_len) != SealFileRead::Absent)
            return SealProvisionResult::AlreadyProvisioned; // never overwrite (or guess about) a key file
    }

    SealKeyMeta meta{};
    meta.mode = mode;
    meta.binding = binding;
    if (mode != SealMode::Tpm && mode != SealMode::Passphrase)
        return SealProvisionResult::SealFailed;
    if (mode == SealMode::Tpm && !p.tpm_present(p.ctx))
        return SealProvisionResult::TpmUnavailable;
    // The TPM anchor: an existing counter with no key file is a removed key
    // file (or another install's TPM), never a first boot.
    const CounterAnchor anchor = ReadCounterAnchor(p);
    const CounterAnchor rbac_anchor = ReadRbacCounterAnchor(p);
    if (anchor == CounterAnchor::Unknown || rbac_anchor == CounterAnchor::Unknown)
        return SealProvisionResult::CounterUnavailable;
    if ((anchor == CounterAnchor::Present || rbac_anchor == CounterAnchor::Present) &&
        (mode == SealMode::Passphrase || !reprovision))
        return SealProvisionResult::CounterExists;

    if (mode == SealMode::Passphrase && !PassphraseLengthOk(passphrase, passphrase_len))
        return SealProvisionResult::NoTpmNoPassphrase;

    // Every random draw comes first and fails closed: a root key, salt or
    // nonce from an unseeded pool is never written, and a refusal leaves the
    // TPM untouched (a counter defined first would turn the next boot's
    // retry into CounterExists).
    u8 irk[kIrkBytes];
    u8 salt[kPassSaltBytes] = {};
    u8 nonce[kNonceBytes] = {};
    const bool drawn = p.random(p.ctx, irk, kIrkBytes) &&
                       (mode != SealMode::Passphrase ||
                        (p.random(p.ctx, salt, kPassSaltBytes) && p.random(p.ctx, nonce, kNonceBytes)));
    if (!drawn)
    {
        crypto::VolatileZero(irk, sizeof(irk));
        return SealProvisionResult::NoEntropy;
    }

    if (mode == SealMode::Tpm)
    {
        u64 value = 0;
        const TpmNvError e = p.counter_ensure(p.ctx, &value);
        if (e == TpmNvError::None)
        {
            meta.counter_bound = true;
            meta.counter_base = value;
        }
        else if (anchor == CounterAnchor::Absent && (e == TpmNvError::AuthFailed || e == TpmNvError::NvSpaceExhausted))
        {
            // The TPM refuses NV_DefineSpace (owner password set by another
            // OS, or no NV room): owner decision - seal anyway, no rollback
            // protection, recorded inside the authenticated metadata.
            meta.counter_bound = false;
            meta.counter_base = 0;
        }
        else
        {
            crypto::VolatileZero(irk, sizeof(irk));
            return SealProvisionResult::CounterUnavailable;
        }

        if (meta.counter_bound && p.rbac_counter_ensure != nullptr)
        {
            u64 rbac_value = 0;
            const TpmNvError re = p.rbac_counter_ensure(p.ctx, &rbac_value);
            if (re == TpmNvError::None)
            {
                meta.rbac_counter_bound = true;
                meta.rbac_counter_base = rbac_value;
            }
            else if (anchor == CounterAnchor::Absent && rbac_anchor == CounterAnchor::Absent &&
                     (re == TpmNvError::AuthFailed || re == TpmNvError::NvSpaceExhausted))
            {
                meta.rbac_counter_bound = false;
                meta.rbac_counter_base = 0;
            }
            else
            {
                crypto::VolatileZero(irk, sizeof(irk));
                return SealProvisionResult::CounterUnavailable;
            }
        }
    }

    u8 file[kSealKeyFileBytes];
    EncodeMeta(meta, file);
    bool sealed = false;
    if (mode == SealMode::Tpm)
    {
        SealedBlob blob{};
        if (p.tpm_seal(p.ctx, kSealPcrMask, irk, static_cast<u16>(kIrkBytes), &blob) && blob.pcr_mask == kSealPcrMask &&
            blob.private_len != 0 && blob.private_len <= wire::kMaxPrivateBlobBytes && blob.public_len != 0 &&
            blob.public_len <= wire::kMaxPublicBlobBytes)
        {
            PutU32(file + kOffPcrMask, blob.pcr_mask);
            PutU16(file + kOffPrivLen, blob.private_len);
            PutU16(file + kOffPubLen, blob.public_len);
            Copy(file + kOffPriv, blob.private_blob, blob.private_len);
            Copy(file + kOffPub, blob.public_blob, blob.public_len);
            sealed = true;
        }
    }
    else
    {
        const u32 target_mem = PassphraseTargetMemoryKib(p);
        PutU32(file + kOffKdfMemory, target_mem);
        PutU32(file + kOffKdfTime, kPassKdfTimeCost);
        PutU32(file + kOffKdfLanes, kPassKdfParallelism);
        Copy(file + kOffSalt, salt, kPassSaltBytes);
        Copy(file + kOffNonce, nonce, kNonceBytes);
        u8 kek[kKeyBytes];
        if (DeriveKek(passphrase, passphrase_len, file + kOffSalt, target_mem, kPassKdfTimeCost, kPassKdfParallelism,
                      kek))
        {
            sealed = ChaCha20Poly1305Encrypt(kek, file + kOffNonce, file, kOffWrapped, irk, kIrkBytes,
                                             file + kOffWrapped, file + kOffWrapTag);
            if (!sealed)
                crypto::VolatileZero(file, sizeof(file));
        }
        crypto::VolatileZero(kek, sizeof(kek));
    }
    if (!sealed)
    {
        crypto::VolatileZero(irk, sizeof(irk));
        return SealProvisionResult::SealFailed;
    }
    ComputeMac(irk, file, file + kOffMac);

    // Stage, then rename: a crash leaves either no SEALKEY.DAT (the next
    // boot provisions again over the stale staging copy) or a whole one.
    const bool written = p.write_file(p.ctx, kSealKeyStaging, file, kSealKeyFileBytes) &&
                         p.rename_over(p.ctx, kSealKeyStaging, kSealKeyPath);
    if (!written)
    {
        crypto::VolatileZero(irk, sizeof(irk));
        return SealProvisionResult::WriteFailed;
    }
    out->meta = meta;
    SealDeriveKey(irk, binding.install_id, SealKeyPurpose::AuthStore, out->k_auth);
    SealDeriveKey(irk, binding.install_id, SealKeyPurpose::RbacStore, out->k_rbac);
    out->epoch = 0;
    out->epoch_known = false;
    crypto::VolatileZero(irk, sizeof(irk));
    return SealProvisionResult::Provisioned;
}

SealUnlockResult SealKeyUnlockBytes(const SealPlatform& p, const u8* file, u32 len, const char* passphrase,
                                    u32 passphrase_len, const SealBinding& binding, SealUnlocked* out)
{
    if (out == nullptr)
        return SealUnlockResult::Malformed;
    SealUnlockedWipe(out);
    if (!KeyFileWellFormed(file, len))
        return SealUnlockResult::Malformed;
    const SealUnlockResult anchor = CheckAnchor(p, file);
    if (anchor != SealUnlockResult::Unlocked)
        return anchor;
    return UnlockChecked(p, file, passphrase, passphrase_len, binding, out);
}

SealUnlockResult SealKeyUnlock(const SealPlatform& p, const SealBinding& binding, SealPassphrasePrompt prompt,
                               void* prompt_ctx, SealUnlocked* out, u32* out_attempts)
{
    if (out_attempts != nullptr)
        *out_attempts = 0;
    if (out == nullptr)
        return SealUnlockResult::Malformed;
    SealUnlockedWipe(out);
    u8 file[kSealKeyFileBytes];
    u32 len = 0;
    const SealFileRead rd = p.read_file(p.ctx, kSealKeyPath, file, sizeof(file), &len);
    if (rd == SealFileRead::Absent)
        return SealUnlockResult::NoKeyFile;
    if (rd != SealFileRead::Ok)
        return SealUnlockResult::ReadError;
    SealMode mode{};
    if (!SealKeyFileMode(file, len, &mode))
        return SealUnlockResult::Malformed;
    const SealUnlockResult anchor = CheckAnchor(p, file);
    if (anchor != SealUnlockResult::Unlocked)
        return anchor; // before any unseal or prompt
    if (mode == SealMode::Tpm)
        return UnlockChecked(p, file, nullptr, 0, binding, out);
    if (prompt == nullptr)
        return SealUnlockResult::NeedPassphrase;

    SealUnlockResult last = SealUnlockResult::NeedPassphrase;
    char pass[kPassphraseMaxChars + 1];
    u8 irk[kIrkBytes];
    crypto::ScopeWipe wipe_irk{irk, sizeof(irk)};
    for (u32 attempt = 1; attempt <= kPassphraseMaxAttempts; ++attempt)
    {
        u32 pass_len = 0;
        const bool got = prompt(prompt_ctx, attempt, pass, sizeof(pass), &pass_len);
        if (!got)
        {
            crypto::VolatileZero(pass, sizeof(pass));
            break; // timeout / no input: stop asking this boot
        }
        if (out_attempts != nullptr)
            *out_attempts = attempt;
        // Over-long input is a wrong attempt (never truncated into a prefix).
        last = (pass_len > kPassphraseMaxChars) ? SealUnlockResult::WrongPassphrase
                                                : UnlockChecked(p, file, pass, pass_len, binding, out, irk);
        if (last == SealUnlockResult::Unlocked)
            MaybeRewrapPassphraseKeyFile(p, file, irk, pass, pass_len);
        crypto::VolatileZero(pass, sizeof(pass));
        if (last != SealUnlockResult::WrongPassphrase)
            break; // unlocked, or a failure another passphrase cannot fix
    }
    return last;
}

} // namespace duetos::security::seal
