#pragma once

#include "drivers/tpm/tpm_nv.h"
#include "drivers/tpm/tpm_seal.h"
#include "util/types.h"

/*
 * DuetOS - sealed install root key (IRK) and the durable auth store
 * (sealing lane, slice 4; design: wiki/security/Sealing.md).
 *
 * FREESTANDING on purpose: no kernel globals, no FAT32, no TPM driver, no
 * console. Every effect goes through a caller-supplied `SealPlatform`, so
 * tests/host/test_seal_key_s4.cpp drives provisioning, unlock, the store's
 * epoch/counter rules and every crash window against a fake disk and TPM.
 * The kernel binds the platform in security/seal_boot.cpp.
 *
 * Files (root of the install-recorded system volume, fs/system_volume.h;
 * all system-reserved, fs/system_reserved.h):
 *   SEALKEY.DAT  the IRK, protected one of two ways (owner decision 1):
 *                  Tpm        TPM2_Seal under PolicyPCR(kSealPcrMask);
 *                  Passphrase Argon2id(passphrase) -> KEK, ChaCha20-Poly1305
 *                             wrap of the IRK (no TPM on the machine).
 *                plus metadata authenticated under K_meta = HKDF(IRK):
 *                mode, counter_bound, counter_base, the system volume's
 *                identity and install id. A copy on another volume, a
 *                flipped counter_bound bit or a swapped TPM blob fails.
 *   AUTH.DUE     the account table, ChaCha20-Poly1305 under K_auth =
 *                HKDF(IRK), with a u64 epoch inside the authenticated
 *                header. AUTH.DUE.tmp is the staged next version.
 *
 * Rollback rule (binding constraint from the w2t Mythos review):
 *   save:  write AUTH.DUE.tmp with epoch = counter + 1, flush,
 *          TPM2_NV_Increment, rename over AUTH.DUE.
 *   load:  accept ONLY epoch == counter (AUTH.DUE, or an AEAD-valid
 *          AUTH.DUE.tmp, which is then committed). Never counter - 1.
 *   counter_bound (recorded inside the authenticated metadata at
 *   provisioning): any counter error at load or save -> RAM-only.
 *   counter_bound = false (no TPM, or the TPM refused NV_DefineSpace -
 *   typical with a Windows-set owner password): epoch lives in the file
 *   only, no rollback protection, and the boot shows a visible warning.
 *
 * TPM anchor (a bound store never reads as unbound): the metadata MAC key
 * comes from the IRK the same file delivers, so the MAC proves only that
 * the file is self-consistent; whoever can write the disk can build a whole
 * new SEALKEY.DAT around his own IRK. What he cannot forge is the TPM's NV
 * state. Once the DuetOS rollback counter exists on this TPM:
 *   - an unbound key file (Passphrase mode, or Tpm mode without the flag)
 *     is refused before any unseal or prompt (SealUnlockResult::Downgraded);
 *   - a missing SEALKEY.DAT is not re-provisioned silently
 *     (SealProvisionResult::CounterExists); only an explicit operator
 *     re-provision does it;
 *   - a missing AUTH.DUE with the counter past counter_base reads as
 *     RolledBack (SealEpochDecide), never as a fresh start.
 * Provisioning writes SEALKEY.DAT only when it is absent; best-effort
 * passphrase KDF re-wrap preserves counter_bound (false in passphrase mode),
 * so counter_bound cannot flip on a live install.
 * Limits (wiki/security/Sealing.md "Known limits"): with no TPM, or the TPM
 * disabled in firmware, nothing anchors the files. Anyone who can use this
 * TPM's owner hierarchy (an empty owner password: another OS booted here)
 * can undefine the counter, or TPM2_Create an object under the same PCR
 * policy and forge a bound key file plus a store whose epoch equals the
 * counter: TPM sealing keeps the existing IRK secret, it does not make a
 * replaced key file authentic against that attacker.
 *
 * Unseal failure, wrong passphrase, tampering, counter error: the caller
 * runs RAM-only and keeps every file (owner decision 2); nothing here ever
 * deletes or overwrites SEALKEY.DAT or an AUTH.DUE it could not open, and
 * nothing ever falls back to an unsealed store.
 *
 * Secrets: the IRK, KEK, subkeys and plaintexts are wiped before every
 * return (crypto::VolatileZero). No function here logs anything.
 *
 * Thread safety: none needed inside; the kernel caller serialises every
 * call (auth's persist mutex). No allocation except Argon2id's scratch
 * (KMalloc, inside Argon2idDerive); the store paths take a caller-owned
 * SealScratch (~8 KiB) so no kernel stack holds two store images.
 */

namespace duetos::security::seal
{

inline constexpr char kSealKeyPath[] = "/SEALKEY.DAT";
inline constexpr char kSealKeyStaging[] = "/SEALKEY.DAT.tmp";
inline constexpr char kStorePath[] = "/AUTH.DUE";
inline constexpr char kStoreStaging[] = "/AUTH.DUE.tmp";
inline constexpr char kRbacStorePath[] = "/RBAC.DUE";
inline constexpr char kRbacStoreStaging[] = "/RBAC.DUE.tmp";

inline constexpr u32 kIrkBytes = 32;
inline constexpr u32 kKeyBytes = 32;
inline constexpr u32 kInstallIdBytes = 16;
inline constexpr u32 kVolumeIdBytes = 16;

/// PCRs the IRK is sealed to (design (A)): firmware code (0), option ROM
/// code (2), boot manager code (4), Secure Boot policy (7), DuetOS build
/// identity (10). 11 (cmdline) changes on every slot flip and 8/9 (GRUB)
/// are excluded by owner decision 3. A kernel update changes PCR 10, so
/// it needs the slice-7 re-seal.
inline constexpr u32 kSealPcrMask = (1u << 0) | (1u << 2) | (1u << 4) | (1u << 7) | (1u << 10);

/// Passphrase KDF (Argon2id, RFC 9106; Owner Decision #7).
/// Default is 64 MiB (65536 KiB) / t=3 / p=1 via the page-backed matrix in
/// argon2id.cpp; under a boot-self-test hypervisor build or low RAM
/// (< 128 MiB free) the floor is 16 MiB (16384 KiB), never lower.
/// Decode accepts legacy 1024 KiB / t>=3 files so they still unlock and
/// re-wrap upward on unlock via SealKeyUnlock; crafted files outside the
/// [min, max] bounds are rejected.
inline constexpr u32 kPassKdfMemoryKib = 65536;
inline constexpr u32 kPassKdfFloorMemoryKib = 16384;
inline constexpr u32 kPassKdfTimeCost = 3;
inline constexpr u32 kPassKdfParallelism = 1;
inline constexpr u32 kPassKdfMinMemoryKib = 1024;
inline constexpr u32 kPassKdfMinTimeCost = 3;
inline constexpr u32 kPassKdfMaxTimeCost = 32;
inline constexpr u32 kPassSaltBytes = 16;
inline constexpr u32 kPassphraseMinChars = 8;
inline constexpr u32 kPassphraseMaxChars = 128;
/// Wrong passphrases accepted per boot before the boot goes RAM-only.
inline constexpr u32 kPassphraseMaxAttempts = 5;

/// SEALKEY.DAT is exactly this many bytes (version 1).
inline constexpr u32 kSealKeyFileBytes = 968;
inline constexpr u32 kSealKeyVersion = 1;
/// AUTH.DUE: 40-byte header + ciphertext + 16-byte tag.
inline constexpr u32 kStoreVersion = 3;
inline constexpr u32 kStoreHeaderBytes = 40;
inline constexpr u32 kStoreTagBytes = 16;
inline constexpr u32 kStoreMaxPayloadBytes = 4096;
inline constexpr u32 kStoreMaxFileBytes = kStoreHeaderBytes + kStoreMaxPayloadBytes + kStoreTagBytes;

enum class SealMode : u32
{
    Tpm = 1,
    Passphrase = 2,
};

/// What the IRK is bound to: the system volume (fs::SystemVolumeIdentity
/// kind + id) and the install id from its SYSVOL.DAT record.
struct SealBinding
{
    u32 volume_kind;
    u8 volume_id[kVolumeIdBytes];
    u8 install_id[kInstallIdBytes];
};

/// Authenticated metadata of SEALKEY.DAT.
struct SealKeyMeta
{
    SealMode mode;
    bool counter_bound;
    u64 counter_base; // AUTH NV counter value right after provisioning (0 when unbound)
    bool rbac_counter_bound;
    u64 rbac_counter_base; // RBAC NV counter value right after provisioning (0 when unbound)
    SealBinding binding;
};

/// Live state after a successful unlock. Owns key material: wipe with
/// SealUnlockedWipe. `epoch` is the committed store epoch (== the NV
/// counter when counter_bound); SealStoreLoad / SealStoreSave keep it.
struct SealUnlocked
{
    SealKeyMeta meta;
    u8 k_auth[kKeyBytes];
    u8 k_rbac[kKeyBytes];
    u64 epoch;
    bool epoch_known; // false until SealStoreLoad decided the epoch
};

void SealUnlockedWipe(SealUnlocked* s);

enum class SealFileRead : u8
{
    Absent,
    Ok,
    Error, // present but unreadable, too large, or the volume failed
};

enum class SealTpmUnseal : u8
{
    Ok,
    PolicyMismatch, // the TPM refused: PCRs differ from the sealing policy
    Error,
};

/// Platform operations. Every pointer must be non-null. File paths are the
/// constants above, relative to the system volume root.
struct SealPlatform
{
    void* ctx;
    SealFileRead (*read_file)(void* ctx, const char* path, u8* out, u32 cap, u32* out_len);
    /// Create or replace `path` with exactly `data`, read it back and flush
    /// before returning true. A device with no flush command counts as
    /// flushed (the kernel binding warns; see seal_boot.cpp "no barrier").
    bool (*write_file)(void* ctx, const char* path, const u8* data, u32 len);
    /// Rename `from` over `to` (replacing it) and flush.
    bool (*rename_over)(void* ctx, const char* from, const char* to);
    bool (*remove_file)(void* ctx, const char* path);
    bool (*tpm_present)(void* ctx);
    bool (*tpm_seal)(void* ctx, u32 pcr_mask, const u8* secret, u16 len, drivers::tpm::SealedBlob* out);
    SealTpmUnseal (*tpm_unseal)(void* ctx, const drivers::tpm::SealedBlob& blob, u8* out, u32 cap, u16* out_len);
    drivers::tpm::TpmNvError (*counter_ensure)(void* ctx, u64* out_value);
    drivers::tpm::TpmNvError (*counter_read)(void* ctx, u64* out_value);
    drivers::tpm::TpmNvError (*counter_increment)(void* ctx, u64* out_value);
    /// Fill `out` with `len` bytes from a CSPRNG seeded from a hardware
    /// source. Returns false, leaving `out` unspecified, when no seeded
    /// randomness is available: the caller then refuses to make a root
    /// key, salt or nonce (a TSC-seeded DRBG is modelable, and a repeated
    /// nonce under one key reuses the ChaCha20 keystream).
    bool (*random)(void* ctx, u8* out, u32 len);
    /// Optional: RBAC rollback counter (kNvIndexRbacRollbackCounter) used at
    /// provisioning/unlock so SEALKEY.DAT records its authenticated base and
    /// refuses a downgraded key file lacking kFlagRbacCounterBound.
    drivers::tpm::TpmNvError (*rbac_counter_ensure)(void* ctx, u64* out_value) = nullptr;
    drivers::tpm::TpmNvError (*rbac_counter_read)(void* ctx, u64* out_value) = nullptr;
    /// Optional: target Argon2id memory (KiB) for passphrase-mode provisioning
    /// and re-wrap. Clamped to [kPassKdfFloorMemoryKib, kArgon2idMaxMemKib].
    /// Defaults to kPassKdfMemoryKib when null.
    u32 (*pass_kdf_target_memory_kib)(void* ctx) = nullptr;
};

// --- Key derivation -------------------------------------------------------

enum class SealKeyPurpose : u8
{
    Meta,      // SEALKEY.DAT metadata MAC
    AuthStore, // AUTH.DUE AEAD
    RbacStore, // RBAC.DUE AEAD
};

/// HKDF-SHA256(salt = install_id, ikm = IRK, info = "duetos/seal/v1/<purpose>").
void SealDeriveKey(const u8 irk[kIrkBytes], const u8 install_id[kInstallIdBytes], SealKeyPurpose purpose,
                   u8 out[kKeyBytes]);

// --- Provisioning ---------------------------------------------------------

enum class SealProvisionResult : u8
{
    Provisioned,
    AlreadyProvisioned, // SEALKEY.DAT exists (or could not be ruled out): untouched
    CounterExists,      // no SEALKEY.DAT but the TPM holds the rollback counter
    NoTpmNoPassphrase,  // Passphrase mode requested without a valid passphrase
    TpmUnavailable,     // Tpm mode requested, no TPM
    CounterUnavailable, // TPM counter failed transiently / foreign Index: retry next boot
    SealFailed,         // TPM2_Seal or the passphrase KDF failed
    WriteFailed,        // SEALKEY.DAT could not be written + verified
    NoEntropy,          // no seeded randomness for the IRK / salt / nonce: nothing written
};

/// Generate a fresh IRK and write SEALKEY.DAT, only when SEALKEY.DAT is
/// absent. The TPM anchor is read first: a rollback counter that already
/// exists means a key file was removed (or another install used this TPM),
/// so Tpm mode returns CounterExists unless `reprovision` (an explicit,
/// console-confirmed operator choice) is set, and Passphrase mode always
/// returns it (an unbound file would be refused at unlock). A counter state
/// that cannot be read refuses (CounterUnavailable). Tpm mode then ensures
/// the counter; AuthFailed or NvSpaceExhausted (the TPM refuses
/// NV_DefineSpace) provisions with counter_bound = false, any other error
/// refuses. Passphrase mode is always counter_bound = false. Every random
/// draw (IRK, passphrase salt and wrap nonce) happens before the counter is
/// ensured and must succeed, or nothing is written and the TPM is untouched
/// (NoEntropy; the next boot tries again). On Provisioned, `out` holds the
/// unlocked state (epoch unknown until SealStoreLoad).
SealProvisionResult SealKeyProvision(const SealPlatform& p, SealMode mode, const char* passphrase, u32 passphrase_len,
                                     const SealBinding& binding, SealUnlocked* out, bool reprovision = false);

// --- Unlock ---------------------------------------------------------------

enum class SealUnlockResult : u8
{
    Unlocked,
    NoKeyFile,       // SEALKEY.DAT absent
    ReadError,       // SEALKEY.DAT present but unreadable
    Malformed,       // wrong size / magic / version / reserved bytes / KDF params
    NoTpm,           // Tpm-mode file, no TPM present
    PolicyMismatch,  // the TPM refused to unseal (PCRs changed)
    TpmError,        // TPM failure during unseal
    WrongPassphrase, // AEAD unwrap failed
    NeedPassphrase,  // Passphrase-mode file and no passphrase supplied
    Tampered,        // IRK recovered but the metadata MAC fails
    WrongVolume,     // authenticated binding names another volume / install
    Downgraded,      // unbound key file, but this TPM holds the rollback counter
    AnchorUnknown,   // unbound key file, and the TPM counter state could not be read
};

/// Header peek: the protection mode of SEALKEY.DAT bytes (false when the
/// bytes cannot be a version-1 key file).
bool SealKeyFileMode(const u8* file, u32 len, SealMode* out_mode);

/// Unlock from SEALKEY.DAT bytes already read by the caller. `passphrase`
/// is used (and required) only in Passphrase mode. An unbound file is
/// checked against the TPM anchor before anything is unsealed.
SealUnlockResult SealKeyUnlockBytes(const SealPlatform& p, const u8* file, u32 len, const char* passphrase,
                                    u32 passphrase_len, const SealBinding& binding, SealUnlocked* out);

/// Reads one passphrase into `out` (capacity kPassphraseMaxChars + 1,
/// NUL-terminated). Returns false on timeout / empty input / Ctrl-C (the
/// caller stops asking). Over-long input reports `*out_len` >
/// kPassphraseMaxChars and counts as a wrong attempt. `attempt` is 1-based.
using SealPassphrasePrompt = bool (*)(void* ctx, u32 attempt, char* out, u32 cap, u32* out_len);

/// Read SEALKEY.DAT and unlock it. The TPM anchor check runs before any
/// prompt (a substituted passphrase file never stalls the boot on a TPM
/// machine that holds the counter). Passphrase mode asks `prompt` up to
/// kPassphraseMaxAttempts times; each wrong answer counts, a false return
/// from the prompt stops at once. The passphrase buffer is wiped after
/// every attempt. `*out_attempts` = passphrases tried.
SealUnlockResult SealKeyUnlock(const SealPlatform& p, const SealBinding& binding, SealPassphrasePrompt prompt,
                               void* prompt_ctx, SealUnlocked* out, u32* out_attempts);

/// Constant-time equality of two passphrase entries (confirmation).
bool SealPassphraseEqual(const char* a, u32 a_len, const char* b, u32 b_len);

// --- Store ----------------------------------------------------------------

/// One AUTH.DUE / AUTH.DUE.tmp as read and opened.
struct SealStoreCandidate
{
    bool present;
    bool valid; // AEAD verified under K_auth
    u64 epoch;  // meaningful when valid
};

enum class SealEpochVerdict : u8
{
    UseMain,      // AUTH.DUE is current; discard any AUTH.DUE.tmp
    CommitStaged, // AUTH.DUE.tmp is current (torn save): rename it over AUTH.DUE
    NoStore,      // no store has been committed yet
    RolledBack,   // a store exists but none matches the counter (replay / deletion)
    Unreadable,   // a store exists and none authenticates
    CounterError, // counter_bound and the counter could not be read
};

/// The acceptance matrix (pure). `counter_ok` / `counter` are the NV read
/// (ignored when !counter_bound).
SealEpochVerdict SealEpochDecide(const SealStoreCandidate& main, const SealStoreCandidate& staged, bool counter_bound,
                                 bool counter_ok, u64 counter, u64 counter_base);

/// Working buffers for the store paths (caller-owned; heap or BSS, never a
/// kernel stack). Holds plaintext while in use and is wiped before return.
struct SealScratch
{
    u8 file[kStoreMaxFileBytes];
    u8 plain[kStoreMaxPayloadBytes];
};

enum class SealStoreLoadResult : u8
{
    Ok,
    NoStore,
    Unreadable,
    RolledBack,
    CounterError,
    IoError,
};

/// Read AUTH.DUE (+ .tmp), apply SealEpochDecide, finish a torn save
/// (commit .tmp) and drop a stale .tmp. On Ok writes the plaintext payload.
/// Sets s->epoch / epoch_known on Ok, NoStore, RolledBack and Unreadable:
/// after the last two the caller must refuse ordinary saves (auth's
/// persistence block) and allow only an explicit admin replace, which
/// commits counter + 1 over the kept files. CounterError / IoError leave
/// the epoch unknown, so every save fails.
SealStoreLoadResult SealStoreLoad(const SealPlatform& p, SealUnlocked* s, SealScratch* scratch, u8* plain, u32 cap,
                                  u32* out_len);

enum class SealStoreSaveResult : u8
{
    Saved,
    EpochUnknown, // SealStoreLoad has not decided the epoch (or failed)
    CounterError, // counter_bound: read/increment failed or moved unexpectedly
    WriteFailed,  // staging write or the final rename failed
    NoEntropy,    // no seeded randomness for the nonce: nothing written, epoch kept
};

/// Seal `plain` and commit it with the rollback order above. The nonce is
/// drawn before anything is staged; NoEntropy touches no file and no
/// counter, so a later save (after a hardware RNG seeds the pool) works.
SealStoreSaveResult SealStoreSave(const SealPlatform& p, SealUnlocked* s, SealScratch* scratch, const u8* plain,
                                  u32 len);

/// Envelope helpers (exposed for tests). Encode: false on bad sizes.
bool SealStoreEncode(const u8 k_auth[kKeyBytes], u64 epoch, const u8 nonce[12], const u8* plain, u32 len, u8* out,
                     u32 cap, u32* out_len);
/// Decode: false on malformed / unauthenticated input; `plain` untouched then.
bool SealStoreDecode(const u8 k_auth[kKeyBytes], const u8* in, u32 in_len, u64* out_epoch, u8* plain, u32 cap,
                     u32* out_len);

// --- Durable RBAC store (RBAC.DUE) ----------------------------------------

/// Per-boot state for RBAC.DUE (separate TPM NV rollback counter from AUTH.DUE;
/// its authenticated counter_base lives in SealUnlocked::meta.rbac_counter_base).
struct SealRbacStoreState
{
    u64 epoch;
    bool epoch_known;
};

/// Read RBAC.DUE (+ .tmp) under `unlocked.k_rbac`, apply SealEpochDecide against
/// the RBAC rollback counter (`rbac_p.counter_*`), finish a torn save, and drop
/// a stale .tmp.
SealStoreLoadResult SealRbacStoreLoad(const SealPlatform& rbac_p, const SealUnlocked& unlocked,
                                      SealRbacStoreState* state, SealScratch* scratch, u8* plain, u32 cap,
                                      u32* out_len);

/// Seal `plain` under `unlocked.k_rbac` and commit RBAC.DUE with stage ->
/// NV_Increment -> rename ordering. Draws the nonce before touching disk or TPM.
SealStoreSaveResult SealRbacStoreSave(const SealPlatform& rbac_p, const SealUnlocked& unlocked,
                                      SealRbacStoreState* state, SealScratch* scratch, const u8* plain, u32 len);

/// RBAC.DUE envelope helpers (exposed for tests).
bool SealRbacStoreEncode(const u8 k_rbac[kKeyBytes], u64 epoch, const u8 nonce[12], const u8* plain, u32 len, u8* out,
                         u32 cap, u32* out_len);
bool SealRbacStoreDecode(const u8 k_rbac[kKeyBytes], const u8* in, u32 in_len, u64* out_epoch, u8* plain, u32 cap,
                         u32* out_len);

} // namespace duetos::security::seal
