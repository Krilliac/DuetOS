#pragma once

#include "crypto/aes.h"
#include "crypto/aes_gcm.h"
#include "drivers/tpm/tpm_crb.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — ACPI TPM2 CRB/ACPI-Start Auto-Probe Adapter & PCR-Bound Full-Disk
 * Encryption (FDE) Key-Unseal Policy Engine.
 *
 * FREESTANDING by design: zero heap allocation, zero STL, zero floating-point,
 * zero direct MMIO pointer dereferences. All TPM register operations flow
 * through `CrbRegOps` and all sealed-envelope / PCR operations build on
 * `duetos::drivers::tpm::crb`.
 *
 * Security invariants:
 *   1. Hardware absence fail-closed: `TpmCrbProbeFromAcpiTable` rejects
 *      non-CRB ACPI start methods (`NonCrbMethod`), unbacked/wedged MMIO
 *      all-0xFF / all-0x00 responders (`NoResponder`), and CRB+ACPI-Start
 *      tables without a wired ACPI-Start hook (`MissingAcpiStartHook`).
 *   2. Sealing-only rule preserved: live hardware health checks emit only
 *      allow-listed `TPM2_GetRandom` commands through `CrbTransact`. Local
 *      `TPMS_ATTEST` quote checks run purely in memory over `CrbPcrBank`.
 *   3. Defense-in-depth key wrapping: a fresh 256-bit Volume Master Key (VMK)
 *      is sealed to the bound PCR policy digest via `SealEnvelope`, and the
 *      32-byte `root_fdek` is wrapped + AAD-authenticated with NIST SP 800-38D
 *      AES-256-GCM covering every metadata field (magic, version, policy
 *      flags, PCR mask, epoch, volume UUID, GCM nonce, and sealed VMK wire
 *      bytes).
 *   4. Mandatory scrubbing: every intermediate VMK, AES key schedule, GHASH
 *      state, envelope, and failed output buffer is wiped with `VolatileZero`
 *      / `ScopeWipe` on every exit path.
 */

namespace duetos::drivers::tpm::crb
{

// ---------------------------------------------------------------------------
// ACPI "TPM2" CRB / ACPI-Start auto-probe adapter
// ---------------------------------------------------------------------------

enum class CrbAcpiProbeStatus : u8
{
    ReadyCrb = 0u,             // CRB MMIO (start_method = 7) probed & responder verified
    ReadyCrbAcpiStart = 1u,    // CRB + ACPI Start (start_method = 8) probed & hook verified
    NonCrbMethod = 2u,         // Valid ACPI TPM2 table, but start_method is non-CRB (FIFO/TIS/SMC)
    MissingAcpiStartHook = 3u, // CRB + ACPI Start requested, but ops.acpi_start_hook is nullptr
    NoResponder = 4u,          // CRB MMIO read all-0xFF / all-0x00 or absent VID/DID
    InvalidTable = 5u,         // Malformed, truncated, or bad-checksum ACPI TPM2 table
    HardwareFault = 6u,        // Probe timeout, corrupt CRB geometry, or non-CRB INTF_ID type
};

/// Result of `TpmCrbProbeFromAcpiTable`.
/// Plain aggregate (no default member initializers) so it stays trivially copyable.
struct CrbAcpiProbeResult
{
    CrbAcpiProbeStatus status;
    AcpiTpm2Info acpi;
    CrbDeviceInfo device;
    bool present;
    bool uses_acpi_start;
    bool acpi_start_hook_ready;
};

/// Parse an ACPI "TPM2" table, verify it selects a CRB or CRB+ACPI-Start
/// method (rejecting non-CRB methods cleanly with `CrbAcpiProbeStatus::NonCrbMethod`
/// and `ErrorCode::Unsupported`), confirm a live CRB responder via `CrbProbe`
/// (failing closed on all-0xFF / all-0x00 with `NoResponder` / `NoDevice`),
/// and verify `ops.acpi_start_hook != nullptr` whenever `UsesAcpiStartMethod`
/// is true (`MissingAcpiStartHook` / `NotReady`).
::duetos::core::Result<void> TpmCrbProbeFromAcpiTable(const u8* tpm2_table, usize len, const CrbRegOps& ops,
                                                      CrbAcpiProbeResult* out, u32 poll_limit = kDefaultPollLimit);

// ---------------------------------------------------------------------------
// Full-Disk Encryption (FDE) root-unlock metadata & policy engine
// ---------------------------------------------------------------------------

inline constexpr u32 kFdeHeaderMagic = 0x44464445u; // "DFDE"
inline constexpr u16 kFdeHeaderVersion = 1u;
inline constexpr u32 kFdeVolumeUuidBytes = 16u;
inline constexpr u32 kFdeRootKeyBytes = crypto::kAes256KeyBytes; // 32 bytes
inline constexpr u32 kFdeVmkBytes = crypto::kAes256KeyBytes;     // 32 bytes
inline constexpr u32 kFdeGcmNonceBytes = crypto::kGcmIvBytes;    // 12 bytes
inline constexpr u32 kFdeGcmTagBytes = crypto::kGcmTagBytes;     // 16 bytes

inline constexpr u32 kFdeSealedVmkMinWireBytes = kEnvelopeHeaderBytes + 1u + kDigestBytes;
inline constexpr u32 kFdeSealedVmkWireBytes = kEnvelopeHeaderBytes + kFdeVmkBytes + kDigestBytes;

// Canonical big-endian wire sizes:
//   magic(4) + version(2) + policy_flags(4) + pcr_mask(4) + epoch(8) +
//   volume_uuid(16) + gcm_nonce(12) + wrapped_fdek(32) + gcm_tag(16) +
//   sealed_vmk_len(2) = 100 fixed bytes + sealed_vmk_wire[sealed_vmk_len].
inline constexpr u32 kFdeHeaderFixedWireBytes = 100u;
inline constexpr u32 kFdeHeaderMinWireBytes = kFdeHeaderFixedWireBytes + kFdeSealedVmkMinWireBytes;
inline constexpr u32 kFdeHeaderMaxWireBytes = kFdeHeaderFixedWireBytes + kEnvelopeMaxWireBytes;

// Authenticated Associated Data (AAD) layout covered by AES-256-GCM:
//   magic(4) + version(2) + policy_flags(4) + pcr_mask(4) + epoch(8) +
//   volume_uuid(16) + gcm_nonce(12) + sealed_vmk_len(2) + sealed_vmk_wire[sealed_vmk_len].
inline constexpr u32 kFdeAadFixedBytes = 52u;
inline constexpr u32 kFdeAadMaxBytes = kFdeAadFixedBytes + kEnvelopeMaxWireBytes;

// FDE unlock policy bitmask (`FdeVolumeKeyHeader::policy_flags` and caller policy).
inline constexpr u32 kFdePolicyNone = 0u;
/// Explicitly permit PCR-bound sealed-envelope software fallback when TPM CRB
/// hardware is absent. Both header and caller must opt in; never implicit.
inline constexpr u32 kFdePolicyAllowSoftwareFallback = 1u << 0u;
/// Execute a live CRB health check (`TPM2_GetRandom` via `CrbTransact`) when
/// hardware TPM CRB is present during `FdeEvaluateAndUnlock`.
inline constexpr u32 kFdePolicyCheckCrbHealth = 1u << 1u;
/// Verify local in-memory `TPMS_ATTEST` quote consistency over `bank` and
/// `hdr.pcr_mask` during `FdeEvaluateAndUnlock`.
inline constexpr u32 kFdePolicyVerifyLocalQuote = 1u << 2u;
inline constexpr u32 kFdePolicyValidMask =
    kFdePolicyAllowSoftwareFallback | kFdePolicyCheckCrbHealth | kFdePolicyVerifyLocalQuote;

/// Recommended measured-boot PCR mask for FDE root-key sealing:
///   - PCR 0: SRTM / platform firmware
///   - PCR 4: Boot manager / kernel image
///   - PCR 7: Secure Boot policy state
///   - PCR 8: Bootloader / OS configuration
inline constexpr u32 kFdeRecommendedPcrMask = (1u << 0u) | (1u << 4u) | (1u << 7u) | (1u << 8u);

/// Diagnostic result of `FdeVerifyPcrPolicyGate`.
/// Plain aggregate (no default member initializers) so it stays trivially copyable.
struct FdePcrPolicyGateResult
{
    bool policy_matched;
    u32 evaluated_pcr_mask;
    u32 missing_required_pcrs;
    u8 expected_policy_digest[kDigestBytes];
    u8 actual_policy_digest[kDigestBytes];
};

/// On-disk FDE root-volume key header carrying a PCR-sealed VMK envelope and
/// AES-256-GCM wrapped 256-bit root disk encryption key (`root_fdek`).
/// Plain aggregate (no default member initializers) so it stays trivially copyable.
struct FdeVolumeKeyHeader
{
    u32 magic;
    u16 version;
    u16 sealed_vmk_len;
    u32 policy_flags;
    u32 pcr_mask;
    u64 epoch;
    u8 volume_uuid[kFdeVolumeUuidBytes];
    u8 gcm_nonce[kFdeGcmNonceBytes];
    u8 wrapped_fdek[kFdeRootKeyBytes];
    u8 gcm_tag[kFdeGcmTagBytes];
    u8 sealed_vmk_wire[kEnvelopeMaxWireBytes];
};

/// Constant-time NIST SP 800-38D AES-256-GCM authenticated encryption built on
/// `crypto::AesKeyExpand256` / `crypto::AesEncryptBlock`. Scrubs all internal
/// round keys and GHASH state before return.
bool FdeAesGcm256Encrypt(const u8 key[crypto::kAes256KeyBytes], const u8 iv[kFdeGcmNonceBytes], const u8* aad,
                         u32 aad_len, const u8* pt, u32 pt_len, u8* ct, u8 tag[kFdeGcmTagBytes]);

/// Constant-time NIST SP 800-38D AES-256-GCM authenticated decryption. Verifies
/// the 128-bit authentication tag BEFORE writing any byte to `pt`. On failure,
/// returns false without emitting partial plaintext.
bool FdeAesGcm256Decrypt(const u8 key[crypto::kAes256KeyBytes], const u8 iv[kFdeGcmNonceBytes], const u8* aad,
                         u32 aad_len, const u8* ct, u32 ct_len, const u8 tag[kFdeGcmTagBytes], u8* pt);

/// Serialize `hdr` into canonical big-endian wire format
/// (`kFdeHeaderFixedWireBytes + hdr.sealed_vmk_len` bytes).
::duetos::core::Result<u32> FdeEncodeHeader(const FdeVolumeKeyHeader& hdr, u8* out, u32 out_cap);

/// Parse and strictly validate a wire-encoded `FdeVolumeKeyHeader` (magic,
/// version, policy flag mask, PCR mask, exact length with zero trailing bytes,
/// and embedded `CrbSealedEnvelope` structure matching `hdr.pcr_mask`).
::duetos::core::Result<void> FdeDecodeHeader(const u8* buf, u32 len, FdeVolumeKeyHeader* out);

/// Provision a new FDE volume key header: derives a fresh 256-bit VMK and
/// 96-bit GCM nonce, seals the VMK to `bank`'s PCRs selected by `pcr_mask` via
/// `SealEnvelope`, and wraps + AAD-authenticates `root_fdek[32]` with
/// AES-256-GCM. Scrubs all temporary VMK and key-schedule buffers on exit.
///
/// Nonce-uniqueness requirement: both the VMK and 96-bit GCM nonce are derived
/// deterministically from `(tpm_master_key, volume_uuid, epoch, pcr_mask,
/// policy_flags, salt)`. Reusing `(volume_uuid, epoch, salt)` with a different
/// `root_fdek` causes deterministic AES-256-GCM nonce reuse under the same VMK,
/// which compromises GCM confidentiality and authenticity. Callers MUST supply
/// a fresh CSPRNG `salt` (and/or strictly advance `epoch`) on every re-key.
::duetos::core::Result<void> FdeProvisionRootKey(const CrbPcrBank& bank, u32 pcr_mask,
                                                 const u8 tpm_master_key[kDigestBytes],
                                                 const u8 salt[kEnvelopeSaltBytes],
                                                 const u8 root_fdek[kFdeRootKeyBytes], u64 epoch,
                                                 const u8 volume_uuid[kFdeVolumeUuidBytes], FdeVolumeKeyHeader* out_hdr,
                                                 u32 policy_flags = kFdePolicyNone);

/// Evaluate FDE unlock policy and unwrap `root_fdek[32]`:
///   1. Enforces a valid probed CRB TPM (`probe_res.present == true`), or
///      explicit dual-opt-in software fallback (`kFdePolicyAllowSoftwareFallback`
///      set in both `hdr.policy_flags` and `caller_policy_flags`).
///   2. Enforces anti-rollback `hdr.epoch >= min_epoch`.
///   3. Enforces `(hdr.pcr_mask & required_pcr_mask) == required_pcr_mask`.
///   4. Runs optional live CRB health check (`kFdePolicyCheckCrbHealth`) and/or
///      optional local quote check (`kFdePolicyVerifyLocalQuote`).
///   5. Unseals VMK via `UnsealEnvelope` (fails closed on PCR mismatch).
///   6. Authenticates metadata AAD and unwraps `root_fdek` via AES-256-GCM.
/// Zeroes `out_fdek` on any failure path and scrubs all intermediate key
/// buffers on every exit path.
::duetos::core::Result<void> FdeEvaluateAndUnlock(const CrbAcpiProbeResult& probe_res, const CrbRegOps* ops,
                                                  const CrbPcrBank& bank, const u8 tpm_master_key[kDigestBytes],
                                                  const FdeVolumeKeyHeader& hdr, u64 min_epoch, u32 required_pcr_mask,
                                                  u8 out_fdek[kFdeRootKeyBytes],
                                                  u32 caller_policy_flags = kFdePolicyNone,
                                                  u32 poll_limit = kDefaultPollLimit);

/// Extract the `TPM2_PolicyPCR` digest committed inside `hdr`'s sealed VMK
/// envelope. Fails closed with `Corrupt` on malformed header/envelope.
::duetos::core::Result<void> FdeExtractSealedPolicyDigest(const FdeVolumeKeyHeader& hdr,
                                                          u8 out_policy_digest[kDigestBytes]);

/// Explicit PCR-policy verification gate invoked before FDE root-key unseal.
/// Verifies:
///   1. `hdr` covers every bit in `required_pcr_mask` (e.g., PCR 0/4/7/8).
///   2. The embedded sealed VMK envelope structurally matches `hdr.pcr_mask`.
///   3. The live `TPM2_PolicyPCR` digest computed over `bank` matches the
///      sealed envelope's `policy_digest` (and `pinned_policy_digest` if
///      non-null) in constant time.
/// `pinned_policy_digest_len` is the byte length of `pinned_policy_digest`:
/// it must be exactly `kDigestBytes` (32) when the pointer is non-null and 0
/// when it is null; anything else is `InvalidArgument` (never a short or long
/// read of the caller's buffer).
/// Refuses with `PermissionDenied` on any PCR divergence before any key unseal.
::duetos::core::Result<void> FdeVerifyPcrPolicyGate(const CrbPcrBank& bank, const FdeVolumeKeyHeader& hdr,
                                                    u32 required_pcr_mask, const u8* pinned_policy_digest = nullptr,
                                                    u32 pinned_policy_digest_len = 0u,
                                                    FdePcrPolicyGateResult* out_diag = nullptr);

/// Variant of `FdeEvaluateAndUnlock` that additionally binds key release to an
/// externally pinned immutable/sealed `TPM2_PolicyPCR` digest (e.g. from a
/// verified `TpmSealedBaselineManifest`) and optionally returns gate diagnostics.
/// `pinned_policy_digest_len` follows the `FdeVerifyPcrPolicyGate` rule (32 when
/// non-null, 0 when null).
::duetos::core::Result<void> FdeEvaluateAndUnlockWithPinnedPolicy(
    const CrbAcpiProbeResult& probe_res, const CrbRegOps* ops, const CrbPcrBank& bank,
    const u8 tpm_master_key[kDigestBytes], const FdeVolumeKeyHeader& hdr, u64 min_epoch, u32 required_pcr_mask,
    const u8* pinned_policy_digest, u32 pinned_policy_digest_len, u8 out_fdek[kFdeRootKeyBytes],
    FdePcrPolicyGateResult* out_diag = nullptr, u32 caller_policy_flags = kFdePolicyNone,
    u32 poll_limit = kDefaultPollLimit);

/// Volatile-zero a 32-byte FDE key buffer.
void FdeScrubKey(u8 key[kFdeRootKeyBytes]);

/// Volatile-zero an `FdeVolumeKeyHeader` instance.
void FdeScrubHeader(FdeVolumeKeyHeader* hdr);

// ---------------------------------------------------------------------------
// Boot self-test
// ---------------------------------------------------------------------------

/// Exercise ACPI TPM2 CRB / CRB+ACPI-Start probing, absent-chip & non-CRB
/// rejections, FDE key provisioning + header codec + PCR-bound unlock,
/// evil-maid PCR tamper refusal, anti-rollback epoch refusal, and AES-256-GCM
/// ciphertext/AAD tamper refusal. Emits single-line
/// `[tpm-crb-fde-selftest] PASS (...)` or `FAIL` + probe 0x2103.
void TpmCrbFdeSelfTest();

} // namespace duetos::drivers::tpm::crb

namespace duetos::drivers::tpm
{
using crb::TpmCrbFdeSelfTest;
} // namespace duetos::drivers::tpm
