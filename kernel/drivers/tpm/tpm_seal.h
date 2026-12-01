#pragma once

#include "crypto/sha256.h"
#include "drivers/tpm/tpm_wire.h"
#include "util/types.h"

/*
 * DuetOS — TPM 2.0 sealing payload & PCR policy digest builder.
 *
 * FREESTANDING on purpose: no kernel globals, no MMIO, no allocation —
 * shared verbatim between `kernel/drivers/tpm/tpm.cpp` and the hosted
 * tests in `tests/host/test_tpm_seal_marshal.cpp`.
 *
 * Policy digest derivation matches TCG TPM 2.0 Library Part 3 §23.7
 * (`TPM2_PolicyPCR`, rev 1.59):
 *   1. `pcrDigest = SHA256(PCR[i_0] || PCR[i_1] || ...)` in ascending
 *      PCR index order for all set bits in `pcr_mask` (0..23).
 *   2. `policyDigest' = SHA256(policyDigest || TPM_CC_PolicyPCR ||
 *                             TPML_PCR_SELECTION || pcrDigest)`
 *      starting from 32 zero bytes on a fresh trial/policy session.
 *
 * Sealing-only rule: this header deals strictly in local secret sealing
 * (`TPM2_CreatePrimary`, `TPM2_Create`, `TPM2_Load`, `TPM2_Unseal`,
 * `TPM2_StartAuthSession`, `TPM2_PolicyPCR`). Identity/attestation
 * operations remain permanently excluded by `tpm_wire.h`.
 */

namespace duetos::drivers::tpm
{

/// Sealed object exported by `TpmSeal` and consumed by `TpmUnseal`.
/// Plain aggregate with no default member initializers so it remains
/// trivially copyable / compatible with `core::Result<T>`.
struct SealedBlob
{
    u32 pcr_mask;
    u16 private_len;
    u16 public_len;
    u8 private_blob[wire::kMaxPrivateBlobBytes];
    u8 public_blob[wire::kMaxPublicBlobBytes];
};

/// Count set bits in `pcr_mask` within [0, wire::kPcrCount).
/// Returns 0 if `pcr_mask == 0` or any bit >= wire::kPcrCount is set.
inline constexpr u32 PopcountPcrMask(u32 pcr_mask)
{
    if (pcr_mask == 0 || (pcr_mask >> wire::kPcrCount) != 0)
        return 0;
    u32 count = 0;
    for (u32 bit = 0; bit < wire::kPcrCount; ++bit)
    {
        if ((pcr_mask & (1u << bit)) != 0)
            ++count;
    }
    return count;
}

/// Compute the composite SHA-256 PCR digest (`pcrDigest`) ove
/// `digest_count` PCR values supplied in ascending PCR index order fo
/// the bits selected by `pcr_mask`.
inline bool ComputePcrCompositeDigest(u32 pcr_mask, const u8 (*pcr_digests)[wire::kSha256DigestSize], u32 digest_count,
                                      u8 out_composite[wire::kSha256DigestSize])
{
    const u32 expected = PopcountPcrMask(pcr_mask);
    if (expected == 0 || digest_count != expected || pcr_digests == nullptr || out_composite == nullptr)
        return false;

    crypto::Sha256Ctx ctx;
    crypto::Sha256Init(ctx);
    for (u32 i = 0; i < digest_count; ++i)
        crypto::Sha256Update(ctx, pcr_digests[i], wire::kSha256DigestSize);
    crypto::Sha256Final(ctx, out_composite);
    return true;
}

/// Compute the TPM 2.0 `TPM2_PolicyPCR` session `policyDigest` in
/// software, matching a `TPM2_StartAuthSession(TPM_SE_TRIAL)` followed
/// by `TPM2_PolicyPCR(pcr_mask, composite_pcr_digest)`.
///
/// When `prior_policy_digest` is nullptr, starts from an all-zero
/// 32-byte digest (the initial state of a fresh session).
inline bool ComputePcrPolicyDigest(u32 pcr_mask, const u8 composite_pcr_digest[wire::kSha256DigestSize],
                                   u8 out_policy_digest[wire::kSha256DigestSize],
                                   const u8* prior_policy_digest = nullptr)
{
    if (PopcountPcrMask(pcr_mask) == 0 || composite_pcr_digest == nullptr || out_policy_digest == nullptr)
        return false;

    u8 initial_zero[wire::kSha256DigestSize] = {};
    const u8* prev = (prior_policy_digest != nullptr) ? prior_policy_digest : initial_zero;

    u8 cc_be[4] = {
        static_cast<u8>((wire::kCcPolicyPcr >> 24) & 0xFFu),
        static_cast<u8>((wire::kCcPolicyPcr >> 16) & 0xFFu),
        static_cast<u8>((wire::kCcPolicyPcr >> 8) & 0xFFu),
        static_cast<u8>(wire::kCcPolicyPcr & 0xFFu),
    };

    u8 pcr_select_wire[wire::kPcrSelectionWireBytes] = {};
    wire::Writer sel_writer(pcr_select_wire, sizeof(pcr_select_wire));
    wire::WritePcrSelection(sel_writer, pcr_mask);
    if (sel_writer.Overflowed() || sel_writer.Length() != wire::kPcrSelectionWireBytes)
        return false;

    crypto::Sha256Ctx ctx;
    crypto::Sha256Init(ctx);
    crypto::Sha256Update(ctx, prev, wire::kSha256DigestSize);
    crypto::Sha256Update(ctx, cc_be, sizeof(cc_be));
    crypto::Sha256Update(ctx, pcr_select_wire, sizeof(pcr_select_wire));
    crypto::Sha256Update(ctx, composite_pcr_digest, wire::kSha256DigestSize);
    crypto::Sha256Final(ctx, out_policy_digest);
    return true;
}

} // namespace duetos::drivers::tpm
