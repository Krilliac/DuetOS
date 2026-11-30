// test_tpm_seal_marshal.cpp — hosted unit test for TPM 2.0 seal/unseal
// wire marshalling, response unmarshalling, PCR policy digest derivation,
// and permanent identity/attestation command refusal.
//
// Covers:
//   kernel/drivers/tpm/tpm_wire.h — Build*/Parse* for StartAuthSession,
//                                   PolicyPCR, PolicyGetDigest,
//                                   CreatePrimary, CreateSealed, Load,
//                                   Unseal, FlushContext; CommandAllowed
//   kernel/drivers/tpm/tpm_seal.h — ComputePcrCompositeDigest,
//                                   ComputePcrPolicyDigest, PopcountPcrMask

#include "crypto_host_shims.h"
#include "host_test_helper.h"

#include "crypto/sha256.h"
#include "drivers/tpm/tpm_seal.h"
#include "drivers/tpm/tpm_wire.h"

using namespace duetos_host_test;
namespace tpm = duetos::drivers::tpm;
namespace wire = duetos::drivers::tpm::wire;

using duetos::u16;
using duetos::u32;
using duetos::u8;

namespace
{

u16 BeU16(const u8* p)
{
    return static_cast<u16>((static_cast<u16>(p[0]) << 8) | p[1]);
}

u32 BeU32(const u8* p)
{
    return (static_cast<u32>(p[0]) << 24) | (static_cast<u32>(p[1]) << 16) | (static_cast<u32>(p[2]) << 8) |
           static_cast<u32>(p[3]);
}

void TestAllowListPreserved()
{
    // Identity / attestation half MUST remain permanently refused.
    EXPECT_FALSE(wire::CommandAllowed(wire::kCcQuote));
    EXPECT_FALSE(wire::CommandAllowed(wire::kCcCertify));
    EXPECT_FALSE(wire::CommandAllowed(wire::kCcCertifyCreation));
    EXPECT_FALSE(wire::CommandAllowed(wire::kCcActivateCredential));
    EXPECT_FALSE(wire::CommandAllowed(wire::kCcMakeCredential));
    EXPECT_FALSE(wire::CommandAllowed(wire::kCcGetTime));
    EXPECT_FALSE(wire::CommandAllowed(wire::kCcGetSessionAuditDigest));
    EXPECT_FALSE(wire::CommandAllowed(0xDEADBEEFu));

    // Sealing half MUST be allowed.
    EXPECT_TRUE(wire::CommandAllowed(wire::kCcCreatePrimary));
    EXPECT_TRUE(wire::CommandAllowed(wire::kCcCreate));
    EXPECT_TRUE(wire::CommandAllowed(wire::kCcLoad));
    EXPECT_TRUE(wire::CommandAllowed(wire::kCcUnseal));
    EXPECT_TRUE(wire::CommandAllowed(wire::kCcStartAuthSession));
    EXPECT_TRUE(wire::CommandAllowed(wire::kCcPolicyPcr));
    EXPECT_TRUE(wire::CommandAllowed(wire::kCcPolicyGetDigest));
    EXPECT_TRUE(wire::CommandAllowed(wire::kCcFlushContext));
}

void TestStartAuthSessionMarshal()
{
    u8 nonce[16];
    for (u32 i = 0; i < sizeof(nonce); ++i)
        nonce[i] = static_cast<u8>(0x10u + i);

    u8 cmd[wire::kMaxCommandBytes] = {};
    const u32 len = wire::BuildStartAuthSession(cmd, sizeof(cmd), wire::kSeTrial, nonce, sizeof(nonce));
    // header(10) + tpmKey(4) + bind(4) + nonce(2+16) + salt(2) + se(1) + sym(2) + hash(2) = 43
    EXPECT_EQ(len, 43u);
    EXPECT_EQ(BeU16(cmd + 0), wire::kStNoSessions);
    EXPECT_EQ(BeU32(cmd + 2), 43u);
    EXPECT_EQ(BeU32(cmd + 6), wire::kCcStartAuthSession);
    EXPECT_EQ(BeU32(cmd + 10), wire::kRhNull);
    EXPECT_EQ(BeU32(cmd + 14), wire::kRhNull);
    EXPECT_EQ(BeU16(cmd + 18), 16u);
    EXPECT_EQ(cmd[20], 0x10u);
    EXPECT_EQ(cmd[35], 0x1Fu);
    EXPECT_EQ(BeU16(cmd + 36), 0u); // encryptedSalt
    EXPECT_EQ(cmd[38], wire::kSeTrial);
    EXPECT_EQ(BeU16(cmd + 39), wire::kAlgNull);
    EXPECT_EQ(BeU16(cmd + 41), wire::kAlgSha256);

    // Rejections: bad session type, short nonce, null nonce, tiny buffer.
    EXPECT_EQ(wire::BuildStartAuthSession(cmd, sizeof(cmd), 0x7Fu, nonce, sizeof(nonce)), 0u);
    EXPECT_EQ(wire::BuildStartAuthSession(cmd, sizeof(cmd), wire::kSePolicy, nonce, 15), 0u);
    EXPECT_EQ(wire::BuildStartAuthSession(cmd, sizeof(cmd), wire::kSePolicy, nullptr, 16), 0u);
    EXPECT_EQ(wire::BuildStartAuthSession(cmd, 20, wire::kSePolicy, nonce, sizeof(nonce)), 0u);

    // Parse valid response: header(10) + handle(4) + nonceTPM(2+16) = 32
    u8 rsp[32] = {};
    wire::Writer rw(rsp, sizeof(rsp));
    rw.U16(wire::kStNoSessions);
    rw.U32(32);
    rw.U32(wire::kRcSuccess);
    rw.U32(0x03000001u);
    rw.Buffer2B(nonce, sizeof(nonce));
    EXPECT_FALSE(rw.Overflowed());

    u32 handle = 0;
    u8 nonce_tpm[32] = {};
    u16 nonce_tpm_len = 0;
    EXPECT_TRUE(wire::ParseStartAuthSession(rsp, sizeof(rsp), &handle, nonce_tpm, sizeof(nonce_tpm), &nonce_tpm_len));
    EXPECT_EQ(handle, 0x03000001u);
    EXPECT_EQ(nonce_tpm_len, 16u);
    EXPECT_EQ(nonce_tpm[0], 0x10u);

    // Reject truncated nonceTPM and wrong tag.
    rsp[15] = 0x40; // claim 64-byte nonceTPM inside 32-byte response
    EXPECT_FALSE(wire::ParseStartAuthSession(rsp, sizeof(rsp), &handle));
}

void TestPolicyPcrAndGetDigestMarshal()
{
    const u32 mask = (1u << 0) | (1u << 7) | (1u << 10) | (1u << 11);
    u8 pcr_digest[wire::kSha256DigestSize];
    for (u32 i = 0; i < wire::kSha256DigestSize; ++i)
        pcr_digest[i] = static_cast<u8>(0xA0u + i);

    // 1. Explicit-digest PolicyPCR (trial session)
    u8 cmd[wire::kMaxCommandBytes] = {};
    const u32 len = wire::BuildPolicyPcr(cmd, sizeof(cmd), 0x03000002u, mask, pcr_digest, sizeof(pcr_digest));
    // header(10) + session(4) + pcrDigest(2+32) + TPML_PCR_SELECTION(10) = 58
    EXPECT_EQ(len, 58u);
    EXPECT_EQ(BeU16(cmd + 0), wire::kStNoSessions);
    EXPECT_EQ(BeU32(cmd + 2), 58u);
    EXPECT_EQ(BeU32(cmd + 6), wire::kCcPolicyPcr);
    EXPECT_EQ(BeU32(cmd + 10), 0x03000002u);
    EXPECT_EQ(BeU16(cmd + 14), 32u);
    EXPECT_EQ(cmd[16], 0xA0u);
    EXPECT_EQ(cmd[47], static_cast<u8>(0xA0u + 31));
    EXPECT_EQ(BeU32(cmd + 48), 1u);
    EXPECT_EQ(BeU16(cmd + 52), wire::kAlgSha256);
    EXPECT_EQ(cmd[54], 3u);
    EXPECT_EQ(cmd[55], 0x81u); // PCR 0 + PCR 7
    EXPECT_EQ(cmd[56], 0x0Cu); // PCR 10 (bit 2) + PCR 11 (bit 3)
    EXPECT_EQ(cmd[57], 0x00u);

    // 2. Live-PCR PolicyPCR (policy session, empty pcrDigest)
    const u32 live_len = wire::BuildPolicyPcr(cmd, sizeof(cmd), 0x02000005u, mask, nullptr, 0);
    EXPECT_EQ(live_len, 26u);
    EXPECT_EQ(BeU16(cmd + 14), 0u);
    EXPECT_EQ(cmd[23], 0x81u);
    EXPECT_EQ(cmd[24], 0x0Cu);

    // Rejections: zero mask, out-of-range PCR bit >= 24, bad digest length, zero session.
    EXPECT_EQ(wire::BuildPolicyPcr(cmd, sizeof(cmd), 0x03000002u, 0, nullptr, 0), 0u);
    EXPECT_EQ(wire::BuildPolicyPcr(cmd, sizeof(cmd), 0x03000002u, 1u << 24, nullptr, 0), 0u);
    EXPECT_EQ(wire::BuildPolicyPcr(cmd, sizeof(cmd), 0x03000002u, mask, pcr_digest, 16), 0u);
    EXPECT_EQ(wire::BuildPolicyPcr(cmd, sizeof(cmd), 0x03000002u, mask, nullptr, 32), 0u);
    EXPECT_EQ(wire::BuildPolicyPcr(cmd, sizeof(cmd), 0, mask, nullptr, 0), 0u);

    // PolicyGetDigest builder + parse
    const u32 dig_cmd = wire::BuildPolicyGetDigest(cmd, sizeof(cmd), 0x03000002u);
    EXPECT_EQ(dig_cmd, 14u);
    EXPECT_EQ(BeU32(cmd + 6), wire::kCcPolicyGetDigest);
    EXPECT_EQ(BeU32(cmd + 10), 0x03000002u);

    u8 dig_rsp[44] = {};
    wire::Writer dw(dig_rsp, sizeof(dig_rsp));
    dw.U16(wire::kStNoSessions);
    dw.U32(44);
    dw.U32(wire::kRcSuccess);
    dw.Buffer2B(pcr_digest, sizeof(pcr_digest));
    u8 parsed_digest[wire::kSha256DigestSize] = {};
    EXPECT_TRUE(wire::ParsePolicyGetDigest(dig_rsp, sizeof(dig_rsp), parsed_digest));
    EXPECT_EQ(parsed_digest[0], 0xA0u);

    // Reject wrong digest length (e.g. 31 bytes).
    dig_rsp[5] = 43;
    dig_rsp[11] = 31;
    EXPECT_FALSE(wire::ParsePolicyGetDigest(dig_rsp, 43, parsed_digest));
}

void TestCreatePrimaryLoadCreateUnsealMarshal()
{
    // 1. TPM2_CreatePrimary
    u8 cmd[wire::kMaxCommandBytes] = {};
    const u32 cp_len = wire::BuildCreatePrimary(cmd, sizeof(cmd), wire::kRhOwner);
    // header(10) + primaryHandle(4) + pwAuth(13) + inSensitive(6) + inPublic(28) + outsideInfo(2) + creationPCR(4) = 67
    EXPECT_EQ(cp_len, 67u);
    EXPECT_EQ(BeU16(cmd + 0), wire::kStSessions);
    EXPECT_EQ(BeU32(cmd + 2), 67u);
    EXPECT_EQ(BeU32(cmd + 6), wire::kCcCreatePrimary);
    EXPECT_EQ(BeU32(cmd + 10), wire::kRhOwner);
    EXPECT_EQ(BeU32(cmd + 14), 9u);
    EXPECT_EQ(BeU32(cmd + 18), wire::kRsPw);
    EXPECT_EQ(BeU16(cmd + 27), 4u);  // inSensitive.size
    EXPECT_EQ(BeU16(cmd + 33), 26u); // inPublic.size
    EXPECT_EQ(BeU16(cmd + 35), wire::kAlgEcc);
    EXPECT_EQ(BeU16(cmd + 37), wire::kAlgSha256);
    EXPECT_EQ(BeU32(cmd + 39), wire::kSrkObjectAttributes);
    EXPECT_EQ(BeU16(cmd + 51), wire::kAlgNull);
    EXPECT_EQ(BeU16(cmd + 53), wire::kEccNistP256);
    EXPECT_EQ(wire::BuildCreatePrimary(cmd, 40), 0u);

    // Parse CreatePrimary response
    u8 cp_rsp[128] = {};
    wire::Writer cpw(cp_rsp, sizeof(cp_rsp));
    cpw.U16(wire::kStSessions);
    cpw.U32(0);
    cpw.U32(wire::kRcSuccess);
    cpw.U32(0x80000001u); // objectHandle
    const u32 cp_param_off = cpw.Length();
    cpw.U32(0); // parameterSize placeholde
    const u8 dummy4[4] = {1, 2, 3, 4};
    cpw.Buffer2B(dummy4, 4); // outPublic
    cpw.Buffer2B(dummy4, 2); // creationData
    cpw.Buffer2B(dummy4, 4); // creationHash
    cpw.U16(0x8021);         // ticket.tag
    cpw.U32(wire::kRhOwner); // ticket.hierarchy
    cpw.Buffer2B(dummy4, 4); // ticket.digest
    cpw.Buffer2B(dummy4, 4); // name
    const u32 cp_param_size = cpw.Length() - cp_param_off - 4;
    cpw.PatchU32At(cp_param_off, cp_param_size);
    cpw.U16(0);
    cpw.U8(1);
    cpw.U16(0); // minimal response auth
    cpw.PatchU32At(2, cpw.Length());
    EXPECT_FALSE(cpw.Overflowed());

    u32 srk_handle = 0;
    EXPECT_TRUE(wire::ParseCreatePrimary(cp_rsp, cpw.Length(), &srk_handle));
    EXPECT_EQ(srk_handle, 0x80000001u);

    // Hostile parameterSize overrun must be rejected.
    cpw.PatchU32At(cp_param_off, 0x7FFFu);
    EXPECT_FALSE(wire::ParseCreatePrimary(cp_rsp, cpw.Length(), &srk_handle));

    // 2. TPM2_Create (sealed data bound to PCR policy)
    u8 secret[24];
    for (u32 i = 0; i < sizeof(secret); ++i)
        secret[i] = static_cast<u8>(0x50u + i);
    u8 policy[wire::kSha256DigestSize];
    for (u32 i = 0; i < sizeof(policy); ++i)
        policy[i] = static_cast<u8>(0x90u + i);

    const u32 cr_len = wire::BuildCreateSealed(cmd, sizeof(cmd), srk_handle, secret, sizeof(secret), policy);
    // 10 + 4 + 13 + (2+4+24) + (2+46) + 2 + 4 = 111
    EXPECT_EQ(cr_len, 87u + sizeof(secret));
    EXPECT_EQ(BeU16(cmd + 0), wire::kStSessions);
    EXPECT_EQ(BeU32(cmd + 6), wire::kCcCreate);
    EXPECT_EQ(BeU16(cmd + 27), static_cast<u16>(4u + sizeof(secret))); // inSensitive.size
    EXPECT_EQ(BeU16(cmd + 31), static_cast<u16>(sizeof(secret)));      // data.size
    EXPECT_EQ(cmd[33], 0x50u);
    const u32 pub_off = 27u + 2u + 4u + sizeof(secret);
    EXPECT_EQ(BeU16(cmd + pub_off), 46u); // inPublic.size
    EXPECT_EQ(BeU16(cmd + pub_off + 2), wire::kAlgKeyedHash);
    EXPECT_EQ(BeU16(cmd + pub_off + 4), wire::kAlgSha256);
    const u32 attrs = BeU32(cmd + pub_off + 6);
    EXPECT_EQ(attrs, wire::kSealedObjectAttributes);
    // Security invariant: userWithAuth must be 0 so password auth cannot bypass PCR policy.
    EXPECT_EQ(attrs & wire::kObjUserWithAuth, 0u);
    EXPECT_EQ(BeU16(cmd + pub_off + 10), wire::kSha256DigestSize);
    EXPECT_EQ(cmd[pub_off + 12], 0x90u);

    // Reject invalid secret lengths and null policy.
    EXPECT_EQ(wire::BuildCreateSealed(cmd, sizeof(cmd), srk_handle, secret, 0, policy), 0u);
    u8 huge_secret[wire::kMaxSealedSecretBytes + 1] = {};
    EXPECT_EQ(wire::BuildCreateSealed(cmd, sizeof(cmd), srk_handle, huge_secret, sizeof(huge_secret), policy), 0u);
    EXPECT_EQ(wire::BuildCreateSealed(cmd, sizeof(cmd), srk_handle, secret, sizeof(secret), nullptr), 0u);

    // Parse Create response
    u8 cr_rsp[256] = {};
    wire::Writer crw(cr_rsp, sizeof(cr_rsp));
    crw.U16(wire::kStSessions);
    crw.U32(0);
    crw.U32(wire::kRcSuccess);
    const u32 cr_param_off = crw.Length();
    crw.U32(0);
    const u8 fake_priv[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    const u8 fake_pub[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    crw.Buffer2B(fake_priv, sizeof(fake_priv));
    crw.Buffer2B(fake_pub, sizeof(fake_pub));
    crw.U16(0); // creationData
    crw.U16(0); // creationHash
    crw.U16(0x8021);
    crw.U32(wire::kRhOwner);
    crw.U16(0); // ticket.digest
    crw.PatchU32At(cr_param_off, crw.Length() - cr_param_off - 4);
    crw.U16(0);
    crw.U8(1);
    crw.U16(0);
    crw.PatchU32At(2, crw.Length());

    u8 out_priv[wire::kMaxPrivateBlobBytes] = {};
    u8 out_pub[wire::kMaxPublicBlobBytes] = {};
    u16 out_priv_len = 0;
    u16 out_pub_len = 0;
    EXPECT_TRUE(wire::ParseCreate(cr_rsp, crw.Length(), out_priv, sizeof(out_priv), &out_priv_len, out_pub,
                                  sizeof(out_pub), &out_pub_len));
    EXPECT_EQ(out_priv_len, sizeof(fake_priv));
    EXPECT_EQ(out_pub_len, sizeof(fake_pub));
    EXPECT_EQ(out_priv[0], 0x11u);
    EXPECT_EQ(out_pub[5], 0xFFu);

    // Destination buffer overflow rejected.
    u8 tiny_priv[4] = {};
    EXPECT_FALSE(wire::ParseCreate(cr_rsp, crw.Length(), tiny_priv, sizeof(tiny_priv), &out_priv_len, out_pub,
                                   sizeof(out_pub), &out_pub_len));

    // 3. TPM2_Load
    const u32 ld_len = wire::BuildLoad(cmd, sizeof(cmd), srk_handle, out_priv, out_priv_len, out_pub, out_pub_len);
    EXPECT_EQ(ld_len, 10u + 4u + 13u + 2u + sizeof(fake_priv) + 2u + sizeof(fake_pub));
    EXPECT_EQ(BeU32(cmd + 6), wire::kCcLoad);
    EXPECT_EQ(wire::BuildLoad(cmd, sizeof(cmd), srk_handle, nullptr, 4, out_pub, out_pub_len), 0u);

    u8 ld_rsp[64] = {};
    wire::Writer ldw(ld_rsp, sizeof(ld_rsp));
    ldw.U16(wire::kStSessions);
    ldw.U32(0);
    ldw.U32(wire::kRcSuccess);
    ldw.U32(0x80000002u);
    const u32 ld_param_off = ldw.Length();
    ldw.U32(0);
    ldw.Buffer2B(fake_pub, 4); // name
    ldw.PatchU32At(ld_param_off, ldw.Length() - ld_param_off - 4);
    ldw.U16(0);
    ldw.U8(1);
    ldw.U16(0);
    ldw.PatchU32At(2, ldw.Length());
    u32 obj_handle = 0;
    EXPECT_TRUE(wire::ParseLoad(ld_rsp, ldw.Length(), &obj_handle));
    EXPECT_EQ(obj_handle, 0x80000002u);

    // 4. TPM2_Unseal (must refuse kRsPw password session!)
    EXPECT_EQ(wire::BuildUnseal(cmd, sizeof(cmd), obj_handle, wire::kRsPw), 0u);
    EXPECT_EQ(wire::BuildUnseal(cmd, sizeof(cmd), obj_handle, 0), 0u);
    const u32 un_len = wire::BuildUnseal(cmd, sizeof(cmd), obj_handle, 0x02000009u);
    EXPECT_EQ(un_len, 27u);
    EXPECT_EQ(BeU16(cmd + 0), wire::kStSessions);
    EXPECT_EQ(BeU32(cmd + 6), wire::kCcUnseal);
    EXPECT_EQ(BeU32(cmd + 10), obj_handle);
    EXPECT_EQ(BeU32(cmd + 14), 9u);
    EXPECT_EQ(BeU32(cmd + 18), 0x02000009u);

    // Valid Unseal response
    u8 un_rsp[64] = {};
    wire::Writer unw(un_rsp, sizeof(un_rsp));
    unw.U16(wire::kStSessions);
    unw.U32(0);
    unw.U32(wire::kRcSuccess);
    const u32 un_param_off = unw.Length();
    unw.U32(0);
    unw.Buffer2B(secret, sizeof(secret));
    unw.PatchU32At(un_param_off, unw.Length() - un_param_off - 4);
    unw.U16(0);
    unw.U8(1);
    unw.U16(0);
    unw.PatchU32At(2, unw.Length());

    u8 unsealed[wire::kMaxSealedSecretBytes] = {};
    u16 unsealed_len = 0;
    EXPECT_TRUE(wire::ParseUnseal(un_rsp, unw.Length(), unsealed, sizeof(unsealed), &unsealed_len));
    EXPECT_EQ(unsealed_len, sizeof(secret));
    for (u32 i = 0; i < sizeof(secret); ++i)
        EXPECT_EQ(unsealed[i], secret[i]);

    // TPM_RC_POLICY_FAIL response must be rejected cleanly.
    un_rsp[8] = static_cast<u8>((wire::kRcPolicyFail >> 8) & 0xFFu);
    un_rsp[9] = static_cast<u8>(wire::kRcPolicyFail & 0xFFu);
    EXPECT_FALSE(wire::ParseUnseal(un_rsp, unw.Length(), unsealed, sizeof(unsealed), &unsealed_len));
}

void TestPcrPolicyDigestBuilder()
{
    const u32 mask = (1u << 4) | (1u << 10);
    u8 pcrs[2][wire::kSha256DigestSize] = {};
    for (u32 i = 0; i < wire::kSha256DigestSize; ++i)
    {
        pcrs[0][i] = static_cast<u8>(i);
        pcrs[1][i] = static_cast<u8>(0x80u + i);
    }

    u8 composite[wire::kSha256DigestSize] = {};
    EXPECT_TRUE(tpm::ComputePcrCompositeDigest(mask, pcrs, 2, composite));

    // Independent SHA-256 of pcrs[0] || pcrs[1]
    u8 concat[64] = {};
    for (u32 i = 0; i < 32; ++i)
    {
        concat[i] = pcrs[0][i];
        concat[32 + i] = pcrs[1][i];
    }
    u8 expected_comp[wire::kSha256DigestSize] = {};
    duetos::crypto::Sha256Hash(concat, sizeof(concat), expected_comp);
    for (u32 i = 0; i < 32; ++i)
        EXPECT_EQ(composite[i], expected_comp[i]);

    u8 policy[wire::kSha256DigestSize] = {};
    EXPECT_TRUE(tpm::ComputePcrPolicyDigest(mask, composite, policy));

    // Independent TCG Part 3 §23.7 formula:
    // SHA256(zero(32) || 0x0000017F || TPML_PCR_SELECTION(10) || composite(32))
    u8 preimage[32 + 4 + 10 + 32] = {};
    preimage[32] = 0x00;
    preimage[33] = 0x00;
    preimage[34] = 0x01;
    preimage[35] = 0x7F;
    preimage[39] = 0x01; // selection count
    preimage[41] = 0x0B; // SHA-256
    preimage[42] = 0x03; // sizeofSelect
    preimage[43] = 0x10; // PCR 4
    preimage[44] = 0x04; // PCR 10
    preimage[45] = 0x00;
    for (u32 i = 0; i < 32; ++i)
        preimage[46 + i] = composite[i];

    u8 expected_policy[wire::kSha256DigestSize] = {};
    duetos::crypto::Sha256Hash(preimage, sizeof(preimage), expected_policy);
    for (u32 i = 0; i < 32; ++i)
        EXPECT_EQ(policy[i], expected_policy[i]);

    // Modifying a PCR value must move the policy digest.
    pcrs[1][0] ^= 0x01u;
    u8 moved_comp[wire::kSha256DigestSize] = {};
    u8 moved_policy[wire::kSha256DigestSize] = {};
    EXPECT_TRUE(tpm::ComputePcrCompositeDigest(mask, pcrs, 2, moved_comp));
    EXPECT_TRUE(tpm::ComputePcrPolicyDigest(mask, moved_comp, moved_policy));
    bool differs = false;
    for (u32 i = 0; i < 32; ++i)
    {
        if (moved_policy[i] != policy[i])
            differs = true;
    }
    EXPECT_TRUE(differs);

    // Invalid masks / counts must fail closed.
    EXPECT_FALSE(tpm::ComputePcrCompositeDigest(0, pcrs, 0, composite));
    EXPECT_FALSE(tpm::ComputePcrCompositeDigest(mask, pcrs, 1, composite));
    EXPECT_FALSE(tpm::ComputePcrCompositeDigest(1u << 24, pcrs, 1, composite));
    EXPECT_FALSE(tpm::ComputePcrPolicyDigest(0, composite, policy));
    EXPECT_FALSE(tpm::ComputePcrPolicyDigest(1u << 24, composite, policy));
}

} // namespace

int main()
{
    TestAllowListPreserved();
    TestStartAuthSessionMarshal();
    TestPolicyPcrAndGetDigestMarshal();
    TestCreatePrimaryLoadCreateUnsealMarshal();
    TestPcrPolicyDigestBuilder();
    return finish_main("tpm_seal_marshal");
}
