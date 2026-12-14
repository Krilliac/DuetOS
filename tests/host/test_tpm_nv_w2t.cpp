// test_tpm_nv_w2t.cpp — hosted unit test for the TPM 2.0 NV monotonic
// counter tier (sealing slice 6 primitives).
//
// Covers:
//   kernel/drivers/tpm/tpm_wire.h — NV opcodes on the allow-list,
//       NV_Certify refused, CommandBytesAllowed (Owner-range NV Index
//       gate, auth-handle rule, truncation), NormalizeResponseCode
//   kernel/drivers/tpm/tpm_nv.{h,cpp} — golden bytes for every builder,
//       the counter Name, every parser (valid, truncated, oversized,
//       inconsistent), response-code classification, and the
//       Ensure/Read/Increment adoption logic against a fake TPM
//       (fresh define, adopt, wrong attributes / Name / size / policy,
//       NV full, owner auth refused, DA lockout, uninitialised counter,
//       bus failure, corrupt reply, out-of-range index).

#include "crypto_host_shims.h"
#include "host_test_helper.h"

#include "crypto/sha256.h"
#include "drivers/tpm/tpm_nv.h"
#include "drivers/tpm/tpm_wire.h"

#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <vector>

using namespace duetos_host_test;
namespace tpm = duetos::drivers::tpm;
namespace nv = duetos::drivers::tpm::nv;
namespace wire = duetos::drivers::tpm::wire;

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using tpm::TpmNvError;

// Void-function form of ASSERT_TRUE: record the failure, then stop this
// test case so later checks never read a value that is not there.
#define REQUIRE(cond)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            EXPECT_TRUE(cond);                                                                                         \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

namespace
{

constexpr u32 kIdx = nv::kNvIndexRollbackCounter; // 0x018D0E00

bool SameBytes(const u8* a, const u8* b, u32 n)
{
    return std::memcmp(a, b, n) == 0;
}

void TestAllowListAndGate()
{
    EXPECT_TRUE(wire::CommandAllowed(wire::kCcNvDefineSpace));
    EXPECT_TRUE(wire::CommandAllowed(wire::kCcNvIncrement));
    EXPECT_TRUE(wire::CommandAllowed(wire::kCcNvRead));
    EXPECT_TRUE(wire::CommandAllowed(wire::kCcNvReadPublic));
    // Signed assertion over NV contents: identity half, permanently refused.
    EXPECT_FALSE(wire::CommandAllowed(wire::kCcNvCertify));
    EXPECT_FALSE(wire::CommandAllowed(wire::kCcQuote));
    // NV_Write / NV_UndefineSpace are not needed and stay off the list.
    EXPECT_FALSE(wire::CommandAllowed(0x00000137u));
    EXPECT_FALSE(wire::CommandAllowed(0x00000122u));

    // Registry v1.1 Table 2 Owner range boundaries.
    EXPECT_TRUE(wire::NvIndexInOwnerRange(0x01800000u));
    EXPECT_TRUE(wire::NvIndexInOwnerRange(0x01BFFFFFu));
    EXPECT_FALSE(wire::NvIndexInOwnerRange(0x017FFFFFu)); // platform manufacturer
    EXPECT_FALSE(wire::NvIndexInOwnerRange(0x01C00000u)); // TCG-assigned (EK certs)
    EXPECT_FALSE(wire::NvIndexInOwnerRange(0x01000000u)); // TPM manufacturer
    EXPECT_TRUE(wire::NvIndexInOwnerRange(nv::kNvIndexRollbackCounter));
    EXPECT_TRUE(wire::NvIndexInOwnerRange(nv::kNvIndexSelfTestCounter));

    u8 cmd[64] = {};
    // Every builder refuses a non-owner index, so nothing can even be built.
    EXPECT_EQ(nv::BuildNvReadPublic(cmd, sizeof(cmd), 0x01C00002u), 0u);
    EXPECT_EQ(nv::BuildNvDefineSpaceCounter(cmd, sizeof(cmd), 0x01C00002u), 0u);
    EXPECT_EQ(nv::BuildNvIncrement(cmd, sizeof(cmd), 0x01400000u), 0u);
    EXPECT_EQ(nv::BuildNvReadCounter(cmd, sizeof(cmd), 0x01000001u), 0u);

    // The transport gate re-checks the bytes, independent of the builders.
    u32 len = nv::BuildNvReadPublic(cmd, sizeof(cmd), kIdx);
    EXPECT_TRUE(wire::CommandBytesAllowed(cmd, len));
    EXPECT_FALSE(wire::CommandBytesAllowed(cmd, len - 1)); // truncated handle
    cmd[11] = 0xC0;                                        // 01 C0 0E 00
    EXPECT_FALSE(wire::CommandBytesAllowed(cmd, len));

    len = nv::BuildNvReadCounter(cmd, sizeof(cmd), kIdx);
    EXPECT_TRUE(wire::CommandBytesAllowed(cmd, len));
    cmd[10] = 0x40; // authHandle 40 8D 0E 00: neither the Index nor the owner
    EXPECT_FALSE(wire::CommandBytesAllowed(cmd, len));
    cmd[10] = 0x40;
    cmd[11] = 0x00;
    cmd[12] = 0x00;
    cmd[13] = 0x01; // authHandle = TPM_RH_OWNER is accepted
    EXPECT_TRUE(wire::CommandBytesAllowed(cmd, len));
    cmd[15] = 0xC0; // nvIndex 01 C0 0E 00 with owner auth: refused
    EXPECT_FALSE(wire::CommandBytesAllowed(cmd, len));

    len = nv::BuildNvDefineSpaceCounter(cmd, sizeof(cmd), kIdx);
    EXPECT_TRUE(wire::CommandBytesAllowed(cmd, len));
    cmd[32] = 0xC0; // publicInfo.nvIndex -> 01 C0 0E 00
    EXPECT_FALSE(wire::CommandBytesAllowed(cmd, len));
    len = nv::BuildNvDefineSpaceCounter(cmd, sizeof(cmd), kIdx);
    cmd[13] = 0x0C; // authHandle TPM_RH_PLATFORM: refused
    EXPECT_FALSE(wire::CommandBytesAllowed(cmd, len));
    len = nv::BuildNvDefineSpaceCounter(cmd, sizeof(cmd), kIdx);
    cmd[17] = 0xFF; // authorizationSize runs past the command
    EXPECT_FALSE(wire::CommandBytesAllowed(cmd, len));

    EXPECT_FALSE(wire::CommandBytesAllowed(nullptr, 14));
    EXPECT_FALSE(wire::CommandBytesAllowed(cmd, 9));

    // Response-code normalisation strips the handle/parameter/session number.
    EXPECT_EQ(wire::NormalizeResponseCode(0x18Bu), wire::kRcHandle);
    EXPECT_EQ(wire::NormalizeResponseCode(0x9A2u), wire::kRcBadAuth);
    EXPECT_EQ(wire::NormalizeResponseCode(0x2C2u), wire::kRcAttributes);
    EXPECT_EQ(wire::NormalizeResponseCode(wire::kRcLockout), wire::kRcLockout);
}

void TestBuilderGoldenBytes()
{
    u8 cmd[64] = {};

    const u8 read_public[] = {0x80, 0x01, 0x00, 0x00, 0x00, 0x0E, 0x00, 0x00, 0x01, 0x69, 0x01, 0x8D, 0x0E, 0x00};
    EXPECT_EQ(nv::BuildNvReadPublic(cmd, sizeof(cmd), kIdx), static_cast<u32>(sizeof(read_public)));
    EXPECT_TRUE(SameBytes(cmd, read_public, sizeof(read_public)));

    const u8 define_space[] = {
        0x80, 0x02, 0x00, 0x00, 0x00, 0x2D, 0x00, 0x00, 0x01, 0x2A,                   // header, NV_DefineSpace
        0x40, 0x00, 0x00, 0x01,                                                       // authHandle TPM_RH_OWNER
        0x00, 0x00, 0x00, 0x09, 0x40, 0x00, 0x00, 0x09, 0x00, 0x00, 0x01, 0x00, 0x00, // password auth
        0x00, 0x00,                                                                   // auth (empty)
        0x00, 0x0E,                                                                   // TPM2B_NV_PUBLIC size
        0x01, 0x8D, 0x0E, 0x00,                                                       // nvIndex
        0x00, 0x0B,                                                                   // nameAlg SHA-256
        0x02, 0x04, 0x00, 0x14, // AUTHWRITE|COUNTER|AUTHREAD|NO_DA
        0x00, 0x00,             // authPolicy (empty)
        0x00, 0x08,             // dataSize
    };
    EXPECT_EQ(nv::BuildNvDefineSpaceCounter(cmd, sizeof(cmd), kIdx), static_cast<u32>(sizeof(define_space)));
    EXPECT_TRUE(SameBytes(cmd, define_space, sizeof(define_space)));
    EXPECT_EQ(nv::kCounterAttributes, 0x02040014u);

    const u8 increment[] = {0x80, 0x02, 0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x01, 0x34, 0x01,
                            0x8D, 0x0E, 0x00, 0x01, 0x8D, 0x0E, 0x00, 0x00, 0x00, 0x00, 0x09,
                            0x40, 0x00, 0x00, 0x09, 0x00, 0x00, 0x01, 0x00, 0x00};
    EXPECT_EQ(nv::BuildNvIncrement(cmd, sizeof(cmd), kIdx), static_cast<u32>(sizeof(increment)));
    EXPECT_TRUE(SameBytes(cmd, increment, sizeof(increment)));

    const u8 read_counter[] = {0x80, 0x02, 0x00, 0x00, 0x00, 0x23, 0x00, 0x00, 0x01, 0x4E, 0x01, 0x8D,
                               0x0E, 0x00, 0x01, 0x8D, 0x0E, 0x00, 0x00, 0x00, 0x00, 0x09, 0x40, 0x00,
                               0x00, 0x09, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00};
    EXPECT_EQ(nv::BuildNvReadCounter(cmd, sizeof(cmd), kIdx), static_cast<u32>(sizeof(read_counter)));
    EXPECT_TRUE(SameBytes(cmd, read_counter, sizeof(read_counter)));

    // Capacity one short of each command: refused, never truncated.
    EXPECT_EQ(nv::BuildNvReadPublic(cmd, sizeof(read_public) - 1, kIdx), 0u);
    EXPECT_EQ(nv::BuildNvDefineSpaceCounter(cmd, sizeof(define_space) - 1, kIdx), 0u);
    EXPECT_EQ(nv::BuildNvIncrement(cmd, sizeof(increment) - 1, kIdx), 0u);
    EXPECT_EQ(nv::BuildNvReadCounter(cmd, sizeof(read_counter) - 1, kIdx), 0u);
    EXPECT_EQ(nv::BuildNvReadPublic(nullptr, 64, kIdx), 0u);
}

void TestCounterNameGolden()
{
    // Name = 00 0B || SHA-256(TPMS_NV_PUBLIC); digests computed offline with
    // Python hashlib over the 14 public-area bytes.
    const u8 unwritten[nv::kCounterNameBytes] = {0x00, 0x0B, 0x84, 0x6c, 0xa5, 0x30, 0x4f, 0xf9, 0x8a, 0xb0, 0x92, 0x97,
                                                 0xab, 0x02, 0x04, 0xdc, 0x8a, 0xb5, 0xb9, 0x1d, 0x07, 0xb5, 0x4a, 0x6a,
                                                 0xf6, 0x2e, 0x43, 0xf0, 0x43, 0xef, 0xee, 0x25, 0xc7, 0xe1};
    const u8 written[nv::kCounterNameBytes] = {0x00, 0x0B, 0x6d, 0xb6, 0xd7, 0xa6, 0x5f, 0xd6, 0x9b, 0xb2, 0xa0, 0x62,
                                               0xcd, 0x08, 0x7d, 0x4b, 0xe2, 0x8a, 0xe4, 0xc0, 0xdc, 0x4a, 0x23, 0xbe,
                                               0xdb, 0x0d, 0x99, 0x19, 0xc2, 0xe0, 0xdf, 0x06, 0xde, 0xfb};
    u8 name[nv::kCounterNameBytes] = {};
    EXPECT_TRUE(nv::ComputeCounterName(kIdx, nv::kCounterAttributes, name));
    EXPECT_TRUE(SameBytes(name, unwritten, sizeof(name)));
    EXPECT_TRUE(nv::ComputeCounterName(kIdx, nv::kCounterAttributes | nv::kAttrWritten, name));
    EXPECT_TRUE(SameBytes(name, written, sizeof(name)));
    EXPECT_FALSE(nv::ComputeCounterName(kIdx, nv::kCounterAttributes, nullptr));
}

// ---------------------------------------------------------------------------
// Response construction helpers
// ---------------------------------------------------------------------------

/// TPM2_NV_ReadPublic success response around arbitrary public/name bytes.
/// `trailing` extra zero bytes are placed inside responseSize.
u32 MakeReadPublicRsp(u8* out, u32 cap, const u8* pub, u16 pub_len, const u8* name, u16 name_len, u32 trailing = 0)
{
    wire::Writer w(out, cap);
    w.U16(wire::kStNoSessions);
    w.U32(0);
    w.U32(wire::kRcSuccess);
    w.Buffer2B(pub, pub_len);
    w.Buffer2B(name, name_len);
    for (u32 i = 0; i < trailing; ++i)
        w.U8(0);
    w.PatchU32At(2, w.Length());
    return w.Overflowed() ? 0 : w.Length();
}

/// TPM_ST_SESSIONS success response: parameterSize, parameters, then one
/// password-session response (empty nonce, continueSession, empty hmac).
u32 MakeSessionsRsp(u8* out, u32 cap, const u8* params, u32 params_len, bool with_session = true, u32 trailing = 0)
{
    wire::Writer w(out, cap);
    w.U16(wire::kStSessions);
    w.U32(0);
    w.U32(wire::kRcSuccess);
    w.U32(params_len);
    w.Bytes(params, params_len);
    if (with_session)
    {
        w.U16(0);
        w.U8(wire::kSessionAttrContinue);
        w.U16(0);
    }
    for (u32 i = 0; i < trailing; ++i)
        w.U8(0);
    w.PatchU32At(2, w.Length());
    return w.Overflowed() ? 0 : w.Length();
}

u32 MakeErrorRsp(u8* out, u32 rc)
{
    wire::Writer w(out, wire::kResponseHeaderSize);
    w.U16(wire::kStNoSessions);
    w.U32(wire::kResponseHeaderSize);
    w.U32(rc);
    return w.Length();
}

void TestParseReadPublic()
{
    u8 pub[nv::kMaxNvPublicBytes] = {};
    const u32 attrs = nv::kCounterAttributes | nv::kAttrWritten;
    const u16 pub_len = static_cast<u16>(nv::MarshalCounterNvPublic(pub, sizeof(pub), kIdx, attrs));
    EXPECT_EQ(pub_len, nv::kCounterNvPublicBytes);
    u8 name[nv::kCounterNameBytes] = {};
    EXPECT_TRUE(nv::ComputeCounterName(kIdx, attrs, name));

    u8 rsp[256] = {};
    u32 len = MakeReadPublicRsp(rsp, sizeof(rsp), pub, pub_len, name, sizeof(name));
    EXPECT_EQ(len, 10u + 2u + 14u + 2u + 34u);

    nv::NvPublic parsed{};
    u8 out_name[nv::kMaxNameBytes] = {};
    u16 out_name_len = 0;
    EXPECT_TRUE(nv::ParseNvReadPublic(rsp, len, &parsed, out_name, sizeof(out_name), &out_name_len));
    EXPECT_EQ(parsed.nv_index, kIdx);
    EXPECT_EQ(parsed.name_alg, wire::kAlgSha256);
    EXPECT_EQ(parsed.attributes, attrs);
    EXPECT_EQ(parsed.auth_policy_len, 0u);
    EXPECT_EQ(parsed.data_size, 8u);
    EXPECT_EQ(parsed.raw_len, 14u);
    EXPECT_EQ(out_name_len, nv::kCounterNameBytes);
    EXPECT_TRUE(nv::CounterPublicMatches(parsed, out_name, out_name_len, kIdx));
    EXPECT_FALSE(nv::CounterPublicMatches(parsed, out_name, out_name_len, kIdx + 1)); // other index

    // A transport length beyond responseSize is refused: the transport and
    // the TPM disagree about where the response ends.
    EXPECT_FALSE(nv::ParseNvReadPublic(rsp, len + 1, &parsed, out_name, sizeof(out_name), &out_name_len));
    EXPECT_FALSE(nv::ParseNvReadPublic(rsp, len + 8, &parsed, out_name, sizeof(out_name), &out_name_len));

    // Truncated: every strict prefix must fail.
    for (u32 cut = 0; cut < len; ++cut)
        EXPECT_FALSE(nv::ParseNvReadPublic(rsp, cut, &parsed, out_name, sizeof(out_name), &out_name_len));

    // Oversized: trailing bytes inside responseSize.
    len = MakeReadPublicRsp(rsp, sizeof(rsp), pub, pub_len, name, sizeof(name), 1);
    EXPECT_FALSE(nv::ParseNvReadPublic(rsp, len, &parsed, out_name, sizeof(out_name), &out_name_len));

    // Name longer than any hash-named entity / than the caller's buffer.
    u8 long_name[80] = {};
    len = MakeReadPublicRsp(rsp, sizeof(rsp), pub, pub_len, long_name, 67);
    EXPECT_FALSE(nv::ParseNvReadPublic(rsp, len, &parsed, out_name, sizeof(out_name), &out_name_len));
    len = MakeReadPublicRsp(rsp, sizeof(rsp), pub, pub_len, name, sizeof(name));
    EXPECT_FALSE(nv::ParseNvReadPublic(rsp, len, &parsed, out_name, 33, &out_name_len));

    // TPM2B_NV_PUBLIC size disagreeing with its contents (one spare byte).
    u8 fat_pub[16] = {};
    std::memcpy(fat_pub, pub, pub_len);
    len = MakeReadPublicRsp(rsp, sizeof(rsp), fat_pub, static_cast<u16>(pub_len + 1), name, sizeof(name));
    EXPECT_FALSE(nv::ParseNvReadPublic(rsp, len, &parsed, out_name, sizeof(out_name), &out_name_len));
    // ... and a size too small to hold the fixed fields.
    len = MakeReadPublicRsp(rsp, sizeof(rsp), pub, static_cast<u16>(pub_len - 1), name, sizeof(name));
    EXPECT_FALSE(nv::ParseNvReadPublic(rsp, len, &parsed, out_name, sizeof(out_name), &out_name_len));

    // authPolicy longer than SHA-512 (65 bytes) inside an otherwise sized area.
    u8 bad_policy[nv::kMaxNvPublicBytes] = {};
    wire::Writer bw(bad_policy, sizeof(bad_policy));
    bw.U32(kIdx);
    bw.U16(wire::kAlgSha256);
    bw.U32(nv::kCounterAttributes);
    bw.U16(65);
    len = MakeReadPublicRsp(rsp, sizeof(rsp), bad_policy, static_cast<u16>(nv::kMaxNvPublicBytes), name, sizeof(name));
    EXPECT_FALSE(nv::ParseNvReadPublic(rsp, len, &parsed, out_name, sizeof(out_name), &out_name_len));

    // Wrong tag, error code, null outputs.
    len = MakeReadPublicRsp(rsp, sizeof(rsp), pub, pub_len, name, sizeof(name));
    rsp[1] = 0x02; // TPM_ST_SESSIONS
    EXPECT_FALSE(nv::ParseNvReadPublic(rsp, len, &parsed, out_name, sizeof(out_name), &out_name_len));
    len = MakeErrorRsp(rsp, 0x18Bu);
    EXPECT_FALSE(nv::ParseNvReadPublic(rsp, len, &parsed, out_name, sizeof(out_name), &out_name_len));
    EXPECT_FALSE(nv::ParseNvReadPublic(rsp, len, nullptr, out_name, sizeof(out_name), &out_name_len));
}

void TestParseNoParametersAndReadCounter()
{
    u8 rsp[64] = {};
    u32 len = MakeSessionsRsp(rsp, sizeof(rsp), nullptr, 0);
    EXPECT_EQ(len, 19u); // header(10) + parameterSize(4) + session(5)
    EXPECT_TRUE(nv::ParseNvNoParameters(rsp, len));
    for (u32 cut = 0; cut < len; ++cut)
        EXPECT_FALSE(nv::ParseNvNoParameters(rsp, cut));

    len = MakeSessionsRsp(rsp, sizeof(rsp), nullptr, 0, false); // no session area
    EXPECT_FALSE(nv::ParseNvNoParameters(rsp, len));
    len = MakeSessionsRsp(rsp, sizeof(rsp), nullptr, 0, true, 1); // trailing byte
    EXPECT_FALSE(nv::ParseNvNoParameters(rsp, len));
    const u8 stray[1] = {0x00};
    len = MakeSessionsRsp(rsp, sizeof(rsp), stray, 1); // unexpected parameter
    EXPECT_FALSE(nv::ParseNvNoParameters(rsp, len));

    // NV_Read of a counter: TPM2B_MAX_NV_BUFFER { 00 08, value BE }.
    const u8 counter_params[] = {0x00, 0x08, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    len = MakeSessionsRsp(rsp, sizeof(rsp), counter_params, sizeof(counter_params));
    EXPECT_EQ(len, 29u);
    u64 value = 0;
    EXPECT_TRUE(nv::ParseNvReadCounter(rsp, len, &value));
    EXPECT_EQ(value, 0x0102030405060708ull);
    for (u32 cut = 0; cut < len; ++cut)
        EXPECT_FALSE(nv::ParseNvReadCounter(rsp, cut, &value));
    EXPECT_FALSE(nv::ParseNvReadCounter(rsp, len, nullptr));

    len = MakeSessionsRsp(rsp, sizeof(rsp), counter_params, sizeof(counter_params), true, 2);
    EXPECT_FALSE(nv::ParseNvReadCounter(rsp, len, &value)); // oversized inside responseSize

    // Transport length past responseSize, for both sessions parsers.
    len = MakeSessionsRsp(rsp, sizeof(rsp), counter_params, sizeof(counter_params));
    EXPECT_TRUE(nv::ParseNvReadCounter(rsp, len, &value));
    EXPECT_FALSE(nv::ParseNvReadCounter(rsp, len + 1, &value));
    len = MakeSessionsRsp(rsp, sizeof(rsp), nullptr, 0);
    EXPECT_TRUE(nv::ParseNvNoParameters(rsp, len));
    EXPECT_FALSE(nv::ParseNvNoParameters(rsp, len + 1));

    const u8 short_counter[] = {0x00, 0x04, 0x01, 0x02, 0x03, 0x04};
    len = MakeSessionsRsp(rsp, sizeof(rsp), short_counter, sizeof(short_counter));
    EXPECT_FALSE(nv::ParseNvReadCounter(rsp, len, &value)); // 4-byte "counter"

    const u8 lying_counter[] = {0x00, 0x09, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    len = MakeSessionsRsp(rsp, sizeof(rsp), lying_counter, sizeof(lying_counter));
    EXPECT_FALSE(nv::ParseNvReadCounter(rsp, len, &value)); // TPM2B size past parameterSize

    // responseSize claiming more than was received.
    len = MakeSessionsRsp(rsp, sizeof(rsp), counter_params, sizeof(counter_params));
    rsp[5] = static_cast<u8>(len + 1);
    EXPECT_FALSE(nv::ParseNvReadCounter(rsp, len, &value));
}

void TestClassifyResponseCodes()
{
    EXPECT_EQ(nv::ClassifyNvResponseCode(wire::kRcSuccess), TpmNvError::None);
    EXPECT_EQ(nv::ClassifyNvResponseCode(0x18Bu), TpmNvError::NotDefined); // TPM_RC_HANDLE + handle 1
    EXPECT_EQ(nv::ClassifyNvResponseCode(0x28Bu), TpmNvError::NotDefined); // handle 2 (nvIndex)
    EXPECT_EQ(nv::ClassifyNvResponseCode(wire::kRcNvSpace), TpmNvError::NvSpaceExhausted);
    EXPECT_EQ(nv::ClassifyNvResponseCode(0x9A2u), TpmNvError::AuthFailed); // BAD_AUTH, session 1
    EXPECT_EQ(nv::ClassifyNvResponseCode(0x98Eu), TpmNvError::AuthFailed); // AUTH_FAIL, session 1
    EXPECT_EQ(nv::ClassifyNvResponseCode(0x185u), TpmNvError::AuthFailed); // HIERARCHY, handle 1
    EXPECT_EQ(nv::ClassifyNvResponseCode(wire::kRcNvAuthorization), TpmNvError::AuthFailed);
    EXPECT_EQ(nv::ClassifyNvResponseCode(wire::kRcLockout), TpmNvError::Lockout);
    EXPECT_EQ(nv::ClassifyNvResponseCode(wire::kRcNvRate), TpmNvError::NvBusy);
    EXPECT_EQ(nv::ClassifyNvResponseCode(wire::kRcNvUnavailable), TpmNvError::NvBusy);
    EXPECT_EQ(nv::ClassifyNvResponseCode(wire::kRcRetry), TpmNvError::NvBusy);
    EXPECT_EQ(nv::ClassifyNvResponseCode(wire::kRcTesting), TpmNvError::NvBusy);
    EXPECT_EQ(nv::ClassifyNvResponseCode(wire::kRcNvUninitialized), TpmNvError::Uninitialized);
    EXPECT_EQ(nv::ClassifyNvResponseCode(wire::kRcNvDefined), TpmNvError::IndexMismatch);
    EXPECT_EQ(nv::ClassifyNvResponseCode(0x182u), TpmNvError::IndexMismatch); // ATTRIBUTES, handle 1
    EXPECT_EQ(nv::ClassifyNvResponseCode(wire::kRcNvLocked), TpmNvError::IndexMismatch);
    EXPECT_EQ(nv::ClassifyNvResponseCode(wire::kRcFailure), TpmNvError::TpmError);
    EXPECT_EQ(nv::ClassifyNvResponseCode(0x2D5u), TpmNvError::TpmError); // SIZE, parameter 2

    for (u32 e = 0; e <= static_cast<u32>(TpmNvError::TpmError); ++e)
        EXPECT_TRUE(tpm::TpmNvErrorName(static_cast<TpmNvError>(e)) != nullptr);
    EXPECT_STREQ(tpm::TpmNvErrorName(TpmNvError::IndexMismatch), "index-mismatch");
}

/// CounterPublicMatches refuses every field drift and a Name that does
/// not hash the public area it came with.
void TestCounterPublicMatchesRefusals()
{
    u8 name[nv::kCounterNameBytes] = {};
    EXPECT_TRUE(nv::ComputeCounterName(kIdx, nv::kCounterAttributes, name));

    auto make = [](u32 attrs, u16 name_alg, u16 data_size)
    {
        nv::NvPublic p{};
        wire::Writer w(p.raw, sizeof(p.raw));
        w.U32(kIdx);
        w.U16(name_alg);
        w.U32(attrs);
        w.U16(0);
        w.U16(data_size);
        p.raw_len = static_cast<u16>(w.Length());
        p.nv_index = kIdx;
        p.name_alg = name_alg;
        p.attributes = attrs;
        p.data_size = data_size;
        return p;
    };

    EXPECT_TRUE(nv::CounterPublicMatches(make(nv::kCounterAttributes, wire::kAlgSha256, 8), name, sizeof(name), kIdx));
    // Owner-write instead of auth-write; ORDERLY; DA-protected; policy-delete.
    EXPECT_FALSE(nv::CounterPublicMatches(
        make((nv::kCounterAttributes & ~nv::kAttrAuthWrite) | 0x2u, wire::kAlgSha256, 8), name, sizeof(name), kIdx));
    EXPECT_FALSE(nv::CounterPublicMatches(make(nv::kCounterAttributes | (1u << 26), wire::kAlgSha256, 8), name,
                                          sizeof(name), kIdx));
    EXPECT_FALSE(nv::CounterPublicMatches(make(nv::kCounterAttributes & ~nv::kAttrNoDa, wire::kAlgSha256, 8), name,
                                          sizeof(name), kIdx));
    EXPECT_FALSE(nv::CounterPublicMatches(make(nv::kCounterAttributes | (1u << 10), wire::kAlgSha256, 8), name,
                                          sizeof(name), kIdx));
    // Ordinary index (TPM_NT_ORDINARY) of the same size.
    EXPECT_FALSE(nv::CounterPublicMatches(make(nv::kCounterAttributes & ~nv::kAttrTypeMask, wire::kAlgSha256, 8), name,
                                          sizeof(name), kIdx));
    // SHA-1 nameAlg, wrong size.
    EXPECT_FALSE(nv::CounterPublicMatches(make(nv::kCounterAttributes, static_cast<u16>(0x0004) /* TPM_ALG_SHA1 */, 8),
                                          name, sizeof(name), kIdx));
    EXPECT_FALSE(
        nv::CounterPublicMatches(make(nv::kCounterAttributes, wire::kAlgSha256, 16), name, sizeof(name), kIdx));

    // Right public area, wrong Name (one flipped bit / short / the WRITTEN Name).
    const nv::NvPublic good = make(nv::kCounterAttributes, wire::kAlgSha256, 8);
    u8 bad_name[nv::kCounterNameBytes];
    std::memcpy(bad_name, name, sizeof(name));
    bad_name[20] ^= 0x01;
    EXPECT_FALSE(nv::CounterPublicMatches(good, bad_name, sizeof(bad_name), kIdx));
    EXPECT_FALSE(nv::CounterPublicMatches(good, name, sizeof(name) - 1, kIdx));
    u8 written_name[nv::kCounterNameBytes];
    EXPECT_TRUE(nv::ComputeCounterName(kIdx, nv::kCounterAttributes | nv::kAttrWritten, written_name));
    EXPECT_FALSE(nv::CounterPublicMatches(good, written_name, sizeof(written_name), kIdx));
    EXPECT_FALSE(nv::CounterPublicMatches(good, nullptr, sizeof(name), kIdx));

    // Non-empty authPolicy (a 32-byte policy makes the area 46 bytes).
    nv::NvPublic with_policy{};
    wire::Writer w(with_policy.raw, sizeof(with_policy.raw));
    w.U32(kIdx);
    w.U16(wire::kAlgSha256);
    w.U32(nv::kCounterAttributes);
    const u8 policy[32] = {1};
    w.Buffer2B(policy, sizeof(policy));
    w.U16(8);
    with_policy.raw_len = static_cast<u16>(w.Length());
    EXPECT_FALSE(nv::CounterPublicMatches(with_policy, name, sizeof(name), kIdx));
}

// ---------------------------------------------------------------------------
// Fake TPM for the Ensure / Read / Increment logic
// ---------------------------------------------------------------------------

struct FakeTpm
{
    bool defined = false;
    bool written = false;
    u32 index = 0;
    u8 pub[nv::kMaxNvPublicBytes] = {};
    u16 pub_len = 0;
    u64 value = 0;
    u64 max_ever = 0; // TPM-wide maxCount of deleted counters (reference implementation)
    bool corrupt_name = false;
    bool truncate_read_public = false;
    bool increment_is_noop = false;  // acks NV_Increment without doing it
    bool define_drops_no_da = false; // stores a different public area than it was sent
    bool bus_fail = false;
    u32 bus_fail_cc = 0;         // bus failure on this command code only
    bool malformed_read = false; // NV_Read answers with a 4-byte buffer
    u32 force_rc_cc = 0;
    u32 force_rc = 0;
    u32 gate_refusals = 0;
    std::vector<u32> log;
};

void PresetIndex(FakeTpm& t, u32 attrs, u16 data_size, bool written, u64 value)
{
    wire::Writer w(t.pub, sizeof(t.pub));
    w.U32(kIdx);
    w.U16(wire::kAlgSha256);
    w.U32(attrs);
    w.U16(0);
    w.U16(data_size);
    t.pub_len = static_cast<u16>(w.Length());
    t.index = kIdx;
    t.defined = true;
    t.written = written;
    t.value = value;
    t.max_ever = value;
}

bool FakeError(u8* rsp, u32 rc, u32* out_len, u32* out_rc)
{
    *out_len = MakeErrorRsp(rsp, rc);
    *out_rc = rc;
    return true;
}

bool FakeTransact(void* ctx, const u8* cmd, u32 len, u8* rsp, u32 cap, u32* out_len, u32* out_rc)
{
    FakeTpm& t = *static_cast<FakeTpm*>(ctx);
    if (!wire::CommandBytesAllowed(cmd, len))
    {
        ++t.gate_refusals; // the real transports refuse before the bus
        return false;
    }
    wire::Reader r(cmd, len);
    (void)r.U16();
    (void)r.U32();
    const u32 cc = r.U32();
    t.log.push_back(cc);
    if (t.bus_fail || (t.bus_fail_cc != 0 && cc == t.bus_fail_cc))
        return false;
    if (t.force_rc != 0 && cc == t.force_rc_cc)
        return FakeError(rsp, t.force_rc, out_len, out_rc);
    *out_rc = wire::kRcSuccess;

    if (cc == wire::kCcNvReadPublic)
    {
        const u32 handle = r.U32();
        if (!t.defined || handle != t.index)
            return FakeError(rsp, 0x18Bu, out_len, out_rc);
        u8 cur[nv::kMaxNvPublicBytes];
        std::memcpy(cur, t.pub, t.pub_len);
        if (t.written)
            cur[6] = static_cast<u8>(cur[6] | (nv::kAttrWritten >> 24));
        u8 name[nv::kCounterNameBytes] = {0x00, 0x0B};
        duetos::crypto::Sha256Hash(cur, t.pub_len, name + 2);
        if (t.corrupt_name)
            name[10] ^= 0x80;
        *out_len = MakeReadPublicRsp(rsp, cap, cur, t.pub_len, name, sizeof(name));
        if (t.truncate_read_public)
            *out_len -= 3;
        return true;
    }
    if (cc == wire::kCcNvDefineSpace)
    {
        (void)r.U32();         // authHandle (gate checked it is the owner)
        (void)r.Skip(r.U32()); // auth area
        (void)r.Skip2B();      // Index authValue
        const u16 public_size = r.U16();
        if (t.defined)
            return FakeError(rsp, wire::kRcNvDefined, out_len, out_rc);
        if (public_size > sizeof(t.pub) || !r.Bytes(t.pub, public_size, sizeof(t.pub)))
            return FakeError(rsp, wire::kRcSize, out_len, out_rc);
        t.pub_len = public_size;
        if (t.define_drops_no_da)
            t.pub[6] = static_cast<u8>(t.pub[6] & ~(nv::kAttrNoDa >> 24));
        wire::Reader pr(t.pub, public_size);
        t.index = pr.U32();
        t.defined = true;
        t.written = false;
        *out_len = MakeSessionsRsp(rsp, cap, nullptr, 0);
        return true;
    }
    if (cc == wire::kCcNvIncrement || cc == wire::kCcNvRead)
    {
        (void)r.U32(); // authHandle
        const u32 handle = r.U32();
        if (!t.defined || handle != t.index)
            return FakeError(rsp, 0x28Bu, out_len, out_rc);
        if (cc == wire::kCcNvIncrement)
        {
            if (!t.increment_is_noop)
            {
                t.value = t.written ? t.value + 1 : t.max_ever + 1;
                t.written = true;
                if (t.value > t.max_ever)
                    t.max_ever = t.value;
            }
            *out_len = MakeSessionsRsp(rsp, cap, nullptr, 0);
            return true;
        }
        if (!t.written)
            return FakeError(rsp, wire::kRcNvUninitialized, out_len, out_rc);
        u8 params[10] = {0x00, 0x08};
        for (u32 i = 0; i < 8; ++i)
            params[2 + i] = static_cast<u8>(t.value >> (56 - 8 * i));
        if (t.malformed_read)
            params[1] = 0x04; // TPM2B size 4: not a counter value
        *out_len = MakeSessionsRsp(rsp, cap, params, sizeof(params));
        return true;
    }
    return FakeError(rsp, 0x143u, out_len, out_rc); // TPM_RC_COMMAND_CODE
}

nv::NvTransport TransportFor(FakeTpm& t)
{
    return nv::NvTransport{&t, &FakeTransact};
}

bool LogIs(const FakeTpm& t, std::initializer_list<u32> expected)
{
    return t.log == std::vector<u32>(expected);
}

constexpr u32 RP = wire::kCcNvReadPublic;
constexpr u32 DS = wire::kCcNvDefineSpace;
constexpr u32 INC = wire::kCcNvIncrement;
constexpr u32 RD = wire::kCcNvRead;

void TestEnsureFreshThenAdopt()
{
    FakeTpm t;
    const nv::NvTransport tr = TransportFor(t);

    auto first = nv::NvCounterEnsure(tr, kIdx);
    REQUIRE(first.has_value());
    EXPECT_EQ(first.value(), 1u);
    EXPECT_TRUE(LogIs(t, {RP, DS, RP, INC, RP, RD}));

    // Second boot: adopt without redefining, value unchanged.
    t.log.clear();
    auto again = nv::NvCounterEnsure(tr, kIdx);
    REQUIRE(again.has_value());
    EXPECT_EQ(again.value(), 1u);
    EXPECT_TRUE(LogIs(t, {RP, RD}));

    t.log.clear();
    auto bumped = nv::NvCounterIncrement(tr, kIdx);
    REQUIRE(bumped.has_value());
    EXPECT_EQ(bumped.value(), 2u);
    EXPECT_TRUE(LogIs(t, {RP, INC, RD}));

    t.log.clear();
    auto read = nv::NvCounterRead(tr, kIdx);
    REQUIRE(read.has_value());
    EXPECT_EQ(read.value(), 2u);
    EXPECT_TRUE(LogIs(t, {RP, RD}));
    EXPECT_EQ(t.gate_refusals, 0u);
}

void TestRedefinedCounterNeverRollsBack()
{
    // An attacker undefines the Index at 41 and redefines it identically:
    // the first increment starts at maxCount + 1 (Part 1 §37.2.6.3), so the epoch
    // check sees a forward jump, never a replayable lower value.
    FakeTpm t;
    t.max_ever = 41;
    auto v = nv::NvCounterEnsure(TransportFor(t), kIdx);
    REQUIRE(v.has_value());
    EXPECT_TRUE(v.value() > 41u);
}

void TestForeignIndexRefused()
{
    // Owner-write/owner-read counter at our handle: taken, never adopted,
    // and nothing beyond the ReadPublic is sent.
    FakeTpm t;
    PresetIndex(t, (nv::kCounterAttributes & ~(nv::kAttrAuthWrite | nv::kAttrAuthRead)) | 0x2u | (1u << 17), 8, true,
                7);
    const nv::NvTransport tr = TransportFor(t);
    auto e = nv::NvCounterEnsure(tr, kIdx);
    EXPECT_FALSE(e.has_value());
    EXPECT_EQ(e.error(), TpmNvError::IndexMismatch);
    EXPECT_TRUE(LogIs(t, {RP}));
    t.log.clear();
    EXPECT_EQ(nv::NvCounterIncrement(tr, kIdx).error(), TpmNvError::IndexMismatch);
    EXPECT_EQ(nv::NvCounterRead(tr, kIdx).error(), TpmNvError::IndexMismatch);
    EXPECT_TRUE(LogIs(t, {RP, RP}));
    EXPECT_EQ(t.value, 7u); // untouched

    FakeTpm ordinary; // TPM_NT_ORDINARY, same auth bits and size
    PresetIndex(ordinary, nv::kCounterAttributes & ~nv::kAttrTypeMask, 8, true, 0);
    EXPECT_EQ(nv::NvCounterEnsure(TransportFor(ordinary), kIdx).error(), TpmNvError::IndexMismatch);

    FakeTpm wrong_size;
    PresetIndex(wrong_size, nv::kCounterAttributes, 16, true, 0);
    EXPECT_EQ(nv::NvCounterEnsure(TransportFor(wrong_size), kIdx).error(), TpmNvError::IndexMismatch);

    FakeTpm bad_name; // template-perfect public area, Name that does not hash it
    PresetIndex(bad_name, nv::kCounterAttributes, 8, true, 3);
    bad_name.corrupt_name = true;
    EXPECT_EQ(nv::NvCounterEnsure(TransportFor(bad_name), kIdx).error(), TpmNvError::IndexMismatch);
    EXPECT_EQ(nv::NvCounterRead(TransportFor(bad_name), kIdx).error(), TpmNvError::IndexMismatch);
}

void TestTpmRefusalsMapToDistinctErrors()
{
    struct Case
    {
        u32 cc;
        u32 rc;
        TpmNvError expected;
    };
    const Case cases[] = {
        {DS, wire::kRcNvSpace, TpmNvError::NvSpaceExhausted},
        {DS, 0x9A2u, TpmNvError::AuthFailed}, // owner password set by another OS
        {DS, 0x185u, TpmNvError::AuthFailed}, // owner hierarchy disabled
        {INC, wire::kRcLockout, TpmNvError::Lockout},
        {INC, wire::kRcNvRate, TpmNvError::NvBusy},
        {RD, wire::kRcNvUnavailable, TpmNvError::NvBusy},
        {RP, wire::kRcFailure, TpmNvError::TpmError},
    };
    for (const Case& c : cases)
    {
        FakeTpm t;
        t.force_rc_cc = c.cc;
        t.force_rc = c.rc;
        auto e = nv::NvCounterEnsure(TransportFor(t), kIdx);
        EXPECT_FALSE(e.has_value());
        EXPECT_EQ(e.error(), c.expected);
    }
}

void TestUninitializedAndUndefined()
{
    FakeTpm none;
    EXPECT_EQ(nv::NvCounterRead(TransportFor(none), kIdx).error(), TpmNvError::NotDefined);
    EXPECT_EQ(nv::NvCounterIncrement(TransportFor(none), kIdx).error(), TpmNvError::NotDefined);
    EXPECT_TRUE(LogIs(none, {RP, RP})); // nothing is defined behind the caller's back

    // Defined but never incremented (crash between define and first increment).
    FakeTpm fresh;
    PresetIndex(fresh, nv::kCounterAttributes, 8, false, 0);
    EXPECT_EQ(nv::NvCounterRead(TransportFor(fresh), kIdx).error(), TpmNvError::Uninitialized);
    EXPECT_TRUE(LogIs(fresh, {RP}));
    fresh.log.clear();
    auto v = nv::NvCounterEnsure(TransportFor(fresh), kIdx);
    REQUIRE(v.has_value());
    EXPECT_EQ(v.value(), 1u);
    EXPECT_TRUE(LogIs(fresh, {RP, INC, RP, RD}));

    // A TPM that acknowledges the increment but leaves WRITTEN clear.
    FakeTpm liar;
    PresetIndex(liar, nv::kCounterAttributes, 8, false, 0);
    liar.increment_is_noop = true;
    EXPECT_EQ(nv::NvCounterEnsure(TransportFor(liar), kIdx).error(), TpmNvError::Corrupt);

    // A TPM that stores something other than what we just defined is
    // Corrupt, not a foreign Index, and nothing is incremented.
    FakeTpm altered;
    altered.define_drops_no_da = true;
    EXPECT_EQ(nv::NvCounterEnsure(TransportFor(altered), kIdx).error(), TpmNvError::Corrupt);
    EXPECT_TRUE(LogIs(altered, {RP, DS, RP}));
}

void TestTransportAndArgumentFailures()
{
    FakeTpm bus;
    bus.bus_fail = true;
    EXPECT_EQ(nv::NvCounterEnsure(TransportFor(bus), kIdx).error(), TpmNvError::Transport);

    FakeTpm truncated;
    PresetIndex(truncated, nv::kCounterAttributes, 8, true, 5);
    truncated.truncate_read_public = true;
    EXPECT_EQ(nv::NvCounterEnsure(TransportFor(truncated), kIdx).error(), TpmNvError::Corrupt);

    FakeTpm t;
    const nv::NvTransport tr = TransportFor(t);
    EXPECT_EQ(nv::NvCounterEnsure(tr, 0x01C00002u).error(), TpmNvError::InvalidIndex); // EK certificate
    EXPECT_EQ(nv::NvCounterRead(tr, 0x017FFFFFu).error(), TpmNvError::InvalidIndex);
    EXPECT_EQ(nv::NvCounterIncrement(tr, 0x81000001u).error(), TpmNvError::InvalidIndex);
    EXPECT_TRUE(t.log.empty());
    EXPECT_EQ(t.gate_refusals, 0u);

    const nv::NvTransport absent{nullptr, nullptr};
    EXPECT_EQ(nv::NvCounterEnsure(absent, kIdx).error(), TpmNvError::NoDevice);
}

// NvCounterReadAnchored (the sealed-baseline check's read, tpm_baseline_store.h):
// "counter proven, value unreadable" must be distinguishable from "existence
// unknown or disproved", and the error itself must pass through unchanged.
void TestReadAnchoredProvesExistence()
{
    struct ReadFailure
    {
        u32 rc;
        TpmNvError expected;
    };
    const ReadFailure read_failures[] = {
        {wire::kRcRetry, TpmNvError::NvBusy},
        {wire::kRcNvUnavailable, TpmNvError::NvBusy},
        {0x9A2u, TpmNvError::AuthFailed},
        {wire::kRcFailure, TpmNvError::TpmError},
        {wire::kRcNvLocked, TpmNvError::IndexMismatch},
        // Codes that contradict the ReadPublic just before: still proven.
        {0x28Bu, TpmNvError::NotDefined},
        {wire::kRcNvUninitialized, TpmNvError::Uninitialized},
    };
    for (const ReadFailure& f : read_failures)
    {
        FakeTpm t;
        PresetIndex(t, nv::kCounterAttributes, 8, true, 7);
        t.force_rc_cc = RD;
        t.force_rc = f.rc;
        bool proven = false;
        auto r = nv::NvCounterReadAnchored(TransportFor(t), kIdx, &proven);
        REQUIRE(!r.has_value());
        EXPECT_EQ(r.error(), f.expected);
        EXPECT_TRUE(proven);
        EXPECT_TRUE(LogIs(t, {RP, RD}));
        // The plain read reports the same error.
        EXPECT_EQ(nv::NvCounterRead(TransportFor(t), kIdx).error(), f.expected);
    }

    FakeTpm read_bus;
    PresetIndex(read_bus, nv::kCounterAttributes, 8, true, 7);
    read_bus.bus_fail_cc = RD;
    bool proven = false;
    EXPECT_EQ(nv::NvCounterReadAnchored(TransportFor(read_bus), kIdx, &proven).error(), TpmNvError::Transport);
    EXPECT_TRUE(proven);

    FakeTpm read_malformed;
    PresetIndex(read_malformed, nv::kCounterAttributes, 8, true, 7);
    read_malformed.malformed_read = true;
    proven = false;
    EXPECT_EQ(nv::NvCounterReadAnchored(TransportFor(read_malformed), kIdx, &proven).error(), TpmNvError::Corrupt);
    EXPECT_TRUE(proven);

    FakeTpm good;
    PresetIndex(good, nv::kCounterAttributes, 8, true, 7);
    proven = false;
    auto value = nv::NvCounterReadAnchored(TransportFor(good), kIdx, &proven);
    REQUIRE(value.has_value());
    EXPECT_EQ(value.value(), 7u);
    EXPECT_TRUE(proven);
    EXPECT_TRUE(nv::NvCounterReadAnchored(TransportFor(good), kIdx, nullptr).has_value());

    // Not proven: every ReadPublic failure, a foreign or never-incremented
    // Index, and an invalid index. A stale `true` from the caller is cleared.
    struct Unproven
    {
        const char* what;
        FakeTpm tpm;
        TpmNvError expected;
    };
    std::vector<Unproven> unproven;
    unproven.push_back({"undefined", FakeTpm{}, TpmNvError::NotDefined});
    {
        Unproven u{"uninitialized", FakeTpm{}, TpmNvError::Uninitialized};
        PresetIndex(u.tpm, nv::kCounterAttributes, 8, false, 0);
        unproven.push_back(u);
    }
    {
        Unproven u{"foreign attributes", FakeTpm{}, TpmNvError::IndexMismatch};
        PresetIndex(u.tpm, nv::kCounterAttributes & ~nv::kAttrNoDa, 8, true, 7);
        unproven.push_back(u);
    }
    {
        Unproven u{"wrong Name", FakeTpm{}, TpmNvError::IndexMismatch};
        PresetIndex(u.tpm, nv::kCounterAttributes, 8, true, 7);
        u.tpm.corrupt_name = true;
        unproven.push_back(u);
    }
    {
        Unproven u{"ReadPublic busy", FakeTpm{}, TpmNvError::NvBusy};
        PresetIndex(u.tpm, nv::kCounterAttributes, 8, true, 7);
        u.tpm.force_rc_cc = RP;
        u.tpm.force_rc = wire::kRcRetry;
        unproven.push_back(u);
    }
    {
        Unproven u{"ReadPublic bus failure", FakeTpm{}, TpmNvError::Transport};
        PresetIndex(u.tpm, nv::kCounterAttributes, 8, true, 7);
        u.tpm.bus_fail_cc = RP;
        unproven.push_back(u);
    }
    {
        Unproven u{"ReadPublic truncated", FakeTpm{}, TpmNvError::Corrupt};
        PresetIndex(u.tpm, nv::kCounterAttributes, 8, true, 7);
        u.tpm.truncate_read_public = true;
        unproven.push_back(u);
    }
    for (Unproven& u : unproven)
    {
        proven = true;
        auto r = nv::NvCounterReadAnchored(TransportFor(u.tpm), kIdx, &proven);
        REQUIRE(!r.has_value());
        EXPECT_EQ(r.error(), u.expected);
        EXPECT_FALSE(proven);
        // NV_Read is never reached without a matching, written Index.
        EXPECT_TRUE(LogIs(u.tpm, {RP}));
        if (proven || r.error() != u.expected)
            std::printf("  unproven case failed: %s\n", u.what);
    }

    FakeTpm idx;
    proven = true;
    EXPECT_EQ(nv::NvCounterReadAnchored(TransportFor(idx), 0x017FFFFFu, &proven).error(), TpmNvError::InvalidIndex);
    EXPECT_FALSE(proven);
    EXPECT_TRUE(idx.log.empty());
}

} // namespace

int main()
{
    TestAllowListAndGate();
    TestBuilderGoldenBytes();
    TestCounterNameGolden();
    TestParseReadPublic();
    TestParseNoParametersAndReadCounter();
    TestClassifyResponseCodes();
    TestCounterPublicMatchesRefusals();
    TestEnsureFreshThenAdopt();
    TestRedefinedCounterNeverRollsBack();
    TestForeignIndexRefused();
    TestTpmRefusalsMapToDistinctErrors();
    TestUninitializedAndUndefined();
    TestTransportAndArgumentFailures();
    TestReadAnchoredProvesExistence();
    return finish_main("tpm_nv_w2t");
}
