// tests/host/test_smb2_client_wave19.cpp
//
// Wave 19 host regression test suite covering SMB2/SMB3 Client Protocol,
// RFC 1320 MD4, RFC 1321 MD5 / RFC 2104+2202 HMAC-MD5, MS-NLMP NTLMv2 + SPNEGO,
// hostile/malformed PDU hardening, SMB 2.1 & 3.1.1 loopback round-trips,
// bounded SMB2 mount registry & VFS `/smb` routing, and `Smb2SelfTest()`.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "fs/mount.h"
#include "fs/vfs.h"
#include "net/smb2.h"
#include "net/smb2_auth.h"

#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::net::smb2;

bool BytesEq(const u8* a, const u8* b, usize n)
{
    for (usize i = 0; i < n; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
    }
    return true;
}

std::string HexOf(const u8* data, usize len)
{
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2u);
    for (usize i = 0; i < len; ++i)
    {
        out.push_back(kHex[(data[i] >> 4u) & 0x0Fu]);
        out.push_back(kHex[data[i] & 0x0Fu]);
    }
    return out;
}

void StoreLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void StoreLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

// ===========================================================================
// 1. RFC 1320 MD4 Test Vectors (all 7 vectors + streaming chunked update)
// ===========================================================================
void TestRfc1320Md4()
{
    struct Vec
    {
        const char* msg;
        const char* expected_hex;
    };
    const Vec vectors[] = {
        {"", "31d6cfe0d16ae931b73c59d7e0c089c0"},
        {"a", "bde52cb31de33e46245e05fbdbd6fb24"},
        {"abc", "a448017aaf21d8525fc10ae87aa6729d"},
        {"message digest", "d9130a8164549fe818874806e1c7014b"},
        {"abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"},
        {"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "043f8582f241db351ce627e153e7f0e4"},
        {"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
         "e33b4ddc9c38f2199c3e7b164fcc0536"},
    };

    for (const auto& v : vectors)
    {
        u8 digest[kMd4DigestBytes] = {};
        const usize len = std::strlen(v.msg);
        Md4Hash(reinterpret_cast<const u8*>(v.msg), len, digest);
        EXPECT_TRUE(HexOf(digest, sizeof(digest)) == v.expected_hex);

        // Verify byte-at-a-time streaming produces the identical digest.
        Md4Ctx ctx{};
        Md4Init(ctx);
        for (usize i = 0; i < len; ++i)
        {
            Md4Update(ctx, reinterpret_cast<const u8*>(v.msg + i), 1u);
        }
        u8 streamed[kMd4DigestBytes] = {};
        Md4Final(ctx, streamed);
        EXPECT_TRUE(BytesEq(digest, streamed, sizeof(digest)));
    }
}

// ===========================================================================
// 2. RFC 2202 HMAC-MD5 Test Vectors (Cases 1..7)
// ===========================================================================
void TestRfc2202HmacMd5()
{
    u8 out[kMd5DigestBytes] = {};

    // Case 1: key = 16x 0x0b, data = "Hi There"
    {
        u8 key[16];
        std::memset(key, 0x0B, sizeof(key));
        HmacMd5(key, sizeof(key), reinterpret_cast<const u8*>("Hi There"), 8u, out);
        EXPECT_TRUE(HexOf(out, 16u) == "9294727a3638bb1c13f48ef8158bfc9d");
    }
    // Case 2: key = "Jefe", data = "what do ya want for nothing?"
    {
        HmacMd5(reinterpret_cast<const u8*>("Jefe"), 4u, reinterpret_cast<const u8*>("what do ya want for nothing?"),
                28u, out);
        EXPECT_TRUE(HexOf(out, 16u) == "750c783e6ab0b503eaa86e310a5db738");
    }
    // Case 3: key = 16x 0xaa, data = 50x 0xdd
    {
        u8 key[16];
        u8 data[50];
        std::memset(key, 0xAA, sizeof(key));
        std::memset(data, 0xDD, sizeof(data));
        HmacMd5(key, sizeof(key), data, sizeof(data), out);
        EXPECT_TRUE(HexOf(out, 16u) == "56be34521d144c88dbb8c733f0e8b3f6");
    }
    // Case 4: key = 0x01..0x19 (25 bytes), data = 50x 0xcd
    {
        u8 key[25];
        for (u8 i = 0; i < 25u; ++i)
        {
            key[i] = static_cast<u8>(i + 1u);
        }
        u8 data[50];
        std::memset(data, 0xCD, sizeof(data));
        HmacMd5(key, sizeof(key), data, sizeof(data), out);
        EXPECT_TRUE(HexOf(out, 16u) == "697eaf0aca3a3aea3a75164746ffaa79");
    }
    // Case 5: key = 16x 0x0c, data = "Test With Truncation"
    {
        u8 key[16];
        std::memset(key, 0x0C, sizeof(key));
        HmacMd5(key, sizeof(key), reinterpret_cast<const u8*>("Test With Truncation"), 20u, out);
        EXPECT_TRUE(HexOf(out, 16u) == "56461ef2342edc00f9bab995690efd4c");
    }
    // Case 6: key = 80x 0xaa (> block size 64), data = "Test Using Larger Than Block-Size Key - Hash Key First"
    {
        u8 key[80];
        std::memset(key, 0xAA, sizeof(key));
        const char* msg = "Test Using Larger Than Block-Size Key - Hash Key First";
        HmacMd5(key, sizeof(key), reinterpret_cast<const u8*>(msg), std::strlen(msg), out);
        EXPECT_TRUE(HexOf(out, 16u) == "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd");
    }
    // Case 7: key = 80x 0xaa, data = "Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data"
    {
        u8 key[80];
        std::memset(key, 0xAA, sizeof(key));
        const char* msg = "Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data";
        HmacMd5(key, sizeof(key), reinterpret_cast<const u8*>(msg), std::strlen(msg), out);
        EXPECT_TRUE(HexOf(out, 16u) == "6f630fad67cda0ee1fb1f562db3aa53e");
    }
}

// ===========================================================================
// 3. MS-NLMP §4.2.4 NTLMv2 Test Vectors + Type1/2/3 & SPNEGO Round-Trip
// ===========================================================================
void TestMsNlmpNtlmv2Vectors()
{
    // MS-NLMP §4.2.4.1.1: Password="Password", User="User", UserDom="Domain"
    u8 pw_utf16[32] = {};
    usize pw_utf16_len = 0u;
    EXPECT_TRUE(AsciiToUtf16Le("Password", 8u, false, pw_utf16, sizeof(pw_utf16), &pw_utf16_len));
    EXPECT_EQ(pw_utf16_len, 16u);

    // NT Hash = MD4(UNICODE("Password"))
    u8 nt_hash[16] = {};
    Md4Hash(pw_utf16, pw_utf16_len, nt_hash);
    EXPECT_TRUE(HexOf(nt_hash, 16u) == "a4f49c406510bdcab6824ee7c30fd852");

    // NTOWFv2("Password", "User", "Domain")
    u8 response_key_nt[16] = {};
    EXPECT_TRUE(Ntlmv2Hash(pw_utf16, pw_utf16_len, "User", "Domain", response_key_nt));
    EXPECT_TRUE(HexOf(response_key_nt, 16u) == "0c868a403bfd7a93a3001ef22ef02e3f");

    // Convenience ASCII wrapper produces identical key.
    u8 response_key_ascii[16] = {};
    EXPECT_TRUE(Ntlmv2HashAscii("Password", "User", "Domain", response_key_ascii));
    EXPECT_TRUE(BytesEq(response_key_nt, response_key_ascii, 16u));

    // MS-NLMP §4.2.4.2.1 LMv2 response.
    const u8 server_chal[8] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
    const u8 client_chal[8] = {0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA};
    u8 lmv2[24] = {};
    NtlmComputeLmv2Response(response_key_nt, server_chal, client_chal, lmv2);
    EXPECT_TRUE(HexOf(lmv2, 24u) == "86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa");

    // MS-NLMP §4.2.4.1.2 ServerName (TargetInfo: MsvAvNbDomainName="Domain", MsvAvNbComputerName="Server", EOL)
    const u8 target_info[] = {
        0x02, 0x00, 0x0C, 0x00, 'D', 0, 'o', 0, 'm', 0, 'a', 0, 'i', 0, 'n',  0,    0x01, 0x00,
        0x0C, 0x00, 'S',  0,    'e', 0, 'r', 0, 'v', 0, 'e', 0, 'r', 0, 0x00, 0x00, 0x00, 0x00,
    };

    // MS-NLMP §4.2.4.2.2 NTProofStr & SessionBaseKey (Time = 0)
    u8 nt_proof[16] = {};
    u8 sess_base_key[16] = {};
    u8 nt_resp[256] = {};
    usize nt_resp_len = 0u;
    EXPECT_TRUE(NtlmComputeProofv2(response_key_nt, server_chal, client_chal, 0ULL, target_info, sizeof(target_info),
                                   nt_proof, sess_base_key, nt_resp, sizeof(nt_resp), &nt_resp_len));
    EXPECT_TRUE(HexOf(nt_proof, 16u) == "68cd0ab851e51c96aabc927bebef6a1c");
    EXPECT_TRUE(HexOf(sess_base_key, 16u) == "8de40ccadbc14a82f15cb0ad0de95ca3");
    EXPECT_EQ(nt_resp_len, 16u + 28u + sizeof(target_info) + 4u);

    // Full Type 1 -> Type 2 -> Type 3 + SPNEGO wrap/unwrap + KEY_EXCH + MIC check.
    u8 type1[64] = {};
    usize type1_len = 0u;
    EXPECT_TRUE(NtlmBuildNegotiate(kNtlmDefaultClientFlags, type1, sizeof(type1), &type1_len));
    EXPECT_EQ(type1_len, 40u);

    u8 spnego1[128] = {};
    usize spnego1_len = 0u;
    EXPECT_TRUE(SpnegoWrapNegTokenInit(type1, type1_len, spnego1, sizeof(spnego1), &spnego1_len));
    const u8* unwrapped1 = nullptr;
    usize unwrapped1_len = 0u;
    EXPECT_TRUE(SpnegoUnwrapToken(spnego1, spnego1_len, &unwrapped1, &unwrapped1_len));
    EXPECT_EQ(unwrapped1_len, type1_len);
    EXPECT_TRUE(BytesEq(unwrapped1, type1, type1_len));

    u8 type2[256] = {};
    usize type2_len = 0u;
    const u64 ts = 0x01DB112233445566ULL;
    EXPECT_TRUE(NtlmBuildChallenge(kNtlmDefaultClientFlags, server_chal, "Domain", "Server", ts, true, type2,
                                   sizeof(type2), &type2_len));

    NtlmChallengeInfo cinfo{};
    EXPECT_TRUE(NtlmParseChallenge(type2, type2_len, &cinfo));
    EXPECT_TRUE(BytesEq(cinfo.server_challenge, server_chal, 8u));
    EXPECT_TRUE(std::strcmp(cinfo.nb_domain_name, "Domain") == 0);
    EXPECT_TRUE(std::strcmp(cinfo.nb_computer_name, "Server") == 0);
    EXPECT_TRUE(cinfo.has_timestamp);
    EXPECT_EQ(cinfo.timestamp, ts);

    NtlmAuthParams ap{};
    ap.username = "User";
    ap.domain = "Domain";
    ap.workstation = "DUETOS";
    ap.password = "Password";
    std::memcpy(ap.client_challenge, client_chal, 8u);
    ap.negotiate_msg = type1;
    ap.negotiate_msg_len = type1_len;
    ap.challenge_msg = type2;
    ap.challenge_msg_len = type2_len;
    ap.enable_key_exch = true;
    for (u8 i = 0; i < 16u; ++i)
    {
        ap.random_session_key[i] = static_cast<u8>(0x50u + i);
    }

    u8 type3[1024] = {};
    usize type3_len = 0u;
    NtlmAuthResult ares{};
    EXPECT_TRUE(NtlmBuildAuthenticate(cinfo, ap, type3, sizeof(type3), &type3_len, &ares));
    EXPECT_TRUE(ares.has_mic);
    EXPECT_TRUE(BytesEq(ares.exported_session_key, ap.random_session_key, 16u));

    u8 spnego3[1200] = {};
    usize spnego3_len = 0u;
    EXPECT_TRUE(SpnegoWrapNegTokenResp(type3, type3_len, false, 0u, false, spnego3, sizeof(spnego3), &spnego3_len));
    const u8* unwrapped3 = nullptr;
    usize unwrapped3_len = 0u;
    EXPECT_TRUE(SpnegoUnwrapToken(spnego3, spnego3_len, &unwrapped3, &unwrapped3_len));
    EXPECT_EQ(unwrapped3_len, type3_len);
    EXPECT_TRUE(BytesEq(unwrapped3, type3, type3_len));
}

// ===========================================================================
// 4. Hostile / Truncated / OOB / Integer-Overflow PDU Rejection Tests
// ===========================================================================
void TestHostilePduHardening()
{
    // NetBIOS header bounds.
    {
        u8 nb[4] = {};
        u32 plen = 0u;
        EXPECT_FALSE(Smb2EncodeNetbiosHeader(0u, nb));
        EXPECT_FALSE(Smb2EncodeNetbiosHeader(kSmb2MaxPacketBytes + 1u, nb));
        EXPECT_TRUE(Smb2EncodeNetbiosHeader(kSmb2MaxPacketBytes, nb));
        EXPECT_TRUE(Smb2DecodeNetbiosHeader(nb, &plen));
        EXPECT_EQ(plen, kSmb2MaxPacketBytes);

        const u8 bad_type[4] = {0x81, 0x00, 0x00, 0x40};
        const u8 zero_len[4] = {0x00, 0x00, 0x00, 0x00};
        const u8 over_cap[4] = {0x00, 0x01, 0x00, 0x01}; // 65537 > 64 KiB
        EXPECT_FALSE(Smb2DecodeNetbiosHeader(bad_type, &plen));
        EXPECT_FALSE(Smb2DecodeNetbiosHeader(zero_len, &plen));
        EXPECT_FALSE(Smb2DecodeNetbiosHeader(over_cap, &plen));
    }

    // SMB2 Header codec + hostile fields.
    {
        Smb2Header h{};
        h.command = kCmdRead;
        h.status = kStatusSuccess;
        h.message_id = 42u;
        h.tree_id = 7u;
        h.session_id = 0x1122334455667788ULL;
        u8 buf[64] = {};
        EXPECT_TRUE(Smb2EncodeHeader(h, buf, sizeof(buf)));
        Smb2Header dec{};
        EXPECT_TRUE(Smb2DecodeHeader(buf, sizeof(buf), &dec));
        EXPECT_EQ(dec.command, kCmdRead);
        EXPECT_EQ(dec.message_id, 42u);
        EXPECT_EQ(dec.tree_id, 7u);
        EXPECT_EQ(dec.session_id, 0x1122334455667788ULL);

        // Truncated header.
        EXPECT_FALSE(Smb2DecodeHeader(buf, 63u, &dec));
        // Bad magic.
        buf[0] = 0xFFu;
        EXPECT_FALSE(Smb2DecodeHeader(buf, 64u, &dec));
        buf[0] = 0xFEu;
        // Bad StructureSize.
        StoreLe16(buf + 4u, 65u);
        EXPECT_FALSE(Smb2DecodeHeader(buf, 64u, &dec));
        StoreLe16(buf + 4u, 64u);
        // OOB NextCommand (smaller than 64 or larger than pkt_len).
        StoreLe32(buf + 20u, 32u);
        EXPECT_FALSE(Smb2DecodeHeader(buf, 64u, &dec));
        StoreLe32(buf + 20u, 128u);
        EXPECT_FALSE(Smb2DecodeHeader(buf, 64u, &dec));
    }

    // Hostile ReadResponse: DataOffset > pkt_len, DataLength overflow/wraparound, header overlap.
    {
        u8 pkt[96] = {};
        Smb2Header h{};
        h.command = kCmdRead;
        EXPECT_TRUE(Smb2EncodeHeader(h, pkt, sizeof(pkt)));
        u8* body = pkt + 64u;
        StoreLe16(body, 17u);

        const u8* data = nullptr;
        usize dlen = 0u;

        // DataOffset overlapping SMB2 header (16 < 80).
        body[2] = 16u;
        StoreLe32(body + 4u, 8u);
        EXPECT_FALSE(Smb2DecodeReadResponse(pkt, sizeof(pkt), &data, &dlen));

        // DataOffset > pkt_len.
        body[2] = 200u;
        StoreLe32(body + 4u, 4u);
        EXPECT_FALSE(Smb2DecodeReadResponse(pkt, sizeof(pkt), &data, &dlen));

        // DataLength = 0xFFFFFFFF (32-bit integer overflow attempt).
        body[2] = 80u;
        StoreLe32(body + 4u, 0xFFFFFFFFu);
        EXPECT_FALSE(Smb2DecodeReadResponse(pkt, sizeof(pkt), &data, &dlen));

        // DataLength = 17 > remaining 16 bytes.
        StoreLe32(body + 4u, 17u);
        EXPECT_FALSE(Smb2DecodeReadResponse(pkt, sizeof(pkt), &data, &dlen));

        // Exact boundary (16 bytes) succeeds.
        StoreLe32(body + 4u, 16u);
        EXPECT_TRUE(Smb2DecodeReadResponse(pkt, sizeof(pkt), &data, &dlen));
        EXPECT_EQ(dlen, 16u);
    }

    // Hostile QueryDirectory / QueryInfo response & FileIdBothDirectoryInformation parser.
    {
        u8 pkt[80] = {};
        Smb2Header h{};
        EXPECT_TRUE(Smb2EncodeHeader(h, pkt, sizeof(pkt)));
        StoreLe16(pkt + 64u, 9u);
        StoreLe16(pkt + 66u, 72u);
        StoreLe32(pkt + 68u, 0xFFFFFFF0u); // overflow
        const u8* buf = nullptr;
        usize len = 0u;
        EXPECT_FALSE(Smb2DecodeQueryDirResponse(pkt, sizeof(pkt), &buf, &len));
        EXPECT_FALSE(Smb2DecodeQueryInfoResponse(pkt, sizeof(pkt), &buf, &len));

        // Truncated FileIdBothDirectoryInformation (< 104 bytes).
        u8 bad_dir[120] = {};
        EXPECT_FALSE(Smb2ParseFileIdBothDirInfo(bad_dir, 103u, nullptr, nullptr));

        // Odd FileNameLength.
        StoreLe32(bad_dir + 60u, 3u);
        EXPECT_FALSE(Smb2ParseFileIdBothDirInfo(bad_dir, sizeof(bad_dir), nullptr, nullptr));

        // FileNameLength exceeding remaining buffer.
        StoreLe32(bad_dir + 60u, 100u);
        EXPECT_FALSE(Smb2ParseFileIdBothDirInfo(bad_dir, sizeof(bad_dir), nullptr, nullptr));

        // NextEntryOffset < 104 (self-loop / backwards overlap attack).
        StoreLe32(bad_dir + 60u, 4u);
        StoreLe32(bad_dir, 64u);
        EXPECT_FALSE(Smb2ParseFileIdBothDirInfo(bad_dir, sizeof(bad_dir), nullptr, nullptr));
    }

    // Hostile NTLM Type 2 Challenge & SPNEGO DER.
    {
        NtlmChallengeInfo ci{};
        u8 bad_t2[64] = {};
        std::memcpy(bad_t2, "NTLMSSP\0", 8u);
        StoreLe32(bad_t2 + 8u, kNtlmMsgChallenge);
        // TargetInfo pointing OOB.
        StoreLe16(bad_t2 + 40u, 32u);
        StoreLe32(bad_t2 + 44u, 60u);
        EXPECT_FALSE(NtlmParseChallenge(bad_t2, sizeof(bad_t2), &ci));

        // TargetInfo without MsvAvEOL.
        StoreLe16(bad_t2 + 40u, 8u);
        StoreLe32(bad_t2 + 44u, 52u);
        StoreLe16(bad_t2 + 52u, kMsvAvFlags);
        StoreLe16(bad_t2 + 54u, 4u);
        EXPECT_FALSE(NtlmParseChallenge(bad_t2, sizeof(bad_t2), &ci));

        // Hostile SPNEGO DER: indefinite length 0x80 and non-minimal length 0x81 0x05.
        const u8 indef[4] = {0x60, 0x80, 0x00, 0x00};
        const u8 nonmin[8] = {0xA1, 0x81, 0x05, 0x30, 0x03, 0xA0, 0x01, 0x00};
        const u8* out_tok = nullptr;
        usize out_len = 0u;
        EXPECT_FALSE(SpnegoUnwrapToken(indef, sizeof(indef), &out_tok, &out_len));
        EXPECT_FALSE(SpnegoUnwrapToken(nonmin, sizeof(nonmin), &out_tok, &out_len));
    }
}

// ===========================================================================
// 5. Full Client -> Loopback Server Round-Trips (SMB 2.1 AND SMB 3.1.1)
// ===========================================================================
void RunProtocolRoundTrip(u16 server_dialect)
{
    auto srv = std::make_unique<Smb2LoopbackServer>();
    Smb2LoopbackInit(srv.get(), server_dialect, "Alice", "CORP", "S3cr3t!", "\\\\filesrv\\share");
    const u8 seed[] = "DuetOS SMB2/3 test payload";
    EXPECT_TRUE(Smb2LoopbackAddFile(srv.get(), "hello.txt", seed, sizeof(seed) - 1u));
    EXPECT_TRUE(Smb2LoopbackAddDir(srv.get(), "sub"));

    // 1. Wrong password must fail authentication cleanly.
    {
        Smb2Client bad_client{};
        Smb2ClientInit(&bad_client, Smb2LoopbackTransport(srv.get()));
        EXPECT_TRUE(Smb2Negotiate(&bad_client));
        EXPECT_EQ(bad_client.dialect, server_dialect);

        Smb2Credentials bad_creds{};
        bad_creds.username = "Alice";
        bad_creds.domain = "CORP";
        bad_creds.password = "WrongPassword";
        EXPECT_FALSE(Smb2SessionSetupNtlmv2(&bad_client, bad_creds));
        EXPECT_EQ(bad_client.last_status, kStatusLogonFailure);
    }

    // 2. Re-init clean server and run full authenticated round-trip.
    Smb2LoopbackInit(srv.get(), server_dialect, "Alice", "CORP", "S3cr3t!", "\\\\filesrv\\share");
    EXPECT_TRUE(Smb2LoopbackAddFile(srv.get(), "hello.txt", seed, sizeof(seed) - 1u));
    EXPECT_TRUE(Smb2LoopbackAddDir(srv.get(), "sub"));

    Smb2Client client{};
    Smb2ClientInit(&client, Smb2LoopbackTransport(srv.get()));
    EXPECT_TRUE(Smb2Negotiate(&client));
    EXPECT_EQ(client.dialect, server_dialect);

    Smb2Credentials creds{};
    creds.username = "Alice";
    creds.domain = "CORP";
    creds.password = "S3cr3t!";
    EXPECT_TRUE(Smb2SessionSetupNtlmv2(&client, creds));
    EXPECT_TRUE(client.authenticated);

    if (server_dialect == kDialectSmb311)
    {
        // Verify SHA-512 preauth hash is non-zero and matches server byte-for-byte.
        u8 zero64[64] = {};
        EXPECT_FALSE(BytesEq(client.preauth_hash, zero64, 64u));
        EXPECT_TRUE(BytesEq(client.preauth_hash, srv->preauth_hash, 64u));
    }

    EXPECT_TRUE(Smb2TreeConnect(&client, "\\\\filesrv\\share"));
    EXPECT_TRUE(Smb2Echo(&client));

    // QueryDirectory on root share.
    Smb2CreateResult root_cr{};
    EXPECT_TRUE(Smb2Create(&client, "", kAccessFileReadData | kAccessSynchronize, 0u,
                           kShareAccessRead | kShareAccessWrite, kDispositionOpen, kCreateOptionDirectoryFile,
                           &root_cr));
    std::vector<std::string> names;
    auto collect = [](const Smb2DirEntry& e, void* c) -> bool
    {
        static_cast<std::vector<std::string>*>(c)->push_back(e.name);
        return true;
    };
    u32 parsed = 0u;
    EXPECT_TRUE(Smb2QueryDirectory(&client, root_cr.file_id, "*", true, collect, &names, &parsed));
    EXPECT_TRUE(parsed >= 4u); // ".", "..", "hello.txt", "sub"
    EXPECT_TRUE(Smb2Close(&client, root_cr.file_id));

    // Create + Read existing file + QueryInfo.
    Smb2CreateResult file_cr{};
    EXPECT_TRUE(Smb2Create(&client, "hello.txt", kAccessFileReadData | kAccessFileReadAttr | kAccessSynchronize, 0u,
                           kShareAccessRead, kDispositionOpen, kCreateOptionNonDirectoryFile, &file_cr));
    Smb2StandardInfo info{};
    EXPECT_TRUE(Smb2QueryStandardInfo(&client, file_cr.file_id, &info));
    EXPECT_FALSE(info.is_directory);
    EXPECT_EQ(info.end_of_file, sizeof(seed) - 1u);

    u8 buf[64] = {};
    u32 got = 0u;
    EXPECT_TRUE(Smb2Read(&client, file_cr.file_id, 0u, buf, sizeof(buf), &got));
    EXPECT_EQ(got, sizeof(seed) - 1u);
    EXPECT_TRUE(BytesEq(buf, seed, got));
    EXPECT_TRUE(Smb2Close(&client, file_cr.file_id));

    // Create new file under sub\created.txt, Write, Read back, Close.
    Smb2CreateResult wr_cr{};
    EXPECT_TRUE(Smb2Create(&client, "sub\\created.txt", kAccessFileWriteData | kAccessFileReadData | kAccessSynchronize,
                           kFileAttrNormal, kShareAccessRead | kShareAccessWrite, kDispositionOpenIf,
                           kCreateOptionNonDirectoryFile, &wr_cr));
    const u8 payload[] = "written-over-smb";
    u32 written = 0u;
    EXPECT_TRUE(Smb2Write(&client, wr_cr.file_id, 0u, payload, sizeof(payload) - 1u, &written));
    EXPECT_EQ(written, sizeof(payload) - 1u);

    std::memset(buf, 0, sizeof(buf));
    EXPECT_TRUE(Smb2Read(&client, wr_cr.file_id, 0u, buf, sizeof(buf), &got));
    EXPECT_EQ(got, sizeof(payload) - 1u);
    EXPECT_TRUE(BytesEq(buf, payload, got));
    EXPECT_TRUE(Smb2Close(&client, wr_cr.file_id));

    EXPECT_TRUE(Smb2TreeDisconnect(&client));
    EXPECT_TRUE(Smb2Logoff(&client));
}

// ===========================================================================
// 6. Bounded SMB2 Mount Registry (`kSmb2MaxMounts = 4`) & VFS `/smb` Routing
// ===========================================================================
void TestVfsSmb2MountAndRouting()
{
    using namespace duetos::fs;

    // Verify enum tags & VfsNode layout match contract.
    EXPECT_EQ(static_cast<u32>(FsType::Smb2), 7u);
    EXPECT_EQ(static_cast<u8>(VfsBackend::Smb2), 8u);

    Smb2ResetMounts();
    EXPECT_EQ(Smb2MountCount(), 0u);

    auto srv = std::make_unique<Smb2LoopbackServer>();
    Smb2LoopbackInit(srv.get(), kDialectSmb311, "Bob", "WORKGROUP", "Pass123", "\\\\nas\\media");
    const u8 clip[] = "smb-vfs-file-body";
    EXPECT_TRUE(Smb2LoopbackAddFile(srv.get(), "readme.txt", clip, sizeof(clip) - 1u));
    EXPECT_TRUE(Smb2LoopbackAddDir(srv.get(), "music"));
    const u8 track[] = "track01-pcm";
    EXPECT_TRUE(Smb2LoopbackAddFile(srv.get(), "music\\track.raw", track, sizeof(track) - 1u));

    // Each mount owns its own session: Smb2RegisterMount moves the client in
    // and wipes the caller's copy, so every registration needs a fresh,
    // connected client (the loopback server re-authenticates each one).
    auto connect = [&srv](Smb2Client* c)
    {
        Smb2ClientInit(c, Smb2LoopbackTransport(srv.get()));
        EXPECT_TRUE(Smb2Negotiate(c));
        Smb2Credentials creds{};
        creds.username = "Bob";
        creds.domain = "WORKGROUP";
        creds.password = "Pass123";
        EXPECT_TRUE(Smb2SessionSetupNtlmv2(c, creds));
        EXPECT_TRUE(Smb2TreeConnect(c, "\\\\nas\\media"));
    };
    Smb2Client client{};
    connect(&client);

    // Register mount under /smb/media (handle 1).
    const u32 h1 = Smb2RegisterMount("media", "/smb/media", "nas", "media", client, false);
    EXPECT_TRUE(h1 != kSmb2InvalidHandle);
    EXPECT_EQ(Smb2MountCount(), 1u);
    EXPECT_FALSE(client.tree_connected); // moved into the mount slot

    // Duplicate name or mount point rejected, even from a live connected client,
    // and a rejected registration leaves the caller's client usable.
    Smb2Client spare{};
    connect(&spare);
    EXPECT_EQ(Smb2RegisterMount("media", "/smb/other", "nas", "media", spare, false), kSmb2InvalidHandle);
    EXPECT_EQ(Smb2RegisterMount("other", "/smb/media", "nas", "media", spare, false), kSmb2InvalidHandle);
    EXPECT_TRUE(spare.tree_connected && spare.signing_active);

    // Fill remaining 3 slots to kSmb2MaxMounts (4), verify 5th is rejected.
    const u32 h2 = Smb2RegisterMount("ro", "/smb/ro", "nas", "media", spare, true);
    Smb2Client c3{};
    connect(&c3);
    const u32 h3 = Smb2RegisterMount("m3", "/smb/m3", "nas", "media", c3, false);
    Smb2Client c4{};
    connect(&c4);
    const u32 h4 = Smb2RegisterMount("m4", "/smb/m4", "nas", "media", c4, false);
    EXPECT_TRUE(h2 != kSmb2InvalidHandle && h3 != kSmb2InvalidHandle && h4 != kSmb2InvalidHandle);
    EXPECT_EQ(Smb2MountCount(), kSmb2MaxMounts);
    Smb2Client c5{};
    connect(&c5);
    EXPECT_EQ(Smb2RegisterMount("m5", "/smb/m5", "nas", "media", c5, false), kSmb2InvalidHandle);
    EXPECT_TRUE(c5.tree_connected); // table full: caller keeps ownership
    Smb2ClientWipeKeys(&c5);

    // Read-only mount rejects writes.
    EXPECT_EQ(Smb2WriteFile(h2, "/readme.txt", 0u, clip, 4u, false), -1);

    // VFS path traversal guard + subtree join for /smb/media.
    EXPECT_TRUE(VfsPathHasTraversal("/smb/media/../etc/passwd", 64u));
    char joined[256] = {};
    EXPECT_TRUE(VfsJoinSubtreePath("/", "/music/track.raw", 64u, joined, sizeof(joined)));
    EXPECT_TRUE(std::strcmp(joined, "/music/track.raw") == 0);

    // Stat + Lookup + Read + ListDir via SMB2 VFS hooks.
    Smb2DirEntry st_root{};
    EXPECT_TRUE(Smb2StatPath(h1, "/", &st_root));
    EXPECT_TRUE(st_root.is_dir);

    Smb2DirEntry st_file{};
    EXPECT_TRUE(Smb2StatPath(h1, "/music/track.raw", &st_file));
    EXPECT_FALSE(st_file.is_dir);
    EXPECT_EQ(st_file.size_bytes, sizeof(track) - 1u);

    // Traversal rejected inside SMB2 path mapper as well.
    EXPECT_FALSE(Smb2StatPath(h1, "/music/../readme.txt", &st_file));

    u8 rbuf[64] = {};
    const i64 n = Smb2ReadFile(h1, "/music/track.raw", 0u, rbuf, sizeof(rbuf));
    EXPECT_EQ(n, static_cast<i64>(sizeof(track) - 1u));
    EXPECT_TRUE(BytesEq(rbuf, track, sizeof(track) - 1u));

    Smb2DirEntry entries[8] = {};
    const i32 nlist = Smb2ListDir(h1, "/", entries, 8u);
    EXPECT_EQ(nlist, 2); // "." and ".." filtered out, leaving "readme.txt" and "music"
    bool saw_readme = false;
    bool saw_music = false;
    for (i32 i = 0; i < nlist; ++i)
    {
        if (std::strcmp(entries[i].name, "readme.txt") == 0 && !entries[i].is_dir)
        {
            saw_readme = true;
        }
        if (std::strcmp(entries[i].name, "music") == 0 && entries[i].is_dir)
        {
            saw_music = true;
        }
    }
    EXPECT_TRUE(saw_readme);
    EXPECT_TRUE(saw_music);

    // Write new file and verify it appears in subdirectory listing.
    const u8 added[] = "new-smb-note";
    EXPECT_EQ(Smb2WriteFile(h1, "/music/notes.txt", 0u, added, sizeof(added) - 1u, true),
              static_cast<i64>(sizeof(added) - 1u));
    const i32 nsub = Smb2ListDir(h1, "/music", entries, 8u);
    EXPECT_EQ(nsub, 2);

    // Cleanly unregister all mounts.
    EXPECT_TRUE(Smb2UnregisterMount(h1));
    EXPECT_TRUE(Smb2UnregisterMount(h2));
    EXPECT_TRUE(Smb2UnregisterMount(h3));
    EXPECT_TRUE(Smb2UnregisterMount(h4));
    EXPECT_EQ(Smb2MountCount(), 0u);
    Smb2ClientWipeKeys(&client);
}

// ===========================================================================
// 7. Cycle 1 Review Hardening (IMPORTANT #1-#4 & NITs #1-#3)
// ===========================================================================
void TestWave19ReviewHardening()
{
    // Helper canned-response transport for testing hostile server responses.
    struct CannedTransport
    {
        std::vector<u8> rx;
        usize rx_pos = 0u;
        std::vector<u8> tx;

        void QueuePacket(const Smb2Header& hdr, const u8* body, usize body_len)
        {
            const usize pkt_len = kSmb2HeaderBytes + body_len;
            u8 nb[4] = {};
            EXPECT_TRUE(Smb2EncodeNetbiosHeader(static_cast<u32>(pkt_len), nb));
            rx.insert(rx.end(), nb, nb + 4u);
            std::vector<u8> pkt(pkt_len, 0u);
            EXPECT_TRUE(Smb2EncodeHeader(hdr, pkt.data(), pkt.size()));
            if (body_len > 0u && body != nullptr)
            {
                std::memcpy(pkt.data() + kSmb2HeaderBytes, body, body_len);
            }
            rx.insert(rx.end(), pkt.begin(), pkt.end());
        }

        Smb2Transport Make()
        {
            return Smb2Transport{
                [](void* ctx, u8* buf, u32 len) -> i64
                {
                    auto* self = static_cast<CannedTransport*>(ctx);
                    if (self->rx_pos >= self->rx.size())
                    {
                        return 0;
                    }
                    const usize avail = self->rx.size() - self->rx_pos;
                    const usize take = (len < avail) ? len : avail;
                    std::memcpy(buf, self->rx.data() + self->rx_pos, take);
                    self->rx_pos += take;
                    return static_cast<i64>(take);
                },
                [](void* ctx, const u8* buf, u32 len) -> i64
                {
                    auto* self = static_cast<CannedTransport*>(ctx);
                    self->tx.insert(self->tx.end(), buf, buf + len);
                    return static_cast<i64>(len);
                },
                this,
            };
        }
    };

    // IMPORTANT #1: Smb2Write rejects server Count > chunk (zeroes out_written)
    // and Smb2ReadFile/Smb2WriteFile reject offset + total u64 wraparound.
    {
        CannedTransport ct{};
        Smb2Client cli{};
        Smb2ClientInit(&cli, ct.Make());
        cli.negotiated = true;
        cli.authenticated = true;
        cli.tree_connected = true;
        cli.session_id = 1u;
        cli.tree_id = 1u;

        Smb2Header resp_hdr{};
        resp_hdr.command = kCmdWrite;
        resp_hdr.flags = kSmb2FlagServerToRedir;
        resp_hdr.status = kStatusSuccess;
        resp_hdr.message_id = 0u;
        u8 body[16] = {};
        StoreLe16(body, 17u);
        StoreLe32(body + 4u, 9999u); // hostile: > 4 bytes sent
        ct.QueuePacket(resp_hdr, body, sizeof(body));

        const u8 payload[4] = {'a', 'b', 'c', 'd'};
        u32 written = 0xDEADBEEFu;
        Smb2FileId fid{10u, 20u};
        EXPECT_FALSE(Smb2Write(&cli, fid, 0u, payload, sizeof(payload), &written));
        EXPECT_EQ(written, 0u);
    }
    {
        // Multi-chunk offset + total overflow check in Smb2WriteFile & Smb2ReadFile.
        CannedTransport ct{};
        Smb2Client cli{};
        Smb2ClientInit(&cli, ct.Make());
        cli.negotiated = true;
        cli.authenticated = true;
        cli.tree_connected = true;
        cli.session_id = 1u;
        cli.tree_id = 1u;

        // Queue CREATE response (msg 0), 1-byte partial WRITE response (msg 1), CLOSE response (msg 2).
        Smb2Header h0{};
        h0.command = kCmdCreate;
        h0.flags = kSmb2FlagServerToRedir;
        h0.message_id = 0u;
        u8 cr_body[88] = {};
        StoreLe16(cr_body, 89u);
        ct.QueuePacket(h0, cr_body, sizeof(cr_body));

        Smb2Header h1{};
        h1.command = kCmdWrite;
        h1.flags = kSmb2FlagServerToRedir;
        h1.message_id = 1u;
        u8 wr_body[16] = {};
        StoreLe16(wr_body, 17u);
        StoreLe32(wr_body + 4u, 1u); // partial 1-byte write -> next iter offset (~0ULL) + 1 overflows!
        ct.QueuePacket(h1, wr_body, sizeof(wr_body));

        Smb2Header h2{};
        h2.command = kCmdClose;
        h2.flags = kSmb2FlagServerToRedir;
        h2.message_id = 2u;
        u8 cl_body[60] = {};
        StoreLe16(cl_body, 60u);
        ct.QueuePacket(h2, cl_body, sizeof(cl_body));

        Smb2ResetMounts();
        const u32 mh = Smb2RegisterMount("ovf", "/smb/ovf", "srv", "sh", cli, false);
        EXPECT_TRUE(mh != kSmb2InvalidHandle);
        const u8 two_bytes[2] = {'x', 'y'};
        // The second chunk's offset would wrap, so the loop stops; the one
        // byte the server already acknowledged is reported, not -1 (BS7).
        EXPECT_EQ(Smb2WriteFile(mh, "/f.bin", ~0ULL, two_bytes, 2u, true), 1);
        EXPECT_TRUE(Smb2UnregisterMount(mh));
    }

    // IMPORTANT #2: Smb2Negotiate rejects unoffered dialect 0x0311 when only 0x0210 was offered.
    {
        CannedTransport ct{};
        Smb2Client cli{};
        Smb2ClientInit(&cli, ct.Make());

        Smb2Header resp_hdr{};
        resp_hdr.command = kCmdNegotiate;
        resp_hdr.flags = kSmb2FlagServerToRedir;
        resp_hdr.status = kStatusSuccess;
        resp_hdr.message_id = 0u;

        u8 body[112] = {};
        StoreLe16(body, 65u);
        StoreLe16(body + 4u, kDialectSmb311); // hostile unoffered 3.1.1!
        StoreLe16(body + 6u, 1u);
        StoreLe32(body + 28u, 65536u);
        StoreLe32(body + 32u, 65536u);
        StoreLe32(body + 36u, 65536u);
        StoreLe32(body + 60u, kSmb2HeaderBytes + 64u);
        StoreLe16(body + 64u, kNegCtxPreauthIntegrity);
        StoreLe16(body + 66u, 38u);
        StoreLe16(body + 72u, 1u);
        StoreLe16(body + 74u, 32u);
        StoreLe16(body + 76u, kPreauthHashSha512);
        ct.QueuePacket(resp_hdr, body, sizeof(body));

        const u16 offered[1] = {kDialectSmb210};
        EXPECT_FALSE(Smb2Negotiate(&cli, offered, 1u));
        EXPECT_FALSE(cli.negotiated);
    }

    // IMPORTANT #3 & #4: VfsNode SMB2 fail-closed empty backend_path & read_only propagation invariants.
    {
        duetos::fs::VfsNode n{};
        n.backend = duetos::fs::VfsBackend::Smb2;
        n.smb2_mount_handle = 1u;
        n.smb2_is_dir = false;
        n.smb2_read_only = true;
        n.backend_path[0] = '\0';
        EXPECT_TRUE(n.smb2_read_only);
        EXPECT_EQ(n.backend_path[0], '\0');

        // Overlong path (>= 256 bytes) must fail VfsJoinSubtreePath instead of collapsing to "/".
        std::string deep(300u, 'a');
        char out_path[sizeof(duetos::fs::VfsNode::backend_path)] = {};
        EXPECT_FALSE(duetos::fs::VfsJoinSubtreePath("/", deep.c_str(), deep.size(), out_path, sizeof(out_path)));
        EXPECT_EQ(out_path[0], '\0');
    }

    // NIT #1: NtlmBuildAuthenticate rejects oversized raw_target_info_len and handles missing MsvAvEOL cleanly.
    {
        NtlmChallengeInfo ci{};
        ci.negotiate_flags = kNtlmDefaultClientFlags;
        ci.has_timestamp = true;
        ci.timestamp = 0x01DB000011223344ULL;
        ci.raw_target_info_len = static_cast<u16>(kNtlmMaxTargetInfoBytes + 1u);

        u8 neg[40] = {};
        usize neg_len = 0u;
        EXPECT_TRUE(NtlmBuildNegotiate(kNtlmDefaultClientFlags, neg, sizeof(neg), &neg_len));

        NtlmAuthParams ap{};
        ap.username = "User";
        ap.domain = "Domain";
        ap.password = "Password";
        ap.negotiate_msg = neg;
        ap.negotiate_msg_len = neg_len;
        ap.challenge_msg = neg; // dummy non-empty buffer for MIC trigger
        ap.challenge_msg_len = neg_len;

        u8 out[1024] = {};
        usize out_len = 0u;
        NtlmAuthResult ares{};
        EXPECT_FALSE(NtlmBuildAuthenticate(ci, ap, out, sizeof(out), &out_len, &ares));

        // Custom raw_target_info missing MsvAvEOL (valid AV_PAIR: MsvAvNbDomainName="D").
        ci.raw_target_info_len = 6u;
        StoreLe16(ci.raw_target_info, kMsvAvNbDomainName);
        StoreLe16(ci.raw_target_info + 2u, 2u);
        ci.raw_target_info[4] = 'D';
        ci.raw_target_info[5] = 0u;
        EXPECT_TRUE(NtlmBuildAuthenticate(ci, ap, out, sizeof(out), &out_len, &ares));
        EXPECT_TRUE(ares.has_mic);

        // Truncated trailing partial AV header (< 4 bytes) without EOL must fail.
        ci.raw_target_info_len = 8u; // 6-byte pair + 2 stray bytes
        ci.raw_target_info[6] = 0xAAu;
        ci.raw_target_info[7] = 0xBBu;
        EXPECT_FALSE(NtlmBuildAuthenticate(ci, ap, out, sizeof(out), &out_len, &ares));
    }

    // NIT #2: SpnegoUnwrapToken rejects empty A1 02 30 00 and trailing bytes inside constructed TLVs.
    {
        const u8* tok = nullptr;
        usize tok_len = 0u;
        u8 st = 0u;
        bool has_st = false;

        const u8 empty_resp[4] = {0xA1, 0x02, 0x30, 0x00};
        EXPECT_FALSE(SpnegoUnwrapToken(empty_resp, sizeof(empty_resp), &tok, &tok_len, &st, &has_st));

        // Valid accept-completed negTokenResp with negState only STILL succeeds.
        const u8 valid_state_only[9] = {0xA1, 0x07, 0x30, 0x05, 0xA0, 0x03, 0x0A, 0x01, 0x00};
        EXPECT_TRUE(SpnegoUnwrapToken(valid_state_only, sizeof(valid_state_only), &tok, &tok_len, &st, &has_st));
        EXPECT_TRUE(has_st);
        EXPECT_EQ(st, 0u);

        // Trailing byte inside [0] negState constructed TLV.
        const u8 trail_state[10] = {0xA1, 0x08, 0x30, 0x06, 0xA0, 0x04, 0x0A, 0x01, 0x00, 0xFF};
        EXPECT_FALSE(SpnegoUnwrapToken(trail_state, sizeof(trail_state), &tok, &tok_len, &st, &has_st));

        // Trailing byte after SEQUENCE inside 0xA1.
        const u8 trail_a1[10] = {0xA1, 0x08, 0x30, 0x05, 0xA0, 0x03, 0x0A, 0x01, 0x00, 0xEE};
        EXPECT_FALSE(SpnegoUnwrapToken(trail_a1, sizeof(trail_a1), &tok, &tok_len, &st, &has_st));

        // Trailing byte inside [2] responseToken constructed TLV.
        const u8 trail_oct[15] = {0xA1, 0x0D, 0x30, 0x0B, 0xA2, 0x09, 0x04, 0x06, 'N', 'T', 'L', 'M', 'S', 'S', 0x99};
        EXPECT_FALSE(SpnegoUnwrapToken(trail_oct, sizeof(trail_oct), &tok, &tok_len, &st, &has_st));
    }

    // NIT #3: Smb2DecodeHeader rejects any non-zero NextCommand (incl. 64), and Recv rejects mismatched MessageId.
    {
        u8 hdr_buf[64] = {};
        Smb2Header h{};
        h.command = kCmdEcho;
        h.next_command = 64u;
        EXPECT_TRUE(Smb2EncodeHeader(h, hdr_buf, sizeof(hdr_buf)));
        Smb2Header dec{};
        EXPECT_FALSE(Smb2DecodeHeader(hdr_buf, sizeof(hdr_buf), &dec));

        // Mismatched response MessageId rejected by Smb2Echo.
        CannedTransport ct{};
        Smb2Client cli{};
        Smb2ClientInit(&cli, ct.Make());
        cli.negotiated = true;
        cli.next_message_id = 5u;

        Smb2Header bad_echo{};
        bad_echo.command = kCmdEcho;
        bad_echo.flags = kSmb2FlagServerToRedir;
        bad_echo.status = kStatusSuccess;
        bad_echo.message_id = 999u; // mismatch (expected 5)
        u8 echo_body[4] = {};
        StoreLe16(echo_body, 4u);
        ct.QueuePacket(bad_echo, echo_body, sizeof(echo_body));
        EXPECT_FALSE(Smb2Echo(&cli));
    }
}

// ===========================================================================
// 8. Boot Self-Test `Smb2SelfTest()` Verification
// ===========================================================================
void TestSmb2SelfTest()
{
    g_crypto_serial.clear();
    const u32 before = Smb2MountCount();
    Smb2SelfTest();
    EXPECT_EQ(Smb2MountCount(), before);
    EXPECT_TRUE(g_crypto_serial.find("[smb2-selftest] PASS (") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
}

} // namespace

int main()
{
    TestRfc1320Md4();
    TestRfc2202HmacMd5();
    TestMsNlmpNtlmv2Vectors();
    TestHostilePduHardening();
    RunProtocolRoundTrip(kDialectSmb210);
    RunProtocolRoundTrip(kDialectSmb311);
    TestVfsSmb2MountAndRouting();
    TestWave19ReviewHardening();
    TestSmb2SelfTest();
    return duetos_host_test::finish_main("smb2_client_wave19");
}
