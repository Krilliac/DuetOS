// tests/host/test_smb2_signing.cpp
//
// SMB2/SMB3 message signing (deep-pass finding D-S2). Covers:
//   kernel/crypto/aes_cmac.cpp  - RFC 4493 AES-128-CMAC
//   kernel/net/smb2_sign.cpp    - SP 800-108 KDF, per-dialect key derivation,
//                                 HMAC-SHA256 / AES-CMAC packet signatures
//   kernel/net/smb2.cpp         - client signs every post-auth request and
//                                 rejects unsigned / tampered responses
//
// Vectors: AES-CMAC from RFC 4493 section 4. The KDF and signature vectors
// were generated with Python `cryptography` 41 (KBKDFHMAC counter mode,
// cross-checked against a hand-written HMAC-SHA256 KDF, and cryptography's
// CMAC / HMAC). Microsoft-published SMB 3.x KDF / signing examples are
// checked too (TestMicrosoftVectors, sources cited there), plus RFC 4231 for
// the HMAC-SHA256 primitive under 2.x signing (no official 2.x example exists).
//
// Also covers (follow-up): FSCTL_VALIDATE_NEGOTIATE_INFO downgrade detection,
// encryption-required refusal, async interim / oplock-break handling, LOGOFF on
// refusal, dialect 3.0.2, and the ECHO command code.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "crypto/aes_cmac.h"
#include "crypto/hmac.h"
#include "net/smb2.h"
#include "net/smb2_sign.h"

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
    return std::memcmp(a, b, n) == 0;
}

u16 Le16(const u8* p)
{
    return static_cast<u16>(p[0] | (p[1] << 8));
}

u32 Le32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

void PutLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v);
    p[1] = static_cast<u8>(v >> 8);
    p[2] = static_cast<u8>(v >> 16);
    p[3] = static_cast<u8>(v >> 24);
}

std::vector<u8> Hex(const char* h)
{
    std::vector<u8> out;
    auto nib = [](char c) -> u8 { return static_cast<u8>((c >= '0' && c <= '9') ? c - '0' : ((c | 0x20) - 'a' + 10)); };
    for (usize i = 0; h[i] != '\0' && h[i + 1] != '\0'; i += 2)
    {
        out.push_back(static_cast<u8>((nib(h[i]) << 4) | nib(h[i + 1])));
    }
    return out;
}

// ---------------------------------------------------------------------------
// 1. Known-answer vectors
// ---------------------------------------------------------------------------

// Official Microsoft examples (values re-derived independently by the
// orchestrator in Python; HMAC-SHA256 SP800-108 KDF + AES-CMAC):
//  (A) https://learn.microsoft.com/en-us/archive/blogs/openspecification/smb-2-and-smb-3-security-in-windows-10-the-anatomy-of-signing-and-cryptographic-keys
//  (B) https://learn.microsoft.com/en-us/archive/blogs/openspecification/smb-3-1-1-pre-authentication-integrity-in-windows-10
void TestMicrosoftVectors()
{
    struct Kv
    {
        u16 dialect;
        const char* preauth;
        const char* session_key;
        const char* signing_key;
    };
    const Kv kvs[] = {
        {kDialectSmb300, nullptr, "7CD451825D0450D235424E44BA6E78CC", "0B7E9C5CAC36C0F6EA9AB275298CEDCE"}, // A
        {kDialectSmb300, nullptr, "4E01A2B313BCF660CC250BEF021AEDE6", "BA1A17DBBFEC349BCA105563D598952F"}, // A
        {kDialectSmb311,
         "0DD13628CC3ED218EF9DF9772D436D0887AB9814BFAE63A80AA845F36909DB7928622DDDAD522D9751640A459762C5A9D6BB084CBB3"
         "CE6BDADEF5D5BCE3C6C01",
         "270E1BA896585EEB7AF3472D3B4C75A7", "73FE7A9A77BEF0BDE49C650D8CCB5F76"}, // B A.1
        {kDialectSmb311,
         "BD57317658D28E7599C2491165F5D6FB36AD0AD65833774A6684D07F83EF2EBAB8726C1D76704AF325285A70FCBAD053F39EF4C031A"
         "E67C56006C50C6D349EC6",
         "FD67875E7DF37605F5A9D226991A8782", "D9AE56D84460F692E15673D7AC357904"}, // B A.2
        {kDialectSmb311,
         "CB3320852ED35231F1087E6A4828C129384F7041005FF76543B46B1590574300B376771109C29903D0A5E6EB124A3BCA8DD9CF0FBF2"
         "EF60F2FED746A70CE0533",
         "A8B3FCB8C96884BA9126132AE5B076AF", "5756AC382298721282D4D9F61CF1195F"}, // B App. B
        {kDialectSmb311,
         "EA3BF912B11CBFEC5B1889E8209614218687F82FA5294521AD3063425E49E88A10BD022124CE25123BC9111F52D9566BA88BF46344E"
         "6063DC5E3FF0389026F6C",
         "84B9DBB730116A8FA6E9889555C265F9", "C962BCA1A9DD1697B030644199705431"}, // A binding
    };
    u32 matched = 0u;
    for (const Kv& kv : kvs)
    {
        const std::vector<u8> sk = Hex(kv.session_key);
        const std::vector<u8> want = Hex(kv.signing_key);
        const std::vector<u8> pre = (kv.preauth != nullptr) ? Hex(kv.preauth) : std::vector<u8>{};
        EXPECT_EQ(sk.size(), 16u);
        EXPECT_TRUE(kv.preauth == nullptr || pre.size() == 64u);
        u8 key[16] = {};
        Smb2SigningAlg alg = Smb2SigningAlg::kNone;
        EXPECT_TRUE(Smb2DeriveSigningKey(kv.dialect, sk.data(), pre.empty() ? nullptr : pre.data(), key, &alg));
        EXPECT_EQ(alg, Smb2SigningAlg::kAesCmac);
        if (BytesEq(key, want.data(), 16u))
        {
            ++matched;
        }
    }
    EXPECT_EQ(matched, 6u);

    // B A.1: signed final SESSION_SETUP response (101 bytes).
    std::vector<u8> msg =
        Hex("FE534D4240000100000000000100800009000000000000000300000000000000FFFE0000000000001900000000100000EBE146DA"
            "120BA25FC3376A49DFE31BC10900000048001D00A11B3019A0030A0100A3120410010000003B453CDC3524164200000000");
    EXPECT_EQ(msg.size(), 101u);
    const std::vector<u8> key = Hex("73FE7A9A77BEF0BDE49C650D8CCB5F76");
    const std::vector<u8> sig = Hex("EBE146DA120BA25FC3376A49DFE31BC1");
    EXPECT_TRUE(Smb2VerifyPacketSignature(Smb2SigningAlg::kAesCmac, key.data(), msg.data(), msg.size()));
    crypto::AesCmac128Key cached{};
    crypto::AesCmac128Init(cached, key.data());
    EXPECT_TRUE(Smb2VerifyPacketSignature(Smb2SigningAlg::kAesCmac, key.data(), msg.data(), msg.size(), &cached));
    u32 flips_accepted = 0u;
    for (usize i = 0; i < msg.size(); ++i)
    {
        for (u32 bit = 0; bit < 8u; ++bit)
        {
            msg[i] ^= static_cast<u8>(1u << bit);
            if (Smb2VerifyPacketSignature(Smb2SigningAlg::kAesCmac, key.data(), msg.data(), msg.size(), &cached))
            {
                ++flips_accepted;
            }
            msg[i] ^= static_cast<u8>(1u << bit);
        }
    }
    EXPECT_EQ(flips_accepted, 0u);
    std::vector<u8> resigned = msg;
    std::memset(resigned.data() + 48u, 0xAA, 16u);
    EXPECT_TRUE(Smb2SignPacket(Smb2SigningAlg::kAesCmac, key.data(), resigned.data(), resigned.size()));
    EXPECT_TRUE(BytesEq(resigned.data() + 48u, sig.data(), 16u));
    EXPECT_TRUE(resigned == msg);
    crypto::AesCmac128Wipe(cached);
}

// RFC 4231 test cases 1 and 2 for the HMAC-SHA256 primitive under 2.x signing,
// and the 2.x signature is exactly its first 16 bytes.
void TestHmacSha256Rfc4231()
{
    u8 key1[20];
    std::memset(key1, 0x0b, sizeof(key1));
    const char* d1 = "Hi There";
    u8 mac[32] = {};
    crypto::HmacSha256(key1, 20u, reinterpret_cast<const u8*>(d1), 8u, mac);
    EXPECT_TRUE(Hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7") ==
                std::vector<u8>(mac, mac + 32));
    const char* d2 = "what do ya want for nothing?";
    crypto::HmacSha256(reinterpret_cast<const u8*>("Jefe"), 4u, reinterpret_cast<const u8*>(d2), 28u, mac);
    EXPECT_TRUE(Hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") ==
                std::vector<u8>(mac, mac + 32));
}

void TestAesCmacRfc4493()
{
    static const u8 kKey[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                                0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
    static const u8 kMsg[64] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73,
                                0x93, 0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7,
                                0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4,
                                0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef, 0xf6, 0x9f, 0x24, 0x45,
                                0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10};
    static const usize kLens[4] = {0u, 16u, 40u, 64u};
    static const u8 kTags[4][16] = {
        {0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28, 0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46},
        {0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44, 0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c},
        {0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30, 0x30, 0xca, 0x32, 0x61, 0x14, 0x97, 0xc8, 0x27},
        {0x51, 0xf0, 0xbe, 0xbf, 0x7e, 0x3b, 0x9d, 0x92, 0xfc, 0x49, 0x74, 0x17, 0x79, 0x36, 0x3c, 0xfe},
    };
    for (u32 v = 0; v < 4u; ++v)
    {
        u8 tag[16] = {};
        crypto::AesCmac128(kKey, kLens[v] == 0u ? nullptr : kMsg, kLens[v], tag);
        EXPECT_TRUE(BytesEq(tag, kTags[v], 16u));
    }
    EXPECT_TRUE(crypto::AesCmacSelfTest());
}

constexpr u8 kSessionKey[16] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                                0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
constexpr u8 kKey30[16] = {0x24, 0xf1, 0xf0, 0xfd, 0xb2, 0x69, 0xdb, 0x98,
                           0x36, 0xd7, 0x0e, 0xfb, 0xbb, 0x97, 0x41, 0x3f};
constexpr u8 kKey311[16] = {0xa3, 0x12, 0x1c, 0xdd, 0xa7, 0x96, 0xd2, 0xa6,
                            0x8c, 0x2f, 0xb7, 0x53, 0xa0, 0xd2, 0xdc, 0x95};
constexpr u8 kSig2x[16] = {0xf7, 0x5e, 0x68, 0xd3, 0x65, 0x32, 0x15, 0x0d,
                           0xba, 0xf5, 0x67, 0x9c, 0x1d, 0x56, 0x7e, 0xc5};
constexpr u8 kSig30[16] = {0xea, 0xae, 0x97, 0x27, 0xc6, 0x11, 0x1d, 0xc4,
                           0x81, 0xdc, 0xb5, 0x92, 0xc2, 0x5c, 0xbf, 0x86};
constexpr u8 kSig311[16] = {0x95, 0xdd, 0x63, 0xf8, 0xb5, 0xe6, 0x03, 0x9f,
                            0x9c, 0x16, 0x69, 0xa6, 0xdc, 0x98, 0xb5, 0x27};
constexpr usize kVecPktLen = 100u;

void FillVecPacket(u8* pkt)
{
    for (usize i = 0; i < kVecPktLen; ++i)
    {
        pkt[i] = static_cast<u8>((i * 7u + 3u) & 0xFFu);
    }
}

void TestKeyDerivation()
{
    u8 preauth[64];
    for (u32 i = 0; i < 64u; ++i)
    {
        preauth[i] = static_cast<u8>(i);
    }
    u8 key[16] = {};
    Smb2SigningAlg alg = Smb2SigningAlg::kNone;

    EXPECT_TRUE(Smb2DeriveSigningKey(kDialectSmb202, kSessionKey, nullptr, key, &alg));
    EXPECT_EQ(alg, Smb2SigningAlg::kHmacSha256);
    EXPECT_TRUE(BytesEq(key, kSessionKey, 16u));
    EXPECT_TRUE(Smb2DeriveSigningKey(kDialectSmb210, kSessionKey, nullptr, key, &alg));
    EXPECT_EQ(alg, Smb2SigningAlg::kHmacSha256);
    EXPECT_TRUE(BytesEq(key, kSessionKey, 16u));

    EXPECT_TRUE(Smb2DeriveSigningKey(kDialectSmb300, kSessionKey, nullptr, key, &alg));
    EXPECT_EQ(alg, Smb2SigningAlg::kAesCmac);
    EXPECT_TRUE(BytesEq(key, kKey30, 16u));
    EXPECT_TRUE(Smb2DeriveSigningKey(kDialectSmb302, kSessionKey, nullptr, key, &alg));
    EXPECT_TRUE(BytesEq(key, kKey30, 16u));

    EXPECT_TRUE(Smb2DeriveSigningKey(kDialectSmb311, kSessionKey, preauth, key, &alg));
    EXPECT_EQ(alg, Smb2SigningAlg::kAesCmac);
    EXPECT_TRUE(BytesEq(key, kKey311, 16u));

    // 3.1.1 without a preauth hash, unknown dialects, and null keys fail closed.
    EXPECT_FALSE(Smb2DeriveSigningKey(kDialectSmb311, kSessionKey, nullptr, key, &alg));
    EXPECT_EQ(alg, Smb2SigningAlg::kNone);
    u8 zero[16] = {};
    EXPECT_TRUE(BytesEq(key, zero, 16u));
    EXPECT_FALSE(Smb2DeriveSigningKey(0x0201u, kSessionKey, preauth, key, &alg));
    EXPECT_FALSE(Smb2DeriveSigningKey(kDialectSmb300, nullptr, preauth, key, &alg));
}

void TestPacketSignatures()
{
    struct Case
    {
        Smb2SigningAlg alg;
        const u8* key;
        const u8* sig;
    };
    const Case cases[3] = {{Smb2SigningAlg::kHmacSha256, kSessionKey, kSig2x},
                           {Smb2SigningAlg::kAesCmac, kKey30, kSig30},
                           {Smb2SigningAlg::kAesCmac, kKey311, kSig311}};
    for (const Case& c : cases)
    {
        u8 pkt[kVecPktLen];
        FillVecPacket(pkt);
        EXPECT_TRUE(Smb2SignPacket(c.alg, c.key, pkt, sizeof(pkt)));
        EXPECT_TRUE((Le32(pkt + 16u) & kSmb2FlagSigned) != 0u);
        EXPECT_TRUE(BytesEq(pkt + 48u, c.sig, 16u));
        EXPECT_TRUE(Smb2VerifyPacketSignature(c.alg, c.key, pkt, sizeof(pkt)));
        EXPECT_TRUE(BytesEq(pkt + 48u, c.sig, 16u)); // verify restores the field

        // Every single-bit change anywhere in the message breaks verification.
        u32 accepted = 0u;
        for (usize i = 0; i < sizeof(pkt); ++i)
        {
            pkt[i] ^= 0x08u;
            if (Smb2VerifyPacketSignature(c.alg, c.key, pkt, sizeof(pkt)))
            {
                ++accepted;
            }
            pkt[i] ^= 0x08u;
        }
        EXPECT_EQ(accepted, 0u);

        // Wrong key and wrong algorithm both fail.
        u8 other_key[16];
        std::memcpy(other_key, c.key, 16u);
        other_key[0] ^= 1u;
        EXPECT_FALSE(Smb2VerifyPacketSignature(c.alg, other_key, pkt, sizeof(pkt)));
        const Smb2SigningAlg wrong =
            (c.alg == Smb2SigningAlg::kAesCmac) ? Smb2SigningAlg::kHmacSha256 : Smb2SigningAlg::kAesCmac;
        EXPECT_FALSE(Smb2VerifyPacketSignature(wrong, c.key, pkt, sizeof(pkt)));
        EXPECT_FALSE(Smb2VerifyPacketSignature(Smb2SigningAlg::kNone, c.key, pkt, sizeof(pkt)));

        // Unsigned flag with a correct signature still fails.
        PutLe32(pkt + 16u, Le32(pkt + 16u) & ~kSmb2FlagSigned);
        EXPECT_FALSE(Smb2VerifyPacketSignature(c.alg, c.key, pkt, sizeof(pkt)));
    }
    u8 tiny[32] = {};
    EXPECT_FALSE(Smb2SignPacket(Smb2SigningAlg::kAesCmac, kKey30, tiny, sizeof(tiny)));
}

// ---------------------------------------------------------------------------
// 2. Client <-> loopback server through an on-path tamper shim
// ---------------------------------------------------------------------------

enum class Tamper
{
    kNone,
    kFlipLastByte,   // flip the final byte (READ data / SPNEGO tail)
    kStripSignature, // clear SMB2_FLAGS_SIGNED and zero the signature
    kZeroSignature,  // keep the flag, zero the signature
    kStripAndGuest,  // strip, then set SessionFlags = IS_GUEST
    kXorByte,        // pkt[xor_off] ^= xor_val (e.g. NEGOTIATE SecurityMode)
    kTransformMagic, // rewrite the ProtocolId to 0xFD 'SMB' (encrypted frame)
};

struct Mitm
{
    Smb2LoopbackServer* srv = nullptr;
    Smb2Transport inner = {};
    Tamper mode = Tamper::kNone;
    u16 target_cmd = 0xFFFFu;
    bool final_session_setup_only = false;
    bool last_frame_only = false; // with async interims: tamper the final frame
    usize xor_off = 0u;
    u8 xor_val = 0u;
    u32 hits = 0u;
    // Request rewrite: Le16 at req_off of every request with command req_cmd.
    u16 req_cmd = 0xFFFFu;
    usize req_off = 0u;
    u16 req_val = 0u;
    u32 req_hits = 0u;
    // Inject an unsolicited OPLOCK_BREAK notification ahead of the response to inject_cmd.
    u16 inject_cmd = 0xFFFFu;
    std::vector<std::vector<u8>> client_pkts;

    usize CountCmd(u16 cmd) const
    {
        usize n = 0u;
        for (const auto& pk : client_pkts)
        {
            n += (Le16(pk.data() + 12u) == cmd) ? 1u : 0u;
        }
        return n;
    }

    Smb2Transport Make()
    {
        inner = Smb2LoopbackTransport(srv);
        return Smb2Transport{&Read, &Write, this};
    }

    static i64 Read(void* ctx, u8* buf, u32 len)
    {
        auto* self = static_cast<Mitm*>(ctx);
        return self->inner.read(self->inner.ctx, buf, len);
    }

    static i64 Write(void* ctx, const u8* buf, u32 len)
    {
        auto* self = static_cast<Mitm*>(ctx);
        std::vector<u8> patched;
        if (len >= kSmb2HeaderBytes && buf[0] == 0xFEu && buf[1] == 'S')
        {
            self->client_pkts.emplace_back(buf, buf + len);
            if (Le16(buf + 12u) == self->req_cmd && self->req_off + 2u <= len)
            {
                patched.assign(buf, buf + len);
                patched[self->req_off] = static_cast<u8>(self->req_val);
                patched[self->req_off + 1u] = static_cast<u8>(self->req_val >> 8);
                ++self->req_hits;
            }
        }
        const usize before = self->srv->tx_len;
        const i64 n = self->inner.write(self->inner.ctx, patched.empty() ? buf : patched.data(), len);
        if (n > 0 && self->srv->tx_len > before)
        {
            self->Apply(self->srv->tx_buf + before, self->srv->tx_len - before);
            if (Le16(self->srv->tx_buf + before + kSmb2NetbiosHeaderBytes + 12u) == self->inject_cmd)
            {
                self->InjectOplockBreak(before);
            }
        }
        return n;
    }

    void Apply(u8* frames, usize total)
    {
        // Walk the NetBIOS frames queued by one request (interims + final).
        u8* target = nullptr;
        usize target_len = 0u;
        usize pos = 0u;
        while (pos + kSmb2NetbiosHeaderBytes <= total)
        {
            const usize flen = (static_cast<usize>(frames[pos + 1u]) << 16) |
                               (static_cast<usize>(frames[pos + 2u]) << 8) | frames[pos + 3u];
            if (pos + kSmb2NetbiosHeaderBytes + flen > total)
            {
                break;
            }
            target = frames + pos;
            target_len = kSmb2NetbiosHeaderBytes + flen;
            if (!last_frame_only)
            {
                ApplyFrame(target, target_len);
            }
            pos += kSmb2NetbiosHeaderBytes + flen;
        }
        if (last_frame_only && target != nullptr)
        {
            ApplyFrame(target, target_len);
        }
    }

    void InjectOplockBreak(usize at)
    {
        constexpr usize kLen = kSmb2HeaderBytes + 24u;
        constexpr usize kFrame = kSmb2NetbiosHeaderBytes + kLen;
        if (srv->tx_len + kFrame > sizeof(srv->tx_buf))
        {
            return;
        }
        std::memmove(srv->tx_buf + at + kFrame, srv->tx_buf + at, srv->tx_len - at);
        u8* f = srv->tx_buf + at;
        std::memset(f, 0, kFrame);
        EXPECT_TRUE(Smb2EncodeNetbiosHeader(static_cast<u32>(kLen), f));
        Smb2Header h{};
        h.command = kCmdOplockBreak;
        h.flags = kSmb2FlagServerToRedir;
        h.message_id = kSmb2UnsolicitedMessageId;
        EXPECT_TRUE(Smb2EncodeHeader(h, f + kSmb2NetbiosHeaderBytes, kLen));
        f[kSmb2NetbiosHeaderBytes + kSmb2HeaderBytes] = 24u; // StructureSize
        srv->tx_len += kFrame;
        ++hits;
    }

    void ApplyFrame(u8* frame, usize frame_len)
    {
        if (mode == Tamper::kNone || frame_len < kSmb2NetbiosHeaderBytes + kSmb2HeaderBytes)
        {
            return;
        }
        u8* pkt = frame + kSmb2NetbiosHeaderBytes;
        const usize pkt_len = frame_len - kSmb2NetbiosHeaderBytes;
        if (Le16(pkt + 12u) != target_cmd)
        {
            return;
        }
        if (final_session_setup_only && Le32(pkt + 8u) != kStatusSuccess)
        {
            return;
        }
        ++hits;
        switch (mode)
        {
        case Tamper::kFlipLastByte:
            pkt[pkt_len - 1u] ^= 0x01u;
            break;
        case Tamper::kStripSignature:
        case Tamper::kStripAndGuest:
            PutLe32(pkt + 16u, Le32(pkt + 16u) & ~kSmb2FlagSigned);
            std::memset(pkt + 48u, 0, 16u);
            if (mode == Tamper::kStripAndGuest)
            {
                pkt[kSmb2HeaderBytes + 2u] = static_cast<u8>(kSessionFlagIsGuest);
            }
            break;
        case Tamper::kZeroSignature:
            std::memset(pkt + 48u, 0, 16u);
            break;
        case Tamper::kXorByte:
            if (xor_off < pkt_len)
            {
                pkt[xor_off] ^= xor_val;
            }
            break;
        case Tamper::kTransformMagic:
            pkt[0] = 0xFDu;
            break;
        case Tamper::kNone:
            break;
        }
    }
};

const u8 kSeed[] = "signed SMB payload 0123456789";

std::unique_ptr<Smb2LoopbackServer> MakeServer(u16 dialect)
{
    auto srv = std::make_unique<Smb2LoopbackServer>();
    Smb2LoopbackInit(srv.get(), dialect, "Alice", "CORP", "S3cr3t!", "\\\\filesrv\\share");
    EXPECT_TRUE(Smb2LoopbackAddFile(srv.get(), "hello.txt", kSeed, sizeof(kSeed) - 1u));
    return srv;
}

bool Login(Smb2Client* cli)
{
    Smb2Credentials creds{};
    creds.username = "Alice";
    creds.domain = "CORP";
    creds.password = "S3cr3t!";
    return Smb2Negotiate(cli) && Smb2SessionSetupNtlmv2(cli, creds);
}

bool OpenHello(Smb2Client* cli, Smb2CreateResult* cr)
{
    return Smb2TreeConnect(cli, "\\\\filesrv\\share") &&
           Smb2Create(cli, "hello.txt", kAccessFileReadData | kAccessFileWriteData | kAccessSynchronize, 0u,
                      kShareAccessRead | kShareAccessWrite, kDispositionOpen, kCreateOptionNonDirectoryFile, cr);
}

void TestSignedRoundTrip(u16 dialect, u16 server_security_mode)
{
    auto srv = MakeServer(dialect);
    srv->security_mode = server_security_mode;
    Mitm mitm{};
    mitm.srv = srv.get();
    Smb2Client cli{};
    Smb2ClientInit(&cli, mitm.Make());
    EXPECT_TRUE(Login(&cli));
    EXPECT_EQ(cli.dialect, dialect);
    EXPECT_TRUE(cli.signing_active);
    EXPECT_EQ(cli.signing_alg, (dialect >= kDialectSmb300) ? Smb2SigningAlg::kAesCmac : Smb2SigningAlg::kHmacSha256);
    EXPECT_TRUE(BytesEq(cli.signing_key, srv->signing_key, 16u));
    EXPECT_EQ(cli.last_error, Smb2Error::kNone);

    // The client asks the server to require signing too.
    EXPECT_TRUE(mitm.client_pkts.size() >= 3u);
    if (mitm.client_pkts.size() < 3u)
    {
        return;
    }
    EXPECT_TRUE((Le16(mitm.client_pkts[0].data() + 64u + 4u) & kSecModeSigningRequired) != 0u);
    EXPECT_TRUE((mitm.client_pkts[1][64u + 3u] & kSecModeSigningRequired) != 0u);
    const usize pre_auth_pkts = mitm.client_pkts.size();

    Smb2CreateResult cr{};
    EXPECT_TRUE(OpenHello(&cli, &cr));
    u8 buf[64] = {};
    u32 got = 0u;
    EXPECT_TRUE(Smb2Read(&cli, cr.file_id, 0u, buf, sizeof(buf), &got));
    EXPECT_EQ(got, sizeof(kSeed) - 1u);
    EXPECT_TRUE(BytesEq(buf, kSeed, got));
    const u8 patch[] = "PATCH";
    u32 written = 0u;
    EXPECT_TRUE(Smb2Write(&cli, cr.file_id, 0u, patch, 5u, &written));
    EXPECT_EQ(written, 5u);
    EXPECT_TRUE(Smb2Read(&cli, cr.file_id, 0u, buf, sizeof(buf), &got));
    EXPECT_TRUE(BytesEq(buf, patch, 5u));
    EXPECT_TRUE(Smb2Echo(&cli));
    EXPECT_TRUE(Smb2Close(&cli, cr.file_id));
    EXPECT_TRUE(Smb2TreeDisconnect(&cli));
    EXPECT_TRUE(Smb2Logoff(&cli));

    // Every request after SESSION_SETUP went out signed with a non-zero signature.
    u32 unsigned_after_auth = 0u;
    static const u8 kZero16[16] = {};
    for (usize i = pre_auth_pkts; i < mitm.client_pkts.size(); ++i)
    {
        const u8* p = mitm.client_pkts[i].data();
        if ((Le32(p + 16u) & kSmb2FlagSigned) == 0u || BytesEq(p + 48u, kZero16, 16u))
        {
            ++unsigned_after_auth;
        }
    }
    EXPECT_TRUE(mitm.client_pkts.size() - pre_auth_pkts >= 9u);
    EXPECT_EQ(unsigned_after_auth, 0u);
    EXPECT_FALSE(cli.signing_active); // Logoff wipes keys
}

// Tamper with the response to the READ issued on an otherwise healthy session.
void TestTamperedRead(u16 dialect, Tamper mode, Smb2Error expect_err)
{
    auto srv = MakeServer(dialect);
    Mitm mitm{};
    mitm.srv = srv.get();
    Smb2Client cli{};
    Smb2ClientInit(&cli, mitm.Make());
    EXPECT_TRUE(Login(&cli));
    Smb2CreateResult cr{};
    EXPECT_TRUE(OpenHello(&cli, &cr));

    mitm.mode = mode;
    mitm.target_cmd = kCmdRead;
    u8 buf[64] = {};
    u32 got = 0xFFFFu;
    EXPECT_FALSE(Smb2Read(&cli, cr.file_id, 0u, buf, sizeof(buf), &got));
    EXPECT_EQ(got, 0u);
    EXPECT_EQ(mitm.hits, 1u);
    EXPECT_EQ(cli.last_error, expect_err);
    u8 zero[64] = {};
    EXPECT_TRUE(BytesEq(buf, zero, sizeof(buf))); // nothing from the forged reply reached the caller

    // The session stays usable for honest traffic afterwards.
    mitm.mode = Tamper::kNone;
    EXPECT_TRUE(Smb2Read(&cli, cr.file_id, 0u, buf, sizeof(buf), &got));
    EXPECT_TRUE(BytesEq(buf, kSeed, sizeof(kSeed) - 1u));
    EXPECT_TRUE(Smb2Close(&cli, cr.file_id));
}

void TestTamperedFinalSessionSetup(u16 dialect, Tamper mode, bool expect_ok, Smb2Error expect_err)
{
    auto srv = MakeServer(dialect);
    Mitm mitm{};
    mitm.srv = srv.get();
    mitm.mode = mode;
    mitm.target_cmd = kCmdSessionSetup;
    mitm.final_session_setup_only = true;
    Smb2Client cli{};
    Smb2ClientInit(&cli, mitm.Make());
    EXPECT_EQ(Login(&cli), expect_ok);
    EXPECT_EQ(mitm.hits, 1u);
    EXPECT_EQ(cli.last_error, expect_err);
    EXPECT_EQ(cli.authenticated, expect_ok);
    EXPECT_EQ(cli.signing_active, expect_ok);
    if (expect_ok)
    {
        // Later traffic is still signed and verified.
        Smb2CreateResult cr{};
        EXPECT_TRUE(OpenHello(&cli, &cr));
        mitm.mode = Tamper::kFlipLastByte;
        mitm.target_cmd = kCmdRead;
        mitm.final_session_setup_only = false;
        u8 buf[64] = {};
        u32 got = 0u;
        EXPECT_FALSE(Smb2Read(&cli, cr.file_id, 0u, buf, sizeof(buf), &got));
        EXPECT_EQ(cli.last_error, Smb2Error::kBadSignature);
    }
    else
    {
        // The refused session was logged off on the server and forgotten locally.
        EXPECT_EQ(mitm.CountCmd(kCmdLogoff), 1u);
        EXPECT_EQ(cli.session_id, 0u);
        EXPECT_FALSE(srv->authenticated);
        EXPECT_FALSE(Smb2TreeConnect(&cli, "\\\\filesrv\\share"));
    }
}

void TestUnsignedRequestRejectedByServer()
{
    auto srv = MakeServer(kDialectSmb311);
    Mitm mitm{};
    mitm.srv = srv.get();
    Smb2Client cli{};
    Smb2ClientInit(&cli, mitm.Make());
    EXPECT_TRUE(Login(&cli));
    cli.signing_active = false; // simulate a client that stops signing
    EXPECT_FALSE(Smb2TreeConnect(&cli, "\\\\filesrv\\share"));
    EXPECT_EQ(cli.last_status, kStatusAccessDenied);
}

void TestWipeFailsClosed()
{
    auto srv = MakeServer(kDialectSmb311);
    Mitm mitm{};
    mitm.srv = srv.get();
    Smb2Client cli{};
    Smb2ClientInit(&cli, mitm.Make());
    EXPECT_TRUE(Login(&cli));
    Smb2CreateResult cr{};
    EXPECT_TRUE(OpenHello(&cli, &cr));
    Smb2ClientWipeKeys(&cli);
    EXPECT_FALSE(cli.signing_active);
    EXPECT_FALSE(cli.tree_connected);
    const usize sent = mitm.client_pkts.size();
    u8 buf[16] = {};
    u32 got = 0u;
    EXPECT_FALSE(Smb2Read(&cli, cr.file_id, 0u, buf, sizeof(buf), &got));
    EXPECT_EQ(mitm.client_pkts.size(), sent); // nothing unsigned went out
}

void TestEchoCommandCode()
{
    auto srv = MakeServer(kDialectSmb311);
    Mitm mitm{};
    mitm.srv = srv.get();
    Smb2Client cli{};
    Smb2ClientInit(&cli, mitm.Make());
    EXPECT_TRUE(Login(&cli));
    EXPECT_TRUE(Smb2Echo(&cli));
    EXPECT_EQ(Le16(mitm.client_pkts.back().data() + 12u), 0x000Du); // MS-SMB2 2.2.1.2 SMB2 ECHO
    // NEGOTIATE does not claim SMB2_GLOBAL_CAP_ENCRYPTION.
    EXPECT_EQ(Le32(mitm.client_pkts[0].data() + 64u + 8u) & kGlobalCapEncryption, 0u);
    // Nothing unimplemented is advertised (DFS, leasing, large MTU, multichannel,
    // persistent handles, directory leasing): Capabilities is 0.
    EXPECT_EQ(Le32(mitm.client_pkts[0].data() + 64u + 8u), 0u);
}

// FSCTL_VALIDATE_NEGOTIATE_INFO on an honest connection.
void TestValidateNegotiateHonest(u16 dialect)
{
    auto srv = MakeServer(dialect);
    Mitm mitm{};
    mitm.srv = srv.get();
    Smb2Client cli{};
    Smb2ClientInit(&cli, mitm.Make());
    EXPECT_TRUE(Login(&cli));
    EXPECT_TRUE(Smb2TreeConnect(&cli, "\\\\filesrv\\share"));
    const bool expect_validate = dialect != kDialectSmb311;
    EXPECT_EQ(cli.negotiate_validated, expect_validate);
    EXPECT_EQ(mitm.CountCmd(kCmdIoctl), expect_validate ? 1u : 0u);
    // Only the first tree validates.
    EXPECT_TRUE(Smb2TreeDisconnect(&cli));
    EXPECT_TRUE(Smb2TreeConnect(&cli, "\\\\filesrv\\share"));
    EXPECT_EQ(mitm.CountCmd(kCmdIoctl), expect_validate ? 1u : 0u);
    EXPECT_EQ(cli.last_error, Smb2Error::kNone);
}

// An on-path rewrite of the (unsigned) NEGOTIATE exchange must be caught at the
// first TREE_CONNECT and tear the session down.
void ExpectDowngradeCaught(Mitm& mitm, Smb2LoopbackServer* srv, Smb2Client& cli)
{
    EXPECT_TRUE(Login(&cli));
    EXPECT_FALSE(Smb2TreeConnect(&cli, "\\\\filesrv\\share"));
    EXPECT_EQ(cli.last_error, Smb2Error::kNegotiateValidationFailed);
    EXPECT_FALSE(cli.authenticated);
    EXPECT_FALSE(cli.signing_active);
    EXPECT_FALSE(cli.tree_connected);
    EXPECT_EQ(cli.session_id, 0u);
    EXPECT_EQ(mitm.CountCmd(kCmdLogoff), 1u);
    EXPECT_FALSE(srv->authenticated);
    Smb2CreateResult cr{};
    EXPECT_FALSE(Smb2Create(&cli, "hello.txt", kAccessFileReadData, 0u, kShareAccessRead, kDispositionOpen, 0u, &cr));
}

void TestNegotiateResponseRewrite(u16 dialect, usize off, u8 xor_val)
{
    auto srv = MakeServer(dialect);
    Mitm mitm{};
    mitm.srv = srv.get();
    mitm.mode = Tamper::kXorByte;
    mitm.target_cmd = kCmdNegotiate;
    mitm.xor_off = off;
    mitm.xor_val = xor_val;
    Smb2Client cli{};
    Smb2ClientInit(&cli, mitm.Make());
    if (dialect == kDialectSmb311)
    {
        // 3.1.1: the preauth hash differs, so the signing keys differ and the
        // final SESSION_SETUP response fails verification.
        EXPECT_FALSE(Login(&cli));
        EXPECT_EQ(cli.last_error, Smb2Error::kBadSignature);
        EXPECT_EQ(mitm.hits, 1u);
        return;
    }
    ExpectDowngradeCaught(mitm, srv.get(), cli);
    EXPECT_EQ(mitm.hits, 1u);
}

// The attacker strips 3.x from the client's dialect list, so an SMB 3.0 server
// honestly picks 2.1; the signed validate request carries the real list.
void TestDialectListDowngrade()
{
    auto srv = MakeServer(kDialectSmb300);
    Mitm mitm{};
    mitm.srv = srv.get();
    mitm.req_cmd = kCmdNegotiate;
    mitm.req_off = kSmb2HeaderBytes + 2u; // DialectCount
    mitm.req_val = 2u;                    // keep only 2.0.2 / 2.1
    Smb2Client cli{};
    Smb2ClientInit(&cli, mitm.Make());
    ExpectDowngradeCaught(mitm, srv.get(), cli);
    EXPECT_EQ(mitm.req_hits, 1u);
    EXPECT_EQ(srv->negotiated_dialect, kDialectSmb210);
}

void TestValidateNegotiateUnsupported(u16 dialect, u32 status, bool expect_ok)
{
    auto srv = MakeServer(dialect);
    srv->validate_negotiate_reject_status = status;
    Mitm mitm{};
    mitm.srv = srv.get();
    Smb2Client cli{};
    Smb2ClientInit(&cli, mitm.Make());
    EXPECT_TRUE(Login(&cli));
    EXPECT_EQ(Smb2TreeConnect(&cli, "\\\\filesrv\\share"), expect_ok);
    EXPECT_EQ(cli.last_error, expect_ok ? Smb2Error::kNone : Smb2Error::kNegotiateValidationFailed);
}

void TestValidateResponseUnsigned()
{
    auto srv = MakeServer(kDialectSmb300);
    Mitm mitm{};
    mitm.srv = srv.get();
    mitm.mode = Tamper::kStripSignature;
    mitm.target_cmd = kCmdIoctl;
    Smb2Client cli{};
    Smb2ClientInit(&cli, mitm.Make());
    ExpectDowngradeCaught(mitm, srv.get(), cli);
    EXPECT_EQ(mitm.hits, 1u);
}

void TestEncryptionRequired()
{
    {
        auto srv = MakeServer(kDialectSmb300);
        srv->encrypt_data_session = true;
        Mitm mitm{};
        mitm.srv = srv.get();
        Smb2Client cli{};
        Smb2ClientInit(&cli, mitm.Make());
        EXPECT_FALSE(Login(&cli));
        EXPECT_EQ(cli.last_error, Smb2Error::kEncryptionRequired);
        EXPECT_FALSE(cli.authenticated);
        EXPECT_EQ(mitm.CountCmd(kCmdLogoff), 1u);
        EXPECT_FALSE(srv->authenticated);
    }
    {
        auto srv = MakeServer(kDialectSmb311);
        srv->encrypt_data_share = true;
        Mitm mitm{};
        mitm.srv = srv.get();
        Smb2Client cli{};
        Smb2ClientInit(&cli, mitm.Make());
        EXPECT_TRUE(Login(&cli));
        EXPECT_FALSE(Smb2TreeConnect(&cli, "\\\\filesrv\\share"));
        EXPECT_EQ(cli.last_error, Smb2Error::kEncryptionRequired);
        EXPECT_FALSE(cli.tree_connected);
    }
}

// Async: STATUS_PENDING interims (unsigned) precede the signed final response.
void TestInterimResponses(u16 dialect, u8 interims, bool expect_ok)
{
    auto srv = MakeServer(dialect);
    Mitm mitm{};
    mitm.srv = srv.get();
    Smb2Client cli{};
    Smb2ClientInit(&cli, mitm.Make());
    EXPECT_TRUE(Login(&cli));
    Smb2CreateResult cr{};
    EXPECT_TRUE(OpenHello(&cli, &cr));
    srv->interim_command = kCmdRead;
    srv->interim_count = interims;
    u8 buf[64] = {};
    u32 got = 0u;
    EXPECT_EQ(Smb2Read(&cli, cr.file_id, 0u, buf, sizeof(buf), &got), expect_ok);
    if (expect_ok)
    {
        EXPECT_EQ(got, sizeof(kSeed) - 1u);
        EXPECT_TRUE(BytesEq(buf, kSeed, got));
        EXPECT_EQ(cli.last_error, Smb2Error::kNone);
    }
}

void TestInterimThenTamperedFinal()
{
    auto srv = MakeServer(kDialectSmb311);
    Mitm mitm{};
    mitm.srv = srv.get();
    Smb2Client cli{};
    Smb2ClientInit(&cli, mitm.Make());
    EXPECT_TRUE(Login(&cli));
    Smb2CreateResult cr{};
    EXPECT_TRUE(OpenHello(&cli, &cr));
    srv->interim_command = kCmdRead;
    srv->interim_count = 1u;
    mitm.mode = Tamper::kFlipLastByte;
    mitm.target_cmd = kCmdRead;
    mitm.last_frame_only = true;
    u8 buf[64] = {};
    u32 got = 0u;
    EXPECT_FALSE(Smb2Read(&cli, cr.file_id, 0u, buf, sizeof(buf), &got));
    EXPECT_EQ(cli.last_error, Smb2Error::kBadSignature);
    EXPECT_EQ(mitm.hits, 1u);
}

void TestOplockBreakSkipped()
{
    auto srv = MakeServer(kDialectSmb300);
    Mitm mitm{};
    mitm.srv = srv.get();
    Smb2Client cli{};
    Smb2ClientInit(&cli, mitm.Make());
    EXPECT_TRUE(Login(&cli));
    Smb2CreateResult cr{};
    EXPECT_TRUE(OpenHello(&cli, &cr));
    mitm.inject_cmd = kCmdRead;
    u8 buf[64] = {};
    u32 got = 0u;
    EXPECT_TRUE(Smb2Read(&cli, cr.file_id, 0u, buf, sizeof(buf), &got));
    EXPECT_TRUE(BytesEq(buf, kSeed, sizeof(kSeed) - 1u));
    EXPECT_EQ(mitm.hits, 1u);
}

// A final response or interim that does not match the pending AsyncId means
// the stream is out of step: the read fails and the connection is dead.
void TestAsyncIdMismatch(u8 skew)
{
    auto srv = MakeServer(kDialectSmb311);
    Mitm mitm{};
    mitm.srv = srv.get();
    Smb2Client cli{};
    Smb2ClientInit(&cli, mitm.Make());
    EXPECT_TRUE(Login(&cli));
    Smb2CreateResult cr{};
    EXPECT_TRUE(OpenHello(&cli, &cr));
    srv->interim_command = kCmdRead;
    srv->interim_count = 2u;
    srv->interim_async_skew = skew;
    u8 buf[64] = {};
    u32 got = 0u;
    EXPECT_FALSE(Smb2Read(&cli, cr.file_id, 0u, buf, sizeof(buf), &got));
    EXPECT_EQ(cli.last_error, Smb2Error::kConnectionDesync);
    EXPECT_FALSE(cli.signing_active);
    EXPECT_FALSE(cli.negotiated);
    EXPECT_EQ(cli.session_id, 0u);
    srv->interim_count = 0u;
    EXPECT_FALSE(Smb2Read(&cli, cr.file_id, 0u, buf, sizeof(buf), &got)); // dead stays dead
}

void TestInterimFloodKillsConnection()
{
    auto srv = MakeServer(kDialectSmb300);
    Mitm mitm{};
    mitm.srv = srv.get();
    Smb2Client cli{};
    Smb2ClientInit(&cli, mitm.Make());
    EXPECT_TRUE(Login(&cli));
    Smb2CreateResult cr{};
    EXPECT_TRUE(OpenHello(&cli, &cr));
    srv->interim_command = kCmdRead;
    srv->interim_count = static_cast<u8>(kSmb2MaxInterimResponses + 1u);
    u8 buf[64] = {};
    u32 got = 0u;
    EXPECT_FALSE(Smb2Read(&cli, cr.file_id, 0u, buf, sizeof(buf), &got));
    EXPECT_EQ(cli.last_error, Smb2Error::kConnectionDesync);
    EXPECT_FALSE(cli.signing_active || cli.authenticated || cli.tree_connected);
    EXPECT_EQ(cli.session_id, 0u);
}

// An encrypt-data share is refused and the granted tree is released.
void TestEncryptedShareDisconnected()
{
    auto srv = MakeServer(kDialectSmb300);
    srv->encrypt_data_share = true;
    Mitm mitm{};
    mitm.srv = srv.get();
    Smb2Client cli{};
    Smb2ClientInit(&cli, mitm.Make());
    EXPECT_TRUE(Login(&cli));
    EXPECT_FALSE(Smb2TreeConnect(&cli, "\\\\filesrv\\share"));
    EXPECT_EQ(cli.last_error, Smb2Error::kEncryptionRequired);
    EXPECT_EQ(mitm.CountCmd(kCmdTreeDisconnect), 1u);
    EXPECT_FALSE(cli.tree_connected);
    EXPECT_FALSE(srv->tree_connected);
}

// Smb2RegisterMount moves the session into the mount slot: exactly one live
// copy of the keys remains, and the mount still works.
void TestRegisterMountTakesOwnership()
{
    Smb2ResetMounts();
    auto srv = MakeServer(kDialectSmb311);
    Mitm mitm{};
    mitm.srv = srv.get();
    Smb2Client cli{};
    Smb2ClientInit(&cli, mitm.Make());
    EXPECT_TRUE(Login(&cli));
    EXPECT_TRUE(Smb2TreeConnect(&cli, "\\\\filesrv\\share"));
    u8 key_before[16];
    std::memcpy(key_before, cli.signing_key, 16u);
    const u32 h = Smb2RegisterMount("own", "/smb/own", "filesrv", "share", cli, false);
    EXPECT_TRUE(h != kSmb2InvalidHandle);

    static const u8 kZero16[16] = {};
    static const u8 kZero64[64] = {};
    crypto::AesCmac128Key zero_cmac{};
    std::memset(&zero_cmac, 0, sizeof(zero_cmac));
    EXPECT_TRUE(BytesEq(cli.signing_key, kZero16, 16u));
    EXPECT_TRUE(BytesEq(cli.session_key, kZero16, 16u));
    EXPECT_TRUE(BytesEq(cli.preauth_hash, kZero64, 64u));
    EXPECT_EQ(std::memcmp(&cli.signing_cmac, &zero_cmac, sizeof(zero_cmac)), 0);
    EXPECT_FALSE(cli.signing_active);
    EXPECT_FALSE(cli.authenticated);
    EXPECT_FALSE(cli.tree_connected);
    EXPECT_EQ(cli.session_id, 0u);

    const Smb2MountInfo* m = Smb2GetMount(h);
    EXPECT_TRUE(m != nullptr && m->client.signing_active && BytesEq(m->client.signing_key, key_before, 16u));
    u8 buf[64] = {};
    EXPECT_EQ(Smb2ReadFile(h, "/hello.txt", 0u, buf, sizeof(buf)), static_cast<i64>(sizeof(kSeed) - 1u));
    // The moved-from client cannot be used.
    Smb2CreateResult cr{};
    EXPECT_FALSE(Smb2Create(&cli, "hello.txt", kAccessFileReadData, 0u, kShareAccessRead, kDispositionOpen, 0u, &cr));
    EXPECT_TRUE(Smb2UnregisterMount(h));
}

} // namespace

int main()
{
    TestAesCmacRfc4493();
    TestHmacSha256Rfc4231();
    TestKeyDerivation();
    TestMicrosoftVectors();
    TestPacketSignatures();
    TestEchoCommandCode();

    const u16 dialects[5] = {kDialectSmb202, kDialectSmb210, kDialectSmb300, kDialectSmb302, kDialectSmb311};
    for (u16 d : dialects)
    {
        TestSignedRoundTrip(d, kSecModeSigningEnabled);
        TestSignedRoundTrip(d, kSecModeSigningEnabled | kSecModeSigningRequired);
        TestTamperedRead(d, Tamper::kFlipLastByte, Smb2Error::kBadSignature);
        TestTamperedRead(d, Tamper::kStripSignature, Smb2Error::kUnsignedResponse);
        TestTamperedRead(d, Tamper::kZeroSignature, Smb2Error::kBadSignature);
        TestTamperedRead(d, Tamper::kTransformMagic, Smb2Error::kEncryptionRequired);
        TestValidateNegotiateHonest(d);
        TestNegotiateResponseRewrite(d, kSmb2HeaderBytes + 2u, 0x02u); // SecurityMode
        TestInterimResponses(d, 1u, true);
        TestInterimResponses(d, static_cast<u8>(kSmb2MaxInterimResponses), true);
        TestInterimResponses(d, static_cast<u8>(kSmb2MaxInterimResponses + 1u), false);
    }
    TestNegotiateResponseRewrite(kDialectSmb300, kSmb2HeaderBytes + 24u, 0x04u); // Capabilities
    TestNegotiateResponseRewrite(kDialectSmb302, kSmb2HeaderBytes + 8u, 0x01u);  // ServerGuid
    TestDialectListDowngrade();
    for (u32 st : {kStatusNotSupported, kStatusInvalidDeviceRequest, kStatusFileClosed})
    {
        TestValidateNegotiateUnsupported(kDialectSmb210, st, true);
        TestValidateNegotiateUnsupported(kDialectSmb202, st, true);
        TestValidateNegotiateUnsupported(kDialectSmb300, st, false);
        TestValidateNegotiateUnsupported(kDialectSmb302, st, false);
    }
    TestAsyncIdMismatch(1u); // final AsyncId differs from the interim's
    TestAsyncIdMismatch(2u); // second interim switches AsyncId
    TestAsyncIdMismatch(3u); // interim, then a sync final response
    TestInterimFloodKillsConnection();
    TestEncryptedShareDisconnected();
    TestValidateResponseUnsigned();
    TestEncryptionRequired();
    TestInterimThenTamperedFinal();
    TestOplockBreakSkipped();
    TestRegisterMountTakesOwnership();

    // Final SESSION_SETUP response: 3.1.1 must be signed and valid.
    TestTamperedFinalSessionSetup(kDialectSmb311, Tamper::kStripSignature, false, Smb2Error::kUnsignedResponse);
    TestTamperedFinalSessionSetup(kDialectSmb311, Tamper::kFlipLastByte, false, Smb2Error::kBadSignature);
    TestTamperedFinalSessionSetup(kDialectSmb300, Tamper::kFlipLastByte, false, Smb2Error::kBadSignature);
    // Every dialect: the client required signing, so the final response must be signed...
    TestTamperedFinalSessionSetup(kDialectSmb210, Tamper::kStripSignature, false, Smb2Error::kUnsignedResponse);
    TestTamperedFinalSessionSetup(kDialectSmb302, Tamper::kStripSignature, false, Smb2Error::kUnsignedResponse);
    // ...and a forged guest flag cannot switch signing off.
    TestTamperedFinalSessionSetup(kDialectSmb210, Tamper::kStripAndGuest, false, Smb2Error::kNoSessionKey);

    TestUnsignedRequestRejectedByServer();
    TestWipeFailsClosed();
    return duetos_host_test::finish_main("smb2_signing");
}
