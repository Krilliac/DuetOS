#include "net/smb2_sign.h"

#include "crypto/aes_cmac.h"
#include "crypto/hmac.h"
#include "crypto/wipe.h"
#include "net/smb2.h"

namespace duetos::net::smb2
{

namespace
{

using duetos::crypto::ConstTimeEqual;
using duetos::crypto::ScopeWipe;
using duetos::crypto::VolatileZero;

constexpr u32 kFlagsOffset = 16u;

// MS-SMB2 sec. 3.2.5.3.1: labels and contexts include their NUL terminators.
constexpr u8 kLabelSmb2AesCmac[12] = {'S', 'M', 'B', '2', 'A', 'E', 'S', 'C', 'M', 'A', 'C', 0};
constexpr u8 kContextSmbSign[8] = {'S', 'm', 'b', 'S', 'i', 'g', 'n', 0};
constexpr u8 kLabelSmbSigningKey[14] = {'S', 'M', 'B', 'S', 'i', 'g', 'n', 'i', 'n', 'g', 'K', 'e', 'y', 0};

inline u32 LoadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

inline void StoreLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

inline void StoreBe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>((v >> 24u) & 0xFFu);
    p[1] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[3] = static_cast<u8>(v & 0xFFu);
}

bool PacketShapeOk(const u8* pkt, usize pkt_len)
{
    return pkt != nullptr && pkt_len >= kSmb2HeaderBytes && pkt_len <= kSmb2MaxPacketBytes;
}

} // namespace

bool Smb2Kdf128(const u8* ki, u32 ki_len, const u8* label, u32 label_len, const u8* context, u32 context_len,
                u8 out[kSmb2SigningKeyBytes])
{
    constexpr u32 kMaxVar = 128u;
    if (ki == nullptr || ki_len == 0u || out == nullptr || (label_len > 0u && label == nullptr) ||
        (context_len > 0u && context == nullptr) || label_len > kMaxVar || context_len > kMaxVar - label_len)
    {
        return false;
    }
    // [i]_4 || Label || 0x00 || Context || [L]_4
    u8 input[4u + kMaxVar + 1u + 4u] = {};
    ScopeWipe wipe_input{input, sizeof(input)};
    u32 n = 0u;
    StoreBe32(input + n, 1u);
    n += 4u;
    for (u32 i = 0u; i < label_len; ++i)
    {
        input[n++] = label[i];
    }
    input[n++] = 0x00u;
    for (u32 i = 0u; i < context_len; ++i)
    {
        input[n++] = context[i];
    }
    StoreBe32(input + n, 128u);
    n += 4u;

    u8 prf[32] = {};
    ScopeWipe wipe_prf{prf, sizeof(prf)};
    duetos::crypto::HmacSha256(ki, ki_len, input, n, prf);
    for (u32 i = 0u; i < kSmb2SigningKeyBytes; ++i)
    {
        out[i] = prf[i];
    }
    return true;
}

bool Smb2DeriveSigningKey(u16 dialect, const u8 session_key[kSmb2SigningKeyBytes], const u8* preauth_hash,
                          u8 out_key[kSmb2SigningKeyBytes], Smb2SigningAlg* out_alg)
{
    if (out_key == nullptr || out_alg == nullptr)
    {
        return false;
    }
    VolatileZero(out_key, kSmb2SigningKeyBytes);
    *out_alg = Smb2SigningAlg::kNone;
    if (session_key == nullptr)
    {
        return false;
    }

    switch (dialect)
    {
    case kDialectSmb202:
    case kDialectSmb210:
        // sec. 3.1.4.1: 2.x signs directly with Session.SessionKey.
        for (u32 i = 0u; i < kSmb2SigningKeyBytes; ++i)
        {
            out_key[i] = session_key[i];
        }
        *out_alg = Smb2SigningAlg::kHmacSha256;
        return true;
    case kDialectSmb300:
    case kDialectSmb302:
        if (!Smb2Kdf128(session_key, kSmb2SigningKeyBytes, kLabelSmb2AesCmac, sizeof(kLabelSmb2AesCmac),
                        kContextSmbSign, sizeof(kContextSmbSign), out_key))
        {
            return false;
        }
        *out_alg = Smb2SigningAlg::kAesCmac;
        return true;
    case kDialectSmb311:
        if (preauth_hash == nullptr ||
            !Smb2Kdf128(session_key, kSmb2SigningKeyBytes, kLabelSmbSigningKey, sizeof(kLabelSmbSigningKey),
                        preauth_hash, kSmb2PreauthHashBytes, out_key))
        {
            VolatileZero(out_key, kSmb2SigningKeyBytes);
            return false;
        }
        *out_alg = Smb2SigningAlg::kAesCmac;
        return true;
    default:
        return false;
    }
}

bool Smb2ComputeSignature(Smb2SigningAlg alg, const u8 key[kSmb2SigningKeyBytes], u8* pkt, usize pkt_len,
                          u8 out_sig[kSmb2SignatureBytes], const duetos::crypto::AesCmac128Key* cmac)
{
    if (key == nullptr || out_sig == nullptr || !PacketShapeOk(pkt, pkt_len))
    {
        return false;
    }
    for (u32 i = 0u; i < kSmb2SignatureBytes; ++i)
    {
        pkt[kSmb2SignatureOffset + i] = 0u;
    }
    if (alg == Smb2SigningAlg::kHmacSha256)
    {
        u8 mac[32] = {};
        ScopeWipe wipe_mac{mac, sizeof(mac)};
        duetos::crypto::HmacSha256(key, kSmb2SigningKeyBytes, pkt, static_cast<u32>(pkt_len), mac);
        for (u32 i = 0u; i < kSmb2SignatureBytes; ++i)
        {
            out_sig[i] = mac[i];
        }
        return true;
    }
    if (alg == Smb2SigningAlg::kAesCmac)
    {
        if (cmac != nullptr)
        {
            duetos::crypto::AesCmac128Compute(*cmac, pkt, pkt_len, out_sig);
        }
        else
        {
            duetos::crypto::AesCmac128(key, pkt, pkt_len, out_sig);
        }
        return true;
    }
    return false;
}

bool Smb2SignPacket(Smb2SigningAlg alg, const u8 key[kSmb2SigningKeyBytes], u8* pkt, usize pkt_len,
                    const duetos::crypto::AesCmac128Key* cmac)
{
    if (!PacketShapeOk(pkt, pkt_len))
    {
        return false;
    }
    StoreLe32(pkt + kFlagsOffset, LoadLe32(pkt + kFlagsOffset) | kSmb2FlagSigned);
    u8 sig[kSmb2SignatureBytes] = {};
    if (!Smb2ComputeSignature(alg, key, pkt, pkt_len, sig, cmac))
    {
        return false;
    }
    for (u32 i = 0u; i < kSmb2SignatureBytes; ++i)
    {
        pkt[kSmb2SignatureOffset + i] = sig[i];
    }
    return true;
}

bool Smb2VerifyPacketSignature(Smb2SigningAlg alg, const u8 key[kSmb2SigningKeyBytes], u8* pkt, usize pkt_len,
                               const duetos::crypto::AesCmac128Key* cmac)
{
    if (!PacketShapeOk(pkt, pkt_len) || (LoadLe32(pkt + kFlagsOffset) & kSmb2FlagSigned) == 0u)
    {
        return false;
    }
    u8 received[kSmb2SignatureBytes] = {};
    for (u32 i = 0u; i < kSmb2SignatureBytes; ++i)
    {
        received[i] = pkt[kSmb2SignatureOffset + i];
    }
    u8 expected[kSmb2SignatureBytes] = {};
    const bool computed = Smb2ComputeSignature(alg, key, pkt, pkt_len, expected, cmac);
    for (u32 i = 0u; i < kSmb2SignatureBytes; ++i)
    {
        pkt[kSmb2SignatureOffset + i] = received[i];
    }
    const bool ok = computed && ConstTimeEqual(received, expected, kSmb2SignatureBytes);
    VolatileZero(expected, sizeof(expected));
    return ok;
}

} // namespace duetos::net::smb2
