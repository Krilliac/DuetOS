#include "net/drsh/drsh_internal.h"

#include "crypto/aes.h"
#include "crypto/hmac.h"
#include "crypto/p256.h"
#include "crypto/pbkdf2.h"
#include "crypto/spake2plus.h"
#include "crypto/wipe.h"
#include "log/klog.h"
#include "util/random.h"

/*
 * DRSH -- handshake (server side) + session-key derivation.
 *
 * Primary handshake is DRSH v3 (0x0003): RFC 9383 SPAKE2+
 * (SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256). Neither a passive
 * eavesdropper nor an active server-impersonating MITM gains an offline
 * dictionary oracle, and the server holds only { salt, iterations, w0, L }
 * (no plaintext password and no w1). Both nonces are folded into the SPAKE2+
 * transcript context, confirmP authenticates the client, and confirmV travels
 * in the authenticated AuthOk payload at s2c seq 0.
 *
 * Legacy DRSH v2 (0x0002) is disabled by default (allow_legacy_v2 = false)
 * and uses the raised kDrshPbkdfIters (100000). v1 (0x0001) is always rejected.
 */

namespace duetos::net::drsh::internal
{

namespace
{

constexpr u8 kSpake2pContextPrefix[] = "DRSH-v3-SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256";
constexpr u32 kSpake2pContextPrefixLen = static_cast<u32>(sizeof(kSpake2pContextPrefix) - 1);
constexpr u8 kSpake2pIdProver[] = "drsh-client";
constexpr u32 kSpake2pIdProverLen = static_cast<u32>(sizeof(kSpake2pIdProver) - 1);
constexpr u8 kSpake2pIdVerifier[] = "drsh-server";
constexpr u32 kSpake2pIdVerifierLen = static_cast<u32>(sizeof(kSpake2pIdVerifier) - 1);
constexpr u32 kSpake2pPayloadS = kDrshSpake2pSaltBytes + 4u + kDrshSpake2pPointBytes; // 85 bytes

inline void VolatileZero(void* ptr, u32 len)
{
    crypto::VolatileZero(ptr, len);
}

void HmacConcat3(const u8* key, u32 key_len, const u8* a, u32 a_len, const u8* b, u32 b_len, const u8* c, u32 c_len,
                 u8 out[crypto::kSha256DigestBytes])
{
    u8 staging[256 + kDrshNonceBytes * 2 + kDrshChallengeBytes];
    u32 off = 0;
    for (u32 i = 0; i < a_len && off < sizeof(staging); ++i, ++off)
        staging[off] = a[i];
    for (u32 i = 0; i < b_len && off < sizeof(staging); ++i, ++off)
        staging[off] = b[i];
    for (u32 i = 0; i < c_len && off < sizeof(staging); ++i, ++off)
        staging[off] = c[i];
    crypto::HmacSha256(key, key_len, staging, off, out);
    VolatileZero(staging, off);
}

void DerivePmkLegacyV2(const u8* password, u32 password_len, const u8 nonce_s[kDrshNonceBytes],
                       u8 out_pmk[kDrshPmkBytes])
{
    u8 salt[8 + kDrshNonceBytes];
    const char tag[8] = {'D', 'R', 'S', 'H', '-', 'P', 'M', 'K'};
    for (u32 i = 0; i < 8; ++i)
        salt[i] = static_cast<u8>(tag[i]);
    for (u32 i = 0; i < kDrshNonceBytes; ++i)
        salt[8 + i] = nonce_s[i];
    (void)crypto::Pbkdf2HmacSha256(password, password_len, salt, sizeof(salt), kDrshPbkdfIters, out_pmk, kDrshPmkBytes);
    VolatileZero(salt, sizeof(salt));
}

void ExpectedAuthResponseLegacyV2(const u8 pmk[kDrshPmkBytes], const u8 nonce_s[kDrshNonceBytes],
                                  const u8 nonce_c[kDrshNonceBytes], const u8 challenge[kDrshChallengeBytes],
                                  u8 out_resp[crypto::kSha256DigestBytes])
{
    const u8 prefix[9] = {'D', 'R', 'S', 'H', '-', 'A', 'U', 'T', 'H'};
    u8 staging[9 + kDrshNonceBytes * 2 + kDrshChallengeBytes];
    u32 off = 0;
    for (u32 i = 0; i < 9; ++i, ++off)
        staging[off] = prefix[i];
    for (u32 i = 0; i < kDrshNonceBytes; ++i, ++off)
        staging[off] = nonce_s[i];
    for (u32 i = 0; i < kDrshNonceBytes; ++i, ++off)
        staging[off] = nonce_c[i];
    for (u32 i = 0; i < kDrshChallengeBytes; ++i, ++off)
        staging[off] = challenge[i];
    crypto::HmacSha256(pmk, kDrshPmkBytes, staging, off, out_resp);
    VolatileZero(staging, off);
}

bool SendPlainFrame(DrshTransport& t, DrshSession& s, u8 type, const u8* payload, u32 payload_len)
{
    return SendFrame(t, s, type, kDrshChannelControl, payload, payload_len);
}

bool RecvPlainFrame(DrshTransport& t, DrshSession& s, u8 expected_type, u8* out_payload, u32* out_payload_len)
{
    u8 type = 0;
    u8 ch = 0;
    if (!RecvFrame(t, s, &type, &ch, out_payload, out_payload_len))
        return false;
    if (type != expected_type || ch != kDrshChannelControl)
        return false;
    return true;
}

void BuildHelloPayload(u16 version, const u8 nonce[kDrshNonceBytes], u8 out[4 + 2 + kDrshNonceBytes])
{
    out[0] = static_cast<u8>((kDrshMagic >> 24) & 0xFFu);
    out[1] = static_cast<u8>((kDrshMagic >> 16) & 0xFFu);
    out[2] = static_cast<u8>((kDrshMagic >> 8) & 0xFFu);
    out[3] = static_cast<u8>(kDrshMagic & 0xFFu);
    out[4] = static_cast<u8>((version >> 8) & 0xFFu);
    out[5] = static_cast<u8>(version & 0xFFu);
    for (u32 i = 0; i < kDrshNonceBytes; ++i)
        out[6 + i] = nonce[i];
}

void BuildSpake2pContext(const u8 nonce_s[kDrshNonceBytes], const u8 nonce_c[kDrshNonceBytes],
                         u8 out_ctx[kSpake2pContextPrefixLen + kDrshNonceBytes * 2])
{
    for (u32 i = 0; i < kSpake2pContextPrefixLen; ++i)
        out_ctx[i] = kSpake2pContextPrefix[i];
    for (u32 i = 0; i < kDrshNonceBytes; ++i)
        out_ctx[kSpake2pContextPrefixLen + i] = nonce_s[i];
    for (u32 i = 0; i < kDrshNonceBytes; ++i)
        out_ctx[kSpake2pContextPrefixLen + kDrshNonceBytes + i] = nonce_c[i];
}

bool GenerateEphemeralScalar(u8 out_y[crypto::kSpake2pScalarBytes])
{
    for (u32 attempt = 0; attempt < 16u; ++attempt)
    {
        duetos::core::RandomFillBytes(out_y, crypto::kSpake2pScalarBytes);
        if (crypto::P256PrivateIsValid(out_y))
            return true;
    }
    VolatileZero(out_y, crypto::kSpake2pScalarBytes);
    return false;
}

HandshakeOutcome RunLegacyV2Handshake(DrshTransport& t, const u8 nonce_c[kDrshNonceBytes], const u8* password,
                                      u32 password_len, DrshSession& out_session)
{
    if (password == nullptr || password_len == 0)
        return HandshakeOutcome::ProtocolError;

    u8 nonce_s[kDrshNonceBytes];
    duetos::core::RandomFillBytes(nonce_s, kDrshNonceBytes);
    u8 hello_s[4 + 2 + kDrshNonceBytes];
    BuildHelloPayload(kDrshVersionLegacyV2, nonce_s, hello_s);
    if (!SendPlainFrame(t, out_session, kDrshFrameHelloS, hello_s, static_cast<u32>(sizeof(hello_s))))
        return HandshakeOutcome::ProtocolError;

    u8 challenge[kDrshChallengeBytes];
    duetos::core::RandomFillBytes(challenge, kDrshChallengeBytes);
    if (!SendPlainFrame(t, out_session, kDrshFrameChallenge, challenge, kDrshChallengeBytes))
        return HandshakeOutcome::ProtocolError;

    u8 buf[kDrshMaxPayload];
    crypto::ScopeWipe wipe_buf(buf, sizeof(buf));
    u32 plen = 0;
    if (!RecvPlainFrame(t, out_session, kDrshFrameAuth, buf, &plen))
        return HandshakeOutcome::ProtocolError;
    if (plen != crypto::kSha256DigestBytes)
        return HandshakeOutcome::ProtocolError;

    u8 pmk[kDrshPmkBytes];
    u8 expected[crypto::kSha256DigestBytes];
    crypto::ScopeWipe wipe_pmk(pmk, sizeof(pmk));
    crypto::ScopeWipe wipe_exp(expected, sizeof(expected));
    DerivePmkLegacyV2(password, password_len, nonce_s, pmk);
    ExpectedAuthResponseLegacyV2(pmk, nonce_s, nonce_c, challenge, expected);
    if (!ConstantTimeEquals(buf, expected, crypto::kSha256DigestBytes))
    {
        (void)SendPlainFrame(t, out_session, kDrshFrameAuthFail, nullptr, 0);
        KLOG_WARN("net/drsh", "legacy v2 auth failed (bad response)");
        return HandshakeOutcome::BadCredentials;
    }

    DeriveSessionKeys(pmk, nonce_s, nonce_c, DrshRole::Server, out_session);
    out_session.authenticated = true;
    if (!SendPlainFrame(t, out_session, kDrshFrameAuthOk, nullptr, 0))
    {
        VolatileZero(&out_session, sizeof(out_session));
        return HandshakeOutcome::ProtocolError;
    }
    KLOG_WARN("net/drsh", "legacy v2 session authenticated (opt-in downgrade)");
    return HandshakeOutcome::Ok;
}

HandshakeOutcome RunSpake2pV3Handshake(DrshTransport& t, const u8 nonce_c[kDrshNonceBytes],
                                       const crypto::Spake2pVerifier& verifier, DrshSession& out_session)
{
    // GAP: verifier.w0 remains sensitive in kernel memory (dumping RAM allows
    // offline guesses at kDrshPbkdfIters cost); keep it out of logs/status and
    // wipe on password rotation or clear.
    if (!verifier.valid || !duetos::core::RandomIsSeeded())
        return HandshakeOutcome::ProtocolError;

    u8 y[crypto::kSpake2pScalarBytes];
    u8 share_v[kDrshSpake2pPointBytes];
    u8 share_p[kDrshSpake2pPointBytes];
    crypto::Spake2pSessionKeys keys{};
    crypto::ScopeWipe wipe_y(y, sizeof(y));
    crypto::ScopeWipe wipe_sv(share_v, sizeof(share_v));
    crypto::ScopeWipe wipe_sp(share_p, sizeof(share_p));
    crypto::ScopeWipe wipe_keys(&keys, sizeof(keys));

    if (!GenerateEphemeralScalar(y))
        return HandshakeOutcome::ProtocolError;
    if (!crypto::Spake2pComputeShareV(y, verifier.w0, share_v))
        return HandshakeOutcome::ProtocolError;

    u8 nonce_s[kDrshNonceBytes];
    duetos::core::RandomFillBytes(nonce_s, kDrshNonceBytes);
    u8 hello_s[4 + 2 + kDrshNonceBytes];
    BuildHelloPayload(kDrshVersion, nonce_s, hello_s);
    if (!SendPlainFrame(t, out_session, kDrshFrameHelloS, hello_s, static_cast<u32>(sizeof(hello_s))))
        return HandshakeOutcome::ProtocolError;

    u8 msg_s[kSpake2pPayloadS];
    for (u32 i = 0; i < kDrshSpake2pSaltBytes; ++i)
        msg_s[i] = verifier.salt[i];
    msg_s[kDrshSpake2pSaltBytes + 0] = static_cast<u8>((verifier.iterations >> 24) & 0xFFu);
    msg_s[kDrshSpake2pSaltBytes + 1] = static_cast<u8>((verifier.iterations >> 16) & 0xFFu);
    msg_s[kDrshSpake2pSaltBytes + 2] = static_cast<u8>((verifier.iterations >> 8) & 0xFFu);
    msg_s[kDrshSpake2pSaltBytes + 3] = static_cast<u8>(verifier.iterations & 0xFFu);
    for (u32 i = 0; i < kDrshSpake2pPointBytes; ++i)
        msg_s[kDrshSpake2pSaltBytes + 4u + i] = share_v[i];
    if (!SendPlainFrame(t, out_session, kDrshFrameSpake2pS, msg_s, static_cast<u32>(sizeof(msg_s))))
        return HandshakeOutcome::ProtocolError;

    u8 buf[kDrshMaxPayload];
    crypto::ScopeWipe wipe_buf(buf, sizeof(buf));
    u32 plen = 0;
    if (!RecvPlainFrame(t, out_session, kDrshFrameSpake2pC, buf, &plen) || plen != kDrshSpake2pPointBytes)
        return HandshakeOutcome::ProtocolError;
    for (u32 i = 0; i < kDrshSpake2pPointBytes; ++i)
        share_p[i] = buf[i];

    u8 ctx[kSpake2pContextPrefixLen + kDrshNonceBytes * 2];
    BuildSpake2pContext(nonce_s, nonce_c, ctx);
    if (!crypto::Spake2pVerifierFinish(verifier, y, share_v, share_p, ctx, static_cast<u32>(sizeof(ctx)),
                                       kSpake2pIdProver, kSpake2pIdProverLen, kSpake2pIdVerifier, kSpake2pIdVerifierLen,
                                       keys))
    {
        return HandshakeOutcome::ProtocolError;
    }

    if (!RecvPlainFrame(t, out_session, kDrshFrameAuth, buf, &plen) || plen != kDrshSpake2pConfirmBytes)
        return HandshakeOutcome::ProtocolError;
    if (!ConstantTimeEquals(buf, keys.confirm_p, kDrshSpake2pConfirmBytes))
    {
        (void)SendPlainFrame(t, out_session, kDrshFrameAuthFail, nullptr, 0);
        KLOG_WARN("net/drsh", "auth failed (bad SPAKE2+ confirmP)");
        return HandshakeOutcome::BadCredentials;
    }

    DeriveSessionKeys(keys.k_shared, nonce_s, nonce_c, DrshRole::Server, out_session);
    out_session.authenticated = true;
    // AuthOk carries confirmV inside the first authenticated frame (s2c seq 0).
    if (!SendPlainFrame(t, out_session, kDrshFrameAuthOk, keys.confirm_v, kDrshSpake2pConfirmBytes))
    {
        VolatileZero(&out_session, sizeof(out_session));
        return HandshakeOutcome::ProtocolError;
    }

    KLOG_INFO("net/drsh", "session authenticated (SPAKE2+ v3)");
    return HandshakeOutcome::Ok;
}

bool RecvClientHello(DrshTransport& t, DrshSession& out_session, u16* out_version, u8 out_nonce_c[kDrshNonceBytes])
{
    u8 buf[kDrshMaxPayload];
    u32 plen = 0;
    if (!RecvPlainFrame(t, out_session, kDrshFrameHelloC, buf, &plen))
        return false;
    if (plen != 4u + 2u + kDrshNonceBytes)
        return false;
    const u32 magic = (static_cast<u32>(buf[0]) << 24) | (static_cast<u32>(buf[1]) << 16) |
                      (static_cast<u32>(buf[2]) << 8) | static_cast<u32>(buf[3]);
    if (magic != kDrshMagic)
        return false;
    *out_version = static_cast<u16>((static_cast<u16>(buf[4]) << 8) | static_cast<u16>(buf[5]));
    for (u32 i = 0; i < kDrshNonceBytes; ++i)
        out_nonce_c[i] = buf[6 + i];
    return true;
}

} // namespace

void DeriveSessionKeys(const u8 pmk[kDrshPmkBytes], const u8 nonce_s[kDrshNonceBytes],
                       const u8 nonce_c[kDrshNonceBytes], DrshRole role, DrshSession& out_session)
{
    auto derive = [&](const char* tag8, u8* out, u32 out_len)
    {
        u8 digest[crypto::kSha256DigestBytes];
        u8 tag_buf[8];
        for (u32 i = 0; i < 8; ++i)
            tag_buf[i] = static_cast<u8>(tag8[i]);
        HmacConcat3(pmk, kDrshPmkBytes, tag_buf, 8, nonce_s, kDrshNonceBytes, nonce_c, kDrshNonceBytes, digest);
        for (u32 i = 0; i < out_len && i < crypto::kSha256DigestBytes; ++i)
            out[i] = digest[i];
        VolatileZero(digest, sizeof(digest));
    };

    u8 enc_key[kDrshEncKeyBytes];
    derive("DRSH-ENC", enc_key, kDrshEncKeyBytes);
    crypto::AesKeyExpand128(out_session.aes_enc, enc_key);
    VolatileZero(enc_key, sizeof(enc_key));

    u8 mac_s2c[kDrshMacKeyBytes];
    u8 mac_c2s[kDrshMacKeyBytes];
    u8 ctr_s2c[kDrshCtrBytes];
    u8 ctr_c2s[kDrshCtrBytes];
    derive("DRSH-MSC", mac_s2c, kDrshMacKeyBytes);
    derive("DRSH-MCS", mac_c2s, kDrshMacKeyBytes);
    derive("DRSH-IVS", ctr_s2c, kDrshCtrBytes);
    derive("DRSH-IVC", ctr_c2s, kDrshCtrBytes);
    const bool server = (role == DrshRole::Server);
    for (u32 i = 0; i < kDrshMacKeyBytes; ++i)
    {
        out_session.tx_mac_key[i] = server ? mac_s2c[i] : mac_c2s[i];
        out_session.rx_mac_key[i] = server ? mac_c2s[i] : mac_s2c[i];
    }
    for (u32 i = 0; i < kDrshCtrBytes; ++i)
    {
        out_session.tx_ctr[i] = server ? ctr_s2c[i] : ctr_c2s[i];
        out_session.rx_ctr[i] = server ? ctr_c2s[i] : ctr_s2c[i];
    }
    VolatileZero(mac_s2c, sizeof(mac_s2c));
    VolatileZero(mac_c2s, sizeof(mac_c2s));
    VolatileZero(ctr_s2c, sizeof(ctr_s2c));
    VolatileZero(ctr_c2s, sizeof(ctr_c2s));
    out_session.role = static_cast<u8>(role);
    out_session.tx_seq = 0;
    out_session.rx_seq = 0;
    out_session.frames_tx = 0;
    out_session.frames_rx = 0;
    out_session.bytes_tx = 0;
    out_session.bytes_rx = 0;
}

HandshakeOutcome ServerHandshake(DrshTransport& t, const crypto::Spake2pVerifier& verifier, DrshSession& out_session,
                                 const u8* legacy_pw, u32 legacy_pw_len, bool allow_legacy_v2)
{
    VolatileZero(&out_session, sizeof(out_session));
    u16 version = 0;
    u8 nonce_c[kDrshNonceBytes];
    if (!RecvClientHello(t, out_session, &version, nonce_c))
        return HandshakeOutcome::ProtocolError;
    if (version == kDrshVersion)
        return RunSpake2pV3Handshake(t, nonce_c, verifier, out_session);
    if (version == kDrshVersionLegacyV2 && allow_legacy_v2)
        return RunLegacyV2Handshake(t, nonce_c, legacy_pw, legacy_pw_len, out_session);
    return HandshakeOutcome::ProtocolError;
}

HandshakeOutcome ServerHandshake(DrshTransport& t, const u8* password, u32 password_len, DrshSession& out_session,
                                 bool allow_legacy_v2)
{
    VolatileZero(&out_session, sizeof(out_session));
    u16 version = 0;
    u8 nonce_c[kDrshNonceBytes];
    if (!RecvClientHello(t, out_session, &version, nonce_c))
        return HandshakeOutcome::ProtocolError;
    if (version == kDrshVersionLegacyV2 && allow_legacy_v2)
        return RunLegacyV2Handshake(t, nonce_c, password, password_len, out_session);
    if (version != kDrshVersion)
        return HandshakeOutcome::ProtocolError;
    if (password == nullptr || password_len == 0 || !duetos::core::RandomIsSeeded())
        return HandshakeOutcome::ProtocolError;

    u8 salt[kDrshSpake2pSaltBytes];
    crypto::Spake2pVerifier ver{};
    crypto::ScopeWipe wipe_ver(&ver, sizeof(ver));
    duetos::core::RandomFillBytes(salt, sizeof(salt));
    if (!crypto::Spake2pDeriveVerifier(password, password_len, salt, kDrshPbkdfIters, ver))
        return HandshakeOutcome::ProtocolError;
    return RunSpake2pV3Handshake(t, nonce_c, ver, out_session);
}

bool RunSpake2pSelfTest()
{
    static constexpr u8 kPw[] = "selftest";
    static constexpr u8 kBadPw[] = "wrongpw!";
    static constexpr u8 kSalt[kDrshSpake2pSaltBytes] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    static constexpr u8 kX[crypto::kSpake2pScalarBytes] = {
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20,
        0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x30,
    };
    static constexpr u8 kY[crypto::kSpake2pScalarBytes] = {
        0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F, 0x50,
        0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F, 0x60,
    };
    static constexpr u8 kNs[kDrshNonceBytes] = {0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
                                                0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF};
    static constexpr u8 kNc[kDrshNonceBytes] = {0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7,
                                                0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF};

    crypto::Spake2pVerifier ver{};
    u8 w0[crypto::kSpake2pScalarBytes]{};
    u8 w1[crypto::kSpake2pScalarBytes]{};
    u8 bad_w0[crypto::kSpake2pScalarBytes]{};
    u8 bad_w1[crypto::kSpake2pScalarBytes]{};
    u8 share_p[kDrshSpake2pPointBytes]{};
    u8 share_v[kDrshSpake2pPointBytes]{};
    u8 bad_share_p[kDrshSpake2pPointBytes]{};
    crypto::Spake2pSessionKeys sk_srv{};
    crypto::Spake2pSessionKeys sk_cli{};
    crypto::Spake2pSessionKeys sk_bad{};
    crypto::ScopeWipe wv(&ver, sizeof(ver));
    crypto::ScopeWipe ww0(w0, sizeof(w0));
    crypto::ScopeWipe ww1(w1, sizeof(w1));
    crypto::ScopeWipe bw0(bad_w0, sizeof(bad_w0));
    crypto::ScopeWipe bw1(bad_w1, sizeof(bad_w1));
    crypto::ScopeWipe ws(&sk_srv, sizeof(sk_srv));
    crypto::ScopeWipe wc(&sk_cli, sizeof(sk_cli));
    crypto::ScopeWipe wb(&sk_bad, sizeof(sk_bad));

    if (!crypto::Spake2pDeriveVerifier(kPw, sizeof(kPw) - 1, kSalt, 2u, ver) ||
        !crypto::Spake2pDeriveW0W1(kPw, sizeof(kPw) - 1, kSalt, 2u, w0, w1) ||
        !crypto::Spake2pComputeShareP(kX, w0, share_p) || !crypto::Spake2pComputeShareV(kY, w0, share_v))
        return false;

    u8 ctx[kSpake2pContextPrefixLen + kDrshNonceBytes * 2];
    BuildSpake2pContext(kNs, kNc, ctx);
    if (!crypto::Spake2pVerifierFinish(ver, kY, share_v, share_p, ctx, static_cast<u32>(sizeof(ctx)), kSpake2pIdProver,
                                       kSpake2pIdProverLen, kSpake2pIdVerifier, kSpake2pIdVerifierLen, sk_srv) ||
        !crypto::Spake2pProverFinish(kX, w0, w1, share_p, share_v, ctx, static_cast<u32>(sizeof(ctx)), kSpake2pIdProver,
                                     kSpake2pIdProverLen, kSpake2pIdVerifier, kSpake2pIdVerifierLen, sk_cli))
        return false;
    if (!ConstantTimeEquals(sk_srv.k_shared, sk_cli.k_shared, crypto::kSpake2pKeyBytes) ||
        !ConstantTimeEquals(sk_srv.confirm_p, sk_cli.confirm_p, kDrshSpake2pConfirmBytes) ||
        !ConstantTimeEquals(sk_srv.confirm_v, sk_cli.confirm_v, kDrshSpake2pConfirmBytes))
        return false;

    // Wrong password must yield a mismatched confirmP.
    if (!crypto::Spake2pDeriveW0W1(kBadPw, sizeof(kBadPw) - 1, kSalt, 2u, bad_w0, bad_w1) ||
        !crypto::Spake2pComputeShareP(kX, bad_w0, bad_share_p) ||
        !crypto::Spake2pProverFinish(kX, bad_w0, bad_w1, bad_share_p, share_v, ctx, static_cast<u32>(sizeof(ctx)),
                                     kSpake2pIdProver, kSpake2pIdProverLen, kSpake2pIdVerifier, kSpake2pIdVerifierLen,
                                     sk_bad))
        return false;
    return !ConstantTimeEquals(sk_srv.confirm_p, sk_bad.confirm_p, kDrshSpake2pConfirmBytes);
}

} // namespace duetos::net::drsh::internal
