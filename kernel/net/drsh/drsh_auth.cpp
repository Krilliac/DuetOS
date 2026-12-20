#include "net/drsh/drsh_internal.h"

#include "crypto/aes.h"
#include "crypto/hmac.h"
#include "crypto/pbkdf2.h"
#include "log/klog.h"
#include "util/random.h"

/*
 * DRSH — handshake (server side) + session-key derivation.
 *
 * The handshake is small enough to keep entirely in this TU. See the
 * top-of-drsh.h comment for the wire-level script; this file is the
 * authoritative implementation.
 *
 * Auth security properties:
 *   - Password never crosses the wire — only an HMAC under a PBKDF2-
 *     derived PMK, salted by the server-supplied nonce. PBKDF2-HMAC-
 *     SHA256 with 4096 iters at the time of writing isn't bcrypt /
 *     argon2 territory, but it's the strongest KDF we have in-tree
 *     and is wildly more expensive than the plain "compare digest"
 *     telnet-shaped designs we want to NOT inherit.
 *   - Two nonces (one from each side) feed the auth response and the
 *     KDF, so a passive replayer can't bind a recorded transcript to
 *     a fresh session.
 *   - Constant-time tag compare on the AUTH check (ConstantTimeEquals
 *     in drsh_crypto.cpp) — same shape as the per-frame MAC check.
 *
 * Failure mode discipline: any deviation from the script (length,
 * magic, type) returns false. We do NOT distinguish between "wrong
 * password" and "malformed frame" on the wire — a generic
 * kDrshFrameAuthFail covers both, denying an active attacker a free
 * oracle on which step they tripped on.
 */

namespace duetos::net::drsh::internal
{

namespace
{

inline void VolatileZero(void* ptr, u32 len)
{
    volatile u8* p = reinterpret_cast<volatile u8*>(ptr);
    for (u32 i = 0; i < len; ++i)
        p[i] = 0;
}

// HMAC-SHA256 single-shot wrapper that lets us prefix a literal
// tag, a nonce, and (optionally) a body without juggling a context.
// Inputs are concatenated into a per-call stack buffer so concurrent
// DRSH worker tasks never race on shared static scratch.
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

void DerivePmk(const u8* password, u32 password_len, const u8 nonce_s[kDrshNonceBytes], u8 out_pmk[kDrshPmkBytes])
{
    // Salt: "DRSH-PMK" || nonce_s. Per-call stack buffer so concurrent
    // handshakes do not corrupt each other's salt.
    u8 salt[8 + kDrshNonceBytes];
    const char tag[8] = {'D', 'R', 'S', 'H', '-', 'P', 'M', 'K'};
    for (u32 i = 0; i < 8; ++i)
        salt[i] = static_cast<u8>(tag[i]);
    for (u32 i = 0; i < kDrshNonceBytes; ++i)
        salt[8 + i] = nonce_s[i];
    crypto::Pbkdf2HmacSha256(password, password_len, salt, sizeof(salt), kDrshPbkdfIters, out_pmk, kDrshPmkBytes);
    VolatileZero(salt, sizeof(salt));
}

void ExpectedAuthResponse(const u8 pmk[kDrshPmkBytes], const u8 nonce_s[kDrshNonceBytes],
                          const u8 nonce_c[kDrshNonceBytes], const u8 challenge[kDrshChallengeBytes],
                          u8 out_resp[crypto::kSha256DigestBytes])
{
    // "DRSH-AUTH" prefix binds the response to this protocol's
    // context, so the same PMK can't be replayed against some other
    // HMAC-shaped construction in the kernel (e.g. WPA's PMK→PTK).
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

// Send an unauthenticated pre-handshake frame (HELLO, CHALLENGE,
// AUTH, AUTH_OK, AUTH_FAIL). We piggyback on SendFrame's "session
// not authenticated → zero MAC" path so the framing code stays
// single-source.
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
    if (type != expected_type)
        return false;
    if (ch != kDrshChannelControl)
        return false;
    return true;
}

} // namespace

void DeriveSessionKeys(const u8 pmk[kDrshPmkBytes], const u8 nonce_s[kDrshNonceBytes],
                       const u8 nonce_c[kDrshNonceBytes], DrshRole role, DrshSession& out_session)
{
    // Each key material is HMAC(pmk, tag || ns || nc), truncated to the
    // byte-length the field needs. Every tag is exactly 8 bytes.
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

    // Per-direction MAC keys and CTR counters. "s2c" material protects frames
    // the server sends, "c2s" the ones the client sends; the role decides
    // which is this end's tx and which its rx.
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

HandshakeOutcome ServerHandshake(DrshTransport& t, const u8* password, u32 password_len, DrshSession& out_session)
{
    // Session struct comes in zeroed.
    out_session.authenticated = false;

    // ----------------------------- Hello exchange.
    u8 buf[kDrshMaxPayload];
    u32 plen = 0;
    // Client hello: { magic(4 BE) | version(2 BE) | nonce_c(16) } = 22 bytes.
    if (!RecvPlainFrame(t, out_session, kDrshFrameHelloC, buf, &plen))
        return HandshakeOutcome::ProtocolError;
    if (plen != 4 + 2 + kDrshNonceBytes)
        return HandshakeOutcome::ProtocolError;
    const u32 magic = (static_cast<u32>(buf[0]) << 24) | (static_cast<u32>(buf[1]) << 16) |
                      (static_cast<u32>(buf[2]) << 8) | static_cast<u32>(buf[3]);
    const u16 version = static_cast<u16>((static_cast<u16>(buf[4]) << 8) | static_cast<u16>(buf[5]));
    if (magic != kDrshMagic || version != kDrshVersion)
        return HandshakeOutcome::ProtocolError;
    u8 nonce_c[kDrshNonceBytes];
    for (u32 i = 0; i < kDrshNonceBytes; ++i)
        nonce_c[i] = buf[6 + i];

    // Server hello: { magic | version | nonce_s }.
    u8 nonce_s[kDrshNonceBytes];
    duetos::core::RandomFillBytes(nonce_s, kDrshNonceBytes);
    u8 hello_s[4 + 2 + kDrshNonceBytes];
    hello_s[0] = static_cast<u8>((kDrshMagic >> 24) & 0xFFu);
    hello_s[1] = static_cast<u8>((kDrshMagic >> 16) & 0xFFu);
    hello_s[2] = static_cast<u8>((kDrshMagic >> 8) & 0xFFu);
    hello_s[3] = static_cast<u8>(kDrshMagic & 0xFFu);
    hello_s[4] = static_cast<u8>((kDrshVersion >> 8) & 0xFFu);
    hello_s[5] = static_cast<u8>(kDrshVersion & 0xFFu);
    for (u32 i = 0; i < kDrshNonceBytes; ++i)
        hello_s[6 + i] = nonce_s[i];
    if (!SendPlainFrame(t, out_session, kDrshFrameHelloS, hello_s, sizeof(hello_s)))
        return HandshakeOutcome::ProtocolError;

    // ----------------------------- Challenge.
    u8 challenge[kDrshChallengeBytes];
    duetos::core::RandomFillBytes(challenge, kDrshChallengeBytes);
    if (!SendPlainFrame(t, out_session, kDrshFrameChallenge, challenge, kDrshChallengeBytes))
        return HandshakeOutcome::ProtocolError;

    // ----------------------------- Auth response.
    if (!RecvPlainFrame(t, out_session, kDrshFrameAuth, buf, &plen))
        return HandshakeOutcome::ProtocolError;
    if (plen != crypto::kSha256DigestBytes)
        return HandshakeOutcome::ProtocolError;

    u8 pmk[kDrshPmkBytes];
    DerivePmk(password, password_len, nonce_s, pmk);
    u8 expected[crypto::kSha256DigestBytes];
    ExpectedAuthResponse(pmk, nonce_s, nonce_c, challenge, expected);
    const bool ok = ConstantTimeEquals(buf, expected, crypto::kSha256DigestBytes);
    VolatileZero(expected, sizeof(expected));
    if (!ok)
    {
        VolatileZero(pmk, sizeof(pmk));
        (void)SendPlainFrame(t, out_session, kDrshFrameAuthFail, nullptr, 0);
        KLOG_WARN("net/drsh", "auth failed (bad response)");
        // Reached the AUTH step with a wrong response — this is a
        // genuine credential failure, the only outcome that feeds the
        // brute-force lockout streak in drsh_server.cpp.
        return HandshakeOutcome::BadCredentials;
    }

    // ----------------------------- Promote to authenticated.
    DeriveSessionKeys(pmk, nonce_s, nonce_c, DrshRole::Server, out_session);
    VolatileZero(pmk, sizeof(pmk));
    out_session.authenticated = true;
    if (!SendPlainFrame(t, out_session, kDrshFrameAuthOk, nullptr, 0))
        return HandshakeOutcome::ProtocolError;

    KLOG_INFO("net/drsh", "session authenticated");
    return HandshakeOutcome::Ok;
}

} // namespace duetos::net::drsh::internal
