#pragma once

#include "crypto/aes_cmac.h"
#include "util/types.h"

/*
 * DuetOS - SMB2/SMB3 message signing (MS-SMB2 sec. 3.1.4.1, sec. 3.1.4.2, sec. 3.2.5.3.1).
 *
 *   Dialect 2.0.2 / 2.1 : Signature = HMAC-SHA256(SessionKey, Message)[0..16)
 *   Dialect 3.0 / 3.0.2 : SigningKey = KDF(SessionKey, "SMB2AESCMAC\0", "SmbSign\0")
 *                         Signature  = AES-128-CMAC(SigningKey, Message)
 *   Dialect 3.1.1       : SigningKey = KDF(SessionKey, "SMBSigningKey\0", PreauthIntegrityHash)
 *                         Signature  = AES-128-CMAC(SigningKey, Message)
 *                         (the client never sends SMB2_SIGNING_CAPABILITIES, so
 *                         AES-CMAC is the negotiated algorithm by definition)
 *
 *   KDF = NIST SP 800-108 counter mode, PRF = HMAC-SHA256, r = 32, L = 128:
 *         HMAC-SHA256(Ki, [1]_32be || Label || 0x00 || Context || [128]_32be)[0..16)
 *
 * In every case the signature covers the whole SMB2 message (no NetBIOS
 * framing, no compounding in this client) with the 16-byte Signature field
 * at header offset 48 treated as zero and SMB2_FLAGS_SIGNED already set.
 *
 * Ownership: stateless; callers own all buffers. Keys passed in are never
 * retained; intermediate key material is wiped before return. No shared
 * state, so these are safe from any thread as long as callers do not share
 * a packet buffer. The sign/verify helpers write to `pkt` (flag + signature
 * field); verify restores the received signature before returning.
 */

namespace duetos::net::smb2
{

inline constexpr u32 kSmb2SigningKeyBytes = 16u;
inline constexpr u32 kSmb2SignatureBytes = 16u;
inline constexpr u32 kSmb2SignatureOffset = 48u;

enum class Smb2SigningAlg : u8
{
    kNone = 0,
    kHmacSha256 = 1, // SMB 2.0.2 / 2.1
    kAesCmac = 2,    // SMB 3.0 / 3.0.2 / 3.1.1 (default algorithm)
};

/// SP 800-108 counter-mode KDF, HMAC-SHA256 PRF, one iteration, L = 128 bits.
/// `label` / `context` are passed exactly as given (include any NUL terminator
/// the spec requires). `label_len + context_len` must be <= 128.
bool Smb2Kdf128(const u8* ki, u32 ki_len, const u8* label, u32 label_len, const u8* context, u32 context_len,
                u8 out[kSmb2SigningKeyBytes]);

/// Derive the per-session signing key and algorithm for `dialect`.
/// `preauth_hash` (64 bytes) is required for 3.1.1 and ignored otherwise.
/// Returns false (and zeroes `out_key`, sets `*out_alg = kNone`) for an unknown
/// dialect, a null session key, or a missing 3.1.1 preauth hash.
bool Smb2DeriveSigningKey(u16 dialect, const u8 session_key[kSmb2SigningKeyBytes], const u8* preauth_hash,
                          u8 out_key[kSmb2SigningKeyBytes], Smb2SigningAlg* out_alg);

/// Compute the signature of `pkt` with the Signature field zeroed. Side effect:
/// `pkt[48..64)` is left zeroed. Returns false on bad arguments or alg == kNone.
/// `cmac` (optional) is the session's pre-expanded AES-CMAC key; when given
/// and alg == kAesCmac it is used instead of re-expanding `key` per packet.
bool Smb2ComputeSignature(Smb2SigningAlg alg, const u8 key[kSmb2SigningKeyBytes], u8* pkt, usize pkt_len,
                          u8 out_sig[kSmb2SignatureBytes], const duetos::crypto::AesCmac128Key* cmac = nullptr);

/// Set SMB2_FLAGS_SIGNED and write the signature into `pkt`.
bool Smb2SignPacket(Smb2SigningAlg alg, const u8 key[kSmb2SigningKeyBytes], u8* pkt, usize pkt_len,
                    const duetos::crypto::AesCmac128Key* cmac = nullptr);

/// Verify a received packet: SMB2_FLAGS_SIGNED must be set and the signature
/// must match (constant-time compare). `pkt` is restored on return.
bool Smb2VerifyPacketSignature(Smb2SigningAlg alg, const u8 key[kSmb2SigningKeyBytes], u8* pkt, usize pkt_len,
                               const duetos::crypto::AesCmac128Key* cmac = nullptr);

} // namespace duetos::net::smb2
