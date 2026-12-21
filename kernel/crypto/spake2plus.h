#pragma once

#include "util/types.h"

/*
 * DuetOS -- RFC 9383 SPAKE2+ augmented PAKE.
 *
 * Suite: SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256 (cofactor h = 1).
 *
 * Registration derives (w0, w1) from PBKDF2-HMAC-SHA256(password, salt, iters, 80)
 * reduced modulo the P-256 group order n, and stores only { salt, iterations,
 * w0, L = w1 * G } on the server. Neither the plaintext password nor w1 is kept
 * by the verifier.
 *
 * Ownership: plain value types, zero heap allocation, caller-owned buffers.
 * Thread affinity: stateless pure functions; safe concurrently on distinct outputs.
 * Secret handling: temporaries (w1, w0*M, Z, V, K_main, confirmation keys) are
 * scrubbed with ScopeWipe on every exit. Callers MUST wipe Spake2pVerifier and
 * Spake2pSessionKeys when retiring credentials or session state.
 */

namespace duetos::crypto
{

inline constexpr u32 kSpake2pSaltBytes = 16;
inline constexpr u32 kSpake2pScalarBytes = 32;
inline constexpr u32 kSpake2pPointBytes = 65;
inline constexpr u32 kSpake2pKeyBytes = 32;
inline constexpr u32 kSpake2pConfirmBytes = 32;

// RFC 9383 §4 P-256 fixed generator points M and N (uncompressed 0x04||X||Y).
extern const u8 kSpake2pM[kSpake2pPointBytes];
extern const u8 kSpake2pN[kSpake2pPointBytes];

// Server-side augmented password verifier. Holds neither plaintext password nor w1.
// Note: w0 is still verifier-sensitive material (allows offline guessing if leaked);
// keep it out of status/log surfaces and wipe on rotation or clear.
struct Spake2pVerifier
{
    u8 salt[kSpake2pSaltBytes];
    u32 iterations;
    u8 w0[kSpake2pScalarBytes];
    u8 L[kSpake2pPointBytes];
    bool valid;
};

struct Spake2pSessionKeys
{
    u8 confirm_p[kSpake2pConfirmBytes];
    u8 confirm_v[kSpake2pConfirmBytes];
    u8 k_shared[kSpake2pKeyBytes];
};

/// Derive (w0, w1) from password + salt using PBKDF2-HMAC-SHA256 (80 bytes,
/// two 40-byte big-endian halves reduced mod n). Rejects zero w0 or w1.
[[nodiscard]] bool Spake2pDeriveW0W1(const u8* password, u32 password_len, const u8 salt[kSpake2pSaltBytes],
                                     u32 iterations, u8 out_w0[kSpake2pScalarBytes], u8 out_w1[kSpake2pScalarBytes]);

/// Build a server verifier { salt, iterations, w0, L = w1 * G }. Wipes w1.
[[nodiscard]] bool Spake2pDeriveVerifier(const u8* password, u32 password_len, const u8 salt[kSpake2pSaltBytes],
                                         u32 iterations, Spake2pVerifier& out);

/// Scrub all fields of a verifier struct.
void Spake2pWipeVerifier(Spake2pVerifier& v);

/// Scrub all fields of derived session keys.
void Spake2pWipeSessionKeys(Spake2pSessionKeys& k);

/// Prover share: shareP = x * G + w0 * M.
[[nodiscard]] bool Spake2pComputeShareP(const u8 x[kSpake2pScalarBytes], const u8 w0[kSpake2pScalarBytes],
                                        u8 out_share_p[kSpake2pPointBytes]);

/// Verifier share: shareV = y * G + w0 * N.
[[nodiscard]] bool Spake2pComputeShareV(const u8 y[kSpake2pScalarBytes], const u8 w0[kSpake2pScalarBytes],
                                        u8 out_share_v[kSpake2pPointBytes]);

/// Verifier finish: validate shareP, compute Z = y*(shareP - w0*M), V = y*L,
/// and run the RFC 9383 §3.4 transcript hash + HKDF/HMAC key schedule.
[[nodiscard]] bool Spake2pVerifierFinish(const Spake2pVerifier& verifier, const u8 y[kSpake2pScalarBytes],
                                         const u8 share_v[kSpake2pPointBytes], const u8 share_p[kSpake2pPointBytes],
                                         const u8* ctx, u32 ctx_len, const u8* id_p, u32 id_p_len, const u8* id_v,
                                         u32 id_v_len, Spake2pSessionKeys& out);

/// Prover finish: validate shareV, compute Z = x*(shareV - w0*N), V = w1*(shareV - w0*N),
/// and run the RFC 9383 §3.4 transcript hash + HKDF/HMAC key schedule.
[[nodiscard]] bool Spake2pProverFinish(const u8 x[kSpake2pScalarBytes], const u8 w0[kSpake2pScalarBytes],
                                       const u8 w1[kSpake2pScalarBytes], const u8 share_p[kSpake2pPointBytes],
                                       const u8 share_v[kSpake2pPointBytes], const u8* ctx, u32 ctx_len, const u8* id_p,
                                       u32 id_p_len, const u8* id_v, u32 id_v_len, Spake2pSessionKeys& out);

} // namespace duetos::crypto
