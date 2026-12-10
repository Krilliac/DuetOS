#pragma once

#include "util/types.h"

/*
 * DuetOS — Freestanding ChaCha20, HChaCha20, Poly1305, ChaCha20-Poly1305
 * (RFC 8439), and XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha) AEAD.
 *
 * Pure integer freestanding implementation with zero heap allocation,
 * no floating-point/SSE instructions, constant-time Poly1305 reduction
 * and tag verification, and VolatileZero scrubbing of all key/state
 * material on stack exit.
 */

namespace duetos::crypto
{

inline constexpr u32 kChaCha20KeyBytes = 32;
inline constexpr u32 kChaCha20NonceBytes = 12;
inline constexpr u32 kXChaCha20NonceBytes = 24;
inline constexpr u32 kChaCha20BlockBytes = 64;
inline constexpr u32 kHChaCha20NonceBytes = 16;
inline constexpr u32 kPoly1305KeyBytes = 32;
inline constexpr u32 kPoly1305TagBytes = 16;

/// Compute a single 64-byte ChaCha20 keystream block (RFC 8439 §2.3).
void ChaCha20Block(const u8 key[kChaCha20KeyBytes], u32 counter, const u8 nonce[kChaCha20NonceBytes],
                   u8 out[kChaCha20BlockBytes]);

/// XOR `in[0..len)` with the ChaCha20 keystream starting at `counter`,
/// writing to `out[0..len)`. Supports in-place (`in == out`) and `len == 0`.
void ChaCha20Xor(const u8 key[kChaCha20KeyBytes], u32 counter, const u8 nonce[kChaCha20NonceBytes], const u8* in,
                 u8* out, u64 len);

/// Derive a 32-byte subkey via HChaCha20 (draft-irtf-cfrg-xchacha §2.2).
void HChaCha20(const u8 key[kChaCha20KeyBytes], const u8 nonce16[kHChaCha20NonceBytes],
               u8 subkey_out[kChaCha20KeyBytes]);

/// Compute a 16-byte Poly1305 authenticator (RFC 8439 §2.5) over `msg[0..msg_len)`.
void Poly1305Mac(const u8 otk[kPoly1305KeyBytes], const u8* msg, u64 msg_len, u8 tag_out[kPoly1305TagBytes]);

/// RFC 8439 §2.8 AEAD ChaCha20-Poly1305 seal (encrypt + authenticate).
/// Supports empty AAD (`aad == nullptr, aad_len == 0`), empty plaintext
/// (`pt == nullptr, ct_out == nullptr, pt_len == 0`), and in-place (`ct_out == pt`).
bool ChaCha20Poly1305Seal(const u8 key[kChaCha20KeyBytes], const u8 nonce[kChaCha20NonceBytes], const u8* aad,
                          u64 aad_len, const u8* pt, u64 pt_len, u8* ct_out, u8 tag_out[kPoly1305TagBytes]);

/// RFC 8439 §2.8 AEAD ChaCha20-Poly1305 open (verify tag in constant time,
/// then decrypt). On authentication failure returns false without writing
/// plaintext into `pt_out`.
bool ChaCha20Poly1305Open(const u8 key[kChaCha20KeyBytes], const u8 nonce[kChaCha20NonceBytes], const u8* aad,
                          u64 aad_len, const u8* ct, u64 ct_len, const u8 tag[kPoly1305TagBytes], u8* pt_out);

/// XChaCha20-Poly1305 AEAD seal (24-byte nonce via HChaCha20 subkey derivation).
/// Used by WireGuard Type 3 cookie replies.
bool XChaCha20Poly1305Seal(const u8 key[kChaCha20KeyBytes], const u8 nonce[kXChaCha20NonceBytes], const u8* aad,
                           u64 aad_len, const u8* pt, u64 pt_len, u8* ct_out, u8 tag_out[kPoly1305TagBytes]);

/// XChaCha20-Poly1305 AEAD open (24-byte nonce). Constant-time tag verify
/// before decryption; returns false without exposing plaintext on failure.
bool XChaCha20Poly1305Open(const u8 key[kChaCha20KeyBytes], const u8 nonce[kXChaCha20NonceBytes], const u8* aad,
                           u64 aad_len, const u8* ct, u64 ct_len, const u8 tag[kPoly1305TagBytes], u8* pt_out);

/// Boot-time self-test against RFC 8439 §2.8.2 and HChaCha20/XChaCha20-Poly1305 KATs.
void ChaCha20Poly1305SelfTest();

} // namespace duetos::crypto
