#pragma once

#include "util/types.h"

/*
 * DuetOS — Freestanding BLAKE2s (RFC 7693), keyed MAC, HMAC-BLAKE2s-256,
 * and WireGuard Kdf1/Kdf2/Kdf3 helpers.
 *
 * Pure integer, zero heap allocation, no SSE/x87, constant-time design
 * with VolatileZero scrubbing of contexts and intermediate keys.
 */

namespace duetos::crypto
{

inline constexpr u32 kBlake2sBlockBytes = 64;
inline constexpr u32 kBlake2sHashBytes = 32;
inline constexpr u32 kBlake2sMaxKeyBytes = 32;

struct Blake2sCtx
{
    u32 h[8];
    u32 t[2];
    u8 buf[kBlake2sBlockBytes];
    u32 buflen;
    u32 outlen;
};

/// Initialize a BLAKE2s context with digest length `outlen` in [1, 32]
/// and optional key (`keylen` in [0, 32]). Returns false on invalid sizes.
bool Blake2sInit(Blake2sCtx& ctx, u32 outlen = kBlake2sHashBytes, const u8* key = nullptr, u32 keylen = 0);

/// Feed `len` bytes of message data into `ctx`.
void Blake2sUpdate(Blake2sCtx& ctx, const u8* data, u64 len);

/// Finalize `ctx`, write `ctx.outlen` digest bytes to `out`, and scrub `ctx`.
void Blake2sFinal(Blake2sCtx& ctx, u8* out);

/// One-shot unkeyed BLAKE2s hash (`outlen` in [1, 32], default 32).
bool Blake2sHash(const u8* data, u64 len, u8* out, u32 outlen = kBlake2sHashBytes);

/// One-shot keyed BLAKE2s MAC (`keylen` in [1, 32], `outlen` in [1, 32]).
bool Blake2sMac(const u8* key, u32 keylen, const u8* data, u64 len, u8* out, u32 outlen = 16);

/// RFC 2104 HMAC-BLAKE2s-256 (used by WireGuard Noise_IKpsk2 KDF).
void Blake2sHmac(const u8* key, u64 keylen, const u8* data, u64 len, u8 out[kBlake2sHashBytes]);

/// WireGuard KDF1: t1 = HMAC(HMAC(key, input), 0x01).
void Blake2sKdf1(const u8 key[kBlake2sHashBytes], const u8* input, u64 input_len, u8 t1[kBlake2sHashBytes]);

/// WireGuard KDF2: t1 = HMAC(tau0, 0x01); t2 = HMAC(tau0, t1 || 0x02).
void Blake2sKdf2(const u8 key[kBlake2sHashBytes], const u8* input, u64 input_len, u8 t1[kBlake2sHashBytes],
                 u8 t2[kBlake2sHashBytes]);

/// WireGuard KDF3: t1, t2, t3 = HMAC(tau0, t2 || 0x03).
void Blake2sKdf3(const u8 key[kBlake2sHashBytes], const u8* input, u64 input_len, u8 t1[kBlake2sHashBytes],
                 u8 t2[kBlake2sHashBytes], u8 t3[kBlake2sHashBytes]);

/// Boot-time self-test against RFC 7693 BLAKE2s vectors and KDF1/2/3 checks.
void Blake2sSelfTest();

} // namespace duetos::crypto
