#pragma once

#include "util/types.h"

/*
 * DuetOS — SHA-512 hash (FIPS 180-4).
 *
 * Full 512-bit SHA-2 primitive used by X.509 certificate signature
 * verification (`sha512WithRSAEncryption`, `ecdsa-with-SHA512`, and
 * `RSASSA-PSS` with SHA-512 / MGF1-SHA-512) and RSA-PKCS#1 v1.5 /
 * RSA-PSS primitives.
 *
 * Same interface shape as `sha256.h` and `sha384.h`. No allocation,
 * no global state, pure functions — safe from any context.
 */

namespace duetos::crypto
{

inline constexpr u32 kSha512DigestBytes = 64;
inline constexpr u32 kSha512BlockBytes = 128;

struct Sha512Ctx
{
    u64 state[8];
    u64 length_low;  // total message length in bits (low 64 bits)
    u64 length_high; // high 64 bits (128-bit FIPS 180-4 bit counter)
    u32 buffered_bytes;
    u8 block[kSha512BlockBytes];
};

void Sha512Init(Sha512Ctx& ctx);
void Sha512Update(Sha512Ctx& ctx, const u8* data, u32 length);
void Sha512Final(Sha512Ctx& ctx, u8 out[kSha512DigestBytes]);
void Sha512Hash(const u8* data, u32 length, u8 out[kSha512DigestBytes]);

void Sha512SelfTest();

} // namespace duetos::crypto
