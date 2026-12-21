#pragma once

#include "util/types.h"

/*
 * DuetOS - AES-CCM (NIST SP 800-38C / RFC 3610) over AES-128.
 *
 * Primitive under 802.11 CCMP-128 (`net/wireless/ccmp.h`: 13-byte nonce,
 * L=2, 8-byte MIC). Generic over nonce length (7..13) and tag length
 * (4..16, even).
 *
 * Zero allocation, caller-owned buffers. The expanded key schedule and
 * keystream live on the stack and are wiped before return. `pt` and `ct`
 * may alias. On a failed tag check Decrypt wipes `pt` and returns false.
 * Nonce uniqueness per key is the caller's job (reuse breaks CCM).
 */

namespace duetos::crypto
{

inline constexpr u32 kCcmMinNonceBytes = 7;
inline constexpr u32 kCcmMaxNonceBytes = 13;
inline constexpr u32 kCcmMaxTagBytes = 16;
// GAP: only the 2-byte AAD length encoding (AAD < 0xFF00) - revisit if a consumer needs >65279 B AAD.
inline constexpr u32 kCcmMaxAadBytes = 0xFEFFu;

bool AesCcm128Encrypt(const u8 key[16], const u8* nonce, u32 nonce_len, const u8* aad, u32 aad_len, const u8* pt,
                      u32 pt_len, u8* ct, u8* tag, u32 tag_len);

bool AesCcm128Decrypt(const u8 key[16], const u8* nonce, u32 nonce_len, const u8* aad, u32 aad_len, const u8* ct,
                      u32 ct_len, const u8* tag, u32 tag_len, u8* pt);

void AesCcmSelfTest();

} // namespace duetos::crypto
