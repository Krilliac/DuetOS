#pragma once

#include "util/types.h"

/*
 * DuetOS - AES-128-CMAC per RFC 4493 / NIST SP 800-38B.
 *
 * General-purpose one-shot CMAC over the shared `crypto::Aes*` block
 * cipher. Consumers: SMB 3.x message signing (MS-SMB2 sec. 3.1.4.1).
 * (The Bluetooth SMP and Wi-Fi EAPOL TUs carry private copies that
 * predate this file; they are not rewired here.)
 *
 * Ownership: stateless; the caller owns every buffer. The expanded key
 * schedule and both subkeys live on the stack (~300 bytes) and are wiped
 * before return. Thread-safe (no shared state). Timing depends only on
 * `len`, subject to the table-based `crypto::AesEncryptBlock` itself.
 */

namespace duetos::crypto
{

inline constexpr u32 kAesCmacBytes = 16;

/// RFC 4493 AES-CMAC with a 128-bit key. `msg` may be null iff `len == 0`.
/// `out` may not alias `key`; it may alias `msg` only if the caller no
/// longer needs the message (the tag is written after the last block).
void AesCmac128(const u8 key[16], const u8* msg, usize len, u8 out[kAesCmacBytes]);

/// Known-answer check against the four RFC 4493 sec. 4 vectors. Returns true
/// iff all four tags match; logs nothing (callers report the verdict).
bool AesCmacSelfTest();

} // namespace duetos::crypto
