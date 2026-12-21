#pragma once

#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS - IEEE 802.11 CCMP-128 frame protection (IEEE 802.11-2020 12.5.3).
 *
 * CCMP-128 (cipher suite 00-0F-AC:4) is the mandatory WPA2 /
 * WPA3-Personal pairwise cipher and the one the MLME advertises and
 * installs. AES-CCM with a 13-byte nonce, L=2 and an 8-byte MIC
 * (crypto/aes_ccm.h).
 *
 * Protected MPDU body: CCMP header (8, net/wireless/ext_iv.h) ||
 * ciphertext || MIC (8).
 *
 * The caller passes the MAC header as transmitted. AAD (12.5.3.3.3:
 * Retry/PwrMgt/MoreData cleared, data subtype b4..b6 cleared, Protected
 * set, QoS Order cleared, sequence number masked, QC masked to TID) and
 * nonce (12.5.3.3.4: flags = TID | Management bit, A2, PN MSB-first) are
 * derived here. Supported shapes: management, data, QoS data, 4-address
 * and +HTC headers; `mac_hdr_len` must match the shape Frame Control
 * implies.
 *
 * Threading: pure transform; the caller owns the PN counter and replay window.
 */

namespace duetos::net::wireless
{

inline constexpr u32 kCcmpHeaderBytes = 8;
inline constexpr u32 kCcmpMicBytes = 8;
inline constexpr u32 kCcmpTkBytes = 16;
inline constexpr u32 kCcmpOverheadBytes = kCcmpHeaderBytes + kCcmpMicBytes;

/// 00-0F-AC:4 packed as (OUI << 8) | type: the WirelessKeyInstallRequest::cipher encoding.
inline constexpr u32 kPackedSuiteCcmp128 = 0x000FAC04u;

/// Protect `pt[0..pt_len)` into `out` (CCMP header + ciphertext + MIC).
/// `pn` must be in 1..2^48-1 and strictly increasing per TK.
::duetos::core::Result<void> CcmpProtect(const u8 tk[kCcmpTkBytes], const u8* mac_hdr, u32 mac_hdr_len, u64 pn,
                                         const u8* pt, u32 pt_len, u8* out, u32 out_cap, u32* out_len);

/// Verify + decrypt a protected MPDU body. Corrupt on a malformed header /
/// body, zero PN, or MIC failure (plaintext buffer wiped). The PN is returned
/// for the caller's replay check.
::duetos::core::Result<void> CcmpUnprotect(const u8 tk[kCcmpTkBytes], const u8* mac_hdr, u32 mac_hdr_len, const u8* in,
                                           u32 in_len, u64* out_pn, u8* pt_out, u32 pt_cap, u32* pt_len);

void CcmpSelfTest();

} // namespace duetos::net::wireless
