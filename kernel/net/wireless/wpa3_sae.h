#pragma once

#include "net/wireless/eapol.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — Freestanding WPA3-SAE (IEEE 802.11-2020 §12.4 / RFC 7664 Dragonfly)
 * over NIST P-256 (IANA Group 19).
 *
 * Implements the full WPA3-Personal Simultaneous Authentication of Equals
 * handshake without heap allocation:
 *   - Password Element (PWE) derivation via both:
 *       * Hunting-and-Pecking (IEEE 802.11-2020 §12.4.4.2.2) with a fixed
 *         constant-step iteration ceiling (default 40) to mitigate timing leaks,
 *       * Hash-to-Element / H2E (IEEE 802.11-2020 §12.4.4.2.3 + RFC 9380
 *         Simplified SWU over P-256 with Z = -10).
 *   - State machine: Nothing -> Committed -> Confirmed -> Accepted.
 *   - Commit frame encode/decode (Group 19 scalar + affine (x, y) element,
 *     optional Anti-Clogging Token Status=76 retry, strict scalar range
 *     [2, r-1], on-curve point validation, and reflection-attack rejection).
 *   - Shared secret K = (rand * (peer_scalar * PWE + peer_element)).x,
 *     KCK + PMK derivation via HKDF-SHA256 ("SAE KCK and PMK"), and
 *     PMKID = SHA-256((scalar_a + scalar_b) mod r)[0..15].
 *   - Confirm frame encode/decode with constant-time HMAC-SHA256 verification
 *     and replay-counter tracking.
 *   - Direct PMK/PMKID handoff into EAPOL / 4-way handshake (`EapolPmkHandoff`,
 *     AKM Suite 00-0F-AC:8).
 */

namespace duetos::net::wireless
{

inline constexpr u16 kSaeAuthAlgorithm = 3u;
inline constexpr u16 kSaeAuthSeqCommit = 1u;
inline constexpr u16 kSaeAuthSeqConfirm = 2u;
inline constexpr u16 kSaeGroupP256 = 19u;

inline constexpr u16 kSaeStatusSuccess = 0u;
inline constexpr u16 kSaeStatusAntiCloggingTokenRequired = 76u;
inline constexpr u16 kSaeStatusUnsupportedGroup = 77u;
inline constexpr u16 kSaeStatusH2e = 126u;

inline constexpr u32 kSaeFieldBytes = 32u;
inline constexpr u32 kSaeScalarBytes = 32u;
inline constexpr u32 kSaeElementBytes = 64u;
inline constexpr u32 kSaeKckBytes = 32u;
inline constexpr u32 kSaePmkBytes = 32u;
inline constexpr u32 kSaePmkidBytes = 16u;
inline constexpr u32 kSaeConfirmBytes = 32u;

inline constexpr u32 kSaeAuthHdrBytes = 6u;
inline constexpr u32 kSaeCommitMinBytes = kSaeAuthHdrBytes + 2u + kSaeScalarBytes + kSaeElementBytes; // 104
inline constexpr u32 kSaeConfirmFrameBytes = kSaeAuthHdrBytes + 2u + kSaeConfirmBytes;                // 40
inline constexpr u32 kSaeAntiCloggingMaxBytes = 64u;
inline constexpr u8 kSaeIeElementIdExtension = 255u;
inline constexpr u8 kSaeAntiCloggingIeExtId = 93u; // IEEE 802.11-2020 Anti-Clogging Token Container
// Most Status=76 (Anti-Clogging Token Required) rejections honoured per SAE
// instance before SaeProcessCommit refuses with Overflow. Bounds the token
// ping-pong a peer (or an injector) can drive; same order as the default
// dot11RSNASAESync limit of 5.
inline constexpr u32 kSaeAntiCloggingMaxRetries = 5u;

inline constexpr u32 kSaeHuntingPeckingDefaultIters = 40u;
inline constexpr u32 kSaeHuntingPeckingMaxIters = 64u;
inline constexpr u32 kSaePasswordMaxBytes = 128u;
inline constexpr u32 kSaePasswordIdMaxBytes = 32u;
inline constexpr u32 kSaeSsidMaxBytes = 32u;

enum class SaeState : u8
{
    Nothing = 0,
    Committed = 1,
    Confirmed = 2,
    Accepted = 3,
};

enum class SaePweMethod : u8
{
    HuntingAndPecking = 0,
    HashToElement = 1,
};

enum class SaeCommitAction : u8
{
    None = 0,
    RetryWithToken = 1, // Peer returned Status=76; call SaeBuildCommit again to send token
    SendConfirm = 2,    // Keys derived; call SaeBuildConfirm next
};

struct SaePoint
{
    u8 x[kSaeFieldBytes];
    u8 y[kSaeFieldBytes];
    bool valid;
};

struct SaeConfig
{
    u8 own_mac[6];
    u8 peer_mac[6];
    const u8* ssid;
    u32 ssid_len;
    const u8* password;
    u32 password_len;
    const u8* password_id;
    u32 password_id_len;
    SaePweMethod method;
    u32 hp_iterations; // 0 uses kSaeHuntingPeckingDefaultIters (40)
};

struct SaeCommitFrame
{
    u16 status_code;
    u16 group_id;
    u8 scalar[kSaeScalarBytes];
    SaePoint element;
    u8 anti_clogging_token[kSaeAntiCloggingMaxBytes];
    u32 anti_clogging_token_len;
    bool is_anti_clogging_request;
};

struct SaeConfirmFrame
{
    u16 status_code;
    u16 send_confirm;
    u8 confirm[kSaeConfirmBytes];
};

struct SaeContext
{
    SaeState state;
    SaePweMethod method;
    u8 own_mac[6];
    u8 peer_mac[6];

    SaePoint pwe;

    u8 own_rand[kSaeScalarBytes];
    u8 own_mask[kSaeScalarBytes];
    u8 own_scalar[kSaeScalarBytes];
    SaePoint own_element;
    bool own_commit_ready;

    u8 peer_scalar[kSaeScalarBytes];
    SaePoint peer_element;
    bool peer_commit_seen;

    u8 anti_clogging_token[kSaeAntiCloggingMaxBytes];
    u32 anti_clogging_token_len;

    u8 kck[kSaeKckBytes];
    u8 pmk[kSaePmkBytes];
    u8 pmkid[kSaePmkidBytes];
    bool keys_derived;

    u16 send_confirm;
    u16 peer_rc;
    bool peer_confirm_seen;

    u32 anti_clogging_retries;
    u32 reflection_rejects;
    u32 confirm_failures;
    u32 invalid_commits;
};

const char* SaeStateName(SaeState s);

/// Validate that a 32-byte big-endian scalar lies strictly in [2, r - 1]
/// (rejecting 0, 1, and any value >= P-256 group order r).
::duetos::core::Result<void> SaeValidateScalar(const u8 scalar_be[kSaeScalarBytes]);

/// Validate that an affine P-256 point has coordinates < p and lies on
/// y^2 = x^3 + a*x + b (mod p).
::duetos::core::Result<void> SaeValidatePoint(const SaePoint& pt);

/// Derive the P-256 Password Element (PWE) via Hunting-and-Pecking with a
/// constant-step iteration count (`iterations == 0` defaults to 40).
::duetos::core::Result<void> SaeDerivePweHuntingPecking(const u8 mac_a[6], const u8 mac_b[6], const u8* password,
                                                        u32 password_len, const u8* password_id, u32 password_id_len,
                                                        u32 iterations, SaePoint* out_pwe);

/// Derive the intermediate Password Element (PT) for H2E using HKDF-SHA256
/// and RFC 9380 Simplified SWU over P-256 (Z = -10).
::duetos::core::Result<void> SaeDerivePtH2e(const u8* ssid, u32 ssid_len, const u8* password, u32 password_len,
                                            const u8* password_id, u32 password_id_len, SaePoint* out_pt);

/// Derive the session P-256 PWE for H2E from (MACs, SSID, password).
::duetos::core::Result<void> SaeDerivePweH2e(const u8 mac_a[6], const u8 mac_b[6], const u8* ssid, u32 ssid_len,
                                             const u8* password, u32 password_len, const u8* password_id,
                                             u32 password_id_len, SaePoint* out_pwe);

/// Initialize a WPA3-SAE context and derive PWE using `cfg.method`.
::duetos::core::Result<void> SaeInit(SaeContext& ctx, const SaeConfig& cfg);

/// Scrub all secret scalars, KCK, PMK, and PWE from `ctx`.
void SaeWipe(SaeContext& ctx);

/// Encode/decode wire-format SAE Commit and Anti-Clogging Rejection frames.
::duetos::core::Result<void> SaeEncodeCommit(const SaeCommitFrame& f, u8* out_buf, u32 cap, u32* out_len);
::duetos::core::Result<void> SaeDecodeCommit(const u8* buf, u32 len, SaeCommitFrame* out);
::duetos::core::Result<void> SaeEncodeAntiCloggingRejection(u16 group_id, const u8* token, u32 token_len,
                                                            bool h2e_container, u8* out_buf, u32 cap, u32* out_len);

/// Encode/decode wire-format SAE Confirm frames.
::duetos::core::Result<void> SaeEncodeConfirm(const SaeConfirmFrame& f, u8* out_buf, u32 cap, u32* out_len);
::duetos::core::Result<void> SaeDecodeConfirm(const u8* buf, u32 len, SaeConfirmFrame* out);

/// Build an outgoing SAE Commit frame (`Nothing -> Committed`, or retry in
/// `Committed` after receiving Status=76 Anti-Clogging Token).
/// If `rand_be32` and `mask_be32` are nullptr, draws fresh 256-bit ephemeral
/// values from `duetos::core::RandomFillBytes`; if provided, uses those exact
/// values (for deterministic KATs / tests) after validating [1, r-1] and
/// `2 <= (rand + mask) mod r < r`.
::duetos::core::Result<void> SaeBuildCommit(SaeContext& ctx, const u8* rand_be32, const u8* mask_be32, u8* out_buf,
                                            u32 cap, u32* out_len);

/// Re-encode our existing Commit (same scalar, element and anti-clogging
/// token) for a retransmission (IEEE 802.11-2020 12.4.8.6: t0 expiry in
/// Committed, or a repeated peer Commit in Confirmed). Never generates new
/// values and never changes `ctx`. `BadState` unless our Commit exists and the
/// instance is Committed or Confirmed.
::duetos::core::Result<void> SaeRebuildCommit(const SaeContext& ctx, u8* out_buf, u32 cap, u32* out_len);

/// Process an incoming SAE Commit frame (including Status=76 Anti-Clogging
/// Token request and reflection-attack rejection). Derives K, KCK, PMK, PMKID
/// once both own and peer commits are present (`Committed -> Confirmed`).
/// Every error return leaves the protocol instance's state and keys as they
/// were (only diagnostic counters move), so callers may discard the frame.
/// Returns `Overflow` once `kSaeAntiCloggingMaxRetries` Status=76 rejections
/// have been honoured.
::duetos::core::Result<void> SaeProcessCommit(SaeContext& ctx, const u8* frame, u32 len, SaeCommitAction* out_action);

/// Build an outgoing SAE Confirm frame (`Confirmed` or `Accepted` retransmit).
::duetos::core::Result<void> SaeBuildConfirm(SaeContext& ctx, u8* out_buf, u32 cap, u32* out_len);

/// Process and constant-time verify an incoming SAE Confirm frame
/// (`Confirmed -> Accepted`).
::duetos::core::Result<void> SaeProcessConfirm(SaeContext& ctx, const u8* frame, u32 len);

/// Export the derived SAE PMK + PMKID as a validated `EapolPmkHandoff` for
/// AKM Suite `00-0F-AC:8` (`EapolAkmSuite::Sae`). Requires `SaeState::Accepted`.
::duetos::core::Result<void> SaeExportEapolHandoff(const SaeContext& ctx, EapolPmkHandoff* out);

} // namespace duetos::net::wireless
