#pragma once

#include "net/wireless/eapol.h"
#include "net/wireless/ieee80211.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — IEEE 802.11i 4-way handshake state machine.
 *
 * After Authentication + Association complete (both 802.11
 * management-frame exchanges), the AP and client run the 4-way
 * handshake to derive and install the per-session keys:
 *
 *   M1: AP → STA   ANonce, replay=N
 *   M2: STA → AP   SNonce, RSN IE, MIC(KCK)
 *   M3: AP → STA   ANonce, GTK KDE, MIC(KCK)        (Install bit set)
 *   M4: STA → AP   ack, MIC(KCK)
 *
 * After M2, both sides derive PTK = PRF-384(PMK, "Pairwise key
 * expansion", min(SPA,AA) || max(SPA,AA) || min(SNonce,ANonce) ||
 * max(SNonce,ANonce)). The PTK splits into:
 *
 *   KCK[0..16]   EAPOL Key Confirmation Key (HMAC-SHA1 MIC)
 *   KEK[16..32]  EAPOL Key Encryption Key (AES key wrap of GTK)
 *   TK[32..48]   Temporal Key (CCMP encrypts unicast traffic)
 *
 * After M3, the GTK is decrypted from the M3 KDE and installed
 * for multicast/broadcast RX. After M4 acknowledged, the STA
 * unblocks the data plane.
 *
 * Reference: IEEE 802.11-2020 §12.7.6, hostapd
 * `src/rsn_supp/wpa.c`, Linux mac80211 `net/mac80211/wpa.c`.
 */

namespace duetos::net::wireless
{

inline constexpr u32 kPtkBytes = 48; // CCMP-128: KCK 16 + KEK 16 + TK 16
inline constexpr u32 kKckBytes = 16;
inline constexpr u32 kKekBytes = 16;
inline constexpr u32 kTkBytes = 16;
inline constexpr u32 kGtkMaxBytes = 32; // CCMP-128 GTK is 16 bytes; 32 covers GCMP-256 too

enum class FourWayState : u8
{
    Idle = 0,
    AwaitingM1 = 1,
    AwaitingM3 = 2,
    AwaitingM4Ack = 3,
    Established = 4,
    Failed = 5,
};

const char* FourWayStateName(FourWayState s);

struct FourWayContext
{
    // Inputs.
    u8 pmk[32];
    u8 sta_mac[6]; // SPA — supplicant address (us)
    u8 ap_mac[6];  // AA  — authenticator address
    bool sha256;   // true for SHA-256-suite AKMs
    bool aes_cmac; // true for FT/SAE (KDV=3)

    // Outputs derived during the handshake.
    FourWayState state;
    u8 anonce[32];
    u8 snonce[32];
    u8 ptk[kPtkBytes];
    bool ptk_valid;

    u8 gtk[kGtkMaxBytes];
    u32 gtk_len;
    u8 gtk_index;
    u8 gtk_rsc[kEapolRscBytes]; // Key RSC of the message that carried the GTK
    bool gtk_valid;

    u8 last_replay[kEapolReplayBytes];
    bool replay_seen;

    // Optional expected PMKID (populated for WPA3-SAE). The PMKID KDE is
    // optional in M1; when M1 carries one it must match, otherwise that M1 is
    // discarded.
    u8 expected_pmkid[kEapolPmkidBytes];
    bool expected_pmkid_valid;
    bool pmkid_verified;

    // The AP's RSN element and RSNXE (ID + length + body) from the Beacon /
    // Probe Response the association was based on, bound by MLME through
    // FourWaySetExpectedApIes. While `ap_ies_bound`, a MIC-verified M3 must
    // carry byte-identical elements (an RSNXE exactly when the beacon had one)
    // or the handshake fails (IEEE 802.11-2020 12.7.6.4): this is what exposes
    // a forged beacon that hid the AP's real AKM list to force a downgrade.
    u8 ap_rsn_ie[kRsnIeCaptureMaxBytes];
    u32 ap_rsn_ie_len;
    u8 ap_rsnxe[kRsnxeCaptureMaxBytes];
    u32 ap_rsnxe_len;
    bool ap_ies_bound;

    // Bookkeeping.
    u32 mic_failures;
    u32 discarded_messages; // unauthenticated M1/M3 dropped without failing the exchange
    u32 ie_mismatches;      // MIC-verified M3 whose RSN element / RSNXE differed from the beacon
    u32 unexpected_messages;
    u32 retries_seen;
    u32 messages_processed;
};

void FourWayInit(FourWayContext& ctx, const u8 pmk[32], const u8 sta_mac[6], const u8 ap_mac[6], bool sha256,
                 bool aes_cmac);

/// Bind an expected 16-byte PMKID (e.g. derived by WPA3-SAE) to the 4-way
/// handshake context. When set and an incoming M1 carries a PMKID KDE
/// (`0xDD 0x14 00-0F-AC 0x04 PMKID[16]`), it must match or the M1 is
/// discarded. The KDE is optional in M1, so its absence is accepted.
void FourWaySetExpectedPmkid(FourWayContext& ctx, const u8 pmkid[kEapolPmkidBytes]);

/// Bind the AP's RSN element (`rsn_ie`, may be empty) and RSNXE (`rsnxe`, may
/// be empty) as advertised in its Beacon / Probe Response. From then on a
/// MIC-verified M3 whose KeyData does not carry byte-identical elements fails
/// the handshake (`state = Failed`, `ie_mismatches` bumped, Corrupt returned).
/// Returns false (nothing bound) on a null pointer with a non-zero length or an
/// element larger than the capture buffers. Call after FourWayInit.
bool FourWaySetExpectedApIes(FourWayContext& ctx, const u8* rsn_ie, u32 rsn_ie_len, const u8* rsnxe, u32 rsnxe_len);

/// Scrub all key material (PMK, PTK, GTK, nonces, PMKID) from `ctx`.
void FourWayWipe(FourWayContext& ctx);

/// Process an incoming EAPOL-Key frame. Drives the state machine.
/// Returns Ok on accepted message; Corrupt on MIC fail / replay
/// violation; BadState if message arrives in wrong state (logged +
/// counted in `unexpected_messages`).
///
/// Only an M3 whose MIC verifies can fail the exchange (`state = Failed`).
/// Everything unauthenticated is discarded with the state left unchanged:
/// a bad M1 (KDV downgrade, PMKID KDE mismatch or malformed KeyData; M1 has
/// no MIC), an M3 with a KDV mismatch or a MIC that does not verify,
/// replays, and wrong-state messages. Discards bump `discarded_messages`
/// (and `mic_failures` for an M3 MIC failure) and return an error.
/// A MIC-verified M3 whose RSN element / RSNXE differs from the ones bound by
/// FourWaySetExpectedApIes fails the exchange and bumps `ie_mismatches`; the
/// caller deauthenticates with reason 17 (IE in 4-way differs).
::duetos::core::Result<void> FourWayProcessIncoming(FourWayContext& ctx, const u8* eapol_frame, u32 eapol_frame_len);

/// Build the supplicant's outgoing EAPOL-Key frame for the
/// current state (M2 or M4). Returns Ok on success;
/// FailedPrecondition if state doesn't expect an outgoing frame.
::duetos::core::Result<void> FourWayBuildOutgoing(const FourWayContext& ctx, const u8* rsn_ie, u32 rsn_ie_len,
                                                  u8* out_buf, u32 cap, u32* out_len);

/// PTK split helpers — view the PTK without copying.
inline const u8* FourWayKck(const FourWayContext& ctx)
{
    return ctx.ptk;
}
inline const u8* FourWayKek(const FourWayContext& ctx)
{
    return ctx.ptk + kKckBytes;
}
inline const u8* FourWayTk(const FourWayContext& ctx)
{
    return ctx.ptk + kKckBytes + kKekBytes;
}

void FourWaySelfTest();

} // namespace duetos::net::wireless
