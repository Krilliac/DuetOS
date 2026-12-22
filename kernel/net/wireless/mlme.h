#pragma once

#include "net/wireless/wdev.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — IEEE 802.11 MLME (MAC Sublayer Management Entity).
 *
 * Drives a STA's state machine for connecting to a BSS. The
 * canonical sequence is:
 *
 *   Idle → Scanning → Authenticating → Associating → Handshaking → Connected
 *
 * Each transition is initiated by user request (`MlmeConnect`)
 * or driven by an arriving frame (`WirelessDeliverMgmt`). Every
 * state transition + frame TX/RX is logged to the wifi-diag ring.
 *
 * Frame builders construct authentication / association /
 * deauthentication frames. Receive paths parse responses (status
 * codes, association IDs, RSN IEs) and dispatch to the next
 * state.
 *
 * Reference: IEEE 802.11-2020 §11.3 (MLME), hostapd/wpa_supplicant
 * `src/rsn_supp/wpa_ft.c` for the FT additions, Linux mac80211
 * `net/mac80211/mlme.c` for the canonical state-machine shape.
 */

namespace duetos::net::wireless
{

inline constexpr u32 kMlmeAuthFrameMaxBytes = 32 + 6;
inline constexpr u32 kMlmeSaeAuthFrameMaxBytes = 256;
inline constexpr u32 kMlmeAssocReqFrameMaxBytes = 64 + 256; // header + var IEs

// RSN Capabilities bits (IEEE 802.11-2020 §9.4.2.24.4).
inline constexpr u16 kRsnCapMfpr = 1u << 6; // Management Frame Protection Required
inline constexpr u16 kRsnCapMfpc = 1u << 7; // Management Frame Protection Capable

// 802.11 Reason Codes (subset). Used in deauth / disassoc.
inline constexpr u16 kReasonUnspecified = 1;
inline constexpr u16 kReasonAuthExpired = 2;
inline constexpr u16 kReasonDeauthLeaving = 3;
inline constexpr u16 kReasonDisassocInactive = 4;
inline constexpr u16 kReason4WayHandshakeTimeout = 15;
inline constexpr u16 kReasonGroupKeyHandshakeTimeout = 16;
inline constexpr u16 kReasonIeMismatch = 17;
inline constexpr u16 kReasonInvalidGroupCipher = 18;
inline constexpr u16 kReasonInvalidPairwiseCipher = 19;
inline constexpr u16 kReasonInvalidAkmp = 20;
inline constexpr u16 kReasonUnsupportedRsnVersion = 21;
inline constexpr u16 kReasonMicFailure = 14;
inline constexpr u16 kReasonClass2FromNonAuth = 6;  // Class 2 frame from a non-authenticated STA
inline constexpr u16 kReasonClass3FromNonAssoc = 7; // Class 3 frame from a non-associated STA

// 802.11 Status Codes (subset). Returned in auth / assoc response.
inline constexpr u16 kStatusSuccess = 0;
inline constexpr u16 kStatusFailure = 1;
inline constexpr u16 kStatusCapabilitiesUnsupported = 10;
inline constexpr u16 kStatusReassociationDenied = 11;
inline constexpr u16 kStatusAssociationDenied = 12;
inline constexpr u16 kStatusAuthAlgorithmUnsupported = 13;
inline constexpr u16 kStatusInvalidIe = 40;
inline constexpr u16 kStatusInvalidAkmp = 43;
inline constexpr u16 kStatusInvalidPairwiseCipher = 42;
inline constexpr u16 kStatusInvalidGroupCipher = 41;
inline constexpr u16 kStatusAssocRejectedTemporarily = 30; // try again after the comeback time

// SA Query Action frames (IEEE 802.11-2020 9.6.9 / 11.13). Body: Category (1),
// Action (1), Transaction Identifier (2).
inline constexpr u8 kActionCategorySaQuery = 8;
inline constexpr u8 kSaQueryActionRequest = 0;
inline constexpr u8 kSaQueryActionResponse = 1;
inline constexpr u32 kMlmeSaQueryBodyBytes = 4;
inline constexpr u32 kMlmeSaQueryFrameBytes = 24 + kMlmeSaQueryBodyBytes;

// Timeout Interval element (IEEE 802.11-2020 9.4.2.48): ID 56, length 5,
// Timeout Interval Type (1), Timeout Interval Value (4, little-endian).
// Type 3 = association comeback time in TUs.
inline constexpr u8 kIeTimeoutInterval = 56;
inline constexpr u8 kIeTimeoutIntervalLen = 5;
inline constexpr u8 kTimeoutIntervalAssocComeback = 3;

// MLME timer parameters, in milliseconds (1 TU = 1024 us, rounded up).
// dot11AssociationSAQueryMaximumTimeout = 1000 TU and
// dot11AssociationSAQueryRetryTimeout = 201 TU (IEEE 802.11-2020 MIB defaults).
inline constexpr u64 MlmeTuToMsCeil(u64 tu)
{
    return (tu * 1024u + 999u) / 1000u;
}
inline constexpr u64 kMlmeSaQueryMaxTimeoutMs = MlmeTuToMsCeil(1000u);
inline constexpr u64 kMlmeSaQueryRetryTimeoutMs = MlmeTuToMsCeil(201u);
// SAE retransmission (IEEE 802.11-2020 12.4.8.6): t0 = dot11RSNASAERetransPeriod,
// failure once Sync would exceed dot11RSNASAESync. 40 ms / 5 are the hostapd
// defaults for these MIB variables.
inline constexpr u64 kMlmeSaeRetransPeriodMs = 40u;
inline constexpr u32 kMlmeSaeMaxSync = 5u;
// Association comeback: honour at most this many status-30 deferrals per
// attempt, each no longer than this; anything beyond fails the attempt.
inline constexpr u64 kMlmeAssocComebackMaxMs = 10000u;
inline constexpr u32 kMlmeAssocComebackMaxCount = 3u;

struct MlmeConnectRequest
{
    char ssid[kSsidMaxBytes + 1]; // `ssid_len` octets of any value, as in the beacon
    u8 ssid_len;
    char passphrase[64];     // PSK / SAE passphrase; empty = open
    u8 desired_bssid[6];     // all-zero = pick best from scan results; else only this access point is considered
    u8 desired_channel;      // 0 = use scan result's channel
    bool require_wpa3;       // true = refuse Open/WPA/WPA2 downgrade
    SaePweMethod sae_method; // HuntingAndPecking (0, default) or HashToElement (1)
};

enum class MlmeSaeAuthKind : u8
{
    Commit = 1,
    Confirm = 2,
};

struct MlmeParsedSaeAuth
{
    MlmeSaeAuthKind kind;
    u8 da[6];
    u8 sa[6];
    u8 bssid[6];
    u16 status_code;
    // Slice pointing into the caller's frame buffer starting at offset 24
    // (Authentication body), ready for SaeProcessCommit / SaeProcessConfirm.
    const u8* auth_body;
    u32 auth_body_len;
    SaeCommitFrame commit;
    SaeConfirmFrame confirm;
};

/// User-level "connect to this SSID" request. Handles the entire
/// flow: pick best BSS from scan results, derive PMK from
/// passphrase, run auth/assoc, then drive 4-way handshake.
/// Scan entries this station cannot use (802.1X-only, WEP, Open with a
/// passphrase, ...) are skipped; SAE is preferred over WPA2-PSK. With none
/// usable the first refusal is returned (NotFound: no entry has the name).
/// An unusable entry with any WPA3-Personal AKM (SAE, FT-SAE and their
/// EXT-KEY forms) rules out a WPA2-PSK entry of the same name (Unsupported)
/// unless `desired_bssid` names that entry. When beacons with one BSSID and name
/// disagree, the one that leaves no WPA2-PSK join counts (MlmeWpa3RulesOutPsk),
/// and `desired_bssid` does not change that.
::duetos::core::Result<void> MlmeConnect(WirelessDevice* wdev, const MlmeConnectRequest& req);

/// User-level disconnect. Sends Deauthentication and tears down.
::duetos::core::Result<void> MlmeDisconnect(WirelessDevice* wdev, u16 reason);

/// Issue a scan and wait until the driver reports it complete
/// (`WirelessDeliverScanComplete`) or `timeout_ticks` pass; Ok either way,
/// with what was heard in `wdev->scan_results`. A scan made to join one
/// network should name it in `req.ssid_filter`: its entries are then kept
/// when more access points are in range than the table holds. Without it, a
/// flood of stronger beacons can push out the WPA3 entry that makes MlmeConnect
/// refuse a WPA2-PSK fake.
::duetos::core::Result<void> MlmeScanAndWait(WirelessDevice* wdev, const WirelessScanRequest& req, u32 timeout_ticks);

/// Build a Class-1 Authentication frame body (Auth Algorithm =
/// Open, Sequence = 1, Status = 0). Returns bytes written.
::duetos::core::Result<u32> MlmeBuildAuthOpenFrame(const u8 sta_mac[6], const u8 ap_mac[6], u8* out, u32 cap);

/// Build an 802.11 Authentication frame carrying a WPA3-SAE Commit body
/// (algo=3, seq=1, status=0 for H&P or 126 for H2E, group=19, scalar,
/// element, plus optional anti-clogging token). Returns bytes written.
::duetos::core::Result<u32> MlmeBuildAuthSaeCommitFrame(SaeContext& sae, const u8 sta_mac[6], const u8 ap_mac[6],
                                                        u8* out, u32 cap, const u8* rand_be32 = nullptr,
                                                        const u8* mask_be32 = nullptr);

/// Build an 802.11 Authentication frame carrying a WPA3-SAE Confirm body
/// (algo=3, seq=2, status=0, send-confirm, 32-byte Confirm MAC). Returns bytes written.
::duetos::core::Result<u32> MlmeBuildAuthSaeConfirmFrame(SaeContext& sae, const u8 sta_mac[6], const u8 ap_mac[6],
                                                         u8* out, u32 cap);

/// Parse and validate an incoming 802.11 Authentication frame carrying a
/// WPA3-SAE Commit (seq=1) or Confirm (seq=2) payload.
::duetos::core::Result<void> MlmeParseAuthSaeFrame(const u8* frame, u32 frame_len, MlmeParsedSaeAuth* out);

/// Handle an incoming 802.11 management frame delivered via `WirelessDeliverMgmt`
/// (drives live WPA3-SAE Commit/Confirm, Association Response, and Deauth).
///
/// SAE frames that fail to parse or validate (bad scalar/element, reflected
/// Commit, wrong-state Commit, Confirm with a bad MAC or replayed counter) are
/// silently discarded per IEEE 802.11-2020 12.4.8.6: an error is returned for
/// diagnostics but the SAE protocol instance and `op_state` are left as they
/// were. Only a local failure (frame build / TX error, anti-clogging retry cap)
/// moves the device to Failed.
///
/// With PMF in effect (`wdev->pmf_active`), an unprotected Deauthentication or
/// Disassociation (Protected bit clear) is dropped, counted in
/// `wdev->unprotected_mgmt_drops`, and answered with `PermissionDenied`. When
/// its reason is 6 or 7 and the STA is Connected, the SA Query procedure
/// (IEEE 802.11-2020 11.13) is started instead of being ignored: protected SA
/// Query Requests are sent to the AP and the association is kept only if a
/// protected SA Query Response echoing one of their transaction identifiers
/// arrives within `kMlmeSaQueryMaxTimeoutMs` (see `MlmeServiceTimers`).
/// Protected SA Query Requests from the AP are answered; unprotected SA Query
/// frames are dropped while PMF is active.
///
/// WPA3-SAE retransmission: every Commit/Confirm sent while Authenticating
/// arms t0 (`kMlmeSaeRetransPeriodMs`); a repeat of the peer's Commit received
/// in Confirmed re-sends our Commit and Confirm and increments Sync.
/// An Association Response with status 30 carrying a Timeout Interval
/// (association comeback) defers and re-sends the Association Request.
::duetos::core::Result<void> MlmeHandleMgmtFrame(WirelessDevice* wdev, const WirelessFrameRx& f);

/// Build an SA Query Request/Response Action frame (STA -> AP) with the
/// Protected bit set: a robust management frame that the driver must protect
/// with the installed management-frame key before transmission. Returns bytes
/// written (`kMlmeSaQueryFrameBytes`).
::duetos::core::Result<u32> MlmeBuildSaQueryFrame(const u8 sta_mac[6], const u8 ap_mac[6], u8 action, u16 trans_id,
                                                  u8* out, u32 cap);

/// Millisecond clock used for every MLME deadline (kernel: tick count * 10).
u64 MlmeNowMs();

#if defined(DUETOS_HOST_TEST)
/// Host tests: replace the MLME clock (nullptr restores the tick clock).
void MlmeSetClockForTest(u64 (*now_ms)());
#endif

/// Run the MLME timers of `wdev` at time `now_ms`: SAE t0 retransmission
/// (Commit in Committed, Confirm in Confirmed; failure once Sync exceeds
/// `kMlmeSaeMaxSync`), SA Query retries/timeout (timeout tears the association
/// down via `MlmeDisconnect(kReasonAuthExpired)`), and association comeback
/// (re-sends the Association Request). Takes the MLME lock; process context.
void MlmeServiceTimers(WirelessDevice* wdev, u64 now_ms);

/// Kernel: register (once) the 10 ms Low-level cyclic that runs
/// `MlmeServiceTimers` over every registered device. Called from
/// `MlmeConnect`; returns false if the cyclic subsystem refused the
/// registration (retried on the next connect). Host tests: no-op, true.
bool MlmeEnsureTimerService();

/// Build an Association Request frame body. Includes RSN IE if
/// `rsn_ie_len > 0`. Returns bytes written.
::duetos::core::Result<u32> MlmeBuildAssocReqFrame(const u8 sta_mac[6], const u8 ap_mac[6], const char* ssid,
                                                   u8 ssid_len, const u8 supp_rates[8], u8 supp_rates_count,
                                                   const u8* rsn_ie, u32 rsn_ie_len, u8* out, u32 cap);

/// Build a Deauthentication frame body.
::duetos::core::Result<u32> MlmeBuildDeauthFrame(const u8 sta_mac[6], const u8 ap_mac[6], u16 reason_code, u8* out,
                                                 u32 cap);

/// Default RSN IE for WPA2-PSK with CCMP-128. Writes 22 bytes.
u32 MlmeBuildDefaultRsnIe(u8* out, u32 cap);

/// RSN IE for a PSK association with CCMP-128 group/pairwise, exactly one AKM
/// (`akm` = Psk 00-0F-AC:2 or PskSha256 00-0F-AC:6). RSN capabilities carry
/// MFPC (never MFPR) iff `mfp_capable` (the driver verifies protected
/// management frames, WirelessDeviceOps::verifies_mgmt_protection), so PMF is
/// negotiated with an AP that advertises MFPC. Writes 22 bytes; returns 0 on
/// a short buffer or another AKM.
u32 MlmeBuildPskRsnIe(EapolAkmSuite akm, u8* out, u32 cap, bool mfp_capable);

/// Choose the AKM for an RSN BSS from its full AKM list, as wpa_supplicant
/// does. SAE whenever the BSS offers it and the driver verifies protected
/// management frames (`driver_verifies_mgmt_protection`); otherwise, unless
/// `require_wpa3`, WPA2-PSK: PSK-SHA256 (00-0F-AC:6) only when PMF is
/// negotiated (PMF-capable driver and BSS MFPC/MFPR set), else PSK
/// (00-0F-AC:2). A BSS that requires MFP (MFPR=1) is joined only with PMF.
/// This is how a WPA3 transition-mode BSS is joined by a driver that cannot
/// do SAE. Errors: InvalidArgument (no RSN element), PermissionDenied
/// (`require_wpa3` and no SAE offered), Unsupported (SAE-only or
/// MFP-required BSS on an incapable driver, AKM 6 only without PMF, or no
/// personal AKM). Pure function.
::duetos::core::Result<EapolAkmSuite> MlmeSelectRsnAkm(const BeaconParsed& bss, bool driver_verifies_mgmt_protection,
                                                       bool require_wpa3);

/// True if the BSS advertises WPA3-Personal in a way that leaves this station
/// no WPA2-PSK join: SAE is what it would use, or it cannot join at all (no PSK
/// AKM, PMF required but not possible, no complete copy of the elements). Such
/// an element outweighs one that offers PSK for the same network. Pure
/// function; safe under a spinlock.
bool MlmeWpa3RulesOutPsk(const BeaconParsed& bss, bool driver_verifies_mgmt_protection);

/// RSN IE for WPA3-SAE with CCMP-128 group/pairwise, AKM 00-0F-AC:8 (kAkmSae),
/// PMF Required|Capable (MFPR|MFPC), and optional 16-byte PMKID list.
/// Writes 22 bytes without PMKID, or 40 bytes with PMKID. Returns 0 on error.
u32 MlmeBuildSaeRsnIe(const u8* pmkid_or_null, u8* out, u32 cap);

/// Parse a full RSN IE (`id = 48`, length byte, body) and return its RSN
/// Capabilities field in `*out_caps`. Walks the variable-length pairwise and
/// AKM suite lists with bounds checks. Returns false (and leaves `*out_caps`
/// 0) on a null/short/malformed IE or one that omits the capabilities field.
bool MlmeRsnIeCapabilities(const u8* ie, u32 ie_len, u16* out_caps);

void MlmeSelfTest();

} // namespace duetos::net::wireless
