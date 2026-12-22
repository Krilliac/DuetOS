#pragma once

#include "net/wireless/beacon.h"
#include "net/wireless/fourway.h"
#include "net/wireless/wpa3_sae.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — cfg80211-equivalent surface (WirelessDevice + ops vtable).
 *
 * Layered between the 802.11 MLME and the per-vendor driver. The
 * driver registers a `WirelessDeviceOps` vtable; MLME calls those
 * ops to issue scan / auth / assoc / TX-mgmt / key-install
 * primitives. The driver is responsible for translating each
 * call into the per-vendor command queue + ring writes.
 *
 * This is the seam at which "what does the user want?" (handled
 * by MLME + UI) meets "what does the silicon need?" (handled by
 * each driver). Linux's `cfg80211` plays this role; this file is
 * the freestanding equivalent for DuetOS.
 *
 * Threading: ops are invoked from an MLME worker thread; drivers
 * MUST be safe to call from process context. Receive callbacks
 * (`OnBeaconRx`, `OnEapolRx`) may be invoked from interrupt
 * bottom halves.
 */

namespace duetos::net::wireless
{

inline constexpr u32 kWdevMaxScanResults = 32;
inline constexpr u32 kWdevMaxChannels = 38; // 11 (2.4 GHz) + 25 (5 GHz subset)
inline constexpr u32 kWdevMaxCipherSuites = 8;
inline constexpr u32 kWdevMaxAkmSuites = 8;
// Outstanding SA Query transaction identifiers remembered per SA Query
// procedure (one per SA Query Request sent; any of them may be answered).
inline constexpr u32 kWdevSaQueryMaxTransIds = 8;

enum class WirelessIfType : u8
{
    Station = 0,
    Adhoc = 1,   // not implemented in v0
    Monitor = 2, // not implemented in v0
    Ap = 3,      // not implemented in v0
};

enum class WirelessOpState : u8
{
    Down = 0, // device exists but isn't usable (no firmware)
    Idle = 1, // up, not associated
    Scanning = 2,
    Authenticating = 3,
    Associating = 4,
    Handshaking = 5, // 4-way handshake in progress
    Connected = 6,
    Disconnecting = 7,
    Failed = 8,
};

const char* WirelessOpStateName(WirelessOpState s);

struct WirelessChannel
{
    u8 number;    // 1..14 on 2.4 GHz; 36..165 on 5 GHz
    u16 freq_mhz; // center frequency
    u8 max_power_dbm;
    bool radar;
    bool no_ir; // no initiate-radiation (passive scan only)
};

struct WirelessRegInfo
{
    char alpha2[3]; // ISO-3166-1 country code (e.g. "US"), nul-terminated
    u32 channel_count;
    WirelessChannel channels[kWdevMaxChannels];
};

struct WirelessScanRequest
{
    u32 channel_count; // 0 = scan all in-region channels
    u8 channels[kWdevMaxChannels];
    bool active;                         // true = probe-request scan; false = passive
    u32 dwell_ms_per_channel;            // typical 100 ms active, 250 ms passive
    char ssid_filter[kSsidMaxBytes + 1]; // empty = wildcard
    u32 scan_id;                         // set by MlmeScanAndWait; the driver reports completion with it
};

struct WirelessAuthRequest
{
    u8 bssid[6];
    u8 channel;
    u32 auth_type; // 0 = open, 1 = shared (legacy WEP), 3 = SAE
    u32 timeout_ms;
};

struct WirelessAssocRequest
{
    u8 bssid[6];
    char ssid[kSsidMaxBytes + 1];
    u8 ssid_len;
    u8 channel;
    u8 rsn_ie[256]; // local supplicant's RSN IE
    u32 rsn_ie_len;
    u32 timeout_ms;
};

struct WirelessKeyInstallRequest
{
    u8 mac[6]; // peer MAC for pairwise; broadcast for group
    u8 key[32];
    u32 key_len;     // 16 (CCMP-128) or 32 (CCMP-256/GCMP-256)
    u8 key_index;    // 0 = pairwise; 1..3 = group keys
    u32 cipher;      // packed (oui|type) — see ieee80211.h kCipher*
    bool tx_capable; // true for pairwise, group-tx-key, or
                     // TX-active group key
    u8 rsc[8];       // initial sequence counter (RX side)
};

struct WirelessFrameRx
{
    const u8* frame;
    u32 frame_len;
    i32 rssi_dbm;
    u8 channel;
    // Set ONLY by the driver / crypto path that actually validated this
    // frame's protection: CCMP/GCMP decrypt + MIC OK for an individually
    // addressed robust management frame, or BIP MME (MIC + IPN replay) OK for
    // a group-addressed one. The FC.Protected bit alone is attacker-controlled
    // and proves nothing; the MLME drops any robust management frame
    // (Deauth / Disassoc / Action, incl. SA Query) that carries FC.Protected
    // without this flag. Default false: a driver that cannot report its
    // hardware decrypt status gets fail-closed behaviour.
    bool protection_verified;
};

struct WirelessDevice; // forward decl

struct WirelessDeviceOps
{
    /// Driver-specific context; passed back to every op.
    void* drv_ctx;

    /// Bring radio up (transition Down → Idle). Driver must
    /// have firmware loaded + rings live before returning Ok.
    ::duetos::core::Result<void> (*Up)(WirelessDevice* wdev);

    /// Bring radio down. Tear down rings, halt firmware. Idempotent.
    ::duetos::core::Result<void> (*Down)(WirelessDevice* wdev);

    /// Issue a scan. Results are delivered asynchronously via
    /// `WirelessDeliverBeacon` calls back into the wdev surface; once the
    /// last channel is done the driver calls `WirelessDeliverScanComplete`
    /// with `req.scan_id` (from inside this op if it works synchronously).
    /// `req` is only valid during the call. A caller that ran into its timeout
    /// may ask for the next scan while this one is still running.
    ::duetos::core::Result<void> (*Scan)(WirelessDevice* wdev, const WirelessScanRequest& req);

    /// Send an Authenticate frame. The driver returns Ok if the
    /// frame was queued; success/failure of the auth itself
    /// arrives via OnAuthRx.
    ::duetos::core::Result<void> (*Authenticate)(WirelessDevice* wdev, const WirelessAuthRequest& req);

    /// Send an Associate Request frame. Same async pattern.
    ::duetos::core::Result<void> (*Associate)(WirelessDevice* wdev, const WirelessAssocRequest& req);

    /// Disassociate / deauth. Tear down current association.
    ::duetos::core::Result<void> (*Disconnect)(WirelessDevice* wdev, u16 reason_code);

    /// Install a unicast (pairwise) or broadcast (group) key for
    /// CCMP / GCMP / TKIP. After this returns Ok the chip will
    /// encrypt outgoing data with TK and decrypt RX with the GTK.
    ::duetos::core::Result<void> (*InstallKey)(WirelessDevice* wdev, const WirelessKeyInstallRequest& req);

    /// Transmit a raw 802.11 management frame (auth / assoc req).
    /// Driver returns Ok when queued.
    ::duetos::core::Result<void> (*SendMgmtFrame)(WirelessDevice* wdev, const u8* frame, u32 frame_len, u8 channel);

    /// Transmit an EAPOL frame on the data path (used for M2 / M4
    /// of the 4-way handshake). The kernel passes the EAPOL bytes
    /// only — the driver wraps them in an 802.3 / 802.11 data
    /// frame as appropriate for the chip.
    ::duetos::core::Result<void> (*SendEapolFrame)(WirelessDevice* wdev, const u8* eapol_frame, u32 frame_len);

    /// Transmit a post-association data frame. The kernel passes a
    /// complete 802.3 (Ethernet II) frame; the driver converts it
    /// to an 802.11 data frame, GCMP-encrypts the MSDU under the
    /// negotiated TK, and queues it. Only valid in Connected
    /// state. May be null on a control-only (no data plane) driver.
    ::duetos::core::Result<void> (*SendDataFrame)(WirelessDevice* wdev, const u8* eth_frame, u32 frame_len);

    /// IEEE 802.11w capability: true only for a driver whose management RX
    /// path sets `WirelessFrameRx::protection_verified` from real evidence --
    /// the hardware RX descriptor's decrypt-done + MIC/ICV-OK status, or a
    /// software CCMP/GCMP/BIP check -- for every robust management frame it
    /// delivers with FC.Protected. A driver that cannot report this never
    /// negotiates MFP: its RSN IE does not advertise MFPC, `pmf_active`
    /// stays false, and WPA3-SAE (which mandates PMF) is refused, so a
    /// genuine protected SA Query Response can never be dropped on a PMF
    /// link the device could not verify. Default false (fail closed).
    bool verifies_mgmt_protection;
};

struct WirelessDevice
{
    char name[16];
    u8 mac[6];
    WirelessIfType if_type;
    WirelessOpState op_state;
    WirelessRegInfo reg;

    // Cipher / AKM capability advertised by the chip+firmware.
    u32 supported_ciphers[kWdevMaxCipherSuites];
    u32 supported_cipher_count;
    u32 supported_akms[kWdevMaxAkmSuites];
    u32 supported_akm_count;

    // Current connection state (only valid in Connected state, or pending during auth/assoc).
    u8 connected_bssid[6];
    char connected_ssid[kSsidMaxBytes + 1];
    u8 connected_ssid_len;
    WirelessSecurity connected_security;
    u8 connected_channel;
    EapolAkmSuite active_akm;
    u8 active_rsn_ie[64];
    u32 active_rsn_ie_len;
    // The target BSS's RSN element / RSNXE exactly as its Beacon / Probe
    // Response advertised them when MlmeConnect chose it (empty when absent).
    // Bound into `fw` after FourWayInit so a message 3 that does not repeat
    // them aborts the handshake. Cleared by `WirelessWipeSecurityState`.
    u8 bss_rsn_ie[kRsnIeCaptureMaxBytes];
    u32 bss_rsn_ie_len;
    u8 bss_rsnxe[kRsnxeCaptureMaxBytes];
    u32 bss_rsnxe_len;

    // Most recent scan results (overwritten on each Scan). Beacons arrive in
    // interrupt bottom halves, so all of these are written under the
    // scan-table lock in wdev.cpp; read an entry with WirelessScanResultAt.
    BeaconParsed scan_results[kWdevMaxScanResults];
    u32 scan_result_count;
    u64 scan_started_tick;
    u64 scan_completed_tick;
    u32 scan_id;                              // number of the last scan; 0 = none yet
    bool scan_complete;                       // the driver said that scan is over
    char scan_wanted_ssid[kSsidMaxBytes + 1]; // ssid_filter of the last scan; empty = none

    // WPA3-SAE handshake context (valid while sae_active is true; wiped on
    // disconnect or auth failure via SaeWipe / WirelessWipeSecurityState).
    SaeContext sae;
    bool sae_active;
    u8 sae_pmkid[kSaePmkidBytes];
    bool sae_pmkid_valid;

    // 4-way handshake context (only meaningful during
    // Handshaking / Connected).
    FourWayContext fw;

    // IEEE 802.11w Protected Management Frames. `peer_mfpc` records whether
    // the target BSS advertised MFPC in its RSN IE at connect time;
    // `pmf_active` is set once the pairwise key is installed on an
    // association where both our RSN IE and the peer's advertise MFPC. While
    // `pmf_active`, unprotected Deauthentication / Disassociation frames are
    // dropped and counted in `unprotected_mgmt_drops`. Both flags are cleared
    // by `WirelessWipeSecurityState`; the drop counter is diagnostic and
    // survives key wipes.
    bool peer_mfpc;
    bool pmf_active;
    u32 unprotected_mgmt_drops;
    // Robust management frames that claimed FC.Protected but were not
    // validated by the driver/crypto path (WirelessFrameRx::protection_verified
    // false): forged or undecryptable. Dropped and counted here; diagnostic,
    // survives key wipes.
    u32 unverified_protected_mgmt_drops;

    // MLME timers, serviced by `MlmeServiceTimers` (kernel: a 10 ms Low-level
    // cyclic). Deadlines are `MlmeNowMs()` milliseconds and only meaningful
    // while the matching `*_armed` / `*_active` / `*_pending` flag is set.
    // Every flag and deadline is cleared by `WirelessWipeSecurityState`; the
    // `*_started` / `*_timeouts` / `*_retransmits` counters are diagnostic and
    // survive wipes.
    //
    // SA Query (IEEE 802.11-2020 11.13): started by an unprotected
    // Deauth/Disassoc with reason 6/7 while PMF is active. Each SA Query
    // Request carries a fresh random transaction identifier; a protected SA
    // Query Response echoing any of them ends the procedure with the
    // association kept. No response within dot11AssociationSAQueryMaximumTimeout
    // tears the association down.
    bool sa_query_active;
    u64 sa_query_start_ms;
    u64 sa_query_retry_ms;
    u16 sa_query_trans_ids[kWdevSaQueryMaxTransIds];
    u32 sa_query_trans_count;
    u32 sa_query_started;
    u32 sa_query_confirmed;
    u32 sa_query_timeouts;

    // SAE retransmission timer t0 (IEEE 802.11-2020 12.4.8.6): armed after
    // each Commit/Confirm we send while Authenticating; on expiry the last
    // message is retransmitted and `sae_sync` incremented until it exceeds
    // dot11RSNASAESync, which fails the attempt.
    bool sae_t0_armed;
    u64 sae_t0_deadline_ms;
    u32 sae_sync;
    u32 sae_retransmits;

    // Association comeback (status 30 + Timeout Interval type 3): the
    // Association Request is re-sent once the comeback time elapses.
    bool assoc_comeback_pending;
    u64 assoc_comeback_deadline_ms;
    u32 assoc_comeback_count;

    // Per-driver vtable.
    WirelessDeviceOps ops;

    // Identifier used by MLME / UI for human-readable logs.
    u32 wdev_id;
};

inline constexpr u32 kWdevMaxDevices = 8;

::duetos::core::Result<u32> WirelessDeviceRegister(const WirelessDevice& proto);
WirelessDevice* WirelessDeviceById(u32 id);
u32 WirelessDeviceCount();
WirelessDevice* WirelessDeviceAt(u32 index);

/// Driver delivers a received beacon / probe response. wdev
/// stores it in the scan-results table (one entry per BSSID and
/// name). A beacon that hides its name joins the entry of its BSSID;
/// if there is none it gets one, which the first named beacon of that
/// BSSID replaces. A full table gives up its weakest entry (the oldest of equally weak
/// ones) for a stronger one; entries with the SSID the scan asked
/// for outrank all others. Caller must hold the frame alive only
/// for the duration of this call — beacon parsed fields are copied
/// into the table. Takes the scan-table spinlock; IRQ-safe.
::duetos::core::Result<void> WirelessDeliverBeacon(WirelessDevice* wdev, const WirelessFrameRx& f);

/// Driver reports that the scan with this `WirelessScanRequest::scan_id` has
/// covered all its channels. This, or the caller's timeout, ends
/// `MlmeScanAndWait`; a beacon does not. The end of any but the last scan is
/// ignored. Takes the scan-table spinlock; IRQ-safe.
void WirelessDeliverScanComplete(WirelessDevice* wdev, u32 scan_id);

/// MLME side of a scan: empty the table and remember which SSID is wanted
/// (before `ops.Scan`), then ask whether the driver reported completion.
/// Returns the number of the new scan, never 0.
u32 WirelessScanBegin(WirelessDevice* wdev, const WirelessScanRequest& req);
bool WirelessScanFinished(const WirelessDevice& wdev);

/// Copy scan entry `index` into `*out`; false past the end of the table.
/// Entries may be replaced between two calls while beacons keep arriving.
bool WirelessScanResultAt(const WirelessDevice& wdev, u32 index, BeaconParsed* out);

/// Driver delivers a received management frame (auth / assoc
/// resp / deauth) to the MLME. Returns immediately; MLME
/// handles dispatch on its worker thread.
::duetos::core::Result<void> WirelessDeliverMgmt(WirelessDevice* wdev, const WirelessFrameRx& f);

/// Driver delivers a received EAPOL frame for the 4-way
/// handshake. Drives `wdev->fw` through `FourWayProcessIncoming`
/// and, on M3, calls `ops.InstallKey` for both PTK and GTK.
::duetos::core::Result<void> WirelessDeliverEapol(WirelessDevice* wdev, const WirelessFrameRx& f);

/// MLME-level state transitions. Logs and drops a null-wdev arg
/// rather than returning an error code — every real caller has
/// already null-checked the device, so propagating the error would
/// only force boilerplate `[[nodiscard]]` handling at every call
/// site. A null arg here would still surface in the boot log as
/// a `[W] net/wireless/wdev : SetState: null wdev` line.
void WirelessSetState(WirelessDevice* wdev, WirelessOpState s);

/// Scrub all sensitive WPA3-SAE and 4-way handshake key material on `wdev`
/// (SAE scalars/KCK/PMK/PMKID, 4-way PMK/PTK/GTK, active AKM/RSN IE) and clear
/// the negotiated-PMF state (`peer_mfpc`, `pmf_active`).
/// When `preserve_failure_diag` is true and `wdev->fw.state == FourWayState::Failed`,
/// retains only the non-secret failure state and `mic_failures` counter.
void WirelessWipeSecurityState(WirelessDevice* wdev, bool preserve_failure_diag = false);

/// MLME serialisation for every `WirelessDevice`: frame delivery
/// (`WirelessDeliverMgmt` / `WirelessDeliverEapol`), `MlmeConnect`,
/// `MlmeDisconnect` and the MLME timer service all run under this lock.
/// Recursive for the owning task, because a driver's `SendMgmtFrame` may
/// deliver the peer's reply synchronously (the mock AP does). Process context
/// only: it is a sleeping mutex, never take it from an IRQ or bottom half.
/// No-op in host tests (single-threaded).
void WirelessMlmeLock();
void WirelessMlmeUnlock();
/// Non-blocking acquire (recursive for the owner). True iff now held.
bool WirelessMlmeTryLock();

/// RAII wrapper around `WirelessMlmeLock` / `WirelessMlmeUnlock`.
class WirelessMlmeLockGuard
{
  public:
    WirelessMlmeLockGuard() { WirelessMlmeLock(); }
    ~WirelessMlmeLockGuard() { WirelessMlmeUnlock(); }
    WirelessMlmeLockGuard(const WirelessMlmeLockGuard&) = delete;
    WirelessMlmeLockGuard& operator=(const WirelessMlmeLockGuard&) = delete;
};

void WdevSelfTest();

} // namespace duetos::net::wireless
