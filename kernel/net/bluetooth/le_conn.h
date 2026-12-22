#pragma once

#include "util/types.h"

/*
 * DuetOS -- Bluetooth LE connection manager (central role) + the HCI LE
 * command builders and event parsers it needs (Core 5.4 Vol 4 Part E
 * sections 7.3.1, 7.8, 7.7.65).
 *
 * Scope:
 *   - Controller setup: HCI Set Event Mask (LE Meta, Encryption Change,
 *     Key Refresh, SSP events) and LE Set Event Mask.
 *   - LE scan: passive or active (Set Scan Parameters + Set Scan Enable),
 *     advertising report parsing (legacy LE Advertising Report, one or
 *     more reports per event), AD structure parsing (flags, local name,
 *     16-bit service UUIDs, appearance), bounded de-duplicated result
 *     table.
 *   - LE Create Connection / Create Connection Cancel, LE (Enhanced)
 *     Connection Complete, Connection Update Complete, Disconnect,
 *     Disconnection Complete, Encryption Change, Encryption Key Refresh
 *     Complete, LE Long Term Key Request (negative reply: we are central),
 *     LE Enable Encryption (used by SMP).
 *   - Connection handle table + listener callbacks: the small API the
 *     SMP / GATT / HID-over-GATT layers sit on.
 *
 * Every event parameter length is checked against the event code before
 * a byte is read; advertising data is walked with per-structure bounds.
 *
 * Threading: LeConnManager has no internal lock. All calls (commands and
 * HandleEvent) must come from the single Bluetooth host task that owns
 * the HCI event pump. Listener callbacks run synchronously on that task.
 */

namespace duetos::net::bluetooth
{

// OCFs (OGF 0x03 host controller, 0x01 link control, 0x08 LE).
inline constexpr u16 kOcfSetEventMask = 0x0001u;       // OGF 0x03
inline constexpr u16 kOcfLeSetEventMask = 0x0001u;     // OGF 0x08
inline constexpr u16 kOcfLeCreateConnection = 0x000Du; // OGF 0x08
inline constexpr u16 kOcfLeCreateConnectionCancel = 0x000Eu;
inline constexpr u16 kOcfLeConnectionUpdate = 0x0013u;
inline constexpr u16 kOcfLeEnableEncryption = 0x0019u;
inline constexpr u16 kOcfLeLtkRequestNegativeReply = 0x001Bu;

// Event codes beyond hci.h.
inline constexpr u8 kEvtEncryptionChange = 0x08u;
inline constexpr u8 kEvtEncryptionKeyRefreshComplete = 0x30u;
inline constexpr u8 kLeSubEvtLtkRequest = 0x05u;
inline constexpr u8 kLeSubEvtEnhancedConnectionComplete = 0x0Au;

// HCI status / disconnect reasons used here.
inline constexpr u8 kHciStatusUnknownConnectionId = 0x02u;
inline constexpr u8 kHciStatusCommandDisallowed = 0x0Cu;
inline constexpr u8 kHciReasonRemoteUserTerminated = 0x13u;
inline constexpr u8 kHciReasonAuthFailure = 0x05u;

// Advertising event types (legacy report).
inline constexpr u8 kLeAdvInd = 0x00u;
inline constexpr u8 kLeAdvDirectInd = 0x01u;
inline constexpr u8 kLeAdvScanInd = 0x02u;
inline constexpr u8 kLeAdvNonconnInd = 0x03u;
inline constexpr u8 kLeAdvScanRsp = 0x04u;

// AD types (Assigned Numbers / CSS Part A).
inline constexpr u8 kAdFlags = 0x01u;
inline constexpr u8 kAdUuid16Incomplete = 0x02u;
inline constexpr u8 kAdUuid16Complete = 0x03u;
inline constexpr u8 kAdNameShort = 0x08u;
inline constexpr u8 kAdNameComplete = 0x09u;
inline constexpr u8 kAdAppearance = 0x19u;

inline constexpr u32 kLeMaxScanResults = 16u;
inline constexpr u32 kLeMaxConnections = 4u;
inline constexpr u32 kLeMaxNameBytes = 29u;
inline constexpr u32 kLeMaxUuid16 = 4u;

/// HCI Set_Event_Mask value: default events (bits 0..44) plus Encryption
/// Key Refresh (47), IO Capability Request/Response, User Confirmation /
/// Passkey Request, Remote OOB, Simple Pairing Complete (48..53), Link
/// Supervision Timeout Changed (55), User Passkey Notification (58),
/// Remote Host Supported Features (60) and LE Meta (61).
inline constexpr u64 kHciEventMaskDuetOs = 0x00001FFFFFFFFFFFull | (1ull << 47) | (1ull << 48) | (1ull << 49) |
                                           (1ull << 50) | (1ull << 51) | (1ull << 52) | (1ull << 53) | (1ull << 55) |
                                           (1ull << 58) | (1ull << 60) | (1ull << 61);
/// LE Set_Event_Mask: Connection Complete, Advertising Report, Connection
/// Update Complete, Read Remote Features Complete, LTK Request, Enhanced
/// Connection Complete (bit 9).
inline constexpr u64 kLeEventMaskDuetOs = 0x1Full | (1ull << 9);

/// Are these link settings in range (Vol 4 Part E 7.8.12), and is the
/// supervision timeout longer than two events the peripheral may skip to?
bool LeConnParamsValid(u16 interval_min, u16 interval_max, u16 latency, u16 timeout);

struct LeAddress
{
    u8 type;    // 0 public, 1 random (2/3 identity forms in enhanced events)
    u8 addr[6]; // HCI order (LSB first)
};

struct LeAdvData
{
    bool has_flags;
    u8 flags;
    u8 name_len;
    bool name_complete;
    char name[kLeMaxNameBytes + 1];
    u8 uuid16_count;
    u16 uuid16[kLeMaxUuid16];
    bool has_appearance;
    u16 appearance;
};

/// Walk an AD payload (len <= 31). Unknown AD types are skipped; a
/// structure that overruns the buffer stops the walk and returns false
/// (fields parsed before it are kept).
bool LeParseAdvData(const u8* data, u32 len, LeAdvData* out);

/// True if the AD payload advertises 16-bit service `uuid`.
bool LeAdvHasUuid16(const LeAdvData& ad, u16 uuid);

struct LeAdvReport
{
    u8 event_type;
    LeAddress addr;
    i8 rssi;
    u8 data_len;
    const u8* data; // points into the event buffer
};

/// Iterate legacy LE Advertising Report entries in one LE Meta event
/// (subevent 0x02). `params` points at the subevent byte. Calls `cb` per
/// valid report; returns false on a malformed event (reports seen before
/// the malformed one have already been delivered).
bool LeForEachAdvReport(const u8* params, u32 len, void (*cb)(void* ctx, const LeAdvReport& r), void* ctx);

struct LeConnectionCompleteEvt
{
    u8 status;
    u16 handle;
    u8 role; // 0 central, 1 peripheral
    LeAddress peer;
    u16 interval;
    u16 latency;
    u16 supervision_timeout;
};

/// Parse LE Connection Complete (0x01) or Enhanced Connection Complete
/// (0x0A); `params` points at the subevent byte.
bool LeParseConnectionComplete(const u8* params, u32 len, LeConnectionCompleteEvt* out);

// ---- HCI command builders (return bytes written, 0 on bad args/space) ----

u32 HciBuildSetEventMask(u8* out, u32 cap, u64 mask);
u32 HciBuildLeSetEventMask(u8* out, u32 cap, u64 mask);
u32 HciBuildLeCreateConnection(u8* out, u32 cap, u16 scan_interval, u16 scan_window, const LeAddress& peer,
                               u8 own_addr_type, u16 interval_min, u16 interval_max, u16 latency, u16 timeout);
u32 HciBuildLeCreateConnectionCancel(u8* out, u32 cap);
u32 HciBuildLeConnectionUpdate(u8* out, u32 cap, u16 handle, u16 interval_min, u16 interval_max, u16 latency,
                               u16 timeout);
u32 HciBuildDisconnect(u8* out, u32 cap, u16 handle, u8 reason);
/// `ltk` / `rand` in HCI order (LSB first).
u32 HciBuildLeEnableEncryption(u8* out, u32 cap, u16 handle, const u8 rand[8], u16 ediv, const u8 ltk[16]);
u32 HciBuildLeLtkRequestNegativeReply(u8* out, u32 cap, u16 handle);

// ---- Manager ---------------------------------------------------------------

enum class LeManagerState : u8
{
    Idle = 0,
    Scanning,
    Connecting,
    Cancelling,
};

struct LeScanResult
{
    bool live;
    LeAddress addr;
    u8 event_type;
    bool connectable;
    i8 rssi;
    u32 seen;
    LeAdvData ad; // merged ADV + SCAN_RSP data
};

struct LeConnection
{
    bool live;
    u16 handle;
    u8 role;
    LeAddress peer;
    u16 interval;
    u16 latency;
    u16 supervision_timeout;
    bool encrypted;
    bool update_pending; // LE Connection Update sent, not completed
    // Disconnect was called. It stays true until the link is gone.
    bool closing;
    bool close_due; // the command did not go out or failed: again at close_at_ms
    u8 close_reason;
    u64 close_at_ms;
};

struct LeConnParams
{
    u16 scan_interval; // 0.625 ms units
    u16 scan_window;
    u16 interval_min; // 1.25 ms units
    u16 interval_max;
    u16 latency;
    u16 supervision_timeout; // 10 ms units
};

/// HID-friendly defaults: 60/30 ms scan, 7.5..15 ms connection interval,
/// no peripheral latency, 4 s supervision timeout.
LeConnParams LeDefaultConnParams();

struct LeConnListener
{
    void* ctx;
    void (*on_adv)(void* ctx, const LeScanResult& r);                      // may be null
    void (*on_connected)(void* ctx, const LeConnection& c);                // may be null
    void (*on_connect_failed)(void* ctx, u8 status);                       // may be null
    void (*on_disconnected)(void* ctx, u16 handle, u8 reason);             // may be null
    void (*on_encryption)(void* ctx, u16 handle, u8 status, bool enabled); // may be null
};

/// LE Create Connection runs in the controller until a link forms or the host
/// cancels it, so every attempt has a deadline. A user may still be reaching
/// for the device; an automatic attempt answers an advert just received.
inline constexpr u64 kLeUserConnectTimeoutMs = 20000u;
inline constexpr u64 kLeAutoConnectTimeoutMs = 5000u;
/// How long to wait for the LE Connection Complete that answers a cancel.
inline constexpr u64 kLeCancelTimeoutMs = 2000u;
/// How long StartScan refuses after the controller refused to scan.
inline constexpr u64 kLeScanRetryDelayMs = 2000u;
/// How long to wait before a disconnect that failed is sent again.
inline constexpr u64 kLeDisconnectRetryDelayMs = 2000u;

using LeCommandSink = bool (*)(void* ctx, const u8* cmd, u32 len);

class LeConnManager
{
  public:
    void Reset();
    void SetCommandSink(LeCommandSink sink, void* ctx);
    void SetListener(const LeConnListener& l) { listener_ = l; }

    /// Send Set Event Mask + LE Set Event Mask.
    bool ConfigureController();

    /// False if the commands cannot be queued, and for kLeScanRetryDelayMs
    /// after a start failed. A start that the controller refuses later, or
    /// never answers, returns the state from Scanning to Idle: call again.
    bool StartScan(bool active, u16 interval, u16 window, bool filter_duplicates);
    bool StopScan();
    /// Not Scanning, but the controller may be: a start whose answer was lost,
    /// or a stop that failed. False for kLeScanRetryDelayMs after the failure.
    bool ScanStopDue() const { return scan_enabled_ && now_ms_ >= scan_retry_at_ms_; }
    void ClearScanResults();

    /// Stops an active scan first (controllers may reject initiating
    /// while scanning), then issues LE Create Connection. The attempt is
    /// cancelled `timeout_ms` after the last Tick time; Tick first.
    bool Connect(const LeAddress& peer, const LeConnParams& p, u64 timeout_ms = kLeUserConnectTimeoutMs);
    bool CancelConnect();
    /// Enforce the connection-attempt deadline. `now_ms` is a monotonic
    /// clock. Call it periodically and before Connect.
    void Tick(u64 now_ms);
    /// End a link. False only if there is no such link: a command that finds
    /// the queue full, is refused or gets no answer is sent again by Tick.
    bool Disconnect(u16 handle, u8 reason);
    /// Change a link's settings. False if they are invalid, or while an
    /// earlier update of this link is unfinished: the peer triggers these,
    /// and must not fill the command queue.
    bool UpdateConnection(u16 handle, u16 interval_min, u16 interval_max, u16 latency, u16 timeout);
    bool StartEncryption(u16 handle, const u8 ltk[16], u16 ediv, const u8 rand[8]);

    /// Feed one full HCI event packet (header + params). Returns true if
    /// the event was one this manager consumes.
    bool HandleEvent(const u8* evt, u32 len);

    LeManagerState State() const { return state_; }
    const LeConnection* Find(u16 handle) const;
    const LeConnection* FindByPeer(const LeAddress& peer) const;
    u32 ConnectionCount() const;
    const LeConnection* ConnectionAt(u32 index) const;
    u32 ScanResultCount() const;
    const LeScanResult* ScanResultAt(u32 index) const;
    const LeScanResult* FindScanResult(const LeAddress& a) const;
    u64 MalformedEvents() const { return malformed_; }

  private:
    bool Send(const u8* cmd, u32 len);
    void OnAdvReport(const LeAdvReport& r);
    static void AdvTrampoline(void* ctx, const LeAdvReport& r);
    bool HandleLeMeta(const u8* params, u32 len);
    void ConnectionComplete(const LeConnectionCompleteEvt& e);
    void AttemptFailed(u8 status);
    bool SendScanCommand(const u8* cmd, u32 len);
    void ScanCommandDone(u16 opcode, u8 status);
    void SendDisconnect(LeConnection& c);
    void DisconnectFailed();
    LeConnection* FindMut(u16 handle);

    LeCommandSink sink_ = nullptr;
    void* sink_ctx_ = nullptr;
    LeConnListener listener_{};
    LeManagerState state_ = LeManagerState::Idle;
    bool scan_enabled_ = false; // the controller scans, or may do so
    bool scan_params_ok_ = false;
    u32 scan_cmds_pending_ = 0u; // scan commands without a result yet
    u64 scan_retry_at_ms_ = 0u;
    LeAddress pending_peer_{};
    u64 now_ms_ = 0u;
    u64 attempt_since_ms_ = 0u; // start of the attempt, then of its cancel
    u64 attempt_timeout_ms_ = 0u;
    u64 malformed_ = 0u;
    u32 scan_seq_ = 0u;
    LeScanResult results_[kLeMaxScanResults] = {};
    LeConnection conns_[kLeMaxConnections] = {};
    LeConnection refused_{}; // a link that found conns_ full; only ever closing
};

} // namespace duetos::net::bluetooth
