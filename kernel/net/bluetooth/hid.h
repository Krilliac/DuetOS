#pragma once

#include "net/bluetooth/hid_report_desc.h"
#include "net/bluetooth/l2cap.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — Bluetooth HID keyboard input path, v0.
 *
 * The layer the hci.h / diag.h headers deferred ("ACL/SCO data
 * path … L2CAP / RFCOMM / GATT upper-stack"), scoped tightly to the
 * one workload the task needs: a Bluetooth keyboard's keystrokes
 * reaching the shell exactly like a USB or PS/2 keyboard's do.
 *
 * Wire path a keystroke travels:
 *
 *   HCI ACL packet  (transport driver IRQ → BtHidDeliverAcl)
 *     └─ per-connection fragment reassembly (PB flag)
 *        └─ L2CAP B-frame  {len, CID, payload}
 *           ├─ CID 0x0004  → ATT  (BLE HID-over-GATT / HOGP)
 *           │     Handle Value Notification → HID Input Report
 *           └─ dynamic CID → HIDP (classic Bluetooth HID profile)
 *                 DATA/Input transaction → HID Input Report
 *        └─ 8-byte boot-protocol keyboard report
 *           └─ drivers::input::HidKeyboardDiffAndInject
 *              (the SAME decoder + inject queue USB HID uses —
 *               one source of truth, CLAUDE.md rule 6)
 *
 * Subsystem isolation: this is kernel-owned. A future btusb/btuart
 * transport driver is the only producer; it calls BtHidDeliverAcl
 * from its event/ACL IRQ path. No Win32/Linux ABI reaches it. The
 * keyboard report is handed to the kernel input layer through the
 * same cap-free in-kernel API the xHCI HID poll task uses.
 *
 * v0 scope:
 *   - ACL fragment reassembly + L2CAP B-frame decode.
 *   - BLE HOGP: ATT Handle Value Notification / Indication carrying
 *     an 8-byte boot keyboard report (optionally Report-ID-prefixed).
 *     An Indication is answered with an ATT Handle Value Confirmation
 *     pushed back through the transport's ACL egress sink.
 *   - Classic HID: HIDP DATA/Input frame carrying the same report.
 *   - Bounded connection table; register/unregister keyed on the
 *     12-bit ACL connection handle.
 *
 * Report-protocol devices: once a report descriptor is attached
 * (BtHidAttachReportMap -- from the HOGP Report Map read by
 * GattClientSession, or the SDP HIDDescriptorList for classic HID),
 * Input reports are decoded through the generic parser in
 * hid_report_desc.h: keyboards (incl. NKRO bitmaps) feed the same
 * boot-report diff path, mice go to the pointer sink and gamepads /
 * joysticks to the gamepad sink. Reports on handles / IDs the map does
 * not declare fall back to the 8-byte boot fast path (LE) or are
 * dropped (classic with a map attached).
 *
 * Discovery and security live in sibling modules: gatt.h (HOGP
 * discovery + Report Map), sdp.h (classic HID descriptor), le_conn.h
 * (LE links) and smp.h (LE Secure Connections pairing / bonding). This
 * layer decodes the report stream of a link those modules set up.
 *
 * Threading: BtHidDeliverAcl / register / unregister take the
 * connection-table spinlock and are safe from a transport driver's
 * IRQ context. The parse helpers are pure.
 *
 * Reference: Bluetooth Core 5.4 Vol 3 Part A (L2CAP), Vol 3 Part F
 * (ATT), HID-over-GATT Profile 1.0, HID Profile 1.1 (HIDP).
 */

namespace duetos::net::bluetooth
{

inline constexpr u32 kBtHidMaxConnections = 4;
inline constexpr u32 kBtHidReasmMax = 64; // boot reports never fragment; bound is generous.

// Fixed L2CAP channel ID `kL2capCidAtt` (0x0004) is defined in l2cap.h.

// ATT opcodes carrying a server-pushed value (Vol 3 Part F §3.4.7).
inline constexpr u8 kAttHandleValueNotification = 0x1B;
inline constexpr u8 kAttHandleValueIndication = 0x1D;

// ATT Handle Value Confirmation (Vol 3 Part F §3.4.7.3): the client
// MUST answer every Handle Value Indication with this 1-byte PDU or
// the server stalls and stops sending further indications.
inline constexpr u8 kAttHandleValueConfirmation = 0x1E;

// HIDP header for a classic-HID DATA transaction carrying an Input
// report: transaction type DATA (0xA0) | report type Input (0x01).
inline constexpr u8 kHidpHdrDataInput = 0xA1;

// Classic HIDP Transaction Types (HID Profile 1.1.1 §7.4, upper nibble)
inline constexpr u8 kHidpTransTypeMask = 0xF0u;
inline constexpr u8 kHidpParamMask = 0x0Fu;

inline constexpr u8 kHidpTransHandshake = 0x00u;
inline constexpr u8 kHidpTransHidControl = 0x10u;
inline constexpr u8 kHidpTransGetReport = 0x40u;
inline constexpr u8 kHidpTransSetReport = 0x50u;
inline constexpr u8 kHidpTransGetProtocol = 0x60u;
inline constexpr u8 kHidpTransSetProtocol = 0x70u;
inline constexpr u8 kHidpTransData = 0xA0u;

// HANDSHAKE result codes (§7.4.1)
inline constexpr u8 kHidpHandshakeSuccessful = 0x00u;
inline constexpr u8 kHidpHandshakeNotReady = 0x01u;
inline constexpr u8 kHidpHandshakeErrInvalidReportId = 0x02u;
inline constexpr u8 kHidpHandshakeErrUnsupportedRequest = 0x03u;
inline constexpr u8 kHidpHandshakeErrInvalidParameter = 0x04u;
inline constexpr u8 kHidpHandshakeErrUnknown = 0x0Eu;
inline constexpr u8 kHidpHandshakeErrFatal = 0x0Fu;

// HID_CONTROL operations (§7.4.2)
inline constexpr u8 kHidpCtrlNop = 0x00u;
inline constexpr u8 kHidpCtrlHardReset = 0x01u;
inline constexpr u8 kHidpCtrlSoftReset = 0x02u;
inline constexpr u8 kHidpCtrlSuspend = 0x03u;
inline constexpr u8 kHidpCtrlExitSuspend = 0x04u;
inline constexpr u8 kHidpCtrlVirtualCableUnplug = 0x05u;

// Report Types (§7.4.3, §7.4.4, §7.4.7)
inline constexpr u8 kHidpReportTypeOther = 0x00u;
inline constexpr u8 kHidpReportTypeInput = 0x01u;
inline constexpr u8 kHidpReportTypeOutput = 0x02u;
inline constexpr u8 kHidpReportTypeFeature = 0x03u;
inline constexpr u8 kHidpGetReportSizeFlag = 0x08u;

enum class BtHidProtocolMode : u8
{
    Boot = 0x00u,
    Report = 0x01u,
};

// Extended HID report decoder constants
inline constexpr u32 kBtHidNkroBitmapBytes = 32u; // 256 usage bits (0x00..0xFF)
inline constexpr u32 kBtHidNkroMaxEdges = 64u;
inline constexpr u32 kBtHidMaxControlPayload = 64u;

inline constexpr u8 kBtHidMouseBtnLeft = 0x01u;
inline constexpr u8 kBtHidMouseBtnRight = 0x02u;
inline constexpr u8 kBtHidMouseBtnMiddle = 0x04u;
inline constexpr u8 kBtHidMouseBtnBack = 0x08u;
inline constexpr u8 kBtHidMouseBtnForward = 0x10u;
inline constexpr u8 kBtHidMouseBtnMask = 0x1Fu;

inline constexpr u8 kBtHidHatCentered = 0x08u;
inline constexpr u8 kBtHidDpadUp = 0x01u;
inline constexpr u8 kBtHidDpadDown = 0x02u;
inline constexpr u8 kBtHidDpadLeft = 0x04u;
inline constexpr u8 kBtHidDpadRight = 0x08u;

// ACL Packet-Boundary flag values (Vol 4 Part E §5.4.2). Only the
// continuation case needs distinguishing; everything else starts a
// fresh L2CAP PDU.
inline constexpr u8 kAclPbContinuation = 0x01;

enum class BtHidKind : u8
{
    None = 0,
    LeHogp,  // BLE: ATT Handle Value Notification on CID 0x0004
    Classic, // BR/EDR: HIDP DATA/Input on the interrupt-channel CID
};

// Decoded HCI ACL header (Vol 4 Part E §5.4.2).
struct BtHidAclHeader
{
    u16 handle; // 12-bit connection handle
    u8 pb;      // packet-boundary flag (bits 12..13)
    u8 bc;      // broadcast flag (bits 14..15)
    u16 data_len;
};

/// Initialise / reset the connection table. Idempotent; safe at
/// boot. Mirrors BluetoothDiagInit.
void BtHidInit();

/// Reset all live HID connections, clear all link input authorizations,
/// optionally clear the ACL egress sink, and advance the adapter generation
/// so no authorization from a detached adapter can survive across a reattach
/// with reused ACL handles (db:s17:00). Held keys are released. Preserves the require-authorized
/// policy gate. Idempotent.
void BtHidResetAll(bool clear_acl_sink = true);

/// Current adapter generation counter (bumped by every BtHidResetAll).
u64 BtHidAdapterGeneration();

/// Register a BLE HOGP keyboard once its connection is up. The
/// connection-setup step supplies the HID Report characteristic
/// value handle so notifications can be matched. Pass 0 to accept
/// any 8/9-byte ATT notification on the link (relaxed; GattClientSession
/// passes the discovered handle). Returns AlreadyExists if the ACL handle is
/// already registered, OutOfMemory if the table is full.
::duetos::core::Result<void> BtHidRegisterLeKeyboard(u16 acl_handle, u16 att_report_handle);

/// Register a classic-Bluetooth HID keyboard once its HIDP
/// interrupt L2CAP channel is up. `interrupt_cid` is the local
/// dynamic CID HIDP Input reports arrive on.
::duetos::core::Result<void> BtHidRegisterClassicKeyboard(u16 acl_handle, u16 interrupt_cid);

/// Drop a connection (call on HCI Disconnection_Complete). Also drops
/// the link's input authorization, and releases every key it still held,
/// authorized or not. Idempotent.
void BtHidUnregister(u16 acl_handle);

/// Input authorization gate. While `require` is true, a link's input
/// reports (keyboard, pointer, gamepad, on every delivery path) reach
/// the input subsystem only after BtHidSetLinkAuthorized(handle, true);
/// anything else is decoded no further and counted in
/// BtHidUnauthorizedDrops (ATT indications are still confirmed). The
/// production host (bt_host) enables it before any link exists and
/// authorizes a link only when its bond is MITM-authenticated or the
/// user approved the pairing. Off by default for the protocol self-tests.
void BtHidSetRequireAuthorizedInput(bool require);
/// Authorize / revoke one ACL handle; revoking releases the keys it holds.
/// Independent of registration (the
/// host decides trust at pairing time, GATT registers the report later).
/// Returns false only if the authorization table is full.
bool BtHidSetLinkAuthorized(u16 acl_handle, bool authorized);
bool BtHidLinkAuthorized(u16 acl_handle);
u64 BtHidUnauthorizedDrops();

/// Single ingress for the transport driver's ACL IRQ path: hand it
/// one raw HCI ACL data packet (header + L2CAP fragment). Performs
/// reassembly, routing, report normalisation, and — on a complete
/// boot keyboard report — feeds press/release KeyEvents into the
/// kernel input queue. Unknown handles / non-keyboard CIDs are
/// silently ignored.
void BtHidDeliverAcl(const u8* acl_pkt, u32 len);

/// ACL egress sink: the transport driver's bulk-OUT submit. The HID
/// layer uses it to push host→controller ACL packets (today: the ATT
/// Handle Value Confirmation owed for every received Indication). The
/// symmetric counterpart of the `BtHidDeliverAcl` ingress seam — the
/// same future btusb/btuart transport is the sole producer/consumer.
/// `sink` may be one fully-formed HCI ACL packet's worth of bytes;
/// pass nullptr to detach (self-test teardown).
using BtHidAclSink = void (*)(const u8* acl_pkt, u32 len);
void BtHidSetAclSink(BtHidAclSink sink);

/// L2CAP / GATT upper-stack ingress: deliver an already-unframed ATT SDU
/// (CID 0x0004) for a registered LE HOGP keyboard on `acl_handle`. Decodes
/// boot reports and (when `emit_confirm` is true) pushes ATT Handle Value
/// Confirmation on Indication (0x1D). Callers that already sent the ATT
/// confirmation (e.g., `GattClientSession`) pass `emit_confirm = false`.
/// Returns true if a boot keyboard report was decoded and emitted.
bool BtHidDeliverAttSdu(u16 acl_handle, const u8* sdu, u32 sdu_len, bool emit_confirm = true);

/// L2CAP dynamic PSM ingress: deliver an already-unframed Classic HIDP SDU
/// arriving on `cid` (e.g. PSM 0x0013 Interrupt or PSM 0x0011 Control).
/// Returns true if a boot keyboard report was decoded and emitted.
bool BtHidDeliverHidpSdu(u16 acl_handle, u16 cid, const u8* sdu, u32 sdu_len);

/// L2CAP dynamic PSM SDU callback trampoline forwarding into `BtHidDeliverHidpSdu`.
void BtHidL2capPsmDispatch(void* ctx, u16 acl_handle, u16 local_cid, u16 psm, const u8* sdu, u32 sdu_len);

/// Register Classic HID PSM handlers (0x0011 Control, 0x0013 Interrupt) on
/// an `L2capMux` so dynamic L2CAP channels route straight into `BtHidDeliverHidpSdu`.
inline void BtHidAttachToL2capMux(L2capMux& mux)
{
    (void)mux.RegisterPsmHandler(kL2capPsmHidInterrupt, BtHidL2capPsmDispatch, nullptr);
    (void)mux.RegisterPsmHandler(kL2capPsmHidControl, BtHidL2capPsmDispatch, nullptr);
}

/// Update the optional HOGP Battery Service level (0..100%) for `acl_handle`.
/// Returns false if `level_pct > 100` or `acl_handle` is not registered.
bool BtHidUpdateBatteryLevel(u16 acl_handle, u8 level_pct);

/// Read the last reported HOGP Battery Level (0..100%) for `acl_handle`.
/// Returns false if not registered or no battery reading has been recorded yet.
bool BtHidGetBatteryLevel(u16 acl_handle, u8* out_level_pct);

// ---- Report-protocol (report descriptor) decoding ----

inline constexpr u32 kBtHidMaxReportHandles = 8u;

/// Parse `desc[0..len)` (HID report descriptor / HOGP Report Map) and
/// attach it to the registered connection `acl_handle`. Replaces any
/// earlier map and clears the handle table. Returns false if the handle
/// is not registered or the descriptor is rejected by the parser (the
/// connection then keeps using the boot fast path only). The parse runs
/// under the connection-table lock; it is bounded by
/// kHidMaxDescriptorBytes.
bool BtHidAttachReportMap(u16 acl_handle, const u8* desc, u32 len);

/// LE HOGP: route notifications on ATT value handle `att_handle` as Input
/// report `report_id` (from the Report Reference descriptor). Returns
/// false if unregistered, no map attached, or the table is full.
bool BtHidMapReportHandle(u16 acl_handle, u16 att_handle, u8 report_id);

/// True if a parsed report map is attached to `acl_handle`.
bool BtHidHasReportMap(u16 acl_handle);

/// Copy the gamepad layout derived from the attached map. Returns false
/// if the connection has no gamepad / joystick Input report.
bool BtHidGetGamepadLayout(u16 acl_handle, drivers::input::HidGamepadLayout* out);

/// Pointer sink: one decoded mouse Input report. Called on the delivering
/// thread AFTER the connection-table lock is released (it may take other
/// locks / inject into the input layer). nullptr detaches.
using BtHidPointerSink = void (*)(void* ctx, u16 acl_handle, const HidMouseInput& m);
void BtHidSetPointerSink(BtHidPointerSink sink, void* ctx);

/// Gamepad sink: one gamepad / joystick Input report, re-prefixed with
/// its Report ID byte when the map uses IDs (the format
/// drivers::input::GamepadInjectReport expects). Called after the lock
/// is released; `report` is valid for the duration of the call.
using BtHidGamepadSink = void (*)(void* ctx, u16 acl_handle, const u8* report, u32 len);
void BtHidSetGamepadSink(BtHidGamepadSink sink, void* ctx);

// ---- Pure parse helpers (no state; exposed for the self-test) ----

/// Decode the 4-byte ACL header and locate its payload. Returns
/// false on a short buffer or a declared length running past `len`.
bool BtHidParseAclHeader(const u8* p, u32 len, BtHidAclHeader* out, const u8** payload, u32* payload_len);

/// Decode an L2CAP B-frame: {length:u16 LE, cid:u16 LE, payload}.
/// Returns false if `len < 4` or the declared length runs past it.
bool BtHidParseL2cap(const u8* pdu, u32 len, u16* cid, const u8** sdu, u32* sdu_len);

/// Normalise a routed L2CAP SDU into an 8-byte boot keyboard
/// report. `kind` selects ATT-notification vs HIDP framing.
/// `att_match_handle` (LE HOGP, 0 = accept any) gates which
/// notification handle is the keyboard's. Returns false if the SDU
/// isn't a keyboard Input report this v0 decodes.
bool BtHidExtractBootReport(BtHidKind kind, u16 att_match_handle, const u8* sdu, u32 sdu_len, u8 out_report[8]);

// ---- Diagnostics (used by the `bt` shell command) ----

struct BtHidConnectionInfo
{
    bool live;
    BtHidKind kind;
    u16 acl_handle;
    u16 match_id; // LE: ATT report handle; Classic: interrupt CID
    u64 reports_seen;
    bool battery_valid;
    u8 battery_level; // 0..100 when battery_valid
};

u32 BtHidConnectionCount();
BtHidConnectionInfo BtHidConnectionAt(u32 index);

/// Boot-time self-test. Drives canned ACL packets (BLE ATT
/// notification, classic HIDP, fragmented reassembly, report-ID
/// strip, release-all) end-to-end and KASSERTs the decoded reports
/// + connection state. Captures KeyEvents instead of injecting so
/// the boot input stream stays clean. Logs `[bt-hid] selftest
/// pass` and panics on mismatch.
void BtHidSelfTest();

// ---------------------------------------------------------------------------
// Classic HIDP Transaction Codecs (HID Profile 1.1.1 §7.4)
// ---------------------------------------------------------------------------

struct HidpTransaction
{
    u8 trans_type;
    u8 param;
    const u8* payload;
    u32 payload_len;
};

struct HidpGetReportCmd
{
    u8 report_type; // kHidpReportTypeInput / Output / Feature
    bool has_report_id;
    u8 report_id;
    bool has_buffer_size;
    u16 buffer_size;
};

bool HidpDecodeTransaction(const u8* buf, u32 len, HidpTransaction* out);

bool HidpEncodeHandshake(u8 result_code, u8* out, u32 out_cap, u32* out_len);
bool HidpDecodeHandshake(const u8* buf, u32 len, u8* out_result_code);

bool HidpEncodeHidControl(u8 ctrl_op, u8* out, u32 out_cap, u32* out_len);
bool HidpDecodeHidControl(const u8* buf, u32 len, u8* out_ctrl_op);

bool HidpEncodeGetReport(const HidpGetReportCmd& cmd, u8* out, u32 out_cap, u32* out_len);
bool HidpDecodeGetReport(const u8* buf, u32 len, bool expect_report_id, HidpGetReportCmd* out);

bool HidpEncodeSetReport(u8 report_type, const u8* data, u32 data_len, u8* out, u32 out_cap, u32* out_len);
bool HidpDecodeSetReport(const u8* buf, u32 len, u8* out_report_type, const u8** out_data, u32* out_data_len);

bool HidpEncodeGetProtocol(u8* out, u32 out_cap, u32* out_len);
bool HidpDecodeGetProtocol(const u8* buf, u32 len);

bool HidpEncodeSetProtocol(BtHidProtocolMode mode, u8* out, u32 out_cap, u32* out_len);
bool HidpDecodeSetProtocol(const u8* buf, u32 len, BtHidProtocolMode* out_mode);

bool HidpEncodeData(u8 report_type, const u8* data, u32 data_len, u8* out, u32 out_cap, u32* out_len);
bool HidpDecodeData(const u8* buf, u32 len, u8* out_report_type, const u8** out_data, u32* out_data_len);

// ---------------------------------------------------------------------------
// Extended HID Report Decoders (NKRO Keyboard, 5-Button High-DPI Mouse, Gamepad)
// ---------------------------------------------------------------------------

struct BtHidNkroReport
{
    bool has_report_id;
    u8 report_id;
    u8 modifiers;
    u8 bitmap_bytes;
    u8 key_bitmap[kBtHidNkroBitmapBytes];
    u16 pressed_count;
};

struct BtHidNkroKeyEdge
{
    u8 usage;
    u8 modifiers;
    bool is_release;
    bool is_modifier_only;
};

bool BtHidNkroIsUsagePressed(const BtHidNkroReport& rep, u8 usage);
bool BtHidDecodeNkroKeyboardReport(const u8* report, u32 len, bool has_report_id, BtHidNkroReport* out);
u32 BtHidDiffNkroKeyboard(const BtHidNkroReport& prev, const BtHidNkroReport& curr, BtHidNkroKeyEdge* out_edges,
                          u32 max_edges);

struct BtHidMouseReport
{
    bool has_report_id;
    u8 report_id;
    u8 buttons; // 5-bit mask (kBtHidMouseBtn*)
    i16 dx;     // signed 16-bit high-DPI X delta
    i16 dy;     // signed 16-bit high-DPI Y delta
    i16 wheel;  // vertical wheel (signed 16-bit or sign-extended 8-bit)
    i16 ac_pan; // horizontal AC-Pan (signed 16-bit or sign-extended 8-bit)
};

bool BtHidDecodeHighDpiMouseReport(const u8* report, u32 len, bool has_report_id, BtHidMouseReport* out);

struct BtHidGamepadReport
{
    bool has_report_id;
    u8 report_id;
    u16 buttons;
    u8 hat;           // 0..7 directional, >=8 centered
    u8 dpad_mask;     // kBtHidDpad*
    u8 left_trigger;  // 0..255
    u8 right_trigger; // 0..255
    i16 thumb_lx;     // -32768..32767
    i16 thumb_ly;     // -32768..32767
    i16 thumb_rx;     // -32768..32767
    i16 thumb_ry;     // -32768..32767
};

bool BtHidDecodeGamepadReport(const u8* report, u32 len, bool has_report_id, BtHidGamepadReport* out);
i16 BtHidGamepadApplyDeadzone(i16 value, u16 deadzone);

// ---------------------------------------------------------------------------
// Automatic Reconnect Backoff State Machine
// ---------------------------------------------------------------------------

enum class BtHidReconnectState : u8
{
    Idle = 0,
    Scheduled,
    Connecting,
    Connected,
    Exhausted,
    DisabledUnplugged,
};

struct BtHidReconnectConfig
{
    u32 initial_delay_ms;
    u32 max_delay_ms;
    u32 max_attempts; // 0 = unlimited
};

class BtHidReconnectBackoff
{
  public:
    void Init(const BtHidReconnectConfig& cfg);
    void Reset();

    void OnLinkLost(u64 now_ms);
    bool PollShouldReconnect(u64 now_ms);
    void OnReconnectFailed(u64 now_ms);
    void OnConnected();
    void OnVirtualCableUnplug();

    BtHidReconnectState State() const { return state_; }
    u32 AttemptCount() const { return attempts_; }
    u32 CurrentDelayMs() const { return current_delay_ms_; }
    u64 NextRetryMs() const { return next_retry_ms_; }

  private:
    BtHidReconnectConfig cfg_ = {500u, 30000u, 8u};
    BtHidReconnectState state_ = BtHidReconnectState::Idle;
    u32 attempts_ = 0u;
    u32 current_delay_ms_ = 500u;
    u64 next_retry_ms_ = 0u;
};

// ---------------------------------------------------------------------------
// Classic HID Dual-Channel Control (PSM 0x0011) + Interrupt (PSM 0x0013)
// Protocol State Machine
// ---------------------------------------------------------------------------

enum class BtHidSessionState : u8
{
    Disconnected = 0,
    ControlOpenOnly,
    Active,
    Suspended,
    Unplugged,
};

enum class BtHidPendingControlOp : u8
{
    None = 0,
    GetProtocol,
    SetProtocol,
    GetReport,
    SetReport,
};

using BtHidChannelTxCallback = bool (*)(void* ctx, u16 acl_handle, u16 cid, u16 psm, const u8* sdu, u32 sdu_len);
using BtHidInputReportCallback = void (*)(void* ctx, u16 acl_handle, const u8* report, u32 report_len);

class BtHidClassicSession
{
  public:
    void Init(u16 acl_handle, BtHidProtocolMode desired_protocol, const BtHidReconnectConfig& reconnect_cfg);
    void Reset();

    void SetTxCallback(BtHidChannelTxCallback cb, void* ctx);
    void SetInputCallback(BtHidInputReportCallback cb, void* ctx);

    /// Notify dual-channel L2CAP open/close events for PSM 0x0011 (Control) and PSM 0x0013 (Interrupt).
    bool OnChannelOpened(u16 psm, u16 local_cid);
    void OnChannelClosed(u16 psm, u64 now_ms);

    /// Host-initiated Control-channel (PSM 0x0011) transactions.
    bool RequestGetProtocol();
    bool RequestSetProtocol(BtHidProtocolMode mode);
    bool RequestGetReport(const HidpGetReportCmd& cmd);
    bool RequestSetReport(u8 report_type, const u8* data, u32 data_len);

    /// Host-initiated HID_CONTROL operations on Control channel.
    bool SendSuspend();
    bool SendExitSuspend();
    bool SendVirtualCableUnplug();

    /// Process incoming SDUs on Control (PSM 0x0011) or Interrupt (PSM 0x0013).
    bool HandleControlSdu(const u8* sdu, u32 sdu_len);
    bool HandleInterruptSdu(const u8* sdu, u32 sdu_len);

    BtHidSessionState State() const { return state_; }
    BtHidProtocolMode DesiredProtocol() const { return desired_protocol_; }
    BtHidProtocolMode ActiveProtocol() const { return active_protocol_; }
    BtHidPendingControlOp PendingControlOp() const { return pending_op_; }
    u8 LastHandshakeResult() const { return last_handshake_; }
    u16 ControlCid() const { return control_cid_; }
    u16 InterruptCid() const { return interrupt_cid_; }
    u64 ControlRxCount() const { return control_rx_; }
    u64 InterruptRxCount() const { return interrupt_rx_; }

    const u8* LastGetReportData() const { return last_get_report_; }
    u32 LastGetReportLen() const { return last_get_report_len_; }

    BtHidReconnectBackoff& Reconnect() { return reconnect_; }
    const BtHidReconnectBackoff& Reconnect() const { return reconnect_; }

  private:
    bool SendControlPdu(const u8* pdu, u32 pdu_len);

    u16 acl_handle_ = 0u;
    u16 control_cid_ = 0u;
    u16 interrupt_cid_ = 0u;
    BtHidSessionState state_ = BtHidSessionState::Disconnected;
    BtHidProtocolMode desired_protocol_ = BtHidProtocolMode::Report;
    BtHidProtocolMode active_protocol_ = BtHidProtocolMode::Report;
    BtHidProtocolMode pending_protocol_ = BtHidProtocolMode::Report;
    BtHidPendingControlOp pending_op_ = BtHidPendingControlOp::None;
    u8 last_handshake_ = kHidpHandshakeSuccessful;

    BtHidChannelTxCallback tx_cb_ = nullptr;
    void* tx_ctx_ = nullptr;
    BtHidInputReportCallback input_cb_ = nullptr;
    void* input_ctx_ = nullptr;

    u8 last_get_report_[kBtHidMaxControlPayload] = {};
    u32 last_get_report_len_ = 0u;
    u64 control_rx_ = 0u;
    u64 interrupt_rx_ = 0u;

    BtHidReconnectBackoff reconnect_{};
};

} // namespace duetos::net::bluetooth
