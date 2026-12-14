#pragma once

#include "util/types.h"

/*
 * DuetOS — USB Bluetooth (btusb) transport driver, v0.
 *
 * The producer that feeds the Bluetooth HID keyboard upper stack
 * (`net/bluetooth/hid.{h,cpp}`) real bytes. A standards-compliant
 * USB Bluetooth controller declares class 0xE0 / subclass 0x01 /
 * protocol 0x01 on its primary interface and exposes (Bluetooth
 * Core Spec Vol 4 Part B §2.1):
 *
 *   - EP0 control      — HCI Commands (class request bmRequestType
 *                        0x20, bRequest 0x00).
 *   - Interrupt IN     — HCI Events.
 *   - Bulk IN / OUT    — ACL data (the HID reports ride this once a
 *                        keyboard connection is up).
 *   - Isochronous      — SCO voice (not used by a keyboard).
 *
 * v0 transport scope (built on the real xHCI transfer surface —
 * the interrupt-IN primitive is additive: independent DeviceState
 * fields + functions, so no bulk/HID/EP0 caller is perturbed):
 *   - Find the controller (`XhciFindDeviceByClass`), parse its
 *     config descriptor for the bulk-IN / bulk-OUT (ACL) and
 *     interrupt-IN (events) endpoints, SET_CONFIGURATION, configure
 *     the bulk + interrupt-IN endpoints, register a diag adapter.
 *   - Send the HCI identity bring-up commands (Reset,
 *     Read_Local_Version, Read_BD_ADDR) over EP0 via the class
 *     request.
 *   - Spawn two RX pumps: bulk-IN → `BtHidDeliverAcl` (the real,
 *     wired keyboard data path) and interrupt-IN → HCI event
 *     processing (records to the diag ring, stamps the adapter from
 *     the Command_Complete bring-up answers, tears a HID connection
 *     down on Disconnection_Complete).
 *
 * Host stack: a successful probe attaches net/bluetooth/bt_host.h, which
 * installs the HCI event hook and the (reassembling) L2CAP ingress hook
 * and drives the LE connection manager, SMP pairing / bonding, GATT
 * HID-over-GATT discovery, classic SSP and SCO signalling.
 *
 * Limits:
 *   - SCO voice data needs isochronous transfers, which the xHCI driver
 *     does not provide (see net/bluetooth/sco.h for the precise gap).
 *   - The event-endpoint Interval is derived from the descriptor's
 *     bInterval and the slot's speed (xhci::XhciIntervalFromBInterval);
 *     a fixed 8 ms is only the fallback when either is unknown.
 *
 * Wiring: like `CdcEcmProbe`, `BtusbProbe` is deliberately NOT
 * auto-called at boot. Auto-probing every enumerated device runs
 * control transfers + spawns an RX pump that races the shared xHCI
 * event-ring consumer with the HID poll task, which regresses the
 * e1000 DHCP path until the follow-up TRB-dispatch slice lands (see
 * the CdcEcmProbe note in kernel/core/main.cpp). It is invokable on
 * demand via the `bt probe` shell subcommand. The probe logic is
 * boot self-tested (`[btusb] selftest pass`).
 *
 * Subsystem isolation: kernel-owned. The ACL pump hands raw HCI
 * ACL packets to `duetos::net::bluetooth::BtHidDeliverAcl`; the
 * keyboard report reaches the input layer through the same cap-free
 * in-kernel API the xHCI HID poll task uses.
 */

namespace duetos::drivers::usb
{

// USB Bluetooth class-specific request used to push an HCI Command
// down EP0 (Vol 4 Part B §2.2.2): host→device | class | device.
inline constexpr u8 kBtusbReqTypeHciCommand = 0x20;
inline constexpr u8 kBtusbReqHciCommand = 0x00;

struct BtusbStats
{
    bool online;
    u8 slot_id;
    u8 acl_in_ep;
    u8 acl_out_ep;
    u8 event_in_ep; // HCI events drained by the event RX pump
    u64 acl_packets_rx;
    u64 acl_bytes_rx;
    u64 acl_short_drops;
    u64 hci_cmds_sent;
    u64 acl_packets_tx; // host->controller ACL (ATT confirmations)
    u16 vendor_id;      // device descriptor idVendor / idProduct of the bound adapter
    u16 product_id;
    bool fw_required; // the vendor table says this silicon wants a patch download
    bool fw_staged;   // a patch blob for it loaded and passed envelope validation
};

/// Probe + bring up a USB Bluetooth controller and start the ACL
/// RX pump. Returns true if a controller was found and brought up.
/// Safe to call when none is attached (returns false, no side
/// effects). Invoked on demand (shell `bt probe`), not at boot.
bool BtusbProbe();

/// Snapshot of driver state for the `bt` shell command.
BtusbStats BtusbStatsRead();

/// Detach callback, run by XhciPortDetach for every device it retires.
/// When btusb is bound to `device_token` it closes its gate, waits for
/// the event / ACL RX pumps and any HCI / ACL sender to leave the xHCI
/// calls, unhooks the HID ACL sink, and frees (dma_released) or
/// quarantines its DMA buffers. Returns true iff it was bound there.
/// Task context.
bool BtusbDetachDevice(u64 device_token, bool dma_released);

// ---- Upper-stack ACL-out, LE command, & L2CAP ingress helpers ----

/// Pure encoder: build an HCI_LE_Set_Scan_Enable command packet (5 bytes).
/// Returns byte count written, or 0 on invalid/short buffer.
u32 BtusbBuildLeScanEnableCmd(u8* out, u32 out_cap, bool enable, bool filter_duplicates);

/// Pure encoder: build an HCI_LE_Create_Connection command packet (Vol 4 Part E
/// §7.8.12, OGF 0x08 / OCF 0x000D, 28 bytes). Returns byte count written or 0.
u32 BtusbBuildLeCreateConnectionCmd(u8* out, u32 out_cap, u16 scan_interval, u16 scan_window, u8 peer_addr_type,
                                    const u8 peer_addr[6], u16 conn_interval_min, u16 conn_interval_max,
                                    u16 max_latency, u16 supervision_timeout);

/// Send HCI_LE_Set_Scan_Enable down EP0 on the active btusb controller.
bool BtusbLeSetScanEnable(bool enable, bool filter_duplicates);

/// Send HCI_LE_Create_Connection down EP0 on the active btusb controller.
bool BtusbLeCreateConnection(u8 peer_addr_type, const u8 peer_addr[6], u16 conn_interval_min, u16 conn_interval_max,
                             u16 supervision_timeout);

/// Send one raw host->controller HCI ACL packet via bulk-OUT (or installed TX hook).
bool BtusbSendAcl(const u8* acl_pkt, u32 len);

/// Frame one L2CAP PDU inside an HCI ACL Start packet (PB=2, BC=0) and transmit.
bool BtusbSendL2capPdu(u16 acl_handle, const u8* l2cap_pdu, u32 pdu_len);

/// Optional local ACL egress override hook (loopback / upper-stack testing).
using BtusbAclTxHook = bool (*)(void* ctx, const u8* acl_pkt, u32 len);
void BtusbSetAclTxHook(BtusbAclTxHook hook, void* ctx);

/// L2CAP ingress hook invoked on incoming ACL packets alongside `BtHidDeliverAcl`.
using BtusbAclIngressHook = void (*)(void* ctx, u16 acl_handle, const u8* l2cap_pdu, u32 pdu_len);
void BtusbSetAclIngressHook(BtusbAclIngressHook hook, void* ctx);

/// Deliver one received HCI ACL packet: to the registered L2CAP ingress
/// hook (after PB-flag reassembly into complete B-frames, at most
/// L2CAP header + kL2capMaxMtu bytes) when one is installed, otherwise
/// to `BtHidDeliverAcl`.
void BtusbDeliverAclPacket(const u8* acl_pkt, u32 len);

/// HCI event hook: receives every event packet (header + parameters) the
/// event RX pump drains, after the driver's own bookkeeping. Runs on the
/// btusb event pump task. nullptr detaches.
using BtusbHciEventHook = void (*)(void* ctx, const u8* evt, u32 len);
void BtusbSetHciEventHook(BtusbHciEventHook hook, void* ctx);

/// Send one complete HCI command packet (opcode, length, parameters)
/// down EP0. Returns false if no controller is online or the packet's
/// length byte disagrees with `len`. Callers own command flow control.
bool BtusbSendHciCommand(const u8* cmd, u32 len);

// ---- Wave 23: Real-silicon USB BT vendor table & firmware patch dispatch ----

inline constexpr u16 kBtusbVendorIntel = 0x8087u;
inline constexpr u16 kBtusbVendorRealtek = 0x0BDAu;
inline constexpr u16 kBtusbVendorImcRealtek = 0x13D3u;
inline constexpr u16 kBtusbVendorMediaTek = 0x0E8Du;
inline constexpr u16 kBtusbVendorQualcomm = 0x0CF3u;

// Vendor firmware envelope magic signatures (little-endian on wire).
inline constexpr u32 kBtIntelTlvMagic = 0x564C5449u;        // "ITLV"
inline constexpr u64 kBtRtlFwMagic = 0x686365746C616552ULL; // "Realtech"
inline constexpr u32 kBtMtkPatchMagic = 0x504B544Du;        // "MTKP"
inline constexpr u32 kBtQcaRampatchMagic = 0x41435152u;     // "RQCA"

// Vendor-specific HCI firmware download opcodes (OGF = 0x3F).
inline constexpr u16 kHciOpIntelSecureSend = 0xFC09u;
inline constexpr u16 kHciOpRtlDownload = 0xFC20u;
inline constexpr u16 kHciOpMtkWmtDownload = 0xFC6Fu;
inline constexpr u16 kHciOpQcaDownload = 0xFC00u;

enum class BtusbVendorFamily : u8
{
    Generic = 0,
    Intel,
    Realtek,
    MediaTek,
    Qualcomm,
};

enum class BtusbFwFormat : u8
{
    None = 0,
    IntelTlv,
    RtlFw,
    MtkRomPatch,
    QcaRampatch,
};

enum class BtusbFwPhase : u8
{
    Idle = 0,
    QueryVersion,
    LoadingBlob,
    StreamingChunks,
    WaitingReset,
    Complete,
    Failed,
};

struct BtusbDeviceMatch
{
    u16 vendor_id;
    u16 product_id;
    BtusbVendorFamily family;
    BtusbFwFormat fw_format;
    const char* chip_name;
    const char* fw_vendor_key;
    const char* fw_basename;
    bool requires_firmware;
    bool uses_bulk_fw_download;
};

struct BtusbFwEnvelopeInfo
{
    bool valid;
    BtusbFwFormat format;
    u32 payload_offset;
    u32 payload_bytes;
    u32 fw_version;
    u16 patch_count;
    u16 chunk_size;
    u16 hci_download_opcode;
};

struct BtusbFwPatchState
{
    BtusbFwPhase phase;
    BtusbDeviceMatch device;
    BtusbFwEnvelopeInfo envelope;
    u32 bytes_sent;
    u32 chunks_sent;
    u32 total_chunks;
    u8 last_hci_status;
    bool fw_load_attempted;
    bool fw_load_succeeded;
};

/// Classify a USB Bluetooth adapter by VID/PID across Intel (`0x8087`),
/// Realtek (`0x0BDA`/`0x13D3`), MediaTek (`0x0E8D`), and Qualcomm (`0x0CF3`).
/// Returns true if an exact entry matched; on false, populates `out` with
/// `BtusbVendorFamily::Generic` (firmware not required).
bool BtusbClassifyDevice(u16 vendor_id, u16 product_id, BtusbDeviceMatch* out);

/// Number of entries in the built-in USB Bluetooth silicon table.
u32 BtusbKnownDeviceCount();

/// Access entry `index` in the built-in USB Bluetooth silicon table, or nullptr.
const BtusbDeviceMatch* BtusbKnownDeviceAt(u32 index);

/// Validate and parse a vendor firmware patch envelope (`Intel_TLV`, `RTL_FW`
/// `"Realtech"`, `MtkRomPatch`, or `QcaRampatch`). Pure, bounds-checked.
bool BtusbParseFwEnvelope(BtusbFwFormat expected_format, const u8* blob, u32 blob_len, BtusbFwEnvelopeInfo* out);

/// Initialize a firmware-patch dispatch state machine for a classified device.
void BtusbFwPatchInit(BtusbFwPatchState* st, const BtusbDeviceMatch& dev);

/// Validate and bind a caller-supplied firmware blob to `st`, transitioning to
/// `StreamingChunks` (or `Complete` when `dev.requires_firmware == false`).
bool BtusbFwPatchLoadBuffer(BtusbFwPatchState* st, const u8* blob, u32 blob_len);

/// Format the next vendor HCI firmware-download command chunk into `out_hci_cmd`.
/// Returns bytes written, or 0 if no more chunks remain or arguments are invalid.
u32 BtusbFwPatchNextChunk(BtusbFwPatchState* st, const u8* blob, u32 blob_len, u8* out_hci_cmd, u32 out_cap);

/// Record the controller's Command_Complete status for the previous chunk.
/// Transitions to `WaitingReset` after the final chunk, or `Failed` on error.
bool BtusbFwPatchAckChunk(BtusbFwPatchState* st, u8 hci_status);

/// Record post-patch controller reset completion (`WaitingReset` -> `Complete`).
bool BtusbFwPatchCompleteReset(BtusbFwPatchState* st, u8 hci_status);

/// Attempt to load and validate firmware for `st->device` through `core::FwLoad`
/// (kernel builds only; returns false cleanly under `DUETOS_HOST_TEST` or when
/// the firmware image is not staged in `/lib/firmware`).
bool BtusbTryLoadFirmware(BtusbFwPatchState* st, u32* out_blob_size = nullptr);

/// Boot-time self-test of the transport-framing logic: HCI command
/// class-request parameters, endpoint-role classification from a
/// synthetic Bluetooth-interface config descriptor, and the ACL
/// hand-off length clamp. Pure (no hardware). Logs `[btusb]
/// selftest pass` and panics on mismatch.
void BtusbSelfTest();

} // namespace duetos::drivers::usb
