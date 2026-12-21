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
 *   - Isochronous      — SCO voice (interface 1 alternate settings,
 *                        carried on xHCI isochronous IN/OUT endpoints via
 *                        `BtusbScoRequestAlt`, `BtusbSendSco`, and
 *                        `BtusbSetScoIngressHook`).
 *
 * v0 transport scope (built on the real xHCI transfer surface —
 * the interrupt-IN and isochronous primitives are additive: independent
 * DeviceState fields + functions, so no bulk/HID/EP0 caller is perturbed):
 *   - Find the controller (`XhciFindDeviceByClass`), parse its
 *     config descriptor for the bulk-IN / bulk-OUT (ACL),
 *     interrupt-IN (events), and interface-1 isochronous (SCO) endpoints,
 *     SET_CONFIGURATION, configure the bulk + interrupt-IN endpoints,
 *     register a diag adapter, and download Realtek epatch v1 RAM patches
 *     when staged in `/lib/firmware`.
 *   - Send the HCI identity bring-up commands (Reset,
 *     Read_Local_Version, Read_BD_ADDR) over EP0 via the class
 *     request.
 *   - Spawn RX/voice pumps: bulk-IN → `BtHidDeliverAcl` (the real,
 *     wired keyboard data path), interrupt-IN → HCI event processing
 *     (records to the diag ring, stamps the adapter from Command_Complete
 *     bring-up answers, tears a HID connection down on
 *     Disconnection_Complete), and interface-1 isoch IN/OUT → SCO voice
 *     reassembly/segmentation (`btusb-sco`).
 *
 * Host stack: a successful probe attaches net/bluetooth/bt_host.h, which
 * installs the HCI event hook and the (reassembling) L2CAP ingress hook
 * and drives the LE connection manager, SMP pairing / bonding, GATT
 * HID-over-GATT discovery, classic SSP and SCO signalling.
 *
 * Limits:
 *   - Vendor firmware download is implemented for Realtek epatch v1
 *     (0xFC6D Read ROM Version + 0xFC20 download fragments). Intel `.sfi`,
 *     MediaTek WMT, Qualcomm rampatch, and Realtek epatch v2 (`RTBTCore`)
 *     + config blobs stay on ROM firmware (see GAP in btusb.cpp /
 *     btusb_rtl.h).
 *   - SCO isochronous endpoints are implemented in btusb and sco.{h,cpp};
 *     bt_host wiring and an HFP audio-pipeline bridge remain GAP.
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
    bool fw_required;   // the vendor table says this silicon wants a patch download
    bool fw_staged;     // a patch blob for it loaded and passed validation
    bool fw_downloaded; // a Realtek epatch v1 RAM patch was downloaded and verified
    u32 fw_version;     // downloaded patch version (0 if none)
    u8 sco_alt;         // active interface-1 SCO alternate setting (0 = idle)
    u64 sco_packets_rx; // reassembled HCI SCO packets delivered to ingress hook
    u64 sco_packets_tx; // HCI SCO packets queued and segmented onto isoch OUT
    u64 sco_tx_drops;   // SCO TX drops (alt == 0, queue full, or oversize)
};

/// Probe + bring up a USB Bluetooth controller and start the ACL
/// RX pump. Returns true if a controller was found and brought up.
/// Safe to call when none is attached (returns false, no side
/// effects). Invoked on demand (shell `bt probe`), not at boot.
bool BtusbProbe();

/// Snapshot of driver state for the `bt` shell command.
BtusbStats BtusbStatsRead();

/// Detach callback, run by XhciPortDetach for every device it retires.
/// Uses a lock-free fast path for unrelated devices so an in-flight vendor
/// firmware download during BringUp never stalls non-Bluetooth hotplug.
/// When btusb owns or is bringing up `device_token`, it closes its gate,
/// waits for the event / ACL / SCO pumps and any HCI / ACL sender to leave
/// the xHCI calls, unhooks the HID ACL sink, and frees (dma_released) or
/// quarantines its DMA buffers. Returns true iff it was bound there.
/// Task context.
bool BtusbDetachDevice(u64 device_token, bool dma_released);

// ---- Interface-1 SCO voice over xHCI isochronous endpoints ----

inline constexpr u32 kBtusbMaxScoAlts = 8u;

struct BtusbScoAlt
{
    u8 alt;
    u8 in_ep;
    u16 in_mps; // raw wMaxPacketSize
    u8 in_interval;
    u8 out_ep;
    u16 out_mps; // raw wMaxPacketSize
    u8 out_interval;
};

struct BtusbScoIface
{
    bool valid;
    u8 iface_num;
    u8 alt_count;
    BtusbScoAlt alts[kBtusbMaxScoAlts];
};

/// Pure parser: walk a USB configuration descriptor for the Bluetooth SCO
/// isochronous interface (class 0xE0 / subclass 0x01 / protocol 0x01,
/// bInterfaceNumber != 0) and collect alternate settings exposing both an
/// isochronous IN and isochronous OUT endpoint with non-zero MPS.
bool BtusbParseScoInterface(const u8* cfg, u32 len, BtusbScoIface* out);

/// Look up an alternate setting in a parsed `BtusbScoIface`, or nullptr.
const BtusbScoAlt* BtusbScoFindAlt(const BtusbScoIface& iface, u8 alt);

/// Asynchronously request a SCO interface-1 alternate setting (`0` = idle /
/// drop endpoints, `> 0` = voice stream). Safe to call from HCI event hooks
/// (never blocks on xHCI or lifecycle mutexes); applied by the `btusb-sco`
/// pump task.
bool BtusbScoRequestAlt(u8 alt);

/// Queue one complete HCI SCO data packet (3-byte header + payload) for
/// segmented transmission over the active isochronous OUT endpoint.
bool BtusbSendSco(const u8* sco_pkt, u32 len);

/// SCO ingress hook: receives each reassembled HCI SCO data packet on the
/// `btusb-sco` pump task (serialised with HCI event callbacks). nullptr detaches.
using BtusbScoIngressHook = void (*)(void* ctx, const u8* sco_pkt, u32 len);
void BtusbSetScoIngressHook(BtusbScoIngressHook hook, void* ctx);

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
