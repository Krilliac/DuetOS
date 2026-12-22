#pragma once

#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — xHCI USB host-controller driver, v0.
 *
 * Brings each xHCI controller found by drivers/usb/usb.cpp out of
 * reset, programs the minimum data structures the spec demands
 * (DCBAA + command ring + event ring + ERST), starts the
 * controller, and rounds-trips a single NoOp command through the
 * Cmd-ring → doorbell → Event-ring path.
 *
 * Scope (v0):
 *   - HCRST + wait for !CNR.
 *   - Allocate DCBAA (max_slots+1 × 8 B, page-aligned).
 *   - Allocate command ring (256 TRBs × 16 B = 4 KiB) with a
 *     trailing Link TRB pointing back to entry 0.
 *   - Allocate event ring (256 TRBs × 16 B) + Event Ring Segment
 *     Table (16 B, one entry).
 *   - Wire DCBAAP, CRCR (with cycle bit 1), CONFIG.MaxSlotsEn.
 *   - Wire interrupter 0: ERSTSZ=1, ERSTBA, ERDP.
 *   - USBCMD.RS=1; wait for USBSTS.HCH to clear.
 *   - Issue NoOp (TRB type 23) on the Cmd ring; ring doorbell 0;
 *     poll the event ring for a Command Completion event with our
 *     command-TRB pointer.
 *   - Scan every PORTSC, reset + Enable Slot for each connected
 *     port, stash the slot id on PortRecord.
 *   - For each enabled slot: build the Device + Input contexts
 *     (respecting HCCPARAMS1.CSZ), allocate an EP0 transfer ring,
 *     submit Address Device, then issue GET_DESCRIPTOR(Device) via
 *     a Setup/Data/Status three-TRB control transfer on EP0. Parse
 *     the 18-byte device descriptor + log VID/PID/class per port.
 *   - GET_DESCRIPTOR(Config) in two phases — 9-byte header to
 *     learn wTotalLength, then the full tree. Walk the tree for
 *     HID (class=3) / Boot (subclass=1) / Keyboard (protocol=1)
 *     interface descriptors; record the interface number, its
 *     first interrupt-IN endpoint's address, wMaxPacketSize and
 *     bInterval.
 *
 * Not in scope (this slice):
 *   - SET_CONFIGURATION, Configure Endpoint, interrupt-IN transfer
 *     ring, HID polling task, keyboard-event injection. All of
 *     those hang off the HID-keyboard fields populated here; the
 *     next slice lights them up into actual keystrokes.
 *   - Scratchpad buffers (we panic-skip if the controller asks
 *     for any; QEMU's xHCI doesn't on q35).
 *   - MSI-X interrupt completion — every command + control
 *     transfer is polled.
 *
 * Why polling: until we wire MSI-X for completion + an IRQ-driven
 * event-ring consumer, polling the event ring with a timeout keeps
 * the bring-up self-test legible without blocking on infrastructure.
 *
 * Context: kernel. Init runs once after UsbInit, before the boot-
 * time self-tests log.
 */

namespace duetos::drivers::usb
{
enum class UsbClassDriver : u8; // usb_class_bind.h
}

namespace duetos::drivers::usb::xhci
{

inline constexpr u32 kMaxXhciPortsPerController = 16;

/// PCIe all-ones MMIO decode sentinel returned when an xHCI host
/// controller is surprise-removed or loses BAR decode.
inline constexpr u32 kXhciMmioGone = 0xFFFFFFFFu;
inline constexpr u32 kXhciUsbStsHse = 1u << 2;  // Host System Error
inline constexpr u32 kXhciUsbStsHce = 1u << 12; // Host Controller Error
inline constexpr u32 kXhciPortScCcs = 1u << 0;  // Current Connect Status
inline constexpr u32 kXhciPortScPed = 1u << 1;  // Port Enabled/Disabled
inline constexpr u32 kXhciPortScPr = 1u << 4;   // Port Reset
inline constexpr u32 kXhciPortScPp = 1u << 9;   // Port Power
inline constexpr u32 kXhciPortScCsc = 1u << 17; // Connect Status Change (RW1C)
inline constexpr u32 kXhciPortScWrc = 1u << 19; // Warm Port Reset Change (RW1C)
inline constexpr u32 kXhciPortScPrc = 1u << 21; // Port Reset Change (RW1C)
inline constexpr u32 kXhciPortScWpr = 1u << 31; // Warm Port Reset (RW1S, USB3)

/// Hot-unplug / hot-reattach transition decision for an xHCI root-hub port.
enum class XhciHotplugAction : u8
{
    None = 0,
    Detach,
    Reattach,
    DetachThenReattach,
};

/// Classify live xHCI port hotplug state from whether the port previously
/// held an enumerated device and its freshly read PORTSC dword.
constexpr XhciHotplugAction XhciEvaluatePortHotplug(bool had_device, u32 portsc)
{
    if (portsc == kXhciMmioGone)
        return had_device ? XhciHotplugAction::Detach : XhciHotplugAction::None;
    const bool ccs = (portsc & kXhciPortScCcs) != 0u;
    const bool csc = (portsc & kXhciPortScCsc) != 0u;
    if (had_device && !ccs)
        return XhciHotplugAction::Detach;
    if (had_device && ccs && csc)
        return XhciHotplugAction::DetachThenReattach;
    if (!had_device && ccs)
        return XhciHotplugAction::Reattach;
    return XhciHotplugAction::None;
}

/// True when a freshly-read xHCI USBSTS dword indicates surprise-removal
/// (all-ones MMIO decode) or a fatal controller hardware error (HSE / HCE).
constexpr bool XhciStatusGone(u32 usbsts)
{
    return usbsts == kXhciMmioGone || (usbsts & (kXhciUsbStsHse | kXhciUsbStsHce)) != 0;
}

/// True when an already-enumerated port's PORTSC indicates the host
/// controller vanished (all-ones) or the attached USB device disconnected
/// (CCS bit 0 cleared).
constexpr bool XhciPortDeviceGone(u32 portsc)
{
    return portsc == kXhciMmioGone || (portsc & 1u) == 0;
}

/// How many HID interfaces one USB device (one port, one xHCI slot)
/// may claim. Real composite HID hardware — gaming keyboards with
/// NKRO + consumer-control + macro/RGB interfaces, wireless gaming
/// dongles combining keyboard+mouse+headset+config — routinely ships
/// 4 to 7 HID interfaces; eight gives headroom without dynamic
/// allocation on the enumeration path. Interfaces past the cap are
/// counted in `hid_ifaces_dropped` and logged, never silently
/// discarded.
inline constexpr u32 kMaxHidInterfacesPerPort = 8;

/// What a claimed HID interface was classified as by the
/// Configuration-descriptor walk. `GamepadCandidate` is a claim the
/// descriptor tree alone cannot confirm — a non-boot HID interface
/// might be a gamepad, a consumer-control block, or a digitizer, and
/// only GET_DESCRIPTOR(Report) at bring-up time decides.
enum class HidIfaceKind : u8
{
    None = 0,
    BootKeyboard = 1,
    BootMouse = 2,
    GamepadCandidate = 3,
};

/// One HID interface on a device, with the first interrupt-IN
/// endpoint found inside it. A composite device contributes several
/// of these from a single Configuration descriptor.
struct HidInterfaceRecord
{
    HidIfaceKind kind;
    u8 interface_num;
    u8 ep_addr;             // bEndpointAddress: bit 7 = IN direction
    u16 ep_max_packet;      // wMaxPacketSize of the interrupt-IN endpoint
    u8 ep_interval;         // bInterval, raw (USB units)
    u16 report_desc_length; // HID class descriptor's Report descriptor byte count
    // Optional interrupt-OUT endpoint of the same interface (bit 7 of
    // bEndpointAddress clear, bmAttributes transfer type = interrupt).
    // Rumble / output reports go here when present; 0 means the
    // interface has none and output reports use HID SET_REPORT on EP0.
    u8 out_ep_addr;
    u16 out_ep_max_packet; // wMaxPacketSize of the interrupt-OUT endpoint
    u8 out_ep_interval;    // bInterval of the interrupt-OUT endpoint, raw
    bool bound;            // bring-up completed; the poll task is driving this endpoint
};

/// One slot's worth of per-port state captured at port-scan time
/// + what enumeration learned about the attached device.
struct PortRecord
{
    u8 port_num;        // 1-based xHCI port number
    bool connected;     // CCS at scan time
    bool reset_ok;      // PRESET sequence completed (PED set)
    bool slot_ok;       // Enable Slot succeeded
    bool addressed;     // Address Device succeeded
    bool descriptor_ok; // GET_DESCRIPTOR(Device) round-trip succeeded
    u8 slot_id;         // valid iff slot_ok
    u8 speed;           // PORTSC bits 13:10 (1=full, 2=low, 3=high, 4=super, 5=super+)
    u32 portsc_at_scan;
    // Device-descriptor fields populated on successful
    // GET_DESCRIPTOR(Device). Zeroed until descriptor_ok is true.
    u16 vendor_id;
    u16 product_id;
    u8 device_class;
    u8 device_subclass;
    u8 device_protocol;
    u8 max_packet_size_0;
    // Configuration-descriptor fields populated on successful
    // GET_DESCRIPTOR(Config). Walked for HID Boot Keyboard; if
    // found, hid_* fields record where the interrupt-IN endpoint
    // sits and how often it wants to be polled. The next slice
    // consumes these to submit SET_CONFIGURATION / Configure
    // Endpoint / periodic Normal TRBs.
    bool config_desc_ok;
    u16 config_desc_bytes;
    u8 hid_config_value; // bConfigurationValue from top-level Config desc
    // Aggregates over hid_ifaces[]: true iff at least one claimed
    // interface on this port is of that kind. Consumers that only
    // want "is there a keyboard behind this port" (the device
    // manager's per-port label) read these; anything that has to
    // reach an endpoint walks hid_ifaces[] instead.
    bool hid_keyboard;
    bool hid_mouse;
    // Non-boot HID interface claimed as a gamepad CANDIDATE. Unlike
    // the boot keyboard/mouse (identified by interface protocol
    // alone), a gamepad is a report-protocol device — the claim is
    // only confirmed at bring-up time, when GET_DESCRIPTOR(Report)
    // is parsed and GamepadExtractLayout classifies the device as
    // Gamepad/Joystick. A candidate that fails that parse is simply
    // not bound; no state leaks.
    bool hid_gamepad;
    // Every HID interface the Configuration tree yielded that has a
    // usable interrupt-IN endpoint, in descriptor order. A composite
    // device fills several entries; the common single-interface
    // keyboard or mouse fills exactly one.
    u8 hid_iface_count;
    u8 hid_ifaces_dropped; // interfaces past kMaxHidInterfacesPerPort
    HidInterfaceRecord hid_ifaces[kMaxHidInterfacesPerPort];
    // Mass Storage Class (Bulk-Only Transport 0x08/0x06/0x50) readiness
    // captured during Configuration descriptor walk so interface-level
    // USB flash drives are immediately discoverable.
    bool msc_present;
    u8 msc_iface_num;
    u8 msc_bulk_in_ep;
    u16 msc_bulk_in_mps;
    u8 msc_bulk_out_ep;
    u16 msc_bulk_out_mps;
    // Hub cascade state when device_class == 0x09 (USB Hub).
    bool is_hub;
    u8 hub_num_ports;
    u8 hub_downstream_enumerated;
};

/// Per-controller stats. One slot per discovered xHCI; populated
/// during init.
struct ControllerInfo
{
    u8 bus;
    u8 device;
    u8 function;
    bool init_ok;            // controller reset + ring setup succeeded
    bool noop_ok;            // NoOp command round-tripped through the event ring
    u8 max_slots;            // HCSPARAMS1.MaxSlots
    u8 max_ports;            // HCSPARAMS1.MaxPorts
    u16 max_intrs;           // HCSPARAMS1.MaxIntrs
    u32 max_scratchpad;      // HCSPARAMS2 high|low (0 on QEMU q35 default)
    u64 dcbaa_phys;          // physical base of DCBAA
    u64 cmd_ring_phys;       // physical base of command ring
    u64 event_ring_phys;     // physical base of event ring
    u64 erst_phys;           // physical base of ERST
    u32 ports_connected;     // count of ports with a device at scan time
    u32 slots_enabled;       // count of successful Enable Slot commands
    u32 devices_addressed;   // count of successful Address Device commands
    u32 descriptors_fetched; // count of successful GET_DESCRIPTOR(Device) transfers
    u32 configs_parsed;      // count of successful GET_DESCRIPTOR(Config) + parse
    u32 hid_keyboards_found; // count of ports that resolved to a HID boot keyboard
    u32 hid_keyboards_bound; // count of ports that fully came up for HID polling
    u32 hid_mice_found;      // count of ports that resolved to a HID boot mouse
    u32 hid_mice_bound;      // count of ports that fully came up for HID polling
    u32 hid_gamepads_found;  // count of ports whose config tree yielded a gamepad candidate
    u32 hid_gamepads_bound;  // count of candidates whose report descriptor confirmed + endpoint came up
    u32 context_bytes;       // HCCPARAMS1.CSZ → 32 or 64
    PortRecord ports[kMaxXhciPortsPerController];
    u16 vendor_id;              // PCI vendor ID (Intel/AMD/ASMedia/Renesas/...)
    u16 device_id;              // PCI device ID
    u32 quirks;                 // kXhciQuirk* bitmask from XhciClassifyControllerQuirks
    bool ac64;                  // HCCPARAMS1.AC64 (64-bit addressing capability)
    bool bar0_is_64bit;         // PCI BAR0 64-bit MMIO decode
    u8 legsup_result;           // XhciLegSupResult from BIOS -> OS handoff
    u32 hubs_enumerated;        // USB hubs brought up (depth 1..2)
    u32 hub_devices_enumerated; // downstream devices enumerated behind hubs
    u32 msc_devices_found;      // MSC Bulk-Only interfaces discovered
    u64 scratch_array_phys;     // physical base of the scratchpad buffer array (0 = none)
    u32 scratch_buf_count;      // scratchpad buffers allocated into that array
};

/// Walk drivers::usb::HostController() entries; for each xHCI run
/// init + NoOp round-trip; fill the per-controller record. Logs
/// pass/fail per controller. Safe exactly once at boot.
void XhciInit();

/// Quiesce every brought-up controller: USBCMD.RS=0, wait for
/// HCH=1, join/stop the poll task, release controller-wide DMA
/// frames (DCBAA, command/event rings, ERST, scratchpad array and
/// buffers) when the controller halted and its poll task exited
/// cleanly (otherwise quarantine them so live DMA never hits a
/// recycled page), and clear controller pointers for a clean re-init.
/// Returns Ok on full quiesce, BadState if any controller didn't
/// halt within the deadline.
::duetos::core::Result<void> XhciShutdown();

/// Shutdown + Init round-trip. Used by the fault-domain restart
/// path and the `xhci restart` shell command.
::duetos::core::Result<void> XhciRestart();

/// Opt-in boot self-test (`xhci-restart-selftest` on the cmdline, never in
/// production cmdlines): counts the controller-wide DMA frames InitOne
/// recorded, runs XhciRestart, and checks XhciShutdown returned exactly
/// those frames to the allocator. Prints one
/// "[xhci-restart-selftest] PASS freed=N" or FAIL line. Re-enumerates every
/// USB device. Task context.
void XhciRestartFrameSelfTest();

/// Boot self-test for the xHCI surprise-removal predicates (runs
/// unconditionally, no controller required).
void XhciSurpriseRemovalSelfTest();

/// Periodic health poll called from the 1 Hz ticker/heartbeat path to
/// detect idle surprise-removed xHCI controllers or unplugged USB devices.
void XhciHealthPoll();

/// Cleanly detach xHCI root-hub port `port_num` (1-based) on controller
/// `ctrlr_idx`: issue Disable Slot command teardown, clear HID/gamepad/USB-
/// Audio bindings, reset the DeviceState slot, clear PORTSC.CSC, and mark
/// the port detached. Idempotent.
bool XhciPortDetach(u32 ctrlr_idx, u8 port_num);

/// Re-attach a freshly connected device on xHCI root-hub port `port_num`
/// (1-based) on controller `ctrlr_idx`: acknowledge PORTSC.CSC, reset port
/// if needed, Enable Slot, Address Device, fetch Device/Config descriptors,
/// and bring up HID / USB Audio interfaces.
bool XhciPortReattach(u32 ctrlr_idx, u8 port_num);

/// Live hotplug poll scanning PORTSC.CSC / CCS across brought-up xHCI
/// controllers to run `XhciPortDetach` / `XhciPortReattach` without
/// disturbing boot-enumerated QEMU USB HID devices.
void XhciHotplugPoll();

/// Boot self-test exercising block-slot, AHCI, NVMe, and xHCI hot-unplug
/// detach -> re-attach transition predicates.
void HotplugRecoverySelfTest();

u32 XhciCount();
const ControllerInfo* XhciControllerAt(u32 i);

// -------------------------------------------------------------------
// USB-net class-driver surface (CDC-ECM, RTL8150, ASIX, ...). The
// primitives here are the small slice of xHCI machinery that a
// Bulk-In / Bulk-Out USB class driver needs: find a device by
// class, send control transfers for register reads/writes, add a
// bulk endpoint to the device context, submit a Normal TRB, and
// wait for its completion.
//
// Returning bool + out-params (rather than Result<>) keeps the
// surface narrow; the class driver is expected to handle failures
// by marking the device offline and logging, not by RESULT_TRY'ing
// up the stack.
// -------------------------------------------------------------------

/// Walk every addressed device. Returns the first slot_id whose
/// device descriptor's class/subclass match (0xFF wildcards each).
/// Returns 0 if no match. Safe to call after xHCI init.
u8 XhciFindDeviceByClass(u8 class_code, u8 subclass);

/// Token-addressed equivalent of XhciFindDeviceByClass (safe across multiple
/// controllers with overlapping slot IDs). Returns 0 if no match.
u64 XhciFindDeviceTokenByClass(u8 class_code, u8 subclass);

/// Enumerate every addressed device's slot_id. `out[0..max)` is
/// filled with the currently-live slot ids and the count returned.
/// Useful for class probes that want to try-parse each device
/// themselves (e.g. CDC-ECM where class is declared at the interface
/// level and XhciFindDeviceByClass misses).
u32 XhciEnumerateDevices(u8* out, u32 max);

/// PORTSC speed id (1=full, 2=low, 3=high, 4=super, 5=super+) of the
/// live device in `slot_id`, or 0 if the slot is unknown / gone.
/// Read-only snapshot of the device table (same discipline as
/// XhciFindDeviceByClass).
u8 XhciSlotSpeed(u8 slot_id);

/// Identity of one device incarnation: the g_devices entry it lives in
/// (index + 1, so the token is never 0) and that entry's monotonic
/// `device_gen`, which ResetDeviceState advances on every detach,
/// shutdown and re-allocation. A token taken at bind time therefore
/// never matches a later device that reuses the same slot id.
constexpr u64 XhciMakeDeviceToken(u32 device_index, u32 device_gen)
{
    return (static_cast<u64>(device_index + 1u) << 32) | device_gen;
}

/// Token of the live (not gone) device in `slot_id`, or 0 when the slot
/// has no live device. Class drivers record it at bring-up and compare
/// it before each transfer so a stale binding fails closed instead of
/// reaching whatever device the slot id names now. Task or IRQ context;
/// lock-free snapshot of the device table.
u64 XhciDeviceToken(u8 slot_id);

/// True when `token` still names an in-use device record that XhciHealthPoll()
/// marked gone while its host controller is still alive, so XhciHotplugPoll()
/// will run XhciPortDetach() -> Disable Slot -> class detach callback.
/// Lock-free snapshot of the device table; task context.
bool XhciDeviceDetachPending(u64 token);

/// Room for the token of every device the driver can hold.
inline constexpr u32 kMaxDeviceTokens = 48;

/// Enumerate every live (in-use, not gone) device's globally unique token
/// across all xHCI controllers (distinguishes identical slot IDs on different
/// controllers). Returns count written.
u32 XhciEnumerateDeviceTokens(u64* out, u32 max);

/// The network or Bluetooth driver that can run the live device `token`, as
/// enumeration read it from the configuration descriptor. None for other
/// devices and while enumeration still talks to the device.
UsbClassDriver XhciDeviceClassDriver(u64 token);

/// True when `token` names a live (in-use, not gone) device on a live
/// controller.
bool XhciDeviceIsAlive(u64 token);

/// True when `token` names a live device that enumeration has finished with.
/// Control transfers to any other device are refused.
bool XhciDeviceIsEnumerated(u64 token);

/// True when `token` names a live device whose host controller advertises
/// 64-bit DMA addressing (HCCPARAMS1.AC64). Returns false on unknown/gone
/// devices so callers default to safe 32-bit-bounded DMA or fail closed.
bool XhciDeviceAllows64BitDma(u64 token);

/// Token-addressed equivalent of XhciSlotHasMassStorage (safe across multiple
/// controllers with overlapping slot IDs). Optionally outputs the device's
/// controller-local `slot_id`.
bool XhciDeviceHasMassStorage(u64 token, bool* already_configured, u8* out_slot_id = nullptr);

/// True when enumeration found a USB Mass Storage Bulk-Only interface on the
/// live device in `slot_id` (DeviceState::msc_ready). `*already_configured`
/// (may be null) reports whether SET_CONFIGURATION was already issued for
/// the device (a composite whose HID function came up), so the MSC driver
/// must not re-issue it. Read-only snapshot of the device table, same
/// discipline as XhciFindDeviceByClass; no EP0 traffic. Task context.
bool XhciSlotHasMassStorage(u8 slot_id, bool* already_configured);

/// Translate a raw USB endpoint bInterval into the xHCI endpoint-context
/// Interval field for a device running at PORTSC `speed`. Low/full
/// speed: bInterval is milliseconds, Interval = ceil(log2(bInterval *
/// 8)). High speed and above: bInterval is already log2(microframes)+1,
/// Interval = bInterval - 1. Result clamped to [0, 15]; bInterval 0
/// (illegal for interrupt endpoints) yields 3.
u32 XhciIntervalFromBInterval(u8 speed, u8 bInterval);

/// Compatibility shim for older class-driver call-sites. Runtime
/// xHCI now uses router-driven event ownership, so this API is a
/// no-op.
void XhciPauseEventConsumer(bool pause);

/// Control-IN transfer on EP0. bmRequestType MUST have bit 7 set
/// (device-to-host). On success the bytes the device actually sent
/// (`*out_actual`, <= `len`) are copied into `buf` and the rest of
/// `buf[0..len)` is zero-filled, so a short reply never exposes stale
/// bytes. `out_actual` may be null. Returns false on timeout or a
/// non-Success completion code. `len` must be <= mm::kPageSize.
bool XhciControlInActual(u8 slot_id, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, void* buf, u16 len,
                         u16* out_actual);

/// XhciControlInActual without the length report, for callers that
/// validate the reply's own length fields.
bool XhciControlIn(u8 slot_id, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, void* buf, u16 len);

/// Control-OUT transfer on EP0 (host-to-device). bmRequestType MUST
/// have bit 7 clear. If `buf != nullptr && len > 0`, the payload is
/// copied into scratch and sent as the Data stage; otherwise this
/// is a no-data control transfer. Returns false on timeout or
/// failure completion. `len` must be <= mm::kPageSize.
bool XhciControlOut(u8 slot_id, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, const void* buf, u16 len);

/// Teardown contract for the three XhciConfigure*Endpoint calls below:
/// they write the device's input context and store a new ring into its
/// record with no EP0 claim and no `gone` re-check after the initial
/// slot lookup. XhciPortDetach frees those pages (TeardownDeviceState)
/// right after the class-driver detach callbacks return, so a caller
/// must be serialised against that point: CDC-ECM, RNDIS and btusb call
/// these only under their lifecycle mutex, which their detach callbacks
/// take before returning; the HID interrupt-OUT path runs on the
/// enumeration / hotplug task that also runs XhciPortDetach. A new caller
/// must hold such a lock (and a detach callback that takes it) or run
/// on that task.
///
/// Allocate a transfer ring and submit Configure Endpoint so the
/// given bulk endpoint becomes active. `ep_addr` is the USB
/// endpoint address with bit 7 set for IN, clear for OUT.
/// `max_packet` must match the endpoint descriptor. Idempotent
/// per `(slot_id, ep_addr)`. Returns false on allocation / command
/// failure.
bool XhciConfigureBulkEndpoint(u8 slot_id, u8 ep_addr, u16 max_packet);

/// Submit one Normal TRB on the previously-configured bulk ring
/// for `(slot_id, ep_addr)` and ring the device's doorbell.
/// `buf_phys` is the DMA target (for IN) or source (for OUT) and
/// `len` is the byte count. Returns the TRB physical address the
/// caller passes to XhciBulkPoll, or 0 on error (endpoint not
/// configured / ring full).
u64 XhciBulkSubmit(u8 slot_id, u8 ep_addr, u64 buf_phys, u32 len);

/// One physically contiguous piece of a chained bulk transfer. It must not
/// cross a 64 KiB boundary (xHCI 6.4.1), and every piece except the last must
/// be a multiple of the endpoint's max packet size.
struct XhciBulkSegment
{
    u64 phys;
    u32 len;
};

/// Submit `segs` as one transfer (chained Normal TRBs) with one doorbell and
/// one completion. Returns the address for XhciBulkPollByToken, or 0 when
/// nothing was queued. A transfer never spans the ring's Link TRB, so fewer
/// segments than asked may be queued: `*out_len` is the byte count that was,
/// and the caller submits the rest once this part completed. The segments
/// belong to the controller until then or until XhciEndpointRecoverByToken
/// succeeds. Task context; takes the endpoint lock, never sleeps.
u64 XhciBulkSubmitChainByToken(u64 token, u8 ep_addr, const XhciBulkSegment* segs, u32 count, u32* out_len);

/// Poll the event ring for a Transfer Event completing `trb_phys`.
/// Returns true on Success (and writes the byte count the
/// controller actually transferred into `*out_bytes` if non-null).
/// Returns false on timeout or any error completion code.
/// `timeout_us` is a coarse microsecond budget.
bool XhciBulkPoll(u8 slot_id, u8 ep_addr, u64 trb_phys, u32* out_bytes, u64 timeout_us);

struct XhciEndpointRecoverResult
{
    bool was_halted;          // endpoint had Halted (stall / babble / transaction error)
    bool device_halt_cleared; // CLEAR_FEATURE(ENDPOINT_HALT) accepted (meaningful only when was_halted)
    u8 failed_stage;          // 0 = none, 1 = StopFailed, 2 = ResetFailed, 3 = SetDequeueFailed
};

/// Reclaim a bulk or interrupt-IN endpoint whose transfer `stuck_trb` never
/// completed (or whose completion was lost) or failed with the endpoint
/// Halted. Issues Stop Endpoint / Reset Endpoint / Set TR Dequeue Pointer so
/// the endpoint is Stopped at the ring's current enqueue position; once this
/// returns true the controller no longer owns the abandoned TD's buffer and
/// any cached completion for `stuck_trb` (0 = none) is discarded. When the
/// endpoint had Halted it also sends CLEAR_FEATURE(ENDPOINT_HALT), so host
/// and device toggles both restart (see `out`, may be null). The caller
/// serialises transfers on the endpoint. Returns false on an unknown slot /
/// endpoint, a gone device or controller, or a failed / timed-out command:
/// note that if Stop Endpoint succeeded before Set TR Dequeue failed
/// (`failed_stage == 3`), the host endpoint may now be Stopped, so callers
/// must keep recovery pending and retry before submitting another TRB.
/// Task context; spins on command completion; takes the endpoint's ring lock
/// only to read the enqueue position (never across a command).
bool XhciEndpointRecover(u8 slot_id, u8 ep_addr, u64 stuck_trb, XhciEndpointRecoverResult* out);

/// Token-addressed transfer / endpoint configuration / recovery helpers.
/// Route directly by `(device_index, device_gen)` so multiple controllers
/// sharing slot IDs never collide and stale incarnations fail closed before
/// touching any ring.
u8 XhciDeviceSlotId(u64 token);
u8 XhciDeviceSlotSpeed(u64 token);
bool XhciControlInActualByToken(u64 token, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, void* buf, u16 len,
                                u16* out_actual);
bool XhciControlInByToken(u64 token, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, void* buf, u16 len);
bool XhciControlOutByToken(u64 token, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, const void* buf, u16 len);
bool XhciConfigureBulkEndpointByToken(u64 token, u8 ep_addr, u16 max_packet);
u64 XhciBulkSubmitByToken(u64 token, u8 ep_addr, u64 buf_phys, u32 len);
bool XhciBulkPollByToken(u64 token, u8 ep_addr, u64 trb_phys, u32* out_bytes, u64 timeout_us);
bool XhciConfigureInterruptInEndpointByToken(u64 token, u8 ep_addr, u16 max_packet, u8 xhci_interval);
u64 XhciInterruptInSubmitByToken(u64 token, u8 ep_addr, u64 buf_phys, u32 len);
bool XhciInterruptInPollByToken(u64 token, u8 ep_addr, u64 trb_phys, u32* out_bytes, u64 timeout_us);
bool XhciConfigureInterruptOutEndpointByToken(u64 token, u8 ep_addr, u16 max_packet, u8 xhci_interval);
u64 XhciInterruptOutSubmitByToken(u64 token, u8 ep_addr, u64 buf_phys, u32 len);
bool XhciInterruptOutPollByToken(u64 token, u8 ep_addr, u64 trb_phys, u32* out_bytes, u64 timeout_us);
bool XhciSetInterfaceByToken(u64 token, u8 iface, u8 alt);
bool XhciConfigureIsochEndpointByToken(u64 token, u8 ep_addr, u16 w_max_packet, u8 b_interval,
                                       u8* out_xhci_interval = nullptr);
bool XhciDropIsochEndpointByToken(u64 token, u8 ep_addr);
u64 XhciIsochSubmitByToken(u64 token, u8 ep_addr, u64 buf_phys, u32 len, bool ioc = true, bool ring_doorbell = true);
bool XhciIsochPollByToken(u64 token, u8 ep_addr, u64 trb_phys, u32* out_bytes, u32* out_code, u64 timeout_us);
bool XhciEndpointRecoverByToken(u64 token, u8 ep_addr, u64 stuck_trb, XhciEndpointRecoverResult* out);

/// Configure an interrupt-IN endpoint. Independent of the bulk pair
/// (a device may have bulk-IN + bulk-OUT + a separate interrupt-IN,
/// e.g. a USB Bluetooth controller: ACL on bulk, HCI events on
/// interrupt-IN). `xhci_interval` is the xHCI Interval encoding
/// (period = 2^N × 125 µs). Idempotent per `(slot_id, ep_addr)`.
/// Returns false on allocation / Configure Endpoint failure.
bool XhciConfigureInterruptInEndpoint(u8 slot_id, u8 ep_addr, u16 max_packet, u8 xhci_interval);

/// Submit one Normal TRB on the configured interrupt-IN ring for
/// `(slot_id, ep_addr)` and ring the doorbell. Returns the TRB
/// physical address for XhciInterruptInPoll, or 0 on error.
u64 XhciInterruptInSubmit(u8 slot_id, u8 ep_addr, u64 buf_phys, u32 len);

/// Poll for the Transfer Event completing `trb_phys` on the
/// interrupt-IN endpoint. Same contract as XhciBulkPoll (uses the
/// same shared transfer-event cache HidPollEntry feeds).
bool XhciInterruptInPoll(u8 slot_id, u8 ep_addr, u64 trb_phys, u32* out_bytes, u64 timeout_us);

/// Configure an interrupt-OUT endpoint (xHCI EP Type 3, section 6.2.3
/// table 6-9). Mirrors XhciConfigureInterruptInEndpoint: `ep_addr` must
/// have bit 7 clear and a non-zero endpoint number; `xhci_interval` is
/// the xHCI Interval encoding. Also allocates the DMA staging page
/// XhciSendHidOutputReport copies reports through. One interrupt-OUT
/// endpoint per device; idempotent per `(slot_id, ep_addr)`. Returns
/// false on allocation / Configure Endpoint failure or a dead device.
bool XhciConfigureInterruptOutEndpoint(u8 slot_id, u8 ep_addr, u16 max_packet, u8 xhci_interval);

/// Submit one Normal TRB (IOC) on the configured interrupt-OUT ring for
/// `(slot_id, ep_addr)` and ring the doorbell. `buf_phys` is the DMA
/// source. Returns the TRB physical address for XhciInterruptOutPoll,
/// or 0 on error (not configured / device or controller gone).
u64 XhciInterruptOutSubmit(u8 slot_id, u8 ep_addr, u64 buf_phys, u32 len);

/// Poll for the Transfer Event completing `trb_phys` on the
/// interrupt-OUT endpoint. Same contract as XhciInterruptInPoll; returns
/// false on timeout, error completion, or surprise-removal.
bool XhciInterruptOutPoll(u8 slot_id, u8 ep_addr, u64 trb_phys, u32* out_bytes, u64 timeout_us);

/// Largest HID output report XhciSendHidOutputReport will send.
inline constexpr u32 kXhciMaxHidOutputReportBytes = 256;

/// Send one HID output report to interface `iface_num` of `slot_id`.
/// `data[0..len)` is the complete report buffer, INCLUDING the
/// report-ID prefix byte when `report_id` is non-zero (the HID
/// convention for both transports). With `int_out_ep != 0` and that
/// endpoint configured the report goes out the interrupt-OUT endpoint;
/// otherwise it is sent as a HID class SET_REPORT on EP0
/// (bmRequestType 0x21, bRequest 0x09, wValue = (Output << 8) |
/// report_id, wIndex = iface_num). Blocks on transfer completion, so
/// call from process context with no spinlock held. Fails fast
/// (returns false) once the controller or device has been marked gone.
bool XhciSendHidOutputReport(u8 slot_id, u8 iface_num, u8 int_out_ep, u8 report_id, const u8* data, u32 len);

/// Send the HID keyboard light mask (keyboard_leds.h) to every live USB
/// keyboard that has a Caps Lock light and does not show it yet. False when a
/// report did not get through and is worth another try; a keyboard that
/// refuses its report is not asked again. Waits for each transfer: task
/// context, no lock held.
bool XhciKeyboardsSetLeds(u8 mask);

// ---- Isochronous endpoints (xhci_isoch.cpp) ----

/// Issue USB standard SET_INTERFACE (bmRequestType 0x01, bRequest 0x0B) on EP0.
bool XhciSetInterface(u8 slot_id, u8 iface, u8 alt);

/// Configure an isochronous IN (ep_addr bit 7 set) or OUT endpoint on `slot_id`:
/// allocates a one-page AC64-safe transfer ring and submits Configure Endpoint
/// with EP Type Isoch, CErr=0, Max Burst (HS bits 12:11), Max ESIT Payload, and
/// xHCI isoch Interval derived from raw `(w_max_packet, b_interval)` + slot speed.
/// Optional `*out_xhci_interval` receives the xHCI Interval (period = 2^N * 125 us).
/// Idempotent for matching `(ep_addr, mps, burst)`; changing parameters requires
/// `XhciDropIsochEndpoint` first. Task context.
bool XhciConfigureIsochEndpoint(u8 slot_id, u8 ep_addr, u16 w_max_packet, u8 b_interval,
                                u8* out_xhci_interval = nullptr);

/// Drop a configured isochronous endpoint via Configure Endpoint with its Drop
/// flag set (xHCI §4.6.6.1, used when switching alternate settings). Frees the
/// ring page only once the controller confirms the drop; on failure the ring
/// stays recorded so teardown retires it with the slot and future configures
/// refuse. Task context.
bool XhciDropIsochEndpoint(u8 slot_id, u8 ep_addr);

/// Queue one Isoch TD (type 5, SIA=1, optional IOC + doorbell) of `len` bytes
/// at `buf_phys` (must fit one service interval <= Max ESIT Payload and satisfy
/// the controller's AC64 DMA range). Returns the TRB physical address, or 0.
u64 XhciIsochSubmit(u8 slot_id, u8 ep_addr, u64 buf_phys, u32 len, bool ioc = true, bool ring_doorbell = true);

/// Take the Transfer Event completing `trb_phys` on isoch endpoint `ep_addr`.
/// Returns true whenever a Transfer Event was taken (whatever its code);
/// `*out_code` receives the completion code and `*out_bytes` receives bytes
/// transferred on Success / Short Packet (0 otherwise). `timeout_us = 0` checks
/// once without sleeping.
bool XhciIsochPoll(u8 slot_id, u8 ep_addr, u64 trb_phys, u32* out_bytes, u32* out_code, u64 timeout_us);

} // namespace duetos::drivers::usb::xhci
