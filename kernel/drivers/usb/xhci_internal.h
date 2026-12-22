#pragma once

// Private cross-TU surface for the xHCI driver. xhci.cpp is being
// decomposed into per-aspect sibling translation units; anything in
// `namespace duetos::drivers::usb::xhci::internal` is intended for
// those TUs only — never include this header from outside
// kernel/drivers/usb/.
//
// Lock order: g_xhci_life_mutex (XhciInit / XhciShutdown bodies,
// xhci_init.cpp) -> class-driver lifecycle mutexes (btusb, cdc_ecm,
// rndis) -> xHCI spinlocks (leaf). Never take a sleeping mutex while
// holding an xHCI spinlock, and never submit a command while holding a
// ring spinlock.
//
// Slice 1 (this commit): completion-code → human-name lookup.
// Future slices will lift the shared structs (Trb, ErstEntry,
// Runtime, ControllerInfo, PortRecord, DeviceState) and the MMIO
// helpers here as well.

#include "arch/x86_64/traps.h"
#include "util/types.h"
#include "mm/page.h"
#include "sched/sched.h"
#if !defined(DUETOS_HOST_TEST)
#include "sync/spinlock.h"
#endif
#include "drivers/input/held_keys.h"
#include "drivers/irq_poll_gate.h"
#include "drivers/usb/hid_descriptor.h"
#include "drivers/usb/xhci.h"
#include "drivers/usb/xhci_quirks.h"
#include "drivers/usb/xhci_frames.h"
#if defined(DUETOS_HOST_TEST) && defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif

namespace duetos::drivers::usb::xhci::internal
{

#if defined(DUETOS_HOST_TEST)
struct XhciSpinLock
{
    volatile u32 locked;
};

class XhciSpinLockGuard
{
  public:
    explicit XhciSpinLockGuard(XhciSpinLock& lock) : m_lock(lock)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        while (_InterlockedExchange(reinterpret_cast<volatile long*>(&m_lock.locked), 1L) != 0L)
        {
            _mm_pause();
        }
#else
        while (__atomic_exchange_n(&m_lock.locked, 1u, __ATOMIC_ACQUIRE) != 0u)
        {
        }
#endif
    }
    ~XhciSpinLockGuard()
    {
#if defined(_MSC_VER) && !defined(__clang__)
        (void)_InterlockedExchange(reinterpret_cast<volatile long*>(&m_lock.locked), 0L);
#else
        __atomic_store_n(&m_lock.locked, 0u, __ATOMIC_RELEASE);
#endif
    }

    XhciSpinLockGuard(const XhciSpinLockGuard&) = delete;
    XhciSpinLockGuard& operator=(const XhciSpinLockGuard&) = delete;

  private:
    XhciSpinLock& m_lock;
};
#else
using XhciSpinLock = ::duetos::sync::SpinLock;
using XhciSpinLockGuard = ::duetos::sync::SpinLockGuard;
#endif

// Normal TRB TD Transfer Size occupies bits 16:0 of TRB DWORD2 (xHCI §6.4.1.1).
inline constexpr u32 kMaxNormalTrbLen = 0x1FFFFu;

// =====================================================================
// Hardware register constants (xHCI 1.2 spec §5)
// =====================================================================

inline constexpr u32 kMaxControllers = 4;

// Capability-reg offsets (relative to mmio_virt). xHCI 1.2 §5.3.
inline constexpr u64 kCapHciVersion = 0x00; // u32 = caplen | (rsvd) | hciver
inline constexpr u64 kCapHcsParams1 = 0x04;
inline constexpr u64 kCapHcsParams2 = 0x08;
inline constexpr u64 kCapHccParams1 = 0x10;
inline constexpr u64 kCapDbOff = 0x14;
inline constexpr u64 kCapRtsOff = 0x18;

// Shared MMIO aperture bounds (xHCI 1.2 sec. 5.3-5.5). Used identically by
// InitOne and XhciShutdownLocked so corrupt/surprise-removed capability
// offsets never produce out-of-bounds or +4 GiB wild MMIO accesses.
inline constexpr u64 kXhciMmioMapCap = 1ULL * 1024 * 1024;
inline constexpr u64 kXhciCapHeaderBytes = 0x20;
inline constexpr u64 kXhciOpRegWindowBytes = 0x40; // covers through CONFIG + 4
inline constexpr u64 kXhciIntr0WindowBytes = 0x40; // RTSOFF + 0x20 (intr0) + 0x20 (through ERDP)

inline u64 XhciMappedMmioBytes(u64 mmio_size)
{
    return (mmio_size > kXhciMmioMapCap) ? kXhciMmioMapCap : mmio_size;
}

inline bool XhciCapLenValid(u32 cap_word, u64 mapped_bytes, u8* out_caplen = nullptr)
{
    if (mapped_bytes < kXhciCapHeaderBytes || cap_word == kXhciMmioGone)
        return false;
    const u8 caplen = static_cast<u8>(cap_word & 0xFFu);
    if (caplen < kXhciCapHeaderBytes || static_cast<u64>(caplen) + kXhciOpRegWindowBytes > mapped_bytes)
        return false;
    if (out_caplen != nullptr)
        *out_caplen = caplen;
    return true;
}

inline bool XhciRtsOffValid(u32 rtsoff_raw, u64 mapped_bytes, u32* out_rtsoff = nullptr)
{
    if (mapped_bytes < kXhciCapHeaderBytes || rtsoff_raw == kXhciMmioGone)
        return false;
    const u32 rtsoff = rtsoff_raw & ~0x1Fu;
    if (rtsoff == (kXhciMmioGone & ~0x1Fu) || rtsoff < kXhciCapHeaderBytes || static_cast<u64>(rtsoff) > mapped_bytes ||
        kXhciIntr0WindowBytes > mapped_bytes - static_cast<u64>(rtsoff))
    {
        return false;
    }
    if (out_rtsoff != nullptr)
        *out_rtsoff = rtsoff;
    return true;
}

// Operational-reg offsets (relative to opbase = mmio + caplen).
inline constexpr u64 kOpUsbCmd = 0x00;
inline constexpr u64 kOpUsbSts = 0x04;
inline constexpr u64 kOpDnCtrl = 0x14;
inline constexpr u64 kOpCrcr = 0x18;   // u64
inline constexpr u64 kOpDcbaap = 0x30; // u64
inline constexpr u64 kOpConfig = 0x38;

// USBCMD bits.
inline constexpr u32 kCmdRunStop = 1u << 0;
inline constexpr u32 kCmdHcReset = 1u << 1;
inline constexpr u32 kCmdIntrEnable = 1u << 2; // Interrupter Enable — gates all MSI/MSI-X delivery

// Interrupter register block (offset 0x00 of each interrupter at
// rt_base + 0x20 * N). IMAN: bit 0 = IP (interrupt pending, RW1C),
// bit 1 = IE (interrupt enable).
inline constexpr u64 kIntrIman = 0x00;
inline constexpr u32 kImanIp = 1u << 0;
inline constexpr u32 kImanIe = 1u << 1;

// USBSTS bits.
inline constexpr u32 kStsHcHalted = 1u << 0;
inline constexpr u32 kStsCnr = 1u << 11;

// HCCPARAMS1 bits.
inline constexpr u32 kHccParams1Ac64 = 1u << 0; // 64-bit addressing capability
inline constexpr u32 kHccParams1Csz = 1u << 2;  // context size: 0=32 B, 1=64 B

// TRB types (control field bits 15:10). xHCI 1.2 §6.4.
[[maybe_unused]] inline constexpr u32 kTrbTypeNormal = 1;
inline constexpr u32 kTrbTypeSetupStage = 2;
inline constexpr u32 kTrbTypeDataStage = 3;
inline constexpr u32 kTrbTypeStatusStage = 4;
inline constexpr u32 kTrbTypeLink = 6;
inline constexpr u32 kTrbTypeEnableSlot = 9;
inline constexpr u32 kTrbTypeDisableSlot = 10;
inline constexpr u32 kTrbTypeAddressDevice = 11;
inline constexpr u32 kTrbTypeNoOp = 23; // command-ring NoOp
inline constexpr u32 kTrbTypeTransferEvent = 32;
inline constexpr u32 kTrbTypeCmdCompletion = 33;
[[maybe_unused]] inline constexpr u32 kTrbTypePortStatusChange = 34;

// Setup Stage TRB control bits.
inline constexpr u32 kTrbCtlIdt = 1u << 6; // Immediate Data (setup packet is inline)
inline constexpr u32 kTrbCtlIoc = 1u << 5; // Interrupt On Completion
// Interrupt on Short Packet (Normal / Data Stage TRBs, §6.4.1.1): a short
// IN transfer posts a Short Packet Transfer Event carrying the residual.
inline constexpr u32 kTrbCtlIsp = 1u << 2;
// Chain bit: this TRB and the next belong to the same transfer (TD).
inline constexpr u32 kTrbCtlChain = 1u << 4;
// "Transfer Type" field in Setup/Status Stage control bits 17:16.
[[maybe_unused]] inline constexpr u32 kTransferTypeNoData = 0;
[[maybe_unused]] inline constexpr u32 kTransferTypeReservedBulk = 1; // invalid for control
[[maybe_unused]] inline constexpr u32 kTransferTypeOutData = 2;
inline constexpr u32 kTransferTypeInData = 3;
// Data/Status Stage "DIR" bit is bit 16 (1 = IN, 0 = OUT).
inline constexpr u32 kTrbCtlDirIn = 1u << 16;

// USB standard setup packet fields.
inline constexpr u8 kUsbReqGetDescriptor = 0x06;
inline constexpr u16 kUsbDescriptorDevice = 0x0100; // type=1, index=0
inline constexpr u16 kUsbDescriptorConfig = 0x0200; // type=2, index=0
inline constexpr u32 kDeviceDescriptorBytes = 18;
inline constexpr u32 kConfigDescriptorHeaderBytes = 9; // bLength..wTotalLength fits in 9 bytes

// Config-descriptor tree tags — byte 1 (bDescriptorType) of each
// sub-descriptor.
[[maybe_unused]] inline constexpr u8 kDescTypeConfig = 0x02;
inline constexpr u8 kDescTypeInterface = 0x04;
inline constexpr u8 kDescTypeEndpoint = 0x05;
inline constexpr u8 kDescTypeHid = 0x21;
inline constexpr u8 kDescTypeReport = 0x22;

// Interface class 3 = HID; subclass 1 = Boot Interface; protocol
// 1 = Keyboard, 2 = Mouse.
inline constexpr u8 kIfaceClassHid = 0x03;
inline constexpr u8 kIfaceSubclassBoot = 0x01;
inline constexpr u8 kIfaceProtocolKeyboard = 0x01;
inline constexpr u8 kIfaceProtocolMouse = 0x02;
// Mass Storage Class (Bulk-Only Transport) & USB Hub class codes.
inline constexpr u8 kIfaceClassMsc = 0x08;
inline constexpr u8 kIfaceSubclassScsi = 0x06;
inline constexpr u8 kIfaceProtocolBbb = 0x50;
inline constexpr u8 kIfaceClassHub = 0x09;

// Endpoint descriptor bmAttributes bits 0..1 = transfer type
// (0=control, 1=iso, 2=bulk, 3=interrupt). bEndpointAddress bit 7
// is direction (1=IN, 0=OUT), bits 0..3 the endpoint number.
inline constexpr u8 kEpAttrTypeMask = 0x03;
inline constexpr u8 kEpAttrTypeBulk = 0x02;
inline constexpr u8 kEpAttrTypeInterrupt = 0x03;
inline constexpr u8 kEpAddrDirIn = 0x80;
inline constexpr u8 kEpAddrNumberMask = 0x0F;

// PORTSC bit layout we care about.
inline constexpr u32 kPortScCcs = 1u << 0;  // current-connect status (RO)
inline constexpr u32 kPortScPed = 1u << 1;  // port enabled/disabled (RW1C)
inline constexpr u32 kPortScPr = 1u << 4;   // port reset (RW1S)
inline constexpr u32 kPortScPp = 1u << 9;   // port power (RWS)
inline constexpr u32 kPortScCsc = 1u << 17; // connect status change (RW1C)
inline constexpr u32 kPortScWrc = 1u << 19; // warm port reset change (RW1C)
inline constexpr u32 kPortScPrc = 1u << 21; // port reset change (RW1C)
inline constexpr u32 kPortScWpr = 1u << 31; // warm port reset (RW1S, USB3)

// PORTSC RW1C bits (PED + the 7 change bits at 17..23).
inline constexpr u32 kPortScRw1cMask = (1u << 1) | (0x7Fu << 17);

// Command Completion event: status bits 31:24 carry a completion
// code; 1 = success.
inline constexpr u32 kCompletionCodeSuccess = 1;
inline constexpr u32 kCompletionCodeStall = 6;
// Transfer Event completion codes (§6.4.5).
inline constexpr u32 kCompletionCodeShortPacket = 13;
inline constexpr u32 kCompletionCodeRingUnderrun = 14;
inline constexpr u32 kCompletionCodeRingOverrun = 15;
inline constexpr u32 kCompletionCodeMissedService = 23;

// USB-standard request for SET_CONFIGURATION (§9.4.7).
inline constexpr u8 kUsbReqSetConfiguration = 0x09;
// xHCI Configure Endpoint command TRB type (§6.4.3.5).
inline constexpr u32 kTrbTypeConfigureEndpoint = 12;
// xHCI EP Types (§6.2.3, table 6-9).
inline constexpr u32 kEpTypeBulkOut = 2;
inline constexpr u32 kEpTypeInterruptOut = 3;
inline constexpr u32 kEpTypeBulkIn = 6;
inline constexpr u32 kEpTypeInterruptIn = 7;


// Map an xHCI completion-code byte from a Transfer Event / Command
// Completion TRB into a short human-readable string. Used only by
// failure-path log lines so a reader doesn't have to hand-decode
// `code=4` to "USB Transaction Error". The returned pointer points
// at static storage; callers must not free it.
const char* CompletionCodeName(u32 code);

// HID-class input bridge. Boot-protocol mouse and keyboard reports
// arriving on the interrupt-IN ring funnel through these into the
// kernel's PS/2-shaped input queues so the rest of the system
// doesn't care that the device is USB. HidPollEntry in xhci.cpp
// is the only caller.
void HidMouseInject(const u8 report[3]);
// Variant that takes the actual transfer length so non-boot reports
// (4-byte wheel, 5-byte wheel + side-buttons, etc.) decode their
// extended fields. Reports < 3 bytes are dropped; > 8 are clamped.
void HidMouseInjectN(const u8* report, u32 len);
// Layout-driven variant. `layout` must be a non-null
// `hid::HidMouseLayout*` produced by `HidExtractMouseLayout` from
// the device's report descriptor. Pulls each named field at its
// recorded bit offset, supporting 16-bit X / Y for high-DPI
// gaming mice. Reports shorter than the layout's `report_size_bits`
// are zero-padded on the high side; longer reports are truncated.
// `layout` is declared as `void*` so this header doesn't have to
// pull `hid_descriptor.h` for every xhci TU.
void HidMouseInjectWithLayout(const u8* report, u32 len, const void* layout);
// Full keyboard report router: handles 8-byte boot reports, 9-byte
// Report-ID-prefixed boot reports, and NKRO bitmap reports (>6 keys).
struct HidEndpoint;
void HidKeyboardReportInject(HidEndpoint& ep, const u8* report, u32 len);
// Release every key `ep` still holds; again does nothing. For a device that
// goes away: caller owns hid_busy and no later claim can succeed.
void HidKeyboardReleaseAll(HidEndpoint& ep);

// MMIO accessors. xHCI registers are word- or qword-sized and
// require strict-aliased volatile access so the compiler doesn't
// reorder, fuse, or elide them. Inline + header-resident so every
// xhci_*.cpp TU shares one definition.
inline u32 ReadMmio32(volatile u8* base, u64 offset)
{
    return *reinterpret_cast<volatile u32*>(base + offset);
}

inline void WriteMmio32(volatile u8* base, u64 offset, u32 value)
{
    *reinterpret_cast<volatile u32*>(base + offset) = value;
}

[[maybe_unused]] inline u64 ReadMmio64(volatile u8* base, u64 offset)
{
    return *reinterpret_cast<volatile u64*>(base + offset);
}

inline void WriteMmio64(volatile u8* base, u64 offset, u64 value)
{
    *reinterpret_cast<volatile u64*>(base + offset) = value;
}

// One plain mov on x86-64, also for a register. Everything the caller wrote
// before is visible to whoever sees `value`: a task that takes a flag over, or
// the controller that finds a cycle bit or a doorbell.
inline void AtomicStoreReleaseU32(volatile u32* ptr, u32 value)
{
#if defined(_MSC_VER) && !defined(__clang__)
    static_assert(sizeof(long) == sizeof(u32));
    (void)_InterlockedExchange(reinterpret_cast<volatile long*>(ptr), static_cast<long>(value));
#else
    __atomic_store_n(ptr, value, __ATOMIC_RELEASE);
#endif
}

inline void StoreFence()
{
#if defined(_MSC_VER)
    _mm_sfence();
#elif !defined(DUETOS_HOST_TEST)
    asm volatile("sfence" ::: "memory");
#endif
}

// Speed-derived constants used by the enum + HID-class setup paths.
// EP0 max-packet-size default by PORTSC speed; HID interrupt-EP poll
// interval converted into the xHCI Interval encoding (2^n × 125 µs).
u32 DefaultMaxPacketSize0(u8 speed);
u32 HidXhciInterval(u8 speed, u8 bInterval);

// =====================================================================
// Hardware data structures
// =====================================================================

// One TRB = 16 bytes: { u32 param_lo, u32 param_hi, u32 status, u32 control }.
struct alignas(16) Trb
{
    u32 param_lo;
    u32 param_hi;
    u32 status;
    u32 control;
};

// One ERST entry = 16 bytes: { u64 ring_phys, u32 ring_size, u32 rsvd }.
struct alignas(16) ErstEntry
{
    u64 ring_phys;
    u32 ring_size;
    u32 _rsvd;
};

// Per-controller submit/complete state. Lives in the stack frame of
// InitOne but gets passed by reference to the command / transfer
// helpers so they don't have to close over lambdas.
struct Runtime
{
    volatile u8* mmio;
    volatile u8* op;
    volatile u8* intr0;
    volatile u32* db_base; // &DB[0]; DB[n] is db_base + n

    Trb* cmd_ring;
    u64 cmd_phys;
    u32 cmd_slots;
    u32 cmd_idx;
    u32 cmd_cycle;

    Trb* evt_ring;
    u64 evt_phys;
    u32 evt_slots;
    u32 evt_idx;
    u32 evt_cycle;

    u64* dcbaa;    // kernel-virtual pointer to the DCBAA page
    u32 ctx_bytes; // 32 or 64, from HCCPARAMS1.CSZ
    u8 max_slots;  // for bounds
    bool ac64;     // HCCPARAMS1.AC64
    u32 quirks;    // kXhciQuirk* bitmask
    bool gone;     // latched true on surprise-removal / fatal USBSTS error
    ControllerInfo* info;
    XhciSpinLock cmd_lock; // serialises command ring enqueues + DB[0]
    XhciSpinLock evt_lock; // serialises event ring consumer index + ERDP
    XhciSpinLock db_lock;  // serialises doorbell register writes across endpoints
};

// Per-device state allocated at Address Device time. Sized to cover
// root ports plus depth-1..2 hub-cascaded downstream devices.
inline constexpr u32 kMaxDevicesTotal = kMaxDeviceTokens;

// Where a gamepad's rumble / output reports go. Filled at bring-up and
// handed to drivers/input as the opaque sink context.
struct HidRumbleTransport
{
    bool valid;       // atomically stored/loaded; cleared on gone / reset
    u8 slot_id;       // xHCI slot of the owning device
    u8 interface_num; // HID interface (wIndex of SET_REPORT)
    u8 int_out_ep;    // configured interrupt-OUT endpoint, 0 = use SET_REPORT
    u8 report_id;     // Output report ID (0 = none)
    u32 device_gen;   // DeviceState::device_gen captured at bring-up
    u64 device_token; // globally unique (device_index+1, device_gen) token for multi-controller safety
};

// The Caps Lock light of a keyboard interface, from its report descriptor.
struct HidKeyboardLight
{
    bool present; // declared, and never refused
    u8 report_id; // 0 = the report has no ID byte
    u8 bytes;     // report length without the ID byte
    u16 caps_bit; // in those bytes
    bool lit;     // last state the keyboard took; dark after power-on
};

// One live HID interrupt-IN endpoint. A composite HID device (a
// gaming keyboard with a consumer-control interface, a headset with
// a telephony interface) presents several HID interfaces behind ONE
// xHCI slot, so the per-device record carries an array of these
// rather than a single endpoint. Each entry owns its own transfer
// ring, report buffer and outstanding-TRB cursor, which is what lets
// the poll task route a completion by endpoint instead of guessing a
// single per-device kind.
struct HidEndpoint
{
    bool ready;      // Configure Endpoint succeeded and a TRB is primed
    bool is_mouse;   // route completions through the mouse injector
    bool is_gamepad; // route completions into drivers/input gamepad slot
    u8 ep_addr;      // e.g. 0x81 = EP1 IN
    u8 iface_num;    // HID interface, for SET_REPORT to a keyboard
    u8 ep_xhci_idx;  // DCI for Input Context + doorbell target
    u16 ep_max_packet;
    mm::PhysAddr ring_phys;
    Trb* ring;
    u32 ring_slots;
    u32 ring_idx;
    u32 ring_cycle;
    mm::PhysAddr buf_phys;
    u8* buf_virt;     // report buffer (8 bytes keyboard, 3+ bytes mouse)
    u8 prev[8];       // keyboard: previous boot report (mouse is stateless on keys)
    bool is_nkro_kbd; // keyboard uses Report Protocol / NKRO bitmap decoding
    bool kbd_has_report_id;
    u8 kbd_report_id; // 0 = keys in any report
    HidKeyboardLight kbd_light;
    u8 prev_nkro_mod;
    u8 prev_nkro_count;
    u8 prev_nkro_usages[kXhciMaxNkroSimultaneousKeys];
    // What each key that is down sent.
    input::HeldKeys held_keys;
    u64 outstanding_phys; // TRB phys addr we're waiting on, or 0
    u32 gamepad_slot;     // drivers/input slot index, valid iff is_gamepad
    bool mouse_layout_valid;
    hid::HidMouseLayout mouse_layout;
    // Output (rumble) transport for a gamepad endpoint. The address of
    // this struct is the ctx bound into drivers/input via
    // GamepadBindRumbleSink; HidGamepadRumbleSink reads it. Lives in
    // the g_devices table so the pointer stays valid across a teardown
    // (the sink validates the controller-qualified device_token via
    // XhciSendHidOutputReportByToken / DeviceOpAcquireByToken).
    HidRumbleTransport rumble;
};

// One isochronous endpoint (USB Audio playback OUT, btusb SCO IN/OUT).
// Rings live in DeviceState inside the ResetDeviceState ZeroBytes prefix so
// TeardownDeviceState retires them with the slot. `ready == false` with
// `ring_phys != 0` means a prior drop never completed and hardware may still
// own the ring page.
struct IsochEndpoint
{
    bool ready;
    u8 ep_addr;
    u8 dci;
    u16 mps;      // base wMaxPacketSize bits 10:0
    u8 max_burst; // HS extra transactions per microframe (0..2)
    mm::PhysAddr ring_phys;
    Trb* ring;
    u32 ring_slots;
    u32 ring_idx;
    u32 ring_cycle;
};

struct DeviceState
{
    bool in_use;
    bool reserved; // claimed by AllocDeviceSlot before AddressDevice publishes in_use
    u8 slot_id;
    u8 port_num;
    u8 speed;
    u8 ctrlr_idx; // index into g_controllers
    mm::PhysAddr device_ctx_phys;
    mm::PhysAddr input_ctx_phys;
    void* input_ctx_virt;
    mm::PhysAddr ep0_ring_phys;
    Trb* ep0_ring;
    u32 ep0_slots;
    u32 ep0_idx;
    u32 ep0_cycle;
    mm::PhysAddr scratch_phys;
    u8* scratch_virt;
    // HID state — one entry per brought-up HID interrupt-IN
    // endpoint. Entry [0] is the only one a simple single-interface
    // keyboard or mouse ever uses; a composite device fills more.
    // Each entry's `mouse_layout` is populated from
    // GET_DESCRIPTOR(Report) during mouse bring-up when the
    // Configuration tree advertises a Report descriptor length; when
    // `mouse_layout_valid` stays false the poll loop falls back to
    // `HidMouseInjectN` (boot-protocol assumptions). `gamepad_slot`
    // is the drivers/input slot index [0..3] GamepadConnect assigned
    // — the extracted layout lives inside that slot (copied at
    // connect time), so the poll loop only needs the index.
    HidEndpoint hid_eps[kMaxHidInterfacesPerPort];
    u32 hid_ep_count;

    // Set once SET_CONFIGURATION has been issued for this device.
    // A composite brings up several interfaces off one Configuration,
    // and the device must be configured exactly once.
    bool config_set;

    // Highest Device Context Index configured on this slot so far.
    // The Configure Endpoint Input Context republishes the slot
    // context's Context Entries field on every call; feeding it a
    // value lower than an already-running endpoint's DCI would
    // implicitly disable that endpoint. Carrying the high-water mark
    // here keeps a later low-DCI endpoint from tearing down an
    // earlier high-DCI one. Seeded to 1 (EP0) at Address Device time.
    u8 ctx_entries_high_water;

    // Bulk endpoint state. One pair (IN + OUT) per device is enough
    // for every v0 USB-net class (CDC-ECM, RTL8150, AX88xxx).
    bool bulk_in_ready;
    u8 bulk_in_ep_addr;
    u8 bulk_in_dci;
    u16 bulk_in_mps;
    mm::PhysAddr bulk_in_ring_phys;
    Trb* bulk_in_ring;
    u32 bulk_in_ring_slots;
    u32 bulk_in_ring_idx;
    u32 bulk_in_ring_cycle;

    bool bulk_out_ready;
    u8 bulk_out_ep_addr;
    u8 bulk_out_dci;
    u16 bulk_out_mps;
    mm::PhysAddr bulk_out_ring_phys;
    Trb* bulk_out_ring;
    u32 bulk_out_ring_slots;
    u32 bulk_out_ring_idx;
    u32 bulk_out_ring_cycle;

    // Interrupt-IN endpoint state. Independent of the bulk pair and
    // the HID ring so a device with bulk-IN + bulk-OUT + a separate
    // interrupt-IN (e.g. a USB Bluetooth controller: ACL on bulk,
    // HCI events on interrupt-IN) can run all three concurrently.
    // Appended after the bulk block so the struct change is purely
    // additive — every existing bulk/HID/EP0 user is byte-for-byte
    // unaffected, and g_devices is zero-init so these start clean.
    bool evt_in_ready;
    u8 evt_in_ep_addr;
    u8 evt_in_dci;
    u16 evt_in_mps;
    mm::PhysAddr evt_in_ring_phys;
    Trb* evt_in_ring;
    u32 evt_in_ring_slots;
    u32 evt_in_ring_idx;
    u32 evt_in_ring_cycle;

    // Interrupt-OUT endpoint state (HID output reports / gamepad
    // rumble). One OUT endpoint per device is enough for every pad we
    // drive. `int_out_buf_*` is a page-sized DMA staging buffer the
    // report is copied into before the Normal TRB is queued;
    // `int_out_busy` serialises senders so two rumble writes can't
    // share it. Appended inside the zeroed prefix of the struct so
    // ResetDeviceState clears it with the rest.
    bool int_out_ready;
    u8 int_out_ep_addr;
    u8 int_out_dci;
    u16 int_out_mps;
    mm::PhysAddr int_out_ring_phys;
    Trb* int_out_ring;
    u32 int_out_ring_slots;
    u32 int_out_ring_idx;
    u32 int_out_ring_cycle;
    mm::PhysAddr int_out_buf_phys;
    u8* int_out_buf_virt;

    // Isochronous IN / OUT endpoints (xhci_isoch.cpp), one per direction.
    // Inside the ResetDeviceState ZeroBytes prefix.
    IsochEndpoint isoch_in;
    IsochEndpoint isoch_out;

    // Class/subclass/protocol for device-by-class lookup + hub topology
    // and MSC Bulk-Only readiness (all inside the ResetDeviceState zero prefix).
    XhciSlotTopology topology;
    u8 dev_class;
    u8 dev_subclass;
    u8 dev_protocol;
    bool msc_ready;
    u8 msc_iface_num;
    u8 msc_bulk_in_ep;
    u16 msc_bulk_in_mps;
    u8 msc_bulk_out_ep;
    u16 msc_bulk_out_mps;
    u8 class_driver; // UsbClassDriver that can run the device; the binder reads it lock-free
    // Set by XhciEnumerationFinished. Until then enumeration alone owns EP0, the
    // scratch page and the input context; its transfers do not take Ep0Scope.
    bool enumerated;
    // Bitmask indexed by DCI (bits 1..31): set when ResetEndpoint succeeded on
    // a Halted endpoint whose SetTrDequeue or CLEAR_FEATURE(ENDPOINT_HALT)
    // failed, cleared only once CLEAR_FEATURE(ENDPOINT_HALT) succeeds.
    volatile u32 ep_halt_clear_pending_mask;
    // EP0 recovery state, owned by whoever may run a control transfer
    // (enumeration, later the Ep0Scope holder). `ep0_recover_pending`: a
    // failed transfer's TD may still sit on the ring, see Ep0Recover.
    bool ep0_recover_pending;
    u32 ep0_timeouts; // transfers the device never answered
    bool gone;        // latched true on device/controller unplug
    // Fields from ep0_in_use onward sit OUTSIDE the ZeroBytes prefix in
    // ResetDeviceState so teardown drains in-flight users and preserves
    // monotonic generations + locks without zeroing them mid-flight.
    volatile u32 ep0_in_use;
    volatile u32 int_out_busy;
    // Held by the HID poll task while HidRouteCompletion reads a report
    // buffer and re-queues a TRB on a HID ring (HidConsumerClaim), and by
    // ResetDeviceState while it wipes the record. Teardown drains it
    // before any HID ring / buffer page goes back to the allocator.
    volatile u32 hid_busy;
    // Owner word of the input-context page and ctx_entries_high_water once the
    // device is enumerated (InputContextScope).
    volatile u32 ctx_in_use;
    // Generation-checked active device-operation claim (bulk/control/intr/
    // recover). Bit 31 (kDeviceOpClosing) is set by ResetDeviceState before
    // draining bits 0..30 to zero; if undrained, the record and its rings are
    // permanently quarantined.
    volatile u32 op_inflight;
    volatile u32 device_gen;
    XhciSpinLock bulk_in_lock;
    XhciSpinLock bulk_out_lock;
    XhciSpinLock evt_in_lock;
    XhciSpinLock int_out_lock;
    XhciSpinLock isoch_in_lock;
    XhciSpinLock isoch_out_lock;
};

// =====================================================================
// File-scope globals — definitions live in xhci.cpp (one TU only).
// =====================================================================

extern constinit ControllerInfo g_controllers[kMaxControllers];
extern constinit u32 g_controller_count;
extern constinit bool g_init_done;
extern constinit DeviceState g_devices[kMaxDevicesTotal];
extern constinit u32 g_device_count;

// Per-controller poll-task arg + IRQ-routing state. The HID poll
// task in xhci_init.cpp sleeps on `g_poll_args[i].gate`; the per-controller
// IRQ stubs in xhci_irq.cpp signal it. Runtime mirrors live in
// g_poll_rt[i] so the public xfer surface (XhciControlIn,
// XhciBulkSubmit, etc.) can reach the controller without going
// back through ControllerInfo.
struct PollTaskArg
{
    Runtime* rt;
    ControllerInfo* info;
    duetos::drivers::irq_poll::Gate gate;
    u8 irq_vector; // 0 == MSI-X not bound, polling fallback
    // 1 from InitOne's spawn until HidPollEntry leaves its loop (release
    // store). XhciShutdown waits for 0 before it frees the controller's
    // rings or a later InitOne rewrites this record.
    volatile u32 running;
};

extern constinit PollTaskArg g_poll_args[kMaxControllers];
extern constinit Runtime g_poll_rt[kMaxControllers];

// IRQ stamps. One C handler per controller so the generic
// IrqHandler signature (no context) can route to the right wait
// queue. XhciBindMsix indexes this table by controller-idx.
extern const ::duetos::arch::IrqHandler kXhciIrqStamps[kMaxControllers];

// =====================================================================
// Ring primitives (xhci_ring.cpp)
// =====================================================================

// Allocate one zeroed 4 KiB frame; return both phys + kernel-virtual
// pointer. False on out-of-memory.
bool AllocZeroPage(mm::PhysAddr* out_phys, void** out_virt);

// Allocate one zeroed 4 KiB frame obeying controller AC64 addressing limits
// (strictly below 4 GiB when !ac64). Returns false on OOM or unaddressable
// memory without leaking the frame.
bool AllocZeroPageForAc64(bool ac64, mm::PhysAddr* out_phys, void** out_virt);

// Serialise xHCI lifecycle transitions (Init / Shutdown / Restart /
// HotplugPoll / PortDetach / PortReattach). Defined in xhci_init.cpp.
void XhciLifeLockAcquire();
void XhciLifeLockRelease();

class XhciLifeLock
{
  public:
    XhciLifeLock() { XhciLifeLockAcquire(); }
    ~XhciLifeLock() { XhciLifeLockRelease(); }
    XhciLifeLock(const XhciLifeLock&) = delete;
    XhciLifeLock& operator=(const XhciLifeLock&) = delete;
};

// Reset per-controller hotplug first-poll priming flags (called under
// XhciLifeLock on shutdown / restart).
void XhciResetHotplugPrimed();

// Wait for a u32 MMIO register to satisfy `(value & mask) == match`.
// Returns true if the predicate held within `iters` polls.
bool PollUntil(volatile u8* base, u64 reg_off, u32 mask, u32 match, u64 iters);

// Doorbell write. xHCI DB[0] rings the command ring; DB[slot_id]
// rings a device's endpoints. `target` is the DB Target field
// (bits 0..7); stream_id is 0 for non-stream endpoints.
void RingDoorbell(Runtime& rt, u32 db_index, u32 target, u32 stream_id = 0);

// Enqueue one TRB into a ring and return the physical address of
// the enqueued slot. Handles the Link TRB wrap automatically.
u64 EnqueueRingTrb(Trb* ring, u64 ring_phys, u32 slots, u32& idx, u32& cycle, u32 type, u32 param_lo, u32 param_hi,
                   u32 status, u32 extra_control);

// Submit one TRB on the command ring and ring DB[0]. Returns the
// TRB's physical address (used by callers to match the completion).
u64 SubmitCmd(Runtime& rt, u32 type, u32 param_lo, u32 param_hi, u32 status, u32 extra_control);

// Advance the consumer side of the event ring and push the updated
// dequeue pointer back to ERDP (with the event-handler-busy bit
// cleared — write-1-to-clear per spec).
void AdvanceEventRing(Runtime& rt);

// Clear interrupter 0's Event Handler Busy flag without consuming anything, so
// the next event raises an interrupt again. Takes evt_lock. Returns true when
// an event is waiting after the clear (it may have raised no interrupt).
bool XhciRearmEventInterrupt(Runtime& rt);

// =====================================================================
// Event-ring waiters + side cache (xhci_event.cpp)
// =====================================================================

// Outcome of one EventRingPopRouted call.
enum class EventRouteResult : u8
{
    Empty,   // no event under the current consumer cycle
    Claimed, // `claim` accepted the event; it was copied to *out
    Cached,  // Transfer / Command Completion event parked in the side cache
    Dropped, // event type with no waiter (Port Status Change, ...)
};

// Ownership test run under evt_lock for each popped event. Must not
// block or take evt_lock.
using EventClaimFn = bool (*)(const Trb& event, void* ctx);

// The single event-ring pop primitive. Under Runtime::evt_lock: pop one
// event; if `claim` accepts it, hand it to the caller; otherwise stash
// Transfer and Command Completion events in the side cache before the
// lock drops, so an event earlier in ring order is always parked before
// any consumer can observe a later one. Thread-safe; any context that
// may spin on a spinlock.
EventRouteResult EventRingPopRouted(Runtime& rt, EventClaimFn claim, void* ctx, Trb* out);

// Wait for the event whose TRB pointer equals `expect_phys` and whose
// type is `expect_type` (Transfer Event or Command Completion), either
// popped here or already parked in the side cache by another consumer.
// Other events are routed through EventRingPopRouted. `out` captures
// the matching TRB by value. Returns false on timeout / controller gone.
bool WaitEvent(Runtime& rt, u64 expect_phys, u32 expect_type, Trb* out, u64 iters);

// The TRBs of one control transfer. `data` is 0 without a data stage.
struct ControlTd
{
    u64 setup;
    u64 data;
    u64 status;
};

enum class ControlWait : u8
{
    Completed, // see ControlTdResult::code
    TimedOut,
    Aborted, // the device or its controller is gone
};

struct ControlTdResult
{
    u32 code;          // completion code that ended the transfer
    u32 data_residual; // bytes not transferred; valid with data_event
    bool data_event;   // the data stage posted an event of its own (short packet)
};

// Wait for a control transfer to end: its Status Stage completed, or an earlier
// stage failed (the controller then halts EP0, names the failing TRB and never
// runs the Status Stage). Stops at once when `dev` is gone, because a detach
// waits for the caller's device pin. The caller owns EP0. Busy-waits; task
// context.
ControlWait WaitControlTd(Runtime& rt, const DeviceState& dev, const ControlTd& td, u64 iters, ControlTdResult* out);

// Take EP0 back from the controller after a failed or unanswered control
// transfer: Stop / Reset Endpoint, then Set TR Dequeue past every queued TRB.
// Without it a Halted EP0 ignores every later doorbell. A failure stays
// recorded in ep0_recover_pending and the next transfer tries again first. The
// device side needs nothing: the next SETUP clears a control-endpoint STALL
// (USB 2.0 8.5.3.4). The caller owns EP0. Task context.
bool Ep0Recover(Runtime& rt, DeviceState& dev);

// WaitEvent specialised for command-completion events. 4M iter cap.
bool WaitCmdCompletion(Runtime& rt, u64 expect_phys, u32* out_status, u8* out_slot_id);

// Disable Slot with its completion checked. Zeroes DCBAA[slot_id] only
// when the controller reports Success; on timeout or failure the slot's
// context pointer is left in place (the controller may still own it)
// and false is returned.
bool XhciDisableSlot(Runtime& rt, u8 slot_id);

// A command the driver cannot recover from in place (a failed Disable
// Slot) asks for a whole-driver restart, run by the xhci-reset task
// (xhci_init.cpp) under a bounded budget (xhci_frames.h). Lock-free, any
// task context; `why` must be a static string.
void XhciRequestControllerReset(const char* why);
// Consume a pending request: true once per request. xhci-reset task only.
bool XhciTakeControllerResetRequest(const char** out_why);

// Side cache for Transfer Events popped by a consumer that does not own
// them (keyed by TRB pointer). Command Completions share the same array
// internally. Capacity is global across controllers; when full the
// oldest entry is evicted. Sized to 64 so concurrent isoch streams (e.g.
// btusb SCO 16+16 TDs + USB audio batches) do not evict HID/bulk waiters
// between 10 ms scheduler ticks.
inline constexpr u32 kTrbEventCacheSlots = 64;
void TrbEventCacheStash(u64 trb_phys, u32 completion_code, u32 residual, u32 trb_len);
bool TrbEventCacheTake(u64 trb_phys, u32* completion_code, u32* residual, u32* trb_len);

// Recognise Transfer Events no waiter will ever claim: pointer-less events
// (Ring Underrun/Overrun, TRB pointer 0) and isochronous events whose pointer
// is outside the endpoint's ring or targets a non-IOC TRB (e.g. Missed Service
// on an intermediate batched TD). Called under evt_lock; takes only isoch_*_lock.
bool IsochEventIsOrphan(u32 ctrlr_idx, const Trb& ev);
u64 XhciIsochOrphanDropCount();

// Drop any cached Command Completion for `cmd_phys`. SubmitCmd calls it
// under cmd_lock before ringing DB[0]: command TRB slots are reused once
// the ring wraps, and a late completion of a timed-out command parked
// at the same address must not satisfy the new command's waiter.
// Lock order: cmd_lock, then the cache lock.
void CmdCompletionCacheDiscard(u64 cmd_phys);

// =====================================================================
// USB descriptor parsing (xhci_descparse.cpp)
// =====================================================================

// Walk a USB Configuration descriptor looking for the first HID
// Boot Keyboard / Mouse interface and its first interrupt-IN
// endpoint. `buf[0..len)` is the wTotalLength-bytes-long descriptor
// tree. Populates `port` fields iff a HID boot device is found.
// Returns true on found.
bool ParseConfigForHidBoot(const u8* buf, u32 len, PortRecord& port);
bool ParseConfigForMscBulk(const u8* buf, u32 len, PortRecord& port);
bool ParseConfigForHubInterruptIn(const u8* buf, u32 len, u8* out_config_val, u8* out_ep_addr, u16* out_mps,
                                  u8* out_interval);
void XhciDescriptorSelfTest();

// =====================================================================
// Input Context builders (xhci_context.cpp)
// =====================================================================

// Build Input Context for Address Device. ctx_bytes is 32 or 64 per
// HCCPARAMS1.CSZ. Lays out [InputControl] [Slot] [EP0] in the
// caller's input_ctx_virt frame.
void BuildAddressDeviceInputContext(void* input_ctx_virt, u32 ctx_bytes, u8 port_num, u8 speed, u32 mps0,
                                    u64 ep0_ring_phys);

// Build a Configure Endpoint Input Context for adding ONE new
// endpoint on top of the EP0 context already established at
// Address Device time. Only the slot context (A0) and the new
// endpoint (A_dci) are flagged; A1 stays clear so the running EP0
// isn't reconfigured.
//
// `ctx_entries_high_water` is the highest DCI already configured on
// this slot. The slot context's Context Entries field is published
// as max(new_dci, ctx_entries_high_water), so adding a LOW-DCI
// endpoint after a high-DCI one does not implicitly disable the
// high one. Callers pass DeviceState::ctx_entries_high_water.
void BuildConfigureEndpointInputContext(void* input_ctx_virt, u32 ctx_bytes, u8 port_num, u8 speed, u8 new_dci,
                                        u32 new_ep_type, u32 new_mps, u32 new_interval, u64 new_ring_phys,
                                        u8 ctx_entries_high_water);

// Build a Configure Endpoint Input Context that drops ONE endpoint (`drop_dci`)
// while republishing the Slot Context (A0 set, D[drop_dci] set; xHCI §4.6.6.1).
// Callers must call ClearDropEndpointFlags afterwards so the Drop bit never
// leaks into a subsequent Configure Endpoint.
void BuildDropEndpointInputContext(void* input_ctx_virt, u32 ctx_bytes, u8 port_num, u8 speed, u8 drop_dci,
                                   u8 ctx_entries_high_water);
void ClearDropEndpointFlags(void* input_ctx_virt);

// =====================================================================
// Control transfers on EP0 (xhci_control.cpp)
// =====================================================================

// USB control-IN transfer on EP0. Builds Setup/Data/Status TRBs (the
// Data Stage carries ISP so a short reply posts its residual), rings
// DB[slot_id]/target=1, waits for the Status Stage transfer event. On
// success the device has written `*out_actual` (<= wLength) bytes into
// `dev->scratch_virt`; `out_actual` may be null. `diag` is a short tag
// for failure-path log lines.
bool DoControlInActual(Runtime& rt, DeviceState* dev, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex,
                       u16 wLength, const char* diag, u16* out_actual);

// DoControlInActual for callers that validate the reply's own length
// fields (descriptor bLength / wTotalLength).
bool DoControlIn(Runtime& rt, DeviceState* dev, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, u16 wLength,
                 const char* diag);

// USB control transfer with NO data stage. SET_CONFIGURATION,
// HID SET_PROTOCOL / SET_IDLE, etc.
bool DoControlNoData(Runtime& rt, DeviceState* dev, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex,
                     const char* diag);

// USB control-OUT with optional data payload. Used by class
// drivers to push small bulk-class control requests (e.g. CDC-ECM
// SET_ETHERNET_MULTICAST_FILTERS). `out_code` gets the completion code of
// the transfer, 0 when none came; kCompletionCodeStall = the device refused.
bool ControlOutWithData(Runtime& rt, DeviceState* dev, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex,
                        const void* buf, u16 len, const char* diag, u32* out_code = nullptr);

// =====================================================================
// Slot/endpoint accessors (xhci_xfer.cpp + xhci.cpp callers)
// =====================================================================

// Shared transfer-ring failure helpers (defined in xhci_xfer.cpp, reused by xhci_isoch.cpp).
void ReleaseFailedRing(mm::PhysAddr ring_phys);
void KeepRingAfterTimedOutConfigure(mm::PhysAddr ring_phys);

// Linear scan of g_devices for the entry whose slot_id matches.
// Returns nullptr on miss.
DeviceState* DeviceForSlot(u8 slot_id);

// Controller-qualified lookup of g_devices matching `(ctrlr_idx, slot_id)`.
// Required during enumeration so two controllers allocating the same slot_id
// never cross-route EP0 transfers.
DeviceState* DeviceForControllerSlot(u32 ctrlr_idx, u8 slot_id);

inline u32 ControllerIndexOf(const Runtime& rt)
{
    if (rt.info != nullptr && rt.info >= g_controllers && rt.info < g_controllers + kMaxControllers)
        return static_cast<u32>(rt.info - g_controllers);
    return 0u;
}

// O(1) lookup by globally unique device token `(index, device_gen)`.
// Returns nullptr when index is out of range, not in_use, gone, or gen differs.
DeviceState* DeviceForToken(u64 token);

inline constexpr u32 kDeviceOpClosing = 0x80000000u;

// Generation-validated operation pin covering bulk/control/interrupt/recover
// transfers. Succeeds only while the record is in_use, not gone, not closing,
// matches `token` (or live slot), and belongs to a live controller. Every
// non-null return MUST be paired with DeviceOpRelease(*dev).
DeviceState* DeviceOpAcquireByToken(u64 token);
DeviceState* DeviceOpAcquireBySlot(u8 slot_id);
void DeviceOpRelease(DeviceState& dev);

class DeviceOpScope
{
  public:
    explicit DeviceOpScope(DeviceState* dev) : m_dev(dev) {}
    ~DeviceOpScope()
    {
        if (m_dev != nullptr)
            DeviceOpRelease(*m_dev);
    }
    DeviceState* Get() const { return m_dev; }
    DeviceOpScope(const DeviceOpScope&) = delete;
    DeviceOpScope& operator=(const DeviceOpScope&) = delete;

  private:
    DeviceState* m_dev;
};

// Sole use of a device's input-context page, from before it is built until its
// Configure Endpoint has completed and ctx_entries_high_water plus the endpoint
// record are written. Class drivers run in tasks of their own, and
// DeviceOpScope only keeps the record alive: without this, one driver rebuilds
// the page before the controller has fetched the other one's command.
// Sleeps between tries; gives up (Held() == false) once the device or its
// controller is gone, so a waiter never holds up a detach. The caller holds a
// DeviceOpScope pin. Take it before any endpoint spinlock, never under one.
class InputContextScope
{
  public:
    InputContextScope(DeviceState& dev, const Runtime& rt);
    ~InputContextScope();
    bool Held() const { return m_dev != nullptr; }
    InputContextScope(const InputContextScope&) = delete;
    InputContextScope& operator=(const InputContextScope&) = delete;

  private:
    DeviceState* m_dev;
};

// True when a prior ResetDeviceState timed out draining a live consumer on
// `dev`, so the slot and its DMA pages are permanently quarantined.
bool IsDeviceDrainQuarantined(const DeviceState& dev);

// True when any device slot belonging to `ctrlr_idx` is drain-quarantined
// (hotplug must not enumerate replacement devices on that controller until a
// controller reset/quiescence clears hardware state).
bool ControllerHasDrainQuarantinedDevice(u32 ctrlr_idx);

// Close new DeviceOpAcquire* admission on `dev` (gone=true, bump device_gen,
// latch kDeviceOpClosing) and boundedly drain active op_inflight, ep0_in_use,
// int_out_busy, and hid_busy holders BEFORE Disable Slot is issued. Returns
// false (marking `dev` drain-quarantined) on timeout.
bool DrainDeviceConsumers(DeviceState& dev);

// Shutdown-time non-blocking quiescence retry for a previously drain-quarantined
// device record: if every stalled consumer has now exited, clears quarantine,
// collects and frees/quarantines pages cleanly, resets the record, and returns
// true; if any consumer is still inside, leaves the record intact without
// walking mutable endpoint fields and returns false. When non-null and reclaim
// succeeds, `*out_reclaimed_token` receives the original pre-bump device token
// so shutdown can deliver exact-token class-driver quarantine reclaim.
bool TryReclaimDrainQuarantinedDevice(DeviceState& dev, bool dma_released, bool keep_gone = true,
                                      u64* out_reclaimed_token = nullptr);

// Number of device teardown / detach drains that timed out and were quarantined
// without walking mutable endpoint page fields.
u64 XhciQuarantinedDevicesCount();

// Latch a controller offline on surprise-removal / fatal USBSTS (idempotent).
inline bool XhciIsControllerGone(const Runtime& rt)
{
#if defined(_MSC_VER) && !defined(__clang__)
    return rt.gone;
#else
    return __atomic_load_n(&rt.gone, __ATOMIC_ACQUIRE);
#endif
}

inline bool XhciIsDeviceGone(const DeviceState& dev)
{
#if defined(_MSC_VER) && !defined(__clang__)
    return dev.gone;
#else
    return __atomic_load_n(&dev.gone, __ATOMIC_ACQUIRE);
#endif
}

inline constexpr u32 kEp0EnumTimeoutLimit = 3;

// Enumeration runs in the hotplug / boot path with the xHCI life lock held, so
// a device that stops answering may cost it only a few transfer timeouts; a
// hub, which is asked about each of its ports, just one. Refused (STALLed)
// requests do not count. After enumeration only the device's own class driver
// waits, and there is no limit.
inline bool Ep0GivenUp(const DeviceState& dev)
{
    return !dev.enumerated && dev.ep0_timeouts >= (dev.topology.is_hub ? 1u : kEp0EnumTimeoutLimit);
}

inline bool XhciIsEnumerated(const DeviceState& dev)
{
#if defined(_MSC_VER) && !defined(__clang__)
    return dev.enumerated;
#else
    return __atomic_load_n(&dev.enumerated, __ATOMIC_ACQUIRE);
#endif
}

void XhciMarkControllerGone(Runtime& rt, u32 usbsts, const char* where);

// Check live USBSTS if not already latched; returns true iff gone.
bool XhciCheckControllerGone(Runtime& rt, const char* where);

// Latch a single USB device offline (e.g. PORTSC.CCS cleared while controller
// stays live). Idempotent.
void XhciMarkDeviceGone(DeviceState& dev, u32 portsc, const char* where);

// Translate a USB bEndpointAddress into the xHCI Device Context
// Index (DCI). DCI = (ep_num * 2) + (direction == IN ? 1 : 0);
// EP0 occupies DCI 1 regardless of direction.
u8 EndpointDci(u8 ep_addr);

// Enqueue one Normal TRB on ONE HID interrupt-IN endpoint's ring.
// IOC bit set so the completion lands as a Transfer Event the
// HID poll task can match against that endpoint's outstanding TRB.
u64 HidEnqueueNormalTrb(HidEndpoint* ep, u64 buf_phys, u32 len);

// =====================================================================
// Device enumeration pipeline (xhci_enum.cpp)
// =====================================================================

// Volatile-byte zeroer — the freestanding toolchain has no libc
// memset and `x = {}` on a large struct lowers to a memset call
// the linker can't resolve.
void ZeroBytes(void* p, u64 n);

// Reset all payload/ring fields of `dev` safely while holding each endpoint
// lock so concurrent submitters never observe zeroed locks or torn state.
// Returns true iff every busy flag (ep0_in_use, int_out_busy, hid_busy)
// drained within the bounded wait; on false, leaves `dev.gone = true` and
// preserves pointers so live users cannot dereference freed/zeroed state.
bool ResetDeviceState(DeviceState& dev, bool keep_gone);

// HID consumer quiesce (pairs with ResetDeviceState's hid_busy drain).
// The poll task calls HidConsumerClaim before it touches a HID endpoint's
// ring or report buffer; it succeeds only when it took hid_busy and the
// record is still the live, non-gone incarnation `expected_gen` (read when
// the completion was claimed). A false return means a teardown or reset
// owns the record: drop the completion without touching the endpoint.
// After a true return the caller must HidConsumerRelease. Never blocks.
bool HidConsumerClaim(DeviceState& dev, u32 expected_gen);
void HidConsumerRelease(DeviceState& dev);

// Retire a device record: drain all active consumers, collect DMA pages AFTER
// drain succeeds (before zeroing the record), then return them to the frame
// allocator when `dma_released` (the slot was never enabled, its Disable Slot
// completed, or the controller halted) and quarantine them otherwise. When
// `detached_token_override` is non-zero (e.g., XhciPortDetachLocked already
// bumped `device_gen` during a prior drain and delivered that original token
// to class drivers), quarantine records preserve `detached_token_override` on
// timeout instead of the post-bump generation. Returns true iff all consumers
// drained cleanly (false = drain timed out and record was quarantined). Task
// context.
bool TeardownDeviceState(DeviceState& dev, bool dma_released, bool keep_gone = false, u64 detached_token_override = 0u);

// Disable Slot for `slot_id` after a failed AddressDeviceWithTopology and
// retire the record that call parked (in_use + gone, pages intact) with
// the Disable Slot's result. Returns whether the Disable Slot completed.
bool DisableSlotAndRetireParked(Runtime& rt, u8 slot_id);

// Allocate the next free entry in g_devices, mark it in_use, bump
// g_device_count if we landed beyond the current high-water mark.
DeviceState* AllocDeviceSlot();

// Bounded millisecond delay helper using time::MonotonicNs() when active
// with a bounded pause-loop fallback before the clocksource is up.
void XhciBusyWaitMs(u32 ms);

// Patch an already-built Address Device or Configure Endpoint Input Context's
// Slot Context (index 1) with full hub/downstream Route String, MTT, Hub,
// Number of Ports, TT Parent Hub Slot ID, Parent Port Number, and TTT fields.
void PatchInputSlotContextTopology(void* input_ctx_virt, u32 ctx_bytes, const XhciSlotTopology& topo, u8 speed,
                                   u8 ctx_entries);

// Issue Address Device for a root-attached or hub-downstream device using
// explicit xHCI slot topology metadata. When the command times out or is
// refused, the record is parked (in_use + gone, pages intact) for the
// caller's Disable Slot: XhciPortDetach or DisableSlotAndRetireParked.
bool AddressDeviceWithTopology(Runtime& rt, PortRecord& port, const XhciSlotTopology& topo);

// Issue Enable Slot + Address Device for a freshly reset root port.
bool AddressDevice(Runtime& rt, PortRecord& port);

// Ensure root port power (PP), attempt standard Port Reset (PR), and fall
// back to USB3 Warm Port Reset (WPR, wait WRC) if a SuperSpeed port remains
// wedged in RxDetect / Inactive / Compliance.
bool ResetRootPortWithWarmFallback(Runtime& rt, u64 portsc_off, u32* out_portsc, bool* out_used_wpr);

// Bounded depth-1..2 USB Hub bring-up and downstream port enumeration.
void EnumerateHubDownstream(Runtime& rt, ControllerInfo& info, PortRecord& hub_port, DeviceState* hub_dev, u8 depth);

// Enumeration is done with every device below root port `port_num` (0 = all
// ports) of a published controller: hand them to the class drivers and the
// keyboard lights. Every path that enumerates must end here. Task context,
// caller holds the life lock.
void XhciEnumerationFinished(u32 ctrlr_idx, u8 port_num);

// GET_DESCRIPTOR(Device) on EP0; populates port->dev_class / etc.
bool FetchDeviceDescriptor(Runtime& rt, PortRecord& port);

// Two-phase Configuration descriptor fetch (header + full tree),
// then ParseConfigForHidBoot to find a HID Boot Keyboard / Mouse
// interface + interrupt-IN endpoint.
bool FetchAndParseConfig(Runtime& rt, PortRecord& port);

// USB SET_CONFIGURATION on EP0.
bool SetConfiguration(Runtime& rt, DeviceState* dev, u8 config_value);

// Issue SET_CONFIGURATION once per device. A composite brings up
// several interfaces off one Configuration; repeat calls are a no-op
// that still report success.
bool EnsureConfigured(Runtime& rt, DeviceState* dev, u8 config_value);

// Stand up ONE HID Boot Keyboard / Mouse interface: allocate ring +
// buffer, issue Configure Endpoint, prime the first IN TRB, mark the
// endpoint ready. `iface` selects which interface of a (possibly
// composite) device is being brought up.
bool BringUpHidKeyboard(Runtime& rt, PortRecord& port, HidInterfaceRecord& iface);

// Stand up ONE report-protocol HID gamepad candidate interface:
// SET_CONFIGURATION, fetch + parse the Report descriptor
// (GamepadExtractLayout — this is the step that CONFIRMS the
// candidate; failure is a clean decline), register a drivers/input
// gamepad slot, then the same interrupt-IN ring + Configure Endpoint
// + first-TRB priming as the keyboard path.
bool BringUpHidGamepad(Runtime& rt, PortRecord& port, HidInterfaceRecord& iface);

// drivers/input GamepadRumbleWriteFn for xHCI-attached gamepads. `ctx`
// is the HidRumbleTransport owned by the HidEndpoint that brought the
// pad up; the report is delivered through XhciSendHidOutputReportChecked
// (Interrupt-OUT when the interface has an OUT endpoint, SET_REPORT
// otherwise). Process context only -- it blocks on USB completion.
bool HidGamepadRumbleSink(void* ctx, const u8* report, u32 len);

// Internal checked variant of XhciSendHidOutputReport that verifies
// DeviceState::device_gen == expected_gen (when expected_gen != 0) to
// defeat ABA reuse of a slot across XhciRestart / ResetDeviceState.
bool XhciSendHidOutputReportChecked(u8 slot_id, u32 expected_gen, u8 iface_num, u8 int_out_ep, u8 report_id,
                                    const u8* data, u32 len);

// Multi-controller-safe token-addressed HID output report helper (interrupt-OUT
// submission + polling + EP0 SET_REPORT fallback all pinned by device_token).
// `out_code`: see ControlOutWithData; 0 when the report did not go out on EP0.
bool XhciSendHidOutputReportByToken(u64 device_token, u8 iface_num, u8 int_out_ep, u8 report_id, const u8* data,
                                    u32 len, u32* out_code = nullptr);

// Hook run after an EP0 control transfer issued on behalf of the HID
// output path (SET_REPORT fallback). Control-transfer completion waits
// drain the shared event ring and stash Transfer Events that are not
// theirs into the side cache; HidPollEntry recovers all stashed HID
// completions under its single-owner loop, and this hook wakes that
// controller's poll task immediately. Defined in xhci_xfer.cpp; wired
// by xhci_init.cpp when the poll task spawns (left null in host tests).
using HidRecoverFn = void (*)(Runtime& rt);
extern HidRecoverFn g_hid_recover_fn;

} // namespace duetos::drivers::usb::xhci::internal
