#pragma once

#include "util/types.h"

/*
 * DuetOS — USB driver shell, v0.
 *
 * Discovery + classification for USB host controllers. Walks the
 * `pci::Device` cache for serial-bus-controller / USB entries
 * (class 0x0C, subclass 0x03) and categorises each by prog_if:
 *
 *   0x00  UHCI  — USB 1.1 (Intel). Legacy. Port-IO based.
 *   0x10  OHCI  — USB 1.1 (Compaq / IBM). MMIO based.
 *   0x20  EHCI  — USB 2.0. Every post-2005 chipset. MMIO.
 *   0x30  xHCI  — USB 3.0/3.1/3.2/4.0. Current standard. MMIO.
 *   0x80  Other — rarely seen.
 *   0xFE  Device controller (not a host) — skipped.
 *
 * Scope (v0):
 *   - HOST CONTROLLER discovery + classification only.
 *   - BAR 0 mapped as MMIO for each controller (capped at 1 MiB;
 *     `mmio_mapped` records the bytes actually mapped).
 *   - Read-only xHCI capability / operational / PORTSC decode for
 *     the boot log. Every read is bounded by `mmio_mapped`.
 *
 * Class drivers do NOT bind through this layer. The xHCI driver
 * (`xhci_enum.cpp`) parses each device's configuration descriptor
 * and attaches the matching class directly: HID boot keyboard /
 * mouse, hubs, USB Audio (`UsbAudioAttachFromConfig`) and MSC
 * Bulk-Only endpoint discovery. CDC-ECM, RNDIS and btusb are probed
 * on demand from the shell. There is deliberately no second
 * class-driver table here: the old one was never dispatched and
 * duplicated the xHCI binding.
 *
 * Context: kernel. `UsbInit` runs once at boot after
 * `PciEnumerate`; the HC table is written only there and is
 * read-only afterwards, so readers need no lock.
 */

// STUB: no USB mass-storage (Bulk-Only Transport) driver — xHCI records the Bulk-Only endpoints (`msc_ready`)
// and msc_scsi builds CBW/CSW + SCSI CDBs, but nothing drives them or registers a block device.

namespace duetos::drivers::usb
{

inline constexpr u8 kPciClassSerialBus = 0x0C;
inline constexpr u8 kPciSubclassUsb = 0x03;

// prog_if values per the USB spec.
inline constexpr u8 kProgIfUhci = 0x00;
inline constexpr u8 kProgIfOhci = 0x10;
inline constexpr u8 kProgIfEhci = 0x20;
inline constexpr u8 kProgIfXhci = 0x30;
inline constexpr u8 kProgIfOther = 0x80;
inline constexpr u8 kProgIfDevice = 0xFE;

inline constexpr u64 kMaxHostControllers = 8;

enum class HciKind : u8
{
    Unknown = 0,
    Uhci,
    Ohci,
    Ehci,
    Xhci,
    Device,
    Other,
};

const char* HciKindName(HciKind k);

struct HostControllerInfo
{
    u16 vendor_id;
    u16 device_id;
    u8 bus;
    u8 device;
    u8 function;
    u8 prog_if;
    HciKind kind;
    u64 mmio_phys;
    u64 mmio_size;   // BAR 0 size as decoded from PCI config space
    u64 mmio_mapped; // bytes mapped at mmio_virt (0 when unmapped)
    void* mmio_virt;
};

/// Walk the PCI cache, register every USB host controller, and log
/// the result. Does not enumerate downstream USB devices.
void UsbInit();

/// Number of host controllers discovered.
u64 HostControllerCount();

/// Accessor for a discovered HC record.
const HostControllerInfo& HostController(u64 index);

// -------------------------------------------------------------------
// USB interface class codes used by on-demand class probes (btusb).
// Bluetooth Core Spec Vol 4 Part B §1.2: every standards-compliant
// Bluetooth USB device declares interface descriptor
// (class=0xE0, subclass=0x01, prog_if=0x01).
// -------------------------------------------------------------------

inline constexpr u8 kUsbClassWireless = 0xE0;
inline constexpr u8 kUsbWirelessSubclassRf = 0x01;
inline constexpr u8 kUsbWirelessProgIfBluetooth = 0x01;

// -------------------------------------------------------------------
// xHCI read-only boot decode bounds (xHCI spec §5.3 / §5.4).
//
// Operational registers live at opbase = BAR0 + CAPLENGTH, and
// CAPLENGTH is a device-supplied byte (up to 0xFF). Every bound
// therefore includes CAPLENGTH and is checked against the bytes
// actually mapped, never the BAR size: a hostile device with a 4 KiB
// BAR, CAPLENGTH 0xFF and ~190 ports would otherwise steer the
// PORTSC walk past the end of the mapping.
// -------------------------------------------------------------------

inline constexpr u64 kXhciCapRegMinBytes = 0x20; // spec minimum CAPLENGTH
inline constexpr u64 kXhciOpConfig = 0x38;       // last op register read (CONFIG)
inline constexpr u64 kXhciPortRegBase = 0x400;   // PORTSC bank, relative to opbase
inline constexpr u64 kXhciPortRegStride = 0x10;

/// True when every operational register the boot decode reads
/// (USBCMD .. CONFIG, i.e. [opbase, opbase + CONFIG + 4)) lies inside
/// `mapped_bytes`. Pure; cannot overflow (every term is small).
constexpr bool XhciOpRegsFit(u8 caplen, u64 mapped_bytes)
{
    return u64(caplen) + kXhciOpConfig + sizeof(u32) <= mapped_bytes;
}

/// True when the PORTSC bank for `max_ports` ports,
/// [opbase + 0x400, opbase + 0x400 + max_ports * 0x10), lies inside
/// `mapped_bytes`. Pure; cannot overflow (max_ports <= 0xFF).
constexpr bool XhciPortRegsFit(u8 caplen, u8 max_ports, u64 mapped_bytes)
{
    return u64(caplen) + kXhciPortRegBase + u64(max_ports) * kXhciPortRegStride <= mapped_bytes;
}

} // namespace duetos::drivers::usb
