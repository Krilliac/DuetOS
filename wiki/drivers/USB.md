# USB (xHCI + Class)

> **Audience:** Driver authors
>
> **Execution context:** Kernel — IRQ + softirq + process
>
> **Maturity:** v0 host + boot-keyboard HID, CDC-ECM and RNDIS class drivers

## Overview

```
[ USB device ]
     |
[ xHCI host controller ]               kernel/drivers/usb/xhci*.cpp
     |
[ USB core ]                           kernel/drivers/usb/usb.{h,cpp}
     |
[ Class driver ]                       kernel/drivers/usb/{hid_*,msc_scsi*,cdc_ecm,rndis}.cpp
     |
[ Subsystem (input, net, fs) ]
```

## xHCI Host v0

`kernel/drivers/usb/xhci*.cpp` (`xhci.cpp` plus the per-stage TUs:
`xhci_init`, `xhci_enum`, `xhci_ring`, `xhci_xfer`, `xhci_irq`, …).

- Initializes capability + operational + runtime + doorbell register
  spaces.
- Allocates command ring + event ring + transfer rings.
- Address Device + Get Descriptor(Device) on enumeration.
- Bulk-transfer API shared with class drivers.
- The HID poll task (`HidPollEntry`, `xhci_init.cpp`) drains the
  event ring and then parks on the MSI-X-signalled wait queue with a
  1-tick timeout. The timeout is load-bearing on SMP: the event ISR
  runs on the CPU its vector is routed to, so an untimed block could
  lose the wake and kill USB input on a live controller. Idle cost
  matches the no-MSI-X fallback (`SchedSleepTicks(1)`). See
  [Scheduler → Blocking Primitives](../kernel/Scheduler.md#blocking-primitives-sister-doc).

## Rust Descriptor Parsers

`kernel/drivers/usb/class_rust/` contains the no_std Rust configuration
descriptor walker for class-driver binding. It recognizes MSC bulk-only
interfaces, hubs, UVC control/streaming interfaces, and Bluetooth USB interfaces
and records their endpoint sets.

`kernel/drivers/usb/hid_rust/` contains the no_std Rust HID report-descriptor
parser. `kernel/drivers/usb/hid_descriptor.cpp` keeps the public C++ API and
self-tests, but the descriptor walk and mouse-layout extraction are Rust FFI
calls. These parsers validate the aggregate `/kernel/rust` staticlib model for
multiple USB-facing Rust subsystems.

USB descriptors are treated as hostile input even though they come from
"hardware": a malicious USB peripheral can return arbitrary bytes for descriptor
requests, including impossible lengths, duplicate or high-numbered report IDs,
truncated items, and deeply nested HID collections. The Rust crates keep that
byte-level walk in safe slice-based code after a narrow C ABI validates the raw
pointer/length pair.

## HID Boot Keyboard

`kernel/drivers/usb/hid_descriptor.cpp` (+ the `hid_rust/` report-descriptor parser).

End-to-end USB keyboard input on boot. The boot-protocol report layout
(8-byte fixed-format report) is decoded into key events and routed
into the input subsystem. Key events feed the kernel shell + the
compositor's focused window.

## CDC-ECM

`kernel/drivers/usb/cdc_ecm.cpp`.

USB Communications Device Class — Ethernet Control Model. Presents a
USB device as a netif via the kernel net stack. Used by USB Ethernet
adapters.

GAP: probe is not yet auto-called (deferred to a follow-up).

## RNDIS

`kernel/drivers/usb/rndis.cpp`.

Remote Network Driver Interface Specification — Microsoft's USB
ethernet protocol. Control plane (initialize / set OID / query OID)
works. Bulk RX delivers every `RNDIS_PACKET_MSG` per bulk transfer
(was: only the first).

GAP: bulk-poll concurrency. The control plane is single-threaded, but
the bulk RX path can race with class-side teardown if a host hot-plugs
mid-poll.

## Known Limits / GAPs

- **MSC (mass-storage class) bulk transfer not wired.** The class
  driver exists (`kernel/drivers/usb/msc_scsi.cpp`, registered in the
  class table via `MscProbe`) with live CBW/CSW + SCSI CDB builders
  and response parsers, but `MscProbe` refuses the attach until the
  Bulk-Only Transport (BBB) bulk-in/bulk-out path lands. USB sticks
  are therefore not bootable as system disks today.
- **Hot-plug after boot** is not exercised; the device list is what
  the host enumerated at boot.
- **No xHCI suspend / resume.**

## Wave 23 xHCI Quirks, UAS & PTP Touchpad

- **xHCI 1.0–1.2 Controller Quirks & Composite HID (`xhci_quirks.h`, `xhci*.{h,cpp}`):** Adds `XhciControllerFamily` quirks (Intel port routing, AMD port power stabilize, warm reset fallback, Renesas reset delay) and composite HID interface depth (`kMaxHidInterfacesPerPort = 8`).
- **USB Attached SCSI & Touchpad PTP (`uas.h`, `touchpad_ptp.{h,cpp}`):** Adds freestanding UAS wire codec (`uas::CommandIu`/`SenseIu`/`ResponseIu`) and I2C-HID/USB PTP touchpad transport wiring (`TouchpadPtpSelfTest`, wired in `boot_bringup.cpp`; `test_xhci_hw_wave23`, `test_usb_storage_bt_wave23`; host unit-tested and QEMU-smoke exercised only, unverified on physical silicon pending bare-metal boot).

## Related Pages

- [Driver Overview](Driver-Overview.md)
- [Networking Drivers](Networking-Drivers.md) — CDC-ECM and RNDIS feed
  the net stack
- [Input](Input.md) — HID boot keyboard
- [Live Internet Verification](../networking/Live-Internet.md)
