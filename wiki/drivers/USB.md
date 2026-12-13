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
- **Event routing (`xhci_event.cpp`).** Every consumer of interrupter
  0's event ring pops through `EventRingPopRouted`: under `evt_lock` it
  hands the event to the caller if the caller's claim accepts it, and
  otherwise parks Transfer Events **and Command Completion Events** in
  a shared side cache before the lock drops. So a runtime Configure
  Endpoint / Disable Slot never loses its completion to the poll task,
  and an event earlier in ring order is always parked before anyone can
  see a later one. The cache holds `kTrbEventCacheSlots` (32) entries
  for all controllers and evicts the **oldest** when full (WARN on the
  first eviction, DEBUG after).
- **TRB slot reuse.** Rings wrap, so a slot's address comes round
  again (every 255 commands on the command ring). Every submitter —
  `SubmitCmd` under `cmd_lock`, the three EP0 control paths, the bulk
  and interrupt submits, `HidEnqueueNormalTrb` — drops any cached
  completion for the address it is about to hand the controller before
  ringing the doorbell, so a late completion of a timed-out earlier
  command or transfer can't satisfy the new waiter.
- **Control-IN length.** The Data Stage TRB carries ISP, so a short
  reply posts its residual; `XhciControlInActual` reports the bytes
  received and `XhciControlIn` zero-fills the rest of the caller's
  buffer instead of copying stale scratch bytes.
- **Timed-out Configure Endpoint** keeps its transfer ring (one page
  leaked): the controller may have accepted the command and own it.
- **Disable Slot** (`XhciDisableSlot`) zeroes `DCBAA[slot]` only on a
  Success completion; on timeout / failure the slot stays enabled with
  its contexts in place and detach logs a WARN instead of "cleanly".
  GAP: no controller reset reclaims such a slot before the next
  `XhciInit`.
- **Device teardown frees its DMA pages** (`XhciPortDetach` →
  `TeardownDeviceState`, `xhci_enum.cpp`). A device record owns up to
  25 pages: device + input context, EP0 ring, descriptor scratch, one
  ring + report buffer per HID endpoint, the bulk pair, the interrupt-IN
  ring (btusb events, hub status change) and the interrupt-OUT ring +
  staging buffer. They go back to the frame allocator only when the
  controller has dropped them — the slot was never enabled or its
  Disable Slot completed. A failed Disable Slot, a vanished controller
  or a Configure Endpoint whose completion never came **quarantines**
  them instead: leaked on purpose and counted in one WARN, because a
  recycled frame would take a late DMA. An Address Device that timed
  out or was refused **parks** the record (in use, `gone`, pages
  intact) until the caller's Disable Slot — `XhciPortDetach` on the
  reattach path, `DisableSlotAndRetireParked` on the hub-child path —
  frees the pages when it completes and quarantines them when it
  fails. Pages the controller never saw (allocation /
  32-bit-address failure, command never reached the ring, Configure
  Endpoint refused) are freed on the spot. The HID poll task is
  quiesced first: `HidRouteCompletion` runs under `HidConsumerClaim`
  (the record's `hid_busy` flag plus a `gone` / generation re-check),
  and `ResetDeviceState` takes `hid_busy` before it wipes the record,
  so a report read or TRB re-queue never lands in a freed frame.
  `XhciShutdown` / `XhciRestart` retire every live device the same way
  (class detach callbacks, then `TeardownDeviceState`): pages are freed
  for a controller that latched HCH and quarantined otherwise. GAP: the
  controller-wide frames (DCBAA, command / event ring, ERST, scratchpad
  array) still leak across a restart. `test_xhci_lifecycle_w3sc2` (real
  `xhci_enum.cpp`) runs 100 attach/detach cycles with a counting
  allocator and pins every path, including a HID completion held in
  flight across `XhciPortDetach` and the hub Configure Endpoint
  failure paths.
- **Configure-endpoint callers are serialised against teardown.**
  `XhciConfigureBulkEndpoint` / `InterruptIn` / `InterruptOut` write
  the input context and store a ring into the record with no EP0 claim
  and no `gone` re-check after the slot lookup. They are safe only
  because CDC-ECM, RNDIS and btusb call them under their lifecycle
  mutex, which their detach callbacks take before `XhciPortDetach`
  frees the record's pages, and the HID interrupt-OUT path runs on the
  enumeration / hotplug task itself. A new caller needs the same
  serialisation (contract in `xhci.h`).
- **Device tokens.** `XhciDeviceToken(slot)` names one device
  incarnation: its `g_devices` index + 1 and that entry's monotonic
  `device_gen` (`XhciMakeDeviceToken`). `ResetDeviceState` advances the
  generation on every detach, shutdown and re-allocation, so a token
  never matches a later device that reuses the slot id. Class drivers
  bind to the token and `XhciPortDetach` hands each of them
  (`CdcEcmDetachDevice`, `RndisDetachDevice`, `BtusbDetachDevice`) the
  retired token plus whether the slot's DMA was released, after Disable
  Slot and before the record is reset. GAP: every public xHCI call is
  keyed by slot id alone, so with two controllers the same slot id can
  name two devices; a token check then fails closed on the second
  controller's device instead of reaching the wrong one — revisit with a
  (controller, slot) handle in the public API.
- **Hubs.** The hub status-change interrupt-IN ring is recorded in the
  hub's interrupt-IN slot once Configure Endpoint succeeds, so detach
  frees it. GAP: it is never primed or polled, so a device plugged into
  a downstream hub port after the initial scan is not seen (a root-port
  detach still tears the subtree down) — revisit with a per-route-string
  downstream detach/reattach path and a QEMU `device_add` hub-port smoke.
- The per-controller event task (`HidPollEntry`, `xhci_init.cpp`) runs
  for **every** initialised controller, not only those with a HID
  device at boot — bulk / interrupt waiters only read the side cache,
  so a USB-Ethernet-only controller needs it too. It drains the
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
adapters. Class requests go to the communication interface named by
the CDC Union descriptor (fallback `data_iface - 1` with a one-time
WARN for devices without one).

GAP: probe is manual (`CdcEcmProbe()` from the shell's network
commands) — no hot-plug auto-probe yet.

## RNDIS

`kernel/drivers/usb/rndis.cpp`.

Remote Network Driver Interface Specification — Microsoft's USB
ethernet protocol. Control plane (initialize / set OID / query OID)
works; each reply is checked against the bytes actually received.
INITIALIZE advertises the 2 KiB RX buffer actually posted, and TX is
bounded by the smaller of that buffer and the device's MaxTransferSize.
Bulk RX delivers every `RNDIS_PACKET_MSG` per bulk transfer through
`rndis_rx.h`, which bounds every device-supplied length by subtraction
(a `msg_len` near 2^32 can no longer wrap the record bound).

Both USB NIC drivers (CDC-ECM, RNDIS):

- bind the highest free net-stack slot (`usb_net.h`; PCI NICs fill
  slots from 0) and check the result, so two USB NICs never share a
  slot;
- serialise TX with a sleeping mutex and never rewrite the TX buffer
  while a timed-out bulk-OUT TRB may still read it (the frame is
  dropped until that TRB's completion is reaped, with one WARN when
  the transfer first times out). GAP: no Stop Endpoint / Set TR Dequeue
  reclaim — a bulk-OUT TRB that never completes (or whose completion
  was evicted from the side cache) keeps TX down until re-probe;
- free a half-allocated DMA buffer pair on bring-up failure;
- bind to the xHCI device token they brought up through a
  `UsbClassGate` (`usb_class_gate.h`): every TX and RX step runs
  between `UsbClassGateEnter` / `Leave`, and Enter fails once the gate
  is closed or the slot names another incarnation, so a stale binding
  never reaches a device that reused the slot id;
- tear down on hot-unplug: the detach callback (under a lifecycle mutex
  shared with probe) closes the gate and waits — at most
  `kUsbClassGateDrainTicks` (5 s) — for the single RX task and any TX
  to leave the xHCI calls (a worker still inside after that is stuck in
  an upper-stack callback: WARN, its buffers are quarantined, and the
  next probe refuses to bind until the gate goes idle), unbinds the owned stack binding
  (`NetStackUnbindInterface`; a drain that times out keeps the receipt
  and the next probe retries before binding anything new), and frees
  the DMA pair when the controller dropped the slot or quarantines it
  otherwise. A binding reset under the driver without a detach (xHCI
  shutdown / restart) is found by the next probe and retired with its
  buffers quarantined. The RX task is spawned once and reused across
  re-probes. `test_usbnet_w3c4` pins all of it.

GAP: probe is manual (`RndisProbe()`) — no hot-plug auto-probe yet.

## Known Limits / GAPs

- **MSC (mass-storage class) not wired.** The class
  driver exists (`kernel/drivers/usb/msc_scsi.cpp`, registered in the
  class table via `MscProbe`) with live CBW/CSW + SCSI CDB builders
  and response parsers, and xHCI now exposes bulk transfers, but no
  Bulk-Only Transport driver drives them or registers a block device,
  so `MscProbe` refuses the attach (STUB). USB sticks are therefore
  not bootable as system disks today.
- **No isochronous transfers.** USB Audio (UAC1/2), UVC and the
  Bluetooth SCO path stop at planners: `UsbAudioHasActiveOutput()`
  reports a registered device (STUB), but nothing drains its PCM ring.
- **Hot-plug after boot** is only exercised on root ports (heartbeat
  `XhciHotplugPoll`); downstream hub ports are not polled (see Hubs
  above).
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
