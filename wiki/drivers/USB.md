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
- Bulk-transfer API shared with class drivers. `XhciBulkSubmitChainByToken`
  queues a list of physical segments as one transfer (chained TRBs, one
  doorbell, one completion). It never spans the ring's Link TRB: it stops
  there and reports how many bytes it queued.
- **Event routing (`xhci_event.cpp`).** Every consumer of interrupter
  0's event ring pops through `EventRingPopRouted`: under `evt_lock` it
  hands the event to the caller if the caller's claim accepts it, and
  otherwise parks Transfer Events **and Command Completion Events** in
  a shared side cache before the lock drops. So a runtime Configure
  Endpoint / Disable Slot never loses its completion to the poll task,
  and an event earlier in ring order is always parked before anyone can
  see a later one. The cache holds `kTrbEventCacheSlots` (64) entries
  for all controllers and evicts the **oldest** when full (WARN on the
  first eviction, DEBUG after). Pointer-less Transfer Events (isochronous
  Ring Underrun/Overrun with TRB pointer 0) and isochronous events targeting
  a non-IOC TRB or out-of-ring pointer are dropped before stashing
  (`IsochEventIsOrphan`) so they never evict live HID/bulk/btusb completions.
- **TRB slot reuse.** Rings wrap, so a slot's address comes round
  again (every 255 commands on the command ring). Every submitter —
  `SubmitCmd` under `cmd_lock`, the three EP0 control paths, the bulk
  and interrupt submits, `HidEnqueueNormalTrb` — drops any cached
  completion for the address it is about to hand the controller before
  ringing the doorbell, so a late completion of a timed-out earlier
  command or transfer can't satisfy the new waiter.
- **Hand-over to the controller.** `EnqueueRingTrb` stores the cycle bit
  (also the one of the Link TRB) and `RingDoorbell` the doorbell with
  release order (`AtomicStoreReleaseU32`), after everything the controller
  may read once it sees them. On x86-64 that is the same plain store; it
  also lets a host test play the controller on a second thread under the
  thread sanitizer without a suppression. Such a double loads the cycle bit
  or the doorbell with acquire order before it reads anything else.
- **Control-IN length.** The Data Stage TRB carries ISP, so a short
  reply posts its residual; `XhciControlInActual` reports the bytes
  received and `XhciControlIn` zero-fills the rest of the caller's
  buffer instead of copying stale scratch bytes.
- **Timed-out Configure Endpoint** keeps its transfer ring (one page
  leaked): the controller may have accepted the command and own it.
- **Disable Slot** (`XhciDisableSlot`) zeroes `DCBAA[slot]` only on a
  Success completion; on timeout / failure the slot stays enabled with
  its contexts in place, detach logs a WARN instead of "cleanly", and
  (unless the controller itself vanished) `XhciRequestControllerReset`
  posts a restart request. The `xhci-reset` task (spawned once by
  `XhciInit`) polls every 0.5 s and runs `XhciRestart`, which halts every
  controller and so retires the stuck slot: at most
  `kXhciMaxAutoResets` (3) per boot and 5 s apart (`XhciAutoResetDecide`
  in `xhci_frames.h`; a request inside the spacing stays pending). GAP:
  past the budget the slot stays enabled until a manual fault-domain
  restart or reboot. `XhciInit`, `XhciShutdown`, `XhciRestart` (one
  continuous lock hold across shutdown + init), `XhciPortDetach`,
  `XhciPortReattach`, and `XhciHotplugPoll` are all serialised by
  `g_xhci_life_mutex`, since the fault domain, reset task, and hotplug
  poller can otherwise race controller/port lifecycles.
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
  for a controller that latched HCH and quarantined otherwise. During
  shutdown, `XhciShutdownLocked` validates `h.mmio_size`, `CAPLENGTH`,
  `USBCMD != kXhciMmioGone`, and `RTSOFF` against the capped BAR0 aperture
  (`XhciMappedMmioBytes`/`XhciCapLenValid`/`XhciRtsOffValid`, matching
  `InitOne`) before writing operational or interrupter-0 registers, and
  latches `halted[i]` only after `intr0` zeroing completes — surprise
  removal or corrupt capability offsets abort cleanly without out-of-bounds
  writes and quarantine the controller's frames. Transfer pollers
  (`XhciBulkPoll*`, `XhciInterruptInPoll*`, `XhciInterruptOutPoll*`) hold
  their matching endpoint spinlock while computing transferred bytes,
  re-check `device_gen` across sleep ticks, and reject out-of-range or
  misaligned TRB pointers (`ComputeTransferBytesLocked`, never falling back
  to ring slot 0). Host coverage: `tests/host/test_xhci_dp_s18.cpp`. The
  controller-wide frames InitOne records on `ControllerInfo` (DCBAA,
  command / event ring, ERST, scratchpad array and buffers) follow the
  same rule after the device loop (`ReleaseControllerFrames`, visitor
  `XhciControllerFramesForEach` in `xhci_frames.h`); before that,
  shutdown waits (at most 2 s) for each `xhci-hid-poll` task to leave its
  loop (`PollTaskArg::running`), and a task that does not leave keeps its
  controller's frames, per-device pages, and `g_poll_rt[c]` slot
  quarantined (skipped on re-init so the stuck poller cannot UAF).
  With MSI-X bound the task sleeps until the interrupt, with a 1 s safety
  timeout ([shared gate](Virtio.md#idle-sleep-of-the-interrupt-driven-tasks)).
  A pass that popped nothing writes ERDP back with Event Handler Busy set
  (`XhciRearmEventInterrupt`): the controller raises no further interrupt
  until that bit is cleared, and another consumer may have popped the event.
  `xhci-restart-selftest` on the cmdline restarts once after bring-up and
  checks every recorded frame came back and the frame-allocator delta
  matches (`[xhci-restart-selftest] PASS freed=N`;
  `tools/test/xhci-restart-smoke.sh`).
  GAP: the MSI-X vector `XhciBindMsix` binds is allocated again on every
  re-init (bounded by the restart budget). Host test
  `test_xhci_controller_frames`. `test_xhci_lifecycle_w3sc2` (real
  `xhci_enum.cpp`) runs 100 attach/detach cycles with a counting
  allocator and pins every path, including a HID completion held in
  flight across `XhciPortDetach` and the hub Configure Endpoint
  failure paths.
- **Endpoint reclaim (`XhciEndpointRecover`, `xhci_ep_recover.{h,cpp}`).**
  Turns a bulk or interrupt-IN endpoint whose transfer never completed
  (device NAKs forever, or its completion was evicted from the side
  cache) or failed (stall / babble, endpoint Halted) back into a Stopped
  endpoint whose TR Dequeue Pointer is the driver's enqueue position.
  The order is driven by command completion codes and never reads the
  output context: Stop Endpoint first; Reset Endpoint only when Stop
  returns Context State Error (Halted or already Stopped); Set TR
  Dequeue last. Afterwards the Stopped event Stop posts for the abandoned
  TD (and any Stopped-Length-Invalid at the new dequeue) is dropped from
  the side cache, and when the endpoint had Halted a
  `CLEAR_FEATURE(ENDPOINT_HALT)` resets the device-side halt and toggle.
  `true` means the controller no longer owns the abandoned buffer (note:
  if `was_halted` is true and `device_halt_cleared` is false, the device
  side still needs `CLEAR_FEATURE(ENDPOINT_HALT)`). GAP: when a reclaim
  command itself fails or times out the endpoint is left unrecovered (if
  Stop Endpoint succeeded before Set TR Dequeue failed, `failed_stage == 3`,
  the host endpoint may now be Stopped); callers keep recovery pending and
  retry before submitting another TRB; there is no controller-reset
  escalation. Boot self-test `[xhci-eprecover-selftest]`; host test
  `test_xhci_ep_recover` (real ring / event / xfer / control TUs over a
  fake command and event ring).
- **Control transfers (`xhci_control.cpp`) leave EP0 usable.**
  `WaitControlTd` ends when the Status Stage completes, when an earlier stage
  fails (the controller then names that stage's TRB and halts EP0), or at once
  when the device is gone, so a detach is not held up by the caller's
  device-operation pin. After a failed or unanswered transfer `Ep0Recover` runs
  the same Stop / Reset Endpoint / Set TR Dequeue sequence on DCI 1 before the
  call returns. A failed recovery is kept in `ep0_recover_pending`, and the next
  transfer retries it before it queues anything. While a device is being
  enumerated `Ep0GivenUp` stops asking it after 3 unanswered transfers, or 1 for
  a hub, because every one costs a full busy-wait with the xHCI life lock held;
  refused requests do not count, and a hub that answers its hub descriptor
  starts from zero. GAP: no `CLEAR_TT_BUFFER` for a full- or low-speed device
  behind a high-speed hub. Host tests: `test_xhci_ep0_robust`,
  `test_xhci_keyboard_ep0`.
- **Configuring an endpoint needs the input context
  (`InputContextScope`, `xhci_xfer.cpp`).** Every device has one input-context
  page. The bulk, interrupt-IN, interrupt-OUT and isochronous configure calls
  and `XhciDropIsochEndpoint` hold `DeviceState::ctx_in_use` from before they
  build the page until the command has completed and the endpoint is recorded,
  so class drivers in different tasks cannot rebuild it under a queued
  command. Waiters sleep, and leave with `false` once the device or controller
  is gone. The device-operation pin keeps the record and its pages alive for
  the whole call. Enumeration builds the page without the scope: it is the
  only user until `XhciEnumerationFinished`. Host test: `test_xhci_isoch`.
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
compositor's focused window. Caps Lock toggles the latch all local keyboards
share, and `XhciKeyboardsSetLeds` sends its light to every USB keyboard
([Input](Input.md#caps-lock-and-keyboard-lights)). The report goes to the
interface that has the keys, with the report ID, bit and length its descriptor
declares (`HidExtractKeyboardLayout`); a boot-protocol keyboard gets the fixed
one-byte report. A keyboard that shows the state already gets nothing, and one
that refuses the report with a STALL is not asked again.

The configuration parsers for boot HID, mass storage and hubs skip an endpoint
descriptor whose endpoint number is 0: that is the default control endpoint, and
configuring it as an interrupt or bulk pipe would take EP0 away from the device.
Host test: `test_xhci_hid_composite`.

## USB tablet and other absolute pointers

An Input item without the Relative flag carries a position. `hid_rust` reports
the flag and the logical range of each axis; `xhci_input.cpp` scales the value
to 0..65535 and marks the packet absolute
([Input](Input.md#absolute-pointers)). A report outside the logical range
(null state) or too short moves nothing. Covers QEMU's `usb-tablet` and
devices whose top collection is Mouse; digitizer collections are declined.

## CDC-ECM

`kernel/drivers/usb/cdc_ecm.cpp`.

USB Communications Device Class — Ethernet Control Model. Presents a
USB device as a netif via the kernel net stack. Used by USB Ethernet
adapters. Class requests go to the communication interface named by
the CDC Union descriptor (fallback `data_iface - 1` with a one-time
WARN for devices without one).

One device at a time; it starts by itself (see
[Automatic binding](#automatic-binding-network-and-bluetooth)).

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
- serialise TX with a sleeping mutex; a bulk-OUT that times out or
  fails (stall) is reclaimed with `XhciEndpointRecover` and its frame
  dropped, so the next frame goes out at once. When the reclaim fails
  (or `CLEAR_FEATURE(ENDPOINT_HALT)` fails on a halted endpoint), TX stays
  paused and later frames are dropped without submitting until recovery
  (or a clean Success/Short-Packet reap of a still-running timed-out TRB)
  succeeds; a delayed error completion for a timed-out TRB still requires
  recovery. An error completion on the bulk-IN RX pump is reclaimed before
  the next submit, and a failed RX recovery holds off resubmission until
  recovery succeeds;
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
  buffers quarantined. A detach of a device the driver has nothing to do with
  returns before the mutex (`MayInvolveDevice`), so unplugging a mouse does not
  wait for an adapter that is still being brought up. The RX task is spawned once and reused across
  re-probes. `test_usbnet_w3c4` pins all of it.

## Automatic binding (network and Bluetooth)

`kernel/drivers/usb/usb_class_bind.{h,cpp}`.

A USB network adapter, a tethered phone or a Bluetooth adapter starts by
itself, at boot and on hot-plug:

- `UsbClassMatchConfig` reads the configuration descriptor enumeration has
  just fetched and names the one driver that can run the device: CDC-ECM
  (control interface 02/06, address descriptor, data endpoints on alternate
  setting 1), RNDIS (02/02/FF, EF/04/01 or E0/01/03) or btusb (E0/01/01 with
  bulk and event endpoints). NCM, modems, vendor-specific adapters and hubs
  are not matches. `DeviceState::class_driver` keeps the answer.
- The `usb-bind` task calls that driver's `*ProbeDevice(token)`; no control
  transfer goes to any other device. The task is created when the first such
  device appears and then sleeps until the next one.
- Enumeration owns a device until `XhciEnumerationFinished` marks it
  (`DeviceState::enumerated`): at the end of `InitOne`, and at the end of a
  port re-attach for the device and everything behind it. Before that
  `XhciDeviceClassDriver`, `XhciDeviceHasMassStorage` and
  `XhciKeyboardsSetLeds` skip the device and the public control transfers
  refuse it, because enumeration's own transfers do not take `Ep0Scope`. A new
  enumeration path must end with that call.
- **Sign-in screen:** while it is up (also when the PC is locked) no new device
  starts. It waits without using up an attempt and starts right after the
  sign-in. A running adapter keeps running, and an image without a sign-in
  starts devices at once.
- Devices present at power-on bind when boot has finished: the boot self-tests
  use fixed interface slots. A failed bring-up
  is retried after 1, 2, 4 and 8 s, counted from the end of the attempt, and
  then given up until the device is
  plugged in again. A second device for a busy driver takes over when the
  first leaves.
- `[usb-bind] rndis online` on the serial log and a "USB network adapter ready"
  notice on the desktop mark success. `usbnet probe` and `bt probe` still try
  every device by hand.
- **Default route:** the interface slot is the metric. PCI NICs fill slots
  from 0, USB NICs from the top, and the lowest slot with a lease carries the
  default route and DNS. A USB NIC is the way out only while no PCI NIC has a
  lease.
- **What a USB lease can and cannot capture:** a neighbour match beats every
  gateway, and whoever plugs the adapter in runs its DHCP server. While a
  built-in NIC has a gateway, a USB NIC (with a static address too) is therefore
  chosen only for targets that are both in its subnet and in a private (10/8,
  172.16/12, 192.168/16), link-local or carrier-grade NAT range
  (`net/removable_iface.h`, `Ipv4ConfigForTargetRead`). The built-in NIC's own
  gateway and DNS server are never among them, so name lookups stay on the
  built-in network. The DHCP client refuses a lease wider than /8 on every NIC.
  Limit: any other private address behind the built-in gateway, such as a file
  server in another office subnet, goes to the USB NIC when its lease covers it.

GAP: a device that also has an audio, HID or storage function is not bound
automatically, because that function already selected the configuration.

Tests: `test_usb_class_match`; `tools/test/usb-net-hotplug-smoke.sh`
(`USBNET_COLD=1` for an adapter present from power-on, `USBNET_BOOTS=N`)
checks the lease and that the e1000e still answers; `USBNET_SIGN_IN=1` checks
that nothing starts at the sign-in screen. `test_xhci_lifecycle_w3sc2` checks
that no driver is offered a device enumeration still talks to. Bluetooth is covered by
the host test only: QEMU has no Bluetooth adapter.

## Known Limits / GAPs

- **USB mass storage is Bulk-Only only.** Sticks and USB disks bind
  through the `usb-msc` worker and register as `usbmscN` block devices
  ([USB Mass Storage](USB-Mass-Storage.md)); the worker finds them with
  `XhciSlotHasMassStorage` (the enumerator's `msc_ready` flag). UAS
  devices run over their alt-0 BOT interface (no xHCI stream contexts),
  and only LUN 0 of a direct-access device is bound.
- **Isochronous transfers (`xhci_isoch.cpp`, `xhci_isoch_encode.h`).**
  Unified IN + OUT isochronous transfer surface (`XhciSetInterface{,ByToken}`,
  `XhciConfigureIsochEndpoint{,ByToken}`, `XhciDropIsochEndpoint{,ByToken}`,
  `XhciIsochSubmit{,ByToken}`, `XhciIsochPoll{,ByToken}`) using single-burst
  `SIA=1` Isoch TRBs, `CErr=0`, Interval in EP Context DW0 bits 23:16, Max
  ESIT Payload Lo/Hi, drop-endpoint Input Contexts (`D[dci] | A0`), and
  in-order TD retirement (`XhciIsochRetireCount`). Drives USB Audio playback
  (`usb_audio_isoch.{h,cpp}`, verified via `tools/test/usb-audio-isoch-smoke.sh`)
  and Bluetooth SCO voice (`btusb` interface 1). GAP: Frame-ID scheduling,
  SuperSpeed companion `bMaxBurst`/`Mult`, USB Audio capture (isoch IN), and
  UVC camera streaming remain deferred.
- **Hot-plug after boot** is only exercised on root ports (heartbeat
  `XhciHotplugPoll`); downstream hub ports are not polled (see Hubs
  above).
- **No xHCI suspend / resume.**

## Wave 23 xHCI Quirks, UAS & PTP Touchpad

- **xHCI 1.0–1.2 Controller Quirks & Composite HID (`xhci_quirks.h`, `xhci*.{h,cpp}`):** Adds `XhciControllerFamily` quirks (Intel port routing, AMD port power stabilize, warm reset fallback, Renesas reset delay) and composite HID interface depth (`kMaxHidInterfacesPerPort = 8`).
- **USB Attached SCSI & Touchpad PTP (`uas.h`, `touchpad_ptp.{h,cpp}`):** Adds freestanding UAS wire codec (`uas::CommandIu`/`SenseIu`/`ResponseIu`) and an I2C-HID/USB PTP touchpad codec, bridge and boot self-test; no USB or I2C transport feeds it (`TouchpadPtpSelfTest`, wired in `boot_bringup.cpp`; `test_xhci_hw_wave23`, `test_usb_storage_bt_wave23`; host unit-tested and QEMU-smoke exercised only, unverified on physical silicon pending bare-metal boot).

## Related Pages

- [Driver Overview](Driver-Overview.md)
- [Networking Drivers](Networking-Drivers.md) — CDC-ECM and RNDIS feed
  the net stack
- [Input](Input.md) — HID boot keyboard
- [Live Internet Verification](../networking/Live-Internet.md)
