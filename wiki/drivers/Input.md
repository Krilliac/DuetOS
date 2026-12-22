# Input

> **Audience:** Driver authors, compositor / shell authors
>
> **Execution context:** Kernel — IRQ for key/button events
>
> **Maturity:** PS/2 v0 + USB HID boot keyboard v0 + Bluetooth HID
> keyboard v0 (decode path; transport driver pending)

## Overview

DuetOS routes input events from the device drivers through a small
input subsystem into the kernel shell and the focused compositor
window.

```
[ HW: PS/2 controller / USB keyboard / BT keyboard / virtio-input ]
        |  IRQ / poll
[ Driver: ps2 / xhci+hid / bluetooth (L2CAP→ATT-HOGP|HIDP) / virtio ]
        |
[ Boot-report decoder ]            kernel/drivers/input/hid_keyboard.{h,cpp}
        |   (USB + Bluetooth — one usage→KeyEvent table;
        |    PS/2 + virtio-input share the active scancode keymap)
[ Input event queue ]              kernel/drivers/input/ (KeyboardInjectEvent)
        |
[ Kernel shell + Compositor focused window ]
```

PS/2 feeds the queue through its scancode decoder; USB HID and
Bluetooth HID both feed it through the shared boot-protocol decoder
in `kernel/drivers/input/hid_keyboard.{h,cpp}`; virtio-input
([`kernel/drivers/virtio/virtio_input.cpp`](../../kernel/drivers/virtio/virtio_input.cpp))
feeds it from a polled eventq, translating Linux evdev keycodes
through the same active PS/2 scancode keymap (the AT-block evdev
codes ARE set-1 scancodes). All paths land identical
press/release/modifier semantics and honour a runtime layout
switch regardless of which bus carried the key.

## Built-in touchpads (HID over I2C)

Unverified on silicon: no emulator models such a device. Host tests
`i2c_hid` (register-level fake controller and touchpad) and `i2c_hid_acpi`
(real AML interpreter over a synthetic namespace) cover it.

| File (`kernel/drivers/`) | Job |
|---|---|
| `input/i2c_hid_acpi.cpp` | Finds `PNP0C50` / `ACPI0C50` devices: `_STA`, address and controller from `_CRS`, descriptor register from `_DSM` |
| `pci/smbus_i2c.cpp` (`DwI2cMaster`) | Polled DesignWare I2C master with an address allow-list ([Hardware Safety](../security/Hardware-Safety.md)) |
| `input/i2c_hid.cpp` | Descriptor, power on, reset, report descriptor, finger-report mode, input reports |
| `input/touchpad_pointer.cpp` | Gesture actions and the pad's button to mouse packets; not tied to a bus |
| `input/i2c_hid_task.cpp` | The `i2c-touchpad` task: opens the controller, polls every 10 ms in use and every 40 ms when idle, parks for suspend. The loop itself is `I2cHidTouchpad::Run` |

One finger moves the pointer, a tap is a left click and a two-finger tap a
right click, two fingers scroll. Pressing the pad holds the left button, or
the right one with two fingers down.

- `i2ctouchpad=off` on the boot command line (or `hw-safe=1`) turns it off.
- A machine whose ACPI tables name no such device logs one line. No I2C
  transfer is made there and no controller register is written; the boot probe
  (`SmbusI2cProbe`) only reads.
- A touchpad whose report has fewer finger slots than there are fingers on the
  pad sends one frame as several reports with the same scan time (hybrid
  reporting). `PtpFrameAssembler` (`input/touchpad_hid.h`) puts them together;
  gestures see complete frames only, and a frame that lost a report is dropped.
- While the pad is in use (until one second after the last report) a pass reads
  every pending report, up to 10, and waits for the bus with the CPU held:
  sleeping a tick per report would fall behind a pad that sends 125 frames a
  second. Cost, computed by the host test for a 40-byte report at 400 kHz (0.8 ms
  per read) and not measured on hardware: about 18 % of one CPU with one
  finger, 27 % with two and 53 % with five fingers on a pad with a single
  finger slot; a slower bus costs more. An untouched pad costs next to nothing.
- Controllers: Intel and AMD PCI functions, and the memory-mapped `AMDI0010`,
  `AMD0010`, `INT33C2/3`, `INT3432/3`.
- Not done: the device's GPIO interrupt, three-finger and pinch gestures, a
  fallback to plain mouse reports, and laptops whose firmware needs `_INI` or
  `_OSI` first ([ACPI](../kernel/ACPI.md#known-limits--gaps)).

## PS/2 Keyboard v0

`kernel/drivers/input/ps2/`.

- Legacy 8042 controller IRQ-driven path.
- Scancode -> keycode translation with the standard set-2 mapping.
- The first end-to-end IRQ-driven driver in the kernel (predates xHCI).

Used as the default input device when `-machine` doesn't expose USB
HID (e.g. some legacy QEMU configurations).

The PS/2 driver also runs an in-driver scan-code-set-1 → ASCII
translator over the existing raw byte ring. `Ps2KeyboardReadChar`
drains scan codes in task context, handles make/break edges, tracks
LShift/RShift + Caps Lock, consumes 0xE0-prefixed extended scans
silently, and returns only on a real press resolving to a printable
US-QWERTY character. Modifier state is kept per physical key
(`Ps2ModifierState`, `kernel/drivers/input/ps2_modifiers.h`: left and
right Shift, Ctrl, Alt, Meta each have a bit), so releasing one Shift
while the other is still held leaves Shift on (B43; host test
`tests/host/test_lg_ps2_modifiers.cpp`). `Ps2KeyboardReadEvent` reserves
Ctrl+Alt+Del as the Secure Attention Key for every keyboard that feeds it
(see [RBAC and Elevation](../security/RBAC-and-Elevation.md#secure-attention-key-ctrlaltdel)). The raw scan-code ring enforces a single-producer /
single-consumer SMP invariant: the IRQ writes only `g_ring_head`,
task-context readers write only `g_ring_tail`, and overflow drops the
incoming (newest) scan code rather than advancing `g_ring_tail` from
IRQ context. The IRQ path and `Ps2KeyboardRead` (raw bytes, single-reader
with `Cli()` check-then-block handoff) remain untouched for any future
consumer that needs set-2 decoding, debugger-side view, or alternate
keymap.

### Auto-repeat suppression is VirtualBox-only (F-002)

The kbd-reader task (`kernel/core/boot_tasks.cpp` `KbdReaderTask`)
carries a software auto-repeat suppressor: when the *same* key is
re-pressed within ~100 ms of its own release, the press is treated as
host-driven auto-repeat and eaten. This is needed **only under
VirtualBox**, which ACKs the `0xF3` typematic-rate command (1 s delay,
2 cps) but ignores it, driving repeat from the host as make+break pairs.
On QEMU, KVM, VMware, and real hardware the `0xF3` command genuinely
disables host auto-repeat, so there is nothing to suppress.

The suppressor's release→re-press heuristic *cannot* distinguish VBox
auto-repeat from a fast legitimate same-key burst (automation `sendkey`,
or a fast typist). Running it on every host therefore dropped genuine
keys: typing "peek" fast came out "PEK", and a multi-press start-menu
nav landed rows short and opened the wrong app. The fix gates the whole
suppressor on `arch::HypervisorInfoGet().kind == HypervisorKind::VirtualBox`
(`vbox_auto_repeat`). Everywhere else, every press is delivered verbatim.

## USB HID Boot Keyboard

xHCI interrupt-IN poll (`kernel/drivers/usb/xhci_init.cpp`
`HidPollEntry`).

- 8-byte boot-protocol HID report handed to the shared decoder
  `duetos::drivers::input::HidKeyboardDiffAndInject`
  (`kernel/drivers/input/hid_keyboard.{h,cpp}`).
- Routes events into the same queue PS/2 uses.
- A report whose key slots are all `0x01` (ErrorRollOver: more keys held
  than the keyboard can report) describes no key state. The boot path
  (`HidKeyboardBootReportStep`) and the Bluetooth HID path emit nothing
  for it and keep the previous report, so held keys are not released and
  re-pressed around it (B42; host test `tests/host/test_lg_hid_rollover.cpp`).
- Delete Forward (usage `0x4C`) is `kKeyDelete`. Keypad . / Del (usage
  `0x63`) is injected as `kKeyKeypadDelete`, which only the Secure
  Attention filter resolves (the chord's Delete with Ctrl+Alt held, no key
  otherwise, as on PS/2), so a USB or Bluetooth keyboard can raise
  Ctrl+Alt+Del (host test `tests/host/test_lg_hid_sak.cpp`).
- `Ps2KeyboardReadEvent` serves the inject ring and the PS/2 scan-code
  ring in turn while both hold data, so neither source can hold off the
  other (host test `tests/host/test_lg_ps2_inject_fairness.cpp`).

## USB HID Gamepad

`kernel/drivers/input/hid_gamepad.{h,cpp}` + the xHCI enumeration/
poll path (`kernel/drivers/usb/xhci_descparse.cpp`, `xhci_enum.cpp`,
`xhci_init.cpp`). Wired end-to-end as of 2026-08-05.

Gamepads are report-protocol HID devices (subclass 0, protocol 0),
so the interface descriptor alone cannot identify them. The wiring
is a two-stage claim: `ParseConfigForHidBoot` marks any non-boot HID
interface as a gamepad CANDIDATE (capturing the interrupt-IN
endpoint + Report-descriptor length), and `BringUpHidGamepad`
confirms the candidate at bring-up by fetching
`GET_DESCRIPTOR(Report)` and running `GamepadExtractLayout`, which
binds only devices whose top-level usage classifies as
Gamepad/Joystick — a consumer-control or digitizer interface lands
as a candidate and is cleanly declined, allocating no rings and no
slot. A confirmed pad enters the 4-slot XInput-shaped state table
via `GamepadConnect` (state/capabilities structs are
layout-asserted against `XINPUT_GAMEPAD` / `XINPUT_STATE` /
`XINPUT_CAPABILITIES`), and the xHCI poll task routes its
interrupt-IN reports through `GamepadInjectReport`, where the
layout stored at connect time does the per-field decode.
`XhciShutdown` disconnects the slots, so a shutdown/restart cycle
never leaves the connected mask advertising a pad whose endpoint is
gone. Host-tested (`tests/host/test_hid_gamepad.cpp`, which also
runs the driver's own `GamepadSelfTest`); the boot selftest is the
gamepad-candidate arm of `XhciDescriptorSelfTest`, which runs at
`XhciInit`.

Composite HID devices are claimed per-interface. A `PortRecord`
carries `hid_ifaces[kMaxHidInterfacesPerPort]` (cap 8) in
descriptor order rather than a single first-match claim, so a
gaming keyboard whose consumer-control interface precedes its boot
keyboard — the shape real hardware ships — yields both, each with
its own interrupt-IN endpoint, Report-descriptor length and
interval. The array lives in a `constinit` per-controller table, so
enumeration touches no allocator. Alternate settings are skipped,
a repeated `bInterfaceNumber` does not double-claim, and an
interface with no usable interrupt-IN endpoint is dropped.
`hid_keyboard` / `hid_mouse` / `hid_gamepad` remain as aggregates
over the array for consumers that only need "is there one behind
this port". Host-tested by
`tests/host/test_xhci_hid_composite.cpp`. GAP: interfaces past the
cap of 8 are counted in `hid_ifaces_dropped` and logged rather than
bound — revisit if hardware appears with more than eight HID
interfaces on one device.

The consumer side landed the same day. `SYS_GAMEPAD_STATE` (230)
copies a fixed 44-byte `GamepadStateWire` — the slot's
`XINPUT_STATE` image, its `XINPUT_CAPABILITIES` image, a connected
flag, and the connected-slot bitmask — out to a caller holding
`kCapInput`, staged on the kernel stack and delivered in one
`CopyToUser`. The guest supplies only a slot index and a buffer
whose size must equal the wire size exactly; there is no write arm,
so ring 3 can read pad state but cannot inject reports. A
disconnected slot is not an error — it returns `connected = 0` with
zeroed pad state. `userland/libs/xinput1_4/xinput1_4.c` maps that
wire to `XINPUT_STATE` / `XINPUT_CAPABILITIES`.

**Rumble & Force-Feedback (Wave 5):** `ParseConfigForHidBoot` also captures any
optional Interrupt-OUT endpoint on gamepad interfaces (`kEpTypeInterruptOut = 3`);
`BringUpHidGamepad` configures it before priming the IN ring and binds a per-slot
rumble sink (`GamepadBindRumbleSink` / `GamepadSetRumble`) backed by
`XhciSendHidOutputReport` (Interrupt-OUT when present, else EP0 HID `SET_REPORT`
with EP0 completion recovery). `SYS_GAMEPAD_RUMBLE` (`234`, statically and
dynamically gated on `kCapInput`) accepts `(slot, left_motor, right_motor)`,
dispatches the descriptor-driven or Xbox 360 rumble report outside the slot
spinlock, and backs real `XInputSetState` (`xinput1_4.dll` / `xinput1_3.dll`,
honouring `XInputEnable` mute zeroing) and `dinput8.dll` `IDirectInputEffect`
force-feedback (`CreateEffect` / `EnumEffects` / `SendForceFeedbackCommand`).
See [Roadmap item 22](../reference/Roadmap.md) for the remaining battery-level
plumbing and [Design decision 065](../reference/Design-Decisions.md) for the
gamepad ABI split.

## Bluetooth HID Keyboard

`kernel/net/bluetooth/hid.{h,cpp}`.

- Single ACL ingress `BtHidDeliverAcl` for a (future) btusb/btuart
  transport driver's IRQ path. Performs per-connection L2CAP
  fragment reassembly, B-frame decode, then routes by CID:
  - **BLE HOGP** (CID 0x0004 → ATT): a Handle Value Notification /
    Indication carrying the HID Input report.
  - **Classic HID** (dynamic CID → HIDP): a DATA/Input transaction
    carrying the report.
- The normalised 8-byte boot report (optionally one Report-ID
  prefix byte) goes through the *same* shared decoder USB HID uses
  — one source of truth for usage→KeyEvent, one inject queue.
- Bounded connection table keyed on the 12-bit ACL handle;
  register on connection-up, unregister on Disconnection_Complete.
- End-to-end self-tested at boot (`[bt-hid] selftest pass`):
  synthetic ACL packets for BLE notification, classic HIDP,
  fragmented reassembly, and Report-ID strip, with KeyEvents
  captured (not injected) so the boot input stream stays clean.

The btusb transport driver
(`kernel/drivers/usb/btusb.{h,cpp}`, invoked via the `bt probe`
shell command) is the real producer: it finds the USB Bluetooth
controller, configures the bulk + interrupt-IN endpoints, sends
HCI bring-up commands over EP0, and runs two RX pumps — bulk-IN
ACL into `BtHidDeliverAcl`, and interrupt-IN HCI events into the
diag layer / connection teardown.

GAPs (documented limits, not stubs): no connection manager (LE
scan/connect + SMP pairing + GATT-HOGP discovery — an SMP-gated
frontier), and only the boot keyboard report map is decoded. Once
a link is up the ACL→keystroke path is live and self-tested.

## Mouse

PS/2 mouse handling is wired alongside the keyboard. USB HID mouse is
planned but not yet implemented.

The mouse is a **producer/consumer pipeline with bounded
backpressure**. The IRQ handler (`kernel/drivers/input/ps2mouse.cpp`)
assembles the 3-byte protocol and pushes *decoded* `MousePacket`s
into a 32-slot ring; on overflow it drops the **oldest** packet and
fires a `KLOG_ONCE_WARN` ("mouse packet ring full — consumer too
slow"). The consumer is the `mouse-reader` task
(`kernel/core/boot_tasks.cpp`), which drives all desktop chrome
(focus, drag, resize, menus, tray, scrollbars).

Because chrome interaction can force a full-screen `DesktopCompose()`
and that cannot complete within the ~100 Hz PS/2 packet interval, the
reader **coalesces input** to keep the consume rate decoupled from
the producer rate:

- `AcquireCoalescedPacket()` drains every queued packet per wake,
  folding consecutive **same-button-mask** motion into one packet so
  a single compose covers a whole motion burst. This deliberately
  spans a held-button drag (the mask is constant for the whole drag,
  so no press/release edge is hidden). The first packet whose button
  mask differs is a discrete press/release edge: it is parked and
  replayed on its own next iteration, so the per-edge chrome logic is
  unchanged and no click is ever coalesced away.
- The menu-open hover recompose is gated on `MenuTrackHoverAt()`
  reporting an actual highlighted-row change (a whole-stack
  `HoverSignature`), not raw motion — the cursor sprite itself is
  repainted by `CursorMove()` independently of the compositor, so a
  packet that only jiggles within one row does zero compose work.

Together these are why sustained motion over an open Start menu no
longer overflows the ring. Regression harness:
`tools/test/mouse-menu-lag-repro.sh` (asserts the ring once-warn
never appears under sustained menu-hover motion).

## Compositor Routing

The compositor's focused window receives keyboard + mouse events
via `SYS_WIN_*` message-pump syscalls. The kernel kbd-reader and
mouse-reader in `kernel/core/main.cpp` post `WM_KEYDOWN` /
`WM_SYSKEYDOWN` / `WM_KEYUP` / `WM_SYSKEYUP` / `WM_CHAR` /
`WM_SYSCHAR` (Alt held flips KEYDOWN/KEYUP/CHAR to their SYS
variants and sets lParam bit 29) plus `WM_MOUSEMOVE` (0x0200) /
`WM_LBUTTONDOWN` (0x0201) / `WM_LBUTTONUP` (0x0202) /
`WM_LBUTTONDBLCLK` (0x0203) / `WM_MOUSEWHEEL` (0x020A) to the
focused PE, with client-coordinate lParam packing. The mouse
route consults `WindowGetCapture()` first so a `SetCapture`d
window keeps receiving events after the cursor leaves.
`SetForegroundWindow` plumbs through `SetActiveWindow` →
`SYS_WIN_SET_ACTIVE` → the foreground lock
(`CallerMayActivateLocked`: the caller owns the active window, holds
`kCapInput` or spends its one-shot creation grant) → `WindowRaise`;
a refused call returns NULL and leaves the active window alone. See [Compositor](../subsystems/Compositor.md) §"Window
Chrome Interactions" for the full chrome-press dispatch.

## Known Limits / GAPs

- **No USB HID mouse driver yet.**
- **No raw input** API (`Win32 GetRawInputData`) — the few PEs that
  use it fall back to the message-pump path.
- **Bluetooth connection manager not yet implemented** — the
  btusb transport driver (`bt probe`) brings up the controller,
  pumps ACL into the keyboard stack, and processes HCI events
  (identity stamping, disconnect teardown). What is missing is LE
  scan/connect + SMP pairing + GATT-HOGP discovery, so a real BT
  keyboard can't yet associate on its own — a deliberate SMP-gated
  frontier. Once a link is up the full ACL→keystroke decode is
  live and self-tested. See [Bluetooth](Bluetooth.md#hid-keyboard).
- **No IME / non-Latin layouts** — PS/2 + xHCI HID drivers
  hardcode US layout. See
  [Roadmap](../reference/Roadmap.md#ime--non-latin-input).

## Related Pages

- [Driver Overview](Driver-Overview.md)
- [USB](USB.md)
- [Bluetooth](Bluetooth.md) — HID keyboard upper stack
- [Compositor and Window Manager](../subsystems/Compositor.md)
