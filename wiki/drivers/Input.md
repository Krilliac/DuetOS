# Input

> **Audience:** Driver authors, compositor / shell authors
>
> **Execution context:** Kernel — IRQ for key/button events
>
> **Maturity:** PS/2 keyboard and mouse v0 + USB HID keyboard, mouse and
> gamepad v0 + Bluetooth LE HID v0 (not verified with a real radio)

## Overview

DuetOS routes input events from the device drivers through a small
input subsystem into the kernel shell and the focused compositor
window.

```
[ HW: PS/2 controller / USB HID / Bluetooth HID / virtio-input ]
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

USB (boot report and NKRO), Bluetooth and virtio keyboards deliver through one
step, `HidKeyboardDeliverEvent`: while a kernel-modal prompt captures the
keyboard, a newly pressed ASCII key goes to the prompt only
([`hid_console.h`](../../kernel/drivers/input/hid_console.h)); everything else
goes to `KeyboardInjectEvent`. Remote sessions and the on-screen keyboard inject
directly and never answer a prompt. Host test: `test_hid_nkro_prompt`; contract:
`tools/test/test-guard-prompt-hid-wiring.py`.

## Built-in touchpads (HID over I2C)

Unverified on silicon: no emulator models such a device. Host tests
`i2c_hid` (register-level fake controller and touchpad) and `i2c_hid_acpi`
(real AML interpreter over a synthetic namespace) cover it.

| File (`kernel/drivers/`) | Job |
|---|---|
| `input/i2c_hid_acpi.cpp` | Finds `PNP0C50` / `ACPI0C50` devices: `_STA`, address and controller from `_CRS`, descriptor register from `_DSM` |
| `pci/smbus_i2c.cpp` (`DwI2cMaster`) | Polled DesignWare I2C master with an address allow-list ([Hardware Safety](../security/Hardware-Safety.md)). Each polling pass tells the caller how long the bus needs alone; while a device holds the clock that is as long again as the bus has stood still, whether or not the whole transfer fits the FIFO, so the task sleeps instead of spinning |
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
  second. Cost for a 40-byte report at 400 kHz (0.92 ms per read), scaled from
  the host test, whose fake moves a byte in 20 us, and not measured on
  hardware: about 20 % of one CPU with one finger, 31 % with two and 60 % with
  five fingers on a pad with a single finger slot; a slower bus costs more. An
  untouched pad costs next to nothing.
- GAP: from about 1 ms per read a pass crosses a tick and at most about 500
  reports a second get through. Five fingers on a pad with a single finger slot
  send 625, so they lag there; one to four fingers keep up.
- Controllers: Intel and AMD PCI functions, and the memory-mapped `AMDI0010`,
  `AMD0010`, `INT33C2/3`, `INT3432/3`.
- Not done: the device's GPIO interrupt, three-finger and pinch gestures, a
  fallback to plain mouse reports, and laptops whose firmware needs `_INI` or
  `_OSI` first ([ACPI](../kernel/ACPI.md#known-limits--gaps)).

## PS/2 Keyboard v0

`kernel/drivers/input/ps2kbd.{h,cpp}` and `ps2mouse.{h,cpp}`.

- Legacy 8042 controller IRQ-driven path.
- Scan code set 1, forced by the driver with 8042 translation off.
- The first end-to-end IRQ-driven driver in the kernel (predates xHCI).

Used as the default input device when `-machine` doesn't expose USB
HID (e.g. some legacy QEMU configurations).

The PS/2 driver also runs an in-driver scan-code-set-1 → ASCII
translator over the existing raw byte ring. `Ps2KeyboardReadChar`
drains scan codes in task context, handles make/break edges, tracks
LShift/RShift + Caps Lock, consumes 0xE0-prefixed extended scans
silently, and returns only on a real press resolving to a printable
character of the active layout. Modifier state is kept per physical key
(`Ps2ModifierState`, `kernel/drivers/input/ps2_modifiers.h`: left and
right Shift, Ctrl, Alt, Meta each have a bit), so releasing one Shift
while the other is still held leaves Shift on (B43; host test
`tests/host/test_lg_ps2_modifiers.cpp`). Two tasks take bytes from the ring,
the reader and the image guard's prompt, so the modifiers and the `0xE0` prefix
change in `RingPop`, in the same `g_ring_pop_lock` hold that takes the byte. The
decoders get a copy with the byte (`ScanCode`) and never write the shared state
(host test `tests/host/test_ps2_prompt_capture.cpp`). `Ps2KeyboardReadEvent` reserves
Ctrl+Alt+Del as the Secure Attention Key for every keyboard that feeds it
(see [RBAC and Elevation](../security/RBAC-and-Elevation.md#secure-attention-key-ctrlaltdel)). The raw scan-code ring enforces a single-producer /
single-consumer SMP invariant: the IRQ writes only `g_ring_head`,
task-context readers write only `g_ring_tail`, and overflow drops the
incoming (newest) scan code rather than advancing `g_ring_tail` from
IRQ context; a module stop leaves both cursors alone. Every producer (the IRQ
and `KeyboardInjectEvent`, on any CPU) raises `g_event_seq` before it wakes the
reader, and `Ps2KeyboardRead` notes it before it looks at the rings, so a key
that arrives while the reader falls asleep is read at once (host test
`tests/host/test_ps2_reader_wakeup.cpp`). `Ps2KeyboardRead` (raw set-1 bytes)
has one reader by design.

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

### Layouts, AltGr and the ISO key

`kernel/drivers/input/keymaps.{h,cpp}` holds the tables: US, UK, Dvorak,
German, French, Colemak and Spanish, picked with `1`..`7` in Settings >
Keyboard and kept across sessions. `KeymapGlyph` picks the character for PS/2,
USB and Bluetooth keys alike.

- German, French and Spanish have a third level: right Alt is AltGr there,
  picks the glyph (`@ \ | { } [ ] ~`) and is not reported as Alt. A key
  without a third-level character types nothing. On the other layouts right
  Alt stays Alt. Left Alt is always Alt.
- For a Delete key either Alt counts, so Ctrl+AltGr+Del is still the Secure
  Attention Key.
- Scan code `0x56` (HID usage `0x64`), the key next to left Shift on European
  keyboards, is mapped on every layout.
- Characters are ASCII: accented letters and dead keys are not typed yet.

A key's release names what its press sent, also when Shift, AltGr, Caps Lock
or the layout changed while it was down. Each keyboard (PS/2, USB boot and
NKRO, Bluetooth, virtio-input) remembers it in a `HeldKeys` table
(`held_keys.h`). A PS/2 or virtio key that repeats as another character
releases the first one before it presses the next.

What a Windows program reads as held (`GetAsyncKeyState`,
`SYS_WIN_GET_KEYSTATE`) is a bitmap that the keyboard reader keeps
(`WindowInputTrackKey`). It answers only the program in front, and not while an
overlay has the keyboard. A key that was pressed into an overlay (the launcher,
the quake shell) stays the overlay's until it is released, also when the overlay
closes first; a program with `kCapInput` sees it. The sign-in gate, the secure
screen and the elevation prompt clear the bitmap.

A keyboard that is unplugged, or whose controller is reset, with keys down
cannot report their release. Its driver sends it, once per key: USB in the
device teardown (`HidKeyboardReleaseAll`, after the last report was taken),
virtio-input after its worker has stopped, Bluetooth when the link drops. A PS/2 keyboard
is reset by every bring-up (boot, driver restart, wake from sleep). The bring-up
notes where the bytes of the reset keyboard start in the scan-code ring. The
reader task still decodes what was typed before the reset and not read yet;
before the first scan code after that position it releases what its table holds
(character keys, arrows, Enter and the other named keys). The modifiers and a
pending `0xE0` prefix are forgotten when that scan code leaves the ring, also
when a prompt takes it. Until that scan code arrives, programs
still see those keys as down.

Host tests: `test_keyboard_altgr_layouts`, `test_xhci_keyboard_ep0`,
`test_virtio_input_unplug`, `test_ps2_restart`.

### Caps Lock and keyboard lights

`caps_lock.h` is the one latch every local keyboard toggles and reads.
Virtio-input, the on-screen keyboard and remote sessions keep their own.
`keyboard_leds.{h,cpp}` runs the `kbd-cmd` task, which sends the light to the
PS/2 keyboard (`0xED` and the mask) and to every USB keyboard with a light (the
output report its descriptor declares), again when a keyboard is plugged in. The
Settings repeat rate (`0xF3`) goes through the same task. Both are sent again
when the PS/2 controller wakes from sleep or its driver restarts, because the
start-up resets the keyboard.

Keyboard, mouse and controller answer through one data port, and their start-up
polls it. `g_controller_mutex` (`ps2kbd.cpp`) keeps the two apart: a restart, a
stop or a sleep of `drivers/input` holds it over both devices, `kbd-cmd` over
both bytes of a command. A keyboard that gives no self-test result within 2 s of
a reset is reset once more: it may have taken the first `0xFF` for the second
byte of a command that was cut off.

A PS/2 command waits asleep. While one byte is in flight, `IrqHandler` hands
`0xFA` / `0xFE` to the task and keeps every other byte in the ring, so keys
pressed around the acknowledgement are typed. A resend request repeats the
byte, twice at most; a silent keyboard ends the command after 50 ms.

Host tests: `test_keyboard_leds`, `test_ps2_restart`. Bluetooth keyboards toggle the latch but get
no light yet.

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
- The navigation block maps to the codes the PS/2 driver produces: Insert
  `0x49`, Home `0x4A`, Page Up `0x4B`, End `0x4D`, Page Down `0x4E` and the
  arrows `0x4F`..`0x52`, with or without Shift (host test
  `tests/host/test_hid_keyboard_nav_keys.cpp`). Until 2026-12-21 only the
  arrows and Delete were in the table, so Home / End / Page Up / Page Down /
  Insert did nothing in any app on a USB or Bluetooth keyboard.
- Delete Forward (usage `0x4C`) is `kKeyDelete`. Keypad . / Del (usage
  `0x63`) is injected as `kKeyKeypadDelete`, which only the Secure
  Attention filter resolves (the chord's Delete with Ctrl+Alt held, no key
  otherwise, as on PS/2), so a USB or Bluetooth keyboard can raise
  Ctrl+Alt+Del (host test `tests/host/test_lg_hid_sak.cpp`).
- `Ps2KeyboardReadEvent` serves the inject ring and the PS/2 scan-code
  ring in turn while both hold data, so neither source can hold off the
  other (host test `tests/host/test_lg_ps2_inject_fairness.cpp`).
- `KeyboardWakeReaderAfter` gives the reader task one internal wake event
  after a set time without input (same host test). The elevation prompt uses
  it to close by itself.
- `KeyboardUnreadEvent` puts one event back: one slot, reader task only.
  `Ps2KeyboardReadEvent` returns it ahead of both rings and does not pass it
  through the Secure Attention filter again.
- `KeyboardLookAhead` lets work that runs on the reader task (a shell command)
  look at the waiting keys for its Ctrl+C. Every other key is kept, in order,
  for `Ps2KeyboardReadEvent`. A waiting Ctrl+Alt+Del makes it answer true and
  stays, so the work ends and the reader runs the secure screen (host test
  `tests/host/test_shell_local_interrupt.cpp`).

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

On the consumer side, `SYS_GAMEPAD_STATE` (230)
copies a `GamepadStateWire` — the slot's
`XINPUT_STATE` image, its `XINPUT_CAPABILITIES` image, a connected
flag, and the connected-slot bitmask — out to a caller holding
`kCapInput`, staged on the kernel stack and delivered in one
`CopyToUser`. The guest supplies only a slot index and a buffer
whose size must equal either the v1 wire (44 bytes) or the v2 wire
(48 bytes, adds battery type and level); there is no write arm,
so ring 3 can read pad state but cannot inject reports. A
disconnected slot is not an error — it returns `connected = 0` with
zeroed pad state. `userland/libs/xinput1_4/xinput1_4.c` maps that
wire to `XINPUT_STATE` / `XINPUT_CAPABILITIES`;
`XInputGetBatteryInformation` uses the v2 wire.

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
See [Design decision 065](../reference/Design-Decisions.md) for the
gamepad ABI split.

## Bluetooth HID

`kernel/net/bluetooth/hid.{h,cpp}`.

- ACL ingress `BtHidDeliverAcl`, fed by the btusb and btuart
  transports. Performs per-connection L2CAP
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

USB (`btusb`, [bound automatically](USB.md#automatic-binding-network-and-bluetooth))
and legacy-UART H:4 controllers attach to `bt_host`, which does LE scan,
connect, SMP pairing and HID-over-GATT for keyboard, mouse and gamepad. The HID layer drops input
from any link `bt_host` has not authorised.

`bt scan` and `bt connect` find and pair a BLE keyboard, mouse or gamepad;
`bt_host` then discovers its HID reports and registers the connection. When a
link drops, every key and button still held is released. A UART controller is
attached only by `bt uart`, bonds are lost at reboot, and none of it has been
verified with a real radio. Limits and the pairing commands:
[Bluetooth](Bluetooth.md).

## Mouse

PS/2 mouse handling is wired alongside the keyboard. USB mice and absolute
pointers feed the same packet ring from `kernel/drivers/usb/xhci_input.cpp`:
a report-descriptor layout path (16-bit X/Y, wheel, 5 buttons) with a
boot-protocol fallback. High-DPI mice are not yet verified on real hardware.

The mouse is a **producer/consumer pipeline with bounded
backpressure**. The IRQ handler (`kernel/drivers/input/ps2mouse.cpp`)
assembles 3- or 4-byte (IntelliMouse wheel) packets and pushes *decoded* `MousePacket`s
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

### Absolute pointers

A tablet reports where it points, not how far it moved. Its `MousePacket` has
`absolute` set and carries the position as 0..65535 across the screen
(`abs_x`, `abs_y`). The mouse reader turns it into a move against the live
cursor (`pointer_abs.h`, `ResolvePointerPacket`), so the pointer cannot drift
at a screen edge, under the sensitivity setting or next to a second mouse;
sensitivity does not apply to it. Coalescing keeps the last position.

Host test: `test_hid_absolute_pointer`. `tools/test/usb-tablet-smoke.sh`
finds the cursor's sprite on screen at several points (tolerance 2 pixels,
within 2 s, `TABLET_COME_TIMEOUT`) and then checks that it stays there while
the screen repaints by itself. On a failure it names what the guest did
(crashed, stood still, cursor came late, never came, never left, not drawn)
and keeps two pictures beside its log.

Every pass that composes a whole frame has to put the cursor into it with
`CursorOverlayInCompose()` before `FramebufferEndCompose()`: `DesktopCompose`,
the sign-in screen (`GuiRepaint`, host test `test_login_cursor`) and the
secure screen. A frame without it takes the cursor off the screen until the
mouse moves again.

## Compositor Routing

The compositor's focused window receives keyboard + mouse events
via `SYS_WIN_*` message-pump syscalls. The kernel kbd-reader and
mouse-reader in `kernel/core/boot_tasks.cpp` post `WM_KEYDOWN` /
`WM_SYSKEYDOWN` / `WM_KEYUP` / `WM_SYSKEYUP` / `WM_CHAR` /
`WM_SYSCHAR` (Alt held flips KEYDOWN/KEYUP/CHAR to their SYS
variants and sets lParam bit 29) plus `WM_MOUSEMOVE` (0x0200) /
`WM_LBUTTONDOWN` (0x0201) / `WM_LBUTTONUP` (0x0202) /
`WM_LBUTTONDBLCLK` (0x0203) / `WM_MOUSEWHEEL` (0x020A) to the
focused PE, with client-coordinate lParam packing. A key release is
posted only to the window that got the press (`WindowHeldKeys`; to no
window once that one is closed), and no key press is posted while an
overlay has the keyboard (`OverlayKeyboardOwner`). When an overlay opens
or a sign-in, secure or prompt screen takes the keyboard, the window
gets `WM_KEYUP` for every key it still holds. A click or Alt+Tab posts
no `WM_KILLFOCUS` or `WM_ACTIVATE`; the old window still gets the
release. The mouse
route consults `WindowGetCapture()` first so a `SetCapture`d
window keeps receiving events after the cursor leaves.
`SetForegroundWindow` plumbs through `SetActiveWindow` →
`SYS_WIN_SET_ACTIVE` → the foreground lock
(`CallerMayActivateLocked`: the caller owns the active window, holds
`kCapInput` or spends its one-shot creation grant) → `WindowRaise`;
a refused call returns NULL and leaves the active window alone. See [Compositor](../subsystems/Compositor.md) §"Window
Chrome Interactions" for the full chrome-press dispatch.

## Known Limits / GAPs

- **No raw input**: `WM_INPUT` is never sent. `RegisterRawInputDevices`
  currently reports success anyway, so a program that relies on raw input
  gets no input from it.
- **Bluetooth**: bonds are lost at reboot, UART controllers do not bind
  automatically, classic (BR/EDR) devices cannot be searched for, and
  nothing has been verified with a real radio. See
  [Bluetooth](Bluetooth.md#known-limits--gaps).
- **Non-Latin input**: every keyboard layout types ASCII only
  ([Layouts](#layouts-altgr-and-the-iso-key)). An IME exists; CJK
  dictionaries and a ring-3 candidate window are missing. See
  [Roadmap](../reference/Roadmap.md#ime--non-latin-input).

## Related Pages

- [Driver Overview](Driver-Overview.md)
- [USB](USB.md)
- [Bluetooth](Bluetooth.md) — HCI host stack and HID upper layer
- [Compositor and Window Manager](../subsystems/Compositor.md)
