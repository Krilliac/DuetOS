# Bluetooth (HCI)

> **Audience:** Driver authors, networking / radio stack contributors
>
> **Execution context:** Kernel — codec, ACL reassembler, and H:4 UART link are pure; `btusb` (USB) and `bt_uart16550` (legacy 16550 COM2..COM4) attach to `bt_host` through `BtHciTransport`
>
> **Maturity:** v0 — `hci_rust` owns transport-stripped HCI event parsing; `bt_host` drives LE/SMP/GATT/HOGP/SSP/SCO over a single-controller `BtHciTransport` seam (`btusb` or `btuart` H:4); H:5 reliable link and ACPI serdev / LPSS HS-UART remain open

## Overview

Bluetooth on DuetOS lives at [`kernel/net/bluetooth/`](../../kernel/net/bluetooth/).
USB (`btusb`, [bound automatically](USB.md#automatic-binding-network-and-bluetooth))
and legacy-UART H:4 controllers hand HCI events and ACL data to `bt_host`, which
runs the LE host: scanning, connecting, SMP pairing, GATT discovery and HID input
for keyboard, mouse and gamepad. An admin drives it with the `bt` shell command.
There is no Settings page yet.

Limits: a UART controller is attached only by `bt uart`, bonds are lost
at reboot, there is no H:5 or high-speed-UART / ACPI serdev support, SCO
is not bridged to audio, and none of it has been verified with a real
radio.

```
   `bt` shell command (admin; userland radio control is not wired)
              |
       bt_host            ----  kernel/net/bluetooth/bt_host.{h,cpp}
              |                 (le_conn / l2cap / smp / gatt / hid / ssp / sco)
       HCI command codec  ----  kernel/net/bluetooth/hci.{h,cpp}
              |
       BtHciTransport     ----  btusb (USB) or btuart H:4 (COM2..COM4)
              |
          Bluetooth radio
```

Everything a peer sends is untrusted, also before pairing. No input reaches the
system from a link whose bond is not authenticated or approved by the user.

## Connecting, scanning and pairing (LE)

| Command | Effect |
|---------|--------|
| `bt scan` | Active scan; prints up to 16 nearby devices with address, type, signal and claimed name |
| `bt connect <number \| address [public\|random]>` | Connect and pair; the number is the line of the last `bt scan` |
| `bt devices` | Paired and connected devices, and what a running pairing waits for |
| `bt confirm <handle> yes\|no`, `bt passkey <handle> <n>` | Answer a pairing |
| `bt disconnect <handle>` | End a link; no automatic reconnect until the next `bt connect` |
| `bt forget <address> [public\|random]` | Delete the bond (LE and classic) and end the link |

All of these need admin, and so do `bt probe` and `bt uart`. Names come from strangers' radios: non-printable bytes
are replaced, and a name proves nothing.

**A connection attempt always ends.** LE Create Connection runs in the
controller until a link forms or the host cancels it. `LeConnManager::Tick`
cancels after 20 s (user) or 5 s (automatic), and gives up 2 s later if the
answer to the cancel is lost.

**Scan modes** (`UpdateScan` in `bt_host.cpp`, evaluated on every HCI event and
250 ms timer tick):

| Mode | When | Scan |
|------|------|------|
| Off | No trusted bond is waiting for its device | none, also right after attach |
| Background | A trusted bond has no link and a link slot is free | passive, 30 ms of every 320 ms |
| Discovery | 30 s after `bt scan` | active, 30 ms of every 60 ms |

A bonded HID device reconnects on its next advert. A directed advert carries no
AD data, so there the bond alone decides. An advertiser address can be copied:
after an attempt that did not end in a trusted link, that bond's automatic
reconnects wait 2 s, doubling up to 60 s (`BtReconnectBackoff`). A user's
`bt connect` does not wait for that: it cancels an automatic attempt that is
under way and starts when the controller has ended it, 2 s later at most.

A scan the controller refuses, or does not answer, is started again every 2 s
while it is needed (`LeConnManager::ScanCommandDone`). A stop that fails is
repeated the same way, or the controller would go on scanning.

**A link that is being ended is never trusted again** (`DropLink`). Its input is
revoked at once, and later pairing and encryption events are ignored. A
disconnect that finds the command queue full, is refused or gets no answer is
sent again until the link is gone (`LeConnManager::Disconnect`). A link that forms after
`bt forget` withdrew the automatic attempt is ended without pairing.

**A lost bond is never replaced silently.** A device that was reset refuses the
stored key, and so does a stranger using its address. The host drops the link,
logs a warning that names `bt forget`, and keeps the bond until the user removes
it.

**Held input is released** when a link loses its trust, not only when it is
gone. `BtHidSetLinkAuthorized(handle, false)`, `BtHidUnregister` and
`BtHidResetAll` emit the releases for every key still down, and `bt_host` sends
a mouse packet without buttons when a mouse drops with one pressed.

## What a peer can ask of us

- **ATT requests** (CID 0x0004) are answered at any time from one read-only
  table: GAP (Device Name `DuetOS`, Appearance) and GATT services, ATT_MTU 23.
  Everything else gets an Error Response. A peer whose request stays open for
  30 s stops sending, key reports included.
- **Connection parameter updates** (L2CAP code 0x12 on CID 0x0005) are checked
  against the HCI ranges, answered with 0x13 and applied with LE Connection
  Update, one at a time per link. A request of the wrong length gets a Command
  Reject. Mice and keyboards use this to save power.
- **CID 0x0001** is the BR/EDR signalling channel. LE links get no answer on it;
  on classic links a packet above the 48-octet signalling MTU gets one Command
  Reject.
- **Send queue.** All LE links share 32 ACL fragments (`LeAclFlow`). Three slots
  stay free for every other handle, enough for the longest pairing PDU.

## File Layout

| File | Purpose |
|------|---------|
| [`hci.h`](../../kernel/net/bluetooth/hci.h) / `.cpp` | HCI command builders and C++ event wrappers delegating to `hci_rust` |
| [`hci_transport.h`](../../kernel/net/bluetooth/hci_transport.h) | Single-controller `BtHciTransport` seam between transports (`btusb`, `btuart`) and `bt_host` |
| [`acl_ingress.h`](../../kernel/net/bluetooth/acl_ingress.h) | Shared HCI ACL PB START+CONT -> L2CAP B-frame reassembler used by both `btusb` and `BtUartHciLink` |
| [`bt_host.h`](../../kernel/net/bluetooth/bt_host.h) / `.cpp` | Transport-agnostic host stack (`BtHostAttach` / `BtHostDetach`, LE/SMP/GATT/HOGP/SSP/SCO, `db:s17:00` + `gm:s28:00` security enforcement) |
| [`btuart.h`](../../kernel/net/bluetooth/btuart.h) / `.cpp` | H:4 / H:5 SLIP+CRC framing and Intel / Broadcom / Realtek UART baud-negotiation FSM |
| [`btuart_link.h`](../../kernel/net/bluetooth/btuart_link.h) / `.cpp` | Pure H:4 UART HCI link (`Reset -> Read_Local_Version -> vendor baud -> Ready`), producing a `BtHciTransport` |
| [`../../drivers/serial/bt_uart16550.h`](../../kernel/drivers/serial/bt_uart16550.h) / `.cpp` | Legacy 16550 COM2..COM4 glue (`bt-uart-rx` task with RTS/CTS gating, 2 s bring-up deadline, COM2 refused when `DUETOS_GDB_SERVER` is on) |
| [`diag.h`](../../kernel/net/bluetooth/diag.h) / `.cpp` | Adapter inventory and a ring of HCI events from the USB transport |
| [`hid.h`](../../kernel/net/bluetooth/hid.h) / `.cpp` | HID keyboard upper stack — ACL reassembly + L2CAP + ATT-HOGP / HIDP → input queue (adapter-generation-scoped input authorization via `BtHidResetAll`) |
| [`../../drivers/usb/btusb.h`](../../kernel/drivers/usb/btusb.h) / `.cpp` | USB Bluetooth transport driver — EP0 HCI commands, event/ACL pumps, SCO isoch pump, Realtek epatch download, `BtHostAttach`/`BtHostDetach` |
| [`../../drivers/usb/btusb_rtl.h`](../../kernel/drivers/usb/btusb_rtl.h) / `.cpp` | Pure Realtek epatch v1 project/ROM selector and `0xFC6D` / `0xFC20` download command framer |
| [`sco.h`](../../kernel/net/bluetooth/sco.h) / `.cpp` | SCO / eSCO link signalling, `ScoManager::SendAudio`, and USB isochronous reassembler/segmenter |
| [`../hci_rust/`](../../kernel/net/hci_rust/) | Rust crate owning all 6 transport-stripped HCI event parsers (`event_header`, `command_complete`, `command_status`, `disconnection_complete`, `read_local_version`, `read_bd_addr`) |

## HCI Packet Codec

[`hci.h`](../../kernel/net/bluetooth/hci.h) implements the Bluetooth
HCI command/event packet structure (Core Spec Vol 4 Part E).

### Packet types

- **Command** (`HCI_COMMAND_PKT = 0x01`) — host → controller. 3-byte
  header (`OpCode` low / high / parameter length), then parameter bytes.
  The `OpCode` is composed of OGF (6 bits) + OCF (10 bits).
- **Event** (`HCI_EVENT_PKT = 0x04`) — controller → host. 2-byte
  header (`event code`, `parameter length`), then parameter bytes.
- **ACL** (`HCI_ACLDATA_PKT = 0x02`) — bidirectional data. 4-byte
  header (handle + flags + length). Reassembled by `acl_ingress.h`.
- **SCO** (`HCI_SCODATA_PKT = 0x03`) — bidirectional voice. 3-byte
  header. Reassembled and segmented by `sco.{h,cpp}`.

### v0 command set

`hci.cpp` serialises and parses the bring-up set below. Connection commands
are built in `le_conn.cpp`:

| Opcode | OGF | OCF | Purpose |
|--------|-----|-----|---------|
| `HCI_Reset` | 0x03 (HCI Control) | 0x0003 | Wake the controller |
| `HCI_Read_Local_Version_Information` | 0x04 (Informational) | 0x0001 | HCI + LMP version dump |
| `HCI_Read_BD_ADDR` | 0x04 | 0x0009 | Read the public BD_ADDR |
| `HCI_LE_Set_Scan_Parameters` | 0x08 (LE Controller) | 0x000B | Configure LE scan |
| `HCI_LE_Set_Scan_Enable` | 0x08 | 0x000C | Start / stop LE scan |

`HCI_LE_Advertising_Report` events are decoded into a fixed-shape
struct so a downstream LE scanner can fold raw bytes into device
inventory without each subsystem re-parsing the TLV report payload.

### Codec contract

The codec is **parser-pure**: no allocations, no transport, no global
state. It serialises into a caller-provided byte buffer and parses out
of a caller-provided byte slice. That makes it directly unit-testable
in the hosted test harness — see [Testing](../advanced/Testing.md).

```cpp
// Build: return the byte count written, 0 on failure
u32 HciBuildCmd(u8* out, u32 out_size, u8 ogf, u16 ocf);
u32 HciBuildCmdWithParams(u8* out, u32 out_size, u8 ogf, u16 ocf, const u8* params, u8 params_len);

// Parse
bool HciParseEventHeader(const u8* buf, u32 len, HciEventHeader* out);
bool HciParseCommandComplete(const u8* buf, u32 len, HciCommandComplete* out);
```

`HciEventHeader.parameters` points into the caller's buffer — no
copies. The caller decides whether to copy out fields it wants to
retain past the input buffer's lifetime.

## Diagnostic Ring

[`diag.h`](../../kernel/net/bluetooth/diag.h) keeps a fixed-size ring
of HCI events from the USB transport: sequence number, event code,
parameter length, command opcode, LE subevent and status. It holds no
payload, direction or timestamp; commands and events from a UART
controller are not recorded. `bt events` shows it. Older entries are
overwritten on a long scan.

## HID Keyboard

[`hid.h`](../../kernel/net/bluetooth/hid.h) is the upper stack that
turns a Bluetooth keyboard's ACL traffic into kernel key events —
the layer the HCI codec deferred, scoped to the keyboard workload.

A keystroke's path:

```
HCI ACL packet  →  BtHidDeliverAcl   (transport driver IRQ ingress)
  └─ per-connection fragment reassembly (ACL PB flag)
     └─ L2CAP B-frame  {len, CID, payload}
        ├─ CID 0x0004  → ATT  : Handle Value Notification → HID report  (BLE HOGP)
        │                       Handle Value Indication   → HID report
        │                         + ATT Handle Value Confirmation (0x1E)
        │                           pushed back via BtHidSetAclSink egress
        └─ dynamic CID → HIDP : DATA/Input transaction      → HID report  (classic)
     └─ 8-byte boot keyboard report (optional Report-ID prefix stripped)
        └─ drivers::input::HidKeyboardDiffAndInject
           (the SAME decoder + inject queue USB HID uses)
```

The ACL egress is symmetric to the ingress: `BtHidSetAclSink`
registers the transport's bulk-OUT submit (btusb wires
`AclTxSink` at bring-up). The HID layer uses it only to answer
every received ATT Handle Value Indication with the 1-byte
Confirmation the GATT server stalls on until it arrives — the
confirmation is built and submitted outside the connection-table
spinlock.

The connection table is bounded (`kBtHidMaxConnections`) and keyed
on the 12-bit ACL handle. `BtHidRegisterLeKeyboard` /
`BtHidRegisterClassicKeyboard` are called when a keyboard
connection comes up; `BtHidUnregister` on Disconnection_Complete.
The `bt` shell command lists live HID keyboard connections and
their report counts.

The whole chain is end-to-end self-tested at boot
(`[bt-hid] selftest pass`): synthetic ACL packets exercise BLE
notification, classic HIDP, fragmented L2CAP reassembly, and the
Report-ID strip; KeyEvents are captured rather than injected so the
boot input stream stays clean. See
[Input](Input.md#bluetooth-hid-keyboard) for the consumer side.

**Transport driver.** The btusb USB transport driver
([`../../kernel/drivers/usb/btusb.{h,cpp}`](../../kernel/drivers/usb/btusb.cpp))
finds the USB Bluetooth controller, parses its endpoints,
configures the bulk + interrupt-IN endpoints, registers a diag
adapter, sends the HCI identity bring-up commands over EP0, and
runs two RX pumps: bulk-IN → `BtHidDeliverAcl` (the keyboard data
path) and interrupt-IN → HCI event processing (diag ring +
adapter stamping from the Command_Complete answers,
Disconnection_Complete → `BtHidUnregister`). The interrupt-IN
xHCI primitive is additive — independent `DeviceState` fields +
functions — so no bulk/HID/EP0 caller is perturbed. An adapter is
claimed when it is enumerated, at boot or on hot-plug
([USB](USB.md#automatic-binding-network-and-bluetooth)); `bt probe`
tries every device by hand. A successful bring-up attaches
`bt_host`, which registers the HID connection once GATT discovery has
found the report handles.

btusb binds to the xHCI device token it brought up through a
`UsbClassGate` (`usb_class_gate.h`, same model as the USB NIC drivers
in [USB](USB.md#rndis)): both pumps, ACL TX (now serialised by a TX
mutex; a timed-out or failed bulk-OUT is reclaimed with
`XhciEndpointRecover` and the packet dropped, and only a failed reclaim
keeps the buffer until a later send reclaims it; an error completion on
either RX pump is reclaimed before the next submit) and
every HCI command sender run inside the gate. On hot-unplug
`XhciPortDetach` (and `XhciShutdown`) calls `BtusbDetachDevice`,
which closes the gate, waits at most `kUsbClassGateDrainTicks` for the
pumps and senders to leave the xHCI calls, unhooks the HID ACL sink,
unregisters the diag adapter and frees (or, if the controller kept the
slot or a worker is still inside after the bound, quarantines) its DMA
buffers; the pump tasks are spawned once and reused by the next
`bt probe`, which first waits for the gate to go idle. `BtusbSendAcl`
reports the result of its own transfer (`AclTxGated`), not a stats
delta another sender could move. `test_btusb_lifecycle_w3sc2` (real
`btusb.cpp`) pins the detach, the token re-check and the TX paths.
Bring-up also reads the device descriptor, classifies the adapter against
the vendor silicon table, and for **Realtek epatch v1** adapters
(`0x0BDA`/`0x13D3`: RTL8821C/8822C/8852A/8852B) loads `/lib/firmware/rtl_bt/*.bin`
(`allow_custom_lab_image = false`), queries `HCI_Reset` + `Read_Local_Version`
+ `0xFC6D` Read ROM Version synchronously over EP0 + interrupt-IN (`HciCmdSync`,
handing any live TRB to `EvtRxEntry` via `evt_handoff_trb`), selects the patch
for `chip_id == rom_version + 1` (`btusb_rtl.{h,cpp}`), and streams `0xFC20`
fragments (`len / 252 + 1` fragments with index wrap `0x7F -> 1` and `| 0x80`
on the final fragment, patching the last 4 bytes with `fw_version`), recording
`fw_downloaded` and `fw_version` in `BtusbStats` (printed by `bt`).
`BtusbDetachDevice` takes a lock-free fast path (`g_bringup_token` + atomic
quarantine scan) so an in-flight download never stalls unplug of unrelated USB
devices. GAP: Intel `.sfi` (3 bootloader generations, `0xFC05`/`0xFC09`, vendor
events `0xFF/0x02` & `0xFF/0x06`, `.ddc`), MediaTek WMT, Qualcomm rampatch, and
Realtek epatch v2 (`RTBTCore`) + `_config.bin` blobs remain on ROM firmware
(no firmware blobs are redistributed).

**SCO voice over USB isochronous endpoints.** `btusb` parses Bluetooth
interface 1 alternate settings (`BtusbParseScoInterface`/`BtusbScoFindAlt`)
and runs a dedicated `btusb-sco` pump using xHCI isochronous IN/OUT endpoints
(`BtusbScoRequestAlt` async atomic alt-switch, `BtusbSendSco` segmented via
`ScoIsochSegment`, RX reassembled via `ScoIsochReassembler` and serialised with
HCI events under `g_upcall_mutex`, using `XhciIsochRetireCount` so Missed
Service skips never wedge the ring). GAP: the SCO data path is not hooked
up to `bt_host.cpp`, and there is no HFP audio-pipeline bridge
(CVSD/mSBC <-> `audio_backend`).

## Transports (`BtHciTransport`: `btusb` and `btuart` H:4)

`bt_host` ([`bt_host.{h,cpp}`](../../kernel/net/bluetooth/bt_host.cpp)) is
transport-agnostic: it accepts exactly one active controller through
[`hci_transport.h`](../../kernel/net/bluetooth/hci_transport.h)
(`BtHostAttach` / `BtHostDetach`). Re-attaching the same transport is a no-op;
a second, different transport is refused with a warning until the current
transport detaches. On detach (`BtHostDetach`, called from `btusb`
`BtusbDetachDevice` and `ProbeLocked` stale-binding retire), `bt_host` tears
down every live link, resets `LeConnManager`/`L2capMux`/`SmpBondStore`/`SspManager`/`ScoManager`,
clears RX sinks outside `g_mu` (preserving the strict `g_upcall_mutex -> g_mu`
lock order), and calls `BtHidResetAll()` to wipe all HID connections/authorizations
and bump the adapter generation so a replacement adapter reusing ACL handles
cannot inject input (`db:s17:00`). Similarly, on any LE encryption disable or
failed key refresh (`HCI_Encryption_Change` with `status != 0 || !enabled`, or
`HCI_Encryption_Key_Refresh_Complete` with `status != 0`), `le_conn.cpp`,
`smp.cpp`, and `bt_host.cpp` fail closed immediately: `c->encrypted` clears,
SMP transitions to `Failed`, HID authorization is revoked, and the link is
disconnected with `kHciReasonAuthFailure` (`gm:s28:00`).

Both `btusb` and `BtUartHciLink` share
[`acl_ingress.h`](../../kernel/net/bluetooth/acl_ingress.h)
(`BtAclReassembler`) to reassemble fragmented HCI ACL PB START+CONT packets into
complete L2CAP B-frames before calling the host ACL sink.

An L2CAP channel is managed only on the signalling channel of its own kind:
LE credit-based channels on CID 0x0005, all others on CID 0x0001
(`L2capMux::FindSignaledChannel`). A command on the other one sees no such
channel, so every close goes through the path that frees the channel's
reassembly slot. Host test: `test_bt_l2cap_hid_a2dp_wave24`.

A Disconnection Complete ends everything held for its handle: the L2CAP
channels and ACL buffers of LE and classic links (`bt_host.cpp`) and the partial
PDU in the transport's reassembler (`BtAclReassembler::OnHciEvent`). Events and
ACL data arrive on different paths, so `AclIngress` drops data for a handle that
has no live link instead of answering it. Host test: `test_bt_host_security`.

- **USB (`btusb`):** `bt probe` brings up an attached USB Bluetooth controller
  and attaches `kBtusbHciTransport`.
- **UART H:4 (`btuart_link` + `bt_uart16550`):** `BtUartHciLink`
  ([`btuart_link.{h,cpp}`](../../kernel/net/bluetooth/btuart_link.cpp)) drives
  `HCI_Reset -> Read_Local_Version -> vendor baud switch (Intel 0xFC06 /
  Broadcom 0xFC18 / Realtek 0xFC17) -> host set_baud -> Ready` over
  `BtUartTransportOps`. Generic manufacturers or a refused vendor baud command
  (via either Command Complete or Command Status) stay at the initial baud and
  still reach `Ready`. On x86_64, `BtUart16550Attach`
  ([`bt_uart16550.{h,cpp}`](../../kernel/drivers/serial/bt_uart16550.cpp))
  binds a legacy 16550 port on COM2..COM4 (`0x2F8`, `0x3E8`, `0x2E8`): COM1
  (`0x3F8`) is always refused (kernel log console), and **COM2 (`0x2F8`) is
  refused whenever `DUETOS_GDB_SERVER` is compiled in** because the GDB RSP
  stub owns COM2. Admin operators attach a controller via
  `bt uart <io-base> <baud> [target-baud]`. The polled `bt-uart-rx` task bounds
  its RTS quiet spin to `256` LSR reads and parks after a `2 s` bring-up
  deadline or attach failure/refusal. A default-OFF CMake test fixture
  (`-DDUETOS_BTUART_COM2_AUTOSTART=ON -DDUETOS_GDB_SERVER=OFF`) attaches COM2
  at boot for the **manual** BlueZ `btvirt` QEMU smoke script
  [`tools/qemu/bt-uart-smoke.sh`](../../tools/qemu/bt-uart-smoke.sh) (not wired
  into base CI because `btvirt` is not part of the base `bluez` package; see
  [Dev-Host Setup](../tooling/Dev-Host-Setup.md)).

## HCI Event Parsing — `hci_rust` Crate

[`kernel/net/hci_rust/`](../../kernel/net/hci_rust/) (`duetos_hci`) is the
sole bounds-checked parser for **transport-stripped** HCI events (byte 0 =
event code, byte 1 = parameter length; no H:4 `0x04` prefix, matching both
`btusb` interrupt-IN buffers and H:4-unwrapped `BtUartHciLink` payloads). All
6 `extern "C"` exports (`duetos_hci_parse_event_header`,
`duetos_hci_parse_command_complete`, `duetos_hci_parse_command_status`,
`duetos_hci_parse_disconnection_complete`, `duetos_hci_parse_read_local_version`,
`duetos_hci_parse_read_bd_addr`) have live kernel callers in `hci.cpp` and
`bt_host.cpp`, enforced by
[`tools/test/test-hci-rust-adoption-contract.py`](../../tools/test/test-hci-rust-adoption-contract.py)
and differentially fuzzed against `hci.cpp` in `tests/fuzz/fuzz_bt_hci.cpp`.
See [Rust Subsystems](../tooling/Rust-Subsystems.md).

## Threading and Locking

- The codec is stateless and reentrant. Any thread can build and parse
  packets concurrently as long as each has its own buffer.
- The diagnostic table (adapters and their recent events) is behind one
  spinlock. An adapter can be unplugged while `bt` prints it, so readers get
  copies (`BluetoothDiagAdapterCopy`, `BluetoothDiagEventCopy`) and `false`
  when the adapter or event is no longer there; nothing hands out a
  reference into the table. Host test: `test_bt_diag_unplug`.
- `bt_host` serialises every entry point (the transport's RX tasks, the
  250 ms `bt-host-timer` task and the shell) on one sleeping mutex
  (`g_mu`): task context only, never IRQ. It releases HCI commands per
  controller credit; the timer task drives the SMP timeout, the
  connection deadline, the scan and the command watchdog.

## Capability Gates

The HCI codec has no gate (pure arithmetic). There is no Bluetooth syscall and
no Bluetooth capability: the only front-end is the kernel shell's `bt` command,
and every subcommand that brings up a controller, scans, connects, answers a
pairing or removes a bond needs admin (`RequireAdmin`). A user-mode front-end
will need its own capability first. Automatic binding brings up any USB adapter
that is plugged in, but not while the sign-in screen is up, and it does not
scan.

## Known Limits / GAPs

- **No automatic bind for UART controllers.** They need `bt uart`; USB
  adapters bind by themselves.
- **Not proven on real hardware.** No Bluetooth radio exists on the dev or CI
  hosts. The host stack is tested against a fake controller
  (`test_bt_host_security` and the other `test_bt_*` host tests) and by the boot
  self-tests.
- **Bonds live in memory only.** A reboot or unplugging the adapter forgets
  every paired device.
- **No Settings page**, and no inquiry or outgoing connection for classic
  (BR/EDR) devices: `bt scan` finds LE devices only.
- **A link can still hold every controller buffer.** The queue share above is
  the host's queue. A connected peer that keeps its link alive but accepts no
  data keeps the controller's LE ACL buffers busy until it is disconnected.
- **SCO voice transport landed; HFP audio bridge still GAP.** `sco.{h,cpp}`
  and `btusb.{h,cpp}` now carry SCO packets over xHCI interface-1 isochronous
  endpoints (`ScoIsochReassembler`, `ScoIsochSegment`, `ScoManager::SendAudio`,
  `BtusbScoRequestAlt`, `BtusbSendSco`, `BtusbSetScoIngressHook`), host-tested
  in `test_bt_sco_isoch` and `test_btusb_lifecycle_w3sc2`. The SCO data
  path into `bt_host.cpp` and a CVSD/mSBC bridge to `audio_backend` remain
  open.
- **HID profiles only.** `bt_host` runs L2CAP, SMP and GATT discovery
  for HID devices. The RFCOMM, SDP and A2DP files have no host-stack
  caller.
- **UART transport scope (H:4 legacy 16550 only).** `BtUartHciLink` +
  `BtUart16550Attach` wire H:4 controllers on legacy COM2..COM4 (`bt uart`,
  host-tested in `test_btuart_link` and `test_bt_host_security`, manual QEMU
  smoke in `tools/qemu/bt-uart-smoke.sh`). GAPs tracked in the Roadmap: ACPI
  serdev (`BCM2E*`/`OBDA*`/`INT33E*`) enumeration, LPSS / DesignWare
  high-speed UART (>115200 baud, IRQ-driven), UART vendor firmware patch
  download (Broadcom `.hcd`, Realtek config, Intel `.sfi`), and the H:5
  Three-Wire reliable-channel state machine (`SYNC`/`CONFIG`, seq/ack,
  retransmit).
- **LE Extended Advertising** (5.x): plan-of-record, but the v0 codec
  decodes only the legacy advertising report.

## Related Pages

- [Networking Drivers](Networking-Drivers.md) — overall NIC + radio
  driver story
- [Wireless Firmware](Wireless-Firmware.md) — for the radio-side
  firmware loading model (Bluetooth radios often share a firmware
  source with Wi-Fi)
- [WiFi Onboarding](WiFi-Onboarding.md) — the analogous Wi-Fi user flow
- [Rust Subsystems](../tooling/Rust-Subsystems.md) — `hci_rust` crate
- [Roadmap](../reference/Roadmap.md) — Bluetooth transport gaps
- [Bluetooth HCI/HID Fuzzer (`fuzz_bt_hci`)](../../tests/fuzz/fuzz_bt_hci.cpp) — ASan/UBSan libFuzzer harness covering `hci.cpp`, `duetos_hci`, `hid.cpp`, and `hid_keyboard.cpp` (seeded by [`gen_bt_hci_seeds.py`](../../tests/fuzz/seeds/gen_bt_hci_seeds.py))
