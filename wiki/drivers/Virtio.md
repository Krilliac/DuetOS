# VirtIO Devices

> **Audience:** Driver authors, kernel hackers running under QEMU / KVM
>
> **Execution context:** Kernel — probe in early driver init; ring drain
> in the MSI-X IRQ tail with self-healing chunk-wakeup sweeps and
> automatic polling fallback
>
> **Maturity:** v1 — fabric + 7 device classes wired; MSI-X IRQ routing
> with graceful polling fallback across blk/net/rng/console/input/balloon

## Overview

[`kernel/drivers/virtio/`](../../kernel/drivers/virtio/) implements the
VirtIO 1.0 paravirtual device family. The fabric (the PCI transport plus
the shared queue layout) is generic; each device class plugs in through
a small probe function called from the fabric's dispatch table.

The roles are intentionally split:

```
PCI enumeration (kernel/drivers/pci/) discovers vendor 0x1AF4 device
                |
                v
VirtioInit() — walks the discovered list, dispatches by class
                |
        +-------+---------+---------+----------+----------+--------+
        v       v         v         v          v          v        v
  net    blk   console   balloon   rng   input    gpu    scsi/socket
                                                (drivers/gpu/virtio_gpu)  (logged, no probe yet)
```

The fabric does not own driver state — each `virtio_<class>.cpp` keeps
its own per-device structs and registers with the relevant kernel
subsystem (network stack, block layer, console, entropy pool).

## Why VirtIO at all

VirtIO is the lingua franca for paravirtual hardware under QEMU, KVM,
Firecracker, and a growing list of bare-metal VMMs. It gives DuetOS:

- A consistent storage path that doesn't need an NVMe emulation
- A consistent NIC path that doesn't need e1000 emulation
- A console with a guaranteed shape across hypervisors
- An entropy source on hosts that don't expose `RDRAND` to the guest
- An RNG-backed display surface (virtio-gpu) that doesn't need a real GPU

That makes virtio the **default** driver path in QEMU smoke tests; see
[QEMU Smoke](../tooling/QEMU-Smoke.md). Real hardware drivers
(NVMe, e1000, iwlwifi, …) are wired for the bare-metal path, but the
QEMU CI path runs through virtio.

## Transport: PCI + Queue Layout

[`virtio.h`](../../kernel/drivers/virtio/virtio.h) +
[`virtio_pci.h`](../../kernel/drivers/virtio/virtio_pci.h) +
[`virtio_queue.cpp`](../../kernel/drivers/virtio/virtio_queue.cpp) form
the shared transport layer.

`VirtioPciLayout` resolves the four standard PCI capabilities (common
config, notify, ISR, device-specific) and exposes:

- `common_cfg` — feature bits, device status, queue count, queue select
- `notify` — doorbell region (one MMIO offset per queue)
- `isr` — interrupt-status read register (acknowledge IRQs)
- `device_cfg` — per-class register block (MAC address for net, capacity
  for blk, target page count for balloon, …)

The split ring layout (`virtio_queue.cpp`) lays out descriptor / avail /
used rings, computes notify offsets, and exposes `QueueSubmit()` /
`QueueDrain()` helpers each device class reuses.

**DMA isolation (DP-20).** `VirtioPciProbe` gives every virtio function
except virtio-gpu (still on the legacy display identity) its own IOMMU DMA
identity (`mm::DmaDeviceAttach`, tagged with the class) before Bus Master
Enable is set; the split rings and each class's buffers (blk bounce, net RX/TX,
console, input event, rng, balloon PFN, vsock, scsi) are allocated against
`layout.dma_device`. `VIRTIO_F_ACCESS_PLATFORM` is accepted whenever offered,
and under strict isolation a device that does not offer it is refused and
parked, since it would bypass the IOMMU (QEMU needs `iommu_platform=on`).
Parking (`VirtioPciParkUnclaimed`) and driver teardown destroy the domain only
after the rings are freed. Details and the smoke:
[IOMMU](IOMMU.md#dp-20-per-device-dma-domains-in-strict).

Feature negotiation follows the standard handshake:
`ACKNOWLEDGE → DRIVER → FEATURES_OK → DRIVER_OK`. A device that doesn't
support the features the driver demands ends in `FAILED` state and the
device is skipped (with a `KLOG_WARN` for the operator).

## Device Class Catalogue

### virtio-blk — Block Device

[`virtio_blk.cpp`](../../kernel/drivers/virtio/virtio_blk.cpp). PCI class
2 (Block).

- **Queues**: single `requestq`, pre-partitioned into 10 fixed
  request slots of 3 contiguous descriptors each (used-ring id / 3
  maps a completion back to its slot). The shared 4 KiB scratch
  page is carved the same way — 64 bytes per slot (header / status
  byte / discard-range payload).
- **Descriptor chains**: 3 descriptors per request — header (16 B,
  device-read), data (caller-supplied, device-read or -write), status
  (1 B, device-write). Flush drops the middle descriptor; discard's
  middle descriptor is the 16-byte range payload in the slot region.
- **Features negotiated**: `SEG_MAX`, `GEOMETRY`, `RO`, `BLK_SIZE`,
  `DISCARD`.
- **Read/write/flush/discard**: all wired through the `BlockOps`
  vtable, all funnelled through one `VirtioBlkSubmitAndWait` helper.
- **Completion**: IRQ-driven when the probe binds MSI-X table entry 0
  (`VirtioBindQueuesMsix` → `pci::PciMsixBindSimple` +
  `VirtioQueueMsixVectorSet`, both before `DRIVER_OK`); the handler
  drains the used ring (`DrainCompletedSlots`), marks slots done and
  wakes waiters parked on a `WaitQueue`. `WaitForSlot` also sweeps the
  used ring under `vq_lock` on chunk wakeup (`EvaluateChunkWake`),
  making IRQ mode self-healing against missed or coalesced MSI-X edges
  under multi-vCPU KVM load. If MSI-X is unavailable the driver falls
  back to the fully-serialised polling path.
- **Concurrency**: up to 10 requests genuinely in flight under IRQ
  completion. An IRQ-safe spinlock (`vq_lock`) guards slot
  claim/release, the avail-ring publish and used-ring pops;
  descriptor/header fills run outside it (the claimed slot is
  exclusively owned). The old per-device `sched::Mutex` (`req_lock`)
  survives only as the poll-mode serialiser. A request that passes the
  hard budget (30 s bare metal, 60 s emulator) fails only after
  `QuiesceDevice` has cleared bus mastering and reset the function, so a
  late completion cannot DMA into the caller's reused buffer. A quiesced
  device is not down for good: once every slot is released and a 1 s
  cool-down has passed, the next request runs `VirtioBlkTryReinit`
  (re-probe, renegotiate the saved features, re-program the existing
  queue rings, re-route the MSI-X vectors, `DRIVER_OK`). It gives up after
  three re-inits in a row without an OK completion, or when the reset was
  never confirmed (`VirtioBlkDecideReinit`; the give-up logs one WARN). The
  unconfirmed-reset latch (`reset_unconfirmed`) is sticky: an OK completion
  cannot clear it, only a fresh `VirtioBlkProbe` does. A failed re-init
  whose park is not confirmed sets it too. The re-init never rewrites
  `dev->layout` (other tasks read it without `vq_lock`): the re-probe must
  land on the same cached register mappings, or the device stays down.
  Slot admission and the queue reprogram are guarded under `vq_lock`:
  `ClaimSlot` refuses while the device is down or quiesced
  (`VirtioBlkMayClaimSlot`), and the re-init re-counts owned slots in the
  same section as the reprogram and aborts, never clearing ownership
  (`VirtioBlkMayReprogramQueue`). Success needs `DRIVER_OK` latched with
  `FAILED` and `NEEDS_RESET` clear. Detach and re-init exclude each other
  through `reinit_busy`; a request that finds a re-init running fails
  rather than waits. Polling mode yields for the first 500 us of wall time
  (4096 polls if the clocksource is not running) and then sleeps one tick
  between polls (`VirtioBlkPollStepFor`) instead of spinning, inside the
  same hard budget.
- **Boot self-test**: `VirtioBlkSelfTest` (after `GptSelfTest`)
  spawns 3 worker lanes doing interleaved patterned write/read
  rounds against `vblk0`, verifies contents and that completions
  flowed through the ISR. Write-mode only on a disk with no
  partition signature; emits
  `[virtio-blk-selftest] PASS (irq-completion, N requests)`.

GAP: config-change interrupts are not consumed (the MSI-X config
vector stays parked at `NO_VECTOR`) — a runtime capacity resize
goes unnoticed. Revisit if a hot-resize workload appears.

### virtio-net — Network Interface

[`virtio_net.cpp`](../../kernel/drivers/virtio/virtio_net.cpp). PCI class
1 (Network).

- **Queues**: `receiveq` + `transmitq` (multi-queue support negotiated
  but only the queue 0/1 pair driven in v0).
- **Descriptor chains**:
  - TX: 2 descriptors per packet — 12-byte virtio-net header + frame body.
  - RX: 1 descriptor per slot, 2 KiB buffer (12-byte virtio-net header +
    up to 2036 bytes of Ethernet frame). 32 slots pre-posted at probe.
- **Features negotiated**: `MAC` (use device-cfg MAC), `STATUS` (read
  link state), `MQ` (advertised; v0 still uses one queue pair).
- **TX**: live via `VirtioNetTransmit` + the kernel net stack's owned
  interface binding (`NetStackBindInterfaceOwned`). **RX**: live —
  `VirtioNetRestart` binds MSI-X entry 0 for `receiveq` when available
  so the `virtio-net-rx-poll` worker wakes immediately on `rx_wait`
  upon packet arrival (with a 1-tick timeout / polling fallback when
  MSI-X is `Unsupported`), validates each completion via
  `InspectRxCompletion`, and injects the Ethernet payload into the
  stack via `NetStackInjectRx`.
- **Restart-safe lifecycle**: `VirtioNetProbe` stages and fingerprints
  the transport with BME off; `VirtioNetRestart` validates the exact
  BDF + capability fingerprint and activates queues; `VirtioNetQuiesce`
  closes admission, joins the worker, unbinds the stack receipt, resets
  the device, verifies BME off, and frees DMA pages.

GAP: checksum / TSO / GSO offload negotiation; multi-queue queue-pair
selection.

### virtio-console — Serial Console

[`virtio_console.cpp`](../../kernel/drivers/virtio/virtio_console.cpp).
PCI class 3 (Console).

- **Queues**: `receiveq` (0) + `transmitq` (1) for port 0, guarded by
  `vq_lock` for SMP/IRQ safety and routed to MSI-X entry 0 via
  `VirtioBindQueuesMsix` with polling fallback.
- **Public API & RX keyboard bridge**: `VirtioConsoleWrite(const char* buf, u32 len)`,
  `VirtioConsolePollByte(u8* out)` — when `receiveq` is online, a
  generation-scoped `virtio-console-rx` task drains inbound host bytes via
  `VirtioConsolePollByte`, translates them with
  `virtio_irq_contract::TranslateConsoleRxByte`, and injects `KeyEvent`s
  into `KeyboardInjectEvent`.

With `VIRTIO_CONSOLE_F_MULTIPORT` the driver also binds the control queues
(2 / 3) and per-port queue pairs for up to 8 ports, handling DEVICE_READY,
PORT_ADD / PORT_REMOVE, PORT_READY, CONSOLE_PORT, PORT_OPEN and PORT_NAME
(`VirtioConsoleWritePort`, `VirtioConsolePollBytePort`,
`VirtioConsolePortCount`, `VirtioConsolePortOpen`); port 0 keeps the
single-port defaults above.

### virtio-balloon — Memory Pressure

[`virtio_balloon.cpp`](../../kernel/drivers/virtio/virtio_balloon.cpp).
PCI class 5 (Balloon).

- **Queues**: `inflateq` (0) + `deflateq` (1), bound to MSI-X entry 0
  via `VirtioBindQueuesMsix` with polling fallback.
- **Policy & PFN dispatch (`VirtioBalloonReconcile`)**: reads
  `num_pages` from `device_cfg + 0`, computes a bounded step via
  `virtio_irq_contract::ComputeBalloonStep` enforcing a minimum free
  reserve floor (`max(4096 frames, 25% of total RAM)`), a static 64-PFN
  ledger ceiling (`kBalloonMaxInflatedFrames`), and a 32-page per-step
  batch cap (`kBalloonMaxStepPages`), dispatches 32-bit PFNs over
  `inflateq` / `deflateq`, automatically self-deflates if free frames
  drop below the reserve floor, and writes `actual` back to
  `device_cfg + 4`.

### virtio-rng — Entropy

[`virtio_rng.cpp`](../../kernel/drivers/virtio/virtio_rng.cpp). PCI class
4 (Entropy).

- **Queues**: single `requestq` bound to MSI-X entry 0 via
  `VirtioBindQueuesMsix` with self-healing used-ring drain and polling
  fallback.
- **Sink**: `core::RandomMix` — every batch is XOR-folded into the
  kernel PRNG pool ([`kernel/util/random.h`](../../kernel/util/random.h)).

This is the only virtio device that's "live" in the sense that it
matters even when no other device of its class is in use — the
entropy contribution is non-trivial on hosts that don't expose
RDRAND to the guest.

### virtio-input — Keyboard + Pointer

[`virtio_input.cpp`](../../kernel/drivers/virtio/virtio_input.cpp).
PCI class 18 (Input).

- **Queues**: `eventq` (0, device → driver) and `statusq` (1, driver →
  device for LED status updates), both routed to MSI-X entry 0 via
  `VirtioBindQueuesMsix` with polling fallback.
- **Wire format**: a stream of `virtio_input_event {type, code,
  value}` records, one per used-ring buffer — the exact Linux
  evdev shape.
- **Keyboard decode & statusq LED delivery**: `EV_KEY` keyboard codes
  translate to the shared kernel `KeyEvent` via the active PS/2 keymap
  and feed `KeyboardInjectEvent`. Lock keys (`KEY_CAPSLOCK=58`,
  `KEY_NUMLOCK=69`, `KEY_SCROLLLOCK=70`) toggle on initial press edge
  (`value == 1`) and publish `EV_LED` (`LED_NUML`, `LED_CAPSL`,
  `LED_SCROLLL`) + `EV_SYN` records over `statusq` via
  `VirtioInputSetLeds` / `VirtioInputGetLeds`.
- **Pointer & tablet decode**: `EV_REL` deltas (`REL_X` / `REL_Y` /
  `REL_WHEEL`), `EV_ABS` tablet coordinates (`ABS_X` / `ABS_Y`,
  converted to relative deltas after anchoring on the first frame),
  and `BTN_*` mouse buttons flush as one `MousePacket` on `EV_SYN`
  through `MouseInjectPacket`.
- **Completion & multi-device support**: up to 4 concurrent
  `virtio-input` PCI functions (`kMaxVirtioInputDevices = 4`, e.g.
  simultaneous `virtio-keyboard` + `virtio-tablet` + `virtio-mouse`)
  bind into isolated `InputState` slots with per-slot MSI-X IRQ handler
  thunks (`kInputSlotIrqHandlers`) and per-device `EV_ABS` / `EV_REL`
  accumulators. Each slot's generation-scoped `virtio-input-evt-poll`
  task sleeps on its `poll_wait` queue woken by the MSI-X ISR (or 1-tick
  polling fallback when MSI-X is absent). `VirtioInputSetLeds` fans LED
  updates out to every attached slot with an active `statusq`.
- **Boot sentinel**: each device's `ID_NAME` config string is read
  and logged (`attached (keyboard/pointer, eventq+statusq) name="…"`).

### virtio-gpu — Display

Lives at [`kernel/drivers/gpu/virtio_gpu.cpp`](../../kernel/drivers/gpu/virtio_gpu.cpp),
not in the virtio tree — the GPU class has enough device-specific
state (scanouts, 2D resources, command rings) that it earns its own
home. It does negotiate features through the same `VirtioPciLayout`,
though. See [Graphics Drivers](Graphics-Drivers.md).

### virtio-scsi / -vsock — Minimal class drivers

`virtio_scsi.cpp` attaches a virtio-scsi host adapter (control, event and
request queues) and exposes one synchronous command path,
`VirtioScsiExecute(target, lun, cdb, ...)`; its boot self-test checks the
wire encoding and issues a live INQUIRY when a device is attached.
`virtio_vsock.cpp` attaches a virtio-vsock device (RX, TX and event queues),
reads the guest CID and exposes `VirtioVsockSendPacket` /
`VirtioVsockPollRx`; its self-test covers headers, credit math and the stream
state machine. Neither is wired into the block layer or a socket family yet.
A function whose probe fails is parked with `VirtioPciParkUnclaimed`
(`kStatusFailed`, Bus Master Enable cleared).

## Probe Lifecycle

Every device class follows the same dance, factored into the fabric:

1. `VirtioInit()` finds the PCI BDF + reads the device class.
2. The class dispatch table calls `virtio_<class>::Probe(bdf, layout)`.
3. The probe negotiates features, resets the device, allocates and
   posts queues, sets `DRIVER_OK`.
4. The probe registers with the relevant kernel subsystem (block layer,
   network stack, console mirror, entropy pool).
5. The probe records itself in the virtio fabric's `GetStats()` table
   so the boot inventory line and the shell `virtio` command can list it.

A probe failure rolls back its own allocations and logs a one-line
explanation; it does not panic. The fabric keeps probing the next
device.

## Threading and Locking

- **Probe path**: single-threaded boot context; no locking needed.
- **TX path (net, console, blk write)**: each queue has a spinlock
  protecting the descriptor ring submit pointer. IRQ-safe (the lock is
  held with IRQs masked).
- **IRQ tail**: all active classes (`blk`, `net`, `rng`, `console`,
  `input`, `balloon`) bind MSI-X entry 0 via `VirtioBindQueuesMsix`
  (no `isr`-register read needed — that register only services INTx),
  drain or wake under their queue spinlock / wait queue, and sweep the
  used ring on chunk wakeup (`EvaluateChunkWake`) or fall back to
  polling when MSI-X is `Unsupported`.

## Capability Gates

VirtIO probes run at boot under the kernel's own privilege; user-mode
callers reach virtio devices indirectly through the relevant subsystem
gate (`kCapFsRead` on `read()` against a virtio-blk-backed file,
`kCapNet` on a socket served by virtio-net, etc.).

## Known Limits / GAPs

- **Config-change interrupts not consumed.** `msix_config` stays parked
  at `VIRTIO_MSI_NO_VECTOR` (`0xFFFF`); runtime capacity/target changes
  are read via explicit poll/reconcile calls.
- **Driver domain (`"drivers/virtio"`).** Registered via
  `KERNEL_INITCALL(Drivers, "drivers/virtio.module", ...)` in
  `virtio.cpp`. `VirtioShutdown` bumps `VirtioModuleGeneration()` first
  so `virtio-input` and `virtio-console` workers retire cleanly, parks
  and releases queues/frames for `input`, `console`, `balloon`, and
  `rng`, and reuses cached BAR capability MMIO mappings on re-init while
  leaving live `vblk0` mounts and `"drivers/net"`-owned `virtio-net`
  undisturbed.
- **scsi / vsock** have class drivers with a synchronous command / packet
  API only: no block-layer registration for virtio-scsi LUNs and no
  `AF_VSOCK` socket family on top of virtio-vsock.

## Related Pages

- [PCIe Enumeration](PCIe-Enumeration.md) — discovers virtio devices
- [Storage](Storage.md) — virtio-blk slots into the block layer
- [Networking Drivers](Networking-Drivers.md) — virtio-net slots into
  the network stack
- [Graphics Drivers](Graphics-Drivers.md) — virtio-gpu (lives in the GPU
  tree, not the virtio tree)
- [QEMU Smoke](../tooling/QEMU-Smoke.md) — virtio is the default driver
  path under QEMU
- [Memory Management](../kernel/Memory-Management.md) — DMA-coherent
  allocator that backs virtio descriptors
