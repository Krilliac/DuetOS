# VirtIO Devices

> **Audience:** Driver authors, kernel hackers running under QEMU / KVM
>
> **Execution context:** Kernel — probe in early driver init; ring drain
> in the MSI-X IRQ tail with self-healing chunk-wakeup sweeps and
> automatic polling fallback
>
> **Maturity:** v1 — fabric + 9 device classes dispatched (gpu handled in `drivers/gpu`); MSI-X IRQ routing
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
                                                (drivers/gpu/virtio_gpu)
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
- A display surface (virtio-gpu) that doesn't need a real GPU

`tools/qemu/run.sh` boots with NVMe, AHCI, xHCI, e1000e and Intel HDA,
and adds `virtio-rng`, `virtio-balloon` and a `virtio-blk` scratch disk
so the virtio code is exercised; see
[QEMU Smoke](../tooling/QEMU-Smoke.md).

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
used rings, computes notify offsets, and exposes `VirtioQueuePublish()` /
`VirtioQueueTryPop()` helpers each device class reuses.

`VirtioQueueTryPop` treats the used ring as untrusted (S13): it faults the
queue (`VirtioQueue::faulted`, cleared by `VirtioQueueReprogram`) when
`used->idx` runs ahead of the buffers the driver published or an id is
outside the ring, and pops nothing afterwards. virtio-blk also only retires
in-flight slot heads and fails waiters fast on a faulted queue. The fault is
logged once; drains that repost every popped buffer (scsi events, console ctrl
RX, vsock events) also cap one call at `queue_size` pops. See
Design-Decisions "virtio: hostile used rings fault the queue".

**DMA isolation (DP-20).** `VirtioPciProbe` gives every virtio function
except virtio-gpu (which has no DMA identity yet) its own IOMMU DMA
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
device is skipped (with a `KLOG_WARN` for the operator). The probe's
initial reset must read back 0 (`ResetDevice`) within 100 ms
(`kResetAckTimeoutNs`, a `time::SpinDeadline`, so it ends even without a
clocksource): a device that never acknowledges it may still own rings from
before the probe, so it is parked and the probe fails, with the stuck
status kept in `device_status_after_reset`. The park's own reset-ack poll
uses the same deadline.

**Parking and quiescence.** `VirtioPciParkUnclaimed` returns true only when
Bus Master Enable reads back clear after the write *and* the reset is
acknowledged. On false (BME write dropped, no reset ack, function reads as
gone) the device may still DMA or act on buffers it fetched, so every caller
keeps its rings, buffers and MSI-X vector allocated (bounded leak, one WARN;
a kept vector is quarantined: its field is cleared, its handler stays bound):
virtio-blk (quiesce, detach, failed probe), console, input (quiesce and the
probe's poll-worker failure path), scsi, vsock, balloon and rng. vsock still
resets its stream table, guest CID and TX flag on that path. The DMA identity
is still released fail-closed, so an isolating IOMMU blocks whatever the
device attempts. virtio-blk latches the result in `reset_unconfirmed` (set by
a failed request's quiesce, a failed re-init or detach's own park). Detach
returns `VirtioDetachResult::Busy` without sleeping while any request slot,
re-init, or quiesce is in flight; once idle or quiesced, an unconfirmed park
causes detach to unregister the block handle and drop the DMA identity without
freeing any vector, ring or scratch page. The kept ring stays set
up, so `VirtioQueueSetup` refuses every later virtio-blk probe and the disk
cannot re-attach until reboot (fail-safe; `GAP` marker in `VirtioBlkDetach`;
vsock behaves the same way). A failed request
still returns its caller's buffer after an unconfirmed quiesce (GAP marker
in `VirtioBlkSubmitAndWait`).

**Device config window.** Every class driver reads a `device_cfg` field only
when `VirtioDeviceCfgCovers(device_cfg_length, offset, bytes)` holds; a
shorter window falls back to the field's default (virtio-blk capacity /
blk_size, virtio-input `ID_NAME`, virtio-balloon `num_pages` / `actual`) or
fails activation (virtio-net MAC / status).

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
  `FLUSH`, `DISCARD`.
- **Units**: `capacity`, the request header's `sector` and a discard
  range count 512-byte sectors whatever `blk_size` says (virtio 1.2
  §5.2.4 / §5.2.6). `blk_size` (512..4096, power of two) only picks the
  logical block size registered with the block layer; LBAs, block counts,
  the probe capacity and the resize ISR's re-read all convert at the
  boundary (`VirtioBlkLbaToSector`, `VirtioBlkCapacityToBlocks`,
  `VirtioBlkDiscardSectors`). Checked live with QEMU
  `logical_block_size=4096`: vblk0 registers 4096 blocks of 4 KiB and the
  self-test passes (the old driver registered 8x the capacity and its FAT
  probe read failed with `IOERR`).
- **Read/write/flush/discard**: all wired through the `BlockOps`
  vtable, all funnelled through one `VirtioBlkSubmitAndWait` helper.
  A `VIRTIO_BLK_F_RO` device registers `kBlkOpsRO` (no write op), so
  `BlockDeviceIsWritable` reports it read-only and filesystems mount it
  RO.
- **Detach / failed probe**: `VirtioBlkDetach` runs in Device Manager UI
  dispatch and never sleeps: when a re-init, an in-flight quiesce, or any
  request slot is active it returns `VirtioDetachResult::Busy` and tears down
  nothing (Device Manager shows `EJECT BUSY <bdf>: DRIVER BUSY, RETRY`,
  mirroring `VirtioScsiDetach`). Once idle, it clears `up` under `vq_lock`,
  parks inline without sleeping, and unregisters the block handle (and every
  partition view on it) before releasing the DMA identity, so an old handle
  can never reach a re-probed disk; the next successful probe registers a
  fresh handle. After a detach that kept the DMA (an unconfirmed park)
  `g_blk.q` stays set up and every re-probe fails at `VirtioQueueSetup`, so
  virtio-blk stays detached until reboot. A probe that fails after queue setup
  (`UnwindFailedProbe`) parks the function first, then frees the MSI-X
  vectors, the rings and the scratch page.
- **Completion**: IRQ-driven when the probe binds MSI-X table entry 0
  (`VirtioBindQueuesMsix` → `pci::PciMsixBindSimple` +
  `VirtioQueueMsixVectorSet`, both before `DRIVER_OK`); the handler
  drains the used ring (`DrainCompletedSlots`), marks slots done and
  wakes only the owner of each finished slot, on that slot's own
  `WaitQueue`. The wait is sequence-checked, so a completion between the
  last check and the sleep is not lost. After a wait that timed out,
  `WaitForSlot` sweeps the used ring under `vq_lock` (`EvaluateChunkWake`)
  and reads the device-present register, making IRQ mode self-healing
  against missed MSI-X edges; completions found that way are counted
  (`lsblk`, `MISSED COMPLETION IRQS`). A normal completion does no MMIO. If MSI-X is unavailable the driver falls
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
  flowed through the ISR. It writes only to a disk that carries the scratch
  marker in sector 0 (`tools/qemu/make-scratch-disk.sh` makes one,
  `VirtioBlkSelfTestMayWrite` checks it) and only reads from any other.
  The GPT probe logs the missing 0x55AA of a marked disk at Info, not as a warning.
  Emits `[virtio-blk-selftest] PASS (irq-completion, N requests, read-write)`
  or `... read-only)`; `profile-boot-smoke.sh bringup` requires the read-write
  form on a build with boot self-tests, because `run.sh` attaches a marked disk.
  Only the `[boot] DuetOS build flavor:` line says whether a build has them: a
  run whose log has no whole one fails instead of dropping the requirement.

Config-change interrupts are consumed when the queue MSI-X bind succeeds:
MSI-X entry 1 routes to `VirtioBlkConfigIrqHandler`, which re-reads
`capacity` and publishes a grow/shrink (in blocks) through
`BlockDeviceUpdateCapacity`. GAP: polling mode and single-entry MSI-X tables
still miss a runtime resize — revisit if a hot-resize workload appears.

### virtio-net — Network Interface

[`virtio_net.cpp`](../../kernel/drivers/virtio/virtio_net.cpp). PCI class
1 (Network).

- **Queues**: `receiveq` + `transmitq`, one RX/TX queue pair; MQ is not
  negotiated.
- **Descriptor chains**:
  - TX: 1 descriptor per frame, in a 2 KiB slot that holds the 12-byte
    virtio-net header and the frame. 32 slots. `SendFrame` takes finished
    slots back, queues the frame and returns; it never waits for the host. A
    host that is slow to finish only fills the ring: then the frame is refused
    and the link stays up. A completion for a slot that is not in flight
    faults the device; a vanished device is marked offline.
  - RX: 1 descriptor per slot, 2 KiB buffer (12-byte virtio-net header +
    up to 2036 bytes of Ethernet frame). 32 slots pre-posted at probe.
  - After a forged completion on either ring the device is faulted and marked
    offline: nothing is sent or received until the driver is restarted.
  - The header is 12 bytes because `VIRTIO_F_VERSION_1` is always
    negotiated: `num_buffers` is then present even without `MRG_RXBUF`.
    Sent frames carry 0. Received frames must carry 0 or 1: the
    specification asks for 1, QEMU before 10.0 does not write the field.
- **Features negotiated**: `VERSION_1`, `MAC` (use device-cfg MAC) and
  `STATUS` (read link state, once a second).
- **TX**: live via `VirtioNetTransmit` + the kernel net stack's owned
  interface binding (`NetStackBindInterfaceOwned`). **RX**: live —
  `VirtioNetRestart` binds MSI-X entry 0 for `receiveq` when available
  so the `virtio-net-rx-poll` worker wakes on packet arrival and sleeps
  otherwise ([idle sleep](#idle-sleep-of-the-interrupt-driven-tasks)),
  validates each completion via
  `InspectRxCompletion`, and injects the Ethernet payload into the
  stack via `NetStackInjectRx`.
- **Restart-safe lifecycle**: `VirtioNetProbe` stages and fingerprints
  the transport with BME off; `VirtioNetRestart` validates the exact
  BDF + capability fingerprint and activates queues; `VirtioNetQuiesce`
  closes admission, joins the worker, unbinds the stack receipt, resets
  the device, verifies BME off, and frees DMA pages. S3 resume
  (`VirtioNetSuspendResume`) re-routes the RX queue's MSI-X entry before
  `DRIVER_OK`, since the reset dropped it; a refused route is noticed
  by the worker's safety timeout, which then polls every tick.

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

- **klog mirror (port 0)**: once a console attaches with its RX worker
  running, the driver installs `core::SetLogMirror`. klog calls the hook
  with every assembled line that passed the runtime level filter, from any
  context. The hook only copies the line into a static 8 KiB FIFO
  ([`virtio_console_mirror.h`](../../kernel/drivers/virtio/virtio_console_mirror.h)):
  producers exclude each other with a try-flag and drop whole lines,
  counted, when it is busy or full. The RX worker drains up to 4 x 256-byte
  chunks per wakeup to port 0 with peek/commit, so a failed TX loses
  nothing. A port that is not routable yet (multiport PORT_ADD still
  pending) is neither a failure nor a consumption. Three TX failures in a
  row uninstall the mirror (`klog mirror disabled after repeated TX
  failures`). Drops are reported in-band as `[virtcon] klog mirror dropped
  N lines`. On by default; `virtcon=off` on the cmdline keeps it off.
  Install logs `klog mirror active on port 0`, which
  `tools/test/virtio-console-klog-smoke.sh` expects in the host-side
  chardev file (with a `virtcon=off` negative control). Quiesce unhooks klog
  first. Lines queued before a detach are sent after the next attach.

GAP: lines logged before the console attaches, and panic output (the
worker never runs after a panic), are not mirrored; no `ConsoleMux` session
is routed to the console yet (RX still feeds the keyboard).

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
- **Following the host (S27)**: probe starts one `virtio-balloon` worker
  per attach that re-runs `VirtioBalloonReconcile` every 1 s, so a target
  the host changes after boot is honoured. `VirtioBalloonQuiesce` waits
  for an in-progress pass before freeing. A balloon stopped by an
  unacknowledged batch stays stopped until reset.

### virtio-rng — Entropy

[`virtio_rng.cpp`](../../kernel/drivers/virtio/virtio_rng.cpp). PCI class
4 (Entropy).

- **Queues**: single `requestq` bound to MSI-X entry 0 via
  `VirtioBindQueuesMsix` with self-healing used-ring drain and polling
  fallback.
- **Sink**: `core::RandomMix` — every batch is hashed into the kernel
  DRBG key and credited ([`kernel/util/random.h`](../../kernel/util/random.h));
  the first 64-byte pull seeds the pool (`RandomIsSeeded`) on a CPU
  without RDRAND when the early TSC-jitter run was refused (a credited run
  has seeded it before `AuthInit`). That pull happens in
  `BootBringupDevices`, after such a boot's auth/rbac seals were already
  refused; boot registers a
  deferred-seal handler (`PersistenceSetDeferredSealHandler`) and both
  `VirtioInit` call sites (`BootBringupDevices` and the `drivers/virtio`
  fault-domain restart callback in `kernel/drivers/virtio/virtio.cpp`)
  call `PersistenceFlushDeferredSeals()` (see
  [Persistence](../security/Persistence.md)), so sealing works for the
  rest of that boot and late seeding after a boot-time timeout or
  health-check rejection also flushes the refused seals.
  The driver logs only the byte count, never the bytes; a pull that
  fails the pool's health check (e.g. the device wrote fewer bytes than
  its `used_len` claims into the zeroed buffer) earns no credit.

This is the only virtio device that's "live" in the sense that it
matters even when no other device of its class is in use — the
entropy contribution is non-trivial on hosts that don't expose
RDRAND to the guest.

### Idle sleep of the interrupt-driven tasks

The virtio-net, virtio-input and virtio-console workers and the xHCI poll
task share one sleep gate,
[`irq_poll_gate.h`](../../kernel/drivers/irq_poll_gate.h). The interrupt
handler bumps a sequence and wakes; the task samples the sequence, drains
its ring and blocks only if the sequence has not moved, so an event that
lands between the drain and the sleep is never slept on. The sleep has a 1 s
safety timeout ([`irq_poll_policy.h`](../../kernel/drivers/irq_poll_policy.h)):

- Work found by the timeout, with no interrupt counted, is a **lost
  interrupt**. The task logs `interrupt lost - polling every tick` and goes
  back to a 1-tick poll for that device.
- After 16 passes in a row that an interrupt did announce, it logs
  `interrupts work again` and returns to the long sleep.
- Without MSI-X the task polls every tick, as before.

The console worker also drains the klog mirror. A klog producer may hold any
lock and must not wake a task, so a timer callback (`KlogMirrorDoorbell`,
every 2 ticks) wakes the worker when lines are queued.

`tools/test/idle-wakes-smoke.sh` boots with all four devices and fails when a
task wakes more than 15 times in a 5 s heartbeat (it was about 500). The
console worker is allowed 40: it wakes about 20 times to mirror the lines the
heartbeat itself logs. It reads the log through `tools/test/guest-log.sh`, so a
heartbeat line that the guest is still writing is neither counted nor judged.
`tests/host/test_irq_poll_gate.cpp` covers the policy and the lost-wake window.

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
  and go through `HidKeyboardDeliverEvent` (an open kernel prompt first, then
  the input queue). Lock keys (`KEY_CAPSLOCK=58`,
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
  task sleeps until the MSI-X ISR signals its `poll_gate`
  ([idle sleep](#idle-sleep-of-the-interrupt-driven-tasks)). `VirtioInputSetLeds` fans LED
  updates out to every attached slot with an active `statusq`.
- **Boot sentinel**: each device's `ID_NAME` config string is read
  and logged (`attached (keyboard/pointer, eventq+statusq) name="…"`),
  bounded by the 63-byte buffer, the size the device reports and the
  config window (`device_cfg_length - 8`).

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
wire encoding and issues a live INQUIRY when a device is attached,
printing `[virtio-scsi-selftest] FAIL (live INQUIRY)` (plus a
`kBootSelftestFail` probe) when that command fails.
The adapter has one request slot (descriptor chain 0, the req/resp header
area of the scratch page and a 4 KiB bounce page). A sleeping mutex,
`g_scsi_exec` (`sync::AdaptiveMutex`), owns that slot for a command's whole
life, from build through publish and wait to copy-out. Concurrent callers
queue on it, and `VirtioScsiQuiesce` / `VirtioScsiDetach` own it before any
teardown, so they never free the pages under an in-flight command.
`VirtioScsiQuiesce` (module shutdown, task context) waits for it.
`VirtioScsiDetach` is the Device Manager eject and runs in UI dispatch, so
it only tries: while a command is in flight it returns
`VirtioDetachResult::Busy` and tears nothing down, `VirtioPciDetachDevice`
passes that on (`NotMine` / `Busy` / `Detached`) and the Device Manager
shows `EJECT BUSY <bdf>: DRIVER BUSY, RETRY`, like RSCN's BUSY.
`VirtioScsiPresent` does not sleep either. A command that times
out, or whose device vanishes mid-wait, quiesces the adapter before the
mutex is released, so a late completion can never land on the next command.
Every later call then fails closed on `!up` until the adapter is re-probed.
A caller that waited while the owner quiesced re-checks `up`/`attached`
under the mutex before it touches the layout. Host test:
`tests/host/test_virtio_scsi_exec.cpp` (real `virtio_scsi.cpp`, fake
transport, real threads).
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
   for the boot inventory line.

A probe failure rolls back its own allocations and logs a one-line
explanation; it does not panic. The fabric keeps probing the next
device.

Host coverage of the rollback ladders: `tests/host/test_virtio_probe_unwind.cpp`
runs the real `VirtioScsiProbe` and `VirtioVsockProbe` (and, as the separate
target `test_virtio_console_probe_unwind`, `VirtioConsoleProbe` multiport and
single-port) over a ledger-fake transport, in polling and MSI-X modes. Every
`VirtioQueueSetup` and `VirtioDmaAllocPage` is failed in turn; after each
failed probe (or after `Quiesce` when the driver tolerated the failure) no
queue, page or MSI-X vector may stay live and nothing may be freed twice, and
the first probe the sweep never reaches must succeed with the pinned
allocation count (scsi 5, vsock 5, console 8 / 4). The unconfirmed-park leg
(`VirtioPciParkUnclaimed` false) must keep every queue, page and the vector.
The transport's own page accounting is covered by
`test_dma_strict_audio_other`, the DMA domain lifetime by `test_dma_strict_*`.
GAP: virtio-input, virtio-blk and virtio-gpu probe ladders and the HDA probe
rollback (MMIO + scheduler) have source-contract coverage only.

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

- **Config-change interrupts.** Only virtio-blk routes `msix_config`
  (entry 1, capacity resize); every other class leaves it at
  `VIRTIO_MSI_NO_VECTOR` (`0xFFFF`) and reads runtime changes via explicit
  poll/reconcile calls.
- **Driver domain (`"drivers/virtio"`).** Registered via
  `KERNEL_INITCALL(Drivers, "drivers/virtio.module", ...)` in
  `virtio.cpp`. `VirtioShutdown` bumps `VirtioModuleGeneration()` first
  so `virtio-input` and `virtio-console` workers retire cleanly. A
  single-function eject (`VirtioPciDetachDevice`) does not bump it: the
  generation is the whole-module exit signal, and each class Detach retires
  only the matched function's worker through its `DriverWorkerLease`.
  Shutdown parks
  and releases queues/frames for `input`, `console`, `balloon`, and
  `rng`, and reuses BAR capability MMIO mappings on re-init through
  `mm::MapMmioShared` (the former private virtio cap cache is gone) while
  leaving live `vblk0` mounts and `"drivers/net"`-owned `virtio-net`
  undisturbed.
- **scsi / vsock** have class drivers with a synchronous command / packet
  API only: no block-layer registration for virtio-scsi LUNs and no
  `AF_VSOCK` socket family on top of virtio-vsock. `VirtioScsiExecute` now
  serialises callers and quiesces on timeout. A virtio-scsi block adapter
  still needs an in-place host reset after a timed-out command (today the
  adapter stays down until re-probed), plus a QEMU `virtio-scsi-pci` smoke
  device.

## Related Pages

- [PCIe Enumeration](PCIe-Enumeration.md) — discovers virtio devices
- [Storage](Storage.md) — virtio-blk slots into the block layer
- [Networking Drivers](Networking-Drivers.md) — virtio-net slots into
  the network stack
- [Graphics Drivers](Graphics-Drivers.md) — virtio-gpu (lives in the GPU
  tree, not the virtio tree)
- [QEMU Smoke](../tooling/QEMU-Smoke.md) — how the QEMU boot is set up
- [Memory Management](../kernel/Memory-Management.md) — DMA-coherent
  allocator that backs virtio descriptors
