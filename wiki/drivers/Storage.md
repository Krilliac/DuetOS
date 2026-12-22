# Storage (NVMe + AHCI)

> **Audience:** Driver authors, FS authors
>
> **Execution context:** Kernel — IRQ + softirq + process
>
> **Maturity:** v0 NVMe (MSI-X completion + Flush + DSM Deallocate);
> AHCI v1 (read + write + FLUSH CACHE EXT + DSM TRIM); virtio-blk
> (read + write + Flush + DISCARD; MSI-X completion + 10 in-flight
> request slots). Power-loss durability path live on every backend.

## Overview

DuetOS storage stack today:

```
[ VFS path resolution ]                kernel/fs/
        |
[ Filesystem backend ]                 fs/fat32/, fs/ext4/, fs/ntfs/, fs/ramfs/
        |
[ Block layer (light) ]                kernel/drivers/storage/block.{h,cpp}
        |
[ Storage driver ]                     kernel/drivers/storage/{nvme,ahci,sdhci_pci}.cpp
        |
[ PCIe device ]
```

The block layer is intentionally thin in v0 — read paths dominate, and
each FS backend talks to the storage driver through a small "read N
sectors at LBA" interface.

## NVMe

**S3 suspend and rollback (DP-10).** `NvmeSuspendPrepare` marks every
controller `suspended` and offline; `ResumeController` brings it back and
runs in two situations: the real wake (IF=0, one CPU) and a rolled-back
suspend (a later participant refused, or the APs would not park) where the
other CPUs keep running. `suspended` now stays set until `ResumeController`
returns, so `NvmeHotplugPoll`, `NvmeHealthPoll` and `HandleDetachController`
cannot detach a half-resumed controller (detach also re-checks `suspended`
under the lifecycle lock and consumes nothing, so the first poll after the
resume recomputes the real state). The queue-lock bypass the resume needs (a
frozen task may hold a queue mutex) is owned by the resuming CPU's APIC id, not
global, so other CPUs still take the locks among themselves during a rollback.
They are not excluded from the resumer: that is safe only because the
controller stays offline until the bypass has ended (`ResumeController` drops
`ResumePolledScope` before it publishes `online`), and because every entry
point, `NvmeReadSmartLog` included, enters the in-flight scope before it checks
`online`, so no I/O was in flight when suspend prepared (GAP marker in
`nvme.cpp`). `ResumeController` also assumes a single caller. Host test:
`tests/host/test_storage_nvme_cid_timeout_deep.cpp`, which pins both orders.

**Crash-dump writes on a live system (DP-11, B21).** A ring-3 crash minidump
runs the NVMe panic writer in trap context with IRQs off while every other CPU
keeps doing I/O, so the writer only try-locks the staging, queue and admin
locks. The writer is owned by its CPU (`g_panic_write_apic`): only that CPU
polls for completions and, inside a real kernel panic, bypasses the queue
locks; other CPUs keep sleeping on the MSI-X completion and taking the locks.
Suspend still refuses while any CPU is writing a dump (between chunks the
in-flight counter is 0). When a dump write times out and `admin.lock` is held
elsewhere, the writer cannot send the Abort, and it no longer quiesces a disk
the rest of the system is using: the command stays outstanding as the I/O
queue's orphan. Until it is gone no panic writer reuses the staging buffer it
names (the persist reports the device busy); the next task-context I/O waits
for its completion, then Aborts it, and only then quiesces; a late completion
consumed while another command waits clears it as well. A later real kernel
panic loses its disk persist the same way: its writer bypasses the locks but is
still TryOnly, so an orphan nobody reclaimed makes it report "SKIPPED (NVMe
busy)" (the debugcon copy is still emitted). Flush and DSM trim do not use
the staging buffer and submit without reclaiming the orphan, so `PostSqe` skips
the orphan's CID when the 16-bit counter wraps round to it: a new command never
takes the orphan's late completion as its own. The AHCI panic writer is owned by
its CPU too (`g_ahci_panic_write_apic`): other CPUs' slot-0 commands keep
sleeping on MSI and taking `p.irq_lock`, also in the panic window before the
NMI halt. Host tests: `tests/host/test_storage_nvme_cid_timeout_deep.cpp`,
`tests/host/test_storage_ahci_slot0_recovery_deep.cpp`.

**Normal shutdown notification (L03).** Before a reboot or power-off,
`NvmeShutdownPrepare` (a `ControllerOff` shutdown hook, see
[Power Management](Power-Management.md#shutdown-preparation-storage-flush))
takes every controller offline, waits up to 2 s for in-flight I/O to
drain, writes CC.SHN=01b and waits for CSTS.SHST=10b (shutdown processing
complete) within `NvmeShutdownBudgetMs` (5 s floor; RTD3E is not cached
yet, so the floor is what applies). `NvmeSuspendPrepare` sends the same
notification before it clears CC.EN, and refuses the suspend (rolling
back) if the controller never reports SHST=10b. Resume needs nothing new:
`ResumeController` writes a fresh CC with SHN=00b. Bit helpers:
`kernel/drivers/storage/nvme_shutdown.h`.

`kernel/drivers/storage/nvme.cpp`.

- Polling admin queue (used only during bring-up); **MSI-X
  vector for the I/O completion queue** so I/O blocks on a wait
  queue instead of burning CPU. Polling fallback preserved for
  controllers that don't expose MSI-X. The waiter samples the
  interrupt sequence before its last look at the CQ and blocks with
  `WaitQueueBlockIfSequenceUnchangedTimeout`, so an interrupt taken
  on another CPU in between is never slept through. The 1-tick
  timeout is a backstop only (missed interrupt, CSTS and CAP.TO
  checks); completions it had to find are counted and shown by
  `lsblk` as `MISSED COMPLETION IRQS` (0 on a healthy path; it rises
  with every request when NVMe MSI-X had to stay masked because the boot
  CPU's APIC ID is above 255). AHCI
  and virtio-blk wait the same way. Host test:
  `tests/host/test_storage_wait_lost_wake.cpp`. See
  [Scheduler → Blocking Primitives](../kernel/Scheduler.md#blocking-primitives-sister-doc).
- Identify Controller + Identify Namespace at probe time. MDTS
  honoured; CAP.MPS validated against host page size; CAP.TO is
  the upper bound on every CSTS.RDY transition.
- 512-byte and 4 KiB sector support (LBA Format 0 from Identify
  Namespace).
- **Any transfer length, direct DMA.** `NvmeDoIo` splits a request into
  commands of at most MDTS bytes. When the buffer is physically
  contiguous direct-map memory, dword aligned and covered by the
  controller's IOMMU domain (`NvmeDirectPhys`), the PRPs name the
  caller's pages, up to 1 MiB per command. Anything else, and every
  panic write, is copied through the 64 KiB staging buffer. One I/O
  command is outstanding per controller at a time.
- **When a direct transfer fails** the caller gets its buffer back only
  after the controller is seen unable to write to it: Abort with the CQE
  consumed, CSTS.RDY=0, the function gone, or PCI bus mastering reading
  back 0 (`NvmeDmaSeenStopped`; `ctrl.faulted` alone is not proof). If
  none holds, the request sleeps with no lock held until one does, and a
  driver restart (`NvmeTeardown`) is refused meanwhile. Bus mastering is
  turned on, at bring-up and at a reattach, only after CSTS.RDY=0. Host
  test: `tests/host/test_storage_nvme_cid_timeout_deep.cpp`.
- **NVMe Flush (opcode 0x00) wired** — `BlockDeviceFlush`
  routes through `NvmeBlockFlush`, which issues a Flush command
  on the I/O queue and waits for completion. NVMe Base Spec §5.2:
  controllers with VWC=0 complete this as a no-op, controllers
  with VWC=1 commit their volatile write cache.
- **NVMe Dataset Management Deallocate (opcode 0x09, AD=1)
  wired** — `BlockDeviceDiscard` routes through `NvmeBlockDiscard`
  with a single 16-byte range descriptor. Required for SSD
  longevity; without it write amplification destroys consumer
  SSDs in weeks of real-world use.
- The boot self-test only reads LBA 0 and checks the 0x55AA
  signature. It never writes to the disk, so it does not prove the
  write path.

**Failed bring-up and teardown stop DMA first (C-U2).** Every
`BringUpControllerBound` failure after bus mastering is enabled goes
through `AbortBringUp`, and `TeardownController` through the same
`StopControllerDma`: CC.EN=0 and CSTS.RDY=0, MSI-X masked, the pool vector
returned with `IrqFreeVector` (drained, so no handler reads `io.cq` after it
is freed), then PCI Command.BME cleared; only then are the queue, IDENTIFY
and staging pages freed. If neither RDY=0 nor the BME write is confirmed the
pages are leaked (`dma_quiesce_failed`), never recycled. Before, a probe that
failed after CC.EN=1 (namespace enumeration, I/O queue creation, block
registration) freed the queues with the controller live, and the vector was
never returned. Host test: `tests/host/test_storage_nvme_bringup_abort_w3u_c1.cpp`.

Up to 8 active namespaces per controller are enumerated, each its own
block device.

Pending: per-CPU queues, ZNS. None
needed for "files survive a power cut" — that bar is cleared.

## AHCI

`kernel/drivers/storage/ahci.cpp`.

- Standard SATA AHCI command-list ring with command slot 0 used
  serially.
- Read DMA EXT (0x25) and Write DMA EXT (0x35) both live.
- **FLUSH CACHE EXT (0xEA) wired** — `BlockDeviceFlush` routes
  through `AhciBlockFlush`, which builds a no-PRDT command on
  slot 0 (data set is the volatile write cache, not the bus).
  ACS-4 §7.10.
- **DATA SET MANAGEMENT TRIM (0x06 with FEATURES=0x01) wired**
  — `BlockDeviceDiscard` routes through `AhciBlockDiscard`,
  which packs the requested LBA range into 8-byte descriptors
  (6-byte LBA + 2-byte count, up to 64 per 512-byte payload
  sector) and issues the command on slot 0. ACS-4 §7.11.
- **Any transfer length (C-B18).** One READ/WRITE DMA EXT command
  carries at most 1 MiB (`kAhciMaxXferBytes`; it was 8 sectors), in one
  PRDT entry; `AhciBlockRead` / `AhciBlockWrite` split a longer request
  into such commands on slot 0 (`AhciTransferChunked`). A failed write
  may have written its earlier chunks. A buffer the block layer has to
  bounce still arrives in 64 KiB pieces. Host test:
  `tests/host/test_storage_ahci_chunked_xfer_w3u_c1.cpp`.
- **Stuck engine.** The PRDT of a read or write points at the caller's
  memory, so a command whose engine will not halt (PxCMD.CR stays set
  after a COMRESET) must not outlive the request. `StopStuckHbaDma`
  clears PCI bus mastering before `IssueSlot0` returns and takes the
  HBA's other ports offline. The next hotplug poll (heartbeat, every 5 s)
  resets the HBA (GHC.HR, `RecoverCutHba`), turns bus mastering back on and
  spins the ports up. Each drive is reattached by the first poll that sees
  its link, so a link that still trains after the reset costs one more poll.
  Requests to all drives of that HBA fail in between. If a sibling's command
  is still running, the reset waits for it (30 s at most); if the HBA does
  not finish the reset, DMA stays off and its drives stay offline.
- **Stuck on driver memory.** IDENTIFY, flush, standby and TRIM name only
  the port's scratch page, which is kept while the engine is stuck. They
  cost that one drive, never its siblings, at boot or later. No HBA reset
  is tried then: the drive stays offline until its engine stops, in
  practice until a reboot.
- **Known limit.** A drive that wedges its engine on every read costs its
  HBA a reset each time; nothing locks it out.
- **Spin-up after a reset.** GHC.HR and an S3 power loss clear PxCMD.SUD on an
  HBA with staggered spin-up (CAP.SSS) and PxCMD.POD on a port with cold
  presence detection (AHCI 1.3.1 sec 10.4.3). The link then stays down until
  software sets them. The hotplug poll does so for every offline or empty
  implemented port (`SpinUpOfflinePort`) before it looks at the link. Proven on
  the model HBA only: QEMU's HBA reports no staggered spin-up.
- **Signature after a reset.** GHC.HR, a COMRESET and an S3 power loss leave
  PxSIG at all ones and PxTFD busy until the drive's first register FIS.
  QEMU's HBA takes that FIS only with PxFB set and PxCMD.FRE on, so
  `PortStart` sets FRE before it waits for PxTFD, and `StartSataPort` judges
  the signature after that. The hotplug poll starts an offline port whose
  signature is missing once per reset or link-up; a drive that stays silent
  costs one 1 s wait, and later polls only watch PxSIG.
- The stuck engine itself is proven on a model only: QEMU has no way to wedge
  it. What follows it ran in QEMU with the cut forced once from the poll:
  HBA reset, driver restart, COMRESET and suspend/resume (the HBA reset
  stands in for the power loss) each brought `sata0` back readable. Host tests:
  `tests/host/test_storage_ahci_stuck_engine.cpp` (the whole driver, three
  drives) and `tests/host/test_storage_ahci_slot0_recovery_deep.cpp`.

**Shutdown and suspend (L03).** `AhciShutdownPrepare` (a `ControllerOff`
shutdown hook) takes each online port offline under its port lock (a 2 s
try-lock, so a stuck owner cannot hang the reset), issues FLUSH CACHE EXT,
then STANDBY IMMEDIATE (0xE0) on power-off only so the drive parks its
heads before power drops, and stops the port engine. `AhciSuspendPrepare`
flushes each port before it stops the engines and refuses the suspend if a
flush fails. Both honour `no-disk-write`. GAP: STANDBY IMMEDIATE is proven
only against QEMU's emulated disk.

Disk removal and re-insertion are detected by a heartbeat poll
(`AhciHotplugPoll`).

Pending: NCQ (slots 0..31 concurrent reads via FPDMA Queued),
port multipliers. None needed for read+write+flush
correctness.

## virtio-blk

`kernel/drivers/virtio/virtio_blk.cpp`.

- Read + Write + Flush (VIRTIO_BLK_T_FLUSH).
- **DISCARD (VIRTIO_BLK_T_DISCARD) wired** when the host offers
  `VIRTIO_BLK_F_DISCARD` (virtio 1.2 §5.2.5). QEMU forwards the
  hint to the host filesystem's `FALLOC_FL_PUNCH_HOLE` on
  qcow2/raw backends — TRIM effectively passes through to the
  host SSD.
- **MSI-X IRQ-driven completion + 10 in-flight request slots**
  (fixed 3-descriptor slots carved from the 32-entry queue;
  IRQ-safe spinlock around slot claim / avail publish / used pop).
  Falls back to the fully-serialised polling path (per-device
  sleeping mutex) when MSI-X is unavailable. Boot self-test
  drives 3 concurrent patterned read/write lanes against `vblk0`
  (read-only lanes unless the disk carries the scratch marker)
  and asserts the completions flowed through the ISR.

## SDHCI (PCI SD host controllers)

`kernel/drivers/storage/sdhci_pci.{h,cpp}` binds standard SD host
controllers (PCI class 08h / subclass 05h, prog-if 00h or 01h) to the
block layer; the controller and card state machine is the freestanding
core in `sdhci.cpp` / `sdhci_blk.cpp`.

- **Bring-up:** `SdhciPciInit` runs right after `AhciInit` and before the
  GPT probe, so an SD card's partitions are probed and mounted like any
  other disk. It decodes the Slot Information register (config 0x40),
  maps each slot's 256-byte window (`MapMmioShared`), refuses a slot whose
  Capabilities register lacks ADMA2 (sdhci_blk has no SDMA or PIO data
  path), claims the function's DMA identity (`mm::DmaDeviceAttach`, tag
  `sdhci`) before bus mastering, mounts the card and registers `sd0`,
  `sd1`, ... One `[sdhci-pci] PASS|FAIL name=sdN lba0-read head=<hex>`
  line per slot reads LBA 0 through the block layer into a buffer
  poisoned with 0xA5.
- **DMA model:** each slot owns one DMA-coherent window below 4 GiB in its
  device's domain: a 32 KiB bounce buffer plus a shadow ADMA2 descriptor
  page. `SdhciPciVirtToPhys` translates only bounce addresses; for the
  device's embedded ADMA2 table it copies the freshly built table into the
  shadow page and returns that address. Any other address (a caller
  buffer, the `SdhciBlockDevice` struct, which holds kernel pointers) is
  refused, so a misbehaving controller can only ever reach its window.
  Caller data is copied through the bounce buffer in 64-sector chunks;
  a per-slot sleeping mutex keeps one command in flight.
- **CMD6:** the high-speed / UHS switch is a 64-byte PIO data command
  (Buffer Data Port); the timing changes only when the switch status
  reports that function group 1 took the requested function. (Sending
  CMD6 without Data Present left QEMU's card in its sending-data state
  and every later read failed.)
- **Teardown** (`sdhci` fault domain): unregister, SRST_ALL each slot,
  clear BME with readback, and free a window only once the reset
  completed or BME reads clear; otherwise the window is kept on purpose
  and the domain is destroyed fail-closed.
- **IOMMU:** class 08h/05h is not on the legacy-identity allow-list, so
  under `iommu=strict` the controller gets its own isolated domain.
- **Proof:** `tests/host/test_sdhci_pci.cpp` (gates, translation, bounce
  I/O over the synthetic controller with a fake ADMA2 engine) and
  `tools/test/sdhci-pci-smoke.sh` (QEMU `sdhci-pci` + `sd-card`, stamped
  LBA 0, plain and `iommu=strict`).
- `// GAP:` polling completion only, with sdhci_blk's bounded register
  polls (sized for QEMU, not for real cards at 400 kHz); no MSI, no
  card-detect hot-plug sweep, no S3 quiesce/resume. Only QEMU's model has
  run; vendor quirks (Ricoh, O2Micro, Realtek rtsx) are unverified.

## GPT v0

`kernel/fs/gpt.{h,cpp}` — see [GPT](../filesystem/GPT.md).

- Validates the protective MBR.
- Parses the primary GPT header + entry array, CRC-validated.
- Hands each partition to the FS backend layer for FS-type
  identification.

## FS Backends Wired Today

- **FAT32**: read path live. LFN walker validates the per-fragment
  checksum against the trailing SFN (orphaned LFN runs fall back to
  the 8.3 name).
- **ext4**: read path live, including multi-depth extent trees. Write
  functions are driver-level only.
- **NTFS**: read path live; ownership-gated write functions exist on
  DuetOS-owned volumes.
- Boot scans ext4 and NTFS volumes, but nothing mounts either in
  production.
- **ramfs**: in-memory tree used as the boot root and per-process
  jail.

See [VFS](../filesystem/VFS.md), [FAT32](../filesystem/FAT32.md),
[ext4](../filesystem/ext4.md).

## Block layer surface

`kernel/drivers/storage/block.{h,cpp}` exposes the uniform
interface every FS backend goes through:

```cpp
// Synchronous reads / writes, bounded by sector_count.
i32  BlockDeviceRead   (u32 handle, u64 lba, u32 count, void* buf);
i32  BlockDeviceWrite  (u32 handle, u64 lba, u32 count, const void* buf);

// Commit the device's volatile write cache to non-volatile media.
// NVMe Flush / AHCI FLUSH CACHE EXT / virtio-blk Flush.
i32  BlockDeviceFlush  (u32 handle);

// Hint that the named range no longer holds caller-meaningful
// data. NVMe DSM Deallocate / AHCI DSM TRIM / virtio-blk DISCARD.
// Routes through the same write-guard predicate as Write — a
// guarded LBA cannot be discarded into.
i32  BlockDeviceDiscard(u32 handle, u64 lba, u32 count);

// Predicate + counters for FS-layer discard plumbing.
bool BlockDeviceSupportsDiscard(u32 handle);
u64  BlockDiscardIssuedCount();
u64  BlockDiscardSectorsHinted();
```

The block-layer self-test exercises every op against the
RAM-backed test device on every debug boot: write, read,
out-of-range reject, discard (RAM backend implements it as
"zero the range" so the hint is observable), zero-count
reject, OOB-discard reject, hint counter advancement, flush.

**RAID arrays (`kernel/drivers/storage/raid.cpp`, `md0`..`md3`).**
`RaidDestroyArray` unregisters the array's block handle (and with it any
partition views on it), so a destroyed array is no longer reachable and a
later create gets a fresh handle (C-B41). The block-layer cookie is the
array's `(array_id, epoch)` encoded in the pointer value, never dereferenced
and never reused: an op that snapshotted the old handle before the
unregister still carries the old epoch and fails, even after the slot is
re-created. Before, cookies came from a 32-entry table that only grew, so
the 33rd create failed, and destroy left the handle registered. Host test:
`tests/host/test_storage_raid_destroy_w3u_c1.cpp`.

**Partition views (`PartitionBlockDeviceCreate`).** A view's block-layer
cookie is its `(parent handle, parent generation & 0xFFFF, first_lba)`
packed into the pointer value (`PartitionCookieEncode` in `block.h`), the
same rule as the RAID cookie: nothing is allocated, so a full registry or an
unregister leaks nothing. Unregistering a parent unregisters its views, and
a partition op whose cookie names an older parent generation returns -1
instead of addressing the re-attached disk. `first_lba` is limited to 2^41
sectors; larger geometry is refused. Known limit: RAM block devices have no
destroy (every user is a boot self-test). Host test:
`tests/host/test_block_partition_cookie.cpp`.

## FS-layer plumbing

- `Fat32Sync(volume)` → `BlockDeviceFlush(handle)` — public API.
- `Fat32Trim(volume)` → walks the FAT for free clusters and
  hands every contiguous run to `BlockDeviceDiscard`. Drives the
  `fstrim` shell command.
- `Fat32Delete*` and `Fat32Truncate*` auto-flush on success — a
  successful return means metadata is on durable media, not just
  in the device's volatile cache.
- `Fat32ReleaseChain` coalesces the freed clusters of a published
  chain into physically-contiguous runs and discards them after the
  zeroed FAT entries are flushed. `FreeClusterChain`, the rollback
  free, neither flushes nor discards; `fstrim` recovers those
  clusters. Non-discard backends get no discard calls.

## Known Limits / GAPs

- **No program reaches ext4 or NTFS writes.** The write functions are
  driver-level only, ownership-gated to DuetOS-owned volumes, and nothing
  mounts ext4 or NTFS in production. Foreign volumes are read-only.
- **No shared buffer cache between VFS and block.** Each file
  system keeps only small caches of its own: FAT32 a FAT sector and a
  path cache, exFAT a FAT sector and a chain position, DuetFS its mount
  metadata. Anything else is read again. File-backed mappings use
  the page cache (`kernel/mm/page_cache.h`), which file writes keep
  up to date.
- **AHCI uses one command slot.** Read/write/flush/discard are
  all serial. NCQ slots 0..3 is the next throughput slice.

## Wave 23 Real-Hardware Quirks & `no-disk-write` Safety

- **NVMe 1.2–2.0 Quirks & Write Gate (`nvme_quirks.h`, `nvme.{h,cpp}`, `nvme_ns.h`):** Adds `NvmeQuirkTable` (`DisableApst`, `NoSanitize`, `CapQueueDepth`, `DisableHmb`, `ForcePmActive`), SMART/health/deadline policy helpers, and `NvmeSetNoDiskWrite(true)` enforcement for non-destructive hardware probe boots (`no-disk-write=1` / `hw-safe=1`).
- **AHCI / SDHCI / USB Attached SCSI (`ahci.{h,cpp}`, `sdhci*.{h,cpp}`, `uas.h`):** Adds `AhciSetNoDiskWrite(true)` write blocking and USB Attached SCSI (`usb::uas`, Class `0x08`/`0x06`/`0x62`) IU + Pipe Usage descriptor contracts (`test_storage_hw_wave23`, `test_usb_storage_bt_wave23`; physical controller silicon remains unverified).

## Related Pages

- [Driver Overview](Driver-Overview.md)
- [PCIe Enumeration](PCIe-Enumeration.md)
- [VFS](../filesystem/VFS.md)
- [FAT32](../filesystem/FAT32.md)
- [ext4](../filesystem/ext4.md)
- [GPT](../filesystem/GPT.md)
