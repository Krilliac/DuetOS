# IOMMU (Intel VT-d + AMD-Vi)

> **Audience:** Driver authors, kernel hackers, security / threat modellers
>
> **Execution context:** Kernel — boot bring-up (process context, before SMP); per-device domain map/unmap from driver init/teardown (process context); VT-d fault IRQ (vector `0x58`) feeds a lock-free fault ring drained at heartbeat cadence
>
> **Maturity:** v0 — Intel VT-d discovery → decode → identity page tables → enable is complete and **ON by default** (`DUETOS_IOMMU_ENABLE=ON`; identity map + GCMD.TE when a DMAR is present); Wave 23 adds runtime `iommu=off|passthrough|strict` (`IommuPolicyMode` / `IommuSetPolicyMode`) and `IommuRegisterCriticalUnityRegion` (protecting the UEFI GOP framebuffer across boot handoff); AMD-Vi identity/command/event paths and DMAR fault-IRQ (`0x58`) remain unverified on real AMD/Intel bare-metal silicon

## Overview

The IOMMU driver is the kernel's DMA-remapping layer. An IOMMU sits between
PCI(e) devices and physical memory and translates the addresses a device emits
during DMA (IO virtual addresses, IOVAs) into host physical addresses, exactly
the way the CPU's MMU translates virtual addresses for software. With it on, a
compromised or buggy device — or a malicious driver feeding a device a bad
descriptor — can only touch the memory its IOMMU context permits, instead of the
entire physical address space.

DuetOS supports both commodity IOMMU implementations:

- **Intel VT-d**, discovered through the ACPI **DMAR** table.
- **AMD-Vi**, discovered through the ACPI **IVRS** table.

Both expose the same conceptual surface — *parse the firmware table → decode the
capability registers → build page tables → enable translation* — but their
register layouts and ACPI tables differ. `kernel/drivers/iommu/iommu.h` is the
thin vendor-neutral dispatcher `boot_bringup` calls; the concrete work lives in
the per-vendor translation units.

| Vendor | Parse | Reg-decode | Paging | Enable |
|--------|-------|-----------|--------|--------|
| Intel  | `DmarInit` | `VtdInit` | `VtdPagingInit` | `VtdProgramAndEnable` |
| AMD    | `IvrsInit` | `AmdViInit` | `AmdViPagingInit` | `AmdViProgramAndEnable` |

Both vendors build page tables, enable translation and support per-device
domains and interrupt remapping; neither has been validated on bare-metal
silicon (QEMU `intel-iommu` / `amd-iommu` only).

## When to Use / When to Read

- You are adding per-device DMA isolation (the next step beyond identity
  passthrough) and need to know where contexts and page tables are built.
- You are bringing up the AMD-Vi enable path (slices mirroring the VT-d
  sequence) and need the vendor-neutral seam.
- You are debugging a boot that panics in `boot/iommu`, or a device whose DMA
  stopped working after `DUETOS_IOMMU_ENABLE` was turned on.
- You are threat-modelling device DMA and need to know what protection is
  actually live (see [Driver and Fault Domains](../security/Driver-Domains.md)
  and [ME / PSP Mitigation](../security/ME-PSP-Mitigation.md)).

## Boot Integration

`boot_bringup` runs the IOMMU sequence after `AcpiInit()` (the parsers need the
RSDP cache), in `kernel/core/boot_bringup.cpp`:

```
DmarInit();        DmarSelfTest();        // Intel: parse DMAR
VtdInit();         VtdSelfTest();         // Intel: decode capability registers
VtdPagingInit();   VtdPagingSelfTest();   // Intel: build identity page tables
IvrsInit();        IvrsSelfTest();        // AMD: parse IVRS
// then, only if IommuEnableEffective():
IommuEnableAtBoot();                      // flip translation on
```

Each `*SelfTest()` runs under `DUETOS_BOOT_SELFTEST` and emits a
`[<unit>-selftest] PASS` line; each parser logs `[<unit>] present=...` so the
boot log records what the firmware advertised. Most QEMU defaults and VirtualBox
report **no** IOMMU — add `-device intel-iommu` to exercise the VT-d path.

## Build Flags

The enable path is **OFF by default** — a regression in it would brick all
device DMA at boot. Operators opt in per build:

| Flag | Effect | Accessor |
|------|--------|----------|
| `DUETOS_IOMMU_ENABLE` | Allows `IommuEnableAtBoot` to flip translation on (still requires a discovered IOMMU) | `VtdEnableRequested()` / `IommuEnableEffective()` |
| `DUETOS_IOMMU_REQUIRE` | A failed `IommuEnableAtBoot` **panics** instead of silently leaving translation off — the deployment-safety gate release builds set so the kernel refuses to run without IOMMU protection. A Strict boot that refuses strict isolation (default domain not unity-only) counts as a failed enable. A DMAR/IVRS table that is present but was refused by the parser (malformed, truncated, overflowed; `DmarTableRejected()` / `IvrsTableRejected()`) also panics at the boot site (`IommuApplyFirmwareTableVerdict`): without a usable table there is no remapping unit to enable. | `IommuRequireEffective()` |

`IommuEnableEffective()` = `VtdEnableRequested() && IommuDetectedVendor() != None`.
`iommu=off` is decided by the resolved boot policy only (`BootIommuEnableSkipped`): the last `iommu=` token wins, so `iommu=off iommu=strict` boots Strict.
The boot site, not the driver, is responsible for consulting these gates;
`VtdProgramAndEnable()` does **not** check the build flag itself.

`IommuEnableEffective()` is **eligibility**, not outcome: without
`DUETOS_IOMMU_REQUIRE`, boot continues after a failed `IommuEnableAtBoot`.
`IommuTranslationActive()` is the outcome: true only after the vendor
enable path returned Ok. Every "IOMMU active" status (control center
toggle, top-strip VT-d badge, control-center telemetry) reads
`IommuTranslationActive()`; `tools/test/test-acpi-power-wiring-contract.py`
rejects `IommuEnableEffective()` in `boot_tasks.cpp`.

## Key APIs and Types

### Vendor-neutral dispatcher — `kernel/drivers/iommu/iommu.h`

- `void IommuInit()` — runs the full Intel decode/paging chain + the AMD parse (`BootBringupKernelServices` calls it unconditionally outside `DUETOS_BOOT_SELFTEST` before `IommuEnableAtBoot`, so Release/`DUETOS_BOOT_SELFTESTS=OFF` builds still run `VtdPagingInit` when `VtdAvailable()` is true).
- `IommuVendor IommuDetectedVendor()` — `None` / `Intel` / `Amd` / `Both`.
- `Result<void> IommuEnableAtBoot()` — picks the vendor path; `Ok` when nothing
  to enable, `Unsupported` on AMD, otherwise the VT-d enable result.

### Intel DMAR parser — `kernel/drivers/iommu/dmar.h`

Walks the ACPI DMAR table (byte-walker in the Rust `duetos_dmar` crate; C++
owns the cache). Surfaces `DmarPresent()`, `DmarHostAddressWidth()` (HAW),
DRHD entries (`DmarDrhd`, each a distinct IOMMU MMIO base + segment), and RMRR
entries (`DmarRmrr`, regions any page tables **must** identity-map — legacy USB,
VGA hand-off).

**Fail closed.** The Rust walkers refuse the whole table (`ok=0`, struct zeroed, `DmarPresent()` false) on a bad structure length, a stray tail shorter than a structure header, a DRHD/RMRR shorter than its fixed part, more than 32 DRHD or 32 RMRR (arrays are fixed), or a walk past 256 structures. Previously the walk stopped at the first bad record and still reported success, so a dropped DRHD left a unit unprogrammed or a dropped RMRR left a reserved region unmapped. An incomplete device-scope list inside an otherwise valid structure stays a per-structure `scope_incomplete` flag (handled by the RMRR/DRHD scope fallbacks).

### Intel VT-d register decode — `kernel/drivers/iommu/vtd.h`

`VtdInit()` maps each DRHD's MMIO window via `mm::MapMmio` and decodes the
Version / Capability / Extended-Capability registers into a typed
`VtdIommuInfo` (SAGAW mask, MGAW, fault-record layout, caching mode,
queued-invalidation / interrupt-remap / pass-through / snoop-control support,
etc.). Slice 27b is **read-only** — no control bits written.

### Intel VT-d page tables — `kernel/drivers/iommu/vtd_paging.h`

`VtdPagingInit()` allocates a root table, a single shared context table, and a
shared second-level page-table tree that **identity-maps** physical memory 1:1
(IOVA == phys). Identity passthrough is the conservative default that turns the
IOMMU on without breaking existing DMA: drivers keep handing devices physical
addresses and the IOMMU translates them to themselves. `VtdWalk(bus, dev, func,
iova)` is a software walk that simulates the hardware translation for tests.

- AGAW: 3-level (39-bit) only in v0 — the only AGAW QEMU's `intel-iommu`
  advertises. 4-level (48-bit) is a future slice.
- Memory cost: **12 KiB per IOMMU** (root + shared context + shared PDPT of
  512×1 GiB identity leaves). All 256 root entries share one context table.
  The 1 GiB (level-3 PS) leaves need SLLPS 1 GiB support on every unit
  (`VtdAllIommusSupport1G`); without it the base window is built from 2 MiB
  leaves (one extra PD page per GiB, about 2 MiB of tables) and a unit with
  neither leaf size fails the build with `Unsupported` (the 4 KiB alternative
  would need about 1 GiB of tables).

### AMD IVRS parser — `kernel/drivers/iommu/ivrs.h`

Mirror of the DMAR parser for AMD. `IvrsInit()` walks the ACPI IVRS table
(Rust `duetos_ivrs` crate), surfacing `IvrsPresent()`, `IvrsInfo()` (the
IVinfo bitfield), IVHD entries (one per IVHD block, with a cached EFR image
for extended types 0x11/0x40), and IVMD entries (must-identity-map regions,
AMD's analogue of RMRR). Firmware describes one IOMMU with a block of every
type it supports (QEMU: 0x10 and 0x11, same register base), so `AmdViInit`
registers one unit per register base, the highest block type
(`amdvi::AmdViSelectIvhdUnits`, as Linux's
`get_highest_supported_ivhd_type`), and logs
`[amdvi] ivhd blocks=<n> units=<m> (lower-type blocks for the same IOMMU ignored)`.
Registering each block programmed one register file twice: the second
CmdBase/EventBase write won, so the first unit's completion waits timed out
and its event drain read a buffer the hardware no longer used.

The walker is fail-closed like the DMAR one: a bad block length, stray tail, IVHD/IVMD shorter than its fixed part (40 bytes for types 0x11/0x40), more than 32 IVHD or 32 IVMD (duplicate IVHD blocks for the same (segment, base) are deduplicated rather than counted twice), or a walk past 256 blocks refuses the table (`ok=0`).

## Threading & Locking Model

Parsing, register decode, table build and enable run once during boot
bring-up. The cached parser/decoder state (`Dmar*`, `Vtd*`, `Ivrs*` getters) is
read-only after init. Runtime mutators and their locks:

- `g_vtd_paging_lock` (vtd_paging.cpp) / AMD `g_domain_lock` (amdvi.cpp):
  every context-entry / DTE / page-table mutation of a domain. Page-table frames
  are pre-allocated outside the lock (the frame allocator is not IRQ-safe), so
  domain map/unmap is **process context only**.
- `g_ir_lock` (iommu.cpp): the unified IRTE allocator. The VT-d IOAPIC RTE hook
  takes `g_vtd_ioapic_lock` first, then `g_ir_lock` (never the reverse).
- VT-d interrupt-remap enable is serialised by an atomic busy flag (a second
  concurrent enable gets `Busy`); `g_vtd_ir_active` is published with a release
  store and read with acquire loads. AMD's live IRT table count is read
  atomically.
- `g_dma_registry_lock` (mm/dma.cpp): per-device registry slots; never held
  across a `DmaIommuOps` call. `DmaRangeIsMapped` is lock-free (sequence count).
- The DMA fault ring (iommu.cpp) is lock-free and IRQ-safe on the producer
  side (VT-d fault IRQ, AMD event drain); `IommuFaultPoll` consumes it in
  process context from the heartbeat.

## Capability / Privilege Surface

The IOMMU is **not** reachable from userland and is gated by no `kCap*` bit — it
is pure kernel boot infrastructure with no syscall surface. Its security value
is structural: it constrains what physical memory a device (and therefore a
device driver, and therefore a malicious PE/ELF that reaches a driver) can reach
via DMA. See [Driver and Fault Domains](../security/Driver-Domains.md).

## Performance Notes

- One-time boot cost: a handful of ACPI-table reads, a few MMIO register reads
  per DRHD, and three 4 KiB frame allocations per IOMMU.
- With translation enabled, the hardware IOTLB caches translations; identity
  passthrough with 1 GiB super-pages keeps the page-walk depth at one level, so
  the steady-state DMA overhead is negligible. Per-device contexts (a later
  slice) trade some of that for isolation.

## DP-20: per-device DMA domains in Strict

With policy `Strict` and translation active there are three domain kinds:

1. **Default (DID 1): unity only.** RMRR / IVMD / critical unity regions and
   nothing else (`[iommu] strict: default domain unity-only`). A device no
   driver claimed (driverless, hot-plugged) reaches only its firmware regions.
2. **Isolated per-device domain (DID 3..):** created by `mm::DmaDeviceAttach`
   when a driver binds; maps the device's scoped unity regions plus exactly the
   buffers it registered (`AllocDmaCoherent(dev, ...)`, `DmaMapRange`). One
   `[iommu] domain bdf=.. driver=.. id=..` line per attach.
3. **Legacy identity (DID 2): transition only.** The old 512 GiB identity tree,
   assigned at boot to functions an unconverted DuetOS driver can bind
   (`IommuLegacyIdentityCandidate`: xHCI 0C/03/30 and USB4 0C/03/40; display
   03/xx from Intel, AMD, NVIDIA, VMware SVGA, virtio-gpu; Wi-Fi 02/80 from
   Intel, Realtek, MediaTek, Broadcom), each with an
   `[iommu] legacy-identity bdf=.. class=..` WARN line, followed by one
   `[iommu] legacy-identity devices=<n>` summary (printed after the rows, so no
   row is glued onto it; `iommu-smoke.sh` strict requires the summary on its own
   line and `<n>` equal to the row count, with a `qemu-xhci` in the device set
   so at least one row is checked). Driverless functions
   of those classes (UHCI/OHCI/EHCI, unknown vendors) stay unity-only. DP-20
   closes when that table is empty (xHCI and the GPU/display drivers remain).
   The decision still rests on the IDs the device reports, not on a driver
   having bound it (GAP in `iommu.h`).

Passthrough and Off are unchanged; with no IOMMU or translation inactive every
`mm/dma` per-device call is pure bookkeeping.

- **Identity IOVA.** IOVA == physical address; `DmaBuffer::phys` stays the
  device-visible address and there is no IOVA allocator. Isolation comes from
  which pages are mapped, not from address translation.
- **Map at allocation, never per I/O.** Map/unmap happens at buffer
  allocation/free (driver init/teardown, process context), so the I/O path
  issues no IOTLB flushes. `FreeDmaCoherent` unmaps and waits for the flush
  before releasing frames; if that fails the frames are leaked (WARN) so a
  device can never write into reused memory. Both vendors report a failed
  IOTLB flush on map and unmap. A map error is rolled back with an unmap
  before the memory is released (the PTEs may already be live); a failed
  rollback keeps the range registered as stuck and the frames leaked.
  `DmaUnmapRange` answers `Busy` (never the "safe to free" `NotFound`) for a
  range another thread is mapping or unmapping, and never `NotFound` for a
  failed IOMMU unmap either (a backend `NotFound` is reported as `IoError`, the
  range stays stuck and `FreeDmaCoherent` leaks the frames), and `DmaDeviceAttach` answers
  `Busy` while a detach of the same BDF is in flight. `DmaRangeIsMapped` is
  bounded (fails closed after ~4M retries) so a panic-time caller cannot hang
  on a writer frozen inside its sequence window.
- **Block bounce.** A `BlockDesc` with `dma_device` set bounces any buffer the
  device cannot reach through a per-device 64 KiB `AllocDmaCoherent` buffer
  (AHCI / virtio-blk copy every transfer in Strict; NVMe already stages
  through its own I/O buffer). The slot is found and leased in one
  `g_bounce_lock` section; a slot whose device unregisters while an I/O holds
  it is retired (hidden from lookups, freed when the lease ends) so it never
  serves the next device that reuses the registry slot.
- **virtio.** `VirtioPciProbe` attaches the function, the rings come from its
  domain, and `VIRTIO_F_ACCESS_PLATFORM` (bit 33) is accepted whenever offered.
  A device that does not offer it would bypass the IOMMU, so under Strict
  isolation `VirtioNegotiate` refuses the bind (logged as `did not offer
  ACCESS_PLATFORM ... bind refused`) and the function is parked. QEMU needs
  `iommu_platform=on`. A probe that bails out after attaching (device vanished)
  releases the registry slot itself.
- **Converted network drivers.** e1000 / e1000e, `intel_wired` (I219 / igb /
  igc), `rtl8125`, `pcnet` and virtio-net attach at bind, allocate their rings
  and packet buffers in their own domain, refuse the bind on a failed attach,
  and detach only after every buffer is freed. Wi-Fi (02/80) stays on the
  legacy identity list. Details: [Networking Drivers](Networking-Drivers.md).
- **Domain ids.** Round robin below the CAP.ND limit (VT-d) / 16-bit space
  (AMD), 64 isolated domains per vendor, and an id whose destroy flush failed
  is quarantined (never reused).
- **DMAR device scopes.** DRHD and RMRR device scopes are decoded
  (`dmar_rust`). An RMRR whose scopes all resolve to PCI endpoints reaches only
  those devices' isolated domains; an unscoped / incomplete / sub-hierarchy
  RMRR stays segment-wide. The IOAPIC source-id for VT-d IRTEs comes from the
  DRHD IOAPIC scope.
- **Interrupt remapping of IOAPIC pins.** Both vendors install an
  `arch::IoApicSetRteRemapHook`: VT-d programs one IRTE per routed pin with the
  IOAPIC's DRHD source-id (`[vtd] intremap ioapic id=N sid=..`); AMD routes
  through the IVRS special-device IRT.
- **AMD DTE updates** keep the interrupt-remapping qwords, go through a blocked
  intermediate entry (IR=IW=0) and end with qword 0, followed by
  `INVALIDATE_DEVTAB_ENTRY` + completion wait.
- **DMA faults.** VT-d fault records and the AMD event log feed one lock-free
  ring; `IommuFaultPoll` (heartbeat; single consumer enforced by a try-lock, a
  concurrent caller returns 0) prints a rate-limited
  `[iommu] DMA fault vendor= sid= driver= addr= reason= rw=` line (4 per
  source, 8 per poll across all sources), fires `ProbeId::kIommuDmaFault`, and
  after `kDmaFaultStormThreshold` faults from one device (the larger of the
  per-source count and the attached device's registry count) sets VT-d FPD /
  AMD SuppressFault once (the device stays blocked). The 32-entry source table
  evicts the least recently faulting unsuppressed source; suppressed sources
  are pinned. `IommuLastFaultFor` backs the `iommu-fault-probe=1` smoke probe,
  which polls with the AHCI port lock dropped.
- **Smoke:** `IOMMU_STRICT=1 [IOMMU_INTREMAP=1] [IOMMU_FAULT_PROBE=1]
  IOMMU_VENDOR=intel|amd|none tools/test/iommu-smoke.sh`, plus the
  `IOMMU_MODE=passthrough` and `IOMMU_VIRTIO_PLATFORM=0` negative controls.
  CI runs the default (`IOMMU_VENDOR=intel`, no strict/intremap) as a
  `build.yml` `tool-smokes` leg, plus three strict Intel legs:
  `iommu-bridge-alias-smoke.sh`, `iommu-root-bus-smoke.sh` and
  `iommu-fault-probe-smoke.sh`
  (`IOMMU_STRICT=1 IOMMU_FAULT_PROBE=1`). The intremap, AMD and
  negative-control variants are run by hand. GAP: the AMD strict and AMD
  fault-probe legs are not CI legs, because QEMU's amd-iommu enforces
  translation only with `dma-remap=on` (10.2+); add them once the CI
  runner's QEMU is that new.

## AMD-Vi event-log interrupt

`AmdViArmEventIrq` (boot, right after `IoApicInit`) gives every enabled
segment-0 AMD-Vi unit with its event log on one shared pool vector: it sets
Bus Master Enable on the IOMMU's own PCI function, programs its MSI
capability (compatibility format, fixed, edge, BSP destination; clears a
firmware-set per-vector mask) and sets Control.EventIntEn
(`[amdvi] event irq armed vector=.. units=..`). It is silent when no unit
is eligible (Intel, `iommu=off`, failed enable).

- Every drain of a live unit, from `AmdViHandleEventIrq` on any CPU or from
  `AmdViPollEvents`, goes through one per-unit busy/pending pair: a drainer
  that finds the unit busy sets `pending` and leaves, and the holder drains
  again after releasing (bounded passes). A record logged mid-drain is
  neither lost nor replayed. The raw `AmdViDrainEventsOnMmio` is for
  synthetic windows only.
- The drain acknowledges EventLogInt/EventOverflow before reading the tail,
  so an event logged after the snapshot signals again.
- The IRQ path writes no serial. I/O page faults go to the fault ring;
  other events are kept and printed by the next `AmdViPollEvents`
  (`(drained at irq ...)`), together with a one-shot
  `[amdvi] event irq delivered vector=..` sentinel and, once the handler
  has drained a page fault record, a one-shot
  `[amdvi] event irq drained fault records=<n>` line.
- The IRQ captures into the fault ring (no hardware event-log overflow);
  reporting stays at heartbeat cadence, same as VT-d, and ring-lap drops
  stay counted.
- `AmdViDisableOnMmio` clears EventIntEn with the other enables.
- **Rate limit.** The MSI is pinned to the BSP and a device that keeps
  faulting raises one interrupt per record. Each unit gets
  `kAmdViEventIrqBurstPerPoll` (32) IRQ drains that take records per poll
  interval; the next one clears that unit's Control.EventIntEn and the
  handler stops draining the unit. `AmdViPollEvents` (heartbeat
  `IommuFaultPoll`, 5 s) opens a new window, sets EventIntEn again (only if
  it was set and the unit still has IommuEn and EventLogEn) and drains what
  is left; it prints `[amdvi] event irq storm: interrupt masked until this
  poll, re-armed (throttles=<n>)` for the first four. An IRQ that finds no
  record does not count: QEMU raises the MSI per `COMPLETION_WAIT`. Every
  read-modify-write of the Control register (enable, disable, arm, the IRQ
  throttle, the poll re-arm) holds one IRQ-safe leaf lock.
  `AmdViEventIrqThrottleCount` counts the masks.
- The VT-d fault interrupt has the same limit
  (`kVtdFaultIrqBurstPerPoll`): past the burst `VtdHandleFaultIrq` sets the
  unit's FECTL.IM and stops draining it, and `VtdFaultPoll` unmasks and
  drains (`[vtd] fault irq storm: ...`, `VtdFaultIrqThrottleCount`).
  `VtdArmFaultIrqOnMmio` holds `g_fectl_lock` across its full arm sequence
  (mask -> `FEADDR`/`FEUADDR`/`FEDATA` -> drain -> clear throttle & unmask)
  so a concurrent `VtdFaultPoll` cannot unmask `FECTL.IM` mid-arm.
  Host test: `tests/host/test_vtd_fault_irq_ratelimit.cpp`.
- Proof: `tests/host/test_amdvi_event_irq.cpp` and
  `IOMMU_VENDOR=amd IOMMU_STRICT=1 IOMMU_FAULT_PROBE=1 tools/test/iommu-smoke.sh`
  (armed line, `units=1`, and `[amdvi] event irq delivered`). The
  delivered sentinel proves the IOMMU's MSI is routed to the handler, not
  that the probe's fault came through it: QEMU raises the same MSI for every
  `COMPLETION_WAIT` with the i bit (the kernel sets it on every flush wait)
  even with Control.ComWaitIntEn clear, so strict runs without any fault
  print it too. The fault-specific proof is the second one-shot line,
  `[amdvi] event irq drained fault records=<n>`: `AmdViEventIrqFaultCount`
  counts IO_PAGE_FAULT records drained by the interrupt handler itself (a
  poll-drained record does not count), and the AMD probe legs require
  n > 0. The host test covers the same counter. The smoke passes
  `dma-remap=on`
  (QEMU 10.2+) or `pt=off` (QEMU 9.2/10.0) so the emulator really translates
  the AHCI's DMA. On QEMU 10.2.0 .. 11.1.x the probe verdict is BLOCKED and
  the smoke matches the fault by requester id, not address (GAP below).
  QEMU 11.2.0 logs the real address, one IO_PAGE_FAULT per 4-byte store, so
  the probe prints PASS and the smoke matches the fault lines by the probe's
  4 KiB frame (a local QEMU 11.2.0 boot of the same image, 2026-12-20:
  `[dma-fault-probe] PASS bdf=00:1f.2 addr=0x00000000101101fc ... fault=1
  unchanged=1`, four `[iommu] DMA fault ... addr=0x0000000010110100..10C`
  lines).

## Requester-id aliasing

A conventional PCI function behind a PCIe-to-PCI bridge reaches the IOMMU
with the bridge's alias id (secondary bus, 00.0); behind a conventional
PCI-to-PCI chain it carries the topmost bridge's own id; root and switch
ports forward the id unchanged (`kernel/drivers/pci/pci_dma_alias.h`,
resolved over the device table by `pci::PciDmaAlias`).

- `DmaOpsAttach` claims every requester id a function can use: its own id
  and, when aliased, the alias id. The alias id gets a second domain, and
  every map and unmap on the handle is mirrored there (a failed alias map
  rolls the own map back), so both ids translate exactly the driver's
  buffers. Detach destroys both domains fail-closed.
- A claim is refused, fail-closed, when either id is already claimed by
  another function (as own id or as alias), was given identity by the
  legacy walk, or already has a domain created outside the DMA ops.
  Without that refusal `IommuCreateDeviceDomain` (idempotent per id) would
  hand the second function the first one's domain.
- The resolver trusts the bus-number registers only when they form one
  well-nested tree: the parent of a bus must be the only type-1 function
  claiming it, be a PCI-to-PCI bridge by class (06h/04h), and have its
  [secondary, subordinate] window above its own bus, inside its own
  parent's window and below the next root bus. The root buses come from the
  ACPI host bridges (`acpi::AcpiPciRootBuses`, read once at the boot PCI
  enumeration, `[pci] ACPI root buses: <n>.. complete=0|1`), because a forged
  claim of another root bus looks like a real bridge in config space.
  Anything else (a second claimant, an out-of-range claim,
  a non-bridge class) is `Untrusted`: a hot-plugged or compromised function
  could otherwise name its own id as a victim's alias and receive the
  victim's mirrored buffers. `DmaOpsAttach` refuses an `Untrusted` topology
  (`Corrupt`) and a device table that a rescan is rewriting (`Busy`), since
  attaching the own id alone would leave the real alias id free for another
  function: `[iommu] domain REFUSED (untrusted bridge topology|PCI rescan in flight)`.
  A full device table (`kMaxDevices`) is `Untrusted` too: a claimant may
  have been dropped. The walk reads one table generation: if a rescan starts
  or completes during it, the answer is `Busy`, never a table mixed from two
  enumerations.
- The legacy-identity walk first collects every type-1 function of the
  segment, then gives each unconverted function's alias identity too
  (`[iommu] legacy-identity alias=.. for bdf=..`) and reserves both ids. On
  an `Untrusted` topology the function keeps its own identity and its alias
  gets none (`[iommu] legacy-identity alias REFUSED (untrusted bridge topology)`).
- A detach that fails keeps the claim (ids reserved, re-attach `Busy`), so
  a retried detach finds it and releases it once both domains are gone (a
  domain already destroyed counts as gone). When the own domain was
  destroyed and only the alias destroy failed (or the post-detach flush
  failed after releasing the unified slot), the claim stops answering to
  the handle as a live DMA handle (`handle = 0`, saved in `retry_handle`),
  and `AllocUnifiedDomainIdLocked` (under `g_alias_lock -> g_domain_registry_lock`)
  keeps every pending `retry_handle` out of rotation until that claim is
  retired. No unrelated attach can collide with the pending handle, and the
  retry resolves unambiguously to the pending claim.
- A fault on an alias id is reported under the owning function's driver tag,
  and `IommuLastFaultFor(<own id>)` also finds a fault on the claimed alias
  id (the AHCI DMA fault probe looks faults up by the HBA's own id).
- Log lines: `[iommu] alias bdf=<alias> for bdf=<own> driver=<tag> id=<n>`
  and `[iommu] domain REFUSED (requester id shared with another function)`.
- Proof: `tests/host/test_pci_dma_alias.cpp` (resolver),
  `tests/host/test_iommu_bridge_alias.cpp` (mirrored translation over the
  real SLPT walker, both collision orders, legacy ids, map rollback, a
  forged second claimant refused, rescan-in-flight refused, detach retry,
  a reused domain id after a partial detach, including a destroy whose
  post-detach flush failed: the unified slot is released with an error, so
  the claim drops the id by slot state, not by result code),
  and `tools/test/iommu-bridge-alias-smoke.sh` (`IOMMU_STRICT=1
  IOMMU_BRIDGE_ALIAS=1 iommu-smoke.sh`, virtio-rng behind a
  `pcie-pci-bridge`; a CI tool-smokes leg), and
  `tools/test/iommu-root-bus-smoke.sh` (the same bridge on a second root bus,
  `pxb-pcie`; also a CI leg). The root-bus list has its own host test,
  `tests/host/test_acpi_pci_roots.cpp`; `test_pci_rescan_gate.cpp` checks
  that `PciDmaAlias` uses it.

## Known Limits / GAPs / STUBs

- **PCI segment 0 only** (`pci::DeviceAddress` has no segment).
- **Requester-id aliases are shared, not grouped.** Two functions behind
  one PCIe-to-PCI bridge reach the IOMMU with the same alias id and cannot
  be isolated from each other: the second converted driver to attach is
  refused (`[iommu] domain REFUSED ...`). There are no iommu groups.
  Aliases come from the PCI topology only: no quirk table, and IVRS alias
  entries (IVHD 0x42/0x43) are not consulted on AMD.
- **Legacy identity requires explicit trusted-driver opt-in (`db:s13:01`).**
  `IommuAssignLegacyIdentityDevices()` no longer auto-grants the 512 GiB legacy
  identity domain from a boot-time PCI-class scan (`legacy-identity devices=0`
  at boot). Unconverted drivers must explicitly opt in after binding and
  validating hardware via `IommuRequestLegacyIdentity(seg, bus, dev, func,
  driver_tag)`, which checks `IommuLegacyIdentityDriverAllowed`, validates
  bridge-alias topology, fences alias siblings, and emits an updated
  `[iommu] legacy-identity devices=<n>` summary line.
- **Alias sibling BME fencing (`db:s13:03`).** Before creating or exposing a
  mirrored alias domain in `DmaOpsAttach` (or `IommuRequestLegacyIdentity`),
  every non-ancestor sibling function sharing the alias requester ID has PCI
  Command Bus Master Enable (bit 2, offset `0x04`) cleared and verified via
  read-back; unreadable config space, truncated PCI tables, or sticky BME
  refuse the attach fail-closed (`[iommu] domain REFUSED (alias sibling could
  not be BME-fenced)`).
- **Complete firmware IOMMU unit coverage (`db:s13:02`).** `VtdInit()` and
  `AmdViInit()` count every firmware-listed unit that fails registration
  (null/zero base, `MapMmio` failure, or table overflow; duplicate lower-type
  IVHD blocks sharing a valid base are not counted). Under `Strict` policy or
  `DUETOS_IOMMU_REQUIRE`, any skipped unit refuses IOMMU enable fail-closed via
  `IommuApplyUnitCoverageVerdict` before enabling any unit, and partial
  multi-unit bring-up failures roll back already-enabled units `0..i-1`.
- **AMD-Vi serialized command queue, monotonic cookies, and `!EFR.IASup`
  fallback (`db:s13:00`, `gm:s13:00`, `gm:s13:01`, `gm:s13:02`).** Every AMD-Vi
  command submission holds a per-unit IRQ-disabling spinlock
  (`g_cmd_unit_locks`), checks full batch space before writing any descriptor,
  emits `mfence` before ringing `kRegCmdTail` once, clears `Status.ComWaitInt`
  before submission, allocates a monotonic non-zero 64-bit completion cookie,
  and polls only `*completion_virt == cookie` when `use_store` is true.
  `AmdViFlushAllInterruptTablesChecked` propagates flush failures to
  `IommuAllocIntrRemapEntry` (with slot rollback) and
  `IommuFreeIntrRemapEntry`. On silicon without `EFR.IASup`,
  `AmdViInvalidateAfterEnable` runs wait-batched `INVALIDATE_DEVTAB_ENTRY` for
  all `dev_table_entries` and `INVALIDATE_IOMMU_PAGES(ALL)` for all 65,536
  DomainIDs (or fails closed if `!wait_hw_ready`).
- **A full device table denies every strict bind.** At `kMaxDevices` (128)
  cached functions `PciDmaAlias` answers `Untrusted` for every function,
  because a dropped function may be a second claimant of a bus. Under
  `iommu=strict` no DMA driver then binds, at boot or after a rescan. This
  fails closed; it is logged once as `device table full (kMaxDevices
  functions): requester-id aliases unprovable, ...`.
- **Root buses the kernel cannot name.** The check that a bridge stays below
  the next root bus is as good as the ACPI host-bridge list
  (`kernel/acpi/pci_roots.cpp`). The AML namespace table holds 512 objects and
  its walker skips the rest of a scope at an opcode it does not know, so a
  second host bridge can be missing from the list. With two or more host
  bridges found, a full table or an unreadable bus number makes the list
  incomplete (`[pci] ACPI root buses: ... complete=0`), and strict mode then
  refuses every function whose id a bridge rewrites. With one host bridge
  found the machine is treated as single-root even when the table is full (it
  only logs `AML namespace table full: a PCI host bridge may be missing`), so
  there a hostile bridge on bus 0 could still claim an unlisted root bus. A
  host bridge whose `_HID` / `_CID` method the interpreter cannot run is also
  missing, without a log line; ids given as integers, strings or a list of
  either are all read.
- **AMD event-log interrupt: segment 0, compatibility MSI only.** Units on
  a non-zero PCI segment, XT-interrupt-only units and a BSP APIC id above
  0xFF stay heartbeat-polled (`[amdvi] event irq unavailable ...`). The MSI
  and EventIntEn are not re-armed after S3 (DuetOS has no AMD-Vi resume
  path yet).
- **AMD fault events are not observable under QEMU before 10.2.0.** QEMU's
  amd-iommu up to v10.1 (`hw/i386/amd_iommu.c`, `amdvi_page_walk`) returns
  without calling `amdvi_page_fault` when the walk reads an all-zero PTE, so a
  DMA to a page outside the device's domain is dropped with no IO_PAGE_FAULT
  event; v10.2.0's `fetch_pte` walk logs it. The dev host runs QEMU 8.2.2:
  with `IOMMU_VENDOR=amd IOMMU_STRICT=1 IOMMU_FAULT_PROBE=1` translation is on,
  every converted driver gets its own domain and the probe prints
  `[dma-fault-probe] BLOCKED ... isolated=1 fault=0 unchanged=1 issued=1
  followup=1` (the write was stopped, no event). `iommu-smoke.sh` accepts
  BLOCKED only for AMD on QEMU < 10.2.0 and prints a `GAP` line; Intel and newer
  QEMUs still require PASS with the matching `[iommu] DMA fault` line. The AMD
  fault path (event drain -> `IommuFaultPoll`) is covered by host tests only
  until CI runs QEMU 10.2.0 or newer.
- **QEMU amd-iommu translates nothing by default from 10.2.0.** Its
  `dma-remap` property (default off) keeps every emulated device in
  passthrough; QEMU 9.2 and 10.0 did the same while the x86-iommu `pt`
  property was on (its default). The strict AMD smoke legs pass `dma-remap=on`
  or `pt=off`, whichever the device lists. AMD strict runs before that change
  (2026-12-20) checked domain creation only; their no-fault assertions held
  on an emulator that let every DMA through.
- **QEMU 10.2.0 .. 11.1.x zero the IO_PAGE_FAULT address.**
  `hw/i386/amd_iommu.c` `amdvi_setevent_bits(evt, addr, 64, 64)` builds its
  mask as `MAKE_64BIT_MASK(64, 64)`, a shift by 64 (v11.2.0 uses the in-word
  bit position). Every QEMU version also writes the access permissions
  (`IOMMU_WO` = 2 for a device write) into the low flag bits (GN/NX) instead
  of RW (bit 5), and reports the requester as `devfn` without the bus. The
  kernel decodes the record per the AMD spec, so the probe's write reads
  `[iommu] DMA fault vendor=amd sid=00:1f.2 driver=ahci
  addr=0x0000000000000000 reason=0a rw=r`, the probe cannot match its frame
  and prints `BLOCKED ... unchanged=1`. On those versions `iommu-smoke.sh`
  accepts BLOCKED only with that zero-address line for the probe's own
  requester id plus the event-irq sentinel, and prints a `GAP` line. The
  kernel does not special-case the emulator.
- **Strict refuses a default domain that is not unity-only.** If the
  vendor paging state does not confirm the default domain is unity-only after
  enable, the boot logs `[iommu] strict: default domain NOT unity-only ...
  strict isolation REFUSED` and `IommuStrictIsolationActive()` answers false:
  no per-device domains, mm/dma stays bookkeeping, as in passthrough. Under
  `DUETOS_IOMMU_REQUIRE` the refusal is a failed enable
  (`IommuApplyStrictDefaultDomainVerdict` returns `BadState`, so
  `IommuEnableAtBoot` fails and boot panics in `boot/iommu`) instead of a boot
  that continues non-strict.
- **VT-d keeps Compatibility Format Interrupts allowed** (GCMD.CFI) until
  MSI / MSI-X are routed through the IRT (`PciMsixRouteSimple` does not call
  `IommuAllocIntrRemapEntry` yet). "Interrupt remapping live" therefore covers
  IOAPIC pins only: a device can still inject an arbitrary interrupt with a
  compatibility-format MSI write.
- **Legacy identity rows remain** for unconverted drivers (e.g. xHCI, which
  now opts in explicitly after hardware validation via
  `IommuRequestLegacyIdentity`, and GPU/display/Wi-Fi drivers owned by other
  work); see DP-20 in the deep-pass ledger.
- **No bare-metal validation** of either vendor's enable path.

## Wave 24 Per-Device DMA Isolation Domains & Interrupt Remapping (`intremap`)

- **Unified per-device isolation domains (`iommu.{h,cpp}`, `vtd_paging.{h,cpp}`, `amdvi.{h,cpp}`):** Adds `IommuCreateDeviceDomain`, `IommuMapDeviceRange`, `IommuUnmapDeviceRange`, `IommuDestroyDeviceDomain`, and `IommuGetDeviceDomainInfo` enforcing `IommuPolicyMode::{Strict,Passthrough,Off}`, pinning critical unity/RMRR/IVMD regions before context/DTE switch, refusing unity-region unmaps/overwrites (`PermissionDenied`), and flushing context/DTE + domain IOTLB before freeing page-table frames.
- **VT-d & AMD-Vi `intremap` managers (`vtd.{h,cpp}`, `amdvi.{h,cpp}`, `iommu.{h,cpp}`):** Adds `VtdIntrRemapTable`, remappable MSI/IOAPIC/QI-IEC encoders, `AmdViIntrRemapTable` (4B legacy & 16B GA/x2APIC), DTE IR field codecs, `INVALIDATE_INTERRUPT_TABLE` command encoding, and read-only `IommuProbeIntrRemap()` boot summary (`test_iommu_intremap_domains_wave24`). Live `IRTA`/`GCMD.IRE` activation and physical AMD-Vi/VT-d silicon validation remain `[HW-GATED]`.

## Troubleshooting

| Symptom | Likely cause / fix |
|---------|--------------------|
| `[dmar] present=0` / `[ivrs] present=0` under QEMU | No IOMMU emulated. Launch with `-device intel-iommu` (Intel) to exercise the VT-d path. |
| Device DMA breaks after enabling `DUETOS_IOMMU_ENABLE` | An RMRR/IVMD region the firmware requires wasn't identity-mapped, or the device needs a region outside the 0..512 GiB identity window. Check the `[vtd]`/`[dmar]` boot lines for the RMRR list. |
| Boot panics in `boot/iommu` with "DMAR/IVRS table was rejected" | `DUETOS_IOMMU_REQUIRE` is set and firmware handed over a malformed or truncated DMAR/IVRS; the `[dmar] present=no (parse rejected the table)` line precedes it. Fix the firmware table (BIOS update) or boot a non-REQUIRE kernel. |
| Boot panics in `boot/iommu` | `DUETOS_IOMMU_REQUIRE` is set but `IommuEnableAtBoot` failed — read the preceding `[iommu]`/`[vtd]` lines for the failing step (map failed, `RTPS`/`TES` timeout, paging not built). |
| `VtdProgramAndEnable` returns `Timeout` | `GSTS.RTPS` or `GSTS.TES` didn't flip within the hardware bound — usually a wrong RTADDR or a register window mapped at the wrong offset. |

## Related Pages

- [Driver Overview](Driver-Overview.md)
- [PCIe Enumeration](PCIe-Enumeration.md)
- [ACPI](../kernel/ACPI.md) — provides the DMAR / IVRS table addresses
- [Driver and Fault Domains](../security/Driver-Domains.md)
- [Intel ME / AMD PSP Mitigation](../security/ME-PSP-Mitigation.md)
- [Rust Subsystems](../tooling/Rust-Subsystems.md) — the `duetos_dmar` / `duetos_ivrs` parser crates
