# PCIe Enumeration

> **Audience:** Driver authors
>
> **Execution context:** Kernel — process context during boot
>
> **Maturity:** v0 (ECAM/MMCONFIG for segment 0 when ACPI MCFG is present; legacy port-IO fallback)

## Overview

The PCI enumerator walks the (bus, device, function) tree through ECAM
(MMCONFIG) when the ACPI MCFG table describes a segment-0 aperture, and
through the legacy `0xCF8` / `0xCFC` port-IO mechanism otherwise,
capturing vendor/device IDs, class codes, BARs, and capability lists.
It is the **first driver step at boot** — every other driver depends on
its device list.

## Enumeration Strategy

```
EnumerateBus(0)                       # recursive
    for dev in 0..31:
        probe fn 0; if header_type & 0x80: probe fn 1..7
        PCI-to-PCI bridge -> EnumerateBus(secondary bus)   # depth <= 16
for every mapped segment-0 ECAM bus not yet visited:
    EnumerateBus(bus)                 # multi-root / hot-add safety net
```

Multi-function devices are detected via the `0x80` bit on the header
type at function 0. Bridges are descended through the secondary bus
number firmware assigned; unconfigured bridges are not renumbered.

### ECAM windows

`PciEnumerate` maps the MCFG apertures into the kernel MMIO arena
within a 64 MiB total budget (64 buses per entry, halving to a 16 MiB
floor when the arena is tight) the first time it finds one. The windows
are then kept for the rest of the boot: `PciTeardown` drops only the
device table, and every later `PciEnumerate` reuses the windows. MCFG
is a static firmware table and the MMIO arena is a bump allocator that
never recycles virtual space, so re-mapping per rescan used to leak up
to 64 MiB of arena per Device Manager Rescan or "pci" fault-domain
restart until `MapMmio` failed for later drivers. While no window is
mapped the pass is retried, so an enumeration that ran before the ACPI
parse (no MCFG yet) does not lock ECAM out.

An MCFG entry's base address always corresponds to bus 0 of its
segment, even when its bus range starts higher (PCI Firmware spec;
Linux `Documentation/PCI/acpi-info.rst`). `detail::PlanEcamWindow`
therefore maps from `base + (start_bus << 20)`, and the config
accessors offset from `start_bus` within that window. Both
`AcpiParseMcfgEntries` and `PlanEcamWindow` enforce 1 MiB alignment,
`>= 0x100000`, and overflow-safe full bus-span bounds `<= 2^52`;
`MapMcfgRecord` further requires the planned ECAM span to be fully
covered by Multiboot2 E820 `Reserved` memory with zero overlap against
RAM, ACPI, or NVS regions (failing closed to legacy port I/O if the
E820 map is absent or malformed). Before this a host bridge whose
range started at bus 0x40 read bus 0's config space for bus 0x40, and
an unvalidated MCFG record could wrap or point into RAM.

`PciRescanSelfTest` runs right after the boot enumeration: a
Teardown/Enumerate pair, a `PciRescan` and a `PciTryRescan` must keep
the same window bases, grow the arena by less than 16 MiB, and find
the same devices; the uncontended `PciTryRescan` must own the cycle,
and `PciDeviceSnapshot(0)` must match `PciDevice(0)`
(`[pci-rescan-selftest] PASS|FAIL`).

The Device Manager self-test drives a synthetic RSCN click during
desktop bring-up, before the ACPI parse. It tears its pre-ACPI
enumeration down again when it was the first one, so the boot's own
`PciEnumerate` is a real walk with MCFG available. Before this, that
early walk made the boot enumeration a no-op and ECAM never came online
on a self-test boot.

### Rescan

Device Manager's RSCN button runs `PciTryRescan` and rebuilds its
tree. It requires an administrator on the local console
(`AuthLocalConsoleIsAdmin`), like Eject: the re-walk rebuilds the
shared device table.

### Rescan serialisation

Every device-table writer (`PciEnumerate` incl. the ECAM mapping pass
and the `EnumerationBars` cache, `PciTeardown`, `PciRescan`,
`PciTryRescan`) holds the PCI cycle mutex (`PciCycleGuard`, a
`sync::AdaptiveMutex`), so a Device Manager Rescan and a "pci"
fault-domain restart never interleave. The mutex is not recursive:
nothing inside a cycle may call a public PCI writer.

- `PciRescan` holds one cycle across teardown and enumerate. It is the
  "pci" fault-domain init hook, and that domain's teardown hook is a
  no-op, so one restart is one atomic cycle and `module stop pci`
  leaves the table populated (downstream drivers never released it).
- `PciTryRescan` never sleeps: when a fault-domain restart owns the
  cycle it returns false and RSCN shows `RESCAN: BUSY, RETRY`. RSCN
  runs from UI input dispatch, which must not block.
- A contended blocking acquire with IRQs off panics
  (`PCI cycle contended with IRQs off`) instead of deadlocking.
- The device count is published with a release store after each
  record is written, and zeroed first on teardown.
- Readers take no lock. `PciDeviceSnapshot(i, &out)` copies a record
  through a seqcount (`kernel/drivers/pci/pci_cycle.h`; odd while a
  cycle runs) and returns false when a cycle stays in flight for its
  64-try budget, so callers fail closed. `PciDevice(i)` returns an
  absent record (vendor `0xFFFF`, class 0, matches no driver) for an
  index a rescan dropped; only an index past `kMaxDevices` panics.

BAR sizing disables memory/I/O decode for the probe window, and the
config lock does not stop a live driver's MMIO on another CPU (reads
return all-ones, doorbell writes are lost). So only the first
enumeration that sees a type-0 function (keyed by address +
vendor/device ID) sizes its BARs and caches the set, at every log level
and before any driver binds. A rescan uses the cached set without
touching the device (`EnumerationBars`; valid because this layer never
relocates BARs). A function new to the boot (hot-added, nothing bound
yet) is still sized. The cache has two users: `PciValidateMsixBar`, which
refuses an MSI-X table inside another device's BAR, and the `bar<N>=`
tags of the device table. It holds 128 functions; past that a new
function is not sized, one WARN says so, and its tag is `bars=unsized`.

## What Gets Recorded

Per device:

- `(vendor_id, device_id)` for driver matching
- Class / subclass / prog-IF for class-based matching
- Subsystem IDs, revision and header type

BARs and capabilities are not stored; drivers read them with
`PciReadBar` and the capability finders.

The list lives in `kernel/drivers/pci/pci.{h,cpp}`.

## Driver Probe Pattern

There is no driver registry. Each driver's init (called from the boot
bring-up sequence) walks `PciDeviceCount()` / `PciDevice(i)` and binds
the entries whose class triple or vendor/device ID it handles — for
example `NvmeInit` matches class `01/08/02`.

## Known Limits / GAPs

- **Segment group 0 only.** `DeviceAddress` carries no segment and
  the IOMMU source-id lookups are segment-0 only, so
  `detail::PlanEcamWindow` refuses MCFG entries for other segments
  (no arena is spent on them, and they cannot starve the segment-0
  window when listed first). `PciEnumerate` logs a WARN per skipped
  segment; devices there are invisible until `DeviceAddress` grows a
  segment and the IOMMU units are keyed by segment.
- **Rescan is not hot-plug.** A rescan re-walks the bus, but drivers
  do not re-probe on their own. A driver that holds a `PciDevice()`
  reference across a rescan sees the record rewritten in place (the
  table is static, never freed); new readers use `PciDeviceSnapshot`.
  A generation counter that validates old references is deferred
  until hot-plug removes a device under a bound driver.
- **The boot log prints the device table only at debug or trace level,
  and only when it changes.** Without serial tracing
  (`core::SerialTraceEnabled`, see
  [Boot](../kernel/Boot.md)) a walk logs just its `enumerated devices`
  count; `lspci` shows the table at any time. With it, the `  pci ...`
  lines appear again only when the count or the window set differs
  (on a self-test boot: once for the pre-ACPI walk, once for the boot
  walk). The teardown line is debug-level.
- **MSI/MSI-X**: full programming is driver-specific. NVMe, xHCI,
  virtio, `rtl8125` and the `intel_wired` scaffold bind MSI-X; e1000
  is polled.
  `PciMsixBindSimple` targets the calling CPU's `LapicCurrentId()`
  (x2APIC-aware) in compatibility format, which carries 8 destination
  bits: an APIC ID above 0xFF is refused with `Unsupported` before a
  vector is allocated. Remappable-format MSI through the IOMMU
  interrupt-remapping table (`IommuAllocIntrRemapEntry`) is not wired
  yet (GAP in `pci.cpp`); a failed route returns its vector to the pool.
  `PciMsixRouteSimple` maps the MSI-X table through `mm::MapMmioShared`,
  so repeated binds of a device (one per virtio queue / config vector,
  every driver restart or rescan) reuse one arena window. Before mapping,
  `MapMsixTable` validates the BAR geometry and physical address via
  `PciValidateMsixBar` (rejecting zero/unmapped BARs, addresses `< 1 MiB`
  or `>= 2^52`, any overlap with non-reserved E820 RAM/ACPI/NVS regions,
  mapped ECAM windows, peer PCI device BARs, same-device sibling BARs, or
  post-enumeration BAR mismatches), and `PciMsixFind` / `PciMsixEnable` /
  mask helpers require capability offsets within `[0x40, 0xF4]`. The
  post-bind boot self-test `[pci-msix-map-selftest]` re-maps the table of
  every function a driver MSI-X-enabled and fails if that costs any arena;
  it never maps an unclaimed function.

GPU discovery uses class `0x03` (display controller). The probe
records BAR0 (framebuffer), BAR2 (config / I/O), and the capability
chain. Vendor classification (Intel iGPU / AMD GFX / NVIDIA) is by
PCI vendor-ID bit pattern and used by [Graphics Drivers](Graphics-Drivers.md)
to dispatch to the per-vendor probe.

## Link Error Reporting (AER)

`kernel/drivers/pci/pci_aer.{h,cpp}` reports PCIe errors. It does not
recover from them: no link or device reset, no AER interrupts, and the
mask, severity and Root Error Command registers are never written.

- **Poll.** The heartbeat calls `PciAerPoll` once per beat (5 s). Every
  function with the AER extended capability has its correctable and
  uncorrectable status read; unmasked bits are counted and written back to
  clear them. A clean function costs two config reads. Config space that
  reads all-ones (a vanished or powered-off device) is neither counted nor
  written.
- **Baseline.** The first poll of a function clears what firmware and bus
  enumeration left behind and counts nothing. The same happens after any PCI
  cycle (Device Manager rescan, `pci` fault-domain restart), which re-probes
  the bus: the poller watches `PciTableGeneration`, keeps its totals, and
  skips a beat while a cycle is running. The discarded bits go to the log at
  DEBUG, so a boot-time error can still be identified; a real error raised
  between the last poll and a rescan is discarded the same way.
- **Classes.** Corrected, non-fatal and fatal; the severity register splits
  the uncorrectable bits.
- **Bursts.** A burst is per function and class and ends after 30 s without
  that class. It logs one `pci-aer` line and posts one FMA ereport
  (`EreportClass::PcieError`) when it starts, so a board that floods
  correctable errors logs once while every error is still counted. An
  uncorrectable type not yet seen in the burst gets its own line and ereport.
- **Log ring.** The ring (`dmesg`, the panic dump) keeps a line's message
  pointer and no string value, so the device is part of the message. The
  poller stores each distinct line once, up to 64; past that the ring loses
  the device (serial still prints `dev=`).
- **Counts.** `PciAerCountsFor` feeds Device Manager, whose status column
  shows `N ERR` for a function that has reported errors. A count is one
  error type seen by one poll: repeats within 5 s count once.
- **Ownership.** An HEST AER entry with `FIRMWARE_FIRST`, or an HEST that
  cannot be walked, leaves AER alone entirely. So does an HEST whose header
  is damaged, and, when no HEST is found, an ACPI root entry that cannot be
  read: it may be the HEST.

```text
[W] pci-aer : corrected error: Bad TLP 01:00.0 8086:10d3
```

`tools/test/pcie-aer-smoke.sh` injects errors with QEMU's
`pcie_aer_inject_error` and reads the captured serial log;
`tests/host/test_pci_aer.cpp` covers the decoder, the all-ones read, the burst
rule and the HEST walk, and `test_pci_aer_poll.cpp` runs the poller itself
(what `dmesg` prints from the ring, baseline after a rescan, an unusable or firmware-first HEST).

GAPs: `_OSC` is not evaluated, so AER control is not formally requested (the
AML interpreter has `CreateDWordField` now, so the request can be built); any firmware-first HEST entry disables polling for all
functions, not only the one it names; functions outside ECAM (legacy
`0xCF8` only) have no extended config space and are not watched.

## Related Pages

- [Driver Overview](Driver-Overview.md)
- [Storage (NVMe + AHCI)](Storage.md)
- [Networking Drivers](Networking-Drivers.md)
- [Graphics Drivers](Graphics-Drivers.md)
- [Boot Path](../kernel/Boot.md)
