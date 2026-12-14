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
accessors offset from `start_bus` within that window. Before this a
host bridge whose range started at bus 0x40 read bus 0's config space
for bus 0x40.

`PciRescanSelfTest` runs right after the boot enumeration: two
Teardown/Enumerate cycles must keep the same window bases, grow the
arena by less than 16 MiB, and find the same devices
(`[pci-rescan-selftest] PASS|FAIL`).

The Device Manager self-test drives a synthetic RSCN click during
desktop bring-up, before the ACPI parse. It tears its pre-ACPI
enumeration down again when it was the first one, so the boot's own
`PciEnumerate` is a real walk with MCFG available. Before this, that
early walk made the boot enumeration a no-op and ECAM never came online
on a self-test boot.

### Rescan

Device Manager's RSCN button runs `PciTeardown` + `PciEnumerate` and
rebuilds its tree. It requires an administrator on the local console
(`AuthLocalConsoleIsAdmin`), like Eject: the re-walk rebuilds the
shared device table.

BAR sizing disables memory/I/O decode for the probe window, and the
config lock does not stop a live driver's MMIO on another CPU (reads
return all-ones, doorbell writes are lost). So only the first
enumeration that sees a function (keyed by address + vendor/device ID)
sizes its BARs for the `bar<N>=` log tags and caches the set; a rescan
logs the cached set without touching the device (`EnumerationBars`;
valid because this layer never relocates BARs). A function new to the
boot (hot-added, nothing bound yet) is still sized. The cache holds 128
functions; past that a new function logs `bars=unsized`.

## What Gets Recorded

Per device:

- `(vendor_id, device_id)` for driver matching
- Class / subclass / prog-IF for class-based matching
- Up to 6 BARs with type (MMIO / IO), 64-bit aware
- Capability list (MSI / MSI-X / PCIe extended caps)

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
  do not re-probe on their own, and the device table is not locked
  against readers while a Teardown/Enumerate cycle runs. Two
  concurrent cycles are not supported either (a Device Manager Rescan
  racing the "pci" fault-domain restart): the device table, the
  `EnumerationBars` cache and the ECAM mapping pass are unlocked
  writers.
- **The boot log prints the device table only when it changes.** A
  re-walk that finds the same device count through the same ECAM
  windows logs only its `enumerated devices` count; the `  pci ...`
  lines appear again only when the count or the window set differs
  (on a self-test boot: once for the pre-ACPI walk, once for the boot
  walk). The teardown line is debug-level.
- **MSI/MSI-X**: capability list is parsed; full programming is
  driver-specific (NVMe and e1000 use MSI-X today).
  `PciMsixBindSimple` targets the calling CPU's `LapicCurrentId()`
  (x2APIC-aware) in compatibility format, which carries 8 destination
  bits: an APIC ID above 0xFF is refused with `Unsupported` before a
  vector is allocated. Remappable-format MSI through the IOMMU
  interrupt-remapping table (`IommuAllocIntrRemapEntry`) is not wired
  yet (GAP in `pci.cpp`); a failed route returns its vector to the pool.

GPU discovery uses class `0x03` (display controller). The probe
records BAR0 (framebuffer), BAR2 (config / I/O), and the capability
chain. Vendor classification (Intel iGPU / AMD GFX / NVIDIA) is by
PCI vendor-ID bit pattern and used by [Graphics Drivers](Graphics-Drivers.md)
to dispatch to the per-vendor probe.

## Related Pages

- [Driver Overview](Driver-Overview.md)
- [Storage (NVMe + AHCI)](Storage.md)
- [Networking Drivers](Networking-Drivers.md)
- [Graphics Drivers](Graphics-Drivers.md)
- [Boot Path](../kernel/Boot.md)
