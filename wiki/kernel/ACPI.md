# ACPI

> **Audience:** Kernel hackers, driver authors, BIOS / firmware hackers
>
> **Execution context:** Kernel — table parse at init; AML **method**
> evaluation (`AmlEvaluate`) runs in process context on demand
>
> **Maturity:** v0 — RSDP/XSDT/MADT/HPET/MCFG/SRAT parsed; namespace
> walker + field/region index + v0 tree-walking method interpreter;
> full ACPICA parity (Mutex object semantics, GPIO/
> GenericSerialBus regions) still deferred

## Overview

ACPI on DuetOS is two things:

1. **Boot-time table parser** — RSDP discovery, XSDT walk, per-table
   structured decode. This is what makes the kernel SMP-aware, find IOAPICs,
   route legacy ISA IRQs, and find power-management ports.
2. **AML namespace walker + field/region index** — a DSDT/SSDT
   bytecode walker that records every Name / Method / OperationRegion /
   FieldUnit by canonical path, with constant region offsets/lengths
   decoded so FieldUnits resolve to a backing address. The recursive
   TermList byte parse — the firmware-controlled-input attack surface —
   lives in the memory-safe no_std `duetos_aml` Rust crate
   (`kernel/acpi/aml_rust/`); `aml.cpp` is a thin FFI caller that owns
   the namespace-table storage + accessors and the offset slicers
   (`AmlMethodBody` / `AmlNameValue` / `AmlReadS5`) the evaluator drives.
   It is continuously fuzzed by `tests/fuzz/fuzz_aml`.
3. **AML method interpreter** (`kernel/acpi/aml_eval.{h,cpp}`) — a v0
   recursive tree-walker that actually *executes* a method body:
   operands (Arg/Local/constants/Buffer/Package), arithmetic / bitwise
   / logical ops, If/Else/While/Return/Break/Continue, Store /
   Index / SizeOf / DerefOf, nested method invocation, Sleep/Stall,
   method-local names, Create*Field on buffers, ConcatenateResTemplate,
   and FieldUnit read/write through SystemIO / SystemMemory directly
   or a registered handler for EmbeddedControl / SMBus / PCI_Config.
   Entry points: `AmlEvaluate(path, args, argc, &out)` /
   `AmlEvaluateInteger(...)`. A boot self-test
   (`AmlEvalSelfTest`) drives synthetic bytecode and emits
   `[acpi/aml-eval] selftest PASS`.
   One evaluation is bounded as a whole, across every method call and Name
   lookup it makes: 64 nested operands, 12 nested calls, 416 nested blocks (32
   for each method of the longest call chain; every `ElseIf` and `Case` is one),
   2 million steps (one loop of 100000 passes, 20 steps each), 10 s of `Stall` +
   `Sleep`, and the stack: 24 KiB stay free above the guard page of a kernel
   (kstack) stack, and on the 1 MiB boot stack one evaluation may use 640 KiB.
   Past a bound the evaluation fails with `Unsupported`,
   stores and notifies nothing more, and logs one WARN. Fuzzed by
   `tests/fuzz/fuzz_aml.cpp` (`fuzz_aml_eval`), pinned by `aml_eval_bounds`.

Full ACPICA parity (real Mutex object
semantics, GPIO / GenericSerialBus / IPMI region spaces,
>256-byte Buffers) is **not** in scope for v0
— these are the marked `// GAP:` boundaries in `aml_eval.cpp`. The
EC driver registers an EmbeddedControl region handler via
`AmlRegisterRegionHandler` so `_BIF` / `_BST` / `_Qxx` can run.

Sources:

- [`kernel/acpi/acpi.h`](../../kernel/acpi/acpi.h) +
  [`acpi.cpp`](../../kernel/acpi/acpi.cpp) +
  [`acpi_fadt_resolve.h`](../../kernel/acpi/acpi_fadt_resolve.h) — table
  discovery, 64-bit `X_FIRMWARE_CTRL` / `X_DSDT` resolution (ACPI 6.5
  §5.2.9), and cached >=1 GiB table mapping
- [`kernel/acpi/aml.h`](../../kernel/acpi/aml.h) +
  [`aml.cpp`](../../kernel/acpi/aml.cpp) — namespace-table storage,
  accessors, and the FFI bridge to the Rust walker
- [`kernel/acpi/aml_rust/`](../../kernel/acpi/aml_rust/) — memory-safe
  no_std AML TermList walker (the recursive byte parser)
- [`kernel/acpi/aml_eval.h`](../../kernel/acpi/aml_eval.h) +
  [`aml_eval.cpp`](../../kernel/acpi/aml_eval.cpp) — v0 method interpreter
- [`kernel/acpi/ec.h`](../../kernel/acpi/ec.h) +
  [`ec.cpp`](../../kernel/acpi/ec.cpp) — Embedded Controller driver +
  EmbeddedControl region handler
- [`kernel/acpi/pci_roots.h`](../../kernel/acpi/pci_roots.h) +
  [`pci_roots.cpp`](../../kernel/acpi/pci_roots.cpp) — root bus numbers of
  the PCI host bridges (`PNP0A03` / `PNP0A08`, segment 0) from `_BBN`, then
  `_CRS`; used by the
  [IOMMU alias resolver](../drivers/IOMMU.md)
- [`kernel/acpi/acpi_sci.h`](../../kernel/acpi/acpi_sci.h) +
  [`acpi_sci.cpp`](../../kernel/acpi/acpi_sci.cpp) — System Control
  Interrupt handler (power button, PM1/GPE status); see
  [Environment](Environment.md#acpi-sci-power-events-slice-3)
- [`kernel/acpi/acpi_power.h`](../../kernel/acpi/acpi_power.h) +
  [`acpi_power.cpp`](../../kernel/acpi/acpi_power.cpp) — battery / AC /
  lid / backlight method evaluators (consumed by `drivers/power`)
- [`kernel/acpi/srat.h`](../../kernel/acpi/srat.h) — NUMA topology
- [`kernel/acpi/acpi_rust/`](../../kernel/acpi/acpi_rust/) — Rust crate
  for tightly-bounded decoders (see [Rust Subsystems](../tooling/Rust-Subsystems.md))

## Table Discovery

`AcpiInit()` runs in the early boot phase. It:

1. Takes the RSDP from the Multiboot2 ACPI tags (the new tag is preferred
   over the old one) and panics if neither is present. There is no
   EBDA / BIOS ROM scan.
2. Uses the RSDP revision to pick XSDT (v2+) over RSDT (v1).
3. Walks the SDT pointer array and looks tables up by 4-byte signature:
   `APIC` (MADT), `FACP` (FADT), `HPET`, `MCFG`, `SRAT`, `ECDT`, and
   `SSDT` (cached for `aml.cpp` to walk later). The DSDT comes from the FADT.

What a bad table does depends on the table:

- A bad XSDT or RSDT and a missing or bad MADT panic the boot.
- A FADT, HPET or MCFG that is too short or has a bad checksum is ignored
  with a WARN, as if it were missing.
- DSDT, SSDT, SRAT, SLIT and ECDT are skipped when bad. The FADT-referenced
  DSDT is checked once it is mapped in full (`DsdtTableValid`: `DSDT`
  signature + checksum), so the AML namespace is built only from verified
  bytes.
- `kAcpiMcfgTruncated` fires only for an MCFG too short to hold one entry.

### Hostile or sloppy tables

Firmware tables are input, not trusted code (host test
`tests/host/test_acpi_hostile_tables.cpp`):

- An XSDT/RSDT **entry** that is null, unmappable or has a bad length is
  skipped by every walker (`MatchRootEntry`). The one-time boot walk
  (`AcpiDiagDumpRoot`) logs a WARN for each such entry, with its signature
  when the header can be read; a search that wants exactly that table logs
  another. Only the RSDP, the root table itself and the MADT are required; a
  defect there still panics. A bad FADT, HPET or MCFG is ignored like a
  missing one.
- Skipped is not the same as absent. `AcpiLookupTable` answers `Absent`,
  `Found`, `Unusable` (listed, but the length is bad or it cannot be mapped)
  or `Unreadable` (not seen, but some entry's header could not be read). The
  IOMMU code uses it for DMAR and IVRS, so a `DUETOS_IOMMU_REQUIRE` build
  refuses to boot on the last two (see [IOMMU](../drivers/IOMMU.md)). The
  PCIe AER poller uses it for HEST and leaves AER to the firmware on the last
  two (see [PCIe Enumeration](../drivers/PCIe-Enumeration.md)).
  `AcpiFindTablePhys` is the short form for tables whose loss only turns a
  feature off (TPM2, FACP).
- FADT port blocks (PM1a/b event and control, PM timer, GPE0/1, `SMI_CMD`,
  an I/O `RESET_REG`) must lie wholly inside the 16-bit port space
  (`AcpiIoPortSpanValid`), or the block counts as absent. They are never
  narrowed: `0x10060` would become the keyboard controller's `0x60`.
- `PM1_EVT_LEN` must be even and at least 4, or PM1 events stay off: the
  enable register sits at half the length, so a short block would put it on
  top of the write-1-to-clear status bits.
- AML `SystemIO` accesses follow the same port rule and are at most 32 bits
  wide. A zero-length OperationRegion allows no access.
- A field write narrower than its access unit reads the unit first. If that
  read fails the write is abandoned, so neighbouring bits are never zeroed.

## Public Read APIs

```cpp
acpi::LocalApicAddress();                  // u64 phys
acpi::IoApicCount();                       // u64
acpi::IoApic(u64 index);                   // const IoApicRecord&
acpi::CpuCount();                          // u64, from MADT LAPIC entries
acpi::IsaIrqToGsi(u8 isa_irq);             // resolves ISA → GSI overrides
acpi::Pm1aControlPort();                   // u32 I/O port for shutdown
acpi::Pm1bControlPort();                   // u32
acpi::HpetAddress();                       // u64 phys, or 0
acpi::McfgAddress();                       // u64 phys, or 0 (ECAM base)
acpi::DsdtAddress(); acpi::DsdtLength();   // for AML walker
acpi::SsdtCount();                         // u64
acpi::SsdtAddress(i); acpi::SsdtLength(i); // per-SSDT
acpi::AcpiReset();                         // writes RESET_REG if present
acpi::AcpiShutdown();                      // S5: _PTS(5)/_GTS(5) then PM1 SLP_TYP
```

All accessors are read-only and IRQ-safe after `AcpiInit()` returns.

## MADT — SMP Topology

The MADT (Multiple APIC Description Table) is the source of truth for:

- CPU count (one local APIC entry per logical CPU)
- IOAPIC base + GSI base per IOAPIC
- ISA → GSI overrides (the classic "IRQ 0 is actually GSI 2" PIT remap)

NMI source entries are accepted but not cached. The interrupt router uses
`IoApicCount()` / `IoApic(i)` to know which IOAPIC owns which GSI range.

`ParseMadt` checks each entry twice before reading its body: the
declared length must fit the table (a violation panics as a malformed
table), and it must be at least the type's minimum length
(`MadtEntryMinLength`: LAPIC 8, IOAPIC 12, ISO 10, LAPIC address
override 12, x2APIC 16, x2APIC NMI 12). An entry that fits the table but
is shorter than its type's body is skipped with a WARN instead of being
cast, so a truncated IOAPIC entry can never read its neighbour's bytes as
an address (host test `tests/host/test_acpi_power_h7.cpp` runs the real
`ParseMadt` body under ASan).

See [CPU Topology](CPU-Topology.md) for the consumer side.

## HPET, MCFG, SRAT

- **HPET** — the HPET base address feeds the
  [time](Time.md#clocksource-selection) clocksource layer. Without an
  HPET the TSC is the clocksource, with its rate from CPUID, the
  hypervisor leaf or the ACPI PM timer. Only if none of these gives a rate
  is the clocksource deferred to `TimekeeperAdoptLateTscRate`, and
  `MonotonicNs()` reads 0 until then. The boot does not panic.
- **MCFG** — the PCI Express Enhanced Configuration Access Mechanism
  base. [`kernel/drivers/pci/pci.cpp`](../../kernel/drivers/pci/pci.cpp)
  uses it to do MMIO config-space reads instead of falling back to
  CF8/CFC port I/O. See [PCIe Enumeration](../drivers/PCIe-Enumeration.md).
- **SRAT** — System Resource Affinity Table. NUMA memory ranges parsed
  by [`srat.cpp`](../../kernel/acpi/srat.cpp). `AllocateFrame` prefers
  frames of the calling CPU's SRAT node and falls back to any node.

## AML Namespace Walker

[`aml.cpp`](../../kernel/acpi/aml.cpp) is **structural** only: it builds
a name → bytecode-offset index from DSDT + every SSDT and answers
questions like "does `\_SB.PCI0.BAT0` exist?" or "what bytes follow the
`_S5_` Package opcode?"

Public surface:

```cpp
bool acpi::AmlContainsName(const char* name4);
void aml::AmlNamespaceBuild();
u32  aml::AmlNamespaceCount();
const char* aml::AmlObjectKindName(AmlObjectKind k);
bool aml::AmlReadS5(u8* slp_typa, u8* slp_typb); // SLP_TYPx values from _S5_
```

The walker recognises a handful of opcodes (Name, Scope, Method, Device,
Package, the `_HID` / `_UID` / `_STA` short-form helpers) and treats
everything else as opaque bytes. That is enough to:

- Detect `BAT0` for the power UI
- Find `_S5_` for clean shutdown
- Count Device blocks under `\_SB.PCI0` to cross-check PCI enumeration

The walker itself is **not** enough to execute `_BST` or to evaluate an
EC region read — that is the job of the AML method interpreter
([`aml_eval.cpp`](../../kernel/acpi/aml_eval.cpp), `AmlEvaluate` /
`AmlEvaluateInteger`), which runs over the index this walker builds.

The interpreter is hardened against malformed firmware tables (a crafted
DSDT/SSDT delivered via modified firmware or a hostile VM): every recursion
(`EvalTermArg`, `ExecTermList`, `InvokeMethod`) checks a depth cap and the
stack that is left (`StackHasRoom`, limits above). Too deep fails the evaluation
instead of overflowing the kernel stack (ML-04, CWE-674; host test
`aml_eval_stack`), and `Package` element slots are reserved
contiguously before evaluation so a nested-`Package` element no longer
mis-resolves into a neighbour's arena slot (ML-08, CWE-682). Both are
covered by the `[acpi/aml-eval]` boot self-test (incl. a nested-package
case). (Security audit, 2026-06-07.)

An object can also lead back to itself: `Name (_HID, _HID)`, two names that
name each other, a method that calls itself, a package that holds itself, a
computed region whose offset is one of its own fields. The limits that end
this belong to the whole evaluation (`Arena` in `aml_eval.cpp`, numbers
[above](#overview)); a Name that is needed for its own value ends it at once
(`LiveName`). Hitting one fails the whole evaluation: no partial value
comes out, also when the object sat inside a `Package`. On a task's stack the
stack limit can end a call chain before the 12th call: how many calls fit
depends on what each method nests around its call. An `Alias` is never
followed. Covered by `tests/host/test_aml_eval_recursion.cpp` and
`tests/fuzz/fuzz_aml_eval`.

## Rust Decoders

[`kernel/acpi/acpi_rust/`](../../kernel/acpi/acpi_rust/) is a small Rust
crate that exposes byte-stream decoders for the fixed-shape tables
(RSDP / RSDT / XSDT / MADT / MCFG / SRAT). The C++ side calls into it
through a thin C wrapper after bounding the Multiboot2 snapshot walk
(`FindRsdpInMultiboot` validates header/tag bounds and returns the
bounded tag payload length, and `AcpiRsdpLengthForRust` verifies the
RSDP v1/v2 byte span without reading past the tag). Inside `acpi_rust`,
`slice_from_raw` rejects lengths above `isize::MAX`, `parse_rsdp`
validates v2 `length` within `36..=buf.len()` before checksumming, and
MADT/MCFG/SRAT entry parsers use checked arithmetic. The choice was
made because table-bytes-from-firmware is exactly the call-site profile
where memory safety matters more than C++ ergonomics. See [Rust Subsystems](../tooling/Rust-Subsystems.md).

## Threading and Locking

- All discovery and parsing happens once in `AcpiInit()` during early
  boot, single CPU, IRQs masked. No locking needed at that point.
- Post-init, the public accessors return cached snapshots. They take no
  locks and are safe from any context including IRQ tails.
- `AcpiReset()` / `AcpiShutdown()` are terminal — they take the system
  down, so no concurrency concerns.
- **EC (`ec.cpp`).** Two task-context sleeping locks
  (`sync::AdaptiveMutex`, no-ops before `SchedInit`):
  `g_ec_transaction_lock` covers one whole RD_EC / WR_EC / CMD_QUERY
  handshake, and the AML EmbeddedControl region handler holds it across a
  multi-byte field access; `g_ec_router_lock` covers the global `_Qxx`
  event router (queue, storm window, wake latch, handler table). Order:
  router -> transaction. Neither is held across the `_Qxx` AML evaluation
  (that AML reads EC fields itself), and router handlers must not call
  back into the `AcpiEc*` router functions. Never from IRQ context or
  with preemption disabled.
- **SCI GPE re-arm (`acpi_sci.cpp`).** The SCI handler acks and masks
  each fired GPE; `AcpiSciReenableGpes` re-arms it after env-monitor ran
  the handler. GPE status latches even while masked, so an edge GPE
  (`_Exx`, the EC GPE) keeps its status (a new edge fires the SCI again
  instead of being dropped) and only a level GPE (`_Lxx`) is cleared
  before unmasking (`AcpiSciGpeBlockReenable`, ACPI 6.5 §5.6.4).
- **EC power routing.** env-monitor calls `PowerActionsInstall`
  (`kernel/env/power_actions.cpp`) right after `AcpiSciInit`. It registers
  the `AcpiPowerInstallEcRouting` callbacks and one `AcpiNotifyAddHandler`
  consumer; see [Power Management](../drivers/Power-Management.md#laptop-power-events).
  The boot log shows
  `[acpi/power] EC _Qxx power routing installed`.

## Capability Gates

ACPI itself has no `kCap*` gate — the tables are read once and the
accessors are public. Operations that consume ACPI data (e.g. shutting
down the machine via the shell `shutdown` command) carry their own
gates; see [Capabilities](../security/Capabilities.md).

## Known Limits / GAPs

- **64-bit FADT pointers and >1 GiB SystemMemory regions supported.**
  `ResolveFadtPointers` (`acpi_fadt_resolve.h`) prefers `X_FIRMWARE_CTRL`
  and `X_DSDT` when FADT revision >= 2 with cached >=1 GiB mapping
  (`AcpiTryMapPhys`), and `aml_eval.cpp` accesses `SystemMemory`
  OpRegions above the 1 GiB direct map through a bounded 16-slot LRU
  `AmlMmioPageCache` (64 KiB max MMIO VA footprint, `MePspGuard`
  enforcement, page-straddle pinning, `tests/host/test_acpi_wave7.cpp`).
- **No ACPICA-style namespace mutation.** Object lookup is read-only.
  Device `_INI` methods are not run and `_OSI` is not answered.
  Firmware that picks its resources by an operating-system variable set in
  `_INI` therefore takes its oldest branch; some laptops then name no I2C
  touchpad address, and the touchpad is not used.
- **Conditional definitions are not in the namespace.** The walker steps
  over If / Else / While at definition level without looking inside, and goes
  on with what follows them.
- **Table sizes.** 8192 names, 256 regions, 4096 field units. A full table
  logs a warning once per boot and drops the rest.

## Related Pages

- [Boot Path](Boot.md) — when ACPI parsing happens
- [CPU Topology](CPU-Topology.md) — MADT consumer
- [PCIe Enumeration](../drivers/PCIe-Enumeration.md) — MCFG consumer
- [Time](Time.md) — HPET consumer
- [Power Management](../drivers/Power-Management.md) — `_S5_` shutdown,
  battery detection
- [Rust Subsystems](../tooling/Rust-Subsystems.md) — `acpi_rust` crate
