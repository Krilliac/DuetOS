#pragma once

#include "util/types.h"

/*
 * DuetOS — ACPI discovery (v0).
 *
 * Walks the Multiboot2 info to locate the RSDP, validates its checksums,
 * walks the RSDT/XSDT to find the MADT ("APIC" signature), and caches
 * the MADT's IOAPIC + Interrupt-Source-Override entries. The rest of
 * the system then has everything it needs to bring up IOAPICs and route
 * legacy ISA IRQs.
 *
 * Scope limits that will be fixed in later commits:
 *   - Requires the bootloader to provide the RSDP via Multiboot2 tag
 *     14 or 15. No EBDA / low-1MiB fallback scan — GRUB always hands it
 *     over, and anything booted via a loader that doesn't is a config
 *     bug, not a runtime recoverable one.
 *   - ACPI tables below the 1 GiB direct map (QEMU/OVMF) are read
 *     directly via PhysToVirt; tables the firmware parks higher
 *     (VirtualBox puts the XSDT near the top of 2 GiB RAM) are reached
 *     through a cached MapMmio fallback in AcpiMapPhys(). Mappings are
 *     kept for the kernel lifetime (the DSDT/SSDT scanners reuse them).
 *   - FADT parsing covers RESET_REG/VALUE, SCI_INT, PM1a/b control
 *     + event blocks, GPE0/GPE1 blocks, and the SMI_CMD/ACPI_ENABLE
 *     handshake (consumed by acpi_sci.cpp for the SCI). PM timer +
 *     preferred CPU C-state hints still land when a consumer exists.
 *   - MCFG (PCIe ECAM), HPET, SRAT, SLIT, and ECDT are parsed by
 *     their dedicated modules (`srat.cpp`, `slit.cpp`, etc.) when
 *     advertised by firmware.
 *   - No DSDT/SSDT bytecode interpreter. That's a multi-thousand-line
 *     subsystem in its own right (see: ACPICA). When we need
 *     enumeration beyond static tables we'll integrate or write one.
 *
 * Context: kernel. Init runs once, after PagingInit (so PhysToVirt is
 * safe to use) and BEFORE LapicInit (the LAPIC base comes from MADT).
 */

namespace duetos::acpi
{

constexpr u64 kMaxIoapics = 4;
constexpr u64 kMaxInterruptOverrides = 16;
constexpr u64 kMaxCpus = 32; // upper bound on MADT LAPIC entries cached
inline constexpr u32 kMaxAcpiTableBytes = 16u * 1024u * 1024u;

/// Overflow-safe check for whether `[phys, phys + len)` lies entirely within
/// `direct_map_bytes`. Rejects zero-length spans and 64-bit `phys + len` wraps.
constexpr bool AcpiDirectMapFits(u64 phys, u64 len, u64 direct_map_bytes)
{
    return len > 0 && phys <= direct_map_bytes && len <= (direct_map_bytes - phys);
}

/// Validate an ACPI SDT `length` header field: must cover at least the 36-byte
/// fixed SDT header and not exceed `kMaxAcpiTableBytes`.
constexpr bool AcpiTableLengthValid(u32 length)
{
    return length >= 36u && length <= kMaxAcpiTableBytes;
}

struct IoApicRecord
{
    u8 id;
    u32 address;  // physical base of the IOAPIC's 4 KiB MMIO window
    u32 gsi_base; // first Global System Interrupt this IOAPIC handles
};

struct LapicRecord
{
    u8 processor_uid;    // ACPI processor UID (opaque to us beyond logging)
    u32 apic_id;         // LAPIC ID — the target for IPIs / IOAPIC routes
                         // (32-bit so x2APIC IDs from MADT type 9 fit; legacy
                         // xAPIC IDs occupy only the low 8 bits)
    bool enabled;        // MADT flag bit 0: 1 = present + usable
    bool online_capable; // MADT flag bit 1: 1 = can be onlined by OS
    bool is_x2apic;      // true if sourced from a MADT type-9 (Local x2APIC)
                         // entry; false for legacy type-0 (Local APIC). Affects
                         // how the AP-bringup code renders the id in boot logs
                         // and lets future code key on the wider ID space.
};

struct InterruptOverride
{
    u8 bus;    // always 0 (ISA) for the entries we care about
    u8 source; // the legacy ISA IRQ number (0..15)
    u32 gsi;   // the Global System Interrupt it now maps to
    u16 flags; // bit 0..1 polarity, bit 2..3 trigger mode (MPS encoding)
};

/// Parse ACPI static tables. Panics on missing RSDP, bad signatures, or
/// bad checksums — ACPI is required to bring up IOAPIC on any modern
/// x86_64 machine, and a corrupt table at boot means the firmware is
/// lying about something critical.
void AcpiInit(uptr multiboot_info_phys);

/// Map `len` bytes of an ACPI table's physical memory and return a
/// readable virtual pointer. Uses the kernel direct map when the table
/// is below it, an MMIO mapping (cached, kept for kernel lifetime)
/// otherwise — firmware (VirtualBox, real UEFI) frequently parks ACPI
/// tables above the 1 GiB direct map. Every ACPI TU must resolve table
/// addresses through this, never mm::PhysToVirt directly.
const void* AcpiMapTable(u64 phys, u64 len);

/// LAPIC base physical address from the MADT header. Typically
/// 0xFEE00000 but firmware can relocate it. Callers should prefer this
/// over the IA32_APIC_BASE MSR when the two disagree — the MADT is
/// authoritative for the firmware-intended layout.
u64 LocalApicAddress();

u64 IoApicCount();
const IoApicRecord& IoApic(u64 index);

/// Number of processor-LAPIC entries the MADT reported. The BSP itself
/// counts; AP bring-up iterates Lapic(0..CpuCount-1) to find its targets.
u64 CpuCount();
const LapicRecord& Lapic(u64 index);

/// Translate a legacy ISA IRQ (0..15) to the Global System Interrupt
/// the IOAPIC should be programmed to trigger on. Returns the input
/// unchanged if the MADT didn't override it (identity mapping is the
/// default for ISA IRQs 0..15 without an override).
u32 IsaIrqToGsi(u8 isa_irq);

/// Flags bitfield returned for an ISA override entry. See MPS 1.4 §4.3.4:
/// polarity in bits 0..1 (00 bus default, 01 high, 11 low), trigger mode
/// in bits 2..3 (00 bus default, 01 edge, 11 level). Callers program the
/// IOAPIC redirection entry accordingly.
u16 IsaIrqFlags(u8 isa_irq);

/// ACPI System Control Interrupt vector, as reported by the FADT.
/// Returns 9 (the ACPI-spec default ISA IRQ) if the FADT was not
/// found or didn't set a value. The SCI itself is an edge/level-
/// triggered line that fires on power-management events;
/// `kernel/acpi/acpi_sci.cpp` installs the handler on this vector.
u16 SciVector();

/// Issue a firmware-defined reboot via the FADT's RESET_REG. Returns
/// true if the reset register was advertised as supported and the
/// write was issued — on success the CPU does not return, so any
/// code past `if (AcpiReset()) unreachable;` is executed only on
/// failure (no FADT, RESET_REG_SUP flag clear, or unsupported
/// address-space id). Fall back to `Outb(0xCF9, 0x06)` or a triple
/// fault in that case.
bool AcpiReset();

/// PM1a / PM1b control block I/O port addresses from FADT.
/// Returns 0 when the FADT didn't populate the block. Used by
/// the shutdown path: writing `(SLP_TYP << 10) | SLP_EN` to
/// PM1a — with SLP_TYP taken from AML `\_S5` — triggers ACPI
/// soft-off on compliant hardware + QEMU.
u32 Pm1aControlPort();
u32 Pm1bControlPort();

/// PM1 event block I/O port addresses from FADT (0 when absent).
/// The block is `Pm1EventLen()` bytes: the PM1 *status* register
/// at the base, the PM1 *enable* register at base + len/2. Bit 8
/// of each is the power-button (PWRBTN_STS / PWRBTN_EN). Consumed
/// by `kernel/acpi/acpi_sci.cpp` to arm + service the SCI.
u32 Pm1aEventPort();
u32 Pm1bEventPort();
u8 Pm1EventLen();

/// GPE0 / GPE1 register block I/O ports + lengths from FADT
/// (0 when absent — common on QEMU, which exposes no GPEs). Each
/// block is split half status / half enable like PM1. `Gpe1Base()`
/// is the 0-based GPE index the GPE1 block starts at.
u32 Gpe0Block();
u8 Gpe0BlockLen();
u32 Gpe1Block();
u8 Gpe1BlockLen();
u8 Gpe1Base();

/// SMI command port + the value to write there to hand ACPI
/// ownership from firmware SMM to the OS (FADT SMI_CMD /
/// ACPI_ENABLE). Both 0 ⇒ no firmware handshake needed (already in
/// ACPI mode / hardware-reduced) — the SCI installer skips it.
u32 AcpiSmiCommandPort();
u8 AcpiEnableValue();

/// ACPI Power Management Timer I/O port from FADT `PM_TMR_BLK` (3.579545 MHz
/// architectural counter). Returns 0 when absent or `PM_TMR_LEN < 4`.
u32 PmTimerPort();

/// True iff the FADT `TMR_VAL_EXT` flag (bit 8) advertises a 32-bit PM timer
/// counter; false for the standard 24-bit counter.
bool PmTimerIs32Bit();

/// Trigger ACPI soft-off (S5) by reading SLP_TYP from AML `\_S5`
/// and writing `(SLP_TYP << 10) | SLP_EN` to PM1a (and PM1b if
/// present). On full-ACPI-compliant hardware this powers the
/// machine off; on QEMU it exits the guest cleanly. Returns
/// false on missing `\_S5`, missing PM1 block, or if execution
/// continued past the write (spec-compliant firmware would have
/// honoured it, but the full path requires _PTS / _GTS method
/// execution we don't do yet).
bool AcpiShutdown();

/// Physical base of the FACS (Firmware ACPI Control Structure), resolved
/// from the FADT per ACPI 6.5 §5.2.9: prefers 64-bit `X_FIRMWARE_CTRL`
/// when FADT revision >= 2, length >= 140, and `X_FIRMWARE_CTRL != 0`,
/// otherwise falls back to legacy 32-bit `FIRMWARE_CTRL`. Returns 0 when
/// no FADT was found or the platform is hardware-reduced ACPI (no FACS,
/// hence no S3). 0 means "no FACS", never "FACS at address 0".
u64 FacsAddress();

/// Publish `real_mode_entry_phys` in the FACS firmware waking vector,
/// so the platform re-enters the OS there after an S3 resume. The
/// address must be below 1 MiB and 16-byte aligned (firmware builds a
/// real-mode CS:IP from it). Zeroes X_FIRMWARE_WAKING_VECTOR when the
/// FACS declares version >= 1 — a non-zero X vector would tell
/// firmware to resume in protected mode at a different address.
///
/// Returns false — and writes nothing — when there is no FACS, the
/// signature does not check out, the length is below the ACPI 1.0
/// minimum, the address is out of range, or the write does not read
/// back. A false return means suspend MUST be refused: resuming with
/// a stale vector jumps the CPU into whatever the previous OS left.
bool AcpiSetWakingVector(u32 real_mode_entry_phys);

/// SLP_TYP values for sleep state `state` (0..5) from the firmware's
/// `\_Sx` package. Returns false when the firmware declares no such
/// package, which is the authoritative "this platform cannot enter
/// Sx" answer — SLP_TYP 0 is legal, so absence never collapses into
/// a zero value.
bool AcpiSleepTypeFor(u8 state, u8* slp_typa, u8* slp_typb);

/// Run `\_PTS(state)` then `\_GTS(state)` — the ACPI §7 sleep-prep
/// methods firmware uses to quiesce the EC / arm SMI. Both optional;
/// returns how many actually executed (diagnostic only).
u32 AcpiRunSleepPrep(u8 sleep_type);

/// Write `(SLP_TYP << 10) | SLP_EN` to PM1a (and PM1b when present),
/// committing the sleep transition. Caller must have run the sleep
/// prep methods and, for S3, published a waking vector first. On a
/// real S3 entry this does not return until the machine wakes.
void AcpiSleepWriteControl(u8 slp_typa, u8 slp_typb);

/// HPET event-timer-block physical address from the ACPI HPET
/// table. Returns 0 if no HPET table was present (in which case
/// drivers should fall back to PIT or LAPIC timers only).
u64 HpetAddress();

/// Number of timers implemented in the HPET (1..32). Returns 0
/// if no HPET is present.
u8 HpetTimerCount();

/// HPET main-counter width — 64 if the COUNT_SIZE_CAP bit is set
/// in the HPET capabilities register (from the ACPI table's
/// event-timer-block-id), 32 otherwise. Returns 0 if no HPET.
u8 HpetCounterWidth();

/// Maximum number of ACPI MCFG segment-allocation entries cached at boot.
inline constexpr u32 kMaxMcfgEntries = 16u;
inline constexpr u32 kMcfgHeaderBytes = 44u; // 36-byte SDT header + 8-byte reserved
inline constexpr u32 kMcfgEntryBytes = 16u;

/// Decoded ACPI MCFG Configuration Space Base Address Allocation entry
/// (PCI Firmware Specification §4.1.2).
struct McfgRecord
{
    u64 base_address;
    u16 segment_group;
    u8 start_bus;
    u8 end_bus;
};

/// Pure, bounds-checked ACPI MCFG entry parser shared by `acpi.cpp` and host
/// unit tests. Extracts all valid 16-byte allocation entries from raw MCFG
/// table bytes (skipping entries with `base_address == 0` or `end_bus < start_bus`)
/// into `out_entries[0..out_cap)`. Returns the number of entries written.
inline constexpr u32 AcpiParseMcfgEntries(const u8* table_bytes, u32 table_len, McfgRecord* out_entries, u32 out_cap)
{
    if (table_bytes == nullptr || out_entries == nullptr || out_cap == 0u ||
        table_len < (kMcfgHeaderBytes + kMcfgEntryBytes))
    {
        return 0u;
    }
    const u32 entry_count = (table_len - kMcfgHeaderBytes) / kMcfgEntryBytes;
    u32 written = 0u;
    for (u32 i = 0u; i < entry_count && written < out_cap; ++i)
    {
        const u8* e = table_bytes + kMcfgHeaderBytes + i * kMcfgEntryBytes;
        const u64 base = static_cast<u64>(e[0]) | (static_cast<u64>(e[1]) << 8u) | (static_cast<u64>(e[2]) << 16u) |
                         (static_cast<u64>(e[3]) << 24u) | (static_cast<u64>(e[4]) << 32u) |
                         (static_cast<u64>(e[5]) << 40u) | (static_cast<u64>(e[6]) << 48u) |
                         (static_cast<u64>(e[7]) << 56u);
        const u16 seg = static_cast<u16>(static_cast<u16>(e[8]) | (static_cast<u16>(e[9]) << 8u));
        const u8 start_bus = e[10];
        const u8 end_bus = e[11];
        constexpr u64 kBytesPerBus = 1ULL << 20u;
        constexpr u64 kMaxPhysAddr = 1ULL << 52u;
        if (base == 0ULL || (base & (kBytesPerBus - 1ULL)) != 0ULL || end_bus < start_bus)
        {
            continue;
        }
        const u64 start_off = static_cast<u64>(start_bus) << 20u;
        const u64 span_bytes = (static_cast<u64>(end_bus - start_bus) + 1ULL) << 20u;
        if (base >= kMaxPhysAddr || start_off > (kMaxPhysAddr - base))
        {
            continue;
        }
        const u64 phys_base = base + start_off;
        if (phys_base < kBytesPerBus || span_bytes > (kMaxPhysAddr - phys_base))
        {
            continue;
        }
        out_entries[written++] = McfgRecord{
            .base_address = base,
            .segment_group = seg,
            .start_bus = start_bus,
            .end_bus = end_bus,
        };
    }
    return written;
}

/// Bounds-check an RSDP byte span extracted from a Multiboot2 ACPI tag before
/// handing `(rsdp_bytes, *out_len)` to Rust `duetos_acpi_parse_rsdp`.
/// Guarantees that `rsdp->length` is never read past `payload_len` and that
/// the returned length never exceeds `payload_len`.
inline constexpr bool AcpiRsdpLengthForRust(const u8* rsdp_bytes, usize payload_len, usize* out_len)
{
    if (out_len != nullptr)
    {
        *out_len = 0u;
    }
    if (rsdp_bytes == nullptr || out_len == nullptr || payload_len < 20u)
    {
        return false;
    }
    const u8 revision = rsdp_bytes[15];
    if (revision < 2u)
    {
        *out_len = 20u;
        return true;
    }
    if (payload_len < 36u)
    {
        return false;
    }
    const u32 declared_len = static_cast<u32>(rsdp_bytes[20]) | (static_cast<u32>(rsdp_bytes[21]) << 8u) |
                             (static_cast<u32>(rsdp_bytes[22]) << 16u) | (static_cast<u32>(rsdp_bytes[23]) << 24u);
    if (declared_len < 36u || static_cast<usize>(declared_len) > payload_len)
    {
        return false;
    }
    *out_len = static_cast<usize>(declared_len);
    return true;
}

/// Number of valid MCFG allocation entries parsed across all PCI segment groups.
u32 McfgEntryCount();

/// Return the `idx`-th MCFG allocation entry, or a zeroed `McfgRecord{}` if
/// `idx >= McfgEntryCount()`.
McfgRecord McfgEntry(u32 idx);

/// MCFG (PCIe Memory-Mapped Configuration Space) base address for
/// segment group 0. Returns 0 if no MCFG table or segment-0 entry was
/// present — callers fall back to legacy port-IO config access in that case.
///
/// The address is bus 0's config space even when `McfgStartBus()` is
/// higher (PCI Firmware spec MCFG): the populated region runs from
/// `McfgAddress() + McfgStartBus() * 0x100000` to
/// `McfgAddress() + (McfgEndBus() + 1) * 0x100000`;
/// each bus covers 1 MiB, each device 32 KiB, each function 4 KiB.
u64 McfgAddress();

/// First PCI bus covered by the segment-0 MCFG region. Usually 0.
u8 McfgStartBus();

/// Last PCI bus covered by the segment-0 MCFG region (inclusive).
u8 McfgEndBus();

/// Embedded Controller Boot Resources Table (ECDT, ACPI 6.5 §5.2.15).
struct AcpiEcdtInfo
{
    u64 control_address;
    u64 data_address;
    u32 uid;
    u8 control_space_id;
    u8 data_space_id;
    u8 gpe_bit;
    char ec_id[64];
};

/// Returns true and fills `*out` if firmware supplied a valid ECDT table.
bool AcpiEcdtGet(AcpiEcdtInfo* out);

// -------------------------------------------------------------------
// DSDT + SSDT discovery. These are the ACPI tables that contain
// AML bytecode (power-management methods, battery / thermal-zone
// objects, embedded-controller regions, …). Today we only cache
// the physical base + length; a future slice walks the bytecode to
// find specific named objects (BAT0, AC, TZ0 …) or interprets the
// methods via a minimal AML executor.
// -------------------------------------------------------------------

u64 DsdtAddress();
u32 DsdtLength();

/// Number of SSDT tables found (capped at 16 — beyond that, a Warn
/// log at boot records the truncation).
u64 SsdtCount();

/// Physical base of the i-th SSDT. Returns 0 for out-of-range.
u64 SsdtAddress(u64 index);

/// Length (bytes) of the i-th SSDT's full table, header + AML.
/// Returns 0 for out-of-range.
u32 SsdtLength(u64 index);

/// Scan the DSDT + every SSDT's AML bytecode for a 4-byte ASCII
/// name. ACPI identifiers are 4 uppercase ASCII/digit chars stored
/// verbatim in the bytecode, so naive substring search finds them
/// with very low false-positive risk for device-class names like
/// "BAT0" / "BAT1" / "ADP1" / "_TZ_" / "TZ0_".
///
/// `name4` must be exactly 4 bytes (no NUL terminator needed).
/// Returns true iff the pattern appears in any cached AML blob.
///
/// Used by the power driver to decide "SMBIOS says laptop-like
/// AND the DSDT declares BAT0 → battery really is present".
/// Not a substitute for a real AML interpreter — you can't read
/// the battery's current state this way, just its declaration.
bool AmlContainsName(const char* name4);

/// What a search of the XSDT and RSDT for one signature found.
enum class AcpiTableLookup : u8
{
    Absent,     ///< every root entry was read and none has the signature
    Found,      ///< a usable table; address and length were returned
    Unusable,   ///< listed, but its length is bad or it cannot be mapped (WARN logged)
    Unreadable, ///< not seen, but a root entry could not be read: it may be the table
};

/// Locate an arbitrary ACPI table by its 4-byte signature and
/// return its physical base address + length. `sig4` is the 4-byte
/// signature (no NUL needed, e.g. "DMAR", "IVRS"). On Found,
/// `*out_phys` is the physical base and `*out_len` the table's
/// `length` field (the whole table including the 36-byte SDT
/// header). Absent as well if AcpiInit didn't run.
///
/// A caller that protects the machine with the table (DMAR for Intel
/// VT-d, IVRS for AMD-Vi), or learns from it what the firmware owns
/// (HEST for PCIe AER), must use this form and must not take Unusable
/// or Unreadable for "the firmware has no such table".
AcpiTableLookup AcpiLookupTable(const char* sig4, u64* out_phys, u32* out_len);

/// AcpiLookupTable for callers to which a table they cannot use is the
/// same as none: true only for Found.
bool AcpiFindTablePhys(const char* sig4, u64* out_phys, u32* out_len);

/// Boot-time self-test for the parser-underflow guards added when a
/// hostile / malformed firmware ships an ACPI table whose
/// `header.length` is smaller than its struct size. Invoked from
/// `kernel_main` after AcpiInit so the test runs on an already-online
/// table cache; saves and restores the live state so re-running it is
/// idempotent. Panics on guard regression.
void AcpiUnderflowSelfTest();

/// Boot-time self-test for the S5 sleep-prep path. Exercises the
/// exact mechanism `AcpiShutdown` uses — resolve a root method by
/// absolute path, pass the sleep-type as Arg0, evaluate an
/// `If(LEqual(Arg0,5))`-gated body — on synthetic bytecode (so it
/// never powers the test VM off), and reports whether the live
/// firmware declares `\_PTS` / `\_GTS`. Emits one
/// `[acpi/s5] selftest PASS` line. Panics on a wrong result.
void AcpiSleepPrepSelfTest();

/// Boot-time self-test for the MADT Local x2APIC (type 9) parser.
/// Builds a synthetic MADT containing one valid x2APIC entry (wide
/// ID 0x12345678), one with the 0xFFFFFFFF sentinel (must be
/// dropped), and one Local x2APIC NMI entry (type 10; must parse
/// without panicking). Saves and restores the live g_lapics table
/// around the call so re-running it is idempotent. Emits
/// `[acpi/madt-x2apic-selftest] PASS` on success; panics on a
/// wrong field round-trip.
void AcpiMadtX2ApicSelfTest();

} // namespace duetos::acpi
