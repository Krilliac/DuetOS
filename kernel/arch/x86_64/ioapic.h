#pragma once

#include "util/types.h"

/*
 * I/O APIC — v0.
 *
 * The IOAPIC is what routes external (chipset / device) interrupts to
 * LAPIC vectors on modern x86. The 8259 PIC is disabled earlier in
 * boot; without the IOAPIC online, the only interrupt source we have
 * is the in-package LAPIC timer. Every peripheral IRQ — keyboard,
 * AHCI, NVMe, NIC, USB, whatever — goes through here.
 *
 * This module:
 *   - consumes the ACPI MADT cache (IOAPIC records + ISA overrides)
 *   - maps each IOAPIC's 4 KiB MMIO window via MapMmio
 *   - reads the VERSION register to determine the redirection-entry
 *     count (commonly 24 on q35)
 *   - masks every redirection entry at init (no stray IRQs while
 *     drivers set up)
 *   - exposes Route / Mask / Unmask for downstream drivers
 *
 * Scope limits that will be fixed in later commits:
 *   - Fixed routing: every IRQ goes to the BSP (APIC ID read from
 *     the LAPIC ID register). SMP bring-up will add affinity + MSI.
 *   - Physical destination mode + fixed delivery only. Lowest-priority
 *     / logical destination come when we actually need them.
 *   - No MSI/MSI-X support (that's per-device, configured via PCIe).
 *     The IOAPIC path is for legacy / chipset interrupts.
 *
 * Context: kernel. Init runs once after LapicInit (needs LAPIC ID)
 * and AcpiInit (needs IOAPIC records + ISA overrides).
 */

namespace duetos::arch
{

/// Bring up every IOAPIC the MADT described. Maps MMIO, logs version +
/// entry count, masks every pin. Panics if the MADT advertised zero
/// IOAPICs — every modern x86_64 machine has at least one.
void IoApicInit();

/// Re-mask every IOAPIC pin after an S3 resume WITHOUT re-mapping MMIO.
/// The MMIO pointers from IoApicInit survive in RAM. The registers
/// themselves are reset by the platform power transition, so this
/// re-masks every pin the same way IoApicInit does on first boot.
/// Downstream IoApicRoute calls from device resume callbacks will
/// unmask pins as needed.
void IoApicResume();

/// Route a Global System Interrupt to `vector` delivered to `lapic_id`.
/// Polarity + trigger mode come from the MADT ISA override for the
/// corresponding ISA IRQ when `isa_irq < 16`; pass `isa_irq = 0xFF` to
/// use bus-default (edge, active high) for non-ISA sources (PCI INTx
/// with _PRT resolved elsewhere, or direct GSI routing).
///
/// After routing, the pin is UNMASKED automatically — the caller
/// having configured it means they want IRQs to start flowing.
///
/// Panics if `gsi` is outside every IOAPIC's [gsi_base, gsi_base +
/// redir_count) window.
void IoApicRoute(u32 gsi, u8 vector, u8 lapic_id, u8 isa_irq);

/// Narrow a mode-normalised APIC ID (`arch::LapicCurrentId()`, never an
/// open-coded `LapicRead(kLapicRegId) >> 24`, which is 0 for every CPU
/// under x2APIC) to the 8-bit physical destination an IOAPIC redirection
/// entry (bits 63:56) or an xAPIC-format MSI address (bits 19:12) carries.
/// Returns false for an x2APIC ID above 0xFF: that CPU is not addressable
/// in either format, and truncating would deliver to a different CPU.
// GAP: IDs above 0xFF need interrupt-remapping (remappable-format) routes —
// revisit when IoApicRoute / MSI programming take a 32-bit destination.
constexpr bool ApicIdToDestination8(u32 apic_id, u8* out_dest)
{
    if (apic_id > 0xFFu || out_dest == nullptr)
    {
        return false;
    }
    *out_dest = static_cast<u8>(apic_id);
    return true;
}

/// Set / clear the mask bit on the redirection entry for `gsi`. Leaves
/// vector + delivery fields untouched. No-op (silent) for unknown GSIs
/// to make driver teardown tolerant of partially-configured state.
void IoApicMask(u32 gsi);
void IoApicUnmask(u32 gsi);

/// Interrupt-remapping translator for redirection entries, installed by the
/// IOMMU layer when interrupt remapping covers IOAPICs. `compat_rte` is the
/// compatibility-format entry IoApicRoute would program (or an
/// already-programmed entry during IoApicSetRteRemapHook conversion); the
/// hook programs and invalidates the matching remap-table entry and stores
/// the entry to write instead in `*out_rte` (same mask bit). Returning false
/// refuses: the pin is left masked. Called with the pin already masked.
using IoApicRteRemapHook = bool (*)(u8 ioapic_id, u32 pin, u64 compat_rte, u64* out_rte);

/// Redirection-entry bits the IOAPIC layer owns across a remap translation:
/// mask (16), trigger mode (15) and pin polarity (13). Their meaning is the
/// same in compatibility and remappable format (AMD-Vi keeps the
/// compatibility layout; VT-d remappable format, spec 5.1.5.1, keeps bits
/// 16/15/13), and the IOAPIC itself -- not the remap table -- applies them.
inline constexpr u64 kIoApicRteLayerOwnedBits = (1ULL << 16) | (1ULL << 15) | (1ULL << 13);

/// The entry actually written for a hook translation: the hook's entry with
/// mask / trigger / polarity forced back to the compatibility entry's. A
/// hook can therefore never unmask a pin the caller left masked, nor turn a
/// level-triggered active-low pin (ACPI SCI, PCI INTx) into an edge /
/// active-high one.
constexpr u64 IoApicMergeRemappedRte(u64 compat_rte, u64 hook_rte)
{
    return (hook_rte & ~kIoApicRteLayerOwnedBits) | (compat_rte & kIoApicRteLayerOwnedBits);
}

/// Install `hook` (nullptr uninstalls; entries already converted keep their
/// format). Every already-routed pin (vector >= 0x10) on every mapped IOAPIC
/// is converted with mask -> hook -> write (original mask state restored).
/// If the hook refuses any pin, every converted pin gets its original entry
/// back, the hook is NOT installed, and false is returned. Boot-time contract
/// like the rest of this module: callers serialise IoApic* calls.
bool IoApicSetRteRemapHook(IoApicRteRemapHook hook);

} // namespace duetos::arch
