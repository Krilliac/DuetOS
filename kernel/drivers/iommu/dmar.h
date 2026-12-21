#pragma once

#if defined(DUETOS_HOST_TEST)
#include "drivers/iommu/dmar_rust/include/dmar_rust.h"
#else
#include "dmar_rust.h"
#endif
#include "drivers/iommu/iommu.h"
#include "util/types.h"

/*
 * DuetOS — Intel VT-d DMAR discovery + parse + RMRR unity range helpers.
 *
 * Walks the ACPI DMAR table at boot, surfaces:
 *   - whether VT-d is reported by firmware at all,
 *   - the Host Address Width (HAW) — the physical-address width the
 *     IOMMU must address-translate,
 *   - the DMA Remapping Hardware Unit Definitions (DRHDs) — each
 *     one of these is a distinct IOMMU MMIO base + segment,
 *   - the Reserved Memory Region Reporting (RMRR) entries that any
 *     IOMMU page tables MUST identity-map (legacy USB ECRC, VGA
 *     framebuffer hand-off, xHCI BIOS handoff buffers, etc.),
 *     including apertures above 512 GiB on 48-bit-AGAW hardware.
 *
 * Context: kernel. DmarInit() runs once after AcpiInit() — the
 * DMAR table address is fetched via acpi::AcpiLookupTable.
 */

namespace duetos::drivers::iommu
{

/// Validated, 4 KiB-aligned RMRR identity-mapping span `[phys_start, phys_end)`.
struct DmarRmrrRange
{
    u64 phys_start = 0; // 4 KiB-aligned inclusive start
    u64 phys_end = 0;   // 4 KiB-aligned exclusive end
    u16 segment = 0;
    bool above_512gib = false;
    bool valid = false;
};

/// Build a 4 KiB-aligned, overflow-checked unity-mapping range from raw DMAR
/// RMRR fields. Per Intel VT-d Spec §8.4, `limit_address` is inclusive, so
/// `phys_end = (limit_address | 0xFFF) + 1`.
/// Rejects inverted bounds (`limit_address < base_address`), 64-bit wraparound,
/// or addresses exceeding `1ULL << max_phys_bits` (clamped to architectural 52b).
[[nodiscard]] inline constexpr DmarRmrrRange BuildRmrrUnityRange(u16 segment, u64 base_address, u64 limit_address,
                                                                 u8 max_phys_bits = 52u) noexcept
{
    DmarRmrrRange r{};
    if (limit_address < base_address)
        return r;

    const u64 aligned_start = base_address & ~(kUnityPageBytes - 1ULL);
    const u64 limit_inclusive_page_end = limit_address | (kUnityPageBytes - 1ULL);
    if (limit_inclusive_page_end == ~0ULL)
        return r;
    const u64 aligned_end = limit_inclusive_page_end + 1ULL;

    const u8 bits = (max_phys_bits == 0u || max_phys_bits > 52u) ? static_cast<u8>(52u) : max_phys_bits;
    if (bits < 30u)
        return r;
    const u64 max_phys = 1ULL << bits;
    if (aligned_start >= max_phys || aligned_end > max_phys || aligned_end <= aligned_start)
        return r;

    r.phys_start = aligned_start;
    r.phys_end = aligned_end;
    r.segment = segment;
    r.above_512gib = (aligned_end > kIdentityWindow512GiB);
    r.valid = true;
    return r;
}

/// Convenience overload converting a parsed `DuetosDmarRmrr` record.
[[nodiscard]] inline constexpr DmarRmrrRange BuildRmrrUnityRange(const dmar::DuetosDmarRmrr& rmrr,
                                                                 u8 max_phys_bits = 52u) noexcept
{
    return BuildRmrrUnityRange(rmrr.segment, rmrr.base_address, rmrr.limit_address, max_phys_bits);
}

/// Locate the ACPI DMAR table, parse it through the Rust walker,
/// and cache the result. Idempotent. Logs `[dmar] present=...` at
/// the end so the boot log records whether VT-d is reported.
void DmarInit();

/// True when a DMAR table exists in ACPI but its length is bad, it could not be
/// mapped or it was refused by the parser (malformed, truncated, overflowed).
/// The kernel then runs with no usable DMAR; DUETOS_IOMMU_REQUIRE builds must
/// fail closed.
bool DmarTableRejected();

/// True when no DMAR was seen but an XSDT / RSDT entry could not be read, so
/// one may exist. See IommuTableMaybeHidden.
bool DmarTableUnreadable();

/// True when firmware reported a DMAR AND the parse succeeded.
/// False on machines without VT-d (QEMU-default, VirtualBox), and
/// on machines with a malformed table.
bool DmarPresent();

/// Host Address Width from the DMAR header (0 if !DmarPresent).
/// `HAW + 1` is the number of physical-address bits the IOMMU
/// supports.
u8 DmarHostAddressWidth();

/// Effective physical-address width in bits (`HAW + 1`, clamped to 52), or 0
/// if `!DmarPresent()`.
u8 DmarMaxPhysBits();

/// DMAR header flags bitmask (0 if !DmarPresent). Bits per
/// kDmarHeaderFlag*.
u8 DmarHeaderFlags();

/// Number of DRHD entries cached (0 if !DmarPresent).
u32 DmarDrhdCount();

/// Get the i-th DRHD. Returns nullptr for out-of-range.
const dmar::DuetosDmarDrhd* DmarDrhd(u32 index);

/// Number of RMRR entries cached.
u32 DmarRmrrCount();

/// Get the i-th RMRR. Returns nullptr for out-of-range.
const dmar::DuetosDmarRmrr* DmarRmrr(u32 index);

/// Export all valid cached RMRR entries as `UnityRange` records into
/// `out[0..out_capacity)`. An RMRR whose device scopes are all PCI endpoints
/// that resolve to a requester id becomes one record per scoped device
/// (devid_start == devid_end == bdf), so an isolated domain only receives the
/// RMRRs firmware listed for that device. An RMRR with no scope, an
/// incomplete scope list, a sub-hierarchy / non-PCI scope or a path that does
/// not resolve stays segment-wide (every device in the segment), which keeps
/// the device that needs it working. Returns the number of records written.
u32 DmarCollectUnityRegions(UnityRange* out, u32 out_capacity);

/// Reads the secondary bus number of the PCI-to-PCI bridge at
/// `segment:bus:dev.func` (config offset 0x19). False when no bridge answers.
using DmarBridgeSecondaryBusFn = bool (*)(u16 segment, u8 bus, u8 dev, u8 func, u8* secondary_out);

/// Resolve a device scope's path to the requester id of its last hop: the
/// first hop is on `start_bus`, and each further hop is on the secondary bus
/// of the bridge named by the previous one. False when a bridge on the path
/// does not answer or the scope has no path. Segment 0 only (no segment
/// argument reaches pci:: config reads).
// GAP: only PCI segment 0 resolves; scopes on other segments fail closed
// (their RMRRs stay segment-wide) — revisit with multi-segment ECAM support.
bool DmarResolveScopeBdf(const dmar::DuetosDmarScope& scope, u16 segment, u16* bdf_out);

/// Source-id of the IOAPIC with APIC id `ioapic_id` from the DRHD device
/// scopes (type IOAPIC, enumeration id = APIC id). False when no DRHD lists
/// it: VT-d interrupt remapping then refuses to remap that IOAPIC's pins.
bool DmarIoapicSourceId(u8 ioapic_id, u16* sid_out);

/// Override the bridge reader (host tests; nullptr restores the default,
/// which reads PCI config space in the kernel and fails in host builds).
void DmarSetBridgeSecondaryBusFn(DmarBridgeSecondaryBusFn fn);

/// Boot-time self-test. Synthesises a small DMAR (one DRHD + one
/// RMRR), passes it through `duetos_dmar_parse`, and asserts that
/// every field round-trips correctly. Also exercises the malformed-
/// table rejection paths. Saves/restores live cached state so it's
/// safe to call after DmarInit on real firmware. Emits
/// `[dmar-selftest] PASS` on success; panics on a wrong result.
void DmarSelfTest();

#if defined(DUETOS_HOST_TEST)
void DmarResetForHostTest();
bool DmarAddRmrrForHostTest(u16 segment, u64 base_address, u64 limit_address, u8 haw = 47u);
bool DmarAddDrhdForHostTest(u8 flags, u16 segment, u64 register_base);
/// Append one scope to RMRR (`rmrr` = true) or DRHD `index`; `path` holds
/// `path_len` (device, function) pairs.
bool DmarAddScopeForHostTest(bool rmrr, u32 index, u8 scope_type, u8 enumeration_id, u8 start_bus, const u8* path,
                             u8 path_len);
void DmarSetScopeIncompleteForHostTest(bool rmrr, u32 index);
#endif

} // namespace duetos::drivers::iommu
