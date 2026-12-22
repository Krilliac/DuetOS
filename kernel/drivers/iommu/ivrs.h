#pragma once

#if defined(DUETOS_HOST_TEST)
#include "drivers/iommu/ivrs_rust/include/ivrs_rust.h"
#else
#include "ivrs_rust.h"
#endif
#include "util/types.h"

/*
 * DuetOS — AMD-Vi IVRS discovery + parse + IVHD SpecialDevice (IOAPIC/HPET) decode.
 *
 * Mirror of kernel/drivers/iommu/dmar.h (Intel VT-d) for AMD.
 * Walks the ACPI IVRS table at boot and surfaces:
 *   - whether IVRS is reported by firmware,
 *   - IVHD entries: each one is an AMD-Vi IOMMU with a base MMIO
 *     address, PCI segment, and (for extended IVHD types 0x11/0x40)
 *     a cached EFR (Extended Feature Register) image,
 *   - IVMD entries: must-identity-map memory regions, analogous to
 *     VT-d's RMRR,
 *   - IVHD SpecialDevice (entry type 0x48) mappings linking MADT IOAPIC IDs
 *     and ACPI HPET numbers to their IOMMU Source DeviceIDs for Interrupt
 *     Remapping readiness.
 *
 * Context: kernel. IvrsInit runs once after AcpiInit(); the IVRS
 * table address is fetched via acpi::AcpiLookupTable.
 */

namespace duetos::drivers::iommu
{

inline constexpr u8 kIvhdDevEntrySpecialDevice = 0x48u;
inline constexpr u8 kIvhdDevEntryAcpiHid = 0xF0u;
inline constexpr u32 kIvrsMaxSpecialDevices = 32u;

/// AMD IOMMU Spec §5.2.2.1 Table 95 — IVHD SpecialDevice (type 0x48) Variety byte.
enum class IvrsSpecialDeviceVariety : u8
{
    Unknown = 0x00u,
    IoApic = 0x01u,
    Hpet = 0x02u,
};

/// Decoded IVHD SpecialDevice entry mapping a firmware IOAPIC/HPET handle to
/// its PCI/IOMMU Source DeviceID.
struct IvrsSpecialDevice
{
    u16 pci_segment = 0;
    u16 iommu_device_id = 0;
    u16 source_device_id = 0;
    u8 handle = 0;
    u8 dte_setting = 0;
    IvrsSpecialDeviceVariety variety = IvrsSpecialDeviceVariety::Unknown;
};

/// Pure, bounds-checked walker that extracts all IVHD SpecialDevice (type 0x48)
/// entries (IOAPIC / HPET) from a raw ACPI IVRS table buffer.
/// Safe on malformed/truncated tables; returns the number of entries written to
/// `out[0..max_out)`.
u32 IvrsParseSpecialDevices(const u8* buf, usize len, IvrsSpecialDevice* out, u32 max_out);

/// Pure matcher searching a decoded `IvrsSpecialDevice` array for `(variety, handle)`.
/// Writes the matched `source_device_id` (and optionally `pci_segment`) and returns true.
bool IvrsMatchSpecialDevice(const IvrsSpecialDevice* devices, u32 count, IvrsSpecialDeviceVariety variety, u8 handle,
                            u16* out_source_devid, u16* out_segment = nullptr);

/// Locate the ACPI IVRS table, parse it through the Rust walker + C++
/// SpecialDevice walker, and cache the result. Idempotent. Logs
/// `[ivrs] present=...` so the boot log records whether AMD-Vi
/// is reported.
void IvrsInit();

/// True when an IVRS table exists in ACPI but its length is bad, it could not be
/// mapped or it was refused by the parser (malformed, truncated, overflowed).
/// DUETOS_IOMMU_REQUIRE builds must fail closed on it.
bool IvrsTableRejected();

/// True when no IVRS was seen but an XSDT / RSDT entry could not be read, so
/// one may exist. See IommuTableMaybeHidden.
bool IvrsTableUnreadable();

/// True when firmware reported an IVRS AND the parse succeeded.
/// False on Intel-only / QEMU-default / VirtualBox; false on AMD
/// boxes with a malformed IVRS.
bool IvrsPresent();

/// 4-byte IVinfo field from the IVRS header. Bits decoded by AMD
/// IOMMU spec §5.2 — PASmax, PA size, VA size, EFR support.
/// Returns 0 if !IvrsPresent.
u32 IvrsInfo();

u32 IvrsIvhdCount();
const ivrs::DuetosIvrsIvhd* IvrsIvhd(u32 index);

u32 IvrsIvmdCount();
const ivrs::DuetosIvrsIvmd* IvrsIvmd(u32 index);

/// Number of IVHD SpecialDevice (IOAPIC/HPET) records decoded from IVRS.
u32 IvrsSpecialDeviceCount();

/// Retrieve the i-th decoded SpecialDevice record, or nullptr if out of range.
const IvrsSpecialDevice* IvrsSpecialDeviceAt(u32 index);

/// Look up the IOMMU Source DeviceID for an IOAPIC ID from the cached IVRS.
bool IvrsFindIoApicDeviceId(u8 ioapic_id, u16* out_source_devid, u16* out_segment = nullptr);

/// Look up the IOMMU Source DeviceID for an HPET number from the cached IVRS.
bool IvrsFindHpetDeviceId(u8 hpet_id, u16* out_source_devid, u16* out_segment = nullptr);

/// Boot-time self-test. Synthesises an IVRS (one fixed IVHD +
/// one extended IVHD + one IVMD + IOAPIC/HPET SpecialDevices), passes it
/// through the Rust parser and SpecialDevice decoder, asserts every field
/// round-trips. Saves/restores live cached state. Emits `[ivrs-selftest] PASS`.
void IvrsSelfTest();

#if defined(DUETOS_HOST_TEST)
void IvrsResetForHostTest();
#endif

} // namespace duetos::drivers::iommu
