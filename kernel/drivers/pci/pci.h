#pragma once

#include "arch/x86_64/traps.h"
#include "drivers/pci/pci_dma_alias.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — PCI / PCIe enumeration and configuration access.
 *
 * Walks the PCI config space via the classic 0xCF8 / 0xCFC port pair:
 *   - 0xCF8 CONFIG_ADDRESS — write (enable|bus|dev|fn|offset) here
 *   - 0xCFC CONFIG_DATA    — then read/write the 32-bit register
 *
 * MMCONFIG (ECAM) from the ACPI MCFG table is preferred when available;
 * the classic 0xCF8 / 0xCFC port pair remains the fallback. Both paths
 * share one config-space lock. ECAM does not need that lock for a single
 * naturally aligned dword, but multi-register transactions such as BAR
 * sizing do: no peer may observe or overwrite a temporary probe value.
 *
 * Enumeration walks bus 0, descends PCI-to-PCI bridges (secondary bus
 * numbers as firmware assigned them), then sweeps every mapped segment-0
 * ECAM bus as a safety net for multi-root layouts.
 *
 * Scope limits:
 *   - Segment group 0 only. MCFG entries for other segments are neither
 *     mapped nor walked (see `detail::PlanEcamWindow`).
 *   - BAR resource allocation is deferred. Drivers can inspect and size
 *     firmware-assigned type-0 BARs, but this layer does not relocate them.
 *   - No interrupt line / INTx routing (needs ACPI _PRT or MSI).
 *
 * Context: kernel, task context. `PciEnumerate` runs at boot; a Device
 * Manager Rescan runs `PciTryRescan` and a "pci" fault-domain restart runs
 * `PciRescan`. Every device-table writer (the table, the enumeration BAR
 * cache, the ECAM mapping pass) holds the PCI cycle mutex, so two cycles
 * never interleave; writers are not recursive. Readers take no lock:
 * `PciDeviceSnapshot` copies a record through a seqcount (pci_cycle.h),
 * and `PciDevice` returns an absent record for an index a rescan dropped.
 * GAP: drivers that hold a `PciDevice()` reference across a rescan still
 * see it rewritten in place (the table is static, never freed); new readers
 * use `PciDeviceSnapshot` -- revisit when hot-plug removes a device under a
 * bound driver.
 */

namespace duetos::drivers::pci
{

constexpr u64 kMaxDevices = 128;
constexpr u32 kMaxEcamWindows = 16;
constexpr u64 kMaxEcamBytesPerEntry = 64ULL * 1024ULL * 1024ULL; // 64 MiB = 64 buses
constexpr u64 kMaxEcamTotalBytes = 64ULL * 1024ULL * 1024ULL;    // bounded MMIO arena budget

struct DeviceAddress
{
    u8 bus;
    u8 device;   // 0..31
    u8 function; // 0..7
    u8 _pad;
};

struct Device
{
    DeviceAddress addr;
    u16 vendor_id; // 0xFFFF means no device
    u16 device_id;
    u16 subsystem_vendor_id;
    u16 subsystem_device_id;
    u8 class_code;            // high-level group (e.g. 0x01 mass storage)
    u8 subclass;              // subgroup (e.g. 0x06 SATA)
    u8 programming_interface; // canonical PCI name (e.g. 0x01 AHCI)
    u8 revision_id;           // canonical PCI Revision ID name
    u8 prog_if;               // immutable compatibility mirror
    u8 revision;              // immutable compatibility mirror
    u8 header_type;           // 0x00 endpoint, 0x01 PCI-to-PCI bridge, 0x02 CardBus
    bool subsystem_known;
};

/// Walk bus 0, descend PCI-to-PCI bridges, and sweep every mapped
/// segment-0 ECAM bus; cache and log each present device. The first call
/// per boot also maps the MCFG ECAM apertures; later calls reuse them.
/// Idempotent: a second call without an intervening `PciTeardown`
/// returns immediately so the cached device list survives. Used as the
/// driver fault-domain init hook for the "pci" domain.
void PciEnumerate();

/// Drop the cached device list so a subsequent `PciEnumerate` runs the
/// bus walk again. The ECAM windows are kept (firmware-fixed apertures;
/// the bump MMIO arena cannot reclaim them), so Teardown/Enumerate cycles
/// cost no MMIO arena. Idempotent.
void PciTeardown();

/// Teardown + Enumerate under one cycle ownership: no other writer can
/// interleave, and a `PciDeviceSnapshot` reader never sees the empty table
/// between the halves. The "pci" fault-domain init hook. Task context; may
/// sleep while a peer cycle finishes (panics if contended with IRQs off).
void PciRescan();

/// Like `PciRescan` but never sleeps: returns false without touching the
/// table when another cycle (e.g. a "pci" fault-domain restart) owns it.
/// For UI / input-dispatch callers that must not block.
bool PciTryRescan();

/// Boot self-test, run right after the boot `PciEnumerate` and before any
/// driver binds: two Teardown/Enumerate cycles must reuse the ECAM windows,
/// grow the MMIO arena by nothing, and find the same devices. Emits
/// `[pci-rescan-selftest] PASS|FAIL` and fires `kBootSelftestFail` on failure.
void PciRescanSelfTest();

/// Boot self-test, run after the MSI-X drivers bind (virtio, net, xHCI,
/// NVMe): every function a driver MSI-X-enabled must have its table window
/// recorded (mm::MapMmioShared), so re-mapping it costs no MMIO arena. Maps
/// nothing for unclaimed functions. Emits `[pci-msix-map-selftest]
/// PASS|FAIL`; fires kBootSelftestFail on failure.
void PciMsixMapSelfTest();

/// Number of devices discovered by the most recent `PciEnumerate`.
u64 PciDeviceCount();

/// Accessor for a cached device record. Panics on an index >= kMaxDevices;
/// an index at or past the live count (a reader that raced a rescan) yields
/// an absent record (vendor_id 0xFFFF, class 0) that matches no driver.
const Device& PciDevice(u64 index);

/// Copy record `index` as of one stable table. Returns false when the index
/// is past the live count, `out` is null, or a rescan stayed in flight for
/// the whole bounded retry (the caller treats that as "not found" and must
/// fail closed). Lock-free; any context.
bool PciDeviceSnapshot(u64 index, Device* out);

/// Moves with every PCI cycle (enumerate, teardown, rescan) and is odd while
/// one is rewriting the table. A changed value means config space has been
/// walked again since the last look. Lock-free; any context.
u64 PciTableGeneration();

// -----------------------------------------------------------------
// Raw config-space access. Useful for drivers that need to read
// vendor-specific registers past the standard header fields.
// -----------------------------------------------------------------

u32 PciConfigRead32(DeviceAddress addr, u8 offset);
u16 PciConfigRead16(DeviceAddress addr, u8 offset);
u8 PciConfigRead8(DeviceAddress addr, u8 offset);
void PciConfigWrite32(DeviceAddress addr, u8 offset, u32 value);

/// Config access of exactly `width` (1, 2 or 4) bytes on the bus; `offset` must
/// be aligned to it. For devices that decode sub-dword registers only at their
/// own width (i6300ESB). Same lock and ME/PSP write fence as the 32-bit pair.
u32 PciConfigReadSized(DeviceAddress addr, u8 offset, u8 width);
void PciConfigWriteSized(DeviceAddress addr, u8 offset, u8 width, u32 value);

/// Extended 12-bit PCIe ECAM configuration reads (`offset` in `0x000..0xFFC`).
/// Offsets `< 0x100` work over both ECAM and legacy 0xCF8/0xCFC; offsets
/// `>= 0x100` require an active ECAM mapping and return all-ones otherwise.
u32 PciConfigReadExt32(DeviceAddress addr, u16 offset);
u16 PciConfigReadExt16(DeviceAddress addr, u16 offset);
u8 PciConfigReadExt8(DeviceAddress addr, u16 offset);

/// Extended configuration write (`offset` in `0x000..0xFFC`, dword aligned).
/// Offsets `>= 0x100` are dropped without an active ECAM mapping. Refused
/// for a fenced ME/PSP function, like `PciConfigWrite32`.
void PciConfigWriteExt32(DeviceAddress addr, u16 offset, u32 value);

// -----------------------------------------------------------------
// BAR (Base Address Register) inspection.
//
// Each header-type-0 endpoint has up to 6 BARs at config offsets
// 0x10, 0x14, 0x18, 0x1C, 0x20, 0x24. Each BAR is either a 32-bit
// MMIO window (including the obsolete below-1-MiB encoding), a
// 64-bit MMIO window (consumes the next BAR slot too), or an I/O
// port range. The size of each region is discovered by writing all
// 1s and reading back the one-bits mask.
//
// PciReadBar performs that size probe non-destructively (saves +
// restores the BAR value) and returns the decoded result.
//   bar.address      : base MMIO/IO address (already decoded).
//                      For 64-bit BARs, includes the upper half.
//   bar.size         : size in bytes. 0 means the BAR is unused.
//   bar.is_io        : true for I/O port BAR, false for MMIO.
//   bar.is_64bit     : true if BAR consumes this index + index+1.
//   bar.is_prefetchable : MMIO-only; true if the spec allows
//                      prefetching (controller framebuffer etc.).
// -----------------------------------------------------------------

struct Bar
{
    u64 address;
    u64 size;
    bool is_io;
    bool is_64bit;
    bool is_prefetchable;
    bool _pad;
};

namespace detail
{

// Decode the standard identity dwords into one cached record. Offset 0x2C is
// a subsystem tuple only in a type-0 header; bridge/CardBus layouts reuse that
// address for unrelated fields. Unknown subsystem identity is normalized to
// {0, 0, false} so a consumer that forgets the boolean still fails closed.
constexpr Device DecodeDeviceIdentity(DeviceAddress addr, u32 vendor_device, u32 class_revision, u32 header,
                                      u32 subsystem, bool subsystem_register_read)
{
    Device device{};
    device.addr = addr;
    device.addr._pad = 0;
    device.vendor_id = static_cast<u16>(vendor_device & 0xFFFFu);
    device.device_id = static_cast<u16>((vendor_device >> 16) & 0xFFFFu);
    device.revision_id = static_cast<u8>(class_revision & 0xFFu);
    device.programming_interface = static_cast<u8>((class_revision >> 8) & 0xFFu);
    device.revision = device.revision_id;
    device.prog_if = device.programming_interface;
    device.subclass = static_cast<u8>((class_revision >> 16) & 0xFFu);
    device.class_code = static_cast<u8>((class_revision >> 24) & 0xFFu);
    device.header_type = static_cast<u8>((header >> 16) & 0xFFu);

    const bool endpoint_layout = (device.header_type & 0x7Fu) == 0;
    const u16 subsystem_vendor = static_cast<u16>(subsystem & 0xFFFFu);
    if (endpoint_layout && subsystem_register_read && subsystem_vendor != 0 && subsystem_vendor != 0xFFFFu)
    {
        device.subsystem_vendor_id = subsystem_vendor;
        device.subsystem_device_id = static_cast<u16>((subsystem >> 16) & 0xFFFFu);
        device.subsystem_known = true;
    }
    return device;
}

// Pure BAR-mask decoder shared by the kernel transaction and hosted tests.
// The caller supplies the exact original and all-ones-probe dwords. Invalid,
// non-canonical, misaligned, or overflowing encodings fail closed as Bar{}.
constexpr Bar DecodeBarProbe(u8 index, u32 original_low, u32 original_high, u32 probe_low, u32 probe_high)
{
    if (index >= 6 || original_low == 0 || original_low == 0xFFFFFFFFu)
    {
        return Bar{};
    }

    const bool is_io = (original_low & 0x1u) != 0;
    const u32 memory_type = (original_low >> 1) & 0x3u;
    const bool is_below_1m = !is_io && memory_type == 0x1u;
    const bool is_64bit = !is_io && memory_type == 0x2u;
    if ((!is_io && memory_type == 0x3u) || (is_64bit && index + 1 >= 6))
    {
        return Bar{};
    }

    const u32 attribute_mask = is_io ? 0x3u : 0xFu;
    if ((original_low & attribute_mask) != (probe_low & attribute_mask) || (is_io && (original_low & 0x2u) != 0))
    {
        return Bar{};
    }

    // Memory type 01 is the obsolete but valid below-1-MiB format. Its
    // address field is only bits 19:4; accepting residue in bits 31:20 would
    // turn a malformed device response into an aliased resource.
    if (is_below_1m && ((original_low | probe_low) & 0xFFF00000u) != 0)
    {
        return Bar{};
    }

    const u64 width_mask = is_64bit ? ~u64{0} : is_below_1m ? 0xFFFFFULL : 0xFFFFFFFFULL;
    const u64 address_mask = is_io         ? 0xFFFFFFFCULL
                             : is_64bit    ? 0xFFFFFFFFFFFFFFF0ULL
                             : is_below_1m ? 0x000FFFF0ULL
                                           : 0xFFFFFFF0ULL;
    const u64 address =
        is_64bit ? (u64(original_high) << 32) | (u64(original_low) & 0xFFFFFFF0ULL) : u64(original_low) & address_mask;
    const u64 probe_mask =
        is_64bit ? (u64(probe_high) << 32) | (u64(probe_low) & 0xFFFFFFF0ULL) : u64(probe_low) & address_mask;
    if (probe_mask == 0)
    {
        return Bar{};
    }

    const u64 size = (~probe_mask + 1) & width_mask;
    if (size == 0 || (size & (size - 1)) != 0)
    {
        return Bar{};
    }

    // A legal BAR mask is a contiguous run of implemented high address
    // bits. Reject sparse or otherwise hostile masks even if their two's-
    // complement happens to look like a power of two.
    const u64 canonical_mask = (~(size - 1)) & width_mask;
    if (probe_mask != canonical_mask || (address & (size - 1)) != 0)
    {
        return Bar{};
    }

    // Keep the end-address calculation representable in the BAR's width.
    // Alignment normally implies this, but the explicit guard makes the
    // fail-closed contract independent of that arithmetic observation.
    if (address > width_mask - (size - 1))
    {
        return Bar{};
    }

    return Bar{.address = address,
               .size = size,
               .is_io = is_io,
               .is_64bit = is_64bit,
               .is_prefetchable = !is_io && (original_low & 0x8u) != 0,
               ._pad = false};
}

/// True iff `bar` is a valid MMIO BAR that starts at or extends above 4 GiB
/// (typical for modern 8/16/32 GiB GPU VRAM / ReBAR windows). Overflow-safe.
constexpr bool BarIsAbove4GiB(const Bar& bar)
{
    constexpr u64 k4GiB = 0x100000000ULL;
    if (bar.size == 0ULL || bar.is_io)
    {
        return false;
    }
    return bar.address >= k4GiB || bar.size > (k4GiB - bar.address);
}

struct EcamWindowPlan
{
    u64 phys_base = 0; // physical address of `start_bus`'s config space, not of bus 0
    u64 map_bytes = 0;
    u16 segment_group = 0;
    u8 start_bus = 0;
    u8 mapped_end_bus = 0;
    bool valid = false;
};

/// Compute the bounded ECAM MMIO mapping span for one ACPI MCFG entry without
/// exhausting the kernel MMIO arena.
///
/// Only segment group 0 is planned: the enumerator and every config accessor
/// address segment 0 alone (DeviceAddress has no segment), so mapping another
/// segment's aperture would spend shared arena budget on buses nothing can
/// reach — and, when that entry precedes the segment-0 entry in MCFG, starve
/// the segment-0 window of budget.
constexpr EcamWindowPlan PlanEcamWindow(u64 base_address, u16 segment_group, u8 start_bus, u8 end_bus, u64 budget_bytes,
                                        u64 per_entry_cap_bytes = kMaxEcamBytesPerEntry)
{
    constexpr u64 kBytesPerBus = 1ULL << 20u; // 1 MiB per bus (256 funcs * 4 KiB)
    constexpr u64 kMaxPhysAddr = 1ULL << 52u; // x86_64 architectural 52-bit physical ceiling
    if (segment_group != 0u || base_address == 0ULL || (base_address & (kBytesPerBus - 1ULL)) != 0ULL ||
        end_bus < start_bus || budget_bytes < kBytesPerBus || per_entry_cap_bytes < kBytesPerBus)
    {
        return EcamWindowPlan{};
    }
    const u64 bus_count = static_cast<u64>(end_bus - start_bus) + 1ULL;
    const u64 start_off = static_cast<u64>(start_bus) << 20u;
    const u64 full_span_bytes = bus_count << 20u;
    if (base_address >= kMaxPhysAddr || start_off > (kMaxPhysAddr - base_address))
    {
        return EcamWindowPlan{};
    }
    const u64 phys_base = base_address + start_off;
    if (phys_base < kBytesPerBus || full_span_bytes > (kMaxPhysAddr - phys_base))
    {
        return EcamWindowPlan{};
    }
    const u64 cap = (budget_bytes < per_entry_cap_bytes) ? budget_bytes : per_entry_cap_bytes;
    const u64 max_buses = cap >> 20u;
    const u64 mapped_buses = (bus_count <= max_buses) ? bus_count : max_buses;
    if (mapped_buses == 0ULL)
    {
        return EcamWindowPlan{};
    }
    // An MCFG entry's base address always corresponds to bus 0 of its segment,
    // even when its bus range starts higher (PCI Firmware Spec MCFG table;
    // Linux Documentation/PCI/acpi-info.rst). The aperture this plan maps
    // starts at `start_bus`, which is where `EcamByteOffset` measures from.
    return EcamWindowPlan{
        .phys_base = phys_base,
        .map_bytes = mapped_buses << 20u,
        .segment_group = segment_group,
        .start_bus = start_bus,
        .mapped_end_bus = static_cast<u8>(static_cast<u64>(start_bus) + mapped_buses - 1ULL),
        .valid = true,
    };
}

#define DUETOS_PCI_HAS_E820_RANGE 1

struct E820Range
{
    u64 base = 0;
    u64 length = 0;
    u32 type = 0;
    u32 _pad = 0;
};

inline constexpr u32 kE820TypeReserved = 2u;
inline constexpr u64 kPciMinMmioPhys = 0x100000ULL; // exclude low 1 MiB (IVT/BDA/conventional RAM/EBDA/BIOS)
inline constexpr u64 kPciMaxPhys52 = 1ULL << 52u;

/// Overflow-safe closed-open overlap test for `[a_base, a_base + a_len)` vs
/// `[b_base, b_base + b_len)`. Returns false if either length is zero;
/// saturates ends at `UINT64_MAX` so near-top ranges never wrap around.
constexpr bool PhysRangesOverlap(u64 a_base, u64 a_len, u64 b_base, u64 b_len)
{
    if (a_len == 0ULL || b_len == 0ULL)
    {
        return false;
    }
    const u64 a_last = (a_len - 1ULL <= (~0ULL - a_base)) ? (a_base + a_len - 1ULL) : ~0ULL;
    const u64 b_last = (b_len - 1ULL <= (~0ULL - b_base)) ? (b_base + b_len - 1ULL) : ~0ULL;
    return a_base <= b_last && b_base <= a_last;
}

inline constexpr u32 ReadMb2Le32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

inline constexpr u64 ReadMb2Le64(const u8* p)
{
    return static_cast<u64>(ReadMb2Le32(p)) | (static_cast<u64>(ReadMb2Le32(p + 4)) << 32u);
}

/// Bounds-checked Multiboot2 memory-map extractor shared by pci.cpp and host
/// tests. Fails closed (`*out_valid = false`) on null/truncated buffer,
/// malformed tags, overflowing entries, or table truncation.
inline u32 ParseMultiboot2MmapRanges(const u8* buf, u64 buf_len, E820Range* out, u32 out_cap, bool* out_valid)
{
    if (out_valid != nullptr)
    {
        *out_valid = false;
    }
    if (buf == nullptr || out == nullptr || out_cap == 0u || buf_len < 8ULL)
    {
        return 0u;
    }
    const u32 hdr_total = ReadMb2Le32(buf);
    if (hdr_total < 8u)
    {
        return 0u;
    }
    const u64 bound = (static_cast<u64>(hdr_total) < buf_len) ? static_cast<u64>(hdr_total) : buf_len;
    u64 cursor = 8ULL;
    u32 count = 0u;
    bool saw_mmap = false;
    bool ok = true;
    for (u32 hop = 0u; hop < 256u && (bound - cursor) >= 8ULL; ++hop)
    {
        const u32 tag_type = ReadMb2Le32(buf + cursor);
        const u32 tag_size = ReadMb2Le32(buf + cursor + 4u);
        const u64 remaining = bound - cursor;
        if (tag_size < 8u || static_cast<u64>(tag_size) > remaining)
        {
            ok = false;
            break;
        }
        if (tag_type == 0u) // kMultibootTagEnd
        {
            break;
        }
        if (tag_type == 6u) // kMultibootTagMmap
        {
            if (tag_size < 16u)
            {
                ok = false;
                break;
            }
            const u32 entry_size = ReadMb2Le32(buf + cursor + 8u);
            if (entry_size < 24u)
            {
                ok = false;
                break;
            }
            saw_mmap = true;
            u64 off = cursor + 16ULL;
            const u64 tag_end = cursor + static_cast<u64>(tag_size);
            while (off <= tag_end && (tag_end - off) >= static_cast<u64>(entry_size))
            {
                const u64 base = ReadMb2Le64(buf + off);
                const u64 len = ReadMb2Le64(buf + off + 8u);
                const u32 type = ReadMb2Le32(buf + off + 16u);
                if (len != 0ULL)
                {
                    if (base > (~0ULL - len))
                    {
                        ok = false;
                        break;
                    }
                    if (count >= out_cap)
                    {
                        ok = false;
                        break;
                    }
                    out[count++] = E820Range{.base = base, .length = len, .type = type, ._pad = 0u};
                }
                off += static_cast<u64>(entry_size);
            }
            if (!ok)
            {
                break;
            }
        }
        const u64 aligned = (static_cast<u64>(tag_size) + 7ULL) & ~7ULL;
        if (aligned > remaining)
        {
            break;
        }
        cursor += aligned;
    }
    if (out_valid != nullptr)
    {
        *out_valid = ok && saw_mmap && count > 0u;
    }
    return count;
}

/// Validate an ECAM physical span `[phys_base, phys_base + map_bytes)` against
/// the firmware E820 memory map:
///   - Fails closed if the E820 map was missing or invalid.
///   - Rejects any overlap with non-reserved memory (Available RAM, ACPI
///     Reclaimable/NVS, BadRam, or unknown non-reserved types).
///   - Requires the entire ECAM window to be covered by E820 Reserved entries
///     (PCI Firmware Spec Section 4.1.2).
constexpr bool EcamRangeValidInE820(u64 phys_base, u64 map_bytes, const E820Range* ranges, u32 range_count,
                                    bool e820_valid)
{
    if (!e820_valid || ranges == nullptr || range_count == 0u || map_bytes == 0ULL || phys_base < kPciMinMmioPhys ||
        phys_base >= kPciMaxPhys52 || map_bytes > (kPciMaxPhys52 - phys_base))
    {
        return false;
    }
    for (u32 i = 0u; i < range_count; ++i)
    {
        if (ranges[i].type != kE820TypeReserved &&
            PhysRangesOverlap(phys_base, map_bytes, ranges[i].base, ranges[i].length))
        {
            return false;
        }
    }
    // Verify full coverage by one or more (possibly adjacent/overlapping)
    // E820 Reserved entries.
    u64 covered = phys_base;
    const u64 target = phys_base + map_bytes;
    for (u32 pass = 0u; pass < range_count && covered < target; ++pass)
    {
        bool advanced = false;
        for (u32 i = 0u; i < range_count; ++i)
        {
            if (ranges[i].type != kE820TypeReserved || ranges[i].length == 0ULL)
            {
                continue;
            }
            const u64 r_end =
                (ranges[i].length <= (~0ULL - ranges[i].base)) ? (ranges[i].base + ranges[i].length) : ~0ULL;
            if (ranges[i].base <= covered && r_end > covered)
            {
                covered = (r_end < target) ? r_end : target;
                advanced = true;
            }
        }
        if (!advanced)
        {
            break;
        }
    }
    return covered >= target;
}

/// True iff `[base, base + size)` is forbidden as a PCI MMIO BAR target:
/// fails closed when the E820 map is absent/invalid, when the range is in the
/// low 1 MiB or >= 2^52 / wraps, or when it overlaps any non-reserved E820
/// entry (RAM, ACPI Reclaimable/NVS, BadRam, or unknown non-reserved).
constexpr bool MmioBarExcludedByE820(u64 base, u64 size, const E820Range* ranges, u32 range_count, bool e820_valid)
{
    if (!e820_valid || ranges == nullptr || range_count == 0u || size == 0ULL || base < kPciMinMmioPhys ||
        base >= kPciMaxPhys52 || size > (kPciMaxPhys52 - base))
    {
        return true;
    }
    for (u32 i = 0u; i < range_count; ++i)
    {
        if (ranges[i].type != kE820TypeReserved && PhysRangesOverlap(base, size, ranges[i].base, ranges[i].length))
        {
            return true;
        }
    }
    return false;
}

/// Overflow-safe geometry check for an MSI-X table inside a memory BAR.
constexpr bool ValidateMsixTableGeometry(u8 table_bir, const Bar& bar, u32 table_offset, u16 table_size, u64* out_phys,
                                         u64* out_bytes)
{
    if (out_phys == nullptr || out_bytes == nullptr || table_bir >= 6u || bar.size == 0ULL || bar.is_io ||
        bar.address < kPciMinMmioPhys || bar.address >= kPciMaxPhys52 || bar.size > (kPciMaxPhys52 - bar.address) ||
        table_size == 0u || table_size > 2048u || (table_offset & 0x7u) != 0u)
    {
        return false;
    }
    const u64 table_bytes = static_cast<u64>(table_size) * 16ULL;
    const u64 off = static_cast<u64>(table_offset);
    if (off > bar.size || table_bytes > (bar.size - off))
    {
        return false;
    }
    *out_phys = bar.address + off;
    *out_bytes = table_bytes;
    return true;
}

/// Byte offset inside an ECAM aperture starting at `start_bus` (PCIe §7.2.2).
constexpr u64 EcamByteOffset(u8 start_bus, DeviceAddress addr, u16 offset)
{
    const u64 rel_bus = static_cast<u64>(addr.bus - start_bus);
    return (rel_bus << 20u) | (static_cast<u64>(addr.device & 0x1Fu) << 15u) |
           (static_cast<u64>(addr.function & 0x07u) << 12u) | static_cast<u64>(offset & 0xFFFu);
}

struct PcieExtCapHeader
{
    u16 cap_id = 0;
    u8 version = 0;
    u8 _pad = 0;
    u16 next_offset = 0;
    bool valid = false;
    bool empty = false;
};

/// Decode one 32-bit PCIe extended capability header (`cap_id:16 | ver:4 | next:12`).
/// Clamps misaligned, out-of-range, or self-looping `next_offset` pointers to 0.
constexpr PcieExtCapHeader DecodeExtCapHeader(u32 raw_dword, u16 current_offset)
{
    PcieExtCapHeader out{};
    if (current_offset < 0x100u || current_offset > 0xFFCu || (current_offset & 0x3u) != 0u)
    {
        return out;
    }
    if (raw_dword == 0x00000000u || raw_dword == 0xFFFFFFFFu)
    {
        out.empty = true;
        return out;
    }
    const u16 cap_id = static_cast<u16>(raw_dword & 0xFFFFu);
    const u8 version = static_cast<u8>((raw_dword >> 16u) & 0xFu);
    const u16 raw_next = static_cast<u16>((raw_dword >> 20u) & 0xFFFu);
    const bool next_ok =
        raw_next >= 0x100u && raw_next <= 0xFFCu && (raw_next & 0x3u) == 0u && raw_next != current_offset;
    out.cap_id = cap_id;
    out.version = version;
    out.next_offset = next_ok ? raw_next : u16{0};
    out.valid = true;
    return out;
}

inline constexpr u32 ReadConfigLe32(const u8* buf, usize offset)
{
    return static_cast<u32>(buf[offset + 0]) | (static_cast<u32>(buf[offset + 1]) << 8u) |
           (static_cast<u32>(buf[offset + 2]) << 16u) | (static_cast<u32>(buf[offset + 3]) << 24u);
}

inline constexpr u16 ReadConfigLe16(const u8* buf, usize offset)
{
    return static_cast<u16>(static_cast<u16>(buf[offset + 0]) | (static_cast<u16>(buf[offset + 1]) << 8u));
}

/// Pure cycle-safe walker over a 4 KiB PCIe ECAM configuration buffer.
/// Returns the offset (`0x100..0xFFC`) of the first matching extended
/// capability, or 0 if absent / malformed.
constexpr u16 FindExtCapabilityInConfig(const u8* ecam_buf, usize ecam_len, u16 ext_cap_id)
{
    if (ecam_buf == nullptr || ecam_len < 0x104u || ext_cap_id == 0u)
    {
        return 0u;
    }
    u8 visited[128]{}; // 1024 dword slots across 4 KiB ECAM
    u16 cursor = 0x100u;
    for (u32 hop = 0u; hop < 256u; ++hop)
    {
        if (static_cast<usize>(cursor) + 4u > ecam_len || (cursor & 0x3u) != 0u)
        {
            return 0u;
        }
        const u32 slot = static_cast<u32>(cursor >> 2u);
        if ((visited[slot >> 3u] & static_cast<u8>(1u << (slot & 7u))) != 0u)
        {
            return 0u; // cycle detected
        }
        visited[slot >> 3u] |= static_cast<u8>(1u << (slot & 7u));

        const PcieExtCapHeader hdr = DecodeExtCapHeader(ReadConfigLe32(ecam_buf, cursor), cursor);
        if (!hdr.valid)
        {
            return 0u;
        }
        if (hdr.cap_id == ext_cap_id)
        {
            return cursor;
        }
        if (hdr.next_offset == 0u)
        {
            return 0u;
        }
        cursor = hdr.next_offset;
    }
    return 0u;
}

/// Decode PCIe Max Payload Size (Device Capabilities[2:0] / Device Control[7:5]).
/// Valid encodings 0..5 map to 128..4096 bytes; reserved encodings return 0.
constexpr u16 DecodePcieMaxPayloadBytes(u8 encoded)
{
    if (encoded > 5u)
    {
        return 0u;
    }
    return static_cast<u16>(128u << encoded);
}

/// Nominal per-lane transfer rate in MT/s for PCIe link generation 1..6.
constexpr u32 PcieLinkSpeedMtPerSec(u8 gen)
{
    switch (gen)
    {
    case 1u:
        return 2500u;
    case 2u:
        return 5000u;
    case 3u:
        return 8000u;
    case 4u:
        return 16000u;
    case 5u:
        return 32000u;
    case 6u:
        return 64000u;
    default:
        return 0u;
    }
}

constexpr const char* PcieLinkGenName(u8 gen)
{
    switch (gen)
    {
    case 1u:
        return "Gen1";
    case 2u:
        return "Gen2";
    case 3u:
        return "Gen3";
    case 4u:
        return "Gen4";
    case 5u:
        return "Gen5";
    case 6u:
        return "Gen6";
    default:
        return "Gen?";
    }
}

constexpr bool PcieLinkWidthValid(u8 width)
{
    return width == 1u || width == 2u || width == 4u || width == 8u || width == 12u || width == 16u || width == 32u;
}

/// Decode PCIe Resizable BAR Control[13:8] size code `N` (`1 MiB << N`).
constexpr u64 DecodeRebarSizeBytes(u8 encoded_n)
{
    if (encoded_n > 43u)
    {
        return 0ULL;
    }
    return 1ULL << (20u + static_cast<u32>(encoded_n));
}

/// Decode the largest BAR size advertised in Resizable BAR Capability[31:4].
/// Bit `4 + k` (`k` in `0..27`) advertises `1 MiB << k` (1 MiB .. 128 TiB).
constexpr u64 DecodeRebarMaxSupportedBytes(u32 cap_reg)
{
    const u32 mask = cap_reg >> 4u;
    if (mask == 0u)
    {
        return 0ULL;
    }
    u32 highest_bit = 0u;
    for (u32 bit = 0u; bit < 28u; ++bit)
    {
        if ((mask & (1u << bit)) != 0u)
        {
            highest_bit = bit;
        }
    }
    return 1ULL << (20u + highest_bit);
}

/// Extract the Number of Resizable BARs field (entry 0 Control[7:5], valid 1..6).
constexpr u8 DecodeRebarEntryCount(u32 first_ctrl_reg)
{
    const u32 count = (first_ctrl_reg >> 5u) & 0x7u;
    if (count < 1u || count > 6u)
    {
        return 0u;
    }
    return static_cast<u8>(count);
}

} // namespace detail

/// Read and size BAR `index` (0..5) on a header-type-0 endpoint.
/// Returns Bar{size=0} for empty / invalid BARs. The entire probe is
/// serialized against every other config-space access. I/O and memory
/// decode are disabled while the BAR value is transient, then every BAR
/// dword is restored before the exact low-16 Command value is restored.
///
/// This is still a bring-up operation: bus mastering and unrelated Command
/// bits stay unchanged by contract, and device-specific agents can exist
/// outside this config lock. Call before the driver starts device traffic.
Bar PciReadBar(DeviceAddress addr, u8 index);

// -----------------------------------------------------------------
// PCI capability list iteration. Each capability is at least two
// bytes: {id, next_offset}. next_offset == 0 terminates the list.
// Status register bit 4 (offset 0x06) gates whether a capabilities
// list is present at all.
//
// Common capability IDs:
//   0x01 PM  (power management)
//   0x05 MSI (message-signalled interrupts)
//   0x10 PCIe (express capability)
//   0x11 MSI-X (MSI with separate vector table)
//   0x12 SATA (SATA HBA-specific)
//   0x13 AF  (advanced features)
// -----------------------------------------------------------------

constexpr u8 kPciCapMsi = 0x05;
constexpr u8 kPciCapPcie = 0x10;
constexpr u8 kPciCapMsix = 0x11;

// Common PCIe Extended Capability IDs (ECAM offset 0x100..0xFFC).
constexpr u16 kPciExtCapAer = 0x0001u;
constexpr u16 kPciExtCapAcs = 0x000Du;
constexpr u16 kPciExtCapAts = 0x000Fu;
constexpr u16 kPciExtCapSriov = 0x0010u;
constexpr u16 kPciExtCapResizableBar = 0x0015u;
constexpr u16 kPciExtCapSecondaryPcie = 0x0019u;
constexpr u16 kPciExtCapL1PmSubstates = 0x001Eu;
constexpr u16 kPciExtCapDataLinkFeature = 0x0025u;
constexpr u16 kPciExtCapPhysLayer16Gt = 0x0026u; // PCIe 4.0
constexpr u16 kPciExtCapPhysLayer32Gt = 0x002Au; // PCIe 5.0

/// Decoded PCIe Capability (0x10) link generation, lane width, and MaxPayload.
struct PcieLinkInfo
{
    u8 cap_offset;
    u8 pcie_version;
    u8 device_port_type;
    u8 max_link_gen;       // 1..6 (Gen1..Gen6), 0 if unknown
    u8 current_link_gen;   // 1..6 (Gen1..Gen6), 0 if unknown
    u8 max_link_width;     // 1, 2, 4, 8, 12, 16, 32 (0 if unknown)
    u8 current_link_width; // 1, 2, 4, 8, 12, 16, 32 (0 if unknown)
    u8 _pad;
    u16 max_payload_supported_bytes; // 128..4096 (0 if invalid)
    u16 max_payload_bytes;           // 128..4096 (0 if invalid)
};

/// One BAR descriptor inside the PCIe Resizable BAR Extended Capability (0x0015).
struct PcieResizableBarEntry
{
    u8 bar_index;          // 0..5
    u8 current_size_shift; // N where size = 1 MiB << N
    u16 _pad;
    u32 supported_sizes_mask; // bits 27:0 = 1 MiB << bit (from Cap[31:4])
    u64 current_size_bytes;   // 1ULL << (20 + current_size_shift)
    u64 max_supported_bytes;  // largest advertised size in supported_sizes_mask
};

/// Decoded PCIe Resizable BAR Extended Capability (0x0015) table.
struct PcieResizableBarInfo
{
    u16 ext_cap_offset; // 0x100..0xFFC, 0 if absent
    u8 entry_count;     // 0..6
    u8 _pad;
    PcieResizableBarEntry entries[6];
};

namespace detail
{

/// Pure decoder for standard PCIe Capability (0x10) register values.
constexpr PcieLinkInfo DecodePcieLinkInfo(u8 cap_offset, u16 pcie_caps, u32 dev_caps, u16 dev_ctrl, u32 link_caps,
                                          u16 link_status)
{
    const u8 max_gen = static_cast<u8>(link_caps & 0xFu);
    const u8 cur_gen = static_cast<u8>(link_status & 0xFu);
    const u8 max_w = static_cast<u8>((link_caps >> 4u) & 0x3Fu);
    const u8 cur_w = static_cast<u8>((link_status >> 4u) & 0x3Fu);
    return PcieLinkInfo{
        .cap_offset = cap_offset,
        .pcie_version = static_cast<u8>(pcie_caps & 0xFu),
        .device_port_type = static_cast<u8>((pcie_caps >> 4u) & 0xFu),
        .max_link_gen = (max_gen >= 1u && max_gen <= 6u) ? max_gen : u8{0},
        .current_link_gen = (cur_gen >= 1u && cur_gen <= 6u) ? cur_gen : u8{0},
        .max_link_width = PcieLinkWidthValid(max_w) ? max_w : u8{0},
        .current_link_width = PcieLinkWidthValid(cur_w) ? cur_w : u8{0},
        ._pad = 0,
        .max_payload_supported_bytes = DecodePcieMaxPayloadBytes(static_cast<u8>(dev_caps & 0x7u)),
        .max_payload_bytes = DecodePcieMaxPayloadBytes(static_cast<u8>((dev_ctrl >> 5u) & 0x7u)),
    };
}

/// Pure decoder for one PCIe Resizable BAR (Cap, Control) register pair.
constexpr PcieResizableBarEntry DecodeRebarEntry(u32 cap_reg, u32 ctrl_reg)
{
    const u8 bar_idx = static_cast<u8>(ctrl_reg & 0x7u);
    const u8 size_n = static_cast<u8>((ctrl_reg >> 8u) & 0x3Fu);
    return PcieResizableBarEntry{
        .bar_index = bar_idx,
        .current_size_shift = size_n,
        ._pad = 0,
        .supported_sizes_mask = cap_reg >> 4u,
        .current_size_bytes = DecodeRebarSizeBytes(size_n),
        .max_supported_bytes = DecodeRebarMaxSupportedBytes(cap_reg),
    };
}

/// Pure decoder for PCIe Resizable BAR Extended Capability (0x0015) from a 4 KiB
/// ECAM configuration buffer.
constexpr PcieResizableBarInfo DecodeResizableBarFromConfig(const u8* ecam_buf, usize ecam_len)
{
    PcieResizableBarInfo out{};
    const u16 off = FindExtCapabilityInConfig(ecam_buf, ecam_len, kPciExtCapResizableBar);
    if (off == 0u || static_cast<usize>(off) + 12u > ecam_len)
    {
        return out;
    }
    const u32 ctrl0 = ReadConfigLe32(ecam_buf, static_cast<usize>(off) + 8u);
    const u8 count = DecodeRebarEntryCount(ctrl0);
    if (count == 0u)
    {
        return out;
    }
    out.ext_cap_offset = off;
    u8 valid_entries = 0u;
    for (u8 i = 0u; i < count; ++i)
    {
        const usize entry_off = static_cast<usize>(off) + 4u + static_cast<usize>(i) * 8u;
        if (entry_off + 8u > ecam_len)
        {
            break;
        }
        const u32 cap_reg = ReadConfigLe32(ecam_buf, entry_off);
        const u32 ctrl_reg = ReadConfigLe32(ecam_buf, entry_off + 4u);
        const PcieResizableBarEntry entry = DecodeRebarEntry(cap_reg, ctrl_reg);
        if (entry.bar_index >= 6u)
        {
            continue;
        }
        out.entries[valid_entries++] = entry;
    }
    out.entry_count = valid_entries;
    return out;
}

} // namespace detail

/// Read standard PCIe Capability (0x10) link speed, width, and MaxPayload.
/// Returns false if the device does not expose a PCIe capability.
bool PciReadPcieLinkInfo(DeviceAddress addr, PcieLinkInfo* out);

/// Read PCIe Resizable BAR Extended Capability (0x0015) via ECAM.
/// Returns false if ECAM is unavailable or the capability is absent.
bool PciReadResizableBarInfo(DeviceAddress addr, PcieResizableBarInfo* out);

/// Find the first standard capability with the given ID. Returns
/// the config-space offset where that capability's header lives
/// (always non-zero for the low 16 reserved offsets), or 0 if not
/// found / no capabilities list present.
u8 PciFindCapability(DeviceAddress addr, u8 cap_id);

/// Find the first PCIe extended capability with the given ID
/// (offset 0x100+ in ECAM). Returns the offset where the cap
/// header lives, or 0 if the chain doesn't carry that cap,
/// nothing's in the extended region, or the device isn't reachable
/// via MMCONFIG (legacy I/O-port reads can't see past 0xFF, so we
/// return 0 unconditionally on the legacy path).
///
/// Common ext-cap IDs:
///   0x0001 — Advanced Error Reporting (AER)
///   0x000F — Address Translation Services (ATS)
///   0x0010 — Single-Root I/O Virtualization (SR-IOV)
u16 PciFindExtCapability(DeviceAddress addr, u16 ext_cap_id);

/// Describe the type-1 function at `bridge` for DMA requester-id alias
/// resolution: secondary/subordinate bus (config 0x18), class code
/// (config 0x0A/0x0B) and the PCIe Device/Port Type. Caller has checked
/// header type 1. Config-space reads only; task context.
DmaAliasBridge PciDescribeDmaAliasBridge(DeviceAddress bridge);

enum class PciDmaAliasResult : u8
{
    OwnId,     // DMA reaches the IOMMU with `addr`'s own id
    Alias,     // *alias_out holds the different id it reaches the IOMMU with
    Busy,      // a rescan is rewriting the device table: retry, do not bind
    Untrusted, // duplicate / out-of-range bus claims upstream, a claim that
               // reaches another root bus, or the device table is full (a
               // claimant may be missing): do not bind
};

/// Requester id the IOMMU sees for DMA from `addr`, resolved over every
/// type-1 function of the current device table (segment 0, read through
/// `PciDeviceSnapshot`). Only `Alias` writes `*alias_out`. `Busy` and
/// `Untrusted` mean the alias is unknown: attaching the own id alone would
/// leave the real alias id free for another function, so the caller refuses
/// the attach. IOMMU interrupt-remapping source-id programming must use this
/// id too (VT-d SVT=1 with an exact SID would block MSIs that carry the
/// alias). Task context.
PciDmaAliasResult PciDmaAlias(DeviceAddress addr, DeviceAddress* alias_out);

// -----------------------------------------------------------------
// MSI-X routing helpers.
//
// MSI-X is the PCIe interrupt path every modern high-throughput
// device prefers (xHCI, NVMe, modern NICs). Each vector has its own
// target address + data, written into a table whose location is
// described by the MSI-X capability structure. This module exposes
// the plumbing; drivers own the table-BAR mapping.
//
// Typical driver sequence:
//     pci::MsixInfo info;
//     if (!pci::PciMsixFind(dev.addr, &info)) goto legacy_intx;
//     pci::Bar table_bar = pci::PciReadBar(dev.addr, info.table_bir);
//     void* table = mm::MapMmio(table_bar.address + info.table_offset,
//                                info.table_size * sizeof(pci::MsixEntry));
//     pci::PciMsixSetEntry(table, info.table_size, 0, bsp_apic_id, kVectorMyDevice);
//     pci::PciMsixEnable(dev.addr);
//
// For x86_64, the message-address format is fixed: 0xFEE0_0000 |
// (apic_id << 12), physical destination, redirection hint = 0. The
// message-data field carries {vector, delivery_mode, trigger, level};
// we always emit fixed + edge + assert. Drivers that need exotic
// delivery modes can reach in with PciMsixSetEntryRaw.
// -----------------------------------------------------------------

struct MsixInfo
{
    u8 cap_offset; // config-space offset of the MSI-X capability
    u8 table_bir;  // 0..5 — which BAR contains the table
    u8 pba_bir;    // 0..5 — which BAR contains the Pending Bit Array
    u8 _pad;
    u32 table_offset; // byte offset into table_bir
    u32 pba_offset;   // byte offset into pba_bir
    u16 table_size;   // number of entries in the table (1..2048)
    u16 _pad2;
};

/// MSI-X table entry (each is 16 bytes, aligned to 16).
struct MsixEntry
{
    u32 addr_lo;
    u32 addr_hi;
    u32 data;
    u32 vector_control; // bit 0 = mask
};

static_assert(sizeof(MsixEntry) == 16, "MSI-X entry must be 16 bytes");

/// Populate `info` with the device's MSI-X parameters. Returns false
/// if the device doesn't support MSI-X. Safe to call on any device.
bool PciMsixFind(DeviceAddress addr, MsixInfo* info);

/// Program a single table entry to route IRQ (vector) to lapic_id
/// using physical-destination + fixed-delivery + edge-triggered +
/// assert. `table_base` is the virtual pointer returned by the
/// caller's MapMmio of the table region; `table_size` is the
/// capability-reported entry count and is used to bounds-check
/// `index` — passing a stale or wrong size is a kernel panic,
/// never a silent out-of-bounds write into adjacent MMIO.
void PciMsixSetEntry(volatile void* table_base, u16 table_size, u16 index, u8 lapic_id, u8 vector);

/// Mask (or unmask) a single table entry's vector_control bit 0.
/// Safer than PciMsixEnable/Disable for per-vector gating once the
/// overall function is already enabled. `table_size` bounds-checks
/// `index` (same contract as PciMsixSetEntry).
void PciMsixMaskEntry(volatile void* table_base, u16 table_size, u16 index);
void PciMsixUnmaskEntry(volatile void* table_base, u16 table_size, u16 index);

/// Flip the Enable bit in the MSI-X message-control register, taking
/// the device from "legacy INTx" to "fire MSI-X interrupts per table
/// entries." Callers must have programmed at least one table entry
/// first — enabling with all vectors still masked is fine.
void PciMsixEnable(DeviceAddress addr);

/// Flip the Function-Mask bit instead of Enable — masks every MSI-X
/// vector at once while leaving per-entry control bits as the driver
/// programmed them. Useful for quiescing a device at reset time.
void PciMsixFunctionMask(DeviceAddress addr);
void PciMsixFunctionUnmask(DeviceAddress addr);

// -----------------------------------------------------------------
// All-in-one MSI-X routing helper.
//
// Replaces the boilerplate every driver writes when it just wants
// "fire vector V on LAPIC L when I'm done with this transfer":
//
//     pci::MsixInfo info;
//     pci::PciMsixFind(addr, &info);
//     pci::Bar bar = pci::PciReadBar(addr, info.table_bir);
//     void* tbl = mm::MapMmio(bar.address + info.table_offset, ...);
//     pci::PciMsixSetEntry(tbl, info.table_size, 0, lapic, vector);
//     pci::PciMsixUnmaskEntry(tbl, info.table_size, 0);
//     pci::PciMsixEnable(addr);
//
// becomes:
//
//     RESULT_TRY_ASSIGN(pci::MsixRoute r,
//                       pci::PciMsixRouteSimple(addr, 0, lapic, vector));
//
// Or for callers that want to handle the error inline:
//
//     auto r = pci::PciMsixRouteSimple(addr, 0, lapic, vector);
//     if (!r) goto legacy_intx;
//     pci::MsixRoute route = r.take();
//
// `MsixRoute` carries the mapped table base + table_size so the
// caller can later mask / unmask vectors without re-walking config
// space. Error codes returned:
//   Unsupported      — function doesn't expose MSI-X
//   InvalidArgument  — entry_index >= table_size
//   IoError          — table BAR is I/O-space (shouldn't happen)
//   OutOfMemory      — MapMmio couldn't claim a spot in the arena
// -----------------------------------------------------------------

struct MsixRoute
{
    volatile void* table_base; // mapped MMIO; valid for the kernel's lifetime
    u64 table_phys;            // physical base of the mapped region
    u16 table_size;            // entry count
    u16 entry_index;           // entry the helper programmed
    MsixInfo info;             // capability snapshot
};

/// Validate an MSI-X table's backing BAR against physical address bounds, the
/// firmware E820 memory map (RAM/ACPI/NVS exclusion), mapped ECAM windows, and
/// enumerated PCI BAR assignments (rejecting cross-device or cross-BAR overlap
/// and post-enumeration BAR mutation). Outputs the validated table physical
/// base and byte length on success.
bool PciValidateMsixBar(DeviceAddress addr, const MsixInfo& info, const Bar& bar, u64* out_phys, u64* out_bytes);

::duetos::core::Result<MsixRoute> PciMsixRouteSimple(DeviceAddress addr, u16 entry_index, u8 lapic_id, u8 vector);

/// One-shot MSI-X setup for a single-vector device. Allocates an
/// IRQ vector from the kernel pool (`IrqAllocVector`), installs
/// `handler` on it, calls `PciMsixRouteSimple` to program the
/// device's MSI-X entry `entry_index` routed to the calling CPU's LAPIC
/// (`LapicCurrentId`, x2APIC-aware). Returns the allocated vector on
/// success so the caller can enable device-specific interrupt-generation
/// bits (USBCMD.IE, NVMe CQ IEN, etc.) that live OUTSIDE the PCI
/// capability. The mapped
/// table base is written into `*out_route` if non-null.
///
/// Failure modes: device lacks MSI-X capability, or the calling CPU's
/// APIC ID exceeds the 8-bit compatibility-format destination →
/// `Unsupported` (no vector consumed); BAR missing / I/O → `IoError`;
/// vector pool exhausted → `OutOfMemory`; table map failed →
/// `OutOfMemory`. Every failure after allocation returns the vector to
/// the pool.
::duetos::core::Result<u8> PciMsixBindSimple(DeviceAddress addr, u16 entry_index, ::duetos::arch::IrqHandler handler,
                                             MsixRoute* out_route);

// -----------------------------------------------------------------
// Class-code string for diagnostic logs. Returns a stable pointer to
// a short label ("mass storage", "network", "display", "bridge", ...)
// or "unknown" for codes we haven't named yet.
// -----------------------------------------------------------------
const char* PciClassName(u8 class_code);

// More specific name for the (class, subclass, prog_if) triple. For
// the common cases this names the actual controller flavour — e.g.
// `0x01/0x06/0x01` -> "SATA AHCI", `0x0C/0x03/0x30` -> "USB xHCI",
// `0x01/0x08/0x02` -> "NVMe". Returns "" for triples we haven't
// catalogued yet, so callers can `if (*detail) { print " - ", detail }`
// without polluting the log when there's nothing useful to say.
const char* PciSubclassDetail(u8 class_code, u8 subclass, u8 prog_if);

} // namespace duetos::drivers::pci
