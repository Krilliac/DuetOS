/*
 * DuetOS — ACPI table discovery: implementation.
 *
 * Companion to acpi.h — see there for the public discovery API
 * (FindRsdp, MapXsdtEntries, the MADT/HPET/MCFG getters).
 *
 * WHAT
 *   Locates the ACPI Root System Description Pointer in either
 *   the EBDA region or the legacy 0xE0000-0xFFFFF window, walks
 *   the XSDT (or RSDT on pre-2.0 firmware) it points at, and
 *   exposes lookups for the tables we currently consume: MADT
 *   (LAPIC/IOAPIC/IRQ overrides), HPET (timer base), MCFG (PCIe
 *   ECAM base), FADT (IAPC boot flags).
 *
 * HOW
 *   Tables get checksummed before any contents are trusted —
 *   `AcpiTableChecksum` is the gatekeeper. Each per-table
 *   parser knows the wire layout from the ACPI 6.x spec; we
 *   never include vendor headers for them.
 *
 *   AML execution lives in aml.cpp; this file owns only the
 *   static-data tables. The split is deliberate: AML touches
 *   I/O ports and SMM-adjacent state, table parsing is
 *   read-only.
 */

#include "acpi/acpi.h"
#include "acpi/acpi_fadt_resolve.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "log/klog.h"
#include "core/panic.h"
#include "mm/multiboot2.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "acpi/aml.h"
#include "acpi/aml_eval.h"
#include "acpi/slit.h"
#include "acpi/srat.h"
#include "acpi/acpi_rust/include/acpi_rust.h"

namespace duetos::acpi
{

namespace
{

using arch::Halt;
using arch::SerialWrite;
using arch::SerialWriteHex;

// The `[acpi] step=` breadcrumbs that localise a wedge in table parsing.
void TraceStep(const char* line)
{
    if (core::SerialTraceEnabled())
    {
        arch::SerialWrite(line);
    }
}

// ---------------------------------------------------------------------------
// ACPI table layouts — only the fields we actually touch. All ACPI structs
// are little-endian on x86 so no swapping; all are byte-packed per spec.
// ---------------------------------------------------------------------------

struct [[gnu::packed]] Rsdp
{
    char signature[8]; // "RSD PTR "
    u8 checksum;       // sum of first 20 bytes == 0 (v1 checksum)
    char oem_id[6];
    u8 revision; // 0 = ACPI 1.0 (RSDT), 2+ = ACPI 2.0+ (XSDT available)
    u32 rsdt_address;
    // v2+ fields below; only valid when revision >= 2
    u32 length;
    u64 xsdt_address;
    u8 extended_checksum; // sum of first `length` bytes == 0
    u8 reserved[3];
};

struct [[gnu::packed]] SdtHeader
{
    char signature[4]; // e.g. "XSDT", "RSDT", "APIC", "FACP"
    u32 length;        // total bytes including this header
    u8 revision;
    u8 checksum; // sum of all `length` bytes == 0
    char oem_id[6];
    char oem_table_id[8];
    u32 oem_revision;
    u32 creator_id;
    u32 creator_revision;
};

struct [[gnu::packed]] Madt
{
    SdtHeader header;
    u32 local_apic_addr;
    u32 flags;
    // Variable-length entries follow, each starting with MadtEntryHeader.
};

struct [[gnu::packed]] MadtEntryHeader
{
    u8 type;
    u8 length;
};

constexpr u8 kMadtEntryLapic = 0;
constexpr u8 kMadtEntryIoApic = 1;
constexpr u8 kMadtEntryIntSourceOverride = 2;
constexpr u8 kMadtEntryLapicAddrOverride = 5;
// ACPI 4.0+: Local x2APIC entry. Carries a 32-bit APIC ID, so it
// is the only way to enumerate logical CPUs whose ID exceeds 254
// (the legacy 8-bit-ID space). On boxes that have at least one
// CPU with id > 254, firmware lists ALL CPUs as type 9 — the
// type-0 (Local APIC) entries are absent or only cover the
// ID-< 255 subset. Source: ACPI 6.5 §5.2.12.12.
constexpr u8 kMadtEntryLocalX2Apic = 9;
// ACPI 4.0+: x2APIC NMI source. 12-byte body; we capture it
// alongside the legacy LAPIC NMI (type 4) once a workload wires
// NMI routing through it. Today the parser accepts the entry
// (so it doesn't trip the malformed-table guard) but performs
// no caching — wired routes are still GSI-IOAPIC only.
constexpr u8 kMadtEntryLocalX2ApicNmi = 10;

// MADT LAPIC entry flags (Intel-defined, since ACPI 5.0). Same
// flag layout for both type-0 (Local APIC) and type-9 (Local
// x2APIC).
constexpr u32 kLapicFlagEnabled = 1U << 0;
constexpr u32 kLapicFlagOnlineCapable = 1U << 1;

// Sentinel APIC ID reserved by Intel to mean "no logical CPU".
// Firmware that pre-allocates a fixed-size table and leaves
// holes encodes 0xFFFFFFFF for unused slots — drop the entry
// rather than register a phantom CPU the scheduler would try
// to steer wakes at.
constexpr u32 kX2ApicIdInvalid = 0xFFFFFFFFu;

struct [[gnu::packed]] MadtIoApic
{
    MadtEntryHeader header;
    u8 id;
    u8 reserved;
    u32 address;
    u32 gsi_base;
};

struct [[gnu::packed]] MadtIntSourceOverride
{
    MadtEntryHeader header;
    u8 bus;
    u8 source;
    u32 gsi;
    u16 flags;
};

struct [[gnu::packed]] MadtLapicAddrOverride
{
    MadtEntryHeader header;
    u16 reserved;
    u64 address;
};

// ACPI 6.5 §5.2.12.12: Processor Local x2APIC. 16-byte body
// including the 2-byte entry header.
struct [[gnu::packed]] MadtLocalX2Apic
{
    MadtEntryHeader header;
    u16 reserved;      // must be zero
    u32 apic_id;       // full 32-bit x2APIC ID
    u32 flags;         // same Enabled/OnlineCapable layout as type-0
    u32 processor_uid; // ACPI Processor UID (matches DSDT Device(_UID))
};

static_assert(sizeof(MadtIoApic) == 12, "MADT type-1 entry is 12 bytes (ACPI 6.5 5.2.12.3)");
static_assert(sizeof(MadtIntSourceOverride) == 10, "MADT type-2 entry is 10 bytes (ACPI 6.5 5.2.12.5)");
static_assert(sizeof(MadtLapicAddrOverride) == 12, "MADT type-5 entry is 12 bytes (ACPI 6.5 5.2.12.8)");
static_assert(sizeof(MadtLocalX2Apic) == 16, "MADT type-9 entry is 16 bytes (ACPI 6.5 5.2.12.12)");

// Smallest legal length (2-byte header included) of every MADT entry
// type ParseMadt knows. The walk only proves the header fits; each typed
// case then casts and reads its whole body, so an entry that declares a
// shorter length than its type's body would read the next entry's bytes,
// or past the table end for the final entry. Types not listed here are
// skipped without touching their body, so the header is all they need.
constexpr u8 MadtEntryMinLength(u8 type)
{
    switch (type)
    {
    case kMadtEntryLapic:
        return 8;
    case kMadtEntryIoApic:
        return 12;
    case kMadtEntryIntSourceOverride:
        return 10;
    case kMadtEntryLapicAddrOverride:
        return 12;
    case kMadtEntryLocalX2Apic:
        return 16;
    case kMadtEntryLocalX2ApicNmi:
        return 12;
    default:
        return 2;
    }
}

// Multiboot2 ACPI tag headers are identical in layout — an 8-byte tag
// header followed by the actual RSDP bytes.
struct [[gnu::packed]] MbAcpiTag
{
    u32 type; // kMultibootTagAcpiOld (14) or kMultibootTagAcpiNew (15)
    u32 size;
    // Rsdp bytes follow (20 bytes for v1, 36 for v2).
};

// ACPI GenericAddress — the 12-byte descriptor FADT uses for the
// reset register, PM1 event/control blocks, etc. AddressSpaceID
// selects the namespace of `address`: 0 = system memory (MMIO),
// 1 = system I/O (port), 2 = PCI config, 3 = EC, 4 = SMBus, etc.
struct [[gnu::packed]] GenericAddress
{
    u8 address_space_id;
    u8 bit_width;
    u8 bit_offset;
    u8 access_size;
    u64 address;
};

constexpr u8 kGenericAddrSpaceMemory = 0;
constexpr u8 kGenericAddrSpaceIo = 1;

// FADT — Fixed ACPI Description Table. Only fields up through the
// reset register block are declared; later fields (X_* 64-bit
// addresses, SLEEP_CONTROL_REG, HypervisorVendorID) come in when a
// consumer needs them.
struct [[gnu::packed]] Fadt
{
    SdtHeader header;
    u32 firmware_ctrl;
    u32 dsdt;
    u8 reserved;
    u8 preferred_pm_profile;
    u16 sci_int;
    u32 smi_cmd;
    u8 acpi_enable;
    u8 acpi_disable;
    u8 s4bios_req;
    u8 pstate_cnt;
    u32 pm1a_evt_blk;
    u32 pm1b_evt_blk;
    u32 pm1a_cnt_blk;
    u32 pm1b_cnt_blk;
    u32 pm2_cnt_blk;
    u32 pm_tmr_blk;
    u32 gpe0_blk;
    u32 gpe1_blk;
    u8 pm1_evt_len;
    u8 pm1_cnt_len;
    u8 pm2_cnt_len;
    u8 pm_tmr_len;
    u8 gpe0_blk_len;
    u8 gpe1_blk_len;
    u8 gpe1_base;
    u8 cst_cnt;
    u16 p_lvl2_lat;
    u16 p_lvl3_lat;
    u16 flush_size;
    u16 flush_stride;
    u8 duty_offset;
    u8 duty_width;
    u8 day_alrm;
    u8 mon_alrm;
    u8 century;
    u16 iapc_boot_arch;
    u8 reserved2;
    u32 flags;
    GenericAddress reset_reg;
    u8 reset_value;
    // Trailing fields (arm_boot_arch, fadt_minor_version, X_* 64-bit
    // blocks, SLEEP_CONTROL_REG, SLEEP_STATUS_REG, HypervisorVendorID)
    // are unused today and intentionally omitted.
};

// FADT flags bit 8 — TMR_VAL_EXT (1 = 32-bit PM timer, 0 = 24-bit).
constexpr u32 kFadtFlagTmrValExt = 1U << 8;
// FADT flags bit 10 — RESET_REG_SUP. When set, the RESET_REG +
// RESET_VALUE fields are meaningful. ACPI spec 4.1.3.
constexpr u32 kFadtFlagResetRegSup = 1U << 10;

// HPET description table (ACPI 6.4 §5.2.28). Only fields we use are
// declared — AML-creator metadata and OEM attributes are skipped.
struct [[gnu::packed]] HpetTable
{
    SdtHeader header;
    // Event-timer-block ID: rev + num_tim + count_size + leg_route +
    // vendor — same layout as the low 32 bits of the runtime
    // capabilities register, so drivers can reuse the decoder.
    u32 event_timer_block_id;
    GenericAddress base_address;
    u8 hpet_number;
    u16 main_counter_minimum;
    u8 page_protection_oem;
};

// Bit layout of `event_timer_block_id` (matches CAP[31:0]).
constexpr u32 kHpetBlockIdNumTimMask = 0x1F00;
constexpr u32 kHpetBlockIdNumTimShift = 8;
constexpr u32 kHpetBlockIdCountSize64 = 1U << 13;

// MCFG — PCI Express Memory-Mapped Configuration Space. Header is
// followed by `reserved:u64` and then N Configuration Space Base
// Address Allocation Structures, 16 bytes each.
struct [[gnu::packed]] McfgWireEntry
{
    u64 base_address;
    u16 segment_group;
    u8 start_bus;
    u8 end_bus;
    u32 reserved;
};
static_assert(sizeof(McfgWireEntry) == 16, "MCFG entry is 16 bytes");

struct [[gnu::packed]] McfgTable
{
    SdtHeader header;
    u64 reserved;
    // McfgWireEntry entries follow; count = (length - sizeof(McfgTable)) / 16.
};

// ---------------------------------------------------------------------------
// Cache. Populated once by AcpiInit; read-only after.
// ---------------------------------------------------------------------------

// Cached RSDP virt pointer — captured during AcpiInit so post-init
// callers (notably the IOMMU subsystem's DMAR/IVRS walkers via
// AcpiFindTablePhys) can re-walk the XSDT/RSDT without re-running
// the multiboot probe. FindRsdpInMultiboot writes the RSDP into a
// static snapshot buffer with kernel-lifetime durability, so the
// pointer survives.
constinit const Rsdp* g_rsdp = nullptr;

constinit u64 g_lapic_address = 0;
constinit IoApicRecord g_ioapics[kMaxIoapics]{};
constinit u64 g_ioapic_count = 0;
constinit InterruptOverride g_overrides[kMaxInterruptOverrides]{};
constinit u64 g_override_count = 0;
constinit LapicRecord g_lapics[kMaxCpus]{};
constinit u64 g_lapic_count = 0;

// FADT-derived cache. Populated by ParseFadt if the FADT is
// present; left at defaults (reset unsupported, SCI on ISA IRQ 9)
// otherwise. The SCI default is the ACPI-spec fallback (ISA IRQ
// 9, level, active-low).
constinit u16 g_sci_vector = 9;
constinit bool g_reset_supported = false;
constinit GenericAddress g_reset_reg{};
constinit u8 g_reset_value = 0;
constinit u32 g_pm1a_cnt = 0;
constinit u32 g_pm1b_cnt = 0;
constinit u8 g_pm1_cnt_len = 0;

// FACS (Firmware ACPI Control Structure) physical base, from the
// FADT's FIRMWARE_CTRL field. 0 when the FADT is absent or declared
// no FACS (legal on hardware-reduced ACPI, which has no S3 at all).
// The FACS carries the firmware waking vector the S3 resume path
// must populate before writing SLP_TYP — see AcpiSetWakingVector.
constinit u64 g_facs_address = 0;

// PM1 event block + GPE blocks + ACPI-enable handshake, from FADT.
// All zero when the FADT didn't populate them (hardware-reduced
// ACPI, or QEMU with no GPEs). Consumed by kernel/acpi/acpi_sci.cpp
// to install the SCI handler and arm the power button.
constinit u32 g_pm1a_evt = 0;
constinit u32 g_pm1b_evt = 0;
constinit u8 g_pm1_evt_len = 0;
constinit u32 g_gpe0_blk = 0;
constinit u8 g_gpe0_blk_len = 0;
constinit u32 g_gpe1_blk = 0;
constinit u8 g_gpe1_blk_len = 0;
constinit u8 g_gpe1_base = 0;
constinit u32 g_smi_cmd = 0;
constinit u8 g_acpi_enable = 0;
constinit u32 g_pm_tmr_blk = 0;
constinit bool g_pm_tmr_32bit = false;

// HPET-derived cache. All zero if no HPET table was present — the
// HPET driver treats that as "no HPET, fall back to PIT/LAPIC."
constinit u64 g_hpet_address = 0;
constinit u8 g_hpet_timer_count = 0;
constinit u8 g_hpet_counter_width = 0;

// MCFG-derived cache. Multi-segment entries live in `g_mcfg_entries`;
// segment group 0 is mirrored in `g_mcfg_address/start/end` for legacy
// single-segment callers.
constinit McfgRecord g_mcfg_entries[kMaxMcfgEntries]{};
constinit u32 g_mcfg_entry_count = 0;
constinit u64 g_mcfg_address = 0;
constinit u8 g_mcfg_start_bus = 0;
constinit u8 g_mcfg_end_bus = 0;

// ECDT-derived cache (ACPI 6.5 §5.2.15). Optional; parsed via Rust
// `duetos_acpi_parse_ecdt` when firmware exposes an "ECDT" table.
static_assert(sizeof(::duetos::acpi::rust::DuetosAcpiEcdt) == 88, "DuetosAcpiEcdt FFI layout size");
constinit bool g_ecdt_present = false;
constinit AcpiEcdtInfo g_ecdt_info = {};

// DSDT + SSDT cache. DSDT address is resolved from FADT via
// ResolveFadtPointers (preferring 64-bit X_DSDT when FADT revision >= 2,
// length >= 148, and X_DSDT != 0; falling back to legacy 32-bit DSDT).
// SSDTs live as separate XSDT/RSDT entries with the "SSDT" signature.
constexpr u64 kMaxSsdts = 16;
constinit u64 g_dsdt_address = 0;
constinit u32 g_dsdt_length = 0;
constinit u64 g_ssdt_address[kMaxSsdts] = {};
constinit u32 g_ssdt_length[kMaxSsdts] = {};
constinit u64 g_ssdt_count = 0;

[[noreturn]] void PanicAcpi(const char* message)
{
    core::Panic("acpi", message);
}

bool BytesEqual(const char* a, const char* b, u64 n)
{
    for (u64 i = 0; i < n; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
    }
    return true;
}

bool ChecksumOk(const void* p, u32 length)
{
    u8 sum = 0;
    const auto* bytes = static_cast<const u8*>(p);
    for (u32 i = 0; i < length; ++i)
    {
        sum = static_cast<u8>(sum + bytes[i]);
    }
    return sum == 0;
}

// Gate for the FADT-referenced DSDT, applied once the whole table is
// mapped: the same signature + checksum test every other consumed table
// (and every SSDT) passes before its bytes are trusted. `h->length` has
// already been bounded by AcpiTableLengthValid and mapped in full.
bool DsdtTableValid(const SdtHeader* h)
{
    return h != nullptr && h->length >= sizeof(SdtHeader) && BytesEqual(h->signature, "DSDT", 4) &&
           ChecksumOk(h, h->length);
}

// Tag walker that doesn't require any other helpers. We can't reuse the
// one in frame_allocator because it's file-local there; and duplicating a
// 15-line loop is cleaner than plumbing a shared iterator.
//
// Preference: take the "new" (v2+) ACPI tag over the "old" (v1) tag if
// both are present. GRUB provides both for compatibility, and an in-
// order first-match loop would pick whichever appeared first. Since the
// v1 RSDP reports revision = 0 and only the 32-bit RSDT address, using
// it on a v2+ machine means we walk the legacy RSDT instead of the
// authoritative XSDT — still works, but loses the 64-bit entry pointers
// the XSDT gives us.
const Rsdp* FindRsdpInMultiboot(uptr info_phys, usize* out_payload_len = nullptr)
{
    if (out_payload_len != nullptr)
    {
        *out_payload_len = 0;
    }
    // Prefer the kernel-owned snapshot captured by FrameAllocatorInit
    // (see kernel/mm/frame_allocator.h::MultibootInfoSnapshot). Every pointer
    // advance and tag length is bounds-checked against the bounded buffer size
    // before reading any Multiboot2 header or RSDP payload bytes.
    const void* snap = ::duetos::mm::MultibootInfoSnapshot();
    const u64 snap_size = ::duetos::mm::MultibootInfoSnapshotSize();
    if (snap != nullptr && snap_size < sizeof(mm::MultibootInfoHeader))
    {
        return nullptr;
    }
    if (snap == nullptr && info_phys == 0)
    {
        return nullptr;
    }
    const auto* info = snap != nullptr ? reinterpret_cast<const mm::MultibootInfoHeader*>(snap)
                                       : reinterpret_cast<const mm::MultibootInfoHeader*>(mm::PhysToVirt(info_phys));
    if (info == nullptr)
    {
        return nullptr;
    }
    const u32 hdr_total = info->total_size;
    if (hdr_total < sizeof(mm::MultibootInfoHeader))
    {
        return nullptr;
    }
    constexpr u64 kMaxFallbackMultibootBytes = 64ULL * 1024ULL;
    u64 bound_size = static_cast<u64>(hdr_total);
    if (snap != nullptr && snap_size < bound_size)
    {
        bound_size = snap_size;
    }
    if (snap == nullptr && bound_size > kMaxFallbackMultibootBytes)
    {
        return nullptr;
    }
    const uptr base = reinterpret_cast<uptr>(info);
    if (bound_size > (~uptr{0} - base))
    {
        return nullptr;
    }
    uptr cursor = base + sizeof(mm::MultibootInfoHeader);
    const uptr end = base + static_cast<uptr>(bound_size);

    const bool trace = core::SerialTraceEnabled();
    if (trace)
    {
        arch::SerialWrite("[acpi/rsdp-walk] source=");
        arch::SerialWrite(snap != nullptr ? "snapshot" : "phys-direct");
        arch::SerialWrite(" info_phys=");
        SerialWriteHex(info_phys);
        arch::SerialWrite(" total_size=");
        SerialWriteHex(bound_size);
        arch::SerialWrite("\n");
    }

    const Rsdp* old_rsdp = nullptr;
    const Rsdp* new_rsdp = nullptr;
    usize old_len = 0;
    usize new_len = 0;

    u32 tag_count = 0;
    while (end - cursor >= sizeof(mm::MultibootTagHeader))
    {
        const auto* tag = reinterpret_cast<const mm::MultibootTagHeader*>(cursor);
        const usize remaining = static_cast<usize>(end - cursor);
        if (trace)
        {
            arch::SerialWrite("[acpi/rsdp-walk]   tag type=");
            SerialWriteHex(tag->type);
            arch::SerialWrite(" size=");
            SerialWriteHex(tag->size);
            arch::SerialWrite("\n");
        }
        if (tag->size < sizeof(mm::MultibootTagHeader) || static_cast<usize>(tag->size) > remaining)
        {
            arch::SerialWrite("[acpi/rsdp-walk] aborting: malformed tag size\n");
            break;
        }
        if (tag->type == mm::kMultibootTagEnd)
        {
            break;
        }
        const usize payload_len = static_cast<usize>(tag->size) - sizeof(MbAcpiTag);
        if (tag->type == mm::kMultibootTagAcpiNew && new_rsdp == nullptr)
        {
            if (payload_len >= 36u)
            {
                new_rsdp = reinterpret_cast<const Rsdp*>(cursor + sizeof(MbAcpiTag));
                new_len = payload_len;
            }
        }
        else if (tag->type == mm::kMultibootTagAcpiOld && old_rsdp == nullptr)
        {
            if (payload_len >= 20u)
            {
                old_rsdp = reinterpret_cast<const Rsdp*>(cursor + sizeof(MbAcpiTag));
                old_len = payload_len;
            }
        }
        const u64 aligned = (static_cast<u64>(tag->size) + 7ULL) & ~7ULL;
        if (aligned > static_cast<u64>(remaining))
        {
            break;
        }
        cursor += static_cast<uptr>(aligned);
        if (++tag_count > 64)
        {
            arch::SerialWrite("[acpi/rsdp-walk] aborting: > 64 tags (probable corruption)\n");
            break;
        }
    }
    if (trace)
    {
        arch::SerialWrite("[acpi/rsdp-walk] done; new_rsdp=");
        SerialWriteHex(reinterpret_cast<uptr>(new_rsdp));
        arch::SerialWrite(" old_rsdp=");
        SerialWriteHex(reinterpret_cast<uptr>(old_rsdp));
        arch::SerialWrite("\n");
    }
    if (new_rsdp != nullptr)
    {
        if (out_payload_len != nullptr)
        {
            *out_payload_len = new_len;
        }
        return new_rsdp;
    }
    if (old_rsdp != nullptr)
    {
        if (out_payload_len != nullptr)
        {
            *out_payload_len = old_len;
        }
        return old_rsdp;
    }
    return nullptr;
}

// Map `len` bytes of ACPI physical memory and return a readable virtual
// pointer. ACPI tables can live anywhere in physical RAM: QEMU/OVMF parks
// them low (inside the 1 GiB direct map) so the fast PhysToVirt path is
// used; VirtualBox places the XSDT near the top of 2 GiB RAM, outside the
// direct map, so we fall back to an MMIO mapping. Mappings are cached by
// physical base (a handful of distinct ACPI pages) so the repeated XSDT
// walks across the ~6 FindTable calls don't exhaust the MMIO arena, and
// kept for the kernel's lifetime (matching the prior PhysToVirt-forever
// assumption — the DSDT/SSDT scanners reuse these addresses post-boot).
struct AcpiMapEntry
{
    u64 page_base;
    u64 mapped_bytes;
    void* base_virt;
};
constexpr u64 kMaxAcpiMaps = 32;
constinit AcpiMapEntry g_acpi_maps[kMaxAcpiMaps] = {};
constinit u64 g_acpi_map_count = 0;

// Non-panicking physical→virtual mapper for ACPI tables and structures.
// Uses the 1 GiB direct map when `[phys, phys + len)` fits cleanly;
// otherwise maps page-aligned spans through `mm::MapMmio` and caches
// them in `g_acpi_maps` so repeated probes (e.g. 36-byte header probe
// followed by full-table map, or FACS probe + full write) reuse the
// same mapping without leaking PTEs or MMIO VA space. Returns nullptr
// if the physical range is out of bounds (`>= kMaxPhysAddr`), overflows
// u64, exceeds `kMaxAcpiTableBytes`, or if `mm::MapMmio` fails.
void* AcpiTryMapPhys(u64 phys, u64 len)
{
    if (len == 0 || len > kMaxAcpiTableBytes || !AcpiPhysRangeValid(phys, len))
    {
        return nullptr;
    }
    if (AcpiDirectMapFits(phys, len, mm::kDirectMapBytes))
    {
        return mm::PhysToVirt(phys);
    }
    const u64 page_base = phys & ~kAmlPageMask;
    const u64 page_off = phys & kAmlPageMask;
    if (page_off > (~0ULL - len) || (page_off + len) > (~0ULL - kAmlPageMask))
    {
        return nullptr;
    }
    const u64 total_bytes = (page_off + len + kAmlPageMask) & ~kAmlPageMask;
    if (!AcpiPhysRangeValid(page_base, total_bytes))
    {
        return nullptr;
    }
    for (u64 i = 0; i < g_acpi_map_count; ++i)
    {
        const AcpiMapEntry& e = g_acpi_maps[i];
        if (page_base >= e.page_base && (page_base - e.page_base) <= e.mapped_bytes &&
            total_bytes <= (e.mapped_bytes - (page_base - e.page_base)))
        {
            return static_cast<u8*>(e.base_virt) + (phys - e.page_base);
        }
    }
    void* v = mm::MapMmio(page_base, total_bytes);
    if (v == nullptr)
    {
        return nullptr;
    }
    if (g_acpi_map_count < kMaxAcpiMaps)
    {
        g_acpi_maps[g_acpi_map_count++] = AcpiMapEntry{page_base, total_bytes, v};
    }
    return static_cast<u8*>(v) + page_off;
}

void* AcpiMapPhys(u64 phys, u64 len)
{
    if (len == 0 || len > kMaxAcpiTableBytes || !AcpiPhysRangeValid(phys, len))
    {
        PanicAcpi("ACPI table mapping length out of bounds");
    }
    void* v = AcpiTryMapPhys(phys, len);
    if (v == nullptr)
    {
        PanicAcpi("ACPI table mapping failed (MMIO arena exhausted)");
    }
    return v;
}

// Map the table at `phys`, or return nullptr when the address is null or
// unmappable or the header length is out of bounds. `out_header` (optional)
// gets the 36-byte header whenever that much can be read, so a caller can tell
// what an unusable table was meant to be. Mappings live for the kernel's
// lifetime. Silent: AcpiDiagDumpRoot logs every bad entry once per boot.
const SdtHeader* TryPhysToHeader(u64 phys, const SdtHeader** out_header = nullptr)
{
    if (out_header != nullptr)
    {
        *out_header = nullptr;
    }
    if (phys == 0)
    {
        return nullptr;
    }
    // Read the fixed 36-byte header first to learn the table length,
    // validate it, then ensure the whole table is mapped. AcpiTryMapPhys
    // picks the direct map or an MMIO fallback depending on where the
    // firmware placed the table.
    const auto* header = static_cast<const SdtHeader*>(AcpiTryMapPhys(phys, sizeof(SdtHeader)));
    if (out_header != nullptr)
    {
        *out_header = header;
    }
    if (header == nullptr || !AcpiTableLengthValid(header->length))
    {
        return nullptr;
    }
    return static_cast<const SdtHeader*>(AcpiTryMapPhys(phys, header->length));
}

// The table signature as printable text: firmware controls these bytes.
void SignatureText(const SdtHeader& header, char (&out)[5])
{
    for (u32 i = 0; i < 4; ++i)
    {
        const char c = header.signature[i];
        out[i] = (c >= ' ' && c <= '~') ? c : '.';
    }
    out[4] = '\0';
}

// Is the root-table entry `phys` a table with signature `sig4`? Every search
// over the XSDT / RSDT entries uses this: firmware ships null and stale
// entries, and one odd entry must not stop the boot while the tables we need
// are fine. The signature is compared before the length is trusted, so a
// malformed `sig4` table is Unusable, never "some other table". `*out` is set
// only for Found.
AcpiTableLookup MatchRootEntry(u64 phys, const char* sig4, const SdtHeader** out)
{
    const SdtHeader* header = nullptr;
    const SdtHeader* table = TryPhysToHeader(phys, &header);
    if (header == nullptr)
    {
        return phys == 0 ? AcpiTableLookup::Absent : AcpiTableLookup::Unreadable;
    }
    if (!BytesEqual(header->signature, sig4, 4))
    {
        return AcpiTableLookup::Absent;
    }
    if (table == nullptr)
    {
        char sig[5];
        SignatureText(*header, sig);
        KLOG_WARN_S("acpi", "table present but unusable (bad length or unmappable)", "sig", sig);
        return AcpiTableLookup::Unusable;
    }
    *out = table;
    return AcpiTableLookup::Found;
}

// Same for the root tables themselves (XSDT / RSDT): nothing can be found
// without them, so a bad one is fatal.
const SdtHeader* PhysToHeader(u64 phys)
{
    const SdtHeader* header = TryPhysToHeader(phys);
    if (header == nullptr)
    {
        PanicAcpi("ACPI root table address null, unmappable or with a bad length");
    }
    return header;
}

// XSDT entries are 8-byte physical pointers stored right after the
// 36-byte SdtHeader. 36 is u32-aligned but not u64-aligned, so a
// plain `reinterpret_cast<const u64*>` indexed read is a misaligned
// u64 load — UBSAN flags it as type-mismatch (it would also #GP on
// architectures stricter than x86). Read via byte-wise copy instead;
// every UBSAN type-mismatch report from acpi.cpp resolves once the
// five XSDT loops (FindTable's loop, FindAllSsdts's loop, and the
// SSDT cache walks) all go through this helper.
inline u64 XsdtEntryAt(const SdtHeader* xsdt, u64 i)
{
    const auto* bytes = reinterpret_cast<const u8*>(xsdt) + sizeof(SdtHeader) + i * sizeof(u64);
    u64 v = 0;
    for (u64 j = 0; j < sizeof(u64); ++j)
    {
        v |= static_cast<u64>(bytes[j]) << (j * 8);
    }
    return v;
}

// The RSDT's 32-bit counterpart of XsdtEntryAt. 36 IS u32-aligned, so this
// array is only misaligned when firmware places the table itself off a
// 4-byte boundary — which QEMU routinely does, landing the RSDT such that
// UBSAN reports `fault=misaligned ptr=0x...cd1 need-align=0x4 ty='const u32''
// 34 times on a normal boot.
//
// Note the claim above that the XSDT helper resolves "every UBSAN
// type-mismatch report from acpi.cpp" was not correct: it fixed the u64
// loads only, and the four RSDT loops kept dereferencing `const u32*`.
// Those are the reports that remained.
inline u32 RsdtEntryAt(const SdtHeader* rsdt, u64 i)
{
    const auto* bytes = reinterpret_cast<const u8*>(rsdt) + sizeof(SdtHeader) + i * sizeof(u32);
    u32 v = 0;
    for (u64 j = 0; j < sizeof(u32); ++j)
    {
        v |= static_cast<u32>(bytes[j]) << (j * 8);
    }
    return v;
}

const SdtHeader* FindTable(const Rsdp& rsdp, const char* sig4)
{
    // Prefer the XSDT (64-bit entry pointers) on ACPI 2.0+ firmware,
    // then fall back to the RSDT (32-bit pointers) — used on ACPI 1.0,
    // when no XSDT is present, OR when the XSDT is present but does not
    // list the requested table. The last case is real: VirtualBox ships
    // an incomplete XSDT (only FADT + SSDT) and lists the MADT and the
    // rest only in the legacy RSDT. The spec says the two tables should
    // agree; firmware in the wild does not always honour that.
    if (rsdp.revision >= 2 && rsdp.xsdt_address != 0)
    {
        const auto* xsdt = PhysToHeader(rsdp.xsdt_address);
        if (!BytesEqual(xsdt->signature, "XSDT", 4))
        {
            PanicAcpi("XSDT has bad signature");
        }
        if (!ChecksumOk(xsdt, xsdt->length))
        {
            PanicAcpi("XSDT checksum failed");
        }

        // Subtractive bound: a malformed XSDT with `length` less than
        // the header itself would wrap the subtraction to a huge u64
        // and the loop would walk hundreds of garbage bytes past the
        // table's end. The checksum guard above doesn't catch this —
        // a bad-length table can still sum to zero.
        const u64 count = (xsdt->length >= sizeof(SdtHeader)) ? (xsdt->length - sizeof(SdtHeader)) / sizeof(u64) : 0;
        for (u64 i = 0; i < count; ++i)
        {
            const SdtHeader* h = nullptr;
            if (MatchRootEntry(XsdtEntryAt(xsdt, i), sig4, &h) == AcpiTableLookup::Found)
            {
                return h;
            }
        }
        // Not found in the XSDT. Do NOT give up here — fall through to
        // the RSDT scan below (incomplete-XSDT firmware, see header
        // comment). A genuinely-absent table is reported by returning
        // nullptr only after both roots have been searched.
    }

    if (rsdp.rsdt_address == 0)
    {
        return nullptr;
    }
    const auto* rsdt = PhysToHeader(rsdp.rsdt_address);
    if (!BytesEqual(rsdt->signature, "RSDT", 4))
    {
        PanicAcpi("RSDT has bad signature");
    }
    if (!ChecksumOk(rsdt, rsdt->length))
    {
        PanicAcpi("RSDT checksum failed");
    }

    // Same underflow guard as the XSDT path above.
    const u64 count = (rsdt->length >= sizeof(SdtHeader)) ? (rsdt->length - sizeof(SdtHeader)) / sizeof(u32) : 0;
    for (u64 i = 0; i < count; ++i)
    {
        const SdtHeader* h = nullptr;
        if (MatchRootEntry(RsdtEntryAt(rsdt, i), sig4, &h) == AcpiTableLookup::Found)
        {
            return h;
        }
    }
    return nullptr;
}

// One-shot boot diagnostic: dump the RSDP + root system table + every
// entry's physical address and 4-char signature. WARN-level so it lands
// in a serial capture by default. Kept (gated by the once-at-boot call
// site) because non-QEMU firmware — VirtualBox, real UEFI — lays the
// ACPI tables out differently than the QEMU/OVMF path the parser was
// written against, and this is the cheapest way to see that layout when
// a table lookup fails on a machine we can't introspect any other way.
void AcpiDiagDumpRoot(const char* tag, u64 root_phys, bool entries_are_64bit)
{
    if (root_phys == 0)
    {
        KLOG_INFO_S("acpi", "diag root absent", "which", tag);
        return;
    }
    const auto* root = TryPhysToHeader(root_phys);
    if (root == nullptr)
    {
        KLOG_WARN_S("acpi", "diag root unreadable", "which", tag);
        return;
    }
    char rsig[5] = {root->signature[0], root->signature[1], root->signature[2], root->signature[3], 0};
    KLOG_INFO_S("acpi", "diag root which", "which", tag);
    KLOG_INFO_S("acpi", "diag root signature", "sig", rsig);
    KLOG_INFO_2V("acpi", "diag root phys/length", "phys", root_phys, "length", root->length);

    const u64 esz = entries_are_64bit ? sizeof(u64) : sizeof(u32);
    const u64 count = (root->length >= sizeof(SdtHeader)) ? (root->length - sizeof(SdtHeader)) / esz : 0;
    KLOG_INFO_V("acpi", "diag root entry count", count);
    for (u64 i = 0; i < count; ++i)
    {
        u64 ep = 0;
        if (entries_are_64bit)
        {
            ep = XsdtEntryAt(root, i);
        }
        else
        {
            ep = RsdtEntryAt(root, i);
        }
        // The searches skip a bad entry silently unless it is the table they
        // want, so this walk is where each one is reported.
        const SdtHeader* header = nullptr;
        const bool usable = TryPhysToHeader(ep, &header) != nullptr;
        if (header == nullptr)
        {
            KLOG_WARN_2V("acpi", "root entry null or unreadable; skipped", "idx", i, "phys", ep);
            continue;
        }
        char s[5];
        SignatureText(*header, s);
        if (!usable)
        {
            KLOG_WARN_2V("acpi", "root entry unusable; skipped", "phys", ep, "length", header->length);
            KLOG_WARN_S("acpi", "unusable root entry signature", "sig", s);
            continue;
        }
        KLOG_INFO_2V("acpi", "diag entry", "idx", i, "phys", ep);
        KLOG_INFO_S("acpi", "diag entry signature", "sig", s);
    }
}

void AcpiDiagDumpTables(const Rsdp& rsdp)
{
    KLOG_INFO_2V("acpi", "diag RSDP", "revision", rsdp.revision, "rsdt_address", rsdp.rsdt_address);
    KLOG_INFO_V("acpi", "diag RSDP xsdt_address", rsdp.xsdt_address);
    // Dump BOTH roots — VirtualBox ships an incomplete XSDT and the
    // MADT may live only in the RSDT (or vice versa), so we need to
    // see exactly what each one lists.
    if (rsdp.revision >= 2 && rsdp.xsdt_address != 0)
    {
        AcpiDiagDumpRoot("XSDT", rsdp.xsdt_address, /*entries_are_64bit=*/true);
    }
    AcpiDiagDumpRoot("RSDT", static_cast<u64>(rsdp.rsdt_address), /*entries_are_64bit=*/false);
}

void ParseMadt(const Madt& madt)
{
    g_lapic_address = madt.local_apic_addr;

    uptr cursor = reinterpret_cast<uptr>(&madt) + sizeof(Madt);
    const uptr end = reinterpret_cast<uptr>(&madt) + madt.header.length;

    while (cursor + sizeof(MadtEntryHeader) <= end)
    {
        const auto* h = reinterpret_cast<const MadtEntryHeader*>(cursor);
        if (h->length < sizeof(MadtEntryHeader))
        {
            PanicAcpi("MADT entry has zero length — malformed table");
        }
        // The loop guard only proved the 2-byte header fits. Each
        // per-type body (8+ bytes) is cast and fully dereferenced
        // below, so reject an entry whose declared length runs past
        // the table end before touching the body — a truncated final
        // entry in malformed firmware would otherwise read OOB.
        if (cursor + h->length > end)
        {
            PanicAcpi("MADT entry runs past table length — malformed table");
        }
        // The length fits the table but may still be shorter than the
        // typed body read below. Skip such an entry rather than read
        // its neighbour's bytes as an APIC ID or IOAPIC address.
        if (h->length < MadtEntryMinLength(h->type))
        {
            KLOG_WARN_V("acpi", "MADT entry shorter than its type's minimum length; skipped", h->type);
            cursor += h->length;
            continue;
        }

        switch (h->type)
        {
        case kMadtEntryLapic:
        {
            // Processor Local APIC (ACPI 1.0+). 8-byte body: processor
            // uid (u8), apic id (u8), flags (u32).
            struct [[gnu::packed]] Body
            {
                MadtEntryHeader header;
                u8 processor_uid;
                u8 apic_id;
                u32 flags;
            };
            const auto* e = reinterpret_cast<const Body*>(h);
            if (g_lapic_count >= kMaxCpus)
            {
                PanicAcpi("MADT lists more LAPICs than kMaxCpus");
            }
            g_lapics[g_lapic_count++] = LapicRecord{
                .processor_uid = e->processor_uid,
                .apic_id = e->apic_id,
                .enabled = (e->flags & kLapicFlagEnabled) != 0,
                .online_capable = (e->flags & kLapicFlagOnlineCapable) != 0,
                .is_x2apic = false,
            };
            break;
        }
        case kMadtEntryLocalX2Apic:
        {
            // Processor Local x2APIC (ACPI 4.0+). 16-byte body with
            // the 2-byte header; defined in ACPI 6.5 §5.2.12.12. Used
            // by firmware to enumerate logical CPUs whose APIC ID
            // exceeds 254 (the limit of the 8-bit field in type-0).
            // De-duplication against type-0: on most firmware that
            // emits type-9, the CPUs with ID < 255 still get a
            // type-0 entry, and the type-9 entry repeats them at
            // their wider ID. Rather than scanning the already-
            // populated table on every entry (quadratic), we accept
            // the duplication — the SMP bring-up code already
            // skips its own LAPIC ID via `bsp_apic_id` and dedupes
            // remaining entries by ID before bringing each AP up.
            const auto* e = reinterpret_cast<const MadtLocalX2Apic*>(h);
            // Intel sentinel for "unused slot" — refuse to register
            // a phantom CPU the scheduler would steer wakes at.
            if (e->apic_id == kX2ApicIdInvalid)
            {
                break;
            }
            if (g_lapic_count >= kMaxCpus)
            {
                // Don't panic — we may have already absorbed the
                // first kMaxCpus entries via type-0, and the type-9
                // duplicates of those would push us past the cap.
                // Log once and stop accepting x2APIC entries.
                KLOG_ONCE_WARN_V("acpi", "MADT x2APIC entries exceed kMaxCpus; dropping extras",
                                 static_cast<u64>(e->apic_id));
                break;
            }
            // Note: processor_uid is 32-bit in the type-9 entry,
            // but `LapicRecord::processor_uid` is u8 (UIDs in
            // current consumer firmware fit, and the field is
            // diagnostic-only). Narrow with a saturating cast so a
            // huge UID renders 0xFF instead of UB-via-truncation.
            const u8 narrow_uid = (e->processor_uid > 0xFFu) ? 0xFFu : static_cast<u8>(e->processor_uid);
            g_lapics[g_lapic_count++] = LapicRecord{
                .processor_uid = narrow_uid,
                .apic_id = e->apic_id,
                .enabled = (e->flags & kLapicFlagEnabled) != 0,
                .online_capable = (e->flags & kLapicFlagOnlineCapable) != 0,
                .is_x2apic = true,
            };
            break;
        }
        case kMadtEntryLocalX2ApicNmi:
        {
            // Local x2APIC NMI source (ACPI 4.0+). 12-byte body:
            // flags (u16), processor_uid (u32), LINT# (u8),
            // reserved[3]. We don't currently route NMI through a
            // LAPIC LINT — IOAPIC GSI is the only NMI source we
            // service — so accept the entry to keep the parser
            // happy on real firmware that lists one, but cache
            // nothing. Wire when a workload demands LAPIC-NMI.
            break;
        }
        case kMadtEntryIoApic:
        {
            const auto* e = reinterpret_cast<const MadtIoApic*>(h);
            if (g_ioapic_count >= kMaxIoapics)
            {
                PanicAcpi("MADT lists more IOAPICs than kMaxIoapics");
            }
            g_ioapics[g_ioapic_count++] = IoApicRecord{
                .id = e->id,
                .address = e->address,
                .gsi_base = e->gsi_base,
            };
            break;
        }
        case kMadtEntryIntSourceOverride:
        {
            const auto* e = reinterpret_cast<const MadtIntSourceOverride*>(h);
            if (g_override_count >= kMaxInterruptOverrides)
            {
                PanicAcpi("MADT lists more overrides than kMaxInterruptOverrides");
            }
            g_overrides[g_override_count++] = InterruptOverride{
                .bus = e->bus,
                .source = e->source,
                .gsi = e->gsi,
                .flags = e->flags,
            };
            break;
        }
        case kMadtEntryLapicAddrOverride:
        {
            const auto* e = reinterpret_cast<const MadtLapicAddrOverride*>(h);
            g_lapic_address = e->address;
            break;
        }
        default:
            // Type 0 (LAPIC) and 4 (LAPIC NMI) etc. are logged by
            // counting alone — we don't cache per-CPU info until
            // SMP AP bring-up needs it.
            break;
        }

        cursor += h->length;
    }
}

// A FADT port block as the kernel may use it: `port` when all `bytes` ports
// exist, else 0 ("absent", which every consumer already handles). The fields
// are 32 bits wide but ports are 16, and the consumers narrow them.
u32 FadtPortBlock(u32 port, u32 bytes, const char* which)
{
    if (port == 0)
    {
        return 0;
    }
    if (!AcpiIoPortSpanValid(port, bytes))
    {
        KLOG_WARN_S("acpi", "FADT port block outside I/O space; ignored", "block", which);
        return 0;
    }
    return port;
}

void ParseFadt(const Fadt& fadt)
{
    // Cross-validate the FADT body via the Rust decoder. The C++
    // packed-struct overlay below is what the cache actually
    // consumes; Rust runs first as a length / bounds gate so a
    // malformed FADT can't poison the kernel cache. The fields
    // are field-by-field cross-checked when both succeed.
    ::duetos::acpi::rust::DuetosAcpiFadt rust_fadt{};
    const bool rust_ok = ::duetos::acpi::rust::duetos_acpi_parse_fadt(reinterpret_cast<const u8*>(&fadt),
                                                                      fadt.header.length, &rust_fadt);
    if (rust_ok && rust_fadt.ok != 0)
    {
        if (rust_fadt.sci_int != fadt.sci_int || rust_fadt.dsdt != fadt.dsdt ||
            rust_fadt.pm1a_cnt_blk != fadt.pm1a_cnt_blk)
        {
            KLOG_WARN("acpi", "FADT Rust/C++ decoders disagreed — staying with C++ overlay");
        }
    }
    g_sci_vector = fadt.sci_int;
    const bool reset_reg_ok =
        fadt.reset_reg.address_space_id != kGenericAddrSpaceIo || AcpiIoPortSpanValid(fadt.reset_reg.address, 1);
    if (!reset_reg_ok)
    {
        KLOG_WARN("acpi", "FADT RESET_REG port outside I/O space; ACPI reset disabled");
    }
    if ((fadt.flags & kFadtFlagResetRegSup) != 0 && reset_reg_ok)
    {
        g_reset_supported = true;
        g_reset_reg = fadt.reset_reg;
        g_reset_value = fadt.reset_value;
    }
    // PM1 control is always accessed as one 16-bit register.
    g_pm1a_cnt = FadtPortBlock(fadt.pm1a_cnt_blk, 2, "PM1a_CNT");
    g_pm1b_cnt = FadtPortBlock(fadt.pm1b_cnt_blk, 2, "PM1b_CNT");
    g_pm1_cnt_len = fadt.pm1_cnt_len;
    // Resolve FACS (X_FIRMWARE_CTRL vs FIRMWARE_CTRL) and DSDT
    // (X_DSDT vs DSDT) per ACPI 6.5 §5.2.9 with strict FADT length
    // bounds checking so ACPI 1.0 / short FADTs never read OOB.
    const FadtResolvedPointers ptrs = ResolveFadtPointers(reinterpret_cast<const u8*>(&fadt), fadt.header.length);
    g_facs_address = ptrs.firmware_ctrl;
    if (ptrs.used_x_firmware_ctrl)
    {
        KLOG_INFO_V("acpi", "FADT resolved 64-bit X_FIRMWARE_CTRL", g_facs_address);
    }
    // The PM1 event block is a 16-bit status register followed, at half the
    // block length, by the 16-bit enable register (ACPI 6.5 4.8.3.1). A
    // shorter or odd length would put the enable write on top of the
    // write-1-to-clear status bits.
    if (fadt.pm1_evt_len >= 4 && (fadt.pm1_evt_len % 2) == 0)
    {
        g_pm1a_evt = FadtPortBlock(fadt.pm1a_evt_blk, fadt.pm1_evt_len, "PM1a_EVT");
        g_pm1b_evt = FadtPortBlock(fadt.pm1b_evt_blk, fadt.pm1_evt_len, "PM1b_EVT");
    }
    else if (fadt.pm1a_evt_blk != 0)
    {
        KLOG_WARN_V("acpi", "FADT PM1_EVT_LEN is not an even number >= 4; PM1 events disabled", fadt.pm1_evt_len);
    }
    g_pm1_evt_len = fadt.pm1_evt_len;
    if (fadt.gpe0_blk_len != 0)
    {
        g_gpe0_blk = FadtPortBlock(fadt.gpe0_blk, fadt.gpe0_blk_len, "GPE0");
    }
    g_gpe0_blk_len = fadt.gpe0_blk_len;
    if (fadt.gpe1_blk_len != 0)
    {
        g_gpe1_blk = FadtPortBlock(fadt.gpe1_blk, fadt.gpe1_blk_len, "GPE1");
    }
    g_gpe1_blk_len = fadt.gpe1_blk_len;
    g_gpe1_base = fadt.gpe1_base;
    g_smi_cmd = FadtPortBlock(fadt.smi_cmd, 1, "SMI_CMD");
    g_acpi_enable = fadt.acpi_enable;
    if (fadt.pm_tmr_blk != 0 && fadt.pm_tmr_len >= 4)
    {
        g_pm_tmr_blk = FadtPortBlock(fadt.pm_tmr_blk, 4, "PM_TMR");
        g_pm_tmr_32bit = (fadt.flags & kFadtFlagTmrValExt) != 0;
    }
    // Map the DSDT header safely via AcpiTryMapPhys (handles both
    // <1 GiB direct map and >=1 GiB / >4 GiB MMIO mapping) and fail
    // closed if the address is unmappable or has an invalid length.
    if (ptrs.dsdt != 0)
    {
        if (ptrs.used_x_dsdt)
        {
            KLOG_INFO_V("acpi", "FADT resolved 64-bit X_DSDT", ptrs.dsdt);
        }
        const auto* dsdt_probe = static_cast<const SdtHeader*>(AcpiTryMapPhys(ptrs.dsdt, sizeof(SdtHeader)));
        const auto* dsdt_full = (dsdt_probe != nullptr && AcpiTableLengthValid(dsdt_probe->length))
                                    ? static_cast<const SdtHeader*>(AcpiTryMapPhys(ptrs.dsdt, dsdt_probe->length))
                                    : nullptr;
        if (dsdt_full == nullptr)
        {
            KLOG_WARN_V("acpi", "FADT DSDT address unmappable or invalid length — DSDT unavailable", ptrs.dsdt);
        }
        else if (!DsdtTableValid(dsdt_full))
        {
            // Same policy as a corrupt SSDT: AmlInit and every DSDT
            // scanner would otherwise walk unverified bytes.
            KLOG_WARN_V("acpi", "FADT DSDT signature or checksum bad — DSDT ignored", ptrs.dsdt);
        }
        else
        {
            g_dsdt_address = ptrs.dsdt;
            g_dsdt_length = dsdt_full->length;
        }
    }
}

// Cache a single SSDT table entry. `phys` is the physical base
// (u32 or u64 per the XSDT / RSDT entry we came from); `length`
// comes from the table header we've already validated lives in
// the direct map. Bounded by kMaxSsdts; anything past that is
// logged and dropped (no firmware we target ships more).
void CacheSsdt(u64 phys, u32 length)
{
    if (g_ssdt_count >= kMaxSsdts)
    {
        core::Log(core::LogLevel::Warn, "acpi", "more SSDTs than cache capacity — truncating");
        return;
    }
    g_ssdt_address[g_ssdt_count] = phys;
    g_ssdt_length[g_ssdt_count] = length;
    ++g_ssdt_count;
}

// Walk the XSDT (or RSDT) again, collecting every "SSDT" entry
// into g_ssdt_*. `FindTable` returns on the first match; for
// SSDTs we need all of them, hence the duplicated walker. Cheap:
// tables are usually 5..15 entries.
void CollectSsdts(const Rsdp& rsdp)
{
    if (rsdp.revision >= 2 && rsdp.xsdt_address != 0)
    {
        const auto* xsdt = PhysToHeader(rsdp.xsdt_address);
        // Underflow guard: malformed firmware could ship `length <
        // sizeof(SdtHeader)`. Treat as zero entries.
        const u64 count = (xsdt->length >= sizeof(SdtHeader)) ? (xsdt->length - sizeof(SdtHeader)) / sizeof(u64) : 0;
        for (u64 i = 0; i < count; ++i)
        {
            const u64 entry = XsdtEntryAt(xsdt, i);
            const SdtHeader* h = nullptr;
            if (MatchRootEntry(entry, "SSDT", &h) == AcpiTableLookup::Found)
            {
                if (!ChecksumOk(h, h->length))
                {
                    // Every other ACPI table the kernel consumes is
                    // checksum-validated before use. SSDTs were
                    // skipping the check, so a corrupt SSDT would
                    // be cached and later read by AmlContainsName.
                    core::Log(core::LogLevel::Warn, "acpi", "SSDT checksum failed; skipping table");
                    continue;
                }
                CacheSsdt(entry, h->length);
            }
        }
        return;
    }
    const auto* rsdt = PhysToHeader(rsdp.rsdt_address);
    // Same underflow guard for the RSDT path.
    const u64 count = (rsdt->length >= sizeof(SdtHeader)) ? (rsdt->length - sizeof(SdtHeader)) / sizeof(u32) : 0;
    for (u64 i = 0; i < count; ++i)
    {
        const u32 entry = RsdtEntryAt(rsdt, i);
        const SdtHeader* h = nullptr;
        if (MatchRootEntry(entry, "SSDT", &h) == AcpiTableLookup::Found)
        {
            if (!ChecksumOk(h, h->length))
            {
                core::Log(core::LogLevel::Warn, "acpi", "SSDT checksum failed; skipping table");
                continue;
            }
            CacheSsdt(entry, h->length);
        }
    }
}

void ParseHpet(const HpetTable& hpet)
{
    // BaseAddress.address is the physical base of the 1 KiB HPET
    // MMIO block. We only honour system-memory space (the spec
    // allows I/O space but no hardware ships that way).
    if (hpet.base_address.address_space_id != kGenericAddrSpaceMemory)
    {
        return;
    }

    g_hpet_address = hpet.base_address.address;
    const u32 num = (hpet.event_timer_block_id & kHpetBlockIdNumTimMask) >> kHpetBlockIdNumTimShift;
    g_hpet_timer_count = static_cast<u8>(num + 1);
    g_hpet_counter_width = (hpet.event_timer_block_id & kHpetBlockIdCountSize64) != 0 ? 64 : 32;
}

void ParseMcfg(const McfgTable& mcfg)
{
    // Subtractive bound: a malformed firmware can ship a table whose
    // header.length is smaller than sizeof(McfgTable). The subtraction
    // below would then wrap to a huge u64 and the loop reads OOB. Pin
    // the underflow before it can wrap.
    if (mcfg.header.length < sizeof(McfgTable) + sizeof(McfgWireEntry))
    {
        KLOG_WARN_V("acpi", "MCFG truncated; header.length", mcfg.header.length);
        KBP_PROBE_V(::duetos::debug::ProbeId::kAcpiMcfgTruncated, mcfg.header.length);
        return;
    }

    g_mcfg_entry_count =
        AcpiParseMcfgEntries(reinterpret_cast<const u8*>(&mcfg), mcfg.header.length, g_mcfg_entries, kMaxMcfgEntries);
    g_mcfg_address = 0;
    g_mcfg_start_bus = 0;
    g_mcfg_end_bus = 0;

    // Populate segment-0 convenience cache (ordering isn't guaranteed).
    for (u32 i = 0; i < g_mcfg_entry_count; ++i)
    {
        if (g_mcfg_entries[i].segment_group == 0)
        {
            g_mcfg_address = g_mcfg_entries[i].base_address;
            g_mcfg_start_bus = g_mcfg_entries[i].start_bus;
            g_mcfg_end_bus = g_mcfg_entries[i].end_bus;
            break;
        }
    }
}

} // namespace

// Shared ACPI physical→virtual mapper. Thin named wrapper around the
// file-local AcpiMapPhys so other ACPI TUs (aml.cpp) resolve table
// addresses through the same direct-map / MapMmio fallback + cache
// instead of calling mm::PhysToVirt directly (which panics for the
// >1 GiB tables VirtualBox/real-UEFI firmware hands us). One source of
// truth for ACPI table mapping.
const void* AcpiMapTable(u64 phys, u64 len)
{
    return AcpiMapPhys(phys, len);
}

void AcpiInit(uptr multiboot_info_phys)
{
    KLOG_TRACE_SCOPE("acpi", "AcpiInit");
    KASSERT(multiboot_info_phys != 0, "acpi", "AcpiInit null multiboot info");

    // Structural step sentinels. Raw SerialWrite so they emit even
    // in a fault-loop context (klog could deadlock on the spinlock
    // we already hold, or its formatting could re-page-fault). A
    // clean boot adds ~13 short lines; a fault loop pins the last
    // line printed to the failing step.
    TraceStep("[acpi] step=enter\n");

    TraceStep("[acpi] step=find-rsdp\n");
    usize rsdp_payload_len = 0;
    const Rsdp* rsdp = FindRsdpInMultiboot(multiboot_info_phys, &rsdp_payload_len);
    if (rsdp == nullptr)
    {
        PanicAcpi("no ACPI RSDP tag in Multiboot2 info");
    }
    if (core::SerialTraceEnabled())
    {
        arch::SerialWrite("[acpi] step=rsdp-found rev=");
        SerialWriteHex(rsdp->revision);
        arch::SerialWrite("\n");
    }
    // Delegate signature + checksum validation to the Rust walker
    // (`duetos_acpi_parse_rsdp`) after bounding `raw_len` strictly to the
    // verified Multiboot2 ACPI tag payload length.
    {
        ::duetos::acpi::rust::DuetosAcpiRsdp validated{};
        usize raw_len = 0;
        if (!AcpiRsdpLengthForRust(reinterpret_cast<const u8*>(rsdp), rsdp_payload_len, &raw_len))
        {
            PanicAcpi("RSDP length exceeds Multiboot2 ACPI tag bounds");
        }
        if (!::duetos::acpi::rust::duetos_acpi_parse_rsdp(reinterpret_cast<const u8*>(rsdp), raw_len, &validated) ||
            validated.ok == 0)
        {
            PanicAcpi("RSDP failed Rust signature/checksum validation");
        }
    }
    TraceStep("[acpi] step=rsdp-validated\n");

    g_rsdp = rsdp;

    AcpiDiagDumpTables(*rsdp);
    TraceStep("[acpi] step=diag-dumped\n");

    const SdtHeader* madt_hdr = FindTable(*rsdp, "APIC");
    if (madt_hdr == nullptr)
    {
        PanicAcpi("MADT (APIC signature) not found in RSDT/XSDT");
    }
    TraceStep("[acpi] step=madt-found\n");
    if (!ChecksumOk(madt_hdr, madt_hdr->length))
    {
        PanicAcpi("MADT checksum failed");
    }
    TraceStep("[acpi] step=madt-checksummed\n");
    ParseMadt(*reinterpret_cast<const Madt*>(madt_hdr));
    TraceStep("[acpi] step=madt-parsed\n");

    // FADT is optional — a missing one leaves reset unsupported and
    // the SCI vector at the ACPI default (9). Every PC firmware we
    // target ships it, but we don't panic on absence the way MADT
    // does: nothing else in the kernel requires FADT today.
    //
    // A FADT shorter than our `Fadt` struct happens on legacy
    // ACPI 1.0 firmware (i440fx + older UEFI builds, some embedded
    // boards). Reading past the end of a short FADT into our struct
    // would deliver garbage to ParseFadt; treating "too short" as
    // "absent" is consistent with the optional-FADT contract above
    // — the reset register and SCI overrides simply stay at their
    // ACPI defaults, same as if no FADT at all were published.
    TraceStep("[acpi] step=find-fadt\n");
    const SdtHeader* fadt_hdr = FindTable(*rsdp, "FACP");
    if (fadt_hdr != nullptr)
    {
        if (fadt_hdr->length < sizeof(Fadt))
        {
            KLOG_WARN_2V("acpi", "FADT shorter than expected struct - skipping (legacy firmware?)", "fadt_len",
                         fadt_hdr->length, "want", sizeof(Fadt));
        }
        else if (!ChecksumOk(fadt_hdr, fadt_hdr->length))
        {
            KLOG_WARN("acpi", "FADT checksum failed; table ignored");
        }
        else
        {
            ParseFadt(*reinterpret_cast<const Fadt*>(fadt_hdr));
        }
    }
    TraceStep("[acpi] step=fadt-done\n");

    // HPET is optional — QEMU q35 provides it, older boards may
    // not. Missing is fine; a malformed one is logged and treated
    // as missing, like every other optional table: a firmware bug
    // in a table the kernel can run without must not stop the boot.
    TraceStep("[acpi] step=find-hpet\n");
    const SdtHeader* hpet_hdr = FindTable(*rsdp, "HPET");
    if (hpet_hdr != nullptr)
    {
        if (hpet_hdr->length < sizeof(HpetTable) || !ChecksumOk(hpet_hdr, hpet_hdr->length))
        {
            KLOG_WARN("acpi", "HPET table too short or checksum failed; table ignored");
        }
        else
        {
            ParseHpet(*reinterpret_cast<const HpetTable*>(hpet_hdr));
        }
    }
    TraceStep("[acpi] step=hpet-done\n");

    // DSDT was discovered via FADT.dsdt (above). SSDTs are
    // separate XSDT/RSDT entries — walk once more and cache
    // every one for the future AML interpreter. The interpreter
    // itself is deferred (see wiki/reference/Roadmap.md, "Battery
    // + ACPI suspend"), but surfacing the addresses at boot lets
    // follow-on slices land without re-walking.
    TraceStep("[acpi] step=collect-ssdts\n");
    CollectSsdts(*rsdp);
    TraceStep("[acpi] step=ssdts-collected\n");

    // MCFG is optional — QEMU q35 provides it, legacy platforms
    // without PCIe do not. PCI drivers use the cached base to enable
    // ECAM config access; missing means "fall back to port IO."
    TraceStep("[acpi] step=find-mcfg\n");
    const SdtHeader* mcfg_hdr = FindTable(*rsdp, "MCFG");
    if (mcfg_hdr != nullptr)
    {
        if (mcfg_hdr->length < sizeof(McfgTable) || !ChecksumOk(mcfg_hdr, mcfg_hdr->length))
        {
            KLOG_WARN("acpi", "MCFG table too short or checksum failed; table ignored");
        }
        else
        {
            ParseMcfg(*reinterpret_cast<const McfgTable*>(mcfg_hdr));
        }
    }
    TraceStep("[acpi] step=mcfg-done\n");

    // SRAT — optional. UMA-only firmware may omit it entirely; the
    // parser treats null + bad-checksum tables as "absent" without
    // panicking. Consumed by `cpu/topology.cpp` to assign cluster
    // IDs in the scheduler. ParseSrat doesn't reach into our file-
    // local types — it's a flat byte-walk in `acpi/srat.cpp`.
    TraceStep("[acpi] step=find-srat\n");
    const SdtHeader* srat_hdr = FindTable(*rsdp, "SRAT");
    TraceStep("[acpi] step=srat-init\n");
    srat::SratInit(srat_hdr);
    TraceStep("[acpi] step=srat-done\n");

    // SLIT — optional System Locality Distance Information Table.
    // Provides an N×N matrix of relative NUMA memory-access distances
    // consumed by `cpu/topology.cpp` and the scheduler's active load
    // balancer. Absence or corruption falls back cleanly to 10/20.
    TraceStep("[acpi] step=find-slit\n");
    const SdtHeader* slit_hdr = FindTable(*rsdp, "SLIT");
    TraceStep("[acpi] step=slit-init\n");
    slit::SlitInit(slit_hdr);
    TraceStep("[acpi] step=slit-done\n");

    // ECDT — optional Embedded Controller Boot Resources Table.
    // Validated by the Rust decoder; malformed tables log a warning
    // and leave g_ecdt_present=false so EC init falls back to
    // PNP0C09 _CRS or legacy 0x66/0x62.
    g_ecdt_present = false;
    g_ecdt_info = AcpiEcdtInfo{};
    const SdtHeader* ecdt_hdr = FindTable(*rsdp, "ECDT");
    if (ecdt_hdr != nullptr)
    {
        ::duetos::acpi::rust::DuetosAcpiEcdt parsed{};
        if (::duetos::acpi::rust::duetos_acpi_parse_ecdt(reinterpret_cast<const u8*>(ecdt_hdr), ecdt_hdr->length,
                                                         &parsed) &&
            parsed.ok != 0)
        {
            g_ecdt_present = true;
            g_ecdt_info.control_address = parsed.control_address;
            g_ecdt_info.data_address = parsed.data_address;
            g_ecdt_info.uid = parsed.uid;
            g_ecdt_info.control_space_id = parsed.control_space_id;
            g_ecdt_info.data_space_id = parsed.data_space_id;
            g_ecdt_info.gpe_bit = parsed.gpe_bit;
            for (u32 i = 0; i < sizeof(g_ecdt_info.ec_id); ++i)
                g_ecdt_info.ec_id[i] = parsed.ec_id[i];
            g_ecdt_info.ec_id[sizeof(g_ecdt_info.ec_id) - 1] = '\0';
        }
        else
        {
            KLOG_WARN("acpi", "ECDT table present but failed validation — ignoring");
        }
    }

    SerialWrite("[acpi] srat=");
    if (srat::SratPresent())
    {
        SerialWrite("present nodes=");
        SerialWriteHex(srat::SratNodeCount());
    }
    else
    {
        SerialWrite("absent");
    }
    SerialWrite("\n");

    SerialWrite("[acpi] slit=");
    if (slit::SlitPresent())
    {
        SerialWrite("present localities=");
        SerialWriteHex(slit::SlitLocalityCount());
    }
    else
    {
        SerialWrite("absent");
    }
    SerialWrite("\n");

    SerialWrite("[acpi] rsdp rev=");
    SerialWriteHex(rsdp->revision);
    SerialWrite(" lapic=");
    SerialWriteHex(g_lapic_address);
    SerialWrite(" ioapics=");
    SerialWriteHex(g_ioapic_count);
    SerialWrite(" overrides=");
    SerialWriteHex(g_override_count);
    SerialWrite(" cpus=");
    SerialWriteHex(g_lapic_count);
    SerialWrite("\n");

    SerialWrite("[acpi] sci_int=");
    SerialWriteHex(g_sci_vector);
    SerialWrite(" reset_reg=");
    if (g_reset_supported)
    {
        SerialWriteHex(g_reset_reg.address_space_id);
        SerialWrite(":");
        SerialWriteHex(g_reset_reg.address);
        SerialWrite(" val=");
        SerialWriteHex(g_reset_value);
    }
    else
    {
        SerialWrite("unsupported");
    }
    SerialWrite("\n");

    SerialWrite("[acpi] hpet=");
    if (g_hpet_address != 0)
    {
        SerialWriteHex(g_hpet_address);
        SerialWrite(" timers=");
        SerialWriteHex(g_hpet_timer_count);
        SerialWrite(" width=");
        SerialWriteHex(g_hpet_counter_width);
    }
    else
    {
        SerialWrite("absent");
    }
    SerialWrite("\n");

    SerialWrite("[acpi] mcfg=");
    if (g_mcfg_address != 0)
    {
        SerialWriteHex(g_mcfg_address);
        SerialWrite(" buses=");
        SerialWriteHex(g_mcfg_start_bus);
        SerialWrite("..");
        SerialWriteHex(g_mcfg_end_bus);
        SerialWrite(" entries=");
        SerialWriteHex(g_mcfg_entry_count);
    }
    else if (g_mcfg_entry_count > 0)
    {
        SerialWrite("present(no-seg0) entries=");
        SerialWriteHex(g_mcfg_entry_count);
    }
    else
    {
        SerialWrite("absent");
    }
    SerialWrite("\n");
    for (u32 i = 0; i < g_mcfg_entry_count; ++i)
    {
        if (g_mcfg_entry_count > 1 || g_mcfg_entries[i].segment_group != 0)
        {
            SerialWrite("  mcfg[");
            SerialWriteHex(i);
            SerialWrite("] seg=");
            SerialWriteHex(g_mcfg_entries[i].segment_group);
            SerialWrite(" base=");
            SerialWriteHex(g_mcfg_entries[i].base_address);
            SerialWrite(" buses=");
            SerialWriteHex(g_mcfg_entries[i].start_bus);
            SerialWrite("..");
            SerialWriteHex(g_mcfg_entries[i].end_bus);
            SerialWrite("\n");
        }
    }

    SerialWrite("[acpi] dsdt=");
    if (g_dsdt_address != 0)
    {
        SerialWriteHex(g_dsdt_address);
        SerialWrite(" length=");
        SerialWriteHex(g_dsdt_length);
    }
    else
    {
        SerialWrite("absent");
    }
    SerialWrite(" ssdts=");
    SerialWriteHex(g_ssdt_count);
    SerialWrite("\n");
    for (u64 i = 0; i < g_ssdt_count; ++i)
    {
        SerialWrite("  ssdt[");
        SerialWriteHex(i);
        SerialWrite("] addr=");
        SerialWriteHex(g_ssdt_address[i]);
        SerialWrite(" length=");
        SerialWriteHex(g_ssdt_length[i]);
        SerialWrite("\n");
    }

    for (u64 i = 0; i < g_lapic_count; ++i)
    {
        SerialWrite("  lapic[");
        SerialWriteHex(i);
        SerialWrite("] uid=");
        SerialWriteHex(g_lapics[i].processor_uid);
        SerialWrite(" apic_id=");
        SerialWriteHex(g_lapics[i].apic_id);
        SerialWrite(" enabled=");
        SerialWriteHex(g_lapics[i].enabled ? 1 : 0);
        SerialWrite("\n");
    }

    for (u64 i = 0; i < g_ioapic_count; ++i)
    {
        SerialWrite("  ioapic[");
        SerialWriteHex(i);
        SerialWrite("] id=");
        SerialWriteHex(g_ioapics[i].id);
        SerialWrite(" addr=");
        SerialWriteHex(g_ioapics[i].address);
        SerialWrite(" gsi_base=");
        SerialWriteHex(g_ioapics[i].gsi_base);
        SerialWrite("\n");
    }
    for (u64 i = 0; i < g_override_count; ++i)
    {
        SerialWrite("  override[");
        SerialWriteHex(i);
        SerialWrite("] isa=");
        SerialWriteHex(g_overrides[i].source);
        SerialWrite(" gsi=");
        SerialWriteHex(g_overrides[i].gsi);
        SerialWrite(" flags=");
        SerialWriteHex(g_overrides[i].flags);
        SerialWrite("\n");
    }
}

u64 LocalApicAddress()
{
    return g_lapic_address;
}

u64 IoApicCount()
{
    return g_ioapic_count;
}

const IoApicRecord& IoApic(u64 index)
{
    if (index >= g_ioapic_count)
    {
        PanicAcpi("IoApic(index) out of range");
    }
    return g_ioapics[index];
}

u32 IsaIrqToGsi(u8 isa_irq)
{
    for (u64 i = 0; i < g_override_count; ++i)
    {
        if (g_overrides[i].bus == 0 && g_overrides[i].source == isa_irq)
        {
            return g_overrides[i].gsi;
        }
    }
    return isa_irq; // ISA IRQ N → GSI N when unoverridden
}

u64 CpuCount()
{
    return g_lapic_count;
}

const LapicRecord& Lapic(u64 index)
{
    if (index >= g_lapic_count)
    {
        PanicAcpi("Lapic(index) out of range");
    }
    return g_lapics[index];
}

u16 IsaIrqFlags(u8 isa_irq)
{
    for (u64 i = 0; i < g_override_count; ++i)
    {
        if (g_overrides[i].bus == 0 && g_overrides[i].source == isa_irq)
        {
            return g_overrides[i].flags;
        }
    }
    return 0; // bus-default polarity + trigger
}

u16 SciVector()
{
    return g_sci_vector;
}

u64 HpetAddress()
{
    return g_hpet_address;
}

u8 HpetTimerCount()
{
    return g_hpet_timer_count;
}

u8 HpetCounterWidth()
{
    return g_hpet_counter_width;
}

u32 McfgEntryCount()
{
    return g_mcfg_entry_count;
}

McfgRecord McfgEntry(u32 idx)
{
    if (idx >= g_mcfg_entry_count)
    {
        return McfgRecord{};
    }
    return g_mcfg_entries[idx];
}

u64 McfgAddress()
{
    return g_mcfg_address;
}

u8 McfgStartBus()
{
    return g_mcfg_start_bus;
}

u8 McfgEndBus()
{
    return g_mcfg_end_bus;
}

bool AcpiEcdtGet(AcpiEcdtInfo* out)
{
    if (!g_ecdt_present || out == nullptr)
        return false;
    *out = g_ecdt_info;
    return true;
}

u64 DsdtAddress()
{
    return g_dsdt_address;
}

u32 DsdtLength()
{
    return g_dsdt_length;
}

u64 SsdtCount()
{
    return g_ssdt_count;
}

u64 SsdtAddress(u64 index)
{
    if (index >= g_ssdt_count)
        return 0;
    return g_ssdt_address[index];
}

u32 SsdtLength(u64 index)
{
    if (index >= g_ssdt_count)
        return 0;
    return g_ssdt_length[index];
}

namespace
{

// Scan a byte buffer for the 4-byte ASCII pattern `name4`.
// Linear, naive — tables are small (DSDT typically < 64 KB,
// SSDTs similar) so a 4-byte sliding compare is fine.
bool ContainsName4(const u8* buf, u32 len, const char* name4)
{
    if (len < 4)
        return false;
    for (u32 i = 0; i + 4 <= len; ++i)
    {
        if (buf[i] == u8(name4[0]) && buf[i + 1] == u8(name4[1]) && buf[i + 2] == u8(name4[2]) &&
            buf[i + 3] == u8(name4[3]))
            return true;
    }
    return false;
}

} // namespace

bool AmlContainsName(const char* name4)
{
    if (name4 == nullptr)
        return false;
    if (g_dsdt_address != 0 && g_dsdt_length > 0)
    {
        const auto* buf = static_cast<const u8*>(AcpiMapPhys(g_dsdt_address, g_dsdt_length));
        if (buf != nullptr && ContainsName4(buf, g_dsdt_length, name4))
            return true;
    }
    for (u64 i = 0; i < g_ssdt_count; ++i)
    {
        const auto* buf = static_cast<const u8*>(AcpiMapPhys(g_ssdt_address[i], g_ssdt_length[i]));
        if (buf != nullptr && ContainsName4(buf, g_ssdt_length[i], name4))
            return true;
    }
    return false;
}

bool AcpiReset()
{
    if (!g_reset_supported)
    {
        return false;
    }

    // Most PC firmware points RESET_REG at I/O port 0xCF9 with value
    // 0x06 (full reset, including chipset). QEMU q35 follows suit.
    // Memory-mapped reset is legal in the spec but unused in the
    // wild on x86 — add MapMmio when a real machine demands it.
    switch (g_reset_reg.address_space_id)
    {
    case kGenericAddrSpaceIo:
        arch::Outb(static_cast<u16>(g_reset_reg.address), g_reset_value);
        return true;
    case kGenericAddrSpaceMemory:
        // Intentional no-op pending an MMIO-reset host to test against.
        return false;
    default:
        return false;
    }
}

u32 Pm1aControlPort()
{
    return g_pm1a_cnt;
}

u32 Pm1bControlPort()
{
    return g_pm1b_cnt;
}

u32 Pm1aEventPort()
{
    return g_pm1a_evt;
}

u32 Pm1bEventPort()
{
    return g_pm1b_evt;
}

u8 Pm1EventLen()
{
    return g_pm1_evt_len;
}

u32 Gpe0Block()
{
    return g_gpe0_blk;
}

u8 Gpe0BlockLen()
{
    return g_gpe0_blk_len;
}

u32 Gpe1Block()
{
    return g_gpe1_blk;
}

u8 Gpe1BlockLen()
{
    return g_gpe1_blk_len;
}

u8 Gpe1Base()
{
    return g_gpe1_base;
}

u32 AcpiSmiCommandPort()
{
    return g_smi_cmd;
}

u8 AcpiEnableValue()
{
    return g_acpi_enable;
}

u32 PmTimerPort()
{
    return g_pm_tmr_blk;
}

bool PmTimerIs32Bit()
{
    return g_pm_tmr_32bit;
}

// Run the ACPI sleep-preparation control methods for `sleep_type`
// in spec order: `\_PTS` (Prepare To Sleep) then `\_GTS` (Going To
// Sleep). Both are optional and take the sleep type as Arg0; firmware
// uses them to quiesce devices / poke the EC / arm SMI before the
// SLP_TYP write. Missing methods are not an error (NotFound). Returns
// the count actually executed (for the diagnostic line). Idempotent
// only to the extent the firmware's own methods are.
u32 AcpiRunSleepPrep(u8 sleep_type)
{
    u32 ran = 0;
    AmlValue arg = AmlValue::Int(sleep_type);
    AmlValue r;
    if (AmlEvaluate("\\_PTS", &arg, 1, &r).has_value())
        ++ran;
    if (AmlEvaluate("\\_GTS", &arg, 1, &r).has_value())
        ++ran;
    KLOG_INFO_2V("acpi", "sleep-prep methods executed", "sleep_type", sleep_type, "ran", ran);
    return ran;
}

u64 FacsAddress()
{
    return g_facs_address;
}

// FACS field offsets, ACPI 6.4 §5.2.10. The FACS is NOT an SdtHeader
// table: no length-checksum pair to validate, only a signature and a
// self-declared length. Anything shorter than 64 bytes (the ACPI 1.0
// size) is a firmware bug and we refuse it rather than write into it.
constexpr u32 kFacsOffLength = 4;
constexpr u32 kFacsOffFirmwareWakingVector = 12;
constexpr u32 kFacsOffXFirmwareWakingVector = 24;
constexpr u32 kFacsOffVersion = 32;
constexpr u32 kFacsMinLength = 64;

bool AcpiSetWakingVector(u32 real_mode_entry_phys)
{
    if (g_facs_address == 0)
        return false;
    // The real-mode waking vector must be addressable as a 16-bit
    // CS:IP pair, i.e. below 1 MiB, and paragraph-aligned so firmware
    // can build the segment. Refuse anything else instead of writing
    // a vector the firmware will jump into and mis-decode.
    if (real_mode_entry_phys >= 0x100000 || (real_mode_entry_phys & 0xF) != 0)
        return false;

    // Map the header first via non-panicking AcpiTryMapPhys (handles
    // both <1 GiB direct map and >=1 GiB / >4 GiB X_FIRMWARE_CTRL
    // via cached MapMmio, failing closed on >52-bit PA or arena
    // exhaustion rather than panicking or dereferencing an unmapped
    // address).
    const auto* probe = static_cast<const u8*>(AcpiTryMapPhys(g_facs_address, kFacsMinLength));
    if (probe == nullptr)
    {
        KLOG_WARN_V("acpi", "FACS address could not be mapped — S3 unavailable", g_facs_address);
        return false;
    }
    if (probe[0] != 'F' || probe[1] != 'A' || probe[2] != 'C' || probe[3] != 'S')
    {
        KLOG_WARN("acpi", "FADT FIRMWARE_CTRL does not point at a FACS — S3 unavailable");
        return false;
    }
    u32 facs_len = 0;
    __builtin_memcpy(&facs_len, probe + kFacsOffLength, sizeof(facs_len));
    if (facs_len < kFacsMinLength || facs_len > kMaxAcpiTableBytes)
    {
        KLOG_WARN_V("acpi", "FACS length out of bounds — S3 unavailable", facs_len);
        return false;
    }

    // Re-map the full structure (hits the cached page mapping when
    // facs_len fits inside the already-mapped 4 KiB page).
    auto* facs = static_cast<u8*>(AcpiTryMapPhys(g_facs_address, facs_len));
    if (facs == nullptr)
    {
        KLOG_WARN_V("acpi", "FACS full mapping failed — S3 unavailable", g_facs_address);
        return false;
    }

    const u8 version = facs[kFacsOffVersion];
    // X_FIRMWARE_WAKING_VECTOR only exists from FACS version 1. When it
    // does, it MUST be zeroed: a non-zero X vector tells firmware to
    // resume in protected/long mode at that address instead of the
    // real-mode vector, and our trampoline is a real-mode entry.
    if (version >= 1 && facs_len >= kFacsOffXFirmwareWakingVector + 8)
    {
        const u64 zero = 0;
        __builtin_memcpy(facs + kFacsOffXFirmwareWakingVector, &zero, sizeof(zero));
    }
    __builtin_memcpy(facs + kFacsOffFirmwareWakingVector, &real_mode_entry_phys, sizeof(real_mode_entry_phys));

    // Read back. Firmware can map the FACS read-only or in a region
    // our own mapping got wrong; a silent no-op here would resume into
    // whatever stale vector the previous OS left, which is a jump to
    // arbitrary code. Verify or refuse.
    u32 readback = 0;
    __builtin_memcpy(&readback, facs + kFacsOffFirmwareWakingVector, sizeof(readback));
    if (readback != real_mode_entry_phys)
    {
        KLOG_WARN("acpi", "FACS waking-vector write did not stick — S3 unavailable");
        return false;
    }
    return true;
}

bool AcpiSleepTypeFor(u8 state, u8* slp_typa, u8* slp_typb)
{
    if (slp_typa == nullptr || slp_typb == nullptr || state > 5)
        return false;
    // "_S0" .. "_S5"; the AML namespace stores the padded 4-char form
    // ("_S3_") but AmlReadSleepPackage tries both spellings.
    char name[4] = {'_', 'S', static_cast<char>('0' + state), '\0'};
    if (::duetos::acpi::AmlReadSleepPackage(name, slp_typa, slp_typb))
        return true;

    // Refusal diagnostic. "No such sleep state" has two very different
    // causes and the caller cannot tell them apart from a bool:
    //   - firmware really does not declare the package (QEMU without
    //     `-global ICH9-LPC.disable_s3=0`, most hardware-reduced ACPI)
    //   - firmware declares it but our namespace walker did not index
    //     it, which is OUR bug
    // A raw substring scan of the AML separates the two. Debug-gated:
    // a platform that simply has no S3 must not log on every boot.
    const char padded[4] = {'_', 'S', static_cast<char>('0' + state), '_'};
    KLOG_DEBUG_V("acpi", "sleep package not in the namespace; raw AML contains the name?",
                 AmlContainsName(padded) ? 1u : 0u);
    return false;
}

void AcpiSleepWriteControl(u8 slp_typa, u8 slp_typb)
{
    // PM1 control register: bit 13 = SLP_EN (write-only, write 1 to
    // initiate the sleep transition), bits 10..12 = SLP_TYP.
    // Per ACPI §4.8.3.2.1.
    constexpr u16 kSlpEn = 1U << 13;
    const u16 pm1a_val = static_cast<u16>(((slp_typa & 0x7) << 10) | kSlpEn);
    const u16 pm1b_val = static_cast<u16>(((slp_typb & 0x7) << 10) | kSlpEn);
    // Write is 16-bit on every FADT we've seen (pm1_cnt_len == 2).
    arch::Outw(static_cast<u16>(g_pm1a_cnt), pm1a_val);
    if (g_pm1b_cnt != 0)
    {
        arch::Outw(static_cast<u16>(g_pm1b_cnt), pm1b_val);
    }
}

bool AcpiShutdown()
{
    u8 slp_typa = 0;
    u8 slp_typb = 0;
    if (!::duetos::acpi::AmlReadS5(&slp_typa, &slp_typb))
    {
        return false;
    }
    if (g_pm1a_cnt == 0)
    {
        return false;
    }
    // ACPI §7: the OS must execute `\_PTS(5)` (and legacy `\_GTS(5)`)
    // BEFORE writing SLP_TYP/SLP_EN. Many real laptops poke the EC /
    // arm SMI here and will NOT power off without it — this is the
    // step the pre-interpreter path could not perform. Empty/absent
    // on QEMU and most UEFI (pre-evaluated at firmware time), so this
    // is a no-op there and a correctness fix on real hardware.
    AcpiRunSleepPrep(5);

    AcpiSleepWriteControl(slp_typa, slp_typb);
    // If we're still executing, the transition didn't take
    // effect (real hardware requires the OS to have executed
    // _PTS, _GTS etc. first). Return false so the caller knows
    // to fall back to a harder method (reset, hlt loop, triple
    // fault).
    for (u32 i = 0; i < 1'000'000; ++i)
        asm volatile("pause" ::: "memory");
    return false;
}

void AcpiUnderflowSelfTest()
{
    // Save live MCFG state so the test is idempotent — running this
    // can't perturb a real PCIe ECAM cache primed by AcpiInit.
    const u64 saved_addr = g_mcfg_address;
    const u8 saved_start = g_mcfg_start_bus;
    const u8 saved_end = g_mcfg_end_bus;
    const u32 saved_mcfg_count = g_mcfg_entry_count;
    McfgRecord saved_mcfg_entries[kMaxMcfgEntries]{};
    for (u32 i = 0; i < saved_mcfg_count && i < kMaxMcfgEntries; ++i)
    {
        saved_mcfg_entries[i] = g_mcfg_entries[i];
    }

    // Force a deliberately-not-zero sentinel into g_mcfg_address so we
    // can prove ParseMcfg's early-return preserved it. (If the guard
    // regressed, the corrupt count loop would either trip a fault or
    // overwrite this value with whatever bytes lie past the synthetic
    // table.)
    g_mcfg_address = 0xDEADBEEFCAFEBABEULL;

    // Synthesize a malformed MCFG: header.length = sizeof(SdtHeader),
    // which is smaller than sizeof(McfgTable). The pre-fix code did
    // `entries_bytes = length - sizeof(McfgTable)` which underflows to
    // ~UINT64_MAX, then divides by sizeof(McfgEntry) and walks every
    // resulting "entry" — reading megabytes off the end of our buffer.
    McfgTable bogus = {};
    bogus.header.signature[0] = 'M';
    bogus.header.signature[1] = 'C';
    bogus.header.signature[2] = 'F';
    bogus.header.signature[3] = 'G';
    bogus.header.length = sizeof(SdtHeader); // < sizeof(McfgTable)
    bogus.header.revision = 1;

    ParseMcfg(bogus);

    if (g_mcfg_address != 0xDEADBEEFCAFEBABEULL)
    {
        core::Panic("acpi", "AcpiUnderflowSelfTest: ParseMcfg wrote past truncated header");
    }

    // Restore live state.
    g_mcfg_address = saved_addr;
    g_mcfg_start_bus = saved_start;
    g_mcfg_end_bus = saved_end;
    g_mcfg_entry_count = saved_mcfg_count;
    for (u32 i = 0; i < saved_mcfg_count && i < kMaxMcfgEntries; ++i)
    {
        g_mcfg_entries[i] = saved_mcfg_entries[i];
    }

    // Fast, deterministic boot check for FADT 64-bit X_FIRMWARE_CTRL /
    // X_DSDT resolution (ACPI 6.5 §5.2.9): verify ACPI 1.0 116-byte
    // legacy fallback, >4 GiB 64-bit overrides, zero-X fallback, and
    // strict partial-length bounds checks.
    {
        auto put_le32 = [](u8* p, u32 v)
        {
            p[0] = static_cast<u8>(v & 0xFFu);
            p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
            p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
            p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
        };
        auto put_le64 = [&](u8* p, u64 v)
        {
            put_le32(p, static_cast<u32>(v & 0xFFFFFFFFULL));
            put_le32(p + 4, static_cast<u32>((v >> 32u) & 0xFFFFFFFFULL));
        };

        // 1) ACPI 1.0 (116-byte) FADT: legacy 32-bit fields only.
        u8 v1_buf[kFadtMinAcpi1Length] = {};
        v1_buf[kFadtOffsetRevision] = 1u;
        put_le32(v1_buf + kFadtOffsetFirmwareCtrl, 0x000F1000u);
        put_le32(v1_buf + kFadtOffsetDsdt, 0x000F2000u);
        const FadtResolvedPointers r1 = ResolveFadtPointers(v1_buf, sizeof(v1_buf));
        if (!r1.valid || r1.firmware_ctrl != 0x000F1000ULL || r1.dsdt != 0x000F2000ULL || r1.used_x_firmware_ctrl ||
            r1.used_x_dsdt)
        {
            core::Panic("acpi", "AcpiUnderflowSelfTest: FADT v1 legacy resolution wrong");
        }

        // 2) ACPI 2.0+ (148-byte) FADT: >4 GiB X_FIRMWARE_CTRL & X_DSDT override legacy.
        u8 v2_buf[kFadtMinXDsdtLen] = {};
        v2_buf[kFadtOffsetRevision] = 6u;
        put_le32(v2_buf + kFadtOffsetFirmwareCtrl, 0x000F1000u);
        put_le32(v2_buf + kFadtOffsetDsdt, 0x000F2000u);
        put_le64(v2_buf + kFadtOffsetXFirmwareCtrl, 0x0000000180001000ULL);
        put_le64(v2_buf + kFadtOffsetXDsdt, 0x0000000240002000ULL);
        const FadtResolvedPointers r2 = ResolveFadtPointers(v2_buf, sizeof(v2_buf));
        if (!r2.valid || r2.firmware_ctrl != 0x0000000180001000ULL || r2.dsdt != 0x0000000240002000ULL ||
            !r2.used_x_firmware_ctrl || !r2.used_x_dsdt)
        {
            core::Panic("acpi", "AcpiUnderflowSelfTest: FADT 64-bit X_FIRMWARE_CTRL/X_DSDT override wrong");
        }

        // 3) Partial length 140: reads X_FIRMWARE_CTRL but falls back to legacy DSDT.
        const FadtResolvedPointers r_partial = ResolveFadtPointers(v2_buf, kFadtMinXFirmwareCtrlLen);
        if (!r_partial.valid || r_partial.firmware_ctrl != 0x0000000180001000ULL || !r_partial.used_x_firmware_ctrl ||
            r_partial.dsdt != 0x000F2000ULL || r_partial.used_x_dsdt)
        {
            core::Panic("acpi", "AcpiUnderflowSelfTest: FADT partial-length bounds check wrong");
        }

        // 4) Zero X_* falls back to legacy 32-bit fields.
        put_le64(v2_buf + kFadtOffsetXFirmwareCtrl, 0ULL);
        put_le64(v2_buf + kFadtOffsetXDsdt, 0ULL);
        const FadtResolvedPointers r_fb = ResolveFadtPointers(v2_buf, sizeof(v2_buf));
        if (!r_fb.valid || r_fb.firmware_ctrl != 0x000F1000ULL || r_fb.dsdt != 0x000F2000ULL ||
            r_fb.used_x_firmware_ctrl || r_fb.used_x_dsdt)
        {
            core::Panic("acpi", "AcpiUnderflowSelfTest: FADT zero-X fallback wrong");
        }
    }

    // DSDT gate: a well-formed synthetic DSDT passes; a wrong checksum
    // byte or a wrong signature is refused, like a corrupt SSDT.
    {
        alignas(8) u8 dsdt_buf[sizeof(SdtHeader) + 4] = {};
        auto* d = reinterpret_cast<SdtHeader*>(dsdt_buf);
        d->signature[0] = 'D';
        d->signature[1] = 'S';
        d->signature[2] = 'D';
        d->signature[3] = 'T';
        d->length = sizeof(dsdt_buf);
        d->revision = 2;
        dsdt_buf[sizeof(SdtHeader)] = 0x10; // AML ScopeOp — arbitrary body bytes
        dsdt_buf[sizeof(SdtHeader) + 1] = 0x05;
        u8 sum = 0;
        for (u8 b : dsdt_buf)
            sum = static_cast<u8>(sum + b);
        d->checksum = static_cast<u8>(0x100u - sum);
        if (!DsdtTableValid(d))
            core::Panic("acpi", "AcpiUnderflowSelfTest: well-formed DSDT refused");
        d->checksum = static_cast<u8>(d->checksum + 1u);
        if (DsdtTableValid(d))
            core::Panic("acpi", "AcpiUnderflowSelfTest: bad-checksum DSDT accepted");
        d->checksum = static_cast<u8>(d->checksum - 1u);
        d->signature[0] = 'S'; // "SSDT": checksum still balances after the swap below
        dsdt_buf[sizeof(SdtHeader) + 2] = static_cast<u8>(dsdt_buf[sizeof(SdtHeader) + 2] + ('D' - 'S'));
        if (DsdtTableValid(d))
            core::Panic("acpi", "AcpiUnderflowSelfTest: non-DSDT signature accepted as DSDT");
    }
    arch::SerialWrite("[acpi-test] dsdt signature/checksum gate PASS\n");

    arch::SerialWrite("[acpi-test] fadt 64-bit resolve PASS\n");
    arch::SerialWrite("[acpi-test] underflow guards PASS\n");
}

void AcpiSleepPrepSelfTest()
{
    // Synthetic _PTS-shaped body:
    //   Method(_,1) { If (LEqual(Arg0,5)) { Return(0xAB) } Return(0) }
    // This is the exact shape AcpiRunSleepPrep drives: a root method
    // taking the sleep-type as Arg0 with an If(LEqual(Arg0,5)) gate.
    // Running it on synthetic bytecode proves the mechanism without
    // powering the test VM off.
    static const u8 prog[] = {0xA0, 0x08, 0x93, 0x68, 0x0A, 0x05, 0xA4, 0x0A, 0xAB, 0xA4, 0x00};

    AmlValue a5 = AmlValue::Int(5);
    AmlValue a3 = AmlValue::Int(3);
    AmlValue r;

    if (!AmlEvaluateRaw(prog, sizeof(prog), &a5, 1, &r).has_value() || r.type != AmlType::Integer || r.integer != 0xAB)
        core::PanicWithValue("acpi/s5", "selftest: sleep-prep S5-gated path wrong", r.integer);
    if (!AmlEvaluateRaw(prog, sizeof(prog), &a3, 1, &r).has_value() || r.type != AmlType::Integer || r.integer != 0)
        core::PanicWithValue("acpi/s5", "selftest: sleep-prep non-S5 path wrong", r.integer);

    const bool has_pts = AmlNamespaceFind("\\_PTS") != nullptr;
    const bool has_gts = AmlNamespaceFind("\\_GTS") != nullptr;
    arch::SerialWrite("[acpi/s5] selftest PASS (sleep-prep arg-gating verified; firmware _PTS=");
    arch::SerialWrite(has_pts ? "present" : "absent");
    arch::SerialWrite(" _GTS=");
    arch::SerialWrite(has_gts ? "present" : "absent");
    arch::SerialWrite(")\n");
    KLOG_INFO_2V("acpi/s5", "selftest PASS", "_PTS", has_pts ? 1 : 0, "_GTS", has_gts ? 1 : 0);
}

// Boot-time self-test: synthesise a minimal MADT containing one
// Local x2APIC (type 9) entry with a wide APIC ID, one with the
// 0xFFFFFFFF sentinel (must be skipped), and one Local x2APIC
// NMI (type 10) entry (must parse without panicking). Save and
// restore the live `g_lapics` table around the call so the test
// is idempotent. The point is to prove the parser accepts the
// entry shapes — boots on dual-socket / >254-thread hardware will
// silently lose CPUs without these cases.
void AcpiMadtX2ApicSelfTest()
{
    // Snapshot live state.
    const auto saved_lapic_address = g_lapic_address;
    const u32 saved_count = g_lapic_count;
    LapicRecord saved_table[kMaxCpus];
    for (u32 i = 0; i < kMaxCpus && i < saved_count; ++i)
        saved_table[i] = g_lapics[i];

    // Reset to a known empty table so the synthetic entries land at
    // index 0..N-1 and we can validate by index.
    g_lapic_count = 0;

    // Build the synthetic MADT in a stack buffer. SdtHeader (36) +
    // local_apic_addr (4) + flags (4) + three sub-entries (16+16+12 = 44).
    constexpr u32 kBufBytes = sizeof(SdtHeader) + 8 + 16 + 16 + 12;
    alignas(8) u8 buf[kBufBytes] = {};
    auto* madt = reinterpret_cast<Madt*>(buf);
    madt->header.signature[0] = 'A';
    madt->header.signature[1] = 'P';
    madt->header.signature[2] = 'I';
    madt->header.signature[3] = 'C';
    madt->header.length = kBufBytes;
    madt->header.revision = 5;
    madt->local_apic_addr = 0xFEE00000u; // standard
    madt->flags = 0;

    uptr cursor = reinterpret_cast<uptr>(buf) + sizeof(Madt);
    // Entry 1: Local x2APIC, wide ID 0x12345678, enabled.
    {
        auto* e = reinterpret_cast<MadtLocalX2Apic*>(cursor);
        e->header.type = kMadtEntryLocalX2Apic;
        e->header.length = 16;
        e->reserved = 0;
        e->apic_id = 0x12345678u;
        e->flags = kLapicFlagEnabled;
        e->processor_uid = 0x40;
        cursor += e->header.length;
    }
    // Entry 2: Local x2APIC, sentinel ID — must be dropped.
    {
        auto* e = reinterpret_cast<MadtLocalX2Apic*>(cursor);
        e->header.type = kMadtEntryLocalX2Apic;
        e->header.length = 16;
        e->reserved = 0;
        e->apic_id = kX2ApicIdInvalid;
        e->flags = kLapicFlagEnabled;
        e->processor_uid = 0x41;
        cursor += e->header.length;
    }
    // Entry 3: Local x2APIC NMI — must not panic; we cache nothing.
    {
        struct [[gnu::packed]] X2ApicNmi
        {
            MadtEntryHeader header;
            u16 flags;
            u32 processor_uid;
            u8 lint;
            u8 reserved[3];
        };
        auto* e = reinterpret_cast<X2ApicNmi*>(cursor);
        e->header.type = kMadtEntryLocalX2ApicNmi;
        e->header.length = 12;
        e->flags = 0;
        e->processor_uid = 0xFFFFFFFFu; // applies to all CPUs
        e->lint = 1;
        cursor += e->header.length;
    }

    ParseMadt(*madt);

    // Validate: exactly one entry should have been registered (the
    // sentinel-id entry must be dropped; the NMI entry must register
    // nothing).
    if (g_lapic_count != 1u)
    {
        core::PanicWithValue("acpi/madt", "x2APIC selftest: unexpected lapic_count after parse",
                             static_cast<u64>(g_lapic_count));
    }
    if (g_lapics[0].apic_id != 0x12345678u)
    {
        core::PanicWithValue("acpi/madt", "x2APIC selftest: apic_id round-trip wrong",
                             static_cast<u64>(g_lapics[0].apic_id));
    }
    if (!g_lapics[0].is_x2apic)
    {
        core::Panic("acpi/madt", "x2APIC selftest: is_x2apic flag not set");
    }
    if (!g_lapics[0].enabled)
    {
        core::Panic("acpi/madt", "x2APIC selftest: enabled flag round-trip wrong");
    }

    // A type-1 (IOAPIC) entry that declares length 2 fits the table but
    // not its 12-byte body: ParseMadt must skip it rather than read the
    // next entry's bytes as an IOAPIC, and the well-formed IOAPIC after
    // it must still register.
    {
        const u64 saved_ioapic_count = g_ioapic_count;
        IoApicRecord saved_ioapics[kMaxIoapics];
        for (u64 i = 0; i < kMaxIoapics && i < saved_ioapic_count; ++i)
            saved_ioapics[i] = g_ioapics[i];
        g_ioapic_count = 0;

        constexpr u32 kShortBufBytes = sizeof(Madt) + 2 + sizeof(MadtIoApic);
        alignas(8) u8 sbuf[kShortBufBytes] = {};
        auto* sm = reinterpret_cast<Madt*>(sbuf);
        sm->header.signature[0] = 'A';
        sm->header.signature[1] = 'P';
        sm->header.signature[2] = 'I';
        sm->header.signature[3] = 'C';
        sm->header.length = kShortBufBytes;
        sm->local_apic_addr = 0xFEE00000u;
        auto* short_entry = reinterpret_cast<MadtEntryHeader*>(sbuf + sizeof(Madt));
        short_entry->type = kMadtEntryIoApic;
        short_entry->length = 2;
        auto* good = reinterpret_cast<MadtIoApic*>(sbuf + sizeof(Madt) + 2);
        good->header.type = kMadtEntryIoApic;
        good->header.length = sizeof(MadtIoApic);
        good->id = 7;
        good->address = 0xFEC01000u;
        good->gsi_base = 24;

        ParseMadt(*sm);
        const u64 parsed = g_ioapic_count;
        const bool good_ok =
            parsed == 1u && g_ioapics[0].id == 7 && g_ioapics[0].address == 0xFEC01000u && g_ioapics[0].gsi_base == 24u;

        g_ioapic_count = saved_ioapic_count;
        for (u64 i = 0; i < kMaxIoapics && i < saved_ioapic_count; ++i)
            g_ioapics[i] = saved_ioapics[i];
        if (!good_ok)
        {
            core::PanicWithValue("acpi/madt", "short-entry selftest: truncated IOAPIC entry was parsed",
                                 static_cast<u64>(parsed));
        }
    }

    // Restore live state. ParseMadt also rewrites the LAPIC base from
    // each synthetic table, so put the firmware value back too.
    g_lapic_address = saved_lapic_address;
    g_lapic_count = saved_count;
    for (u32 i = 0; i < kMaxCpus && i < saved_count; ++i)
        g_lapics[i] = saved_table[i];

    arch::SerialWrite("[acpi/madt-x2apic-selftest] PASS (x2apic, short-entry skip)\n");
}

AcpiTableLookup AcpiLookupTable(const char* sig4, u64* out_phys, u32* out_len)
{
    if (sig4 == nullptr || out_phys == nullptr || out_len == nullptr || g_rsdp == nullptr)
        return AcpiTableLookup::Absent;
    *out_phys = 0;
    *out_len = 0;

    // A usable table wins; otherwise the worst thing seen is the answer.
    AcpiTableLookup result = AcpiTableLookup::Absent;
    const auto visit = [&](u64 phys) -> bool
    {
        const SdtHeader* h = nullptr;
        const AcpiTableLookup match = MatchRootEntry(phys, sig4, &h);
        if (match == AcpiTableLookup::Found)
        {
            *out_phys = phys;
            *out_len = h->length;
            result = match;
            return true;
        }
        if (match == AcpiTableLookup::Unusable || result == AcpiTableLookup::Absent)
            result = match;
        return false;
    };

    // XSDT entry array carries 64-bit physical pointers — that's
    // what we surface to the caller, who then maps the region
    // itself via AcpiMapTable. Mirror FindTable's XSDT-then-RSDT
    // walk so a firmware that hides DMAR in the legacy RSDT (rare
    // but observed on hybrid pre-2.0 boards) is still discoverable.
    // A root table that fails its checksum may list anything.
    if (g_rsdp->revision >= 2 && g_rsdp->xsdt_address != 0)
    {
        const auto* xsdt = PhysToHeader(g_rsdp->xsdt_address);
        if (BytesEqual(xsdt->signature, "XSDT", 4) && ChecksumOk(xsdt, xsdt->length))
        {
            const u64 count = (xsdt->length - sizeof(SdtHeader)) / sizeof(u64);
            for (u64 i = 0; i < count; ++i)
            {
                if (visit(XsdtEntryAt(xsdt, i)))
                    return result;
            }
        }
        else
        {
            result = AcpiTableLookup::Unreadable;
        }
    }

    if (g_rsdp->rsdt_address == 0)
        return result;
    const auto* rsdt = PhysToHeader(g_rsdp->rsdt_address);
    if (!BytesEqual(rsdt->signature, "RSDT", 4) || !ChecksumOk(rsdt, rsdt->length))
        return result == AcpiTableLookup::Unusable ? result : AcpiTableLookup::Unreadable;
    const u64 count = (rsdt->length - sizeof(SdtHeader)) / sizeof(u32);
    for (u64 i = 0; i < count; ++i)
    {
        if (visit(RsdtEntryAt(rsdt, i)))
            return result;
    }
    return result;
}

bool AcpiFindTablePhys(const char* sig4, u64* out_phys, u32* out_len)
{
    return AcpiLookupTable(sig4, out_phys, out_len) == AcpiTableLookup::Found;
}

} // namespace duetos::acpi
