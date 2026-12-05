#pragma once

/*
 * DuetOS — shared versioned UEFI -> kernel boot handoff ABI.
 *
 * Standalone POD header with ZERO standard-library `#include`s so it
 * compiles identically in:
 *   - the `-nostdinc` PE32+ UEFI loader (`boot/uefi/`, MS x64 ABI),
 *   - the freestanding ELF64 kernel (`kernel/`, SysV ABI, `-Werror`),
 *   - hosted C++23 unit tests (Clang ASan/UBSan and MSVC `/W4 /WX`).
 *
 * All fields are naturally aligned with explicit sizing so no
 * compiler-specific packing attributes are required.
 */

namespace duetos::boot
{

using u8 = unsigned char;
using u16 = unsigned short;
using u32 = unsigned int;
using u64 = unsigned long long;

static_assert(sizeof(u8) == 1, "u8 must be 1 byte");
static_assert(sizeof(u16) == 2, "u16 must be 2 bytes");
static_assert(sizeof(u32) == 4, "u32 must be 4 bytes");
static_assert(sizeof(u64) == 8, "u64 must be 8 bytes");

// ---------------------------------------------------------------
// Magic & version constants.
// ---------------------------------------------------------------

// "DUETBOOT" little-endian — validates DuetosBootInfo::magic.
inline constexpr u64 kDuetosBootInfoMagic = 0x544F4F4254455544ULL;

// "DUEF" — passed in EDI to kernel_main on direct UEFI handoff.
// Deliberately distinct from Multiboot2 boot magic (0x36D76289U).
inline constexpr u32 kDuetosUefiBootMagic = 0x44554546U;

// Struct layout version for DuetosBootInfo.
inline constexpr u32 kDuetosBootInfoVersion = 1U;

// "EFIENTRY" little-endian — magic-tagged descriptor emitted by
// kernel/arch/x86_64/boot.S immediately after multiboot2_header_end
// so the UEFI loader can locate `entry_uefi` without parsing ELF
// symbol tables.
inline constexpr u64 kDuetosUefiEntryHeaderMagic = 0x5952544E45494645ULL;
inline constexpr u32 kDuetosUefiEntryHeaderVersion = 1U;

// ---------------------------------------------------------------
// Architectural / KASLR layout constants shared by loader & kernel.
// ---------------------------------------------------------------

inline constexpr u64 kKernelVirtualBase = 0xFFFFFFFF80000000ULL;
inline constexpr u64 kKernelLinkedMinPhys = 0x0000000000100000ULL; // 1 MiB
inline constexpr u64 kDirectMapLimitBytes = 0x0000000040000000ULL; // 1 GiB
inline constexpr u64 kMaxSynthesizedMbInfoBytes = 16384ULL;        // 16 KiB

// Physical KASLR window: 32 slots at 2 MiB granularity = 64 MiB window.
inline constexpr u64 kKaslrAlignment = 2ULL * 1024ULL * 1024ULL; // 2 MiB
inline constexpr u64 kKaslrSlotCount = 32ULL;                    // 32 slots
inline constexpr u64 kKaslrWindowBytes = kKaslrAlignment * kKaslrSlotCount;

// Feature / provenance bitmask for DuetosBootInfo::flags.
inline constexpr u32 kBootInfoFlagKaslrApplied = 1U << 0;
inline constexpr u32 kBootInfoFlagGopPresent = 1U << 1;
inline constexpr u32 kBootInfoFlagAcpiRsdpPresent = 1U << 2;
inline constexpr u32 kBootInfoFlagRdrandUsed = 1U << 3;

// ---------------------------------------------------------------
// Magic-tagged entry descriptor embedded in `.multiboot2` by boot.S.
// ---------------------------------------------------------------

struct DuetosUefiEntryHeader
{
    u64 magic;            // kDuetosUefiEntryHeaderMagic
    u32 version;          // kDuetosUefiEntryHeaderVersion (1)
    u32 header_size;      // sizeof(DuetosUefiEntryHeader) = 32
    u64 entry_uefi_virt;  // Higher-half VMA of `entry_uefi` in `.text`
    u64 kernel_virt_base; // kKernelVirtualBase (0xFFFFFFFF80000000)
};

static_assert(sizeof(DuetosUefiEntryHeader) == 32, "DuetosUefiEntryHeader must be 32 bytes");
static_assert(alignof(DuetosUefiEntryHeader) == 8, "DuetosUefiEntryHeader must be 8-byte aligned");

// ---------------------------------------------------------------
// Shared versioned handoff block constructed by BOOTX64.EFI in
// persistent loader memory (< 1 GiB, 1:1 mapped in both low identity
// and higher-half direct map) and passed in RSI to kernel_main.
// ---------------------------------------------------------------

struct DuetosBootInfo
{
    u64 magic;   // kDuetosBootInfoMagic
    u32 version; // kDuetosBootInfoVersion (1)
    u32 size;    // sizeof(DuetosBootInfo)

    // Physical KASLR relocation and loaded kernel extents.
    u64 kaslr_slide;            // 2 MiB-aligned slide in [0, kKaslrWindowBytes)
    u64 kernel_phys_base;       // Actual loaded physical start (= 1 MiB + kaslr_slide)
    u64 kernel_phys_end;        // Actual loaded physical end (exclusive, 4 KiB-aligned)
    u64 kernel_blob_phys_base;  // Optional embedded blob physical start (0 if absent)
    u64 kernel_blob_phys_end;   // Optional embedded blob physical end (0 if absent)
    u64 kernel_linked_end_phys; // 2 MiB-aligned upper bound of linked VA override window

    // Loader-allocated persistent block holding page tables, DuetosBootInfo,
    // and the synthesized Multiboot2 info buffer.
    u64 uefi_reserved_base;
    u64 uefi_reserved_end;

    // 4-level page-table root loaded into CR3 before jumping to entry_uefi.
    u64 pml4_phys;

    // Synthesized Multiboot2 info buffer (< 1 GiB, <= 16 KiB) carrying mmap,
    // optional GOP framebuffer, optional ACPI RSDP, EFI64 SystemTable, cmdline.
    u64 mb_info_phys;
    u64 mb_info_size;

    // Firmware discovery pointers (physical addresses, 0 if absent).
    u64 acpi_rsdp_phys;
    u64 efi_system_table_phys;

    // GOP linear framebuffer summary (zeroed when fb_present == 0).
    u64 fb_phys;
    u32 fb_width;
    u32 fb_height;
    u32 fb_pitch;
    u8 fb_bpp;
    u8 fb_red_pos;
    u8 fb_red_size;
    u8 fb_green_pos;
    u8 fb_green_size;
    u8 fb_blue_pos;
    u8 fb_blue_size;
    u8 fb_present;
    u8 _fb_pad[4];

    // Memory-map summary and provenance flags.
    u64 mmap_total_bytes; // Sum of usable (available) RAM bytes
    u32 mmap_entry_count; // Count of Multiboot2 mmap entries emitted
    u32 flags;            // kBootInfoFlag* bitmask
};

static_assert(sizeof(DuetosBootInfo) == 168, "DuetosBootInfo layout size must stay ABI-pinned");
static_assert(alignof(DuetosBootInfo) == 8, "DuetosBootInfo must be 8-byte aligned");

// ---------------------------------------------------------------
// Pure validation & KASLR slot helpers shared by loader, kernel,
// and host tests.
// ---------------------------------------------------------------

constexpr bool ValidateDuetosBootInfo(const DuetosBootInfo* info)
{
    if (info == nullptr)
    {
        return false;
    }
    if (info->magic != kDuetosBootInfoMagic)
    {
        return false;
    }
    if (info->version != kDuetosBootInfoVersion)
    {
        return false;
    }
    if (info->size < sizeof(DuetosBootInfo))
    {
        return false;
    }
    if ((info->kaslr_slide & (kKaslrAlignment - 1ULL)) != 0ULL)
    {
        return false;
    }
    if (info->kaslr_slide >= kKaslrWindowBytes)
    {
        return false;
    }
    if (info->kernel_phys_base < kKernelLinkedMinPhys)
    {
        return false;
    }
    if (info->kernel_phys_end <= info->kernel_phys_base || info->kernel_phys_end > kDirectMapLimitBytes)
    {
        return false;
    }
    if (info->kernel_blob_phys_end != 0ULL)
    {
        if (info->kernel_blob_phys_base < kKernelLinkedMinPhys ||
            info->kernel_blob_phys_end <= info->kernel_blob_phys_base ||
            info->kernel_blob_phys_end > kDirectMapLimitBytes)
        {
            return false;
        }
    }
    if (info->kernel_linked_end_phys != 0ULL)
    {
        if (info->kernel_linked_end_phys <= kKernelLinkedMinPhys ||
            (info->kernel_linked_end_phys & (kKaslrAlignment - 1ULL)) != 0ULL ||
            info->kernel_linked_end_phys > kDirectMapLimitBytes)
        {
            return false;
        }
    }
    if (info->uefi_reserved_base == 0ULL || info->uefi_reserved_end <= info->uefi_reserved_base ||
        info->uefi_reserved_end > kDirectMapLimitBytes)
    {
        return false;
    }
    if (info->pml4_phys == 0ULL || (info->pml4_phys & 0xFFFULL) != 0ULL || info->pml4_phys >= kDirectMapLimitBytes)
    {
        return false;
    }
    if (info->mb_info_phys == 0ULL || info->mb_info_size < 16ULL || info->mb_info_size > kMaxSynthesizedMbInfoBytes)
    {
        return false;
    }
    if (info->mb_info_phys > kDirectMapLimitBytes - info->mb_info_size)
    {
        return false;
    }
    return true;
}

constexpr bool ValidateDuetosUefiEntryHeader(const DuetosUefiEntryHeader* hdr)
{
    if (hdr == nullptr)
    {
        return false;
    }
    if (hdr->magic != kDuetosUefiEntryHeaderMagic)
    {
        return false;
    }
    if (hdr->version != kDuetosUefiEntryHeaderVersion)
    {
        return false;
    }
    if (hdr->header_size != sizeof(DuetosUefiEntryHeader))
    {
        return false;
    }
    if (hdr->kernel_virt_base != kKernelVirtualBase)
    {
        return false;
    }
    if (hdr->entry_uefi_virt < kKernelVirtualBase || hdr->entry_uefi_virt >= kKernelVirtualBase + kDirectMapLimitBytes)
    {
        return false;
    }
    return true;
}

/// Convert a slot index in [0, kKaslrSlotCount) to a 2 MiB-aligned slide.
constexpr u64 KaslrSlotToSlide(u64 slot)
{
    return (slot % kKaslrSlotCount) * kKaslrAlignment;
}

/// Deterministic probe order over all 32 slots in the 64 MiB window.
/// Probes the 31 non-zero slots starting from a uniform entropy-selected
/// slot in [1, 31], reserving slot 0 (unslid fallback) for attempt 31 so
/// a healthy boot always exercises a real non-zero KASLR slide while still
/// falling back gracefully if every slid slot collides with firmware memory.
constexpr u64 KaslrProbeSlotAtAttempt(u64 entropy, u64 attempt)
{
    if (attempt >= kKaslrSlotCount - 1ULL)
    {
        return 0ULL;
    }
    const u64 non_zero_slots = kKaslrSlotCount - 1ULL;
    const u64 start = entropy % non_zero_slots;
    return 1ULL + ((start + attempt) % non_zero_slots);
}

/// Probe up to kKaslrSlotCount candidate 2 MiB-aligned slots in the 64 MiB
/// window using `try_alloc(phys_base, span_bytes)`. Returns true and sets
/// `*out_slide` on the first slot that succeeds; false if all 32 slots fail.
template <typename TryAllocFn>
bool ProbeKaslrSlide(u64 entropy, u64 min_paddr, u64 span_bytes, u64 phys_ceiling, TryAllocFn&& try_alloc,
                     u64* out_slide)
{
    if (out_slide == nullptr || span_bytes == 0ULL)
    {
        return false;
    }
    for (u64 attempt = 0; attempt < kKaslrSlotCount; ++attempt)
    {
        const u64 slot = KaslrProbeSlotAtAttempt(entropy, attempt);
        const u64 slide = KaslrSlotToSlide(slot);
        if (slide > (~0ULL - min_paddr))
        {
            continue;
        }
        const u64 cand_base = min_paddr + slide;
        if (span_bytes > (~0ULL - cand_base))
        {
            continue;
        }
        const u64 cand_end = cand_base + span_bytes;
        if (cand_end > phys_ceiling)
        {
            continue;
        }
        if (try_alloc(cand_base, span_bytes))
        {
            *out_slide = slide;
            return true;
        }
    }
    return false;
}

} // namespace duetos::boot
