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
inline constexpr u32 kBootInfoFlagGopAbove4G = 1U << 4;
inline constexpr u32 kBootInfoFlagLoadOptionsCmdline = 1U << 5;
inline constexpr u32 kBootInfoFlagGopModeSwitched = 1U << 6;

// Framebuffer pixel-format summary stored in DuetosBootInfo::fb_pixel_format.
inline constexpr u8 kBootFbPixelFormatUnknown = 0U;
inline constexpr u8 kBootFbPixelFormatBgrx = 1U;
inline constexpr u8 kBootFbPixelFormatRgbx = 2U;
inline constexpr u8 kBootFbPixelFormatBitMask = 3U;

// 64-bit GOP aperture & UEFI cmdline limits shared by loader and host tests.
inline constexpr u64 kFourGiB = 0x0000000100000000ULL;
inline constexpr u64 kGopMaxMapBytes = 512ULL * 1024ULL * 1024ULL;
inline constexpr u64 kGopMaxCanonicalLowAddr = 0x0000800000000000ULL; // 128 TiB (PML4[0..255])
inline constexpr u32 kGopPreferredMaxWidth = 3840U;
inline constexpr u32 kGopPreferredMaxHeight = 2160U;
inline constexpr u32 kMaxUefiCmdlineBytes = 512U;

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
    u8 fb_pixel_format; // kBootFbPixelFormat*
    u8 _fb_pad[3];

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
    if (info->fb_present != 0U)
    {
        if (info->fb_phys == 0ULL || info->fb_width == 0U || info->fb_height == 0U)
        {
            return false;
        }
        if (info->fb_bpp != 24U && info->fb_bpp != 32U)
        {
            return false;
        }
        const u64 bytes_per_pixel = static_cast<u64>(info->fb_bpp / 8U);
        const u64 min_pitch = static_cast<u64>(info->fb_width) * bytes_per_pixel;
        if (static_cast<u64>(info->fb_pitch) < min_pitch)
        {
            return false;
        }
        if (info->fb_bpp == 32U && (info->fb_pitch & 3U) != 0U)
        {
            return false;
        }
        if (static_cast<u64>(info->fb_pitch) > (~0ULL / static_cast<u64>(info->fb_height)))
        {
            return false;
        }
        const u64 fb_bytes = static_cast<u64>(info->fb_pitch) * static_cast<u64>(info->fb_height);
        if (fb_bytes == 0ULL || fb_bytes > (~0ULL - info->fb_phys))
        {
            return false;
        }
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

// ---------------------------------------------------------------
// Pure GOP pixel-mask, >4 GiB aperture, mode-selection, and UEFI
// LoadOptions UTF-16LE -> ASCII helpers shared by BOOTX64.EFI and
// host unit tests.
// ---------------------------------------------------------------

struct GopBitMaskChannel
{
    u8 pos;
    u8 size;
    bool valid;
};

/// Decode a single contiguous 32-bit EFI_PIXEL_BITMASK channel into
/// `(pos, size)`. Rejects zero or non-contiguous bitmasks.
constexpr GopBitMaskChannel DecodeGopChannelMask(u32 mask)
{
    if (mask == 0U)
    {
        return {0U, 0U, false};
    }
    u8 pos = 0U;
    while ((mask & 1U) == 0U)
    {
        mask >>= 1;
        ++pos;
    }
    u8 size = 0U;
    while ((mask & 1U) != 0U)
    {
        mask >>= 1;
        ++size;
    }
    if (mask != 0U)
    {
        return {0U, 0U, false}; // non-contiguous mask
    }
    return {pos, size, true};
}

struct GopPixelLayout
{
    bool valid;
    u8 bpp;
    u8 red_pos;
    u8 red_size;
    u8 green_pos;
    u8 green_size;
    u8 blue_pos;
    u8 blue_size;
    u8 format_tag; // kBootFbPixelFormat*
};

/// Classify an EFI_GRAPHICS_PIXEL_FORMAT + optional EFI_PIXEL_BITMASK into
/// exact Multiboot2/DuetosBootInfo channel shifts, sizes, and bpp.
/// `efi_pixel_format`: 0=RGBX, 1=BGRX, 2=BitMask, 3=BltOnly (rejected).
constexpr GopPixelLayout ClassifyGopPixelFormat(u32 efi_pixel_format, u32 red_mask, u32 green_mask, u32 blue_mask,
                                                u32 reserved_mask, u64 fb_size_hint = 0ULL, u64 min_32bpp_bytes = 0ULL)
{
    if (efi_pixel_format == 0U)
    {
        // PixelRedGreenBlueReserved8BitPerColor
        return {true, 32U, 0U, 8U, 8U, 8U, 16U, 8U, kBootFbPixelFormatRgbx};
    }
    if (efi_pixel_format == 1U)
    {
        // PixelBlueGreenRedReserved8BitPerColor
        return {true, 32U, 16U, 8U, 8U, 8U, 0U, 8U, kBootFbPixelFormatBgrx};
    }
    if (efi_pixel_format == 2U)
    {
        // PixelBitMask
        const GopBitMaskChannel r = DecodeGopChannelMask(red_mask);
        const GopBitMaskChannel g = DecodeGopChannelMask(green_mask);
        const GopBitMaskChannel b = DecodeGopChannelMask(blue_mask);
        if (!r.valid || !g.valid || !b.valid)
        {
            return {};
        }
        if ((red_mask & green_mask) != 0U || (red_mask & blue_mask) != 0U || (green_mask & blue_mask) != 0U)
        {
            return {};
        }
        const u32 all_masks = red_mask | green_mask | blue_mask | reserved_mask;
        u8 bpp = 32U;
        if ((all_masks & 0xFF000000U) == 0U && fb_size_hint != 0ULL && min_32bpp_bytes != 0ULL &&
            fb_size_hint < min_32bpp_bytes)
        {
            bpp = 24U;
        }
        u8 tag = kBootFbPixelFormatBitMask;
        if (bpp == 32U && r.pos == 16U && r.size == 8U && g.pos == 8U && g.size == 8U && b.pos == 0U && b.size == 8U)
        {
            tag = kBootFbPixelFormatBgrx;
        }
        else if (bpp == 32U && r.pos == 0U && r.size == 8U && g.pos == 8U && g.size == 8U && b.pos == 16U &&
                 b.size == 8U)
        {
            tag = kBootFbPixelFormatRgbx;
        }
        return {true, bpp, r.pos, r.size, g.pos, g.size, b.pos, b.size, tag};
    }
    return {};
}

struct GopAperturePlan
{
    bool valid;
    bool above_4gib;
    bool needs_high_map;
    u64 fb_phys;
    u64 fb_bytes;
    u64 map_aligned_base;
    u64 map_aligned_end;
    u32 page_count_2m;
    u32 pd_span_count;
    u32 pdpt_span_count;
};

/// Compute overflow-safe 64-bit GOP framebuffer extents and 2 MiB-aligned
/// identity-mapping requirements (including >4 GiB 64-bit Resizable BAR /
/// Above-4G Decoding addresses up to the 128 TiB canonical low ceiling).
constexpr GopAperturePlan ComputeGopAperturePlan(u64 fb_phys, u32 width, u32 height, u32 pitch, u8 bpp,
                                                 u64 reported_fb_size)
{
    GopAperturePlan plan{};
    if (fb_phys == 0ULL || width == 0U || height == 0U || (bpp != 24U && bpp != 32U))
    {
        return plan;
    }
    const u64 bytes_per_pixel = static_cast<u64>(bpp / 8U);
    const u64 min_pitch = static_cast<u64>(width) * bytes_per_pixel;
    if (static_cast<u64>(pitch) < min_pitch)
    {
        return plan;
    }
    if (bpp == 32U && (pitch & 3U) != 0U)
    {
        return plan;
    }
    if (static_cast<u64>(pitch) > (~0ULL / static_cast<u64>(height)))
    {
        return plan;
    }
    const u64 fb_bytes = static_cast<u64>(pitch) * static_cast<u64>(height);
    if (fb_bytes == 0ULL || fb_bytes > kGopMaxMapBytes)
    {
        return plan;
    }
    if (reported_fb_size != 0ULL && fb_bytes > reported_fb_size)
    {
        return plan;
    }
    if (fb_bytes > (~0ULL - fb_phys))
    {
        return plan;
    }
    const u64 fb_end = fb_phys + fb_bytes;
    const u64 align_mask = kKaslrAlignment - 1ULL;
    if (fb_end > (~0ULL - align_mask))
    {
        return plan;
    }
    const u64 aligned_end = (fb_end + align_mask) & ~align_mask;
    const bool above_4gib = (fb_phys >= kFourGiB) || (fb_end > kFourGiB);
    const bool needs_high_map = (fb_end > kFourGiB);

    const u64 high_start = (needs_high_map && fb_phys < kFourGiB) ? kFourGiB : fb_phys;
    const u64 aligned_base = high_start & ~align_mask;
    if (aligned_base >= aligned_end || aligned_end > kGopMaxCanonicalLowAddr)
    {
        return plan;
    }

    const u64 pd_first = aligned_base >> 30;
    const u64 pd_last = (aligned_end - 1ULL) >> 30;
    const u64 pd_span = (pd_last - pd_first) + 1ULL;
    const u64 pml4_first = aligned_base >> 39;
    const u64 pml4_last = (aligned_end - 1ULL) >> 39;
    const u64 pdpt_span = (pml4_last - pml4_first) + 1ULL;
    if (pd_span > 2ULL || pdpt_span > 2ULL)
    {
        return plan;
    }

    plan.valid = true;
    plan.above_4gib = above_4gib;
    plan.needs_high_map = needs_high_map;
    plan.fb_phys = fb_phys;
    plan.fb_bytes = fb_bytes;
    plan.map_aligned_base = aligned_base;
    plan.map_aligned_end = aligned_end;
    plan.page_count_2m = static_cast<u32>((aligned_end - aligned_base) / kKaslrAlignment);
    plan.pd_span_count = static_cast<u32>(pd_span);
    plan.pdpt_span_count = static_cast<u32>(pdpt_span);
    return plan;
}

/// Rank a GOP `QueryMode` candidate for linear 32-bpp framebuffer selection.
/// Returns 0 if the mode is unusable (`PixelBltOnly`, invalid mask, zero
/// geometry, scanline overflow, or >512 MiB). Otherwise returns a monotonic
/// score preferring: (1) <= 3840x2160 linear 32bpp, (2) >= 640x480, (3) larger
/// pixel area (native panel), (4) BGRX > RGBX > BitMask on tie.
constexpr u64 ScoreGopModeCandidate(u32 width, u32 height, u32 pixels_per_scanline, u32 efi_pixel_format, u32 red_mask,
                                    u32 green_mask, u32 blue_mask, u32 reserved_mask)
{
    if (width == 0U || height == 0U || pixels_per_scanline < width)
    {
        return 0ULL;
    }
    const GopPixelLayout layout =
        ClassifyGopPixelFormat(efi_pixel_format, red_mask, green_mask, blue_mask, reserved_mask);
    if (!layout.valid || layout.bpp != 32U)
    {
        return 0ULL;
    }
    if (pixels_per_scanline > (0xFFFFFFFFU / 4U))
    {
        return 0ULL;
    }
    const u64 pitch = static_cast<u64>(pixels_per_scanline) * 4ULL;
    if (pitch > (~0ULL / static_cast<u64>(height)))
    {
        return 0ULL;
    }
    const u64 bytes = pitch * static_cast<u64>(height);
    if (bytes == 0ULL || bytes > kGopMaxMapBytes)
    {
        return 0ULL;
    }

    const u64 area = static_cast<u64>(width) * static_cast<u64>(height);
    // Cap area contribution to 48 bits so shifting never collides with tier bits.
    const u64 bounded_area = (area > 0x0000FFFFFFFFFFFFULL) ? 0x0000FFFFFFFFFFFFULL : area;
    u64 score = bounded_area << 4;
    if (width <= kGopPreferredMaxWidth && height <= kGopPreferredMaxHeight)
    {
        score |= (1ULL << 60);
    }
    if (width >= 640U && height >= 480U)
    {
        score |= (1ULL << 59);
    }
    if (layout.format_tag == kBootFbPixelFormatBgrx)
    {
        score |= 3ULL;
    }
    else if (layout.format_tag == kBootFbPixelFormatRgbx)
    {
        score |= 2ULL;
    }
    else
    {
        score |= 1ULL;
    }
    return score;
}

/// Convert UEFI `LoadedImage->LoadOptions` (UTF-16LE byte buffer) into a
/// bounded, whitespace-trimmed, NUL-terminated ASCII command line.
/// Returns the resulting ASCII length (0 when absent, empty, or whitespace-only).
constexpr u32 ConvertUefiLoadOptionsToAscii(const u16* opts, u32 byte_len, char* out, u32 out_cap)
{
    if (out != nullptr && out_cap > 0U)
    {
        out[0] = '\0';
    }
    if (opts == nullptr || byte_len < 2U || out == nullptr || out_cap < 2U)
    {
        return 0U;
    }

    const u32 unit_count = byte_len / 2U;
    u32 idx = 0U;
    if (unit_count > 0U && opts[0] == 0xFEFFU)
    {
        idx = 1U; // skip UTF-16LE BOM
    }

    u32 written = 0U;
    bool prev_space = true; // strips leading whitespace
    for (; idx < unit_count && written + 1U < out_cap; ++idx)
    {
        const u16 ch = opts[idx];
        if (ch == 0U)
        {
            break;
        }
        if (ch == 0x0020U || ch == 0x0009U || ch == 0x000DU || ch == 0x000AU)
        {
            if (!prev_space)
            {
                out[written++] = ' ';
                prev_space = true;
            }
            continue;
        }
        if (ch >= 0x0021U && ch <= 0x007EU)
        {
            out[written++] = static_cast<char>(ch);
            prev_space = false;
        }
    }

    while (written > 0U && out[written - 1U] == ' ')
    {
        --written;
    }
    out[written] = '\0';
    return written;
}

} // namespace duetos::boot
