#pragma once

#include "util/types.h"

/*
 * DuetOS — ACPI FADT 64-bit pointer resolution & AML SystemMemory planning.
 *
 * Pure, freestanding, host-testable helpers shared by:
 *   - kernel/acpi/acpi.cpp     (FADT X_FIRMWARE_CTRL / X_DSDT resolution)
 *   - kernel/acpi/aml_eval.cpp (SystemMemory access validation, page planning,
 *                               bounded LRU MMIO page cache, and volatile I/O)
 *
 * No kernel globals, no page-table calls, no inline assembly — safe to include
 * from both the freestanding kernel image and Clang-18 / MSVC host tests.
 */

namespace duetos::acpi
{

// ---------------------------------------------------------------------------
// ACPI 6.5 §5.2.9 (Table 5.9) — FADT byte offsets and minimum lengths.
// ---------------------------------------------------------------------------

inline constexpr u32 kFadtOffsetRevision = 8u;
inline constexpr u32 kFadtOffsetFirmwareCtrl = 36u;   // u32 (legacy 32-bit FACS)
inline constexpr u32 kFadtOffsetDsdt = 40u;           // u32 (legacy 32-bit DSDT)
inline constexpr u32 kFadtMinLegacyPtrLength = 44u;   // covers FIRMWARE_CTRL + DSDT
inline constexpr u32 kFadtMinAcpi1Length = 116u;      // ACPI 1.0 full FADT length
inline constexpr u32 kFadtOffsetXFirmwareCtrl = 132u; // u64 (ACPI 2.0+ 64-bit FACS)
inline constexpr u32 kFadtMinXFirmwareCtrlLen = 140u; // offset 132 + 8
inline constexpr u32 kFadtOffsetXDsdt = 140u;         // u64 (ACPI 2.0+ 64-bit DSDT)
inline constexpr u32 kFadtMinXDsdtLen = 148u;         // offset 140 + 8

namespace detail
{

inline constexpr u32 ReadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

inline constexpr u64 ReadLe64(const u8* p)
{
    return static_cast<u64>(ReadLe32(p)) | (static_cast<u64>(ReadLe32(p + 4)) << 32u);
}

} // namespace detail

struct FadtResolvedPointers
{
    u64 firmware_ctrl = 0; // effective FACS physical address
    u64 dsdt = 0;          // effective DSDT physical address
    u32 legacy_firmware_ctrl = 0;
    u32 legacy_dsdt = 0;
    u64 x_firmware_ctrl = 0;
    u64 x_dsdt = 0;
    bool used_x_firmware_ctrl = false;
    bool used_x_dsdt = false;
    bool valid = false;
};

/// Resolve the effective FACS (`FIRMWARE_CTRL` / `X_FIRMWARE_CTRL`) and DSDT
/// (`DSDT` / `X_DSDT`) physical addresses from raw FADT bytes per ACPI 6.5
/// §5.2.9 (Table 5.9).
///
/// Strictly bounds-checks `fadt_len` before reading offsets 132..147 so
/// ACPI 1.0 (116-byte) or truncated FADTs never read out of bounds.
///
/// Selection rule:
///   - When `revision >= 2` and `fadt_len >= 140` and `X_FIRMWARE_CTRL != 0`,
///     use `X_FIRMWARE_CTRL`; otherwise fall back to 32-bit `FIRMWARE_CTRL`.
///   - When `revision >= 2` and `fadt_len >= 148` and `X_DSDT != 0`,
///     use `X_DSDT`; otherwise fall back to 32-bit `DSDT`.
inline constexpr FadtResolvedPointers ResolveFadtPointers(const u8* fadt_bytes, u32 fadt_len)
{
    FadtResolvedPointers out{};
    if (fadt_bytes == nullptr || fadt_len < kFadtMinLegacyPtrLength)
    {
        return out;
    }

    const u8 revision = fadt_bytes[kFadtOffsetRevision];
    out.legacy_firmware_ctrl = detail::ReadLe32(fadt_bytes + kFadtOffsetFirmwareCtrl);
    out.legacy_dsdt = detail::ReadLe32(fadt_bytes + kFadtOffsetDsdt);
    out.valid = true;

    if (revision >= 2u && fadt_len >= kFadtMinXFirmwareCtrlLen)
    {
        out.x_firmware_ctrl = detail::ReadLe64(fadt_bytes + kFadtOffsetXFirmwareCtrl);
    }
    if (revision >= 2u && fadt_len >= kFadtMinXDsdtLen)
    {
        out.x_dsdt = detail::ReadLe64(fadt_bytes + kFadtOffsetXDsdt);
    }

    if (out.x_firmware_ctrl != 0ULL)
    {
        out.firmware_ctrl = out.x_firmware_ctrl;
        out.used_x_firmware_ctrl = true;
    }
    else
    {
        out.firmware_ctrl = static_cast<u64>(out.legacy_firmware_ctrl);
        out.used_x_firmware_ctrl = false;
    }

    if (out.x_dsdt != 0ULL)
    {
        out.dsdt = out.x_dsdt;
        out.used_x_dsdt = true;
    }
    else
    {
        out.dsdt = static_cast<u64>(out.legacy_dsdt);
        out.used_x_dsdt = false;
    }

    return out;
}

// ---------------------------------------------------------------------------
// AML SystemMemory OpRegion validation, page-span planning, and MMIO cache.
// ---------------------------------------------------------------------------

inline constexpr u64 kAmlDirectMapBytes = 1ULL * 1024ULL * 1024ULL * 1024ULL; // 1 GiB (matches mm::kDirectMapBytes)
inline constexpr u64 kAmlPageSize = 4096ULL;
inline constexpr u64 kAmlPageMask = kAmlPageSize - 1ULL;
inline constexpr u64 kMaxPhysAddr = 1ULL << 52; // x86_64 architectural 52-bit physical address ceiling
inline constexpr u64 kAmlNoPinnedPage = ~0ULL;

/// Overflow-safe check that `[phys, phys + len)` stays within x86_64's 52-bit
/// physical address ceiling (`kMaxPhysAddr`). Rejects zero-length spans and
/// 64-bit wraparound.
inline constexpr bool AcpiPhysRangeValid(u64 phys, u64 len)
{
    return len > 0ULL && phys < kMaxPhysAddr && len <= (kMaxPhysAddr - phys);
}

/// True iff `bytes` consecutive x86 I/O ports starting at `port` exist. Firmware
/// stores port numbers in 32- and 64-bit fields; check the whole span with this
/// before narrowing to u16, or port 0x10060 silently becomes port 0x60.
inline constexpr bool AcpiIoPortSpanValid(u64 port, u64 bytes)
{
    return bytes > 0ULL && port <= 0xFFFFULL && bytes <= (0x10000ULL - port);
}

struct AmlSystemMemoryPlan
{
    bool valid = false;
    bool use_direct_map = false; // true iff entire [addr, addr + width_bytes) fits in direct_map_bytes
    u8 width_bytes = 0;          // 1, 2, 4, or 8
    u8 page_count = 0;           // 1, or 2 if straddling a 4 KiB page boundary
    u32 page_offset = 0;         // addr & 0xFFF (0..4095)
    u64 phys_addr = 0;
    u64 page_base = 0;        // addr & ~0xFFFULL
    u64 second_page_base = 0; // page_base + 4096 when page_count == 2, else 0
};

/// Validate an AML `SystemMemory` OpRegion access and compute its direct-map
/// eligibility and 1- or 2-page physical span.
///
/// Rejects:
///   - `width_bits` not in `{8, 16, 32, 64}`
///   - u64 `addr + width_bytes` overflow
///   - non-canonical / unmappable physical addresses reaching `>= kMaxPhysAddr`
inline constexpr AmlSystemMemoryPlan AmlPlanSystemMemoryAccess(u64 addr, u32 width_bits,
                                                               u64 direct_map_bytes = kAmlDirectMapBytes)
{
    AmlSystemMemoryPlan plan{};
    u8 width_bytes = 0;
    switch (width_bits)
    {
    case 8u:
        width_bytes = 1u;
        break;
    case 16u:
        width_bytes = 2u;
        break;
    case 32u:
        width_bytes = 4u;
        break;
    case 64u:
        width_bytes = 8u;
        break;
    default:
        return plan;
    }

    if (!AcpiPhysRangeValid(addr, static_cast<u64>(width_bytes)))
    {
        return plan;
    }

    const u64 page_base = addr & ~kAmlPageMask;
    const u32 page_offset = static_cast<u32>(addr & kAmlPageMask);
    const bool straddles = (static_cast<u64>(page_offset) + static_cast<u64>(width_bytes)) > kAmlPageSize;

    plan.valid = true;
    plan.use_direct_map = (addr <= direct_map_bytes) && (static_cast<u64>(width_bytes) <= (direct_map_bytes - addr));
    plan.width_bytes = width_bytes;
    plan.page_count = straddles ? 2u : 1u;
    plan.page_offset = page_offset;
    plan.phys_addr = addr;
    plan.page_base = page_base;
    plan.second_page_base = straddles ? (page_base + kAmlPageSize) : 0ULL;
    return plan;
}

/// Bounded LRU cache of `(phys_page -> virt_page)` mappings for >1 GiB AML
/// `SystemMemory` OpRegion accesses.
///
/// Because DuetOS's kernel MMIO arena (`mm::MapMmio`) is a bump allocator whose
/// VA range is not reclaimed by `mm::UnmapMmio`, this cache caps total lifetime
/// VA consumption at `kSlots * 4 KiB` (default 16 slots = 64 KiB) and recycles
/// existing VA slots via `Backend::RemapPage` on eviction.
///
/// `Backend` must provide:
///   - `void* MapFreshPage(u64 phys_page)`
///   - `void* RemapPage(void* existing_virt_page, u64 old_phys_page, u64 new_phys_page)`
///     (returning `nullptr` leaves the victim slot untouched).
template <u32 kSlots = 16u> class AmlMmioPageCache
{
    static_assert(kSlots >= 2u, "AmlMmioPageCache needs at least 2 slots for page-straddling accesses");

  public:
    struct Slot
    {
        u64 phys_page = 0;
        void* virt_page = nullptr;
        u64 last_used = 0;
        bool valid = false;
    };

    struct Stats
    {
        u64 hits = 0;
        u64 misses = 0;
        u64 fresh_maps = 0;
        u64 evictions = 0;
        u32 live_slots = 0;
    };

    constexpr AmlMmioPageCache() = default;

    void Reset()
    {
        for (u32 i = 0; i < kSlots; ++i)
        {
            m_slots[i] = Slot{};
        }
        m_clock = 0;
        m_hits = 0;
        m_misses = 0;
        m_fresh_maps = 0;
        m_evictions = 0;
    }

    template <typename Backend>
    void* AcquirePage(Backend& backend, u64 phys_page, u64 pinned_phys_page = kAmlNoPinnedPage)
    {
        // Fast path: cache hit.
        for (u32 i = 0; i < kSlots; ++i)
        {
            if (m_slots[i].valid && m_slots[i].phys_page == phys_page)
            {
                m_slots[i].last_used = ++m_clock;
                ++m_hits;
                return m_slots[i].virt_page;
            }
        }

        // Fill an unused slot before evicting anything.
        for (u32 i = 0; i < kSlots; ++i)
        {
            if (!m_slots[i].valid)
            {
                void* v = backend.MapFreshPage(phys_page);
                if (v == nullptr)
                {
                    return nullptr;
                }
                m_slots[i].phys_page = phys_page;
                m_slots[i].virt_page = v;
                m_slots[i].last_used = ++m_clock;
                m_slots[i].valid = true;
                ++m_misses;
                ++m_fresh_maps;
                return v;
            }
        }

        // Cache full: pick the least-recently-used slot that is not pinned.
        u32 victim = kSlots;
        u64 oldest = ~0ULL;
        for (u32 i = 0; i < kSlots; ++i)
        {
            if (m_slots[i].phys_page == pinned_phys_page)
            {
                continue;
            }
            if (victim == kSlots || m_slots[i].last_used < oldest)
            {
                victim = i;
                oldest = m_slots[i].last_used;
            }
        }
        if (victim == kSlots)
        {
            return nullptr;
        }

        void* remapped = backend.RemapPage(m_slots[victim].virt_page, m_slots[victim].phys_page, phys_page);
        if (remapped == nullptr)
        {
            return nullptr;
        }
        m_slots[victim].phys_page = phys_page;
        m_slots[victim].virt_page = remapped;
        m_slots[victim].last_used = ++m_clock;
        ++m_misses;
        ++m_evictions;
        return remapped;
    }

    Stats ReadStats() const
    {
        u32 live = 0;
        for (u32 i = 0; i < kSlots; ++i)
        {
            if (m_slots[i].valid)
            {
                ++live;
            }
        }
        return Stats{
            .hits = m_hits,
            .misses = m_misses,
            .fresh_maps = m_fresh_maps,
            .evictions = m_evictions,
            .live_slots = live,
        };
    }

  private:
    Slot m_slots[kSlots]{};
    u64 m_clock = 0;
    u64 m_hits = 0;
    u64 m_misses = 0;
    u64 m_fresh_maps = 0;
    u64 m_evictions = 0;
};

/// Execute a validated `AmlSystemMemoryPlan` volatile read/write against mapped
/// virtual pages `page0` (and `page1` when `plan.page_count == 2`).
///
/// Naturally-aligned single-page accesses issue a single 8/16/32/64-bit
/// volatile bus transaction (preserving MMIO register width semantics);
/// unaligned or page-straddling accesses issue little-endian byte-wise
/// volatile transfers across `page0` (and `page1`) with zero UB.
inline bool AmlExecuteMappedSystemMemory(const AmlSystemMemoryPlan& plan, void* page0_virt, void* page1_virt,
                                         bool write, u64* value)
{
    if (!plan.valid || page0_virt == nullptr || value == nullptr)
    {
        return false;
    }
    if (plan.page_count == 2u && page1_virt == nullptr)
    {
        return false;
    }

    auto* p0 = static_cast<volatile u8*>(page0_virt);
    const u32 off = plan.page_offset;
    const u8 w = plan.width_bytes;
    const bool aligned = (plan.page_count == 1u) && ((off & static_cast<u32>(w - 1u)) == 0u);

    if (aligned)
    {
        volatile u8* ptr = p0 + off;
        if (write)
        {
            switch (w)
            {
            case 1u:
                *ptr = static_cast<u8>(*value);
                return true;
            case 2u:
                *reinterpret_cast<volatile u16*>(ptr) = static_cast<u16>(*value);
                return true;
            case 4u:
                *reinterpret_cast<volatile u32*>(ptr) = static_cast<u32>(*value);
                return true;
            case 8u:
                *reinterpret_cast<volatile u64*>(ptr) = *value;
                return true;
            default:
                return false;
            }
        }
        switch (w)
        {
        case 1u:
            *value = *ptr;
            return true;
        case 2u:
            *value = *reinterpret_cast<volatile u16*>(ptr);
            return true;
        case 4u:
            *value = *reinterpret_cast<volatile u32*>(ptr);
            return true;
        case 8u:
            *value = *reinterpret_cast<volatile u64*>(ptr);
            return true;
        default:
            return false;
        }
    }

    // Unaligned within one page, or straddling across two (possibly
    // non-contiguous) mapped virtual pages: byte-wise little-endian volatile I/O.
    auto* p1 = static_cast<volatile u8*>(page1_virt);
    const u32 first_cap = static_cast<u32>(kAmlPageSize) - off;
    const u32 first_bytes = (static_cast<u32>(w) < first_cap) ? static_cast<u32>(w) : first_cap;

    if (write)
    {
        const u64 v = *value;
        for (u32 i = 0; i < first_bytes; ++i)
        {
            p0[off + i] = static_cast<u8>((v >> (i * 8u)) & 0xFFULL);
        }
        for (u32 i = first_bytes; i < static_cast<u32>(w); ++i)
        {
            p1[i - first_bytes] = static_cast<u8>((v >> (i * 8u)) & 0xFFULL);
        }
        return true;
    }

    u64 acc = 0;
    for (u32 i = 0; i < first_bytes; ++i)
    {
        acc |= static_cast<u64>(p0[off + i]) << (i * 8u);
    }
    for (u32 i = first_bytes; i < static_cast<u32>(w); ++i)
    {
        acc |= static_cast<u64>(p1[i - first_bytes]) << (i * 8u);
    }
    *value = acc;
    return true;
}

} // namespace duetos::acpi
