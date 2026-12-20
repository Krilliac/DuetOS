#pragma once

/*
 * DuetOS - UEFI memory map -> Multiboot2 mmap-entry emitter.
 *
 * Pure (no firmware calls, no globals) so the host tests can drive it.
 * Walks a UEFI memory map (stepping by the firmware's descriptor_size),
 * coalesces adjacent same-type ranges and appends 24-byte Multiboot2
 * entries {base, length, type, reserved} to `buf` starting at `cursor`.
 *
 * Accounting contract: `usable_bytes` counts ONLY the available bytes that
 * are described by an emitted entry. When the buffer fills, emission stops,
 * `truncated` is set and the descriptors that were never emitted are not
 * counted, so the total always agrees with the map the kernel sees.
 *
 * Ownership: reads `map` (const), writes only buf[cursor .. cap).
 * Thread affinity: single-threaded loader context.
 */

#include "efi_types.h"

namespace duetos::boot::uefi
{

struct MmapEmitResult
{
    UINTN cursor;        // one past the last byte written
    UINT32 entry_count;  // entries emitted
    UINT64 usable_bytes; // available bytes covered by emitted entries
    bool truncated;      // buffer filled before every descriptor was emitted
};

inline void MmapSynthPut32(UINT8* dst, UINT32 v)
{
    dst[0] = static_cast<UINT8>(v & 0xFFu);
    dst[1] = static_cast<UINT8>((v >> 8) & 0xFFu);
    dst[2] = static_cast<UINT8>((v >> 16) & 0xFFu);
    dst[3] = static_cast<UINT8>((v >> 24) & 0xFFu);
}

inline void MmapSynthPut64(UINT8* dst, UINT64 v)
{
    MmapSynthPut32(dst, static_cast<UINT32>(v & 0xFFFFFFFFULL));
    MmapSynthPut32(dst + 4, static_cast<UINT32>(v >> 32));
}

// `map`/`map_size`/`desc_size`: the firmware map. `type_map` converts an EFI
// memory type to a Multiboot2 type; `avail_type` is the Multiboot2 value that
// counts as usable. `tail_reserve` bytes are always left free at the end of
// `buf` (capacity `cap`) for the tags that follow the mmap tag.
inline MmapEmitResult EmitMultibootMmapEntries(UINT8* buf, UINTN cap, UINTN cursor, UINTN tail_reserve,
                                               const UINT8* map, UINTN map_size, UINTN desc_size,
                                               UINT32 (*type_map)(UINT32), UINT32 avail_type)
{
    constexpr UINT64 kPage = 4096ULL;
    MmapEmitResult r{cursor, 0u, 0ULL, false};
    UINT64 prev_base = 0ULL;
    UINT64 prev_len = 0ULL;
    UINT32 prev_type = 0u;
    bool has_prev = false;

    for (UINTN off = 0u; off + desc_size <= map_size; off += desc_size)
    {
        const auto* d = reinterpret_cast<const EFI_MEMORY_DESCRIPTOR*>(map + off);
        if (d->NumberOfPages == 0ULL)
        {
            continue;
        }
        const UINT64 base = d->PhysicalStart;
        const UINT64 len = d->NumberOfPages * kPage;
        if (len / kPage != d->NumberOfPages || len > (~0ULL - base))
        {
            continue;
        }
        const UINT32 mb_type = type_map(d->Type);

        if (has_prev && prev_type == mb_type && prev_base + prev_len == base && len <= (~0ULL - prev_len))
        {
            prev_len += len;
            // Patch the last emitted entry in place.
            MmapSynthPut64(buf + (r.cursor - 24u) + 8u, prev_len);
            if (mb_type == avail_type)
            {
                r.usable_bytes += len;
            }
            continue;
        }

        if (r.cursor + 24u + tail_reserve > cap)
        {
            r.truncated = true;
            break;
        }
        MmapSynthPut64(buf + r.cursor, base);
        MmapSynthPut64(buf + r.cursor + 8u, len);
        MmapSynthPut32(buf + r.cursor + 16u, mb_type);
        MmapSynthPut32(buf + r.cursor + 20u, 0u);
        r.cursor += 24u;
        ++r.entry_count;
        if (mb_type == avail_type)
        {
            r.usable_bytes += len;
        }
        prev_base = base;
        prev_len = len;
        prev_type = mb_type;
        has_prev = true;
    }
    return r;
}

} // namespace duetos::boot::uefi
