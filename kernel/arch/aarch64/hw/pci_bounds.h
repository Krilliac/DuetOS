#pragma once

#include "util/types.h"

/*
 * DuetOS - AArch64 PCIe BAR / capability / MSI-X / notify bounds validators.
 *
 * Pure, overflow-safe helpers shared by kernel/arch/aarch64/hw/pci.cpp and
 * hosted regression tests. Every offset, length, and computed MMIO address is
 * checked against its assigned BAR span before any register access so a
 * malformed or hostile virtio-pci function cannot redirect MMIO writes past
 * its BAR into direct-mapped kernel RAM.
 */

namespace duetos::arch::aarch64::hw
{

inline constexpr bool PciCapOffsetValid(u32 cap, u32 struct_bytes)
{
    return cap >= 0x40u && (cap & 0x3u) == 0u && struct_bytes <= 0x100u && cap <= (0x100u - struct_bytes);
}

inline constexpr bool VirtioCapSpanValid(u64 bar_va, u64 bar_size, u32 cap_offset, u32 cap_length,
                                         u64 min_required_bytes, u64 align_bytes = 1ULL)
{
    if (bar_va == 0ULL || bar_size == 0ULL || min_required_bytes == 0ULL || cap_length < min_required_bytes ||
        align_bytes == 0ULL || (align_bytes & (align_bytes - 1ULL)) != 0ULL)
    {
        return false;
    }
    const u64 off = static_cast<u64>(cap_offset);
    const u64 len = static_cast<u64>(cap_length);
    if ((off & (align_bytes - 1ULL)) != 0ULL)
    {
        return false;
    }
    if (off > bar_size || len > (bar_size - off))
    {
        return false;
    }
    if (bar_va > (~0ULL - off) || (bar_va + off) > (~0ULL - len))
    {
        return false;
    }
    if (((bar_va + off) & (align_bytes - 1ULL)) != 0ULL)
    {
        return false;
    }
    return true;
}

inline constexpr bool MsixTableSpanValid(u64 bar_va, u64 bar_size, u32 table_offset, u32 table_entries)
{
    if (bar_va == 0ULL || bar_size == 0ULL || table_entries == 0u || table_entries > 2048u ||
        (table_offset & 0x7u) != 0u)
    {
        return false;
    }
    const u64 off = static_cast<u64>(table_offset);
    const u64 bytes = static_cast<u64>(table_entries) * 16ULL;
    if (off > bar_size || bytes > (bar_size - off))
    {
        return false;
    }
    if (bar_va > (~0ULL - off) || (bar_va + off) > (~0ULL - bytes))
    {
        return false;
    }
    return true;
}

inline constexpr bool VirtioNotifyVaValid(u64 bar_va, u64 bar_size, u32 cap_offset, u32 cap_length,
                                          u16 queue_notify_off, u32 notify_mult, u64* out_notify_va)
{
    if (out_notify_va == nullptr || !VirtioCapSpanValid(bar_va, bar_size, cap_offset, cap_length, 2u, 2ULL))
    {
        return false;
    }
    const u64 delta = static_cast<u64>(queue_notify_off) * static_cast<u64>(notify_mult);
    const u64 len = static_cast<u64>(cap_length);
    if (delta > len || 2ULL > (len - delta))
    {
        return false;
    }
    const u64 total_off = static_cast<u64>(cap_offset) + delta;
    if (total_off > bar_size || 2ULL > (bar_size - total_off) || (total_off & 1ULL) != 0ULL)
    {
        return false;
    }
    if (bar_va > (~0ULL - total_off) || (bar_va + total_off) > (~0ULL - 2ULL))
    {
        return false;
    }
    *out_notify_va = bar_va + total_off;
    return true;
}

inline constexpr bool AlignUpInWindow(u64 win_bus, u64 win_size, u64 mapped_cap, u64 win_next, u64 bar_size,
                                      u64* out_addr)
{
    if (out_addr == nullptr || bar_size == 0ULL || (bar_size & (bar_size - 1ULL)) != 0ULL || win_size == 0ULL ||
        win_next < win_bus)
    {
        return false;
    }
    const u64 limit = (win_size < mapped_cap) ? win_size : mapped_cap;
    if (win_bus > (~0ULL - limit))
    {
        return false;
    }
    const u64 used = win_next - win_bus;
    if (used > limit)
    {
        return false;
    }
    const u64 rem = win_next & (bar_size - 1ULL);
    const u64 pad = (rem == 0ULL) ? 0ULL : (bar_size - rem);
    if (pad > (limit - used))
    {
        return false;
    }
    const u64 aligned_used = used + pad;
    if (bar_size > (limit - aligned_used))
    {
        return false;
    }
    *out_addr = win_bus + aligned_used;
    return true;
}

} // namespace duetos::arch::aarch64::hw
