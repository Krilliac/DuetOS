#pragma once

#include "util/types.h"

/*
 * DuetOS - xHCI controller-wide frame record + restart policy (pure,
 * host-testable).
 *
 * InitOne records the physical address of every controller-wide DMA frame
 * it allocates (DCBAA, command ring, event-ring segment, ERST, scratchpad
 * array + buffers) on ControllerInfo, so XhciShutdown can return them once
 * the controller has latched HCH, or quarantine them when it did not.
 * XhciAutoResetDecide is the bounded-restart policy the xhci-reset task
 * applies after a failed Disable Slot. Context: none (no locks, no I/O).
 */

namespace duetos::drivers::usb::xhci::internal
{

// Scratchpad buffer pointers per 4 KiB array page (xHCI 1.2 6.6). InitOne
// allocates a single array page and refuses a controller asking for more.
inline constexpr u32 kXhciScratchEntriesPerPage = 512;

// Exact shutdown frame-tracking capacity: covers every supported controller
// (up to 4) simultaneously holding all 5 fixed controller frames plus the
// maximum 512 scratchpad buffers (4 * 520 = 2080).
inline constexpr u32 kXhciMaxControllersCap = 4;
inline constexpr u32 kXhciMaxFramesPerController = 520;
inline constexpr u32 kXhciShutdownFreedTrackCap = kXhciMaxControllersCap * kXhciMaxFramesPerController;
static_assert(kXhciMaxFramesPerController >= 5u + kXhciScratchEntriesPerPage);

// Physical PCI identity (bus/device/function) quarantined alongside its
// runtime slot so a subsequent XhciInitLocked never reassigns a stuck physical
// PCI controller to a new runtime slot while stalled consumers may still touch
// its MMIO or rings, while allowing healthy PCI controllers to restart cleanly.
struct XhciQuarantinedPciEntry
{
    bool active = false;
    u8 bus = 0;
    u8 device = 0;
    u8 function = 0;
};

struct XhciControllerQuarantineTable
{
    bool rt_quarantined[kXhciMaxControllersCap] = {};
    XhciQuarantinedPciEntry pci[kXhciMaxControllersCap] = {};

    constexpr void QuarantineSlot(u32 rt_idx, u8 bus, u8 device, u8 function)
    {
        if (rt_idx >= kXhciMaxControllersCap)
            return;
        rt_quarantined[rt_idx] = true;
        pci[rt_idx] = XhciQuarantinedPciEntry{true, bus, device, function};
    }

    constexpr bool IsRuntimeQuarantined(u32 rt_idx) const
    {
        return rt_idx < kXhciMaxControllersCap && rt_quarantined[rt_idx];
    }

    constexpr bool IsPciQuarantined(u8 bus, u8 device, u8 function) const
    {
        for (u32 i = 0; i < kXhciMaxControllersCap; ++i)
        {
            if (pci[i].active && pci[i].bus == bus && pci[i].device == device && pci[i].function == function)
                return true;
        }
        return false;
    }

    // Pick the next non-quarantined runtime slot >= *cursor for physical PCI
    // controller `(bus, device, function)`. Returns false if that physical
    // controller is quarantined or no runtime slot remains.
    constexpr bool AllocateRuntimeSlotForPci(u8 bus, u8 device, u8 function, u32* cursor, u32* out_slot) const
    {
        if (cursor == nullptr || out_slot == nullptr)
            return false;
        if (IsPciQuarantined(bus, device, function))
            return false;
        while (*cursor < kXhciMaxControllersCap && rt_quarantined[*cursor])
            ++(*cursor);
        if (*cursor >= kXhciMaxControllersCap)
            return false;
        *out_slot = *cursor;
        return true;
    }
};

// Auto-restart budget after a failed Disable Slot.
inline constexpr u32 kXhciMaxAutoResets = 3;
inline constexpr u64 kXhciAutoResetSpacingTicks = 500; // 5 s at 100 Hz
inline constexpr u64 kXhciResetPollTicks = 50;         // 0.5 s

struct ControllerFrames
{
    u64 dcbaa_phys;
    u64 cmd_ring_phys;
    u64 evt_ring_phys;
    u64 erst_phys;
    u64 scratch_array_phys; // one page (0 when the controller asks for none)
    u32 scratch_buf_count;  // array entries InitOne filled with a frame
};

/// Call `fn(phys)` once per unique frame `f` owns: scratchpad buffers first
/// (read from `scratch_array`, the array page's virtual mapping; nullptr skips
/// them), then ERST, event ring, command ring, DCBAA, and finally the
/// scratchpad array page itself (released last so deduplication finishes
/// reading `scratch_array[j]` before `fn` can free or poison that page). Zero
/// addresses and duplicates are skipped; buffer entries are clamped to one
/// array page and reserved low 12 bits masked. Returns unique frames visited.
template <typename Fn>
constexpr u32 XhciControllerFramesForEach(const ControllerFrames& f, const u64* scratch_array, Fn&& fn)
{
    u32 visited = 0;
    const u32 scratch_n =
        (scratch_array != nullptr && f.scratch_array_phys != 0)
            ? (f.scratch_buf_count < kXhciScratchEntriesPerPage ? f.scratch_buf_count : kXhciScratchEntriesPerPage)
            : 0u;
    for (u32 i = 0; i < scratch_n; ++i)
    {
        const u64 p = scratch_array[i] & ~u64(0xFFF);
        if (p == 0 || p == (f.scratch_array_phys & ~u64(0xFFF)))
            continue;
        bool dup = false;
        for (u32 j = 0; j < i; ++j)
        {
            if ((scratch_array[j] & ~u64(0xFFF)) == p)
            {
                dup = true;
                break;
            }
        }
        if (dup)
            continue;
        fn(p);
        ++visited;
    }
    // Release `scratch_array_phys` LAST so deduplication of ERST/event/cmd/DCBAA
    // against `scratch_array[j]` finishes before `fn` can free/poison the array page.
    const u64 singles[] = {f.erst_phys, f.evt_ring_phys, f.cmd_ring_phys, f.dcbaa_phys, f.scratch_array_phys};
    for (u32 s = 0; s < 5u; ++s)
    {
        const u64 p = singles[s] & ~u64(0xFFF);
        if (p == 0)
            continue;
        bool dup = false;
        // Loop 1 skipped any malformed self-aliasing scratch entry equal to
        // scratch_array_phys (s == 4), so never treat that entry as already
        // visited here.
        for (u32 j = 0; s < 4u && j < scratch_n; ++j)
        {
            if ((scratch_array[j] & ~u64(0xFFF)) == p)
            {
                dup = true;
                break;
            }
        }
        for (u32 j = 0; !dup && j < s; ++j)
        {
            if ((singles[j] & ~u64(0xFFF)) == p)
                dup = true;
        }
        if (dup)
            continue;
        fn(p);
        ++visited;
    }
    return visited;
}

enum class XhciAutoResetDecision : u8
{
    Run,       // restart now
    Defer,     // keep the request pending; spacing not yet elapsed
    Exhausted, // budget spent; drop the request (GAP)
};

/// `resets_done` restarts so far this boot; `ticks_since_last` since the
/// last one (ignored before the first).
constexpr XhciAutoResetDecision XhciAutoResetDecide(u32 resets_done, u64 ticks_since_last)
{
    if (resets_done >= kXhciMaxAutoResets)
        return XhciAutoResetDecision::Exhausted;
    if (resets_done != 0 && ticks_since_last < kXhciAutoResetSpacingTicks)
        return XhciAutoResetDecision::Defer;
    return XhciAutoResetDecision::Run;
}

} // namespace duetos::drivers::usb::xhci::internal
