#pragma once

#include "drivers/gpu/bochs_vbe.h"
#include "drivers/gpu/modeset.h"
#include "util/types.h"

/*
 * DuetOS -- Bochs VBE runtime modeset: probe, checks, apply and rollback.
 *
 * Header-only and device-free so the hosted tests drive the same code the
 * kernel runs (tests/host/test_modeset_bochs.cpp). Everything that touches
 * hardware goes through a `Backend` the caller supplies:
 *
 *   bool             ModesetBlocked();       safe mode / nomodeset
 *   BochsPciBar      FindPci();              the Bochs display device's BAR0
 *   VbeCaps          QueryCaps();            controller maxima
 *   BochsFramebuffer Framebuffer();          the live framebuffer
 *   bool             SetMode(u16 w, u16 h);  program w x h x 32, read back
 *   bool             Rebind(u64 phys, u32 w, u32 h, u32 pitch);
 *   void             EnableWriteCombining();
 *   void             DropComposeBuffers();
 *   void             Log(const char* line);
 *
 * modeset.cpp supplies the kernel backend (ports 0x1CE/0x1CF, GpuSnapshot,
 * FramebufferRebind). No allocation, no locks: the caller holds
 * CompositorLock across BochsApplyMode and BochsResyncFramebuffer, and the
 * drivers/gpu domain lock across BochsApplyMode.
 *
 * Context: kernel task context (the compositor-owning thread), or a host
 * test. Not IRQ-safe.
 */

namespace duetos::drivers::gpu
{

enum class BochsPciStatus : u8
{
    kFound,  // a Bochs display device is on the bus; bar0_* are its BAR0
    kAbsent, // the GPU table is filled and holds no Bochs display device
    kBusy,   // no answer yet: the table is locked by a driver-domain restart, or still empty
};

struct BochsPciBar
{
    BochsPciStatus status;
    u64 bar0_phys;
    u64 bar0_size;
};

struct BochsFramebuffer
{
    u64 phys;
    u32 width;
    u32 height;
    u32 pitch;
};

/// What the probe learned, plus the mode this code last programmed. Owned
/// by the caller (one instance per boot in modeset.cpp); plain data,
/// zero-initialised means "not probed yet".
struct BochsVbeState
{
    bool probed = false; // a definite answer is cached in `available`
    bool available = false;
    u16 max_xres = 0u;
    u16 max_yres = 0u;
    u64 bar0_phys = 0ull;
    u64 bar0_size = 0ull;
    // Mode this code last saw the controller in (BochsApplyMode, or a
    // resync that read it back); 0 x 0 while it still shows the mode the
    // firmware set. A fallback only: the registers are the truth.
    u32 live_width = 0u;
    u32 live_height = 0u;
};

/// True iff [phys, phys + bytes) lies inside [bar_phys, bar_phys + bar_size).
/// Overflow-safe; an empty range or an unknown (zero-sized) BAR is false.
constexpr bool BochsRangeInBar(u64 phys, u64 bytes, u64 bar_phys, u64 bar_size)
{
    if (bytes == 0ull || bar_size == 0ull || phys < bar_phys)
        return false;
    const u64 offset = phys - bar_phys;
    return offset < bar_size && bytes <= bar_size - offset;
}

enum class BochsModeCheck : u8
{
    kOk,
    kOutsideCaps,         // zero, wider than 16 bits, or beyond the controller maxima
    kNotBochsFramebuffer, // the live framebuffer does not start inside the Bochs BAR
    kExceedsVram,         // the mode does not fit in the BAR from the framebuffer's start
};

/// Can the controller show width x height x 32 through a framebuffer that
/// starts at `lfb_phys`? Pure: no device access.
constexpr BochsModeCheck BochsCheckMode(const BochsVbeState& st, u64 lfb_phys, u32 width, u32 height)
{
    if (width == 0u || height == 0u || width > 0xFFFFu || height > 0xFFFFu ||
        (st.max_xres != 0u && width > st.max_xres) || (st.max_yres != 0u && height > st.max_yres))
        return BochsModeCheck::kOutsideCaps;
    // The VBE ports only reprogram the Bochs device. A framebuffer that
    // lives on another card (a second GPU that owns the firmware
    // framebuffer) must not be re-bound to a mode that card never set.
    if (!BochsRangeInBar(lfb_phys, 1ull, st.bar0_phys, st.bar0_size))
        return BochsModeCheck::kNotBochsFramebuffer;
    const u64 bytes = static_cast<u64>(width) * 4ull * static_cast<u64>(height);
    if (!BochsRangeInBar(lfb_phys, bytes, st.bar0_phys, st.bar0_size))
        return BochsModeCheck::kExceedsVram;
    return BochsModeCheck::kOk;
}

/// Probe the controller and cache the answer in `st`. Only a definite
/// answer is cached: when the GPU table cannot be read or is still empty
/// (driver domain restarting, GPU discovery not run yet) the result is
/// "not available" for this call and the next call probes again.
template <class Backend> const BochsVbeState& BochsProbe(Backend& be, BochsVbeState& st)
{
    if (st.probed)
        return st;
    st.available = false;

    if (be.ModesetBlocked())
    {
        st.probed = true;
        return st;
    }

    const BochsPciBar pci = be.FindPci();
    if (pci.status == BochsPciStatus::kBusy)
        return st; // no answer yet: do not cache
    st.probed = true;
    if (pci.status != BochsPciStatus::kFound)
        return st;

    // Checked before any port I/O: with the framebuffer on another device
    // there is nothing here to reprogram.
    const BochsFramebuffer fb = be.Framebuffer();
    if (!BochsRangeInBar(fb.phys, 1ull, pci.bar0_phys, pci.bar0_size))
        return st;

    const VbeCaps caps = be.QueryCaps();
    if (!caps.present || caps.max_bpp < 32u)
        return st;

    st.available = true;
    st.max_xres = caps.max_xres;
    st.max_yres = caps.max_yres;
    st.bar0_phys = pci.bar0_phys;
    st.bar0_size = pci.bar0_size;
    return st;
}

/// Put the controller back on the mode it showed before a failed switch.
/// The framebuffer still describes `prev` (a failed rebind changes nothing),
/// so re-binding it is belt and braces and its result does not matter.
/// The switch cleared the screen, so a failure here is never the plain one.
template <class Backend>
DisplaySetModeResult BochsRestorePriorMode(Backend& be, BochsVbeState& st, const BochsFramebuffer& prev)
{
    if (prev.width > 0u && prev.height > 0u && prev.width <= 0xFFFFu && prev.height <= 0xFFFFu &&
        be.SetMode(static_cast<u16>(prev.width), static_cast<u16>(prev.height)))
    {
        (void)be.Rebind(prev.phys, prev.width, prev.height, prev.pitch);
        be.EnableWriteCombining();
        be.DropComposeBuffers();
        st.live_width = prev.width;
        st.live_height = prev.height;
        return DisplaySetModeResult::kRecoveredPrior;
    }
    return DisplaySetModeResult::kFailedFrameLost;
}

/// Switch the controller and the framebuffer to width x height x 32.
/// `*out_changed` is true only when a new mode was programmed (false for
/// "already at that mode" and for every refusal or rollback).
template <class Backend>
DisplaySetModeResult BochsApplyMode(Backend& be, BochsVbeState& st, u32 width, u32 height, bool* out_changed)
{
    if (out_changed != nullptr)
        *out_changed = false;
    if (!st.available)
        return DisplaySetModeResult::kFailed;

    const BochsFramebuffer prev = be.Framebuffer();
    switch (BochsCheckMode(st, prev.phys, width, height))
    {
    case BochsModeCheck::kOk:
        break;
    case BochsModeCheck::kOutsideCaps:
        be.Log("[modeset] bochs-vbe: requested mode outside controller caps\n");
        return DisplaySetModeResult::kFailed;
    case BochsModeCheck::kNotBochsFramebuffer:
        be.Log("[modeset] bochs-vbe: live framebuffer is not in the Bochs BAR; refusing\n");
        return DisplaySetModeResult::kFailed;
    case BochsModeCheck::kExceedsVram:
        be.Log("[modeset] bochs-vbe: requested mode exceeds VRAM aperture\n");
        return DisplaySetModeResult::kFailed;
    }

    if (prev.width == width && prev.height == height)
        return DisplaySetModeResult::kApplied;

    if (!be.SetMode(static_cast<u16>(width), static_cast<u16>(height)))
        return BochsRestorePriorMode(be, st, prev);

    if (!be.Rebind(prev.phys, width, height, width * 4u))
    {
        be.Log("[modeset] bochs-vbe: framebuffer rebind failed, restoring prior mode\n");
        return BochsRestorePriorMode(be, st, prev);
    }

    be.EnableWriteCombining();
    be.DropComposeBuffers();
    st.live_width = width;
    st.live_height = height;
    if (out_changed != nullptr)
        *out_changed = true;
    return DisplaySetModeResult::kApplied;
}

/// After the "framebuffer" driver domain restarted. The restart replays the
/// boot-time Multiboot2 geometry, but the controller still shows the mode
/// it was last programmed to: bind the framebuffer back to that mode, so
/// the two agree again and the desktop keeps the resolution the user chose.
///
/// The mode is read from the controller, not taken from `st`: the cache
/// only knows what BochsApplyMode did, and binding a remembered 1920x1080
/// over a scanout something else left at 1024x768 fills the screen with
/// garbage. The cached mode is the fallback for a controller whose
/// current-mode registers read 0 x 0. A controller that is not at 32 bpp
/// is left alone (this path only describes 32-bpp surfaces).
/// True iff the framebuffer was re-bound. The caller holds CompositorLock.
template <class Backend> bool BochsResyncFramebuffer(Backend& be, BochsVbeState& st)
{
    if (!st.available)
        return false;
    const BochsFramebuffer fb = be.Framebuffer();
    u32 width = st.live_width;
    u32 height = st.live_height;
    const VbeCaps now = be.QueryCaps();
    if (now.present && now.cur_xres != 0u && now.cur_yres != 0u)
    {
        if (fb.width == now.cur_xres && fb.height == now.cur_yres)
            return false; // in step (the usual case: no runtime switch this boot)
        if (now.cur_bpp != 32u)
        {
            be.Log("[modeset] bochs-vbe: controller is not at 32 bpp; restarted framebuffer left as it is\n");
            return false;
        }
        width = now.cur_xres;
        height = now.cur_yres;
    }
    if (width == 0u || height == 0u || (fb.width == width && fb.height == height))
        return false;
    if (BochsCheckMode(st, fb.phys, width, height) != BochsModeCheck::kOk)
    {
        be.Log("[modeset] bochs-vbe: restarted framebuffer cannot take the programmed mode\n");
        return false;
    }
    if (!be.Rebind(fb.phys, width, height, width * 4u))
    {
        be.Log("[modeset] bochs-vbe: framebuffer rebind to the programmed mode failed\n");
        return false;
    }
    be.EnableWriteCombining();
    be.DropComposeBuffers();
    st.live_width = width;
    st.live_height = height;
    be.Log("[modeset] bochs-vbe: framebuffer re-bound to the programmed mode after restart\n");
    return true;
}

} // namespace duetos::drivers::gpu
