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
 * CompositorLock and the drivers/gpu domain lock across BochsApplyMode.
 *
 * Context: kernel task context (the compositor-owning thread), or a host
 * test. Not IRQ-safe.
 */

namespace duetos::drivers::gpu
{

enum class BochsPciStatus : u8
{
    kFound,  // a Bochs display device is on the bus; bar0_* are its BAR0
    kAbsent, // the GPU table holds no Bochs display device
    kBusy,   // the GPU table could not be read (driver domain restarting)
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

/// What one probe learned. Owned by the caller (one instance per boot in
/// modeset.cpp); plain data, zero-initialised means "not probed yet".
struct BochsVbeState
{
    bool probed = false;
    bool available = false;
    u16 max_xres = 0u;
    u16 max_yres = 0u;
    u64 lfb_phys = 0ull;
    u64 lfb_size = 0ull;
};

/// Probe the controller once and cache the answer in `st`.
template <class Backend> const BochsVbeState& BochsProbe(Backend& be, BochsVbeState& st)
{
    if (st.probed)
        return st;
    st.probed = true;

    if (be.ModesetBlocked())
        return st;

    const BochsPciBar pci = be.FindPci();
    if (pci.status != BochsPciStatus::kFound)
        return st;

    const VbeCaps caps = be.QueryCaps();
    if (!caps.present || caps.max_bpp < 32u)
        return st;

    const BochsFramebuffer fb = be.Framebuffer();
    const u64 lfb_phys = (fb.phys != 0ull) ? fb.phys : pci.bar0_phys;
    if (lfb_phys == 0ull)
        return st;

    st.available = true;
    st.max_xres = caps.max_xres;
    st.max_yres = caps.max_yres;
    st.lfb_phys = lfb_phys;
    st.lfb_size = pci.bar0_size;
    return st;
}

/// Put the controller back on the mode it showed before a failed switch.
template <class Backend>
DisplaySetModeResult BochsRestorePriorMode(Backend& be, u64 lfb_phys, const BochsFramebuffer& prev)
{
    if (prev.width > 0u && prev.height > 0u && prev.width <= 0xFFFFu && prev.height <= 0xFFFFu &&
        be.SetMode(static_cast<u16>(prev.width), static_cast<u16>(prev.height)))
    {
        (void)be.Rebind(lfb_phys, prev.width, prev.height, prev.pitch);
        be.DropComposeBuffers();
        return DisplaySetModeResult::kRecoveredPrior;
    }
    return DisplaySetModeResult::kFailed;
}

/// Switch the controller and the framebuffer to width x height x 32.
/// `*out_changed` is true only when a new mode was programmed (false for
/// "already at that mode" and for every refusal or rollback).
template <class Backend>
DisplaySetModeResult BochsApplyMode(Backend& be, BochsVbeState& st, u32 width, u32 height, bool* out_changed)
{
    if (out_changed != nullptr)
        *out_changed = false;

    if (width == 0u || height == 0u || width > 0xFFFFu || height > 0xFFFFu ||
        (st.max_xres != 0u && width > st.max_xres) || (st.max_yres != 0u && height > st.max_yres))
    {
        be.Log("[modeset] bochs-vbe: requested mode outside controller caps\n");
        return DisplaySetModeResult::kFailed;
    }
    const u64 pitch64 = static_cast<u64>(width) * 4ull;
    const u64 bytes64 = pitch64 * static_cast<u64>(height);
    if (pitch64 > 0xFFFFFFFFull || (st.lfb_size != 0ull && bytes64 > st.lfb_size))
    {
        be.Log("[modeset] bochs-vbe: requested mode exceeds VRAM aperture\n");
        return DisplaySetModeResult::kFailed;
    }

    const BochsFramebuffer prev = be.Framebuffer();
    const u64 lfb_phys = (prev.phys != 0ull) ? prev.phys : st.lfb_phys;
    if (prev.width == width && prev.height == height)
        return DisplaySetModeResult::kApplied;

    if (!be.SetMode(static_cast<u16>(width), static_cast<u16>(height)))
        return BochsRestorePriorMode(be, lfb_phys, prev);

    if (!be.Rebind(lfb_phys, width, height, static_cast<u32>(pitch64)))
    {
        be.Log("[modeset] bochs-vbe: framebuffer rebind failed, restoring prior mode\n");
        return BochsRestorePriorMode(be, lfb_phys, prev);
    }

    be.EnableWriteCombining();
    be.DropComposeBuffers();
    if (out_changed != nullptr)
        *out_changed = true;
    return DisplaySetModeResult::kApplied;
}

} // namespace duetos::drivers::gpu
