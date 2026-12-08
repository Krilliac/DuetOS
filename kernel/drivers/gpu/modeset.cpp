/*
 * DuetOS — runtime display modeset coordinator: implementation.
 *
 * Companion to modeset.h. The only backend wired today is virtio-gpu
 * (the autologin desktop boots `-vga virtio`); a Bochs-VBE direct
 * path could slot in behind the same DisplaySetMode facade later by
 * calling VbeSetMode + FramebufferRebind, but std-vga is not the
 * desktop's boot device so it stays out of scope.
 */

#include "drivers/gpu/modeset.h"

#include "arch/x86_64/serial.h"
#include "drivers/gpu/virtio_gpu.h"
#include "drivers/video/framebuffer.h"

namespace duetos::drivers::gpu
{

namespace
{

// Ensure the global connector topology reflects a live virtio-gpu / firmware
// virtual scanout whenever no physical connectors have been registered yet.
void SyncVirtualConnectorFromScanout()
{
    DisplayTopologyManager& mgr = DisplayTopologyGlobal();
    const DisplayTopologySnapshot snap = DisplayTopologyGetSnapshot(mgr);
    if (snap.registered_count != 0u)
        return;

    const auto& sc = VirtioGpuScanoutInfo();
    const auto fb = ::duetos::drivers::video::FramebufferGet();
    const u32 w = sc.ready ? sc.width : fb.width;
    const u32 h = sc.ready ? sc.height : fb.height;
    if (w == 0u || h == 0u || w > 0xFFFFu || h > 0xFFFFu)
        return;

    const u32 prev_debounce = mgr.debounce_ms;
    mgr.debounce_ms = 0u;
    const u32 idx = DisplayTopologyRegisterConnector(&mgr, DisplayConnectorKind::Virtual, 0u,
                                                     sc.ready ? "Virtual-1" : "Firmware-1");
    if (idx != kDisplayInvalidConnector)
    {
        (void)DisplayTopologyNotifyHpd(&mgr, idx, true, 0ull);
        (void)DisplayTopologySetConnectorMode(&mgr, idx, static_cast<u16>(w), static_cast<u16>(h),
                                              kDisplayFallbackRefreshMhz);
    }
    mgr.debounce_ms = prev_debounce;
}

} // namespace

const DisplayMode& DisplayModeAt(u32 index)
{
    if (index >= kDisplayStandardModeCount)
        index = 0;
    return kDisplayStandardModes[index];
}

u32 DisplayModeCount()
{
    return kDisplayStandardModeCount;
}

u32 DisplayCurrentModeIndex()
{
    const auto fb = ::duetos::drivers::video::FramebufferGet();
    for (u32 i = 0; i < kDisplayStandardModeCount; ++i)
    {
        if (kDisplayStandardModes[i].width == fb.width && kDisplayStandardModes[i].height == fb.height)
            return i;
    }
    return kDisplayStandardModeCount; // current geometry not in our list (e.g. boot default)
}

bool DisplayModesetAvailable()
{
    // A live virtio-gpu scanout owns the framebuffer backing, so we
    // can tear it down + rebuild at a new size. On any other backend
    // the framebuffer is a fixed firmware / BGA aperture we can't
    // re-program through this path.
    return VirtioGpuScanoutInfo().ready;
}

bool DisplaySetMode(u32 width, u32 height)
{
    if (!DisplayModesetAvailable())
    {
        arch::SerialWrite("[modeset] no re-programmable backend (virtio-gpu scanout not live)\n");
        return false;
    }

    const auto& cur = VirtioGpuScanoutInfo();
    if (cur.width == width && cur.height == height)
        return true; // already there

    // 1) virtio-gpu: tear the old resource + backing down, build a new
    //    resource/backing/scanout at the requested geometry. The reset
    //    path feasibility-probes the new backing before touching the
    //    live resource (so an allocation shortfall is safe), and if the
    //    post-teardown device-command setup fails it rebuilds the
    //    PREVIOUS mode from scratch. Either way, the freed-and-rebuilt
    //    backing lives at a NEW address, so step 2 must rebind whenever
    //    a scanout is live — not only on the requested-mode success.
    const bool applied = VirtioGpuResetScanout(width, height);
    const auto& sc = VirtioGpuScanoutInfo();

    if (!sc.ready)
    {
        // Catastrophic: the requested mode failed AND the previous-mode
        // recovery also failed. Nothing to rebind to. The framebuffer
        // still points at the freed old backing, but there is no live
        // scanout to repoint it at — surface the failure.
        arch::SerialWrite("[modeset] scanout down after reset (no live mode to bind)\n");
        return false;
    }

    // 2) Rebind the framebuffer to the live backing (new mode on
    //    success, or the recovered previous mode on failure). This
    //    resets the presented-snapshot validity so the next compose
    //    does a full first-frame blit.
    if (!::duetos::drivers::video::FramebufferRebindExternal(sc.backing_va, sc.backing_phys, sc.width, sc.height,
                                                             sc.pitch, 32))
    {
        arch::SerialWrite("[modeset] framebuffer rebind failed after scanout reset\n");
        return false;
    }

    // 3) Drop the compose shadow + snapshot — they were sized to the
    //    OLD geometry. The next FramebufferBeginCompose re-allocates
    //    them at the live width/height. Safe here: we hold the
    //    compositor lock (caller is the settings key handler), so no
    //    compose is mid-flight.
    ::duetos::drivers::video::FramebufferDropComposeBuffers();

    if (!applied)
    {
        // Display is alive at the recovered previous geometry, but the
        // mode the user asked for was not applied.
        arch::SerialWrite("[modeset] requested mode not applied; display recovered at prior geometry\n");
        return false;
    }

    // The window manager reads FramebufferGet() fresh on every
    // DesktopCompose pass, so the ui-ticker's next frame relays out
    // the taskbar / wallpaper / window clamps at the new geometry and
    // repaints in full (snapshot was invalidated). No explicit
    // recompose call needed — the periodic compose handles it.
    SyncVirtualConnectorFromScanout();
    DisplayTopologyManager& mgr = DisplayTopologyGlobal();
    const u32 primary = DisplayTopologyGetSnapshot(mgr).primary_index;
    if (primary != kDisplayInvalidConnector && width <= 0xFFFFu && height <= 0xFFFFu)
    {
        (void)DisplayTopologySetConnectorMode(&mgr, primary, static_cast<u16>(width), static_cast<u16>(height),
                                              kDisplayFallbackRefreshMhz);
    }

    arch::SerialWrite("[modeset] resolution changed to ");
    arch::SerialWriteHex(width);
    arch::SerialWrite("x");
    arch::SerialWriteHex(height);
    arch::SerialWrite("\n");
    return true;
}

DisplayTopologySnapshot DisplayGetTopologySnapshot()
{
    SyncVirtualConnectorFromScanout();
    return DisplayTopologyGetSnapshot(DisplayTopologyGlobal());
}

u32 DisplayConnectorCount()
{
    return DisplayGetTopologySnapshot().registered_count;
}

u32 DisplayConnectedCount()
{
    return DisplayGetTopologySnapshot().connected_count;
}

u32 DisplayPrimaryConnectorIndex()
{
    return DisplayGetTopologySnapshot().primary_index;
}

bool DisplayConnectorModeInfo(u32 connector_idx, DisplayConnectorTiming* out_active,
                              DisplayConnectorTiming* out_preferred)
{
    SyncVirtualConnectorFromScanout();
    const DisplayConnector* conn = DisplayTopologyGetConnector(DisplayTopologyGlobal(), connector_idx);
    if (conn == nullptr || conn->state != DisplayConnectionState::Connected)
        return false;
    if (out_active != nullptr)
        *out_active = conn->active_mode;
    if (out_preferred != nullptr)
        *out_preferred = conn->preferred_mode;
    return true;
}

bool DisplayQueryConnectorModes(u32 connector_idx, DisplayMode* out_modes, u32 cap, u32* out_count)
{
    SyncVirtualConnectorFromScanout();
    return DisplayBuildConnectorModeList(DisplayTopologyGlobal(), connector_idx, out_modes, cap, out_count);
}

} // namespace duetos::drivers::gpu
