#pragma once

#include "drivers/gpu/display_connector.h"
#include "util/types.h"

/*
 * DuetOS — runtime display modeset coordinator.
 *
 * The boot path elects a framebuffer geometry once (virtio-gpu
 * scanout sized to the GET_DISPLAY_INFO default, capped to
 * 1024x768) and the compositor paints into it forever. This module
 * lets a user change resolution at runtime from the Settings ▸
 * Display panel.
 *
 * Backend: the autologin desktop boots under QEMU `-vga virtio`, so
 * the modeset path drives virtio-gpu — tear the old 2D resource +
 * backing down, build a new one at the requested size, rebind the
 * framebuffer to the new backing, drop the (old-sized) compose
 * shadow so the compositor re-allocates at the new geometry, and
 * force a full recompose. The window manager reads `FramebufferGet()`
 * fresh on every compose pass, so the desktop re-lays-out (taskbar
 * Y, wallpaper extent, window clamps) automatically once the new
 * geometry is live.
 *
 * On a non-virtio backend (Bochs VBE direct, firmware passthrough)
 * `DisplayModesetAvailable()` returns false and `DisplaySetMode`
 * is a no-op returning false — the Settings panel then shows the
 * read-only info it always did.
 *
 * Context: kernel. `DisplaySetMode` must be called from the
 * compositor-owning thread (the ui-ticker / settings key handler)
 * so it doesn't race an in-flight compose.
 */

namespace duetos::drivers::gpu
{

struct DisplayMode
{
    u32 width;
    u32 height;
    const char* label; // e.g. "1024 x 768"
};

/// The short, safe list of selectable modes. Bounded to sizes whose
/// BGRA backing is a reasonable contiguous allocation and that the
/// virtio-gpu host accepts. Index 0..DisplayModeCount()-1.
const DisplayMode& DisplayModeAt(u32 index);
u32 DisplayModeCount();

/// Index of the mode matching the live framebuffer geometry, or
/// DisplayModeCount() if the current geometry isn't in the list
/// (e.g. a boot default like 1280x800 that we don't offer to set).
u32 DisplayCurrentModeIndex();

/// True iff a runtime resolution change is possible on this boot —
/// i.e. a live virtio-gpu scanout owns the framebuffer.
bool DisplayModesetAvailable();

/// Change the live display resolution to (width, height).
///   1. virtio-gpu reset-scanout (new resource + backing)
///   2. rebind the framebuffer to the new backing
///   3. drop the old-sized compose shadow + snapshot
///   4. force a full recompose so the desktop relayouts + repaints
/// Returns true on success; false (with the OLD mode left fully
/// live and on screen) if the backend can't modeset, the size is
/// out of range, or the new backing can't be allocated.
bool DisplaySetMode(u32 width, u32 height);

// ---- Connector-aware multi-monitor mode queries -------------------

inline constexpr DisplayMode kDisplayStandardModes[] = {
    {800u, 600u, "800 x 600"},
    {1024u, 768u, "1024 x 768"},
    {1280u, 720u, "1280 x 720"},
    {1280u, 1024u, "1280 x 1024"},
};

inline constexpr u32 kDisplayStandardModeCount =
    static_cast<u32>(sizeof(kDisplayStandardModes) / sizeof(kDisplayStandardModes[0]));

// Pure connector-aware mode-list builder. Places the connector's EDID/CVT
// preferred mode first (when connected), followed by standard safe modes
// without width x height duplicates. Returns true iff `connector_idx` is
// registered and connected.
inline bool DisplayBuildConnectorModeList(const DisplayTopologyManager& mgr, u32 connector_idx, DisplayMode* out_modes,
                                          u32 cap, u32* out_count)
{
    if (out_count == nullptr)
        return false;
    *out_count = 0u;
    const DisplayConnector* conn = DisplayTopologyGetConnector(mgr, connector_idx);
    if (conn == nullptr || conn->state != DisplayConnectionState::Connected)
        return false;
    if (cap == 0u || out_modes == nullptr)
        return true;

    u32 n = 0u;
    if (conn->preferred_mode.valid && conn->preferred_mode.width > 0u && conn->preferred_mode.height > 0u && n < cap)
    {
        out_modes[n++] = {conn->preferred_mode.width, conn->preferred_mode.height, "preferred"};
    }
    for (u32 i = 0u; i < kDisplayStandardModeCount && n < cap; ++i)
    {
        bool dup = false;
        for (u32 j = 0u; j < n; ++j)
        {
            if (out_modes[j].width == kDisplayStandardModes[i].width &&
                out_modes[j].height == kDisplayStandardModes[i].height)
            {
                dup = true;
                break;
            }
        }
        if (!dup)
            out_modes[n++] = kDisplayStandardModes[i];
    }
    *out_count = n;
    return true;
}

/// Snapshot of the kernel display connector topology (synchronising a live
/// virtio-gpu / firmware virtual connector if no physical heads exist yet).
DisplayTopologySnapshot DisplayGetTopologySnapshot();

/// Number of registered and currently connected display connectors.
u32 DisplayConnectorCount();
u32 DisplayConnectedCount();

/// Active primary connector index, or `kDisplayInvalidConnector` if none.
u32 DisplayPrimaryConnectorIndex();

/// Query active and preferred timings for a connected connector.
bool DisplayConnectorModeInfo(u32 connector_idx, DisplayConnectorTiming* out_active,
                              DisplayConnectorTiming* out_preferred);

/// Query selectable modes for `connector_idx` from the global topology.
bool DisplayQueryConnectorModes(u32 connector_idx, DisplayMode* out_modes, u32 cap, u32* out_count);

} // namespace duetos::drivers::gpu
