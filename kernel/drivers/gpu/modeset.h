#pragma once

#include "drivers/gpu/display_connector.h"
#include "drivers/gpu/intel_display.h"
#include "util/types.h"

/*
 * DuetOS — runtime display modeset coordinator.
 *
 * The boot path elects a framebuffer geometry once (the mode GRUB set,
 * 1280x800 by default, or a virtio-gpu scanout) and the compositor paints
 * into it. This module lets a user change resolution at runtime from the
 * Settings ▸ Display panel.
 *
 * Backends:
 *   - virtio-gpu (`-vga virtio`): tear the old 2D resource + backing down,
 *     build a new one at the requested size and rebind the framebuffer to
 *     the new backing.
 *   - Bochs VBE (QEMU `-vga std`, the default VGA; PCI 1234:1111): program
 *     the mode through the VBE ports and rebind the framebuffer to the same
 *     linear aperture at the new geometry (modeset_bochs.h). Refused when
 *     the live framebuffer is not inside that device's BAR0, in safe mode
 *     and under `nomodeset`.
 *   - VMware SVGA II (VMware, VirtualBox VMSVGA, QEMU `-vga vmware`; PCI
 *     15AD:0405): program the mode through the register ports and rebind
 *     the framebuffer at the pitch the device reports (svga2.h).
 * Either way the (old-sized) compose shadow is dropped so the compositor
 * re-allocates at the new geometry.
 *
 * What this module does NOT do: move windows. Nothing calls
 * `DisplaySetMode*` directly except `video::DesktopSetResolution`
 * (widget.h), which follows the switch with
 * `DesktopRelayoutAfterModeChange` so windows stay reachable and
 * maximized / snapped windows fit the new work area. Settings and the
 * shell's `vbe W H` both go through it
 * (tools/test/test-modeset-single-path-contract.py).
 *
 * On any other backend (firmware framebuffer passthrough, a vendor GPU)
 * `DisplayModesetAvailable()` returns false and `DisplaySetMode` returns
 * false without touching anything; the Settings panel then shows the
 * read-only info it always did.
 *
 * Context: kernel task context. `DisplaySetMode*` runs with CompositorLock
 * held and outside a compose pass (the ui-ticker, the Settings input
 * handlers, the shell command), which makes the caller the only compositor
 * user for the duration.
 */

namespace duetos::drivers::gpu
{

struct DisplayMode
{
    u32 width;
    u32 height;
    const char* label; // e.g. "1024 x 768"
};

/// The short, safe list of selectable modes (`kDisplayStandardModes`
/// below). Bounded to sizes whose BGRA backing is a reasonable contiguous
/// allocation and that the virtio-gpu host and Bochs VBE accept.
/// Index 0..DisplayModeCount()-1.
const DisplayMode& DisplayModeAt(u32 index);
u32 DisplayModeCount();

/// Index of the mode matching the live framebuffer geometry, or
/// DisplayModeCount() if the current geometry isn't in the list (a
/// firmware mode such as 1152x864 that we don't offer to set).
u32 DisplayCurrentModeIndex();

/// True iff a runtime resolution change is possible on this boot: a live
/// virtio-gpu scanout owns the framebuffer, or the framebuffer is the
/// linear aperture of a VMware SVGA II or Bochs VBE device. Cheap enough to poll per frame;
/// false (not cached) while the GPU driver domain is restarting.
bool DisplayModesetAvailable();

/// Call once after the "framebuffer" driver domain re-initialised, with
/// CompositorLock held. The restart replays the boot-time geometry, but a
/// Bochs or SVGA II controller stays in the mode it was last programmed
/// to; this binds the framebuffer to that mode (Bochs: as read back from
/// the controller), so both agree and the user's resolution survives the restart. True
/// iff the framebuffer was re-bound. No-op while the controller still
/// shows the boot mode.
bool DisplayResyncFramebufferAfterRestart();

/// Outcome of a runtime resolution change attempt. Distinguishes a committed
/// primary geometry change with degraded secondary mirrors from a true
/// prior-geometry recovery or outright failure so callers (Settings revert
/// timer, topology updates) always match the live framebuffer geometry.
enum class DisplaySetModeResult : u8
{
    kApplied,                // primary and mirrors committed at requested geometry
    kAppliedDegradedMirrors, // primary committed at requested geometry, mirror rebind degraded
    kRecoveredPrior,         // requested mode failed; display recovered at prior geometry
    kFailed,                 // refused before the device was touched (busy, unavailable, out of range)
    kFailedFrameLost,        // failed after it was touched, and the way back failed too: no picture any more
};

/// Change the live display resolution to (width, height) and return the
/// detailed outcome (see `DisplaySetModeResult`).
DisplaySetModeResult DisplaySetModeDetailed(u32 width, u32 height);

/// Change the live display resolution to (width, height).
///   1. virtio-gpu reset-scanout (new resource + backing), or a Bochs VBE
///      mode write
///   2. rebind the framebuffer to the new backing / geometry
///   3. drop the old-sized compose shadow + snapshot, so the next compose
///      repaints in full
/// Returns true whenever the live primary geometry moved to (width, height)
/// (`kApplied` or `kAppliedDegradedMirrors`), or false when the prior mode was
/// kept/recovered or modeset failed.
bool DisplaySetMode(u32 width, u32 height);

// ---- Connector-aware multi-monitor mode queries -------------------

inline constexpr DisplayMode kDisplayStandardModes[] = {
    {800u, 600u, "800 x 600"},     {1024u, 768u, "1024 x 768"}, {1280u, 720u, "1280 x 720"},
    {1280u, 800u, "1280 x 800"},   {1440u, 900u, "1440 x 900"}, {1600u, 900u, "1600 x 900"},
    {1920u, 1080u, "1920 x 1080"},
};

inline constexpr u32 kDisplayStandardModeCount =
    static_cast<u32>(sizeof(kDisplayStandardModes) / sizeof(kDisplayStandardModes[0]));

/// Index of width x height in `kDisplayStandardModes`, or
/// `kDisplayStandardModeCount` when the list does not offer it. Pure.
constexpr u32 DisplayModeIndexFor(u32 width, u32 height)
{
    for (u32 i = 0u; i < kDisplayStandardModeCount; ++i)
    {
        if (kDisplayStandardModes[i].width == width && kDisplayStandardModes[i].height == height)
            return i;
    }
    return kDisplayStandardModeCount;
}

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

// ---- Live multi-connector hotplug, EDID sync & signal planning ----

enum class DisplaySignalKind : u8
{
    None = 0u,
    DisplayPort, // eDP or external DisplayPort (DPCD CR+EQ link training + M/N)
    Hdmi,        // HDMI (TMDS clock + CTA-861 AVI InfoFrame)
    Virtual,     // Virtual / QEMU virtio-gpu / firmware scanout
};

struct DisplayConnectorSignalPlan
{
    bool valid = false;
    u32 connector_idx = kDisplayInvalidConnector;
    DisplayConnectorKind connector_kind = DisplayConnectorKind::None;
    DisplaySignalKind signal_kind = DisplaySignalKind::None;
    u8 ddi_port = 0u;
    bool edid_valid = false;
    u64 last_hpd_ms = 0ull;
    DisplayConnectorTiming timing{};

    // Populated when `signal_kind == DisplaySignalKind::DisplayPort` (eDP / DP).
    intel::IntelDpLinkPlan dp_plan{};

    // Populated when `signal_kind == DisplaySignalKind::Hdmi`.
    intel::IntelHdmiTmdsPlan hdmi_tmds{};
    intel::HdmiAviInfoFrameConfig hdmi_avi_cfg{};
    intel::HdmiAviInfoFrame hdmi_avi{};
};

/// Register a physical (or virtual) connector in `DisplayTopologyGlobal()`.
/// Returns its connector index (0..kDisplayMaxConnectors-1) or
/// `kDisplayInvalidConnector` if full or invalid.
u32 DisplayRegisterPhysicalConnector(DisplayConnectorKind kind, u8 ddi_port, const char* name);

/// Handle a live hotplug (HPD) connect or disconnect event for `connector_idx`.
/// Updates `DisplayTopologyGlobal()`, applies EDID preferred timing via
/// `DisplaySelectModeFromEdidBytes` (or CVT-RBv1 fallback), runs deterministic
/// primary-connector failover if the active primary disconnected, and populates
/// HDMI AVI InfoFrame / DPCD link-training signal-plan metadata on the
/// connector. Returns true iff `connector_idx` is registered and handled.
bool DisplayHandleHotplugEvent(u32 connector_idx, bool connected, const u8* edid_bytes, u32 edid_len, u64 now_ms);

/// Query the computed signal plan for connected connector `connector_idx`:
/// HDMI TMDS + CTA-861 AVI InfoFrame for HDMI connectors, DPCD lane-count /
/// link-rate CR+EQ training parameters for DP/eDP connectors, or virtual
/// scanout timing for Virtual connectors. Returns false and clears `*out` if
/// `out == nullptr`, unregistered, or disconnected.
bool DisplayGetConnectorSignalPlan(u32 connector_idx, DisplayConnectorSignalPlan* out);

/// Reset `DisplayTopologyGlobal()` and all cached connector signal plans.
void DisplayResetTopology(u32 debounce_ms = kDisplayDefaultHpdDebounceMs);

/// One row of a head list, e.g. "Display 2: 1280 x 800 (primary)" or
/// "Display 3: disconnected". Pure: the caller supplies the three words (so
/// UI text stays with the UI) and the numbers; `ordinal` is 1-based. Always
/// NUL-terminates when `cap != 0`; returns the length written, truncating
/// at `cap - 1`. No allocation.
constexpr u32 DisplayFormatHeadLine(char* out, u32 cap, u32 ordinal, bool connected, bool primary, u32 width,
                                    u32 height, const char* word_display, const char* word_disconnected,
                                    const char* word_primary)
{
    if (out == nullptr || cap == 0u)
        return 0u;
    u32 o = 0u;
    const auto put = [&](char c)
    {
        if (o + 1u < cap)
            out[o++] = c;
    };
    const auto puts = [&](const char* s)
    {
        for (u32 i = 0u; s != nullptr && s[i] != '\0'; ++i)
            put(s[i]);
    };
    const auto putu = [&](u32 v)
    {
        char tmp[10] = {};
        u32 n = 0u;
        do
        {
            tmp[n++] = static_cast<char>('0' + (v % 10u));
            v /= 10u;
        } while (v != 0u && n < 10u);
        while (n != 0u)
            put(tmp[--n]);
    };
    puts(word_display);
    put(' ');
    putu(ordinal);
    puts(": ");
    if (!connected)
    {
        puts(word_disconnected);
    }
    else
    {
        putu(width);
        puts(" x ");
        putu(height);
        if (primary)
        {
            puts(" (");
            puts(word_primary);
            put(')');
        }
    }
    out[o] = '\0';
    return o;
}

} // namespace duetos::drivers::gpu
