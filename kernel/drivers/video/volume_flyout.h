#pragma once

#include "util/types.h"

/*
 * Volume flyout — the small popup the taskbar speaker cell opens, the
 * way every desktop OS does. A mute toggle plus a horizontal master-
 * volume slider. Reads + writes the audio backend's master volume live
 * (subsystems/audio/audio_backend). Sibling of netpanel: the mouse
 * reader owns the open/close + drag state machine; this module paints
 * the panel, hit-tests its rect / slider / mute button, and applies a
 * slider position to the backend.
 *
 * Context: kernel. Redraw from DesktopCompose after the taskbar; toggle
 * from the mouse reader on a click of the speaker tray cell.
 */

namespace duetos::drivers::video
{

inline constexpr u32 kVolumeFlyoutW = 208u;
inline constexpr u32 kVolumeFlyoutH = 76u;
inline constexpr u32 kVolumeFlyoutPad = 12u;
inline constexpr u32 kVolumeFlyoutMuteW = 54u;
inline constexpr u32 kVolumeFlyoutMuteH = 24u;
inline constexpr u32 kVolumeFlyoutTrackH = 6u;
inline constexpr u32 kVolumeFlyoutThumbW = 10u;
inline constexpr u32 kVolumeFlyoutThumbH = 16u;

struct VolumeFlyoutLayout
{
    u32 panel_x;
    u32 panel_y;
    u32 panel_w;
    u32 panel_h;
    u32 mute_x;
    u32 mute_y;
    u32 mute_w;
    u32 mute_h;
    u32 track_x;
    u32 track_y;
    u32 track_w;
    u32 track_h;
};

constexpr VolumeFlyoutLayout VolumeFlyoutComputeLayout(u32 ax, u32 ay)
{
    const u32 mute_x = ax + kVolumeFlyoutPad;
    const u32 mute_y = ay + kVolumeFlyoutH - kVolumeFlyoutPad - kVolumeFlyoutMuteH;
    const u32 track_x = mute_x + kVolumeFlyoutMuteW + 12u;
    const u32 track_y = mute_y + kVolumeFlyoutMuteH / 2u - kVolumeFlyoutTrackH / 2u;
    const u32 right = ax + kVolumeFlyoutW - kVolumeFlyoutPad;
    const u32 track_w = (right > track_x) ? (right - track_x) : 0u;
    return VolumeFlyoutLayout{
        .panel_x = ax,
        .panel_y = ay,
        .panel_w = kVolumeFlyoutW,
        .panel_h = kVolumeFlyoutH,
        .mute_x = mute_x,
        .mute_y = mute_y,
        .mute_w = kVolumeFlyoutMuteW,
        .mute_h = kVolumeFlyoutMuteH,
        .track_x = track_x,
        .track_y = track_y,
        .track_w = track_w,
        .track_h = kVolumeFlyoutTrackH,
    };
}

/// Map a pointer X coordinate onto [0, 100] with rounded integer division.
constexpr u32 VolumeFlyoutPercentFromX(u32 x, u32 track_x, u32 track_w)
{
    if (track_w == 0u || x <= track_x)
    {
        return 0u;
    }
    if (x >= track_x + track_w)
    {
        return 100u;
    }
    const u64 num = static_cast<u64>(x - track_x) * 100ULL + static_cast<u64>(track_w / 2u);
    const u32 pct = static_cast<u32>(num / static_cast<u64>(track_w));
    return (pct > 100u) ? 100u : pct;
}

/// Compute thumb left edge strictly clamped within [track_x, track_x + track_w - thumb_w].
constexpr u32 VolumeFlyoutThumbX(u32 track_x, u32 track_w, u32 pct, u32 thumb_w)
{
    if (pct > 100u)
    {
        pct = 100u;
    }
    if (track_w <= thumb_w)
    {
        return track_x;
    }
    const u32 travel = track_w - thumb_w;
    return track_x + static_cast<u32>((static_cast<u64>(travel) * pct + 50ULL) / 100ULL);
}

/// Step volume level by 5% per wheel notch with overflow-safe [0, 100] clamping.
constexpr u32 VolumeFlyoutStepWheel(u32 current_pct, i32 dz)
{
    if (current_pct > 100u)
    {
        current_pct = 100u;
    }
    if (dz > 20)
    {
        dz = 20;
    }
    if (dz < -20)
    {
        dz = -20;
    }
    const i32 next = static_cast<i32>(current_pct) + dz * 5;
    if (next <= 0)
    {
        return 0u;
    }
    if (next >= 100)
    {
        return 100u;
    }
    return static_cast<u32>(next);
}

/// Open the flyout with (ax, ay) as the upper-left corner. Idempotent.
void VolumeFlyoutOpen(u32 ax, u32 ay);

/// On Duet Aero Studio themes, opens the unified Control Center popover
/// (including Per-PID HDA mixer); on legacy themes, opens the compact
/// VolumeFlyout at `(ax, ay)`.
void VolumeFlyoutOpenOrControlCenter(u32 ax, u32 ay);
void VolumeFlyoutClose();
bool VolumeFlyoutIsOpen();

/// Render if open. Re-reads master volume + mute each call so the slider
/// reflects the live backend state.
void VolumeFlyoutRedraw();

/// Whole-panel hit-test (chrome included).
bool VolumeFlyoutContains(u32 x, u32 y);

/// Slider-track hit-test (with a generous vertical margin so a click
/// near the track grabs it). SetFromX maps an x within the track to a
/// 0..100 master volume, applies it, and un-mutes (adjusting volume
/// always un-mutes — the convention every tray slider follows).
bool VolumeFlyoutSliderContains(u32 x, u32 y);
void VolumeFlyoutSetFromX(u32 x);

/// Interactive slider drag & mouse-wheel support.
void VolumeFlyoutBeginDrag(u32 x);
void VolumeFlyoutUpdateDrag(u32 x);
void VolumeFlyoutEndDrag();
bool VolumeFlyoutIsDragging();
bool VolumeFlyoutOnWheel(i32 dz);

/// Mute-button hit-test.
bool VolumeFlyoutMuteContains(u32 x, u32 y);

u32 VolumeFlyoutWidth();
u32 VolumeFlyoutHeight();

} // namespace duetos::drivers::video
