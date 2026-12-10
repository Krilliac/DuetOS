#pragma once

#include "util/types.h"

/*
 * Tray flyout — the small popup panel that opens when the user
 * clicks the chevron on the left of the system tray. Mirrors the
 * Win10/Win11 "show hidden icons" flyout: a compact pop-up
 * showing supplementary status rows (memory, CPU, battery, host
 * uptime) that don't earn a dedicated tray cell.
 *
 * Lifecycle is the same shape as the existing Calendar / NetPanel
 * popups:
 *
 *   - The mouse reader hit-tests the chevron via
 *     `TaskbarChevronBounds`, then calls `TrayFlyoutOpen(x, y)` on
 *     a click. The y is the chevron's top edge — the panel paints
 *     its body ABOVE that anchor, the way Windows tray flyouts
 *     hover above their icon.
 *   - The hover state is driven by `TrayFlyoutSetHover(true)` /
 *     `TrayFlyoutSetHover(false)` from the mouse reader's hover-
 *     poll path. The flag controls a subtle "lift" cue on the
 *     chevron itself + a 1-px glow on the popup if it's already
 *     open. We don't animate the popup geometry — the prototype's
 *     "expands a bit on hover" is approximated by drawing the
 *     chevron larger when the cursor is over it.
 *   - `TrayFlyoutClose()` ends the popup; called on a click
 *     outside the panel or on the chevron a second time.
 *
 * Painted from `DesktopCompose` after the menu / calendar / net
 * panel layer so the flyout reads as the topmost popup. Skipped
 * on themes that don't render the chevron (everything except the
 * Duet family today).
 *
 * Context: kernel. Caller holds `CompositorLock` across the open
 * / close / paint calls; the panel is single-instance so concurrent
 * opens just overwrite the previous anchor.
 */

namespace duetos::drivers::video
{

inline constexpr u32 kTrayFlyoutW = 240u;
inline constexpr u32 kTrayFlyoutH = 180u;

struct TrayFlyoutOrigin
{
    u32 x;
    u32 y;
};

/// Compute clamped top-left corner for the tray flyout anchored above
/// `(anchor_x, anchor_y)` within a `fb_w x fb_h` surface.
constexpr TrayFlyoutOrigin TrayFlyoutComputeOrigin(u32 anchor_x, u32 anchor_y, u32 fb_w, u32 fb_h)
{
    u32 px = anchor_x;
    if (fb_w >= kTrayFlyoutW && px > fb_w - kTrayFlyoutW)
    {
        px = fb_w - kTrayFlyoutW;
    }
    u32 py = (anchor_y > kTrayFlyoutH + 4u) ? (anchor_y - kTrayFlyoutH - 4u) : 0u;
    if (fb_h >= kTrayFlyoutH && py > fb_h - kTrayFlyoutH)
    {
        py = fb_h - kTrayFlyoutH;
    }
    return TrayFlyoutOrigin{px, py};
}

/// Open the flyout panel anchored at the given (x, y). The
/// implementation paints the panel ABOVE this anchor — the y
/// passed in is the top edge of the chevron (so the panel's
/// bottom edge sits flush against it). Subsequent calls just
/// re-anchor — the flyout stays single-instance.
void TrayFlyoutOpen(u32 anchor_x, u32 anchor_y);

/// Close the flyout panel. Idempotent.
void TrayFlyoutClose();

/// Whether the flyout is currently visible.
bool TrayFlyoutIsOpen();

/// Hit-test: is (x, y) inside the open panel? Returns false if
/// the panel isn't open. Used by the mouse reader to decide
/// whether a click outside dismisses the flyout.
bool TrayFlyoutContains(u32 x, u32 y);

/// Set the hover-on-chevron state. Drives the chevron's
/// "expanded" visual when the cursor is over the chevron cell —
/// approximates the prototype's "expands a bit on hover" cue
/// without animation.
void TrayFlyoutSetHover(bool hovered);
bool TrayFlyoutHovered();

/// Paint the panel into the framebuffer. No-op if not open or if
/// the framebuffer isn't available. Called by `DesktopCompose`
/// after the menu / calendar / net-panel layer.
void TrayFlyoutRedraw();

/// Update the popup's chrome to match the active theme. Called
/// by `ThemeApplyToAll` so the panel re-hues on Ctrl+Alt+Y.
void TrayFlyoutSetColours(u32 body_rgb, u32 border_rgb, u32 ink_rgb, u32 ink_dim_rgb, u32 accent_rgb, u32 accent_2_rgb);

// ---------------------------------------------------------------------------
// Unified Control Center + Per-PID HDA Audio Mixer (Wave 17 Aero Studio).
//
// Pure freestanding state machine and geometry live directly in this header
// so host-side ASan+UBSan tests exercise toggles, sliders, per-PID mixer
// callbacks, S3 trigger, and clamping without kernel globals.
// ---------------------------------------------------------------------------

inline constexpr u32 kControlCenterW = 320u;
inline constexpr u32 kControlCenterMaxStreams = 4u;
inline constexpr u32 kControlCenterToggleCount = 5u;

struct ControlCenterAudioStream
{
    u64 pid = 0;
    char name[24] = {};
    u8 volume = 100u; // 0..100
    bool muted = false;
    u8 abi_kind = 0u; // 0=Duet, 1=Pe64, 2=Elf
};

using ControlCenterListStreamsFn = u32 (*)(ControlCenterAudioStream* out_streams, u32 max_streams);
using ControlCenterSetStreamVolFn = bool (*)(u64 pid, u8 volume_pct);
using ControlCenterToggleStreamMuteFn = bool (*)(u64 pid);

enum class ControlCenterToggleId : u8
{
    Guard = 0,
    WireGuard = 1,
    Vtd = 2,
    AutoBsp = 3,
    AeroTheme = 4,
    kCount = 5,
};

enum class ControlCenterActionKind : u8
{
    None = 0,
    ToggleGuard = 1,
    ToggleWireGuard = 2,
    ToggleVtd = 3,
    ToggleAutoBsp = 4,
    ToggleAeroTheme = 5,
    SetBrightness = 6,
    SetMasterVolume = 7,
    ToggleMasterMute = 8,
    SetStreamVolume = 9,
    ToggleStreamMute = 10,
    SleepS3 = 11,
};

struct ControlCenterAction
{
    ControlCenterActionKind kind = ControlCenterActionKind::None;
    u64 pid = 0;
    u8 value = 0; // 0..100 for sliders; 0/1 for toggle target state
    bool bool_val = false;

    [[nodiscard]] constexpr bool IsValid() const noexcept { return kind != ControlCenterActionKind::None; }
};

struct ControlCenterRect
{
    u32 x = 0;
    u32 y = 0;
    u32 w = 0;
    u32 h = 0;

    [[nodiscard]] constexpr bool Contains(u32 px, u32 py) const noexcept
    {
        return w > 0u && h > 0u && px >= x && px < x + w && py >= y && py < y + h;
    }

    [[nodiscard]] constexpr bool ContainsExpandedY(u32 px, u32 py, u32 pad_y) const noexcept
    {
        if (w == 0u || h == 0u || px < x || px > x + w)
        {
            return false;
        }
        const u32 y0 = (y > pad_y) ? (y - pad_y) : 0u;
        return py >= y0 && py < y + h + pad_y;
    }
};

struct ControlCenterLayout
{
    ControlCenterRect panel = {};
    ControlCenterRect toggles[kControlCenterToggleCount] = {};
    ControlCenterRect brightness_track = {};
    ControlCenterRect master_mute_btn = {};
    ControlCenterRect master_track = {};
    ControlCenterRect stream_mute_btn[kControlCenterMaxStreams] = {};
    ControlCenterRect stream_track[kControlCenterMaxStreams] = {};
    u32 visible_streams = 0;
    ControlCenterRect s3_sleep_btn = {};
    bool valid = false;
};

[[nodiscard]] constexpr u8 ControlCenterSliderPctFromX(u32 x, u32 track_x, u32 track_w) noexcept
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
    return static_cast<u8>((pct > 100u) ? 100u : pct);
}

[[nodiscard]] constexpr ControlCenterLayout ControlCenterComputeLayout(u32 anchor_x, u32 anchor_y, u32 fb_w, u32 fb_h,
                                                                       u32 stream_count,
                                                                       bool anchor_top = false) noexcept
{
    ControlCenterLayout l{};
    if (fb_w < 160u || fb_h < 180u)
    {
        return l;
    }
    u32 vis = (stream_count > kControlCenterMaxStreams) ? kControlCenterMaxStreams : stream_count;

    constexpr u32 kPad = 12u;
    constexpr u32 kHeaderH = 22u;
    constexpr u32 kToggleH = 34u;
    constexpr u32 kGap = 6u;
    constexpr u32 kBrightBlockH = 30u;
    constexpr u32 kMixerHdrH = 16u;
    constexpr u32 kMasterRowH = 28u;
    constexpr u32 kStreamRowH = 28u;
    constexpr u32 kFooterH = 28u;
    constexpr u32 kTrackH = 6u;
    constexpr u32 kMuteW = 42u;
    constexpr u32 kMuteH = 18u;

    auto compute_h = [&](u32 n_streams) constexpr -> u32
    {
        return kPad + kHeaderH + kGap + kToggleH + kGap + kToggleH + 10u + kBrightBlockH + 8u + kMixerHdrH +
               kMasterRowH + n_streams * kStreamRowH + 10u + kFooterH + kPad;
    };

    while (vis > 0u && compute_h(vis) + 16u > fb_h)
    {
        --vis;
    }
    const u32 pw = (fb_w >= kControlCenterW + 16u) ? kControlCenterW : (fb_w - 16u);
    const u32 ph = compute_h(vis);
    if (ph > fb_h)
    {
        return l;
    }

    u32 px = anchor_x;
    if (px + pw + 8u > fb_w)
    {
        px = (fb_w > pw + 8u) ? (fb_w - pw - 8u) : 0u;
    }
    u32 py = 0u;
    if (anchor_top)
    {
        py = anchor_y + 4u;
        if (py + ph + 4u > fb_h)
        {
            py = (fb_h > ph + 4u) ? (fb_h - ph - 4u) : 0u;
        }
    }
    else
    {
        py = (anchor_y > ph + 6u) ? (anchor_y - ph - 6u) : 4u;
        if (py + ph > fb_h)
        {
            py = fb_h - ph;
        }
    }

    l.panel = ControlCenterRect{px, py, pw, ph};
    l.visible_streams = vis;
    l.valid = true;

    const u32 inner_x = px + kPad;
    const u32 inner_w = pw - 2u * kPad;
    u32 y = py + kPad + kHeaderH + kGap;

    // Row 0: 3 quick toggles (Guard, WireGuard, VT-d).
    const u32 col3_w = (inner_w - 2u * kGap) / 3u;
    l.toggles[0] = ControlCenterRect{inner_x, y, col3_w, kToggleH};
    l.toggles[1] = ControlCenterRect{inner_x + col3_w + kGap, y, col3_w, kToggleH};
    l.toggles[2] = ControlCenterRect{inner_x + 2u * (col3_w + kGap), y, inner_w - 2u * (col3_w + kGap), kToggleH};
    y += kToggleH + kGap;

    // Row 1: 2 quick toggles (Auto BSP, Aero Theme).
    const u32 col2_w = (inner_w - kGap) / 2u;
    l.toggles[3] = ControlCenterRect{inner_x, y, col2_w, kToggleH};
    l.toggles[4] = ControlCenterRect{inner_x + col2_w + kGap, y, inner_w - col2_w - kGap, kToggleH};
    y += kToggleH + 10u;

    // Brightness slider.
    l.brightness_track = ControlCenterRect{inner_x, y + 18u, inner_w, kTrackH};
    y += kBrightBlockH + 8u;

    // Per-PID HDA Audio Mixer header + Master row + per-PID stream rows.
    y += kMixerHdrH;
    const u32 slider_x = inner_x + kMuteW + 8u;
    const u32 slider_w = (inner_w > kMuteW + 8u) ? (inner_w - kMuteW - 8u) : 0u;

    l.master_mute_btn = ControlCenterRect{inner_x, y + 8u, kMuteW, kMuteH};
    l.master_track = ControlCenterRect{slider_x, y + 14u, slider_w, kTrackH};
    y += kMasterRowH;

    for (u32 i = 0; i < vis; ++i)
    {
        l.stream_mute_btn[i] = ControlCenterRect{inner_x, y + 8u, kMuteW, kMuteH};
        l.stream_track[i] = ControlCenterRect{slider_x, y + 14u, slider_w, kTrackH};
        y += kStreamRowH;
    }

    y += 10u;
    const u32 sleep_w = 108u;
    const u32 sleep_x = (inner_w > sleep_w) ? (inner_x + inner_w - sleep_w) : inner_x;
    l.s3_sleep_btn = ControlCenterRect{sleep_x, y, (inner_w > sleep_w) ? sleep_w : inner_w, kFooterH};
    return l;
}

class ControlCenterCoreState
{
  public:
    enum class DragTarget : u8
    {
        None = 0,
        Brightness = 1,
        Master = 2,
        Stream0 = 3,
        Stream1 = 4,
        Stream2 = 5,
        Stream3 = 6,
    };

    constexpr void Open(u32 ax, u32 ay, bool anchor_top = false) noexcept
    {
        open_ = true;
        anchor_x_ = ax;
        anchor_y_ = ay;
        anchor_top_ = anchor_top;
        drag_ = DragTarget::None;
    }

    constexpr void Close() noexcept
    {
        open_ = false;
        drag_ = DragTarget::None;
    }

    [[nodiscard]] constexpr bool IsOpen() const noexcept { return open_; }
    [[nodiscard]] constexpr u32 AnchorX() const noexcept { return anchor_x_; }
    [[nodiscard]] constexpr u32 AnchorY() const noexcept { return anchor_y_; }
    [[nodiscard]] constexpr bool AnchorTop() const noexcept { return anchor_top_; }

    constexpr void SetToggleState(ControlCenterToggleId id, bool enabled) noexcept
    {
        const u32 idx = static_cast<u32>(id);
        if (idx < kControlCenterToggleCount)
        {
            toggles_[idx] = enabled;
        }
    }

    [[nodiscard]] constexpr bool ToggleState(ControlCenterToggleId id) const noexcept
    {
        const u32 idx = static_cast<u32>(id);
        return (idx < kControlCenterToggleCount) ? toggles_[idx] : false;
    }

    constexpr void SetBrightness(u8 pct, bool available = true) noexcept
    {
        brightness_pct_ = (pct > 100u) ? 100u : pct;
        brightness_available_ = available;
    }

    [[nodiscard]] constexpr u8 Brightness() const noexcept { return brightness_pct_; }
    [[nodiscard]] constexpr bool BrightnessAvailable() const noexcept { return brightness_available_; }

    constexpr void SetMasterAudio(u8 vol, bool muted) noexcept
    {
        master_vol_ = (vol > 100u) ? 100u : vol;
        master_muted_ = muted;
    }

    [[nodiscard]] constexpr u8 MasterVolume() const noexcept { return master_vol_; }
    [[nodiscard]] constexpr bool MasterMuted() const noexcept { return master_muted_; }

    constexpr void SetStreams(const ControlCenterAudioStream* list, u32 count) noexcept
    {
        stream_count_ = 0;
        if (list == nullptr)
        {
            return;
        }
        const u32 n = (count > kControlCenterMaxStreams) ? kControlCenterMaxStreams : count;
        for (u32 i = 0; i < n; ++i)
        {
            streams_[i] = list[i];
            if (streams_[i].volume > 100u)
            {
                streams_[i].volume = 100u;
            }
        }
        stream_count_ = n;
    }

    [[nodiscard]] constexpr u32 StreamCount() const noexcept { return stream_count_; }

    [[nodiscard]] constexpr const ControlCenterAudioStream* StreamAt(u32 idx) const noexcept
    {
        return (idx < stream_count_) ? &streams_[idx] : nullptr;
    }

    [[nodiscard]] constexpr ControlCenterLayout Layout(u32 fb_w, u32 fb_h) const noexcept
    {
        return ControlCenterComputeLayout(anchor_x_, anchor_y_, fb_w, fb_h, stream_count_, anchor_top_);
    }

    [[nodiscard]] constexpr bool Contains(u32 x, u32 y, u32 fb_w, u32 fb_h) const noexcept
    {
        if (!open_)
        {
            return false;
        }
        const ControlCenterLayout lay = Layout(fb_w, fb_h);
        return lay.valid && lay.panel.Contains(x, y);
    }

    constexpr bool FeedMouse(u32 x, u32 y, bool press_edge, bool release_edge, bool left_down, u32 fb_w,
                             u32 fb_h) noexcept
    {
        if (!open_)
        {
            return false;
        }
        const ControlCenterLayout lay = Layout(fb_w, fb_h);
        if (!lay.valid)
        {
            return false;
        }

        if (release_edge)
        {
            const bool was_dragging = (drag_ != DragTarget::None);
            drag_ = DragTarget::None;
            if (was_dragging)
            {
                return true;
            }
        }

        if (drag_ != DragTarget::None && left_down && !press_edge)
        {
            return ApplySliderDrag(x, lay);
        }

        if (!press_edge)
        {
            return false;
        }

        if (!lay.panel.Contains(x, y))
        {
            Close();
            return true;
        }

        // Quick toggles.
        for (u32 i = 0; i < kControlCenterToggleCount; ++i)
        {
            if (lay.toggles[i].Contains(x, y))
            {
                toggles_[i] = !toggles_[i];
                pending_action_ = {};
                pending_action_.kind = ToggleActionKind(static_cast<ControlCenterToggleId>(i));
                pending_action_.bool_val = toggles_[i];
                pending_action_.value = toggles_[i] ? 1u : 0u;
                return true;
            }
        }

        // Brightness slider.
        if (lay.brightness_track.ContainsExpandedY(x, y, 7u))
        {
            drag_ = DragTarget::Brightness;
            return ApplySliderDrag(x, lay);
        }

        // Master mute & slider.
        if (lay.master_mute_btn.Contains(x, y))
        {
            master_muted_ = !master_muted_;
            pending_action_ = {};
            pending_action_.kind = ControlCenterActionKind::ToggleMasterMute;
            pending_action_.bool_val = master_muted_;
            pending_action_.value = master_muted_ ? 1u : 0u;
            return true;
        }
        if (lay.master_track.ContainsExpandedY(x, y, 7u))
        {
            drag_ = DragTarget::Master;
            return ApplySliderDrag(x, lay);
        }

        // Per-PID stream mute & sliders.
        for (u32 i = 0; i < lay.visible_streams && i < stream_count_; ++i)
        {
            if (lay.stream_mute_btn[i].Contains(x, y))
            {
                streams_[i].muted = !streams_[i].muted;
                pending_action_ = {};
                pending_action_.kind = ControlCenterActionKind::ToggleStreamMute;
                pending_action_.pid = streams_[i].pid;
                pending_action_.bool_val = streams_[i].muted;
                pending_action_.value = streams_[i].muted ? 1u : 0u;
                return true;
            }
            if (lay.stream_track[i].ContainsExpandedY(x, y, 7u))
            {
                drag_ = static_cast<DragTarget>(static_cast<u8>(DragTarget::Stream0) + i);
                return ApplySliderDrag(x, lay);
            }
        }

        // S3 Sleep button.
        if (lay.s3_sleep_btn.Contains(x, y))
        {
            pending_action_ = {};
            pending_action_.kind = ControlCenterActionKind::SleepS3;
            pending_action_.bool_val = true;
            Close();
            return true;
        }

        return true;
    }

    constexpr ControlCenterAction TakePendingAction() noexcept
    {
        const ControlCenterAction out = pending_action_;
        pending_action_ = {};
        return out;
    }

  private:
    [[nodiscard]] static constexpr ControlCenterActionKind ToggleActionKind(ControlCenterToggleId id) noexcept
    {
        switch (id)
        {
        case ControlCenterToggleId::Guard:
            return ControlCenterActionKind::ToggleGuard;
        case ControlCenterToggleId::WireGuard:
            return ControlCenterActionKind::ToggleWireGuard;
        case ControlCenterToggleId::Vtd:
            return ControlCenterActionKind::ToggleVtd;
        case ControlCenterToggleId::AutoBsp:
            return ControlCenterActionKind::ToggleAutoBsp;
        case ControlCenterToggleId::AeroTheme:
            return ControlCenterActionKind::ToggleAeroTheme;
        default:
            return ControlCenterActionKind::None;
        }
    }

    constexpr bool ApplySliderDrag(u32 x, const ControlCenterLayout& lay) noexcept
    {
        if (drag_ == DragTarget::Brightness)
        {
            const u8 pct = ControlCenterSliderPctFromX(x, lay.brightness_track.x, lay.brightness_track.w);
            brightness_pct_ = pct;
            pending_action_ = {};
            pending_action_.kind = ControlCenterActionKind::SetBrightness;
            pending_action_.value = pct;
            return true;
        }
        if (drag_ == DragTarget::Master)
        {
            const u8 pct = ControlCenterSliderPctFromX(x, lay.master_track.x, lay.master_track.w);
            master_vol_ = pct;
            master_muted_ = false;
            pending_action_ = {};
            pending_action_.kind = ControlCenterActionKind::SetMasterVolume;
            pending_action_.value = pct;
            return true;
        }
        const u8 raw = static_cast<u8>(drag_);
        const u8 base = static_cast<u8>(DragTarget::Stream0);
        if (raw >= base)
        {
            const u32 idx = static_cast<u32>(raw - base);
            if (idx < lay.visible_streams && idx < stream_count_)
            {
                const u8 pct = ControlCenterSliderPctFromX(x, lay.stream_track[idx].x, lay.stream_track[idx].w);
                streams_[idx].volume = pct;
                streams_[idx].muted = false;
                pending_action_ = {};
                pending_action_.kind = ControlCenterActionKind::SetStreamVolume;
                pending_action_.pid = streams_[idx].pid;
                pending_action_.value = pct;
                return true;
            }
        }
        return false;
    }

    bool open_ = false;
    u32 anchor_x_ = 0;
    u32 anchor_y_ = 0;
    bool anchor_top_ = false;
    bool toggles_[kControlCenterToggleCount] = {true, false, true, false, true};
    u8 brightness_pct_ = 80u;
    bool brightness_available_ = false;
    u8 master_vol_ = 80u;
    bool master_muted_ = false;
    ControlCenterAudioStream streams_[kControlCenterMaxStreams] = {};
    u32 stream_count_ = 0;
    DragTarget drag_ = DragTarget::None;
    ControlCenterAction pending_action_ = {};
};

/// Register per-PID audio mixer callbacks invoked by Control Center without
/// coupling `tray_flyout` directly to audio mixer internals.
void ControlCenterSetAudioCallbacks(ControlCenterListStreamsFn list_fn, ControlCenterSetStreamVolFn set_vol_fn,
                                    ControlCenterToggleStreamMuteFn toggle_mute_fn);

/// Open / close / query the unified Control Center popover.
void ControlCenterOpen(u32 anchor_x, u32 anchor_y, bool anchor_top = false);
void ControlCenterClose();
bool ControlCenterIsOpen();
bool ControlCenterContains(u32 x, u32 y);

/// Sync quick-toggle indicator states from kernel subsystems / Coordinator.
void ControlCenterSetToggleState(ControlCenterToggleId id, bool enabled);
void ControlCenterSyncStatus(bool guard_on, bool wg_on, bool vtd_on, bool bsp_on, bool aero_dark);

/// Feed mouse input into the open Control Center (toggles, sliders, S3 Sleep).
bool ControlCenterFeedMouse(u32 x, u32 y, bool press_edge, bool release_edge, bool left_down);

/// One-shot consume of the last user action triggered in Control Center.
ControlCenterAction ControlCenterTakePendingAction();

/// Render the Control Center popover if open (also invoked by `TrayFlyoutRedraw`).
void ControlCenterRedraw();

} // namespace duetos::drivers::video
