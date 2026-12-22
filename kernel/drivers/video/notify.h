#pragma once

#include "drivers/video/blend_math.h"
#include "util/types.h"

/*
 * Notification toasts — v0.
 *
 * A single transient banner painted at the bottom-right of the
 * desktop, above the taskbar and below the cursor. Other kernel
 * code calls `NotifyShow(text)` to surface a one-line message;
 * the toast disappears `kNotifyDefaultTtlTicks` seconds later,
 * however often the desktop composes. Mirrors the behaviour an
 * end user expects from a system tray ("file saved", "battery
 * low", "no network"), without coupling any caller to a window.
 *
 * Storage: single global slot. A second `NotifyShow` while a
 * toast is live overwrites it and resets the TTL — the user
 * always sees the most recent message. v0 deliberately doesn't
 * queue: a stack of stale notifications is worse than the latest
 * one only.
 *
 * Context: kernel. `NotifyShow` is task-safe (single store under
 * the compositor lock that the caller already holds); `NotifyRedraw`
 * runs on the ui-ticker thread inside DesktopCompose.
 */

namespace duetos::drivers::video
{

inline constexpr u32 kNotifyMaxText = 80;
inline constexpr u32 kNotifyDefaultTtlTicks = 3; // seconds

/// Severity classification for a toast. Drives the panel
/// background colour so an operator can distinguish a passive
/// status update ("file saved") from a warning ("battery 5%")
/// or an error ("write failed") at a glance. Stored in the
/// history ring so the Notification Center can colour rows
/// after the live toast has expired.
enum class NotifyKind : u8
{
    Info = 0,    // theme accent — neutral status update
    Success = 1, // green band — operation completed
    Warning = 2, // amber band — attention requested
    Error = 3,   // red band   — operation failed
};

/// Pure freestanding theme snapshot used to derive Aurora Dark / Aurora Light
/// frosted-glass overlay palettes (zero kernel dependencies; host-testable).
struct OverlayFrostedThemeInput
{
    bool tactility_enabled;
    u32 surface_radius;
    u8 glass_alpha;
    u8 sheen_alpha;
    u8 hover_lift_alpha;
    u8 shadow_intensity_active;
    u32 surface_bg;
    u32 surface_border;
    u32 surface_fg;
    u32 accent;
    u32 accent_peer;
};

/// Resolved Aurora frosted-glass surface palette shared across shell overlays
/// (`notify`, `calendar`, `volume_flyout`, `netpanel`, `tray_flyout`,
/// `desktop_gadgets`, `dialog`, `modal_input`).
struct OverlayFrostedPalette
{
    bool aurora_glass;
    bool is_light;
    u32 corner_radius;
    u8 glass_alpha;
    u32 surface_rgb;
    u32 glass_argb;
    u32 border_rgb;
    u32 sheen_argb;
    u32 ink_rgb;
    u32 muted_ink_rgb;
    u32 accent_rgb;
    u32 accent_ink_rgb;
    u32 accent_peer_rgb;
    u32 control_fill_rgb;
    u32 control_hover_rgb;
    u32 divider_rgb;
    u32 success_rgb;
    u32 warning_rgb;
    u32 danger_rgb;
    u32 input_bg_rgb;
    u32 input_ink_rgb;
};

/// Approximate Rec. 601 perceived luminance in `[0, 255]` for `0x00RRGGBB`.
constexpr u32 OverlayRgbLuma(u32 rgb)
{
    const u32 r = (rgb >> 16) & 0xFFu;
    const u32 g = (rgb >> 8) & 0xFFu;
    const u32 b = rgb & 0xFFu;
    return (77u * r + 150u * g + 29u * b) >> 8;
}

/// Rec. 601 contrast-safe ink (`0x00RRGGBB`) for text placed on `bg_rgb`.
constexpr u32 OverlayContrastInk(u32 bg_rgb)
{
    return (OverlayRgbLuma(bg_rgb) > 140u) ? 0x00111824u : 0x00F4F7FAu;
}

/// Derive an Aurora frosted-glass palette for Dark and Light themes while
/// cleanly opting flat/Classic themes out (`aurora_glass == false`).
constexpr OverlayFrostedPalette ComputeOverlayFrostedPalette(const OverlayFrostedThemeInput& in)
{
    OverlayFrostedPalette p{};
    p.aurora_glass =
        in.tactility_enabled && (in.surface_radius > 0u) && (in.glass_alpha != 0u) && (in.glass_alpha != 255u);
    p.is_light = OverlayRgbLuma(in.surface_bg) > 128u;
    p.corner_radius = p.aurora_glass ? ((in.surface_radius > 12u) ? 12u : in.surface_radius) : 0u;
    p.surface_rgb = p.is_light ? BlendOver(in.surface_bg, 0x00FFFFFFu, 110u) : (in.surface_bg & 0x00FFFFFFu);
    const u8 min_alpha = p.is_light ? u8{218u} : u8{204u};
    p.glass_alpha = (in.glass_alpha > min_alpha) ? in.glass_alpha : min_alpha;
    p.glass_argb = (static_cast<u32>(p.glass_alpha) << 24) | (p.surface_rgb & 0x00FFFFFFu);
    p.border_rgb =
        p.is_light ? BlendOver(in.surface_border, 0x00111824u, 44u) : BlendOver(in.surface_border, 0x00FFFFFFu, 42u);
    const u8 min_sheen = p.is_light ? u8{160u} : u8{72u};
    const u8 eff_sheen = (in.sheen_alpha > min_sheen) ? in.sheen_alpha : min_sheen;
    p.sheen_argb = (static_cast<u32>(eff_sheen) << 24) | 0x00FFFFFFu;
    p.ink_rgb = p.is_light ? 0x00111824u : 0x00EFF4F9u;
    p.muted_ink_rgb = p.is_light ? 0x003B4656u : 0x009AA8B8u;
    p.accent_rgb = in.accent & 0x00FFFFFFu;
    p.accent_ink_rgb = OverlayContrastInk(p.accent_rgb);
    p.accent_peer_rgb =
        p.is_light ? 0x009A5B06u : ((in.accent_peer != 0u) ? (in.accent_peer & 0x00FFFFFFu) : 0x00F5B73Au);
    p.control_fill_rgb =
        p.is_light ? BlendOver(p.surface_rgb, 0x00111824u, 22u) : BlendOver(p.surface_rgb, 0x00FFFFFFu, 24u);
    p.control_hover_rgb =
        p.is_light ? BlendOver(p.surface_rgb, 0x00111824u, 42u) : BlendOver(p.surface_rgb, 0x00FFFFFFu, 48u);
    p.divider_rgb =
        p.is_light ? BlendOver(p.surface_rgb, 0x00111824u, 32u) : BlendOver(p.surface_rgb, 0x00FFFFFFu, 30u);
    p.success_rgb = p.is_light ? 0x000E8A5Cu : 0x0034D399u;
    p.warning_rgb = p.is_light ? 0x00B4690Eu : 0x00F5B73Au;
    p.danger_rgb = p.is_light ? 0x00C82828u : 0x00F05252u;
    p.input_bg_rgb = p.is_light ? 0x00FFFFFFu : 0x0011161Eu;
    p.input_ink_rgb = p.is_light ? 0x00111824u : 0x00EFF4F9u;
    return p;
}

/// Severity accent colour for Aurora frosted toast cards.
constexpr u32 NotifyCategoryAccentRgb(NotifyKind kind, const OverlayFrostedPalette& pal)
{
    switch (kind)
    {
    case NotifyKind::Success:
        return pal.success_rgb;
    case NotifyKind::Warning:
        return pal.warning_rgb;
    case NotifyKind::Error:
        return pal.danger_rgb;
    case NotifyKind::Info:
    default:
        return pal.accent_rgb;
    }
}

/// Computed toast card layout (host-testable; clamped inside framebuffer).
struct NotifyToastLayout
{
    bool valid;
    u32 box_x;
    u32 box_y;
    u32 box_w;
    u32 box_h;
    u32 stripe_x;
    u32 stripe_y;
    u32 stripe_w;
    u32 stripe_h;
    u32 text_x;
    u32 text_y;
    u32 text_w;
    u32 text_h;
};

constexpr NotifyToastLayout ComputeNotifyToastLayout(u32 fb_w, u32 fb_h, u32 taskbar_h, u32 text_w, u32 text_h,
                                                     bool aurora_glass)
{
    NotifyToastLayout out{};
    if (fb_w == 0u || fb_h == 0u || text_w == 0u)
    {
        return out;
    }
    const u32 eff_text_h = (text_h > 0u) ? text_h : 8u;
    const u32 left_pad = aurora_glass ? 20u : 12u; // 6px inset + 4px accent stripe + 10px gap on Aurora
    const u32 right_pad = aurora_glass ? 14u : 12u;
    const u32 pad_y = aurora_glass ? 9u : 6u;
    const u32 stripe_w = aurora_glass ? 4u : 0u;
    const u32 margin = aurora_glass ? 12u : 8u;
    const u32 raw_box_w = left_pad + text_w + right_pad;
    const u32 box_h = eff_text_h + 2u * pad_y;
    if (fb_w <= 2u * margin || box_h + margin > fb_h)
    {
        return out;
    }
    const u32 max_box_w = fb_w - 2u * margin;
    const u32 box_w = (raw_box_w > max_box_w) ? max_box_w : raw_box_w;
    const u32 box_x = fb_w - box_w - margin;
    const u32 baseline = (fb_h > taskbar_h) ? (fb_h - taskbar_h) : fb_h;
    const u32 box_y = (baseline > box_h + margin) ? (baseline - box_h - margin) : 0u;

    out.valid = true;
    out.box_x = box_x;
    out.box_y = box_y;
    out.box_w = box_w;
    out.box_h = box_h;
    out.stripe_x = box_x + (aurora_glass ? 6u : 0u);
    out.stripe_y = box_y + (aurora_glass ? 6u : 0u);
    out.stripe_w = stripe_w;
    out.stripe_h = (aurora_glass && box_h > 12u) ? (box_h - 12u) : box_h;
    out.text_x = box_x + left_pad;
    out.text_y = box_y + pad_y;
    out.text_w = (box_w > left_pad + right_pad) ? (box_w - left_pad - right_pad) : 0u;
    out.text_h = eff_text_h;
    return out;
}

/// Display `text` (truncated to kNotifyMaxText) for the default
/// TTL. nullptr / empty text dismisses any active toast.
/// Equivalent to `NotifyShowKind(text, NotifyKind::Info)`.
void NotifyShow(const char* text);

/// Display `text` for `ttl_ticks` seconds, however often the desktop
/// composes in the meantime.
/// `ttl_ticks == 0` dismisses any active toast. Equivalent to
/// `NotifyShowKindFor(text, NotifyKind::Info, ttl_ticks)`.
void NotifyShowFor(const char* text, u32 ttl_ticks);

/// Display `text` with explicit severity. Default TTL.
void NotifyShowKind(const char* text, NotifyKind kind);

/// Full-form: display `text` with explicit severity and TTL.
/// Coalesces against the history ring's front by (text, kind):
/// pushing the same kind+text pair twice in a row leaves the
/// ring unchanged. Different kind with the same text DOES push
/// — operators want to see the transition from Info to Error.
void NotifyShowKindFor(const char* text, NotifyKind kind, u32 ttl_ticks);

/// True iff a toast is currently visible.
bool NotifyIsActive();

/// True while a toast is live, and after that until a compose has run
/// without it: the frame on screen still shows a toast that expired or was
/// taken back. The ui-ticker composes for this; comparing two samples of
/// NotifyIsActive would miss a toast that came and went between two passes.
/// Caller holds the compositor lock.
bool NotifyNeedsCompose();

/// Paint the active toast at the bottom-right of the desktop.
/// Called by DesktopCompose between NetPanelRedraw and the
/// caret. The first call after the toast's deadline clears it and
/// later calls are no-ops; the ui-ticker composes for that.
void NotifyRedraw();

/// True when the toast on the screen covers (x, y): the box the last
/// NotifyRedraw painted. Compositor lock held.
bool NotifyContains(u32 x, u32 y);

/// Take the live toast off the screen (a press on it). Its history row
/// stays. Compositor lock held.
void NotifyDismiss();

/// One-shot self-test: shows + dismisses a toast through the
/// public API and asserts state transitions match, then drives
/// a synthetic Paint through the Pass D WidgetGroup chain
/// (AppPanel + AppLabel) to confirm the chrome composition
/// inlines without faulting. Restores idle state before
/// returning. Emits `[notify-selftest] PASS` / `FAIL`.
void NotifySelfTest();

/// Pass D umbrella accessor — true iff the most recent
/// NotifySelfTest() invocation ran every check (including the
/// synthetic WidgetGroup Paint) without error.
bool NotifySelfTestPassed();

/// History ring — last `kNotifyHistoryCap` displayed toasts,
/// newest first. The Notification Center / "what was that
/// toast that flashed by?" UI reads from this. Empty slots
/// are NUL-only.
inline constexpr u32 kNotifyHistoryCap = 16;

/// Number of populated entries in the history ring (≤
/// `kNotifyHistoryCap`).
u32 NotifyHistoryCount();

/// Read entry `idx` (0 = most-recent). Copies up to
/// `cap - 1` bytes + NUL terminator into `out`. Returns the
/// number of bytes written (excluding NUL); 0 if `idx` is out
/// of range or `out` is null.
u32 NotifyHistoryGet(u32 idx, char* out, u32 cap);

/// Read the severity of entry `idx`. Returns `NotifyKind::Info`
/// for out-of-range indices so callers don't need a second
/// bounds check.
NotifyKind NotifyHistoryGetKind(u32 idx);

/// Drop every entry in the history ring. The live toast (if any)
/// is left alone — operators dismiss that with `NotifyShow(nullptr)`
/// or wait for the TTL. After this call `NotifyHistoryCount()`
/// returns 0.
void NotifyHistoryClear();

/// Toasts the task `task_id` raises go nowhere: neither on the screen nor in
/// the history, and what is there stays. 0 ends it. For a caller that runs
/// another one's callback and tells the user itself: dialog.cpp, when a session
/// change ended a dialog and its Cancel callback would speak for a user who did
/// not cancel. Toasts of other tasks are not touched. One task at a time (the
/// pending-dialog slot has one drainer). Any context.
void NotifyMuteTask(u64 task_id);

/// Desktop handover scrub: drop the history ring AND the live toast, and
/// zero every text byte (NotifyHistoryClear only empties the entries).
/// Caller holds the compositor lock.
void NotifyScrubAll();

} // namespace duetos::drivers::video
