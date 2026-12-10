#pragma once

#include "util/types.h"

/*
 * DuetOS Win+` Quake Shell Dropdown Overlay (Wave 17 Aero Studio).
 *
 * Translucent cobalt glass slide-down terminal overlay anchored just below
 * the 26px Top Utility Strip (`y = top_strip_h`), spanning ~70% framebuffer
 * width x ~42% framebuffer height with smooth ease-out drop animation
 * (`0..255`). Shares the live kernel shell session through `apps/terminal.h`
 * (`TerminalSnapshotRecentLines`, `TerminalFeedCharDirect`,
 * `TerminalFeedKeyDirect`).
 *
 * Pure freestanding geometry and animation state live directly in this
 * header so host ASan+UBSan tests exercise toggle, animation stepping,
 * ease-out drop progression, and clamping at arbitrary resolutions without
 * kernel globals.
 *
 * Context: kernel. Caller holds `CompositorLock` across Open / Close /
 * Toggle / FeedKey / FeedChar / FeedMouse / StepAnim / Redraw.
 */

namespace duetos::drivers::video
{

inline constexpr u32 kQuakeHeaderH = 26u;
inline constexpr u32 kQuakePromptBarH = 22u;
inline constexpr u32 kQuakeCellW = 8u;
inline constexpr u32 kQuakeCellH = 12u;
inline constexpr u32 kQuakePadX = 12u;
inline constexpr u32 kQuakePadY = 6u;
inline constexpr u32 kQuakeMaxSnapLines = 32u;
inline constexpr u32 kQuakeLineStride = 104u;
inline constexpr u8 kQuakeAnimStep = 48u;

struct QuakeShellRect
{
    u32 x = 0;
    u32 y = 0;
    u32 w = 0;
    u32 h = 0;

    [[nodiscard]] constexpr bool Contains(u32 px, u32 py) const noexcept
    {
        return w > 0u && h > 0u && px >= x && px < x + w && py >= y && py < y + h;
    }
};

struct QuakeShellCoreLayout
{
    QuakeShellRect panel = {};
    QuakeShellRect header = {};
    QuakeShellRect close_btn = {};
    QuakeShellRect body = {};
    QuakeShellRect prompt_bar = {};
    u32 target_h = 0;
    u32 visible_rows = 0;
    u32 visible_cols = 0;
    bool valid = false;
};

/// Quadratic ease-out mapping [0..255] -> [0..255] with exact endpoints.
[[nodiscard]] constexpr u32 QuakeShellEaseOut(u8 progress) noexcept
{
    if (progress == 0u)
    {
        return 0u;
    }
    if (progress == 255u)
    {
        return 255u;
    }
    const u32 inv = 255u - static_cast<u32>(progress);
    const u32 eased = 255u - (inv * inv) / 255u;
    return (eased > 255u) ? 255u : eased;
}

/// Compute clamped slide-down Quake Shell geometry anchored directly below
/// `top_strip_h` within a `fb_w x fb_h` framebuffer at animation progress
/// `anim_progress` (`0` = hidden, `255` = fully extended).
[[nodiscard]] constexpr QuakeShellCoreLayout ComputeQuakeShellLayout(u32 fb_w, u32 fb_h, u32 top_strip_h,
                                                                     u8 anim_progress) noexcept
{
    QuakeShellCoreLayout l{};
    if (fb_w < 200u || fb_h < 160u || top_strip_h >= fb_h)
    {
        return l;
    }

    const u32 max_w = (fb_w > 24u) ? (fb_w - 24u) : fb_w;
    u32 pw = (fb_w * 70u) / 100u;
    if (pw < 320u)
    {
        pw = (max_w < 320u) ? max_w : 320u;
    }
    if (pw > max_w)
    {
        pw = max_w;
    }
    const u32 px = (fb_w - pw) / 2u;

    const u32 avail_h = fb_h - top_strip_h;
    const u32 max_h = (avail_h > 48u) ? (avail_h - 48u) : avail_h;
    u32 target_h = (fb_h * 42u) / 100u;
    if (target_h < 140u)
    {
        target_h = (max_h < 140u) ? max_h : 140u;
    }
    if (target_h > max_h)
    {
        target_h = max_h;
    }
    if (target_h < kQuakeHeaderH + kQuakePromptBarH + kQuakeCellH)
    {
        return l;
    }

    l.target_h = target_h;
    if (anim_progress == 0u)
    {
        return l;
    }

    const u32 eased = QuakeShellEaseOut(anim_progress);
    u32 cur_h = (target_h * eased + 127u) / 255u;
    if (cur_h < kQuakeHeaderH)
    {
        cur_h = kQuakeHeaderH;
    }
    if (cur_h > target_h)
    {
        cur_h = target_h;
    }
    if (top_strip_h + cur_h > fb_h)
    {
        cur_h = fb_h - top_strip_h;
    }

    l.panel = QuakeShellRect{px, top_strip_h, pw, cur_h};
    l.header = QuakeShellRect{px, top_strip_h, pw, (cur_h < kQuakeHeaderH) ? cur_h : kQuakeHeaderH};
    constexpr u32 kCloseW = 54u;
    constexpr u32 kCloseH = 18u;
    if (pw > kCloseW + 16u && l.header.h >= kCloseH + 4u)
    {
        l.close_btn =
            QuakeShellRect{px + pw - kCloseW - 8u, top_strip_h + (l.header.h - kCloseH) / 2u, kCloseW, kCloseH};
    }

    if (cur_h > kQuakeHeaderH + kQuakePromptBarH)
    {
        l.prompt_bar = QuakeShellRect{px, top_strip_h + cur_h - kQuakePromptBarH, pw, kQuakePromptBarH};
        const u32 body_y = top_strip_h + kQuakeHeaderH;
        const u32 body_h = cur_h - kQuakeHeaderH - kQuakePromptBarH;
        l.body =
            QuakeShellRect{px + kQuakePadX, body_y + kQuakePadY, (pw > 2u * kQuakePadX) ? (pw - 2u * kQuakePadX) : 0u,
                           (body_h > 2u * kQuakePadY) ? (body_h - 2u * kQuakePadY) : 0u};
        l.visible_rows = l.body.h / kQuakeCellH;
        if (l.visible_rows > kQuakeMaxSnapLines)
        {
            l.visible_rows = kQuakeMaxSnapLines;
        }
        l.visible_cols = l.body.w / kQuakeCellW;
        if (l.visible_cols + 1u > kQuakeLineStride)
        {
            l.visible_cols = kQuakeLineStride - 1u;
        }
    }
    l.valid = true;
    return l;
}

class QuakeShellCoreState
{
  public:
    constexpr void Open() noexcept { target_open_ = true; }
    constexpr void Close() noexcept { target_open_ = false; }
    constexpr void Toggle() noexcept { target_open_ = !target_open_; }

    constexpr void SetAnimProgressImmediate(u8 progress) noexcept { anim_progress_ = progress; }

    [[nodiscard]] constexpr bool IsTargetOpen() const noexcept { return target_open_; }
    [[nodiscard]] constexpr bool IsVisible() const noexcept { return target_open_ || anim_progress_ > 0u; }
    [[nodiscard]] constexpr u8 AnimProgress() const noexcept { return anim_progress_; }

    /// Advance animation by one tick (`kQuakeAnimStep`). Returns true iff
    /// `anim_progress_` changed so the compositor knows to repaint.
    constexpr bool StepAnim(u8 step = kQuakeAnimStep) noexcept
    {
        if (step == 0u)
        {
            step = 1u;
        }
        const u8 prev = anim_progress_;
        if (target_open_)
        {
            const u32 next = static_cast<u32>(anim_progress_) + static_cast<u32>(step);
            anim_progress_ = (next >= 255u) ? 255u : static_cast<u8>(next);
        }
        else
        {
            anim_progress_ = (anim_progress_ > step) ? static_cast<u8>(anim_progress_ - step) : 0u;
        }
        return anim_progress_ != prev;
    }

    [[nodiscard]] constexpr QuakeShellCoreLayout Layout(u32 fb_w, u32 fb_h, u32 top_strip_h) const noexcept
    {
        return ComputeQuakeShellLayout(fb_w, fb_h, top_strip_h, anim_progress_);
    }

  private:
    bool target_open_ = false;
    u8 anim_progress_ = 0u;
};

/// Toggle the Quake Shell overlay (Win+`).
void QuakeShellToggle();

/// Explicitly open or close the Quake Shell overlay.
void QuakeShellOpen();
void QuakeShellClose();

/// True iff the Quake Shell overlay is currently open or animating out.
bool QuakeShellIsOpen();

/// True iff the Quake Shell overlay's target state is open (active keyboard target).
bool QuakeShellIsTargetOpen();

/// Current drop animation progress (`0` closed .. `255` fully open).
u8 QuakeShellAnimProgress();

/// Advance slide animation by one compositor tick. Returns true if a redraw is needed.
bool QuakeShellStepAnim();

/// Handle navigation/control keys (Esc closes; arrows/PgUp/PgDn/Home/End delegate to Terminal).
bool QuakeShellFeedKey(u16 key_code, u8 modifiers = 0);

/// Handle printable/control characters, forwarding directly to the kernel shell.
bool QuakeShellFeedChar(char c);

/// Handle mouse press/hover on the Quake Shell overlay (close button or outside click hides).
bool QuakeShellFeedMouse(u32 x, u32 y, bool press_edge);

/// Paint the Quake Shell overlay when open/animating. Called from DesktopCompose.
void QuakeShellRedraw();

} // namespace duetos::drivers::video
