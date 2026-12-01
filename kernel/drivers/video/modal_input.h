#pragma once

#include "drivers/video/cursor.h"
#include "drivers/video/widget.h"
#include "util/types.h"

/*
 * Modal-input infrastructure — v0.
 *
 * A general-purpose "captured-cursor" mode for gestures that
 * need to follow the cursor across multiple frames without
 * an active mouse button: window Move (one-shot click-to-place),
 * window Size, future eye-dropper / measure tools.
 *
 * Distinct from the existing `WindowSetCapture` (which routes
 * all mouse events to a captured window via the Win32 surface)
 * — this one captures gestural intent. Only one modal-input
 * session is live at a time. While live:
 *   - mouse motion calls the registered `MotionFn`
 *   - mouse press / release fires `CommitFn`
 *   - keyboard Esc fires `CancelFn`
 *
 * The mouse / kbd readers in main.cpp consult `ModalInputIsActive()`
 * before their normal routing and skip every other branch when
 * it returns true.
 *
 * Context: kernel. Mutated under the compositor lock.
 */

namespace duetos::drivers::video
{

struct ModalInputHudRect
{
    bool valid;
    u32 x;
    u32 y;
    u32 w;
    u32 h;
};

/// Compute centered floating pill coordinates above the taskbar for the
/// modal Move / Size gesture HUD.
constexpr ModalInputHudRect ModalInputComputeHudRect(u32 fb_w, u32 fb_h, u32 taskbar_h, u32 text_w, u32 text_h)
{
    ModalInputHudRect out{};
    if (fb_w == 0u || fb_h == 0u)
    {
        return out;
    }
    constexpr u32 kPadX = 16u;
    constexpr u32 kPadY = 8u;
    constexpr u32 kMargin = 14u;
    const u32 eff_text_w = (text_w > 0u) ? text_w : 180u;
    const u32 eff_text_h = (text_h > 0u) ? text_h : 12u;
    const u32 raw_w = eff_text_w + 2u * kPadX;
    const u32 h = eff_text_h + 2u * kPadY;
    if (fb_w <= 2u * kMargin || h + kMargin > fb_h)
    {
        return out;
    }
    const u32 max_w = fb_w - 2u * kMargin;
    const u32 w = (raw_w > max_w) ? max_w : raw_w;
    const u32 x = (fb_w - w) / 2u;
    const u32 work_h = (fb_h > taskbar_h) ? (fb_h - taskbar_h) : fb_h;
    const u32 y = (work_h > h + kMargin) ? (work_h - h - kMargin) : 0u;
    out.valid = true;
    out.x = x;
    out.y = y;
    out.w = w;
    out.h = h;
    return out;
}

using ModalMotionFn = void (*)(u32 cx, u32 cy, void* user);
using ModalCommitFn = void (*)(u32 cx, u32 cy, void* user);
using ModalCancelFn = void (*)(void* user);

struct ModalInputCallbacks
{
    ModalMotionFn motion;
    ModalCommitFn commit;
    ModalCancelFn cancel;
    void* user;
    // Cursor shape held while modal-input is live. The mouse
    // loop's normal hit-test is suspended; the caller picks
    // (e.g. ResizeNS for vertical Size, Hand for Move).
    CursorShape cursor;
};

/// Begin a modal-input session. Returns false if one is
/// already live. The compositor switches to `cb.cursor` and
/// suspends the regular hit-test until the session ends.
bool ModalInputBegin(const ModalInputCallbacks& cb);

/// True iff a session is live.
bool ModalInputIsActive();

/// Mouse-motion hook. The mouse loop calls this every packet
/// while a session is live.
void ModalInputOnMotion(u32 cx, u32 cy);

/// Mouse press / release hook. v1 commits on press_edge;
/// release_edge is ignored (Move semantics: one click places
/// the window). Future Size mode could commit on release.
void ModalInputOnPress(u32 cx, u32 cy);

/// Keyboard Esc hook. Cancels the session without committing.
void ModalInputOnCancel();

/// Render the active modal-gesture indicator pill (Aurora frosted glass with
/// focus glow on Aurora themes; compact framed banner on flat themes). No-op
/// when no modal-input session is active.
void ModalInputCompose();

} // namespace duetos::drivers::video
