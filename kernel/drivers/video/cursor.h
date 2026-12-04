#pragma once

#include "util/types.h"

/*
 * Mouse cursor overlay — v0.
 *
 * Draws a movable pointer sprite on the linear framebuffer and
 * exposes a single mutation API: "the mouse moved by (dx, dy)."
 * Intended to be fed from the PS/2 mouse reader thread so the
 * cursor tracks hardware motion end-to-end.
 *
 * Mechanism: on every move, the old cursor rect is overpainted
 * with the configured desktop background colour and the new rect
 * is drawn. No save/restore of per-pixel background because v0's
 * "desktop" is a solid-colour fill — there's nothing under the
 * cursor worth preserving. When a real compositor lands, the
 * cursor migrates to a proper hardware-overlay or save/restore
 * sprite path.
 *
 * Scope limits:
 *   - Fixed-colour, fixed-size rectangular sprite (12x20). No
 *     alpha, no shaped-mask arrow. "It moves" is the test; a real
 *     arrow sprite needs a mask + pixel-level save/restore, which
 *     pulls in a dirty-rect tracker we're not ready for yet.
 *   - Desktop background is a single solid colour. Any window /
 *     widget rendered over the desktop must explicitly refresh
 *     the cursor afterwards (draw order: background → widgets →
 *     cursor last).
 *   - No hardware cursor plane. The Intel / AMD / NVIDIA GPU
 *     drivers will expose a vendor-specific cursor path later.
 *   - Not thread-safe — calls MUST come from a single task
 *     (today, the mouse-reader thread).
 *
 * Context: kernel. Init after FramebufferInit.
 */

namespace duetos::drivers::video
{

/// Remember `desktop_rgb` as the fallback "background" colour and
/// render the initial cursor sprite at screen centre. Does NOT
/// clear the framebuffer — the caller is responsible for painting
/// the desktop + any widgets first so the cursor's save-backing
/// captures them. Safe no-op if the framebuffer isn't available.
void CursorInit(u32 desktop_rgb);

/// Apply a relative motion — typically sourced from
/// Ps2MouseReadPacket. Coordinates are clamped to the surface so
/// the sprite never escapes the framebuffer. Redraws on every
/// call; callers don't need to batch.
void CursorMove(i32 dx, i32 dy);

/// Current cursor position in pixels. Useful for any higher-level
/// widget that wants to hit-test the mouse against its own bounds
/// without subscribing to packets itself.
void CursorPosition(u32* x_out, u32* y_out);

/// Restore the backing pixels under the cursor and mark the cursor
/// hidden. Used by widget code that wants to redraw under the
/// cursor without leaving stale backing pixels captured around the
/// edit. Must be paired with a subsequent CursorShow() — leaving
/// it hidden is a silent bug that drops mouse feedback.
void CursorHide();

/// Re-sample backing pixels at the current position and draw the
/// sprite on top. Pairs with CursorHide().
void CursorShow();

/// Re-overlay the cursor sprite onto whatever framebuffer write target
/// is currently active. Intended to be called from INSIDE a DesktopCompose
/// pass (between BeginCompose and EndCompose) — FramebufferPutPixel will
/// route to the offscreen shadow, so SaveAt + DrawAt run against the
/// composed-but-not-yet-blitted frame. The subsequent EndCompose blit
/// then publishes the cursor atomically with the rest of the changed
/// pixels, eliminating the CursorHide-then-CursorShow visual gap.
///
/// No-op when the cursor is currently hidden (g_ready == false) or the
/// framebuffer is unavailable. Caller must hold the compositor lock.
void CursorOverlayInCompose();

/// Update the fallback desktop-background colour the cursor uses
/// when its backing store misses (framebuffer read out of bounds).
/// Called by the theme module after a theme switch so the cursor
/// repaints over the new desktop fill rather than the old one.
void CursorSetDesktopBackground(u32 rgb);

/// Update the cursor sprite's outline + fill colours. Called by
/// the theme module so each theme's cursor matches its chrome
/// (Classic = white-on-black, Amber = bright-amber-on-black,
/// Duet = ink-on-slate-border, etc.). Both arguments are
/// `0x00RRGGBB`. The cursor is repainted at its current
/// position so the new colours appear on the next mouse event
/// without waiting for motion.
void CursorSetColours(u32 outline_rgb, u32 fill_rgb);

/// Pointer-shape variants. `Wait` is a programmatic toggle —
/// callers `CursorPushWait()` before a long operation and
/// `CursorPopWait()` after. Arrow / IBeam / Hand are picked by
/// the mouse-loop's hit-test based on what's under the cursor:
/// buttons → Hand, text-input regions → IBeam, everywhere else
/// → Arrow. ResizeNS / ResizeEW appear over window borders to
/// indicate edge-drag-to-resize. All sprites are 12×20 so the
/// backing-store allocation never moves.
enum class CursorShape : u8
{
    Arrow = 0,
    IBeam = 1,
    Hand = 2,
    Wait = 3,
    ResizeNS = 4,   // ↕ over top / bottom borders
    ResizeEW = 5,   // ↔ over left / right borders
    ResizeNESW = 6, // ⤢ over top-right / bottom-left corners
    ResizeNWSE = 7, // ⤡ over top-left / bottom-right corners
};

/// Pick the active sprite. Repaints in place so the new shape
/// shows immediately without waiting for motion. No-op if `s`
/// is already the active shape.
void CursorSetShape(CursorShape s);

/// Read the current shape. Returns `Arrow` before the cursor
/// is initialised.
CursorShape CursorGetShape();

/// Push a `Wait` overlay onto the active shape. Refcounted —
/// nested CursorPushWait / CursorPopWait calls compose: the
/// shape stays Wait until the last Pop balances. The shape
/// underneath is restored on the final Pop. Used by long-
/// running code paths (screenshot save, FAT32 write) so the
/// hourglass appears for the whole operation.
void CursorPushWait();

/// Pop one Wait overlay. The cursor reverts to whatever shape
/// the hit-test was setting before the push, OR remains Wait
/// if other pushes are still outstanding.
void CursorPopWait();

/// Register a custom 12×20 sprite from a caller-provided
/// mask buffer. The buffer is 240 bytes; each byte is one of:
///   0 = transparent
///   1 = outline (drawn in the active outline colour)
///   2 = fill (drawn in the active fill colour)
/// `x_hot` / `y_hot` are the hotspot coordinates inside the
/// sprite — the kernel translates the cursor's reported
/// position so the click point sits at (0,0) of the sprite by
/// default; a non-zero hotspot shifts the sprite so the
/// hotspot pixel sits under the cursor's logical position.
/// Returns a slot id (≥ 256) that callers pass to
/// CursorSetShapeCustom; or 0 on failure (table full / nullptr
/// mask / hotspot out of range). Slot ids stay valid for the
/// rest of the boot.
constexpr u32 kCustomCursorIdBase = 256;
constexpr u32 kCustomCursorMax = 16;
constexpr u32 kCustomCursorPerProcessMax = 4;
u32 CursorRegisterCustom(const u8* mask_240, u8 x_hot, u8 y_hot, u64 owner_pid = 0);

/// Register a custom cursor from an RGBA pixel buffer of arbitrary
/// dimensions. The image is nearest-neighbour sampled down to the
/// internal 12x20 sprite size and converted to the 3-level mask
/// format (alpha > 128 → fill, else transparent; outline is
/// synthesised on edges). Returns a slot id (>= 256) or 0 on
/// failure (table full / null pixels / zero dimensions).
u32 CursorRegisterCustomRgba(const u32* rgba, u32 w, u32 h, u8 x_hot, u8 y_hot, u64 owner_pid = 0);

/// Returns true iff `custom_id` names a live custom cursor slot owned by
/// `pid` (or shared kernel slot `owner_pid == 0`, or kernel caller `pid == 0`).
bool CursorCustomOwnedBy(u32 custom_id, u64 pid);

/// Reclaim every custom cursor slot owned by `pid` on process exit.
/// If any reclaimed slot is currently active, falls back to Arrow first.
/// Caller must hold `CompositorLock()`.
u32 CursorReapByOwner(u64 pid);

/// Unregister a single custom cursor slot previously registered via
/// CursorRegisterCustom / CursorRegisterCustomRgba.
/// Returns false if `custom_id` is outside the custom cursor range,
/// the slot is unused, or the slot is owned by a different process
/// (`slot_owner != owner_pid`). If the slot is currently active,
/// resets the active cursor to `CursorShape::Arrow` before clearing
/// the slot. Caller must hold `CompositorLock()`.
bool CursorUnregisterCustom(u32 custom_id, u64 owner_pid);

/// Returns the active custom cursor slot id (>= kCustomCursorIdBase)
/// when a custom cursor is active, or 0 when a built-in shape is active.
u32 CursorGetActiveCustomId();

/// Switch to a custom sprite previously registered via
/// CursorRegisterCustom. Out-of-range / unregistered ids fall
/// back to Arrow. Same change-gate semantics as CursorSetShape.
void CursorSetShapeCustom(u32 custom_id);

} // namespace duetos::drivers::video
