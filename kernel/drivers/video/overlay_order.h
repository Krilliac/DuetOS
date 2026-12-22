#pragma once

#include "drivers/video/overlay_surfaces.h"
#include "util/types.h"

/*
 * DuetOS - which surface the pointer and the keyboard belong to.
 *
 * What the user sees at a point is what DesktopCompose painted there last,
 * and that surface gets every kind of input: both buttons (press and
 * release), the wheel, moves and hover, the pointer's shape, the tooltip.
 * Nothing under it sees the pointer. The readers in kernel/core/boot_tasks.cpp
 * ask one question per packet, OverlaySurfaceAt, before anything else runs,
 * and each of their blocks acts only for its own surface.
 *
 * What goes wrong without it: the on-screen keyboard lies over the lower part
 * of the start menu, and a tap on a visible key fired the tile hidden under it
 * ("Shut down" under the Left arrow at 1024x768). Every overlay that was not
 * on some block's list of exceptions had the same fault.
 *
 * The second half of the rule is about time: a press belongs to the surface it
 * landed on until that button comes up (OverlayPointer). The shell's press is
 * not a window's a pixel later, a window that holds a button keeps its moves
 * and gets its release when the pointer crosses an overlay, and a click on the
 * sign-in button is not a click on the window behind the gate.
 *
 * Context: the functions only ask the surfaces' own predicates, so they run
 * wherever those run. The mouse reader and the painters call them under the
 * compositor lock. The keyboard reader's first look happens before it takes
 * the lock and is advisory; its blocks look again under the lock.
 * Nothing here allocates or keeps state; OverlayPointer is owned by the mouse
 * reader task alone.
 */

namespace duetos::drivers::video
{

/// The surfaces in paint order, lowest first (overlay_surfaces.h).
enum class OverlaySurface : u8
{
#define DUETOS_OVERLAY_ENUM(name, painter, covers, has_keys) name,
    DUETOS_OVERLAY_SURFACES(DUETOS_OVERLAY_ENUM)
#undef DUETOS_OVERLAY_ENUM
};

#define DUETOS_OVERLAY_COUNT(name, painter, covers, has_keys) +1u
inline constexpr u32 kOverlaySurfaceCount = 0u DUETOS_OVERLAY_SURFACES(DUETOS_OVERLAY_COUNT);
#undef DUETOS_OVERLAY_COUNT

/// The surface a pointer at (x, y) belongs to: the topmost one there.
/// OverlaySurface::Desktop when no overlay is.
OverlaySurface OverlaySurfaceAt(u32 x, u32 y);

/// The surface that has the keyboard: the topmost one that takes keys and is
/// up. OverlaySurface::Desktop is the active window.
OverlaySurface OverlayKeyboardOwner();

/// Name for logs, as it stands in the list.
const char* OverlaySurfaceName(OverlaySurface surface);

/// The pointer's position as far as `surface` may paint a hover state for it:
/// (~0, ~0), which is in no rectangle, when something painted over `surface`
/// has the pointer. A painter that asks CursorPosition instead lights a
/// control the user cannot press.
void OverlayCursorFor(OverlaySurface surface, u32* x, u32* y);

/// The surface is painted instead of the desktop, not over it. While one is
/// up no reader block of the desktop runs.
constexpr bool OverlayTakesScreen(OverlaySurface surface) noexcept
{
    return surface >= OverlaySurface::Tty;
}

/// A panel that a press of either button beside it closes, while the press
/// goes on to what it landed on. (A menu takes such a press itself.)
constexpr bool OverlayIsFlyout(OverlaySurface surface) noexcept
{
    return surface == OverlaySurface::SnapGrid ||
           (surface >= OverlaySurface::Calendar && surface <= OverlaySurface::QuakeShell);
}

/// A press on `surface` closes the flyouts beside it. Not one on the toast,
/// the on-screen keyboard, a dialog or anything above: those answer what is
/// open, or have nothing to do with it.
constexpr bool OverlayPressClosesFlyouts(OverlaySurface surface) noexcept
{
    return surface < OverlaySurface::Toast;
}

/// Whether a program may raise a popup menu (TrackPopupMenu) now. Not while
/// the user has something of the shell's open: the popup would take it down
/// or lie dead under it, and the user's next keys would go to the program.
/// (A popup menu that is already up is replaced.)
constexpr bool OverlayAllowsProgramPopup(OverlaySurface keyboard_owner) noexcept
{
    return keyboard_owner == OverlaySurface::Desktop || keyboard_owner == OverlaySurface::PopupMenu;
}

/// One pointer button: whose the current press is, from the press edge to the
/// packet that reports the release, inclusive.
struct OverlayButton
{
    OverlaySurface owner = OverlaySurface::Desktop;
    bool down = false;
    bool live = false; // a press is being held, or its release is in this packet
    // The press landed on the desktop layer and the shell acted on it (title
    // bar, close box, desktop icon, context menu): it is no window's.
    bool shell = false;
    bool pressed = false;  // this packet has the press edge
    bool released = false; // this packet has the release edge

    constexpr void Step(OverlaySurface on, bool now_down) noexcept
    {
        pressed = now_down && !down;
        released = !now_down && down;
        if (pressed)
        {
            // Every press decides afresh.
            owner = on;
            shell = false;
        }
        live = now_down || released;
        down = now_down;
    }

    constexpr bool PressedOn(OverlaySurface surface) const noexcept { return pressed && owner == surface; }
    constexpr bool HeldBy(OverlaySurface surface) const noexcept { return live && owner == surface; }
    constexpr bool Below() const noexcept { return live && owner == OverlaySurface::Desktop && !shell; }
    constexpr bool Shell() const noexcept { return live && !Below(); }
};

/// What the mouse reader decides once per packet, before any of its blocks or
/// early returns. The two buttons are independent: one the shell holds never
/// keeps the other one's release from a window.
struct OverlayPointer
{
    OverlaySurface on = OverlaySurface::Desktop; // topmost under the pointer
    OverlayButton left;
    OverlayButton right;

    constexpr void Step(OverlaySurface surface, bool left_down, bool right_down) noexcept
    {
        on = surface;
        left.Step(surface, left_down);
        right.Step(surface, right_down);
    }

    /// A window or app holds a button; its gesture goes on over an overlay.
    constexpr bool BelowHolds() const noexcept { return left.Below() || right.Below(); }

    /// The windows and apps get this packet's motion: it is their gesture, or
    /// nothing covers them here and the shell holds no button.
    constexpr bool BelowSeesMoves() const noexcept { return BelowHolds() || BelowSeesWheel(); }

    /// The wheel is nobody's gesture: it goes to what is under the pointer.
    constexpr bool BelowSeesWheel() const noexcept
    {
        return on == OverlaySurface::Desktop && !left.Shell() && !right.Shell();
    }
};

} // namespace duetos::drivers::video
