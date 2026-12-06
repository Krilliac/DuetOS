#pragma once

#include "drivers/video/alt_tab_hud_core.h"
#include "drivers/video/widget.h"

/*
 * Aurora Alt+Tab Window Switcher HUD.
 *
 * Centered glass overlay presenting open and minimized windows in MRU z-order
 * with ABI pill badges (NATIVE / WIN32 / LINUX) and minimized indicators.
 *
 * Context: kernel. Every function below assumes the caller holds
 * `CompositorLock()` (the same discipline as Window* and Menu*).
 * Painted inside DesktopCompose via MenuRedraw().
 */

namespace duetos::drivers::video
{

/// Open the switcher with `items[0..count-1]` in MRU order (newest first).
/// `initial_step` selects direction (+1 for forward Tab, -1 for Shift+Tab).
/// No-op when `items` is null or `count == 0`.
void AltTabHudOpen(const AltTabHudItem* items, u32 count, i32 initial_step);

/// Move the selection cursor by `delta` (+1 / -1, wrapping cleanly).
void AltTabHudStep(i32 delta);

/// Select an explicit item index if within range.
bool AltTabHudSelectIndex(u32 idx);

/// Close the HUD without switching windows and invalidate the shadow snapshot
/// so the next DesktopCompose removes any backdrop shadow pixels cleanly.
void AltTabHudClose();

/// True while the Alt+Tab HUD overlay is visible.
bool AltTabHudIsOpen();

/// Number of entries currently displayed in the HUD (0 when closed).
u32 AltTabHudCount();

/// Selected WindowHandle (`kWindowInvalid` when closed).
WindowHandle AltTabHudSelectedWindow();

/// Selected public generation-tagged HWND (0 when closed).
u32 AltTabHudSelectedPublicHwnd();

/// Commit the currently selected window: verify public identity, restore from
/// minimize if needed, raise to active foreground, clear its minimized marker,
/// close the HUD, and return the activated handle (`kWindowInvalid` on miss).
WindowHandle AltTabHudCommitSelection();

/// Paint the HUD centered inside the current compose surface. Called from
/// MenuRedraw() inside DesktopCompose(); no-op when closed or login gate active.
void AltTabHudRedraw();

/// Hit-test a cursor point against the HUD panel bounds.
bool AltTabHudContains(u32 x, u32 y);

/// Hit-test a cursor point against individual cards; returns item index or -1.
i32 AltTabHudHitTest(u32 x, u32 y);

/// Update hovered card index on cursor travel; returns true iff visual hover
/// state changed (used to gate immediate DesktopCompose).
bool AltTabHudTrackHover(u32 x, u32 y);

/// Track explicitly minimized windows (e.g. minimize box, taskbar click-to-min,
/// Ctrl+Alt+Down) so they remain reachable in Alt+Tab with a [MIN] badge while
/// unopened or closed kernel windows stay hidden.
void AltTabHudMarkMinimized(u32 public_hwnd, bool minimized);
bool AltTabHudIsMinimized(u32 public_hwnd);

/// Clear minimized markers for windows that are now visible or dead.
void AltTabHudPruneMinimized();

/// True iff the active theme renders the Duet Aero Studio frosted Alt+Tab
/// card treatment (2px ABI top accent stripe + Aero glass border tokens).
bool AltTabHudUsesAeroStyle();

} // namespace duetos::drivers::video
