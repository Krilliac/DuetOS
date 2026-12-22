#pragma once

#include "drivers/video/duet_start_menu_core.h"
#include "util/types.h"

/*
 * Duet start menu: kernel side.
 *
 * The Start button and Ctrl+Esc open this overlay on every theme except
 * Duet Aero / Duet Aero Light (aero_start_menu.h). State machine and layout
 * are the pure core in duet_start_menu_core.h; this file adds the catalog
 * walk (live windows, /APPS shortcuts), the painter and the input-line mark.
 *
 * Search and launch are the Quick Launcher's: the catalog and scoring are
 * QuickLauncherCoreState, and an activation is a QuickLaunchAction that
 * boot_tasks.cpp runs through ExecuteQuickLaunchActionOnItsLine. The action
 * runs on the line of the least trusted input that opened or fed the menu
 * (DuetStartMenuNeedsRemoteLine, drivers/input/input_source.h).
 *
 * Concurrency: every function runs under CompositorLock, like the Quick
 * Launcher and the Aero start menu. DuetStartMenuIsOpen alone may be read
 * without it (an atomic mirror), so the input tasks can skip the lock when
 * the menu is closed. Painting does no I/O and takes no other lock.
 */

namespace duetos::drivers::video
{

/// Open on the home view: search field empty and focused, pinned apps,
/// recently used first in the app list. Rebuilds the catalog from the live
/// window registry and the /APPS shortcuts.
void DuetStartMenuOpen();

/// Close without an action. Safe when already closed.
void DuetStartMenuClose();

/// Desktop handover (login.cpp kDesktopScrubHooks): the menu passes to
/// another session closed and empty - no query, no pending action, no
/// recently used apps, no window titles, no signed-in name, no input-line
/// mark. Without it a query one user typed ran on the next user's Enter.
/// Caller holds the compositor lock.
void DuetStartMenuResetForLogout();

/// True while the menu is open. Lock-free.
bool DuetStartMenuIsOpen();

/// Paint the menu when open. Called from MenuRedraw, after the taskbar.
void DuetStartMenuRedraw();

/// True iff (x, y) is inside the open panel.
bool DuetStartMenuContains(u32 x, u32 y);

/// Pointer move (`click == false`) or left press (`click == true`).
/// Returns true when the hover target changed or the click was the menu's.
bool DuetStartMenuHandleMouse(u32 x, u32 y, bool click);

/// Mouse wheel over the panel; `dz > 0` is wheel-up. Returns true when the
/// list moved.
bool DuetStartMenuWheel(i32 dz);

/// Navigation key (arrows, Tab, Enter, Esc, Backspace, ...). Returns true
/// when consumed; a printable character returns false and goes to FeedChar.
bool DuetStartMenuFeedKey(u16 key_code, u8 modifiers);

/// One typed ASCII byte into the search field.
bool DuetStartMenuFeedChar(char ch);

/// One-shot take of the action the last key or click activated; invalid
/// when there is none. The menu is already closed when one is pending.
QuickLaunchAction DuetStartMenuTakePendingAction();

/// True when a non-Local line opened or fed the menu since it last opened:
/// the taken action then has to run on the Remote line, never as the
/// console. Still valid after the menu closed. Read it with the take.
bool DuetStartMenuNeedsRemoteLine();

} // namespace duetos::drivers::video
