#pragma once

#include "drivers/video/quick_launcher_index.h"
#include "util/types.h"

/*
 * DuetOS Quick-Search / Command Palette overlay.
 *
 * Spotlight / PowerToys-Run style centred Aurora frosted overlay
 * searching across all 28+ built-in apps & Settings sub-panels, open /
 * minimized windows, /APPS user shortcuts, and quick system actions.
 *
 * Concurrency: caller holds CompositorLock across Open / Close / FeedKey /
 * FeedChar / FeedMouse / Render / TakePendingAction, matching Menu and
 * Dialog discipline. Any long-running or self-locking action returned from
 * QuickLauncherTakePendingAction (e.g. Screenshot or LockScreen) can be
 * dispatched cleanly outside the lock in boot_tasks.
 */

namespace duetos::drivers::video
{

/// Open the Quick-Search overlay, resetting the search query and
/// snapshotting the open and minimized windows + built-in apps + system
/// actions + Universal Command Palette shell commands/actions + the main
/// drive's folders and files (drive_index.h).
void QuickLauncherOpen();

/// Explicit alias for opening the Universal Command Palette (Alt+Space),
/// optionally seeded with an initial query string.
void QuickLauncherOpenPalette(const char* initial_query = nullptr);

/// Close the Quick-Search overlay, clearing input state and dropping the
/// compositor snapshot so soft shadows clear cleanly.
void QuickLauncherClose();

/// Desktop handover (login.cpp kDesktopScrubHooks): the launcher passes to
/// another session closed, with no query, no pending action, no window
/// titles or typed text left in its catalog and no input-line mark. Caller
/// holds the compositor lock.
void QuickLauncherResetForLogout();

/// True iff the Quick-Search overlay is currently open.
bool QuickLauncherIsOpen();

/// Current typed search query (NUL-terminated; empty when closed).
const char* QuickLauncherQuery();

/// Handle a non-printable / navigation key (Esc, Enter, Up, Down,
/// PageUp, PageDown, Home, End, Backspace, Delete, Tab). Returns true
/// if consumed; returns false when closed or for printable ASCII chars so
/// callers can fall through to QuickLauncherFeedChar.
bool QuickLauncherFeedKey(u16 key_code, u8 modifiers = 0);

/// Handle a printable ASCII byte (0x20..0x7E) or ASCII control
/// equivalent ('\b', '\n', '\r', '\t', Esc). Updates filtered matches
/// incrementally and returns true iff consumed.
bool QuickLauncherFeedChar(char c);

/// Handle cursor hover (press_edge == false) and left click
/// (press_edge == true). Clicking a result activates it, sets the pending
/// action, and closes the palette; clicking outside dismisses it. Returns
/// true if a hover change occurred or the click was consumed.
bool QuickLauncherFeedMouse(u32 x, u32 y, bool press_edge);

/// Paint the Quick-Search overlay when open. No-op when closed or when
/// the framebuffer is unavailable. Should be called from DesktopCompose
/// over windows/taskbar and beneath dialogs/cursor.
void QuickLauncherRender();

/// One-shot consume of the action activated by the user (Enter or click).
/// Returns an action with IsValid() == false if none is pending.
QuickLaunchAction QuickLauncherTakePendingAction();

/// True when a non-Local line (drivers/input/input_source.h) opened or fed the
/// launcher since it last opened: the taken action (a typed shell command, a
/// lock, a sleep) then has to run on the Remote line, never as the console.
/// Still valid after the launcher closed. Read it with the take, under the
/// compositor lock.
bool QuickLauncherNeedsRemoteLine();

} // namespace duetos::drivers::video
