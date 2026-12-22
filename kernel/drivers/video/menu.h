#pragma once

#include "util/types.h"

/*
 * Pop-up menu primitive.
 *
 * Vertical stack of text rows in a padded, rounded panel anchored to a
 * screen point. Drives the right-click desktop / window / system / file
 * context menus and Win32 TrackPopupMenu. The Start menu is a separate
 * overlay (duet_start_menu.h, aero_start_menu.h).
 *
 * Capabilities:
 *   - Up to kMenuMaxStack nested panels (root + 3 submenus).
 *   - Hover highlight tracked via MenuTrackHoverAt or MenuSetHover.
 *   - Keyboard navigation via MenuFeedKey: Up/Down move highlight,
 *     Right opens a submenu, Left/Esc closes one panel, Enter
 *     activates the hovered item (returns its action_id).
 *   - Per-item flags: disabled (dim + non-clickable), checked (check
 *     mark in a left gutter), separator (short row with a hairline),
 *     submenu (chevron + nested panel on activation).
 *   - Shortcut text: a label of the form "Copy\tCtrl+C" draws "Ctrl+C"
 *     right-aligned in muted ink (the Win32 accelerator convention).
 *
 * Geometry (row / separator heights, padding, corner radius, the label
 * split) lives in menu_layout.h, shared with the host test.
 *
 * Scope limits:
 *   - Single global instance (one menu open at a time).
 *   - Fixed panel width; a label wider than its row ends in "..".
 *   - No icons. No underlined mnemonic letters.
 *
 * Context: kernel. Render from DesktopCompose (after taskbar) so
 * the menu always sits on top. Dispatch from the mouse-reader
 * thread under the compositor lock.
 */

namespace duetos::drivers::video
{

constexpr u32 kMenuItemFlagDisabled = 1u << 0;
constexpr u32 kMenuItemFlagChecked = 1u << 1;
constexpr u32 kMenuItemFlagSubmenu = 1u << 2;
constexpr u32 kMenuItemFlagSeparator = 1u << 3;

/// Maximum panel-stack depth. Root panel + up to (kMenuMaxStack-1)
/// nested submenus. Sized small because deep menus are user-hostile;
/// the kernel rejects deeper opens.
constexpr u32 kMenuMaxStack = 4;

/// Maximum items per panel. Each panel (root or submenu) holds at
/// most this many rows; MenuOpen / MenuOpenSubmenu silently truncate
/// anything longer. Exposed so syscall marshals can reject early
/// instead of letting items vanish at the primitive boundary.
constexpr u32 kMenuMaxItemsPerPanel = 12;

struct MenuItem
{
    const char* label;       // "Label" or "Label\tShortcut"; nullptr OK if separator flag set
    u32 action_id;           // 0 = unused; activate returns 0 for a no-op row
    u32 flags;               // bitmask of kMenuItemFlag*
    const MenuItem* submenu; // nullable; only consulted when flags has Submenu bit
    u32 submenu_count;       // count for the submenu array
};

/// Update the menu's chrome palette. Called by the theme module
/// so a runtime theme switch re-hues the popup. Every parameter is
/// written unconditionally. Safe before any open / first paint.
void MenuSetColours(u32 body_rgb, u32 border_rgb, u32 ink_rgb, u32 accent_rgb);

/// Open the root panel with `items` as its content and `context`
/// as an opaque u32 the dispatcher can read back via `MenuContext()`.
/// Resets any submenu stack. Labels + items array must outlive the
/// open state — callers use static const arrays. Safe to call when
/// already open (replaces the stack with a fresh root).
void MenuOpen(const MenuItem* items, u32 count, u32 ax, u32 ay, u32 context = 0);

/// Open a window-targeted menu while keeping its generation-tagged public
/// HWND separate from the generic `context`. Window actions resolve this
/// identity at dispatch time; Files row contexts and TrackPopup sentinels keep
/// their existing context encoding and use MenuOpen instead.
void MenuOpenWindow(const MenuItem* items, u32 count, u32 ax, u32 ay, u32 context, u32 public_hwnd);

/// Push a new panel as a child of the topmost panel's row `row`.
/// No-op if `row` lacks the Submenu flag, has no submenu pointer,
/// or the stack is already at kMenuMaxStack. Anchors the child
/// panel to the right edge of the parent row, clamped to the
/// framebuffer width.
void MenuOpenSubmenu(u32 row);

/// Pop the topmost panel (a submenu). Returns true if a panel was
/// popped, false if the stack is at the root (in which case the
/// menu remains open). Caller decides whether to MenuClose().
bool MenuPopSubmenu();

/// Stack depth: 0 when closed, 1 when only the root is open, 2..
/// when submenus are stacked. Bounded by kMenuMaxStack.
u32 MenuStackDepth();

/// Ambient context set by MenuOpen. Read by the dispatcher to
/// resolve action_ids that depend on a target. Defaults to 0 when
/// closed.
u32 MenuContext();

/// Optional public HWND attached by MenuOpenWindow, or 0 for a generic menu.
u32 MenuWindowIdentity();

/// Told that a menu went away without one of its items being picked.
/// `context` is the one it was opened with.
using MenuCancelFn = void (*)(u32 context);

/// Name who waits for the outcome of the menu that is open now. Whatever
/// closes it without a pick calls `fn` once: `MenuClose` from any caller
/// (a click outside, Esc, another overlay, a resolution change) and a
/// `MenuOpen` that replaces it. A Win32 TrackPopupMenu call waits without a
/// timeout, so its popup is opened with this instead of relying on every
/// closer to remember it. `fn` runs under the closer's CompositorLock, after
/// the menu is closed; it must not open or close a menu. Cleared by the
/// close.
void MenuSetCancelNotify(MenuCancelFn fn);

/// Mark every panel closed. Safe any time. Reports the close to the
/// `MenuSetCancelNotify` callback, if the open menu has one.
void MenuClose();

/// Close after an item was picked and the caller is about to deliver it:
/// like `MenuClose`, but the cancel callback is not called (the pick is the
/// outcome).
void MenuCloseAfterPick();

/// True iff at least one panel is open.
bool MenuIsOpen();

/// True iff the menu was opened, navigated or re-highlighted from a line
/// other than the local console since MenuOpen (a drsh desktop client). The
/// action it fires then has to run on the Remote line even when a Local
/// Enter or click activates it: the readers bind it and drop the action if
/// the bind fails. Stays valid after MenuClose (reset by the next MenuOpen).
/// Read it under the compositor lock, in the same hold as the activation.
bool MenuNeedsRemoteLine();

/// Paint the overlay layer above the taskbar: the Duet start menu when open,
/// every open popup panel low-to-high, then the Alt+Tab HUD and the Quick
/// Launcher. Called from DesktopCompose AFTER taskbar so overlays sit on top.
void MenuRedraw();

/// Hit-test the topmost panel only and return the action_id of
/// the item under (x, y), or 0 if none. Disabled and separator
/// items return 0. Preserved for callers that just want a click
/// dispatch on the currently focused panel.
u32 MenuItemAt(u32 x, u32 y);

/// Whole-stack hit-test: true iff (x, y) is inside any open panel.
/// Lets the mouse reader detect click-outside-to-close.
bool MenuContains(u32 x, u32 y);

/// Update the hover state for the panel under (x, y). If the
/// cursor is inside a panel deeper in the stack than the topmost
/// open one, intermediate panels stay open (caller can use
/// MenuPopSubmenu to retreat). If the cursor is outside every
/// panel, the topmost panel's hover is cleared. Idempotent.
///
/// Returns true iff this call changed the highlighted row of any
/// open panel (i.e. the menu would now paint differently). The
/// mouse reader uses this to skip a full-screen recompose when a
/// motion packet only jiggles the cursor within the same row —
/// pure cursor travel is already repainted by CursorMove.
bool MenuTrackHoverAt(u32 x, u32 y);

/// Direct hover poke. `panel` is a stack index (0 = root); -1
/// clears the hover on the topmost panel. `row` is the row index
/// within that panel; -1 clears the hover on that panel.
void MenuSetHover(i32 panel, i32 row);

/// Move the hovered row on the topmost panel by `dy` (typically
/// ±1). Wraps at the panel ends. Skips disabled items and
/// separators. No-op when the menu is closed.
void MenuMoveHover(int dy);

/// Activate the row currently hovered on the topmost panel.
/// Returns the action_id of that row (0 if no row hovered, the
/// row is disabled, a separator, or has a submenu — in the
/// submenu case the call opens it instead and returns 0). Caller
/// dispatches on a non-zero return.
u32 MenuActivateHover();

/// Feed a keyboard event into the menu. Recognised codes:
///   kKeyArrowDown / kKeyArrowUp  → MenuMoveHover(±1)
///   kKeyEnter                    → MenuActivateHover; caller reads return via MenuActivateHover separately
///   kKeyEscape (0x1B)            → MenuClose() (always closes the whole menu)
///   kKeyArrowRight               → MenuOpenSubmenu(hovered_row)
///   kKeyArrowLeft                → MenuPopSubmenu (or MenuClose at root)
/// Anything else: no-op. The dispatcher decides what to do with
/// the activation result; this function does not call the action
/// dispatcher (which lives in main.cpp).
/// Returns the action_id if the key produced an activation (Enter
/// on a non-submenu, non-disabled, non-separator row), else 0.
u32 MenuFeedKey(u16 key_code);

} // namespace duetos::drivers::video
