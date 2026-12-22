# UI Toolkit

> **Audience:** UI / app contributors, theme authors, kernel-app authors
>
> **Execution context:** Kernel — there is no compositor thread; widget
> ops run under `CompositorLock()`
>
> **Maturity:** v0 — windows + buttons + dialogs + taskbar + notify +
> drag-drop functional; TTF text + accessibility primitives wired

## Overview

The DuetOS UI toolkit lives mostly under
[`kernel/drivers/video/`](../../kernel/drivers/video/). Despite the
"drivers" path, only the framebuffer and console TUs are real drivers —
the rest are toolkit widgets that paint into the framebuffer the
driver exposes. Keeping them next to the driver is intentional: every
widget consumes the framebuffer, the cursor, and the input router, so
they live one `cd` from their dependencies.

The architecture:

```
   kernel apps   PE app (via Win32)   native ELF apps (via Win32 thunks)
        |               |                       |
        +---------------+-----------------------+
                        |
                  Compositor               <-- DesktopCompose() orchestrator
                        |
   chrome + taskbar + tray + menu + dialog + drag-drop + tooltips + notify + cursor
                        |
                    Framebuffer driver
                        |
                  Live pixels on screen
```

The compositor is the single owner of pixel writes. Apps never touch
the framebuffer directly; they paint into chrome-owned client rects,
and the compositor flushes through damage rects.

## File Layout

### Drivers

| File | Purpose |
|------|---------|
| [`framebuffer.h`](../../kernel/drivers/video/framebuffer.h) / `.cpp` | Linear framebuffer (32-bpp A:R:G:B). Primitives: `Clear`, `FillRect`, `PutPixel`. Damage-rect tracking. |
| [`console.h`](../../kernel/drivers/video/console.h) / `.cpp` | 80×40 character grid, bitmap font, auto-scroll. Kernel log mirror. |
| [`cursor.h`](../../kernel/drivers/video/cursor.h) / `.cpp` | 12×20 mouse sprite; per-theme colours; show/hide/move. |
| [`display_info.h`](../../kernel/drivers/video/display_info.h) / `.cpp` | Screen metrics + compose state flag. |

### Window Chrome and Compositor

| File | Purpose |
|------|---------|
| [`widget.h`](../../kernel/drivers/video/widget.h) / `.cpp` | Window registry (40 windows max), button registry, Z-order, hit-test, drag handles. `WindowChrome` struct. |
| `widget.h`/`DesktopCompose()` | The master paint orchestrator. The paint order is listed under [Compositor](#compositor-desktopcompose). |
| [`taskbar.h`](../../kernel/drivers/video/taskbar.h) / `.cpp` | App tabs + clock + tray. |
| [`tray_flyout.h`](../../kernel/drivers/video/tray_flyout.h) / `.cpp` | System tray expanded panel. |
| [`netpanel.h`](../../kernel/drivers/video/netpanel.h) / `.cpp` | Tray network indicator. |

### Panels and Overlays

| File | Purpose |
|------|---------|
| [`menu.h`](../../kernel/drivers/video/menu.h) / `.cpp` | Context / start menu. |
| [`dialog.h`](../../kernel/drivers/video/dialog.h) / `.cpp` | Modal dialogs — OK/Cancel, text input. |
| [`modal_input.h`](../../kernel/drivers/video/modal_input.h) / `.cpp` | Captured-cursor gesture mode for window Move and Size. |
| [`notify.h`](../../kernel/drivers/video/notify.h) / `.cpp` | Toast notifications with TTL (default 3 sec at 1 Hz compose). |
| [`scrollbar.h`](../../kernel/drivers/video/scrollbar.h) / `.cpp` | Generic scroll bar widget. |
| [`dnd.h`](../../kernel/drivers/video/dnd.h) / `.cpp` | Drag-and-drop with per-window drop targets and preview. |
| [`magnifier.h`](../../kernel/drivers/video/magnifier.h) / `.cpp` | Zoom-and-pan accessibility overlay. |
| [`calendar.h`](../../kernel/drivers/video/calendar.h) / `.cpp` | Calendar tray widget. |
| [`render_stats.h`](../../kernel/drivers/video/render_stats.h) / `.cpp` | Debug overlay — frame time, damage rect size, allocations per frame. |

### Text and Assets

| File | Purpose |
|------|---------|
| [`font8x8.h`](../../kernel/drivers/video/font8x8.h) / `.cpp` | 8×8 bitmap font: ASCII with real lowercase, plus Latin-1 U+00A0–U+00FF. |
| [`ttf.h`](../../kernel/drivers/video/ttf.h) / `.cpp` | TrueType parser. |
| [`ttf_raster.h`](../../kernel/drivers/video/ttf_raster.h) / `.cpp` | TrueType outline rasteriser. |
| [`chrome_text.h`](../../kernel/drivers/video/chrome_text.h) / `.cpp` | Role- and weight-aware chrome text dispatch. Measurement selects the same regular or bold face as painting so centred labels and title/subtitle anchors use the rendered advance. |
| [`svg.h`](../../kernel/drivers/video/svg.h) / `.cpp` | Static SVG parser for icons + the device theme spec. |
| [`wallpaper.h`](../../kernel/drivers/video/wallpaper.h) / `.cpp` | Desktop wallpaper renderer. |
| [`theme.h`](../../kernel/drivers/video/theme.h) / `.cpp` | Theme engine — colour palettes, chrome look, cursor colours. |
| [`sound_cue.h`](../../kernel/drivers/video/sound_cue.h) / `.cpp` | Audio cue player tied to UI events (click / error / notify). |

### Start-Menu Integration

| File | Purpose |
|------|---------|
| [`start_menu_apps.h`](../../kernel/drivers/video/start_menu_apps.h) / `.cpp` | Scans `/APPS/*.MNF` on the FAT32 root and adds each manifest (name, `target` or `kind` + `path`, `args`) to the Start menu. |

The Start menu itself is documented at
[Start Menu](../kernel/Start-Menu.md).

## Window Chrome

`WindowChrome` holds a window's geometry and colours:

```cpp
struct WindowChrome {
    u32 x, y, w, h;
    u32 colour_border, colour_title, colour_client, colour_close_btn;
    u32 title_height;
};
```

Visible, active, title and owner state live in the window registry, not
in `WindowChrome`.

Registry operations:

```cpp
WindowHandle WindowRegister(const WindowChrome& chrome, const char* title);
void         WindowMoveTo(WindowHandle h, u32 x, u32 y);
WindowHandle WindowTopmostAt(u32 x, u32 y);    // hit-test, Z-walk top-down
void         WindowRaise(WindowHandle h);
WindowResizeEdge WindowPointInResizeEdge(WindowHandle h, u32 cx, u32 cy);  // 8 zones
```

The registry holds 40 windows (`kMaxWindows`). It was raised from 16
because the system windows alone overflowed it.

## Compositor (DesktopCompose)

`DesktopCompose(desktop_rgb, banner)` is the entry point, called under
`CompositorLock()` whenever a repaint is needed. In desktop mode the
paint order is:

1. Wallpaper
2. Console
3. Desktop icons
4. Desktop gadgets
5. Windows in Z order
6. Unowned buttons and banner
7. Snap preview and popover
8. Top strip
9. Taskbar
10. Start and context menus
11. Calendar, network, volume and tray flyouts
12. Quake shell
13. Notifications
14. Magnifier
15. On-screen keyboard (while a modal dialog is up: between the dialog's dim layer and its box)
16. Drag-drop preview
17. Tooltips
18. Modal dialog
19. Caret and caption overlays
20. Cursor

The order is **fixed**: changing it requires a corresponding update
to every documented hit-test assumption. The compositor flushes the
union of every damage rect at the end of the pass.

**Input follows the paint order.** The overlay painted last at a point is
the one the user sees there, so it is the one that gets every button edge
(press and release, left and right), the wheel, the hover and the keys, and
nothing under it sees the pointer.
`kernel/drivers/video/overlay_order.h` holds the order (what lies under every
overlay, snap grid, Aero start menu, the popup layer with the Duet start
menu, popup menus, Quick Launcher and the Alt+Tab HUD, the flyouts with the
Control Center, Quake shell, on-screen keyboard; the modal dialog is above
all), and the readers in `boot_tasks.cpp` ask it before a lower layer acts:

- `OverlayCoveredAt(layer, x, y)`: something painted above `layer` covers the
  point: the modal dialog (everywhere), the on-screen keyboard, the Quake
  shell, a flyout, the Aero start menu's panel. The snap-grid, start-menu,
  Alt+Tab, Control Center and Quake-shell press blocks, the wheel blocks and
  the hover blocks stand down, so a tap on an on-screen key types that key
  instead of firing the start-menu tile or the Control Center toggle hidden
  under it, and it does not dismiss the menu, the panel or the console
  either. The right-button chain asks it first: a right press while a dialog
  is up, or on a flyout, the console or the keyboard, opens no context menu
  for the window behind it and dismisses nothing.
- One gate for a left press on an overlay: after the Quake shell and the
  keyboard had their turn, a press at a point that `OverlayCoveredAt(Desktop)`
  still covers is a flyout's (or the Aero start menu panel's), also where
  the panel has no control of its own. Only the flyouts' own blocks may act
  on it. The popup layer under a flyout (a context menu or the Quick Launcher
  under the calendar), the taskbar, the desktop icons and the window chrome
  do not see it: a press on a calendar day no longer fires the menu row
  hidden under it, and the body of the network panel no longer drags or
  closes the window under it.
- `OverlayDialogTakesPressAt(x, y)`: the modal dialog takes every press of
  either button, the wheel and the moves, except a left press on an
  on-screen key that the box itself does not cover. That press is the
  keyboard's, and Ctrl+Alt+O shows the keyboard while a box is open, so an
  input box can be answered without a hardware keyboard. The keyboard is
  painted the same way: over the dialog's dim layer, under the box.
- `OverlayKeyboardTakenAbove(layer)`: the Quake shell has the keyboard when it
  is down over a start menu.
- `OverlayHidesPointAt(x, y)`: the one gate for PE windows and native apps
  (moves, button edges, wheel). A modal overlay is open (the dialog or
  `ShellOverlayIsOpen`), or a flyout, the Quake shell or the on-screen
  keyboard covers the point.
- `ShellPressLatch`: a press belongs to whoever took it until that button
  comes up. The reader keeps a pair per button. One for the shell (an
  overlay, the taskbar, window chrome): apps derive a press from their own
  previous-button bit, so without it a click that closed a menu read as a
  press in the window behind it one packet later, and a right click that
  only dismissed the start menu posted `WM_RBUTTONUP` and `WM_CONTEXTMENU`
  to the program behind it. One for what lies under the overlays: a PE
  window or native app that got the press keeps its moves and gets its
  release (`WM_LBUTTONUP`, `WM_RBUTTONUP`) while the pointer crosses an
  overlay, and the on-screen keyboard does not take that release. The
  buttons are independent, and the wheel is never part of a held gesture.

The Quake shell and the other overlays are also never left open together:
`QuakeShellToggleExclusive` (Win+\`, the palette) closes them when the shell
opens, and `CloseOverlaysForQuickLauncher` (every start menu and launcher
open path) closes the shell. A context menu that the user's own right press
opens beside the shell closes it. A program cannot: `TrackPopupMenu` is
refused (returns 0) while the shell is open, because the shell has the keys
and a popup would collect what is typed next; otherwise it closes an open
start menu before its popup opens. Known limits: a pointer that moves from
a window onto an overlay leaves that window's hover highlight behind until
the pointer returns (the app is not told it left); toasts, popup menus and
dock flyouts are not placed clear of the on-screen keyboard, so the part of
a menu or of the calendar that opens under the keyboard cannot be clicked
until the keyboard is hidden (Ctrl+Alt+O); the snap-grid popover has no
containment predicate, so only clicks on its cells are its own; the top
strip's hover is not gated.
Behaviour test: `tests/host/test_overlay_input_order.cpp`,
which runs the readers' own blocks over stand-in surfaces.

## Input Routing

A mouse event coming out of [`kernel/drivers/input/`](../../kernel/drivers/input/)
flows:

```
   PS/2 / USB-HID input event
            |
            v
       (cursor moves)
            |
       WindowTopmostAt(x, y)
            |
   +--------+--------+--------+--------+
   v        v        v        v        v
 Window  Widget   Taskbar   Menu    Dialog
                                     (modal — eats everything if shown)
```

Hit-test precedence: dialog > tooltip > drag-drop preview > cursor >
widget > taskbar > window. A click that does not hit any chrome is
delivered to the topmost window as a client-area event.

The keyboard reader offers a key first to a live modal gesture
(`modal_input.h`), then to an open dialog, then to the active window.

## Theming

`theme.h` defines `struct Theme`, with these fields among others:

- `desktop_bg`, `banner_fg`
- `taskbar_bg`, `taskbar_fg`, `taskbar_accent`, `taskbar_tab_inactive`,
  `taskbar_border`
- `window_border`, `window_close`, `role_title[]`, `role_client[]`
- `console_fg`, `console_bg`
- `cursor_outline`, `cursor_fill`
- `title_bar_height`, `taskbar_height`, `title_button_width`,
  `window_radius`, `font_kind`

A theme change calls back into each window to update its `WindowChrome`
colours; the next compose pass picks them up.

Themes are compiled in (`theme.cpp`); there is no on-disk theme format.
See [Duet Theme Spec](../specifications/Duet-Theme-Spec.md) for the
palette and chrome mapping.

## Text Rendering

Two rasterisers ship side by side:

- **`font8x8`** — the original bitmap font; one pass through a per-glyph
  bitmap; fastest path; used by the console and the early-boot panel
  before the TTF rasteriser is online.
- **`ttf_raster`** — TrueType outline rasteriser; used for chrome
  captions, menu items and dialog text on the TTF themes. Cached glyph
  atlas per (face, size, style).

The TTF rasteriser has no lock of its own. Chrome text is drawn under
`CompositorLock()`, which protects the glyph cache.

Small chrome text shares one em-square baseline and one supersample grid
across the whole run.  Sub-half-pixel round-letter overshoot is snapped to
that baseline, preventing 11/13 px labels such as `BIG.TXT` and `CLOCK` from
acquiring alternating cap or baseline rows.  Full TrueType bytecode hinting
and subpixel LCD antialiasing are still outside the current rasteriser.

## Drag and Drop

`dnd.h` supports per-window drop-target registration:

```cpp
void DndRegisterDropTarget(WindowHandle h, DndDropFn cb, u32 accepted_mask);

// Starts a drag; a preview is painted.
bool DndBegin(WindowHandle source_hwnd, const DndPayload& payload, u32 grab_x, u32 grab_y);
```

The preview is painted after windows and flyouts, and below tooltips,
the modal dialog and the cursor.

## Threading and Locking

There is no compositor thread. Whoever changes or paints the UI takes
`CompositorLock()`: the input readers, `UiTickerTask` (1 Hz
housekeeping), `WinTimerTickerTask` (every 50 ms, every 10 ms while an
animation steps) and the `SYS_WIN_*` / `SYS_GDI_*` handlers on the
calling thread. That lock protects the window registry, framebuffer,
damage rect and glyph cache. See
[Compositor, Threading & Locking Model](Compositor.md#threading--locking-model).

## Capability Gates

The toolkit itself doesn't gate at the API level — it runs in kernel
context. Userland apps reach it through the Win32 syscall surface
(`SYS_WIN_*`), which carries the user-level cap checks.

## Known Limits / GAPs

- **40-window cap** (`kMaxWindows`).
- **No GPU-accelerated chrome.** Every pixel comes from the CPU
  through framebuffer writes. Once Vulkan ICD ships real submission,
  the compositor will optionally route through `vkCmdClearColorImage`
  + a small textured-quad pipeline.
- **No multi-monitor.** Single scanout.
- **Interactive window drags are not tweened.** Minimise, maximise,
  restore and snap are (`WindowAnimate`).
- **TTF rasteriser is grayscale-AA only.** Baseline grid fitting is present,
  but there is no TrueType bytecode interpreter or subpixel LCD AA yet.
- **Drag-and-drop within-process only.** There is no cross-process drag.

## Related Pages

- [Start Menu](../kernel/Start-Menu.md) — app manifests
- [Kernel Apps](../kernel/Kernel-Apps.md) — consumers
- [Compositor and Window Manager](Compositor.md) — broader window
  manager story (this page is the toolkit; Compositor is the WM)
- [DirectX](DirectX.md) / [Vulkan ICD](Vulkan-ICD.md) — for the GPU
  acceleration story
- [Duet Theme Spec](../specifications/Duet-Theme-Spec.md) — theme
  palette and chrome mapping
- [Driver Overview](../drivers/Driver-Overview.md) — input + framebuffer
  drivers
