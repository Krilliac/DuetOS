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
| [`notify.h`](../../kernel/drivers/video/notify.h) / `.cpp` | Toast notifications with TTL (default 3 seconds). |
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
| [`ui_metrics.h`](../../kernel/drivers/video/ui_metrics.h) / `.cpp` | The metrics table (two rows by screen width), colour roles, state alphas, ease-out table, `CornerSafeInset`. |
| [`chrome_text_layout.h`](../../kernel/drivers/video/chrome_text_layout.h) / `.cpp` | Cap-band vertical centring (`ChromeTextCenterY`) and width-clipped draw. |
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
19. Caption overlays
20. Cursor

The text caret is painted right after the windows, before item 9: a program
chooses its place and size, so nothing of the shell may be under it.

The order is **fixed**: changing it requires a corresponding update
to every documented hit-test assumption. The compositor flushes the
union of every damage rect at the end of the pass.

### Input follows the paint order

What is painted last at a point is what the user sees there, so it gets the
press, the release, the wheel, the hover and the pointer's shape, and nothing
under it does. `kernel/drivers/video/overlay_surfaces.h` lists every surface
painted over the windows, lowest first; `overlay_order.h` makes from it:

- `OverlaySurfaceAt(x, y)`: the topmost surface at a point.
- `OverlayKeyboardOwner()`: the topmost surface that is up and takes keys.
- `OverlayCursorFor(surface, &x, &y)`: the pointer as far as a surface may
  paint a hover state for it.

The rows, top row first:

| Surface | Shell | Has the pointer | Takes keys |
|---|---|---|---|
| Sign-in gate, guard prompt, Secure Attention, elevation prompt, text mode | all | whole screen; the desktop is not repainted | yes |
| Caption strip, IME box | all | its box | no |
| Modal dialog | all | whole screen, except a key of the on-screen keyboard that the box does not cover | yes |
| Drag-and-drop, keyboard Move / Size | all | whole screen: the next left press ends it | yes |
| On-screen keyboard | all | its panel | no: it types into whatever does |
| Toast | all | its box; a press takes it down | no |
| Quake shell | all | its panel | yes |
| Tray flyout or Control Center, volume, network panel, calendar | all (Control Center: Aero) | its panel | yes (not the network hover preview) |
| Quick Launcher, Alt+Tab HUD, popup menu | all | whole screen while open: a press beside it dismisses it | yes |
| Duet start menu | all but Aero | whole screen while open | yes |
| Aero start menu, top strip drop-down | Aero | whole screen while open | yes |
| Window preview card | Aero | its card | no |
| Taskbar, top strip (Aero) | all | its bar | no |
| Snap grid | all | its popover | no |
| Desktop: windows, icons, widgets | all | the rest | yes |

Marks nobody can press (tooltip, magnifier, drag preview, text caret) are the
"glass" list of the same file.

A surface is up only while it is painted: a predicate that says "open" while
the painter leaves the surface out blocks the screen with nothing to see. A
theme without a top strip therefore has no open drop-down.

Every place that takes input asks that list:

| Input | Where | Rule |
|---|---|---|
| Left and right press, release | `MouseReaderTask`: `OverlayPointer::Step`, before any early return | The press belongs to the surface it landed on until that button comes up. The buttons are independent. A window that got the press gets the release, also over an overlay or the dock |
| A whole-screen surface | `if (OverlayTakesScreen(on))`, the one early return for all of them | Only the sign-in gate acts on the press; a window drag in progress ends; an on-screen key held before is let go; a tooltip or lit desktop icon goes out |
| Move, hover | `pointer.BelowSeesMoves()`; painters: `OverlayCursorFor` | Windows and apps see moves only while the desktop is topmost, or while they hold the button |
| Native apps | `route_to_apps` | Every app sees every packet, but only the one whose window is on top is told where the pointer is (the others get a point outside every rectangle). While a button is held that is the window the press landed on. An app needs no check of its own |
| Wheel | `on` | To the topmost surface, never part of a held gesture |
| Pointer shape, tooltip | `on`; `WidgetTooltipTrack` | A window's shapes only where the desktop is topmost; a tooltip only for a control that is |
| Window drag, resize, scrollbar | begin only on a press of the desktop layer | End with that button's release, wherever it is |
| Press beside a flyout | `CloseFlyoutsExceptLocked(on)` | Either button closes it, and still does what it does where it landed |
| Keys | `KbdReaderTask`: `OverlayKeyboardOwner()` after the sign-in gate | The owner's block; what it does not use is dropped, except the shell's own chords. A Win or Ctrl+Alt chord nobody has is dropped too while an overlay has the keys. Esc closes a flyout. A dialog lets only Ctrl+Alt+O (on-screen keyboard) and Ctrl+Alt+K (lock) through |
| Key releases | `WindowHeldKeys` (`window_held_keys.h`) | `WM_KEYUP` / `WM_SYSKEYUP` go to the window that got that key's press, once: when the key comes up, or as soon as anything else takes the keyboard. A program hears nothing of a key it did not get |
| Text mode | `KbdReaderTask`, same owner | Keys go to the shell that has the console (the user's, else the kernel's), Ctrl+C included, never to the hidden active window. Of the chords only those whose effect shows there go on: Ctrl+Alt+T (leave), K (lock), F1 / F2 (which console), F5 / F6 (brightness), P (picture), Y and 1-9 (theme), Ctrl+Shift+N. F1 prints its text and raises no Help window. Win chords and the rest are dropped. Text mode shows the console also when the desktop hides it: `console hide` typed there changes only what the desktop does. It stays light text on black through a theme change |
| Text mode, locked or logged out | `GateModeForDisplay` | The graphical gate, which covers the console ([Auth and Login](../security/Auth-and-Login.md)). It takes the keyboard only: text mode has no pointer |
| Ctrl+Alt+Del, Ctrl+Shift+Esc | keyboard reader, before all of it | Never blocked by an overlay |
| `TrackPopupMenu` | `OverlayAllowsProgramPopup` | Refused (returns 0) while the user has anything of the shell's open |

One of the shell's panels is open at a time: every opener goes through
`CloseOverlaysForQuickLauncher`.

A new surface is one row in `overlay_surfaces.h`.
`tests/host/test_overlay_input_order.cpp` runs every row times every input
through the readers' own code and does not compile while a row has no
expectations; `tools/test/test-overlay-paint-order-contract.py` fails when
`DesktopCompose` paints something the file does not name, or in another order.

Known limits:

- An app's own hover highlight stays lit when the pointer moves from its
  window onto an overlay: the app is not told that the pointer left.
- Toasts, menus and flyouts are not placed clear of the on-screen keyboard.
  What opens under it cannot be pressed until it is hidden (Ctrl+Alt+O).
- A Win32 window that holds the button when a whole-screen surface comes up
  gets no `WM_LBUTTONUP`.
- Text mode shows the kernel's console. While the user's shell has the keys,
  its echo and output are on the serial line only.
- On a layout where Shift changes a key's virtual-key code, letting go of
  Shift before that key delays the key's `WM_KEYUP` until something else
  takes the keyboard.

## Input Routing

A mouse event coming out of [`kernel/drivers/input/`](../../kernel/drivers/input/)
flows:

```
   PS/2 / USB-HID input event
            |
            v
       (cursor moves)
            |
       OverlaySurfaceAt(x, y)
            |
   +--------+---------+
   v                  v
 the surface       Desktop:
 painted on top    WindowTopmostAt(x, y),
 there             widgets, icons
```

Which surface that is, and which one has the keys (`OverlayKeyboardOwner`),
is the table in [Input follows the paint order](#input-follows-the-paint-order).
On the desktop layer a click that does not hit any chrome is delivered to the
topmost window as a client-area event.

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

### UI metrics and colour roles

[`ui_metrics.h`](../../kernel/drivers/video/ui_metrics.h) is the one table
of sizes and the one set of named colours for every shell surface and app;
nothing else hard-codes a control height, a padding, a text size or a text
colour.

- **Sizes.** `UiMetrics()` returns one of two constexpr rows, chosen from
  the live framebuffer width: step 0 below 1600 px (1024x768, 1280x800),
  step 1 from 1600 px (1920x1080). A row holds the text sizes
  (display / heading / title / body / caption: 72 / 16 / 13 / 13 / 11, then
  72 / 18 / 14 / 14 / 12), the 4 px grid and paddings, control and row
  heights, bar heights, icon sizes and the scrollbar sizes.
  `ChromeTextRoleHeight` reads its TrueType sizes from this table through
  `UiTextMetrics()`. That accessor stays on the step-0 row for now
  (`kUiTextFollowsStep` is false): Settings, About and System Monitor stack
  body lines 12 px apart and most apps have row heights of their own, so
  14 px text printed their lines into each other at 1920x1080. The rest of
  the step-1 row (control heights, paddings, scrollbar sizes) applies from
  1600 px. The bitmap themes keep their 8x8 cells.
- **Colour roles**, derived from the active `Theme`: `UiInk` (`banner_fg`),
  `UiSurface` (the Settings client fill), `UiMutedInk` (ink at alpha 166),
  `UiDisabledInk` (96), `UiBorderStrong` (128, for an outline a person has
  to find), `UiAccentText` (the accent as text, icon or focus ring;
  `Theme::accent_text` where the accent itself is below 4.5:1: Duet Light,
  Duet Blue, Duet Violet, Duet Aero Light), `UiAccentFill` (a filled
  button: the accent, or `accent_text` on a light surface) and `UiOnAccent`
  (near-black on a bright fill, white on a dark one).
- **Accent text on a given fill**: `ReadableTint(tint, fill)`
  (`drivers/video/contrast.h`) returns the tint, moved toward black or white
  only as far as 4.5:1 needs. `AppThemeSurface` headings and selected tabs,
  `AppPillDraw`, the dock's stats pill, the top strip's chips, the Aero start
  menu's and the window tabs' badges, Help, HexView, Device Manager, Task
  Manager and the Kernel Log go through it. Do the same for any text in
  `AppPalette::accent` / `accent_peer`: a theme's own `accent_text` fits only
  its usual surface, and light themes have dark clients (Terminal, ImageView).
  Host test: `test_accent_text_contrast`.
- **States.** Hover, pressed and selected are the accent at alpha 32, 56
  and 72 over the surface (`UiStateWash`); text keeps its ink. `AppButton`
  paints its hover and pressed fills this way on the TrueType themes (a key
  that is already the accent lightens or darkens instead). An app sets the
  resting fill and the label ink and adds no wash of its own
  (`test-app-button-hover-wash-contract.py`); a selected key writes
  `UiAccentText` on the selection wash at rest and the body's ink while it
  is hovered or pressed, as the active view key in Files does. The other
  consumers are still to come with the app and shell lanes: `UiOnAccent`,
  `UiDisabledInk`, `UiBorderStrong`, `UiEaseOut`, `CornerSafeInset`, the
  selected wash and the focus-ring width have no caller yet.
- **Motion and corners.** `kEaseOut16` / `UiEaseOut` is the shared
  ease-out curve; `CornerSafeInset(radius, row)` says how far a footer's
  text must stay from the edge of a rounded surface.
- **App palette.** `AppPaletteFor` (`app_widgets/app_palette.h`) resolves
  the app-interior tokens; its muted ink (`ink_3`) reaches 4.5:1 on every
  client fill the TrueType themes ship and on the wash, recess and
  selection surfaces laid over it, and on High Contrast it returns a
  row of its own (`AppPalette::high_contrast`: every text level at least
  7:1, solid rules). On High Contrast `AppButton` also draws every label in
  that row's ink for the key's own fill (black or white by its luma),
  whatever ink the app set: an app's ink is often chosen for another
  surface than the key.

`tests/host/test_ui_metrics.cpp` recomputes every contrast figure from the
shipped theme tables.

A layout that holds text has to follow the step, because the same label is
wider and taller at 1920x1080. Measure it (`ChromeTextMeasure`,
`ChromeTextRoleHeight`) instead of assuming the 13 / 11 px sizes: the island
dock's right-hand reserve is `TaskbarIslandRightReserve` (`taskbar_start.h`,
fixed parts plus the measured pill and date text, pinned by
`tests/host/test_ui_step_layout.cpp`), and the desktop System card is as tall
as its rows (`test_gadget_glass_path.cpp`). A role height is a size, not a way
to tell the font path: ask `ChromeTextUsesTtf()`. Comparing
`ChromeTextRoleHeight(...)` with a pixel literal is refused by
`tools/test/test-chrome-text-size-literal-contract.py` (the dock clock
printed the time over the date at 1920x1080 that way).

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

Spacing: the pen runs in 1/64 px, and neighbouring glyphs of one face are
kerned from the font's `kern` table (first horizontal format-0 subtable;
`TtfKernAdjust`). A glyph's ink goes at the pen plus its left side bearing,
on a quarter-pixel grid: the rasteriser makes up to four bitmaps of a glyph,
one per horizontal phase, and the glyph cache keys them by phase. Rounding
the pen to a whole pixel per glyph and dropping the bearing, as the first
version did, left gaps of 1 and 3 px inside one word at 11 and 13 px
("DI SK", "Tue sday"); `tests/host/test_ttf_subpixel.cpp` measures the
rendered ink of such words against the font's own metrics. Measure and draw
walk the same pen; the measure rounds it once, at the end of the string, so
a measured width is where the draw ends to within half a pixel. `GPOS` is
not read.

Vertical placement: `ChromeTextDraw(role, x, y)` puts the baseline at
`y + px`. Centre text with `ChromeTextCenterY(role, box_y, box_h)`
(`chrome_text_layout.h`), which centres the capital band and not the em
box; `AppLabel` and `AppButton` do, and draw through
`ChromeTextDrawClippedTo`, so a label never touches a pixel outside its
bounds. The 8x8 path leaves out the cells that do not fit. A key's label keeps
a grid step (4 px) free on each side and drops to the caption size before it
is cut; `AppButtonWidthFor(label, weight, min)` is the width that holds it at
body size.

Scrollbars have one painter (`ScrollbarPaintThumb` in `scrollbar.h`, used
by `ScrollbarPaint` and the `AppScrollbar` widget): on TrueType themes no
track, a pill thumb in ink at alpha 140 (166 hovered, the accent while
dragged), at least 24 px long (32 at step 1), nothing when nothing
overflows. Bitmap themes keep the square slab. `ScrollbarPaint` always
draws the rest look: the thumb drag of an app's list is tracked by the
mouse loop (`sb_drag` in `boot_tasks.cpp`), which does not tell the app, so
only the `AppScrollbar` widget shows the hover and drag colours today.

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
housekeeping), `WinTimerTickerTask` (at its next deadline, see
[Periodic work](Compositor.md#periodic-work-elapsed-ticks-not-passes))
and the `SYS_WIN_*` / `SYS_GDI_*` handlers on the calling thread. That
lock protects the window registry, framebuffer, damage rect and glyph
cache. See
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
- **Kerning is `kern` format 0 only.** No `GPOS`, no kerning across a
  font fallback boundary. Glyphs are placed to a quarter pixel across
  and to whole pixels down; there is no hinting.
- **`kScrollbarWidth` is still 8 px** in the apps' layouts; the metrics
  table asks for a 10 / 12 px lane, which the app lanes pick up.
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
