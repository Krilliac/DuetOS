# Compositor and Window Manager

> **Audience:** Compositor / WM authors, GDI thunk authors
>
> **Execution context:** Kernel — compositor runs in the focused-window's draw pass
>
> **Maturity:** v0 painting + windowing; popup menus + modal dialogs shipped

## Overview

The compositor and window manager live in `kernel/drivers/video/`
(`widget.cpp`, `theme.cpp`, framebuffer primitives). They are
**in-kernel** for hot-path latency. Userland reaches them via
`SYS_WIN_*` (window lifecycle) and `SYS_GDI_*` (pixel primitives).

`kMaxWindows = 40` (21 system + debugger + headroom for ring-3 PE
windows; see `kernel/drivers/video/widget.h` for the breakdown).

## What Paints Today

Native DuetOS apps and Win32 PE windows compose into the same
framebuffer:

- **Native apps** (`kernel/apps/`): Calculator, Notepad, Files, Task
  Manager, Kernel Log, Clock, GFX Demo, About / System Info, Help,
  Calendar, Image Viewer, Browser (HTTP only), Trash, Notification
  Center, **System Monitor (Sysmon)**, **Hex Viewer**, **Character
  Map**. Each is an in-kernel native app, registered via a
  `ThemeRole` enum entry + per-theme palette extension; the
  compositor scans the role table on every recompose and the Start
  menu's `/APPS/*.MNF` enumerator raises the matching window when a
  manifest specifies `target=<role>`.

  - **Sysmon** — rolling 64-sample chart of heap-used % and
    free-list fragmentation, sampled by the 1 Hz ui-ticker. About
    answers "what's the heap right now"; Sysmon answers "is the
    heap leaking" by surfacing the trend.
  - **Hex Viewer** — read-only hex / ASCII inspector for FAT32
    root files (capped at 1 MiB per file). Classic 16-bytes-per-row
    layout with offset / hex / ASCII gutter. Wired into the kernel
    scrollbar drag-the-thumb path.
  - **Character Map** — codepoint grid over the bitmap font's
    printable range (0x20..0x7E ASCII; Tab toggles to the full
    0x20..0xFF range). The `font8x8` table covers ASCII plus the
    Latin-1 Supplement printable block U+00A0..U+00FF (accented
    letters, guillemets, © ® ° ± ÷ × £ ¥ ¢ § µ ¶ fractions, …);
    the C1 control block 0x80..0x9F is non-printable and renders
    as the placeholder box. Enter / Space copies the selected
    glyph as UTF-8 to the
    clipboard so it pastes into Notes / Calculator / Browser via
    the standard Ctrl+V path.
- **Win32 PE windows**: `windowed_hello` paints with `Rectangle` /
  `Ellipse` / `DrawTextW` / `FillRect`, dispatches `WM_PAINT` /
  `WM_TIMER` / `WM_LBUTTONDOWN` through a user-registered `WndProc`,
  round-trips `SendMessage`, queries focus / styles / sys palette,
  exits cleanly.

The compositor renders into a virtio-gpu scanout (kernel framebuffer)
and the present hook flushes per compose. See
[Graphics Drivers](../drivers/Graphics-Drivers.md).

## Window Manager Surface

`SYS_WIN_*` syscall family (numbers ~58..61):

- `SYS_WIN_CREATE` — `user32!CreateWindowExA/W`
- `SYS_WIN_SHOW` — `user32!ShowWindow`
- `SYS_WIN_MSGBOX` — `user32!MessageBoxA/W`: a `[msgbox]` trace line on the
  serial console, written only when the caller holds `kCapSerialConsole`. The
  box itself is an ordinary window that `user32` draws.
- `SYS_WIN_DESTROY` — `user32!DestroyWindow`

The kernel-side handlers route into the compositor in
`kernel/drivers/video/widget.cpp`. The blue-titled "WINDOWED HELLO"
window in the screenshots comes from a real PE issuing
`SYS_WIN_CREATE` / `SYS_WIN_SHOW`.

## GDI Surface

`SYS_GDI_*` syscall family for pixel primitives:

- Filled-ellipse compositor prim (parity between window-HDC and
  memDC).
- Window-DC `SetTextColor` honors explicit-black.
- `BitBlt` for blitting back buffers (used by the DirectX v0 path).

## Themes

`kernel/drivers/video/theme.cpp` is a flat token table. Painters that
call `ThemeCurrent()` while drawing (wallpaper, app interiors) follow a
theme switch by themselves. The window frames, taskbar, menus, popups,
buttons, console and cursor keep their own copy of the colours and change
only when `ThemeApplyToAll()` publishes the palette to them. So a switch
is always `ThemeSet` **and** `ThemeApplyToAll`, the second one under
`CompositorLock`, followed by a compose. See
[Graphics Drivers > Themes](../drivers/Graphics-Drivers.md#themes)
and [Duet Theme Spec](../specifications/Duet-Theme-Spec.md).

`Ctrl+Alt+Y` (or `theme=<name>` on the kernel cmdline / `theme <name>`
in the kernel shell) hot-swaps every chrome colour. `theme <name>` with
the current theme's name publishes and repaints it again. A theme saved in
`SESSION.CFG` wins over the cmdline: `SessionRestoreApply` reads it after
the desktop was built with the boot theme and, when it differs, publishes
it and composes one frame in the same lock hold. The boot theme's desktop
is on screen by then, and the publish alone repaints only the pointer.

## Mouse Wheel

`MousePacket::dz` is captured by the PS/2 driver
(`ps2mouse.cpp`) and the xHCI HID decode
(`xhci_input.cpp`) and surfaced to consumers via
`WindowDispatchWheel(hwnd, client_x, client_y, dz, screen_x, screen_y, mk_buttons)`
in `widget.{h,cpp}`. The dispatcher fans out:

- **PE owners** — posts `WM_MOUSEWHEEL` (`0x020A`) with the
  Win32-canonical `wparam = (i16(dz * 120) << 16) | mk_buttons`,
  `lparam = (screen_y << 16) | screen_x`. Standard Win32
  message-pump handling applies.
- **Native owners** — calls the per-window `WindowWheelFn`
  registered via `WindowSetWheelHandler`. v1 consumers: Files
  (selection step), Notes (cursor step), Browser (body /
  selection scroll), ImageView (next/prev image).

The kernel's mouse loop clamps `|dz| <= 8` per packet to defang
fast-wheel runaway and recomposes after each dispatch.

## Window Chrome Interactions

The kernel mouse-reader (`kernel/core/boot_tasks.cpp`) owns every
non-client-area gesture; PE and native windows go through the same
path. On a press inside a window:

- **Close glyph hit** → `WindowClose(h)` (with the Notes
  dirty-close prompt routed through `MessageBoxOpen` for the
  Notes role).
- **Maximise glyph hit** → toggles `WindowMaximize` ↔
  `WindowRestore`. The pre-maximize bounds are snapshotted into
  `g_windows[h].saved_*` so Restore returns to the exact
  press-time geometry.
- **Minimise glyph hit** → `WindowMinimize(h)` (the window stops
  composing; the taskbar tile shows the minimised state and a
  tile-click restores).
- **Title-bar press (no glyph hit)** → arms the move-drag with
  `(grab_offset_x, grab_offset_y) = (cx − wx, cy − wy)`; subsequent
  motion packets call `WindowMoveTo(h, cx − grab_x, cy − grab_y)`.
  Title-bar **double-click** (within `WindowDoubleClickTicks()`,
  same hwnd) toggles maximise ↔ restore and consumes the second
  click so a fast triple-click doesn't fire a third toggle.
- **Resize-band press (4 px from any edge / corner)** → see
  [Window Edge + Corner Resize](#window-edge--corner-resize).

Keyboard shortcuts for the same operations:

| Shortcut | Effect |
|---|---|
| `Alt+F4` | Close active (Notes prompts on dirty buffer) |
| `Ctrl+Alt+Left` | Snap-left half (`WindowSnapLeft`) |
| `Ctrl+Alt+Right` | Snap-right half (`WindowSnapRight`) |
| `Ctrl+Alt+Up` | Maximise active |
| `Ctrl+Alt+Down` | Restore (if maximised or snapped) or minimise |
| `Ctrl+Alt+C` | Centre active window inside work area (`WindowCenterInWorkArea`) |
| `Ctrl+Alt+Shift+C` | Toggle emergency framebuffer console overlay visibility |

The system menu (NC right-click on the title bar) routes Move /
Size through `ModalInputBegin` so the cursor follows the press
delta until the next click commits or Esc cancels (`drivers/video/
modal_input.{h,cpp}`). Min / Max / Restore / Close items in the
system menu and the enriched window menu (right-click on a kernel-
app body) all reach `WindowMinimize` / `WindowMaximize` /
`WindowRestore` / `WindowClose` directly.

A click anywhere inside an inactive window calls `WindowRaise`
before the press is dispatched so Z-order tracks the click in
addition to explicit `BringWindowToTop` / `SetForegroundWindow`
syscalls.

## Window Transition Animations

`WindowMaximize`, `WindowMinimize`, `WindowRestore`, and the
`WindowSnap*` family (Left / Right / Top / Bottom + four corners)
route their rect change through the `WindowAnimate` primitive in
`widget.{h,cpp}` instead of jumping in a single frame. Default
tween: 10 ticks of ease-out (`t' = 1 - (1 - t)^2`) at the 100 Hz
`WinTimerTicker` cadence ≈ 100 ms. Math is integer fixed-point
(q10) — no FPU in kernel context.

State (`anim_active`, `anim_start_*`, `anim_target_*`,
`anim_remaining_ticks`, `anim_ease`, `anim_post_action`) lives on
the per-window struct; no dynamic allocation. The animator only
walks `chrome.x/y/w/h` — flags (`maximized`, `visible`, focus)
are set immediately by the calling op so observers
(`WindowIsMaximized`, hit-testing, the chrome max / restore
glyph) see the new state before the tween finishes. The Restore
target is still `saved_*` so Restore returns to the exact
pre-maximize bounds.

Skip rules: identical source / target rect, in-flight animation
for the same window (the in-flight one wins; the new request is
dropped). `WindowMinimize` carries a `hide-on-complete`
post-action — the window stays visible through the tween then
rolls back to its pre-anim rect and clears `visible`, so the next
`SW_SHOW` lands where the user left it. Drag-move
(`WindowMoveTo` per motion packet) deliberately bypasses the
animator — animating live input would lag the cursor.

## Snap Zones

While dragging a window the mouse loop hit-tests the cursor
against screen-edge bands (`x <= 12` left, `x >= fb_w - 13`
right, `y <= 10` top) and corner boxes (`HitTestSnapZone` in
`snap_zone_core.h`, invoked via `SnapPreviewHitTest` in
`widget.cpp`). When the cursor enters a zone, `SnapPreviewArm`
records the target with release/acquire atomics and
`DesktopCompose` paints a frosted-glass Aurora ghost inset 6 px
inside the snap target rect (with a soft accent halo, backdrop
blur, top specular sheen hairline, and rounded accent border) so
all borders read crisply on screen. Releasing inside a zone
commits the matching `WindowSnap*` / `WindowMaximize` while
preserving pre-snap bounds in `saved_*`; releasing outside leaves
the window at the cursor position. Dragging off either a maximised
or edge/corner-snapped window restores its saved normal bounds
proportionally under the cursor (`ComputeDragRestorePlacement`).

| Zone | Snap | Primitive |
|---|---|---|
| Top edge | Maximise | `WindowMaximize` |
| Left / right edge | Half | `WindowSnapLeft` / `WindowSnapRight` |
| Top-left / top-right corner | Quarter | `WindowSnapTopLeft` / `WindowSnapTopRight` |
| Bottom-left / bottom-right corner | Quarter | `WindowSnapBottomLeft` / `WindowSnapBottomRight` |
| Bare bottom edge | none — owned by taskbar drag-snap | — |

Corners take precedence over edges (a cursor 8 px from the
top-left resolves to `TopLeft`, not `Maximize`). Esc during the
drag clears the preview without aborting the move; the rest of
the drag behaves normally.

## Double-Click

Press-edge double-click detection lives in the mouse loop
(`MouseReaderTask`, `kernel/core/boot_tasks.cpp`). Fires on two press edges
within `WindowDoubleClickTicks()` (default 50 ticks = 500 ms, configurable) at the
same pixel on the same HWND. Three independent detectors:

- **PE client area** — posts `WM_LBUTTONDBLCLK` (`0x0203`).
- **Native client area** — calls per-app `OnDoubleClick(cx, cy)`
  (`FilesOnDoubleClick` opens row by extension;
  `BrowserOnDoubleClick` follows a bookmark; others are no-ops).
- **Title bar (any window)** — toggles
  `WindowMaximize` / `WindowRestore`. The detector lives in the
  chrome branch so it short-circuits the drag-start.

A double-click belongs to what its first press hit (`PressSeries`,
`kernel/drivers/input/press_series.h`). A press that follows another
one within the double-click time and 8 pixels goes to a window only
when the one before went to the same window. When the first one was
taken by a dialog, a menu, a flyout, the taskbar or the sign-in screen,
the second one does nothing, unless something in front takes it too.
GAP: only the press is held back from a Windows program; the release
still arrives there as a `WM_LBUTTONUP` without a button-down.
A press on a title bar or one of its buttons ends there: the window
behind a closed window does not get it. Title-bar buttons act on the
window that is there now, so maximized windows can be closed in a row.

## Cursor Shapes

`cursor.{h,cpp}` carries eight 12×20 sprite tables — `Arrow`,
`IBeam`, `Hand`, `Wait`, `ResizeNS`, `ResizeEW`, `ResizeNESW`,
`ResizeNWSE` — selectable via `CursorSetShape(s)`. The mouse
loop runs a hit-test on every packet:

- Within `kWindowResizeBorderPx` (4 px) of a window corner →
  `ResizeNWSE` (top-left / bottom-right) or `ResizeNESW`
  (top-right / bottom-left)
- Within 4 px of a window edge → `ResizeNS` (top/bottom) or
  `ResizeEW` (left/right)
- Over a button widget → `Hand`
- Over Notes / Browser client area → `IBeam`
- Otherwise → `Arrow`

The change-gate (`if (new != current)`) keeps the per-packet
test cheap when the shape doesn't change. `CursorPushWait()` /
`CursorPopWait()` are refcounted hooks for long-running
operations (used by `screenshot.cpp` around the FAT32 streaming
write); the pre-Wait shape is restored on the last balance.

## Modal Dialogs

`dialog.{h,cpp}` carries a single-instance `MessageBox` /
`InputBox` primitive. The API is fire-and-forget: callers pass
a `DialogResultFn` callback that fires from the kbd-reader
thread once the user resolves the dialog. Synchronous spin
would deadlock the readers themselves, so the design avoids
blocking entirely.

- `MessageBoxOpen(title, body, cb, user)` — OK/Cancel.
- `InputBoxOpen(title, prompt, default_text, cb, user)` —
  single-line edit field, `kDialogInputMax = 64` bytes.
- `DialogIsActive()` — lets the kbd / mouse routers redirect
  input. While a dialog is up: every keystroke goes to
  `DialogFeedKey` / `DialogFeedChar`; every press_edge goes
  to `DialogOnPress`. Menus, app shortcuts, app routing all
  skipped.
- `DialogCompose()` — paints a 40% dim (27% on light Aurora themes) over the
  desktop + a centred 400×148 panel + OK/Cancel buttons. Drawn
  from `DesktopCompose` after every other surface so it lands
  above chrome and tooltips.

Consumers in v1: Files rename (`InputBox` → `Fat32RenameAtPath`);
Notes dirty-close (`MessageBox` "Discard unsaved changes?"
replaces the prior two-step Alt+F4 prompt).

## Scrollbar

`scrollbar.{h,cpp}` paints a track + thumb and provides pure-function
hit-test / drag math (`ScrollbarHitTest`, `ScrollbarDragTo`,
`ScrollbarThumbY`, `ScrollbarThumbH`). Apps call `ScrollbarPaint(x, y,
w, h, {total, visible, first})` from their `DrawFn` and register the
same geometry with the widget system via `WindowSetScrollbar(handle,
WindowScrollbarSurface{...})`. Apps also register a scroll callback
via `WindowSetScrollHandler(handle, fn)` to receive the new `first`
value.

The kernel mouse loop in `boot_tasks.cpp` consults the per-window
scrollbar surface on every press-edge: track click pages by `visible`
and fires the callback via `WindowDispatchScroll`; thumb click arms an
`sb_drag` that follows the cursor through subsequent motion via
`ScrollbarDragTo` + `WindowDispatchScroll`. Wheel dispatch remains the
incremental fast path. v1 consumers: Files (FAT32 list), Browser
(body), HexView (grid), Notification Center, Help. Notes skips the
scrollbar because its content fits the typical render area.

## Tooltips

Hover a button widget for ≥ 1 second (100 ticks at 100 Hz)
and the next compose paints the widget's label in a small
pale-yellow panel near the cursor. State lives in `widget.cpp`
(`g_tooltip_widget`, `g_tooltip_arm_tick`); the mouse loop
calls `WidgetTooltipTrack(cx, cy, now_tick)` every packet,
and `DesktopCompose` calls `WidgetTooltipRender()` after
chrome but before modal dialogs.

Neither arms nor paints a tooltip for a control that is not topmost at the
pointer (`OverlaySurfaceAt`, see
[Input follows the paint order](UI-Toolkit.md#input-follows-the-paint-order)).
`WidgetTooltipTrack` returns true when a tooltip on the screen has lost its
control, and the reader composes (`tests/host/test_shell_overlay_guard.cpp`).

## Window Edge + Corner Resize

A 4-px hit band along each window border flips the cursor to
the matching shape (`ResizeEW` / `ResizeNS` for edges,
`ResizeNESW` / `ResizeNWSE` for corners) on hover and starts a
resize-drag on press. Corner zones win over single-edge zones
in the hit-test. The drag preserves the press-time anchor
bounds and feeds cursor deltas through `WindowResizeFromEdge`
(which composes `apply_top` / `apply_bottom` /
`apply_left` / `apply_right` so corner edges resize on both
axes simultaneously). Clamps to a minimum 80 × 60 size and the
framebuffer extents. The title bar takes priority over the
top edge — clicks in the title still drag-to-move, not
drag-to-resize.

## Notification History

`notify.{h,cpp}` retains the last 16 distinct toasts displayed
via `NotifyShowFor` / `NotifyShowKindFor`. Duplicate
`(text, kind)` pushes coalesce so a service that fires the
same toast every second doesn't burn through the ring; a
different-kind push of the same text DOES land so an operator
sees an Info→Warning→Error transition. The history is exposed
via `NotifyHistoryCount()` + `NotifyHistoryGet(idx, out, cap)`
+ `NotifyHistoryGetKind(idx)` + `NotifyHistoryClear()`.
`NotifyMuteTask(task)` drops what that task shows until it is called with 0:
the dialog drain mutes itself around the callback of a dialog that a session
change ended, so the opener's own "cancelled" toast is neither shown to nor
listed for the next account. A press on a toast takes it down. On the themes
without the frosted card the toast keeps the theme's banner ink where that
reaches 4.5:1 on the toast's own fill and takes black or white otherwise
(`PickReadableInk`), so a plain notice reads on High Contrast's yellow accent.
Consumers:

- `Ctrl+Shift+N` in `kernel/core/boot_tasks.cpp` — dumps the ring to
  the framebuffer console between two banner lines.
- **Notification Center** (`kernel/apps/notify_center.cpp`) —
  windowed reader. Bindings: J/K Up/Down navigate, PageUp /
  PageDown step by 8, Home / End jump to newest / oldest, X /
  Del clears the ring (MessageBox confirm). A 3-px coloured
  stripe at each row's left edge encodes the severity:
  blue (Info), green (Success), amber (Warning), red (Error).

### Toast Severity (`NotifyKind`)

`NotifyKind::Info` (default) paints with the theme's taskbar
accent so the toast reads as system chrome. `Success` uses a
dark green, `Warning` a dark amber, `Error` a dark red — all
paired with a 1-px theme-coloured border. Callers pick the
kind through `NotifyShowKind(text, kind)` /
`NotifyShowKindFor(text, kind, ttl)`. `NotifyShow` and
`NotifyShowFor` continue to default to `Info` so existing call
sites are unchanged. Failure paths (screenshot write, file
load / rename, trash move, calendar / notes save) ship with
`NotifyKind::Error`; the matching success arm uses
`NotifyKind::Success`.

## First-Run Welcome

After login completes (post-greeter, post-banner-Console
write), boot_tasks.cpp fires a one-shot `NotifyShowFor("Welcome to
DuetOS - press F1 for shortcuts", 8)` with extended TTL. The
static gate (`s_welcome_shown`) makes it strictly per-boot;
TTY mode skips the toast since toasts don't paint there.

## Chrome Polish

Recent compositor work:

- Window gradient title bars
- X-glyph close button
- Taskbar gradient strip
- Rounded START button + tabs
- Active-tab accent
- Drop shadow primitive (strip-based — fallback for tactility=off themes)
- Round-rect outline primitive
- Filled circle primitive

## Aurora Shell

The Aurora redesign (handoff bundle: `docs/aurora-theme/`) layers a
glossy-glass vocabulary over the Duet family — Aero-lineage window
chrome and a floating island taskbar. It is opt-in per theme: Classic,
Slate10, Amber, DuetClassic and HighContrast zero every Aurora token
and paint exactly what they painted before. DuetClassic opts out
deliberately — its Win9x-grey contrast against the modern Duet story is
the point of the variant.

Metrics come from `IMPLEMENTATION.md` §7's **1024 × 768** column, not
the 1920 × 1080 design canvas: the shipped framebuffer is 1024 × 768, so
chrome (not type) scales by ≈ 0.53.

### Tokens (`Theme`, `kernel/drivers/video/theme.h`)

| Field | Duet family | Flat themes | What it drives |
|---|---|---|---|
| `window_radius` | 8 | 0 | window body corner radius |
| `surface_radius` | 12 | 0 | floating surface radius (the island) |
| `sheen_alpha` | 87 (140 light) | 0 | 1-px specular hairline on a top edge |
| `gloss_alpha` | 38 (26 light) | 0 | top of the title-bar specular ramp |
| `taskbar_island` | true | false | taskbar floats as a centred island |
| `taskbar_inset` | 12 | 0 | gap from the screen edge when island |
| `accent_peer` | `#ffc046` | 0 | second accent — "Win32 PE peer" amber |
| `aurora_wallpaper` | true | false | six-layer backdrop instead of the flat painter |
| `glass_alpha` | 148 | 0 | glass alpha of the title bar and of a body without a content painter |

All of them ride `ThemeTactilityEffective()`, so `tactility=off` on the
cmdline (or `tactility off` at the shell) still yields genuinely flat
chrome for the debug / screenshot workflow.

### Window chrome (`widget.cpp::WindowDraw`)

- **Rounded body.** Painted as a round rect and then squared off on the
  one edge where the title bar meets the client area. It is *not*
  punched afterwards: `FramebufferReadPixel` bypasses the compose
  shadow buffer, so a corner cannot be snapshotted and restored
  mid-compose, and `FramebufferPunchCorners` would have to approximate
  the wallpaper with a single flat colour. Never painting the corner is
  exact. The 2-px border becomes two nested `DrawRoundRect` passes.
- **Title-bar specular.** White wash from `gloss_alpha` at the top edge,
  decaying to a quarter of that at the vertical midpoint, then stopping
  dead. That hard terminator is what reads as Aero; a smooth full-height
  fade reads as a generic gradient.
- **Sheen hairline.** 1-px white line on the very top edge, fading to
  nothing at both ends, approximated with 16 constant-alpha segments.
- **Glass body.** With `glass_alpha` set, the title bar of every window
  and the body of a window **without** a content painter are frosted,
  each in its own way, so the wallpaper and lower windows read through
  as a soft glow:
  - body: `FramebufferApplyBackdropBlur` with radius 4 and one pass,
    tinted with the client colour at `glass_alpha`;
  - title bar: radius 5 and two passes, tinted with the lightened
    desktop colour (`LightenRgb(desktop_bg, 10)`, not a per-role hue)
    at the denser `a + (255-a)/3`, so a 13-px title still reads.

  On the Aero themes the shell's glass mode decides instead:
  `Preblurred` blits the pre-blurred wallpaper under the Aero tint
  (window colour for the body, title-bar colour for the bar) when one
  is cached and falls back to the live blur when not, and
  `Solid` paints both opaque, the body as a flat fill and the title bar
  as a gradient.
  A window **with** a content painter (`content_fn`, every kernel app)
  gets a solid `colour_client` body on every theme, rounded by
  `FramebufferFillRoundRect`: a painter need not cover the client area
  (Settings paints its right half and lets button widgets stand on the
  body), and a body blended without blur showed the sharp text of the
  window behind between the widgets. `WindowSetOpacity` still blends the
  finished window toward the desktop colour once.
  `tests/host/test_window_solid_body.cpp` pins all three.
- **Button label ink.** `PaintButton` keeps the theme's label colour
  when it reads at 4.5:1 (WCAG AA) on both ends of the button face as
  painted; otherwise `PickReadableInk` (`contrast.h`, the contrast ratio
  in integer maths) takes the better of dark slate and white, or black
  on a mid-tone accent where neither reaches it.
  `tests/host/test_button_ink_contrast.cpp` checks every theme in the
  normal, hovered and pressed state.
- **Rounded corners are punched, not painted.** The chrome rounds the
  body, then the display list and `content_fn` fill the client rect
  square and square the corners straight back off. So the pixels under
  each corner are captured before chrome is painted
  (`FramebufferCaptureCornerUnderlay`) and restored after content
  (`FramebufferRestoreCornerUnderlay`), and a lower window shows
  through. `AuroraWallpaperRestoreCorners` is the fallback when the
  capture fails. Skipped on maximized windows.
- **No seam.** On glass the title/client divider and the inner client
  highlight are suppressed: the design's window is one continuous
  surface, and those two lines are what made the title strip read as a
  separate contrasting band.
- **Chrome type.** `ChromeTextRole::Title` is the design's 13 px, not
  16, and window titles paint `--ink` (active) / `--ink-2` (unfocused)
  rather than pure white. Window titles are registered in title case.
  `bitmap_scale` is unchanged, so the non-TTF palettes keep their
  existing metrics.
- **Neutral title strip.** On glass the title bar paints a single
  neutral `--bg-3` shade for every window rather than the per-role hue,
  matching the reference desktop; the role colour survives in the
  client fill, the taskbar glyph and the indicator pill. The close box
  likewise sits in the strip and only floods `--danger` on hover.

### Wallpaper (`wallpaper_aurora.cpp`)

`README.md` §1 specifies a six-layer backdrop that no flat per-theme
painter can express. `AuroraWallpaperPaint` builds it:

1. `linear-gradient(158deg, --bg-2, --bg-1 52%, --bg-0)`
2. three radial accent blobs (teal 74%/20%, amber 16%/86%, teal 22%/14%)
3. a 32-px hairline grid under a radial mask
4. the hex-dump band — **not painted**. It ran down the left side in the
   8x8 font, under the desktop icons, and read as stray debug text rather
   than a motif (see Design-Decisions, "Duet start menu, popup restyle,
   island dock surface, no frame rate in the chrome, no hex band")
5. the counter-rotating arcs watermark at 56% / 46%
6. the vignette

Layers 1–3 and 6 are static for a given (geometry, palette) pair and
cost roughly 800 k per-pixel blends, so they are generated once into a
cached full-screen surface (`AllocateContiguousFrames`, ~3 MB at
1024 × 768) and blitted per compose; `DesktopCompose` skips its own
base gradient when `aurora_wallpaper` is set, since the blit covers
every pixel. Layer 5 rides the ambient-motion phase and is painted
live on top by `wallpaper.cpp`.

The `wallpaper-build` task makes the surfaces, not the compose. A compose
that finds no picture for its (geometry, palette) asks for one and goes
on with the previous picture. If there is none of this size, or the theme
changed between light and dark (the windows already have their new colours, and
dark labels cannot be read on the dark picture), a gradient of the palette's
base colours stands in for it. The flat topo + arcs painter
runs only when there was no memory for the picture; the builder asks again
after another wallpaper was shown.
The builder renders in bands on `ParallelRows` without the compositor
lock, takes the lock to publish, and composes once. A picture that is
needed before the builder task has started (boot) is rendered in place.
The blurred copy behind the glass is a second surface and is built when a
painter first asks for it (`AuroraWallpaperHasPreblurred`). One builder step
makes one of the two: a theme change publishes the new picture, frees the old
pair, and then makes the new copy, so at most three screen images exist at a
time and glass uses the live blur in between. Once no compose has used the picture for
3 s (a plain theme is on), the builder frees both. Memory is always given
back after the compositor lock is dropped, because freeing fills every page
(8 MiB at 1280x800, 63 MiB at 4K).

Measured in QEMU/WHPX at 1280x800 with measurement-only builds (2026-12-22),
on a host shared with other work. Picture plus blurred copy take 22.9 ms on
one CPU and 6.9 and 8.1 ms with the pool on four (medians of 60 builds per
boot, about three times faster); in a live theme change, where the compositor
shares the worker CPUs, 23 to 32 ms on one CPU and 8 to 21 ms, mostly 9 or
10 ms, on four. These figures need a scheduler that leaves a task that is
alone on its CPU running through a timer tick (see
[Scheduler](../kernel/Scheduler.md)). Where every tick still forced a
scheduler pass, a pool worker lost up to one 10 ms tick to the idle task in
the middle of a band and four CPUs took 13 to 23 ms. The longest compositor
lock hold in a change of Aurora theme, without and with the builder task on
the same tree: 71-72 ms and 31-34 ms on four CPUs, 39-62 ms and 7-10 ms on
one. What is left of it is the compose itself. The build times are
`video/aurora` Info lines (`backdrop built`, `blurred copy built`, with `ms`
and `threads`), so a release image prints them only once an administrator has
set `loglevel I`.

Layer 2's percentages are **viewport-corrected, not transcribed**. The
design's blob layer is `inset:-10%` and each gradient ends at
`transparent 70%` (72% for the amber), so a figure written as `74%` in
`README.md` §1 is `74 × 1.2 − 10 = 79%` of the screen and a `46%`
radius is `46 × 0.84 = 39%`. Peaks are the literal CSS alphas
(.34 / .22 / .14 → 87 / 56 / 36). Transcribing the raw percentages
instead — and then compensating with hot peaks of 120 / 105 / 48 — is
what made the desktop read as an overall teal-green field rather than
the reference's near-black with two localised glows. Measured against
`02-desktop-bare.png` downsampled to 32 × 24, mean luminance is 20.5
against the reference's 22.9, with matching horizontal profiles. See
Design-Decisions before "fixing" these constants back to §1's literals.

One honest approximation remains, because the framebuffer's arc
primitive takes an opaque RGB: the arcs watermark pre-blends the accent
against `--bg-1` instead of blending per pixel (it only ever sits on the
smooth part of the base gradient, where the two agree to well under one
8-bit step).

### Desktop icons (`desktop_icons.cpp`)

The desktop surfaces exactly the four launchers `README.md` §1 puts
there — **Task Manager, Kernel Log, Inspect, Files** — in a 2-column
row-major grid, filled left-to-right so the reference's reading order
(Task Manager / Kernel Log, then Inspect / Files) is what appears. The
grid widens past two columns only if the rows would run into the
taskbar reserve. The set is not theme-conditional; see Design-Decisions
"the desktop icon set is one list for every theme" for why, and for why
the previous nine Windows-shaped entries were removed rather than kept
under Classic. "Inspect" opens the native debugger — its Disasm /
Memory / Symbols tabs are DuetOS's binary-inspection surface.

Labels are truncated to the 84-px cell before painting. The
proportional TTF caption fits "Task Manager"; the fixed 8-px bitmap
caption the flat palettes use does not, and an untruncated label ran
into the next column's.

When the caption is the 8x8 font (`!ChromeTextUsesTtf()`) the name is
drawn with `FramebufferDrawStringTransparent`: a one-pixel outline of the
opposite pole on all eight neighbours, then the ink, once. The outline
makes the name independent of what the wallpaper painted there (white on
Duet Classic's teal was 3.97:1 with a shadow on two sides only); a second
ink pass for bold closed the counters of M and n. Nothing opaque is
painted behind it; `ChromeTextDraw` would stamp a cell behind every
glyph, and a bar under each name read as four selected icons. Only the
hovered icon gets a bar: the accent, 12 px high with 4 px at each end,
and the on-accent ink (`QuickInkOnAccent`). Pinned by
`tests/host/test_desktop_icon_labels.cpp`.

Aurora tiles are 40 × 40 at radius 10: a translucent accent wash
(`accent` 30% → 8%) under a white gloss dome (.30 → .06, gone by 52% of
the tile), an accent border, and the glyph stroked in the accent rather
than white-on-solid-accent. `BlendRoundRectVGradient` is the one
primitive this needed — `FillRoundRect` is opaque and `BlendFill` is
square, and the tile is both rounded and translucent. Palettes with
`surface_radius == 0` keep the flat solid tile. The four glyphs are
stroked outlines rather than filled silhouettes, per §1's "24 px stroke
glyph": on a translucent tile a solid shape fills the cell and loses its
identity.

### Desktop gadgets (`desktop_gadgets.cpp`)

`README.md` §1's gadget column, at the right edge above the taskbar
reserve. It carries two of the three reference panels:

- **Clock/date:** a glass round-rect carrying `HH:MM`, a `Weekday, Month
  D` line and a 36-px analogue dial with hour and minute hands over an
  accent hub. There is deliberately no second hand — the compose pump
  runs at 1 Hz at best, so a sweeping second hand would claim a
  freshness the reading does not have.
- **System:** Processor, Memory and Up (`FormatUptime`,
  `shell_stats_text.h`), labels muted and values in ink, with a 46-px CPU
  sparkline fed by the scheduler-owned 1 Hz sample ring. The card is as
  high as its text needs. Scheduler counters and the per-ABI process
  counts are not here; Task Manager and the shell have them.

The cards sit on the wallpaper itself, so their glass is a copy of the
pre-blurred wallpaper (`AuroraWallpaperBlitPreblurredGlass`, which takes a
corner radius). Until that copy is built they use the live blur.

The panel is decoration: no hit-test, no click handler. It paints in
the same compose slot as the desktop icons, so an open window occludes
it, matching the reference desktop. On a palette without the Aurora
vocabulary (`surface_radius == 0` or tactility off) it is a no-op
rather than an opaque slab on the wallpaper.

`FramebufferBlendRoundRect` was added for this — the translucent
sibling of `FillRoundRect`, sharing its corner solve. The diagnostic
samples are owned by `kernel/sched/sched.cpp`; `desktop_gadgets.cpp`
does not acquire `g_sched_lock` from inside the compositor lock.

### Taskbar island (`taskbar.cpp`)

`TaskbarReanchor()` publishes an island rect (`g_bar_x` / `g_bar_w` /
`g_bar_radius`) instead of assuming a full-width strip. Width is
content-derived — left pad + START + gap + the tabs that will actually
paint + the right-hand cluster reserve + right pad — clamped to the
framebuffer minus one inset per side, so a busy desktop degrades to a
near-full-width island rather than running off screen. Every anchor in
the redraw path (START, tabs, tray, time card, show-desktop rail)
measures from that rect.

"Content-derived" is only as good as the content. The island's first
landing measured 170-px title-text tabs, an 88-px "DUET" START word and
the full-width strip's 400-px right reserve, which came to 1000 px of
1024 — visually a full-width strip that had simply moved 12 px inward.
Per `README.md` §10 the island's content is different from the strip's:

- tabs are fixed 36 × 36 icon buttons (52 at 1920) carrying the role
  glyph, with a running / focused indicator pill underneath — 8 px wide
  at rest, 16 px plus a halo when focused (the design's 10-px CSS glow
  has no framebuffer equivalent, so the halo is a hard 1-px accent
  ring);
- START drops its label and paints the arcs mark alone at 44 px;
- the right-hand reserve is `RightReserve()` in `taskbar.cpp` (353 px
  with the stats pill), not the strip's 460 — the island's cells pack
  tighter than the strip's.

The right-hand stats pill carries CPU percent, a 52-px sparkline from
the scheduler sample ring, and memory in use (`MEM nn%`,
`MemoryUsedPercent` over `TopStripTelemetryRead`, the figures
`UiTickerTask` takes once a second: `mm::SystemMemoryStatsRead` walks the
whole heap under its lock, so nothing that paints calls it). The scheduler-owned
ring is shared with the desktop gadget column so the two surfaces report
the same CPU answer. The pill's right half was the README's "fps" until
2026-12-21: a true number (`RenderFpsSample`) that reads as a fault on a
compositor that only repaints on change. No chrome surface shows a frame
rate now; `gfx stats` in the shell keeps the frame counters and prints
the present rate since the previous reading (the sampler's one
remaining caller).

The island's surface treatment follows its rounded outline
(`taskbar_island.h`, shared with `tests/host/test_shell_chrome_layout.cpp`):

- **Shadow.** `RenderSoftShadowRounded` around the island's own rect with
  the island's corner radius (bloom 14 px, two thirds of the theme's active
  shadow opacity). It was a 6-px rectangle above the bar's bounding box,
  which showed as a detached dark strip over the rounded top edge. The
  full-width strip keeps the upward 6-px lift.
- **Gloss.** Each row of the wash is clipped by `TaskbarIslandInnerSpan`
  to the pixels inside the corner arc and the border, and its alpha follows
  `TaskbarIslandGlossAlpha` (full at the top, a fifth at 44% of the height,
  gone by 52%). It was a band inset a full radius from each end with a hard
  terminator at half height: a square strip on a round surface.
- **Icons.** App buttons, the search magnifier and the network / volume
  tray cells draw from the shared set in `shell_icons.{h,cpp}`: 2-px
  anti-aliased strokes on a 16-unit grid, the same glyphs the Duet start
  menu uses. The earlier glyphs were 10-px drawings of 1-px rects and lines
  scaled into a 16-px box.

Together those put the island near the reference's ~65% of screen
width. Hit rects follow the painted geometry, so click dispatch is
unchanged.

The island's middle then gained the two cells §10 calls for:

- **Search pill** (168 × 22, radius 10) between START and the app
  buttons: a sheer well, a magnifier mark and a dim "Search" prompt.
  It is a launcher affordance, not a query box — clicking it opens the
  Start menu, and it accepts no typed input. Carries a `// GAP:` marker
  saying so; there is no free-text index to search yet, and the right
  place for a real query is §11's Start-menu search field.
- **Pinned app row.** On the island the buttons are a superbar, not a
  task list: `BuildButtonRoster` emits the `kPinnedRoles` launchers
  first — whether or not they are running — then any running window not
  already covered. The indicator pill carries the state: 16 px accent
  plus a halo when focused, 8 px when running, **and nothing at all
  when pinned but closed**, since painting a pill would claim the app
  is open. The classic strip is unchanged: running windows only, since
  its 170-px text tabs have no room for launchers.

Landing the search pill surfaced a real bug in `TaskbarStartBounds`,
which reported `kStartW` (88) regardless of layout while the island
paints `kIslandStartW` (44). Harmless while the 44 px to START's right
was empty; the moment the pill landed there, START swallowed a third of
it. The accessor now follows the painted width.

Five launchers are pinned, not §10's nine — see Design-Decisions
"pinned taskbar launchers are scaled by island budget".

- `TaskbarContains` hit-tests the island rect on **both** axes, so a
  click in the desktop margin either side falls through to the
  wallpaper.
- `TaskbarHeight()` returns the **reserve**, not the painted strip
  height: `g_h + 2 × taskbar_inset` under an island. Otherwise a
  maximized window tucks under the island and its shadow. Every caller
  (`WindowMaximize`, `WorkArea`, the minimize target, the toast anchor)
  wants the unusable-edge figure, so one accessor carries it.
- Island layout is defined for the Bottom and Top docks only; there is
  no left/right dock in v0.

### Self-test

`ThemeSelfTest` gained three invariants, reported as
`[theme-selftest] aurora-tokens PASS`:

1. A theme with `tactility_enabled == false` must carry no Aurora
   tokens — one posture, rather than two that can drift apart. The
   check covers `accent_peer`, `aurora_wallpaper` and `glass_alpha`
   alongside the geometry tokens.
2. `taskbar_island` without a radius or an inset is a silent
   regression: the strip stops reaching the screen edges while still
   painting square corners flush against them.
3. `aurora_wallpaper` without a **distinct** `accent_peer`, or with a
   `glass_alpha` of 0 or 255, is a silent opt-in: the backdrop would
   paint both blobs in one hue and the glass would composite opaque.

### App interiors — `app_widgets/app_palette.{h,cpp}`

The shell chrome speaking Aurora was not enough: every in-kernel app
baked its own saturated literals (a red calculator key, cyan file-list
headers, green-on-black process rows), so a desktop screenshot read as
"same desktop, different applications". `AppPaletteMake` is the one
place the design's interior tokens (`--ink` / `--ink-2` / `--ink-3`,
`--recess`, `--glass-3`, `--line`, the accent selection tint) become
concrete `0x00RRGGBB`.

Two properties keep it honest:

- **Opt-in.** `AppPalette::aurora` mirrors the theme's
  `aurora_wallpaper`, so it is false for exactly the palettes the
  self-test above already pins as flat. Each restyled call site picks
  `aurora ? pal.<token> : <its historical literal>`, which is why
  Classic / Slate10 / Amber / DuetClassic / HighContrast still paint
  what they painted before the module existed. Riding the existing
  opt-in rather than a fresh theme-id whitelist is deliberate — a
  whitelist rots the next time a palette lands.
- **Relative to the surface.** The framebuffer has no per-pixel alpha
  and `FramebufferDrawString` stamps an opaque cell behind every
  glyph, so a zebra row cannot be a live blend. `AppPaletteFor(body)`
  resolves every token against the app's own client fill as it is.
  The body of an app window is that same solid colour on every theme,
  so a panel an app fills with `body` (or with
  `ResolveAppThemeSurface(...).bg`, `apps/settings.h`) meets the window
  body without a seam; `tests/host/test_app_surface_solid_body.cpp`
  pins this for every theme and window role. Neither function blends
  the fill over `desktop_bg` any more: that was right only while the
  body itself was blended. The ink ramp
  inverts when the surface is light (Notes' cream paper, the whole
  DuetLight family).

Math is constexpr and kernel-free; `tests/host/test_app_palette.cpp`
pins the ramp ordering, the light-mode flip and the single-accent
collapse without a boot.

`AppButton` resolves the documented `bg_rgb == 0` "theme default"
sentinel through the same palette: a `--recess` chip with muted ink
under Aurora, the historical role-title hue under the flat palettes.
That is what quiets the app toolbars that never opted in individually.

`AppToolbar` paints inside its own rectangle: the fill, then a 1 px rule
on its last row. It casts no shadow (a soft shadow paints only outside
the rect it is given, so it darkened the title bar above the toolbar and
the app body below it). The rule is the palette's `line` on the Aurora
themes and `window_border` on the bitmap themes, never the accent.
Pinned on all twelve palettes by `tests/host/test_app_toolbar_paint.cpp`.

### Bitmap font lowercase

`Font8x8Lookup` used to fold `a..z` onto the uppercase glyphs. Every
app interior renders its content through that font, so the fold turned
every file name, process name and log line into shouty all-caps — the
loudest remaining difference from a reference that sets all of it
mixed-case. `font8x8.cpp` now carries real 5 × 7 lowercase shapes with
ascenders (`b d f h k l t`) and descenders (`g j p q y`). The cell and
the 8-px advance are unchanged, so every column layout derived from
them is untouched.

## Chrome Tactility (Pass A)

The chrome tactility lift (Pass A of a 4-pass UX initiative) adds
depth + materiality to the surface: soft drop shadows on windows
+ modals + menu panels, hover lift on taskbar tabs, accent halo on
snap previews, and an opt-in focus-glow ring helper for focused
controls. The work spans Phases 1 - 5 of the implementation plan
(`docs/superpowers/plans/2026-05-24-duetos-chrome-tactility.md`).

**Per-pixel math** lives in `kernel/drivers/video/blend_math.h` -
constexpr `BlendOver(dst_rgb, src_rgb, src_a)` Porter-Duff "src
over dst" + `ScaleAlpha(argb, scale)` modulator. Pure - no kernel
deps - so `tests/host/test_blend.cpp` exercises the rounding +
fast-path math without a QEMU boot.

**Row loops** over RAM surfaces live in
`kernel/drivers/video/blend_rows.{h,cpp}`: blend fill, per-pixel-alpha
blend, copy, and the box blur behind glass. They run SSE2 or AVX2 rows
inside [kernel vector sections](../kernel/Scheduler.md#kernel-vector-sections)
and fall back to one pixel at a time for small areas and where no section
can be had. Every path gives the pixels of `BlendOver` bit for bit
(`tests/host/test_blend.cpp`). The live framebuffer gets 16-byte stores at
most. `bench blend` measures the loops; the `compose time us` line of
`gfx stats` shows what one compose costs.

**Atlas-based shadow renderer** lives in
`kernel/drivers/video/shadow.{h,cpp}`. Reads the 32 x 32
quadratic-falloff atlas baked at configure time
(`tools/build/gen_shadow_atlas.py` -> `generated_shadow_atlas.h`)
and paints a 9-slice soft shadow OUTSIDE the rect.
`RenderSoftShadow(x, y, w, h, radius, opacity, colour)` for the
basic case; `RenderSoftShadowWithStroke(...)` adds the 1-px inner
accent stroke for focus glow. Radius clamps to [4, 48]; opacity
== 0 is a no-op. The rect is always the object that casts the
shadow, never a strip beside it: only what lies outside the rect is
painted. A shadow that falls to one side goes through
`RenderShadowProfile` (`offset_y`), which fills the rows the offset
uncovers at the ring's inner strength
(`tests/host/test_shadow_no_gap.cpp`).

**Framebuffer alpha primitives** in
`kernel/drivers/video/framebuffer.{h,cpp}` route Porter-Duff blends
through the same `BlendOver` math: `FramebufferBlendFill`
(rect with one ARGB), `FramebufferBlendPixel` (single pixel),
`FramebufferBlendRgba` (bitmap blit, sparse-atlas fast-path skips
alpha=0 pixels). Inline forwarders `FramebufferBlendFill` /
`FramebufferBlendPixel` give the chrome-tactility plan its naming
convention without duplicating implementation.

**Theme integration**: the `Theme` struct
(`kernel/drivers/video/theme.h`) carries 7 new tactility fields -
`tactility_enabled` master switch, `shadow_intensity_active` /
`_inactive` (separate so focus state can dim sibling shadows),
`hover_lift_alpha`, `press_alpha`, `focus_glow_colour` (0 = no
glow opt-out for DuetClassic), and `cursor_microshadow_enabled`.
The per-theme matrix in `theme.cpp` lights up the Duet family
aggressively (255 active / 128 inactive shadow), keeps Classic
moderate (80 / 40), and opts out HighContrast + Amber (the
high-contrast use case can't afford the legibility hit, the
amber-CRT aesthetic breaks with soft shadows).

**Runtime override**: `ThemeTactilityOverride()` is `-1`
("follow theme default"), `0` ("force off"), or `1` ("force on").
Set via `tactility=on/off` kernel cmdline at boot or the
`tactility on|off|default` shell command at runtime.
`ThemeTactilityEffective()` is the single read accessor every
tactility-aware paint path consults.

**Chrome paint integration sites** (Phase 3):

- `WindowDrawAllOrdered` (widget.cpp): swap from strip-based
  `FramebufferDropShadow` to atlas-based `RenderSoftShadow` when
  tactility is effective. Radius 24 active / 16 inactive, opacity
  from theme intensity bytes. Strip shadow remains as fallback
  for tactility=off themes so HighContrast / Amber chrome is
  bit-for-bit identical to pre-spec.
- `DialogCompose` (dialog.cpp): 40-px soft shadow + 75% intensity
  around modal panel, on top of the existing 40% dim scrim. Modal
  reads as floating ON the scrim instead of painted INTO it.
- `SnapPreviewCompose` (widget.cpp): accent-coloured 16-px halo
  added under the existing 25% translucent fill so the snap target
  reads as "the window will hover here".
- `TaskbarRedraw` (taskbar.cpp): the bar casts its own shadow
  through `DrawTaskbarShadow` (bloom 8 for a full-width bar, bloom
  14 following the corners for the island; the bar floats above the
  desktop, not pasted onto it); per-tab hover wash + 8-px soft shadow under
  the hovered tab via `CursorPosition()` hit-test.
- `MenuRedraw` (menu.cpp): swap from strip-shadow to atlas-shadow
  for the menu panel itself (radius 12 — proportional to the
  smaller surface).
- `WindowPaintFocusGlow(x, y, w, h, is_pe_window)`: available for
  focused-input + button paint paths; Win32-role windows force
  the accent to amber so the dual-accent identity reads
  consistently across themes. Used by push buttons, dialog buttons
  and the dialog input box, `FieldFramePaint` text fields and the
  Move/Size HUD.

**Self-tests** run from `boot_bringup.cpp` after the existing
ThemeSelfTest:
- `BlendSelfTest` exercises the alpha-blend primitives'
  round-trip math.
- `ShadowSelfTest` exercises four atlas invariants: size=32,
  origin=255, opacity-linearity within +/-2 LSB, rotational
  symmetry within +/-1 LSB.
- `ThemeSelfTest` (extended): tactility-matrix invariant guards -
  every `tactility_enabled` theme must have
  `shadow_intensity_active > 0` and `active >= inactive`,
  HighContrast + Amber must stay opted out.
- Umbrella aggregator emits `[tactility-selftest] PASS` only
  when every sub-test passed. Each FAIL fires its own probe
  (`kBlendRangeOob` / `kShadowAtlasInvalid` /
  `kTactilityThemeMismatch`) so an attached GDB can break at
  `duetos::debug::ProbeFire`.

**Tooling**: `tools/test/tactility-soak.sh` (per-theme
render_stats soak + probe-fire gate), `tactility-screenshot-
matrix.sh` (per-theme PPM via QMP screendump + optional
ImageMagick montage), and the `TACTILITY` section in
`tools/test/boot-log-analyze.sh` (counts the 4 PASS sentinels +
3 probe fires).

**Deferred from Pass A** (intentionally — visual verification
needed first):
- Per-row hover wash in menu rows (existing solid accent fill
  is already strong; wash on top would compound).
- Menu scale-pop open animation (needs animation system
  extension).
- Cursor micro-shadow (plan-marked stretch; per-frame cost
  weighed against a small visual lift).
- Press overlay on taskbar tabs (per-tab pressed state isn't
  surfaced at paint time; needs an input-state refactor).
- Damage-rect halo inflation across every dirty-emit site - the
  codebase's per-pixel `MarkDamage` in the paint primitives
  already covers shadow regions, since each shadow pixel marks
  itself dirty as it paints. The plan's `MarkDirty(window.bounds)`
  pattern doesn't exist in this codebase.

## First-Impression Moments (Pass B)

Pass B is the four scenes a user sees before any app opens: boot
splash, login welcome, idle/lock, and the desktop wallpaper itself.

**Continuous backdrop.** `WallpaperPaint(rgb)` paints the active
theme's wallpaper at the same coordinates in every scene. Splash,
login, lock, and the desktop all share that same backdrop layer.
Overlays (phase ticker, login card, desktop chrome) paint on top
without recomposing the backdrop — the arcs centroid at (512, 384)
never moves between scenes.

**Ambient motion** is off on the desktop by default: the wallpaper is
still, because moving it costs a full compose per frame. With
`motion=on` on the kernel command line the win-timer thread calls
`WallpaperTick` at 25 FPS: a soft pulse glow (6 s breath via smoothstep)
and the topo curves, which drift 15 px/s (theme-tinted via the
`SvgRender(..., tint_argb)` parameter). The phases come from the clock, so
the speed does not depend on the frame rate. There is no in-between rate:
motion is smooth or absent.

`WallpaperTick` returns whether the wallpaper on screen shows any of this,
and win-timer composes only then. The cached Aurora backdrop does not, so on
the Aurora and Aero themes `motion=on` costs no compose and marks no region
as damaged. The arcs do not move: they used to rock by ±5°, which showed as
jumps of about 11 px at the outer ring, so they are drawn at a fixed angle
with the anti-aliased integer `FramebufferStrokeArc` (see
[Glyph Cache and Anti-Aliased Strokes](#glyph-cache-and-anti-aliased-strokes)).

The boot splash ticks the same phases once per boot stage under
`motion=auto`, scaled by `Theme::motion_intensity`. `tactility_enabled`
stays the unbypassable master gate (HighContrast never moves); `motion=off`
also stills the splash.

### Periodic work: elapsed ticks, not passes

Two kernel threads drive everything on the desktop that changes without
input. Both sleep a varying number of ticks and can be late by a compose,
so nothing they call may count calls. Every period is an absolute due
tick; the arithmetic is in `kernel/drivers/video/ui_cadence.h`.

| Thread | Runs | Drives |
|---|---|---|
| `win-timer` | at the earliest deadline of `WindowCadenceNextDue`, at most 1 s apart | `WM_TIMER`, window tweens, quake-console slide, tooltip delay, caret blink, `motion=on` wallpaper, the countdown and return of a resolution on trial (`SettingsDisplayTrialNextDue`) |
| `ui-ticker` | a 1 Hz pass at a fixed phase; 50 ms slices while the Browser is visible | telemetry, log / session flush, health polls, display hot-plug, `BrowserTick`, periodic window repaints, toast expiry, narrator caption |

- **`WM_TIMER`.** `WindowTimerTick(now)` posts when the due tick is
  reached and moves it on by whole periods: no drift from late passes, one
  message after a stall. `GuiMessagePostTimer` keeps at most one
  `WM_TIMER` per timer in the queue, as on Windows.
- **Toasts and captions.** Both ask whether the frame on screen still
  shows something that is over (`NotifyNeedsCompose`,
  `UiNarrationCaptionNeedsCompose`), so a pass that was held up for longer
  than a toast lives still erases it.
- **Wake-up.** Arming a timer, tween, tooltip or caret under the
  compositor lock records a kick (code outside `widget.cpp` that adds a
  deadline calls `WindowCadenceKick`); `CompositorUnlock` wakes `win-timer`
  after dropping the lock. An idle desktop costs one wake-up a second.
- **Caret.** `DesktopCompose` saves the pixels below the caret;
  `WindowCaretTick` flips it by writing only those pixels. It falls back to
  a compose when the caret moved, is covered, or is under the pointer.
- **Pointer.** `win-timer` composes without `CursorHide`:
  `CursorOverlayInCompose` puts the pointer into the frame and takes its
  backing pixels from that frame. Hiding it first publishes a frame without
  a pointer, which at 25 FPS makes it vanish most of the time.
- **Live windows.** A window whose content follows the clock calls
  `WindowSetRepaintPeriod(handle, 1000)` in its init (Clock, Task Manager,
  System Monitor, Kernel Log, Network, Debugger, Settings, About, Gfx
  Demo). The ui-ticker composes while such a window is visible; there is no
  list of app names.
- **Toasts** end at a tick deadline, whatever composes in between.
- **Narrator caption.** `UiNarrationCaptionNeedsCompose` compares the
  caption that is due now with the one in the last frame. The ui-ticker
  composes when they differ, so a caption appears and goes within a second
  of its time and costs at most two composes.
- **Network panel.** The ui-ticker composes each pass while it is open.

**Files:**

- `kernel/drivers/video/splash.{h,cpp}` (new) — boot splash module
- `kernel/drivers/video/wallpaper.cpp` — adds `WallpaperTick()`, the pulse
  and drift math helpers, motion threading into the arcs' colour + topo paint
- `kernel/drivers/video/svg.{h,cpp}` — optional `tint_argb` parameter
  on `SvgRender` for topo pulse-breath
- `kernel/drivers/video/theme.{h,cpp}` — `motion_intensity` field +
  per-theme matrix + `motion=` cmdline override
- `kernel/security/login.cpp` — corner-card GUI layout (clock left,
  atlas-shadow card bottom-right, avatar + monogram + name + focus-glow
  password + sign-in button), per-minute clock refresh, GUI self-test

**Self-tests:** `SplashSelfTest`, `WallpaperMotionSelfTest`,
`LoginGuiSelfTest` — each emits `[*-selftest] PASS` on success.
Umbrella line emitted by `boot_bringup.cpp`:
`[pass-b-selftest] PASS (splash=ok, wallpaper-motion=ok, login-gui=ok)`.
`boot-log-analyze.sh` recognises the new sentinels and a
`[pass-b]` umbrella status line.

See [`docs/superpowers/specs/2026-05-24-duetos-pass-b-design.md`](../../docs/superpowers/specs/2026-05-24-duetos-pass-b-design.md)
for the full design + acceptance criteria.

## Typography Hierarchy (Pass C)

Pass C wires a four-tier type role (Display / Title / Body / Caption)
through a single dispatcher (`kernel/drivers/video/chrome_text.{h,cpp}`).
Every chrome paint site uses
`ChromeTextDraw(role, x, y, text, fg, bg, weight)` instead of calling
`TtfDrawString` or `FramebufferDrawStringScaled` directly. The mono
path (terminal, kernel shell, hex viewer) intentionally does NOT route
through `ChromeTextDraw` — those surfaces call `FramebufferDrawString`
directly to keep cell width predictable.

### Type Roles

| Role | TTF px | Bitmap scale | Surfaces |
|---|---|---|---|
| Display | 72 | 8 (64 px) | Login clock, hero numerals |
| Title | 13 | 2 (16 px) | Window titlebars, dialog titles, login card name, taskbar clock |
| Body | 13 | 1 (8 px) | Menu rows, button labels, dialog body, tile labels, password echo |
| Caption | 11 | 1 (8 px) | Hints, status, date, splash phase ticker, settings hints, taskbar date |

Weights: **Regular** (default) and **Bold**. Bitmap themes synthesize
bold via double-paint with 1 px x-offset; TTF themes load Liberation
Sans Bold and dispatch to it when present (falling back to Regular if
the bold font failed to load).

### Per-Theme Dispatch

`Theme::font_kind` determines path:

- **TTF themes** (`Duet`, `DuetLight`, `DuetBlue`, `DuetViolet`,
  `DuetGreen`, `DuetAero`, `DuetAeroLight`): all roles use Liberation Sans Regular + Bold companion.
- **Bitmap themes** (`Classic`, `Slate10`, `Amber`, `HighContrast`,
  `DuetClassic`): roles map to integer-scaled 8×8.

### Self-Test + Sentinels

`ChromeTextSelfTest()` runs at the boot umbrella stage and emits:

```
[chrome-text-selftest] PASS
[pass-c-selftest] PASS (chrome-text=ok)
```

The bold-font load is announced at boot via
`[boot] chrome font bold (Liberation Sans Bold) loaded + registered`.

Verify via:

- `tools/test/boot-log-analyze.sh <log>` — Pass C section reports
  `chrome-text=N umbrella=N` + bold-font status.
- `tools/test/tactility-screenshot-matrix.sh --typography --all` — 3
  surfaces × 10 themes = 30 PPMs. Without `--all` it captures only the
  default theme (3 PPMs). `duetaero` and `duetaerolight` are not in the
  script's `ALL_THEMES`; pass them with `--theme`.
- `tools/test/pass-c-soak.sh` — 30 s sustained-load regression guard.

### API Summary

```cpp
ChromeTextDraw(role, x, y, text, fg, bg, weight);   // paint
u32 w = ChromeTextMeasure(role, text);              // pixel width
u32 h = ChromeTextRoleHeight(role);                 // pixel height
```

See `kernel/drivers/video/chrome_text.h` for the full declaration set.

## Glyph Cache and Anti-Aliased Strokes

### Glyph cache (`glyph_cache.{h,cpp}`, used by `ttf_raster.cpp`)

The desktop is recomposed in full for every update, and every TTF string
on it is drawn again each time. Rasterising a glyph means decoding its
outline, flattening the curves and scan-converting at 8 sub-scanlines per
row with every edge tested on every sub-scanline. The cache keeps the
finished 8-bit coverage bitmap, so a glyph is rasterised once and blitted
after that.

- **Key:** the face (address and length of its font bytes), the pixel
  height, the glyph index and the horizontal phase. A string draw places
  each glyph to a quarter pixel across and to a whole pixel down, so one
  glyph has at most four bitmaps, and each is its own entry (see
  [UI Toolkit](UI-Toolkit.md#text-rendering)).
- **Memory:** fixed, static, about 1.1 MiB of `.bss`: a 1 MiB arena of
  coverage bytes used as a ring, 2048 entry records and a hash index.
  Nothing is allocated. When a new bitmap does not fit, the oldest
  entries are dropped first. Any bitmap the rasteriser can produce
  (up to 128 x 128) is cacheable, including the 72 px Display role.
- **Fonts loaded again:** every `TtfChromeFontSet` / `TtfChromeBoldSet` /
  `TtfChromeFallbackAdd` / `TtfChromeFallbackClear` bumps
  `TtfChromeFontGeneration()`. The next draw sees the change and drops the
  whole cache, so a font loaded into the same storage as an older one is
  never drawn from the older one's entries.
- **Contexts:** text is drawn under `CompositorLock()`, and that lock is
  what makes it safe: the rasteriser has one unprotected scratch (points,
  edges, coverage). The cache takes no lock and never waits. A draw claims
  it with one atomic exchange; a draw that cannot rasterises into the
  scratch exactly as before the cache existed and neither reads nor
  changes the cache. That covers a draw which interrupts another and never
  returns to it: a panic in the middle of a compose.
  It does **not** cover two contexts drawing text at the same moment
  without the lock. They overwrite each other's scratch and can read past
  it, and the owner copies what the scratch holds into the cache, where a
  damaged glyph stays until fonts are registered again. The boot splash
  and the first login paint do run without the lock, before the UI tasks
  exist. The BSOD and the TTY console draw with the 8x8 ROM font and never
  reach the TTF code.
- **Output** is byte-identical with and without the cache
  (`tests/host/test_glyph_cache.cpp`, every role size, both weights, the
  fallback faces).
- **Counters:** `gfx stats` prints glyphs drawn, glyphs rasterised, edge
  tests, and the cache's hits / misses / evictions / clears / bypasses
  and fill. Divide a delta by the `frames composed` delta for the cost of
  one compose.

Measured in QEMU at 1024x768 on the idle Duet desktop with the Terminal
open, over 30 s (two `gfx stats` readings):

| per compose | before | after |
|---|---|---|
| glyphs drawn | 279 | 279 |
| glyphs rasterised | 261 | 0.12 (3 in 26 composes) |
| edge tests | 1,176,086 | 939 |

After the change the cache held 104 glyphs in 10,692 bytes, with a hit
rate of 99.96 % over the window. These readings, and the table, were taken
when glyphs still sat on whole pixels. With the quarter-pixel phases the same
desktop can need up to four entries per glyph: at most 416 entries in about
42 KiB by that count, against room for 2048 entries in 1 MiB. Not measured
again since.

### Anti-aliased strokes (`aa_stroke.h`)

Two integer rasterisers share one rule: a pixel's coverage is how far its
centre lies inside the stroke, ramped from 0 to full over one pixel. It
is the rule the rounded-rect and circle helpers in `framebuffer.h` use.
No floating point anywhere; each reports the pixels it touches through a
callback, so the hosted tests run the same code as the kernel.

- **`FramebufferDrawLine`** — horizontal and vertical lines are a crisp
  opaque run, as before. Every other slope goes through `AaStrokeLine`.
  The previous Wu loop has no fractional part to work with at exactly
  45 degrees and drew a hard staircase there, which is the angle of the
  window close X, the browser chevrons and arrows, and the top-strip
  diamond.
- **`FramebufferStrokePath`** — sloped pieces are anti-aliased with round
  caps at their true thickness (the old square stamps were hard-edged and
  up to 41 % too wide on a diagonal). Axis-aligned pieces keep the same
  crisp rectangle as before.
- **`FramebufferStrokeArc`** — walks only the span of each row that the
  ring crosses instead of the whole bounding box, and uses a division in
  place of a square root for the distance on large radii. A very short
  arc no longer leaves a mark on the far side of the circle, and an almost
  closed one no longer gets a notch there. The double-precision
  `FramebufferStrokeArcFloat`, which plotted hard pixels, is gone; the
  wallpaper's arcs use the integer primitive.
- The Settings theme check mark is four lines instead of twelve
  hand-placed pixels.

### Text fields (`field_frame.{h,cpp}`)

`FieldFramePaint` draws a single-line field's body and outline. When the
theme draws a focus ring (`WindowPaintFocusGlow`, rounded with
`Theme::window_radius`), the body and the resting border are rounded with
the same radius, so the body's corners stay inside the ring and the field
has one outline with and without focus. Themes without a ring keep a
square field with a 2 px outline for focus. Callers: the login password
field and `AppInput`.

`DialogControlFramePaint` uses the same theme check for Aurora dialog
buttons and the input box. Their fill and 1 px border follow the ring
radius even at rest. Without a ring they keep their 6 px corners.
The input box always requests a glow, and buttons request it on focus
or hover. Flat dialogs keep square controls.

### Soft-shadow seams (`shadow.cpp`)

The straight edge strips and the corner pieces take their falloff from one
expression (`EdgeFalloffAlpha`: the atlas edge profile, stretched to the
bloom radius, bilinear-filtered). Before, the strips took the nearest
atlas texel while the corners filtered, and the falloff stepped by 10 to
14 of 255 levels at the seam for any bloom radius that does not divide
the 32-texel atlas evenly.

### Tests

| Host test | Covers |
|---|---|
| `glyph_cache` | cache through the text entry points with the real fonts; a draw nested inside another stays off the cache |
| `glyph_cache_unit` | the cache alone: bounds, eviction order, exact bytes across arena wraps |
| `aa_line_pixels` | `FramebufferDrawLine` / `FramebufferStrokePath` pixels |
| `aa_arc_pixels` | `FramebufferStrokeArc` against a floating-point model, far-side marks, wallpaper arcs |
| `field_frame_corners` | `AppInput` body and outline against the focus ring |
| `shadow_edge_join` | `RenderSoftShadow` / `RenderSoftShadowRounded` seams, overlap, clipping |
| `wallpaper_tick_damage` | what `WallpaperTick` reports and marks, per wallpaper |

The line, arc, shadow and wallpaper-tick tests compile the production
function bodies against an in-memory surface.

## App Widgets (Pass D)

Pass D collapses the imperative paint + click ladder every kernel
app used to hand-roll into a small set of value-typed widget
structs composed into a per-app `WidgetGroup<…>`. The library
lives under `kernel/drivers/video/app_widgets/` and ships eight
widgets (`AppPanel`, `AppLabel`, `AppDivider`, `AppButton`,
`AppListRow`, `AppToolbar`, `AppInput`, `AppScrollbar`) layered
on a CRTP `Widget<Self>` base — zero virtual dispatch, zero RTTI,
zero heap, every widget a plain value struct.

28 of 33 in-tree apps migrated; the 5 carve-outs (debug overlays,
gfx-demo content modes, notes persistence backend, trash facade)
stay on raw paint by design. Apps marked "chrome only" (Terminal,
Hexview, Gfxdemo, Dbg_render) migrated their toolbar / status bar
to widgets and kept the content region raw. Files and Calendar
carve out raw paint regions inside otherwise-migrated apps for
their grid surfaces.

The umbrella sentinel
`[pass-d-selftest] PASS (widgets=ok, apps=28/28)` fires at boot
when both `AppWidgetsSelfTest()` and every per-app self-test pass.
`boot-log-analyze.sh` keys its Pass D section off this line and
`tools/test/pass-d-soak.sh` is the 60 s regression rig.

See [AppWidgets](AppWidgets.md) for the full library reference
(CRTP design, widget table, event model, carve-out rationale,
acceptance criteria).

## Network Flyout

Bottom-right Wi-Fi-style popup with hover preview, exposing the
network state from `kernel/net/`. The flyout reads the live `netifs`
list and per-NIC TX/RX byte counters; a single tick polls each path
state and refreshes the per-row tooltip without blocking the main
compose pass.

## Popup Menus

The compositor owns a single global popup menu primitive
(`kernel/drivers/video/menu.{h,cpp}`) used by:

- **Native menus**: desktop right-click, taskbar and taskbar-tab
  right-click, per-window right-click, title-bar (NC) right-click system
  menu, and the Files-app per-row context menu. The Start menu is not
  one of them any more: it is a separate overlay
  ([Start Menu](../kernel/Start-Menu.md)).
- **PE TrackPopupMenu**: USER32's `TrackPopupMenu` /
  `TrackPopupMenuEx` marshal the userland HMENU into a fixed
  request struct and issue `SYS_WIN_TRACK_POPUP` (173). The
  syscall opens the same kernel menu primitive with a sentinel
  context value, blocks the calling task on a Mutex+Condvar,
  and returns the chosen `action_id` (or 0 = cancel) to userland.

Capabilities of the primitive:

- Up to `kMenuMaxStack = 4` nested panels (root + 3 submenus).
- Hover highlight tracked via `MenuTrackHoverAt(cx, cy)` from
  the mouse-reader on every packet; a recompose is forced when
  the cursor moves while a menu is open.
- Keyboard navigation via `MenuFeedKey(vk)` from the
  kbd-reader: Up / Down move the highlight, Enter activates
  the hovered item, Esc closes the whole menu, Right opens a
  submenu, Left pops one panel (or closes at root).
- Per-item flags: `kMenuItemFlagDisabled`, `kMenuItemFlagChecked`,
  `kMenuItemFlagSubmenu`, `kMenuItemFlagSeparator`.

Look and geometry (`menu_layout.h`, shared with
`tests/host/test_shell_chrome_layout.cpp`):

- A panel is 240 px wide with 5 px of padding above the first and below
  the last row. Text rows are 28 px; a separator is a 9 px row with a
  hairline, so a row's top is a running sum (`MenuRowTop`), and paint and
  hit-test both go through it.
- Corners follow the theme: `MenuCornerRadius(Theme::surface_radius)`,
  capped at 10 px, square on the flat palettes. The shadow is
  `RenderSoftShadowRounded` with the same radius.
- Labels are centred on the font's cap height (`ChromeTextCenterY`,
  `chrome_text_layout.h`), which reads the cap height from the chrome
  font's own `H`. The old fixed 7 px offset under a 13 px TTF baseline put
  the text on the row separators.
- Kernel-authored labels are sentence case. Text after a TAB in a label
  (`"Copy\tCtrl+C"`, the Win32 accelerator convention) is the row's
  shortcut, drawn right-aligned in muted ink; only chords that do exactly
  what the row does are listed. A label wider than its row ends in `..`.
- Row states: hover (accent wash plus outline on rounded palettes, the
  solid accent bar on flat ones, ink chosen for contrast), disabled (dim
  ink, no hover), submenu (a chevron; the row stays lit while its child
  panel is open), checked (a check mark in a gutter the panel reserves
  only when a row is checked).
- A submenu opens beside its parent row, tucked 4 px under the parent's
  edge, and flips to the parent's left when the right side has no room.

Right-click dispatch in the mouse-reader (`kernel/core/boot_tasks.cpp`):

| Cursor target | Menu opened |
|---|---|
| Title bar of any window | System menu (Restore / Move / Size / Min / Max / Close) |
| Body of a kernel-app window | Enriched window menu (Raise + Min/Max/Restore/Close) |
| Body of a PE window | No kernel menu — `WM_CONTEXTMENU` (0x007B) is posted to the PE |
| Body of the Files app | Per-row context menu tuned to the active mode (FAT32: Open / Rename / Delete / Properties / Refresh / New File / New Folder; DuetFS: Open / Properties / Refresh; Trash: Open / Restore / Delete Forever / Properties / Refresh; Ramfs: Open / Delete (disabled) / Properties / Refresh) |
| Desktop background | Desktop menu (Terminal / Files / Notes / Settings / Cycle Theme / Show Desktop / Screenshot / On-Screen Keyboard) |

PE apps process `WM_CONTEXTMENU` in their `WndProc` — `wparam` is
the receiving HWND, `lparam` packs screen X/Y. They typically
reply by calling `TrackPopupMenu(TPM_RETURNCMD, x, y, 0, hwnd, NULL)`
and acting on the returned id.

Action-id allocation:

| Range | Owner |
|---|---|
| 1–9 | General desktop actions (About, Cycle windows, List windows, Ping console, TTY, Help, New text file, Refresh, Show desktop) |
| 10–11 | Window menu (Raise / Close legacy) |
| 20–25 | System menu (NC) — Restore / Move / Size / Min / Max / Close |
| 30–39 | Files app FAT32 + non-FAT generic menus (30–33 OPEN / RENAME / DELETE / PROPERTIES, 34 REFRESH, 35–36 NEW FILE / FOLDER, 37–39 generic OPEN / PROPERTIES / REFRESH reused by DuetFS + ramfs) |
| 40–43 | Power / session (40 REBOOT / 41 SHUTDOWN require a session opened at the machine via `AuthLocalConsoleMayPower`; 42 LOCK / 43 LOGOUT) |
| 44–47 | Files app Trash + ramfs row menus (44 OPEN trash / 45 RESTORE / 46 DELETE FOREVER / 47 ramfs DELETE — disabled placeholder) |
| 48–49 | Files app disk view: 48 COPY (row) / PASTE (empty space, ctx = `kFilesNoRow`), 49 CUT. These exhaust the Files band. |
| 50–59 | System shortcuts (50 SCREENSHOT, 51 ON-SCREEN KEYBOARD toggle) |
| 60–63 | Net Status, Device Manager, Firewall, Debugger |
| 70–72 | Terminal Copy, Paste, Clear |
| 73–77 | Taskbar tab Restore, Minimize, Maximize, Close, and Cycle Theme |
| 100–199 | ThemeRole launchers (Calculator, Notes, …) |
| 200+ | `/APPS/*.MNF` shortcuts |
| ≥ 0x10000 | PE-app dynamic ids (opaque to kernel) |

## Threading & Locking Model

The compositor is **in-kernel** and single-surface: one global
window registry (`g_windows`, `kMaxWindows = 40`) and one global
present path. Recompose, hit-testing, and chrome paint run from the
kernel input readers (`kernel/core/boot_tasks.cpp` mouse / keyboard loops)
and the `WinTimerTicker` task, all in process context — not from an
IRQ handler. Userland never touches the registry directly; it reaches
the surface only through the `SYS_WIN_*` / `SYS_GDI_*` syscalls, which
run the handler on the caller's thread. Blocking primitives that must
not deadlock the readers (modal `MessageBox` / `InputBox`,
`SYS_WIN_TRACK_POPUP`) are fire-and-forget with a callback or a
Mutex+Condvar wait, never a synchronous spin on the reader thread.

Ring-3 GUI delivery is task-owned. Each registered PE window stores its
immutable creating `{pid, tid}`, while the queue registry stores only those
numeric ids—never a borrowed scheduler `Task*`. A queue holds 64 messages and
rejects a post when full rather than evicting an older message. `GetMessage`
and `PeekMessage` use a three-phase receive transaction:

1. snapshot the first matching entry plus its queue mutation epoch, exact head
   ticket, and message ticket;
2. release every queue/compositor lock and copy the wire `MSG` to user memory;
3. commit only if that exact claim is still current.

A failed user copy therefore leaves the queue untouched. If a sibling consumer
wins first, the stale commit fails and the syscall snapshots again, so it cannot
drop the new head or reorder filtered messages. Task teardown drains the exact
`{pid,tid}` queue and closes that task's windows; process teardown retains a
pid-wide fallback.

Each registry slot has a 64-bit mutation epoch that never resets across reuse.
It advances on allocation, every successful post or remove, every HWND purge
(including a zero-match purge), and task/process reap even when the active
queue is empty. Epoch saturation retires the slot rather than wrapping. An
empty probe receives an opaque epoch token and distinguishes `Empty` from
terminal `Gone`; non-blocking clients can revalidate that token before acting.

Successful posts request their own waiter notification. When a post or reap
occurs while the compositor mutex is held, the request is deferred and
coalesced; `CompositorUnlock` drops the mutex before broadcasting on the
scheduler wait queue. The wake helper also restores the caller's prior IF state
instead of unconditionally enabling interrupts.

`GetMessage` additionally snapshots a global monotonic message-event sequence
before probing its task queue. After an empty probe, the scheduler checks that
same sequence and enqueues the task under one `g_sched_lock` hold. A producer
therefore either changes the sequence before enqueue (the caller immediately
re-probes) or finds the task fully blocked when it broadcasts. The sequence
saturates rather than wrapping, and the saturated state refuses to block. This
removes the former 1-tick polling fallback without reopening the SMP lost-wake
window. The wait is cancellation-aware: a kill-side dequeue returns
`Cancelled`, letting the syscall unwind before the outer task boundary
finalizes it.

Posting never allocates a queue. The creating task establishes it through its
first GUI operation; `PostThreadMessage` therefore fails if the target has not
created a USER queue, and a late sender cannot resurrect a queue after task
reap has made that `{pid,tid}` terminal.

`SYS_WIN_POST_MSG` is deliberately narrower than desktop Win32 today. HWND
posts are accepted only when the target belongs to the caller's process;
thread-targeted posts likewise require the target TID to belong to that same
process. Stale, kernel-owned, and cross-process targets fail closed. Opening
cross-process delivery requires a credential-aware GUI broker with an explicit
message allowlist and pointer-marshalling rules; queue ownership alone is not
an authorization boundary.

Public HWNDs are positive 24-bit opaque identities: bits 0..5 contain
`slot+1`, bits 6..23 contain a non-zero 18-bit generation, and bits 24..31 are
zero for PE32 and GDI-tag compatibility. Lookup, destroy, message dispatch, and
popup completion all generation-check. A slot whose generation saturates is
retired instead of wrapping. The per-window GDI DC side table rejects stale or
foreign HWNDs, keys on the full public identity, and resets when a slot is
reused.
Kernel-native apps still retain raw `WindowHandle` slots, so their closed slots
keep the prior no-reuse lifetime until those callers migrate to opaque handles;
only ring-3 generations are currently recycled.
Window close also removes every raw slot reference held by the compositor's
capture, focus, caret, parent, timer, z-order, active-window, and button-widget
tables before a ring-3 slot becomes reusable. Button bindings are compacted out
instead of being allowed to attach to a later generation in the same slot.
Mouse move, edge-resize, and scrollbar gestures retain the press-time public
HWND and re-resolve it under the compositor lock on every packet; close/reuse
cancels the gesture instead of redirecting it to the next slot generation.
Window-targeted popup menus likewise keep a separate public HWND and resolve it
at action time (and during each modal MOVE/SIZE callback). `MenuContext()` stays
an opaque payload, so Files row contexts 30..39/44..47 and the TrackPopup
sentinel retain their existing encodings.

## Capability / Privilege Surface

The `SYS_WIN_*` and `SYS_GDI_*` families are the only way a guest
PE / ELF reaches the compositor, and they are gated at the syscall
boundary like every other guest effect — a PE cannot mutate, paint, or post
messages outside its own process's windows. System enumeration may return
another process's opaque public HWND, but it conveys no authority: asynchronous
`PostMessage` rejects it. Per-window ownership is tracked by creating pid+tid
(`RegisteredWindow`), so cursor / popup / paint requests only affect windows
the caller owns. In-kernel native apps are trusted code and call the compositor directly. See
[Capabilities](../security/Capabilities.md) and
[Subsystem Isolation](../kernel/Subsystem-Isolation.md).

## Known Limits / GAPs

- **No GDI paint inside the client area for unfiled Win32 PEs** —
  `BitBlt` / `TextOut` / `Rectangle` work in the right context but
  the client area defaults to a no-op fill.
- **Cross-thread synchronous `SendMessage`**: rejected until a kernel GUI
  broker can marshal execution onto the owning task. Same-task sends call the
  stored WNDPROC directly; `PostThreadMessage` and `PostQuitMessage` are routed
  asynchronously to the exact target task queue.
- **Cross-process asynchronous GUI messages**: rejected until the same broker
  has credentials, a message allowlist, and safe marshalling for pointer-bearing
  message families. Same-process `PostMessage` remains supported.
- **Message wait fanout**: all GUI queues currently share one broadcast wait
  queue. The sequence-checked scheduler handoff is race-free, but a post wakes
  every message pump and each task re-probes its own queue. Move to sharded or
  per-task wait queues if GUI thread counts make that fanout measurable.
- **Submenu marshaling across `SYS_WIN_TRACK_POPUP`**: live. The
  userland `TrackPopupMenu` thunk walks the HMENU tree depth-first
  and packs it into a single flat array (`TpItemWire[32]`); each
  submenu-flagged row carries `child_index` / `child_count`
  back-pointers into the same array, and `child_index == -1` marks
  a leaf row. The kernel rejects negative-index-with-children,
  out-of-bounds ranges, non-forward references (which also kills
  cycles), per-panel overflow, orphan slots, and any tree deeper
  than `kMenuMaxStack = 4` panels. Patching submenu pointers
  happens in a second pass after every slot is populated so the
  menu primitive's `MenuItem::submenu` pointers land on stable
  storage.
- **Concurrent `TrackPopupMenu` from two PE processes**: serialise
  on the single-instance kernel menu — the second caller cancels
  with action_id = 0 and returns immediately.
- **A closed popup always answers its caller.** The call waits without a
  timeout, so the popup's menu is opened with a cancel callback
  (`MenuSetCancelNotify`, `TrackPopupMenuCancelled`): whatever closes it
  without a pick (a click outside, Esc, another overlay or menu, the
  start key, a resolution change) completes the call with 0. The two
  reader branches that deliver a pick close with `MenuCloseAfterPick`.
  Until 2026-12-22 each closer had to complete the popup itself; the
  mode-change relayout and the start key on the Aero themes did not, the
  program hung and every later popup was refused.
- **PE `SetCursor`**: live. Win32 PEs request a cursor shape via
  `user32!SetCursor(LoadCursor(NULL, IDC_*))`, which marshals
  through `SYS_GDI_SET_CURSOR` (174). The handler stamps the
  requested `GdiCursorShape` on every alive window owned by the
  caller's pid (`requested_cursor` slot on `RegisteredWindow`).
  The mouse-loop hit-test consults that slot after its
  kernel-priority rules (resize bands, Hand-on-button widgets,
  native IBeam over Notes / Browser) and uses it in place of the
  unconditional Arrow fallback when the cursor is over a
  client-area pixel of one of those windows. Title-bar hits keep
  the Arrow fallback so window chrome stays predictable. Custom
  sprite registration (`SYS_GDI_CREATE_CURSOR`, 175) accepts a
  12×20 PE-supplied mask + hotspot and returns a sentinel HCURSOR
  ≥ 256 the PE then hands to `SetCursor`; custom shapes bypass
  the per-window slot and stamp the global cursor directly. Known
  limits: shape is per-process, not per-thread (Win32 spec is
  per-thread), and a shape request from a process that owns no
  windows only takes effect via the global path while no PE
  window is under the cursor.
- **ImageView zoom + pan**: independent of window size. Ctrl+wheel
  and `+` / `-` / `=` / `_` step `zoom_percent` by 25 percentage
  points each (clamped to [25, 400]); `0` resets to fit-to-window.
  Arrow keys pan by 32 px when zoomed past 100% (Left/Right at
  100% fall back to prev/next image, Up/Down become no-ops). The
  decoded thumbnail buffer is sized to the content rect once;
  zoom is applied at blit time by nearest-neighbour-scaling that
  buffer, so changing zoom doesn't trigger a re-decode. Resizing
  the window changes how much of the image is visible at 100% but
  does NOT change `zoom_percent`.
- **Drag-and-drop between windows**: shipped via
  `kernel/drivers/video/dnd.{h,cpp}`. Single in-flight payload
  (`DndPayload { kind, text[31] }`) with `DndKind::FileEntry` /
  `Bookmark` / `Text`. Sources call `DndBegin` from a press-edge;
  targets register via `DndRegisterDropTarget(hwnd, cb,
  accepted_mask)`. The mouse loop feeds motion into
  `DndUpdateCursor`; release calls `DndResolveAt(cx, cy)` which
  walks alive targets top-down. `DndCompose` paints the ghost
  image after chrome but before tooltips. v1 consumers: Files
  (source), Notes / ImageView (targets). Future gap: full
  OLE/IDataObject COM marshalling for Win32 PE source apps
  (`userland/libs/ole32/ole32.c` ships the loader-resolvable
  surface but `DoDragDrop` is a stub).
- **Audio feedback / system sounds**: PC-speaker tone cues (`SoundCue*`)
  are wired into UI error/click events and Wave 22's screen-reader
  narration drainer (`kernel/i18n/live_ui_hooks.{h,cpp}`,
  `[ime-a11y-hooks-selftest] PASS`, gated off during pre-HPET boot
  self-tests). The narrator speaks through the audio backend
  ([Narrator Speech](Narrator-Speech.md)); HDA PCM system chimes remain
  pending.
  A cue never waits for its tone, because toasts raise cues under the
  compositor lock: the call gates the PC speaker on and returns, and a
  1-tick cyclic timer (`SoundCueInit`) steps the notes and gates it off.
  A cue raised while one is sounding is dropped, and cues raised before
  the timer is registered are silent.
- **Accessibility output and entry points (2026-12-19)**:
  - *On-screen keyboard*: opened with Ctrl+Alt+O, menu action 51
    (`kMenuActionToggleOsk`: the Duet start menu's app list, the desktop
    right-click menu, Aero Start all-apps) or Settings > Display (toggle /
    O key), all through
    `OskToggleWithNotice`. Its keys are injected into the kernel keyboard
    queue (`KeyboardInjectEvent`), so they reach hotkeys, the IME and the
    active app like physical keys. Not available while the GUI login gate
    is up.
  - *Narrator caption strip*: with the screen reader on (Settings >
    Display, R), each narration drain publishes a caption that
    `DesktopCompose` paints for 5 s (`UiRenderNarrationCaption`) above the
    OSK when it is up, else above the taskbar. Off by default; cleared on
    lock / logout. The same drain is read aloud
    ([Narrator Speech](Narrator-Speech.md)). Narration text never reaches klog or COM1: the drain
    logs the utterance's byte count only (Debug level). `DesktopCompose`
    reports the active window once per frame (`UiNoteActiveWindow`), and a
    change is announced unless the application has already put the focus on
    something inside that window. Apps report through
    `UiNotifyWidgetFocused` / `UiNotifyWidgetValueChanged`: Settings (the
    toggle), Calculator (the display after every key), Files (the selected
    row, "<name>, i of n", `apps/files_a11y.h`) and Notes (focus entering
    the find box).
  - *Secret text is not spoken*: IME narration (preedit, candidate,
    commit) quotes the composed text only while the key loop has declared
    the focused window a plain text editor (`UiSetImeTextNarrationAllowed`,
    Notes only); everywhere else, and by default, it says "N characters
    hidden". A widget marked `kA11yStateProtected` is announced as
    "password field" with a character count, and its value is stored
    masked. The GUI login gate is not in the a11y tree.
  - *Persistence* (`SESSION.CFG`, `core/session_restore.cpp`):
    `i18n.locale=<tag>`, `a11y.screen_reader=0|1` (narrator output),
    `a11y.speech_rate=50..300`, `a11y.speech_volume=0..100`,
    `a11y.osk=0|1` (restore shows only), `a11y.magnifier=0|1`.
  - *Text*: strings are UTF-8. The 8x8 path walks code points with
    `Font8x8NextCell` (one cell each), the TTF path looks glyphs up by
    code point, and byte-bounded label copies stop on a code-point
    boundary (`util/utf8.h`).
  - *Fallback fonts*: two Noto subsets are embedded next to the chrome
    font and registered at boot (`TtfChromeFallbackAdd`,
    `[chrome-fallback-selftest] PASS`): `duet-fallback-latin.ttf` (Noto
    Sans: Latin-1 Supplement, Latin Extended, Greek, Cyrillic,
    punctuation) and `duet-fallback-cjk.ttf` (Noto Sans JP: kana, CJK
    punctuation, full-width forms and 115 kanji - the ones the kernel
    sources use plus the 80 first-grade kanji). `TtfResolveFace` picks,
    per code point, the first face that can draw it; this is also what
    draws accented Latin in TTF themes, because Liberation Sans stores
    those letters as composite glyphs the parser refuses. The 8x8 string
    draws ask the same fonts for one glyph per cell
    (`TtfDrawGlyphInCell`) when the ROM font has none, and keep the box
    only when no font has the code point. The IME overlay and the
    narrator caption draw kana and kanji two cells wide (12 / 16 px).
    Fonts, licences and the subsetting tool:
    `userland/assets/fonts/README.md`.
  - *Shortcut reference*: F1 Help and the console quick reference both
    render `kernel/apps/shortcut_table.h`.
- **IME / Accessibility / App i18n (Wave 22)**: live PS/2 + xHCI
  keyboard events feed `ImeInputBridge`, widget/window focus updates
  `A11yCompositorBridge` (`live_ui_hooks.{h,cpp}`, `hid_keyboard.cpp`,
  `widget.cpp`, `boot_tasks.cpp`). The bridge tracks one a11y root per
  desktop window-registry slot (`kMaxCompositorWindows ==
  drivers::video::kMaxWindows == 40`, static_asserted in
  `live_ui_hooks.cpp`; the 64-node tree keeps 24 nodes for child widgets);
  a registration that still cannot bind bumps
  `UiLiveHookStats::windows_untracked` and logs a WARN. `WindowSetTitle`
  (Win32 `SetWindowText`) renames the window's a11y root via
  `UiNotifyWindowTitleChanged`, overriding any localized-title binding.
  The three i18n / IME / a11y boot self-tests reset the global tree, so
  they run before the first boot `WindowRegister`;
  `ImeA11yLiveHooksSelfTest` refuses to run over live bindings
  (`FAIL (live-state-present)`) and restores the boot defaults (screen
  reader on, en-US). `[a11y-coverage-selftest] PASS (windows=N)`, run after
  the boot desktop exists, proves every live window resolves to an a11y
  root (binding only; names are not compared because apps may bind a
  localized root name). Core desktop apps (`notes.cpp`,
  `settings_display.cpp`, `devicemgr.cpp`, `terminal.cpp`) consume
  `i18n::LookupString`, and `Files` (`files.cpp`) enforces protected-root
  and canary/suspicious-extension delete blocking on writable ramfs.
- **Settings GUI**: shipped as a unified windowed app
  (`kernel/apps/settings.{h,cpp}`) with sub-panels for General
  (theme + active-window opacity + clock + version banner), Display,
  Sound, Keyboard, Mouse, and DateTime
  (`kernel/apps/settings_<panel>.cpp`). Number keys 0..5 switch
  panels; the General panel includes the theme picker that
  `Ctrl+Alt+Y` also drives.
- **Trash / ramfs mode in Files**: every Files mode now ships its
  own per-row right-click menu tuned to what the backing store
  supports. FAT32 keeps the rich 30..36 surface (Open / Rename /
  Delete / Properties / Refresh / New File / New Folder). DuetFS
  (read-only browse mount) shows Open / Properties / Refresh
  (action ids 37/38/39). Trash shows Open / Restore / Delete
  Forever / Properties / Refresh (Open is action 44 and previews
  `TRASH/<name>` read-only: text in Notes, other bytes in HexView;
  Delete Forever shares the same Y-confirm prompt the
  X keybind triggers). Ramfs shows Open / Delete / Properties /
  Refresh, with Delete flagged disabled because the trusted
  ramfs is constinit `.rodata` and there is no unlink primitive
  to route through.
- **Win32 common controls and outline fonts**: still on the windowing track's deferred
  list. (Native modal dialogs ship via `dialog.{h,cpp}` —
  `MessageBox` / `InputBox`; native scrollbars ship via
  `scrollbar.{h,cpp}` with full hit-test + drag-the-thumb
  wiring in the kernel mouse loop.)
- **Stroke joints are blended twice**: where two anti-aliased pieces of
  a stroked path meet, the fringe pixels both pieces touch come out
  slightly heavier than the rest of the edge (`// GAP:` in
  `framebuffer.cpp`, `StrokeThickLine`). Fully covered pixels are not
  affected.
- **Wallpaper arcs are static and painted live**: they are stroked on
  every compose rather than baked into the cached Aurora backdrop, and
  they do not rotate (see Pass B above and the Roadmap).
- **Glyph cache eviction is first in, first out**, not least recently
  used: under a working set larger than the cache a hot glyph is
  rasterised again once per turn of the arena.
- **Pass C typography — bitmap Caption collapses to Body scale**:
  both render at 8 px on bitmap themes because the bitmap font is
  single-size. Acceptable v0.
- **Pass C typography — Bold-TTF degrades to Regular when
  `LiberationSans-Bold.ttf` fails to load**: surfaced at boot via
  `chrome font bold load FAILED — Bold weight will degrade to
  Regular` (non-fatal advisory).
- **Pass C typography — no italic, no Thin/Medium/Heavy weights**.
  Extend via the `ChromeTextWeight` enum when a real caller needs
  it.
- **Titlebar button geometry & Aurora asymmetric close button**:
  `kernel/drivers/video/titlebar_buttons.h` is the single source of
  truth for titlebar control button bounds (`ComputeTitlebarButtonRects`),
  inner glyph centring (`ComputeTitlebarGlyphBox`), and window client
  rectangles (`ComputeWindowClientRect`). Both `WindowDraw` /
  `WindowDrawAllOrdered` (paint + subtitle right-edge clipping) and
  `WindowPointInCloseBox` / `WindowPointInMaxBox` /
  `WindowPointInMinBox` / `WindowGetClientRect` route through this
  freestanding header so painted chrome and click targets can never
  desync. Aurora palettes (`Duet`, `DuetLight`, `DuetBlue`,
  `DuetViolet`, `DuetGreen`) set `Theme::title_close_button_width = 52`
  against `title_button_width = 46`; flat palettes leave
  `title_close_button_width = 0` for symmetric buttons.
- **Aurora taskbar START cell**: `kernel/drivers/video/taskbar_start.h`
  centralises START button geometry (`ComputeTaskbarStartRect`) and
  palette/state resolution (`ComputeTaskbarStartStyle`) across
  `TaskbarRedraw` and `TaskbarStartBounds`. On Aurora island themes,
  START paints as a sheer rounded 44×36 dark cell carrying the dual-ABI
  teal + amber Duet arcs mark with distinct idle, hovered, and
  menu-open (`DuetStartMenuIsOpen()`) states rather than a solid
  `taskbar_accent` block. Non-island palettes retain their solid accent
  fill, top ridge highlight, and text label.
- **Native app client-rect hit-testing**: all native desktop apps
  (`files`, `settings`, `notes`, `calendar`, `about`, `charmap`,
  `devicemgr`, `firewall`, `help`, `hexview`, `imageview`, `netstatus`,
  `notify_center`, `sysmon`, `taskman`, `calculator`, `clock`) and
  window-owned `ButtonWidget` positioning (`EffectiveButtonPos`) anchor
  to `WindowGetClientRect` rather than `WindowGetBounds` + a hardcoded
  22-px titlebar height, keeping click targets aligned across 22-px
  flat and 30-px Duet/Aurora titlebars.
- **Duet Aero Studio (Wave 17)**: appends `ThemeId::DuetAero` (`duetaero`,
  `10`) and `ThemeId::DuetAeroLight` (`duetaerolight`, `11`) cleanly at the end
  of `ThemeId` (`kCount = 12`, keeping `ThemeId::Duet = 3` as boot default).
  Adds runtime `ShellStyleConfig` toggles, O(1) pre-blurred Aurora wallpaper
  backdrop caching (`AuroraWallpaperBlitPreblurredGlass`), 2px top triple-ABI
  accent strips (`DUET`/`PE64`/`ELF`), Hover Snap 6-Grid on Maximize hover,
  Cross-ABI Titlebar Tab-Stacking (`window_tabs.{h,cpp}`), `Win+T` dynamic BSP
  auto-tiling across 4 virtual workspaces (`Win+1..4`, `bsp_tiling.h`), the
  Concept D 36px circular Aero Start Orb + grounded 44px taskbar (`Left`/
  `Centered` toggle + live hover thumbnails) + two-column Aero-Fluent Start Menu
  (`aero_start_menu.{h,cpp}`), the toggleable 26px Cobalt Top Utility & Global
  Menu Strip (`top_strip.{h,cpp}`), the `Alt+Space` Universal Command Palette
  with zero-UB inline 64-bit integer arithmetic, the unified Control Center with
  per-PID HDA audio mixer + S3 trigger, `Win+\`` Quake Shell (`quake_shell.{h,cpp}`),
  and `Space` Quick Look preview in Files.

## Related Pages

- [Win32 PE Subsystem](Win32-PE-Subsystem.md)
- [Win32 DLLs](Win32-DLLs.md) — `user32`, `gdi32`
- [Graphics Drivers](../drivers/Graphics-Drivers.md)
- [DirectX v0 Path](DirectX.md)
- [Duet Theme Spec](../specifications/Duet-Theme-Spec.md)
