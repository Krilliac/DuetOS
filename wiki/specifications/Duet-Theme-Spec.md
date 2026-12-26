# Duet theme — design spec (v0)

This spec translates the React/Babel prototype under
`docs/duet-theme/prototype/` into terms the existing DuetOS
framebuffer compositor and `kernel/drivers/video/theme.h` `Theme`
struct can express. It is the source of truth that
`kernel/drivers/video/theme.cpp`'s `kDuet` palette, future
chrome work, and the eventual user-mode shell port will all be
measured against.

## Status (2026-04-29)

| Area              | State |
|-------------------|-------|
| Slate Duet palette + per-role title hues | **Yes** |
| Duet variants (Light, Blue, Violet, Green, Classic, Aero, Aero Light) | **Yes** — 12 themes ship, eight of them Duet-family: Duet, DuetLight, DuetBlue, DuetViolet, DuetGreen, DuetClassic, DuetAero, DuetAeroLight |
| Window chrome (gradient title, ridge, drop shadow, X-glyph close, min/max/restore controls, subtitle, dim-on-blur, rounded corners on Duet family) | **Yes** |
| Per-theme `title_bar_height` (22 / 30 px) | **Yes** — Duet family at 30 px (spec target); DuetClassic at 22 px |
| Per-theme `taskbar_height` (28 / 44 px) | **Yes** — Duet family at 44 px (spec target); DuetClassic at 28 px |
| Per-theme `title_button_width` (46 px Duet, derived elsewhere) | **Yes** |
| Per-theme `title_text_scale` (2x titles on Duet, 1x compact) | **Yes** — chrome titles + subtitles route through `FramebufferDrawStringScaled` |
| Accessibility theme | **Yes** — `ThemeId::HighContrast` (10th theme) ships pure black bg / pure white ink / yellow accents (WCAG AAA) |
| Taskbar polish (gradient strip, rounded START + tabs, focus dot 8/14 px for pinned/running, theme-tinted Show Desktop sliver with click toggle) | **Yes** |
| Wallpapers (duet-arcs + topo on Duet family; Classic bubbles, Slate10 grid, Amber scanlines on others) | **Yes** |
| DuetMark on START | **Yes** — partial-arc form (189° sweeps, primary at -30° and amber at 150°) backed by `FramebufferStrokeArc` |
| Login screen + start menu + calendar + netpanel chrome polish | **Yes** |
| Theme-aware cursor | **Yes** |
| Per-window alpha (post-paint overlay) + 30-px titlebar + 44-px taskbar | **Yes** — Duet family ships 30/44 (DuetClassic 22/28); per-window opacity via `WindowSetOpacity` + Ctrl+Alt+,/. fades window via post-paint black-alpha overlay (no per-window backbuffer; full alpha-blend toward the underlying surface still requires a real compositor). |
| TTF/OTF rasterizer (Inter / JetBrains Mono at 7 sizes) | **Yes** — TrueType rasterizer (`ttf.cpp`, `ttf_raster.cpp`) with Liberation Sans Regular and Bold on seven Duet themes; Inter and JetBrains Mono are not shipped. |
| `FramebufferStrokePath` + partial-arc DuetMark | **Yes** — `FramebufferStrokePath` ships (cubic-Bezier flattener, thick-line stroker, wallpaper ribbon consumer); partial-arc DuetMark ships via `FramebufferStrokeArc`. The topo and syscalls-grid SVG wallpapers are loaded and rendered. |
| Window keyboard tiling (`Ctrl+Alt+Arrow` snap/maximize, `Ctrl+Alt+Shift+Arrow` resize, `Ctrl+Alt+1..9` direct theme select) | **Yes** |
| Userland shell ELF + spawn at boot | **Partial** — `/bin/usershell.elf` is compiled from `userland/shell/shell.c`, is started by the service manifest and runs a real prompt loop. The `~/.config/duet/shell.toml` reader is still open. |
| procfs/sysfs entries (`/proc/boottrace`, `/sys/syscalls`, `/proc/abi/native`, `/proc/abi/win32`, `/proc/cpuhist`, `/sys/inspect/<basename>`) | **Yes** — all six materialise at boot via `Ramfs*Snapshot()` calls. `/sys/inspect/<basename>` covers seven fixed `/bin` PEs (hello, hello_winapi, thread_stress, syscall_stress, windowed_hello, customdll_test, windows-kill) via the `PeQuickSummaryTo` writer. |

## Personality (short form)

> Refined, confident, calm. Two interlocking arcs as the
> logomark; **two** accent colours (teal = native DuetOS,
> amber = Win32 PE peer) that visually distinguish ABIs throughout
> the UI. Win7/10 grammar (bottom taskbar with Start | search |
> pinned | tray | clock) rendered in DuetOS's own visual language —
> no Microsoft chrome lifted verbatim.

## Palette translation — slate (default)

The prototype defines its surfaces as CSS custom properties
(`--bg-1`, `--chrome`, `--ink`, `--accent`, …) inside
`docs/duet-theme/prototype/desktop.html`. The kernel `Theme`
struct (see `kernel/drivers/video/theme.h`) is flat: one 32-bit
ARGB value per role. The mapping below picks a single
representative shade for each prototype token, prioritising the
surface the role paints most often.

| Role (`Theme` field)         | Source token (slate)            | Hex (ARGB) | Notes |
|------------------------------|---------------------------------|------------|-------|
| `desktop_bg`                 | `--bg-1` deep canvas            | `0x000B0E13` | Same as prototype `:root[data-theme="slate"]` |
| `banner_fg`                  | `--ink`                         | `0x00E8EDF2` | Slate ink — also taskbar fg |
| `taskbar_bg`                 | `--chrome-2`                    | `0x001C222B` | Prototype taskbar surface |
| `taskbar_fg`                 | `--ink-2`                       | `0x00AEB7C2` | Secondary ink for inactive labels |
| `taskbar_accent`             | `--accent` (teal)               | `0x002DD4BF` | Start + active-tab indicator |
| `taskbar_tab_inactive`       | `--chrome-3`                    | `0x000F1319` | Recess panel |
| `taskbar_border`             | `--line-2`                      | `0x001E2530` | Approx of `rgba(255,255,255,.12)` flattened over chrome |
| `window_border`              | `--line-2` flattened            | `0x002A323C` | Slightly brighter to read against chrome |
| `window_close`               | red-hover close                 | `0x00E3413C` | Prototype `TitleBtn` close hover |
| `console_fg`                 | `--ink` (mono)                  | `0x00E8EDF2` | JetBrains-Mono ink in code views |
| `console_bg`                 | `--chrome-3`                    | `0x000F1319` | "Slate panel — log view ground" |

### Per-role title + client

The prototype distinguishes apps by **icon hue** (teal for
native, amber for Win32) and chrome consistency, not by title
hue. To preserve the existing DuetOS "title-hue carries app
identity" invariant inside the new palette without breaking it,
each role gets a Duet-specific title hue derived from
`--accent` / `--accent-2` / a near-neutral chrome.

| Role        | Title hue (rationale)                         | Title hex   | Client hex (`--chrome-3`-ish) |
|-------------|-----------------------------------------------|-------------|-------------------------------|
| Calculator  | Teal-tinted chrome (utility, native primary)  | `0x00207A6F` | `0x00141A22` |
| Notes       | Amber-tinted chrome (paper analogue)          | `0x00805E20` | `0x00F3F0E6` cream |
| TaskManager | Deeper teal (telemetry, primary)              | `0x00164D45` | `0x00141A22` |
| LogView     | Slate panel (mono content, no hue)            | `0x00161B23` | `0x000F1319` |
| Files       | Amber-tinted chrome (document storage)        | `0x00604818` | `0x00141A22` |
| Clock       | Slate panel (passive widget)                  | `0x00141822` | `0x000B0E13` near-black ground |
| GfxDemo     | Magenta accent (overpaint marker)             | `0x00702070` | `0x00000000` black |

The two-accent "duet" story remains visible: native (teal-tint)
apps cluster on the cool side, Win32-flavoured apps (Notes ≈
"document", Files ≈ "documents") on the warm side. The
distinction matches the prototype's icon palette.

## Type stack — addressed for v0

The prototype calls for **Inter** (UI) and **JetBrains Mono**
(kernel/inspect/log) at sizes `10 / 10.5 / 11 / 11.5 / 12 / 14
/ 18`.

The kernel renderer has a TrueType rasterizer (`ttf.cpp`,
`ttf_raster.cpp`) that draws chrome text with Liberation Sans on seven
Duet themes. Inter and JetBrains Mono are not shipped. The 8×8 bitmap
font (`kernel/drivers/video/font8x8.h`) remains the console font and
the font of the bitmap themes.

### Sizes and colour roles in code (2026-12-21)

The paragraphs above are the v0 history. What ships now: Liberation Sans
through the TrueType rasteriser, kerned, at the sizes of the UI metrics
table (`kernel/drivers/video/ui_metrics.h`: heading / title / body /
caption 16 / 13 / 13 / 11; the table also holds 18 / 14 / 14 / 12 for
screens from 1600 px wide, not applied until the app layouts follow, see
`kUiTextFollowsStep`). The same header names the colour roles every surface uses:
ink, muted ink (alpha 166), disabled (96), `border_strong` (128),
`accent_text`, the accent fill and the text on it, and the hover / pressed /
selected washes (accent at 32 / 56 / 72). `Theme::accent_text` is set on the
four themes whose accent is below 4.5:1 on their surface:

| Theme | accent | accent_text | on the surface |
|---|---|---|---|
| Duet Light | `#0F8C80` | `#0A665E` | 5.88:1 |
| Duet Blue | `#0078D7` | `#4AA3F0` | 6.49:1 |
| Duet Violet | `#8B5CF6` | `#A78BFA` | 6.43:1 |
| Duet Aero Light | `#0284C7` | `#0369A1` | 5.56:1 |

The app-interior muted ink is `#8D99A7` on dark fills and `#525E6B` on
light ones (4.5:1 or better on every client fill of these themes and on
the wash, recess and selection surfaces an app lays over it).
See [UI Toolkit](../subsystems/UI-Toolkit.md), "UI metrics and colour roles".

## Window chrome — what the prototype wants vs. what we ship

| Prototype spec                                         | Ships in v0 Duet palette? | Notes |
|--------------------------------------------------------|---------------------------|-------|
| 30-px titlebar (26-px in compact)                      | Yes, 30 px on the Duet family; DuetClassic and non-Duet themes 22 px |
| 1-px border                                            | Yes — `window_border` is sampled by the existing border-draw path |
| 6-px corner radius (0 when maximized)                  | Yes — 8 px (Aero 10 px, others 0 in `Theme::window_radius`; DuetClassic punches 4 px) |
| Vertical gradient on focus titlebar                    | Yes — `WindowDraw` paints `LightenRgb(colour_title, 24) → colour_title` with a 1-px highlight ridge on top |
| Square title buttons, 46-px wide                       | Yes, 46 px (Aero 34 px) |
| Red-on-hover close button                              | Yes — `window_close = 0x00E3413C` matches the prototype's `TitleBtn` close hover; chrome now also draws an "X" glyph inside the close box |
| 3% dim on unfocused windows                            | Yes — alpha 0x18 (about 9%) toward the desktop colour |
| Drop shadow on every window                            | Yes — soft shadow radius 24 active / 16 inactive; strip fallback depth 6 alpha 0x88 / depth 2 alpha 0x30 |
| Subtitle / context-tag rendering                        | Yes — `WindowDrawAllOrdered` paints the subtitle in dim ink right of the title, separated by spacing |

## Taskbar — same delta

| Prototype spec                                         | Ships in v0 Duet palette? | Notes |
|--------------------------------------------------------|---------------------------|-------|
| 44-px (compact 38-px) bar                              | Yes, 44 px on the Duet family; DuetClassic and non-Duet themes 28 px. `WindowMaximize` reads the live value via `TaskbarHeight()` so the maximize reserve adapts. |
| 4 positions (bottom/top/left/right)                    | Partial — bottom and top (`TaskbarSetDock`); left and right are not implemented |
| Accent-rail "Show desktop" sliver                      | Yes — paints a 4-px theme-accent rail at the right edge of the strip; clicking the rail snapshots visibility of every alive window via `WindowShowDesktopToggle`, hides them all, and a second click restores the snapshot. Rail body alpha shifts (0x60 → 0xC0) when the toggle is active so the user has a visible "armed" cue. |
| 2-px tall focus dot under running apps (8 / 14 px)     | Yes — active-tab dot is 8 px when the window is pinned (kernel boot apps marked via `ThemeRegisterWindow` → `WindowSetPinned(true)`) and 14 px otherwise (ring-3 PE windows + any unpinned). Per-window `WindowIsPinned` / `WindowSetPinned` accessors back the distinction. |
| Rounded START + tabs                                    | Yes — `FramebufferFillRoundRect` + `FramebufferDrawRoundRect` (radius 4 / 3) |
| Vertical gradient on the strip                          | Yes — `LightenRgb(g_bg, 12) → g_bg` |
| Bottom-default w/ Start | search | pinned | tray | clock | Already shipping in this layout — colours sampled from Duet palette transparently |

## Start menu

The Aero themes use a two-column pinned / all-apps menu
(`aero_start_menu.cpp`). Other themes use `menu.cpp`, which samples
`taskbar_accent` and `taskbar_fg`, so the Duet palette flows through it.

A 520×540 modeless panel with a 3-col pinned grid, recommended
column, recents column, and user/power footer is a Phase 5
deliverable, not a palette deliverable.

## DuetMark — geometry

Two counter-rotating arcs forming a "D":

```
arc A: circle( cx = c - size*0.08, cy = c, r = size*0.34 )
       stroke = accent (teal)
       stroke-dasharray = (r*PI*1.05, r*PI*2)   // shows ~52% of the circle
       rotate(-30deg) about its own centre

arc B: circle( cx = c + size*0.08, cy = c, r = size*0.34 )
       stroke = accent-2 (amber)
       stroke-dasharray = (r*PI*1.05, r*PI*2)
       rotate(150deg) about its own centre

stroke-width = max(1.6, size * 0.11)
stroke-linecap = round
```

`FramebufferStrokeArc(cx, cy, r, start_deg, sweep_deg,
thickness, rgb)` (backed by a 91-entry Q16.16 sin table) walks
the arc in 1° steps and plots concentric pixels for thickness.
The START button paints two 189° arcs (~52% sweep, matching
the prototype's `dasharray = (r·π·1.05, r·π·2)`) — primary
arc rotated -30° in the variant accent, amber arc rotated
150°. Two-pixel stroke survives the active-tab gradient and
inactive-window dim overlay.

## Wallpaper — same approach

The prototype offers `duet-arcs`, `topo`, `syscalls` SVG-based
wallpapers. v0 ships a **duet-arcs + topo**-style backdrop on the Duet
theme: `kernel/drivers/video/wallpaper.{h,cpp}` paints two
layers — a `topo` concentric-circle stack as the base layer
and two interlocking outlined circles (teal-tinted left,
amber-tinted right) over the top. The arcs sit at ~28% of the
shorter framebuffer dimension, anchored at ~38% of the height
so the taskbar doesn't crop them. Stroke is a low-contrast
lift over the gradient bg so the rings read as ambient
texture, not chrome.

The other three themes now ship their own programmatic
patterns: Classic gets `PaintClassicBubbles` (12 deterministic
outlined circles scattered with an LCG-ish position table,
skipping the taskbar zone), Slate10 gets `PaintSlate10Grid`
(sparse 32-px grid of single-pixel dots, blended toward the
theme's Win10-blue accent), Amber gets `PaintAmberScanlines`
(every-3rd-row 1-px lift in brightness — CRT phosphor
interlace). `wallpaper.cpp` also loads and renders the `topo` and
syscalls-grid SVGs.

## Scope inside this slice

Phase 2 lands strictly:

1. The `kDuet` palette literal, mirroring `kSlate10` and
   `kClassic` in shape, in `kernel/drivers/video/theme.cpp`.
2. `ThemeId::Duet` after `Amber` in the enum, with `kCount`
   bumped.
3. The new entry registered in `kThemes[]`.
4. `ThemeSelfTest` extended to cover the new id (its loop
   already iterates `kCount`, so it picks Duet up automatically;
   the only check is that the palette literal is non-default).
5. No changes to `Ctrl+Alt+Y` handler logic — `ThemeCycle`
   already wraps over `kCount` and now visits Duet as the
   fourth entry.

## Phase 3+ prerequisites

- **Framebuffer primitives** — all ship: `FramebufferBlendFill`,
  `FramebufferFillRectGradient`, `FramebufferFillRoundRect` and
  `FramebufferStrokePath` (adaptive de Casteljau cubic-Bézier
  flattener, depth-cap 8, chord deviation ≤ 1 px, with a thick-line
  stroker; `PathSegment[]` API with `Move`/`Line`/`Cubic`/`Close`
  ops).
- **Userland**
  - The Start menu and taskbar are kernel widgets, not a user-mode
    shell process. "Duet shell" is paint policy on the kernel taskbar.
  - `~/.config/duet/shell.toml` reader: open. Requires a TOML parser
    in userland (or in the shell, with parsing bounded to a
    sub-process).
- **procfs / sysfs entries** — all six landed
  - `/proc/boottrace` — **Yes**. `RamfsBoottraceSnapshot()`
    routes `core::DumpLogRingTo` into a 16 KiB .bss buffer
    just before the login gate.
  - `/sys/syscalls` — **Yes**. `RamfsSyscallsSnapshot()` formats
    `kSyscallNames[]` as `<dec_nr>  SYS_FOO\n` lines into an
    8 KiB buffer.
  - `/proc/abi/native` — **Yes**. Same payload shape as
    `/sys/syscalls` plus a `#`-prefixed header so consumers
    that key off path layout (Task Manager → ABI tab) don't
    have to special-case.
  - `/proc/abi/win32` — **Yes**. `Win32ThunksDumpTo(fn)` in
    `kernel/subsystems/win32/thunks.h` walks the constexpr
    `kThunksTable` and emits 4 chunks per row;
    `RamfsAbiSnapshot()` collects them into a 32 KiB buffer.
  - `/proc/cpuhist` — **Yes**. 60-sample ring of CPU busy %
    derived from `sched::SchedStatsRead()` deltas. The ring
    fills only at calls to `RamfsCpuhistSnapshot()` — a
    `#`-prefixed header in the file makes the gap explicit.
  - `/sys/inspect/<basename>` — **Yes**, built at boot from a fixed
    list; per-pid inspection is not implemented.

## Deferred to follow-on slices

- ~~Light + Classic-mode Duet palettes~~ — both ship.
  `ThemeId::DuetLight` carries the prototype's light tokens
  (near-white canvas, dual-accent teal/amber, dark per-role
  titles); `ThemeId::DuetClassic` carries Win9x panel grey
  (#C0C0C0) with the same dual-accent identity in role
  titles, plus a 4-px corner radius that matches the era's
  chunkier chrome proportions.
- ~~All of the prototype's accent variants beyond
  teal-amber~~ — DuetBlue / DuetViolet / DuetGreen ship as
  additional `ThemeId` entries. Each duplicates the slate Duet
  palette and swaps the cool accent for a different brand hue
  (Win10 blue / Tailwind violet / mint green). The amber accent
  for document-style apps stays so the dual-accent identity is
  preserved. The DuetMark START glyph picks up the variant's
  primary accent automatically; the wallpaper falls through to
  the same duet-arcs paint path.
- All Phase 4–9 chrome / shell / app / widget / cleanup work
  (each is its own slice; this spec only commits to the Phase
  1 + Phase 2 deliverables).

## Files this spec touches in v0

- `wiki/specifications/Duet-Theme-Spec.md` (this file).
- `kernel/drivers/video/theme.h`: extends `ThemeId` with
  `Duet`, bumps `kCount`. ABI-additive — existing
  `Classic/Slate10/Amber` numeric values unchanged.
- `kernel/drivers/video/theme.cpp`: adds the `kDuet` palette
  literal and registers it in `kThemes[]`. `ThemeSelfTest` is
  unchanged in code (its loop already covers `kCount`); the
  test is exercised against the new id at boot.

That's it. No widget changes, no compositor changes, no
userland changes. Cycle order on `Ctrl+Alt+Y` is now:

> Classic → Slate10 → Amber → Duet → DuetLight → DuetBlue →
> DuetViolet → DuetGreen → DuetClassic → HighContrast → DuetAero →
> DuetAeroLight → (wraps)
