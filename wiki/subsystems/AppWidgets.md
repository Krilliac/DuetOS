# App Widgets

> **Audience:** Kernel hackers, in-kernel app authors, UI contributors
>
> **Execution context:** Kernel — value-typed widgets painted and
> dispatched from the app's draw / event hooks in process context
>
> **Maturity:** active — eight-widget library shipped (landed as
> "Pass D"); 28 of 33 in-tree apps migrated, five raw-paint carve-outs
> by design

The **app widgets library** at `kernel/drivers/video/app_widgets/`
collapses the imperative paint + click ladder every kernel app used
to hand-roll (FillRect → DrawRect → DrawString → if-bounds-contains
hit-test) into a small set of value-typed widget structs composed
into a per-app `WidgetGroup<…>`. Apps construct their widget set as
a `constinit static` instance, paint with `group.PaintAll(compose)`,
and dispatch input with `group.DispatchEvent(event)`. The library
ships zero virtual dispatch, zero RTTI, zero heap, and zero
exceptions — everything is CRTP + value semantics, exactly what the
freestanding kernel ABI allows.

Pass D migrated 28 of 33 in-tree apps to this library. The five
carve-outs (debug overlays, gfx-demo content modes, notes
persistence backend, trash facade) stay on raw paint by design —
see [Carve-outs](#carve-outs) below.

## Design Goals

The library exists to solve four concrete problems Pass A–C left
in place:

1. **Hit-test duplication.** Every app had its own `Click()` ladder
   doing `if (x >= bx && x < bx+bw && y >= by && y < by+bh)` for
   every button — easy to get the half-open interval wrong, easy
   to fall out of sync with the matching `Paint()` rectangle.
2. **Chrome paint duplication.** Every app re-derived its own
   theme-colour reads, role-text routing, and shadow rendering
   from scratch, so a Pass A tactility tweak (shadow radius,
   pressed-state offset) had to be replicated 28 times.
3. **Imperative-vs-declarative drift.** A widget's visual state
   (hover / pressed / focused / disabled) and its hit-test state
   were stored in separate scattered locals, allowing them to
   diverge across a paint/event boundary.
4. **No library for the next pass to extend.** Without a single
   home, every future widget-shape addition (Checkbox, Slider,
   Tabs) would land in every app independently.

Pass D is the foundation; future passes extend the widget set, not
the paint surface.

## CRTP Base + Storage Model

The base type is `Widget<Self>` (in `widget.h`). Concrete widgets
derive from it with their own type as `Self`, and override
`PaintSelf` / `OnEventSelf`. The base forwards `Paint` / `OnEvent`
through a `static_cast<Self*>(this)` — no virtual table, no
indirect call. The compiler inlines through the chain at `-O1`+.

```cpp
struct AppButton : Widget<AppButton>
{
    const char* label = "";
    void (*on_click)() = nullptr;
    ChromeTextWeight weight = ChromeTextWeight::Regular;
    u32 bg_rgb = 0;
    u32 fg_rgb = 0xFFFFFFU;

    void PaintSelf(Compose& c) const;
    EventResult OnEventSelf(const Event& e);
};
```

Each widget carries a `Rect bounds` and a `WidgetState{flags}`
inherited from the base. State is a bitfield over
`WidgetStateFlags::{None, Hover, Pressed, Focused, Disabled}`.

**Storage:** every widget is a plain value struct. No heap. No
shared pointer. No vtable. A widget weighs sizeof(its plain
members) + the inherited base.

## WidgetGroup — Compile-Time Composition

`WidgetGroup<W1, W2, ...>` (in `widget_group.h`) is a compile-
time-known tuple substitute built from recursive inheritance
(`std::tuple` is unavailable in freestanding kernel TUs). Apps
build the group with `MakeWidgetGroup` from default-constructed
widgets and assign each widget's `bounds` in the layout function.
(`bounds` and `state` live in the `Widget<Self>` base class, so a
designated initializer such as `AppPanel{ .bounds = ... }` does not
compile.)

```cpp
namespace {
constinit auto g_calc = MakeWidgetGroup(AppPanel{}, AppLabel{}, AppButton{} /* ... */);

void Layout(u32 x, u32 y, u32 w, u32 h)
{
    g_calc.chain.head.bounds = Rect{x, y, w, h};                       // AppPanel
    g_calc.chain.tail.head.bounds = Rect{x + 8, y + 8, w - 16, 16};    // AppLabel
}
} // anon

void CalculatorPaint(Compose& c)    { g_calc.PaintAll(c); }
void CalculatorClick(const Event& e){ g_calc.DispatchEvent(e); }
```

**Paint order** is back-to-front in declaration order: the first
widget paints first (visually behind), later widgets paint on
top.

**Event dispatch** is front-to-back, first-Consumed-wins: the
last-declared widget gets first refusal on every event, falling
back through the chain. This matches Z-order intuition — a
button declared on top of a panel claims clicks even though the
panel is at the same x/y.

`MakeWidgetGroup(w1, w2, w3)` is a deduction helper, so callers do
not spell out the template parameter pack.

## The Widget Set

Eight widgets ship in Pass D. Each is one .h/.cpp pair under
`kernel/drivers/video/app_widgets/`. Two non-widget helpers sit
alongside them — `app_palette` (Aurora interior tokens) and `app_text`
(measured content type + ABI pill + row dot, see
[Content type](#content-type--app_texthcpp)).

| Widget | Events | When to use |
|---|---|---|
| **AppPanel** | none (paint-only) | Window background fill + optional shadow. Always the first widget in the group. Reads `ThemeCurrent().role_client[0]` and the theme border by default; override `bg_rgb` / `border_rgb` to draw a tinted panel (e.g. titlebar strip). `shadow_radius` honours tactility-on themes. |
| **AppLabel** | none (paint-only) | Any chrome text. Routes through `ChromeTextDraw` (Pass C) so role + weight + theme dispatch are correct on every theme. `align_left = true` for left-aligned body text; default is centred for titles. |
| **AppDivider** | none (paint-only) | 1-px horizontal/vertical rule between groups. `rgb = 0` picks the theme border colour. |
| **AppButton** | MouseMove/Down/Up | Clickable rectangle with hover + pressed visuals + `on_click` callback. Free-function pointer (no captures — C-style callback semantics). Fires on MouseUp inside bounds, matching desktop UX. |
| **AppListRow** | MouseDown | Selectable row in a list. Fires `on_click` on press (rows are select-on-press by design), `selected = true` paints the accent stripe. |
| **AppToolbar** | none (paint-only) | Solid tinted strip used as a parent to position buttons + labels inside. Just a background fill — buttons declared after it in the group paint on top. |
| **AppInput** | KeyDown, MouseDown (focus) | Text-input box bound to a caller-owned `char[]` buffer + length. Caret + on_change callback. Single-line. The Notes body and the Browser address bar use raw paint. |
| **AppScrollbar** | MouseDown (track + thumb) | Vertical or horizontal scrollbar with content / viewport size and a scroll offset. MouseDown on the track jumps to that position and calls `on_scroll(new_offset)`; thumb dragging is not implemented. |

AppDivider, AppListRow, AppInput and AppScrollbar have no in-tree app
consumer. Only the boot self-test uses them (plus host tests for
AppInput and the scrollbar math). App scrollbars use
`kernel/drivers/video/scrollbar.h`.

Every widget's `PaintSelf` reads theme colours through
`ThemeCurrent()` rather than baked constants, so all themes
(Pass A) and tactility on/off (Pass A residual) and the
typography roles (Pass C) work for free.

## Content type — `app_text.{h,cpp}`

Pass C moved the *chrome* to proportional TTF, but app *content* — file
names, process names, column labels — stayed on the fixed 8x8 ROM font,
because Files and Task Manager both computed their column origins as
`chars * 8`. That was the dominant remaining visual gap against the
Aurora reference: the chrome read as Instrument Sans and the table
under it read as a terminal.

`app_text` is the one home for what a list view needs once its columns
are measured instead of cell-counted:

| Entry point | Job |
|---|---|
| `AppRowHeight(role)` | Row pitch that leads `role` comfortably (line box + 8 px). The reference's tables run ~2.7x the cap height of the name in them; 5 px put us at ~2.0x, which read visibly tighter. |
| `AppTextRowY(role, y, row_h)` | Vertical centring; reproduces the historical `(row_h - 8) / 2` on the bitmap path exactly. |
| `AppTextMeasure` / `AppTextFit` | Measure, and truncate with a trailing `..` on a *pixel* budget rather than a character count. |
| `AppTextCell` / `AppTextCellRight` | Left- and right-aligned cells. Right-alignment uses the same measurement the paint advances by, so numeric columns stay flush. |
| `AppRowIconWidth` / `AppRowIconDraw` | The reference's per-row rounded-square type tile (13 px, outlined, one centred glyph). Files' rows use this where they used a 4-px dot; Task Manager keeps the dot, which is what its reference shows. The helper classifies nothing — a caller with no type evidence passes `'\0'` and gets an empty tile rather than a guessed letter. |
| `AppFormatSize(bytes, out, cap)` | Human-readable byte counts in the reference's shape: `980 B`, `4 KB`, `1.4 MB`, `2.1 GB`. Bytes and KB are whole numbers; MB and GB carry one decimal. Files' rows printed `6000 BYTES` before this. |
| `AppPillWidth` / `AppPillDraw` | The `NATIVE` / `WIN32 PE` ABI chip. |
| `AppRowDotWidth` / `AppRowDotDraw` | Per-row liveness dot. |

Everything routes through `ChromeTextMeasure` + `ChromeTextDraw`, which
share one per-glyph advance sum. **That is the whole point.** Before
this refactor the Task Manager's header paint, row paint and
header-click hit-test each re-derived `col * 8 + 4` independently, and
they drifted — a class of bug that costs an entire debugging session to
find. Files and Task Manager now each build one column table per paint
and every consumer walks it:

- Task Manager: `BuildCols()` returns `{id, x, w, sort, right_align}`;
  `DrawHeader`, `DrawRows` and `HitTestColHeader` all read it. The flat
  palettes are expressed through the *same* table with the historical
  `chars * 8 + 4` widths, so they come out of the identical code path
  unchanged rather than out of a parallel branch that can rot.
- Files: `RowH()` is the single row-pitch accessor, read by every
  `Draw*`, by `FilesListVisibleRows` and by `FilesRowAt`; `BuildCols()`
  places SIZE / MODIFIED for both the header labels and the row values;
  `RailW()` is read by both the list slice and the row hit-test.

Invariants are pinned by `AppTextSelfTest()`, which rides the
`[app-widgets-selftest]` umbrella and emits its own
`[app-text-selftest] PASS` sentinel: Fit never exceeds its budget, Fit
agrees with Measure, Fit is monotone in budget, a fitting string is not
truncated, a pill is wider than its label, an empty badge claims zero
width, and RowY keeps the line box inside the band.

### ABI badges come from a real source

Badges are never inferred from a file extension or a task name:

- **Task Manager** reads `SchedTaskInfo::abi`, filled in `EmitTask`
  from `Process::pe_image_base` (recorded by `SpawnPeFile` after
  `PeLoad`; zero for every non-PE process) and `Process::abi_flavor`.
  It occupies a byte of the struct's existing padding. Kernel-only
  tasks report `kTaskAbiNone` and render **no** badge.
- **Files** sniffs the image header only where the bytes are already
  resident in kernel memory (`RamfsNode::file_bytes`): `\x7fELF` →
  `NATIVE`, `MZ` + a valid `PE\0\0` at `e_lfanew` → `WIN32 PE`.
  FAT32 rows show **nothing**. The launch path has to guess from
  `.EXE`, and a badge that inherited that guess would confidently
  mislabel any file whose name happens to end in the wrong four
  characters.

### Rails

Under Aurora only, and only when the client is wide enough:

- **Files** gets a quick-access rail. It does *not* grow a second set of
  RAM / DISK / TRASH / DRIVE controls — the four mode buttons that
  already live in the toolbar are rebound into the rail, same widgets,
  same `on_click`, same hit-test, only their bounds move. REFRESH /
  SORT stay in the toolbar. The rail's DEVICES section reports the
  mounted FAT32 volume's own BPB label and size; nothing is listed that
  the kernel cannot name.
- **Task Manager Performance** gets a resource rail: an aggregate CPU
  tile plus one tile per logical CPU, from
  `duetos::diag::TelemetryCpuUsageSample`. The telemetry window is
  caller-owned by contract, so the app keeps its own — a shell `top`
  polling at a different cadence cannot consume the delta and leave
  both readings wrong. The first sample against a fresh window reports
  `valid == false`; the rail then shows the core rows with no figure
  rather than a fabricated 0 %.

## Event Model

Events are plain values (`struct Event { kind, x, y, keycode, mods }`)
with a seven-element `EventKind` enum (`MouseDown / MouseUp /
MouseMove / KeyDown / KeyUp / FocusIn / FocusOut`). The host
(typically the kernel's mouse + keyboard reader, the dialog box
event hook, or the per-app message pump) constructs one `Event`
per input edge and calls `group.DispatchEvent(event)`.

**Return:** `EventResult::{NotInterested, Consumed}`. The walker
stops at the first `Consumed` and returns immediately. If every
widget returned `NotInterested`, the host is free to fall back to
its raw paint region (Files' folder grid, terminal cell grid,
hexview byte grid).

**`MouseMove` is the exception: it is broadcast to every widget.**
Hover is a state *transition*, and a widget can only CLEAR its
`Hover` flag by being told about a move that falls outside it.
First-`Consumed`-wins stopped the walk at whichever widget the
pointer was over, so every previously-hovered sibling stayed lit for
the rest of the session. That was observable: the boot self-tests
drive synthetic clicks through the toolbars, and Files' `RAM` button
and Calculator's `4` key were left wearing a hover wash on every
flat-theme boot. `DispatchReverse` now delivers `MouseMove` to the
whole chain and returns `Consumed` if any widget was inside; the
`MouseDown` / `MouseUp` first-`Consumed`-wins contract is unchanged.

State transitions happen inside `OnEventSelf` — a button hovered-
to-pressed sequence is three OnEvent calls (MouseMove ON,
MouseDown, MouseUp), each mutating `state.flags` and (on the up
edge) firing `on_click`.

## Self-Tests

Two layers:

- **Hosted unit tests**: `tests/host/test_app_widgets_{events,bounds,paint}.cpp`
  and `test_widget_group.cpp` check mirrored copies of the state flags,
  Rect predicates and fold order, not the kernel headers. Kernel code is
  compiled on the host only by `test_app_widget_math` (scrollbar and
  input math), `test_app_label_alignment` (`app_label.cpp`) and
  `test_field_frame_corners` (`app_input.cpp`). WidgetGroup dispatch and
  the button and list-row state machines run only in the boot self-test.
- **Boot self-test** (`AppWidgetsSelfTest()` in
  `kernel/drivers/video/app_widgets/self_test.cpp`): constructs
  each widget on the kernel stack, drives synthetic
  `Event{MouseMove/MouseDown/MouseUp}` through `OnEvent`, asserts
  the expected state-flag transitions + on_click fires. Emits
  `[app-widgets-selftest] PASS` on success;
  `[app-widgets-selftest] FAIL <reason>` + `KBP_PROBE_V(0xD0–0xD7)`
  on any failure (the `app_text` self-test uses `0xD8–0xE1`).

**Umbrella:** `boot_bringup.cpp` reads
`AppWidgetsSelfTestPassed()` after every per-app self-test has
run; if the widget library passed and every migrated app's
self-test passed, it emits

```
[pass-d-selftest] PASS (widgets=ok, apps=28/28)
```

which is the canonical sentinel `boot-log-analyze.sh` and
`tools/test/pass-d-soak.sh` check for.

## Carve-outs

Pass D intentionally does **not** migrate:

- **Files' folder/list grid** — multi-mode raw paint with backend-
  specific rendering (FAT32 / DuetFS / Trash / ramfs each draw
  rows differently). The chrome toolbar is widgets;
  the grid stays raw.
- **Calendar's month/week/day cells** — calendar cell layout is
  expressed natively as a 2-D grid with custom hit-test for
  date selection. Widgets would add overhead without a win.
- **Terminal cell grid** — character cells need fixed-width
  alignment; the cell rendering loop must stay raw bitmap.
  Toolbar + status bar are widgets.
- **Hexview byte grid** — same as terminal: fixed-pitch
  monospace grid. Chrome migrated.
- **GFX demo modes** (`gfxdemo_modes.cpp` / `_vk.cpp`) — the
  point of the demo is to exercise the primitive APIs directly;
  widget chrome around them is fine, the demo content itself
  intentionally bypasses it.
- **Debug overlays** (`dbg.cpp`, `dbg_core.cpp`,
  `dbg_render.cpp`'s render layer) — debug surfaces must work
  when half the kernel is wedged, so they paint raw.
  `dbg_render.cpp`'s chrome is migrated; the overlay rendering
  stays raw.
- **Notes persistence** (`notes_persist.cpp`) — pure data layer,
  no paint surface to migrate.
- **Trash backend** (`trash.cpp`) — facade module providing
  Files' trash mode; no chrome of its own.

Apps marked "chrome only" in the design (Terminal, Hexview,
Gfxdemo, Dbg_render) migrated their toolbar / status bar /
title strip to widgets, leaving the content region on raw
paint. Files and Calendar carve out raw paint regions inside
otherwise-migrated apps using the same pattern — the widget
group paints the chrome, the app's `RenderContent()` paints
the grid into the carved-out rect after `group.PaintAll`.

The rule of thumb: **if a surface is a fixed grid or a debug
overlay, leave it raw; if it's chrome, migrate it.**

## Acceptance + Verification

- `[app-widgets-selftest] PASS` and
  `[pass-d-selftest] PASS (widgets=ok, apps=28/28)` fire under
  the `if constexpr (kBootSelfTests)` umbrella at boot.
- `tools/test/pass-d-soak.sh` — 60 s sustained-load regression
  guard. Asserts every per-app sentinel + both umbrella sentinels
  + Pass A/B/C umbrellas + no PANIC / TRIPLE / oom-slab-fault /
  non-deliberate soft-lockup.
- `tools/test/tactility-screenshot-matrix.sh --apps --all` — three
  chrome surfaces × 10 themes = 30 PPMs (login card, taskbar /
  desktop, lock card). Without `--all` it captures only the default
  theme (3 PPMs). `duetaero` and `duetaerolight` are not in the
  script's `ALL_THEMES`; pass them with `--theme`. Per-app window shots are deferred to
  VBox visual verification — qmp.sh can't open Calculator /
  Notes headlessly. See
  [`Roadmap`](../reference/Roadmap.md) "App widgets (Pass D) —
  residual polish".

## Known Limits / GAPs

- **Eight widgets only.** No Checkbox, Slider, Tabs, Dropdown, or
  multi-line text area yet — future passes extend the set (see
  Design Goals). Multi-line editors (Notes body, Browser address bar)
  stay on raw paint until a multi-line `AppInput` lands.
- **Five carve-outs stay raw by design** — debug overlays, gfx-demo
  content modes, notes persistence backend, and the trash facade are
  not migrated (see [Carve-outs](#carve-outs)); fixed grids (Files
  list, Calendar cells, Terminal / Hexview cells) keep raw content
  regions inside otherwise-migrated apps.
- **C-style callbacks only.** `on_click` / `on_change` / `on_scroll`
  are free-function pointers with no captures — state must live in
  the caller, not a closure.
- **Per-app window shots not headless-verified.** `qmp.sh` can't open
  Calculator / Notes headlessly, so per-app visual verification is
  deferred to VBox (see Acceptance + Verification).
- **The Task Manager Performance rail has never been photographed.**
  The demo-windows profile opens Task Manager on the Processes tab and
  the headless QMP harness could not be driven onto the Performance tab
  (the demo-windows boot never reached the harness's
  `bringup-complete` gate inside its window), so the per-core tiles are
  compile- and boot-verified only. Confirm on VBox or by opening the
  tab interactively before treating the layout as proven.

## Related Pages

- [Compositor and Window Manager](Compositor.md) — Pass A
  tactility, Pass B first-impression moments, Pass C
  typography, Pass D widgets are co-equal layers of the chrome
  stack.
- [UI Toolkit](UI-Toolkit.md) — companion (older) toolkit
  surface; app_widgets supersedes it for kernel-side apps.
- [In-Kernel Apps](../kernel/Kernel-Apps.md) — the consumer
  side: which apps live where and how they wire into the
  window manager.
- [Duet Theme Spec](../specifications/Duet-Theme-Spec.md) —
  every widget reads its colours through `ThemeCurrent()`.
