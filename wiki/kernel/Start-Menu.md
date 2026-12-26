# Start Menu

> **Audience:** Kernel hackers, UI / shell contributors
>
> **Execution context:** Kernel — opened and fed by the input readers in
> `kernel/core/boot_tasks.cpp` under `CompositorLock`; actions run in
> process context after the lock is dropped
>
> **Maturity:** active — search, pinned apps, recently used, power section,
> keyboard and pointer, `/APPS` manifest shortcuts

The Start menu is the primary launcher and the seat of the session's power
controls. The Start button and Ctrl+Esc open it. There are two, picked by
theme in `StartMenuToggleLocked` (`boot_tasks.cpp`):

| Theme | Menu | Files |
|---|---|---|
| Duet Aero, Duet Aero Light | Two-column Aero menu (pinned grid, ABI filter chips, all-apps list) | `kernel/drivers/video/aero_start_menu.{h,cpp}` |
| every other theme | **Duet start menu** (this page) | `kernel/drivers/video/duet_start_menu_core.h`, `duet_start_menu.{h,cpp}` |

The classic popup menu (`menu.{h,cpp}`) no longer draws a Start menu; it is
the context-menu and `TrackPopupMenu` primitive only (see
[Compositor](../subsystems/Compositor.md#popup-menus)).

## Duet start menu

One panel above the Start button (below it when the bar is docked at the
top), 500 px wide, the same size whether or not a query is typed:

```
+--------------------------------------------+
|(o) Search apps, windows, files and settings|  search field, focused on open
| Pinned                                     |
| [Term] [Files] [Brow] [Edit]               |  4 x 2 tiles: icon chip + label
| [Calc] [Sett] [SysM] [Help]                |
| All apps                    1-5 of 24  ^ v |  recently used first, then every app
|  o Terminal                        Recent  |
|  o Calculator                         App  |
|--------------------------------------------|
| (a) ada   Lock Log out Sleep Restart Shut  |  user chip + power section
+--------------------------------------------+
```

- **Search.** The field has the keyboard for as long as the menu is open
  (an overlay drawn over the menu comes first: the on-screen keyboard types
  into the field, and opening the Quake shell closes the menu; see "Input
  follows the paint order" in [UI-Toolkit](../subsystems/UI-Toolkit.md)):
  typing replaces the home view with up to eight ranked results. Catalog and
  scoring are the Quick Launcher's (`QuickLauncherCoreState`,
  `quick_launcher_index.h`): the 18 role apps, the bespoke viewers, the six
  Settings panels, the desktop applets, the on-screen keyboard, live windows
  (jump / restore), `/APPS` shortcuts, the folders and files of the main
  drive, quick actions, a typed `/path`, a typed `>shell command`, and
  inline arithmetic.
- **Files.** Typing a name finds a folder or file of the main drive
  (`/duetfs/...`); Enter raises Files in that folder, with a file selected
  in it (`FilesOpenPath`). The names come from `drive_index.{h,cpp}`: the
  1 Hz UI ticker walks the boot DuetFS volume, when something was written
  since the last walk, with no compositor lock held
  and publishes a fixed table of up to 32 paths, breadth-first, which the
  menu and the Quick Launcher copy from when they open. No path is named in
  the catalog itself, so nothing is offered that the drive does not hold.
- **Windows.** A visible window is listed. A hidden one is listed as
  "Minimized" only when the user minimized it (the Alt+Tab
  minimized set) or a ring-3 program owns it (`QuickLaunchListsWindow`).
  The kernel's own app windows are registered hidden at boot, with or
  without a ThemeRole; they are apps in the list above, not windows.
  The Quick Launcher also lists windows hidden by **Show Desktop**.
  Choosing one restores and focuses that window by its existing handle.
  The next Show Desktop toggle restores the remaining windows, skipping
  any that were explicitly hidden or closed in the meantime.
- **Keys.** Arrows move (grid, then list, then power section; the list
  scrolls), Tab cycles the three zones, Enter activates, Backspace edits
  (emptying the field returns to the home view), Esc closes. Home / End /
  PgUp / PgDn work in both lists.
- **Pointer.** Hover highlights, a click activates, a click outside (the
  Start button included) closes, a right click closes. The wheel scrolls the
  app list; the two page buttons beside "All apps" do the same for a pointer
  with no wheel, so every app (the on-screen keyboard among them) is
  reachable by touch alone.
- **Pinned** is the shared eight-app set `kAeroStartPinnedApps`.
- **Recently used** holds the last four apps launched from this menu, newest
  first, in memory only. A launch that a Remote line opened, typed or steered
  is not remembered (`DuetStartMenuTakePendingAction`), so a drsh client
  cannot plant a row at the top of the list the console sees next.
- **Power.** Lock, Log out, Sleep, Restart, Shut down. Lock and Sleep are
  the launcher's `LockScreen` / `SleepS3` commands; Log out, Restart and
  Shut down dispatch menu actions 43, 40 and 41, which keep their gates in
  `menu_dispatch.cpp` (`LoginDesktopLogout`, `AuthLocalConsoleIsAdmin`).
- **Styling** comes from the theme tokens through
  `ComputeOverlayFrostedPalette`: frosted glass with a rounded soft shadow
  and a sheen hairline on the Aurora palettes, an opaque square panel in the
  theme's own ink on the flat ones (Classic, Amber, High Contrast). Text is
  centred on the font's cap height (`ChromeTextCenterY`); icons are the
  shared set in `shell_icons.{h,cpp}`.

### Quick Launcher colours

The Quick Launcher (Ctrl+Space, Alt+Space, the dock's search pill) paints
the same catalog as a centred palette. Its colours are resolved once per
paint by `QuickLauncherInkResolve` (`quick_launcher_ink.h`, pure and
constexpr), each against the fill it lands on. One case is left to the
theme table: on #0078D7 (Slate 10, Duet Blue with tactility off) neither
on-accent ink reaches 4.5:1, and white stands at 4.4996.

- **Selected row.** Glass themes wash the row with the accent and keep
  the ink; the right-hand text is promoted from muted to ink. The 3 px
  marker is the accent where it has 3:1 on the wash, else the accent
  blended halfway to the ink (Duet Light, Aero Light). Bitmap themes, and
  any theme with tactility off, fill the row with the accent and write
  title, right-hand text, icon and marker in the on-accent ink: whichever
  of near-black `#0B0E13` and white has the higher contrast ratio on the
  accent (`QuickInkOnAccent`). Never a fixed white, and not a luma
  threshold: that picked white at 4.13:1 on Duet Light's teal.
- **Hovered row.** A glass row under the pointer that is not the selected
  one (hover, then Home or End) gets an ink wash; its right-hand text
  steps from muted toward the ink where muted misses 4.5:1 on the wash
  (Aero Light). The wash alphas are constants of the header
  (`kQuickSelWashAlpha`, `kQuickHoverWashAlpha`), used by the painter and
  by the resolver.
- **Muted ink** on bitmap themes is ink at alpha 166, or 200 where 166
  misses 4.5:1 on the panel or in the search field (Amber).
- **Search field.** Outline, magnifier and caret use the accent when it
  has 3:1 on the field, else ink at alpha 128. The hint is the start
  menu's wording, the longest of three that fits, 5 px right of the caret.
- **Rows** start with the 16 px shell icon of their kind
  (`DuetStartIconFor`) in the row's ink; there is no text tag. A file of
  the main drive has the page icon, a folder the folder icon.
- **Footer.** What Enter does to the selected row, by its kind: "Enter to
  open" (app, path), "Enter to switch" (window), "Enter to run" (action,
  shell command), "Enter to copy" (calculation). No footer at all when no
  row matches, because Enter does nothing then. The range ("1-8 of 60") shows
  only when the list overflows. The count is not shown anywhere else.
- **Right-hand texts** are sentence case and whole words ("App", "Open
  window", "Run command", "Result").
- **One name per app.** A role app's window is titled as the catalog
  lists it (`tools/test/test-app-window-title-contract.py`), so an open
  app's window row and its app row agree: "Notes", not "Notepad".
- **Shadow.** None on bitmap themes. Glass themes cast the popup shadow
  (blur 16, 4 px down, opacity 112, 44 on a light panel) from the panel's
  own rect and radius through `RenderShadowProfile`.

Contrast is WCAG 2.x in integers (`QuickInkContrast100`, a 256-entry
sRGB table; 450 is 4.50:1), so the paint path needs no floating point.

### One executor, one line rule

Every activation, from either view, is a `QuickLaunchAction`. The readers
take it with `DuetStartMenuTakePendingAction()` and
`DuetStartMenuNeedsRemoteLine()` in one `CompositorLock` hold and run it
through `ExecuteQuickLaunchActionOnItsLine`, the Quick Launcher's helper.
The menu's search text, selection and hovered row are shared state between
the local console and a drsh desktop client, so the action runs on the line
of the least trusted input that opened or fed the menu since it opened, and
is dropped if that line cannot be bound
(`drivers/input/input_source.h`, `tests/host/test_l07_overlay_line.cpp`).

### A user switch

The query, the selection, the recent list and the name in the footer belong
to the session that produced them. Two things keep them from the next one:

- **The gate closes every overlay when it comes up.** `LoginStart` calls
  `ShellOverlaysCloseForGate` (`boot_tasks.cpp`): popup menu, Alt+Tab HUD,
  flyouts, both start menus, the Quake shell, the Quick Launcher, and an open
  input or confirm box (cancelled, see
  [Auth-and-Login](../security/Auth-and-Login.md)). Every lock, logout,
  switch-user and idle-lock path ends in `LoginStart`. A same-user unlock
  finds the menus closed and the recent list intact.
- **The desktop handover resets them.** `DuetStartMenuResetForLogout`,
  `QuickLauncherResetForLogout` and `AeroStartMenuResetForLogout` are rows
  of `kDesktopScrubHooks` (`login.cpp`, pinned by the boot self-test): no
  query, no pending action, no recent apps, no window titles in the
  catalog, no name, no input-line mark. This also covers a session change
  with no gate (`su` in the desktop Terminal).

Before this a standard account could open the menu, type `>command`, lock
the screen, and the next account to sign in ran it with one Enter.

### Tests

- `tests/host/test_shell_overlay_handover.cpp` — the kernel's own
  `LoginStart`, scrub table and overlay wrappers: a staged query does not
  survive the gate or the handover and Enter runs nothing; which hidden
  windows are listed; typing a file name finds it.
- `tests/host/test_drive_index.cpp` — the bounded walk (shallow first,
  never a cut path, nothing deeper than Files walks) and its catalog rows.
- `tests/host/test_files_open_path.cpp` — `FilesOpenPath`: folders, a file
  selected in its folder, and a toast of its own for each outcome.
- `tests/host/test_duet_start_menu.cpp` — the state machine and layout:
  search for apps / windows / settings / paths, keys, pointer, paging,
  recently used, layout at 800x600 to 1920x1080, a top-docked bar, a
  framebuffer too short for the pinned grid.
- `tests/host/test_l07_overlay_line.cpp` — the kernel wrapper lifted
  verbatim: Remote-typed / Local-Enter, Remote hover, Remote wheel, bind
  failure, recents.
- `tests/host/test_quick_launcher_ink.cpp` — `QuickLauncherRender` lifted
  and run against a recorder on all twelve palettes: every text reaches
  4.5:1 on its fill, field outline and marker 3:1, an icon per row, a whole
  hint right of the caret, one count, the shadow rule.
- `tools/test/test-shell-first-impression-contract.py` — the readers still
  route Start and Ctrl+Esc here and still run the action on its line.

## Action ID allocation

Menu action ids are shared by the context menus, the Aero menu and the
power section here. The dispatch handler is `DispatchMenuAction` in
`kernel/core/menu_dispatch.cpp`; new bands extend the switch.

| Band      | Use                                              |
|-----------|--------------------------------------------------|
| `1..39`   | Misc commands (1=ABOUT, 2=CYCLE, 5=TTY, 6=HELP, 10/11=RAISE/CLOSE, 20-25=system menu, 30-33=Files context). |
| `40..49`  | Power / session: 40=REBOOT, 41=SHUT DOWN (both: signed in at the machine, `AuthLocalConsoleMayPower`), 42=LOCK, 43=LOG OUT. |
| `50..59`  | System shortcuts: 50=SCREENSHOT, 51=ON-SCREEN KEYBOARD (`kMenuActionToggleOsk`). |
| `60..69`  | Bespoke viewer windows (no ThemeRole today): 60=NETWORK STATUS, 61=DEVICE MANAGER, 62=FIREWALL, 63=DEBUGGER (admin only). |
| `100..199`| Open app by ThemeRole (id = 100 + role index).   |
| `200..255`| `/APPS` shortcut slots resolved through `StartMenuAppsResolveLaunch`. |

## Known Limits / GAPs

- **File search is names on the main drive only.** The index holds the
  first 32 folders and files of `/duetfs`, breadth-first, whose path fits
  a 47-character row and is at most seven levels deep, and is up to one
  second stale. FAT and ramfs names and file contents are not indexed.
  A typed `/duetfs/...` path is still accepted as it is: a name that does
  not exist leaves Files in the deepest folder that does and shows "Not
  found on the main drive"; text that is not a main-drive path shows
  "Files cannot open that path" and leaves Files where it was.
- **The Aero start menu's "Recent & open" rows are window titles** handed
  to `FilesOpenPath`, which now refuses them out loud instead of showing
  the title as an opened path. Making those rows focus their window is
  the Roadmap item that moves the Aero menu onto the shared catalog.
- **A hidden ring-3 window is listed as minimized** even when its program
  created it hidden and never showed it; the registry does not record
  whether a window was ever visible.
- **Recently used is per boot.** It is not written to `SESSION.CFG`.
- **Pinned apps are fixed.** No pin / unpin gesture.
- **No caret movement in the search field.** Left / Right are swallowed
  while a query is typed; edit with Backspace, clear with Delete.
- **`/APPS/*.MNF` shortcuts are capped** at `kStartMenuAppsMax` (16) by the
  scanner.

## Relevant files

- `kernel/core/boot_tasks.cpp` — `StartMenuToggleLocked`, the kbd and
  mouse reader blocks that feed the menu, `ExecuteQuickLaunchAction`.
- `kernel/drivers/video/duet_start_menu_core.h` — pure state + layout.
- `kernel/drivers/video/duet_start_menu.{h,cpp}` — catalog walk, painter,
  input-line mark.
- `kernel/drivers/video/quick_launcher_index.h` — the search catalog and
  scoring both launchers share.
- `kernel/drivers/video/quick_launcher_ink.h` — the Quick Launcher's
  colours and the integer contrast they are chosen with.
- `kernel/drivers/video/drive_index.{h,cpp}` — the main-drive name index
  behind the file search.
- `kernel/drivers/video/shell_icons.{h,cpp}` — app and action glyphs.
- `kernel/core/menu_dispatch.cpp` — `DispatchMenuAction`, the action ids
  below.
- `kernel/drivers/video/start_menu_apps.{h,cpp}` — `/APPS`
  manifest scanner.
- `kernel/apps/{netstatus,devicemgr,firewall}.{h,cpp}` — the
  bespoke viewers backing actions 60/61/62.
- `kernel/security/login.{h,cpp}` — `LoginLock` (action 42)
  and `LoginDesktopLogout` (action 43; ends only a session
  opened at the local console — see
  [Auth-and-Login](../security/Auth-and-Login.md)).
- `kernel/power/reboot.{h,cpp}` — `KernelReboot` (action 40)
  and `KernelHalt` (action 41), gated by `AuthLocalConsoleIsAdmin`
  in `kernel/core/menu_dispatch.cpp` (`MenuReboot` / `MenuShutdown`).

## The Aero menu's `Lock` button

In the Duet Aero and Duet Aero Light themes START opens
[`aero_start_menu.cpp`](../../kernel/drivers/video/aero_start_menu.cpp).
Its `Lock` button does not lock: it calls `LoginDesktopLogout`, so the
session **ends** and unsaved desktop state is lost. Programs keep running
for the same account ([Programs at a user
switch](../security/Auth-and-Login.md#programs-at-a-user-switch)). A session that was
not opened at the local console (COM1, drsh) is not ended: the call is
refused and the screen stays unlocked.
