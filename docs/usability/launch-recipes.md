# DuetOS Usability Campaign — Per-App Launch Recipes

This is the launch recipe the Phase 2 exploration fan-out follows. Every
desktop app is reachable by one of two mechanisms, both driven by
`tools/test/drivers/explore-app-driver.py` (env `EXPLORE_LAUNCH`):

- **`icon`** — double-click the app's desktop icon at
  `(EXPLORE_ICON_X, EXPLORE_ICON_Y)`. Only the 9 registered desktop
  icons have this path.
- **`startmenu`** — open the Start menu and type the app's name. Works for
  **every** registered app. The driver looks the app up in its
  `LAUNCH_QUERY` table and emits the sendkey sequence below.

## Start-menu mechanism (why it's the most reliable)

The Start menu (`kernel/drivers/video/duet_start_menu_core.h`, opened by
the taskbar Start button or **Ctrl+Esc**) is a search-first launcher
(see `wiki/kernel/Start-Menu.md`):

- **Ctrl+Esc** toggles the menu; on open the **search field has the
  keyboard**.
- **Typing** filters the Quick Launcher catalog
  (`kernel/drivers/video/quick_launcher_index.h`). An app's exact title
  scores highest, so typing the full title puts it on top.
- **Enter** activates the top (selected) result; **Esc** closes.

Pure `sendkey`, no pixel-targeting of menu geometry. The driver uses
**0.09 s per keypress** (only to let QEMU's HMP flush each `sendkey`
before the next).

> **F-002 (fixed) still matters here.** The kbd-reader's VirtualBox
> auto-repeat suppressor used to run on *every* host and ate any same-key
> re-press inside ~100 ms of its release. It is gated to VirtualBox only
> now (`kernel/core/boot_tasks.cpp` `KbdReaderTask`, `vbox_auto_repeat`).
> A dropped key in a typed name shows up as a shorter query and usually
> the wrong app; `tools/test/drivers/f002-fastnav-repro.py` types a name
> at a chosen per-key delay to check for it.

### Sequence

```
ctrl-esc                 # open the menu, search field focused
<type the query>         # e.g. i m a g e spc v i e w e r
ret                      # launch the top result
```

Until 2026-12-21 the Start menu was a nested popup navigated with
`down x root_steps, right, down x sub_steps, ret`; recipes and screenshots
older than that show `APPS / UTILITIES / SYSTEM` submenus.

## Per-app recipe table

`icon X Y` = `EXPLORE_LAUNCH=icon EXPLORE_ICON_X=X EXPLORE_ICON_Y=Y`.
`startmenu` rows give the text typed into the search field — the driver's
`LAUNCH_QUERY` key is the `EXPLORE_APP` value.

Icon centres derive from the grid in
`kernel/drivers/video/desktop_icons.cpp` (origin 20,24; col stride 96; row
pitch 92; tile centre +42,+42; 7 icons/column) and the registration order
in `kernel/core/boot_bringup.cpp` L3641-3649.

| App (EXPLORE_APP) | ThemeRole / action | Icon recipe | Start-menu recipe (typed query) |
|-------------------|--------------------|-------------|------------------------------|
| files             | Files (Computer icon) | `icon 62 66`   | startmenu `files` |
| browser           | Browser            | `icon 62 158`  | startmenu `browser` |
| terminal          | Terminal           | `icon 62 250`  | startmenu `terminal` |
| calculator        | Calculator         | `icon 62 342`  | startmenu `calculator` |
| notes / notepad   | Notes              | `icon 62 434`  | startmenu `notepad` |
| settings          | Settings           | `icon 62 526`  | startmenu `settings` |
| devicemgr         | DeviceMgr win (act 61) | `icon 62 618` | startmenu `device manager` |
| trash             | Files/Trash view (Trash icon) | `icon 158 66` | (no menu entry — opens Files) |
| help              | Help               | `icon 158 158` | startmenu `help` |
| clock             | Clock              | — (no icon)    | startmenu `clock` |
| calendar          | Calendar           | — (no icon)    | startmenu `calendar` |
| imageview         | ImageView          | — (no icon)    | startmenu `image viewer` |
| gfxdemo           | GfxDemo            | — (no icon)    | startmenu `gfx demo` |
| about             | About              | — (no icon)    | startmenu `about duetos` |
| hexview           | HexView            | — (no icon)    | startmenu `hex viewer` |
| charmap           | CharMap            | — (no icon)    | startmenu `character map` |
| taskman           | TaskManager        | — (no icon)    | startmenu `task manager` |
| sysmon            | Sysmon             | — (no icon)    | startmenu `system monitor` |
| logview           | LogView            | — (no icon)    | startmenu `kernel log` |
| notify_center     | NotifyCenter       | — (no icon)    | startmenu `notifications` |
| netstatus         | NetStatus win (act 60) | — (no icon) | startmenu `network status` |
| firewall          | Firewall win (act 62)  | — (no icon) | startmenu `firewall` |
| dbg / debugger    | Dbg win (act 63)   | — (no icon)    | startmenu `duetos debugger` |
### Apps with no GUI window (intentionally excluded from the fan-out)

- **screenshot** — the `Screenshot` action (menu action 50) is a one-shot capture, not
  a window. It is not an "openable app"; the exploration grader should
  treat it as an action, not a launch target.

## Validation evidence (2026-06-07)

Three non-icon apps launched via `EXPLORE_LAUNCH=startmenu` and
vision-confirmed open from the post-launch screendump:

| App     | Serial confirmation        | Window seen on screen |
|---------|----------------------------|-----------------------|
| clock   | `RAISED CLOCK` (action 0x69)| digital clock 11:52:43 + CLOCK/STOP/ALRM/TIMR tabs |
| charmap | `RAISED CHARACTER MAP` (0x74)| full glyph grid + RNGE/COPY + "U+FE (254)" |
| sysmon  | `RAISED SYSTEM MONITOR` (0x72)| UPTIME/POOL header + HEAP%/FRAGMENTATION graphs |

The icon path was regression-checked: `EXPLORE_LAUNCH=icon EXPLORE_APP=files`
still opens the FILES window (Computer icon double-click → DISK:/ listing).
