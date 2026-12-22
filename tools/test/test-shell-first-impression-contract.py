#!/usr/bin/env python3
"""Contract: the first things a person sees on the desktop are wired the way
they were fixed.

WHY
    Five defects were visible on the first boot of the default theme, and
    none of them failed a build, a host test or a smoke boot, because each
    was "the wrong thing is drawn" rather than "something crashed":

      1. The Start button and Ctrl+Esc opened the classic popup menu (ALL
         CAPS rows, no search, typing did nothing) on every theme that is
         not Duet Aero. They must open the Duet start menu, whose actions
         go through the Quick Launcher's executor and its input-line rule.
      2. Context menus: labels sat on the separator lines (a fixed offset
         under a TTF baseline), square corners, ALL CAPS, no shortcut
         column. The popup must centre on the font's cap height, follow
         the theme radius, and kernel-authored labels must be sentence case.
      3. The dock: a rectangular 6 px shadow strip above a rounded island,
         a gloss band with square ends, 1 px outline icons. The island
         must take a rounded shadow, a gloss clipped to its outline, and
         the shared 2 px icon set.
      4. "FPS" in the dock and the Kernel gadget showed 0.4 to 7 (the
         desktop repaints on change) and read as a broken machine. Neither
         may show a frame rate.
      5. The wallpaper's hex-dump band ran under the desktop icons and read
         as stray debug text. It must not be painted.

    The behaviour is proven by tests/host/test_duet_start_menu.cpp,
    test_shell_chrome_layout.cpp and test_l07_overlay_line.cpp and by live
    screenshots; this script is the cheap static guard that the kernel
    still calls those pieces, and it runs without a build.

USAGE
    python3 tools/test/test-shell-first-impression-contract.py [--root DIR]

EXIT
    0 every check holds, 1 otherwise (each failure is printed).
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def strip_comments(src: str) -> str:
    """Drop // and /* */ comments, keeping string and char literals."""
    out = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        if c == '"' or c == "'":
            j = i + 1
            while j < n and src[j] != c:
                j += 2 if src[j] == "\\" else 1
            out.append(src[i : j + 1])
            i = j + 1
        elif src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            i = n if j < 0 else j + 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def function_body(src: str, signature: str) -> str | None:
    """Text of the column-0 function that starts with `signature`."""
    start = src.find("\n" + signature)
    if start < 0:
        return None
    end = src.find("\n}\n", start)
    return src[start:] if end < 0 else src[start : end + 3]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, default=ROOT)
    root = ap.parse_args().root

    failures: list[str] = []

    def need(cond: bool, msg: str) -> None:
        if not cond:
            failures.append(msg)

    def code(rel: str) -> str:
        path = root / rel
        if not path.is_file():
            failures.append(f"{rel}: file missing")
            return ""
        return strip_comments(path.read_text(encoding="utf-8"))

    boot = code("kernel/core/boot_tasks.cpp")
    menu = code("kernel/drivers/video/menu.cpp")
    taskbar = code("kernel/drivers/video/taskbar.cpp")
    gadgets = code("kernel/drivers/video/desktop_gadgets.cpp")
    aurora = code("kernel/drivers/video/wallpaper_aurora.cpp")
    files = code("kernel/apps/files.cpp")
    duet = code("kernel/drivers/video/duet_start_menu.cpp")

    # --- 1. start menu routing ------------------------------------------
    toggle = function_body(boot, "void StartMenuToggleLocked(")
    need(toggle is not None, "boot_tasks.cpp: StartMenuToggleLocked() is gone")
    if toggle is not None:
        need("DuetStartMenuOpen()" in toggle, "StartMenuToggleLocked does not open the Duet start menu")
        need("AeroStartMenuToggle(" in toggle, "StartMenuToggleLocked lost the Duet Aero start menu")
        need(re.search(r"(?<![A-Za-z])MenuOpen\(", toggle) is None, "StartMenuToggleLocked opens the classic popup")
    need(
        "StartMenuRebuildAndOpen" not in boot and "g_start_menu_root" not in boot,
        "boot_tasks.cpp: the classic popup start menu is back",
    )
    # Both entry points share the one toggle.
    need(len(re.findall(r"\bStartMenuToggleLocked\(\);", boot)) == 2, "Start button and Ctrl+Esc must both call StartMenuToggleLocked()")
    kbd = boot[boot.find("DuetStartMenuFeedKey(") :]
    need(kbd.startswith("DuetStartMenuFeedKey("), "boot_tasks.cpp: the kbd reader does not feed the Duet start menu")
    for probe, what in (
        ("DuetStartMenuFeedChar(", "typing"),
        ("DuetStartMenuTakePendingAction()", "the pending action"),
        ("DuetStartMenuNeedsRemoteLine()", "the input-line mark"),
        ("DuetStartMenuHandleMouse(cx, cy, true)", "the click"),
        ("DuetStartMenuHandleMouse(cx, cy, false)", "the hover"),
        ("DuetStartMenuWheel(", "the wheel"),
    ):
        need(probe in boot, f"boot_tasks.cpp: the Duet start menu is not wired for {what} ({probe})")
    # Its actions run through the launcher's line-binding helper, never
    # straight into the executor.
    need(
        "ExecuteQuickLaunchActionOnItsLine(duet_start_mouse_action, duet_start_mouse_remote);" in boot,
        "boot_tasks.cpp: a Duet start menu click does not run on its line",
    )
    need(
        re.findall(r"\bExecuteQuickLaunchAction\(([^)]*)\);", boot) == ["act"],
        "ExecuteQuickLaunchAction is called outside its OnItsLine helper",
    )
    need("DuetStartMenuRedraw();" in (function_body(menu, "void MenuRedraw(") or ""), "menu.cpp: MenuRedraw does not paint the Duet start menu")
    need("ShellIconDraw(" in duet and "ChromeTextCenterY(" in duet, "duet_start_menu.cpp: no app icons / no metric text centring")
    need("FramebufferApplyBackdropBlur(" in duet and "RenderSoftShadowRounded(" in duet, "duet_start_menu.cpp: not styled as a Duet glass surface")

    # --- 2. context menus -----------------------------------------------
    need("ChromeTextCenterY(" in menu, "menu.cpp: rows are not centred on the font's cap height")
    need("kTextOffsetY" not in menu, "menu.cpp: the fixed text offset is back")
    need("RenderSoftShadowRounded(" in menu and "FramebufferFillRoundRect(" in menu, "menu.cpp: the panel is not rounded with the theme")
    need("MenuCornerRadius(ThemeCurrent().surface_radius)" in menu, "menu.cpp: the corner radius does not come from the theme")
    need("MenuSplitLabel(" in menu, "menu.cpp: no right-aligned shortcut column")
    for probe, what in (("is_disabled", "disabled"), ("open_row", "submenu-open"), ("hover_fill", "hover")):
        need(probe in menu, f"menu.cpp: no {what} row state")

    def shouting_labels(src: str) -> list[str]:
        found = []
        for m in re.finditer(r'\{"((?:[^"\\]|\\.)*)",\s*[A-Za-z0-9_:]+,\s*(?:0|[A-Za-z_:| ]+),\s*nullptr,\s*0\}', src):
            label = m.group(1).split("\\t")[0]
            letters = [c for c in label if c.isalpha()]
            if len(letters) >= 2 and not any(c.islower() for c in letters):
                found.append(label)
        return found

    for rel, src in (("kernel/core/boot_tasks.cpp", boot), ("kernel/apps/files.cpp", files)):
        loud = shouting_labels(src)
        need(not loud, f"{rel}: ALL CAPS menu labels {loud[:6]}")
    need(re.search(r'\{"[A-Z][a-z][^"]*",\s*\d+, 0, nullptr, 0\}', boot) is not None, "boot_tasks.cpp: no menu tables found (label check ran on nothing)")
    need(re.search(r'\{"[A-Z][a-z][^"]*",\s*\d+, 0, nullptr, 0\}', files) is not None, "files.cpp: no menu tables found (label check ran on nothing)")
    need(re.search(r'\{"[^"]*\\t(?:Ctrl|Alt|F\d)[^"]*",', boot) is not None, "boot_tasks.cpp: no menu row carries a shortcut")

    # --- 3. the dock ------------------------------------------------------
    redraw = function_body(taskbar, "void TaskbarRedraw(") or ""
    need(redraw != "", "taskbar.cpp: TaskbarRedraw() not found")
    # One helper paints the bar's shadow in both shapes. It gets the rect and the radius the bar is painted with: a
    # strip beside the bar would leave a band of clean wallpaper above it (the "transparent bar" of 2026-12-21).
    shadow = function_body(taskbar, "void DrawTaskbarShadow(") or ""
    need(
        re.search(r"RenderSoftShadowRounded\([^;]*\bcorner_radius\);", shadow, re.S) is not None,
        "taskbar.cpp: the island's shadow does not follow its rounding",
    )
    need(
        re.search(r"DrawTaskbarShadow\(bar_x, g_y, bar_w, g_h, bar_radius,", redraw) is not None,
        "taskbar.cpp: TaskbarRedraw() does not cast the shadow from the bar's own rect and radius",
    )
    need(
        not any("Shadow" in call for call in re.findall(r"[^;]*g_y\)? - \d[^;]*;", redraw + shadow)),
        "taskbar.cpp: a shadow is cast from a strip above the bar",
    )
    need("TaskbarIslandInnerSpan(" in redraw and "TaskbarIslandGlossAlpha(" in redraw, "taskbar.cpp: the gloss wash is not clipped to the island's outline")
    need("DrawTaskbarGlyph" not in taskbar, "taskbar.cpp: the 1 px outline glyphs are back")
    need(taskbar.count("ShellIconDraw(") >= 4, "taskbar.cpp: dock and tray icons do not come from the shared icon set")

    # --- 4. no frame rate in the chrome ----------------------------------
    for rel, src in (("kernel/drivers/video/taskbar.cpp", taskbar), ("kernel/drivers/video/desktop_gadgets.cpp", gadgets)):
        need("RenderFps" not in src, f"{rel}: samples the present rate")
        need(re.search(r'"[^"\n]*\bFPS\b[^"\n]*"', src) is None, f"{rel}: draws an FPS label")
    need('"MEM"' in taskbar and "MemoryUsedPercent(" in taskbar, "taskbar.cpp: the stats pill shows no memory figure")
    need("FormatUptime(" in gadgets, "desktop_gadgets.cpp: the Kernel gadget shows no uptime")

    # --- 5. wallpaper hex band -------------------------------------------
    need("PaintHexBand" not in aurora and "Font8x8Lookup" not in aurora, "wallpaper_aurora.cpp: the hex-dump band is painted again")
    need(aurora.count("PaintGrid(w, h, pal);") == 2, "wallpaper_aurora.cpp: the grid layer calls moved (check ran on nothing)")

    # --- 6. review findings ----------------------------------------------
    widget = code("kernel/drivers/video/widget.cpp")
    shell_display = code("kernel/shell/shell_display.cpp")

    # One predicate answers "is a shell overlay up?", and it knows both
    # start menus. The readers that must stand down under an overlay ask
    # it instead of naming overlays one by one (the Duet start menu was
    # missing from two such lists: tooltips painted over it, and pointer
    # motion reached the PE window hidden under it).
    overlay = function_body(widget, "bool ShellOverlayIsOpen(")
    need(overlay is not None, "widget.cpp: no ShellOverlayIsOpen()")
    for probe in ("MenuIsOpen()", "QuickLauncherIsOpen()", "AltTabHudIsOpen()", "DuetStartMenuIsOpen()", "AeroStartMenuIsOpen()"):
        need(probe in (overlay or ""), f"widget.cpp: ShellOverlayIsOpen does not ask {probe}")
    for sig in ("void WidgetTooltipTrack(", "void WidgetTooltipRender("):
        need("ShellOverlayIsOpen()" in (function_body(widget, sig) or ""), f"widget.cpp: {sig[5:-1]} does not stand down under a shell overlay")
    pe_guard = re.search(r"if \(([^{};]*)\)\s*\{\s*const auto captured = duetos::drivers::video::WindowGetCapture\(\);", boot)
    need(pe_guard is not None, "boot_tasks.cpp: the PE mouse-routing guard was not found (check ran on nothing)")
    # Both gates ask the one rule (overlay_order.h): a shell overlay is open,
    # or the console or the on-screen keyboard covers the point; and neither
    # takes a press the shell took. Behaviour: tests/host/test_overlay_input_order.cpp.
    order_h = code("kernel/drivers/video/overlay_order.h")
    hides = function_body(order_h, "inline bool OverlayHidesPointAt(") or ""
    need("ShellOverlayIsOpen()" in hides, "overlay_order.h: OverlayHidesPointAt does not ask ShellOverlayIsOpen()")
    if pe_guard is not None:
        # The gate asks per button (left_reaches_below / right_reaches_below);
        # each of those is "not a press the shell took, and not at a point an
        # overlay hides unless the window holds that button".
        need(
            "(left_reaches_below || right_reaches_below)" in pe_guard.group(1)
            and "const bool below_hidden = duetos::drivers::video::OverlayHidesPointAt(cx, cy);" in boot
            and "(!below_hidden || below_keeps_press)" in boot
            and "(!below_hidden || below_keeps_right)" in boot,
            "boot_tasks.cpp: pointer motion still reaches a PE window under an open shell overlay",
        )
        need(
            "const bool left_reaches_below = !shell_press_withheld &&" in boot
            and "const bool right_reaches_below = !shell_right_withheld &&" in boot,
            "boot_tasks.cpp: a PE window still gets the buttons of a press the shell took",
        )
    native_guard = re.search(r"else if \(([^{};]*)\)\s*\{\s*if \(!apps_served[^{}]*\{\s*route_to_apps\(p\.buttons, buttons_eff\);", boot, re.S)
    need(native_guard is not None, "boot_tasks.cpp: the native-app pointer gate was not found (check ran on nothing)")
    if native_guard is not None:
        need(
            "OverlayHidesPointAt(cx, cy)" in native_guard.group(1) and "!shell_press_withheld" in native_guard.group(1),
            "boot_tasks.cpp: a native app still gets the pointer under an open shell overlay",
        )

    # The search field promises only what the catalog finds. It may say
    # "files" exactly when the menu reads the main drive's name index.
    promises_files = re.search(r'"[^"\n]*Search[^"\n]*\bfiles?\b[^"\n]*"', duet, re.I) is not None
    need(
        promises_files == ("DriveIndexPublished()" in duet),
        "duet_start_menu.cpp: the search prompt and the file-name index disagree (one without the other)",
    )
    need(re.search(r'"Search apps[^"\n]*"', duet) is not None, "duet_start_menu.cpp: no search prompt found (check ran on nothing)")

    # Choosing a path takes Files there; it used to open Files wherever it
    # was and show the path in a toast.
    def case_body(src: str, label: str) -> str:
        start = src.find(label)
        if start < 0:
            failures.append(f"boot_tasks.cpp: {label} not found")
            return ""
        end = src.find("break;", start)
        return src[start:] if end < 0 else src[start:end]

    need("FilesOpenPath(act.label)" in case_body(boot, "case QuickLaunchCommand::OpenPath:"), "boot_tasks.cpp: a chosen path does not navigate Files (Quick Launcher / Duet start menu)")
    need("FilesOpenPath(act.path)" in case_body(boot, "case AeroStartActionKind::OpenPath:"), "boot_tasks.cpp: a chosen path does not navigate Files (Aero start menu)")

    # --- 7. second review --------------------------------------------------
    login = code("kernel/security/login.cpp")
    launcher = code("kernel/drivers/video/quick_launcher.cpp")
    index_h = code("kernel/drivers/video/quick_launcher_index.h")

    # A user switch: the overlays that take typed text are session state.
    # The handover scrub resets each one and the boot self-test pins the
    # rows; the gate closes every overlay when it comes up. Behaviour:
    # tests/host/test_shell_overlay_handover.cpp.
    table = re.search(r"kDesktopScrubHooks\[\] = \{(.*?)\n\};", login, re.S)
    need(table is not None, "login.cpp: kDesktopScrubHooks not found")
    selftest = function_body(login, "void LoginDesktopScrubSelfTest(") or ""
    for row, hook in (
        ("start-menu", "DuetStartMenuResetForLogout"),
        ("quick-launcher", "QuickLauncherResetForLogout"),
        ("aero-start", "AeroStartMenuResetForLogout"),
        ("dialog", "DialogCancelForSessionChange"),
    ):
        need(
            table is not None and f'"{row}"' in table.group(1) and hook in table.group(1),
            f"login.cpp: kDesktopScrubHooks has no {row} row ({hook})",
        )
        need(f'"{row}"' in selftest, f"login.cpp: LoginDesktopScrubSelfTest does not pin the {row} row")
    need(
        "ShellOverlaysCloseForGate();" in (function_body(login, "void LoginStart(") or ""),
        "login.cpp: LoginStart leaves the shell overlays open behind the gate",
    )
    gate_close = function_body(boot, "void ShellOverlaysCloseForGate(") or ""
    need(
        "CloseOverlaysForQuickLauncher();" in gate_close and "QuickLauncherClose();" in gate_close,
        "boot_tasks.cpp: ShellOverlaysCloseForGate does not close every overlay",
    )
    # The modal dialog and the drop-down console are overlays too: an input
    # box one user filled in must not wait for the next user's Enter.
    # Behaviour: tests/host/test_overlay_input_order.cpp.
    need(
        "DialogCancelForSessionChange();" in gate_close,
        "boot_tasks.cpp: ShellOverlaysCloseForGate leaves an open dialog behind the gate",
    )
    need(
        "QuakeShellClose();" in (function_body(boot, "void CloseOverlaysForQuickLauncher(") or ""),
        "boot_tasks.cpp: the overlay closer leaves the drop-down console open",
    )

    # File names: the 1 Hz ticker walks the main drive off the compositor
    # lock, and both search overlays read the published index. No folder is
    # named in the catalog itself.
    ticker = function_body(boot, "void UiTickerTask(") or ""
    need("DriveIndexRefresh();" in ticker, "boot_tasks.cpp: the UI ticker does not refresh the drive name index")
    need("DriveIndexPublished()" in launcher, "quick_launcher.cpp: the Quick Launcher does not read the drive name index")
    need("kCommandPalettePaths" not in index_h, "quick_launcher_index.h: the fixed /duetfs folder list is back")

    # One helper decides which hidden windows count as minimized.
    for rel, src in (("duet_start_menu.cpp", duet), ("quick_launcher.cpp", launcher)):
        need("QuickLaunchListsWindow(" in src, f"{rel}: hidden boot windows are listed as minimized")

    # Files says what happened to a chosen path; the Aero executor used to
    # drop the result and show the path as if it had opened.
    aero_open = case_body(boot, "case AeroStartActionKind::OpenPath:")
    need("NotifyShow(" not in aero_open, "boot_tasks.cpp: the Aero start menu toasts a path whatever Files did with it")

    # The Aero snap grid stands down under any shell overlay, and at a point
    # another overlay covers (hover_hidden_below is OverlayHidesPointAt, which
    # asks ShellOverlayIsOpen: checked above).
    snap = re.search(r"snap_grid_hover_enabled\s*&&([^{};]*)\)\s*\{", boot)
    need(snap is not None, "boot_tasks.cpp: the snap-grid hover guard was not found (check ran on nothing)")
    if snap is not None:
        need(
            "!hover_hidden_below" in snap.group(1)
            and "const bool hover_hidden_below = duetos::drivers::video::OverlayHidesPointAt(cx, cy);" in boot,
            "boot_tasks.cpp: the snap grid can pop under an open start menu",
        )

    # The dock's CPU figure is formatted like the memory one ("7%", not
    # "07%"; the hand-rolled two digits also broke at 100).
    need("FormatPercent(cpu_txt" in taskbar, "taskbar.cpp: the CPU figure is not formatted with FormatPercent")
    need("cpu_pct / 10" not in taskbar, "taskbar.cpp: the CPU figure is built digit by digit again")
    # The Duet Aero top strip shows the same figure ("CPU 00%" at idle).
    top_strip = code("kernel/drivers/video/top_strip.cpp")
    need("FormatPercent(" in top_strip, "top_strip.cpp: the CPU chip is not formatted with FormatPercent")
    need("cpu_pct / 10" not in top_strip, "top_strip.cpp: the CPU chip is built digit by digit (leading zero)")

    # A menu row shows a chord only when the chord does what the row does:
    # action 2 cycles the active window, Alt+Tab opens the HUD.
    need(re.search(r'"Cycle windows\\tAlt\+Tab"', boot) is None, "boot_tasks.cpp: 'Cycle windows' claims Alt+Tab, which opens the HUD instead")

    # The present-rate sampler left the chrome (item 4) but keeps a caller.
    need("RenderFpsSample(" in shell_display, "shell_display.cpp: RenderFpsSample has no kernel caller (wire it in or delete it)")

    if failures:
        for f in failures:
            print(f"FAIL: {f}")
        print(f"{len(failures)} check(s) failed")
        return 1
    print("PASS: shell first-impression contract")
    return 0


if __name__ == "__main__":
    sys.exit(main())
