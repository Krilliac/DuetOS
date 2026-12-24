#!/usr/bin/env python3
"""Contract: shortcut help has one source, screenshot chords are disjoint,
the on-screen keyboard is wired, locale / accessibility keys are persisted.

WHY
    Each check pins a wiring fact that regressed (or never existed) without
    any build or boot noticing:
      * kernel/apps/help.cpp and PrintShortcutHelp (kernel/core/
        menu_dispatch.cpp) held two hand-written shortcut lists that drifted
        from each other and from the handlers. Both must render
        kernel/apps/shortcut_table.h and carry no binding rows of their own.
      * ScreenshotCaptureTga sat behind the Ctrl+Alt+T chord, which the TTY
        flip always claimed first. It must sit behind a chord that requires
        shift and 'p'; the BMP capture must require !shift.
      * The on-screen keyboard shipped with paint and mouse routing but no
        caller of its show / toggle functions. The hotkey, the menu action,
        the Settings toggle and the menu rows must exist as code (comments
        do not count), and the default sink must feed the kernel keyboard
        queue, not the shell.
      * The Settings locale / screen-reader toggles and the OSK were never
        written to SESSION.CFG. The keys must be both emitted and applied.
      * The narrator drain logged every utterance's text at Debug level.
        Narration carries file names and typed text and the klog ring is
        readable by other sessions, so the a11y sources may log sizes and
        counts only. IME narration quotes composed text only for a target the
        key loop declares a plain text editor (hidden is the default).
      * Kana, kanji and (in TTF themes) even accented Latin had no glyph
        source. The two Noto fallback subsets must be in the tree with
        their licences, match the hashes recorded in the fonts README,
        be embedded, be registered at boot, and be consulted by both the
        TTF string path and the 8x8 string path.
      * Files, Notes and Calculator registered with the accessibility tree
        but never reported a selection, focus or value change, so the
        narrator had nothing to say inside them.

    The behaviour itself is proven on target by the boot self-tests
    ([settings-display-selftest], [session] a11y/locale self-test) and by
    tests/host/test_shortcut_table_l06.cpp / test_osk_reachability_l06.cpp;
    this script is the cheap static guard that runs without a kernel build.

USAGE
    python3 tools/test/test-a11y-shortcut-wiring-contract.py [--root DIR]

EXIT
    0 every check holds, 1 otherwise (each failure is printed).
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def strip_comments(src: str) -> str:
    """Drop // and /* */ comments, keeping string and char literals."""
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if c in "\"'":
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
            j = n if j < 0 else j + 2
            out.append("\n" * src.count("\n", i, j))
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def enclosing_if_condition(code: str, call: str) -> str | None:
    """Condition text of the innermost `if (...) {` whose body holds `call`."""
    at = code.find(call)
    if at < 0:
        return None
    depth, i = 0, at
    while i > 0:
        i -= 1
        ch = code[i]
        if ch == "}":
            depth += 1
        elif ch == "{":
            if depth == 0:
                head = code[:i].rstrip()
                if not head.endswith(")"):
                    continue
                # Walk back to the matching "(" of the condition.
                d, k = 0, len(head) - 1
                while k >= 0:
                    if head[k] == ")":
                        d += 1
                    elif head[k] == "(":
                        d -= 1
                        if d == 0:
                            break
                    k -= 1
                if k > 0 and re.search(r"\bif\s*$", head[:k]):
                    return " ".join(head[k + 1 : -1].split())
                continue
            depth -= 1
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, default=ROOT)
    root = ap.parse_args().root

    failures: list[str] = []

    def code(rel: str) -> str:
        path = root / rel
        if not path.is_file():
            failures.append(f"{rel}: file is missing")
            return ""
        return strip_comments(path.read_text(encoding="utf-8"))

    def need(cond: bool, msg: str) -> None:
        if not cond:
            failures.append(msg)

    table = code("kernel/apps/shortcut_table.h")
    help_cpp = code("kernel/apps/help.cpp")
    dispatch = code("kernel/core/menu_dispatch.cpp")
    boot = code("kernel/core/boot_tasks.cpp")
    settings = code("kernel/apps/settings_display.cpp")
    session = code("kernel/core/session_restore.cpp")
    osk = code("kernel/drivers/video/osk.cpp")
    aero = code("kernel/drivers/video/aero_start_menu.h")

    # --- one shortcut table --------------------------------------------
    rows = re.findall(r'\{"((?:[^"\\]|\\.)*)",\s*(true|false)\}', table)
    need(len(rows) >= 100, f"shortcut_table.h: parsed only {len(rows)} rows (expected >= 100)")
    for rel, src in (("kernel/apps/help.cpp", help_cpp), ("kernel/core/menu_dispatch.cpp", dispatch)):
        need('#include "apps/shortcut_table.h"' in src, f"{rel}: does not include apps/shortcut_table.h")
        need("kShortcutRows" in src, f"{rel}: does not render kShortcutRows")
    # A binding row is a literal that starts with two spaces and a chord token.
    row_literal = re.compile(r'"\s{2,}(?:CTRL|ALT|WIN|SHIFT|F\d|UP\b|ENTER|ESC|DEL|TAB|BACKSPACE)[^"]*"')
    for rel, src in (("kernel/apps/help.cpp", help_cpp), ("kernel/core/menu_dispatch.cpp", dispatch)):
        hits = row_literal.findall(src)
        need(not hits, f"{rel}: carries its own shortcut row literal(s): {hits[:3]}")
    body = dispatch[dispatch.find("void PrintShortcutHelp()") :]
    body = body[: body.find("\nvoid ", 1)]
    need(body.count("ConsoleWriteln(") <= 6, "PrintShortcutHelp: more ConsoleWriteln calls than the frame needs")

    # --- screenshot chords ---------------------------------------------
    tga = enclosing_if_condition(boot, "ScreenshotCaptureTga()")
    need(tga is not None, "boot_tasks.cpp: ScreenshotCaptureTga() has no caller under an if")
    if tga is not None:
        terms = [t.strip() for t in tga.split("&&")]
        need("shift" in terms, f"TGA capture chord does not require shift: `{tga}`")
        need("'p'" in tga, f"TGA capture chord is not on P: `{tga}`")
        need("'t'" not in tga and "'T'" not in tga, f"TGA capture still tests T (the TTY flip chord): `{tga}`")
    kbd = boot[boot.find("ScreenshotCaptureTga()") - 4000 : boot.find("ScreenshotCaptureTga()")]
    bmp = enclosing_if_condition(kbd, "ScreenshotCapture()")
    need(bmp is not None, "boot_tasks.cpp: no BMP ScreenshotCapture() chord just before the TGA chord")
    if bmp is not None:
        need("!shift" in bmp and "'p'" in bmp, f"BMP capture chord must be Ctrl+Alt+P with !shift: `{bmp}`")

    # --- on-screen keyboard wiring -------------------------------------
    osk_chord = enclosing_if_condition(boot, "OskToggleWithNotice()")
    need(osk_chord is not None, "boot_tasks.cpp: no hotkey calls OskToggleWithNotice()")
    if osk_chord is not None:
        need(
            all(t in osk_chord for t in ("ctrl", "alt", "!shift", "'o'")),
            f"OSK hotkey is not Ctrl+Alt+O with !shift: `{osk_chord}`",
        )
    need(
        re.search(r"case\s+kMenuActionToggleOsk\s*:[^}]*?OskToggleWithNotice\(", dispatch, re.S) is not None,
        "menu_dispatch.cpp: no `case kMenuActionToggleOsk` that calls OskToggleWithNotice",
    )
    # Two pointer-only ways in: the desktop right-click menu, and the app
    # list of the Duet start menu (fed by the Quick Launcher catalog).
    need(
        re.search(r'\{"On-screen keyboard(?:\\t[^"]*)?",\s*duetos::core::kMenuActionToggleOsk\b', boot) is not None,
        "boot_tasks.cpp: On-screen keyboard row missing from the desktop menu",
    )
    m = re.search(r"kMenuActionToggleOsk\s*=\s*(\d+)", code("kernel/core/menu_dispatch.h"))
    need(m is not None, "menu_dispatch.h: kMenuActionToggleOsk not defined")
    if m is not None:
        need(
            re.search(
                r'\{"On-Screen Keyboard",[^}]*?QuickLaunchCommand::DispatchMenuActionId,\s*' + m.group(1) + r"U,\s*" + m.group(1) + r"U\}",
                code("kernel/drivers/video/quick_launcher_index.h"),
                re.S,
            )
            is not None,
            f"quick_launcher_index.h: no On-Screen Keyboard app entry with action {m.group(1)} (the Duet start menu's app list)",
        )
        need(
            re.search(r'AddInstalledMenuApp\("On-Screen Keyboard",[^;]*?\b' + m.group(1) + r"u\b", aero, re.S)
            is not None,
            f"aero_start_menu.h: no On-Screen Keyboard entry with action {m.group(1)}",
        )
    need("OskToggleWithNotice(" in settings, "settings_display.cpp: no Settings OSK toggle")
    need("kLangA11yToggleOsk" in settings, "settings_display.cpp: no clickable OSK toggle")
    need("MsgId::AccessOnScreenKeyboard" in settings, "settings_display.cpp: OSK label is not localized")
    sink = osk[osk.find("void DefaultKernelOskSink(") :]
    sink = sink[: sink.find("\n}\n") + 3]
    need("KeyboardInjectEvent(" in sink, "osk.cpp: DefaultKernelOskSink does not inject into the keyboard queue")
    need(
        "ShellFeedChar" not in sink and "TerminalFeedChar" not in sink,
        "osk.cpp: DefaultKernelOskSink feeds the shell / terminal directly",
    )

    # --- persistence ----------------------------------------------------
    for key in (
        "i18n.locale",
        "a11y.screen_reader",
        "a11y.speech_rate",
        "a11y.speech_volume",
        "a11y.osk",
        "a11y.magnifier",
    ):
        need(f'"{key}="' in session, f"session_restore.cpp: `{key}` is not emitted")
        need(f'StrEqual(key, "{key}")' in session, f"session_restore.cpp: `{key}` is not applied")
    need(
        re.search(r"SessionRestoreSave\(\)", boot) is not None,
        "boot_tasks.cpp: the ui-ticker autosave call (SessionRestoreSave) is gone",
    )

    # --- UTF-8 text path -------------------------------------------------
    fb = code("kernel/drivers/video/framebuffer.cpp")
    need(
        fb.count("Font8x8NextCell(text, cp)") >= 3,
        "framebuffer.cpp: the 8x8 string draws do not all step through Font8x8NextCell",
    )
    need("Font8x8CellCount(text)" in fb, "framebuffer.cpp: StringPixelWidthScaled does not use Font8x8CellCount")
    need(
        re.search(r"Draw\w*\([^;]*\*text\b", fb) is None,
        "framebuffer.cpp: a string draw still passes the raw byte `*text` to a per-char draw",
    )
    ttf = code("kernel/drivers/video/ttf_raster.cpp")
    need(ttf.count("Utf8DecodeNext(") >= 2, "ttf_raster.cpp: TTF measure / draw do not decode UTF-8")
    need("static_cast<u8>(*text)" not in ttf, "ttf_raster.cpp: TTF text is still indexed by byte")
    chrome = code("kernel/drivers/video/chrome_text.cpp")
    need("Font8x8CellCount(text)" in chrome, "chrome_text.cpp: bitmap measure does not use Font8x8CellCount")
    need("UiFeedImeCommitAscii(" in boot, "boot_tasks.cpp: IME commits are not fed by code point")
    need("committed[bi]" not in boot, "boot_tasks.cpp: IME commits are still fed byte by byte")
    need(
        "NextUiSelectableLocale(" in settings,
        "settings_display.cpp: the locale cycle does not go through NextUiSelectableLocale",
    )

    # --- narrator caption --------------------------------------------------
    hooks = code("kernel/i18n/live_ui_hooks.cpp")
    widget = code("kernel/drivers/video/widget.cpp")
    need("UiRenderNarrationCaption(" in widget, "widget.cpp: DesktopCompose does not paint the narrator caption")
    need("OskPanelRect()" in widget, "widget.cpp: the caption does not avoid the on-screen keyboard")
    need("g_narrator_output_enabled = false" in hooks, "live_ui_hooks.cpp: narrator output is not off by default")
    drain = hooks[hooks.find("u32 DrainNarrationsCore(") :]
    drain = drain[: drain.find("\n}\n")]
    need("++g_stats.captions_posted" in drain, "live_ui_hooks.cpp: a drain does not publish a caption")
    need(
        "SerialWrite" not in drain,
        "live_ui_hooks.cpp: narration is raw-written to the serial line (another session's channel)",
    )
    need("UiNarratorOutputEnabled()" in settings, "settings_display.cpp: the toggle does not drive narrator output")
    need("UiNarratorOutputEnabled()" in session, "session_restore.cpp: narrator output is not persisted")
    need(
        boot.count("UiClearNarrationCaption()") >= 2
        and "DesktopLogoutRequest()" in dispatch
        and "UiClearNarrationCaption()" in code("kernel/core/desktop_logout.cpp"),
        "the narrator caption is not cleared on lock / logout",
    )

    # --- narration never reaches the log, IME text is hidden by default -----
    need(
        "KLOG" in drain and "utterance bytes" in drain,
        "live_ui_hooks.cpp: the drain no longer logs the utterance size (the check below would be vacuous)",
    )
    for rel in (
        "kernel/i18n/live_ui_hooks.cpp",
        "kernel/accessibility/screen_reader.cpp",
        "kernel/accessibility/a11y_compositor.cpp",
        "kernel/accessibility/speech_output.cpp",
        "kernel/accessibility/speech_synth.cpp",
        "kernel/accessibility/speech_text.cpp",
    ):
        src = code(rel)
        # Every KLOG_* macro that takes a string value carries an S in its
        # suffix (KLOG_DEBUG_S, KLOG_INFO_2S, ...). None may appear here.
        hits = sorted(set(re.findall(r"\bKLOG_[A-Z]+_\w*S\w*\s*\(", src)))
        need(not hits, f"{rel}: logs a string value ({', '.join(h.strip('( ') for h in hits)}); narration text must not reach klog")
    need(
        not re.search(r"KLOG_\w+\([^;]*\b(buf|last_buf|joined)\b", drain),
        "live_ui_hooks.cpp: the drain passes utterance text to klog",
    )
    need(
        "g_ime_text_narration_allowed = false" in hooks,
        "live_ui_hooks.cpp: IME text narration is not hidden by default / on reset",
    )
    ime_fn = hooks[hooks.find("ImeResult UiProcessKeyThroughIme(") :]
    ime_fn = ime_fn[: ime_fn.find("\n}\n")]
    need(
        "speak_text = g_ime_text_narration_allowed" in ime_fn
        and ime_fn.count("AppendImeTextOrCount(") == 2
        and "snap.preedit);" not in ime_fn
        and "res.committed);" not in ime_fn,
        "live_ui_hooks.cpp: IME narration quotes preedit / commit text without the non-secret check",
    )
    cand_at = ime_fn.find("snap.candidates[")
    guard_at = ime_fn.rfind("if (speak_text)", 0, cand_at)
    need(
        ime_fn.count("snap.candidates[") == 1
        and guard_at >= 0
        and "}" not in ime_fn[guard_at:cand_at],         "live_ui_hooks.cpp: IME candidate text is spoken without the non-secret check",
    )
    allow_calls = re.findall(r"UiSetImeTextNarrationAllowed\(([^;]*)\);", boot)
    need(
        len(allow_calls) == 1 and "NotesWindow()" in allow_calls[0],
        "boot_tasks.cpp: the key loop must allow IME text narration for the Notes window only",
    )
    first_ime = boot.find("UiProcessKeyThroughIme(")
    need(
        0 <= boot.find("UiSetImeTextNarrationAllowed(") < first_ime,
        "boot_tasks.cpp: IME text narration is not decided before the key reaches the IME",
    )

    # --- fallback fonts -------------------------------------------------
    fonts_dir = root / "userland/assets/fonts"
    readme = (fonts_dir / "README.md").read_text(encoding="utf-8") if (fonts_dir / "README.md").is_file() else ""
    for name in ("duet-fallback-latin.ttf", "duet-fallback-cjk.ttf"):
        path = fonts_dir / name
        if not path.is_file():
            failures.append(f"userland/assets/fonts/{name}: fallback font is missing")
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        need(
            f"| `{name}` | `{digest}` |" in readme,
            f"userland/assets/fonts/{name}: sha256 {digest} is not the one recorded in README.md",
        )
    for name in ("LICENSE-NotoSans.txt", "LICENSE-NotoSansJP.txt"):
        path = fonts_dir / name
        need(
            path.is_file() and "SIL Open Font License" in path.read_text(encoding="utf-8"),
            f"userland/assets/fonts/{name}: OFL licence text is missing",
        )
    kernel_cmake = (root / "kernel/CMakeLists.txt").read_text(encoding="utf-8")
    need(
        "duet-fallback-${_fb_font}.ttf" in kernel_cmake and "foreach(_fb_font latin cjk)" in kernel_cmake,
        "kernel/CMakeLists.txt: the fallback fonts are not embedded",
    )
    bringup = code("kernel/core/boot_bringup.cpp")
    need(
        bringup.count("TtfChromeFallbackAdd(") == 2
        and "kBinFallbackFontLatinBytes" in bringup
        and "kBinFallbackFontCjkBytes" in bringup,
        "boot_bringup.cpp: the fallback fonts are not registered at boot",
    )
    raster = code("kernel/drivers/video/ttf_raster.cpp")
    def raster_body(fn: str) -> str:
        at = raster.find(fn)
        if at < 0:
            return ""
        body = raster[at:]
        return body[: body.find("\n}\n")]

    # The string loop lives in DrawStringImpl; both public draws forward to it.
    for fn in ("u32 TtfMeasureString(", "bool DrawStringImpl("):
        need(
            "TtfResolveFace(font, cp)" in raster_body(fn),
            f"ttf_raster.cpp: {fn[:-1].split()[-1]} does not use the fallback chain",
        )
    for fn in ("bool TtfDrawStringFont(", "bool TtfDrawStringFontClipped("):
        need(
            "return DrawStringImpl(font, x, y, text, fg, pixel_height," in raster_body(fn),
            f"ttf_raster.cpp: {fn[:-1].split()[-1]} does not draw through DrawStringImpl (the fallback chain)",
        )
    fb = code("kernel/drivers/video/framebuffer.cpp")
    need(
        fb.count("DrawFallbackCell(cx, y, cp, fg,") == 3 and "TtfDrawGlyphInCell(" in fb,
        "framebuffer.cpp: an 8x8 string draw does not ask the fallback fonts for a missing glyph",
    )
    need(
        hooks.count("DrawCellText(") >= 4 and "UiNarrationCaptionCells(text)" in hooks,
        "live_ui_hooks.cpp: the IME overlay / narrator caption do not draw wide glyphs from the fallback fonts",
    )

    # --- apps report to the narrator --------------------------------------
    calc = code("kernel/apps/calculator.cpp")
    files = code("kernel/apps/files.cpp")
    notes = code("kernel/apps/notes.cpp")
    dispatch_key = calc[calc.find("void DispatchKey(char k)") :]
    dispatch_key = dispatch_key[: dispatch_key.find("\n}\n")]
    need(
        "UiNotifyWidgetValueChanged(" in calc and "ReportDisplayToNarrator();" in dispatch_key,
        "calculator.cpp: a key does not report the display to the narrator",
    )
    need("UiNotifyWidgetValueChanged(" in files, "files.cpp: the selected row is not reported to the narrator")
    for fn in ("FilesOnWheel(", "FilesFeedKey(", "FilesFeedChar(", "FilesMouseInput(", "FilesOnDoubleClick("):
        m = re.search(r"\n(?:bool|void) " + re.escape(fn) + r"[^)]*\)\n\{(.*?)\n\}\n", files, re.S)
        need(
            m is not None and "A11ySelectionScope a11y_scope;" in m.group(1),
            f"files.cpp: {fn[:-1]} does not report the selection to the narrator",
        )
    need(
        notes.count("ReportFindBarFocusToNarrator();") >= 4 and "UiNotifyWidgetFocused(" in notes,
        "notes.cpp: the find box does not report focus to the narrator",
    )

    if failures:
        for f in failures:
            print(f"FAIL: {f}")
        return 1
    print(f"PASS: a11y / shortcut wiring contract ({len(rows)} shortcut rows)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
