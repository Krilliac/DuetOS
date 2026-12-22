#!/usr/bin/env python3
"""Contract: what DesktopCompose paints over the windows is on the list that
decides who gets the pointer and the keys, and in the same order.

WHY
    A surface that is painted over the desktop and is not in
    kernel/drivers/video/overlay_surfaces.h is seen but not asked: a press on
    it goes to whatever it hides. Four reviews in a row found one more of
    them (the on-screen keyboard over the start menu, the network panel over
    a close box, the top strip's drop-down over a popup, the toast). The
    table test (tests/host/test_overlay_input_order.cpp) can only try what is
    on the list; this script holds the list to the painter.

WHAT
    From DesktopCompose (widget.cpp) and MenuRedraw (menu.cpp), every call
    after WindowDrawAllOrdered that paints must be a surface or a "glass"
    entry of overlay_surfaces.h, or be named below with a reason. The
    surfaces must come in the order of the list, and every surface of the
    list must be painted somewhere this script looks.

USAGE
    python3 tools/test/test-overlay-paint-order-contract.py [--root DIR]

EXIT
    0 every check holds, 1 otherwise (each failure is printed).
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

# Calls after the windows that put nothing on the screen.
NOT_PAINT = {
    "MenuRedraw": "walked into, see WALK",
    "DialogIsActive": "query",
    "DndIsActive": "query",
    "WindowIsVisible": "query",
    "WindowActive": "query",
    "FramebufferGet": "query",
    "FramebufferAvailable": "query",
    "FramebufferEndCompose": "ends the frame",
    "FramebufferPresent": "shows the frame",
    "ThemeCurrent": "query",
    "TimerTicks": "query",
    "MenuIsOpen": "query",
    "LoadDepth": "query",
    "BindMenuOnce": "wiring",
    "AeroGlassTokensForTheme": "query",
    "ThemeCurrentId": "query",
    "AeroStartMenuIsOpen": "query",
    "ResolvePaint": "query",
    "WindowValid": "query",
    "CaretBlinkVisibleAt": "query",
    "WindowGetClientRect": "query",
    "ClipRectToBoundsU32": "arithmetic",
    "TaskbarGetDock": "query",
    "TaskbarHeight": "query",
    "OskPanelRect": "query",
}
# Painted by a surface or by another file, not by DesktopCompose itself.
ELSEWHERE = {
    "DrawAeroHoverPreviewCard": ("kernel/drivers/video/taskbar.cpp", "void DrawAeroTaskbar("),
    "PaintGuiPrompt": ("kernel/security/broker.cpp", "void PaintGuiPromptThunk("),
    "DrawModal": ("kernel/security/guard.cpp", None),
}
WALK = {"MenuRedraw": ("kernel/drivers/video/menu.cpp", "void MenuRedraw(")}
KEYWORDS = {"if", "for", "while", "switch", "return", "sizeof", "static_cast", "defined"}


def strip(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return re.sub(r"//[^\n]*", "", src)


def body(src: str, sig: str) -> str:
    m = re.search(r"^" + re.escape(sig) + r"[^;{]*\{", src, re.M)
    if m is None:
        return ""
    depth, i = 1, m.end()
    while i < len(src) and depth:
        depth += {"{": 1, "}": -1}.get(src[i], 0)
        i += 1
    return src[m.end() : i - 1]


def calls(text: str) -> list[str]:
    text = re.sub(r'"(?:\\.|[^"\\])*"', '""', text)
    return [n for n in re.findall(r"(?<![\w.>])(?:\w+::)*([A-Za-z_]\w*)\s*\(", text) if n not in KEYWORDS]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    root = ap.parse_args().root
    fails: list[str] = []

    def read(rel: str) -> str:
        return strip((root / rel).read_text(encoding="utf-8"))

    raw = (root / "kernel/drivers/video/overlay_surfaces.h").read_text(encoding="utf-8")
    surf_text, _, glass_text = raw.partition("#define DUETOS_OVERLAY_GLASS(X)")
    surfaces = re.findall(r"^\s*X\((\w+),\s*(\w+),", surf_text, re.M)
    glass = set(re.findall(r"^\s*X\((\w+),\s*\"", glass_text, re.M))
    painters = [p for _, p in surfaces]
    # A check that found nothing to look at is not a check that passed.
    if len(surfaces) < 20 or len(glass) < 5:
        fails.append(f"overlay_surfaces.h: only {len(surfaces)} surfaces and {len(glass)} glass entries were found")

    compose = body(read("kernel/drivers/video/widget.cpp"), "void DesktopCompose(")
    start = compose.find("WindowDrawAllOrdered(")
    if start < 0:
        fails.append("widget.cpp: DesktopCompose does not call WindowDrawAllOrdered (check ran on nothing)")
        start = 0

    seq: list[str] = []
    for name in calls(compose[start:]):
        if name in WALK:
            inner = calls(body(read(WALK[name][0]), WALK[name][1]))
            if not inner:
                fails.append(f"{WALK[name][0]}: {name} was not found (check ran on nothing)")
            seq += inner
        else:
            seq.append(name)

    known = set(painters) | glass | set(NOT_PAINT)
    for name in dict.fromkeys(seq):
        if name not in known:
            fails.append(
                f"DesktopCompose reaches {name}() after the windows and overlay_surfaces.h does not name it: "
                "a surface needs a row (who gets a press on it?), a mark nobody can press a glass entry; "
                "a call that paints nothing goes into NOT_PAINT here"
            )

    # The text caret is a bar whose place and size a program chooses: over an
    # overlay it could black out the words of a question or a button's label.
    # It belongs to the window layer, so it is painted before every overlay.
    caret = compose.find("g_caret.visible")
    overlays = [m.start() for p in painters[1:] for m in re.finditer(r"\b" + p + r"\(", compose[start:])]
    if caret < start or not overlays:
        fails.append("widget.cpp: DesktopCompose paints no caret after the windows (check ran on nothing)")
    elif caret - start > min(overlays):
        fails.append("DesktopCompose paints the text caret over an overlay: a program controls where it is")

    # Text mode is a composed frame. Painted straight onto the screen, the next
    # desktop frame does not know that its pixels are gone and leaves the
    # console wherever the desktop has not changed since.
    tty = calls(compose[compose.find("DisplayMode::Tty") : compose.find("return;", compose.find("DisplayMode::Tty"))])
    if not {"FramebufferBeginCompose", "ConsoleRedraw", "FramebufferEndCompose"} <= set(tty) or not (
        tty.index("FramebufferBeginCompose") < tty.index("ConsoleRedraw") < tty.index("FramebufferEndCompose")
    ):
        fails.append("DesktopCompose paints text mode outside a composed frame: the desktop does not come back whole")

    # Whole-screen surfaces are painted before the windows, instead of them.
    names = [n for n, _ in surfaces]
    first_screen = names.index("Tty") if "Tty" in names else len(names)
    before = calls(compose[:start])
    last = -1
    for i, (name, painter) in enumerate(surfaces):
        if painter in ELSEWHERE:
            rel, sig = ELSEWHERE[painter]
            src = read(rel)
            if not re.search(r"\b" + painter + r"\(", body(src, sig) if sig else src):
                fails.append(f"{rel}: {painter}, the painter of {name}, is not called")
            continue
        where = before if i >= first_screen else seq
        if painter not in where:
            fails.append(f"DesktopCompose does not paint {name} ({painter})")
            continue
        if i < first_screen:
            # OskPaint has two places: over the dim layer while a dialog is up.
            at = where.index(painter)
            if at < last:
                fails.append(f"{name} is painted before the surface above it in overlay_surfaces.h")
            last = at

    for f in fails:
        print("FAIL:", f)
    print(f"[overlay-paint-order] {len(surfaces)} surfaces, {len(glass)} glass, {len(seq)} calls: " + ("FAIL" if fails else "PASS"))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
