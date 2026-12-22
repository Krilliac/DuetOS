#!/usr/bin/env python3
"""Contract: a ring-3 process cannot take the foreground without the right.

WHY
    "Active window" decides who receives keystrokes and passes the mouse
    capture gate. SYS_WIN_SET_ACTIVE and window creation (WindowRegister marks
    every new window active) used to write it directly, so any process could
    steal the keyboard. Activation from a syscall TU must go through
    CallerMayActivateLocked (owner of the active window, kCapInput, or a
    one-shot Process::foreground_grant); a refused create restores the previous
    active window and demotes the new one; a refused show still shows the
    window without activating it. Every compositor activator reachable from a
    syscall TU is on the forbidden list below.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ACTIVATORS = re.compile(r"\b(WindowRaise|WindowCycleActive)\s*\(")


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def functions(text: str):
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        if (lines[i] and not lines[i][0].isspace() and lines[i][0] not in "#}/{" and lines[i].rstrip().endswith(")")
                and i + 1 < len(lines) and lines[i + 1] == "{"):
            j = i + 1
            while j < len(lines) and lines[j] != "}":
                j += 1
            yield lines[i], "\n".join(lines[i:j + 1])
            i = j
        i += 1


def strip_comments(body: str) -> str:
    return "\n".join(l for l in body.split("\n") if not re.match(r"^\s*(//|\*|/\*)", l))


def main() -> int:
    errors: list[str] = []
    ws = read("kernel/subsystems/win32/window_syscall.cpp")
    funcs = {sig: body for sig, body in functions(ws)}

    if "bool CallerMayActivateLocked(" not in ws:
        errors.append("window_syscall.cpp: CallerMayActivateLocked is missing")
    for sig, body in funcs.items():
        code = strip_comments(body)
        if ACTIVATORS.search(code) and "CallerMayActivateLocked(" not in code:
            errors.append(f"window_syscall.cpp: {sig.strip()} activates without CallerMayActivateLocked")

    def func(name: str) -> str:
        for sig, body in funcs.items():
            if re.search(r"\b" + name + r"\(", sig):
                return strip_comments(body)
        errors.append(f"window_syscall.cpp: {name} not found")
        return ""

    create = func("DoWinCreate")
    if "WindowRestoreActive(" not in create or "CallerMayActivateLocked(" not in create:
        errors.append("DoWinCreate must gate the creator's activation and WindowRestoreActive a refused one")
    if "WindowDemoteBelowActive(" not in create:
        errors.append("DoWinCreate must demote a refused creator's window below the active one")
    reg, gate = create.find("WindowRegister("), create.find("CallerMayActivateLocked(")
    if reg < 0 or gate < 0 or gate < reg or create.find("WindowSetOwner(") > gate:
        errors.append("DoWinCreate must spend the foreground grant only after WindowRegister and WindowSetOwner succeed")
    if "WindowShowNoActivateLocked(" not in func("DoWinShow"):
        errors.append("DoWinShow must show without activating when the foreground is refused")
    if "CallerMayActivateLocked(" not in func("DoWinSetActive"):
        errors.append("DoWinSetActive must call CallerMayActivateLocked")

    sf = func("DoWinSetFocus")
    if "ForegroundActivationAllowed(" not in sf or "kCapInput" not in sf:
        errors.append("DoWinSetFocus must gate focus on the foreground lock (active-window owner or kCapInput)")
    tp = func("DoWinTrackPopup")
    if "WindowGetFocus()" in tp:
        errors.append("DoWinTrackPopup must admit only WindowActive()==owner, not focus")

    # No other syscall-reachable TU may call an activator directly.
    tus = sorted((ROOT / "kernel" / "subsystems").rglob("*.cpp")) + sorted((ROOT / "kernel" / "syscall").glob("*.cpp"))
    for path in tus:
        if path.name == "window_syscall.cpp":
            continue
        for n, line in enumerate(path.read_text(encoding="utf-8", errors="replace").split("\n"), 1):
            if ACTIVATORS.search(line) and not re.match(r"^\s*(//|\*)", line):
                errors.append(f"{path.relative_to(ROOT)}:{n}: syscall TU activates a window directly")

    pc = read("kernel/proc/process.cpp")
    if "foreground_grant" not in pc or "ProcessConsumeForegroundGrant" not in pc:
        errors.append("process.cpp: foreground_grant / ProcessConsumeForegroundGrant missing")
    if "ForegroundGrantFresh" not in pc or "foreground_grant_epoch" not in pc:
        errors.append("process.cpp: the foreground grant must expire on user input (ForegroundGrantFresh / epoch)")
    bt = read("kernel/core/boot_tasks.cpp")
    if not re.search(r"BrokerKbdReaderPumpDeferred\(\)\)\s*(?:\{[^{}]*)?\bcontinue;.{0,600}?KeyEventVoidsForegroundGrant\(ev\.is_release, ev\.code != kKeyNone\)\)\s*duetos::core::ProcessNoteUserInput\(", bt, re.S):
        errors.append("boot_tasks.cpp: the keyboard router must bump the input epoch on real presses only, after the broker pump check")
    if bt.count("ProcessNoteUserInput(") < 2:
        errors.append("boot_tasks.cpp: keyboard and mouse-press routers must call ProcessNoteUserInput")
    wg = read("kernel/drivers/video/widget.cpp")
    if "no_focus_fallback" not in wg or "WindowForegroundLockSelfTest" not in wg:
        errors.append("widget.cpp: refused windows must be excluded from focus fallbacks and self-tested")
    if not (ROOT / "kernel/subsystems/win32/foreground_policy.h").exists():
        errors.append("foreground_policy.h is missing")

    if errors:
        for e in errors:
            print("FAIL:", e)
        return 1
    print("test-win32-foreground-contract: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
