#!/usr/bin/env python3
"""A toast is raised under the compositor lock (drivers/video/notify.h).

The toast text and its history are plain data that the UI ticker reads under
that lock. This finds the pattern that broke the rule: a NotifyShow* call after
a CompositorUnlock() of the same or an enclosing block. A block that unlocks
and leaves does not affect the code after it. A call with no lock call before
it in its function is left to the caller's contract and is not judged.
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
TOKEN = re.compile(
    r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'"
    r"|\bCompositorLock\(\);|\bCompositorUnlock\(\);|\bNotifyShow(?:Kind|For|KindFor)?\(|[{}]",
    re.S,
)


def unlocked_toasts(text):
    """Return (toast calls seen, lines of those made after the unlock)."""
    seen = 0
    bad = []
    stack = []
    unlocked = False
    for m in TOKEN.finditer(text):
        tok = m.group(0)
        if tok == "{":
            stack.append(unlocked)
        elif tok == "}":
            unlocked = stack.pop() if stack else False
        elif tok.startswith("CompositorLock"):
            unlocked = False
        elif tok.startswith("CompositorUnlock"):
            unlocked = True
        elif tok.startswith("NotifyShow"):
            seen += 1
            if unlocked:
                bad.append(text.count("\n", 0, m.start()) + 1)
    return seen, bad


def self_check():
    good = "void f() { CompositorLock(); if (x) { CompositorUnlock(); return; } NotifyShow(a); CompositorUnlock(); }"
    after = "void f() { CompositorLock(); CompositorUnlock(); if (x) { NotifyShow(a); } }"
    assert unlocked_toasts(good) == (1, [])
    assert unlocked_toasts(after) == (1, [1])


def main():
    self_check()
    total = 0
    failures = []
    for path in sorted((ROOT / "kernel").rglob("*.cpp")):
        text = path.read_text(encoding="utf-8")
        if "NotifyShow" not in text:
            continue
        seen, bad = unlocked_toasts(text)
        total += seen
        failures += [f"{path.relative_to(ROOT).as_posix()}:{line}" for line in bad]
    if total < 50:
        print(f"FAIL: only {total} toast calls found; the scan no longer matches the code")
        return 1
    for where in failures:
        print(f"FAIL: {where}: toast raised after CompositorUnlock()")
    print(f"toast calls checked: {total}, without the lock: {len(failures)}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
