#!/usr/bin/env python3
"""Contract for the gfx-clean smoke: it must use a command COM1 may run.

WHY
    tools/test/gfx-frames-clean-smoke.sh drives the kernel serial shell.
    COM1 is never an admin line (ShellLineIsAdmin), and bare `gfx` was
    RequireAdmin("GFX")-gated, so the smoke exited 4 on every run. The
    read-only `gfx stats` arm is ungated. Also, `RC=$?` after a `python3 -
    <<PY` heredoc never ran under `set -e`, so the serial-log path line was
    lost on failure; both smoke scripts must capture with `|| RC=$?`.

CHECKS
    (a) the script sends `gfx stats`
    (b) shell_dispatch.cpp's gfx arm tests argv[1] == "stats" BEFORE RequireAdmin("GFX")
    (c) 'frames composed:' and 'clean=' literals exist in kernel/shell/*.cpp
    (d) gfx-frames-clean-smoke.sh and desktop-frame-diff.sh use `|| RC=$?`
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def check(root: Path) -> list[str]:
    errs: list[str] = []
    script = (root / "tools/test/gfx-frames-clean-smoke.sh").read_text(encoding="utf-8")
    sent = re.findall(r'sendall\(b"(gfx[^"]*?)\\n"\)', script)
    if sent != ["gfx stats"]:
        errs.append(f"gfx-frames-clean-smoke.sh must send exactly `gfx stats`, sends {sent}")

    if "motion=off" not in script:
        errs.append("gfx-frames-clean-smoke.sh must boot with motion=off (the animated wallpaper makes every idle recompose partial, never clean)")

    disp = (root / "kernel/shell/shell_dispatch.cpp").read_text(encoding="utf-8")
    start = disp.find('StrEq(cmd, "gfx")')
    if start < 0:
        errs.append('shell_dispatch.cpp has no StrEq(cmd, "gfx") arm')
    else:
        arm = disp[start:start + 1200]
        stats = arm.find('StrEq(argv[1], "stats")')
        admin = arm.find('RequireAdmin("GFX")')
        if stats < 0 or admin < 0 or stats > admin:
            errs.append('gfx arm must test argv[1] == "stats" before RequireAdmin("GFX")')

    shell_src = "".join(p.read_text(encoding="utf-8", errors="replace")
                        for p in sorted((root / "kernel/shell").glob("*.cpp")))
    for lit in ("frames composed:", "clean="):
        if lit not in shell_src:
            errs.append(f"kernel/shell/*.cpp no longer prints {lit!r}")

    for rel in ("tools/test/gfx-frames-clean-smoke.sh", "tools/test/desktop-frame-diff.sh"):
        text = (root / rel).read_text(encoding="utf-8")
        if "|| RC=$?" not in text:
            errs.append(f"{rel}: heredoc python must be captured with `|| RC=$?`")
        if re.search(r"^RC=\$\?$", text, re.M):
            errs.append(f"{rel}: bare `RC=$?` after a set -e heredoc never runs")
    return errs


def main() -> int:
    root = ROOT
    if len(sys.argv) == 3 and sys.argv[1] == "--root":
        root = Path(sys.argv[2])
    errs = check(root)
    for e in errs:
        print("FAIL: " + e)
    if errs:
        return 1
    print("gfx-clean-smoke contract: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
