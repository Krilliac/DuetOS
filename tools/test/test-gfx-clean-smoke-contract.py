#!/usr/bin/env python3
"""Contract for the gfx-clean smoke: its commands, their gates and its verdict.

WHY
    tools/test/gfx-frames-clean-smoke.sh drives the kernel serial shell.
    COM1 is never an admin line (ShellLineIsAdmin) and bare `gfx` is
    RequireAdmin("GFX")-gated, so both commands the smoke sends must be
    dispatched before that gate. The ui-ticker composes only when something
    changed, so the smoke cannot wait for an unchanged recompose: it asks
    for one with `gfx recompose` and reads a ticker pass counter. Also,
    `RC=$?` after a `python3 - <<PY` heredoc never ran under `set -e`, so
    both smoke scripts must capture with `|| RC=$?`.

CHECKS
    (a) the script sends `gfx stats` and `gfx recompose`, nothing else of `gfx`
    (b) shell_dispatch.cpp's gfx arm handles "stats" and "recompose" BEFORE RequireAdmin("GFX")
    (c) the literals the script parses exist in kernel/shell/*.cpp
    (d) `gfx recompose` is bounded, refuses the login gate, and prints nothing under CompositorLock
    (e) UiTickerTask counts its passes
    (f) gfx-frames-clean-smoke.sh and desktop-frame-diff.sh use `|| RC=$?`
    (g) the script's verdict() (executed here) passes a healthy run and fails each failure mode
    (h) both scripts default to the debug preset: a release kernel refuses autologin=1
    (i) and to a boot timeout that the debug kernel fits under TCG
    (j) the script's driver (executed here against a fake COM1) names the login gate
        and reads a reply that kernel log records have cut in two
"""

from __future__ import annotations

import contextlib
import io
import re
import sys
import tempfile
import threading  # noqa: F401 - loaded before run_driver swaps `time` out from under it
import time
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# Healthy run: 8 recomposes of which 7 elided; 65 s idle, 55 ticker passes, 50 composes.
HEALTHY = {"burst": 8, "re_composed": 8, "re_clean": 7, "re_full": 0,
           "idle": 65, "elapsed": 66.0, "passes": 55, "composed": 50, "full": 0}
# failure mode -> (changed numbers, text the message must carry)
BROKEN = {
    "content diff off": ({"re_clean": 0, "re_full": 8}, "content diff"),
    "nothing elided": ({"re_clean": 0}, "content diff"),
    "no compose on demand": ({"re_composed": 0, "re_clean": 0}, "did not compose"),
    "ticker stopped": ({"passes": 0, "composed": 0}, "ui-ticker"),
    "frozen": ({"composed": 0}, "frozen"),
    "compose per slice": ({"composed": 220}, "needless"),
    "compose too fast": ({"passes": 220, "composed": 200}, "once a second"),
    "full frame": ({"full": 1}, "full frame"),
}


def check_verdict(script: str) -> list[str]:
    found = re.search(r"^# --- verdict begin\n(.*?)^# --- verdict end$", script, re.M | re.S)
    if not found:
        return ["gfx-frames-clean-smoke.sh has no '# --- verdict begin/end' block"]
    scope: dict = {}
    exec(compile(found.group(1), "verdict", "exec"), scope)  # noqa: S102 - our own tracked script
    errs = []
    got = scope["verdict"](**HEALTHY)
    if got:
        errs.append(f"verdict() fails a healthy run: {got}")
    for name, (change, needle) in BROKEN.items():
        got = scope["verdict"](**{**HEALTHY, **change})
        if not any(needle in msg for msg in got):
            errs.append(f"verdict() does not name the failure '{name}' (want {needle!r}, got {got})")
    return errs


class FakeCom1:
    """The smoke driver's `socket` and `time`: a scripted COM1 and a virtual clock."""

    AF_UNIX = SOCK_STREAM = 0

    def __init__(self, boot: str, answer):
        self.pending = [boot.encode("utf-8")]
        self.answer = answer
        self.now = 0.0
        self.closed = False

    def socket(self, *_args):
        return self

    def connect(self, _path):
        pass

    def sendall(self, data: bytes):
        reply = self.answer(data.decode("ascii").strip())
        if reply:
            self.pending.append(reply.encode("utf-8"))

    def recv(self, _size):
        while not self.pending:
            if self.closed:
                return b""
            time.sleep(0.002)
        return self.pending.pop(0)

    def clock(self):
        return self.now

    def sleep(self, secs):
        self.now += secs
        time.sleep(0.01)  # let the driver's reader thread run


def run_driver(script: str, boot: str, answer) -> tuple[int, str]:
    """Execute the script's python heredoc against a FakeCom1; return (exit code, stdout)."""
    found = re.search(r"<<'PY'[^\n]*\n(.*?)^PY$", script, re.M | re.S)
    if not found:
        return -1, "no python heredoc"
    fake = FakeCom1(boot, answer)
    fakes = {"socket": fake, "time": types.SimpleNamespace(time=fake.clock, sleep=fake.sleep)}
    saved = {name: sys.modules.get(name) for name in fakes}
    saved_argv = sys.argv
    scope: dict = {}
    out = io.StringIO()
    code = 0
    with tempfile.TemporaryDirectory() as tmp:
        sys.modules.update(fakes)
        sys.argv = ["-", "com1", str(Path(tmp) / "serial.log"), "480", "65"]
        try:
            with contextlib.redirect_stdout(out):
                exec(compile(found.group(1), "driver", "exec"), scope)  # noqa: S102 - our own tracked script
        except SystemExit as e:
            code = int(e.code or 0)
        finally:
            fake.closed = True
            sys.argv = saved_argv
            for name, mod in saved.items():
                sys.modules[name] = mod
            if "t" in scope:
                scope["t"].join(timeout=5)
            if "logf" in scope:
                scope["logf"].close()
    return code, out.getvalue()


BRINGUP = "[t=90000.000ms] [I] boot : bringup-complete\r\n"


def record(n: int) -> str:
    return f"[t=19185{n}.496ms] [I] cap-audit : sample {n}\r\n"


def check_driver(script: str) -> list[str]:
    errs = []

    # autologin not honoured: COM1 types into the login form, no command ever runs.
    code, out = run_driver(script, "[boot] login gate up\r\n" + BRINGUP, lambda _line: None)
    if code != 4 or "login screen" not in out:
        errs.append(f"driver does not name the login gate (exit {code}): {out.strip()[:200]!r}")

    # Every reply is cut by log records, inside a line and inside a number.
    stats = iter([(100, 200), (150, 255)])

    def answer(line: str):
        if line.startswith("gfx recompose"):
            return ("gfx: recompose: composed=8" + record(1) + record(2) + " clean=7 partial=1"
                    + "[2026-12-21T17:00:00Z] " + record(3) + " full=0\r\n")
        if line != "gfx stats":
            return None
        composed, passes = next(stats, (150, 255))
        text = str(passes)
        return (f"  frames composed:   {composed}" + record(4) + "\r\n"
                + f"  frames presented:  {composed - 5}  (clean=5 partial={composed - 6} full=1)\r\n"
                + f"  ui-ticker passes:  {text[:1]}" + record(5) + f"{text[1:]}\r\n")

    code, out = run_driver(script, "[boot] autologin=1 -- skipping login gate\r\n" + BRINGUP, answer)
    if code != 0 or "composed +50" not in out or "passes +55" not in out:
        errs.append(f"driver does not read replies split by log records (exit {code}): {out.strip()[:300]!r}")
    return errs


def check(root: Path) -> list[str]:
    errs: list[str] = []
    script = (root / "tools/test/gfx-frames-clean-smoke.sh").read_text(encoding="utf-8")
    sent = set(re.findall(r'command\("(gfx(?: [a-z]+)?)', script))
    if sent != {"gfx stats", "gfx recompose"}:
        errs.append(f"gfx-frames-clean-smoke.sh must send `gfx stats` and `gfx recompose`, sends {sorted(sent)}")

    if "motion=off" not in script:
        errs.append("gfx-frames-clean-smoke.sh must boot with motion=off (an animated wallpaper composes on its own)")
    if "theme=classic" not in script:
        errs.append("gfx-frames-clean-smoke.sh must boot with theme=classic (live readouts change between composes)")

    disp = (root / "kernel/shell/shell_dispatch.cpp").read_text(encoding="utf-8")
    start = disp.find('StrEq(cmd, "gfx")')
    if start < 0:
        errs.append('shell_dispatch.cpp has no StrEq(cmd, "gfx") arm')
    else:
        arm = disp[start:start + 1200]
        admin = arm.find('RequireAdmin("GFX")')
        for sub in ("stats", "recompose"):
            at = arm.find(f'StrEq(argv[1], "{sub}")')
            if at < 0 or admin < 0 or at > admin:
                errs.append(f'gfx arm must test argv[1] == "{sub}" before RequireAdmin("GFX")')

    shell_src = "".join(p.read_text(encoding="utf-8", errors="replace")
                        for p in sorted((root / "kernel/shell").glob("*.cpp")))
    for lit in ("frames composed:", "clean=", "ui-ticker passes:", "recompose: composed="):
        if lit not in shell_src:
            errs.append(f"kernel/shell/*.cpp no longer prints {lit!r}")

    display = (root / "kernel/shell/shell_display.cpp").read_text(encoding="utf-8")
    body = re.search(r"^void GfxRecompose\(.*?^}", display, re.M | re.S)
    if not body:
        errs.append("shell_display.cpp has no GfxRecompose()")
    else:
        text = body.group(0)
        if "kGfxRecomposeMax = 16" not in display or "n > kGfxRecomposeMax" not in text:
            errs.append("GfxRecompose must bound its count to 16")
        if "LoginIsActive()" not in text:
            errs.append("GfxRecompose must refuse while the login gate is up (COM1 is unauthenticated)")
        held = text[text.find("CompositorLock();"):text.find("CompositorUnlock();")]
        if not held or "ConsoleWrite" in held:
            errs.append("GfxRecompose must take CompositorLock and print nothing while holding it")

    ticker = (root / "kernel/core/boot_tasks.cpp").read_text(encoding="utf-8")
    at = ticker.find("void UiTickerTask(")
    if at < 0 or "RenderStatsOnUiTickerPass()" not in ticker[at:at + 12000]:
        errs.append("UiTickerTask must count its passes (RenderStatsOnUiTickerPass)")

    for rel in ("tools/test/gfx-frames-clean-smoke.sh", "tools/test/desktop-frame-diff.sh"):
        text = (root / rel).read_text(encoding="utf-8")
        if "|| RC=$?" not in text:
            errs.append(f"{rel}: heredoc python must be captured with `|| RC=$?`")
        if re.search(r"^RC=\$\?$", text, re.M):
            errs.append(f"{rel}: bare `RC=$?` after a set -e heredoc never runs")
        if 'PRESET="${DUETOS_PRESET:-x86_64-debug}"' not in text:
            errs.append(f"{rel}: must default to x86_64-debug (release kernels refuse autologin=1)")
        timeout = re.search(r'^BOOT_TIMEOUT="\$\{DUETOS_BOOT_TIMEOUT:-(\d+)\}"$', text, re.M)
        if not timeout or int(timeout.group(1)) < 480:
            errs.append(f"{rel}: DUETOS_BOOT_TIMEOUT must default to 480 or more (debug kernel under TCG)")

    bringup = (root / "kernel/core/boot_bringup.cpp").read_text(encoding="utf-8")
    if r'SerialWrite("[boot] login gate up\n")' not in bringup:
        errs.append("boot_bringup.cpp no longer writes the '[boot] login gate up' sentinel the smoke reads")
    return errs + check_verdict(script) + check_driver(script)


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
