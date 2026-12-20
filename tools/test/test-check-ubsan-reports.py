#!/usr/bin/env python3
"""Fixture test for tools/check-ubsan-reports.py (the x86_64-debug-san gate)."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

CHECKER = Path(__file__).resolve().parents[1] / "check-ubsan-reports.py"

CLEAN = """[boot] hello
[ubsan] self-test: synthesising one report via the runtime path
[ubsan] selftest-synthetic at ubsan-selftest:0x000000000000cafe:0x0000000000000001
[ubsan] self-test OK (runtime linked + counter advanced).
[ubsan] preset smoke: triggering signed-integer overflow on purpose
[ubsan] add-overflow at /w/src/kernel/diag/ubsan.cpp:0x0000000000000182:0x000000000000001c
[ubsan] preset smoke OK (compiler-emitted handler reached runtime).
"""


def run(text: str | None, *extra: str) -> subprocess.CompletedProcess:
    with tempfile.TemporaryDirectory() as td:
        log = Path(td) / "smoke.log"
        if text is not None:
            log.write_text(text, encoding="utf-8")
        return subprocess.run([sys.executable, str(CHECKER), str(log), *extra], capture_output=True, text=True)


def main() -> int:
    r = run(CLEAN)
    assert r.returncode == 0, (r.returncode, r.stdout, r.stderr)

    one = CLEAN + "[ubsan] sub-overflow at /w/src/kernel/mm/kheap.cpp:0x0000000000000444:0x0000000000000023\n"
    r = run(one)
    assert r.returncode == 1, (r.returncode, r.stdout, r.stderr)
    assert "sub-overflow kernel/mm/kheap.cpp:1092" in r.stdout, r.stdout
    assert run(one, "--max", "1").returncode == 0

    # Interleaved COM1 output: the anchor still counts even when the line does not parse.
    torn = CLEAN + "[ubsan] sub-overflow at [t=12.5ms] [I] sched : tick\n"
    r = run(torn)
    assert r.returncode == 1, (r.returncode, r.stdout, r.stderr)

    # Wild-loc and failed-preset lines are reports, not benign output.
    for bad in ("[ubsan] wild loc= 0x0 kind=add-overflow (handler arg corrupt; skipping deref)\n",
                "[ubsan] PRESET SMOKE FAILED: signed overflow did not trigger handler.\n"):
        assert run(CLEAN + bad).returncode == 1

    # No self-test line (runtime never ran) or no log at all is an error, never a clean pass.
    assert run("[boot] hello\n").returncode == 2
    assert run(None).returncode == 2
    print("test-check-ubsan-reports: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
