#!/usr/bin/env python3
"""Contract: the required boot gate needs the PE-compat summary and fails failed>0.

WHY
    PeCompatReportTask (kernel/proc/ring3_smoke.cpp) prints
    "[pe-compat-smoke] passed=N failed=M skipped=K" and the per-row
    "[pe-compat-smoke] fail name=" lines only once every battery row has a
    verdict, waiting up to kCeilingTicks (10 minutes) for a row that hangs.
    tools/test/ctest-boot-smoke.sh observes the boot for 600 s and then kills
    QEMU, so a hung Always row would hold back the summary and every fail
    line past the window and the gate would pass on silence.

    The gate therefore (a) lists the summary in expected[] (a missing summary
    takes the timeout/SKIP tier, which the required gate turns into a
    failure), (b) grades failed>0 as a forbidden hit through
    pe_compat_summary_verdict (tools/test/pe-compat-gate.sh), and (c) this
    test runs that function against synthetic logs.
"""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "tools/test/pe-compat-gate.sh"
SMOKE = (ROOT / "tools/test/ctest-boot-smoke.sh").read_text(encoding="utf-8")
RING3 = (ROOT / "kernel/proc/ring3_smoke.cpp").read_text(encoding="utf-8")


def verdict(log_text: str) -> str:
    with tempfile.TemporaryDirectory() as d:
        log = Path(d) / "serial.log"
        log.write_bytes(log_text.encode())
        out = subprocess.run(
            ["bash", "-c", f'set -eo pipefail; source "{GATE.as_posix()}"; pe_compat_summary_verdict "$1"', "x",
             log.as_posix()],
            capture_output=True, text=True, check=True)
        return out.stdout.strip()


BOOT = "[boot] DuetOS build flavor: x\r\n[pe-compat-smoke] battery complete\r\n"


class SyntheticLogs(unittest.TestCase):
    def test_clean_summary_passes(self) -> None:
        self.assertEqual(verdict(BOOT + "[pe-compat-smoke] passed=5 failed=0 skipped=3\r\n"), "ok")

    def test_failed_one_is_flagged(self) -> None:
        log = BOOT + "[pe-compat-smoke] passed=4 failed=1 skipped=3\r\n[pe-compat-smoke] fail name=ring3-x why=reported\r\n"
        self.assertEqual(verdict(log), "failed=1")

    def test_failed_without_fail_lines_is_still_flagged(self) -> None:
        self.assertEqual(verdict(BOOT + "[pe-compat-smoke] passed=4 failed=2 skipped=0\r\n"), "failed=2")

    def test_missing_summary_is_reported(self) -> None:
        self.assertEqual(verdict(BOOT), "missing")
        self.assertEqual(verdict(""), "missing")

    def test_last_summary_wins(self) -> None:
        log = "[pe-compat-smoke] passed=1 failed=1 skipped=0\r\n[pe-compat-smoke] passed=2 failed=0 skipped=0\r\n"
        self.assertEqual(verdict(log), "ok")


class Wiring(unittest.TestCase):
    def test_summary_is_required(self) -> None:
        expected = SMOKE[SMOKE.index("expected=(") : SMOKE.index("\n)\n", SMOKE.index("expected=("))]
        self.assertIn("'[pe-compat-smoke] passed='", expected)

    def test_failed_count_is_forbidden(self) -> None:
        self.assertIn('source "${REPO_ROOT}/tools/test/pe-compat-gate.sh"', SMOKE)
        self.assertIn('pe_compat_summary_verdict "${SERIAL_LOG}"', SMOKE)
        self.assertIn('== failed=*', SMOKE)

    def test_kernel_still_prints_the_summary_shape(self) -> None:
        for frag in ('"[pe-compat-smoke] passed="', '" failed="', '" skipped="'):
            self.assertIn(frag, RING3)


if __name__ == "__main__":
    unittest.main()
