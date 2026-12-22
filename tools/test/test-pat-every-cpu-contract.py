#!/usr/bin/env python3
"""Contract: every CPU gets the boot CPU's IA32_PAT, at bring-up and after S3.

WHY
    The framebuffer is mapped write-combining through PAT slot 6, which only
    means write-combining on a CPU whose IA32_PAT says so. The slot is
    programmed before the APs start, so the broadcast reached the boot CPU
    alone, and S3 clears it there too. Every other CPU painted the screen
    uncached, and the same page had two memory types.

    The boot self-test ([pat-selftest]) compares the real MSRs. This test keeps
    the three calls it depends on in place: the CPUHP step for APs, the S3
    resume of the boot CPU, and the self-test itself after SmpStartAps.
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def code(rel: str) -> str:
    return re.sub(r"//[^\n]*", "", (ROOT / rel).read_text(encoding="utf-8"))


def fn_body(src: str, signature: str) -> str:
    start = src.index(signature)
    return src[start : src.index("\n}", start) + 2]


class PatOnEveryCpu(unittest.TestCase):
    def test_ap_bringup_installs_a_pat_step(self) -> None:
        smp = code("kernel/arch/x86_64/smp.cpp")
        body = fn_body(smp, "void SmpCpuhpRegister()")
        m = re.search(r"CpuhpInstall\(CpuhpState::StartingPat,\s*\"pat\",\s*&(\w+),", body)
        self.assertIsNotNone(m, "no CPUHP step programs IA32_PAT on an AP")
        self.assertIn("PatApplyToThisCpu(", fn_body(smp, f"Result<void> {m.group(1)}("))

    def test_pat_step_runs_after_the_idt_is_loaded(self) -> None:
        # The safe MSR access recovers from a #GP, so it needs this CPU's IDT.
        states = dict(re.findall(r"\b(Starting\w+) = (\d+)", code("kernel/cpu/cpuhp.h")))
        self.assertIn("StartingPat", states)
        self.assertGreater(int(states["StartingPat"]), int(states["StartingIdt"]))

    def test_s3_resume_programs_the_boot_cpu(self) -> None:
        self.assertIn("PatApplyToThisCpu(", fn_body(code("kernel/power/suspend.cpp"), "void ResumePlatform()"))

    def test_self_test_runs_after_the_aps_are_up(self) -> None:
        main = code("kernel/core/main.cpp")
        self.assertLess(main.index("SmpStartAps();"), main.index("PatSelfTest()"))


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)
