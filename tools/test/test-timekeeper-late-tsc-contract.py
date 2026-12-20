#!/usr/bin/env python3
"""Contract: timekeeping boot and suspend wiring (lane L21a).

WHY
    - A box with no HPET, no PM timer and no CPUID/hypervisor TSC rate left
      TimekeeperInit with no clocksource; the PIT-measured rate from the timer
      bring-up must be adopted after arch::TimerInit.
    - CLOCK_BOOTTIME counts S3 sleep only if the RTC is sampled before the
      SLP_TYP write (TimekeeperSuspend) and the vDSO page is re-anchored after
      the timekeeper rebase.
    - An S0ix RTC wake needs the CMOS alarm armed around the RunCycle call.

Each pin also runs against mutated sources that must FAIL.

USAGE
    python3 tools/test/test-timekeeper-late-tsc-contract.py
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

BOOT = "kernel/core/boot_bringup.cpp"
SUSPEND = "kernel/power/suspend.cpp"


def code_only(source: str) -> str:
    pattern = re.compile(
        r"//[^\n]*|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\])*\"|(?<![0-9A-Za-z_])'(?:\\.|[^'\\])'",
        re.MULTILINE,
    )
    return pattern.sub(" ", source)


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def function_body(src: str, signature: str) -> str:
    match = re.search(signature + r"\s*\{", src)
    if match is None:
        return ""
    depth = 1
    pos = match.end()
    start = pos
    while pos < len(src) and depth:
        depth += {"{": 1, "}": -1}.get(src[pos], 0)
        pos += 1
    return src[start:pos]


def first(pattern: str, text: str, flags: int = re.M) -> int:
    m = re.search(pattern, text, flags)
    return m.start() if m else -1


def check_boot(src: str) -> list[str]:
    code = code_only(src)
    errs = []
    timer = first(r"^\s*(?:duetos::time::|time::)TimerInit\(\);", code)
    adopt = first(r"\bTimekeeperAdoptLateTscRate\s*\(", code)
    nmi_rel = first(r"\bNmiWatchdogInit\s*\(", code[timer:]) if timer >= 0 else -1
    nmi = timer + nmi_rel if nmi_rel >= 0 else -1
    if timer < 0:
        errs.append("no time::TimerInit() call found")
    if adopt < 0:
        errs.append("boot_bringup never calls TimekeeperAdoptLateTscRate")
    elif timer >= 0 and adopt < timer:
        errs.append("TimekeeperAdoptLateTscRate is called before the timer bring-up")
    elif nmi >= 0 and adopt > nmi:
        errs.append("TimekeeperAdoptLateTscRate runs after the NMI watchdog arm")
    if adopt >= 0 and not re.search(r"TimerCalibSourceIsMeasured\s*\(\s*cal\.tsc_source", code):
        errs.append("the selected rate is not gated on TimerCalibSourceIsMeasured")
    if adopt >= 0 and not re.search(r"cal\.measured_tsc_hz", code):
        errs.append("the adopt path ignores the PIT/HPET/PM-measured rate (cal.measured_tsc_hz)")
    if adopt >= 0 and not re.search(r"TimekeeperAdoptLateTscRate\s*\([^;]*!=\s*0", code):
        errs.append("the adopt call is not gated on a nonzero measured rate")
    return errs


def check_suspend(src: str) -> list[str]:
    code = code_only(src)
    errs = []
    s3 = function_body(code, r"SuspendOutcome PowerSuspendToRam\s*\(\s*\)")
    snap = first(r"\btime::TimekeeperSuspend\s*\(", s3)
    enter = first(r"\bAcpiSuspendEnter\s*\(", s3)
    if snap < 0:
        errs.append("PowerSuspendToRam never calls time::TimekeeperSuspend")
    elif enter >= 0 and snap > enter:
        errs.append("time::TimekeeperSuspend runs after AcpiSuspendEnter")
    # The cli sits in an asm string literal, which code_only blanks: order the
    # vvar sample against the raw body (comments stripped by hand).
    s3_raw = re.sub(r"//[^\n]*", " ", function_body(src, r"SuspendOutcome PowerSuspendToRam\s*\(\s*\)"))
    cli = first(r"\bcli\b", s3_raw)
    vsample = first(r"\bmm::VvarSuspendSample\s*\(", s3_raw)
    enter_raw = first(r"\bAcpiSuspendEnter\s*\(", s3_raw)
    if vsample < 0:
        errs.append("PowerSuspendToRam never samples the vvar clock (VvarSuspendSample)")
    elif cli < 0 or vsample < cli or (enter_raw >= 0 and vsample > enter_raw):
        errs.append("VvarSuspendSample is not between the cli and AcpiSuspendEnter")
    plat = function_body(code, r"void ResumePlatform\s*\(\s*\)")
    hpet = first(r"\bHpetResume\s*\(", plat)
    vvar = first(r"\bmm::VvarResumeRebase\s*\(", plat)
    if vvar < 0:
        errs.append("ResumePlatform never re-anchors the vDSO page (VvarResumeRebase)")
    elif hpet >= 0 and vvar < hpet:
        errs.append("VvarResumeRebase runs before HpetResume (timekeeper not rebased yet)")
    return errs


def check_s0ix(src: str) -> list[str]:
    code = code_only(src)
    errs = []
    s0 = function_body(code, r"S0ixOutcome PowerEnterS0ix\s*\(\s*u32 wake_mask[^)]*\)")
    arm = first(r"\bRtcAlarmArmAfterSeconds\s*\(", s0)
    run = [m.start() for m in re.finditer(r"\bRunCycle\s*\(", s0)]
    disarm = first(r"\bRtcAlarmDisarm\s*\(", s0)
    if arm < 0:
        errs.append("PowerEnterS0ix never arms the RTC alarm")
    if disarm < 0:
        errs.append("PowerEnterS0ix never disarms the RTC alarm")
    if arm >= 0 and run and arm > run[-1]:
        errs.append("the RTC alarm is armed after the S0ix RunCycle")
    if disarm >= 0 and run and disarm < run[-1]:
        errs.append("the RTC alarm is disarmed before the S0ix RunCycle returns")
    return errs


class TimekeeperWiringContract(unittest.TestCase):
    def test_tree_passes(self) -> None:
        self.assertEqual(check_boot(read(BOOT)), [])
        self.assertEqual(check_suspend(read(SUSPEND)), [])
        self.assertEqual(check_s0ix(read(SUSPEND)), [])

    def test_mutants_are_caught(self) -> None:
        boot = read(BOOT)
        susp = read(SUSPEND)
        adopt_call = re.search(r"TimekeeperAdoptLateTscRate\(", boot)
        self.assertIsNotNone(adopt_call)
        mutants = [
            (check_boot, boot.replace("TimekeeperAdoptLateTscRate(", "TimekeeperAdoptLateTscRateX(")),
            (check_boot, boot.replace("TimerCalibSourceIsMeasured(cal.tsc_source)", "true")),
            (check_boot, boot.replace("cal.measured_tsc_hz", "cal.tsc_hz")),
            (check_boot, boot.replace("adopt_hz != 0ULL", "true")),
            (check_boot, boot.replace("    duetos::time::TimerInit();\n", "    duetos::time::TimerInitX();\n", 1)),
            (check_suspend, susp.replace("time::TimekeeperSuspend();", "")),
            (check_suspend, susp.replace("mm::VvarResumeRebase(", "mm::VvarResumeRebaseX(")),
            (check_suspend, susp.replace("mm::VvarSuspendSample();", "")),
            (check_suspend, susp.replace("    mm::VvarSuspendSample();\n", "").replace(
                "    time::TimekeeperSuspend();\n", "    time::TimekeeperSuspend();\n    mm::VvarSuspendSample();\n")),
            (check_s0ix, susp.replace("arch::RtcAlarmDisarm();", "")),
            (check_s0ix, susp.replace("arch::RtcAlarmArmAfterSeconds(", "arch::RtcAlarmArmAfterSecondsX(")),
        ]
        originals = {check_boot: boot, check_suspend: susp, check_s0ix: susp}
        for checker, mutated in mutants:
            with self.subTest(checker=checker.__name__):
                self.assertNotEqual(mutated, originals[checker])
                self.assertNotEqual(checker(mutated), [], "mutant was not caught")


if __name__ == "__main__":
    unittest.main()
