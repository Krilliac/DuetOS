#!/usr/bin/env python3
"""Contract: S0ix wake-capture production wiring (lane L21a).

WHY
    The host tests cover the pure helpers (AcpiSciRouteFixedEvents,
    S0ixDecodeWakeCause) but not who calls them. Reverting the wiring (the
    SCI handler going back to `g_pending.power_button |= pwrbtn`, or the
    deep-idle hook going back to a one-shot wait) leaves them green. Pins:
      - SciHandler routes through AcpiSciRouteFixedEvents and reads the
        capture flag only after taking g_sci_lock (no press lost between a
        drain and the route).
      - AcpiSciBeginWakeCapture publishes g_capture_rtc before RTC_EN is set;
        AcpiSciEndWakeCapture clears RTC_EN before it clears g_capture_rtc
        (a level SCI nobody acks would livelock the CPU).
      - PowerSuspendToRam starts a power-button wake capture before AcpiSuspendEnter
        and ends it on both the declined and resumed paths; End acks a latched
        PWRBTN_STS.
      - KernelDeepIdleHook runs Begin -> loop(take events, decode) -> End and
        caps its window at the published idle budget; PowerEnterS0ix
        publishes that budget before RunCycle.

Each pin also runs against mutated sources that must FAIL.

USAGE
    python3 tools/test/test-s0ix-wake-capture-contract.py
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

SCI = "kernel/acpi/acpi_sci.cpp"
S0IX = "kernel/power/s0ix_state.cpp"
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


def first(pattern: str, text: str) -> int:
    m = re.search(pattern, text)
    return m.start() if m else -1


def check_sci(src: str) -> list[str]:
    code = code_only(src)
    errs = []
    handler = function_body(code, r"void SciHandler\s*\(\s*\)")
    route = first(r"\bAcpiSciRouteFixedEvents\s*\(", handler)
    lock = first(r"SpinLockGuard\s+\w+\s*\(\s*g_sci_lock\s*\)", handler[: route if route >= 0 else len(handler)])
    load = first(r"__atomic_load_n\s*\(\s*&g_wake_capture_pwrbtn", handler)
    if route < 0:
        errs.append("SciHandler never calls AcpiSciRouteFixedEvents")
    elif lock < 0 or load < lock:
        errs.append("SciHandler reads g_wake_capture_pwrbtn before taking g_sci_lock")
    if load < 0:
        errs.append("SciHandler never reads g_wake_capture_pwrbtn")

    begin = function_body(code, r"void AcpiSciBeginWakeCapture\s*\([^)]*\)")
    store = first(r"__atomic_store_n\s*\(\s*&g_capture_rtc", begin)
    en_on = first(r"Outw\s*\(\s*g_pm1a_en[^;]*\|\s*kRtcBit", begin)
    if store < 0 or en_on < 0 or en_on < store:
        errs.append("AcpiSciBeginWakeCapture sets RTC_EN before publishing g_capture_rtc")

    end = function_body(code, r"SciWakeEvents AcpiSciEndWakeCapture\s*\(\s*\)")
    en_off = first(r"Outw\s*\(\s*g_pm1a_en[^;]*&\s*~kRtcBit", end)
    clr = first(r"__atomic_store_n\s*\(\s*&g_capture_rtc\s*,\s*false", end)
    if en_off < 0 or clr < 0 or clr < en_off:
        errs.append("AcpiSciEndWakeCapture clears g_capture_rtc before RTC_EN is off")
    if first(r"Inw\s*\(\s*g_pm1a_sts\s*\)\s*&\s*kPwrBtnBit", end) < 0 or first(r"Outw\s*\(\s*g_pm1a_sts\s*,\s*kPwrBtnBit", end) < 0:
        errs.append("AcpiSciEndWakeCapture does not ack a PWRBTN_STS still latched (S3 wake press)")
    return errs


def check_hook(src: str) -> list[str]:
    code = code_only(src)
    errs = []
    hook = function_body(code, r"S0ixIdleWakeResult KernelDeepIdleHook\s*\([^)]*\)")
    names = [
        r"AcpiSciBeginWakeCapture\s*\(",
        r"AcpiSciTakeWakeEvents\s*\(",
        r"S0ixDecodeWakeCause\s*\(",
        r"AcpiSciEndWakeCapture\s*\(",
    ]
    pos = [first(n, hook) for n in names]
    if any(p < 0 for p in pos):
        errs.append("KernelDeepIdleHook misses Begin/TakeWakeEvents/Decode/End capture calls")
    elif pos != sorted(pos):
        errs.append("KernelDeepIdleHook runs the capture calls out of order")
    if first(r"\bwhile\s*\(", hook) < 0 or first(r"\bSpinDeadlineExpired\s*\(", hook) < 0:
        errs.append("KernelDeepIdleHook lost its bounded re-idle loop")
    if first(r"\bg_deep_idle_budget_ms\b", hook) < 0:
        errs.append("KernelDeepIdleHook ignores the idle budget")
    if first(r"\bg_deep_idle_rtc_alarm_armed\b", hook) < 0:
        errs.append("KernelDeepIdleHook attributes RTC wake without checking that an alarm was armed")
    if first(r"SpinDeadlineAfterNs\s*\(\s*S0ixDeepIdleWindowNs\s*\(\s*budget_ms\s*,\s*want_rtc\s*\)\s*\)", hook) < 0:
        errs.append("KernelDeepIdleHook does not size its window with S0ixDeepIdleWindowNs(budget_ms, want_rtc)")
    return errs


def check_suspend(src: str) -> list[str]:
    code = code_only(src)
    errs = []
    s0 = function_body(code, r"S0ixOutcome PowerEnterS0ix\s*\(\s*u32 wake_mask[^)]*\)")
    pub = first(r"\bS0ixSetDeepIdleBudgetMs\s*\(", s0)
    runs = [m.start() for m in re.finditer(r"\bRunCycle\s*\(", s0)]
    if pub < 0:
        errs.append("PowerEnterS0ix never publishes the idle budget")
    elif runs and pub > runs[-1]:
        errs.append("the idle budget is published after RunCycle")
    arm = first(r"\bS0ixSetDeepIdleRtcAlarmArmed\s*\(\s*rtc_alarm\s*\)", s0)
    if arm < 0 or (runs and arm > runs[-1]):
        errs.append("PowerEnterS0ix does not publish whether the CMOS alarm was armed before RunCycle")
    s3 = function_body(code, r"SuspendOutcome PowerSuspendToRam\s*\(\s*\)")
    begin = first(r"\bAcpiSciBeginWakeCapture\s*\(\s*true", s3)
    enter = first(r"\bAcpiSuspendEnter\s*\(", s3)
    ends = [m.start() for m in re.finditer(r"\bAcpiSciEndWakeCapture\s*\(", s3)]
    if begin < 0 or enter < 0 or begin > enter:
        errs.append("PowerSuspendToRam does not start the power-button wake capture before AcpiSuspendEnter")
    if len(ends) < 2 or (enter >= 0 and min(ends) < enter):
        errs.append("PowerSuspendToRam must end the wake capture on both the declined and the resumed path")
    return errs


class S0ixWakeCaptureContract(unittest.TestCase):
    def test_tree_passes(self) -> None:
        self.assertEqual(check_sci(read(SCI)), [])
        self.assertEqual(check_hook(read(S0IX)), [])
        self.assertEqual(check_suspend(read(SUSPEND)), [])

    def test_mutants_are_caught(self) -> None:
        sci = read(SCI)
        s0ix = read(S0IX)
        susp = read(SUSPEND)
        begin_store = "__atomic_store_n(&g_capture_rtc, arm_rtc, __ATOMIC_RELAXED);"
        mutants = [
            (check_sci, sci.replace("AcpiSciRouteFixedEvents(capture_pwrbtn,", "AcpiSciRouteFixedEventsX(capture_pwrbtn,")),
            (
                check_sci,
                sci.replace(
                    "        const bool capture_pwrbtn = __atomic_load_n(&g_wake_capture_pwrbtn, __ATOMIC_RELAXED);\n",
                    "",
                    1,
                ).replace(
                    "    const bool capture_rtc = __atomic_load_n(&g_capture_rtc, __ATOMIC_RELAXED);",
                    "    const bool capture_pwrbtn = __atomic_load_n(&g_wake_capture_pwrbtn, __ATOMIC_RELAXED);\n"
                    "    const bool capture_rtc = __atomic_load_n(&g_capture_rtc, __ATOMIC_RELAXED);",
                    1,
                ),
            ),
            (
                check_sci,
                sci.replace(begin_store, "", 1).replace(
                    "arch::Outw(g_pm1a_en, static_cast<u16>(arch::Inw(g_pm1a_en) | kRtcBit));",
                    "arch::Outw(g_pm1a_en, static_cast<u16>(arch::Inw(g_pm1a_en) | kRtcBit));\n        " + begin_store,
                    1,
                ),
            ),
            (check_sci, sci.replace("        __atomic_store_n(&g_capture_rtc, false, __ATOMIC_RELAXED);\n", "", 1)),
            (check_hook, s0ix.replace("acpi::AcpiSciEndWakeCapture()", "acpi::AcpiSciTakeWakeEvents()")),
            (check_hook, s0ix.replace("acpi::AcpiSciBeginWakeCapture(", "acpi::AcpiSciTakeWakeEvents(")),
            (check_hook, s0ix.replace("S0ixDecodeWakeCause(ec_wake", "S0ixDecodeWakeCauseX(ec_wake")),
            (check_hook, s0ix.replace("__atomic_load_n(&g_deep_idle_budget_ms, __ATOMIC_RELAXED)", "0u")),
            (check_suspend, susp.replace("S0ixSetDeepIdleBudgetMs(budget_ms);", "")),
            (check_suspend, susp.replace("S0ixSetDeepIdleRtcAlarmArmed(rtc_alarm);", "", 1)),
            (check_hook, s0ix.replace("__atomic_load_n(&g_deep_idle_rtc_alarm_armed, __ATOMIC_RELAXED)", "true")),
            (check_suspend, susp.replace("acpi::AcpiSciBeginWakeCapture(/*capture_pwrbtn=*/true, /*arm_rtc=*/false);", "")),
            (check_suspend, susp.replace("        (void)acpi::AcpiSciEndWakeCapture();\n", "", 1)),
            (check_sci, sci.replace("arch::Outw(g_pm1a_sts, kPwrBtnBit);\n        }\n        if (g_pm1b_sts != 0 && (arch::Inw", "(void)0;\n        }\n        if (g_pm1b_sts != 0 && (arch::Inw", 1)),
            (check_hook, s0ix.replace("S0ixDeepIdleWindowNs(budget_ms, want_rtc)", "kS0ixDeepIdleWindowNs")),
        ]
        originals = {check_sci: sci, check_hook: s0ix, check_suspend: susp}
        for index, (checker, mutated) in enumerate(mutants):
            with self.subTest(index=index, checker=checker.__name__):
                self.assertNotEqual(mutated, originals[checker])
                self.assertNotEqual(checker(mutated), [], "mutant was not caught")


if __name__ == "__main__":
    unittest.main()
