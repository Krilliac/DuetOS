#!/usr/bin/env python3
"""Contract: Linux CLOCK_BOOTTIME and the Linux monotonic source (lane L21a).

WHY
    BoottimeNs() was an alias of MonotonicNs(), so time asleep in S3 was lost,
    and the Linux ABI hard-coded BOOTTIME == MONOTONIC in the clock classifier
    and in the vDSO mask. The Linux NowNs() also recomputed nanoseconds from
    the raw HPET counter, which restarts at 0 on S3 resume (CLOCK_MONOTONIC
    stepped backwards) and reads 0 without an HPET.

PINS
    - clock id 7 classifies to LinuxClockAxis::Boottime;
    - ClockAxisNowNs has a Boottime arm that adds time::BoottimeOffsetNs();
    - NowNs() returns time::MonotonicNs() and no Linux time code reads the
      raw HPET counter;
    - the vDSO sends CLOCK_BOOTTIME to the syscall (mask 0x52, not 0xD2);
    - POSIX timers: clock id 7 keeps a Boottime kind (LinuxTimerClassifyClock,
      ResolveTimerClock) and timer_settime(TIMER_ABSTIME) maps the value
      through TimerAbsDeadlineToMono with time::BoottimeOffsetNs(), whose
      Boottime arm calls LinuxTimerAbsBoottimeToMono.

Every pin is also run against mutated sources that must FAIL, so a checker
that stops checking cannot pass silently.

USAGE
    python3 tools/test/test-linux-boottime-contract.py
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

RULES = "kernel/subsystems/linux/linux_time_rules.h"
TIME = "kernel/subsystems/linux/syscall_time.cpp"
MISC = "kernel/subsystems/linux/syscall_misc.cpp"
FILE = "kernel/subsystems/linux/syscall_file.cpp"
VDSO = "kernel/subsystems/linux/vdso/vdso.S"
SIGRULES = "kernel/subsystems/linux/signal_source_rules.h"
TIMER = "kernel/subsystems/linux/syscall_timer.cpp"


def code_only(source: str) -> str:
    """Source text with comments and string literals blanked out."""
    pattern = re.compile(
        r"//[^\n]*|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\])*\"|(?<![0-9A-Za-z_])'(?:\\.|[^'\\])'",
        re.MULTILINE,
    )
    return pattern.sub(" ", source)


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def function_body(src: str, signature: str) -> str:
    """Body text of the first function whose header matches `signature`."""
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


def check_rules(src: str) -> list[str]:
    code = code_only(src)
    errs = []
    if not re.search(r"enum class LinuxClockAxis[^{]*\{[^}]*\bBoottime\b", code):
        errs.append("LinuxClockAxis has no Boottime member")
    if not re.search(r"case 7:\s*return LinuxPosixClock\{LinuxClockAxis::Boottime\b", code):
        errs.append("clock id 7 does not classify to LinuxClockAxis::Boottime")
    return errs


def check_time(src: str) -> list[str]:
    code = code_only(src)
    errs = []
    axis = function_body(code, r"u64 ClockAxisNowNs\s*\(\s*LinuxClockAxis axis\s*\)")
    if not re.search(r"axis\s*==\s*LinuxClockAxis::Boottime", axis):
        errs.append("ClockAxisNowNs has no Boottime arm")
    if not re.search(r"::duetos::time::BoottimeOffsetNs\s*\(\s*\)|\btime::BoottimeOffsetNs\s*\(\s*\)", axis):
        errs.append("the Boottime arm does not add time::BoottimeOffsetNs()")
    if not re.search(r"VdsoCoherentNs\s*\(", axis):
        errs.append("the Boottime arm is not built on the vDSO-coherent monotonic read")
    now = function_body(code, r"\bu64 NowNs\s*\(\s*\)")
    if not re.search(r"return\s+(?:::duetos::)?(?:duetos::)?time::MonotonicNs\s*\(\s*\)\s*;", now):
        errs.append("NowNs() does not return time::MonotonicNs()")
    if re.search(r"HpetReadCounter|HpetPeriodFemtoseconds", code):
        errs.append("syscall_time.cpp still reads the raw HPET counter")
    boot = function_body(code, r"\bu64 BoottimeNowNs\s*\(\s*\)")
    if not re.search(r"\bNowNs\s*\(\s*\)", boot) or not re.search(r"time::BoottimeOffsetNs\s*\(\s*\)", boot):
        errs.append("BoottimeNowNs() is not NowNs() + time::BoottimeOffsetNs()")
    return errs


def check_uptime_callers(misc: str, file_src: str) -> list[str]:
    """sysinfo(2).uptime and /proc/uptime are CLOCK_BOOTTIME on Linux."""
    errs = []
    misc_code = code_only(misc)
    if not re.search(r"info\.uptime\s*=[^;]*\bBoottimeNowNs\s*\(", misc_code):
        errs.append("sysinfo uptime does not read BoottimeNowNs()")
    proc = function_body(code_only(file_src), r"case kProcUptime:")
    if not re.search(r"\bBoottimeNowNs\s*\(", proc):
        errs.append("/proc/uptime does not read BoottimeNowNs()")
    return errs


def check_timer(rules: str, timer: str) -> list[str]:
    """CLOCK_BOOTTIME POSIX timers: own kind, ABSTIME minus the S3 sleep total."""
    errs = []
    rules_code = code_only(rules)
    classify = function_body(rules_code, r"inline i64 LinuxTimerClassifyClock\s*\([^)]*\)")
    if not re.search(
        r"clockid\s*==\s*kLinuxClockBoottime\s*\)\s*\{\s*\*out\s*=\s*LinuxCpuClockId\{LinuxClockKind::Boottime\b",
        classify,
    ):
        errs.append("LinuxTimerClassifyClock does not map clock 7 to LinuxClockKind::Boottime")
    conv = function_body(rules_code, r"inline u64 LinuxTimerAbsBoottimeToMono\s*\([^)]*\)")
    if not re.search(r"abs_boottime_ns\s*-\s*boottime_offset_ns", conv):
        errs.append("LinuxTimerAbsBoottimeToMono does not subtract the boottime offset")
    code = code_only(timer)
    resolve = function_body(code, r"i64 ResolveTimerClock\s*\([^)]*\)")
    if not re.search(
        r"case LinuxClockKind::Boottime:\s*\*out\s*=\s*TimerClock\{Process::kLinuxTimerClockBoottime\b", resolve
    ):
        errs.append("ResolveTimerClock does not store kLinuxTimerClockBoottime for a Boottime clock")
    absmap = function_body(code, r"u64 TimerAbsDeadlineToMono\s*\([^)]*\)")
    if not re.search(
        r"kind\s*==\s*Process::kLinuxTimerClockBoottime\s*\)\s*return\s+LinuxTimerAbsBoottimeToMono\s*\(", absmap
    ):
        errs.append("TimerAbsDeadlineToMono has no Boottime arm through LinuxTimerAbsBoottimeToMono")
    settime = function_body(code, r"i64 DoTimerSettime\s*\([^)]*\)")
    if not re.search(r"\bboot_offset\s*=\s*::duetos::time::BoottimeOffsetNs\s*\(\s*\)", settime):
        errs.append("DoTimerSettime does not sample time::BoottimeOffsetNs()")
    if not re.search(
        r"t\.deadline_ns\s*=\s*TimerAbsDeadlineToMono\s*\(\s*t\.clock_kind\s*,\s*new_value_ns\s*,"
        r"\s*realtime_now\s*,\s*boot_offset\s*,\s*mono_now\s*\)",
        settime,
    ):
        errs.append("the TIMER_ABSTIME arm does not go through TimerAbsDeadlineToMono")
    return errs


def check_vdso(src: str) -> list[str]:
    errs = []
    if re.search(r"\$0xD2\b", src, re.I):
        errs.append("vdso.S still has the 0xD2 clock mask (includes CLOCK_BOOTTIME)")
    if not re.search(r"movl\s+\$0x52\s*,\s*%eax", src, re.I):
        errs.append("vdso.S has no 0x52 monotonic clock mask")
    return errs


class LinuxBoottimeContract(unittest.TestCase):
    def test_tree_passes(self) -> None:
        self.assertEqual(check_rules(read(RULES)), [])
        self.assertEqual(check_time(read(TIME)), [])
        self.assertEqual(check_uptime_callers(read(MISC), read(FILE)), [])
        self.assertEqual(check_vdso(read(VDSO)), [])
        self.assertEqual(check_timer(read(SIGRULES), read(TIMER)), [])

    def test_timer_mutants_are_caught(self) -> None:
        rules = read(SIGRULES)
        timer = read(TIMER)
        mutants = [
            (rules.replace("*out = LinuxCpuClockId{LinuxClockKind::Boottime, 0, 0};",
                           "*out = LinuxCpuClockId{LinuxClockKind::Monotonic, 0, 0};"), timer),
            (rules.replace("abs_boottime_ns - boottime_offset_ns", "abs_boottime_ns"), timer),
            (rules, timer.replace("*out = TimerClock{Process::kLinuxTimerClockBoottime, 0, 0};",
                                  "*out = TimerClock{Process::kLinuxTimerClockMonotonic, 0, 0};")),
            (rules, timer.replace("return LinuxTimerAbsBoottimeToMono(", "return (")),
            (rules, timer.replace("const u64 boot_offset = ::duetos::time::BoottimeOffsetNs();",
                                  "const u64 boot_offset = 0;")),
            (rules, timer.replace("TimerAbsDeadlineToMono(t.clock_kind, new_value_ns, realtime_now, boot_offset, mono_now)",
                                  "new_value_ns")),
        ]
        for i, (r, t) in enumerate(mutants):
            with self.subTest(mutant=i):
                self.assertNotEqual((r, t), (rules, timer), "mutant did not apply")
                self.assertNotEqual(check_timer(r, t), [], "mutant was not caught")

    def test_uptime_mutants_are_caught(self) -> None:
        misc = read(MISC)
        file_src = read(FILE)
        self.assertNotEqual(check_uptime_callers(misc.replace("BoottimeNowNs()", "NowNs()"), file_src), [])
        self.assertNotEqual(check_uptime_callers(misc, file_src.replace("BoottimeNowNs()", "NowNs()")), [])

    def test_mutants_are_caught(self) -> None:
        rules = read(RULES)
        time_src = read(TIME)
        vdso = read(VDSO)
        mutants = [
            (check_rules, rules.replace("case 7:\n        return LinuxPosixClock{LinuxClockAxis::Boottime",
                                        "case 7:\n        return LinuxPosixClock{LinuxClockAxis::Monotonic")),
            (check_time, time_src.replace("::duetos::time::BoottimeOffsetNs()", "0")),
            (check_time, time_src.replace("return ::duetos::time::MonotonicNs();",
                                          "return arch::HpetReadCounter();")),
            (check_time, time_src.replace("axis == LinuxClockAxis::Boottime", "axis == LinuxClockAxis::Tai", 1)),
            (check_vdso, vdso.replace("$0x52", "$0xD2")),
        ]
        for checker, mutated in mutants:
            with self.subTest(checker=checker.__name__):
                self.assertNotEqual(mutated, {check_rules: rules, check_time: time_src, check_vdso: vdso}[checker])
                self.assertNotEqual(checker(mutated), [], "mutant was not caught")


if __name__ == "__main__":
    unittest.main()
