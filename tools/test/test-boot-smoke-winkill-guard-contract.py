#!/usr/bin/env python3
"""Contract: the boot smoke's winkill guard fails kills, not clean exits.

WHY
    tools/test/ctest-boot-smoke.sh must fail when ring3-winkill (the real
    MSVC windows-kill.exe) is terminated by the scheduler. It used to list
    the fixed substring `name="ring3-winkill" reason=` as forbidden. That was
    written when only Schedule()'s kill path printed `name=".." reason=`.
    ecb52d3e (2026-08-03) routed EVERY ring-3 exit through the cooperative
    cancellation finalizer, which logs

        [sched] finalizing task cancellation id=.. name="ring3-winkill" reason=ExplicitExit

    for a clean ExitProcess too, so the comprehensive smoke failed on every
    boot. It went unnoticed because PR CI runs profile-boot-smoke.sh, not this
    driver; only release.yml's required gate runs it.

    The guard now parses the reason and accepts only ExplicitExit, the one
    normal-exit KillReason. This contract pins:
      * the kernel still prints the line in the shape the guard parses, under
        a SerialLineGuard so another CPU cannot split the reason token;
      * ExplicitExit is still a KillReason and still means a normal exit;
      * the guard's regex, applied to the line sched.cpp prints, passes
        ExplicitExit and flags every other KillReasonName (so a reason added
        later is treated as a kill without editing the harness);
      * the old fixed substring is not back in the forbidden list.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCHED_CPP = (ROOT / "kernel/sched/sched.cpp").read_text(encoding="utf-8")
SCHED_H = (ROOT / "kernel/sched/sched.h").read_text(encoding="utf-8")
SMOKE = (ROOT / "tools/test/ctest-boot-smoke.sh").read_text(encoding="utf-8")


def fn_body(src: str, signature: str) -> str:
    start = src.index(signature)
    return src[start : src.index("\n}", start) + 2]


def shell_assignment(name: str) -> str:
    match = re.search(rf"^{name}='([^']*)'$", SMOKE, re.M)
    if match is None:
        raise AssertionError(f"ctest-boot-smoke.sh no longer assigns {name}")
    return match.group(1)


def kill_reason_names() -> dict[str, str]:
    body = fn_body(SCHED_CPP, "const char* KillReasonName(KillReason r)")
    return dict(re.findall(r'case KillReason::(\w+):\s*return "([^"]+)";', body))


def guard_flags(line: str) -> bool:
    """Python mirror of the bash loop: flag unless the reason is the clean one."""
    pattern = shell_assignment("WINKILL_KILL_RE").replace("[^[:space:]]", r"[^\s]")
    clean = shell_assignment("WINKILL_CLEAN_REASON")
    match = re.search(pattern, line)
    return match is not None and match.group(1) != clean


def finalizer_line(reason: str) -> str:
    return f'[sched] finalizing task cancellation id=0x5f name="ring3-winkill" reason={reason}'


class KernelLineShape(unittest.TestCase):
    def test_finalizer_prints_name_then_reason_under_line_guard(self) -> None:
        body = fn_body(SCHED_CPP, "[[noreturn]] void FinalizeCurrentCancellation(Task* task)")
        self.assertIn("SerialLineGuard", body, "the reason token must not be split by another CPU")
        guard = body.index("SerialLineGuard")
        prefix = body.index('"[sched] finalizing task cancellation id="')
        reason = body.index('"\\" reason="')
        name = body.index("KillReasonName(PendingKillReason(task))")
        self.assertLess(guard, prefix)
        self.assertLess(prefix, reason)
        self.assertLess(reason, name)

    def test_task_names_are_written_sanitized(self) -> None:
        # A task name is a program's own file name. Written raw it could end
        # its field or its line and forge the reason token this guard reads.
        # test_sched_task_name_log shows the behaviour for the exit and health
        # lines; this covers the scheduler's other diagnostics.
        code = re.sub(r"//[^\n]*", "", SCHED_CPP)
        raw = re.findall(r"\bSerialWrite\s*\([^;]*(?:->|\.)\s*name\b[^;]*;", code)
        self.assertEqual(raw, [], "write task names with SerialWriteTaskName")
        self.assertIn("SerialWriteTaskName(task)", fn_body(SCHED_CPP, "[[noreturn]] void FinalizeCurrentCancellation(Task* task)"))


class KillReasonContract(unittest.TestCase):
    def test_explicit_exit_is_the_normal_exit_reason(self) -> None:
        enum = SCHED_H[SCHED_H.index("enum class KillReason") :]
        enum = enum[: enum.index("};")]
        line = next(l for l in enum.splitlines() if "ExplicitExit" in l)
        self.assertIn("normal exit", line)
        self.assertEqual(shell_assignment("WINKILL_CLEAN_REASON"), "ExplicitExit")

    def test_every_enumerator_has_a_printed_name(self) -> None:
        enum = SCHED_H[SCHED_H.index("enum class KillReason") :]
        enum = enum[: enum.index("};")]
        enumerators = set(re.findall(r"^\s+(\w+)\s*=\s*\d+", enum, re.M))
        self.assertEqual(enumerators, set(kill_reason_names()))


class GuardBehaviour(unittest.TestCase):
    def test_clean_exit_passes(self) -> None:
        self.assertFalse(guard_flags(finalizer_line("ExplicitExit")))
        self.assertFalse(guard_flags(finalizer_line("ExplicitExit") + "\r"))

    def test_every_other_reason_fails(self) -> None:
        names = kill_reason_names()
        self.assertGreater(len(names), 1)
        for enumerator, printed in names.items():
            if enumerator == "ExplicitExit":
                continue
            with self.subTest(reason=printed):
                self.assertTrue(guard_flags(finalizer_line(printed)))

    def test_unknown_or_loader_reject_fails(self) -> None:
        self.assertTrue(guard_flags(finalizer_line("<unknown>")))
        self.assertTrue(guard_flags('[ring3] pe reject name="ring3-winkill" reason=BadMachine'))

    def test_other_tasks_are_not_matched(self) -> None:
        self.assertFalse(guard_flags(finalizer_line("TickBudget").replace("ring3-winkill", "ring3-hog")))

    def test_old_fixed_substring_is_not_forbidden(self) -> None:
        forbidden = SMOKE[SMOKE.index("forbidden=(") :]
        forbidden = forbidden[: forbidden.index("\n)\n")]
        self.assertFalse('name="ring3-winkill" reason=' in forbidden,
                         "the fixed substring also matches the clean ExplicitExit line")

    def test_guard_loop_is_wired(self) -> None:
        self.assertTrue('if [[ "$line" =~ ${WINKILL_KILL_RE} ]]' in SMOKE, "winkill reason loop missing")
        self.assertTrue("grep -aF 'name=\"ring3-winkill\" reason=' \"${SERIAL_LOG}\"" in SMOKE,
                        "winkill reason loop no longer reads the serial log")


if __name__ == "__main__":
    unittest.main()
