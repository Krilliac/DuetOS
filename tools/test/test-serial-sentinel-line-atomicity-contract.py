#!/usr/bin/env python3
"""Contract: CI-grepped serial lines are emitted atomically.

CI run 49286388108 (PR #495, ring3 4 vCPU) failed with
"missing_completion" although the kernel reached the end of the smoke
profile. The BSP timer IRQ wrote "[tick-irq] g_ticks=" with one lock
acquisition, a peer CPU then printed the whole boot report, and the
BSP's hex tail landed in front of the completion sentinel:
"0x0000000000000dac[smoke] profile=ring3 complete". The strict verifier
matches the sentinel anchored, so the boot was rejected.

This test pins the three halves of the fix:
  * the [tick-irq] heartbeat is one SerialLineGuard scope;
  * the smoke progress lines are guarded too;
  * the completion sentinel starts with "\\n" inside its guard, so a
    partial line from any other unguarded writer cannot prefix it.

It also pins the [net/tcp-selftest] verdict lines (three writes each) as
guarded: CI job 156111096176 logged
"[net/tcp-selftest] PASS ([env/sci] PWRBTN_STS latched", the SCI handler's
power-button sentinel written into the middle of an unguarded verdict line,
and env-powerbtn-smoke.sh (then anchored at line start) missed it.
"""

from __future__ import annotations

import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
GUARD = "SerialLineGuard "
# A guard further above than this is some other block, not this line's.
MAX_GUARD_DISTANCE = 400


def assert_guarded(case: unittest.TestCase, text: str, needle: str) -> None:
    """`needle` must sit inside a SerialLineGuard scope opened just before it."""
    pos = text.find(needle)
    case.assertNotEqual(-1, pos, f"{needle!r} not found")
    case.assertEqual(-1, text.find(needle, pos + 1), f"{needle!r} must appear once")
    guard = text.rfind(GUARD, 0, pos)
    case.assertNotEqual(-1, guard, f"no SerialLineGuard before {needle!r}")
    between = text[guard:pos]
    case.assertLessEqual(len(between), MAX_GUARD_DISTANCE, f"nearest guard is too far above {needle!r}")
    # The guard's scope must still be open: no net closing brace between
    # the guard declaration and the write.
    depth = 0
    for ch in between:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            case.assertGreaterEqual(depth, 0, f"guard scope closes before {needle!r}")


class SerialSentinelLineAtomicityContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.timer = (ROOT / "kernel/arch/x86_64/timer.cpp").read_text(encoding="utf-8")
        cls.smoke = (ROOT / "kernel/test/smoke_profile.cpp").read_text(encoding="utf-8")
        cls.tcp_selftest = (ROOT / "kernel/net/tcp_selftest.cpp").read_text(encoding="utf-8")

    def test_tick_irq_heartbeat_is_one_guarded_line(self) -> None:
        assert_guarded(self, self.timer, 'SerialWrite("[tick-irq] g_ticks=");')

    def test_smoke_progress_lines_are_guarded(self) -> None:
        assert_guarded(self, self.smoke, 'arch::SerialWrite("[smoke] sleeping ticks=");')
        assert_guarded(self, self.smoke, 'arch::SerialWrite("[smoke] tick=");')

    def test_tcp_selftest_verdict_lines_are_guarded(self) -> None:
        assert_guarded(self, self.tcp_selftest, 'arch::SerialWrite("[net/tcp-selftest] PASS (");')
        assert_guarded(self, self.tcp_selftest, 'arch::SerialWrite("[net/tcp-selftest] FAIL (");')

    def test_completion_sentinel_starts_a_fresh_line_under_its_guard(self) -> None:
        needle = 'arch::SerialWrite("\\n[smoke] profile=");'
        assert_guarded(self, self.smoke, needle)
        tail = self.smoke[self.smoke.find(needle) :]
        exit_pos = tail.find("arch::TestExit(0x10);")
        self.assertNotEqual(-1, exit_pos, "TestExit must follow the sentinel")
        # TestExit stays inside the same guard (no scope close before it).
        self.assertEqual(-1, tail[:exit_pos].find("}"), "guard must be held through TestExit")


if __name__ == "__main__":
    unittest.main()
