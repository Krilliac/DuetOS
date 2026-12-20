#!/usr/bin/env python3
"""Contract: AArch64 early-memory-map call sites from lane LG-boot-memmap-aarch64.

WHY
    The host test drives the pure helpers; these checks pin that the kernel
    still calls them (a revert of the call site would leave the host test
    green).
    U5   PmmInit must refuse a DTB whose reservation table overflowed, and
         must do so before it builds the memory map.
    B11  SleepTicks must consume wake_pending under the run-queue lock before
         committing the sleep (BeginGroupExit's Wake can land while the
         thread is still kRunning); Wake must take the kSleeping arm; and
         SysNanosleep must loop to its deadline (a stale wake_pending ends
         one SleepTicks early), re-checking group_exit before each sleep.
    B13  SysMmap must reject a zero page count (wrapped round-up).
    B12  SysMmap must advance the cursor via MmapCursorAfterFailure.
    B34  SysNanosleep must convert through NanosleepTicks.
    U21  The UEFI loader must build the map through EmitMultibootMmapEntries
         and take usable_bytes from its result.

USAGE
    python3 tools/test/test-aarch64-boot-memmap-contract.py
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HW = ROOT / "kernel" / "arch" / "aarch64" / "hw"


def body(src: str, signature: str) -> str:
    start = src.index(signature)
    brace = src.index("{", start)
    depth = 0
    for i in range(brace, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[brace : i + 1]
    raise AssertionError("unbalanced braces after " + signature)


class BootMemmapContract(unittest.TestCase):
    def test_pmminit_fails_closed_on_reservation_overflow(self) -> None:
        b = body((HW / "pmm.cpp").read_text(), "void PmmInit(")
        fault = b.index("ReservationTableFault(info.reserved_overflow)")
        self.assertLess(fault, b.index("g_map.Reset()"))
        self.assertRegex(b[fault : fault + 200], r"InitFailed\(fault")

    def test_sleepticks_consumes_wake_pending_before_sleeping(self) -> None:
        b = body((HW / "sched.cpp").read_text(), "void SleepTicks(")
        lock = b.index("rq_lock.LockNoIrq()")
        pend = b.index("me->wake_pending")
        commit = b.index("ThreadState::kSleeping")
        self.assertLess(lock, pend)
        self.assertLess(pend, commit)
        # The exact condition: a mutation such as `if (false && me->wake_pending)` must fail.
        self.assertRegex(
            b[lock:commit],
            r"if \(me->wake_pending\)\s*\{[^{}]*wake_pending = false;[^{}]*UnlockNoIrq\(\)[^{}]*return;\s*\}",
        )

    def test_wake_unlinks_sleeping_threads(self) -> None:
        b = body((HW / "sched.cpp").read_text(), "void Wake(")
        # The ready-the-thread branch must be taken for kSleeping, and must unlink it.
        m = re.search(
            r"if \(t->state == ThreadState::kBlocked \|\| t->state == ThreadState::kSleeping\)\s*\{([\s\S]*?)\n    \}",
            b,
        )
        self.assertIsNotNone(m)
        self.assertRegex(m.group(1), r"if \(t->state == ThreadState::kSleeping \|\| t->timed_block\)")
        self.assertIn("SleeperUnlink(&tc->sleepers, t)", m.group(1))

    def test_sysnanosleep_loops_to_deadline_unless_group_exit(self) -> None:
        b = body((HW / "user.cpp").read_text(), "u64 SysNanosleep(")
        self.assertRegex(b, r"const u64 deadline = TimerTicks\(\) \+ ticks \+ 1;")
        self.assertRegex(
            b,
            r"SleepUntilDeadline\(\s*deadline,[\s\S]*SleepTicks\(n\)[\s\S]*"
            r"__atomic_load_n\(&p->group_exit, __ATOMIC_ACQUIRE\)",
        )
        # The only direct SleepTicks calls left: the zero-length yield and the loop body.
        self.assertEqual(re.findall(r"(?<![\w>])SleepTicks\(([^)]*)\)", b), ["0", "n"])

    def test_sleep_until_deadline_rechecks_stop_before_each_sleep(self) -> None:
        h = (HW / "hw_pure.h").read_text()
        b = body(h, "inline bool SleepUntilDeadline(")
        self.assertRegex(
            b,
            r"for \(;;\)\s*\{\s*if \(stop\(\)\)\s*\{\s*return false;\s*\}\s*"
            r"const u64 t = now\(\);\s*if \(t >= deadline\)\s*\{\s*return true;\s*\}\s*"
            r"sleep_ticks\(deadline - t\);\s*\}",
        )

    def test_sysmmap_rejects_zero_page_count(self) -> None:
        b = body((HW / "user.cpp").read_text(), "u64 SysMmap(")
        self.assertRegex(b, r"MmapPageCount\(len, kMaxMmapPages\);\s*if \(pages == 0\)")

    def test_sysmmap_advances_cursor_after_partial_failure(self) -> None:
        b = body((HW / "user.cpp").read_text(), "u64 SysMmap(")
        self.assertRegex(b, r"AsMapNewPage\([^;]*\) == 0\)[\s\S]*mmap_next = MmapCursorAfterFailure\(va, i\)")

    def test_sysnanosleep_uses_saturating_tick_conversion(self) -> None:
        b = body((HW / "user.cpp").read_text(), "u64 SysNanosleep(")
        self.assertIn("NanosleepTicks(static_cast<u64>(req.sec)", b)

    def test_uefi_mmap_uses_shared_emitter_and_its_usable_bytes(self) -> None:
        src = (ROOT / "boot" / "uefi" / "main.cpp").read_text()
        self.assertIn("EmitMultibootMmapEntries(", src)
        self.assertIn("emitted.usable_bytes", src)
        self.assertIn("emitted.truncated", src)


if __name__ == "__main__":
    unittest.main()
