#!/usr/bin/env python3
"""Contract: the ELF unwind self-test's leak oracle must not be fooled by
other tasks allocating frames, and must stay a hard failure everywhere.

WHY
    `ElfLoaderUnwindSelfTest` used to diff `FreeFramesCount()` -- a GLOBAL
    counter -- across its test window and panic when it dropped. That is only
    sound when nothing else can allocate inside the window.

    2026-08-03: it fired on healthy 4-vCPU boots once SMP worked (peer CPUs
    allocate continuously). The fix then gated the global check on
    `SmpCpusOnline() > 1` and downgraded it to WARN under SMP.

    CI #503 (2026-12-20, gfx clean-frame smoke): it fired on a 1-vCPU TCG
    boot. The scheduler runs long before Phase::Userland, so the test task
    was switched out mid-window and another task allocated exactly 0x300
    frames (one 1024x768x32bpp surface). One CPU is not quiescence, so the
    CPU-count gate did not make the oracle valid.

    Disabling preemption over the window is not possible (the address-space
    paths take sleeping mutexes, which assert critnest == 0), so the oracle
    is now task-scoped frame accounting in mm/frame_allocator:
      1. Primary, hard failure on any CPU count: frames the test's own task
         took from the allocator in the window must all be back.
      2. Secondary, hard failure: a global FreeFramesCount() drop larger
         than what OTHER contexts allocated in the window is a leak too.
         With no foreign allocation this is the old exact check.
      3. The per-address-space page-count check stays.
    Widening a tolerance would blind the check, so a slack bump must not
    pass this contract.

    2026-12-20 review: the first version charged frames AFTER the allocator
    lock was dropped, and the test sampled FreeFramesCount() outside it. The
    unlock ends with sti, so a tick pending during a long contiguous scan
    could preempt the allocating task between its g_free_count drop and its
    charge; the test task then sampled, closed the window, and (2) panicked a
    leak-free boot. Now every public Allocate*/Free* wrapper holds
    g_frame_lock across the body AND the charge, and Begin/End drain the
    pools and sample the free count in that same lock, so (2) only ever sees
    allocations that are already charged.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = (ROOT / "kernel/loader/elf_loader.cpp").read_text(encoding="utf-8")
ALLOC = (ROOT / "kernel/mm/frame_allocator.cpp").read_text(encoding="utf-8")
ALLOC_H = (ROOT / "kernel/mm/frame_allocator.h").read_text(encoding="utf-8")


def selftest_body() -> str:
    start = SRC.index("void ElfLoaderUnwindSelfTest()")
    return SRC[start:]


def leak_checker() -> str:
    body = selftest_body()
    i = body.index("auto check_no_leak")
    j = body.index("\n    };", i)
    return body[i:j]


def function_body(src: str, signature: str) -> str:
    i = src.index(signature)
    open_brace = src.index("{", i + len(signature) - 1)
    depth = 0
    for k in range(open_brace, len(src)):
        if src[k] == "{":
            depth += 1
        elif src[k] == "}":
            depth -= 1
            if depth == 0:
                return src[open_brace : k + 1]
    raise AssertionError("unterminated body: " + signature)


class PerAddressSpaceOracle(unittest.TestCase):
    def test_unwind_is_asserted_against_the_address_space_under_test(self) -> None:
        body = selftest_body()
        self.assertIn("AddressSpaceTrySnapshotUserRegionSummary", body)
        self.assertRegex(body, r"page_count\s*!=\s*0")

    def test_per_as_check_runs_before_the_address_space_is_released(self) -> None:
        body = selftest_body()
        i_snap = body.index("AddressSpaceTrySnapshotUserRegionSummary")
        i_rel = body.index("AddressSpaceRelease(as)")
        self.assertLess(i_snap, i_rel, "the AS must still exist when its page count is read")

    def test_leftover_pages_are_a_hard_failure(self) -> None:
        body = selftest_body()
        i = body.index("page_count")
        window = body[i : i + 500]
        self.assertIn("core::Panic", window, "leftover mapped pages must panic, not warn")


class TaskScopedOracle(unittest.TestCase):
    def test_every_window_is_task_scoped(self) -> None:
        body = selftest_body()
        # Two measured windows (oom-midsegment, oversize-budget-refusal),
        # each closed into its own check_no_leak call.
        self.assertEqual(body.count("begin_accounting();"), 2)
        self.assertEqual(
            len(re.findall(r"check_no_leak\(FrameAllocatorTaskAccountingEnd\(\)", body)), 2,
            "each leak check must consume the counts of its own window",
        )

    def test_free_count_samples_come_from_the_window(self) -> None:
        # The before/after free counts must be the ones Begin/End took under
        # the allocator lock. A FreeFramesCount() call in the test samples
        # outside that lock and reopens the check-then-use race.
        body = selftest_body()
        self.assertIsNone(re.search(r"(?<!// )FreeFramesCount\(\);", body),
                          "the test must not sample FreeFramesCount() itself")
        checker = leak_checker()
        self.assertIn("acct.free_frames_begin", checker)
        self.assertIn("acct.free_frames_end", checker)

    def test_window_unavailable_is_a_hard_failure(self) -> None:
        body = selftest_body()
        i = body.index("auto begin_accounting")
        window = body[i : i + 400]
        self.assertIn("FrameAllocatorTaskAccountingBegin()", window)
        self.assertIn("core::Panic", window,
                      "running without the window would silently drop the primary oracle")

    def test_skip_paths_close_the_window(self) -> None:
        body = selftest_body()
        for sentinel in ("[elf-test] SKIP ElfLoaderUnwindSelfTest", "[elf-test] SKIP oversize case"):
            i = body.index(sentinel)
            self.assertIn("FrameAllocatorTaskAccountingEnd()", body[i - 200 : i],
                          "a SKIP must not leave the accounting window open")

    def test_task_leak_is_a_hard_failure_on_any_cpu_count(self) -> None:
        checker = leak_checker()
        self.assertRegex(checker, r"task_allocated\s*>\s*acct\.task_freed")
        self.assertIn("core::Panic", checker)
        self.assertNotIn("SmpCpusOnline", selftest_body(),
                         "the oracle must not depend on how many CPUs are online")

    def test_global_drop_is_bounded_by_foreign_allocations(self) -> None:
        checker = leak_checker()
        self.assertRegex(checker, r"drop\s*>\s*acct\.foreign_allocated",
                         "a drop larger than other contexts' allocations is a leak")
        # The WARN+probe path is only for a fully explained drop.
        i_ok = checker.index("if (!task_leak && !global_leak)")
        i_warn = checker.index("KLOG_WARN")
        i_probe = checker.index("KBP_PROBE")
        i_panic = checker.index("core::Panic")
        self.assertLess(i_ok, i_warn)
        self.assertLess(i_warn, i_panic)
        self.assertLess(i_probe, i_panic)

    def test_tolerance_was_not_merely_widened(self) -> None:
        checker = leak_checker()
        self.assertNotRegex(
            checker,
            r"after\s*\+\s*\d+\s*>=|before\s*-\s*after\s*[<>]=?\s*\d{2,}|drop\s*>\s*\d",
            "do not widen the tolerance; scope the oracle instead",
        )


class AllocatorAccounting(unittest.TestCase):
    PUBLIC = (
        ("core::Result<PhysAddr> AllocateFrameInRange(PhysAddr max_phys)\n{", "AllocateFrameInRangeUnaccounted"),
        ("core::Result<PhysAddr> AllocateFrameNode(u8 node)\n{", "AllocateFrameNodeUnaccounted"),
        ("core::Result<PhysAddr> AllocateFrame()\n{", "AllocateFrameUnaccounted"),
        ("core::Result<PhysAddr> AllocateUserFrame()\n{", "AllocateUserFrameUnaccounted"),
        ("core::Result<PhysAddr> TryAllocateContiguousFrames(u64 count)\n{", "AllocateContiguousFramesUnaccounted"),
        ("core::Result<PhysAddr> AllocateContiguousFramesInRange(u64 count, PhysAddr max_phys)\n{",
         "AllocateContiguousFramesInRangeUnaccounted"),
    )
    # Both frees go through FreeRun, which gives the run back and charges it in
    # GiveBackRun, at the end of whichever critical section finishes the free.
    FREES = (
        ("void FreeFrame(PhysAddr frame)\n{", "FreeFrameUnaccounted"),
        ("void FreeContiguousFrames(PhysAddr base, u64 count)\n{", "FreeContiguousFramesUnaccounted"),
    )
    GUARD = "sync::SpinLockRecursiveGuard g_lock(g_frame_lock);"

    def test_api_is_declared(self) -> None:
        for name in ("struct FrameTaskAccounting", "bool FrameAllocatorTaskAccountingBegin();",
                     "FrameTaskAccounting FrameAllocatorTaskAccountingEnd();"):
            self.assertIn(name, ALLOC_H)

    def test_every_public_entry_point_charges_the_window_once(self) -> None:
        for signature, impl in self.PUBLIC:
            self.assertEqual(ALLOC.count("\n" + signature), 1, signature)
            body = function_body(ALLOC, "\n" + signature)
            self.assertIn(impl + "(", body, signature)
            self.assertEqual(body.count("AccountFrames("), 1, signature)

    def test_charge_is_in_the_same_critical_section_as_the_count_change(self) -> None:
        # The wrapper's one guard spans the body call and the charge, so the
        # charge happens before the unlock (and its sti). The block the guard
        # lives in must not close between the two.
        guard = "sync::SpinLockRecursiveGuard g_lock(g_frame_lock);"
        for signature, impl in self.PUBLIC:
            body = function_body(ALLOC, "\n" + signature)
            self.assertEqual(body.count(guard), 1, signature + " must take g_frame_lock once")
            self.assertLess(body.index(guard), body.index(impl + "("), signature)
            self.assertLess(body.index(impl + "("), body.index("AccountFrames("), signature)
            depth = 0
            for ch in body[body.index(guard) : body.index("AccountFrames(")]:
                depth += {"{": 1, "}": -1}.get(ch, 0)
                self.assertGreaterEqual(depth, 0, signature + " drops g_frame_lock before the charge")
            self.assertNotIn("SpinLockRelease", body, signature)

    def test_the_warning_allocator_only_delegates(self) -> None:
        body = function_body(ALLOC, "\ncore::Result<PhysAddr> AllocateContiguousFrames(u64 count)\n{")
        self.assertEqual(body.count("TryAllocateContiguousFrames(count)"), 1)
        for direct in ("Unaccounted(", "AccountFrames(", "g_frame_lock"):
            self.assertNotIn(direct, body)

    def test_frees_give_back_and_charge_in_one_critical_section(self) -> None:
        for signature, impl in self.FREES:
            body = function_body(ALLOC, "\n" + signature)
            self.assertEqual(body.count("FreeRun("), 1, signature)
            for direct in (impl + "(", "AccountFrames(", "GiveBackRun("):
                self.assertNotIn(direct, body, signature)
        give_back = function_body(ALLOC, "\nstatic void GiveBackRun(PhysAddr base, u64 count, bool single)\n{")
        self.assertEqual(give_back.count("AccountFrames("), 1)
        for _, impl in self.FREES:
            self.assertEqual(give_back.count(impl + "("), 1)
            self.assertLess(give_back.index(impl + "("), give_back.index("AccountFrames("))
        self.assertNotIn("SpinLock", give_back, "GiveBackRun must stay inside its caller's lock hold")

        run = function_body(ALLOC, "\nstatic void FreeRun(PhysAddr base, u64 count, bool single)\n{")
        self.assertNotIn("SpinLockRelease", run)
        gives = [m.start() for m in re.finditer(r"GiveBackRun\(", run)]
        self.assertEqual(len(gives), 2)
        for at in gives:
            depth = 0
            for ch in run[run.rindex(self.GUARD, 0, at) : at]:
                depth += {"{": 1, "}": -1}.get(ch, 0)
                self.assertGreaterEqual(depth, 0, "FreeRun gives a run back without g_frame_lock")

    def test_page_fills_run_outside_the_allocator_lock(self) -> None:
        # Zeroing or poisoning 4 KiB while holding the one global lock stalls
        # every other CPU's allocations (MEM-10).
        for signature, impl in self.PUBLIC + self.FREES:
            sig = re.search(r"\nstatic [^\n]*\b" + impl + r"\([^\n]*\)\n\{", ALLOC)
            body = function_body(ALLOC, sig.group(0))
            for fill in ("memset(", "ZeroFrame(", "PoisonFreedPage("):
                self.assertNotIn(fill, body, impl)

    def test_window_samples_are_taken_under_the_allocator_lock(self) -> None:
        guard = "sync::SpinLockRecursiveGuard g_lock(g_frame_lock);"
        begin = function_body(ALLOC, "\nbool FrameAllocatorTaskAccountingBegin()\n{")
        end = function_body(ALLOC, "\nFrameTaskAccounting FrameAllocatorTaskAccountingEnd()\n{")
        for name, body, sample in (("Begin", begin, "g_acct_free_frames_begin = g_free_count;"),
                                   ("End", end, "out.free_frames_end = g_free_count;")):
            self.assertIn(guard, body, name)
            self.assertIn("FrameAllocatorDrainPools();", body, name)
            self.assertIn(sample, body, name)
            self.assertLess(body.index(guard), body.index("FrameAllocatorDrainPools();"), name)
            self.assertLess(body.index("FrameAllocatorDrainPools();"), body.index(sample), name)
        self.assertLess(end.index(guard), end.index("out.foreign_allocated = g_acct_foreign_allocated;"))
        self.assertIn("u64 free_frames_begin;", ALLOC_H)
        self.assertIn("u64 free_frames_end;", ALLOC_H)

    def test_internal_bodies_never_call_a_public_entry_point(self) -> None:
        # A body calling the public (charging) name would double count.
        public_names = ("AllocateFrameInRange(", "AllocateFrameNode(", "AllocateFrame(", "AllocateUserFrame(", "FreeFrame(",
                        "AllocateContiguousFrames(", "AllocateContiguousFramesInRange(",
                        "TryAllocateContiguousFrames(",
                        "FreeContiguousFrames(")
        for _, impl in self.PUBLIC + self.FREES:
            sig = re.search(r"\nstatic [^\n]*\b" + impl + r"\([^\n]*\)\n\{", ALLOC)
            self.assertIsNotNone(sig, impl)
            body = function_body(ALLOC, sig.group(0))
            for name in public_names:
                self.assertIsNone(re.search(r"(?<![A-Za-z_])" + re.escape(name), body),
                                  impl + " calls public " + name)

    def test_irq_context_is_never_charged_to_the_owner(self) -> None:
        body = function_body(ALLOC, "inline void AccountFrames(u64 frames, bool allocated)\n{")
        self.assertIn("HardIrqNestDepth() == 0", body)
        self.assertIn("NmiIstNestDepth() == 0", body)
        self.assertIn("CurrentTask() == owner", body)


if __name__ == "__main__":
    unittest.main(verbosity=2)
