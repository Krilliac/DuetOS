#!/usr/bin/env python3
"""Contract: klog persistence producers never enter shared FAT32 state."""

from __future__ import annotations

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
KLOG = (ROOT / "kernel/log/klog.cpp").read_text(encoding="utf-8")
PERSIST = (ROOT / "kernel/log/klog_persist.cpp").read_text(encoding="utf-8")
PERSIST_H = (ROOT / "kernel/log/klog_persist.h").read_text(encoding="utf-8")
RING_PATH = ROOT / "kernel/log/klog_pending_ring.h"
POLICY = (ROOT / "kernel/log/klog_persist_policy.h").read_text(encoding="utf-8")
PROFILE = (ROOT / "tools/test/profile-boot-smoke.sh").read_text(encoding="utf-8")
BOCHS = (ROOT / "tools/test/bochs-smoke.sh").read_text(encoding="utf-8")
CTEST = (ROOT / "tools/test/ctest-boot-smoke.sh").read_text(encoding="utf-8")
HOST_CMAKE = (ROOT / "tests/host/CMakeLists.txt").read_text(encoding="utf-8")
WORKFLOW = (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")


def function_body(source: str, signature: str) -> str:
    start = source.index(signature)
    brace = source.index("{", start)
    depth = 0
    for index in range(brace, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[brace + 1 : index]
    raise AssertionError(f"unterminated function: {signature}")


class ProducerContract(unittest.TestCase):
    def test_line_sink_only_validates_and_enqueues(self) -> None:
        body = function_body(PERSIST, "void LineSink(")
        self.assertIn("klog_pending::Submit", body)
        self.assertNotIn("FlushArea", body)
        self.assertNotIn("Fat32", body)
        self.assertNotIn("g_area_files", body)
        self.assertNotIn("CurrentCpu", body)
        # Producers may run in IRQ context or under g_sched_lock: no scheduler
        # wakeups or task creation from the logging path.
        self.assertNotIn("sched::", body)
        self.assertNotIn("WaitQueue", body)

    def test_producer_policy_is_lock_free_and_scheduler_free(self) -> None:
        submit = function_body(POLICY, "inline SubmitResult Submit(")
        self.assertIn("EnqueueCounted", submit)
        self.assertIn("kClaimAttempts", submit)
        for forbidden in ("sched::", "WaitQueue", "Fat32", "for (;;)", "while (true)"):
            self.assertNotIn(forbidden, POLICY)
        doorbell = function_body(POLICY, "inline void RequestDrain(")
        self.assertIn("drain_doorbell", doorbell)
        self.assertIn("kDrainHighWater", POLICY)

    def test_shared_line_accumulator_is_retired(self) -> None:
        self.assertNotIn("g_current_log_level", KLOG)
        self.assertNotIn("g_current_log_area", KLOG)
        self.assertNotIn("g_line_accum", KLOG)
        self.assertIn("EmitTeeLine", KLOG)

    def test_sink_publication_is_atomic(self) -> None:
        self.assertIn("__atomic_load_n(&g_line_sink,", KLOG)
        self.assertIn("__atomic_store_n(&g_line_sink,", KLOG)
        replay = function_body(KLOG, "void SetLogLineSink(")
        self.assertIn("__atomic_load_n(&g_line_sink_min_level", replay)
        self.assertIn("replay_min_level", replay)


class ConsumerContract(unittest.TestCase):
    def test_fixed_ring_uses_sequence_publication(self) -> None:
        self.assertTrue(RING_PATH.is_file())
        ring = RING_PATH.read_text(encoding="utf-8")
        self.assertIn("kCapacity = 1024", ring)
        self.assertIn("kClaimAttempts = 8", ring)
        self.assertIn("__ATOMIC_RELEASE", ring)
        self.assertIn("__ATOMIC_ACQUIRE", ring)
        self.assertIn("sequence", ring)
        self.assertNotIn("for (;;)", ring)

    def test_flush_has_atomic_single_consumer_gate_and_bounded_drain(self) -> None:
        body = function_body(PERSIST, "bool FlushAllAreas(")
        owned = function_body(PERSIST, "void FlushAllAreasOwned(")
        self.assertIn("guard.TryAcquire", body)
        self.assertIn("__atomic_compare_exchange_n(&g_flush_active", PERSIST)
        self.assertRegex(owned, r"drained\s*<\s*klog_pending::kCapacity")
        self.assertIn("klog_pending::Dequeue", owned)
        self.assertNotIn("g_in_flush", PERSIST)

    def test_drain_worker_sleeps_until_the_timer_sees_the_doorbell(self) -> None:
        worker = function_body(PERSIST, "void DrainWorkerMain(")
        # The sequence is sampled before the doorbell is taken, so a ring that
        # lands in between ends the sleep at once instead of being slept on.
        self.assertLess(worker.index("&g_drain_seq"), worker.index("TakeDrainRequest"))
        self.assertIn("WaitQueueBlockIfSequenceUnchangedTimeoutCancellable", worker)
        tick = function_body(PERSIST, "void DrainDoorbellTick(")
        self.assertIn("DrainRequested", tick)
        self.assertNotIn("TakeDrainRequest", tick)
        self.assertNotIn("FlushAllAreas", tick)
        self.assertLess(tick.index("&g_drain_seq"), tick.index("WaitQueueWakeAll"))
        self.assertIn("TakeDrainRequest", worker)
        self.assertIn("FlushAllAreas()", worker)
        install = function_body(PERSIST, "bool KlogPersistInstall(")
        self.assertIn('SchedCreate(DrainWorkerMain, nullptr, "klog-drain")', install)

    def test_overflow_signature_only_for_genuine_loss(self) -> None:
        report = function_body(PERSIST, "void ReportPendingDrops(")
        take = report.index("TakeNewDrops")
        take_contention = report.index("TakeNewContentionDrops")
        guard = report.index("if (lost == 0)")
        full_guard = report.index("if (full != 0)")
        full_signature = report.index("pending queue full")
        contention_guard = report.index("if (contended != 0)")
        contention_signature = report.index("pending queue contention")
        self.assertLess(take, guard)
        self.assertLess(take_contention, guard)
        self.assertLess(guard, full_guard)
        self.assertLess(full_guard, full_signature)
        self.assertLess(contention_guard, contention_signature)
        # Each loss cause is counted on its own counter.
        counted = function_body(POLICY, "inline void CountLoss(")
        self.assertIn("EnqueueStatus::Contended", counted)
        self.assertIn("contended_lines", counted)
        self.assertIn("dropped_lines", counted)

    def test_public_flush_reports_gate_contention(self) -> None:
        self.assertIn("bool KlogPersistFlush();", PERSIST_H)
        self.assertIn("bool KlogPersistFlush()", PERSIST)

    def test_install_never_resets_a_published_queue(self) -> None:
        body = function_body(PERSIST, "bool KlogPersistInstall(")
        installed_check = body.index("__atomic_load_n(&g_installed")
        initialize = body.index("klog_pending::Initialize")
        publish = body.index("SetLogLineSink(LineSink)")
        self.assertLess(installed_check, initialize)
        self.assertLess(initialize, publish)
        self.assertNotIn("SetLogLineSink(nullptr)", body)

    def test_selftest_marker_has_an_explicit_queue_verdict(self) -> None:
        body = function_body(PERSIST, "void KlogPersistSelfTest(")
        first_drain = body.index("FlushAllAreasOwned")
        enqueue = body.index("klog_pending::Enqueue", first_drain)
        self.assertLess(first_drain, enqueue)
        self.assertIn("self-test FAILED (marker queue full)", body)


class GateContract(unittest.TestCase):
    def test_queue_has_native_concurrency_coverage(self) -> None:
        self.assertIn("add_host_test(klog_pending_ring)", HOST_CMAKE)
        self.assertIn("add_host_test(klog_persist_flood)", HOST_CMAKE)

    def test_boot_gates_reject_queue_overflow(self) -> None:
        for marker in ("[klog-persist] pending queue full", "[klog-persist] pending queue contention"):
            for source in (PROFILE, BOCHS, CTEST):
                self.assertIn(marker, source)

    def test_contract_is_wired_into_hosted_ci(self) -> None:
        self.assertIn("python3 tools/test/test-klog-persist-smp-contract.py", WORKFLOW)


if __name__ == "__main__":
    unittest.main(verbosity=2)
