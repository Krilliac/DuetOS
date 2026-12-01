#!/usr/bin/env python3
"""Meta-tests for tools/test/check-spinlock-log-order.py."""

from __future__ import annotations

import importlib.machinery
import importlib.util
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = ROOT / "tools/test/check-spinlock-log-order.py"


def load_checker():
    loader = importlib.machinery.SourceFileLoader("check_spinlock_log_order", str(SCRIPT_PATH))
    spec = importlib.util.spec_from_file_location("check_spinlock_log_order", str(SCRIPT_PATH), loader=loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


CHECKER = load_checker()


class SpinlockLogOrderTests(unittest.TestCase):
    def test_guard_without_inner_braces_stops_at_enclosing_close_brace(self) -> None:
        src = """
void CleanFn() {
    {
        SpinLockGuard g(m_lock);
        m_count += 1;
    }
    KLOG_INFO("sub", "logged safely after lock release");
}
"""
        self.assertEqual(CHECKER.scan_text("kernel/foo.cpp", src), [])

    def test_guard_with_inner_if_block_catches_trailing_log_in_same_scope(self) -> None:
        src = """
void BuggyFn() {
    SpinLockGuard g(m_lock);
    if (ready) {
        m_count += 1;
    }
    KLOG_WARN("sub", "still holding m_lock here");
}
"""
        hits = CHECKER.scan_text("kernel/foo.cpp", src)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["lock"], "m_lock")
        self.assertEqual(hits[0]["hits"][0]["line"], 7)

    def test_commented_out_guard_is_ignored(self) -> None:
        src = """
void CommentedGuard() {
    // SpinLockGuard g(m_lock);
    KLOG_WARN("sub", "no lock held");
}
"""
        self.assertEqual(CHECKER.scan_text("kernel/foo.cpp", src), [])

    def test_guard_with_const_cast_or_indexed_lock_expr_is_caught(self) -> None:
        src = """
void CastLockFn(const Proc* p, int idx) {
    {
        SpinLockGuard g(const_cast<Proc*>(p)->fd_lock);
        KLOG_WARN("sub", "logged under const_cast lock");
    }
    {
        SpinLockGuard g2(g_locks[idx]);
        SerialWrite("logged under indexed lock");
    }
}
"""
        hits = CHECKER.scan_text("kernel/foo.cpp", src)
        self.assertEqual(len(hits), 2)
        self.assertEqual(hits[0]["lock"], "const_cast<Proc*>(p)->fd_lock")
        self.assertEqual(hits[0]["hits"][0]["line"], 5)
        self.assertEqual(hits[1]["lock"], "g_locks[idx]")
        self.assertEqual(hits[1]["hits"][0]["line"], 9)

    def test_nested_guards_hoisted_log_passes_and_inner_log_caught(self) -> None:
        bad = """
void NestedBad() {
    SpinLockGuard outer(g_outer);
    {
        SpinLockGuard inner(g_inner);
        do_work();
    }
    KLOG_ONCE_WARN("sub", "outer still held after inner released");
}
"""
        hits = CHECKER.scan_text("kernel/foo.cpp", bad)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["lock"], "g_outer")
        self.assertEqual(hits[0]["hits"][0]["line"], 8)

        good = """
void NestedGood() {
    bool exhausted = false;
    {
        SpinLockGuard outer(g_outer);
        SpinLockGuard inner(g_inner);
        exhausted = true;
    }
    if (exhausted) {
        KLOG_ONCE_WARN("sub", "both locks released before logging");
    }
}
"""
        self.assertEqual(CHECKER.scan_text("kernel/foo.cpp", good), [])

    def test_kernel_tree_has_zero_spinlock_log_violations(self) -> None:
        kernel_dir = ROOT / "kernel"
        files = sorted(p for p in kernel_dir.rglob("*.cpp") if not CHECKER.is_excluded(p, ROOT))
        self.assertGreater(len(files), 100)
        findings = [
            f
            for p in files
            for f in CHECKER.scan_text(p.relative_to(ROOT).as_posix(), p.read_text(encoding="utf-8", errors="replace"))
        ]
        self.assertEqual(findings, [], f"spinlock-log-order violations found: {findings}")


if __name__ == "__main__":
    unittest.main()
