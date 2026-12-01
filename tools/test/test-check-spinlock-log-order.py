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


if __name__ == "__main__":
    unittest.main()
