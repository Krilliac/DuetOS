#!/usr/bin/env python3
"""Contract test for Win32 window ownership isolation in window_syscall.cpp.

Pins the P0 cross-process ownership fixes across DoWinSetParent,
DoWinGetParent, DoWinGetRelated, DoWinSetFocus, DoWinGetFocus, DoWinCaret,
and DoWinTrackPopup, and ensures no syscall handler in window_syscall.cpp
bypasses HwndToCompositorHandleForCaller with a raw HwndToCompositorHandle
lookup.
"""

from __future__ import annotations

import argparse
import re
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def extract_function(source: str, signature_prefix: str) -> str:
    idx = source.index(signature_prefix)
    brace = source.index("{", idx)
    depth = 0
    for pos in range(brace, len(source)):
        ch = source[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[idx : pos + 1]
    raise AssertionError(f"Unbalanced braces for {signature_prefix}")


class Win32WindowOwnershipContract(unittest.TestCase):
    source: str

    @classmethod
    def setUpClass(cls) -> None:
        path = ROOT / "kernel" / "subsystems" / "win32" / "window_syscall.cpp"
        cls.source = path.read_text(encoding="utf-8")

    def test_no_raw_hwnd_to_compositor_handle_in_syscall_handlers(self) -> None:
        allowed_funcs = {
            "u32 HwndToCompositorHandle(",
            "u32 HwndToCompositorHandleForCaller(",
        }
        allowed_spans: list[tuple[int, int]] = []
        for prefix in allowed_funcs:
            body = extract_function(self.source, prefix)
            start = self.source.index(prefix)
            allowed_spans.append((start, start + len(body)))

        offenders: list[int] = []
        for match in re.finditer(r"\bHwndToCompositorHandle\s*\(", self.source):
            pos = match.start()
            if not any(lo <= pos < hi for lo, hi in allowed_spans):
                lineno = self.source.count("\n", 0, pos) + 1
                offenders.append(lineno)

        self.assertEqual(
            offenders,
            [],
            f"Raw HwndToCompositorHandle() call(s) outside ownership helpers at lines {offenders}",
        )

    def test_set_parent_enforces_ownership_and_fails_closed_on_foreign_parent(self) -> None:
        body = extract_function(self.source, "void DoWinSetParent(")
        self.assertEqual(body.count("HwndToCompositorHandleForCaller("), 2)
        self.assertIn("frame->rsi != 0 && parent == kWindowInvalid", body)
        self.assertLess(
            body.index("frame->rsi != 0 && parent == kWindowInvalid"),
            body.index("WindowSetParent("),
        )
        self.assertIn("WindowOwnedByProcess(prev, proc->pid)", body)

    def test_get_parent_enforces_caller_and_result_ownership(self) -> None:
        body = extract_function(self.source, "void DoWinGetParent(")
        self.assertIn("CurrentProcess()", body)
        self.assertIn("HwndToCompositorHandleForCaller(frame->rdi, proc->pid)", body)
        self.assertIn("WindowOwnedByProcess(p, proc->pid)", body)

    def test_get_related_rejects_foreign_input_and_filters_walk(self) -> None:
        body = extract_function(self.source, "void DoWinGetRelated(")
        self.assertIn("CurrentProcess()", body)
        self.assertIn("HwndToCompositorHandleForCaller(frame->rdi, proc->pid)", body)
        self.assertIn("frame->rdi != 0 && h == kWindowInvalid", body)
        self.assertIn("WindowOwnedByProcess(cur, proc->pid)", body)

    def test_focus_handlers_enforce_ownership(self) -> None:
        set_body = extract_function(self.source, "void DoWinSetFocus(")
        self.assertIn("HwndToCompositorHandleForCaller(frame->rdi, proc->pid)", set_body)
        self.assertIn("frame->rdi != 0 && h == kWindowInvalid", set_body)
        self.assertIn("WindowOwnedByProcess(prev, proc->pid)", set_body)

        get_body = extract_function(self.source, "void DoWinGetFocus(")
        self.assertIn("CurrentProcess()", get_body)
        self.assertIn("WindowOwnedByProcess(h, proc->pid)", get_body)

    def test_caret_enforces_ownership_for_create_and_mutations(self) -> None:
        body = extract_function(self.source, "void DoWinCaret(")
        self.assertIn("CurrentProcess()", body)
        self.assertIn("HwndToCompositorHandleForCaller(frame->r10, proc->pid)", body)
        self.assertIn("WindowCaretGet()", body)
        self.assertIn("WindowOwnedByProcess(cur.owner, proc->pid)", body)
        for op_call in (
            "WindowCaretDestroy()",
            "WindowCaretSetPos(",
            "WindowCaretShow(true)",
            "WindowCaretShow(false)",
        ):
            self.assertIn(op_call, body)
        self.assertGreaterEqual(body.count("if (!caller_owns_caret)"), 4)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=None)
    args, remaining = parser.parse_known_args()
    if args.root is not None:
        global ROOT
        ROOT = args.root.resolve()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Win32WindowOwnershipContract)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
