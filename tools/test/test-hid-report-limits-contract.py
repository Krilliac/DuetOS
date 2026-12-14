#!/usr/bin/env python3
"""Contract: the C++ gamepad HID walk and the Rust usbhid parser agree on limits.

kernel/drivers/input/hid_gamepad.h and kernel/drivers/usb/hid_rust/src/lib.rs
each spell the Report Count cap and the Input-report bit limit as their own
literal (no shared header crosses the C++/Rust FFI boundary). A descriptor one
parser accepts and the other rejects would bind as a mouse but not a gamepad
(or the reverse), so the values must stay equal. This test evaluates both
definitions and fails on drift.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CPP = ROOT / "kernel/drivers/input/hid_gamepad.h"
RUST = ROOT / "kernel/drivers/usb/hid_rust/src/lib.rs"

# name -> (C++ constant, Rust constant)
PAIRS = {
    "report count cap": ("kGamepadHidMaxReportCount", "MAX_REPORT_COUNT"),
    "input report bits": ("kGamepadMaxInputReportBits", "MAX_INPUT_REPORT_BITS"),
}


def _fold(node: ast.AST) -> int:
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mult)):
        lhs, rhs = _fold(node.left), _fold(node.right)
        return lhs + rhs if isinstance(node.op, ast.Add) else lhs * rhs
    raise ValueError(f"unsupported expression node: {ast.dump(node)}")


def eval_int_expr(expr: str) -> int:
    """Fold a literal integer sum/product such as `4096u * 8u` (no eval)."""
    cleaned = re.sub(r"(?<=[0-9A-Fa-f])[uU][lL]{0,2}\b", "", expr.strip())
    return _fold(ast.parse(cleaned, mode="eval").body)


def cpp_value(text: str, name: str) -> int:
    m = re.search(rf"inline\s+constexpr\s+u32\s+{name}\s*=\s*([^;]+);", text)
    if m is None:
        raise AssertionError(f"{name} not found in {CPP}")
    return eval_int_expr(m.group(1))


def rust_value(text: str, name: str) -> int:
    m = re.search(rf"^const\s+{name}\s*:\s*u32\s*=\s*([^;]+);", text, re.M)
    if m is None:
        raise AssertionError(f"{name} not found in {RUST}")
    return eval_int_expr(m.group(1))


class HidReportLimitsContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cpp = CPP.read_text(encoding="utf-8")
        cls.rust = RUST.read_text(encoding="utf-8")

    def test_limits_match(self) -> None:
        for label, (cpp_name, rust_name) in PAIRS.items():
            with self.subTest(label):
                self.assertEqual(cpp_value(self.cpp, cpp_name), rust_value(self.rust, rust_name))

    def test_expected_values(self) -> None:
        self.assertEqual(rust_value(self.rust, "MAX_REPORT_COUNT"), 4096)
        self.assertEqual(rust_value(self.rust, "MAX_INPUT_REPORT_BITS"), 4096 * 8)

    def test_both_passes_use_the_limit(self) -> None:
        # Summary pass and mouse-layout pass both route Input items through
        # the checked helper instead of saturating u32 arithmetic.
        self.assertGreaterEqual(self.rust.count("add_input_bits(out.input_bits_total"), 1)
        self.assertGreaterEqual(self.rust.count("add_input_bits(bit_cursor"), 1)


if __name__ == "__main__":
    unittest.main()
