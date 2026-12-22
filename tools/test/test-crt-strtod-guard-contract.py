#!/usr/bin/env python3
"""duet_strtod.h may use its one-operation double path only where double
arithmetic is done in double precision.

clang reports __FLT_EVAL_METHOD__ == 0 for i386 with SSE but without SSE2,
although doubles are computed on x87 there, so the method macro alone is not
enough. This preprocesses the shipping header for each case. Set CLANG to pick
the compiler.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import unittest
from pathlib import Path

HEADER = Path(__file__).resolve().parents[2] / "userland" / "libs" / "common" / "duet_strtod.h"


def has_exact_path(*flags: str) -> bool:
    clang = os.environ.get("CLANG") or shutil.which("clang-18") or shutil.which("clang")
    if not clang:
        raise AssertionError("no clang found; set CLANG")
    macros = subprocess.run(
        [clang, *flags, "-ffreestanding", "-x", "c", "-E", "-dM", str(HEADER)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return "DUET_STRTOD_HAS_EXACT_PATH" in macros


class ExactPathGuard(unittest.TestCase):
    def test_used_where_doubles_are_sse2(self) -> None:
        self.assertTrue(has_exact_path("--target=x86_64-pc-windows-msvc"))
        # Spelled out: clang 18's default i686 CPU has no SSE, clang 22's has SSE2.
        self.assertTrue(has_exact_path("--target=i686-pc-windows-msvc", "-msse2"))

    def test_left_out_where_doubles_are_x87(self) -> None:
        self.assertFalse(has_exact_path("--target=i686-pc-windows-msvc", "-mno-sse"))
        self.assertFalse(has_exact_path("--target=i686-pc-windows-msvc", "-msse", "-mno-sse2"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
