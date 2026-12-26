#!/usr/bin/env python3
"""Contract: no caller tests a text role's height against a pixel literal.

WHY
    The pixel height of a chrome text role comes from the UI metrics table
    (kernel/drivers/video/ui_metrics.h): Title is 13 px below 1600 px wide
    and 14 px from there. The taskbar asked "is this theme on the TrueType
    font?" with `ChromeTextRoleHeight(ChromeTextRole::Title) == 13u`. At
    1920x1080 that is false on a TrueType theme, so the dock clock took the
    bitmap row offsets and printed the time over the date.

    A role height is a size to lay out with, not a way to tell the font
    path: `ChromeTextUsesTtf()` (chrome_text_layout.h) answers that.

CHECKS (kernel sources, comments stripped)
    - no `ChromeTextRoleHeight(...) == N` or `!= N` with an integer literal;
    - the scan really saw ChromeTextRoleHeight callers (a scan that finds
      none proves nothing).
"""

from __future__ import annotations

import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

CALL = re.compile(r"\bChromeTextRoleHeight\s*\(")
LITERAL_TEST = re.compile(r"\bChromeTextRoleHeight\s*\([^()]*\)\s*[=!]=\s*\d")
LITERAL_TEST_REVERSED = re.compile(r"\b\d+[uU]?\s*[=!]=\s*ChromeTextRoleHeight\s*\(")


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def kernel_sources() -> list[str]:
    out = subprocess.run(
        ["git", "-C", str(ROOT), "grep", "-lE", r"ChromeTextRoleHeight", "--", "kernel"],
        capture_output=True, text=True, check=False,
    ).stdout.split()
    return [rel for rel in out if rel.endswith((".cpp", ".h"))]


class ChromeTextSizeLiteralContract(unittest.TestCase):
    def test_no_role_height_is_compared_with_a_literal(self) -> None:
        callers = 0
        offenders: list[str] = []
        for rel in kernel_sources():
            text = strip_comments((ROOT / rel).read_text(encoding="utf-8"))
            callers += len(CALL.findall(text))
            for number, line in enumerate(text.splitlines(), 1):
                if LITERAL_TEST.search(line) or LITERAL_TEST_REVERSED.search(line):
                    offenders.append(f"{rel}:{number}: {line.strip()}")
        self.assertGreater(callers, 10, "scan found too few ChromeTextRoleHeight callers to mean anything")
        self.assertEqual(offenders, [], "a text role height is compared with a pixel literal")


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)
