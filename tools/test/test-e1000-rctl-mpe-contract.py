#!/usr/bin/env python3
"""Contract: the e1000 datapath enable writes RCTL from E1000RxControlWord().

The host test test_e1000_rctl_mpe pins the helper's bits (MPE on, UPE off); this
keeps the driver from going back to a literal that would bypass the helper.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NET = ROOT / "kernel" / "drivers" / "net" / "net.cpp"


class E1000RctlContract(unittest.TestCase):
    def test_enable_datapath_uses_the_helper(self) -> None:
        text = NET.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"^bool E1000EnableDatapath\(E1000Ctx& ctx\)\s*\{", text, re.M)
        self.assertIsNotNone(m, "E1000EnableDatapath definition not found")
        body = text[m.end() : m.end() + 3000]
        self.assertRegex(body, r"const u32 rctl = E1000RxControlWord\(\);")
        self.assertRegex(body, r"E1000Write\(ctx, kE1000RegRctl, rctl\);")

    def test_no_other_literal_rctl_write(self) -> None:
        text = NET.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r"E1000Write\(\s*ctx,\s*kE1000RegRctl,\s*([^)]*)\)", text):
            self.assertIn(m.group(1).strip(), ("rctl", "0", "0u"), f"literal RCTL write: {m.group(0)}")


if __name__ == "__main__":
    unittest.main()
