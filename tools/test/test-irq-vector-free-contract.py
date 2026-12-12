#!/usr/bin/env python3
"""IRQ vector ownership contract (w2l, C-U5 follow-up).

Every dynamic IRQ vector comes from the pool behind IrqAllocVector and goes
back through IrqFreeVector. A bare `IrqInstall(v, nullptr)` used to "release"
a vector while leaking its pool slot; IrqInstall now routes that shape to
IrqFreeVector, and this test keeps the call sites from growing back.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KERNEL = ROOT / "kernel"
TRAPS = KERNEL / "arch/x86_64/traps.cpp"

NULL_INSTALL = re.compile(r"\bIrqInstall\s*\((?:[^;()]|\([^;()]*\))*,\s*nullptr\s*\)")


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def function_body(text: str, signature: str) -> str:
    start = text.index("\n" + signature + "(")
    end = text.index("\n}", start)
    return text[start:end]


class IrqVectorFreeContract(unittest.TestCase):
    def test_no_bare_null_install_outside_traps(self) -> None:
        offenders = []
        for path in sorted(KERNEL.rglob("*")):
            if path.suffix not in (".cpp", ".h") or path == TRAPS:
                continue
            code = strip_comments(path.read_text(encoding="utf-8", errors="replace"))
            for match in NULL_INSTALL.finditer(code):
                line = code.count("\n", 0, match.start()) + 1
                offenders.append(f"{path.relative_to(ROOT)}:{line}: {match.group(0)}")
        self.assertEqual(offenders, [], "use IrqFreeVector, not IrqInstall(v, nullptr)")

    def test_free_clears_handler_before_releasing_pool_bit(self) -> None:
        body = strip_comments(function_body(TRAPS.read_text(encoding="utf-8"), "void IrqFreeVector"))
        self.assertIn("g_irq_vector_pool.IsAllocated(vector)", body)
        store = body.index("__atomic_store_n(&g_irq_handlers[vector], nullptr")
        release = body.index("g_irq_vector_pool.Free(vector)")
        self.assertLess(store, release)

    def test_install_enforces_pool_ownership(self) -> None:
        body = strip_comments(function_body(TRAPS.read_text(encoding="utf-8"), "void IrqInstall"))
        self.assertIn("IrqVectorIsPoolAllocatable(vector)", body)
        self.assertIn("IrqFreeVector(vector)", body)
        self.assertIn("g_irq_vector_pool.IsAllocated(vector)", body)

    def test_hda_masks_msi_before_freeing_vector(self) -> None:
        hda = strip_comments((KERNEL / "drivers/audio/hda.cpp").read_text(encoding="utf-8"))
        body = function_body(hda, "void TeardownMsi")
        intctl = body.index("Mmio32Write(a, kHdaRegIntctl, 0)")
        msi_off = body.index("hdr & ~(1u << 16)")
        free = body.index("arch::IrqFreeVector(g.msi_vector)")
        self.assertLess(intctl, free)
        self.assertLess(msi_off, free)

    def test_sci_above_isa_band_uses_the_pool(self) -> None:
        sci = strip_comments((KERNEL / "acpi/acpi_sci.cpp").read_text(encoding="utf-8"))
        self.assertIn("arch::IrqAllocVector()", sci)
        self.assertRegex(sci, r"sci_irq\s*<\s*kIsaIrqCount\s*\)\s*\?\s*static_cast<u8>\(0x20 \+ sci_irq\)")


if __name__ == "__main__":
    unittest.main()
