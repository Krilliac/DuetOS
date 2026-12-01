#!/usr/bin/env python3
"""Contract: VT-d paging setup is wired unconditionally outside DUETOS_BOOT_SELFTEST.

WHY
    Previously `VtdPagingInit()` was only invoked inside
    `DUETOS_BOOT_SELFTEST(VtdPagingSelfTest())`, and `IommuInit()` had zero
    callers. On builds with `DUETOS_BOOT_SELFTESTS=OFF` (Release/LTO), VT-d
    page tables were never initialized so `IommuEnableAtBoot()` failed with
    `BadState` and silently left DMA translation disabled.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BOOT_BRINGUP = (ROOT / "kernel/core/boot_bringup.cpp").read_text(encoding="utf-8")
IOMMU_CPP = (ROOT / "kernel/drivers/iommu/iommu.cpp").read_text(encoding="utf-8")


def mask_comments_and_literals(source: str) -> str:
    pattern = re.compile(
        r"//[^\n]*|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'",
        re.MULTILINE,
    )
    return pattern.sub(" ", source)


def function_body(source: str, signature: str) -> str:
    masked = mask_comments_and_literals(source)
    match = re.search(signature + r"\s*\([^;{}]*\)\s*\{", masked)
    if match is None:
        raise AssertionError(f"missing function: {signature}")
    opening = masked.find("{", match.start())
    depth = 0
    for idx in range(opening, len(masked)):
        if masked[idx] == "{":
            depth += 1
        elif masked[idx] == "}":
            depth -= 1
            if depth == 0:
                return masked[opening + 1 : idx]
    raise AssertionError(f"unbalanced braces in {signature}")


def strip_boot_selftest_calls(code: str) -> str:
    out: list[str] = []
    pos = 0
    for match in re.finditer(r"\bDUETOS_BOOT_SELFTEST\s*\(", code):
        out.append(code[pos : match.start()])
        paren = code.find("(", match.start())
        depth = 0
        end = paren
        for i in range(paren, len(code)):
            if code[i] == "(":
                depth += 1
            elif code[i] == ")":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
        pos = end
    out.append(code[pos:])
    return "".join(out)


def has_unconditional_vtd_init(bringup_code: str, iommu_code: str) -> bool:
    stripped = strip_boot_selftest_calls(mask_comments_and_literals(bringup_code))
    direct_vtd = re.search(r"\bVtdPagingInit\s*\(", stripped)
    via_iommu = re.search(r"\bIommuInit\s*\(", stripped)
    iommu_calls_vtd = bool(re.search(r"\bVtdPagingInit\s*\(", function_body(iommu_code, r"void\s+IommuInit")))
    if direct_vtd is not None:
        enable_match = re.search(r"\bIommuEnableAtBoot\s*\(", stripped)
        return enable_match is not None and direct_vtd.start() < enable_match.start()
    if via_iommu is not None and iommu_calls_vtd:
        enable_match = re.search(r"\bIommuEnableAtBoot\s*\(", stripped)
        return enable_match is not None and via_iommu.start() < enable_match.start()
    return False


class IommuVtdInitContract(unittest.TestCase):
    def test_boot_bringup_initializes_vtd_paging_outside_selftest_macro(self) -> None:
        self.assertTrue(
            has_unconditional_vtd_init(BOOT_BRINGUP, IOMMU_CPP),
            "VtdPagingInit (directly or via IommuInit) must run outside DUETOS_BOOT_SELFTEST before IommuEnableAtBoot",
        )

    def test_iommu_init_gates_vtd_paging_on_vtd_available(self) -> None:
        body = function_body(IOMMU_CPP, r"void\s+IommuInit")
        self.assertIn("VtdAvailable()", body)
        self.assertIn("VtdPagingInit()", body)
        self.assertLess(body.index("VtdAvailable()"), body.index("VtdPagingInit()"))

    def test_parser_rejects_comments_and_selftest_only_calls(self) -> None:
        selftest_only = """
        void BootBringupKernelServices() {
            // IommuInit();
            DUETOS_BOOT_SELFTEST(VtdPagingSelfTest());
            DUETOS_BOOT_SELFTEST(VtdPagingInit());
            IommuEnableAtBoot();
        }
        """
        self.assertFalse(has_unconditional_vtd_init(selftest_only, IOMMU_CPP))

        late_init = """
        void BootBringupKernelServices() {
            IommuEnableAtBoot();
            IommuInit();
        }
        """
        self.assertFalse(has_unconditional_vtd_init(late_init, IOMMU_CPP))


if __name__ == "__main__":
    unittest.main(verbosity=2)
