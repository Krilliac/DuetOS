#!/usr/bin/env python3
"""Contract: IOMMU fail-closed wiring from lane LG-iommu-hardening.

WHY
    The host tests drive pure helpers (BootIommuEnableSkipped,
    IommuApplyFirmwareTableVerdict, VtdPagingBuildWithOps). These checks pin
    the kernel call sites, which no host test reaches:
    1. boot_bringup resolves `iommu=off` through BootIommuEnableSkipped and
       feeds DmarTableRejected/IvrsTableRejected/IommuTableMaybeHidden into
       IommuApplyFirmwareTableVerdict, panicking on a refusal.
    2. DmarInit/IvrsInit mark g_table_rejected on a mapping or parse failure
       and never use the lookup that reads "unusable" as "absent".
    3. VtdPagingBuildWithOps refuses a hardware with neither SLLPS size
       (Unsupported) and VtdPagingSelfTest, which runs at boot in debug
       builds, skips on exactly that error instead of panicking: init and
       self-test must not drift apart.
    4. Per-device domains pre-map unity regions with the hardware SLLPS bits
       stored in VtdPagingState, never with hard-coded true.

USAGE
    python3 tools/test/test-iommu-failclosed-wiring-contract.py
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
IOMMU = ROOT / "kernel" / "drivers" / "iommu"


def body(src: str, signature: str) -> str:
    start = src.index(signature)
    brace = src.index("{", start)
    depth = 0
    for i in range(brace, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[brace : i + 1]
    raise AssertionError("unbalanced braces after " + signature)


class IommuFailClosedWiring(unittest.TestCase):
    def test_boot_uses_policy_helper_and_firmware_verdict(self) -> None:
        src = (ROOT / "kernel" / "core" / "boot_bringup.cpp").read_text(encoding="utf-8")
        self.assertIn("BootIommuEnableSkipped(cmdline)", src)
        self.assertNotRegex(src, r'(?:strstr|Contains|HasToken)\w*\([^)]*"iommu=off"')
        m = re.search(
            r"IommuApplyFirmwareTableVerdict\(\s*[\w:]*IommuRequireEffective\(\),\s*"
            r"[\w:]*DmarTableRejected\(\),\s*[\w:]*IvrsTableRejected\(\),\s*"
            r"[\w:]*IommuTableMaybeHidden\(\)\s*\)\s*"
            r"\.has_value\(\)\s*\)\s*\{\s*[\w:]*Panic\(",
            src,
        )
        self.assertIsNotNone(m, "boot must panic when the firmware-table verdict refuses")

    def test_table_init_marks_rejection(self) -> None:
        for name, fn in (("dmar.cpp", "void DmarInit"), ("ivrs.cpp", "void IvrsInit")):
            src = (IOMMU / name).read_text(encoding="utf-8")
            fbody = body(src, fn)
            self.assertGreaterEqual(fbody.count("g_table_rejected = true;"), 3, name)
            self.assertNotIn("AcpiFindTablePhys", fbody, name)
            self.assertRegex(fbody, r"mapped == nullptr \|\| len == 0u\)\s*\{\s*g_table_rejected = true;", name)
            self.assertRegex(fbody, r"if \(!\w+::duetos_\w+_parse\([^\n]*\)\)\s*\{\s*g_table_rejected = true;", name)  # nested parens in the call

    def test_selftest_skips_exactly_when_init_is_unsupported(self) -> None:
        src = (IOMMU / "vtd_paging.cpp").read_text(encoding="utf-8")
        build = body(src, "VtdPagingBuildWithOps(const PageTableMemOps& ops,")
        self.assertRegex(
            build,
            r"!cfg\.hw_supports_1g && !cfg\.hw_supports_2m\)\s*return[^;]*ErrorCode::Unsupported",
        )
        st = body(src, "void VtdPagingSelfTest()")
        skip = st.index("ErrorCode::Unsupported")
        kassert = st.index('KASSERT(init_result.has_value()')
        self.assertLess(skip, kassert, "Unsupported skip must precede the init KASSERT")
        self.assertIn("selftest skipped", st)
        self.assertRegex(st[skip:kassert], r"return;")

    def test_isolated_domain_unity_uses_hw_sllps(self) -> None:
        src = (IOMMU / "vtd_paging.cpp").read_text(encoding="utf-8")
        assign = body(src, "VtdAssignDeviceDomainWithOps(const PageTableMemOps& ops, VtdPagingState& state,")
        self.assertIn("state.hw_supports_1g, state.hw_supports_2m", assign)
        self.assertNotIn("/*allow_1g=*/true", assign)


if __name__ == "__main__":
    unittest.main()
