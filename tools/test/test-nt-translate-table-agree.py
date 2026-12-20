#!/usr/bin/env python3
"""The NT translator's hand-written syscall numbers must agree with the
generated NT table, and NtSetInformationThread must be reachable from the
ntdll facade.

WHY
    translate.cpp keeps its own `kNt*` enum of NT syscall numbers while the
    generated table (nt_syscall_table_generated.h, consumed by nt_dispatch.cpp
    for the int 0x2E gate, which is not installed in the IDT) carries its own. When the two
    disagree (NtGetCurrentProcessorNumber was 0xDA in one and 0xFC in the
    other) the call is dispatched on one number and handled on another.
    NtSetInformationThread has a full handler in translate.cpp but the table
    marked it kSysNtNotImpl, so the gate answered STATUS_NOT_IMPLEMENTED
    before the handler could run (triage-B S29).

CHECKS
    * every kNt<Name> value in translate.cpp equals the number the table
      carries for Nt<Name> (names absent from the table are skipped);
    * NtSetInformationThread maps to SYS_NT_INVOKE in both tables (table
      metadata only; the int 0x2E gate is unwired and its argument convention
      differs from SYS_NT_INVOKE, tracked as a GAP in the Roadmap);
    * the ntdll NtSetInformationThread facade issues SYS_NT_INVOKE with
      rdi = the translator's kNtSetInformationThread number, and the translator
      dispatches that number to NtDoSetInformationThread;
    * the committed header's rows equal a fresh gen-nt-shim.py run (compared
      row by row, so clang-format layout does not matter).

Usage: python3 tools/test/test-nt-translate-table-agree.py
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TRANSLATE = ROOT / "kernel/subsystems/translation/translate.cpp"
HEADER = ROOT / "kernel/subsystems/win32/nt_syscall_table_generated.h"
FACADE = ROOT / "userland/libs/ntdll/ntdll_facades.c"
GEN = ROOT / "tools/win32-compat/gen-nt-shim.py"
CSV = ROOT / "tools/win32-compat/nt-syscalls-x64.csv"
VERSION = "Windows 11 and Server (11 25H2)"

ROW_RE = re.compile(r'\{"(Nt\w+)", 0x([0-9a-f]{4}), ([^}]*)\},')
ENUM_RE = re.compile(r"\bk(Nt\w+)\s*=\s*(0x[0-9A-Fa-f]+)\s*,")


def translator_numbers() -> dict[str, int]:
    text = TRANSLATE.read_text(encoding="utf-8")
    anchor = text.index("kNtClose")
    start = text.rindex("enum : u64", 0, anchor)
    end = text.index("};", anchor)
    return {name: int(value, 16) for name, value in ENUM_RE.findall(text[start:end])}


def table_rows() -> list[tuple[str, int, str]]:
    text = HEADER.read_text(encoding="utf-8")
    return [(n, int(x, 16), m.strip()) for n, x, m in ROW_RE.findall(text)]


class NtTranslateTableAgree(unittest.TestCase):
    def test_enum_parsed(self) -> None:
        nums = translator_numbers()
        self.assertGreater(len(nums), 10)
        self.assertIn("NtGetCurrentProcessorNumber", nums)

    def test_translator_numbers_match_table(self) -> None:
        by_name: dict[str, set[int]] = {}
        for name, num, _ in table_rows():
            by_name.setdefault(name, set()).add(num)
        checked = 0
        for name, num in translator_numbers().items():
            if name not in by_name:
                continue
            checked += 1
            self.assertEqual({num}, by_name[name], f"{name}: translate.cpp 0x{num:04x} vs table {sorted(by_name[name])}")
        self.assertGreater(checked, 10)

    def test_set_information_thread_table_metadata(self) -> None:
        rows = [r for r in table_rows() if r[0] == "NtSetInformationThread"]
        self.assertGreaterEqual(len(rows), 2, "expected a bedrock and an all-calls row")
        for _, _, mapping in rows:
            self.assertIn("SYS_NT_INVOKE", mapping)

    def test_set_information_thread_facade_reaches_handler(self) -> None:
        num = translator_numbers()["NtSetInformationThread"]
        facade = FACADE.read_text(encoding="utf-8")
        m = re.search(r"NtSetInformationThread\(HANDLE.*?\n\}", facade, re.S)
        self.assertIsNotNone(m, "NtSetInformationThread facade not found")
        body = m.group(0)
        self.assertIn("int $0x80", body, "facade makes no syscall")
        self.assertIn("(long long)56) /* SYS_NT_INVOKE */", body)
        self.assertIn(f'"D"((long long)0x{num:04X})', body)
        for reg in ('"S"', '"d"', '"r"(r10)', '"r"(r8)'):
            self.assertIn(reg, body)
        text = TRANSLATE.read_text(encoding="utf-8")
        self.assertRegex(text, r"case kNtSetInformationThread:[^;]*;\s*r = \{true, NtDoSetInformationThread\(frame\)\};")

    def test_header_is_fresh(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "fresh.h"
            subprocess.run(
                [sys.executable, str(GEN), "--csv", str(CSV), "--version", VERSION, "--out", str(out)],
                check=True, capture_output=True, cwd=ROOT, env={**os.environ, "PYTHONUTF8": "1"})
            fresh = ROW_RE.findall(out.read_text(encoding="utf-8"))
            committed = ROW_RE.findall(HEADER.read_text(encoding="utf-8"))
            self.assertGreater(len(committed), 400)
            self.assertEqual(fresh, committed,
                             "nt_syscall_table_generated.h rows are stale: rerun tools/win32-compat/gen-nt-shim.py")



if __name__ == "__main__":
    unittest.main()
