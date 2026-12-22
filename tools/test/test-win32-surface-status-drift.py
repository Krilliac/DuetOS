#!/usr/bin/env python3
"""Contract: Win32-Surface-Status.md must not drift from the source it describes.

Pins: the generated STUB/GAP marker count (AUTO:stub-gap-markers) equals the
documented git grep; claims the source disproved (LoadImage file loading, file
IOCP, WSAEventSelect, 10 ms WSA polling, unnamed NtCreateEvent / NtCreateMutant,
waveOut callbacks) stay gone; gen-wiki-auto --check is clean; thunk-row
classification (NotImpl/Stub offsets are STUB, a userland DLL
export is reported as present, never as REAL).

Usage: python3 tools/test/test-win32-surface-status-drift.py
"""

import importlib.util
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DOC = REPO / "wiki" / "reference" / "Win32-Surface-Status.md"
NET_DOC = REPO / "wiki" / "networking" / "Network-Stack.md"
GEN = REPO / "tools" / "build" / "gen-wiki-auto.py"
REGEN = "python3 tools/build/gen-wiki-auto.py wiki/reference/Win32-Surface-Status.md"
MARKER_BLOCK_RE = re.compile(
    r"<!-- AUTO:stub-gap-markers[^>]*START -->(.*?)<!-- AUTO:stub-gap-markers END -->", re.S)
STALE_STATUS = ("`LR_LOADFROMFILE` not implemented", "**WSAEventSelect** event mode — STUB",
                "overlapped completion remains DEFERRED",
                "REAL on PE32 only", "x64 `kernel32` has no file-IOCP binding",
                "the x64 `kernel32` does not call these ops yet",
                "`NtCreateEvent` and `NtCreateMutant` drop `ObjectAttributes`",
                "no `waveOut` completion callbacks")
STALE_NET = ("polls every 10 ms", "IOCP overlapped socket reads are still out of scope",
             "async winsock surface deferred")


def _load_gen():
    spec = importlib.util.spec_from_file_location("gen_wiki_auto", GEN)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Win32SurfaceStatusDrift(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gen = _load_gen()
        cls.text = DOC.read_text(encoding="utf-8")

    def test_marker_count_generated_and_matches_git_grep(self):
        m = MARKER_BLOCK_RE.search(self.text)
        self.assertIsNotNone(m, "marker count must be an AUTO:stub-gap-markers block; run " + REGEN)
        total = re.search(r"\*\*(\d+)\*\* markers", m.group(1))
        self.assertIsNotNone(total, "AUTO block has no '**N** markers' line; run " + REGEN)
        if shutil.which("git") is None or not (REPO / ".git").exists():
            self.skipTest("git unavailable")
        out = subprocess.run(
            ["git", "grep", "-nE", "// (STUB|GAP):", "--", "userland/libs/", "kernel/subsystems/win32/"],
            cwd=REPO, capture_output=True, text=True, errors="replace")
        self.assertIn(out.returncode, (0, 1), out.stderr)
        expected = len([ln for ln in out.stdout.split("\n") if ln])
        self.assertEqual(int(total.group(1)), expected, "marker count drifted; run " + REGEN)

    def test_stale_claims_absent(self):
        flat = re.sub(r"\s+", " ", self.text)
        for phrase in STALE_STATUS:
            self.assertNotIn(phrase, flat)
        self.assertIsNone(re.search(r"file-backed overlapped[^\n]*DEFERRED", self.text, re.I))
        self.assertIsNone(re.search(r"documented in this page\s+rather than via inline markers", self.text),
                          "userland DLLs DO carry inline STUB/GAP markers")
        net = NET_DOC.read_text(encoding="utf-8")
        net = re.sub(r"[\s>]+", " ", net)
        for phrase in STALE_NET:
            self.assertNotIn(phrase, net)

    def test_gen_wiki_auto_check_clean(self):
        r = subprocess.run([sys.executable, str(GEN), "--check", str(DOC.relative_to(REPO))],
                           cwd=REPO, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_offset_status_rules(self):
        self.assertEqual(self.gen._offset_status("kOffReturnStatusNotImpl"), "STUB")
        self.assertEqual(self.gen._offset_status("kOffTestOnlyStub"), "STUB")
        self.assertEqual(self.gen._offset_status("kOffMissLogger"), "STUB")
        self.assertEqual(self.gen._offset_status("kOffMissLoggerStatus"), "STUB")
        noop = [o for o in sorted(self.gen._NOOP_OFFSETS) if not o.endswith("Stub") and "NotImpl" not in o]
        self.assertTrue(noop)
        self.assertEqual(self.gen._offset_status(noop[0]), "NOOP")
        self.assertEqual(self.gen._offset_status("kOffTestOnlyPlainHandler"), "REAL")

    def test_classify_row_reports_dll_export_without_claiming_real(self):
        with tempfile.TemporaryDirectory() as tmp:
            lib = Path(tmp) / "userland" / "libs" / "foo"
            lib.mkdir(parents=True)
            (lib / "foo.c").write_text(
                "__declspec(dllexport) int __stdcall Bar(void) { return 1; }\n"
                "__declspec(dllexport) void* Baz(int x) { return 0; }\n"
                "static int Hidden(void) { return 0; }\n", encoding="utf-8")
            self.assertEqual(self.gen._dll_source_exports(Path(tmp), "FOO.dll"), frozenset({"Bar", "Baz"}))
            self.assertEqual(self.gen._dll_source_exports(Path(tmp), "missing.dll"), frozenset())
            status, routed = self.gen._classify_row("foo.dll", "Bar", "kOffReturnStatusNotImpl", Path(tmp))
            self.assertEqual(status, "DLL")
            self.assertIn("kOffReturnStatusNotImpl", routed)
            status, _ = self.gen._classify_row("foo.dll", "Qux", "kOffReturnStatusNotImpl", Path(tmp))
            self.assertEqual(status, "STUB")


if __name__ == "__main__":
    unittest.main()
