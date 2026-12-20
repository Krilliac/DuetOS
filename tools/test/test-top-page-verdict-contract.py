#!/usr/bin/env python3
"""Contract: the top-page smoke's verdict tolerates one expected kill, no more.

WHY
    tools/test/top-page-syscall-smoke.sh grades its boot with
    tools/test/top-page-verdict.py, which removes one expected ring-3 kill
    record before running the strict boot verifier. A tolerance like that
    must not quietly widen (accept a second kill, another task's kill or a
    kernel fault), and the strings it keys on live in three other places
    (the ring-3 probe, the kernel launcher, the Linux-leg handler blob). This
    test runs the tool's synthetic-log self-test and pins those strings, so a
    reworded kernel line cannot turn the smoke into a check that never
    matches.

USAGE
    python3 tools/test/test-top-page-verdict-contract.py
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools/test/top-page-verdict.py"
SMOKE = ROOT / "tools/test/top-page-syscall-smoke.sh"
PROBE_C = ROOT / "userland/apps/top_page_probe/top_page_probe.c"
LAUNCHER = ROOT / "kernel/arch/x86_64/va_ceiling_probe.cpp"
BLOB = ROOT / "kernel/arch/x86_64/va_ceiling_probe.S"
TRAPS = ROOT / "kernel/arch/x86_64/traps.cpp"
SCHED = ROOT / "kernel/sched/sched.cpp"


def load_tool():
    spec = importlib.util.spec_from_file_location("top_page_verdict", TOOL)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class VerdictSelfTest(unittest.TestCase):
    def test_self_test_passes(self) -> None:
        done = subprocess.run([sys.executable, str(TOOL), "--self-test"], capture_output=True, text=True,
                              timeout=120, check=False)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("self-test OK", done.stdout)

    def test_only_the_kill_head_is_droppable(self) -> None:
        tool = load_tool()
        patterns = [p.pattern for p in tool.KILL_DUMP_DROPPABLE]
        for pattern in patterns:
            self.assertTrue(pattern.startswith(rb"^"), "droppable shapes must be anchored")
        self.assertIn(rb"^\[task-kill\] ring-3 task took #PF", patterns)
        self.assertFalse(any(b"PANIC" in p or b"FAIL" in p or b"#GP" in p for p in patterns),
                         "a kernel fault, a FAIL line or a #GP kill must never be droppable")

    def test_strict_verifier_still_decides(self) -> None:
        text = TOOL.read_text(encoding="utf-8")
        self.assertIn("vbv.verify_boot_log(filtered", text)
        self.assertIn('expected_exit_class="pass"', text)


class StringsMatchTheirEmitters(unittest.TestCase):
    def test_announcement_matches_the_probe(self) -> None:
        tool = load_tool()
        c = PROBE_C.read_text(encoding="utf-8")
        self.assertIn('line_str("[top-page-probe] expect one ring-3 fault (unmapped fetch) va=");', c)
        self.assertIn('line_str(" pid=");', c)
        self.assertIsNotNone(tool.ANNOUNCE_RE.fullmatch(
            b"[top-page-probe] expect one ring-3 fault (unmapped fetch) va=0x7ffffffff000 pid=0x2a"))
        self.assertIn('line_str("[smoke] top-page-syscall OK");', c)
        self.assertIn("#define TP_CEILING 0x00007FFFFFFFF000ULL", c)
        self.assertEqual(tool.CEILING, 0x7FFFFFFFF000)

    def test_kernel_lines_match(self) -> None:
        tool = load_tool()
        launcher = LAUNCHER.read_text(encoding="utf-8")
        blob = BLOB.read_text(encoding="utf-8")
        self.assertIn(b"[va-probe] start va_probe=top-page", tool.REQUIRED_ONCE)
        self.assertIn('SerialWrite("[va-probe] start va_probe=top-page\\n");', launcher)
        self.assertIn('SerialWrite("[va-probe] all legs finished\\n");', launcher)
        for label in ("top-page leg", "rip-gate linux leg", "rip-gate native leg"):
            self.assertIn(f'RunLeg("{label}"', launcher)
            sample = f"[va-probe] {label} done pid=0x0000000000000011 (process gone)".encode()
            self.assertEqual(sum(1 for p in tool.REQUIRED_PATTERN_ONCE if p.search(sample)), 1)
        self.assertIn('SerialWrite(" done pid=");', launcher)
        handler_ok = next(s for s in tool.REQUIRED_ONCE if s.startswith(b"[va-probe] rip-gate linux leg OK"))
        self.assertIn(f'.ascii  "{handler_ok.decode()}\\n"', blob)
        self.assertIn('"va-gate-native"', launcher)
        self.assertIn('"top-page-probe"', launcher)

    def test_kernel_record_shapes_match(self) -> None:
        traps = TRAPS.read_text(encoding="utf-8")
        self.assertIn('SerialWrite("\\n[task-kill] ring-3 task took ");', traps)
        self.assertIn('SerialWrite("  task : ");', traps)
        self.assertIn('SerialWrite("\\n  rip  : ");', traps)
        self.assertIn('SerialWrite("\\n  cr2  : ");', traps)
        self.assertIn('arch::SerialWrite("[arch/iretq] non-canonical ring-3 return RIP refused  rip=");', traps)
        # The verdict anchors the kill head and its fields at line start and
        # counts refusal lines; both rely on one serial critical section per
        # record (Node1 lgtp-try3 showed another CPU splitting them).
        guard = traps.index("SerialLineGuard kill_record_line;")
        head = traps.index('SerialWrite("\\n[task-kill] ring-3 task took ");')
        self.assertLess(guard, head)
        self.assertLess(head - guard, 200, "the kill head must be the first write under the guard")
        refused = traps.index('arch::SerialWrite("[arch/iretq] non-canonical ring-3 return RIP refused  rip=");')
        self.assertIn("arch::SerialLineGuard line;", traps[refused - 160:refused])
        sched = SCHED.read_text(encoding="utf-8")
        self.assertIn('SerialWrite("[sched] finalizing task cancellation id=");', sched)
        self.assertIn('SerialWrite(" name=\\"");', sched)
        self.assertIn('SerialWrite("\\" reason=");', sched)

    def test_smoke_runs_the_tool_with_the_flag(self) -> None:
        smoke = SMOKE.read_text(encoding="utf-8")
        self.assertIn('EXTRA="va_probe=top-page"', smoke)
        self.assertIn('VERDICT_TOOL="${REPO_ROOT}/tools/test/top-page-verdict.py"', smoke)
        self.assertIn('"${PYTHON_BIN}" "${VERDICT_TOOL}" "${SERIAL_LOG}"', smoke)


if __name__ == "__main__":
    unittest.main()
