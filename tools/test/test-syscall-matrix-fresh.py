#!/usr/bin/env python3
"""Freshness and classification contract for the syscall ABI matrix.

docs/syscall-abi-matrix.{json,csv,md} and the Linux syscall table are
generated (tools/build/regenerate-syscall-artifacts.sh). Nothing used to
check them, so they went stale silently: native 240-243 and 93 dispatched
Linux syscalls (io_uring among them) were missing, and the wiki carried a
hand-pasted copy. This test fails when:
  * a fresh gen-syscall-matrix.py run differs from the committed artefacts;
  * a fresh gen-linux-syscall-table.py run assigns a different
    (number, args, HandlerState, name) to any row than the committed header
    (compared row by row, so clang-format layout does not matter);
  * the Linux classifier mislabels a handler kept outside syscall*.cpp, a
    -ENOSYS facade, a fixed -EPERM refusal, a blocking -EINTR call, a
    cap-gated -ENOSYS facade (ptrace: -EPERM without the cap, -ENOSYS with
    it), a mixed non-ENOSYS refusal, or a label whose two dispatcher arms
    disagree.

Usage: python3 tools/test/test-syscall-matrix-fresh.py
Fix a freshness failure with: tools/build/regenerate-syscall-artifacts.sh
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
MATRIX_GEN = ROOT / "tools/build/gen-syscall-matrix.py"
LINUX_GEN = ROOT / "tools/linux-compat/gen-linux-syscall-table.py"
LINUX_HEADER = ROOT / "kernel/subsystems/linux/linux_syscall_table_generated.h"
ROW_RE = re.compile(r'\{\s*(\d+)\s*,\s*(\d+)\s*,\s*HandlerState::(\w+)\s*,\s*"([^"]+)"\s*\}')

SPEC = importlib.util.spec_from_file_location("duetos_syscall_matrix", MATRIX_GEN)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"cannot load {MATRIX_GEN}")
MATRIX = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MATRIX)

HINT = "stale generated artefact; run tools/build/regenerate-syscall-artifacts.sh"


class SyscallMatrixFreshnessTests(unittest.TestCase):
    def test_committed_matrix_matches_a_fresh_run(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            subprocess.run(
                [sys.executable, str(MATRIX_GEN), "--out-json", str(temp / "m.json"),
                 "--out-csv", str(temp / "m.csv"), "--out-md", str(temp / "m.md")],
                cwd=ROOT, check=True, capture_output=True,
            )
            for ext in ("json", "csv", "md"):
                committed = (ROOT / f"docs/syscall-abi-matrix.{ext}").read_bytes()
                fresh = (temp / f"m.{ext}").read_bytes()
                self.assertNotIn(b"\r", fresh, f"{ext}: generator wrote CR bytes")
                self.assertEqual(committed, fresh, f"docs/syscall-abi-matrix.{ext}: {HINT}")

    def test_committed_linux_table_rows_match_a_fresh_run(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            out = Path(temp_dir) / "table.h"
            subprocess.run(
                [sys.executable, str(LINUX_GEN), "--csv", "tools/linux-compat/linux-syscalls-x86_64.csv",
                 "--mapped-from-dispatcher", "kernel/subsystems/linux/syscall.cpp", "--out", str(out)],
                cwd=ROOT, check=True, capture_output=True,
            )
            fresh = ROW_RE.findall(out.read_text(encoding="utf-8"))
        committed = ROW_RE.findall(LINUX_HEADER.read_text(encoding="utf-8"))
        self.assertGreater(len(fresh), 300)
        self.assertEqual(committed, fresh, f"{LINUX_HEADER.name}: {HINT}")


DISPATCHER = """
enum : u64 {
    kSysRead = 0,
    kSysPause = 34,
    kSysBpf = 321,
    kSysPtrace = 101,
    kSysSyslog = 103,
    kSysMsgctl = 71,
    kSysSocket = 41,
    kSysAcct = 163,
    kSysUserfaultfd = 323,
    kSysIoUringSetup = 425,
};
LinuxRestart RestartRule(u64 nr)
{
    switch (nr)
    {
    case kSysRead:
        return HasTimeout() ? LinuxRestart::Never : LinuxRestart::Always;
    default:
        return LinuxRestart::Never;
    }
}
void LinuxSyscallDispatch(TrapFrame* frame)
{
    i64 rv = kENOSYS;
    switch (nr)
    {
    case kSysRead:
        rv = DoRead(frame->rdi); // "case kSysBpf:" in a comment is ignored
        break;
    case kSysPause:
        rv = DoPause();
        break;
    case kSysBpf:
        rv = kEPERM;
        break;
    case kSysUserfaultfd:
        rv = DoUserfaultfd(frame->rdi);
        break;
    case kSysIoUringSetup:
        rv = DoIoUringSetup(frame->rdi, frame->rsi);
        break;
    case kSysPtrace:
        rv = DoPtrace(frame->rdi);
        break;
    case kSysSyslog:
        rv = DoSyslog(frame->rdi);
        break;
    case kSysAcct:
        if (frame->rdi == 0)
        {
            rv = kEPERM;
            break;
        }
        rv = kENOSYS;
        break;
    case kSysMsgctl:
        rv = kEPERM;
        break;
    case kSysSocket:
        rv = kEACCES;
        break;
    default:
        break;
    }
    return rv;
}
i64 DispatchInner(TrapFrame* frame)
{
    i64 rv = kENOSYS;
    switch (nr)
    {
    case kSysMsgctl:
        rv = kENOSYS;
        break;
    case kSysSocket:
        rv = DoSocket(frame->rdi);
        break;
    }
    return rv;
}
"""

HANDLERS = {
    "syscall_io.cpp": "i64 DoRead(u64 fd)\n{\n    return ReadFd(fd);\n}\n",
    "syscall_misc.cpp": "i64 DoPause()\n{\n    WaitForSignal();\n    return kEINTR;\n}\n",
    "extra_syscalls.cpp": (
        "i64 DoUserfaultfd(u64 flags)\n{\n    (void)flags;\n    return kENOSYS;\n}\n"
        "i64 DoIoUringSetup(u64 entries, u64 params);\n"
        "i64 DoIoUringSetup(u64 entries, u64 params)\n{\n"
        "    if (params == 0)\n        return kEFAULT;\n    return CreateRing(entries, params);\n}\n"
    ),
    "syscall_stub.cpp": (
        "i64 DoPtrace(u64 request)\n{\n    if (!HasCap())\n        return kEPERM;\n"
        "    (void)request;\n    return kENOSYS;\n}\n"
        "i64 DoSyslog(u64 type)\n{\n    if (type == 0)\n        return kEPERM;\n    return kEACCES;\n}\n"
    ),
    "syscall_net.cpp": "i64 DoSocket(u64 domain)\n{\n    return OpenSocket(domain);\n}\n",
}


class LinuxClassifierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory()
        root = Path(cls.temp.name)
        linux_dir = root / "kernel/subsystems/linux"
        linux_dir.mkdir(parents=True)
        (linux_dir / "syscall.cpp").write_text(DISPATCHER, encoding="utf-8")
        for name, text in HANDLERS.items():
            (linux_dir / name).write_text(text, encoding="utf-8")
        cls.labels, cls.arms = MATRIX.parse_linux_dispatch_arms(linux_dir / "syscall.cpp")
        cls.bodies = MATRIX.index_linux_function_bodies(linux_dir, root.resolve())

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()

    def classify(self, nr: int, state: str = "dispatched"):
        return MATRIX.classify_linux_row(nr, state, self.labels, self.arms, self.bodies)

    def test_handler_outside_syscall_tus_gets_its_real_owner(self) -> None:
        status, owner, _ = self.classify(425)
        self.assertEqual("implemented", status)
        self.assertEqual("kernel/subsystems/linux/extra_syscalls.cpp::DoIoUringSetup", owner)

    def test_enosys_facade_is_unimplemented(self) -> None:
        status, owner, fallback = self.classify(323)
        self.assertEqual("unimplemented", status)
        self.assertTrue(owner.endswith("extra_syscalls.cpp::DoUserfaultfd"))
        self.assertIn("-ENOSYS", fallback)

    def test_fixed_eperm_arm_is_refused(self) -> None:
        self.assertEqual(
            ("refused", "kernel/subsystems/linux/syscall.cpp::DispatchSyscall (case kSysBpf)", "-EPERM"),
            self.classify(321),
        )

    def test_cap_gated_enosys_facade_is_unimplemented(self) -> None:
        # ptrace shape: -EPERM without kCapDebug, -ENOSYS with it. The engine
        # is missing, so the legend's `refused` (no -ENOSYS path) is wrong.
        status, owner, fallback = self.classify(101)
        self.assertEqual("unimplemented", status)
        self.assertEqual("kernel/subsystems/linux/syscall_stub.cpp::DoPtrace", owner)
        self.assertEqual("-ENOSYS / -EPERM (handler is a facade)", fallback)

    def test_mixed_errno_inline_arm_with_enosys_is_unimplemented(self) -> None:
        self.assertEqual(
            ("unimplemented", "kernel/subsystems/linux/syscall.cpp::DispatchSyscall (case kSysAcct)",
             "-ENOSYS / -EPERM"),
            self.classify(163),
        )

    def test_mixed_errno_handler_without_enosys_is_refused(self) -> None:
        status, _, fallback = self.classify(103)
        self.assertEqual("refused", status)
        self.assertEqual("-EACCES / -EPERM (handler never succeeds)", fallback)

    def test_label_in_two_arms_pools_both_arms(self) -> None:
        # kSysMsgctl: -EPERM in one arm, -ENOSYS in the other -> unimplemented.
        self.assertEqual(["kEPERM", "kENOSYS"], self.arms["kSysMsgctl"])
        self.assertEqual(
            ("unimplemented", "kernel/subsystems/linux/syscall.cpp::DispatchSyscall (case kSysMsgctl)",
             "-ENOSYS / -EPERM"),
            self.classify(71),
        )
        # kSysSocket: a gate errno in one arm, a real handler in the other.
        status, owner, _ = self.classify(41)
        self.assertEqual("implemented", status)
        self.assertEqual("kernel/subsystems/linux/syscall_net.cpp::DoSocket", owner)

    def test_blocking_eintr_call_counts_as_implemented(self) -> None:
        self.assertEqual("implemented", self.classify(34, "implemented")[0])
        self.assertEqual("implemented", self.classify(0, "implemented")[0])

    def test_number_without_case_is_unimplemented_and_claimed_case_must_exist(self) -> None:
        self.assertEqual("unimplemented", self.classify(999, "unimplemented")[0])
        with self.assertRaises(RuntimeError):
            self.classify(999, "implemented")

    def test_unknown_handler_state_in_table_is_fatal(self) -> None:
        table = Path(self.temp.name) / "table.h"
        table.write_text('{0, 3, HandlerState::Implemented, "read"},\n{1, 3, HandlerState::Bogus, "write"},\n',
                         encoding="utf-8")
        with self.assertRaises(RuntimeError):
            MATRIX.parse_linux_table(table)


if __name__ == "__main__":
    unittest.main()
