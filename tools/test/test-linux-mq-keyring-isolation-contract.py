#!/usr/bin/env python3
"""Contract test for Linux MQ ownership isolation and keyring SMP/lifecycle safety.

Pins:
  - SysV MQ (`DoMsgget`/`DoMsgsnd`/`DoMsgrcv`/`DoMsgctl`) owner_pid + kCapDebug
    gating (IPC_RMID by a non-creator: kCapServiceControl) and IPC_PRIVATE
    cross-process isolation in `msg_queues.cpp`.
  - POSIX MQ (`DoMqOpen`/`DoMqUnlink`) owner_pid gating; unlink by a
    non-creator needs kCapServiceControl, in `msg_queues.cpp`.
  - Linux keyrings (`keyrings.cpp`): zero raw arch::Cli/Sti, full g_keyring_lock
    synchronization with zero uaccess/logging while locked, volatile payload
    scrubbing, and process-exit reclamation wired via
    `TeardownProcessRuntimeResources` in `kernel/proc/process.cpp`.
"""

from __future__ import annotations

import argparse
import re
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def code_only(source: str) -> str:
    masked = list(source)

    def blank(begin: int, end: int) -> None:
        for offset in range(begin, end):
            if masked[offset] not in "\r\n":
                masked[offset] = " "

    i = 0
    while i < len(source):
        if source.startswith("//", i):
            end = source.find("\n", i + 2)
            end = len(source) if end < 0 else end
            blank(i, end)
            i = end
            continue
        if source.startswith("/*", i):
            end = source.find("*/", i + 2)
            if end < 0:
                raise AssertionError("unterminated block comment")
            blank(i, end + 2)
            i = end + 2
            continue
        if source[i] == "'" and i > 0 and i + 1 < len(source):
            if source[i - 1].isdigit() and source[i + 1].isdigit():
                i += 1
                continue
        if source[i] in "\"'":
            q = source[i]
            end = i + 1
            while end < len(source):
                if source[end] == "\\":
                    end += 2
                    continue
                if source[end] == q:
                    end += 1
                    break
                end += 1
            blank(i, end)
            i = end
            continue
        i += 1
    return "".join(masked)


def matching(source: str, opening: int, left: str, right: str) -> int:
    depth = 0
    for idx in range(opening, len(source)):
        if source[idx] == left:
            depth += 1
        elif source[idx] == right:
            depth -= 1
            if depth == 0:
                return idx
    raise AssertionError(f"unterminated {left}{right}")


def function_body(source: str, signature: str) -> str:
    code = code_only(source)
    for m in re.finditer(signature + r"\s*\(", code):
        open_p = code.find("(", m.start())
        close_p = matching(code, open_p, "(", ")")
        open_b = code.find("{", close_p + 1)
        semi = code.find(";", close_p + 1)
        if semi >= 0 and (open_b < 0 or semi < open_b):
            continue
        if open_b >= 0:
            return code[open_b + 1 : matching(code, open_b, "{", "}")]
    raise AssertionError(f"missing function definition: {signature}")


def struct_body(source: str, name: str) -> str:
    code = code_only(source)
    m = re.search(rf"struct\s+{name}\s*\{{(?P<body>.*?)\}}\s*;", code, re.S)
    if m is None:
        raise AssertionError(f"missing struct: {name}")
    return m.group("body")


def require_order(body: str, *needles: str) -> None:
    cursor = 0
    positions: list[int] = []
    for needle in needles:
        pos = body.find(needle, cursor)
        if pos < 0:
            raise AssertionError(f"required ordered token {needle!r} missing after {positions!r} for {needles!r}")
        positions.append(pos)
        cursor = pos + len(needle)


class LinuxMqKeyringIsolationContract(unittest.TestCase):
    msg_src: str
    keyring_src: str
    header_src: str
    process_src: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.msg_src = (ROOT / "kernel/subsystems/linux/msg_queues.cpp").read_text(encoding="utf-8")
        cls.keyring_src = (ROOT / "kernel/subsystems/linux/keyrings.cpp").read_text(encoding="utf-8")
        cls.header_src = (ROOT / "kernel/subsystems/linux/syscall_internal.h").read_text(encoding="utf-8")
        cls.process_src = (ROOT / "kernel/proc/process.cpp").read_text(encoding="utf-8")

    def test_sysv_mq_ownership_and_private_isolation(self) -> None:
        self.assertIn("u64 owner_pid;", struct_body(self.msg_src, "SysvMq"))

        alloc = function_body(self.msg_src, r"i64\s+SysvMqAlloc")
        self.assertIn("q.owner_pid = owner_pid;", alloc)

        msgget = function_body(self.msg_src, r"i64\s+DoMsgget")
        require_order(msgget, "CurrentProcess()", "SysvMqAlloc(ikey, p->pid, scope)")

        for sig in (r"i64\s+DoMsgsnd", r"i64\s+DoMsgrcv"):
            body = function_body(self.msg_src, sig)
            self.assertIn("q.key == 0 && q.owner_pid != p->pid", body)
            self.assertIn("return kEACCES;", body)

        msgctl = function_body(self.msg_src, r"i64\s+DoMsgctl")
        require_order(
            msgctl,
            "SysvIpcDecodeId(msqid, SysvIpcIdFamily::MessageQueue",
            "ProcessHasCap(p, core::kCapDebug)",
            "SpinLockAcquire(g_sysv_lock)",
            "q.owner_pid == p->pid",
            "return kEPERM;",
            "q.marked_destroy = true;",
        )
        self.assertIn("q.key == 0 && !is_owner", msgctl)

    def test_posix_mq_unlink_ownership(self) -> None:
        self.assertIn("u64 owner_pid;", struct_body(self.msg_src, "PosixMq"))

        alloc = function_body(self.msg_src, r"i32\s+PosixMqAlloc")
        self.assertIn("q.owner_pid = owner_pid;", alloc)

        mq_open = function_body(self.msg_src, r"i64\s+DoMqOpen")
        self.assertIn("p->pid, scope)", mq_open)

        unlink = function_body(self.msg_src, r"i64\s+DoMqUnlink")
        require_order(
            unlink,
            "CopyUserCString",
            "CurrentProcess()",
            "ProcessHasCap(p, core::kCapServiceControl)",
            "SpinLockAcquire(g_posix_lock)",
            "q.owner_pid == p->pid",
            "return kEPERM;",
            "q.name[0] =",
        )

    def test_keyrings_uses_spinlock_with_zero_raw_cli_sti(self) -> None:
        code = code_only(self.keyring_src)
        self.assertNotIn("arch::Cli", code)
        self.assertNotIn("arch::Sti", code)
        self.assertIn("sync::SpinLock g_keyring_lock", code)
        self.assertGreaterEqual(code.count("SpinLockAcquire(g_keyring_lock)"), 10)
        self.assertEqual(
            code.count("SpinLockAcquire(g_keyring_lock)"),
            code.count("SpinLockRelease(g_keyring_lock"),
        )

    def test_keyrings_never_touches_uaccess_or_logging_while_locked(self) -> None:
        code = code_only(self.keyring_src)
        forbidden = re.compile(
            r"\b(CopyFromUser|CopyToUser|CopyUserCString|KLOG_\w+|SerialWrite|SerialWriteHex)\s*\("
        )
        pos = 0
        checked = 0
        while True:
            acq = code.find("SpinLockAcquire(g_keyring_lock)", pos)
            if acq < 0:
                break
            rel = code.find("SpinLockRelease(g_keyring_lock", acq)
            self.assertGreater(rel, acq, "SpinLockAcquire without matching SpinLockRelease")
            critical = code[acq:rel]
            m = forbidden.search(critical)
            self.assertIsNone(m, f"Forbidden call {m.group(0) if m else ''} inside g_keyring_lock critical section")
            checked += 1
            pos = rel + 1
        self.assertGreaterEqual(checked, 10)

    def test_keyrings_scrub_and_reclaim_on_process_teardown(self) -> None:
        self.assertIn("void LinuxKeyringReleaseProcess(u64 pid);", self.header_src)

        scrub = function_body(self.keyring_src, r"void\s+ScrubBytes")
        self.assertIn("volatile u8*", scrub)

        rel = function_body(self.keyring_src, r"void\s+LinuxKeyringReleaseProcess")
        require_order(
            rel,
            "SpinLockAcquire(g_keyring_lock)",
            "ScrubKeyEntryLocked(",
            "g_keyrings[i].in_use = false;",
            "SpinLockRelease(g_keyring_lock",
        )

        teardown = function_body(self.process_src, r"void\s+TeardownProcessRuntimeResources")
        require_order(
            teardown,
            "LinuxShmDrainProcess(p);",
            "LinuxKeyringReleaseProcess(p->pid);",
            "AddressSpaceReleaseAsLastOwner(p->as);",
        )

    def test_keyrings_reject_null_payload_with_nonzero_length(self) -> None:
        add_key = function_body(self.keyring_src, r"i64\s+DoAddKey")
        self.assertIn("user_payload == 0 || !mm::CopyFromUser", add_key)

        keyctl = function_body(self.keyring_src, r"i64\s+DoKeyctl")
        self.assertIn("user_payload == 0 || !mm::CopyFromUser", keyctl)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=None)
    args, _ = parser.parse_known_args()
    if args.root is not None:
        global ROOT
        ROOT = args.root.resolve()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(LinuxMqKeyringIsolationContract)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
