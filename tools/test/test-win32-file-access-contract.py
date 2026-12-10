#!/usr/bin/env python3
"""Contract: Win32 file handles carry and enforce a granted-access mask (S5).

CreateFile's dwDesiredAccess used to be discarded: a handle opened for
GENERIC_READ could write, truncate and SetFileTime. SYS_FILE_OPEN now takes the
mask (rsi bit 31 says rdx carries it; legacy callers keep read + write), the
row stores it before publish, and every transfer checks it. The pure mapping is
covered by tests/host/test_win32_file_access_wave26.cpp; this pins the wiring.

DUETOS_CONTRACT_ROOT overrides the tree under test (fails-before proof).
"""

from __future__ import annotations

import os
import unittest
from pathlib import Path


ROOT = Path(os.environ.get("DUETOS_CONTRACT_ROOT") or Path(__file__).resolve().parents[2])


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def function_body(source: str, signature: str) -> str:
    start = source.find(signature)
    if start < 0:
        raise AssertionError(f"missing {signature!r}")
    brace = source.find("{", start)
    depth = 0
    for i in range(brace, len(source)):
        if source[i] == "{":
            depth += 1
        elif source[i] == "}":
            depth -= 1
            if depth == 0:
                return source[brace : i + 1]
    raise AssertionError(f"unterminated {signature!r}")


FILE_ROUTE = read("kernel/fs/file_route.cpp")
FILE_SYSCALL = read("kernel/subsystems/win32/file_syscall.cpp")
ACCESS_HDR = read("kernel/fs/win32_file_access.h")
COMPAT_EXT = read("kernel/subsystems/win32/compat_ext_syscall.cpp")
K32_IO = read("userland/libs/kernel32/kernel32_io.c")
K32_32_FS = read("userland/libs/kernel32_32/kernel32_32_fs.c")


class Win32FileAccessContract(unittest.TestCase):
    def test_open_decodes_and_stamps_before_publish(self) -> None:
        do_open = function_body(FILE_SYSCALL, "void DoFileOpen(")
        self.assertIn("fs::Win32FileAccessFromOpenArgs(frame->rsi, frame->rdx)", do_open)
        # Both opt-in flag bits (access in rdx, share mode in r10) are
        # stripped from the path capacity before it is used.
        self.assertIn("fs::Win32FileOpenPathCap(frame->rsi)", do_open)
        self.assertIn("return rsi & ~(kFileOpenAccessPresent | kFileOpenShareModePresent);", ACCESS_HDR)
        self.assertIn("fs::Win32FileShareFromOpenArgs(frame->rsi, frame->r10)", do_open)
        self.assertIn("OpenForProcess(proc, kpath, granted_access, share_mode)", do_open)
        open_body = function_body(FILE_ROUTE, "u64 OpenForProcess(")
        self.assertLess(open_body.find("h.granted_access = granted_access;"), open_body.find("reservation.Publish(h)"))

    def test_every_transfer_checks_the_mask(self) -> None:
        for signature, need in (
            ("static u64 ReadForProcessImpl(", "kWin32FileNeedRead"),
            ("static u64 WriteForProcessImpl(", "kWin32FileNeedWrite"),
            ("u64 TruncateForProcess(", "kWin32FileNeedWrite"),
        ):
            body = function_body(FILE_ROUTE, signature)
            self.assertIn(f"Win32FileAccessAllows(h.granted_access, {need})", body, signature)
        times = function_body(FILE_ROUTE, "bool FileTimesForProcess(")
        self.assertIn("Win32FileAccessAllows(h.granted_access, need_access)", times)
        set_times = function_body(COMPAT_EXT, "u64 OpFileSetTimes(")
        self.assertIn("fs::kWin32FileNeedSetTimes", set_times)

    def test_create_file_callers_pass_desired_access(self) -> None:
        # Both opt-in bits travel together via WIN32_FILE_OPEN_FLAGS.
        self.assertIn(
            "#define WIN32_FILE_OPEN_FLAGS (WIN32_FILE_OPEN_ACCESS_PRESENT | WIN32_FILE_OPEN_SHARE_MODE_PRESENT)", K32_IO
        )
        self.assertIn("WIN32_FILE_OPEN_FLAGS", function_body(K32_IO, "static HANDLE win32_create_file_normalized("))
        self.assertIn(
            "win32_create_file_normalized(ascii, j, dwCreationDisposition, had_c_drive, dwDesiredAccess, dwShareMode)", K32_IO
        )
        opener = function_body(K32_32_FS, "static HANDLE Duet32FileOpen(")
        self.assertIn("DUET32_FILE_OPEN_ACCESS_PRESENT | DUET32_FILE_OPEN_SHARE_MODE_PRESENT, access, share_mode", opener)
        create = function_body(K32_32_FS, "HANDLE __stdcall CreateFileA(")
        self.assertNotIn("(void)dwDesiredAccess;", create)
        self.assertIn("Duet32FileOpen(path, len, dwDesiredAccess, dwShareMode)", create)


if __name__ == "__main__":
    unittest.main()
