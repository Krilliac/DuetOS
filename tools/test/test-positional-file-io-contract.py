#!/usr/bin/env python3
"""Contract: overlapped Win32 file I/O is positional (SYS_FILE_READ_AT / WRITE_AT).

An overlapped ReadFile / WriteFile used to be SYS_FILE_SEEK(OVERLAPPED.Offset)
followed by a cursor transfer: two syscalls on the handle's shared cursor. The
64-bit kernel32 ran them with no lock at all (thread A seeks, thread B seeks,
A reads at B's offset); the i386 one held a per-handle stripe lock and read the
caller's OVERLAPPED inside it. Both now read the OVERLAPPED offset once, up
front, and issue one positional syscall that neither uses nor moves the
cursor; the kernel commit path leaves the cursor alone for those transfers.

DUETOS_CONTRACT_ROOT overrides the tree under test (used for the fails-before
proof against the pre-change sources).
"""

from __future__ import annotations

import os
import re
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


SYSCALL_H = read("kernel/syscall/syscall.h")
SYSCALL_CPP = read("kernel/syscall/syscall.cpp")
FILE_ROUTE = read("kernel/fs/file_route.cpp")
K32_32_FS = read("userland/libs/kernel32_32/kernel32_32_fs.c")
K32_32 = read("userland/libs/kernel32_32/kernel32_32.c")
K32_32_XFER = read("userland/libs/kernel32_32/kernel32_32_xfer.h")
K32_IO = read("userland/libs/kernel32/kernel32_io.c")


class PositionalFileIoContract(unittest.TestCase):
    def test_abi_rows_and_dispatch(self) -> None:
        self.assertIn("SYS_FILE_READ_AT = 242,", SYSCALL_H)
        self.assertIn("SYS_FILE_WRITE_AT = 243,", SYSCALL_H)
        self.assertRegex(SYSCALL_CPP, r"case SYS_FILE_READ_AT:\s*subsystems::win32::DoFileReadAt\(frame\);")
        self.assertRegex(SYSCALL_CPP, r"case SYS_FILE_WRITE_AT:\s*subsystems::win32::DoFileWriteAt\(frame\);")

    def test_positional_commit_keeps_the_cursor(self) -> None:
        commit = function_body(FILE_ROUTE, "bool CommitMutable(")
        self.assertRegex(commit, r"if \(!m_keep_cursor\)\s*row\.cursor = updated\.cursor;")
        self.assertIn("operation.KeepCursor();", function_body(FILE_ROUTE, "static u64 ReadForProcessImpl("))
        write = function_body(FILE_ROUTE, "static u64 WriteForProcessImpl(")
        self.assertIn("operation.KeepCursor();", write)
        # No zero-filled holes: a start past EOF is refused, never clamped,
        # and DuetFS / NTFS positional writes route through the atomic no-hole
        # backend primitives (closing the check-then-write truncate race).
        self.assertIn("*position > HandleSize(h)", write)
        self.assertRegex(
            write,
            r"\(position != nullptr\)\s*\?\s*duetfs_write_at_no_hole\(",
            "positional DuetFS writes must route to duetfs_write_at_no_hole",
        )
        self.assertRegex(
            write,
            r"\(position != nullptr\)\s*\?\s*ntfs::NtfsWriteFileNoHole\(",
            "positional NTFS writes must route to ntfs::NtfsWriteFileNoHole",
        )

    def test_i386_overlapped_is_positional_and_lock_free(self) -> None:
        begin = function_body(K32_32_FS, "int Duet32OverlappedBegin(")
        self.assertNotIn("SYS_FILE_SEEK", begin)
        self.assertIn("*off_lo = Duet32OvRead(ov, DUET32_OV_OFFSET);", begin)
        read_file = function_body(K32_32_FS, "ReadFile(HANDLE hFile")
        overlapped = read_file[read_file.find("if (lpOverlapped != (void*)0)") :]
        overlapped = overlapped[: overlapped.find("else")]
        # Both directions go through Duet32FileTransfer with positional = 1.
        self.assertRegex(overlapped, r"Duet32FileTransfer\(0, [^;]*nNumberOfBytesToRead, 1,")
        self.assertNotIn("Duet32FileIoLock", overlapped)
        write_file = function_body(K32_32, "WriteFile(HANDLE h,")
        self.assertRegex(write_file, r"Duet32FileTransfer\(1, h_low, buf, n, 1,")
        transfer = function_body(K32_32_XFER, "Duet32FileTransfer(int is_write")
        self.assertIn("positional ? duet_syscall5(is_write ? 243 : 242,", transfer)
        # The OVERLAPPED is copied before any lock is taken.
        self.assertLess(write_file.find("Duet32OverlappedBegin("), write_file.find("Duet32FileIoLock("))

    def test_x64_overlapped_is_positional(self) -> None:
        for signature, nr in (
            ("BOOL WriteFile(HANDLE hFile", "243 /* SYS_FILE_WRITE_AT */"),
            ("BOOL ReadFile(HANDLE h,", "242 /* SYS_FILE_READ_AT */"),
        ):
            body = function_body(K32_IO, signature)
            self.assertIn(nr, body, signature)
            self.assertIsNone(re.search(r"\(long long\)23\)", body), f"{signature} still seeks")


if __name__ == "__main__":
    unittest.main()
