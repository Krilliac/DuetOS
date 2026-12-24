#!/usr/bin/env python3
"""Contract: the Win32 NTFS sequential write decides its page-cache zero note
from the size NtfsWriteFile read under the driver lock (w3u-bb).

WriteForProcessImpl reads the live NTFS size (ResolveNtfsFileSize) before
NtfsWriteFile takes NtfsGuard. A grow through another handle in between turns
the write into an in-file overwrite, but that stale size still says "past EOF",
so PageCacheNoteBackingTruncate(h.cursor) shrank the cached size and zeroed the
other writer's cached bytes. NtfsWriteFile now reports the pre-write size it
read under the lock (`out_size_before`); the note and the handle's cached size
must come from that value, never from the pre-lock `live_size`.

DUETOS_CONTRACT_ROOT overrides the tree under test.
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


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


NTFS_H = read("kernel/fs/ntfs.h")
NTFS_WRITE = read("kernel/fs/ntfs_write.cpp")
FILE_ROUTE = read("kernel/fs/file_route.cpp")


def ntfs_branch() -> str:
    body = strip_comments(function_body(FILE_ROUTE, "static u64 WriteForProcessImpl("))
    start = body.find("if (h.kind == Process::FsBackingKind::Ntfs)")
    if start < 0:
        raise AssertionError("WriteForProcessImpl has no NTFS branch")
    end = body.find("fat32::Fat32Volume(h.fat32_volume_idx)", start)
    if end < 0:
        raise AssertionError("NTFS branch end (FAT32 fallthrough) not found")
    return body[start:end]


class NtfsWriteSizeBeforeContract(unittest.TestCase):
    def test_api_reports_size_before(self) -> None:
        self.assertRegex(
            NTFS_H,
            r"NtfsWriteFile\(Volume& v, u64 mft_ref, u64 offset, const void\* buf, u64 len,\s*"
            r"u64\* out_written, u64\* out_size_before = nullptr,\s*"
            r"u32 expected_sequence = kAnySequence\);",
        )
        impl = strip_comments(function_body(NTFS_WRITE, "Result<void> NtfsWriteFileImpl("))
        resolve = impl.find("NtfsResolveData(v, g_w_child_rec, &old_data)")
        report = impl.find("*out_size_before = old_data.size_bytes;")
        self.assertGreaterEqual(resolve, 0)
        self.assertGreater(report, resolve, "size must be reported right after the under-lock $DATA read")
        # Reported before any path that changes the file.
        for mutator in ("UpdateResidentData(", "EnsureNonResidentCapacity(", "WriteRunStreamBytes("):
            self.assertGreater(impl.find(mutator), report, f"{mutator} runs before the size is reported")
        self.assertLess(impl.find("NtfsGuard guard;"), resolve)

    def test_route_notes_from_under_lock_size(self) -> None:
        branch = ntfs_branch()
        self.assertRegex(
            branch,
            r"ntfs::NtfsWriteFile\(\*vol, h\.ntfs_mft_ref, h\.cursor, src, len, &wrote, &size_before,\s*"
            r"h\.ntfs_sequence\)",
        )
        note = re.search(
            r"if \(position == nullptr && h\.cursor > (\w+)\)\s*PageCacheNoteBackingTruncate\(HandleNtfsIdentity\(h\)",
            branch,
        )
        self.assertIsNotNone(note, "sequential NTFS write lost its page-cache zero note")
        self.assertEqual(note.group(1), "size_before", "zero note must use the under-lock size, not live_size")
        self.assertRegex(
            branch, r"h\.ntfs_size_bytes = \(h\.cursor > size_before\) \? h\.cursor : size_before;"
        )
        # The pre-lock size feeds only the positional (NoHole) fallback.
        after_write = branch[branch.find("&wrote, &size_before,") :]
        self.assertNotIn("live_size", after_write)


if __name__ == "__main__":
    unittest.main()
