#!/usr/bin/env python3
"""Contract: no DuetFS FFI call narrows an unchecked 64-bit offset or size.

WHY
    duetfs_read_file / duetfs_write_at / duetfs_truncate take u32 offsets and
    sizes (DuetFS sizes are u32). Callers hold u64 positions and lengths. A
    bare `static_cast<u32>(offset)` turns pwrite(fd, buf, n, 4 GiB) into a
    write at offset 0 that reports success, pread at 4 GiB into a read of the
    file prefix, and truncate(path, 4 GiB) into truncate(path, 0) (deep-pass
    B1). Every such cast must be dominated, earlier in the same function, by
    a guard on that same expression: `EXPR > 0xFFFFFFFF...`,
    `EXPR > ...kMaxFileBytes`, or one of the Linux range gates that bound it
    (LinuxRegularWriteClamp for writes, LinuxTruncateLengthError for
    truncate).

USAGE
    python tools/test/test-w2j-duetfs-offset-width-contract.py
    python tools/test/test-w2j-duetfs-offset-width-contract.py --root <tree>

    --root checks another checkout (used to prove the contract fails on the
    pre-fix sources).
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

FILES = (
    "kernel/subsystems/linux/syscall_io.cpp",
    "kernel/subsystems/linux/syscall_file.cpp",
    "kernel/subsystems/linux/syscall_fs_mut.cpp",
    "kernel/subsystems/linux/linux_file_mmap.cpp",
    "kernel/fs/file_route.cpp",
)

CALL_RE = re.compile(
    r"\b(?:duetfs_(read_file|write_at|write_at_no_hole|write_in_place|truncate)|"
    r"DuetFs(WriteInPlaceTracked|GrowTracked))\s*\("
)
CAST_RE = re.compile(r"static_cast<u32>\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*\)")
GATES = ("LinuxRegularWriteClamp", "LinuxTruncateLengthError")


def call_args(text: str, open_paren: int) -> str:
    depth = 0
    for i in range(open_paren, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren + 1 : i]
    return text[open_paren + 1 :]


def function_start(text: str, pos: int) -> int:
    # Allman style: a function body opens with "{" alone in column 0.
    start = text.rfind("\n{\n", 0, pos)
    return 0 if start < 0 else start


def guarded(region: str, expr: str) -> bool:
    e = re.escape(expr)
    if re.search(e + r"\s*>\s*(0x[fF]{8}|(?:[A-Za-z_][A-Za-z0-9_]*::)*kMaxFileBytes\b)", region):
        return True
    return any(re.search(gate + r"\s*\(\s*" + e + r"\b", region) for gate in GATES)


def check(root: Path) -> list[str]:
    findings: list[str] = []
    calls = 0
    for rel in FILES:
        path = root / rel
        text = path.read_text(encoding="utf-8")
        for m in CALL_RE.finditer(text):
            calls += 1
            args = call_args(text, m.end() - 1)
            region = text[function_start(text, m.start()) : m.start()]
            line = text.count("\n", 0, m.start()) + 1
            for expr in CAST_RE.findall(args):
                if not guarded(region, expr):
                    call_name = f"duetfs_{m.group(1)}" if m.group(1) else f"DuetFs{m.group(2)}"
                    findings.append(f"{rel}:{line}: {call_name} narrows unchecked `{expr}` to u32")
    if calls == 0:
        findings.append("no duetfs_read_file / write_at / truncate calls found: the contract checked nothing")
    # Pin deep-pass A-B8 + gm:s40:05: Linux page-cache writeback (FileCtxWrite
    # DuetFS arm) must route through DuetFsWriteInPlaceTracked (which wraps
    # duetfs_write_in_place under g_tracked_unlink_lock) so neither a concurrent
    # truncate nor an unlink + node-id reuse can corrupt or re-extend a file.
    mmap_text = (root / "kernel/subsystems/linux/linux_file_mmap.cpp").read_text(encoding="utf-8")
    fcw_pos = mmap_text.find("i64 FileCtxWrite(")
    if fcw_pos < 0:
        findings.append("kernel/subsystems/linux/linux_file_mmap.cpp: missing FileCtxWrite")
    else:
        fcw_end = mmap_text.find("\nvoid FileCtxDestroy(", fcw_pos)
        fcw_body = mmap_text[fcw_pos : fcw_end if fcw_end > 0 else len(mmap_text)]
        duet_pos = fcw_body.find("kLinuxFdBackingDuetFs:")
        if duet_pos < 0:
            findings.append("kernel/subsystems/linux/linux_file_mmap.cpp: missing kLinuxFdBackingDuetFs arm in FileCtxWrite")
        else:
            duet_arm = fcw_body[duet_pos:]
            if "DuetFsWriteInPlaceTracked(" not in duet_arm:
                findings.append(
                    "kernel/subsystems/linux/linux_file_mmap.cpp: FileCtxWrite DuetFS arm must call DuetFsWriteInPlaceTracked"
                )
            if "duetfs_write_at(" in duet_arm:
                findings.append("kernel/subsystems/linux/linux_file_mmap.cpp: FileCtxWrite DuetFS arm must not call extending duetfs_write_at")
    duetfs_text = (root / "kernel/fs/duetfs.cpp").read_text(encoding="utf-8")
    wip_pos = duetfs_text.find("u32 DuetFsWriteInPlaceTracked(")
    if wip_pos < 0:
        findings.append("kernel/fs/duetfs.cpp: missing DuetFsWriteInPlaceTracked")
    else:
        wip_end = duetfs_text.find("\n}\n", wip_pos)
        wip_body = duetfs_text[wip_pos : wip_end if wip_end > 0 else len(duetfs_text)]
        if "g_tracked_unlink_lock" not in wip_body or "duetfs_write_in_place(" not in wip_body:
            findings.append(
                "kernel/fs/duetfs.cpp: DuetFsWriteInPlaceTracked must hold g_tracked_unlink_lock and call duetfs_write_in_place"
            )
        if "duetfs_write_at(" in wip_body:
            findings.append("kernel/fs/duetfs.cpp: DuetFsWriteInPlaceTracked must not call extending duetfs_write_at")
    return findings


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    args = ap.parse_args()
    findings = check(args.root)
    for f in findings:
        print(f"FAIL: {f}")
    if findings:
        return 1
    print("PASS: every DuetFS FFI u32 narrowing is guarded")
    return 0


if __name__ == "__main__":
    sys.exit(main())
