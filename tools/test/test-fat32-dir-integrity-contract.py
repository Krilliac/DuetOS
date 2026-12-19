#!/usr/bin/env python3
"""Contract: FAT32 directory listings that drive decisions use the checked API.

WHY
    The legacy u32 Fat32ListDirByCluster has no error channel: an I/O error or
    a corrupt chain comes back as a short listing that looks complete.
    Directory snapshots (FindFirstFile / getdents / file manager), the Trash
    emptier, the SxS assembly picker and open_by_handle_at decide from the
    listing, so they must use Fat32ListDirByClusterChecked and fail when it
    reports false. The mount.cpp fallback component walk must use the
    whole-directory finder (no fixed 64-entry listing). A windowed FAT32
    snapshot re-proves the directory identity in the walk's own lock hold.
    The Roadmap no longer lists the two fixed backlog items.

USAGE
    python3 tools/test/test-fat32-dir-integrity-contract.py [--root <tree>]
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path


def function_body(text: str, signature: str) -> str | None:
    m = re.search(r"^" + signature + r".*?^}\n", text, re.S | re.M)
    return m.group(0) if m else None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    root = Path(ap.parse_args().root)
    errors: list[str] = []

    snap = (root / "kernel/fs/dir_snapshot.cpp").read_text(encoding="utf-8")
    if re.search(r"Fat32ListDirByCluster\(", snap):
        errors.append("dir_snapshot.cpp calls legacy Fat32ListDirByCluster (no error channel)")
    for fn in ("SnapshotFat32ByCluster",):
        body = function_body(snap, r"i64 " + fn + r"\(")
        if body is None:
            errors.append(f"{fn} not found")
            continue
        if "Fat32ListDirByClusterChecked" not in body:
            errors.append(f"{fn} does not use Fat32ListDirByClusterChecked")
        if not re.search(r"if \(!fat32::Fat32ListDirByClusterChecked\([^)]*\)\)\s*\{[^}]*KFree\(buf\);[^}]*return -1;", body):
            errors.append(f"{fn} does not free the buffer and return -1 on a listing error")

    window = function_body(snap, r"bool FillFat32Window\(")
    if window is None or "Fat32ListDirWindowAtSlot(" not in window or not re.search(r"if \(n < 0\)\s*\{[^}]*KFree\(buf\);[^}]*return false;", window):
        errors.append("FillFat32Window must use Fat32ListDirWindowAtSlot and fail (freeing the buffer) when it returns < 0")
    elif re.search(r"Fat32EntryAtSlot\(|Fat32ListDirWindow\(", window):
        # A separate identity check is a second volume-lock hold: an rmdir +
        # cluster reuse between it and the walk would be listed as the directory.
        errors.append("FillFat32Window must check the directory identity inside the walk's hold (Fat32ListDirWindowAtSlot only)")

    wsrc = (root / "kernel/fs/fat32_write.cpp").read_text(encoding="utf-8")
    atslot = function_body(wsrc, r"i64 Fat32ListDirWindowAtSlot\(")
    if atslot is None:
        errors.append("fat32_write.cpp Fat32ListDirWindowAtSlot not found")
    else:
        g = atslot.find("Fat32VolumeGuard guard(v);")
        chk = atslot.find("Fat32TrackResolve(")
        root_chk = atslot.find("v->block_handle")
        walk = atslot.find("return Fat32ListDirWindow(")
        if g < 0 or chk < g or root_chk < g or walk < max(chk, root_chk):
            errors.append("Fat32ListDirWindowAtSlot must take the guard, then check identity (slot or root block_handle), then walk")

    # FL-65: Linux write(2) composes size check + overwrite + append in separate
    # holds until it moves to Fat32WriteAtSlot; the GAP marker must stay with it.
    sysio = (root / "kernel/subsystems/linux/syscall_io.cpp").read_text(encoding="utf-8")
    wr = function_body(sysio, r"i64 WriteRegularAcquired\(")
    if wr is None:
        errors.append("syscall_io.cpp WriteRegularAcquired not found")
    elif "Fat32WriteInPlace(" in wr and not re.search(r"// GAP:[^\n]*(\n\s*//[^\n]*)*ledger FL-65", wr):
        errors.append("syscall_io.cpp WriteRegularAcquired still splits the FAT32 write across holds without its FL-65 GAP marker")

    for rel, why in (
        ("kernel/apps/trash.cpp", "TrashList"),
        ("kernel/loader/sxs_dll.cpp", "SxS directory probe"),
        ("kernel/subsystems/linux/extra_syscalls.cpp", "open_by_handle_at walk"),
    ):
        text = (root / rel).read_text(encoding="utf-8")
        if re.search(r"Fat32ListDirByCluster\(", text):
            errors.append(f"{rel}: {why} uses the legacy unchecked listing")
        elif "Fat32ListDirByClusterChecked" not in text:
            errors.append(f"{rel}: {why} does not use Fat32ListDirByClusterChecked")

    mount = (root / "kernel/fs/mount.cpp").read_text(encoding="utf-8")
    body = function_body(mount, r"bool Fat32LookupFromNode\(")
    if body is None:
        errors.append("mount.cpp Fat32LookupFromNode not found")
    else:
        if re.search(r"Fat32ListDirByCluster", body):
            errors.append("mount.cpp Fat32LookupFromNode lists a fixed-size buffer (truncates at 64 entries)")
        if "Fat32FindInDirByCluster" not in body:
            errors.append("mount.cpp Fat32LookupFromNode must use Fat32FindInDirByCluster")

    route = (root / "kernel/fs/file_route.cpp").read_text(encoding="utf-8")
    m = re.search(r"\bstatic u64 WriteForProcessImpl\s*\([^)]*\)\s*\{", route)
    if m is None:
        errors.append("file_route.cpp WriteForProcessImpl not found")
    else:
        end = route.find("\nu64 WriteForProcess(", m.end())
        body = route[m.end() : end if end > 0 else len(route)]
        if "Fat32WriteAtSlot" not in body:
            errors.append("WriteForProcessImpl identity FAT32 write must use one Fat32WriteAtSlot call")
        if "Fat32BeginBestEffortForVolume" in body:
            errors.append("WriteForProcessImpl still splits the extend into a separate best-effort lock hold")

    mmap = (root / "kernel/subsystems/linux/linux_file_mmap.cpp").read_text(encoding="utf-8")
    if "Fat32SlotWriteMode::InPlaceClip" not in mmap:
        errors.append("linux_file_mmap.cpp FAT32 writeback must use Fat32WriteAtSlot InPlaceClip")

    dirsrc = (root / "kernel/fs/fat32_dir.cpp").read_text(encoding="utf-8")
    if re.search(r"kMaxDirChainSteps", dirsrc):
        errors.append("fat32_dir.cpp still caps WalkDirChain at a fixed cluster count")

    # Linux dirfds are read directly by getdents/getdents64 (no refill), so they
    # must open the whole directory, never a FAT32 window.
    sysfile = (root / "kernel/subsystems/linux/syscall_file.cpp").read_text(encoding="utf-8")
    m = re.search(r"i64 OpenDirSnapshotFd\(.*?^}\n", sysfile, re.S | re.M)
    if m is None or "DirSnapshotOpenFull(" not in m.group(0) or re.search(r"DirSnapshotOpen\(", m.group(0)):
        errors.append("Linux OpenDirSnapshotFd must use DirSnapshotOpenFull (getdents never refills a window)")
    selftest = (root / "kernel/fs/fat32_selftest.cpp").read_text(encoding="utf-8")
    if "[fs/dirwin-selftest] windowed-listing PASS" not in selftest or "DirSnapshotOpenFull" not in selftest:
        errors.append("fat32_selftest.cpp must drive a >256-entry windowed listing and the full dirfd open")

    # The Roadmap deletes a landed item: the 64-cluster truncation and the
    # error-less listing are fixed, so no Roadmap section may still list them
    # as open backlog (main added them to "FAT32 - intra-volume I/O lock-drop
    # (residual)" after this lane's base).
    roadmap = (root / "wiki/reference/Roadmap.md").read_text(encoding="utf-8")
    for landed in ("fat32-walkdirchain-64-cluster-truncation", "fat32-listdir-io-error-looks-complete"):
        if landed in roadmap:
            errors.append(f"Roadmap.md still lists the landed backlog item {landed}")

    for e in errors:
        print("FAIL:", e)
    if errors:
        return 1
    print("[fat32-dir-integrity-contract] PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
