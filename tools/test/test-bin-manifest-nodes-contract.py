#!/usr/bin/env python3
"""Contract: a program the service manifest names under /bin exists there.

WHY
    kManifest in kernel/core/service.cpp starts its programs from embedded
    bytes and only uses the path as a name, so nothing failed while
    /bin/duet-pkg was missing: the service worked and typing `duet-pkg`
    ended in "not found".

RULE
    Every ServiceKind::NativeElf row whose path is under /bin has a file
    node of that name in k_trusted_bin_children (kernel/fs/ramfs.cpp), or
    is listed in SERVICE_ONLY with the reason it is not meant to be typed.
    A SERVICE_ONLY entry that has a node, or no manifest row, is stale.

USAGE
    python3 tools/test/test-bin-manifest-nodes-contract.py [--root DIR]

EXIT
    0 the rule holds, 1 otherwise (each failure is printed).
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# Run by the service manager only. The ring-3 shell starts programs without
# kCapNet and kCapFsWrite, so typing the first three could only fail.
SERVICE_ONLY = {
    "netd": "resident network daemon, needs kCapNet",
    "netd_probe": "boot self-test client of netd, needs kCapNet",
    "pty_probe": "boot self-test, spawns a shell of its own",
    "duet-term": "started with `svc start duet-term`",
}


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def body_of(text: str, opener: str) -> str:
    start = text.find(opener)
    if start < 0:
        return ""
    end = text.find("};", start)
    return text[start:end] if end > 0 else ""


def manifest_bin_programs(service_cpp: str) -> list[str]:
    table = body_of(strip_comments(service_cpp), "kManifest[] = {")
    return re.findall(r'\{\s*"[^"]+"\s*,\s*"/bin/([^"/]+)"\s*,\s*ServiceKind::NativeElf', table)


def bin_node_names(ramfs_cpp: str) -> set[str]:
    text = strip_comments(ramfs_cpp)
    children = re.findall(r"&(\w+)", body_of(text, "k_trusted_bin_children[] = {"))
    names = set()
    for node in children:
        hit = re.search(r'\bRamfsNode\s+%s\s*=\s*\{\s*\.name\s*=\s*"([^"]+)"' % re.escape(node), text)
        if hit:
            names.add(hit.group(1))
    return names


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=ROOT)
    root = parser.parse_args().root

    programs = manifest_bin_programs((root / "kernel/core/service.cpp").read_text(encoding="utf-8"))
    nodes = bin_node_names((root / "kernel/fs/ramfs.cpp").read_text(encoding="utf-8"))
    failures = []
    if len(programs) < 5 or len(nodes) < 5:
        failures.append(f"parser found {len(programs)} programs and {len(nodes)} /bin nodes; the tables moved")
    for name in programs:
        if name not in nodes and name not in SERVICE_ONLY:
            failures.append(f"/bin/{name} is in the service manifest but has no node in k_trusted_bin_children")
    for name in SERVICE_ONLY:
        if name in nodes or name not in programs:
            failures.append(f"SERVICE_ONLY entry '{name}' is stale")

    for failure in failures:
        print(f"FAIL: {failure}")
    if failures:
        return 1
    print(f"PASS: {len(programs)} manifest programs under /bin checked against {len(nodes)} nodes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
