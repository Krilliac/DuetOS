#!/usr/bin/env python3
"""Contract: every duetos_hci_parse_* export in kernel/net/hci_rust/include/hci_rust.h
must have at least one caller in kernel/ outside kernel/net/hci_rust/.

Guards against Rust HCI parsers that are built/fuzzed but never wired into
the kernel (L13b-wireless-bt-owner).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HDR = ROOT / "kernel" / "net" / "hci_rust" / "include" / "hci_rust.h"
KERNEL_DIR = ROOT / "kernel"
CRATE_DIR = ROOT / "kernel" / "net" / "hci_rust"


def main() -> int:
    if not HDR.is_file():
        print(f"FAIL: missing {HDR}", file=sys.stderr)
        return 1

    hdr_text = HDR.read_text(encoding="utf-8")
    exports = sorted(set(re.findall(r"\bduetos_hci_parse_[a-z0-9_]+\b", hdr_text)))
    if not exports:
        print("FAIL: no duetos_hci_parse_* exports found in hci_rust.h", file=sys.stderr)
        return 1

    kernel_sources: list[str] = []
    for path in KERNEL_DIR.rglob("*"):
        if not path.is_file():
            continue
        if path.suffix not in (".c", ".cc", ".cpp", ".h", ".hpp"):
            continue
        try:
            path.relative_to(CRATE_DIR)
            continue
        except ValueError:
            pass
        kernel_sources.append(path.read_text(encoding="utf-8", errors="ignore"))

    corpus = "\n".join(kernel_sources)
    missing: list[str] = []
    for sym in exports:
        if not re.search(rf"\b{re.escape(sym)}\b", corpus):
            missing.append(sym)

    if missing:
        for sym in missing:
            print(f"FAIL: {sym} has no kernel caller outside kernel/net/hci_rust", file=sys.stderr)
        return 1

    print(f"PASS: all {len(exports)} hci_rust exports have kernel callers")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
