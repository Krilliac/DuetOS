#!/usr/bin/env python3
"""Fail when a sanitizer-preset boot log carries unexpected [ubsan] reports.

The x86_64-debug-san preset (UBSan + the -fsanitize=integer family) boots in
log-and-continue mode, and the bringup smoke profile does not look at integer
reports, so a boot that is full of them still passes. This gate counts them.

Every `[ubsan]` serial line is a report except the runtime's own self-test
output: `self-test ...`, `preset smoke ...` (the deliberate signed overflow,
reported from kernel/diag/ubsan.cpp) and `selftest-synthetic`. COM1 lines from
different CPUs can interleave, so the check counts `[ubsan]` anchors, not whole
lines, and prints the per-site table from the lines that parse cleanly.

USAGE
    python3 tools/check-ubsan-reports.py LOG [--max N]

EXIT CODES
    0  unexpected reports <= N (default 0)
    1  more than N unexpected reports
    2  LOG is missing/unreadable, or has no `[ubsan] self-test OK` line (the
       runtime never ran, so a zero count would mean nothing)
"""

from __future__ import annotations

import collections
import re
import sys
from pathlib import Path

ANCHOR = re.compile(r"\[ubsan\]")
BENIGN = re.compile(
    r"\[ubsan\] (?:self-test OK|self-test: synthesising|preset smoke(?: OK|: triggering)"
    r"|selftest-synthetic at |add-overflow at \S*kernel/diag/ubsan\.cpp)"
)
SITE = re.compile(r"\[ubsan\] ([a-z-]+) at (\S+?):0x([0-9a-fA-F]+):0x([0-9a-fA-F]+)")


def analyse(text: str) -> tuple[int, collections.Counter]:
    total = len(ANCHOR.findall(text))
    benign = len(BENIGN.findall(text))
    sites: collections.Counter = collections.Counter()
    for m in SITE.finditer(text):
        if "kernel/diag/ubsan.cpp" in m.group(2) or "ubsan-selftest" in m.group(2):
            continue
        path = m.group(2)
        short = path[path.find("kernel/"):] if "kernel/" in path else path
        sites[f"{m.group(1)} {short}:{int(m.group(3), 16)}"] += 1
    return max(total - benign, 0), sites


def main(argv: list[str]) -> int:
    args = argv[1:]
    ceiling = 0
    if "--max" in args:
        i = args.index("--max")
        ceiling = int(args[i + 1])
        del args[i:i + 2]
    if len(args) != 1:
        print(__doc__)
        return 2
    path = Path(args[0])
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        print(f"check-ubsan-reports: cannot read {path}: {e}", file=sys.stderr)
        return 2
    if "[ubsan] self-test OK" not in text:
        print(f"check-ubsan-reports: {path} has no '[ubsan] self-test OK' line; the sanitizer runtime did not run",
              file=sys.stderr)
        return 2
    unexpected, sites = analyse(text)
    for site, n in sites.most_common(40):
        print(f"  {n:7d}  {site}")
    if unexpected > ceiling:
        print(f"check-ubsan-reports: {unexpected} unexpected [ubsan] report(s) (ceiling {ceiling})")
        return 1
    print(f"check-ubsan-reports: {unexpected} unexpected [ubsan] report(s) (ceiling {ceiling}): ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
