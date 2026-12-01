#!/usr/bin/env python3
"""Find spinlock scopes that log or probe while holding the lock.

WHY
    klog and raw SerialWrite both take the serial lock. Any subsystem lock
    held across a log call therefore establishes `subsystem-lock ->
    serial-lock`. If any path can reach that subsystem's recorder while
    already holding the serial lock — which klog writers do — the two
    orderings are inverted and the pair can deadlock.

    This is not hypothetical. `FixJournalInit` held `g_lock` across a
    `KLOG_INFO_V`, and once SMP started working (2026-08-03) it deadlocked
    `FixJournalEmitBootSummary`: smoke profiles finished their sleep, emitted
    none of the boot summaries, and hung until the harness timeout while the
    rest of the kernel kept ticking. It presented as a flaky `qemu_timeout`
    on a rotating set of profiles, because which CPU lost the race varied.

USAGE
    python3 tools/test/check-spinlock-log-order.py            # report
    python3 tools/test/check-spinlock-log-order.py --json     # machine form

EXIT
    0 no findings, 1 at least one lock held across a log/probe call
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]

GUARD = re.compile(r"\bSpinLockGuard\s+(\w+)\s*\(")
LOGGING = re.compile(r"\b(KLOG_\w+|SerialWrite|SerialWriteHex|KBP_PROBE\w*|ProbeFire)\s*\(")
EXEMPT_FILES = {
    "kernel/core/panic.cpp",
    "kernel/diag/bsod.cpp",
    "kernel/diag/minidump.cpp",
    "kernel/sync/lockdep.cpp",
    "kernel/diag/crash_dump.cpp",
}
EXEMPT_FN = re.compile(r"\b(Panic|Bsod|CrashDump|Minidump|Oops|DumpBacktrace|LockdepReport)\w*\b")
EXCLUDED_DIRS = {".worktrees", ".claude", ".git", "build"}


def strip_comments_and_strings(text: str) -> str:
    """Replace comments and string/char literal bodies with spaces, keeping newlines."""
    out: list[str] = []
    i, n = 0, len(text)
    state = "code"
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if state == "code":
            if c == "/" and nxt == "/":
                state = "line_comment"
                out.append("  ")
                i += 2
                continue
            if c == "/" and nxt == "*":
                state = "block_comment"
                out.append("  ")
                i += 2
                continue
            if c in ('"', "'"):
                state = c
                out.append(c)
                i += 1
                continue
            out.append(c)
            i += 1
        elif state == "line_comment":
            out.append("\n" if c == "\n" else " ")
            if c == "\n":
                state = "code"
            i += 1
        elif state == "block_comment":
            if c == "*" and nxt == "/":
                state = "code"
                out.append("  ")
                i += 2
            else:
                out.append("\n" if c == "\n" else " ")
                i += 1
        else:
            if c == "\\" and i + 1 < n:
                out.append("  ")
                i += 2
                continue
            if c == state:
                state = "code"
                out.append(c)
            else:
                out.append("\n" if c == "\n" else " ")
            i += 1
    return "".join(out)


def scan_text(rel: str, raw: str) -> list[dict]:
    if rel in EXEMPT_FILES:
        return []
    clean = strip_comments_and_strings(raw)
    raw_lines = raw.splitlines()
    clean_lines = clean.splitlines()
    findings: list[dict] = []

    for m in GUARD.finditer(clean):
        paren_depth = 1
        arg_end = -1
        for pos in range(m.end(), len(clean)):
            ch = clean[pos]
            if ch == "(":
                paren_depth += 1
            elif ch == ")":
                paren_depth -= 1
                if paren_depth == 0:
                    arg_end = pos
                    break
        if arg_end < 0:
            continue
        lock_expr = " ".join(clean[m.end() : arg_end].split())
        if not lock_expr:
            continue
        guard_line_idx = clean.count("\n", 0, m.start())
        depth = 0
        end_pos = len(clean)
        for pos in range(arg_end + 1, len(clean)):
            ch = clean[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth < 0:
                    end_pos = pos
                    break
        end_line_idx = clean.count("\n", 0, end_pos)

        hits = []
        for j in range(guard_line_idx + 1, min(end_line_idx + 1, len(clean_lines))):
            code_line = clean_lines[j]
            if j == end_line_idx:
                brace_col = end_pos - (clean.rfind("\n", 0, end_pos) + 1)
                code_line = code_line[:brace_col]
            if LOGGING.search(code_line) and not EXEMPT_FN.search(code_line):
                hits.append({"line": j + 1, "text": raw_lines[j].strip()[:110]})
        if hits:
            findings.append(
                {
                    "file": rel,
                    "guard_line": guard_line_idx + 1,
                    "lock": lock_expr,
                    "hits": hits,
                }
            )
    return findings


def is_excluded(path: Path, base_root: Path) -> bool:
    parts = path.relative_to(base_root).parts
    return any(part in EXCLUDED_DIRS or part.startswith("cmake-build-") for part in parts)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--root", default="kernel")
    args = ap.parse_args()

    target = Path(args.root)
    scan_dir = target.resolve() if target.is_absolute() else (ROOT / target).resolve()
    rel_base = scan_dir if target.is_absolute() and not scan_dir.is_relative_to(ROOT) else ROOT

    files = sorted(p for p in scan_dir.rglob("*.cpp") if not is_excluded(p, rel_base))
    findings = [f for p in files for f in scan_text(p.relative_to(rel_base).as_posix(), p.read_text(encoding="utf-8", errors="replace"))]

    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        for f in findings:
            print(f"{f['file']}:{f['guard_line']}  holds {f['lock']} across:")
            for h in f["hits"]:
                print(f"    line {h['line']}: {h['text']}")
        print(f"\nscanned {len(files)} files under {args.root}/ — {len(findings)} lock scope(s) log while held")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
