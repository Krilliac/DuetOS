#!/usr/bin/env python3
"""Pin the STUB/GAP marker-count scope shared by sync-wiki.sh and invariant-check.sh.

WHY
    docs/sync-wiki.sh counted `// STUB:` / `// GAP:` over the whole repo
    (prose, wiki pages and tools included) while tools/dev/invariant-check.sh
    counted only the code dirs, so wiki/Home.md reported ~3.5x the real
    number. Both must scan exactly MARKER_SCAN_DIRS, spelled identically,
    and git grep in sync-wiki.sh must carry a pathspec so an empty list can
    never widen to the whole repo.

USAGE
    python3 tools/test/test-wiki-marker-scope-contract.py [--root DIR]

EXIT CODES
    0  scope is shared and pathspec-limited
    1  a violation (printed)
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ASSIGN = "MARKER_SCAN_DIRS=(kernel userland drivers subsystems)"
GREP_LINE = re.compile(r'grep -nE "\$pat" -- "\$@"')


def check(root: Path) -> list[str]:
    problems: list[str] = []
    for rel in ("docs/sync-wiki.sh", "tools/dev/invariant-check.sh"):
        text = (root / rel).read_text(encoding="utf-8")
        lines = [ln.strip() for ln in text.splitlines()]
        if ASSIGN not in lines:
            problems.append(f"{rel}: missing the exact line {ASSIGN!r}")
        if "${MARKER_SCAN_DIRS[@]}" not in text:
            problems.append(f"{rel}: MARKER_SCAN_DIRS is never expanded")
    sync = (root / "docs/sync-wiki.sh").read_text(encoding="utf-8")
    if not GREP_LINE.search(sync):
        problems.append('docs/sync-wiki.sh: count_git_grep git grep has no `-- "$@"` pathspec')
    if "${marker_paths[@]}" not in sync:
        problems.append("docs/sync-wiki.sh: count_git_grep calls do not pass marker_paths")
    return problems


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    if len(sys.argv) == 3 and sys.argv[1] == "--root":
        root = Path(sys.argv[2])
    problems = check(root)
    for p in problems:
        print("FAIL: " + p)
    if problems:
        return 1
    print("wiki-marker-scope: sync-wiki.sh and invariant-check.sh share MARKER_SCAN_DIRS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
