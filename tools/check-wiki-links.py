#!/usr/bin/env python3
"""Check that every relative markdown link under wiki/ resolves to a tracked path.

Scans tracked wiki/**/*.md (via git ls-files), skips fenced code blocks,
strips inline `code` spans, ignores URLs with a scheme and pure #anchors,
and drops #anchor / ?query suffixes. A link is dead when it escapes the
repo root, or is neither a tracked file nor a directory holding tracked
files. check-wiki-nav.sh is the separate sidebar-membership checker.

USAGE
    python3 tools/check-wiki-links.py [--root DIR] [--min-files N]

A scan that sees fewer than N (default 50) tracked wiki/**/*.md files is a
broken `git ls-files`, not a clean wiki, and fails with exit 2.

EXIT CODES
    0  every relative link resolves
    1  at least one dead link (listed as file:line: dead link -> target)
    2  git could not list files, or fewer than --min-files wiki pages found
"""

from __future__ import annotations

import posixpath
import re
import subprocess
import sys
from pathlib import Path

LINK = re.compile(r'(?<!!)\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)')
SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
CODE_SPAN = re.compile(r"`[^`]*`")
FENCE = re.compile(r"^\s*(```|~~~)")


def tracked_files(root: Path) -> list[str] | None:
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            check=True, capture_output=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    return [p for p in out.decode("utf-8", "surrogateescape").split("\0") if p]


def find_dead(root: Path, files: list[str]) -> list[str]:
    tracked = set(files)
    dirs: set[str] = set()
    for f in files:
        d = posixpath.dirname(f)
        while d:
            dirs.add(d)
            d = posixpath.dirname(d)
    dead: list[str] = []
    for md in sorted(f for f in files if f.startswith("wiki/") and f.endswith(".md")):
        path = root / md
        if not path.is_file():
            continue
        in_fence = False
        text = path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), 1):
            if FENCE.match(line):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            for m in LINK.finditer(CODE_SPAN.sub("", line)):
                target = m.group(1)
                if SCHEME.match(target) or target.startswith("#"):
                    continue
                target = re.split(r"[#?]", target, maxsplit=1)[0]
                if not target:
                    continue
                resolved = posixpath.normpath(posixpath.join(posixpath.dirname(md), target))
                if resolved.startswith("..") or not (resolved in tracked or resolved in dirs):
                    dead.append(f"{md}:{lineno}: dead link -> {target} (resolves to {resolved})")
    return dead


MIN_WIKI_FILES = 50


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    min_files = MIN_WIKI_FILES
    args = sys.argv[1:]
    while args:
        if len(args) >= 2 and args[0] == "--root":
            root = Path(args[1])
        elif len(args) >= 2 and args[0] == "--min-files":
            min_files = int(args[1])
        else:
            print(f"check-wiki-links: bad argument {args[0]}", file=sys.stderr)
            return 2
        args = args[2:]
    files = tracked_files(root)
    if files is None:
        print("check-wiki-links: git ls-files failed", file=sys.stderr)
        return 2
    pages = sum(1 for f in files if f.startswith("wiki/") and f.endswith(".md"))
    if pages < min_files:
        print(f"check-wiki-links: only {pages} wiki page(s) tracked, expected >= {min_files}", file=sys.stderr)
        return 2
    dead = find_dead(root, files)
    for line in dead:
        print(line)
    if dead:
        print(f"check-wiki-links: {len(dead)} dead link(s)")
        return 1
    print(f"check-wiki-links: every wiki relative link resolves ({pages} pages scanned)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
