#!/usr/bin/env python3
"""Fixture test for tools/check-wiki-links.py (temp git repo, stdlib only).

Builds wiki/a.md with live links (file, directory, anchor, http, fenced,
backticked) and two dead ones (a ../ miscount and a missing file), then
asserts exit 1 with exactly those two lines, and exit 0 once they are gone.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

CHECKER = Path(__file__).resolve().parents[1] / "check-wiki-links.py"


def run(root: Path, *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(CHECKER), "--root", str(root), *extra],
                          capture_output=True, text=True)


def main() -> int:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "wiki" / "sub").mkdir(parents=True)
        (root / "kernel" / "apps").mkdir(parents=True)
        (root / "wiki" / "b.md").write_text("b\n")
        (root / "kernel" / "apps" / "x.cpp").write_text("x\n")
        lines = [
            "# A",                                        # 1
            "[good](b.md)",                               # 2
            "[dir](../kernel/apps/)",                     # 3
            "[anchor](#top)",                             # 4
            "[web](https://example.com/x.md)",            # 5
            "```",                                        # 6
            "[fenced](nope.md)",                          # 7
            "```",                                        # 8
            "see `[tick](nope2.md)` here",                # 9
            "[bad1](../../kernel/apps/x.cpp)",            # 10 escapes one level too far? resolves outside root
            "[bad2](missing.md)",                         # 11
            "[img](![x](pic.png))",                       # 12 (image-ish text, not a link match of interest)
        ]
        lines.pop()  # drop line 12: keep the fixture to exactly two dead links
        (root / "wiki" / "a.md").write_text("\n".join(lines) + "\n")
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
        res = run(root, "--min-files", "1")
        out = [ln for ln in res.stdout.splitlines() if ": dead link" in ln]
        assert res.returncode == 1, (res.returncode, res.stdout, res.stderr)
        assert len(out) == 2, out
        assert out[0].startswith("wiki/a.md:10:"), out
        assert out[1].startswith("wiki/a.md:11:"), out
        (root / "wiki" / "a.md").write_text("\n".join(lines[:9]) + "\n")
        subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
        res = run(root, "--min-files", "1")
        assert res.returncode == 0, (res.returncode, res.stdout, res.stderr)
        # Default floor: a two-page scan is not a real wiki, so it must not read as clean.
        res = run(root)
        assert res.returncode == 2, (res.returncode, res.stdout, res.stderr)
        assert "expected >=" in res.stderr, res.stderr
    print("test-check-wiki-links: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
