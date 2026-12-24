#!/usr/bin/env python3
"""Contract: an app does not blend its own hover wash into an AppButton's fill.

AppButton::PaintSelf lays the shared hover and pressed washes (ui_metrics.h)
over `bg_rgb`. An app that blended a wash of its own in first gave its keys two
washes, so they hovered in another colour than the keys of the app beside it.
Apps may still pick the label ink and the resting fill by state.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ASSIGNS_KEY_FILL = re.compile(r"(?:\bbtn|\]|\))\s*(?:->|\.)\s*bg_rgb\s*=")
HOVER_BLEND = re.compile(r"hovered[^;{}]*?\?\s*BlendOver\(|if\s*\([^;{}]*\bhovered\b[^;{}]*\)\s*\{?\s*\w+\s*=\s*BlendOver\(")


def functions(text: str):
    """Top-level bodies: from a `{` in column 0 to the next `}` in column 0."""
    for match in re.finditer(r"^\{\n(.*?)^\}", text, re.S | re.M):
        yield text.count("\n", 0, match.start()) + 1, match.group(1)


def main() -> int:
    failures: list[str] = []
    checked = 0
    for path in sorted((ROOT / "kernel/apps").rglob("*.cpp")):
        text = path.read_text(encoding="utf-8")
        for line, body in functions(text):
            if not ASSIGNS_KEY_FILL.search(body):
                continue
            checked += 1
            if HOVER_BLEND.search(body):
                failures.append(f"{path.relative_to(ROOT).as_posix()}:{line}: blends a hover wash into an AppButton fill")
    if checked < 6:
        failures.append(f"only {checked} functions set a key fill; the pattern no longer matches the code")
    for failure in failures:
        print(f"FAIL: {failure}")
    if failures:
        return 1
    print(f"PASS: {checked} functions set AppButton fills, none adds a hover wash")
    return 0


if __name__ == "__main__":
    sys.exit(main())
