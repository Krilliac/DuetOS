#!/usr/bin/env python3
"""CI build-cache contract (stdlib only).

Pins the cache policy: every build.yml job that runs `cmake --build` uses
./.github/actions/build-cache; the concurrency group carries github.event_name
(so the weekly schedule run cannot cancel a main push run); the action honours
the schedule (CCACHE_DISABLE=1, no cache restore) and never sets
CCACHE_BASEDIR; release.yml stays cold (no actions/cache, ccache or
build-cache) so release artifacts never consume cache entries.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ci_workflow_lib as lib  # noqa: E402

ACTION_USE = "./.github/actions/build-cache"
# `ci-apt-install.sh ... ccache ...`, possibly continued over backslash lines.
APT_CCACHE = re.compile(r"ci-apt-install\.sh(?:[^\n]*\\\n)*[^\n]*\bccache\b")


def violations(build_text: str, jobs: dict[str, str], release_text: str, action_text: str) -> list[str]:
    errs: list[str] = []
    for name, block in sorted(jobs.items()):
        if "cmake --build" in block and ACTION_USE not in block:
            errs.append(f"build.yml job {name}: runs cmake --build without {ACTION_USE}")
        if ACTION_USE in block and not APT_CCACHE.search(block) and not re.search(r"ccache:\s*'false'", block):
            errs.append(f"build.yml job {name}: uses {ACTION_USE} (launcher=ccache) but never installs ccache (or passes ccache: 'false')")
    m = re.search(r"^concurrency:\s*\n(?:\s*#.*\n)*\s+group:\s*(.*)$", build_text, re.M)
    if not m or "github.event_name" not in m.group(1):
        errs.append("build.yml concurrency group must contain github.event_name")
    if "schedule:" not in build_text:
        errs.append("build.yml has no weekly schedule trigger (cold-cache run)")
    if "CCACHE_DISABLE=1" not in action_text or "schedule" not in action_text:
        errs.append("build-cache action must set CCACHE_DISABLE=1 on schedule runs")
    if re.search(r"^\s*(?!#)[^#\n]*CCACHE_BASEDIR\s*=", action_text, re.M):
        errs.append("build-cache action must not set CCACHE_BASEDIR (changes __FILE__/DWARF paths)")
    for needle in ("CMAKE_C_COMPILER_LAUNCHER=ccache", "CMAKE_CXX_COMPILER_LAUNCHER=ccache", "actions/cache@v4"):
        if needle not in action_text:
            errs.append(f"build-cache action lacks {needle}")
    for needle in ("actions/cache", "ccache", "build-cache"):
        for line in release_text.splitlines():
            if line.lstrip().startswith("#"):
                continue
            if needle in line:
                errs.append(f"release.yml must stay cold but mentions {needle!r}: {line.strip()}")
                break
    return errs


def self_test(action_text: str) -> None:
    bad_jobs = {
        "build-x": "steps:\n  - run: cmake --build b\n",
        "no-ccache": f"steps:\n  - uses: {ACTION_USE}\n  - run: tools/build/ci-apt-install.sh cmake ninja-build\n",
    }
    ok_noccache = f"steps:\n  - uses: {ACTION_USE}\n    with:\n      ccache: 'false'\n"
    assert not [e for e in violations("", {"ok2": ok_noccache}, "", action_text) if "ok2:" in e]
    ok_wrapped = f"steps:\n  - uses: {ACTION_USE}\n  - run: |\n      tools/build/ci-apt-install.sh cmake \\\n        ccache ninja-build\n"
    assert not [e for e in violations("", {"ok": ok_wrapped}, "", action_text) if "ccache" in e and "ok:" in e]
    errs = violations("concurrency:\n  group: ${{ github.workflow }}\n", bad_jobs, "uses: actions/cache@v4\n", action_text)
    assert any("build-x" in e for e in errs), errs
    assert any("no-ccache" in e and "never installs ccache" in e for e in errs), errs
    assert any("event_name" in e for e in errs), errs
    assert any("release.yml" in e for e in errs), errs


def main() -> int:
    build_path = lib.WORKFLOWS / "build.yml"
    action_path = lib.ACTIONS / "build-cache" / "action.yml"
    action_text = action_path.read_text(encoding="utf-8") if action_path.is_file() else ""
    self_test(action_text)
    errs = violations(
        build_path.read_text(encoding="utf-8"),
        lib.load_jobs(build_path),
        (lib.WORKFLOWS / "release.yml").read_text(encoding="utf-8"),
        action_text,
    )
    if not action_path.is_file():
        errs.append(f"missing {action_path.relative_to(lib.ROOT)}")
    for e in errs:
        print("FAIL: " + e)
    if errs:
        return 1
    print("ci-build-cache contract: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
